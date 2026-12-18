# Matrice dei controlli e risultati di accettazione

Ambiente: host Linux x86-64, Docker Engine attivo, Docker Compose v2, immagini `docker.io/defectdojo/defectdojo-django:3.6.1` + nginx 3.6.1, `dependencytrack/apiserver` 5.2.1 + `postgres:18-alpine`, `aquasec/trivy:0.77.0` client e server, `ghcr.io/zaproxy/zaproxy:stable`, runner `devsecops-local-runner:2.0`. Data delle esecuzioni: 2026-12-16 e 2026-12-17.

## 1. Matrice dei controlli

| # | Controllo | Strumento | Dove gira | Parser DefectDojo | Campi chiave pubblicati | Atteso GOOD | Atteso BAD |
|---|---|---|---|---|---|---|---|
| 1 | SAST | Semgrep CE 1.189.0 | runner effimero | Generic Findings Import arricchito | mitigation, impact, references, cwe, owasp, file_path, line | 0 finding | 1 finding (CWE-95, ERROR) |
| 2 | Secret scanning | Gitleaks 8.30.1 | runner effimero | Generic arricchito | mitigation (revoca/rotazione), impact, references, cwe 798 | 0 finding | 1 finding (pattern `poc-fake-token`) |
| 3 | IaC | Checkov 3.2.466 | runner effimero | Generic arricchito | mitigation (HEALTHCHECK), impact, references, check_id, file_path | 0 finding | 1 finding (`CKV_DOCKER_2`) |
| 4 | Binary hardening | ELF analyzer (`readelf`) | runner effimero | Generic (scanner custom) | mitigation (flag di compilazione), impact, references, comando di verifica | 0 finding | 4 finding (pie, nx, full_relro, canary) |
| 5 | SCA | Trivy client 0.77.0 → server | runner effimero | Generic arricchito | mitigation (versione corretta + advisory), impact (CVSS, CWE, EPSS, KEV), cvssv3/score, fix_version, fix_available, component/version, references | 0 finding | 11 finding, fra cui CVE-2021-33503 su urllib3 1.26.4 |
| 6 | DAST | ZAP (`stable`) | container separato | Generic Findings Import arricchito (dal JSON) | mitigation = `solution`, references = `reference`, plugin id, URL, `unique_id_from_tool` (assente nel parser nativo) | 1 informativo | 4 alert (2 Medium bloccanti, 1 Low, 1 Info) |
| 7 | SBOM | Syft 1.57.2 | runner effimero | — (Dependency-Track) | CycloneDX, PURL, componente/versione | SBOM pubblicata | SBOM pubblicata |
| 8 | Security gate | `scripts/gate.py` | runner effimero | — | 7 check, exit 0/1/2, evidenze in `gate.json` | exit 0 | exit 1 |

## 2. Scenario GOOD — `./demo.sh good`

```
Trivy ready
gate GOOD: exit 0
{"passed": true, "good_exit": 0, "bad_exit": 1, "errors": []}
```

`reports/good/gate.json`: `exit: 0`, `errors: []`, tutti i check `true` (`sast`, `secrets`, `iac`, `binary`, `sbom`, `sca`, `dast`).
`reports/good/publish.json`: SAST/Secrets/IaC/Binary/SCA 0 finding, DAST 1 finding con mitigation e references (Generic Findings Import); BOM accettata da Dependency-Track.
DefectDojo: prodotti `DevSecOps PoC GOOD` con engagement `Local demonstration`, test per ogni scanner; in GOOD resta visibile un solo alert ZAP informativo (header `Server`), che il gate non considera bloccante.

## 3. Scenario BAD — `./demo.sh bad`

```
Trivy ready
gate BAD: exit 1
DefectDojo SAST: 1 finding, 1 con mitigation
DefectDojo Secrets: 1 finding, 1 con mitigation
DefectDojo IaC: 1 finding, 1 con mitigation
DefectDojo Binary: 4 finding, 4 con mitigation
DefectDojo SCA: 11 finding, 11 con mitigation
DefectDojo DAST: 4 finding, 4 con mitigation, identita' unica dal payload
Dependency-Track BOM accepted; analysis asynchronous.
```

`reports/bad/gate.json`: `exit: 1`, `errors: []`, check falliti `sast`, `secrets`, `iac`, `binary`, `sca`, `dast`; `sbom` presente. Evidenze registrate dal gate:

```
evidence.sast    ["opt.poc.config.poc-python-eval"]
evidence.secrets ["poc-fake-token"]
evidence.iac     ["CKV_DOCKER_2"]
evidence.binary  ["pie","nx","full_relro","canary"]
evidence.dast    ["10038","10020","10021"]          # 10036 (Info) non è bloccante per policy
evidence.sca.blocking  8 CVE  (CVE-2021-33503, CVE-2023-43804, CVE-2025-66418, CVE-2025-66471,
                               CVE-2026-21441, CVE-2026-44431, CVE-2026-97687, CVE-2026-97689)
evidence.sca.all_ids  11 CVE  (+ CVE-2023-45803, CVE-2024-37891, CVE-2025-50181, sotto soglia)
evidence.sbom   ["urllib3@1.26.4", "/requirements.txt", ...]
```

Totale: **22 finding attivi** con mitigation, impact e references valorizzati (verifica al punto 6).

## 4. Scenario reimport — secondo `./demo.sh bad` consecutivo

Conteggi per test, letti dall'API prima e dopo la seconda esecuzione: identici.

| Test | Scan type | Titolo | Finding totali | Attivi |
|---|---|---|---|---|
| GOOD SAST/Secrets/IaC/Binary/SCA | Generic | omonimo | 0 | 0 |
| BAD SAST | Generic | SAST | 1 | 1 |
| BAD Secrets | Generic | Secrets | 2 | 1 |
| BAD IaC | Generic | IaC | 2 | 1 |
| BAD Binary | Generic | Binary | 4 | 4 |
| BAD SCA | Generic | SCA | 11 | 11 |
| BAD DAST | Generic | DAST | 4 | 4 |
| GOOD DAST | Generic | DAST | 1 | 1 |

Nessun nuovo test: il reimport riusa i test esistenti. **Difetto trovato e corretto**: undici record
duplicati (SAST 3, Binary 2 per controllo) erano stati creati prima che la deduplica passasse a
`unique_id_from_tool`; al reimport DefectDojo ha riattivato il **più vecchio** — quello pubblicato
prima dell'arricchimento — e `verify_findings.py` è tornato `1` con `mitigation=0` su SAST e Binary.
I duplicati sono stati eliminati e i finding ricreati dal payload corrente: ora ogni record attivo ha
mitigation, impact e references. La lezione operativa è nel runbook: un finding attivo più povero di
un suo duplicato inattivo è il sintomo di questo caso.

## 5. Scenario failure — Trivy Server indisponibile

Due prove distinte.

**a) Preflight, `./demo.sh bad` con il container Trivy fermato**

```
Trivy unavailable: http://127.0.0.1:4954/healthz; see ./demo.sh logs
Trivy Server non raggiungibile: scansione non eseguita (errore operativo, exit 2), nessun PASS.
demo_rc=2
```

**b) Errore durante la scansione, `bash scripts/run.sh bad` con il server fermato**

```
run.sh rc=2
gate exit 2
errors ['sca: execution error or missing', 'sca: Expecting value: line 1 column 1 (char 0)']
checks {'sast': False, 'secrets': False, 'iac': False, 'binary': False, 'sbom': True, 'sca': False, 'dast': False}
publish.json assente: publish non eseguito con gate_rc=2
```

Quindi: nessun PASS, nessuna pubblicazione, nessuna chiusura di finding precedenti su una scansione incompleta. Servizio ripristinato con `docker start devsecops-local-trivy-1` e demo rieseguita con esito regolare.

## 6. Verifica delle integrazioni via API

`python3 scripts/verify_findings.py` (legge DefectDojo e Dependency-Track, non i payload inviati):

```
DefectDojo http://localhost:8082
  DevSecOps PoC GOOD     Generic Findings Import  DAST     attivi= 1 mitigation= 1 impact= 0 references= 1
  DevSecOps PoC BAD      Generic Findings Import  SAST     attivi= 1 mitigation= 1 impact= 1 references= 1
  DevSecOps PoC BAD      Generic Findings Import  Secrets  attivi= 1 mitigation= 1 impact= 1 references= 1
  DevSecOps PoC BAD      Generic Findings Import  IaC      attivi= 1 mitigation= 1 impact= 1 references= 1
  DevSecOps PoC BAD      Generic Findings Import  Binary   attivi= 4 mitigation= 4 impact= 4 references= 4
  DevSecOps PoC BAD      Generic Findings Import  SCA      attivi=11 mitigation=11 impact=11 references=11
  DevSecOps PoC BAD      Generic Findings Import  DAST     attivi= 4 mitigation= 4 impact= 0 references= 4
Dependency-Track http://localhost:8080
  DevSecOps PoC BAD      versione=1.0.0 uuid=940ae51e-dda7-4145-a18c-bbc98ed4786d componenti=5 vulnerabili=1 lastBomImport=1797566059157
  DevSecOps PoC GOOD     versione=1.0.0 uuid=d4106de6-6134-4906-879a-625de2687082 componenti=0 vulnerabili=0 lastBomImport=1797565893751
OK: ogni finding attivo pubblicato ha mitigation, impact e references valorizzati; progetti e SBOM presenti.
```

Misurato il 2026-12-18 sul ciclo ricostruito da zero: la key creata da `./demo.sh keys --auto` include `VIEW_PORTFOLIO`, quindi la verifica della SBOM non è più delegata alla UI — le righe `Dependency-Track` qui sopra sono lette via API e il progetto BAD riporta 5 componenti con 1 vulnerabile (urllib3 1.26.4 realmente installato).

`verify_findings.py` esce 0. Per il test DAST la verifica richiede Mitigation e References e non Impact: il report ZAP non contiene un campo di impatto, e inventarlo sarebbe peggio di dichiararne l'assenza. La regola è per test, non per parser: vale anche ora che il DAST passa dal formato generico.

## 7. Scenario persistence — `./demo.sh down` + `./demo.sh up`

```
up_rc=0
Trivy ready / Dependency-Track ready / DefectDojo ready
verify_rc=0   (stessi conteggi del punto 6)
```

Database CVE riutilizzato, non riscaricato (stesso `DownloadedAt` prima e dopo il riavvio):

```
before 2026-12-16T19:41:56.456288897Z  UpdatedAt 2026-12-16T13:30:35.417983816Z
after  2026-12-16T19:41:56.456288897Z  UpdatedAt 2026-12-16T13:30:35.417983816Z
DB riusato (stesso DownloadedAt): True
```

Volume `devsecops-local_trivy-db` presente; finding e SBOM conservati (`verify_rc=0`); nessun `down -v` eseguito.

## 8. Test unitari

```
$ python3 -m unittest discover -s tests -v
Ran 36 tests in 0.054s
OK
```

Copertura: gate (8 test: policy, errore operativo, finding bloccante, binari reali, DAST in errore, DB CVE scaduto, DB CVE troppo vecchio, metadati del DB assenti), conversione finding (8 test: mappatura campi, remediation obbligatoria per ogni tipologia, metadati Semgrep → Mitigation, segreto mai pubblicato, campi Trivy + EPSS/KEV/CWE, CVE senza correzione, cache di arricchimento assente senza valori inventati, conversione ZAP con `solution`→Mitigation), baseline (12 test: identità pubblicata da `publish.py` uguale a quella calcolata da `ids.py` per i cinque strumenti generici e per il DAST, gate senza baseline che blocca sui noti, baseline degli stessi report che passa, nuovo finding SAST che blocca, nuova CVE che blocca, baseline stantia = exit 2, baseline illeggibile = errore, più 4 test sulla regola di triage: aperto, falso positivo, rischio accettato/duplicato/fuori scope restano in baseline; chiuso come risolto no), allarmi (8 test: nessun allarme, streak di gate 2, singolo errore che non basta, DB vecchio, errori di pubblicazione, scanner fallito, durata oltre il doppio della mediana con almeno tre campioni, soglie lette dalla policy).

## 9. Controlli aggiunti il 2026-12-17

Tre lacune individuate nell'analisi di produzione, chiuse e misurate.

| Controllo | Come è stato verificato | Esito |
|---|---|---|
| Autenticazione del Trivy Server | due client `trivy fs` contro `http://127.0.0.1:4954`: senza token e con token errato | `FATAL ... twirp error unauthenticated: invalid token` in entrambi i casi; con il token di `.env` la scansione restituisce gli 11 CVE attesi. Il token è letto da `TRIVY_TOKEN` sia dal server sia dal client (binding delle variabili d'ambiente di Trivy): non compare nella riga di comando né in `docker inspect` |
| Freschezza del DB CVE nel gate | `GET /version` del server registrato dal runner in `reports/<profilo>/trivy-db.json` a ogni run; il gate lo valuta con `trivy_db_max_age_hours: 24` | run corrente: `next_update 2026-12-17T13:30Z`, `age_hours 19.23`, nessun errore. `NextUpdate` superato → exit **2** ("Trivy DB scaduto"); età oltre soglia → exit **2** ("troppo vecchio"); metadati assenti → exit **2**. Tre test unitari coprono i casi |
| Identità stabile dei finding (deduplica) | `DD_DEDUPLICATION_ALGORITHM_PER_PARSER` porta `Generic Findings Import` da `hash_code` a `unique_id_from_tool` (impostato in `platform/dojo.override.yaml`, verificato dentro `uwsgi`: `DEDUPLICATION_ALGORITHM_PER_PARSER['Generic Findings Import'] == 'unique_id_from_tool'`). Test: falso positivo impostato su un finding, poi report riscritto cambiando descrizione e titolo di tutte le 11 vulnerabilità, quindi reimport | 11 finding prima e dopo, `nuovi=[]`, `chiusi=[]`, `unique_id_from_tool` invariato, `false_p` conservato. Il payload conteneva il nuovo wording (11/11), quindi il reimport ha effettivamente visto il testo cambiato. Dojo **non** riscrive la descrizione di un finding già noto (0/11 aggiornati): il testo resta quello della prima scoperta, l'evidenza corrente è il report grezzo |

Nota operativa emersa durante la verifica: ricreando il container `uwsgi`, `nginx` continua a usare
l'indirizzo IP risolto all'avvio e risponde `502` finché non viene riavviato (`connect() failed ...
upstream: uwsgi://172.20.0.x:3031`). Dopo ogni ricreazione di `uwsgi` va riavviato `nginx`.

## 10. Gate PR con baseline e metriche

| Controllo | Come è stato verificato | Esito |
|---|---|---|
| Baseline dei finding noti | `./demo.sh baseline bad` → snapshot dei report della run: 18 finding bloccanti (SAST 1, Secrets 1, IaC 1, Binary 4, SCA 8, DAST 3) | file `reports/baseline/bad.json` con identificativi e severità |
| Le identità coincidono con quelle di DefectDojo | confronto diretto, via API, fra gli insiemi `unique_id_from_tool` dei finding **attivi** in Dojo e le chiavi della baseline | SAST, Secrets, IaC, Binary, DAST: insiemi identici (22 finding attivi, 0 senza identità); SCA: baseline ⊆ attivi (differenza = 3 CVE Medium, non bloccanti) |
| Modalità PR: nessun blocco sul passato | `./demo.sh pr bad` (gate con `--baseline`) sui 22 finding storici | gate `0`, `new: {}`, `known: 18`, pubblicazione invariata: nessun duplicato, triage conservato |
| Un finding nuovo blocca | baseline manomessa (un identificativo rimosso) e gate eseguito sui report esistenti | gate `1`, `new: {'SCA': ['CVE-2021-33503: urllib3 1.26.4']}` |
| Baseline stantia o assente | test unitari con `created` oltre `baseline_max_age_days` e con file inesistente | exit `2` in entrambi i casi: non è un PASS |
| Metriche di run | `reports/bad/metrics.json`, `reports/metrics/bad.prom`, `reports/history.jsonl` dopo la run | 18,6 s totali (ZAP 14,1 s, Checkov 1,9 s, Semgrep 1,4 s, Syft 0,5 s, Trivy 0,16 s), gate 0, DB 22,77 h, 18 finding noti |
| Baseline presa da DefectDojo | `./demo.sh pr bad dojo` (`POC_BASELINE=dojo`): fotografia dei finding del prodotto scattata a inizio run, prima del publish | `new: {}`, `known: 18`, 22 finding noti; `gate.json` registra `evidence.baseline.created` dell'inizio run |
| Un finding chiuso come risolto torna a bloccare | finding DAST chiuso in Dojo (`PATCH /api/v2/findings/<id>/ {"active": false}`), poi run in modalità `dojo` | gate `1`, `{"DAST": ["10038: Content Security Policy (CSP) Header Not Set"]}`: è il comportamento voluto, una regressione non passa |
| Un falso positivo non blocca | stesso finding riaperto come falso positivo (`active: false, false_p: true`), poi run | gate `0`, `new: {}`: la decisione di triage resta valida |
| Finding attivo più povero di un duplicato | `verify_findings.py` dopo il reimport: `mitigation=0` su SAST e Binary | non era un errore di conversione ma di dati: undici record duplicati creati prima di `DD_DEDUPLICATION_ALGORITHM_PER_PARSER`, e il reimport aveva riattivato il più vecchio. Duplicati eliminati, finding ricreati dal payload corrente, verifica tornata `0` |

## 11. Backup e prova di restore

`./demo.sh backup` e `./demo.sh restore` (dettaglio in `docs/operations.md`).

| Controllo | Come è stato verificato | Esito |
|---|---|---|
| Backup completo | `pg_dump --format=custom` di DefectDojo e Dependency-Track dentro i container, archivio del volume `devsecops-local_trivy-db`, `metadata.json` con i conteggi, `SHA256SUMS` | `backups/20261217T191124Z/`, 292 MB, nessuna credenziale in `argv` né nei file di log |
| Restore reale | ripristino in due PostgreSQL `18.6-alpine` usa e getta (`PGDATA` esplicito), estrazione della cache CVE in un volume temporaneo | Dojo 31 finding, 12 test, 2 prodotti, 1 utente; DTrack 2 progetti, 5 componenti, 444.546 vulnerabilità: tutti i confronti `ok` |
| Integrità della cache CVE | ricalcolo del digest dell'albero ripristinato e confronto con `trivy-db.sha256` | `587fafd4…` in entrambi i casi |
| Backup utile, non solo integro | conteggio dei finding ripristinati con mitigation valorizzata | 24 finding con mitigation: il triage è tornato con i dati |
| Pulizia | container e volumi temporanei rimossi via `trap`, anche in caso di errore | nessun residuo dopo il drill; piattaforma in esercizio non toccata |

## 12. Allarmi sulle metriche

| Controllo | Come è stato verificato | Esito |
|---|---|---|
| Nessun allarme sullo stato reale | `./demo.sh alerts` con la policy di `config/policy.json` | `nessun allarme`, exit `0` |
| Una soglia superata produce exit 1 e la regola | stessa history con `db_age_warn_hours` forzato a 1 (`--policy /tmp/policy_low.json`) | `ALLARME db_age: database CVE vecchio di 6.1h (soglia 1h)`, exit `1` |
| Streak di gate 2, durata anomala, publish fallito, scanner ko | test unitari con history e `metrics.json` sintetici | 8 test verdi; la durata richiede almeno tre campioni precedenti per non allarmare su un caso isolato |

## 13. Non verificato

- Elaborazione asincrona di Dependency-Track: la BOM è accettata e il progetto esiste, ma il popolamento delle vulnerabilità DTrack non viene atteso dal gate né confrontato voce per voce con Trivy; la verifica si limita a conteggi (`componenti`, `vulnerabili`) letti via API.
- Rinnovo automatico del DB Trivy: verificata la persistenza e la freschezza al momento della run, non la schedulazione del refresh da parte del server (comportamento nativo, non pilotato da questo repo).
- Comportamento con cache di arricchimento assente: coperto dal codice (`intel.load` tollera l'assenza) e dai test solo per il caso "dato mancante nel finding", non da un run completo senza `reports/intel`.
- Baseline dal *branch di destinazione*: la sorgente ora è DefectDojo (non più solo un file), ma il prodotto non è ancora separato per repo+branch e il test non porta `build_id`/commit; con più repository sullo stesso prodotto la baseline mescolerebbe i loro finding.
- Backup: schedulazione, retention fuori host e cifratura non sono implementate; il drill è manuale e non è stato eseguito dopo un cambio di major di PostgreSQL.
- Allarmi: l'esito è un exit code; il collegamento a un Alertmanager/pager non è stato provato.
