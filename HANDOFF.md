# Handoff — DevSecOps Local Lab v2.4

Ultimo aggiornamento: 2026-12-17. Stato: piattaforma funzionante e verificata su questo host con Docker, gate PR con baseline (da file e da DefectDojo), metriche e allarmi, backup con prova di restore eseguita.

## 1. Cosa è stato chiesto e cosa è stato fatto

Richiesta: la PoC `devsecops-local` doveva continuare a funzionare come prima, ma i finding in DefectDojo arrivavano con **Mitigation sempre vuota** e la demo doveva mostrare anche la remediation. Vincoli: solo strumenti open source, nessun DB CVE sui runner, Trivy in modalità client/server, niente Grype, niente CI/CD reale, non ricreare il progetto.

Diagnosi: il problema non era DefectDojo. `scripts/publish.py` costruiva un payload `Generic Findings Import` con soli `title`, `severity`, `description` e pochi altri campi, buttando via tutto ciò che gli scanner avevano prodotto su impatto, correzione e riferimenti. In più, sui report reali i parser nativi di Semgrep, Gitleaks, Checkov e Trivy non avrebbero comunque popolato la remediation (Semgrep legge solo l'autofix, Checkov solo i benchmark, Trivy solo la stringa della versione, Gitleaks nulla).

Soluzione applicata, senza reinstallare nulla:

1. **Enrichment nel payload generico** per SAST, Secrets, IaC, Binary e SCA: i campi strutturati sono copiati dai report originali, la remediation viene dal report quando esiste (metadati Semgrep) o da `config/remediation.json` quando lo scanner non la fornisce.
2. **Generic Findings Import anche per il DAST**: il parser nativo mappa `solution`→Mitigation ma non popola `unique_id_from_tool` (0 su 4 finding misurati), quindi la deduplica ricade su `hash_code` e il triage si perde quando cambia il testo di un alert. Il generico conserva Mitigation e References e porta l'identità di gate e baseline.
3. **Cache di arricchimento offline** (`reports/intel/`, popolata da `./demo.sh feeds`) con MITRE CWE, FIRST EPSS, CISA KEV, NVD opzionale: nessuna chiamata Internet per finding, nessun DB CVE sul runner.
4. **Verifica indipendente** con `scripts/verify_findings.py`, che rilegge i finding dalle API invece di fidarsi del payload.

## 2. Architettura (invariata rispetto alla v2)

- **Control plane permanente**: Trivy Server (DB CVE nel volume `trivy-db`), OWASP Dependency-Track 5.2.1 + PostgreSQL 18, DefectDojo OSS 3.6.1 + PostgreSQL + Valkey, tutte le porte su loopback (4954, 8080 API DTrack, 8081 UI, 8082 Dojo).
- **Execution plane effimero**: un `docker run --rm` con Semgrep CE 1.189.0, Gitleaks 8.30.1, Checkov 3.2.466, Syft 1.57.2, Trivy client 0.77.0 (`--server http://trivy:4954`), ELF analyzer, ZAP in un container separato, security gate. Rete Docker effimera `--internal`, target web con `--cap-drop ALL` e senza porte pubblicate.
- **Gate**: 0 = pass, 1 = violazioni di policy, 2 = errore operativo o scansione incompleta. Il publish viene eseguito anche con gate `1` (per non perdere evidenze) e non con gate `2` (per non chiudere finding buoni su una scansione incompleta).

## 3. Decisioni che un agente successivo non deve disfare senza motivo

| Decisione | Perché |
|---|---|
| Generic Findings Import arricchito per SAST/Secrets/IaC/Binary/SCA | i parser nativi della 3.6.1 perdono la remediation su questi report reali; il formato generico è l'unico che la trasporta, e i nomi dei campi sono verificati sull'`allowed` set del parser |
| Generic Findings Import per il DAST | il nativo perde `unique_id_from_tool` (0/4): deduplica su `hash_code`, triage fragile. Il generico conserva solution→Mitigation, reference→References **e** l'identità |
| Nessuna chiamata Internet in `publish.py` | requisito: niente download DB o lookup per finding durante la scansione; l'arricchimento arriva dalla cache sincronizzata a parte |
| La data del modello EPSS sta in `impact`, non in `description` | DefectDojo usa l'algoritmo `hash_code` legacy su `title`, `cwe`, `line`, `file_path`, `description`: una data nella descrizione creerebbe un finding nuovo a ogni sincronizzazione |
| `scripts/run.sh` ricostruisce l'immagine a ogni run | `config/` e `scripts/` sono dentro l'immagine: senza rebuild una modifica alla config non ha effetto (bug reale, scoperto in questa sessione) |
| Severità non dichiarata dallo scanner → `severity_justification` | Checkov non riporta severità per `CKV_DOCKER_2` e l'ELF analyzer non è uno scanner di vulnerabilità: la severità è una scelta di policy della PoC, dichiarata come tale |
| Nessun valore inventato | se `FixedVersion` manca, la Mitigation dice che non c'è correzione e rimanda agli advisory; senza CWE nel report il finding non ha CWE |

## 4. Come si esegue (comandi esatti)

```bash
cd ~/Downloads/devsecops-local
./demo.sh up            # solo la prima volta (o dopo un down)
./demo.sh feeds         # sincronizza reports/intel (CWE, EPSS, KEV); --nvd per NVD
./demo.sh good          # atteso exit 0
./demo.sh bad           # atteso exit 1, finding pubblicati
./demo.sh demo          # good + bad, exit 0 solo se gli esiti attesi sono rispettati
python3 scripts/verify_findings.py          # rilegge i finding dalle API
python3 scripts/verify_findings.py --profile bad
./demo.sh baseline bad      # snapshot dei finding noti -> reports/baseline/bad.json
./demo.sh pr bad            # gate come su una PR: blocca solo i finding nuovi (baseline su file)
./demo.sh pr bad dojo       # baseline = stato di DefectDojo a inizio run (come in una pipeline vera)
./demo.sh backup            # backup di Dojo, DTrack e cache CVE in backups/<timestamp>/
./demo.sh restore           # restore in container usa e getta + confronto dei conteggi
./demo.sh alerts            # exit 1 se una soglia delle metriche è superata
python3 -m unittest discover -s tests -v    # test locali (36)
./demo.sh status | logs | password | down
```

URL: Dependency-Track `http://localhost:8081`, DefectDojo `http://localhost:8082`, Trivy `http://localhost:4954`.

## 5. Dove guardare

- `scripts/publish.py` — conversione arricchita, import DefectDojo, BOM DTrack, conteggi in `publish.json`.
- `scripts/intel.py` — cache offline; `scripts/feeds.py --sync` — sincronizzazione.
- `config/remediation.json` — remediation per segreti, `CKV_DOCKER_2`, hardening ELF.
- `config/semgrep.yml` — regole con `impact`, `remediation`, `references`, `owasp`.
- `docs/parsers.md` — motivazione parser per scanner, con riferimenti ai sorgenti della 3.6.1.
- `docs/acceptance.md` — matrice dei controlli e risultati reali.
- `reports/<profilo>/` — report originali, `gate.json`, `publish.json`, `dojo-*.json`, `dast.{json,xml,html}`.
- `reports/intel/` — cache CWE/EPSS/KEV/NVD (non versionata).

## 6. Problemi residui e limiti noti

1. ~~API key Dependency-Track senza `VIEW_PORTFOLIO`~~ — **risolto il 2026-12-18**: `./demo.sh keys --auto` crea il team `CI Runner` con `BOM_UPLOAD`, `PROJECT_CREATION_UPLOAD` e `VIEW_PORTFOLIO`, quindi `verify_findings.py` legge la portfolio via API (progetti, componenti, vulnerabili per progetto). `verify_findings.py` filtrava i progetti per `name` esatto invece che per prefisso: corretto nello stesso passaggio.
2. **ZAP su tag `stable`**, non pinnato per digest: per uso aziendale fissare il digest e rieseguire i test.
3. **Anzianità del DB CVE**: risolta il 2026-12-17 — il runner registra `GET /version` in `reports/<profilo>/trivy-db.json` e il gate esce con 2 se `NextUpdate` è superato, se l'età supera `trivy_db_max_age_hours` (24) o se i metadati mancano (3 test dedicati).
4. **Repository non versionato**: la cartella non è un repo Git. `git init` e il primo commit vanno decisi dal proprietario (`.env`, `.local/`, `reports/` sono già ignorati).
5. **Cache di arricchimento manuale**: `./demo.sh feeds` non è schedulato; in esercizio servirà un cron o un job del control plane.
6. **NVD non sincronizzato di default**: `--nvd` costa 6,5 s per CVE senza `NVD_API_KEY`. I dati NVD oggi arrivano già dentro i report Trivy (CVSS, CWE, riferimenti), quindi la cache NVD è un'opzione, non un requisito.
7. **DAST**: il report ZAP non contiene un campo di impatto, e non viene inventato: la verifica richiede Mitigation e References per quel test. Il gate considera solo gli alert selezionati in `config/policy.json`.
8. **Finding storici**: identità del finding garantita da `unique_id_from_tool` (override in `platform/dojo.override.yaml` su uwsgi/celeryworker/celerybeat); verificato il 2026-12-17 che un cambio di descrizione e titolo nel report non crea duplicati e non perde il triage. Dojo non riscrive la descrizione di un finding già noto: l'evidenza corrente è il report in `reports/`.
9. `python3 -m unittest discover -s tests -v` → `Ran 36 tests`, `OK`.
10. **Gate PR**: due sorgenti di baseline, entrambe verificate. `./demo.sh baseline` = snapshot su file; `./demo.sh pr bad dojo` = stato di DefectDojo fotografato a inizio run. `baseline_max_age_days` 30 giorni impedisce di nascondere finding nuovi con una baseline vecchia. Non ancora separata per repo+branch, e il test Dojo non porta `build_id`/commit.
11. **Backup**: `scripts/backup.sh` e `scripts/restore_drill.sh` scrivono/leggono `backups/` (157 MB per backup in questa PoC, fuori da Git). La schedulazione, la retention off-host e la cifratura non sono implementate: il drill è manuale.
12. **Duplicati storici in Dojo**: prima di `DD_DEDUPLICATION_ALGORITHM_PER_PARSER` il reimport creava record con lo stesso `unique_id_from_tool` ma hash diversi. Al reimport Dojo può riattivare il **più vecchio** (quello senza mitigation): è successo qui e `verify_findings.py` è passato a `1`. Se ricapita: individuare i duplicati per uid, eliminare i record poveri, rieseguire la run e verificare. Non reintrodurre `hash_code` come algoritmo.

`docs/local-validation.txt` documenta la validazione **prima** delle modifiche; i risultati attuali sono in `docs/acceptance.md`.

## 7. Prossimi passi suggeriti

1. Schedulare `./demo.sh feeds` (EPSS/KEV giornalieri); il controllo di anzianità del DB CVE è già nel gate dal 2026-12-17.
2. Separare l'engagement per repo+branch e portare `build_id`/commit nel test Dojo: la sorgente della baseline è già DefectDojo, manca il filtro che distingue i branch.
3. ~~Rigenerare la key DTrack con `VIEW_PORTFOLIO`~~ — fatto il 2026-12-18 da `keys --auto`. Resta da valutare l'analyzer Trivy dentro Dependency-Track per il monitoraggio continuo senza pipeline.
4. Collegare `./demo.sh alerts` a un Alertmanager/pager reale e schedulare la valutazione (es. ogni 15 minuti): la logica e le soglie ci sono già.
5. Schedulare `./demo.sh backup` (giornaliero), copiare i backup fuori host e provare il restore dopo ogni cambio di major delle immagini PostgreSQL; cifratura dei backup su storage oggetti.
6. Estendere `config/policy.json` e le regole Semgrep a un set reale di debolezze; introdurre `secrets.baseline` se il rumore cresce.
7. Riutilizzare in CI/CD solo ciò che è già validato: immagine `devsecops-local-runner:2.0`, comando `scripts/run.sh`, `POC_BASELINE` per la modalità PR, endpoint `http://trivy:4954` e le API usate da `publish.py`. Jenkins/Azure DevOps/GitHub Actions devono solo eseguire lo stesso container nella rete privata e pubblicare gli stessi payload.
8. Pin per digest di tutte le immagini, TLS e autenticazione a privilegi minimi prima di qualsiasi uso aziendale.
9. Aggiungere scanner per PE/firmware e un controllo licenze SBOM se richiesto dal processo aziendale.
