# Esercizio e manutenzione della piattaforma

Questo documento risponde a tre domande: cosa succede quando gira una run, chi aggiorna i dati
(vulnerability database, cache di arricchimento, immagini degli strumenti) e quali pipeline devono
girare alla PR, al merge e in modo schedulato. La parte finale distingue ciò che **esiste già** in
questa PoC da ciò che va **aggiunto** per l'esercizio in produzione: nessuna delle due cose va
confusa con l'altra.

---

## 0. Prima installazione, da macchina vuota

Tre comandi, nessun intervento manuale:

```bash
./demo.sh up          # 174 s su 8 vCPU / 24 GB, cache Docker fredda
./demo.sh keys --auto #  12 s
./demo.sh demo        #  51 s (prima scansione)
```

Cosa succede davvero in quei minuti, perché serve saperlo quando qualcosa va storto:

| Fase | Cosa fa | Quanto dura | Come si riconosce che è andata |
|---|---|---|---|
| `up` — pull | scarica Trivy, Dependency-Track api/ui, PostgreSQL, Valkey, ZAP; builda il runner | 60–120 s | `docker images` mostra i tag pinnati |
| `up` — clone e migrazioni DefectDojo | `git clone` del Compose ufficiale 3.6.1 in `.local/dojo`, poi le migrazioni al primo avvio | 60–90 s | `docker logs devsecops-local-dojo-initializer-1` termina con `DefectDojo initialization completed` |
| `up` — Trivy server | scarica il vulnerability database nel volume e apre `:4954` | 20–40 s | `curl -s localhost:4954/healthz` risponde `ok` |
| `keys --auto` | token Dojo, password DTrack forzata, team `CI Runner`, API key | 10–15 s | stampa `key creata` per entrambe le piattaforme |
| `demo` | due profili, sei scanner, gate, pubblicazione | 30–60 s | `passed: true` |

Le credenziali generate in questa fase (`DOJO_ADMIN_PASSWORD`, `DTRACK_ADMIN_PASSWORD`, le due API
key) vivono solo in `.env` (0600) e non vengono mai stampate. `./demo.sh password` le mostra a
richiesta, sul tuo terminale.

Tre comportamenti dell'API Dependency-Track 5.2.1 che rompono gli script scritti "a naso" e che
`scripts/bootstrap_keys.py` gestisce esplicitamente:

- gli endpoint `/api/v1/user/*` accettano **solo form-urlencoded**: con `Content-Type: application/json`
  rispondono `415 Unsupported Media Type`;
- al primo login `admin` / `admin` la risposta è `401 FORCE_PASSWORD_CHANGE`; il cambio password
  richiede i campi `username`, `password` (vecchia), `newPassword`, `confirmPassword` — non
  `oldPassword`. Il login che segue restituisce il **JWT come testo**, non JSON;
- i permessi di un team **non sono impostabili via API**: `updateTeam` nel sorgente 5.2.1 contiene
  ancora `//todo: set permissions` e ignora il campo `permissions`. Per questo la concessione di
  `BOM_UPLOAD`, `PROJECT_CREATION_UPLOAD` e `VIEW_PORTFOLIO` passa da una `INSERT` su
  `TEAMS_PERMISSIONS`, e la verifica è la chiamata autenticata che segue.

Se `keys --auto` fallisce a metà (per esempio perché una piattaforma non è ancora pronta), rilanciarlo:
è idempotente e salta ciò che già funziona.

## 1. Anatomia di una run

Una run è sempre la stessa sequenza, sia che parta da una PR, sia che parta da uno scheduler.
Cambia solo il profilo (`good`/`bad` nella PoC, `baseline`/`pr` in produzione).

```
[1] preflight          [2] scanner        [3] gate         [4] publish        [5] artefatti
Trivy server           semgrep            policy.json      DefectDojo         reports/<profile>/
raggiungibile?         gitleaks           exit 0/1/2       Dependency-Track   su storage oggetti
DB CVE fresco?         checkov                             (solo su PASS/FAIL,
ZAP target su?         syft + trivy client                  mai su errore)
                       readelf, ZAP
```

**1. Preflight** — `scripts/run.sh` verifica che il Trivy Server risponda su `/healthz`. Se non
risponde la run termina con exit **2** ("nessun PASS"): non è un fallimento di sicurezza, è
un'impossibilità di misurare, e va trattata come tale. Nella PoC il preflight ha un timeout breve;
nella versione iniziale poteva attendere 15 minuti.

**2. Scansione** — ogni scanner è indipendente. Se semgrep esplode, gitleaks e gli altri producono
comunque il loro report: un errore non azzera la run. I risultati grezzi vengono scritti in
`reports/<profile>/` (`sast.json`, `secrets.json`, `iac.json`, `binary.json`, `sbom.cdx.json`,
`sca.json`, `dast.xml`, `dast-status.json`) e lo stato di ogni scanner in `core-status.json`.

L'unica eccezione voluta è la SCA: il client Trivy **non scarica il database** e non ha fallback
locale. Se il server non c'è, la SCA non produce risultati. Il gate lo tratta come errore
operativo (exit 2), non come "0 vulnerabilità".

**3. Gate** — `scripts/gate.py` applica `config/policy.json` ai report grezzi e produce
`gate.json` con tre campi: `checks` (per controllo: true/false), `errors` (problemi operativi) ed
`evidence` (le prove: ID delle regole, CVE bloccanti, componenti SBOM). Esiti:

| exit | significato | cosa fare |
|---|---|---|
| 0 | PASS: tutti i controlli soddisfatti, dati freschi | pubblicare, il merge è ammesso |
| 1 | FAIL: la policy è violata (finding bloccante, hardening mancante, DAST critico) | il team corregge; il merge è bloccato |
| 2 | errore: strumento assente, report mancante/incomprensibile, DB CVE scaduto | non è un verdetto: si sblocca la piattaforma, non il codice |

**4. Pubblicazione** — solo dopo un verdetto (0 o 1). Un errore (2) non pubblica nulla: meglio
nessun dato che dati falsi. `scripts/publish.py` converte i report in payload DefectDojo e carica
la SBOM su Dependency-Track. Nella PoC i finding passano dal parser *Generic Findings Import*
arricchito (mitigation, impact, references presi da `config/remediation.json` + cache offline CWE/
EPSS/KEV) perché i parser nativi non valorizzano la remediation. Anche il DAST usa il generico: il
parser nativo *ZAP Scan* scrive Mitigation e References ma lascia vuoto `unique_id_from_tool` (0 su
4 finding), e senza identità la deduplica ricade su `hash_code`. Tutti e sei gli strumenti
condividono così la stessa chiave, quella che il gate usa per la baseline.

**5. Artefatti** — i report originali restano su disco. Sono l'evidenza di audit: in produzione
vanno su storage oggetti con retention definita (es. 12 mesi), perché DefectDojo conserva i finding
ma non i file grezzi.

### Tempi

Sul fixture di questa PoC (un'app minuscola, un binario, un `requirements.txt`) la run completa è
nell'ordine del **minuto o due**, dominata da ZAP. Su un repository reale il tempo scala con:

- **Semgrep**: proporzionale al codice; un monorepo da 500k righe può richiedere 10-20 minuti in CE
  (single-thread su file singoli, nessuna analisi inter-file);
- **Trivy/Syft**: secondi su un'immagine media, dominati dal download dei layer;
- **ZAP**: 20-60 minuti per un full scan di un'app vera — per questo in PR si usano scan mirati o
  la sola baseline, e il full scan va in nightly;
- **Checkov**: minuti su IaC ampio (Helm chart con molte release).

Regola pratica: il gate in PR deve stare **sotto i 10 minuti**, altrimenti viene aggirato. Tutto
ciò che è lento (full DAST, scansione di immagini di terze parti, NVD completo) va in nightly.

---

## 2. Chi aggiorna cosa, e ogni quanto

| Dato | Chi lo aggiorna | Frequenza reale | Cosa succede se è fermo |
|---|---|---|---|
| **Vulnerability DB Trivy** | il **server** (`trivy server`), una sola copia in un volume | automatico: upstream ricostruisce il DB ogni 6 ore, ma il metadato dichiara `NextUpdate` a 24 ore e in modalità server l'aggiornamento segue quel valore (nel DB della PoC: `UpdatedAt 2026-12-16T13:30Z`, `NextUpdate +24h`) | tutti i client scansionano dati vecchi: nessun errore, solo silenzio. Il gate lo rileva (vedi sotto) |
| **Identità/età del DB** | il runner, a ogni run: `GET /version` → `reports/<profile>/trivy-db.json` | ogni run | il gate esce con **2** se `NextUpdate` è passato o l'età supera `trivy_db_max_age_hours` (24h) o il file manca |
| **Cache CWE / EPSS / KEV** | `scripts/feeds.py --sync`, oggi **manuale** (`./demo.sh feeds`) | EPSS e KEV: giornaliero; CWE: settimanale | i finding vengono pubblicati senza arricchimento (nessun valore inventato), quindi con remediation più povera |
| **NVD (CVSS/CWE/referenze)** | `feeds.py --nvd`, opzionale con `NVD_API_KEY` | settimanale o on demand | i CVE non coperti dai report Trivy restano senza metadati |
| **SBOM su Dependency-Track** | il runner a ogni run pubblica; **DTrack** ricontrolla da solo i componenti noti | DTrack riverifica quando il suo feed interno cambia (analyzer) | una CVE pubblicata dopo l'ultima run non compare finché la SBOM non viene ricaricata o l'analyzer non rigira |
| **Immagini degli strumenti** | nessuno: sono pinnate nel `Dockerfile` | a ogni aggiornamento, deciso da te | gli scanner invecchiano: nuove regole e nuovi parser non arrivano |
| **Regole e policy** | `config/*` nel repo, versionate | a ogni modifica, via PR | — |

Il punto importante: **il DB CVE non viene scaricato dai runner**. I runner interrogano il server
autenticandosi con `TRIVY_TOKEN` (variabile d'ambiente letta sia dal server sia dal client; con
token errato o assente il client riceve `unauthenticated: invalid token`, verificato). Aggiornare
il DB significa aggiornare **un** volume, non N runner.

Il controllo di freschezza è la parte che rende il gate onesto: senza, un DB fermo da un mese
produce un PASS identico a un sistema sano.

Fonti sul comportamento del DB: `aquasecurity/trivy-db` (README: DB ricostruito ogni 6 ore, update
interval dichiarato nei metadati a 24 ore) e la discussione `aquasecurity/trivy#8970` (in modalità
server l'aggiornamento segue il `NextUpdate` del `metadata.json`, non la cadenza di build).
Conseguenza operativa: un DB aggiornato da 20 ore è normale, non è un guasto; un DB con `NextUpdate`
superato sì, e il gate lo blocca.

---

## 3. Le pipeline che servono

Tre tipi di esecuzione, con scopi diversi. Oggi la PoC copre solo la forma della prima.

### 3.1 Alla pull request — veloce, bloccante, solo finding nuovi

| Aspetto | Scelta |
|---|---|
| Scopo | impedire l'introduzione di **nuovi** problemi |
| Trigger | `pull_request` (opened, synchronize, reopened) |
| Contenuto | preflight → secrets, SAST, IaC, SCA su diff completo (non solo le righe cambiate: i segreti e le dipendenze non sono locali alla riga), hardening binari se il repo produce eseguibili, DAST solo baseline/scan rapido su ambiente di review |
| Durata obiettivo | < 10 minuti |
| Esito | check richiesto da branch protection; commento sulla PR con i finding **nuovi** rispetto al branch di destinazione |
| Non fa | full DAST, scansione immagini di terze parti, NVD |

Il confronto con la baseline è ciò che distingue un gate utile da uno inutilizzabile: un repo con
300 finding storici non può bloccare ogni PR.

**Implementato e verificato** (`scripts/baseline.py`, `ids.py`, `gate.py --baseline`):

- la baseline è lo snapshot dei report di una run verde: `./demo.sh baseline bad` scrive
  `reports/baseline/bad.json`, con 18 finding bloccanti in questa PoC (SAST 1, Secrets 1, IaC 1,
  Binary 4, SCA 8, DAST 3);
- gli identificativi sono gli stessi `unique_id_from_tool` che DefectDojo usa per la deduplica:
  verificato che per SAST, Secrets, IaC e Binary gli insiemi attivi in Dojo e quelli della baseline
  coincidono esattamente, e che per SCA la baseline è un sottoinsieme (le 3 CVE Medium restano fuori
  perché non bloccanti);
- `./demo.sh pr bad` = come una pipeline su pull request: scansione con `POC_BASELINE`, gate
  bloccante **solo** sui finding nuovi. Misurato: gate `0`, `new: {}`, `known: 18`, stessa
  pubblicazione di 22 finding, quindi il triage storico resta intatto;
- prova negativa: rimuovendo un identificativo dalla baseline il gate esce `1` e nomina il singolo
  finding nuovo (`CVE-2021-33503: urllib3 1.26.4`);
- baseline più vecchia di `baseline_max_age_days` (30) o illeggibile → exit `2`: una baseline
  stantia nasconde proprio ciò che deve emergere, quindi non è un PASS.

**Baseline presa dal branch di destinazione** (`./demo.sh pr bad dojo`, `POC_BASELINE=dojo`):
invece di uno snapshot su disco, la baseline è lo stato di DefectDojo *all'inizio* della run. È ciò
che accade in una pipeline vera: il branch di destinazione è già pubblicato, quindi la fonte della
verità è Dojo. L'ordine conta — la fotografia va scattata prima del publish, altrimenti il finding
nuovo sarebbe già dentro la baseline e il gate non vedrebbe nulla. Misurato: `new: {}`, `known: 18`,
22 finding noti su 22 attivi.

La regola di triage, verificata sulle API:

| Stato del finding in Dojo | In baseline? | Effetto sulla PR |
|---|---|---|
| aperto | sì | non blocca (è già noto) |
| falso positivo, duplicato, fuori scope, rischio accettato | sì | non blocca: è una decisione umana registrata |
| chiuso come risolto | **no** | se ricompare blocca: è una regressione |
| mai visto | no | blocca |

Prova negativa eseguita: chiuso un alert DAST come "risolto" in Dojo → gate `1` con
`{"DAST": ["10038: Content Security Policy (CSP) Header Not Set"]}`; riaperto come falso positivo →
gate `0`. Il `PATCH` va fatto con `PATCH /api/v2/findings/<id>/` (`POST` parziale risponde
`400 Unable to check for permissions: Attribute 'test' is required`).

Restano da collegare alla CI reale branch protection e `build_id`/commit come metadato del test, e
da separare l'engagement per repo+branch: la meccanica è già quella, cambia solo il filtro con cui
si legge Dojo.

### 3.2 Al merge su main (o al tag) — registrazione e verità corrente

| Aspetto | Scelta |
|---|---|
| Scopo | aggiornare la fotografia ufficiale del repo e dell'artefatto |
| Trigger | push su `main`, tag di release |
| Contenuto | come la PR + build dell'immagine + scansione dell'immagine **costruita** (non del filesystem) + SBOM firmata + upload su DTrack |
| Esito | nessun blocco sul passato; alimenta il reporting e le metriche |
| Nota | è qui che il finding diventa "di produzione": stesso `unique_id_from_tool`, stesso test, stato di triage conservato |

### 3.3 Schedulata — ciò che è lento o che riguarda il tempo, non il codice

| Job | Frequenza | Cosa fa | Perché non in PR |
|---|---|---|---|
| **Refresh DB CVE** | nativo del server (6h); verifica di freschezza a ogni run | mantiene aggiornato l'unico database condiviso | non dipende dal codice |
| **Riscansione periodica** dei repo attivi | nightly o settimanale | stessa pipeline, stesso commit: nuove CVE pubblicate ieri compaiono oggi | il codice non è cambiato ma il mondo sì |
| **Full DAST** | nightly su ambiente di staging | ZAP scan completo e autenticato | 20-60 minuti: incompatibile con la PR |
| **Feeds EPSS/KEV/CWE** | giornaliero / settimanale | arricchimento dei finding | non dipende dal codice |
| **Scansione immagini di terze parti** (base, runtime, dipendenze di sistema) | settimanale | le immagini base invecchiano senza che il repo cambi | lenta e rumorosa |
| **Restore drill** | mensile (o a ogni cambio di versione delle immagini DB) | `./demo.sh backup` + `./demo.sh restore`: ripristino in container usa e getta e confronto con `metadata.json` | è una prova, non un controllo |
| **Rotazione segreti** | trimestrale | `TRIVY_TOKEN`, API key di Dojo/DTrack | procedura con impatto |
| **Upgrade immagini** | mensile, via PR | nuove versioni di Semgrep/Checkov/Trivy/Dojo/DTrack con regressione dei parser | richiede verifica umana |

Il criterio che separa PR da scheduler: **in PR ciò che dipende dal codice e dura poco; in nightly
ciò che dipende dal tempo o è lento**. La riscansione periodica è il pezzo che molti dimenticano:
senza, un repo che non cambia non viene mai più controllato, e le CVE nuove non emergono.

### 3.4 Dove girano: Jenkins, Azure DevOps, GitHub Actions

Il runner è un'immagine: la stessa in tutti e tre. Cambia solo il meccanismo che la lancia e dove
stanno i segreti.

```yaml
# GitHub Actions (esempio)
jobs:
  devsecops:
    runs-on: [self-hosted, linux, devsecops]   # rete privata, no accesso a Internet in uscita
    container:
      image: registry.internal/devsecops-runner@sha256:<digest>
      options: --read-only --tmpfs /tmp --cap-drop ALL
    env:
      TRIVY_SERVER: http://trivy.internal:4954
      TRIVY_TOKEN: ${{ secrets.TRIVY_TOKEN }}     # dal secret store, mai dal repo
    steps:
      - uses: actions/checkout@<sha>
      - run: /opt/poc/scripts/run.sh pr           # exit 0/1/2 propagato al job
```

```groovy
// Jenkinsfile (esempio)
pipeline { agent { kubernetes { yaml = '''
  spec:
    containers:
      - name: devsecops
        image: registry.internal/devsecops-runner@sha256:<digest>
        env:
          - name: TRIVY_SERVER
            value: http://trivy.internal:4954
          - name: TRIVY_TOKEN
            valueFrom: { secretKeyRef: { name: devsecops, key: trivy-token } }
''' } }
  stages { stage('Security gate') { steps { container('devsecops') {
    sh '/opt/poc/scripts/run.sh pr'      // failBuild su exit != 0
  } } } }
}
```

Regole non negoziabili per il runner in produzione: rete privata con egress solo verso
Trivy/DTrack/Dojo e il mirror del registry; nessun volume del host; nessun database CVE locale;
`--read-only` con tmpfs; utente non privilegiato; limiti CPU/RAM; token iniettati dal secret store
della CI, mai nel repo né nei log. In Azure DevOps lo stesso schema si ottiene con un
`container:` job su un pool self-hosted.

---

## 4. Calendario di manutenzione

| Cadenza | Attività | Chi | Evidenza |
|---|---|---|---|
| automatica (6h) | refresh DB CVE sul server | piattaforma | `trivy-db.json` a ogni run |
| giornaliera | feeds EPSS/KEV; riscansione repo attivi; full DAST su staging | scheduler | run verdi/gialle nel report settimanale |
| settimanale | feeds CWE; scansione immagini di terze parti; revisione finding nuovi e SLA | security champion + team | triage registrato in DefectDojo |
| mensile | upgrade immagini strumenti via PR + regressione dei parser; restore drill (`./demo.sh restore`) e verifica capacità disco | platform owner | PR di upgrade; esito restore con confronto conteggi |
| trimestrale | rotazione `TRIVY_TOKEN` e API key; revisione eccezioni e risk acceptance scadute; riesame della policy | security lead | atto di rotazione; policy aggiornata |
| annuale | riesame della copertura (nuovi linguaggi, nuovi repo, nuovi scanner) | security lead | report di copertura |

Cosa **non** è automatizzabile: il triage (è vero positivo? è accettabile?), la risk acceptance con
scadenza e firmatario, la decisione se un finding blocca un rilascio in deroga. La piattaforma deve
rendere questi atti tracciabili e datati, non deciderli.

### Metriche di una run (implementato)

Ogni run scrive `reports/<profilo>/metrics.json` e `reports/metrics/<profilo>.prom`, e aggiunge una
riga a `reports/history.jsonl`. Serie esposte (formato textfile Prometheus: basta un node_exporter
con `--collector.textfile.directory`):

| Serie | Significato | A cosa serve |
|---|---|---|
| `devsecops_gate_exit{profile}` | esito del gate (0/1/2) | distinguere "rosso per policy" da "rosso perché non ho potuto misurare" |
| `devsecops_gate_new_findings` | finding bloccanti non presenti in baseline | è il numero che deve essere 0 per un merge |
| `devsecops_trivy_db_age_hours` | età del DB CVE usato | allarme prima che il gate blocchi per dati vecchi |
| `devsecops_run_duration_ms` / `devsecops_scanner_duration_ms{scanner}` | durata totale e per scanner | capire se il collo di bottiglia è ZAP, Semgrep o il download |
| `devsecops_scanner_ok{scanner}` | esito del singolo scanner | un guasto isolato non deve sembrare un finding |
| `devsecops_findings{tool}` | finding pubblicati per strumento | trend, churn, efficacia delle regole |

Misura reale di questa PoC (2026-12-17): **18,6 s** di strumenti, di cui ZAP **14,1 s**, Checkov
**1,9 s**, Semgrep **1,4 s**, Syft 0,5 s, Trivy client **0,16 s**, Gitleaks 0,03 s; il resto del tempo
di una run è la build dell'immagine con cache.

### Allarmi (implementato)

Le metriche da sole non svegliano nessuno: `scripts/alerts.py` (`./demo.sh alerts`) legge
`reports/history.jsonl` e l'ultimo `metrics.json` e traduce il confronto in un exit code, quindi può
essere l'unico step di un cron o di un job di monitoraggio. Soglie in `config/policy.json` →
`alerts`:

| Regola | Default | Perché |
|---|---|---|
| `gate_error_streak` | 2 run consecutive con exit 2 | un errore ripetuto significa che la piattaforma non sta misurando, non che il codice è pulito |
| `db_age_warn_hours` | 20 | allarme prima che il gate blocchi a 24h, così l'aggiornamento non arriva come sorpresa |
| `duration_factor` | 2× mediana delle 10 run precedenti (minimo 3 campioni) | una run che raddoppia senza motivo è un sintomo (rete, registry, cache) |
| `publish_errors` | ≥ 1 | finding persi per il triage sono un difetto silenzioso |
| `scanner_ok` | qualunque `false` | un guasto isolato non deve sembrare un finding |

Verifica eseguita: con la policy reale → `nessun allarme`, exit `0`; con `db_age_warn_hours` forzato
a 1 → `ALLARME db_age: database CVE vecchio di 6.1h (soglia 1h)`, exit `1`. Le regole di streak,
durata, publish e scanner sono coperte da test unitari (`tests/test_alerts.py`).

### Backup e prova di restore (implementato)

I tre stati che una run non può ricostruire: il triage di DefectDojo, i progetti e le violazioni di
Dependency-Track, la cache CVE di Trivy (ricostruibile, ma costa minuti e banda). `scripts/backup.sh`
(`./demo.sh backup`) produce in `backups/<timestamp UTC>/`:

| File | Contenuto | Verifica |
|---|---|---|
| `dojo.dump` | `pg_dump --format=custom` del database DefectDojo | `pg_restore` in container pulito |
| `dtrack.dump` | idem per Dependency-Track | idem |
| `trivy-db.tar.gz` + `trivy-db.sha256` | volume della cache CVE + digest dell'albero | estrazione e ricalcolo del digest |
| `metadata.json` | conteggi al momento del backup (finding, test, prodotti, utenti, progetti, componenti, vulnerabilità), immagini in uso | è il criterio del confronto |
| `SHA256SUMS` | checksum di ogni artefatto | `sha256sum -c` |

Le credenziali non compaiono mai in `argv`: `pg_dump` gira dentro il container con l'autenticazione
locale. Retention: `POC_BACKUP_KEEP` (default 7). `scripts/restore_drill.sh` (`./demo.sh restore`)
ripristina l'ultimo backup in due PostgreSQL usa e getta, estrae la cache CVE in un volume temporaneo,
confronta ogni conteggio con `metadata.json` e ricalcola il digest: exit `0` solo se tutto coincide,
`1` se i dati differiscono, `2` se il backup è incompleto. In più verifica che i finding ripristinati
abbiano ancora la mitigation: un dump integro ma illeggibile per il triage non è un backup utile.

Misura reale (backup delle 19:11, drill subito dopo): Dojo 31 finding, 12 test, 2 prodotti, 1 utente;
DTrack 2 progetti, 5 componenti, 444.546 vulnerabilità; cache CVE identica per digest
(`587fafd4…`); 24 finding con mitigation nel ripristino. Tutti i confronti `ok`, drill superato,
durata dell'ordine del minuto. I volumi temporanei vengono rimossi anche in caso di errore (`trap`).


---

## 5. Cosa esiste già e cosa manca

**Esiste e funziona oggi** (verificato): gate a tre stati; preflight Trivy; autenticazione del
server Trivy con token (client senza token respinto con `unauthenticated: invalid token`);
controllo di freschezza del DB CVE nel gate; **gate PR con baseline** da file *e* da DefectDojo a
inizio run (blocca solo i finding nuovi; le esclusioni di triage non bloccano; una regressione sì;
baseline stantia o illeggibile = exit 2); **metriche di run** in JSON e formato Prometheus;
**allarmi** su metriche e storico (exit 1 con la regola che ha scattato); **backup verificabile** di
Dojo, DTrack e cache CVE con **prova di restore** che confronta ogni conteggio e il digest;
pubblicazione con remediation/impact/references reali e identità unica su tutti e sei gli strumenti;
SBOM su Dependency-Track; sopravvivenza a `down`/`up`; persistenza del DB CVE; deduplica per
`unique_id_from_tool` verificata end-to-end (un cambio di descrizione e titolo nel report non crea
duplicati e non perde il triage); 36 test unitari.

**Manca** (ordine di importanza): `build_id`/commit nel test DefectDojo e engagement per repo+branch
(la baseline da Dojo oggi legge l'intero prodotto); pipeline CI reali (Jenkins/ADO/GHA) e branch
protection; storage oggetti per gli artefatti; backup schedulati, con retention e copia off-host;
TLS/reverse proxy e SSO; allarmi collegati a un Alertmanager reale (oggi l'esito è un exit code);
pinning per digest di tutte le immagini comprese quelle di DefectDojo; secret manager al posto della
`.env`; scansione autenticata e con scope per ZAP.

---

## 6. Runbook, in breve

| Sintomo | Significato | Azione |
|---|---|---|
| exit **2**, "Trivy unavailable" | server giù o rete chiusa | riavviare il servizio; nessun verdetto, non sbloccare il merge a mano senza rieseguire |
| exit **2**, "Trivy DB scaduto/troppo vecchio" | il DB non si aggiorna da troppo tempo | verificare egress e log del server; `trivy server` riprova da solo; se serve forzare: rimuovere il volume del DB e riavviare |
| exit **2**, "nessun metadato del database CVE" | `GET /version` fallito durante la run | la scansione è avvenuta ma non è dimostrabile: rieseguire |
| exit **2**, publish fallito (es. 502) | Dojo/DTrack non disponibili | il verdetto resta valido ma non è registrato: rieseguire la pubblicazione, non la scansione |
| exit **2**, "baseline non disponibile" o "baseline troppo vecchia" | la modalità PR non ha uno snapshot valido con cui confrontarsi | rigenerare dopo una run verde (`./demo.sh baseline <profilo>`); non rilanciare senza: sarebbe un PASS non dimostrato |
| exit **2**, "baseline da DefectDojo non costruibile" | `POC_BASELINE=dojo` ma Dojo non risponde, `DOJO_API_KEY` manca, oppure il prodotto non ha finding con identità | è un errore operativo, non un finding: verificare Dojo e la key; non degradare a "nessuna baseline" |
| `./demo.sh alerts` esce `1` | una soglia è stata superata: gate 2 ripetuto, DB vecchio, durata anomala, finding non pubblicati o scanner fallito | leggere la riga `ALLARME`: dice quale regola e con quale valore; non è un verdetto sul codice |
| `./demo.sh backup` esce `2` | container DB o volume della cache non raggiungibili | nessun backup parziale viene lasciato come valido: `backups/` contiene solo directory con `SHA256SUMS` completo |
| `./demo.sh restore` esce `1` | il ripristino è riuscito ma i dati non coincidono con il backup | non cancellare il backup: indagare la versione dell'immagine PostgreSQL e il dump; il drill non tocca la piattaforma in esercizio |
| exit **1** solo su finding nuovi in modalità PR | il branch introduce un problema che la baseline non conosce | è il comportamento atteso: correggere, oppure triage esplicito e nuova baseline dopo l'accettazione |
| `metrics.json` assente | la run si è fermata prima di `metrics.py` (build o preflight) | guardare `core-status.json`; le metriche non sono un verdetto |
| exit **1** ripetitivo su finding noto (senza baseline) | falso positivo o rischio accettato non registrato | triage in DefectDojo con nota e scadenza, poi baseline rigenerata: il finding resta tracciato ma non blocca più |
| crescita del numero di finding a ogni run | identità del finding cambiata (upgrade parser, wording) | verificare `unique_id_from_tool` e l'algoritmo di deduplica; è il sintomo classico della regressione `hash_code` |
| `verify_findings.py` trova un finding attivo **senza** mitigation, mentre il payload la contiene | esistono più record con lo stesso `unique_id_from_tool` (creati prima dell'override di deduplica) e il reimport ha riattivato il più vecchio | elencare i finding del test, raggrupparli per `unique_id_from_tool`, eliminare i duplicati e rieseguire la run; il record ricreato porta i campi correnti. Non tornare a `hash_code` |
| Dojo risponde `502` dopo la ricreazione di un container applicativo | `nginx` ha risolto il nome `uwsgi` una sola volta all'avvio e usava l'IP vecchio (`connect() failed ... upstream: uwsgi://172.20.0.5:3031`) | riavviare `nginx`; vale per qualunque ricreazione di `uwsgi`, `celeryworker` o `celerybeat` |
| il testo di un finding in Dojo non riflette il report più recente | comportamento voluto: il reimport non riscrive la descrizione di un finding già noto | l'evidenza corrente è il report in `reports/`, non la descrizione in Dojo |
| run molto lente in PR | ZAP full o monorepo | spostare in nightly, usare scan mirati, misurare per scanner |
