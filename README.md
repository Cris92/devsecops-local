# DevSecOps Local Lab – v2

PoC locale per Linux, senza CI/CD. Due profili reali GOOD/BAD, scanner effimeri, database CVE Trivy persistente, Dependency-Track e DefectDojo OSS reali. Nessun risultato inventato: ogni finding pubblicato nasce da un report reale di uno scanner, e ogni campo di remediation da un dato dello scanner o dalla conoscenza locale documentata in `config/remediation.json`.

## Avvio rapido

Prerequisiti: Linux x86-64, Docker Engine funzionante, Docker Compose >= 2.24.4 (`!override`), Bash, git, curl, Python 3 e accesso Internet al primo avvio. Suggeriti 8 vCPU, 16 GB RAM (meglio 24–32), 40 GB liberi. Porte locali 4954, 8080, 8081, 8082 libere. Non eseguire sul server di produzione. Non usare dati/credenziali reali.

```bash
unzip devsecops-local.zip
cd devsecops-local
./demo.sh up
```

**Su Windows** la PoC gira in WSL2 con Docker Desktop, non in PowerShell: [`docs/windows.md`](docs/windows.md)
ha i comandi in ordine, dal `wsl --install` a `./demo.sh demo` che esce con `0`, più le trappole
tipiche (fine riga CRLF, WSL integration, RAM assegnata alla VM, porte riservate da Hyper-V).

Il comando crea `.env` con segreti casuali, scarica il Compose ufficiale DefectDojo 3.6.1 (git clone), avvia le due piattaforme e Trivy, costruisce l'immagine runner, scarica ZAP e attende gli endpoint. La prima esecuzione richiede download di immagini, wheel e database; successive esecuzioni riutilizzano volumi. La porta 8080 è l'API DTrack, non la UI. Tutte le porte esposte sono su loopback.

Sequenza completa da macchina vuota, misurata il 2026-12-18 su 8 vCPU / 24 GB con cache Docker fredda: `up` 174 s (immagini + clone DefectDojo + migrazioni + download database CVE Trivy), `keys --auto` 12 s, `demo` 51 s (prima scansione, DB CVE appena scaricato), run BAD successiva 32 s.

### Una tantum: API keys

```bash
./demo.sh keys --auto
```

Nessun clic: crea il token DRF dell'utente `admin` di DefectDojo dentro il container (`manage.py shell`), cambia la password DTrack forzata al primo login, crea il team `CI Runner` con `BOM_UPLOAD`, `PROJECT_CREATION_UPLOAD` e `VIEW_PORTFOLIO`, e ne genera la API key. I permessi del team si concedono via SQL perché in Dependency-Track 5.2.1 `PUT /api/v1/team` non li applica (`//todo: set permissions` nel sorgente). Idempotente: se una key esistente funziona, la tiene.

Le API key, la password admin DTrack e la password admin DefectDojo finiscono solo in `.env` (0600, ignorato da Git e dal build Docker) e non vengono mai stampate a video. Recuperabili con `./demo.sh password` quando servono.

Fallback manuale, se preferisci la UI: login DTrack `admin` / `admin` (password in `.env` dopo il primo `keys --auto`) → Access Management → Teams → `CI Runner` → API key; DefectDojo → menu profilo → API Key; poi `./demo.sh keys` per incollarle nei prompt nascosti.

### Demo

```bash
./demo.sh up        # avvia control plane e costruisce il runner
./demo.sh feeds     # sincronizza la cache locale CWE / EPSS / CISA KEV (una tantum o periodica)
./demo.sh good      # atteso: exit 0
./demo.sh bad       # atteso: exit 1, finding pubblicati comunque
./demo.sh demo      # entrambi, exit 0 soltanto se i test di accettazione riescono
./demo.sh baseline bad   # snapshot dei finding noti (reports/baseline/bad.json)
./demo.sh pr bad         # come una PR: gate bloccante solo sui finding nuovi
./demo.sh pr bad dojo    # come una PR vera: baseline = stato attuale di DefectDojo, preso a inizio run
./demo.sh backup         # backup di Dojo, Dependency-Track e cache CVE in backups/<timestamp>/
./demo.sh restore        # prova di restore in container usa e getta, con confronto dei conteggi
./demo.sh alerts         # valuta gli allarmi sulle metriche (exit 1 se qualcosa è da guardare)
python3 scripts/verify_findings.py   # rilegge i finding dalle API: mitigation, impact, references
```

`2` indica errore operativo o di pubblicazione, non una vulnerabilità: un report mancante, uno scanner fallito, un database CVE irraggiungibile o una pubblicazione obbligatoria non riuscita non vengono mai interpretati come assenza di vulnerabilità. La demo BAD non deve essere esposta o eseguita direttamente: il sorgente è solo analizzato e il binario è solo ispezionato. ZAP analizza esclusivamente il server HTTP della fixture su una rete interna senza porte pubblicate. È una scansione passiva con spider, non un penetration test.

## Cosa mostrare

- **Dependency-Track → Projects**: `DevSecOps PoC GOOD` e `DevSecOps PoC BAD`, versione 1.0.0. Nel BAD il componente urllib3 1.26.4 è realmente installato; nel GOOD non ci sono dipendenze Python di terze parti. L'elaborazione SBOM e le CVE di DTrack sono asincrone e possono richiedere tempo al primo popolamento delle fonti. Il gate non attende DTrack.
- **DefectDojo → Products**: GOOD/BAD, engagement `Local demonstration`, test SAST, Secrets, IaC, Binary, SCA e DAST. Reimport sullo stesso test a ogni esecuzione: nessun test nuovo, nessuna duplicazione (verificato: due run BAD consecutivi lasciano invariato il numero di finding).
- **Finding arricchiti**: aprendo un finding si vedono Mitigation, Impact e References valorizzati. Per SCA ci sono CVE, CVSS e vettore, CWE, versione installata e corretta, EPSS e appartenenza a CISA KEV; per SAST la remediation della regola e i riferimenti ufficiali; per il DAST la *Solution* ZAP diventa Mitigation e i *Reference* i riferimenti, con l'identità stabile che il parser nativo non fornisce.
- **`reports/`**: `gate.json` (esito e prove, con `evidence.baseline` in modalità PR), `publish.json` (risposte dei servizi, conteggi per scanner), `metrics.json` (durata per scanner, esito gate, età del DB), `dast.html`/`dast.xml`/`dast.json`, i report originali di ogni scanner e il payload effettivamente inviato (`dojo-*.json`). I report restano evidenze: non equivalgono a una certificazione di assenza vulnerabilità.
- **`./demo.sh status`**: stato servizi e metadati del database CVE (`reports/trivy-db-version.json`).

## Remediation: da dove arrivano i campi

Il problema di partenza era `Mitigation` sempre vuota. La causa non era DefectDojo ma la conversione: il formato generico veniva popolato solo con titolo, severità e descrizione. La soluzione, documentata riga per riga in [`docs/parsers.md`](docs/parsers.md):

| Scanner | Parser | Motivo |
|---|---|---|
| Semgrep CE | Generic arricchito | il parser nativo legge solo l'autofix (`extra.fix`), che per `eval()` non esiste; la regola locale dichiara `remediation`, `impact`, `references` |
| Gitleaks | Generic arricchito | il parser nativo non ha alcun campo di remediation, che qui serve di più (revoca, rotazione, storia Git, secret manager) |
| Checkov | Generic arricchito | sui report reali il nativo produrrebbe Mitigation e References vuote (`benchmarks`/`guideline` assenti); la policy è documentata in `config/remediation.json` |
| Trivy (SCA) | Generic arricchito | stessi campi strutturati del nativo (precedenza CVSS per fonte) più Mitigation con versione corretta e advisory, e arricchimento EPSS/KEV |
| ZAP (DAST) | Generic arricchito | il nativo mappa `solution`→Mitigation ma lascia `unique_id_from_tool` vuoto (misurato 0 su 4): deduplica su `hash_code`, triage perso. Il generico conserva Mitigation e References **e** l'identità usata da gate e baseline |
| ELF analyzer | Generic (scanner custom) | nessun parser nativo; flag e comandi di verifica in `config/remediation.json` |

Regole applicate, per non inventare nulla: se Trivy non riporta `FixedVersion` la Mitigation dice esplicitamente che non esiste una correzione disponibile e rimanda agli advisory; non si sostituisce la versione corretta con la prima release storica; una severità che lo scanner non dichiara è marcata in `severity_justification` come classificazione locale della PoC; le mitigazioni generiche della categoria CWE (MITRE) sono tenute distinte dal dato specifico della vulnerabilità.

## Database pubblici e cache di arricchimento

La scansione **non** effettua una chiamata Internet per finding e **non** scarica alcun database CVE sul runner. `scripts/feeds.py --sync` (esposto da `./demo.sh feeds`) sincronizza in `reports/intel/`:

| File | Fonte | Uso |
|---|---|---|
| `cwe-index.json` (+ `cwe.xml.zip`) | MITRE CWE | nome, descrizione e `Potential_Mitigations` della debolezza |
| `epss.json` | FIRST EPSS | probabilità e percentile di sfruttamento (modello e data registrati) |
| `kev.json` | CISA KEV | sfruttamento noto in ambiente reale, data di inserimento, ransomware |
| `nvd-cves.json` (opzionale, `--nvd`) | NIST NVD API 2.0 | record CVE, con rate limit senza `NVD_API_KEY` |

`scripts/intel.py` legge solo questi file locali: se la cache manca, il finding resta senza EPSS/KEV invece di inventarli. Vedi [`docs/feeds.md`](docs/feeds.md) per fonti, licenze e comportamento in caso di cache assente o obsoleta.

## Trivy remoto, nessun DB sui runner

Il runner Docker nasce con `docker run --rm`. Trivy client analizza il filesystem, invia inventario e metadati al server e riceve il report JSON. Il DB CVE resta nel volume `trivy-db`, scaricato e aggiornato automaticamente dal server. Non viene montato né scaricato sul runner. Non viene usato Grype. SAST, secret scanning e IaC sono locali; Syft genera la SBOM dell'artefatto. Server e client usano lo stesso tag Trivy 0.77.0.

Per provare il comando equivalente al runner (dopo `./demo.sh bad`):

```bash
set -a; source .env; set +a
docker run --rm --network devsecops-local-net \
  -e TRIVY_TOKEN -v "$PWD/reports/bad/artifact:/artifact:ro" \
  ghcr.io/aquasecurity/trivy:0.77.0 fs \
  --server http://trivy:4954 --scanners vuln /artifact
curl -fsS http://localhost:4954/version
```

Se Trivy Server non è raggiungibile la demo si ferma con errore operativo **2** prima di scansionare, senza produrre un PASS; se il server cade durante la scansione, `core.py` registra l'errore e il gate esce **2**.

I due database PostgreSQL sono separati dai dati Trivy. DTrack usa le proprie fonti di vulnerabilità; facoltativamente si può configurare l'analyzer Trivy in Administration → Analyzers → Trivy (URL `http://trivy:4954`, token da `.env`). Non è necessario per il gate o per la pubblicazione.

## Gestione

```bash
./demo.sh status
./demo.sh logs
./demo.sh password
./demo.sh down    # ferma i servizi, NON cancella i volumi
./demo.sh up      # riavvia mantenendo DB, finding e cache
```

Se Docker Compose non supporta `!override`, aggiornalo prima di avviare: evita di pubblicare accidentalmente le porte Dojo su tutta la rete. Non usare `down -v` salvo reset intenzionale. `config/` e `scripts/` sono dentro l'immagine runner: `scripts/run.sh` ricostruisce l'immagine a ogni esecuzione (con cache) così una modifica alla configurazione non resta silenziosamente inutilizzata. Se manca la CVE attesa, controllare `reports/bad/sca.json`, `sca.log` e i log Trivy. Se DTrack rifiuta la BOM, verificare permessi e risposta in `publish.json`. Se Dojo rifiuta un report, verificare le risposte HTTP e la versione del parser. Se `uwsgi`, `celeryworker` o `celerybeat` vengono ricreati a mano, riavviare anche `nginx`: risolve il nome `uwsgi` solo all'avvio e altrimenti risponde `502` con l'IP vecchio. Il ciclo completo di esercizio (run, cadenze, pipeline PR e schedulate, calendario, runbook) è in [`docs/operations.md`](docs/operations.md).

## Configurazioni manuali: come restano verificabili

Tre cose diverse invecchiano con tre meccanismi diversi, e vanno tenute separate:

| Cosa invecchia | Qui | Fonte di verità | Come si verifica |
|---|---|---|---|
| il binario dello scanner | semgrep 1.189.0, checkov 3.2.466, gitleaks v8.30.1, syft v1.57.2, trivy 0.77.0 | PyPI e GitHub releases | pin in `Dockerfile`/`scripts/run.sh` + `./demo.sh doctor --online` |
| le regole scritte a mano | `config/semgrep.yml`, `config/gitleaks.toml`, `config/policy.json` | **questo repository** (review + `config/manifest.json`) | sha256 nel manifest, self-test delle regole, fixture golden |
| i dati | Trivy DB; le regole di ZAP (vivono nell'immagine) | Trivy Server / immagine ZAP | `trivy_db_max_age_hours` in `config/policy.json`, `./demo.sh alerts` |

Per Trivy l'aggiornamento è un problema risolto a monte: il DB lo porta il server, la policy si limita a
rifiutare un DB più vecchio di N ore. Per le regole scritte a mano non esiste un "DB da scaricare":
la fonte di verità è il file versionato, e l'unica domanda sensata non è "è aggiornato?" ma
"sta ancora facendo quello che dice?". `./demo.sh doctor` risponde a quella domanda:

```bash
./demo.sh doctor              # pin + integrità config + efficacia regole (~15 s)
./demo.sh doctor --online     # in più: quanto sono indietro i pin rispetto all'upstream
./demo.sh doctor --update     # ri-benedice manifest e attese dopo una modifica voluta
./demo.sh doctor --json       # output per la CI
```

1. **Pin** — confronta il pin dichiarato (Dockerfile, `compose.yaml`, `scripts/run.sh`) con la versione
   realmente installata nell'immagine runner. Un disallineamento significa che il demo non gira con la
   versione che credi. I tag mobili (`stable`, `latest`) sono segnalati come avvisi: ZAP oggi è pinnato
   a `stable`, quindi due esecuzioni a distanza di una settimana possono usare immagini diverse.
2. **Integrità** — `config/manifest.json` contiene lo sha256 di ogni file in `config/`. Una modifica
   fatta a mano senza `--update` fa fallire il check: è il modo per accorgersi che il comportamento del
   demo è cambiato per una ragione che nessuno ha revisionato.
3. **Efficacia** — esegue i tre scanner sui fixture e confronta con `config/expected-findings.json`:
   una regola che smette di scattare, o che scatta sui fixture "good", fa fallire il check. In più ogni
   regola Semgrep ha un self-test in `fixtures/rules/semgrep/<rule-id>.py`: la regola deve scattare su
   quel file, altrimenti è codice morto.

### Aggiungere o cambiare una regola

1. Scrivi la regola in `config/semgrep.yml`.
2. Aggiungi `fixtures/rules/semgrep/<rule-id>.py` con il caso che deve colpire.
3. `./demo.sh doctor` → fallisce finché l'attesa non è registrata.
4. `./demo.sh doctor --update` e rivedi il diff di `config/manifest.json` e `config/expected-findings.json`.
5. Committa regola + self-test + manifest + attese insieme: sono un blocco unico.

### Aggiornare uno scanner

La finestra di aggiornamento è mensile e vale per tutti gli strumenti insieme, non per uno alla volta:

```bash
./demo.sh doctor --online           # cosa è uscito
# cambia il pin nel Dockerfile o in scripts/run.sh
./demo.sh demo                      # rebuild + scansione + upload
./demo.sh doctor                    # le attese valgono ancora?
```

Se un bump cambia i finding attesi (nuovi check, check rimossi, regole rinominate), `doctor` lo dice
prima che il baseline si rompa: aggiorna le attese con `--update` nello stesso commit del pin, e annota
nel CHANGELOG quali finding sono comparsi o spariti. Per i salti di major (per esempio checkov 3.4 ha
rinominato diversi `CKV_*`) rigenera il baseline e riesamina il diff con `./demo.sh pr`.

### Regole di terze parti invece che scritte a mano

Le regole scritte a mano coprono solo ciò a cui hai pensato. Se vuoi copertura più ampia senza
inventarti un catalogo, Semgrep Registry (`p/ci`, `p/secrets`, `p/python`) è la fonte esterna che
manca: è curata a monte e versionata in `semgrep/semgrep-rules`. Va però trattata come un dipendenza,
non come un servizio always-on:

- snapshot nel repository (`semgrep --config p/python --json` → vendorizzato in `config/`), così la
  scansione non cambia comportamento fra due run senza un commit;
- prima di promuoverlo, eseguilo in shadow sui fixture e su un repo reale e confronta i finding con il
  ruleset attuale: è l'unico modo per vedere il rumore prima che finisca nel baseline;
- aggiorna lo snapshot nella stessa finestra mensile degli altri pin.

## Dove gira il DAST

Il DAST non è uno scanner di codice: ha bisogno di un'applicazione **in esecuzione e raggiungibile**.
Il primo momento in cui il codice è un'applicazione è il deploy di un ambiente inferiore, quindi è lì
che va agganciato — non al build, non alla review del codice.

Il modello di questo repo è già quello: ambiente effimero per ogni run, rete `--internal`, nessuna
porta pubblicata sull'host, attesa di readiness prima di partire, teardown alla fine. L'attesa conta:

```bash
# scripts/run.sh — 20 tentativi, 1 s l'uno: scansionare un'app che non ha finito il boot
# produce zero URL e un report "pulito" che è solo un falso negativo.
for i in {1..20}; do
  docker exec "$web" python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/',timeout=2)" && break
  sleep 1
done
```

Tre punti di aggancio, in ordine di valore:

| Dove | Quando | Gate | Costo |
|---|---|---|---|
| preview per MR / review app | a ogni push sulla PR, ambiente effimero | blocca il merge su alert Medium+ | 15 s con il piano attuale |
| staging dopo il deploy | a ogni deploy dell'ambiente | blocca la promozione a prod | minuti, se aggiungi `activeScan` |
| produzione | dopo il deploy | **solo passivo** (header, cookie, info leak) | secondi |

Su produzione un active scan non si lancia: manda payload che scrivono, cancella e corrompono dati
reali. Il passivo lì è legittimo perché è sola lettura.

Cosa cambia da un ambiente all'altro è **una sola cosa**, l'URL: il piano resta `config/zap.yaml`, e
`scripts/run.sh` lo riscrive sostituendo `http://target:8080`. Per gli stessi motivi il gate non
deduce il target dal report, lo **dichiara**:

```bash
POC_DAST_EXPECT_HOST=review-12.staging.example.com python3 scripts/gate.py reports/review config/policy.json
POC_GATE_ONLY=dast python3 scripts/gate.py reports/review config/policy.json   # solo i report del DAST
```

Senza `POC_DAST_EXPECT_HOST` il default resta `target:8080` (il demo). Se la variabile d'ambiente
puntasse all'host sbagliato — il caso classico: `DAST_TARGET_URL` non impostata e il piano che
ricade su un host di produzione — il gate esce con 2 e la pipeline si ferma, invece di certificare
"pulito" un host che non è quello dell'ambiente.

Frammenti pronti per l'applicazione, con deploy → ZAP → gate e le regole che limitano l'esecuzione ai
branch non-main: `ci/dast.gitlab-ci.yml` e `ci/dast.github.yml`.

Due cose che rompono il DAST in pipeline più spesso della configurazione di ZAP:

- **autenticazione**: senza login lo spider vede solo la pagina di accesso e il report è "pulito" per
  costruzione. Serve un utente di test dedicato per ambiente (credenziali da CI secret, mai nel piano)
  e, se l'ambiente inferiore è dietro SSO, un provider di test o un bypass esplicito;
- **dati non deterministici**: se l'ambiente si riempie di dati diversi a ogni deploy, gli stessi
  finding cambiano titolo/URL e DefectDojo li tratta come nuovi. Un seed fisso per ambiente rende i
  finding confrontabili fra run.

## Struttura

```text
devsecops-local/
├── ci/                         # frammenti DAST per GitLab CI e GitHub Actions
├── demo.sh                     # entrypoint: up|keys|feeds|good|bad|demo|baseline|pr|backup|restore|alerts|doctor|status|logs|down
├── compose.yaml                # Trivy, Dependency-Track, PostgreSQL, rete e volumi
├── Dockerfile                  # scanner effimeri del runner (senza Grype)
├── platform/dojo.override.yaml # porte locali; Compose upstream in .local/dojo
├── config/
│   ├── semgrep.yml             # regole SAST con remediation, impact, references, OWASP
│   ├── gitleaks.toml
│   ├── policy.json             # security policy del gate
│   ├── zap.yaml                # piano ZAP: report XML, JSON e HTML
│   ├── remediation.json        # conoscenza locale: secrets, CKV_DOCKER_2, hardening ELF
│   ├── manifest.json           # sha256 dei file config/ (drift detection)
│   └── expected-findings.json  # attese golden per fixture bad/good
├── scripts/
│   ├── run.sh                  # orchestrazione: rete effimera, scanner, ZAP, gate, publish
│   ├── core.py                 # esecuzione scanner nel runner
│   ├── gate.py                 # verifica policy: exit 0/1/2, con --baseline solo finding nuovi
│   ├── ids.py                  # identità stabile del finding (stessa unique_id_from_tool di Dojo)
│   ├── baseline.py             # snapshot dei finding noti e diff per il gate PR
│   ├── metrics.py              # metriche di run: JSON, textfile Prometheus, history.jsonl
│   ├── alerts.py               # allarmi su history.jsonl e metrics.json (exit 0/1/2)
│   ├── doctor.py               # pin, integrità config, efficacia regole (--online, --update)
│   ├── backup.sh               # backup verificabile di Dojo, DTrack e cache CVE
│   ├── restore_drill.sh        # restore in container usa e getta + confronto conteggi
│   ├── publish.py              # conversione arricchita + import DefectDojo + BOM DTrack
│   ├── intel.py                # lettura offline della cache CWE/EPSS/KEV/NVD
│   ├── binary.py               # ELF analyzer (readelf)
│   ├── build-binary.sh         # compilazione fixture GOOD/BAD
│   ├── feeds.py                # sincronizzazione e verifica dei feed pubblici
│   ├── verify_demo.py          # esiti attesi della modalità demo
│   └── verify_findings.py      # rilettura dei finding dalle API (mitigation/impact/references)
├── fixtures/                   # good, bad, binary, web
├── reports/                    # good/, bad/, intel/ (cache), demo-result.json
├── backups/                    # backup datati con SHA256SUMS e metadata.json (fuori da Git)
├── tests/                      # gate, publish, baseline, alerts (39 test)
└── docs/
    ├── feeds.md                # fonti pubbliche e persistenza
    ├── parsers.md              # perché ogni scanner usa quel parser
    ├── acceptance.md           # matrice dei controlli e risultati reali
    ├── windows.md              # PoC su Windows: WSL2 + Docker Desktop, passo per passo
    └── local-validation.txt    # log delle validazioni
```

## Limiti e validazione

Stato reale al 2026-12-17, in questo ambiente: `./demo.sh demo` eseguito con Docker, gate GOOD `0` e BAD `1`, 22 finding sul profilo BAD **tutti con `unique_id_from_tool`** e con mitigation, impact e references valorizzati, DAST incluso, due run BAD consecutive senza nuove duplicazioni, Trivy Server fermato durante la scansione → gate `2` e nessuna pubblicazione, piattaforma riavviata senza perdita di finding, SBOM e database CVE, **gate PR con baseline** da file (18 finding noti, `new: {}`, un finding nuovo o una baseline manomessa → `1`, baseline stantia → `2`), **gate PR con baseline presa da DefectDojo a inizio run** (`new: {}` con 22 noti; un finding chiuso come risolto → `1`; uno chiuso come falso positivo → `0`), **backup e prova di restore** con confronto riga per riga (Dojo 31 finding, DTrack 2 progetti / 444.546 vulnerabilità, cache CVE identica per digest), metriche di run in JSON e formato Prometheus con allarmi valutabili, 39 test unitari. Il gate rifiuta un PASS se il database CVE è scaduto o non verificabile; il client Trivy senza token viene respinto dal server (`unauthenticated: invalid token`). Dettaglio in [`docs/acceptance.md`](docs/acceptance.md); esercizio e manutenzione (cosa succede in una run, cadenza del DB, pipeline PR e schedulate, calendario) in [`docs/operations.md`](docs/operations.md).

Limiti noti: la baseline da DefectDojo è presa dall'intero prodotto e non ancora da un engagement per repo+branch, e il backup non è schedulato né copiato fuori host; il gate resta volutamente statico sulle fixture; ZAP gira su tag `stable` non verificato per digest; il repository non è sotto Git. Prima dell'uso aziendale: pin e verifica dei digest, TLS, segregazione dei runner e della cache, autenticazione a privilegi minimi, SSO, backup schedulati con retention e copia off-host, allarmi collegati a un Alertmanager reale, regole SAST estese, scanner PE/firmware, policy e retention. Trivy server con token condiviso è destinato solo a client fidati e non garantisce isolamento tra tenant. Nessun costo di licenza commerciale previsto per questi componenti OSS; risorse e connettività restano a carico dell'utilizzatore.
