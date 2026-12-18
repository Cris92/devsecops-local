# Changelog

## 2.7 — 2026-12-18

Domanda a cui risponde: dove va agganciato il DAST, e come si parametrizza per ambiente.

### Aggiunto

- `ci/dast.gitlab-ci.yml` e `ci/dast.github.yml` — frammenti deploy → ZAP → gate per il repo
  dell'applicazione, con `DAST_TARGET_URL` come unico contratto fra deploy e scansione, il piano
  `config/zap.yaml` riscritto via `sed` (una sola fonte di verità), esecuzione limitata ai branch
  non-main e gate che blocca il merge, non la produzione.
- `POC_DAST_EXPECT_HOST` — l'host atteso dal DAST non è più cablato a `target:8080` ma dichiarato
  (lista separata da virgole). Un report prodotto su un host diverso è exit 2, non un pass silenzioso:
  è la guardia contro la variabile URL che punta da un'altra parte.
- `POC_GATE_ONLY` — il gate può verificare un sottoinsieme di controlli (`POC_GATE_ONLY=dast`), così un
  job che riceve solo i report del DAST non fallisce per i file degli altri stage. Il valore ignoto è
  un errore, non un default permissivo.
- README §"Dove gira il DAST" — i tre punti di aggancio (preview per MR, staging, produzione passiva),
  perché scansionare prima del boot produce falsi "pulito", e le due cause tipiche di DAST inutile in
  pipeline: autenticazione assente e dati non deterministici.

### Verificato

- Simulato il percorso di pipeline senza CI: target servito con alias `review-1.staging.local`,
  piano riscritto, ZAP eseguito (4 alert) e gate → exit 1 con host dichiarato, exit 2 senza: la
  guardia e il blocco funzionano insieme.
- 39 test unitari verdi (`python3 -m unittest discover -s tests`), inclusi override dell'host,
  `POC_GATE_ONLY` e rifiuto di un valore sconosciuto.

## 2.6 — 2026-12-18

Obiettivo: rispondere alla domanda "come so che le configurazioni scritte a mano sono ancora giuste?",
che Trivy non pone perché il suo DB arriva dal server ma Semgrep, Gitleaks e Checkov sì.

### Aggiunto

- `scripts/doctor.py` + `./demo.sh doctor` — tre verifiche: **pin** (pin dichiarato vs versione
  installata nell'immagine, tag mobili segnalati), **integrità** (sha256 di `config/*` contro
  `config/manifest.json`), **efficacia** (semgrep/gitleaks/checkov sui fixture contro
  `config/expected-findings.json`, più un self-test per ogni regola Semgrep che deve scattare su
  `fixtures/rules/semgrep/<rule-id>.py`). `--online` confronta i pin con PyPI e le release GitHub,
  `--update` ri-benedice manifest e attese, `--json` per la CI. Exit 1 solo su regressioni reali:
  i tag mobili sono avvisi non bloccanti.
- `fixtures/rules/semgrep/` — un caso per regola; ha fatto emergere che `poc-python-shell` non era
  esercitata da nessun fixture del demo (ora la regola è verificata, senza toccare i fixture scansionati).
- README §"Configurazioni manuali" — le tre classi di obsolescenza (binario, regole, dati), la
  procedura di bump mensile, come aggiungere una regola, e come trattare i ruleset del registry
  Semgrep come dipendenza vendorizzata invece che come servizio always-on.

## 2.5 — 2026-12-18

Obiettivo: poter installare tutto **da zero su una macchina nuova** — il computer di lavoro — senza
passi manuali non documentati e sapendo in anticipo cosa ci si deve aspettare in quei minuti.

### Aggiunto

- `scripts/bootstrap_keys.py` + `./demo.sh keys --auto` — crea le API key che prima si copiavano a
  mano dalla UI: token DRF di DefectDojo (`manage.py shell` nel container) e API key di
  Dependency-Track. Il team `CI Runner` nasce con `BOM_UPLOAD`, `PROJECT_CREATION_UPLOAD` e
  `VIEW_PORTFOLIO`; il cambio password forzato al primo login è gestito dallo script. Idempotente.
- `docs/operations.md` §0 — sequenza di prima installazione con tempi misurati, segnali di successo
  per ogni fase e i tre comportamenti dell'API Dependency-Track 5.2.1 che rompono gli script scritti
  a naso (solo form-urlencoded, `FORCE_PASSWORD_CHANGE` con campo `password`, permessi di team non
  impostabili via API).
- README — quickstart in tre comandi con i tempi reali; il percorso manuale resta come fallback.

### Corretto

- `scripts/verify_findings.py` — i progetti Dependency-Track venivano cercati con `?name=DevSecOps PoC`,
  che filtra per uguaglianza esatta: la verifica non vedeva nessun progetto. Ora chiede la portfolio
  e filtra sul prefisso. Con `VIEW_PORTFOLIO` disponibile, la SBOM è verificata via API e non più
  delegata alla UI.
- `./demo.sh up` non stampa più la password admin di DefectDojo a video: la salva in `.env`
  (`DOJO_ADMIN_PASSWORD`), visibile solo con `./demo.sh password`.
- `./demo.sh password` legge `.env` invece dei log del container.
- Permessi di esecuzione su `scripts/*.sh` e `scripts/*.py` (lo script di restore falliva con
  `Permission denied` su una copia non versionata).

### Misurato (macchina pulita, 8 vCPU / 24 GB, cache Docker fredda)

| Fase | Tempo | Esito |
|---|---|---|
| `./demo.sh up` | 174 s | Trivy, DTrack, DefectDojo, runner pronti |
| `./demo.sh keys --auto` | 12 s | 2 key, 1 password admin DTrack, 1 team |
| `./demo.sh demo` | 51 s | `passed: true` (good 0, bad 1) |
| `./demo.sh bad` (a caldo) | 32 s | gate 1 come atteso |
| `./demo.sh pr bad dojo` | 20 s | gate 0, 18 finding noti |
| `./scripts/restore_drill.sh` | 60 s | conteggi identici, 23 finding con mitigation |
| `unittest` | — | 36 test OK |

Test: 36 invariati.

## 2.4 — 2026-12-17

Obiettivo: chiudere i tre buchi che separavano la PoC da un esercizio reale — identità del DAST,
baseline presa dalla piattaforma invece che da un file, backup con prova di restore — e dare alle
metriche un allarme eseguibile.

### Cambiato

- `scripts/publish.py` — il DAST passa dal parser nativo `ZAP Scan` al **Generic Findings Import**
  alimentato da `dast.json`. Motivo misurato: il parser nativo di DefectDojo 3.6.1 non popola
  `unique_id_from_tool` (0 su 4 finding), quindi la deduplica ricade su `hash_code` e il triage si
  perde quando cambia il testo di un alert. Il generico conserva `solution`→Mitigation e
  `reference`→References e porta l'identità di gate e baseline. Rimossa la costante `DAST_SCAN_TYPE`.
- `scripts/verify_findings.py` — la regola "senza Impact è un gap" vale ora per test (`DAST`), non per
  nome di parser: il report ZAP non ha un campo di impatto e non va inventato.
- Test: 24 → 36.

### Aggiunto

- `scripts/baseline.py dojo "<prodotto>" <profilo>` — baseline presa dallo stato di DefectDojo
  **prima** della pubblicazione. Regola di triage in `baseline_keeps()`: un finding aperto, falso
  positivo, duplicato, fuori scope o a rischio accettato resta in baseline e non blocca; un finding
  chiuso come risolto non ci resta, così una regressione blocca. `POC_BASELINE=dojo` in
  `scripts/run.sh`, `./demo.sh pr <profilo> dojo`.
- `scripts/backup.sh` — `pg_dump --format=custom` di DefectDojo e Dependency-Track dentro i
  container (nessuna credenziale in `argv`), archivio della cache CVE con digest dell'albero,
  `metadata.json` con i conteggi, `SHA256SUMS`, retention `POC_BACKUP_KEEP` (default 7).
- `scripts/restore_drill.sh` — ripristino in PostgreSQL usa e getta con `PGDATA` esplicito, confronto
  di ogni conteggio con `metadata.json`, ricalcolo del digest della cache, verifica che i finding
  ripristinati abbiano la mitigation; exit 0/1/2, pulizia via `trap`.
- `scripts/alerts.py` — allarmi su `reports/history.jsonl` e `metrics.json`, soglie in
  `config/policy.json` → `alerts`: `gate_error_streak`, `db_age_warn_hours`, `duration_factor`,
  `publish_errors`, `scanner_ok`; exit 0/1/2.
- `demo.sh backup|restore|alerts`; `tests/test_alerts.py` (8 test) e 4 test sulla regola di triage.

### Verificato

- DAST pubblicato dal payload generico: 4 finding su 4 con mitigation, 4 su 4 con
  `unique_id_from_tool`; i 22 finding attivi del profilo BAD hanno tutti l'identità.
- Baseline da Dojo: `new: {}`, `known: 18`, 22 noti. Finding DAST chiuso come risolto → gate `1` con
  `{"DAST": ["10038: Content Security Policy (CSP) Header Not Set"]}`; riaperto come falso positivo
  → gate `0`.
- Backup delle 19:11: Dojo 31 finding / 12 test / 2 prodotti / 1 utente, DTrack 2 progetti /
  5 componenti / 444.546 vulnerabilità, cache CVE 3 file; prova di restore: tutti i confronti `ok`,
  digest identico (`587fafd4…`), 24 finding con mitigation nel ripristino.
- Allarmi: `nessun allarme` con la policy reale (exit 0); con `db_age_warn_hours: 1` →
  `ALLARME db_age: database CVE vecchio di 6.1h (soglia 1h)`, exit 1.
- `python3 -m unittest discover -s tests` → `Ran 36 tests`, `OK`.

### Corretto

- Undici record duplicati in DefectDojo (SAST 3, Binary 2 per controllo) creati prima che la
  deduplica passasse a `unique_id_from_tool`: al reimport Dojo ha riattivato il più vecchio, quello
  privo di mitigation, e `verify_findings.py` è passato a `1`. Duplicati eliminati con l'API, finding
  ricreati dal payload corrente, verifica tornata `0`. Procedura annotata nel runbook.

### Limiti noti

- La baseline da Dojo legge l'intero prodotto: manca l'engagement per repo+branch e `build_id`/commit
  nel test.
- Backup non schedulato, senza copia off-host né cifratura; il drill è manuale.

## 2.3 — 2026-12-17

Obiettivo: rendere il gate utilizzabile su un repository reale (blocca solo ciò che il branch
introduce) e dare all'esercizio le metriche che servono a governarlo.

### Aggiunto

- `scripts/ids.py` — identità stabile del finding: replica esattamente le tuple usate da
  `publish.py`, quindi produce gli stessi `unique_id_from_tool` che DefectDojo usa per la deduplica.
- `scripts/baseline.py` — `snapshot` dei finding bloccanti di una run e `diff` contro una run
  precedente; CLI con exit 0 (nessun nuovo), 1 (nuovi), 2 (baseline assente o illeggibile).
- `scripts/gate.py` — opzione `--baseline <file>`: blocca solo i finding non presenti nella baseline,
  riporta `evidence.baseline` con nuovi e noti; `baseline_max_age_days` in `config/policy.json` (30
  giorni) e baseline mancante/illeggibile/stantia = **exit 2**.
- `scripts/metrics.py` — `reports/<profilo>/metrics.json`, `reports/metrics/<profilo>.prom` (textfile
  Prometheus) e una riga in `reports/history.jsonl`: durata per scanner, esito gate, età del DB CVE,
  finding pubblicati.
- `scripts/core.py` — durata `ms` per ogni scanner in `core-status.json`; `scripts/run.sh` misura il
  DAST e passa `POC_BASELINE` al gate.
- `demo.sh baseline <profilo>` e `demo.sh pr <profilo>`: snapshot dei finding noti e run in modalità
  pull request.
- `tests/test_baseline.py` — 8 test, fra cui l'equivalenza fra identità pubblicata su Dojo e identità
  calcolata dalla baseline per tutti gli strumenti.

### Verificato

- Baseline BAD: 18 finding bloccanti (SAST 1, Secrets 1, IaC 1, Binary 4, SCA 8, DAST 3).
- Confronto via API con DefectDojo: per SAST, Secrets, IaC e Binary gli insiemi `unique_id_from_tool`
  attivi coincidono; per SCA la baseline è un sottoinsieme (restano fuori 3 CVE Medium, non
  bloccanti).
- `./demo.sh pr bad`: gate `0`, `new: {}`, `known: 18`, 22 finding pubblicati come prima.
- Baseline manomessa (un identificativo rimosso): gate `1` con `new: {'SCA': ['CVE-2021-33503:
  urllib3 1.26.4']}`.
- Metriche: 18,6 s di strumenti (ZAP 14,1 s, Checkov 1,9 s, Semgrep 1,4 s, Syft 0,5 s, Trivy 0,16 s),
  gate 0, DB 22,77 h.
- `python3 -m unittest discover -s tests` → `Ran 24 tests`, `OK`.

### Limiti noti

- Il parser nativo `ZAP Scan` non popola `unique_id_from_tool` (verificato: 0 su 4 finding): il DAST
  resta deduplicato per `hash_code` in DefectDojo, mentre la baseline usa `ids.dast`.
- La baseline è uno snapshot dei report, non ancora il calcolo dal branch di destinazione.

## 2.2 — 2026-12-17

Obiettivo: rendere il gate non aggirabile dal silenzio (DB CVE fermo) e dal churn dei finding
(identità instabile), e documentare l'esercizio della piattaforma.

### Aggiunto

- `scripts/gate.py` — `db_freshness()`: legge `VulnerabilityDB.UpdatedAt`/`NextUpdate` dal metadato
  registrato dal runner; esce **2** se `NextUpdate` è superato ("Trivy DB scaduto"), se l'età supera
  `trivy_db_max_age_hours` ("troppo vecchio") o se il metadato manca. L'esito finisce in
  `gate.json` → `evidence.trivy_db`.
- `config/policy.json` — `trivy_db_max_age_hours: 24`.
- `platform/dojo.override.yaml` — `DD_DEDUPLICATION_ALGORITHM_PER_PARSER` con
  `unique_id_from_tool` per `Generic Findings Import`, applicato a `uwsgi`, `celeryworker` e
  `celerybeat` (la deduplica gira anche in background).
- `docs/operations.md` — esercizio della piattaforma: anatomia di una run con i tre stati del gate,
  chi aggiorna ogni dato e ogni quanto, pipeline PR / merge / schedulate, calendario di manutenzione,
  esempi di job per GitHub Actions e Jenkins, runbook dei guasti.
- `tests/test_gate.py` — `test_stale_db_blocks_pass`, `test_old_db_blocks_pass`,
  `test_missing_db_metadata_blocks_pass` (helper `db_stamp`).

### Modificato

- `scripts/core.py` — a fine scansione il runner interroga `GET ${TRIVY_SERVER}/version` e scrive
  `reports/<profilo>/trivy-db.json`: i metadati sono quelli del DB **usato** dalla run, non una copia
  statica. Un errore di fetch finisce in `core-status.json` come `db_metadata`.
- `docs/acceptance.md` — nuova sezione con i tre controlli verificati, test aggiornati a 16, elenco
  aggiornato di ciò che resta non verificato (baseline PR, restore).
- `HANDOFF.md`, `docs/local-validation.txt` — stato aggiornato (16 test).

### Corretto

- Precedente affermazione errata: il Trivy Server **non** era privo di autenticazione. Il server e il
  client leggono `TRIVY_TOKEN` dall'ambiente; senza token o con token errato il client riceve
  `twirp error unauthenticated: invalid token`, con il token corretto la scansione restituisce gli 11
  CVE. Resta da fare l'hardening (TLS, token per consumatore, rotazione, secret manager).
- `nginx` dopo la ricreazione di `uwsgi`: continuava a usare l'IP risolto all'avvio e rispondeva 502
  (`upstream: uwsgi://172.20.0.5:3031` contro l'IP reale `172.20.0.3`). Va riavviato dopo ogni
  ricreazione del container applicativo.

### Verificato

- Deduplica: falso positivo su un finding, poi report riscritto cambiando descrizione e titolo di
  tutte le 11 vulnerabilità, quindi reimport → 11 finding prima e dopo, `nuovi=[]`, `chiusi=[]`,
  `unique_id_from_tool` invariato, `false_p` conservato, payload aggiornato 11/11. DefectDojo non
  riscrive la descrizione di un finding già noto (0/11): il testo resta quello della prima scoperta.
- Demo end-to-end: GOOD `exit 0`, BAD `exit 1`, `{"passed": true}`; 16 test unitari verdi.

### Note di migrazione

- La riga di `2.1` sulle note di migrazione vale per l'algoritmo `hash_code`. Con
  `unique_id_from_tool` attivo, i finding esistenti mantengono identità e triage anche quando cambia
  la descrizione.

## 2.1 — 2026-12-16

Obiettivo: chiudere il problema «Mitigation sempre vuota» senza reinstallare la piattaforma e senza inventare dati, e dimostrare che la PoC fornisce indicazioni di remediation reali.

### Aggiunto

- `config/remediation.json` — conoscenza locale, tracciabile alla documentazione del produttore, per i controlli che nel report dello scanner non hanno un campo di remediation: procedura per i segreti (revoca, rotazione, storia Git, secret manager), `CKV_DOCKER_2` (HEALTHCHECK con comando di verifica), hardening ELF (`canary`, `pie`, `nx`, `full_relro`) con flag di compilazione, impatto e comando `readelf` di verifica.
- `scripts/intel.py` — lettura **offline** della cache `reports/intel/` (CWE, EPSS, CISA KEV, NVD). Nessuna chiamata Internet durante la scansione, nessun valore stimato: se il dato manca resta mancante.
- `scripts/feeds.py --sync` e comando `./demo.sh feeds` — sincronizza la cache per tutte le CVE presenti nei report: catalogo MITRE CWE con `Potential_Mitigations`, punteggi FIRST EPSS con modello e data, catalogo CISA KEV, record NVD opzionali (`--nvd`).
- `scripts/verify_findings.py` — rilegge i finding dalle API di DefectDojo e i progetti da Dependency-Track, per test e per prodotto, e fallisce se un finding attivo non ha `mitigation`, `impact` o `references`. È la verifica indipendente dal payload inviato.
- `docs/parsers.md` — perché ogni scanner usa il parser nativo o il formato generico, con i riferimenti ai sorgenti della versione installata.
- `docs/acceptance.md` — matrice dei controlli e risultati reali dei test di accettazione.
- `HANDOFF.md` — stato finale, decisioni architetturali, prossimi passi.

### Modificato

- `scripts/publish.py` — riscritto. Ogni scanner popola ora `title`, `description`, `severity`, `mitigation`, `impact`, `references`, `cwe`/`cwes`, `vulnerability_ids`, `cvssv3`/`cvssv3_score` (o v4), `epss_score`/`epss_percentile`, `known_exploited`/`kev_date`/`ransomware_used`, `component_name`, `component_version`, `fix_version`, `fix_available`, `file_path`, `line`, `vuln_id_from_tool`, `unique_id_from_tool`, `severity_justification`, `tags`. I nomi sono quelli accettati dal parser `Generic Findings Import` 3.6.1 (un campo sconosciuto fa fallire l'import con 400). Il DAST passa al parser **nativo `ZAP Scan`** sull'XML; il formato generico per ZAP resta solo come fallback se l'XML manca. Un errore su uno scanner non interrompe più la pubblicazione degli altri: gli errori sono raccolti e il processo esce `2`. `publish.json` riporta i conteggi per scanner (`findings`, `with_mitigation`) e le fonti di arricchimento disponibili.
- `config/semgrep.yml` — le due regole locali dichiarano ora `cwe`, `owasp`, `confidence`, `impact`, `remediation` e `references` nei metadati: la remediation della regola arriva fino al finding.
- `config/zap.yaml` — il piano produce anche `dast.xml` (report tradizionale XML) oltre a JSON e HTML; `scripts/run.sh` lo copia in `reports/<profilo>/`.
- `scripts/run.sh` — ricostruisce l'immagine runner a ogni esecuzione (build con cache): `config/` e `scripts/` sono dentro l'immagine, quindi senza rebuild una modifica alla configurazione resterebbe silenziosamente inutilizzata.
- `scripts/core.py` — `trivy fs` con `--timeout 180s`: un server che non risponde produce un errore operativo, non un'attesa indefinita.
- `demo.sh` — nuovo comando `feeds`; il preflight su Trivy Server è limitato a 120 s e, se fallisce, la scansione non parte e si esce con `2` e un messaggio esplicito (prima si poteva attendere 15 minuti).
- `tests/test_publish.py` — riscritto: conversione, campi Trivy (CVSS, versione corretta, `fix_available`, EPSS, KEV, CWE), segreti mai pubblicati nei payload, presenza di mitigation/impact/references su tutte le tipologie, caso CVE senza correzione, cache di arricchimento assente, fallback DAST con `solution`→Mitigation. 8 test (13 in totale con i 5 del gate).
- `README.md`, `docs/feeds.md` — istruzioni aggiornate, sezione su remediation e cache di arricchimento, struttura e limiti reali.

### Rimosso

- Il testo che dichiarava «Docker end-to-end: NOT RUN» è stato sostituito dai risultati effettivi (vedi `docs/acceptance.md`).
- Dalla `README.md` sono stati rimossi un token API in chiaro e un frammento di hash finiti nel testo: nessuna credenziale deve comparire in file versionati. La chiave DTrack esposta va considerata compromessa e rigenerata.

### Note di migrazione

- Il passaggio del DAST al parser nativo crea un nuovo test (`ZAP Scan`) accanto al test `Generic Findings Import` usato in precedenza. I due test legacy per GOOD e BAD sono stati rimossi dopo aver verificato che contenevano esattamente gli stessi alert, che risultano ora nel test nativo. Non è una cancellazione per aggirare un errore di import: la pubblicazione funzionava, è cambiato il parser.
- La prima esecuzione con i nuovi payload cambia la descrizione dei finding: DefectDojo (algoritmo `hash_code` legacy su `title`, `cwe`, `line`, `file_path`, `description`) chiude i finding precedenti e ne crea di nuovi. Dalla seconda esecuzione i finding sono aggiornati in place: verificato con due run BAD consecutivi, numero di finding invariato.
