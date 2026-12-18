# Database CVE/CWE

Trivy Server usa il proprio DB aggregato e lo mantiene aggiornato automaticamente. Il volume `trivy-db` persiste tra restart. Per verificare versione e date: `curl -fsS http://localhost:4954/version`; `./demo.sh status`. La PoC registra metadata in `reports/trivy-db-version.json` ma non applica ancora un limite di anzianità. In produzione bloccare release su DB scaduto, verificare digest e mirror OCI, monitorare sincronizzazione e mantenere una copia valida. Non importare manualmente NVD/CWE nel SQLite di Trivy. Le opzioni `--db-repository` del server consentono mirror OCI compatibili; un feed JSON NVD grezzo non è un DB Trivy.

Dependency-Track mantiene un inventario SBOM persistente e usa i propri analyzer e fonti configurabili nell'amministrazione. Configurare una chiave NVD (gratuita, facoltativa secondo versione e fonte), OSV e gli advisory supportati in base alla release. DTrack 5.2.1 usa PostgreSQL separato. Gli aggiornamenti e il matching DTrack sono asincroni e possono differire da Trivy. DefectDojo registra i finding, non alimenta il DB Trivy.

CVE = vulnerabilità specifica; CWE = classe di debolezza; CPE identifica prodotti; PURL identifica package/versioni. I CWE sono già associati alle regole Semgrep locali e, quando disponibili, ai risultati CVE/ZAP. Non inventare una CWE quando manca.

Per una dimostrazione indipendente di interrogazione delle fonti pubbliche, con Internet e Python 3:

```bash
python3 scripts/feeds.py --ecosystem PyPI --package urllib3 --version 1.26.4 --cve CVE-2021-33503
```

Scarica il catalogo CWE MITRE, la risposta NVD, OSV e la correlazione CVE-CWE in `reports/intel`. Opzionale `NVD_API_KEY` e `--cpe` (CPE valido). Questo non modifica Trivy o DTrack e non invia codice proprietario, ma invia identificatori di componenti a fonti pubbliche; usare soltanto le fixture demo.

## Cache di arricchimento usata dai finding

`scripts/publish.py` non chiama Internet. Legge `reports/intel/`, popolata una volta con:

```bash
./demo.sh feeds                                  # equivalente a scripts/feeds.py --sync
python3 scripts/feeds.py --sync --nvd            # aggiunge i record NVD (rate limited senza NVD_API_KEY)
```

`--sync` raccoglie le CVE presenti in `reports/*/sca.json` e scrive:

- `cwe-index.json`: per ogni CWE name, description e `Potential_Mitigations` (max 3), con la versione del catalogo MITRE;
- `epss.json`: modello, data di riferimento, e per ogni CVE probabilità e percentile;
- `kev.json`: `catalogVersion`, `dateReleased` e le voci KEV (data di inserimento, uso in ransomware, azione richiesta);
- `nvd-cves.json` (solo con `--nvd`): record NVD per CVE, con timestamp di sincronizzazione.

Comportamento in caso di cache assente o non aggiornata: il finding viene pubblicato senza EPSS/KEV e senza descrizione CWE, e `publish.json` riporta le fonti disponibili. Nessun valore viene stimato o interpolato. La data del modello EPSS è scritta nel campo Impact del finding, così la provenienza resta visibile; la data non entra nella descrizione per non cambiare l'hash di deduplica a ogni sincronizzazione.

Le mitigazioni generiche (`Potential_Mitigations` di MITRE) descrivono la classe di debolezza e sono tenute separate dal dato specifico della vulnerabilità, che resta nel campo Mitigation. Frequenza consigliata: EPSS e KEV giornalieri, CWE al rilascio di una nuova versione del catalogo, NVD solo per le CVE che interessano il prodotto.

Fonti ufficiali:
- https://trivy.dev/docs/latest/guide/references/modes/client-server/
- https://trivy.dev/docs/latest/guide/configuration/db/
- https://dependencytrack.github.io/docs/next/guides/user/uploading-boms/
- https://dependencytrack.org/download/
- https://docs.defectdojo.com/import_data/import_scan_files/api_pipeline_modelling/
- https://docs.defectdojo.com/supported_tools/parsers/generic_findings_import/
- https://nvd.nist.gov/developers/vulnerabilities
- https://cwe.mitre.org/data/downloads
- https://osv.dev/
- https://github.com/CVEProject/cvelistV5
- https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- https://www.first.org/epss/
