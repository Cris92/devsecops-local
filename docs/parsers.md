# Parser DefectDojo: scelta per scanner

Versione verificata: DefectDojo OSS **3.6.1** (`defectdojo/defectdojo-django:3.6.1` e `defectdojo/defectdojo-nginx:3.6.1`, vedi `platform/dojo.override.yaml`), checkout sorgente in `.local/dojo` (`dojo/__init__.py: __version__ = "3.6.1"`).

La domanda da cui parte questa analisi: i finding arrivavano in DefectDojo con **Mitigation vuota**. La causa non era un bug della piattaforma ma `scripts/publish.py`, che inviava solo `title`, `severity`, `description` e pochi altri campi, scartando tutto ciò che gli scanner avevano prodotto su impatto, correzione e riferimenti.

## Cosa scrive davvero ogni parser nativo

Lette riga per riga le implementazioni nella versione installata:

| Scanner | Parser nativo | Campi realmente valorizzati | Remediation |
|---|---|---|---|
| Semgrep | `Semgrep JSON Report` (`dojo/tools/semgrep/parser.py`) | title=check_id, severity, description, file_path, line, cwe/cwes da `metadata.cwe`, references da `metadata.references`, unique_id_from_tool da `extra.fingerprint` | **solo** da `extra.fix` o `extra.fix_regex` (autofix Semgrep); `metadata.remediation` non è letto |
| Trivy | `Trivy Scan` (`dojo/tools/trivy/parser.py`) | title, severity, description, component, file_path, cwe, cvssv3/v4 + score, references, impact=`Status`, vuln_id, fix_available, tags | `mitigation = FixedVersion`, cioè la sola stringa della versione (es. `1.26.5`), senza istruzione né advisory |
| Gitleaks | `Gitleaks Scan` (`dojo/tools/gitleaks/parser.py`) | title, description, severity, file_path, line | nessuna (campo assente) |
| Checkov | `Checkov Scan` (`dojo/tools/checkov/parser.py`) | title=check_name, description, severity, file_path, line, component_name=resource, references=`guideline` | `mitigation` costruita solo da `benchmarks`; il report reale di questa PoC (`reports/bad/iac.json`, checkov 3.2.466) ha `benchmarks: null` e `guideline: null` → mitigation e references vuote |
| ZAP | `ZAP Scan` (`dojo/tools/zap/parser.py`) | title, description (HTML→testo), severity, scanner_confidence, **mitigation=`solution`**, **references=`reference`**, vuln_id=`pluginid`, cwe=`cweid`, endpoint e richieste/risposte. **`unique_id_from_tool` non viene popolato**: misurato 0 su 4 finding, quindi la deduplica ricade su `hash_code` | completa nei testi, assente nell'identità |

## Scelta adottata

| Scanner | Parser usato | Perché |
|---|---|---|
| Semgrep CE | Generic Findings Import arricchito | il parser nativo non legge la remediation dichiarata nella regola e non produce autofix per `eval()`; con il formato generico la rule locale porta `remediation`, `impact`, `references` e `owasp` fino al finding, senza inventare nulla |
| Gitleaks | Generic Findings Import arricchito | il parser nativo non ha alcun campo di remediation, che qui è la parte più utile per lo sviluppatore; il formato generico aggiunge la procedura di revoca/rotazione e CWE-798 |
| Checkov | Generic Findings Import arricchito | sul report reale il parser nativo produrrebbe Mitigation e References vuote (benchmark assenti); il formato generico usa la conoscenza locale in `config/remediation.json` e la documentazione ufficiale della policy |
| Trivy (SCA) | Generic Findings Import arricchito | i campi strutturati sono copiati dal report originale con la stessa precedenza delle fonti CVSS del parser nativo (SeveritySource, nvd, ghsa, redhat, bitnami), ma in più Mitigation contiene la versione corretta **e** l'advisory, e il finding porta EPSS e CISA KEV dalla cache locale; `impact` distingue i dati della vulnerabilità dai dati di categoria CWE |
| ZAP (DAST) | Generic Findings Import arricchito dal report JSON | il nativo ha testi completi ma non l'identità: senza `unique_id_from_tool` Dojo deduplica il DAST su `hash_code`, quindi basta cambiare il testo di un alert perché il triage riparta da zero e la baseline del gate non abbia la stessa chiave del finding pubblicato. Il generico mappa comunque `solution`→Mitigation e `reference`→References e imposta l'identità calcolata da `scripts/ids.py`. `dast.xml` e `dast.html` restano in `reports/` come evidenza |
| ELF analyzer | Generic Findings Import (scanner custom) | nessun parser nativo esiste per questo controllo; remediation e verifica sono in `config/remediation.json` |

Motivo unico della scelta, in una riga: **il parser nativo si usa quando rappresenta il finding meglio del formato generico; il formato generico si usa quando il nativo perde la remediation o l'identità.** Non è una preferenza estetica, è ciò che i sorgenti della versione installata e le API dimostrano.

Conseguenza operativa: tutti e sei gli strumenti pubblicano con la stessa identità (`unique_id_from_tool`), quindi in Dojo la deduplica, la baseline del gate e il triage parlano la stessa chiave. Il prezzo è una conversione in più, fatta una volta in `scripts/publish.py` e coperta da test che confrontano le identità con quelle della baseline.

## Campi pubblicati

Per ogni finding il payload generico valorizza, quando il dato esiste davvero nel report:

`title`, `description`, `severity`, `mitigation`, `impact`, `references`, `cwe`/`cwes`, `vulnerability_ids`, `cvssv3`/`cvssv3_score` (o `cvssv4`), `epss_score`/`epss_percentile`, `known_exploited`/`kev_date`/`ransomware_used`, `component_name`, `component_version`, `fix_version`, `fix_available`, `file_path`, `line`, `vuln_id_from_tool`, `unique_id_from_tool`, `severity_justification`, `tags`.

I nomi sono quelli accettati dal parser `Generic Findings Import` 3.6.1 (`dojo/tools/generic/json_parser.py`, insieme `allowed`): un campo sconosciuto fa fallire l'import con HTTP 400, quindi l'elenco è verificato e non esteso per tentativi.

### Cosa non viene inventato

- Se Trivy non riporta `FixedVersion`, la Mitigation dice esplicitamente che lo scanner non riporta una correzione disponibile e rimanda agli advisory del produttore.
- La versione corretta non viene sostituita con "la prima versione corretta" storica: si riporta la stringa di Trivy e si chiede di scegliere la release più recente e ancora mantenuta della linea in uso.
- Se il report non contiene CWE, il finding non ha CWE. La descrizione CWE (MITRE) viene aggiunta solo quando la cache locale la contiene.
- Le severità che lo scanner non dichiara (Checkov su CKV_DOCKER_2, hardening ELF) sono marcate in `severity_justification` come classificazione locale della PoC.
- Le mitigazioni generiche di categoria (MITRE CWE `Potential_Mitigations`) sono usate solo come arricchimento e restano distinte dal dato specifico della vulnerabilità.

## Verifica

```bash
python3 -m unittest discover -s tests -v      # conversione, campi, assenza di segreti nei payload
python3 scripts/verify_findings.py            # rilegge i finding dalle API di DefectDojo
```

`scripts/verify_findings.py` stampa, per ogni test pubblicato, quanti finding hanno `mitigation`, `impact`, `references` non vuoti e fallisce se un finding attivo ne è privo: è la prova che il campo non è più vuoto, letta dall'API e non dal payload inviato.
