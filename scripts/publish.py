"""Publish real scan results to the local platforms, enriched with remediation. Never synthetic.

Per-scanner decisions (evidence in docs/parsers.md):

* Semgrep, Gitleaks, Checkov, Trivy: enriched Generic Findings Import. The native
  parsers of DefectDojo 3.6.1 carry no remediation text for these reports (Semgrep
  only forwards an autofix, Checkov only benchmark labels, Trivy only the fixed
  version string, Gitleaks nothing), so a Generic payload is the only way to hand a
  developer the impact, the fix and the references that the scanner did produce.
* ZAP: same Generic Findings Import. The native ``ZAP Scan`` parser maps ``solution``
  to Mitigation correctly but leaves ``unique_id_from_tool`` empty (measured: 0 of 4
  findings), so DefectDojo deduplicates DAST on ``hash_code`` and the triage is lost
  as soon as the report text changes. The generic payload carries the same Mitigation
  and References fields *and* the identity used by the gate and by the baseline.

Every value written here comes from the scanner report or from the local, documented
knowledge in config/remediation.json. Missing data stays missing.
"""
import hashlib, html, json, os, re, subprocess, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import intel

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / 'config'
SEVERITY_ALIASES = {'ERROR': 'High', 'WARNING': 'Medium', 'WARN': 'Medium', 'UNKNOWN': 'Info', 'INFORMATIONAL': 'Info', 'INFO': 'Info'}
CVSS_SOURCES = ('nvd', 'ghsa', 'redhat', 'bitnami')
TOOLS = ('SAST', 'Secrets', 'IaC', 'Binary', 'SCA')
IAC_POLICY_INDEX = 'https://www.checkov.io/5.Policy%20Index/dockerfile.html'


def _read(path):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return None


def library():
    """Local remediation knowledge for the controls whose report has no such field."""
    return _read(CONFIG / 'remediation.json') or {}


def report_path(value):
    """Report paths are absolute inside the ephemeral runner (/work/...): publish them repo relative."""
    text = str(value or '').strip().replace('\\', '/')
    return re.sub(r'^(/work|/src)/', '', text).lstrip('/')


def severity(value):
    text = str(value or '').strip()
    name = SEVERITY_ALIASES.get(text.upper()) or text.capitalize()
    return name if name in ('Critical', 'High', 'Medium', 'Low', 'Info') else 'Info'


def cwe_numbers(value):
    """Accept 'CWE-95', ['CWE-95'] or 95 and return the numeric identifiers, in order, without duplicates."""
    if value is None:
        return []
    items = value if isinstance(value, (list, tuple)) else [value]
    found = []
    for item in items:
        match = re.search(r'(\d+)\s*$', str(item).strip())
        if match and int(match.group(1)) > 0 and int(match.group(1)) not in found:
            found.append(int(match.group(1)))
    return found


def cvss(vuln):
    """Copy the CVSS data Trivy already carries, using the same source precedence as the native parser."""
    for source in [vuln.get('SeveritySource'), *CVSS_SOURCES]:
        if not source:
            continue
        data = (vuln.get('CVSS') or {}).get(source)
        if not isinstance(data, dict):
            continue
        for vector_key, score_key, field in (('V40Vector', 'V4Score', 'cvssv4'), ('V3Vector', 'V3Score', 'cvssv3')):
            vector = data.get(vector_key) or None
            score = data.get(score_key)
            found = {}
            if vector:
                found[field] = vector
            if isinstance(score, (int, float)) and not isinstance(score, bool):
                found[field + '_score'] = float(score)
            if found:
                return found
    return {}


def text_of(value):
    """ZAP reports HTML fragments; keep the readable text only."""
    plain = re.sub(r'<[^>]+>', ' ', str(value or ''))
    return ' '.join(html.unescape(plain).split())


def _join(values):
    seen = []
    for value in values:
        for item in (value if isinstance(value, (list, tuple)) else [value]):
            item = str(item or '').strip()
            if item and item not in seen:
                seen.append(item)
    return '\n'.join(seen)


def block(lines):
    """Join description lines, keeping the blank lines the markdown needs and no trailing space."""
    return re.sub(r'\n{3,}', '\n\n', '\n'.join('' if line is None else str(line) for line in lines)).strip()


def findings(folder, knowledge=None, intel_data=None):
    """Convert the real scanner reports of one profile into enriched DefectDojo findings."""
    folder = Path(folder)
    knowledge = library() if knowledge is None else knowledge
    intel_data = intel.load(folder.parent / 'intel') if intel_data is None else intel_data

    def load(name):
        return json.loads((folder / f'{name}.json').read_text())

    out = {tool: [] for tool in TOOLS}

    def add(tool, title, level, description, identity, **extra):
        item = {'title': str(title)[:500], 'severity': severity(level), 'description': str(description).strip() or str(title),
                'unique_id_from_tool': hashlib.sha256(str(identity).encode()).hexdigest()}
        for key, value in extra.items():
            if value is None or value == [] or value == '':
                continue
            item[key] = value
        out[tool].append(item)

    # ---------------- SAST: Semgrep CE, rule metadata carries the remediation ----
    for result in load('sast').get('results') or []:
        extra = result.get('extra') or {}
        meta = extra.get('metadata') or {}
        rule = str(result.get('check_id') or 'semgrep')
        cwes = cwe_numbers(meta.get('cwe'))
        line = (result.get('start') or {}).get('line') or 1
        location = report_path(result.get('path'))
        description = '\n'.join(filter(None, [
            f"**Messaggio Semgrep:** {extra.get('message') or rule}",
            f"**Regola:** {rule}",
            f"**Posizione:** {location}:{line}",
            f"**Severita Semgrep:** {extra.get('severity') or 'non riportata'}",
            f"**CWE:** {', '.join(f'CWE-{n}' for n in cwes)}" if cwes else '',
            f"**OWASP:** {', '.join(meta.get('owasp') or [])}" if meta.get('owasp') else '',
            f"**Confidenza:** {meta.get('confidence')}" if meta.get('confidence') else '',
        ]))
        add('SAST', rule.rsplit('.', 1)[-1], extra.get('severity'), description, (rule, result.get('path'), line),
            file_path=location, line=line, vuln_id_from_tool=rule, static_finding=True, dynamic_finding=False,
            cwe=cwes[0] if cwes else None, cwes=cwes or None,
            mitigation=meta.get('remediation') or f"La regola {rule} non dichiara una remediation nei propri metadati: consultare il riferimento della regola e correggere il pattern segnalato.",
            impact=meta.get('impact'), references=_join(meta.get('references') or []) or None,
            tags=['semgrep'] + [f'owasp:{o}' for o in (meta.get('owasp') or [])])

    # ---------------- Secrets: Gitleaks, value is redacted at the source -------
    secrets_help = knowledge.get('secrets') or {}
    for result in load('secrets') or []:
        rule = str(result.get('RuleID') or 'secret')
        location = report_path(result.get('File'))
        line = result.get('StartLine') or 1
        description = '\n'.join(filter(None, [
            f"**Pattern rilevato:** {rule}",
            f"**Descrizione regola:** {result.get('Description') or 'non riportata'}",
            f"**Posizione:** {location}:{line}",
            '**Nota:** il valore del segreto e redatto alla fonte (gitleaks --redact) e non viene trasmesso a DefectDojo ne scritto nei report.',
        ]))
        add('Secrets', f'{rule}: credenziale in {location}', 'High', description,
            result.get('Fingerprint') or (rule, location, line),
            file_path=location, line=line, vuln_id_from_tool=rule, static_finding=True, dynamic_finding=False,
            cwe=798, cwes=[798], mitigation=secrets_help.get('mitigation'), impact=secrets_help.get('impact'),
            references=_join(secrets_help.get('references') or []) or None,
            severity_justification='gitleaks classifica il pattern; la severita High riflette l esposizione di una credenziale, non una CVSS.')

    # ---------------- IaC: Checkov, the report carries no remediation --------
    iac_report = load('iac')
    iac_report = iac_report[0] if isinstance(iac_report, list) else iac_report
    for result in ((iac_report.get('results') or {}).get('failed_checks') or []):
        check = str(result.get('check_id') or 'checkov')
        name = result.get('check_name') or check
        known = (knowledge.get('iac') or {}).get(check) or {}
        location = report_path(result.get('repo_file_path') or result.get('file_path'))
        lines = result.get('file_line_range') or []
        line = lines[0] if lines else None
        snippet = '\n'.join(f'{number:>4} {source.rstrip()}' for number, source in (result.get('code_block') or [])[:8])
        description = block([
            f"**Check:** {check}",
            f"**Nome:** {name}",
            f"**Framework:** {iac_report.get('check_type') or 'non riportato'}",
            f"**Risorsa:** {result.get('resource') or 'non riportata'}",
            f"**Posizione:** {location}{':' + str(line) if line else ''}",
            f"**Severita Checkov:** {result.get('severity') or 'non riportata'}",
            '',
            f"```\n{snippet}\n```" if snippet else None,
        ])
        add('IaC', f'{check}: {name}', result.get('severity') or 'Medium', description, (check, location, line),
            file_path=location or None, line=line, component_name=result.get('resource') or None,
            vuln_id_from_tool=check, static_finding=True, dynamic_finding=False,
            mitigation=known.get('mitigation') or f"Correggere la risorsa segnalata secondo la policy {check} di Checkov; il report non include un campo di remediation ne un riferimento per questo controllo.",
            impact=known.get('impact') or 'Il controllo IaC segnala una deviazione dalla policy: la conseguenza dipende dalla risorsa e dal contesto di esecuzione.',
            references=_join(known.get('references') or IAC_POLICY_INDEX) or None,
            severity_justification=None if result.get('severity') else 'Checkov non riporta una severita per questo controllo: Medium e la classificazione locale della PoC, non un dato dello scanner.')

    # ---------------- Binary: ELF analyzer, hardening gaps --------------------
    binaries = load('binary')
    directory = ROOT / 'fixtures' / folder.name / 'bin'
    artifact = next(iter(sorted(directory.glob('*'))), None) if directory.is_dir() else None
    for check, present in binaries.items():
        if present is True:
            continue
        known = (knowledge.get('binary') or {}).get(check) or {}
        description = '\n'.join(filter(None, [
            f"**Controllo di hardening assente:** `{check}`",
            '**Analisi:** `readelf -W -h -l -d -s` sul binario reale prodotto dalle fixture. Il finding documenta una protezione del binario mancante, non una vulnerabilita sfruttabile di per se.',
            f"**Verifica dopo la ricompilazione:** {known['verify']}" if known.get('verify') else '',
            f"**Binario:** {report_path(artifact.relative_to(ROOT))}" if artifact else '',
        ]))
        add('Binary', f'ELF mitigation missing: {check}', 'High', description, check,
            file_path=report_path(artifact.relative_to(ROOT)) if artifact else None,
            vuln_id_from_tool=f'elf-{check}', static_finding=True, dynamic_finding=False,
            mitigation=known.get('mitigation') or 'Ricompilare il binario applicando la protezione mancante e verificarla con readelf.',
            impact=known.get('impact'), references=_join(known.get('references') or []) or None,
            severity_justification='Policy locale della PoC: una protezione di hardening assente e classificata High. Non e una severita calcolata dallo scanner.')

    # ---------------- SCA: Trivy client against the central server ------------
    for result in load('sca').get('Results') or []:
        for vuln in result.get('Vulnerabilities') or []:
            cve_id = vuln.get('VulnerabilityID') or ''
            package = vuln.get('PkgName') or ''
            installed = vuln.get('InstalledVersion') or ''
            fixed = vuln.get('FixedVersion') or ''
            cwes = cwe_numbers(vuln.get('CweIDs') or [])
            cvss_data = cvss(vuln)
            public = intel.vulnerability(intel_data, cve_id)
            cwe_record = intel.cwe(intel_data, cwes[0]) if cwes else {}
            epss_model = (intel_data.get('meta') or {}).get('epss_model')
            advisory = vuln.get('PrimaryURL') or ''
            status = vuln.get('Status') or ''
            impact = '\n'.join(filter(None, [
                f"**Conseguenza riportata dall advisory:** {vuln.get('Title')}" if vuln.get('Title') else '',
                f"**Stato Trivy:** `{status}`" if status else '',
                f"**CVSS:** base {cvss_data['cvssv3_score']} ({cvss_data.get('cvssv3')})" if 'cvssv3_score' in cvss_data else (f"**CVSS:** {cvss_data['cvssv3']}" if 'cvssv3' in cvss_data else ''),
                f"**CVSS v4:** base {cvss_data['cvssv4_score']} ({cvss_data.get('cvssv4')})" if 'cvssv4_score' in cvss_data else '',
                f"**CWE-{cwes[0]} {cwe_record.get('name')}:** {cwe_record.get('description')}" if cwe_record.get('name') else '',
                f"**EPSS:** {public['epss_score']:.5f} (percentile {public['epss_percentile']:.4f}){f' - modello {epss_model}' if epss_model else ''} - probabilita stimata di sfruttamento a 30 giorni." if 'epss_score' in public else '',
                f"**CISA KEV:** sfruttamento noto in ambiente reale dal {public.get('kev_date')}." if public.get('known_exploited') else '',
            ]))
            if fixed:
                mitigation = (f"Aggiornare `{package}` da {installed} a una release corretta di {cve_id}. "
                              f"Trivy riporta come versioni corrette: `{fixed}`. Scegliere la release piu recente e ancora "
                              f"mantenuta della linea in uso: non adottare automaticamente la prima versione corretta "
                              f"indicata se non e piu supportata. Ricompilare l artefatto e rieseguire la pipeline per "
                              f"verificare che {cve_id} non compaia piu.")
            else:
                mitigation = (f"Trivy non riporta una versione corretta per `{package}` {installed}: alla data della "
                              f"scansione la fonte non espone un aggiornamento risolutivo. Verificare gli advisory del "
                              f"produttore e applicare mitigazioni compensative (rimozione o sostituzione della "
                              f"dipendenza, isolamento del servizio, limiti di input) fino al rilascio della patch.")
            if advisory:
                mitigation += f"\n\nAdvisory: {advisory}"
            if public.get('known_exploited'):
                mitigation += "\n\nPriorita: la vulnerabilita e nel catalogo CISA KEV, quindi lo sfruttamento e documentato in ambiente reale."
            description = block([
                f"**Pacchetto:** {package} {installed}",
                f"**Versione corretta:** {fixed or 'non riportata da Trivy'}",
                f"**Target scansito:** {result.get('Target') or 'non riportato'}",
                f"**CVE:** {cve_id}",
                '',
                str(vuln.get('Description') or '').strip() or None,
            ])
            add('SCA', f'{cve_id}: {package} {installed}', vuln.get('Severity'), description,
                (cve_id, package, installed, result.get('Target')),
                component_name=package or None, component_version=installed or None,
                file_path=report_path(vuln.get('PkgPath') or (result.get('Target') if result.get('Class') in ('os-pkgs', 'lang-pkgs') else '') ) or None,
                vuln_id_from_tool=cve_id, vulnerability_ids=[cve_id] if cve_id.startswith('CVE-') else None,
                fix_version=fixed or None, fix_available=bool(fixed), static_finding=True, dynamic_finding=False,
                cwe=cwes[0] if cwes else None, cwes=cwes or None, mitigation=mitigation, impact=impact or None,
                references=_join([(vuln.get('References') or [])[:20], advisory]) or (f'https://nvd.nist.gov/vuln/detail/{cve_id}' if cve_id.startswith('CVE-') else None),
                epss_score=public.get('epss_score'), epss_percentile=public.get('epss_percentile'),
                known_exploited=public.get('known_exploited'), kev_date=public.get('kev_date'),
                ransomware_used=public.get('ransomware_used'), **cvss_data)
    return out


def dast_generic(folder, knowledge=None):
    """Fallback used only when the native ZAP XML report is absent."""
    data = json.loads((Path(folder) / 'dast.json').read_text())
    knowledge = library() if knowledge is None else knowledge
    rows = []
    for site in data.get('site') or []:
        for alert in site.get('alerts') or []:
            plugin = str(alert.get('pluginid') or '')
            name = alert.get('name') or alert.get('alert') or plugin
            cwes = cwe_numbers(alert.get('cweid'))
            rows.append({'title': name, 'severity': {'0': 'Info', '1': 'Low', '2': 'Medium', '3': 'High'}.get(str(alert.get('riskcode')), 'Info'),
                         'description': text_of(alert.get('desc')) or name, 'mitigation': text_of(alert.get('solution')),
                         'references': text_of(alert.get('reference')), 'vuln_id_from_tool': plugin,
                         'unique_id_from_tool': hashlib.sha256(f'{plugin}|{site.get("@name")}'.encode()).hexdigest(),
                         'cwe': cwes[0] if cwes else None, 'dynamic_finding': True, 'static_finding': False})
    return rows


def post(url, header, fields, file_field, file, content_type='application/json'):
    args = ['curl', '--silent', '--show-error', '--fail-with-body', '--max-time', '180', '-X', 'POST', url, '-H', header]
    for key, value in fields.items():
        args += ['--form-string', f'{key}={value}']
    args += ['-F', f'{file_field}=@{file};type={content_type}']
    done = subprocess.run(args, capture_output=True, text=True)
    if done.returncode:
        raise RuntimeError(f'{url}: HTTP upload failed ({done.returncode}): {done.stdout[:800]} {done.stderr[:400]}')
    return json.loads(done.stdout) if done.stdout.strip() else {'accepted': True}


def main(profile):
    if profile not in ('good', 'bad'):
        raise ValueError('invalid profile')
    folder = Path('reports') / profile
    product = 'DevSecOps PoC ' + profile.upper()
    knowledge = library()
    results, errors, counts = {}, [], {}

    def upload(scan_type, path, content_type, title):
        return post('http://127.0.0.1:8082/api/v2/reimport-scan/', 'Authorization: Token ' + os.environ['DOJO_API_KEY'],
                    {'scan_type': scan_type, 'product_type_name': 'DevSecOps PoC', 'product_name': product,
                     'engagement_name': 'Local demonstration', 'test_title': title, 'minimum_severity': 'Info',
                     'auto_create_context': 'true', 'active': 'true', 'verified': 'false', 'close_old_findings': 'true'},
                    'file', path, content_type)

    try:
        results['dependency_track'] = post('http://127.0.0.1:8080/api/v1/bom', 'X-Api-Key: ' + os.environ['DTRACK_API_KEY'],
                                           {'autoCreate': 'true', 'projectName': product, 'projectVersion': '1.0.0'},
                                           'bom', folder / 'sbom.json')
    except Exception as error:
        errors.append(f'Dependency-Track: {error}')

    try:
        items = findings(folder, knowledge)
    except Exception as error:
        items = {}
        errors.append(f'Conversione finding: {error}')

    for tool in TOOLS:
        rows = items.get(tool) or []
        payload = folder / f'dojo-{tool.lower()}.json'
        payload.write_text(json.dumps({'findings': rows}, indent=2))
        counts[tool] = {'findings': len(rows), 'with_mitigation': sum(1 for row in rows if row.get('mitigation'))}
        try:
            results[tool] = upload('Generic Findings Import', payload, 'application/json', tool)
        except Exception as error:
            errors.append(f'DefectDojo {tool}: {error}')
            continue
        print(f"DefectDojo {tool}: {counts[tool]['findings']} finding, {counts[tool]['with_mitigation']} con mitigation")

    xml = folder / 'dast.xml'
    if not (folder / 'dast.json').is_file():
        errors.append(f'DefectDojo DAST: manca {folder / "dast.json"}: nessun finding DAST pubblicato')
    else:
        rows = dast_generic(folder, knowledge)
        payload = folder / 'dojo-dast.json'
        payload.write_text(json.dumps({'findings': rows}, indent=2))
        counts['DAST'] = {'findings': len(rows), 'with_mitigation': sum(1 for row in rows if row.get('mitigation'))}
        try:
            results['DAST'] = upload('Generic Findings Import', payload, 'application/json', 'DAST')
            print(f"DefectDojo DAST: {counts['DAST']['findings']} finding, "
                  f"{counts['DAST']['with_mitigation']} con mitigation, identita' unica dal payload")
        except Exception as error:
            errors.append(f'DefectDojo DAST: {error}')
    if xml.is_file():
        # The XML report stays in reports/ as evidence: the parser used is the generic one.
        counts.setdefault('DAST', {})['source'] = str(xml)

    (folder / 'publish.json').write_text(json.dumps({'results': results, 'counts': counts, 'errors': errors,
                                                     'intel': intel.describe(intel.load(Path('reports') / 'intel'))}, indent=2))
    if errors:
        print('\n'.join(errors), file=sys.stderr)
        return 2
    print('Dependency-Track BOM accepted; analysis asynchronous.')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1]))
