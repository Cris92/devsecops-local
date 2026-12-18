"""Baseline dei finding noti: il gate puo' bloccare solo cio' che e' nuovo.

Senza baseline un gate PR boccia ogni merge per finding gia' noti e accettati: nessuno lo tiene
acceso. Con la baseline il gate resta bloccante solo su cio' che il branch introduce, e ogni
finding noto continua a vivere in DefectDojo con il suo triage.

La baseline non e' un elenco a mano: e' lo snapshot dei report di una run verde sullo stesso
profilo. Gli identificativi sono quelli di ``ids.py``, cioe' gli stessi ``unique_id_from_tool``
che DefectDojo usa per la deduplica.
"""
import datetime
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ids

TOOLS = ('SAST', 'Secrets', 'IaC', 'Binary', 'SCA', 'DAST')


def _load(folder, name):
    return json.loads((Path(folder) / f'{name}.json').read_text())


def blockers(folder, policy):
    """Finding che la policy considera bloccanti, con la loro identita' stabile."""
    folder = Path(folder)
    found = {tool: [] for tool in TOOLS}

    sast = _load(folder, 'sast')
    if sast.get('errors'):
        raise ValueError('Semgrep reported errors')
    blocking = {s.upper() for s in policy['sast_block_severities']}
    for result in sast.get('results') or []:
        if str((result.get('extra') or {}).get('severity') or '').upper() in blocking:
            found['SAST'].append({'id': ids.sast(result), 'label': str(result.get('check_id') or 'semgrep'),
                                  'severity': str((result.get('extra') or {}).get('severity') or '')})

    for result in _load(folder, 'secrets') or []:
        found['Secrets'].append({'id': ids.secrets(result), 'label': str(result.get('RuleID') or 'secret'),
                                 'severity': 'High'})

    iac = _load(folder, 'iac')
    iac = iac[0] if isinstance(iac, list) else iac
    for result in ((iac.get('results') or {}).get('failed_checks') or []):
        check = str(result.get('check_id') or 'checkov')
        found['IaC'].append({'id': ids.iac(result), 'label': check, 'severity': str(result.get('severity') or 'Medium')})

    for check, present in (_load(folder, 'binary') or {}).items():
        if present is not True:
            found['Binary'].append({'id': ids.binary(check), 'label': check, 'severity': 'High'})

    sca = _load(folder, 'sca')
    if 'SchemaVersion' not in sca:
        raise ValueError('invalid Trivy JSON')
    blocking = {s.upper() for s in policy['sca_block_severities']}
    for result in sca.get('Results') or []:
        for vuln in result.get('Vulnerabilities') or []:
            if str(vuln.get('Severity') or '').upper() in blocking:
                found['SCA'].append({'id': ids.sca(vuln, result.get('Target')),
                                     'label': f"{vuln.get('VulnerabilityID')}: {vuln.get('PkgName')} {vuln.get('InstalledVersion')}",
                                     'severity': str(vuln.get('Severity') or '')})

    dast = _load(folder, 'dast')
    if not dast.get('site'):
        raise ValueError('ZAP did not report a site')
    rules = {str(r) for r in policy['dast_block_rule_ids']}
    for site in dast['site']:
        name = site.get('@name') or ''
        for alert in site.get('alerts') or []:
            plugin = str(alert.get('pluginid'))
            if plugin in rules:
                found['DAST'].append({'id': ids.dast(plugin, name), 'label': f"{plugin}: {alert.get('name') or alert.get('alert') or plugin}",
                                      'severity': {0: 'Info', 1: 'Low', 2: 'Medium', 3: 'High'}.get(alert.get('riskcode'), 'Info')})
    return found


def policy_of(path=None):
    return json.loads((Path(path) if path else Path(__file__).resolve().parents[1] / 'config/policy.json').read_text())


def snapshot(folder, policy=None):
    """Rappresentazione versionabile dei finding noti di una run."""
    policy = policy or policy_of()
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    known = blockers(folder, policy)
    return {'created': now.isoformat().replace('+00:00', 'Z'), 'profile': Path(folder).name,
            'policy': {'sast_block_severities': policy['sast_block_severities'],
                       'sca_block_severities': policy['sca_block_severities'],
                       'dast_block_rule_ids': policy['dast_block_rule_ids'],
                       'binary_required': policy['binary_required']},
            'tools': {tool: {item['id']: {'label': item['label'], 'severity': item['severity']} for item in items}
                      for tool, items in known.items()}}


def compare(folder, baseline, policy):
    """Separa i finding bloccanti in noti (gia' nella baseline) e nuovi (introdotti ora)."""
    current = blockers(folder, policy)
    known_ids = baseline.get('tools') or {}
    result = {}
    for tool in TOOLS:
        seen = known_ids.get(tool) or {}
        new = [item for item in current[tool] if item['id'] not in seen]
        result[tool] = {'new': new, 'known': [item for item in current[tool] if item['id'] in seen]}
    return result


def baseline_keeps(finding):
    """Un finding appartiene alla baseline se è aperto o se è stato escluso con una decisione umana.

    Falso positivo, duplicato, fuori scope e rischio accettato sono decisioni di triage: la pull
    request non deve riaprirle. Un finding chiuso come risolto resta fuori dalla baseline, così una
    regressione (lo stesso problema che ricompare) torna a bloccare.
    """
    return bool(finding.get('active') or finding.get('false_p') or finding.get('duplicate')
                or finding.get('out_of_scope') or finding.get('risk_accepted'))


def dojo_snapshot(product, profile, policy=None, base_url=None):
    """Baseline presa dallo stato di DefectDojo *prima* della pubblicazione.

    È il caso reale della pipeline su pull request: il branch di destinazione è già pubblicato in
    DefectDojo, quindi la fonte della verità è lì e non un file sul runner. Va chiamata all'inizio
    della run, prima che la run stessa pubblichi: dopo la pubblicazione il nuovo finding sarebbe già
    dentro la baseline e il gate non vedrebbe più nulla.
    """
    import os
    import requests

    key = os.environ.get('DOJO_API_KEY')
    if not key:
        raise RuntimeError('DOJO_API_KEY assente: baseline da DefectDojo non richiedibile')
    base = (base_url or os.environ.get('DOJO_URL') or 'http://127.0.0.1:8082').rstrip('/')
    session = requests.Session()
    session.headers.update({'Authorization': 'Token ' + key})

    products = [p for p in session.get(base + '/api/v2/products/', params={'name': product}, timeout=60)
                .json().get('results') or [] if p.get('name') == product]
    if not products:
        raise ValueError(f'prodotto "{product}" assente in DefectDojo: baseline non costruibile')

    tools = {tool: {} for tool in TOOLS}
    for engagement in session.get(base + '/api/v2/engagements/',
                                  params={'product': products[0]['id'], 'limit': 200}, timeout=60) \
            .json().get('results') or []:
        for test in session.get(base + '/api/v2/tests/', params={'engagement': engagement['id'], 'limit': 200},
                                timeout=60).json().get('results') or []:
            tool = str(test.get('title') or '').strip()
            if tool not in tools:
                continue
            for finding in session.get(base + '/api/v2/findings/',
                                       params={'test': test['id'], 'limit': 400},
                                       timeout=60).json().get('results') or []:
                uid = finding.get('unique_id_from_tool')
                # Un finding senza identità non può essere confrontato: resta fuori e la run
                # successiva lo vedrà come nuovo, che è il comportamento prudente.
                if not uid:
                    continue
                triage = {key: bool(finding.get(key)) for key in
                          ('active', 'false_p', 'duplicate', 'out_of_scope', 'risk_accepted', 'is_mitigated')}
                # La baseline è la memoria del triage, non solo dei finding aperti: un finding
                # chiuso per falso positivo, duplicato, fuori scope o rischio accettato è una
                # decisione umana e non deve tornare a bloccare le pull request. Un finding chiuso
                # come risolto invece resta fuori: se ricompare è una regressione e deve bloccare.
                if not baseline_keeps(finding):
                    continue
                tools[tool][uid] = {'label': finding.get('title'), 'severity': finding.get('severity'),
                                    'triage': triage}

    found = sum(len(rows) for rows in tools.values())
    if not found:
        raise ValueError(f'nessun finding attivo con identità per {product}: baseline non costruibile')
    policy = policy or policy_of()
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    return {'created': now.isoformat().replace('+00:00', 'Z'), 'profile': profile,
            'source': f'dojo:{product}', 'tools': tools}


def load(path):
    """Una baseline assente o illeggibile e' un errore operativo, non un via libera."""
    text = Path(path).read_text()
    data = json.loads(text)
    if not data.get('created') or not isinstance(data.get('tools'), dict):
        raise ValueError(f'baseline non valida: {path}')
    return data


def age_days(baseline):
    created = datetime.datetime.fromisoformat(str(baseline['created']).replace('Z', '+00:00'))
    return (datetime.datetime.now(datetime.timezone.utc) - created).total_seconds() / 86400


if __name__ == '__main__':
    if len(sys.argv) < 3 or sys.argv[1] not in ('snapshot', 'diff', 'dojo'):
        print('Usage: baseline.py snapshot <reports/profile> [--out file] | diff <reports/profile> --baseline file'
              ' | dojo "<prodotto>" <profilo> [--out file]')
        sys.exit(2)
    if sys.argv[1] == 'dojo':
        product = sys.argv[2]
        profile = sys.argv[3] if len(sys.argv) > 3 and not sys.argv[3].startswith('--') else 'bad'
        args = sys.argv[3:]
        default = Path('reports') / profile / 'baseline-at-start.json'
        out = Path(args[args.index('--out') + 1]) if '--out' in args else default
        try:
            data = dojo_snapshot(product, profile)
        except Exception as error:
            print(f'baseline da DefectDojo non costruibile: {error}', file=sys.stderr)
            sys.exit(2)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(data, indent=2) + '\n')
        counts = {tool: len(items) for tool, items in data['tools'].items()}
        print(f"baseline da DefectDojo ({data['source']}) in {out}: {sum(counts.values())} finding noti {counts}")
        sys.exit(0)
    mode, folder = sys.argv[1], Path(sys.argv[2])
    args = sys.argv[3:]
    out = Path(args[args.index('--out') + 1]) if '--out' in args else folder / 'baseline.json'
    if mode == 'snapshot':
        data = snapshot(folder)
        out.write_text(json.dumps(data, indent=2) + '\n')
        counts = {tool: len(items) for tool, items in data['tools'].items()}
        print(f"baseline scritta in {out}: {sum(counts.values())} finding noti {counts}")
        sys.exit(0)
    try:
        baseline = load(Path(args[args.index('--baseline') + 1]) if '--baseline' in args else folder / 'baseline.json')
    except Exception as error:
        print(f'baseline non disponibile: {error}', file=sys.stderr)
        sys.exit(2)
    policy = policy_of()
    diff = compare(folder, baseline, policy)
    new = {tool: rows['new'] for tool, rows in diff.items() if rows['new']}
    print(json.dumps({'baseline': baseline['created'], 'new': new,
                      'known': {tool: len(rows['known']) for tool, rows in diff.items()}}, indent=2))
    sys.exit(1 if new else 0)
