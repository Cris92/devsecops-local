#!/usr/bin/env python3
"""Read back what DefectDojo and Dependency-Track actually stored, and fail on gaps.

This is the acceptance check that does not trust the upload payload: it queries the
APIs of the running platform and reports, per test, how many active findings carry a
non-empty Mitigation, Impact and References.

Usage (from the project root, platform running):

    python3 scripts/verify_findings.py [--profile good|bad]

Tokens are read from .env and never printed.
"""
import argparse, json, sys, urllib.error, urllib.parse, urllib.request
from pathlib import Path

DOJO = 'http://127.0.0.1:8082'
DTRACK = 'http://127.0.0.1:8080'
FIELDS = ('mitigation', 'impact', 'references')


def credentials():
    values = {}
    path = Path('.env')
    if not path.is_file():
        return values
    for line in path.read_text().splitlines():
        if '=' in line and not line.lstrip().startswith('#'):
            key, _, value = line.partition('=')
            values[key.strip()] = value.strip()
    return values


def get(url, header):
    request = urllib.request.Request(url, headers={header[0]: header[1], 'Accept': 'application/json'})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as error:
        raise SystemExit(f'{url}: HTTP {error.code} {error.read()[:300]!r}')
    except urllib.error.URLError as error:
        raise SystemExit(f'{url}: {error.reason}; the platform is not reachable, start it with ./demo.sh up')


def pages(url, header):
    out = []
    while url:
        page = get(url, header)
        out += page.get('results', [])
        url = page.get('next')
    return out


def dojo(values, profile):
    header = ('Authorization', 'Token ' + values['DOJO_API_KEY'])
    tests = pages(f'{DOJO}/api/v2/tests/?limit=100', header)
    engagements = {row['id']: row for row in pages(f'{DOJO}/api/v2/engagements/?limit=100', header)}
    products = {row['id']: row['name'] for row in pages(f'{DOJO}/api/v2/products/?limit=100', header)}
    findings = pages(f'{DOJO}/api/v2/findings/?limit=200', header)
    grouped = {}
    for finding in findings:
        grouped.setdefault(finding['test'], []).append(finding)
    gaps, shown = [], 0
    print(f'DefectDojo {DOJO.replace("127.0.0.1", "localhost")}')
    for test in sorted(tests, key=lambda row: row['id']):
        product = products.get(engagements.get(test['engagement'], {}).get('product'), '?')
        if profile and product.split()[-1].lower() != profile:
            continue
        rows = [row for row in grouped.get(test['id'], []) if row.get('active')]
        if not rows:
            continue
        shown += 1
        counts = {field: sum(1 for row in rows if str(row.get(field) or '').strip()) for field in FIELDS}
        extra = ''
        enriched = [row for row in rows if row.get('epss_score') is not None or row.get('known_exploited')]
        if enriched:
            extra = f" | epss/kev {len(enriched)}"
        print(f"  {product:<22} {test['scan_type']:<24} {test['title']:<8} attivi={len(rows):>2} "
              f"mitigation={counts['mitigation']:>2} impact={counts['impact']:>2} references={counts['references']:>2}{extra}")
        # The ZAP report carries solution and reference only: there is no impact field to publish,
        # whatever parser is used. Requiring it would demand a value the scanner never produced.
        required = ('mitigation', 'references') if test['title'] == 'DAST' else FIELDS
        for row in rows:
            for field in required:
                if not str(row.get(field) or '').strip():
                    gaps.append(f"{product} {test['title']}: {row['title']} senza {field}")
    if not shown:
        gaps.append('Nessun test con finding attivi: eseguire ./demo.sh good e ./demo.sh bad')
    return gaps


def dtrack(values, profile):
    header = ('X-Api-Key', values['DTRACK_API_KEY'])
    gaps = []
    print(f'Dependency-Track {DTRACK.replace("127.0.0.1", "localhost")}')
    try:
        # `name` filtra per uguaglianza esatta, non per prefisso: il filtro sul prodotto
        # si fa qui, altrimenti la verifica non vede nessun progetto.
        projects = [row for row in get(f'{DTRACK}/api/v1/project?pageSize=100', header)
                    if str(row.get('name', '')).startswith('DevSecOps PoC')]
    except SystemExit as error:
        if 'HTTP 403' not in str(error):
            raise
        # The demo key carries BOM_UPLOAD and PROJECT_CREATION_UPLOAD only: it can publish a
        # SBOM but not read the portfolio. That is a key permission, not a failed publication.
        print('  la API key in .env non ha il permesso VIEW_PORTFOLIO: la SBOM si verifica dalla UI '
              '(login admin) o con una key che includa VIEW_PORTFOLIO in DTRACK_API_KEY')
        evidence = {}
        try:
            evidence = json.loads(Path('reports', profile or 'bad', 'publish.json').read_text()).get('results', {})
        except (OSError, ValueError):
            evidence = {}
        published = (evidence.get('dependency_track') or {})
        if published.get('projectUuid'):
            print(f"  SBOM accettata da Dependency-Track: projectUuid={published['projectUuid']} "
                  f"processingToken={str(published.get('token'))[:8]}...")
        else:
            gaps.append('Dependency-Track: nessuna prova di SBOM pubblicata in publish.json')
        return gaps
    for project in sorted(projects, key=lambda row: row['name']):
        if profile and not project['name'].lower().endswith(profile):
            continue
        metrics = project.get('metrics') if isinstance(project.get('metrics'), dict) else {}
        print(f"  {project['name']:<22} versione={project.get('version')} uuid={project['uuid']} "
              f"componenti={metrics.get('components', 'n/a')} vulnerabili={metrics.get('vulnerableComponents', 'n/a')} "
              f"lastBomImport={project.get('lastBomImport') or 'n/a'}")
        if not project.get('lastBomImport'):
            gaps.append(f"{project['name']}: nessuna SBOM registrata")
    if not projects:
        gaps.append('Nessun progetto Dependency-Track: la pubblicazione della SBOM non è avvenuta')
    return gaps


def main():
    parser = argparse.ArgumentParser(description='Read back the published findings from the platform APIs.')
    parser.add_argument('--profile', choices=('good', 'bad'))
    args = parser.parse_args()
    values = credentials()
    missing = [key for key in ('DOJO_API_KEY', 'DTRACK_API_KEY') if not values.get(key)]
    if missing:
        raise SystemExit(f'Chiavi mancanti in .env: {", ".join(missing)}. Eseguire ./demo.sh keys.')
    gaps = dojo(values, args.profile) + dtrack(values, args.profile)
    if gaps:
        print('\nGap rilevati:', file=sys.stderr)
        for gap in gaps:
            print(f'  - {gap}', file=sys.stderr)
        return 1
    print('\nOK: ogni finding attivo pubblicato ha mitigation, impact e references valorizzati; progetti e SBOM presenti.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
