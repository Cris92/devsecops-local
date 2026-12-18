"""Metriche di una run: durata, esito del gate, freschezza del DB, finding pubblicati.

Serve a rispondere alle domande che si fanno davvero in esercizio: quanto dura una run, quali
scanner rallentano, da quanto tempo il gate e' rosso, quanti finding nuovi entrano. Il formato
Prometheus e' un textfile: un node_exporter con ``--collector.textfile.directory`` lo espone
senza altro codice.
"""
import datetime
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read(path):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return None


def collect(profile):
    folder = ROOT / 'reports' / profile
    status = read(folder / 'core-status.json') or {}
    gate = read(folder / 'gate.json') or {}
    db = (read(folder / 'trivy-db.json') or {}).get('VulnerabilityDB') or {}
    publish = read(folder / 'publish.json') or {}
    dast = read(folder / 'dast-status.json') or {}

    scanners = {}
    for name, value in status.items():
        scanners[name] = {'ok': value.get('ok') is True, 'ms': value.get('ms'), 'exit': value.get('exit')}
    if dast.get('ms') is not None:
        scanners['dast'] = {'ok': dast.get('exit') == 0, 'ms': dast.get('ms'), 'exit': dast.get('exit')}

    total_ms = sum(v['ms'] for v in scanners.values() if isinstance(v.get('ms'), int))
    evidence = gate.get('evidence') or {}
    baseline = evidence.get('baseline') or {}
    counts = {tool: (value or {}).get('findings') for tool, value in (publish.get('counts') or {}).items()}

    return {
        'profile': profile,
        'timestamp': datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z'),
        'gate': {'exit': gate.get('exit'), 'failing_checks': sorted(k for k, v in (gate.get('checks') or {}).items() if not v),
                 'errors': len(gate.get('errors') or []),
                 'new': sum(len(v) for v in (baseline.get('new') or {}).values()) if baseline else None,
                 'known': sum((baseline.get('known') or {}).values()) if baseline else None,
                 'baseline_age_days': baseline.get('age_days')},
        'db': {'age_hours': (evidence.get('trivy_db') or {}).get('age_hours'),
               'next_update': db.get('NextUpdate'), 'updated_at': db.get('UpdatedAt')},
        'scanners': scanners,
        'total_ms': total_ms,
        'findings': counts,
        'publish_errors': len(publish.get('errors') or []),
    }


def prometheus(profile, data):
    lines = []
    def emit(name, help_text, rows):
        lines.append(f'# HELP {name} {help_text}')
        lines.append(f'# TYPE {name} gauge')
        for labels, value in rows:
            if value is None:
                continue
            lines.append(f'{name}{labels} {value}')
    emit('devsecops_gate_exit', 'Exit code of the security gate (0 pass, 1 policy, 2 error)',
         [(f'{{profile="{profile}"}}', data['gate']['exit'])])
    emit('devsecops_gate_new_findings', 'Blocking findings not present in the baseline',
         [(f'{{profile="{profile}"}}', data['gate']['new'])])
    emit('devsecops_trivy_db_age_hours', 'Age in hours of the vulnerability database used',
         [(f'{{profile="{profile}"}}', data['db']['age_hours'])])
    emit('devsecops_run_duration_ms', 'Sum of the measured scanner durations',
         [(f'{{profile="{profile}"}}', data['total_ms'] or None)])
    emit('devsecops_scanner_duration_ms', 'Duration of a single scanner',
         [(f'{{profile="{profile}",scanner="{name}"}}', value.get('ms')) for name, value in data['scanners'].items()])
    emit('devsecops_scanner_ok', 'Whether the scanner completed successfully',
         [(f'{{profile="{profile}",scanner="{name}"}}', 1 if value.get('ok') else 0) for name, value in data['scanners'].items()])
    emit('devsecops_findings', 'Findings published to DefectDojo for this tool',
         [(f'{{profile="{profile}",tool="{tool}"}}', value) for tool, value in data['findings'].items()])
    return '\n'.join(lines) + '\n'


def main(profile):
    data = collect(profile)
    folder = ROOT / 'reports' / profile
    (folder / 'metrics.json').write_text(json.dumps(data, indent=2) + '\n')
    out = ROOT / 'reports' / 'metrics'
    out.mkdir(exist_ok=True)
    (out / f'{profile}.prom').write_text(prometheus(profile, data))
    history = ROOT / 'reports' / 'history.jsonl'
    with history.open('a') as stream:
        stream.write(json.dumps({k: data[k] for k in ('profile', 'timestamp', 'gate', 'db', 'total_ms')}) + '\n')
    gate = data['gate']
    print(f"metriche {profile}: gate {gate['exit']}, {data['total_ms'] / 1000:.1f}s, "
          f"DB {data['db']['age_hours']}h, nuovi {gate['new']} noti {gate['known']}, "
          f"finding {data['findings']}")
    return 0 if gate['exit'] in (0, 1) else 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1]))
