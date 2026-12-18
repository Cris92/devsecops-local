"""Valuta gli allarmi sulle metriche di run già prodotte.

Le metriche esistono per essere guardate: questo script è il controllo schedulabile (cron o job CI)
che trasforma `reports/history.jsonl` e `reports/<profilo>/metrics.json` in un esito 0/1. Non
raccoglie nulla di nuovo e non tocca la piattaforma: legge solo file locali, quindi può girare
anche dove non c'è accesso ai servizi.

Regole (soglie in ``config/policy.json`` -> ``alerts``):

* ``gate_error_streak``  run consecutive con gate 2 (errore, non policy): la piattaforma non sta
  misurando, e un errore ripetuto non è un finding;
* ``db_age_warn_hours``  anzianità del database CVE usato nell'ultima run: allarme prima che il gate
  blocchi per dati vecchi;
* ``duration_factor``    durata dell'ultima run oltre N volte la mediana delle precedenti;
* ``publish_errors``     finding non pubblicati nell'ultima run (persi per il triage);
* ``scanner_ok``         scanner fallito nell'ultima run.

Exit: 0 nessun allarme, 1 almeno un allarme, 2 dati insufficienti per valutare.
"""
import json
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_THRESHOLDS = {
    'gate_error_streak': 2,
    'db_age_warn_hours': 20,
    'duration_factor': 2.0,
    'duration_window': 10,
    'publish_errors': 1,
}


def read_json(path):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return None


def history(path):
    rows = []
    try:
        for line in Path(path).read_text().splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except ValueError:
                continue
    except OSError:
        return rows
    return rows


def thresholds(policy_path=None):
    policy = read_json(policy_path or ROOT / 'config' / 'policy.json') or {}
    found = dict(DEFAULT_THRESHOLDS)
    found.update(policy.get('alerts') or {})
    return found


def evaluate(rows, metrics, limits):
    """Ritorna la lista degli allarmi: (regola, dettaglio). Nessun effetto collaterale."""
    alerts = []
    streak = int(limits.get('gate_error_streak', 2))
    if streak > 0 and len(rows) >= streak:
        tail = rows[-streak:]
        if all((row.get('gate') or {}).get('exit') == 2 for row in tail):
            alerts.append(('gate_error_streak',
                           f'gate 2 nelle ultime {streak} run: la piattaforma non sta misurando'))

    age = ((metrics or {}).get('db') or {}).get('age_hours')
    warn = limits.get('db_age_warn_hours')
    if isinstance(age, (int, float)) and warn is not None and age > float(warn):
        alerts.append(('db_age', f'database CVE vecchio di {age:.1f}h (soglia {float(warn):.0f}h)'))

    errors = (metrics or {}).get('publish_errors')
    allowed = int(limits.get('publish_errors', 1))
    if isinstance(errors, int) and errors >= allowed > 0:
        alerts.append(('publish_errors', f'{errors} errore/i di pubblicazione nell ultima run'))

    failed = sorted(name for name, value in ((metrics or {}).get('scanners') or {}).items()
                    if not (value or {}).get('ok'))
    if failed:
        alerts.append(('scanner_ok', 'scanner falliti: ' + ', '.join(failed)))

    factor = limits.get('duration_factor')
    window = int(limits.get('duration_window', 10))
    total = (metrics or {}).get('total_ms')
    previous = [row.get('total_ms') for row in rows[:-1] if isinstance(row.get('total_ms'), int)][-window:]
    if isinstance(total, int) and factor and len(previous) >= 3:
        median = statistics.median(previous)
        if median > 0 and total > float(factor) * median:
            alerts.append(('duration', f'{total / 1000:.1f}s contro mediana {median / 1000:.1f}s '
                                       f'(> {float(factor):.1f}x su {len(previous)} run)'))
    return alerts


def main(argv):
    policy_path = ROOT / 'config' / 'policy.json'
    profile = None
    for index, arg in enumerate(argv):
        if arg == '--policy' and index + 1 < len(argv):
            policy_path = Path(argv[index + 1])
        elif arg == '--profile' and index + 1 < len(argv):
            profile = argv[index + 1]

    limits = thresholds(policy_path)
    rows = history(ROOT / 'reports' / 'history.jsonl')
    if profile:
        rows = [row for row in rows if row.get('profile') == profile]
    if not rows:
        print('nessuna metrica in reports/history.jsonl: eseguire almeno una run', file=sys.stderr)
        return 2

    metrics = read_json(ROOT / 'reports' / profile / 'metrics.json') if profile else None
    if metrics is None:
        # Ultima run osservata: è quella che descrive lo stato attuale.
        last = rows[-1]
        metrics = read_json(ROOT / 'reports' / (last.get('profile') or '') / 'metrics.json')
    alerts = evaluate(rows, metrics or {}, limits)

    latest = rows[-1]
    print(f"ultima run: {latest.get('profile')} {latest.get('timestamp')} "
          f"gate {(latest.get('gate') or {}).get('exit')} "
          f"{((latest.get('total_ms') or 0) / 1000):.1f}s")
    if not alerts:
        print('nessun allarme')
        return 0
    for rule, detail in alerts:
        print(f'ALLARME {rule}: {detail}')
    return 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
