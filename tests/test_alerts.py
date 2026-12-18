"""Test delle regole di allarme: soglie, streak e durata. Nessun accesso alla piattaforma."""
import unittest

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'scripts'))
import alerts


LIMITS = {'gate_error_streak': 2, 'db_age_warn_hours': 20, 'duration_factor': 2.0,
          'duration_window': 5, 'publish_errors': 1}


def row(exit_code, total_ms=10000, profile='bad'):
    return {'profile': profile, 'timestamp': '2026-12-17T12:00:00Z',
            'gate': {'exit': exit_code}, 'db': {'age_hours': 2}, 'total_ms': total_ms}


def metrics(age=2.0, errors=0, scanners=None, total=10000):
    return {'profile': 'bad', 'db': {'age_hours': age}, 'publish_errors': errors,
            'scanners': scanners if scanners is not None else {'sca': {'ok': True}},
            'total_ms': total}


class TestAlerts(unittest.TestCase):

    def test_quiet_history_has_no_alerts(self):
        self.assertEqual(alerts.evaluate([row(0), row(1)], metrics(), LIMITS), [])

    def test_repeated_gate_error_is_an_alert(self):
        found = alerts.evaluate([row(0), row(2), row(2)], metrics(), LIMITS)
        self.assertEqual([rule for rule, _ in found], ['gate_error_streak'])

    def test_single_gate_error_is_not_enough(self):
        self.assertEqual(alerts.evaluate([row(0), row(2)], metrics(), LIMITS), [])

    def test_old_database_is_an_alert(self):
        found = alerts.evaluate([row(0)], metrics(age=21.5), LIMITS)
        self.assertEqual([rule for rule, _ in found], ['db_age'])

    def test_publish_errors_are_an_alert(self):
        found = alerts.evaluate([row(0)], metrics(errors=1), LIMITS)
        self.assertEqual([rule for rule, _ in found], ['publish_errors'])

    def test_failed_scanner_is_an_alert(self):
        found = alerts.evaluate([row(0)], metrics(scanners={'sca': {'ok': True}, 'dast': {'ok': False}}), LIMITS)
        self.assertEqual([rule for rule, _ in found], ['scanner_ok'])

    def test_duration_needs_a_median_and_doubles_it(self):
        slow = metrics(total=30000)
        rows = [row(0, total_ms=10000)] * 4
        found = alerts.evaluate(rows + [row(0, total_ms=30000)], slow, LIMITS)
        self.assertEqual([rule for rule, _ in found], ['duration'])
        # Sotto il doppio della mediana non è un allarme.
        self.assertEqual(alerts.evaluate(rows + [row(0, total_ms=15000)], metrics(total=15000), LIMITS), [])
        # Con due sole run precedenti la mediana non è rappresentativa: nessun allarme.
        self.assertEqual(alerts.evaluate([row(0), row(0), row(0, total_ms=30000)],
                                         metrics(total=30000), LIMITS), [])

    def test_thresholds_come_from_the_policy(self):
        import json, tempfile
        with tempfile.TemporaryDirectory() as folder:
            path = pathlib.Path(folder) / 'policy.json'
            path.write_text(json.dumps({'alerts': {'db_age_warn_hours': 5}}))
            limits = alerts.thresholds(path)
        self.assertEqual(limits['db_age_warn_hours'], 5)
        self.assertEqual(limits['gate_error_streak'], 2)  # default conservato


if __name__ == '__main__':
    unittest.main()
