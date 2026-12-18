"""La baseline deve riconoscere lo stesso finding che DefectDojo riconosce, e il gate deve
bloccare solo i nuovi. Se le identita' divergono, la modalita' PR diventa un semaforo casuale."""
import datetime, json, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import baseline, ids, publish
from gate import evaluate

POLICY = json.loads((ROOT / 'config/policy.json').read_text())


def db_stamp(hours_ago=1, next_hours=12):
    now = datetime.datetime.now(datetime.timezone.utc)
    iso = lambda d: d.strftime('%Y-%m-%dT%H:%M:%S.000000000Z')
    return {'VulnerabilityDB': {'UpdatedAt': iso(now - datetime.timedelta(hours=hours_ago)),
                                'NextUpdate': iso(now + datetime.timedelta(hours=next_hours))}}


def sample_reports(folder, extra_sast=None, extra_vuln=None):
    """Report minimi ma completi dal punto di vista dei campi usati per l'identita'."""
    folder.mkdir(parents=True, exist_ok=True)
    def write(name, data):
        (folder / f'{name}.json').write_text(json.dumps(data))
    sast = [{'check_id': 'python.lang.security.audit.eval-detected.eval-detected',
             'path': '/work/fixtures/bad/source/app.py',
             'start': {'line': 12}, 'extra': {'severity': 'ERROR', 'message': 'eval detected', 'metadata': {}}}]
    if extra_sast:
        sast.append(extra_sast)
    write('sast', {'results': sast, 'errors': []})
    write('secrets', [{'RuleID': 'aws-access-token', 'File': 'source/config.py', 'StartLine': 3,
                       'Description': 'AWS token', 'Fingerprint': 'source/config.py:aws-access-token:3'}])
    write('iac', {'check_type': 'dockerfile', 'summary': {'parsing_errors': 0},
                  'results': {'passed_checks': [{'check_id': 'CKV_DOCKER_1'}],
                              'failed_checks': [{'check_id': 'CKV_DOCKER_2', 'check_name': 'healthcheck',
                                                 'file_path': '/work/fixtures/bad/infra/Dockerfile',
                                                 'repo_file_path': 'fixtures/bad/infra/Dockerfile',
                                                 'file_line_range': [4, 6], 'resource': 'FROM', 'severity': None}]}})
    write('binary', {name: (True if name == 'pie' else False) for name in POLICY['binary_required']})
    write('sbom', {'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'components': []})
    vulns = [{'VulnerabilityID': 'CVE-2021-33503', 'PkgName': 'urllib3', 'InstalledVersion': '1.26.4',
              'Severity': 'HIGH', 'Title': 'ReDoS'}]
    if extra_vuln:
        vulns.append(extra_vuln)
    write('sca', {'SchemaVersion': 2, 'Results': [{'Target': 'artifact/vendor/urllib3', 'Class': 'lang-pkgs', 'Vulnerabilities': vulns}]})
    write('dast', {'site': [{'@name': 'http://target:8080', 'alerts': [{'pluginid': '10020', 'riskcode': 2, 'name': 'CSP'}]}]})
    write('dast-status', {'exit': 0, 'ms': 10})
    write('core-status', {n: {'ok': True, 'ms': 5} for n in ('sast', 'secrets', 'iac', 'dependencies', 'compile', 'binary', 'sbom', 'sca')})
    write('trivy-db', db_stamp())


class TestIdentity(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.folder = Path(self.tmp.name) / 'bad'
        sample_reports(self.folder)

    def tearDown(self):
        self.tmp.cleanup()

    def test_published_ids_and_baseline_ids_agree(self):
        published = publish.findings(self.folder, knowledge={}, intel_data={})
        known = baseline.blockers(self.folder, POLICY)
        for tool in ('SAST', 'Secrets', 'IaC', 'Binary', 'SCA'):
            with self.subTest(tool=tool):
                self.assertEqual({r['unique_id_from_tool'] for r in published[tool]},
                                 {r['id'] for r in known[tool]},
                                 f'identita diverse per {tool}: baseline e DefectDojo non concordano')

    def test_dast_fallback_ids_agree(self):
        rows = publish.dast_generic(self.folder, knowledge={})
        self.assertEqual({r['unique_id_from_tool'] for r in rows},
                         {r['id'] for r in baseline.blockers(self.folder, POLICY)['DAST']})


class TestBaselineGate(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.folder = Path(self.tmp.name) / 'bad'
        sample_reports(self.folder)

    def tearDown(self):
        self.tmp.cleanup()

    def test_without_baseline_the_gate_blocks_on_known_findings(self):
        self.assertEqual(evaluate(self.folder, POLICY)['exit'], 1)

    def test_baseline_of_the_same_reports_passes(self):
        result = evaluate(self.folder, POLICY, baseline.snapshot(self.folder, POLICY))
        self.assertEqual(result['exit'], 0, result['errors'])
        self.assertEqual(result['evidence']['baseline']['new'], {})

    def test_new_finding_blocks_even_with_a_baseline(self):
        known = baseline.snapshot(self.folder, POLICY)
        sample_reports(self.folder, extra_sast={'check_id': 'python.lang.security.audit.exec-detected',
                                                'path': '/work/fixtures/bad/source/app.py',
                                                'start': {'line': 30}, 'extra': {'severity': 'ERROR', 'metadata': {}}})
        result = evaluate(self.folder, POLICY, baseline=known)
        self.assertEqual(result['exit'], 1)
        self.assertEqual(len(result['evidence']['baseline']['new']['SAST']), 1)
        self.assertEqual(sorted(result['evidence']['baseline']['known']), ['Binary', 'DAST', 'IaC', 'SAST', 'SCA', 'Secrets'])

    def test_new_cve_blocks_even_with_a_baseline(self):
        known = baseline.snapshot(self.folder, POLICY)
        sample_reports(self.folder, extra_vuln={'VulnerabilityID': 'CVE-2022-40897', 'PkgName': 'setuptools',
                                                'InstalledVersion': '59.6.0', 'Severity': 'HIGH'})
        result = evaluate(self.folder, POLICY, baseline=known)
        self.assertEqual(result['exit'], 1)
        self.assertIn('SCA', result['evidence']['baseline']['new'])

    def test_stale_baseline_is_an_operational_error(self):
        known = baseline.snapshot(self.folder, POLICY)
        old = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=POLICY['baseline_max_age_days'] + 2))
        known['created'] = old.isoformat().replace('+00:00', 'Z')
        result = evaluate(self.folder, POLICY, baseline=known)
        self.assertEqual(result['exit'], 2)
        self.assertTrue(any('baseline troppo vecchia' in e for e in result['errors']))

    def test_unreadable_baseline_is_an_operational_error(self):
        with self.assertRaises(Exception):
            baseline.load(Path(self.tmp.name) / 'assente.json')


class TestDojoTriage(unittest.TestCase):
    """Il triage umano decide cosa resta fuori dalla baseline: senza questa regola ogni falso
    positivo chiuso in DefectDojo tornerebbe a bloccare la pull request successiva."""

    def test_active_finding_is_kept(self):
        self.assertTrue(baseline.baseline_keeps({'active': True}))

    def test_false_positive_is_kept(self):
        self.assertTrue(baseline.baseline_keeps({'active': False, 'false_p': True}))

    def test_risk_accepted_and_duplicate_and_out_of_scope_are_kept(self):
        for key in ('risk_accepted', 'duplicate', 'out_of_scope'):
            with self.subTest(key=key):
                self.assertTrue(baseline.baseline_keeps({'active': False, key: True}))

    def test_fixed_finding_is_dropped_so_a_regression_blocks(self):
        self.assertFalse(baseline.baseline_keeps({'active': False, 'is_mitigated': True}))


if __name__ == '__main__':
    unittest.main()
