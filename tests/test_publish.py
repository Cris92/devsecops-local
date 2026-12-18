import json, tempfile, unittest, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import intel, publish

SAST = {'results': [{'check_id': 'opt.poc.config.poc-python-eval', 'path': '/work/fixtures/bad/source/app.py',
                     'start': {'line': 3},
                     'extra': {'severity': 'ERROR', 'message': 'Dynamic eval on input is unsafe.',
                               'metadata': {'cwe': ['CWE-95'], 'owasp': ['A03:2021 - Injection'],
                                            'references': ['https://cwe.mitre.org/data/definitions/95.html'],
                                            'remediation': 'Usare ast.literal_eval al posto di eval.',
                                            'impact': 'Esecuzione di codice arbitrario.'}}}]}
SECRETS = [{'RuleID': 'poc-fake-token', 'Description': 'demo token', 'File': '/work/fixtures/bad/source/example.env',
            'StartLine': 1, 'Match': 'REDACTED', 'Secret': 'NEVER PUBLISH', 'Fingerprint': 'fixtures/bad/source/example.env:poc-fake-token:1'}]
IAC = {'check_type': 'dockerfile', 'results': {'failed_checks': [{
    'check_id': 'CKV_DOCKER_2', 'check_name': 'Ensure that HEALTHCHECK instructions have been added',
    'file_path': '/Dockerfile', 'repo_file_path': '/fixtures/bad/infra/Dockerfile', 'file_line_range': [1, 2],
    'resource': '/Dockerfile.', 'severity': None, 'code_block': [[1, 'FROM python:3.12-slim-bookworm\n']]}]}}
SCA = {'SchemaVersion': 2, 'Results': [{'Target': 'requirements.txt', 'Class': 'lang-pkgs', 'Type': 'pip', 'Vulnerabilities': [{
    'VulnerabilityID': 'CVE-2021-33503', 'PkgName': 'urllib3', 'InstalledVersion': '1.26.4', 'FixedVersion': '1.26.5',
    'Severity': 'HIGH', 'SeveritySource': 'ghsa', 'Status': 'fixed', 'Title': 'ReDoS in authority parsing',
    'PrimaryURL': 'https://avd.aquasec.com/nvd/cve-2021-33503', 'CweIDs': ['CWE-400'],
    'References': ['https://example.invalid/advisory'],
    'CVSS': {'nvd': {'V3Vector': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H', 'V3Score': 7.5}}}, {
    'VulnerabilityID': 'CVE-2099-0001', 'PkgName': 'nofix', 'InstalledVersion': '0.1', 'Severity': 'MEDIUM',
    'Status': 'affected', 'CweIDs': []}]}]}
DAST = {'site': [{'@name': 'http://target:8080', 'alerts': [{
    'pluginid': '10020', 'name': 'Missing anti-clickjacking header', 'riskcode': '2', 'cweid': '1021',
    'desc': '<p>Response lacks an X-Frame-Options header.</p>', 'solution': '<p>Send the header.</p>',
    'reference': '<p>https://example.invalid/zap</p>'}]}]}


class PublishConversion(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name) / 'reports'
        self.folder = self.base / 'bad'
        self.folder.mkdir(parents=True)
        for name, data in (('sast', SAST), ('secrets', SECRETS), ('iac', IAC), ('sca', SCA), ('dast', DAST),
                           ('binary', {'pie': False, 'nx': True, 'full_relro': False, 'canary': True})):
            (self.folder / f'{name}.json').write_text(json.dumps(data))
        self.intel = self.base / 'intel'
        self.intel.mkdir()
        (self.intel / 'epss.json').write_text(json.dumps({'model_version': 'v2026.06.15', 'score_date': '2026-12-16',
                                                          'scores': {'CVE-2021-33503': [0.02859, 0.8743]}}))
        (self.intel / 'kev.json').write_text(json.dumps({'catalog_version': '2026.12.16',
                                                         'vulnerabilities': {'CVE-2099-0001': {'date_added': '2021-11-03', 'ransomware': 'Known'}}}))
        (self.intel / 'cwe-index.json').write_text(json.dumps({'version': '5.1', 'weaknesses': {
            'CWE-400': {'name': 'Uncontrolled Resource Consumption', 'description': 'Not enough control.', 'mitigations': ['m1']}}}))
        self.items = publish.findings(self.folder, publish.library(), intel.load(self.intel))

    def tearDown(self):
        self.tmp.cleanup()

    def test_conversion(self):
        self.assertEqual(self.items['SAST'][0]['cwe'], 95)
        self.assertEqual(self.items['SAST'][0]['severity'], 'High')
        self.assertEqual(self.items['SAST'][0]['file_path'], 'fixtures/bad/source/app.py')
        self.assertEqual(len(self.items['Binary']), 2)
        self.assertEqual(self.items['IaC'][0]['line'], 1)
        self.assertEqual(self.items['SCA'][0]['severity'], 'High')
        self.assertEqual(self.items, publish.findings(self.folder, publish.library(), intel.load(self.intel)))

    def test_every_finding_carries_remediation(self):
        for tool, rows in self.items.items():
            for row in rows:
                self.assertTrue(row.get('mitigation'), f'{tool}: {row["title"]} senza mitigation')
                self.assertTrue(row.get('references'), f'{tool}: {row["title"]} senza references')
                self.assertTrue(row.get('impact'), f'{tool}: {row["title"]} senza impact')

    def test_semgrep_metadata_becomes_remediation(self):
        row = self.items['SAST'][0]
        self.assertEqual(row['mitigation'], 'Usare ast.literal_eval al posto di eval.')
        self.assertEqual(row['vuln_id_from_tool'], 'opt.poc.config.poc-python-eval')
        self.assertIn('https://cwe.mitre.org/data/definitions/95.html', row['references'])

    def test_secret_value_never_published(self):
        self.assertNotIn('NEVER PUBLISH', json.dumps(self.items))
        self.assertEqual(self.items['Secrets'][0]['cwe'], 798)
        self.assertIn('revocare', self.items['Secrets'][0]['mitigation'].lower())

    def test_trivy_fields_and_enrichment(self):
        row = self.items['SCA'][0]
        self.assertEqual(row['cvssv3'], 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H')
        self.assertEqual(row['cvssv3_score'], 7.5)
        self.assertEqual(row['fix_version'], '1.26.5')
        self.assertIs(row['fix_available'], True)
        self.assertEqual(row['vulnerability_ids'], ['CVE-2021-33503'])
        self.assertEqual(row['component_name'], 'urllib3')
        self.assertAlmostEqual(row['epss_score'], 0.02859)
        self.assertIn('CWE-400', row['impact'])
        self.assertIn('1.26.5', row['mitigation'])
        self.assertNotIn('known_exploited', row)

    def test_cve_without_fix_states_that_no_fix_is_reported(self):
        row = [r for r in self.items['SCA'] if r['vuln_id_from_tool'] == 'CVE-2099-0001'][0]
        self.assertIs(row['fix_available'], False)
        self.assertIn('non riporta una versione corretta', row['mitigation'])
        self.assertIs(row['known_exploited'], True)
        self.assertEqual(row['kev_date'], '2021-11-03')
        self.assertIs(row['ransomware_used'], True)

    def test_missing_intel_cache_publishes_without_inventing(self):
        empty = publish.findings(self.folder, publish.library(), intel.load(self.base / 'missing'))
        for row in empty['SCA']:
            self.assertNotIn('epss_score', row)
            self.assertNotIn('known_exploited', row)
            self.assertNotIn('CWE-400', row.get('impact', ''))
        self.assertTrue(empty['SCA'][0]['mitigation'])

    def test_zap_fallback_keeps_solution_as_mitigation(self):
        rows = publish.dast_generic(self.folder, publish.library())
        self.assertEqual(rows[0]['mitigation'], 'Send the header.')
        self.assertEqual(rows[0]['cwe'], 1021)
        self.assertNotIn('<p>', rows[0]['description'])


if __name__ == '__main__':
    unittest.main()
