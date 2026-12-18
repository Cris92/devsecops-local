import json, os, tempfile, unittest, sys, datetime
from unittest import mock
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]; sys.path.insert(0,str(ROOT/'scripts'))
from gate import evaluate
from binary import audit
POLICY=json.loads((ROOT/'config/policy.json').read_text())
def db_stamp(updated_hours_ago=1, next_update_hours=12):
    now=datetime.datetime.now(datetime.timezone.utc)
    iso=lambda d: d.strftime('%Y-%m-%dT%H:%M:%S.000000000Z')
    return {'VulnerabilityDB':{'UpdatedAt':iso(now-datetime.timedelta(hours=updated_hours_ago)),
                               'NextUpdate':iso(now+datetime.timedelta(hours=next_update_hours))}}
class TestGate(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.dir=Path(self.tmp.name)
        self.write('core-status',{n:{'ok':True} for n in ('sast','secrets','iac','dependencies','compile','binary','sbom','sca')})
        self.write('sast',{'results':[],'errors':[]}); self.write('secrets',[])
        self.write('iac',{'summary':{},'results':{'passed_checks':[{}],'failed_checks':[]}})
        self.write('binary',{n:True for n in POLICY['binary_required']}); self.write('sbom',{'bomFormat':'CycloneDX','specVersion':'1.6','components':[]}); self.write('sca',{'SchemaVersion':2,'Results':[]})
        self.write('dast',{'site':[{'@name':'http://target:8080','alerts':[]}]}); self.write('dast-status',{'exit':0})
        self.write('trivy-db',db_stamp())
    def tearDown(self): self.tmp.cleanup()
    def write(self,n,d): (self.dir/f'{n}.json').write_text(json.dumps(d))
    def test_clean(self): self.assertEqual(evaluate(self.dir,POLICY)['exit'],0)
    def test_finding(self):
        self.write('sast',{'errors':[],'results':[{'check_id':'x','extra':{'severity':'ERROR'}}]}); self.assertEqual(evaluate(self.dir,POLICY)['exit'],1)
    def test_error(self):
        (self.dir/'sca.json').unlink(); self.assertEqual(evaluate(self.dir,POLICY)['exit'],2)
    def test_gate_only_dast(self):
        # In pipeline il job DAST non ha i report degli altri scanner: non deve fallire per questo.
        for n in ('sast','secrets','iac','binary','sbom','sca','trivy-db'):
            (self.dir/f'{n}.json').unlink()
        with mock.patch.dict(os.environ,{'POC_GATE_ONLY':'dast'}):
            self.assertEqual(evaluate(self.dir,POLICY)['exit'],0)
    def test_gate_only_unknown(self):
        with mock.patch.dict(os.environ,{'POC_GATE_ONLY':'dast,typod'}), self.assertRaises(ValueError):
            evaluate(self.dir,POLICY)
    def test_dast_target_override(self):
        self.write('dast',{'site':[{'@name':'https://review-12.staging.example.com','alerts':[]}]})
        with mock.patch.dict(os.environ,{'POC_DAST_EXPECT_HOST':'review-12.staging.example.com'}):
            self.assertEqual(evaluate(self.dir,POLICY)['exit'],0)
        # Senza dichiarazione l'host inatteso resta un errore, non un pass silenzioso.
        self.assertEqual(evaluate(self.dir,POLICY)['exit'],2)
    def test_dast_error(self):
        self.write('dast-status',{'exit':3}); self.assertEqual(evaluate(self.dir,POLICY)['exit'],2)
    def test_stale_db_blocks_pass(self):
        self.write('trivy-db',db_stamp(updated_hours_ago=2,next_update_hours=-1))
        result=evaluate(self.dir,POLICY)
        self.assertEqual(result['exit'],2)
        self.assertTrue(any('scaduto' in e for e in result['errors']))
    def test_old_db_blocks_pass(self):
        self.write('trivy-db',db_stamp(updated_hours_ago=POLICY['trivy_db_max_age_hours']+5,next_update_hours=12))
        result=evaluate(self.dir,POLICY)
        self.assertEqual(result['exit'],2)
        self.assertTrue(any('troppo vecchio' in e for e in result['errors']))
    def test_missing_db_metadata_blocks_pass(self):
        (self.dir/'trivy-db.json').unlink(); self.assertEqual(evaluate(self.dir,POLICY)['exit'],2)
    def test_real_binaries(self):
        for p in ('good','bad'):
            self.assertEqual(audit(ROOT/f'fixtures/{p}/bin/demo-linux-amd64'),{n:p=='good' for n in POLICY['binary_required']})
if __name__=='__main__': unittest.main()
