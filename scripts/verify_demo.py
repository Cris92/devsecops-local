import json, sys
from pathlib import Path
expected={'sast':False,'secrets':False,'iac':False,'binary':False,'sbom':True,'sca':False,'dast':False}
good,bad=map(int,sys.argv[1:]); errors=[]
if (good,bad)!=(0,1): errors.append(f'expected exit codes (0,1), got {(good,bad)}')
try:
    report=json.loads(Path('/work/reports/bad/gate.json').read_text())
    if report['checks']!=expected: errors.append(f'unexpected bad checks: {report["checks"]}')
    policy=json.loads(Path('/opt/poc/config/policy.json').read_text())
    if policy['expected_bad_cve'] not in report['evidence']['sca']['all_ids']: errors.append('expected CVE not present in live DB report')
    if 'urllib3@1.26.4' not in report['evidence']['sbom']: errors.append('expected dependency missing from SBOM')
except Exception as e: errors.append(str(e))
result={'passed':not errors,'good_exit':good,'bad_exit':bad,'errors':errors}
Path('/work/reports/demo-result.json').write_text(json.dumps(result,indent=2))
print(json.dumps(result,indent=2)); sys.exit(0 if not errors else 2)
