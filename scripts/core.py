"""Run independent scanners and record operational errors instead of hiding them."""
import json, os, shutil, subprocess, sys, time, urllib.request
from pathlib import Path

profile = sys.argv[1]
assert profile in ('good','bad')
root = Path('/work'); cfg = Path('/opt/poc/config')
output = root / 'reports' / profile; output.mkdir(parents=True, exist_ok=True)
fixture = root / 'fixtures' / profile
policy = json.loads((cfg / 'policy.json').read_text())
statuses = {}

def run(name, args, allowed=(0,), stdout_report=False):
    started = time.monotonic()
    try:
        p = subprocess.run([str(x) for x in args], text=True, capture_output=True, timeout=900)
        (output / (name+'.log')).write_text(p.stderr + ('\n'+p.stdout if not stdout_report else ''))
        if stdout_report: (output / (name+'.json')).write_text(p.stdout)
        statuses[name] = {'exit':p.returncode,'ok':p.returncode in allowed,'ms':int((time.monotonic()-started)*1000)}
        return p.returncode in allowed
    except Exception as e:
        statuses[name] = {'ok':False,'error':str(e),'ms':int((time.monotonic()-started)*1000)}
        return False

run('sast', ['semgrep','scan','--config',cfg/'semgrep.yml','--metrics=off','--disable-version-check','--json','--error',fixture/'source'], (0,1), True)
run('secrets', ['gitleaks','dir','--config',cfg/'gitleaks.toml','--redact=100','--report-format','json','--report-path',output/'secrets.json',fixture/'source'], (0,1))
if statuses['secrets']['ok'] and statuses['secrets']['exit']==0 and not (output/'secrets.json').exists():
    (output/'secrets.json').write_text('[]')
run('iac', ['checkov','--directory',fixture/'infra','--framework','dockerfile','--check',','.join(policy['iac_check_ids']),'--skip-download','--output','json'], (0,1), True)
artifact = output/'artifact'; artifact.mkdir(exist_ok=True)
shutil.copy(fixture/'source'/'app.py', artifact/'app.py')
# A real installed third-party distribution, not synthetic SBOM metadata.
if profile=='bad':
    (artifact/'requirements.txt').write_text('urllib3==1.26.4\n')
    run('dependencies', [sys.executable,'-m','pip','install','--no-index','--no-deps','--find-links','/opt/wheels','--target',artifact/'vendor','urllib3==1.26.4'])
else: statuses['dependencies']={'ok':True,'exit':0}
if run('compile', ['bash','/opt/poc/scripts/build-binary.sh',root/'fixtures/binary/demo.c',artifact/'demo',profile]):
    run('binary', [sys.executable,'/opt/poc/scripts/binary.py',artifact/'demo'], stdout_report=True)
if run('sbom', ['syft','scan',f'dir:{artifact}','-o','cyclonedx-json'], stdout_report=True):
    run('sca', ['trivy','fs','--server',os.environ['TRIVY_SERVER'],'--scanners','vuln','--format','json','--list-all-pkgs','--skip-version-check','--timeout','180s',artifact], stdout_report=True)
    if statuses['sca']['ok']:
        # Avoid a green scan if the intentionally installed package was not catalogued.
        report=json.loads((output/'sca.json').read_text())
        packages=[x.get('Name') for r in report.get('Results') or [] for x in (r.get('Packages') or [])]
        packages += [x.get('PkgName') for r in report.get('Results') or [] for x in (r.get('Vulnerabilities') or [])]
        if profile=='bad' and 'urllib3' not in packages: statuses['sca']={'ok':False,'error':'Expected fixture package not catalogued'}
    # Record the CVE database identity/age at scan time: the gate refuses to PASS on stale data.
    try:
        with urllib.request.urlopen(os.environ['TRIVY_SERVER'].rstrip('/')+'/version', timeout=15) as response:
            (output/'trivy-db.json').write_text(response.read().decode())
    except Exception as e:
        statuses['db_metadata']={'ok':False,'error':str(e)}
(output/'core-status.json').write_text(json.dumps(statuses,indent=2))
