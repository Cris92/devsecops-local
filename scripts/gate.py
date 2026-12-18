"""Exit 0 = pass, 1 = policy failure, 2 = tool/report error. No silent skips."""
import datetime, json, os, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import baseline as baseline_mod


def expected_dast_hosts():
    """Host su cui il DAST *doveva* girare, dichiarati e non dedotti: un DAST che scansiona
    l'host sbagliato e' peggio di nessun DAST. In pipeline ogni ambiente ha il suo host."""
    return [h.strip() for h in os.environ.get('POC_DAST_EXPECT_HOST', 'target:8080').split(',') if h.strip()]


def db_freshness(reports, max_age_hours):
    """A scan is only as good as the vulnerability database behind it: prove it is current."""
    data = json.loads(Path(reports).read_text())
    db = data.get('VulnerabilityDB') or {}
    updated, next_update = db.get('UpdatedAt'), db.get('NextUpdate')
    if not updated:
        raise ValueError('Trivy /version did not report VulnerabilityDB.UpdatedAt')
    parse = lambda value: datetime.datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    now = datetime.datetime.now(datetime.timezone.utc)
    age_hours = (now - parse(updated)).total_seconds() / 3600
    if next_update and parse(next_update) < now:
        raise ValueError(f'Trivy DB scaduto: NextUpdate {next_update} superato (età {age_hours:.1f}h)')
    if age_hours > max_age_hours:
        raise ValueError(f'Trivy DB troppo vecchio: aggiornato {updated} (età {age_hours:.1f}h > {max_age_hours}h)')
    return {'updated_at': updated, 'next_update': next_update, 'age_hours': round(age_hours, 2), 'max_age_hours': max_age_hours}


def evaluate(folder, policy, baseline=None):
    folder=Path(folder); checks={}; errors=[]; evidence={}
    # Un job DAST in pipeline riceve solo i propri report: con POC_GATE_ONLY=dast il gate verifica
    # quello che il job ha davvero prodotto invece di fallire sui file prodotti da altri stage.
    only=[x.strip() for x in os.environ.get('POC_GATE_ONLY','').split(',') if x.strip()]
    unknown=[x for x in only if x not in ('sast','secrets','iac','binary','sbom','sca','dast')]
    if unknown: raise ValueError(f'POC_GATE_ONLY sconosciuto: {", ".join(unknown)}')
    def load(name): return json.loads((folder/f'{name}.json').read_text())
    if not only:
        # core-status dice se un report vuoto significa "pulito" o "non eseguito": in modalita'
        # selettiva quel file non esiste, e la sua assenza non e' un errore da segnalare.
        try:
            status=load('core-status')
            for name in ('sast','secrets','iac','dependencies','compile','binary','sbom','sca'):
                if not status.get(name,{}).get('ok'): errors.append(f'{name}: execution error or missing')
        except Exception as e: errors.append(f'core status: {e}')
    def check(name, fn):
        try: checks[name], evidence[name]=fn(load(name))
        except Exception as e: errors.append(f'{name}: {e}')
    def sast(d):
        if d.get('errors'): raise ValueError('Semgrep reported errors')
        ids=[r['check_id'] for r in d['results'] if r['extra']['severity'] in policy['sast_block_severities']]
        return not ids, ids
    def secrets(d):
        if not isinstance(d,list): raise ValueError('invalid report')
        ids=[r['RuleID'] for r in d]; return not ids,ids
    def iac(d):
        if isinstance(d,list):
            if len(d)!=1: raise ValueError('unexpected Checkov framework count')
            d=d[0]
        results=d['results']; summary=d['summary']
        if summary.get('parsing_errors',0) or not (results['passed_checks'] or results['failed_checks']): raise ValueError('no valid IaC checks')
        ids=[r['check_id'] for r in results['failed_checks']]; return not ids,ids
    def binary(d):
        missing=[x for x in policy['binary_required'] if d[x] is not True]; return not missing,missing
    def sbom(d):
        if d['bomFormat']!='CycloneDX' or not d.get('specVersion'): raise ValueError('invalid SBOM structure')
        components=[f"{c.get('name')}@{c.get('version')}" for c in d.get('components',[])]; return True,components
    def sca(d):
        if not isinstance(d,dict) or 'SchemaVersion' not in d: raise ValueError('invalid Trivy JSON')
        vulnerabilities=[v for r in d.get('Results') or [] for v in r.get('Vulnerabilities') or []]
        ids=sorted({v['VulnerabilityID'] for v in vulnerabilities if v['Severity'].upper() in {x.upper() for x in policy['sca_block_severities']}})
        return not ids,{'blocking':ids,'all_ids':sorted({v['VulnerabilityID'] for v in vulnerabilities})}
    def dast(d):
        if not d['site']: raise ValueError('ZAP did not report a site')
        names=[s.get('@name','') for s in d['site']]; hosts=expected_dast_hosts()
        if not any(h in n for n in names for h in hosts):
            raise ValueError(f"unexpected ZAP target {names or 'nessuno'} (attesi: {', '.join(hosts)})")
        ids=[str(a['pluginid']) for s in d['site'] for a in s['alerts'] if str(a['pluginid']) in policy['dast_block_rule_ids']]
        return not ids,ids
    gates=[('sast',sast),('secrets',secrets),('iac',iac),('binary',binary),('sbom',sbom),('sca',sca),('dast',dast)]
    if only: gates=[(n,f) for n,f in gates if n in only]
    for name,fn in gates: check(name,fn)
    if not only or 'dast' in only:
        try:
            if load('dast-status')['exit']!=0: errors.append('ZAP execution failed')
        except Exception as e: errors.append(f'ZAP status: {e}')
    # Metadata is captured by the runner at scan time (trivy-db.json); the pre-run copy in
    # reports/ is only a fallback, so a direct run.sh invocation is still checkable.
    if not only or 'sca' in only:
        for candidate in (folder/'trivy-db.json', folder.parent/'trivy-db-version.json'):
            if candidate.is_file():
                try: evidence['trivy_db']=db_freshness(candidate, policy['trivy_db_max_age_hours'])
                except Exception as e: errors.append(f'trivy db freshness: {e}')
                break
        else:
            errors.append('trivy db freshness: nessun metadato del database CVE (trivy-db.json assente)')
    # Modalita' PR: blocca solo cio' che il branch introduce. La baseline e' lo snapshot di una run
    # nota; senza di essa ogni finding storico fermerebbe il merge.
    if baseline is not None:
        try:
            age = baseline_mod.age_days(baseline)
            limit = policy.get('baseline_max_age_days', 30)
            if age > limit:
                raise ValueError(f'baseline troppo vecchia: {age:.1f} giorni > {limit}')
            diff = baseline_mod.compare(folder, baseline, policy)
            evidence['baseline'] = {'created': baseline.get('created'), 'age_days': round(age, 1),
                                    'max_age_days': limit,
                                    'known': {t: len(r['known']) for t, r in diff.items()},
                                    'new': {t: [x['label'] for x in r['new']] for t, r in diff.items() if r['new']}}
            for tool, rows in diff.items():
                key = {'SAST': 'sast', 'Secrets': 'secrets', 'IaC': 'iac', 'Binary': 'binary', 'SCA': 'sca', 'DAST': 'dast'}[tool]
                checks[key] = not rows['new']
                if rows['new']:
                    evidence[tool] = {'new': rows['new'], 'known_count': len(rows['known'])}
        except Exception as e:
            errors.append(f'baseline: {e}')
    code=2 if errors else 0 if all(checks.values()) else 1
    return {'exit':code,'checks':checks,'errors':errors,'evidence':evidence}

if __name__=='__main__':
    folder=Path(sys.argv[1]); policy=json.loads(Path(sys.argv[2]).read_text())
    baseline=None
    if '--baseline' in sys.argv:
        try:
            baseline=baseline_mod.load(sys.argv[sys.argv.index('--baseline')+1])
        except Exception as e:
            # Una baseline richiesta e non leggibile e' un errore operativo: mai un PASS silenzioso.
            result={'exit':2,'checks':{},'errors':[f'baseline: {e}'],'evidence':{}}
            (folder/'gate.json').write_text(json.dumps(result,indent=2))
            print(json.dumps(result,indent=2)); sys.exit(2)
    result=evaluate(folder,policy,baseline)
    (folder/'gate.json').write_text(json.dumps(result,indent=2))
    print(json.dumps(result,indent=2)); sys.exit(result['exit'])
