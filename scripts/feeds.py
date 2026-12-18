#!/usr/bin/env python3
"""Download public intelligence independently of the Trivy database; no product code sent."""
import argparse, gzip, io, json, os, re, time, urllib.parse, urllib.request, zipfile
from datetime import datetime, timezone
from pathlib import Path
import xml.etree.ElementTree as ET

def fetch(url, payload=None, headers=None):
    h={'User-Agent':'devsecops-poc/1.0','Accept':'application/json'}; h.update(headers or {})
    data=json.dumps(payload).encode() if payload is not None else None
    if data: h['Content-Type']='application/json'
    with urllib.request.urlopen(urllib.request.Request(url,data=data,headers=h),timeout=120) as r: return r.read()

def nvd(params, headers=None):
    headers=headers if headers is not None else ({'apiKey':os.environ['NVD_API_KEY']} if os.environ.get('NVD_API_KEY') else {})
    result=[]; start=0
    while True:
        url='https://services.nvd.nist.gov/rest/json/cves/2.0?'+urllib.parse.urlencode({**params,'startIndex':start})
        page=json.loads(fetch(url,headers=headers)); entries=page['vulnerabilities']; result.extend(entries)
        start+=len(entries)
        if start>=page['totalResults']: return result
        if not entries: raise RuntimeError('NVD pagination incomplete')
        time.sleep(0.7 if headers else 6.5)

def cwe_catalog():
    raw=fetch('https://cwe.mitre.org/data/xml/cwec_latest.xml.zip',headers={'Accept':'application/zip'})
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        name=next(n for n in z.namelist() if n.endswith('.xml')); root=ET.fromstring(z.read(name))
    weaknesses={}
    for w in root.findall('.//{*}Weakness'):
        wid=w.get('ID')
        mitigations=[' '.join(m.findtext('{*}Description',default='').split()) for m in w.findall('./{*}Potential_Mitigations/{*}Mitigation')]
        weaknesses[f"CWE-{wid}"]={'name':w.get('Name'),'status':w.get('Status'),
            'description':' '.join(w.findtext('{*}Description',default='').split()),
            # MITRE potential mitigations are category level: they describe the weakness class, not one product.
            'mitigations':[m for m in mitigations if m][:3],
            'url':f"https://cwe.mitre.org/data/definitions/{wid}.html"}
    return raw, {'version':root.get('Version'),'weaknesses':weaknesses}

def kev_catalog():
    data=json.loads(fetch('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'))
    vulns={}
    for v in data.get('vulnerabilities',[]):
        if v.get('cveID'):
            vulns[v['cveID']]={'date_added':v.get('dateAdded'),'ransomware':v.get('knownRansomwareCampaignUse','Unknown'),
                'name':v.get('vulnerabilityName'),'vendor':v.get('vendorProject'),'product':v.get('product'),
                'required_action':v.get('requiredAction')}
    return {'catalog_version':data.get('catalogVersion'),'date_released':data.get('dateReleased'),
        'count':len(vulns),'vulnerabilities':vulns}

def epss_index(cves):
    raw=fetch('https://epss.cyentia.com/epss_scores-current.csv.gz',headers={'Accept':'application/gzip'})
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as g: text=g.read().decode('utf-8','replace')
    model=score_date=None; scores={}; want={c.upper() for c in cves}
    for line in text.splitlines():
        if line.startswith('#model_version:'):
            for part in line.lstrip('#').split(','):
                key,_,value=part.partition(':')
                if key=='model_version': model=value
                elif key=='score_date': score_date=value
            continue
        cve,_,rest=line.partition(',')
        if not cve.startswith('CVE-') or cve.upper() not in want: continue
        probability,_,percentile=rest.partition(',')
        try: scores[cve.upper()]=[float(probability),float(percentile)]
        except ValueError: continue
    return {'model_version':model,'score_date':score_date,'count':len(scores),'scores':scores}

def report_cves():
    seen=set()
    for report in sorted(Path('reports').glob('*/sca.json')):
        try: data=json.loads(report.read_text())
        except (OSError, ValueError): continue
        for result in data.get('Results') or []:
            for vuln in result.get('Vulnerabilities') or []:
                if vuln.get('VulnerabilityID'): seen.add(vuln['VulnerabilityID'])
    return sorted(seen)

def sync(a, out, save):
    cves=report_cves() or [a.cve]
    print(f'Synchronising public feeds for {len(cves)} CVE: {", ".join(cves)}')
    save('kev.json',kev_catalog())
    raw,catalog=cwe_catalog(); (out/'cwe.xml.zip').write_bytes(raw); save('cwe-index.json',catalog)
    save('epss.json',epss_index(cves))
    if a.nvd:
        headers={'apiKey':os.environ['NVD_API_KEY']} if os.environ.get('NVD_API_KEY') else {}
        records={}
        for cve in cves:
            try: rows=nvd({'cveId':cve},headers=headers); records[cve]=rows[0] if rows else None
            except Exception as e: print(f'NVD {cve}: {e}')
            time.sleep(0.7 if headers else 6.5)
        save('nvd-cves.json',{'retrieved_at':datetime.now(timezone.utc).isoformat(),'cves':{k:v for k,v in records.items() if v}})
    for name in ('cwe-index.json','epss.json','kev.json','nvd-cves.json'):
        path=out/name
        if path.is_file(): print(f'  {name}: {path.stat().st_size} bytes')
    print('Feed cache ready. Scans read it offline; no per-finding Internet call.')


def main():
    p=argparse.ArgumentParser(description='Cache public vulnerability intelligence locally; no product code is sent.')
    p.add_argument('--out',default='reports/intel'); p.add_argument('--cve',default='CVE-2021-33503'); p.add_argument('--cpe')
    p.add_argument('--ecosystem',default='PyPI'); p.add_argument('--package',default='urllib3'); p.add_argument('--version',default='1.26.4')
    p.add_argument('--sync',action='store_true',help='refresh the enrichment cache (CWE, EPSS, KEV) for every CVE found in reports/*/sca.json')
    p.add_argument('--nvd',action='store_true',help='with --sync, also cache NVD records (rate limited without NVD_API_KEY)')
    a=p.parse_args()
    out=Path(a.out); out.mkdir(parents=True,exist_ok=True)
    def save(name,data): (out/name).write_text(json.dumps(data,indent=2,ensure_ascii=False))
    if a.sync:
        sync(a,out,save); return
    raw,catalog=cwe_catalog(); (out/'cwe.xml.zip').write_bytes(raw); save('cwe-index.json',catalog)
    records=nvd({'cveId':a.cve}); save('nvd-cve.json',records)
    if a.cpe:
        time.sleep(0.7 if os.environ.get('NVD_API_KEY') else 6.5)
        save('nvd-product.json',nvd({'cpeName':a.cpe}))
    osv=json.loads(fetch('https://api.osv.dev/v1/query',{'package':{'name':a.package,'ecosystem':a.ecosystem},'version':a.version})); save('osv.json',osv)
    mapping={}
    for r in records:
        c=r['cve']; ids=sorted({d['value'] for w in c.get('weaknesses',[]) for d in w.get('description',[]) if re.fullmatch(r'CWE-\d+',d.get('value',''))})
        mapping[c['id']]={i:catalog['weaknesses'].get(i) for i in ids}
    save('cve-cwe.json',{'retrieved_at':datetime.now(timezone.utc).isoformat(),'mapping':mapping,'note':'Empty mapping means no numeric CWE available; never infer one.'})
    print('Public source evidence:',out)
if __name__=='__main__': main()
