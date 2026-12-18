"""Offline enrichment from the public feeds synchronised by ``scripts/feeds.py --sync``.

Rules this module keeps, and why:

* It reads local files only. A scan never performs a per-finding Internet call and
  never downloads a vulnerability database inside the runner.
* It never invents a value. A CVE, CWE, CVSS, EPSS or KEV entry missing from the
  cache stays missing; the caller decides what to write instead.
* A stale cache is surfaced, not hidden: ``meta`` carries the model versions and
  download dates so the published finding states which snapshot it used.
"""
import json
from pathlib import Path

DEFAULT_DIR = 'reports/intel'
FILES = {'cwe': 'cwe-index.json', 'epss': 'epss.json', 'kev': 'kev.json', 'nvd': 'nvd-cves.json'}


def _read(path):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return None


def load(folder=DEFAULT_DIR):
    """Read every cache file, tolerating absence: an empty cache disables enrichment."""
    base = Path(folder)
    raw = {key: _read(base / name) or {} for key, name in FILES.items()}
    cwe, epss, kev, nvd = (raw[key] for key in ('cwe', 'epss', 'kev', 'nvd'))
    return {
        'cwe': (cwe.get('weaknesses') or {}),
        'epss': (epss.get('scores') or {}),
        'kev': (kev.get('vulnerabilities') or {}),
        'nvd': (nvd.get('cves') or {}),
        'meta': {
            'cwe_version': cwe.get('version'),
            'epss_model': epss.get('model_version'),
            'epss_score_date': epss.get('score_date'),
            'kev_version': kev.get('catalog_version'),
            'kev_released': kev.get('date_released'),
            'nvd_retrieved': nvd.get('retrieved_at'),
            'sources': [name for name, key in (('CWE', 'cwe'), ('EPSS', 'epss'), ('KEV', 'kev'), ('NVD', 'nvd')) if raw[key]],
        },
    }


def cwe(intel, number):
    """Return the cached MITRE CWE record for an identifier, or an empty mapping."""
    if not number:
        return {}
    return (intel.get('cwe') or {}).get(f'CWE-{int(number)}') or {}


def vulnerability(intel, cve_id):
    """Return the cached public intelligence for one CVE, keyed as the Finding fields expect."""
    if not cve_id:
        return {}
    out = {}
    score = (intel.get('epss') or {}).get(cve_id)
    if isinstance(score, (list, tuple)) and len(score) >= 2:
        out['epss_score'] = float(score[0])
        out['epss_percentile'] = float(score[1])
    kev = (intel.get('kev') or {}).get(cve_id)
    if isinstance(kev, dict):
        out['known_exploited'] = True
        if kev.get('date_added'):
            out['kev_date'] = kev['date_added']
        if 'ransomware' in kev:
            out['ransomware_used'] = bool(kev['ransomware'])
        out['_kev'] = kev
    nvd = (intel.get('nvd') or {}).get(cve_id)
    if isinstance(nvd, dict):
        out['_nvd'] = nvd
    return out


def describe(intel):
    """One-line provenance string for the published description."""
    meta = intel.get('meta') or {}
    parts = []
    if meta.get('epss_model'):
        parts.append(f"EPSS {meta['epss_model']} del {meta.get('epss_score_date') or 'n/d'}")
    if meta.get('kev_version'):
        parts.append(f"CISA KEV {meta['kev_version']} del {meta.get('kev_released') or 'n/d'}")
    if meta.get('cwe_version'):
        parts.append(f"MITRE CWE {meta['cwe_version']}")
    if meta.get('nvd_retrieved'):
        parts.append(f"NVD sincronizzato il {meta['nvd_retrieved']}")
    return '; '.join(parts)
