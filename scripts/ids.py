"""Identita' stabile di un finding, identica a ``unique_id_from_tool`` pubblicato su DefectDojo.

Le tuple replicate esattamente la costruzione in ``publish.py``: se cambiano qui senza cambiare
la', i due sistemi smettono di riconoscere lo stesso finding e il gate "solo nuovi" diventa
inattendibile. La verifica di equivalenza sta in ``tests/test_baseline.py`` ed e' stata confrontata
con i ``unique_id_from_tool`` realmente presenti su DefectDojo.
"""
import hashlib
import re


def digest(value):
    return hashlib.sha256(str(value).encode()).hexdigest()


def report_path(value):
    """Stesso criterio di publish.py: i path assoluti del runner diventano relativi al repo."""
    text = str(value or '').strip().replace('\\', '/')
    return re.sub(r'^(/work|/src)/', '', text).lstrip('/')


def sast(result):
    line = (result.get('start') or {}).get('line') or 1
    return digest((str(result.get('check_id') or 'semgrep'), result.get('path'), line))


def secrets(result):
    # gitleaks fornisce gia' un Fingerprint stabile; publish lo usa al posto della tupla ma lo
    # sottopone comunque a sha256, quindi l'identita' pubblicata e' l'hash anche in quel caso.
    return digest(result.get('Fingerprint') or
                  (str(result.get('RuleID') or 'secret'), report_path(result.get('File')), result.get('StartLine') or 1))


def iac(result):
    lines = result.get('file_line_range') or []
    line = lines[0] if lines else None
    return digest((str(result.get('check_id') or 'checkov'),
                   report_path(result.get('repo_file_path') or result.get('file_path')), line))


def binary(check):
    return digest(str(check))


def sca(vuln, target):
    return digest((vuln.get('VulnerabilityID') or '', vuln.get('PkgName') or '',
                   vuln.get('InstalledVersion') or '', target))


def dast(plugin, site_name):
    return digest(f'{plugin}|{site_name}')
