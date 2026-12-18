"""Minimal ELF hardening auditor for this PoC; never runs the target."""
import json, re, subprocess, sys
from pathlib import Path

def audit(path):
    def read(flag):
        return subprocess.check_output(['readelf', '-W', flag, str(path)], text=True, stderr=subprocess.STDOUT)
    header, segments, dynamic, symbols = (read(f) for f in ('-h','-l','-d','-s'))
    stack = next((line for line in segments.splitlines() if 'GNU_STACK' in line), '')
    flags = stack.split()[-2] if stack else ''
    return {'pie': bool(re.search(r'Type:\s+DYN\b', header)) and 'PIE' in dynamic,
            'nx': bool(stack) and 'E' not in flags,
            'full_relro': 'GNU_RELRO' in segments and bool(re.search(r'BIND_NOW|Flags:.*\bNOW\b', dynamic)),
            'canary': '__stack_chk_fail' in symbols}

if __name__ == '__main__':
    print(json.dumps(audit(Path(sys.argv[1])), indent=2))
