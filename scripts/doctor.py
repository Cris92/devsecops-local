#!/usr/bin/env python3
"""Doctor delle configurazioni manuali.

Risponde a una domanda sola: le regole che ho scritto a mano sono ancora
pinzate, integre e capaci di trovare quello che devono trovare?

Tre verifiche, in ordine di costo:

  1. PIN      il pin dichiarato (Dockerfile, compose, run.sh) coincide con
              quello installato nell'immagine runner; i tag mobili
              (`latest`, `stable`) sono segnalati come non riproducibili.
  2. INTEGRITA'  sha256 di config/* contro config/manifest.json: intercetta
              una modifica fatta a mano senza passare da --update.
  3. EFFICACIA   esegue semgrep/gitleaks/checkov sui fixture e confronta con
              config/expected-findings.json: una regola che smette di
              scattare (o che scatta sul "good") fa fallire il check.
              Le regole dichiarate e mai coperte da un fixture sono elencate.

Con --online aggiunge il confronto con l'upstream (PyPI, GitHub releases) per
sapere quanto si e' indietro rispetto all'ultima release.

Uso:
  python3 scripts/doctor.py              # verifiche offline, exit 1 se qualcosa e' rotto
  python3 scripts/doctor.py --online     # + freschezza upstream (solo informativa)
  python3 scripts/doctor.py --update     # ri-benedice manifest e attese dopo una modifica voluta
  python3 scripts/doctor.py --json       # output machine-readable
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG = ROOT / "config"
IMAGE = os.environ.get("POC_IMAGE", "devsecops-local-runner:2.0")
MANIFEST = CONFIG / "manifest.json"
EXPECTED = CONFIG / "expected-findings.json"

# repo upstream per il confronto --online: (tipo, repo, chiave in pins)
UPSTREAM = {
    "semgrep": ("pypi", "semgrep", "semgrep"),
    "checkov": ("pypi", "checkov", "checkov"),
    "syft": ("github", "anchore/syft", "syft"),
    "trivy": ("github", "aquasecurity/trivy", "trivy"),
    "gitleaks": ("github", "gitleaks/gitleaks", "gitleaks"),
    "zaproxy": ("github", "zaproxy/zaproxy", "zaproxy"),
    "dependency-track": ("github", "dependencytrack/dependency-track", "dependencytrack/apiserver"),
}


# ---------------------------------------------------------------- utilita'
def norm(v: str) -> str:
    return v.strip().lstrip("vV")


def vkey(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", norm(v))[:3]) or (0,)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def config_files() -> list[Path]:
    return sorted(
        p for p in CONFIG.iterdir()
        if p.is_file() and p.suffix in {".yml", ".yaml", ".toml", ".json"}
        and p.name not in {"manifest.json", "expected-findings.json"}
    )


def docker(args: list[str], timeout: int = 180) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", "run", "--rm", "-e", "HOME=/tmp",
         "-v", f"{ROOT}:/work", "-w", "/work", IMAGE, *args],
        capture_output=True, text=True, timeout=timeout,
    )


def image_present() -> bool:
    return subprocess.run(
        ["docker", "image", "inspect", IMAGE],
        capture_output=True, text=True,
    ).returncode == 0


# ---------------------------------------------------------------- 1. pin
def declared_pins() -> dict[str, dict]:
    pins: dict[str, dict] = {}

    def add(name: str, version: str, source: str) -> None:
        pins[name] = {"pinned": norm(version), "source": source}

    dockerfile = ROOT / "Dockerfile"
    if dockerfile.exists():
        for line in dockerfile.read_text().splitlines():
            line = line.strip()
            if line.startswith("FROM "):
                ref = line.split()[1]
                if ":" not in ref:
                    continue
                repo, tag = ref.rsplit(":", 1)
                if tag in {"latest", "stable"}:
                    pins[repo] = {"pinned": tag, "source": "Dockerfile FROM", "mutable": True}
                    continue
                for key, needle in (("syft", "syft"), ("trivy", "trivy"), ("gitleaks", "gitleaks")):
                    if needle in repo:
                        add(key, tag, "Dockerfile FROM")
            for pkg, ver in re.findall(r"([a-zA-Z0-9_.-]+)==([\w.]+)", line):
                add(pkg.lower(), ver, "Dockerfile pip")

    for compose_name in sorted(ROOT.glob("*.y*ml")):
        for repo, tag in re.findall(r"^\s*image:\s*(\S+?):(\S+)\s*$", compose_name.read_text(), re.M):
            parts = repo.rstrip("/").split("/")
            tail = parts[-1]
            name = tail if tail in pins else ("/".join(parts[-2:]) if len(parts) > 1 else tail)
            existing = pins.get(name)
            if existing and norm(existing["pinned"]) == norm(tag) and not existing.get("mutable"):
                continue
            if tag in {"latest", "stable"}:
                pins[name] = {"pinned": tag, "source": compose_name.name, "mutable": True}
            else:
                pins.setdefault(name, {"pinned": norm(tag), "source": compose_name.name})

    run_sh = ROOT / "scripts" / "run.sh"
    if run_sh.exists():
        m = re.search(r"ZAP_IMAGE=\$\{ZAP_IMAGE:-([^}]+)\}", run_sh.read_text())
        if m:
            repo, tag = m.group(1).rsplit(":", 1)
            if tag in {"latest", "stable"}:
                pins["zaproxy"] = {"pinned": tag, "source": "scripts/run.sh", "mutable": True}
            else:
                add("zaproxy", tag, "scripts/run.sh")
    return pins


def installed_versions() -> dict[str, str]:
    out: dict[str, str] = {}
    probe = (
        'echo "semgrep=$(semgrep --version 2>/dev/null | head -1)";'
        'echo "checkov=$(checkov --version 2>/dev/null | head -1)";'
        'echo "gitleaks=$(gitleaks version 2>/dev/null | head -1)";'
        'echo "syft=$(syft version 2>/dev/null | grep -i "^version" | head -1)";'
        'echo "trivy=$(trivy --version 2>/dev/null | grep -i "^version" | head -1)"'
    )
    try:
        res = docker(["sh", "-c", probe])
    except subprocess.SubprocessError:
        return out
    for line in res.stdout.splitlines():
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        m = re.search(r"\d+(?:\.\d+)+", val)
        if m:
            out[key] = norm(m.group(0))
    return out


# ---------------------------------------------------------------- 2. integrita'
def check_integrity(update: bool) -> tuple[list[str], dict]:
    current = {p.name: sha256(p) for p in config_files()}
    if update:
        MANIFEST.write_text(json.dumps({"files": current}, indent=2, sort_keys=True) + "\n")
        return [], {"written": len(current)}
    if not MANIFEST.exists():
        return ["manifest assente: esegui --update una volta e versiona il risultato"], {}
    saved = json.loads(MANIFEST.read_text()).get("files", {})
    issues = []
    for name, digest in current.items():
        if name not in saved:
            issues.append(f"{name}: nuovo file non nel manifest")
        elif saved[name] != digest:
            issues.append(f"{name}: contenuto cambiato (sha256 diverso dal manifest)")
    for name in saved:
        if name not in current:
            issues.append(f"{name}: nel manifest ma non piu' presente")
    return issues, {"files": len(current)}


# ---------------------------------------------------------------- 3. efficacia
def short_id(check_id: str) -> str:
    return check_id.rsplit(".", 1)[-1]


def run_sast(path: str) -> set[str]:
    res = docker(["semgrep", "scan", "--config", "config/semgrep.yml", "--json",
                  "--quiet", "--metrics=off", "--disable-version-check", path])
    try:
        return {short_id(r["check_id"]) for r in json.loads(res.stdout).get("results", [])}
    except json.JSONDecodeError:
        raise RuntimeError(f"semgrep: output non JSON su {path}: {res.stdout[:200]}{res.stderr[:200]}")


def run_secrets(path: str) -> set[str]:
    res = docker(["sh", "-c",
                  "gitleaks detect --no-git --source " + path +
                  " --config config/gitleaks.toml --report-format json"
                  " --report-path /tmp/gl.json --exit-code 0 >/dev/null 2>&1; cat /tmp/gl.json"])
    try:
        return {short_id(f["RuleID"]) for f in json.loads(res.stdout or "[]")}
    except json.JSONDecodeError:
        raise RuntimeError(f"gitleaks: output non JSON su {path}: {res.stdout[:200]}{res.stderr[:200]}")


def run_iac(path: str) -> set[str]:
    res = docker(["checkov", "-d", path, "--framework", "dockerfile", "--compact",
                  "--output", "json", "--quiet"])
    try:
        data = json.loads(res.stdout)
    except json.JSONDecodeError:
        raise RuntimeError(f"checkov: output non JSON su {path}: {res.stdout[:200]}{res.stderr[:200]}")
    report = data[0] if isinstance(data, list) else data
    return {short_id(c["check_id"]) for c in report.get("results", {}).get("failed_checks", [])}


CHECKS = {
    "sast": (run_sast, "fixtures/bad/source", "fixtures/good/source"),
    "secrets": (run_secrets, "fixtures/bad", "fixtures/good"),
    "iac": (run_iac, "fixtures/bad/infra", "fixtures/good/infra"),
}


def run_effectiveness(update: bool) -> tuple[list[str], list[str], dict, dict]:
    issues: list[str] = []
    notes: list[str] = []
    observed: dict[str, dict[str, list[str]]] = {}
    for name, (fn, bad_path, good_path) in CHECKS.items():
        bad = sorted(fn(bad_path))
        good = sorted(fn(good_path))
        observed[name] = {"bad": bad, "good": good}

    if update:
        EXPECTED.write_text(json.dumps(observed, indent=2, sort_keys=True) + "\n")
        return [], [], observed, {"ok": 0, "total": 0}

    expected = json.loads(EXPECTED.read_text()) if EXPECTED.exists() else {}
    for name, obs in observed.items():
        exp = expected.get(name)
        if exp is None:
            issues.append(f"{name}: nessuna attesa registrata (esegui --update)")
            continue
        missing = sorted(set(exp["bad"]) - set(obs["bad"]))
        extra_bad = sorted(set(obs["bad"]) - set(exp["bad"]))
        false_pos = sorted(obs["good"])
        if missing:
            issues.append(f"{name}: regola non piu' scattante -> {', '.join(missing)}")
        if false_pos:
            issues.append(f"{name}: falsi positivi sui fixture good -> {', '.join(false_pos)}")
        if extra_bad:
            notes.append(f"{name}: nuova copertura non nel golden -> {', '.join(extra_bad)} (benedici con --update)")

    # ogni regola manuale ha un self-test: la regola deve scattare su quel file
    selftest_issues, selftest_notes, selftest_meta = rule_selftest()
    issues += selftest_issues
    notes += selftest_notes
    return issues, notes, observed, selftest_meta


def rule_selftest() -> tuple[list[str], list[str], dict]:
    issues: list[str] = []
    notes: list[str] = []
    total = 0
    ok = 0
    semgrep_cfg = CONFIG / "semgrep.yml"
    if not semgrep_cfg.exists():
        return issues, notes, {"ok": 0, "total": 0}
    rules = [short_id(m) for m in re.findall(r"^\s*-\s*id:\s*(\S+)", semgrep_cfg.read_text(), re.M)]
    for rule in rules:
        snippet = ROOT / "fixtures" / "rules" / "semgrep" / f"{rule}.py"
        if not snippet.exists():
            notes.append(f"semgrep/{rule}: senza self-test (fixtures/rules/semgrep/{rule}.py)")
            continue
        total += 1
        if rule not in run_sast(str(snippet.relative_to(ROOT))):
            issues.append(f"semgrep/{rule}: non scatta sul proprio self-test")
        else:
            ok += 1
    return issues, notes, {"ok": ok, "total": total}


# ---------------------------------------------------------------- 4. upstream
def http_json(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "devsecops-local-doctor"})
    with urllib.request.urlopen(req, timeout=10) as f:
        return json.loads(f.read())


def latest_version(kind: str, name: str) -> str | None:
    try:
        if kind == "pypi":
            return norm(http_json(f"https://pypi.org/pypi/{name}/json")["info"]["version"])
        tag = http_json(f"https://api.github.com/repos/{name}/releases/latest").get("tag_name")
        return norm(tag) if tag else None
    except (urllib.error.URLError, KeyError, json.JSONDecodeError, TimeoutError):
        return None


def check_upstream(pins: dict[str, dict]) -> list[dict]:
    rows = []
    for key, (kind, name, pin_key) in UPSTREAM.items():
        pin = pins.get(pin_key)
        if not pin:
            continue
        latest = latest_version(kind, name)
        row = {"tool": key, "pinned": pin["pinned"], "latest": latest, "source": pin["source"]}
        if latest and not pin.get("mutable"):
            row["behind"] = "ok" if vkey(latest) <= vkey(pin["pinned"]) else "indietro"
        else:
            row["behind"] = "n/d" if not latest else "tag mobile"
        rows.append(row)
    return rows


# ---------------------------------------------------------------- output
def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--online", action="store_true")
    ap.add_argument("--update", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    report: dict = {"pins": [], "integrity": {}, "effectiveness": {}, "notes": [], "upstream": [],
                    "warnings": []}
    failures: list[str] = []
    warnings: list[str] = []

    pins = declared_pins()
    inst = installed_versions() if image_present() else {}
    for key, pin in sorted(pins.items()):
        row = {"tool": key, "pinned": pin["pinned"], "source": pin["source"],
               "installed": inst.get(key), "mutable": pin.get("mutable", False)}
        if pin.get("mutable"):
            row["status"] = "tag mobile"
            warnings.append(f"{key}: tag mobile '{pin['pinned']}' ({pin['source']}) non riproducibile")
        elif inst and key in inst:
            row["status"] = "ok" if norm(inst[key]) == norm(pin["pinned"]) else "disallineato"
            if row["status"] != "ok":
                failures.append(f"{key}: pin {pin['pinned']} != installato {inst[key]}")
        else:
            row["status"] = "pin dichiarato"
        report["pins"].append(row)
    if not image_present():
        report["notes"].append(f"immagine {IMAGE} assente: build con ./demo.sh demo prima di fidarti dei pin")

    integ_issues, integ_meta = check_integrity(args.update)
    report["integrity"] = {"issues": integ_issues, **integ_meta}
    failures += integ_issues

    eff_issues, eff_notes, observed, selftest = run_effectiveness(args.update)
    report["effectiveness"] = observed
    report["selftest"] = selftest
    report["notes"] += eff_notes
    failures += eff_issues

    if args.online:
        report["upstream"] = check_upstream(pins)

    report["warnings"] = warnings

    if args.json:
        print(json.dumps(report, indent=2))
        return 1 if failures else 0

    print("PIN")
    for row in report["pins"]:
        mark = {"ok": "ok  ", "tag mobile": "TAG ", "disallineato": "FAIL", "pin dichiarato": "pin "}[row["status"]]
        print(f"  [{mark}] {row['tool']:<24} pin {str(row['pinned']):<12} installato {str(row['installed'] or '-'):<10} {row['source']}")

    print("INTEGRITA' CONFIG")
    if "written" in report["integrity"]:
        print(f"  [ok  ] manifest riscritto: {report['integrity']['written']} file")
    else:
        if integ_issues:
            for issue in integ_issues:
                print(f"  [FAIL] {issue}")
        else:
            print(f"  [ok  ] {report['integrity'].get('files', 0)} file combaciano con config/manifest.json")

    print("EFFICACIA REGOLE (fixture)")
    for name, obs in observed.items():
        print(f"  {name:<8} bad={','.join(obs['bad']) or '-'}  good={','.join(obs['good']) or 'pulito'}")
    if selftest.get("total"):
        print(f"  self-test regole semgrep: {selftest['ok']}/{selftest['total']} scattano sul proprio caso")
    for issue in eff_issues:
        print(f"  [FAIL] {issue}")

    for note in report["notes"]:
        print(f"  [note] {note}")

    if args.online:
        print("FRESCHEZZA UPSTREAM")
        for row in report["upstream"]:
            print(f"  {row['tool']:<24} pin {row['pinned']:<12} upstream {str(row['latest'] or 'n/d'):<10} {row['behind']}")

    for warn in warnings:
        print(f"  [warn] {warn}")
    if failures:
        print(f"\n{len(failures)} problema/i: la configurazione non e' verificata.")
        return 1
    if warnings:
        print(f"\nConfigurazione verificata con {len(warnings)} avviso/i (pin mobili, non bloccanti).")
        return 0
    print("\nConfigurazione verificata.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
