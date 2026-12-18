#!/usr/bin/env python3
"""Crea le API key che la piattaforma richiede, senza passare dalla UI.

Perche' esiste: alla prima installazione DefectDojo e Dependency-Track non hanno una key usabile
da una pipeline. Nella UI sono pochi clic, ma su una macchina nuova sono l'unico passo manuale, e
`./demo.sh keys` lo rendeva interattivo (getpass). Questo script lo fa in modo deterministico:

  DefectDojo      token DRF dell'utente admin, creato via `manage.py shell` dentro il container.
  Dependency-Track  dipendenze reali dell'API: DTrack 5.x forza il cambio password al primo login
                  (401 FORCE_PASSWORD_CHANGE) e `updateTeam` ha il set dei permessi ancora
                  `//todo` nel sorgente, quindi i permessi del team si concedono via SQL. La key
                  nasce poi dall'endpoint documentato `PUT /v1/team/{uuid}/key`.

Le credenziali finiscono solo in `.env` (0600, fuori da Git): qui non vengono mai stampate.
Idempotente: se una key esistente funziona, viene tenuta.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENV = ROOT / ".env"
DT = "http://127.0.0.1:8080"
DOJO = "http://127.0.0.1:8082"
DOJO_PROJECT = "devsecops-local-dojo"
DT_DB = "devsecops-local-dtrack-db-1"
DT_TEAM = "CI Runner"
DT_PERMISSIONS = ("BOM_UPLOAD", "PROJECT_CREATION_UPLOAD", "VIEW_PORTFOLIO")


def read_env() -> dict[str, str]:
    out: dict[str, str] = {}
    for line in ENV.read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def write_env(values: dict[str, str]) -> None:
    """Aggiorna solo le chiavi indicate, preservando ordine e commenti."""
    lines = ENV.read_text().splitlines()
    names = {line.split("=", 1)[0] for line in lines if "=" in line}
    out = []
    for line in lines:
        key = line.split("=", 1)[0] if "=" in line else None
        out.append(f"{key}={values[key]}" if key in values else line)
    out += [f"{k}={v}" for k, v in values.items() if k not in names]
    ENV.write_text("\n".join(out) + "\n")
    ENV.chmod(0o600)


def http(method: str, url: str, *, data: dict | None = None, form: dict | None = None,
         headers: dict | None = None) -> tuple[int, str]:
    body = None
    hdrs = dict(headers or {})
    if data is not None:
        body = json.dumps(data).encode()
        hdrs["Content-Type"] = "application/json"
    elif form is not None:
        body = urllib.parse.urlencode(form).encode()
        hdrs["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def run(cmd: list[str], *, timeout: int = 120) -> tuple[int, str]:
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=timeout)
    return p.returncode, (p.stdout + p.stderr).strip()


def compose(*args: str) -> list[str]:
    return ["docker", "compose", "-p", DOJO_PROJECT, *args]


# ---------------------------------------------------------------- DefectDojo
def dojo_token() -> str:
    code, out = run(compose("exec", "-T", "uwsgi", "python", "manage.py", "shell", "-c",
                            "from django.contrib.auth.models import User;"
                            "from rest_framework.authtoken.models import Token;"
                            "print('APIKEY', Token.objects.get_or_create("
                            "user=User.objects.get(username='admin'))[0].key)"))
    m = re.search(r"APIKEY ([0-9a-f]{40})", out)
    if code != 0 or not m:
        raise SystemExit(f"DefectDojo: token non creato (exit {code}): {out[-300:]}")
    return m.group(1)


def dojo_admin_password() -> str | None:
    code, out = run(compose("logs", "initializer"), timeout=60)
    m = re.search(r"Admin password: (\S+)", out)
    return m.group(1) if code == 0 and m else None


def dojo_key_works(key: str) -> bool:
    code, _ = http("GET", f"{DOJO}/api/v2/users/?limit=1", headers={"Authorization": f"Token {key}"})
    return code == 200


# ------------------------------------------------------------ Dependency-Track
def dt_login(password: str) -> tuple[int, str]:
    return http("POST", f"{DT}/api/v1/user/login", form={"username": "admin", "password": password})


def dt_team(headers: dict) -> dict:
    code, out = http("GET", f"{DT}/api/v1/team", headers=headers)
    if code != 200:
        raise SystemExit(f"Dependency-Track: lista team non leggibile ({code})")
    for team in json.loads(out):
        if team["name"] == DT_TEAM:
            return team
    code, out = http("PUT", f"{DT}/api/v1/team", data={"name": DT_TEAM}, headers=headers)
    if code not in (200, 201):
        raise SystemExit(f"Dependency-Track: team non creato ({code}): {out[:200]}")
    return json.loads(out)


def dt_grant_permissions(team_name: str) -> None:
    """I permessi del team non sono impostabili via API (updateTeam: `//todo: set permissions`)."""
    names = ",".join(f"'{p}'" for p in DT_PERMISSIONS)
    sql = ('INSERT INTO "TEAMS_PERMISSIONS" ("TEAM_ID","PERMISSION_ID") '
           'SELECT t."ID", p."ID" FROM "TEAM" t CROSS JOIN "PERMISSION" p '
           f'WHERE t."NAME" = $${team_name}$$ AND p."NAME" IN ({names}) '
           'ON CONFLICT DO NOTHING')
    code, out = run(["docker", "exec", DT_DB, "psql", "-U", "dtrack", "-d", "dtrack", "-c", sql])
    if code != 0:
        raise SystemExit(f"Dependency-Track: permessi non concessi: {out[-300:]}")


def dt_key_works(key: str) -> bool:
    code, _ = http("GET", f"{DT}/api/v1/project?pageSize=1", headers={"X-Api-Key": key})
    return code == 200


def dt_key(headers: dict, team_uuid: str) -> str:
    code, out = http("PUT", f"{DT}/api/v1/team/{team_uuid}/key", data={"key": ""}, headers=headers)
    if code not in (200, 201):
        raise SystemExit(f"Dependency-Track: key non generata ({code}): {out[:200]}")
    key = json.loads(out).get("key", "")
    if not key:
        raise SystemExit("Dependency-Track: la risposta non contiene la key")
    return key


def main() -> int:
    if not ENV.exists():
        raise SystemExit("Manca .env: eseguire prima ./demo.sh up")
    env = read_env()
    updates: dict[str, str] = {}

    # DefectDojo -------------------------------------------------------------
    if env.get("DOJO_API_KEY") and dojo_key_works(env["DOJO_API_KEY"]):
        print("DefectDojo: key esistente valida")
    else:
        key = dojo_token()
        if not dojo_key_works(key):
            raise SystemExit("DefectDojo: il token creato non autentica")
        updates["DOJO_API_KEY"] = key
        print("DefectDojo: key creata (admin, token DRF)")
    pw = dojo_admin_password()
    if pw and not env.get("DOJO_ADMIN_PASSWORD"):
        updates["DOJO_ADMIN_PASSWORD"] = pw

    # Dependency-Track -------------------------------------------------------
    if env.get("DTRACK_API_KEY") and dt_key_works(env["DTRACK_API_KEY"]):
        print("Dependency-Track: key esistente valida")
        headers = None
    else:
        code, body = dt_login("admin")
        if code != 200 and "FORCE_PASSWORD_CHANGE" not in body and env.get("DTRACK_ADMIN_PASSWORD"):
            # Installazione gia' inizializzata: la password sta in .env.
            code, body = dt_login(env["DTRACK_ADMIN_PASSWORD"])
        if code == 200:
            token = body.strip()
        elif "FORCE_PASSWORD_CHANGE" in body:
            password = env.get("DTRACK_ADMIN_PASSWORD") or "Dt-" + secrets.token_urlsafe(16)
            code, body = http("POST", f"{DT}/api/v1/user/forceChangePassword",
                              form={"username": "admin", "password": "admin",
                                    "newPassword": password, "confirmPassword": password})
            if code != 200:
                raise SystemExit(f"Dependency-Track: cambio password forzato fallito ({code}): {body[:200]}")
            updates["DTRACK_ADMIN_PASSWORD"] = password
            code, body = dt_login(password)
            if code != 200:
                raise SystemExit(f"Dependency-Track: login con la nuova password fallito ({code})")
            token = body.strip()
        else:
            raise SystemExit(f"Dependency-Track: login admin fallito ({code}): {body[:200]}")
        headers = {"Authorization": f"Bearer {token}"}
        team = dt_team(headers)
        dt_grant_permissions(DT_TEAM)
        key = dt_key(headers, team["uuid"])
        if not dt_key_works(key):
            raise SystemExit("Dependency-Track: la key generata non autentica (permessi non applicati?)")
        updates["DTRACK_API_KEY"] = key
        print(f"Dependency-Track: key creata per il team '{DT_TEAM}' "
              f"({', '.join(DT_PERMISSIONS)})")

    if updates:
        write_env(updates)
        print(f"Scritto .env (0600): {', '.join(sorted(updates))}")
    print("Verifica: ./demo.sh demo")
    return 0


if __name__ == "__main__":
    sys.exit(main())
