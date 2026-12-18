#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
ROOT=$PWD
umask 077
mode=${1:-help}
init_env() {
 if [[ ! -f .env ]]; then
   python3 - <<'PY'
from pathlib import Path
import secrets
Path('.env').write_text('\n'.join(f'{k}={v}' for k,v in {'TRIVY_TOKEN':secrets.token_hex(32),'DTRACK_DB_PASSWORD':secrets.token_hex(24),'DD_SECRET_KEY':secrets.token_hex(32),'DD_CREDENTIAL_AES_256_KEY':secrets.token_hex(16),'DTRACK_API_KEY':'','DOJO_API_KEY':''}.items())+'\n')
PY
 fi
 set -a; source .env; set +a
}
compose() { docker compose --env-file "$ROOT/.env" -f "$ROOT/compose.yaml" "$@"; }
dojo() { DD_IMAGE_REGISTRY=docker.io DJANGO_VERSION=3.6.1 NGINX_VERSION=3.6.1 docker compose --env-file "$ROOT/.env" -p devsecops-local-dojo -f "$ROOT/.local/dojo/docker-compose.yml" -f "$ROOT/platform/dojo.override.yaml" "$@"; }
wait_http() {
 local name=$1 url=$2 tries=${3:-180}
 for ((i=0;i<tries;i++)); do
   if curl -fsS --max-time 5 "$url" >/dev/null 2>&1; then echo "$name ready"; return 0; fi
   sleep 5
 done
 echo "$name unavailable: $url; see ./demo.sh logs" >&2; return 2
}
case "$mode" in
 up)
   for cmd in docker git curl python3; do command -v "$cmd" >/dev/null || { echo "Missing $cmd"; exit 2; }; done
   docker info >/dev/null; docker compose version
   init_env
   mkdir -p .local
   if [[ ! -f .local/dojo/docker-compose.yml ]]; then
     git clone --depth 1 --branch 3.6.1 https://github.com/DefectDojo/django-DefectDojo.git .local/dojo
   fi
   compose up -d
   dojo config --quiet
   dojo up -d --no-build
   bash scripts/run.sh build
   wait_http Trivy http://127.0.0.1:4954/healthz
   wait_http Dependency-Track http://127.0.0.1:8080/api/version
   wait_http DefectDojo http://127.0.0.1:8082/login
   echo 'Dependency-Track: http://localhost:8081 (admin)'
   echo 'DefectDojo: http://localhost:8082 (admin)'
   echo 'Credenziali e chiavi: ./demo.sh keys --auto (finiscono in .env, non a video)'
   ;;
 password) init_env
   if [[ -n "${DOJO_ADMIN_PASSWORD:-}" ]]; then echo "DefectDojo      http://localhost:8082  admin / ${DOJO_ADMIN_PASSWORD}"; else dojo logs initializer | grep -i 'Admin password:' || true; fi
   if [[ -n "${DTRACK_ADMIN_PASSWORD:-}" ]]; then echo "Dependency-Track http://localhost:8081  admin / ${DTRACK_ADMIN_PASSWORD}"; fi
   echo "API key (non stampate): DOJO_API_KEY e DTRACK_API_KEY in .env";;
 keys)
   init_env
   if [[ "${2:-}" == "--auto" ]]; then
     # Nessun clic: token Dojo via manage.py, team e key DTrack via API (+ permessi via SQL,
     # perche' in DTrack 5.x updateTeam non li applica). Le chiavi restano in .env.
     python3 "$ROOT/scripts/bootstrap_keys.py"
     exit $?
   fi
   echo 'Dependency-Track: create a team API key with BOM_UPLOAD and PROJECT_CREATION_UPLOAD (see README).'
   echo 'DefectDojo: profile -> API Key. Use the local admin for this demo only.'
   python3 - <<'PY'
from getpass import getpass
from pathlib import Path
p=Path('.env'); text=p.read_text().splitlines(); keys={}
for k in ('DTRACK_API_KEY','DOJO_API_KEY'):
 v=getpass(k+' (Enter to keep current): ').strip()
 if v:
  if not all(c.isalnum() or c in '-_.' for c in v): raise SystemExit('Unexpected key characters')
  keys[k]=v
p.write_text('\n'.join(f'{s.split("=",1)[0]}={keys[s.split("=",1)[0]]}' if s.split('=',1)[0] in keys else s for s in text)+'\n')
PY
   ;;
 good|bad|demo)
   init_env
   : "${DTRACK_API_KEY:?Run ./demo.sh keys}" "${DOJO_API_KEY:?Run ./demo.sh keys}"
   # The CVE database lives on the server: without it the scan cannot be complete, so the run is
   # stopped with an operational error (2) instead of producing a PASS from missing data.
   wait_http Trivy http://127.0.0.1:4954/healthz 24 || { echo 'Trivy Server non raggiungibile: scansione non eseguita (errore operativo, exit 2), nessun PASS.' >&2; exit 2; }
   mkdir -p reports
   curl -fsS http://127.0.0.1:4954/version > reports/trivy-db-version.json
   umask 022
   bash scripts/run.sh "$mode"
   ;;
 baseline)
   # Snapshot dei finding noti di un profilo: e' la baseline che rende il gate PR bloccante
   # solo sui finding nuovi. Va rigenerata dopo ogni triage accettato.
   profile=${2:-bad}
   mkdir -p reports/baseline
   python3 scripts/baseline.py snapshot "reports/$profile" --out "reports/baseline/$profile.json"
   ;;
 pr)
   # Come una pipeline su pull request: scansione con la baseline del branch di destinazione.
   #   ./demo.sh pr bad        -> baseline da file (reports/baseline/bad.json)
   #   ./demo.sh pr bad dojo   -> baseline dallo stato attuale di DefectDojo, preso a inizio run
   profile=${2:-bad}
   source=${3:-file}
   if [[ "$source" == dojo ]]; then
     POC_BASELINE=dojo exec "$0" "$profile"
   fi
   [[ -f "reports/baseline/$profile.json" ]] || { echo "Baseline assente: eseguire ./demo.sh baseline $profile dopo una run verde (oppure ./demo.sh pr $profile dojo)." >&2; exit 2; }
   POC_BASELINE="reports/baseline/$profile.json" exec "$0" "$profile"
   ;;
 feeds)
   init_env
   python3 scripts/feeds.py --sync
   ;;
 backup)
   # Backup verificabile: dati Dojo, dati Dependency-Track, cache CVE. Nessuna credenziale su argv.
   bash scripts/backup.sh
   ;;
 restore)
   shift
   bash scripts/restore_drill.sh "$@"
   ;;
 alerts)
   shift
   python3 scripts/alerts.py "$@"
   ;;
 doctor)
   # pin + integrita' config + efficacia regole sui fixture; --online per l'upstream
   shift
   python3 scripts/doctor.py "$@"
   ;;
 status) init_env; compose ps; dojo ps; curl -fsS http://127.0.0.1:4954/version; echo;;
 logs) init_env; compose logs --tail=80; dojo logs --tail=80;;
 down) init_env; compose down; dojo down;;
 *) echo 'Usage: ./demo.sh up|keys|feeds|good|bad|demo|baseline [profilo]|pr [profilo]|backup|restore [dir]|alerts|doctor [--online]|status|password|logs|down';;
esac
