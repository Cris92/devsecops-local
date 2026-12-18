#!/usr/bin/env bash
# Prova di restore: ripristina un backup in container PostgreSQL usa e getta e confronta i
# conteggi con quelli registrati al momento del backup. Un backup mai ripristinato non è
# un backup: questo script è il criterio, e non tocca la piattaforma in esercizio.
#
# Uso: scripts/restore_drill.sh [backups/<timestamp>]   (default: l'ultimo)
# Exit: 0 ripristino verificato, 1 dati diversi dal backup, 2 errore operativo.
set -euo pipefail
cd "$(dirname "$0")/.."

dir=${1:-}
if [[ -z "$dir" ]]; then
  dir=$(ls -1d backups/*/ 2>/dev/null | sort | tail -1 || true)
fi
[[ -n "$dir" && -f "$dir/metadata.json" ]] || { echo "nessun backup da provare (atteso $dir)" >&2; exit 2; }
[[ -f "$dir/dojo.dump" && -f "$dir/dtrack.dump" && -f "$dir/trivy-db.tar.gz" ]] \
  || { echo "backup incompleto in $dir" >&2; exit 2; }

PG_IMAGE=${PG_IMAGE:-postgres:18.6-alpine}
suffix="$$-$RANDOM"
vol_dojo="drill-dojo-$suffix"
vol_dtrack="drill-dtrack-$suffix"
vol_trivy="drill-trivy-$suffix"
c_dojo="drill-dojo-db-$suffix"
c_dtrack="drill-dtrack-db-$suffix"

cleanup() {
  docker rm -f "$c_dojo" "$c_dtrack" >/dev/null 2>&1 || true
  docker volume rm "$vol_dojo" "$vol_dtrack" "$vol_trivy" >/dev/null 2>&1 || true
}
trap cleanup EXIT

fatal() { echo "prova di restore fallita: $1" >&2; exit 2; }

wait_ready() {
  local container=$1
  for _ in $(seq 1 60); do
    if docker exec "$container" pg_isready -U postgres >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  fatal "PostgreSQL $container non pronto"
}

# PGDATA esplicito: il percorso di default cambia fra major version e non deve decidere
# l'esito della prova.
start_pg() {
  local name=$1 volume=$2 db=$3
  docker volume create "$volume" >/dev/null
  docker run -d --name "$name" -e POSTGRES_USER=postgres -e POSTGRES_PASSWORD=drill -e POSTGRES_DB="$db" \
    -e PGDATA=/tmp/pgdata -v "$volume":/tmp/pgdata "$PG_IMAGE" >/dev/null || fatal "avvio $name"
  wait_ready "$name"
}

restore() {
  local container=$1 db=$2 dump=$3
  docker exec -i "$container" pg_restore -U postgres -d "$db" --no-owner --no-privileges < "$dump" >"$dump.restore.log" 2>&1 || {
    # I warning su commenti/estensioni non invalidano il ripristino: decide il confronto dei conteggi.
    grep -qiE '^(pg_restore: error)' "$dump.restore.log" && fatal "pg_restore $dump: $(grep -m1 'error' "$dump.restore.log")"
  }
}

count() {
  local container=$1 db=$2 query=$3
  docker exec "$container" psql -U postgres -d "$db" -tA -c "$query"
}

start_pg "$c_dojo" "$vol_dojo" defectdojo
start_pg "$c_dtrack" "$vol_dtrack" dtrack
restore "$c_dojo" defectdojo "$dir/dojo.dump"
restore "$c_dtrack" dtrack "$dir/dtrack.dump"

expected() { python3 -c "import json,sys; print(json.load(open('$dir/metadata.json'))['counts']['$1']['$2'])"; }

status=0
printf '%-28s %10s %10s %s\n' 'dato' 'backup' 'ripristino' 'esito'
compare() {
  local label=$1 expected_value=$2 actual=$3
  if [[ "$expected_value" == "$actual" ]]; then
    printf '%-28s %10s %10s ok\n' "$label" "$expected_value" "$actual"
  else
    printf '%-28s %10s %10s DIVERSO\n' "$label" "$expected_value" "$actual"
    status=1
  fi
}

compare 'dojo_finding'      "$(expected dojo findings)"       "$(count "$c_dojo" defectdojo 'select count(*) from dojo_finding')"
compare 'dojo_test'         "$(expected dojo tests)"          "$(count "$c_dojo" defectdojo 'select count(*) from dojo_test')"
compare 'dojo_product'      "$(expected dojo products)"       "$(count "$c_dojo" defectdojo 'select count(*) from dojo_product')"
compare 'auth_user'         "$(expected dojo users)"          "$(count "$c_dojo" defectdojo 'select count(*) from auth_user')"
compare 'PROJECT'           "$(expected dtrack projects)"     "$(count "$c_dtrack" dtrack 'select count(*) from "PROJECT"')"
compare 'COMPONENT'         "$(expected dtrack components)"   "$(count "$c_dtrack" dtrack 'select count(*) from "COMPONENT"')"
compare 'VULNERABILITY'     "$(expected dtrack vulnerabilities)" "$(count "$c_dtrack" dtrack 'select count(*) from "VULNERABILITY"')"

# Cache CVE: confronto del digest dell'albero, non della sola presenza dell'archivio.
docker volume create "$vol_trivy" >/dev/null
docker run --rm -v "$vol_trivy":/cache -v "$PWD/$dir":/in:ro "$PG_IMAGE" \
  sh -c 'tar -C /cache -xzf /in/trivy-db.tar.gz' || fatal 'estrazione cache CVE'
restored_digest=$(docker run --rm -v "$vol_trivy":/cache:ro "$PG_IMAGE" sh -c \
  'cd /cache && find . -type f | sort | xargs sha256sum | sha256sum | cut -d" " -f1')
compare 'trivy cache (sha256)' "$(cat "$dir/trivy-db.sha256")" "$restored_digest"

# Un triage deve restare leggibile: non basta che le righe esistano.
triage=$(docker exec "$c_dojo" psql -U postgres -d defectdojo -tA -c \
  "select count(*) from dojo_finding where length(coalesce(mitigation,'')) > 40")
echo "  finding con mitigation nel ripristino: $triage"
[[ "$triage" -gt 0 ]] || { echo '  nessuna mitigation ripristinata: il ripristino non è utilizzabile'; status=1; }

echo
if [[ "$status" == 0 ]]; then
  echo "prova di restore superata: $dir"
else
  echo "prova di restore FALLITA: $dir" >&2
fi
exit "$status"
