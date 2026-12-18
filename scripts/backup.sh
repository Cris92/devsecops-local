#!/usr/bin/env bash
# Backup verificabile dei tre stati che non si possono ricostruire in una run:
# i dati di DefectDojo (triage, risk acceptance), quelli di Dependency-Track (progetti,
# violazioni, storico SBOM) e la cache del database CVE di Trivy (ricostruibile, ma
# riscaricarla costa minuti e banda: si salva insieme al resto).
#
# Le credenziali non passano mai da argv o da file: pg_dump gira dentro il container
# usando l'autenticazione locale del server PostgreSQL.
#
# Uso: scripts/backup.sh            -> backups/<timestamp utc>/
#      POC_BACKUP_KEEP=14 scripts/backup.sh
set -euo pipefail
cd "$(dirname "$0")/.."

KEEP=${POC_BACKUP_KEEP:-7}
DOJO_DB_CONTAINER=${DOJO_DB_CONTAINER:-devsecops-local-dojo-postgres-1}
DTRACK_DB_CONTAINER=${DTRACK_DB_CONTAINER:-devsecops-local-dtrack-db-1}
TRIVY_VOLUME=${TRIVY_VOLUME:-devsecops-local_trivy-db}
TAR_IMAGE=${TAR_IMAGE:-postgres:18.6-alpine}

umask 077
stamp=$(date -u +%Y%m%dT%H%M%SZ)
dir="backups/$stamp"
mkdir -p "$dir"

fatal() { echo "backup fallito: $1" >&2; exit 2; }

for container in "$DOJO_DB_CONTAINER" "$DTRACK_DB_CONTAINER"; do
  docker inspect -f '{{.State.Running}}' "$container" 2>/dev/null | grep -qx true \
    || fatal "container $container non attivo"
done
docker volume inspect "$TRIVY_VOLUME" >/dev/null 2>&1 || fatal "volume $TRIVY_VOLUME assente"

# pg_dump dentro il container: il dump è il formato custom, quindi ripristinabile con
# pg_restore e verificabile tabella per tabella.
dump_db() {
  local container=$1 prefix=$2 user db
  user=$(docker exec "$container" printenv POSTGRES_USER)
  db=$(docker exec "$container" printenv POSTGRES_DB)
  docker exec "$container" pg_dump -U "$user" -d "$db" --format=custom --compress=6 \
    > "$dir/$prefix.dump" || fatal "pg_dump $prefix"
  [[ $(stat -c %s "$dir/$prefix.dump") -gt 1024 ]] || fatal "dump $prefix vuoto"
}

# Conteggi di controllo: sono il criterio della prova di restore, non un riassunto.
count() {
  local container=$1 user=$2 db=$3 query=$4
  docker exec "$container" psql -U "$user" -d "$db" -tA -c "$query"
}

dump_db "$DOJO_DB_CONTAINER" dojo
dump_db "$DTRACK_DB_CONTAINER" dtrack

dojo_user=$(docker exec "$DOJO_DB_CONTAINER" printenv POSTGRES_USER)
dtrack_user=$(docker exec "$DTRACK_DB_CONTAINER" printenv POSTGRES_USER)

dojo_findings=$(count "$DOJO_DB_CONTAINER" "$dojo_user" defectdojo 'select count(*) from dojo_finding')
dojo_tests=$(count "$DOJO_DB_CONTAINER" "$dojo_user" defectdojo 'select count(*) from dojo_test')
dojo_products=$(count "$DOJO_DB_CONTAINER" "$dojo_user" defectdojo 'select count(*) from dojo_product')
dojo_users=$(count "$DOJO_DB_CONTAINER" "$dojo_user" defectdojo 'select count(*) from auth_user')
dtrack_projects=$(count "$DTRACK_DB_CONTAINER" "$dtrack_user" dtrack 'select count(*) from "PROJECT"')
dtrack_components=$(count "$DTRACK_DB_CONTAINER" "$dtrack_user" dtrack 'select count(*) from "COMPONENT"')
dtrack_vulns=$(count "$DTRACK_DB_CONTAINER" "$dtrack_user" dtrack 'select count(*) from "VULNERABILITY"')

# Cache CVE: archivio + digest dell'albero, così la prova di restore confronta i byte
# ripristinati e non solo la presenza del file.
docker run --rm -v "$TRIVY_VOLUME":/cache:ro -v "$PWD/$dir":/out "$TAR_IMAGE" sh -c \
  'tar -C /cache -czf /out/trivy-db.tar.gz . && cd /cache && find . -type f | sort | xargs sha256sum | sha256sum | cut -d" " -f1 > /out/trivy-db.sha256' \
  || fatal 'archivio cache Trivy'
trivy_files=$(docker run --rm -v "$TRIVY_VOLUME":/cache:ro "$TAR_IMAGE" sh -c 'find /cache -type f | wc -l')

python3 - "$dir" "$stamp" "$dojo_findings" "$dojo_tests" "$dojo_products" "$dojo_users" \
  "$dtrack_projects" "$dtrack_components" "$dtrack_vulns" "$trivy_files" <<'PY'
import json, subprocess, sys
from pathlib import Path
dir_, stamp, *nums = sys.argv[1:]
dojo_findings, dojo_tests, dojo_products, dojo_users, dtrack_projects, dtrack_components, dtrack_vulns, trivy_files = map(int, nums)

def version(container):
    try:
        return subprocess.run(['docker', 'inspect', '-f', '{{.Config.Image}}', container],
                              capture_output=True, text=True, check=True).stdout.strip()
    except subprocess.CalledProcessError:
        return None

meta = {
    'created': stamp,
    'images': {'dojo_db': version('devsecops-local-dojo-postgres-1'),
               'dtrack_db': version('devsecops-local-dtrack-db-1'),
               'trivy': version('devsecops-local-trivy-1')},
    'counts': {
        'dojo': {'findings': dojo_findings, 'tests': dojo_tests, 'products': dojo_products, 'users': dojo_users},
        'dtrack': {'projects': dtrack_projects, 'components': dtrack_components, 'vulnerabilities': dtrack_vulns},
        'trivy': {'files': trivy_files},
    },
}
Path(dir_, 'metadata.json').write_text(json.dumps(meta, indent=2) + '\n')
PY

# Checksum di ogni artefatto: un backup che non si può verificare non è un backup.
( cd "$dir" && sha256sum ./* > SHA256SUMS )

# Retention: tiene i backup più recenti e non tocca altro.
mkdir -p backups
mapfile -t old < <(ls -1d backups/*/ 2>/dev/null | sort | head -n -"$KEEP")
if [[ ${#old[@]} -gt 0 ]]; then
  printf 'rimossi (retention %s): %s\n' "$KEEP" "${old[*]#backups/}"
  printf '%s\n' "${old[@]}" | xargs rm -rf
fi

echo "backup: $dir"
echo "  DefectDojo      finding ${dojo_findings}, test ${dojo_tests}, prodotti ${dojo_products}"
echo "  Dependency-Track progetti ${dtrack_projects}, componenti ${dtrack_components}, vulnerabilita ${dtrack_vulns}"
echo "  cache CVE       ${trivy_files} file"
du -sh "$dir" | awk '{print "  dimensione      " $1}'
echo "verifica: scripts/restore_drill.sh $dir"
