#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
IMAGE=${POC_IMAGE:-devsecops-local-runner:2.0}
ZAP_IMAGE=${ZAP_IMAGE:-ghcr.io/zaproxy/zaproxy:stable}
mkdir -p "$ROOT/reports"
mode=${1:-demo}
case "$mode" in demo|good|bad|build) ;; *) echo 'Usage: run.sh [build|demo|good|bad]'; exit 2;; esac
core() { docker run --rm --network devsecops-local-net --user "$(id -u):$(id -g)" -e HOME=/tmp -e TRIVY_SERVER=http://trivy:4954 -e TRIVY_TOKEN -v "$ROOT:/work" "$IMAGE" "$@"; }
# config/ and scripts/ are baked into the image: a cached rebuild on every run keeps the
# runner in sync with the tree instead of silently scanning with the previous config.
docker build -q -t "$IMAGE" . >/dev/null
if [[ "$mode" == build ]]; then
 docker pull "$ZAP_IMAGE"
 exit
fi
# Only the fixed demo target is scanned. No published host ports.
network="poc-${$}-${RANDOM}"
web="${network}-web"
cleanup() { docker rm -f "$web" >/dev/null 2>&1 || true; docker network rm "$network" >/dev/null 2>&1 || true; }
trap cleanup EXIT
run_profile() {
 local p=$1 out="$ROOT/reports/$1" rc=0
 # Remove only the two known output directories, never an arbitrary path.
 rm -rf "$out"; mkdir -p "$out"
 core python /opt/poc/scripts/core.py "$p" || return 2
 cleanup
 docker network create --internal "$network" >/dev/null || return 2
 docker run -d --name "$web" --network "$network" --network-alias target --user 10001:10001 --cap-drop ALL --security-opt no-new-privileges -e PROFILE="$p" -v "$ROOT/fixtures/web:/app:ro" "$IMAGE" python /app/server.py >/dev/null || return 2
 # ZAP writes as its own container user; grant write only to this temporary report directory.
 mkdir -p "$out/zap-work"; chmod 0777 "$out/zap-work"
 cp config/zap.yaml "$out/zap-work/zap.yaml"
 chmod 0644 "$out/zap-work/zap.yaml"
 chmod 0755 "$out"
 local ready=0
 for i in {1..20}; do
   if docker exec "$web" python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/',timeout=2)" >/dev/null 2>&1; then ready=1; break; fi
   sleep 1
 done
 if [[ "$ready" != 1 ]]; then echo 'Target not ready' >&2; return 2; fi
 local zap_started=$(date +%s%3N)
 docker run --rm --network "$network" -v "$out/zap-work:/zap/wrk" "$ZAP_IMAGE" zap.sh -cmd -autorun /zap/wrk/zap.yaml > "$out/zap.log" 2>&1 || rc=$?
 local zap_ms=$(( $(date +%s%3N) - zap_started ))
 printf '{"exit":%s,"ms":%s}\n' "$rc" "$zap_ms" > "$out/dast-status.json"
 for f in dast.json dast.html dast.xml; do [[ ! -f "$out/zap-work/$f" ]] || cp "$out/zap-work/$f" "$out/$f"; done
 cleanup
 local gate_rc=0
 # Modalita' PR: con POC_BASELINE il gate blocca solo i finding che la baseline non conosce.
 # Con POC_BASELINE=dojo la baseline e' lo stato del branch di destinazione preso *prima* della
 # pubblicazione: dopo il publish il finding nuovo sarebbe gia' dentro e il gate non vedrebbe nulla.
 local gate_args=()
 local baseline_file=''
 if [[ -n "${POC_BASELINE:-}" ]]; then
   if [[ "$POC_BASELINE" == dojo ]]; then
     local product="DevSecOps PoC ${p^^}"
     python3 scripts/baseline.py dojo "$product" "$p" --out "$out/baseline-at-start.json" || return 2
     baseline_file="reports/$p/baseline-at-start.json"
   else
     baseline_file="${POC_BASELINE#/work/}"
   fi
   gate_args=(--baseline "/work/$baseline_file")
 fi
 core python /opt/poc/scripts/gate.py "/work/reports/$p" /opt/poc/config/policy.json "${gate_args[@]}" || gate_rc=$?
 # Publish only complete, valid scan results. A policy failure still publishes.
 if [[ "$gate_rc" != 2 ]]; then
   python3 scripts/publish.py "$p" || return 2
 fi
 python3 scripts/metrics.py "$p" || true
 return "$gate_rc"
}
if [[ "$mode" == demo ]]; then
 good=0; bad=0
 run_profile good || good=$?
 run_profile bad || bad=$?
 core python /opt/poc/scripts/verify_demo.py "$good" "$bad"
else
 run_profile "$mode"
fi
