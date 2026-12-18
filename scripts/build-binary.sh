#!/usr/bin/env bash
set -euo pipefail
src=$1; out=$2; profile=$3
mkdir -p "$(dirname "$out")"
case "$profile" in
 good) gcc -O0 -fstack-protector-all -fPIE -pie -Wl,-z,relro,-z,now,-z,noexecstack "$src" -o "$out";;
 bad) gcc -O0 -fno-stack-protector -fno-pie -no-pie -Wl,-z,norelro,-z,execstack "$src" -o "$out";;
 *) exit 2;;
esac
