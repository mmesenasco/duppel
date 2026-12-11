#!/usr/bin/env bash
# Install the current OpenCanary from PyPI, touch its decoys with scripts/canary_activity.py and keep
# its log: <out>/opencanary.log, timeline.jsonl, generated.yaml (duppel import generated).
# Needs root for the standard ports and for documentation addresses on the loopback interface.
#
#   sudo scripts/products/opencanary.sh <out dir> <python with opencanary, paramiko, pymysql>
set -euo pipefail
out=$(realpath -m "$1")
py=$2
here=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$out"
for ip in 192.0.2.50 198.51.100.80 198.51.100.81 198.51.100.82 198.51.100.83 198.51.100.84 198.51.100.85 198.51.100.86 198.51.100.87; do
  ip addr add "$ip/32" dev lo 2>/dev/null || true
done
conf=$(mktemp -d)
"$py" "$here/scripts/canary_activity.py" config "$conf/opencanary.conf" --log "$out/opencanary.log" --listen 192.0.2.50
(cd "$conf" && "$(dirname "$py")/opencanaryd" --dev > "$out/daemon.log" 2>&1 &)
for _ in $(seq 1 30); do
  [ "$(grep -c "starting on" "$out/daemon.log" 2>/dev/null)" -ge 8 ] && break
  sleep 1
done
sleep 2
if grep -q CannotListenError "$out/daemon.log"; then grep -B2 CannotListenError "$out/daemon.log"; exit 1; fi
"$py" "$here/scripts/canary_activity.py" drive "$out"
sleep 3
pkill -f opencanaryd || true
real=$("$py" -c 'import opencanary; print(opencanary.__version__)')
echo "OpenCanary $real: $(wc -l < "$out/opencanary.log") log lines"

cat > "$out/generated.yaml" <<YAML
integration: opencanary
product: OpenCanary
version: "$real"
generator: "opencanary $real (PyPI)"
license: BSD-3-Clause
inputs: logins and commands against the decoys from scripts/canary_activity.py
records: opencanary.log
notes: >-
  OpenCanary's JSON log for invented logins from documentation addresses to a decoy on
  192.0.2.50 (FTP, HTTP, SSH, Telnet, MySQL, Redis, HTTP proxy, Git).
YAML
