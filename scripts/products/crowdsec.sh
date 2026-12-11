#!/usr/bin/env bash
# Run the current CrowdSec in a container, replay the activity of scripts/product_inputs.py and keep
# its alerts and the decision stream a bouncer gets: <out>/alerts.jsonl, stream.json, timeline.jsonl,
# generated.yaml (duppel import generated).
#
#   scripts/products/crowdsec.sh <out dir>       (CROWDSEC_VERSION=1.7.4 to pin a release)
set -euo pipefail
out=$(realpath -m "$1")
here=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$out/logs" && chmod 777 "$out/logs"
version=${CROWDSEC_VERSION:-$(curl -fsSL https://api.github.com/repos/crowdsecurity/crowdsec/releases/latest | jq -r .tag_name)}
version=v${version#v}
image="crowdsecurity/crowdsec:$version"
key=$(openssl rand -hex 16)
docker pull -q "$image"

docker run -d --name crowdsec --hostname crowdsec -p 127.0.0.1:8080:8080 \
  -e COLLECTIONS="crowdsecurity/nginx crowdsecurity/sshd crowdsecurity/base-http-scenarios crowdsecurity/http-cve" \
  -e BOUNCER_KEY_duppel="$key" -e DISABLE_ONLINE_API=true -e CROWDSEC_BYPASS_DB_VOLUME_CHECK=true \
  -v "$out/logs:/logs" "$image" >/dev/null
for _ in $(seq 1 60); do
  docker exec crowdsec cscli lapi status >/dev/null 2>&1 && break
  if [ "$(docker inspect -f '{{.State.Running}}' crowdsec)" != true ]; then break; fi
  sleep 3
done
if ! docker exec crowdsec cscli lapi status; then docker logs crowdsec 2>&1 | tail -60; exit 1; fi

python3 "$here/scripts/product_inputs.py" crowdsec "$out"
while read -r step; do
  file=$(jq -r .file <<<"$step"); kind=$(jq -r .log <<<"$step")
  type=$([ "$kind" = access ] && echo nginx || echo syslog)
  docker exec crowdsec crowdsec -c /etc/crowdsec/config.yaml -dsn "file:///logs/$file" -type "$type" -no-api 2>&1 | tail -3
done < "$out/timeline.jsonl"
sleep 10

: > "$out/alerts.jsonl"
for id in $(docker exec crowdsec cscli alerts list -o json --limit 0 | jq -r '.[]?.id' | sort -n); do
  docker exec crowdsec cscli alerts inspect "$id" -d -o json | jq -c . >> "$out/alerts.jsonl"
done
curl -fsS -H "X-Api-Key: $key" "http://127.0.0.1:8080/v1/decisions/stream?startup=true" | jq -c . > "$out/stream.json"
real=$(docker exec crowdsec cscli version 2>&1 | sed -n 's/^version: *v\{0,1\}\([0-9.]*\).*/\1/p' | head -1)
docker rm -f crowdsec >/dev/null
echo "CrowdSec $real: $(wc -l < "$out/alerts.jsonl") alerts; stream: $(jq '.new | length' "$out/stream.json") decisions"

cat > "$out/generated.yaml" <<YAML
integration: crowdsec
product: CrowdSec
version: "$real"
generator: "$image"
license: MIT
inputs: synthetic sshd and nginx access logs from scripts/product_inputs.py, replayed with crowdsec -dsn
records: alerts.jsonl
notes: >-
  Alerts (cscli alerts inspect -d) of CrowdSec with the hub collections nginx, sshd,
  base-http-scenarios and http-cve (MIT) for invented logs on documentation addresses.
extra:
  - name: decisions-stream
    file: stream.json
    description: the Local API decision stream a bouncer gets at start-up (/v1/decisions/stream?startup=true)
    labels: {truth: malicious, kind: detection}
YAML
