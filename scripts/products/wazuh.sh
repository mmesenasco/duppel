#!/usr/bin/env bash
# Run the current Wazuh manager in a container, feed it the activity of scripts/product_inputs.py
# and keep its alerts: <out>/alerts.json, timeline.jsonl, generated.yaml (duppel import generated).
#
#   scripts/products/wazuh.sh <out dir>          (WAZUH_VERSION=4.14.1 to pin a release)
set -euo pipefail
out=$(realpath -m "$1")
here=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$out/logs" && chmod 777 "$out/logs"
version=${WAZUH_VERSION:-$(curl -fsSL https://api.github.com/repos/wazuh/wazuh/releases/latest | jq -r .tag_name)}
version=${version#v}
image="wazuh/wazuh-manager:$version"
docker pull -q "$image"

python3 "$here/scripts/product_inputs.py" wazuh "$out" --create
docker run -d --name wazuh --hostname wazuh-manager -v "$out/logs:/logs" "$image" >/dev/null
wait_running() {
  for _ in $(seq 1 60); do
    # a daemon writes its pid file once it runs; a restart removes and rewrites them
    if docker exec wazuh sh -c 'ls /var/ossec/var/run/wazuh-analysisd-*.pid /var/ossec/var/run/wazuh-logcollector-*.pid' >/dev/null 2>&1; then
      docker exec wazuh /var/ossec/bin/wazuh-control status || true
      return 0
    fi
    sleep 5
  done
  docker logs wazuh | tail -50
  return 1
}
wait_running

# watch the step files: auth logs as syslog, access logs as Apache combined
docker exec wazuh bash -c 'cat >> /var/ossec/etc/ossec.conf <<CONF
<ossec_config>
  <localfile><log_format>syslog</log_format><location>/logs/ssh-*.log</location></localfile>
  <localfile><log_format>syslog</log_format><location>/logs/privilege-*.log</location></localfile>
  <localfile><log_format>apache</log_format><location>/logs/web-*.log</location></localfile>
</ossec_config>
CONF'
docker exec wazuh /var/ossec/bin/wazuh-control restart >/dev/null
wait_running
sleep 30   # logcollector opens the files; only lines written after that are read

python3 "$here/scripts/product_inputs.py" wazuh "$out"
sleep 60
docker exec wazuh cat /var/ossec/logs/alerts/alerts.json > "$out/alerts.json"
real=$(docker exec wazuh /var/ossec/bin/wazuh-control info -v | tr -d 'v\r')
docker rm -f wazuh >/dev/null
echo "Wazuh $real: $(wc -l < "$out/alerts.json") alerts"

cat > "$out/generated.yaml" <<YAML
integration: wazuh
product: Wazuh
version: "$real"
generator: "$image"
license: GPL-2.0-only
inputs: synthetic sshd, sudo, useradd and web access logs from scripts/product_inputs.py
records: alerts.json
notes: >-
  Alerts of the Wazuh manager for synthetic logs on documentation addresses. Rule descriptions come
  from the Wazuh ruleset (GPL-2.0); the log lines are invented.
YAML
