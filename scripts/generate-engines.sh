#!/usr/bin/env bash
# Run the current Suricata and Zeek over test captures of OISF/suricata-verify.
#
#   scripts/generate-engines.sh <suricata-verify checkout> <output dir>
#
# Needs Docker. Picks captures under 2 MB whose path names a protocol duppel cares about (or an
# industrial protocol), runs Suricata with the ET Open rules and Zeek with JSON logs, and writes
# versions.env for `duppel import engines`. Captures stay in the output directory, which is never
# committed.
set -euo pipefail

inputs=${1:?suricata-verify checkout}
out=${2:?output directory}
suricata_image=${SURICATA_IMAGE:-jasonish/suricata:8.0}
zeek_image=${ZEEK_IMAGE:-zeek/zeek:9.0}
max_bytes=${MAX_PCAP_BYTES:-2000000}
max_pcaps=${MAX_PCAPS:-400}
pattern=${PCAP_PATTERN:-'(dns|tls|http|ssh|smb|krb|kerberos|ldap|rdp|quic|ftp|smtp|dhcp|ntp|snmp|sip|mqtt|nfs|ike|modbus|dnp3|enip|cip|bacnet|scan|alert|anomaly|ja3|ja4|file)'}

rm -rf "$out" && mkdir -p "$out/pcaps" "$out/suricata" "$out/zeek"
out=$(cd "$out" && pwd)

# select captures; flatten their paths into unique file names
count=0
while IFS= read -r -d '' pcap; do
  rel=${pcap#"$inputs"/}
  [ "$(stat -c %s "$pcap")" -le "$max_bytes" ] || continue
  echo "$rel" | grep -Eiq "$pattern" || continue
  [ "$count" -lt "$max_pcaps" ] || break
  cp "$pcap" "$out/pcaps/$(echo "$rel" | tr '/' '_')"
  count=$((count + 1))
done < <(find "$inputs" -name '*.pcap' -print0 | sort -z)
echo "selected $count captures" >&2

docker run --rm -v "$out:/work" --entrypoint /bin/sh "$suricata_image" -c '
  set -e
  suricata-update --no-test --no-reload -q >/dev/null 2>&1 || suricata-update --no-test --no-reload
  suricata -V | head -1 > /work/suricata.version
  # one run over the whole directory: the rule set is loaded once
  mkdir -p /work/suricata/all
  suricata -r /work/pcaps -l /work/suricata/all -k none >/work/suricata/all/run.txt 2>&1 || { tail -20 /work/suricata/all/run.txt >&2; exit 1; }
  rm -f /work/suricata/all/fast.log /work/suricata/all/stats.log /work/suricata/all/suricata.log
  ls /var/lib/suricata/rules/ > /work/rules.list 2>/dev/null || true
'

docker run --rm -v "$out:/work" --entrypoint /bin/sh "$zeek_image" -c '
  set -e
  zeek --version > /work/zeek.version
  for p in /work/pcaps/*.pcap; do
    d=/work/zeek/$(basename "$p" .pcap); mkdir -p "$d"
    (cd "$d" && zeek -C -r "$p" LogAscii::use_json=T >/dev/null 2>&1) || echo "zeek failed on $p" >&2
  done
'

suricata_version=$(grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' "$out/suricata.version" | head -1)
zeek_version=$(grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' "$out/zeek.version" | head -1)
{
  echo "SURICATA_VERSION=$suricata_version"
  echo "ZEEK_VERSION=$zeek_version"
  echo "INPUTS_COMMIT=$(git -C "$inputs" rev-parse HEAD)"
  echo "RULES=ET Open via suricata-update, $(date -u +%Y-%m-%d)"
  echo "CAPTURES=$count"
} > "$out/versions.env"
cat "$out/versions.env" >&2
