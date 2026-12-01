#!/usr/bin/env bash
# Run Suricata (ET Open rules) and Zeek (JSON logs) over every capture in <dir>/pcaps.
#
#   scripts/run-engines.sh <dir>
#
# Writes <dir>/suricata/all/eve.json, <dir>/zeek/<capture>/<log>.log, <dir>/suricata.version and
# <dir>/zeek.version. Needs Docker. Industrial parsers (Modbus, DNP3, EtherNet/IP), off by default
# in Suricata, are switched on.
set -euo pipefail

dir=$(cd "${1:?directory with a pcaps/ subdirectory}" && pwd)
suricata_image=${SURICATA_IMAGE:-jasonish/suricata:8.0}
zeek_image=${ZEEK_IMAGE:-zeek/zeek:9.0}
mkdir -p "$dir/suricata" "$dir/zeek"

docker run --rm -v "$dir:/work" --entrypoint /bin/sh "$suricata_image" -c '
  set -e
  suricata-update --no-test --no-reload -q >/dev/null 2>&1 || suricata-update --no-test --no-reload
  suricata -V | head -1 > /work/suricata.version
  # the default EVE output leaves out the industrial protocols: add them after ike (same line in 7.x and 8.x)
  awk "{print} /^        - ike\$/ {print \"        - modbus\"; print \"        - dnp3\"; print \"        - enip\"}" \
    /etc/suricata/suricata.yaml > /tmp/suricata.yaml
  grep -q "^        - modbus$" /tmp/suricata.yaml || { echo "cannot add industrial EVE types" >&2; exit 1; }
  # one run over the whole directory: the rule set is loaded once
  mkdir -p /work/suricata/all
  suricata -c /tmp/suricata.yaml -r /work/pcaps -l /work/suricata/all -k none \
    --set app-layer.protocols.modbus.enabled=yes \
    --set app-layer.protocols.dnp3.enabled=yes \
    --set app-layer.protocols.enip.enabled=yes \
    >/work/suricata/all/run.txt 2>&1 || { tail -20 /work/suricata/all/run.txt >&2; exit 1; }
  rm -f /work/suricata/all/fast.log /work/suricata/all/stats.log /work/suricata/all/suricata.log
'

docker run --rm -v "$dir:/work" --entrypoint /bin/sh "$zeek_image" -c '
  set -e
  zeek --version > /work/zeek.version
  for p in /work/pcaps/*.pcap; do
    d=/work/zeek/$(basename "$p" .pcap); mkdir -p "$d"
    (cd "$d" && zeek -C -r "$p" LogAscii::use_json=T >/dev/null 2>&1) || echo "zeek failed on $p" >&2
  done
'
