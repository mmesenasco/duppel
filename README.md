# duppel

Realistic security telemetry for testing log and alert pipelines without a lab.

duppel replays real-format logs and alerts from security products (firewalls, IDS, identity platforms,
deception tools, endpoint and backup products) over the transports those products use, and records
exactly what it sent. Whatever system receives them can then be checked against that record.

## What it does
- **Corpus.** Vendor-format samples with their provenance and licence, one set per source file
  (`corpus/<integration>/<set>/`): 495 sets, about 9,000 records, from 40 integrations, checked every
  week against their upstream sources. See [docs/corpus.md](docs/corpus.md) for the list.
- **Scenarios.** Timelines of records sent to named endpoints, with ground-truth labels (malicious,
  benign, ATT&CK technique, synthetic or captured). See [docs/scenarios.md](docs/scenarios.md).
- **Transports.** Syslog over UDP, TCP and TLS (RFC 3164 or RFC 5424 headers, newline or
  octet-counted framing) and HTTP webhooks (bearer tokens, HMAC signatures).
- **Mocks for pull sources.** An Office 365 Management Activity API mock built from the corpus, served
  by [`elastic/stream`](https://github.com/elastic/stream) behind a TLS front with a test CA.
- **Real engines in containers.** Suricata reading pcaps produces genuine EVE JSON to replay.
- **Manifest.** Every run writes `manifest.jsonl`, one line per message sent, with its labels: the
  contract with any receiver. See [docs/contract.md](docs/contract.md).

duppel never states how a receiver should react. Expectations belong to whoever tests a receiver,
in their own repository, through the target file and hooks ([docs/connecting.md](docs/connecting.md)).

## Quick start
```bash
uv venv -p 3.13 .venv && uv pip install -p .venv/bin/python -e ".[dev]"
.venv/bin/duppel corpus list --integration fortinet_fortigate
.venv/bin/duppel scenario list
.venv/bin/duppel sink --host 127.0.0.1 &                      # a neutral receiver that records everything
.venv/bin/duppel run fortigate-sslvpn-bruteforce --target targets/sink.yaml --speed 0
```
`--speed 0` sends everything at once; `--speed 10` plays the timeline ten times faster.

With Docker:
```bash
docker compose --profile selftest up --build --abort-on-container-exit --exit-code-from selftest
docker compose --profile o365 up -d        # Office 365 API mock on login.microsoftonline.com / manage.office.com
```

## Commands
```
duppel corpus list|validate|show SET
duppel corpus check-upstream [--report FILE]                 # exit 1 when upstream samples changed
duppel import elastic --package NAME [...] | --registered [--update] [--checkout PATH]
duppel scenario list|render NAME
duppel run NAME --target FILE [--speed X] [--dry-run]
duppel sink [--udp PORT] [--tcp PORT] [--http PORT] [--out FILE]
duppel mock o365 [--set SET ...] [--tenant ID]
duppel sanitize IN OUT [--map-private] [--rules sanitize.local.yaml]
duppel check-forbidden [--env DUPPEL_FORBIDDEN] [--require]
```

## Licences
duppel's code is Apache-2.0. Corpus files keep the licence of their source, recorded in each
`sample.yaml` and summarised in [NOTICE](NOTICE). Packet captures are not committed.
