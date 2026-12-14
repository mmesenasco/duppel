# <img src="docs/assets/logo.svg" alt="" width="40" height="40" align="top"> duppel

Realistic security telemetry for testing log and alert pipelines without a lab.

duppel replays real-format logs and alerts from security products (firewalls, IDS, identity platforms,
deception tools, endpoint and backup products) over the transports those products use, and records
exactly what it sent. Whatever system receives them can then be checked against that record.

## What it does
- **Corpus.** Vendor-format samples with their provenance and licence, one set per source file
  (`corpus/<integration>/<set>/`): about 1,100 sets from over 70 integrations, checked every week
  against their upstream sources. Includes labelled Wazuh alerts and recent Windows events from
  public attack data sets, output of the current Suricata and Zeek generated from public captures, labelled industrial
  traffic (Modbus, EtherNet/IP), Windows Server 2025 events recorded on GitHub-hosted runners, and
  alerts of the current Wazuh, CrowdSec and OpenCanary releases for generated activity.
  See [docs/corpus.md](docs/corpus.md) for the list and `duppel corpus stats` for the numbers.
- **Scenarios.** Timelines of records sent to named endpoints, with ground-truth labels (malicious,
  benign, ATT&CK technique, synthetic or captured), including attack chains across sources: VPN to
  Windows server, remote access to a PLC, a web server seen by three products. See
  [docs/scenarios.md](docs/scenarios.md).
- **Transports.** Syslog over UDP, TCP and TLS (RFC 3164 or RFC 5424 headers, newline or
  octet-counted framing), HTTP webhooks (bearer tokens, HMAC signatures) and MQTT 3.1.1 (QoS 0 or 1,
  TLS, topics built from record fields).
- **Pull feeds on the timeline.** During a run duppel serves KEV, EPSS, RSS advisories, MISP, TAXII 2.1
  and the CrowdSec Local API, and the scenario decides when each item appears or is withdrawn; every
  request the receiver makes is logged. See [docs/feeds.md](docs/feeds.md).
- **Mocks for pull sources.** An Office 365 Management Activity API mock built from the corpus, served
  by [`elastic/stream`](https://github.com/elastic/stream) behind a TLS front with a test CA.
- **Current timestamps.** `retime` moves the timestamps inside replayed records to their send time,
  keeping their format; `pace: original` replays a capture with its own rhythm.
- **Real engines in containers.** Suricata reading pcaps produces genuine EVE JSON to replay.
- **Manifest.** Every run writes `manifest.jsonl`, one line per message sent, with its labels: the
  contract with any receiver. See [docs/contract.md](docs/contract.md).
- **Hard cases.** Sources that go quiet, floods, and malformed variants of real records (truncated,
  oversized, control characters, confusable Unicode, deep nesting).
- **Vendor releases.** Every set declares the product version it represents where its source tells;
  a weekly check compares that with the vendors' newest release cycles and, for FortiOS, with the
  log fields Fortinet documents for the newest version.
- **Your own captures.** `duppel capture o365` pulls audit records from a test tenant you control,
  `duppel import o365-capture` sanitises and labels them ([docs/o365-tenant.md](docs/o365-tenant.md)).
- **Coverage.** A receiver that reports what it made of each message (`results.jsonl`) gets a
  per-integration table from `duppel score`; `duppel scenario sweep` sends a whole integration.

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
duppel scenario list|render NAME [--speed X] [--retime]
duppel run NAME --target FILE [--speed X] [--retime] [--dry-run]
duppel sink [--udp PORT] [--tcp PORT] [--http PORT] [--out FILE]
duppel run intel-match --target FILE                          # also serves pull feeds (KEV, EPSS, RSS, MISP, TAXII, CrowdSec)
duppel mock o365 [--set SET ...] [--tenant ID] [--retime --out FILE]
duppel sanitize IN OUT [--map-private] [--rules sanitize.local.yaml]
duppel check-forbidden [--env DUPPEL_FORBIDDEN] [--require]
```

## Licences
duppel's code is Apache-2.0. Corpus files keep the licence of their source, recorded in each
`sample.yaml` and summarised in [NOTICE](NOTICE). Packet captures are not committed.
