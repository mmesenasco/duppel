# Corpus

## Layout
```
corpus/<integration>/<set>/
  sample.yaml        what the set is and where it comes from
  <files>            the records, exactly as the product writes them
  reference/         optional: a third party's normalisation of the same records
```
A set is addressed as `<integration>/<set>`. Integration names follow the source when imported
(`fortinet_fortigate`, `sonicwall_firewall`, …).

## sample.yaml
```yaml
integration: fortinet_fortigate
description: Elastic pipeline test samples, package fortinet_fortigate, data stream log, file test-fortinet-7-4.log.
format: lines                      # lines | json
files: [test-fortinet-7-4.log]
message_field: [event.original, message]   # json only: first present dotted path is the record
product: fortios                   # set by `duppel corpus versions --write` from corpus/vendors.yaml
product_version: "7.4"             # likewise, when the set name or reference documents tell
labels: {}                         # optional defaults merged into every message of the set
provenance:                        # source, license and retrieved are required
  source: elastic/integrations
  url: https://github.com/elastic/integrations/tree/<commit>/packages/...
  commit: <sha>
  license: Elastic-2.0
  retrieved: 2026-11-30
  notes: ...
reference: [reference/test-fortinet-7-4.log-expected.json]
```
`duppel corpus validate` checks every set: listed files exist, provenance is complete, at least one
record.

## Sources
| Source | How | Licence | Notes |
|---|---|---|---|
| [elastic/integrations](https://github.com/elastic/integrations) pipeline tests | `duppel import elastic --package <name>` | Elastic License 2.0 (some packages Apache-2.0, recorded per set) | Vendor-format samples plus Elastic's expected documents in `reference/`. Some are synthetic or from old firmware |
| Lab captures | `duppel sanitize` first, then a hand-written `sample.yaml` with `source: lab` | CC0-1.0 or Apache-2.0 | Only after sanitising (below) |
| Vendor documentation | copied examples, `source: vendor-docs` with the page URL | the vendor's terms | Short examples only |
| [AIT Alert Data Set](https://doi.org/10.5281/zenodo.8263181) (Zenodo) | `duppel import ait-ads --scenario <name>` | CC BY 4.0 (attribution in NOTICE) | Wazuh alerts (with the Suricata alerts Wazuh read) from eight attacked testbeds, labelled by attack phase |
| [splunk/attack_data](https://github.com/splunk/attack_data) | `duppel import attack-data [--since 2025-01-01]` | Apache-2.0 | Windows Security, Sysmon, PowerShell and System events as XML, one per line, from recent attack simulations; Office 365 Management Activity records from Splunk's test tenant (2020–2025) |
| [panther-labs/panther-analysis](https://github.com/panther-labs/panther-analysis) | `duppel import panther [--log-type-prefix Microsoft365.Audit]` | Apache-2.0 | Test events of detection rules, written by hand: real structure, invented values (`synthetic: true`) |
| A test Office 365 tenant you control | `duppel capture o365`, `duppel import o365-capture` ([o365-tenant.md](o365-tenant.md)) | duppel's own capture | Current audit records for the actions you choose, labelled by step |
| Generated industrial traffic (`scripts/ot_traffic.py`), read by Suricata and Zeek | the `OT samples` workflow, or `duppel import labelled <dir>` | Apache-2.0 (duppel's own output) | Modbus/TCP and EtherNet/IP between an HMI, an engineering station and an unknown host, labelled per record |
| Windows Server events recorded on a GitHub-hosted runner (`scripts/windows_activity.ps1`) | the `Windows samples` workflow, or `duppel import windows-runner <dir>` | Apache-2.0 (duppel's own output) | Security, System, Sysmon and PowerShell events of the runner image's Windows Server build |
| Product output for generated activity: Wazuh manager, CrowdSec, OpenCanary (`scripts/products/`) | the `Product samples` workflow, or `duppel import generated <dir>...` | per product: Wazuh GPL-2.0 (rule texts), CrowdSec MIT, OpenCanary BSD-3-Clause | Alerts of the current releases for invented logs and logins on documentation addresses, labelled per step |
| Engine output: Suricata and Zeek over [OISF/suricata-verify](https://github.com/OISF/suricata-verify) captures | `scripts/generate-engines.sh` (Docker), then `duppel import engines <dir>`; or the `Engine samples` workflow | captures MIT; alert messages from ET Open rules | Genuine output of the current engine versions; the captures are never committed |

Re-importing replaces the sets of a package; commit the result with the commit it came from.

## What is in it
Imported from elastic/integrations (`corpus/imports.yaml` lists package, version, licence and commit):

| Area | Integrations |
|---|---|
| Firewalls and VPN | `fortinet_fortigate`, `sonicwall_firewall`, `sophos`, `watchguard_firebox`, `stormshield`, `pfsense` (also OPNsense), `checkpoint`, `cisco_asa`, `cisco_ftd`, `cisco_meraki`, `panw`, `barracuda_cloudgen_firewall` |
| Network detection | `suricata`, `zeek`, `crowdsec` |
| Deception | `opencanary` |
| Endpoint | `sophos_central`, `eset_protect`, `bitdefender`, `microsoft_defender_endpoint`, `m365_defender`, `trend_micro_vision_one`, `cisco_secure_endpoint`, `sentinel_one`, `crowdstrike`, `fortinet_forticlient`, `fortinet_fortiedr` |
| Identity and SaaS | `o365`, `google_workspace`, `cisco_duo`, `jumpcloud`, `bitwarden`, `1password`, `cloudflare_logpush` |
| Email security | `mimecast`, `proofpoint_tap`, `proofpoint_essentials`, `fortinet_fortimail` |
| Backup and storage | `veeam`, `qnap_nas` |
| Hypervisor | `vsphere` (ESXi and vCenter syslog; a few pre-parsed metric documents) |
| Windows | `windows` (Security, Sysmon, PowerShell, AppLocker, Defender), `sysmon_linux` |
| Fortinet management | `fortinet_fortimanager`, `fortinet_fortiproxy` |

From the AIT Alert Data Set: `wazuh` (scenarios `russellmitchell` and `shaw`). From splunk/attack_data:
`windows_xml` (57 sets of recent Windows events). Generated: `suricata/engine-*` and `zeek/engine-*`.

### Recent Windows events (attack_data)
`duppel import attack-data` reads the test descriptions of splunk/attack_data, keeps the Windows
event logs in XML form from tests dated on or after `--since`, newest first, one set per technique
and channel (at most 60), and downloads them from Git LFS (files over 3 MB are skipped). Each set
keeps at most 200 events. A lab host logs its own background during a simulation, so sets carry
`truth: unknown` and the simulated technique as `simulation`, not as a verdict on each event.

### Office 365
Four sources feed `corpus/o365/`, and through it the Management Activity API mock:
- Elastic's pipeline tests (`elastic-*`): many record types, few records each.
- splunk/attack_data (`attack-data-*`): real records from Splunk's test tenant, one set per attack
  simulation (inbox rules, forwarding, consent grants, MFA changes, eDiscovery…), labelled
  `truth: unknown` with the technique as `simulation`. Splunk search exports and Graph records in the
  same data set are left out: they are not Management Activity records.
- panther-analysis (`panther-*`): hand-written test events, `synthetic: true`. Tests written in
  Panther's normalised form (lower-case field names) are left out. The mock serves no synthetic set.
- your own tenant (`tenant-*`): see [o365-tenant.md](o365-tenant.md).

Microsoft lists every audit record type in the schema's `AuditLogRecordType` table and adds rows as
services add audit events (Copilot, AI agents…). `corpus/o365-record-types.yaml` keeps the list as
last reviewed; `duppel vendors o365-schema` (and the weekly vendor check) reports types added or
removed since then and how many of them the corpus holds. After a review,
`duppel vendors o365-schema --write-snapshot` saves the current list.

### Industrial traffic (generated)
Industrial protocols have one message format for every vendor (Modbus: unit id, function code,
address, exception code) and vendor-specific meanings (which register is a setpoint). Engines report
the first, so the corpus needs the protocol functions, not a vendor's device. The `OT samples`
workflow adds documentation addresses to the loopback interface, runs a Modbus/TCP server (pymodbus)
and an EtherNet/IP server (cpppo, with a neutral identity) on 192.0.2.50, and drives them from an HMI
that polls (192.0.2.10), an engineering station that writes (192.0.2.11) and an unknown host
(198.51.100.66) that asks for device identity, sweeps unit ids, writes registers and coils, restarts
communications and reads beyond the register map. It captures the traffic, runs Suricata (with its
Modbus, DNP3 and EtherNet/IP parsers on) and Zeek over it, and `duppel import labelled` gives each
record the labels of the step whose time window and address pair it matches: `ot-<major>-<minor>-<step>-<type>`.
Here the labels describe every record, not a window: the generator is the only traffic.

### Windows Server (generated on a runner)
GitHub-hosted `windows-2025` runners run a current Windows Server 2025 build. The `Windows samples`
workflow (monthly, so the samples follow the image) turns on full auditing, command lines in process
events, PowerShell script block logging and Sysmon, then runs scripted steps with built-in tools only:
account and system discovery, creating a local administrator, failed logons, a scheduled task, a
service, encoded PowerShell, a Run key, a web download, clearing a log and deleting the account. Each
event goes to the step whose window holds it: `windows_xml/runner-<year>-<step>-<channel>`. The
runner's own agent keeps working during a step, so sets carry `truth: unknown` with the step's
technique as `simulation`; the repository owner's name is redacted from the events.

### Engine output (Suricata, Zeek)
Engines that read traffic can be refreshed without waiting for anyone's samples: the `Engine
samples` workflow (run it by hand when the vendor check reports a new Suricata or Zeek release)
clones OISF/suricata-verify, picks up to 400 captures under 2 MB whose path names a protocol of interest
(including industrial ones: Modbus, DNP3, EtherNet/IP, BACnet), runs Suricata with the ET Open rules
and Zeek with JSON logs, and opens a pull request with one set per EVE event type and per Zeek log
(`engine-<major>-<minor>-<type>`, at most 200 records each). The traffic is test traffic: sets are
`truth: unknown`, Suricata alerts `kind: detection`. Alerts on invalid checksums are dropped: the
captures were recorded with checksum offloading, so those alerts describe the capture, not the traffic.

### Product output (Wazuh, CrowdSec, OpenCanary)
Products that turn logs or connections into alerts can be run on activity we write ourselves. The
`Product samples` workflow (monthly, and by hand when the vendor check reports a release) runs:
- the **Wazuh manager** (container) watching step files: SSH brute force, a login after failures, sudo
  and a new privileged account, a normal login, web attacks, a web scan, normal browsing;
- **CrowdSec** (container, hub collections nginx, sshd, base-http-scenarios and http-cve) replaying an
  SSH brute force, a web scan, sensitive-file probes, Log4Shell probes, web attacks and normal
  browsing, plus the decision stream a bouncer then gets;
- **OpenCanary** (PyPI) with FTP, HTTP, SSH, Telnet, MySQL, Redis, HTTP proxy and Git decoys, each
  touched from its own address.

`scripts/product_inputs.py` and `scripts/canary_activity.py` write each step and its `match` (the log
file for Wazuh, the source address for CrowdSec and OpenCanary) in `timeline.jsonl`; `duppel import
generated` gives every record its step's labels and writes `<product>/generated-<major>-<minor>-<step>`.
The records are genuine output of the current release; the activity is invented, on documentation
addresses. The product's own start-up messages match no step and are left out.

### Labelled Wazuh alerts (AIT-ADS)
The data set labels attack phases by time window, not alerts. `duppel import ait-ads` puts an alert in
a phase set (`truth: malicious`, phase, ATT&CK technique and tactic) only when its rule (Wazuh rule id
and description, so that Suricata signatures stay apart) fires at least ten times more often per hour
inside the attack windows than outside them. Antivirus updates or mail logins that happen to fall in a
window stay out. A phase that raised no such alert gets no set: offline password cracking and DNS
exfiltration were invisible to Wazuh on these testbeds, which is itself ground truth. Alerts outside
every window are kept as `background` (`truth: unknown`), a few per rule.

Pre-parsed JSON documents with no original text (Windows event forwarding, Sysmon for Linux, vSphere
metrics) are sent whole, as compact JSON, as an agent would ship them.

Some packages are thin (a handful of records): check `duppel corpus list --integration <name>` before
building a scenario on one.

## Keeping it current
- `duppel corpus check-upstream` fetches the latest upstream into `.upstream/` and compares, per
  registered package: package version, licence, and every sample file by SHA-256 (added, changed,
  removed). It modifies nothing and exits 1 on drift.
- `duppel import elastic --registered --update` refreshes every registered package; then
  `duppel mock o365` regenerates the mock from the new records.
- For AIT-ADS the check compares the archive's checksum with the one Zenodo serves;
  `duppel import ait-ads --registered` re-imports every registered scenario.
- `duppel corpus stats` lists, per integration, sets, records, size, sources, licences, retrieval
  dates and declared product versions.
- **Weekly:** the `Upstream samples` workflow runs the check every Monday. On drift it re-imports,
  regenerates the mocks, validates the corpus, runs the tests and the forbidden-term check, then
  opens or updates the pull request `chore/upstream-samples` with the report. A licence change or a
  package removed upstream is called out in bold in the report; removed packages keep their sets
  until someone decides. If the check itself fails, an issue labelled `upstream` is opened.
- Files an importer cannot read (no records in a known shape) are recorded as `skipped` in the
  registry, so they are not reported as new every week. Files over 2 MB are never imported.

## Credentials in samples
Real traffic carries tokens: Chrome's built-in suggestion key in a search URL, a webhook URL, an
access key in a command line. Public or dead, they still trip secret scanners and add nothing a
placeholder would not. `duppel check-secrets` looks for shapes that identify a credential by
themselves (Google API keys, AWS access keys, GitHub and Slack tokens, Slack webhooks, Stripe live
keys, private key headers, Azure storage keys) in `corpus/` and `mocks/`, and reports file and line,
never the value. CI fails on a hit; every workflow that imports runs `duppel check-secrets --fix`,
which replaces each match with `REDACTED-<kind>` and leaves the rest of the record intact. JWTs and
high-entropy strings are not matched: samples are full of hashes, ids and example tokens.

## Vendor releases
Samples age: a corpus that stops at FortiOS 7.4 says nothing about 8.0. `corpus/vendors.yaml` lists the
products the corpus covers, how to read a set's product version (from the set name, or from a field
of its reference documents), where the vendor's release cycles are published, and the newest cycle
someone has `acknowledged`.

- `duppel corpus versions --write` stamps `product` and `product_version` into each matching set;
  both importers do it after every import. Sets whose source does not tell the version stay
  undeclared, and are counted as such.
- `duppel vendors check` compares, per product, the newest covered version with the newest release
  cycle. Sources: [endoflife.date](https://endoflife.date) (FortiOS, PAN-OS, OPNsense, ESXi, Veeam,
  Windows Server) and release tags read with `git ls-remote` (Suricata, Zeek, Wazuh, CrowdSec,
  OpenCanary). Sophos, SonicWall, Check Point, WatchGuard, Stormshield and Cisco publish release notes
  only: they are listed as `manual`. An unreachable source is reported as such and never read as
  "current". The command exits 1 when a cycle newer than both the corpus and `acknowledged` appears.
- With `--fortios-schema`, or `duppel vendors fortios-schema --baseline 7.4 --target 8.0`, every
  logid found in the FortiGate sets and the scenarios is looked up in Fortinet's Log Message
  Reference for both versions: logids removed, fields added or removed, type or length changes.
  Fortinet documents fields, not complete example messages, so this tells what to capture, not the
  captures themselves. Nothing from those pages is stored.
- **Weekly:** the `Vendor releases` workflow runs the check every Monday after the sample check and
  opens or updates one issue labelled `vendor-release`. After reviewing a new cycle (and adding
  samples if its format changed), set `acknowledged` to it in `corpus/vendors.yaml`.

Only samples from the new version close the gap: lab captures through `duppel sanitize`, or a
public source that publishes them.

## Sanitising lab captures
Before a capture enters the corpus:
```bash
duppel sanitize capture.log corpus/<integration>/<set>/capture.log --show-mapping
```
- public IPv4 addresses become RFC 5737 documentation addresses, IPv6 become 2001:db8::/32, the same
  input always mapping to the same output;
- private addresses stay (lab topology matters) unless `--map-private`;
- device names, serial numbers, domains and account names are replaced through
  `sanitize.local.yaml`, which is git-ignored because it lists the real values:
  ```yaml
  literal:
    - {find: MY-REAL-FW, replace: FGT-RANGE}
  regex:
    - {find: 'devid="FG[0-9A-Z]+"', replace: 'devid="FGVM00RANGE0001"'}
  ```
Read the result before committing: sanitising is a help, not a guarantee.

## Forbidden terms
Some names must never appear in this repository. They are not listed in it: CI reads them from the
`DUPPEL_FORBIDDEN` secret (comma-separated) and `duppel check-forbidden --require` fails on any hit,
in file contents and in paths. Run it locally with the variable set before pushing.
