# Scenarios

A scenario is a timeline of messages sent to named endpoints, with what each message *is*. It never
says how a receiver should react.

```yaml
name: fortigate-sslvpn-bruteforce
description: Thirty failed SSL VPN logins from one address, then a tunnel from the same address.
seed: 7                                   # random values (ports) are reproducible
vars: {attacker: 198.51.100.66, user: alice}
steps:
  - at: 0s                                # offset from the start: ms, s, m, h, d
    to: syslog                            # endpoint name in the target file
    repeat: 30
    every: 2s
    template: 'date={{date}} time={{time}} ... remip={{attacker}} action="ssl-login-fail" ...'
    labels: {truth: malicious, technique: T1110.001, synthetic: true}
  - at: 65s
    to: syslog
    sample: fortinet_fortigate/elastic-log-fortinet-7-4   # a corpus set
    select: {contains: 'subtype="ips"', limit: 3}         # contains (string or list), lines, limit
    labels: {truth: malicious}
```

## Sources of a step
Exactly one of:
- `template`: inline text with placeholders. For records the corpus lacks, built on the vendor's log
  reference; label them `synthetic: true`.
- `sample`: records of a corpus set, sent verbatim (set `substitute: true` to fill placeholders in them).
  A glob (`fortinet_fortigate/*`, `wazuh/ait-ads-*`) sends every matching set in name order; each
  message keeps its own set as `origin`.
- `file`: a file produced at run time, one record per line, for example `runs/suricata/eve.json`.
- `silence`: a duration during which the endpoint gets nothing. No message is sent; the stretch is
  recorded in `run.json` (see [contract.md](contract.md#markers)) and the run lasts until it ends.

`repeat` sends the step's records that many times; `every` spaces consecutive messages of the step.

## Malformed variants
`mutate` turns each selected record into one variant per listed mutation, labelled
`mutation: <name>`; the other labels are kept.

| Mutation | Variant |
|---|---|
| `truncate` | cut at a random point |
| `oversize` | grown past `mutate_size` bytes (default 65,536); a JSON object gains a padding field |
| `control` | NUL and an ANSI escape inserted, then CR/LF and a forged log line appended |
| `unicode` | right-to-left override, zero-width joiner, a Cyrillic look-alike of "admin" and an emoji inserted |
| `quotes` | an unbalanced double quote and `==` inserted |
| `nesting` | a JSON object wrapped in `mutate_depth` objects (default 200); not applicable to other records |

Variants are deterministic for a scenario `seed`. Oversized records exceed what UDP can carry: over a
UDP endpoint they show up as send errors in the manifest.

## Coverage sweeps
`duppel scenario sweep 'fortinet_fortigate/*' --to syslog [--mutate truncate,control] > sweep.yaml`
writes a scenario that sends every record of the matching sets. Run it, let the receiver's `collect`
hook write `results.jsonl`, then `duppel score <run dir> --sets`.

## Placeholders
Scenario `vars`, step `vars` (override), and: `{{date}}` `YYYY-MM-DD`, `{{time}}` `HH:MM:SS`,
`{{iso}}`, `{{epoch}}`, `{{epoch_ns}}`, `{{seq}}` (1-based in the step), `{{port}}` (random
1024–65535). Times are the planned send time in UTC. An unknown placeholder is an error.

## Time
`duppel run --speed 1` plays the timeline in real time, `--speed 60` one minute per second, `--speed 0`
all at once. Samples keep their original timestamps: receivers that work on arrival time are not
affected, and templates carry current times.

## Label conventions
| Label | Values |
|---|---|
| `truth` | `malicious`, `suspicious`, `benign`, `unknown` |
| `kind` | `detection`, `traffic`, `authentication`, `deception`, `configuration`, `health` |
| `technique` | MITRE ATT&CK technique ID, e.g. `T1110.001` |
| `tactic` | ATT&CK tactic in lower case with hyphens, e.g. `initial-access` |
| `synthetic` | `true` when the record was written, not captured |
| `condition` | what makes the delivery unusual: `source-silent`, `flood`, `malformed` |
| `mutation` | set by `mutate`: the mutation that produced the record |
| `phase` | attack phase of a public data set, e.g. `webshell` |
| `simulation` | ATT&CK technique(s) simulated while the records were captured; not a verdict on each record |
| `channel` | Windows event channel: `security`, `sysmon`, `powershell`, `system` |

## Shipped scenarios
| Scenario | Endpoints | What it sends |
|---|---|---|
| `smoke` | `syslog` | three records from each firewall family |
| `fortigate-ips-and-noise` | `syslog` | traffic logs (benign) with IPS, antivirus and web filter detections |
| `fortigate-sslvpn-bruteforce` | `syslog` | 30 failed SSL VPN logins, then a tunnel from the same address (synthetic) |
| `canary-touch` | `canary` | OpenCanary alerts as its webhook sends them |
| `source-goes-quiet` | `syslog` | traffic every 30 s for five minutes, then 30 minutes of silence |
| `syslog-flood` | `syslog` | 5,000 blocked-traffic records in about five seconds |
| `webhook-flood` | `canary` | 1,000 OpenCanary webhooks in about ten seconds |
| `malformed-records` | `syslog`, `canary` | FortiGate and OpenCanary records in every applicable malformed variant |
| `ait-ads-russellmitchell` | `wazuh` | Wazuh alerts of a multi-step attack (AIT-ADS), background first, labelled by phase |
