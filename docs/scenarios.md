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
- `file`: a file produced at run time, one record per line, for example `runs/suricata/eve.json`.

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

## Shipped scenarios
| Scenario | Endpoints | What it sends |
|---|---|---|
| `smoke` | `syslog` | three records from each firewall family |
| `fortigate-ips-and-noise` | `syslog` | traffic logs (benign) with IPS, antivirus and web filter detections |
| `fortigate-sslvpn-bruteforce` | `syslog` | 30 failed SSL VPN logins, then a tunnel from the same address (synthetic) |
| `canary-touch` | `canary` | OpenCanary alerts as its webhook sends them |
