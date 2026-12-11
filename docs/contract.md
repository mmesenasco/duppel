# The contract with a receiver

duppel and the system it feeds share three things: a **target file**, a **manifest** per run and two
optional **hooks**. Nothing else: duppel has no knowledge of any receiver.

## Target file
Named endpoints. Scenarios address endpoint names, so one scenario runs against any receiver.

```yaml
endpoints:
  syslog: {kind: tls, host: ${RECEIVER_HOST}, port: 6514, tcp_framing: octet, header: rfc5424, hostname: fw-range}
  canary: {kind: http, url: "https://${RECEIVER_HOST}/ingest/canary", headers: {Authorization: "Bearer ${TOKEN}"}}
hooks:
  provision: ./receiver/provision.sh
  collect: ./receiver/collect.sh
```

| Field | Values | Notes |
|---|---|---|
| `kind` | `udp`, `tcp`, `tls`, `http`, `mqtt`, `feed` | `feed`: duppel listens, see [feeds.md](feeds.md) |
| `host`, `port` | | syslog kinds and `mqtt` (port 1883, or 8883 with `tls`) |
| `url` | | `http` |
| `header` | `none`, `rfc3164`, `rfc5424` | records that already start with `<PRI>` are sent as captured |
| `tcp_framing` | `lf`, `octet` | RFC 6587 |
| `hostname`, `app`, `pri` | | header fields; `pri` defaults to 134 (local0.info) |
| `tls_ca`, `tls_insecure` | | for `tls` and `https` |
| `headers` | map | added to every HTTP request |
| `hmac_secret`, `hmac_header` | | adds `<header>: sha256=<hex HMAC-SHA256 of the body>` |
| `topic` | | `mqtt`, required; `{field}` or `{a.b}` takes a field of a JSON record (`unknown` when absent) |
| `qos`, `retain`, `client_id` | `0` or `1`; `false`; `duppel` | `mqtt` (MQTT 3.1.1, clean session; QoS 1 waits for PUBACK) |
| `username`, `password`, `tls` | | `mqtt`; with `tls`, `tls_ca` and `tls_insecure` apply |

`${VAR}` reads an environment variable; a missing variable is an error, never an empty string.

The address a receiver sees as sender is the address of the machine or container running duppel.
Receivers that accept syslog only from listed senders need that address listed.

## Manifest
`runs/<UTC timestamp>-<scenario>/manifest.jsonl`, one JSON object per message, in send order:

| Field | Meaning |
|---|---|
| `n` | 1-based position in the run |
| `sent_at` | UTC time the message left duppel |
| `planned_offset_s` | position on the scenario timeline |
| `endpoint`, `transport` | where and how it went |
| `step`, `origin` | scenario step index; `template`, `sample:<set>` or `file:<path>` |
| `labels` | ground truth from the scenario and the sample set (`truth`, `technique`, `tactic`, `kind`, `synthetic`, …) |
| `sha256` | of the exact bytes sent before framing |
| `payload` | the message as sent, header included |
| `feed` | feed steps only: `{feed, action, channel}`; `transport` is `feed` and `payload` the item as served |
| `retime_shift_s` | present when the record's timestamps were moved (`retime`): seconds added to each of them |
| `error` | present only if sending failed |

`run.json` in the same directory records the scenario, the endpoints used, start and end times,
`speed`, `retime`, counts, hook exit codes and `markers`. With `feed` endpoints,
`feed-requests.jsonl` lists every request the receiver made to them ([feeds.md](feeds.md)). Labels are free-form; the conventions are in
[scenarios.md](scenarios.md).

### Markers
A `silence` step sends nothing; `run.json` lists it under `markers`, so a receiver can check how it
treated the quiet stretch:

| Field | Meaning |
|---|---|
| `kind` | `silence` |
| `endpoint`, `step` | which endpoint stays quiet, from which scenario step |
| `planned_start_offset_s`, `planned_end_offset_s` | the stretch on the scenario timeline |
| `start`, `end` | the same stretch in UTC, at the run's speed |
| `labels` | from the step, e.g. `{condition: source-silent}` |

The run does not end before the last silence does.

## Results (optional)
The `collect` hook may write `results.jsonl` in the run directory (`$DUPPEL_RUN_DIR`), one line per
message the receiver can account for:

```json
{"n": 12, "outcome": "accepted"}
{"n": 13, "outcome": "rejected", "detail": "unknown_format"}
```

| `outcome` | Meaning |
|---|---|
| `accepted` | understood and used |
| `ignored` | understood, deliberately not used |
| `rejected` | could not be read: parse error, refused, quarantined |
| `missing` | no trace of it |

`n` is the manifest position; `detail` is an optional short code. Messages with no line count as
`unreported`. `duppel score <run dir>` turns the file into a table per integration, per corpus set
(`--sets`) and per mutation; `--json` gives the same as JSON. `--fail-on rejected,unreported` exits
4 when any message has one of those outcomes. duppel gives the outcomes no meaning beyond counting
them.

## Hooks
Shell commands from the target file. Environment: `DUPPEL_RUN_DIR`, `DUPPEL_MANIFEST`,
`DUPPEL_SCENARIO`, `DUPPEL_TARGET`, `DUPPEL_STARTED_AT`.

- `provision` runs before the first message: create sources, issue tokens, reset state. A non-zero
  exit stops the run.
- `collect` runs after the last message: read what the receiver produced and compare it with the
  manifest. Its exit code becomes the run's result (`duppel run` exits 3 when it is not zero).

Hooks belong to the receiver and live in its repository.

## Exit codes
`duppel run`: `0` all sent and `collect` passed (or absent); `1` invalid input; `2` some messages could
not be sent; `3` `collect` failed. `duppel score`: `0`, or `4` when `--fail-on` matched.
