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
| `kind` | `udp`, `tcp`, `tls`, `http` | |
| `host`, `port` | | syslog kinds |
| `url` | | `http` |
| `header` | `none`, `rfc3164`, `rfc5424` | records that already start with `<PRI>` are sent as captured |
| `tcp_framing` | `lf`, `octet` | RFC 6587 |
| `hostname`, `app`, `pri` | | header fields; `pri` defaults to 134 (local0.info) |
| `tls_ca`, `tls_insecure` | | for `tls` and `https` |
| `headers` | map | added to every HTTP request |
| `hmac_secret`, `hmac_header` | | adds `<header>: sha256=<hex HMAC-SHA256 of the body>` |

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
| `error` | present only if sending failed |

`run.json` in the same directory records the scenario, the endpoints used, start and end times,
counts and hook exit codes. Labels are free-form; the conventions are in [scenarios.md](scenarios.md).

## Hooks
Shell commands from the target file. Environment: `DUPPEL_RUN_DIR`, `DUPPEL_MANIFEST`,
`DUPPEL_SCENARIO`, `DUPPEL_TARGET`, `DUPPEL_STARTED_AT`.

- `provision` runs before the first message: create sources, issue tokens, reset state. A non-zero
  exit stops the run.
- `collect` runs after the last message: read what the receiver produced and compare it with the
  manifest. Its exit code becomes the run's result (`duppel run` exits 3 when it is not zero).

Hooks belong to the receiver and live in its repository.

## Exit codes of `duppel run`
`0` all sent and `collect` passed (or absent); `1` invalid input; `2` some messages could not be sent;
`3` `collect` failed.
