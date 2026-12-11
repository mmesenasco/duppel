# Connecting a receiver

Everything specific to a receiver lives in the receiver's own repository. duppel provides the
traffic, the mocks and the manifest; the receiver provides a target file, hooks and its assertions.

## Recommended layout on the receiver's side
```
<receiver repo>/range/
  target.yaml        endpoints of the receiver, with ${VARS} for addresses and tokens
  provision.sh       creates sources and tokens through the receiver's API, exports them
  collect.sh         reads the receiver's results, compares them with $DUPPEL_MANIFEST,
                     optionally writes $DUPPEL_RUN_DIR/results.jsonl for `duppel score`
  expectations/      per scenario: what the receiver must produce for those labels
  compose.yaml       the receiver plus duppel (image or checkout), on the duppel-range network
```
Pin duppel by tag or commit: a scenario change is then an explicit update on the receiver's side.

Read the corpus from that pinned checkout at test time rather than copying sets into the receiver's
repository: each set keeps its own licence (Elastic License 2.0, CC BY 4.0, …), which the receiver's
own licence may not accommodate.

## Three ways to use it
1. **Parser tests in the receiver's own test suite.** Read the corpus directly (files plus
   `sample.yaml`), feed each record to the parser, compare with the receiver's expected output. No
   network, seconds of CI. `reference/` holds a third party's reading of the same records, useful to
   catch a misread field.
2. **End-to-end runs.** `docker compose` with the receiver and duppel: `duppel run <scenario> --target
   range/target.yaml`, then `collect.sh` checks the receiver through its API. This tests transports,
   source setup, deduplication, correlation and whatever the receiver computes.
3. **Continuous traffic for demos.** Loop scenarios at real speed against a demo instance.

## Office 365 without a tenant
`docker compose --profile o365 up -d` starts the Management Activity API mock and a TLS front that
answers as `login.microsoftonline.com` and `manage.office.com` on the `duppel-range` network.

On the receiver's side:
- join the `duppel-range` network (declared `external: true`);
- trust the test CA: copy `/data/caddy/pki/authorities/local/root.crt` from the `duppel-range-ca`
  volume and add it to the receiver's trust store (`SSL_CERT_FILE` or the system store, depending on
  the HTTP client);
- configure the source with tenant id `duppel-tenant` and any client id and secret.

The mock serves the corpus records of every `o365` set grouped by workload. Regenerate it after
changing the corpus: `duppel mock o365`. `duppel mock o365 --retime --out <file>` places the records
one second apart ending at the moment it runs, so a receiver that asks for the last hours finds them;
regenerate that file before each test and do not commit it. Each content listing always returns the same blob, so a
receiver that polls repeatedly sees the same records again: deduplication on its side is part of what
gets tested.

## Pull feeds
Threat intelligence and vulnerability feeds (KEV, EPSS, RSS advisories, MISP, TAXII 2.1) and the
CrowdSec Local API are served by duppel itself during a run, at the `feed` endpoints of the target
file ([feeds.md](feeds.md)). Point the receiver's feed URLs at duppel's address and port; in compose,
the duppel container on `duppel-range`. Set `linger` longer than the receiver's poll interval, and use
`feed-requests.jsonl` to see what the receiver fetched and when.

## Network sources and sender addresses
Receivers that accept syslog only from listed senders must list the address duppel sends from. In
compose this is the duppel container's address on `duppel-range`; give it a fixed address in the
receiver's compose file if the receiver needs one.
