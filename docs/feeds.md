# Pull feeds

Some sources are not pushed to a receiver: the receiver polls them. duppel serves those feeds itself
during a run, and a scenario decides what each feed holds at each moment. A threat intelligence item
can appear minutes before the traffic it describes, a decision can be withdrawn, an EPSS score can
rise: the timeline is part of what gets tested.

## Target
```yaml
endpoints:
  intel:
    kind: feed
    host: 0.0.0.0        # where duppel listens
    port: 8099
    api_key: ${FEED_KEY} # optional; then required on every request
    linger: 10m          # keep serving after the last message, longer than the receiver's poll interval
    tls_cert: /certs/feed.crt   # optional HTTPS
    tls_key: /certs/feed.key
```
The server starts before the `provision` hook and stops `linger` after the last message or silence.
The key is accepted as `X-Api-Key`, as `Authorization: <key>` or `Bearer <key>`, or as the password of
HTTP Basic.

## Scenario steps
```yaml
- at: 30s
  to: intel
  publish: kev                      # kev | epss | rss | misp | taxii | crowdsec
  item: {cveID: CVE-2024-3400, vendorProject: Example Vendor, product: Edge Gateway}
  labels: {truth: malicious}
- at: 1m
  to: intel
  publish: rss
  channel: advisories               # RSS only: one channel per name
  items: [{title: First advisory}, {title: Second advisory}]
  every: 10s
- at: 2m
  to: intel
  publish: misp
  sample: ti_misp/elastic-threat-misp-sample-ndjson   # JSON records of a corpus set, one item each
- at: 20m
  to: intel
  withdraw: crowdsec
  item: {value: 198.51.100.66}
```
Write the fields that matter; the others get plain defaults, with times taken from the moment of
publication. Placeholders (`{{attacker}}`, `{{date}}`, …) work inside item values. Publishing an
item whose key is already on the feed replaces it.

## Feeds
| Feed | Paths | Item fields (required first) | Key |
|---|---|---|---|
| `kev` | `GET /sites/default/files/feeds/known_exploited_vulnerabilities.json`, `GET /kev.json` | `cveID`, `vendorProject`, `product`, `vulnerabilityName`, `dateAdded`, `dueDate`, `knownRansomwareCampaignUse`, `cwes`, … | `cveID` |
| `epss` | `GET /data/v1/epss?cve=A,B&offset=&limit=`, `GET /epss_scores-current.csv.gz` | `cve`, `epss`, `percentile`, `date` | `cve` |
| `rss` | `GET /rss/<channel>.xml` | `title`, `link`, `description`, `guid`, `pubDate`, `category` | `guid` |
| `misp` | `POST /attributes/restSearch`, `POST /events/restSearch`, `GET /servers/getVersion` | `value`, `type` (default `ip-dst`), `category`, `to_ids`, `comment`, `event_id`, `event_info`, … or a whole record of MISP's API | `uuid` |
| `taxii` | `GET /taxii2/`, `/api1/`, `/api1/collections/`, `/api1/collections/<id>/objects/` | `value`, `ioc_type` (`ipv4-addr`, `ipv6-addr`, `domain-name`, `url`, `sha256`, `md5`), `name`, `confidence`, … or a whole STIX 2.1 object | `id` |
| `crowdsec` | `GET /v1/decisions/stream?startup=true`, `GET /v1/decisions?ip=` | `value`, `duration` (default `4h`), `type`, `scope`, `scenario`, `origin` | `value` |

Behaviour that receivers rely on:
- **MISP** filters on `timestamp`, `last` or `publish_timestamp` (epoch or `1d`, `2h`, `30m`), `type`,
  `value`, `to_ids`, `limit` and `page`; the body may be wrapped in `{"request": …}`.
- **TAXII 2.1** answers with `application/taxii+json;version=2.1`, pages with `limit` and `next`, filters
  with `added_after`, and sets `X-TAXII-Date-Added-First` and `-Last`. The date added is the time of
  publication.
- **CrowdSec** keeps one stream position per API key, as the Local API does per bouncer: `startup=true`
  returns every active decision, later calls what was added and what was withdrawn or expired since.
  Decisions have the fields of a real stream (checked against CrowdSec 1.8's own, in
  `crowdsec/generated-*-decisions-stream`), empty lists are `[]`, durations count down in whole
  seconds (`3h52m48s`).
- **EPSS** keeps one score per CVE; publishing a new one replaces it.

## Ground truth
- `manifest.jsonl`: one line per publication or withdrawal, with `transport: feed`,
  `feed: {feed, action, channel}`, the item as served and its labels.
- `feed-requests.jsonl`: one line per request the receiver made: time, peer, method, path, query,
  status and `served`, the keys of the items in the answer. It shows when the receiver first saw each
  item.

The formats follow the public documentation of each service. They are a stand-in for testing, not a
copy of any provider's data: items are synthetic unless they come from a corpus set.
