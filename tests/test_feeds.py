from __future__ import annotations

import base64
import gzip
import json
import socket
import threading
import time
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from duppel.feeds import TAXII_COLLECTION, FeedError, FeedState, complete, go_duration
from duppel.feedserver import FeedServer
from duppel.run import RunError, run
from duppel.scenario import ScenarioError, load_scenario, render
from duppel.target import load_target

T0 = datetime(2026, 12, 11, 10, 0, 0, tzinfo=UTC)


class Clock:
    def __init__(self) -> None:
        self.now = T0

    def __call__(self) -> datetime:
        return self.now


def _get(url: str, headers: dict[str, str] | None = None, data: Any = None) -> tuple[int, dict[str, str], bytes]:
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(url, data=body, headers=headers or {}, method="POST" if body else "GET")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


@pytest.fixture
def served() -> Any:
    state, clock, log = FeedState(), Clock(), []
    server = FeedServer(state, "127.0.0.1", 0, api_key="k3y", on_request=log.append, clock=clock).start()
    yield state, clock, f"http://127.0.0.1:{server.port}", log
    server.stop()


def test_defaults_fill_the_real_format() -> None:
    kev = complete("kev", {"cveID": "CVE-2024-3400", "vendorProject": "Acme", "product": "Edge"}, T0)
    assert kev["dateAdded"] == "2026-12-11" and kev["dueDate"] == "2027-01-01"
    assert set(kev) >= {"vulnerabilityName", "requiredAction", "knownRansomwareCampaignUse", "cwes"}
    indicator = complete("taxii", {"value": "198.51.100.66"}, T0)
    assert indicator["pattern"] == "[ipv4-addr:value = '198.51.100.66']"
    assert indicator["id"].startswith("indicator--") and indicator["valid_from"] == "2026-12-11T10:00:00.000Z"
    misp = complete(
        "misp",
        {"Event": {"id": "7", "info": "campaign", "Attribute": {"type": "domain", "value": "bad.example"}}},
        T0,
    )
    assert (misp["event_id"], misp["category"], misp["Event"]["info"]) == ("7", "Network activity", "campaign")
    with pytest.raises(FeedError):
        complete("kev", {"vendorProject": "x"}, T0)
    assert go_duration(timedelta(hours=3, minutes=52, seconds=48.7)) == "3h52m48s"
    assert go_duration(timedelta(seconds=-5)) == "0s"


def test_unauthorised_requests_are_refused(served: Any) -> None:
    _, _, base, log = served
    assert _get(f"{base}/kev.json")[0] == 403
    assert log[-1]["status"] == 403


def test_kev_epss_rss(served: Any) -> None:
    state, clock, base, log = served
    key = {"X-Api-Key": "k3y"}
    state.publish("kev", complete("kev", {"cveID": "CVE-2024-3400"}, T0), T0)
    state.publish("epss", complete("epss", {"cve": "CVE-2024-3400", "epss": 0.2}, T0), T0)
    state.publish("epss", complete("epss", {"cve": "CVE-2024-3400", "epss": 0.97}, T0), T0)  # a new score replaces
    state.publish("rss", complete("rss", {"title": "Edge <critical>"}, T0, "cert"), T0, "cert")
    catalog = json.loads(_get(f"{base}/sites/default/files/feeds/known_exploited_vulnerabilities.json", key)[2])
    assert catalog["count"] == 1 and catalog["vulnerabilities"][0]["cveID"] == "CVE-2024-3400"
    epss = json.loads(_get(f"{base}/data/v1/epss?cve=CVE-2024-3400", key)[2])
    assert epss["total"] == 1 and epss["data"][0]["epss"] == "0.970000000"
    csv_text = gzip.decompress(_get(f"{base}/epss_scores-current.csv.gz", key)[2]).decode()
    assert csv_text.splitlines()[1:] == ["cve,epss,percentile", "CVE-2024-3400,0.970000000,0.900000000"]
    rss = _get(f"{base}/rss/cert.xml", key)[2].decode()
    assert "<title>Edge &lt;critical&gt;</title>" in rss and "Fri, 11 Dec 2026 10:00:00 GMT" in rss
    assert log[0]["served"] == ["CVE-2024-3400"]


def test_misp_filters(served: Any) -> None:
    state, clock, base, _ = served
    auth = {"Authorization": "k3y", "Content-Type": "application/json"}
    state.publish("misp", complete("misp", {"type": "ip-dst", "value": "198.51.100.66"}, T0 - timedelta(days=3)), T0)
    state.publish("misp", complete("misp", {"type": "domain", "value": "bad.example", "event_id": 2}, T0), T0)
    found = json.loads(_get(f"{base}/attributes/restSearch", auth, {"returnFormat": "json", "last": "1d"})[2])
    assert [a["value"] for a in found["response"]["Attribute"]] == ["bad.example"]
    found = json.loads(_get(f"{base}/attributes/restSearch", auth, {"request": {"type": ["ip-dst"]}})[2])
    assert [a["value"] for a in found["response"]["Attribute"]] == ["198.51.100.66"]
    events = json.loads(_get(f"{base}/events/restSearch", auth, {"limit": 10})[2])["response"]
    assert sorted(len(e["Event"]["Attribute"]) for e in events) == [1, 1]


def test_taxii_collection(served: Any) -> None:
    state, clock, base, _ = served
    basic = {"Authorization": "Basic " + base64.b64encode(b"user:k3y").decode()}
    assert json.loads(_get(f"{base}/taxii2/", basic)[2])["api_roots"] == [f"{base}/api1/"]
    assert json.loads(_get(f"{base}/api1/collections/", basic)[2])["collections"][0]["id"] == TAXII_COLLECTION
    for n in range(3):
        state.publish("taxii", complete("taxii", {"value": f"192.0.2.{n}"}, T0), T0 + timedelta(minutes=n))
    objects = f"{base}/api1/collections/{TAXII_COLLECTION}/objects/"
    status, headers, body = _get(f"{objects}?limit=2", basic)
    page = json.loads(body)
    assert status == 200 and page["more"] and len(page["objects"]) == 2
    assert headers["Content-Type"] == "application/taxii+json;version=2.1"
    rest = json.loads(_get(f"{objects}?limit=2&next={page['next']}", basic)[2])
    assert [o["name"] for o in rest["objects"]] == ["192.0.2.2"] and not rest["more"]
    after = json.loads(_get(f"{objects}?added_after={headers['X-TAXII-Date-Added-Last']}", basic)[2])
    assert [o["name"] for o in after["objects"]] == ["192.0.2.2"]


def test_crowdsec_stream_per_bouncer(served: Any) -> None:
    state, clock, base, _ = served
    key = {"X-Api-Key": "k3y"}
    stream = f"{base}/v1/decisions/stream"
    state.publish("crowdsec", complete("crowdsec", {"value": "198.51.100.66", "duration": "1h"}, T0), T0)
    first = json.loads(_get(f"{stream}?startup=true", key)[2])
    assert [d["value"] for d in first["new"]] == ["198.51.100.66"] and first["deleted"] == []
    assert first["new"][0]["duration"] == "1h0m0s"
    assert json.loads(_get(stream, key)[2]) == {"deleted": [], "new": []}
    assert set(first["new"][0]) == {"duration", "id", "origin", "scenario", "scope", "type", "uuid", "value"}
    clock.now = T0 + timedelta(minutes=10)
    state.publish("crowdsec", complete("crowdsec", {"value": "203.0.113.5", "duration": "15m"}, clock.now), clock.now)
    state.withdraw("crowdsec", {"value": "198.51.100.66"}, clock.now)
    delta = json.loads(_get(stream, key)[2])
    assert [d["value"] for d in delta["new"]] == ["203.0.113.5"]
    assert [d["value"] for d in delta["deleted"]] == ["198.51.100.66"]
    clock.now += timedelta(minutes=20)  # the second decision expires
    assert [d["value"] for d in json.loads(_get(stream, key)[2])["deleted"]] == ["203.0.113.5"]
    assert json.loads(_get(f"{base}/v1/decisions?ip=203.0.113.5", key)[2]) is None


def _scenario(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "feed.yaml"
    path.write_text(text)
    return path


def test_feed_steps_render(tmp_path: Path, mini_corpus: Path) -> None:
    from duppel.corpus import load_corpus

    sc = load_scenario(
        _scenario(
            tmp_path,
            """
name: f
vars: {attacker: 198.51.100.66}
steps:
  - {at: 1m, to: intel, publish: crowdsec, item: {value: "{{attacker}}", scenario: crowdsecurity/http-probing}}
  - {at: 2m, to: intel, publish: rss, channel: cert, items: [{title: one}, {title: two}], every: 1s}
  - {at: 3m, to: intel, withdraw: crowdsec, item: {value: "{{attacker}}"}, labels: {truth: benign}}
""",
        )
    )
    msgs = render(sc, load_corpus(mini_corpus), T0)
    assert [(m.feed["feed"], m.feed["action"], m.offset) for m in msgs] == [
        ("crowdsec", "publish", 60),
        ("rss", "publish", 120),
        ("rss", "publish", 121),
        ("crowdsec", "withdraw", 180),
    ]
    assert json.loads(msgs[0].payload)["value"] == "198.51.100.66"
    assert json.loads(msgs[1].payload)["pubDate"] == "Fri, 11 Dec 2026 10:02:00 GMT"
    assert json.loads(msgs[3].payload) == {"value": "198.51.100.66"}
    with pytest.raises(ScenarioError):
        load_scenario(_scenario(tmp_path, "name: f\nsteps:\n  - {to: a, publish: nvd, item: {}}\n"))
    with pytest.raises(ScenarioError):
        load_scenario(_scenario(tmp_path, "name: f\nsteps:\n  - {to: a, publish: kev, template: x}\n"))


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_run_serves_the_feed_and_logs_requests(tmp_path: Path, mini_corpus: Path) -> None:
    from duppel.corpus import load_corpus

    port = _free_port()
    target = tmp_path / "target.yaml"
    target.write_text(f"endpoints:\n  intel: {{kind: feed, host: 127.0.0.1, port: {port}, linger: 0.5s}}\n")
    sc = load_scenario(
        _scenario(
            tmp_path,
            "name: f\nsteps:\n  - {at: 0s, to: intel, publish: kev, item: {cveID: CVE-2024-3400}, labels: {truth: malicious}}\n",
        )
    )
    seen: list[dict[str, Any]] = []

    def poll() -> None:
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and not seen:
            try:
                status, _, body = _get(f"http://127.0.0.1:{port}/kev.json")
                catalog = json.loads(body)
                if status == 200 and catalog["count"]:
                    seen.append(catalog)
            except OSError:
                pass
            time.sleep(0.05)

    poller = threading.Thread(target=poll)
    poller.start()
    result = run(sc, load_target(target), load_corpus(mini_corpus), tmp_path / "runs", speed=1)
    poller.join()
    assert seen and seen[0]["vulnerabilities"][0]["cveID"] == "CVE-2024-3400"
    manifest = [json.loads(line) for line in (result.run_dir / "manifest.jsonl").read_text().splitlines()]
    assert manifest[0]["transport"] == "feed" and manifest[0]["feed"]["feed"] == "kev"
    requests = [json.loads(line) for line in (result.run_dir / "feed-requests.jsonl").read_text().splitlines()]
    assert any(r["served"] == ["CVE-2024-3400"] for r in requests)

    other = tmp_path / "other.yaml"
    other.write_text("endpoints:\n  intel: {kind: udp, host: 127.0.0.1, port: 9}\n")
    with pytest.raises(RunError):
        run(sc, load_target(other), load_corpus(mini_corpus), tmp_path / "runs", speed=0, dry_run=True)
