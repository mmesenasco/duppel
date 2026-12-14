"""HTTP server for the pull feeds of :mod:`duppel.feeds`, one per ``feed`` endpoint of a target.

Paths follow the real services, so a receiver only changes the base URL:

| Feed | Method and path |
|---|---|
| kev | ``GET /sites/default/files/feeds/known_exploited_vulnerabilities.json`` (also ``/kev.json``) |
| epss | ``GET /data/v1/epss?cve=CVE-1,CVE-2&offset=&limit=``; ``GET /epss_scores-current.csv.gz`` |
| rss | ``GET /rss/<channel>.xml`` |
| misp | ``POST /attributes/restSearch``, ``POST /events/restSearch``, ``GET /servers/getVersion`` |
| taxii | ``GET /taxii2/``, ``/api1/``, ``/api1/collections/``, ``/api1/collections/<id>/objects/`` |
| crowdsec | ``GET /v1/decisions/stream?startup=true``, ``GET /v1/decisions?ip=`` |

With ``api_key`` set on the endpoint, every request must carry it: ``X-Api-Key: <key>``,
``Authorization: <key>`` (MISP), ``Authorization: Bearer <key>`` or HTTP Basic with the key as
password (TAXII). Otherwise the answer is 403.

MISP filters: ``timestamp`` / ``last`` (epoch or ``1d``, ``2h``, ``30m``), ``type``, ``value``,
``to_ids``, ``limit`` and ``page``. TAXII: ``added_after``, ``limit`` and ``next``; the date added is
the time of publication. CrowdSec: each API key has its own stream position, as each bouncer does.

Every request is reported to ``on_request`` (the run writes them to ``feed-requests.jsonl``): which
items the receiver got, and when.
"""

from __future__ import annotations

import base64
import csv
import gzip
import io
import json
import re
import ssl
import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit
from xml.sax.saxutils import escape

from .feeds import TAXII_COLLECTION, Entry, FeedState, decision, dump

TAXII_TYPE = "application/taxii+json;version=2.1"
MAX_BODY = 1_048_576
_RELATIVE = re.compile(r"^(\d+)([dhms])$")


def _since(value: Any, now: datetime) -> datetime | None:
    if value in (None, "", 0, "0"):
        return None
    text = str(value)
    match = _RELATIVE.match(text)
    if match:
        unit = {"d": 86400, "h": 3600, "m": 60, "s": 1}[match.group(2)]
        return now - timedelta(seconds=int(match.group(1)) * unit)
    try:
        return datetime.fromtimestamp(int(float(text)), UTC)
    except ValueError:
        return None


def _iso(when: datetime) -> str:
    return when.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _taxii_time(text: str) -> datetime | None:
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None


class FeedServer:
    """Serves one :class:`FeedState` until stopped."""

    def __init__(
        self,
        state: FeedState,
        host: str = "0.0.0.0",
        port: int = 0,
        *,
        api_key: str | None = None,
        tls_cert: str | None = None,
        tls_key: str | None = None,
        on_request: Callable[[dict[str, Any]], None] | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.state, self.api_key, self.on_request, self.clock = state, api_key, on_request, clock
        server = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

            def do_GET(self) -> None:  # noqa: N802
                server._handle(self, "GET")

            def do_POST(self) -> None:  # noqa: N802
                server._handle(self, "POST")

        self.httpd = ThreadingHTTPServer((host, port), Handler)
        self.httpd.daemon_threads = True
        if tls_cert:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(tls_cert, tls_key)
            self.httpd.socket = context.wrap_socket(self.httpd.socket, server_side=True)
        self.tls = bool(tls_cert)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def port(self) -> int:
        return int(self.httpd.server_address[1])

    def start(self) -> FeedServer:
        self.thread.start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    # --- request handling ----------------------------------------------------------------------

    def _authorised(self, req: BaseHTTPRequestHandler) -> bool:
        if not self.api_key:
            return True
        if req.headers.get("X-Api-Key") == self.api_key:
            return True
        auth = req.headers.get("Authorization", "")
        if auth in (self.api_key, f"Bearer {self.api_key}", f"Token {self.api_key}"):
            return True
        if auth.startswith("Basic "):
            try:
                _, _, password = base64.b64decode(auth[6:]).decode("utf-8").partition(":")
            except ValueError:
                return False
            return password == self.api_key
        return False

    def _handle(self, req: BaseHTTPRequestHandler, method: str) -> None:
        now = self.clock()
        url = urlsplit(req.path)
        query = {k: v[-1] for k, v in parse_qs(url.query).items()}
        body: dict[str, Any] = {}
        if method == "POST":
            length = int(req.headers.get("Content-Length") or 0)
            raw = req.rfile.read(min(length, MAX_BODY)) if length else b""
            try:
                parsed = json.loads(raw or b"{}")
                body = parsed.get("request", parsed) if isinstance(parsed, dict) else {}
            except ValueError:
                body = {}
        served: list[str] = []
        if not self._authorised(req):
            status, ctype, payload = 403, "application/json", json.dumps({"message": "access forbidden"}).encode()
        else:
            try:
                status, ctype, payload, served = self._route(req, method, url.path, query, body, now)
            except ValueError as exc:
                status, ctype, payload = 400, "application/json", json.dumps({"message": str(exc)}).encode()
        headers = {"Content-Type": ctype}
        if isinstance(payload, tuple):
            payload, extra = payload
            headers.update(extra)
        # logged before answering: whoever got the answer finds the request already in the log
        if self.on_request:
            self.on_request(
                {
                    "at": _iso(now),
                    "peer": req.client_address[0],
                    "method": method,
                    "path": url.path,
                    "query": query,
                    "status": status,
                    "served": served,
                }
            )
        req.send_response(status)
        for name, value in headers.items():
            req.send_header(name, value)
        req.send_header("Content-Length", str(len(payload)))
        req.end_headers()
        req.wfile.write(payload)

    def _base(self, req: BaseHTTPRequestHandler) -> str:
        return f"{'https' if self.tls else 'http'}://{req.headers.get('Host', 'localhost')}"

    def _route(
        self, req: BaseHTTPRequestHandler, method: str, path: str, query: dict[str, str], body: dict[str, Any], now: datetime
    ) -> tuple[int, str, Any, list[str]]:
        state = self.state
        if method == "GET" and path in ("/sites/default/files/feeds/known_exploited_vulnerabilities.json", "/kev.json"):
            entries = state.current("kev", now)
            latest = max((e.published for e in entries), default=now)
            catalog = {
                "title": "CISA Catalog of Known Exploited Vulnerabilities",
                "catalogVersion": latest.strftime("%Y.%m.%d"),
                "dateReleased": _iso(latest),
                "count": len(entries),
                "vulnerabilities": [e.item for e in entries],
            }
            return 200, "application/json", json.dumps(catalog).encode(), [e.key for e in entries]
        if method == "GET" and path == "/data/v1/epss":
            entries = state.current("epss", now)
            if query.get("cve"):
                wanted = {c.strip() for c in query["cve"].split(",")}
                entries = [e for e in entries if e.key in wanted]
            offset, limit = int(query.get("offset", 0)), int(query.get("limit", 100))
            page = entries[offset : offset + limit]
            answer = {
                "status": "OK",
                "status-code": 200,
                "version": "1.0",
                "access": "public, no authentication required",
                "total": len(entries),
                "offset": offset,
                "limit": limit,
                "data": [e.item for e in page],
            }
            return 200, "application/json", json.dumps(answer).encode(), [e.key for e in page]
        if method == "GET" and path == "/epss_scores-current.csv.gz":
            entries = state.current("epss", now)
            text = io.StringIO()
            text.write(f"#model_version:v2025.03.14,score_date:{now:%Y-%m-%d}T00:00:00+0000\n")
            writer = csv.writer(text, lineterminator="\n")
            writer.writerow(["cve", "epss", "percentile"])
            for e in entries:
                writer.writerow([e.item["cve"], e.item["epss"], e.item["percentile"]])
            return 200, "application/gzip", gzip.compress(text.getvalue().encode()), [e.key for e in entries]
        match = re.fullmatch(r"/rss/([\w.-]+)\.xml", path)
        if method == "GET" and match:
            entries = sorted(state.current("rss", now, match.group(1)), key=lambda e: e.published, reverse=True)
            return 200, "application/rss+xml; charset=utf-8", self._rss(match.group(1), entries, now), [e.key for e in entries]
        if method == "GET" and path == "/servers/getVersion":
            return 200, "application/json", json.dumps({"version": "2.5.0", "perm_sync": False}).encode(), []
        if method == "POST" and path in ("/attributes/restSearch", "/events/restSearch"):
            entries = self._misp_filter(state.current("misp", now), body, now)
            if path.startswith("/attributes"):
                answer: Any = {"response": {"Attribute": [e.item for e in entries]}}
            else:
                events: dict[str, dict[str, Any]] = {}
                for e in entries:
                    attribute = {k: v for k, v in e.item.items() if k != "Event"}
                    events.setdefault(e.item["event_id"], {**e.item["Event"], "Attribute": []})["Attribute"].append(attribute)
                answer = {"response": [{"Event": ev} for ev in events.values()]}
            return 200, "application/json", json.dumps(answer).encode(), [e.key for e in entries]
        if path.startswith(("/taxii2", "/api1")) and method == "GET":
            return self._taxii(req, path, query, now)
        if method == "GET" and path == "/v1/decisions/stream":
            key = req.headers.get("X-Api-Key", "")
            new, deleted = state.crowdsec_stream(key, query.get("startup", "false").lower() == "true", now)
            answer = {"deleted": deleted, "new": new}  # as the Local API answers: lists, empty when nothing changed
            return 200, "application/json", json.dumps(answer).encode(), [d["value"] for d in new]
        if method == "GET" and path == "/v1/decisions":
            entries = state.current("crowdsec", now)
            value = query.get("ip") or query.get("value")
            if value:
                entries = [e for e in entries if e.key == value]
            found = [decision(e, now) for e in entries]
            return 200, "application/json", json.dumps(found or None).encode(), [d["value"] for d in found]
        return 404, "application/json", json.dumps({"message": "not found"}).encode(), []

    @staticmethod
    def _rss(channel: str, entries: list[Entry], now: datetime) -> bytes:
        items = []
        for e in entries:
            it = e.item
            categories = it["category"] if isinstance(it["category"], list) else [it["category"]]
            items.append(
                "<item>"
                f"<title>{escape(str(it['title']))}</title><link>{escape(str(it['link']))}</link>"
                f"<description>{escape(str(it['description']))}</description>"
                f'<guid isPermaLink="false">{escape(str(it["guid"]))}</guid><pubDate>{escape(str(it["pubDate"]))}</pubDate>'
                + "".join(f"<category>{escape(str(c))}</category>" for c in categories)
                + "</item>"
            )
        xml = (
            '<?xml version="1.0" encoding="UTF-8"?>\n<rss version="2.0"><channel>'
            f"<title>{escape(channel)}</title><link>https://advisories.example/{escape(channel)}</link>"
            f"<description>{escape(channel)} advisories</description>"
            f"<lastBuildDate>{format_datetime(now.astimezone(UTC), usegmt=True)}</lastBuildDate>"
            + "".join(items)
            + "</channel></rss>\n"
        )
        return xml.encode("utf-8")

    @staticmethod
    def _misp_filter(entries: list[Entry], body: dict[str, Any], now: datetime) -> list[Entry]:
        since = _since(body.get("timestamp") or body.get("last") or body.get("publish_timestamp"), now)
        if since is not None:
            entries = [e for e in entries if int(e.item["timestamp"]) >= int(since.timestamp())]
        for name in ("type", "value"):
            wanted = body.get(name)
            if wanted:
                values = {str(v) for v in (wanted if isinstance(wanted, list) else [wanted])}
                entries = [e for e in entries if str(e.item[name]) in values]
        if body.get("to_ids") not in (None, ""):
            flag = str(body["to_ids"]).lower() in ("1", "true")
            entries = [e for e in entries if e.item["to_ids"] == flag]
        limit = int(body.get("limit") or 0)
        if limit:
            page = max(int(body.get("page") or 1), 1)
            entries = entries[(page - 1) * limit : page * limit]
        return entries

    def _taxii(
        self, req: BaseHTTPRequestHandler, path: str, query: dict[str, str], now: datetime
    ) -> tuple[int, str, Any, list[str]]:
        base = self._base(req)
        path = path.rstrip("/") + "/"
        collection = {
            "id": TAXII_COLLECTION,
            "title": "duppel indicators",
            "can_read": True,
            "can_write": False,
            "media_types": ["application/stix+json;version=2.1"],
        }
        if path == "/taxii2/":
            answer: Any = {"title": "duppel TAXII", "default": f"{base}/api1/", "api_roots": [f"{base}/api1/"]}
        elif path == "/api1/":
            answer = {"title": "duppel", "versions": [TAXII_TYPE], "max_content_length": 10_485_760}
        elif path == "/api1/collections/":
            answer = {"collections": [collection]}
        elif path == f"/api1/collections/{TAXII_COLLECTION}/":
            answer = collection
        elif path == f"/api1/collections/{TAXII_COLLECTION}/objects/":
            entries = sorted(self.state.current("taxii", now), key=lambda e: (e.published, e.seq))
            after = _taxii_time(query["added_after"]) if query.get("added_after") else None
            if after is not None:
                entries = [e for e in entries if e.published > after]
            start = int(query.get("next", 0))
            limit = int(query.get("limit", 1000))
            page = entries[start : start + limit]
            more = start + limit < len(entries)
            answer = {"more": more, "objects": [e.item for e in page]}
            if more:
                answer["next"] = str(start + limit)
            headers = {}
            if page:
                headers = {
                    "X-TAXII-Date-Added-First": _iso(page[0].published),
                    "X-TAXII-Date-Added-Last": _iso(page[-1].published),
                }
            return 200, TAXII_TYPE, (json.dumps(answer).encode(), headers), [e.key for e in page]
        else:
            return 404, TAXII_TYPE, json.dumps({"title": "not found", "http_status": "404"}).encode(), []
        return 200, TAXII_TYPE, dump(answer).encode(), []
