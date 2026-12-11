"""Mock of the Office 365 Management Activity API, as rules for ``elastic/stream http-server``.

The generated configuration answers, for one tenant id:

- ``POST /{tenant}/oauth2/v2.0/token`` (client credentials) with a bearer token;
- ``POST /api/v1.0/{tenant}/activity/feed/subscriptions/start`` for any content type;
- ``GET  /api/v1.0/{tenant}/activity/feed/subscriptions/list``;
- ``GET  /api/v1.0/{tenant}/activity/feed/subscriptions/content?contentType=...`` with one content blob
  per content type;
- ``GET  /api/v1.0/{tenant}/activity/feed/audit/<content id>`` with the audit records of that type.

Records come from corpus sets with Management Activity API records (for example the ``o365`` sets
imported from Elastic) and are grouped by their ``Workload``: AzureActiveDirectory goes to
``Audit.AzureActiveDirectory``, Exchange to ``Audit.Exchange``, SharePoint and OneDrive to
``Audit.SharePoint``, everything else to ``Audit.General``.

``newest`` (``duppel mock o365 --retime``) moves the records, in their original order, to one second
apart ending at that time (the corpus spans years; the API serves at most seven days): a receiver
that asks for the last hours then finds them all. Regenerate the configuration before each test.

Both hostnames (``login.microsoftonline.com`` and ``manage.office.com``) are served by the same
mock: put a TLS front with a test CA before it (see ``compose.yaml``, profile ``o365``), and make the
receiver trust that CA.
"""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

from ..corpus import SampleSet
from ..retime import anchor_ns, retime

CONTENT_TYPES = (
    "Audit.AzureActiveDirectory",
    "Audit.Exchange",
    "Audit.SharePoint",
    "Audit.General",
    "DLP.All",
)
WORKLOAD_TO_TYPE = {
    "AzureActiveDirectory": "Audit.AzureActiveDirectory",
    "Exchange": "Audit.Exchange",
    "SharePoint": "Audit.SharePoint",
    "OneDrive": "Audit.SharePoint",
}
MANAGE_HOST = "https://manage.office.com"


def _records(sets: list[SampleSet], newest: datetime | None = None) -> dict[str, list[dict[str, Any]]]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    raws = [raw for sample_set in sets for raw in sample_set.records()]
    if newest is not None:
        raws.sort(key=lambda r: anchor_ns(r) or 0)
        raws = [retime(r, newest - timedelta(seconds=len(raws) - 1 - i))[0] for i, r in enumerate(raws)]
    for raw in raws:
        try:
            record = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(record, dict) or "Operation" not in record:
            continue
        grouped[WORKLOAD_TO_TYPE.get(str(record.get("Workload")), "Audit.General")].append(record)
    return grouped


def _json_body(value: Any) -> str:
    body = json.dumps(value, separators=(",", ":"), ensure_ascii=False)
    # stream renders bodies as Go templates: keep literal braces literal.
    return body.replace("{{", "{{`{{`}}")


def _ok(body: str) -> dict[str, Any]:
    return {"status_code": 200, "headers": {"Content-Type": ["application/json"]}, "body": body}


def build_config(
    sets: list[SampleSet],
    tenant: str = "duppel-tenant",
    created: str = "2026-01-01T00:00:00.000Z",
    newest: datetime | None = None,
) -> dict:
    grouped = _records(sets, newest)
    if newest is not None:
        created = newest.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    base = f"/api/v1.0/{tenant}/activity/feed"
    rules: list[dict[str, Any]] = [
        {
            "path": f"/{tenant}/oauth2/v2.0/token",
            "methods": ["POST"],
            "responses": [
                _ok(
                    _json_body(
                        {
                            "token_type": "Bearer",
                            "expires_in": 3599,
                            "ext_expires_in": 3599,
                            "access_token": "duppel-test-token",
                        }
                    )
                )
            ],
        },
        {
            "path": f"{base}/subscriptions/start",
            "methods": ["POST"],
            "query_params": {"contentType": "{contentType:.*}"},
            "responses": [_ok(_json_body({"status": "enabled", "webhook": None}))],
        },
        {
            "path": f"{base}/subscriptions/list",
            "methods": ["GET"],
            "responses": [_ok(_json_body([{"contentType": t, "status": "enabled", "webhook": None} for t in CONTENT_TYPES]))],
        },
    ]
    for content_type in CONTENT_TYPES:
        records = grouped.get(content_type, [])
        content_id = content_type.replace(".", "-").lower()
        listing = (
            [
                {
                    "contentType": content_type,
                    "contentId": content_id,
                    "contentUri": f"{MANAGE_HOST}{base}/audit/{content_id}",
                    "contentCreated": created,
                    "contentExpiration": "2099-01-01T00:00:00.000Z",
                }
            ]
            if records
            else []
        )
        rules.append(
            {
                "path": f"{base}/subscriptions/content",
                "methods": ["GET"],
                "query_params": {"contentType": content_type},
                "responses": [_ok(_json_body(listing))],
            }
        )
        if records:
            rules.append(
                {
                    "path": f"{base}/audit/{content_id}",
                    "methods": ["GET"],
                    "responses": [_ok(_json_body(records))],
                }
            )
    return {"rules": rules}


def summary(sets: list[SampleSet]) -> dict[str, int]:
    return {k: len(v) for k, v in sorted(_records(sets).items())}
