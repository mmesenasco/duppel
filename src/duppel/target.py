"""The target: where the receiving system listens, and optional hooks around a run.

duppel knows nothing about the receiving system. A target file lists named endpoints; scenarios send
to endpoint names, so the same scenario runs against any receiver. An endpoint of kind ``feed`` is the
other way round: duppel listens there during the run and the receiver polls it (``host`` and ``port``
to listen on, optional ``api_key``, ``tls_cert``/``tls_key``, and ``linger``, how long to keep serving
after the last message).

Values may use ``${VAR}`` to read environment variables (tokens, hosts).
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .framing import HEADERS, TCP_FRAMING

KINDS = ("udp", "tcp", "tls", "http", "mqtt", "feed")
_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


class TargetError(ValueError):
    pass


def expand(value: Any) -> Any:
    if isinstance(value, str):

        def repl(match: re.Match[str]) -> str:
            name = match.group(1)
            if name not in os.environ:
                raise TargetError(f"environment variable {name} is not set")
            return os.environ[name]

        return _VAR.sub(repl, value)
    if isinstance(value, dict):
        return {k: expand(v) for k, v in value.items()}
    if isinstance(value, list):
        return [expand(v) for v in value]
    return value


@dataclass
class Endpoint:
    name: str
    kind: str
    host: str | None = None
    port: int | None = None
    url: str | None = None
    header: str = "none"
    tcp_framing: str = "lf"
    hostname: str = "device"
    app: str = "-"
    pri: int = 134
    tls_insecure: bool = False
    tls_ca: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    hmac_secret: str | None = None
    hmac_header: str = "X-Signature"
    batch: bool = False
    # kind mqtt: publish to a broker (topic may hold {field} placeholders from JSON records)
    topic: str | None = None
    qos: int = 0
    retain: bool = False
    username: str | None = None
    password: str | None = None
    client_id: str = "duppel"
    tls: bool = False
    # kind feed: duppel listens on host:port and serves pull feeds (see duppel.feedserver)
    api_key: str | None = None
    tls_cert: str | None = None
    tls_key: str | None = None
    linger: float = 0.0


@dataclass
class Target:
    endpoints: dict[str, Endpoint]
    hooks: dict[str, str] = field(default_factory=dict)
    path: Path | None = None


def _seconds(value: Any) -> float:
    from .scenario import ScenarioError, parse_duration

    try:
        return parse_duration(value)
    except ScenarioError as exc:
        raise TargetError(str(exc)) from exc


def _endpoint(name: str, spec: dict[str, Any]) -> Endpoint:
    kind = spec.get("kind")
    if kind not in KINDS:
        raise TargetError(f"endpoint {name}: kind must be one of {', '.join(KINDS)}")
    ep = Endpoint(
        name=name,
        kind=kind,
        host=spec.get("host"),
        port=int(spec["port"]) if spec.get("port") is not None else None,
        url=spec.get("url"),
        header=spec.get("header", "none"),
        tcp_framing=spec.get("tcp_framing", "lf"),
        hostname=spec.get("hostname", "device"),
        app=spec.get("app", "-"),
        pri=int(spec.get("pri", 134)),
        tls_insecure=bool(spec.get("tls_insecure", False)),
        tls_ca=spec.get("tls_ca"),
        headers=dict(spec.get("headers") or {}),
        hmac_secret=spec.get("hmac_secret"),
        hmac_header=spec.get("hmac_header", "X-Signature"),
        batch=bool(spec.get("batch", False)),
        topic=spec.get("topic"),
        qos=int(spec.get("qos", 0)),
        retain=bool(spec.get("retain", False)),
        username=spec.get("username"),
        password=spec.get("password"),
        client_id=str(spec.get("client_id", "duppel")),
        tls=bool(spec.get("tls", False)),
        api_key=spec.get("api_key") or None,
        tls_cert=spec.get("tls_cert"),
        tls_key=spec.get("tls_key"),
        linger=_seconds(spec.get("linger", 0)),
    )
    if kind == "mqtt":
        ep.port = ep.port or (8883 if ep.tls else 1883)
        if not ep.host or not ep.topic:
            raise TargetError(f"endpoint {name}: mqtt needs host and topic")
        if ep.qos not in (0, 1):
            raise TargetError(f"endpoint {name}: qos must be 0 or 1")
    elif kind == "feed":
        ep.host = ep.host or "0.0.0.0"
        if not ep.port:
            raise TargetError(f"endpoint {name}: feed needs the port duppel listens on")
    elif kind == "http":
        if not ep.url:
            raise TargetError(f"endpoint {name}: http needs url")
    elif not ep.host or not ep.port:
        raise TargetError(f"endpoint {name}: {kind} needs host and port")
    if ep.header not in HEADERS:
        raise TargetError(f"endpoint {name}: header must be one of {', '.join(HEADERS)}")
    if ep.tcp_framing not in TCP_FRAMING:
        raise TargetError(f"endpoint {name}: tcp_framing must be one of {', '.join(TCP_FRAMING)}")
    return ep


def load_target(path: Path) -> Target:
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    spec = expand(raw)
    endpoints = {name: _endpoint(name, ep or {}) for name, ep in (spec.get("endpoints") or {}).items()}
    if not endpoints:
        raise TargetError(f"{path}: no endpoints")
    hooks = {k: v for k, v in (spec.get("hooks") or {}).items() if v}
    unknown = set(hooks) - {"provision", "collect"}
    if unknown:
        raise TargetError(f"{path}: unknown hooks {', '.join(sorted(unknown))}")
    return Target(endpoints=endpoints, hooks=hooks, path=path)
