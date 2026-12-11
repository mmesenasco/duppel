"""Transports: UDP, TCP, TLS, HTTP and MQTT senders.

Connections are opened once per endpoint and kept for the run, like a real device keeps its syslog
connection.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import socket
import ssl
import urllib.request
from typing import Protocol

from .framing import frame
from .mqtt import MqttPublisher
from .target import Endpoint


class Sender(Protocol):
    def send(self, payload: str) -> None: ...
    def close(self) -> None: ...


class UdpSender:
    def __init__(self, ep: Endpoint) -> None:
        self.addr = (ep.host, ep.port)
        self.sock = socket.socket(socket.AF_INET6 if ":" in str(ep.host) else socket.AF_INET, socket.SOCK_DGRAM)

    def send(self, payload: str) -> None:
        self.sock.sendto(frame(payload, "udp"), self.addr)

    def close(self) -> None:
        self.sock.close()


class StreamSender:
    def __init__(self, ep: Endpoint, tls: bool) -> None:
        self.framing = ep.tcp_framing
        raw = socket.create_connection((str(ep.host), int(ep.port or 0)), timeout=10)
        if tls:
            ctx = ssl.create_default_context(cafile=ep.tls_ca) if ep.tls_ca else ssl.create_default_context()
            if ep.tls_insecure:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            self.sock: socket.socket = ctx.wrap_socket(raw, server_hostname=ep.host)
        else:
            self.sock = raw

    def send(self, payload: str) -> None:
        self.sock.sendall(frame(payload, "tcp", self.framing))

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.sock.shutdown(socket.SHUT_RDWR)
        self.sock.close()


class HttpSender:
    """POST each record as the request body (JSON records as JSON, anything else as text)."""

    def __init__(self, ep: Endpoint) -> None:
        self.ep = ep
        self.ctx = None
        if ep.url and ep.url.startswith("https"):
            self.ctx = ssl.create_default_context(cafile=ep.tls_ca) if ep.tls_ca else ssl.create_default_context()
            if ep.tls_insecure:
                self.ctx.check_hostname = False
                self.ctx.verify_mode = ssl.CERT_NONE

    def send(self, payload: str) -> None:
        body = payload.encode("utf-8")
        try:
            json.loads(payload)
            content_type = "application/json"
        except ValueError:
            content_type = "text/plain; charset=utf-8"
        headers = {"Content-Type": content_type, **self.ep.headers}
        if self.ep.hmac_secret:
            digest = hmac.new(self.ep.hmac_secret.encode(), body, hashlib.sha256).digest()
            headers[self.ep.hmac_header] = "sha256=" + digest.hex()
        req = urllib.request.Request(str(self.ep.url), data=body, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=10, context=self.ctx) as resp:  # noqa: S310
            resp.read()

    def close(self) -> None:
        return None


def open_sender(ep: Endpoint) -> Sender:
    if ep.kind == "udp":
        return UdpSender(ep)
    if ep.kind in ("tcp", "tls"):
        return StreamSender(ep, tls=ep.kind == "tls")
    if ep.kind == "mqtt":
        return MqttPublisher(
            str(ep.host),
            int(ep.port or 1883),
            str(ep.topic),
            qos=ep.qos,
            client_id=ep.client_id,
            username=ep.username,
            password=ep.password,
            retain=ep.retain,
            tls=ep.tls,
            tls_ca=ep.tls_ca,
            tls_insecure=ep.tls_insecure,
        )
    return HttpSender(ep)


def basic_auth(user: str, password: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
