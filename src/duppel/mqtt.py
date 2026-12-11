"""MQTT 3.1.1, just enough to publish records to a broker and to receive them in the sink.

The publisher connects once per run (clean session, optional user name and password, optional TLS),
publishes each record to the endpoint's topic with QoS 0 or 1 (waiting for PUBACK), and disconnects.
The receiving side (:func:`serve_client`) accepts a client's CONNECT, PUBLISH and DISCONNECT and
acknowledges as a broker would; it does not route messages: it is the sink, not a broker.

Topics may hold placeholders filled from the record when it is a JSON object: ``{field}`` or
``{a.b}``; a missing field leaves ``unknown`` (``sensors/{device}/events``).
"""

from __future__ import annotations

import contextlib
import json
import re
import socket
import ssl
import struct
from collections.abc import Callable
from typing import Any

CONNECT, CONNACK, PUBLISH, PUBACK, PINGREQ, PINGRESP, DISCONNECT = 1, 2, 3, 4, 12, 13, 14
_TOPIC_FIELD = re.compile(r"\{([A-Za-z0-9_.@-]+)\}")


class MqttError(OSError):
    pass


def _length(n: int) -> bytes:
    out = bytearray()
    while True:
        byte, n = n % 128, n // 128
        out.append(byte | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _string(text: str | bytes) -> bytes:
    data = text.encode("utf-8") if isinstance(text, str) else text
    return struct.pack("!H", len(data)) + data


def packet(kind: int, flags: int, body: bytes) -> bytes:
    return bytes([(kind << 4) | flags]) + _length(len(body)) + body


def _read_exact(sock: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise MqttError("connection closed")
        data += chunk
    return data


def read_packet(sock: socket.socket) -> tuple[int, int, bytes]:
    head = _read_exact(sock, 1)[0]
    multiplier, length = 1, 0
    for _ in range(4):
        byte = _read_exact(sock, 1)[0]
        length += (byte & 0x7F) * multiplier
        if not byte & 0x80:
            break
        multiplier *= 128
    return head >> 4, head & 0x0F, _read_exact(sock, length) if length else b""


def topic_for(template: str, payload: str) -> str:
    if "{" not in template:
        return template
    try:
        record: Any = json.loads(payload)
    except ValueError:
        record = None

    def repl(match: re.Match[str]) -> str:
        value: Any = record
        for part in match.group(1).split("."):
            value = value.get(part) if isinstance(value, dict) else None
        return re.sub(r"[#+/\x00]", "_", str(value)) if value not in (None, "") else "unknown"

    return _TOPIC_FIELD.sub(repl, template)


class MqttPublisher:
    def __init__(
        self,
        host: str,
        port: int,
        topic: str,
        *,
        qos: int = 0,
        client_id: str = "duppel",
        username: str | None = None,
        password: str | None = None,
        retain: bool = False,
        tls: bool = False,
        tls_ca: str | None = None,
        tls_insecure: bool = False,
        keepalive: int = 60,
    ) -> None:
        if qos not in (0, 1):
            raise MqttError("qos must be 0 or 1")
        self.topic, self.qos, self.retain, self.packet_id = topic, qos, retain, 0
        raw = socket.create_connection((host, port), timeout=10)
        if tls:
            ctx = ssl.create_default_context(cafile=tls_ca) if tls_ca else ssl.create_default_context()
            if tls_insecure:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            self.sock: socket.socket = ctx.wrap_socket(raw, server_hostname=host)
        else:
            self.sock = raw
        flags = 0x02  # clean session
        payload = _string(client_id)
        if username is not None:
            flags |= 0x80
            payload += _string(username)
            if password is not None:
                flags |= 0x40
                payload += _string(password)
        body = _string("MQTT") + bytes([4, flags]) + struct.pack("!H", keepalive) + payload
        self.sock.sendall(packet(CONNECT, 0, body))
        kind, _, ack = read_packet(self.sock)
        if kind != CONNACK or len(ack) < 2 or ack[1] != 0:
            code = ack[1] if kind == CONNACK and len(ack) > 1 else "none"
            raise MqttError(f"broker refused the connection (CONNACK return code {code})")

    def send(self, payload: str) -> None:
        body = _string(topic_for(self.topic, payload))
        if self.qos:
            self.packet_id = self.packet_id % 65535 + 1
            body += struct.pack("!H", self.packet_id)
        body += payload.encode("utf-8")
        self.sock.sendall(packet(PUBLISH, (self.qos << 1) | int(self.retain), body))
        if self.qos:
            kind, _, ack = read_packet(self.sock)
            if kind != PUBACK or struct.unpack("!H", ack[:2])[0] != self.packet_id:
                raise MqttError("no PUBACK for the message")

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.sock.sendall(packet(DISCONNECT, 0, b""))
        self.sock.close()


def serve_client(sock: socket.socket, on_publish: Callable[[str, bytes], None]) -> None:
    """Acknowledge one client's session and report each PUBLISH (topic, payload) until it leaves."""
    try:
        while True:
            kind, flags, body = read_packet(sock)
            if kind == CONNECT:
                sock.sendall(packet(CONNACK, 0, b"\x00\x00"))
            elif kind == PUBLISH:
                size = struct.unpack("!H", body[:2])[0]
                topic, rest = body[2 : 2 + size].decode("utf-8", "replace"), body[2 + size :]
                qos = (flags >> 1) & 0x03
                if qos:
                    packet_id, rest = rest[:2], rest[2:]
                    sock.sendall(packet(PUBACK, 0, packet_id))
                on_publish(topic, rest)
            elif kind == PINGREQ:
                sock.sendall(packet(PINGRESP, 0, b""))
            elif kind == DISCONNECT:
                return
    except MqttError:
        return
