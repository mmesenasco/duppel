from __future__ import annotations

import socket
import threading

import pytest

from duppel.mqtt import MqttError, MqttPublisher, serve_client, topic_for


def test_topic_placeholders() -> None:
    assert topic_for("a/{node.id}/b", '{"node": {"id": "n/1"}}') == "a/n_1/b"
    assert topic_for("a/{missing}", "not json") == "a/unknown"
    assert topic_for("plain", "x") == "plain"


def test_publish_qos1_and_refused_connection() -> None:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    got: list[tuple[str, bytes]] = []

    def broker() -> None:
        conn, _ = listener.accept()
        serve_client(conn, lambda t, b: got.append((t, b)))
        conn.close()

    thread = threading.Thread(target=broker)
    thread.start()
    pub = MqttPublisher("127.0.0.1", listener.getsockname()[1], "t/{k}", qos=1)
    pub.send('{"k": "v", "big": "' + "x" * 300 + '"}')  # length over 127: two-byte remaining length
    pub.close()
    thread.join(timeout=5)
    assert got[0][0] == "t/v" and got[0][1].endswith(b'x"}')

    def refuse() -> None:
        conn, _ = listener.accept()
        conn.recv(1024)
        conn.sendall(bytes([0x20, 2, 0, 5]))  # CONNACK: not authorised
        conn.close()

    thread = threading.Thread(target=refuse)
    thread.start()
    with pytest.raises(MqttError):
        MqttPublisher("127.0.0.1", listener.getsockname()[1], "t", username="u", password="bad")
    thread.join(timeout=5)
    listener.close()
