from __future__ import annotations

from datetime import UTC, datetime

import pytest

from duppel.framing import frame, wrap

WHEN = datetime(2026, 3, 5, 7, 8, 9, 123000, tzinfo=UTC)


def test_rfc5424_header() -> None:
    assert wrap("body", "rfc5424", pri=134, hostname="fw", when=WHEN) == "<134>1 2026-03-05T07:08:09.123Z fw - - - - body"


def test_rfc3164_pads_single_digit_day() -> None:
    assert wrap("body", "rfc3164", pri=13, hostname="fw", app="app", when=WHEN) == "<13>Mar  5 07:08:09 fw app: body"


def test_records_with_pri_are_not_wrapped_again() -> None:
    assert wrap("<189>date=2020-01-01", "rfc5424", when=WHEN) == "<189>date=2020-01-01"


def test_framing() -> None:
    assert frame("héllo", "tcp", "octet") == b"6 h\xc3\xa9llo"
    assert frame("x", "tcp", "lf") == b"x\n"
    assert frame("x", "udp") == b"x"
    with pytest.raises(ValueError):
        frame("x", "tcp", "nul")
