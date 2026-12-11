from __future__ import annotations

from datetime import UTC, datetime

import pytest

from duppel.retime import anchor_ns, find, retime

WHEN = datetime(2026, 12, 11, 10, 0, 0, 123456, tzinfo=UTC)


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        (
            '{"timestamp":"2021-01-27T01:28:11.488362+0100","flow_id":1805461738637437}',
            '{"timestamp":"2026-12-11T11:00:00.123456+0100","flow_id":1805461738637437}',
        ),
        (
            "<190>date=2023-01-30,time=16:09:16.825,device_id=FEVM02TM23000064",
            "<190>date=2026-12-11,time=10:00:00.123,device_id=FEVM02TM23000064",
        ),
        ("2023:04:28-00:50:54 host ulogd[1]: id=1", "2026:12:11-10:00:00 host ulogd[1]: id=1"),
        ('{"ts":1568132339.668952,"uid":"C1"}', '{"ts":1796983200.123456,"uid":"C1"}'),
        ("Oct 10 2018 12:34:56 host CiscoASA[9]: x", "Dec 11 2026 10:00:00 host CiscoASA[9]: x"),
        ("January 29 06:09:59 host proto=udp", "December 11 10:00:00 host proto=udp"),
        ('1.2.3.4 - - [10/Oct/2000:13:55:36 -0700] "GET /"', '1.2.3.4 - - [11/Dec/2026:03:00:00 -0700] "GET /"'),
        ("<Event SystemTime='2025-01-02T03:04:05.1234567Z'/>", "<Event SystemTime='2026-12-11T10:00:00.1234560Z'/>"),
        ('{"CreationTime":"2023-01-01T12:00:00","Operation":"x"}', '{"CreationTime":"2026-12-11T10:00:00","Operation":"x"}'),
    ],
)
def test_formats_are_kept(record: str, expected: str) -> None:
    assert retime(record, WHEN)[0] == expected


def test_one_delta_for_the_whole_record() -> None:
    # FortiOS: the local date/time pair follows the absolute eventtime, keeping its two-hour offset
    record = 'date=2019-05-10 time=13:37:47 tz="+0200" eventtime=1557488267000000000 srcip=192.0.2.1'
    out, shift = retime(record, WHEN)
    assert out == 'date=2026-12-11 time=12:00:00 tz="+0200" eventtime=1796983200123456000 srcip=192.0.2.1'
    assert shift == pytest.approx((WHEN - datetime(2019, 5, 10, 11, 37, 47, tzinfo=UTC)).total_seconds())


def test_the_latest_timestamp_becomes_the_send_time() -> None:
    record = '{"firstSeen":"2024-11-05T11:54:59Z","lastSeen":"2025-04-02T02:51:16Z"}'
    out, _ = retime(record, WHEN.replace(microsecond=0))
    assert '"lastSeen":"2026-12-11T10:00:00Z"' in out
    assert '"firstSeen":"2026-07-16T19:03:43Z"' in out


def test_syslog_header_without_year_follows_the_dated_field() -> None:
    record = "Oct 30 09:46:12 1,2012/10/30 09:46:12,01606001116,TRAFFIC,start,1,2012/10/30 09:40:12,192.0.2.1"
    out, _ = retime(record, WHEN.replace(microsecond=0))
    assert out == "Dec 11 10:00:00 1,2026/12/11 10:00:00,01606001116,TRAFFIC,start,1,2026/12/11 09:54:00,192.0.2.1"


def test_bsd_syslog_alone_keeps_the_padded_day() -> None:
    out, _ = retime("<134>Jul 13 19:10:30 filterlog[1]: x", datetime(2026, 12, 3, 4, 5, 6, tzinfo=UTC))
    assert out == "<134>Dec  3 04:05:06 filterlog[1]: x"
    out, _ = retime("<134>Jul  3 19:10:30 filterlog[1]: x", datetime(2026, 12, 13, 4, 5, 6, tzinfo=UTC))
    assert out == "<134>Dec 13 04:05:06 filterlog[1]: x"


def test_bare_numbers_and_unknown_keys_are_left_alone() -> None:
    record = "146,,,1535324496,igb1.12,match flow_id=1600000000 duration=1600000000"
    assert retime(record, WHEN) == (record, None)
    assert find('{"ts":1.0,"uid":"C1"}') == []  # a pcap-relative time is not an epoch


def test_epoch_units() -> None:
    record = 'created=1600000000123 start="1600000000123456" end=1600000000'
    out, _ = retime(record, datetime(2026, 1, 1, tzinfo=UTC))
    assert out == 'created=1767225599999 start="1767225600000000" end=1767225599'


def test_anchor() -> None:
    assert anchor_ns("no time here") is None
    assert anchor_ns("Jul  3 19:10:30 x", year=2020) == int(datetime(2020, 7, 3, 19, 10, 30, tzinfo=UTC).timestamp()) * 10**9
