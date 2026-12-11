"""Move the timestamps inside a record, keeping their format.

Corpus records carry the times they were captured at (2007–2025). ``retime`` shifts every timestamp
it recognises in a record by one delta, so that the record's main timestamp becomes a chosen time
(usually the moment it is sent). Other timestamps of the same record keep their distance from it:
a FortiGate ``date``/``time`` pair stays consistent with ``eventtime``, a flow's start stays before
its end.

Recognised forms, rewritten with the same layout, precision and time zone notation:

| Form | Example |
|---|---|
| ISO 8601, ``T`` or space, any fraction, ``Z``/offset or none | ``2023-05-04T11:29:14.5717001Z`` |
| Date with ``/`` or ``:`` | ``2012/10/30 09:46:12``, ``2023:04:28-00:50:54`` |
| ``date=`` / ``time=`` pairs (FortiOS, FortiMail) | ``date=2019-05-10 time=11:37:47`` |
| Month names, with or without year (BSD syslog) | ``Jul  3 19:10:30``, ``Oct 10 2018 12:34:56`` |
| Common log format | ``10/Oct/2000:13:55:36 -0700`` |
| Epoch s/ms/µs/ns under a time-like key | ``"ts":1568132339.668952``, ``eventtime=1557513467369913239`` |
| Epoch in an RFC 5424 header | ``<134>1 1637691198.348361125 ...`` |

Bare numbers are never touched (a firewall rule id can look like an epoch); an epoch needs a key
whose name contains ``time``, ``date``, ``epoch``, ``created`` or ``seen``, or is ``ts``,
``start`` or ``end``, and a value between 2000 and 2040.

The main timestamp (the anchor) is the latest one with a known zone (epoch, ``Z``, an offset), else
the latest with a year, else the latest, so the record's other timestamps fall before the chosen
time. Times without a zone are taken as written: shifted by the same delta, a local time keeps its
offset to the absolute ones. Times without a year take the anchor's.
"""

from __future__ import annotations

import calendar
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

NS = 1_000_000_000
EPOCH_MIN = 946_684_800  # 2000-01-01
EPOCH_MAX = 2_208_988_800  # 2040-01-01
_EPOCH = datetime(1970, 1, 1)

_MONTHS: dict[str, int] = {}
for _i in range(1, 13):
    _MONTHS[calendar.month_abbr[_i].lower()] = _i
    _MONTHS[calendar.month_name[_i].lower()] = _i
_MONTH_RE = "|".join(sorted((m.capitalize() for m in _MONTHS), key=len, reverse=True))
_TIME = r"(?P<h>\d{2}):(?P<mi>\d{2}):(?P<s>\d{2})(?:(?P<fs>[.,])(?P<f>\d{1,9}))?"
_TIME_KEYS = ("time", "date", "epoch", "created", "seen")
_EXACT_KEYS = {"ts", "start", "end"}


@dataclass
class Stamp:
    """One timestamp found in a record."""

    start: int
    end: int
    ns: int  # nanoseconds since 1970, wall clock read as UTC when there is no zone
    rank: int  # 2: known zone, 1: has a year, 0: no year
    render: Callable[[int], str]


def _ns(year: int, month: int, day: int, h: int, mi: int, s: int, frac: str | None) -> int:
    delta = datetime(year, month, day, h, mi, s) - _EPOCH
    return (delta.days * 86_400 + delta.seconds) * NS + (int(frac.ljust(9, "0")[:9]) if frac else 0)


def _wall(ns: int) -> tuple[datetime, int]:
    return _EPOCH + timedelta(seconds=ns // NS), ns % NS


def _frac(sub: int, digits: str | None, sep: str | None) -> str:
    if not digits:
        return ""
    return (sep or ".") + f"{sub:09d}"[: len(digits)]


def _offset(tz: str | None) -> int:
    if not tz or tz == "Z":
        return 0
    sign = -1 if tz[0] == "-" else 1
    digits = tz[1:].replace(":", "")
    return sign * (int(digits[:2]) * 3600 + int(digits[2:4]) * 60)


# --- forms -------------------------------------------------------------------------------------

_ISO = re.compile(
    r"(?<![\d.])(?P<y>\d{4})(?P<ds>[-/:])(?P<mo>\d{2})(?P=ds)(?P<d>\d{2})(?P<sep>[T -])"
    + _TIME
    + r"(?P<tz>Z|[+-]\d{2}:?\d{2}(?!\d))?(?!\d)"
)
_PAIR = re.compile(
    r"\bdate=(?P<q1>\"?)(?P<y>\d{4})-(?P<mo>\d{2})-(?P<d>\d{2})(?P=q1)(?P<mid>[ ,]+)time=(?P<q2>\"?)" + _TIME + r"(?P=q2)"
)
_MONTH = re.compile(
    rf"(?<![A-Za-z])(?P<mon>{_MONTH_RE})(?P<ws>\s+)(?P<d>\d{{1,2}})(?:(?P<yws>,?\s+)(?P<y>\d{{4}}))?\s+" + _TIME + r"(?!\d)"
)
_CLF = re.compile(
    r"(?<!\d)(?P<d>\d{2})/(?P<mon>[A-Z][a-z]{2})/(?P<y>\d{4}):(?P<h>\d{2}):(?P<mi>\d{2}):(?P<s>\d{2})(?P<tz> [+-]\d{4})?"
)
_EPOCH_KV = re.compile(
    r"(?P<key>[A-Za-z_@][\w.@-]*)[\"']?\s*[:=]\s*[\"']?(?P<num>\d{10}(?:\d{9}|\d{6}|\d{3})?(?:\.\d{1,9})?)(?![\d.])"
)
_EPOCH_5424 = re.compile(r"^<\d{1,3}>1 (?P<num>\d{10}\.\d{1,9})(?= )")


def _iso(m: re.Match[str], ref_year: int | None) -> Stamp | None:
    if m.group("ds") != "-" and m.group("sep") == "T":
        return None
    try:
        local = _ns(int(m["y"]), int(m["mo"]), int(m["d"]), int(m["h"]), int(m["mi"]), int(m["s"]), m["f"])
    except ValueError:
        return None
    tz = m.group("tz")
    offset = _offset(tz) * NS
    head = m.string[m.start() : m.start("h")]  # date and separator as written

    def render(ns: int) -> str:
        wall, sub = _wall(ns + offset)
        date = wall.strftime(f"%Y{m['ds']}%m{m['ds']}%d")
        return date + head[10:] + wall.strftime("%H:%M:%S") + _frac(sub, m["f"], m["fs"]) + (tz or "")

    return Stamp(m.start(), m.end(), local - offset, 2 if tz else 1, render)


def _pair(m: re.Match[str], ref_year: int | None) -> Stamp | None:
    try:
        ns = _ns(int(m["y"]), int(m["mo"]), int(m["d"]), int(m["h"]), int(m["mi"]), int(m["s"]), m["f"])
    except ValueError:
        return None

    def render(new: int) -> str:
        wall, sub = _wall(new)
        q1, q2 = m["q1"], m["q2"]
        return f"date={q1}{wall:%Y-%m-%d}{q1}{m['mid']}time={q2}{wall:%H:%M:%S}{_frac(sub, m['f'], m['fs'])}{q2}"

    return Stamp(m.start(), m.end(), ns, 1, render)


def _month_name(m: re.Match[str], ref_year: int | None) -> Stamp | None:
    year = int(m["y"]) if m["y"] else ref_year
    if year is None:
        return None
    try:
        ns = _ns(year, _MONTHS[m["mon"].lower()], int(m["d"]), int(m["h"]), int(m["mi"]), int(m["s"]), m["f"])
    except ValueError:
        return None
    full = len(m["mon"]) > 3 and m["mon"].lower() != "may"
    day_raw, ws = m["d"], m["ws"]
    before_time = m.string[m.end("y") if m["y"] else m.end("d") : m.start("h")]

    def render(new: int) -> str:
        wall, sub = _wall(new)
        name = calendar.month_name[wall.month] if full else calendar.month_abbr[wall.month]
        lead, day = ws, str(wall.day)
        if len(day_raw) == 2 and day_raw.startswith("0"):
            day = f"{wall.day:02d}"
        elif not m["y"] and not full and ws in (" ", "  "):  # BSD syslog pads the day with a space
            lead, day = " ", f"{wall.day:>2}"
        year = f"{m['yws']}{wall.year}" if m["y"] else ""
        return f"{name}{lead}{day}{year}{before_time}{wall:%H:%M:%S}{_frac(sub, m['f'], m['fs'])}"

    return Stamp(m.start(), m.end(), ns, 1 if m["y"] else 0, render)


def _clf(m: re.Match[str], ref_year: int | None) -> Stamp | None:
    month = _MONTHS.get(m["mon"].lower())
    if month is None:
        return None
    try:
        local = _ns(int(m["y"]), month, int(m["d"]), int(m["h"]), int(m["mi"]), int(m["s"]), None)
    except ValueError:
        return None
    tz = m["tz"]
    offset = _offset(tz.strip()) * NS if tz else 0

    def render(ns: int) -> str:
        wall, _ = _wall(ns + offset)
        return f"{wall.day:02d}/{calendar.month_abbr[wall.month]}/{wall:%Y:%H:%M:%S}" + (tz or "")

    return Stamp(m.start(), m.end(), local - offset, 2 if tz else 1, render)


def _epoch_value(num: str) -> tuple[int, Callable[[int], str]] | None:
    whole, _, frac = num.partition(".")
    scale = {10: 1, 13: 1_000, 16: 1_000_000, 19: NS}[len(whole)]
    if not EPOCH_MIN <= int(whole) // scale <= EPOCH_MAX:
        return None
    ns = int(whole) * (NS // scale) + (int(frac.ljust(9, "0")[:9]) if frac else 0)

    def render(new: int) -> str:
        out = str(new // (NS // scale))
        return out + ("." + f"{new % NS:09d}"[: len(frac)] if frac else "")

    return ns, render


def _epoch_kv(m: re.Match[str], ref_year: int | None) -> Stamp | None:
    key = m["key"].rsplit(".", 1)[-1].lower().lstrip("@_")
    if key not in _EXACT_KEYS and not any(k in key for k in _TIME_KEYS):
        return None
    value = _epoch_value(m["num"])
    if value is None:
        return None
    ns, render = value
    return Stamp(m.start("num"), m.end("num"), ns, 2, render)


def _epoch_5424(m: re.Match[str], ref_year: int | None) -> Stamp | None:
    value = _epoch_value(m["num"])
    if value is None:
        return None
    ns, render = value
    return Stamp(m.start("num"), m.end("num"), ns, 2, render)


_FORMS: tuple[tuple[re.Pattern[str], Callable[[re.Match[str], int | None], Stamp | None]], ...] = (
    (_EPOCH_5424, _epoch_5424),
    (_PAIR, _pair),
    (_ISO, _iso),
    (_CLF, _clf),
    (_MONTH, _month_name),
    (_EPOCH_KV, _epoch_kv),
)


def find(record: str) -> list[Stamp]:
    """Timestamps of ``record`` in order, without overlaps; year-less ones take the anchor's year."""

    def scan(ref_year: int | None) -> list[Stamp]:
        found: list[Stamp] = []
        for pattern, parse in _FORMS:
            for m in pattern.finditer(record):
                stamp = parse(m, ref_year)
                if stamp is not None:
                    found.append(stamp)
        found.sort(key=lambda s: (s.start, -(s.end - s.start)))
        out: list[Stamp] = []
        for stamp in found:
            if out and stamp.start < out[-1].end:
                continue
            out.append(stamp)
        return out

    stamps = scan(None)
    if not stamps or not _MONTH.search(record):
        return stamps
    return scan(_wall(anchor_of(stamps).ns)[0].year)


def anchor_of(stamps: list[Stamp]) -> Stamp:
    best = max(s.rank for s in stamps)
    return max((s for s in stamps if s.rank == best), key=lambda s: s.ns)


def anchor_ns(record: str, year: int | None = None) -> int | None:
    """The record's main timestamp in nanoseconds since 1970, or None.

    ``year`` places a record whose only timestamps have no year.
    """
    stamps = find(record) or (_scan_with_year(record, year) if year else [])
    return anchor_of(stamps).ns if stamps else None


def shift(record: str, delta_ns: int, stamps: list[Stamp] | None = None) -> str:
    """Move every timestamp of ``record`` by ``delta_ns``."""
    stamps = find(record) if stamps is None else stamps
    out, pos = [], 0
    for stamp in stamps:
        out += [record[pos : stamp.start], stamp.render(stamp.ns + delta_ns)]
        pos = stamp.end
    out.append(record[pos:])
    return "".join(out)


def _to_ns(when: datetime) -> int:
    when = when.astimezone(UTC) if when.tzinfo else when
    delta = when.replace(tzinfo=None) - _EPOCH
    return (delta.days * 86_400 + delta.seconds) * NS + delta.microseconds * 1_000


def retime(record: str, when: datetime) -> tuple[str, float | None]:
    """Shift ``record`` so that its main timestamp reads ``when``; also the shift in seconds.

    The year-less forms need one with a year or a zone to place them; alone (a bare BSD syslog line)
    they take the year of ``when``.
    """
    stamps = find(record) or _scan_with_year(record, when.year)
    if not stamps:
        return record, None
    delta = _to_ns(when) - anchor_of(stamps).ns
    return shift(record, delta, stamps), delta / NS


def _scan_with_year(record: str, year: int) -> list[Stamp]:
    stamps = []
    for m in _MONTH.finditer(record):
        stamp = _month_name(m, year)
        if stamp is not None:
            stamps.append(stamp)
    return stamps
