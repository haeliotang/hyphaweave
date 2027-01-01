# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Digests, identifiers and time arithmetic of ``weave-record/2`` (§2)."""

from __future__ import annotations

import datetime
import hashlib
import re
from typing import Any

from .. import canonical, times

FORMAT = "weave-record/2"
V1_FORMAT = "weave-record/1"

RECORD = b"weave-record/2/record\n"
MANIFEST = b"weave-record/2/manifest\n"
FILE = b"weave-record/2/file\n"
BLOB = b"weave-record/2/blob\n"
KEY_ID = b"weave-record/2/key-id\n"
EVIDENCE = b"weave-record/2/evidence\n"
SEAL_ZIP = b"weave-record/2/seal-zip\n"
SEAL_TREE = b"weave-record/2/seal-tree\n"
POLICY = b"weave-policy/1\n"

_DIGEST = re.compile(r"sha384:[0-9a-f]{96}")
_V1_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_KEY = re.compile(r"[a-z][a-z0-9-]{0,63}:[0-9a-f]{96}")
_IDENTITY = re.compile(r"weave-id:[0-9a-f]{64}")


def digest(purpose: bytes, data: bytes) -> str:
    """``D(purpose, x)`` of §2.2."""
    state = hashlib.sha384(purpose)
    state.update(data)
    return "sha384:" + state.hexdigest()


def record_digest(record: dict[str, Any]) -> str:
    content = {name: value for name, value in record.items() if name != "sigs"}
    return digest(RECORD, canonical.canonicalize(content))


def without_final_lf(data: bytes) -> bytes:
    return data[:-1] if data.endswith(b"\n") else data


def key_id(suite: str, public_key: bytes) -> str:
    material = suite.encode("ascii") + b"\n" + public_key
    return suite + ":" + hashlib.sha384(KEY_ID + material).hexdigest()


def _matches(pattern: re.Pattern[str], value: Any) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def is_digest(value: Any) -> bool:
    return _matches(_DIGEST, value)


def is_v1_digest(value: Any) -> bool:
    return _matches(_V1_DIGEST, value)


def is_key_id(value: Any) -> bool:
    return _matches(_KEY, value)


def is_identity(value: Any) -> bool:
    return _matches(_IDENTITY, value)


def is_ts(value: Any) -> bool:
    return times.is_valid_timestamp(value)


def is_integer(value: Any, minimum: int, maximum: int) -> bool:
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and minimum <= value <= maximum
    )


# ---------------------------------------------------------------------------
# Milliseconds since 0000-01-01T00:00:00.000Z, proleptic Gregorian calendar.
# datetime has no year 0; the years 0-3 are computed through the years 4-7,
# which have the same shape (0 and 4 are leap years).
# ---------------------------------------------------------------------------

_FOUR_YEARS = 1461
_DAY_MS = 86_400_000


def civil_ms(
    year: int, month: int, day: int, hour: int, minute: int, second: int, millisecond: int
) -> int:
    """Raises ``ValueError`` for a date or time that does not exist."""
    if not (0 <= hour <= 23 and 0 <= minute <= 59 and 0 <= second <= 59):
        raise ValueError("time out of range")
    if year < 4:
        days = datetime.date(year + 4, month, day).toordinal() - _FOUR_YEARS
    else:
        days = datetime.date(year, month, day).toordinal()
    return days * _DAY_MS + ((hour * 60 + minute) * 60 + second) * 1000 + millisecond


#: One millisecond after the last TS (9999-12-31T23:59:59.999Z).
END_OF_TIME_MS = civil_ms(9999, 12, 31, 23, 59, 59, 999) + 1


def ms_to_ts(value: int) -> str:
    """The TS of a :func:`civil_ms` value below :data:`END_OF_TIME_MS`."""
    if value >= END_OF_TIME_MS:
        raise ValueError("after the year 9999")
    days, rest = divmod(value, _DAY_MS)
    shift = 0
    if days < 1 + _FOUR_YEARS:
        days, shift = days + _FOUR_YEARS, 4
    date = datetime.date.fromordinal(days)
    seconds, millisecond = divmod(rest, 1000)
    minutes, second = divmod(seconds, 60)
    hour, minute = divmod(minutes, 60)
    return "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ" % (
        date.year - shift, date.month, date.day, hour, minute, second, millisecond,
    )
