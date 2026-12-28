# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""The millisecond value of a TS literal is exact over the whole range of §2.8.

Before 1.1.0 it was computed through a float and ``datetime``: about one value in
a hundred was one millisecond too small, which moved the §9.4 bound
``genTime + accuracy < T`` by that millisecond, and a revocation effective in the
year 0000 stopped the verifier without a report.
"""

from __future__ import annotations

import json
import pathlib
import random
import subprocess
import sys
from datetime import datetime, timezone

import pytest

from hyphaweave_verify.keys import _timestamp_ms

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _exact(value: str) -> int:
    parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    delta = parsed - EPOCH
    return delta.days * 86_400_000 + delta.seconds * 1000 + delta.microseconds // 1000


def test_fixed_values():
    assert _timestamp_ms("1970-01-01T00:00:00.000Z") == 0
    assert _timestamp_ms("1969-12-31T23:59:59.999Z") == -1
    assert _timestamp_ms("0000-01-01T00:00:00.000Z") == -62_167_219_200_000
    assert _timestamp_ms("0000-12-31T23:59:59.999Z") == _exact("0001-01-01T00:00:00.000Z") - 1
    assert _timestamp_ms("9999-12-31T23:59:59.999Z") == 253_402_300_799_999
    # One of the values the float conversion gave one millisecond too small.
    assert _timestamp_ms("3071-07-20T01:35:13.547Z") == 34_761_490_513_547


def test_exact_on_random_values():
    generator = random.Random(20261228)
    for _ in range(20_000):
        year = generator.choice((generator.randint(1, 9999), generator.randint(1990, 2040)))
        month = generator.randint(1, 12)
        day = generator.randint(1, 29 if month == 2 and year % 4 == 0 and (year % 100 or year % 400 == 0) else 28)
        value = "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ" % (
            year, month, day, generator.randint(0, 23), generator.randint(0, 59),
            generator.randint(0, 59), generator.randint(0, 999),
        )
        assert _timestamp_ms(value) == _exact(value), value


def test_revocation_effective_in_year_0000_gives_a_report(tmp_path: pathlib.Path):
    tools = REPO_ROOT / "tools"
    if not (tools / "recordlib.py").is_file():
        pytest.skip("the vector tools are not present")
    sys.path.insert(0, str(tools))
    try:
        import recordlib
    finally:
        sys.path.remove(str(tools))
    revocation = recordlib.key_revocation(
        "human-2", reason="retired", effective_at="0000-01-01T00:00:00.000Z",
        recorded_at=recordlib.T1, signer_name="human-1", record_id="revocation-effective-in-year-0",
    )
    for name, data in recordlib.build_container([revocation], created_at=recordlib.T2).items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_bytes(data)
    completed = subprocess.run(
        [sys.executable, "-m", "hyphaweave_verify.cli", "container", str(tmp_path),
         "--keys", str(REPO_ROOT / "vectors" / "keys" / "keyset")],
        capture_output=True, check=False,
    )
    assert completed.returncode == 0, completed.stderr[-300:]
    assert json.loads(completed.stdout)["verdict"] == "valid"
