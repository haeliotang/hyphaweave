# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""``--no-compromise-rescue``: a receipt is no evidence for a signature (S-01).

The option is stricter than the specification and off by default. With it no
case may become better, cases without a compromised key do not change, and the
two demonstrated attacks of S-01 are refused.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
VECTORS = REPO_ROOT / "vectors"
KEYSET = VECTORS / "keys" / "keyset"
OPTION = "--no-compromise-rescue"

pytestmark = pytest.mark.skipif(not KEYSET.is_dir(), reason="vector suite is not present")


def _run(arguments: list[str]) -> tuple[int, dict | None]:
    completed = subprocess.run(
        [sys.executable, "-m", "hyphaweave_verify.cli", *arguments],
        capture_output=True,
        check=False,
    )
    return completed.returncode, (json.loads(completed.stdout) if completed.stdout else None)


def _case(name: str, *extra: str, keys: pathlib.Path = KEYSET, container=None):
    case = VECTORS / "key-lifecycle" / name
    arguments = ["container", str(container or case / "container"), "--keys", str(keys)]
    arguments += ["--tsa-trust", str(case / "tsa.crt.pem"), *extra]
    return _run(arguments)


def _records(report: dict) -> dict[str, tuple[str, list[str]]]:
    return {entry["id"]: (entry["verdict"], entry["errors"]) for entry in report["records"]}


def test_default_still_rescues():
    code, report = _case("compromise-rescued-by-timestamp")
    assert code == 0 and report["verdict"] == "valid"


def test_container_record_is_not_rescued():
    code, report = _case("compromise-rescued-by-timestamp", OPTION)
    assert code == 1 and report["verdict"] == "invalid"
    records = _records(report)
    assert records["record-before-compromise"] == ("invalid", ["E_KEY_COMPROMISED"])
    assert records["key-revoked-key-compromised"] == ("valid", [])


def test_self_signed_declaration_is_not_rescued():
    code, report = _case("declaration-compromised-rescued", OPTION)
    assert code == 1
    assert _records(report)["key-declared-s2-compromised-device"] == (
        "invalid",
        ["E_KEY_COMPROMISED"],
    )


def test_keyset_record_is_not_rescued():
    """The keyset case of S-01: the owner's cosignature on a keyset declaration."""
    code, report = _case("receipt-rescues-keyset-owner-cosignature")
    assert code == 0 and _records(report)["note-program-1"] == ("valid", [])
    code, report = _case("receipt-rescues-keyset-owner-cosignature", OPTION)
    assert code == 1
    assert _records(report)["note-program-1"] == ("unverifiable", ["E_KEY_UNKNOWN"])


def test_receipts_are_reported_as_before():
    """Only the §9.4 judgement changes: level, anchors and receipts stay as they are."""
    _code, default = _case("compromise-rescued-by-timestamp")
    _code, strict = _case("compromise-rescued-by-timestamp", OPTION)
    for report in (default, strict):
        report["container"]["verdict"] = None
    assert default["container"] == strict["container"]
    assert default["container"]["timestamps"]


def test_no_change_without_a_compromised_key():
    case = VECTORS / "integrity-levels" / "l2-valid"
    arguments = ["container", str(case / "container"), "--keys", str(KEYSET)]
    arguments += ["--tsa-trust", str(case / "tsa.crt.pem")]
    code, default = _run(arguments)
    strict_code, strict = _run([*arguments, OPTION])
    assert strict.pop("strict_options") == ["no-compromise-rescue"]
    assert "strict_options" not in default
    assert (code, default) == (strict_code, strict) and code == 0


def test_never_better_on_any_compromise_case():
    rank = {"valid": 0, "erased": 0, "unverifiable": 1, "invalid": 1}
    seen = 0
    for case in sorted((VECTORS / "key-lifecycle").iterdir()):
        expected = json.loads((case / "expected.json").read_text(encoding="utf-8"))
        if expected["target"] != "container" or not (case / "tsa.crt.pem").is_file():
            continue
        code, default = _case(case.name)
        strict_code, strict = _case(case.name, OPTION)
        assert default is not None and strict is not None
        assert rank[strict["verdict"]] >= rank[default["verdict"]], case.name
        if default["verdict"] == "valid":
            before, after = _records(default), _records(strict)
            assert all(after[name][0] != "valid" or before[name][0] == "valid" for name in after)
        seen += 1
    assert seen >= 10


def test_option_belongs_to_the_container_command(tmp_path: pathlib.Path):
    record = next((VECTORS / "sig").iterdir()) / "record.json"
    code, report = _run(["record", str(record), OPTION])
    assert code == 2 and report is None
    code, report = _run(["vectors", str(tmp_path), OPTION])
    assert code == 2 and report is None
