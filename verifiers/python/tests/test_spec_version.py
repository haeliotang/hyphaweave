# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""``--spec-version``: versions 1.0 and 1.1 of the specification text.

Version 1.1, the default, rescues no signature by a compromised key (§9.4), does
not order revocations by the time they claim (§9.5) and lets a compromise always
break the link to a supplied previous container (§11.5). Version 1.0 does
otherwise and has the options ``--no-compromise-rescue`` and
``--strict-revocations`` (security/advisories, S-01 and S-19).
"""

from __future__ import annotations

import importlib.util
import json
import pathlib
import subprocess
import sys

import pytest

from hyphaweave_verify import container as container_module
from hyphaweave_verify import rules, vectors_runner

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
TOOL = REPO_ROOT / "tools" / "security_demos.py"
VECTORS = REPO_ROOT / "vectors"
KEYSET = VECTORS / "keys" / "keyset"
CLI = [sys.executable, "-m", "hyphaweave_verify.cli"]
RESCUE = "--no-compromise-rescue"
STRICT = "--strict-revocations"
V1_0 = ("--spec-version", "1.0")

pytestmark = pytest.mark.skipif(not KEYSET.is_dir(), reason="vector suite is not present")


def _run(arguments: list[str]) -> tuple[int, dict | None]:
    completed = subprocess.run([*CLI, *arguments], capture_output=True, check=False)
    return completed.returncode, (json.loads(completed.stdout) if completed.stdout else None)


def _case(name: str, *extra: str, category: str = "key-lifecycle"):
    case = VECTORS / category / name
    arguments = ["container", str(case / "container"), "--keys", str(KEYSET)]
    arguments += ["--tsa-trust", str(case / "tsa.crt.pem"), *extra]
    return _run(arguments)


def _records(report: dict) -> dict[str, tuple[str, list[str]]]:
    return {entry["id"]: (entry["verdict"], entry["errors"]) for entry in report["records"]}


def test_version_1_1_is_the_default_of_the_library():
    assert rules.SPEC_VERSION.get() == "1.1" and not rules.version_1_0()
    case = VECTORS / "key-lifecycle" / "compromise-rescued-by-timestamp"
    loaded, views = vectors_runner._load_keyset(
        vectors_runner._parse_case_arguments(["--keys", "@keyset"], case, VECTORS)
    )
    verification = container_module.verify_container(
        case / "container",
        keyset_records=loaded,
        keyset_views=views,
        tsa_trust=(case / "tsa.crt.pem").read_bytes(),
    )
    assert verification.report["verdict"] == "invalid"


def test_version_1_0_still_rescues():
    code, report = _case("compromise-rescued-by-timestamp", *V1_0)
    assert code == 0 and report["verdict"] == "valid"
    assert "spec_version" not in report and "strict_options" not in report


@pytest.mark.parametrize("extra", [(), (*V1_0, RESCUE)])
def test_container_record_is_not_rescued(extra):
    code, report = _case("compromise-rescued-by-timestamp", *extra)
    assert code == 1 and report["verdict"] == "invalid"
    records = _records(report)
    assert records["record-before-compromise"] == ("invalid", ["E_KEY_COMPROMISED"])
    assert records["key-revoked-key-compromised"] == ("valid", [])
    assert report.get("spec_version") == (None if extra else "1.1")


@pytest.mark.parametrize("extra", [(), (*V1_0, RESCUE)])
def test_self_signed_declaration_is_not_rescued(extra):
    code, report = _case("declaration-compromised-rescued", *extra)
    assert code == 1
    assert _records(report)["key-declared-s2-compromised-device"] == (
        "invalid",
        ["E_KEY_COMPROMISED"],
    )


def test_keyset_record_is_not_rescued():
    """The keyset case of S-01: the owner's cosignature on a keyset declaration."""
    name = "receipt-rescues-keyset-owner-cosignature"
    code, report = _case(name, *V1_0)
    assert code == 0 and _records(report)["note-program-1"] == ("valid", [])
    for extra in ((), (*V1_0, RESCUE)):
        code, report = _case(name, *extra)
        assert code == 1
        assert _records(report)["note-program-1"] == ("unverifiable", ["E_KEY_UNKNOWN"])


def test_receipts_are_reported_as_before():
    """Only the §9.4 judgement changes: level, anchors and receipts stay as they are."""
    _code, old = _case("compromise-rescued-by-timestamp", *V1_0)
    _code, new = _case("compromise-rescued-by-timestamp")
    assert old["container"] == new["container"]
    assert old["container"]["timestamps"]


def test_versions_differ_by_one_member_where_no_key_is_compromised():
    code, old = _case("l2-valid", *V1_0, category="integrity-levels")
    assert code == 0 and "spec_version" not in old and "strict_options" not in old
    strict_code, strict = _case("l2-valid", *V1_0, RESCUE, category="integrity-levels")
    assert strict.pop("strict_options") == ["no-compromise-rescue"]
    assert (code, old) == (strict_code, strict)
    new_code, new = _case("l2-valid", category="integrity-levels")
    # Under version 1.1 the options change nothing and are not named.
    assert (new_code, new) == _case("l2-valid", STRICT, RESCUE, category="integrity-levels")
    assert new.pop("spec_version") == "1.1"
    assert (code, old) == (new_code, new)


def test_both_options_are_named_in_order():
    code, report = _case("l2-valid", STRICT, RESCUE, *V1_0, category="integrity-levels")
    assert code == 0
    assert report["strict_options"] == ["no-compromise-rescue", "strict-revocations"]


def test_strict_revocations_changes_nothing_for_a_single_revocation():
    """One revocation has no other to be ordered against."""
    case = VECTORS / "key-lifecycle" / "keyset-revocation"
    expected = json.loads((case / "expected.json").read_text(encoding="utf-8"))
    arguments = [expected["target"], str(case / expected["input"]), "--keys", str(KEYSET)]
    code, old = _run([*arguments, *V1_0])
    strict_code, strict = _run([*arguments, *V1_0, STRICT])
    assert old is not None and strict is not None
    assert strict.pop("strict_options") == ["strict-revocations"]
    assert (code, old) == (strict_code, strict)
    new_code, new = _run(arguments)
    assert new.pop("spec_version") == "1.1"
    assert (code, old) == (new_code, new)


def test_no_compromise_rescue_never_makes_a_case_better():
    rank = {"valid": 0, "erased": 0, "unverifiable": 1, "invalid": 1}
    seen = 0
    for case in sorted((VECTORS / "key-lifecycle").iterdir()):
        expected = json.loads((case / "expected.json").read_text(encoding="utf-8"))
        arguments = expected.get("args", [])
        if expected["target"] != "container" or "@keyset" not in arguments:
            continue
        if not (case / "tsa.crt.pem").is_file() or "--tsa-trust" not in arguments:
            continue
        _code, old = _case(case.name, *V1_0)
        _code, strict = _case(case.name, *V1_0, RESCUE)
        assert old is not None and strict is not None
        assert rank[strict["verdict"]] >= rank[old["verdict"]], case.name
        if old["verdict"] == "valid":
            before, after = _records(old), _records(strict)
            assert all(after[name][0] != "valid" or before[name][0] == "valid" for name in after)
        seen += 1
    assert seen >= 10


def test_options_and_their_commands(tmp_path: pathlib.Path):
    record = next((VECTORS / "sig").iterdir()) / "record.json"
    for arguments in (
        ["record", str(record), RESCUE],
        ["vectors", str(tmp_path), RESCUE],
        ["vectors", str(tmp_path), STRICT],
        ["record", str(record), "--spec-version", "2.0"],
        ["record", str(record), "--spec-version"],
    ):
        code, report = _run(arguments)
        assert code == 2 and report is None, arguments


def test_frozen_set_is_the_set_of_version_1_0():
    frozen = str(VECTORS / "frozen" / "v1.0")
    code, report = _run(["vectors", frozen, *V1_0])
    assert code == 0 and report["summary"]["mismatched"] == 0
    assert "spec_version" not in report
    # It names no version, and version 1.1 judges some of its cases differently.
    code, report = _run(["vectors", frozen])
    assert code == 1 and report["summary"]["mismatched"] > 0
    assert report["spec_version"] == "1.1"


def test_a_case_names_its_version(tmp_path: pathlib.Path):
    """§14.10: ``--spec-version`` in ``args`` decides, whatever the command is given."""
    for name in ("compromise-rescued-by-timestamp", "compromise-rescued-by-timestamp-v1-1"):
        source = VECTORS / "key-lifecycle" / name
        expected = json.loads((source / "expected.json").read_text(encoding="utf-8"))
        assert expected["args"][-2] == "--spec-version"
        suite = tmp_path / name
        (suite / "key-lifecycle").mkdir(parents=True)
        (suite / "keys").symlink_to(VECTORS / "keys")
        (suite / "key-lifecycle" / name).symlink_to(source)
        for version in ("1.0", "1.1"):
            code, report = _run(["vectors", str(suite), "--spec-version", version])
            assert code == 0 and report["summary"]["matched"] == 1, (name, version)
    broken = tmp_path / "broken" / "key-lifecycle" / "case"
    broken.mkdir(parents=True)
    expected["args"][-1] = "1.2"
    (broken / "expected.json").write_text(json.dumps(expected), encoding="utf-8")
    code, report = _run(["vectors", str(tmp_path / "broken")])
    assert code == 2 and report is None


@pytest.mark.skipif(not TOOL.is_file(), reason="the demonstration tool is not present")
def test_demonstrations(tmp_path: pathlib.Path, capsys):
    spec = importlib.util.spec_from_file_location("security_demos", TOOL)
    assert spec is not None and spec.loader is not None
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    cases = tool.build_cases(tmp_path)
    assert len(cases) == 8
    assert tool.check_cases(CLI, cases) == []
    assert "S-19 retirement" in capsys.readouterr().out
