# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""The ``vectors`` target and the cases it cannot run (spec §14.8 [P7]).

A run never exits 0 when the suite holds no case or when it meets a case that
it cannot run; this implementation stops with a usage error (exit 2, no
report). Each test builds a small suite of one control case plus one broken
case ``zz/broken`` and runs the CLI on it.
"""

from __future__ import annotations

import json
import os
import pathlib
import shutil

import pytest

from hyphaweave_verify import container as container_module
from hyphaweave_verify import vectors_runner

from conftest import KEYSET, VECTORS, run_cli

CONTROL = "actor/agent-accepted-valid"


def _control_expected() -> dict:
    return json.loads((VECTORS / CONTROL / "expected.json").read_text("utf-8"))


def _canonical(value: dict) -> bytes:
    return (
        json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True) + "\n"
    ).encode("utf-8")


def _suite(tmp_path: pathlib.Path, broken: bytes | None) -> pathlib.Path:
    """A suite with the control case and, unless ``broken`` is None, ``zz/broken``."""
    suite = tmp_path / "suite"
    shutil.copytree(KEYSET, suite / "keys" / "keyset")
    shutil.copytree(VECTORS / CONTROL, suite / CONTROL)
    if broken is not None:
        case = suite / "zz" / "broken"
        shutil.copytree(VECTORS / CONTROL / "container", case / "container")
        (case / "expected.json").write_bytes(broken)
    return suite


def _broken(**changes) -> bytes:
    expected = _control_expected()
    expected["id"] = "zz/broken"
    expected["category"] = "zz"
    for name, value in changes.items():
        if value is _DROP:
            del expected[name]
        else:
            expected[name] = value
    return _canonical(expected)


_DROP = object()


def _run(suite: pathlib.Path):
    return run_cli("vectors", str(suite))


def _assert_usage_error(result) -> None:
    assert result.returncode == 2, (result.returncode, result.stderr)
    assert result.stdout == b""
    assert result.stderr


def test_control_suite_exits_zero(tmp_path: pathlib.Path) -> None:
    result = _run(_suite(tmp_path, None))
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["summary"] == {"case_count": 1, "matched": 1, "mismatched": 0}


@pytest.mark.parametrize(
    "broken",
    [
        pytest.param(b"{", id="v1-not-json"),
        pytest.param(b"[]\n", id="v2-not-object"),
        pytest.param(_broken(verdict=_DROP), id="v3-missing-verdict"),
        pytest.param(_broken(input="no-such-container"), id="v4-input-missing"),
        pytest.param(_broken(args=["--keys", "no-such-keyset"]), id="v5-args-bad-keys"),
        pytest.param(
            _broken().replace(b'"verdict":"valid"', b'"verdict":"valid","verdict":"valid"'),
            id="v7-duplicate-member",
        ),
        pytest.param(
            _broken().replace(b'"notes":"', b'"notes":"\xff'), id="v8-invalid-utf8"
        ),
        pytest.param(b"\xef\xbb\xbf" + _broken(), id="byte-order-mark"),
        pytest.param(_broken(errors=_DROP), id="v14-errors-missing"),
        pytest.param(_broken(id=_DROP), id="v15-id-missing"),
        pytest.param(_broken(args="--json"), id="v16-args-a-string"),
        pytest.param(_broken(errors=""), id="v17-errors-a-string"),
        pytest.param(_broken(target="bogus"), id="v18-unknown-target"),
        pytest.param(_broken(id=""), id="id-empty"),
        pytest.param(_broken(input=""), id="input-empty"),
        pytest.param(_broken(args=["--keys", 1]), id="args-entry-not-a-string"),
        pytest.param(_broken(args=["--keys"]), id="args-option-without-value"),
        pytest.param(_broken(args=["--verbose"]), id="args-unknown-option"),
        pytest.param(_broken(records=[1]), id="records-entry-not-an-object"),
        pytest.param(
            _broken(records=[{"id": "x", "errors": 5}]), id="records-entry-errors-a-number"
        ),
        pytest.param(
            _broken(records=[{"id": "x", "errors": [["x"]]}]), id="records-entry-errors-nested"
        ),
        pytest.param(
            _broken(records=[{"id": "x", "errors": "E_SIG_REQUIRED"}]),
            id="records-entry-errors-a-string",
        ),
        pytest.param(
            _broken(records=[{"id": "x", "errors": None}]), id="records-entry-errors-null"
        ),
        pytest.param(_broken(notices="N_NO_HUMAN_SIGNATURE"), id="notices-a-string"),
        pytest.param(_broken(expected_digest=1), id="expected-digest-not-a-string"),
        pytest.param(_broken(verdict=1.5), id="verdict-a-number"),
    ],
)
def test_case_that_cannot_be_run_is_a_usage_error(
    tmp_path: pathlib.Path, broken: bytes
) -> None:
    _assert_usage_error(_run(_suite(tmp_path, broken)))


@pytest.mark.skipif(
    not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root reads any file"
)
def test_v6_unreadable_expected_json_is_a_usage_error(tmp_path: pathlib.Path) -> None:
    suite = _suite(tmp_path, _broken())
    target = suite / "zz" / "broken" / "expected.json"
    target.chmod(0)
    try:
        _assert_usage_error(_run(suite))
    finally:
        target.chmod(0o644)


@pytest.mark.parametrize(
    "broken",
    [
        pytest.param(_broken(id="zz/other"), id="v9-id-mismatch"),
        pytest.param(
            json.dumps(json.loads(_broken()), indent=2).encode("utf-8"),
            id="v11-pretty-printed",
        ),
        pytest.param(
            json.dumps(dict(reversed(list(json.loads(_broken()).items())))).encode("utf-8"),
            id="v12-keys-unsorted",
        ),
        pytest.param(_broken().rstrip(b"\n"), id="v13-no-trailing-lf"),
        pytest.param(_broken(args=None), id="args-null"),
    ],
)
def test_authoring_conventions_are_not_runner_checks(
    tmp_path: pathlib.Path, broken: bytes
) -> None:
    """Canonical bytes and ``id`` == path are conventions; ``args: null`` is no option."""
    result = _run(_suite(tmp_path, broken))
    if b'"args":null' in broken:
        # Without --keys the control conclusion does not hold: a mismatch, not
        # a usage error, because the case itself can be run.
        assert result.returncode == 1, result.stderr
        return
    assert result.returncode == 0, result.stderr


def test_v10_unknown_verdict_is_a_mismatch(tmp_path: pathlib.Path) -> None:
    result = _run(_suite(tmp_path, _broken(verdict="maybe")))
    assert result.returncode == 1, result.stderr
    report = json.loads(result.stdout)
    assert report["summary"] == {"case_count": 2, "matched": 1, "mismatched": 1}
    assert [case["id"] for case in report["cases"] if not case["ok"]] == ["zz/broken"]


@pytest.mark.parametrize("layout", ["empty-directory", "category-only"])
def test_empty_suite_is_a_usage_error(tmp_path: pathlib.Path, layout: str) -> None:
    suite = tmp_path / "suite"
    suite.mkdir()
    if layout == "category-only":
        (suite / "actor").mkdir()
    result = _run(suite)
    _assert_usage_error(result)
    assert b"no expected.json files found in the vector suite" in result.stderr


def test_exception_while_verifying_is_a_mismatch_of_that_case(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The verification phase records a defect of the implementation by case."""
    suite = _suite(tmp_path, _broken())
    original = container_module.verify_container

    def failing(path, **kwargs):
        if pathlib.Path(path).parent.name == "broken":
            raise ValueError("defect")
        return original(path, **kwargs)

    monkeypatch.setattr(container_module, "verify_container", failing)
    report = vectors_runner.run_vectors(suite)
    assert report["verdict"] == "invalid"
    failed = [case for case in report["cases"] if not case["ok"]]
    assert [case["id"] for case in failed] == ["zz/broken"]
    assert failed[0]["mismatches"] == ["case error: defect"]
