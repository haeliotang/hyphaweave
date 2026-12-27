# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""The demonstrations of S-01 and S-19 and the options made for them.

``tools/security_demos.py`` builds every attack and checks that it is accepted by
default, as the specification says, and refused with the stricter option.
"""

from __future__ import annotations

import importlib.util
import json
import pathlib
import subprocess
import sys

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
TOOL = REPO_ROOT / "tools" / "security_demos.py"
VECTORS = REPO_ROOT / "vectors"
CLI = [sys.executable, "-m", "hyphaweave_verify.cli"]

pytestmark = pytest.mark.skipif(not TOOL.is_file(), reason="the demonstration tool is not present")


def _tool():
    spec = importlib.util.spec_from_file_location("security_demos", TOOL)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_demonstrations_and_options(tmp_path: pathlib.Path, capsys):
    tool = _tool()
    cases = tool.build_cases(tmp_path)
    assert len(cases) == 9 and sum(case.attack for case in cases) == 5
    assert tool.check_cases(CLI, cases) == []
    assert "S-19 retirement" in capsys.readouterr().out


def _record(arguments: list[str]) -> tuple[int, dict | None]:
    completed = subprocess.run([*CLI, *arguments], capture_output=True, check=False)
    return completed.returncode, (json.loads(completed.stdout) if completed.stdout else None)


def test_strict_revocations_changes_nothing_for_a_single_revocation():
    """One revocation has no other to be ordered against."""
    case = VECTORS / "key-lifecycle" / "keyset-revocation"
    expected = json.loads((case / "expected.json").read_text(encoding="utf-8"))
    arguments = [expected["target"], str(case / expected["input"])]
    arguments += ["--keys", str(VECTORS / "keys" / "keyset")]
    code, default = _record(arguments)
    strict_code, strict = _record([*arguments, "--strict-revocations"])
    assert default is not None and strict is not None
    assert strict.pop("strict_options") == ["strict-revocations"]
    assert (code, default) == (strict_code, strict)


def test_both_options_are_named_in_order():
    case = VECTORS / "integrity-levels" / "l2-valid"
    arguments = ["container", str(case / "container"), "--tsa-trust", str(case / "tsa.crt.pem")]
    arguments += ["--keys", str(VECTORS / "keys" / "keyset")]
    code, report = _record([*arguments, "--strict-revocations", "--no-compromise-rescue"])
    assert code == 0
    assert report["strict_options"] == ["no-compromise-rescue", "strict-revocations"]


def test_vectors_command_takes_no_strict_option(tmp_path: pathlib.Path):
    for option in ("--strict-revocations", "--no-compromise-rescue"):
        code, report = _record(["vectors", str(tmp_path), option])
        assert code == 2 and report is None
