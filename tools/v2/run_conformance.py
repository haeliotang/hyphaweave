#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Run a ``weave-record/2`` verifier command over ``vectors-v2/`` as a black box.

    python tools/v2/run_conformance.py --verifier "hyphaweave-verify"
    python tools/v2/run_conformance.py --verifier "hyphaweave-verify" \\
        --against "path/to/hyphaweave-verify-rs"

For every case of ``vectors-v2/index.json`` the command gets the arguments of
section 11.1 of the specification (target, input, ``--policy``, ``--context``).
The case passes when

- the exit code is the one of ``case.json``;
- standard output has exactly the octets of ``expected.json``; for a usage error
  (exit code 2) it is empty and standard error is not;
- standard error shows no Python traceback and no Rust panic, and the process
  ended before the time limit without a signal.

With ``--against`` the second command must pass as well, and the exit codes and
report octets of the two commands are compared with each other directly, so that
a difference is shown even where both differ from the vector. No octet is
normalised. The comparison works on every case, also with ``--compare-only``,
which leaves out the comparison with ``expected.json``.

The case list is closed: every directory with a ``case.json`` is in the index and
the other way round, and a run without cases fails. Nothing imports a verifier.

Exit status: 0 = all cases pass, 1 = a difference, 2 = usage or environment error.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "vectors-v2"
#: Directories of vectors-v2/ that hold no verifier cases.
OTHER_DIRS = frozenset({"external"})
CASE_MEMBERS = frozenset(
    {"attacks", "category", "context", "description", "exit_code", "id", "input", "policy", "target",
     "verdict"}
)
CRASH_MARKERS = (b"Traceback (most recent call last)", b"panicked at", b"stack overflow",
                 b"RUST_BACKTRACE")


class GateError(Exception):
    """The gate itself cannot run (exit status 2)."""


@dataclass(frozen=True)
class Case:
    id: str
    directory: Path
    target: str
    input: str
    policy: str
    context: str | None
    exit_code: int
    report: bytes | None

    def arguments(self) -> list[str]:
        result = [self.target, str(self.directory / self.input),
                  "--policy", str(self.directory / self.policy)]
        if self.context is not None:
            result += ["--context", str(self.directory / self.context)]
        return result


@dataclass(frozen=True)
class Outcome:
    exit_code: int | None  # None: the time limit was reached
    stdout: bytes
    stderr: bytes


# --------------------------------------------------------------------------- #
# Cases
# --------------------------------------------------------------------------- #


def _inside(directory: Path, name: Any, what: str) -> str:
    if not isinstance(name, str) or not name or Path(name).is_absolute() or ".." in Path(name).parts:
        raise GateError(f"{directory.name}: {what} is not a relative path: {name!r}")
    if not os.path.lexists(directory / name):
        raise GateError(f"{directory.name}: {what} does not exist: {name!r}")
    return name


def load_case(vectors: Path, case_id: str) -> Case:
    directory = vectors / case_id
    data = json.loads((directory / "case.json").read_text(encoding="utf-8"))
    if set(data) - {"heavy"} != CASE_MEMBERS:
        raise GateError(f"{case_id}: case.json has other members than expected")
    if data["id"] != case_id or data["category"] != case_id.split("/")[0]:
        raise GateError(f"{case_id}: id or category does not match the directory")
    if data["target"] not in ("record", "container") or data["exit_code"] not in (0, 1, 2):
        raise GateError(f"{case_id}: bad target or exit code")
    expected = directory / "expected.json"
    if (data["exit_code"] == 2) == expected.exists():
        raise GateError(f"{case_id}: expected.json must exist exactly when a report is expected")
    report = expected.read_bytes() if expected.exists() else None
    if report is not None:
        verdict = json.loads(report)["verdict"]
        if verdict != data["verdict"]:
            raise GateError(f"{case_id}: case.json and expected.json state different verdicts")
        if data["exit_code"] != (0 if verdict in ("valid", "erased") else 1):
            raise GateError(f"{case_id}: the exit code does not fit the verdict")
    return Case(
        case_id, directory, data["target"], _inside(directory, data["input"], "input"),
        _inside(directory, data["policy"], "policy"),
        None if data["context"] is None else _inside(directory, data["context"], "context"),
        data["exit_code"], report,
    )


def load_cases(vectors: Path) -> list[Case]:
    try:
        index = json.loads((vectors / "index.json").read_text(encoding="utf-8"))["cases"]
        listed = [entry["id"] for entry in index]
        present = {
            path.parent.relative_to(vectors).as_posix()
            for path in vectors.rglob("case.json")
            if path.relative_to(vectors).parts[0] not in OTHER_DIRS
        }
        if len(set(listed)) != len(listed):
            raise GateError("index.json lists a case twice")
        if set(listed) != present:
            odd = sorted(set(listed) ^ present)
            raise GateError(f"index.json and the directories differ: {', '.join(odd[:10])}")
        if not listed:
            raise GateError("there are no cases")
        return [load_case(vectors, case_id) for case_id in listed]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise GateError(f"the vectors cannot be read: {type(exc).__name__}: {exc}") from exc


# --------------------------------------------------------------------------- #
# Running and judging
# --------------------------------------------------------------------------- #


def parse_command(text: str) -> list[str]:
    command = shlex.split(text)
    found = shutil.which(command[0]) if command else None
    if found is None:
        raise GateError(f"the verifier command cannot be found: {text!r}")
    # The working directory is the repository root, so a relative path is made absolute.
    return [os.path.abspath(found), *command[1:]]


def run(command: list[str], case: Case, timeout: float) -> Outcome:
    # A verifier must not need the environment; the v1 test hook in particular is not passed on.
    environment = {k: v for k, v in os.environ.items() if not k.startswith("WEAVE_")}
    try:
        done = subprocess.run([*command, *case.arguments()], capture_output=True, timeout=timeout,
                              cwd=ROOT, env=environment, stdin=subprocess.DEVNULL, check=False)
    except subprocess.TimeoutExpired as exc:
        return Outcome(None, exc.stdout or b"", exc.stderr or b"")
    except OSError as exc:
        raise GateError(f"the verifier command cannot be run: {exc}") from exc
    return Outcome(done.returncode, done.stdout, done.stderr)


def first_difference(left: bytes, right: bytes) -> str:
    """Where two reports differ: by member if both parse, otherwise by octet."""
    def walk(a: Any, b: Any, path: str) -> str | None:
        if type(a) is not type(b):
            return f"{path}: {str(a)[:80]!r} / {str(b)[:80]!r}"
        if isinstance(a, dict):
            for key in sorted(set(a) | set(b)):
                if key not in a or key not in b:
                    return f"{path}.{key}: only in the {'second' if key not in a else 'first'}"
                found = walk(a[key], b[key], f"{path}.{key}")
                if found:
                    return found
            return None
        if isinstance(a, list):
            for index, (x, y) in enumerate(zip(a, b)):
                found = walk(x, y, f"{path}[{index}]")
                if found:
                    return found
            return None if len(a) == len(b) else f"{path}: {len(a)} / {len(b)} entries"
        return None if a == b else f"{path}: {str(a)[:80]!r} / {str(b)[:80]!r}"

    try:
        found = walk(json.loads(left), json.loads(right), "$")
    except (ValueError, RecursionError):
        found = None
    if found:
        return found
    at = next((i for i, (x, y) in enumerate(zip(left, right)) if x != y),
              min(len(left), len(right)))
    return (f"octet {at} of {len(left)} / {len(right)}: "
            f"{left[at:at + 40]!r} / {right[at:at + 40]!r}")


def judge_process(outcome: Outcome) -> list[str]:
    """What no run may do, whatever the case is."""
    if outcome.exit_code is None:
        return ["time limit reached"]
    problems = []
    if outcome.exit_code not in (0, 1, 2):
        problems.append(f"exit code {outcome.exit_code} is not 0, 1 or 2")
    if any(marker in outcome.stderr for marker in CRASH_MARKERS):
        problems.append("standard error shows a crash")
    if outcome.exit_code == 2 and (outcome.stdout or not outcome.stderr.strip()):
        problems.append("a usage error must write a message to standard error only")
    return problems


def judge_expected(case: Case, outcome: Outcome) -> list[str]:
    problems = []
    if outcome.exit_code is not None and outcome.exit_code != case.exit_code:
        problems.append(f"exit code {outcome.exit_code}, expected {case.exit_code}")
    if case.report is not None and outcome.stdout != case.report:
        problems.append("report (expected / got): " + first_difference(case.report, outcome.stdout))
    return problems


def judge_pair(first: Outcome, second: Outcome) -> list[str]:
    problems = []
    if first.exit_code != second.exit_code:
        problems.append(f"the exit codes differ: {first.exit_code} / {second.exit_code}")
    if first.stdout != second.stdout:
        problems.append("the reports differ (first / second): "
                        + first_difference(first.stdout, second.stdout))
    return problems


def check_case(case: Case, commands: list[list[str]], timeout: float, compare_only: bool) -> list[str]:
    outcomes = [run(command, case, timeout) for command in commands]
    problems = []
    for name, outcome in zip(("first", "second"), outcomes):
        found = judge_process(outcome)
        if not compare_only:
            found += judge_expected(case, outcome)
        problems += [f"{name + ': ' if len(commands) > 1 else ''}{text}" for text in found]
    if len(outcomes) == 2:
        problems += judge_pair(*outcomes)
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Conformance runner for vectors-v2/.")
    parser.add_argument("--verifier", required=True, metavar="COMMAND",
                        help="verifier command line without the target, split like a shell does")
    parser.add_argument("--against", metavar="COMMAND", help="second verifier to compare with")
    parser.add_argument("--compare-only", action="store_true",
                        help="only compare the two commands, not with expected.json")
    parser.add_argument("--vectors", type=Path, default=VECTORS)
    parser.add_argument("--only", default="", help="cases whose id contains this text")
    parser.add_argument("--skip-heavy", action="store_true",
                        help="leave out cases marked heavy (they are counted in the output)")
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--timeout", type=float, default=300.0, help="seconds for each run")
    args = parser.parse_args(argv)
    try:
        if args.compare_only and not args.against:
            raise GateError("--compare-only needs --against")
        if args.jobs < 1 or args.timeout <= 0:
            raise GateError("--jobs and --timeout must be positive")
        commands = [parse_command(text) for text in (args.verifier, args.against) if text]
        cases = load_cases(args.vectors.resolve())
        chosen = [case for case in cases if args.only in case.id]
        heavy = 0
        if args.skip_heavy:
            light = [case for case in chosen
                     if not json.loads((case.directory / "case.json").read_text()).get("heavy")]
            heavy, chosen = len(chosen) - len(light), light
        if not chosen:
            raise GateError("no case is selected")
        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            results = list(pool.map(
                lambda case: check_case(case, commands, args.timeout, args.compare_only), chosen))
    except GateError as exc:
        print(f"[conformance] ERROR: {exc}", file=sys.stderr)
        return 2
    failed = 0
    for case, problems in zip(chosen, results):
        failed += bool(problems)
        for problem in problems:
            print(f"FAIL {case.id}: {problem}")
    skipped = len(cases) - len(chosen)
    print(f"{'FAILED' if failed else 'OK'}: {len(chosen)} cases, {failed} failed"
          + (f", {skipped} not run ({heavy} heavy)" if skipped else "")
          + (", two verifiers compared" if len(commands) == 2 else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
