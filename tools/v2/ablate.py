#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Do the version 2 vectors and tests notice when one check is removed?

    python tools/v2/ablate.py --work-dir <scratch dir>                 # both verifiers
    python tools/v2/ablate.py --work-dir <scratch dir> --only py:      # Python only
    python tools/v2/ablate.py --work-dir <scratch dir> --only rs:chain # by name

The catalogue is ``ablate_catalogue.py``. Each entry removes or weakens one check
in a temporary copy of a verifier; the working tree is only read. For each entry

1. ``vectors-v2/`` is run until a case fails (exit code and exact report octets,
   judged by the functions of ``run_conformance.py``);
2. if no case fails, the version 2 tests of that verifier are run.

Outcome of an entry: ``vectors`` (a vector notices), ``tests`` (only a test of this
verifier notices: another implementation with the same defect would pass the
vectors), ``SURVIVED`` (nothing notices) or ``equivalent`` (the catalogue gives the
reason why no input can show a difference; these entries still run).
With ``--vectors-only`` step 2 is left out and ``NO VECTOR`` stands for the second
and third. ``NOT RUN`` is an entry that the time limit (``--minutes``) left out.

Python copies run the cases in one process each. The three post-quantum and
Ed25519 library calls are memoised by all of their arguments, so an ablation that
changes an argument is still verified for real. Rust is compiled once: every
entry is a branch that the environment variable ``ABLATE_CHECK`` selects, and the
build without a selection must pass everything first.

Exit status: 0 = every entry was noticed or is equivalent, 1 = an entry survived or
was not run, 2 = usage or environment error (a stale catalogue included).
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import pickle
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import run_conformance as conformance
from ablate_catalogue import PYTHON, RUST, Ablation

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / "verifiers/python/hyphaweave_verify"
#: Every test of the verifier; ``test_security_gates.py`` tests the tools instead.
PYTHON_TESTS = sorted(path for path in (ROOT / "verifiers/python/tests").glob("test_*.py")
                      if path.name != "test_security_gates.py")
RUST_WORKSPACE = ROOT / "verifiers/rust"
#: The unit tests of the library and these test programs.
RUST_TESTS = ("hyphaweave_verify", "inherited", "v2_records", "v2_identity", "v2_containers")
#: Slow in Python; run only for the entries that name it.
HEAVY = "container/work-limit"

#: The categories that are most likely to notice come first; every case still counts.
FIRST = {
    "engine": ("grant", "consent", "erasure", "signature", "seal", "labels", "reference"),
    "world": ("grant", "consent", "erasure", "signature", "seal", "labels", "reference"),
    "identity": ("identity",),
    "records": ("envelope", "identity", "signature"),
    "record": ("envelope", "identity", "signature"),
    "policy": ("policy", "usage"),
    "container": ("container",),
    "zipread": ("container",),
    "zip": ("container",),
    "layout": ("container",),
    "deflate": ("container",),
    "manifest": ("container",),
    "report": ("erasure", "container"),
    "evidence": ("evidence",),
    "receipts": ("evidence",),
    "receipt": ("evidence",),
    "suites": ("signature",),
    "cli": ("usage", "policy"),
}

RUST_SWITCH = """
/// Written by tools/v2/ablate.py: whether the check with this number is off.
#[must_use]
pub fn ablated(number: u32) -> bool {
    static SELECTED: std::sync::OnceLock<Option<u32>> = std::sync::OnceLock::new();
    *SELECTED.get_or_init(|| {
        std::env::var("ABLATE_CHECK").ok().and_then(|text| text.parse().ok())
    }) == Some(number)
}
"""


class AblationError(Exception):
    """The run itself failed (exit status 2)."""


def edited(text: str, entry: Ablation, switch: str = "false") -> str:
    found = text.count(entry.old)
    if found != 1:
        raise AblationError(f"{entry.name}: the text occurs {found} times; update the catalogue")
    return text.replace(entry.old, entry.new.replace("OFF", switch))


def ordered_cases(file: str) -> list[conformance.Case]:
    first = FIRST.get(Path(file).stem, ())
    return sorted(conformance.load_cases(conformance.VECTORS),
                  key=lambda case: case.id.split("/")[0] not in first)


# --------------------------------------------------------------------------- #
# Python
# --------------------------------------------------------------------------- #


def _memoise(cache: dict[bytes, bool]) -> None:
    """Replace the slow library calls of ``suites`` by memoised ones."""
    from hyphaweave_verify.v2 import suites

    def remember(call, *arguments) -> bool:
        state = hashlib.sha256()
        for item in arguments:
            state.update(b"%d:" % len(item) + item)
        key = state.digest()
        if key not in cache:
            cache[key] = call()
        return cache[key]

    def accepts(call) -> bool:
        try:
            call()
        except Exception:  # noqa: BLE001 - every refusal is a failed verification
            return False
        return True

    def demand(result: bool) -> None:
        if not result:
            raise ValueError("the signature does not verify")

    mldsa, ed25519 = suites._verify_mldsa65, suites.ed25519
    slh_key, slh = suites.SLHDSA, suites.slhdsa

    def slh_new(key, context):
        def verify(message: bytes, signature: bytes) -> None:
            def call() -> None:
                real = slh_key.construct(param_set=slh_key.SLH_DSA_SHA2_192s, pk=key)
                slh.new(real, context=context).verify(message, signature)

            demand(remember(lambda: accepts(call), b"slh", key, context, message, signature))

        return SimpleNamespace(verify=verify)

    suites._verify_mldsa65 = lambda key, message, signature, context: remember(
        lambda: mldsa(key, message, signature, context), b"mldsa", key, message, signature, context
    )
    suites.ed25519 = SimpleNamespace(
        verify_signature=lambda key, message, signature: demand(
            remember(
                lambda: accepts(lambda: ed25519.verify_signature(key, message, signature)),
                b"ed25519", key, message, signature,
            )
        )
    )
    suites.SLHDSA = SimpleNamespace(
        SLH_DSA_SHA2_192s=slh_key.SLH_DSA_SHA2_192s, construct=lambda param_set, pk: pk
    )
    suites.slhdsa = SimpleNamespace(new=slh_new)


class _Stream(io.StringIO):
    def __init__(self) -> None:
        super().__init__()
        self.buffer = io.BytesIO()


def python_worker(package_parent: Path, cache_path: Path, file: str, heavy: bool, every: bool) -> int:
    """Run the vectors with one copy; print the failing cases as JSON."""
    sys.path.insert(0, str(package_parent))
    import hyphaweave_verify
    from hyphaweave_verify import cli

    if package_parent not in Path(hyphaweave_verify.__file__).resolve().parents:
        raise AblationError("the copy was not imported")
    known = pickle.loads(cache_path.read_bytes()) if cache_path.exists() else {}
    before = len(known)
    _memoise(known)
    os.chdir(ROOT)
    failed = []
    for case in ordered_cases(file):
        if case.id == HEAVY and not heavy:
            continue
        out, err = _Stream(), _Stream()
        saved, sys.stdout, sys.stderr = (sys.stdout, sys.stderr), out, err
        try:
            code = cli.main(case.arguments())
        except BaseException as error:  # noqa: BLE001 - an escape is a failure of the case
            code, err = 99, io.StringIO(type(error).__name__)
        finally:
            sys.stdout, sys.stderr = saved
        outcome = conformance.Outcome(
            code, out.buffer.getvalue() + out.getvalue().encode(), err.getvalue().encode()
        )
        problems = conformance.judge_process(outcome) + conformance.judge_expected(case, outcome)
        if problems:
            failed.append((case.id, problems[0]))
            if not every:
                break
    if len(known) > before and not cache_path.exists():
        cache_path.write_bytes(pickle.dumps(known))
    print(json.dumps(failed))
    return 0


def copy_python(target: Path, entry: Ablation | None) -> None:
    shutil.rmtree(target, ignore_errors=True)
    shutil.copytree(PACKAGE, target / PACKAGE.name, ignore=shutil.ignore_patterns("__pycache__"))
    if entry is not None:
        path = target / PACKAGE.name / "v2" / entry.file
        path.write_text(edited(path.read_text(encoding="utf-8"), entry), encoding="utf-8")


def python_vectors(target: Path, cache: Path, file: str, heavy: bool, every: bool, timeout: float):
    command = [sys.executable, "-B", str(Path(__file__).resolve()), "--worker", str(target), str(cache),
               file]
    command += ["--heavy"] * heavy + ["--every"] * every
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return [("(run)", "time limit reached")]
    if done.returncode:
        # For example an ablation that cannot even be imported: noticed, but useless.
        raise AblationError(f"{target.name}: the worker failed:\n{done.stderr[-2000:]}")
    return json.loads(done.stdout.splitlines()[-1])


def python_tests(target: Path, timeout: float) -> str | None:
    """The first failing test, or ``None``."""
    boot = (
        "import sys; sys.path.insert(0, sys.argv[1]); import hyphaweave_verify as h; "
        "assert h.__file__.startswith(sys.argv[1]); import pytest; "
        "sys.exit(pytest.main(sys.argv[2:]))"
    )
    command = [sys.executable, "-B", "-c", boot, str(target), "-xq", "-p", "no:cacheprovider",
               "--basetemp", str(target / "tmp"), *map(str, PYTHON_TESTS)]
    environment = {**os.environ, "PYTHONPATH": str(target)}
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=timeout,
                              cwd=target, env=environment, check=False)
    except subprocess.TimeoutExpired:
        return "time limit reached"
    if done.returncode == 0:
        return None
    if done.returncode != 1:
        raise AblationError(f"{target.name}: pytest ended with {done.returncode}:\n{done.stdout[-2000:]}")
    lines = [line for line in done.stdout.splitlines() if line.startswith(("FAILED", "ERROR"))]
    return lines[0].split(" - ")[0] if lines else "a test failed"


def run_python(entry: Ablation, work: Path, every: bool, vectors_only: bool) -> tuple[str, str]:
    target = work / "py" / entry.name
    copy_python(target, entry)
    try:
        failed = python_vectors(target, work / "signatures.pickle", entry.file, entry.heavy,
                                every, 900)
        if failed:
            return "vectors", f"{len(failed)}: " * every + f"{failed[0][0]}: {failed[0][1]}"
        if vectors_only:
            return "NO VECTOR", ""
        test = python_tests(target, 1200)
        return ("tests", test) if test else ("SURVIVED", "")
    finally:
        shutil.rmtree(target, ignore_errors=True)


def prepare_python(work: Path) -> None:
    """The unchanged verifier passes everything that is used as a detector."""
    target = work / "py" / "unchanged"
    copy_python(target, None)
    failed = python_vectors(target, work / "signatures.pickle", "", False, True, 3000)
    if failed:
        raise AblationError(f"the unchanged Python verifier fails {failed[:3]}")
    test = python_tests(target, 1800)
    if test:
        raise AblationError(f"the unchanged Python verifier fails {test}")


# --------------------------------------------------------------------------- #
# Rust
# --------------------------------------------------------------------------- #


def prepare_rust(entries: list[Ablation], work: Path, jobs: int) -> tuple[Path, list[Path]]:
    """One build of a copy with every ablation as a branch; ``(verifier, test programs)``."""
    copy = work / "rs"
    workspace = copy / "verifiers/rust"
    shutil.rmtree(copy, ignore_errors=True)
    shutil.copytree(RUST_WORKSPACE, workspace, ignore=shutil.ignore_patterns("target"))
    for name in ("archive", "vectors-v2", "spec", "schemas"):  # read by tests
        (copy / name).symlink_to(ROOT / name)
    sources = workspace / "hyphaweave-verify/src"
    for number, entry in enumerate(RUST, 1):
        path = sources / "v2" / entry.file
        text = edited(path.read_text(encoding="utf-8"), entry, f"crate::ablated({number})")
        path.write_text(text, encoding="utf-8")
    with (sources / "lib.rs").open("a", encoding="utf-8") as handle:
        handle.write(RUST_SWITCH)
    environment = {**os.environ, "CARGO_TARGET_DIR": str(work / "target"), "CARGO_INCREMENTAL": "0"}
    base = ["cargo", "--locked", "--release", "--jobs", str(jobs)]
    build = [base[0], "build", *base[1:], "--package", "hyphaweave-verify-rs"]
    tests = [base[0], "test", *base[1:], "--no-run", "--message-format", "json",
             "--package", "hyphaweave-verify"]
    for name in RUST_TESTS:
        tests += ["--lib"] if name == RUST_TESTS[0] else ["--test", name]
    programs = []
    for command in (build, tests):
        done = subprocess.run(command, cwd=workspace, env=environment, capture_output=True,
                              text=True, check=False)
        if done.returncode:
            raise AblationError("cargo failed:\n" + done.stderr[-6000:])
        for line in done.stdout.splitlines():
            message = json.loads(line) if line.startswith("{") else {}
            if message.get("executable") and message["target"]["name"] in RUST_TESTS:
                programs.append(Path(message["executable"]))
    if len(programs) != len(RUST_TESTS):
        raise AblationError(f"expected {len(RUST_TESTS)} test programs, found {programs}")
    verifier = work / "target/release/hyphaweave-verify-rs"
    outcome = judge_rust(0, "", verifier, programs, True)
    if outcome[0] != "SURVIVED":
        raise AblationError(f"the Rust build without an ablation fails: {outcome}")
    return verifier, programs


def judge_rust(number: int, file: str, verifier: Path, programs: list[Path], every: bool,
               vectors_only: bool = False) -> tuple[str, str]:
    command = ["/usr/bin/env", f"ABLATE_CHECK={number}", str(verifier)]
    failed = []
    for case in ordered_cases(file):
        problems = conformance.check_case(case, [command], 120, False)
        if problems:
            failed.append((case.id, problems[0]))
            if not every:
                break
    if failed:
        return "vectors", f"{len(failed)}: " * every + f"{failed[0][0]}: {failed[0][1]}"
    if vectors_only:
        return "NO VECTOR", ""
    environment = {**os.environ, "ABLATE_CHECK": str(number)}
    for program in programs:
        try:
            done = subprocess.run([str(program), "--test-threads", "2"], capture_output=True,
                                  text=True, timeout=1200, env=environment, check=False)
        except subprocess.TimeoutExpired:
            return "tests", f"{program.name}: time limit reached"
        if done.returncode:
            names = [line.split()[1] for line in done.stdout.splitlines()
                     if line.startswith("test ") and line.endswith("FAILED")]
            return "tests", f"{program.name.rsplit('-', 1)[0]}: {', '.join(names[:3]) or 'crash'}"
    return "SURVIVED", ""


# --------------------------------------------------------------------------- #


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Single-check removals for the version 2 verifiers.")
    parser.add_argument("--work-dir", type=Path, help="scratch directory for copies and builds")
    parser.add_argument("--only", action="append", default=[], metavar="TEXT",
                        help="entries whose name (py:... or rs:...) contains this text; repeatable")
    parser.add_argument("--jobs", type=int, default=3)
    parser.add_argument("--minutes", type=float, default=40.0,
                        help="start no further entry after this time")
    parser.add_argument("--all-cases", action="store_true",
                        help="do not stop an entry at the first failing case; count them")
    parser.add_argument("--vectors-only", action="store_true",
                        help="do not run the tests of an entry that no vector notices")
    parser.add_argument("--trust-unchanged", action="store_true",
                        help="skip the Python control run (it passed before with this work dir)")
    parser.add_argument("--list", action="store_true", help="print the catalogue and check that it applies")
    parser.add_argument("--worker", nargs=3, help=argparse.SUPPRESS)
    parser.add_argument("--heavy", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--every", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.worker:
        return python_worker(Path(args.worker[0]).resolve(), Path(args.worker[1]), args.worker[2], args.heavy, args.every)
    try:
        names = [entry.name for entry in PYTHON + RUST]
        if len(set(names)) != len(names):
            raise AblationError("two entries have the same name")
        for entry in PYTHON:
            text = edited((PACKAGE / "v2" / entry.file).read_text(encoding="utf-8"), entry)
            try:
                compile(text, entry.file, "exec")
            except SyntaxError as error:
                raise AblationError(f"{entry.name}: the edited module is no Python: {error}") from error
        for entry in RUST:
            path = RUST_WORKSPACE / "hyphaweave-verify/src/v2" / entry.file
            edited(path.read_text(encoding="utf-8"), entry)
        chosen = [e for e in PYTHON + RUST if not args.only or any(t in e.name for t in args.only)]
        if args.list:
            for entry in chosen:
                print(f"{entry.name:<48} {entry.about}")
            print(f"{len(PYTHON)} Python, {len(RUST)} Rust")
            return 0
        if args.work_dir is None or not chosen or args.jobs < 1:
            raise AblationError("--work-dir and at least one entry are needed")
        work = args.work_dir.resolve()
        if work == ROOT or work in ROOT.parents:
            raise AblationError("--work-dir must not be the repository or above it")
        work.mkdir(parents=True, exist_ok=True)
        python = [entry for entry in chosen if entry.name.startswith("py:")]
        rust = [entry for entry in chosen if entry.name.startswith("rs:")]
        started = time.monotonic()
        if python and not args.trust_unchanged:
            prepare_python(work)
        built = prepare_rust(rust, work, args.jobs) if rust else None

        def one(entry: Ablation) -> tuple[Ablation, str, str]:
            if time.monotonic() - started > args.minutes * 60:
                return entry, "NOT RUN", "time budget"
            if entry in python:
                outcome, detail = run_python(entry, work, args.all_cases, args.vectors_only)
            else:
                outcome, detail = judge_rust(RUST.index(entry) + 1, entry.file, *built, args.all_cases,
                                             args.vectors_only)
            if entry.equivalent:
                if outcome not in ("SURVIVED", "NO VECTOR"):
                    raise AblationError(f"{entry.name} is not equivalent: {detail}")
                outcome, detail = "equivalent", entry.equivalent
            print(f"{outcome:<10} {entry.name:<48} {detail[:170]}", flush=True)
            return entry, outcome, detail

        with ThreadPoolExecutor(args.jobs) as pool:
            results = list(pool.map(one, chosen))
    except (AblationError, conformance.GateError, OSError) as error:
        print(f"[ablate] ERROR: {error}", file=sys.stderr)
        return 2
    counts: dict[str, int] = {}
    for entry, outcome, _detail in results:
        counts[outcome] = counts.get(outcome, 0) + 1
        if outcome in ("SURVIVED", "NO VECTOR", "tests", "NOT RUN"):
            print(f"== {outcome}: {entry.name}: {entry.about}")
    print(f"{len(results)} entries: " + ", ".join(f"{n} {name}" for name, n in sorted(counts.items())))
    return 1 if {"SURVIVED", "NO VECTOR", "NOT RUN"} & set(counts) else 0


if __name__ == "__main__":
    sys.exit(main())
