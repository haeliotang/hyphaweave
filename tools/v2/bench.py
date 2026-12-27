#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Measure the cost of the ``weave-record/2`` suites and of both verifiers.

    python tools/v2/bench.py --verifier hyphaweave-verify \\
        --against verifiers/rust/target/release/hyphaweave-verify-rs --out result.json

This is a measurement, not a gate: it has no threshold, and its numbers are only
valid for the machine and the load it records.  Keys are made and signatures are
computed by the pinned Python libraries, because this repository has no signer;
verification is measured in the libraries and, as whole processes, in the two
verifiers.  Peak memory is the maximum resident set size of the child process.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from importlib.metadata import version
from pathlib import Path
from typing import Any, Callable

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]

import build  # noqa: E402
from common import ED_LABEL, MIX, SLH, canon, representative  # noqa: E402

from Crypto.PublicKey import SLHDSA  # noqa: E402
from Crypto.Signature import slhdsa  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey  # noqa: E402

ROOT = HERE.parents[1]
MESSAGE = b"m" * 456  # the length of a real signed message (Appendix A)


def spread(values: list[float]) -> dict[str, Any]:
    values = sorted(values)
    return {
        "median_ms": round(statistics.median(values) * 1000, 4),
        "min_ms": round(values[0] * 1000, 4),
        "p95_ms": round(values[min(len(values) - 1, int(len(values) * 0.95))] * 1000, 4),
        "runs": len(values),
    }


def timed(call: Callable[[], Any], runs: int) -> dict[str, Any]:
    call()  # not counted: first-use initialisation
    out = []
    for _ in range(runs):
        start = time.perf_counter()
        call()
        out.append(time.perf_counter() - start)
    return spread(out)


def primitives(runs: int, slow_runs: int) -> dict[str, Any]:
    ed, pq = Ed25519PrivateKey.generate(), MLDSA65PrivateKey.generate()
    slh = SLHDSA.generate(param_set=SLHDSA.ParamSet.SLH_DSA_SHA2_192s)
    rep, context = representative(MESSAGE), b"weave-record/2"
    ed_sig, pq_sig = ed.sign(MESSAGE), pq.sign(rep, ED_LABEL)
    ed_rep = ed.sign(rep)
    slh_sig = slhdsa.new(slh, context=context).sign(MESSAGE)
    ed_pub, pq_pub = ed.public_key(), pq.public_key()

    def composite_keys() -> None:
        Ed25519PrivateKey.generate().public_key()
        MLDSA65PrivateKey.generate().public_key()

    def composite_sign() -> None:
        value = representative(MESSAGE)
        pq.sign(value, ED_LABEL)
        ed.sign(value)

    def composite_verify() -> None:
        value = representative(MESSAGE)
        pq_pub.verify(pq_sig, value, ED_LABEL)
        ed_pub.verify(ed_rep, value)

    ed_raw, pq_raw = ed_pub.public_bytes_raw(), pq_pub.public_bytes_raw()
    return {
        "ed25519 (weave-record/1)": {
            "public_key_bytes": len(ed_raw), "signature_bytes": len(ed_sig),
            "keygen": timed(lambda: Ed25519PrivateKey.generate().public_key(), runs),
            "sign": timed(lambda: ed.sign(MESSAGE), runs),
            "verify": timed(lambda: ed_pub.verify(ed_sig, MESSAGE), runs),
        },
        MIX: {
            "public_key_bytes": len(ed_raw) + len(pq_raw), "signature_bytes": len(pq_sig) + len(ed_rep),
            "keygen": timed(composite_keys, runs),
            "sign": timed(composite_sign, runs),
            "verify": timed(composite_verify, runs),
        },
        SLH: {
            "public_key_bytes": len(slh.pk), "signature_bytes": len(slh_sig),
            "keygen": timed(
                lambda: SLHDSA.generate(param_set=SLHDSA.ParamSet.SLH_DSA_SHA2_192s), slow_runs),
            "sign": timed(lambda: slhdsa.new(slh, context=context).sign(MESSAGE), slow_runs),
            "verify": timed(lambda: slhdsa.new(slh, context=context).verify(MESSAGE, slh_sig), slow_runs),
        },
    }


def run(command: list[str]) -> tuple[float, float, int]:
    """Wall seconds, CPU seconds and peak resident bytes of one process that must exit 0."""
    start = time.perf_counter()
    child = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    error = child.stderr.read()
    _, status, usage = os.wait4(child.pid, 0)
    wall = time.perf_counter() - start
    child.returncode = os.waitstatus_to_exitcode(status)
    if child.returncode != 0:
        raise SystemExit("%s: exit %d %s" % (command, child.returncode, error.decode()))
    peak = usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024)
    return wall, usage.ru_utime + usage.ru_stime, peak


def process(command: list[str], runs: int) -> dict[str, Any]:
    run(command)
    results = [run(command) for _ in range(runs)]
    return spread([r[0] for r in results]) | {
        "cpu_median_ms": round(statistics.median(r[1] for r in results) * 1000, 2),
        "peak_rss_mib": round(max(r[2] for r in results) / 2**20, 1),
    }


def write(directory: Path, files: dict[str, bytes]) -> int:
    for name, data in files.items():
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return sum(map(len, files.values()))


def containers(work: Path, counts: list[int]) -> list[dict[str, Any]]:
    who = build.inception("bench", purposes="control manifest record")
    policy = json.loads((ROOT / "vectors-v2/json/canonical/policy.json").read_text())
    policy["anchors"] = [{"head": None, "identity": who.who, "inception": who.digest}]
    (work / "policy.json").write_bytes(canon(policy))
    out = []
    for count in counts:
        notes = [build.note(who, "note-%d" % i) for i in range(count)]
        files = build.pack([who.record, *notes], who)
        # The same container without signature values and signers of the notes.
        bare = [n | {"signers": [], "sigs": []} for n in notes]
        size = write(work / ("c%d" % count), files)
        out.append({
            "records": count + 1, "path": work / ("c%d" % count), "bytes": size,
            "note_bytes_signed": len(canon(notes[0])) if notes else None,
            "note_bytes_unsigned": len(canon(bare[0])) if notes else None,
            "identity_log_bytes": len(canon(who.record)),
        })
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--verifier", required=True)
    parser.add_argument("--against")
    parser.add_argument("--runs", type=int, default=200)
    parser.add_argument("--slow-runs", type=int, default=10)
    parser.add_argument("--process-runs", type=int, default=7)
    parser.add_argument("--records", type=int, nargs="*", default=[0, 100, 1000])
    parser.add_argument("--out", type=Path)
    options = parser.parse_args()
    result: dict[str, Any] = {
        "machine": {
            "system": platform.platform(), "processor": platform.machine(), "cpus": os.cpu_count(),
            "python": platform.python_version(), "load_average_at_start": os.getloadavg(),
            "cryptography": version("cryptography"), "pycryptodome": version("pycryptodome"),
        },
        "message_bytes": len(MESSAGE),
        "library_operations": primitives(options.runs, options.slow_runs),
        "processes": {},
    }
    with tempfile.TemporaryDirectory() as name:
        made = containers(Path(name), options.records)
        for tool in filter(None, (options.verifier, options.against)):
            rows = result["processes"][Path(tool).name] = {"--version": process([tool, "--version"], options.process_runs)}
            for item in made:
                rows["container, %d records" % item["records"]] = process(
                    [tool, "container", str(item["path"]), "--policy", str(Path(name) / "policy.json")],
                    options.process_runs)
        result["storage"] = [{k: v for k, v in item.items() if k != "path"} for item in made]
    result["machine"]["load_average_at_end"] = os.getloadavg()
    text = json.dumps(result, indent=1, sort_keys=True) + "\n"
    options.out.write_text(text) if options.out else print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
