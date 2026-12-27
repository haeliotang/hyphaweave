#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Byte constructions of ``weave-record/2`` shared by the vector tools.

Written from ``spec/weave-record-2.md``.  Nothing here imports a verifier.
"""

from __future__ import annotations

import base64
import binascii
import datetime
import hashlib
import re
import sys
from functools import lru_cache
from pathlib import Path
from typing import Any

TOOLS = Path(__file__).resolve().parents[1]
ROOT = TOOLS.parent
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import edcraft  # noqa: E402
import wcj  # noqa: E402

FORMAT = "weave-record/2"
MIX = "mldsa65-ed25519-sha512"
SLH = "slhdsa-sha2-192s"
PUBLIC_LENGTH = {MIX: 1984, SLH: 48}
SIGNATURE_LENGTH = {MIX: 3373, SLH: 16224}
QUANTUM = {MIX: "hybrid", SLH: "hash-based"}
WORK = {MIX: 1, SLH: 10}
ED_PREFIX = b"CompositeAlgorithmSignatures2025"
ED_LABEL = b"COMPSIG-MLDSA65-Ed25519-SHA512"

canon = wcj.canonicalize


def sha384(data: bytes) -> str:
    return "sha384:" + hashlib.sha384(data).hexdigest()


def digest(purpose: str, data: bytes) -> str:
    """D(purpose, x) of section 2.2."""
    prefix = "weave-policy/1\n" if purpose == "policy" else "weave-record/2/%s\n" % purpose
    return sha384(prefix.encode() + data)


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text: str) -> bytes | None:
    """Strict unpadded base64url, or None."""
    if not re.fullmatch(r"[A-Za-z0-9_-]*", text) or len(text) % 4 == 1:
        return None
    try:
        data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except binascii.Error:
        return None
    return data if b64(data) == text else None


def key_id(suite: str, public: bytes) -> str:
    return suite + ":" + hashlib.sha384(
        b"weave-record/2/key-id\n" + suite.encode() + b"\n" + public
    ).hexdigest()


def record_digest(record: dict[str, Any]) -> str:
    return digest("record", canon({k: v for k, v in record.items() if k != "sigs"}))


def strip_lf(data: bytes) -> bytes:
    return data[:-1] if data.endswith(b"\n") else data


def message(purpose: str, identity: str, event: str | None, key: str, target: str) -> bytes:
    """M of section 3.2."""
    suite = key.split(":")[0]
    return "\n".join(
        ["weave-record/2/signature", purpose, suite, identity, event or "-", key, target]
    ).encode()


def representative(msg: bytes) -> bytes:
    """M' of section 3.3."""
    return ED_PREFIX + ED_LABEL + b"\0" + hashlib.sha512(msg).digest()


@lru_cache(maxsize=None)
def signature_error(suite: str, public: bytes, msg: bytes, value: bytes) -> str | None:
    """The cryptographic checks of section 3.5, in order."""
    from Crypto.PublicKey import MLDSA, SLHDSA
    from Crypto.Signature import mldsa, slhdsa

    try:
        if suite == SLH:
            key = SLHDSA.construct(param_set=SLHDSA.ParamSet.SLH_DSA_SHA2_192s, pk=public)
            slhdsa.new(key, context=b"weave-record/2").verify(msg, value)
            return None
        rep = representative(msg)
        pq = MLDSA.construct(param_set=MLDSA.ParamSet.ML_DSA_65, pk=public[:1952])
        mldsa.new(pq, context=ED_LABEL).verify(rep, value[:3309])
    except ValueError:
        return "E_SIG_SLHDSA" if suite == SLH else "E_SIG_MLDSA"
    if edcraft.verify_structural(public[1952:], rep, value[3309:]) is not None:
        return "E_SIG_ED25519"
    return None


def manifest_digest(manifest_file: bytes) -> str:
    return digest("manifest", strip_lf(manifest_file))


def imprint(files: dict[str, bytes], signatures: list[Any], receipts: list[bytes], algorithm: str) -> bytes:
    """The message imprint of section 9.2 for the next receipt.

    ``files`` holds ``manifest.json`` and, for sha512, every file of the container.
    """
    hasher = getattr(hashlib, algorithm)

    def h(data: bytes) -> str:
        return hasher(b"weave-record/2/file\n" + data).hexdigest()

    listing = None
    if algorithm == "sha512":
        listing = [
            {"digest": h(files[path]), "path": path}
            for path in sorted(files, key=lambda p: p.encode())
            if not path.startswith("signatures/")
        ]
    evidence = {
        "files": listing,
        "hash": algorithm,
        "manifest": h(files["manifest.json"]),
        "receipts": [h(data) for data in receipts],
        "signatures": signatures,
    }
    return hasher(b"weave-record/2/evidence\n" + canon(evidence)).digest()


EPOCH = datetime.datetime(1970, 1, 1)


def ts_to_ms(ts: str) -> int:
    # The library has no year 0000.  The calendar repeats after 400 years of 146,097 days.
    shift = 5 if ts.startswith("0000") else 0
    moment = datetime.datetime.strptime("2000" + ts[4:] if shift else ts, "%Y-%m-%dT%H:%M:%S.%fZ")
    delta = moment - EPOCH - datetime.timedelta(days=shift * 146_097)
    return delta.days * 86_400_000 + delta.seconds * 1000 + delta.microseconds // 1000


def ms_to_ts(ms: int) -> str | None:
    """The TS of an instant, or None after the year 9999."""
    try:
        moment = EPOCH + datetime.timedelta(milliseconds=ms)
    except OverflowError:
        return None
    return "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ" % (
        *moment.timetuple()[:6],
        moment.microsecond // 1000,
    )


def registry() -> dict[str, str]:
    """All codes of ``spec/error-codes-2.md``: errors with their verdict, others with ''."""
    out: dict[str, str] = {}
    words = {"inv": "invalid", "unv": "unverifiable"}
    for line in (ROOT / "spec" / "error-codes-2.md").read_text().splitlines():
        found = re.match(r"\| `([ENL]_[A-Z0-9_]+)` \| ([^|]+) \|", line)
        if found:
            code = found.group(1)
            if code in out:
                raise SystemExit("registry lists a code twice: " + code)
            out[code] = words[found.group(2).strip()] if code[0] == "E" else ""
    return out
