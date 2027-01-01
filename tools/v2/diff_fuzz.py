#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Differential fuzzing of two ``weave-record/2`` verifiers.

    python tools/v2/diff_fuzz.py --verifier "hyphaweave-verify" \\
        --against "path/to/hyphaweave-verify-rs" --count 5000 --seed 1
    python tools/v2/diff_fuzz.py ... --flips 12          byte flips of positive cases
    python tools/v2/diff_fuzz.py ... --replay 1:resign:42 --save DIR

Every input starts from a case of ``vectors-v2/``. Mutant ``n`` of a class
depends only on the seed, the class and ``n``, so a finding is repeated with
``--replay SEED:CLASS:N``. Both commands run as black boxes on the same files.
A finding is

- a different exit code or different report octets;
- an exit code other than 0, 1 and 2, a signal, a traceback, a panic, a time
  limit reached, or the text "internal error", which is an escaped exception;
- a usage error with a report, or without a message;
- more memory than ``--max-memory``;
- with ``--flips``: a changed octet in the target of a positive case after which
  the exit code is still 0 (``allowed_flip`` lists the exceptions).

The classes:

======== ======================================================================
bytes    octets of one input file are changed
text     JSON syntax of one file is changed (numbers, escapes, white space, ...)
json     the structure of one JSON file is changed, nothing else is adapted
resign   a record is changed, then every digest, link, signature and manifest
         entry that depends on it is made again with the public test keys
policy   times, states, anchors and the structure of the policy are changed
context  files of ``--context`` are removed, copied, damaged or added
layout   files of a container are removed, renamed or added
receipt  the DER of a receipt is changed; its digest is listed again and, in most
         mutants, its attributes and signature are made again
stamp    new receipts with random parameters are added
zip      headers, order, extra fields, descriptors and streams of a zip
======== ======================================================================

No verifier is imported. Exit status: 0 = no finding, 1 = findings, 2 = usage.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import multiprocessing
import os
import random
import re
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Iterator

sys.path.insert(0, str(Path(__file__).resolve().parent))

import build  # noqa: E402
import tsa  # noqa: E402
from common import ROOT, b64, canon, digest, imprint, message, record_digest  # noqa: E402
from run_conformance import (  # noqa: E402
    VECTORS, GateError, Outcome, first_difference, judge_process, load_cases, parse_command,
)

HASHES = {"sha256": hashlib.sha256, "sha384": hashlib.sha384, "sha512": hashlib.sha512}
DIGEST = re.compile(r"sha384:[0-9a-f]{96}")
Files = dict[str, bytes]


class Skip(Exception):
    """This mutant cannot be built from the chosen case."""


# --------------------------------------------------------------------------- #
# Values
# --------------------------------------------------------------------------- #

TIMES = [
    "0000-01-01T00:00:00.000Z", "2026-12-31T23:59:59.999Z", build.WHEN, build.STAMP, build.NOW,
    "2027-02-01T00:00:00.001Z", "2027-02-01T00:00:00.002Z", "2027-02-29T00:00:00.000Z",
    "2028-02-29T00:00:00.000Z", "9999-12-31T23:59:59.999Z", "2027-06-01T00:00:00Z", "2027-06-01T24:00:00.000Z",
]
VALUES: list[Any] = [
    None, True, False, 0, 1, -1, 2, 7, 8, 255, 256, 1023, 1024, 2**53 - 1, 2**53, -(2**53), "", " ", "x", "\n",
    "x\n", "\x7f", "\u0085", "\u2028", "\ud7ff", "\ufeff", "\U0001f600", "e\u0301", "a" * 256, "a" * 257,
    "\U0001f600" * 256, "a" * 1025, [], {}, [[]], [{}], {"a": 1}, [None], "sha384:" + "0" * 96,
    "sha384:" + "A" * 96, "sha256:" + "0" * 64, "sha512:" + "0" * 128, "weave-id:" + "0" * 64,
    "ed25519:" + "0" * 32, "zz:" + "0" * 96, "slhdsa-sha2-192s:" + "0" * 96,
    "mldsa65-ed25519-sha512:" + "0" * 96, "weave-record/1", "weave-record/2", "weave-policy/1",
    "human", "organization", "agent", "program", "device", "proposed", "accepted", "rejected", "withdrawn",
    "superseded", "propose", "accept", "erase", "grant", "revoke", "inception", "rotation", "recovery",
    "deactivation", "control", "record", "manifest", "planned", "key-compromise", "algorithm-failure",
    "retired", "compromised", "personal", "local-only", "internal", "public", "derived_from",
    "reshaped_from", "correction_of", "supersedes", "weave.identity", "weave.grant", "weave.consent.granted",
    "weave.consent.revoked", "weave.erasure", "weave.erased", "weave.seal", "weave.nope", "demo.note",
    "MIT AND (Apache-2.0)", "MIT\u000bAND MIT", "(" * 16 + "MIT" + ")" * 16, "(" * 17 + "MIT" + ")" * 17,
    "MIT WITH x", "A" * 43, "A" * 42 + "B", "A" * 44, "zip", "tree", "sha384", "sha512", "approved",
    "deprecated", "prohibited", *TIMES,
]
MEMBERS = ["extra", "kind", "digest", "refs", "labels", "salt", "occurred_at", "hints", "consent", "licence",
           "sensitivity", "", "\ud7ff", "\U0001f600", "\uffff"]


def paths(value: Any, prefix: tuple = ()) -> Iterator[tuple]:
    if prefix:
        yield prefix
    if isinstance(value, dict):
        for name in value:
            yield from paths(value[name], prefix + (name,))
    elif isinstance(value, list):
        for index in range(min(len(value), 24)):
            yield from paths(value[index], prefix + (index,))


def parent(value: Any, path: tuple) -> Any:
    for step in path[:-1]:
        value = value[step]
    return value


def near(rnd: random.Random, value: Any) -> Any:
    """A value close to the given one."""
    if isinstance(value, bool) or value is None:
        return rnd.choice(VALUES)
    if isinstance(value, int):
        return value + rnd.choice((-1, 1, 256, -value))
    if isinstance(value, str) and value:
        at = rnd.randrange(len(value))
        return rnd.choice((
            value[:at] + rnd.choice("0aAfz-_. \n\u00e9") + value[at + 1:], value[:at] + value[at + 1:],
            value + rnd.choice(("0", "\n", " ", "=")), value.upper(), value[:at],
        ))
    if isinstance(value, list) and value:
        value = copy.deepcopy(value)
        return rnd.choice((value[::-1], value + value[:1], value[1:], value[:-1]))
    return rnd.choice(VALUES)


GRAMMARS = [re.compile(p) for p in (
    r"\d{4}-\d\d-\d\dT[\d:.]{12}Z", r"sha384:[0-9a-f]{96}", r"weave-id:[0-9a-f]{64}", r"[a-z0-9-]+:[0-9a-f]{96}",
    r"[a-z]+(?:[.][a-z]+)+",
)]
WORDS = [set(group.split()) for group in (
    "human organization agent program device", "proposed accepted rejected withdrawn superseded",
    "propose accept reject withdraw supersede erase", "inception rotation recovery deactivation",
    "control record manifest", "planned key-compromise algorithm-failure", "retired compromised",
    "public internal personal local-only", "zip tree", "sha384 sha512",
    "derived_from handed_off_to receipt_of executed_as reshaped_from migrated_from correction_of supersedes",
)]


def alike(rnd: random.Random, value: Any, pool: list[Any]) -> Any:
    """Another value of the same grammar, so that the mutant passes the shape checks more often."""
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return rnd.choice([v for v in pool if type(v) is type(value)] or [None])
    if isinstance(value, int):
        return rnd.choice((0, 1, 2, 3, value + 1, max(0, value - 1)))
    for words in WORDS:
        if value in words:
            return rnd.choice(sorted(words))
    for grammar in GRAMMARS:
        if grammar.fullmatch(value):
            return rnd.choice([v for v in [*pool, *VALUES] if isinstance(v, str) and grammar.fullmatch(v)])
    return rnd.choice([v for v in pool if isinstance(v, str)] or [value])


def mutate_value(rnd: random.Random, value: Any, pool: list[Any], keep: frozenset[str] = frozenset()) -> Any:
    value = copy.deepcopy(value)
    for _ in range(rnd.choice((1, 1, 1, 2, 3))):
        places = [p for p in paths(value) if p[0] not in keep]
        if not places:
            break
        place = rnd.choice(places)
        holder, step = parent(value, place), place[-1]
        action = rnd.random()
        if action < 0.40:
            holder[step] = copy.deepcopy(alike(rnd, holder[step], pool))
        elif action < 0.52:
            holder[step] = copy.deepcopy(rnd.choice(VALUES))
        elif action < 0.64:
            holder[step] = near(rnd, holder[step])
        elif action < 0.72 and pool:
            holder[step] = copy.deepcopy(rnd.choice(pool))
        elif action < 0.82:
            del holder[step]
        elif isinstance(holder, list):
            holder.insert(rnd.randrange(len(holder) + 1), copy.deepcopy(holder[step]))
        elif isinstance(holder[step], dict):
            holder[step][rnd.choice(MEMBERS)] = copy.deepcopy(rnd.choice(VALUES))
        else:
            other = rnd.choice(places)
            found = copy.deepcopy(parent(value, other)[other[-1]])
            holder[step] = found
    return value


def encode(value: Any) -> bytes:
    """WR-CJ where it exists; otherwise ordinary JSON, which must be refused."""
    try:
        return canon(value)
    except Exception:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
            "utf-8", "surrogatepass")


# --------------------------------------------------------------------------- #
# Inputs
# --------------------------------------------------------------------------- #


class Input:
    """The files of a case by relative path, below ``target/``, ``context/`` and ``policy.json``."""

    def __init__(self, case: Any) -> None:
        self.case_id, self.target = case.id, case.target
        self.policy = (case.directory / case.policy).read_bytes()
        self.context: Files | None = None
        if case.context is not None:
            self.context = {p.name: p.read_bytes() for p in sorted((case.directory / case.context).iterdir())
                            if p.is_file() and p.suffix == ".json"}
        path = case.directory / case.input
        self.data: bytes | None = None  # the record or zip file
        self.files: Files = {}  # the files of a container directory
        self.links: dict[str, str] = {}
        self.folders: list[str] = []
        if path.is_dir():
            self.files = {p.relative_to(path).as_posix(): p.read_bytes() for p in sorted(path.rglob("*"))
                          if p.is_file() and p.name != ".DS_Store"}
        else:
            self.data = path.read_bytes()

    def documents(self) -> list[tuple[str, str]]:
        out = [("policy", "")] + [("context", n) for n in self.context or {}]
        if self.target == "record":
            out.append(("data", ""))
        return out + [("files", n) for n in self.files if n.endswith(".json")]

    def get(self, place: tuple[str, str]) -> bytes:
        value = getattr(self, place[0])
        return value[place[1]] if place[1] else value

    def put(self, place: tuple[str, str], data: bytes) -> None:
        if place[1]:
            getattr(self, place[0])[place[1]] = data
        else:
            setattr(self, place[0], data)

    def write(self, root: Path) -> list[str]:
        (root / "policy.json").write_bytes(self.policy)
        arguments = [self.target]
        if self.data is not None:
            name = "record.json" if self.target == "record" else "container.zip"
            (root / name).write_bytes(self.data)
        else:
            name = "container"
            base = root / name
            base.mkdir()
            for path, data in self.files.items():
                place = base / path
                place.parent.mkdir(parents=True, exist_ok=True)
                place.write_bytes(data)
            for path in self.folders:
                (base / path).mkdir(parents=True, exist_ok=True)
            for path, to in self.links.items():
                place = base / path
                place.parent.mkdir(parents=True, exist_ok=True)
                place.symlink_to(to)
        arguments += [str(root / name), "--policy", str(root / "policy.json")]
        if self.context is not None:
            (root / "context").mkdir()
            for name, data in self.context.items():
                (root / "context" / name).write_bytes(data)
            arguments += ["--context", str(root / "context")]
        return arguments


# --------------------------------------------------------------------------- #
# Signing again
# --------------------------------------------------------------------------- #

KEYS: dict[str, build.Key] = {}


def load_keys() -> None:
    """All test keys by key id: the vectors are built once without signatures."""
    import cases_attack
    import cases_core
    import cases_more
    import harness

    original, real = build.Key.__init__, build.Key.sign

    def remember(self: build.Key, name: str, suite: str) -> None:
        original(self, name, suite)
        KEYS[self.id] = self

    build.Key.__init__ = remember  # type: ignore[method-assign]
    build.Key.sign = lambda self, msg: bytes(16224 if self.suite == build.SLH else 3373)  # type: ignore
    try:
        cases_core.register()
        cases_more.register()
        cases_attack.register()
        for case in harness.CASES:
            cases_more.CURRENT = VECTORS / case.category / case.name
            if not case.heavy:
                try:
                    case.build()
                except (AssertionError, KeyError, ValueError):
                    pass  # a case that needs genuine signatures; its keys are known by now
    finally:
        build.Key.__init__, build.Key.sign = original, real  # type: ignore[method-assign]


def signatures(value: Any, purpose: str, name: str, old: Any) -> list[dict[str, str]]:
    """One entry for every signer whose key is known; other entries keep their value."""
    previous = {s.get("key"): s.get("value") for s in old if isinstance(s, dict)} if isinstance(old, list) else {}
    out = []
    for signer in value if isinstance(value, list) else []:
        if not isinstance(signer, dict) or not isinstance(signer.get("key"), str):
            continue
        key, who, event = KEYS.get(signer["key"]), signer.get("identity"), signer.get("event")
        if key and isinstance(who, str) and (event is None or isinstance(event, str)):
            try:
                made = b64(key.sign(message(purpose, who, event, key.id, name)))
            except UnicodeEncodeError:
                made = ""
            out.append({"key": key.id, "value": made})
        else:
            out.append({"key": signer["key"], "value": previous.get(signer["key"]) or "AAAA"})
    return out


def parsed(data: bytes) -> Any:
    try:
        value = json.loads(data)
        return value if isinstance(value, dict) and canon(value) == data.removesuffix(b"\n") else None
    except (ValueError, RecursionError):
        return None


class Graph:
    """Records of one input. A changed record changes all that cite its digest."""

    def __init__(self, item: Input) -> None:
        self.item = item
        self.values: dict[str, Any] = {}  # old digest -> content
        self.places: dict[str, list[tuple[str, str]]] = {}
        self.new: dict[str, tuple[str, bytes]] = {}
        for place in item.documents():
            if place[0] == "policy" or (place[0] == "files" and not place[1].startswith("records/")):
                continue
            value = parsed(item.get(place))
            if value is None:
                continue
            name = record_digest(value)
            self.values.setdefault(name, value)
            self.places.setdefault(name, []).append(place)

    def rebuild(self, changes: dict[str, Any], raw: dict[str, Callable[[bytes], bytes]]) -> dict[str, str]:
        """``changes`` maps old digests to new content. Returns old digest -> new digest."""
        active: set[str] = set()

        def resolve(name: str) -> str:
            if name in self.new:
                return self.new[name][0]
            if name not in self.values or name in active:
                return name
            active.add(name)
            text = json.dumps(changes.get(name, self.values[name]), ensure_ascii=False)
            value = json.loads(DIGEST.sub(lambda m: resolve(m.group()), text))
            active.discard(name)
            if value == self.values[name] and name not in raw:
                self.new[name] = (name, b"")
                return name
            fresh = digest("record", encode({k: v for k, v in value.items() if k != "sigs"}))
            if value.get("kind") != "weave.erased" and "sigs" in value:
                purpose = "identity-event" if value.get("kind") == "weave.identity" else "record"
                value["sigs"] = signatures(value.get("signers"), purpose, fresh, value["sigs"])
            data = encode(value)
            self.new[name] = (fresh, raw[name](data) if name in raw else data)
            return fresh

        for name in list(self.values):
            resolve(name)
        names = {name: self.new[name][0] for name in self.values}
        for name, places in self.places.items():
            fresh, data = self.new[name]
            if not data:
                continue
            for place in places:
                if place[0] != "files":
                    self.item.put(place, data)
                else:
                    del self.item.files[place[1]]
                    self.item.files["records/%s.json" % fresh[7:]] = data
        text = self.item.policy.decode("utf-8", "surrogateescape")
        text = DIGEST.sub(lambda m: names.get(m.group(), m.group()), text)
        self.item.policy = text.encode("utf-8", "surrogateescape")
        return names


def seal(item: Input, names: dict[str, str] | None = None, change: Callable[[Any], Any] | None = None) -> None:
    """Make manifest entries, manifest signatures and receipts of a directory container again."""
    names = names or {}
    manifest = parsed(item.files.get("manifest.json", b""))
    attestation = parsed(item.files.get("signatures/manifest.sig.json", b""))
    if manifest is None or attestation is None:
        raise Skip
    listed = []
    for entry in manifest.get("records", []):
        old = entry["digest"]
        entry["digest"] = names.get(old, old)
        data = item.files.get("records/%s.json" % entry["digest"][7:])
        if data is not None and names.get(old, old) != old:
            value = parsed(data) or {}
            for member in ("id", "kind"):
                if isinstance(value.get(member), str):
                    entry[member] = value[member]
        if data is not None:
            entry["file_digest"] = digest("file", data)
        if entry["digest"] not in [e["digest"] for e in listed]:
            listed.append(entry)
    manifest["records"] = sorted(listed, key=lambda e: e["digest"])
    for signer in manifest["signers"]:
        signer["event"] = names.get(signer["event"], signer["event"])
    if change:
        manifest = change(manifest)
    data = encode(manifest)
    if data != item.files["manifest.json"].removesuffix(b"\n"):
        name = digest("manifest", data)
        attestation["digest"] = name
        attestation["signatures"] = signatures(
            manifest.get("signers"), "manifest", name, attestation["signatures"])
        item.files["manifest.json"] = data
        item.files["signatures/manifest.sig.json"] = encode(attestation)


ANCHORS = [("rsa", ""), ("p256", ""), ("p384", ""), ("ml-dsa-65", ""), (tsa.SLH, ""), ("rsa", "old"), ("p256", "no-eku")]


def restamp(rnd: random.Random, item: Input, count: int, place: str = "signatures",
            plain: bool = False) -> None:
    """Replace the receipts of a set by new ones. ``plain``: sound ones."""
    path = "signatures/manifest.sig.json" if place == "signatures" else place + "/manifest.sig.json"
    base = parsed(item.files.get(path, b""))
    if base is None or (place != "signatures" and place + "/manifest.json" not in item.files):
        raise Skip
    base["timestamps"] = []
    for name in [n for n in item.files if n.startswith(place + "/timestamp-")]:
        del item.files[name]
    item.files[path] = canon(base)
    stamps, used = [], []
    for _ in range(count):
        kind, variant = rnd.choice(ANCHORS[:5] if plain else ANCHORS)
        used.append((kind, variant))
        spec: dict[str, Any] = {
            "key": kind, "variant": variant,
            "digest": "sha512" if kind in tsa.PQ else rnd.choice(("sha256", "sha384")),
            "hash": "sha384" if place != "signatures" else rnd.choice(("sha384", "sha384", "sha512")),
            "gen_time": rnd.choice((build.STAMP, "2027-02-01T00:00:00.000Z", "2027-05-31T23:59:59.000Z",
                                    "2027-06-01T00:00:00.000Z", "2026-01-01T00:00:00.000Z",
                                    "2049-12-31T23:59:59.000Z")),
        }
        if not plain:
            spec["fraction"] = rnd.choice(("", "", ".5", ".999", ".0001", ".9999999", ".10", ".0", "."))
            spec["accuracy"] = rnd.choice((None, None, (1, None, None), (0, 1, 1), (86400, None, None),
                                           (86400, None, 1), (2**63, None, None),
                                           (None, 1000, None), (None, 0, None), (2**70, 1, 1)))
            spec["form"] = rnd.choice(("", "", "imprint-bare", "rsa-named" if kind == "rsa" else "", "ess-sha384"))
        stamps.append(spec)
    item.files = build.stamp(item.files, stamps, place)
    try:
        policy = json.loads(item.policy)
        known = {e["certificate"]: e["cutoff"] for e in policy["tsa"]}
        for kind, variant in used:
            if rnd.random() < 0.85:
                cutoff = rnd.choice((None, None, "2027-03-01T00:00:00.000Z", "2027-02-01T00:00:00.001Z",
                                     "2027-06-01T00:00:00.000Z"))
                known[tsa.sha384(tsa.certificate(kind, variant))] = cutoff
        policy["tsa"] = [{"certificate": c, "cutoff": known[c]} for c in sorted(known)]
        if rnd.random() < 0.2:
            policy["digest_cutoff"] = rnd.choice(TIMES)
        item.policy = canon(policy)
    except (ValueError, KeyError, TypeError):
        raise Skip from None


# --------------------------------------------------------------------------- #
# Mutators. Each changes ``item`` or raises Skip.
# --------------------------------------------------------------------------- #


def damage(rnd: random.Random, data: bytes) -> bytes:
    out = bytearray(data)
    for _ in range(rnd.choice((1, 1, 2, 8))):
        if not out:
            return bytes([rnd.randrange(256)])
        at = rnd.randrange(len(out))
        action = rnd.randrange(6)
        if action < 2:
            out[at] ^= 1 << rnd.randrange(8)
        elif action == 2:
            out[at] = rnd.choice(b'\x00\xff\n "\\{}[],:0-9')
        elif action == 3:
            del out[at:at + rnd.choice((1, 2, 16, 400))]
        elif action == 4:
            out[at:at] = bytes(rnd.randrange(256) for _ in range(rnd.choice((1, 4))))
        else:
            size = rnd.choice((1, 8, 64))
            out[at:at] = out[at:at + size]
    return bytes(out)


def mutate_bytes(rnd: random.Random, item: Input, _pool: list[Input]) -> None:
    places = item.documents() + [("files", n) for n in item.files if not n.endswith(".json")]
    if item.data is not None:
        places += [("data", "")] * 3
    place = rnd.choice(places)
    item.put(place, damage(rnd, item.get(place)))


def syntax(rnd: random.Random, data: bytes) -> bytes:
    """One change of the JSON text."""
    text = data.decode("utf-8", "surrogateescape")
    action = rnd.randrange(12)
    strings = [m.span() for m in re.finditer(r'"(?:[^"\\]|\\.)*"', text)]
    numbers = [m.span() for m in re.finditer(r"(?<=[:\[,])(?:-?\d+|null|true|false)(?=[,\]}])", text)]
    marks = [m.start() for m in re.finditer(r"[{}\[\]:,]", text)]
    if action == 0 and strings:  # an escape for a character
        start, end = rnd.choice(strings)
        if end - start > 2:
            at = rnd.randrange(start + 1, end - 1)
            form = rnd.choice(("\\u%04x", "\\u%04X", "\\U%08x", "\\x%02x"))
            text = text[:at] + form % (ord(text[at]) & 0xFFFF) + text[at + 1:]
    elif action == 1 and strings:
        start, end = rnd.choice(strings)
        insert = rnd.choice((
            "\\ud800", "\\udc00", "\\ud83d\\ude00", "\\udc00\\ud800", "\\u0000", "\\/", "\\a", "\\u12", "\t", "\x7f",
            "\x00", "\u2028", "\\n", "\\b", "\\\"", "\\", "\\ud800\\u0041", "\\ud800x", "\ufeff", "\U0010ffff", "\uffff",
        ))
        text = text[:end - 1] + insert + text[end - 1:]
    elif action == 2 and numbers:
        start, end = rnd.choice(numbers)
        text = text[:start] + rnd.choice((
            "-0", "0.0", "1.0", "1e0", "1E400", "01", "+1", ".5", "1.", "9007199254740991", "9007199254740992",
            "-9007199254740991", "-9007199254740992", "9" * 400, "9" * 5000, "1e5000", "-", "NaN", "Infinity",
            "-Infinity", "nul", "True", "0x10", "1_0", "1 ", "--1", "\u0661", "\uff11",
        )) + text[end:]
    elif action == 3 and marks:
        at = rnd.choice(marks) + rnd.randrange(2)
        text = text[:at] + rnd.choice((" ", "\n", "\t", "\r", "\r\n", "\x0b", "\x0c", "\u00a0", "/**/", ",", "\ufeff")) + text[at:]
    elif action == 4:
        text += rnd.choice(("\n", "\n\n", " ", "\r\n", "\x00", "{}", "x", "\ufeff"))
    elif action == 5:
        text = rnd.choice(("\ufeff", " ", "\n", "[", "\x00")) + text
    elif action == 6 and marks:  # a member twice
        spots = [m for m in re.finditer(r'"([a-z_]+)":', text)]
        if spots:
            spot = rnd.choice(spots)
            name = rnd.choice((spot.group(), '"\\u%04x%s' % (ord(spot.group()[1]), spot.group()[2:])))
            text = text[:spot.start()] + name + rnd.choice(("0", "null", '"x"', "1.5", '"\\ud800"')) + "," + text[spot.start():]
    elif action == 7 and numbers:  # depth
        start, end = rnd.choice(numbers + strings)
        size = rnd.choice((29, 30, 31, 32, 33, 1000, 100_000, 400_000))
        left, right = rnd.choice((("[", "]"), ('{"a":', "}")))
        inside = rnd.choice(("0", "", "1.5", '"\\ud800"'))
        if left != "[" and not inside:
            inside = "0"
        text = text[:start] + left * size + inside + right * rnd.choice((size, size, 0)) + text[end:]
        if len(text) > 1_000_000 and rnd.random() < 0.5:
            text = text[:1_048_576]
    elif action == 8:  # octets that are not UTF-8
        raw = text.encode("utf-8", "surrogateescape")
        at = rnd.randrange(len(raw) + 1)
        return raw[:at] + rnd.choice((
            b"\xff", b"\xc0\x80", b"\xed\xa0\x80", b"\xf4\x90\x80\x80", b"\xe2\x82", b"\x80", b"\xed\xa0\xbd\xed\xb8\x80",
            b"\xfe\xff",
        )) + raw[at:]
    elif action == 9 and marks:  # other member order
        value = json.loads(data)
        names = list(value)
        rnd.shuffle(names)
        text = json.dumps({n: value[n] for n in names}, ensure_ascii=False, separators=(",", ":"))
    elif action == 10:
        text = rnd.choice(("", "null", "[]", "{}", "0", '"x"', "{", "\n", '{"a":1}', text[: len(text) // 2]))
    else:
        text = text[:-1] if text else ""
    return text.encode("utf-8", "surrogateescape")


def mutate_text(rnd: random.Random, item: Input, _pool: list[Input]) -> None:
    place = rnd.choice(item.documents() + ([("data", "")] * 3 if item.target == "record" else []))
    old = item.get(place)
    if parsed(old) is None:
        raise Skip
    data = syntax(rnd, old)
    item.put(place, data)
    if place[0] == "files" and place[1].startswith("records/") and rnd.random() < 0.8:
        seal(item)
    elif place[1] == "manifest.json" and rnd.random() < 0.8:
        name = digest("manifest", data.removesuffix(b"\n"))
        value = parsed(item.files.get("signatures/manifest.sig.json", b""))
        if value is None:
            raise Skip
        value["digest"] = name
        value["signatures"] = signatures(json.loads(old).get("signers"), "manifest", name, value["signatures"])
        item.files["signatures/manifest.sig.json"] = canon(value)


def values_of(item: Input) -> list[Any]:
    """Nested values of all documents, to be put elsewhere."""
    out: list[Any] = []
    for place in item.documents():
        value = parsed(item.get(place))
        if value is not None:
            for path in list(paths(value))[:200]:
                found = parent(value, path)[path[-1]]
                if not isinstance(found, str) or len(found) < 300:
                    out.append(found)
    return out


def mutate_json(rnd: random.Random, item: Input, _pool: list[Input]) -> None:
    place = rnd.choice(item.documents())
    value = parsed(item.get(place))
    if value is None:
        raise Skip
    item.put(place, encode(mutate_value(rnd, value, values_of(item))))


def mutate_resign(rnd: random.Random, item: Input, _pool: list[Input]) -> None:
    graph = Graph(item)
    if not graph.values:
        raise Skip
    container = "manifest.json" in item.files
    changes: dict[str, Any] = {}
    raw: dict[str, Callable[[bytes], bytes]] = {}
    manifest_change = None
    if container and rnd.random() < 0.25:
        def manifest_change(value: Any) -> Any:
            return mutate_value(rnd, value, values_of(item))
    else:
        # A malformed record of --context is only a usage error, so records of the target come first.
        own = [n for n in sorted(graph.values) if any(p[0] != "context" for p in graph.places[n])]
        names_ = own if own and rnd.random() < 0.65 else sorted(graph.values)
        for name in rnd.sample(names_, 1 if rnd.random() < 0.8 or len(names_) < 2 else 2):
            pool = values_of(item)
            if rnd.random() < 0.08:
                raw[name] = lambda data: syntax(rnd, data)
            else:
                # The body, the actor and the signers matter most.
                value = graph.values[name]
                if rnd.random() < 0.5 and isinstance(value.get("body"), dict):
                    changed = dict(value)
                    changed["body"] = mutate_value(rnd, value["body"], pool)
                    changes[name] = changed
                else:
                    changes[name] = mutate_value(rnd, value, pool, frozenset({"sigs"}))
    names = graph.rebuild(changes, raw)
    if container:
        seal(item, names, manifest_change)
        if "signatures/timestamp-1.tsr" in item.files and rnd.random() < 0.8:
            restamp(rnd, item, rnd.choice((1, 2)), plain=True)
    elif item.target == "record" and rnd.random() < 0.1 and item.data:
        value = parsed(item.data)
        if value and value.get("sigs"):
            value["sigs"] = mutate_value(rnd, {"s": value["sigs"]}, [])["s"] if rnd.random() < 0.5 else value["sigs"][::-1]
            item.data = encode(value)


def mutate_policy(rnd: random.Random, item: Input, _pool: list[Input]) -> None:
    try:
        value = json.loads(item.policy)
        if rnd.random() < 0.3:
            item.policy = encode(mutate_value(rnd, value, values_of(item)))
            return
        times = [t for t in TIMES if t[10:11] == "T" and len(t) == 24 and "T24" not in t and "02-29" not in t[:10]]
        records = [parsed(item.get(p)) for p in item.documents() if p[0] in ("context", "data", "files")]
        times += [t for r in records if r for t in re.findall(r"\d{4}-\d\d-\d\dT[\d:.]{12}Z", json.dumps(r))]
        events = [record_digest(r) for r in records if r and r.get("kind") == "weave.identity"]
        for _ in range(rnd.choice((1, 2, 3))):
            action = rnd.randrange(6)
            if action == 0:
                value["evaluation_time"] = rnd.choice(times)
            elif action == 1:
                state = rnd.choice(("approved", "deprecated", "deprecated", "prohibited"))
                cutoff = rnd.choice(times) if state == "deprecated" and rnd.random() < 0.8 else None
                value["suites"][rnd.choice(sorted(value["suites"]))] = {"cutoff": cutoff, "state": state}
            elif action == 2:
                value["digest_cutoff"] = rnd.choice(times)
            elif action == 3 and value["anchors"] and events:
                rnd.choice(value["anchors"])["head"] = rnd.choice(events)
            elif action == 4 and value["anchors"]:
                value["anchors"].remove(rnd.choice(value["anchors"]))
            elif action == 5 and value["tsa"]:
                rnd.choice(value["tsa"])["cutoff"] = rnd.choice(times)
        item.policy = encode(value)
        if rnd.random() < 0.3:
            item.policy = json.dumps(value, indent=rnd.choice((None, 1, "\t")), ensure_ascii=rnd.random() < 0.5).encode()
    except (ValueError, KeyError, TypeError, AttributeError):
        raise Skip from None


def mutate_context(rnd: random.Random, item: Input, pool: list[Input]) -> None:
    if item.context is None:
        item.context = {}
    for _ in range(rnd.choice((1, 1, 2))):
        names = sorted(item.context)
        action = rnd.randrange(6)
        if action == 0 and names:
            del item.context[rnd.choice(names)]
        elif action == 1:
            other = rnd.choice(pool)
            for name, data in (other.context or {}).items():
                item.context["o" + name] = data
        elif action == 2 and names:  # a copy with a damaged signature
            value = parsed(item.context[rnd.choice(names)])
            if value and value.get("sigs"):
                entry = rnd.choice(value["sigs"])
                entry["value"] = near(rnd, entry["value"]) if rnd.random() < 0.3 else (
                    ("B" if entry["value"][:1] == "A" else "A") + entry["value"][1:])
                item.context[rnd.choice(("0.json", "zz.json"))] = canon(value)
        elif action == 3:
            other = rnd.choice(pool)
            found = [d for n, d in other.files.items() if n.startswith("records/")]
            if other.target == "record" and other.data is not None:
                found.append(other.data)
            for number, data in enumerate(found):
                item.context["r%d.json" % number] = data
        elif action == 4 and names:
            name = rnd.choice(names)
            item.context[rnd.choice((".json", "a b.json", "\u00e9.json", "x.JSON", "x.json.txt"))] = item.context[name]
        elif item.files:  # records of the target also in the context, or only there
            for number, name in enumerate(sorted(n for n in item.files if n.startswith("records/"))):
                item.context["t%d.json" % number] = item.files[name]


def mutate_layout(rnd: random.Random, item: Input, pool: list[Input]) -> None:
    if not item.files:
        raise Skip
    names = sorted(item.files)
    action = rnd.randrange(9)
    odd = ["evidence/1/x", "evidence/0/manifest.json", "evidence/01/manifest.json", "evidence/65/manifest.json",
           "evidence/99999999999999999999/manifest.json", "signatures/timestamp-0.tsr",
           "signatures/timestamp-99999999999999999999.tsr", "signatures/timestamp-01.tsr", "previous/manifest.json",
           "records/" + "0" * 96 + ".json", "records/" + "A" * 96 + ".json", "records/" + "0" * 64 + ".json",
           "blobs/sha384/" + "0" * 96, "blobs/x", "Manifest.json", "manifest.json ", "readable/x", "signatures/x",
           "signatures/timestamp-\u0661.tsr", "evidence/\u00b2/manifest.json", "records/x\ny.json", "a\\b",
           "evidence/2/manifest.json", "evidence/1/timestamp-1.tsr", "evidence/1/timestamp-65.tsr"]
    if action < 2:
        del item.files[rnd.choice(names)]
    elif action == 2:
        name = rnd.choice(names)
        item.files[rnd.choice(odd)] = item.files.pop(name) if rnd.random() < 0.5 else item.files[name]
    elif action == 3:
        item.folders.append(rnd.choice(("empty", "records/deep/er", "a\u00e9", "evidence/1", "evidence/3", "blobs/sha384",
                                        "previous", "readable")))
    elif action == 4:
        item.links[rnd.choice(("link", "records/" + "0" * 96 + ".json", "evidence/1/timestamp-9.tsr"))] = rnd.choice(
            ("manifest.json", "nowhere", "/dev/null", "."))
    elif action == 5:
        a, b = rnd.choice(names), rnd.choice(names)
        item.files[a], item.files[b] = item.files[b], item.files[a]
    elif action == 6:  # files of another container as carried evidence
        others = [p for p in pool if "manifest.json" in p.files]
        number = 1 + sum(1 for n in names if re.fullmatch(r"evidence/\d+/manifest\.json", n))
        for name, data in build.evidence_of(rnd.choice(others).files).items():
            item.files["evidence/%d/%s" % (number, name)] = data
        if rnd.random() < 0.7:
            restamp(rnd, item, 1, "evidence/%d" % number)
    elif action == 7:
        name = rnd.choice(names)
        size = rnd.choice((1_048_576, 1_048_577, 1_048_575)) if name != "manifest.json" else 33_554_433
        item.files[name] = (item.files[name] + b" " * size)[:size]
        if name.startswith("records/"):
            seal(item)
    else:
        item.files[rnd.choice(names)] = b""
    try:
        for name in item.files:
            if any(other.startswith(name + "/") for other in item.files):
                raise Skip
    except UnicodeError:
        raise Skip from None


# --- receipts ---


def der_tree(data: bytes) -> list[Any]:
    """``[tag, content or list]`` of every TLV; a primitive that holds DER stays octets."""
    out = []
    at = 0
    while at < len(data):
        tag, size, start = data[at], data[at + 1], at + 2
        if size & 0x80:
            start += size & 0x7F
            size = int.from_bytes(data[at + 2:start], "big")
        body = data[start:start + size]
        out.append([tag, der_tree(body) if tag & 0x20 else body])
        at = start + size
    return out


def der_bytes(nodes: list[Any]) -> bytes:
    return b"".join(n if isinstance(n, bytes) else tsa.tlv(n[0], der_bytes(n[1]) if isinstance(n[1], list) else n[1])
                    for n in nodes)


def der_nodes(nodes: list[Any]) -> Iterator[tuple[list[Any], int]]:
    for index, node in enumerate(nodes):
        yield nodes, index
        if isinstance(node[1], list):
            yield from der_nodes(node[1])


def der_change(rnd: random.Random, nodes: list[Any]) -> None:
    holder, index = rnd.choice(list(der_nodes(nodes)))
    node = holder[index]
    action = rnd.randrange(9)
    if action == 0:
        del holder[index]
    elif action == 1:
        holder.insert(index, copy.deepcopy(node))
    elif action == 2:
        node[0] = rnd.choice((0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x0A, 0x0C, 0x13, 0x16, 0x17, 0x18, 0x30, 0x31,
                              0x80, 0x81, 0x82, 0xA0, 0xA1, 0xA3, node[0] ^ 0x20, 0x1F))
    elif action == 3 and isinstance(node[1], bytes):
        node[1] = damage(rnd, node[1])
    elif action == 4 and isinstance(node[1], bytes):
        node[1] = rnd.choice((b"", b"\0", b"\0" + node[1], b"\xff" + node[1], node[1][:-1], b"\x80", b"\x7f",
                              b"20270201000000Z", b"20270201000000.10Z", b"20270201000000.1Z", b"20270201000060Z",
                              b"00000101000000Z", b"99991231235959Z", b"270201000000Z", b"202702010000Z",
                              b"20270201000000+0000", b"20270201000000,5Z"))
    elif action == 5:
        holder[index:index] = [rnd.choice(([5, b""], [2, b"\x01"], [0x30, []], [0xA1, [[5, b""]]], [0x80, b"\x01"],
                                           [0x30, [[2, b"\x01"]]], [1, b"\xff"]))]
    elif action == 6 and isinstance(node[1], list):
        rnd.shuffle(node[1])
    elif action == 7:  # a length that is not minimal, or indefinite
        body = der_bytes(node[1]) if isinstance(node[1], list) else node[1]
        form = rnd.randrange(3)
        size = b"\x84" + struct.pack(">I", len(body)) if form == 0 else b"\x80" if form == 1 else (
            b"\x84" + struct.pack(">I", 2**32 - 1))
        holder[index] = bytes([node[0]]) + size + body + (b"\0\0" if form == 1 else b"")
    elif node[0] == 6:
        node[1] = tsa.oid(rnd.choice([*tsa.OIDS.values(), "1.2.3", "1.3.6.1.5.5.7.3.8", "2.5.29.37.0"]))[2:]
    else:
        holder.append(copy.deepcopy(node))


def mutate_receipt(rnd: random.Random, item: Input, _pool: list[Input]) -> None:
    if "manifest.json" not in item.files:
        raise Skip
    kind = rnd.choice(("rsa", "p256", "p384", "ml-dsa-65", tsa.SLH))
    hashed = "sha512" if kind in tsa.PQ else rnd.choice(("sha256", "sha384"))
    restamp(rnd, item, 0)
    attestation = parsed(item.files["signatures/manifest.sig.json"])
    stamped = imprint(item.files, attestation["signatures"], [], "sha384")
    data = tsa.receipt(stamped, key=kind, digest=hashed, accuracy=rnd.choice((None, (1, 2, 3))),
                       form=rnd.choice(("", "ess-sha384", "imprint-bare")))
    part = rnd.choice(("all", "octets", "tst", "tst", "attributes", "attributes", "certificate", "certificate", "signer"))
    if part == "octets":
        data = damage(rnd, data)
    elif part == "all":
        tree = der_tree(data)
        der_change(rnd, tree)
        data = der_bytes(tree)
    else:
        tree = der_tree(data)
        signed = tree[0][1][1][1][1][1][0][1]
        content = signed[2][1][1][1][0]
        signer = signed[-1][1][0][1]
        attributes = signer[3]
        certificate = signed[3]
        if part == "tst":
            inner = der_tree(content[1])
            der_change(rnd, inner)
            content[1] = der_bytes(inner)
        if part == "certificate":
            place = rnd.randrange(4)
            fields = certificate[1][0][1][0][1]
            nodes = [fields[6]] if place == 0 else [fields[7]] if place == 1 else [fields[4]] if place == 2 else certificate[1]
            before = len(nodes)
            der_change(rnd, nodes)
            if place < 3 and nodes and len(nodes) == before:
                fields[[6, 7, 4][place]] = nodes[0]
        encoded = der_bytes(certificate[1]) if isinstance(certificate, list) else b""
        for attribute in attributes[1]:
            leaf = attribute[1][1][1]
            if attribute[1][0][1] == tsa.oid("1.2.840.113549.1.9.4")[2:]:
                leaf[0][1] = HASHES[hashed](content[1]).digest()
            elif attribute[1][0][1] == tsa.oid("1.2.840.113549.1.9.16.2.47")[2:]:
                ess = leaf[0][1][0][1][0][1]
                name = {32: "sha256", 48: "sha384", 64: "sha512"}[len(ess[-1][1])]
                ess[-1][1] = HASHES[name](encoded).digest()
                if part == "attributes" and rnd.random() < 0.2:  # issuerSerial, right or wrong
                    issuer, serial = signer[1][1]
                    number = [2, rnd.choice((serial[1], b"\x05"))]
                    ess.append([0x30, [[0x30, [[0xA4, [copy.deepcopy(issuer)]]]], number]])
        if part == "attributes":
            der_change(rnd, attributes[1])
            if rnd.random() < 0.6:
                attributes[1].sort(key=lambda n: der_bytes([n]))
        signer[5][1] = tsa.sign(kind, hashed, tsa.tlv(0x31, der_bytes(attributes[1])))
        if part == "signer":
            der_change(rnd, signed[-1][1] if rnd.random() < 0.7 else signed)
        data = der_bytes(tree)
        if part == "certificate" and rnd.random() < 0.8:
            policy = json.loads(item.policy)
            policy["tsa"] = sorted(policy["tsa"] + [{"certificate": tsa.sha384(encoded), "cutoff": None}],
                                   key=lambda e: e["certificate"])
            item.policy = canon(policy)
    policy = json.loads(item.policy)
    name = tsa.sha384(tsa.certificate(kind))
    if name not in [e["certificate"] for e in policy["tsa"]]:
        policy["tsa"] = sorted(policy["tsa"] + [{"certificate": name, "cutoff": None}], key=lambda e: e["certificate"])
        item.policy = canon(policy)
    attestation["timestamps"] = [{"digest": digest("file", data), "hash": "sha384"}]
    item.files["signatures/timestamp-1.tsr"] = data
    item.files["signatures/manifest.sig.json"] = canon(attestation)


def mutate_stamp(rnd: random.Random, item: Input, _pool: list[Input]) -> None:
    if "manifest.json" not in item.files:
        raise Skip
    sets = sorted({n.rsplit("/", 1)[0] for n in item.files if n.startswith("evidence/")})
    if sets and rnd.random() < 0.6:
        restamp(rnd, item, rnd.choice((1, 2, 3)), rnd.choice(sets))
    restamp(rnd, item, rnd.choice((1, 1, 2, 3, 4)))


# --- zip ---


def zip_file(rnd: random.Random, entries: list[tuple[str, bytes]]) -> bytes:
    """A zip with random permitted and forbidden features, one or two at a time."""
    features = Counter(rnd.choice((
        "plain", "deflate", "stream", "descriptor", "descriptor-signed", "zip64-entry", "zip64-end", "extra", "folder",
        "attributes", "version", "flags", "order", "twice", "disk", "crc", "size", "comment", "gap", "local", "name",
        "descriptor-zip64", "empty-deflate", "end-field",
    )) for _ in range(rnd.choice((1, 1, 2))))
    entries = list(entries)
    chosen = rnd.randrange(len(entries))
    if features["folder"]:
        entries.insert(rnd.randrange(len(entries) + 1), (rnd.choice((
            "foo/", "records/", "manifest.json/", "../x/", "a//", "/", "./", "evidence/1/", "\u00e9/", "a\\b/", "foo/")), b""))
    if features["twice"]:
        entries.append(entries[chosen])
    if features["empty-deflate"]:
        entries.append((rnd.choice(("blobs/sha384/" + "0" * 96, "signatures/timestamp-9.tsr")), b""))
    out, central = bytearray(), []
    for index, (name, data) in enumerate(entries):
        special = index == chosen or rnd.random() < 0.1
        method, packed = 0, data
        if (features["deflate"] or features["stream"]) and not name.endswith("/"):
            packer = zlib.compressobj(rnd.randrange(10), zlib.DEFLATED, -rnd.randrange(9, 16), 8, rnd.randrange(5))
            method, packed = 8, packer.compress(data) + packer.flush()
            if features["stream"] and special:
                packed = damage(rnd, packed)
        if features["empty-deflate"] and index == len(entries) - 1:
            method, packed = 8, rnd.choice((b"", b"\x03\x00", b"\x01\x00\x00\xff\xff"))
        crc, size, room = zlib.crc32(data), len(data), len(packed)
        flags, version, disk, extra, local_extra = 0x800, 20, 0, b"", b""
        attributes = 0o100644 << 16
        tail = b""
        fields = [size, room, len(out)]
        if special:
            if features["attributes"]:
                attributes = rnd.choice((0, 0x10, 0o120777 << 16, 0o040755 << 16, 0o040755 << 16 | 0x10, 0xFFFFFFFF, 0o010644 << 16))
            if features["version"]:
                version = rnd.choice((0, 45, 63, 64, 0xFFFF))
            if features["flags"]:
                flags = rnd.choice((0, 1, 0x40, 0x41, 0x2000, 0x802, 0x20, 0xF7F6))
            if features["disk"]:
                disk = rnd.choice((1, 0xFFFF))
                if disk == 0xFFFF and rnd.random() < 0.7:
                    extra = struct.pack("<HHI", 1, 4, rnd.choice((0, 1)))
            if features["crc"]:
                crc ^= 1
            if features["size"]:
                size += rnd.choice((-1, 1, 2**20)) if size else 1
                fields[0] = size
            if features["extra"]:
                extra = local_extra = rnd.choice((
                    b"\x99\x99\x02\x00ab", b"\x01\x00\x00\x00", b"\x01", b"\x01\x00\xff\xff", b"\x99\x99\x05\x00ab",
                    b"\x01\x00\x08\x00" + bytes(8), b"abc"))
                if rnd.random() < 0.5:
                    local_extra = b""
                elif rnd.random() < 0.5:
                    extra = b""
        local_sizes = [size, room]
        if special and features["zip64-entry"]:
            wide = [rnd.random() < 0.6 for _ in range(3)]
            values = [v for v, w in zip(fields, wide) if w]
            extra += struct.pack("<HH", 1, 8 * len(values)) + b"".join(struct.pack("<Q", v) for v in values)
            fields = [0xFFFFFFFF if w else v for v, w in zip(fields, wide)]
            if rnd.random() < 0.7:
                local_extra += struct.pack("<HHQQ", 1, 16, size, room)
                local_sizes = [0xFFFFFFFF, 0xFFFFFFFF]
        local_crc = crc
        if special and (features["descriptor"] or features["descriptor-signed"] or features["descriptor-zip64"]):
            flags |= 8
            local_crc, local_sizes = 0, [0, 0]
            width = "<III"
            if features["descriptor-zip64"]:
                extra = struct.pack("<HHQQ", 1, 16, size, room)
                fields[:2] = [0xFFFFFFFF, 0xFFFFFFFF]
                width = rnd.choice(("<IQQ", "<III"))
            tail = (b"PK\7\x08" if features["descriptor-signed"] or rnd.random() < 0.5 else b"") + struct.pack(width, crc, room, size)
        encoded = name.encode("utf-8", "surrogatepass")
        local_name = encoded
        if special and features["name"]:
            encoded = rnd.choice((encoded + b"\0", b"\xff" + encoded, encoded.upper(), encoded + b"/", b"", b"./" + encoded))
            local_name = encoded if rnd.random() < 0.8 else local_name
        header = [version, flags, method, 0, 0x21, local_crc, local_sizes[1], local_sizes[0]]
        if special and features["local"]:
            at = rnd.randrange(len(header))
            header[at] ^= 1 << rnd.randrange(16)
        start = len(out)
        fields[2] = fields[2] if fields[2] == 0xFFFFFFFF else start
        out += b"PK\3\4" + struct.pack("<HHHHHIII", *header) + struct.pack("<HH", len(local_name), len(local_extra))
        out += local_name + local_extra + packed + tail
        if special and features["gap"]:
            out += bytes(rnd.choice((1, 4)))
        central.append(
            b"PK\1\2" + struct.pack("<HHHHHHIII", rnd.choice((0x0314, 0x0014, 0xFFFF)), version, flags, method, 0, 0x21, crc,
                                    fields[1], fields[0])
            + struct.pack("<HHHHHII", len(encoded), len(extra), 0, disk, 0, attributes, fields[2]) + encoded + extra)
    if features["order"]:
        rnd.shuffle(central)
    start, listing, count = len(out), b"".join(central), len(central)
    out += listing
    end = [0, 0, count, count, len(listing), start]
    if features["zip64-end"]:
        made, needed = rnd.choice(((45, 45), (0x032D, 45), (45, 64), (64, 45), (63, 63)))
        more = rnd.choice((b"", b"", b"\0" * 8))
        record = b"PK\6\6" + struct.pack("<QHH", 44 + len(more), made, needed) + struct.pack("<IIQQQQ", 0, 0, count, count, len(listing), start) + more
        locator = b"PK\6\7" + struct.pack("<IQI", rnd.choice((0, 0, 0, 1)), len(out), rnd.choice((1, 1, 1, 0, 2)))
        out += record + locator
        end = [v if rnd.random() < 0.5 else 0xFFFF for v in end[:4]] if rnd.random() < 0.2 else end[:4]
        end[2:4] = [v if rnd.random() < 0.5 else 0xFFFF for v in end[2:4]]
        end += [v if rnd.random() < 0.5 else 0xFFFFFFFF for v in (len(listing), start)]
    if features["end-field"]:
        at = rnd.randrange(6)
        end[at] = rnd.choice((end[at] + 1, max(0, end[at] - 1), 0, 0xFFFF, 0xFFFFFFFF if at > 3 else 0xFFFF))
    comment = rnd.choice((b"x", b"PK\5\6" + bytes(18), bytes(65535))) if features["comment"] else b""
    return bytes(out) + b"PK\5\6" + struct.pack("<HHHHIIH", *end, len(comment)) + comment


def zip_entries(data: bytes) -> list[tuple[str, bytes]] | None:
    import io
    import zipfile

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            return [(i.filename, archive.read(i)) for i in archive.infolist()]
    except Exception:  # a case with a damaged archive
        return None


def mutate_zip(rnd: random.Random, item: Input, _pool: list[Input]) -> None:
    if item.target != "container":
        raise Skip
    entries = list(item.files.items()) if item.data is None else zip_entries(item.data)
    if not entries:
        raise Skip
    if rnd.random() < 0.75:
        item.data = zip_file(rnd, entries)
    else:
        data = bytearray(build.zip_bytes(entries))
        starts = [m.start() for m in re.finditer(rb"PK(?:\x01\x02|\x03\x04|\x05\x06)", bytes(data))]
        for _ in range(rnd.choice((1, 2))):
            at = rnd.choice(starts) + rnd.randrange(46)
            if at < len(data):
                data[at] = rnd.choice((0, 1, 8, 0xFF, data[at] ^ 1 << rnd.randrange(8)))
        item.data = bytes(data)
    item.files, item.links, item.folders = {}, {}, []


MUTATORS: dict[str, tuple[int, Callable[[random.Random, Input, list[Input]], None]]] = {
    "bytes": (8, mutate_bytes), "text": (14, mutate_text), "json": (10, mutate_json), "resign": (30, mutate_resign),
    "policy": (8, mutate_policy), "context": (8, mutate_context), "layout": (7, mutate_layout),
    "receipt": (12, mutate_receipt), "stamp": (5, mutate_stamp), "zip": (12, mutate_zip),
}


def make(seed: int, name: str, number: int, cases: list[Any]) -> Input:
    """The mutant ``seed:name:number``."""
    rnd = random.Random("%d:%s:%d" % (seed, name, number))
    usable = [c for c in cases if c.target == "container"] if name in ("layout", "receipt", "stamp", "zip") else cases
    for _ in range(200):
        item = Input(rnd.choice(usable))
        try:
            MUTATORS[name][1](rnd, item, [Input(rnd.choice(cases)) for _ in range(2)]
                              if name == "context" else _Lazy(rnd, usable))  # type: ignore[arg-type]
            return item
        except Skip:
            continue
        except (LookupError, TypeError, ValueError, AttributeError, ArithmeticError, struct.error, RecursionError):
            continue  # the case has a shape that this mutator cannot change
    raise GateError("no case can be used for the class " + name)


class _Lazy(list):
    """Other inputs, read when a mutator asks for them."""

    def __init__(self, rnd: random.Random, cases: list[Any]) -> None:
        super().__init__(Input(c) for c in rnd.sample(cases, 4))


# --------------------------------------------------------------------------- #
# Running
# --------------------------------------------------------------------------- #


class Measured:
    def __init__(self, outcome: Outcome, seconds: float, memory: int) -> None:
        self.outcome, self.seconds, self.memory = outcome, seconds, memory


def execute(command: list[str], arguments: list[str], root: Path, timeout: float) -> Measured:
    """Run one command; time and memory are those of this process alone."""
    environment = {k: v for k, v in os.environ.items() if not k.startswith("WEAVE_")}
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    out, err = root / "stdout", root / "stderr"
    begin = time.monotonic()
    with open(out, "wb") as stdout, open(err, "wb") as stderr:
        process = subprocess.Popen([*command, *arguments], stdout=stdout, stderr=stderr, stdin=subprocess.DEVNULL,
                                   cwd=ROOT, env=environment)
        expired = threading.Event()

        def stop() -> None:
            expired.set()
            process.send_signal(signal.SIGKILL)

        timer = threading.Timer(timeout, stop)
        timer.start()
        _pid, status, usage = os.wait4(process.pid, 0)
        timer.cancel()
        process.returncode = os.waitstatus_to_exitcode(status)
    memory = usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024)
    code = None if expired.is_set() else process.returncode
    return Measured(Outcome(code, out.read_bytes(), err.read_bytes()), time.monotonic() - begin, memory)


def judge(results: list[Measured], limit: int) -> list[str]:
    problems = []
    for name, result in zip(("first", "second"), results):
        problems += ["%s: %s" % (name, text) for text in judge_process(result.outcome)]
        if b"internal error" in result.outcome.stderr:
            problems.append("%s: %s" % (name, result.outcome.stderr[:200].decode("utf-8", "replace").strip()))
        if result.memory > limit:
            problems.append("%s: %d MiB of memory" % (name, result.memory >> 20))
    one, two = (r.outcome for r in results)
    if one.exit_code != two.exit_code:
        problems.append("the exit codes differ: %s / %s" % (one.exit_code, two.exit_code))
        for name, outcome in (("first", one), ("second", two)):
            if outcome.exit_code == 2:
                problems.append("%s says: %s" % (name, outcome.stderr[:300].decode("utf-8", "replace").strip()))
    if one.stdout != two.stdout and one.stdout and two.stdout:
        problems.append("the reports differ: " + first_difference(one.stdout, two.stdout))
    return problems


def summary(outcome: Outcome) -> str:
    """The class of an outcome, to see how deep the mutants reach."""
    if outcome.exit_code == 2:
        return "usage"
    try:
        report = json.loads(outcome.stdout)
        errors = list((report["container"] or {}).get("errors", []))
        errors += [r["error"] for r in report["records"] if r["error"]]
        return errors[0] if errors else report["verdict"]
    except (ValueError, KeyError, TypeError):
        return "none"


_STATE: dict[str, Any] = {}


def run_input(item: Input, save: Path | None = None) -> tuple[list[str], list[Measured]]:
    options = _STATE["options"]
    with tempfile.TemporaryDirectory(prefix="diff-fuzz-", dir=options.work) as folder:
        root = Path(folder)
        try:
            arguments = item.write(root)
        except (OSError, ValueError):  # a name that this file system refuses
            return [], []
        results = [execute(c, arguments, root, options.timeout) for c in _STATE["commands"]]
        if save:
            shutil.copytree(root, save, symlinks=True, dirs_exist_ok=True)
        return judge(results, options.max_memory << 20), results


def one_mutant(job: tuple[str, int]) -> tuple[str, str, list[str], str, list[float]]:
    name, number = job
    seed = _STATE["options"].seed
    item = make(seed, name, number, _STATE["cases"])
    problems, results = run_input(item)
    if not results:
        return "%d:%s:%d" % (seed, name, number), item.case_id, [], "not written", [0, 0, 0, 0]
    return ("%d:%s:%d" % (seed, name, number), item.case_id, problems, summary(results[1].outcome),
            [r.seconds for r in results] + [r.memory for r in results])


def allowed_flip(item: Input, place: tuple[str, str], at: int) -> bool:
    """Octets of a zip that no rule of v1 section 11.9 constrains; every other octet matters."""
    if place != ("data", "") or item.target == "record":
        return False
    data = item.data or b""
    position = 0
    while data[position:position + 4] == b"PK\3\4":  # the vectors have no descriptors
        name, extra = struct.unpack_from("<HH", data, position + 26)
        room = struct.unpack_from("<I", data, position + 18)[0]
        if at < position + 30 + name + extra + room:
            return at - position in (4, 5, 10, 11, 12, 13)  # version needed, time, date
        position += 30 + name + extra + room
    while data[position:position + 4] == b"PK\1\2":
        name, extra, comment = struct.unpack_from("<HHH", data, position + 28)
        if at < position + 46 + name + extra + comment:
            # Made by, version (up to 63), time, date, internal and external attributes.
            return at - position in (4, 5, 6, 12, 13, 14, 15, 36, 37, 38, 39, 40, 41)
        position += 46 + name + extra + comment
    return False


def flip_jobs(cases: list[Any], count: int, seed: int) -> list[tuple[int, tuple[str, str], int, int]]:
    jobs = []
    for index, case in enumerate(cases):
        if case.exit_code != 0:
            continue
        item = Input(case)
        rnd = random.Random("%d:flip:%s" % (seed, case.id))
        places = [("files", n) for n in item.files] if item.data is None else [("data", "")]
        for turn in range(count):
            place = places[turn % len(places)] if turn < len(places) else rnd.choice(places)
            data = item.get(place)
            if data:
                jobs.append((index, place, rnd.randrange(len(data)), 1 << rnd.randrange(8)))
    return jobs


def one_flip(job: tuple[int, tuple[str, str], int, int]) -> tuple[str, str, list[str], str, list[float]]:
    index, place, at, mask = job
    item = Input(_STATE["cases"][index])
    data = bytearray(item.get(place))
    data[at] ^= mask
    item.put(place, bytes(data))
    problems, results = run_input(item)
    name = "%s octet %d mask %#x" % (place[1] or place[0], at, mask)
    for who, result in zip(("first", "second"), results):
        if result.outcome.exit_code == 0 and not allowed_flip(item, place, at):
            problems.append("%s: still accepted after the flip" % who)
    return name, item.case_id, problems, summary(results[1].outcome), [r.seconds for r in results] + [
        r.memory for r in results]


def main() -> int:
    parser = argparse.ArgumentParser(description="Differential fuzzing over vectors-v2/.")
    parser.add_argument("--verifier", required=True, metavar="COMMAND")
    parser.add_argument("--against", required=True, metavar="COMMAND")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--count", type=int, default=0, help="number of mutants")
    parser.add_argument("--start", type=int, default=0, help="first mutant number")
    parser.add_argument("--classes", default=",".join(MUTATORS))
    parser.add_argument("--flips", type=int, default=0, help="byte flips for each positive case")
    parser.add_argument("--seconds", type=float, default=0, help="stop after this time")
    parser.add_argument("--jobs", type=int, default=3)
    parser.add_argument("--timeout", type=float, default=60, help="seconds for each run")
    parser.add_argument("--max-memory", type=int, default=600, metavar="MIB")
    parser.add_argument("--replay", metavar="SEED:CLASS:N")
    parser.add_argument("--save", type=Path, help="with --replay: write the input here")
    parser.add_argument("--work", type=Path, help="directory for temporary files")
    options = parser.parse_args()
    try:
        _STATE["options"] = options
        _STATE["commands"] = [parse_command(options.verifier), parse_command(options.against)]
        _STATE["cases"] = [c for c in load_cases(VECTORS)
                           if not json.loads((c.directory / "case.json").read_text()).get("heavy")]
        classes = options.classes.split(",")
        if set(classes) - set(MUTATORS) or options.jobs < 1:
            raise GateError("unknown class or bad --jobs")
        if options.replay:
            seed, name, number = options.replay.split(":")
            load_keys()
            item = make(int(seed), name, int(number), _STATE["cases"])
            problems, results = run_input(item, options.save)
            print("from", item.case_id)
            for result in results:
                print(result.outcome.exit_code, "%.2f s" % result.seconds, result.memory >> 20, "MiB",
                      result.outcome.stdout[:3000].decode(), result.outcome.stderr[:500].decode("utf-8", "replace"))
            print("\n".join(problems) or "no finding")
            return 1 if problems else 0
        if options.count + options.flips <= 0:
            raise GateError("nothing to do: give --count, --flips or --replay")
        if options.count:
            load_keys()
    except GateError as exc:
        print("[diff-fuzz] ERROR: %s" % exc, file=sys.stderr)
        return 2
    chooser = random.Random("%d:classes" % options.seed)
    names = chooser.choices(classes, [MUTATORS[c][0] for c in classes], k=options.start + options.count)
    work: list[tuple[Any, Any]] = [(one_flip, j) for j in flip_jobs(_STATE["cases"], options.flips, options.seed)]
    work += [(one_mutant, (name, n)) for n, name in enumerate(names) if n >= options.start]
    begin, done, findings = time.monotonic(), 0, 0
    kinds: Counter[str] = Counter()
    results: Counter[str] = Counter()
    slowest = [(0.0, ""), (0.0, "")]
    largest = [(0, ""), (0, "")]
    with multiprocessing.get_context("fork").Pool(options.jobs) as pool:
        for label, case_id, problems, outcome, cost in pool.imap_unordered(_call, work, chunksize=4):
            done += 1
            kinds[label.split(":")[1] if label.count(":") == 2 else "flip"] += 1
            results[outcome] += 1
            for i in range(2):
                slowest[i] = max(slowest[i], (cost[i], label))
                largest[i] = max(largest[i], (int(cost[i + 2]) >> 20, label))
            if problems:
                findings += 1
                print("FINDING %s (%s): %s" % (label, case_id, "; ".join(problems)), flush=True)
            if options.seconds and time.monotonic() - begin > options.seconds:
                pool.terminate()
                break
    print("%d of %d inputs, %d findings, %.0f s" % (done, len(work), findings, time.monotonic() - begin))
    print("inputs:", dict(kinds.most_common()))
    print("outcomes:", dict(results.most_common()))
    print("slowest (s):", slowest, "largest (MiB):", largest)
    return 1 if findings else 0


def _call(job: tuple[Callable[[Any], Any], Any]) -> Any:
    return job[0](job[1])


if __name__ == "__main__":
    sys.exit(main())
