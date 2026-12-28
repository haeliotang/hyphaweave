#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Test identities, records, containers and zip files of ``weave-record/2``.

Every key is a public test key: its seed is a hash of its published name, and
every signature is deterministic.  Never use any of them for anything else.
"""

from __future__ import annotations

import copy
import hashlib
import os
import struct
import zlib
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

import tsa
from common import (
    ED_LABEL,
    FORMAT,
    MIX,
    SLH,
    b64,
    canon,
    digest,
    edcraft,
    imprint,
    key_id,
    manifest_digest,
    message,
    record_digest,
    representative,
)

from Crypto.PublicKey import MLDSA, SLHDSA
from Crypto.Signature import mldsa, slhdsa

SEED = "hyphaweave v2 public test key/"
WHEN = "2027-01-10T08:00:00.000Z"
NOW = "2027-06-01T00:00:00.000Z"
STAMP = "2027-02-01T00:00:00.000Z"
LATER = "2028-01-01T00:00:00.000Z"
PROJECT = "demo"

# Optional, for development only: a directory that keeps SLH-DSA signatures between runs.
CACHE = os.environ.get("HYPHAWEAVE_V2_SIGNATURE_CACHE")


class Key:
    """A named test key of one suite."""

    def __init__(self, name: str, suite: str) -> None:
        self.name, self.suite = name, suite
        seed = (SEED + suite + "/" + name).encode()
        if suite == MIX:
            self.pq = MLDSA.construct(
                param_set=MLDSA.ParamSet.ML_DSA_65, seed=hashlib.sha256(seed + b"/ml-dsa-65").digest()
            )
            self.ed = hashlib.sha256(seed + b"/ed25519").digest()
            self.public = self.pq.pk + edcraft.public_from_seed(self.ed)
        else:
            parts = [hashlib.shake_256(seed + b"/%d" % i).digest(24) for i in range(3)]
            self.pq = SLHDSA.generate(
                param_set=SLHDSA.ParamSet.SLH_DSA_SHA2_192s, randfunc=lambda n: parts.pop(0)
            )
            self.public = self.pq.pk
        self.id = key_id(suite, self.public)

    def sign(self, msg: bytes) -> bytes:
        if self.suite == MIX:
            rep = representative(msg)
            return self.sign_pq(rep) + self.sign_ed(rep)
        store = Path(CACHE) / hashlib.sha256(self.public + msg).hexdigest() if CACHE else None
        if store and store.is_file():
            return store.read_bytes()
        value = slhdsa.new(self.pq, context=b"weave-record/2", deterministic=True).sign(msg)
        if store:
            store.parent.mkdir(parents=True, exist_ok=True)
            store.write_bytes(value)
        return value

    def sign_pq(self, rep: bytes, context: bytes = ED_LABEL) -> bytes:
        return mldsa.new(self.pq, context=context, deterministic=True).sign(rep)

    def sign_ed(self, rep: bytes) -> bytes:
        return edcraft.sign_seed(self.ed, rep)[1]


@lru_cache(maxsize=None)
def key(name: str, suite: str = MIX) -> Key:
    return Key(name, suite)


def identity(name: str) -> str:
    return "weave-id:" + hashlib.sha256(b"hyphaweave v2 test identity/" + name.encode()).hexdigest()


def finish(record: dict[str, Any], purpose: str, entries: Iterable[tuple[str, str | None, Key]]) -> dict[str, Any]:
    """Set ``signers`` and ``sigs`` of a record."""
    entries = sorted(entries, key=lambda e: e[2].id)
    record = copy.deepcopy(record)
    record["signers"] = [{"event": ev, "identity": who, "key": k.id} for who, ev, k in entries]
    name = record_digest(record)
    record["sigs"] = [
        {"key": k.id, "value": b64(k.sign(message(purpose, who, ev, k.id, name)))} for who, ev, k in entries
    ]
    return record


class Event:
    """One event of a test identity with the private keys of its state."""

    def __init__(self, name: str, cls: str, body: dict[str, Any], keys: dict[str, Key], signers: list[Key],
                 before: "Event | None" = None, tag: str = "", **over: Any) -> None:
        self.name, self.cls, self.keys, self.before = name, cls, keys, before
        self.who = identity(name)
        record = {
            "actor": {"identity": self.who, "type": cls},
            "body": body,
            "format": FORMAT,
            "id": "%s-event-%d%s" % (name, body["seq"], "-" + tag if tag else ""),
            "kind": "weave.identity",
            "origin": {"instance": self.who, "project": PROJECT},
            "recorded_at": WHEN,
            "stage": "accepted",
        } | over
        self.record = finish(record, "identity-event", [(self.who, None, k) for k in signers])
        self.digest = record_digest(self.record)

    @property
    def body(self) -> dict[str, Any]:
        return self.record["body"]

    @property
    def root(self) -> "Event":
        return self.before.root if self.before else self

    def log(self) -> list[dict[str, Any]]:
        """This event and all its ancestors, oldest first."""
        return (self.before.log() if self.before else []) + [self.record]

    def signer(self, purpose: str = "record") -> tuple[str, str, Key]:
        return (self.who, self.digest, self.keys[purpose])


def entries(keys: dict[str, Key], until: dict[str, str] | None = None) -> list[dict[str, Any]]:
    out = [
        {
            "key": k.id,
            "public_key": b64(k.public),
            "purpose": purpose.split("-")[0],
            "valid_until": (until or {}).get(purpose),
        }
        for purpose, k in keys.items()
    ]
    return sorted(out, key=lambda e: e["key"])


def inception(name: str, cls: str = "human", purposes: str = "control record", *,
              until: dict[str, str] | None = None, body: dict[str, Any] | None = None,
              signers: list[Key] | None = None, keys: dict[str, Key] | None = None, tag: str = "",
              **over: Any) -> Event:
    keys = keys or {p: key("%s/%s-0%s" % (name, p, tag)) for p in purposes.split()}
    value = {
        "type": "inception", "class": cls, "seq": 0, "epoch": 0, "prev": None,
        "keys": entries(keys, until), "recovery": key(name + "/recovery-0", SLH).id,
        "recovery_key": None, "reason": None, "cutoffs": [], "history_cutoff": None,
    } | (body or {})
    return Event(name, cls, value, keys, signers if signers is not None else list(keys.values()), tag=tag, **over)


def cut(entries_: dict[Key, tuple[str, str]]) -> list[dict[str, Any]]:
    """``cutoffs`` from {key: (reason, at)}."""
    out = [{"at": at, "key": k.id, "reason": reason} for k, (reason, at) in entries_.items()]
    return sorted(out, key=lambda c: c["key"])


def rotation(p: Event, change: str = "record", tag: str = "", *, cutoffs: Any = None,
             body: dict[str, Any] | None = None, signers: list[Key] | None = None,
             keys: dict[str, Key] | None = None, until: dict[str, str] | None = None, **over: Any) -> Event:
    """A rotation that replaces the keys of the purposes in ``change``."""
    seq = p.body["seq"] + 1
    suite = p.keys["control"].suite
    new = keys or dict(p.keys) | {
        c: key("%s/%s-%d%s" % (p.name, c, seq, tag), suite) for c in change.split()
    }
    value = p.body | {
        "type": "rotation", "seq": seq, "prev": p.digest, "keys": entries(new, until),
        "recovery_key": None, "reason": None, "cutoffs": cut(cutoffs or {}), "history_cutoff": None,
    } | (body or {})
    if signers is None:
        fresh = [k for k in new.values() if k not in p.keys.values()]
        signers = list(dict.fromkeys([p.keys["control"], *fresh]))
    return Event(p.name, p.cls, value, new, signers, p, tag, **over)


def recovery(p: Event, reason: str = "key-compromise", tag: str = "", *, suite: str | None = None,
             cutoffs: Any = None, history: str | None = None, body: dict[str, Any] | None = None,
             signers: list[Key] | None = None, keys: dict[str, Key] | None = None,
             reserve: Key | None = None, **over: Any) -> Event:
    epoch, seq = p.body["epoch"] + 1, p.body["seq"] + 1
    suite = suite or (SLH if reason == "algorithm-failure" else MIX)
    new = keys or {c: key("%s/%s-r%d%s" % (p.name, c, epoch, tag), suite) for c in p.keys}
    if cutoffs is None and reason == "key-compromise" and history is None:  # 5.4: the owner states one
        cutoffs = {k: ("retired", LATER) for c, k in p.keys.items() if c.split("-")[0] != "control"}
    used = reserve or key("%s/recovery-%d" % (p.name, p.body["epoch"]), SLH)
    value = p.body | {
        "type": "recovery", "seq": seq, "epoch": epoch, "prev": p.digest, "keys": entries(new),
        "recovery": key("%s/recovery-%d%s" % (p.name, epoch, tag), SLH).id,
        "recovery_key": {"key": used.id, "public_key": b64(used.public)},
        "reason": reason, "cutoffs": cut(cutoffs or {}), "history_cutoff": history,
    } | (body or {})
    return Event(p.name, p.cls, value, new, signers or [used, *new.values()], p, tag, **over)


def deactivation(p: Event, cutoffs: Any, *, body: dict[str, Any] | None = None, final: bool = False,
                 tag: str = "", signers: list[Key] | None = None, **over: Any) -> Event:
    """The end of a log, signed by the control key or, if ``final``, by the recovery key."""
    used = key("%s/recovery-%d" % (p.name, p.body["epoch"]), SLH)
    value = p.body | {
        "type": "deactivation", "seq": p.body["seq"] + 1, "prev": p.digest, "keys": [],
        "recovery_key": None, "reason": None, "cutoffs": cut(cutoffs), "history_cutoff": None,
    } | ({"epoch": p.body["epoch"] + 1, "recovery_key": {"key": used.id, "public_key": b64(used.public)}}
         if final else {}) | (body or {})
    return Event(p.name, p.cls, value, {}, signers or [used if final else p.keys["control"]], p, "end" + tag, **over)


# --- records -----------------------------------------------------------------------------------


def ref(record: dict[str, Any], **over: Any) -> dict[str, Any]:
    return {
        "digest": record_digest(record), "id": record["id"], "kind": record["kind"], "origin": record["origin"],
    } | over


def make(who: Event, kind: str, body: Any, name: str, *, signers: list[tuple[str, str, Key]] | None = None,
         grant: dict[str, Any] | None = None, behalf: str | None = None, idem: str | None = None,
         sign: bool = True, **over: Any) -> dict[str, Any]:
    """A signed ordinary record of the identity state ``who``."""
    actor = {"identity": who.who, "type": who.cls}
    if who.cls == "agent":
        actor |= {
            "grant": ref(grant),
            "idempotency_key": idem or name,
            "model": "test/model@1",
            "on_behalf_of": behalf or grant["actor"].get("on_behalf_of", grant["actor"]["identity"]),
        }
    record = {
        "actor": actor, "body": body, "format": FORMAT, "id": name, "kind": kind,
        "origin": {"instance": who.who, "project": PROJECT}, "recorded_at": WHEN, "stage": "accepted",
    } | over
    if not sign:
        return record | {"signers": [], "sigs": []}
    return finish(record, "record", signers if signers is not None else [who.signer()])


def note(who: Event, name: str = "note", *, text: Any = "hello", **over: Any) -> dict[str, Any]:
    return make(who, "demo.note", {"text": text}, name, **over)


def grant(who: Event, to: Event, name: str = "grant", *, inside: dict[str, Any] | None = None,
          parent: dict[str, Any] | None = None, **over: Any) -> dict[str, Any]:
    body = {
        "action": "grant",
        "grant": {
            "actions": ["accept", "propose"], "depth": 0, "evidence": None,
            "grantee": {"identity": to.who, "inception": to.root.digest},
            "kinds": ["demo.note"], "remedy": None, "scope": ["notes"], "valid_until": None,
        } | (inside or {}),
    }
    return make(who, "weave.grant", body, name, grant=parent, **over)


def revoke(who: Event, target: dict[str, Any], at: str, name: str = "revocation", *, parent: Any = None,
           cause: str = "ended", **over: Any) -> dict[str, Any]:
    body = {"action": "revoke", "revoke": {"at": at, "cause": cause, "grant": ref(target), "reason": None}}
    return make(who, "weave.grant", body, name, grant=parent, **over)


def consent(who: Event, name: str = "consent", *, inside: dict[str, Any] | None = None, **over: Any) -> dict[str, Any]:
    body = {
        "data_subject": None, "purpose": "test", "scope": ["notes"], "terms": None,
        "valid_from": WHEN, "valid_until": None,
    } | (inside or {})
    return make(who, "weave.consent.granted", body, name, **over)


def withdraw(who: Event, target: dict[str, Any], at: str, name: str = "withdrawal", **over: Any) -> dict[str, Any]:
    return make(who, "weave.consent.revoked", {"at": at, "reason": None, "revokes": ref(target)}, name, **over)


def erasure(who: Event, target: dict[str, Any], name: str = "erasure", *, basis: Any = None, **over: Any) -> dict[str, Any]:
    body = {
        "basis": basis and ref(basis), "erased": ref(target), "executed_at": None,
        "reason": "retention-expired", "reason_note": None,
    }
    return make(who, "weave.erasure", body, name, **over)


def placeholder(target: dict[str, Any], proof: dict[str, Any], **over: Any) -> dict[str, Any]:
    return {
        "attestation": ref(proof), "digest": record_digest(target), "format": FORMAT,
        "id": target["id"], "kind": "weave.erased", "origin": target["origin"],
    } | over


def seal(who: Event, body: dict[str, Any], name: str = "seal", **over: Any) -> dict[str, Any]:
    return make(who, "weave.seal", {"sealed_format": "weave-record/1"} | body, name, **over)


def raw(record: Any) -> bytes:
    return record if isinstance(record, bytes) else canon(record)


# --- containers --------------------------------------------------------------------------------


def blob_path(data: bytes) -> str:
    return "blobs/sha384/" + digest("blob", data)[7:]


def sign_manifest(manifest: dict[str, Any], signers: list[tuple[str, str, Key]], purpose: str = "manifest") -> dict[str, Any]:
    data = canon(manifest)
    name = manifest_digest(data)
    return {
        "digest": name,
        "format": FORMAT,
        "signatures": [
            {"key": k.id, "value": b64(k.sign(message(purpose, who, ev, k.id, name)))}
            for who, ev, k in sorted(signers, key=lambda e: e[2].id)
        ],
        "timestamps": [],
    }


def pack(records: list[Any], by: Event | list[tuple[str, str, Key]], *, blobs: Iterable[bytes] = (),
         previous: tuple[bytes, str] | None = None, carried: Iterable[dict[str, bytes]] = (),
         stamps: Iterable[dict[str, Any]] = (), manifest: dict[str, Any] | None = None,
         meta: dict[str, Any] | None = None) -> dict[str, bytes]:
    """The files of a container.  ``stamps`` are the arguments of ``tsa.receipt``."""
    signers = [by.signer("manifest")] if isinstance(by, Event) else by
    files: dict[str, bytes] = {}
    listing = []
    for record in records:
        data = raw(record)
        value = record if isinstance(record, dict) else (meta or {})
        entry = {
            "digest": record_digest(value) if "kind" in value else value["digest"],
            "file_digest": digest("file", data),
            "id": value["id"],
            "kind": value.get("kind", "demo.note"),
        }
        listing.append(entry)
        files["records/" + entry["digest"][7:] + ".json"] = data
    for data in blobs:
        files[blob_path(data)] = data
    if previous:
        files["previous/manifest.json"] = previous[0]
    for number, part in enumerate(carried, 1):
        files |= {"evidence/%d/%s" % (number, name): data for name, data in part.items()}
    value = {
        "blobs": sorted(
            ({"digest": digest("blob", b), "size": len(b)} for b in blobs), key=lambda e: e["digest"]
        ),
        "created_at": WHEN,
        "format": FORMAT,
        "origin": {"instance": signers[0][0], "project": PROJECT},
        "previous_manifest": previous and {"digest": previous[1], "format": previous_format(previous[1])},
        "records": sorted(listing, key=lambda e: e["digest"]),
        "signers": [
            {"event": ev, "identity": who, "key": k.id} for who, ev, k in sorted(signers, key=lambda e: e[2].id)
        ],
    } | (manifest or {})
    files["manifest.json"] = canon(value)
    attestation = sign_manifest(value, signers)
    files["signatures/manifest.sig.json"] = canon(attestation)
    return stamp(files, stamps)


def previous_format(name: str) -> str:
    return FORMAT if name.startswith("sha384:") else "weave-record/1"


def stamp(files: dict[str, bytes], stamps: Iterable[dict[str, Any]], place: str = "signatures") -> dict[str, bytes]:
    """Add receipts to a container, or to a carried set (``place`` is ``evidence/<k>``)."""
    files = dict(files)
    own = place == "signatures"
    path = "signatures/manifest.sig.json" if own else place + "/manifest.sig.json"
    value = load(files[path])
    scope = files if own else {"manifest.json": files[place + "/manifest.json"]}
    done = [
        files["%s/timestamp-%d.tsr" % (place, i + 1)] for i in range(len(value["timestamps"]))
    ]
    for spec in stamps:
        spec = dict(spec)
        data = spec.pop("data", None)
        algorithm = spec.get("hash", "sha384")
        if data is None:
            data = tsa.receipt(imprint(scope, value["signatures"], done, algorithm), **spec)
        done.append(data)
        value["timestamps"].append({"digest": digest("file", data), "hash": algorithm})
        files["%s/timestamp-%d.tsr" % (place, len(done))] = data
    files[path] = canon(value)
    return files


def evidence_of(files: dict[str, bytes]) -> dict[str, bytes]:
    """What a later container carries of this one."""
    return {
        name.split("/")[-1]: data
        for name, data in files.items()
        if name == "manifest.json" or name.startswith("signatures/")
    }


def load(data: bytes) -> Any:
    import json

    return json.loads(data)


def edit(files: dict[str, bytes], path: str, change: Any) -> dict[str, bytes]:
    """``change`` maps the parsed JSON of one file, or is new bytes, or None to delete."""
    files = dict(files)
    if change is None:
        del files[path]
    elif isinstance(change, bytes):
        files[path] = change
    else:
        value = load(files[path])
        changed = change(value)
        files[path] = canon(value if changed is None else changed)
    return files


def resign(files: dict[str, bytes], change: Any, signers: list[tuple[str, str, Key]]) -> dict[str, bytes]:
    """Change the manifest and sign it again."""
    files = edit(files, "manifest.json", change)
    files["signatures/manifest.sig.json"] = canon(sign_manifest(load(files["manifest.json"]), signers))
    return files


# --- zip files ---------------------------------------------------------------------------------


def zip_bytes(entries_: Iterable[tuple[str, bytes]], *, mode: dict[str, int] | None = None,
              declared: dict[str, int] | None = None, crc: dict[str, int] | None = None,
              comment: bytes = b"", prefix: bytes = b"", local_name: dict[str, str] | None = None,
              deflate: Any = None) -> bytes:
    """A zip file.  The options build single defects; without them it is well formed."""
    out, central, count = bytearray(prefix), bytearray(), 0
    for name, data in entries_:
        count += 1
        size = (declared or {}).get(name, len(data))
        check = (crc or {}).get(name, zlib.crc32(data))
        method, packed = (8, deflate(name, data)) if deflate else (0, data)
        fields = struct.pack("<HHHHHIII", 20, 0x800, method, 0, 0x21, check, len(packed), size)
        attributes = (mode or {}).get(name, 0o100644) << 16
        encoded = name.encode()
        central += b"PK\1\2" + struct.pack("<H", 0x0314) + fields
        central += struct.pack("<HHHHHII", len(encoded), 0, 0, 0, 0, attributes, len(out)) + encoded
        local = (local_name or {}).get(name, name).encode()
        out += b"PK\3\4" + fields + struct.pack("<HH", len(local), 0) + local + packed
    start = len(out)
    out += central
    out += b"PK\5\6" + struct.pack("<HHHHIIH", 0, 0, count, count, len(central), start, len(comment)) + comment
    return bytes(out)
