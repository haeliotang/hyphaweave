#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Cases that attacks, differential fuzzing and the removal of single checks asked for.

Each one failed to be noticed before: two verifiers disagreed on it, or a
verifier without the check in question still passed every other case.
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass, replace
from typing import Any, Callable

import tsa
from build import (
    NOW, Event, consent, cut, entries, erasure, evidence_of, finish, grant, inception, key, load,
    make, note, pack, placeholder, raw, recovery, ref, resign, revoke, rotation, seal, withdraw, zip_bytes,
)
from cases_core import OPAQUE, alice, bob, bot, cron
from cases_more import FUTURE, LATE, PAST, ROBOT, ali, plain_grant, reuse_deflate, simple, sub
from common import MIX, SLH, canon, digest, record_digest
from harness import Expect as X
from harness import Input, add, on_dir, on_record, on_zip, policy

NOTHING = "sha384:" + "0" * 96
INVALID = "E_CONTAINER_ZIP"


# --- zip structure (8.2, Z1 to Z9) -------------------------------------------------------------


@dataclass
class Member:
    """One archive entry with every field that a case may set."""

    name: str
    data: bytes
    packed: bytes | None = None  # DEFLATE stream, or None for a stored entry
    flags: int = 0x800
    disk: int = 0
    central_extra: bytes = b""
    local_extra: bytes = b""
    tail: bytes = b""  # data descriptor; the local CRC-32 and sizes are then zero
    wide: bool = False  # the central sizes are 0xFFFFFFFF
    far: bool = False  # the central offset is 0xFFFFFFFF, in a ZIP64 field of its own
    local_sizes: int = 0  # the local size fields beside a data descriptor


def archive(members: list[Member], *, zip64: tuple[int, int] | None = None, gap: bytes = b"") -> bytes:
    """``zip64``: version made by and version needed of a ZIP64 end record; ``gap``: octets after
    the central directory."""
    out, central = bytearray(), bytearray()
    for m in members:
        stored = m.data if m.packed is None else m.packed
        name, start = m.name.encode(), len(out)
        flags = m.flags | (8 if m.tail else 0)
        how = struct.pack("<HHHHH", 20, flags, 0 if m.packed is None else 8, 0, 0x21)
        check, sizes = zlib.crc32(m.data), (len(stored), len(m.data))
        here = (0, m.local_sizes, m.local_sizes) if m.tail else (check, *sizes)
        out += b"PK\3\4" + how + struct.pack("<IIIHH", *here, len(name), len(m.local_extra))
        out += name + m.local_extra + stored + m.tail
        extra = m.central_extra + (field(1, struct.pack("<Q", start)) if m.far else b"")
        shown = (0xFFFFFFFF, 0xFFFFFFFF) if m.wide else sizes
        central += b"PK\1\2" + struct.pack("<H", 0x0314) + how + struct.pack("<III", check, *shown)
        central += struct.pack("<HHHHHII", len(name), len(extra), 0, m.disk, 0, 0o100644 << 16,
                               0xFFFFFFFF if m.far else start)
        central += name + extra
    start, count = len(out), len(members)
    out += central + gap
    if zip64:
        at = len(out)
        out += b"PK\6\6" + struct.pack("<QHHIIQQQQ", 44, *zip64, 0, 0, count, count, len(central), start)
        out += b"PK\6\7" + struct.pack("<IQI", 0, at, 1)
    return bytes(out + b"PK\5\6" + struct.pack("<HHHHIIH", 0, 0, count, count, len(central), start, 0))


def field(number: int, data: bytes) -> bytes:
    return struct.pack("<HH", number, len(data)) + data


def descriptor(m: Member, form: str = "<III", signature: bytes = b"PK\7\x08") -> bytes:
    stored = m.data if m.packed is None else m.packed
    return signature + struct.pack(form, zlib.crc32(m.data), len(stored), len(m.data))


class Bits:
    """A DEFLATE stream bit by bit (RFC 1951 §3.1.1)."""

    def __init__(self) -> None:
        self.bits: list[int] = []

    def number(self, value: int, count: int) -> "Bits":
        self.bits += [value >> i & 1 for i in range(count)]
        return self

    def word(self, value: int, count: int) -> "Bits":
        self.bits += [value >> i & 1 for i in reversed(range(count))]
        return self

    def done(self) -> bytes:
        padded = self.bits + [0] * (-len(self.bits) % 8)
        return bytes(sum(padded[i + j] << j for j in range(8)) for i in range(0, len(padded), 8))


def words(lengths: list[int]) -> dict[int, tuple[int, int]]:
    """Canonical code words (RFC 1951 §3.2.2)."""
    out, value = {}, 0
    for size in range(1, 16):
        for symbol, length in enumerate(lengths):
            if length == size:
                out[symbol] = (value, size)
                value += 1
        value <<= 1
    return out


def dynamic(data: bytes, distances: list[int], literals: int = 257) -> bytes:
    """One dynamic block of literals whose distance code has the given lengths."""
    # A complete code of ``literals`` words of 8 and 9 bits.
    short = 512 - literals
    lengths = [8] * short + [9] * (literals - short)
    out = Bits().number(1, 1).number(2, 2).number(literals - 257, 5).number(len(distances) - 1, 5).number(15, 4)
    for symbol in (16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15):
        out.number(4 if symbol < 16 else 0, 3)
    for length in lengths + distances:
        out.word(length, 4)
    code = words(lengths)
    for octet in data:
        out.word(*code[octet])
    return out.word(*code[256]).done()


def zip_cases() -> None:
    good = X("valid", notices=OPAQUE)

    def files() -> dict[str, bytes]:
        return simple(blobs=[b"", bytes(3), b"blob"])

    def put(name: str, text: str, code: str, change: Callable[[dict[str, Member]], Any], **end: Any) -> None:
        def build() -> Input:
            members = {n: Member(n, d) for n, d in files().items()}
            change(members)
            data = archive(list(members.values()), **end)
            return on_zip(files(), [alice()], [alice()], fault=code or None, data=data)

        add("container", "zip-" + name, text, X("invalid", container=code) if code else good, build)

    def first(**over: Any) -> Callable[[dict[str, Member]], None]:
        def change(members: dict[str, Member]) -> None:
            members["manifest.json"] = replace(members["manifest.json"], **over)

        return change

    def described(form: str, signature: bytes = b"PK\7\x08", **over: Any) -> Callable[[dict[str, Member]], None]:
        def change(members: dict[str, Member]) -> None:
            m = members["manifest.json"]
            size = struct.pack("<QQ", len(m.data), len(m.data)) if over.get("wide") else b""
            members[m.name] = replace(m, tail=descriptor(m, form, signature),
                                      central_extra=field(1, size) if size else b"", **over)

        return change

    def blob(content: bytes, packed: bytes) -> Callable[[dict[str, Member]], None]:
        def change(members: dict[str, Member]) -> None:
            m = next(m for m in members.values() if m.name.startswith("blobs/") and m.data == content)
            members[m.name] = replace(m, packed=packed)

        return change

    def plus(*names: str) -> Callable[[dict[str, Member]], None]:
        return lambda members: members.update({"extra %d" % i: Member(n, b"") for i, n in enumerate(names)})

    def nothing(members: dict[str, Member]) -> None:
        pass

    entry = "E_CONTAINER_ENTRY"
    put("directory-named-as-file", "Z8: a file and a directory entry of the same path.", entry, plus("manifest.json/"))
    put("directory-twice", "Z8: the same directory entry twice.", entry, plus("records/", "records/"))
    put("directory-parent", "A directory entry outside the root.", entry, plus("../"))
    put("descriptor", "Z1: data descriptors with 4-octet sizes.", "", described("<III"))
    put("descriptor-unsigned", "Z1: a data descriptor without its signature.", "", described("<III", b""))
    put("zip64-descriptor", "Z1: the central sizes are ZIP64 values and the data descriptor has 8-octet sizes.", "",
        described("<IQQ", wide=True))
    put("zip64-descriptor-narrow", "Z1: the central sizes are ZIP64 values and the data descriptor has 4-octet sizes.",
        INVALID, described("<III", wide=True))
    put("zip64-offset-descriptor", "Z1: only the offset is a ZIP64 value; the data descriptor has 4-octet sizes.", "",
        described("<III", far=True))
    put("zip64-offset-descriptor-wide", "Z1: only the offset is a ZIP64 value; the data descriptor has 8-octet sizes.",
        INVALID, described("<IQQ", far=True))
    put("zip64-descriptor-local-sentinel", "Z1: a ZIP64 sentinel in the local header beside a data descriptor.", INVALID,
        described("<IQQ", wide=True, local_sizes=0xFFFFFFFF, local_extra=field(1, bytes(16))))
    put("encrypted-flag", "Z2: general-purpose bit 0.", INVALID, first(flags=0x801))
    put("strong-encryption-flag", "Z2: general-purpose bit 6 alone.", INVALID, first(flags=0x840))
    put("disk-sentinel", "Z3: the disk number is 0xFFFF and a ZIP64 field gives 0.", INVALID,
        first(disk=0xFFFF, central_extra=field(1, bytes(4))))
    put("extra-unknown", "Z4: complete extra fields of an unknown kind in both headers.", "",
        first(central_extra=field(0x9999, b"ab"), local_extra=field(0x9999, b"")))
    cut_short = {"length": b"\x99\x99\x05\x00ab", "header": b"abc"}
    for what, extra in cut_short.items():
        text = "Z4: the extra field ends inside " + ("a field." if what == "length" else "a field header.")
        put("extra-central-" + what, text, INVALID, first(central_extra=extra))
        put("extra-local-" + what, text + " In the local header.", INVALID, first(local_extra=extra))
    put("zip64-end-version", "Z5: the ZIP64 end record names version 6.4.", "", nothing, zip64=(64, 64))
    put("gap-before-end", "Z6: octets between the central directory and the end record.", INVALID, nothing, gap=b"gap")
    put("gap-before-zip64-end", "Z6: octets between the central directory and the ZIP64 end record.", INVALID, nothing,
        gap=b"gap", zip64=(45, 45))
    for name, end in (("zip-empty", {}), ("zip-empty-zip64", {"zip64": (45, 45)})):
        add("container", name, "Z7: an archive without entries%s." % (", with ZIP64 records" if end else ""),
            X("invalid", container="E_MANIFEST_MISSING"),
            lambda end=end: on_zip({}, [alice()], [alice()], fault="E_MANIFEST_MISSING", data=archive([], **end)))
    fixed = Bits().number(1, 1).number(1, 2)
    put("deflate-empty", "Z9: an empty file as a stream of one empty block.", "", blob(b"", b"\x03\x00"))
    put("deflate-no-octets", "Z9: an empty file with the method deflate and no octets.", INVALID, blob(b"", b""))
    put("deflate-distance-too-far", "Z9: a copy from before the first octet, over zeros.", INVALID,
        blob(bytes(3), fixed.word(1, 7).word(0, 5).word(0, 7).done()))
    put("deflate-one-distance", "Z9: a distance code of one code word of one bit.", "", blob(b"blob", dynamic(b"blob", [1])))
    put("deflate-no-distance", "Z9: a distance code without a code word.", "", blob(b"blob", dynamic(b"blob", [0])))
    put("deflate-incomplete-distance", "Z9: a distance code of one code word of two bits.", INVALID,
        blob(b"blob", dynamic(b"blob", [2])))
    put("deflate-31-distances", "Z9: a complete distance code of 31 symbols.", INVALID,
        blob(b"blob", dynamic(b"blob", [5] * 30 + [4])))
    put("deflate-287-literals", "Z9: a complete literal and length code of 287 symbols.", INVALID,
        blob(b"blob", dynamic(b"blob", [1], 287)))
    put("deflate-trailing-octet", "Z9: an octet after the final block.", INVALID, blob(b"blob", dynamic(b"blob", [1]) + b"\0"))

    def weight(total: int) -> bytes:
        """Record files of one octet each time: `[`, `{` and `,` count alike."""
        parts, number = [], 0
        while total:
            size = min(total, 1_048_576)
            parts.append(("records/%096x.json" % number, b"[{,"[number % 3 : number % 3 + 1] * size))
            total, number = total - size, number + 1
        return zip_bytes(parts, deflate=reuse_deflate())

    for name, total, code in (("at-limit", 10_000_000, "E_MANIFEST_MISSING"), ("over-limit", 10_000_001, "E_CONTAINER_SIZE")):
        add("container", "json-weight-" + name, "The JSON weight is %d." % total, X("invalid", container=code),
            lambda total=total, code=code: on_zip({}, [alice()], [alice()], fault=code, data=weight(total)))


# --- containers --------------------------------------------------------------------------------


def container_cases() -> None:
    def put(name: str, text: str, expect: X, build: Callable[[], Input], category: str = "container") -> None:
        add(category, name, text, expect, build)

    def resigned(change: Callable[[dict[str, Any]], Any], **over: Any) -> Input:
        files = pack([note(alice()), note(alice(), "two")], alice(), **over)
        return on_dir(resign(files, change, [alice().signer("manifest")]), [alice()], [alice()])

    schema = X("invalid", container="E_MANIFEST_SCHEMA")
    put("records-unsorted", "The records of the manifest are in the wrong order.", schema,
        lambda: resigned(lambda m: m["records"].reverse()))
    put("blobs-unsorted", "The blobs of the manifest are in the wrong order.", schema,
        lambda: resigned(lambda m: m["blobs"].reverse(), blobs=[b"1", b"2"]))

    def other_digest() -> Input:
        claimed = "1" * 96
        files = simple()
        path = next(p for p in files if p.startswith("records/"))
        files["records/" + claimed + ".json"] = files.pop(path)
        files = resign(files, lambda m: m["records"][0].update(digest="sha384:" + claimed), [alice().signer("manifest")])
        return on_dir(files, [alice()], [alice()])

    entry = X("invalid", "E_RECORD_ENTRY")
    put("entry-digest", "The manifest entry and the file name have another record digest than the file.", entry, other_digest)
    put("entry-kind", "The manifest entry has another kind than the record.", entry, lambda: on_dir(
        resign(simple(), lambda m: m["records"][0].update(kind="demo.other"), [alice().signer("manifest")]),
        [alice()], [alice()]))

    def unknown_previous() -> Input:
        before = canon(load(simple()["manifest.json"]) | {"format": "weave-record/3"})
        return on_dir(simple(previous=(before, digest("manifest", before))), [alice()], [alice()])

    put("previous-other-format", "The previous manifest has another format than the link names.",
        X("invalid", container="E_PREVIOUS_LINK"), unknown_previous)

    def loose() -> dict[str, Any]:
        return note(alice(), "loose", stage="proposed", sign=False)

    def main(target: dict[str, Any]) -> dict[str, Any]:
        return note(alice(), "main", refs=[{"ref": ref(target), "rel": "supersedes"}])

    put("unsigned-context-record", "A reference to an unsigned record that is only in --context: the container does not "
        "speak for it.", X("valid", notices=OPAQUE),
        lambda: on_dir(pack([main(loose())], alice()), [alice()], [alice(), loose()]), "reference")

    def own_copy() -> Input:
        smaller, larger = sorted([raw(loose()), raw(loose()) + b"\n"], key=lambda data: digest("file", data))
        files = pack([main(loose()), loose()], alice())
        path = "records/" + record_digest(loose())[7:] + ".json"
        files[path] = larger

        def fix(manifest: dict[str, Any]) -> None:
            for row in manifest["records"]:
                if row["id"] == "loose":
                    row["file_digest"] = digest("file", larger)

        return on_dir(resign(files, fix, [alice().signer("manifest")]), [alice()], [alice(), smaller])

    put("unsigned-target-and-context-copy", "An unsigned record of the target and a copy in --context with the smaller file "
        "digest: the target's own file is looked up.", X("valid", notices=OPAQUE + " N_CONTAINER_ONLY"), own_copy, "reference")

    def detached() -> Input:
        body = {"blob": digest("blob", b"x"), "digest": NOTHING, "form": "zip", "size": 1}
        return on_dir(pack([main(seal(alice(), body))], alice(), blobs=[b"x"]), [alice()], [alice(), seal(alice(), body)])

    put("context-seal-not-checked", "A seal that is only in --context is not compared with a blob of the container.",
        X("valid", notices=OPAQUE), detached, "seal")


# --- grants, consent and erasure ---------------------------------------------------------------


def authority_cases() -> None:
    def put(name: str, text: str, expect: X, build: Callable[[], Input], category: str = "grant") -> None:
        add(category, name, text, expect, build)

    def act(g: dict[str, Any], *context: Any, anchors: Any = (), **over: Any) -> Input:
        return on_record(note(bot(), grant=g, **over), [alice(), *anchors], [alice(), bot(), g, *context])

    def odd(**inside: Any) -> dict[str, Any]:
        """A grant to ``sub`` that names the inception of ``bot``."""
        return grant(alice(), sub(), inside={"grantee": {"identity": sub().who, "inception": bot().digest}} | inside)

    grantee = X("invalid", "E_GRANT_GRANTEE")
    put("root-of-cosigner", "The grant names the cosigning agent and not the actor: it is no root for either.", grantee,
        lambda: on_record(note(bot(), grant=grant(alice(), sub()), signers=[bot().signer(), sub().signer()]),
                          [alice()], [alice(), bot(), sub(), grant(alice(), sub())]))
    put("root-other-grantee", "The grant names another agent and the actor has no anchor.", grantee,
        lambda: act(grant(alice(), sub()), sub()))
    put("root-same-inception", "The grant names the inception of the actor, which has no anchor, under another identity.",
        grantee, lambda: act(odd()))
    put("grantee-same-inception", "The grant names the inception of the anchored actor under another identity.", grantee,
        lambda: act(odd(), anchors=[bot()]))

    def broken_revocation() -> dict[str, Any]:
        body = {"action": "revoke", "revoke": {"at": PAST, "cause": "ended", "grant": ref(plain_grant(), id="other"), "reason": None}}
        return make(alice(), "weave.grant", body, "revocation")

    put("revocation-invalid-ignored", "A revocation by the granter that is itself invalid (its reference has another id).",
        X("valid", notices=ROBOT + " N_REVOCATION_IGNORED"), lambda: act(plain_grant(), broken_revocation()))
    put("revocation-as-organization", "A revocation by the granter under another actor type is none, and there is no notice.",
        X("valid", notices=ROBOT),
        lambda: act(plain_grant(), revoke(alice(), plain_grant(), PAST, actor={"identity": alice().who, "type": "organization"})))

    def parent() -> dict[str, Any]:
        return grant(alice(), bot(), inside={"depth": 1, "valid_until": FUTURE})

    put("exceeds-end", "A delegated grant ends after its parent.", X("invalid", "E_GRANT_EXCEEDS"), lambda: on_record(
        grant(bot(), sub(), "child", inside={"valid_until": "2029-01-01T00:00:00.000Z"}, parent=parent()),
        [alice()], [alice(), bot(), parent()]))

    for name, text, inside in (
        ("grant-kinds-twice", "A grant with a kind twice.", {"kinds": ["demo.note", "demo.note"]}),
        ("grant-actions-twice", "A grant with an action twice.", {"actions": ["accept", "accept"]}),
        ("grant-scope-twice", "A grant with a scope string twice.", {"scope": ["notes", "notes"]}),
        ("grant-depth-8", "A grant of depth 8.", {"depth": 8}),
    ):
        put(name, text, X("invalid", "E_KIND_BODY_SCHEMA"), lambda inside=inside: on_record(
            grant(alice(), bot(), inside=inside), [alice()], [alice(), bot()]), "envelope")

    put("revoked-by-program", "A program withdraws a consent that it gave.", X("invalid", "E_CONSENT_ACTOR"), lambda: on_record(
        withdraw(cron(), consent(cron()), PAST), [cron()], [cron(), consent(cron())]), "consent")

    def gone() -> dict[str, Any]:
        return note(alice(), "gone")

    def proof() -> dict[str, Any]:
        return erasure(alice(), gone())

    for name, over in (
        ("origin", lambda: {"origin": {"instance": alice().who, "project": "other"}}),
        ("id", lambda: {"id": "other"}),
        ("digest", lambda: {"digest": NOTHING}),
    ):
        put("mismatch-" + name, "Only the %s of the placeholder differs from the erasure record." % name,
            X("invalid", "E_ERASE_MISMATCH"),
            lambda over=over: on_record(placeholder(gone(), proof(), **over()), [alice()], [alice(), proof()]), "erasure")

    def accept_only() -> dict[str, Any]:
        return grant(alice(), bot(), inside={"actions": ["accept"], "kinds": ["weave.erasure"]})

    put("by-agent-without-erase", "An erasure by an agent whose grant has accept and not erase.",
        X("invalid", "E_GRANT_SCOPE"), lambda: on_record(
            erasure(bot(), gone(), grant=accept_only()), [alice()], [alice(), bot(), accept_only()]), "erasure")


# --- identities --------------------------------------------------------------------------------


def identity_cases() -> None:
    def put(name: str, text: str, expect: X, build: Callable[[], Input], category: str = "identity") -> None:
        add(category, name, text, expect, build)

    def event(name: str, text: str, code: str, build: Callable[[], Event], owner: Callable[[], Event] = bob,
              verdict: str = "invalid", category: str = "identity") -> None:
        put(name, text, X(verdict, code), lambda: on_record(build().record, [owner()], [owner()]), category)

    def anchored(event_: Event, digest_: str, **over: Any) -> dict[str, Any]:
        value = policy([event_], **over)
        value["anchors"][0]["inception"] = digest_
        return value

    log = X("unverifiable", "E_IDENTITY_LOG")
    put("anchor-names-foreign-event", "The anchor of alice names the inception event of bob.", log, lambda: on_record(
        note(alice()), context=[alice(), bob()], policy_=anchored(alice(), bob().digest)))
    put("anchor-names-rotation", "The anchor names a rotation event.", log, lambda: on_record(
        note(rotation(alice())), context=[rotation(alice())], policy_=anchored(alice(), rotation(alice()).digest)))

    def adopted() -> dict[str, Any]:
        """An event of eve that continues the log of alice, signed by alice's control key."""
        e = rotation(alice())
        return Event("eve", "human", e.body, e.keys, [alice().keys["control"], e.keys["record"]], alice()).record

    put("predecessor-of-other-identity", "An event whose predecessor belongs to another identity.", log,
        lambda: on_record(adopted(), [alice()], [alice()]))

    wrong, order = "E_IDENTITY_EVENT", "E_IDENTITY_SUCCESSION"
    event("cutoff-for-control-key", "A rotation declares a cutoff for the control key that it replaces.", order,
          lambda: rotation(alice(), "control", cutoffs={alice().keys["control"]: ("compromised", PAST)}), alice)
    event("cutoff-for-kept-key", "A rotation declares a cutoff for a key that it keeps.", wrong,
          lambda: rotation(alice(), "control", cutoffs={alice().keys["record"]: ("compromised", PAST)}), alice)
    event("planned-recovery-history-cutoff", "A planned recovery with a history_cutoff.", wrong,
          lambda: recovery(bob(), "planned", history=PAST))
    event("class-not-actor-type", "The inception of a human by an actor of type organization.", wrong,
          lambda: inception("bob", actor={"identity": bob().who, "type": "organization"}))
    event("recovery-keeps-key", "A recovery keeps the old record key.", order, lambda: recovery(
        bob(), "planned", keys={"control": key("bob/control-r1"), "record": bob().keys["record"]}))
    event("recovery-skips-epoch", "A recovery skips an epoch.", order, lambda: recovery(bob(), body={"epoch": 2}))

    def committed_to_control() -> Event:
        keys = {"control": key("bob/control-x", SLH), "record": key("bob/record-x", SLH)}
        return recovery(bob(), "algorithm-failure", history=PAST, keys=keys, body={"recovery": keys["control"].id})

    event("recovery-commits-to-control-key", "A fallback recovery commits to its own control key.", wrong, committed_to_control)
    event("rotation-two-suites", "A rotation to a record key of the other suite.", wrong, lambda: rotation(
        bob(), keys={"control": bob().keys["control"], "record": key("bob/record-x", SLH)}))
    event("recovery-two-suites", "A planned recovery with keys of two suites.", wrong, lambda: recovery(
        bob(), "planned", keys={"control": key("bob/control-m", MIX), "record": key("bob/record-m", SLH)}))
    event("inception-with-cutoff", "An inception with a cutoff.", wrong, lambda: inception(
        "bob", body={"cutoffs": cut({key("bob/none"): ("compromised", PAST)})}))

    def two_controls() -> Event:
        second, old = key("bob/control-second"), bob().keys
        rows = sorted(entries(old) + entries({"control": second}), key=lambda row: row["key"])
        return rotation(bob(), keys=dict(old), body={"keys": rows}, signers=[old["control"], second])

    event("rotation-two-control-keys", "A rotation with two control keys.", wrong, two_controls)
    event("rotation-with-reason", "A rotation with a reason.", wrong, lambda: rotation(bob(), body={"reason": "planned"}))
    event("rotation-with-history-cutoff", "A rotation with a history_cutoff.", wrong,
          lambda: rotation(bob(), body={"history_cutoff": PAST}))
    event("cutoffs-unsorted", "A rotation with cutoffs in the wrong order.", "E_KIND_BODY_SCHEMA", lambda: rotation(
        alice(), "record manifest", body={"cutoffs": cut({
            alice().keys["record"]: ("retired", PAST), alice().keys["manifest"]: ("retired", PAST)})[::-1]}), alice)
    put("keys-unsorted", "An inception with keys in the wrong order.", X("invalid", "E_KIND_BODY_SCHEMA"),
        lambda: on_record(inception("bob", body={"keys": entries(bob().keys)[::-1]}).record, [bob()]))

    def foreign_signers() -> Input:
        plain = {k: v for k, v in bob().record.items() if k not in ("signers", "sigs")}
        record = finish(plain, "identity-event", [(alice().who, None, k) for k in bob().keys.values()])
        return on_record(record, policy_=anchored(bob(), record_digest(record)))

    put("signer-of-other-identity", "The signer entries of an inception name another identity.",
        X("invalid", "E_ENV_SIGNERS"), foreign_signers)

    def siblings() -> Input:
        keys = {**alice().keys, "record": key("alice/shared")}
        both = [rotation(alice(), keys=keys), rotation(alice(), tag="b", keys=keys)]
        chosen = min(both, key=lambda e: e.digest)
        value = policy([(alice(), chosen)])
        return on_record(note(chosen), context=[alice(), *both], policy_=value)

    put("siblings-share-key", "Two sibling rotations bring in the same new key; the pin selects one.",
        X("valid", notices=OPAQUE, limits="L_IDENTITY_CONFLICT"), siblings)

    def after_failure() -> Event:
        return recovery(rotation(alice()), "algorithm-failure", history=PAST)

    put("rotation-settled-by-recovery", "A fallback recovery settles a composite rotation although the suite is prohibited.",
        X("valid", notices=OPAQUE), lambda: on_record(
            note(after_failure()), [alice()], [after_failure()], mix=("prohibited", None)))


# --- evidence and policy -----------------------------------------------------------------------


def evidence_cases() -> None:
    def put(name: str, text: str, expect: X, build: Callable[[], Input], category: str = "evidence") -> None:
        add(category, name, text, expect, build)

    def stamped(**spec: Any) -> Input:
        rules = {"now": spec.pop("now")} if "now" in spec else {}
        trust = [(spec.get("key", "rsa"), spec.get("variant", ""), None)]
        return on_dir(simple(stamps=[spec]), [alice()], [alice()], tsa_=trust, **rules)

    def defect(name: str, text: str, code: str, **spec: Any) -> None:
        put("receipt-" + name, text, X("invalid", container=code, notices=OPAQUE), lambda: stamped(**spec))

    good = X("valid", notices=OPAQUE)
    schema, imprint, method, cms = "E_TS_SCHEMA", "E_TS_IMPRINT", "E_TS_ALGORITHM", "E_TS_CMS"
    defect("rsa-1024", "The authority has an RSA key of 1024 bits.", method, key="rsa-1024")
    defect("rsa-exponent-3", "The authority has an RSA key with the exponent 3.", method, key="rsa-e3")
    defect("key-unused-bits", "The key of the certificate is a BIT STRING with an unused bit.", method, key="p384",
           variant="unused-bits")
    defect("ml-dsa-digest-parameters", "id-ml-dsa-65 with NULL parameters of the digest algorithm.", schema,
           key="ml-dsa-65", digest="sha512", fault="pq-digest-parameters")
    defect("slh-dsa-digest-parameters", "id-slh-dsa-sha2-192s with NULL parameters of the digest algorithm.", schema,
           key=tsa.SLH, digest="sha512", fault="pq-digest-parameters")
    defect("imprint-oid", "The right 48 octets under the name of SHA-512.", imprint, fault="imprint-oid")
    defect("content-type", "The contentType attribute names another type.", cms, fault="content-type")
    for name in ("content-type", "message-digest", "ess"):
        defect("twice-" + name, "The attribute %s occurs twice." % (
            {"content-type": "contentType", "message-digest": "messageDigest", "ess": "signingCertificateV2"}[name]),
            cms, fault="twice-" + name)
    put("receipt-issuer-serial", "The ESSCertIDv2 has the right issuerSerial.", good, lambda: stamped(form="issuer-serial"))
    defect("ess-serial", "issuerSerial has another serial number.", cms, fault="ess-serial")
    defect("ess-issuer", "issuerSerial has another issuer.", cms, fault="ess-issuer")
    defect("ess-issuer-uri", "issuerSerial names the issuer by a URI only.", cms, fault="ess-issuer-uri")
    defect("certificate-malformed", "The certificate that issuer and serial number name is malformed after them.", schema,
           variant="bad-extension")
    put("receipt-key-id", "The signer is named by a subjectKeyIdentifier.", good,
        lambda: stamped(form="key-id", variant="key-id"))
    defect("key-id-malformed", "The only certificate with the key identifier is malformed: none is named.", cms,
           form="key-id", variant="key-id-bad-extension")
    end = "2049-12-31T23:59:59.000Z"
    put("receipt-last-second", "genTime is notAfter of the certificate.", good,
        lambda: stamped(gen_time=end, now="2050-01-01T00:00:00.000Z"))
    for digits in (".0001", ".0000001"):
        defect("after-end-" + digits[1:], "genTime is %s s after notAfter; it is not truncated." % ("0" + digits),
               "E_TS_CERT", gen_time=end, fraction=digits)
    last = "9999-12-31T23:59:59"
    put("receipt-upper-after-9999", "The upper bound is after the year 9999: the receipt is unusable.",
        X("valid", notices=OPAQUE, limits="L_TS_NO_EVIDENCE"), lambda: stamped(
            variant="to-9999", gen_time=last + ".000Z", accuracy=(1, None, None), now=last + ".999Z"))

    def not_renewed() -> Input:
        old = evidence_of(simple(stamps=[{}]))
        files = simple(carried=[old], stamps=[{"key": "p384", "gen_time": "2027-02-10T00:00:00.000Z"}])
        return on_dir(files, [alice()], [alice()], tsa_=[("rsa", "", PAST), ("p384", "", None)])

    put("own-sha384-renews-no-set", "A sha384 receipt of the container renews no carried receipt.",
        X("valid", notices=OPAQUE, limits="L_TS_NO_EVIDENCE"), not_renewed)

    def other_manifest() -> Input:
        part = evidence_of(simple(stamps=[{}]))
        attestation = load(part["manifest.sig.json"])
        part["manifest.sig.json"] = canon(attestation | {"digest": NOTHING})
        return on_dir(simple(carried=[part]), [alice()], [ali()], tsa_=[("rsa", "", None)])

    put("carried-attestation-other-digest", "The carried attestation names another manifest digest.",
        X("invalid", "E_KEY_CUTOFF", "E_EVIDENCE_SET"), other_manifest)

    def larger_copy() -> Input:
        g = plain_grant()
        other, proven = sorted([raw(g), raw(g) + b"\n"], key=lambda data: digest("file", data))
        old = pack([proven], alice(), stamps=[{}], meta=g)
        return on_dir(pack([note(bot(), grant=g)], alice(), carried=[evidence_of(old)]), [alice()],
                      [ali(), bot(), other, proven], tsa_=[("rsa", "", None)])

    put("copy-with-evidence-larger-digest", "Two copies of a grant of a compromised key; only the one with the larger file "
        "digest has evidence.", X("valid", notices=ROBOT), larger_copy)

    def after_digest_cutoff(at: str, **spec: Any) -> Input:
        return on_dir(pack([note(alice()), alice().record], alice(), stamps=[spec]), [alice()],
                      tsa_=[("rsa", "", None)], digest_cutoff=at)

    late = X("unverifiable", container="E_DIGEST_CUTOFF", notices=OPAQUE)
    put("digest-cutoff-late-sha512", "The only sha512 receipt is from after the digest cutoff.", late,
        lambda: after_digest_cutoff(PAST, hash="sha512", gen_time=LATE))
    put("digest-cutoff-now", "evaluation_time is the digest cutoff.", late, lambda: after_digest_cutoff(NOW))

    def version_zero() -> Input:
        return Input("record", raw(note(alice())), None, policy([alice()], version=0), {"01.json": raw(alice().record)})

    put("policy-version-0", "The policy has version 0. Exit code 2, no report.", X("usage"), version_zero, "usage")


def register() -> None:
    zip_cases()
    container_cases()
    authority_cases()
    identity_cases()
    evidence_cases()
