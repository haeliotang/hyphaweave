#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Cases on JSON, envelopes, signatures, policy states and identities."""

from __future__ import annotations

import copy
import dataclasses
import json
from functools import lru_cache
from typing import Any, Callable

from build import (
    NOW, Key, consent, deactivation, identity, inception, key, make, note, raw, recovery, rotation,
)
from common import (
    ED_LABEL, ED_PREFIX, MIX, ROOT, SLH, b64, key_id, message, record_digest, representative, edcraft, unb64,
)
from harness import Expect as X
from harness import add, on_record

V1 = ROOT / "archive" / "v1" / "vectors" / "frozen" / "v1.0"
OPAQUE = "N_KIND_OPAQUE"
FRESH = "L_IDENTITY_FRESHNESS"


@lru_cache(maxsize=None)
def alice():
    return inception("alice", "human", "control record manifest")


@lru_cache(maxsize=None)
def bob():
    return inception("bob")


@lru_cache(maxsize=None)
def acme():
    return inception("acme", "organization")


@lru_cache(maxsize=None)
def bot():
    return inception("bot", "agent")


@lru_cache(maxsize=None)
def cron():
    return inception("cron", "program")


def changed(record: dict[str, Any], change: Callable[[dict[str, Any]], Any]) -> dict[str, Any]:
    """A copy of a record after a change that is not signed again."""
    record = copy.deepcopy(record)
    change(record)
    return record


def by_alice(record: Any, **rules: Any):
    return on_record(record, [alice()], [alice()], **rules)


# --- json --------------------------------------------------------------------------------------


def json_cases() -> None:
    def swap(old: bytes, new: bytes) -> Callable[[], Any]:
        def build():
            data = raw(note(alice()))
            assert data.count(old) == 1
            return by_alice(data.replace(old, new))

        return build

    def nested(depth: int) -> Any:
        value: Any = []
        for _ in range(depth - 1):
            value = [value]
        return value

    word = b'"text":"hello"'
    good = X("valid", notices=OPAQUE, limits="L_OFFLINE_CONTEXT L_KIND_OPAQUE " + FRESH, logs={"alice": "0/0"})
    add("json", "canonical", "A canonical signed record of a project kind.", good, lambda: by_alice(note(alice())))
    add("json", "trailing-lf", "One final LF is allowed; it changes the file digest, not the record digest.", good,
        lambda: by_alice(raw(note(alice())) + b"\n"))
    add("json", "unicode-order", "Member names are sorted by UTF-16 code units, not by UTF-8 octets.", good,
        lambda: by_alice(make(alice(), "demo.note", {"\ue000": 1, "\U0001f600": 2, "e\u0301\n": "\x7f"}, "note")))
    add("json", "depth-32", "Nesting depth 32 is the limit.", good, lambda: by_alice(note(alice(), text=nested(30))))
    add("json", "depth-33", "Nesting depth 33.", X("invalid", "E_JSON_SIZE"),
        lambda: by_alice(note(alice(), text=nested(31))))
    add("json", "size-over-limit", "A record file of 1,048,577 octets: no digest of it is reported.",
        X("invalid", "E_JSON_SIZE"), lambda: by_alice(b'{"a":"' + b"a" * 1048569 + b'"}'))
    for name, text, new, code in (
        ("invalid-utf8", "An octet that is not UTF-8.", b'"text":"\xff"', "E_JSON_INVALID"),
        ("syntax-error", "A trailing comma.", word + b",", "E_JSON_INVALID"),
        ("duplicate-key", "A member name twice in the body.", word + b"," + word, "E_JSON_DUPLICATE_KEY"),
        ("fraction", "A number with a fraction.", b'"text":1.5', "E_JSON_NUMBER_NOT_INTEGER"),
        ("exponent", "A number with an exponent.", b'"text":1e3', "E_JSON_NUMBER_NOT_INTEGER"),
        ("integer-range", "The integer 2^53.", b'"text":9007199254740992', "E_JSON_NUMBER_RANGE"),
        ("lone-surrogate", "An escaped unpaired surrogate.", b'"text":"\\ud800"', "E_JSON_LONE_SURROGATE"),
        ("minus-zero", "The number -0.", b'"text":-0', "E_JSON_NOT_CANONICAL"),
        ("whitespace", "Insignificant whitespace.", b'"text": "hello"', "E_JSON_NOT_CANONICAL"),
        ("escaped-letter", "A letter written as an escape.", b'"text":"\\u0068ello"', "E_JSON_NOT_CANONICAL"),
    ):
        add("json", name, text, X("invalid", code), swap(word, new))
    add("json", "byte-order-mark", "A byte order mark before the record.", X("invalid", "E_JSON_INVALID"),
        lambda: by_alice(b"\xef\xbb\xbf" + raw(note(alice()))))
    add("json", "top-level-array", "The top-level value is an array.", X("invalid", "E_JSON_INVALID"),
        lambda: by_alice(b"[" + raw(note(alice())) + b"]"))
    add("json", "two-trailing-lf", "Two final LF octets.", X("invalid", "E_JSON_NOT_CANONICAL"),
        lambda: by_alice(raw(note(alice())) + b"\n\n"))


# --- envelope ----------------------------------------------------------------------------------


def envelope_cases() -> None:
    def bad(name: str, text: str, code: str, change: Callable[[dict[str, Any]], Any], base: Any = None) -> None:
        add("envelope", name, text, X("invalid", code),
            lambda: by_alice(changed((base or (lambda: note(alice())))(), change)))

    def put(**members: Any) -> Callable[[dict[str, Any]], Any]:
        return lambda r: r.update(members)

    def v1_ref(**over: Any) -> dict[str, Any]:
        return {
            "digest": "sha256:" + "1" * 64, "id": "old",
            "origin": {"instance": "ed25519:" + "2" * 32, "project": "demo"},
        } | over

    add("envelope", "year-zero", "The year 0000 is a leap year of the proleptic calendar; claimed times are not judged further.",
        X("valid", notices=OPAQUE), lambda: by_alice(note(alice(), recorded_at="0000-02-29T00:00:00.000Z")))
    v2_ref = {"digest": "sha384:" + "1" * 96, "id": "x", "origin": {"instance": identity("alice"), "project": "demo"}}
    bad("format-v1", "The version 1 format value is refused, never tried (no downgrade).", "E_ENV_FORMAT",
        put(format="weave-record/1"))
    add("envelope", "genuine-v1-record", "A genuine version 1 record given to version 2 verification.",
        X("invalid", "E_ENV_FORMAT"),
        lambda: by_alice(next((V1 / "integrity-levels" / "l1-valid" / "container" / "records").iterdir()).read_bytes()))
    bad("format-before-others", "The format is tested before a missing member.", "E_ENV_FORMAT",
        lambda r: (r.pop("format"), r.pop("kind")))
    bad("missing-signers", "signers is removed (stripping).", "E_ENV_MISSING_FIELD", lambda r: r.pop("signers"))
    bad("missing-before-unknown", "A missing member is reported before an unknown one.", "E_ENV_MISSING_FIELD",
        lambda r: (r.pop("body"), r.update(alg="none")))
    bad("unknown-member", "An unlisted top-level member.", "E_ENV_UNKNOWN_FIELD", put(alg="none"))
    bad("unknown-before-grammar", "An unknown member is reported before a malformed one.", "E_ENV_UNKNOWN_FIELD",
        put(alg="none", kind="Bad"))
    bad("kind-syntax", "A kind name without a dot.", "E_ENV_KIND_SYNTAX", put(kind="note"))
    bad("kind-newline", "A grammar matches the whole string, a final LF included.", "E_ENV_KIND_SYNTAX", put(kind="demo.note\n"))
    bad("origin-v1-instance", "origin.instance is a version 1 key id.", "E_ENV_ORIGIN",
        put(origin={"instance": "ed25519:" + "0" * 32, "project": "demo"}))
    bad("id-leading-space", "The id starts with a space.", "E_ENV_ID", put(id=" note"))
    bad("stage-unknown", "A stage outside the vocabulary.", "E_ENV_STAGE", put(stage="final"))
    bad("stage-registered-kind", "A registered kind must be accepted.", "E_ENV_STAGE", put(stage="proposed"),
        lambda: consent(alice()))
    bad("actor-type", "An unknown actor type.", "E_ENV_ACTOR", lambda r: r["actor"].update(type="robot"))
    bad("actor-human-with-model", "An agent-only member for a human.", "E_ENV_ACTOR",
        lambda r: r["actor"].update(model="a/b@1"))
    bad("actor-agent-incomplete", "An agent without a grant.", "E_ENV_ACTOR", lambda r: r["actor"].update(type="agent"))
    bad("recorded-at-calendar", "2027-02-29 does not exist.", "E_ENV_TIME", put(recorded_at="2027-02-29T00:00:00.000Z"))
    bad("occurred-at-no-millis", "occurred_at has no milliseconds.", "E_ENV_TIME", put(occurred_at="2027-02-01T00:00:00Z"))
    bad("refs-unknown-rel", "An unknown relation.", "E_ENV_REFS", put(refs=[{"ref": v2_ref, "rel": "revokes"}]))
    bad("refs-mixed-form", "A version 1 digest with a version 2 origin.", "E_ENV_REFS",
        put(refs=[{"ref": v1_ref(origin=v2_ref["origin"]), "rel": "supersedes"}]))
    bad("refs-duplicate", "The same reference twice.", "E_ENV_REFS",
        put(refs=[{"ref": v2_ref, "rel": "supersedes"}] * 2))
    bad("refs-other-digest", "A digest algorithm that the format does not have.", "E_ENV_REFS",
        put(refs=[{"ref": v2_ref | {"digest": "sha512:" + "1" * 128}, "rel": "supersedes"}]))
    bad("refs-hint-not-ascii", "A hint with a character outside ASCII.", "E_ENV_REFS",
        put(refs=[{"ref": v2_ref | {"hints": ["https://example.test/\u00e9"]}, "rel": "supersedes"}]))
    bad("refs-in-identity", "refs in an identity event.", "E_ENV_REFS", put(refs=[]), lambda: alice().record)
    bad("labels-sensitivity", "An unknown sensitivity.", "E_ENV_LABELS", put(labels={"sensitivity": "secret"}))
    bad("labels-licence", "Licence nesting of 17.", "E_ENV_LABELS", put(labels={"licence": "(" * 17 + "MIT" + ")" * 17}))
    bad("labels-licence-space", "A no-break space between licence tokens.", "E_ENV_LABELS",
        put(labels={"licence": "MIT\u00a0OR Apache-2.0"}))
    bad("labels-in-identity", "labels in an identity event.", "E_ENV_LABELS", put(labels={}), lambda: alice().record)
    bad("labels-consent-registered-kind", "A registered kind cites a consent.", "E_ENV_LABELS",
        put(labels={"consent": v2_ref}), lambda: consent(alice()))
    bad("salt-missing", "A personal record without a salt.", "E_ENV_SALT", put(labels={"sensitivity": "personal"}))
    bad("salt-v1-length", "A salt of 16 octets as in version 1.", "E_ENV_SALT", put(salt="A" * 22))
    bad("body-not-object", "The body is a string.", "E_ENV_BODY", put(body="hello"))
    bad("signers-event-null", "An ordinary signer without an event.", "E_ENV_SIGNERS",
        lambda r: r["signers"][0].update(event=None))
    bad("signers-not-actor", "No signer is the actor.", "E_ENV_SIGNERS",
        lambda r: r["signers"][0].update(identity=identity("bob")))
    bad("signers-truncated-key", "A key id truncated to 128 bits.", "E_ENV_SIGNERS",
        lambda r: r["signers"][0].update(key=r["signers"][0]["key"][:-64]))

    def pair(r: dict[str, Any], **over: Any) -> None:
        r["signers"].append(r["signers"][0] | over)

    bad("signers-identity-twice", "One identity signs with two keys.", "E_ENV_SIGNERS",
        lambda r: pair(r, key=MIX + ":" + "f" * 96))
    bad("signers-unsorted", "The signers are not sorted by key.", "E_ENV_SIGNERS",
        lambda r: pair(r, key=MIX + ":" + "0" * 96, identity=identity("bob")))
    bad("signers-five", "Five signers.", "E_ENV_SIGNERS", lambda r: r.update(
        signers=[r["signers"][0]] + [
            r["signers"][0] | {"identity": identity(str(i)), "key": SLH + ":%096d" % i} for i in range(4)
        ]))
    bad("identity-signer-with-event", "An identity event whose signer entry cites an event.", "E_ENV_SIGNERS",
        lambda r: r["signers"][0].update(event="sha384:" + "0" * 96), lambda: alice().record)
    bad("sigs-with-alg", "A signature entry with an alg member as in version 1.", "E_ENV_SIGS",
        lambda r: r["sigs"][0].update(alg="ed25519"))
    bad("sigs-not-array", "sigs is an object.", "E_ENV_SIGS", put(sigs={}))


# --- signature ---------------------------------------------------------------------------------


def resigned(record: dict[str, Any], value: bytes) -> dict[str, Any]:
    return changed(record, lambda r: r["sigs"][0].update(value=b64(value)))


def signature_cases() -> None:
    who = alice

    def base() -> dict[str, Any]:
        return note(who())

    def msg(**over: str) -> bytes:
        r = base()
        s = r["signers"][0]
        fields = {
            "purpose": "record", "identity": s["identity"], "event": s["event"], "key": s["key"],
            "target": record_digest(r),
        } | over
        return message(**fields)

    def signer() -> Key:
        return who().keys["record"]

    def both(rep_pq: bytes, rep_ed: bytes, context: bytes = ED_LABEL) -> dict[str, Any]:
        return resigned(base(), signer().sign_pq(rep_pq, context) + signer().sign_ed(rep_ed))

    def value() -> bytes:
        return unb64(base()["sigs"][0]["value"])

    def flip(position: int) -> dict[str, Any]:
        data = bytearray(value())
        data[position] ^= 1
        return resigned(base(), bytes(data))

    def bad(name: str, text: str, code: str, build: Callable[[], Any], verdict: str = "invalid") -> None:
        add("signature", name, text, X(verdict, code), lambda: by_alice(build()))

    bad("ml-dsa-flipped", "One bit of the ML-DSA-65 component is changed; Ed25519 alone is not enough.", "E_SIG_MLDSA", lambda: flip(0))
    bad("ml-dsa-hint-flipped", "The last octet of the ML-DSA-65 hint is changed.", "E_SIG_MLDSA", lambda: flip(3308))
    bad("ed25519-flipped", "One bit of the Ed25519 component is changed; ML-DSA-65 alone is not enough.", "E_SIG_ED25519", lambda: flip(3309))
    bad("both-flipped", "Both components are wrong: the ML-DSA-65 check comes first.", "E_SIG_MLDSA",
        lambda: resigned(base(), bytes(3373)))
    bad("stripped-to-ml-dsa", "Only the ML-DSA-65 component is left.", "E_SIG_VALUE", lambda: resigned(base(), value()[:3309]))
    bad("stripped-to-ed25519", "Only the Ed25519 component is left.", "E_SIG_VALUE", lambda: resigned(base(), value()[3309:]))
    bad("ml-dsa-zeroed", "The ML-DSA-65 component is replaced by zeros (stripping inside the value).", "E_SIG_MLDSA",
        lambda: resigned(base(), bytes(3309) + value()[3309:]))
    bad("ed25519-zeroed", "The Ed25519 component is replaced by zeros.", "E_SIG_ED25519",
        lambda: resigned(base(), value()[:3309] + bytes(64)))
    bad("mixed-components", "Two good components that sign different records.", "E_SIG_ED25519",
        lambda: resigned(base(), value()[:3309] + unb64(note(who(), "other")["sigs"][0]["value"])[3309:]))
    bad("value-padded", "The base64url value has padding.", "E_SIG_VALUE",
        lambda: changed(base(), lambda r: r["sigs"][0].update(value=r["sigs"][0]["value"] + "=")))
    bad("value-trailing-bits", "The unused bits of the last character are not zero.", "E_SIG_VALUE",
        lambda: changed(base(), lambda r: r["sigs"][0].update(value=r["sigs"][0]["value"][:-1] + "B")))
    bad("value-empty", "The signature value is empty.", "E_SIG_VALUE",
        lambda: changed(base(), lambda r: r["sigs"][0].update(value="")))
    rep = representative
    bad("rfc-context", "The composite is signed with a non-empty RFC 10073 context.", "E_SIG_MLDSA",
        lambda: both(*[(ED_PREFIX + ED_LABEL + b"\x0eweave-record/2" + rep(msg())[-64:])] * 2))
    bad("ml-dsa-empty-context", "ML-DSA-65 is used with the empty context instead of the label.", "E_SIG_MLDSA",
        lambda: both(rep(msg()), rep(msg()), b""))
    bad("components-over-m", "Both components sign M directly, without the composite construction.", "E_SIG_MLDSA",
        lambda: both(msg(), msg()))
    bad("ed25519-over-m", "The Ed25519 component signs M instead of M'.", "E_SIG_ED25519", lambda: both(rep(msg()), msg()))
    for name, text, over in (
        ("replay-purpose-manifest", "A signature made for a manifest.", {"purpose": "manifest"}),
        ("replay-purpose-event", "A signature made for an identity event.", {"purpose": "identity-event"}),
        ("replay-other-identity", "A signature that names another identity.", {"identity": identity("bob")}),
        ("replay-other-state", "A signature that names another key state.", {"event": "sha384:" + "0" * 96}),
        ("replay-event-dash", "A signature that names no key state.", {"event": "-"}),
        ("replay-other-record", "A signature of another record.", {"target": "sha384:" + "0" * 96}),
        ("replay-other-key", "A signature whose message names another key.", {"key": MIX + ":" + "0" * 96}),
        ("replay-other-suite", "A signature whose message names the other suite.", {"key": SLH + ":" + "0" * 96}),
    ):
        bad(name, text + " Everything else is right.", "E_SIG_MLDSA",
            lambda over=over: both(*[rep(msg(**over))] * 2))
    bad("replay-v1-message", "The components sign the version 1 record message.", "E_SIG_MLDSA",
        lambda: both(*[b"weave-record/1/record\n" + record_digest(base()).encode()] * 2))

    def ed(craft: Callable[[bytes, bytes], bytes]) -> Callable[[], dict[str, Any]]:
        def build():
            target = rep(msg())
            return resigned(base(), signer().sign_pq(target) + craft(signer().ed, target))

        return build

    def plus_l(seed: bytes, target: bytes) -> bytes:
        good = edcraft.sign_seed(seed, target)[1]
        return good[:32] + (int.from_bytes(good[32:], "little") + edcraft.L).to_bytes(32, "little")

    bad("ed25519-s-plus-l", "S + L: the malleable form of a good Ed25519 component.", "E_SIG_ED25519", ed(plus_l))
    bad("ed25519-r-identity", "R is the neutral element; the bare equation holds.", "E_SIG_ED25519",
        ed(edcraft.identity_r_signature))
    bad("ed25519-r-non-canonical", "R has y >= p.", "E_SIG_ED25519", ed(edcraft.noncanonical_r_signature))

    # Rules on signers and signature entries.
    bad("no-signers", "An accepted record without signers.", "E_SIG_REQUIRED",
        lambda: base() | {"signers": [], "sigs": []})
    bad("signatures-removed", "The signatures are removed, the signers stay.", "E_SIG_MISMATCH", lambda: base() | {"sigs": []})

    def two() -> dict[str, Any]:
        return note(who(), signers=[who().signer(), bob().signer()])

    bad("cosigner-removed", "One of two signatures is removed.", "E_SIG_MISMATCH",
        lambda: changed(two(), lambda r: r["sigs"].pop()))
    bad("signature-added", "A signature by a key that is not a signer is added.", "E_SIG_MISMATCH",
        lambda: changed(base(), lambda r: r["sigs"].append(two()["sigs"][0])))
    bad("signatures-swapped", "Two signatures are in the wrong order.", "E_SIG_MISMATCH",
        lambda: changed(two(), lambda r: r["sigs"].reverse()))
    bad("signature-doubled", "The same signature twice.", "E_SIG_MISMATCH",
        lambda: changed(base(), lambda r: r["sigs"].append(r["sigs"][0])))
    for name, suite in (("ed25519", "ed25519"), ("ml-dsa-65", "ml-dsa-65"), ("none", "none"), ("slh-dsa-192f", "slhdsa-sha2-192f")):
        bad("suite-" + name, "A signer names the unregistered suite %s: refused, never ignored." % suite, "E_SUITE_UNKNOWN",
            lambda suite=suite: changed(base(), lambda r: (
                r["signers"][0].update(key=suite + ":" + "0" * 96), r["sigs"][0].update(key=suite + ":" + "0" * 96))))
    bad("suite-swapped", "The key id claims the SLH-DSA suite for a composite signature.", "E_SIG_VALUE",
        lambda: changed(base(), lambda r: (
            r["signers"][0].update(key=SLH + ":" + "0" * 96), r["sigs"][0].update(key=SLH + ":" + "0" * 96))))
    add("signature", "unknown-suite-beside-good", "A good signature does not excuse a second signer of an unknown suite.",
        X("invalid", "E_SUITE_UNKNOWN"), lambda: by_alice(changed(base(), lambda r: (
            r["signers"].append({"event": r["signers"][0]["event"], "identity": identity("bob"), "key": "rsa:" + "0" * 96}),
            r["sigs"].append({"key": "rsa:" + "0" * 96, "value": ""})))))
    good = X("valid", notices=OPAQUE)
    add("signature", "two-signers", "Two people sign one record.", good,
        lambda: on_record(two(), [alice(), bob()], [alice(), bob()]))
    add("signature", "one-of-two-bad", "One good signature is not enough.", X("invalid", "E_SIG_MLDSA"),
        lambda: on_record(changed(two(), lambda r: r["sigs"][1].update(value=b64(bytes(3373)))),
                          [alice(), bob()], [alice(), bob()]))

    def bad_and_unknown() -> Any:
        r = two()
        wrong = next(i for i, s in enumerate(r["signers"]) if s["identity"] == alice().who)
        return on_record(changed(r, lambda r: r["sigs"][wrong].update(value=b64(bytes(3373)))), [alice(), bob()], [alice()])

    add("signature", "invalid-before-unverifiable", "One signer has a bad signature, the event of the other is missing: the invalid outcome is reported.",
        X("invalid", "E_SIG_MLDSA"), bad_and_unknown)
    add("signature", "cosigner-unknown", "The event of the second signer is not in the context.",
        X("unverifiable", "E_KEY_UNKNOWN"), lambda: on_record(two(), [alice(), bob()], [alice()]))
    add("signature", "event-missing", "The identity event that the signer cites is not in the context.",
        X("unverifiable", "E_KEY_UNKNOWN"), lambda: on_record(base(), [alice()]))
    for purpose in ("control", "manifest"):
        add("signature", purpose + "-key-signs-record", "A %s key signs a record: a key has one purpose." % purpose,
            X("invalid", "E_SIGNER_KEY"),
            lambda purpose=purpose: by_alice(note(alice(), signers=[alice().signer(purpose)])))
    add("signature", "event-of-other-identity", "The cited event belongs to another identity.", X("invalid", "E_SIGNER_KEY"),
        lambda: on_record(note(alice(), signers=[(alice().who, bob().digest, bob().keys["record"])]),
                          [alice(), bob()], [alice(), bob()]))
    add("signature", "event-is-no-event", "The cited digest is that of an ordinary record.", X("invalid", "E_SIGNER_KEY"),
        lambda: on_record(note(alice(), signers=[(alice().who, record_digest(note(bob())), alice().keys["record"])]),
                          [alice()], [alice(), note(bob())]))
    add("signature", "unsigned-record", "A proposed record without signers is not authenticated on its own.",
        X("unverifiable", "E_SIG_ABSENT"), lambda: on_record(note(alice(), stage="proposed", sign=False), [alice()]))
    add("signature", "class-mismatch", "The actor type is not the class of the identity.", X("invalid", "E_ACTOR_CLASS"),
        lambda: on_record(note(acme(), actor={"identity": acme().who, "type": "human"}), [acme()], [acme()]))
    add("signature", "human-cosigns-program", "People do not sign automated records.", X("invalid", "E_ACTOR_CLASS"),
        lambda: on_record(note(cron(), signers=[cron().signer(), alice().signer()]), [cron(), alice()], [cron(), alice()]))
    add("signature", "program-cosigns-human", "A program does not sign for a person.", X("invalid", "E_ACTOR_CLASS"),
        lambda: on_record(note(alice(), signers=[cron().signer(), alice().signer()]), [cron(), alice()], [cron(), alice()]))
    add("signature", "program-record", "A program signs its own record.", X("valid", notices=OPAQUE + " N_NO_HUMAN_SIGNATURE"),
        lambda: on_record(note(cron()), [cron()], [cron()]))
    add("signature", "kind-unregistered", "A weave. kind that the specification does not register.",
        X("invalid", "E_KIND_UNREGISTERED"), lambda: by_alice(make(alice(), "weave.key.declared", {}, "note")))


# --- policy ------------------------------------------------------------------------------------


def policy_cases() -> None:
    def rule(name: str, text: str, expect: X, record: Any = None, **rules: Any) -> None:
        add("policy", name, text, expect, lambda: by_alice((record or (lambda: note(alice())))(), **rules))

    past, future = "2027-03-01T00:00:00.000Z", "2028-01-01T00:00:00.000Z"
    old = X("valid", notices=OPAQUE + " N_SUITE_DEPRECATED")
    rule("deprecated", "A deprecated suite without a cutoff still counts, with a notice.", old, mix=("deprecated", None))
    rule("deprecated-cutoff-future", "The cutoff has not come yet.", old, mix=("deprecated", future))
    rule("deprecated-cutoff-now", "At the cutoff itself evidence is needed.", X("unverifiable", "E_SUITE_CUTOFF"),
         mix=("deprecated", NOW))
    rule("deprecated-cutoff-past", "After the cutoff a signature without evidence does not count.",
         X("unverifiable", "E_SUITE_CUTOFF"), mix=("deprecated", past))
    rule("deprecated-backdated", "A claimed time before the cutoff changes nothing (backdating).",
         X("unverifiable", "E_SUITE_CUTOFF"), lambda: note(alice(), recorded_at="2020-01-01T00:00:00.000Z"),
         mix=("deprecated", past))
    rule("prohibited", "A prohibited suite never counts.", X("unverifiable", "E_SUITE_PROHIBITED"), mix=("prohibited", None))
    rule("prohibited-bad-signature", "A signature that does not verify is invalid in every state of its suite.",
         X("invalid", "E_SIG_MLDSA"), lambda: resigned(note(alice()), bytes(3373)), mix=("prohibited", None))
    add("policy", "digest-cutoff-record", "A record target after the digest cutoff (without --context, which would be a usage error).",
        X("unverifiable", "E_DIGEST_CUTOFF"), lambda: on_record(note(alice()), [alice()], digest_cutoff=past))
    rule("digest-cutoff-future", "The digest cutoff has not come yet.", X("valid", notices=OPAQUE), digest_cutoff=future)

    def extra(**over: Any) -> Callable[[], Any]:
        return lambda: dataclasses.replace(by_alice(note(alice())), **over)

    add("policy", "not-canonical", "The policy file need not be canonical; its digest is that of the canonical form.",
        X("valid", notices=OPAQUE), lambda: extra(policy_file=json.dumps(
            by_alice(note(alice())).policy, indent=2).encode() + b"\n\n")())
    add("policy", "context-other-files", "Files of --context without the ending .json and subdirectories are ignored.",
        X("valid", notices=OPAQUE), lambda: extra(context=by_alice(note(alice())).context | {
            "README.txt": b"not a record\n", "more/01.json": b"not a record\n",
            "more.json/01.json": b"not a record\n"})())

    @lru_cache(maxsize=None)
    def expiring():
        return inception("erin", until={"record": "2027-03-01T00:00:00.000Z"})

    add("policy", "key-expired", "valid_until of the key has passed and there is no evidence.",
        X("unverifiable", "E_KEY_EXPIRED", logs={"erin": "0/0"}),
        lambda: on_record(note(expiring()), [expiring()], [expiring()]))
    ancient = lambda: inception("erin", until={"record": "0000-02-29T00:00:00.000Z"})  # noqa: E731
    add("policy", "key-expired-year-zero", "valid_until is in the year 0000, which many date libraries do not have.",
        X("unverifiable", "E_KEY_EXPIRED"), lambda: on_record(note(ancient()), [ancient()], [ancient()]))
    add("policy", "key-not-yet-expired", "The same record before valid_until.", X("valid", notices=OPAQUE),
        lambda: on_record(note(expiring()), [expiring()], [expiring()], now="2027-02-28T23:59:59.999Z"))


# --- identity ----------------------------------------------------------------------------------


def identity_cases() -> None:
    PAST, FUTURE = "2027-03-01T00:00:00.000Z", "2028-01-01T00:00:00.000Z"
    a = lru_cache(maxsize=None)(lambda: inception("ann"))
    one = lru_cache(maxsize=None)(lambda: rotation(a()))
    thief = lru_cache(maxsize=None)(lambda: rotation(a(), "record", "-thief"))
    rescue = lru_cache(maxsize=None)(lambda: recovery(a()))

    def on(target: Any, *context: Any, pin: Any = None, anchor: Any = None, **rules: Any):
        def get(v: Any) -> Any:
            return v() if callable(v) else v

        root = get(anchor) or a()
        return on_record(get(target), [(root, get(pin)) if pin else root], [get(c) for c in context], **rules)

    def put(name: str, text: str, expect: X, build: Callable[[], Any]) -> None:
        add("identity", name, text, expect, build)

    ok = X("valid", limits=FRESH)
    put("inception", "An anchored inception event.", X("valid", limits=FRESH, logs={"ann": "0/0"}), lambda: on(a().record))
    put("untrusted", "The same event without an anchor or a grant.", X("unverifiable", "E_IDENTITY_UNTRUSTED", logs={"ann": "E_IDENTITY_UNTRUSTED"}),
        lambda: on_record(a().record))
    put("record-untrusted", "A record whose signer has no anchor: the log in the context gives no trust.",
        X("unverifiable", "E_IDENTITY_UNTRUSTED"), lambda: on_record(note(a()), [], [a()]))
    put("other-log-same-id", "Another log that uses the same identity id: only the anchored one counts.",
        X("unverifiable", "E_IDENTITY_LOG"),
        lambda: on(note(inception("ann", tag="-fake")), a, inception("ann", tag="-fake")))
    put("root-missing", "The anchored inception event is not in the context.", X("unverifiable", "E_IDENTITY_LOG"),
        lambda: on(note(one()), one().record))
    put("rotation", "The control key authorises a rotation.", X("valid", logs={"ann": "1/0"}), lambda: on(one().record, a))
    put("rotation-of-control", "A rotation that replaces the control key; the old and the new key sign.", ok,
        lambda: on(rotation(a(), "control").record, a))
    put("retired-key", "A key that was rotated out still counts, with a notice.",
        X("valid", notices=OPAQUE + " N_KEY_RETIRED", limits="L_RETIRED_KEY"), lambda: on(note(a()), one))
    put("pinned-head", "The head is pinned: the freshness limitation is not reported.", X("valid", notices=OPAQUE),
        lambda: on(note(one()), one, pin=one))
    put("pin-behind-head", "Events after the pin are accepted.", X("valid", notices=OPAQUE, limits=FRESH, logs={"ann": "1/0"}),
        lambda: on(note(one()), one, pin=a))

    # Rules of a single event.
    def shape(name: str, text: str, code: str, build: Callable[[], Any], *context: Any) -> None:
        put(name, text, X("invalid", code), lambda: on(build, *context))

    shape("body-extra-member", "Bodies of registered kinds are closed.", "E_KIND_BODY_SCHEMA",
          lambda: inception("ann", body={"note": 1}).record)
    shape("body-seq-1024", "seq is above 1023.", "E_KIND_BODY_SCHEMA", lambda: inception("ann", body={"seq": 1024}).record)
    shape("body-unknown-suite", "A key of an unregistered suite in the key state.", "E_SUITE_UNKNOWN", lambda: changed(
        a().record, lambda r: r["body"].update(recovery="falcon-512:" + "0" * 96)))
    shape("public-key-mismatch", "A public key that does not give its key id.", "E_KEY_ID", lambda: changed(
        a().record, lambda r: r["body"]["keys"][0].update(public_key=r["body"]["keys"][1]["public_key"])))
    shape("public-key-length", "A public key of the wrong length.", "E_KEY_ID", lambda: changed(
        a().record, lambda r: r["body"]["keys"][0].update(public_key=b64(bytes(1952)))))
    shape("two-control-keys", "Two control keys.", "E_IDENTITY_EVENT", lambda: inception(
        "ann", keys={"control": key("ann/c"), "control-2": key("ann/d")}).record)
    shape("inception-slh-dsa", "An inception with SLH-DSA ordinary keys.", "E_IDENTITY_EVENT", lambda: inception(
        "ann", keys={"control": key("ann/c", SLH)}).record)
    shape("control-key-expires", "valid_until on the control key.", "E_IDENTITY_EVENT", lambda: inception(
        "ann", until={"control": FUTURE}).record)
    shape("origin-not-identity", "origin.instance is not the identity.", "E_IDENTITY_EVENT", lambda: inception(
        "ann", origin={"instance": identity("bob"), "project": "demo"}).record)
    shape("recovery-composite", "The recovery commitment names a composite key.", "E_IDENTITY_EVENT", lambda: inception(
        "ann", body={"recovery": MIX + ":" + "0" * 96}).record)
    shape("algorithm-failure-composite", "algorithm-failure with composite keys.", "E_IDENTITY_EVENT", lambda: recovery(
        a(), "algorithm-failure", suite=MIX, history=PAST).record, a)
    shape("algorithm-failure-no-history", "algorithm-failure without history_cutoff.", "E_IDENTITY_EVENT", lambda: recovery(
        a(), "algorithm-failure", keys={"control": key("ann/f", SLH)}).record, a)

    # Succession.
    def succession(name: str, text: str, build: Callable[[], Any], *context: Any) -> None:
        shape(name, text, "E_IDENTITY_SUCCESSION", build, *(context or (a,)))

    succession("sequence-gap", "seq skips a number.", lambda: rotation(a(), body={"seq": 2}).record)
    succession("rotation-changes-recovery", "A stolen control key tries to replace the recovery commitment.",
               lambda: rotation(a(), tag="-thief", body={"recovery": key("thief/recovery", SLH).id}).record)
    succession("rotation-changes-epoch", "A rotation claims a new epoch.", lambda: rotation(a(), body={"epoch": 1}).record)
    succession("rotation-to-other-suite", "A rotation changes the suite of the keys.", lambda: rotation(
        a(), keys={"control": key("ann/s", SLH)}).record)
    succession("rotation-reuses-old-key", "A retired key is listed again.", lambda: rotation(
        one(), keys=dict(a().keys)).record, one)
    succession("key-changes-purpose", "A record key becomes a manifest key.", lambda: rotation(
        a(), keys={"control": a().keys["control"], "manifest": a().keys["record"]}).record)
    succession("rotation-changes-kept-entry", "A kept record key gets another valid_until.", lambda: rotation(
        a(), "control", until={"record": FUTURE}).record)
    succession("cutoff-of-unknown-key", "A cutoff for a key that no ancestor lists.", lambda: rotation(
        a(), cutoffs={key("stranger"): ("compromised", PAST)}).record)
    succession("recovery-reuses-commitment", "A second recovery commits to a recovery key that was used before.",
               lambda: recovery(rescue(), body={"recovery": a().body["recovery"]}).record, rescue)
    shape("recovery-commits-to-used-key", "A recovery commits to the recovery key that signs it.", "E_IDENTITY_EVENT",
          lambda: recovery(a(), body={"recovery": a().body["recovery"]}).record, a)
    succession("recovery-wrong-key", "A recovery with a recovery key that was not committed to.",
               lambda: recovery(a(), reserve=key("thief/recovery", SLH)).record)
    succession("recovery-to-slh-dsa-planned", "A planned recovery may not leave the composite suite.",
               lambda: recovery(a(), "planned", suite=SLH).record)
    succession("deactivation-without-cutoff", "A deactivation without a cutoff for a last key.",
               lambda: deactivation(a(), {}).record)
    succession("compromise-without-cutoff", "A recovery from a key compromise that says nothing about the record key: "
               "later signatures of that key would stay valid.", lambda: recovery(a(), tag="-n", cutoffs={}).record)
    full = lru_cache(maxsize=None)(lambda: inception("ann", purposes="control manifest record", tag="-b"))
    succession("compromise-cutoff-of-one-key", "It declares a cutoff for the record key and forgets the manifest key.",
               lambda: recovery(full(), cutoffs={full().keys["record"]: ("compromised", PAST)}).record, full)
    ended = lru_cache(maxsize=None)(lambda: deactivation(a(), {a().keys["record"]: ("retired", FUTURE)}))
    closed = lru_cache(maxsize=None)(lambda: deactivation(a(), {a().keys["record"]: ("retired", FUTURE)}, final=True))
    succession("final-deactivation-same-epoch", "A deactivation with the recovery key counts as a recovery.",
               lambda: deactivation(rescue(), {rescue().keys["record"]: ("retired", FUTURE)}, final=True,
                                    body={"epoch": 1}).record, a, rescue)
    succession("final-deactivation-without-cutoff", "It declares a cutoff for each last key too.",
               lambda: deactivation(a(), {}, final=True).record)
    succession("event-after-final-deactivation", "A recovery after a deactivation with the recovery key.", lambda: recovery(
        closed(), keys={"control": key("ann/z")}).record, closed)
    shape("final-deactivation-epoch-0", "A deactivation with the recovery key in epoch 0.", "E_IDENTITY_EVENT",
          lambda: deactivation(a(), {a().keys["record"]: ("retired", FUTURE)}, final=True, body={"epoch": 0}).record, a)
    shape("final-deactivation-new-commitment", "It names another recovery key than the one that signs it.", "E_IDENTITY_EVENT",
          lambda: deactivation(a(), {a().keys["record"]: ("retired", FUTURE)}, final=True,
                               body={"recovery": key("ann/recovery-1", SLH).id}).record, a)
    succession("event-after-deactivation", "A recovery after a deactivation.", lambda: recovery(
        ended(), keys={"control": key("ann/z")}).record, ended)
    succession("class-changes", "The class changes from human to organization.", lambda: rotation(
        a(), body={"class": "organization"}, actor={"identity": a().who, "type": "organization"}).record)

    # Authorisation and signatures of events.
    def auth(name: str, text: str, build: Callable[[], Any], code: str = "E_IDENTITY_AUTH") -> None:
        shape(name, text, code, build, a)

    new = lambda: key("ann/record-1")  # noqa: E731
    auth("rotation-without-possession", "The new key does not sign.", lambda: rotation(a(), signers=[a().keys["control"]]).record)
    auth("rotation-by-record-key", "A record key tries to rotate.", lambda: rotation(a(), signers=[a().keys["record"], new()]).record)
    auth("rotation-by-new-key-only", "Only the new key signs.", lambda: rotation(a(), signers=[new()]).record)
    auth("rotation-extra-signer", "A signer that is not required.", lambda: rotation(
        a(), signers=[a().keys["control"], a().keys["record"], new()]).record)
    auth("recovery-by-control-key", "The stolen control key signs instead of the recovery key.", lambda: recovery(
        a(), signers=[a().keys["control"], key("ann/control-r1"), key("ann/record-r1")]).record)
    auth("final-deactivation-by-control-key", "The control key signs a deactivation that names the recovery key.",
         lambda: deactivation(a(), {a().keys["record"]: ("retired", FUTURE)}, final=True,
                              signers=[a().keys["control"]]).record)
    auth("event-signature-bad", "The control signature of a rotation does not verify.", lambda: changed(
        one().record, lambda r: r["sigs"][[s["key"] for s in r["sigs"]].index(a().keys["control"].id)].update(
            value=b64(bytes(3373)))), "E_SIG_MLDSA")
    auth("recovery-signature-bad", "The SLH-DSA signature of a recovery is changed.", lambda: changed(
        rescue().record, lambda r: r["sigs"][-1].update(value="A" + r["sigs"][-1]["value"][1:]
                                                        if r["sigs"][-1]["value"][0] != "A" else "B" + r["sigs"][-1]["value"][1:])),
         "E_SIG_SLHDSA")

    def wrong_slh(context: bytes) -> dict[str, Any]:
        from Crypto.Signature import slhdsa

        r = rescue().record
        used = key("ann/recovery-0", SLH)
        text = message("identity-event", a().who, None, used.id, record_digest(r))
        value = slhdsa.new(used.pq, context=context, deterministic=True).sign(text)
        return changed(r, lambda r: next(s for s in r["sigs"] if s["key"] == used.id).update(value=b64(value)))

    auth("recovery-empty-context", "SLH-DSA is used with the empty context.", lambda: wrong_slh(b""), "E_SIG_SLHDSA")

    def weak_key(kind: str) -> dict[str, Any]:
        """An inception whose record key has an Ed25519 component outside the prime-order group."""
        good = a().keys
        weak = copy.copy(key("ann/weak"))
        if kind == "small":
            point = edcraft.identity_encoding()
        else:
            point = edcraft.mixed_order_public(weak.ed)
        weak.public = weak.pq.pk + point
        weak.id = key_id(MIX, weak.public)
        if kind == "small":
            weak.sign_ed = lambda rep: edcraft.identity_forgery(point, rep)
        else:
            weak.sign_ed = lambda rep: edcraft.mixed_order_key_and_signature(weak.ed, rep)[1]
        return inception("ann", keys={"control": good["control"], "record": weak}).record

    for kind, text in (("small", "the neutral element"), ("mixed", "a point of mixed order")):
        put("ed25519-key-%s-order" % kind, "The Ed25519 component of a key is %s; the bare equation holds." % text,
            X("invalid", "E_SIG_ED25519"), lambda kind=kind: on_record(weak_key(kind)))

    # Logs.
    fork = "E_IDENTITY_FORK"
    put("predecessor-missing", "The predecessor of an event is not in the context.", X("unverifiable", "E_IDENTITY_LOG"),
        lambda: on(rotation(one()).record, a))
    put("rollback-below-pin", "The context has only an old copy of the log (pin rollback).",
        X("unverifiable", "E_IDENTITY_PIN", logs={"ann": "E_IDENTITY_PIN"}), lambda: on(note(a()), a, pin=one))
    put("rollback-fork-below-pin", "The context has only the thief's branch; the pin names the owner's event.",
        X("unverifiable", "E_IDENTITY_PIN", logs={"ann": "E_IDENTITY_PIN"}), lambda: on(note(thief()), thief, pin=one))
    put("fork", "Two rotations of one state: a stolen control key races the owner.",
        X("unverifiable", fork, logs={"ann": fork}), lambda: on(note(one()), one, thief))
    put("fork-deactivation", "A deactivation and a rotation of one state compete like two rotations.",
        X("unverifiable", fork, logs={"ann": fork}), lambda: on(note(one()), one, ended))
    put("deactivation-undone", "A recovery from before a deactivation undoes it: the control key alone cannot end an identity.",
        X("valid", notices=OPAQUE, logs={"ann": "1/1"}), lambda: on(note(rescue()), ended, rescue))
    put("final-deactivation", "A deactivation signed with the recovery key; the cutoff of the last key is not reached.",
        X("valid", notices=OPAQUE + " N_KEY_RETIRED", logs={"ann": "1/1"}), lambda: on(note(a()), closed))
    put("final-deactivation-event", "That event itself.", X("valid", logs={"ann": "1/1"}), lambda: on(closed().record, a))
    put("final-deactivation-beats-rotation", "It supersedes the branch of a stolen control key.",
        X("invalid", "E_IDENTITY_SUPERSEDED", logs={"ann": "1/1"}), lambda: on(note(thief()), thief, closed))
    put("final-deactivation-not-undone", "A recovery with the same recovery key does not undo it: two uses are a conflict.",
        X("unverifiable", fork, logs={"ann": fork}), lambda: on(note(rescue()), closed, rescue))
    put("final-deactivation-pinned", "A pin on the deactivation decides that conflict.",
        X("invalid", "E_IDENTITY_SUPERSEDED", logs={"ann": "1/1"}), lambda: on(note(rescue()), closed, rescue, pin=closed))
    put("fork-pinned", "The operator pins the owner's branch.",
        X("valid", notices=OPAQUE, limits="L_IDENTITY_CONFLICT", logs={"ann": "1/0"}), lambda: on(note(one()), one, thief, pin=one))
    put("fork-pinned-thief-record", "A record of the branch that the pin excludes.", X("invalid", "E_IDENTITY_SUPERSEDED"),
        lambda: on(note(thief()), one, thief, pin=one))
    put("recovery", "The owner recovers with the committed key; the composite control key does not sign.",
        X("valid", logs={"ann": "1/1"}), lambda: on(rescue().record, a))
    put("recovery-beats-rotation", "A recovery wins over the rotation of a stolen control key.",
        X("valid", notices=OPAQUE, logs={"ann": "1/1"}), lambda: on(note(rescue()), thief, rescue))
    put("recovery-beats-long-branch", "It wins whatever the length of the thief's branch.",
        X("valid", notices=OPAQUE, logs={"ann": "1/1"}),
        lambda: on(note(rescue()), rotation(thief(), "control", "-thief"), one, rescue))
    put("recovery-settles-fork", "The owner recovers from its own rotation: that branch is on the path, the thief's is not.",
        X("valid", notices=OPAQUE + " N_KEY_RETIRED", logs={"ann": "2/1"}), lambda: on(note(one()), thief, recovery(one())))
    put("thief-record-after-recovery", "A record of the thief's branch after the recovery.", X("invalid", "E_IDENTITY_SUPERSEDED"),
        lambda: on(note(thief()), thief, rescue))
    put("superseded-event", "The superseded event is what it claims to be: valid with a notice.",
        X("valid", notices="N_EVENT_SUPERSEDED", logs={"ann": "1/1"}), lambda: on(thief().record, thief, rescue))
    put("rotation-in-closed-epoch", "The old control key signs a second rotation after the recovery: no effect.",
        X("valid", notices=OPAQUE, logs={"ann": "2/1"}), lambda: on(note(rotation(rescue())), rotation(rescue()), one, thief))
    put("recovery-against-pin", "A recovery that supersedes the pinned event is not followed silently.",
        X("unverifiable", fork), lambda: on(note(one()), one, rescue, pin=one))
    second = lru_cache(maxsize=None)(lambda: recovery(a(), tag="-thief"))
    put("two-recoveries", "The recovery key was used twice in one epoch.", X("unverifiable", fork),
        lambda: on(note(rescue()), rescue, second))
    put("two-recoveries-pinned", "The operator pins the right recovery.",
        X("valid", notices=OPAQUE, limits="L_IDENTITY_CONFLICT"), lambda: on(note(rescue()), rescue, second, pin=rescue))
    put("recovery-key-reused-later", "The used recovery key of a closed epoch signs a second recovery (reuse).",
        X("unverifiable", fork), lambda: on(note(rotation(rescue())), rotation(rescue()), second))
    put("recovery-key-reused-pinned", "A pin after the genuine recovery defeats the reuse.",
        X("valid", notices=OPAQUE, limits="L_IDENTITY_CONFLICT", logs={"ann": "2/1"}),
        lambda: on(note(rotation(rescue())), rotation(rescue()), second, pin=rotation(rescue())))
    put("stolen-recovery-alone", "A verifier that is shown only the thief's recovery and has no pin accepts it (section 13.2).",
        X("valid", notices=OPAQUE, limits=FRESH), lambda: on(note(second()), second))
    put("recovery-planned", "A planned recovery replaces the recovery key; old signatures still count.",
        X("valid", notices=OPAQUE + " N_KEY_RETIRED", logs={"ann": "1/1"}), lambda: on(note(a()), recovery(a(), "planned")))

    # Copies.
    broken = lambda: changed(a().record, lambda r: r["sigs"][0].update(value=b64(bytes(3373))))  # noqa: E731
    put("damaged-copy", "A damaged copy of an event beside the good one: the good one is used.",
        X("valid", notices=OPAQUE), lambda: on(note(a()), broken, a))
    # Eight copies: some of them come before the good one in every order of file digests.
    dirty = lambda: [changed(a().record, lambda r, n=n: r["sigs"][0].update(value=b64(bytes([n]) * 3373))) for n in range(8)]  # noqa: E731
    put("damaged-copies", "Eight damaged copies of an event: the choice depends on the signatures, not on file digests.",
        X("valid", notices=OPAQUE), lambda: on(note(a()), *dirty(), a))
    put("only-damaged-copy", "Only the damaged copy is there.", X("unverifiable", "E_IDENTITY_LOG"),
        lambda: on(note(a()), broken))
    put("damaged-target", "The target is judged on its own file although the context has a good copy.",
        X("invalid", "E_SIG_MLDSA"), lambda: on(broken, a))

    # Failure of the composite suite.
    dead = {"mix": ("deprecated", PAST)}
    fallback = lru_cache(maxsize=None)(lambda: recovery(a(), "algorithm-failure", history=PAST))
    put("suite-cut-off-rotation", "After the suite cutoff an unsettled rotation is not accepted.",
        X("unverifiable", "E_IDENTITY_POLICY"), lambda: on(note(one()), one, **dead))
    put("suite-cut-off-rotation-pinned", "A pin settles the log; the record itself still needs evidence.",
        X("unverifiable", "E_SUITE_CUTOFF", logs={"ann": "1/0"}), lambda: on(note(one()), one, pin=one, **dead))
    put("fallback-epoch", "algorithm-failure: the identity continues with SLH-DSA keys while the composite suite is prohibited.",
        X("valid", notices=OPAQUE, logs={"ann": "1/1"}), lambda: on(note(fallback()), fallback, mix=("prohibited", None)))
    put("fallback-event", "The recovery event itself while the composite suite is prohibited.",
        X("valid", logs={"ann": "1/1"}), lambda: on(fallback().record, a, mix=("prohibited", None)))
    put("fallback-history", "A composite key from before the failure needs evidence before history_cutoff, also where the suite is approved.",
        X("unverifiable", "E_KEY_CUTOFF"), lambda: on(note(a()), fallback))
    put("forged-rotation-after-failure", "Forged composite rotations are superseded by the recovery.",
        X("valid", notices=OPAQUE, logs={"ann": "1/1"}), lambda: on(note(fallback()), thief, one, fallback, **dead))
    again = lru_cache(maxsize=None)(lambda: recovery(fallback(), "planned", suite=SLH, keys={"control": key("ann/k2", SLH)}))
    put("fallback-again", "A planned recovery inside a fallback epoch keeps SLH-DSA keys.",
        X("valid", logs={"ann": "2/2"}), lambda: on(again().record, fallback))
    put("fallback-history-slh", "The history_cutoff of algorithm-failure does not end SLH-DSA keys of an earlier fallback epoch.",
        X("valid", notices=OPAQUE + " N_KEY_RETIRED", logs={"ann": "2/2"}), lambda: on(note(fallback()), recovery(
            fallback(), "algorithm-failure", history=PAST)))
    put("fallback-history-compromise", "The history_cutoff of key-compromise ends the SLH-DSA keys too.",
        X("unverifiable", "E_KEY_CUTOFF", logs={"ann": "2/2"}), lambda: on(note(fallback()), recovery(
            fallback(), suite=SLH, history=PAST)))
    put("fallback-left", "The owner returns to composite keys.", X("valid", logs={"ann": "2/2"}),
        lambda: on(recovery(fallback(), "planned", suite=MIX, keys={"control": key("ann/k3")}).record, fallback))
    put("recovery-suite-prohibited", "SLH-DSA is prohibited and the recovery is not pinned.", X("unverifiable", "E_IDENTITY_POLICY"),
        lambda: on(note(rescue()), rescue, slh=("prohibited", None)))
    put("recovery-suite-prohibited-pinned", "The same with a pin at the recovery.", X("valid", notices=OPAQUE),
        lambda: on(note(rescue()), rescue, pin=rescue, slh=("prohibited", None)))
    put("recovery-suite-deprecated", "The authorising signature of the recovery is of a deprecated suite.",
        X("valid", notices="N_SUITE_DEPRECATED"), lambda: on(rescue().record, a, slh=("deprecated", None)))
    put("possession-suite-deprecated", "Proofs of possession do not give the suite notice.",
        X("valid"), lambda: on(rescue().record, a, mix=("deprecated", None)))

    # Cutoffs of keys.
    def stopped(reason: str, at: str = PAST):
        return rotation(a(), cutoffs={a().keys["record"]: (reason, at)})

    put("key-compromised", "A record key was declared compromised; a record without evidence does not count.",
        X("unverifiable", "E_KEY_CUTOFF"), lambda: on(note(a()), stopped("compromised")))
    put("key-compromised-backdated", "The thief backdates the record: claims never decide.",
        X("unverifiable", "E_KEY_CUTOFF"), lambda: on(note(a(), recorded_at="2026-01-01T00:00:00.000Z"), stopped("compromised")))
    put("key-cutoff-future", "The declared cutoff has not come yet; the report shows it.",
        X("valid", notices=OPAQUE + " N_KEY_RETIRED"), lambda: on(note(a()), stopped("retired", FUTURE)))
    put("earliest-cutoff", "Two cutoffs for one key: the earliest one decides.", X("unverifiable", "E_KEY_CUTOFF"),
        lambda: on(note(a()), rotation(stopped("retired", FUTURE), "record", cutoffs={a().keys["record"]: ("compromised", PAST)})))
    put("cutoff-undone-by-recovery", "A cutoff on a superseded branch has no effect (section 5.5).",
        X("valid", notices=OPAQUE + " N_KEY_RETIRED"), lambda: on(note(a()), stopped("compromised"), rescue))
    put("compromise-cutoff-after-recovery", "A record signed with a key that a key-compromise recovery cut off.",
        X("unverifiable", "E_KEY_CUTOFF"), lambda: on(note(a()), recovery(
            a(), tag="-c", cutoffs={a().keys["record"]: ("compromised", PAST)})))
    put("history-cutoff-compromise", "key-compromise with a history_cutoff ends all earlier keys.",
        X("unverifiable", "E_KEY_CUTOFF"), lambda: on(note(a()), recovery(a(), tag="-h", history=PAST)))
    put("deactivated", "After a deactivation the last keys need evidence before their cutoffs.",
        X("unverifiable", "E_KEY_CUTOFF", logs={"ann": "1/0"}),
        lambda: on(note(a()), deactivation(a(), {a().keys["record"]: ("compromised", PAST)})))
    put("deactivated-event", "The deactivation event itself.", X("valid", logs={"ann": "1/0"}), lambda: on(ended().record, a))


def register() -> None:
    json_cases()
    envelope_cases()
    signature_cases()
    policy_cases()
    identity_cases()
