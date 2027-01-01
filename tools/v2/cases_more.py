#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Cases on grants, consent, labels, references, erasure, containers, evidence, seals and usage."""

from __future__ import annotations

import struct
import zlib
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable, Mapping

import tsa
from build import (
    NOW, STAMP, WHEN, blob_path, consent, edit, erasure, evidence_of, grant, identity,
    inception, load, make, note, pack, placeholder, raw, recovery, ref, resign, revoke, rotation,
    seal, sign_manifest, stamp, withdraw, zip_bytes,
)
from cases_core import FRESH, OPAQUE, V1, alice, bob, bot, changed, cron, resigned
from common import (
    ED_LABEL, FORMAT, MIX, SLH, b64, canon, digest, manifest_digest, message, representative, strip_lf, wcj,
)
from harness import Expect as X
from harness import Input, add, on_dir, on_record, on_zip, policy

CURRENT = Path()  # directory of the case that is being built (see ``reuse_deflate``)
PAST, FUTURE = "2027-03-01T00:00:00.000Z", "2028-01-01T00:00:00.000Z"
EARLY, LATE = "2027-01-15T00:00:00.000Z", "2027-05-01T00:00:00.000Z"
ROBOT = OPAQUE + " N_NO_HUMAN_SIGNATURE"
SECOND = "2027-02-10T00:00:00.000Z"
OLD = {"digest": "sha256:" + "1" * 64, "id": "old", "origin": {"instance": "ed25519:" + "2" * 32, "project": "demo"}}


@lru_cache(maxsize=None)
def sub():
    return inception("sub", "agent", "record control")


@lru_cache(maxsize=None)
def ali():
    """alice after a rotation of the record key that declares the old one compromised."""
    return rotation(alice(), cutoffs={alice().keys["record"]: ("compromised", PAST)})


# --- grants ------------------------------------------------------------------------------------


def grant_cases() -> None:
    def put(name: str, text: str, expect: X, build: Callable[[], Input]) -> None:
        add("grant", name, text, expect, build)

    def act(g: Any, *context: Any, anchors: Any = (), pin: Any = None, **over: Any) -> Input:
        rules = {k: over.pop(k) for k in ("now", "mix", "slh") if k in over}
        return on_record(
            note(bot(), grant=g, **over), [(alice(), pin) if pin else alice(), *anchors],
            [alice(), bot(), g, *context], **rules)

    good = X("valid", notices=ROBOT, limits=FRESH, logs={"bot": "0/0"})
    plain = lru_cache(maxsize=None)(lambda: grant(alice(), bot()))
    put("agent", "An agent acts under a grant; the grant introduces its log.", good, lambda: act(plain()))
    put("agent-anchored", "The agent also has an anchor.", good, lambda: act(plain(), anchors=[bot()]))
    put("grant-record", "The grant itself.", X("valid"), lambda: on_record(plain(), [alice()], [alice()]))
    put("agent-event-introduced", "An event of the agent's log is trusted through the grant in the context.",
        X("valid", logs={"bot": "0/0"}), lambda: on_record(bot().record, [alice()], [alice(), plain()]))
    put("agent-rotation-introduced", "A later event of the agent's log: the grant names the inception that prev leads to.",
        X("valid", logs={"bot": "1/0"}), lambda: on_record(rotation(bot()).record, [alice()], [alice(), bot(), plain()]))
    put("agent-after-rotation", "The grant names the inception, so it survives a key change of the agent.",
        X("valid", notices=ROBOT, logs={"bot": "1/0"}), lambda: on_record(
            note(rotation(bot()), grant=plain()), [alice()], [alice(), rotation(bot()), plain()]))
    put("agent-fork", "The log of the agent forks; a grant does not decide between the branches.",
        X("unverifiable", "E_IDENTITY_FORK", logs={"bot": "E_IDENTITY_FORK"}), lambda: act(
            plain(), rotation(bot()), rotation(bot(), tag="-thief")))
    put("cosigner-not-introduced", "The grant introduces its grantee only, not a second agent that signs the same record.",
        X("unverifiable", "E_IDENTITY_UNTRUSTED", logs={"bot": "0/0", "sub": "E_IDENTITY_UNTRUSTED"}),
        lambda: act(plain(), sub(), signers=[bot().signer(), sub().signer()]))
    put("agent-event-invalid-grant", "A grant that is not valid introduces nothing.", X("unverifiable", "E_IDENTITY_UNTRUSTED"),
        lambda: on_record(bot().record, [], [alice(), plain()]))
    put("grant-missing", "The grant is not in the context.", X("unverifiable", "E_DEP_MISSING"),
        lambda: on_record(note(bot(), grant=plain()), [alice()], [alice(), bot()]))
    put("grant-untrusted", "The granter has no anchor.", X("unverifiable", "E_DEP_NOT_VALID"),
        lambda: on_record(note(bot(), grant=plain()), [bot()], [alice(), bot(), plain()]))
    put("grant-forged", "A grant with a bad signature.", X("unverifiable", "E_DEP_NOT_VALID"),
        lambda: act(resigned(plain(), bytes(3373)), anchors=[bot()]))
    put("grant-other-id", "The reference to the grant names another id.", X("invalid", "E_DEP_MISMATCH"), lambda: on_record(
        make(bot(), "demo.note", {}, "note", actor={
            "grant": ref(plain(), id="other"), "identity": bot().who, "idempotency_key": "1", "model": "test/model@1",
            "on_behalf_of": alice().who, "type": "agent"}, grant=plain()),
        [alice(), bot()], [alice(), bot(), plain()]))
    put("grant-other-id-not-anchored", "The same without an anchor of the agent: a grant that the reference contradicts gives no root.",
        X("invalid", "E_DEP_MISMATCH", logs={"bot": "E_IDENTITY_UNTRUSTED"}), lambda: on_record(
            make(bot(), "demo.note", {}, "note", actor={
                "grant": ref(plain(), id="other"), "identity": bot().who, "idempotency_key": "1", "model": "test/model@1",
                "on_behalf_of": alice().who, "type": "agent"}, grant=plain()),
            [alice()], [alice(), bot(), plain()]))
    stop = lambda at=PAST, **kw: revoke(alice(), plain(), at, **kw)  # noqa: E731
    own = lru_cache(maxsize=None)(lambda: grant(alice(), alice(), "own"))

    def as_agent(target: Any) -> dict[str, Any]:
        """alice revokes ``target`` while she claims to be an agent under a grant to herself."""
        return revoke(alice(), target, PAST, actor={
            "grant": ref(own()), "identity": alice().who, "idempotency_key": "1", "model": "test/model@1",
            "on_behalf_of": alice().who, "type": "agent"})

    put("revocation-cites-its-target", "A revocation as an agent cites the grant that it revokes: it is refused and does not depend on itself.",
        X("invalid", "E_ACTOR_CLASS"), lambda: on_record(as_agent(own()), [alice()], [alice(), own()]))
    put("revocation-other-actor-type", "The granter revokes as another type of actor: this is no revocation of the grant.", good,
        lambda: act(plain(), own(), as_agent(plain())))
    put("grant-is-revocation", "The cited record is a revocation, not a grant.", X("invalid", "E_DEP_MISMATCH"), lambda: on_record(
        note(bot(), grant=stop()), [alice(), bot()], [alice(), bot(), plain(), stop()]))
    put("issuer-program", "A program issues a grant.", X("invalid", "E_GRANT_ISSUER"),
        lambda: on_record(grant(cron(), bot()), [cron()], [cron()]))
    put("grantee-other", "The grant names another grantee.", X("invalid", "E_GRANT_GRANTEE"),
        lambda: act(grant(alice(), sub()), anchors=[bot()]))
    put("grantee-other-inception", "The grant names another inception than the anchor of the grantee.",
        X("invalid", "E_GRANT_GRANTEE"), lambda: act(grant(alice(), bot(), inside={
            "grantee": {"identity": bot().who, "inception": alice().digest}}), anchors=[bot()]))
    put("scope-kind", "The kind is not granted.", X("invalid", "E_GRANT_SCOPE"),
        lambda: act(grant(alice(), bot(), inside={"kinds": ["demo.other"]})))
    put("scope-action", "The action of the stage is not granted.", X("invalid", "E_GRANT_SCOPE"),
        lambda: act(plain(), stage="withdrawn"))
    put("principal", "on_behalf_of is not the granter of the root grant.", X("invalid", "E_GRANT_PRINCIPAL"),
        lambda: act(plain(), behalf=identity("bob")))
    put("human-cosigns-agent", "A person signs an agent's record as well.", X("invalid", "E_ACTOR_CLASS"),
        lambda: act(plain(), signers=[bot().signer(), alice().signer()]))
    put("agent-class", "The grantee is a program that acts as an agent.", X("invalid", "E_ACTOR_CLASS"), lambda: on_record(
        make(cron(), "demo.note", {}, "note", actor={
            "grant": ref(grant(alice(), cron())), "identity": cron().who, "idempotency_key": "1", "model": "test/model@1",
            "on_behalf_of": alice().who, "type": "agent"}),
        [alice()], [alice(), cron(), grant(alice(), cron())]))
    put("agent-event-missing", "The agent's log is not in the context.", X("unverifiable", "E_KEY_UNKNOWN"),
        lambda: on_record(note(bot(), grant=plain()), [alice()], [alice(), plain()]))

    # Delegation.
    wide = lru_cache(maxsize=None)(lambda: grant(alice(), bot(), inside={"depth": 1, "valid_until": FUTURE}))

    def child(name: str = "child", parent: Any = None, **inside: Any) -> dict[str, Any]:
        return grant(bot(), sub(), name, inside={"valid_until": FUTURE} | inside, parent=parent or wide())

    def delegated(c: Any, *context: Any, **rules: Any) -> Input:
        return on_record(note(sub(), grant=c, **rules), [alice()], [alice(), bot(), sub(), wide(), c, *context])

    put("delegated", "An agent acts under a delegated grant.", X("valid", notices=ROBOT, logs={"sub": "0/0"}),
        lambda: delegated(child()))
    put("delegated-principal", "on_behalf_of names the delegating agent instead of the root granter.",
        X("invalid", "E_GRANT_PRINCIPAL"), lambda: delegated(child(), behalf=bot().who))
    for name, text, inside in (
        ("exceeds-depth", "The child has the depth of its parent.", {"depth": 1}),
        ("exceeds-kinds", "The child grants a kind that its parent does not.", {"kinds": ["demo.note", "demo.other"]}),
        ("exceeds-actions", "The child grants an action that its parent does not.", {"actions": ["erase"]}),
        ("exceeds-scope", "The child has a wider scope.", {"scope": ["everything"]}),
        ("exceeds-no-end", "The child has no end although its parent has one.", {"valid_until": None}),
    ):
        put(name, text, X("invalid", "E_GRANT_EXCEEDS"),
            lambda inside=inside: on_record(child(**inside), [alice()], [alice(), bot(), wide()]))
    put("exceeds-no-depth-left", "The parent has depth 0.", X("invalid", "E_GRANT_EXCEEDS"),
        lambda: on_record(child(parent=plain()), [alice()], [alice(), bot(), plain()]))
    put("delegated-under-invalid", "A record under a delegated grant that is not within its parent.",
        X("unverifiable", "E_DEP_NOT_VALID"), lambda: on_record(
            note(sub(), grant=child(scope=["everything"])), [alice(), sub()],
            [alice(), bot(), sub(), wide(), child(scope=["everything"])]))
    put("delegated-root-revoked", "The root grant was revoked: the delegated grant is not valid any more, which section 7.3 step 1 reports first.",
        X("unverifiable", "E_DEP_NOT_VALID"), lambda: delegated(child(), revoke(alice(), wide(), PAST)))
    put("delegated-grant-of-revoked-root", "The delegated grant itself after the revocation of its parent.",
        X("unverifiable", "E_GRANT_REVOKED"), lambda: on_record(
            child(), [alice()], [alice(), bot(), wide(), revoke(alice(), wide(), PAST)]))
    put("delegated-revoked-by-agent", "The delegating agent revokes its own grant.", X("unverifiable", "E_GRANT_REVOKED"),
        lambda: delegated(child(), revoke(bot(), child(), PAST, parent=wide())))

    # Revocation and expiry.
    put("expired", "The grant has expired and there is no evidence.", X("unverifiable", "E_GRANT_EXPIRED"),
        lambda: act(grant(alice(), bot(), inside={"valid_until": PAST})))
    put("expired-backdated", "The agent backdates its record: the claim changes nothing.", X("unverifiable", "E_GRANT_EXPIRED"),
        lambda: act(grant(alice(), bot(), inside={"valid_until": PAST}), recorded_at="2027-01-01T00:00:00.000Z"))
    put("revoked", "The granter revoked the grant.", X("unverifiable", "E_GRANT_REVOKED"), lambda: act(plain(), stop()))
    put("revoked-later", "The revocation takes effect after evaluation_time.", good, lambda: act(plain(), stop(FUTURE)))
    put("revocation-record", "The revocation itself.", X("valid"),
        lambda: on_record(stop(), [alice()], [alice(), plain()]))
    put("revocation-by-other", "Another person tries to revoke.", X("invalid", "E_GRANT_REVOKER"),
        lambda: on_record(revoke(bob(), plain(), PAST), [alice(), bob()], [alice(), bob(), plain()]))
    put("revocation-by-other-no-effect", "A forged revocation by another person revokes nothing.", good,
        lambda: act(plain(), bob(), revoke(bob(), plain(), PAST), anchors=[bob()]))
    for name, text, change in (
        ("revocation-cause-missing", "A revocation without cause.", lambda r: r["body"]["revoke"].pop("cause") and None),
        ("revocation-cause-unknown", "A cause that the table does not have.", lambda r: r["body"]["revoke"].update(cause="lost")),
    ):
        put(name, text, X("invalid", "E_KIND_BODY_SCHEMA"),
            lambda change=change: on_record(changed(stop(), change), [alice()], [alice(), plain()]))
    put("revocation-target-missing", "The revoked grant is not in the context.", X("unverifiable", "E_DEP_MISSING"),
        lambda: on_record(stop(), [alice()], [alice()]))
    put("revocation-two-signers", "A revocation with a cosigner.", X("invalid", "E_ENV_SIGNERS"), lambda: on_record(
        stop(signers=[alice().signer(), bob().signer()]), [alice(), bob()], [alice(), bob(), plain()]))
    put("agent-revocation-other-grant", "An agent revokes its grant while acting under another one.",
        X("invalid", "E_GRANT_REVOKER"), lambda: on_record(
            revoke(bot(), child(), PAST, parent=grant(alice(), bot(), "second", inside={"depth": 1})),
            [alice()], [alice(), bot(), wide(), child(), grant(alice(), bot(), "second", inside={"depth": 1})]))
    ignored = X("valid", notices=ROBOT + " N_REVOCATION_IGNORED", limits="L_REVOCATION_IGNORED")
    put("revocation-bad-signature", "A revocation in the granter's name with a bad signature: no effect, but a notice.",
        ignored, lambda: act(plain(), resigned(stop(), bytes(3373))))
    put("revocation-damaged-copies", "Damaged copies of a revocation do not hide the good one, whatever their file digests.",
        X("unverifiable", "E_GRANT_REVOKED"),
        lambda: act(plain(), *(resigned(stop(), bytes([n]) * 3373) for n in range(8)), stop()))
    put("revocation-ignored-future", "The notice does not depend on the instant that the revocation names.",
        ignored, lambda: act(plain(), resigned(stop(FUTURE), bytes(3373))))
    put("revocation-log-hidden", "The state that signed the revocation is not in the context.", ignored,
        lambda: act(plain(), revoke(rotation(alice()), plain(), PAST)))

    # A grant that stays valid while the key of the revocation has its own story.
    lead = lru_cache(maxsize=None)(lambda: inception("eve", purposes="control record"))
    given = lru_cache(maxsize=None)(lambda: grant(lead(), bot()))

    def with_log(state: Any, *context: Any, **rules: Any) -> Input:
        return on_record(note(bot(), grant=given()), [lead()], [state, bot(), given(), *context], **rules)

    turned = lru_cache(maxsize=None)(lambda: rotation(lead()))

    def closed_key(reason: str) -> Any:
        return rotation(turned(), cutoffs={turned().keys["record"]: (reason, EARLY)})

    put("revocation-by-compromised-key", "The key of the revocation was declared compromised: a thief's revocation is undone.",
        ignored, lambda: with_log(closed_key("compromised"), revoke(turned(), given(), PAST)))
    put("revocation-by-retired-key", "The key of the revocation has a retired cutoff: the revocation keeps its effect.",
        X("unverifiable", "E_GRANT_REVOKED"), lambda: with_log(closed_key("retired"), revoke(turned(), given(), PAST)))
    put("revocation-superseded", "A recovery supersedes the state that signed the revocation; the owner must sign it again.",
        ignored, lambda: with_log(recovery(lead()), turned(), revoke(turned(), given(), PAST)))
    put("revocation-signed-again", "The owner signed the revocation again after the recovery.",
        X("unverifiable", "E_GRANT_REVOKED"), lambda: with_log(
            recovery(lead()), turned(), revoke(turned(), given(), PAST), revoke(recovery(lead()), given(), PAST, "again")))
    short = lru_cache(maxsize=None)(lambda: rotation(lead(), until={"record": EARLY}))
    put("revocation-by-expired-key", "The key of the revocation has expired: time does not enable the grant again.",
        X("unverifiable", "E_GRANT_REVOKED"), lambda: with_log(short(), revoke(short(), given(), PAST)))


# --- consent and labels ------------------------------------------------------------------------


def consent_cases() -> None:
    def put(name: str, text: str, expect: X, build: Callable[[], Input], category: str = "consent") -> None:
        add(category, name, text, expect, build)

    yes = lru_cache(maxsize=None)(lambda: consent(bob()))

    def use(target: Any, *context: Any, **over: Any) -> Input:
        return on_record(note(alice(), labels={"consent": ref(target)} | over), [alice(), bob()], [alice(), bob(), *context])

    good = X("valid", notices=OPAQUE, limits="L_LABELS_ARE_CLAIMS")
    put("cited", "A record that cites a consent.", good, lambda: use(yes(), yes()))
    put("granted", "The consent itself.", X("valid"), lambda: on_record(yes(), [bob()], [bob()]))
    put("unresolved", "The cited consent is not in the context.", X("valid", notices=OPAQUE + " N_CONSENT_UNRESOLVED"),
        lambda: use(yes()))
    put("not-a-consent", "The cited record is of another kind.", X("invalid", "E_DEP_MISMATCH"),
        lambda: use(note(bob(), "other"), note(bob(), "other")))
    put("not-valid", "The cited consent has a bad signature.", X("unverifiable", "E_DEP_NOT_VALID"),
        lambda: use(yes(), resigned(yes(), bytes(3373))))
    put("by-program", "A program gives consent.", X("invalid", "E_CONSENT_ACTOR"),
        lambda: on_record(consent(cron()), [cron()], [cron()]))
    put("window", "valid_from is later than valid_until.", X("invalid", "E_CONSENT_VALIDITY"),
        lambda: on_record(consent(bob(), inside={"valid_until": "2026-01-01T00:00:00.000Z"}), [bob()], [bob()]))
    put("revoked", "The consent was withdrawn.", X("unverifiable", "E_CONSENT_REVOKED"),
        lambda: use(yes(), yes(), withdraw(bob(), yes(), PAST)))
    put("revoked-hidden-consent", "The consent is left out, its withdrawal is present: the withdrawal is not hidden.",
        X("unverifiable", "E_CONSENT_UNDECIDED"), lambda: use(yes(), withdraw(bob(), yes(), PAST)))
    put("revoked-by-other-hidden-consent", "The consent is left out and a stranger withdraws it: undecided, not withdrawn.",
        X("unverifiable", "E_CONSENT_UNDECIDED"), lambda: use(yes(), withdraw(alice(), yes(), PAST)))
    put("revoked-later-hidden-consent", "The withdrawal takes effect after evaluation_time.",
        X("valid", notices=OPAQUE + " N_CONSENT_UNRESOLVED"), lambda: use(yes(), withdraw(bob(), yes(), FUTURE)))
    put("revocation-record", "The withdrawal itself.", X("valid"),
        lambda: on_record(withdraw(bob(), yes(), PAST), [bob()], [bob(), yes()]))
    put("revocation-two-signers", "A withdrawal with a cosigner: a missing log of the cosigner could undo it.",
        X("invalid", "E_ENV_SIGNERS"), lambda: on_record(
            withdraw(bob(), yes(), PAST, signers=[alice().signer(), bob().signer()]), [alice(), bob()], [alice(), bob(), yes()]))
    put("revoked-by-other", "Another person withdraws the consent.", X("invalid", "E_CONSENT_REVOKER"),
        lambda: on_record(withdraw(alice(), yes(), PAST), [alice(), bob()], [alice(), bob(), yes()]))
    put("revoked-by-other-no-effect", "That withdrawal has no effect.", good,
        lambda: use(yes(), yes(), withdraw(alice(), yes(), PAST)))
    put("revocation-ignored", "A withdrawal with a bad signature does not count.",
        X("valid", notices=OPAQUE + " N_REVOCATION_IGNORED"),
        lambda: use(yes(), yes(), resigned(withdraw(bob(), yes(), PAST), bytes(3373))))

    salt = b64(bytes(range(32)))
    source = lru_cache(maxsize=None)(lambda: note(bob(), "source", labels={"sensitivity": "personal"}, salt=salt))

    def derive(level: str | None, target: Any, *context: Any, rel: str = "derived_from") -> Input:
        extra = {"labels": {"sensitivity": level}, "salt": salt} if level else {}
        return on_record(note(alice(), refs=[{"ref": ref(target), "rel": rel}], **extra), [alice(), bob()],
                         [alice(), bob(), *context])

    def label(*args: Any) -> None:
        put(*args, category="labels")

    label("kept", "A derived record keeps the sensitivity of its source.", good, lambda: derive("personal", source(), source()))
    label("downgrade", "A derived record is less sensitive than its source.", X("invalid", "E_LABEL_DOWNGRADE"),
          lambda: derive("internal", source(), source()))
    label("downgrade-absent", "A derived record has no sensitivity.", X("invalid", "E_LABEL_DOWNGRADE"),
          lambda: derive(None, source(), source(), rel="correction_of"))
    label("downgrade-invalid-source", "The verdict of the source does not matter.", X("invalid", "E_LABEL_DOWNGRADE"),
          lambda: derive(None, source(), resigned(source(), bytes(3373))))
    label("other-relation", "The relation supersedes does not propagate labels.", X("valid", notices=OPAQUE),
          lambda: derive(None, source(), source(), rel="supersedes"))
    label("unchecked", "The source is not in the context.", X("valid", notices=OPAQUE + " N_LABEL_UNCHECKED", limits="L_LABEL_UNCHECKED"),
          lambda: derive("personal", source()))
    label("migrated-from-v1", "A version 1 source is not resolved, so its label is unchecked.",
          X("valid", notices=OPAQUE + " N_LABEL_UNCHECKED", limits="L_LABEL_UNCHECKED"),
          lambda: on_record(note(alice(), refs=[{"ref": OLD, "rel": "migrated_from"}]), [alice()], [alice()]))
    label("licence-depth-16", "Licence nesting of 16 is the limit.", good,
          lambda: on_record(note(alice(), labels={"licence": "(" * 16 + "MIT" + ")" * 16}), [alice()], [alice()]))
    label("licence", "A nested licence expression.", good,
          lambda: on_record(note(alice(), labels={"licence": "(MIT OR\tApache-2.0+) AND GPL-2.0-only WITH Classpath-exception-2.0"}),
                            [alice()], [alice()]))
    label("local-only-record", "A local-only record as a record target.", good,
          lambda: on_record(note(alice(), labels={"sensitivity": "local-only"}, salt=salt), [alice()], [alice()]))


# --- references --------------------------------------------------------------------------------


def reference_cases() -> None:
    def states() -> Input:
        good, bad = note(alice(), "good"), resigned(note(alice(), "bad"), bytes(3373))
        gone, other = note(alice(), "gone"), note(alice(), "other")
        proof = erasure(alice(), gone)
        targets = [OLD, ref(good), ref(bad), ref(gone), ref(other, digest="sha384:" + "0" * 96), ref(note(alice(), "nowhere"))]
        main = note(alice(), "main", refs=[{"ref": t, "rel": "supersedes"} for t in targets])
        return on_record(main, [alice()], [alice(), good, bad, other, proof, placeholder(gone, proof)])

    add("reference", "states", "One reference of each state: v1, found, unverifiable (target not valid), erased, unverifiable (other digest), missing.",
        X("valid", notices=OPAQUE), states)
    add("reference", "erased-unproved", "The placeholder of the target has no attestation: the state is unverifiable.",
        X("valid", notices=OPAQUE), lambda: on_record(
            note(alice(), refs=[{"ref": ref(note(alice(), "gone")), "rel": "supersedes"}]), [alice()],
            [alice(), placeholder(note(alice(), "gone"), erasure(alice(), note(alice(), "gone")))]))
    add("reference", "own-id", "A new version supersedes a missing record with its own origin and id: the referring record is "
        "itself a record with this origin and id and another digest, so the state is unverifiable.",
        X("valid", notices=OPAQUE), lambda: on_record(
            note(alice(), refs=[{"ref": ref(note(alice(), text="first")), "rel": "supersedes"}]), [alice()], [alice()]))

    def to_placeholder() -> Input:
        gone = note(alice(), "gone")
        proof = erasure(alice(), gone)
        return on_record(note(alice(), refs=[{"ref": ref(placeholder(gone, proof)), "rel": "supersedes"}]), [alice()],
                         [alice(), proof, placeholder(gone, proof)])

    add("reference", "to-placeholder", "A reference to the placeholder's own record digest: its verdict is erased, not valid.",
        X("valid", notices=OPAQUE), to_placeholder)
    for name, text, over in (
        ("origin", "another origin", {"origin": {"instance": identity("bob"), "project": "demo"}}),
        ("id", "another id", {"id": "x"}),
        ("kind", "another kind", {"kind": "demo.other"}),
    ):
        add("reference", "mismatch-" + name, "A target found by digest has %s than the reference claims." % text,
            X("invalid", "E_DEP_MISMATCH"), lambda over=over: on_record(
                note(alice(), refs=[{"ref": ref(note(alice(), "t"), **over), "rel": "receipt_of"}]), [alice()],
                [alice(), note(alice(), "t")]))


# --- erasure -----------------------------------------------------------------------------------


def erasure_cases() -> None:
    def put(name: str, text: str, expect: X, build: Callable[[], Input]) -> None:
        add("erasure", name, text, expect, build)

    gone = lru_cache(maxsize=None)(lambda: note(alice(), "gone"))
    proof = lru_cache(maxsize=None)(lambda: erasure(alice(), gone()))
    put("placeholder", "A placeholder with its attestation.", X("erased"),
        lambda: on_record(placeholder(gone(), proof()), [alice()], [alice(), proof()]))
    put("placeholder-unproved", "The attestation is not in the context.", X("unverifiable", "E_DEP_MISSING"),
        lambda: on_record(placeholder(gone(), proof()), [alice()], [alice()]))
    put("placeholder-other-kind", "The attestation is not an erasure record.", X("invalid", "E_DEP_MISMATCH"),
        lambda: on_record(placeholder(gone(), note(alice())), [alice()], [alice(), note(alice())]))
    put("placeholder-mismatch", "The attestation names another record.", X("invalid", "E_ERASE_MISMATCH"),
        lambda: on_record(placeholder(note(alice(), "kept"), proof()), [alice()], [alice(), proof()]))
    put("placeholder-with-signers", "A placeholder is a closed object without signers.", X("invalid", "E_KIND_BODY_SCHEMA"),
        lambda: on_record(placeholder(gone(), proof(), signers=[], sigs=[]), [alice()], [alice(), proof()]))
    put("other-party", "Somebody else attests the erasure.", X("erased", notices="N_ERASE_OTHER_PARTY"),
        lambda: on_record(placeholder(gone(), erasure(bob(), gone())), [bob()], [bob(), erasure(bob(), gone())]))
    put("program-without-basis", "A program erases without a basis.", X("invalid", "E_ERASE_BASIS"),
        lambda: on_record(erasure(cron(), gone()), [cron()], [cron()]))
    right = lambda *actions, kinds=("weave.erasure",): grant(  # noqa: E731
        alice(), cron(), inside={"actions": list(actions), "kinds": list(kinds)})
    put("program-with-basis", "A program erases under a grant with the action erase.",
        X("valid", notices="N_NO_HUMAN_SIGNATURE", logs={"cron": "0/0"}),
        lambda: on_record(erasure(cron(), gone(), basis=right("erase")), [alice()], [alice(), cron(), right("erase")]))
    put("program-without-erase", "The grant of a program has only accept.", X("invalid", "E_GRANT_SCOPE"),
        lambda: on_record(erasure(cron(), gone(), basis=right("accept")), [alice()], [alice(), cron(), right("accept")]))
    put("program-kind-not-granted", "The grant of a program has erase but not the kind weave.erasure.", X("invalid", "E_GRANT_SCOPE"),
        lambda: on_record(erasure(cron(), gone(), basis=right("erase", kinds=("demo.note",))), [alice()],
                          [alice(), cron(), right("erase", kinds=("demo.note",))]))
    may = lambda *actions: grant(alice(), bot(), inside={"actions": list(actions), "kinds": ["weave.erasure"]})  # noqa: E731
    put("agent-without-accept", "An agent needs accept as well as erase.", X("invalid", "E_GRANT_SCOPE"),
        lambda: on_record(erasure(bot(), gone(), grant=may("erase")), [alice()], [alice(), bot(), may("erase")]))
    put("agent-for-origin", "An agent erases on behalf of the origin: not another party.", X("erased"),
        lambda: on_record(placeholder(gone(), erasure(bot(), gone(), grant=may("accept", "erase"))), [alice()], [
            alice(), bot(), may("accept", "erase"), erasure(bot(), gone(), grant=may("accept", "erase"))]))

    def box(*records: Any) -> Input:
        return on_dir(pack(list(records), alice()), [alice()], [alice()])

    put("container", "An erased record in a container.", X("valid", limits="L_OFFLINE_CONTEXT"),
        lambda: box(proof(), placeholder(gone(), proof())))
    put("container-no-placeholder", "The erasure record has no placeholder.", X("invalid", container="E_ERASE_PLACEHOLDER"),
        lambda: box(proof()))
    put("container-invalid-erasure", "Only a valid erasure record needs a placeholder in the container.",
        X("invalid", {"erasure": "E_SIG_MLDSA"}), lambda: box(resigned(proof(), bytes(3373))))
    put("container-original-kept", "The erased record is still in the container.",
        X("invalid", container="E_ERASE_CONTRADICTION", notices=OPAQUE), lambda: box(proof(), placeholder(gone(), proof()), gone()))
    put("container-two-placeholders", "Two placeholders name one digest.", X("invalid", container="E_ERASE_CONTRADICTION"),
        lambda: box(proof(), placeholder(gone(), proof()),
                    placeholder(gone(), proof(), attestation=ref(proof()) | {"hints": ["test:1"]})))


# --- containers --------------------------------------------------------------------------------


def simple(**over: Any) -> dict[str, bytes]:
    return pack([note(alice())], alice(), **over)


def container_cases() -> None:
    def put(name: str, text: str, expect: X, build: Callable[[], Input], heavy: bool = False) -> None:
        add("container", name, text, expect, build, heavy)

    def box(files: Any, **rules: Any) -> Input:
        return on_dir(files, [alice()], [alice()], **rules)

    good = X("valid", notices=OPAQUE, limits=FRESH, logs={"alice": "0/0"})
    put("directory", "A container directory.", good, lambda: box(simple()))
    put("zip", "The same container as a zip file.", good, lambda: on_zip(simple(), [alice()], [alice()]))
    put("with-log", "The container carries the identity log; --context is not needed.", good,
        lambda: on_dir(pack([note(alice()), alice().record], alice()), [alice()]))
    put("trailing-lf-files", "The manifest and the attestation file end with one LF.", good, lambda: box(
        {p: d + b"\n" if p.endswith(("manifest.json", "sig.json")) else d for p, d in simple().items()}))
    loose = lambda name="loose": note(alice(), name, stage="proposed", sign=False)  # noqa: E731
    put("unsigned-record", "An unsigned proposed record is vouched for by the publisher.",
        X("valid", notices=OPAQUE + " N_CONTAINER_ONLY", limits="L_CONTAINER_ONLY"), lambda: box(pack([loose()], alice())))
    put("unsigned-in-unauthenticated", "The manifest signature is bad: the unsigned record is not authenticated.",
        X("invalid", "E_SIG_ABSENT", "E_SIG_ED25519"), lambda: box(edit(
            pack([loose()], alice()), "signatures/manifest.sig.json",
            lambda a: a["signatures"][0].update(value=a["signatures"][0]["value"][:-20] + "A" * 20))))
    agent = lambda **kw: note(bot(), grant=plain_grant(), sign=False, **kw)  # noqa: E731
    put("unsigned-agent-record", "The authorisation procedure runs for an unsigned agent record too.",
        X("valid", notices=OPAQUE + " N_CONTAINER_ONLY"), lambda: on_dir(
            pack([agent(stage="proposed")], alice()), [alice()], [alice(), plain_grant()]))
    put("unsigned-agent-record-scope", "The publisher does not replace the grant.", X("invalid", "E_GRANT_SCOPE"), lambda: on_dir(
        pack([agent(stage="withdrawn")], alice()), [alice()], [alice(), plain_grant()]))
    put("revocation-second-signer", "A revocation with a second signer is refused by itself; it does not revoke and it is not "
        "silently unverifiable.", X("invalid", {"revocation": "E_ENV_SIGNERS"}, notices=ROBOT), lambda: on_dir(
            pack([note(bot(), grant=plain_grant()), revoke(alice(), plain_grant(), PAST, signers=[
                alice().signer(), bob().signer()])], alice()), [alice()], [alice(), bot(), plain_grant()]))
    put("unsigned-only-in-context", "A copy of the unsigned record in the context is not authenticated by it; the target's own file is.",
        X("valid", notices=OPAQUE + " N_CONTAINER_ONLY"), lambda: on_dir(
            pack([loose()], alice()), [alice()], [alice(), raw(loose()) + b"\n"]))
    put("publisher-untrusted", "The publisher has no anchor.", X("unverifiable", container="E_IDENTITY_UNTRUSTED", notices=OPAQUE),
        lambda: on_dir(pack([note(bob())], alice()), [bob()], [alice(), bob()]))
    put("publisher-event-missing", "The event cited by the manifest signer is missing.",
        X("unverifiable", "E_KEY_UNKNOWN", "E_KEY_UNKNOWN"), lambda: on_dir(simple(), [alice()]))
    put("grant-does-not-introduce-publisher", "A grant introduces an agent for its records, not for a manifest.",
        X("unverifiable", container="E_IDENTITY_UNTRUSTED"), lambda: on_dir(
            pack([grant(alice(), press())], [press().signer("manifest")]), [alice()], [alice(), press()]))
    put("record-key-signs-manifest", "A record key signs the manifest.", X("invalid", container="E_SIGNER_KEY", notices=OPAQUE),
        lambda: box(pack([note(alice())], [alice().signer()])))
    put("manifest-replays-record-signature", "The manifest signature was made with the purpose record.",
        X("invalid", container="E_SIG_MLDSA", notices=OPAQUE), lambda: box(edit(
            simple(), "signatures/manifest.sig.json",
            canon(sign_manifest(load(simple()["manifest.json"]), [alice().signer("manifest")], "record")))))
    after = lambda: rotation(alice(), "manifest")  # noqa: E731
    put("manifest-key-retired", "The manifest key was rotated out.", X("valid", notices=OPAQUE + " N_KEY_RETIRED", limits="L_RETIRED_KEY"),
        lambda: on_dir(simple(), [alice()], [after()]))
    put("manifest-suite-deprecated", "The suite is deprecated.", X("valid", notices=OPAQUE + " N_SUITE_DEPRECATED"),
        lambda: box(simple(), mix=("deprecated", None)))
    put("two-publishers", "Two identities sign the manifest; one of them has a bad signature.",
        X("invalid", container="E_SIG_MLDSA", notices=OPAQUE), lambda: on_dir(edit(
            pack([note(alice())], [alice().signer("manifest"), press().signer("manifest")],
                 manifest={"origin": {"instance": alice().who, "project": "demo"}}),
            "signatures/manifest.sig.json",
            lambda a: a["signatures"][1].update(value=b64(bytes(3373)))), [alice(), press()], [alice(), press()]))
    put("one-invalid-record", "One bad record makes the container invalid; the others keep their verdicts.",
        X("invalid", {"bad": "E_SIG_MLDSA"}, notices=OPAQUE),
        lambda: box(pack([note(alice()), resigned(note(alice(), "bad"), bytes(3373))], alice())))
    put("local-only", "A local-only record is exported.", X("invalid", container="E_LABEL_LOCAL_ONLY", notices=OPAQUE),
        lambda: box(pack([note(alice(), labels={"sensitivity": "local-only"}, salt=b64(bytes(32)))], alice())))
    may = lru_cache(maxsize=None)(lambda: grant(alice(), bot()))
    put("idempotency-duplicate", "Two records with one origin and one idempotency key.",
        X("valid", notices=ROBOT + " N_IDEMPOTENCY_DUPLICATE"), lambda: on_dir(
            pack([note(bot(), n, grant=may(), idem="same") for n in ("one", "two")], alice()),
            [alice()], [alice(), bot(), may()]))
    put("record-entry", "The manifest entry names another id than the record.", X("invalid", "E_RECORD_ENTRY"), lambda: box(
        resign(simple(), lambda m: m["records"][0].update(id="other"), [alice().signer("manifest")])))
    put("record-not-json", "A listed record is not JSON; its entry values are reported.", X("invalid", "E_JSON_INVALID"), lambda: box(
        pack([b"not json"], alice(), meta={"digest": "sha384:" + "1" * 96, "id": "x"})))

    # The gate.
    def gate(name: str, text: str, code: str, files: Callable[[], Any], fault: str | None = None) -> None:
        put(name, text, X("invalid", container=code), lambda: box(files(), fault=fault))

    thief = lambda: rotation(alice(), tag="-thief")  # noqa: E731
    put("manifest-signers-differ", "The first failing steps of two manifest signers differ: one cites a missing event (S1, "
        "unverifiable), one a superseded event (S2, invalid). The invalid outcome is the code.",
        X("invalid", container="E_IDENTITY_SUPERSEDED", notices=OPAQUE + " N_KEY_RETIRED"), lambda: on_dir(
            pack([note(alice())], [thief().signer("manifest"), press().signer("manifest")],
                 manifest={"origin": {"instance": alice().who, "project": "demo"}}),
            [alice(), press()], [recovery(alice()), thief()]))

    att = "signatures/manifest.sig.json"
    me = lambda: [alice().signer("manifest")]  # noqa: E731
    path = lambda f: next(p for p in f if p.startswith("records/"))  # noqa: E731
    gate("manifest-missing", "There is no manifest.json.", "E_MANIFEST_MISSING", lambda: edit(simple(), "manifest.json", None))
    gate("manifest-not-canonical", "The manifest has whitespace.", "E_JSON_NOT_CANONICAL",
         lambda: edit(simple(), "manifest.json", b" " + simple()["manifest.json"]))
    gate("manifest-v1-format", "The manifest claims version 1 (downgrade).", "E_MANIFEST_FORMAT",
         lambda: edit(simple(), "manifest.json", lambda m: m.update(format="weave-record/1")))
    add("container", "genuine-v1-container", "A genuine version 1 container given to version 2 verification: refused, version 1 is not tried. "
        "Its record file names have 64 digits, so the layout (G1) fails before the format of the manifest (G3).",
        X("invalid", container="E_CONTAINER_ENTRY"), lambda: box(v1_files("l1-valid")))
    gate("manifest-unknown-member", "An unlisted member.", "E_MANIFEST_SCHEMA",
         lambda: resign(simple(), lambda m: m.update(level="L2"), me()))
    gate("manifest-records-empty", "No record.", "E_MANIFEST_SCHEMA", lambda: resign(simple(), lambda m: m.update(records=[]), me()))
    gate("manifest-signers-empty", "The signers are removed (stripping).", "E_MANIFEST_SCHEMA",
         lambda: edit(simple(), "manifest.json", lambda m: m.update(signers=[])))
    gate("manifest-suite-unknown", "A manifest signer of an unregistered suite.", "E_SUITE_UNKNOWN",
         lambda: edit(simple(), "manifest.json", lambda m: m["signers"][0].update(key="ed25519:" + "0" * 96)))
    gate("manifest-signer-not-publisher", "The publisher is not among the signers.", "E_MANIFEST_SIGNER",
         lambda: pack([note(alice())], alice(), manifest={"origin": {"instance": identity("bob"), "project": "demo"}}))
    gate("attestation-missing", "There is no attestation file.", "E_ATTESTATION_MISSING", lambda: edit(simple(), att, None))
    gate("attestation-not-json", "The attestation file is empty.", "E_JSON_INVALID", lambda: edit(simple(), att, b""))
    gate("attestation-unknown-member", "An unlisted member in the attestation file.", "E_ATTESTATION_SCHEMA",
         lambda: edit(simple(), att, lambda a: a.update(level="L2")))
    gate("manifest-digest", "The attestation file names another manifest.", "E_MANIFEST_DIGEST",
         lambda: edit(simple(), att, lambda a: a.update(digest="sha384:" + "0" * 96)))
    gate("manifest-changed", "The manifest was changed after signing.", "E_MANIFEST_DIGEST",
         lambda: edit(simple(), "manifest.json", lambda m: m.update(created_at=NOW)))
    gate("manifest-signature-removed", "The manifest signature is removed.", "E_SIG_MISMATCH",
         lambda: edit(simple(), att, lambda a: a.update(signatures=[])))
    gate("manifest-signature-stripped", "Only the Ed25519 component is left.", "E_SIG_VALUE",
         lambda: edit(simple(), att, lambda a: a["signatures"][0].update(value=a["signatures"][0]["value"][-86:])))
    gate("record-missing", "A listed record is missing.", "E_RECORD_MISSING", lambda: edit(simple(), path(simple()), None))
    gate("record-changed", "A signature byte of a record was changed after the export.", "E_RECORD_FILE",
         lambda: edit(simple(), path(simple()), raw(resigned(note(alice()), bytes(3373)))))
    gate("record-extra", "A record that is not listed.", "E_RECORD_EXTRA",
         lambda: simple() | {"records/" + "0" * 96 + ".json": raw(note(alice()))})
    gate("record-too-large", "A listed record is above its limit.", "E_JSON_SIZE", lambda: pack(
        [b" " * 1048577], alice(), meta={"digest": "sha384:" + "1" * 96, "id": "x"}))
    put("blob", "A container with a blob.", good, lambda: box(simple(blobs=[b"blob"])))
    gate("blob-missing", "A listed blob is missing.", "E_BLOB", lambda: edit(simple(blobs=[b"blob"]), blob_path(b"blob"), None))
    gate("blob-changed", "A blob was changed.", "E_BLOB", lambda: edit(simple(blobs=[b"blob"]), blob_path(b"blob"), b"BLOB"))
    gate("blob-size", "The listed size is wrong.", "E_BLOB",
         lambda: resign(simple(blobs=[b"blob"]), lambda m: m["blobs"][0].update(size=5), me()))
    gate("blob-extra", "A blob that is not listed.", "E_BLOB", lambda: simple() | {blob_path(b"blob"): b"blob"})

    # Predecessors.
    first = lru_cache(maxsize=None)(lambda: strip_lf(simple()["manifest.json"]))
    link = lambda data: (data, manifest_digest(data))  # noqa: E731
    put("previous", "The previous container is a version 2 one.", X("valid", notices=OPAQUE, limits="L_PREVIOUS_UNVERIFIED"),
        lambda: box(simple(previous=link(first()))))
    old = lambda: (V1 / "integrity-levels" / "l1-valid" / "container" / "manifest.json").read_bytes()  # noqa: E731
    v1_link = lambda: (old(), wcj.sha256_digest(b"weave-record/1/manifest-digest\n" + strip_lf(old())))  # noqa: E731

    def after_v1(project: str) -> dict[str, bytes]:
        return simple(previous=v1_link(), manifest={"origin": {"instance": alice().who, "project": project}})

    put("previous-v1", "The previous container is a genuine version 1 one.",
        X("valid", notices=OPAQUE + " N_PREVIOUS_V1", limits="L_PREVIOUS_UNVERIFIED"), lambda: box(after_v1("example")))
    gate("previous-v1-other-project", "A version 1 predecessor of another project.", "E_PREVIOUS_LINK", lambda: after_v1("demo"))
    gate("previous-v1-as-v2", "A version 1 predecessor is linked as version 2.", "E_PREVIOUS_LINK",
         lambda: simple(previous=(old(), manifest_digest(old())), manifest={"origin": {"instance": alice().who, "project": "example"}}))
    gate("previous-unexpected", "previous/manifest.json although there is no link.", "E_PREVIOUS_UNEXPECTED",
         lambda: simple() | {"previous/manifest.json": first()})
    gate("previous-missing", "previous/manifest.json is missing.", "E_PREVIOUS_MISSING",
         lambda: edit(simple(previous=link(first())), "previous/manifest.json", None))
    gate("previous-other-digest", "The link has another digest.", "E_PREVIOUS_LINK",
         lambda: simple(previous=(first(), "sha384:" + "0" * 96)))
    gate("previous-other-instance", "The predecessor is of another publisher.", "E_PREVIOUS_LINK", lambda: simple(
        previous=link(canon(load(first()) | {"origin": {"instance": identity("bob"), "project": "demo"}}))))

    # Files and zip structure (G1).
    entry, size, broken = "E_CONTAINER_ENTRY", "E_CONTAINER_SIZE", "E_CONTAINER_ZIP"
    gate("file-outside-layout", "readable/ does not exist in version 2.", entry, lambda: simple() | {"readable/index.txt": b"hello"}, entry)
    gate("v1-blob-directory", "blobs/sha256 does not exist in version 2.", entry, lambda: simple() | {"blobs/sha256/" + "0" * 64: b""}, entry)
    gate("timestamp-leading-zero", "timestamp-01.tsr is outside the layout.", entry,
         lambda: simple() | {"signatures/timestamp-01.tsr": b""}, entry)

    def zipped(name: str, text: str, code: str, build: Callable[[], bytes]) -> None:
        put(name, text, X("invalid", container=code), lambda: on_zip(simple(), [alice()], [alice()], fault=code, data=build()))

    items = lambda: list(simple().items())  # noqa: E731
    zipped("zip-truncated", "The last octet of the zip file is missing.", broken, lambda: zip_bytes(items())[:-1])
    zipped("zip-comment", "The archive has a comment.", broken, lambda: zip_bytes(items(), comment=b"x"))
    zipped("zip-prefix", "Octets before the first entry.", broken, lambda: zip_bytes(items(), prefix=b"MZ"))
    zipped("zip-names-differ", "The local header has another name than the central directory.", broken,
           lambda: zip_bytes(items(), local_name={"manifest.json": "manifest.jsom"}))
    zipped("zip-crc", "The CRC-32 of a member is wrong in both headers.", broken,
           lambda: zip_bytes(items(), crc={"manifest.json": 1}))
    put("zip-deflate", "The members are deflated.", good, lambda: on_zip(
        simple(), [alice()], [alice()], zipped={"deflate": reuse_deflate()}))
    put("zip-directory-entry", "Directory entries without data are ignored, also outside the layout.", good, lambda: on_zip(
        simple(), [alice()], [alice()], data=zip_bytes(items() + [("records/", b""), ("other/", b"")])))
    zipped("zip-layout-before-crc", "A file outside the layout and a wrong CRC-32: the layout is tested first and alone.", entry,
           lambda: zip_bytes(items() + [("readable/x", b"")], crc={"manifest.json": 1}))
    zipped("zip-duplicate-name", "Two entries with one name.", entry, lambda: zip_bytes(items() + items()[:1]))
    zipped("zip-dot-dot", "An entry outside the root.", entry, lambda: zip_bytes(items() + [("../x", b"")]))
    zipped("zip-symlink", "An entry that is a symbolic link.", entry,
           lambda: zip_bytes(items(), mode={"manifest.json": 0o120777}))
    zipped("zip-declared-total", "The declared sizes are above 1 GiB; this is tested before the structure of the entries.", size,
           lambda: zip_bytes(items(), declared={"manifest.json": 1073741825}))
    put("work-limit", "2,222 records with nine SLH-DSA signers each, one manifest signer and two receipts: 200,001 units of work. The signature values are zero; "
        "a verifier refuses the container before it checks any signature.", X("invalid", container="E_WORK_LIMIT"), work_limit, True)


@lru_cache(maxsize=None)
def press():
    """An agent that also has a manifest key."""
    return inception("sub", "agent", "record control manifest", tag="-press")


def v1_files(name: str) -> dict[str, bytes]:
    root = V1 / "integrity-levels" / name / "container"
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


class Repeated(Mapping[str, bytes]):
    """A container whose records are made on demand: together they have about 440 MB."""

    COUNT = 2222

    def __init__(self) -> None:
        self.zeros = b'"value":"' + b64(bytes(16224)).encode() + b'"'
        self.keys_ = [SLH + ":%096x" % i for i in range(1, 10)]
        self.sigs = [{"key": k, "value": ""} for k in self.keys_]
        self.names: dict[str, int] = {}
        listing = []
        for i in range(self.COUNT):
            record = self.record(i)
            name = digest("record", canon({k: v for k, v in record.items() if k != "sigs"}))
            data = self.file(record)
            self.names["records/" + name[7:] + ".json"] = i
            listing.append({"digest": name, "file_digest": digest("file", data), "id": record["id"], "kind": record["kind"]})
        self.small = pack([note(alice())], alice(), manifest={"records": sorted(listing, key=lambda e: e["digest"])},
                          stamps=[{}, {"gen_time": SECOND}])
        self.small = {p: d for p, d in self.small.items() if not p.startswith("records/")}

    def file(self, record: dict[str, Any]) -> bytes:
        """The canonical file, with the long signature values put in as octets."""
        return canon(record).replace(b'"value":""', self.zeros)

    def record(self, i: int) -> dict[str, Any]:
        who = alice().who
        return {
            "actor": {"identity": who, "type": "human"},
            "body": {
                "class": "human", "cutoffs": [], "epoch": 0, "history_cutoff": None, "keys": [],
                "prev": "sha384:" + "0" * 96, "reason": None, "recovery": SLH + ":" + "f" * 96,
                "recovery_key": None, "seq": 1, "type": "deactivation",
            },
            "format": FORMAT, "id": "work-%04d" % i, "kind": "weave.identity",
            "origin": {"instance": who, "project": "demo"}, "recorded_at": WHEN,
            "signers": [{"event": None, "identity": who, "key": k} for k in self.keys_],
            "sigs": self.sigs, "stage": "accepted",
        }

    def __getitem__(self, path: str) -> bytes:
        return self.file(self.record(self.names[path])) if path in self.names else self.small[path]

    def __iter__(self) -> Any:
        return iter([*self.small, *self.names])

    def __len__(self) -> int:
        return len(self.small) + len(self.names)


def work_limit() -> Input:
    files = Repeated()
    entries = ((path, files[path]) for path in files)
    return on_zip(files, [alice()], fault="E_WORK_LIMIT", data=zip_bytes(entries, deflate=reuse_deflate()))


def reuse_deflate() -> Callable[[str, bytes], bytes]:
    """Raw DEFLATE.  The stream of the committed zip is used again when it still gives the
    same content, so that another zlib version does not change the vector."""
    old: dict[str, bytes] = {}
    committed = CURRENT / "container.zip"
    if committed.is_file():
        data, at = committed.read_bytes(), 0
        while data[at : at + 4] == b"PK\3\4":
            packed, _, length = struct.unpack("<IIH", data[at + 18 : at + 28])
            start = at + 30 + length
            old[data[at + 30 : start].decode()] = data[start : start + packed]
            at = start + packed

    def deflate(name: str, content: bytes) -> bytes:
        stream = old.get(name)
        if stream is not None:
            try:
                if zlib.decompress(stream, -15) == content:
                    return stream
            except zlib.error:
                pass
        packer = zlib.compressobj(9, zlib.DEFLATED, -15)
        return packer.compress(content) + packer.flush()

    return deflate


# --- evidence ----------------------------------------------------------------------------------


def evidence_cases() -> None:
    def put(name: str, text: str, expect: X, build: Callable[[], Input], category: str = "evidence") -> None:
        add(category, name, text, expect, build)

    RSA = ("rsa", "", None)

    def box(files: Any, *context: Any, trust: Any = (RSA,), anchors: Any = None, **rules: Any) -> Input:
        return on_dir(files, anchors or [alice()], context or [alice()], tsa_=trust, **rules)

    def one(**spec: Any) -> dict[str, bytes]:
        return simple(stamps=[spec])

    good = X("valid", notices=OPAQUE, limits="L_TS_CLASSICAL")
    put("receipt", "A receipt over the manifest, the record files and the signatures.", good, lambda: box(one()))
    for kind, sha in (("rsa", "sha384"), ("rsa", "sha512"), ("p256", "sha256"), ("p256", "sha384"), ("p384", "sha256"), ("p384", "sha384")):
        put("receipt-%s-%s" % (kind, sha), "Signer algorithm %s with %s." % (kind, sha), good,
            lambda kind=kind, sha=sha: box(one(key=kind, digest=sha), trust=[(kind, "", None)]))
    for form, text in (
        ("imprint-bare", "The hash algorithm of the imprint has no parameters."),
        ("rsa-named", "The signature algorithm is sha256WithRSAEncryption."),
        ("ess-sha384", "signingCertificateV2 uses SHA-384."),
    ):
        put("receipt-" + form, text, good, lambda form=form: box(one(form=form)))
    lattice = {"key": "ml-dsa-65", "digest": "sha512"}
    PQ = ("ml-dsa-65", "", None)
    put("receipt-ml-dsa-65", "An ML-DSA-65 receipt (RFC 9882, empty context).", X("valid", notices=OPAQUE),
        lambda: box(one(**lattice), trust=[PQ]))
    hashed = {"key": tsa.SLH, "digest": "sha512"}
    put("receipt-slh-dsa-sha2-192s", "An SLH-DSA-SHA2-192s receipt (RFC 9814, empty context).", X("valid", notices=OPAQUE),
        lambda: box(one(**hashed), trust=[(tsa.SLH, "", None)]))
    put("receipt-sha512", "A receipt with a sha512 imprint over every file.", good, lambda: box(one(hash="sha512")))
    put("accuracy", "The accuracy moves the bound: 1.5 s and 1 microsecond, rounded up.", good,
        lambda: box(one(accuracy=(1, 500, 1))))
    put("fraction", "Digits below a millisecond of genTime are cut off.", good, lambda: box(one(fraction=".1239")))

    def defect(name: str, text: str, code: str, **spec: Any) -> None:
        trust = [(spec.get("key", "rsa"), spec.get("variant", ""), None)]
        put(name, text, X("invalid", container=code, notices=OPAQUE), lambda: box(one(**spec), trust=trust))

    defect("not-der", "The receipt is not DER.", "E_TS_SCHEMA", fault="not-der")
    defect("trailing-octet", "An octet after the receipt.", "E_TS_SCHEMA", fault="trailing")
    defect("granted-with-mods", "The status is grantedWithMods.", "E_TS_SCHEMA", fault="status")
    defect("tst-version", "TSTInfo has version 2.", "E_TS_SCHEMA", fault="tst-version")
    defect("ml-dsa-parameters", "id-ml-dsa-65 with NULL parameters.", "E_TS_SCHEMA", fault="pq-parameters", **lattice)
    defect("accuracy-zero-millis", "An explicit zero in the accuracy (checked last).", "E_TS_SCHEMA", fault="zero-millis", accuracy=(1, 0, None))
    defect("gen-time-impossible", "genTime is 30 February; this is tested before the certificate, which is wrong as well.",
           "E_TS_SCHEMA", fault="gen-time", variant="no-eku")
    defect("imprint-algorithm", "The imprint uses another hash than the attestation file lists.", "E_TS_IMPRINT", fault="imprint-algorithm")
    defect("imprint-value", "The imprint has another value.", "E_TS_IMPRINT", fault="imprint-value")
    defect("no-certificate", "The token has no signer certificate.", "E_TS_CMS", fault="no-certificate")
    defect("rsa-pss", "RSA-PSS is refused.", "E_TS_ALGORITHM", fault="pss")
    defect("mixed-hashes", "The digest is SHA-256, the signature algorithm SHA-384.", "E_TS_ALGORITHM", fault="mixed-hash")
    defect("sha1", "The signer uses SHA-1.", "E_TS_ALGORITHM", digest="sha1")
    defect("p521", "A P-521 signer key.", "E_TS_ALGORITHM", key="p521", digest="sha384")
    defect("ml-dsa-sha256", "ML-DSA-65 with SHA-256 as digest algorithm.", "E_TS_ALGORITHM", key="ml-dsa-65", digest="sha256")
    for sha in ("sha256", "sha384"):
        defect("slh-dsa-" + sha, "SLH-DSA-SHA2-192s with %s as digest algorithm." % sha.upper().replace("SHA", "SHA-"),
               "E_TS_ALGORITHM", key=tsa.SLH, digest=sha)
    defect("slh-dsa-parameters", "id-slh-dsa-sha2-192s with NULL parameters.", "E_TS_SCHEMA", fault="pq-parameters", **hashed)
    defect("slh-dsa-hash-variant", "The signature algorithm is HashSLH-DSA.", "E_TS_ALGORITHM",
           fault="named-hash-slh-dsa-sha2-192s", **hashed)
    defect("slh-dsa-named-ml-dsa", "The signature algorithm is id-ml-dsa-65, the key is SLH-DSA.", "E_TS_ALGORITHM",
           fault="named-ml-dsa-65", **hashed)
    defect("ml-dsa-named-slh-dsa", "The signature algorithm is id-slh-dsa-sha2-192s, the key is ML-DSA-65.", "E_TS_ALGORITHM",
           fault="named-slh-dsa-sha2-192s", **lattice)
    defect("slh-dsa-key-192f", "The key is named as one of SLH-DSA-SHA2-192f, which has the same length.", "E_TS_ALGORITHM",
           variant="slh-dsa-sha2-192f", **hashed)
    defect("slh-dsa-key-unused-bits", "The SLH-DSA key is a BIT STRING with an unused bit.", "E_TS_ALGORITHM",
           variant="unused-bits", **hashed)
    for kind, spec in (("slh-dsa", hashed), ("ml-dsa", lattice)):
        defect(kind + "-key-parameters", "The key of the certificate has NULL parameters.", "E_TS_ALGORITHM",
               variant="key-parameters", **spec)
        defect(kind + "-key-short", "The key of the certificate is one octet short.", "E_TS_ALGORITHM", variant="key-short", **spec)
    defect("slh-dsa-context", "The SLH-DSA receipt is signed with the context of record signatures (3.4).", "E_TS_CMS",
           fault="pq-context", **hashed)
    defect("slh-dsa-signature", "The last octet of the SLH-DSA signature is changed.", "E_TS_CMS", fault="signature", **hashed)
    defect("slh-dsa-signature-short", "The SLH-DSA signature is one octet short.", "E_TS_CMS", fault="short-signature", **hashed)
    defect("no-ess", "signingCertificateV2 is missing.", "E_TS_CMS", fault="no-ess")
    defect("ess-other-certificate", "signingCertificateV2 names another certificate.", "E_TS_CMS", fault="ess-hash")
    defect("message-digest", "The messageDigest attribute is wrong.", "E_TS_CMS", fault="message-digest")
    defect("cms-signature", "The CMS signature is wrong.", "E_TS_CMS", fault="signature")
    defect("ml-dsa-context", "The ML-DSA-65 receipt is signed with a context.", "E_TS_CMS", fault="pq-context", **lattice)
    defect("no-eku", "The certificate has no time-stamping usage.", "E_TS_CERT", variant="no-eku")
    defect("wrong-key-usage", "The key usage does not contain digitalSignature.", "E_TS_CERT", variant="wrong-ku")
    defect("certificate-expired", "genTime is outside the validity of the certificate.", "E_TS_CERT", variant="old")

    ts = "signatures/timestamp-1.tsr"
    file = X("invalid", container="E_TS_FILE", notices=OPAQUE)
    put("receipt-missing", "A listed receipt is missing.", file, lambda: box(edit(one(), ts, None)))
    put("receipt-exchanged", "A receipt with another file digest.", file, lambda: box(edit(one(), ts, b"x")))
    put("receipt-not-listed", "A receipt that is not listed; the listed one is invalid as well.", file,
        lambda: box(one() | {"signatures/timestamp-2.tsr": b"x"}))
    unused = X("valid", notices=OPAQUE, limits="L_TS_NO_EVIDENCE")
    put("tsa-unknown", "The authority has no anchor: the receipt is unusable, the verdict does not change.", unused,
        lambda: box(one(), trust=()))
    put("tsa-other-certificate", "The anchor names another certificate of the same key.", unused,
        lambda: box(one(), trust=[("rsa", "other", None)]))
    put("accuracy-too-large", "The accuracy is above one day.", unused, lambda: box(one(accuracy=(86401, None, None))))
    put("tsa-cutoff", "The authority is not trusted any more and nothing renews the receipt.", unused,
        lambda: box(one(), trust=[("rsa", "", PAST)]))
    put("stale-evaluation-time", "A trusted receipt is later than evaluation_time.",
        X("unverifiable", container="E_TIME_STALE", notices=OPAQUE), lambda: box(one(), now=EARLY))
    put("stale-untrusted", "The same receipt without an anchor says nothing.", unused, lambda: box(one(), trust=(), now=EARLY))
    renewed = lambda *more, **first: simple(stamps=[first, *more])  # noqa: E731
    put("renewed", "A second authority renewed the receipt in time.", good, lambda: box(
        renewed({"key": "p384", "gen_time": SECOND}), trust=[("rsa", "", PAST), ("p384", "", None)]))
    put("renewed-too-late", "The renewal came after the cutoff.", X("valid", notices=OPAQUE, limits="L_TS_NO_EVIDENCE"), lambda: box(
        renewed({"key": "p384", "gen_time": LATE}), trust=[("rsa", "", PAST), ("p384", "", None)]))
    put("renewal-order", "The second receipt does not cover the first one.", X("invalid", container="E_TS_IMPRINT", notices=OPAQUE),
        lambda: box(stamp(one(), [{"data": tsa.receipt(b"\0" * 48, key="p384")}]), trust=[RSA, ("p384", "", None)]))
    put("lattice-status", "An ML-DSA-65 receipt after its cutoff, renewed by an ML-DSA-65 one: the status stays lattice.",
        X("valid", notices=OPAQUE), lambda: box(
            renewed({"gen_time": SECOND, "key": "p384"}, {"gen_time": SECOND, "variant": "other", **lattice}, **lattice),
            trust=[("ml-dsa-65", "", PAST), ("ml-dsa-65", "other", None), ("p384", "", None)]))
    put("lattice-revived-by-classical", "The renewal is classical: the status is classical.", X("valid", notices=OPAQUE), lambda: box(
        renewed({"gen_time": SECOND, "key": "p384"}, **lattice), trust=[("ml-dsa-65", "", PAST), ("p384", "", None)]))
    for name, own, more, text, limits in (
        ("hash-based-status", hashed, [hashed], "An SLH-DSA receipt after its cutoff, renewed by an SLH-DSA one", ""),
        ("hash-based-renewed-by-lattice", hashed, [lattice], "An SLH-DSA receipt, renewed by an ML-DSA-65 one: lattice", ""),
        ("hash-based-revived-by-classical", hashed, [{"key": "p384"}], "An SLH-DSA receipt, renewed by an ECDSA one: classical",
         "L_TS_CLASSICAL"),
        ("lattice-renewed-by-hash-based", lattice, [hashed], "An ML-DSA-65 receipt, renewed by an SLH-DSA one: lattice", ""),
        ("hash-based-strongest-renewal", hashed, [lattice, hashed, {"key": "p384"}],
         "Three renewals of an SLH-DSA receipt: the strongest one counts", "L_TS_CLASSICAL"),
    ):
        put(name, text + ".", X("valid", notices=OPAQUE, limits=limits) if limits else X("valid", notices=OPAQUE),
            lambda own=own, more=more: box(
                renewed(*({"gen_time": SECOND, "variant": "other", **m} for m in more), **own),
                trust=[(own["key"], "", PAST), *((m["key"], "other", None) for m in more)]))
    # ML-DSA is broken: composite signatures, ML-DSA-65 receipts and classical authorities have all ended (5.5, 9.4).
    fallen = lru_cache(maxsize=None)(lambda: recovery(alice(), "algorithm-failure", history=PAST))
    closed = [("ml-dsa-65", "", PAST), ("p384", "", PAST)]
    put("fallback-epoch-stamped", "After the failure of ML-DSA: a record of the fallback epoch with an SLH-DSA receipt.",
        X("valid", notices=OPAQUE, logs={"alice": "1/1"}), lambda: box(
            pack([note(fallen())], fallen(), stamps=[hashed]), alice(), fallen(), mix=("prohibited", None),
            trust=[*closed, (tsa.SLH, "", None)]))
    before = lambda *more: pack([note(alice())], alice(), stamps=[lattice, *more])  # noqa: E731
    put("fallback-history-kept", "A record from before the failure of ML-DSA: its ML-DSA-65 receipt was renewed in time with SLH-DSA.",
        X("valid", notices=OPAQUE + " N_KEY_RETIRED N_SUITE_DEPRECATED", logs={"alice": "1/1"}), lambda: box(
            before({"gen_time": SECOND, **hashed}), alice(), fallen(), mix=("deprecated", PAST),
            trust=[*closed, (tsa.SLH, "", None)]))
    put("fallback-history-lost", "The same without the renewal: the ML-DSA-65 receipt gives no evidence any more.",
        X("unverifiable", "E_SUITE_CUTOFF", "E_SUITE_CUTOFF", "N_KEY_RETIRED N_SUITE_DEPRECATED", logs={"alice": "1/1"}),
        lambda: box(before(), alice(), fallen(), mix=("deprecated", PAST), trust=[*closed, (tsa.SLH, "", None)]))
    put("time-claim", "recorded_at is not before the evidence bound.", X("valid", notices=OPAQUE + " N_TIME_CLAIM"),
        lambda: box(pack([note(alice(), recorded_at=LATE)], alice(), stamps=[{}])))

    # What evidence rescues.
    old = ("deprecated", PAST)
    put("suite-cutoff-with-evidence", "A receipt from before the suite cutoff keeps the signatures.",
        X("valid", notices=OPAQUE + " N_SUITE_DEPRECATED"), lambda: box(one(), mix=old))
    put("suite-cutoff-without-evidence", "Without a receipt the container is not authenticated.",
        X("unverifiable", "E_SUITE_CUTOFF", "E_SUITE_CUTOFF", "N_SUITE_DEPRECATED"), lambda: box(simple(), mix=old))
    put("suite-cutoff-late-evidence", "The receipt is later than the cutoff.",
        X("unverifiable", "E_SUITE_CUTOFF", "E_SUITE_CUTOFF", "N_SUITE_DEPRECATED"), lambda: box(one(gen_time=LATE), mix=old))
    put("bound-is-exclusive", "The upper bound is equal to the cutoff: the evidence is early enough.",
        X("valid", notices=OPAQUE + " N_SUITE_DEPRECATED"),
        lambda: box(one(), mix=("deprecated", "2027-02-01T00:00:00.001Z")))
    put("bound-one-millisecond-late", "The upper bound is one millisecond after the cutoff.",
        X("unverifiable", "E_SUITE_CUTOFF", "E_SUITE_CUTOFF", "N_SUITE_DEPRECATED"),
        lambda: box(one(), mix=("deprecated", STAMP)))
    put("compromised-key-with-evidence", "The record existed before the key was compromised.",
        X("valid", notices=OPAQUE + " N_KEY_RETIRED"), lambda: box(one(), ali()))
    may = lru_cache(maxsize=None)(lambda: grant(alice(), bot(), inside={"valid_until": PAST}))
    agent = lambda **kw: pack([note(bot(), grant=may())], alice(), **kw)  # noqa: E731
    put("grant-expired-with-evidence", "The agent's record existed before its grant expired.", X("valid", notices=ROBOT),
        lambda: box(agent(stamps=[{}]), alice(), bot(), may()))
    put("grant-revoked-with-evidence", "The agent's record existed before the grant was revoked.", X("valid", notices=ROBOT),
        lambda: box(agent(stamps=[{}]), alice(), bot(), may(), revoke(alice(), may(), PAST)))
    put("grant-revoked-late-evidence", "The receipt is later than the revocation (revocation bypass).",
        X("unverifiable", "E_GRANT_REVOKED"), lambda: box(
            agent(stamps=[{"gen_time": SECOND}]), alice(), bot(), may(), revoke(alice(), may(), EARLY)))
    top = lru_cache(maxsize=None)(lambda: grant(alice(), bot(), inside={"depth": 1}))
    low = lru_cache(maxsize=None)(lambda: grant(bot(), sub(), "child", parent=top()))
    put("chain-revoked-above-stamped-grant", "The delegated grant has evidence from before the revocation of its parent, "
        "the new record under it has none: the whole chain is tested for the record.",
        X("unverifiable", {"note": "E_GRANT_REVOKED"}, notices="N_NO_HUMAN_SIGNATURE"), lambda: box(
            pack([low(), note(sub(), grant=low())], alice(), carried=[evidence_of(pack([low()], alice(), stamps=[{}]))]),
            alice(), bot(), sub(), top(), revoke(alice(), top(), PAST)))
    yes = lru_cache(maxsize=None)(lambda: consent(bob()))
    put("consent-revoked-with-evidence", "The record existed before the consent was withdrawn.", X("valid", notices=OPAQUE),
        lambda: box(pack([note(alice(), labels={"consent": ref(yes())})], alice(), stamps=[{}]), alice(), bob(), yes(),
                    withdraw(bob(), yes(), PAST), anchors=[alice(), bob()]))

    turned = lru_cache(maxsize=None)(lambda: rotation(alice()))
    whole = lambda **kw: pack([alice().record, turned().record, note(turned())], turned(), **kw)  # noqa: E731
    put("rotation-with-evidence", "An unsettled rotation from before the suite cutoff keeps its effect through its own evidence.",
        X("valid", notices=OPAQUE + " N_SUITE_DEPRECATED", logs={"alice": "1/0"}),
        lambda: on_dir(whole(stamps=[{}]), [alice()], tsa_=[RSA], mix=old))
    put("rotation-without-evidence", "The same log without a receipt is undecided.",
        X("unverifiable", {n: "E_IDENTITY_POLICY" for n in ("alice-event-0", "alice-event-1", "note")}, "E_IDENTITY_POLICY",
          "N_SUITE_DEPRECATED"), lambda: on_dir(whole(), [alice()], mix=old))
    lead = lru_cache(maxsize=None)(lambda: inception("eve"))
    given = lru_cache(maxsize=None)(lambda: grant(lead(), bot()))
    after = lru_cache(maxsize=None)(lambda: rotation(lead()))
    stop = lru_cache(maxsize=None)(lambda: revoke(after(), given(), PAST))
    # The granter says that the agent was compromised (7.3).
    wide = lru_cache(maxsize=None)(lambda: grant(alice(), bot(), "wide", inside={"depth": 1}))
    part = lru_cache(maxsize=None)(lambda: grant(bot(), sub(), "part", parent=wide()))
    theirs = lru_cache(maxsize=None)(lambda: revoke(bot(), part(), "2000-01-01T00:00:00.000Z", "theirs", parent=wide()))
    lost = lambda cause="compromised": revoke(alice(), wide(), LATE, "lost", cause=cause)  # noqa: E731

    def ending(*context: Any, inside: tuple[Any, ...] = ()) -> Input:
        return box(pack([part(), note(sub(), grant=part()), *inside], alice(), stamps=[{}]),
                   alice(), bot(), sub(), wide(), *context)

    def over(more: str = "") -> X:
        return X("unverifiable", {"note": "E_GRANT_REVOKED"}, notices="N_NO_HUMAN_SIGNATURE" + more)

    put("agent-disowned", "The granter ended the agent's grant as compromised: a revocation without evidence, signed with the "
        "agent's key and claiming the year 2000, does not end what the agent delegated before.",
        X("valid", notices=ROBOT + " N_REVOCATION_IGNORED"), lambda: ending(lost(), theirs()))
    put("agent-not-disowned", "The granter ended the agent's grant without that word: the agent's revocations keep their effect.",
        over(), lambda: ending(lost("ended"), theirs()))
    put("agent-disowned-by-nobody", "The word compromised in a revocation that does not count changes nothing.",
        over(" N_REVOCATION_IGNORED"), lambda: ending(resigned(lost(), bytes(3373)), theirs()))
    put("agent-revoked-before-compromise", "The agent's revocation has evidence from before the grant was ended: it counts.",
        over(), lambda: ending(lost(), theirs(), inside=(theirs(),)))
    put("revocation-history-cutoff", "A history_cutoff ends the key of the revocation too. The grant has evidence from before it, "
        "the revocation has none and must be signed again.", X("valid", notices=ROBOT + " N_REVOCATION_IGNORED"), lambda: box(
            pack([note(bot(), grant=given())], alice(), carried=[evidence_of(
                pack([given()], alice(), stamps=[{"gen_time": "2027-01-12T00:00:00.000Z"}]))]),
            alice(), recovery(after(), history=EARLY), bot(), given(), stop(), anchors=[alice(), lead()]))
    put("revocation-stamped-before-compromise", "The revocation has evidence from before its key was compromised, so it keeps its effect.",
        X("unverifiable", "E_GRANT_REVOKED"), lambda: box(
            pack([note(bot(), grant=given())], alice(), carried=[evidence_of(
                pack([stop()], alice(), stamps=[{"gen_time": "2027-01-12T00:00:00.000Z"}]))]),
            alice(), rotation(after(), cutoffs={after().keys["record"]: ("compromised", EARLY)}), bot(), given(), stop(),
            anchors=[alice(), lead()]))

    # S-01: a signature made after the timestamp.
    att = "signatures/manifest.sig.json"

    def later_signature() -> dict[str, bytes]:
        """The receipt of one container is moved to a container with other signature bytes."""
        first = one()
        second = pack([note(alice())], [alice().signer("manifest"), press().signer("manifest")],
                      manifest={"origin": {"instance": alice().who, "project": "demo"}})
        second[ts] = first[ts]
        return edit(second, att, lambda a: a.update(timestamps=load(first[att])["timestamps"]))

    put("s-01-manifest-signed-later", "S-01: a receipt is kept while the manifest is signed again with one more signer.",
        X("invalid", container="E_TS_IMPRINT", notices=OPAQUE),
        lambda: on_dir(later_signature(), [alice(), press()], [alice(), press()], tsa_=[RSA]))

    def unhedged() -> bytes:
        """Another valid signature of the same manifest by the same key."""
        from Crypto.Signature import mldsa

        k = alice().keys["manifest"]
        text = representative(message("manifest", alice().who, alice().digest, k.id, manifest_digest(one()["manifest.json"])))
        return mldsa.new(k.pq, context=ED_LABEL, randfunc=lambda n: b"\x01" * n).sign(text) + k.sign_ed(text)

    put("s-01-same-key-signed-again", "S-01: another good signature of the same manifest and key replaces the stamped one.",
        X("invalid", container="E_TS_IMPRINT", notices=OPAQUE),
        lambda: box(edit(one(), att, lambda a: a["signatures"][0].update(value=b64(unhedged())))))

    def carried(files: dict[str, bytes], *records: Any, **kw: Any) -> dict[str, bytes]:
        return pack(list(records) or [note(alice())], alice(), carried=[evidence_of(files)], **kw)

    put("carried", "Evidence of an earlier container keeps a record of a key that was compromised later.",
        X("valid", notices=OPAQUE + " N_KEY_RETIRED"), lambda: box(carried(one()), ali()))
    put("carried-other-signature", "S-01: the record was signed again after the stamp; the carried set does not cover the new file.",
        X("unverifiable", "E_KEY_CUTOFF"), lambda: box(carried(one(), raw(note(alice())) + b"\n", meta=note(alice())), ali()))
    put("carried-other-record", "The carried set covers only the records that it lists.",
        X("unverifiable", {"forged": "E_KEY_CUTOFF"}, notices=OPAQUE + " N_KEY_RETIRED"),
        lambda: box(carried(one(), note(alice()), note(alice(), "forged")), ali()))
    put("carried-covers-context", "A carried set also covers a file of --context: here a grant of a compromised key.",
        X("valid", notices=ROBOT), lambda: box(carried(
            pack([plain_grant()], alice(), stamps=[{}]), note(bot(), grant=plain_grant())), ali(), bot(), plain_grant()))
    put("copy-with-evidence", "The context has two copies of the grant of a compromised key; the one with evidence is used.",
        X("valid", notices=ROBOT), lambda: box(carried(
            pack([plain_grant()], alice(), stamps=[{}]), note(bot(), grant=plain_grant())), ali(), bot(),
            raw(plain_grant()) + b"\n", plain_grant()))
    put("carried-gives-no-authentication", "A carried set gives time, not authentication: an unsigned record stays unauthenticated.",
        X("unverifiable", {"loose": "E_SIG_ABSENT"}, "E_IDENTITY_UNTRUSTED"),
        lambda: on_dir(carried(pack([unsigned()], alice(), stamps=[{}]), unsigned()), [bob()], [alice()], tsa_=[RSA]))
    bad = X("invalid", container="E_EVIDENCE_SET", notices=OPAQUE)
    put("carried-gap", "The sets are numbered 1 and 3.", bad, lambda: box(
        carried(one()) | {"evidence/3/" + n: d for n, d in evidence_of(one()).items()}))
    put("carried-65-sets", "65 sets: all are left out.", bad, lambda: box(
        pack([note(alice())], alice(), carried=[evidence_of(simple())] * 65)))
    put("carried-incomplete", "A set without its attestation file is left out.", bad,
        lambda: box(edit(carried(one()), "evidence/1/manifest.sig.json", None)))
    put("carried-sha512", "A carried set with a sha512 receipt is left out.", bad, lambda: box(carried(one(hash="sha512"))))
    put("carried-over-limit-sha512", "A carried attestation file is above its limit: the set is left out, and a sha512 receipt of the "
        "container cannot cover it (section 9.2).", X("invalid", container="E_EVIDENCE_SET E_TS_IMPRINT", notices=OPAQUE),
        lambda: box(stamp(edit(carried(one()), "evidence/1/manifest.sig.json", b" " * 1048577), [{"hash": "sha512"}])))
    put("carried-cut", "A set is cut before its sha512 receipt; the earlier receipt still counts.",
        X("valid", notices=OPAQUE + " N_KEY_RETIRED"), lambda: box(edit(edit(
            carried(simple(stamps=[{}, {"hash": "sha512", "gen_time": SECOND}])), "evidence/1/timestamp-2.tsr", None),
            "evidence/1/manifest.sig.json", lambda a: a["timestamps"].pop() and None), ali()))
    put("carried-renewed", "A further sha384 receipt was added to the carried set in time.",
        X("valid", notices=OPAQUE + " N_KEY_RETIRED"), lambda: box(
            stamp(carried(one()), [{"key": "p384", "gen_time": SECOND}], "evidence/1"), ali(),
            trust=[("rsa", "", PAST), ("p384", "", None)]))
    put("carried-receipt-missing", "A receipt of a carried set is missing.", X("invalid", container="E_TS_FILE", notices=OPAQUE),
        lambda: box(edit(carried(one()), "evidence/1/timestamp-1.tsr", None)))
    put("carried-renewed-by-sha512", "Hash renewal: the sha512 receipt of the new container renews the carried one.",
        X("valid", notices=OPAQUE + " N_KEY_RETIRED"), lambda: box(
            carried(one(), stamps=[{"hash": "sha512", "key": "p384", "gen_time": SECOND}]), ali(),
            trust=[("rsa", "", PAST), ("p384", "", None)]))
    put("carried-not-renewed-by-sha384", "A sha384 receipt of the new container does not renew the carried one.",
        X("unverifiable", "E_KEY_CUTOFF"), lambda: box(
            carried(one(), stamps=[{"key": "p384", "gen_time": LATE}]), ali(), trust=[("rsa", "", PAST), ("p384", "", None)]))
    put("digest-cutoff", "After the digest cutoff a container without a sha512 receipt.",
        X("unverifiable", container="E_DIGEST_CUTOFF", notices=OPAQUE),
        lambda: on_dir(pack([note(alice()), alice().record], alice(), stamps=[{}]), [alice()], tsa_=[RSA], digest_cutoff=PAST))
    put("digest-cutoff-renewed", "A sha512 receipt from before the digest cutoff.", good, lambda: on_dir(
        pack([note(alice()), alice().record], alice(), stamps=[{}, {"hash": "sha512", "gen_time": SECOND}]), [alice()],
        tsa_=[RSA], digest_cutoff=PAST))


@lru_cache(maxsize=None)
def plain_grant():
    return grant(alice(), bot())


@lru_cache(maxsize=None)
def unsigned():
    return note(alice(), "loose", stage="proposed", sign=False)


# --- seals -------------------------------------------------------------------------------------


def seal_cases() -> None:
    def put(name: str, text: str, expect: X, build: Callable[[], Input]) -> None:
        add("seal", name, text, expect, build)

    data = lambda: (V1 / "container" / "zip-valid" / "container.zip").read_bytes()  # noqa: E731

    def body(**over: Any) -> dict[str, Any]:
        d = data()
        return {"blob": digest("blob", d), "digest": digest("seal-zip", d), "form": "zip", "size": len(d)} | over

    def box(content: dict[str, Any], blobs: Any = None, **kw: Any) -> Input:
        return on_dir(pack([seal(alice(), content)], alice(), blobs=[data()] if blobs is None else blobs, **kw),
                      [alice()], [alice()], tsa_=[("rsa", "", None)])

    put("zip", "A genuine version 1 zip container is sealed and carried as a blob.", X("valid", limits="L_SEAL_ONLY_BYTES"),
        lambda: box(body()))
    put("zip-stamped", "The seal with a receipt: the version 1 signatures existed before the bound.",
        X("valid", limits="L_SEAL_ONLY_BYTES L_TS_CLASSICAL"), lambda: box(body(), stamps=[{}]))
    put("detached", "The sealed bytes are not in the container.", X("valid", notices="N_SEAL_DETACHED"),
        lambda: box(body(blob=None), []))
    put("record-target", "The seal alone: the blob cannot be checked.", X("valid", notices="N_SEAL_DETACHED", limits="L_SEAL_ONLY_BYTES"),
        lambda: on_record(seal(alice(), body()), [alice()], [alice()]))

    def tree() -> dict[str, Any]:
        files = {p: d for p, d in v1_files("l2-valid").items() if not p.startswith("readable/")}
        listing = [
            {"digest": digest("file", files[p]), "path": p, "size": len(files[p])}
            for p in sorted(files, key=lambda p: p.encode())
        ]
        return {"blob": None, "digest": digest("seal-tree", canon(listing)), "form": "tree",
                "size": sum(map(len, files.values()))}

    put("tree", "The directory form of archive/v1/vectors/frozen/v1.0/integrity-levels/l2-valid/container is sealed.",
        X("valid", notices="N_SEAL_DETACHED"), lambda: box(tree(), []))
    put("tree-with-blob", "A tree has no blob.", X("invalid", "E_KIND_BODY_SCHEMA"),
        lambda: box(tree() | {"blob": digest("blob", data())}))
    wrong = X("invalid", "E_SEAL_MISMATCH")
    put("digest-wrong", "The seal has the digest of other bytes.", wrong, lambda: box(body(digest="sha384:" + "0" * 96)))
    put("size-wrong", "The seal has another size.", wrong, lambda: box(body(size=1)))
    put("blob-not-listed", "The sealed blob is not in the manifest.", wrong, lambda: box(body(), []))


# --- usage errors ------------------------------------------------------------------------------


def usage_cases() -> None:
    def put(name: str, text: str, build: Callable[[], Input]) -> None:
        add("usage", name, text + " Exit code 2, no report.", X("usage"), build)

    def with_policy(change: Callable[[dict[str, Any]], Any]) -> Callable[[], Input]:
        def build() -> Input:
            value = policy([alice()])
            change(value)
            return Input("record", raw(note(alice())), None, value, {"01.json": raw(alice().record)})

        return build

    put("policy-unknown-suite-state", "An unknown state of a suite.", with_policy(lambda p: p["suites"][MIX].update(state="ok")))
    put("policy-suite-missing", "The policy gives no state for one suite.", with_policy(lambda p: p["suites"].pop(SLH)))
    put("policy-extra-suite", "The policy names a suite that is not registered.",
        with_policy(lambda p: p["suites"].update({"ed25519": {"cutoff": None, "state": "approved"}})))
    put("policy-cutoff-approved", "A cutoff for an approved suite.", with_policy(lambda p: p["suites"][MIX].update(cutoff=PAST)))
    put("policy-no-evaluation-time", "evaluation_time is missing.", with_policy(lambda p: p.pop("evaluation_time")))
    put("policy-unknown-member", "An unlisted member.", with_policy(lambda p: p.update(allow_downgrade=True)))
    put("policy-anchor-twice", "Two anchors for one identity.", with_policy(lambda p: p["anchors"].append(p["anchors"][0])))
    put("policy-anchors-unsorted", "The anchors are not sorted.", with_policy(lambda p: p.update(anchors=sorted(
        p["anchors"] + policy([bob()])["anchors"], key=lambda a: a["identity"], reverse=True))))
    put("policy-duplicate-key", "A member name twice in the policy.", lambda: Input(
        "record", raw(note(alice())), None, canon(policy([alice()])).replace(b'"version":1', b'"version":1,"version":1'),
        {"01.json": raw(alice().record)}))
    put("context-not-well-formed", "A context file that fails R1 to R4.", lambda: Input(
        "record", raw(note(alice())), None, policy([alice()]),
        {"01.json": raw(alice().record), "02.json": raw(changed(note(alice()), lambda r: r.pop("sigs")))}))
    put("context-with-digest-cutoff", "--context after the digest cutoff.", lambda: Input(
        "record", raw(note(alice())), None, policy([alice()], digest_cutoff=PAST), {"01.json": raw(alice().record)}))


def register() -> None:
    grant_cases()
    consent_cases()
    reference_cases()
    erasure_cases()
    container_cases()
    evidence_cases()
    seal_cases()
    usage_cases()
