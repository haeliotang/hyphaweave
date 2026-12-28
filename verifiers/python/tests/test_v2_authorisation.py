# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""weave-record/2: grants, delegation, consent, erasure and seal without a container (§7, §10)."""

from __future__ import annotations

import copy

import pytest

import v2_material as m
from v2_harness import Bench, entry


@pytest.fixture
def bench(tmp_path):
    return Bench(tmp_path)


@pytest.fixture(scope="module")
def alice():
    return m.person("alice")


@pytest.fixture(scope="module")
def agent():
    return m.person("agent", "agent")


@pytest.fixture(scope="module")
def helper():
    return m.person("helper", "agent")


def act(agent, grant, principal, **changes):
    """A record of an agent under ``grant``."""
    actor = {**m.agent_actor(agent, grant, principal), **changes.pop("actor", {})}
    return m.signed(agent, actor=actor, **changes)


def logs(*people):
    return [person.inception for person in people]


# -- the authorisation procedure (§7.3) -------------------------------------


def test_agent_under_a_grant(bench, alice, agent):
    grant = m.grant(alice, agent)
    record = act(agent, grant, alice)
    report = bench.record(record, m.policy(alice), [*logs(alice, agent), grant])
    judged = report["records"][0]
    assert judged["verdict"] == "valid"
    assert judged["notices"] == ["N_KIND_OPAQUE", "N_NO_HUMAN_SIGNATURE"]
    # The log of the agent is introduced by the grant (§7.4) and by nothing else.
    assert {i["source"] for i in report["identities"]} == {"grant"}
    assert bench.error(m.grant(alice, agent), m.policy(alice), logs(alice)) is None


def test_dependency_on_the_grant(bench, alice, agent):
    p, grant = m.policy(alice), m.grant(alice, agent)
    record, people = act(agent, grant, alice), logs(alice, agent)
    assert bench.error(record, p, people) == "E_DEP_MISSING"
    note = m.signed(alice, id="grant-1")
    assert bench.error(act(agent, note, alice), p, [*people, note]) == "E_DEP_MISMATCH"
    revocation = m.revoke_grant(alice, grant)
    context = [*people, grant, revocation]
    assert bench.error(act(agent, revocation, alice), p, context) == "E_DEP_MISMATCH"
    for change in ({"id": "other"}, {"origin": {"project": "p", "instance": alice.id}},
                   {"kind": "weave.consent.granted"}):
        actor = {"grant": m.reference(grant, **change)}
        assert bench.error(act(agent, grant, alice, actor=actor), p, context) == "E_DEP_MISMATCH"
    broken = copy.deepcopy(grant)
    broken["sigs"][0]["value"] = m.b64(bytes(3373))
    assert bench.error(record, p, [*people, broken]) == "E_DEP_NOT_VALID"
    # A grant of a stranger introduces nobody.
    assert bench.error(record, m.policy(), [*people, grant]) == "E_DEP_NOT_VALID"


def test_grantee(bench, alice, agent, helper):
    p, grant = m.policy(alice), m.grant(alice, agent)
    stolen = act(helper, grant, alice)
    assert bench.error(stolen, p, [*logs(alice, agent, helper), grant]) == "E_GRANT_GRANTEE"
    # An anchor of the grantee must name the same inception.
    other = m.Person("agent", "agent", valid_until=m.LATER)
    record = act(agent, grant, alice)
    context = [*logs(alice, agent), grant]
    assert bench.error(record, m.policy(alice, agent), context) is None
    assert bench.error(record, m.policy(alice, other), context) == "E_GRANT_GRANTEE"


def test_scope_and_stage(bench, alice, agent):
    p = m.policy(alice)

    def error(kind="test-project.note", stage="accepted", **terms):
        grant = m.grant(alice, agent, **terms)
        record = act(agent, grant, alice, kind=kind, stage=stage)
        return bench.error(record, p, [*logs(alice, agent), grant])

    assert error() is None
    assert error(kind="test-project.other") == "E_GRANT_SCOPE"
    for stage, action in (
        ("proposed", "propose"), ("accepted", "accept"), ("rejected", "reject"),
        ("withdrawn", "withdraw"), ("superseded", "supersede"),
    ):
        assert error(stage=stage, actions=[action]) is None
        others = sorted({"propose", "accept", "reject", "withdraw", "supersede", "erase"} - {action})
        assert error(stage=stage, actions=others) == "E_GRANT_SCOPE"


def test_principal(bench, alice, agent):
    bob = m.person("bob")
    grant = m.grant(alice, agent)
    record = act(agent, grant, alice, actor={"on_behalf_of": bob.id})
    context = [*logs(alice, agent), grant]
    assert bench.error(record, m.policy(alice, bob), context) == "E_GRANT_PRINCIPAL"


def test_grant_expiry(bench, alice, agent):
    def error(until):
        grant = m.grant(alice, agent, valid_until=until)
        return bench.error(act(agent, grant, alice), m.policy(alice), [*logs(alice, agent), grant])

    assert error(m.LATER) is None
    assert error(m.NOW) == error(m.T3) == "E_GRANT_EXPIRED"


def test_grants_by_programs_and_devices(bench, alice, agent):
    for cls in ("program", "device"):
        tool = m.person("tool-" + cls, cls)
        grant = m.grant(tool, agent)
        assert bench.error(grant, m.policy(tool), logs(tool)) == "E_GRANT_ISSUER"


# -- delegation -------------------------------------------------------------


def _delegated(alice, agent, helper, parent_terms=None, **terms):
    parent = m.grant(alice, agent, **{
        "depth": 1, "kinds": ["test-project.note", "weave.grant"], "id": "parent",
        **(parent_terms or {}),
    })
    child = m.grant(agent, helper, id="child", actor=m.agent_actor(agent, parent, alice), **terms)
    return parent, child


def test_delegated_grant(bench, alice, agent, helper):
    parent, child = _delegated(alice, agent, helper)
    record = act(helper, child, alice)
    context = [*logs(alice, agent, helper), parent, child]
    report = bench.record(record, m.policy(alice), context)
    assert report["verdict"] == "valid", report["records"][0]["error"]
    wrong = act(helper, child, agent)
    assert bench.error(wrong, m.policy(alice), context) == "E_GRANT_PRINCIPAL"


@pytest.mark.parametrize(
    "parent_terms, terms",
    [
        ({"depth": 0}, {}), ({"depth": 1}, {"depth": 1}), ({}, {"kinds": ["test-project.other"]}),
        ({}, {"actions": ["erase"]}), ({}, {"scope": ["all", "more"]}),
        ({"valid_until": m.LATER}, {"valid_until": None}),
        ({"valid_until": m.LATER}, {"valid_until": "2027-06-01T00:00:00.001Z"}),
    ],
)
def test_delegation_never_exceeds_the_parent(bench, alice, agent, helper, parent_terms, terms):
    parent, child = _delegated(alice, agent, helper, parent_terms, **terms)
    context = [*logs(alice, agent, helper), parent]
    assert bench.error(child, m.policy(alice), context) == "E_GRANT_EXCEEDS"
    record = act(helper, child, alice)
    assert bench.error(record, m.policy(alice), [*context, child]) == "E_DEP_NOT_VALID"


def test_revocation_and_expiry_reach_the_whole_chain(bench, alice, agent, helper):
    parent, child = _delegated(alice, agent, helper)
    record, p = act(helper, child, alice), m.policy(alice)
    context = [*logs(alice, agent, helper), parent, child]
    revoke_parent = m.revoke_grant(alice, parent)
    revoke_child = m.revoke_grant(agent, child, actor=m.agent_actor(agent, parent, alice))
    assert bench.error(revoke_child, p, context) is None
    # The delegated grant is itself unverifiable once its parent was revoked.
    assert bench.error(child, p, [*context, revoke_parent]) == "E_GRANT_REVOKED"
    assert bench.error(record, p, [*context, revoke_parent]) == "E_DEP_NOT_VALID"
    assert bench.error(record, p, [*context, revoke_child]) == "E_GRANT_REVOKED"
    parent, child = _delegated(alice, agent, helper, {"valid_until": m.LATER}, valid_until=m.T3)
    record = act(helper, child, alice)
    context = [*logs(alice, agent, helper), parent, child]
    assert bench.error(record, p, context) == "E_GRANT_EXPIRED"


# -- revocations ------------------------------------------------------------


def test_revocation(bench, alice, agent):
    grant, p = m.grant(alice, agent), m.policy(alice)
    record, context = act(agent, grant, alice), [*logs(alice, agent), grant]
    revocation = m.revoke_grant(alice, grant)
    assert bench.error(revocation, p, context) is None
    assert bench.error(record, p, [*context, revocation]) == "E_GRANT_REVOKED"
    future = m.revoke_grant(alice, grant, at=m.LATER)
    assert bench.error(record, p, [*context, future]) is None
    assert bench.error(revocation, p, logs(alice)) == "E_DEP_MISSING"
    # A backdated or postdated claim of the record does not help.
    early = act(agent, grant, alice, recorded_at="2001-01-01T00:00:00.000Z")
    assert bench.error(early, p, [*context, revocation]) == "E_GRANT_REVOKED"


def test_only_the_granter_revokes(bench, alice, agent):
    bob, grant = m.person("bob"), m.grant(alice, agent)
    p, context = m.policy(alice, bob), [*logs(alice, agent, bob), grant]
    foreign = m.revoke_grant(bob, grant)
    assert bench.error(foreign, p, context) == "E_GRANT_REVOKER"
    judged = bench.record(act(agent, grant, alice), p, [*context, foreign])["records"][0]
    assert judged["verdict"] == "valid" and "N_REVOCATION_IGNORED" not in judged["notices"]


def test_agent_revokes_only_under_the_same_grant(bench, alice, agent, helper):
    parent, child = _delegated(alice, agent, helper)
    second = m.grant(alice, agent, id="second", kinds=["weave.grant"], depth=1)
    foreign = m.revoke_grant(agent, child, actor=m.agent_actor(agent, second, alice))
    context = [*logs(alice, agent, helper), parent, child, second]
    assert bench.error(foreign, m.policy(alice), context) == "E_GRANT_REVOKER"
    assert bench.error(act(helper, child, alice), m.policy(alice), [*context, foreign]) is None


def test_forged_revocation_is_ignored_with_a_notice(bench, alice, agent):
    grant, p = m.grant(alice, agent), m.policy(alice)
    forged = m.revoke_grant(alice, grant)
    forged["sigs"][0]["value"] = m.b64(bytes(3373))
    report = bench.record(act(agent, grant, alice), p, [*logs(alice, agent), grant, forged])
    assert report["verdict"] == "valid"
    assert "N_REVOCATION_IGNORED" in report["records"][0]["notices"]
    assert "L_REVOCATION_IGNORED" in report["limitations"]


def test_revocation_by_a_compromised_or_retired_key(bench, agent):
    """§7.3: a declared compromise ends a revocation; mere retirement does not."""
    owner = m.person("owner")
    grant = m.grant(owner, agent)
    revocation = m.revoke_grant(owner, grant)
    record, p = act(agent, grant, owner), m.policy(owner)
    context = [*logs(owner, agent), grant, revocation]
    cutoffs = [{"at": m.T1, "key": owner.record_key.id, "reason": "retired"}]
    # The grant must stay valid, so it is signed again under the new key.
    retired = owner.rotation("retired", cutoffs=cutoffs)
    owner.adopt(retired, "retired")
    fresh = m.grant(owner, agent, id="fresh")
    old_key_revocation = m.signed(
        owner, "weave.grant", id="r", keys=[m.key("owner/record0")],
        signers=[owner.signer(m.key("owner/record0"), owner.inception)],
        body={"action": "revoke", "revoke": {"grant": m.reference(fresh), "at": m.T3, "cause": "ended", "reason": None}},
    )
    now = act(agent, fresh, owner)
    base = [*logs(owner, agent), fresh, old_key_revocation]
    assert bench.error(old_key_revocation, p, [*base, retired]) == "E_KEY_CUTOFF"
    assert bench.error(now, p, [*base, retired]) == "E_GRANT_REVOKED"
    assert bench.error(record, p, context) == "E_GRANT_REVOKED"
    # The same with a declared compromise.
    owner = m.person("owner")
    cutoffs[0]["reason"] = "compromised"
    lost = owner.rotation("retired", cutoffs=cutoffs)
    owner.adopt(lost, "retired")
    fresh = m.grant(owner, agent, id="fresh")
    thief = m.signed(
        owner, "weave.grant", id="r", keys=[m.key("owner/record0")],
        signers=[owner.signer(m.key("owner/record0"), owner.inception)],
        body={"action": "revoke", "revoke": {"grant": m.reference(fresh), "at": m.T3, "cause": "ended", "reason": None}},
    )
    report = bench.record(act(agent, fresh, owner), p, [*logs(owner, agent), fresh, thief, lost])
    assert report["verdict"] == "valid"
    assert "N_REVOCATION_IGNORED" in report["records"][0]["notices"]


def test_suite_state_does_not_end_a_revocation(bench, agent):
    owner = m.person("owner")
    fallback = owner.recovery("late", reason="algorithm-failure", suite=m.SLH, history_cutoff=m.LATER)
    key = m.key("owner/record/late", m.SLH)
    grant = m.signed(
        owner, "weave.grant", id="g", keys=[key], signers=[owner.signer(key, fallback)],
        body=m.grant(owner, agent)["body"],
    )
    revocation = m.revoke_grant(owner, grant)  # by the old composite key
    p = m.policy(owner, composite=("deprecated", m.T1))
    context = [*logs(owner, agent), fallback, grant]
    assert bench.error(revocation, p, context) == "E_SUITE_CUTOFF"
    record = act(agent, grant, owner)
    assert bench.error(record, p, context) == "E_SUITE_CUTOFF"  # the agent's own key
    assert bench.error(record, p, [*context, revocation]) == "E_GRANT_REVOKED"


def test_revocation_by_a_superseded_event_is_undone(bench, agent):
    owner = m.person("owner")
    thief = owner.rotation("thief")
    key = m.key("owner/record/thief")
    grant = m.grant(owner, agent)
    revocation = m.revoke_grant(owner, grant, signers=[owner.signer(key, thief)], keys=[key])
    record, p = act(agent, grant, owner), m.policy(owner)
    context = [*logs(owner, agent), grant, thief, revocation]
    assert bench.error(record, p, context) == "E_GRANT_REVOKED"
    report = bench.record(record, p, [*context, owner.recovery("back")])
    assert report["verdict"] == "valid"
    assert "N_REVOCATION_IGNORED" in report["records"][0]["notices"]


def test_revocation_that_cites_the_grant_it_revokes(bench):
    """An identity that grants to itself cannot make the evaluation circular."""
    self_ = m.person("selfish")
    grant = m.grant(self_, self_, kinds=["test-project.note", "weave.grant"])
    odd = m.revoke_grant(self_, grant, actor=m.agent_actor(self_, grant, self_))
    p, context = m.policy(self_), [self_.inception, grant]
    assert bench.error(odd, p, context) == "E_ACTOR_CLASS"
    record = act(self_, grant, self_)
    assert bench.error(record, p, [*context, odd]) == "E_ACTOR_CLASS"


def test_revocation_as_another_type_of_actor_is_none(bench, alice, agent):
    """§7.2: the type of the actor belongs to the revoker rule, so there is not even a notice."""
    grant = m.grant(alice, agent)
    own = m.grant(alice, alice, id="own", kinds=["weave.grant"])
    odd = m.revoke_grant(alice, grant, actor=m.agent_actor(alice, own, alice))
    context = [*logs(alice, agent), grant, own, odd]
    judged = bench.record(act(agent, grant, alice), m.policy(alice), context)["records"][0]
    assert judged["verdict"] == "valid" and "N_REVOCATION_IGNORED" not in judged["notices"]


# -- consent (§7.6) ---------------------------------------------------------


def _consented(person, consent, **changes):
    return m.signed(person, labels={"consent": m.reference(consent)}, **changes)


def test_consent(bench, alice):
    bob, consent = m.person("bob"), m.consent(alice)
    p, base = m.policy(alice, bob), logs(alice, bob)
    record = _consented(bob, consent)
    assert bench.error(record, p, [*base, consent]) is None
    report = bench.record(record, p, base)
    assert "N_CONSENT_UNRESOLVED" in report["records"][0]["notices"]
    assert "L_LABELS_ARE_CLAIMS" in report["limitations"]
    withdrawn = m.revoke_consent(alice, consent)
    assert bench.error(withdrawn, p, [*base, consent]) is None
    assert bench.error(record, p, [*base, consent, withdrawn]) == "E_CONSENT_REVOKED"
    # Leaving out the consent does not hide its revocation: the revocation has an
    # unresolved dependency, but is not invalid and still counts. Who gave the
    # consent is then unknown, so the code says undecided, for a stranger's too.
    assert bench.error(record, p, [*base, withdrawn]) == "E_CONSENT_UNDECIDED"
    stranger = m.revoke_consent(bob, consent)
    assert bench.error(record, p, [*base, stranger]) == "E_CONSENT_UNDECIDED"
    assert bench.error(record, p, [*base, consent, stranger]) is None
    assert bench.error(record, p, [*base, consent, m.revoke_consent(alice, consent, at=m.LATER)]) is None


def test_consent_rules(bench, alice, agent):
    p, base = m.policy(alice), logs(alice, agent)
    window = m.consent(alice, valid_from=m.T3, valid_until=m.T1)
    assert bench.error(window, p, base) == "E_CONSENT_VALIDITY"
    assert bench.error(m.consent(alice, valid_from=m.T1, valid_until=m.T1), p, base) is None
    grant = m.grant(alice, agent, kinds=["weave.consent.granted"])
    machine = m.signed(agent, "weave.consent.granted", id="c", body=m.consent(alice)["body"],
                       actor=m.agent_actor(agent, grant, alice))
    assert bench.error(machine, p, [*base, grant]) == "E_CONSENT_ACTOR"


def test_only_the_giver_withdraws_a_consent(bench, alice):
    bob, consent = m.person("bob"), m.consent(alice)
    p, context = m.policy(alice, bob), [*logs(alice, bob), consent]
    foreign = m.revoke_consent(bob, consent)
    assert bench.error(foreign, p, context) == "E_CONSENT_REVOKER"
    judged = bench.record(_consented(bob, consent), p, [*context, foreign])["records"][0]
    assert judged["verdict"] == "valid" and "N_REVOCATION_IGNORED" not in judged["notices"]
    forged = m.revoke_consent(alice, consent)
    forged["sigs"][0]["value"] = m.b64(bytes(3373))
    judged = bench.record(_consented(bob, consent), p, [*context, forged])["records"][0]
    assert judged["verdict"] == "valid" and "N_REVOCATION_IGNORED" in judged["notices"]


def test_label_consent_is_typed(bench, alice):
    consent = m.consent(alice)
    withdrawn, p = m.revoke_consent(alice, consent), m.policy(alice)
    context = [*logs(alice), consent, withdrawn]
    assert bench.error(_consented(alice, withdrawn), p, context) == "E_DEP_MISMATCH"
    broken = copy.deepcopy(consent)
    broken["sigs"][0]["value"] = m.b64(bytes(3373))
    assert bench.error(_consented(alice, consent), p, [*logs(alice), broken]) == "E_DEP_NOT_VALID"


# -- erasure (§7.7) ---------------------------------------------------------


def test_placeholder(bench, alice):
    original = m.signed(alice, id="gone")
    attestation = m.erasure(alice, original)
    hole, p = m.placeholder(original, attestation), m.policy(alice)
    report = bench.record(hole, p, [*logs(alice), attestation])
    judged = report["records"][0]
    assert report["verdict"] == "erased" and judged["notices"] == []
    assert judged["stage"] is None and judged["quantum"] == "none"
    assert bench.error(hole, p, logs(alice)) == "E_DEP_MISSING"
    assert bench.error(hole, m.policy(), [*logs(alice), attestation]) == "E_DEP_NOT_VALID"
    other = m.erasure(alice, m.signed(alice, id="else"))
    assert bench.error(m.placeholder(original, other), p, [*logs(alice), other]) == "E_ERASE_MISMATCH"
    note = m.signed(alice, id="erasure-1")
    assert bench.error(m.placeholder(original, note), p, [*logs(alice), note]) == "E_DEP_MISMATCH"


def test_placeholder_shape(bench, alice):
    original = m.signed(alice, id="gone")
    hole, p = m.placeholder(original, m.erasure(alice, original)), m.policy(alice)
    for members in ({"digest": "x"}, {"id": ""}, {"origin": None}, {"attestation": None}, {"stage": "accepted"}):
        assert bench.error({**hole, **members}, p) == "E_KIND_BODY_SCHEMA"
    del hole["id"]
    assert bench.error(hole, p) == "E_KIND_BODY_SCHEMA"
    assert bench.error({**hole, "format": "x"}, p) == "E_ENV_FORMAT"


def test_erasure_by_another_party(bench, alice):
    bob, original = m.person("bob"), m.signed(alice, id="gone")
    attestation = m.erasure(bob, original)
    hole = m.placeholder(original, attestation)
    report = bench.record(hole, m.policy(alice, bob), [*logs(alice, bob), attestation])
    assert report["records"][0]["notices"] == ["N_ERASE_OTHER_PARTY"]


def test_erasure_by_a_program_needs_a_basis(bench, alice):
    tool = m.person("tool", "program")
    original, p = m.signed(alice, id="gone"), m.policy(alice)
    base = logs(alice, tool)
    assert bench.error(m.erasure(tool, original), m.policy(alice, tool), base) == "E_ERASE_BASIS"
    grant = m.grant(alice, tool, kinds=["weave.erasure"], actions=["erase"])
    good = m.erasure(tool, original, basis=m.reference(grant))
    assert bench.error(good, p, [*base, grant]) is None
    assert bench.error(good, p, base) == "E_DEP_MISSING"
    weak = m.grant(alice, tool, kinds=["weave.erasure"], actions=["accept"])
    refused = m.erasure(tool, original, basis=m.reference(weak))
    assert bench.error(refused, p, [*base, weak]) == "E_GRANT_SCOPE"
    revocation = m.revoke_grant(alice, grant)
    assert bench.error(good, p, [*base, grant, revocation]) == "E_GRANT_REVOKED"


def test_erasure_by_an_agent_needs_both_actions(bench, alice, agent):
    original, base = m.signed(alice, id="gone"), logs(alice, agent)
    for actions, code in (
        (["accept", "erase"], None), (["erase"], "E_GRANT_SCOPE"), (["accept"], "E_GRANT_SCOPE"),
    ):
        grant = m.grant(alice, agent, kinds=["weave.erasure"], actions=actions)
        record = m.erasure(agent, original, actor=m.agent_actor(agent, grant, alice))
        assert bench.error(record, m.policy(alice), [*base, grant]) == code


# -- seal, introduction of events -------------------------------------------


def test_detached_seal(bench, alice):
    seal = m.signed(alice, "weave.seal", body={
        "sealed_format": "weave-record/1", "form": "tree", "digest": "sha384:" + "0" * 96,
        "size": 5, "blob": None,
    })
    report = bench.record(seal, m.policy(alice), logs(alice))
    assert report["records"][0]["notices"] == ["N_SEAL_DETACHED"]
    assert "L_SEAL_ONLY_BYTES" in report["limitations"]


def test_a_grant_introduces_a_log_and_nothing_more(bench, alice, agent):
    grant, p = m.grant(alice, agent), m.policy(alice)
    report = bench.record(agent.inception, p, [*logs(alice), grant])
    assert report["verdict"] == "valid" and report["identities"][0]["source"] == "grant"
    assert bench.error(agent.inception, p, logs(alice)) == "E_IDENTITY_UNTRUSTED"
    # Not for a manifest of the grantee.
    box = m.Box(agent, [*logs(alice, agent), grant])
    report = bench.box(box, p)
    assert report["container"]["errors"] == ["E_IDENTITY_UNTRUSTED"]
    assert entry(report, agent.inception)["verdict"] == "valid"
    # Not for a cosignature, and not for a record without that grant.
    device = m.person("gadget", "device")
    assert bench.error(m.signed(device), p, logs(alice, device)) == "E_IDENTITY_UNTRUSTED"
