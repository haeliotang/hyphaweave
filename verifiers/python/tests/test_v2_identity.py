# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""weave-record/2: identity logs, recovery, pins, suite and key cutoffs (§5, §6.2)."""

from __future__ import annotations

import copy

import pytest

import v2_material as m
from hyphaweave_verify.v2 import identity as identity_module
from v2_harness import Bench, entry, validator

COMPOSITE_CUTOFF = ("deprecated", m.T3)


@pytest.fixture
def bench(tmp_path):
    return Bench(tmp_path)


def _with(event, **body):
    """The body of ``event`` with other members."""
    return {**copy.deepcopy(event["body"]), **body}


def _keys(person, *tags):
    """All test keys of a person for the given tags."""
    found = [person.epoch_recovery, person.control, person.record_key, person.manifest_key]
    found += [m.key("%s/%s0" % (person.name, p)) for p in ("control", "record", "manifest")]
    for tag in tags:
        for purpose in ("control", "record", "manifest"):
            for suite in (m.COMPOSITE, m.SLH):
                found.append(m.key("%s/%s/%s" % (person.name, purpose, tag), suite))
        found.append(m.key("%s/recovery/%s" % (person.name, tag), m.SLH))
    return found


# -- the event alone (§5.2, §5.3) -------------------------------------------


def _single_event_cases():
    p = m.person("alice")
    inception, rotation = p.inception, p.rotation("single")
    recovery = p.recovery("single")
    ending = _deactivation(p)
    keys = inception["body"]["keys"]
    slh = [m.key_entry(m.key("alice/record/x", m.SLH), "record")]
    control = next(e for e in keys if e["purpose"] == "control")
    rest = [e for e in keys if e is not control]
    foreign = m.key("mallory/x")

    def swap(entry, **members):
        return sorted(
            [{**e, **members} if e is entry else e for e in keys], key=lambda e: e["key"]
        )

    unknown = "ed25519:" + "0" * 96
    cutoff = {"at": m.T1, "key": rest[0]["key"], "reason": "retired"}
    schema, suite = "E_KIND_BODY_SCHEMA", "E_SUITE_UNKNOWN"
    key_id, event = "E_KEY_ID", "E_IDENTITY_EVENT"
    all_slh = p.recovery("fallback", reason="algorithm-failure", suite=m.SLH, history_cutoff=m.T1)
    return [
        (schema, inception, {"type": "genesis"}), (schema, inception, {"class": "robot"}),
        (schema, inception, {"seq": 1024}), (schema, inception, {"epoch": -1}),
        (schema, inception, {"prev": ""}), (schema, inception, {"keys": keys[::-1]}),
        (schema, inception, {"keys": keys + keys}), (schema, inception, {"keys": keys * 6}),
        (schema, inception, {"keys": swap(control, purpose="root")}),
        (schema, inception, {"keys": swap(control, note=1)}),
        (schema, inception, {"keys": swap(control, public_key=None)}),
        (schema, inception, {"recovery": None}), (schema, inception, {"recovery": "x"}),
        (schema, inception, {"recovery_key": {}}), (schema, inception, {"reason": "mood"}),
        (schema, rotation, {"cutoffs": [cutoff, cutoff]}),
        (schema, rotation, {"cutoffs": [{**cutoff, "reason": "lost"}]}),
        (schema, rotation, {"cutoffs": [{**cutoff, "at": None}]}),
        (schema, inception, {"history_cutoff": "x"}), (schema, inception, {"owner": None}),
        (suite, inception, {"recovery": unknown}),
        (suite, inception, {"keys": [{**control, "key": unknown}]}),
        (suite, rotation, {"cutoffs": [{**cutoff, "key": unknown}]}),
        (key_id, inception, {"keys": swap(control, public_key=m.b64(foreign.public))}),
        (key_id, inception, {"keys": swap(control, public_key=control["public_key"] + "=")}),
        (key_id, inception, {"keys": swap(control, public_key=control["public_key"][:-4])}),
        (key_id, recovery, {"recovery_key": {**recovery["body"]["recovery_key"],
                                             "public_key": m.b64(bytes(48))}}),
        (event, inception, {"class": "organization"}),
        (event, inception, {"recovery": foreign.id}),
        (event, inception, {"keys": swap(control, valid_until=m.LATER)}),
        (event, inception, {"keys": rest}), (event, inception, {"keys": []}),
        (event, inception, {"keys": swap(rest[0], purpose="control")}),
        (event, inception, {"keys": sorted(keys + slh, key=lambda e: e["key"])}),
        (event, inception, {"seq": 1}), (event, inception, {"epoch": 1}),
        (event, inception, {"prev": m.record_digest(rotation)}),
        (event, inception, {"reason": "planned"}), (event, inception, {"history_cutoff": m.T1}),
        (event, inception, {"cutoffs": [{**cutoff, "key": foreign.id}]}),
        (event, inception, {"recovery_key": recovery["body"]["recovery_key"]}),
        (event, rotation, {"prev": None}), (event, rotation, {"seq": 0}),
        (event, rotation, {"reason": "planned"}), (event, rotation, {"history_cutoff": m.T1}),
        (event, rotation, {"cutoffs": [cutoff]} if cutoff["key"] in str(rotation["body"]["keys"])
         else {"cutoffs": [{**cutoff, "key": control["key"]}]}),
        (event, recovery, {"recovery_key": None}), (event, recovery, {"epoch": 0}),
        (event, recovery, {"reason": None}), (event, recovery, {"keys": []}),
        (event, recovery, {"recovery": recovery["body"]["recovery_key"]["key"]}),
        (event, recovery, {"reason": "planned", "history_cutoff": m.T1}),
        (event, recovery, {"reason": "algorithm-failure", "history_cutoff": m.T1}),
        (event, all_slh, {"history_cutoff": None}),
        (event, ending, {"keys": keys}), (event, ending, {"reason": "planned"}),
        (event, ending, {"prev": None}),
    ]


def _deactivation(p, prev=None, at=m.LATER, reason="retired", **members):
    prev = prev or p.head
    cutoffs = [
        {"at": at, "key": e["key"], "reason": reason}
        for e in prev["body"]["keys"] if e["purpose"] != "control"
    ]
    return p.sign_event(
        p.next_body("deactivation", prev, **{"keys": [], "cutoffs": cutoffs, **members}), [p.control]
    )


CASES = _single_event_cases()


@pytest.mark.parametrize("number", range(len(CASES)))
def test_rules_of_a_single_event(bench, number):
    code, event, members = CASES[number]
    value = copy.deepcopy(event)
    value["body"] = _with(event, **members)
    assert value["body"] != event["body"]
    alice = m.person("alice")
    assert bench.error(value, m.policy(alice), [alice.inception]) == code
    validator("body-identity.json").validate(event["body"])


def test_actor_and_instance_of_an_event(bench):
    alice, bob = m.person("alice"), m.person("bob")
    value = copy.deepcopy(alice.inception)
    value["origin"]["instance"] = bob.id
    assert bench.error(value, m.policy(alice)) == "E_IDENTITY_EVENT"
    value = copy.deepcopy(alice.inception)
    value["signers"][0]["event"] = "sha384:" + "0" * 96
    assert bench.error(value, m.policy(alice)) == "E_ENV_SIGNERS"
    value = copy.deepcopy(alice.inception)
    value["signers"][0]["identity"] = bob.id
    assert bench.error(value, m.policy(alice)) == "E_ENV_SIGNERS"


# -- succession and authorisation (§5.4) ------------------------------------


def test_good_events_of_every_type(bench):
    alice = m.person("alice")
    p = m.policy(alice)
    rotation = alice.rotation("r1")
    recovery = alice.recovery("c1", rotation)
    ending = _deactivation(alice, rotation)
    fallback = alice.recovery("f1", rotation, reason="algorithm-failure", suite=m.SLH,
                              history_cutoff=m.T3)
    log = [alice.inception]
    for event, context in (
        (alice.inception, []), (rotation, log), (recovery, [*log, rotation]),
        (ending, [*log, rotation]), (fallback, [*log, rotation]),
    ):
        report = bench.record(event, p, context)
        assert report["verdict"] == "valid", report["records"][0]["error"]
        assert report["identities"][0]["head"] == m.record_digest(event)
        assert report["identities"][0]["source"] == "policy"


def _succession_cases():
    p = m.person("alice")
    first = p.inception
    rotation, recovery = p.rotation("s1"), p.recovery("s1", reason="planned")
    second = p.rotation("s2", rotation)
    old_record = next(e for e in first["body"]["keys"] if e["purpose"] == "record")
    late = m.key("alice/record/late")
    r2 = m.key("alice/recovery/s2", m.SLH)
    ending = _deactivation(p)
    return [
        (rotation, {"seq": 2}, []), (rotation, {"epoch": 1}, []),
        (rotation, {"recovery": r2.id}, []),  # a rotation cannot replace the recovery key
        (rotation, {"cutoffs": [{"at": m.T1, "key": late.id, "reason": "retired"}]}, []),
        (rotation, {"cutoffs": [{"at": m.T1, "key": p.epoch_recovery.id, "reason": "retired"}]}, []),
        (rotation, {"keys": sorted(
            [{**e, "valid_until": m.LATER} if e["purpose"] == "manifest" else e
             for e in rotation["body"]["keys"]], key=lambda e: e["key"])}, []),
        # A key that a rotation removed cannot return.
        (second, {"keys": sorted(
            [e for e in second["body"]["keys"] if e["purpose"] != "record"] + [old_record],
            key=lambda e: e["key"])}, [rotation]),
        (recovery, {"epoch": 2}, []), (recovery, {"seq": 5}, []),
        (recovery, {"keys": first["body"]["keys"]}, []),
        (recovery, {"recovery_key": {"key": r2.id, "public_key": m.b64(r2.public)}}, []),
        (ending, {"cutoffs": ending["body"]["cutoffs"][:1]}, []),
        (ending, {"cutoffs": []}, []),
        (ending, {"epoch": 1}, []),
    ]


SUCCESSION = _succession_cases()


@pytest.mark.parametrize("number", range(len(SUCCESSION)))
def test_succession(bench, number):
    event, members, between = SUCCESSION[number]
    alice = m.person("alice")
    body = _with(event, **members)
    by_id = {k.id: k for k in _keys(alice, "s1", "s2")}
    signers = [by_id[signer["key"]] for signer in event["signers"]]
    value = alice.sign_event(body, signers)
    p, context = m.policy(alice), [alice.inception, *between]
    assert bench.error(event, p, context) is None
    assert bench.error(value, p, context) == "E_IDENTITY_SUCCESSION"


def test_class_and_deactivation_end_the_log(bench):
    alice = m.person("alice")
    p, log = m.policy(alice), [alice.inception]
    body = alice.rotation("k")["body"]
    changed = alice.sign_event(
        {**body, "class": "organization"}, [alice.control, m.key("alice/record/k")],
        actor={"type": "organization", "identity": alice.id},
    )
    assert bench.error(changed, p, log) == "E_IDENTITY_SUCCESSION"
    ending = _deactivation(alice)
    after = alice.recovery("k", ending)
    assert bench.error(after, p, [*log, ending]) == "E_IDENTITY_SUCCESSION"


def test_a_recovery_from_a_compromise_states_a_cutoff_for_each_key(bench):
    alice = m.person("alice")
    p, log = m.policy(alice), [alice.inception]
    both = alice.recovery("kc")["body"]["cutoffs"]
    assert len(both) == 2  # record and manifest key; the control key is never listed
    assert bench.error(alice.recovery("kc"), p, log) is None
    assert bench.error(alice.recovery("kc", history_cutoff=m.T1), p, log) is None
    assert bench.error(alice.recovery("kc", reason="planned"), p, log) is None
    for missing in ([], both[:1], both[1:]):
        event = alice.recovery("kc", cutoffs=missing)
        assert bench.error(event, p, log) == "E_IDENTITY_SUCCESSION"


def test_slh_dsa_keys_only_after_algorithm_failure(bench):
    alice = m.person("alice")
    p, log = m.policy(alice), [alice.inception]
    for reason in ("planned", "key-compromise"):
        event = alice.recovery("slh", reason=reason, suite=m.SLH)
        assert bench.error(event, p, log) == "E_IDENTITY_SUCCESSION"
    mixed = alice.rotation("slh", suite=m.SLH)
    assert bench.error(mixed, p, log) == "E_IDENTITY_EVENT"
    # From a fallback epoch every later epoch may use either suite.
    fallback = alice.recovery("f", reason="algorithm-failure", suite=m.SLH, history_cutoff=m.T3)
    recovery_key = m.key("alice/recovery/f", m.SLH)
    context = [*log, fallback]
    for suite in (m.SLH, m.COMPOSITE):
        following = alice.recovery("g", fallback, reason="planned", suite=suite, recovery=recovery_key)
        assert bench.error(following, p, context) is None


def test_the_signer_set_is_exact(bench):
    alice, mallory = m.person("alice"), m.person("mallory")
    p, log = m.policy(alice), [alice.inception]
    rotation = alice.rotation("e")
    new, extra = m.key("alice/record/e"), m.key("alice/record0")

    def error(body, keys):
        return bench.error(alice.sign_event(body, keys), p, log)

    assert error(rotation["body"], [alice.control, new]) is None
    assert error(rotation["body"], [alice.control]) == "E_IDENTITY_AUTH"  # no possession
    assert error(rotation["body"], [new]) == "E_IDENTITY_AUTH"  # no authorisation
    assert error(rotation["body"], [alice.control, new, extra]) == "E_IDENTITY_AUTH"
    assert error(rotation["body"], [mallory.control, new]) == "E_IDENTITY_AUTH"
    assert error(rotation["body"], [alice.record_key, new]) == "E_IDENTITY_AUTH"
    assert bench.error(alice.sign_event(rotation["body"], []), p, log) == "E_SIG_REQUIRED"
    recovery = alice.recovery("e")
    keys = [m.key("alice/%s/e" % name) for name in ("control", "record", "manifest")]
    assert error(recovery["body"], keys) == "E_IDENTITY_AUTH"
    assert error(recovery["body"], [alice.control, *keys]) == "E_IDENTITY_AUTH"
    assert error(recovery["body"], [alice.epoch_recovery, *keys[1:]]) == "E_IDENTITY_AUTH"
    incomplete = alice.sign_event(alice.inception["body"], [alice.control])
    assert bench.error(incomplete, p) == "E_IDENTITY_AUTH"


def test_event_signatures_are_verified(bench):
    alice = m.person("alice")
    p, log = m.policy(alice), [alice.inception]
    rotation, recovery = alice.rotation("v"), alice.recovery("v")
    for event in (rotation, recovery):
        for index, signer in enumerate(event["signers"]):
            broken = copy.deepcopy(event)
            length = 3373 if signer["key"].startswith("mldsa") else 16224
            broken["sigs"][index]["value"] = m.b64(bytes(length))
            code = "E_SIG_MLDSA" if length == 3373 else "E_SIG_SLHDSA"
            report = bench.record(broken, p, log)["records"][0]
            assert report["error"] == code
            assert [s["error"] for s in report["signatures"]].count(code) == 1
    # A signature made for the purpose "record" does not authorise an event.
    value = m.attach(rotation, "record", [alice.control, m.key("alice/record/v")])
    assert bench.error(value, p, log) == "E_SIG_MLDSA"


def test_missing_predecessor(bench):
    alice, bob = m.person("alice"), m.person("bob")
    p = m.policy(alice, bob)
    one = alice.rotation("m1")
    two = alice.rotation("m2", one)
    report = bench.record(two, p, [one])["records"][0]
    assert report["error"] == "E_IDENTITY_LOG"
    assert {s["error"] for s in report["signatures"]} == {"E_IDENTITY_LOG"}
    # An event of another identity is not a predecessor.
    stolen = alice.sign_event(
        {**one["body"], "prev": m.record_digest(bob.inception)}, [alice.control, m.key("alice/record/m1")]
    )
    assert bench.error(stolen, p, [alice.inception, bob.inception]) == "E_IDENTITY_LOG"


# -- roots (§5.6) -----------------------------------------------------------


def test_root_comes_only_from_the_policy(bench):
    alice, bob = m.person("alice"), m.person("bob")
    record = m.signed(alice)
    report = bench.record(record, m.policy(bob), [alice.inception])
    assert report["records"][0]["error"] == "E_IDENTITY_UNTRUSTED"
    assert report["identities"][0]["root"] is None and report["identities"][0]["source"] is None
    assert bench.error(alice.inception, m.policy(bob)) == "E_IDENTITY_UNTRUSTED"


def test_anchor_for_another_log_with_the_same_id(bench):
    """Two logs can claim one id; only the anchored inception counts."""
    alice = m.person("alice")
    imposter = m.Person("alice", valid_until=m.LATER)
    assert imposter.id == alice.id and imposter.inception != alice.inception
    record, both = m.signed(imposter), [alice.inception, imposter.inception]
    assert bench.error(record, m.policy(imposter), both) is None
    assert bench.error(record, m.policy(alice), both) == "E_IDENTITY_LOG"
    assert bench.error(record, m.policy(alice), both[1:]) == "E_IDENTITY_LOG"
    assert bench.error(imposter.inception, m.policy(alice), both) == "E_IDENTITY_LOG"


def test_anchor_that_names_the_log_of_another_identity(bench):
    alice, bob = m.person("alice"), m.person("bob")
    p = m.policy(alice, bob)
    anchor = next(a for a in p["anchors"] if a["identity"] == alice.id)
    anchor["inception"] = m.record_digest(bob.inception)
    context = [alice.inception, bob.inception]
    assert bench.error(m.signed(alice), p, context) == "E_IDENTITY_LOG"
    assert bench.error(m.signed(bob), p, context) is None


# -- path, forks, recovery, pins --------------------------------------------


def _head(report):
    return report["identities"][0]["head"]


def test_rotation_keeps_old_signatures(bench):
    alice = m.person("alice")
    record, p = m.signed(alice), m.policy(alice)
    rotation = alice.rotation("n")
    report = bench.record(record, p, [alice.inception, rotation])
    signature = report["records"][0]["signatures"][0]
    assert report["verdict"] == "valid" and signature["key_state"] == "retired"
    assert "N_KEY_RETIRED" in report["records"][0]["notices"]
    assert "L_RETIRED_KEY" in report["limitations"]
    assert _head(report) == m.record_digest(rotation) and report["identities"][0]["seq"] == 1


def test_fork_is_never_valid_until_a_pin_or_a_recovery(bench):
    alice = m.person("alice")
    record = m.signed(alice)
    one, two = alice.rotation("fork1"), alice.rotation("fork2")
    context = [alice.inception, one, two]
    report = bench.record(record, m.policy(alice), context)
    assert report["records"][0]["error"] == "E_IDENTITY_FORK"
    assert report["identities"][0]["error"] == "E_IDENTITY_FORK" and _head(report) is None
    for event in (one, two):
        assert bench.error(event, m.policy(alice), context) == "E_IDENTITY_FORK"
    pinned = bench.record(record, m.policy(alice, pins={alice.id: m.record_digest(one)}), context)
    state = pinned["identities"][0]
    assert pinned["verdict"] == "valid" and state["conflict"] and state["pinned"]
    assert state["head"] == m.record_digest(one)
    assert "L_IDENTITY_CONFLICT" in pinned["limitations"]
    assert "L_IDENTITY_FRESHNESS" not in pinned["limitations"]
    recovery = alice.recovery("fork", one)
    solved = bench.record(record, m.policy(alice), [*context, recovery])
    assert solved["verdict"] == "valid" and _head(solved) == m.record_digest(recovery)


def test_stolen_control_key(bench):
    """The thief rotates, any number of times; the owner's recovery wins."""
    alice = m.person("alice")
    p = m.policy(alice)
    thief1 = alice.rotation("thief1", replace=("control", "record", "manifest"))
    thief2 = alice.rotation("thief2", thief1, control=m.key("alice/control/thief1"))
    stolen = m.signed(alice, keys=[m.key("alice/record/thief2")], signers=[
        {"event": m.record_digest(thief2), "identity": alice.id,
         "key": m.key("alice/record/thief2").id}
    ])
    genuine = m.signed(alice, id="genuine")
    context = [alice.inception, thief1, thief2]
    assert bench.error(stolen, p, context) is None  # nobody can know better yet
    recovery = alice.recovery("owner")
    context.append(recovery)
    assert bench.error(stolen, p, context) == "E_IDENTITY_SUPERSEDED"
    assert bench.error(genuine, p, context) is None
    # The superseded event stays what it claims to be.
    entry_ = bench.record(thief2, p, context)["records"][0]
    assert entry_["verdict"] == "valid" and entry_["notices"] == ["N_EVENT_SUPERSEDED"]
    # A rotation with the old control key after the recovery has no effect at all.
    late = alice.rotation("late", thief2, control=m.key("alice/control/thief1"))
    fork = alice.rotation("late2")
    report = bench.record(genuine, p, [*context, late, fork])
    assert report["verdict"] == "valid" and _head(report) == m.record_digest(recovery)
    assert not report["identities"][0]["conflict"]


def test_recovery_beats_a_deactivation_by_the_thief(bench):
    alice = m.person("alice")
    ending, recovery = _deactivation(alice, at=m.T1, reason="compromised"), alice.recovery("alive")
    report = bench.record(m.signed(alice), m.policy(alice), [alice.inception, ending, recovery])
    assert report["verdict"] == "valid" and _head(report) == m.record_digest(recovery)


def test_reused_recovery_key(bench):
    alice = m.person("alice")
    record, p = m.signed(alice), m.policy(alice)
    owner, thief = alice.recovery("one"), alice.recovery("two")
    context = [alice.inception, owner, thief]
    assert bench.error(record, p, context) == "E_IDENTITY_FORK"
    # The conflict stays after the epoch was closed and is not decided by length.
    owner2 = alice.recovery("three", owner, recovery=m.key("alice/recovery/one", m.SLH))
    context.append(owner2)
    assert bench.error(record, p, context) == "E_IDENTITY_FORK"
    pinned = bench.record(record, m.policy(alice, pins={alice.id: m.record_digest(owner)}), context)
    assert pinned["verdict"] == "valid" and _head(pinned) == m.record_digest(owner2)
    assert pinned["identities"][0]["conflict"] and not pinned["identities"][0]["pinned"]


def test_used_recovery_key_is_not_committed_to_again(bench):
    alice = m.person("alice")
    first = alice.recovery("one")
    second = alice.recovery("two", first, recovery=m.key("alice/recovery/one", m.SLH))
    body = {**second["body"], "recovery": alice.epoch_recovery.id}
    keys = [m.key("alice/%s/two" % name) for name in ("control", "record", "manifest")]
    value = alice.sign_event(body, [m.key("alice/recovery/one", m.SLH), *keys])
    context = [alice.inception, first]
    assert bench.error(second, m.policy(alice), context) is None
    assert bench.error(value, m.policy(alice), context) == "E_IDENTITY_SUCCESSION"


def test_pin_against_rollback(bench):
    alice = m.person("alice")
    record = m.signed(alice)
    one = alice.rotation("p1")
    two = alice.rotation("p2", one)
    pin = m.policy(alice, pins={alice.id: m.record_digest(one)})
    assert bench.error(record, pin, [alice.inception]) == "E_IDENTITY_PIN"
    assert bench.error(record, m.policy(alice), [alice.inception]) is None
    report = bench.record(record, pin, [alice.inception, one])
    assert report["identities"][0]["pinned"] and report["verdict"] == "valid"
    later = bench.record(record, pin, [alice.inception, one, two])
    assert later["verdict"] == "valid" and _head(later) == m.record_digest(two)
    assert not later["identities"][0]["pinned"]
    assert "L_IDENTITY_FRESHNESS" in later["limitations"]


def test_pin_never_makes_a_rotation_win_over_a_recovery(bench):
    alice = m.person("alice")
    record, rotation, recovery = m.signed(alice), alice.rotation("q"), alice.recovery("q")
    pin = m.policy(alice, pins={alice.id: m.record_digest(rotation)})
    context = [alice.inception, rotation, recovery]
    assert bench.error(record, pin, context) == "E_IDENTITY_FORK"
    assert bench.error(record, pin, context[:2]) is None


def test_a_forged_event_does_not_enter_the_tree(bench):
    alice = m.person("alice")
    record, p = m.signed(alice), m.policy(alice)
    forged = alice.rotation("forged", control=m.key("mallory/control0"))
    broken = alice.recovery("broken")
    broken["sigs"][0]["value"], broken["sigs"][-1]["value"] = (
        m.b64(bytes(3373 if s["key"].startswith("mldsa") else 16224))
        for s in (broken["sigs"][0], broken["sigs"][-1])
    )
    report = bench.record(record, p, [alice.inception, forged, broken])
    assert report["verdict"] == "valid" and _head(report) == m.record_digest(alice.inception)


def test_a_good_copy_is_used_beside_a_damaged_one(bench):
    alice = m.person("alice")
    recovery = alice.recovery("copy")
    damaged = copy.deepcopy(recovery)
    for sig in damaged["sigs"]:
        sig["value"] = m.b64(bytes(3373 if sig["key"].startswith("mldsa") else 16224))
    thief = alice.rotation("copythief")
    record = m.signed(alice, signers=[{**alice.signer(m.key("alice/record/copythief"), thief)}],
                      keys=[m.key("alice/record/copythief")])
    box = m.Box(alice, [alice.inception, thief, damaged, record])
    report = bench.box(box, m.policy(alice), [recovery])
    assert entry(report, record)["error"] == "E_IDENTITY_SUPERSEDED"
    assert entry(report, damaged)["error"] in ("E_SIG_MLDSA", "E_SIG_SLHDSA")
    assert _head(report) == m.record_digest(recovery)


# -- cutoffs, expiry and suites (§5.8, §6.2) --------------------------------


def _cutoff(k, at, reason="compromised"):
    return {"at": at, "key": k.id, "reason": reason}


def test_key_cutoff(bench):
    alice = m.person("alice")
    record, old = m.signed(alice), alice.record_key
    past = alice.rotation("cut", cutoffs=[_cutoff(old, m.T1)])
    report = bench.record(record, m.policy(alice), [alice.inception, past])
    signature = report["records"][0]["signatures"][0]
    assert report["records"][0]["error"] == "E_KEY_CUTOFF"
    assert (signature["cutoff"], signature["key_state"]) == (m.T1, "retired")
    future = alice.rotation("cut2", cutoffs=[_cutoff(old, m.LATER)])
    report = bench.record(record, m.policy(alice), [alice.inception, future])
    assert report["verdict"] == "valid"
    assert report["records"][0]["signatures"][0]["cutoff"] == m.LATER
    # The boundary: evaluation_time == cutoff is after the cutoff.
    exact = alice.rotation("cut3", cutoffs=[_cutoff(old, m.NOW)])
    assert bench.error(record, m.policy(alice), [alice.inception, exact]) == "E_KEY_CUTOFF"
    # The earliest of several cutoffs decides.
    more = alice.rotation("cut4", future, cutoffs=[_cutoff(old, m.T2)])
    report = bench.record(record, m.policy(alice), [alice.inception, future, more])
    assert report["records"][0]["signatures"][0]["cutoff"] == m.T2


def test_cutoff_of_a_superseded_event_is_undone(bench):
    alice = m.person("alice")
    record = m.signed(alice)
    thief = alice.rotation("undo", cutoffs=[_cutoff(alice.record_key, m.T1)])
    recovery = alice.recovery("undo")
    p = m.policy(alice)
    assert bench.error(record, p, [alice.inception, thief]) == "E_KEY_CUTOFF"
    assert bench.error(record, p, [alice.inception, thief, recovery]) is None


def test_backdated_claims_change_nothing(bench):
    alice = m.person("alice")
    rotation = alice.rotation("back", cutoffs=[_cutoff(alice.record_key, m.T3)])
    for claimed in ("2001-01-01T00:00:00.000Z", m.T2, m.LATER):
        record = m.signed(alice, recorded_at=claimed, occurred_at=claimed)
        assert bench.error(record, m.policy(alice), [alice.inception, rotation]) == "E_KEY_CUTOFF"


def test_deactivation(bench):
    alice = m.person("alice")
    record, p = m.signed(alice), m.policy(alice)
    past = _deactivation(alice, at=m.T3)
    report = bench.record(record, p, [alice.inception, past])
    assert report["records"][0]["error"] == "E_KEY_CUTOFF" and _head(report) == m.record_digest(past)
    future = _deactivation(alice, at=m.LATER)
    report = bench.record(record, p, [alice.inception, future])
    assert report["verdict"] == "valid" and "N_KEY_RETIRED" in report["records"][0]["notices"]
    # The deactivation event itself lists no key.
    citing = m.signed(alice, signers=[alice.signer(event=future)])
    assert bench.error(citing, p, [alice.inception, future]) == "E_SIGNER_KEY"


def test_key_expiry(bench):
    expired = m.person("brief", valid_until=m.T3)
    lasting = m.person("lasting", valid_until=m.LATER)
    assert bench.error(m.signed(expired), m.policy(expired), [expired.inception]) == "E_KEY_EXPIRED"
    assert bench.error(m.signed(lasting), m.policy(lasting), [lasting.inception]) is None


def test_suite_states(bench):
    alice = m.person("alice")
    record, context = m.signed(alice), [alice.inception]

    def judged(state, cutoff=None):
        report = bench.record(record, m.policy(alice, composite=(state, cutoff)), context)
        return report["records"][0]

    assert judged("approved")["notices"] == ["N_KIND_OPAQUE"]
    assert judged("deprecated")["notices"] == ["N_KIND_OPAQUE", "N_SUITE_DEPRECATED"]
    assert judged("deprecated", m.LATER)["verdict"] == "valid"
    assert judged("deprecated", m.NOW)["error"] == "E_SUITE_CUTOFF"
    assert judged("deprecated", m.T1)["error"] == "E_SUITE_CUTOFF"
    assert judged("prohibited")["error"] == "E_SUITE_PROHIBITED"
    # An invalid signature stays invalid in every state.
    broken = copy.deepcopy(record)
    broken["sigs"][0]["value"] = m.b64(bytes(3373))
    p = m.policy(alice, composite=("prohibited", None))
    assert bench.error(broken, p, context) == "E_SIG_MLDSA"


def test_order_of_the_time_tests(bench):
    brief = m.person("brief", valid_until=m.T1)
    record = m.signed(brief)
    rotation = brief.rotation("order", cutoffs=[_cutoff(brief.record_key, m.T1)])
    context = [brief.inception, rotation]
    recovery = brief.recovery("order2", rotation)  # settles the rotation
    p = m.policy(brief, composite=("deprecated", m.T1))
    assert bench.error(record, p, [*context, recovery]) == "E_SUITE_CUTOFF"
    assert bench.error(record, m.policy(brief), context) == "E_KEY_CUTOFF"
    assert bench.error(record, m.policy(brief), context[:1]) == "E_KEY_EXPIRED"


# -- algorithm failure (§5.5, §5.7) -----------------------------------------


def test_unsettled_events_need_an_accepted_suite(bench):
    alice = m.person("alice")
    rotation = alice.rotation("policy")
    context = [alice.inception, rotation]
    p = m.policy(alice, composite=("deprecated", m.T3))
    assert bench.error(alice.inception, p) is None  # the root is settled by the anchor
    assert bench.error(rotation, p, context[:1]) == "E_IDENTITY_POLICY"
    assert bench.error(m.signed(alice), p, context) == "E_IDENTITY_POLICY"
    pin = {alice.id: m.record_digest(rotation)}
    settled = m.policy(alice, pins=pin, composite=("deprecated", m.T3))
    assert bench.error(rotation, settled, context[:1]) is None
    ok = bench.record(rotation, m.policy(alice, composite=("deprecated", None)), context[:1])
    assert ok["records"][0]["notices"] == ["N_SUITE_DEPRECATED"]


def test_recovery_after_the_composite_suite_failed(bench):
    alice = m.person("alice")
    rotation = alice.rotation("pre")
    old = m.signed(alice, id="old")
    fallback = alice.recovery(
        "fall", rotation, reason="algorithm-failure", suite=m.SLH, history_cutoff=m.T3
    )
    new_key = m.key("alice/record/fall", m.SLH)
    new = m.signed(alice, id="new", keys=[new_key], signers=[alice.signer(new_key, fallback)])
    p = m.policy(alice, composite=("prohibited", None))
    context = [alice.inception, rotation, fallback]
    report = bench.record(new, p, context)
    assert report["verdict"] == "valid" and report["records"][0]["quantum"] == "hash-based"
    assert report["identities"][0]["epoch"] == 1
    assert bench.error(old, p, context) == "E_SUITE_PROHIBITED"
    # Without the policy, the history cutoff of the identity itself decides.
    assert bench.error(old, m.policy(alice), context) == "E_KEY_CUTOFF"
    # A forged composite rotation, possible after the break, is superseded.
    forged = alice.rotation("forged", rotation)
    report = bench.record(new, p, [*context, forged])
    assert report["verdict"] == "valid"
    # The recovery itself needs its own suite.
    p = m.policy(alice, slh=("prohibited", None))
    assert bench.error(new, p, context) == "E_IDENTITY_POLICY"


def test_history_cutoff_reaches_only_earlier_keys(bench):
    alice = m.person("alice")
    recovery = alice.recovery("hist", history_cutoff=m.T3)
    old = m.signed(alice)
    key = m.key("alice/record/hist")
    new = m.signed(alice, id="new", keys=[key], signers=[alice.signer(key, recovery)])
    p, context = m.policy(alice), [alice.inception, recovery]
    assert bench.error(old, p, context) == "E_KEY_CUTOFF"
    assert bench.error(new, p, context) is None


# -- hostile sizes ----------------------------------------------------------


def _chain(length):
    """Bodies of a long log without signatures; enough for the tree functions."""
    events = {}
    previous = None
    for number in range(length):
        body = {
            "type": "rotation" if number else "inception", "seq": number, "epoch": 0,
            "prev": previous, "class": "human", "recovery": m.SLH + ":r", "recovery_key": None,
            "keys": [{"key": m.COMPOSITE + ":c", "purpose": "control", "public_key": "",
                      "valid_until": None}],
            "reason": None, "cutoffs": [], "history_cutoff": None,
        }
        name = "event-%d" % number

        class File:
            value = {"actor": {"identity": "x"}, "body": body}
            signers = [{"key": m.COMPOSITE + ":c"}]

        events[name] = File
        previous = name
    return events


def test_a_very_long_log_needs_no_recursion():
    forest = identity_module.Forest(_chain(5000))
    assert forest.events["event-4999"].error is None
    tree = forest.tree("event-0", lambda _digest: True)
    path, conflict = identity_module._find_path(forest, tree, "event-0", set())
    assert len(tree) == len(path) == 5000 and not conflict
