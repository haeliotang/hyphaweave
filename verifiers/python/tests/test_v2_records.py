# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""weave-record/2: steps R1–R6 of a record, its signatures and labels (§3, §4)."""

from __future__ import annotations

import copy

import pytest

import v2_material as m
from hyphaweave_verify.v2 import container as container_module
from v2_harness import Bench, validator

ENVELOPE = validator("envelope.json")


@pytest.fixture
def bench(tmp_path):
    return Bench(tmp_path)


@pytest.fixture(scope="module")
def alice():
    return m.person("alice")


@pytest.fixture(scope="module")
def bob():
    return m.person("bob")


def changed(record, **members):
    value = copy.deepcopy(record)
    for name, member in members.items():
        if member is ...:
            del value[name]
        else:
            value[name] = member
    return value


# -- R1 ---------------------------------------------------------------------


def _json_cases():
    good = m.cj(m.signed(m.person("alice")))
    return {
        "E_JSON_SIZE large": good + b" " * 1_048_577,
        "E_JSON_SIZE deep": good.replace(b'"body":{}', b'"body":{"a":' + b"[" * 40 + b"]" * 40 + b"}"),
        "E_JSON_SIZE very deep": b"[" * 100_000,
        "E_JSON_INVALID empty": b"",
        "E_JSON_INVALID syntax": good[:-1],
        "E_JSON_INVALID utf-8": good.replace(b"record-1", b"record\xff1"),
        "E_JSON_INVALID bom": b"\xef\xbb\xbf" + good,
        "E_JSON_INVALID array": b"[]",
        "E_JSON_INVALID nan": good.replace(b'"body":{}', b'"body":{"a":NaN}'),
        "E_JSON_DUPLICATE_KEY": good.replace(b'"body":{}', b'"body":{"a":1,"a":1}'),
        "E_JSON_NUMBER_NOT_INTEGER": good.replace(b'"body":{}', b'"body":{"a":1.0}'),
        "E_JSON_NUMBER_RANGE": good.replace(b'"body":{}', b'"body":{"a":9007199254740992}'),
        "E_JSON_LONE_SURROGATE": good.replace(b'"body":{}', b'"body":{"a":"\\ud800"}'),
        "E_JSON_NOT_CANONICAL space": good.replace(b'"body":{}', b'"body": {}'),
        "E_JSON_NOT_CANONICAL minus zero": good.replace(b'"body":{}', b'"body":{"a":-0}'),
        "E_JSON_NOT_CANONICAL two LF": good + b"\n\n",
    }


@pytest.mark.parametrize("name", _json_cases())
def test_json_errors(bench, alice, name):
    report = bench.record(_json_cases()[name], m.policy(alice), [alice.inception])
    entry = report["records"][0]
    assert entry["error"] == name.split()[0]
    assert entry["digest"] is None and entry["origin"] is None and entry["signatures"] == []
    assert report["identities"] == [] and report["limitations"] == ["L_OFFLINE_CONTEXT"]
    assert (report["input"]["digest"] is None) == ("large" in name)


def test_one_final_lf_is_allowed_and_changes_only_the_file_digest(bench, alice):
    data = m.cj(m.signed(alice))
    first = bench.record(data, m.policy(alice), [alice.inception])["records"][0]
    second = bench.record(data + b"\n", m.policy(alice), [alice.inception])["records"][0]
    assert second["verdict"] == "valid" and first["digest"] == second["digest"]
    assert first["file_digest"] != second["file_digest"] == m.file_digest(data + b"\n")


# -- R2 ---------------------------------------------------------------------

ID = m.identity_id("alice")
V2_REF = {"origin": {"project": "p", "instance": ID}, "id": "x", "digest": "sha384:" + "0" * 96}
V1_REF = {
    "origin": {"project": "p", "instance": "ed25519:" + "0" * 32}, "id": "x",
    "digest": "sha256:" + "0" * 64,
}


def _ref(target, rel="derived_from"):
    return {"rel": rel, "ref": target}


def _actor(**members):
    return {"type": "human", "identity": ID, **members}


AGENT = {
    "type": "agent", "identity": ID, "model": "acme/model@1", "idempotency_key": "k",
    "on_behalf_of": ID, "grant": V2_REF,
}
ENVELOPE_CASES = [
    ("E_ENV_FORMAT", {"format": "weave-record/1"}),
    ("E_ENV_FORMAT", {"format": ...}),
    ("E_ENV_FORMAT", {"format": 2, "id": ..., "zzz": 1}),
    ("E_ENV_MISSING_FIELD", {"sigs": ...}),
    ("E_ENV_MISSING_FIELD", {"signers": ..., "zzz": 1, "id": 3}),
    ("E_ENV_UNKNOWN_FIELD", {"zzz": 1, "kind": 3}),
    ("E_ENV_UNKNOWN_FIELD", {"chain_index": 1}),
    ("E_ENV_KIND_SYNTAX", {"kind": "note"}),
    ("E_ENV_KIND_SYNTAX", {"kind": None, "origin": None}),
    ("E_ENV_KIND_SYNTAX", {"kind": "a.b\n"}),
    ("E_ENV_ORIGIN", {"origin": {"project": "p"}, "id": None}),
    ("E_ENV_ORIGIN", {"origin": {"project": "p", "instance": ID, "x": 1}}),
    ("E_ENV_ORIGIN", {"origin": {"project": "", "instance": ID}}),
    ("E_ENV_ORIGIN", {"origin": {"project": "p", "instance": "ed25519:" + "0" * 32}}),
    ("E_ENV_ID", {"id": "", "stage": "x"}),
    ("E_ENV_ID", {"id": 7}),
    ("E_ENV_STAGE", {"stage": "final", "actor": None}),
    ("E_ENV_ACTOR", {"actor": {"type": "human"}, "recorded_at": None}),
    ("E_ENV_ACTOR", {"actor": _actor(type="robot")}),
    ("E_ENV_ACTOR", {"actor": _actor(identity="alice")}),
    ("E_ENV_ACTOR", {"actor": _actor(model="acme/model@1")}),
    ("E_ENV_ACTOR", {"actor": _actor(owner=ID)}),
    ("E_ENV_ACTOR", {"actor": {**AGENT, "on_behalf_of": None}}),
    ("E_ENV_ACTOR", {"actor": {**AGENT, "grant": V1_REF}}),
    ("E_ENV_ACTOR", {"actor": {k: v for k, v in AGENT.items() if k != "grant"}}),
    ("E_ENV_TIME", {"recorded_at": "2026-02-30T00:00:00.000Z", "body": 1}),
    ("E_ENV_TIME", {"occurred_at": None}),
    ("E_ENV_REFS", {"refs": {}, "labels": 1}),
    ("E_ENV_REFS", {"refs": [_ref(V2_REF), _ref(V2_REF)]}),
    ("E_ENV_REFS", {"refs": [_ref({**V2_REF, "id": "%d" % i}) for i in range(257)]}),
    ("E_ENV_REFS", {"refs": [_ref(V2_REF, "likes")]}),
    ("E_ENV_REFS", {"refs": [{**_ref(V2_REF), "note": 1}]}),
    ("E_ENV_REFS", {"refs": [_ref({**V2_REF, "digest": V1_REF["digest"]})]}),
    ("E_ENV_REFS", {"refs": [_ref({**V1_REF, "digest": V2_REF["digest"]})]}),
    ("E_ENV_REFS", {"refs": [_ref({**V2_REF, "digest": "sha512:" + "0" * 128})]}),
    ("E_ENV_REFS", {"refs": [_ref({**V2_REF, "hints": ["https://é"]})]}),
    ("E_ENV_REFS", {"refs": [_ref({**V2_REF, "extra": 1})]}),
    ("E_ENV_LABELS", {"labels": [], "salt": 1}),
    ("E_ENV_LABELS", {"labels": {"sensitivity": "secret"}}),
    ("E_ENV_LABELS", {"labels": {"colour": "red"}}),
    ("E_ENV_LABELS", {"labels": {"licence": "MIT\u000bOR Apache-2.0"}}),
    ("E_ENV_LABELS", {"labels": {"licence": "(" * 17 + "MIT" + ")" * 17}}),
    ("E_ENV_LABELS", {"labels": {"consent": V1_REF}}),
    ("E_ENV_SALT", {"labels": {"sensitivity": "personal"}}),
    ("E_ENV_SALT", {"labels": {"sensitivity": "local-only"}}),
    ("E_ENV_SALT", {"salt": "A" * 42}),
    ("E_ENV_SALT", {"salt": None}),
    ("E_ENV_BODY", {"body": [], "signers": None}),
    ("E_ENV_SIGNERS", {"signers": None, "sigs": None}),
    ("E_ENV_SIGNERS", {"signers": [{"identity": ID}]}),
    ("E_ENV_SIGS", {"sigs": None}),
    ("E_ENV_SIGS", {"sigs": [{"key": "x"}]}),
    ("E_ENV_SIGS", {"sigs": [{"key": "x", "value": None}]}),
    ("E_ENV_SIGS", {"sigs": [{"key": "x", "value": "", "alg": "none"}]}),
]


KIND_WITH_LF = ENVELOPE_CASES.index(("E_ENV_KIND_SYNTAX", {"kind": "a.b\n"}))
LICENCES = [i for i, (_, c) in enumerate(ENVELOPE_CASES) if "licence" in str(c)]


@pytest.mark.parametrize("number", range(len(ENVELOPE_CASES)))
def test_envelope_errors(bench, alice, number):
    code, members = ENVELOPE_CASES[number]
    value = changed(m.signed(alice), **members)
    assert bench.error(value, m.policy(alice), [alice.inception]) == code
    # The schema has no licence grammar, and a Python regex "$" allows a final LF.
    if number not in (KIND_WITH_LF, *LICENCES):
        assert not ENVELOPE.is_valid(value)


@pytest.mark.parametrize(
    "members",
    [
        {"occurred_at": m.T1},
        {"refs": [_ref(V2_REF), _ref(V1_REF)]},
        {"refs": [_ref({**V2_REF, "hints": ["https://example.org/a"], "kind": "a.b"})]},
        {"refs": []},
        {"labels": {}},
        {"labels": {"licence": "MIT OR (Apache-2.0 AND CC-BY-4.0)"}},
        {"labels": {"sensitivity": "personal"}, "salt": m.b64(bytes(32))},
        {"salt": m.b64(b"\xff" * 32)},
        {"body": {"free": [1, None, {"form": True}]}},
        {"kind": "acme.tool.event"},
    ],
)
def test_envelope_accepts(bench, alice, members):
    record = m.signed(alice, **members)
    assert bench.error(record, m.policy(alice), [alice.inception]) is None
    ENVELOPE.validate(record)


def test_registered_kinds_restrict_the_envelope(bench, alice):
    p = m.policy(alice)
    inception = alice.inception
    assert bench.error(changed(inception, refs=[]), p) == "E_ENV_REFS"
    assert bench.error(changed(inception, labels={}), p) == "E_ENV_LABELS"
    assert bench.error(changed(inception, stage="proposed"), p) == "E_ENV_STAGE"
    grant = m.grant(alice, m.person("agent", "agent"))
    assert bench.error(changed(grant, stage="proposed"), p) == "E_ENV_STAGE"
    assert bench.error(changed(grant, labels={"consent": V2_REF}), p) == "E_ENV_LABELS"
    assert bench.error(changed(inception, actor={**AGENT}), p) == "E_ENV_ACTOR"


# -- R3: signers and sigs ---------------------------------------------------


def test_signer_shapes(bench, alice, bob):
    p = m.policy(alice, bob)
    good = m.signed(alice, cosigners=(bob,))
    first, second = good["signers"]
    own = alice.signer()
    cases = [
        [second, first], [first, first], [{**own, "event": None}], [{**own, "event": "x"}],
        [{**own, "identity": "x"}], [{**own, "key": "x"}], [{**own, "role": 1}], [bob.signer()],
        sorted([own, alice.signer(alice.manifest_key)], key=lambda s: s["key"]),
    ]
    people = [m.person("p%d" % i) for i in range(4)]
    cases.append(sorted((x.signer() for x in (alice, *people)), key=lambda s: s["key"]))
    for signers in cases:
        assert bench.error(changed(good, signers=signers), p) == "E_ENV_SIGNERS"


def test_unknown_suite(bench, alice):
    """An old or weaker algorithm is refused, never skipped."""
    record = m.signed(alice)
    for suite in ("ed25519", "mldsa65", "mldsa87-ed448-shake256", "none"):
        key = suite + ":" + "0" * 96
        value = changed(record, signers=[{**record["signers"][0], "key": key}])
        assert bench.error(value, m.policy(alice), [alice.inception]) == "E_SUITE_UNKNOWN"


def test_missing_extra_and_swapped_signatures(bench, alice, bob):
    p, logs = m.policy(alice, bob), [alice.inception, bob.inception]
    good = m.signed(alice, cosigners=(bob,))
    assert bench.error(good, p, logs) is None
    one, two = good["sigs"]
    for sigs in ([], [one], [two], [two, one], [one, two, two], [one, one]):
        assert bench.error(changed(good, sigs=sigs), p, logs) == "E_SIG_MISMATCH"
    crossed = [{**one, "value": two["value"]}, {**two, "value": one["value"]}]
    assert bench.error(changed(good, sigs=crossed), p, logs) == "E_SIG_MLDSA"
    # Removing the signer too changes the signed content.
    stripped = changed(good, signers=[alice.signer()], sigs=[
        s for s in good["sigs"] if s["key"] == alice.record_key.id
    ])
    assert bench.error(stripped, p, logs) == "E_SIG_MLDSA"


def test_component_attacks(bench, alice):
    p, logs = m.policy(alice), [alice.inception]
    good = m.signed(alice)
    key = alice.record_key
    lattice, curve = key.components(m.message("record", good["signers"][0], m.record_digest(good)))
    lattice2, curve2 = key.components(b"something else")

    def error(raw):
        return bench.error(changed(good, sigs=[{"key": key.id, "value": m.b64(raw)}]), p, logs)

    assert error(lattice + curve) is None
    assert error(lattice) == "E_SIG_VALUE"
    assert error(curve) == "E_SIG_VALUE"
    assert error(lattice + curve + b"\0") == "E_SIG_VALUE"
    assert error(lattice + curve2) == "E_SIG_ED25519"
    assert error(lattice2 + curve) == "E_SIG_MLDSA"
    assert error(lattice + bytes(64)) == "E_SIG_ED25519"
    assert error(bytes(3309) + curve) == "E_SIG_MLDSA"
    assert error(b"\xff" * 3373) == "E_SIG_MLDSA"
    for text in ("", "=", m.b64(lattice + curve) + "=", "+" * 4498, "é" * 4498):
        value = changed(good, sigs=[{"key": key.id, "value": text}])
        assert bench.error(value, p, logs) == "E_SIG_VALUE"


def test_signature_required_and_absent(bench, alice):
    p = m.policy(alice)
    assert bench.error(m.unsigned(alice), p, [alice.inception]) == "E_SIG_ABSENT"
    assert bench.error(m.unsigned(alice, stage="accepted"), p) == "E_SIG_REQUIRED"


# -- R4 ---------------------------------------------------------------------


def test_unregistered_weave_kind(bench, alice):
    for kind in ("weave.key.revoked", "weave.key.declared", "weave.other"):
        record = m.signed(alice, kind)
        assert bench.error(record, m.policy(alice), [alice.inception]) == "E_KIND_UNREGISTERED"


def _bodies():
    alice, agent = m.person("alice"), m.person("agent", "agent")
    grant = m.grant(alice, agent)
    revoke = m.revoke_grant(alice, grant)
    consent = m.consent(alice)
    revoked = m.revoke_consent(alice, consent)
    erasure = m.erasure(alice, m.signed(alice))
    seal = m.signed(alice, "weave.seal", body={
        "sealed_format": "weave-record/1", "form": "zip", "digest": V2_REF["digest"], "size": 1,
        "blob": None,
    })
    terms = grant["body"]["grant"]
    long = "x" * 1025

    def term(**members):
        return {"action": "grant", "grant": {**terms, **members}}

    def ending(**members):
        return {"action": "revoke", "revoke": {**revoke["body"]["revoke"], **members}}

    def of(record, **members):
        return record, {**record["body"], **members}

    return [
        (grant, {}), (grant, {"action": "grant"}), (grant, {**grant["body"], "revoke": None}),
        (grant, {"action": "other", "grant": terms}), (grant, term(transferable=True)),
        (grant, term(kinds=[])), (grant, term(kinds=["a.b", "a.b"])), (grant, term(kinds=["x"])),
        (grant, term(kinds=["a.b%d" % i for i in range(65)])), (grant, term(actions=["grant"])),
        (grant, term(actions=[])), (grant, term(scope=[])), (grant, term(scope=[""])),
        (grant, term(scope=["x" * 257])), (grant, term(scope=["a", "a"])), (grant, term(depth=8)),
        (grant, term(depth=-1)), (grant, term(depth=True)), (grant, term(valid_until="x")),
        (grant, term(evidence=V1_REF)), (grant, term(remedy=long)), (grant, term(grantee=None)),
        (grant, term(grantee={"identity": ID})), (revoke, ending(at=None)),
        (revoke, ending(grant=V1_REF)), (revoke, ending(reason=long)),
        of(consent, purpose=""), of(consent, purpose=long), of(consent, scope=[]),
        of(consent, scope="all"), of(consent, valid_from=None), of(consent, valid_until=""),
        of(consent, data_subject=V1_REF), of(consent, terms="x" * 65537), of(consent, more=1),
        of(revoked, at=None), of(revoked, revokes=None), of(revoked, reason=long),
        of(erasure, erased=None), of(erasure, erased=V1_REF), of(erasure, reason="mood"),
        of(erasure, reason_note=long), of(erasure, basis=1), of(erasure, executed_at="x"),
        of(erasure, more=1), of(seal, sealed_format="weave-record/2"), of(seal, form="tar"),
        of(seal, size=-1), of(seal, size=2**53 - 1, form="tree", blob=V2_REF["digest"]),
        of(seal, digest=V1_REF["digest"]), of(seal, blob="x"), of(seal, note=""),
    ]


BODY_SCHEMAS = {
    "weave.grant": "body-grant.json", "weave.consent.granted": "body-consent-granted.json",
    "weave.consent.revoked": "body-consent-revoked.json", "weave.erasure": "body-erasure.json",
    "weave.seal": "body-seal.json",
}


@pytest.mark.parametrize("number", range(len(_bodies())))
def test_body_schemas(bench, alice, number):
    record, body = _bodies()[number]
    assert record["body"] != body
    schema = validator(BODY_SCHEMAS[record["kind"]])
    schema.validate(record["body"])
    assert not schema.is_valid(body)
    value = changed(record, body=body)
    assert bench.error(value, m.policy(alice), [alice.inception]) == "E_KIND_BODY_SCHEMA"


def test_revocations_have_exactly_one_signer(bench, alice, bob):
    agent = m.person("agent", "agent")
    grant, consent = m.grant(alice, agent), m.consent(alice)
    p = m.policy(alice, bob)
    for record in (
        m.revoke_grant(alice, grant, cosigners=(bob,)),
        m.revoke_consent(alice, consent, cosigners=(bob,)),
    ):
        assert bench.error(record, p) == "E_ENV_SIGNERS"


# -- R5: the work limit -----------------------------------------------------


def test_work_limit_of_a_record_target(bench, alice, monkeypatch):
    record, p, logs = m.signed(alice), m.policy(alice), [alice.inception]
    monkeypatch.setattr(container_module, "MAX_WORK", 4)  # one signer and three in the inception
    assert bench.error(record, p, logs) is None
    monkeypatch.setattr(container_module, "MAX_WORK", 3)
    assert bench.error(record, p, logs) == "E_WORK_LIMIT"
    recovery = alice.recovery("work")  # 10 units for SLH-DSA and 3 for the new keys
    monkeypatch.setattr(container_module, "MAX_WORK", 17)
    assert bench.error(record, p, [*logs, recovery]) == None
    monkeypatch.setattr(container_module, "MAX_WORK", 16)
    assert bench.error(record, p, [*logs, recovery]) == "E_WORK_LIMIT"


# -- R6: S1 -----------------------------------------------------------------


def test_key_lookup(bench, alice, bob):
    p, record = m.policy(alice, bob), m.signed(alice)
    assert bench.error(record, p) == "E_KEY_UNKNOWN"
    # The cited digest is a record, but not an event.
    note = m.signed(alice, id="note")
    citing = m.signed(alice, signers=[{**alice.signer(), "event": m.record_digest(note)}])
    assert bench.error(citing, p, [alice.inception, note]) == "E_SIGNER_KEY"
    # The event of another identity, and a key of another identity.
    other = m.signed(alice, signers=[{**alice.signer(), "event": m.record_digest(bob.inception)}])
    assert bench.error(other, p, [alice.inception, bob.inception]) == "E_SIGNER_KEY"
    foreign = m.signed(alice, keys=[bob.record_key], signers=[alice.signer(bob.record_key)])
    assert bench.error(foreign, p, [alice.inception, bob.inception]) == "E_SIGNER_KEY"


def test_key_purposes_are_separate(bench, alice):
    for wrong in (alice.control, alice.manifest_key):
        record = m.signed(alice, keys=[wrong], signers=[alice.signer(wrong)])
        assert bench.error(record, m.policy(alice), [alice.inception]) == "E_SIGNER_KEY"


def test_signature_is_bound_to_every_field(bench, alice, bob):
    """A signature made for another purpose, identity, event, key or digest does not verify."""
    p, logs = m.policy(alice, bob), [alice.inception, bob.inception]
    good = m.signed(alice)
    signer, content, key = good["signers"][0], m.record_digest(good), alice.record_key
    rotated = m.record_digest(alice.rotation("bound"))
    messages = [
        m.message("manifest", signer, content), m.message("identity-event", signer, content),
        m.message("record", {**signer, "identity": bob.id}, content),
        m.message("record", {**signer, "event": rotated}, content),
        m.message("record", {**signer, "event": None}, content),
        m.message("record", {**signer, "key": bob.record_key.id}, content),
        m.message("record", signer, m.digest("record", b"{}")),
        m.message("record", signer, content) + b"\n",
        m.message("record", signer, content).replace(b"weave-record/2", b"weave-record/1"),
        content.encode(),
    ]
    for text in messages:
        value = changed(good, sigs=[{"key": key.id, "value": m.b64(key.sign(text))}])
        assert bench.error(value, p, logs) == "E_SIG_MLDSA"


def test_changed_content_breaks_the_signature(bench, alice):
    good, p = m.signed(alice), m.policy(alice)
    for members in ({"id": "other"}, {"body": {"x": 1}}, {"recorded_at": m.T1}, {"labels": {}}):
        assert bench.error(changed(good, **members), p, [alice.inception]) == "E_SIG_MLDSA"


def test_invalid_cosignature_wins_over_an_unverifiable_one(bench, alice, bob):
    good = m.signed(alice, cosigners=(bob,))
    index = next(i for i, s in enumerate(good["signers"]) if s["identity"] == alice.id)
    sigs = copy.deepcopy(good["sigs"])
    sigs[index]["value"] = m.b64(bytes(3373))
    report = bench.record(changed(good, sigs=sigs), m.policy(alice, bob), [alice.inception])
    entry = report["records"][0]
    assert entry["error"] == "E_SIG_MLDSA" and entry["authentication"] == "none"
    assert {s["state"] for s in entry["signatures"]} == {"invalid", "unverifiable"}


def test_every_cosigner_must_be_trusted(bench, alice, bob):
    record, logs = m.signed(alice, cosigners=(bob,)), [alice.inception, bob.inception]
    assert bench.error(record, m.policy(alice, bob), logs) is None
    assert bench.error(record, m.policy(alice), logs) == "E_IDENTITY_UNTRUSTED"
    assert bench.error(record, m.policy(alice, bob), logs[:1]) == "E_KEY_UNKNOWN"


# -- R9 ---------------------------------------------------------------------


def test_classes(bench, alice):
    org, device = m.person("org", "organization"), m.person("device", "device")
    p = m.policy(alice, org, device)
    logs = [x.inception for x in (alice, org, device)]
    assert bench.error(m.signed(org, cosigners=(alice,)), p, logs) is None
    assert bench.error(m.signed(device), p, logs) is None
    assert bench.error(m.signed(device, cosigners=(alice,)), p, logs) == "E_ACTOR_CLASS"
    assert bench.error(m.signed(alice, cosigners=(device,)), p, logs) == "E_ACTOR_CLASS"
    lying = m.signed(device, actor={"type": "human", "identity": device.id})
    assert bench.error(lying, p, logs) == "E_ACTOR_CLASS"


def test_no_human_signature_notice(bench, alice):
    org = m.person("org", "organization")
    p, logs = m.policy(alice, org), [alice.inception, org.inception]
    assert "N_NO_HUMAN_SIGNATURE" in bench.record(m.signed(org), p, logs)["records"][0]["notices"]
    with_human = bench.record(m.signed(org, cosigners=(alice,)), p, logs)["records"][0]
    assert "N_NO_HUMAN_SIGNATURE" not in with_human["notices"]


# -- R12: refs and labels ---------------------------------------------------


def _states(bench, record, p, context):
    return [r["state"] for r in bench.record(record, p, context)["records"][0]["refs"]]


def test_reference_states(bench, alice):
    p, log = m.policy(alice), alice.inception
    found = m.signed(alice, id="found")
    broken = m.unsigned(alice, id="broken")  # a record without authentication
    absent = m.signed(alice, id="absent")
    moved = m.signed(alice, id="found", body={"new": 1})
    refs = [_ref(t) for t in (V1_REF, *map(m.reference, (found, broken, absent, moved)))]
    record = m.signed(alice, refs=refs)
    assert _states(bench, record, p, [log, found, broken]) == [
        "v1", "found", "unverifiable", "missing", "unverifiable",
    ]


def test_reference_to_an_erased_record(bench, alice):
    p, original = m.policy(alice), m.signed(alice, id="gone")
    attestation = m.erasure(alice, original)
    hole = m.placeholder(original, attestation)
    record = m.signed(alice, refs=[_ref(m.reference(original))])
    context = [alice.inception, attestation, hole]
    assert _states(bench, record, p, context) == ["erased"]
    assert _states(bench, record, p, [alice.inception, hole]) == ["unverifiable"]


@pytest.mark.parametrize("change", [{"id": "x"}, {"kind": "a.b"}, {"origin": V2_REF["origin"]}])
def test_reference_that_contradicts_its_target(bench, alice, change):
    target = m.signed(alice, id="target")
    record = m.signed(alice, refs=[_ref(m.reference(target, **change))])
    p, context = m.policy(alice), [alice.inception, target]
    assert bench.error(record, p, context) == "E_DEP_MISMATCH"
    assert bench.error(record, p, context[:1]) is None


def test_label_propagation(bench, alice):
    p, salt = m.policy(alice), m.b64(bytes(32))
    source = m.signed(alice, id="source", labels={"sensitivity": "personal"}, salt=salt)
    context = [alice.inception, source]

    def derived(rel="derived_from", **members):
        return m.signed(alice, refs=[_ref(m.reference(source), rel)], **members)

    for rel in ("derived_from", "reshaped_from", "migrated_from", "correction_of"):
        assert bench.error(derived(rel), p, context) == "E_LABEL_DOWNGRADE"
    low = derived(labels={"sensitivity": "internal"})
    assert bench.error(low, p, context) == "E_LABEL_DOWNGRADE"
    same = derived(labels={"sensitivity": "personal"}, salt=salt)
    assert bench.error(same, p, context) is None
    # The verdict of the source does not matter; its absence is only a notice.
    unauthenticated = m.unsigned(alice, id="s", labels={"sensitivity": "personal"}, salt=salt)
    record = m.signed(alice, refs=[_ref(m.reference(unauthenticated))])
    assert bench.error(record, p, [alice.inception, unauthenticated]) == "E_LABEL_DOWNGRADE"
    report = bench.record(derived(), p, context[:1])
    assert report["records"][0]["notices"] == ["N_KIND_OPAQUE", "N_LABEL_UNCHECKED"]
    assert "L_LABEL_UNCHECKED" in report["limitations"]
