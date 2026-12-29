# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""weave-record/2: receipts, evidence bounds, renewal and carried evidence (§9, §6.3)."""

from __future__ import annotations

import hashlib

import pytest

import v2_material as m
from v2_harness import Bench, entry

JAN, FEB, MAR, APR = ("2026%02d01000000Z" % month for month in (1, 2, 3, 4))
FEB_BOUND = "2026-02-01T00:00:00.001Z"


@pytest.fixture
def bench(tmp_path):
    return Bench(tmp_path)


@pytest.fixture(scope="module")
def alice():
    return m.person("alice")


def trust(alice, *authorities, **options):
    cutoffs = {t.fingerprint: None for t in authorities}
    cutoffs.update(options.pop("cutoffs", {}))
    return m.policy(alice, tsa=cutoffs, **options)


def boxed(alice, *records, **options):
    return m.Box(alice, [alice.inception, m.signed(alice), *records], **options)


def states(report):
    return [r["state"] for r in report["container"]["receipts"]]


def errors(report):
    return report["container"]["errors"]


# -- T1-T9 ------------------------------------------------------------------

ROWS = {
    "ml-dsa-65": "lattice", "slh-dsa-sha2-192s": "hash-based", "rsa-pkcs1-sha256": "classical", "rsa-pkcs1-sha384": "classical",
    "ecdsa-p256-sha256": "classical", "ecdsa-p384-sha384": "classical",
}


@pytest.mark.parametrize("algorithm", ROWS)
def test_receipt_algorithms(bench, alice, algorithm):
    tsa = m.tsa("row", algorithm)
    report = bench.box(boxed(alice).stamp(tsa, FEB), trust(alice, tsa))
    receipt = report["container"]["receipts"][0]
    assert report["verdict"] == "valid" and errors(report) == []
    assert receipt == {
        "algorithm": algorithm, "gen_time": "2026-02-01T00:00:00.000Z", "hash": "sha384", "index": 1,
        "quantum": ROWS[algorithm], "set": 0, "state": "good",
    }
    assert report["container"]["evidence"] == {"bound": FEB_BOUND, "quantum": ROWS[algorithm]}
    assert ("L_TS_CLASSICAL" in report["limitations"]) == (ROWS[algorithm] == "classical")


NULL_PARAMETERS = m.seq(m.oid("2.16.840.1.101.3.4.3.18"), m.NULL)
RECEIPT_CASES = {
    "status": ({"status": 2}, "E_TS_SCHEMA"),
    "ml-dsa parameters": ({"signature_algorithm": NULL_PARAMETERS}, "E_TS_SCHEMA"),
    "ml-dsa digest parameters": ({"digest_parameters": m.NULL}, "E_TS_SCHEMA"),
    "imprint algorithm": ({"imprint_name": "sha256"}, "E_TS_IMPRINT"),
    "imprint": ({"imprint": bytes(48)}, "E_TS_IMPRINT"),
    "certificate": ({"with_certificate": False}, "E_TS_CMS"),
    "digest algorithm": ({"digest_name": "sha256"}, "E_TS_ALGORITHM"),
    "ess value": ({"ess_of": b"another certificate"}, "E_TS_CMS"),
    "signature": ({"break_signature": True}, "E_TS_CMS"),
    "accuracy zero": ({"accuracy": m.seq(m.tlv(0x80, b"\0"))}, "E_TS_SCHEMA"),
    "accuracy 1000": ({"accuracy": m.seq(m.tlv(0x81, b"\x03\xe8"))}, "E_TS_SCHEMA"),
    "accuracy negative": ({"accuracy": m.seq(m.tlv(2, b"\xff"))}, "E_TS_SCHEMA"),
    "no content type": ({"omit": 0}, "E_TS_CMS"),
    "no message digest": ({"omit": 1}, "E_TS_CMS"),
    "no signing certificate": ({"omit": 2}, "E_TS_CMS"),
    "signature octets": ({"signature": bytes(3309)}, "E_TS_CMS"),
    "signature length": ({"signature": bytes(3308)}, "E_TS_CMS"),
}


@pytest.mark.parametrize("name", RECEIPT_CASES)
def test_receipt_defects(bench, alice, name):
    options, code = RECEIPT_CASES[name]
    tsa = m.tsa()
    report = bench.box(boxed(alice).stamp(tsa, FEB, **options), trust(alice, tsa))
    receipt = report["container"]["receipts"][0]
    assert errors(report) == [code] and report["verdict"] == "invalid"
    assert receipt["state"] == "invalid" and receipt["algorithm"] is receipt["gen_time"] is None
    assert report["container"]["evidence"] is None and report["container"]["authenticated"]


def test_missing_signed_attributes(bench, alice):
    tsa = m.tsa()
    report = bench.box(boxed(alice).stamp(tsa, FEB, attributes=False), trust(alice, tsa))
    assert errors(report)[0] in ("E_TS_CMS", "E_TS_SCHEMA") and states(report) == ["invalid"]


@pytest.mark.parametrize("hash_name", ["sha256", "sha384", "sha512"])
def test_certificate_hash_algorithms(bench, alice, hash_name):
    tsa = m.tsa()
    report = bench.box(boxed(alice).stamp(tsa, FEB, ess_hash=hash_name), trust(alice, tsa))
    assert states(report) == ["good"]


@pytest.mark.parametrize("at", ["20261301000000Z", "20260229000000Z", "20260201000060Z"])
def test_gen_time_that_does_not_exist(bench, alice, at):
    tsa = m.tsa()
    report = bench.box(boxed(alice).stamp(tsa, at), trust(alice, tsa))
    assert errors(report) == ["E_TS_SCHEMA"]


def test_signer_certificate(bench, alice):
    code_signing = m.Tsa("eku", usage="1.3.6.1.5.5.7.3.3")
    short = m.Tsa("short", validity=("20200101000000Z", "20260131000000Z"))
    for tsa in (code_signing, short):
        report = bench.box(boxed(alice).stamp(tsa, FEB), trust(alice, tsa))
        assert errors(report) == ["E_TS_CERT"]
    assert errors(bench.box(boxed(alice).stamp(short, JAN), trust(alice, short))) == []


def test_signer_keys_outside_the_table(bench, alice):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

    def spki(key):
        return key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    hash_based = m.Tsa.ROWS["slh-dsa-sha2-192s"][1]
    short = m.seq(m.Tsa.ROWS["ml-dsa-65"][1], m.tlv(3, b"\0" + bytes(1951)))
    unused = m.seq(m.Tsa.ROWS["ml-dsa-65"][1], m.tlv(3, b"\1" + bytes(1952)))
    for number, value in enumerate((
        spki(rsa.generate_private_key(65537, 1024)), spki(rsa.generate_private_key(3, 2048)),
        spki(ec.generate_private_key(ec.SECP521R1())), spki(ed25519.Ed25519PrivateKey.generate()),
        short, unused,
        m.seq(hash_based, m.tlv(3, b"\0" + bytes(47))), m.seq(hash_based, m.tlv(3, b"\0" + bytes(49))),
        m.seq(hash_based, m.tlv(3, b"\1" + bytes(48))),
        m.seq(m.seq(m.oid("2.16.840.1.101.3.4.3.22"), m.NULL), m.tlv(3, b"\0" + bytes(48))),
    )):
        # The signature algorithm belongs to the key, so that only the key is wrong.
        algorithm = "slh-dsa-sha2-192s" if m.oid("2.16.840.1.101.3.4.3.22") in value else "ml-dsa-65"
        tsa = m.Tsa("key%d" % number, algorithm, spki=value)
        report = bench.box(boxed(alice).stamp(tsa, FEB), trust(alice, tsa))
        assert errors(report) == ["E_TS_ALGORITHM"], number


def test_truncated_and_random_receipts(bench, alice):
    tsa, box = m.tsa(), boxed(alice)
    good = tsa.receipt(box.imprint(), FEB)
    step = max(1, len(good) // 25)
    for data in (b"", b"0", b"\x30\x80\0\0", b"\x30" * 2000, *(good[:n] for n in range(1, len(good), step))):
        report = bench.box(boxed(alice).add_receipt(data), trust(alice, tsa))
        assert errors(report) == ["E_TS_SCHEMA"] and states(report) == ["invalid"]


def test_receipt_files(bench, alice):
    tsa = m.tsa()
    box = boxed(alice).stamp(tsa, FEB).stamp(tsa, MAR)
    del box.files["signatures/timestamp-1.tsr"]
    report = bench.box(box, trust(alice, tsa))
    assert errors(report) == ["E_TS_FILE"] and states(report) == ["invalid", "invalid"]
    box = boxed(alice).stamp(tsa, FEB)
    box.files["signatures/timestamp-2.tsr"] = b"x"
    assert errors(bench.box(box, trust(alice, tsa))) == ["E_TS_FILE"]
    box = boxed(alice).stamp(tsa, FEB)
    box.files["signatures/timestamp-1.tsr"] += b"\0"
    assert errors(bench.box(box, trust(alice, tsa))) == ["E_TS_FILE"]
    box = boxed(alice).add_receipt(bytes(1_048_577))
    assert errors(bench.box(box, trust(alice, tsa))) == ["E_TS_FILE"]


def test_receipt_covers_signatures(bench, alice):
    """"Stamp now, forge later" (§13.2): other signature octets break the imprint."""
    tsa, box = m.tsa(), boxed(alice)
    imprint = box.imprint()
    box.signatures = [{**box.signatures[0], "value": m.b64(bytes(3373))}]
    box.write_attestation()
    box.stamp(tsa, FEB, imprint=imprint)
    assert "E_TS_IMPRINT" in errors(bench.box(box, trust(alice, tsa)))


# -- upper bound, unusable and stale receipts (§9.5) ------------------------


@pytest.mark.parametrize(
    "at, accuracy, bound",
    [
        ("20260201000000.1239Z", b"", "2026-02-01T00:00:00.124Z"),
        (FEB, m.seq(m.integer(2)), "2026-02-01T00:00:02.001Z"),
        (FEB, m.seq(m.tlv(0x80, b"\5")), "2026-02-01T00:00:00.006Z"),
        (FEB, m.seq(m.tlv(0x81, b"\1")), "2026-02-01T00:00:00.002Z"),
        (FEB, m.seq(m.integer(86400)), "2026-02-02T00:00:00.001Z"),
    ],
)
def test_upper_bound(bench, alice, at, accuracy, bound):
    tsa = m.tsa()
    report = bench.box(boxed(alice).stamp(tsa, at, accuracy=accuracy), trust(alice, tsa))
    assert report["container"]["evidence"]["bound"] == bound


def test_unusable_receipts(bench, alice):
    tsa = m.tsa()
    too_wide = boxed(alice).stamp(tsa, FEB, accuracy=m.seq(m.integer(86400), m.tlv(0x81, b"\1")))
    absurd = boxed(alice).stamp(tsa, FEB, accuracy=m.seq(m.integer(2**4000)))
    for box, p in (
        (boxed(alice).stamp(tsa, FEB), trust(alice)), (too_wide, trust(alice, tsa)),
        (absurd, trust(alice, tsa)),
    ):
        report = bench.box(box, p)
        assert states(report) == ["unusable"] and report["verdict"] == "valid"
        assert report["container"]["evidence"] is None
        assert "L_TS_NO_EVIDENCE" in report["limitations"]


def test_stale_evaluation_time(bench, alice):
    tsa = m.tsa()
    box = boxed(alice).stamp(tsa, "20270101000000Z")
    report = bench.box(box, trust(alice, tsa))
    assert errors(report) == ["E_TIME_STALE"] and report["verdict"] == "unverifiable"
    assert errors(bench.box(box, trust(alice))) == []  # an untrusted receipt says nothing
    exact = trust(alice, tsa, now="2027-01-01T00:00:00.000Z")
    assert errors(bench.box(box, exact)) == []


def test_time_claim_notice(bench, alice):
    tsa, late = m.tsa(), m.signed(alice, id="late", recorded_at=m.LATER)
    report = bench.box(boxed(alice, late).stamp(tsa, FEB), trust(alice, tsa))
    assert "N_TIME_CLAIM" in entry(report, late)["notices"] and report["verdict"] == "valid"
    assert "N_TIME_CLAIM" not in entry(report, m.signed(alice))["notices"]


# -- cutoffs with and without evidence --------------------------------------


def test_evidence_rescues_signatures_before_a_cutoff(bench, alice):
    tsa, record = m.tsa(), m.signed(alice)
    before, after = boxed(alice).stamp(tsa, FEB), boxed(alice).stamp(tsa, APR)
    p = trust(alice, tsa, composite=("deprecated", m.T3))
    report = bench.box(before, p)
    assert report["verdict"] == "valid"
    assert "N_SUITE_DEPRECATED" in entry(report, record)["notices"]
    for box in (after, boxed(alice)):
        report = bench.box(box, p)
        assert errors(report) == ["E_SUITE_CUTOFF"]
        assert entry(report, record)["error"] == "E_SUITE_CUTOFF"
    prohibited = trust(alice, tsa, composite=("prohibited", None))
    assert errors(bench.box(before, prohibited)) == ["E_SUITE_PROHIBITED"]
    # The bound is exclusive: U <= C is enough.
    exact = trust(alice, tsa, composite=("deprecated", FEB_BOUND))
    assert bench.box(before, exact)["verdict"] == "valid"
    short = trust(alice, tsa, composite=("deprecated", "2026-02-01T00:00:00.000Z"))
    assert bench.box(before, short)["verdict"] == "unverifiable"


def test_evidence_rescues_a_compromised_key(bench, alice):
    tsa, record = m.tsa(), m.signed(alice)
    cut = alice.rotation("ev", cutoffs=[
        {"at": m.T3, "key": alice.record_key.id, "reason": "compromised"}
    ])
    good = bench.box(boxed(alice).stamp(tsa, FEB), trust(alice, tsa), [cut])
    assert entry(good, record)["verdict"] == "valid"
    signature = entry(good, record)["signatures"][0]
    assert (signature["cutoff"], signature["key_state"]) == (m.T3, "retired")
    # A backdated record made later with the stolen key.
    forged = m.signed(alice, id="forged", recorded_at=m.T1)
    late = bench.box(boxed(alice, forged).stamp(tsa, APR), trust(alice, tsa), [cut])
    assert entry(late, forged)["error"] == "E_KEY_CUTOFF"


def test_evidence_for_expired_and_revoked_grants(bench, alice):
    tsa, agent = m.tsa(), m.person("agent", "agent")
    for options, code in (({"valid_until": m.T3}, "E_GRANT_EXPIRED"), ({}, "E_GRANT_REVOKED")):
        grant = m.grant(alice, agent, **options)
        record = m.signed(agent, actor=m.agent_actor(agent, grant, alice))
        contents = [alice.inception, agent.inception, grant, record]
        context = [] if options else [m.revoke_grant(alice, grant)]
        for at, error in ((FEB, None), (APR, code)):
            box = m.Box(alice, contents).stamp(tsa, at)
            report = bench.box(box, trust(alice, tsa), context)
            assert entry(report, record)["error"] == error


def test_timestamped_revocation_survives_a_later_compromise(bench, alice):
    tsa, agent = m.tsa(), m.person("agent", "agent")
    owner = m.person("owner")
    old_grant = m.grant(owner, agent)
    revocation = m.revoke_grant(owner, old_grant)
    record = m.signed(agent, actor=m.agent_actor(agent, old_grant, owner))
    cut = owner.rotation("evcut", cutoffs=[
        {"at": m.T3, "key": owner.record_key.id, "reason": "compromised"}
    ])
    # Grant and revocation have evidence from before the cutoff; the record is new.
    first = m.Box(alice, [owner.inception, agent.inception, old_grant, revocation]).stamp(tsa, FEB)
    contents = [alice.inception, owner.inception, agent.inception, old_grant, revocation, record]
    p = m.policy(alice, owner, tsa={tsa.fingerprint: None})
    kept = m.Box(alice, contents, raw=first.as_evidence(1))
    report = bench.box(kept, p, [cut])
    assert entry(report, record)["error"] == "E_GRANT_REVOKED"
    assert entry(report, revocation)["error"] is None


def test_consent_revocation_with_evidence(bench, alice):
    tsa, consent = m.tsa(), m.consent(alice)
    record = m.signed(alice, labels={"consent": m.reference(consent)})
    withdrawn = m.revoke_consent(alice, consent)
    for at, error in ((FEB, None), (APR, "E_CONSENT_REVOKED")):
        box = m.Box(alice, [alice.inception, consent, record]).stamp(tsa, at)
        report = bench.box(box, trust(alice, tsa), [withdrawn])
        assert entry(report, record)["error"] == error


def test_evidence_covers_only_listed_files(bench, alice):
    """The receipt of a container says nothing about a record of the context."""
    tsa, outside = m.tsa(), m.signed(alice, id="outside")
    citing = m.signed(alice, refs=[{"rel": "derived_from", "ref": m.reference(outside)}])
    box = m.Box(alice, [alice.inception, citing]).stamp(tsa, FEB)
    report = bench.box(box, trust(alice, tsa, composite=("deprecated", m.T3)), [outside])
    assert entry(report, citing)["verdict"] == "valid"
    assert entry(report, citing)["refs"][0]["state"] == "unverifiable"


def test_unsettled_rotation_with_evidence(bench, alice):
    tsa, rotation = m.tsa(), alice.rotation("evrot")
    p = trust(alice, tsa, composite=("deprecated", m.T3))
    box = m.Box(alice, [alice.inception, rotation, m.signed(alice)])
    assert "E_IDENTITY_POLICY" in errors(bench.box(box, p))
    assert bench.box(box.stamp(tsa, FEB), p)["verdict"] == "valid"


# -- renewal ----------------------------------------------------------------


def test_renewal_of_receipts(bench, alice):
    first, second = m.tsa("first", "rsa-pkcs1-sha256"), m.tsa("second")
    box = boxed(alice).stamp(first, FEB)
    p = trust(alice, first, second, cutoffs={first.fingerprint: m.T3})
    assert states(bench.box(box, p)) == ["expired"]
    assert "L_TS_NO_EVIDENCE" in bench.box(box, p)["limitations"]
    renewed = boxed(alice).stamp(first, FEB).stamp(second, "20260215000000Z")
    report = bench.box(renewed, p)
    assert states(report) == ["good", "good"]
    assert report["container"]["evidence"] == {"bound": FEB_BOUND, "quantum": "classical"}
    late = boxed(alice).stamp(first, FEB).stamp(second, APR)
    report = bench.box(late, p)
    assert states(report) == ["expired", "good"]
    assert report["container"]["evidence"]["bound"] == "2026-04-01T00:00:00.001Z"


def test_classical_renewal_of_a_lattice_receipt_is_classical(bench, alice):
    lattice, other = m.tsa("lattice"), m.tsa("lattice2")
    classical = m.tsa("classical", "ecdsa-p256-sha256")
    cutoffs = {lattice.fingerprint: m.T3}
    for renewer, quantum in ((classical, "classical"), (other, "lattice")):
        box = boxed(alice).stamp(lattice, FEB).stamp(renewer, "20260215000000Z")
        report = bench.box(box, trust(alice, lattice, renewer, cutoffs=cutoffs))
        assert states(report) == ["good", "good"]
        assert report["container"]["evidence"] == {"bound": FEB_BOUND, "quantum": quantum}


def test_evidence_status_is_the_weakest_step_of_the_strongest_renewal(bench, alice):
    hashed, lattice = "slh-dsa-sha2-192s", "ml-dsa-65"
    curve = "ecdsa-p256-sha256"
    for first, renewals, status in (
        (hashed, [hashed], "hash-based"), (hashed, [lattice], "lattice"), (hashed, [curve], "classical"),
        (hashed, [curve, lattice], "lattice"), (hashed, [lattice, hashed, curve], "hash-based"),
        (lattice, [hashed], "lattice"), (curve, [hashed], "classical"),
    ):
        own = m.tsa("status", first)
        others = [m.tsa("renewer", algorithm) for algorithm in renewals]
        box = boxed(alice).stamp(own, FEB)
        for other in others:
            box.stamp(other, "20260215000000Z")
        report = bench.box(box, trust(alice, own, *others, cutoffs={own.fingerprint: m.T3}))
        assert set(states(report)) == {"good"}
        assert report["container"]["evidence"] == {"bound": FEB_BOUND, "quantum": status}, (first, renewals)


def test_slh_dsa_receipt_is_not_a_record_signature(bench, alice):
    """The context of record signatures (§3.4) is refused in a receipt."""
    from Crypto.Signature import slhdsa

    tsa = m.Tsa("context", "slh-dsa-sha2-192s")
    tsa._sign = lambda data, _digest: slhdsa.new(tsa._key, context=b"weave-record/2").sign(data)
    report = bench.box(boxed(alice).stamp(tsa, FEB), trust(alice, tsa))
    assert errors(report) == ["E_TS_CMS"]


def test_a_changed_earlier_receipt_breaks_the_renewal(bench, alice):
    tsa, box = m.tsa(), boxed(alice).stamp(m.tsa(), FEB)
    imprint = box.imprint()
    other = boxed(alice).stamp(tsa, JAN).stamp(tsa, MAR, imprint=imprint)
    report = bench.box(other, trust(alice, tsa))
    assert errors(report) == ["E_TS_IMPRINT"] and states(report) == ["good", "invalid"]


def test_hash_renewal_and_digest_cutoff(bench, alice):
    tsa, blob = m.tsa(), b"blob"
    plain = boxed(alice, blobs=(blob,)).stamp(tsa, FEB)
    p = trust(alice, tsa, digest_cutoff=m.T3)
    report = bench.box(plain, p)
    assert errors(report) == ["E_DIGEST_CUTOFF"] and states(report) == ["expired"]
    renewed = boxed(alice, blobs=(blob,)).stamp(tsa, FEB).stamp(tsa, "20260215000000Z", "sha512")
    report = bench.box(renewed, p)
    assert report["verdict"] == "valid" and states(report) == ["good", "good"]
    assert report["container"]["evidence"]["bound"] == FEB_BOUND
    late = boxed(alice, blobs=(blob,)).stamp(tsa, FEB).stamp(tsa, APR, "sha512")
    assert errors(bench.box(late, p)) == ["E_DIGEST_CUTOFF"]
    assert errors(bench.box(plain, trust(alice, tsa, digest_cutoff=m.LATER))) == []


def test_sha512_receipt_covers_every_file(bench, alice):
    tsa, first = m.tsa(), boxed(alice).stamp(m.tsa(), JAN)
    box = boxed(alice, raw=first.as_evidence(1), previous=("weave-record/2", first.files["manifest.json"]))
    box.stamp(tsa, FEB, "sha512")
    assert errors(bench.box(box, trust(alice, tsa))) == []
    changed = dict(first.as_evidence(1))
    del changed["evidence/1/timestamp-1.tsr"]
    for name in changed:
        del box.files[name]
    del box.files["evidence/1/timestamp-1.tsr"]
    assert errors(bench.box(box, trust(alice, tsa))) == ["E_TS_IMPRINT"]


# -- carried evidence (§9.3) ------------------------------------------------


def test_carried_evidence(bench, alice):
    tsa, record = m.tsa(), m.signed(alice)
    first = boxed(alice).stamp(tsa, FEB)
    fresh = m.signed(alice, id="fresh")
    box = boxed(alice, fresh, raw=first.as_evidence(1)).stamp(tsa, APR)
    report = bench.box(box, trust(alice, tsa))
    assert report["verdict"] == "valid"
    assert [(r["set"], r["index"]) for r in report["container"]["receipts"]] == [(0, 1), (1, 1)]
    assert entry(report, record)["evidence"]["bound"] == FEB_BOUND
    assert entry(report, fresh)["evidence"]["bound"] == "2026-04-01T00:00:00.001Z"
    # Carried evidence gives nothing to the manifest signatures of this container.
    assert report["container"]["evidence"]["bound"] == "2026-04-01T00:00:00.001Z"
    p = trust(alice, tsa, composite=("deprecated", m.T3))
    report = bench.box(box, p)
    assert entry(report, record)["verdict"] == "valid" and errors(report) == ["E_SUITE_CUTOFF"]
    assert entry(report, fresh)["error"] == "E_SUITE_CUTOFF"


def test_carried_evidence_never_authenticates(bench, alice):
    mallory, tsa = m.person("mallory"), m.tsa()
    unsigned = m.unsigned(alice, id="plain")
    first = m.Box(alice, [alice.inception, unsigned]).stamp(tsa, FEB)
    box = m.Box(mallory, [mallory.inception, alice.inception, unsigned], raw=first.as_evidence(1))
    report = bench.box(box, trust(alice, tsa))
    assert errors(report) == ["E_IDENTITY_UNTRUSTED"]
    judged = entry(report, unsigned)
    assert judged["error"] == "E_SIG_ABSENT" and judged["authentication"] == "none"
    assert judged["evidence"]["bound"] == FEB_BOUND


def test_carried_set_is_renewed_by_the_own_sha512_receipt(bench, alice):
    old, new = m.tsa("old", "rsa-pkcs1-sha256"), m.tsa("new")
    first = boxed(alice).stamp(old, JAN)
    p = trust(alice, old, new, cutoffs={old.fingerprint: m.T3})
    record = m.signed(alice)
    for name, state in (("sha384", "expired"), ("sha512", "good")):
        box = boxed(alice, raw=first.as_evidence(1)).stamp(new, FEB, name)
        report = bench.box(box, p)
        assert states(report) == ["good", state], name
    assert entry(report, record)["evidence"] == {
        "bound": "2026-01-01T00:00:00.001Z", "quantum": "classical"
    }
    # Or by a further receipt in the carried set itself.
    first.stamp(new, FEB)
    report = bench.box(boxed(alice, raw=first.as_evidence(1)), p)
    assert states(report) == ["good", "good"]


def _carried(alice, **changes):
    first = boxed(alice).stamp(m.tsa(), FEB)
    return {**first.as_evidence(1), **changes}


def test_malformed_sets_are_left_out(bench, alice):
    tsa, p = m.tsa(), trust(alice, m.tsa())
    good = _carried(alice)
    manifest, sig, receipt = (
        "evidence/1/" + name for name in ("manifest.json", "manifest.sig.json", "timestamp-1.tsr")
    )
    cases = [
        {k: v for k, v in good.items() if k != manifest}, {k: v for k, v in good.items() if k != sig},
        {receipt: good[receipt]}, {**good, manifest: b"{}"}, {**good, sig: b"{ }"},
        {**good, manifest: good[manifest].replace(b"2026", b"2025", 1)},
        {**good, sig: b"x" * 1_048_577},
        {k.replace("/1/", "/2/"): v for k, v in good.items()},
        {**good, **{k.replace("/1/", "/3/"): v for k, v in good.items()}},
        {k.replace("/1/", "/%d/" % n): v for k, v in good.items() for n in range(1, 66)},
        {**good, "evidence/%s/manifest.json" % ("9" * 60): b"{}"},
    ]
    for files in cases:
        report = bench.box(boxed(alice, raw=files), p)
        assert errors(report) == ["E_EVIDENCE_SET"] and states(report) == []
    # A set with a sha512 receipt is refused; only this set is left out.
    first = boxed(alice).stamp(tsa, FEB, "sha512")
    files = {**good, **{k.replace("/1/", "/2/"): v for k, v in first.as_evidence(1).items()}}
    report = bench.box(boxed(alice, raw=files), p)
    assert errors(report) == ["E_EVIDENCE_SET"] and states(report) == ["good"]


def test_receipt_files_of_a_carried_set(bench, alice):
    p, receipt = trust(alice, m.tsa()), "evidence/1/timestamp-1.tsr"
    files = _carried(alice)
    del files[receipt]
    report = bench.box(boxed(alice, raw=files), p)
    assert errors(report) == ["E_TS_FILE"] and states(report) == ["invalid"]
    report = bench.box(boxed(alice, raw=_carried(alice, **{"evidence/1/timestamp-2.tsr": b"x"})), p)
    assert errors(report) == ["E_TS_FILE"]


def test_evidence_digest_identifies_the_signatures(bench, alice):
    box = boxed(alice)
    before = bench.box(box, m.policy(alice))["container"]["evidence_digest"]
    value = {"files": None, "hash": "sha384", "receipts": [], "signatures": box.signatures,
             "manifest": hashlib.sha384(b"weave-record/2/file\n" + box.files["manifest.json"]).hexdigest()}
    assert before == m.digest("evidence", m.cj(value))
    after = bench.box(box.stamp(m.tsa(), FEB), m.policy(alice))["container"]["evidence_digest"]
    assert after == before


def test_gen_time_in_the_year_zero(bench, alice):
    tsa = m.tsa()
    report = bench.box(boxed(alice).stamp(tsa, "00000301000000Z"), trust(alice, tsa))
    assert errors(report) == ["E_TS_CERT"]


def test_malformed_classical_keys_and_signatures(bench, alice):
    rsa_key = m.seq(m.oid("1.2.840.113549.1.1.1"), m.NULL)
    p256 = m.seq(m.oid("1.2.840.10045.2.1"), m.oid("1.2.840.10045.3.1.7"))
    keys = {
        "rsa not DER": (rsa_key, b"\x30\x80"),
        "rsa one number": (rsa_key, m.seq(m.integer(1 << 2047))),
        "rsa empty": (rsa_key, b""),
        "rsa e = 3": (rsa_key, m.seq(m.integer((1 << 2047) + 1), m.integer(3))),
        "rsa even e": (rsa_key, m.seq(m.integer((1 << 2047) + 1), m.integer(65538))),
        "rsa e = 2^32 + 1": (rsa_key, m.seq(m.integer((1 << 2047) + 1), m.integer(2**32 + 1))),
        "rsa 8193 bits": (rsa_key, m.seq(m.integer((1 << 8192) + 1), m.integer(65537))),
        "rsa without parameters": (
            m.seq(m.oid("1.2.840.113549.1.1.1")),
            m.seq(m.integer((1 << 2047) + 1), m.integer(65537)),
        ),
        "point not on the curve": (p256, b"\4" + bytes(63) + b"\1"),
        "compressed point": (p256, b"\2" + bytes(32)),
        "point at infinity": (p256, b"\0"),
    }
    for number, (name, (algorithm, value)) in enumerate(keys.items()):
        tsa = m.Tsa("odd%d" % number, spki=m.seq(algorithm, m.tlv(3, b"\0" + value)))
        report = bench.box(boxed(alice).stamp(tsa, FEB), trust(alice, tsa))
        assert errors(report) == ["E_TS_ALGORITHM"], name
    tsa = m.tsa("row", "ecdsa-p256-sha256")
    zero = m.seq(m.integer(0), m.integer(0))
    for value in (b"x", bytes(64), zero, m.seq(m.integer(1), m.integer(1)) + b"\0"):
        report = bench.box(boxed(alice).stamp(tsa, FEB, signature=value), trust(alice, tsa))
        assert errors(report) == ["E_TS_CMS"]


def test_algorithm_of_another_row_is_refused(bench, alice):
    """The digest, the signature algorithm and the key must be one row (§9.4)."""
    rsa, curve = m.tsa("row", "rsa-pkcs1-sha256"), m.tsa("row", "ecdsa-p256-sha256")
    sha512_with_rsa = m.seq(m.oid("1.2.840.113549.1.1.13"), m.NULL)
    ecdsa_sha512 = m.seq(m.oid("1.2.840.10045.4.3.4"))
    pss = m.seq(m.oid("1.2.840.113549.1.1.10"))
    for tsa, options in (
        (rsa, {"signature_algorithm": sha512_with_rsa}), (rsa, {"signature_algorithm": pss}),
        (curve, {"signature_algorithm": ecdsa_sha512, "digest_name": "sha512"}),
        (curve, {"signature_algorithm": m.Tsa.ROWS["rsa-pkcs1-sha256"][1]}),
    ):
        report = bench.box(boxed(alice).stamp(tsa, FEB, **options), trust(alice, tsa))
        assert errors(report) == ["E_TS_ALGORITHM"]
