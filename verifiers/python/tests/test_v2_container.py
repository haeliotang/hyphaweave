# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""weave-record/2: containers as directory and zip, the gate G1-G8, seal (§8, §10, §11)."""

from __future__ import annotations

import hashlib
import json
import os
import struct
import zipfile

import pytest

import v2_material as m
from hyphaweave_verify.v2 import container as container_module
from hyphaweave_verify.v2 import records as records_module
from v2_harness import Bench, command, entry, validator


@pytest.fixture
def bench(tmp_path):
    return Bench(tmp_path)


@pytest.fixture(scope="module")
def alice():
    return m.person("alice")


def plain(alice, **options):
    """A container with the log of alice and one signed record."""
    return m.Box(alice, [alice.inception, m.signed(alice)], **options)


def errors(bench, box, alice, context=None):
    report = bench.box(box, m.policy(alice), context)
    return report["container"]["errors"]


def gate(bench, box, alice):
    """The one error of a container that fails the gate."""
    report = bench.box(box, m.policy(alice))
    found = report["container"]["errors"]
    assert len(found) == 1 and report["verdict"] == "invalid"
    assert report["records"] == report["identities"] == report["container"]["receipts"] == []
    assert not report["container"]["authenticated"]
    assert report["limitations"] == ["L_OFFLINE_CONTEXT"]
    return found[0]


# -- good containers --------------------------------------------------------


def test_good_container(bench, alice):
    unsigned = m.unsigned(alice, id="plain")
    box = m.Box(alice, [alice.inception, m.signed(alice), unsigned], blobs=(b"", b"data"))
    validator("manifest.json").validate(box.manifest)
    validator("attestation.json").validate(json.loads(box.files["signatures/manifest.sig.json"]))
    report = bench.box(box, m.policy(alice))
    assert report["verdict"] == "valid" and report["container"]["authenticated"]
    assert report["container"]["record_count"] == 3
    judged = entry(report, unsigned)
    assert judged["authentication"] == "container" and judged["quantum"] == "hybrid"
    assert judged["notices"] == ["N_CONTAINER_ONLY", "N_KIND_OPAQUE"]
    assert "L_CONTAINER_ONLY" in report["limitations"]
    assert [e["digest"] for e in report["records"]] == [
        e["digest"] for e in box.manifest["records"]
    ]


def test_report_is_deterministic_and_has_no_path(bench, alice):
    box, policy = plain(alice), bench.policy(m.policy(alice))
    outputs = set()
    for _ in range(3):
        path = box.write(bench.path("some-name"))
        outputs.add(command("container", str(path), "--policy", policy)[1])
    assert len(outputs) == 1 and b"some-name" not in outputs.pop()


def test_unauthenticated_container(bench, alice):
    unsigned = m.unsigned(alice, id="plain")
    box = m.Box(alice, [alice.inception, m.signed(alice), unsigned])
    box.signatures = [{**box.signatures[0], "value": m.b64(bytes(3373))}]
    box.write_attestation()
    report = bench.box(box, m.policy(alice))
    assert report["container"]["errors"] == ["E_SIG_MLDSA"]
    assert not report["container"]["authenticated"] and report["verdict"] == "invalid"
    assert entry(report, unsigned)["error"] == "E_SIG_ABSENT"
    assert entry(report, m.signed(alice))["verdict"] == "valid"


def test_unsigned_record_of_the_context_is_not_vouched_for(bench, alice):
    outside = m.unsigned(alice, id="outside")
    record = m.signed(alice, refs=[{"rel": "derived_from", "ref": m.reference(outside)}])
    box = m.Box(alice, [alice.inception, record])
    report = bench.box(box, m.policy(alice), [outside])
    assert entry(report, record)["refs"] == [{"rel": "derived_from", "state": "unverifiable"}]


# -- G1: layout -------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        "readme.txt", "MANIFEST.json", "records/x.json", "records/%s.json" % ("A" * 96),
        "records/%s.json.bak" % ("0" * 96), "blobs/sha256/" + "0" * 64, "readable/a.md",
        "signatures/timestamp-0.tsr", "signatures/timestamp-01.tsr", "signatures/tsa-cert-1.pem",
        "evidence/0/manifest.json", "evidence/01/manifest.json", "evidence/1/records.json",
        "previous/manifest.sig.json", "records/sub/%s.json" % ("0" * 96), "manifest.json\n",
    ],
)
def test_file_outside_the_layout(bench, alice, name):
    box = plain(alice)
    if name.lower() == "manifest.json":
        # A case-insensitive file system would merge the two names.
        del box.files["manifest.json"]
    box.files[name] = b"x"
    assert gate(bench, box, alice) == "E_CONTAINER_ENTRY"


def test_empty_directories_are_ignored(bench, alice):
    directory = plain(alice).write(bench.path("box"))
    (directory / "anything" / "deep").mkdir(parents=True)
    assert bench.run("container", directory, m.policy(alice))["verdict"] == "valid"
    archive = plain(alice).write_zip(bench.path("box.zip"), extra=(("anything/deep/", b""),))
    assert bench.run("container", archive, m.policy(alice))["verdict"] == "valid"


def test_links_and_special_files_in_a_directory(bench, alice):
    for make in (
        lambda d: (d / "signatures" / "timestamp-1.tsr").symlink_to(d / "manifest.json"),
        lambda d: (d / "records2").symlink_to(d / "records"),
        lambda d: os.mkfifo(d / "signatures" / "timestamp-1.tsr"),
        lambda d: (d / "signatures" / "timestamp-1.tsr").symlink_to(d / "none"),
    ):
        directory = plain(alice).write(bench.path("box"))
        make(directory)
        report = bench.run("container", directory, m.policy(alice))
        assert report["container"]["errors"] == ["E_CONTAINER_ENTRY"]


def test_directory_names_that_are_not_utf_8(bench, alice, monkeypatch):
    """Not every file system can store such a name, so the listing is replaced."""
    directory = plain(alice).write(bench.path("box"))
    walk = container_module._walk
    monkeypatch.setattr(container_module, "_walk", lambda root: [*walk(root), (b"\xff", True)])
    report = bench.run("container", directory, m.policy(alice))
    assert report["container"]["errors"] == ["E_CONTAINER_ENTRY"]


def test_zip_attacks(bench, alice):
    p, box = m.policy(alice), plain(alice)

    def error(path):
        report = bench.run("container", path, p)
        assert report["input"]["size"] == path.stat().st_size
        assert report["input"]["digest"] == "sha384:" + hashlib.sha384(path.read_bytes()).hexdigest()
        return report["container"]["errors"]

    good = box.write_zip(bench.path("good.zip")).read_bytes()
    for name in ("../evil", "/evil", "a/../b", "a\\b", "C:/x"):
        path = box.write_zip(bench.path("names.zip"), extra=((name, b"x"),))
        assert error(path) == ["E_CONTAINER_ENTRY"]
    with pytest.warns(UserWarning):
        path = box.write_zip(bench.path("twice.zip"), extra=(("manifest.json", b"{}"),))
    assert error(path) == ["E_CONTAINER_ENTRY"]
    path = bench.path("link.zip")
    box.write_zip(path)
    with zipfile.ZipFile(path, "a") as archive:
        info = zipfile.ZipInfo("signatures/timestamp-1.tsr")
        info.external_attr = 0o120777 << 16
        archive.writestr(info, "manifest.json")
    assert error(path) == ["E_CONTAINER_ENTRY"]
    for data in (b"", b"PK", good[:-5], good[: len(good) // 2], b"x" + good, good + b"x", b"\0" * 100):
        path = bench.path("broken.zip")
        path.write_bytes(data)
        assert error(path) == ["E_CONTAINER_ZIP"]
    # A member whose octets do not match its CRC.
    position = good.index(b"manifest.json") + 60
    path = bench.path("crc.zip")
    path.write_bytes(good[:position] + bytes([good[position] ^ 0xFF]) + good[position + 1 :])
    assert error(path) == ["E_CONTAINER_ZIP"]


def test_declared_sizes_are_tested_before_decompression(bench, alice):
    data = bytearray(plain(alice).write_zip(bench.path("a.zip")).read_bytes())
    at = data.rindex(b"PK\x01\x02")
    data[at + 24 : at + 28] = struct.pack("<I", 0x7FFFFFFF)
    path = bench.path("bomb.zip")
    path.write_bytes(bytes(data))
    report = bench.run("container", path, m.policy(alice))
    assert report["container"]["errors"][0] in ("E_CONTAINER_SIZE", "E_CONTAINER_ZIP")


def test_count_and_total_limits(bench, alice, monkeypatch):
    box = plain(alice)
    with monkeypatch.context() as patch:
        patch.setattr(container_module, "MAX_ENTRIES", len(box.files) - 1)
        assert gate(bench, box, alice) == "E_CONTAINER_SIZE"
        patch.setattr(container_module, "MAX_ENTRIES", len(box.files))
        assert errors(bench, box, alice) == []
    total = sum(len(data) for data in box.files.values())
    with monkeypatch.context() as patch:
        patch.setattr(container_module, "MAX_TOTAL_BYTES", total - 1)
        assert gate(bench, box, alice) == "E_CONTAINER_SIZE"
        patch.setattr(container_module, "MAX_TOTAL_BYTES", total)
        assert errors(bench, box, alice) == []
    monkeypatch.setattr(container_module, "MAX_ZIP_BYTES", 100)
    report = bench.run("container", box.write_zip(bench.path("big.zip")), m.policy(alice))
    assert report["container"]["errors"] == ["E_CONTAINER_SIZE"]
    assert report["input"] == {"digest": None, "size": None}


# -- G2, G3 -----------------------------------------------------------------


def _without(box, name):
    del box.files[name]
    return box


def _raw(box, name, data):
    box.files[name] = data
    return box


def test_manifest_file(bench, alice):
    assert gate(bench, _without(plain(alice), "manifest.json"), alice) == "E_MANIFEST_MISSING"
    good = plain(alice).files["manifest.json"]
    for data, code in (
        (b"{", "E_JSON_INVALID"), (b"[]", "E_JSON_INVALID"), (good + b" ", "E_JSON_NOT_CANONICAL"),
        (good.replace(b"{", b'{"blobs":[],', 1), "E_JSON_DUPLICATE_KEY"), (b"{}", "E_MANIFEST_FORMAT"),
        (good.replace(b"weave-record/2", b"weave-record/1"), "E_MANIFEST_FORMAT"),
    ):
        assert gate(bench, _raw(plain(alice), "manifest.json", data), alice) == code


def test_manifest_size_limit(bench, alice, monkeypatch):
    monkeypatch.setattr(container_module, "MAX_MANIFEST_BYTES", 1000)
    assert gate(bench, plain(alice), alice) == "E_JSON_SIZE"


def test_final_lf_of_the_manifest_is_not_part_of_its_digest(bench, alice):
    box = plain(alice)
    box.files["manifest.json"] += b"\n"
    assert errors(bench, box, alice) == []


def test_manifest_schema(bench, alice):
    bob = m.person("bob")
    first = plain(alice).manifest
    records, own = first["records"], alice.signer(alice.manifest_key)
    blob = {"digest": "sha384:" + "0" * 96, "size": 0}
    link = {"digest": "sha384:" + "0" * 96, "format": "weave-record/2"}
    cases = [
        ({"origin": {"project": "p"}}, "E_MANIFEST_SCHEMA"),
        ({"created_at": "now"}, "E_MANIFEST_SCHEMA"), ({"records": []}, "E_MANIFEST_SCHEMA"),
        ({"records": records[::-1]}, "E_MANIFEST_SCHEMA"),
        ({"records": [records[0], records[0]]}, "E_MANIFEST_SCHEMA"),
        ({"records": [{**records[0], "size": 1}]}, "E_MANIFEST_SCHEMA"),
        ({"records": [{**records[0], "kind": "x"}]}, "E_MANIFEST_SCHEMA"),
        ({"blobs": [{**blob, "size": 1073741825}]}, "E_MANIFEST_SCHEMA"),
        ({"blobs": [{**blob, "size": True}]}, "E_MANIFEST_SCHEMA"),
        ({"blobs": [blob, blob]}, "E_MANIFEST_SCHEMA"), ({"chain": []}, "E_MANIFEST_SCHEMA"),
        ({"previous_manifest": {**link, "format": "weave-record/1"}}, "E_MANIFEST_SCHEMA"),
        ({"previous_manifest": {**link, "format": "weave-record/3"}}, "E_MANIFEST_SCHEMA"),
        ({"signers": []}, "E_MANIFEST_SCHEMA"),
        ({"signers": [{**own, "event": None}]}, "E_MANIFEST_SCHEMA"),
        ({"signers": [own, own]}, "E_MANIFEST_SCHEMA"),
        ({"signers": [{**own, "key": "ed25519:" + "0" * 96}]}, "E_SUITE_UNKNOWN"),
        ({"signers": [bob.signer(bob.manifest_key)]}, "E_MANIFEST_SIGNER"),
    ]
    schema = validator("manifest.json")
    for members, code in cases:
        box = plain(alice)
        value = {**box.manifest, **members}
        box.files["manifest.json"] = m.cj(value)
        assert gate(bench, box, alice) == code, members
        if code == "E_MANIFEST_SCHEMA" and "records" not in members and "signers" not in members:
            assert not schema.is_valid(value) or members.get("blobs") == [blob, blob]


# -- G4 ---------------------------------------------------------------------

SIG = "signatures/manifest.sig.json"


def test_attestation_file(bench, alice):
    assert gate(bench, _without(plain(alice), SIG), alice) == "E_ATTESTATION_MISSING"
    assert gate(bench, _raw(plain(alice), SIG, b"{ }"), alice) == "E_JSON_NOT_CANONICAL"
    box = plain(alice)
    signature = box.signatures[0]
    stamp = {"digest": "sha384:" + "0" * 96, "hash": "sha384"}
    for members, code in (
        ({"format": "x"}, "E_ATTESTATION_SCHEMA"), ({"more": 1}, "E_ATTESTATION_SCHEMA"),
        ({"digest": None}, "E_ATTESTATION_SCHEMA"), ({"signatures": {}}, "E_ATTESTATION_SCHEMA"),
        ({"signatures": [{**signature, "suite": "x"}]}, "E_ATTESTATION_SCHEMA"),
        ({"timestamps": [{**stamp, "hash": "sha256"}]}, "E_ATTESTATION_SCHEMA"),
        ({"timestamps": [stamp] * 65}, "E_ATTESTATION_SCHEMA"),
        ({"digest": "sha384:" + "0" * 96, "signatures": []}, "E_MANIFEST_DIGEST"),
        ({"signatures": []}, "E_SIG_MISMATCH"), ({"signatures": [signature] * 2}, "E_SIG_MISMATCH"),
        ({"signatures": [{**signature, "key": "x"}]}, "E_SIG_MISMATCH"),
        ({"signatures": [{**signature, "value": signature["value"][:-1]}]}, "E_SIG_VALUE"),
    ):
        box.write_attestation(**members)
        assert gate(bench, box, alice) == code, members


def test_changed_manifest_does_not_match_its_attestation(bench, alice):
    box = plain(alice)
    box.files["manifest.json"] = m.cj({**box.manifest, "created_at": m.T3})
    assert gate(bench, box, alice) == "E_MANIFEST_DIGEST"


# -- G5, G6 -----------------------------------------------------------------


def test_record_files(bench, alice, monkeypatch):
    path = "records/%s.json" % m.record_digest(m.signed(alice))[7:]
    assert gate(bench, _without(plain(alice), path), alice) == "E_RECORD_MISSING"
    box = plain(alice)
    box.files[path] += b"\n"
    assert gate(bench, box, alice) == "E_RECORD_FILE"
    box = plain(alice)
    box.files["records/%s.json" % ("0" * 96)] = b"{}"
    assert gate(bench, box, alice) == "E_RECORD_EXTRA"
    monkeypatch.setattr(records_module, "MAX_RECORD_BYTES", 1000)
    assert gate(bench, plain(alice), alice) == "E_JSON_SIZE"


def test_blobs(bench, alice):
    path = "blobs/sha384/" + m.digest("blob", b"data")[7:]
    assert gate(bench, _without(plain(alice, blobs=(b"data",)), path), alice) == "E_BLOB"
    for data in (b"Data", b"data!", b"dat"):
        assert gate(bench, _raw(plain(alice, blobs=(b"data",)), path, data), alice) == "E_BLOB"
    assert gate(bench, _raw(plain(alice), path, b"data"), alice) == "E_BLOB"
    box = plain(alice, manifest_changes={"blobs": [{"digest": m.digest("blob", b"data"), "size": 5}]})
    box.files[path] = b"data"
    assert gate(bench, box, alice) == "E_BLOB"


# -- G7: the previous manifest ----------------------------------------------


def test_previous_manifest(bench, alice):
    bob = m.person("bob")
    first = plain(alice).files["manifest.json"]
    box = plain(alice, previous=("weave-record/2", first))
    report = bench.box(box, m.policy(alice))
    assert report["verdict"] == "valid" and report["container"]["notices"] == []
    assert report["container"]["previous_manifest"]["digest"] == m.manifest_digest(first)
    assert "L_PREVIOUS_UNVERIFIED" in report["limitations"]
    path = "previous/manifest.json"
    assert gate(bench, _without(box, path), alice) == "E_PREVIOUS_MISSING"
    assert gate(bench, _raw(plain(alice), path, first), alice) == "E_PREVIOUS_UNEXPECTED"
    foreign = m.Box(bob, [bob.inception]).files["manifest.json"]
    other_project = m.cj({**plain(alice).manifest, "origin": {"project": "x", "instance": alice.id}})
    for data in (foreign, other_project, b"[]", b"{ }", b"{}", b"\xff", first + b" "):
        box = plain(alice, previous=("weave-record/2", data))
        assert gate(bench, box, alice) == "E_PREVIOUS_LINK"
    box = plain(alice, previous=("weave-record/2", first))
    assert gate(bench, _raw(box, path, first.replace(b"2026", b"2025", 1)), alice) == "E_PREVIOUS_LINK"


def test_previous_v1_manifest(bench, alice):
    v1 = m.cj({"format": "weave-record/1", "origin": {"project": m.PROJECT, "instance": "ed25519:0"}})
    report = bench.box(plain(alice, previous=("weave-record/1", v1)), m.policy(alice))
    assert report["verdict"] == "valid" and report["container"]["notices"] == ["N_PREVIOUS_V1"]
    other = m.cj({"format": "weave-record/1", "origin": {"project": "x"}})
    assert gate(bench, plain(alice, previous=("weave-record/1", other)), alice) == "E_PREVIOUS_LINK"
    v2 = plain(alice).files["manifest.json"]
    assert gate(bench, plain(alice, previous=("weave-record/1", v2)), alice) == "E_PREVIOUS_LINK"


# -- G8 ---------------------------------------------------------------------


def test_work_limit(bench, alice, monkeypatch):
    box = plain(alice)
    box.stamp(m.tsa(), "20260301000000Z")
    # One manifest signer, three signers of the inception, one of the record; ten units for the receipt.
    monkeypatch.setattr(container_module, "MAX_WORK", 15)
    assert errors(bench, box, alice, [alice.inception]) == []  # an identical file counts once
    monkeypatch.setattr(container_module, "MAX_WORK", 14)
    report = bench.box(box, m.policy(alice))
    assert report["container"]["errors"] == ["E_WORK_LIMIT"]


# -- manifest signers (§8.6) ------------------------------------------------


def test_manifest_signer_rules(bench, alice):
    bob = m.person("bob")
    both = sorted(
        (alice.signer(alice.manifest_key), bob.signer(bob.manifest_key)), key=lambda s: s["key"]
    )
    box = m.Box(alice, [alice.inception, bob.inception], signers=both,
                keys=[alice.manifest_key, bob.manifest_key])
    assert bench.box(box, m.policy(alice, bob))["verdict"] == "valid"
    report = bench.box(box, m.policy(alice))
    assert report["container"]["errors"] == ["E_IDENTITY_UNTRUSTED"]
    assert not report["container"]["authenticated"]
    # A record key does not sign manifests.
    wrong = plain(alice, signers=[alice.signer()], keys=[alice.record_key])
    assert errors(bench, wrong, alice) == ["E_SIGNER_KEY"]
    missing = m.Box(alice, [m.signed(alice)])
    assert errors(bench, missing, alice) == ["E_KEY_UNKNOWN"]
    assert errors(bench, missing, alice, [alice.inception]) == []


def test_signature_for_another_purpose_or_manifest(bench, alice):
    box = plain(alice)
    signer, name = box.manifest["signers"][0], m.manifest_digest(box.files["manifest.json"])
    for text in (
        m.message("record", signer, name), m.message("manifest", signer, m.digest("manifest", b"{}")),
    ):
        box.signatures = [{"key": signer["key"], "value": m.b64(alice.manifest_key.sign(text))}]
        box.write_attestation()
        assert errors(bench, box, alice) == ["E_SIG_MLDSA"]


def test_manifest_key_state(bench, alice):
    rotation = alice.rotation("mk", replace=("manifest",))
    report = bench.box(plain(alice), m.policy(alice), [rotation])
    assert report["container"]["notices"] == ["N_KEY_RETIRED"] and report["verdict"] == "valid"
    assert "L_RETIRED_KEY" in report["limitations"]
    cut = alice.rotation("mk2", replace=("manifest",), cutoffs=[
        {"at": m.T1, "key": alice.manifest_key.id, "reason": "compromised"}
    ])
    assert errors(bench, plain(alice), alice, [cut]) == ["E_KEY_CUTOFF"]
    old = m.policy(alice, composite=("deprecated", None))
    assert bench.box(plain(alice), old)["container"]["notices"] == ["N_SUITE_DEPRECATED"]


# -- records and containers together ----------------------------------------


def test_record_entry(bench, alice):
    record = m.signed(alice)
    for change in ({"id": "other"}, {"kind": "a.b"}):
        box = m.Box(alice, [alice.inception, record])
        for listed in box.manifest["records"]:
            if listed["digest"] == m.record_digest(record):
                listed.update(change)
        box.reseal([alice.manifest_key])
        report = bench.box(box, m.policy(alice))
        judged = entry(report, record)
        assert judged["error"] == "E_RECORD_ENTRY" and judged["signatures"] == []
        assert judged["id"] == change.get("id", record["id"])  # from the manifest entry
        assert report["container"]["errors"] == [] and report["verdict"] == "invalid"


def test_record_under_the_name_of_another(bench, alice):
    box = plain(alice)
    data, name = m.cj(m.signed(alice, id="record-1", body={"x": 1})), m.record_digest(m.signed(alice))
    box.files["records/%s.json" % name[7:]] = data
    for listed in box.manifest["records"]:
        if listed["digest"] == name:
            listed["file_digest"] = m.file_digest(data)
    box.reseal([alice.manifest_key])
    assert entry(bench.box(box, m.policy(alice)), m.signed(alice))["error"] == "E_RECORD_ENTRY"


def test_malformed_record_is_a_record_error(bench, alice):
    bad = {**m.signed(alice), "stage": "x"}
    box = m.Box(alice, [alice.inception, bad])
    report = bench.box(box, m.policy(alice))
    assert report["container"]["errors"] == [] and report["verdict"] == "invalid"
    assert entry(report, bad)["error"] == "E_ENV_STAGE"


def test_local_only(bench, alice):
    label = {"labels": {"sensitivity": "local-only"}, "salt": m.b64(bytes(32))}
    for record in (m.signed(alice, **label), {**m.signed(alice, **label), "body": {"x": 1}}):
        assert "E_LABEL_LOCAL_ONLY" in errors(bench, m.Box(alice, [alice.inception, record]), alice)


def test_idempotency_duplicate(bench, alice):
    agent = m.person("agent", "agent")
    grant = m.grant(alice, agent)
    actor = m.agent_actor(agent, grant, alice)
    records = [m.signed(agent, id=name, actor=actor) for name in ("a", "b")]
    box = m.Box(alice, [alice.inception, agent.inception, grant, *records])
    report = bench.box(box, m.policy(alice))
    assert report["verdict"] == "valid"
    assert report["container"]["notices"] == ["N_IDEMPOTENCY_DUPLICATE"]


def test_erasure_in_a_container(bench, alice):
    original = m.signed(alice, id="gone")
    attestation = m.erasure(alice, original)
    hole = m.placeholder(original, attestation)
    log = alice.inception
    good = bench.box(m.Box(alice, [log, attestation, hole]), m.policy(alice))
    assert good["verdict"] == "valid" and good["summary"]["erased"] == 1
    assert "N_CONTAINER_ONLY" not in entry(good, hole)["notices"]
    assert errors(bench, m.Box(alice, [log, attestation]), alice) == ["E_ERASE_PLACEHOLDER"]
    both = m.Box(alice, [log, attestation, hole, original])
    assert errors(bench, both, alice) == ["E_ERASE_CONTRADICTION"]
    second = m.erasure(alice, original, id="erasure-2")
    twice = m.Box(alice, [log, attestation, hole, second, m.placeholder(original, second)])
    assert errors(bench, twice, alice) == ["E_ERASE_CONTRADICTION"]
    # A malformed listed original contradicts too.
    broken = {**original, "stage": "x"}
    box = m.Box(alice, [log, attestation, hole])
    data = m.cj(broken)
    box.files["records/%s.json" % m.record_digest(original)[7:]] = data
    box.manifest["records"] = sorted(
        [*box.manifest["records"], {"digest": m.record_digest(original), "id": "gone",
                                    "file_digest": m.file_digest(data), "kind": original["kind"]}],
        key=lambda e: e["digest"],
    )
    box.reseal([alice.manifest_key])
    assert errors(bench, box, alice) == ["E_ERASE_CONTRADICTION"]


def test_erased_verdict_in_an_unauthenticated_container(bench, alice):
    original = m.signed(alice, id="gone")
    attestation = m.erasure(alice, original)
    hole = m.placeholder(original, attestation)
    box = m.Box(alice, [alice.inception, attestation, hole])
    box.signatures = [{**box.signatures[0], "value": m.b64(bytes(3373))}]
    box.write_attestation()
    assert entry(bench.box(box, m.policy(alice)), hole)["verdict"] == "erased"


# -- seal (§10) -------------------------------------------------------------


def _seal(alice, data, **changes):
    body = {
        "sealed_format": "weave-record/1", "form": "zip", "digest": m.digest("seal-zip", data),
        "size": len(data), "blob": m.digest("blob", data), **changes,
    }
    return m.signed(alice, "weave.seal", id="seal", body=body)


def test_seal(bench, alice):
    data = b"the bytes of a v1 zip"
    seal = _seal(alice, data)
    report = bench.box(m.Box(alice, [alice.inception, seal], blobs=(data,)), m.policy(alice))
    assert report["verdict"] == "valid" and entry(report, seal)["notices"] == []
    assert "L_SEAL_ONLY_BYTES" in report["limitations"]
    for bad, blobs in (
        (seal, ()), (_seal(alice, data, size=1), (data,)),
        (_seal(alice, data, digest=m.digest("blob", data)), (data,)),
        (_seal(alice, data, blob=m.digest("blob", b"other")), (data, b"other")),
    ):
        report = bench.box(m.Box(alice, [alice.inception, bad], blobs=blobs), m.policy(alice))
        assert entry(report, bad)["error"] == "E_SEAL_MISMATCH"
    # A seal from the context is detached, whatever blobs the target has.
    citing = m.signed(alice, refs=[{"rel": "derived_from", "ref": m.reference(seal)}])
    report = bench.box(m.Box(alice, [alice.inception, citing]), m.policy(alice), [seal])
    assert entry(report, citing)["refs"][0]["state"] == "found"
    alone = bench.record(seal, m.policy(alice), [alice.inception])
    assert alone["records"][0]["notices"] == ["N_SEAL_DETACHED"]


# -- hostile input never escapes --------------------------------------------


def test_random_damage_gives_a_report_or_a_usage_error(bench, alice):
    import random

    source = random.Random(20260101)
    box = plain(alice, blobs=(b"data",))
    box.stamp(m.tsa(), "20260301000000Z")
    good = box.write_zip(bench.path("good.zip")).read_bytes()
    record = m.cj(m.signed(alice))
    policy = bench.policy(m.policy(alice, tsa={m.tsa().fingerprint: None}))
    path = bench.path("damaged")
    for kind, data in (("container", good), ("record", record)):
        for _ in range(150):
            changed = bytearray(data)
            for _ in range(source.randint(1, 3)):
                changed[source.randrange(len(changed))] = source.randrange(256)
            if source.random() < 0.2:
                del changed[source.randrange(len(changed)) :]
            path.write_bytes(bytes(changed))
            code, output, message = command(kind, str(path), "--policy", policy)
            assert code in (0, 1) and message == "", message
            if bytes(changed) != data and code == 0:
                assert kind == "container"  # zip metadata outside every checked value


def test_deeply_chained_dependencies_need_no_recursion(bench, alice):
    """Placeholders and erasures can cite one another far deeper than the Python stack."""
    from hyphaweave_verify.v2 import engine as engine_module

    calls = []

    class Deep(engine_module.Engine):
        def __init__(self):
            self._memo = {}

        def _start(self, task):
            def steps():
                calls.append(task)
                if task[1] == 0:
                    return 0
                return 1 + (yield ("deep", task[1] - 1))
            return steps()

    assert Deep().solve(("deep", 50_000)) == 50_000 and len(calls) == 50_001
