// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! `weave-record/2`, containers (§8, §11.3), evidence and renewal (§9), erasure
//! (§7.7) and seals (§10) in containers.

mod v2_support;

use hyphaweave_verify::json::canonical_object_bytes;
use hyphaweave_verify::value::{Object, Value};
use hyphaweave_verify::{b64, ContainerInput};
use v2_support::tsa::{Token, Tsa};
use v2_support::*;

/// Asserts the only container error of a failed gate.
fn gate(policy: &Policy, files: &Files, code: &str) {
    let out = policy.container(files, &[]);
    assert_eq!(out.errors(), [code]);
    assert_eq!(out.verdict(), "invalid");
    assert!(out.0.get_array("records").expect("records").is_empty());
    assert!(out.identities().is_empty());
    assert_eq!(out.limitations(), ["L_OFFLINE_CONTEXT"]);
}

/// A person, a note, and a container with both.
fn simple() -> (State, Rec, Policy, Files) {
    let ann = person(1);
    let note = ann.note("n1");
    let files = Bundle::new(&ann, &[&ann.rec, &note]).build();
    let policy = Policy::new(&[&ann]);
    (ann, note, policy, files)
}

fn path_of(rec: &Rec) -> String {
    format!("records/{}.json", &rec.digest["sha384:".len()..])
}

// --- the three forms ----------------------------------------------------------------

#[test]
fn a_container_is_the_same_in_every_form() {
    let (_, note, policy, files) = simple();
    let out = policy.container(&files, &[]);
    assert_eq!(out.verdict(), "valid", "{:?}", out.errors());
    assert_eq!(out.part().get_bool("authenticated"), Some(true));
    assert_eq!(out.part().get_i64("record_count"), Some(2));
    assert_eq!(outcome(out.of(&note)), ("valid", None));
    let bytes = zip_of(&files);
    let zipped = policy.input(&ContainerInput::Zip(bytes.clone()), &[]);
    assert_eq!(zipped.0.without("input"), out.0.without("input"));
    let input = zipped.0.get_object("input").expect("input");
    assert_eq!(input.get_str("digest"), Some(&*plain(&bytes)));
    // The directory form, with an empty directory that does not count.
    let root = std::env::temp_dir().join(format!("weave-v2-forms-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for (path, bytes) in &files {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        std::fs::write(path, bytes).expect("write");
    }
    std::fs::create_dir_all(root.join("empty/deeper")).expect("mkdir");
    let run = || policy.input(&ContainerInput::Directory(root.clone()), &[]);
    assert_eq!(run().0, out.0);
    std::fs::write(root.join("empty/deeper/x"), b"").expect("write");
    assert_eq!(run().errors(), ["E_CONTAINER_ENTRY"]);
    std::fs::remove_dir_all(root.join("empty")).expect("remove");
    #[cfg(unix)]
    {
        let link = root.join("signatures/timestamp-1.tsr");
        std::os::unix::fs::symlink(root.join(MANIFEST), &link).expect("link");
        assert_eq!(run().errors(), ["E_CONTAINER_ENTRY"]);
        std::fs::remove_file(link).expect("remove");
        assert_eq!(run().verdict(), "valid");
    }
    std::fs::remove_dir_all(&root).expect("remove");
}

#[test]
fn zip_structure_names_and_links() {
    let (_, _, policy, files) = simple();
    let run = |bytes: Vec<u8>| {
        let out = policy.input(&ContainerInput::Zip(bytes), &[]);
        out.errors()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    };
    assert_eq!(run(Vec::new()), ["E_CONTAINER_ZIP"]);
    assert_eq!(run(b"PK".to_vec()), ["E_CONTAINER_ZIP"]);
    let good = zip_of(&files);
    for cut in [1, 21, good.len() / 2] {
        assert_eq!(run(good[..good.len() - cut].to_vec()), ["E_CONTAINER_ZIP"]);
    }
    let mut trailing = good.clone();
    trailing.push(0);
    assert_eq!(run(trailing), ["E_CONTAINER_ZIP"]);
    // Changed member data: the CRC does not fit.
    let mut spoilt = good;
    spoilt[60] ^= 1;
    assert_eq!(run(spoilt), ["E_CONTAINER_ZIP"]);
    let with_entry = |name: &str, attributes: u32| {
        let mut entries: Vec<(&str, &[u8], u32)> = files
            .iter()
            .map(|(path, bytes)| (path.as_str(), bytes.as_slice(), 0))
            .collect();
        entries.push((name, b"", attributes));
        run(zip(&entries))
    };
    assert!(with_entry("records/", 0).is_empty());
    assert!(with_entry("anything/", 0).is_empty());
    for (name, attributes) in [
        ("../x/", 0),
        ("/manifest.json", 0),
        // §8.2 Z8: the path of a directory entry is its name without the final `/`.
        ("manifest.json/", 0),
        ("a/../manifest.json", 0),
        ("manifest.json", 0),
        ("Manifest.json", 0),
        ("readable/x.html", 0),
        ("signatures/timestamp-1.tsr", 0xA1FF_0000),
        ("signatures/timestamp-01.tsr", 0),
        ("signatures/timestamp-0.tsr", 0),
        ("evidence/0/manifest.json", 0),
        ("records/x.json", 0),
        ("blobs/sha256/x", 0),
    ] {
        assert_eq!(
            with_entry(name, attributes),
            ["E_CONTAINER_ENTRY"],
            "{name}"
        );
    }
}

// --- the gate -------------------------------------------------------------------------

#[test]
fn gate_steps_have_their_codes() {
    let (ann, note, policy, files) = simple();
    let edit = |change: &dyn Fn(&mut Files)| {
        let mut files = files.clone();
        change(&mut files);
        files
    };
    let drop = |path: &str| edit(&|files| drop_file(files, path));
    // G2, G3.
    gate(&policy, &drop(MANIFEST), "E_MANIFEST_MISSING");
    let put = |path: &str, bytes: &[u8]| {
        edit(&|files| {
            files.insert(path.to_owned(), bytes.to_vec());
        })
    };
    gate(&policy, &put(MANIFEST, b"{ }"), "E_JSON_NOT_CANONICAL");
    gate(&policy, &put(MANIFEST, b"{}"), "E_MANIFEST_FORMAT");
    let manifest = read(&files, MANIFEST);
    let set = |name: &str, value: Value| {
        edit(&|files| write(files, MANIFEST, &with(&manifest, name, value.clone())))
    };
    gate(
        &policy,
        &set("format", "weave-record/1".into()),
        "E_MANIFEST_FORMAT",
    );
    gate(&policy, &set("created_at", "x".into()), "E_MANIFEST_SCHEMA");
    gate(&policy, &set("records", list([])), "E_MANIFEST_SCHEMA");
    gate(&policy, &set("signers", list([])), "E_MANIFEST_SCHEMA");
    gate(&policy, &set("extra", 1.into()), "E_MANIFEST_SCHEMA");
    gate(
        &policy,
        &set("origin", origin(&identity_id(2))),
        "E_MANIFEST_SIGNER",
    );
    let mut records = manifest.get_array("records").expect("records").to_vec();
    records.reverse();
    gate(
        &policy,
        &set("records", records.into()),
        "E_MANIFEST_SCHEMA",
    );
    let mut signer = manifest.get_array("signers").expect("signers")[0]
        .as_object()
        .expect("signer")
        .clone();
    signer = with(&signer, "key", format!("other:{}", "0".repeat(96)));
    gate(
        &policy,
        &set("signers", list([signer.into()])),
        "E_SUITE_UNKNOWN",
    );
    // A changed manifest has another digest.
    gate(&policy, &set("created_at", NOW.into()), "E_MANIFEST_DIGEST");
    // G4.
    gate(&policy, &drop(ATTESTATION), "E_ATTESTATION_MISSING");
    let attestation = read(&files, ATTESTATION);
    let set = |name: &str, value: Value| {
        edit(&|files| write(files, ATTESTATION, &with(&attestation, name, value.clone())))
    };
    gate(&policy, &set("format", "x".into()), "E_ATTESTATION_SCHEMA");
    gate(&policy, &set("extra", 1.into()), "E_ATTESTATION_SCHEMA");
    gate(
        &policy,
        &set("digest", nothing("m").into()),
        "E_MANIFEST_DIGEST",
    );
    gate(&policy, &set("signatures", list([])), "E_SIG_MISMATCH");
    let key = ann.key("manifest").id.clone();
    let short = obj([("key", key.into()), ("value", "AAAA".into())]);
    gate(&policy, &set("signatures", list([short])), "E_SIG_VALUE");
    // G5.
    let path = path_of(&note);
    gate(&policy, &drop(&path), "E_RECORD_MISSING");
    gate(&policy, &put(&path, b"{}"), "E_RECORD_FILE");
    gate(&policy, &put(&path, &vec![b' '; 1_048_577]), "E_JSON_SIZE");
    let extra = person(2).note("x");
    gate(
        &policy,
        &put(&path_of(&extra), &extra.bytes),
        "E_RECORD_EXTRA",
    );
    // G6 and G7.
    let blob = format!("blobs/sha384/{}", "0".repeat(96));
    gate(&policy, &put(&blob, b"x"), "E_BLOB");
    gate(
        &policy,
        &put("previous/manifest.json", b"{}"),
        "E_PREVIOUS_UNEXPECTED",
    );
    // The first violation is the only one.
    let mut two = drop(&path);
    two.remove(ATTESTATION);
    gate(&policy, &two, "E_ATTESTATION_MISSING");
    // Members that G3 and G4 passed are reported.
    let out = policy.container(&drop(&path), &[]);
    assert_eq!(out.part().get_i64("record_count"), Some(2));
    assert!(out.part().get_str("evidence_digest").is_some());
}

fn drop_file(files: &mut Files, path: &str) {
    files.remove(path).expect(path);
}

#[test]
fn blobs_are_listed_with_size_and_digest() {
    let (ann, note, policy, _) = simple();
    let mut bundle = Bundle::new(&ann, &[&ann.rec, &note]);
    bundle.blobs = vec![b"one".to_vec(), Vec::new()];
    let files = bundle.build();
    assert_eq!(policy.container(&files, &[]).verdict(), "valid");
    let path = format!("blobs/sha384/{}", &d("blob", b"one")["sha384:".len()..]);
    let mut changed = files.clone();
    changed.insert(path.clone(), b"two".to_vec());
    gate(&policy, &changed, "E_BLOB");
    let mut missing = files;
    drop_file(&mut missing, &path);
    gate(&policy, &missing, "E_BLOB");
    // A wrong listed size.
    let mut manifest = bundle.manifest();
    let mut blobs = manifest.get_array("blobs").expect("blobs").to_vec();
    for blob in &mut blobs {
        *blob = with(blob.as_object().expect("blob"), "size", 9).into();
    }
    manifest = with(&manifest, "blobs", blobs);
    gate(&policy, &bundle.build_with(&manifest), "E_BLOB");
}

#[test]
fn record_entries_must_name_their_record() {
    let (ann, note, policy, _) = simple();
    let bundle = Bundle::new(&ann, &[&ann.rec, &note]);
    let edit = |change: &dyn Fn(&Object) -> Object| {
        let mut manifest = bundle.manifest();
        let records: Vec<Value> = manifest
            .get_array("records")
            .expect("records")
            .iter()
            .map(|entry| {
                let entry = entry.as_object().expect("entry");
                if entry.get_str("digest") == Some(&note.digest) {
                    change(entry).into()
                } else {
                    entry.clone().into()
                }
            })
            .collect();
        manifest = with(&manifest, "records", records);
        let files = bundle.build_with(&manifest);
        policy.container(&files, &[])
    };
    for (name, value) in [("id", "other"), ("kind", "demo.other")] {
        let out = edit(&|entry| with(entry, name, value));
        assert!(out.errors().is_empty());
        assert_eq!(outcome(out.of(&note)), ("invalid", Some("E_RECORD_ENTRY")));
        // The entry shows the manifest's words; the record is not well-formed.
        assert_eq!(out.of(&note).get_str(name), Some(value));
        assert!(out
            .of(&note)
            .get_array("signatures")
            .expect("list")
            .is_empty());
        assert_eq!(out.verdict(), "invalid");
    }
}

#[test]
fn previous_manifests() {
    let (ann, note, policy, files) = simple();
    let link =
        |format: &str, digest: String| obj([("digest", digest.into()), ("format", format.into())]);
    let earlier = files[MANIFEST].clone();
    let with_previous = |link: Value, bytes: Vec<u8>| {
        let mut bundle = Bundle::new(&ann, &[&ann.rec, &note]);
        bundle.previous = Some((link, bytes));
        bundle.build()
    };
    let good = link("weave-record/2", d("manifest", &earlier));
    let chained = with_previous(good.clone(), earlier.clone());
    let out = policy.container(&chained, &[]);
    assert_eq!(out.verdict(), "valid");
    assert!(out.limitations().contains(&"L_PREVIOUS_UNVERIFIED"));
    assert!(out.container_notices().is_empty());
    let mut lf = earlier.clone();
    lf.push(b'\n');
    let out = policy.container(&with_previous(good.clone(), lf), &[]);
    assert_eq!(out.verdict(), "valid");
    let mut missing = chained;
    drop_file(&mut missing, "previous/manifest.json");
    gate(&policy, &missing, "E_PREVIOUS_MISSING");
    let other = link("weave-record/2", nothing("m"));
    gate(&policy, &with_previous(other, earlier), "E_PREVIOUS_LINK");
    let bob = person(2);
    let foreign = Bundle::new(&bob, &[&bob.rec]).build()[MANIFEST].clone();
    let foreign_link = link("weave-record/2", d("manifest", &foreign));
    gate(
        &policy,
        &with_previous(foreign_link, foreign),
        "E_PREVIOUS_LINK",
    );
    // A version 1 predecessor: only the project can agree.
    let v1 = |project: &str| {
        let text = format!(
            "{{\"format\":\"weave-record/1\",\"origin\":{{\"instance\":\"x\",\"project\":\"{project}\"}}}}"
        );
        let digest = hyphaweave_verify::digest::manifest_digest(text.as_bytes());
        with_previous(link("weave-record/1", digest), text.into_bytes())
    };
    let out = policy.container(&v1("demo"), &[]);
    assert_eq!(out.verdict(), "valid", "{:?}", out.errors());
    assert_eq!(out.container_notices(), ["N_PREVIOUS_V1"]);
    gate(&policy, &v1("other"), "E_PREVIOUS_LINK");
}

// --- authentication ---------------------------------------------------------------------

#[test]
fn manifest_signatures_vouch_for_unsigned_records() {
    let ann = person(1);
    let object = with(
        &ann.envelope("demo.note", "u", note_body()),
        "stage",
        "proposed",
    );
    let loose = unsigned(&object);
    let bundle = Bundle::new(&ann, &[&ann.rec, &loose]);
    let files = bundle.build();
    let policy = Policy::new(&[&ann]);
    let out = policy.container(&files, &[]);
    assert_eq!(out.verdict(), "valid");
    let entry = out.of(&loose);
    assert_eq!(entry.get_str("authentication"), Some("container"));
    assert_eq!(entry.get_str("quantum"), Some("hybrid"));
    assert!(notices(entry).contains(&"N_CONTAINER_ONLY"));
    assert!(out.limitations().contains(&"L_CONTAINER_ONLY"));
    // The same record outside the container is authenticated by nobody.
    let context = policy.record(&loose, &[&ann.rec]);
    assert_eq!(context.only(), ("unverifiable", Some("E_SIG_ABSENT")));
    // Without an anchor the manifest proves nothing.
    let out = Policy::new(&[]).container(&files, &[]);
    assert_eq!(out.errors(), ["E_IDENTITY_UNTRUSTED"]);
    assert_eq!(out.part().get_bool("authenticated"), Some(false));
    assert_eq!(
        outcome(out.of(&loose)),
        ("unverifiable", Some("E_SIG_ABSENT"))
    );
    assert_eq!(out.verdict(), "unverifiable");
    // Keys of another purpose, and signatures made for another one.
    for purpose in ["record", "control"] {
        let mut wrong = bundle.clone();
        wrong.signers = vec![ann.signer(purpose)];
        let out = policy.container(&wrong.build(), &[]);
        assert_eq!(out.errors(), ["E_SIGNER_KEY"]);
        assert_eq!(out.verdict(), "invalid");
    }
    // One component of the manifest signature.
    let mut spoilt = files.clone();
    spoil_manifest_signature(&mut spoilt, 3330);
    let out = policy.container(&spoilt, &[]);
    assert_eq!(out.errors(), ["E_SIG_ED25519"]);
    assert_eq!(
        outcome(out.of(&loose)),
        ("unverifiable", Some("E_SIG_ABSENT"))
    );
    spoil_manifest_signature(&mut spoilt, 3);
    assert_eq!(policy.container(&spoilt, &[]).errors(), ["E_SIG_MLDSA"]);
}

fn spoil_manifest_signature(files: &mut Files, index: usize) {
    let mut attestation = read(files, ATTESTATION);
    let entry = attestation.get_array("signatures").expect("list")[0]
        .as_object()
        .expect("entry")
        .clone();
    let mut value = b64::decode(entry.get_str("value").expect("value")).expect("b64");
    value[index] ^= 1;
    attestation = with(
        &attestation,
        "signatures",
        list([with(&entry, "value", b64::encode(&value)).into()]),
    );
    write(files, ATTESTATION, &attestation);
}

#[test]
fn every_manifest_signer_counts() {
    let ann = person(1);
    let bob = person(2);
    let mut bundle = Bundle::new(&ann, &[&ann.rec, &bob.rec]);
    bundle.signers.push(bob.signer("manifest"));
    let files = bundle.build();
    let out = Policy::new(&[&ann, &bob]).container(&files, &[]);
    assert_eq!(out.verdict(), "valid");
    let out = Policy::new(&[&ann]).container(&files, &[]);
    assert_eq!(out.errors(), ["E_IDENTITY_UNTRUSTED"]);
    assert_eq!(out.part().get_bool("authenticated"), Some(false));
}

#[test]
fn a_grant_never_authenticates_a_manifest() {
    let ann = person(1);
    let bot = inception(3, "agent").build();
    let body = grant_body(&bot, &["demo.note"], &["accept"], 0);
    let grant = ann.sign(&ann.envelope("weave.grant", "g", grant(body)));
    let files = Bundle::new(&bot, &[&ann.rec, &bot.rec, &grant]).build();
    let out = Policy::new(&[&ann]).container(&files, &[]);
    assert_eq!(out.errors(), ["E_IDENTITY_UNTRUSTED"]);
    // The log of the agent is still consistent.
    assert_eq!(outcome(out.of(&bot.rec)), ("valid", None));
    assert_eq!(out.identities().len(), 3);
}

#[test]
fn superseded_and_retired_manifest_keys() {
    let ann = recoverable(1);
    let thief = ann.rotation(91).build();
    let back = ann
        .recovery(1, 5, "key-compromise", unused_recovery(5))
        .build();
    let policy = Policy::new(&[&ann]);
    let files = Bundle::new(&thief, &[&ann.rec, &thief.rec]).build();
    assert_eq!(policy.container(&files, &[]).verdict(), "valid");
    // The recovery comes from the context.
    let out = policy.container(&files, &[&back.rec]);
    assert_eq!(out.errors(), ["E_IDENTITY_SUPERSEDED"]);
    let files = Bundle::new(&ann, &[&ann.rec, &back.rec]).build();
    let out = policy.container(&files, &[]);
    assert_eq!(out.verdict(), "valid");
    assert_eq!(out.container_notices(), ["N_KEY_RETIRED"]);
    assert!(out.limitations().contains(&"L_RETIRED_KEY"));
    let mut deprecated = policy;
    deprecated.composite = ("deprecated", None);
    let out = deprecated.container(&files, &[]);
    assert_eq!(
        out.container_notices(),
        ["N_KEY_RETIRED", "N_SUITE_DEPRECATED"]
    );
}

#[test]
fn container_rules_on_labels_and_idempotency() {
    let ann = person(1);
    let policy = Policy::new(&[&ann]);
    let labels = obj([("sensitivity", "local-only".into())]);
    let object = with(
        &ann.envelope("demo.note", "p", note_body()),
        "labels",
        labels,
    );
    let private = ann.sign(&with(&object, "salt", b64::encode(&[7; 32])));
    let out = policy.container(&Bundle::new(&ann, &[&ann.rec, &private]).build(), &[]);
    assert_eq!(out.errors(), ["E_LABEL_LOCAL_ONLY"]);
    assert_eq!(outcome(out.of(&private)), ("valid", None));
    assert_eq!(out.verdict(), "invalid");
    let bot = inception(3, "agent").build();
    let grant = ann.sign(&ann.envelope(
        "weave.grant",
        "g",
        grant(grant_body(&bot, &["demo.note"], &["accept"], 0)),
    ));
    let act = |text: &str| {
        let body = object_with_text(text);
        bot.sign(&bot.agent_envelope("demo.note", "same", body, &grant, &ann))
    };
    let (first, second) = (act("a"), act("b"));
    let bundle = Bundle::new(&ann, &[&ann.rec, &bot.rec, &grant, &first, &second]);
    let out = policy.container(&bundle.build(), &[]);
    assert_eq!(out.verdict(), "valid", "{:?}", out.errors());
    assert_eq!(out.container_notices(), ["N_IDEMPOTENCY_DUPLICATE"]);
}

fn object_with_text(text: &str) -> Object {
    object([("text", text.into())])
}

// --- erasure and seals ------------------------------------------------------------------

#[test]
fn erasures_and_placeholders_in_a_container() {
    let ann = person(1);
    let policy = Policy::new(&[&ann]);
    let gone = ann.note("gone");
    let body = object([
        ("basis", Value::Null),
        ("erased", gone.reference()),
        ("executed_at", Value::Null),
        ("reason", "legal".into()),
        ("reason_note", Value::Null),
    ]);
    let attestation = ann.sign(&ann.envelope("weave.erasure", "e", body));
    let hole = |id: &str| {
        Rec::from_object(object([
            ("attestation", attestation.reference()),
            ("digest", gone.digest.as_str().into()),
            ("format", "weave-record/2".into()),
            ("id", id.into()),
            ("kind", "weave.erased".into()),
            ("origin", origin(ann.identity())),
        ]))
    };
    let run = |records: &[&Rec]| policy.container(&Bundle::new(&ann, records).build(), &[]);
    let good = hole("gone");
    let out = run(&[&ann.rec, &attestation, &good]);
    assert_eq!(out.verdict(), "valid", "{:?}", out.errors());
    assert_eq!(outcome(out.of(&good)), ("erased", None));
    assert_eq!(out.of(&good).get_str("authentication"), Some("container"));
    assert!(notices(out.of(&good)).is_empty());
    let summary = out.0.get_object("summary").expect("summary");
    assert_eq!(summary.get_i64("erased"), Some(1));
    assert_eq!(
        run(&[&ann.rec, &attestation]).errors(),
        ["E_ERASE_PLACEHOLDER"]
    );
    let out = run(&[&ann.rec, &attestation, &good, &gone]);
    assert_eq!(out.errors(), ["E_ERASE_CONTRADICTION"]);
    // Two placeholders for one digest; the second does not fit the attestation.
    let other = hole("other");
    let out = run(&[&ann.rec, &attestation, &good, &other]);
    assert_eq!(out.errors(), ["E_ERASE_CONTRADICTION"]);
    assert_eq!(
        outcome(out.of(&other)),
        ("invalid", Some("E_ERASE_MISMATCH"))
    );
    // A placeholder is erased even where the container is not authenticated.
    let files = Bundle::new(&person(2), &[&ann.rec, &attestation, &good]).build();
    let out = policy.container(&files, &[]);
    assert_eq!(out.errors(), ["E_KEY_UNKNOWN"]);
    assert_eq!(outcome(out.of(&good)), ("erased", None));
    assert_eq!(out.of(&good).get_str("authentication"), Some("none"));
}

#[test]
fn seals_are_checked_against_the_blob() {
    let ann = person(1);
    let policy = Policy::new(&[&ann]);
    let old = b"the bytes of a version 1 zip".to_vec();
    let body = |digest: String, size: usize, blob: Value| {
        object([
            ("blob", blob),
            ("digest", digest.into()),
            ("form", "zip".into()),
            ("sealed_format", "weave-record/1".into()),
            ("size", size.into()),
        ])
    };
    let run = |body: Object, blobs: Vec<Vec<u8>>| {
        let seal = ann.sign(&ann.envelope("weave.seal", "s", body));
        let mut bundle = Bundle::new(&ann, &[&ann.rec, &seal]);
        bundle.blobs = blobs;
        let out = policy.container(&bundle.build(), &[]);
        let entry = out.of(&seal);
        (
            entry.get_str("error").map(str::to_owned),
            notices(entry).contains(&"N_SEAL_DETACHED"),
        )
    };
    let sealed = d("seal-zip", &old);
    let blob = || Value::from(d("blob", &old));
    let with_blob = || vec![old.clone()];
    let mismatch = || (Some("E_SEAL_MISMATCH".to_owned()), false);
    let good = body(sealed.clone(), old.len(), blob());
    assert_eq!(run(good.clone(), with_blob()), (None, false));
    assert_eq!(run(good, Vec::new()), mismatch());
    let size = body(sealed.clone(), old.len() + 1, blob());
    assert_eq!(run(size, with_blob()), mismatch());
    // The digest of a blob is not the digest of a seal.
    let digest = body(d("blob", &old), old.len(), blob());
    assert_eq!(run(digest, with_blob()), mismatch());
    let detached = body(sealed, old.len(), Value::Null);
    assert_eq!(run(detached, with_blob()), (None, true));
}

// --- evidence -----------------------------------------------------------------------------

/// An instant before every cutoff `PAST` in the tests.
const EARLY: &str = "20260615000000Z";
const EARLY_BOUND: &str = "2026-06-15T00:00:00.001Z";
/// Between `PAST` and `NOW`.
const LATER: &str = "20260901000000Z";

fn stamped(tsa: &Tsa, gen_time: &str) -> (State, Rec, Files) {
    let (ann, note, _, mut files) = simple();
    add_receipt(&mut files, 0, "sha384", tsa, gen_time);
    (ann, note, files)
}

fn receipt_field(out: &Out, index: usize, name: &str) -> Value {
    out.part().get_array("receipts").expect("receipts")[index]
        .as_object()
        .and_then(|entry| entry.get(name))
        .expect(name)
        .clone()
}

#[test]
fn receipts_of_every_kind_of_signer() {
    for (tsa, algorithm, quantum) in [
        (Tsa::p256(1), "ecdsa-p256-sha256", "classical"),
        (Tsa::p384(1), "ecdsa-p384-sha384", "classical"),
        (Tsa::ml_dsa(1), "ml-dsa-65", "lattice"),
        (Tsa::slh_dsa(1), "slh-dsa-sha2-192s", "hash-based"),
    ] {
        let (ann, note, files) = stamped(&tsa, EARLY);
        let policy = Policy::new(&[&ann]).trust(&tsa, None);
        let out = policy.container(&files, &[]);
        assert_eq!(out.verdict(), "valid", "{algorithm} {:?}", out.errors());
        assert_eq!(out.receipts(), ["good"]);
        assert_eq!(receipt_field(&out, 0, "algorithm"), algorithm.into());
        assert_eq!(receipt_field(&out, 0, "quantum"), quantum.into());
        assert_eq!(
            receipt_field(&out, 0, "gen_time"),
            "2026-06-15T00:00:00.000Z".into()
        );
        for entry in [out.of(&note), out.part()] {
            let evidence = entry.get_object("evidence").expect("evidence");
            assert_eq!(evidence.get_str("bound"), Some(EARLY_BOUND));
            assert_eq!(evidence.get_str("quantum"), Some(quantum));
        }
        let classical = out.limitations().contains(&"L_TS_CLASSICAL");
        assert_eq!(classical, quantum == "classical");
        // The claimed time is before the bound, so nothing is noticed.
        assert!(!notices(out.of(&note)).contains(&"N_TIME_CLAIM"));
        // An unknown authority gives no evidence and no error.
        let out = Policy::new(&[&ann]).container(&files, &[]);
        assert_eq!(out.verdict(), "valid");
        assert_eq!(out.receipts(), ["unusable"]);
        assert_eq!(out.of(&note).get("evidence"), Some(&Value::Null));
        assert!(out.limitations().contains(&"L_TS_NO_EVIDENCE"));
    }
}

#[test]
fn evidence_carries_signatures_over_a_cutoff() {
    let tsa = Tsa::p256(1);
    let (ann, note, files) = stamped(&tsa, EARLY);
    let mut policy = Policy::new(&[&ann]).trust(&tsa, None);
    policy.composite = ("deprecated", Some(PAST));
    assert_eq!(policy.container(&files, &[]).verdict(), "valid");
    // Later evidence, and none.
    let (_, _, late) = stamped(&tsa, LATER);
    let out = policy.container(&late, &[]);
    assert_eq!(out.errors(), ["E_SUITE_CUTOFF"]);
    assert_eq!(
        outcome(out.of(&note)),
        ("unverifiable", Some("E_SUITE_CUTOFF"))
    );
    let mut bare = files.clone();
    let mut attestation = read(&bare, ATTESTATION);
    attestation = with(&attestation, "timestamps", list([]));
    write(&mut bare, ATTESTATION, &attestation);
    drop_file(&mut bare, "signatures/timestamp-1.tsr");
    assert_eq!(policy.container(&bare, &[]).errors(), ["E_SUITE_CUTOFF"]);
    policy.composite = ("prohibited", None);
    assert_eq!(
        policy.container(&files, &[]).errors(),
        ["E_SUITE_PROHIBITED"]
    );
}

#[test]
fn evidence_covers_only_the_listed_files() {
    // A key cutoff; one record is in the stamped container, one is not.
    let tsa = Tsa::p256(1);
    let (ann, note, files) = stamped(&tsa, EARLY);
    let mut event = ann.rotation(91);
    event.cutoffs = vec![(ann.key("record").id.clone(), PAST, "compromised")];
    let head = event.build();
    let later = ann.note("later");
    let policy = Policy::new(&[&ann]).trust(&tsa, None);
    let mut next = Bundle::new(&head, &[&ann.rec, &head.rec, &note, &later]).build();
    let out = policy.container(&next, &[]);
    assert_eq!(
        outcome(out.of(&note)),
        ("unverifiable", Some("E_KEY_CUTOFF"))
    );
    carry(&mut next, 1, &files);
    let out = policy.container(&next, &[]);
    assert_eq!(outcome(out.of(&note)), ("valid", None));
    assert_eq!(
        outcome(out.of(&later)),
        ("unverifiable", Some("E_KEY_CUTOFF"))
    );
    assert_eq!(out.part().get("evidence"), Some(&Value::Null));
    assert_eq!(receipt_field(&out, 0, "set"), 1.into());
    // Another copy of the note has another file digest and no evidence.
    let copy = note.with_signature(0, |sig| sig[0] ^= 1);
    assert_ne!(copy.file_digest(), note.file_digest());
    let mut next = Bundle::new(&head, &[&ann.rec, &head.rec, &copy]).build();
    carry(&mut next, 1, &files);
    let out = policy.container(&next, &[]);
    assert_eq!(out.of(&copy).get("evidence"), Some(&Value::Null));
}

#[test]
fn stamping_does_not_cover_a_later_signature() {
    // "Stamp now, forge later": the stamped value has the signature bytes, so
    // exchanging the manifest signature or a record breaks the receipt.
    let tsa = Tsa::p256(1);
    let (ann, _, files) = stamped(&tsa, EARLY);
    let policy = Policy::new(&[&ann]).trust(&tsa, None);
    let mut other = files.clone();
    let mut attestation = read(&other, ATTESTATION);
    let digest = attestation.get_str("digest").expect("digest").to_owned();
    let key = ann.key("manifest");
    // Another valid signature over the same message: the Ed25519 half stays,
    // the ML-DSA half is made with hedging.
    let message = message("manifest", &key, ann.identity(), &ann.rec.digest, &digest);
    let hedged = key.sign_hedged(&message);
    attestation = with(
        &attestation,
        "signatures",
        list([obj([
            ("key", key.id.as_str().into()),
            ("value", b64::encode(&hedged).into()),
        ])]),
    );
    write(&mut other, ATTESTATION, &attestation);
    let out = policy.container(&other, &[]);
    assert_eq!(out.errors(), ["E_TS_IMPRINT"]);
    assert_eq!(out.part().get_bool("authenticated"), Some(true));
    assert_eq!(out.receipts(), ["invalid"]);
}

#[test]
fn receipt_files() {
    let tsa = Tsa::p256(1);
    let (ann, _, files) = stamped(&tsa, EARLY);
    let policy = Policy::new(&[&ann]).trust(&tsa, None);
    let first = "signatures/timestamp-1.tsr";
    let run = |change: &dyn Fn(&mut Files)| {
        let mut files = files.clone();
        change(&mut files);
        policy.container(&files, &[])
    };
    for out in [
        run(&|files| drop_file(files, first)),
        run(&|files| files.get_mut(first).expect("receipt").push(0)),
        run(&|files| {
            files.insert(first.to_owned(), vec![0; 1_048_577]);
        }),
        run(&|files| {
            files.insert("signatures/timestamp-2.tsr".to_owned(), vec![0]);
        }),
    ] {
        assert_eq!(out.errors(), ["E_TS_FILE"]);
        assert_eq!(out.receipts(), ["invalid"]);
        assert_eq!(receipt_field(&out, 0, "gen_time"), Value::Null);
        assert_eq!(out.verdict(), "invalid");
    }
    // An unlisted receipt where none is listed.
    let (_, _, _, mut bare) = simple();
    bare.insert(first.to_owned(), vec![0]);
    let out = policy.container(&bare, &[]);
    assert_eq!(out.errors(), ["E_TS_FILE"]);
    assert!(out.receipts().is_empty());
}

/// The outcome of a container with one receipt made from an edited token.
fn token_outcome(tsa: &Tsa, edit: impl Fn(&mut Token)) -> (Vec<String>, String) {
    let (ann, _, policy, mut files) = simple();
    let mut token = tsa.token("sha384", &imprint(&files, 0, "sha384"), EARLY);
    edit(&mut token);
    add_receipt_bytes(&mut files, 0, "sha384", tsa.issue(&token));
    let _ = ann;
    let out = policy.trust(tsa, None).container(&files, &[]);
    (
        out.errors().iter().map(ToString::to_string).collect(),
        out.receipts()[0].to_owned(),
    )
}

/// Signing is slow without optimisation, so the cases run side by side.
#[test]
fn receipts_with_a_hash_based_signer() {
    type Change = fn(&mut Token);
    let cases: [(Change, &str); 7] = [
        (|_| (), "good"),
        (|token| token.null_parameters = true, "E_TS_SCHEMA"),
        (
            |token| token.digest = "2.16.840.1.101.3.4.2.1",
            "E_TS_ALGORITHM",
        ),
        (
            |token| token.digest = "2.16.840.1.101.3.4.2.2",
            "E_TS_ALGORITHM",
        ),
        // ML-DSA-65 and HashSLH-DSA.
        (
            |token| token.signature = "2.16.840.1.101.3.4.3.18",
            "E_TS_ALGORITHM",
        ),
        (
            |token| token.signature = "2.16.840.1.101.3.4.3.37",
            "E_TS_ALGORITHM",
        ),
        // The context of record signatures (§3.4); RFC 9814 has the empty one.
        (|token| token.context = b"weave-record/2", "E_TS_CMS"),
    ];
    let hashed = Tsa::slh_dsa(1);
    std::thread::scope(|scope| {
        for (change, expected) in cases {
            let hashed = &hashed;
            scope.spawn(move || {
                let (errors, state) = token_outcome(hashed, change);
                if expected == "good" {
                    assert_eq!((errors.len(), state.as_str()), (0, "good"));
                } else {
                    assert_eq!(
                        (errors, state.as_str()),
                        (vec![expected.to_owned()], "invalid")
                    );
                }
            });
        }
    });
}

#[test]
fn receipt_checks_in_order() {
    const SHA256: &str = "2.16.840.1.101.3.4.2.1";
    const SHA384: &str = "2.16.840.1.101.3.4.2.2";
    const SHA512: &str = "2.16.840.1.101.3.4.2.3";
    let curve = Tsa::p256(1);
    let lattice = Tsa::ml_dsa(1);
    let invalid = |code: &str| (vec![code.to_owned()], "invalid".to_owned());
    let good = (Vec::<String>::new(), "good".to_owned());
    assert_eq!(token_outcome(&curve, |_| ()), good);
    assert_eq!(token_outcome(&lattice, |_| ()), good);
    // T1.
    let run = |receipt: Vec<u8>| {
        let (_, _, policy, mut files) = simple();
        add_receipt_bytes(&mut files, 0, "sha384", receipt);
        policy.container(&files, &[]).errors().join(",")
    };
    assert_eq!(run(Vec::new()), "E_TS_SCHEMA");
    assert_eq!(run(vec![0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF]), "E_TS_SCHEMA");
    let null = |token: &mut Token| token.null_parameters = true;
    assert_eq!(token_outcome(&lattice, null), invalid("E_TS_SCHEMA"));
    assert_eq!(token_outcome(&curve, null), good);
    // T2 and T3.
    let hash = |token: &mut Token| token.imprint_hash = SHA512;
    assert_eq!(token_outcome(&curve, hash), invalid("E_TS_IMPRINT"));
    let value = |token: &mut Token| token.imprint[0] ^= 1;
    assert_eq!(token_outcome(&curve, value), invalid("E_TS_IMPRINT"));
    // T5: hashes that do not belong together, and a signer of another kind.
    let digest = |token: &mut Token| token.digest = SHA384;
    assert_eq!(token_outcome(&curve, digest), invalid("E_TS_ALGORITHM"));
    let digest = |token: &mut Token| token.digest = SHA256;
    assert_eq!(token_outcome(&lattice, digest), invalid("E_TS_ALGORITHM"));
    let rsa = |token: &mut Token| token.signature = "1.2.840.113549.1.1.10";
    assert_eq!(token_outcome(&curve, rsa), invalid("E_TS_ALGORITHM"));
    let both = |token: &mut Token| {
        token.digest = SHA384;
        token.signature = "1.2.840.10045.4.3.3";
    };
    assert_eq!(token_outcome(&curve, both), good);
    // T7: the context of RFC 9882 is empty.
    let context = |token: &mut Token| token.context = b"COMPSIG-MLDSA65-Ed25519-SHA512";
    assert_eq!(token_outcome(&lattice, context), invalid("E_TS_CMS"));
    // T8: outside the validity period of the certificate.
    let early = |token: &mut Token| token.gen_time = "20190101000000Z".to_owned();
    assert_eq!(token_outcome(&curve, early), invalid("E_TS_CERT"));
    // T9 and the usable accuracy.
    let zero = |token: &mut Token| token.accuracy = Some(vec![0x80, 0x01, 0x00]);
    assert_eq!(token_outcome(&curve, zero), invalid("E_TS_SCHEMA"));
    let second = |token: &mut Token| token.accuracy = Some(vec![0x02, 0x01, 0x01]);
    assert_eq!(token_outcome(&curve, second), good);
    let days = |token: &mut Token| token.accuracy = Some(vec![0x02, 0x03, 0x01, 0x51, 0x81]);
    let unusable = (Vec::<String>::new(), "unusable".to_owned());
    assert_eq!(token_outcome(&curve, days), unusable);
    let huge = |token: &mut Token| {
        token.accuracy = Some([[0x02, 0x09].as_slice(), &[0x7F; 9]].concat());
    };
    assert_eq!(token_outcome(&curve, huge), unusable);
}

#[test]
fn accuracy_moves_the_bound() {
    let tsa = Tsa::p256(1);
    let (ann, note, _, mut files) = simple();
    let mut token = tsa.token(
        "sha384",
        &imprint(&files, 0, "sha384"),
        "20260615000000.0009Z",
    );
    // One second, two milliseconds and one microsecond, rounded up.
    token.accuracy = Some(vec![2, 1, 1, 0x80, 1, 2, 0x81, 1, 1]);
    add_receipt_bytes(&mut files, 0, "sha384", tsa.issue(&token));
    let out = Policy::new(&[&ann])
        .trust(&tsa, None)
        .container(&files, &[]);
    let evidence = out.of(&note).get_object("evidence").expect("evidence");
    assert_eq!(evidence.get_str("bound"), Some("2026-06-15T00:00:01.004Z"));
}

#[test]
fn a_receipt_from_the_future_is_stale_time() {
    let tsa = Tsa::p256(1);
    let (ann, _, files) = stamped(&tsa, "20270101000001Z");
    let out = Policy::new(&[&ann])
        .trust(&tsa, None)
        .container(&files, &[]);
    assert_eq!(out.errors(), ["E_TIME_STALE"]);
    assert_eq!(out.verdict(), "unverifiable");
    // Without trust in the authority it says nothing.
    let out = Policy::new(&[&ann]).container(&files, &[]);
    assert_eq!(out.verdict(), "valid");
}

#[test]
fn a_contradicted_claim_is_noticed() {
    let tsa = Tsa::p256(1);
    let (ann, note, files) = stamped(&tsa, "20260101000000Z");
    let out = Policy::new(&[&ann])
        .trust(&tsa, None)
        .container(&files, &[]);
    assert_eq!(out.verdict(), "valid");
    assert!(notices(out.of(&note)).contains(&"N_TIME_CLAIM"));
}

#[test]
fn renewal_of_receipts() {
    let old = Tsa::p256(1);
    let new = Tsa::ml_dsa(1);
    let (ann, note, mut files) = stamped(&old, EARLY);
    let policy = Policy::new(&[&ann])
        .trust(&old, Some(PAST))
        .trust(&new, None);
    let out = policy.container(&files, &[]);
    assert_eq!(out.receipts(), ["expired"]);
    assert_eq!(out.of(&note).get("evidence"), Some(&Value::Null));
    assert_eq!(out.verdict(), "valid");
    // Renewed too late, and in time.
    let mut late = files.clone();
    add_receipt(&mut late, 0, "sha384", &new, LATER);
    assert_eq!(policy.container(&late, &[]).receipts(), ["expired", "good"]);
    add_receipt(&mut files, 0, "sha384", &new, "20260620000000Z");
    let out = policy.container(&files, &[]);
    assert_eq!(out.receipts(), ["good", "good"], "{:?}", out.errors());
    let evidence = out.of(&note).get_object("evidence").expect("evidence");
    assert_eq!(evidence.get_str("bound"), Some(EARLY_BOUND));
    // The bound comes from the classical receipt.
    assert_eq!(evidence.get_str("quantum"), Some("classical"));
    // A renewal covers the earlier receipt: exchanging that one breaks it.
    let mut exchanged = files.clone();
    let (_, _, again) = stamped(&old, "20260614000000Z");
    let receipt = again["signatures/timestamp-1.tsr"].clone();
    let mut attestation = read(&exchanged, ATTESTATION);
    let mut entries = attestation.get_array("timestamps").expect("list").to_vec();
    entries[0] = obj([
        ("digest", d("file", &receipt).into()),
        ("hash", "sha384".into()),
    ]);
    attestation = with(&attestation, "timestamps", entries);
    write(&mut exchanged, ATTESTATION, &attestation);
    exchanged.insert("signatures/timestamp-1.tsr".to_owned(), receipt);
    let out = policy.container(&exchanged, &[]);
    assert_eq!(out.errors(), ["E_TS_IMPRINT"]);
    assert_eq!(out.receipts(), ["expired", "invalid"]);
}

#[test]
fn a_classical_renewal_makes_lattice_evidence_classical() {
    let lattice = Tsa::ml_dsa(1);
    let curve = Tsa::p256(1);
    let (ann, note, mut files) = stamped(&lattice, EARLY);
    add_receipt(&mut files, 0, "sha384", &curve, "20260620000000Z");
    let status = |policy: &Policy, files: &Files| {
        let out = policy.container(files, &[]);
        assert_eq!(out.verdict(), "valid", "{:?}", out.errors());
        out.of(&note)
            .get_object("evidence")
            .and_then(|evidence| evidence.get_str("quantum"))
            .expect("evidence")
            .to_owned()
    };
    let trusted = Policy::new(&[&ann]).trust(&curve, None);
    assert_eq!(
        status(&trusted.clone().trust(&lattice, None), &files),
        "lattice"
    );
    let cut = trusted.trust(&lattice, Some(PAST));
    assert_eq!(status(&cut, &files), "classical");
    let second = Tsa::ml_dsa(2);
    add_receipt(&mut files, 0, "sha384", &second, "20260621000000Z");
    assert_eq!(status(&cut.clone().trust(&second, None), &files), "lattice");
    // A stronger renewal does not make the receipt stronger than it is.
    let hashed = Tsa::slh_dsa(1);
    add_receipt(&mut files, 0, "sha384", &hashed, "20260622000000Z");
    assert_eq!(status(&cut.trust(&hashed, None), &files), "lattice");
}

#[test]
fn hash_based_evidence_is_as_strong_as_its_best_renewal() {
    let first = Tsa::slh_dsa(1);
    let (ann, note, mut files) = stamped(&first, EARLY);
    let mut policy = Policy::new(&[&ann]).trust(&first, Some(PAST));
    for (tsa, at, expected) in [
        (Tsa::p256(1), "20260620000000Z", "classical"),
        (Tsa::ml_dsa(1), "20260621000000Z", "lattice"),
        (Tsa::slh_dsa(2), "20260622000000Z", "hash-based"),
        (Tsa::p256(2), "20260623000000Z", "hash-based"),
    ] {
        add_receipt(&mut files, 0, "sha384", &tsa, at);
        policy = policy.trust(&tsa, None);
        let out = policy.container(&files, &[]);
        assert_eq!(out.verdict(), "valid", "{:?}", out.errors());
        let evidence = out.of(&note).get_object("evidence").expect("evidence");
        assert_eq!(evidence.get_str("quantum"), Some(expected));
    }
}

#[test]
fn hash_renewal_and_the_digest_cutoff() {
    let tsa = Tsa::p256(1);
    let (ann, note, mut files) = stamped(&tsa, EARLY);
    let mut policy = Policy::new(&[&ann]).trust(&tsa, None);
    policy.digest_cutoff = Some(PAST);
    let out = policy.container(&files, &[]);
    assert_eq!(out.errors(), ["E_DIGEST_CUTOFF"]);
    assert_eq!(out.receipts(), ["expired"]);
    add_receipt(&mut files, 0, "sha512", &tsa, "20260620000000Z");
    let out = policy.container(&files, &[]);
    assert_eq!(out.verdict(), "valid", "{:?}", out.errors());
    assert_eq!(out.receipts(), ["good", "good"]);
    assert_eq!(receipt_field(&out, 1, "hash"), "sha512".into());
    let evidence = out.of(&note).get_object("evidence").expect("evidence");
    assert_eq!(evidence.get_str("bound"), Some(EARLY_BOUND));
    // It covers every file outside `signatures/`: none may be added.
    let (_, _, earlier) = stamped(&tsa, "20260610000000Z");
    let mut more = files.clone();
    carry(&mut more, 1, &earlier);
    let out = policy.container(&more, &[]);
    assert!(out.errors().contains(&"E_TS_IMPRINT"));
    // A `sha512` receipt after the cutoff does not help.
    let (_, _, mut late) = stamped(&tsa, EARLY);
    add_receipt(&mut late, 0, "sha512", &tsa, LATER);
    let out = policy.container(&late, &[]);
    assert_eq!(out.errors(), ["E_DIGEST_CUTOFF"]);
    assert_eq!(out.receipts(), ["expired", "good"]);
}

#[test]
fn an_own_hash_renewal_renews_carried_sets() {
    let old = Tsa::p256(1);
    let new = Tsa::p384(1);
    let (ann, note, earlier) = stamped(&old, "20260610000000Z");
    let policy = Policy::new(&[&ann])
        .trust(&old, Some(PAST))
        .trust(&new, None);
    let build = |hash: &str| {
        let mut files = Bundle::new(&ann, &[&ann.rec, &note, &ann.note("n2")]).build();
        carry(&mut files, 1, &earlier);
        add_receipt(&mut files, 0, hash, &new, EARLY);
        policy.container(&files, &[])
    };
    let out = build("sha512");
    assert_eq!(out.receipts(), ["good", "good"], "{:?}", out.errors());
    let evidence = out.of(&note).get_object("evidence").expect("evidence");
    assert_eq!(evidence.get_str("bound"), Some("2026-06-10T00:00:00.001Z"));
    // A `sha384` receipt does not cover the files below `evidence/`.
    let out = build("sha384");
    assert_eq!(out.receipts(), ["good", "expired"]);
    let evidence = out.of(&note).get_object("evidence").expect("evidence");
    assert_eq!(evidence.get_str("bound"), Some(EARLY_BOUND));
}

#[test]
fn malformed_carried_sets_are_left_out() {
    let tsa = Tsa::p256(1);
    let (ann, note, earlier) = stamped(&tsa, EARLY);
    let policy = Policy::new(&[&ann]).trust(&tsa, None);
    let run = |change: &dyn Fn(&mut Files)| {
        let mut files = Bundle::new(&ann, &[&ann.rec, &note]).build();
        carry(&mut files, 1, &earlier);
        carry(&mut files, 2, &earlier);
        change(&mut files);
        policy.container(&files, &[])
    };
    assert_eq!(run(&|_| ()).receipts(), ["good", "good"]);
    let out = run(&|files| drop_file(files, "evidence/2/manifest.json"));
    assert_eq!(out.errors(), ["E_EVIDENCE_SET"]);
    assert_eq!(out.receipts(), ["good"]);
    // The digest of the attestation file and the numbering.
    let out = run(&|files| {
        files.insert("evidence/2/manifest.json".to_owned(), b"{}".to_vec());
    });
    assert_eq!(out.errors(), ["E_EVIDENCE_SET"]);
    let out = run(&|files| carry(files, 4, &earlier));
    assert_eq!(out.errors(), ["E_EVIDENCE_SET"]);
    assert!(out.receipts().is_empty());
    let out = run(&|files| carry(files, 4_000_000_000, &earlier));
    assert_eq!(out.errors(), ["E_EVIDENCE_SET"]);
    // A receipt that is missing is an error of the receipts, not of the set.
    let out = run(&|files| drop_file(files, "evidence/1/timestamp-1.tsr"));
    assert_eq!(out.errors(), ["E_TS_FILE"]);
    assert_eq!(out.receipts(), ["invalid", "good"]);
    // A listed `sha512` receipt has no place in a carried set.
    let mut renewed = earlier.clone();
    add_receipt(&mut renewed, 0, "sha512", &tsa, LATER);
    let out = run(&|files| carry(files, 3, &renewed));
    assert_eq!(out.errors(), ["E_EVIDENCE_SET"]);
    assert_eq!(out.receipts(), ["good", "good"]);
    // A set can be renewed with a further `sha384` receipt.
    let out = run(&|files| add_receipt(files, 1, "sha384", &tsa, LATER));
    assert!(out.errors().is_empty());
    assert_eq!(out.receipts(), ["good", "good", "good"]);
}

#[test]
fn a_revoked_grant_keeps_records_with_earlier_evidence() {
    let tsa = Tsa::p256(1);
    let ann = person(1);
    let bot = inception(3, "agent").build();
    let grant = ann.sign(&ann.envelope(
        "weave.grant",
        "g",
        grant(grant_body(&bot, &["demo.note"], &["accept"], 0)),
    ));
    let act = bot.sign(&bot.agent_envelope("demo.note", "a", note_body(), &grant, &ann));
    let revocation = ann.sign(&ann.envelope("weave.grant", "r", revoke(&grant, PAST)));
    let policy = Policy::new(&[&ann]).trust(&tsa, None);
    let mut files = Bundle::new(&ann, &[&ann.rec, &bot.rec, &grant, &act]).build();
    let run = |files: &Files| {
        let out = policy.container(files, &[&revocation]);
        assert!(out.errors().is_empty(), "{:?}", out.errors());
        let (verdict, error) = outcome(out.of(&act));
        (verdict.to_owned(), error.map(str::to_owned))
    };
    let revoked = Some("E_GRANT_REVOKED".to_owned());
    assert_eq!(run(&files), ("unverifiable".to_owned(), revoked));
    add_receipt(&mut files, 0, "sha384", &tsa, EARLY);
    assert_eq!(run(&files), ("valid".to_owned(), None));
}

// --- material of the command tests ----------------------------------------------------------

/// The command tests have no keys: this test makes their signed material and
/// compares it with the committed file. The new bytes are left in the
/// directory of temporary test files of the build when they differ.
#[test]
fn the_command_material_is_current() {
    let text = |bytes: &[u8]| Value::from(String::from_utf8(bytes.to_vec()).expect("UTF-8"));
    let (ann, note, policy, files) = simple();
    assert_eq!(policy.container(&files, &[]).verdict(), "valid");
    assert_eq!(policy.record(&note, &[&ann.rec]).verdict(), "valid");
    let mut tree = Object::new();
    for (path, bytes) in &files {
        tree.insert(path.as_str(), text(bytes));
    }
    let material = object([
        ("ann", text(&ann.rec.bytes)),
        ("files", tree.into()),
        ("note", text(&note.bytes)),
        ("policy", text(&canonical_object_bytes(&policy.object()))),
    ]);
    let mut bytes = canonical_object_bytes(&material);
    bytes.push(b'\n');
    let committed = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../hyphaweave-verify-rs/tests/v2_material.json"
    );
    if std::fs::read(committed).ok().as_deref() != Some(&bytes) {
        let made = concat!(env!("CARGO_TARGET_TMPDIR"), "/v2_material.json");
        std::fs::write(made, &bytes).expect("write");
        panic!("{committed} is not current; see {made}");
    }
}

// --- robustness ---------------------------------------------------------------------------

#[test]
fn the_work_limit_counts_every_signer_and_receipt() {
    use hyphaweave_verify::v2::limits::MAX_WORK;
    use hyphaweave_verify::v2::record::parse;
    use hyphaweave_verify::v2::work::Work;
    let ann = recoverable(1);
    let content = parse(&ann.rec.bytes).content.expect("event");
    let mut work = Work::default();
    // Three composite signers per file; an identical file counts once.
    let files = MAX_WORK / 3;
    for number in 0..files {
        work.add_record(&number.to_string(), &content);
        work.add_record(&number.to_string(), &content);
    }
    // Two units are left; a receipt has ten.
    assert_eq!(work.check(), Ok(()));
    work.add_receipts(1);
    assert_eq!(work.check(), Err("E_WORK_LIMIT"));
    // A recovery event weighs ten units more for its SLH-DSA signer.
    let back = ann.recovery(1, 5, "planned", unused_recovery(5)).build();
    let content = parse(&back.rec.bytes).content.expect("event");
    let mut work = Work::default();
    work.add_receipts(usize::try_from(MAX_WORK / 10 - 2).expect("small"));
    work.add_record("x", &content);
    assert_eq!(work.check(), Ok(()));
    work.add_receipts(1);
    assert_eq!(work.check(), Err("E_WORK_LIMIT"));
}

/// Damaged receipts, files and archives never panic, and a damaged container
/// is never valid.
#[test]
fn damaged_containers_never_pass() {
    let tsa = Tsa::ml_dsa(1);
    let (ann, _, files) = stamped(&tsa, EARLY);
    let options = Policy::new(&[&ann]).trust(&tsa, None).options(&[]);
    let run = |input: ContainerInput| {
        hyphaweave_verify::v2::verify_container(&input, &options)
            .expect("no I/O error")
            .verdict()
            .is_success()
    };
    assert!(run(ContainerInput::Files(files.clone())));
    for (path, bytes) in &files {
        for index in (0..bytes.len()).step_by(bytes.len() / 60 + 1) {
            let mut changed = files.clone();
            changed.get_mut(path).expect("file")[index] ^= 0x01;
            assert!(!run(ContainerInput::Files(changed)), "{path} {index}");
            let mut cut = files.clone();
            cut.get_mut(path).expect("file").truncate(index);
            assert!(!run(ContainerInput::Files(cut)), "{path} cut at {index}");
        }
    }
    let archive = zip_of(&files);
    for index in (0..archive.len()).step_by(archive.len() / 200 + 1) {
        let mut changed = archive.clone();
        changed[index] ^= 0x01;
        // Some header bytes (dates, attributes) carry no meaning.
        let _ = run(ContainerInput::Zip(changed));
        assert!(!run(ContainerInput::Zip(archive[..index].to_vec())));
    }
}
