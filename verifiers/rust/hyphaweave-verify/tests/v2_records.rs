// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! `weave-record/2`, record targets: signatures and suites (§3), envelopes (§4),
//! policy (§6), grants, consent and erasure (§7), report (§12).

mod v2_support;

use hyphaweave_verify::value::{Object, Value};
use hyphaweave_verify::{b64, json, v2, verify_record, VerifyOptions};
use v2_support::*;

/// Asserts the outcome of a target under a policy and context.
fn expect(policy: &Policy, rec: &Rec, context: &[&Rec], verdict: &str, error: Option<&str>) {
    let out = policy.record(rec, context);
    assert_eq!(out.only(), (verdict, error), "{}", rec.id());
    assert_eq!(out.verdict(), verdict);
}

// --- Appendix A and §3 ------------------------------------------------------------

#[test]
fn appendix_a_worked_values() {
    use hyphaweave_verify::v2::digest::{prefix, purpose_digest, sha384, sha512};
    use hyphaweave_verify::v2::suites::{composite_message, signed_message, Purpose, Suite};
    let spec = include_str!("../../../../spec/weave-record-2.md");
    let appendix = spec.split("## Appendix A").nth(1).expect("appendix");
    let key = Suite::Composite.key_id(&[0; 1984]);
    let record = purpose_digest(prefix::RECORD, b"{}");
    let identity = format!("weave-id:{}", "0".repeat(64));
    let message = signed_message(
        Purpose::Record,
        Suite::Composite,
        &identity,
        Some(&record),
        &key,
        &record,
    );
    assert_eq!(message.len(), 456);
    let inner = composite_message(&message);
    assert_eq!(inner.len(), 127);
    let empty = Value::Array(Vec::new());
    for value in [
        key,
        Suite::SlhDsa.key_id(&[0; 48]),
        record,
        purpose_digest(prefix::MANIFEST, b"{}"),
        purpose_digest(prefix::FILE, b"{}"),
        hex(&sha512(&[&message])),
        hex(&sha384(&[&inner])),
        v2::evidence::evidence_digest(b"{}", &empty),
    ] {
        assert!(appendix.contains(&format!("`{value}`")), "{value}");
    }
}

#[test]
fn code_lists_are_the_registry() {
    use hyphaweave_verify::v2::codes::{INVALID_CODES, LIMITATIONS, NOTICES, UNVERIFIABLE_CODES};
    let registry = include_str!("../../../../spec/error-codes-2.md");
    let rows = |start: &str, word: &str| -> Vec<String> {
        let mut names: Vec<String> = registry
            .lines()
            .filter_map(|line| line.strip_prefix("| `")?.split_once("` | "))
            .filter(|(name, rest)| name.starts_with(start) && rest.starts_with(word))
            .map(|(name, _)| name.to_owned())
            .collect();
        names.sort();
        names
    };
    let sorted = |codes: &[&str]| {
        let mut names: Vec<String> = codes.iter().map(|code| (*code).to_owned()).collect();
        names.sort();
        names
    };
    assert_eq!(sorted(INVALID_CODES), rows("E_", "inv |"));
    assert_eq!(sorted(UNVERIFIABLE_CODES), rows("E_", "unv |"));
    assert_eq!(sorted(NOTICES), rows("N_", ""));
    assert_eq!(sorted(LIMITATIONS), rows("L_", ""));
}

#[test]
fn a_signed_record_is_valid_and_fully_reported() {
    let ann = person(1);
    let rec = ann.note("n1");
    let out = Policy::new(&[&ann]).record(&rec, &[&ann.rec]);
    assert_eq!(out.only(), ("valid", None));
    let entry = out.entry(0);
    assert_eq!(entry.get_str("authentication"), Some("signed"));
    assert_eq!(entry.get_str("quantum"), Some("hybrid"));
    assert_eq!(entry.get_str("digest"), Some(rec.digest.as_str()));
    assert_eq!(entry.get_str("file_digest"), Some(&*rec.file_digest()));
    assert_eq!(notices(entry), ["N_KIND_OPAQUE"]);
    assert_eq!(signature(entry, 0).get_str("key_state"), Some("current"));
    let log = out.log(&ann);
    assert_eq!(log.get_str("head"), Some(ann.rec.digest.as_str()));
    assert_eq!(log.get_str("source"), Some("policy"));
    assert_eq!(log.get_bool("pinned"), Some(false));
    assert_eq!(
        out.limitations(),
        ["L_IDENTITY_FRESHNESS", "L_KIND_OPAQUE", "L_OFFLINE_CONTEXT"]
    );
    let input = out.0.get_object("input").expect("input");
    assert_eq!(input.get_str("digest"), Some(&*plain(&rec.bytes)));
    // A final LF changes the file, not the record.
    let mut bytes = rec.bytes.clone();
    bytes.push(b'\n');
    let again = Policy::new(&[&ann]).record_bytes(&bytes, &[&ann.rec]);
    assert_eq!(again.only(), ("valid", None));
    assert_eq!(again.entry(0).get_str("digest"), Some(&*rec.digest));
    assert_ne!(
        again.entry(0).get_str("file_digest"),
        entry.get_str("file_digest")
    );
}

#[test]
fn each_component_of_the_composite_is_needed() {
    let ann = person(1);
    let policy = Policy::new(&[&ann]);
    let rec = ann.note("n1");
    let check = |rec: &Rec, code: &str| {
        expect(&policy, rec, &[&ann.rec], "invalid", Some(code));
    };
    check(&rec.with_signature(0, |sig| sig[100] ^= 1), "E_SIG_MLDSA");
    check(
        &rec.with_signature(0, |sig| sig[3308] ^= 0x80),
        "E_SIG_MLDSA",
    );
    check(
        &rec.with_signature(0, |sig| sig[3310] ^= 1),
        "E_SIG_ED25519",
    );
    check(
        &rec.with_signature(0, |sig| sig[3372] |= 0xE0),
        "E_SIG_ED25519",
    );
    // A stripped or empty component.
    check(
        &rec.with_signature(0, |sig| sig.truncate(3309)),
        "E_SIG_VALUE",
    );
    check(
        &rec.with_signature(0, |sig| *sig = sig.split_off(3309)),
        "E_SIG_VALUE",
    );
    check(
        &rec.with_signature(0, |sig| sig[..3309].fill(0)),
        "E_SIG_MLDSA",
    );
    check(
        &rec.with_signature(0, |sig| sig[3309..].fill(0)),
        "E_SIG_ED25519",
    );
    // Hint bytes that do not decode, and `z` out of range.
    check(
        &rec.with_signature(0, |sig| sig[3309 - 61..3309].fill(0xFF)),
        "E_SIG_MLDSA",
    );
    check(
        &rec.with_signature(0, |sig| sig[48..3309 - 61].fill(0xFF)),
        "E_SIG_MLDSA",
    );
}

/// Replaces the only signature of a note by one over chosen inputs.
fn forged(ann: &State, value: impl Fn(&Key, &str) -> Vec<u8>) -> Rec {
    let rec = ann.note("n1");
    let key = ann.key("record");
    rec.with_signature(0, |sig| *sig = value(&key, &rec.digest))
}

#[test]
fn components_sign_the_composite_input_with_its_context() {
    let ann = person(1);
    let policy = Policy::new(&[&ann]);
    let label: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
    let wrong_context = forged(&ann, |key, digest| {
        let input = composite_input(&message(
            "record",
            key,
            ann.identity(),
            &ann.rec.digest,
            digest,
        ));
        key.sign_parts(&input, b"", &input)
    });
    expect(
        &policy,
        &wrong_context,
        &[&ann.rec],
        "invalid",
        Some("E_SIG_MLDSA"),
    );
    // An Ed25519 signature over M itself is not one over M'.
    let bare = forged(&ann, |key, digest| {
        let message = message("record", key, ann.identity(), &ann.rec.digest, digest);
        key.sign_parts(&composite_input(&message), label, &message)
    });
    expect(
        &policy,
        &bare,
        &[&ann.rec],
        "invalid",
        Some("E_SIG_ED25519"),
    );
}

#[test]
fn a_signature_is_bound_to_purpose_identity_event_and_object() {
    let ann = person(1);
    let bob = person(2);
    let policy = Policy::new(&[&ann]);
    let event = ann.rec.digest.as_str();
    let other = nothing("other");
    let cases: [(&str, &str, &str, Option<&str>); 6] = [
        ("manifest", ann.identity(), event, None),
        ("identity-event", ann.identity(), event, None),
        ("identity-event", ann.identity(), "-", None),
        ("record", bob.identity(), event, None),
        ("record", ann.identity(), &other, None),
        ("record", ann.identity(), event, Some(&other)),
    ];
    for (purpose, identity, event, digest) in cases {
        let rec = forged(&ann, |key, own| {
            key.sign(&message(
                purpose,
                key,
                identity,
                event,
                digest.unwrap_or(own),
            ))
        });
        expect(&policy, &rec, &[&ann.rec], "invalid", Some("E_SIG_MLDSA"));
    }
    let genuine = forged(&ann, |key, own| {
        key.sign(&message("record", key, ann.identity(), event, own))
    });
    expect(&policy, &genuine, &[&ann.rec], "valid", None);
}

#[test]
fn a_key_signs_only_for_its_purpose_and_identity() {
    let ann = person(1);
    let bob = person(2);
    let policy = Policy::new(&[&ann, &bob]);
    let context = [&ann.rec, &bob.rec];
    let object = ann.envelope("demo.note", "n1", note_body());
    for purpose in ["control", "manifest"] {
        let rec = sign(&object, &[ann.signer(purpose)]);
        expect(&policy, &rec, &context, "invalid", Some("E_SIGNER_KEY"));
    }
    // A key of another identity, and an event of another identity.
    let mut signer = ann.signer("record");
    signer.key = bob.key("record");
    let rec = sign(&object, &[signer]);
    expect(&policy, &rec, &context, "invalid", Some("E_SIGNER_KEY"));
    let mut signer = bob.signer("record");
    signer.identity = ann.identity().to_owned();
    let rec = sign(&object, &[signer]);
    expect(&policy, &rec, &context, "invalid", Some("E_SIGNER_KEY"));
    // An event that is no identity event, and one that is not there.
    let note = ann.note("n0");
    let mut signer = ann.signer("record");
    signer.event = Some(note.digest.clone());
    let rec = sign(&object, &[signer]);
    expect(
        &policy,
        &rec,
        &[&ann.rec, &note],
        "invalid",
        Some("E_SIGNER_KEY"),
    );
    expect(
        &policy,
        &rec,
        &[&ann.rec],
        "unverifiable",
        Some("E_KEY_UNKNOWN"),
    );
}

#[test]
fn unknown_suites_are_refused() {
    let ann = person(1);
    let policy = Policy::new(&[&ann]);
    let rec = ann.note("n1");
    let rename = |suite: &str| {
        let text = String::from_utf8(rec.bytes.clone()).expect("utf-8");
        let text = text.replace(&format!("{COMPOSITE}:"), &format!("{suite}:"));
        policy.record_bytes(text.as_bytes(), &[&ann.rec])
    };
    for suite in ["mldsa65", "ed25519", "slhdsa-sha2-256s", "none"] {
        assert_eq!(rename(suite).only(), ("invalid", Some("E_SUITE_UNKNOWN")));
    }
    // Not the grammar of a key id.
    assert_eq!(rename("MLDSA").only(), ("invalid", Some("E_ENV_SIGNERS")));
    let long = "a".repeat(65);
    assert_eq!(rename(&long).only(), ("invalid", Some("E_ENV_SIGNERS")));
    // An unknown suite beside a good signature is not ignored.
    let mut signers = rec.object.get_array("signers").expect("signers").to_vec();
    signers.push(obj([
        ("event", ann.rec.digest.as_str().into()),
        ("identity", identity_id(2).into()),
        ("key", format!("unknown-suite:{}", "0".repeat(96)).into()),
    ]));
    let rec = Rec::from_object(with(&rec.object, "signers", signers));
    expect(
        &policy,
        &rec,
        &[&ann.rec],
        "invalid",
        Some("E_SUITE_UNKNOWN"),
    );
}

#[test]
fn sigs_match_signers_exactly() {
    let ann = person(1);
    let bob = person(2);
    let policy = Policy::new(&[&ann, &bob]);
    let object = ann.envelope("demo.note", "n1", note_body());
    let rec = sign(&object, &[ann.signer("record"), bob.signer("record")]);
    let context = [&ann.rec, &bob.rec];
    expect(&policy, &rec, &context, "valid", None);
    let sigs = rec.object.get_array("sigs").expect("sigs").to_vec();
    let set = |sigs: Vec<Value>| Rec::from_object(with(&rec.object, "sigs", sigs));
    let [first, second] = sigs.as_slice() else {
        panic!("two signatures");
    };
    for changed in [
        vec![first.clone()],
        vec![second.clone()],
        vec![second.clone(), first.clone()],
        vec![first.clone(), second.clone(), second.clone()],
        vec![],
    ] {
        expect(
            &policy,
            &set(changed),
            &context,
            "invalid",
            Some("E_SIG_MISMATCH"),
        );
    }
    // Every signer counts: one bad signature of two is enough.
    for index in 0..2 {
        let bad = rec.with_signature(index, |sig| sig[0] ^= 1);
        let out = policy.record(&bad, &context);
        assert_eq!(out.only(), ("invalid", Some("E_SIG_MLDSA")));
        assert_eq!(signature_error(out.entry(0), index), Some("E_SIG_MLDSA"));
        assert_eq!(signature_error(out.entry(0), 1 - index), None);
        assert_eq!(out.entry(0).get_str("authentication"), Some("none"));
    }
    // Removing a signer changes the content, so the other signature fails.
    let mut signers = rec.object.get_array("signers").expect("signers").to_vec();
    let own = signers
        .iter()
        .position(|entry| {
            entry
                .as_object()
                .and_then(|entry| entry.get_str("identity"))
                == Some(ann.identity())
        })
        .expect("own entry");
    signers.swap(0, own);
    signers.truncate(1);
    let stripped = with(&rec.object, "signers", signers);
    let stripped = Rec::from_object(with(&stripped, "sigs", vec![sigs[own].clone()]));
    expect(&policy, &stripped, &context, "invalid", Some("E_SIG_MLDSA"));
}

#[test]
fn an_unanchored_cosigner_makes_the_record_unverifiable() {
    let ann = person(1);
    let bob = person(2);
    let object = ann.envelope("demo.note", "n1", note_body());
    let rec = sign(&object, &[ann.signer("record"), bob.signer("record")]);
    let out = Policy::new(&[&ann]).record(&rec, &[&ann.rec, &bob.rec]);
    assert_eq!(out.only(), ("unverifiable", Some("E_IDENTITY_UNTRUSTED")));
    assert_eq!(out.log(&bob).get("root"), Some(&Value::Null));
    assert_eq!(out.log(&bob).get_str("error"), Some("E_IDENTITY_UNTRUSTED"));
    // An invalid outcome wins over an unverifiable one, whatever the order.
    for index in 0..2 {
        let bad = rec.with_signature(index, |sig| sig[0] ^= 1);
        let out = Policy::new(&[&ann]).record(&bad, &[]);
        assert_eq!(out.only(), ("unverifiable", Some("E_KEY_UNKNOWN")));
        let out = Policy::new(&[&ann]).record(&bad, &[&ann.rec, &bob.rec]);
        assert_eq!(out.only(), ("invalid", Some("E_SIG_MLDSA")));
    }
}

#[test]
fn library_suites_match_the_documented_sizes() {
    use hyphaweave_verify::v2::suites::Suite;
    assert_eq!(
        Suite::Composite.public_key_len(),
        composite(11).public.len()
    );
    assert_eq!(Suite::SlhDsa.public_key_len(), slh(1).public.len());
    assert_eq!(
        Suite::Composite.key_id(&composite(11).public),
        composite(11).id
    );
    let message = b"message";
    let signature = slh(1).sign(message);
    assert_eq!(signature.len(), Suite::SlhDsa.signature_len());
    let public = &slh(1).public;
    assert_eq!(Suite::SlhDsa.verify(public, message, &signature), Ok(()));
    assert_eq!(
        Suite::SlhDsa.verify(public, b"other", &signature),
        Err("E_SIG_SLHDSA")
    );
    // Wrong lengths are refused and never reach a library.
    for suite in Suite::ALL {
        for length in [0, 1, suite.signature_len() - 1, suite.signature_len() + 1] {
            assert_eq!(
                suite.verify(public, message, &vec![0; length]),
                Err("E_SIG_VALUE")
            );
        }
        assert!(suite
            .verify(&[], message, &vec![0; suite.signature_len()])
            .is_err());
    }
}

// --- §4 ---------------------------------------------------------------------------

/// The code of an unsigned or broken object as a target.
fn code_of(object: &Object) -> String {
    let ann = person(1);
    let out = Policy::new(&[&ann]).record(&Rec::from_object(object.clone()), &[&ann.rec]);
    out.only().1.unwrap_or("valid").to_owned()
}

#[test]
fn envelope_defects_have_the_code_of_their_member() {
    let ann = person(1);
    let good = ann.note("n1").object;
    assert_eq!(code_of(&good), "valid");
    let set = |name: &str, value: Value| code_of(&with(&good, name, value));
    assert_eq!(set("format", "weave-record/1".into()), "E_ENV_FORMAT");
    assert_eq!(set("format", 2.into()), "E_ENV_FORMAT");
    assert_eq!(code_of(&good.without("format")), "E_ENV_FORMAT");
    for name in [
        "kind",
        "origin",
        "id",
        "stage",
        "actor",
        "recorded_at",
        "body",
        "signers",
        "sigs",
    ] {
        assert_eq!(
            code_of(&good.without(name)),
            "E_ENV_MISSING_FIELD",
            "{name}"
        );
        // A missing member comes before an unknown one.
        let both = with(&good.without(name), "extra", 1);
        assert_eq!(code_of(&both), "E_ENV_MISSING_FIELD", "{name}");
    }
    assert_eq!(set("extra", 1.into()), "E_ENV_UNKNOWN_FIELD");
    assert_eq!(set("kind", "Demo".into()), "E_ENV_KIND_SYNTAX");
    assert_eq!(set("id", "".into()), "E_ENV_ID");
    assert_eq!(set("stage", "done".into()), "E_ENV_STAGE");
    assert_eq!(
        set("recorded_at", "2026-06-01T00:00:00Z".into()),
        "E_ENV_TIME"
    );
    assert_eq!(set("occurred_at", Value::Null), "E_ENV_TIME");
    assert_eq!(set("refs", Value::Null), "E_ENV_REFS");
    assert_eq!(set("labels", Value::Null), "E_ENV_LABELS");
    assert_eq!(set("salt", "abc".into()), "E_ENV_SALT");
    assert_eq!(set("body", list([])), "E_ENV_BODY");
    assert_eq!(set("signers", Value::Null), "E_ENV_SIGNERS");
    assert_eq!(set("sigs", Value::Null), "E_ENV_SIGS");
    let v1_key = "ed25519:00000000000000000000000000000000";
    assert_eq!(
        code_of(&with_in(&good, "origin", "instance", v1_key)),
        "E_ENV_ORIGIN"
    );
    assert_eq!(
        code_of(&with_in(&good, "origin", "extra", 1)),
        "E_ENV_ORIGIN"
    );
    assert_eq!(
        code_of(&with_in(&good, "actor", "identity", "x")),
        "E_ENV_ACTOR"
    );
    assert_eq!(
        code_of(&with_in(&good, "actor", "model", "a/b@1")),
        "E_ENV_ACTOR"
    );
    // Table order: the earlier member decides.
    let two = with(&with(&good, "id", ""), "stage", "done");
    assert_eq!(code_of(&two), "E_ENV_ID");
}

#[test]
fn signer_lists_are_strict() {
    let ann = person(1);
    let bob = person(2);
    let object = ann.envelope("demo.note", "n1", note_body());
    let rec = sign(&object, &[ann.signer("record"), bob.signer("record")]);
    let signers = rec.object.get_array("signers").expect("signers").to_vec();
    let set = |signers: Vec<Value>| code_of(&with(&rec.object, "signers", signers));
    assert_eq!(
        set(vec![signers[1].clone(), signers[0].clone()]),
        "E_ENV_SIGNERS"
    );
    assert_eq!(
        set(vec![signers[0].clone(), signers[0].clone()]),
        "E_ENV_SIGNERS"
    );
    // The actor is not among the signers.
    let foreign = sign(&object, &[bob.signer("record")]);
    assert_eq!(code_of(&foreign.object), "E_ENV_SIGNERS");
    // One identity twice, with two keys.
    let twice = sign(&object, &[ann.signer("record"), ann.signer("manifest")]);
    assert_eq!(code_of(&twice.object), "E_ENV_SIGNERS");
    // `event` is null outside an identity event.
    let mut signer = ann.signer("record");
    signer.event = None;
    assert_eq!(code_of(&sign(&object, &[signer]).object), "E_ENV_SIGNERS");
    // Five signers.
    let five: Vec<State> = (1..=5).map(person).collect();
    let five: Vec<Signer> = five.iter().map(|state| state.signer("record")).collect();
    assert_eq!(code_of(&sign(&object, &five).object), "E_ENV_SIGNERS");
    // Rule 1 and the rule for unsigned records.
    assert_eq!(code_of(&unsigned(&object).object), "E_SIG_REQUIRED");
    let proposed = unsigned(&with(&object, "stage", "proposed"));
    assert_eq!(code_of(&proposed.object), "E_SIG_ABSENT");
}

#[test]
fn signature_values_are_strict_base64url() {
    let ann = person(1);
    let rec = ann.note("n1");
    let entry = rec.object.get_array("sigs").expect("sigs")[0]
        .as_object()
        .expect("entry")
        .clone();
    let value = entry.get_str("value").expect("value").to_owned();
    let set = |value: String| {
        let sigs = vec![with(&entry, "value", value).into()];
        code_of(&with(&rec.object, "sigs", sigs))
    };
    assert_eq!(set(value.clone()), "valid");
    assert_eq!(set(format!("{value}=")), "E_SIG_VALUE");
    assert_eq!(set(format!("{value}A")), "E_SIG_VALUE");
    assert_eq!(set(format!("+{}", &value[1..])), "E_SIG_VALUE");
    assert_eq!(set(String::new()), "E_SIG_VALUE");
    // 3373 octets leave four unused bits in the last character.
    assert_eq!(value.len(), 4498);
    let last = value.chars().last().expect("last");
    let spoilt = ((last as u8) + 1) as char;
    assert_eq!(set(format!("{}{spoilt}", &value[..4497])), "E_SIG_VALUE");
    let extra = with(&entry, "alg", "x");
    assert_eq!(
        code_of(&with(&rec.object, "sigs", vec![extra.into()])),
        "E_ENV_SIGS"
    );
}

#[test]
fn kinds_and_stages() {
    let ann = person(1);
    let kind = |kind: &str, stage: &str| {
        let object = with(&ann.envelope(kind, "n1", note_body()), "stage", stage);
        code_of(&ann.sign(&object).object)
    };
    assert_eq!(
        kind("weave.key.declared", "accepted"),
        "E_KIND_UNREGISTERED"
    );
    assert_eq!(kind("weave.seal", "accepted"), "E_KIND_BODY_SCHEMA");
    assert_eq!(kind("weave.seal", "proposed"), "E_ENV_STAGE");
    for stage in [
        "proposed",
        "accepted",
        "rejected",
        "withdrawn",
        "superseded",
    ] {
        assert_eq!(kind("demo.note", stage), "valid");
    }
    // An unregistered kind is judged at R4, after the signatures' form.
    let unsigned = unsigned(&ann.envelope("weave.other", "n1", note_body()));
    assert_eq!(code_of(&unsigned.object), "E_SIG_REQUIRED");
}

#[test]
fn malformed_files() {
    let ann = person(1);
    let policy = Policy::new(&[&ann]);
    let code = |bytes: &[u8]| {
        let out = policy.record_bytes(bytes, &[]);
        assert_eq!(out.only().0, "invalid");
        assert_eq!(out.limitations(), ["L_OFFLINE_CONTEXT"]);
        assert!(out.identities().is_empty());
        out.only().1.expect("code").to_owned()
    };
    assert_eq!(code(b""), "E_JSON_INVALID");
    assert_eq!(code(b"[]"), "E_JSON_INVALID");
    assert_eq!(code(b"\xEF\xBB\xBF{}"), "E_JSON_INVALID");
    assert_eq!(code(b"{\"a\":\xFF}"), "E_JSON_INVALID");
    assert_eq!(code(b"{\"a\":1,\"a\":1}"), "E_JSON_DUPLICATE_KEY");
    assert_eq!(code(b"{\"a\":1.5}"), "E_JSON_NUMBER_NOT_INTEGER");
    assert_eq!(code(b"{\"a\":9007199254740992}"), "E_JSON_NUMBER_RANGE");
    assert_eq!(code(b"{\"a\":\"\\ud800\"}"), "E_JSON_LONE_SURROGATE");
    assert_eq!(code(b"{ }"), "E_JSON_NOT_CANONICAL");
    assert_eq!(code(b"{}\n\n"), "E_JSON_NOT_CANONICAL");
    assert_eq!(code(b"{}\n"), "E_ENV_FORMAT");
    let deep = format!("{{\"a\":{}{}}}", "[".repeat(100_000), "]".repeat(100_000));
    assert_eq!(code(deep.as_bytes()), "E_JSON_SIZE");
    // A file above the limit has no digest and no size in the report.
    let out = policy.record_bytes(&vec![b' '; 1_048_577], &[]);
    assert_eq!(out.only(), ("invalid", Some("E_JSON_SIZE")));
    assert_eq!(out.entry(0).get("file_digest"), Some(&Value::Null));
    let input = out.0.get_object("input").expect("input");
    assert_eq!(input.get("size"), Some(&Value::Null));
    assert_eq!(input.get("digest"), Some(&Value::Null));
}

/// Changes every byte of a record in turn: nothing panics, and no change of
/// the signed file stays valid.
#[test]
fn no_changed_byte_is_accepted() {
    let ann = person(1);
    let policy = Policy::new(&[&ann]);
    let options = policy.options(&[&ann.rec]);
    let rec = ann.note("n1");
    for index in 0..rec.bytes.len() {
        // The signature value is long; every 50th character is enough.
        if index > 1500 && index % 50 != 0 && index + 200 < rec.bytes.len() {
            continue;
        }
        for mask in [0x01, 0x80] {
            let mut bytes = rec.bytes.clone();
            bytes[index] ^= mask;
            let report = v2::verify_record(&bytes, &options);
            assert!(!report.verdict().is_success(), "byte {index}");
        }
        let report = v2::verify_record(&rec.bytes[..index], &options);
        assert!(!report.verdict().is_success(), "prefix {index}");
    }
}

#[test]
fn references_and_their_states() {
    let ann = person(1);
    let policy = Policy::new(&[&ann]);
    let source = ann.note("source");
    let broken = ann.note("broken").with_signature(0, |sig| sig[0] ^= 1);
    let entry = |rel: &str, target: Value| obj([("rel", rel.into()), ("ref", target)]);
    let edit = |rec: &Rec, name: &str, value: Value| -> Value {
        with(rec.reference().as_object().expect("reference"), name, value).into()
    };
    let v1 = obj([
        ("digest", format!("sha256:{}", "0".repeat(64)).into()),
        ("id", "old".into()),
        (
            "origin",
            obj([
                ("instance", format!("ed25519:{}", "0".repeat(32)).into()),
                ("project", "demo".into()),
            ]),
        ),
    ]);
    let refs = list([
        entry("supersedes", source.reference()),
        entry("supersedes", broken.reference()),
        entry("supersedes", edit(&source, "digest", nothing("x").into())),
        entry("supersedes", edit(&source, "id", "absent".into())),
        entry("migrated_from", v1.clone()),
    ]);
    // The last-but-one names a digest that exists under another id.
    let object = ann.envelope("demo.note", "n1", note_body());
    let rec = ann.sign(&with(&object, "refs", refs.clone()));
    let context = [&ann.rec, &source, &broken];
    let out = policy.record(&rec, &context);
    assert_eq!(out.only(), ("invalid", Some("E_DEP_MISMATCH")));
    let mut items = refs.as_array().expect("refs").to_vec();
    let mut absent = edit(&source, "id", "absent".into());
    absent = with(absent.as_object().expect("ref"), "digest", nothing("y")).into();
    items[3] = entry("supersedes", absent);
    let rec = ann.sign(&with(&object, "refs", items.clone()));
    let out = policy.record(&rec, &context);
    assert_eq!(out.only(), ("valid", None));
    let states: Vec<&str> = out
        .entry(0)
        .get_array("refs")
        .expect("refs")
        .iter()
        .filter_map(|entry| entry.as_object()?.get_str("state"))
        .collect();
    assert_eq!(
        states,
        ["found", "unverifiable", "unverifiable", "missing", "v1"]
    );
    assert!(notices(out.entry(0)).contains(&"N_LABEL_UNCHECKED"));
    // Shape: duplicates, mixed forms, other algorithms, foreign hints.
    let shape = |items: Vec<Value>| code_of(&with(&rec.object, "refs", items));
    assert_eq!(
        shape(vec![items[0].clone(), items[0].clone()]),
        "E_ENV_REFS"
    );
    let mixed = with(v1.as_object().expect("v1"), "digest", nothing("z"));
    assert_eq!(shape(vec![entry("supersedes", mixed.into())]), "E_ENV_REFS");
    let sha512 = format!("sha512:{}", "0".repeat(128));
    let other = edit(&source, "digest", sha512.into());
    assert_eq!(shape(vec![entry("supersedes", other)]), "E_ENV_REFS");
    let hint = edit(&source, "hints", list(["https://example.org/ü".into()]));
    assert_eq!(shape(vec![entry("supersedes", hint)]), "E_ENV_REFS");
}

/// A labelled record.
fn labelled(state: &State, id: &str, labels: Value, refs: Vec<Value>) -> Rec {
    let object = with(
        &state.envelope("demo.note", id, note_body()),
        "labels",
        labels,
    );
    let object = with(&object, "salt", b64::encode(&[7; 32]));
    state.sign(&with(&object, "refs", refs))
}

#[test]
fn labels_propagate() {
    let ann = person(1);
    let policy = Policy::new(&[&ann]);
    let level = |level: &str| obj([("sensitivity", level.into())]);
    let source = labelled(&ann, "source", level("personal"), Vec::new());
    let from = |target: &Rec| {
        vec![obj([
            ("rel", "derived_from".into()),
            ("ref", target.reference()),
        ])]
    };
    let context = [&ann.rec, &source];
    let low = labelled(&ann, "low", level("internal"), from(&source));
    expect(
        &policy,
        &low,
        &context,
        "invalid",
        Some("E_LABEL_DOWNGRADE"),
    );
    let same = labelled(&ann, "same", level("personal"), from(&source));
    expect(&policy, &same, &context, "valid", None);
    // The verdict of the source does not matter.
    let spoilt = source.with_signature(0, |sig| sig[0] ^= 1);
    expect(
        &policy,
        &low,
        &[&ann.rec, &spoilt],
        "invalid",
        Some("E_LABEL_DOWNGRADE"),
    );
    let out = policy.record(&low, &[&ann.rec]);
    assert!(notices(out.entry(0)).contains(&"N_LABEL_UNCHECKED"));
    assert!(out.limitations().contains(&"L_LABELS_ARE_CLAIMS"));
    // The salt is required from `personal` up, and has 32 octets.
    assert_eq!(code_of(&same.object.without("salt")), "E_ENV_SALT");
    let short = with(&same.object, "salt", b64::encode(&[7; 16]));
    assert_eq!(code_of(&short), "E_ENV_SALT");
    let licence = |text: &str| {
        let rec = labelled(&ann, "l", obj([("licence", text.into())]), Vec::new());
        code_of(&rec.object)
    };
    assert_eq!(licence("MIT\tOR\r\nApache-2.0"), "valid");
    assert_eq!(licence("MIT\u{b}OR Apache-2.0"), "E_ENV_LABELS");
    assert_eq!(licence("MIT\u{a0}OR Apache-2.0"), "E_ENV_LABELS");
    let nested = |depth: usize| format!("{}MIT{}", "(".repeat(depth), ")".repeat(depth));
    assert_eq!(licence(&nested(16)), "valid");
    assert_eq!(licence(&nested(17)), "E_ENV_LABELS");
}

// --- §5.8, §6 -----------------------------------------------------------------------

#[test]
fn suite_states_of_the_policy() {
    let ann = person(1);
    let rec = ann.note("n1");
    let run = |state, cutoff, slh| {
        let mut policy = Policy::new(&[&ann]);
        policy.composite = (state, cutoff);
        policy.slh = (slh, None);
        policy.record(&rec, &[&ann.rec])
    };
    let out = run("prohibited", None, "approved");
    assert_eq!(out.only(), ("unverifiable", Some("E_SUITE_PROHIBITED")));
    let out = run("deprecated", None, "prohibited");
    assert_eq!(out.only(), ("valid", None));
    assert!(notices(out.entry(0)).contains(&"N_SUITE_DEPRECATED"));
    assert_eq!(
        run("deprecated", Some(FUTURE), "approved").verdict(),
        "valid"
    );
    for cutoff in [PAST, NOW] {
        let out = run("deprecated", Some(cutoff), "approved");
        assert_eq!(out.only(), ("unverifiable", Some("E_SUITE_CUTOFF")));
    }
    // A bad signature is invalid in every state.
    let mut policy = Policy::new(&[&ann]);
    policy.composite = ("prohibited", None);
    let bad = rec.with_signature(0, |sig| sig[0] ^= 1);
    expect(&policy, &bad, &[&ann.rec], "invalid", Some("E_SIG_MLDSA"));
}

#[test]
fn policy_files_are_checked_strictly() {
    let ann = person(1);
    let good = Policy::new(&[&ann, &person(2)]).object();
    let parse =
        |object: &Object| v2::Options::new(&json::canonical_object_bytes(object), None).is_ok();
    assert!(parse(&good));
    // Not in canonical form, but the same policy digest.
    let spaced = String::from_utf8(json::canonical_object_bytes(&good))
        .expect("utf-8")
        .replace(":[", " : [");
    let options = v2::Options::new(spaced.as_bytes(), None).expect("policy");
    let plain_options = Policy::new(&[&ann, &person(2)]).options(&[]);
    assert_eq!(options.policy().digest, plain_options.policy().digest);
    for name in [
        "format",
        "version",
        "evaluation_time",
        "suites",
        "digest_cutoff",
        "anchors",
        "tsa",
    ] {
        assert!(!parse(&good.without(name)), "{name}");
    }
    assert!(!parse(&with(&good, "extra", 1)));
    assert!(!parse(&with(&good, "version", 0)));
    assert!(!parse(&with(&good, "format", "weave-policy/2")));
    let mut anchors = good.get_array("anchors").expect("anchors").to_vec();
    anchors.reverse();
    assert!(!parse(&with(&good, "anchors", anchors.clone())));
    anchors[1] = anchors[0].clone();
    assert!(!parse(&with(&good, "anchors", anchors)));
    let state = |state: &str, cutoff: Value| {
        let value = obj([("cutoff", cutoff), ("state", state.into())]);
        parse(&with_in(&good, "suites", SLH, value))
    };
    assert!(state("deprecated", PAST.into()));
    assert!(!state("approved", PAST.into()));
    assert!(!state("prohibited", PAST.into()));
    assert!(!state("unknown", Value::Null));
    assert!(!parse(&with_in(&good, "suites", "other", Value::Null)));
    let one = good.get_object("suites").expect("suites").without(SLH);
    assert!(!parse(&with(&good, "suites", one)));
    assert!(v2::Options::new(b"{\"a\":1,\"a\":1}", None).is_err());
    assert!(v2::Options::new(&vec![b' '; 1_048_577], None).is_err());
}

#[test]
fn context_files_are_operator_inputs() {
    let ann = person(1);
    let policy = json::canonical_object_bytes(&Policy::new(&[&ann]).object());
    let options = |files: &[Vec<u8>]| v2::Options::new(&policy, Some(files));
    assert!(options(&[]).is_ok());
    assert!(options(&[ann.rec.bytes.clone(), ann.rec.bytes.clone()]).is_ok());
    assert!(options(&[b"{}".to_vec()]).is_err());
    // A bad signature is no defect of R1-R4.
    assert!(options(&[ann.rec.with_signature(0, |sig| sig[0] ^= 1).bytes]).is_ok());
    // The digest cutoff ends every use of a context and of a record target.
    let mut late = Policy::new(&[&ann]);
    late.digest_cutoff = Some(PAST);
    let bytes = json::canonical_object_bytes(&late.object());
    assert!(v2::Options::new(&bytes, Some(&[])).is_err());
    let out = late.record(&ann.note("n1"), &[]);
    assert_eq!(out.only(), ("unverifiable", Some("E_DIGEST_CUTOFF")));
    assert!(out.identities().is_empty());
    assert_eq!(out.limitations(), ["L_OFFLINE_CONTEXT"]);
    late.digest_cutoff = Some(FUTURE);
    expect(&late, &ann.note("n1"), &[&ann.rec], "valid", None);
}

#[test]
fn versions_are_never_mixed() {
    let ann = person(1);
    let rec = ann.note("n1");
    let v1 = verify_record(&rec.bytes, &VerifyOptions::new()).expect("report");
    assert_eq!(v1.verdict.as_str(), "invalid");
    let v1_record = include_bytes!("../../../../vectors/README.md");
    let out = Policy::new(&[]).record_bytes(v1_record, &[]);
    assert_eq!(out.only().0, "invalid");
    assert_eq!(
        code_of(&with(&rec.object, "format", "weave-record/1")),
        "E_ENV_FORMAT"
    );
}

// --- §7.1–§7.5 ------------------------------------------------------------------------

/// A person, an agent, and a grant to the agent.
struct Delegation {
    ann: State,
    bot: State,
    grant: Rec,
    policy: Policy,
}

fn delegation() -> Delegation {
    let ann = person(1);
    let bot = inception(3, "agent").build();
    let body = grant_body(
        &bot,
        &["demo.note", "weave.erasure"],
        &["propose", "accept"],
        0,
    );
    let grant = ann.sign(&ann.envelope("weave.grant", "grant", grant(body)));
    Delegation {
        policy: Policy::new(&[&ann]),
        ann,
        bot,
        grant,
    }
}

impl Delegation {
    fn note(&self) -> Rec {
        self.bot.sign(&self.bot.agent_envelope(
            "demo.note",
            "a1",
            note_body(),
            &self.grant,
            &self.ann,
        ))
    }

    /// The outcome of the agent's note with further context.
    fn run(&self, more: &[&Rec]) -> Out {
        let mut context = vec![&self.ann.rec, &self.bot.rec, &self.grant];
        context.extend(more);
        self.policy.record(&self.note(), &context)
    }

    /// The same note under another grant body.
    fn with_grant(&self, body: Object) -> Out {
        let grant = self
            .ann
            .sign(&self.ann.envelope("weave.grant", "grant", grant(body)));
        let rec = self.bot.sign(&self.bot.agent_envelope(
            "demo.note",
            "a1",
            note_body(),
            &grant,
            &self.ann,
        ));
        self.policy
            .record(&rec, &[&self.ann.rec, &self.bot.rec, &grant])
    }
}

#[test]
fn a_grant_introduces_and_authorises_an_agent() {
    let given = delegation();
    let out = given.run(&[]);
    assert_eq!(out.only(), ("valid", None));
    assert!(notices(out.entry(0)).contains(&"N_NO_HUMAN_SIGNATURE"));
    assert_eq!(out.log(&given.bot).get_str("source"), Some("grant"));
    let missing = given
        .policy
        .record(&given.note(), &[&given.ann.rec, &given.bot.rec]);
    assert_eq!(missing.only(), ("unverifiable", Some("E_DEP_MISSING")));
    // A grant by somebody without an anchor introduces nobody.
    let out = Policy::new(&[]).record(
        &given.note(),
        &[&given.ann.rec, &given.bot.rec, &given.grant],
    );
    assert_eq!(out.only(), ("unverifiable", Some("E_DEP_NOT_VALID")));
    // §5.6 (c): the log of the agent is reported as consistent.
    let out = given
        .policy
        .record(&given.bot.rec, &[&given.ann.rec, &given.grant]);
    assert_eq!(out.only(), ("valid", None));
    let out = given.policy.record(&given.bot.rec, &[&given.ann.rec]);
    assert_eq!(out.only(), ("unverifiable", Some("E_IDENTITY_UNTRUSTED")));
    // The grant is not enough for a record that does not cite it.
    let object = with(
        &given.bot.envelope("demo.note", "x", note_body()),
        "actor",
        obj([
            ("identity", given.ann.identity().into()),
            ("type", "human".into()),
        ]),
    );
    let rec = sign(
        &object,
        &[given.ann.signer("record"), given.bot.signer("record")],
    );
    let out = given
        .policy
        .record(&rec, &[&given.ann.rec, &given.bot.rec, &given.grant]);
    assert_eq!(out.only(), ("unverifiable", Some("E_IDENTITY_UNTRUSTED")));
}

#[test]
fn grant_coverage() {
    let given = delegation();
    let body = |kinds: &[&str], actions: &[&str]| grant_body(&given.bot, kinds, actions, 0);
    let code = |body: Object| {
        let out = given.with_grant(body);
        out.only().1.unwrap_or("valid").to_owned()
    };
    assert_eq!(code(body(&["demo.note"], &["accept"])), "valid");
    assert_eq!(code(body(&["demo.other"], &["accept"])), "E_GRANT_SCOPE");
    assert_eq!(code(body(&["demo.note"], &["propose"])), "E_GRANT_SCOPE");
    let other = grant_body(&person(2), &["demo.note"], &["accept"], 0);
    assert_eq!(code(other), "E_GRANT_GRANTEE");
    let until = |text: &str| with(&body(&["demo.note"], &["accept"]), "valid_until", text);
    assert_eq!(code(until(FUTURE)), "valid");
    assert_eq!(code(until(PAST)), "E_GRANT_EXPIRED");
    // `evaluation_time < valid_until` is strict.
    assert_eq!(code(until(NOW)), "E_GRANT_EXPIRED");
    // Body schema: the dependency is then not well-formed, so the grant is a
    // target here.
    let shape = |body: Object| {
        let ann = &given.ann;
        code_of(
            &ann.sign(&ann.envelope("weave.grant", "g", grant(body)))
                .object,
        )
    };
    assert_eq!(shape(body(&["demo.note"], &["accept"])), "valid");
    assert_eq!(shape(body(&[], &["accept"])), "E_KIND_BODY_SCHEMA");
    assert_eq!(
        shape(body(&["demo.note", "demo.note"], &["accept"])),
        "E_KIND_BODY_SCHEMA"
    );
    assert_eq!(
        shape(body(&["demo.note"], &["grant"])),
        "E_KIND_BODY_SCHEMA"
    );
    let good = body(&["demo.note"], &["accept"]);
    assert_eq!(shape(with(&good, "depth", 8)), "E_KIND_BODY_SCHEMA");
    assert_eq!(shape(with(&good, "extra", 1)), "E_KIND_BODY_SCHEMA");
    assert_eq!(shape(good.without("remedy")), "E_KIND_BODY_SCHEMA");
}

#[test]
fn an_anchor_beats_the_inception_named_by_a_grant() {
    let given = delegation();
    // Another log with the identity id of the agent.
    let mut other = inception(4, "agent");
    other.identity = given.bot.identity().to_owned();
    let other = other.build();
    let policy = Policy::new(&[&given.ann, &other]);
    let context = [&given.ann.rec, &given.bot.rec, &given.grant, &other.rec];
    let out = policy.record(&given.note(), &context);
    assert_eq!(out.only(), ("invalid", Some("E_GRANT_GRANTEE")));
}

#[test]
fn delegation_stays_within_the_parent() {
    let given = delegation();
    let (ann, bot) = (&given.ann, &given.bot);
    let sub = inception(5, "agent").build();
    let root_body = grant_body(bot, &["demo.note", "weave.grant"], &["accept"], 2);
    let root_body = with(&root_body, "valid_until", FUTURE);
    let root = ann.sign(&ann.envelope("weave.grant", "root", grant(root_body)));
    let child = |body: Object| {
        bot.sign(&bot.agent_envelope("weave.grant", "child", grant(body), &root, ann))
    };
    let good = grant_body(&sub, &["demo.note"], &["accept"], 1);
    let good = with(&good, "valid_until", FUTURE);
    let context = [&ann.rec, &bot.rec, &sub.rec, &root];
    let code = |body: Object| {
        let out = given.policy.record(&child(body), &context);
        out.only().1.unwrap_or("valid").to_owned()
    };
    assert_eq!(code(good.clone()), "valid");
    assert_eq!(code(with(&good, "depth", 2)), "E_GRANT_EXCEEDS");
    assert_eq!(
        code(with(&good, "valid_until", Value::Null)),
        "E_GRANT_EXCEEDS"
    );
    assert_eq!(
        code(with(&good, "scope", list(["more".into()]))),
        "E_GRANT_EXCEEDS"
    );
    let more = list(["accept".into(), "propose".into()]);
    assert_eq!(code(with(&good, "actions", more)), "E_GRANT_EXCEEDS");
    assert_eq!(
        code(with(&good, "kinds", list(["demo.x".into()]))),
        "E_GRANT_EXCEEDS"
    );
    // The sub-agent's note, its principal, and a revocation of the root.
    let link = child(good);
    let note = |principal: &State| {
        sub.sign(&sub.agent_envelope("demo.note", "s1", note_body(), &link, principal))
    };
    let mut all = context.to_vec();
    all.push(&link);
    expect(&given.policy, &note(ann), &all, "valid", None);
    expect(
        &given.policy,
        &note(bot),
        &all,
        "invalid",
        Some("E_GRANT_PRINCIPAL"),
    );
    let revocation = ann.sign(&ann.envelope("weave.grant", "rev", revoke(&root, PAST)));
    all.push(&revocation);
    // The parent of the note's grant is no longer valid, so step 1 decides.
    let out = given.policy.record(&note(ann), &all);
    assert_eq!(out.only(), ("unverifiable", Some("E_DEP_NOT_VALID")));
}

#[test]
fn only_the_granter_revokes() {
    let given = delegation();
    let ann = &given.ann;
    let revocation = |state: &State, at: &str| {
        state.sign(&state.envelope("weave.grant", "rev", revoke(&given.grant, at)))
    };
    let out = given.run(&[&revocation(ann, PAST)]);
    assert_eq!(out.only(), ("unverifiable", Some("E_GRANT_REVOKED")));
    assert_eq!(
        given.run(&[&revocation(ann, FUTURE)]).only(),
        ("valid", None)
    );
    // A stranger's revocation is invalid itself and does nothing at all.
    let bob = person(2);
    let foreign = revocation(&bob, PAST);
    let out = given.run(&[&foreign, &bob.rec]);
    assert_eq!(out.only(), ("valid", None));
    assert!(!notices(out.entry(0)).contains(&"N_REVOCATION_IGNORED"));
    let policy = Policy::new(&[ann, &bob]);
    expect(
        &policy,
        &foreign,
        &[&ann.rec, &bob.rec, &given.grant],
        "invalid",
        Some("E_GRANT_REVOKER"),
    );
    // A forged one in the granter's name is only noticed.
    let forged = revocation(ann, PAST).with_signature(0, |sig| sig[0] ^= 1);
    let out = given.run(&[&forged]);
    assert_eq!(out.only(), ("valid", None));
    assert!(notices(out.entry(0)).contains(&"N_REVOCATION_IGNORED"));
    assert!(out.limitations().contains(&"L_REVOCATION_IGNORED"));
    // A damaged copy does not hide the good one (§4.8).
    let good = revocation(ann, PAST);
    for context in [[&forged, &good], [&good, &forged]] {
        let out = given.run(&context);
        assert_eq!(out.only(), ("unverifiable", Some("E_GRANT_REVOKED")));
    }
    // Exactly one signer.
    let object = ann.envelope("weave.grant", "rev", revoke(&given.grant, PAST));
    let two = sign(&object, &[ann.signer("record"), bob.signer("record")]);
    assert_eq!(code_of(&two.object), "E_ENV_SIGNERS");
}

#[test]
fn a_disowned_key_does_not_revoke() {
    let given = delegation();
    let ann = &given.ann;
    let revocation = ann.sign(&ann.envelope("weave.grant", "rev", revoke(&given.grant, PAST)));
    let rotate = |reason: &'static str| {
        let mut event = ann.rotation(91);
        event.cutoffs = vec![(ann.key("record").id.clone(), PAST, reason)];
        event.build()
    };
    // Every signature of the old key needs evidence now, the grant's too, so
    // the grant is signed again with the new key.
    let run = |reason: &'static str| {
        let head = rotate(reason);
        let body = given.grant.object.get_object("body").expect("body").clone();
        let grant = head.sign(&head.envelope("weave.grant", "grant", body));
        let revocation = {
            let object = ann.envelope("weave.grant", "rev", revoke(&grant, PAST));
            ann.sign(&object)
        };
        let note =
            given.bot.sign(
                &given
                    .bot
                    .agent_envelope("demo.note", "a1", note_body(), &grant, ann),
            );
        given.policy.record(
            &note,
            &[&ann.rec, &head.rec, &given.bot.rec, &grant, &revocation],
        )
    };
    let out = run("retired");
    assert_eq!(out.only(), ("unverifiable", Some("E_GRANT_REVOKED")));
    let out = run("compromised");
    assert_eq!(out.only(), ("valid", None));
    assert!(notices(out.entry(0)).contains(&"N_REVOCATION_IGNORED"));
    // The old grant itself lapses with its key.
    let head = rotate("compromised");
    let out = given.run(&[&head.rec, &revocation]);
    assert_eq!(out.only(), ("unverifiable", Some("E_DEP_NOT_VALID")));
}

#[test]
fn issuers_and_classes() {
    let given = delegation();
    let program = inception(6, "program").build();
    let policy = Policy::new(&[&given.ann, &program]);
    let context = [&given.ann.rec, &program.rec, &given.bot.rec];
    let body = || grant(grant_body(&given.bot, &["demo.note"], &["accept"], 0));
    let rec = program.sign(&program.envelope("weave.grant", "g", body()));
    expect(&policy, &rec, &context, "invalid", Some("E_GRANT_ISSUER"));
    // The class of the cited event decides, not the claim in the record.
    let object = with_in(
        &program.envelope("demo.note", "n", note_body()),
        "actor",
        "type",
        "human",
    );
    expect(
        &policy,
        &program.sign(&object),
        &context,
        "invalid",
        Some("E_ACTOR_CLASS"),
    );
    // People do not sign the records of programs, nor programs those of people.
    let object = program.envelope("demo.note", "n", note_body());
    let both = [program.signer("record"), given.ann.signer("record")];
    expect(
        &policy,
        &sign(&object, &both),
        &context,
        "invalid",
        Some("E_ACTOR_CLASS"),
    );
    let object = given.ann.envelope("demo.note", "n", note_body());
    expect(
        &policy,
        &sign(&object, &both),
        &context,
        "invalid",
        Some("E_ACTOR_CLASS"),
    );
    let out = policy.record(&program.note("p"), &context);
    assert_eq!(out.only(), ("valid", None));
    assert!(notices(out.entry(0)).contains(&"N_NO_HUMAN_SIGNATURE"));
}

// --- §7.6 ---------------------------------------------------------------------------

fn consent_body() -> Object {
    object([
        ("data_subject", Value::Null),
        ("purpose", "research".into()),
        ("scope", list(["all".into()])),
        ("terms", Value::Null),
        ("valid_from", PAST.into()),
        ("valid_until", Value::Null),
    ])
}

fn withdrawal(consent: &Rec, at: &str) -> Object {
    object([
        ("at", at.into()),
        ("reason", Value::Null),
        ("revokes", consent.reference()),
    ])
}

#[test]
fn consent_and_its_withdrawal() {
    let ann = person(1);
    let bob = person(2);
    let policy = Policy::new(&[&ann, &bob]);
    let consent = ann.sign(&ann.envelope("weave.consent.granted", "c", consent_body()));
    let rec = labelled(
        &bob,
        "data",
        obj([("consent", consent.reference())]),
        Vec::new(),
    );
    let withdraw = |state: &State, at: &str| {
        let body = withdrawal(&consent, at);
        state.sign(&state.envelope("weave.consent.revoked", "w", body))
    };
    let base = [&ann.rec, &bob.rec, &consent];
    expect(&policy, &rec, &base, "valid", None);
    let with_more = |more: &Rec| {
        let mut context = base.to_vec();
        context.push(more);
        policy.record(&rec, &context)
    };
    let gone = withdraw(&ann, PAST);
    let out = with_more(&gone);
    assert_eq!(out.only(), ("unverifiable", Some("E_CONSENT_REVOKED")));
    assert_eq!(with_more(&withdraw(&ann, FUTURE)).only(), ("valid", None));
    // Only the giver withdraws.
    let foreign = withdraw(&bob, PAST);
    assert_eq!(with_more(&foreign).only(), ("valid", None));
    expect(
        &policy,
        &foreign,
        &base,
        "invalid",
        Some("E_CONSENT_REVOKER"),
    );
    // Without the consent nobody can say who gave it: undecided, whoever signs.
    for withdrawal in [&gone, &foreign] {
        let out = policy.record(&rec, &[&ann.rec, &bob.rec, withdrawal]);
        assert_eq!(out.only(), ("unverifiable", Some("E_CONSENT_UNDECIDED")));
    }
    let out = policy.record(&rec, &[&ann.rec, &bob.rec]);
    assert_eq!(out.only(), ("valid", None));
    assert!(notices(out.entry(0)).contains(&"N_CONSENT_UNRESOLVED"));
    // The label names the consent, never the withdrawal.
    let wrong = labelled(
        &bob,
        "data",
        obj([("consent", gone.reference())]),
        Vec::new(),
    );
    let context = [&ann.rec, &bob.rec, &consent, &gone];
    expect(&policy, &wrong, &context, "invalid", Some("E_DEP_MISMATCH"));
    // Shape and actor.
    let window = with(&consent_body(), "valid_until", RECORDED);
    let window = ann.sign(&ann.envelope("weave.consent.granted", "c", window));
    expect(
        &policy,
        &window,
        &[&ann.rec],
        "invalid",
        Some("E_CONSENT_VALIDITY"),
    );
    let program = inception(6, "program").build();
    let object = program.envelope("weave.consent.granted", "c", consent_body());
    let policy = Policy::new(&[&program]);
    let rec = program.sign(&object);
    expect(
        &policy,
        &rec,
        &[&program.rec],
        "invalid",
        Some("E_CONSENT_ACTOR"),
    );
    // A registered kind carries no consent label.
    let object = ann.envelope("weave.consent.granted", "c", consent_body());
    let object = with(&object, "labels", obj([("consent", consent.reference())]));
    assert_eq!(code_of(&ann.sign(&object).object), "E_ENV_LABELS");
}

// --- §7.7 and §10 -----------------------------------------------------------------

/// An erasure record of `erased` by `state`.
fn erasure(state: &State, erased: &Rec, basis: Value) -> Rec {
    let body = object([
        ("basis", basis),
        ("erased", erased.reference()),
        ("executed_at", Value::Null),
        ("reason", "data-subject-request".into()),
        ("reason_note", Value::Null),
    ]);
    state.sign(&state.envelope("weave.erasure", "erasure", body))
}

fn placeholder(erased: &Rec, attestation: &Rec) -> Rec {
    Rec::from_object(object([
        ("attestation", attestation.reference()),
        ("digest", erased.digest.as_str().into()),
        ("format", "weave-record/2".into()),
        ("id", erased.id().into()),
        ("kind", "weave.erased".into()),
        (
            "origin",
            erased.object.get("origin").expect("origin").clone(),
        ),
    ]))
}

#[test]
fn placeholders_need_their_attestation() {
    let ann = person(1);
    let bob = person(2);
    let policy = Policy::new(&[&ann, &bob]);
    let gone = ann.note("gone");
    let attestation = erasure(&ann, &gone, Value::Null);
    let hole = placeholder(&gone, &attestation);
    let out = policy.record(&hole, &[&ann.rec, &attestation]);
    assert_eq!(out.only(), ("erased", None));
    assert_eq!(out.entry(0).get("stage"), Some(&Value::Null));
    assert_eq!(out.entry(0).get_str("authentication"), Some("none"));
    assert!(notices(out.entry(0)).is_empty());
    expect(
        &policy,
        &hole,
        &[&ann.rec],
        "unverifiable",
        Some("E_DEP_MISSING"),
    );
    let other = placeholder(&ann.note("other"), &attestation);
    expect(
        &policy,
        &other,
        &[&ann.rec, &attestation],
        "invalid",
        Some("E_ERASE_MISMATCH"),
    );
    let foreign = erasure(&bob, &gone, Value::Null);
    let out = policy.record(&placeholder(&gone, &foreign), &[&bob.rec, &foreign]);
    assert_eq!(out.only(), ("erased", None));
    assert_eq!(notices(out.entry(0)), ["N_ERASE_OTHER_PARTY"]);
    // A reference to the erased record.
    let refs = vec![obj([
        ("rel", "supersedes".into()),
        ("ref", gone.reference()),
    ])];
    let object = with(&ann.envelope("demo.note", "n", note_body()), "refs", refs);
    let rec = ann.sign(&object);
    let state = |context: &[&Rec]| {
        let out = policy.record(&rec, context);
        let refs = out.entry(0).get_array("refs").expect("refs").to_vec();
        refs[0]
            .as_object()
            .and_then(|entry| entry.get_str("state"))
            .expect("state")
            .to_owned()
    };
    assert_eq!(state(&[&ann.rec, &hole, &attestation]), "erased");
    assert_eq!(state(&[&ann.rec, &hole]), "unverifiable");
    assert_eq!(state(&[&ann.rec]), "missing");
    // Shape: every defect after `format` has one code.
    let code = |object: &Object| {
        let rec = Rec::from_object(object.clone());
        policy.record(&rec, &[]).only().1.map(str::to_owned)
    };
    let schema = Some("E_KIND_BODY_SCHEMA".to_owned());
    assert_eq!(code(&with(&hole.object, "stage", "accepted")), schema);
    assert_eq!(code(&hole.object.without("digest")), schema);
    assert_eq!(code(&with(&hole.object, "sigs", list([]))), schema);
}

#[test]
fn erasure_by_a_program_needs_a_grant_for_it() {
    let ann = person(1);
    let program = inception(6, "program").build();
    let policy = Policy::new(&[&ann]);
    let gone = ann.note("gone");
    let grant_for = |actions: &[&str]| {
        let body = grant_body(&program, &["weave.erasure"], actions, 0);
        ann.sign(&ann.envelope("weave.grant", "g", grant(body)))
    };
    let run = |grant: &Rec, basis: Value| {
        let rec = erasure(&program, &gone, basis);
        let out = policy.record(&rec, &[&ann.rec, &program.rec, grant]);
        out.only().1.unwrap_or("valid").to_owned()
    };
    let good = grant_for(&["erase"]);
    assert_eq!(run(&good, good.reference()), "valid");
    assert_eq!(run(&good, Value::Null), "E_ERASE_BASIS");
    let accept = grant_for(&["accept"]);
    assert_eq!(run(&accept, accept.reference()), "E_GRANT_SCOPE");
}

#[test]
fn a_seal_as_a_record_target_is_detached() {
    let ann = person(1);
    let policy = Policy::new(&[&ann]);
    let body = |form: &str, blob: Value| {
        object([
            ("blob", blob),
            ("digest", nothing("zip").into()),
            ("form", form.into()),
            ("sealed_format", "weave-record/1".into()),
            ("size", 5.into()),
        ])
    };
    let seal = |body: Object| ann.sign(&ann.envelope("weave.seal", "s", body));
    // The bytes are not at hand for a record target, with or without `blob`.
    for blob in [Value::Null, nothing("blob").into()] {
        let out = policy.record(&seal(body("zip", blob)), &[&ann.rec]);
        assert_eq!(out.only(), ("valid", None));
        assert!(notices(out.entry(0)).contains(&"N_SEAL_DETACHED"));
        assert!(out.limitations().contains(&"L_SEAL_ONLY_BYTES"));
    }
    let tree = seal(body("tree", nothing("blob").into()));
    expect(
        &policy,
        &tree,
        &[&ann.rec],
        "invalid",
        Some("E_KIND_BODY_SCHEMA"),
    );
}
