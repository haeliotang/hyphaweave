// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! External known-answer tests of the `weave-record/2` suites, from
//! `vectors-v2/external/`: Wycheproof and ACVP for ML-DSA-65, ACVP for
//! SLH-DSA-SHA2-192s, and the example of RFC 10073 for the composite.
//!
//! The tests go through the functions the verifier itself uses. The numbers of
//! accepted and refused tests are pinned, so that a test that is skipped or a
//! changed data file fails. `tools/v2/check_kat.py` checks the SHA-256 sums.

use std::path::PathBuf;

use hyphaweave_verify::value::{Object, Value};
use hyphaweave_verify::{b64, ed25519, json, v2};
use v2::digest::sha512;
use v2::suites::{verify_mldsa65, verify_slhdsa, Suite, MLDSA65_PUBLIC_KEY, MLDSA65_SIGNATURE};

fn read(path: &str) -> Vec<u8> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../vectors-v2/external");
    std::fs::read(root.join(path)).unwrap_or_else(|error| panic!("cannot read {path}: {error}"))
}

fn read_json(path: &str) -> Object {
    json::parse_object(&read(path)).unwrap_or_else(|error| panic!("{path}: {error:?}"))
}

fn hex(object: &Object, name: &str) -> Vec<u8> {
    let text = object.get_str(name).unwrap_or_else(|| panic!("{name}"));
    assert_eq!(text.len() % 2, 0, "{name}");
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hexadecimal"))
        .collect()
}

fn objects(values: &[Value]) -> impl Iterator<Item = &Object> {
    values.iter().map(|value| match value {
        Value::Object(object) => object,
        other => panic!("not an object: {other:?}"),
    })
}

/// The pinned numbers `[accepted, refused]` of one test set.
fn pinned(name: &str) -> [i64; 2] {
    let counts = read_json("EXPECTED_COUNTS.json");
    let Some([Value::Int(accepted), Value::Int(refused)]) = counts.get_array(name) else {
        panic!("{name}")
    };
    [*accepted, *refused]
}

/// Counts `[accepted, refused]` and compares every outcome with the wanted one.
#[derive(Default)]
struct Counts([i64; 2]);

impl Counts {
    fn case(&mut self, name: &str, got: bool, wanted: bool) {
        assert_eq!(got, wanted, "{name}");
        self.0[usize::from(!got)] += 1;
    }
}

type Verify = fn(&[u8], &[u8], &[u8], &[u8]) -> bool;

fn acvp(path: &str, verify: Verify) -> [i64; 2] {
    let data = read_json(path);
    let mut counts = Counts::default();
    for group in objects(data.get_array("testGroups").expect("testGroups")) {
        for test in objects(group.get_array("tests").expect("tests")) {
            let got = verify(
                &hex(test, "pk"),
                &hex(test, "message"),
                &hex(test, "context"),
                &hex(test, "signature"),
            );
            let id = test.get_i64("tcId").expect("tcId");
            let wanted = test.get_bool("testPassed").expect("testPassed");
            counts.case(&format!("{path} tcId {id}"), got, wanted);
        }
    }
    counts.0
}

#[test]
fn wycheproof_mldsa65() {
    let data = read_json("wycheproof/mldsa_65_verify_test.json");
    let mut counts = Counts::default();
    for group in objects(data.get_array("testGroups").expect("testGroups")) {
        let public_key = hex(group, "publicKey");
        for test in objects(group.get_array("tests").expect("tests")) {
            let context = if test.contains("ctx") {
                hex(test, "ctx")
            } else {
                Vec::new()
            };
            let got = verify_mldsa65(&public_key, &hex(test, "msg"), &context, &hex(test, "sig"));
            let id = test.get_i64("tcId").expect("tcId");
            let wanted = test.get_str("result") == Some("valid");
            counts.case(&format!("tcId {id}"), got, wanted);
        }
    }
    assert_eq!(
        data.get_i64("numberOfTests"),
        Some(counts.0.iter().sum::<i64>())
    );
    assert_eq!(counts.0, pinned("wycheproof-mldsa65-pycryptodome"));
}

#[test]
fn acvp_mldsa65() {
    let counts = acvp("acvp/ML-DSA-65-sigVer-external-pure.json", verify_mldsa65);
    assert_eq!(counts, pinned("acvp-mldsa65-pycryptodome"));
}

#[test]
fn acvp_slhdsa_sha2_192s() {
    let path = "acvp/SLH-DSA-SHA2-192s-sigVer-external-pure.json";
    let counts = acvp(path, verify_slhdsa);
    assert_eq!(counts, pinned("acvp-slhdsa-sha2-192s-pycryptodome"));
}

/// A member of the verbatim excerpt of the RFC, which wraps its lines.
fn rfc_member(text: &str, name: &str) -> Vec<u8> {
    let start = format!("\"{name}\": \"");
    let rest = text.split_once(&start).expect(name).1;
    let value = rest.split_once('"').expect(name).0;
    let value: String = value.split_whitespace().collect();
    b64::decode_standard_padded(&value).expect("base64")
}

#[test]
fn rfc10073_example() {
    let text = String::from_utf8(read("rfc10073/id-MLDSA65-Ed25519-SHA512.txt")).expect("UTF-8");
    let [message, context, public_key, plain, bound] =
        ["m", "ctx", "pk", "s", "sWithContext"].map(|name| rfc_member(&text, name));
    let suite = Suite::Composite;
    assert_eq!(public_key.len(), suite.public_key_len());
    // The suite is the composite with an empty context.
    assert_eq!(suite.verify(&public_key, &message, &plain), Ok(()));
    // A signature with a context is refused, and so is every changed component.
    assert_eq!(
        suite.verify(&public_key, &message, &bound).unwrap_err(),
        "E_SIG_MLDSA"
    );
    for (position, code) in [
        (0, "E_SIG_MLDSA"),
        (MLDSA65_SIGNATURE - 1, "E_SIG_MLDSA"),
        (MLDSA65_SIGNATURE, "E_SIG_ED25519"),
        (suite.signature_len() - 1, "E_SIG_ED25519"),
    ] {
        let mut changed = plain.clone();
        changed[position] ^= 1;
        assert_eq!(
            suite.verify(&public_key, &message, &changed).unwrap_err(),
            code,
            "octet {position}"
        );
    }
    // Both signatures component by component; the strict Ed25519 profile accepts
    // the signature of an RFC 10073 signer.
    let label = b"COMPSIG-MLDSA65-Ed25519-SHA512";
    let (lattice_key, curve_key) = public_key.split_at(MLDSA65_PUBLIC_KEY);
    for (signature, context) in [(&plain, &[][..]), (&bound, &context[..])] {
        let mut inner = b"CompositeAlgorithmSignatures2025".to_vec();
        inner.extend_from_slice(label);
        inner.push(u8::try_from(context.len()).expect("short context"));
        inner.extend_from_slice(context);
        inner.extend_from_slice(&sha512(&[&message]));
        let (lattice, curve) = signature.split_at(MLDSA65_SIGNATURE);
        assert!(verify_mldsa65(lattice_key, &inner, label, lattice));
        assert!(ed25519::verify(curve_key, curve, &inner).is_ok());
    }
}
