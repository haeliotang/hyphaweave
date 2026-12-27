// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! `--no-compromise-rescue`: a receipt is no evidence for a signature (S-01).
//! The option is stricter than the specification and off by default; these
//! tests mirror `verifiers/python/tests/test_no_compromise_rescue.py`. The
//! attacks of S-01 and S-19 are built and run against both verifiers by
//! `tools/security_demos.py` (CI, Rust job).

use std::path::PathBuf;
use std::process::{Command, Output};

const OPTION: &str = "--no-compromise-rescue";

fn vectors() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../vectors")
}

fn run(arguments: &[String]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hyphaweave-verify-rs"))
        .args(arguments)
        .output()
        .expect("the verifier runs")
}

fn case(category: &str, name: &str, strict: bool) -> (i32, String) {
    let case = vectors().join(category).join(name);
    let mut arguments = vec![
        "container".to_owned(),
        case.join("container").display().to_string(),
        "--keys".to_owned(),
        vectors().join("keys/keyset").display().to_string(),
        "--tsa-trust".to_owned(),
        case.join("tsa.crt.pem").display().to_string(),
    ];
    if strict {
        arguments.push(OPTION.to_owned());
    }
    let output = run(&arguments);
    (
        output.status.code().expect("exit code"),
        String::from_utf8(output.stdout).expect("UTF-8 report"),
    )
}

/// The report text of one record: from its `"digest"` member, the first of the
/// sorted members, to the end of its `"verdict"` member, the last.
fn record<'a>(report: &'a str, id: &str) -> &'a str {
    let at = report
        .find(&format!("\"id\": \"{id}\""))
        .unwrap_or_else(|| panic!("record {id} is in the report"));
    let start = report[..at].rfind("\"digest\": ").expect("digest member");
    let end = report[at..].find("\"verdict\": ").expect("verdict member") + at;
    let line = report[end..].find('\n').expect("end of line") + end;
    &report[start..line]
}

#[test]
fn default_still_rescues() {
    let (code, report) = case("key-lifecycle", "compromise-rescued-by-timestamp", false);
    assert_eq!(code, 0);
    assert!(record(&report, "record-before-compromise").contains("\"verdict\": \"valid\""));
}

#[test]
fn container_record_is_not_rescued() {
    let (code, report) = case("key-lifecycle", "compromise-rescued-by-timestamp", true);
    assert_eq!(code, 1);
    let entry = record(&report, "record-before-compromise");
    assert!(entry.contains("E_KEY_COMPROMISED") && entry.contains("\"verdict\": \"invalid\""));
    assert!(record(&report, "key-revoked-key-compromised").contains("\"verdict\": \"valid\""));
}

#[test]
fn self_signed_declaration_is_not_rescued() {
    let (code, report) = case("key-lifecycle", "declaration-compromised-rescued", true);
    assert_eq!(code, 1);
    let entry = record(&report, "key-declared-s2-compromised-device");
    assert!(entry.contains("E_KEY_COMPROMISED") && entry.contains("\"verdict\": \"invalid\""));
}

#[test]
fn keyset_record_is_not_rescued() {
    let name = "receipt-rescues-keyset-owner-cosignature";
    let (code, report) = case("key-lifecycle", name, false);
    assert_eq!(code, 0);
    assert!(record(&report, "note-program-1").contains("\"verdict\": \"valid\""));
    let (code, report) = case("key-lifecycle", name, true);
    assert_eq!(code, 1);
    let entry = record(&report, "note-program-1");
    assert!(entry.contains("E_KEY_UNKNOWN") && entry.contains("\"verdict\": \"unverifiable\""));
}

#[test]
fn no_change_without_a_compromised_key() {
    let default = case("integrity-levels", "l2-valid", false);
    assert_eq!(default.0, 0);
    assert!(!default.1.contains("strict_options"));
    let strict = case("integrity-levels", "l2-valid", true);
    let marker = "  \"strict_options\": [\n    \"no-compromise-rescue\"\n  ],\n";
    assert!(strict.1.contains(marker));
    assert_eq!(default, (strict.0, strict.1.replace(marker, "")));
}

#[test]
fn strict_revocations_is_named_and_refused_for_vectors() {
    let case = vectors().join("integrity-levels/l2-valid");
    let output = run(&[
        "container".to_owned(),
        case.join("container").display().to_string(),
        "--keys".to_owned(),
        vectors().join("keys/keyset").display().to_string(),
        "--tsa-trust".to_owned(),
        case.join("tsa.crt.pem").display().to_string(),
        "--strict-revocations".to_owned(),
        OPTION.to_owned(),
    ]);
    assert_eq!(output.status.code(), Some(0));
    let report = String::from_utf8(output.stdout).expect("UTF-8 report");
    assert!(report.contains(
        "\"strict_options\": [\n    \"no-compromise-rescue\",\n    \"strict-revocations\"\n  ]"
    ));
    let output = run(&[
        "vectors".to_owned(),
        vectors().display().to_string(),
        "--strict-revocations".to_owned(),
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
}

#[test]
fn option_belongs_to_the_container_command() {
    let record = vectors().join("sig/duplicate-sigs/record.json");
    for arguments in [
        vec![
            "record".to_owned(),
            record.display().to_string(),
            OPTION.to_owned(),
        ],
        vec![
            "vectors".to_owned(),
            vectors().display().to_string(),
            OPTION.to_owned(),
        ],
        vec![
            "container".to_owned(),
            vectors().display().to_string(),
            "--policy".to_owned(),
            record.display().to_string(),
            OPTION.to_owned(),
        ],
    ] {
        let output = run(&arguments);
        assert_eq!(output.status.code(), Some(2), "{arguments:?}");
        assert!(output.stdout.is_empty());
    }
}
