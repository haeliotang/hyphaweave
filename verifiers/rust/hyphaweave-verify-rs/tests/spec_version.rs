// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! `--spec-version`: version 1.1 of the text (the default) rescues no signature
//! by a compromised key and does not order revocations by the time they claim;
//! version 1.0 does both and has the options `--no-compromise-rescue` and
//! `--strict-revocations` (S-01, S-19). These tests mirror
//! `verifiers/python/tests/test_spec_version.py`. The attacks are committed
//! vectors (`key-lifecycle/s01-*`, `key-lifecycle/s19-*`), and
//! `tools/security_demos.py` builds and runs them against both verifiers.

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

const V1_0: &[&str] = &["--spec-version", "1.0"];
const V1_0_NO_RESCUE: &[&str] = &["--spec-version", "1.0", OPTION];
const V1_1_MARK: &str = "  \"spec_version\": \"1.1\",\n";

fn case(category: &str, name: &str, extra: &[&str]) -> (i32, String) {
    let case = vectors().join(category).join(name);
    let mut arguments = vec![
        "container".to_owned(),
        case.join("container").display().to_string(),
        "--keys".to_owned(),
        vectors().join("keys/keyset").display().to_string(),
        "--tsa-trust".to_owned(),
        case.join("tsa.crt.pem").display().to_string(),
    ];
    arguments.extend(extra.iter().map(|argument| (*argument).to_owned()));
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
fn version_1_0_still_rescues() {
    let (code, report) = case("key-lifecycle", "compromise-rescued-by-timestamp", V1_0);
    assert_eq!(code, 0);
    assert!(record(&report, "record-before-compromise").contains("\"verdict\": \"valid\""));
    assert!(!report.contains("spec_version"));
}

#[test]
fn container_record_is_not_rescued() {
    for extra in [&[][..], V1_0_NO_RESCUE] {
        let (code, report) = case("key-lifecycle", "compromise-rescued-by-timestamp", extra);
        assert_eq!(code, 1);
        let entry = record(&report, "record-before-compromise");
        assert!(entry.contains("E_KEY_COMPROMISED") && entry.contains("\"verdict\": \"invalid\""));
        assert!(record(&report, "key-revoked-key-compromised").contains("\"verdict\": \"valid\""));
        assert_eq!(report.contains(V1_1_MARK), extra.is_empty());
    }
}

#[test]
fn self_signed_declaration_is_not_rescued() {
    for extra in [&[][..], V1_0_NO_RESCUE] {
        let (code, report) = case("key-lifecycle", "declaration-compromised-rescued", extra);
        assert_eq!(code, 1);
        let entry = record(&report, "key-declared-s2-compromised-device");
        assert!(entry.contains("E_KEY_COMPROMISED") && entry.contains("\"verdict\": \"invalid\""));
    }
}

#[test]
fn keyset_record_is_not_rescued() {
    let name = "receipt-rescues-keyset-owner-cosignature";
    let (code, report) = case("key-lifecycle", name, V1_0);
    assert_eq!(code, 0);
    assert!(record(&report, "note-program-1").contains("\"verdict\": \"valid\""));
    for extra in [&[][..], V1_0_NO_RESCUE] {
        let (code, report) = case("key-lifecycle", name, extra);
        assert_eq!(code, 1);
        let entry = record(&report, "note-program-1");
        assert!(entry.contains("E_KEY_UNKNOWN") && entry.contains("\"verdict\": \"unverifiable\""));
    }
}

#[test]
fn no_change_without_a_compromised_key() {
    let old = case("integrity-levels", "l2-valid", V1_0);
    assert_eq!(old.0, 0);
    assert!(!old.1.contains("strict_options") && !old.1.contains("spec_version"));
    let strict = case("integrity-levels", "l2-valid", V1_0_NO_RESCUE);
    let marker = "  \"strict_options\": [\n    \"no-compromise-rescue\"\n  ],\n";
    assert!(strict.1.contains(marker));
    assert_eq!(old, (strict.0, strict.1.replace(marker, "")));
    // Version 1.1 differs from 1.0 by the member that names it, and nothing else.
    let new = case("integrity-levels", "l2-valid", &[]);
    assert!(new.1.contains(V1_1_MARK));
    assert_eq!(old, (new.0, new.1.replace(V1_1_MARK, "")));
    // Under version 1.1 the options change nothing and are not named.
    let named = case(
        "integrity-levels",
        "l2-valid",
        &[OPTION, "--strict-revocations"],
    );
    assert_eq!(new, named);
}

#[test]
fn spec_version_takes_1_0_or_1_1_once() {
    for extra in [
        &["--spec-version", "2.0"][..],
        &["--spec-version"],
        &["--spec-version", "1.0", "--spec-version", "1.1"],
    ] {
        let case = vectors().join("integrity-levels/l2-valid");
        let mut arguments = vec![
            "container".to_owned(),
            case.join("container").display().to_string(),
        ];
        arguments.extend(extra.iter().map(|argument| (*argument).to_owned()));
        let output = run(&arguments);
        assert_eq!(output.status.code(), Some(2), "{extra:?}");
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn frozen_set_is_the_set_of_version_1_0() {
    let frozen = vectors().join("frozen/v1.0").display().to_string();
    let old = run(&[
        "vectors".to_owned(),
        frozen.clone(),
        "--spec-version".to_owned(),
        "1.0".to_owned(),
    ]);
    assert_eq!(old.status.code(), Some(0));
    // It names no version, and version 1.1 judges some of its cases differently.
    let new = run(&["vectors".to_owned(), frozen]);
    assert_eq!(new.status.code(), Some(1));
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
        "--spec-version".to_owned(),
        "1.0".to_owned(),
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
