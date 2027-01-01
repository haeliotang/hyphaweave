// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! The `weave-record/2` commands (§1.2, §11.1, §11.2): usage errors, the refusal of
//! version 1, inputs and exit codes.
//!
//! The signed material is `v2_material.json`. The library test
//! `the_command_material_is_current` makes it and compares it.

use std::ffi::OsStr;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use hyphaweave_verify::json::parse_object;
use hyphaweave_verify::value::Object;

/// The cutoffs before and after the evaluation time of the policy.
const PAST: &str = "2026-07-01T00:00:00.000Z";
const FUTURE: &str = "2030-01-01T00:00:00.000Z";

/// The members `ann` (an identity log), `note`, `policy` and `files`.
fn material() -> Object {
    parse_object(include_bytes!("v2_material.json")).expect("material")
}

fn part(name: &str) -> Vec<u8> {
    material().get_str(name).expect(name).as_bytes().to_vec()
}

/// A directory of one test, removed afterwards.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("weave-v2-cli-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("mkdir");
        Self(root)
    }

    fn put(&self, name: &str, bytes: &[u8]) -> String {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        fs::write(&path, bytes).expect("write");
        self.at(name)
    }

    fn at(&self, name: &str) -> String {
        self.0.join(name).to_str().expect("UTF-8").to_owned()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run<S: AsRef<OsStr>>(arguments: &[S]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hyphaweave-verify-rs"))
        .args(arguments)
        .output()
        .expect("run")
}

fn usage(arguments: &[&str]) {
    let output = run(arguments);
    assert_eq!(output.status.code(), Some(2), "{arguments:?}");
    assert!(output.stdout.is_empty(), "{arguments:?}");
    assert!(!output.stderr.is_empty(), "{arguments:?}");
}

/// Asserts a report with this exit code, one line of canonical JSON.
fn report(arguments: &[&str], code: i32) -> String {
    let output = run(arguments);
    assert_eq!(output.status.code(), Some(code), "{arguments:?}");
    assert!(output.stderr.is_empty(), "{arguments:?}");
    let text = String::from_utf8(output.stdout).expect("UTF-8");
    assert_eq!(text.matches('\n').count(), 1);
    assert!(text.ends_with("}\n"));
    text
}

#[test]
fn records_containers_and_exit_codes() {
    let scratch = Scratch::new("exit");
    let policy = scratch.put("policy.json", &part("policy"));
    let target = scratch.put("note.json", &part("note"));
    scratch.put("context/ann.json", &part("ann"));
    scratch.put("context/readme.txt", b"ignored");
    scratch.put("context/sub.d/x.json", b"ignored");
    let context = scratch.at("context");
    let with_context = [
        "record",
        &target,
        "--policy",
        &policy,
        "--context",
        &context,
    ];
    let text = report(&with_context, 0);
    assert!(text.contains("\"verdict\":\"valid\""));
    assert_eq!(report(&with_context, 0), text);
    // Without the log the author is unknown; a damaged target is invalid.
    let text = report(&["record", &target, "--policy", &policy], 1);
    assert!(text.contains("\"verdict\":\"unverifiable\""));
    let broken = scratch.put("broken.json", b"{");
    report(&["record", &broken, "--policy", &policy], 1);
    let empty = scratch.put("empty.json", b"");
    report(&["record", &empty, "--policy", &policy], 1);
    let large = scratch.put("large.json", &vec![b' '; 1_048_577]);
    let text = report(&["record", &large, "--policy", &policy], 1);
    assert!(text.contains("E_JSON_SIZE"));
    // Both forms of a container; the library tests cover valid archives.
    let material = material();
    let files = material.get_object("files").expect("files");
    for (path, content) in files.iter() {
        let content = content.as_str().expect("text");
        scratch.put(&format!("weave/{path}"), content.as_bytes());
    }
    let weave = scratch.at("weave");
    report(&["container", &weave, "--policy", &policy], 0);
    let text = report(&["container", &target, "--policy", &policy], 1);
    assert!(text.contains("E_CONTAINER_ZIP"));
    // §11.2: a file above the limit is judged by its size alone. It is sparse.
    let huge = scratch.put("huge.zip", b"");
    std::fs::File::options()
        .write(true)
        .open(&huge)
        .and_then(|file| file.set_len(1_140_850_689))
        .expect("sparse file");
    let text = report(&["container", &huge, "--policy", &policy], 1);
    assert!(text.contains("E_CONTAINER_SIZE"));
    assert!(!text.contains("E_CONTAINER_ZIP"));
}

#[test]
fn usage_errors_print_no_report() {
    let scratch = Scratch::new("usage");
    let target = scratch.put("ann.json", &part("ann"));
    let bytes = part("policy");
    let policy = scratch.put("policy.json", &bytes);
    let record = ["record", target.as_str(), "--policy", policy.as_str()];
    report(&record, 0);
    // Options of version 1, repeated options and wrong commands.
    for extra in [
        &["--json"][..],
        &["--keys", "."],
        &["--tsa-trust", "x"],
        &["--previous", "x"],
        &["--policy", "x"],
        &["--context"],
        &["--unknown"],
        &["another"],
    ] {
        usage(&[&record[..], extra].concat());
    }
    usage(&[&["--test-hooks"], &record[..]].concat());
    usage(&["vectors", ".", "--policy", &policy]);
    usage(&["record", "--policy", &policy]);
    usage(&["record", &target, "--context", "."]);
    // §11.1: no `=` form, and nothing else that starts with `-`. In particular no
    // target or value can ask for help and end the run with exit code 0.
    for extra in ["--help", "-h", "--version", "--", "-", "--context=."] {
        usage(&[&record[..], &[extra]].concat());
    }
    for name in ["-h", "--help", "--version", "-V", "-"] {
        usage(&["record", name, "--policy", &policy]);
        usage(&["container", name, "--policy", &policy]);
        usage(&["record", &target, "--policy", name]);
        usage(&[&record[..], &["--context", name]].concat());
        usage(&[name, "--policy", &policy]);
    }
    usage(&["record", &target, &format!("--policy={policy}")]);
    usage(&["--policy", &policy, "record", &target]);
    usage(&["record", "--policy", &policy, "--", &target]);
    // Targets and policies that cannot be used.
    let missing = scratch.at("missing");
    let directory = scratch.at("");
    usage(&["record", &missing, "--policy", &policy]);
    usage(&["record", &directory, "--policy", &policy]);
    usage(&["container", &missing, "--policy", &policy]);
    usage(&["record", &target, "--policy", &missing]);
    usage(&["record", &target, "--policy", &directory]);
    let bad = scratch.put("bad.json", b"{}");
    usage(&["record", &target, "--policy", &bad]);
    let large = scratch.put("large.json", &[bytes, vec![b'\n'; 1_048_577]].concat());
    usage(&["record", &target, "--policy", &large]);
    // A context: no directory, and an unusable file with a matching name.
    usage(&[&record[..], &["--context", &missing]].concat());
    usage(&[&record[..], &["--context", &target]].concat());
    scratch.put("context/big.json", &vec![b' '; 1_048_577]);
    usage(&[&record[..], &["--context", &scratch.at("context")]].concat());
    // §11.2: well-formed files with a JSON weight above 1,000,000 each: nine are a
    // context, ten are not. Separators count inside a string too.
    let note = String::from_utf8(part("note")).expect("UTF-8");
    let dense = note.replacen(
        "\"text\":\"",
        &format!("\"text\":\"{}", ",".repeat(1_000_000)),
        1,
    );
    assert!(dense.len() > 1_000_000, "the note has a text");
    for number in 0..9 {
        scratch.put(&format!("dense/{number}.json"), dense.as_bytes());
    }
    let dense_context = scratch.at("dense");
    report(&[&record[..], &["--context", &dense_context]].concat(), 0);
    scratch.put("dense/9.json", dense.as_bytes());
    usage(&[&record[..], &["--context", &dense_context]].concat());
    // §11.1: a subdirectory is ignored whatever its name is; a link is not a
    // regular file, even if its target is a good one.
    scratch.put("other/dir.json/x", b"");
    let other = scratch.at("other");
    report(&[&record[..], &["--context", &other]].concat(), 0);
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&target, scratch.at("other/link.json")).expect("link");
        usage(&[&record[..], &["--context", &other]].concat());
    }
}

#[test]
fn a_digest_cutoff_refuses_a_context() {
    let scratch = Scratch::new("cutoff");
    let target = scratch.put("ann.json", &part("ann"));
    fs::create_dir(scratch.at("context")).expect("mkdir");
    let context = scratch.at("context");
    let with_cutoff = |name: &str, cutoff: &'static str| {
        let material = material();
        let policy = material.get_str("policy").expect("policy");
        let none = "\"digest_cutoff\":null";
        assert!(policy.contains(none));
        let policy = policy.replace(none, &format!("\"digest_cutoff\":\"{cutoff}\""));
        scratch.put(name, policy.as_bytes())
    };
    let later = with_cutoff("later.json", FUTURE);
    let past = with_cutoff("past.json", PAST);
    let record = |policy| ["record", target.as_str(), "--policy", policy];
    report(&[&record(&later)[..], &["--context", &context]].concat(), 0);
    let text = report(&record(&past), 1);
    assert!(text.contains("E_DIGEST_CUTOFF"));
    // Even an empty directory is a context.
    usage(&[&record(&past)[..], &["--context", &context]].concat());
}

#[test]
fn help_and_version_are_the_only_other_requests() {
    let output = run(&["--help"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    assert!(String::from_utf8_lossy(&output.stdout).contains("--policy"));
    let output = run(&["--version"]);
    assert_eq!(output.status.code(), Some(0));
    let text = String::from_utf8(output.stdout).expect("UTF-8");
    assert!(text.contains(env!("CARGO_PKG_VERSION")) && text.ends_with("(weave-record/2)\n"));
    for arguments in [
        &[][..],
        &["--help", "--help"],
        &["--version", "x"],
        &["-h"],
        &["vectors", "--help"],
    ] {
        usage(arguments);
    }
}

#[test]
fn version_1_is_refused() {
    let scratch = Scratch::new("version");
    let old = include_bytes!("../../../../archive/v1/vectors/stage/accepted-signed/record.json");
    let old = scratch.put("old.json", old);
    let current = scratch.put("ann.json", &part("ann"));
    // Without --policy no format is guessed.
    for target in [&old, &current] {
        let output = run(&["record", target]);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let message = String::from_utf8(output.stderr).expect("UTF-8");
        assert!(message.contains("weave-record/1 is retired"), "{message}");
    }
    let policy = scratch.put("policy.json", &part("policy"));
    let text = report(&["record", &old, "--policy", &policy], 1);
    assert!(text.contains("\"verdict\":\"invalid\"") && text.contains("E_ENV_FORMAT"));
}
