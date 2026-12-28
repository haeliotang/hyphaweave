// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! `hyphaweave-verify-rs`: command-line front end for the independent
//! `weave-record/1` verifier (§14.1, §14.7, §14.8).
//!
//! The binary parses the command surface, reads the operator inputs through
//! the library's bounded, `lstat`-first readers (§14.1, W4, X3), prints
//! exactly one report on standard output and maps it to the §14.8 exit codes.
//! Usage and I/O errors go to standard error with exit code 2 and print no
//! report. The test-only check-skip hook (§14.7) is reachable only through the
//! explicit global `--test-hooks` switch: `WEAVE_VERIFY_SKIP_CHECKS` is read
//! only when that switch is present.
//!
//! `--policy <file>` selects `weave-record/2` (its §1.2 and §11.1). The operator
//! selects the version, never the input: without `--policy` nothing here
//! reaches version 2, and with it nothing reaches version 1.

use std::collections::BTreeSet;
use std::env;
use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use hyphaweave_verify::error_codes::is_error_code;
use hyphaweave_verify::{
    operator, report_json, v2, verify_container, verify_record, verify_vectors, Report,
    SpecVersion, UsageError, VerifyOptions, VERIFIER_VERSION,
};

const USAGE: &str = "\
hyphaweave-verify-rs -- independent verifier for weave-record/1

Usage:
  hyphaweave-verify-rs [--test-hooks] record <file> [--keys <dir>] [--spec-version <1.0|1.1>] [--strict-revocations] [--json]
  hyphaweave-verify-rs [--test-hooks] container <dir|zip> [--keys <dir>] [--tsa-trust <pem>] [--previous <dir|zip>] [--spec-version <1.0|1.1>] [--no-compromise-rescue] [--strict-revocations] [--json]
  hyphaweave-verify-rs [--test-hooks] vectors <dir> [--tsa-trust <pem>] [--spec-version <1.0|1.1>] [--json]
  hyphaweave-verify-rs record <file> --policy <file> [--context <dir>]
  hyphaweave-verify-rs container <dir|zip> --policy <file> [--context <dir>]
  hyphaweave-verify-rs --help | --version

Options:
  --test-hooks          enable the test-only check-skip hook (reads
                        WEAVE_VERIFY_SKIP_CHECKS); never a production setting
  --keys <dir>          local trust input: top-level *.json records
  --tsa-trust <pem>     L2 RFC 3161 trust anchors (PEM certificates); for the
                        vectors command a default for cases without their own
  --previous <dir|zip>  the previous container in the chain (only its manifest
                        and attestation are read)
  --spec-version <1.0|1.1>
                        version of the weave-record/1 text to apply; 1.1 is
                        the default. Version 1.1 never accepts a signature by
                        a key with a key-compromise revocation and does not
                        order revocations by the time they claim. For the
                        vectors command, the version of the cases that do not
                        name one (the frozen set of version 1.0 needs 1.0)
  --no-compromise-rescue
                        container, with --spec-version 1.0 only (version 1.1
                        has this rule itself): no
                        timestamp receipt rescues a signature by a key with a
                        key-compromise revocation (E_KEY_COMPROMISED). A
                        receipt covers content, not signatures
  --strict-revocations  record and container, with --spec-version 1.0 only
                        (version 1.1 has this rule itself):
                        the time a key revocation claims decides nothing and
                        no revocation disables another; every revocation whose
                        own checks pass takes effect
  --json                accepted for compatibility; JSON is the only output
  --policy <file>       verify weave-record/2 (draft, provisional) under this
                        local policy; no other option of version 1 is allowed
  --context <dir>       with --policy: records that are not in the target, for
                        example identity logs (top-level *.json files)

Exit codes:
  0  valid (or erased for a placeholder record), or every vector case matched
  1  invalid, unverifiable, or at least one vector case mismatched
  2  usage or I/O error (no report on standard output)
  3  a report was produced but the test hook disabled at least one check
";

const SKIP_CHECKS_ENV: &str = "WEAVE_VERIFY_SKIP_CHECKS";

enum Command {
    Record(PathBuf),
    Container(PathBuf),
    Vectors(PathBuf),
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(UsageError(message)) => {
            eprintln!("hyphaweave-verify-rs: {message}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode, UsageError> {
    let mut argv: Vec<OsString> = env::args_os().skip(1).collect();
    if selects_v2(&argv) {
        return run_v2(&argv);
    }
    // `--test-hooks` is a global option that precedes the subcommand (§14.1).
    let test_hooks = argv.first().is_some_and(|first| first == "--test-hooks");
    if test_hooks {
        argv.remove(0);
    }
    let Some(first) = argv.first().cloned() else {
        return Err(UsageError("missing command (try --help)".to_owned()));
    };
    if first == "--help" || first == "-h" {
        print_stdout(USAGE.as_bytes())?;
        return Ok(ExitCode::SUCCESS);
    }
    if first == "--version" || first == "-V" {
        print_stdout(format!("hyphaweave-verify-rs {VERIFIER_VERSION}\n").as_bytes())?;
        return Ok(ExitCode::SUCCESS);
    }
    let command_name = first
        .to_str()
        .ok_or_else(|| UsageError("command name is not valid UTF-8".to_owned()))?
        .to_owned();
    let mut positionals: Vec<PathBuf> = Vec::new();
    let mut keys: Option<PathBuf> = None;
    let mut tsa_trust: Option<PathBuf> = None;
    let mut previous: Option<PathBuf> = None;
    let mut context: Option<PathBuf> = None;
    let mut no_compromise_rescue = false;
    let mut strict_revocations = false;
    let mut spec_version: Option<SpecVersion> = None;
    let tokens = &argv[1..];
    let mut index = 0;
    while index < tokens.len() {
        let token = tokens[index]
            .to_str()
            .ok_or_else(|| UsageError("argument is not valid UTF-8".to_owned()))?;
        match token {
            // The only output form (§14.6); accepted without effect.
            "--json" => index += 1,
            "--strict-revocations" => {
                strict_revocations = true;
                index += 1;
            }
            "--no-compromise-rescue" => {
                no_compromise_rescue = true;
                index += 1;
            }
            "--spec-version" => {
                let value = tokens
                    .get(index + 1)
                    .and_then(|value| value.to_str())
                    .and_then(SpecVersion::parse)
                    .ok_or_else(|| UsageError("--spec-version requires 1.0 or 1.1".to_owned()))?;
                if spec_version.is_some() {
                    return Err(UsageError("--spec-version given more than once".to_owned()));
                }
                spec_version = Some(value);
                index += 2;
            }
            "--keys" | "--tsa-trust" | "--previous" | "--context" => {
                let value = tokens
                    .get(index + 1)
                    .ok_or_else(|| UsageError(format!("{token} requires a value")))?;
                let slot = match token {
                    "--keys" => &mut keys,
                    "--tsa-trust" => &mut tsa_trust,
                    "--context" => &mut context,
                    _ => &mut previous,
                };
                if slot.is_some() {
                    return Err(UsageError(format!("{token} given more than once")));
                }
                *slot = Some(PathBuf::from(value));
                index += 2;
            }
            other if other.starts_with('-') => {
                return Err(UsageError(format!("unknown option {other}")));
            }
            other => {
                positionals.push(PathBuf::from(other));
                index += 1;
            }
        }
    }
    if context.is_some() {
        return Err(UsageError("--context requires --policy".to_owned()));
    }
    let command = match command_name.as_str() {
        "record" => {
            reject_options(
                "record",
                &[("--tsa-trust", &tsa_trust), ("--previous", &previous)],
            )?;
            Command::Record(single_target("record", &positionals)?)
        }
        "container" => Command::Container(single_target("container", &positionals)?),
        "vectors" => {
            reject_options("vectors", &[("--keys", &keys), ("--previous", &previous)])?;
            Command::Vectors(single_target("vectors", &positionals)?)
        }
        other => return Err(UsageError(format!("unknown command {other} (try --help)"))),
    };
    if no_compromise_rescue && !matches!(command, Command::Container(_)) {
        return Err(UsageError(
            "--no-compromise-rescue is an option of the container command".to_owned(),
        ));
    }
    let mut options = VerifyOptions::new();
    if strict_revocations && matches!(command, Command::Vectors(_)) {
        return Err(UsageError(
            "--strict-revocations is an option of the record and container commands".to_owned(),
        ));
    }
    options.spec_version = spec_version.unwrap_or_default();
    options.no_compromise_rescue = no_compromise_rescue;
    options.strict_revocations = strict_revocations;
    if test_hooks {
        options.skip_checks = skip_checks()?;
    }
    // §14.1 (W4): operator inputs are read and checked before verification.
    if let Some(directory) = &keys {
        options.keyset = operator::load_keyset(directory)?;
        options.keyset_supplied = true;
    }
    if let Some(anchors) = &tsa_trust {
        options.tsa_trust = vec![operator::read_tsa_trust(anchors)?];
    }
    if let Some(previous) = &previous {
        options.previous = Some(operator::open_previous(previous)?);
    }
    let report = match command {
        Command::Record(file) => {
            let bytes = operator::read_record_target(&file)?;
            verify_record(&bytes, &options)?
        }
        Command::Container(target) => {
            let input = operator::open_container(&target)?;
            verify_container(input, &options)?
        }
        Command::Vectors(directory) => verify_vectors(&directory, &options)?,
    };
    print_stdout(&report_json::to_bytes(&report))?;
    Ok(exit_code(&report))
}

/// Whether the operator selects version 2: `--policy` before any `--` (its §11.1).
fn selects_v2(argv: &[OsString]) -> bool {
    argv.iter()
        .take_while(|argument| *argument != "--")
        .any(|argument| argument == "--policy")
}

/// A command with `--policy`: `weave-record/2`. Exit code 3 is not used.
///
/// §11.1 fixes the whole command line. No argument that starts with `-` is taken
/// for a path, so `-h` can neither be a target nor end the run with exit code 0.
fn run_v2(argv: &[OsString]) -> Result<ExitCode, UsageError> {
    let mut arguments = argv.iter();
    let command = arguments
        .next()
        .filter(|command| *command == "record" || *command == "container")
        .ok_or_else(|| {
            UsageError("--policy needs the command record or container first".to_owned())
        })?;
    let (mut target, mut policy, mut context) = (None, None, None);
    while let Some(argument) = arguments.next() {
        let is_option = argument.as_encoded_bytes().starts_with(b"-");
        let (slot, value) = if argument == "--policy" {
            (&mut policy, arguments.next())
        } else if argument == "--context" {
            (&mut context, arguments.next())
        } else if is_option {
            return Err(UsageError(format!(
                "--policy does not allow {}",
                argument.to_string_lossy()
            )));
        } else {
            (&mut target, Some(argument))
        };
        let name = if is_option {
            argument.to_string_lossy()
        } else {
            "the target".into()
        };
        let value = value
            .filter(|value| !value.as_encoded_bytes().starts_with(b"-"))
            .ok_or_else(|| {
                UsageError(format!("{name} needs a value that does not start with '-'"))
            })?;
        if slot.replace(Path::new(value)).is_some() {
            return Err(UsageError(format!("{name} is given more than once")));
        }
    }
    let (Some(target), Some(policy)) = (target, policy) else {
        return Err(UsageError("a target and --policy are needed".to_owned()));
    };
    let policy = v2::operator::read_policy(policy)?;
    let context = context.map(v2::operator::read_context).transpose()?;
    let options = v2::Options::new(&policy, context.as_deref())?;
    let report = if command == "record" {
        v2::verify_record(&v2::operator::read_record(target)?, &options)
    } else {
        match v2::operator::open_container(target)? {
            Some(input) => v2::verify_container(&input, &options)?,
            None => v2::oversized_zip(&options),
        }
    };
    print_stdout(&report.to_bytes())?;
    Ok(if report.verdict().is_success() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

/// §14.8: `3` when the test hook disabled a check (above `0`/`1`, below `2`);
/// otherwise `valid`/`erased` is `0` and everything else `1`.
fn exit_code(report: &Report) -> ExitCode {
    if !report.checks_disabled.is_empty() {
        return ExitCode::from(3);
    }
    match report.verdict.as_str() {
        "valid" | "erased" => ExitCode::SUCCESS,
        _ => ExitCode::from(1),
    }
}

fn single_target(command: &str, positionals: &[PathBuf]) -> Result<PathBuf, UsageError> {
    match positionals {
        [target] => Ok(target.clone()),
        [] => Err(UsageError(format!("{command} requires a target"))),
        _ => Err(UsageError(format!("{command} takes exactly one target"))),
    }
}

fn reject_options(command: &str, options: &[(&str, &Option<PathBuf>)]) -> Result<(), UsageError> {
    for (name, value) in options {
        if value.is_some() {
            return Err(UsageError(format!("{command} does not accept {name}")));
        }
    }
    Ok(())
}

/// §14.7 token parsing: split on ASCII commas, trim ASCII whitespace, ignore
/// empty tokens, match registered `E_*` codes exactly, collapse duplicates. An
/// unregistered token is a usage error naming the sorted unknown tokens.
fn skip_checks() -> Result<BTreeSet<String>, UsageError> {
    let value = match env::var(SKIP_CHECKS_ENV) {
        Ok(value) => value,
        Err(env::VarError::NotPresent) => return Ok(BTreeSet::new()),
        Err(env::VarError::NotUnicode(_)) => {
            return Err(UsageError(format!(
                "{SKIP_CHECKS_ENV} is not valid Unicode"
            )))
        }
    };
    let tokens: BTreeSet<String> = value
        .split(',')
        .map(|token| token.trim_matches(|character: char| character.is_ascii_whitespace()))
        .filter(|token| !token.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    let unknown: Vec<&str> = tokens
        .iter()
        .map(String::as_str)
        .filter(|token| !(token.starts_with("E_") && is_error_code(token)))
        .collect();
    if !unknown.is_empty() {
        return Err(UsageError(format!(
            "{SKIP_CHECKS_ENV}: unknown check codes: {}",
            unknown.join(", ")
        )));
    }
    Ok(tokens)
}

fn print_stdout(bytes: &[u8]) -> Result<(), UsageError> {
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(bytes)
        .and_then(|()| stdout.flush())
        .map_err(|error| UsageError(format!("cannot write standard output: {error}")))
}
