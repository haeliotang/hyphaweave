// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! `hyphaweave-verify-rs`: command-line front end for the independent
//! `weave-record/2` verifier (`spec/weave-record-2.md` §11.1, §11.5).
//!
//! The binary reads the operator inputs through the library's bounded readers,
//! prints exactly one report on standard output and maps it to the exit codes.
//! Usage and I/O errors go to standard error with exit code 2 and no report.

use std::env;
use std::ffi::OsString;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use hyphaweave_verify::{v2, UsageError, VERIFIER_VERSION};

const USAGE: &str = "\
usage: hyphaweave-verify-rs record <file> --policy <file> [--context <dir>]
       hyphaweave-verify-rs container <dir|zip> --policy <file> [--context <dir>]";

const NO_POLICY: &str = "--policy is required. weave-record/1 is retired and is not verified; \
see archive/v1/README.md";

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
    let argv: Vec<OsString> = env::args_os().skip(1).collect();
    // Only as the single argument, so that no target can look like a request
    // for help and end with exit code 0.
    if let [only] = argv.as_slice() {
        if only == "--help" {
            print_stdout(format!("{USAGE}\n").as_bytes())?;
            return Ok(ExitCode::SUCCESS);
        }
        if only == "--version" {
            let text = format!("hyphaweave-verify-rs {VERIFIER_VERSION} (weave-record/2)\n");
            print_stdout(text.as_bytes())?;
            return Ok(ExitCode::SUCCESS);
        }
    }
    verify(&argv)
}

/// §11.1 fixes the whole command line. No argument that starts with `-` is taken
/// for a path, so `-h` can neither be a target nor end the run with exit code 0.
fn verify(argv: &[OsString]) -> Result<ExitCode, UsageError> {
    if !argv.iter().any(|argument| argument == "--policy") {
        return Err(UsageError(format!("{NO_POLICY}\n{USAGE}")));
    }
    let mut arguments = argv.iter();
    let command = arguments
        .next()
        .filter(|command| *command == "record" || *command == "container")
        .ok_or_else(|| {
            UsageError("the first argument must be the command record or container".to_owned())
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
                "{} is not an option",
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

fn print_stdout(bytes: &[u8]) -> Result<(), UsageError> {
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(bytes)
        .and_then(|()| stdout.flush())
        .map_err(|error| UsageError(format!("cannot write standard output: {error}")))
}
