// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Verifier for `weave-record/2` (draft 0.1, provisional, not frozen).
//!
//! Written from `spec/weave-record-2.md`, `spec/error-codes-2.md` and the
//! schemas in `schemas/v2/` only. The version is selected by the operator, never
//! by the input (§1.2): the functions here refuse every other `format` value,
//! and the functions of the crate root never reach this module.
//!
//! | module | sections |
//! |---|---|
//! | [`suites`] | §3 and every signature library of version 2 |
//! | [`digest`], [`grammar`], [`limits`] | §2, §4.5, §11.2 |
//! | [`record`] | R1–R4: §4, §5.2, §5.3 and the body tables |
//! | [`identity`] | §5.4–§5.8 |
//! | [`policy`] | §6 |
//! | [`world`] | context, copies, steps R6–R12 and I1–I5 |
//! | [`layout`], [`deflate`], [`manifest`], [`container`] | §8, §11.3 |
//! | [`receipt`], [`evidence`] | §9 |
//! | [`report`] | §11.5, §12 |
//! | [`operator`] | reading `--policy`, `--context` and the target |

pub mod codes;
pub mod container;
pub mod deflate;
pub mod digest;
pub mod evidence;
pub mod grammar;
pub mod identity;
pub mod layout;
pub mod limits;
pub mod manifest;
pub mod operator;
pub mod policy;
pub mod receipt;
pub mod record;
pub mod report;
pub mod suites;
pub mod work;
pub mod world;

use crate::options::{ContainerInput, UsageError};
use crate::v2::codes::e;
use crate::v2::evidence::Evidence;
use crate::v2::policy::Policy;
use crate::v2::record::Parsed;
use crate::v2::report::{Input, Report};
use crate::v2::work::Work;
use crate::v2::world::{first_failure, RecordFile, World};

/// The operator's inputs of a run: the policy and the records of `--context`.
#[derive(Debug)]
pub struct Options {
    policy: Policy,
    /// Parsed context files with their file digests.
    context: Vec<(String, Parsed)>,
}

impl Options {
    /// Checks the operator inputs. `context` has the bytes of every file of
    /// `--context`, or is `None` when the option is absent.
    ///
    /// # Errors
    /// A [`UsageError`] for a defect of the policy or of a context file
    /// (§6.1, §6.3, §11.1, §11.2).
    pub fn new(policy: &[u8], context: Option<&[Vec<u8>]>) -> Result<Self, UsageError> {
        let policy = Policy::parse(policy)?;
        let usage = |text: &str| UsageError(format!("--context: {text}"));
        if context.is_some() && policy.passed_digest_cutoff().is_some() {
            return Err(usage("not possible after digest_cutoff"));
        }
        let files = context.unwrap_or_default();
        let total = files
            .iter()
            .fold(0usize, |total, file| total.saturating_add(file.len()));
        if files.len() > limits::MAX_CONTEXT_FILES || total > limits::MAX_CONTEXT_BYTES {
            return Err(usage("too many files or bytes"));
        }
        let weight = files.iter().fold(0u64, |total, file| {
            total.saturating_add(layout::json_weight(file))
        });
        if weight > limits::MAX_JSON_WEIGHT {
            return Err(usage("too many JSON values"));
        }
        let context = files
            .iter()
            .map(|bytes| {
                let parsed = record::parse(bytes);
                match &parsed.content {
                    Ok(_) => Ok((digest::file_digest(bytes), parsed)),
                    Err(code) => Err(usage(&format!("not a well-formed record ({code})"))),
                }
            })
            .collect::<Result<_, _>>()?;
        Ok(Self { policy, context })
    }

    /// The checked policy.
    #[must_use]
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// The work of the context files (§11.2).
    fn work(&self) -> Work {
        let mut work = Work::default();
        for (file_digest, parsed) in &self.context {
            if let Ok(content) = &parsed.content {
                work.add_record(file_digest, content);
            }
        }
        work
    }

    /// The context files, with their evidence bounds.
    fn files<'a>(&'a self, evidence: &'a Evidence) -> impl Iterator<Item = RecordFile> + 'a {
        self.context
            .iter()
            .filter_map(|(file_digest, parsed)| record_file(parsed, file_digest, false, evidence))
    }
}

/// A record file of the context (§4.8), if it is well-formed.
fn record_file(
    parsed: &Parsed,
    file_digest: &str,
    in_container: bool,
    evidence: &Evidence,
) -> Option<RecordFile> {
    Some(RecordFile {
        content: parsed.content.as_ref().ok()?.clone(),
        digest: parsed.heading.as_ref()?.digest.clone(),
        file_digest: file_digest.to_owned(),
        in_container,
        bound: evidence.bound_of(file_digest),
    })
}

/// Verifies one record file. `bytes` above the record limit need not be
/// complete.
#[must_use]
pub fn verify_record(bytes: &[u8], options: &Options) -> Report {
    let policy = &options.policy;
    let within_limit = bytes.len() <= limits::MAX_RECORD_BYTES;
    let input = if within_limit {
        Input::of(bytes)
    } else {
        Input::default()
    };
    let file_digest = within_limit.then(|| digest::file_digest(bytes));
    let mut parsed = record::parse(bytes);
    // R5.
    if let (Ok(content), Some(file_digest)) = (&parsed.content, &file_digest) {
        let mut work = options.work();
        work.add_record(file_digest, content);
        let limit = work.check().and_then(|()| {
            policy
                .passed_digest_cutoff()
                .map_or(Ok(()), |_| Err(e::DIGEST_CUTOFF))
        });
        if let Err(code) = limit {
            parsed.content = Err(code);
        }
    }
    let evidence = Evidence::default();
    let own = file_digest
        .as_deref()
        .and_then(|file_digest| record_file(&parsed, file_digest, false, &evidence));
    let mut world = World::new(
        policy,
        own.into_iter().chain(options.files(&evidence)).collect(),
    );
    report::for_record(&mut world, policy, input, &parsed, file_digest)
}

/// The report on a zip file above its limit (§11.2), which is not read.
#[must_use]
pub fn oversized_zip(options: &Options) -> Report {
    report::for_failed_gate(
        &options.policy,
        Input::default(),
        &container::Facts::default(),
        e::CONTAINER_SIZE,
    )
}

/// Verifies one container.
///
/// # Errors
/// A [`UsageError`] for an I/O error; every defect of the content is in the
/// report.
pub fn verify_container(input: &ContainerInput, options: &Options) -> Result<Report, UsageError> {
    let policy = &options.policy;
    let shown = match input {
        ContainerInput::Zip(bytes) if bytes.len() <= limits::MAX_ZIP_BYTES => Input::of(bytes),
        _ => Input::default(),
    };
    let mut facts = container::Facts::default();
    let gated =
        layout::read(input)?.and_then(|files| container::gate(files, &mut facts, options.work()));
    let gated = match gated {
        Ok(gated) => gated,
        Err(code) => return Ok(report::for_failed_gate(policy, shown, &facts, code)),
    };
    let container::Gated {
        attestation,
        records,
        sets,
        renewal_files,
        blobs,
        set_error,
    } = gated;
    let evidence = evidence::evaluate(sets, renewal_files.as_deref(), policy);
    let mut errors = evidence.errors.clone();
    if set_error {
        errors.insert(e::EVIDENCE_SET);
    }
    // §6.3.
    if policy
        .passed_digest_cutoff()
        .is_some_and(|cutoff| !evidence.hash_renewed_by(cutoff))
    {
        errors.insert(e::DIGEST_CUTOFF);
    }
    let target = records.iter().filter_map(|record| {
        record_file(&record.parsed, &record.entry.file_digest, true, &evidence)
    });
    let mut world = World::new(policy, target.chain(options.files(&evidence)).collect());
    let bound = evidence.own_bound();
    let outcomes = world.manifest_signatures(
        &attestation.signatures,
        facts.manifest_digest.as_deref().unwrap_or_default(),
        bound.map(|bound| bound.at),
    );
    // At most one code (§11.3): the signature rule of §11.4 over the outcomes of
    // S1, S2 and S3 of every entry, so an invalid signature is never hidden by
    // an unverifiable one.
    errors.extend(first_failure(outcomes.iter().map(|outcome| outcome.error)));
    let authenticated =
        !outcomes.is_empty() && outcomes.iter().all(|outcome| outcome.error.is_none());
    world.set_container(blobs, authenticated);
    Ok(report::for_container(
        &mut world,
        policy,
        shown,
        report::ContainerFacts {
            facts: &facts,
            errors,
            authenticated,
            signatures: &attestation.signatures,
            outcomes: &outcomes,
            evidence: &evidence,
            records: &records,
        },
    ))
}
