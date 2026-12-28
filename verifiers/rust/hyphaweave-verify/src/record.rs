// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Single-record target verification and the per-record pipeline of §14.5.
//!
//! The pipeline order is fixed: (1) parse and canonical form, (2) envelope
//! structure, (3) `sigs` presence/format, (4) key resolution, (5) Ed25519
//! verification and key-lifecycle effects, (6) kind body schema, (7) kind
//! semantics, (8) actor/authorisation, (9) labels, (10) references. Exactly one
//! error is reported: the first failing check. Notices are accumulated.
//!
//! One run of the pipeline ([`attempt_record`]) judges one record against
//! one [`Ctx`], exactly as the Python reference verifier's `attempt_record`
//! does; [`crate::context`] decides which contexts a record is judged against.
//! Container cross-record checks are layered on top by
//! [`crate::context::World::container_cross_checks`]; container-level checks are
//! in [`crate::container`].

use std::collections::BTreeSet;

use crate::context::{
    kind_claim_mismatch, ConsentRev, Ctx, GrantRev, KeyDecl, KeyRev, KeyRot, Outcome, ReadStatus,
    World, ERASED, FOUND, MISSING, UNVERIFIABLE,
};
use crate::digest;
use crate::envelope::{self, Envelope, ParsedRecord, RecordFile, RefObject, SigEntry};
use crate::error_codes::{e, n, Code};
use crate::kinds::{GrantActionKind, GrantSpec, KindBody, RevokeReason};
use crate::options::{UsageError, VerifyOptions};
use crate::report::{
    AttestationReport, InputIdentity, RecordReport, RefReport, Report, SigReportEntry, Summary,
    Target, Verdict, VerdictCounts,
};

/// Verifies one standalone record file.
///
/// # Errors
/// Returns a [`UsageError`] when the keyset input is not structurally valid.
pub fn verify_record_target(bytes: &[u8], options: &VerifyOptions) -> Result<Report, UsageError> {
    // The keyset is verified by itself first (the Python verifier does so when
    // it loads `--keys`); this also rejects a keyset that is not structurally
    // valid before the target is read.
    if options.keyset_supplied || !options.keyset.is_empty() {
        World::for_keyset(options)?.settle();
    }
    let parsed = envelope::parse_record_file(bytes);
    let record = match parsed {
        Ok(record) => {
            let mut world = World::for_record_target(Ok(record), options)?;
            let report = world.evaluate_all().remove(0);
            (report, world.limitation_facts(true))
        }
        Err(code) => {
            // A file that is not a canonical record is judged without a
            // verification context.
            let world = World::for_record_target(Err(code), options)?;
            let mut report = world.empty_report(0);
            report.errors = vec![code];
            report.verdict = if options.skipped(code) {
                Verdict::Valid
            } else {
                effect(code)
            };
            (report, world.limitation_facts(true))
        }
    };
    let (record, facts) = record;
    let records = vec![record];
    let limitations = crate::limitations::compute(&records, None, facts);
    let verdict = records[0].verdict;
    let summary = count_verdicts(&records);
    // §14.6 (T16): an oversize record target has no input identity; the
    // caller reads at most MAX_RECORD_BYTES + 1 bytes and never hashes the
    // whole file.
    let input = if bytes.len() > crate::limits::MAX_RECORD_BYTES {
        InputIdentity::unknown()
    } else {
        InputIdentity::of_bytes(bytes)
    };
    Ok(Report {
        checks_disabled: options.checks_disabled(),
        strict_options: options.strict_options(),
        spec_version: options.reported_spec_version(),
        report_version: crate::REPORT_VERSION.to_owned(),
        spec: crate::SPEC.to_owned(),
        target: Target::Record,
        verdict,
        input,
        records,
        container: None,
        summary: Summary::Verdicts(summary),
        limitations,
        cases: Vec::new(),
        verifier: crate::report::VerifierInfo {
            name: crate::VERIFIER_NAME.to_owned(),
            version: crate::VERIFIER_VERSION.to_owned(),
        },
    })
}

/// Counts record verdicts.
pub(crate) fn count_verdicts(records: &[RecordReport]) -> VerdictCounts {
    let mut counts = VerdictCounts::default();
    for record in records {
        match record.verdict {
            Verdict::Valid => counts.valid += 1,
            Verdict::Invalid => counts.invalid += 1,
            Verdict::Unverifiable => counts.unverifiable += 1,
            Verdict::Erased => counts.erased += 1,
        }
    }
    counts
}

/// Verdict effect of an error code per `spec/error-codes.md`.
#[must_use]
pub(crate) fn effect(code: Code) -> Verdict {
    match code {
        e::SIG_UNVERIFIABLE
        | e::KEY_UNKNOWN
        | e::KEY_UNTRUSTED
        | e::GRANT_UNRESOLVED
        | e::GRANT_REVOKED
        | e::GRANT_EXPIRED
        | e::TS_UNTRUSTED
        | e::DEPENDENCY_UNDECIDED => Verdict::Unverifiable,
        _ => Verdict::Invalid,
    }
}

/// The three key-lifecycle kinds, whose kind pages carry their own signer
/// rules.
const KEY_LIFECYCLE_KINDS: [&str; 3] = [
    "weave.key.declared",
    "weave.key.rotated",
    "weave.key.revoked",
];

/// The relations along which labels propagate (§8.4).
const DERIVATION_RELS: [&str; 4] = [
    "derived_from",
    "reshaped_from",
    "migrated_from",
    "correction_of",
];

/// The grant codes that mean "cannot be established" (unverifiable).
const GRANT_ESTABLISHMENT_CODES: [Code; 3] =
    [e::GRANT_UNRESOLVED, e::GRANT_EXPIRED, e::GRANT_REVOKED];

/// §5.4 stage-to-action mapping for agent grant coverage.
fn stage_action(stage: &str) -> Option<&'static str> {
    match stage {
        "proposed" => Some("propose"),
        "accepted" => Some("accept"),
        "rejected" => Some("reject"),
        "withdrawn" => Some("withdraw"),
        "superseded" => Some("supersede"),
        _ => None,
    }
}

fn is_human_or_organization(class: &str) -> bool {
    matches!(class, "human" | "organization")
}

fn decode_material(value: Option<&crate::value::Value>) -> Option<[u8; 32]> {
    let bytes = crate::b64::decode_exact(value?.as_str()?, 32).ok()?;
    <[u8; 32]>::try_from(bytes.as_slice()).ok()
}

/// Runs the record pipeline once and, for a declaration or rotation that is
/// not valid, a second time with the §9.4 effects on its subject key's own
/// signature left out; when that run is valid its facts are admitted to the
/// key state (§5.3, S2/F38; Python `attempt_record`).
pub(crate) fn attempt_record(world: &World, ctx: &Ctx, index: usize) -> Outcome {
    let mut outcome = attempt_pass(world, ctx, index, true);
    outcome.admitted_declaration = None;
    outcome.admitted_rotation = None;
    if outcome.is_valid() || !outcome.envelope {
        return outcome;
    }
    if !matches!(
        world.slot(index).kind(),
        Some("weave.key.declared" | "weave.key.rotated")
    ) {
        return outcome;
    }
    let probe = attempt_pass(world, ctx, index, false);
    if probe.is_valid() {
        outcome.admitted_declaration = probe.key_declaration;
        outcome.admitted_rotation = probe.key_rotation;
    }
    outcome
}

/// One run of the pipeline (Python `_attempt_record_pass`).
fn attempt_pass(world: &World, ctx: &Ctx, index: usize, own_effects: bool) -> Outcome {
    let mut outcome = Outcome::default();
    let mut report = world.empty_report(index);
    report.errors.clear();
    let slot = world.slot(index);
    let Some(record) = slot.record.as_ref() else {
        let code = slot.parse_error.unwrap_or(e::JSON_INVALID);
        report.errors = vec![code];
        report.verdict = effect(code);
        outcome.report = Some(report);
        return outcome;
    };
    match &record.parsed {
        ParsedRecord::Invalid(partial) => {
            report.errors = vec![partial.code];
            report.verdict = if world.options.skipped(partial.code) {
                Verdict::Valid
            } else {
                effect(partial.code)
            };
            outcome.report = Some(report);
            outcome
        }
        ParsedRecord::Erased(placeholder) => {
            outcome.placeholder = true;
            let resolution = ctx.resolve(world, &placeholder.attestation);
            report.attestation = Some(AttestationReport {
                digest: placeholder.attestation.digest.clone(),
                state: resolution.state.to_owned(),
            });
            match resolution.state {
                MISSING => report.notices.push(n::REF_MISSING),
                UNVERIFIABLE => report.notices.push(n::REF_UNVERIFIABLE),
                _ => {}
            }
            report.verdict = Verdict::Erased;
            outcome.report = Some(report);
            outcome
        }
        ParsedRecord::Normal(envelope) => {
            outcome.envelope = true;
            let mut pass = Pass {
                world,
                ctx,
                index,
                own_effects,
                record,
                envelope,
                digest: slot.digest.clone().unwrap_or_default(),
                sigs: Vec::new(),
                states: Vec::new(),
                refs: Vec::new(),
                notices: Vec::new(),
                verified: BTreeSet::new(),
                deferred: None,
                outcome,
            };
            let result = pass.run();
            let mut outcome = pass.outcome;
            report.sigs = pass.states;
            report.refs = pass.refs;
            let mut notices = pass.notices;
            match result {
                Ok(()) => report.verdict = Verdict::Valid,
                Err(code) => {
                    report.errors = vec![code];
                    report.verdict = effect(code);
                }
            }
            notices.sort_unstable();
            notices.dedup();
            report.notices = notices;
            outcome.report = Some(report);
            outcome
        }
    }
}

/// A grant record's facts (Python `GrantRecord`).
struct GrantFacts<'a> {
    digest: String,
    actor_key: &'a str,
    actor_type: &'a str,
    spec: &'a GrantSpec,
    parent: Option<&'a RefObject>,
}

/// The authorising-grant facts of a slot, when it is a `weave.grant` record
/// with `action: "grant"` whose body passed its schema.
fn grant_facts(world: &World, index: usize) -> Option<GrantFacts<'_>> {
    let slot = world.slot(index);
    let envelope = slot.record.as_ref()?.envelope()?;
    let Some(KindBody::Grant(body)) = slot.body.as_ref() else {
        return None;
    };
    if body.action != GrantActionKind::Grant {
        return None;
    }
    Some(GrantFacts {
        digest: slot.digest.clone().unwrap_or_default(),
        actor_key: &envelope.actor.key,
        actor_type: &envelope.actor.actor_type,
        spec: body.grant.as_ref()?,
        parent: envelope.actor.grant.as_ref(),
    })
}

/// The state of one pipeline run.
struct Pass<'a> {
    world: &'a World,
    ctx: &'a Ctx,
    index: usize,
    /// False in the admission run: the subject key's own signature is exempt
    /// from §9.4 when its material is the record's own.
    own_effects: bool,
    record: &'a RecordFile,
    envelope: &'a Envelope,
    digest: String,
    sigs: Vec<SigEntry>,
    states: Vec<SigReportEntry>,
    refs: Vec<RefReport>,
    notices: Vec<Code>,
    /// Keys with a signature that passed (equation and §9.4).
    verified: BTreeSet<String>,
    /// §4.4 step 5 outcome of a signer rule, held to the end of step (7)
    /// (S2-FIX1 Q3).
    deferred: Option<Code>,
    outcome: Outcome,
}

impl<'a> Pass<'a> {
    fn skipped(&self, code: Code) -> bool {
        self.world.options.skipped(code)
    }

    /// §14.7 test-only hook: a step whose failure is skipped passes.
    fn gate(&self, result: Result<(), Code>) -> Result<(), Code> {
        match result {
            Err(code) if !self.skipped(code) => Err(code),
            _ => Ok(()),
        }
    }

    fn kind(&self) -> &str {
        &self.envelope.kind
    }

    fn body_str(&self, member: &str) -> Option<&str> {
        self.envelope.body.get_str(member)
    }

    fn signing_required(&self) -> bool {
        self.envelope.stage == "accepted"
            || envelope::SIGNER_CONSTRAINED_KINDS.contains(&self.kind())
    }

    fn run(&mut self) -> Result<(), Code> {
        // (3) `sigs` presence and format (§4.3) and the §4.4 absence rule.
        let absent_or_empty = match self.record.object.get("sigs") {
            None => true,
            Some(value) => value
                .as_array()
                .is_some_and(<[crate::value::Value]>::is_empty),
        };
        if self.signing_required() && absent_or_empty {
            self.gate(Err(e::SIG_REQUIRED))?;
        }
        match envelope::parse_sigs(&self.record.object) {
            Ok(sigs) => self.sigs = sigs.unwrap_or_default(),
            Err(code) => self.gate(Err(code))?,
        }
        // §14.5 ordering exceptions (T1, T13): the key-material structure of a
        // key declaration or rotation is decided before any key resolution.
        if let Some(code) = crate::kinds::key_material_structural_error(self.envelope) {
            self.gate(Err(code))?;
        }
        // (4)/(5) key resolution, Ed25519 verification, key lifecycle.
        let signatures = self.verify_signatures();
        self.gate(signatures)?;
        let required = self.check_required_signers();
        self.gate(required)?;
        // (6) kind body schema.
        let world = self.world;
        let slot = world.slot(self.index);
        if let Some(code) = slot.body_error {
            self.gate(Err(code))?;
        }
        let body = slot.body.as_ref();
        // (7) kind semantics.
        let semantics = self.check_kind_semantics(body);
        self.gate(semantics)?;
        // (8) actor and authorisation.
        let actor = self.check_actor_and_authorization();
        self.gate(actor)?;
        // (9) labels, consent and propagation.
        let labels = self.check_labels();
        self.gate(labels)?;
        // (10) reference resolution and kind contradictions.
        let references = self.check_references();
        self.gate(references)?;
        // §7.3 opaque-kind notice.
        if !envelope::is_registered_kind(self.kind()) {
            self.notices.push(n::KIND_UNKNOWN_OPAQUE);
        }
        if self.envelope.stage == "accepted" && !self.has_human_signature() {
            self.notices.push(n::NO_HUMAN_SIGNATURE);
        }
        Ok(())
    }

    /// The key a declaration or rotation states for itself (Python
    /// `_lifecycle_subject_key`).
    fn subject_key(&self) -> Option<&str> {
        match self.kind() {
            "weave.key.declared" => self.body_str("key"),
            "weave.key.rotated" => self.body_str("new_key"),
            _ => None,
        }
    }

    /// Python `_resolve_signing_key`: `(material, from_context)`.
    fn resolve_signing_key(&self, key: &str) -> (Option<[u8; 32]>, bool) {
        let body = &self.envelope.body;
        // Version 1.1 (§5.3, S-20): a key with no governing class has material
        // for one signature only, its own on the rotation that introduces it.
        let own_subject = match self.kind() {
            "weave.key.declared" => body.get_str("key") == Some(key),
            "weave.key.rotated" => body.get_str("new_key") == Some(key),
            _ => false,
        };
        if !self.world.options.version_1_0()
            && !own_subject
            && self.world.governing_class_of(key).is_none()
        {
            return (None, false);
        }
        if self.kind() == "weave.key.declared" {
            if body.get_str("key") == Some(key) {
                return (decode_material(body.get("public_key")), false);
            }
            if let Some((material, _)) = self.ctx.declaration_material(key) {
                return (Some(*material), false);
            }
        }
        if self.kind() == "weave.key.rotated" {
            if body.get_str("new_key") == Some(key) && body.contains("new_public_key") {
                return (decode_material(body.get("new_public_key")), false);
            }
            if body.get_str("old_key") == Some(key)
                && body
                    .get("old_public_key")
                    .is_some_and(|value| !value.is_null())
            {
                return (decode_material(body.get("old_public_key")), false);
            }
        }
        match self.ctx.public_key(key) {
            Some(material) => (Some(material), true),
            None => (None, false),
        }
    }

    /// The §14.9 TOFU predicate for one signature check (Python
    /// `_signature_context_trusted`).
    fn signature_context_trusted(&self, key: &str, from_context: bool) -> bool {
        if KEY_LIFECYCLE_KINDS.contains(&self.kind()) && key != self.envelope.actor.key {
            return false;
        }
        if self.kind() == "weave.key.declared" {
            if self.body_str("key") == Some(key) {
                return false;
            }
            if let Some(keyset) = self.ctx.declared_material_keyset.get(key) {
                return !keyset;
            }
        }
        if !from_context {
            return false;
        }
        self.ctx.material_keyset.get(key) == Some(&false)
    }

    /// Checks (4) and (5) (Python `_verify_signatures`): every `ed25519`
    /// entry's key is resolved first; each resolved entry is judged in array
    /// order by the §3.4 equation and then the §9.4 effects. The first invalid
    /// outcome decides, then an unresolved key (`E_KEY_UNKNOWN`), then the
    /// first unverifiable outcome; a key whose window is undecided is one of
    /// those (S5-FIX3/W).
    fn verify_signatures(&mut self) -> Result<(), Code> {
        let message = digest::record_signature_message(&self.digest);
        let subject = self.subject_key().map(str::to_owned);
        let resolved: Vec<(Option<[u8; 32]>, bool)> = self
            .sigs
            .iter()
            .map(|entry| {
                if entry.known_algorithm {
                    self.resolve_signing_key(&entry.key)
                } else {
                    (None, false)
                }
            })
            .collect();
        let unknown_key = self
            .sigs
            .iter()
            .zip(&resolved)
            .any(|(entry, (material, _))| entry.known_algorithm && material.is_none());
        let mut first_invalid: Option<Code> = None;
        let mut first_unverifiable: Option<Code> = None;
        let mut states: Vec<SigReportEntry> = Vec::new();
        for (entry, (material, from_context)) in self.sigs.iter().zip(&resolved) {
            let state = |state: &str| SigReportEntry {
                key: entry.key.clone(),
                state: state.to_owned(),
            };
            if !entry.known_algorithm {
                states.push(state("ignored"));
                continue;
            }
            let Some(material) = material else {
                states.push(state("unverified"));
                self.notices.push(n::KEY_UNDECLARED);
                continue;
            };
            // §14.6 (S2/F42): the check counts once context material is used.
            if self.signature_context_trusted(&entry.key, *from_context) {
                self.notices.push(n::KEY_TOFU);
            }
            if let Err(code) = self
                .world
                .verify_equation(material, &entry.decoded_value, &message)
            {
                states.push(state("invalid"));
                first_invalid.get_or_insert(code);
                continue;
            }
            if *from_context || self.own_effects || subject.as_deref() != Some(entry.key.as_str()) {
                if let Err(code) = self.ctx.check_effects(
                    &entry.key,
                    self.envelope.recorded_at,
                    &self.world.evidence,
                    false,
                ) {
                    states.push(state("unverified"));
                    if effect(code) == Verdict::Invalid {
                        first_invalid.get_or_insert(code);
                    } else {
                        first_unverifiable.get_or_insert(code);
                    }
                    continue;
                }
            }
            states.push(state("valid"));
            self.verified.insert(entry.key.clone());
        }
        // S2-FIX3 F72 (§5.3, Q2): every signature other than the subject
        // key's counts only when it passes.
        self.outcome.nonsubject_failed = self.sigs.iter().zip(&states).any(|(entry, state)| {
            entry.known_algorithm
                && subject.as_deref() != Some(entry.key.as_str())
                && state.state != "valid"
        });
        self.outcome.nonsubject_passed = !self.outcome.nonsubject_failed;
        self.states = states;
        if let Some(code) = first_invalid {
            return Err(code);
        }
        if unknown_key {
            return Err(e::KEY_UNKNOWN);
        }
        match first_unverifiable {
            Some(code) => Err(code),
            None => Ok(()),
        }
    }

    /// §4.4 step 5: whether a key is declared anywhere in the verification
    /// context, the record itself included (Python `_declared_anywhere`).
    fn declared_anywhere(&self, key: &str) -> bool {
        if self.ctx.is_declared(key) || self.ctx.declaration_material(key).is_some() {
            return true;
        }
        let body = &self.envelope.body;
        match self.kind() {
            "weave.key.declared" => body.get_str("key") == Some(key),
            "weave.key.rotated" => {
                (body.get_str("new_key") == Some(key) && body.contains("new_public_key"))
                    || (body.get_str("old_key") == Some(key)
                        && body
                            .get("old_public_key")
                            .is_some_and(|value| !value.is_null()))
            }
            _ => false,
        }
    }

    /// §4.4 steps 4-5 when the required signer has no verified signature
    /// (Python `signer_obligation_error`).
    fn signer_obligation_error(&self, code: Code, required: &[&str]) -> Code {
        if !self.verified.is_empty() {
            return code;
        }
        if !required.iter().any(|key| self.declared_anywhere(key)) {
            return e::KEY_UNKNOWN;
        }
        e::SIG_UNVERIFIABLE
    }

    /// The outcome of a failed signer rule of a signer-constrained kind
    /// (Python `_signer_rule_error`): the code when some signature verified,
    /// else `None` with the step-5 outcome held back.
    fn signer_rule_error(&mut self, code: Code, required: &[&str]) -> Option<Code> {
        let error = self.signer_obligation_error(code, required);
        if !self.verified.is_empty() {
            return Some(error);
        }
        self.deferred.get_or_insert(error);
        None
    }

    /// Python `_require_valid_signer`.
    fn require_valid_signer(&mut self, key: &str, code: Code) -> Result<(), Code> {
        if self.verified.contains(key) {
            return Ok(());
        }
        match self.signer_rule_error(code, &[key]) {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Required-signer existence after signature verification (Python
    /// `_check_required_signers`).
    fn check_required_signers(&self) -> Result<(), Code> {
        if !self.signing_required()
            || envelope::SIGNER_CONSTRAINED_KINDS.contains(&self.kind())
            || self.verified.contains(&self.envelope.actor.key)
        {
            return Ok(());
        }
        Err(self.signer_obligation_error(e::SIG_REQUIRED, &[&self.envelope.actor.key]))
    }

    /// Check (7) (Python `_check_kind_semantics`): the kind's rules, then a
    /// held-back step-5 outcome.
    fn check_kind_semantics(&mut self, body: Option<&KindBody>) -> Result<(), Code> {
        match self.check_kind_rules(body) {
            // S6/X2 (§9.3, §5.3 step 5): the signer rule fails in the strict
            // computation, but a verified signer is human or organization by a
            // declaration that is possibly valid: the failure is not certain.
            Err(code)
                if code == e::KEY_REVOKE_SIGNER
                    && matches!(body, Some(KindBody::KeyRevoked(_)))
                    && self.revocation_signer_possible() =>
            {
                return Err(e::DEPENDENCY_UNDECIDED);
            }
            result => result?,
        }
        match self.deferred {
            Some(code) => Err(code),
            None => Ok(()),
        }
    }

    /// S6/X2 (§9.3 three-valued; Python `_revocation_signer_possible`): a
    /// verified signer has a structurally valid human/organization
    /// declaration in the possible set Uv of a strict computation.
    fn revocation_signer_possible(&self) -> bool {
        let Some(negative) = self.ctx.negative.as_ref() else {
            return false;
        };
        if !negative.strict {
            return false;
        }
        self.world.members.iter().any(|&index| {
            let slot = &self.world.slots[index];
            slot.decl_schema.as_ref().is_some_and(|schema| {
                self.verified.contains(&schema.key)
                    && is_human_or_organization(&schema.key_type)
                    && slot
                        .digest
                        .as_deref()
                        .is_some_and(|digest| negative.possibly_valid(digest))
            })
        })
    }

    fn check_kind_rules(&mut self, body: Option<&KindBody>) -> Result<(), Code> {
        let envelope = self.envelope;
        match body {
            Some(KindBody::KeyDeclared(declared)) => self.check_declared(declared),
            Some(KindBody::KeyRotated(rotated)) => {
                if rotated.old_key == rotated.new_key {
                    return Err(e::KEY_ROTATION_KEYS);
                }
                let new_public_key = <[u8; 32]>::try_from(rotated.new_public_key.as_slice())
                    .map_err(|_| e::KEY_ROTATION_KEYS)?;
                if digest::derive_key_id(&new_public_key) != rotated.new_key {
                    return Err(e::KEY_ROTATION_KEYS);
                }
                let old_public_key = match rotated.old_public_key.as_deref() {
                    Some(bytes) => {
                        let old = <[u8; 32]>::try_from(bytes).map_err(|_| e::KEY_ROTATION_KEYS)?;
                        if digest::derive_key_id(&old) != rotated.old_key {
                            return Err(e::KEY_ROTATION_KEYS);
                        }
                        Some(old)
                    }
                    None => None,
                };
                self.outcome.key_rotation = Some(KeyRot {
                    old_key: rotated.old_key.clone(),
                    new_key: rotated.new_key.clone(),
                    old_public_key,
                    new_public_key,
                });
                self.require_valid_signer(&rotated.old_key, e::KEY_ROTATION_SIGS)?;
                self.require_valid_signer(&rotated.new_key, e::KEY_ROTATION_SIGS)?;
                // §9.2 rule 4: a cross-class rotation is invalid (the e63ef40
                // rule of H1, kept by S5-FIX4; the class is the governing one,
                // S5-FIX3 M2). Not made while a step-5 outcome is held back.
                if self.deferred.is_none() {
                    for key in [&rotated.old_key, &rotated.new_key] {
                        if self
                            .world
                            .governing_class_of(key)
                            .is_some_and(|class| class != envelope.actor.actor_type)
                        {
                            return Err(e::ACTOR_KEY_TYPE_MISMATCH);
                        }
                    }
                }
                Ok(())
            }
            Some(KindBody::KeyRevoked(revoked)) => {
                if revoked.effective_at > envelope.recorded_at {
                    return Err(e::KEY_REVOKE_EFFECTIVE);
                }
                // §9.3: a signer is human/organization by the class of its
                // key's valid governing declaration.
                let mut allowed: BTreeSet<&str> = self
                    .sigs
                    .iter()
                    .map(|entry| entry.key.as_str())
                    .filter(|key| self.ctx.key_type(key).is_some_and(is_human_or_organization))
                    .collect();
                if revoked.reason != RevokeReason::Compromise {
                    allowed.insert(&revoked.key);
                }
                if !allowed.iter().any(|key| self.verified.contains(*key)) {
                    let actor_key = envelope.actor.key.clone();
                    if let Some(code) = self.signer_rule_error(e::KEY_REVOKE_SIGNER, &[&actor_key])
                    {
                        return Err(code);
                    }
                }
                self.outcome.key_revocation = Some(KeyRev {
                    key_id: revoked.key.clone(),
                    compromise: revoked.reason == RevokeReason::Compromise,
                    effective_at: revoked.effective_at,
                    digest: self.digest.clone(),
                });
                Ok(())
            }
            Some(KindBody::Grant(grant)) => match grant.action {
                GrantActionKind::Revoke => self.check_grant_revocation(grant.revoke.as_ref()),
                GrantActionKind::Grant => {
                    let Some(spec) = grant.grant.as_ref() else {
                        return Err(e::GRANT_SCHEMA);
                    };
                    if spec
                        .valid_until
                        .is_some_and(|until| spec.valid_from > until)
                    {
                        return Err(e::KEY_VALIDITY);
                    }
                    let actor_key = envelope.actor.key.clone();
                    self.require_valid_signer(&actor_key, e::GRANT_GRANTER)?;
                    if is_human_or_organization(&envelope.actor.actor_type) {
                        return Ok(());
                    }
                    let child = GrantFacts {
                        digest: self.digest.clone(),
                        actor_key: &envelope.actor.key,
                        actor_type: &envelope.actor.actor_type,
                        spec,
                        parent: envelope.actor.grant.as_ref(),
                    };
                    let parent = self.resolve_grant(envelope.actor.grant.as_ref())?;
                    check_delegation(&child, &parent)?;
                    let seen: BTreeSet<String> = std::iter::once(self.digest.clone()).collect();
                    self.validate_grant_chain(parent, envelope.recorded_at, seen)
                }
            },
            Some(KindBody::ConsentGranted(consent)) => {
                if !is_human_or_organization(&envelope.actor.actor_type) {
                    return Err(e::ACTOR_KEY_TYPE_MISMATCH);
                }
                if consent
                    .valid_until
                    .is_some_and(|until| consent.valid_from > until)
                {
                    return Err(e::CONSENT_VALIDITY);
                }
                let actor_key = envelope.actor.key.clone();
                self.require_valid_signer(&actor_key, e::ACTOR_KEY_TYPE_MISMATCH)
            }
            Some(KindBody::ConsentRevoked(revoked)) => {
                if !is_human_or_organization(&envelope.actor.actor_type) {
                    return Err(e::ACTOR_KEY_TYPE_MISMATCH);
                }
                let actor_key = envelope.actor.key.clone();
                self.require_valid_signer(&actor_key, e::ACTOR_KEY_TYPE_MISMATCH)?;
                let resolution = self.ctx.resolve(self.world, &revoked.revokes);
                let target = match (&resolution.target, resolution.state) {
                    (Some(target), FOUND) => target.clone(),
                    // S5-FIX4 (§5.3 step 5): a consent grant that is only
                    // possibly valid leaves the revocation undecided; a target
                    // of another kind, or one the kind claim contradicts,
                    // fails it either way.
                    (Some(target), _)
                        if target.kind.as_deref() == Some("weave.consent.granted")
                            && revoked
                                .revokes
                                .kind
                                .as_ref()
                                .is_none_or(|claim| Some(claim) == target.kind.as_ref())
                            && self.ctx.target_possibly_valid(&resolution) =>
                    {
                        return Err(e::DEPENDENCY_UNDECIDED)
                    }
                    _ => return Err(e::CONSENT_REVOKE_REF),
                };
                if kind_claim_mismatch(&revoked.revokes, &resolution) {
                    return Err(e::REF_KIND_MISMATCH);
                }
                if target.kind.as_deref() != Some("weave.consent.granted") {
                    return Err(e::CONSENT_REVOKE_REF);
                }
                self.outcome.consent_revocation = Some(ConsentRev {
                    digest: self.digest.clone(),
                    target_digest: target.digest.unwrap_or_default(),
                    effective_at: revoked.effective_at,
                });
                Ok(())
            }
            Some(KindBody::Erasure(erasure)) => self.check_erasure_actor(erasure.basis.as_ref()),
            Some(KindBody::Opaque) | None => Ok(()),
        }
    }

    /// `weave.key.declared` (Python `check_declared_semantics`).
    fn check_declared(&mut self, declared: &crate::kinds::KeyDeclaredBody) -> Result<(), Code> {
        let envelope = self.envelope;
        let key = declared.key.as_str();
        if envelope.actor.actor_type != declared.key_type {
            return Err(e::ACTOR_KEY_TYPE_MISMATCH);
        }
        let automated = matches!(declared.key_type.as_str(), "agent" | "program" | "device");
        if automated && declared.owner.is_none() {
            return Err(e::KEY_OWNER_MISSING);
        }
        let public_key =
            <[u8; 32]>::try_from(declared.public_key.as_slice()).map_err(|_| e::KEY_PUBLIC_KEY)?;
        if digest::derive_key_id(&public_key) != key {
            return Err(e::KEY_ID_MISMATCH);
        }
        if declared
            .valid_from
            .zip(declared.valid_until)
            .is_some_and(|(from, until)| from > until)
        {
            return Err(e::KEY_VALIDITY);
        }
        let mut deferred = false;
        if !self.verified.contains(key) {
            match self.signer_rule_error(e::KEY_DECLARED_NOT_SELF_SIGNED, &[key]) {
                Some(code) => return Err(code),
                None => deferred = true,
            }
        }
        // S1, U4: a key id with another governing class may not be reclassified.
        if self
            .world
            .governing_class_of(key)
            .is_some_and(|class| class != declared.key_type)
        {
            return Err(e::KEY_CLASS_CONFLICT);
        }
        let keyset = self.world.slot(self.index).is_keyset();
        if automated {
            let owner = declared.owner.as_deref().unwrap_or_default();
            // S2-FIX3 F73: the owner resolves through declared material only.
            let Some((_, material_class)) = self.ctx.declaration_material(owner) else {
                return Err(e::KEY_UNKNOWN);
            };
            // S5-FIX3/W: the owner's class is its governing class.
            let owner_class = self
                .world
                .governing_class_of(owner)
                .unwrap_or(material_class.as_str());
            if !is_human_or_organization(owner_class) {
                return Err(e::KEY_OWNER_MISSING);
            }
            if !self.verified.contains(owner) && !deferred {
                return Err(e::KEY_DECLARED_NOT_COSIGNED);
            }
            if !self.ctx.trusted.contains(owner) {
                return Err(e::KEY_UNTRUSTED);
            }
        } else if !keyset {
            let trusted = &self.ctx.trusted;
            let already = trusted.contains(key)
                && self
                    .ctx
                    .trusted_by_another_record(key, &self.digest, keyset);
            let cosigned = self
                .verified
                .iter()
                .any(|signer| signer != key && trusted.contains(signer));
            if !already && !cosigned && !deferred {
                if self.verified.len() == 1 && self.verified.contains(key) {
                    self.notices.push(n::SELF_ATTESTED_ROOT_KEY);
                }
                return Err(e::KEY_UNTRUSTED);
            }
        }
        self.outcome.key_declaration = Some(KeyDecl {
            key_id: key.to_owned(),
            key_type: declared.key_type.clone(),
            public_key,
            recorded_at: envelope.recorded_at,
            digest: self.digest.clone(),
            keyset,
        });
        Ok(())
    }

    /// A grant revocation (Python `_check_grant_revocation`).
    fn check_grant_revocation(
        &mut self,
        revoke: Option<&crate::kinds::RevokeSpec>,
    ) -> Result<(), Code> {
        let Some(revoke) = revoke else {
            return Err(e::GRANT_SCHEMA);
        };
        let resolution = self.ctx.resolve(self.world, &revoke.revokes);
        let target = match (&resolution.target, resolution.state) {
            (Some(target), FOUND) => target.clone(),
            // S5-FIX4 (§5.3 step 5, §5.5.4): an authorising grant that is only
            // possibly valid leaves the revocation unresolved; a target that
            // is not an authorising grant, or that the kind claim contradicts,
            // fails it either way.
            (Some(target), _)
                if target.kind.as_deref() == Some("weave.grant")
                    && revoke
                        .revokes
                        .kind
                        .as_ref()
                        .is_none_or(|claim| Some(claim) == target.kind.as_ref())
                    && grant_facts(self.world, target.slot).is_some()
                    && self.ctx.target_possibly_valid(&resolution) =>
            {
                return Err(e::GRANT_UNRESOLVED)
            }
            _ => return Err(e::GRANT_REVOKE_REF),
        };
        if target.kind.as_deref() != Some("weave.grant") {
            return Err(e::GRANT_REVOKE_REF);
        }
        let Some(target_grant) = grant_facts(self.world, target.slot) else {
            return Err(e::GRANT_REVOKE_REF);
        };
        if kind_claim_mismatch(&revoke.revokes, &resolution) {
            return Err(e::REF_KIND_MISMATCH);
        }
        let allowed: BTreeSet<String> = match &target_grant.spec.revocation {
            Some(keys) => keys.iter().cloned().collect(),
            None => {
                let mut keys = self.ctx.rotation_successors(target_grant.actor_key);
                keys.insert(target_grant.actor_key.to_owned());
                keys
            }
        };
        if !allowed.iter().any(|key| self.verified.contains(key)) {
            // S5-FIX4 (§5.3 step 5, §5.5.4): a signer that is an authorised
            // successor only through a rotation the computation does not find
            // valid, but that is possibly valid, leaves it unresolved.
            if target_grant.spec.revocation.is_none()
                && self
                    .ctx
                    .possible_rotation_successors(target_grant.actor_key)
                    .iter()
                    .any(|key| self.verified.contains(key))
            {
                return Err(e::GRANT_UNRESOLVED);
            }
            let actor_key = self.envelope.actor.key.clone();
            if let Some(code) = self.signer_rule_error(e::GRANT_REVOKE_SIGNER, &[&actor_key]) {
                return Err(code);
            }
        }
        self.outcome.grant_revocation = Some(GrantRev {
            digest: self.digest.clone(),
            effective_at: revoke.effective_at,
            target_digest: target_grant.digest,
        });
        Ok(())
    }

    /// Python `_raise_unestablished` (§5.5.2 step 1 in two tiers).
    fn unestablished(resolution: &crate::context::Resolution) -> Code {
        match &resolution.target {
            Some(target) if target.verdict_or_unverifiable() == Verdict::Invalid => {
                e::GRANT_GRANTER
            }
            _ => e::GRANT_UNRESOLVED,
        }
    }

    /// Python `grants._resolve_grant`: a reference to a valid authorising grant.
    fn resolve_grant(&self, reference: Option<&RefObject>) -> Result<GrantFacts<'a>, Code> {
        let Some(reference) = reference else {
            return Err(e::GRANT_UNRESOLVED);
        };
        let resolution = self.ctx.resolve(self.world, reference);
        let target = match (&resolution.target, resolution.state) {
            (Some(target), FOUND) => target,
            _ => return Err(Self::unestablished(&resolution)),
        };
        if target.kind.as_deref() != Some("weave.grant") {
            return Err(e::GRANT_GRANTER);
        }
        grant_facts(self.world, target.slot).ok_or(e::GRANT_GRANTER)
    }

    /// Python `validate_grant_chain` (§5.5.2): the whole chain is walked,
    /// then every link's revocation (certain, then undecided), then every
    /// link's window, then the depth bound.
    fn validate_grant_chain(
        &self,
        grant: GrantFacts<'a>,
        at: crate::time::Timestamp,
        mut seen: BTreeSet<String>,
    ) -> Result<(), Code> {
        let mut links = 0usize;
        let mut chain: Vec<(
            String,
            crate::time::Timestamp,
            Option<crate::time::Timestamp>,
        )> = Vec::new();
        let mut grant = grant;
        loop {
            if !seen.insert(grant.digest.clone()) {
                return Err(e::GRANT_UNRESOLVED);
            }
            chain.push((
                grant.digest.clone(),
                grant.spec.valid_from,
                grant.spec.valid_until,
            ));
            if is_human_or_organization(grant.actor_type) {
                break;
            }
            let parent = self.resolve_grant(grant.parent)?;
            check_delegation(&grant, &parent)?;
            grant = parent;
            links += 1;
        }
        for (digest_string, _, _) in &chain {
            if self.ctx.grant_revoked_as_of(digest_string, at) {
                return Err(e::GRANT_REVOKED);
            }
        }
        for (digest_string, _, _) in &chain {
            if self.ctx.grant_revocation_undecided(digest_string, at) {
                return Err(e::GRANT_UNRESOLVED);
            }
        }
        for (_, from, until) in &chain {
            if at < *from || until.is_some_and(|until| at > until) {
                return Err(e::GRANT_EXPIRED);
            }
        }
        if links > crate::limits::MAX_GRANT_CHAIN {
            return Err(e::GRANT_UNRESOLVED);
        }
        Ok(())
    }

    /// The authorising grant of an erasure (Python `_erasure_grant_envelope`).
    fn erasure_grant(&self, reference: &RefObject) -> Result<GrantFacts<'a>, Code> {
        let resolution = self.ctx.resolve(self.world, reference);
        let target = match (&resolution.target, resolution.state) {
            (Some(target), FOUND) => target,
            (Some(target), _) if target.verdict_or_unverifiable() == Verdict::Invalid => {
                return Err(e::ERASE_ACTOR)
            }
            _ => return Err(e::GRANT_UNRESOLVED),
        };
        if target.kind.as_deref() != Some("weave.grant") {
            return Err(e::ERASE_ACTOR);
        }
        grant_facts(self.world, target.slot).ok_or(e::ERASE_ACTOR)
    }

    /// Erasure signer rules (Python `_check_erasure_actor`).
    fn check_erasure_actor(&mut self, basis: Option<&RefObject>) -> Result<(), Code> {
        let envelope = self.envelope;
        let actor_key = envelope.actor.key.clone();
        let agent = match envelope.actor.actor_type.as_str() {
            "human" | "organization" => {
                return self.require_valid_signer(&actor_key, e::ERASE_ACTOR);
            }
            "agent" => true,
            _ => false,
        };
        let reference = if agent {
            envelope.actor.grant.as_ref()
        } else {
            basis
        };
        let Some(reference) = reference else {
            return Err(e::ERASE_ACTOR);
        };
        self.require_valid_signer(&actor_key, e::ERASE_ACTOR)?;
        let grant = self.erasure_grant(reference)?;
        if grant.spec.grantee_key != envelope.actor.key {
            return Err(e::ERASE_ACTOR);
        }
        let has = |items: &[String], wanted: &str| items.iter().any(|item| item == wanted);
        let covered = if agent {
            has(&grant.spec.kinds, "weave.erasure")
                && has(&grant.spec.actions, "accept")
                && has(&grant.spec.actions, "erase")
        } else {
            has(&grant.spec.actions, "erase") && has(&grant.spec.kinds, "weave.erasure")
        };
        if !covered {
            return Err(e::ERASE_ACTOR);
        }
        match self.validate_grant_chain(grant, envelope.recorded_at, BTreeSet::new()) {
            Err(code) if !GRANT_ESTABLISHMENT_CODES.contains(&code) => Err(e::ERASE_ACTOR),
            other => other,
        }
    }

    /// Check (8) (Python `_check_actor_and_authorization`): the governing
    /// class of every `ed25519` signature's key in array order, the class of
    /// `actor.key` itself, then an agent's grant coverage.
    fn check_actor_and_authorization(&self) -> Result<(), Code> {
        let envelope = self.envelope;
        if KEY_LIFECYCLE_KINDS.contains(&self.kind()) {
            return Ok(());
        }
        let actor_type = envelope.actor.actor_type.as_str();
        for entry in self.sigs.iter().filter(|entry| entry.known_algorithm) {
            let Some(class) = self.world.governing_class_of(&entry.key) else {
                continue;
            };
            if entry.key == envelope.actor.key {
                if class != actor_type {
                    return Err(e::ACTOR_KEY_TYPE_MISMATCH);
                }
            } else {
                if is_human_or_organization(class) && !is_human_or_organization(actor_type) {
                    return Err(e::ACTOR_HUMAN_KEY);
                }
                // §5.1 for the kinds without signer rules of their own (the
                // e63ef40 scope of this comparison in H1, kept by S5-FIX4).
                if class != actor_type && !envelope::SIGNER_CONSTRAINED_KINDS.contains(&self.kind())
                {
                    return Err(e::ACTOR_KEY_TYPE_MISMATCH);
                }
            }
        }
        if let Some(class) = self.world.governing_class_of(&envelope.actor.key) {
            let signed_by_actor = self
                .sigs
                .iter()
                .any(|entry| entry.known_algorithm && entry.key == envelope.actor.key);
            if class != actor_type && !signed_by_actor {
                return Err(e::ACTOR_KEY_TYPE_MISMATCH);
            }
        }
        if actor_type == "agent" && self.kind() != "weave.grant" {
            self.check_agent_authorization()?;
        }
        Ok(())
    }

    /// Python `grants.check_agent_authorization` (§5.4).
    fn check_agent_authorization(&self) -> Result<(), Code> {
        let envelope = self.envelope;
        let Some(reference) = envelope.actor.grant.as_ref() else {
            return Err(e::ENV_ACTOR_GRANT_MISSING);
        };
        let resolution = self.ctx.resolve(self.world, reference);
        let target = match (&resolution.target, resolution.state) {
            (Some(target), FOUND) => target,
            _ => return Err(Self::unestablished(&resolution)),
        };
        if target.kind.as_deref() != Some("weave.grant") {
            return Err(e::GRANT_GRANTER);
        }
        let grant = grant_facts(self.world, target.slot).ok_or(e::GRANT_GRANTER)?;
        if grant.spec.grantee_key != envelope.actor.key {
            return Err(e::GRANT_GRANTEE_MISMATCH);
        }
        if !grant.spec.kinds.iter().any(|kind| kind == &envelope.kind) {
            return Err(e::GRANT_NOT_APPLICABLE);
        }
        let action = stage_action(&envelope.stage).ok_or(e::ENV_STAGE)?;
        if !grant
            .spec
            .actions
            .iter()
            .any(|candidate| candidate == action)
        {
            return Err(e::GRANT_NOT_APPLICABLE);
        }
        self.validate_grant_chain(grant, envelope.recorded_at, BTreeSet::new())
    }

    /// The envelope of a reference target, whether or not it was judged yet
    /// (Python `labels._structural_envelope`).
    fn target_envelope(&self, slot: usize) -> Option<&Envelope> {
        self.world.slot(slot).record.as_ref()?.envelope()
    }

    /// Check (9) (Python `_check_labels`): strictest-label propagation, then
    /// the consent reference; a failure that only a possibly valid record
    /// causes is `E_DEPENDENCY_UNDECIDED`, after the step's other checks.
    fn check_labels(&mut self) -> Result<(), Code> {
        let (propagation_notices, propagation_undecided) = self.check_label_propagation()?;
        let (consent_notices, consent_undecided) = self.check_consent_reference()?;
        if propagation_undecided || consent_undecided {
            return Err(e::DEPENDENCY_UNDECIDED);
        }
        self.notices.extend(propagation_notices);
        self.notices.extend(consent_notices);
        Ok(())
    }

    /// Python `labels.check_label_propagation`.
    fn check_label_propagation(&self) -> Result<(Vec<Code>, bool), Code> {
        let envelope = self.envelope;
        let own_rank = envelope
            .labels
            .as_ref()
            .and_then(crate::envelope::Labels::sensitivity_rank);
        let mut notices: Vec<Code> = Vec::new();
        let mut undecided = false;
        for entry in &envelope.refs {
            if !DERIVATION_RELS.contains(&entry.rel.as_str()) {
                continue;
            }
            let resolution = self.ctx.resolve(self.world, &entry.reference);
            let status = self.ctx.negative_target(&resolution);
            let target = match (status, &resolution.target) {
                (Some(_), Some(target)) => self.target_envelope(target.slot),
                _ => None,
            };
            let (Some(status), Some(target)) = (status, target) else {
                notices.push(n::LABEL_PROPAGATION_UNCHECKED);
                continue;
            };
            let target_rank = target
                .labels
                .as_ref()
                .and_then(crate::envelope::Labels::sensitivity_rank);
            let violated = match (own_rank, target_rank) {
                (None, Some(rank)) => rank > 0,
                (Some(own), Some(rank)) => own < rank,
                (_, None) => false,
            };
            if !violated {
                continue;
            }
            if status == ReadStatus::Certain {
                return Err(e::LABEL_DOWNGRADE);
            }
            undecided = true;
        }
        notices.sort_unstable();
        notices.dedup();
        Ok((notices, undecided))
    }

    /// Python `labels.check_consent_reference`.
    fn check_consent_reference(&self) -> Result<(Vec<Code>, bool), Code> {
        let envelope = self.envelope;
        let Some(consent) = envelope
            .labels
            .as_ref()
            .and_then(|labels| labels.consent.as_ref())
        else {
            return Ok((Vec::new(), false));
        };
        let resolution = self.ctx.resolve(self.world, consent);
        if resolution.state == ERASED {
            // v1.0.1: a placeholder does not carry the erased record's kind,
            // so a reference resolved to `erased` is not kind-checked
            // (`E_REF_KIND_MISMATCH` in spec/error-codes.md; §6.3 exception;
            // Q32), and the consent checks are made only when the target is
            // valid (§5.3 step 5). Neither the cited consent nor its
            // withdrawal can be established: the notice, and no change to the
            // verdict (§8.6). This returns before the target's kind is read,
            // so the last arm below cannot report the placeholder's kind as a
            // non-consent kind.
            return Ok((vec![n::CONSENT_UNRESOLVED], false));
        }
        let status = self.ctx.negative_target(&resolution);
        let (Some(status), Some(target)) = (status, resolution.target.as_ref()) else {
            return Ok((vec![n::CONSENT_UNRESOLVED], false));
        };
        let fail = |code: Code| -> Result<(Vec<Code>, bool), Code> {
            if status == ReadStatus::Certain {
                Err(code)
            } else {
                Ok((Vec::new(), true))
            }
        };
        if let (Some(claim), Some(kind)) = (consent.kind.as_deref(), target.kind.as_deref()) {
            if claim != kind {
                return fail(e::REF_KIND_MISMATCH);
            }
        }
        match target.kind.as_deref() {
            Some("weave.consent.granted") => {
                match self.ctx.consent_revoked_as_of(
                    target.digest.as_deref().unwrap_or_default(),
                    envelope.recorded_at,
                ) {
                    Err(_) => Ok((Vec::new(), true)),
                    Ok(Some(_)) => fail(e::CONSENT_REVOKED),
                    Ok(None) => Ok((Vec::new(), false)),
                }
            }
            Some("weave.consent.revoked") => {
                let effective_at = self
                    .target_envelope(target.slot)
                    .and_then(|target| target.body.get_str("effective_at"))
                    .and_then(crate::time::Timestamp::parse);
                if effective_at.is_some_and(|effective_at| effective_at <= envelope.recorded_at) {
                    return fail(e::CONSENT_REVOKED);
                }
                Ok((Vec::new(), false))
            }
            _ => fail(e::REF_KIND_MISMATCH),
        }
    }

    /// Check (10) (Python `_check_references`): every reference is resolved
    /// and reported; a certain kind contradiction is `E_REF_KIND_MISMATCH`,
    /// else a possible one is `E_DEPENDENCY_UNDECIDED`.
    fn check_references(&mut self) -> Result<(), Code> {
        let mut mismatched = false;
        let mut undecided = false;
        for (position, entry) in self.envelope.refs.iter().enumerate() {
            let resolution = self.ctx.resolve(self.world, &entry.reference);
            self.refs.push(RefReport {
                index: position,
                rel: entry.rel.clone(),
                state: resolution.state.to_owned(),
            });
            match resolution.state {
                MISSING => self.notices.push(n::REF_MISSING),
                UNVERIFIABLE => self.notices.push(n::REF_UNVERIFIABLE),
                _ => {}
            }
            match self
                .ctx
                .kind_claim_contradicts(&entry.reference, &resolution)
            {
                Some(ReadStatus::Certain) => mismatched = true,
                Some(ReadStatus::Possible) => undecided = true,
                None => {}
            }
        }
        // v1.0.1: the kind claims of the other reference members, read the
        // same way (a target only possibly valid makes the claim undecided).
        // They are not reported in `refs` and add no resolution notice.
        for reference in claimed_member_references(self.envelope) {
            if reference.kind.is_none() {
                continue;
            }
            let resolution = self.ctx.resolve(self.world, &reference);
            match self.ctx.kind_claim_contradicts(&reference, &resolution) {
                Some(ReadStatus::Certain) => mismatched = true,
                Some(ReadStatus::Possible) => undecided = true,
                None => {}
            }
        }
        if mismatched {
            return Err(e::REF_KIND_MISMATCH);
        }
        if undecided {
            return Err(e::DEPENDENCY_UNDECIDED);
        }
        Ok(())
    }

    /// §4.4 (S4): some valid signature by a key whose governing class is
    /// `human`, the record's own structurally valid declaration included
    /// (Python `_has_human_signature`).
    fn has_human_signature(&self) -> bool {
        let own = self.world.slot(self.index).decl_schema.as_ref();
        self.verified.iter().any(|key| {
            let class = self.world.governing_class_of(key).or_else(|| {
                own.filter(|own| &own.key == key)
                    .map(|own| own.key_type.as_str())
            });
            class == Some("human")
        })
    }
}

/// The record's reference objects outside `refs[]` that step (10)
/// kind-checks (Python `_claimed_member_references`).
///
/// v1.0.1 (§6.3: "A present `kind` that contradicts the resolved target's
/// kind is `E_REF_KIND_MISMATCH`", said of every reference): `actor.grant`,
/// the `basis` of a `weave.erasure`, the `evidence` of a `weave.grant` and
/// the `data_subject` of a `weave.consent.granted`. Their other rules are
/// unchanged (the grant rules of §5.4 and §10.2 read the target's kind, not
/// the claim; `evidence` and `data_subject` are otherwise not interpreted).
/// Not here: `labels.consent` (§8.6, step (9)), the `revokes` of a consent
/// or grant revocation (their own step (7) rule), `weave.erasure.body.erased`
/// (it resolves to `erased`, §6.3) and a placeholder's `attestation` (a
/// container check, §10.3). The bodies passed the kind body schema of step
/// (6), so the members are well formed.
fn claimed_member_references(envelope: &Envelope) -> Vec<RefObject> {
    let mut members: Vec<RefObject> = envelope.actor.grant.iter().cloned().collect();
    let body = &envelope.body;
    let value = match envelope.kind.as_str() {
        "weave.erasure" => body.get("basis"),
        "weave.grant" if body.get_str("action") == Some("grant") => body
            .get_object("grant")
            .and_then(|grant| grant.get("evidence")),
        "weave.consent.granted" => body.get("data_subject"),
        _ => None,
    };
    if let Some(reference) = value
        .filter(|value| !value.is_null())
        .and_then(|value| envelope::parse_ref_object(value).ok())
    {
        members.push(reference);
    }
    members
}

/// Steps 2-5 of the delegated sub-grant rules (Python `_check_delegation`).
fn check_delegation(child: &GrantFacts<'_>, parent: &GrantFacts<'_>) -> Result<(), Code> {
    let parent_spec = parent.spec;
    let child_spec = child.spec;
    let contains = |items: &[String], wanted: &str| items.iter().any(|item| item == wanted);
    if !contains(&parent_spec.kinds, "weave.grant") || !contains(&parent_spec.actions, "grant") {
        return Err(e::GRANT_GRANTER);
    }
    if !parent_spec.transferable {
        return Err(e::GRANT_NOT_TRANSFERABLE);
    }
    if parent_spec.grantee_key != child.actor_key {
        return Err(e::GRANT_GRANTER);
    }
    let subset = |items: &[String], of: &[String]| items.iter().all(|item| of.contains(item));
    if !subset(&child_spec.kinds, &parent_spec.kinds)
        || !subset(&child_spec.actions, &parent_spec.actions)
        || !subset(&child_spec.scope, &parent_spec.scope)
    {
        return Err(e::GRANT_DELEGATION_EXCEEDS);
    }
    if child_spec.valid_from < parent_spec.valid_from {
        return Err(e::GRANT_DELEGATION_EXCEEDS);
    }
    if let Some(parent_until) = parent_spec.valid_until {
        if child_spec
            .valid_until
            .is_none_or(|child_until| child_until > parent_until)
        {
            return Err(e::GRANT_DELEGATION_EXCEEDS);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dependency_undecided_is_unverifiable() {
        assert_eq!(effect(e::DEPENDENCY_UNDECIDED), Verdict::Unverifiable);
        assert_eq!(effect(e::KEY_UNKNOWN), Verdict::Unverifiable);
        assert_eq!(effect(e::KEY_EXPIRED), Verdict::Invalid);
    }

    #[test]
    fn stage_actions_cover_every_stage() {
        for (stage, action) in [
            ("proposed", "propose"),
            ("accepted", "accept"),
            ("rejected", "reject"),
            ("withdrawn", "withdraw"),
            ("superseded", "supersede"),
        ] {
            assert_eq!(stage_action(stage), Some(action));
        }
        assert_eq!(stage_action("draft"), None);
    }
}
