// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Verification context: trust roots, key state, signatures, references and
//! grants.
//!
//! The verification context is the set of records against which a target is
//! verified: the target's records plus records supplied externally by the local
//! keyset (§0.2). This module owns context-level state:
//!
//! - the local keyset is the only source of trust roots (§5.3, R2); container
//!   and target declarations can extend that trust through a fixed point of
//!   cosignatures, but can never create a root;
//! - declarations resolve to a governing declaration (earliest claimed
//!   `recorded_at`, tie: smallest record digest) per §5.3;
//! - signature checking under §3.4 plus the key-lifecycle effects of §9.4,
//!   including the compromise rule that needs verified timestamp evidence;
//! - reference resolution with the five states of §6.3;
//! - grant coverage and the delegated-grant chain of §5.5.2, judged at the
//!   verification time of the record being checked (R1);
//! - the container cross-record checks of §10.3, §8.5 and §5.4.
//!
//! All state is computed deterministically: records are in report order, maps
//! are ordered, and memoised record evaluation is recursive over digest
//! references, which cannot form cycles (§6.4).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::digest;
use crate::ed25519;
use crate::envelope::{self, ParsedRecord, RecordFile, RefObject, SigEntry};
use crate::error_codes::{e, n, Code};
use crate::json::utf16_cmp;
use crate::kinds::{self, GrantActionKind, KindBody, RevokeReason};
use crate::options::{UsageError, VerifyOptions};
use crate::report::{RecordReport, Verdict};
use crate::time::Timestamp;
use crate::timestamp::{ChainEvidence, Rescue};

/// Outcome of checking one signature through the context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigState {
    /// The signature verifies and its key state passes at the claimed time.
    Valid,
    /// The signature or its key state fails: an invalid unit.
    Invalid(Code),
    /// The signature cannot be checked from the input: an unverifiable unit.
    Unverified(Code),
}

impl SigState {
    /// Report spelling of `sigs[].state` (§14.6).
    #[must_use]
    pub fn report_state(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Invalid(_) => "invalid",
            Self::Unverified(_) => "unverified",
        }
    }
}

/// Where a verified signature's public-key material came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MaterialSource {
    /// Material supplied by the record under verification itself (§9.5).
    SelfRecord,
    /// Material from a trusted declaration in the verification context.
    TrustedDeclaration,
    /// Material from a declared but untrusted declaration (manifest signatures
    /// and declaration owner cosignatures only).
    UntrustedDeclaration,
    /// Explicit `weave.key.rotated` material (§9.2 rule 5).
    Rotation,
}

/// Full result of checking one signature entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SignatureResolution {
    /// Signature/key-state outcome.
    pub state: SigState,
    /// Key class from the governing declaration or explicit rotation material.
    pub key_class: Option<String>,
    /// Where the public-key material came from.
    pub material_source: Option<MaterialSource>,
    /// True when the material came from the verification context (a declaration
    /// or explicit rotation material) rather than from the record itself; the
    /// reference report calls this trust-on-first-use.
    pub material_from_context: bool,
}

impl SignatureResolution {
    fn invalid(code: Code) -> Self {
        Self {
            state: SigState::Invalid(code),
            key_class: None,
            material_source: None,
            material_from_context: false,
        }
    }
}

/// Outcome of the manifest signature obligation (§11.3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ManifestSigOutcome {
    /// The code of the first failing `ed25519` entry in array order, or
    /// `E_SIG_UNVERIFIABLE` when no `ed25519` entry exists; `None` when every
    /// entry passes.
    pub code: Option<Code>,
    /// At least one check used context key material (§14.9 TOFU predicate).
    pub context_trusted: bool,
}

/// Where a record slot came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SlotSource {
    /// A target record (record target or container record).
    Target,
    /// A local keyset record (`--keys`).
    Keyset,
}

/// Why a key declaration does not simply establish its key (or, when
/// `None`, why it does).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DeclIssue {
    /// The declaration is valid (trusted or a duplicate of a trusted key).
    None,
    /// No valid self-signature by the declared key (dedicated kind code).
    SelfSignature,
    /// Automated declaration without a usable owner member.
    OwnerMissing,
    /// Owner key cannot be resolved in the context.
    OwnerUnknown,
    /// Owner resolves but is not trusted.
    OwnerUntrusted,
    /// Automated declaration without a valid owner cosignature.
    NotCosigned,
    /// Human/organization declaration with no chain to a trusted root.
    UntrustedSelfAttested,
    /// The declaration's class differs from its key id's governing class
    /// (`E_KEY_CLASS_CONFLICT`, §5.3, S1).
    ClassConflict,
    /// Declaration body did not parse; the body error is reported instead.
    BodyInvalid,
}

/// Resolved declaration candidates for one key id.
#[derive(Clone, Debug)]
pub(crate) struct DeclInfo {
    /// Key class.
    pub class: String,
    /// Raw 32-byte public key.
    pub public_key: [u8; 32],
    /// Owner key id for automated classes.
    pub owner: Option<String>,
    /// Validity window start.
    pub valid_from: Option<Timestamp>,
    /// Validity window end.
    pub valid_until: Option<Timestamp>,
}

/// Trusted key state derived from a governing declaration.
#[derive(Clone, Debug)]
pub(crate) struct TrustedKey {
    /// Key class.
    pub class: String,
    /// Raw public key.
    pub public_key: [u8; 32],
    /// True when the keyset declares this key id: its class, window and
    /// material come from the local keyset (not TOFU, §14.9). The window of
    /// a key the keyset does not declare is decided where material is used
    /// ([`World::governing_window`]), because it needs §5.3 admission.
    pub from_keyset: bool,
    /// The declaration slot that made the key trusted.
    pub source: usize,
}

/// A declaration's key material for one key id (§5.3, F41).
#[derive(Clone, Copy, Debug)]
pub(crate) struct DeclaredMaterial {
    /// Raw public key.
    pub public_key: [u8; 32],
    /// True when the declaration supplying it is a keyset record.
    pub from_keyset: bool,
}

/// A keyset declaration's pin of a key id's class and window (§5.3, T4).
#[derive(Clone, Debug)]
pub(crate) struct KeysetPin {
    /// Pinned class.
    pub class: String,
    /// Pinned window start.
    pub valid_from: Option<Timestamp>,
    /// Pinned window end.
    pub valid_until: Option<Timestamp>,
}

/// Explicit key material supplied by a `weave.key.rotated` record (§9.2 rule 5).
#[derive(Clone, Debug)]
pub(crate) struct RotationMaterial {
    /// Raw public key.
    pub public_key: [u8; 32],
    /// Class named by the rotation's `actor.type`.
    pub class: String,
    /// True when the rotation record is a keyset record.
    pub from_keyset: bool,
}

/// One record slot of the context.
pub(crate) struct Slot {
    /// Parsed record, or `None` when the file failed parse/canonical checks.
    pub record: Option<RecordFile>,
    /// Parse error code for a record that could not be parsed.
    pub parse_error: Option<Code>,
    /// Own record digest, when the record parsed.
    pub digest: Option<String>,
    /// Parsed kind body (§14.5 check 6), when applicable.
    pub body: Option<KindBody>,
    /// Body error, reported at check (6).
    pub body_error: Option<Code>,
    /// Envelope-structure failure code, reported at check (2).
    pub envelope_error: Option<Code>,
    /// Schema facts of a structurally valid key declaration (§5.3, V5).
    pub decl_schema: Option<kinds::KeyDeclaredBody>,
    /// Declaration candidate, when the record is a parseable key declaration.
    pub decl: Option<DeclInfo>,
    /// Declaration trust outcome.
    pub decl_issue: DeclIssue,
    /// Record source.
    pub source: SlotSource,
    /// Memoised evaluation.
    pub eval: EvalState,
    /// Keys whose signatures in this record failed a §9.4 effect (window,
    /// retired revocation, compromise rescue) in its evaluation (S2-FIX1/Q2).
    pub lifecycle_failed: Vec<String>,
    /// Memoised admission of a `weave.key.rotated` record as a material
    /// source when its verdict is not `valid` (§5.3, S2-FIX1/Q2).
    pub admission: Option<bool>,
    /// The record-evaluation depth ([`World::running`]) of this record's
    /// evaluation while it is in progress: a cycle guard that hands out a
    /// provisional answer for it reports how far up that answer reaches
    /// (S5/X2).
    pub running_depth: usize,
    /// A key revocation whose report was decided on the §9.5 ladder
    /// ([`World::settle_revocations`]); it is kept across the reset between
    /// two ladder worlds (S5/X2).
    pub ladder_decided: bool,
}

/// Memoisation state of one record verdict.
pub(crate) enum EvalState {
    /// Not evaluated yet.
    Pending,
    /// Evaluation in progress (cycle guard; digest references are acyclic, so a
    /// re-entry indicates a malformed context).
    Running,
    /// Evaluated.
    Done(Box<RecordReport>),
}

impl Slot {
    fn new(record: Option<RecordFile>, parse_error: Option<Code>, source: SlotSource) -> Self {
        Self {
            record,
            parse_error,
            digest: None,
            body: None,
            body_error: None,
            envelope_error: None,
            decl_schema: None,
            decl: None,
            decl_issue: DeclIssue::None,
            source,
            eval: EvalState::Pending,
            lifecycle_failed: Vec::new(),
            admission: None,
            running_depth: 0,
            ladder_decided: false,
        }
    }

    /// Kind name, when known.
    pub(crate) fn kind(&self) -> Option<&str> {
        self.record.as_ref().map(RecordFile::kind)
    }
}

/// One reference-resolution result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Resolution {
    /// One of the five §6.3 states.
    pub state: &'static str,
    /// Resolved target slot for `found` and `erased`.
    pub target_slot: Option<usize>,
    /// Resolved target kind (for kind-claim contradiction checks).
    pub target_kind: Option<String>,
    /// Target sensitivity rank for label propagation.
    pub target_sensitivity: Option<u8>,
}

impl Resolution {
    fn simple(state: &'static str) -> Self {
        Self {
            state,
            target_slot: None,
            target_kind: None,
            target_sensitivity: None,
        }
    }
}

/// Cross-record container outcomes of §14.5 (8).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CrossCheckOutcome {
    /// Container-level invalid error codes.
    pub container_errors: Vec<Code>,
    /// Container-level notices.
    pub container_notices: Vec<Code>,
    /// Additional per-record errors by slot index.
    pub record_errors: Vec<(usize, Code)>,
    /// Additional per-record notices by slot index.
    pub record_notices: Vec<(usize, Code)>,
}

/// Full record identity: `(origin.project, origin.instance, id)`.
///
/// §6.3 and §10.3 match records and placeholders by "the same `origin` and
/// `id`"; `origin` is the `{project, instance}` pair (§4.1). Dropping the
/// instance would let a record or placeholder of another instance stand in for
/// the referenced one, and a placeholder's own `origin` is not covered by the
/// digest it carries.
pub(crate) type IdentityKey = (String, String, String);

fn identity_key(origin: &envelope::Origin, id: &str) -> IdentityKey {
    (
        origin.project.clone(),
        origin.instance.clone(),
        id.to_owned(),
    )
}

/// One target's verification context.
pub struct World {
    pub(crate) slots: Vec<Slot>,
    pub(crate) target_count: usize,
    pub(crate) options: VerifyOptions,
    pub(crate) evidence: ChainEvidence,
    /// Context slots by full record identity `(origin.project, origin.instance,
    /// id)` (§4.1, §6.3, §10.3: "the same `origin` and `id`").
    pub(crate) by_origin_id: HashMap<IdentityKey, Vec<usize>>,
    pub(crate) trusted: BTreeMap<String, TrustedKey>,
    /// The trust closure on the declarations' signature equations alone
    /// (`build_trust`), from which each ladder world's trust is refined
    /// ([`World::refine_trust`], S5/X3).
    pub(crate) trusted_base: BTreeMap<String, TrustedKey>,
    /// Each slot's declaration issue under [`World::trusted_base`].
    pub(crate) decl_issue_base: Vec<DeclIssue>,
    /// Set while [`World::settle_windows`] runs: the admissions are then
    /// settled by it, round by round, and never started on demand.
    pub(crate) windows_settling: bool,
    /// The window choice of [`World::settle_windows`] (S5-FIX2/W) under which
    /// one world is settled, as a window hypothesis: the target declarations
    /// whose windows are chosen, the first declaration naming each chosen
    /// window (§5.3).
    pub(crate) window_hypothesis: BTreeSet<usize>,
    /// Declarations that the window choices leave undecided (S5-FIX2/W): they
    /// supply no material, govern no window and establish no trust.
    pub(crate) window_excluded: BTreeSet<usize>,
    /// Keyset declarations' class/window pins by key id (§5.3, T4).
    pub(crate) keyset_pins: BTreeMap<String, KeysetPin>,
    /// Governing class by key id (§5.3, U4).
    pub(crate) governing_class: BTreeMap<String, String>,
    /// Explicit rotation material candidates: (key id, rotation slot, material).
    pub(crate) rotation_candidates: Vec<(String, usize, RotationMaterial)>,
    /// True when this context verifies a container target (as opposed to one
    /// standalone record).
    pub(crate) container_context: bool,
    /// The key-lifecycle record whose subject-key signature is exempt from
    /// the §9.4 effects while its admission is being decided (§5.3,
    /// S2-FIX1/Q2); see [`World::rotation_admitted`].
    pub(crate) exempt_subject: Option<usize>,
    /// Declarations whose admission is being decided (cycle guard).
    pub(crate) admitting: Vec<usize>,
    /// Settled §5.3 admission of each declaration slot (memo, H1-S4).
    pub(crate) admission_final: Vec<Option<bool>>,
    /// Whether the admission pass over the whole context has run.
    pub(crate) admission_phase: AdmissionPhase,
    /// Members of the strongly connected component of the cosignature graph
    /// the admission pass is settling.
    pub(crate) admission_scc: Vec<bool>,
    /// Set when an admission computation read an unsettled member of that
    /// component (taken as not admitted).
    pub(crate) admission_scc_unknown: bool,
    /// Set when an admission computation read a provisional answer of a
    /// cycle guard (a declaration or record already being decided further
    /// up); such a result depends on its caller and is not memoised.
    pub(crate) admission_provisional: bool,
    /// The smallest record-evaluation depth whose in-progress computation a
    /// cycle guard has handed out a provisional answer for, since the
    /// innermost record evaluation began (`usize::MAX`: none). A record
    /// evaluation at depth `d` that read such an answer for a depth below
    /// `d` depends on a computation still running further up, so its report
    /// is not memoised (S5/X2).
    pub(crate) provisional_low: usize,
    /// Depth of each declaration whose admission is being decided, parallel
    /// to `admitting`.
    pub(crate) admitting_depth: Vec<usize>,
    /// Depth at which the exempt evaluation of `exempt_subject` started.
    pub(crate) exempt_depth: usize,
    /// Progress of the §9.5 revocation ladder ([`World::settle_revocations`]).
    pub(crate) revocation_phase: AdmissionPhase,
    /// The valid key revocations of the current ladder world, by revoked key
    /// id (slot indices): the revocations ordered before the one being
    /// decided while the ladder runs, every valid one afterwards (S5/X2).
    pub(crate) valid_revocations: BTreeMap<String, Vec<usize>>,
    /// Records whose evaluation is in progress.
    pub(crate) running: usize,
    /// Memoised Ed25519 equations by (public key, signature, message): the
    /// trust closure re-checks the same signatures on every pass, so a long
    /// cosignature chain in an unfavourable order cost a quadratic number of
    /// curve operations (H1-S4).
    pub(crate) equations: RefCell<HashMap<EquationKey, Result<(), Code>>>,
}

/// Key of [`World::equations`].
type EquationKey = ([u8; 32], Vec<u8>, Vec<u8>);

/// One state of `World::settle_under_hypothesis`: the trust closure (key id and
/// source slot) and every slot's declaration issue (S5-FIX2/W).
type SettleState = (Vec<(String, usize)>, Vec<DeclIssue>);

/// Progress of the admission pass ([`World::settle_admissions`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AdmissionPhase {
    /// Not run yet.
    Pending,
    /// Running.
    Running,
    /// Done: every declaration slot is settled.
    Done,
}

impl World {
    /// Builds the verification context from the target's record slots (in
    /// report order) plus the local keyset.
    ///
    /// # Errors
    /// A keyset file that is not a structurally valid record — canonical bytes,
    /// envelope, signature presence/format, kind body — is a usage error
    /// (§14.1). Any semantic or cryptographic failure of a keyset record is not
    /// a usage error; it simply establishes no trust.
    pub fn new(
        slots: Vec<Option<RecordFile>>,
        options: &VerifyOptions,
    ) -> Result<Self, UsageError> {
        let results: Vec<Result<RecordFile, Code>> = slots
            .into_iter()
            .map(|slot| slot.ok_or(e::JSON_INVALID))
            .collect();
        Self::from_results(results, options)
    }

    /// Builds the verification context when the caller already parsed the target
    /// records and knows their parse/canonical error code (container records and
    /// the record target use this form).
    ///
    /// # Errors
    /// Same as [`World::new`].
    pub fn from_results(
        results: Vec<Result<RecordFile, Code>>,
        options: &VerifyOptions,
    ) -> Result<Self, UsageError> {
        Self::from_results_with_context(results, Vec::new(), options)
    }

    /// Like [`World::from_results`], with further container records that are
    /// part of the verification context but not reported (record files in
    /// `records/` that the manifest does not list). Such a container is
    /// invalid at the records listing; the extra records can still supply key
    /// material to the manifest signature check of step (5).
    ///
    /// # Errors
    /// Same as [`World::new`].
    pub fn from_results_with_context(
        results: Vec<Result<RecordFile, Code>>,
        extra: Vec<RecordFile>,
        options: &VerifyOptions,
    ) -> Result<Self, UsageError> {
        let target_count = results.len();
        let mut world = Self {
            slots: Vec::with_capacity(target_count + options.keyset.len()),
            target_count,
            options: options.clone(),
            evidence: ChainEvidence::none(),
            by_origin_id: HashMap::new(),
            trusted: BTreeMap::new(),
            trusted_base: BTreeMap::new(),
            decl_issue_base: Vec::new(),
            windows_settling: false,
            window_hypothesis: BTreeSet::new(),
            window_excluded: BTreeSet::new(),
            keyset_pins: BTreeMap::new(),
            governing_class: BTreeMap::new(),
            rotation_candidates: Vec::new(),
            container_context: false,
            exempt_subject: None,
            admitting: Vec::new(),
            admission_final: Vec::new(),
            admission_phase: AdmissionPhase::Pending,
            admission_scc: Vec::new(),
            admission_scc_unknown: false,
            admission_provisional: false,
            provisional_low: usize::MAX,
            admitting_depth: Vec::new(),
            exempt_depth: 0,
            revocation_phase: AdmissionPhase::Pending,
            valid_revocations: BTreeMap::new(),
            running: 0,
            equations: RefCell::new(HashMap::new()),
        };
        for result in results {
            let slot = match result {
                Ok(record) => Slot::new(Some(record), None, SlotSource::Target),
                Err(code) => Slot::new(None, Some(code), SlotSource::Target),
            };
            world.push_slot(slot);
        }
        for record in extra {
            world.push_slot(Slot::new(Some(record), None, SlotSource::Target));
        }
        for bytes in &options.keyset {
            // §14.1: a keyset file whose first failing check belongs to the
            // structural group is a usage error (exit 2); a structurally valid
            // file that fails a semantic or cryptographic rule establishes no
            // trust and is otherwise an ordinary context record.
            let record = envelope::parse_record_file(bytes).map_err(|code| {
                UsageError(format!(
                    "--keys: a keyset file is not a structurally valid record ({code})"
                ))
            })?;
            if let Some(code) = structural_error(&record) {
                return Err(UsageError(format!(
                    "--keys: a keyset file is not a structurally valid record ({code})"
                )));
            }
            let slot = Slot::new(Some(record), None, SlotSource::Keyset);
            world.push_slot(slot);
        }
        world.compute_digests_and_bodies()?;
        world.build_trust()?;
        world.admission_final = vec![None; world.slots.len()];
        world.admission_scc = vec![false; world.slots.len()];
        Ok(world)
    }

    fn push_slot(&mut self, slot: Slot) {
        self.slots.push(slot);
    }

    fn compute_digests_and_bodies(&mut self) -> Result<(), UsageError> {
        for index in 0..self.slots.len() {
            let (digest_string, kind) = {
                let Some(record) = &self.slots[index].record else {
                    continue;
                };
                (record.digest(), record.kind().to_owned())
            };
            let invalid_code = self.slots[index]
                .record
                .as_ref()
                .and_then(|record| record.invalid().map(|partial| partial.code));
            if let Some(record) = &self.slots[index].record {
                if let Some(origin) = record.origin() {
                    let key = identity_key(origin, record.id());
                    self.by_origin_id.entry(key).or_default().push(index);
                }
            }
            self.slots[index].digest = Some(digest_string);
            if let Some(code) = invalid_code {
                self.slots[index].envelope_error = Some(code);
                continue;
            }
            if kind == "weave.erased" {
                continue;
            }
            let Some(body_result) = self.slots[index].record.as_ref().map(kinds::parse_body) else {
                continue;
            };
            match body_result {
                Ok(body) => {
                    self.slots[index].body = Some(body);
                }
                Err(code) => {
                    self.slots[index].body_error = Some(code);
                }
            }
        }
        Ok(())
    }

    /// Slot accessor for the record pipeline.
    pub(crate) fn slot(&self, index: usize) -> &Slot {
        &self.slots[index]
    }

    /// Number of target records (keyset records are not counted).
    #[must_use]
    pub fn slot_count(&self) -> usize {
        self.target_count
    }

    /// Marks this context as verifying a container target (§14.9 report detail).
    pub fn set_container_context(&mut self) {
        self.container_context = true;
    }

    /// Attaches pre-verified timestamp evidence (used by the §9.4 compromise
    /// rule and by manifest signature checking).
    pub fn set_timestamp_evidence(&mut self, evidence: ChainEvidence) {
        self.evidence = evidence;
    }

    /// Evaluates one target record by slot index.
    pub fn evaluate(&mut self, index: usize) -> RecordReport {
        match &self.slots[index].eval {
            EvalState::Done(report) => return (**report).clone(),
            EvalState::Running => {
                // A record whose evaluation needs itself (a rotation whose
                // material a declaration it depends on needs, for example):
                // the cycle guard's answer is "not valid" (§5.3, the least
                // fixed point), provisional up to that record's depth.
                self.admission_provisional = true;
                self.provisional_low = self.provisional_low.min(self.slots[index].running_depth);
                let mut report = self.empty_report(index);
                report.verdict = Verdict::Unverifiable;
                report.errors.push(e::SIG_UNVERIFIABLE);
                return report;
            }
            EvalState::Pending => {}
        }
        self.settle_revocations_if_clean();
        if let EvalState::Done(report) = &self.slots[index].eval {
            // Decided on the §9.5 ladder just now.
            return (**report).clone();
        }
        self.settle_admissions_if_clean();
        self.slots[index].eval = EvalState::Running;
        self.running += 1;
        let depth = self.running;
        self.slots[index].running_depth = depth;
        // §9.4 (S2-FIX3/F79) and §5.3: the internal computation order never
        // decides an outcome, so a report is memoised only when it is final.
        // Two things make it provisional. (1) While the admission pass settles
        // a strongly connected component, a record evaluated on its behalf
        // may read a member of that component that is not settled yet, taken
        // as not admitted (S4); `admission_scc_unknown` marks that. (2) A
        // cycle guard (a record, a declaration's admission or a rotation's
        // exempt evaluation already in progress further up) answers "not
        // valid" for the computation in progress; a report that read such an
        // answer for a computation above this record depends on how that
        // computation ends, so it is handed back but not memoised, and the
        // record is evaluated again when it is next needed (S5/X2: before
        // this, such a report was memoised and kept an `E_KEY_UNKNOWN` that
        // only held while its caller was undecided). An answer about this
        // record itself or about a computation it started does not count:
        // this record is the root of that cycle and its report is the least
        // fixed point. Key revocations no longer take part in such cycles:
        // they are decided beforehand, in order (`settle_revocations`).
        //
        // Defensive code (S5-FIX1 and S5-FIX2; reviews A low 1, 2 and 5, B
        // low 1): three guards here are reached but have no witness, so
        // removing one changes no vector and no outcome on the directed,
        // keyset-split and rotation corpora (S5-FIX2 probes and mutants).
        // - The S4 guards that clear the component flag on entry (R3) and
        //   hand it back to the caller afterwards (R2): a record evaluated in
        //   the middle of an admission pass that settles a strongly connected
        //   component finds the flag set (in rotation corpora only, a
        //   cosignature whose key has rotation material only), but its own
        //   evaluation never reads an unsettled member since the S5/X2
        //   ladder keeps revocations out of that path.
        // - Not memoising a report that read a cycle guard's provisional
        //   answer (L3, the `low < depth` part of `tentative`): reached on
        //   vectors and corpora; it lost its last witness in S5-FIX1, when
        //   every round of the window computation began to clear the memos
        //   (vector `key-lifecycle/rotation-material-from-expired-key-not-memoised`
        //   keeps the case).
        // They stay so that a provisional report is never memoised.
        let outer_unknown = std::mem::replace(&mut self.admission_scc_unknown, false);
        let outer_low = std::mem::replace(&mut self.provisional_low, usize::MAX);
        let report = crate::record::evaluate_normalized(self, index);
        let low = self.provisional_low;
        let tentative = self.admission_scc_unknown || low < depth;
        self.admission_scc_unknown |= outer_unknown;
        self.provisional_low = outer_low.min(if low < depth { low } else { usize::MAX });
        self.running -= 1;
        self.slots[index].eval = if tentative {
            EvalState::Pending
        } else {
            EvalState::Done(Box::new(report.clone()))
        };
        report
    }

    /// Runs [`World::settle_revocations`] once, when nothing is being decided
    /// (no record, declaration or exempt evaluation in progress).
    pub(crate) fn settle_revocations_if_clean(&mut self) {
        if self.revocation_phase == AdmissionPhase::Pending
            && self.running == 0
            && self.admitting.is_empty()
            && self.exempt_subject.is_none()
            && self.admission_phase != AdmissionPhase::Running
        {
            self.settle_revocations();
        }
    }

    /// The §9.5 ladder (S5/X2). §9.5 judges a revocation record R "against
    /// the key state produced by prior valid revocations", and "the effect of
    /// later records is ignored". The key state is more than the revocation
    /// list of R's signing key: which declarations supply material, govern a
    /// window and establish trust follows from §9.4 too (§5.3), so from every
    /// revocation. The key revocations of the context (keyset and target
    /// alike, §9.4) are therefore decided one at a time in ascending
    /// `(recorded_at, record digest)` order, each in the world whose key state
    /// holds exactly the valid revocations ordered before it: every other
    /// memo (record reports, admissions, rotation admissions) belongs to one
    /// world and is dropped when a valid revocation joins the key state. The
    /// last world holds every valid revocation; the other records, the
    /// manifest signature and the previous link are judged in it. The order
    /// is total and a world only reads earlier decisions, so no outcome
    /// depends on the internal computation order (§9.4, S2-FIX3/F79), and no
    /// admission computation ever evaluates a revocation record.
    pub(crate) fn settle_revocations(&mut self) {
        self.revocation_phase = AdmissionPhase::Running;
        let mut rungs: Vec<(OrderKey, usize)> = (0..self.slots.len())
            .filter(|&index| matches!(self.slots[index].body, Some(KindBody::KeyRevoked(_))))
            .filter_map(|index| self.order_key(index).map(|order| (order, index)))
            .collect();
        rungs.sort_by(|left, right| {
            if order_less(&left.0, &right.0) {
                std::cmp::Ordering::Less
            } else if order_less(&right.0, &left.0) {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        });
        self.valid_revocations.clear();
        for (_, index) in rungs {
            let report = self.evaluate(index);
            let valid = report.verdict == Verdict::Valid;
            self.slots[index].eval = EvalState::Done(Box::new(report));
            self.slots[index].ladder_decided = true;
            if !valid {
                continue;
            }
            let Some(KindBody::KeyRevoked(body)) = self.slots[index].body.as_ref() else {
                continue;
            };
            let key = body.key.clone();
            self.valid_revocations.entry(key).or_default().push(index);
            self.reset_world();
        }
        self.revocation_phase = AdmissionPhase::Done;
    }

    /// Starts a new ladder world: the trust closure goes back to the one on
    /// the signature equations alone (refined again for the new world,
    /// S5/X3), and every memo of the previous world is dropped.
    fn reset_world(&mut self) {
        self.trusted = self.trusted_base.clone();
        for (slot, issue) in self.slots.iter_mut().zip(&self.decl_issue_base) {
            slot.decl_issue = *issue;
        }
        self.reset_memos();
    }

    /// Drops the memos of the current world: record reports other than the
    /// decided revocations, declaration and rotation admissions, and the
    /// §9.4 failures recorded for rotations.
    fn reset_memos(&mut self) {
        for slot in &mut self.slots {
            if !slot.ladder_decided {
                slot.eval = EvalState::Pending;
            }
            slot.admission = None;
            slot.lifecycle_failed.clear();
        }
        self.admission_final.fill(None);
        self.admission_scc.fill(false);
        self.admission_phase = AdmissionPhase::Pending;
        self.admission_scc_unknown = false;
        self.admission_provisional = false;
        self.provisional_low = usize::MAX;
    }

    /// A report skeleton for one slot with whatever metadata is known.
    pub(crate) fn empty_report(&self, index: usize) -> RecordReport {
        let slot = &self.slots[index];
        let mut report = RecordReport {
            digest: slot.digest.clone(),
            id: None,
            kind: None,
            stage: None,
            origin: None,
            // §14.6 (F9): undetermined until the record parsed.
            kind_known: None,
            verdict: Verdict::Invalid,
            errors: Vec::new(),
            notices: Vec::new(),
            refs: Vec::new(),
            sigs: Vec::new(),
            attestation: None,
        };
        if let Some(record) = &slot.record {
            match &record.parsed {
                ParsedRecord::Normal(envelope) => {
                    report.id = Some(envelope.id.clone());
                    report.kind = Some(envelope.kind.clone());
                    report.kind_known = Some(envelope::is_registered_kind(&envelope.kind));
                    report.stage = Some(envelope.stage.clone());
                    report.origin = Some(crate::report::OriginReport {
                        project: envelope.origin.project.clone(),
                        instance: envelope.origin.instance.clone(),
                    });
                }
                ParsedRecord::Erased(placeholder) => {
                    report.id = Some(placeholder.id.clone());
                    report.kind = Some("weave.erased".to_owned());
                    report.kind_known = Some(true);
                    report.origin = Some(crate::report::OriginReport {
                        project: placeholder.origin.project.clone(),
                        instance: placeholder.origin.instance.clone(),
                    });
                }
                ParsedRecord::Invalid(partial) => {
                    report.id = partial.id.clone();
                    report.kind = partial.kind.clone();
                    report.kind_known = partial.kind.as_ref().map(|_| partial.kind_known);
                    report.stage = partial.stage.clone();
                    report.origin =
                        partial
                            .origin
                            .as_ref()
                            .map(|origin| crate::report::OriginReport {
                                project: origin.project.clone(),
                                instance: origin.instance.clone(),
                            });
                }
            }
        }
        if let Some(code) = slot.parse_error {
            report.errors.push(code);
        }
        report
    }

    /// The §14.9 facts about the target records that are not visible in the
    /// report fields. `records_reported` is false when the container pipeline
    /// stopped before per-record evaluation (`records: []`): no record is then
    /// part of the report.
    #[must_use]
    pub fn limitation_facts(&self, records_reported: bool) -> crate::limitations::LimitationFacts {
        let mut facts = crate::limitations::LimitationFacts::default();
        if !records_reported {
            return facts;
        }
        for slot in self.slots.iter().take(self.target_count) {
            let Some(record) = slot.record.as_ref() else {
                continue;
            };
            // §14.9 (S2-FIX3/F78): a fact about the record as parsed — a JSON
            // object with a top-level `labels` member, whether or not its
            // envelope then passes.
            if record.object.contains("labels") {
                facts.labels_present = true;
            }
            // A `weave.erased` record, well formed or not (F37).
            if record.kind() == "weave.erased" {
                facts.placeholder_present = true;
                if !self.container_context {
                    facts.standalone_placeholder = true;
                }
            }
        }
        facts
    }

    /// Evaluates every target record, in slot order.
    pub fn evaluate_all(&mut self) -> Vec<RecordReport> {
        let count = self.target_count;
        (0..count).map(|index| self.evaluate(index)).collect()
    }

    /// The timestamp evidence attached to the context.
    #[must_use]
    pub fn timestamp_evidence(&self) -> &ChainEvidence {
        &self.evidence
    }
}

// ---------------------------------------------------------------------------
// Trust roots, governing class and declarations (§5.3, §9.1, R2, S1, T4, U4, V5)
// ---------------------------------------------------------------------------

/// Order key of the §5.3 declaration-resolution order and of the §9.5
/// revocation order: claimed `recorded_at`, then the §2.2 record digest.
pub(crate) type OrderKey = (Timestamp, String);

/// The structural group of §14.1 / §5.3 for one parsed record: canonical form
/// (already passed when a `RecordFile` exists), envelope structure, `sigs`
/// presence and format (including a required per-record signature that is
/// absent or empty) and the registered-kind body **schema** — for
/// `weave.key.declared` the presence and encoding of `public_key`, for
/// `weave.key.rotated` the encoding/length of the key material (V5).
///
/// Returns the first structural failure, or `None` when the record is
/// structurally valid. Semantic, key-lifecycle, actor/authorisation and
/// cryptographic failures are not structural.
pub(crate) fn structural_error(record: &RecordFile) -> Option<Code> {
    if let Some(partial) = record.invalid() {
        return Some(partial.code);
    }
    let Some(envelope) = record.envelope() else {
        // A structurally sound `weave.erased` placeholder.
        return None;
    };
    let signature_required = envelope.stage == "accepted"
        || envelope::SIGNER_CONSTRAINED_KINDS.contains(&envelope.kind.as_str());
    let absent_or_empty = match record.object.get("sigs") {
        None => true,
        Some(value) => value.as_array().is_some_and(<[_]>::is_empty),
    };
    if signature_required && absent_or_empty {
        return Some(e::SIG_REQUIRED);
    }
    if let Err(code) = envelope::parse_sigs(&record.object) {
        return Some(code);
    }
    if let Some(code) = kinds::key_material_structural_error(envelope) {
        return Some(code);
    }
    if envelope.kind == "weave.key.declared" {
        return kinds::parse_key_declared_schema(envelope).err();
    }
    match kinds::parse_body(record) {
        Err(code)
            if matches!(
                code,
                e::KIND_BODY_SCHEMA | e::GRANT_SCHEMA | e::KEY_PUBLIC_KEY
            ) =>
        {
            Some(code)
        }
        _ => None,
    }
}

impl World {
    /// Builds the governing classes and the trusted-key fixed point.
    ///
    /// 1. Every structurally valid `weave.key.declared` (keyset and target) is
    ///    a class candidate (§5.3, V5).
    /// 2. The **governing class** of a key id is decided before, and
    ///    independently of, the trust closure: the keyset declaration's class
    ///    when the keyset declares the key id, otherwise the class of the
    ///    structurally valid declaration with the smallest
    ///    `(recorded_at, record digest)` pair (U4). Every structurally valid
    ///    target declaration of a different class is invalid with
    ///    `E_KEY_CLASS_CONFLICT` (S1).
    /// 3. The trust closure: keyset human/organization declarations that pass
    ///    their own checks are roots; automated declarations are trusted
    ///    through a trusted owner's cosignature; target human/organization
    ///    declarations are valid when their key is already trusted or when a
    ///    trusted human/organization key cosigns them (R2).
    /// 4. The keyset is the material source of a key it declares. The
    ///    governing validity window (the keyset declaration's, otherwise that
    ///    of the semantically valid context declaration with the smallest
    ///    `(recorded_at, digest)`, S1) needs §5.3 admission and is decided
    ///    where material is used ([`World::governing_window`], H1-S4).
    ///
    /// # Errors
    /// Two structurally valid keyset declarations for one key id with a
    /// different class or window are a usage error (§14.1, T4).
    fn build_trust(&mut self) -> Result<(), UsageError> {
        // (1) Structurally valid declarations.
        let mut schema: Vec<(usize, kinds::KeyDeclaredBody)> = Vec::new();
        for (index, slot) in self.slots.iter().enumerate() {
            let Some(record) = slot.record.as_ref() else {
                continue;
            };
            if record.kind() != "weave.key.declared" || structural_error(record).is_some() {
                continue;
            }
            let Some(envelope) = record.envelope() else {
                continue;
            };
            if let Ok(body) = kinds::parse_key_declared_schema(envelope) {
                schema.push((index, body));
            }
        }
        // Keyset pins and the keyset conflict usage error (T4).
        self.keyset_pins.clear();
        for (index, body) in &schema {
            if self.slots[*index].source != SlotSource::Keyset {
                continue;
            }
            let pin = KeysetPin {
                class: body.key_type.clone(),
                valid_from: body.valid_from,
                valid_until: body.valid_until,
            };
            match self.keyset_pins.get(&body.key) {
                None => {
                    self.keyset_pins.insert(body.key.clone(), pin);
                }
                Some(existing) => {
                    if existing.class != pin.class
                        || existing.valid_from != pin.valid_from
                        || existing.valid_until != pin.valid_until
                    {
                        return Err(UsageError(format!(
                            "--keys: two keyset declarations for {} disagree on key_type or validity window",
                            body.key
                        )));
                    }
                }
            }
        }
        // (2) Governing class.
        self.governing_class.clear();
        let mut best: BTreeMap<String, (OrderKey, String)> = BTreeMap::new();
        for (index, body) in &schema {
            if self.slots[*index].source == SlotSource::Keyset {
                continue;
            }
            let Some(order) = self.order_key(*index) else {
                continue;
            };
            let replace = match best.get(&body.key) {
                None => true,
                Some((current, _)) => order_less(&order, current),
            };
            if replace {
                best.insert(body.key.clone(), (order, body.key_type.clone()));
            }
        }
        for (key, (_, class)) in best {
            self.governing_class.insert(key, class);
        }
        for (key, pin) in &self.keyset_pins {
            self.governing_class.insert(key.clone(), pin.class.clone());
        }
        for (index, body) in &schema {
            self.slots[*index].decl_schema = Some(body.clone());
        }

        // Declaration candidates for the trust closure: declarations whose body
        // also passed the semantic body rules (rule 1, owner presence, window).
        let mut candidates: Vec<usize> = Vec::new();
        for index in 0..self.slots.len() {
            let Some(KindBody::KeyDeclared(body)) = self.slots[index].body.as_ref() else {
                continue;
            };
            if self.slots[index].decl_schema.is_none() {
                continue;
            }
            let Ok(public_key) = <[u8; 32]>::try_from(body.public_key.as_slice()) else {
                continue;
            };
            let info = DeclInfo {
                class: body.key_type.clone(),
                public_key,
                owner: body.owner.clone(),
                valid_from: body.valid_from,
                valid_until: body.valid_until,
            };
            self.slots[index].decl = Some(info);
            candidates.push(index);
        }

        // (3) Trust closure: keyset first, then the target declarations.
        self.trusted.clear();
        for pass_keyset_only in [true, false] {
            let mut changed = true;
            while changed {
                changed = false;
                for &index in &candidates {
                    if pass_keyset_only && self.slots[index].source != SlotSource::Keyset {
                        continue;
                    }
                    let Some(key) = self.decl_key(index) else {
                        continue;
                    };
                    let already = self.trusted.contains_key(&key);
                    if self.try_trust_candidate(index) && !already {
                        changed = true;
                    }
                }
            }
        }
        // Final pass so that every candidate's issue reflects the fixed point.
        for &index in &candidates {
            self.try_trust_candidate(index);
        }

        // (4) Material source of every trusted key: the keyset when it declares
        // the key id. The governing validity window needs §5.3 admission,
        // which needs §9.4 and so record evaluation; it is decided where
        // material is used (`governing_window`, H1-S4), as admission is.
        self.mark_keyset_material();
        self.trusted_base = self.trusted.clone();
        self.decl_issue_base = self.slots.iter().map(|slot| slot.decl_issue).collect();
        self.collect_rotation_candidates();
        Ok(())
    }

    /// A slot's declaration issue under the trust closure on the signature
    /// equations alone (`build_trust`; while that closure is being built, the
    /// issue it has reached so far). Whether a keyset declaration supplies
    /// material reads this one (S5/X3).
    fn base_issue(&self, index: usize) -> DeclIssue {
        self.decl_issue_base
            .get(index)
            .copied()
            .unwrap_or(self.slots[index].decl_issue)
    }

    /// Step (4) of [`World::build_trust`]: a trusted key's material comes
    /// from the keyset when the declaration that made it trusted is a keyset
    /// record. The closure takes the keyset first, so that is the keyset
    /// declaration whenever it passes; when it does not (it supplies no
    /// material, §5.3, S5/X1), the material comes from a context declaration
    /// and the key is accepted through the context (`N_KEY_TOFU`, §14.9),
    /// although its window stays the keyset's (S1; S5-FIX1/K).
    fn mark_keyset_material(&mut self) {
        let sources: Vec<(String, bool)> = self
            .trusted
            .iter()
            .map(|(key, entry)| {
                (
                    key.clone(),
                    self.slots[entry.source].source == SlotSource::Keyset,
                )
            })
            .collect();
        for (key, from_keyset) in sources {
            if let Some(entry) = self.trusted.get_mut(&key) {
                entry.from_keyset = from_keyset;
            }
        }
    }

    /// S5/X3 (§5.3: declarations that are not semantically valid "never
    /// govern the window or establish trust"; §9.1 rule 4). The trust
    /// closure of `build_trust` checks the equations of the signatures only;
    /// whether a declaration's other signatures pass §9.4 (its §5.3
    /// admission) depends on the revocations of the ladder world. Once the
    /// world's admissions are settled, the closure is built again from the
    /// keyset roots over the admitted declarations only: a declaration whose
    /// owner or trusting cosignature fails §9.4, or whose other signature has
    /// no material, neither becomes trusted nor makes another declaration of
    /// its key "already trusted", and each declaration's own issue (its
    /// reported §9.1 rule 3/4 outcome) and the trusted material of ordinary
    /// signatures follow that closure ([`World::settle_windows`] settles the
    /// admissions again under it). Admission does not read trust directly (a
    /// cosignature on a declaration may use an untrusted declaration's
    /// material, and the same key gives the same equation); the keyset's own
    /// material keeps the issue of the equation closure, as before
    /// (`decl_issue_base`).
    fn refine_trust(&mut self) {
        let candidates: Vec<usize> = (0..self.slots.len())
            .filter(|&index| self.slots[index].decl.is_some())
            .collect();
        let admitted: Vec<bool> = candidates
            .iter()
            .map(|&index| self.declaration_admitted(index))
            .collect();
        self.trusted.clear();
        for pass_keyset_only in [true, false] {
            let mut changed = true;
            while changed {
                changed = false;
                for (position, &index) in candidates.iter().enumerate() {
                    if !admitted[position]
                        || (pass_keyset_only && self.slots[index].source != SlotSource::Keyset)
                    {
                        continue;
                    }
                    let Some(key) = self.decl_key(index) else {
                        continue;
                    };
                    let already = self.trusted.contains_key(&key);
                    if self.try_trust_candidate(index) && !already {
                        changed = true;
                    }
                }
            }
        }
        for &index in &candidates {
            self.slots[index].decl_issue = self.candidate_issue(index);
        }
        self.mark_keyset_material();
    }

    /// The declaration-resolution order key of a slot.
    pub(crate) fn order_key(&self, index: usize) -> Option<OrderKey> {
        let record = self.slots[index].record.as_ref()?;
        let envelope = record.envelope()?;
        Some((envelope.recorded_at, self.slots[index].digest.clone()?))
    }

    /// The declared key id of a declaration candidate.
    pub(crate) fn decl_key(&self, index: usize) -> Option<String> {
        self.slots[index]
            .decl_schema
            .as_ref()
            .map(|body| body.key.clone())
    }

    /// Governing class of a key id (§5.3), independent of trust.
    pub(crate) fn governing_class_of(&self, key: &str) -> Option<&str> {
        self.governing_class.get(key).map(String::as_str)
    }

    /// Evaluates one declaration candidate against the current trusted set and
    /// records its issue; registers its key when it is valid. Returns true when
    /// the declaration is valid.
    fn try_trust_candidate(&mut self, index: usize) -> bool {
        let issue = self.candidate_issue(index);
        self.slots[index].decl_issue = issue;
        if issue != DeclIssue::None {
            return false;
        }
        let (Some(key), Some(decl)) = (self.decl_key(index), self.slots[index].decl.clone()) else {
            return false;
        };
        if !self.trusted.contains_key(&key) {
            let class = self
                .governing_class_of(&key)
                .unwrap_or(decl.class.as_str())
                .to_owned();
            self.trusted.insert(
                key,
                TrustedKey {
                    class,
                    public_key: decl.public_key,
                    from_keyset: self.slots[index].source == SlotSource::Keyset,
                    source: index,
                },
            );
        }
        true
    }

    /// The §9.1 rule order for one declaration: self-signature (rule 2), owner
    /// binding (rule 3), governing class and trust (rule 4).
    fn candidate_issue(&self, index: usize) -> DeclIssue {
        let Some(decl) = self.slots[index].decl.clone() else {
            return DeclIssue::BodyInvalid;
        };
        let Some(key) = self.decl_key(index) else {
            return DeclIssue::BodyInvalid;
        };
        let Some(record) = self.slots[index].record.as_ref() else {
            return DeclIssue::BodyInvalid;
        };
        let Some(digest_string) = self.slots[index].digest.as_deref() else {
            return DeclIssue::BodyInvalid;
        };
        let message = digest::record_signature_message(digest_string);
        // Rule 2: a valid self-signature (unknown-algorithm entries ignored).
        if !signed_by(self, record, &key, &decl.public_key, &message) {
            return DeclIssue::SelfSignature;
        }
        let is_keyset = self.slots[index].source == SlotSource::Keyset;
        let automated = !matches!(decl.class.as_str(), "human" | "organization");
        // Rule 3: owner binding for automated classes.
        if automated {
            let Some(owner) = decl.owner.as_deref() else {
                return DeclIssue::OwnerMissing;
            };
            match self.governing_class_of(owner) {
                None => return DeclIssue::OwnerUnknown,
                Some(class) if !matches!(class, "human" | "organization") => {
                    return DeclIssue::OwnerMissing;
                }
                Some(_) => {}
            }
        }
        // Rule 4: the governing class (S1, U4) ...
        if self.governing_class_of(&key) != Some(decl.class.as_str()) {
            return DeclIssue::ClassConflict;
        }
        // ... then trust.
        if automated {
            let owner = decl.owner.as_deref().unwrap_or_default();
            let owner_material = self
                .trusted
                .get(owner)
                .map(|trusted| trusted.public_key)
                .or_else(|| {
                    self.declared_material(owner)
                        .map(|material| material.public_key)
                });
            let cosigned = owner_material
                .is_some_and(|material| signed_by(self, record, owner, &material, &message));
            if !cosigned {
                return DeclIssue::NotCosigned;
            }
            // S5-FIX1/W (§5.3): a declaration that no consistent window
            // hypothesis decides establishes no trust.
            if !self.trusted.contains_key(owner) || self.window_excluded.contains(&index) {
                return DeclIssue::OwnerUntrusted;
            }
            return DeclIssue::None;
        }
        if !is_keyset && self.window_excluded.contains(&index) {
            return DeclIssue::UntrustedSelfAttested;
        }
        // "Already trusted" means trusted through a record other than this
        // declaration: a declaration never keeps itself trusted (§5.3,
        // S2-FIX3/F72).
        if is_keyset
            || self
                .trusted
                .get(&key)
                .is_some_and(|trusted| trusted.source != index)
        {
            return DeclIssue::None;
        }
        if self.cosigned_by_trusted_human(record, &message, &key) {
            DeclIssue::None
        } else {
            DeclIssue::UntrustedSelfAttested
        }
    }

    /// The §9.1 rules of a declaration that need no verified signature, for
    /// a record at §4.4 step 5 (S2-FIX1/Q3): owner binding (rule 3), the
    /// governing class (rule 4) and, for an automated key, whether its
    /// resolving owner is trusted (rule 3: `E_KEY_UNTRUSTED`, unverifiable,
    /// which §4.4 step 5 reports instead of the step-5 code; FIX1 R2). The
    /// self-signature and the trust that needs a verified cosignature are not
    /// evaluated; `None` when all pass.
    pub(crate) fn decl_issue_without_signatures(&mut self, index: usize) -> Option<Code> {
        let decl = self.slots[index].decl.clone()?;
        let key = self.decl_key(index)?;
        if !matches!(decl.class.as_str(), "human" | "organization") {
            let Some(owner) = decl.owner.as_deref() else {
                return Some(e::KEY_OWNER_MISSING);
            };
            if !self.owner_resolves(owner) {
                return Some(e::KEY_UNKNOWN);
            }
            match self.governing_class_of(owner) {
                None => return Some(e::KEY_UNKNOWN),
                Some(class) if !matches!(class, "human" | "organization") => {
                    return Some(e::KEY_OWNER_MISSING);
                }
                Some(_) => {}
            }
        }
        if self.governing_class_of(&key) != Some(decl.class.as_str()) {
            return Some(e::KEY_CLASS_CONFLICT);
        }
        if let Some(owner) = decl
            .owner
            .as_deref()
            .filter(|_| !matches!(decl.class.as_str(), "human" | "organization"))
        {
            if !self.trusted.contains_key(owner) || self.window_excluded.contains(&index) {
                return Some(e::KEY_UNTRUSTED);
            }
        }
        None
    }

    fn cosigned_by_trusted_human(
        &self,
        record: &RecordFile,
        message: &[u8],
        own_key: &str,
    ) -> bool {
        let Ok(Some(entries)) = envelope::parse_sigs(&record.object) else {
            return false;
        };
        entries.iter().any(|entry| {
            entry.known_algorithm
                && entry.key != own_key
                && self.trusted.get(&entry.key).is_some_and(|trusted| {
                    matches!(trusted.class.as_str(), "human" | "organization")
                        && self
                            .verify_equation(&trusted.public_key, &entry.decoded_value, message)
                            .is_ok()
                })
        })
    }

    /// Public-key material of a key from any `weave.key.declared` record of the
    /// context that passes the §14.1 structural group (`sigs` present and well
    /// formed, the body schema; §5.3 "Material for a signature check", S2-FIX5)
    /// and whose `body.key`/`body.public_key` are consistent (the key id is the
    /// derivation of the public key). Trust and the other body rules are not
    /// required: §11.3 and §4.4 ask whether a key "resolves through a
    /// declaration", which is a question of available material (F41), and the
    /// signatures other than the subject key's are judged by
    /// [`World::declaration_admitted`]. A keyset declaration that fails
    /// its own checks is ignored (§14.1: it "does not establish trust and is
    /// ignored"), so it supplies no material either (S2 review A low-1).
    pub(crate) fn declared_material(&self, key: &str) -> Option<DeclaredMaterial> {
        self.declared_material_slots(key)
            .into_iter()
            .next()
            .map(|(_, material)| material)
    }

    /// Every declaration slot that can supply `key`'s material under
    /// [`World::declared_material`]: keyset declarations first (the keyset is
    /// the source of a key it declares, §14.9), then context order.
    fn declared_material_slots(&self, key: &str) -> Vec<(usize, DeclaredMaterial)> {
        let mut slots: Vec<(usize, DeclaredMaterial)> = self
            .slots
            .iter()
            .enumerate()
            .filter_map(|(index, slot)| {
                let record = slot.record.as_ref()?;
                let envelope = record.envelope()?;
                if envelope.kind != "weave.key.declared"
                    || envelope.body.get_str("key") != Some(key)
                {
                    return None;
                }
                let from_keyset = slot.source == SlotSource::Keyset;
                if from_keyset && self.base_issue(index) != DeclIssue::None {
                    return None;
                }
                // §5.3 "Material for a signature check" (S2-FIX5): only a
                // declaration that passes the §14.1 structural group (`sigs`
                // present and well formed, the body schema such as `key_type`
                // and `algorithm`) supplies material: the group the governing
                // class is taken from, so `decl_schema` is set (`build_trust`)
                // exactly for these declarations.
                slot.decl_schema.as_ref()?;
                let text = envelope.body.get_str("public_key")?;
                let bytes = crate::b64::decode_exact(text, 32).ok()?;
                if digest::derive_key_id(&bytes) != key {
                    return None;
                }
                let public_key = <[u8; 32]>::try_from(bytes.as_slice()).ok()?;
                Some((
                    index,
                    DeclaredMaterial {
                        public_key,
                        from_keyset,
                    },
                ))
            })
            .collect();
        slots.sort_by_key(|(_, material)| !material.from_keyset);
        slots
    }

    /// [`World::declared_material`] restricted to declarations admitted as
    /// material sources under §5.3 (S2-FIX1/Q2).
    fn admitted_declared_material(&mut self, key: &str) -> Option<DeclaredMaterial> {
        for (index, material) in self.declared_material_slots(key) {
            if self.declaration_admitted(index) {
                return Some(material);
            }
        }
        None
    }

    /// §5.3 (S2-FIX1/Q2): a declaration supplies key material, governs a
    /// window and establishes trust only when every signature other than its
    /// subject key's own (`body.key`) passes §9.4 at its claimed
    /// `recorded_at`. Only those signatures are checked here (the subject
    /// key's own §9.4 state never decides admission); a signature whose
    /// equation fails is not a §9.4 outcome. A declaration whose admission is
    /// already being decided further up (a cosignature cycle) is not
    /// admitted: material must be grounded outside the cycle (§5.3,
    /// S2-FIX3/F72: a signature counts only when its key resolves).
    ///
    /// Settled answers are memoised (H1-S4): without that, a context in which
    /// every declaration is cosigned by the two before it took time
    /// exponential in its length. [`World::settle_admissions`] settles every
    /// declaration once, before the first record is evaluated; a call made
    /// while it runs either reads a settled answer, takes an unsettled
    /// member of the component being settled as not admitted (marked, so
    /// the pass decides it), or computes the answer and memoises it when it
    /// read no provisional answer.
    pub(crate) fn declaration_admitted(&mut self, index: usize) -> bool {
        if let Some(admitted) = self.admission_final[index] {
            return admitted;
        }
        self.settle_admissions_if_clean();
        if let Some(admitted) = self.admission_final[index] {
            return admitted;
        }
        if self.admission_scc[index] {
            self.admission_scc_unknown = true;
            return false;
        }
        if let Some(position) = self.admitting.iter().position(|&member| member == index) {
            self.admission_provisional = true;
            self.provisional_low = self.provisional_low.min(self.admitting_depth[position]);
            return false;
        }
        let outer_unknown = std::mem::replace(&mut self.admission_scc_unknown, false);
        let outer_provisional = std::mem::replace(&mut self.admission_provisional, false);
        let admitted = self.compute_admission(index);
        if !self.admission_scc_unknown && !self.admission_provisional {
            self.admission_final[index] = Some(admitted);
        }
        self.admission_scc_unknown |= outer_unknown;
        self.admission_provisional |= outer_provisional;
        admitted
    }

    /// Runs [`World::settle_admissions`] once, when no declaration and no
    /// record is being decided (so no cycle guard can give it a provisional
    /// answer).
    fn settle_admissions_if_clean(&mut self) {
        // Admissions read the key state of a ladder world, so the §9.5
        // ladder is settled first (S5/X2). Every path to a signature check
        // passes through here or through `evaluate`.
        self.settle_revocations_if_clean();
        if self.admission_phase == AdmissionPhase::Pending
            && self.running == 0
            && self.admitting.is_empty()
            && self.exempt_subject.is_none()
            && !self.windows_settling
        {
            self.settle_windows();
        }
    }

    /// S5/X3, S5-FIX2/W: the trust closure, the governing windows and the
    /// admissions of one ladder world, brought to agreement by a defined
    /// computation that no iteration bound, parity, starting point or
    /// internal order decides.
    ///
    /// Only a semantically valid declaration governs a window (§5.3), and a
    /// cosignature outside its key's window fails §9.4, so windows and
    /// semantic validity depend on each other. A *window choice* gives every
    /// key id the keyset does not declare either no window or the window one
    /// of its target declarations names ([`World::window_choice_groups`],
    /// [`window_options`]); the choice is put to the world as a window
    /// hypothesis holding the first declaration naming each chosen window
    /// ([`World::governing_window`]). A choice is *consistent* when the world
    /// settles under it ([`World::settle_under_hypothesis`]) and, for every
    /// such key id, the first of its semantically valid target declarations
    /// in the settled outcome names the chosen window (none when it has
    /// none). Every choice is tried:
    ///
    /// - exactly one consistent choice: its outcome is the result;
    /// - several: the declarations semantically valid in some but not all of
    ///   their outcomes are left undecided;
    /// - none: the declarations semantically valid in some but not all of
    ///   the settled outcomes of every choice are left undecided; when there
    ///   are none such, the declarations of every key id with more than one
    ///   option, then every declaration taking part in the choice, and when
    ///   no declaration takes part (the world oscillates whatever the
    ///   windows), every declaration;
    /// - more choices than [`WINDOW_CHOICE_LIMIT`]: every declaration taking
    ///   part in the choice is left undecided.
    ///
    /// An undecided declaration supplies no material, governs no window and
    /// establishes no trust (fail closed), and the choice is made again
    /// without it. Each round leaves at least one more declaration
    /// undecided, so the computation ends.
    fn settle_windows(&mut self) {
        self.windows_settling = true;
        self.window_excluded.clear();
        loop {
            let groups = self.window_choice_groups();
            let taking_part: BTreeSet<usize> =
                groups.iter().flatten().map(|(index, _)| *index).collect();
            let options: Vec<Vec<Option<(usize, Window)>>> =
                groups.iter().map(|group| window_options(group)).collect();
            let size = options
                .iter()
                .fold(1usize, |size, option| size.saturating_mul(option.len()));
            if size > WINDOW_CHOICE_LIMIT {
                self.window_excluded.extend(taking_part);
                continue;
            }
            let mut consistent: Vec<(BTreeSet<usize>, BTreeSet<usize>)> = Vec::new();
            let mut settled_outcomes: Vec<BTreeSet<usize>> = Vec::new();
            let mut picks: Vec<usize> = vec![0; options.len()];
            loop {
                let chosen: Vec<Option<(usize, Window)>> = picks
                    .iter()
                    .zip(&options)
                    .map(|(pick, option)| option[*pick])
                    .collect();
                let hypothesis: BTreeSet<usize> =
                    chosen.iter().flatten().map(|(index, _)| *index).collect();
                if self.settle_under_hypothesis(&hypothesis) {
                    let found = self.semantically_valid_declarations();
                    let windows: Vec<Window> = chosen
                        .iter()
                        .map(|pick| pick.and_then(|(_, window)| window))
                        .collect();
                    if window_choice(&groups, &found) == windows {
                        consistent.push((hypothesis, found.clone()));
                    }
                    settled_outcomes.push(found);
                }
                // The next choice (mixed radix over the options of each key).
                let mut position = 0;
                while position < picks.len() {
                    picks[position] += 1;
                    if picks[position] < options[position].len() {
                        break;
                    }
                    picks[position] = 0;
                    position += 1;
                }
                if position == picks.len() {
                    break;
                }
            }
            if consistent.len() == 1 {
                let (hypothesis, _) = consistent.remove(0);
                self.settle_under_hypothesis(&hypothesis);
                break;
            }
            let outcomes: Vec<BTreeSet<usize>> = if consistent.is_empty() {
                settled_outcomes
            } else {
                consistent.into_iter().map(|(_, found)| found).collect()
            };
            let mut undecided: BTreeSet<usize> = outcomes
                .iter()
                .flatten()
                .copied()
                .filter(|index| !outcomes.iter().all(|found| found.contains(index)))
                .collect();
            if undecided.is_empty() {
                // The declarations of the key ids with a choice to make: a key
                // id with one option takes part in no disagreement.
                undecided = groups
                    .iter()
                    .zip(&options)
                    .filter(|(_, option)| option.len() > 1)
                    .flat_map(|(group, _)| group.iter().map(|(index, _)| *index))
                    .collect();
            }
            if undecided.is_empty() {
                undecided = taking_part;
            }
            if undecided.is_empty() {
                undecided = (0..self.slots.len())
                    .filter(|index| {
                        self.slots[*index].decl.is_some() && !self.window_excluded.contains(index)
                    })
                    .collect();
            }
            if undecided.is_empty() {
                // Unreachable: with every declaration undecided no declaration
                // supplies material, so the world settles.
                break;
            }
            self.window_excluded.extend(undecided);
        }
        self.windows_settling = false;
    }

    /// The target declarations taking part in the window choice of
    /// [`World::settle_windows`] (S5-FIX2/W): one group per key id that the
    /// keyset does not declare, holding its structurally valid target
    /// declarations that are not undecided, in declaration-resolution order,
    /// each with the window it names ([`declared_window`]). A keyset key's
    /// window is its keyset declaration's (S1, S5-FIX1/K), so it takes no
    /// part.
    fn window_choice_groups(&self) -> Vec<Vec<(usize, Window)>> {
        let mut groups: BTreeMap<String, Vec<(OrderKey, usize)>> = BTreeMap::new();
        for index in 0..self.slots.len() {
            if self.slots[index].source == SlotSource::Keyset
                || self.slots[index].decl.is_none()
                || self.window_excluded.contains(&index)
            {
                continue;
            }
            let (Some(key), Some(order)) = (self.decl_key(index), self.order_key(index)) else {
                continue;
            };
            if self.keyset_pins.contains_key(&key) {
                continue;
            }
            groups.entry(key).or_default().push((order, index));
        }
        groups
            .into_values()
            .map(|mut group| {
                group.sort_by(|left, right| {
                    if order_less(&left.0, &right.0) {
                        std::cmp::Ordering::Less
                    } else if order_less(&right.0, &left.0) {
                        std::cmp::Ordering::Greater
                    } else {
                        left.1.cmp(&right.1)
                    }
                });
                group
                    .into_iter()
                    .map(|(_, index)| (index, declared_window(self.slots[index].decl.as_ref())))
                    .collect()
            })
            .collect()
    }

    /// One world under the fixed window choice `hypothesis` (S5-FIX2/W): the
    /// admissions are settled, the trust closure is refined over the
    /// admitted declarations, and the two repeat from an empty trust closure
    /// until the closure and every declaration's issue repeat a state
    /// already reached. The rounds are not monotone in general (a key that
    /// becomes trusted can make a rotation valid that retires it), so the
    /// repeat may close a cycle of several states. Returns true when the
    /// world *settles*: the repeated state is the one of the round just
    /// before (a fixed point). A longer cycle is an oscillation, whatever
    /// phase the last round happens to be in. The stop is a repeat, never a
    /// round count.
    fn settle_under_hypothesis(&mut self, hypothesis: &BTreeSet<usize>) -> bool {
        self.window_hypothesis = hypothesis.clone();
        self.trusted.clear();
        let mut seen: Vec<SettleState> = Vec::new();
        loop {
            self.reset_memos();
            self.settle_admissions();
            self.refine_trust();
            let state = (
                self.trusted
                    .iter()
                    .map(|(key, trusted)| (key.clone(), trusted.source))
                    .collect::<Vec<_>>(),
                self.slots
                    .iter()
                    .map(|slot| slot.decl_issue)
                    .collect::<Vec<_>>(),
            );
            if seen.contains(&state) {
                return seen.last() == Some(&state);
            }
            seen.push(state);
        }
    }

    /// The target declarations of the current outcome that are semantically
    /// valid (§5.3): their issue is `None` under the refined trust closure
    /// and they are admitted as material sources. Keyset declarations are
    /// left out: a keyset key's window is its keyset declaration's whatever
    /// happens (S1). So are the declarations already left undecided: they
    /// establish no trust, so they are never semantically valid, and leaving
    /// them out by construction keeps every round's undecided set new, so
    /// [`World::settle_windows`] ends whatever a single check answers
    /// (S5-FIX1/W, S5-FIX2/W).
    fn semantically_valid_declarations(&mut self) -> BTreeSet<usize> {
        let candidates: Vec<usize> = (0..self.slots.len())
            .filter(|&index| {
                self.slots[index].source != SlotSource::Keyset
                    && !self.window_excluded.contains(&index)
                    && self.slots[index].decl.is_some()
                    && self.slots[index].decl_issue == DeclIssue::None
            })
            .collect();
        candidates
            .into_iter()
            .filter(|&index| self.declaration_admitted(index))
            .collect()
    }

    /// Settles the §5.3 admission of every declaration slot without
    /// recursion along cosignature chains (H1-S4). The cosignature graph — a
    /// declaration depends on every declaration of a key that makes one of
    /// its other signatures — is split into strongly connected components,
    /// settled dependencies first (iterative Tarjan), so a chain of any length
    /// is decided one link at a time. Inside a component, the least fixed
    /// point (S2-FIX3/F72: material must be grounded outside a cycle) is
    /// reached with a worklist: a member is computed with the unsettled
    /// members taken as not admitted; `true` settles it, and so does `false`
    /// when it read no unsettled member; a settled member puts the members
    /// that depend on it back on the list; what is left at the end is not
    /// admitted. Each member is computed at most once per settled
    /// dependency. Dependencies that only record evaluation reveals (a
    /// rotation's or a revocation's signer) are computed on demand.
    pub(crate) fn settle_admissions(&mut self) {
        self.admission_phase = AdmissionPhase::Running;
        let count = self.slots.len();
        let mut by_key: HashMap<String, Vec<usize>> = HashMap::new();
        let mut members: Vec<usize> = Vec::new();
        for (index, slot) in self.slots.iter().enumerate() {
            let Some(envelope) = slot.record.as_ref().and_then(RecordFile::envelope) else {
                continue;
            };
            if envelope.kind != "weave.key.declared" {
                continue;
            }
            members.push(index);
            if let Some(key) = envelope.body.get_str("key") {
                by_key.entry(key.to_owned()).or_default().push(index);
            }
        }
        let mut depends: Vec<Vec<usize>> = vec![Vec::new(); count];
        for &index in &members {
            let Some(record) = self.slots[index].record.as_ref() else {
                continue;
            };
            let Some(envelope) = record.envelope() else {
                continue;
            };
            let subject = envelope.body.get_str("key");
            let Ok(Some(entries)) = envelope::parse_sigs(&record.object) else {
                continue;
            };
            let mut targets: Vec<usize> = entries
                .iter()
                .filter(|entry| entry.known_algorithm && Some(entry.key.as_str()) != subject)
                .filter_map(|entry| by_key.get(&entry.key))
                .flatten()
                .copied()
                .collect();
            targets.sort_unstable();
            targets.dedup();
            depends[index] = targets;
        }
        let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); count];
        for &index in &members {
            for &target in &depends[index] {
                dependents[target].push(index);
            }
        }
        for component in strongly_connected_components(&members, &depends) {
            for &member in &component {
                self.admission_scc[member] = true;
            }
            let mut queued = vec![false; count];
            let mut provisional = vec![false; count];
            let mut work: std::collections::VecDeque<usize> = component.iter().copied().collect();
            for &member in &component {
                queued[member] = true;
            }
            while let Some(member) = work.pop_front() {
                queued[member] = false;
                if self.admission_final[member].is_some() {
                    continue;
                }
                self.admission_scc_unknown = false;
                self.admission_provisional = false;
                let admitted = self.compute_admission(member);
                provisional[member] = self.admission_provisional;
                if self.admission_provisional || (!admitted && self.admission_scc_unknown) {
                    continue;
                }
                self.admission_final[member] = Some(admitted);
                for &dependent in &dependents[member] {
                    if self.admission_scc[dependent]
                        && self.admission_final[dependent].is_none()
                        && !queued[dependent]
                    {
                        queued[dependent] = true;
                        work.push_back(dependent);
                    }
                }
            }
            for &member in &component {
                self.admission_scc[member] = false;
            }
            // Only unsettled members kept each other out: none is grounded.
            // A member whose answer was provisional is left for on-demand
            // computation, and then so is every other unsettled member: it
            // may have been kept out by the provisional one, whose answer is
            // not known yet, so "none is grounded" does not follow
            // (S5-FIX1: with the trust closure grown from empty, a cosigner's
            // declaration could be left provisional while the declaration it
            // grounds was forced to false).
            let any_provisional = component
                .iter()
                .any(|&member| self.admission_final[member].is_none() && provisional[member]);
            if !any_provisional {
                for &member in &component {
                    if self.admission_final[member].is_none() {
                        self.admission_final[member] = Some(false);
                    }
                }
            }
        }
        self.admission_scc_unknown = false;
        self.admission_provisional = false;
        self.admission_phase = AdmissionPhase::Done;
    }

    /// The §5.3 admission of one declaration, computed (see
    /// [`World::declaration_admitted`] for the memo around it).
    fn compute_admission(&mut self, index: usize) -> bool {
        if self.window_excluded.contains(&index) {
            // S5-FIX1/W: no consistent window hypothesis decides it.
            return false;
        }
        let Some(record) = self.slots[index].record.clone() else {
            return true;
        };
        let Some(envelope) = record.envelope().cloned() else {
            return true;
        };
        let Some(subject) = envelope.body.get_str("key").map(str::to_owned) else {
            return true;
        };
        let Ok(Some(entries)) = envelope::parse_sigs(&record.object) else {
            return true;
        };
        let Some(digest_string) = self.slots[index].digest.clone() else {
            return true;
        };
        let message = digest::record_signature_message(&digest_string);
        self.admitting.push(index);
        self.admitting_depth.push(self.running);
        let mut admitted = true;
        for entry in entries
            .iter()
            .filter(|entry| entry.known_algorithm && entry.key != subject)
        {
            let resolution = self.check_signature(&SigCheck {
                key_id: &entry.key,
                signature: &entry.decoded_value,
                message: &message,
                claimed_at: envelope.recorded_at,
                self_material: None,
                manifest: false,
                revocation_cutoff: None,
                allow_untrusted_declaration: true,
            });
            // A key that the trust closure trusted only through a declaration
            // that is itself not admitted has no material here: its signature
            // cannot hand trust on either (§5.3: such a declaration
            // "establishes no trust").
            // §5.3 (S2-FIX3/F72): a signature counts only when its key
            // resolves, its §3.4 equation holds and it passes §9.4; any other
            // outcome leaves the declaration without material of any kind.
            if resolution.state != SigState::Valid {
                admitted = false;
                break;
            }
        }
        self.admitting.pop();
        self.admitting_depth.pop();
        admitted
    }

    /// The trusted state of `key`, when a declaration that made it trusted is
    /// admitted as a material source (§5.3, S2-FIX1/Q2).
    fn admitted_trusted(&mut self, key: &str) -> Option<TrustedKey> {
        let trusted = self.trusted.get(key)?.clone();
        if self.declaration_admitted(trusted.source) {
            return Some(trusted);
        }
        let others: Vec<usize> = (0..self.slots.len())
            .filter(|&index| {
                index != trusted.source
                    && self.slots[index].decl.is_some()
                    && self.slots[index].decl_issue == DeclIssue::None
                    && self.decl_key(index).as_deref() == Some(key)
            })
            .collect();
        for index in others {
            if self.declaration_admitted(index) {
                return Some(trusted);
            }
        }
        None
    }

    /// Collects the explicit-material candidates of every structurally sound
    /// `weave.key.rotated` record; they supply material only once the rotation
    /// record itself is valid (§5.3, §9.2 rule 5).
    fn collect_rotation_candidates(&mut self) {
        self.rotation_candidates.clear();
        for index in 0..self.slots.len() {
            let Some(KindBody::KeyRotated(body)) = self.slots[index].body.clone() else {
                continue;
            };
            let class = self.slots[index]
                .record
                .as_ref()
                .and_then(RecordFile::envelope)
                .map(|envelope| envelope.actor.actor_type.clone())
                .unwrap_or_default();
            let from_keyset = self.slots[index].source == SlotSource::Keyset;
            if let Ok(public_key) = <[u8; 32]>::try_from(body.new_public_key.as_slice()) {
                self.rotation_candidates.push((
                    body.new_key.clone(),
                    index,
                    RotationMaterial {
                        public_key,
                        class: class.clone(),
                        from_keyset,
                    },
                ));
            }
            if let Some(old_public_key) = &body.old_public_key {
                if let Ok(public_key) = <[u8; 32]>::try_from(old_public_key.as_slice()) {
                    self.rotation_candidates.push((
                        body.old_key.clone(),
                        index,
                        RotationMaterial {
                            public_key,
                            class,
                            from_keyset,
                        },
                    ));
                }
            }
        }
    }

    /// Explicit key material for `key` from a **valid** rotation record of the
    /// context (first in context order), if any.
    pub(crate) fn rotation_material(&mut self, key: &str) -> Option<RotationMaterial> {
        let candidates: Vec<(usize, RotationMaterial)> = self
            .rotation_candidates
            .iter()
            .filter(|(candidate_key, _, _)| candidate_key == key)
            .map(|(_, index, material)| (*index, material.clone()))
            .collect();
        for (index, material) in candidates {
            if self.rotation_admitted(index) {
                return Some(material);
            }
        }
        None
    }

    /// §5.3, kind page rule 3 (S2-FIX1/Q2): a rotation supplies key material
    /// when every check passes apart from the §9.4 effects on the signature
    /// of its subject key (`new_key`). A valid rotation is admitted; an
    /// invalid one whose new-key signature failed §9.4 is evaluated once more
    /// with that one signature exempt from §9.4, and admitted when that
    /// evaluation is `valid`. An old-key signature that fails §9.4 is never
    /// exempt, so such a rotation supplies no material.
    pub(crate) fn rotation_admitted(&mut self, index: usize) -> bool {
        if self.slot_is_valid(index) {
            return true;
        }
        if let Some(admitted) = self.slots[index].admission {
            if self.exempt_subject == Some(index) {
                // Re-entry while the exempt evaluation runs.
                self.admission_provisional = true;
                self.provisional_low = self.provisional_low.min(self.exempt_depth);
            }
            return admitted;
        }
        let Some(KindBody::KeyRotated(body)) = self.slots[index].body.clone() else {
            return false;
        };
        if self.exempt_subject.is_some() {
            self.admission_provisional = true;
            self.provisional_low = self.provisional_low.min(self.exempt_depth);
            return false;
        }
        if !self.slots[index].lifecycle_failed.contains(&body.new_key) {
            return false;
        }
        // Guard against re-entry while the exempt evaluation runs.
        self.slots[index].admission = Some(false);
        self.exempt_subject = Some(index);
        self.exempt_depth = self.running;
        let report = crate::record::evaluate_normalized(self, index);
        self.exempt_subject = None;
        let admitted = report.verdict == Verdict::Valid;
        self.slots[index].admission = Some(admitted);
        admitted
    }

    /// True when the record in `index` evaluates to `valid`.
    pub(crate) fn slot_is_valid(&mut self, index: usize) -> bool {
        if matches!(self.slots[index].eval, EvalState::Running) {
            self.admission_provisional = true;
            self.provisional_low = self.provisional_low.min(self.slots[index].running_depth);
            return false;
        }
        self.evaluate(index).verdict == Verdict::Valid
    }

    /// Class of a key if its material is available (trusted declaration or
    /// valid explicit rotation material).
    pub(crate) fn key_class(&mut self, key: &str) -> Option<String> {
        if let Some(trusted) = self.trusted.get(key) {
            return Some(trusted.class.clone());
        }
        self.rotation_material(key).map(|material| material.class)
    }
}

/// Strongly connected components of the graph `depends` restricted to
/// `nodes`, each component after every component it depends on (Tarjan's
/// algorithm with an explicit stack, so a long chain cannot exhaust the call
/// stack).
fn strongly_connected_components(nodes: &[usize], depends: &[Vec<usize>]) -> Vec<Vec<usize>> {
    const UNSEEN: usize = usize::MAX;
    let count = depends.len();
    let mut number = vec![UNSEEN; count];
    let mut low = vec![0usize; count];
    let mut on_stack = vec![false; count];
    let mut stack: Vec<usize> = Vec::new();
    let mut components: Vec<Vec<usize>> = Vec::new();
    let mut next = 0usize;
    for &root in nodes {
        if number[root] != UNSEEN {
            continue;
        }
        // (node, index of the next dependency to visit)
        let mut frames: Vec<(usize, usize)> = vec![(root, 0)];
        number[root] = next;
        low[root] = next;
        next += 1;
        stack.push(root);
        on_stack[root] = true;
        while let Some(&mut (node, ref mut position)) = frames.last_mut() {
            if let Some(&target) = depends[node].get(*position) {
                *position += 1;
                if number[target] == UNSEEN {
                    number[target] = next;
                    low[target] = next;
                    next += 1;
                    stack.push(target);
                    on_stack[target] = true;
                    frames.push((target, 0));
                } else if on_stack[target] {
                    low[node] = low[node].min(number[target]);
                }
                continue;
            }
            frames.pop();
            if let Some(&(parent, _)) = frames.last() {
                low[parent] = low[parent].min(low[node]);
            }
            if low[node] == number[node] {
                let mut component = Vec::new();
                while let Some(member) = stack.pop() {
                    on_stack[member] = false;
                    component.push(member);
                    if member == node {
                        break;
                    }
                }
                component.sort_unstable();
                components.push(component);
            }
        }
    }
    components
}

/// True when `left` precedes `right` in the declaration-resolution order.
/// S5-FIX2/W (§5.3): the largest window choice space
/// ([`World::settle_windows`]) a verifier enumerates in one ladder world. A
/// world whose space is larger leaves every declaration taking part in the
/// choice undecided (fail closed).
pub(crate) const WINDOW_CHOICE_LIMIT: usize = 4096;

/// A validity window a declaration names (S5-FIX2/W); `None` for a
/// declaration that names none.
type Window = Option<(Option<Timestamp>, Option<Timestamp>)>;

/// The window a structurally valid declaration names: a window with neither
/// bound restricts nothing, exactly as no window, so it is the same value.
fn declared_window(decl: Option<&DeclInfo>) -> Window {
    let decl = decl?;
    if decl.valid_from.is_none() && decl.valid_until.is_none() {
        return None;
    }
    Some((decl.valid_from, decl.valid_until))
}

/// The distinct windows one key id can take (S5-FIX2/W): no window, then
/// each window first named by a declaration of the group, with that
/// declaration. A declaration naming a window already offered (or none) adds
/// no option, since the outcome depends on the window only.
fn window_options(group: &[(usize, Window)]) -> Vec<Option<(usize, Window)>> {
    let mut options: Vec<Option<(usize, Window)>> = vec![None];
    let mut offered: Vec<Window> = vec![None];
    for &(index, window) in group {
        if !offered.contains(&window) {
            offered.push(window);
            options.push(Some((index, window)));
        }
    }
    options
}

/// The windows the semantically valid declarations `found` give (S5-FIX2/W):
/// for each group of [`World::window_choice_groups`], the window of its first
/// declaration in `found`, `None` when it has none there or that
/// declaration names none.
fn window_choice(groups: &[Vec<(usize, Window)>], found: &BTreeSet<usize>) -> Vec<Window> {
    groups
        .iter()
        .map(|group| {
            group
                .iter()
                .find(|(index, _)| found.contains(index))
                .and_then(|(_, window)| *window)
        })
        .collect()
}

pub(crate) fn order_less(left: &OrderKey, right: &OrderKey) -> bool {
    match left.0.cmp(&right.0) {
        std::cmp::Ordering::Less => true,
        std::cmp::Ordering::Greater => false,
        std::cmp::Ordering::Equal => utf16_cmp(&left.1, &right.1) == std::cmp::Ordering::Less,
    }
}

/// True when the record carries a valid `ed25519` signature by `key` made with
/// `public_key` over `message` (unknown-algorithm entries are ignored, §3.6).
fn signed_by(
    world: &World,
    record: &RecordFile,
    key: &str,
    public_key: &[u8; 32],
    message: &[u8],
) -> bool {
    let Ok(Some(entries)) = envelope::parse_sigs(&record.object) else {
        return false;
    };
    entries.iter().any(|entry| {
        entry.known_algorithm
            && entry.key == key
            && world
                .verify_equation(public_key, &entry.decoded_value, message)
                .is_ok()
    })
}

impl World {
    /// [`ed25519::verify`], memoised in [`World::equations`].
    pub(crate) fn verify_equation(
        &self,
        public_key: &[u8; 32],
        signature: &[u8],
        message: &[u8],
    ) -> Result<(), Code> {
        let key: EquationKey = (*public_key, signature.to_vec(), message.to_vec());
        if let Some(outcome) = self.equations.borrow().get(&key) {
            return *outcome;
        }
        let outcome = ed25519::verify(public_key, signature, message);
        self.equations.borrow_mut().insert(key, outcome);
        outcome
    }
}

// ---------------------------------------------------------------------------
// Signature checking and key lifecycle (§3.4, §9.4, §9.5)
// ---------------------------------------------------------------------------

/// Key material resolved for one signature.
struct SignatureMaterial {
    public_key: [u8; 32],
    class: Option<String>,
    /// Validity window from the governing declaration, when the material came
    /// from a trusted declaration.
    window: Option<(Option<Timestamp>, Option<Timestamp>)>,
    /// Provenance of the material.
    source: MaterialSource,
    /// The TOFU predicate of §14.9: the material came from the verification
    /// context rather than from the local keyset.
    context_trusted: bool,
}

/// One signature check request (§3.4 + §9.4).
pub(crate) struct SigCheck<'a> {
    /// Key id named by the signature entry.
    pub key_id: &'a str,
    /// Decoded signature bytes.
    pub signature: &'a [u8],
    /// Signature message.
    pub message: &'a [u8],
    /// The signature's claimed time (`recorded_at`, or a manifest's `created_at`).
    pub claimed_at: Timestamp,
    /// Material supplied by the record under verification itself.
    pub self_material: Option<&'a [u8]>,
    /// Manifest attestation mapping (§11.3).
    pub manifest: bool,
    /// For a `weave.key.revoked` record: only revocations ordered strictly
    /// before this key count (§9.5, T9/U3).
    pub revocation_cutoff: Option<&'a OrderKey>,
    /// Accept material from a declared but untrusted declaration (manifest
    /// signatures, §11.3).
    pub allow_untrusted_declaration: bool,
}

/// Valid revocation state of one key (§9.4, S2/T2).
#[derive(Clone, Debug, Default)]
pub(crate) struct RevocationState {
    /// Earliest `effective_at` among valid `retired`/`other` revocations.
    pub retired_from: Option<Timestamp>,
    /// Earliest `effective_at` among valid `key-compromise` revocations.
    pub compromised_from: Option<Timestamp>,
}

impl World {
    fn resolve_signature_material(&mut self, check: &SigCheck<'_>) -> Option<SignatureMaterial> {
        let key_id = check.key_id;
        if let Some(bytes) = check.self_material {
            if let Ok(public_key) = <[u8; 32]>::try_from(bytes) {
                let class = self.key_class(key_id);
                // §9.1 rule 5 / §9.4 apply to every signature made by the key,
                // a declaration's own self-signature included (F38).
                let window = self.governing_window(key_id);
                return Some(SignatureMaterial {
                    public_key,
                    class,
                    window,
                    source: MaterialSource::SelfRecord,
                    // Material supplied by the record under verification is not
                    // "context" material for the §14.9 TOFU predicate (pinned by
                    // container/manifest-context-trusted-tofu; F33).
                    context_trusted: false,
                });
            }
        }
        if let Some(trusted) = self.admitted_trusted(key_id) {
            return Some(SignatureMaterial {
                public_key: trusted.public_key,
                class: Some(trusted.class.clone()),
                window: self.governing_window(key_id),
                source: MaterialSource::TrustedDeclaration,
                context_trusted: !trusted.from_keyset,
            });
        }
        if let Some(material) = self.rotation_material(key_id) {
            return Some(SignatureMaterial {
                public_key: material.public_key,
                class: Some(material.class.clone()),
                window: None,
                source: MaterialSource::Rotation,
                context_trusted: !material.from_keyset,
            });
        }
        if check.allow_untrusted_declaration {
            // §11.3: a required key resolves through a declaration; it need not
            // be trusted for the cryptographic equation.
            if let Some(material) = self.admitted_declared_material(key_id) {
                return Some(SignatureMaterial {
                    public_key: material.public_key,
                    class: self.governing_class_of(key_id).map(str::to_owned),
                    window: self.governing_window(key_id),
                    source: MaterialSource::UntrustedDeclaration,
                    context_trusted: !material.from_keyset,
                });
            }
        }
        None
    }

    /// The governing validity window of a key id (§5.3): the keyset pin,
    /// else the window of the earliest target declaration of the key in the
    /// window hypothesis of [`World::settle_windows`] (S5-FIX2/W), which
    /// holds one declaration naming each chosen window; once the world is
    /// settled under the one consistent choice, that is the window of the
    /// key's first semantically valid declaration. A keyset key keeps the
    /// window of its keyset declaration even when that declaration supplies
    /// no material (S1; S5-FIX1/K).
    pub(crate) fn governing_window(
        &mut self,
        key: &str,
    ) -> Option<(Option<Timestamp>, Option<Timestamp>)> {
        if let Some(pin) = self.keyset_pins.get(key) {
            return Some((pin.valid_from, pin.valid_until));
        }
        let mut best: Option<(OrderKey, usize)> = None;
        for &index in &self.window_hypothesis {
            if self.decl_key(index).as_deref() != Some(key) || self.slots[index].decl.is_none() {
                continue;
            }
            let Some(order) = self.order_key(index) else {
                continue;
            };
            if best
                .as_ref()
                .is_none_or(|(current, _)| order_less(&order, current))
            {
                best = Some((order, index));
            }
        }
        let (_, index) = best?;
        let info = self.slots[index].decl.as_ref()?;
        Some((info.valid_from, info.valid_until))
    }

    /// Checks one signature through the context: key resolution, the §3.4
    /// cryptography, then the §9.4 key-lifecycle effects at the claimed time.
    /// The cryptography runs first, so a failing equation reports its §3.4
    /// code even for an expired, revoked or compromised key (S8⑪).
    pub(crate) fn check_signature(&mut self, check: &SigCheck<'_>) -> SignatureResolution {
        if check.signature.len() != 64 {
            let code = if check.manifest {
                e::MANIFEST_SCHEMA
            } else {
                e::ENV_SIG_VALUE
            };
            return SignatureResolution::invalid(code);
        }
        let Some(material) = self.resolve_signature_material(check) else {
            return SignatureResolution {
                state: SigState::Unverified(e::KEY_UNKNOWN),
                key_class: self.governing_class_of(check.key_id).map(str::to_owned),
                material_source: None,
                material_from_context: false,
            };
        };
        let result = |state: SigState, material: &SignatureMaterial| SignatureResolution {
            state,
            key_class: material.class.clone(),
            material_source: Some(material.source),
            material_from_context: material.context_trusted,
        };
        if let Err(code) =
            self.verify_equation(&material.public_key, check.signature, check.message)
        {
            let mapped = if check.manifest {
                e::MANIFEST_SIG_INVALID
            } else {
                code
            };
            return result(SigState::Invalid(mapped), &material);
        }
        if let Some((valid_from, valid_until)) = material.window {
            if valid_from.is_some_and(|from| check.claimed_at < from)
                || valid_until.is_some_and(|until| check.claimed_at > until)
            {
                return result(SigState::Invalid(e::KEY_EXPIRED), &material);
            }
        }
        let state = self.key_revocation_state(check.key_id, check.revocation_cutoff);
        // §9.4 rule 1: retired/other family, never rescuable.
        if state
            .retired_from
            .is_some_and(|effective| check.claimed_at >= effective)
        {
            return result(SigState::Invalid(e::KEY_REVOKED), &material);
        }
        // §9.4 rule 2: compromise family with the earliest T.
        if let Some(compromised_from) = state.compromised_from {
            return match self.evidence.rescue(compromised_from.to_unix_millis()) {
                Rescue::Rescued => result(SigState::Valid, &material),
                Rescue::Untrusted => result(SigState::Unverified(e::TS_UNTRUSTED), &material),
                Rescue::Fails => result(SigState::Invalid(e::KEY_COMPROMISED), &material),
            };
        }
        result(SigState::Valid, &material)
    }

    /// Collects every **valid** key revocation of `key_id` in the verification
    /// context, keyset records included, independent of record order (S2). With
    /// a cutoff (the revocation record being judged), only revocations ordered
    /// strictly before it count (§9.5, T9/U3). The valid revocations are those
    /// of the current §9.5 ladder world ([`World::settle_revocations`], S5/X2):
    /// this never evaluates a revocation record.
    pub(crate) fn key_revocation_state(
        &mut self,
        key_id: &str,
        cutoff: Option<&OrderKey>,
    ) -> RevocationState {
        // Reached only through `evaluate` or an admission, both of which
        // settle the ladder first. Should a path ever read the key state
        // before that, it fails closed in every build: the key counts as
        // retired since the earliest instant, so no signature is valid
        // (S5-FIX1, review B low 3); the code it reports, `E_KEY_REVOKED`,
        // would then look ordinary although it is not (S5-FIX2, review B
        // low 5). Defensive code: the S5-FIX2 probes never reach either
        // branch on the vectors or the corpora.
        if self.revocation_phase == AdmissionPhase::Pending {
            self.settle_revocations_if_clean();
        }
        if self.revocation_phase == AdmissionPhase::Pending {
            return RevocationState {
                retired_from: Some(Timestamp {
                    year: 0,
                    month: 1,
                    day: 1,
                    hour: 0,
                    minute: 0,
                    second: 0,
                    millisecond: 0,
                }),
                compromised_from: None,
            };
        }
        let candidates = self
            .valid_revocations
            .get(key_id)
            .cloned()
            .unwrap_or_default();
        let mut state = RevocationState::default();
        for index in candidates {
            if let Some(cutoff) = cutoff {
                match self.order_key(index) {
                    Some(order) if order_less(&order, cutoff) => {}
                    _ => continue,
                }
            }
            let Some(KindBody::KeyRevoked(body)) = self.slots[index].body.as_ref() else {
                continue;
            };
            let slot = match body.reason {
                RevokeReason::Compromise => &mut state.compromised_from,
                RevokeReason::Retired | RevokeReason::Other => &mut state.retired_from,
            };
            if slot.is_none_or(|current| body.effective_at < current) {
                *slot = Some(body.effective_at);
            }
        }
        state
    }
}

// ---------------------------------------------------------------------------
// Reference resolution (§6.3)
// ---------------------------------------------------------------------------

const FOUND: &str = "found";
const MISSING: &str = "missing";
const ERASED: &str = "erased";
const UNVERIFIABLE: &str = "unverifiable";

impl World {
    /// Resolves one reference against the context.
    pub(crate) fn resolve(&mut self, reference: &RefObject) -> Resolution {
        // §2.7, §6.5 (S3-FIX1/D1): a digest the format cannot compute — an
        // unsupported algorithm, or `sha256` with another number of digits
        // than 64 (well-formed, but not a sha256 digest) — is unverifiable
        // before any lookup, so an absent target is not `missing`.
        if !digest::is_sha256_digest(&reference.digest) {
            return Resolution::simple(UNVERIFIABLE);
        }
        let lookup = identity_key(&reference.origin, &reference.id);
        let Some(indices) = self.by_origin_id.get(&lookup).cloned() else {
            return Resolution::simple(MISSING);
        };
        if indices.is_empty() {
            return Resolution::simple(MISSING);
        }
        let mut had_parseable = false;
        for index in indices {
            let Some(record) = self.slots[index].record.clone() else {
                continue;
            };
            had_parseable = true;
            match &record.parsed {
                ParsedRecord::Erased(placeholder) => {
                    if placeholder.digest == reference.digest {
                        return Resolution {
                            state: ERASED,
                            target_slot: Some(index),
                            target_kind: Some("weave.erased".to_owned()),
                            target_sensitivity: None,
                        };
                    }
                }
                ParsedRecord::Invalid(_) => {
                    if record.digest() == reference.digest {
                        return Resolution::simple(UNVERIFIABLE);
                    }
                }
                ParsedRecord::Normal(_) => {
                    if record.digest() == reference.digest {
                        let verdict = self.evaluate(index).verdict;
                        if verdict == Verdict::Valid {
                            let kind = record.kind().to_owned();
                            let sensitivity = record
                                .envelope()
                                .and_then(|envelope| envelope.labels.as_ref())
                                .and_then(|labels| labels.sensitivity_rank());
                            return Resolution {
                                state: FOUND,
                                target_slot: Some(index),
                                target_kind: Some(kind),
                                target_sensitivity: sensitivity,
                            };
                        }
                        return Resolution::simple(UNVERIFIABLE);
                    }
                }
            }
        }
        let _ = had_parseable;
        // The origin+id exists but no record carries the referenced digest.
        Resolution::simple(UNVERIFIABLE)
    }

    /// Finds a context record by `(origin, id, digest)` identity, ignoring the
    /// target's own verdict. Used by the erasure cross-checks, which concern the
    /// recorded identity rather than the record's individual verdict.
    pub(crate) fn identity_match(&self, reference: &RefObject) -> Option<usize> {
        let lookup = identity_key(&reference.origin, &reference.id);
        let indices = self.by_origin_id.get(&lookup)?;
        for &index in indices {
            let Some(record) = self.slots[index].record.as_ref() else {
                continue;
            };
            let matches = match &record.parsed {
                crate::envelope::ParsedRecord::Erased(placeholder) => {
                    placeholder.digest == reference.digest
                }
                crate::envelope::ParsedRecord::Normal(_) => record.digest() == reference.digest,
                crate::envelope::ParsedRecord::Invalid(_) => false,
            };
            if matches {
                return Some(index);
            }
        }
        None
    }

    /// The record of a slot, when parseable.
    pub(crate) fn record_of(&self, index: usize) -> Option<&RecordFile> {
        self.slots[index].record.as_ref()
    }

    /// The parsed body of a slot, when it parsed.
    pub(crate) fn body_of(&self, index: usize) -> Option<&KindBody> {
        self.slots[index].body.as_ref()
    }

    /// The body error of a slot, when body parsing failed.
    pub(crate) fn body_error(&self, index: usize) -> Option<Code> {
        self.slots[index].body_error
    }

    /// The declaration trust outcome of a slot, as the record's §9.1 check
    /// reports it: the trust closure's outcome, except that an owner whose
    /// declarations all fail §5.3 does not resolve (rule 3 comes after the
    /// self-signature, rule 2, and before everything else).
    pub(crate) fn decl_issue(&mut self, index: usize) -> DeclIssue {
        let issue = self.slots[index].decl_issue;
        if matches!(issue, DeclIssue::SelfSignature | DeclIssue::BodyInvalid) {
            return issue;
        }
        let owner = self.slots[index]
            .decl
            .as_ref()
            .filter(|decl| !matches!(decl.class.as_str(), "human" | "organization"))
            .and_then(|decl| decl.owner.clone());
        match owner {
            Some(owner) if !self.owner_resolves(&owner) => DeclIssue::OwnerUnknown,
            _ => issue,
        }
    }

    /// §9.1 rule 3 with §5.3 "Material for a signature check" (S2-FIX5; as
    /// S2-FIX3/F73 for the structural half): an owner key resolves only
    /// through a `weave.key.declared` record that passes the §14.1
    /// structural group (`decl_schema`) and whose signatures other than its
    /// subject key's all pass (`declaration_admitted`); trust is not
    /// required. The trust closure runs before §9.4 can be evaluated, so
    /// this is applied where the declaration's own check is reported, as
    /// the rest of §5.3 is applied where material is used (F72).
    pub(crate) fn owner_resolves(&mut self, owner: &str) -> bool {
        let sources: Vec<usize> = (0..self.slots.len())
            .filter(|&index| self.decl_key(index).as_deref() == Some(owner))
            .collect();
        sources
            .into_iter()
            .any(|index| self.declaration_admitted(index))
    }
}

// ---------------------------------------------------------------------------
// Grants and delegated grant chains (§5.4, §5.5, R1)
// ---------------------------------------------------------------------------

impl World {
    /// The first item of the §5.4 list: `reference` resolves to a valid
    /// `weave.grant` record with `action == "grant"` (a reference to a
    /// revocation record is `E_GRANT_GRANTER`). Returns its slot and
    /// grant specification; the coverage checks and the chain's validity at a
    /// time ([`World::grant_usable_at`]) follow in the caller's order (S2/F69).
    pub(crate) fn grant_resolve(
        &mut self,
        reference: &RefObject,
    ) -> Result<(usize, kinds::GrantSpec), Code> {
        let resolution = self.resolve(reference);
        if resolution.state != FOUND {
            // §5.4 with the two tiers of §5.5.2 step 1 (S2-FIX2/U2, Q6): a
            // cited grant record that is present but itself invalid is
            // `E_GRANT_GRANTER`; one that cannot be established is
            // `E_GRANT_UNRESOLVED`.
            return Err(if self.reference_target_invalid(reference) {
                e::GRANT_GRANTER
            } else {
                e::GRANT_UNRESOLVED
            });
        }
        let Some(index) = resolution.target_slot else {
            return Err(e::GRANT_UNRESOLVED);
        };
        let Some(KindBody::Grant(body)) = self.slots[index].body.clone() else {
            return Err(e::GRANT_UNRESOLVED);
        };
        if body.action != GrantActionKind::Grant {
            return Err(e::GRANT_GRANTER);
        }
        let Some(spec) = body.grant.clone() else {
            return Err(e::GRANT_GRANTER);
        };
        Ok((index, spec))
    }

    /// True when `reference` names a record of the context — same identity
    /// and digest — that is **present but itself invalid**. The erasure page
    /// judges an authorising grant in two tiers (S2-FIX1/Q1): such a record
    /// is a disallowed basis (`E_ERASE_ACTOR`), while a grant that cannot be
    /// established gives the grant codes (unverifiable).
    pub(crate) fn reference_target_invalid(&mut self, reference: &RefObject) -> bool {
        let lookup = identity_key(&reference.origin, &reference.id);
        let Some(indices) = self.by_origin_id.get(&lookup).cloned() else {
            return false;
        };
        for index in indices {
            let Some(record) = self.slots[index].record.as_ref() else {
                continue;
            };
            let matches = match &record.parsed {
                crate::envelope::ParsedRecord::Erased(_) => false,
                crate::envelope::ParsedRecord::Normal(_)
                | crate::envelope::ParsedRecord::Invalid(_) => record.digest() == reference.digest,
            };
            if matches {
                if matches!(self.slots[index].eval, EvalState::Running) {
                    self.admission_provisional = true;
                    self.provisional_low =
                        self.provisional_low.min(self.slots[index].running_depth);
                    continue;
                }
                return self.evaluate(index).verdict == Verdict::Invalid;
            }
        }
        false
    }

    /// The remaining §5.4 items for a resolved grant: the whole delegation
    /// chain judged at `at` (§5.5.2 steps 1–7, R1).
    pub(crate) fn grant_usable_at(&mut self, index: usize, at: Timestamp) -> Result<(), Code> {
        let Some(record) = self.slots[index].record.clone() else {
            return Err(e::GRANT_UNRESOLVED);
        };
        let actor = record
            .envelope()
            .map(|envelope| envelope.actor.clone())
            .ok_or(e::GRANT_UNRESOLVED)?;
        match actor.actor_type.as_str() {
            "human" | "organization" => {}
            "agent" => {
                // §5.5.2: steps 1–5, then step 6 (validity at `at`), then
                // step 7 (depth); the first failing step decides (P5 shape).
                let too_deep = self.grant_chain_check(index, 0, crate::limits::MAX_GRANT_CHAIN)?;
                self.grant_chain_validity(index, at)?;
                if too_deep {
                    return Err(e::GRANT_UNRESOLVED);
                }
                return Ok(());
            }
            _ => return Err(e::GRANT_UNRESOLVED),
        }
        self.grant_chain_validity(index, at)?;
        let _ = actor;
        Ok(())
    }

    /// Checks the delegation-chain structure of `slot` against its parents
    /// (§5.5.2 steps 1–5). Returns `Ok(true)` when the walk reached the
    /// step-7 depth bound: §5.5.2 evaluates its steps in order, so the caller
    /// reports that `E_GRANT_UNRESOLVED` only after step 6 (validity) passed
    /// (H1-FIX2 gate 5, docs/h1-findings.md F68).
    fn grant_chain_check(
        &mut self,
        slot: usize,
        depth: usize,
        max_depth: usize,
    ) -> Result<bool, Code> {
        // §5.5.2 step 7 (S10, T8): at most MAX_GRANT_CHAIN links from the cited
        // grant to its root; `max_depth` is one more when the record being
        // verified is itself a grant, whose own link is not counted.
        if depth > max_depth {
            return Ok(true);
        }
        let Some(KindBody::Grant(body)) = self.slots[slot].body.clone() else {
            return Err(e::GRANT_UNRESOLVED);
        };
        if body.action != GrantActionKind::Grant {
            return Err(e::GRANT_GRANTER);
        }
        let Some(child_spec) = body.grant.clone() else {
            return Err(e::GRANT_GRANTER);
        };
        let Some(record) = self.slots[slot].record.clone() else {
            return Err(e::GRANT_UNRESOLVED);
        };
        let Some(actor) = record.envelope().map(|envelope| envelope.actor.clone()) else {
            return Err(e::GRANT_UNRESOLVED);
        };
        match actor.actor_type.as_str() {
            "human" | "organization" => Ok(false),
            "agent" => {
                let Some(parent_ref) = actor.grant.clone() else {
                    return Err(e::GRANT_UNRESOLVED);
                };
                let parent_resolution = self.resolve(&parent_ref);
                if parent_resolution.state != FOUND {
                    // §5.5.2 step 1, two tiers (S2-FIX2/U2, Q6): a parent
                    // present but itself invalid is `E_GRANT_GRANTER`.
                    return Err(if self.reference_target_invalid(&parent_ref) {
                        e::GRANT_GRANTER
                    } else {
                        e::GRANT_UNRESOLVED
                    });
                }
                let Some(parent_slot) = parent_resolution.target_slot else {
                    return Err(e::GRANT_UNRESOLVED);
                };
                let Some(KindBody::Grant(parent_body)) = self.slots[parent_slot].body.clone()
                else {
                    return Err(e::GRANT_UNRESOLVED);
                };
                if parent_body.action != GrantActionKind::Grant {
                    return Err(e::GRANT_GRANTER);
                }
                let Some(parent_spec) = parent_body.grant.clone() else {
                    return Err(e::GRANT_GRANTER);
                };
                if !parent_spec.kinds.iter().any(|kind| kind == "weave.grant")
                    || !parent_spec.actions.iter().any(|action| action == "grant")
                {
                    return Err(e::GRANT_GRANTER);
                }
                if !parent_spec.transferable {
                    return Err(e::GRANT_NOT_TRANSFERABLE);
                }
                if parent_spec.grantee_key != actor.key {
                    return Err(e::GRANT_GRANTER);
                }
                self.check_grant_is_subset(&actor.key, &child_spec, &parent_spec)?;
                self.grant_chain_check(parent_slot, depth + 1, max_depth)
            }
            _ => Err(e::GRANT_UNRESOLVED),
        }
    }

    fn check_grant_is_subset(
        &self,
        granter_key: &str,
        child: &kinds::GrantSpec,
        parent: &kinds::GrantSpec,
    ) -> Result<(), Code> {
        let _ = granter_key;
        for kind in &child.kinds {
            if !parent.kinds.contains(kind) {
                return Err(e::GRANT_DELEGATION_EXCEEDS);
            }
        }
        for action in &child.actions {
            if !parent.actions.contains(action) {
                return Err(e::GRANT_DELEGATION_EXCEEDS);
            }
        }
        for scope in &child.scope {
            if !parent.scope.contains(scope) {
                return Err(e::GRANT_DELEGATION_EXCEEDS);
            }
        }
        if child.valid_from < parent.valid_from {
            return Err(e::GRANT_DELEGATION_EXCEEDS);
        }
        match (child.valid_until, parent.valid_until) {
            (Some(child_until), Some(parent_until)) => {
                if child_until > parent_until {
                    return Err(e::GRANT_DELEGATION_EXCEEDS);
                }
            }
            (None, Some(_)) => return Err(e::GRANT_DELEGATION_EXCEEDS),
            _ => {}
        }
        Ok(())
    }

    /// Checks window and revocation state of the whole chain at one time
    /// (§5.5.2 step 6, R1). The chain starts at `slot` and follows parents.
    ///
    /// "The entire chain — the cited grant and every ancestor — is judged":
    /// the walk is not cut at the step-7 depth bound, so a revoked or expired
    /// grant beyond the bound still reports its step-6 code, and the caller
    /// reports step 7 only afterwards (H1-FIX2B Z1, docs/h1-findings.md F68).
    /// Only a cycle stops it. Every link inside the bound already passed
    /// steps 1–5 (`grant_chain_check`), so the `break`s below are reached only
    /// beyond the bound: a link there that cannot be judged (not a grant,
    /// unresolved) ends the walk and is left to step 7.
    ///
    /// The whole chain is judged for revocation first and for the windows
    /// after: a link revoked anywhere gives `E_GRANT_REVOKED` even when a
    /// nearer link is already outside its window (S2-FIX6, decision
    /// 2026-11-16 #13; it used to be judged link by link).
    fn grant_chain_validity(&mut self, slot: usize, at: Timestamp) -> Result<(), Code> {
        let mut current = Some(slot);
        let mut links: Vec<(usize, kinds::GrantSpec)> = Vec::new();
        let mut cycle = false;
        while let Some(index) = current {
            if links.iter().any(|(visited, _)| *visited == index) {
                cycle = true;
                break;
            }
            let Some(KindBody::Grant(body)) = self.slots[index].body.clone() else {
                break;
            };
            let Some(spec) = body.grant.clone() else {
                break;
            };
            links.push((index, spec));
            let Some(record) = self.slots[index].record.clone() else {
                break;
            };
            current = record
                .envelope()
                .and_then(|envelope| envelope.actor.grant.clone())
                .and_then(|parent| {
                    let resolution = self.resolve(&parent);
                    if resolution.state == FOUND {
                        resolution.target_slot
                    } else {
                        None
                    }
                });
        }
        for (index, _) in &links {
            if self.grant_revoked_at(*index, at) {
                return Err(e::GRANT_REVOKED);
            }
        }
        for (_, spec) in &links {
            if at < spec.valid_from || spec.valid_until.is_some_and(|until| at > until) {
                return Err(e::GRANT_EXPIRED);
            }
        }
        if cycle {
            return Err(e::GRANT_UNRESOLVED);
        }
        Ok(())
    }

    /// True when a grant record is revoked at `at` by a revocation record in the
    /// context (§5.5.4, §9.6). The revocation's reference must name the grant
    /// with a matching digest and `effective_at <= at`.
    fn grant_revoked_at(&mut self, grant_slot: usize, at: Timestamp) -> bool {
        let Some(grant_digest) = self.slots[grant_slot].digest.clone() else {
            return false;
        };
        let mut revocation_slots: Vec<usize> = Vec::new();
        for (index, slot) in self.slots.iter().enumerate() {
            let Some(KindBody::Grant(body)) = slot.body.as_ref() else {
                continue;
            };
            if body.action != GrantActionKind::Revoke {
                continue;
            }
            let Some(revoke) = body.revoke.as_ref() else {
                continue;
            };
            if revoke.revokes.digest == grant_digest && revoke.effective_at <= at {
                revocation_slots.push(index);
            }
        }
        // §5.5.4/§9.6 (S10): only a revocation record that is itself valid
        // revokes anything.
        revocation_slots
            .into_iter()
            .any(|index| self.slot_is_valid(index))
    }
}

// ---------------------------------------------------------------------------
// Consent revocation (§8.6)
// ---------------------------------------------------------------------------

impl World {
    /// True when the consent record at `consent_slot` is revoked at `at`, either
    /// because a `weave.consent.revoked` record in the context revokes it with
    /// `effective_at <= at` (§8.6).
    pub(crate) fn consent_revoked_at(&mut self, consent_slot: usize, at: Timestamp) -> bool {
        let Some(consent_digest) = self.slots[consent_slot].digest.clone() else {
            return false;
        };
        let mut candidates: Vec<usize> = Vec::new();
        for (index, slot) in self.slots.iter().enumerate() {
            if slot.kind() != Some("weave.consent.revoked") {
                continue;
            }
            let Some(KindBody::ConsentRevoked(body)) = slot.body.as_ref() else {
                continue;
            };
            if body.revokes.digest == consent_digest && body.effective_at <= at {
                candidates.push(index);
            }
        }
        for index in candidates {
            let verdict = self.evaluate(index).verdict;
            if verdict == Verdict::Valid {
                return true;
            }
        }
        false
    }
}

// ---------------------------------------------------------------------------
// Manifest signature obligation (§11.3)
// ---------------------------------------------------------------------------

impl World {
    /// Checks the manifest attestation signatures (§11.3).
    ///
    /// Unknown-algorithm entries are ignored; at least one `ed25519` entry must
    /// exist (`E_SIG_UNVERIFIABLE` otherwise). **Every** `ed25519` entry is
    /// judged in array order and the first failing entry decides the code
    /// (W10): a key that does not resolve as a required key is `E_KEY_UNKNOWN`
    /// (unverifiable), a failing equation is `E_MANIFEST_SIG_INVALID`, and a
    /// key-state failure at the manifest's `created_at` is the §9.4 code. A
    /// required key resolves through a `weave.key.declared` or a valid
    /// `weave.key.rotated` record of the keyset or the container; it need not
    /// be trusted for the equation (T17/A-L8).
    pub fn check_manifest_signatures(
        &mut self,
        signatures: &[SigEntry],
        manifest_digest: &str,
        created_at: &Timestamp,
    ) -> ManifestSigOutcome {
        let message = digest::manifest_signature_message(manifest_digest);
        let mut outcome = ManifestSigOutcome::default();
        let mut any_known = false;
        let mut first_equation_invalid: Option<Code> = None;
        let mut first_lifecycle_invalid: Option<Code> = None;
        let mut unknown_key = false;
        let mut first_unverifiable: Option<Code> = None;
        for entry in signatures {
            if !entry.known_algorithm {
                continue;
            }
            any_known = true;
            let resolution = self.check_signature(&SigCheck {
                key_id: &entry.key,
                signature: &entry.decoded_value,
                message: &message,
                claimed_at: *created_at,
                self_material: None,
                manifest: true,
                revocation_cutoff: None,
                allow_untrusted_declaration: true,
            });
            // §11.5/§14.9: the check counts for the TOFU predicate when the
            // context material verified the equation.
            if !matches!(resolution.state, SigState::Invalid(e::MANIFEST_SIG_INVALID)) {
                outcome.context_trusted |= resolution.material_from_context;
            }
            // §11.3 (S2-FIX2/U5, S2-FIX2b): invalid beats unverifiable across
            // the entries, whatever their order — an entry that fails the
            // equation (`E_MANIFEST_SIG_INVALID`, decided by step (5) before
            // any §9.4 effect) first, then an invalid §9.4 outcome of an
            // entry's key; only then `E_KEY_UNKNOWN`, which an unverifiable
            // §9.4 outcome (`E_TS_UNTRUSTED`) does not override.
            match resolution.state {
                SigState::Valid => {}
                SigState::Invalid(code)
                    if matches!(code, e::KEY_EXPIRED | e::KEY_REVOKED | e::KEY_COMPROMISED) =>
                {
                    first_lifecycle_invalid.get_or_insert(code);
                }
                SigState::Invalid(code) => {
                    first_equation_invalid.get_or_insert(code);
                }
                SigState::Unverified(code) if code == e::KEY_UNKNOWN => {
                    unknown_key = true;
                }
                SigState::Unverified(code) => {
                    first_unverifiable.get_or_insert(code);
                }
            }
        }
        outcome.code = first_equation_invalid
            .or(first_lifecycle_invalid)
            .or(unknown_key.then_some(e::KEY_UNKNOWN))
            .or(first_unverifiable);
        if !any_known {
            outcome.code = Some(e::SIG_UNVERIFIABLE);
        }
        outcome
    }

    /// Verifies a supplied `--previous` container's attestation signatures in
    /// **this** (the target's) verification context (§11.5 W1, X2, X5):
    /// unknown algorithms ignored, at least one `ed25519` entry, and every
    /// `ed25519` entry (1) resolves as a required key of the target context
    /// and verifies, (2) is trusted in the target's final trust closure, and
    /// (3) passes the validity window and every revocation family at the
    /// previous manifest's `created_at` (`created_at >= T` breaks the link).
    ///
    /// Returns `(verified, context_trusted)`.
    pub fn check_previous_signatures(
        &mut self,
        signatures: &[SigEntry],
        manifest_digest: &str,
        created_at: Timestamp,
    ) -> (bool, bool) {
        let message = digest::manifest_signature_message(manifest_digest);
        let mut context_trusted = false;
        let mut any_known = false;
        let mut all_ok = true;
        for entry in signatures {
            if !entry.known_algorithm {
                continue;
            }
            any_known = true;
            // (1) Required key material: a declaration (keyset or target) or a
            // valid rotation record's explicit material.
            let material = match self.admitted_declared_material(&entry.key) {
                Some(material) => Some((material.public_key, !material.from_keyset)),
                None => self
                    .rotation_material(&entry.key)
                    .map(|material| (material.public_key, !material.from_keyset)),
            };
            let Some((public_key, from_context)) = material else {
                all_ok = false;
                continue;
            };
            if self
                .verify_equation(&public_key, &entry.decoded_value, &message)
                .is_err()
            {
                all_ok = false;
                continue;
            }
            context_trusted |= from_context;
            // (2) Trusted in the final closure, or the old key of a valid
            // rotation (with explicit old material) whose new key is trusted.
            let trusted =
                self.trusted.contains_key(&entry.key) || self.rotated_to_trusted(&entry.key);
            if !trusted {
                all_ok = false;
                continue;
            }
            // (3) Window and revocations at the previous `created_at`.
            if let Some((from, until)) = self.governing_window(&entry.key) {
                if from.is_some_and(|from| created_at < from)
                    || until.is_some_and(|until| created_at > until)
                {
                    all_ok = false;
                    continue;
                }
            }
            let state = self.key_revocation_state(&entry.key, None);
            if state.retired_from.is_some_and(|t| created_at >= t)
                || state.compromised_from.is_some_and(|t| created_at >= t)
            {
                all_ok = false;
            }
        }
        (any_known && all_ok, context_trusted)
    }

    /// True when `key` is the `old_key` of a valid rotation record that lists
    /// `old_public_key` and whose `new_key` is trusted (§11.5 W1 rule 2).
    fn rotated_to_trusted(&mut self, key: &str) -> bool {
        let candidates: Vec<(usize, String)> = self
            .slots
            .iter()
            .enumerate()
            .filter_map(|(index, slot)| match slot.body.as_ref() {
                Some(KindBody::KeyRotated(body))
                    if body.old_key == key && body.old_public_key.is_some() =>
                {
                    Some((index, body.new_key.clone()))
                }
                _ => None,
            })
            .collect();
        for (index, new_key) in candidates {
            if self.trusted.contains_key(&new_key) && self.slot_is_valid(index) {
                return true;
            }
        }
        false
    }
}

// ---------------------------------------------------------------------------
// Container cross-record checks (§10.3, §8.5, §5.4 idempotency)
// ---------------------------------------------------------------------------

impl World {
    /// Runs the cross-record checks of the container order (§14.5 step 8).
    pub fn container_cross_checks(&mut self) -> CrossCheckOutcome {
        let mut outcome = CrossCheckOutcome::default();
        let count = self.target_count;
        let mut local_only = false;
        let mut erasure_slots: Vec<usize> = Vec::new();
        let mut placeholder_slots: Vec<usize> = Vec::new();
        let mut idempotency: BTreeMap<(String, String, String), Vec<usize>> = BTreeMap::new();
        for (index, slot) in self.slots.iter().enumerate().take(count) {
            let Some(record) = slot.record.clone() else {
                continue;
            };
            match &record.parsed {
                ParsedRecord::Erased(placeholder) => {
                    placeholder_slots.push(index);
                    let _ = placeholder;
                }
                ParsedRecord::Invalid(_) => {}
                ParsedRecord::Normal(envelope) => {
                    if let Some(labels) = &envelope.labels {
                        if labels.sensitivity.as_deref() == Some("local-only") {
                            local_only = true;
                        }
                    }
                    if let Some(idempotency_key) = &envelope.actor.idempotency_key {
                        idempotency
                            .entry((
                                envelope.origin.project.clone(),
                                envelope.origin.instance.clone(),
                                idempotency_key.clone(),
                            ))
                            .or_default()
                            .push(index);
                    }
                    // §10.3 with S2/F48 read symmetrically: an erasure record
                    // that fails the structural group of §14.1 (envelope,
                    // `sigs` presence and format, body schema) is an invalid
                    // record, not "its erasure record".
                    if record.kind() == "weave.erasure" && structural_error(&record).is_none() {
                        erasure_slots.push(index);
                    }
                }
            }
        }
        if local_only {
            outcome.container_errors.push(e::LABEL_LOCAL_ONLY_EXPORTED);
        }
        for indices in idempotency.values() {
            if indices.len() > 1 {
                outcome.container_notices.push(n::IDEMPOTENCY_DUPLICATE);
                break;
            }
        }
        // Erasure cross-checks, evaluated from both directions.
        for &erasure_slot in &erasure_slots {
            let Some(KindBody::Erasure(body)) = self.slots[erasure_slot].body.clone() else {
                continue;
            };
            let erased_ref = body.erased.clone();
            let lookup = identity_key(&erased_ref.origin, &erased_ref.id);
            let candidates = self.by_origin_id.get(&lookup).cloned().unwrap_or_default();
            let mut matching_placeholder: Option<usize> = None;
            for candidate in candidates {
                if candidate >= count {
                    continue;
                }
                let Some(record) = self.slots[candidate].record.clone() else {
                    continue;
                };
                if let ParsedRecord::Erased(placeholder) = &record.parsed {
                    if matching_placeholder.is_none() {
                        matching_placeholder = Some(candidate);
                    }
                    let _ = placeholder;
                }
            }
            // §10.3 (S2-FIX3/F80/F82): rule 1 is evaluated for every erasure
            // record that is valid and for every erasure record that a
            // placeholder's `attestation` names, whatever its own verdict; an
            // erasure record that is neither is judged by its own verdict only.
            // A valid erasure record whose erased identity has no placeholder
            // that passes §4.5 (none, or only a malformed one) has a missing
            // placeholder.
            let named = {
                let Some(erasure_record) = self.slots[erasure_slot].record.as_ref() else {
                    continue;
                };
                let erasure_digest = erasure_record.digest();
                let erasure_identity = erasure_record
                    .envelope()
                    .map(|envelope| identity_key(&envelope.origin, &envelope.id));
                placeholder_slots.iter().any(|&slot| {
                    self.slots[slot]
                        .record
                        .as_ref()
                        .and_then(RecordFile::erased)
                        .is_some_and(|placeholder| {
                            placeholder.attestation.digest == erasure_digest
                                && Some(identity_key(
                                    &placeholder.attestation.origin,
                                    &placeholder.attestation.id,
                                )) == erasure_identity
                        })
                })
            };
            if !named && self.evaluate(erasure_slot).verdict != Verdict::Valid {
                continue;
            }
            let Some(placeholder_slot) = matching_placeholder else {
                outcome.container_errors.push(e::ERASE_DIGEST_MISMATCH);
                continue;
            };
            let placeholder = self.slots[placeholder_slot]
                .record
                .as_ref()
                .and_then(RecordFile::erased)
                .cloned();
            let Some(placeholder) = placeholder else {
                continue;
            };
            if placeholder.digest != erased_ref.digest {
                outcome.container_errors.push(e::ERASE_DIGEST_MISMATCH);
            }
            // Rule 2: the placeholder's attestation must resolve to this record.
            // Cross-checks use identity+digest matching, not the target's own
            // verdict: an erasure record can be invalid for its own reasons
            // (E_ERASE_ACTOR) while still being the attested record.
            let Some(erasure_record) = self.slots[erasure_slot].record.clone() else {
                continue;
            };
            let erasure_digest = erasure_record.digest();
            if placeholder.attestation.digest != erasure_digest {
                outcome.container_errors.push(e::ERASE_ATTESTATION);
            }
        }
        for &placeholder_slot in &placeholder_slots {
            let Some(placeholder) = self.slots[placeholder_slot]
                .record
                .as_ref()
                .and_then(RecordFile::erased)
                .cloned()
            else {
                continue;
            };
            // Rule 1 + 3: a live record with the same identity and the original
            // digest contradicts the placeholder; two placeholders for the same
            // target are also a contradiction.
            let lookup = identity_key(&placeholder.origin, &placeholder.id);
            let candidates = self.by_origin_id.get(&lookup).cloned().unwrap_or_default();
            let mut placeholder_count = 0usize;
            for candidate in candidates {
                if candidate >= count {
                    continue;
                }
                let Some(record) = self.slots[candidate].record.clone() else {
                    continue;
                };
                match &record.parsed {
                    ParsedRecord::Erased(_) => placeholder_count += 1,
                    ParsedRecord::Normal(_) => {
                        if record.digest() == placeholder.digest {
                            outcome.container_errors.push(e::ERASE_CONTRADICTION);
                        }
                    }
                    ParsedRecord::Invalid(_) => {}
                }
            }
            if placeholder_count > 1 {
                outcome.container_errors.push(e::ERASE_CONTRADICTION);
            }
            // Rule 2 from the placeholder side: the attestation reference must
            // resolve to an erasure record (§10.3). The digest agreement between
            // the erasure record's `erased` reference and the placeholder's
            // original digest is rule 1, reported from the erasure-record side as
            // E_ERASE_DIGEST_MISMATCH.
            let mut resolved_ok = false;
            if let Some(target) = self.identity_match(&placeholder.attestation) {
                if self.slots[target].kind() == Some("weave.erasure")
                    && erasure_slots.contains(&target)
                {
                    resolved_ok = true;
                }
            }
            if !resolved_ok {
                outcome.container_errors.push(e::ERASE_ATTESTATION);
            }
        }
        outcome.container_errors.sort_unstable();
        outcome.container_errors.dedup();
        outcome.container_notices.sort_unstable();
        outcome.container_notices.dedup();
        // §14.7 test-only hook: skipped checks are treated as passed.
        outcome
            .container_errors
            .retain(|code| !self.options.skipped(code));
        outcome
    }
}

impl World {
    /// Validates a grant record's own delegation chain at `at`: used by the
    /// record pipeline's kind-semantics step for `weave.grant` records.
    pub(crate) fn check_grant_record_chain(
        &mut self,
        index: usize,
        at: Timestamp,
    ) -> Result<(), Code> {
        let Some(KindBody::Grant(body)) = self.slots[index].body.clone() else {
            return Err(e::GRANT_SCHEMA);
        };
        if body.action != GrantActionKind::Grant {
            return Ok(());
        }
        let Some(record) = self.slots[index].record.clone() else {
            return Err(e::GRANT_UNRESOLVED);
        };
        let Some(actor) = record.envelope().map(|envelope| envelope.actor.clone()) else {
            return Err(e::GRANT_UNRESOLVED);
        };
        match actor.actor_type.as_str() {
            // §5.5.2 step 6 (S9): a root grant record is not judged against
            // its own window or revocation at its own `recorded_at`.
            "human" | "organization" => Ok(()),
            "agent" => {
                let too_deep =
                    self.grant_chain_check(index, 0, crate::limits::MAX_GRANT_CHAIN + 1)?;
                // Only the ancestors are judged at the grant's own
                // `recorded_at` (S9); the chain starts at the parent.
                let parent = actor
                    .grant
                    .as_ref()
                    .and_then(|reference| self.resolve(reference).target_slot)
                    .ok_or(e::GRANT_UNRESOLVED)?;
                self.grant_chain_validity(parent, at)?;
                // §5.5.2 step 7 after step 6 (F68).
                if too_deep {
                    return Err(e::GRANT_UNRESOLVED);
                }
                Ok(())
            }
            _ => Err(e::GRANT_UNRESOLVED),
        }
    }

    /// The revoker keys authorised for a grant by §5.5.4: the explicit
    /// `grant.revocation` list when present, otherwise the granter's key and its
    /// explicit rotation successors (depth at most 8).
    pub(crate) fn authorised_revoker_keys(&mut self, grant_slot: usize) -> Vec<String> {
        let Some(KindBody::Grant(body)) = self.slots[grant_slot].body.clone() else {
            return Vec::new();
        };
        let Some(spec) = body.grant.clone() else {
            return Vec::new();
        };
        if let Some(revokers) = spec.revocation {
            return revokers;
        }
        let Some(record) = self.slots[grant_slot].record.clone() else {
            return Vec::new();
        };
        let Some(granter) = record.envelope().map(|envelope| envelope.actor.key.clone()) else {
            return Vec::new();
        };
        let mut authorised = vec![granter.clone()];
        // Explicit rotation successors through valid rotation records only, at
        // most MAX_GRANT_CHAIN rotation steps (§5.5.4, S10).
        let rotations: Vec<(usize, String, String)> = self
            .slots
            .iter()
            .enumerate()
            .filter_map(|(index, slot)| match slot.body.as_ref() {
                Some(KindBody::KeyRotated(rotated)) => {
                    Some((index, rotated.old_key.clone(), rotated.new_key.clone()))
                }
                _ => None,
            })
            .collect();
        let mut edges: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (index, old_key, new_key) in rotations {
            if self.slot_is_valid(index) {
                edges.entry(old_key).or_default().push(new_key);
            }
        }
        let mut frontier = vec![granter];
        let mut seen: BTreeSet<String> = authorised.iter().cloned().collect();
        for _ in 0..crate::limits::MAX_GRANT_CHAIN {
            let mut next = Vec::new();
            for key in frontier {
                if let Some(successors) = edges.get(&key) {
                    for successor in successors {
                        if seen.insert(successor.clone()) {
                            authorised.push(successor.clone());
                            next.push(successor.clone());
                        }
                    }
                }
            }
            frontier = next;
            if frontier.is_empty() {
                break;
            }
        }
        authorised
    }
}
