// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Verification context: key state, trust, reference resolution, grants and
//! the §5.3 fixed point that decides them.
//!
//! The verification context is the set of records against which a target is
//! verified: the target's records plus records supplied externally by the
//! local keyset (§0.2). Whether a record is valid depends on other records of
//! the context (key material, trust, governing windows, revocations, grants,
//! references), and those depend on it in turn, so the outcome is decided by
//! a defined computation that is the same step by step as the Python
//! reference verifier's (`verifier.py`):
//!
//! - **a pass** judges every record once against a [`Ctx`] built from the
//!   outcome of the pass before only ([`Ctx::build`], Python
//!   `Context.rebuild`); the governing windows and the negative reads are held
//!   fixed for the whole computation;
//! - **a computation** (`World::least_fixed_point`) starts from no outcome
//!   and repeats passes until the state a pass reads repeats; every pass only
//!   adds positive facts (asserted, in release builds too);
//! - **a world** of the §9.5 ladder (`World::settle_world`, S5-FIX3/W,
//!   S5-FIX3/N) alternates a strict and a lenient computation over a certain
//!   set L and a possible set U of the declarations taking part, and a certain
//!   set Lv and a possible set Uv of the records the negative reads find valid,
//!   until the four sets repeat; its outcome is the last strict computation;
//! - **the ladder** (`World::ladder`, S5/X2) decides the key revocations one
//!   at a time in `(recorded_at, record digest)` order, each in the world of
//!   the valid revocations before it.
//!
//! No step depends on an iteration bound, on hash or work-queue order, or on
//! a choice that is tried and undone. With `HYPHAWEAVE_PROBE` set, every world,
//! round and computation prints one `HWPROBE` line on standard error, in the
//! Python verifier's format, so the two verifiers can be compared pass by pass.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::digest;
use crate::ed25519;
use crate::envelope::{self, ParsedRecord, RecordFile, RefObject, SigEntry};
use crate::error_codes::{e, n, Code};
use crate::json::utf16_cmp;
use crate::kinds::{self, KindBody};
use crate::options::{UsageError, VerifyOptions};
use crate::report::{RecordReport, Verdict};
use crate::time::Timestamp;
use crate::timestamp::{ChainEvidence, Rescue};

/// Outcome of the manifest signature obligation (§11.3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ManifestSigOutcome {
    /// The container-level code of step (5), when there is one.
    pub code: Option<Code>,
    /// True when the code stops the container pipeline before the records:
    /// a failing equation, or a §9.4 outcome of a verified entry other than an
    /// undecided window (Python `verify_container`, step 5).
    pub stop: bool,
    /// The manifest signature used context key material (§14.9 TOFU predicate).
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
    /// Schema facts of a `weave.key.declared` record that passes the §14.1
    /// structural group (§5.3, V5): the declarations a governing class is
    /// taken from and the only ones that can supply material.
    pub decl_schema: Option<kinds::KeyDeclaredBody>,
    /// Record source.
    pub source: SlotSource,
    /// The container path of a container record file (`records/...`); it
    /// orders the records of the context as the Python verifier lists them.
    pub path: Option<String>,
}

impl Slot {
    fn new(record: Option<RecordFile>, parse_error: Option<Code>, source: SlotSource) -> Self {
        Self {
            record,
            parse_error,
            digest: None,
            body: None,
            body_error: None,
            decl_schema: None,
            source,
            path: None,
        }
    }

    /// Kind name, when known.
    pub(crate) fn kind(&self) -> Option<&str> {
        self.record.as_ref().map(RecordFile::kind)
    }

    /// True for a keyset record.
    pub(crate) fn is_keyset(&self) -> bool {
        self.source == SlotSource::Keyset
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

/// Full record identity: `(origin.project, origin.instance, id)` (§4.1, §6.3,
/// §10.3: "the same `origin` and `id`").
pub(crate) type IdentityKey = (String, String, String);

fn identity_key(origin: &envelope::Origin, id: &str) -> IdentityKey {
    (
        origin.project.clone(),
        origin.instance.clone(),
        id.to_owned(),
    )
}

// ---------------------------------------------------------------------------
// Key-lifecycle facts (Python `keys.KeyDeclaration` and friends)
// ---------------------------------------------------------------------------

/// The facts of a declaration that passes its checks (Python `KeyDeclaration`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KeyDecl {
    /// Declared key id.
    pub key_id: String,
    /// Declared class.
    pub key_type: String,
    /// Raw public key.
    pub public_key: [u8; 32],
    /// Claimed `recorded_at` (declaration-resolution order).
    pub recorded_at: Timestamp,
    /// Record digest (declaration-resolution order).
    pub digest: String,
    /// True for a keyset declaration (it governs class and window, S1).
    pub keyset: bool,
}

/// The facts of a rotation that passes its checks (Python `KeyRotation`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KeyRot {
    /// Predecessor key id.
    pub old_key: String,
    /// Successor key id.
    pub new_key: String,
    /// Explicit predecessor material, when listed.
    pub old_public_key: Option<[u8; 32]>,
    /// Explicit successor material.
    pub new_public_key: [u8; 32],
}

/// A valid key revocation (Python `KeyRevocation`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KeyRev {
    /// Revoked key id.
    pub key_id: String,
    /// `key-compromise` (else `retired`/`other`).
    pub compromise: bool,
    /// `effective_at`.
    pub effective_at: Timestamp,
    /// Record digest.
    pub digest: String,
}

/// A valid grant revocation (Python `GrantRevocationRecord`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GrantRev {
    /// Record digest of the revocation.
    pub digest: String,
    /// `effective_at`.
    pub effective_at: Timestamp,
    /// Digest of the revoked grant.
    pub target_digest: String,
}

/// A valid consent revocation (Python `ConsentRevocation`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ConsentRev {
    /// Record digest of the revocation.
    pub digest: String,
    /// Digest of the withdrawn consent.
    pub target_digest: String,
    /// `effective_at`.
    pub effective_at: Timestamp,
}

/// A validity window: `None` for no window (a window with neither bound is
/// the same value, §5.3 step 1).
pub(crate) type Window = Option<(Option<Timestamp>, Option<Timestamp>)>;

/// The window check that applies to a key id (Python `KeyState.windows`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum KeyWindow {
    /// The keyset declaration's window (S1; S5-FIX1/K).
    Fixed(Option<Timestamp>, Option<Timestamp>),
    /// S5-FIX3/W: the windows a key id taking part in §5.3 may take, checked
    /// strictly (inside every one) or leniently (inside one).
    Set {
        /// The windows, `None` for no window.
        windows: Vec<Window>,
        /// Strict computation.
        strict: bool,
    },
}

fn inside_window(window: Window, at: Timestamp) -> bool {
    match window {
        None => true,
        Some((from, until)) => {
            !(from.is_some_and(|from| at < from) || until.is_some_and(|until| at > until))
        }
    }
}

/// How a negative read finds a record (S5-FIX3/N).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReadStatus {
    /// In the certain set Lv.
    Certain,
    /// In the possible set Uv only (strict computations).
    Possible,
}

/// S5-FIX3/N (§5.3 step 5): the record validity a computation's negative
/// reads see, held fixed for the whole computation (Python `NegativeReads`).
/// S5-FIX4: a check that passes only when another record is valid reads that
/// record in the computation itself; a strict computation that does not find
/// it valid reads the negation here (certain only outside Uv,
/// [`NegativeReads::possibly_valid`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct NegativeReads {
    /// Strict computation (reads Uv; one only in Uv is undecided).
    pub strict: bool,
    /// Digests of the certain set Lv.
    pub certain: BTreeSet<String>,
    /// Digests of the possible set Uv.
    pub possible: BTreeSet<String>,
    /// The consent revocations these reads apply.
    pub consent: Vec<ConsentRev>,
    /// The grant revocations these reads apply.
    pub grant: Vec<GrantRev>,
    /// S5-FIX4: the `(old_key, new_key)` pairs of the rotations that supply
    /// their facts in the possible outcome (strict computations).
    pub rotations: Vec<(String, String)>,
}

impl NegativeReads {
    fn status(&self, digest: &str) -> Option<ReadStatus> {
        if self.certain.contains(digest) {
            return Some(ReadStatus::Certain);
        }
        if self.strict && self.possible.contains(digest) {
            return Some(ReadStatus::Possible);
        }
        None
    }

    /// S5-FIX4: a strict computation's record it does not find valid is in
    /// Uv (undecided) (Python `NegativeReads.possibly_valid`).
    pub(crate) fn possibly_valid(&self, digest: &str) -> bool {
        self.strict && self.possible.contains(digest)
    }
}

/// Explicit `old_key -> new_key` successors of `key` through `pairs`, at most
/// `MAX_GRANT_CHAIN` steps, cycles cut off (Python `keys.successors`).
fn successors<'p>(
    pairs: impl Iterator<Item = (&'p str, &'p str)> + Clone,
    key: &str,
) -> BTreeSet<String> {
    let mut result: BTreeSet<String> = BTreeSet::new();
    let mut frontier = vec![key.to_owned()];
    for _ in 0..crate::limits::MAX_GRANT_CHAIN {
        let mut next: Vec<String> = Vec::new();
        for current in &frontier {
            for (old_key, new_key) in pairs.clone() {
                if old_key != current {
                    continue;
                }
                if result.contains(new_key) || new_key == key {
                    continue;
                }
                result.insert(new_key.to_owned());
                next.push(new_key.to_owned());
            }
        }
        if next.is_empty() {
            break;
        }
        frontier = next;
    }
    result
}

/// One record's outcome in a pass (Python `RecordView`).
#[derive(Clone, Debug, Default)]
pub(crate) struct Outcome {
    /// The record's report; `None` while it is not judged in the computation.
    pub report: Option<RecordReport>,
    /// The envelope passed (Python `view.envelope` is set).
    pub envelope: bool,
    /// The placeholder passed §4.5 (Python `view.placeholder` is set).
    pub placeholder: bool,
    /// Declaration facts (set when its kind checks pass).
    pub key_declaration: Option<KeyDecl>,
    /// Rotation facts.
    pub key_rotation: Option<KeyRot>,
    /// Revocation facts.
    pub key_revocation: Option<KeyRev>,
    /// Grant-revocation facts.
    pub grant_revocation: Option<GrantRev>,
    /// Consent-revocation facts.
    pub consent_revocation: Option<ConsentRev>,
    /// S2/F38: a declaration that fails only through the §9.4 effects on its
    /// subject key's own signature still supplies its facts (§5.3).
    pub admitted_declaration: Option<KeyDecl>,
    /// The same for a rotation.
    pub admitted_rotation: Option<KeyRot>,
    /// S2-FIX3/F72: an `ed25519` signature other than the subject key's did
    /// not pass.
    pub nonsubject_failed: bool,
    /// S5-FIX3/W: the signatures were checked and every `ed25519` signature
    /// other than the subject key's passed.
    pub nonsubject_passed: bool,
}

impl Outcome {
    /// The verdict, `None` while not judged.
    pub(crate) fn verdict(&self) -> Option<Verdict> {
        self.report.as_ref().map(|report| report.verdict)
    }

    pub(crate) fn is_valid(&self) -> bool {
        self.verdict() == Some(Verdict::Valid)
    }

    /// §5.3: a declaration that passes every check but its subject key's
    /// §9.4 effects (Python `_semantically_valid_declaration`).
    fn semantically_valid_declaration(&self) -> bool {
        (self.is_valid() && self.key_declaration.is_some()) || self.admitted_declaration.is_some()
    }

    /// §5.3, §9.2 rule 5: a rotation that supplies its explicit material.
    fn rotation_material(&self) -> bool {
        (self.is_valid() && self.key_rotation.is_some()) || self.admitted_rotation.is_some()
    }
}

/// One reference target as resolution sees it (Python `refs.TargetView`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TargetView {
    /// Slot of the target.
    pub slot: usize,
    /// Kind: `weave.erased` for a placeholder, the envelope kind, else the
    /// raw `kind` member when it is a kind name.
    pub kind: Option<String>,
    /// Verdict in the outcome read; `None` reads as `unverifiable`.
    pub verdict: Option<Verdict>,
    /// The record's own digest.
    pub digest: Option<String>,
    /// A placeholder that passed §4.5 in the outcome read.
    pub placeholder: bool,
}

impl TargetView {
    /// The verdict as resolution reads it (`unverifiable` while not judged).
    pub(crate) fn verdict_or_unverifiable(&self) -> Verdict {
        self.verdict.unwrap_or(Verdict::Unverifiable)
    }
}

/// One reference-resolution result (§6.3, Python `refs.Resolution`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Resolution {
    /// One of the §6.3 states.
    pub state: &'static str,
    /// The matched target, when one matched.
    pub target: Option<TargetView>,
}

pub(crate) const FOUND: &str = "found";
pub(crate) const MISSING: &str = "missing";
pub(crate) const ERASED: &str = "erased";
pub(crate) const UNVERIFIABLE: &str = "unverifiable";

// ---------------------------------------------------------------------------
// The context of one pass (Python `Context`)
// ---------------------------------------------------------------------------

/// The context a pass judges records against, built from the outcome of the
/// pass before ([`Ctx::build`], Python `Context.rebuild`).
#[derive(Clone, Debug)]
pub(crate) struct Ctx {
    /// The outcome read (every slot; only members are registered).
    pub snapshot: Vec<Outcome>,
    /// Valid or admitted declarations by key id (keyset first, then the
    /// declaration-resolution order).
    pub declarations: BTreeMap<String, KeyDecl>,
    /// Valid or admitted rotations, in registration order.
    pub rotations: Vec<KeyRot>,
    /// Key revocations by key id: the ladder world's, or (outside the ladder)
    /// those of the valid revocation records.
    pub revocations: BTreeMap<String, Vec<KeyRev>>,
    /// S6/X2 (§5.3, §9.5, the three-valued ladder): the key revocations the
    /// ladder leaves possibly valid, by key id (Python
    /// `KeyState.possible_revocations`). They take no certain effect: a
    /// signature that passes the certain revocations but not these as well
    /// is undecided ([`Ctx::check_effects`]). Strict computations, the
    /// reporting context and a record target's context hold them.
    pub possible_revocations: BTreeMap<String, Vec<KeyRev>>,
    /// The window check of each key id that has one.
    pub windows: BTreeMap<String, KeyWindow>,
    /// The fixed negative reads (`None` outside a ladder world).
    pub negative: Option<NegativeReads>,
    /// Grant revocations.
    pub grant_revocations: Vec<GrantRev>,
    /// Consent revocations by the digest of the withdrawn consent.
    pub consent_revocations: BTreeMap<String, Vec<ConsentRev>>,
    /// Declared material by key id: public key and the declaration's class.
    pub declared_material: BTreeMap<String, ([u8; 32], String)>,
    /// Whether each declared material came from the keyset.
    pub declared_material_keyset: BTreeMap<String, bool>,
    /// Human/organization keys trusted through a valid or admitted declaration.
    pub trusted: BTreeSet<String>,
    /// Which declarations (keyset side, digest) put a key in `trusted`.
    pub trust_sources: BTreeMap<String, BTreeSet<(bool, String)>>,
    /// Whether a key's governing material came from the keyset (S8.10).
    pub material_keyset: BTreeMap<String, bool>,
}

fn record_source(sources: &mut BTreeMap<String, bool>, key: &str, keyset: bool) {
    match sources.get(key) {
        None => {
            sources.insert(key.to_owned(), keyset);
        }
        Some(false) if keyset => {
            sources.insert(key.to_owned(), true);
        }
        Some(_) => {}
    }
}

impl Ctx {
    fn empty(snapshot: &[Outcome], negative: Option<&NegativeReads>) -> Self {
        Self {
            snapshot: snapshot.to_vec(),
            declarations: BTreeMap::new(),
            rotations: Vec::new(),
            revocations: BTreeMap::new(),
            possible_revocations: BTreeMap::new(),
            windows: BTreeMap::new(),
            negative: negative.cloned(),
            grant_revocations: Vec::new(),
            consent_revocations: BTreeMap::new(),
            declared_material: BTreeMap::new(),
            declared_material_keyset: BTreeMap::new(),
            trusted: BTreeSet::new(),
            trust_sources: BTreeMap::new(),
            material_keyset: BTreeMap::new(),
        }
    }

    /// Python `Context.rebuild`: the key state, trust, declared material and
    /// grant/consent state of the outcome `snapshot`, with the revocations,
    /// windows and negative reads of the computation (`None` revocations and
    /// reads: outside the ladder, read from the valid records).
    pub(crate) fn build(
        world: &World,
        snapshot: &[Outcome],
        revocations: Option<&[KeyRev]>,
        window_sets: &BTreeMap<String, KeyWindow>,
        negative: Option<&NegativeReads>,
    ) -> Self {
        let mut ctx = Self::empty(snapshot, negative);
        for revocation in revocations.unwrap_or_default() {
            ctx.add_revocation(revocation.clone());
        }
        for (key, (from, until)) in &world.pins {
            ctx.windows
                .insert(key.clone(), KeyWindow::Fixed(*from, *until));
        }
        for (key, window) in window_sets {
            ctx.windows
                .entry(key.clone())
                .or_insert_with(|| window.clone());
        }
        for &index in &world.members {
            ctx.register_declared_material(world, index);
            let keyset = world.slots[index].is_keyset();
            let digest_string = world.slots[index].digest.clone().unwrap_or_default();
            let outcome = &snapshot[index];
            if !outcome.is_valid() {
                if let Some(declaration) = outcome.admitted_declaration.clone() {
                    ctx.add_declaration_facts(declaration, keyset, &digest_string);
                }
                if let Some(rotation) = outcome.admitted_rotation.clone() {
                    ctx.add_rotation_facts(rotation, keyset);
                }
                continue;
            }
            if let Some(revocation) = &outcome.key_revocation {
                if revocations.is_none() {
                    ctx.add_revocation(revocation.clone());
                }
            }
            if negative.is_none() {
                if let Some(revocation) = &outcome.grant_revocation {
                    ctx.grant_revocations.push(revocation.clone());
                }
                if let Some(revocation) = &outcome.consent_revocation {
                    ctx.consent_revocations
                        .entry(revocation.target_digest.clone())
                        .or_default()
                        .push(revocation.clone());
                }
            }
            if let Some(declaration) = outcome.key_declaration.clone() {
                ctx.add_declaration_facts(declaration, keyset, &digest_string);
            }
            if let Some(rotation) = outcome.key_rotation.clone() {
                ctx.add_rotation_facts(rotation, keyset);
            }
        }
        if let Some(negative) = negative {
            // S5-FIX3/N: the consent and grant revocations of the fixed reads,
            // never the ones the outcome read finds valid.
            for revocation in &negative.consent {
                ctx.consent_revocations
                    .entry(revocation.target_digest.clone())
                    .or_default()
                    .push(revocation.clone());
            }
            ctx.grant_revocations.extend(negative.grant.iter().cloned());
        }
        ctx
    }

    /// S6/X2: hold the revocations the ladder leaves possibly valid (Python
    /// `KeyState.add_possible_revocation`).
    pub(crate) fn add_possible_revocations(&mut self, revocations: &[KeyRev]) {
        for revocation in revocations {
            self.possible_revocations
                .entry(revocation.key_id.clone())
                .or_default()
                .push(revocation.clone());
        }
    }

    /// The possibly valid revocations held, in the order they were added.
    pub(crate) fn possible_revocation_list(&self) -> Vec<KeyRev> {
        let mut list: Vec<KeyRev> = self
            .possible_revocations
            .values()
            .flatten()
            .cloned()
            .collect();
        list.sort_by(|left, right| left.digest.cmp(&right.digest));
        list
    }

    fn add_revocation(&mut self, revocation: KeyRev) {
        self.revocations
            .entry(revocation.key_id.clone())
            .or_default()
            .push(revocation);
    }

    /// Python `KeyState.add_declaration` (keyset first, then the earliest
    /// `(recorded_at, digest)`) plus the trust bookkeeping of
    /// `Context.rebuild`.
    fn add_declaration_facts(&mut self, declaration: KeyDecl, keyset: bool, digest: &str) {
        record_source(&mut self.material_keyset, &declaration.key_id, keyset);
        if matches!(declaration.key_type.as_str(), "human" | "organization") {
            self.trusted.insert(declaration.key_id.clone());
            self.trust_sources
                .entry(declaration.key_id.clone())
                .or_default()
                .insert((keyset, digest.to_owned()));
        }
        let replace = match self.declarations.get(&declaration.key_id) {
            None => true,
            Some(current) => {
                if current.keyset && !declaration.keyset {
                    false
                } else if declaration.keyset && !current.keyset {
                    true
                } else {
                    order_less(
                        &(declaration.recorded_at, declaration.digest.clone()),
                        &(current.recorded_at, current.digest.clone()),
                    )
                }
            }
        };
        if replace {
            self.declarations
                .insert(declaration.key_id.clone(), declaration);
        }
    }

    fn add_rotation_facts(&mut self, rotation: KeyRot, keyset: bool) {
        record_source(&mut self.material_keyset, &rotation.new_key, keyset);
        if rotation.old_public_key.is_some() {
            record_source(&mut self.material_keyset, &rotation.old_key, keyset);
        }
        self.rotations.push(rotation);
    }

    /// Python `Context._register_declared_material`: a structurally valid
    /// declaration whose signatures other than its subject key's all passed in
    /// the outcome read supplies its material, trusted or not (S2-FIX5, F72,
    /// F73); the first such declaration in registration order wins.
    fn register_declared_material(&mut self, world: &World, index: usize) {
        let outcome = &self.snapshot[index];
        if !outcome.envelope || outcome.nonsubject_failed || !outcome.nonsubject_passed {
            return;
        }
        let slot = &world.slots[index];
        let Some(envelope) = slot.record.as_ref().and_then(RecordFile::envelope) else {
            return;
        };
        if envelope.kind != "weave.key.declared" {
            return;
        }
        let Some(key) = envelope.body.get_str("key") else {
            return;
        };
        if self.declared_material.contains_key(key) {
            return;
        }
        let Some(schema) = slot.decl_schema.as_ref() else {
            return;
        };
        let Ok(public_key) = <[u8; 32]>::try_from(schema.public_key.as_slice()) else {
            return;
        };
        if digest::derive_key_id(&public_key) != key {
            return;
        }
        self.declared_material
            .insert(key.to_owned(), (public_key, schema.key_type.clone()));
        self.declared_material_keyset
            .insert(key.to_owned(), slot.is_keyset());
    }

    /// Declared material of a key (Python `declaration_material`, and
    /// `owner_declaration`).
    pub(crate) fn declaration_material(&self, key: &str) -> Option<&([u8; 32], String)> {
        self.declared_material.get(key)
    }

    /// Python `KeyState.public_key`: a valid or admitted declaration, else
    /// the first rotation that lists the key's material explicitly.
    pub(crate) fn public_key(&self, key: &str) -> Option<[u8; 32]> {
        if let Some(declaration) = self.declarations.get(key) {
            return Some(declaration.public_key);
        }
        for rotation in &self.rotations {
            if rotation.new_key == key {
                return Some(rotation.new_public_key);
            }
            if rotation.old_key == key {
                if let Some(old) = rotation.old_public_key {
                    return Some(old);
                }
            }
        }
        None
    }

    /// Python `KeyState.is_declared`.
    pub(crate) fn is_declared(&self, key: &str) -> bool {
        self.public_key(key).is_some()
    }

    /// Python `KeyState.key_type`: the class of the key's valid or admitted
    /// governing declaration (§9.3 reads it; a rotation names no class).
    pub(crate) fn key_type(&self, key: &str) -> Option<&str> {
        self.declarations
            .get(key)
            .map(|declaration| declaration.key_type.as_str())
    }

    /// Python `trusted_by_another_record` (S2-FIX3/F72): "already trusted"
    /// never comes from the declaration being judged.
    pub(crate) fn trusted_by_another_record(&self, key: &str, digest: &str, keyset: bool) -> bool {
        self.trust_sources.get(key).is_some_and(|sources| {
            sources
                .iter()
                .any(|(side, source)| *side != keyset || source != digest)
        })
    }

    /// Python `KeyState.rotation_successors`: explicit `old_key -> new_key`
    /// successors through the rotations of the key state, at most 8 steps.
    pub(crate) fn rotation_successors(&self, key: &str) -> BTreeSet<String> {
        successors(
            self.rotations
                .iter()
                .map(|rotation| (rotation.old_key.as_str(), rotation.new_key.as_str())),
            key,
        )
    }

    /// Python `Context.possible_rotation_successors` (S5-FIX4): successors
    /// through the rotations of the possible outcome too; empty outside a
    /// strict computation of a ladder world.
    pub(crate) fn possible_rotation_successors(&self, key: &str) -> BTreeSet<String> {
        let Some(negative) = self.negative.as_ref().filter(|negative| negative.strict) else {
            return BTreeSet::new();
        };
        successors(
            self.rotations
                .iter()
                .map(|rotation| (rotation.old_key.as_str(), rotation.new_key.as_str()))
                .chain(
                    negative
                        .rotations
                        .iter()
                        .map(|(old_key, new_key)| (old_key.as_str(), new_key.as_str())),
                ),
            key,
        )
    }

    /// Python `Context.target_possibly_valid` (S5-FIX4, §5.3 step 5): a
    /// reference's target this computation does not find valid is in Uv.
    pub(crate) fn target_possibly_valid(&self, resolution: &Resolution) -> bool {
        let Some(negative) = &self.negative else {
            return false;
        };
        if resolution.state != UNVERIFIABLE {
            return false;
        }
        let Some(target) = &resolution.target else {
            return false;
        };
        !target.placeholder && negative.possibly_valid(target.digest.as_deref().unwrap_or_default())
    }

    /// Python `KeyState.check_signature_effects` (§9.4): the window check,
    /// then the revocation effects, then an undecided window (S5-FIX3/W:
    /// `E_KEY_UNKNOWN`), then (S6/X2) the possibly valid revocations: a
    /// signature that fails the revocation effects with them in force as well
    /// is undecided (`E_KEY_UNKNOWN`). `at_recorded_time` is the §11.5
    /// previous-link rule (S1-FIX5 X2).
    pub(crate) fn check_effects(
        &self,
        key: &str,
        at: Timestamp,
        evidence: &ChainEvidence,
        at_recorded_time: bool,
    ) -> Result<(), Code> {
        let mut undecided = false;
        match self.windows.get(key) {
            Some(KeyWindow::Set { windows, strict }) => {
                let inside: Vec<bool> = windows
                    .iter()
                    .map(|window| inside_window(*window, at))
                    .collect();
                if !inside.iter().any(|&flag| flag) {
                    return Err(e::KEY_EXPIRED);
                }
                undecided = *strict && !inside.iter().all(|&flag| flag);
            }
            Some(KeyWindow::Fixed(from, until)) if !inside_window(Some((*from, *until)), at) => {
                return Err(e::KEY_EXPIRED);
            }
            Some(KeyWindow::Fixed(..)) | None => {}
        }
        let revocations: &[KeyRev] = self.revocations.get(key).map_or(&[], Vec::as_slice);
        Self::revocation_effects(revocations, at, evidence, at_recorded_time)?;
        if undecided {
            return Err(e::KEY_UNKNOWN);
        }
        if let Some(possible) = self.possible_revocations.get(key) {
            // S6/X2 (§9.5): the certain effects passed; with the possibly
            // valid revocations in force as well, does the signature fail?
            let all: Vec<KeyRev> = revocations.iter().chain(possible).cloned().collect();
            if Self::revocation_effects(&all, at, evidence, at_recorded_time).is_err() {
                return Err(e::KEY_UNKNOWN);
            }
        }
        Ok(())
    }

    /// The revocation effects of [`Ctx::check_effects`] (§9.4; Python
    /// `KeyState._check_revocation_effects`).
    fn revocation_effects(
        revocations: &[KeyRev],
        at: Timestamp,
        evidence: &ChainEvidence,
        at_recorded_time: bool,
    ) -> Result<(), Code> {
        // Family 1: retired/other, never rescuable.
        if revocations
            .iter()
            .any(|revocation| !revocation.compromise && at >= revocation.effective_at)
        {
            return Err(e::KEY_REVOKED);
        }
        // Family 2: key compromise with the earliest T.
        let earliest = revocations
            .iter()
            .filter(|revocation| revocation.compromise)
            .map(|revocation| revocation.effective_at)
            .min();
        if let Some(effective_at) = earliest {
            if at_recorded_time {
                if at >= effective_at {
                    return Err(e::KEY_COMPROMISED);
                }
            } else {
                match evidence.rescue(effective_at.to_unix_millis()) {
                    Rescue::Rescued => {}
                    Rescue::Untrusted => return Err(e::TS_UNTRUSTED),
                    Rescue::Fails => return Err(e::KEY_COMPROMISED),
                }
            }
        }
        Ok(())
    }

    /// Python `Context.consent_revoked_as_of` (§8.6): `Err` is
    /// `E_DEPENDENCY_UNDECIDED` (a revocation that the fixed reads find only
    /// possibly valid applies, and none they find certainly valid does).
    pub(crate) fn consent_revoked_as_of(
        &self,
        consent_digest: &str,
        at: Timestamp,
    ) -> Result<Option<ConsentRev>, Code> {
        let hits: Vec<&ConsentRev> = self
            .consent_revocations
            .get(consent_digest)
            .map(|list| {
                list.iter()
                    .filter(|revocation| revocation.effective_at <= at)
                    .collect()
            })
            .unwrap_or_default();
        let Some(negative) = &self.negative else {
            return Ok(hits.first().map(|revocation| (*revocation).clone()));
        };
        for revocation in &hits {
            if negative.status(&revocation.digest) == Some(ReadStatus::Certain) {
                return Ok(Some((*revocation).clone()));
            }
        }
        if hits.is_empty() {
            Ok(None)
        } else {
            Err(e::DEPENDENCY_UNDECIDED)
        }
    }

    fn effective_grant_revocations(&self, digest: &str, at: Timestamp) -> Vec<&GrantRev> {
        self.grant_revocations
            .iter()
            .filter(|revocation| {
                revocation.target_digest == digest && revocation.effective_at <= at
            })
            .collect()
    }

    /// Python `GrantState.revocation_as_of`: a revocation of the grant
    /// effective at `at` that is valid (certainly valid under the fixed
    /// reads).
    pub(crate) fn grant_revoked_as_of(&self, digest: &str, at: Timestamp) -> bool {
        self.effective_grant_revocations(digest, at)
            .iter()
            .any(|revocation| match &self.negative {
                None => true,
                Some(negative) => negative.status(&revocation.digest) == Some(ReadStatus::Certain),
            })
    }

    /// Python `GrantState.revocation_undecided` (S5-FIX3/N).
    pub(crate) fn grant_revocation_undecided(&self, digest: &str, at: Timestamp) -> bool {
        let Some(negative) = &self.negative else {
            return false;
        };
        self.effective_grant_revocations(digest, at)
            .iter()
            .any(|revocation| negative.status(&revocation.digest) != Some(ReadStatus::Certain))
    }

    /// Python `Context.negative_target`: whether a reference's target is
    /// valid, as a check made only then reads it (S5-FIX3/N).
    pub(crate) fn negative_target(&self, resolution: &Resolution) -> Option<ReadStatus> {
        let Some(negative) = &self.negative else {
            return (resolution.state == FOUND).then_some(ReadStatus::Certain);
        };
        let target = resolution.target.as_ref()?;
        if target.placeholder {
            return None;
        }
        if resolution.state != FOUND && resolution.state != UNVERIFIABLE {
            return None;
        }
        negative.status(target.digest.as_deref().unwrap_or_default())
    }

    /// Python `Context.kind_claim_contradicts` (§6.4). A reference resolved
    /// to `erased` is not kind-checked (§6.3, "Exception — references
    /// resolved to `erased`").
    ///
    /// Since v1.0.1 the `ERASED` branch always answers `None` (through
    /// [`kind_claim_mismatch`]); without it the reference would reach
    /// `negative_target`, which also answers `None` for a placeholder. It is
    /// kept to mirror the Python verifier step by step, whose ablation entry
    /// `v101-erased-kind-claim-checked` (`tools/anti_verification.py`)
    /// restores the 1.0.0 reading by editing `kind_claim_mismatch` (Python
    /// `refs.kind_claim_mismatch`), which only this branch reaches for an
    /// `erased` reference.
    pub(crate) fn kind_claim_contradicts(
        &self,
        reference: &RefObject,
        resolution: &Resolution,
    ) -> Option<ReadStatus> {
        let claim = reference.kind.as_deref()?;
        if resolution.state == ERASED {
            return kind_claim_mismatch(reference, resolution).then_some(ReadStatus::Certain);
        }
        let status = self.negative_target(resolution)?;
        let target = resolution.target.as_ref()?;
        match target.kind.as_deref() {
            None => None,
            Some(kind) if kind == claim => None,
            Some(_) => Some(status),
        }
    }

    /// The target view of a registered record (Python `_target_view`).
    fn target_view(&self, world: &World, index: usize) -> TargetView {
        let outcome = &self.snapshot[index];
        let slot = &world.slots[index];
        let kind = if outcome.placeholder {
            Some("weave.erased".to_owned())
        } else if outcome.envelope {
            slot.record.as_ref().map(|record| record.kind().to_owned())
        } else {
            slot.record
                .as_ref()
                .and_then(|record| record.object.get_str("kind"))
                .filter(|kind| crate::patterns::is_kind_name(kind))
                .map(str::to_owned)
        };
        TargetView {
            slot: index,
            kind,
            verdict: outcome.verdict(),
            digest: slot.digest.clone(),
            placeholder: outcome.placeholder,
        }
    }

    /// Python `refs.resolve_reference` against the outcome read (§6.3).
    ///
    /// An erased placeholder whose `digest` member equals the reference
    /// digest makes the reference `erased` before any live copy of the record
    /// is looked at, also when the keyset carries that record live: §10.1
    /// ("References to the erased record resolve to `erased` when the
    /// placeholder's `digest` member equals the reference's digest"), §10.6
    /// and the purpose of `spec/kinds/weave.erased.md` ("instead of `missing`
    /// or `found`") state it without condition; the kind page's "instead of
    /// `found`" is the sentence that orders the two §6.3 rows (Inceptless
    /// decision 2026-12-13 #1, `docs/open-questions.md` Q34). The same order
    /// holds when the container itself also holds the live record
    /// (`E_ERASE_CONTRADICTION`). The placeholder's verdict rests on its §4.5
    /// shape alone, so once a pass has judged it the branch is taken in every
    /// later pass of the computation, whatever the live copy's validity (an
    /// `unverifiable` resolution before that only adds checks that the
    /// `erased` one then drops). A rung held fixed for the computation (a
    /// `weave.key.revoked` record, §9.5) can resolve to `found` in the first
    /// pass, before the placeholder is judged, and to `erased` afterwards; the
    /// positive reads take a fact only from a `weave.grant` or
    /// `weave.consent.granted` target and a rung's kind is always
    /// `weave.key.revoked`, so that move only drops negative reads and never
    /// loses a positive fact. Before v1.0.2 a valid live copy was tried
    /// first: such a reference was `erased` while the copy was not yet judged
    /// and `found` afterwards, and a check made only for a `found` target (a
    /// kind claim, a derivation input's labels, a consent reference) could
    /// then fail a record valid in the pass before, which stopped the computation at the
    /// assertion of `World::least_fixed_point` ("a pass lost a positive
    /// fact": no report).
    pub(crate) fn resolve(&self, world: &World, reference: &RefObject) -> Resolution {
        let simple = |state| Resolution {
            state,
            target: None,
        };
        if !digest::is_sha256_digest(&reference.digest) {
            return simple(UNVERIFIABLE);
        }
        let lookup = identity_key(&reference.origin, &reference.id);
        let candidates: Vec<TargetView> = match world.member_index.get(&lookup) {
            Some(indices) if !indices.is_empty() => indices
                .iter()
                .map(|&index| self.target_view(world, index))
                .collect(),
            _ => return simple(MISSING),
        };
        let payload = |target: &TargetView| -> Option<String> {
            world.slots[target.slot]
                .record
                .as_ref()
                .and_then(RecordFile::erased)
                .map(|placeholder| placeholder.digest.clone())
        };
        let live_exact: Vec<&TargetView> = candidates
            .iter()
            .filter(|target| {
                !target.placeholder && target.digest.as_deref() == Some(reference.digest.as_str())
            })
            .collect();
        let placeholder_exact: Vec<&TargetView> = candidates
            .iter()
            .filter(|target| {
                target.placeholder && payload(target).as_deref() == Some(reference.digest.as_str())
            })
            .collect();
        for target in &placeholder_exact {
            if target.verdict_or_unverifiable() == Verdict::Erased {
                return Resolution {
                    state: ERASED,
                    target: Some((*target).clone()),
                };
            }
        }
        for target in &live_exact {
            if target.verdict_or_unverifiable() == Verdict::Valid {
                return Resolution {
                    state: FOUND,
                    target: Some((*target).clone()),
                };
            }
        }
        if let Some(target) = live_exact.first().or(placeholder_exact.first()) {
            return Resolution {
                state: UNVERIFIABLE,
                target: Some((*target).clone()),
            };
        }
        simple(UNVERIFIABLE)
    }
}

/// Python `refs.kind_claim_mismatch`: whether a present `kind` claim
/// contradicts the resolved target's kind. Only a live target (`found`,
/// `moved`) has a kind to check against. A `weave.erased` placeholder does not
/// carry the erased record's original kind, so a claim on a reference resolved
/// to `erased` is not a contradiction (§6.3, "Exception — references resolved
/// to `erased`"; `E_REF_KIND_MISMATCH` in `spec/error-codes.md`; Q32). Before
/// v1.0.1 the claim was compared with `weave.erased`.
pub(crate) fn kind_claim_mismatch(reference: &RefObject, resolution: &Resolution) -> bool {
    let Some(claim) = reference.kind.as_deref() else {
        return false;
    };
    if resolution.state == MISSING || resolution.state == UNVERIFIABLE || resolution.state == ERASED
    {
        return false;
    }
    let Some(target) = &resolution.target else {
        return false;
    };
    target.kind.as_deref().is_some_and(|kind| kind != claim)
}

// ---------------------------------------------------------------------------
// The world
// ---------------------------------------------------------------------------

/// Key of [`World::equations`].
type EquationKey = ([u8; 32], Vec<u8>, Vec<u8>);

/// Order key of the §5.3 declaration-resolution order: claimed `recorded_at`,
/// then the §2.2 record digest.
pub(crate) type OrderKey = (Timestamp, String);

/// Order key of the §9.5 ladder (Python `_ladder_order`): a record whose
/// `recorded_at` is not a TS literal comes after every other.
type LadderOrder = (u8, Option<Timestamp>, String);

/// S6/X2: one ladder world's strict outcome and the lenient computation of
/// its last round (Python `SettledWorld`).
pub(crate) struct SettledWorld {
    /// The strict computation of the last round: the world's outcome.
    pub strict: Ctx,
    /// The lenient computation of the last round.
    pub lenient: Ctx,
}

/// The settled outcome of a target's verification context.
pub(crate) struct Settled {
    /// Every slot's outcome; the target records' reports come from here.
    pub outcomes: Vec<Outcome>,
    /// The context the records of the last ladder world were judged against
    /// (the manifest signature and the previous link read its key state).
    pub ctx: Ctx,
}

/// One target's verification context.
pub struct World {
    pub(crate) slots: Vec<Slot>,
    pub(crate) target_count: usize,
    pub(crate) options: VerifyOptions,
    pub(crate) evidence: ChainEvidence,
    /// Every slot by full record identity (container cross-checks).
    pub(crate) by_origin_id: HashMap<IdentityKey, Vec<usize>>,
    /// True when this context verifies a container target.
    pub(crate) container_context: bool,
    /// The records of the verification context, in the Python verifier's
    /// order: the keyset first, then the container record files by path. A
    /// record target is not part of its own context.
    pub(crate) members: Vec<usize>,
    /// The members by full record identity, in member order (resolution).
    pub(crate) member_index: HashMap<IdentityKey, Vec<usize>>,
    /// The record target (slot 0) of a record verification.
    pub(crate) record_target: Option<usize>,
    /// Governing class by key id (§5.3, U4), from the members' structurally
    /// valid declarations: the keyset's when it declares the key id, else the
    /// earliest in declaration-resolution order.
    pub(crate) governing: BTreeMap<String, String>,
    /// Keyset declarations' windows by key id (§5.3, S1, T4).
    pub(crate) pins: BTreeMap<String, (Option<Timestamp>, Option<Timestamp>)>,
    /// Cached Ed25519 equation outcomes by (public key, signature, message): every
    /// pass checks the same signatures again.
    pub(crate) equations: RefCell<HashMap<EquationKey, Result<(), Code>>>,
    /// The settled outcome, once computed.
    pub(crate) settled: Option<Settled>,
}

impl World {
    fn empty(target_count: usize, options: &VerifyOptions) -> Self {
        Self {
            slots: Vec::new(),
            target_count,
            options: options.clone(),
            evidence: ChainEvidence::none(),
            by_origin_id: HashMap::new(),
            container_context: false,
            members: Vec::new(),
            member_index: HashMap::new(),
            record_target: None,
            governing: BTreeMap::new(),
            pins: BTreeMap::new(),
            equations: RefCell::new(HashMap::new()),
            settled: None,
        }
    }

    /// The verification context of a record target: the target in slot 0,
    /// not part of its own context, and the keyset.
    ///
    /// # Errors
    /// A keyset file that is not a structurally valid record is a usage
    /// error (§14.1); so are two keyset declarations of one key id that
    /// disagree on class or window (T4).
    pub fn for_record_target(
        parsed: Result<RecordFile, Code>,
        options: &VerifyOptions,
    ) -> Result<Self, UsageError> {
        let mut world = Self::empty(1, options);
        world.slots.push(match parsed {
            Ok(record) => Slot::new(Some(record), None, SlotSource::Target),
            Err(code) => Slot::new(None, Some(code), SlotSource::Target),
        });
        world.record_target = Some(0);
        world.push_keyset()?;
        world.finish_setup()?;
        Ok(world)
    }

    /// The verification context of the keyset alone (the Python verifier
    /// verifies the `--keys` records by themselves before the target).
    ///
    /// # Errors
    /// Same as [`World::for_record_target`].
    pub fn for_keyset(options: &VerifyOptions) -> Result<Self, UsageError> {
        let mut world = Self::empty(0, options);
        world.push_keyset()?;
        world.finish_setup()?;
        Ok(world)
    }

    /// The verification context of a container: the manifest-listed records
    /// (reported, in manifest order, each with its file path when the file is
    /// present), further record files of `records/` that the manifest does
    /// not list (part of the context, not reported), and the keyset.
    ///
    /// # Errors
    /// Same as [`World::for_record_target`].
    pub fn for_container(
        listed: Vec<(Option<String>, Result<RecordFile, Code>)>,
        extra: Vec<(String, Result<RecordFile, Code>)>,
        options: &VerifyOptions,
    ) -> Result<Self, UsageError> {
        let mut world = Self::empty(listed.len(), options);
        for (path, result) in listed {
            let mut slot = match result {
                Ok(record) => Slot::new(Some(record), None, SlotSource::Target),
                Err(code) => Slot::new(None, Some(code), SlotSource::Target),
            };
            slot.path = path;
            world.slots.push(slot);
        }
        for (path, result) in extra {
            let mut slot = match result {
                Ok(record) => Slot::new(Some(record), None, SlotSource::Target),
                Err(code) => Slot::new(None, Some(code), SlotSource::Target),
            };
            slot.path = Some(path);
            world.slots.push(slot);
        }
        world.container_context = true;
        world.push_keyset()?;
        world.finish_setup()?;
        Ok(world)
    }

    fn push_keyset(&mut self) -> Result<(), UsageError> {
        for bytes in &self.options.keyset {
            // §14.1: a keyset file whose first failing check belongs to the
            // structural group is a usage error (exit 2); a structurally valid
            // file that fails a semantic or cryptographic rule establishes no
            // trust and is otherwise an ordinary context record.
            let record = envelope::parse_record_file(bytes).map_err(|code| {
                UsageError(format!(
                    "--keys: a keyset file is not a structurally valid record ({code})"
                ))
            })?;
            if record.erased().is_some() {
                return Err(UsageError(
                    "--keys: a keyset file is not a normal record (E_JSON_INVALID)".to_owned(),
                ));
            }
            if let Some(code) = structural_error(&record) {
                return Err(UsageError(format!(
                    "--keys: a keyset file is not a structurally valid record ({code})"
                )));
            }
            self.slots
                .push(Slot::new(Some(record), None, SlotSource::Keyset));
        }
        Ok(())
    }

    fn finish_setup(&mut self) -> Result<(), UsageError> {
        for index in 0..self.slots.len() {
            let Some(record) = self.slots[index].record.as_ref() else {
                continue;
            };
            let digest_string = record.digest();
            if let Some(origin) = record.origin() {
                self.by_origin_id
                    .entry(identity_key(origin, record.id()))
                    .or_default()
                    .push(index);
            }
            let invalid = record.invalid().is_some();
            let kind = record.kind().to_owned();
            let body = if invalid || kind == "weave.erased" {
                None
            } else {
                Some(kinds::parse_body(record))
            };
            let schema = if kind == "weave.key.declared" && structural_error(record).is_none() {
                record
                    .envelope()
                    .and_then(|envelope| kinds::parse_key_declared_schema(envelope).ok())
            } else {
                None
            };
            let slot = &mut self.slots[index];
            slot.digest = Some(digest_string);
            slot.decl_schema = schema;
            match body {
                Some(Ok(body)) => slot.body = Some(body),
                Some(Err(code)) => slot.body_error = Some(code),
                None => {}
            }
        }
        // Members: the keyset first, then the container record files by path
        // (one slot per file); a record target is not a member.
        let mut members: Vec<usize> = (0..self.slots.len())
            .filter(|&index| self.slots[index].is_keyset())
            .collect();
        if self.container_context {
            let mut files: BTreeMap<String, usize> = BTreeMap::new();
            for (index, slot) in self.slots.iter().enumerate() {
                if slot.is_keyset() {
                    continue;
                }
                if let Some(path) = &slot.path {
                    files.entry(path.clone()).or_insert(index);
                }
            }
            members.extend(files.into_values());
        }
        self.members = members;
        for &index in &self.members {
            let Some(identity) = self.slots[index]
                .record
                .as_ref()
                .and_then(resolution_identity)
            else {
                continue;
            };
            self.member_index.entry(identity).or_default().push(index);
        }
        self.compute_pins_and_classes()
    }

    /// Keyset window pins (with the T4 conflict usage error) and the
    /// governing classes of the members (Python
    /// `Context._rebuild_governing_classes`).
    fn compute_pins_and_classes(&mut self) -> Result<(), UsageError> {
        type Pin = (String, Option<Timestamp>, Option<Timestamp>);
        let mut pins: BTreeMap<String, Pin> = BTreeMap::new();
        for slot in &self.slots {
            if !slot.is_keyset() {
                continue;
            }
            let Some(body) = slot.decl_schema.as_ref() else {
                continue;
            };
            let pin = (body.key_type.clone(), body.valid_from, body.valid_until);
            match pins.get(&body.key) {
                None => {
                    pins.insert(body.key.clone(), pin);
                }
                Some(existing) if *existing != pin => {
                    return Err(UsageError(format!(
                        "--keys: two keyset declarations for {} disagree on key_type or validity window",
                        body.key
                    )));
                }
                Some(_) => {}
            }
        }
        self.pins = pins
            .into_iter()
            .map(|(key, (_, from, until))| (key, (from, until)))
            .collect();
        let mut best: BTreeMap<String, (bool, OrderKey, String)> = BTreeMap::new();
        for &index in &self.members {
            let slot = &self.slots[index];
            let Some(body) = slot.decl_schema.as_ref() else {
                continue;
            };
            let Some(order) = self.order_key(index) else {
                continue;
            };
            let keyset = slot.is_keyset();
            let replace = match best.get(&body.key) {
                None => true,
                Some((current_keyset, current, _)) => {
                    (keyset && !current_keyset)
                        || (keyset == *current_keyset && order_less(&order, current))
                }
            };
            if replace {
                best.insert(body.key.clone(), (keyset, order, body.key_type.clone()));
            }
        }
        self.governing = best
            .into_iter()
            .map(|(key, (_, _, class))| (key, class))
            .collect();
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

    /// The timestamp evidence attached to the context.
    #[must_use]
    pub fn timestamp_evidence(&self) -> &ChainEvidence {
        &self.evidence
    }

    /// The declaration-resolution order key of a slot.
    pub(crate) fn order_key(&self, index: usize) -> Option<OrderKey> {
        let record = self.slots[index].record.as_ref()?;
        let envelope = record.envelope()?;
        Some((envelope.recorded_at, self.slots[index].digest.clone()?))
    }

    /// Governing class of a key id (§5.3), independent of any verdict.
    pub(crate) fn governing_class_of(&self, key: &str) -> Option<&str> {
        self.governing.get(key).map(String::as_str)
    }

    /// [`ed25519::verify`], cached in [`World::equations`].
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

    /// Evaluates one target record by slot index (settling the context first).
    pub fn evaluate(&mut self, index: usize) -> RecordReport {
        self.settle();
        self.final_report(index)
    }

    /// Evaluates every target record, in slot order.
    pub fn evaluate_all(&mut self) -> Vec<RecordReport> {
        self.settle();
        (0..self.target_count)
            .map(|index| self.final_report(index))
            .collect()
    }

    /// The settled report of a slot: its own outcome, or for a second listing
    /// of one file the outcome of that file's record.
    fn final_report(&self, index: usize) -> RecordReport {
        let settled = self.settled.as_ref();
        if let Some(report) = settled.and_then(|settled| settled.outcomes[index].report.clone()) {
            return report;
        }
        if let Some(path) = &self.slots[index].path {
            let member = self
                .members
                .iter()
                .find(|&&member| self.slots[member].path.as_ref() == Some(path));
            if let Some(report) = member.and_then(|&member| {
                settled.and_then(|settled| settled.outcomes[member].report.clone())
            }) {
                return report;
            }
        }
        let mut report = self.empty_report(index);
        if self.slots[index].record.is_none() {
            let code = self.slots[index].parse_error.unwrap_or(e::JSON_INVALID);
            report.errors = vec![code];
            report.verdict = crate::record::effect(code);
        }
        report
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
}

// ---------------------------------------------------------------------------
// The structural group (§14.1)
// ---------------------------------------------------------------------------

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

/// The identity a record is found under by reference resolution (§6.3,
/// Python `RecordView.subject_key`): a record whose envelope failed is still
/// present when its own `origin` and `id` are well formed (S2/F44).
fn resolution_identity(record: &RecordFile) -> Option<IdentityKey> {
    match &record.parsed {
        ParsedRecord::Normal(envelope) => Some(identity_key(&envelope.origin, &envelope.id)),
        ParsedRecord::Erased(placeholder) => {
            Some(identity_key(&placeholder.origin, &placeholder.id))
        }
        ParsedRecord::Invalid(_) => {
            let origin = envelope::parse_origin(record.object.get("origin")?).ok()?;
            let id = record.object.get_str("id")?;
            crate::patterns::is_envelope_id(id).then(|| identity_key(&origin, id))
        }
    }
}

/// `left < right` in declaration-resolution order (`recorded_at`, then the
/// record digest).
pub(crate) fn order_less(left: &OrderKey, right: &OrderKey) -> bool {
    match left.0.cmp(&right.0) {
        std::cmp::Ordering::Less => true,
        std::cmp::Ordering::Greater => false,
        std::cmp::Ordering::Equal => utf16_cmp(&left.1, &right.1) == std::cmp::Ordering::Less,
    }
}

// ---------------------------------------------------------------------------
// Probes (Python `_probe` and friends)
// ---------------------------------------------------------------------------

/// The environment variable that turns the `HWPROBE` lines on.
const PROBE_ENV: &str = "HYPHAWEAVE_PROBE";

fn probe_enabled() -> bool {
    std::env::var_os(PROBE_ENV).is_some_and(|value| !value.is_empty())
}

fn probe(line: &str) {
    if probe_enabled() {
        eprintln!("HWPROBE {line}");
    }
}

/// A record or key identity in probe lines: the first 16 characters after
/// the first `:` (Python `_short`).
fn short(text: &str) -> String {
    let rest = text.split_once(':').map_or(text, |(_, rest)| rest);
    rest.chars().take(16).collect()
}

/// The first 16 hex digits of the SHA-256 of the lines joined by `\n`
/// (Python `_lines_digest`).
fn lines_digest(lines: &[String]) -> String {
    let hash = digest::sha256(lines.join("\n").as_bytes());
    let mut text = digest::to_lower_hex(&hash);
    text.truncate(16);
    text
}

fn side(slot: &Slot) -> &'static str {
    if slot.is_keyset() {
        "keyset"
    } else {
        "context"
    }
}

/// A declaration's identity in §5.3: its side (keyset or not) and its digest.
type DeclIdentity = (bool, String);

fn identity_label(identity: &DeclIdentity) -> String {
    format!(
        "{}:{}",
        if identity.0 { "keyset" } else { "context" },
        short(&identity.1)
    )
}

/// Per key id taking part, its declarations in declaration-resolution order:
/// identity, normalised window and the window's raw label.
type TakingPart = BTreeMap<String, Vec<(DeclIdentity, Window, String)>>;

/// The windows each key id may take, with their raw labels.
type PossibleWindows = BTreeMap<String, Vec<(Window, String)>>;

/// The valid members of an outcome, their consent and grant revocations and
/// the `(old_key, new_key)` pairs of the rotations supplying their facts.
type NegativeFacts = (
    BTreeSet<String>,
    Vec<ConsentRev>,
    Vec<GrantRev>,
    Vec<(String, String)>,
);

/// §5.3 step 2 (Python `_possible_windows`): a key id may take the window of
/// each of its declarations in the possible set U, in declaration-resolution
/// order, up to and including its first declaration in the certain set L,
/// and no window when none of its declarations is in L.
fn possible_windows(
    groups: &TakingPart,
    certain: &BTreeSet<DeclIdentity>,
    possible: &BTreeSet<DeclIdentity>,
) -> PossibleWindows {
    let mut out: PossibleWindows = BTreeMap::new();
    for (key, group) in groups {
        let mut windows: Vec<(Window, String)> = Vec::new();
        let mut settled = false;
        for (identity, window, label) in group {
            if possible.contains(identity) && !windows.iter().any(|(known, _)| known == window) {
                windows.push((*window, label.clone()));
            }
            if certain.contains(identity) {
                settled = true;
                break;
            }
        }
        if !settled && !windows.iter().any(|(known, _)| known.is_none()) {
            windows.push((None, "none".to_owned()));
        }
        out.insert(key.clone(), windows);
    }
    out
}

// ---------------------------------------------------------------------------
// The §5.3 fixed point and the §9.5 ladder
// ---------------------------------------------------------------------------

impl World {
    /// The identity of a slot in §5.3 and in probe lines.
    fn decl_identity(&self, index: usize) -> DeclIdentity {
        (
            self.slots[index].is_keyset(),
            self.slots[index].digest.clone().unwrap_or_default(),
        )
    }

    /// Python `_outcome_lines`: the positive facts of an outcome (sorted) and
    /// the state a pass reads (sorted). A positive fact is a valid record
    /// (`V`), a semantically valid declaration (`D`), a rotation supplying
    /// material (`R`), a structurally valid declaration whose signatures other
    /// than its subject key's all passed (`M`) and a signature that passed
    /// (`S<index>:<key>`).
    fn outcome_lines(
        &self,
        outcomes: &[Outcome],
        attempted: &[usize],
    ) -> (Vec<String>, Vec<String>) {
        let mut positive: Vec<String> = Vec::new();
        let mut state: Vec<String> = Vec::new();
        for &index in attempted {
            let slot = &self.slots[index];
            let Some(digest_string) = slot.digest.as_deref() else {
                continue;
            };
            let identity = format!("{}:{}", side(slot), short(digest_string));
            let outcome = &outcomes[index];
            let mut facts: Vec<String> = Vec::new();
            if outcome.is_valid() {
                facts.push("V".to_owned());
            }
            if outcome.semantically_valid_declaration() {
                facts.push("D".to_owned());
            }
            if outcome.rotation_material() {
                facts.push("R".to_owned());
            }
            if outcome.nonsubject_passed && slot.decl_schema.is_some() {
                facts.push("M".to_owned());
            }
            if let Some(report) = &outcome.report {
                for (position, entry) in report.sigs.iter().enumerate() {
                    if entry.state == "valid" {
                        facts.push(format!("S{position}:{}", short(&entry.key)));
                    }
                }
            }
            for fact in &facts {
                positive.push(format!("{fact} {identity}"));
            }
            let verdict = outcome.verdict().map_or("-", Verdict::as_str);
            state.push(format!("{identity} {verdict} {}", facts.join(",")));
        }
        positive.sort();
        state.sort();
        (positive, state)
    }

    /// §5.3 step 4 (Python `_least_fixed_point`): one computation from no
    /// outcome to its least fixed point. Every pass judges every attempted
    /// record against a context built from the outcome of the pass before
    /// only, with the windows and the negative reads held fixed; it ends when
    /// the state a pass reads repeats. Returns the context of the last pass
    /// and the positive-fact digest of every pass. `possible` (S6/X2) are the
    /// key revocations the ladder leaves possibly valid; only a strict
    /// computation holds them.
    fn least_fixed_point(
        &self,
        outcomes: &mut [Outcome],
        attempted: &[usize],
        revocations: &[KeyRev],
        possible: &[KeyRev],
        window_sets: &BTreeMap<String, KeyWindow>,
        negative: &NegativeReads,
    ) -> (Ctx, Vec<String>) {
        for &index in attempted {
            outcomes[index] = Outcome::default();
        }
        let mut digests: Vec<String> = Vec::new();
        let mut previous_positive: Vec<String> = Vec::new();
        let mut previous_state: Option<Vec<String>> = None;
        loop {
            let mut ctx = Ctx::build(
                self,
                outcomes,
                Some(revocations),
                window_sets,
                Some(negative),
            );
            if negative.strict {
                ctx.add_possible_revocations(possible);
            }
            for &index in attempted {
                outcomes[index] = crate::record::attempt_record(self, &ctx, index);
            }
            let (positive, state) = self.outcome_lines(outcomes, attempted);
            // Checked in release builds too, as the reference verifier's `assert` is.
            assert!(
                {
                    let now: BTreeSet<&String> = positive.iter().collect();
                    previous_positive.iter().all(|fact| now.contains(fact))
                },
                "a pass lost a positive fact"
            );
            digests.push(lines_digest(&positive));
            if previous_state.as_ref() == Some(&state) {
                return (ctx, digests);
            }
            previous_positive = positive;
            previous_state = Some(state);
        }
    }

    /// §5.3 step 1 (Python `_taking_part`): per key id the keyset does not
    /// declare, its structurally valid context declarations in
    /// declaration-resolution order. A declaration with an inverted window
    /// takes part like any other; it can never be semantically valid, so it
    /// never changes the outcome.
    fn taking_part(&self) -> TakingPart {
        type Entry = (OrderKey, DeclIdentity, Window, String);
        let mut groups: BTreeMap<String, Vec<Entry>> = BTreeMap::new();
        for &index in &self.members {
            let slot = &self.slots[index];
            if slot.is_keyset() {
                continue;
            }
            let Some(body) = slot.decl_schema.as_ref() else {
                continue;
            };
            if self.pins.contains_key(&body.key) {
                continue;
            }
            let Some(envelope) = slot.record.as_ref().and_then(RecordFile::envelope) else {
                continue;
            };
            let order = (
                envelope.recorded_at,
                slot.digest.clone().unwrap_or_default(),
            );
            let window: Window = if body.valid_from.is_none() && body.valid_until.is_none() {
                None
            } else {
                Some((body.valid_from, body.valid_until))
            };
            let label = if window.is_none() {
                "none".to_owned()
            } else {
                format!(
                    "[{},{}]",
                    envelope.body.get_str("valid_from").unwrap_or("-"),
                    envelope.body.get_str("valid_until").unwrap_or("-")
                )
            };
            groups.entry(body.key.clone()).or_default().push((
                order,
                self.decl_identity(index),
                window,
                label,
            ));
        }
        groups
            .into_iter()
            .map(|(key, mut group)| {
                group.sort_by(|left, right| {
                    if order_less(&left.0, &right.0) {
                        std::cmp::Ordering::Less
                    } else if order_less(&right.0, &left.0) {
                        std::cmp::Ordering::Greater
                    } else {
                        left.1.cmp(&right.1)
                    }
                });
                let entries = group
                    .into_iter()
                    .map(|(_, identity, window, label)| (identity, window, label))
                    .collect();
                (key, entries)
            })
            .collect()
    }

    /// The window checks of one computation (Python `_window_sets`).
    fn window_sets(windows: &PossibleWindows, strict: bool) -> BTreeMap<String, KeyWindow> {
        windows
            .iter()
            .map(|(key, options)| {
                (
                    key.clone(),
                    KeyWindow::Set {
                        windows: options.iter().map(|(window, _)| *window).collect(),
                        strict,
                    },
                )
            })
            .collect()
    }

    /// The declarations taking part that are semantically valid in an
    /// outcome (Python `_semantic_declarations`).
    fn semantic_declarations(
        &self,
        outcomes: &[Outcome],
        attempted: &[usize],
        taking_part: &BTreeSet<DeclIdentity>,
    ) -> BTreeSet<DeclIdentity> {
        attempted
            .iter()
            .filter(|&&index| outcomes[index].semantically_valid_declaration())
            .map(|&index| self.decl_identity(index))
            .filter(|identity| taking_part.contains(identity))
            .collect()
    }

    /// The valid members of an outcome with their consent and grant
    /// revocations (Python `_negative_facts`); the ladder's revocation
    /// records are members too, valid as the ladder decided them.
    fn negative_facts(&self, outcomes: &[Outcome]) -> NegativeFacts {
        let mut valid: BTreeSet<String> = BTreeSet::new();
        let mut consent: Vec<ConsentRev> = Vec::new();
        let mut grant: Vec<GrantRev> = Vec::new();
        let mut rotations: Vec<(String, String)> = Vec::new();
        for &index in &self.members {
            let outcome = &outcomes[index];
            let rotation = if outcome.is_valid() {
                outcome.key_rotation.as_ref()
            } else {
                outcome.admitted_rotation.as_ref()
            };
            if let Some(rotation) = rotation {
                rotations.push((rotation.old_key.clone(), rotation.new_key.clone()));
            }
            let Some(digest_string) = self.slots[index].digest.as_ref() else {
                continue;
            };
            if !outcome.is_valid() {
                continue;
            }
            valid.insert(digest_string.clone());
            if let Some(revocation) = &outcome.consent_revocation {
                consent.push(revocation.clone());
            }
            if let Some(revocation) = &outcome.grant_revocation {
                grant.push(revocation.clone());
            }
        }
        (valid, consent, grant, rotations)
    }

    fn probe_round(
        world: &str,
        round: usize,
        sets: (&BTreeSet<DeclIdentity>, &BTreeSet<DeclIdentity>),
        certain_valid: &BTreeSet<String>,
        possible_valid: Option<&BTreeSet<String>>,
        windows: &PossibleWindows,
    ) {
        if !probe_enabled() {
            return;
        }
        let sorted_labels = |set: &BTreeSet<DeclIdentity>| {
            let mut labels: Vec<String> = set.iter().map(identity_label).collect();
            labels.sort();
            labels.join(",")
        };
        let valid_digest = |set: &BTreeSet<String>| {
            let mut shorts: Vec<String> = set.iter().map(|digest| short(digest)).collect();
            shorts.sort();
            lines_digest(&shorts)
        };
        let window_text: Vec<String> = windows
            .iter()
            .map(|(key, options)| {
                let mut labels: Vec<String> =
                    options.iter().map(|(_, label)| label.clone()).collect();
                labels.sort();
                format!("{}:[{}]", short(key), labels.join(","))
            })
            .collect();
        probe(&format!(
            "R world={world} round={round} L=[{}] U=[{}] Lv={} Uv={} PW={{{}}}",
            sorted_labels(sets.0),
            sorted_labels(sets.1),
            valid_digest(certain_valid),
            possible_valid.map_or_else(|| "-".to_owned(), valid_digest),
            window_text.join(",")
        ));
    }

    fn probe_computation(world: &str, round: usize, mode: &str, digests: &[String]) {
        probe(&format!(
            "F world={world} round={round} mode={mode} passes={} facts={}",
            digests.len(),
            digests.join(",")
        ));
    }

    /// One world of the §9.5 ladder (Python `_settle_world`, S5-FIX3/W,
    /// S5-FIX3/N): every member except the revocation records, judged from no
    /// outcome by the alternating fixed point. A certain set L and a possible
    /// set U of the declarations taking part give the windows each key id may
    /// take ([`possible_windows`]); a certain set Lv and a possible set Uv of
    /// the records give the negative reads. Each round computes once with
    /// every window check strict and the negative reads reading Uv (the next
    /// L and Lv) and once with every window check lenient and the negative
    /// reads reading Lv (the next U and Uv), until the four sets repeat. The
    /// outcome is the strict computation of the last round. Uv starts as the
    /// records valid in a lenient computation whose negative reads find no
    /// record valid (round 0); a record not valid there is valid in no
    /// computation.
    ///
    /// S6/X2 (the three-valued ladder): `revocations` are the certainly valid
    /// key revocations of the world (C), `possible_revocations` the possibly valid ones
    /// (P, held by the strict computations only) and `possible_rungs` their
    /// record digests, which join the possible set Uv of every round. Returns
    /// the strict computation of the last round (the world's outcome) and the
    /// lenient computation of the last round, against which [`World::ladder`]
    /// judges a revocation record a second time.
    fn settle_world(
        &self,
        outcomes: &mut [Outcome],
        rungs: &BTreeSet<usize>,
        world: &str,
        revocations: &[KeyRev],
        possible_revocations: &[KeyRev],
        possible_rungs: &BTreeSet<String>,
    ) -> SettledWorld {
        let attempted: Vec<usize> = self
            .members
            .iter()
            .copied()
            .filter(|index| !rungs.contains(index))
            .collect();
        let groups = self.taking_part();
        let taking_part: BTreeSet<DeclIdentity> = groups
            .values()
            .flatten()
            .map(|(identity, _, _)| identity.clone())
            .collect();
        if probe_enabled() {
            let mut labels: Vec<String> = taking_part.iter().map(identity_label).collect();
            labels.sort();
            probe(&format!("W world={world} D=[{}]", labels.join(",")));
        }
        let mut certain: BTreeSet<DeclIdentity> = BTreeSet::new();
        let mut possible: BTreeSet<DeclIdentity> = taking_part.clone();
        let mut certain_valid: BTreeSet<String> = BTreeSet::new();
        let mut certain_consent: Vec<ConsentRev> = Vec::new();
        let mut certain_grant: Vec<GrantRev> = Vec::new();

        // Round 0: the possible set Uv.
        let mut windows = possible_windows(&groups, &certain, &possible);
        Self::probe_round(
            world,
            0,
            (&certain, &possible),
            &certain_valid,
            None,
            &windows,
        );
        let (_, digests) = self.least_fixed_point(
            outcomes,
            &attempted,
            revocations,
            possible_revocations,
            &Self::window_sets(&windows, false),
            &NegativeReads::default(),
        );
        Self::probe_computation(world, 0, "lenient", &digests);
        let (mut possible_valid, mut possible_consent, mut possible_grant, mut possible_rotations) =
            self.negative_facts(outcomes);
        // S6/X2: a possibly valid revocation record is in Uv (it may be valid).
        possible_valid.extend(possible_rungs.iter().cloned());
        let mut lenient: Ctx;
        let mut round = 0usize;
        loop {
            round += 1;
            windows = possible_windows(&groups, &certain, &possible);
            Self::probe_round(
                world,
                round,
                (&certain, &possible),
                &certain_valid,
                Some(&possible_valid),
                &windows,
            );
            let strict_reads = NegativeReads {
                strict: true,
                certain: certain_valid.clone(),
                possible: possible_valid.clone(),
                consent: possible_consent.clone(),
                grant: possible_grant.clone(),
                rotations: possible_rotations.clone(),
            };
            let (_, digests) = self.least_fixed_point(
                outcomes,
                &attempted,
                revocations,
                possible_revocations,
                &Self::window_sets(&windows, true),
                &strict_reads,
            );
            Self::probe_computation(world, round, "strict", &digests);
            let next_certain = self.semantic_declarations(outcomes, &attempted, &taking_part);
            let (next_certain_valid, next_certain_consent, next_certain_grant, _) =
                self.negative_facts(outcomes);
            let lenient_reads = NegativeReads {
                strict: false,
                certain: certain_valid.clone(),
                possible: certain_valid.clone(),
                consent: certain_consent.clone(),
                grant: certain_grant.clone(),
                rotations: Vec::new(),
            };
            let (lenient_ctx, digests) = self.least_fixed_point(
                outcomes,
                &attempted,
                revocations,
                possible_revocations,
                &Self::window_sets(&windows, false),
                &lenient_reads,
            );
            Self::probe_computation(world, round, "lenient", &digests);
            lenient = lenient_ctx;
            let next_possible = self.semantic_declarations(outcomes, &attempted, &taking_part);
            let (
                next_possible_valid,
                next_possible_consent,
                next_possible_grant,
                next_possible_rotations,
            ) = self.negative_facts(outcomes);
            let mut next_possible_valid = next_possible_valid;
            next_possible_valid.extend(possible_rungs.iter().cloned());
            // §5.3 step 6: each round only narrows. Checked in release builds
            // too, as the reference verifier's `assert` is (review A low 1 of
            // S6: the union of the possibly valid rungs into Uv in round 0 is
            // kept only by this check, every later round adding them again).
            assert!(
                certain.is_subset(&next_certain)
                    && next_certain.is_subset(&next_possible)
                    && next_possible.is_subset(&possible),
                "windows not narrowing"
            );
            assert!(
                certain_valid.is_subset(&next_certain_valid)
                    && next_certain_valid.is_subset(&next_possible_valid)
                    && next_possible_valid.is_subset(&possible_valid),
                "negative reads not narrowing"
            );
            if next_certain == certain
                && next_possible == possible
                && next_certain_valid == certain_valid
                && next_possible_valid == possible_valid
            {
                break;
            }
            certain = next_certain;
            possible = next_possible;
            certain_valid = next_certain_valid;
            possible_valid = next_possible_valid;
            certain_consent = next_certain_consent;
            certain_grant = next_certain_grant;
            possible_consent = next_possible_consent;
            possible_grant = next_possible_grant;
            possible_rotations = next_possible_rotations;
        }
        // The outcome of the world: the strict computation of the last round.
        let final_reads = NegativeReads {
            strict: true,
            certain: certain_valid,
            possible: possible_valid,
            consent: possible_consent,
            grant: possible_grant,
            rotations: possible_rotations,
        };
        let (ctx, digests) = self.least_fixed_point(
            outcomes,
            &attempted,
            revocations,
            possible_revocations,
            &Self::window_sets(&windows, true),
            &final_reads,
        );
        Self::probe_computation(world, round, "final", &digests);
        SettledWorld {
            strict: ctx,
            lenient,
        }
    }

    /// Python `_is_key_revocation`: a record whose `kind` member is
    /// `weave.key.revoked` (a rung of the §9.5 ladder), whatever its validity.
    fn is_key_revocation(&self, index: usize) -> bool {
        self.slots[index]
            .record
            .as_ref()
            .is_some_and(|record| record.object.get_str("kind") == Some("weave.key.revoked"))
    }

    /// Python `_ladder_order`.
    fn ladder_order(&self, index: usize) -> LadderOrder {
        let slot = &self.slots[index];
        let digest_string = slot.digest.clone().unwrap_or_default();
        let recorded_at = slot
            .record
            .as_ref()
            .and_then(|record| record.object.get_str("recorded_at"))
            .and_then(Timestamp::parse);
        match recorded_at {
            Some(at) => (0, Some(at), digest_string),
            None => (1, None, digest_string),
        }
    }

    fn settle_ladder_world(
        &self,
        outcomes: &mut [Outcome],
        rungs: &BTreeSet<usize>,
        decided: &[KeyRev],
        possible: &[KeyRev],
    ) -> SettledWorld {
        let prefix: Vec<String> = decided
            .iter()
            .map(|revocation| short(&revocation.digest))
            .collect();
        let undecided: Vec<String> = possible
            .iter()
            .map(|revocation| short(&revocation.digest))
            .collect();
        let mut names = prefix.clone();
        names.extend(undecided.iter().map(|name| format!("?{name}")));
        let world = lines_digest(&names);
        let tail = if undecided.is_empty() {
            String::new()
        } else {
            format!(" P=[{}]", undecided.join(","))
        };
        probe(&format!("L world={world} C=[{}]{tail}", prefix.join(",")));
        let possible_rungs: BTreeSet<String> = possible
            .iter()
            .map(|revocation| revocation.digest.clone())
            .collect();
        self.settle_world(outcomes, rungs, &world, decided, possible, &possible_rungs)
    }

    /// S5/X1, S5/X2 (§9.4, §9.5; Python `_verify_on_ladder`): the key
    /// revocations of the context are decided one at a time in ascending
    /// `(recorded_at, record digest)` order, each judged in the world of the
    /// revocations before it. Returns the context of the last world (with
    /// `cutoff`, the world of the revocations ordered strictly before it).
    ///
    /// S6/X2 (§5.3, §9.5, the three-valued ladder): a world holds the
    /// certainly valid revocations C and the possibly valid ones P before it.
    /// A revocation record valid in the strict computation of its world joins
    /// C; one that is not, but is valid in the lenient computation of the
    /// world's last round, joins P (its own outcome stays the strict one);
    /// any other revokes nothing. A record the strict computation finds
    /// invalid is certainly not valid; one the lenient computation still finds
    /// valid would contradict that, is probed and kept out of P.
    fn ladder(&self, outcomes: &mut [Outcome], cutoff: Option<&LadderOrder>) -> Ctx {
        let mut rungs: Vec<(LadderOrder, usize)> = self
            .members
            .iter()
            .copied()
            .filter(|&index| self.is_key_revocation(index))
            .map(|index| (self.ladder_order(index), index))
            .collect();
        rungs.sort();
        let rung_set: BTreeSet<usize> = rungs.iter().map(|(_, index)| *index).collect();
        let mut decided: Vec<KeyRev> = Vec::new();
        let mut possible: Vec<KeyRev> = Vec::new();
        let mut worlds: Option<SettledWorld> = None;
        // Version 1.1 (§9.5), and `--strict-revocations` under 1.0: every
        // rung, and a revocation target, is judged in the world without
        // revocations; the world of the other records is settled once, after
        // the last rung.
        let strict_order = !self.options.revocations_ordered_by_claimed_time();
        let mut joined = false;
        for (order, rung) in &rungs {
            if cutoff.is_some_and(|cutoff| strict_order || order >= cutoff) {
                break;
            }
            let settled = match worlds.take() {
                Some(settled) => settled,
                None => self.settle_ladder_world(outcomes, &rung_set, &decided, &possible),
            };
            outcomes[*rung] = crate::record::attempt_record(self, &settled.strict, *rung);
            let outcome = &outcomes[*rung];
            if outcome.is_valid() {
                if let Some(revocation) = outcome.key_revocation.clone() {
                    decided.push(revocation);
                    if strict_order {
                        joined = true;
                        worlds = Some(settled);
                    }
                    continue;
                }
            }
            let lenient = crate::record::attempt_record(self, &settled.lenient, *rung);
            let revocation = if lenient.is_valid() {
                lenient.key_revocation
            } else {
                None
            };
            let Some(revocation) = revocation else {
                worlds = Some(settled);
                continue;
            };
            let short_digest = short(self.slots[*rung].digest.as_deref().unwrap_or_default());
            let codes: Vec<Code> = outcome
                .report
                .as_ref()
                .map(|report| report.errors.clone())
                .unwrap_or_default();
            if outcome.verdict() == Some(Verdict::Invalid) {
                probe(&format!(
                    "X strict-invalid-lenient-valid {short_digest} {}",
                    codes.join(",")
                ));
                worlds = Some(settled);
                continue;
            }
            probe(&format!(
                "X undecided-rung {short_digest} {}",
                codes.join(",")
            ));
            possible.push(revocation);
            if strict_order {
                joined = true;
                worlds = Some(settled);
            }
        }
        match worlds.filter(|_| !joined) {
            Some(settled) => settled.strict,
            None => {
                self.settle_ladder_world(outcomes, &rung_set, &decided, &possible)
                    .strict
            }
        }
    }

    /// Settles the verification context once: the ladder over the members
    /// and, for a record target, the target judged in it (Python
    /// `verify_single_record`: a revocation target in the world of the keyset
    /// revocations before it, any other target against the keyset's final
    /// outcome outside the ladder).
    pub(crate) fn settle(&mut self) {
        if self.settled.is_some() {
            return;
        }
        let mut outcomes: Vec<Outcome> = vec![Outcome::default(); self.slots.len()];
        let ctx = match self.record_target {
            None => self.ladder(&mut outcomes, None),
            Some(target) => {
                let ctx = if self.is_key_revocation(target) {
                    let cutoff = self.ladder_order(target);
                    self.ladder(&mut outcomes, Some(&cutoff))
                } else {
                    let ladder = self.ladder(&mut outcomes, None);
                    let mut ctx = Ctx::build(self, &outcomes, None, &BTreeMap::new(), None);
                    // S6/X2: the revocations the ladder leaves possibly valid
                    // are held as possible in the target's context too.
                    ctx.add_possible_revocations(&ladder.possible_revocation_list());
                    ctx
                };
                outcomes[target] = crate::record::attempt_record(self, &ctx, target);
                ctx
            }
        };
        self.settled = Some(Settled { outcomes, ctx });
    }
}

// ---------------------------------------------------------------------------
// Manifest signature (§11.3) and previous link (§11.5)
// ---------------------------------------------------------------------------

impl World {
    /// Python `_candidate_manifest_keys`: the keyset's valid or admitted
    /// declarations, then the container records' declared (structurally
    /// valid) and rotated material, a record skipped when it supplies no
    /// material (S2-FIX4/F83: a declaration whose other signature failed; a
    /// rotation that is neither valid nor admitted, or with
    /// `invalid_rotations_excluded` any rotation that is not valid). Returns
    /// the material and whether it came from the keyset.
    fn manifest_candidates(
        &self,
        outcomes: &[Outcome],
        invalid_rotations_excluded: bool,
    ) -> BTreeMap<String, ([u8; 32], bool)> {
        let mut candidates: BTreeMap<String, ([u8; 32], bool)> = BTreeMap::new();
        let mut keyset_declarations: BTreeMap<String, KeyDecl> = BTreeMap::new();
        for &index in &self.members {
            if !self.slots[index].is_keyset() {
                continue;
            }
            let outcome = &outcomes[index];
            let declaration = if outcome.is_valid() {
                outcome.key_declaration.clone()
            } else {
                outcome.admitted_declaration.clone()
            };
            if let Some(declaration) = declaration {
                let replace = keyset_declarations
                    .get(&declaration.key_id)
                    .is_none_or(|current| {
                        order_less(
                            &(declaration.recorded_at, declaration.digest.clone()),
                            &(current.recorded_at, current.digest.clone()),
                        )
                    });
                if replace {
                    keyset_declarations.insert(declaration.key_id.clone(), declaration);
                }
            }
        }
        for (key, declaration) in keyset_declarations {
            candidates.insert(key, (declaration.public_key, true));
        }
        for &index in &self.members {
            let slot = &self.slots[index];
            if slot.is_keyset() {
                continue;
            }
            let outcome = &outcomes[index];
            let Some(envelope) = slot.record.as_ref().and_then(RecordFile::envelope) else {
                continue;
            };
            let body = &envelope.body;
            match envelope.kind.as_str() {
                "weave.key.declared" => {
                    if outcome.envelope && outcome.nonsubject_failed {
                        continue;
                    }
                    let Some(schema) = slot.decl_schema.as_ref() else {
                        continue;
                    };
                    let Ok(public_key) = <[u8; 32]>::try_from(schema.public_key.as_slice()) else {
                        continue;
                    };
                    if digest::derive_key_id(&public_key) == schema.key {
                        candidates
                            .entry(schema.key.clone())
                            .or_insert((public_key, false));
                    }
                }
                "weave.key.rotated" => {
                    let invalid = outcome.envelope && !outcome.is_valid();
                    if invalid
                        && (invalid_rotations_excluded || outcome.admitted_rotation.is_none())
                    {
                        continue;
                    }
                    let decode = |member: &str| -> Option<[u8; 32]> {
                        let text = body.get_str(member)?;
                        let bytes = crate::b64::decode_exact(text, 32).ok()?;
                        <[u8; 32]>::try_from(bytes.as_slice()).ok()
                    };
                    let Some(new_public_key) = decode("new_public_key") else {
                        continue;
                    };
                    let old_listed = body
                        .get("old_public_key")
                        .is_some_and(|value| !value.is_null());
                    let old_public_key = if old_listed {
                        let Some(old) = decode("old_public_key") else {
                            continue;
                        };
                        Some(old)
                    } else {
                        None
                    };
                    if let Some(new_key) = body.get_str("new_key") {
                        if digest::derive_key_id(&new_public_key) == new_key {
                            candidates
                                .entry(new_key.to_owned())
                                .or_insert((new_public_key, false));
                        }
                    }
                    if let (Some(old), Some(old_key)) = (old_public_key, body.get_str("old_key")) {
                        if digest::derive_key_id(&old) == old_key {
                            candidates.entry(old_key.to_owned()).or_insert((old, false));
                        }
                    }
                }
                _ => {}
            }
        }
        candidates
    }

    /// Python `_judge_manifest_signatures`: `Err` for no known-algorithm
    /// entry (`E_SIG_UNVERIFIABLE`) or an entry whose equation fails
    /// (`E_MANIFEST_SIG_INVALID`); otherwise the keys of the entries that
    /// verify and whether an entry's key has no material.
    fn judge_manifest_signatures(
        &self,
        signatures: &[SigEntry],
        message: &[u8],
        candidates: &BTreeMap<String, ([u8; 32], bool)>,
    ) -> Result<(Vec<String>, bool), Code> {
        let known: Vec<&SigEntry> = signatures
            .iter()
            .filter(|entry| entry.known_algorithm)
            .collect();
        if known.is_empty() {
            return Err(e::SIG_UNVERIFIABLE);
        }
        let mut invalid = false;
        let mut unknown = false;
        let mut signers: Vec<String> = Vec::new();
        for entry in known {
            let Some((public_key, _)) = candidates.get(&entry.key) else {
                unknown = true;
                continue;
            };
            if entry.decoded_value.len() != 64
                || self
                    .verify_equation(public_key, &entry.decoded_value, message)
                    .is_err()
            {
                invalid = true;
                continue;
            }
            signers.push(entry.key.clone());
        }
        if invalid {
            return Err(e::MANIFEST_SIG_INVALID);
        }
        Ok((signers, unknown))
    }

    /// Python `_check_manifest_signer_effects`: invalid-first across the
    /// entries — an invalid §9.4 outcome, then an undecided window (`Ok(true)`,
    /// reported as `E_KEY_UNKNOWN`), then another unverifiable outcome.
    fn manifest_signer_effects(
        ctx: &Ctx,
        keys: &[String],
        created_at: Timestamp,
        evidence: &ChainEvidence,
    ) -> Result<bool, Code> {
        let mut undecided = false;
        let mut unverifiable: Option<Code> = None;
        for key in keys {
            match ctx.check_effects(key, created_at, evidence, false) {
                Ok(()) => {}
                Err(e::KEY_UNKNOWN) => undecided = true,
                Err(code) if crate::record::effect(code) == Verdict::Invalid => return Err(code),
                Err(code) => {
                    unverifiable.get_or_insert(code);
                }
            }
        }
        if undecided {
            return Ok(true);
        }
        match unverifiable {
            Some(code) => Err(code),
            None => Ok(false),
        }
    }

    /// Checks the manifest attestation signatures (§11.3), as the Python
    /// verifier does at step (5): the material of the keyset and of the
    /// container's own key-lifecycle records (trust is not required), every
    /// `ed25519` entry judged, then the §9.4 effects of the last ladder world
    /// at `created_at`. An entry whose key's window is undecided there is an
    /// entry whose key cannot be established (`E_KEY_UNKNOWN`, the record
    /// pipeline runs, S5-FIX3/W).
    pub fn check_manifest_signatures(
        &mut self,
        signatures: &[SigEntry],
        manifest_digest: &str,
        created_at: &Timestamp,
    ) -> ManifestSigOutcome {
        self.settle();
        let Some(settled) = self.settled.as_ref() else {
            return ManifestSigOutcome::default();
        };
        let message = digest::manifest_signature_message(manifest_digest);
        let candidates = self.manifest_candidates(&settled.outcomes, false);
        let mut outcome = ManifestSigOutcome::default();
        let (signers, unknown) =
            match self.judge_manifest_signatures(signatures, &message, &candidates) {
                Ok(result) => result,
                Err(code) => {
                    outcome.code = Some(code);
                    outcome.stop = code != e::SIG_UNVERIFIABLE;
                    return outcome;
                }
            };
        if unknown {
            outcome.code = Some(e::KEY_UNKNOWN);
            // §11.3 (S2-FIX2b): an invalid §9.4 outcome of a verified entry
            // replaces `E_KEY_UNKNOWN`.
            if let Err(code) =
                Self::manifest_signer_effects(&settled.ctx, &signers, *created_at, &self.evidence)
            {
                if crate::record::effect(code) == Verdict::Invalid {
                    outcome.code = Some(code);
                    outcome.stop = true;
                }
            }
            return outcome;
        }
        outcome.context_trusted = signers
            .iter()
            .any(|key| candidates.get(key).is_some_and(|(_, keyset)| !keyset));
        match Self::manifest_signer_effects(&settled.ctx, &signers, *created_at, &self.evidence) {
            Ok(false) => {}
            Ok(true) => outcome.code = Some(e::KEY_UNKNOWN),
            Err(code) => {
                outcome.code = Some(code);
                outcome.stop = true;
            }
        }
        outcome
    }

    /// Verifies a supplied `--previous` container's attestation signatures in
    /// **this** (the target's) verification context (§11.5 W1, X2, X5; Python
    /// `_read_previous_identity`): unknown algorithms ignored, at least one
    /// `ed25519` entry, every `ed25519` entry made by a §11.3 required key of
    /// the target context (a rotation that is not valid supplies no
    /// material) and verifying, then each signer trusted in the target's
    /// final key state (a valid or admitted declaration, or the old key of
    /// such a rotation to a declared key) and passing the §9.4 rules at the
    /// previous manifest's `created_at`: inside every window its key may take
    /// in the last ladder world, and `created_at >= T` breaks the link.
    ///
    /// Returns `(verified, context_trusted)`.
    pub fn check_previous_signatures(
        &mut self,
        signatures: &[SigEntry],
        manifest_digest: &str,
        created_at: Timestamp,
    ) -> (bool, bool) {
        self.settle();
        // §11.5: version 1.0 judges a compromise of the signing key at the
        // time the previous manifest claims; version 1.1 lets it always break
        // the link (no receipt of the previous container is read).
        let compromise_at_claimed_time = self.options.version_1_0();
        let Some(settled) = self.settled.as_ref() else {
            return (false, false);
        };
        let message = digest::manifest_signature_message(manifest_digest);
        let candidates = self.manifest_candidates(&settled.outcomes, true);
        let Ok((signers, unknown)) =
            self.judge_manifest_signatures(signatures, &message, &candidates)
        else {
            return (false, false);
        };
        if unknown {
            return (false, false);
        }
        let context_trusted = signers
            .iter()
            .any(|key| candidates.get(key).is_some_and(|(_, keyset)| !keyset));
        let ctx = &settled.ctx;
        let declared: BTreeSet<&String> = ctx.declarations.keys().collect();
        let rotated_old: BTreeSet<&String> = ctx
            .rotations
            .iter()
            .filter(|rotation| {
                rotation.old_public_key.is_some() && declared.contains(&rotation.new_key)
            })
            .map(|rotation| &rotation.old_key)
            .collect();
        for key in &signers {
            if !declared.contains(key) && !rotated_old.contains(key) {
                return (false, context_trusted);
            }
            if ctx
                .check_effects(
                    key,
                    created_at,
                    &ChainEvidence::none(),
                    compromise_at_claimed_time,
                )
                .is_err()
            {
                return (false, context_trusted);
            }
        }
        (true, context_trusted)
    }
}

// ---------------------------------------------------------------------------
// Container cross-record checks (§10.3, §8.5, §5.4 idempotency)
// ---------------------------------------------------------------------------

impl World {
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
                ParsedRecord::Erased(placeholder) => placeholder.digest == reference.digest,
                ParsedRecord::Normal(_) => record.digest() == reference.digest,
                ParsedRecord::Invalid(_) => false,
            };
            if matches {
                return Some(index);
            }
        }
        None
    }

    /// Runs the cross-record checks of the container order (§14.5 step 8).
    pub fn container_cross_checks(&mut self) -> CrossCheckOutcome {
        self.settle();
        let mut outcome = CrossCheckOutcome::default();
        let count = self.target_count;
        let mut local_only = false;
        let mut erasure_slots: Vec<usize> = Vec::new();
        let mut placeholder_slots: Vec<usize> = Vec::new();
        let mut idempotency: BTreeMap<(String, String, String), Vec<usize>> = BTreeMap::new();
        for (index, slot) in self.slots.iter().enumerate().take(count) {
            let Some(record) = slot.record.as_ref() else {
                continue;
            };
            match &record.parsed {
                ParsedRecord::Erased(_) => placeholder_slots.push(index),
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
                    if record.kind() == "weave.erasure" && structural_error(record).is_none() {
                        erasure_slots.push(index);
                    }
                }
            }
        }
        if local_only {
            outcome.container_errors.push(e::LABEL_LOCAL_ONLY_EXPORTED);
        }
        if idempotency.values().any(|indices| indices.len() > 1) {
            outcome.container_notices.push(n::IDEMPOTENCY_DUPLICATE);
        }
        // Erasure cross-checks, evaluated from both directions.
        for &erasure_slot in &erasure_slots {
            let Some(KindBody::Erasure(body)) = self.slots[erasure_slot].body.clone() else {
                continue;
            };
            let erased_ref = body.erased.clone();
            let lookup = identity_key(&erased_ref.origin, &erased_ref.id);
            let candidates = self.by_origin_id.get(&lookup).cloned().unwrap_or_default();
            let matching_placeholder = candidates.into_iter().find(|&candidate| {
                candidate < count
                    && self.slots[candidate]
                        .record
                        .as_ref()
                        .is_some_and(|record| record.erased().is_some())
            });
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
            if !named && self.final_report(erasure_slot).verdict != Verdict::Valid {
                continue;
            }
            let Some(placeholder_slot) = matching_placeholder else {
                outcome.container_errors.push(e::ERASE_DIGEST_MISMATCH);
                continue;
            };
            let Some(placeholder) = self.slots[placeholder_slot]
                .record
                .as_ref()
                .and_then(RecordFile::erased)
                .cloned()
            else {
                continue;
            };
            if placeholder.digest != erased_ref.digest {
                outcome.container_errors.push(e::ERASE_DIGEST_MISMATCH);
            }
            // Rule 2: the placeholder's attestation must resolve to this record.
            // Cross-checks use identity+digest matching, not the target's own
            // verdict: an erasure record can be invalid for its own reasons
            // (E_ERASE_ACTOR) while still being the attested record.
            let Some(erasure_record) = self.slots[erasure_slot].record.as_ref() else {
                continue;
            };
            if placeholder.attestation.digest != erasure_record.digest() {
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
                let Some(record) = self.slots[candidate].record.as_ref() else {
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
            let resolved = self
                .identity_match(&placeholder.attestation)
                .filter(|target| {
                    self.slots[*target].kind() == Some("weave.erasure")
                        && erasure_slots.contains(target)
                });
            let resolved_ok = resolved.is_some();
            // Rule 1 from the placeholder side: the erasure record that the
            // attestation names must erase this very placeholder (origin, id
            // and original digest). Without it a placeholder could cite the
            // attestation of another record's erasure and no one would have
            // attested its own.
            if let Some(KindBody::Erasure(body)) =
                resolved.and_then(|target| self.slots[target].body.as_ref())
            {
                if identity_key(&body.erased.origin, &body.erased.id)
                    != identity_key(&placeholder.origin, &placeholder.id)
                    || body.erased.digest != placeholder.digest
                {
                    outcome.container_errors.push(e::ERASE_DIGEST_MISMATCH);
                }
            }
            if !resolved_ok {
                outcome.container_errors.push(e::ERASE_ATTESTATION);
            } else if placeholder
                .attestation
                .kind
                .as_deref()
                .is_some_and(|claim| claim != "weave.erasure")
            {
                // v1.0.1, decided by principle (§6.3: "Only references to
                // live records — including the placeholder's `attestation`
                // reference, which targets a live `weave.erasure` record —
                // are checked for kind contradiction"): the attestation
                // resolves to an erasure record (identity and digest), so a
                // kind claim other than weave.erasure contradicts it.
                // Reported here, at the container stage of the other §10.3
                // rules and after the record verdicts are settled, so the
                // placeholder's own verdict stays `erased` (weave.erased page,
                // rule 1; Appendix D). A pure structural comparison: it reads
                // no record's validity.
                outcome.container_errors.push(e::REF_KIND_MISMATCH);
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

#[cfg(test)]
mod tests {
    use super::*;

    fn kind_claim(kind: Option<&str>) -> RefObject {
        RefObject {
            origin: envelope::Origin {
                project: "example".to_owned(),
                instance: "ed25519:00000000000000000000000000000000".to_owned(),
            },
            id: "target-1".to_owned(),
            digest: format!("sha256:{}", "ab".repeat(32)),
            kind: kind.map(str::to_owned),
            hints: Vec::new(),
        }
    }

    fn resolved(state: &'static str, kind: &str, placeholder: bool) -> Resolution {
        Resolution {
            state,
            target: Some(TargetView {
                slot: 0,
                kind: Some(kind.to_owned()),
                verdict: None,
                digest: None,
                placeholder,
            }),
        }
    }

    #[test]
    fn kind_claim_is_checked_against_live_targets_only() {
        let found = resolved(FOUND, "example.note", false);
        assert!(kind_claim_mismatch(
            &kind_claim(Some("weave.grant")),
            &found
        ));
        assert!(!kind_claim_mismatch(
            &kind_claim(Some("example.note")),
            &found
        ));
        assert!(!kind_claim_mismatch(&kind_claim(None), &found));
        // §6.3 exception (v1.0.1): a placeholder does not carry the erased
        // record's original kind, so no claim on an `erased` reference is a
        // contradiction, whatever kind it names.
        let erased = resolved(ERASED, "weave.erased", true);
        for claim in ["example.note", "weave.grant", "weave.erased"] {
            assert!(!kind_claim_mismatch(&kind_claim(Some(claim)), &erased));
        }
        let unverifiable = resolved(UNVERIFIABLE, "example.note", false);
        assert!(!kind_claim_mismatch(
            &kind_claim(Some("weave.grant")),
            &unverifiable
        ));
    }

    fn ts(text: &str) -> Timestamp {
        Timestamp::parse(text).expect("TS literal")
    }

    #[test]
    fn short_and_lines_digest_follow_python() {
        assert_eq!(short("sha256:0123456789abcdef0123"), "0123456789abcdef");
        assert_eq!(short("abc"), "abc");
        // sha256("") = e3b0c442 98fc1c14 ...
        assert_eq!(lines_digest(&[]), "e3b0c44298fc1c14");
        assert_eq!(
            lines_digest(&["a".to_owned(), "b".to_owned()]),
            lines_digest(&["a\nb".to_owned()])
        );
    }

    #[test]
    fn inside_window_bounds_are_inclusive() {
        let window = Some((
            Some(ts("2026-01-01T00:00:00.000Z")),
            Some(ts("2026-02-01T00:00:00.000Z")),
        ));
        assert!(inside_window(window, ts("2026-01-01T00:00:00.000Z")));
        assert!(inside_window(window, ts("2026-02-01T00:00:00.000Z")));
        assert!(!inside_window(window, ts("2025-12-31T23:59:59.999Z")));
        assert!(!inside_window(window, ts("2026-02-01T00:00:00.001Z")));
        assert!(inside_window(None, ts("1970-01-01T00:00:00.000Z")));
    }

    #[test]
    fn possible_windows_stop_at_the_first_certain_declaration() {
        let a: DeclIdentity = (false, "sha256:a".to_owned());
        let b: DeclIdentity = (false, "sha256:b".to_owned());
        let c: DeclIdentity = (false, "sha256:c".to_owned());
        let wa: Window = Some((Some(ts("2026-01-01T00:00:00.000Z")), None));
        let wb: Window = Some((None, Some(ts("2026-03-01T00:00:00.000Z"))));
        let mut groups: TakingPart = BTreeMap::new();
        groups.insert(
            "k".to_owned(),
            vec![
                (a.clone(), wa, "A".to_owned()),
                (b.clone(), wb, "B".to_owned()),
                (c.clone(), wa, "C".to_owned()),
            ],
        );
        let labels = |pw: &PossibleWindows| -> Vec<String> {
            pw["k"].iter().map(|(_, label)| label.clone()).collect()
        };
        let all: BTreeSet<DeclIdentity> = [a.clone(), b.clone(), c.clone()].into_iter().collect();
        // Nothing certain: every window of U once, plus no window.
        assert_eq!(
            labels(&possible_windows(&groups, &BTreeSet::new(), &all)),
            ["A", "B", "none"]
        );
        // b certain: the windows up to b, no `none`.
        let certain: BTreeSet<DeclIdentity> = std::iter::once(b.clone()).collect();
        assert_eq!(
            labels(&possible_windows(&groups, &certain, &all)),
            ["A", "B"]
        );
        // a out of U, b certain: b's window only.
        let possible: BTreeSet<DeclIdentity> = [b, c].into_iter().collect();
        assert_eq!(
            labels(&possible_windows(&groups, &certain, &possible)),
            ["B"]
        );
    }

    #[test]
    fn window_sets_fail_outside_every_window_and_are_undecided_strictly() {
        let mut ctx = Ctx::empty(&[], None);
        let early: Window = Some((None, Some(ts("2026-01-01T00:00:00.000Z"))));
        let evidence = ChainEvidence::none();
        for strict in [true, false] {
            ctx.windows.insert(
                "k".to_owned(),
                KeyWindow::Set {
                    windows: vec![early, None],
                    strict,
                },
            );
            assert_eq!(
                ctx.check_effects("k", ts("2025-06-01T00:00:00.000Z"), &evidence, false),
                Ok(())
            );
            let later = ctx.check_effects("k", ts("2026-06-01T00:00:00.000Z"), &evidence, false);
            assert_eq!(later, if strict { Err(e::KEY_UNKNOWN) } else { Ok(()) });
        }
        ctx.windows.insert(
            "k".to_owned(),
            KeyWindow::Set {
                windows: vec![early],
                strict: false,
            },
        );
        assert_eq!(
            ctx.check_effects("k", ts("2026-06-01T00:00:00.000Z"), &evidence, false),
            Err(e::KEY_EXPIRED)
        );
        // The revocation effects come before an undecided window.
        ctx.windows.insert(
            "k".to_owned(),
            KeyWindow::Set {
                windows: vec![early, None],
                strict: true,
            },
        );
        ctx.add_revocation(KeyRev {
            key_id: "k".to_owned(),
            compromise: false,
            effective_at: ts("2026-03-01T00:00:00.000Z"),
            digest: "sha256:r".to_owned(),
        });
        assert_eq!(
            ctx.check_effects("k", ts("2026-06-01T00:00:00.000Z"), &evidence, false),
            Err(e::KEY_REVOKED)
        );
    }

    #[test]
    fn negative_reads_are_three_valued() {
        let reads = NegativeReads {
            strict: true,
            certain: std::iter::once("a".to_owned()).collect(),
            possible: ["a".to_owned(), "b".to_owned()].into_iter().collect(),
            consent: Vec::new(),
            grant: Vec::new(),
            rotations: Vec::new(),
        };
        assert_eq!(reads.status("a"), Some(ReadStatus::Certain));
        assert_eq!(reads.status("b"), Some(ReadStatus::Possible));
        assert_eq!(reads.status("c"), None);
        assert!(reads.possibly_valid("b"));
        assert!(!reads.possibly_valid("c"));
        let lenient = NegativeReads {
            strict: false,
            ..reads
        };
        assert_eq!(lenient.status("b"), None);
        assert!(!lenient.possibly_valid("b"));
    }

    #[test]
    fn consent_revocations_under_fixed_reads() {
        let at = ts("2026-06-01T00:00:00.000Z");
        let revocation = ConsentRev {
            digest: "sha256:r".to_owned(),
            target_digest: "sha256:c".to_owned(),
            effective_at: ts("2026-01-01T00:00:00.000Z"),
        };
        let mut ctx = Ctx::empty(&[], None);
        ctx.consent_revocations
            .insert("sha256:c".to_owned(), vec![revocation.clone()]);
        assert_eq!(
            ctx.consent_revoked_as_of("sha256:c", at),
            Ok(Some(revocation.clone()))
        );
        ctx.negative = Some(NegativeReads {
            strict: true,
            possible: std::iter::once("sha256:r".to_owned()).collect(),
            ..NegativeReads::default()
        });
        assert_eq!(
            ctx.consent_revoked_as_of("sha256:c", at),
            Err(e::DEPENDENCY_UNDECIDED)
        );
        ctx.negative = Some(NegativeReads {
            strict: true,
            certain: std::iter::once("sha256:r".to_owned()).collect(),
            ..NegativeReads::default()
        });
        assert_eq!(
            ctx.consent_revoked_as_of("sha256:c", at),
            Ok(Some(revocation))
        );
        assert_eq!(
            ctx.consent_revoked_as_of("sha256:c", ts("2025-01-01T00:00:00.000Z")),
            Ok(None)
        );
    }
}
