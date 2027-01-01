// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Verdicts (§11.5) and the report (§12).

use std::collections::{BTreeMap, BTreeSet};

use crate::json;
use crate::time::Timestamp;
use crate::v2::codes::{is_unverifiable, l, n, Code};
use crate::v2::container::{self, Facts, TargetRecord};
use crate::v2::digest;
use crate::v2::evidence::{Bound, Evidence, Receipt, State};
use crate::v2::grammar::Origin;
use crate::v2::policy::Policy;
use crate::v2::receipt::Quantum;
use crate::v2::record::{Body, Content, Parsed, Signature};
use crate::v2::suites::Suite;
use crate::v2::world::{Root, SignatureOutcome, Source, World};
use crate::value::{Object, Value};

/// A verdict of §11.5.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Every check passed.
    Valid,
    /// A placeholder without error.
    Erased,
    /// Something that is needed is missing or not trusted.
    Unverifiable,
    /// A check failed.
    Invalid,
}

impl Verdict {
    /// The word in the report.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Erased => "erased",
            Self::Unverifiable => "unverifiable",
            Self::Invalid => "invalid",
        }
    }

    /// True for `valid` and `erased` (exit code 0).
    #[must_use]
    pub fn is_success(self) -> bool {
        matches!(self, Self::Valid | Self::Erased)
    }

    fn of_error(code: Code) -> Self {
        if is_unverifiable(code) {
            Self::Unverifiable
        } else {
            Self::Invalid
        }
    }
}

/// The finished report.
#[derive(Clone, Debug)]
pub struct Report {
    verdict: Verdict,
    value: Object,
}

impl Report {
    /// The verdict of the target.
    #[must_use]
    pub fn verdict(&self) -> Verdict {
        self.verdict
    }

    /// The report object.
    #[must_use]
    pub fn value(&self) -> &Object {
        &self.value
    }

    /// The bytes of standard output: WR-CJ and one LF.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = json::canonical_object_bytes(&self.value);
        bytes.push(b'\n');
        bytes
    }
}

/// The report member `input`; both members are `null` by default.
#[derive(Clone, Debug, Default)]
pub struct Input {
    digest: Option<String>,
    size: Option<usize>,
}

impl Input {
    /// The input member for the complete bytes of a file.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        Self {
            digest: Some(digest::plain_digest(bytes)),
            size: Some(bytes.len()),
        }
    }
}

/// What the report of a container that passed its gate is made of.
#[derive(Debug)]
pub struct ContainerFacts<'a> {
    /// The members that come from the manifest.
    pub facts: &'a Facts,
    /// Container errors other than those of the container rules.
    pub errors: BTreeSet<Code>,
    /// Whether every manifest signature is valid (§8.6).
    pub authenticated: bool,
    /// The manifest signatures.
    pub signatures: &'a [Signature],
    /// Their outcomes, in the same order.
    pub outcomes: &'a [SignatureOutcome],
    /// Receipts and bounds.
    pub evidence: &'a Evidence,
    /// The records in manifest order.
    pub records: &'a [TargetRecord],
}

/// Pairs of identity and root of every signature entry (§12.4). `None` sorts
/// before every root.
type Pairs = BTreeMap<(String, Option<String>), Option<Root>>;

/// What the parts of a report add to the lists at its top level.
#[derive(Default)]
struct Gathered {
    pairs: Pairs,
    limitations: BTreeSet<Code>,
}

fn object<const N: usize>(members: [(&str, Value); N]) -> Value {
    members
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value))
        .collect::<Object>()
        .into()
}

fn text(value: Option<&str>) -> Value {
    value.map_or(Value::Null, Value::from)
}

fn time(value: Option<Timestamp>) -> Value {
    value.map_or(Value::Null, |time| Value::from(time.to_ts_string()))
}

fn codes(list: &BTreeSet<Code>) -> Value {
    Value::Array(list.iter().map(|code| Value::from(*code)).collect())
}

/// `hybrid` if any signature is composite, otherwise `hash-based` (§12.3).
fn suites_quantum(signatures: &[Signature]) -> &'static str {
    if signatures
        .iter()
        .any(|signature| signature.suite == Suite::Composite)
    {
        Suite::Composite.quantum()
    } else {
        Suite::SlhDsa.quantum()
    }
}

fn evidence_value(bound: Option<Bound>) -> Value {
    bound.map_or(Value::Null, |bound| {
        object([
            ("bound", time(Some(bound.at))),
            ("quantum", bound.quantum.name().into()),
        ])
    })
}

/// §12.5, and the pairs for §12.4.
fn signature_values(
    signatures: &[Signature],
    outcomes: &[SignatureOutcome],
    gathered: &mut Gathered,
) -> Value {
    let entries = signatures.iter().zip(outcomes).map(|(signature, outcome)| {
        let root = outcome.root.as_ref();
        gathered.pairs.insert(
            (
                signature.identity.clone(),
                root.map(|root| root.inception.clone()),
            ),
            root.cloned(),
        );
        let key_state = outcome.key.map(|key| {
            if key.retired {
                gathered.limitations.insert(l::RETIRED_KEY);
                "retired"
            } else {
                "current"
            }
        });
        let state = outcome.error.map_or(Verdict::Valid, Verdict::of_error);
        object([
            ("cutoff", time(outcome.key.and_then(|key| key.cutoff))),
            ("error", text(outcome.error)),
            ("event", text(signature.event.as_deref())),
            ("identity", signature.identity.as_str().into()),
            ("key", signature.key.as_str().into()),
            ("key_state", text(key_state)),
            ("quantum", signature.suite.quantum().into()),
            ("state", state.name().into()),
        ])
    });
    Value::Array(entries.collect())
}

/// Members of a record entry that come from the manifest entry or the file.
struct Names<'a> {
    digest: Option<&'a str>,
    file_digest: Option<&'a str>,
    id: Option<&'a str>,
    kind: Option<&'a str>,
}

/// §12.3 for one record of the target. `manifest` has the manifest signatures
/// of an authenticated container.
fn record_value(
    world: &mut World<'_>,
    names: &Names<'_>,
    parsed: &Parsed,
    manifest: Option<&[Signature]>,
    gathered: &mut Gathered,
) -> (Verdict, Value) {
    let heading = parsed.heading.as_ref();
    let mut error = parsed.content.as_ref().err().copied();
    let mut notices = BTreeSet::new();
    let mut authentication = "none";
    let mut quantum = "none";
    let mut evidence = Value::Null;
    let mut signatures = Value::Array(Vec::new());
    let mut refs = Value::Array(Vec::new());
    let mut verdict = error.map_or(Verdict::Valid, Verdict::of_error);
    let position = heading
        .zip(names.file_digest)
        .filter(|_| error.is_none())
        .and_then(|(heading, file_digest)| world.position_of(file_digest, &heading.digest));
    if let (Ok(content), Some(position)) = (&parsed.content, position) {
        error = world.resolve(position);
        let outcomes = world.signature_outcomes(position);
        verdict = match (error, content) {
            (Some(code), _) => Verdict::of_error(code),
            (None, Content::Erased(_)) => Verdict::Erased,
            (None, Content::Normal(_)) => Verdict::Valid,
        };
        if error.is_none() {
            notices = world.notices(position, &outcomes);
        }
        if content.signatures().is_empty() {
            if let Some(manifest) = manifest {
                authentication = "container";
                quantum = suites_quantum(manifest);
            }
        } else if outcomes.iter().all(|outcome| outcome.error.is_none()) {
            authentication = "signed";
            quantum = suites_quantum(content.signatures());
        }
        evidence = evidence_value(world.file(position).and_then(|file| file.bound));
        signatures = signature_values(content.signatures(), &outcomes, gathered);
        refs = Value::Array(
            world
                .reference_states(position)
                .into_iter()
                .map(|(rel, state)| object([("rel", rel.into()), ("state", state.into())]))
                .collect(),
        );
        if let Content::Normal(envelope) = content {
            if envelope.labels.is_some() {
                gathered.limitations.insert(l::LABELS_ARE_CLAIMS);
            }
            if matches!(envelope.body, Body::Seal(_)) {
                gathered.limitations.insert(l::SEAL_ONLY_BYTES);
            }
        }
        let shared = [
            (n::REVOCATION_IGNORED, l::REVOCATION_IGNORED),
            (n::CONTAINER_ONLY, l::CONTAINER_ONLY),
            (n::LABEL_UNCHECKED, l::LABEL_UNCHECKED),
            (n::KIND_OPAQUE, l::KIND_OPAQUE),
        ];
        for (notice, limitation) in shared {
            if notices.contains(notice) {
                gathered.limitations.insert(limitation);
            }
        }
    }
    let value = object([
        ("authentication", authentication.into()),
        ("digest", text(names.digest)),
        ("error", text(error)),
        ("evidence", evidence),
        ("file_digest", text(names.file_digest)),
        ("id", text(names.id)),
        ("kind", text(names.kind)),
        ("notices", codes(&notices)),
        (
            "origin",
            heading.map_or(Value::Null, |heading| heading.origin.to_value()),
        ),
        ("quantum", quantum.into()),
        ("refs", refs),
        ("signatures", signatures),
        (
            "stage",
            text(
                heading
                    .and_then(|heading| heading.stage)
                    .map(|stage| stage.name()),
            ),
        ),
        ("verdict", verdict.name().into()),
    ]);
    (verdict, value)
}

/// §12.4.
fn identity_values(world: &mut World<'_>, gathered: &mut Gathered) -> Value {
    let pairs = std::mem::take(&mut gathered.pairs);
    let entries = pairs
        .into_iter()
        .map(|((identity, inception), root)| {
            let state = world.identity_state(&identity, root.as_ref());
            if state.error.is_none() && !state.pinned {
                gathered.limitations.insert(l::IDENTITY_FRESHNESS);
            }
            if state.conflict {
                gathered.limitations.insert(l::IDENTITY_CONFLICT);
            }
            let source = root.map(|root| match root.source {
                Source::Policy => "policy",
                Source::Grant => "grant",
            });
            object([
                ("conflict", state.conflict.into()),
                ("epoch", state.epoch.into()),
                ("error", text(state.error)),
                ("head", text(state.head.as_deref())),
                ("identity", identity.into()),
                ("pinned", state.pinned.into()),
                ("root", inception.into()),
                ("seq", state.seq.into()),
                ("source", text(source)),
            ])
        })
        .collect();
    Value::Array(entries)
}

/// The members of the top level that differ between targets.
struct Top {
    target: &'static str,
    verdict: Verdict,
    container: Value,
    records: Vec<Value>,
    verdicts: Vec<Verdict>,
    identities: Value,
    limitations: BTreeSet<Code>,
}

/// §12.1.
fn top_level(policy: &Policy, input: Input, mut top: Top) -> Report {
    top.limitations.insert(l::OFFLINE_CONTEXT);
    let count = |verdict: Verdict| -> Value {
        top.verdicts
            .iter()
            .filter(|other| **other == verdict)
            .count()
            .into()
    };
    let summary = object([
        ("erased", count(Verdict::Erased)),
        ("invalid", count(Verdict::Invalid)),
        ("unverifiable", count(Verdict::Unverifiable)),
        ("valid", count(Verdict::Valid)),
    ]);
    let members = [
        ("container", top.container),
        ("identities", top.identities),
        (
            "input",
            object([("digest", input.digest.into()), ("size", input.size.into())]),
        ),
        ("limitations", codes(&top.limitations)),
        (
            "policy",
            object([
                ("digest", policy.digest.as_str().into()),
                ("evaluation_time", time(Some(policy.evaluation_time))),
                ("version", policy.version.into()),
            ]),
        ),
        ("records", Value::Array(top.records)),
        ("report_version", "2".into()),
        ("spec", "weave-record/2".into()),
        ("summary", summary),
        ("target", top.target.into()),
        ("verdict", top.verdict.name().into()),
    ];
    Report {
        verdict: top.verdict,
        value: members
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value))
            .collect(),
    }
}

/// The report of a record target. `parsed` has the outcome of R1–R5.
#[must_use]
pub fn for_record(
    world: &mut World<'_>,
    policy: &Policy,
    input: Input,
    parsed: &Parsed,
    file_digest: Option<String>,
) -> Report {
    let mut gathered = Gathered::default();
    let heading = parsed.heading.as_ref();
    let names = Names {
        digest: heading.map(|heading| heading.digest.as_str()),
        file_digest: file_digest.as_deref(),
        id: heading.map(|heading| heading.id.as_str()),
        kind: heading.map(|heading| heading.kind.as_str()),
    };
    let (verdict, record) = record_value(world, &names, parsed, None, &mut gathered);
    let identities = identity_values(world, &mut gathered);
    top_level(
        policy,
        input,
        Top {
            target: "record",
            verdict,
            container: Value::Null,
            records: vec![record],
            verdicts: vec![verdict],
            identities,
            limitations: gathered.limitations,
        },
    )
}

/// The members of `container` that come from the manifest (§12.2).
fn manifest_members(facts: &Facts) -> [(&'static str, Value); 6] {
    let manifest = facts.manifest.as_ref();
    let previous = manifest
        .and_then(|manifest| manifest.previous.as_ref())
        .map_or(Value::Null, |previous| {
            object([
                ("digest", previous.digest.as_str().into()),
                ("format", previous.format().into()),
            ])
        });
    [
        (
            "created_at",
            text(manifest.map(|manifest| manifest.created_at.as_str())),
        ),
        ("evidence_digest", text(facts.evidence_digest.as_deref())),
        ("manifest_digest", text(facts.manifest_digest.as_deref())),
        (
            "origin",
            manifest
                .map(|manifest| &manifest.origin)
                .map_or(Value::Null, Origin::to_value),
        ),
        ("previous_manifest", previous),
        (
            "record_count",
            manifest.map_or(0, |manifest| manifest.records.len()).into(),
        ),
    ]
}

fn container_value(facts: &Facts, rest: [(&'static str, Value); 6]) -> Value {
    manifest_members(facts)
        .into_iter()
        .chain(rest)
        .map(|(name, value)| (name.to_owned(), value))
        .collect::<Object>()
        .into()
}

/// The report of a container that failed its gate with `code`.
#[must_use]
pub fn for_failed_gate(policy: &Policy, input: Input, facts: &Facts, code: Code) -> Report {
    let container = container_value(
        facts,
        [
            ("authenticated", false.into()),
            ("errors", codes(&BTreeSet::from([code]))),
            ("evidence", Value::Null),
            ("notices", Value::Array(Vec::new())),
            ("receipts", Value::Array(Vec::new())),
            ("signatures", Value::Array(Vec::new())),
        ],
    );
    top_level(
        policy,
        input,
        Top {
            target: "container",
            // Every gate error is an invalid one (§11.3).
            verdict: Verdict::Invalid,
            container,
            records: Vec::new(),
            verdicts: Vec::new(),
            identities: Value::Array(Vec::new()),
            limitations: BTreeSet::new(),
        },
    )
}

fn receipt_value(receipt: &Receipt) -> Value {
    let checked = receipt.checked.as_ref();
    object([
        ("algorithm", text(checked.map(|checked| checked.algorithm))),
        ("gen_time", time(checked.map(|checked| checked.gen_time))),
        ("hash", receipt.hash.name().into()),
        ("index", receipt.index.into()),
        (
            "quantum",
            text(checked.map(|checked| checked.quantum.name())),
        ),
        ("set", i64::from(receipt.set).into()),
        ("state", receipt.state.name().into()),
    ])
}

/// The report of a container that passed its gate.
#[must_use]
pub fn for_container(
    world: &mut World<'_>,
    policy: &Policy,
    input: Input,
    given: ContainerFacts<'_>,
) -> Report {
    let mut gathered = Gathered::default();
    let mut errors = given.errors;
    let manifest_signatures = signature_values(given.signatures, given.outcomes, &mut gathered);
    let vouching = given.authenticated.then_some(given.signatures);
    let mut records = Vec::with_capacity(given.records.len());
    let mut verdicts = Vec::with_capacity(given.records.len());
    for record in given.records {
        let names = Names {
            digest: Some(&record.entry.digest),
            file_digest: Some(&record.entry.file_digest),
            id: Some(&record.entry.id),
            kind: Some(&record.entry.kind),
        };
        let (verdict, value) = record_value(world, &names, &record.parsed, vouching, &mut gathered);
        verdicts.push(verdict);
        records.push(value);
    }
    let is_valid: Vec<bool> = verdicts
        .iter()
        .map(|verdict| *verdict == Verdict::Valid)
        .collect();
    let (rule_errors, mut notices) = container::check_rules(given.records, &is_valid);
    errors.extend(rule_errors);
    if given
        .outcomes
        .iter()
        .any(|outcome| outcome.key.is_some_and(|key| key.retired))
    {
        notices.insert(n::KEY_RETIRED);
    }
    if given
        .signatures
        .iter()
        .any(|signature| policy.is_deprecated(signature.suite))
    {
        notices.insert(n::SUITE_DEPRECATED);
    }
    if let Some(previous) = given
        .facts
        .manifest
        .as_ref()
        .and_then(|manifest| manifest.previous.as_ref())
    {
        gathered.limitations.insert(l::PREVIOUS_UNVERIFIED);
        if previous.v1 {
            notices.insert(n::PREVIOUS_V1);
        }
    }
    for receipt in &given.evidence.receipts {
        match receipt.state {
            State::Good
                if receipt
                    .checked
                    .as_ref()
                    .is_some_and(|facts| facts.quantum == Quantum::Classical) =>
            {
                gathered.limitations.insert(l::TS_CLASSICAL);
            }
            State::Expired | State::Unusable => {
                gathered.limitations.insert(l::TS_NO_EVIDENCE);
            }
            State::Good | State::Invalid => {}
        }
    }
    let found = errors
        .iter()
        .map(|code| Verdict::of_error(code))
        .chain(verdicts.iter().copied());
    let verdict = found.fold(Verdict::Valid, |worst, verdict| match (worst, verdict) {
        (Verdict::Invalid, _) | (_, Verdict::Invalid) => Verdict::Invalid,
        (Verdict::Unverifiable, _) | (_, Verdict::Unverifiable) => Verdict::Unverifiable,
        _ => Verdict::Valid,
    });
    let container = container_value(
        given.facts,
        [
            ("authenticated", given.authenticated.into()),
            ("errors", codes(&errors)),
            ("evidence", evidence_value(given.evidence.own_bound())),
            ("notices", codes(&notices)),
            (
                "receipts",
                Value::Array(given.evidence.receipts.iter().map(receipt_value).collect()),
            ),
            ("signatures", manifest_signatures),
        ],
    );
    let identities = identity_values(world, &mut gathered);
    top_level(
        policy,
        input,
        Top {
            target: "container",
            verdict,
            container,
            records,
            verdicts,
            identities,
            limitations: gathered.limitations,
        },
    )
}
