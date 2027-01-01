// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! The context of §4.8 and the evaluation of records in it (§11.4).
//!
//! Verdicts depend on each other through dependencies and revocations. The
//! evaluation does not recurse: a step that needs a verdict which is not known
//! yet stops with [`Stop::Pending`], and [`World::resolve`] keeps the open
//! records on a heap stack. Signature results, logs, verdicts and the summary
//! of the revocations of one target are kept, so each is computed once.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use crate::time::Timestamp;
use crate::v2::codes::{e, is_unverifiable, n, Code};
use crate::v2::digest::BlobFacts;
use crate::v2::evidence::Bound;
use crate::v2::grammar::{Origin, Reference};
use crate::v2::identity::{self, Cutoffs, EventNode, Events, Lineage, Log};
use crate::v2::policy::Policy;
use crate::v2::record::{
    kind, Action, Body, Class, Content, Envelope, Event, Grant, KeyPurpose, Signature, Stage,
};
use crate::v2::suites::{signed_message, Purpose};

/// One well-formed record file of the context.
#[derive(Debug)]
pub struct RecordFile {
    /// The record.
    pub content: Content,
    /// Record digest.
    pub digest: String,
    /// File digest.
    pub file_digest: String,
    /// True for a record of the target container. A record target is not one:
    /// nothing vouches for it, and no blob is at hand (§8.6, §10).
    pub in_container: bool,
    /// Evidence bound of the file.
    pub bound: Option<Bound>,
}

impl RecordFile {
    fn at(&self) -> Option<Timestamp> {
        self.bound.map(|bound| bound.at)
    }

    fn envelope(&self) -> Option<&Envelope> {
        self.content.envelope()
    }
}

/// Where the root of an identity comes from (§5.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// The policy anchor.
    Policy,
    /// A valid grant.
    Grant,
}

/// The root of an identity for one signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Root {
    /// Digest of the inception event.
    pub inception: String,
    /// Where it comes from.
    pub source: Source,
}

/// State of a key that counts (§5.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyFacts {
    /// True when the key is not in the key state of the head.
    pub retired: bool,
    /// The cutoff of the key.
    pub cutoff: Option<Timestamp>,
}

/// One entry of `signatures` of the report, before it is written.
#[derive(Clone, Debug)]
pub struct SignatureOutcome {
    /// The first failing step.
    pub error: Option<Code>,
    /// The root used for the identity.
    pub root: Option<Root>,
    /// Present when S1 and S2 passed.
    pub key: Option<KeyFacts>,
}

/// Why an evaluation stopped.
#[derive(Debug)]
enum Stop {
    /// The first failing step.
    Code(Code),
    /// Verdicts of these files are needed first.
    Pending(Vec<usize>),
}

impl From<Code> for Stop {
    fn from(code: Code) -> Self {
        Self::Code(code)
    }
}

type Step<T> = Result<T, Stop>;

/// A target whose revocations are summarised.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Revoked {
    Grant,
    Consent,
}

/// The revocations of one grant or consent.
#[derive(Clone, Copy, Debug, Default)]
struct Revocations {
    /// The earliest `at` of those that count.
    at: Option<Timestamp>,
    /// Whether one that satisfies the revoker rule does not count.
    ignored: bool,
    /// The earliest `at` of those of a grant whose cause is `compromised`.
    compromised: Option<Timestamp>,
}

/// The context and everything derived from it.
pub struct World<'p> {
    policy: &'p Policy,
    files: Vec<Rc<RecordFile>>,
    /// Files of each record digest.
    groups: Vec<Vec<usize>>,
    by_digest: HashMap<String, usize>,
    group_of: Vec<usize>,
    lineages: HashMap<usize, Lineage>,
    children: HashMap<usize, Vec<usize>>,
    /// Revocations by the digest they name.
    grant_revocations: HashMap<String, Vec<usize>>,
    consent_revocations: HashMap<String, Vec<usize>>,
    /// Grants by grantee and inception digest.
    introductions: HashMap<(String, String), Vec<usize>>,
    /// Placeholders by the digest of the erased record.
    placeholders: HashMap<String, Vec<usize>>,
    by_name: HashMap<(Origin, String), Vec<usize>>,
    /// Blobs of the target container.
    blobs: HashMap<String, BlobFacts>,
    /// Whether the target is an authenticated container (§8.6).
    authenticated: bool,
    signature_results: Vec<Option<SignatureResults>>,
    chosen: Vec<Option<usize>>,
    logs: HashMap<(String, String), Rc<Log>>,
    verdicts: Vec<Option<Option<Code>>>,
    revocations: HashMap<String, Revocations>,
    introduced: HashMap<(String, String), bool>,
}

type SignatureResults = Rc<Vec<Result<(), Code>>>;

/// The code of a step that covers several entries (§11.4): the first invalid
/// outcome in array order, otherwise the first unverifiable one.
#[must_use]
pub fn first_failure(outcomes: impl IntoIterator<Item = Option<Code>>) -> Option<Code> {
    let mut unverifiable = None;
    for code in outcomes.into_iter().flatten() {
        if !is_unverifiable(code) {
            return Some(code);
        }
        unverifiable = unverifiable.or(Some(code));
    }
    unverifiable
}

fn step(outcomes: impl IntoIterator<Item = Option<Code>>) -> Result<(), Code> {
    first_failure(outcomes).map_or(Ok(()), Err)
}

/// `Events` of the log resolution, with the bounds of the chosen copies.
struct EventView<'w, 'p> {
    world: &'w World<'p>,
}

impl Events for EventView<'_, '_> {
    fn event(&self, index: usize) -> Option<&Event> {
        self.world.event_of(index)
    }

    fn parent(&self, index: usize) -> Option<usize> {
        self.world
            .lineages
            .get(&index)
            .and_then(|lineage| lineage.parent)
    }

    fn children(&self, index: usize) -> &[usize] {
        self.world.children.get(&index).map_or(&[], Vec::as_slice)
    }

    fn bound(&self, index: usize) -> Option<Timestamp> {
        let copy = self.world.chosen.get(index).copied().flatten()?;
        self.world.files.get(copy)?.at()
    }
}

impl<'p> World<'p> {
    /// Builds the context from well-formed record files. A file that occurs
    /// twice is taken once; the first one stays, so target files come first.
    #[must_use]
    pub fn new(policy: &'p Policy, records: Vec<RecordFile>) -> Self {
        let mut files: Vec<Rc<RecordFile>> = Vec::with_capacity(records.len());
        let mut seen: HashSet<String> = HashSet::with_capacity(records.len());
        for record in records {
            if seen.insert(record.file_digest.clone()) {
                files.push(Rc::new(record));
            }
        }
        let mut world = Self {
            policy,
            groups: Vec::new(),
            by_digest: HashMap::new(),
            group_of: Vec::with_capacity(files.len()),
            lineages: HashMap::new(),
            children: HashMap::new(),
            grant_revocations: HashMap::new(),
            consent_revocations: HashMap::new(),
            introductions: HashMap::new(),
            placeholders: HashMap::new(),
            by_name: HashMap::new(),
            blobs: HashMap::new(),
            authenticated: false,
            signature_results: vec![None; files.len()],
            chosen: Vec::new(),
            logs: HashMap::new(),
            verdicts: vec![None; files.len()],
            revocations: HashMap::new(),
            introduced: HashMap::new(),
            files,
        };
        world.index();
        world
    }

    /// Fills the lookup tables, one entry per record digest.
    fn index(&mut self) {
        let files = self.files.clone();
        for (position, file) in files.iter().enumerate() {
            if let Some(&group) = self.by_digest.get(&file.digest) {
                self.group_of.push(group);
                if let Some(copies) = self.groups.get_mut(group) {
                    copies.push(position);
                }
                continue;
            }
            let group = self.groups.len();
            self.groups.push(vec![position]);
            self.group_of.push(group);
            self.by_digest.insert(file.digest.clone(), group);
            self.by_name
                .entry((file.content.origin().clone(), file.content.id().to_owned()))
                .or_default()
                .push(group);
            match &file.content {
                Content::Erased(placeholder) => self
                    .placeholders
                    .entry(placeholder.digest.clone())
                    .or_default()
                    .push(group),
                Content::Normal(envelope) => match &envelope.body {
                    Body::Grant(grant) => self
                        .introductions
                        .entry((grant.grantee.clone(), grant.inception.clone()))
                        .or_default()
                        .push(group),
                    Body::GrantRevocation { grant, .. } => self
                        .grant_revocations
                        .entry(grant.digest.clone())
                        .or_default()
                        .push(group),
                    Body::ConsentRevocation { revokes, .. } => self
                        .consent_revocations
                        .entry(revokes.digest.clone())
                        .or_default()
                        .push(group),
                    _ => {}
                },
            }
        }
        self.chosen = vec![None; self.groups.len()];
        // Identity events: I1 and I2 need no signature.
        let mut signers: Vec<Vec<&str>> = Vec::new();
        let mut events: Vec<(usize, &RecordFile, &Envelope, &Event)> = Vec::new();
        for (group, copies) in self.groups.iter().enumerate() {
            let Some(file) = copies.first().and_then(|copy| files.get(*copy)) else {
                continue;
            };
            if let Some(envelope) = file.envelope() {
                if let Some(event) = envelope.event() {
                    events.push((group, file, envelope, event));
                    signers.push(
                        envelope
                            .signatures
                            .iter()
                            .map(|signature| signature.key.as_str())
                            .collect(),
                    );
                }
            }
        }
        let nodes: Vec<EventNode<'_>> = events
            .iter()
            .zip(&signers)
            .map(|((group, file, envelope, event), signers)| EventNode {
                index: *group,
                digest: &file.digest,
                identity: &envelope.actor.identity,
                event,
                signers,
            })
            .collect();
        self.lineages = identity::lineages(&nodes);
        for (event, lineage) in &self.lineages {
            if let Some(parent) = lineage.parent {
                self.children.entry(parent).or_default().push(*event);
            }
        }
    }

    /// Tells the context what the target container supplies besides records.
    pub fn set_container(&mut self, blobs: HashMap<String, BlobFacts>, authenticated: bool) {
        self.blobs = blobs;
        self.authenticated = authenticated;
    }

    /// The file with a file digest.
    #[must_use]
    pub fn position_of(&self, file_digest: &str, digest: &str) -> Option<usize> {
        let group = *self.by_digest.get(digest)?;
        self.groups.get(group)?.iter().copied().find(|copy| {
            self.files
                .get(*copy)
                .is_some_and(|file| file.file_digest == file_digest)
        })
    }

    /// The record file at a position.
    #[must_use]
    pub fn file(&self, position: usize) -> Option<Rc<RecordFile>> {
        self.files.get(position).cloned()
    }

    /// Any file of a record digest: all copies have the same content.
    fn any_copy(&self, group: usize) -> Option<&RecordFile> {
        let copy = *self.groups.get(group)?.first()?;
        self.files.get(copy).map(Rc::as_ref)
    }

    fn event_of(&self, group: usize) -> Option<&Event> {
        self.any_copy(group)?.envelope()?.event()
    }

    // --- signatures and copies ------------------------------------------------

    /// S1 for one signer entry of a record or manifest.
    ///
    /// # Errors
    /// `E_KEY_UNKNOWN`, `E_SIGNER_KEY` or a code of §3.5.
    pub fn check_signature(
        &self,
        signature: &Signature,
        purpose: KeyPurpose,
        digest: &str,
    ) -> Result<(), Code> {
        let cited = signature.event.as_deref().ok_or(e::SIGNER_KEY)?;
        let record = self
            .by_digest
            .get(cited)
            .and_then(|group| self.any_copy(*group))
            .ok_or(e::KEY_UNKNOWN)?;
        let entry = record
            .envelope()
            .filter(|envelope| envelope.actor.identity == signature.identity)
            .and_then(Envelope::event)
            .and_then(|event| event.key(&signature.key))
            .filter(|entry| entry.purpose == purpose)
            .ok_or(e::SIGNER_KEY)?;
        let word = match purpose {
            KeyPurpose::Manifest => Purpose::Manifest,
            KeyPurpose::Record | KeyPurpose::Control => Purpose::Record,
        };
        let message = signed_message(
            word,
            signature.suite,
            &signature.identity,
            Some(cited),
            &signature.key,
            digest,
        );
        signature
            .suite
            .verify(&entry.public_key, &message, &signature.value)
    }

    /// S1 for every signer of a record, or I1–I3 for an identity event. A
    /// failure of I1 or I2 is the outcome of every entry.
    fn signatures(&mut self, position: usize) -> SignatureResults {
        if let Some(results) = self.signature_results.get(position).and_then(Clone::clone) {
            return results;
        }
        let results: SignatureResults = Rc::new(self.compute_signatures(position));
        if let Some(slot) = self.signature_results.get_mut(position) {
            *slot = Some(Rc::clone(&results));
        }
        results
    }

    fn compute_signatures(&self, position: usize) -> Vec<Result<(), Code>> {
        let Some(file) = self.files.get(position) else {
            return Vec::new();
        };
        let signatures = file.content.signatures();
        let Some(event) = file.envelope().and_then(Envelope::event) else {
            return signatures
                .iter()
                .map(|signature| self.check_signature(signature, KeyPurpose::Record, &file.digest))
                .collect();
        };
        let lineage = self
            .group_of
            .get(position)
            .and_then(|group| self.lineages.get(group));
        let parent = match lineage {
            None => return vec![Err(e::IDENTITY_LOG); signatures.len()],
            Some(lineage) => {
                if let Err(code) = lineage.succession {
                    return vec![Err(code); signatures.len()];
                }
                lineage.parent.and_then(|parent| self.event_of(parent))
            }
        };
        signatures
            .iter()
            .map(|signature| {
                let (suite, public_key) =
                    identity::signer_key(&signature.key, event, parent).ok_or(e::IDENTITY_AUTH)?;
                let message = signed_message(
                    Purpose::IdentityEvent,
                    suite,
                    &signature.identity,
                    None,
                    &signature.key,
                    &file.digest,
                );
                suite.verify(public_key, &message, &signature.value)
            })
            .collect()
    }

    /// The copy used for lookups of a record digest (§4.8).
    fn copy(&mut self, group: usize) -> Option<usize> {
        if let Some(chosen) = self.chosen.get(group).copied().flatten() {
            return Some(chosen);
        }
        let copies = self.groups.get(group)?.clone();
        let chosen = if let [only] = copies.as_slice() {
            *only
        } else {
            /// The copy with the least rank is used.
            type Rank = (bool, bool, bool, Option<Timestamp>, String);
            let mut best: Option<(Rank, usize)> = None;
            for copy in copies {
                let verifies = self.signatures(copy).iter().all(Result::is_ok);
                let Some(file) = self.files.get(copy) else {
                    continue;
                };
                // Every member sorts the better copy first.
                let rank = (
                    !verifies,
                    file.content.signatures().is_empty() && !file.in_container,
                    file.bound.is_none(),
                    file.at(),
                    file.file_digest.clone(),
                );
                if best.as_ref().is_none_or(|(least, _)| rank < *least) {
                    best = Some((rank, copy));
                }
            }
            best?.1
        };
        if let Some(slot) = self.chosen.get_mut(group) {
            *slot = Some(chosen);
        }
        Some(chosen)
    }

    // --- logs -----------------------------------------------------------------

    /// The log of `identity` for a root (§5.6). An anchor brings its pin.
    fn log(&mut self, identity: &str, root: &str) -> Rc<Log> {
        let name = (identity.to_owned(), root.to_owned());
        if let Some(log) = self.logs.get(&name) {
            return Rc::clone(log);
        }
        let start = self.by_digest.get(root).copied().filter(|group| {
            self.any_copy(*group)
                .and_then(RecordFile::envelope)
                .is_some_and(|envelope| {
                    envelope.actor.identity == identity
                        && envelope.event().is_some_and(|event| event.prev.is_none())
                })
        });
        // `T`: the inception and every event below it that passes §5.4.
        let mut members = HashSet::new();
        let mut open: Vec<usize> = start.into_iter().collect();
        while let Some(event) = open.pop() {
            let passes = self
                .copy(event)
                .is_some_and(|copy| self.signatures(copy).iter().all(Result::is_ok));
            // An event always has signers, so an empty list never passes here.
            if passes && members.insert(event) {
                if let Some(children) = self.children.get(&event) {
                    open.extend(children);
                }
            }
        }
        let pin = self
            .policy
            .anchor(identity)
            .and_then(|anchor| anchor.head.as_ref())
            .map(|head| self.by_digest.get(head).copied());
        let log = Rc::new(identity::resolve(
            &EventView { world: self },
            members,
            start.unwrap_or_default(),
            pin,
            self.policy,
        ));
        self.logs.insert(name, Rc::clone(&log));
        log
    }

    /// The root of an identity from the policy anchor (§5.6 (a)).
    fn anchored(&self, identity: &str) -> Option<Root> {
        self.policy.anchor(identity).map(|anchor| Root {
            inception: anchor.inception.clone(),
            source: Source::Policy,
        })
    }

    /// The root for a signer of an ordinary record: §5.6 (a), (b) or (d).
    fn record_root(&mut self, file: &RecordFile, identity: &str) -> Step<Option<Root>> {
        if let Some(root) = self.anchored(identity) {
            return Ok(Some(root));
        }
        let Some(envelope) = file.envelope() else {
            return Ok(None);
        };
        if envelope.actor.identity != identity {
            return Ok(None);
        }
        let Some(reference) = envelope.authorising_grant() else {
            return Ok(None);
        };
        // Step 1 of §7.3: the reference must also fit the grant it finds.
        let group = match self.dependency(reference, Expected::Grant) {
            Ok(group) => group,
            Err(Stop::Code(_)) => return Ok(None),
            Err(pending) => return Err(pending),
        };
        Ok(self
            .grant_of(group)
            .filter(|(_, grant)| grant.grantee == identity)
            .map(|(_, grant)| Root {
                inception: grant.inception.clone(),
                source: Source::Grant,
            }))
    }

    /// The root for a `weave.identity` record: §5.6 (a), (c) or (d).
    fn event_root(&mut self, position: usize, identity: &str) -> Step<Option<Root>> {
        if let Some(root) = self.anchored(identity) {
            return Ok(Some(root));
        }
        let inception = self
            .group_of
            .get(position)
            .and_then(|group| self.lineages.get(group))
            .and_then(|lineage| self.any_copy(lineage.inception))
            .map(|record| record.digest.clone());
        let Some(inception) = inception else {
            return Ok(None);
        };
        let name = (identity.to_owned(), inception);
        let known = match self.introduced.get(&name) {
            Some(known) => *known,
            None => {
                let grants = self.introductions.get(&name).cloned().unwrap_or_default();
                let known = self
                    .verdicts_of(&grants)?
                    .iter()
                    .any(|(_, error)| error.is_none());
                self.introduced.insert(name.clone(), known);
                known
            }
        };
        Ok(known.then_some(Root {
            inception: name.1,
            source: Source::Grant,
        }))
    }

    /// The log of a root and its state.
    fn rooted_log(&mut self, identity: &str, root: Option<&Root>) -> Result<Rc<Log>, Code> {
        let root = root.ok_or(e::IDENTITY_UNTRUSTED)?;
        let log = self.log(identity, &root.inception);
        match log.error {
            Some(code) => Err(code),
            None => Ok(log),
        }
    }

    /// S2 for an entry whose S1 passed: the cited event is on the path of the
    /// resolved log.
    fn check_path(&mut self, signature: &Signature, root: Option<&Root>) -> Result<Rc<Log>, Code> {
        let log = self.rooted_log(&signature.identity, root)?;
        let event = signature
            .event
            .as_ref()
            .and_then(|event| self.by_digest.get(event))
            .copied()
            .ok_or(e::IDENTITY_LOG)?;
        if log.is_on_path(event) {
            Ok(log)
        } else if log.members.contains(&event) {
            Err(e::IDENTITY_SUPERSEDED)
        } else {
            Err(e::IDENTITY_LOG)
        }
    }

    /// S3: the tests of §5.8 with the evidence bound of the signed object.
    fn check_counts(
        &self,
        signature: &Signature,
        cutoffs: Cutoffs,
        bound: Option<Timestamp>,
    ) -> Result<(), Code> {
        self.policy.check_suite(signature.suite, bound)?;
        if !self.policy.pass(cutoffs.all, bound) {
            return Err(e::KEY_CUTOFF);
        }
        let valid_until = signature
            .event
            .as_ref()
            .and_then(|event| self.by_digest.get(event))
            .and_then(|group| self.event_of(*group))
            .and_then(|event| event.key(&signature.key))
            .and_then(|entry| entry.valid_until);
        if !self.policy.pass(valid_until, bound) {
            return Err(e::KEY_EXPIRED);
        }
        Ok(())
    }

    /// S1, S2 and S3 of one entry of a record or manifest, first failure first.
    fn judge(
        &mut self,
        signature: &Signature,
        first: Result<(), Code>,
        root: Option<Root>,
        bound: Option<Timestamp>,
    ) -> SignatureOutcome {
        let path = first.and_then(|()| self.check_path(signature, root.as_ref()));
        let (error, key) = match path {
            Err(code) => (Some(code), None),
            Ok(log) => {
                let cutoffs = log.cutoffs_of(&signature.key);
                let current = log
                    .head()
                    .and_then(|head| self.event_of(head))
                    .is_some_and(|event| event.key(&signature.key).is_some());
                (
                    self.check_counts(signature, cutoffs, bound).err(),
                    Some(KeyFacts {
                        retired: !current,
                        cutoff: cutoffs.all,
                    }),
                )
            }
        };
        SignatureOutcome { error, root, key }
    }

    /// Judges the manifest signatures (§8.6): purpose `manifest`, roots from
    /// policy anchors only.
    pub fn manifest_signatures(
        &mut self,
        signatures: &[Signature],
        manifest_digest: &str,
        bound: Option<Timestamp>,
    ) -> Vec<SignatureOutcome> {
        signatures
            .iter()
            .map(|signature| {
                let first = self.check_signature(signature, KeyPurpose::Manifest, manifest_digest);
                let root = self.anchored(&signature.identity);
                self.judge(signature, first, root, bound)
            })
            .collect()
    }

    // --- verdicts ---------------------------------------------------------------

    /// The error of the copy of a record digest that lookups use.
    fn verdict(&mut self, group: usize) -> Step<Option<Code>> {
        let copy = self.copy(group).ok_or(e::DEP_MISSING)?;
        match self.verdicts.get(copy).copied().flatten() {
            Some(error) => Ok(error),
            None => Err(Stop::Pending(vec![copy])),
        }
    }

    /// [`Self::verdict`] for several digests; asks for all unknown ones at once.
    fn verdicts_of(&mut self, groups: &[usize]) -> Step<Vec<(usize, Option<Code>)>> {
        let mut known = Vec::with_capacity(groups.len());
        let mut pending = Vec::new();
        for group in groups {
            match self.verdict(*group) {
                Ok(error) => known.push((*group, error)),
                Err(Stop::Pending(mut more)) => pending.append(&mut more),
                Err(stop) => return Err(stop),
            }
        }
        if pending.is_empty() {
            Ok(known)
        } else {
            Err(Stop::Pending(pending))
        }
    }

    /// Computes the verdict of one file and of everything it depends on. The
    /// open records are on a heap stack.
    pub fn resolve(&mut self, position: usize) -> Option<Code> {
        let mut open = vec![position];
        // Records whose evaluation waits for others.
        let mut waiting: HashSet<usize> = HashSet::new();
        while let Some(&current) = open.last() {
            let known = self.verdicts.get(current).is_none_or(Option::is_some);
            if known {
                open.pop();
                waiting.remove(&current);
                continue;
            }
            let outcome = match self.evaluate(current) {
                Ok(()) => None,
                Err(Stop::Code(code)) => Some(code),
                Err(Stop::Pending(needed)) => {
                    waiting.insert(current);
                    let before = open.len();
                    open.extend(
                        needed
                            .into_iter()
                            .filter(|needed| !waiting.contains(needed)),
                    );
                    if open.len() > before {
                        continue;
                    }
                    // §11.4 shows that there is no cycle. If there were one,
                    // its records would stay undecided instead of looping.
                    Some(e::DEP_NOT_VALID)
                }
            };
            if let Some(slot) = self.verdicts.get_mut(current) {
                *slot = Some(outcome);
            }
        }
        self.verdicts.get(position).copied().flatten().flatten()
    }

    /// Runs a computation until every verdict it needs is known.
    fn settle<T>(&mut self, mut run: impl FnMut(&mut Self) -> Step<T>) -> Result<T, Code> {
        loop {
            match run(self) {
                Ok(value) => return Ok(value),
                Err(Stop::Code(code)) => return Err(code),
                Err(Stop::Pending(needed)) => {
                    for position in needed {
                        self.resolve(position);
                    }
                }
            }
        }
    }

    /// The steps of §11.4 after R5 for one file.
    fn evaluate(&mut self, position: usize) -> Step<()> {
        let Some(file) = self.file(position) else {
            return Err(e::DEP_MISSING.into());
        };
        match &file.content {
            Content::Erased(placeholder) => {
                let attestation = self.dependency(&placeholder.attestation, Expected::Erasure)?;
                let same = self.any_copy(attestation).is_some_and(|record| {
                    matches!(
                        record.envelope().map(|envelope| &envelope.body),
                        Some(Body::Erasure { erased, .. })
                            if erased.origin == placeholder.origin
                                && erased.id == placeholder.id
                                && erased.digest == placeholder.digest
                    )
                });
                if same {
                    Ok(())
                } else {
                    Err(e::ERASE_MISMATCH.into())
                }
            }
            Content::Normal(envelope) if envelope.event().is_some() => {
                // I1–I3.
                step(self.signatures(position).iter().map(|result| result.err()))?;
                // I4 and I5.
                Ok(self.event_state(position, &envelope.actor.identity)?.1?)
            }
            Content::Normal(envelope) => self.evaluate_record(position, &file, envelope),
        }
    }

    /// I4 and I5 of an event that passed I1–I3, with the root that was used.
    fn event_state(
        &mut self,
        position: usize,
        identity: &str,
    ) -> Step<(Option<Root>, Result<(), Code>)> {
        let root = self.event_root(position, identity)?;
        let group = self.group_of.get(position).copied();
        let state = self
            .rooted_log(identity, root.as_ref())
            .and_then(|log| match group {
                Some(group) if log.members.contains(&group) => Ok(()),
                _ => Err(e::IDENTITY_LOG),
            });
        Ok((root, state))
    }

    /// R6–R12.
    fn evaluate_record(
        &mut self,
        position: usize,
        file: &RecordFile,
        envelope: &Envelope,
    ) -> Step<()> {
        let bound = file.at();
        let signatures = &envelope.signatures;
        // R6.
        if signatures.is_empty() && !(file.in_container && self.authenticated) {
            return Err(e::SIG_ABSENT.into());
        }
        step(self.signatures(position).iter().map(|result| result.err()))?;
        // R7.
        let automated = !envelope.actor.class.is_human_or_organization();
        match &envelope.body {
            Body::Grant(_) | Body::GrantRevocation { .. }
                if matches!(envelope.actor.class, Class::Program | Class::Device) =>
            {
                return Err(e::GRANT_ISSUER.into());
            }
            Body::Consent { .. } | Body::ConsentRevocation { .. } if automated => {
                return Err(e::CONSENT_ACTOR.into());
            }
            Body::Erasure { basis: None, .. }
                if matches!(envelope.actor.class, Class::Program | Class::Device) =>
            {
                return Err(e::ERASE_BASIS.into());
            }
            _ => {}
        }
        if let Some(reference) = envelope.authorising_grant() {
            self.authorise(envelope, reference, bound)?;
        }
        // R8.
        let mut outcomes = Vec::with_capacity(signatures.len());
        for signature in signatures {
            let root = self.record_root(file, &signature.identity)?;
            outcomes.push(self.check_path(signature, root.as_ref()));
        }
        step(
            outcomes
                .iter()
                .map(|outcome| outcome.as_ref().err().copied()),
        )?;
        // R9.
        if !signatures
            .iter()
            .all(|signature| self.class_fits(signature, envelope))
        {
            return Err(e::ACTOR_CLASS.into());
        }
        // R10.
        step(signatures.iter().zip(&outcomes).map(|(signature, log)| {
            let log = log.as_ref().ok()?;
            self.check_counts(signature, log.cutoffs_of(&signature.key), bound)
                .err()
        }))?;
        // R11.
        self.check_kind(file, envelope)?;
        // R12.
        self.check_references(envelope, bound)
    }

    /// The class of a signer: `class` of the cited event.
    fn signer_class(&self, signature: &Signature) -> Option<Class> {
        let group = *self.by_digest.get(signature.event.as_ref()?)?;
        self.event_of(group).map(|event| event.class)
    }

    /// §7.5.
    fn class_fits(&self, signature: &Signature, envelope: &Envelope) -> bool {
        let Some(class) = self.signer_class(signature) else {
            return false;
        };
        if signature.identity == envelope.actor.identity
            || !envelope.actor.class.is_human_or_organization()
        {
            class == envelope.actor.class
        } else {
            class.is_human_or_organization()
        }
    }

    /// Resolves a dependency (§4.5) to the group of its target.
    fn dependency(&mut self, reference: &Reference, expected: Expected) -> Step<usize> {
        let Some(group) = self.by_digest.get(&reference.digest).copied() else {
            return Err(e::DEP_MISSING.into());
        };
        let fits = self
            .any_copy(group)
            .is_some_and(|record| names(reference, record) && expected.accepts(&record.content));
        if !fits {
            return Err(e::DEP_MISMATCH.into());
        }
        if self.verdict(group)?.is_some() {
            return Err(e::DEP_NOT_VALID.into());
        }
        Ok(group)
    }

    /// The grants from `group` to the root grant, for a valid `group`.
    fn chain(&self, group: usize) -> Result<Vec<usize>, Code> {
        let mut chain = vec![group];
        let mut current = group;
        // `depth` decreases strictly, so 8 grants are the limit (§7.3).
        while let Some(parent) = self
            .any_copy(current)
            .and_then(RecordFile::envelope)
            .and_then(|envelope| envelope.actor.agent.as_ref())
        {
            current = *self
                .by_digest
                .get(&parent.grant.digest)
                .ok_or(e::DEP_MISSING)?;
            if chain.len() >= 8 {
                return Err(e::GRANT_EXCEEDS);
            }
            chain.push(current);
        }
        Ok(chain)
    }

    fn grant_of(&self, group: usize) -> Option<(&Envelope, &Grant)> {
        let envelope = self.any_copy(group)?.envelope()?;
        Some((envelope, envelope.grant()?))
    }

    /// The authorisation procedure of §7.3.
    fn authorise(
        &mut self,
        envelope: &Envelope,
        reference: &Reference,
        bound: Option<Timestamp>,
    ) -> Step<()> {
        // 1.
        let group = self.dependency(reference, Expected::Grant)?;
        let (_, grant) = self.grant_of(group).ok_or(e::DEP_MISMATCH)?;
        // 2.
        let anchor_fits = self
            .policy
            .anchor(&grant.grantee)
            .is_none_or(|anchor| anchor.inception == grant.inception);
        if grant.grantee != envelope.actor.identity || !anchor_fits {
            return Err(e::GRANT_GRANTEE.into());
        }
        // 3.
        check_coverage(envelope, grant)?;
        // 4.
        let chain = self.chain(group)?;
        if let Some(agent) = &envelope.actor.agent {
            let principal = chain
                .last()
                .and_then(|root| self.any_copy(*root))
                .and_then(RecordFile::envelope)
                .map(|root| root.actor.identity.as_str());
            if principal != Some(agent.on_behalf_of.as_str()) {
                return Err(e::GRANT_PRINCIPAL.into());
            }
        }
        // 5.
        for link in &chain {
            let digest = self
                .any_copy(*link)
                .map(|record| record.digest.clone())
                .ok_or(e::DEP_MISSING)?;
            let revoked = self.revocations_of(&digest, Revoked::Grant)?;
            if !self.policy.pass(revoked.at, bound) {
                return Err(e::GRANT_REVOKED.into());
            }
        }
        // 6.
        for link in &chain {
            let end = self
                .grant_of(*link)
                .and_then(|(_, grant)| grant.valid_until);
            if !self.policy.pass(end, bound) {
                return Err(e::GRANT_EXPIRED.into());
            }
        }
        Ok(())
    }

    /// The revocations of a grant (§7.3) or of a consent (§7.6) that satisfy the
    /// revoker rule. If the consent is not in the context the rule is taken as
    /// satisfied.
    fn revocations_of(&mut self, digest: &str, what: Revoked) -> Step<Revocations> {
        if let Some(known) = self.revocations.get(digest) {
            return Ok(*known);
        }
        let named = match what {
            Revoked::Grant => &self.grant_revocations,
            Revoked::Consent => &self.consent_revocations,
        };
        let target = self
            .by_digest
            .get(digest)
            .and_then(|group| self.any_copy(*group))
            .and_then(RecordFile::envelope);
        let candidates: Vec<usize> = named
            .get(digest)
            .into_iter()
            .flatten()
            .copied()
            .filter(|group| {
                let revocation = self.any_copy(*group).and_then(RecordFile::envelope);
                match (target, revocation) {
                    (Some(target), Some(revocation)) => may_revoke(revocation, target, what),
                    (None, Some(_)) => what == Revoked::Consent,
                    (_, None) => false,
                }
            })
            .collect();
        // An agent revokes under its own grant. If that was revoked as
        // compromised, the agent's revocations need earlier evidence (§7.3).
        let above = target
            .filter(|_| what == Revoked::Grant && !candidates.is_empty())
            .and_then(|target| target.actor.agent.as_ref())
            .map(|agent| agent.grant.digest.clone());
        let disowned = match above {
            Some(above) => self.revocations_of(&above, Revoked::Grant)?.compromised,
            None => None,
        };
        let mut out = Revocations::default();
        for (group, error) in self.verdicts_of(&candidates)? {
            match self.counting(group, error, disowned)? {
                Some((at, compromised)) => {
                    out.at = crate::v2::evidence::earlier_of(out.at, Some(at));
                    if compromised {
                        out.compromised =
                            crate::v2::evidence::earlier_of(out.compromised, Some(at));
                    }
                }
                None => out.ignored = true,
            }
        }
        self.revocations.insert(digest.to_owned(), out);
        Ok(out)
    }

    /// The instant of a revocation that counts (§7.3) and whether its cause is
    /// `compromised`, or `None`. `disowned` is the instant from which the grant
    /// under which an agent revokes is itself revoked as compromised.
    fn counting(
        &mut self,
        group: usize,
        error: Option<Code>,
        disowned: Option<Timestamp>,
    ) -> Step<Option<(Timestamp, bool)>> {
        if error.is_some_and(|code| !is_unverifiable(code)) {
            return Ok(None);
        }
        let Some(position) = self.copy(group) else {
            return Ok(None);
        };
        let Some(file) = self.file(position) else {
            return Ok(None);
        };
        let Some(envelope) = file.envelope() else {
            return Ok(None);
        };
        let terms = match &envelope.body {
            Body::GrantRevocation {
                at, compromised, ..
            } => (*at, *compromised),
            Body::ConsentRevocation { at, .. } => (*at, false),
            _ => return Ok(None),
        };
        // R4: exactly one signer.
        let [signature] = envelope.signatures.as_slice() else {
            return Ok(None);
        };
        if self.signatures(position).iter().any(Result::is_err) {
            return Ok(None);
        }
        let root = self.record_root(&file, &signature.identity)?;
        let Ok(log) = self.check_path(signature, root.as_ref()) else {
            return Ok(None);
        };
        let owned = self
            .policy
            .pass(log.cutoffs_of(&signature.key).without_retired, file.at())
            && self.policy.pass(disowned, file.at());
        Ok(owned.then_some(terms))
    }

    /// R11.
    fn check_kind(&mut self, file: &RecordFile, envelope: &Envelope) -> Step<()> {
        match &envelope.body {
            Body::GrantRevocation { grant, .. } => {
                let target = self.dependency(grant, Expected::Grant)?;
                self.check_revoker(envelope, target, Revoked::Grant, e::GRANT_REVOKER)
            }
            Body::Consent { window_ok: false } => Err(e::CONSENT_VALIDITY.into()),
            Body::ConsentRevocation { revokes, .. } => {
                let target = self.dependency(revokes, Expected::Consent)?;
                self.check_revoker(envelope, target, Revoked::Consent, e::CONSENT_REVOKER)
            }
            Body::Seal(seal) if file.in_container => {
                let fits = seal.blob.as_ref().is_none_or(|digest| {
                    self.blobs
                        .get(digest)
                        .is_some_and(|blob| blob.size == seal.size && blob.seal_zip == seal.digest)
                });
                if fits {
                    Ok(())
                } else {
                    Err(e::SEAL_MISMATCH.into())
                }
            }
            _ => Ok(()),
        }
    }

    fn check_revoker(
        &self,
        envelope: &Envelope,
        target: usize,
        what: Revoked,
        code: Code,
    ) -> Step<()> {
        let allowed = self
            .any_copy(target)
            .and_then(RecordFile::envelope)
            .is_some_and(|target| may_revoke(envelope, target, what));
        if allowed {
            Ok(())
        } else {
            Err(code.into())
        }
    }

    /// The record that a reference of the version 2 form finds by digest.
    fn find(&self, reference: &Reference) -> Option<(usize, &RecordFile)> {
        if reference.v1 {
            return None;
        }
        let group = *self.by_digest.get(&reference.digest)?;
        Some((group, self.any_copy(group)?))
    }

    /// The source of a derivation reference: a normal record of the context.
    fn derivation_source(&self, reference: &Reference) -> Option<&Envelope> {
        self.find(reference)?.1.envelope()
    }

    /// R12.
    fn check_references(&mut self, envelope: &Envelope, bound: Option<Timestamp>) -> Step<()> {
        let mismatch = envelope.refs.iter().any(|entry| {
            self.find(&entry.target)
                .is_some_and(|(_, record)| !names(&entry.target, record))
        });
        if mismatch {
            return Err(e::DEP_MISMATCH.into());
        }
        let downgrade = envelope
            .refs
            .iter()
            .filter(|entry| is_derivation(&entry.rel))
            .filter_map(|entry| self.derivation_source(&entry.target))
            .any(|source| source.rank() > envelope.rank());
        if downgrade {
            return Err(e::LABEL_DOWNGRADE.into());
        }
        let Some(consent) = envelope
            .labels
            .as_ref()
            .and_then(|labels| labels.consent.as_ref())
        else {
            return Ok(());
        };
        let present = self.by_digest.contains_key(&consent.digest);
        if present {
            self.dependency(consent, Expected::Consent)?;
        }
        let revoked = self.revocations_of(&consent.digest, Revoked::Consent)?;
        if self.policy.pass(revoked.at, bound) {
            Ok(())
        } else if !present {
            // §7.6: nobody can say whether the giver of the consent withdrew it.
            Err(e::CONSENT_UNDECIDED.into())
        } else {
            Err(e::CONSENT_REVOKED.into())
        }
    }

    // --- report -------------------------------------------------------------------

    /// The outcome of every signature entry of a record (§11.5, last part).
    pub fn signature_outcomes(&mut self, position: usize) -> Vec<SignatureOutcome> {
        let Some(file) = self.file(position) else {
            return Vec::new();
        };
        let Some(envelope) = file.envelope() else {
            return Vec::new();
        };
        let results = self.signatures(position);
        let identity = &envelope.actor.identity;
        if envelope.event().is_some() {
            let state = self.settle(|world| world.event_state(position, identity));
            let (root, state) = state.unwrap_or_else(|code| (None, Err(code)));
            return results
                .iter()
                .map(|result| SignatureOutcome {
                    error: result.and(state).err(),
                    root: root.clone(),
                    key: None,
                })
                .collect();
        }
        envelope
            .signatures
            .iter()
            .zip(results.iter())
            .map(|(signature, first)| {
                let root = self
                    .settle(|world| world.record_root(&file, &signature.identity))
                    .unwrap_or_default();
                self.judge(signature, *first, root, file.at())
            })
            .collect()
    }

    /// The state of every entry of `refs` (§4.5).
    pub fn reference_states(&mut self, position: usize) -> Vec<(String, &'static str)> {
        let Some(file) = self.file(position) else {
            return Vec::new();
        };
        let Some(envelope) = file.envelope() else {
            return Vec::new();
        };
        envelope
            .refs
            .iter()
            .map(|entry| {
                let state = self
                    .settle(|world| world.reference_state(&entry.target))
                    .unwrap_or("unverifiable");
                (entry.rel.clone(), state)
            })
            .collect()
    }

    fn reference_state(&mut self, reference: &Reference) -> Step<&'static str> {
        if reference.v1 {
            return Ok("v1");
        }
        if let Some(group) = self.by_digest.get(&reference.digest).copied() {
            let is_placeholder = self
                .any_copy(group)
                .is_some_and(|record| record.content.placeholder().is_some());
            // The verdict of a placeholder is `erased`, never `valid`.
            let valid = self.verdict(group)?.is_none() && !is_placeholder;
            return Ok(if valid { "found" } else { "unverifiable" });
        }
        let placeholders: Vec<usize> = self
            .placeholders
            .get(&reference.digest)
            .into_iter()
            .flatten()
            .copied()
            .filter(|group| {
                self.any_copy(*group)
                    .is_some_and(|record| same_name(reference, record))
            })
            .collect();
        if !placeholders.is_empty() {
            let erased = self
                .verdicts_of(&placeholders)?
                .iter()
                .any(|(_, error)| error.is_none());
            return Ok(if erased { "erased" } else { "unverifiable" });
        }
        // No record has this digest, so any record of that name has another one.
        let name = (reference.origin.clone(), reference.id.clone());
        Ok(if self.by_name.contains_key(&name) {
            "unverifiable"
        } else {
            "missing"
        })
    }

    /// Notices of a record whose verdict is `valid` or `erased`. The outcomes of
    /// its signatures are those of [`Self::signature_outcomes`].
    pub fn notices(&mut self, position: usize, outcomes: &[SignatureOutcome]) -> BTreeSet<Code> {
        let mut out = BTreeSet::new();
        let Some(file) = self.file(position) else {
            return out;
        };
        let envelope = match &file.content {
            Content::Erased(placeholder) => {
                let party = self
                    .by_digest
                    .get(&placeholder.attestation.digest)
                    .and_then(|group| self.any_copy(*group))
                    .and_then(RecordFile::envelope)
                    .map(|envelope| match &envelope.actor.agent {
                        Some(agent) => agent.on_behalf_of.as_str(),
                        None => envelope.actor.identity.as_str(),
                    });
                if party != Some(placeholder.origin.instance.as_str()) {
                    out.insert(n::ERASE_OTHER_PARTY);
                }
                return out;
            }
            Content::Normal(envelope) => envelope,
        };
        if outcomes
            .iter()
            .any(|outcome| outcome.key.is_some_and(|key| key.retired))
        {
            out.insert(n::KEY_RETIRED);
        }
        if file.at().is_some_and(|bound| envelope.recorded_at >= bound) {
            out.insert(n::TIME_CLAIM);
        }
        if envelope.event().is_some() {
            self.event_notices(position, outcomes, &mut out);
            return out;
        }
        if envelope
            .signatures
            .iter()
            .any(|signature| self.policy.is_deprecated(signature.suite))
        {
            out.insert(n::SUITE_DEPRECATED);
        }
        if matches!(envelope.body, Body::Opaque) {
            out.insert(n::KIND_OPAQUE);
        }
        if envelope.signatures.is_empty() {
            out.insert(n::CONTAINER_ONLY);
        }
        let human = envelope
            .signatures
            .iter()
            .any(|signature| self.signer_class(signature) == Some(Class::Human));
        if envelope.stage == Stage::Accepted && !human {
            out.insert(n::NO_HUMAN_SIGNATURE);
        }
        if let Body::Seal(seal) = &envelope.body {
            if seal.blob.is_none() || !file.in_container {
                out.insert(n::SEAL_DETACHED);
            }
        }
        if envelope.refs.iter().any(|entry| {
            is_derivation(&entry.rel) && self.derivation_source(&entry.target).is_none()
        }) {
            out.insert(n::LABEL_UNCHECKED);
        }
        if self.ignores_revocation(envelope) {
            out.insert(n::REVOCATION_IGNORED);
        }
        let consent = envelope
            .labels
            .as_ref()
            .and_then(|labels| labels.consent.as_ref());
        if consent.is_some_and(|consent| !self.by_digest.contains_key(&consent.digest)) {
            out.insert(n::CONSENT_UNRESOLVED);
        }
        out
    }

    fn event_notices(
        &mut self,
        position: usize,
        outcomes: &[SignatureOutcome],
        out: &mut BTreeSet<Code>,
    ) {
        let Some(&group) = self.group_of.get(position) else {
            return;
        };
        let suite = identity::authorising_suite(&EventView { world: self }, group);
        if suite.is_some_and(|suite| self.policy.is_deprecated(suite)) {
            out.insert(n::SUITE_DEPRECATED);
        }
        let root = outcomes.iter().find_map(|outcome| outcome.root.clone());
        let identity = self
            .any_copy(group)
            .and_then(RecordFile::envelope)
            .map(|envelope| envelope.actor.identity.clone());
        if let (Some(root), Some(identity)) = (root, identity) {
            if !self.log(&identity, &root.inception).is_on_path(group) {
                out.insert(n::EVENT_SUPERSEDED);
            }
        }
    }

    /// `N_REVOCATION_IGNORED` (§7.3, §7.6).
    fn ignores_revocation(&mut self, envelope: &Envelope) -> bool {
        let mut targets: Vec<(String, Revoked)> = Vec::new();
        if let Some(group) = envelope
            .authorising_grant()
            .and_then(|grant| self.by_digest.get(&grant.digest))
        {
            for link in self.chain(*group).unwrap_or_default() {
                if let Some(record) = self.any_copy(link) {
                    targets.push((record.digest.clone(), Revoked::Grant));
                }
            }
        }
        if let Some(consent) = envelope
            .labels
            .as_ref()
            .and_then(|labels| labels.consent.as_ref())
        {
            targets.push((consent.digest.clone(), Revoked::Consent));
        }
        targets.iter().any(|(digest, what)| {
            self.settle(|world| world.revocations_of(digest, *what))
                .is_ok_and(|revocations| revocations.ignored)
        })
    }

    /// One entry of `identities` of the report (§12.4).
    pub fn identity_state(&mut self, identity: &str, root: Option<&Root>) -> IdentityState {
        let Some(root) = root else {
            return IdentityState {
                error: Some(e::IDENTITY_UNTRUSTED),
                ..IdentityState::default()
            };
        };
        let log = self.log(identity, &root.inception);
        let head = log.head();
        let event = head.and_then(|head| self.event_of(head));
        IdentityState {
            error: log.error,
            seq: event.map(|event| event.seq),
            epoch: event.map(|event| event.epoch),
            head: head
                .and_then(|head| self.any_copy(head))
                .map(|record| record.digest.clone()),
            pinned: log.pinned,
            conflict: log.conflict,
        }
    }
}

/// The state of a log for the report.
#[derive(Clone, Debug, Default)]
pub struct IdentityState {
    /// The code of §5.6.
    pub error: Option<Code>,
    /// Digest of the head.
    pub head: Option<String>,
    /// `seq` of the head.
    pub seq: Option<i64>,
    /// `epoch` of the head.
    pub epoch: Option<i64>,
    /// Whether the pin is the head.
    pub pinned: bool,
    /// Whether a pin removed an alternative.
    pub conflict: bool,
}

/// What a dependency expects of its target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expected {
    /// `weave.grant` with action `grant`.
    Grant,
    /// `weave.consent.granted`.
    Consent,
    /// `weave.erasure`.
    Erasure,
}

impl Expected {
    fn accepts(self, content: &Content) -> bool {
        let body = content.envelope().map(|envelope| &envelope.body);
        match self {
            Self::Grant => matches!(body, Some(Body::Grant(_))),
            Self::Consent => matches!(body, Some(Body::Consent { .. })),
            Self::Erasure => matches!(body, Some(Body::Erasure { .. })),
        }
    }
}

fn same_name(reference: &Reference, record: &RecordFile) -> bool {
    reference.origin == *record.content.origin() && reference.id == record.content.id()
}

/// True when the claims of a reference fit the record found by its digest.
fn names(reference: &Reference, record: &RecordFile) -> bool {
    same_name(reference, record)
        && reference
            .kind
            .as_ref()
            .is_none_or(|kind| kind == record.content.kind())
}

/// The relations along which labels propagate (§4.6).
fn is_derivation(rel: &str) -> bool {
    matches!(
        rel,
        "derived_from" | "reshaped_from" | "migrated_from" | "correction_of"
    )
}

/// The revoker rule of §7.2 or §7.6.
fn may_revoke(revocation: &Envelope, target: &Envelope, what: Revoked) -> bool {
    let grant_of = |envelope: &Envelope| {
        envelope
            .actor
            .agent
            .as_ref()
            .map(|agent| agent.grant.digest.clone())
    };
    let target_fits = match what {
        Revoked::Grant => matches!(target.body, Body::Grant(_)),
        Revoked::Consent => matches!(target.body, Body::Consent { .. }),
    };
    target_fits
        && revocation.actor.identity == target.actor.identity
        && (what == Revoked::Consent
            || (revocation.actor.class == target.actor.class
                && grant_of(revocation) == grant_of(target)))
}

/// Step 3 of §7.3.
fn check_coverage(envelope: &Envelope, grant: &Grant) -> Result<(), Code> {
    match &envelope.body {
        Body::Grant(child) => {
            let ends_in_time = match (grant.valid_until, child.valid_until) {
                (None, _) => true,
                (Some(limit), Some(end)) => end <= limit,
                (Some(_), None) => false,
            };
            let kinds: HashSet<&str> = grant.kinds.iter().map(String::as_str).collect();
            let within = grant.depth >= 1
                && child.depth < grant.depth
                && child.kinds.iter().all(|kind| kinds.contains(kind.as_str()))
                && child
                    .actions
                    .iter()
                    .all(|action| grant.actions.contains(action))
                && child.scope.iter().all(|scope| grant.scope.contains(scope))
                && ends_in_time;
            if within {
                Ok(())
            } else {
                Err(e::GRANT_EXCEEDS)
            }
        }
        Body::GrantRevocation { .. } => Ok(()),
        body => {
            let has = |action: Action| grant.actions.contains(&action);
            let covered = grant.kinds.contains(&envelope.kind)
                && match (body, envelope.actor.class) {
                    (Body::Erasure { .. }, Class::Program | Class::Device) => has(Action::Erase),
                    (Body::Erasure { .. }, _) => has(envelope.stage.action()) && has(Action::Erase),
                    _ => has(envelope.stage.action()),
                };
            if covered {
                Ok(())
            } else {
                Err(e::GRANT_SCOPE)
            }
        }
    }
}

/// True for the kind name of a placeholder.
#[must_use]
pub fn is_placeholder_kind(name: &str) -> bool {
    name == kind::ERASED
}
