// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Identity logs: succession (§5.4), the trusted log (§5.6), settled events
//! (§5.7) and key cutoffs (§5.8).
//!
//! Events are named by the index of their record digest (their group in
//! [`crate::v2::world`]). Nothing here verifies a signature: the caller says
//! which events pass.

use std::collections::{HashMap, HashSet};

use crate::time::Timestamp;
use crate::v2::codes::{e, Code};
use crate::v2::evidence::earlier_of;
use crate::v2::policy::Policy;
use crate::v2::record::{Event, EventType, KeyEntry, KeyPurpose, RecoveryReason};
use crate::v2::suites::Suite;

/// One identity event of the context.
#[derive(Clone, Copy, Debug)]
pub struct EventNode<'a> {
    /// Index of the record digest.
    pub index: usize,
    /// The record digest.
    pub digest: &'a str,
    /// `actor.identity`.
    pub identity: &'a str,
    /// The body.
    pub event: &'a Event,
    /// Key ids of `signers`, sorted.
    pub signers: &'a [&'a str],
}

/// Facts of an event that need its ancestors (steps I1 and I2).
#[derive(Clone, Debug)]
pub struct Lineage {
    /// Index of the predecessor.
    pub parent: Option<usize>,
    /// Index of the inception event reached through `prev`.
    pub inception: usize,
    /// Outcome of I2.
    pub succession: Result<(), Code>,
}

/// How often a key id occurs in the ancestors of the current event.
#[derive(Clone, Copy, Default)]
struct Occurrence {
    any: usize,
    online: usize,
}

/// I1 and I2 for every event. An event that is not in the result fails I1: its
/// predecessor or a further ancestor is not in the context.
///
/// The events are walked depth first from the inceptions, with the key ids of
/// the current ancestors in one map, so the cost is linear in the size of the
/// events whatever their order and depth, and nothing recurses.
#[must_use]
pub fn lineages(nodes: &[EventNode<'_>]) -> HashMap<usize, Lineage> {
    let by_digest: HashMap<&str, usize> = nodes
        .iter()
        .enumerate()
        .map(|(position, node)| (node.digest, position))
        .collect();
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];
    let mut pending: Vec<(usize, Option<usize>, usize)> = Vec::new();
    for (position, node) in nodes.iter().enumerate() {
        match &node.event.prev {
            None => pending.push((position, None, node.index)),
            Some(prev) => {
                // `p` is an event of the same identity (§5.4).
                let parent = by_digest.get(prev.as_str()).copied().filter(|parent| {
                    nodes
                        .get(*parent)
                        .is_some_and(|parent| parent.identity == node.identity)
                });
                if let Some(siblings) = parent.and_then(|parent| children.get_mut(parent)) {
                    siblings.push(position);
                }
            }
        }
    }
    let mut out = HashMap::with_capacity(nodes.len());
    let mut occurrences: HashMap<&str, Occurrence> = HashMap::new();
    // The ancestors of the event being visited, root first.
    let mut path: Vec<usize> = Vec::new();
    while let Some((position, parent, inception)) = pending.pop() {
        // Leave every event that is not an ancestor of this one.
        while path.last().copied() != parent {
            let Some(left) = path.pop() else {
                break;
            };
            if let Some(node) = nodes.get(left) {
                count(&mut occurrences, node.event, false);
            }
        }
        let Some(node) = nodes.get(position) else {
            continue;
        };
        let predecessor = parent.and_then(|parent| nodes.get(parent));
        out.insert(
            node.index,
            Lineage {
                parent: predecessor.map(|parent| parent.index),
                inception,
                succession: check_succession(
                    node,
                    predecessor.map(|parent| parent.event),
                    &occurrences,
                ),
            },
        );
        count(&mut occurrences, node.event, true);
        path.push(position);
        if let Some(children) = children.get(position) {
            pending.extend(
                children
                    .iter()
                    .map(|child| (*child, Some(position), inception)),
            );
        }
    }
    out
}

/// Adds or removes the key ids of an event.
fn count<'a>(occurrences: &mut HashMap<&'a str, Occurrence>, event: &'a Event, enter: bool) {
    let step = |value: &mut usize| {
        *value = if enter {
            value.saturating_add(1)
        } else {
            value.saturating_sub(1)
        };
    };
    for key in event.occurring() {
        step(&mut occurrences.entry(key).or_default().any);
    }
    for entry in &event.keys {
        if entry.purpose != KeyPurpose::Control {
            step(&mut occurrences.entry(entry.key.as_str()).or_default().online);
        }
    }
    if !enter {
        for key in event.occurring() {
            if occurrences.get(key).is_some_and(|entry| entry.any == 0) {
                occurrences.remove(key);
            }
        }
    }
}

/// I2: the succession rules, then the exact signer set (§5.4).
fn check_succession(
    node: &EventNode<'_>,
    parent: Option<&Event>,
    ancestors: &HashMap<&str, Occurrence>,
) -> Result<(), Code> {
    let event = node.event;
    let mut required: Vec<&str> = Vec::new();
    match (event.kind, parent) {
        (EventType::Inception, None) => {
            required.extend(event.keys.iter().map(|entry| entry.key.as_str()));
        }
        (EventType::Inception, Some(_)) | (_, None) => return Err(e::IDENTITY_SUCCESSION),
        (kind, Some(parent)) => {
            if !succeeds(event, parent, ancestors) {
                return Err(e::IDENTITY_SUCCESSION);
            }
            if event.is_recovering() {
                required.extend(event.recovery_key.iter().map(|(key, _)| key.as_str()));
            } else {
                required.extend(parent.control().map(|entry| entry.key.as_str()));
            }
            required.extend(
                event
                    .keys
                    .iter()
                    .map(|entry| entry.key.as_str())
                    .filter(|key| kind == EventType::Recovery || parent.key(key).is_none()),
            );
        }
    }
    required.sort_unstable();
    required.dedup();
    if required == node.signers {
        Ok(())
    } else {
        Err(e::IDENTITY_AUTH)
    }
}

/// The succession rules for an event with the predecessor `parent`.
fn succeeds(event: &Event, parent: &Event, ancestors: &HashMap<&str, Occurrence>) -> bool {
    let occurs = |key: &str| ancestors.get(key).is_some_and(|entry| entry.any > 0);
    let online = |key: &str| ancestors.get(key).is_some_and(|entry| entry.online > 0);
    let parent_suite = parent.control().map(|entry| entry.suite);
    let common = parent.seq.checked_add(1) == Some(event.seq)
        && event.class == parent.class
        && parent.kind != EventType::Deactivation
        && event.cutoffs.iter().all(|cutoff| online(&cutoff.key));
    let same_recovery = event.recovery == parent.recovery;
    let same_epoch = event.epoch == parent.epoch;
    let next_epoch = parent.epoch.checked_add(1) == Some(event.epoch);
    let ends_every_key = || {
        parent
            .keys
            .iter()
            .filter(|entry| entry.purpose != KeyPurpose::Control)
            .all(|entry| event.cutoffs.iter().any(|cutoff| cutoff.key == entry.key))
    };
    let by_type = match event.kind {
        EventType::Inception => false,
        EventType::Rotation => {
            same_epoch
                && same_recovery
                && event.keys.iter().all(|entry| {
                    Some(entry.suite) == parent_suite
                        && match parent.key(&entry.key) {
                            Some(kept) => kept == entry,
                            None => !occurs(&entry.key),
                        }
                })
        }
        EventType::Recovery => {
            let revealed = event.recovery_key.as_ref().map(|(key, _)| key.as_str());
            let fallback = event.keys.iter().any(|entry| entry.suite == Suite::SlhDsa);
            next_epoch
                && revealed == Some(parent.recovery.as_str())
                && !occurs(&event.recovery)
                && event.keys.iter().all(|entry| !occurs(&entry.key))
                && (!fallback
                    || event.reason == Some(RecoveryReason::AlgorithmFailure)
                    || parent_suite == Some(Suite::SlhDsa))
                && (event.reason != Some(RecoveryReason::KeyCompromise)
                    || event.history_cutoff.is_some()
                    || ends_every_key())
        }
        EventType::Deactivation => {
            let epoch_ok = if event.is_recovering() {
                next_epoch
            } else {
                same_epoch
            };
            epoch_ok && same_recovery && ends_every_key()
        }
    };
    common && by_type
}

/// The public key of a signer of an event that passed I2.
#[must_use]
pub fn signer_key<'a>(
    key: &str,
    event: &'a Event,
    parent: Option<&'a Event>,
) -> Option<(Suite, &'a [u8])> {
    let entry = |entry: &'a KeyEntry| (entry.suite, entry.public_key.as_slice());
    if let Some((revealed, public_key)) = &event.recovery_key {
        if revealed == key {
            return Some((Suite::SlhDsa, public_key));
        }
    }
    event
        .key(key)
        .or_else(|| parent.and_then(|parent| parent.key(key)))
        .map(entry)
}

/// The two cutoffs of a key (§5.8, §7.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cutoffs {
    /// The cutoff of the key.
    pub all: Option<Timestamp>,
    /// The cutoff without the entries whose reason is `retired`.
    pub without_retired: Option<Timestamp>,
}

/// The trusted log of one identity and root (§5.6).
#[derive(Clone, Debug, Default)]
pub struct Log {
    /// The state of the log; `None` when it is resolved.
    pub error: Option<Code>,
    /// `T(X, root)`.
    pub members: HashSet<usize>,
    /// Events of the path, root first.
    pub path: Vec<usize>,
    on_path: HashSet<usize>,
    /// Whether the pin is the head.
    pub pinned: bool,
    /// Whether a pin removed an alternative.
    pub conflict: bool,
    cutoffs: HashMap<String, Cutoffs>,
}

impl Log {
    /// The last event of the path of a resolved log.
    #[must_use]
    pub fn head(&self) -> Option<usize> {
        if self.error.is_none() {
            self.path.last().copied()
        } else {
            None
        }
    }

    /// True for an event of the path.
    #[must_use]
    pub fn is_on_path(&self, event: usize) -> bool {
        self.on_path.contains(&event)
    }

    /// The cutoffs of a key.
    #[must_use]
    pub fn cutoffs_of(&self, key: &str) -> Cutoffs {
        self.cutoffs.get(key).copied().unwrap_or_default()
    }
}

/// What the resolution of a log needs to know about events.
pub trait Events {
    /// The body of an event.
    fn event(&self, index: usize) -> Option<&Event>;
    /// The predecessor of an event.
    fn parent(&self, index: usize) -> Option<usize>;
    /// The events that name `index` as their predecessor.
    fn children(&self, index: usize) -> &[usize];
    /// The evidence bound of the copy used for lookups (§4.8).
    fn bound(&self, index: usize) -> Option<Timestamp>;
}

/// The path of §5.6, or `None` for CONFLICT.
struct Path {
    events: Vec<usize>,
    conflict: bool,
}

/// Resolves a log. `members` is `T`, `root` its root event and `pin` the pinned
/// head: `Some(None)` is a pin that names no record of the context.
#[must_use]
pub fn resolve(
    source: &dyn Events,
    members: HashSet<usize>,
    root: usize,
    pin: Option<Option<usize>>,
    policy: &Policy,
) -> Log {
    let mut log = Log {
        members,
        ..Log::default()
    };
    if log.members.is_empty() {
        log.error = Some(e::IDENTITY_LOG);
        return log;
    }
    let pin = match pin {
        None => None,
        Some(Some(pin)) if log.members.contains(&pin) => Some(pin),
        Some(_) => {
            log.error = Some(e::IDENTITY_PIN);
            return log;
        }
    };
    // `H` and its ancestors: the events that lead to `H`.
    let mut leads: HashSet<usize> = HashSet::new();
    let mut next = pin;
    while let Some(event) = next {
        if !leads.insert(event) {
            break;
        }
        next = source.parent(event);
    }
    let path = find_path(source, &log.members, root, &leads)
        .filter(|path| pin.is_none_or(|pin| path.events.contains(&pin)));
    let Some(path) = path else {
        log.error = Some(e::IDENTITY_FORK);
        return log;
    };
    if !authorised(source, &path.events, pin, policy) {
        log.error = Some(e::IDENTITY_POLICY);
        return log;
    }
    log.cutoffs = key_cutoffs(source, &path.events);
    log.on_path = path.events.iter().copied().collect();
    log.pinned = pin.is_some() && pin == path.events.last().copied();
    log.conflict = path.conflict;
    log.path = path.events;
    log
}

/// Keeps the alternative that leads to the pin, if there is one.
fn narrow(alternatives: &mut Vec<usize>, leads: &HashSet<usize>, conflict: &mut bool) {
    if let Some(chosen) = alternatives
        .iter()
        .copied()
        .find(|event| leads.contains(event))
    {
        *conflict |= alternatives.len() > 1;
        *alternatives = vec![chosen];
    }
}

fn find_path(
    source: &dyn Events,
    members: &HashSet<usize>,
    root: usize,
    leads: &HashSet<usize>,
) -> Option<Path> {
    let is_recovery = |index: usize| source.event(index).is_some_and(Event::is_recovering);
    let successors = |index: usize, recovery: bool| {
        source
            .children(index)
            .iter()
            .copied()
            .filter(move |child| members.contains(child) && is_recovery(*child) == recovery)
    };
    let mut events = vec![root];
    let mut conflict = false;
    let mut current = root;
    // One round per epoch; an event belongs to the set `A` of one round only.
    loop {
        let mut recoveries: Vec<usize> = Vec::new();
        let mut open = vec![current];
        while let Some(event) = open.pop() {
            recoveries.extend(successors(event, true));
            open.extend(successors(event, false));
        }
        narrow(&mut recoveries, leads, &mut conflict);
        match recoveries.as_slice() {
            [] => break,
            [recovery] => {
                let mut between = vec![*recovery];
                let mut event = source.parent(*recovery);
                while let Some(index) = event.filter(|index| *index != current) {
                    between.push(index);
                    event = source.parent(index);
                }
                between.reverse();
                events.append(&mut between);
                current = *recovery;
            }
            _ => return None,
        }
    }
    // No recovery follows any event that can still be reached.
    loop {
        let mut next: Vec<usize> = successors(current, false).collect();
        narrow(&mut next, leads, &mut conflict);
        match next.as_slice() {
            [] => return Some(Path { events, conflict }),
            [event] => {
                events.push(*event);
                current = *event;
            }
            _ => return None,
        }
    }
}

/// §5.7: every event of the path that is not settled passes the two suite tests
/// for its authorising signature.
fn authorised(source: &dyn Events, path: &[usize], pin: Option<usize>, policy: &Policy) -> bool {
    let last_recovery = path
        .iter()
        .rposition(|index| source.event(*index).is_some_and(Event::is_recovering));
    // Events before the last recovery and up to the pin are settled.
    let pinned = pin.and_then(|pin| path.iter().position(|index| *index == pin));
    let settled = |position: usize| {
        position == 0
            || last_recovery.is_some_and(|recovery| position < recovery)
            || pinned.is_some_and(|pinned| position <= pinned)
    };
    path.iter().enumerate().all(|(position, index)| {
        settled(position)
            || authorising_suite(source, *index)
                .is_some_and(|suite| policy.check_suite(suite, source.bound(*index)).is_ok())
    })
}

/// The suite of the authorising signature of an event; `None` for an inception,
/// which no signature authorises.
#[must_use]
pub fn authorising_suite(source: &dyn Events, index: usize) -> Option<Suite> {
    let event = source.event(index)?;
    match event.kind {
        EventType::Inception => None,
        _ if event.is_recovering() => Some(Suite::SlhDsa),
        EventType::Recovery => None,
        EventType::Rotation | EventType::Deactivation => source
            .parent(index)
            .and_then(|parent| source.event(parent))
            .and_then(Event::control)
            .map(|entry| entry.suite),
    }
}

/// The cutoffs of every key that the path lists or cuts off (§5.8).
fn key_cutoffs(source: &dyn Events, path: &[usize]) -> HashMap<String, Cutoffs> {
    let mut out: HashMap<String, Cutoffs> = HashMap::new();
    // From the head to the root: the history cutoffs of the later events.
    let mut for_all: Option<Timestamp> = None;
    let mut for_composite: Option<Timestamp> = None;
    for event in path.iter().rev().filter_map(|index| source.event(*index)) {
        for entry in &event.keys {
            let mut history = for_all;
            if entry.suite == Suite::Composite {
                history = earlier_of(history, for_composite);
            }
            let slot = out.entry(entry.key.clone()).or_default();
            slot.all = earlier_of(slot.all, history);
            slot.without_retired = earlier_of(slot.without_retired, history);
        }
        for cutoff in &event.cutoffs {
            let slot = out.entry(cutoff.key.clone()).or_default();
            slot.all = earlier_of(slot.all, Some(cutoff.at));
            if !cutoff.retired {
                slot.without_retired = earlier_of(slot.without_retired, Some(cutoff.at));
            }
        }
        let own = if event.reason == Some(RecoveryReason::AlgorithmFailure) {
            &mut for_composite
        } else {
            &mut for_all
        };
        *own = earlier_of(*own, event.history_cutoff);
    }
    out
}
