// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! `weave-record/2`, identity logs (§5): events, succession, forks, recovery,
//! pins, cutoffs, deactivation and fallback epochs.

mod v2_support;

use hyphaweave_verify::value::{Object, Value};
use v2_support::*;

/// The outcome of a target with the events of `states` as context.
fn run(policy: &Policy, rec: &Rec, states: &[&State]) -> Out {
    let context: Vec<&Rec> = states.iter().map(|state| &state.rec).collect();
    policy.record(rec, &context)
}

fn expect(policy: &Policy, rec: &Rec, states: &[&State], verdict: &str, error: Option<&str>) {
    let out = run(policy, rec, states);
    assert_eq!(out.only(), (verdict, error), "{}", rec.id());
}

const UNV: &str = "unverifiable";
const INV: &str = "invalid";

// --- single events ----------------------------------------------------------------

#[test]
fn an_anchored_inception_is_valid() {
    let ann = person(1);
    let out = run(&Policy::new(&[&ann]), &ann.rec, &[]);
    assert_eq!(out.only(), ("valid", None));
    let entry = out.entry(0);
    assert_eq!(entry.get_str("authentication"), Some("signed"));
    assert!(notices(entry).is_empty());
    let first = signature(entry, 0);
    assert_eq!(first.get("event"), Some(&Value::Null));
    assert_eq!(first.get("key_state"), Some(&Value::Null));
    assert_eq!(first.get("cutoff"), Some(&Value::Null));
    expect(
        &Policy::new(&[]),
        &ann.rec,
        &[],
        UNV,
        Some("E_IDENTITY_UNTRUSTED"),
    );
    // Another inception of the same id is another claim.
    let mut other = inception(2, "human");
    other.identity = ann.identity().to_owned();
    let other = other.build();
    let policy = Policy::new(&[&ann]);
    expect(&policy, &other.rec, &[&ann], UNV, Some("E_IDENTITY_LOG"));
    expect(
        &policy,
        &other.note("n"),
        &[&ann, &other],
        UNV,
        Some("E_IDENTITY_LOG"),
    );
    // Without the anchored inception there is no log at all.
    let out = run(&policy, &other.note("n"), &[&other]);
    assert_eq!(out.only(), (UNV, Some("E_IDENTITY_LOG")));
    assert_eq!(out.log(&ann).get_str("error"), Some("E_IDENTITY_LOG"));
}

/// The code of an event whose body has been edited and signed again.
fn edited(event: &Event, edit: impl Fn(&Object) -> Object) -> String {
    let body = edit(&event.body());
    let object = with(&event.envelope(), "body", body);
    let rec = sign_as(&object, "identity-event", &event.event_signers());
    let out = Policy::new(&[]).record(&rec, &[]);
    assert_eq!(out.only().0, INV);
    out.only().1.expect("code").to_owned()
}

#[test]
fn body_table_and_rules_of_a_single_event() {
    let event = recoverable(1).event;
    let set =
        |name: &'static str, value: Value| edited(&event, |body| with(body, name, value.clone()));
    for name in [
        "type",
        "class",
        "seq",
        "epoch",
        "prev",
        "keys",
        "recovery",
        "recovery_key",
        "reason",
        "cutoffs",
        "history_cutoff",
    ] {
        assert_eq!(
            edited(&event, |body| body.without(name)),
            "E_KIND_BODY_SCHEMA"
        );
    }
    assert_eq!(set("extra", 1.into()), "E_KIND_BODY_SCHEMA");
    assert_eq!(set("seq", 1024.into()), "E_KIND_BODY_SCHEMA");
    assert_eq!(set("epoch", (-1).into()), "E_KIND_BODY_SCHEMA");
    assert_eq!(set("type", "other".into()), "E_KIND_BODY_SCHEMA");
    assert_eq!(set("recovery", "x".into()), "E_KIND_BODY_SCHEMA");
    let unknown = format!("other:{}", "0".repeat(96));
    assert_eq!(set("recovery", unknown.into()), "E_SUITE_UNKNOWN");
    // The row of the inception.
    assert_eq!(set("seq", 1.into()), "E_IDENTITY_EVENT");
    assert_eq!(set("prev", nothing("p").into()), "E_IDENTITY_EVENT");
    assert_eq!(set("reason", "planned".into()), "E_IDENTITY_EVENT");
    assert_eq!(set("history_cutoff", PAST.into()), "E_IDENTITY_EVENT");
    assert_eq!(set("class", "agent".into()), "E_IDENTITY_EVENT");
    assert_eq!(set("type", "rotation".into()), "E_IDENTITY_EVENT");
    // A recovery key is an SLH-DSA key and never an ordinary one.
    assert_eq!(
        set("recovery", composite(99).id.as_str().into()),
        "E_IDENTITY_EVENT"
    );
    let cutoff = obj([
        ("at", PAST.into()),
        ("key", composite(12).id.as_str().into()),
        ("reason", "retired".into()),
    ]);
    assert_eq!(set("cutoffs", list([cutoff])), "E_IDENTITY_EVENT");
}

#[test]
fn keys_are_checked_against_their_ids() {
    let event = person(1).event;
    let key = |edit: &dyn Fn(&Object) -> Object| {
        edited(&event, |body| {
            let mut keys = body.get_array("keys").expect("keys").to_vec();
            keys[0] = edit(keys[0].as_object().expect("key")).into();
            with(body, "keys", keys)
        })
    };
    let other = hyphaweave_verify::b64::encode(&composite(99).public);
    assert_eq!(
        key(&|entry| with(entry, "public_key", other.as_str())),
        "E_KEY_ID"
    );
    assert_eq!(key(&|entry| with(entry, "public_key", "")), "E_KEY_ID");
    assert_eq!(key(&|entry| with(entry, "public_key", "=")), "E_KEY_ID");
    assert_eq!(
        key(&|entry| with(entry, "purpose", "other")),
        "E_KIND_BODY_SCHEMA"
    );
    // Two control keys, none, and an unsorted list.
    let mut two = event.clone();
    two.keys[1].purpose = "control";
    expect(
        &Policy::new(&[]),
        &two.build().rec,
        &[],
        INV,
        Some("E_IDENTITY_EVENT"),
    );
    let mut none = event.clone();
    none.keys[0].purpose = "record";
    expect(
        &Policy::new(&[]),
        &none.build().rec,
        &[],
        INV,
        Some("E_IDENTITY_EVENT"),
    );
    let reversed = edited(&event, |body| {
        let mut keys = body.get_array("keys").expect("keys").to_vec();
        keys.reverse();
        with(body, "keys", keys)
    });
    assert_eq!(reversed, "E_KIND_BODY_SCHEMA");
    // A control key has no end; an SLH-DSA key cannot start an identity.
    let mut ends = event.clone();
    ends.keys[0].valid_until = Some(FUTURE.to_owned());
    expect(
        &Policy::new(&[]),
        &ends.build().rec,
        &[],
        INV,
        Some("E_IDENTITY_EVENT"),
    );
    let mut fallback = event;
    fallback.keys[1].key = slh(20);
    fallback.signers[1] = slh(20);
    expect(
        &Policy::new(&[]),
        &fallback.build().rec,
        &[],
        INV,
        Some("E_IDENTITY_EVENT"),
    );
}

#[test]
fn an_inception_proves_possession_of_every_key() {
    let mut event = person(1).event;
    event.signers.pop();
    expect(
        &Policy::new(&[]),
        &event.build().rec,
        &[],
        INV,
        Some("E_IDENTITY_AUTH"),
    );
    let ann = person(1);
    let bad = ann.rec.with_signature(2, |sig| sig[3320] ^= 1);
    let policy = Policy::new(&[&ann]);
    expect(&policy, &bad, &[], INV, Some("E_SIG_ED25519"));
    // Such a root gives an empty tree; the good copy is preferred (§4.8).
    let note = ann.note("n");
    let out = policy.record(&note, &[&bad]);
    assert_eq!(out.only(), (UNV, Some("E_IDENTITY_LOG")));
    let out = policy.record(&note, &[&bad, &ann.rec]);
    assert_eq!(out.only(), ("valid", None));
}

// --- rotation ---------------------------------------------------------------------

#[test]
fn rotation_retires_a_key_without_distrust() {
    let ann = person(1);
    let next = ann.rotation(91).build();
    let policy = Policy::new(&[&ann]);
    let states = [&ann, &next];
    expect(&policy, &next.rec, &[&ann], "valid", None);
    let out = run(&policy, &ann.note("old"), &states);
    assert_eq!(out.only(), ("valid", None));
    assert!(notices(out.entry(0)).contains(&"N_KEY_RETIRED"));
    assert!(out.limitations().contains(&"L_RETIRED_KEY"));
    assert_eq!(out.log(&ann).get_i64("seq"), Some(1));
    let out = run(&policy, &next.note("new"), &states);
    assert_eq!(
        signature(out.entry(0), 0).get_str("key_state"),
        Some("current")
    );
    // The manifest key was kept, so it is current under both events.
    // A record that cites the new event for the old key is wrong.
    let mut signer = ann.signer("record");
    signer.event = Some(next.rec.digest.clone());
    let rec = sign(&ann.envelope("demo.note", "x", note_body()), &[signer]);
    expect(&policy, &rec, &states, INV, Some("E_SIGNER_KEY"));
    // The middle of a log is missing.
    let third = next.rotation(92).build();
    expect(&policy, &third.rec, &[&ann], UNV, Some("E_IDENTITY_LOG"));
    expect(
        &policy,
        &third.note("n"),
        &[&ann, &third],
        UNV,
        Some("E_IDENTITY_LOG"),
    );
    expect(
        &policy,
        &third.note("n"),
        &[&ann, &next, &third],
        "valid",
        None,
    );
}

#[test]
fn succession_rules_of_a_rotation() {
    let ann = person(1);
    let policy = Policy::new(&[&ann]);
    let check = |edit: &dyn Fn(&mut Event), code: &str| {
        let mut event = ann.rotation(91);
        edit(&mut event);
        expect(&policy, &event.build().rec, &[&ann], INV, Some(code));
    };
    let succession = "E_IDENTITY_SUCCESSION";
    check(&|event| event.seq = 2, succession);
    check(&|event| event.epoch = 1, succession);
    check(&|event| event.class = "organization", succession);
    // A rotation never changes the recovery commitment.
    check(&|event| event.recovery = unused_recovery(7), succession);
    // A kept key keeps its entry.
    check(
        &|event| event.keys[2].valid_until = Some(FUTURE.to_owned()),
        succession,
    );
    check(
        &|event| event.cutoffs = vec![(composite(99).id.clone(), PAST, "retired")],
        succession,
    );
    check(&|event| event.keys[1].key = slh(20), "E_IDENTITY_EVENT");
    // Signers: too few, too many, a wrong control key.
    let auth = "E_IDENTITY_AUTH";
    check(&|event| event.signers.truncate(1), auth);
    check(&|event| event.signers.push(ann.key("record")), auth);
    check(&|event| event.signers[0] = composite(99), auth);
    let bad = ann.rotation(91).build().rec;
    for index in 0..2 {
        let bad = bad.with_signature(index, |sig| sig[7] ^= 1);
        expect(&policy, &bad, &[&ann], INV, Some("E_SIG_MLDSA"));
    }
    // A key that was removed does not come back.
    let second = ann.rotation(91).build();
    let mut third = second.rotation(91);
    third.keys[1].key = ann.key("record");
    third.signers = vec![second.key("control"), ann.key("record")];
    expect(
        &policy,
        &third.build().rec,
        &[&ann, &second],
        INV,
        Some(succession),
    );
}

#[test]
fn a_fork_is_never_valid_until_a_pin_decides() {
    let ann = person(1);
    let left = ann.rotation(91).build();
    let right = ann.rotation(92).build();
    let states = [&ann, &left, &right];
    let policy = Policy::new(&[&ann]);
    for rec in [&ann.note("a"), &left.note("l"), &right.note("r"), &left.rec] {
        let out = run(&policy, rec, &states);
        assert_eq!(out.only(), (UNV, Some("E_IDENTITY_FORK")));
        assert_eq!(out.log(&ann).get("head"), Some(&Value::Null));
    }
    let pinned = policy.clone().pin(&left);
    let out = run(&pinned, &left.note("l"), &states);
    assert_eq!(out.only(), ("valid", None));
    assert_eq!(out.log(&ann).get_bool("conflict"), Some(true));
    assert_eq!(out.log(&ann).get_bool("pinned"), Some(true));
    assert!(out.limitations().contains(&"L_IDENTITY_CONFLICT"));
    assert!(!out.limitations().contains(&"L_IDENTITY_FRESHNESS"));
    let superseded = Some("E_IDENTITY_SUPERSEDED");
    expect(&pinned, &right.note("r"), &states, INV, superseded);
    // The other event itself stays what it is.
    let out = run(&pinned, &right.rec, &states);
    assert_eq!(out.only(), ("valid", None));
    assert!(notices(out.entry(0)).contains(&"N_EVENT_SUPERSEDED"));
    // A pin at the root does not decide between its successors.
    let root = policy.pin(&ann);
    expect(
        &root,
        &left.note("l"),
        &states,
        UNV,
        Some("E_IDENTITY_FORK"),
    );
}

#[test]
fn a_pin_detects_an_older_log() {
    let ann = person(1);
    let next = ann.rotation(91).build();
    let third = next.rotation(92).build();
    let policy = Policy::new(&[&ann]).pin(&next);
    let note = ann.note("n");
    expect(&policy, &note, &[&ann], UNV, Some("E_IDENTITY_PIN"));
    let out = run(&policy, &note, &[&ann, &next]);
    assert_eq!(out.only(), ("valid", None));
    assert_eq!(out.log(&ann).get_bool("pinned"), Some(true));
    // Events after the pin are still accepted.
    let out = run(&policy, &third.note("m"), &[&ann, &next, &third]);
    assert_eq!(out.only(), ("valid", None));
    assert_eq!(out.log(&ann).get_bool("pinned"), Some(false));
    assert_eq!(out.log(&ann).get_str("head"), Some(&*third.rec.digest));
}

// --- recovery ---------------------------------------------------------------------

#[test]
fn a_recovery_beats_every_rotation() {
    let ann = recoverable(1);
    let left = ann.rotation(91).build();
    let right = ann.rotation(92).build();
    let far = left.rotation(93).build();
    let back = ann
        .recovery(1, 5, "key-compromise", unused_recovery(5))
        .build();
    let policy = Policy::new(&[&ann]);
    let states = [&ann, &left, &right, &far, &back];
    let out = run(&policy, &back.note("new"), &states);
    assert_eq!(out.only(), ("valid", None));
    assert_eq!(out.log(&ann).get_i64("epoch"), Some(1));
    assert_eq!(out.log(&ann).get_bool("conflict"), Some(false));
    let superseded = Some("E_IDENTITY_SUPERSEDED");
    for state in [&left, &right, &far] {
        expect(&policy, &state.note("x"), &states, INV, superseded);
        let out = run(&policy, &state.rec, &states);
        assert_eq!(out.only(), ("valid", None));
        assert!(notices(out.entry(0)).contains(&"N_EVENT_SUPERSEDED"));
    }
    expect(&policy, &ann.note("old"), &states, "valid", None);
    // Before the recovery arrives the thief's branch is what is there.
    expect(&policy, &left.note("x"), &[&ann, &left], "valid", None);
    // A pin never makes a rotation win over a recovery.
    for pinned in [&left, &far] {
        let policy = Policy::new(&[&ann]).pin(pinned);
        expect(
            &policy,
            &left.note("x"),
            &states,
            UNV,
            Some("E_IDENTITY_FORK"),
        );
        expect(
            &policy,
            &back.note("x"),
            &states,
            UNV,
            Some("E_IDENTITY_FORK"),
        );
    }
    // A recovery from a later event keeps what is before it.
    let late = far
        .recovery(1, 5, "key-compromise", unused_recovery(5))
        .build();
    let states = [&ann, &left, &right, &far, &late];
    expect(&policy, &far.note("x"), &states, "valid", None);
    expect(&policy, &right.note("x"), &states, INV, superseded);
}

#[test]
fn a_reused_recovery_key_is_a_conflict() {
    let ann = recoverable(1);
    let first = ann
        .recovery(1, 5, "key-compromise", unused_recovery(5))
        .build();
    let second = ann
        .recovery(1, 6, "key-compromise", unused_recovery(6))
        .build();
    let after = first.rotation(91).build();
    let states = [&ann, &first, &second, &after];
    let policy = Policy::new(&[&ann]);
    for state in [&ann, &first, &second] {
        expect(
            &policy,
            &state.note("x"),
            &states,
            UNV,
            Some("E_IDENTITY_FORK"),
        );
    }
    for pin in [&first, &after] {
        let policy = policy.clone().pin(pin);
        let out = run(&policy, &after.note("x"), &states);
        assert_eq!(out.only(), ("valid", None));
        assert_eq!(out.log(&ann).get_bool("conflict"), Some(true));
        let superseded = Some("E_IDENTITY_SUPERSEDED");
        expect(&policy, &second.note("x"), &states, INV, superseded);
    }
    // The used recovery key is never committed to again.
    let back = ann.recovery(1, 5, "planned", slh(1).id.clone()).build();
    expect(&policy, &back.rec, &[&ann], INV, Some("E_IDENTITY_EVENT"));
    let again = first.recovery(1, 6, "planned", unused_recovery(7)).build();
    expect(
        &policy,
        &again.rec,
        &[&ann, &first],
        INV,
        Some("E_IDENTITY_SUCCESSION"),
    );
}

#[test]
fn succession_rules_of_a_recovery() {
    let ann = recoverable(1);
    let policy = Policy::new(&[&ann]);
    let check = |edit: &dyn Fn(&mut Event), code: &str| {
        let mut event = ann.recovery(1, 5, "planned", unused_recovery(5));
        edit(&mut event);
        expect(&policy, &event.build().rec, &[&ann], INV, Some(code));
    };
    check(&|event| event.epoch = 2, "E_IDENTITY_SUCCESSION");
    // Another key than the committed one.
    check(
        &|event| {
            event.recovery_key = Some(slh(2));
            event.signers.pop();
            event.signers.push(slh(2));
        },
        "E_IDENTITY_SUCCESSION",
    );
    // An old ordinary key is not taken over.
    check(
        &|event| {
            event.keys[1].key = ann.key("record");
            event.signers[1] = ann.key("record");
        },
        "E_IDENTITY_SUCCESSION",
    );
    // §5.4: a recovery from a compromise states a cutoff for every online key.
    check(
        &|event| event.reason = Some("key-compromise"),
        "E_IDENTITY_SUCCESSION",
    );
    check(&|event| event.reason = None, "E_IDENTITY_EVENT");
    check(&|event| event.recovery_key = None, "E_IDENTITY_EVENT");
    // The recovery signature is required, and no old key may stand in for it.
    check(
        &|event| {
            event.signers.pop();
        },
        "E_IDENTITY_AUTH",
    );
    check(
        &|event| {
            event.signers.pop();
            event.signers.push(ann.key("control"));
        },
        "E_IDENTITY_AUTH",
    );
    let good = ann
        .recovery(1, 5, "key-compromise", unused_recovery(5))
        .build();
    let index = good
        .rec
        .object
        .get_array("signers")
        .expect("signers")
        .iter()
        .position(|entry| {
            entry
                .as_object()
                .and_then(|entry| entry.get_str("key"))
                .is_some_and(|key| key.starts_with(SLH))
        })
        .expect("recovery signer");
    let bad = good.rec.with_signature(index, |sig| sig[9] ^= 1);
    expect(&policy, &bad, &[&ann], INV, Some("E_SIG_SLHDSA"));
    // The damaged copy does not hide the recovery (§4.8).
    let left = ann.rotation(91).build();
    let context = [&ann.rec, &bad, &left.rec, &good.rec];
    let out = policy.record(&left.note("x"), &context);
    assert_eq!(out.only(), (INV, Some("E_IDENTITY_SUPERSEDED")));
}

#[test]
fn cutoffs_of_keys() {
    let ann = recoverable(1);
    let policy = Policy::new(&[&ann]);
    let old = ann.key("record").id.clone();
    let rotated = |at: &'static str| {
        let mut event = ann.rotation(91);
        event.cutoffs = vec![(old.clone(), at, "compromised")];
        event.build()
    };
    let note = ann.note("n");
    let past = rotated(PAST);
    let out = run(&policy, &note, &[&ann, &past]);
    assert_eq!(out.only(), (UNV, Some("E_KEY_CUTOFF")));
    assert_eq!(signature(out.entry(0), 0).get_str("cutoff"), Some(PAST));
    assert_eq!(
        signature(out.entry(0), 0).get_str("key_state"),
        Some("retired")
    );
    let future = rotated(FUTURE);
    let out = run(&policy, &note, &[&ann, &future]);
    assert_eq!(out.only(), ("valid", None));
    assert_eq!(signature(out.entry(0), 0).get_str("cutoff"), Some(FUTURE));
    // A backdated claim changes nothing.
    let object = ann.envelope("demo.note", "b", note_body());
    let early = ann.sign(&with(&object, "recorded_at", "2020-01-01T00:00:00.000Z"));
    expect(&policy, &early, &[&ann, &past], UNV, Some("E_KEY_CUTOFF"));
    // A recovery supersedes the cutoff of the event it undoes.
    let back = ann.recovery(1, 5, "planned", unused_recovery(5)).build();
    expect(&policy, &note, &[&ann, &past, &back], "valid", None);
    // `history_cutoff` covers every earlier key.
    let mut event = ann.recovery(1, 5, "key-compromise", unused_recovery(5));
    event.history_cutoff = Some(PAST);
    let all = event.build();
    expect(&policy, &note, &[&ann, &all], UNV, Some("E_KEY_CUTOFF"));
    expect(&policy, &all.note("m"), &[&ann, &all], "valid", None);
}

#[test]
fn keys_expire() {
    let mut event = inception(1, "human");
    event.keys[1].valid_until = Some(PAST.to_owned());
    let ann = event.build();
    let policy = Policy::new(&[&ann]);
    expect(&policy, &ann.note("n"), &[&ann], UNV, Some("E_KEY_EXPIRED"));
    let mut earlier = policy;
    earlier.evaluation_time = RECORDED.to_owned();
    expect(&earlier, &ann.note("n"), &[&ann], "valid", None);
}

#[test]
fn deactivation_ends_the_log() {
    let ann = recoverable(1);
    let policy = Policy::new(&[&ann]);
    let end = ann.deactivation(PAST).build();
    let out = run(&policy, &end.rec, &[&ann]);
    assert_eq!(out.only(), ("valid", None));
    assert_eq!(out.log(&ann).get_str("head"), Some(&*end.rec.digest));
    expect(
        &policy,
        &ann.note("n"),
        &[&ann, &end],
        UNV,
        Some("E_KEY_CUTOFF"),
    );
    let late = ann.deactivation(FUTURE).build();
    let out = run(&policy, &ann.note("n"), &[&ann, &late]);
    assert_eq!(out.only(), ("valid", None));
    assert!(notices(out.entry(0)).contains(&"N_KEY_RETIRED"));
    // Every online key needs a cutoff.
    let mut event = ann.deactivation(PAST);
    event.cutoffs.pop();
    expect(
        &policy,
        &event.build().rec,
        &[&ann],
        INV,
        Some("E_IDENTITY_SUCCESSION"),
    );
    // Nothing follows a deactivation.
    let mut after = end.rotation_after_end(&ann);
    after.epoch = ann.event.epoch;
    let after = after.build();
    expect(
        &policy,
        &after.rec,
        &[&ann, &end],
        INV,
        Some("E_IDENTITY_SUCCESSION"),
    );
    // A thief's deactivation is undone by a recovery before it.
    let back = ann
        .recovery(1, 5, "key-compromise", unused_recovery(5))
        .build();
    expect(
        &policy,
        &back.note("n"),
        &[&ann, &end, &back],
        "valid",
        None,
    );
    // A deactivation and a rotation are a fork too.
    let other = ann.rotation(91).build();
    expect(
        &policy,
        &other.note("n"),
        &[&ann, &end, &other],
        UNV,
        Some("E_IDENTITY_FORK"),
    );
}

/// Continues a deactivated log with the keys of its predecessor.
trait AfterEnd {
    fn rotation_after_end(&self, before: &State) -> Event;
}

impl AfterEnd for State {
    fn rotation_after_end(&self, before: &State) -> Event {
        let mut event = before.rotation(91);
        event.seq = self.event.seq + 1;
        event.prev = Some(self.rec.digest.clone());
        event
    }
}

// --- failure of the composite suite -------------------------------------------------

/// A recovery into a fallback epoch: SLH-DSA control and record keys.
fn fallback(ann: &State) -> State {
    let mut event = ann.recovery(1, 5, "algorithm-failure", unused_recovery(5));
    event.keys = [("control", 21), ("record", 22)]
        .into_iter()
        .map(|(purpose, number)| Entry {
            key: slh(number),
            purpose,
            valid_until: None,
        })
        .collect();
    event.history_cutoff = Some(PAST);
    event.signers = vec![slh(1), slh(21), slh(22)];
    event.build()
}

#[test]
fn recovery_from_the_failure_of_the_composite_suite() {
    let ann = recoverable(1);
    let next = ann.rotation(91).build();
    let safe = fallback(&next);
    let forged = next.rotation(92).build();
    let mut policy = Policy::new(&[&ann]);
    policy.composite = ("prohibited", None);
    let states = [&ann, &next, &safe, &forged];
    let out = run(&policy, &safe.note("n"), &states);
    assert_eq!(out.only(), ("valid", None));
    assert_eq!(out.entry(0).get_str("quantum"), Some("hash-based"));
    let superseded = Some("E_IDENTITY_SUPERSEDED");
    expect(&policy, &forged.note("f"), &states, INV, superseded);
    expect(
        &policy,
        &next.note("o"),
        &states,
        UNV,
        Some("E_SUITE_PROHIBITED"),
    );
    // Without the recovery the rotation is not settled.
    let out = run(&policy, &next.note("o"), &[&ann, &next]);
    assert_eq!(out.only(), (UNV, Some("E_IDENTITY_POLICY")));
    // A pin settles it, but not the signatures of the suite.
    let pinned = policy.clone().pin(&next);
    expect(
        &pinned,
        &next.note("o"),
        &[&ann, &next],
        UNV,
        Some("E_SUITE_PROHIBITED"),
    );
    // With the suite still approved, `history_cutoff` asks for evidence.
    let approved = Policy::new(&[&ann]);
    expect(
        &approved,
        &next.note("o"),
        &states,
        UNV,
        Some("E_KEY_CUTOFF"),
    );
    // Rotation inside the fallback epoch stays in the suite.
    let mut event = safe.rotation(91);
    event.keys[1].key = slh(23);
    event.signers = vec![slh(21), slh(23)];
    let inside = event.build();
    let states = [&ann, &next, &safe, &inside];
    expect(&policy, &inside.note("n"), &states, "valid", None);
    let mixed = {
        let mut event = safe.rotation(91);
        event.keys = person(7).event.keys;
        event.signers = event.keys.iter().map(|entry| entry.key.clone()).collect();
        event.signers.push(slh(21));
        event.build()
    };
    expect(
        &approved,
        &mixed.rec,
        &states,
        INV,
        Some("E_IDENTITY_SUCCESSION"),
    );
}

#[test]
fn fallback_needs_its_reason() {
    let ann = recoverable(1);
    let policy = Policy::new(&[&ann]);
    let mut event = fallback(&ann).event;
    event.reason = Some("key-compromise");
    expect(
        &policy,
        &event.build().rec,
        &[&ann],
        INV,
        Some("E_IDENTITY_SUCCESSION"),
    );
    // The reason needs SLH-DSA keys and a history cutoff.
    let mut event = ann.recovery(1, 5, "algorithm-failure", unused_recovery(5));
    event.history_cutoff = Some(PAST);
    expect(
        &policy,
        &event.build().rec,
        &[&ann],
        INV,
        Some("E_IDENTITY_EVENT"),
    );
    let mut event = fallback(&ann).event;
    event.history_cutoff = None;
    expect(
        &policy,
        &event.build().rec,
        &[&ann],
        INV,
        Some("E_IDENTITY_EVENT"),
    );
}

#[test]
fn an_unsettled_recovery_needs_its_suite() {
    let ann = recoverable(1);
    let back = ann
        .recovery(1, 5, "key-compromise", unused_recovery(5))
        .build();
    let mut policy = Policy::new(&[&ann]);
    policy.slh = ("prohibited", None);
    let states = [&ann, &back];
    expect(
        &policy,
        &back.note("n"),
        &states,
        UNV,
        Some("E_IDENTITY_POLICY"),
    );
    expect(&policy.pin(&back), &back.note("n"), &states, "valid", None);
    let mut policy = Policy::new(&[&ann]);
    policy.slh = ("deprecated", None);
    let out = run(&policy, &back.rec, &[&ann]);
    assert_eq!(out.only(), ("valid", None));
    assert_eq!(notices(out.entry(0)), ["N_SUITE_DEPRECATED"]);
    let out = run(&policy, &ann.rec, &[]);
    assert!(notices(out.entry(0)).is_empty());
}

#[test]
fn long_logs_need_no_deep_stack() {
    // The keys stay, so every event needs only the control signature.
    let ann = person(1);
    let mut log = vec![ann.clone()];
    for _ in 0..300 {
        let last = log.last().expect("event");
        let mut event = last.rotation(91);
        event.keys = last.event.keys.clone();
        event.signers.truncate(1);
        log.push(event.build());
    }
    let last = log.last().expect("event").clone();
    let policy = Policy::new(&[&ann]);
    let target = last.note("n");
    let context: Vec<&Rec> = log.iter().rev().map(|state| &state.rec).collect();
    let options = policy.options(&context);
    let bytes = target.bytes.clone();
    let report = std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(move || hyphaweave_verify::v2::verify_record(&bytes, &options))
        .expect("thread")
        .join()
        .expect("no overflow");
    assert_eq!(report.verdict().name(), "valid");
}
