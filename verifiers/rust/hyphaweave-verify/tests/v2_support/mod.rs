// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Material for the `weave-record/2` tests: keys, identity logs, records,
//! containers and time-stamp tokens that the tests sign themselves.
//!
//! Every construction is written out here from the specification instead of
//! being taken from the module under test, so a wrong prefix, order or length
//! in the verifier cannot cancel out. All keys come from small public numbers
//! and are test keys only.
#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, OnceLock};

use hyphaweave_verify::json::{canonical_object_bytes, canonical_value_bytes};
use hyphaweave_verify::v2::{verify_container, verify_record, Options};
use hyphaweave_verify::value::{Object, Value};
use hyphaweave_verify::{b64, der, ed25519, ContainerInput};
use ml_dsa::MlDsa65;
use sha2::{Digest, Sha384, Sha512};
use slh_dsa::Sha2_192s;

pub mod tsa;

pub const COMPOSITE: &str = "mldsa65-ed25519-sha512";
pub const SLH: &str = "slhdsa-sha2-192s";
/// `evaluation_time` of [`Policy::new`].
pub const NOW: &str = "2027-01-01T00:00:00.000Z";
/// `recorded_at` of every record.
pub const RECORDED: &str = "2026-06-01T00:00:00.000Z";
pub const FUTURE: &str = "2030-01-01T00:00:00.000Z";
pub const PAST: &str = "2026-07-01T00:00:00.000Z";

// --- values ---------------------------------------------------------------------

pub fn object<const N: usize>(members: [(&str, Value); N]) -> Object {
    members
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value))
        .collect()
}

pub fn obj<const N: usize>(members: [(&str, Value); N]) -> Value {
    Value::Object(object(members))
}

pub fn list(items: impl IntoIterator<Item = Value>) -> Value {
    Value::Array(items.into_iter().collect())
}

/// A copy with the member `name` set: replaced if it exists, added if not.
pub fn with(object: &Object, name: &str, value: impl Into<Value>) -> Object {
    // `Object::insert` appends, whatever the names already there.
    let mut out = object.without(name);
    out.insert(name, value);
    out
}

/// Sets a member of a nested object.
pub fn with_in(object: &Object, outer: &str, name: &str, value: impl Into<Value>) -> Object {
    let inner = with(object.get_object(outer).expect(outer), name, value);
    with(object, outer, inner)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn sha384(parts: &[&[u8]]) -> Vec<u8> {
    let mut hasher = Sha384::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().to_vec()
}

pub fn sha512(parts: &[&[u8]]) -> Vec<u8> {
    let mut hasher = Sha512::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().to_vec()
}

/// `D(purpose, x)`.
pub fn d(purpose: &str, input: &[u8]) -> String {
    let prefix = format!("weave-record/2/{purpose}\n");
    format!("sha384:{}", hex(&sha384(&[prefix.as_bytes(), input])))
}

pub fn plain(input: &[u8]) -> String {
    format!("sha384:{}", hex(&sha384(&[input])))
}

/// Some digest string that names nothing.
pub fn nothing(name: &str) -> String {
    plain(name.as_bytes())
}

// --- keys -----------------------------------------------------------------------

enum Secret {
    Composite(Box<ml_dsa::SigningKey<MlDsa65>>, [u8; 32]),
    Slh(Box<slh_dsa::SigningKey<Sha2_192s>>),
}

pub struct Key {
    pub suite: &'static str,
    pub id: String,
    pub public: Vec<u8>,
    secret: Secret,
}

fn key_id(suite: &str, public: &[u8]) -> String {
    let prefix = b"weave-record/2/key-id\n";
    format!(
        "{suite}:{}",
        hex(&sha384(&[prefix, suite.as_bytes(), b"\n", public]))
    )
}

fn seed(label: &str, number: u32) -> [u8; 32] {
    let digest = sha384(&[label.as_bytes(), &number.to_be_bytes()]);
    digest[..32].try_into().expect("32 octets")
}

type Keys = Mutex<HashMap<(&'static str, u32), Arc<Key>>>;

fn cached(suite: &'static str, number: u32, make: impl FnOnce() -> Key) -> Arc<Key> {
    static KEYS: OnceLock<Keys> = OnceLock::new();
    let keys = KEYS.get_or_init(Keys::default);
    if let Some(key) = keys.lock().expect("keys").get(&(suite, number)) {
        return Arc::clone(key);
    }
    let key = Arc::new(make());
    keys.lock()
        .expect("keys")
        .insert((suite, number), Arc::clone(&key));
    key
}

/// Composite key number `number`.
pub fn composite(number: u32) -> Arc<Key> {
    cached(COMPOSITE, number, || {
        let lattice =
            ml_dsa::SigningKey::<MlDsa65>::from_seed(&seed("v2 test ml-dsa", number).into());
        let curve = seed("v2 test ed25519", number);
        let mut public = lattice
            .expanded_key()
            .verifying_key()
            .encode()
            .as_slice()
            .to_vec();
        public.extend_from_slice(&ed25519::public_key_from_seed(&curve));
        assert_eq!(public.len(), 1984);
        Key {
            suite: COMPOSITE,
            id: key_id(COMPOSITE, &public),
            public,
            secret: Secret::Composite(Box::new(lattice), curve),
        }
    })
}

/// SLH-DSA key number `number`.
pub fn slh(number: u32) -> Arc<Key> {
    cached(SLH, number, || {
        let seeds = ["a", "b", "c"].map(|part| {
            let label = format!("v2 test slh-dsa {part}");
            sha384(&[label.as_bytes(), &number.to_be_bytes()])[..24].to_vec()
        });
        let key =
            slh_dsa::SigningKey::<Sha2_192s>::slh_keygen_internal(&seeds[0], &seeds[1], &seeds[2]);
        let public = key.as_ref().to_bytes().as_slice().to_vec();
        assert_eq!(public.len(), 48);
        Key {
            suite: SLH,
            id: key_id(SLH, &public),
            public,
            secret: Secret::Slh(Box::new(key)),
        }
    })
}

/// A recovery commitment for an identity that never recovers in its test.
pub fn unused_recovery(number: u32) -> String {
    format!(
        "{SLH}:{}",
        hex(&sha384(&[b"unused", &number.to_be_bytes()]))
    )
}

/// `M'` of RFC 10073.
pub fn composite_input(message: &[u8]) -> Vec<u8> {
    let mut out = b"CompositeAlgorithmSignatures2025COMPSIG-MLDSA65-Ed25519-SHA512\0".to_vec();
    out.extend_from_slice(&sha512(&[message]));
    out
}

impl Key {
    /// Signs `message` as the suite says.
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        match &self.secret {
            Secret::Composite(..) => {
                let input = composite_input(message);
                self.sign_parts(&input, b"COMPSIG-MLDSA65-Ed25519-SHA512", &input)
            }
            Secret::Slh(key) => {
                // Slow, and the same event is often signed by several tests.
                type Cache = Mutex<HashMap<(String, Vec<u8>), Vec<u8>>>;
                static SIGNATURES: OnceLock<Cache> = OnceLock::new();
                let cache = SIGNATURES.get_or_init(Cache::default);
                let name = (self.id.clone(), message.to_vec());
                if let Some(value) = cache.lock().expect("cache").get(&name) {
                    return value.clone();
                }
                let value = key
                    .try_sign_with_context(message, b"weave-record/2", None)
                    .expect("sign")
                    .to_vec();
                cache.lock().expect("cache").insert(name, value.clone());
                value
            }
        }
    }

    /// A second valid composite signature of a message: the ML-DSA half with
    /// other randomness.
    pub fn sign_hedged(&self, message: &[u8]) -> Vec<u8> {
        let Secret::Composite(key, _) = &self.secret else {
            panic!("composite only");
        };
        let input = composite_input(message);
        let context = b"COMPSIG-MLDSA65-Ed25519-SHA512";
        // FIPS 204 Algorithm 2: M' = 0 || |ctx| || ctx || M.
        let head = [0, 30];
        let hedged = key
            .expanded_key()
            .sign_internal(&[&head, context, &input], &[7; 32].into());
        let mut out = self.sign(message);
        out[..3309].copy_from_slice(hedged.encode().as_slice());
        out
    }

    /// The two components of a composite over chosen inputs.
    pub fn sign_parts(&self, lattice: &[u8], context: &[u8], curve: &[u8]) -> Vec<u8> {
        let Secret::Composite(key, seed) = &self.secret else {
            panic!("composite only");
        };
        let mut out = key
            .expanded_key()
            .sign_deterministic(lattice, context)
            .expect("sign")
            .encode()
            .as_slice()
            .to_vec();
        out.extend_from_slice(&ed25519::sign(seed, curve));
        assert_eq!(out.len(), 3373);
        out
    }

    /// The seed of the Ed25519 component.
    pub fn curve_seed(&self) -> [u8; 32] {
        match &self.secret {
            Secret::Composite(_, seed) => *seed,
            Secret::Slh(_) => panic!("composite only"),
        }
    }
}

/// `M` of §3.2.
pub fn message(purpose: &str, key: &Key, identity: &str, event: &str, digest: &str) -> Vec<u8> {
    format!(
        "weave-record/2/signature\n{purpose}\n{}\n{identity}\n{event}\n{}\n{digest}",
        key.suite, key.id
    )
    .into_bytes()
}

// --- records --------------------------------------------------------------------

/// A finished record file.
#[derive(Clone, Debug)]
pub struct Rec {
    pub object: Object,
    pub digest: String,
    pub bytes: Vec<u8>,
}

impl Rec {
    /// A record whose `sigs` are already in the object.
    pub fn from_object(object: Object) -> Self {
        Self {
            digest: d("record", &canonical_object_bytes(&object.without("sigs"))),
            bytes: canonical_object_bytes(&object),
            object,
        }
    }

    pub fn file_digest(&self) -> String {
        d("file", &self.bytes)
    }

    pub fn id(&self) -> &str {
        self.object.get_str("id").expect("id")
    }

    pub fn kind(&self) -> &str {
        self.object.get_str("kind").expect("kind")
    }

    /// The reference to this record.
    pub fn reference(&self) -> Value {
        obj([
            ("digest", self.digest.as_str().into()),
            ("id", self.id().into()),
            ("origin", self.object.get("origin").expect("origin").clone()),
        ])
    }

    /// The same record with other signature values: `edit` changes the octets.
    pub fn with_signature(&self, index: usize, edit: impl Fn(&mut Vec<u8>)) -> Self {
        let mut sigs = self.object.get_array("sigs").expect("sigs").to_vec();
        let entry = sigs[index].as_object().expect("entry").clone();
        let mut value = b64::decode(entry.get_str("value").expect("value")).expect("b64");
        edit(&mut value);
        sigs[index] = with(&entry, "value", b64::encode(&value)).into();
        Self::from_object(with(&self.object, "sigs", sigs))
    }
}

/// Who signs: identity, cited event and key.
#[derive(Clone)]
pub struct Signer {
    pub identity: String,
    pub event: Option<String>,
    pub key: Arc<Key>,
}

fn sorted(signers: &[Signer]) -> Vec<Signer> {
    let mut signers = signers.to_vec();
    signers.sort_by(|left, right| left.key.id.cmp(&right.key.id));
    signers
}

fn signers_value(signers: &[Signer]) -> Value {
    list(signers.iter().map(|signer| {
        obj([
            ("event", signer.event.clone().into()),
            ("identity", signer.identity.as_str().into()),
            ("key", signer.key.id.as_str().into()),
        ])
    }))
}

fn sigs_value(signers: &[Signer], purpose: &str, digest: &str) -> Value {
    list(signers.iter().map(|signer| {
        let event = signer.event.as_deref().unwrap_or("-");
        let message = message(purpose, &signer.key, &signer.identity, event, digest);
        obj([
            ("key", signer.key.id.as_str().into()),
            ("value", b64::encode(&signer.key.sign(&message)).into()),
        ])
    }))
}

/// Adds `signers` and `sigs` to a record.
pub fn sign_as(object: &Object, purpose: &str, signers: &[Signer]) -> Rec {
    let signers = sorted(signers);
    let object = with(object, "signers", signers_value(&signers));
    let digest = d("record", &canonical_object_bytes(&object.without("sigs")));
    Rec::from_object(with(
        &object,
        "sigs",
        sigs_value(&signers, purpose, &digest),
    ))
}

pub fn sign(object: &Object, signers: &[Signer]) -> Rec {
    sign_as(object, "record", signers)
}

/// A record without signers.
pub fn unsigned(object: &Object) -> Rec {
    sign(object, &[])
}

// --- identities -------------------------------------------------------------------

/// One entry of `keys`.
#[derive(Clone)]
pub struct Entry {
    pub key: Arc<Key>,
    pub purpose: &'static str,
    pub valid_until: Option<String>,
}

/// An identity event before it is signed, with the material to sign it.
#[derive(Clone)]
pub struct Event {
    pub identity: String,
    pub class: &'static str,
    pub kind: &'static str,
    pub seq: i64,
    pub epoch: i64,
    pub prev: Option<String>,
    pub keys: Vec<Entry>,
    pub recovery: String,
    pub recovery_key: Option<Arc<Key>>,
    pub reason: Option<&'static str>,
    /// Key id, instant and reason.
    pub cutoffs: Vec<(String, &'static str, &'static str)>,
    pub history_cutoff: Option<&'static str>,
    pub signers: Vec<Arc<Key>>,
    /// Distinguishes events with the same content.
    pub id: String,
}

/// A signed event with the state it describes.
#[derive(Clone)]
pub struct State {
    pub event: Event,
    pub rec: Rec,
}

pub fn identity_id(number: u32) -> String {
    format!("weave-id:{}", hex(&seed("v2 test identity", number)))
}

impl Event {
    pub fn body(&self) -> Object {
        let mut keys = self.keys.clone();
        keys.sort_by(|left, right| left.key.id.cmp(&right.key.id));
        let mut cutoffs = self.cutoffs.clone();
        cutoffs.sort();
        object([
            ("class", self.class.into()),
            (
                "cutoffs",
                list(cutoffs.iter().map(|(key, at, reason)| {
                    obj([
                        ("at", (*at).into()),
                        ("key", key.as_str().into()),
                        ("reason", (*reason).into()),
                    ])
                })),
            ),
            ("epoch", self.epoch.into()),
            ("history_cutoff", self.history_cutoff.into()),
            (
                "keys",
                list(keys.iter().map(|entry| {
                    obj([
                        ("key", entry.key.id.as_str().into()),
                        ("public_key", b64::encode(&entry.key.public).into()),
                        ("purpose", entry.purpose.into()),
                        ("valid_until", entry.valid_until.clone().into()),
                    ])
                })),
            ),
            ("prev", self.prev.clone().into()),
            ("reason", self.reason.into()),
            ("recovery", self.recovery.as_str().into()),
            (
                "recovery_key",
                self.recovery_key.as_ref().map_or(Value::Null, |key| {
                    obj([
                        ("key", key.id.as_str().into()),
                        ("public_key", b64::encode(&key.public).into()),
                    ])
                }),
            ),
            ("seq", self.seq.into()),
            ("type", self.kind.into()),
        ])
    }

    pub fn envelope(&self) -> Object {
        object([
            (
                "actor",
                obj([
                    ("identity", self.identity.as_str().into()),
                    ("type", self.class.into()),
                ]),
            ),
            ("body", self.body().into()),
            ("format", "weave-record/2".into()),
            ("id", self.id.as_str().into()),
            ("kind", "weave.identity".into()),
            ("origin", origin(&self.identity)),
            ("recorded_at", RECORDED.into()),
            ("stage", "accepted".into()),
        ])
    }

    pub fn event_signers(&self) -> Vec<Signer> {
        self.signers
            .iter()
            .map(|key| Signer {
                identity: self.identity.clone(),
                event: None,
                key: Arc::clone(key),
            })
            .collect()
    }

    pub fn build(self) -> State {
        let rec = sign_as(&self.envelope(), "identity-event", &self.event_signers());
        State { event: self, rec }
    }
}

pub fn origin(identity: &str) -> Value {
    obj([("instance", identity.into()), ("project", "demo".into())])
}

/// Control, record and manifest key: composite keys `10 * number + 1..=3`.
fn entries(number: u32) -> Vec<Entry> {
    ["control", "record", "manifest"]
        .into_iter()
        .zip(1..)
        .map(|(purpose, offset)| Entry {
            key: composite(number * 10 + offset),
            purpose,
            valid_until: None,
        })
        .collect()
}

/// An inception event whose recovery key is never used.
pub fn inception(number: u32, class: &'static str) -> Event {
    let keys = entries(number);
    Event {
        identity: identity_id(number),
        class,
        kind: "inception",
        seq: 0,
        epoch: 0,
        prev: None,
        recovery: unused_recovery(number),
        recovery_key: None,
        reason: None,
        cutoffs: Vec::new(),
        history_cutoff: None,
        signers: keys.iter().map(|entry| Arc::clone(&entry.key)).collect(),
        keys,
        id: "event-0".to_owned(),
    }
}

/// A person with an unused recovery key.
pub fn person(number: u32) -> State {
    inception(number, "human").build()
}

/// A person whose recovery key is `slh(number)`.
pub fn recoverable(number: u32) -> State {
    Event {
        recovery: slh(number).id.clone(),
        ..inception(number, "human")
    }
    .build()
}

impl State {
    pub fn identity(&self) -> &str {
        &self.event.identity
    }

    pub fn key(&self, purpose: &str) -> Arc<Key> {
        self.event
            .keys
            .iter()
            .find(|entry| entry.purpose == purpose)
            .map(|entry| Arc::clone(&entry.key))
            .expect("key")
    }

    pub fn signer(&self, purpose: &str) -> Signer {
        Signer {
            identity: self.event.identity.clone(),
            event: Some(self.rec.digest.clone()),
            key: self.key(purpose),
        }
    }

    fn follow(&self, kind: &'static str) -> Event {
        Event {
            kind,
            seq: self.event.seq + 1,
            prev: Some(self.rec.digest.clone()),
            recovery_key: None,
            reason: None,
            cutoffs: Vec::new(),
            history_cutoff: None,
            signers: Vec::new(),
            id: format!("event-{}", self.event.seq + 1),
            ..self.event.clone()
        }
    }

    /// A rotation that replaces the record key with composite key `new`.
    pub fn rotation(&self, new: u32) -> Event {
        let mut event = self.follow("rotation");
        for entry in &mut event.keys {
            if entry.purpose == "record" {
                entry.key = composite(new);
            }
        }
        event.signers = vec![self.key("control"), composite(new)];
        event
    }

    /// A recovery with the recovery key `slh(old)`, the keys of `number` and the
    /// new commitment `slh(new)`.
    pub fn recovery(&self, old: u32, number: u32, reason: &'static str, next: String) -> Event {
        let mut event = self.follow("recovery");
        event.epoch += 1;
        event.keys = entries(number);
        event.recovery = next;
        event.recovery_key = Some(slh(old));
        event.reason = Some(reason);
        if reason == "key-compromise" {
            // §5.4: the owner states a cutoff for every key; this one has no effect.
            event.cutoffs = self
                .event
                .keys
                .iter()
                .filter(|entry| entry.purpose != "control")
                .map(|entry| (entry.key.id.clone(), FUTURE, "retired"))
                .collect();
        }
        event.signers = event
            .keys
            .iter()
            .map(|entry| Arc::clone(&entry.key))
            .chain([slh(old)])
            .collect();
        event
    }

    /// A deactivation that cuts every online key off at `at`.
    pub fn deactivation(&self, at: &'static str) -> Event {
        let mut event = self.follow("deactivation");
        event.cutoffs = self
            .event
            .keys
            .iter()
            .filter(|entry| entry.purpose != "control")
            .map(|entry| (entry.key.id.clone(), at, "retired"))
            .collect();
        event.keys = Vec::new();
        event.signers = vec![self.key("control")];
        event
    }

    /// The envelope of a record by this identity, without `signers` and `sigs`.
    pub fn envelope(&self, kind: &str, id: &str, body: Object) -> Object {
        object([
            (
                "actor",
                obj([
                    ("identity", self.identity().into()),
                    ("type", self.event.class.into()),
                ]),
            ),
            ("body", body.into()),
            ("format", "weave-record/2".into()),
            ("id", id.into()),
            ("kind", kind.into()),
            ("origin", origin(self.identity())),
            ("recorded_at", RECORDED.into()),
            ("stage", "accepted".into()),
        ])
    }

    /// The envelope of an agent record under `grant`.
    pub fn agent_envelope(
        &self,
        kind: &str,
        id: &str,
        body: Object,
        grant: &Rec,
        principal: &State,
    ) -> Object {
        with(
            &self.envelope(kind, id, body),
            "actor",
            obj([
                ("grant", grant.reference()),
                ("idempotency_key", id.into()),
                ("identity", self.identity().into()),
                ("model", "test/model@1".into()),
                ("on_behalf_of", principal.identity().into()),
                ("type", self.event.class.into()),
            ]),
        )
    }

    /// Signs with the record key of this state.
    pub fn sign(&self, object: &Object) -> Rec {
        sign(object, &[self.signer("record")])
    }

    /// A signed project record.
    pub fn note(&self, id: &str) -> Rec {
        self.sign(&self.envelope("demo.note", id, note_body()))
    }
}

pub fn note_body() -> Object {
    object([("text", "hello".into())])
}

/// The members of a grant for `grantee`.
pub fn grant_body(grantee: &State, kinds: &[&str], actions: &[&str], depth: i64) -> Object {
    let words = |words: &[&str]| list(words.iter().map(|word| Value::from(*word)));
    object([
        ("actions", words(actions)),
        ("depth", depth.into()),
        ("evidence", Value::Null),
        (
            "grantee",
            obj([
                ("identity", grantee.identity().into()),
                ("inception", grantee.rec.digest.as_str().into()),
            ]),
        ),
        ("kinds", words(kinds)),
        ("remedy", Value::Null),
        ("scope", words(&["all"])),
        ("valid_until", Value::Null),
    ])
}

pub fn grant(body: Object) -> Object {
    object([("action", "grant".into()), ("grant", body.into())])
}

pub fn revoke(grant: &Rec, at: &str) -> Object {
    object([
        ("action", "revoke".into()),
        (
            "revoke",
            obj([
                ("at", at.into()),
                ("cause", "ended".into()),
                ("grant", grant.reference()),
                ("reason", Value::Null),
            ]),
        ),
    ])
}

// --- policy ---------------------------------------------------------------------

#[derive(Clone)]
pub struct Policy {
    pub evaluation_time: String,
    pub composite: (&'static str, Option<&'static str>),
    pub slh: (&'static str, Option<&'static str>),
    pub digest_cutoff: Option<&'static str>,
    /// Identity, inception and head.
    pub anchors: Vec<(String, String, Option<String>)>,
    /// Fingerprint and cutoff.
    pub tsa: Vec<(String, Option<&'static str>)>,
}

impl Policy {
    /// Both suites approved and the given inception events anchored.
    pub fn new(anchored: &[&State]) -> Self {
        Self {
            evaluation_time: NOW.to_owned(),
            composite: ("approved", None),
            slh: ("approved", None),
            digest_cutoff: None,
            anchors: anchored
                .iter()
                .map(|state| (state.identity().to_owned(), state.rec.digest.clone(), None))
                .collect(),
            tsa: Vec::new(),
        }
    }

    pub fn pin(mut self, state: &State) -> Self {
        for anchor in &mut self.anchors {
            if anchor.0 == state.identity() {
                anchor.2 = Some(state.rec.digest.clone());
            }
        }
        self
    }

    pub fn trust(mut self, tsa: &tsa::Tsa, cutoff: Option<&'static str>) -> Self {
        self.tsa.push((plain(&tsa.certificate), cutoff));
        self
    }

    pub fn object(&self) -> Object {
        let mut anchors = self.anchors.clone();
        anchors.sort();
        let mut tsa = self.tsa.clone();
        tsa.sort();
        let state = |(state, cutoff): (&str, Option<&str>)| {
            obj([("cutoff", cutoff.into()), ("state", state.into())])
        };
        object([
            (
                "anchors",
                list(anchors.into_iter().map(|(identity, inception, head)| {
                    obj([
                        ("head", head.into()),
                        ("identity", identity.into()),
                        ("inception", inception.into()),
                    ])
                })),
            ),
            ("digest_cutoff", self.digest_cutoff.into()),
            ("evaluation_time", self.evaluation_time.as_str().into()),
            ("format", "weave-policy/1".into()),
            (
                "suites",
                obj([(COMPOSITE, state(self.composite)), (SLH, state(self.slh))]),
            ),
            (
                "tsa",
                list(tsa.into_iter().map(|(certificate, cutoff)| {
                    obj([
                        ("certificate", certificate.into()),
                        ("cutoff", cutoff.into()),
                    ])
                })),
            ),
            ("version", 1.into()),
        ])
    }

    pub fn options(&self, context: &[&Rec]) -> Options {
        let files: Vec<Vec<u8>> = context.iter().map(|rec| rec.bytes.clone()).collect();
        let context = (!files.is_empty()).then_some(files.as_slice());
        Options::new(&canonical_object_bytes(&self.object()), context).expect("operator inputs")
    }

    pub fn record_bytes(&self, bytes: &[u8], context: &[&Rec]) -> Out {
        let report = verify_record(bytes, &self.options(context));
        Out::new(report.value().clone(), &report.to_bytes())
    }

    pub fn record(&self, target: &Rec, context: &[&Rec]) -> Out {
        self.record_bytes(&target.bytes, context)
    }

    pub fn input(&self, input: &ContainerInput, context: &[&Rec]) -> Out {
        let report = verify_container(input, &self.options(context)).expect("no I/O error");
        Out::new(report.value().clone(), &report.to_bytes())
    }

    pub fn container(&self, files: &Files, context: &[&Rec]) -> Out {
        self.input(&ContainerInput::Files(files.clone()), context)
    }
}

// --- reports --------------------------------------------------------------------

/// A report with short accessors.
#[derive(Clone, Debug)]
pub struct Out(pub Object);

impl Out {
    fn new(value: Object, bytes: &[u8]) -> Self {
        let mut expected = canonical_object_bytes(&value);
        expected.push(b'\n');
        assert_eq!(bytes, expected, "the output is WR-CJ and one LF");
        check_registry(&value);
        Self(value)
    }

    pub fn verdict(&self) -> &str {
        self.0.get_str("verdict").expect("verdict")
    }

    pub fn part(&self) -> &Object {
        self.0.get_object("container").expect("container")
    }

    pub fn errors(&self) -> Vec<&str> {
        strings(self.part(), "errors")
    }

    pub fn container_notices(&self) -> Vec<&str> {
        strings(self.part(), "notices")
    }

    pub fn limitations(&self) -> Vec<&str> {
        strings(&self.0, "limitations")
    }

    pub fn entry(&self, index: usize) -> &Object {
        self.0.get_array("records").expect("records")[index]
            .as_object()
            .expect("record")
    }

    /// The entry of a record of a container.
    pub fn of(&self, rec: &Rec) -> &Object {
        self.0
            .get_array("records")
            .expect("records")
            .iter()
            .filter_map(Value::as_object)
            .find(|entry| entry.get_str("digest") == Some(&rec.digest))
            .expect("entry")
    }

    /// `(verdict, error)` of the only record.
    pub fn only(&self) -> (&str, Option<&str>) {
        outcome(self.entry(0))
    }

    pub fn identities(&self) -> &[Value] {
        self.0.get_array("identities").expect("identities")
    }

    /// The entry of an identity.
    pub fn log(&self, state: &State) -> &Object {
        self.identities()
            .iter()
            .filter_map(Value::as_object)
            .find(|entry| entry.get_str("identity") == Some(state.identity()))
            .expect("identity entry")
    }

    pub fn receipts(&self) -> Vec<&str> {
        self.part()
            .get_array("receipts")
            .expect("receipts")
            .iter()
            .map(|entry| {
                entry
                    .as_object()
                    .and_then(|entry| entry.get_str("state"))
                    .expect("state")
            })
            .collect()
    }
}

pub fn outcome(entry: &Object) -> (&str, Option<&str>) {
    (
        entry.get_str("verdict").expect("verdict"),
        entry.get_str("error"),
    )
}

pub fn strings<'a>(object: &'a Object, name: &str) -> Vec<&'a str> {
    object
        .get_array(name)
        .expect(name)
        .iter()
        .map(|value| value.as_str().expect("string"))
        .collect()
}

pub fn notices(entry: &Object) -> Vec<&str> {
    strings(entry, "notices")
}

/// `error` of signature entry `index` of a record or container.
pub fn signature_error(entry: &Object, index: usize) -> Option<&str> {
    signature(entry, index).get_str("error")
}

pub fn signature(entry: &Object, index: usize) -> &Object {
    entry.get_array("signatures").expect("signatures")[index]
        .as_object()
        .expect("signature")
}

/// Every code, notice and limitation of a report is in the registry, with the
/// verdict that the registry gives it.
fn check_registry(value: &Object) {
    let registry = include_str!("../../../../../spec/error-codes-2.md");
    let known = |code: &str| registry.contains(&format!("| `{code}` |"));
    for name in strings(value, "limitations") {
        assert!(known(name), "{name}");
    }
    for entry in value.get_array("records").expect("records") {
        let entry = entry.as_object().expect("record");
        for name in notices(entry) {
            assert!(known(name), "{name}");
        }
        let (verdict, error) = outcome(entry);
        match error {
            None => assert!(matches!(verdict, "valid" | "erased"), "{verdict}"),
            Some(code) => {
                let word = match verdict {
                    "invalid" => "inv",
                    "unverifiable" => "unv",
                    other => panic!("{other} with {code}"),
                };
                assert!(
                    registry.contains(&format!("| `{code}` | {word} |")),
                    "{code} {verdict}"
                );
            }
        }
    }
    if let Some(container) = value.get_object("container") {
        for name in strings(container, "errors")
            .into_iter()
            .chain(strings(container, "notices"))
        {
            assert!(known(name), "{name}");
        }
    }
}

// --- containers -----------------------------------------------------------------

pub type Files = BTreeMap<String, Vec<u8>>;

pub const MANIFEST: &str = "manifest.json";
pub const ATTESTATION: &str = "signatures/manifest.sig.json";

/// A container before it is signed.
#[derive(Clone)]
pub struct Bundle {
    pub signers: Vec<Signer>,
    pub publisher: String,
    pub records: Vec<Rec>,
    pub blobs: Vec<Vec<u8>>,
    /// The member `previous_manifest` and the file.
    pub previous: Option<(Value, Vec<u8>)>,
}

impl Bundle {
    pub fn new(publisher: &State, records: &[&Rec]) -> Self {
        Self {
            signers: vec![publisher.signer("manifest")],
            publisher: publisher.identity().to_owned(),
            records: records.iter().map(|rec| (*rec).clone()).collect(),
            blobs: Vec::new(),
            previous: None,
        }
    }

    pub fn manifest(&self) -> Object {
        let mut records: Vec<&Rec> = self.records.iter().collect();
        records.sort_by(|left, right| left.digest.cmp(&right.digest));
        let mut blobs: Vec<(String, usize)> = self
            .blobs
            .iter()
            .map(|blob| (d("blob", blob), blob.len()))
            .collect();
        blobs.sort();
        object([
            (
                "blobs",
                list(
                    blobs.into_iter().map(|(digest, size)| {
                        obj([("digest", digest.into()), ("size", size.into())])
                    }),
                ),
            ),
            ("created_at", RECORDED.into()),
            ("format", "weave-record/2".into()),
            ("origin", origin(&self.publisher)),
            (
                "previous_manifest",
                self.previous
                    .as_ref()
                    .map_or(Value::Null, |(link, _)| link.clone()),
            ),
            (
                "records",
                list(records.iter().map(|rec| {
                    obj([
                        ("digest", rec.digest.as_str().into()),
                        ("file_digest", rec.file_digest().into()),
                        ("id", rec.id().into()),
                        ("kind", rec.kind().into()),
                    ])
                })),
            ),
            ("signers", signers_value(&sorted(&self.signers))),
        ])
    }

    pub fn build(&self) -> Files {
        self.build_with(&self.manifest())
    }

    /// The files with this manifest, signed.
    pub fn build_with(&self, manifest: &Object) -> Files {
        let mut files = Files::new();
        for rec in &self.records {
            let path = format!("records/{}.json", &rec.digest["sha384:".len()..]);
            files.insert(path, rec.bytes.clone());
        }
        for blob in &self.blobs {
            let path = format!("blobs/sha384/{}", &d("blob", blob)["sha384:".len()..]);
            files.insert(path, blob.clone());
        }
        if let Some((_, bytes)) = &self.previous {
            files.insert("previous/manifest.json".to_owned(), bytes.clone());
        }
        let bytes = canonical_object_bytes(manifest);
        let digest = d("manifest", &bytes);
        let signers = sorted(&self.signers);
        let attestation = object([
            ("digest", digest.as_str().into()),
            ("format", "weave-record/2".into()),
            ("signatures", sigs_value(&signers, "manifest", &digest)),
            ("timestamps", list([])),
        ]);
        files.insert(MANIFEST.to_owned(), bytes);
        files.insert(ATTESTATION.to_owned(), canonical_object_bytes(&attestation));
        files
    }
}

pub fn read(files: &Files, path: &str) -> Object {
    hyphaweave_verify::json::parse_object(&files[path]).expect(path)
}

pub fn write(files: &mut Files, path: &str, object: &Object) {
    files.insert(path.to_owned(), canonical_object_bytes(object));
}

/// Names of the manifest and attestation file and the directory of the receipts
/// of an evidence set.
fn set_paths(set: u32) -> (String, String, String) {
    if set == 0 {
        (
            MANIFEST.to_owned(),
            ATTESTATION.to_owned(),
            "signatures".to_owned(),
        )
    } else {
        let directory = format!("evidence/{set}");
        (
            format!("{directory}/manifest.json"),
            format!("{directory}/manifest.sig.json"),
            directory,
        )
    }
}

/// The imprint of §9.2 for the next receipt of a set.
pub fn imprint(files: &Files, set: u32, hash: &str) -> Vec<u8> {
    let (manifest, attestation, directory) = set_paths(set);
    let hash_all = |parts: &[&[u8]]| match hash {
        "sha384" => sha384(parts),
        _ => sha512(parts),
    };
    let h = |bytes: &[u8]| hex(&hash_all(&[b"weave-record/2/file\n", bytes]));
    let attestation = read(files, &attestation);
    let count = attestation.get_array("timestamps").expect("list").len();
    let covered = if hash == "sha384" {
        Value::Null
    } else {
        list(
            files
                .iter()
                .filter(|(path, _)| !path.starts_with("signatures/"))
                .map(|(path, bytes)| {
                    obj([("digest", h(bytes).into()), ("path", path.as_str().into())])
                }),
        )
    };
    let value = obj([
        ("files", covered),
        ("hash", hash.into()),
        ("manifest", h(&files[&manifest]).into()),
        (
            "receipts",
            list(
                (1..=count)
                    .map(|number| h(&files[&format!("{directory}/timestamp-{number}.tsr")]).into()),
            ),
        ),
        (
            "signatures",
            attestation.get("signatures").expect("signatures").clone(),
        ),
    ]);
    hash_all(&[b"weave-record/2/evidence\n", &canonical_value_bytes(&value)])
}

/// Lists the bytes of a further receipt of a set.
pub fn add_receipt_bytes(files: &mut Files, set: u32, hash: &str, receipt: Vec<u8>) {
    let (_, attestation, directory) = set_paths(set);
    let object = read(files, &attestation);
    let mut entries = object.get_array("timestamps").expect("list").to_vec();
    entries.push(obj([
        ("digest", d("file", &receipt).into()),
        ("hash", hash.into()),
    ]));
    files.insert(
        format!("{directory}/timestamp-{}.tsr", entries.len()),
        receipt,
    );
    write(files, &attestation, &with(&object, "timestamps", entries));
}

/// Adds a genuine receipt of `tsa` at `gen_time` (`YYYYMMDDHHMMSSZ`).
pub fn add_receipt(files: &mut Files, set: u32, hash: &str, tsa: &tsa::Tsa, gen_time: &str) {
    let imprint = imprint(files, set, hash);
    let receipt = tsa.stamp(hash, &imprint, gen_time);
    add_receipt_bytes(files, set, hash, receipt);
}

/// Carries the evidence of `earlier` as set `set`.
pub fn carry(files: &mut Files, set: u32, earlier: &Files) {
    let (manifest, attestation, directory) = set_paths(set);
    files.insert(manifest, earlier[MANIFEST].clone());
    files.insert(attestation, earlier[ATTESTATION].clone());
    for (path, bytes) in earlier {
        if let Some(name) = path.strip_prefix("signatures/timestamp-") {
            files.insert(format!("{directory}/timestamp-{name}"), bytes.clone());
        }
    }
}

/// CRC-32 of a zip member.
fn crc32(bytes: &[u8]) -> u32 {
    !bytes.iter().fold(!0u32, |crc, byte| {
        (0..8).fold(crc ^ u32::from(*byte), |crc, _| {
            (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg())
        })
    })
}

/// A zip of stored entries: name, bytes and external attributes.
pub fn zip(entries: &[(&str, &[u8], u32)]) -> Vec<u8> {
    let u16s = |value: usize| u16::try_from(value).expect("u16").to_le_bytes();
    let u32s = |value: usize| u32::try_from(value).expect("u32").to_le_bytes();
    let mut out = Vec::new();
    let mut directory = Vec::new();
    for (name, bytes, attributes) in entries {
        let mut common = Vec::new();
        common.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0x21, 0]);
        common.extend_from_slice(&crc32(bytes).to_le_bytes());
        common.extend_from_slice(&u32s(bytes.len()));
        common.extend_from_slice(&u32s(bytes.len()));
        common.extend_from_slice(&u16s(name.len()));
        common.extend_from_slice(&[0, 0]);
        directory.extend_from_slice(b"PK\x01\x02\x14\x03");
        directory.extend_from_slice(&common);
        directory.extend_from_slice(&[0; 6]);
        directory.extend_from_slice(&attributes.to_le_bytes());
        directory.extend_from_slice(&u32s(out.len()));
        directory.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&common);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(bytes);
    }
    let start = out.len();
    out.extend_from_slice(&directory);
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
    out.extend_from_slice(&u16s(entries.len()));
    out.extend_from_slice(&u16s(entries.len()));
    out.extend_from_slice(&u32s(directory.len()));
    out.extend_from_slice(&u32s(start));
    out.extend_from_slice(&[0, 0]);
    out
}

pub fn zip_of(files: &Files) -> Vec<u8> {
    let entries: Vec<(&str, &[u8], u32)> = files
        .iter()
        .map(|(path, bytes)| (path.as_str(), bytes.as_slice(), 0))
        .collect();
    zip(&entries)
}

/// DER TLV, for the time-stamp module.
fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    der::encode(tag, &parts.concat())
}
