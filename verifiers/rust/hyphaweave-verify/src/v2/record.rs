// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Record files: steps R1–R4 of §11.4 (§4, §5.2, §5.3 and the body tables of
//! §7 and §10). Nothing here looks at another record, at the policy or at a
//! signature value beyond its form.

use std::collections::HashSet;

use crate::patterns;
use crate::time::Timestamp;
use crate::v2::codes::{e, Code};
use crate::v2::digest;
use crate::v2::grammar::{
    closed, is_closed, is_digest, is_identity, key_id, strictly_sorted, timestamp,
    timestamp_or_null, KeyId, Origin, Reference,
};
use crate::v2::limits;
use crate::v2::suites::Suite;
use crate::value::{Object, Value};
use crate::{b64, json, labels};

/// The `format` value of records, manifests and attestation files.
pub const FORMAT: &str = "weave-record/2";

/// Kind names registered by §4.7.
pub mod kind {
    /// Identity event.
    pub const IDENTITY: &str = "weave.identity";
    /// Grant or revocation of a grant.
    pub const GRANT: &str = "weave.grant";
    /// Consent.
    pub const CONSENT_GRANTED: &str = "weave.consent.granted";
    /// Withdrawal of a consent.
    pub const CONSENT_REVOKED: &str = "weave.consent.revoked";
    /// Erasure attestation.
    pub const ERASURE: &str = "weave.erasure";
    /// Placeholder of an erased record.
    pub const ERASED: &str = "weave.erased";
    /// Seal of a version 1 container.
    pub const SEAL: &str = "weave.seal";

    /// The registered kinds that are normal records.
    pub const REGISTERED: [&str; 6] = [
        IDENTITY,
        GRANT,
        CONSENT_GRANTED,
        CONSENT_REVOKED,
        ERASURE,
        SEAL,
    ];
}

/// `actor.type` and the class of an identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// A person.
    Human,
    /// An organization.
    Organization,
    /// A model-driven agent.
    Agent,
    /// Other software.
    Program,
    /// A device.
    Device,
}

impl Class {
    fn parse(value: &Value) -> Option<Self> {
        Some(match value.as_str()? {
            "human" => Self::Human,
            "organization" => Self::Organization,
            "agent" => Self::Agent,
            "program" => Self::Program,
            "device" => Self::Device,
            _ => return None,
        })
    }

    /// True for a person or an organization.
    #[must_use]
    pub fn is_human_or_organization(self) -> bool {
        matches!(self, Self::Human | Self::Organization)
    }
}

/// `stage` (v1 §4.1.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// `proposed`
    Proposed,
    /// `accepted`
    Accepted,
    /// `rejected`
    Rejected,
    /// `withdrawn`
    Withdrawn,
    /// `superseded`
    Superseded,
}

impl Stage {
    fn parse(value: &Value) -> Option<Self> {
        Some(match value.as_str()? {
            "proposed" => Self::Proposed,
            "accepted" => Self::Accepted,
            "rejected" => Self::Rejected,
            "withdrawn" => Self::Withdrawn,
            "superseded" => Self::Superseded,
            _ => return None,
        })
    }

    /// The word in the record.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::Withdrawn => "withdrawn",
            Self::Superseded => "superseded",
        }
    }

    /// The grant action that covers a record of this stage (§7.3 step 3).
    #[must_use]
    pub fn action(self) -> Action {
        match self {
            Self::Proposed => Action::Propose,
            Self::Accepted => Action::Accept,
            Self::Rejected => Action::Reject,
            Self::Withdrawn => Action::Withdraw,
            Self::Superseded => Action::Supersede,
        }
    }
}

/// An action of a grant (§7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// `propose`
    Propose,
    /// `accept`
    Accept,
    /// `reject`
    Reject,
    /// `withdraw`
    Withdraw,
    /// `supersede`
    Supersede,
    /// `erase`
    Erase,
}

impl Action {
    fn parse(value: &Value) -> Option<Self> {
        Some(match value.as_str()? {
            "propose" => Self::Propose,
            "accept" => Self::Accept,
            "reject" => Self::Reject,
            "withdraw" => Self::Withdraw,
            "supersede" => Self::Supersede,
            "erase" => Self::Erase,
            _ => return None,
        })
    }
}

/// The agent-only members of `actor` (§4.2).
#[derive(Clone, Debug)]
pub struct AgentFacts {
    /// Principal at the root of the grant chain.
    pub on_behalf_of: String,
    /// The authorising grant.
    pub grant: Reference,
    /// Marks two records as the same action.
    pub idempotency_key: String,
}

/// `actor`.
#[derive(Clone, Debug)]
pub struct Actor {
    /// `type`
    pub class: Class,
    /// Identity id.
    pub identity: String,
    /// Present iff the actor is an agent and the record is not an identity
    /// event.
    pub agent: Option<AgentFacts>,
}

/// One entry of `signers` (§4.3).
#[derive(Clone, Debug)]
pub struct Signer {
    /// Digest of the cited identity event; `None` in an identity event.
    pub event: Option<String>,
    /// Identity id of the signer.
    pub identity: String,
    /// Key id.
    pub key: KeyId,
}

/// One signer with its registered suite and decoded signature value: what is
/// left of `signers` and `sigs` after the rules of §4.3.
#[derive(Clone, Debug)]
pub struct Signature {
    /// Digest of the cited identity event; `None` in an identity event.
    pub event: Option<String>,
    /// Identity id of the signer.
    pub identity: String,
    /// Key id.
    pub key: String,
    /// Suite of the key.
    pub suite: Suite,
    /// Signature octets, of the exact length of the suite.
    pub value: Vec<u8>,
}

/// `labels` (§4.6).
#[derive(Clone, Debug)]
pub struct Labels {
    /// Rank of `sensitivity`, 0–3; 0 when it is absent.
    pub rank: u8,
    /// `labels.consent`.
    pub consent: Option<Reference>,
}

/// Rank of `local-only`.
pub const RANK_LOCAL_ONLY: u8 = 3;
/// Rank of `personal`.
const RANK_PERSONAL: u8 = 2;

/// Purpose of a key (§5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyPurpose {
    /// Signs identity events.
    Control,
    /// Signs records.
    Record,
    /// Signs container manifests.
    Manifest,
}

/// One entry of `keys` of an identity event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyEntry {
    /// Key id.
    pub key: String,
    /// Suite of the key.
    pub suite: Suite,
    /// Raw public key.
    pub public_key: Vec<u8>,
    /// What the key may sign.
    pub purpose: KeyPurpose,
    /// End of use declared by the owner.
    pub valid_until: Option<Timestamp>,
}

/// `type` of an identity event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventType {
    /// First event of a log.
    Inception,
    /// Normal key change.
    Rotation,
    /// Change authorised by the recovery key.
    Recovery,
    /// End of the identity.
    Deactivation,
}

/// `reason` of a recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryReason {
    /// `planned`
    Planned,
    /// `key-compromise`
    KeyCompromise,
    /// `algorithm-failure`
    AlgorithmFailure,
}

/// One entry of `cutoffs`.
#[derive(Clone, Debug)]
pub struct KeyCutoff {
    /// Instant after which the key needs evidence.
    pub at: Timestamp,
    /// Key id.
    pub key: String,
    /// True for the reason `retired`, false for `compromised`.
    pub retired: bool,
}

/// Body of a `weave.identity` record (§5.2).
#[derive(Clone, Debug)]
pub struct Event {
    /// `type`
    pub kind: EventType,
    /// `class`
    pub class: Class,
    /// Position in the log.
    pub seq: i64,
    /// Number of recoveries.
    pub epoch: i64,
    /// Record digest of the preceding event.
    pub prev: Option<String>,
    /// The complete key state.
    pub keys: Vec<KeyEntry>,
    /// Key id of the committed recovery key.
    pub recovery: String,
    /// The revealed recovery key: key id and raw public key.
    pub recovery_key: Option<(String, Vec<u8>)>,
    /// Reason of a recovery.
    pub reason: Option<RecoveryReason>,
    /// Cutoffs for earlier keys.
    pub cutoffs: Vec<KeyCutoff>,
    /// Cutoff for all earlier keys.
    pub history_cutoff: Option<Timestamp>,
}

impl Event {
    /// The control key.
    #[must_use]
    pub fn control(&self) -> Option<&KeyEntry> {
        self.keys
            .iter()
            .find(|entry| entry.purpose == KeyPurpose::Control)
    }

    /// The entry of a key id.
    #[must_use]
    pub fn key(&self, key: &str) -> Option<&KeyEntry> {
        self.keys.iter().find(|entry| entry.key == key)
    }

    /// Whether the committed recovery key authorises the event (§5.4): a
    /// recovery, or a deactivation that is signed by that key.
    #[must_use]
    pub fn is_recovering(&self) -> bool {
        self.recovery_key.is_some()
    }

    /// Every key id that occurs in the event (§5.4).
    pub fn occurring(&self) -> impl Iterator<Item = &str> {
        self.keys
            .iter()
            .map(|entry| entry.key.as_str())
            .chain(std::iter::once(self.recovery.as_str()))
            .chain(self.recovery_key.iter().map(|(key, _)| key.as_str()))
    }
}

/// Body of a `weave.grant` record with action `grant` (§7.1).
#[derive(Clone, Debug)]
pub struct Grant {
    /// Identity id of the grantee.
    pub grantee: String,
    /// Digest of the grantee's inception event.
    pub inception: String,
    /// Covered kinds.
    pub kinds: Vec<String>,
    /// Covered actions.
    pub actions: Vec<Action>,
    /// Scope strings, compared only in delegation.
    pub scope: Vec<String>,
    /// End of the grant.
    pub valid_until: Option<Timestamp>,
    /// Further links that may be delegated.
    pub depth: i64,
}

/// Body of a `weave.seal` record (§10).
#[derive(Clone, Debug)]
pub struct Seal {
    /// Digest over the sealed bytes.
    pub digest: String,
    /// Size of the sealed container.
    pub size: u64,
    /// Blob digest of the sealed zip.
    pub blob: Option<String>,
}

/// The judged part of a body.
#[derive(Clone, Debug)]
pub enum Body {
    /// `weave.identity`
    Identity(Box<Event>),
    /// `weave.grant`, action `grant`
    Grant(Box<Grant>),
    /// `weave.grant`, action `revoke`
    GrantRevocation {
        /// The revoked grant.
        grant: Reference,
        /// Instant of the revocation.
        at: Timestamp,
        /// `cause` is `compromised`: the grantee no longer speaks for itself.
        compromised: bool,
    },
    /// `weave.consent.granted`
    Consent {
        /// `valid_from <= valid_until`
        window_ok: bool,
    },
    /// `weave.consent.revoked`
    ConsentRevocation {
        /// The withdrawn consent.
        revokes: Reference,
        /// Instant of the withdrawal.
        at: Timestamp,
    },
    /// `weave.erasure`
    Erasure {
        /// The erased record.
        erased: Reference,
        /// The authorising grant of a program or device.
        basis: Option<Reference>,
    },
    /// `weave.seal`
    Seal(Seal),
    /// A project kind.
    Opaque,
}

/// One entry of `refs`.
#[derive(Clone, Debug)]
pub struct RefEntry {
    /// Relation word.
    pub rel: String,
    /// The target.
    pub target: Reference,
}

/// A normal record.
#[derive(Clone, Debug)]
pub struct Envelope {
    /// Kind name.
    pub kind: String,
    /// Origin.
    pub origin: Origin,
    /// Record id.
    pub id: String,
    /// Stage.
    pub stage: Stage,
    /// Who acted.
    pub actor: Actor,
    /// Claimed time of recording.
    pub recorded_at: Timestamp,
    /// References.
    pub refs: Vec<RefEntry>,
    /// Labels; `None` when the member is absent.
    pub labels: Option<Labels>,
    /// The judged body.
    pub body: Body,
    /// Signers with their signature values.
    pub signatures: Vec<Signature>,
}

impl Envelope {
    /// The identity event, if this is one.
    #[must_use]
    pub fn event(&self) -> Option<&Event> {
        match &self.body {
            Body::Identity(event) => Some(event),
            _ => None,
        }
    }

    /// The grant, if this is a grant with action `grant`.
    #[must_use]
    pub fn grant(&self) -> Option<&Grant> {
        match &self.body {
            Body::Grant(grant) => Some(grant),
            _ => None,
        }
    }

    /// The authorising grant of the record (§7.3).
    #[must_use]
    pub fn authorising_grant(&self) -> Option<&Reference> {
        if let Some(agent) = &self.actor.agent {
            return Some(&agent.grant);
        }
        match (&self.body, self.actor.class) {
            (Body::Erasure { basis, .. }, Class::Program | Class::Device) => basis.as_ref(),
            _ => None,
        }
    }

    /// The sensitivity rank.
    #[must_use]
    pub fn rank(&self) -> u8 {
        self.labels.as_ref().map_or(0, |labels| labels.rank)
    }
}

/// A `weave.erased` record (§4.4).
#[derive(Clone, Debug)]
pub struct Placeholder {
    /// Origin of the erased record.
    pub origin: Origin,
    /// Id of the erased record.
    pub id: String,
    /// Record digest of the erased record.
    pub digest: String,
    /// The erasure attestation.
    pub attestation: Reference,
}

/// A record that passed R1–R4.
#[derive(Clone, Debug)]
pub enum Content {
    /// A normal record.
    Normal(Box<Envelope>),
    /// A placeholder.
    Erased(Box<Placeholder>),
}

impl Content {
    /// The envelope of a normal record.
    #[must_use]
    pub fn envelope(&self) -> Option<&Envelope> {
        match self {
            Self::Normal(envelope) => Some(envelope),
            Self::Erased(_) => None,
        }
    }

    /// The placeholder.
    #[must_use]
    pub fn placeholder(&self) -> Option<&Placeholder> {
        match self {
            Self::Normal(_) => None,
            Self::Erased(placeholder) => Some(placeholder),
        }
    }

    /// `origin`.
    #[must_use]
    pub fn origin(&self) -> &Origin {
        match self {
            Self::Normal(envelope) => &envelope.origin,
            Self::Erased(placeholder) => &placeholder.origin,
        }
    }

    /// `id`.
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::Normal(envelope) => &envelope.id,
            Self::Erased(placeholder) => &placeholder.id,
        }
    }

    /// `kind`.
    #[must_use]
    pub fn kind(&self) -> &str {
        match self {
            Self::Normal(envelope) => &envelope.kind,
            Self::Erased(_) => kind::ERASED,
        }
    }

    /// Signers with their signature values; empty for a placeholder.
    #[must_use]
    pub fn signatures(&self) -> &[Signature] {
        match self {
            Self::Normal(envelope) => &envelope.signatures,
            Self::Erased(_) => &[],
        }
    }
}

/// What the report shows of a record that passed R1 and R2.
#[derive(Clone, Debug)]
pub struct Heading {
    /// Record digest.
    pub digest: String,
    /// `id`
    pub id: String,
    /// `kind`
    pub kind: String,
    /// `origin`
    pub origin: Origin,
    /// `stage`; `None` for a placeholder.
    pub stage: Option<Stage>,
}

/// Result of R1–R4 for one file.
#[derive(Clone, Debug)]
pub struct Parsed {
    /// Present when R1 and R2 passed.
    pub heading: Option<Heading>,
    /// The record, or the code of the first failing step.
    pub content: Result<Content, Code>,
}

/// Runs R1–R4 on the bytes of a record file.
#[must_use]
pub fn parse(bytes: &[u8]) -> Parsed {
    let failed = |code| Parsed {
        heading: None,
        content: Err(code),
    };
    // R1.
    let object = match json::parse_canonical_object(bytes, limits::MAX_RECORD_BYTES) {
        Ok(object) => object,
        Err(code) => return failed(code),
    };
    // R2: `format` comes before everything else.
    if object.get_str("format") != Some(FORMAT) {
        return failed(e::ENV_FORMAT);
    }
    if object.get_str("kind") == Some(kind::ERASED) {
        let Some(placeholder) = parse_placeholder(&object) else {
            return failed(e::KIND_BODY_SCHEMA);
        };
        return Parsed {
            heading: Some(Heading {
                digest: digest::record_digest(&object),
                id: placeholder.id.clone(),
                kind: kind::ERASED.to_owned(),
                origin: placeholder.origin.clone(),
                stage: None,
            }),
            content: Ok(Content::Erased(Box::new(placeholder))),
        };
    }
    let shape = match parse_shape(&object) {
        Ok(shape) => shape,
        Err(code) => return failed(code),
    };
    Parsed {
        heading: Some(Heading {
            digest: digest::record_digest(&object),
            id: shape.id.clone(),
            kind: shape.kind.clone(),
            origin: shape.origin.clone(),
            stage: Some(shape.stage),
        }),
        content: finish(shape),
    }
}

fn parse_placeholder(object: &Object) -> Option<Placeholder> {
    let members = ["attestation", "digest", "format", "id", "kind", "origin"];
    if !is_closed(object, &members, &[]) {
        return None;
    }
    let id = object.get_str("id")?;
    let digest = object.get_str("digest")?;
    if !patterns::is_envelope_id(id) || !is_digest(digest) {
        return None;
    }
    Some(Placeholder {
        origin: Origin::parse(object.get("origin")?, is_identity)?,
        id: id.to_owned(),
        digest: digest.to_owned(),
        attestation: Reference::parse(object.get("attestation")?)?,
    })
}

/// A normal record after R2: every member has its shape.
struct Shape<'a> {
    kind: String,
    origin: Origin,
    id: String,
    stage: Stage,
    actor: Actor,
    recorded_at: Timestamp,
    refs: Vec<RefEntry>,
    labels: Option<Labels>,
    body: &'a Object,
    signers: Vec<Signer>,
    sigs: Vec<(&'a str, &'a str)>,
}

/// The required members of §4.1 after `format`, in table order.
const REQUIRED: [&str; 9] = [
    "kind",
    "origin",
    "id",
    "stage",
    "actor",
    "recorded_at",
    "body",
    "signers",
    "sigs",
];
const OPTIONAL: [&str; 5] = ["format", "occurred_at", "refs", "labels", "salt"];

/// R2 for a normal record (§4.1), in the order of the table.
fn parse_shape(object: &Object) -> Result<Shape<'_>, Code> {
    if REQUIRED.iter().any(|name| !object.contains(name)) {
        return Err(e::ENV_MISSING_FIELD);
    }
    if !is_closed(object, &REQUIRED, &OPTIONAL) {
        return Err(e::ENV_UNKNOWN_FIELD);
    }
    let member = |name: &str| object.get(name).ok_or(e::ENV_MISSING_FIELD);
    let kind_name = object
        .get_str("kind")
        .filter(|kind| patterns::is_kind_name(kind))
        .ok_or(e::ENV_KIND_SYNTAX)?;
    let registered = kind::REGISTERED.contains(&kind_name);
    let is_identity_event = kind_name == kind::IDENTITY;
    let origin = Origin::parse(member("origin")?, is_identity).ok_or(e::ENV_ORIGIN)?;
    let id = object
        .get_str("id")
        .filter(|id| patterns::is_envelope_id(id))
        .ok_or(e::ENV_ID)?;
    let stage = Stage::parse(member("stage")?).ok_or(e::ENV_STAGE)?;
    if registered && stage != Stage::Accepted {
        return Err(e::ENV_STAGE);
    }
    let actor = parse_actor(member("actor")?, is_identity_event).ok_or(e::ENV_ACTOR)?;
    let recorded_at = timestamp(member("recorded_at")?).ok_or(e::ENV_TIME)?;
    if let Some(occurred_at) = object.get("occurred_at") {
        timestamp(occurred_at).ok_or(e::ENV_TIME)?;
    }
    let refs = match object.get("refs") {
        None => Vec::new(),
        Some(_) if is_identity_event => return Err(e::ENV_REFS),
        Some(value) => parse_refs(value).ok_or(e::ENV_REFS)?,
    };
    let labels = match object.get("labels") {
        None => None,
        Some(_) if is_identity_event => return Err(e::ENV_LABELS),
        Some(value) => Some(parse_labels(value, registered).ok_or(e::ENV_LABELS)?),
    };
    let salt_required = labels
        .as_ref()
        .is_some_and(|labels| labels.rank >= RANK_PERSONAL);
    match object.get("salt") {
        None if salt_required => return Err(e::ENV_SALT),
        None => {}
        Some(value) => {
            let ok = value
                .as_str()
                .is_some_and(|text| b64::decode_exact(text, 32).is_ok());
            if !ok {
                return Err(e::ENV_SALT);
            }
        }
    }
    let body = object.get_object("body").ok_or(e::ENV_BODY)?;
    let signers =
        parse_signers(member("signers")?, &actor, is_identity_event).ok_or(e::ENV_SIGNERS)?;
    let sigs = parse_sigs(member("sigs")?).ok_or(e::ENV_SIGS)?;
    Ok(Shape {
        kind: kind_name.to_owned(),
        origin,
        id: id.to_owned(),
        stage,
        actor,
        recorded_at,
        refs,
        labels,
        body,
        signers,
        sigs,
    })
}

fn parse_actor(value: &Value, is_identity_event: bool) -> Option<Actor> {
    const AGENT: [&str; 6] = [
        "type",
        "identity",
        "model",
        "idempotency_key",
        "on_behalf_of",
        "grant",
    ];
    let object = value.as_object()?;
    let class = Class::parse(object.get("type")?)?;
    let has_agent_members = class == Class::Agent && !is_identity_event;
    let members: &[&str] = if has_agent_members {
        &AGENT
    } else {
        AGENT.split_at_checked(2)?.0
    };
    if !is_closed(object, members, &[]) {
        return None;
    }
    let identity = object.get_str("identity").filter(|id| is_identity(id))?;
    let agent = if has_agent_members {
        object
            .get_str("model")
            .filter(|model| patterns::is_model_string(model))?;
        let idempotency_key = object
            .get_str("idempotency_key")
            .filter(|key| patterns::is_idempotency_key(key))?;
        let on_behalf_of = object
            .get_str("on_behalf_of")
            .filter(|id| is_identity(id))?;
        Some(AgentFacts {
            on_behalf_of: on_behalf_of.to_owned(),
            grant: Reference::parse(object.get("grant")?)?,
            idempotency_key: idempotency_key.to_owned(),
        })
    } else {
        None
    };
    Some(Actor {
        class,
        identity: identity.to_owned(),
        agent,
    })
}

/// The `rel` vocabulary of v1 §6.2.
const RELATIONS: [&str; 10] = [
    "derived_from",
    "handed_off_to",
    "receipt_of",
    "executed_as",
    "assessed_by",
    "compensated_by",
    "migrated_from",
    "reshaped_from",
    "supersedes",
    "correction_of",
];

fn parse_refs(value: &Value) -> Option<Vec<RefEntry>> {
    let items = value.as_array()?;
    if items.len() > limits::MAX_REFS {
        return None;
    }
    let mut seen = HashSet::new();
    let mut entries = Vec::with_capacity(items.len());
    for item in items {
        let object = closed(item, &["rel", "ref"])?;
        let rel = object.get_str("rel")?;
        if !RELATIONS.contains(&rel) || !seen.insert(json::canonical_value_bytes(item)) {
            return None;
        }
        entries.push(RefEntry {
            rel: rel.to_owned(),
            target: Reference::parse_any(object.get("ref")?)?,
        });
    }
    Some(entries)
}

fn parse_labels(value: &Value, registered_kind: bool) -> Option<Labels> {
    let object = value.as_object()?;
    if !is_closed(object, &[], &["sensitivity", "licence", "consent"]) {
        return None;
    }
    let rank = match object.get("sensitivity") {
        None => 0,
        Some(value) => match value.as_str()? {
            "public" => 0,
            "internal" => 1,
            "personal" => RANK_PERSONAL,
            "local-only" => RANK_LOCAL_ONLY,
            _ => return None,
        },
    };
    if let Some(licence) = object.get("licence") {
        if !labels::is_valid_licence_expression(licence.as_str()?) {
            return None;
        }
    }
    let consent = match object.get("consent") {
        None => None,
        Some(_) if registered_kind => return None,
        Some(value) => Some(Reference::parse(value)?),
    };
    Some(Labels { rank, consent })
}

/// One `signers` entry of a record or manifest: closed, with the grammar of its
/// members. `event` is `None` for `null`.
#[must_use]
pub fn parse_signer(value: &Value) -> Option<Signer> {
    let object = closed(value, &["event", "identity", "key"])?;
    let event = match object.get("event")? {
        Value::Null => None,
        value => Some(value.as_str().filter(|text| is_digest(text))?.to_owned()),
    };
    let identity = object.get_str("identity").filter(|id| is_identity(id))?;
    Some(Signer {
        event,
        identity: identity.to_owned(),
        key: key_id(object.get_str("key")?)?,
    })
}

/// Entries sorted by key, every one citing an event, no identity twice: the
/// common rules of §4.3 and §8.3.
#[must_use]
pub fn signer_list_ok(signers: &[Signer]) -> bool {
    let mut identities = HashSet::new();
    strictly_sorted(signers.iter().map(|signer| signer.key.text.as_str()))
        && signers
            .iter()
            .all(|signer| signer.event.is_some() && identities.insert(signer.identity.as_str()))
}

fn parse_signers(value: &Value, actor: &Actor, is_identity_event: bool) -> Option<Vec<Signer>> {
    let items = value.as_array()?;
    let limit = if is_identity_event {
        limits::MAX_EVENT_SIGNERS
    } else {
        limits::MAX_SIGNERS
    };
    if items.len() > limit {
        return None;
    }
    let signers: Vec<Signer> = items.iter().map(parse_signer).collect::<Option<_>>()?;
    let ok = if is_identity_event {
        strictly_sorted(signers.iter().map(|signer| signer.key.text.as_str()))
            && signers
                .iter()
                .all(|signer| signer.event.is_none() && signer.identity == actor.identity)
    } else {
        signer_list_ok(&signers)
            && (signers.is_empty()
                || signers
                    .iter()
                    .any(|signer| signer.identity == actor.identity))
    };
    ok.then_some(signers)
}

/// `sigs` of a record or `signatures` of an attestation file: closed
/// `{"key","value"}` objects with string members, any number of them.
#[must_use]
pub fn parse_sigs(value: &Value) -> Option<Vec<(&str, &str)>> {
    value
        .as_array()?
        .iter()
        .map(|item| {
            let object = closed(item, &["key", "value"])?;
            Some((object.get_str("key")?, object.get_str("value")?))
        })
        .collect()
}

/// The first signer with a suite that is not registered (§4.3 rule 2).
///
/// # Errors
/// `E_SUITE_UNKNOWN`.
pub fn check_suites(signers: &[Signer]) -> Result<(), Code> {
    if signers.iter().all(|signer| signer.key.suite.is_some()) {
        Ok(())
    } else {
        Err(e::SUITE_UNKNOWN)
    }
}

/// Rules 3 and 4 of §4.3: the signatures correspond one to one, in order, to the
/// signers, and every value has the form of §3.5.
///
/// # Errors
/// `E_SIG_MISMATCH`, then `E_SIG_VALUE`.
pub fn match_signatures(
    signers: Vec<Signer>,
    sigs: &[(&str, &str)],
) -> Result<Vec<Signature>, Code> {
    let same = signers.len() == sigs.len()
        && signers
            .iter()
            .zip(sigs)
            .all(|(signer, (key, _))| signer.key.text == *key);
    if !same {
        return Err(e::SIG_MISMATCH);
    }
    signers
        .into_iter()
        .zip(sigs)
        .map(|(signer, (_, value))| {
            let suite = signer.key.suite.ok_or(e::SUITE_UNKNOWN)?;
            // The encoded length is tested first, so that a long value is
            // never decoded.
            let value = Some(*value)
                .filter(|text| text.len() == encoded_len(suite.signature_len()))
                .and_then(|text| b64::decode_exact(text, suite.signature_len()).ok())
                .ok_or(e::SIG_VALUE)?;
            Ok(Signature {
                event: signer.event,
                identity: signer.identity,
                key: signer.key.text,
                suite,
                value,
            })
        })
        .collect()
}

/// Characters of the unpadded base64 form of `octets` octets.
fn encoded_len(octets: usize) -> usize {
    octets.saturating_mul(4).div_ceil(3)
}

/// R3 and R4.
fn finish(shape: Shape<'_>) -> Result<Content, Code> {
    if shape.stage == Stage::Accepted && shape.signers.is_empty() {
        return Err(e::SIG_REQUIRED);
    }
    check_suites(&shape.signers)?;
    let signatures = match_signatures(shape.signers, &shape.sigs)?;
    let body = parse_body(&shape.kind, shape.body)?;
    match &body {
        Body::Identity(event) => check_event(event, &shape.origin, &shape.actor)?,
        Body::GrantRevocation { .. } | Body::ConsentRevocation { .. } if signatures.len() != 1 => {
            return Err(e::ENV_SIGNERS);
        }
        _ => {}
    }
    Ok(Content::Normal(Box::new(Envelope {
        kind: shape.kind,
        origin: shape.origin,
        id: shape.id,
        stage: shape.stage,
        actor: shape.actor,
        recorded_at: shape.recorded_at,
        refs: shape.refs,
        labels: shape.labels,
        body,
        signatures,
    })))
}

/// The body tables. For an identity event this includes items 1 and 2 of §5.3,
/// which need the raw key strings.
fn parse_body(kind_name: &str, body: &Object) -> Result<Body, Code> {
    let parsed = match kind_name {
        kind::IDENTITY => return parse_event(body).map(|event| Body::Identity(Box::new(event))),
        kind::GRANT => parse_grant(body),
        kind::CONSENT_GRANTED => parse_consent(body),
        kind::CONSENT_REVOKED => parse_consent_revocation(body),
        kind::ERASURE => parse_erasure(body),
        kind::SEAL => parse_seal(body),
        other if other.starts_with("weave.") => return Err(e::KIND_UNREGISTERED),
        _ => Some(Body::Opaque),
    };
    parsed.ok_or(e::KIND_BODY_SCHEMA)
}

/// A string of `min` to `max` scalar values.
fn text(value: &Value, min: usize, max: usize) -> Option<&str> {
    value
        .as_str()
        .filter(|text| patterns::scalars_between(text, min, max))
}

/// A string of at most `max` scalar values, or `null`.
fn note(value: &Value, max: usize) -> Option<()> {
    (value.is_null() || text(value, 0, max).is_some()).then_some(())
}

fn bounded(object: &Object, name: &str, min: i64, max: i64) -> Option<i64> {
    object
        .get_i64(name)
        .filter(|number| (min..=max).contains(number))
}

fn scope(value: &Value) -> Option<Vec<String>> {
    let items = value.as_array()?;
    if !(1..=32).contains(&items.len()) {
        return None;
    }
    items
        .iter()
        .map(|item| text(item, 1, 256).map(ToOwned::to_owned))
        .collect()
}

fn distinct<T: AsRef<str>>(items: &[T]) -> bool {
    let mut seen = HashSet::new();
    items.iter().all(|item| seen.insert(item.as_ref()))
}

fn parse_grant(body: &Object) -> Option<Body> {
    match body.get_str("action")? {
        "grant" => {
            if !is_closed(body, &["action", "grant"], &[]) {
                return None;
            }
            let object = closed(
                body.get("grant")?,
                &[
                    "grantee",
                    "kinds",
                    "actions",
                    "scope",
                    "valid_until",
                    "depth",
                    "evidence",
                    "remedy",
                ],
            )?;
            let grantee = closed(object.get("grantee")?, &["identity", "inception"])?;
            let identity = grantee.get_str("identity").filter(|id| is_identity(id))?;
            let inception = grantee
                .get_str("inception")
                .filter(|text| is_digest(text))?;
            let kinds = object.get_array("kinds")?;
            if !(1..=64).contains(&kinds.len()) {
                return None;
            }
            let kinds: Vec<String> = kinds
                .iter()
                .map(|kind| {
                    kind.as_str()
                        .filter(|kind| patterns::is_kind_name(kind))
                        .map(ToOwned::to_owned)
                })
                .collect::<Option<_>>()?;
            let actions = object.get_array("actions")?;
            if !(1..=6).contains(&actions.len()) {
                return None;
            }
            let mut parsed_actions = Vec::with_capacity(actions.len());
            for action in actions {
                let action = Action::parse(action)?;
                if parsed_actions.contains(&action) {
                    return None;
                }
                parsed_actions.push(action);
            }
            let scope = scope(object.get("scope")?)?;
            if !distinct(&kinds) || !distinct(&scope) {
                return None;
            }
            Reference::parse_or_null(object.get("evidence")?)?;
            note(object.get("remedy")?, 1024)?;
            Some(Body::Grant(Box::new(Grant {
                grantee: identity.to_owned(),
                inception: inception.to_owned(),
                kinds,
                actions: parsed_actions,
                scope,
                valid_until: timestamp_or_null(object.get("valid_until")?)?,
                depth: bounded(object, "depth", 0, 7)?,
            })))
        }
        "revoke" => {
            if !is_closed(body, &["action", "revoke"], &[]) {
                return None;
            }
            let object = closed(body.get("revoke")?, &["grant", "at", "cause", "reason"])?;
            note(object.get("reason")?, 1024)?;
            Some(Body::GrantRevocation {
                grant: Reference::parse(object.get("grant")?)?,
                at: timestamp(object.get("at")?)?,
                compromised: match object.get_str("cause")? {
                    "ended" => false,
                    "compromised" => true,
                    _ => return None,
                },
            })
        }
        _ => None,
    }
}

fn parse_consent(body: &Object) -> Option<Body> {
    let members = [
        "purpose",
        "scope",
        "valid_from",
        "valid_until",
        "data_subject",
        "terms",
    ];
    if !is_closed(body, &members, &[]) {
        return None;
    }
    text(body.get("purpose")?, 1, 1024)?;
    scope(body.get("scope")?)?;
    let valid_from = timestamp(body.get("valid_from")?)?;
    let valid_until = timestamp_or_null(body.get("valid_until")?)?;
    Reference::parse_or_null(body.get("data_subject")?)?;
    note(body.get("terms")?, 65_536)?;
    Some(Body::Consent {
        window_ok: valid_until.is_none_or(|end| valid_from <= end),
    })
}

fn parse_consent_revocation(body: &Object) -> Option<Body> {
    if !is_closed(body, &["revokes", "at", "reason"], &[]) {
        return None;
    }
    note(body.get("reason")?, 1024)?;
    Some(Body::ConsentRevocation {
        revokes: Reference::parse(body.get("revokes")?)?,
        at: timestamp(body.get("at")?)?,
    })
}

/// The `reason` vocabulary of v1 §10.2.
const ERASURE_REASONS: [&str; 6] = [
    "data-subject-request",
    "legal",
    "safety",
    "mistaken-inclusion",
    "retention-expired",
    "other",
];

fn parse_erasure(body: &Object) -> Option<Body> {
    let members = ["erased", "reason", "reason_note", "basis", "executed_at"];
    if !is_closed(body, &members, &[]) {
        return None;
    }
    if !ERASURE_REASONS.contains(&body.get_str("reason")?) {
        return None;
    }
    note(body.get("reason_note")?, 1024)?;
    timestamp_or_null(body.get("executed_at")?)?;
    Some(Body::Erasure {
        erased: Reference::parse(body.get("erased")?)?,
        basis: Reference::parse_or_null(body.get("basis")?)?,
    })
}

fn parse_seal(body: &Object) -> Option<Body> {
    let members = ["sealed_format", "form", "digest", "size", "blob"];
    if !is_closed(body, &members, &[]) || body.get_str("sealed_format")? != "weave-record/1" {
        return None;
    }
    let digest = body.get_str("digest").filter(|text| is_digest(text))?;
    let size = u64::try_from(body.get_i64("size")?).ok()?;
    let blob = match body.get("blob")? {
        Value::Null => None,
        value => Some(value.as_str().filter(|text| is_digest(text))?.to_owned()),
    };
    match body.get_str("form")? {
        "zip" => {}
        "tree" if blob.is_none() => {}
        _ => return None,
    }
    Some(Body::Seal(Seal {
        digest: digest.to_owned(),
        size,
        blob,
    }))
}

/// An identity event before its keys are decoded.
struct RawEvent<'a> {
    kind: EventType,
    class: Class,
    seq: i64,
    epoch: i64,
    prev: Option<String>,
    keys: Vec<(KeyId, &'a str, KeyPurpose, Option<Timestamp>)>,
    recovery: KeyId,
    recovery_key: Option<(KeyId, &'a str)>,
    reason: Option<RecoveryReason>,
    cutoffs: Vec<(KeyId, Timestamp, bool)>,
    history_cutoff: Option<Timestamp>,
}

/// The table of §5.2.
fn parse_raw_event(body: &Object) -> Option<RawEvent<'_>> {
    let members = [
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
    ];
    if !is_closed(body, &members, &[]) {
        return None;
    }
    let kind = match body.get_str("type")? {
        "inception" => EventType::Inception,
        "rotation" => EventType::Rotation,
        "recovery" => EventType::Recovery,
        "deactivation" => EventType::Deactivation,
        _ => return None,
    };
    let prev = match body.get("prev")? {
        Value::Null => None,
        value => Some(value.as_str().filter(|text| is_digest(text))?.to_owned()),
    };
    let items = body.get_array("keys")?;
    if items.len() > limits::MAX_KEYS {
        return None;
    }
    let mut keys = Vec::with_capacity(items.len());
    for item in items {
        let entry = closed(item, &["key", "public_key", "purpose", "valid_until"])?;
        let purpose = match entry.get_str("purpose")? {
            "control" => KeyPurpose::Control,
            "record" => KeyPurpose::Record,
            "manifest" => KeyPurpose::Manifest,
            _ => return None,
        };
        keys.push((
            key_id(entry.get_str("key")?)?,
            entry.get_str("public_key")?,
            purpose,
            timestamp_or_null(entry.get("valid_until")?)?,
        ));
    }
    if !strictly_sorted(keys.iter().map(|(key, ..)| key.text.as_str())) {
        return None;
    }
    let recovery_key = match body.get("recovery_key")? {
        Value::Null => None,
        value => {
            let entry = closed(value, &["key", "public_key"])?;
            Some((key_id(entry.get_str("key")?)?, entry.get_str("public_key")?))
        }
    };
    let reason = match body.get("reason")? {
        Value::Null => None,
        value => Some(match value.as_str()? {
            "planned" => RecoveryReason::Planned,
            "key-compromise" => RecoveryReason::KeyCompromise,
            "algorithm-failure" => RecoveryReason::AlgorithmFailure,
            _ => return None,
        }),
    };
    let items = body.get_array("cutoffs")?;
    if items.len() > limits::MAX_CUTOFFS {
        return None;
    }
    let mut cutoffs = Vec::with_capacity(items.len());
    for item in items {
        let entry = closed(item, &["at", "key", "reason"])?;
        let retired = match entry.get_str("reason")? {
            "retired" => true,
            "compromised" => false,
            _ => return None,
        };
        cutoffs.push((
            key_id(entry.get_str("key")?)?,
            timestamp(entry.get("at")?)?,
            retired,
        ));
    }
    if !strictly_sorted(cutoffs.iter().map(|(key, ..)| key.text.as_str())) {
        return None;
    }
    Some(RawEvent {
        kind,
        class: Class::parse(body.get("class")?)?,
        seq: bounded(body, "seq", 0, limits::MAX_SEQ)?,
        epoch: bounded(body, "epoch", 0, limits::MAX_SEQ)?,
        prev,
        keys,
        recovery: key_id(body.get_str("recovery")?)?,
        recovery_key,
        reason,
        cutoffs,
        history_cutoff: timestamp_or_null(body.get("history_cutoff")?)?,
    })
}

/// Decodes a public key and recomputes its key id (§2.3).
fn decode_key(key: &KeyId, suite: Suite, public_key: &str) -> Result<Vec<u8>, Code> {
    Some(public_key)
        .filter(|text| text.len() == encoded_len(suite.public_key_len()))
        .and_then(|text| b64::decode_exact(text, suite.public_key_len()).ok())
        .filter(|bytes| suite.key_id(bytes) == key.text)
        .ok_or(e::KEY_ID)
}

/// The body schema of §5.2 and items 1 and 2 of §5.3.
fn parse_event(body: &Object) -> Result<Event, Code> {
    let raw = parse_raw_event(body).ok_or(e::KIND_BODY_SCHEMA)?;
    let suite_of = |key: &KeyId| key.suite.ok_or(e::SUITE_UNKNOWN);
    for (key, ..) in &raw.keys {
        suite_of(key)?;
    }
    suite_of(&raw.recovery)?;
    if let Some((key, _)) = &raw.recovery_key {
        suite_of(key)?;
    }
    for (key, ..) in &raw.cutoffs {
        suite_of(key)?;
    }
    let mut keys = Vec::with_capacity(raw.keys.len());
    for (key, public_key, purpose, valid_until) in raw.keys {
        let suite = suite_of(&key)?;
        keys.push(KeyEntry {
            public_key: decode_key(&key, suite, public_key)?,
            key: key.text,
            suite,
            purpose,
            valid_until,
        });
    }
    let recovery_key = match raw.recovery_key {
        None => None,
        Some((key, public_key)) => {
            let bytes = decode_key(&key, suite_of(&key)?, public_key)?;
            Some((key.text, bytes))
        }
    };
    Ok(Event {
        kind: raw.kind,
        class: raw.class,
        seq: raw.seq,
        epoch: raw.epoch,
        prev: raw.prev,
        keys,
        recovery: raw.recovery.text,
        recovery_key,
        reason: raw.reason,
        cutoffs: raw
            .cutoffs
            .into_iter()
            .map(|(key, at, retired)| KeyCutoff {
                at,
                key: key.text,
                retired,
            })
            .collect(),
        history_cutoff: raw.history_cutoff,
    })
}

/// True when `key` is a key id of the recovery suite.
fn is_recovery_key(key: &str) -> bool {
    key_id(key).is_some_and(|key| key.suite == Some(Suite::SlhDsa))
}

/// Item 3 of §5.3.
fn check_event(event: &Event, origin: &Origin, actor: &Actor) -> Result<(), Code> {
    let revealed = event.recovery_key.as_ref().map(|(key, _)| key.as_str());
    let recovery_ok = is_recovery_key(&event.recovery)
        && event.key(&event.recovery).is_none()
        && revealed.is_none_or(|key| {
            // Only the recovery key that ends a log is also the committed one.
            is_recovery_key(key)
                && event.key(key).is_none()
                && (key == event.recovery) == (event.kind == EventType::Deactivation)
        });
    let ok = origin.instance == actor.identity
        && actor.class == event.class
        && recovery_ok
        && event
            .control()
            .is_none_or(|control| control.valid_until.is_none())
        && event
            .cutoffs
            .iter()
            .all(|cutoff| event.key(&cutoff.key).is_none())
        && fits_type_row(event);
    if ok {
        Ok(())
    } else {
        Err(e::IDENTITY_EVENT)
    }
}

/// The row of the table of §5.3 for the type of the event.
fn fits_type_row(event: &Event) -> bool {
    let controls = event
        .keys
        .iter()
        .filter(|entry| entry.purpose == KeyPurpose::Control)
        .count();
    let all = |suite: Suite| event.keys.iter().all(|entry| entry.suite == suite);
    let plain =
        event.recovery_key.is_none() && event.reason.is_none() && event.history_cutoff.is_none();
    match event.kind {
        EventType::Inception => {
            event.prev.is_none()
                && event.seq == 0
                && event.epoch == 0
                && controls == 1
                && all(Suite::Composite)
                && plain
                && event.cutoffs.is_empty()
        }
        EventType::Rotation => {
            event.prev.is_some()
                && event.seq >= 1
                && controls == 1
                && (all(Suite::Composite) || all(Suite::SlhDsa))
                && plain
        }
        EventType::Recovery => {
            let reason_ok = match event.reason {
                None => false,
                Some(RecoveryReason::Planned) => event.history_cutoff.is_none(),
                Some(RecoveryReason::KeyCompromise) => true,
                Some(RecoveryReason::AlgorithmFailure) => {
                    event.history_cutoff.is_some() && all(Suite::SlhDsa)
                }
            };
            event.prev.is_some()
                && event.seq >= 1
                && event.epoch >= 1
                && controls == 1
                && (all(Suite::Composite) || all(Suite::SlhDsa))
                && event.recovery_key.is_some()
                && reason_ok
        }
        EventType::Deactivation => {
            event.prev.is_some()
                && event.seq >= 1
                && event.keys.is_empty()
                && event.reason.is_none()
                && event.history_cutoff.is_none()
                && (event.recovery_key.is_none() || event.epoch >= 1)
        }
    }
}
