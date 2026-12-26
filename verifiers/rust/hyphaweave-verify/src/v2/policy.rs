// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! The local policy file (§6): the only source of trust of a run.

use std::collections::HashMap;

use crate::options::UsageError;
use crate::time::Timestamp;
use crate::v2::digest;
use crate::v2::grammar::{
    closed, is_closed, is_digest, is_identity, strictly_sorted, timestamp, timestamp_or_null,
};
use crate::v2::limits;
use crate::v2::suites::Suite;
use crate::value::{Object, Value};
use crate::{json, v2::codes::e, v2::codes::Code};

/// State of a suite (§6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuiteState {
    /// `approved`
    Approved,
    /// `deprecated`, with an optional cutoff.
    Deprecated(Option<Timestamp>),
    /// `prohibited`
    Prohibited,
}

/// A local anchor for one identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Anchor {
    /// Digest of the inception event.
    pub inception: String,
    /// Pinned head.
    pub head: Option<String>,
}

/// A checked `weave-policy/1` object.
#[derive(Clone, Debug)]
pub struct Policy {
    /// `D(policy)`.
    pub digest: String,
    /// Chosen by the operator.
    pub version: i64,
    /// The instant for which the verdict is asked.
    pub evaluation_time: Timestamp,
    /// End of trust in SHA-384.
    pub digest_cutoff: Option<Timestamp>,
    composite: SuiteState,
    slh_dsa: SuiteState,
    anchors: HashMap<String, Anchor>,
    tsa: HashMap<String, Option<Timestamp>>,
}

impl Policy {
    /// Reads a policy file.
    ///
    /// # Errors
    /// Every defect is a usage error (§6.1).
    pub fn parse(bytes: &[u8]) -> Result<Self, UsageError> {
        let usage = |text: &str| UsageError(format!("policy: {text}"));
        if bytes.len() > limits::MAX_POLICY_BYTES {
            return Err(usage("larger than 1048576 bytes"));
        }
        let object = json::parse_object(bytes)
            .map_err(|error| usage(&format!("not a WR-CJ object ({})", error.code)))?;
        Self::from_object(&object).ok_or_else(|| usage("not a weave-policy/1 object"))
    }

    fn from_object(object: &Object) -> Option<Self> {
        let members = [
            "format",
            "version",
            "evaluation_time",
            "suites",
            "digest_cutoff",
            "anchors",
            "tsa",
        ];
        if !is_closed(object, &members, &[]) || object.get_str("format")? != "weave-policy/1" {
            return None;
        }
        let version = object.get_i64("version").filter(|number| *number >= 1)?;
        let suites = closed(
            object.get("suites")?,
            &[Suite::Composite.name(), Suite::SlhDsa.name()],
        )?;
        let anchors = object.get_array("anchors")?;
        let tsa = object.get_array("tsa")?;
        if anchors.len() > limits::MAX_ANCHORS || tsa.len() > limits::MAX_TSA {
            return None;
        }
        let anchors: Vec<(&str, Anchor)> =
            anchors.iter().map(parse_anchor).collect::<Option<_>>()?;
        let tsa: Vec<(&str, Option<Timestamp>)> =
            tsa.iter().map(parse_tsa).collect::<Option<_>>()?;
        if !strictly_sorted(anchors.iter().map(|(identity, _)| *identity))
            || !strictly_sorted(tsa.iter().map(|(certificate, _)| *certificate))
        {
            return None;
        }
        Some(Self {
            digest: digest::purpose_digest(
                digest::prefix::POLICY,
                &json::canonical_object_bytes(object),
            ),
            version,
            evaluation_time: timestamp(object.get("evaluation_time")?)?,
            digest_cutoff: timestamp_or_null(object.get("digest_cutoff")?)?,
            composite: parse_state(suites.get(Suite::Composite.name())?)?,
            slh_dsa: parse_state(suites.get(Suite::SlhDsa.name())?)?,
            anchors: anchors
                .into_iter()
                .map(|(identity, anchor)| (identity.to_owned(), anchor))
                .collect(),
            tsa: tsa
                .into_iter()
                .map(|(certificate, cutoff)| (certificate.to_owned(), cutoff))
                .collect(),
        })
    }

    /// The state of a suite.
    #[must_use]
    pub fn state(&self, suite: Suite) -> SuiteState {
        match suite {
            Suite::Composite => self.composite,
            Suite::SlhDsa => self.slh_dsa,
        }
    }

    /// The anchor of an identity.
    #[must_use]
    pub fn anchor(&self, identity: &str) -> Option<&Anchor> {
        self.anchors.get(identity)
    }

    /// The entry of a TSA certificate fingerprint: its cutoff, or `None` when the
    /// certificate is not trusted.
    #[must_use]
    pub fn tsa_cutoff(&self, fingerprint: &str) -> Option<Option<Timestamp>> {
        self.tsa.get(fingerprint).copied()
    }

    /// `pass(C)` of §5.8 with the evidence bound `bound`.
    #[must_use]
    pub fn pass(&self, cutoff: Option<Timestamp>, bound: Option<Timestamp>) -> bool {
        cutoff.is_none_or(|cutoff| {
            self.evaluation_time < cutoff || bound.is_some_and(|bound| bound <= cutoff)
        })
    }

    /// The two suite tests of §5.8.
    ///
    /// # Errors
    /// `E_SUITE_PROHIBITED` or `E_SUITE_CUTOFF`.
    pub fn check_suite(&self, suite: Suite, bound: Option<Timestamp>) -> Result<(), Code> {
        match self.state(suite) {
            SuiteState::Approved => Ok(()),
            SuiteState::Prohibited => Err(e::SUITE_PROHIBITED),
            SuiteState::Deprecated(cutoff) if self.pass(cutoff, bound) => Ok(()),
            SuiteState::Deprecated(_) => Err(e::SUITE_CUTOFF),
        }
    }

    /// True when the suite is `deprecated`.
    #[must_use]
    pub fn is_deprecated(&self, suite: Suite) -> bool {
        matches!(self.state(suite), SuiteState::Deprecated(_))
    }

    /// The digest cutoff, when it has passed (§6.3).
    #[must_use]
    pub fn passed_digest_cutoff(&self) -> Option<Timestamp> {
        self.digest_cutoff
            .filter(|cutoff| self.evaluation_time >= *cutoff)
    }
}

fn parse_state(value: &Value) -> Option<SuiteState> {
    let object = closed(value, &["cutoff", "state"])?;
    let cutoff = timestamp_or_null(object.get("cutoff")?)?;
    match (object.get_str("state")?, cutoff) {
        ("approved", None) => Some(SuiteState::Approved),
        ("deprecated", cutoff) => Some(SuiteState::Deprecated(cutoff)),
        ("prohibited", None) => Some(SuiteState::Prohibited),
        _ => None,
    }
}

fn parse_anchor(value: &Value) -> Option<(&str, Anchor)> {
    let object = closed(value, &["head", "identity", "inception"])?;
    let head = match object.get("head")? {
        Value::Null => None,
        value => Some(value.as_str().filter(|text| is_digest(text))?.to_owned()),
    };
    let inception = object
        .get_str("inception")
        .filter(|text| is_digest(text))?
        .to_owned();
    let identity = object.get_str("identity").filter(|id| is_identity(id))?;
    Some((identity, Anchor { inception, head }))
}

fn parse_tsa(value: &Value) -> Option<(&str, Option<Timestamp>)> {
    let object = closed(value, &["certificate", "cutoff"])?;
    let certificate = object
        .get_str("certificate")
        .filter(|text| is_digest(text))?;
    Some((certificate, timestamp_or_null(object.get("cutoff")?)?))
}
