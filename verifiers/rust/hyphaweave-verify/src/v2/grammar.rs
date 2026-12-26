// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Grammars and small closed objects shared by records, manifests and the
//! policy (§2, §4.1, §4.5).

use crate::patterns;
use crate::time::Timestamp;
use crate::v2::limits;
use crate::v2::suites::Suite;
use crate::value::{Object, Value};

/// True when `object` has every name of `required` and no name outside
/// `required` and `optional`.
#[must_use]
pub fn is_closed(object: &Object, required: &[&str], optional: &[&str]) -> bool {
    required.iter().all(|name| object.contains(name))
        && object
            .keys()
            .all(|name| required.contains(&name) || optional.contains(&name))
}

/// The object of `value` when it is closed with exactly the members `required`.
#[must_use]
pub fn closed<'a>(value: &'a Value, required: &[&str]) -> Option<&'a Object> {
    value
        .as_object()
        .filter(|object| is_closed(object, required, &[]))
}

fn is_lower_hex(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// True for an identity id (§2.4).
#[must_use]
pub fn is_identity(text: &str) -> bool {
    text.strip_prefix("weave-id:")
        .is_some_and(|hex| is_lower_hex(hex, 64))
}

/// True for a digest string (§2.2).
#[must_use]
pub fn is_digest(text: &str) -> bool {
    digest_hex(text).is_some()
}

/// The hexadecimal part of a digest string.
#[must_use]
pub fn digest_hex(text: &str) -> Option<&str> {
    text.strip_prefix("sha384:")
        .filter(|hex| is_digest_hex(hex))
}

/// True for 96 lowercase hexadecimal characters.
#[must_use]
pub fn is_digest_hex(text: &str) -> bool {
    is_lower_hex(text, 96)
}

/// True for a version 1 digest: `sha256:` and 64 lowercase hex characters.
#[must_use]
pub fn is_v1_digest(text: &str) -> bool {
    text.strip_prefix("sha256:")
        .is_some_and(|hex| is_lower_hex(hex, 64))
}

/// A key id with the grammar of §2.3. `suite` is `None` for a suite name that is
/// not registered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyId {
    /// The complete key id.
    pub text: String,
    /// The registered suite it names.
    pub suite: Option<Suite>,
}

/// Parses `^[a-z][a-z0-9-]{0,63}:[0-9a-f]{96}$`.
#[must_use]
pub fn key_id(text: &str) -> Option<KeyId> {
    let (name, hex) = text.split_once(':')?;
    let mut bytes = name.bytes();
    let well_formed = bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
        && name.len() <= 64
        && bytes.all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        && is_lower_hex(hex, 96);
    well_formed.then(|| KeyId {
        text: text.to_owned(),
        suite: Suite::from_name(name),
    })
}

/// A timestamp literal, or `None` for any other value.
#[must_use]
pub fn timestamp(value: &Value) -> Option<Timestamp> {
    value.as_str().and_then(Timestamp::parse)
}

/// A timestamp literal or `null`; the outer `None` is a violation.
#[must_use]
pub fn timestamp_or_null(value: &Value) -> Option<Option<Timestamp>> {
    if value.is_null() {
        Some(None)
    } else {
        timestamp(value).map(Some)
    }
}

/// Members of a sequence are strictly ascending by the octets of their UTF-8
/// form (§2.1).
#[must_use]
pub fn strictly_sorted<'a>(mut names: impl Iterator<Item = &'a str>) -> bool {
    let Some(mut previous) = names.next() else {
        return true;
    };
    for name in names {
        if previous.as_bytes() >= name.as_bytes() {
            return false;
        }
        previous = name;
    }
    true
}

/// `{"project","instance"}`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Origin {
    /// Project slug.
    pub project: String,
    /// Identity id, or a version 1 key id in a version 1 reference.
    pub instance: String,
}

impl Origin {
    /// Parses an origin whose `instance` satisfies `instance_ok`.
    #[must_use]
    pub fn parse(value: &Value, instance_ok: impl Fn(&str) -> bool) -> Option<Self> {
        let object = closed(value, &["project", "instance"])?;
        let project = object.get_str("project")?;
        let instance = object.get_str("instance")?;
        (patterns::is_project_slug(project) && instance_ok(instance)).then(|| Self {
            project: project.to_owned(),
            instance: instance.to_owned(),
        })
    }

    /// The report form.
    #[must_use]
    pub fn to_value(&self) -> Value {
        let mut object = Object::new();
        object.insert("instance", self.instance.as_str());
        object.insert("project", self.project.as_str());
        Value::Object(object)
    }
}

/// A reference (§4.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reference {
    /// Origin of the target.
    pub origin: Origin,
    /// Id of the target.
    pub id: String,
    /// Record digest of the target.
    pub digest: String,
    /// Claimed kind of the target.
    pub kind: Option<String>,
    /// True for the version 1 form.
    pub v1: bool,
}

/// A hint: a URI whose characters after the first `:` are U+0021–U+007E.
fn is_hint(value: &Value) -> bool {
    value.as_str().is_some_and(|text| {
        patterns::is_uri_hint(text)
            && text
                .split_once(':')
                .is_some_and(|(_, rest)| rest.bytes().all(|byte| (0x21..=0x7E).contains(&byte)))
    })
}

impl Reference {
    /// Parses a reference of either form.
    #[must_use]
    pub fn parse_any(value: &Value) -> Option<Self> {
        let object = value.as_object()?;
        if !is_closed(object, &["origin", "id", "digest"], &["kind", "hints"]) {
            return None;
        }
        let digest = object.get_str("digest")?;
        let v1 = is_v1_digest(digest);
        if !v1 && !is_digest(digest) {
            return None;
        }
        let origin = Origin::parse(object.get("origin")?, |instance| {
            if v1 {
                crate::digest::is_valid_key_id(instance)
            } else {
                is_identity(instance)
            }
        })?;
        let id = object.get_str("id")?;
        if !patterns::is_envelope_id(id) {
            return None;
        }
        let kind = match object.get("kind") {
            None => None,
            Some(value) => {
                let kind = value.as_str()?;
                if !patterns::is_kind_name(kind) {
                    return None;
                }
                Some(kind.to_owned())
            }
        };
        if let Some(hints) = object.get("hints") {
            let hints = hints.as_array()?;
            if hints.len() > limits::MAX_HINTS || !hints.iter().all(is_hint) {
                return None;
            }
        }
        Some(Self {
            origin,
            id: id.to_owned(),
            digest: digest.to_owned(),
            kind,
            v1,
        })
    }

    /// Parses a reference of the version 2 form.
    #[must_use]
    pub fn parse(value: &Value) -> Option<Self> {
        Self::parse_any(value).filter(|reference| !reference.v1)
    }

    /// Parses a reference of the version 2 form or `null`; the outer `None` is a
    /// violation.
    #[must_use]
    pub fn parse_or_null(value: &Value) -> Option<Option<Self>> {
        if value.is_null() {
            Some(None)
        } else {
            Self::parse(value).map(Some)
        }
    }
}
