// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! `manifest.json` (§8.3), the attestation file (§8.4) and the link to the
//! previous manifest (§8.5).

use crate::json;
use crate::patterns;
use crate::v2::codes::{e, Code};
use crate::v2::digest::{self, EvidenceHash};
use crate::v2::grammar::{
    closed, is_closed, is_digest, is_identity, is_v1_digest, strictly_sorted, timestamp, Origin,
};
use crate::v2::limits;
use crate::v2::record::{
    check_suites, match_signatures, parse_signer, parse_sigs, signer_list_ok, Signature, Signer,
    FORMAT,
};
use crate::value::{Object, Value};

/// The `format` value of version 1, as named by `previous_manifest` and seals.
pub const FORMAT_V1: &str = "weave-record/1";

/// One entry of `records`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordEntry {
    /// Record digest.
    pub digest: String,
    /// File digest.
    pub file_digest: String,
    /// `id` of the record.
    pub id: String,
    /// `kind` of the record.
    pub kind: String,
}

/// `previous_manifest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Previous {
    /// Digest of the previous manifest, by the rule of its format.
    pub digest: String,
    /// True for a version 1 predecessor.
    pub v1: bool,
}

impl Previous {
    /// The member `format`.
    #[must_use]
    pub fn format(&self) -> &'static str {
        if self.v1 {
            FORMAT_V1
        } else {
            FORMAT
        }
    }
}

/// A manifest that passed §8.3.
#[derive(Clone, Debug)]
pub struct Manifest {
    /// The publisher.
    pub origin: Origin,
    /// Claimed time of creation, as written.
    pub created_at: String,
    /// Records, sorted by record digest.
    pub records: Vec<RecordEntry>,
    /// Blob digests and sizes, sorted by digest.
    pub blobs: Vec<(String, u64)>,
    /// Link to the previous manifest.
    pub previous: Option<Previous>,
    /// Required signers.
    pub signers: Vec<Signer>,
}

/// G2 and G3 for the bytes of a manifest within its size limit.
///
/// # Errors
/// `E_JSON_*`, `E_MANIFEST_FORMAT`, `E_MANIFEST_SCHEMA`, `E_SUITE_UNKNOWN` or
/// `E_MANIFEST_SIGNER`.
pub fn parse_manifest(bytes: &[u8]) -> Result<Manifest, Code> {
    let object = json::parse_canonical_object(bytes, limits::MAX_MANIFEST_BYTES)?;
    if object.get_str("format") != Some(FORMAT) {
        return Err(e::MANIFEST_FORMAT);
    }
    let manifest = manifest_shape(&object).ok_or(e::MANIFEST_SCHEMA)?;
    check_suites(&manifest.signers)?;
    if manifest
        .signers
        .iter()
        .all(|signer| signer.identity != manifest.origin.instance)
    {
        return Err(e::MANIFEST_SIGNER);
    }
    Ok(manifest)
}

fn manifest_shape(object: &Object) -> Option<Manifest> {
    let members = [
        "format",
        "origin",
        "created_at",
        "records",
        "blobs",
        "previous_manifest",
        "signers",
    ];
    if !is_closed(object, &members, &[]) {
        return None;
    }
    timestamp(object.get("created_at")?)?;
    let records = object.get_array("records")?;
    let blobs = object.get_array("blobs")?;
    let signers = object.get_array("signers")?;
    if !(1..=limits::MAX_RECORDS).contains(&records.len())
        || blobs.len() > limits::MAX_BLOBS
        || !(1..=limits::MAX_SIGNERS).contains(&signers.len())
    {
        return None;
    }
    let records: Vec<RecordEntry> = records.iter().map(record_entry).collect::<Option<_>>()?;
    let blobs: Vec<(String, u64)> = blobs.iter().map(blob_entry).collect::<Option<_>>()?;
    let signers: Vec<Signer> = signers.iter().map(parse_signer).collect::<Option<_>>()?;
    let sorted = strictly_sorted(records.iter().map(|entry| entry.digest.as_str()))
        && strictly_sorted(blobs.iter().map(|(digest, _)| digest.as_str()));
    if !sorted || !signer_list_ok(&signers) {
        return None;
    }
    Some(Manifest {
        origin: Origin::parse(object.get("origin")?, is_identity)?,
        created_at: object.get_str("created_at")?.to_owned(),
        records,
        blobs,
        previous: previous(object.get("previous_manifest")?)?,
        signers,
    })
}

fn record_entry(value: &Value) -> Option<RecordEntry> {
    let object = closed(value, &["digest", "file_digest", "id", "kind"])?;
    let text = |name: &str, ok: fn(&str) -> bool| {
        object
            .get_str(name)
            .filter(|text| ok(text))
            .map(ToOwned::to_owned)
    };
    Some(RecordEntry {
        digest: text("digest", is_digest)?,
        file_digest: text("file_digest", is_digest)?,
        id: text("id", patterns::is_envelope_id)?,
        kind: text("kind", patterns::is_kind_name)?,
    })
}

fn blob_entry(value: &Value) -> Option<(String, u64)> {
    let object = closed(value, &["digest", "size"])?;
    let digest = object.get_str("digest").filter(|text| is_digest(text))?;
    let size = u64::try_from(object.get_i64("size")?).ok()?;
    (size <= limits::MAX_BLOB_BYTES).then(|| (digest.to_owned(), size))
}

fn previous(value: &Value) -> Option<Option<Previous>> {
    if value.is_null() {
        return Some(None);
    }
    let object = closed(value, &["digest", "format"])?;
    let digest = object.get_str("digest")?;
    let v1 = match object.get_str("format")? {
        FORMAT if is_digest(digest) => false,
        FORMAT_V1 if is_v1_digest(digest) => true,
        _ => return None,
    };
    Some(Some(Previous {
        digest: digest.to_owned(),
        v1,
    }))
}

/// An attestation file that passed §8.4 for its manifest.
#[derive(Clone, Debug)]
pub struct Attestation {
    /// The array `signatures` as written (part of the evidence value).
    pub raw_signatures: Value,
    /// The signatures, matched with the manifest signers.
    pub signatures: Vec<Signature>,
    /// Listed receipts: file digest and hash.
    pub timestamps: Vec<(String, EvidenceHash)>,
}

/// The checks of G4 on the bytes of an attestation file. No signature is
/// verified here.
///
/// # Errors
/// `E_JSON_*`, `E_ATTESTATION_SCHEMA`, `E_MANIFEST_DIGEST`, `E_SIG_MISMATCH` or
/// `E_SIG_VALUE`.
pub fn parse_attestation(
    bytes: &[u8],
    manifest_digest: &str,
    signers: &[Signer],
) -> Result<Attestation, Code> {
    let object = json::parse_canonical_object(bytes, limits::MAX_ATTESTATION_BYTES)?;
    let members = ["format", "digest", "signatures", "timestamps"];
    if !is_closed(&object, &members, &[]) || object.get_str("format") != Some(FORMAT) {
        return Err(e::ATTESTATION_SCHEMA);
    }
    let digest = object
        .get_str("digest")
        .filter(|text| is_digest(text))
        .ok_or(e::ATTESTATION_SCHEMA)?;
    let raw_signatures = object.get("signatures").ok_or(e::ATTESTATION_SCHEMA)?;
    let sigs = parse_sigs(raw_signatures).ok_or(e::ATTESTATION_SCHEMA)?;
    let timestamps = object
        .get_array("timestamps")
        .filter(|items| items.len() <= limits::MAX_RECEIPTS)
        .and_then(|items| items.iter().map(timestamp_entry).collect::<Option<_>>())
        .ok_or(e::ATTESTATION_SCHEMA)?;
    if digest != manifest_digest {
        return Err(e::MANIFEST_DIGEST);
    }
    Ok(Attestation {
        signatures: match_signatures(signers.to_vec(), &sigs)?,
        raw_signatures: raw_signatures.clone(),
        timestamps,
    })
}

fn timestamp_entry(value: &Value) -> Option<(String, EvidenceHash)> {
    let object = closed(value, &["digest", "hash"])?;
    let digest = object.get_str("digest").filter(|text| is_digest(text))?;
    let hash = match object.get_str("hash")? {
        "sha384" => EvidenceHash::Sha384,
        "sha512" => EvidenceHash::Sha512,
        _ => return None,
    };
    Some((digest.to_owned(), hash))
}

/// True when the bytes of `previous/manifest.json` fit the link of `manifest`
/// (§8.5).
#[must_use]
pub fn previous_fits(bytes: &[u8], link: &Previous, manifest: &Manifest) -> bool {
    let Ok(object) = json::parse_canonical_object(bytes, limits::MAX_MANIFEST_BYTES) else {
        return false;
    };
    let origin = |name: &str| {
        object
            .get_object("origin")
            .and_then(|origin| origin.get_str(name))
    };
    let (format, digest) = if link.v1 {
        (
            FORMAT_V1,
            crate::digest::manifest_digest(digest::without_final_lf(bytes)),
        )
    } else {
        (FORMAT, digest::manifest_digest(bytes))
    };
    object.get_str("format") == Some(format)
        && digest == link.digest
        && origin("project") == Some(manifest.origin.project.as_str())
        && (link.v1 || origin("instance") == Some(manifest.origin.instance.as_str()))
}
