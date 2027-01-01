// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Digest constructions of `weave-record/2` (§2.2).
//!
//! The only digest of the format is SHA-384 with a purpose prefix, never
//! truncated. SHA-512 occurs inside the composite signature and in hash renewal
//! (§9.2) only.

use sha2::{Digest, Sha384, Sha512};

use crate::digest::to_lower_hex;
use crate::json;
use crate::value::Object;

/// Domain-separation prefixes, each with its final LF.
pub mod prefix {
    /// Record digest.
    pub const RECORD: &[u8] = b"weave-record/2/record\n";
    /// Manifest digest.
    pub const MANIFEST: &[u8] = b"weave-record/2/manifest\n";
    /// File digest.
    pub const FILE: &[u8] = b"weave-record/2/file\n";
    /// Blob digest.
    pub const BLOB: &[u8] = b"weave-record/2/blob\n";
    /// Key id.
    pub const KEY_ID: &[u8] = b"weave-record/2/key-id\n";
    /// Evidence value and evidence digest.
    pub const EVIDENCE: &[u8] = b"weave-record/2/evidence\n";
    /// Seal of a version 1 zip.
    pub const SEAL_ZIP: &[u8] = b"weave-record/2/seal-zip\n";
    /// Seal of a version 1 directory tree.
    pub const SEAL_TREE: &[u8] = b"weave-record/2/seal-tree\n";
    /// Policy digest.
    pub const POLICY: &[u8] = b"weave-policy/1\n";
}

/// Hash of an evidence set entry (§9.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceHash {
    /// SHA-384.
    Sha384,
    /// SHA-512 (hash renewal).
    Sha512,
}

impl EvidenceHash {
    /// The name in the attestation file and in the report.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
        }
    }

    /// The hash value over the concatenation of `parts`.
    #[must_use]
    pub fn digest(self, parts: &[&[u8]]) -> Vec<u8> {
        match self {
            Self::Sha384 => sha384(parts).to_vec(),
            Self::Sha512 => sha512(parts).to_vec(),
        }
    }

    /// `h(x)` of §9.2: lowercase hex over the file prefix and `bytes`.
    #[must_use]
    pub fn file_hex(self, bytes: &[u8]) -> String {
        to_lower_hex(&self.digest(&[prefix::FILE, bytes]))
    }
}

/// SHA-384 over the concatenation of `parts`.
#[must_use]
pub fn sha384(parts: &[&[u8]]) -> [u8; 48] {
    let mut hasher = Sha384::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// SHA-512 over the concatenation of `parts`.
#[must_use]
pub fn sha512(parts: &[&[u8]]) -> [u8; 64] {
    let mut hasher = Sha512::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// A digest string over the raw SHA-384 value.
fn digest_string(value: &[u8; 48]) -> String {
    format!("sha384:{}", to_lower_hex(value))
}

/// `D(purpose, x)` of §2.2.
#[must_use]
pub fn purpose_digest(purpose: &[u8], input: &[u8]) -> String {
    digest_string(&sha384(&[purpose, input]))
}

/// Plain SHA-384 without a prefix, as a digest string: the certificate
/// fingerprint of a TSA anchor and the report member `input.digest`.
#[must_use]
pub fn plain_digest(input: &[u8]) -> String {
    digest_string(&sha384(&[input]))
}

/// Record digest: the canonical record without its top-level member `sigs`.
#[must_use]
pub fn record_digest(record: &Object) -> String {
    purpose_digest(
        prefix::RECORD,
        &json::canonical_object_bytes(&record.without("sigs")),
    )
}

/// Digest of the complete bytes of a file.
#[must_use]
pub fn file_digest(bytes: &[u8]) -> String {
    purpose_digest(prefix::FILE, bytes)
}

/// Manifest digest of a file in canonical file form: a final LF is left out.
#[must_use]
pub fn manifest_digest(file: &[u8]) -> String {
    purpose_digest(prefix::MANIFEST, without_final_lf(file))
}

/// The bytes of a canonical file without its optional final LF.
#[must_use]
pub fn without_final_lf(file: &[u8]) -> &[u8] {
    file.strip_suffix(b"\n").unwrap_or(file)
}

/// The digests of a blob, computed in one pass while the file is read.
pub struct BlobHasher {
    blob: Sha384,
    seal: Sha384,
    renewal: Sha512,
    size: u64,
}

/// What a container knows about one blob file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobFacts {
    /// Blob digest.
    pub digest: String,
    /// Length in octets.
    pub size: u64,
    /// Digest of the bytes as a sealed zip (§10).
    pub seal_zip: String,
    /// `h(x)` of §9.2 with SHA-512.
    pub file_sha512: String,
}

impl Default for BlobHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl BlobHasher {
    /// Starts an empty blob.
    #[must_use]
    pub fn new() -> Self {
        let mut blob = Sha384::new();
        blob.update(prefix::BLOB);
        let mut seal = Sha384::new();
        seal.update(prefix::SEAL_ZIP);
        let mut renewal = Sha512::new();
        renewal.update(prefix::FILE);
        Self {
            blob,
            seal,
            renewal,
            size: 0,
        }
    }

    /// Adds the next bytes.
    pub fn update(&mut self, chunk: &[u8]) {
        self.blob.update(chunk);
        self.seal.update(chunk);
        self.renewal.update(chunk);
        self.size = self
            .size
            .saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
    }

    /// Finishes the blob.
    #[must_use]
    pub fn finish(self) -> BlobFacts {
        BlobFacts {
            digest: format!("sha384:{}", to_lower_hex(&self.blob.finalize())),
            size: self.size,
            seal_zip: format!("sha384:{}", to_lower_hex(&self.seal.finalize())),
            file_sha512: to_lower_hex(&self.renewal.finalize()),
        }
    }
}
