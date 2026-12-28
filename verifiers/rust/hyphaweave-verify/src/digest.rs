// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Lowercase hexadecimal, and the two version 1 names that version 2 records
//! can hold: a key id in `origin` and the manifest digest of a predecessor.

use sha2::{Digest, Sha256};

/// Domain-separation prefixes (§2.1), each ending with exactly one LF.
pub mod prefix {
    /// Prefix of the manifest digest message.
    pub const MANIFEST_DIGEST: &[u8] = b"weave-record/1/manifest-digest\n";
}

/// Lowercase hexadecimal encoding.
#[must_use]
pub fn to_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0xF)]));
    }
    out
}

/// Computes SHA-256 over the concatenation of `parts` without materialising it.
#[must_use]
pub fn sha256_concat(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// Manifest digest (§2.4) over the canonical file bytes of `manifest.json`
/// without the optional trailing LF.
#[must_use]
pub fn manifest_digest(canonical_manifest_bytes: &[u8]) -> String {
    sha256_digest_string_concat(&[prefix::MANIFEST_DIGEST, canonical_manifest_bytes])
}

/// SHA-256 over the concatenation of `parts`, formatted as a digest string.
#[must_use]
pub fn sha256_digest_string_concat(parts: &[&[u8]]) -> String {
    format!("sha256:{}", to_lower_hex(&sha256_concat(parts)))
}

/// True when `text` is a syntactically valid ed25519 key id (§2.5).
#[must_use]
pub fn is_valid_key_id(text: &str) -> bool {
    let Some(hex) = text.strip_prefix("ed25519:") else {
        return false;
    };
    hex.len() == 32
        && hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
