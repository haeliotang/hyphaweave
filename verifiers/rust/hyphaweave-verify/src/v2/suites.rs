// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! The closed suite registry of `weave-record/2` (§3).
//!
//! This is the only module that names a signature library of version 2. A suite
//! is one indivisible algorithm: the registry offers no way to verify or to
//! report one component of the composite on its own, except for ML-DSA-65
//! signers of time-stamp tokens (§9.4), which have their own function and their
//! own (empty) context.
//!
//! Library notes. `ml_dsa::Signature::decode` returns `None` for a hint that
//! does not decode and for a `z` out of range; that is an invalid signature.
//! The `Verifier` traits of both libraries use the empty context and are never
//! called here.

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65};
use slh_dsa::Sha2_192s;

use crate::ed25519;
use crate::v2::codes::{e, Code};
use crate::v2::digest;

/// Octets of an ML-DSA-65 public key.
pub const MLDSA65_PUBLIC_KEY: usize = 1952;
/// Octets of an ML-DSA-65 signature.
pub const MLDSA65_SIGNATURE: usize = 3309;
/// Octets of an SLH-DSA-SHA2-192s public key.
pub const SLH_DSA_PUBLIC_KEY: usize = 48;
const ED25519_PUBLIC_KEY: usize = 32;
const ED25519_SIGNATURE: usize = 64;

/// `Prefix` of RFC 10073.
const COMPOSITE_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
/// `Label` of `id-MLDSA65-Ed25519-SHA512`, also the ML-DSA context.
const COMPOSITE_LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
/// Context of the SLH-DSA suite (§3.4).
const SLH_CONTEXT: &[u8] = b"weave-record/2";

/// A registered suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Suite {
    /// `mldsa65-ed25519-sha512`.
    Composite,
    /// `slhdsa-sha2-192s`.
    SlhDsa,
}

impl Suite {
    /// Every registered suite, in the order of their names.
    pub const ALL: [Self; 2] = [Self::Composite, Self::SlhDsa];

    /// The suite of a registry name, or `None` for any other name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|suite| suite.name() == name)
    }

    /// The registry name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Composite => "mldsa65-ed25519-sha512",
            Self::SlhDsa => "slhdsa-sha2-192s",
        }
    }

    /// Octets of a public key.
    #[must_use]
    pub fn public_key_len(self) -> usize {
        match self {
            Self::Composite => MLDSA65_PUBLIC_KEY + ED25519_PUBLIC_KEY,
            Self::SlhDsa => SLH_DSA_PUBLIC_KEY,
        }
    }

    /// Octets of a signature.
    #[must_use]
    pub fn signature_len(self) -> usize {
        match self {
            Self::Composite => MLDSA65_SIGNATURE + ED25519_SIGNATURE,
            Self::SlhDsa => 16_224,
        }
    }

    /// The quantum status of the suite (§12.6).
    #[must_use]
    pub fn quantum(self) -> &'static str {
        match self {
            Self::Composite => "hybrid",
            Self::SlhDsa => "hash-based",
        }
    }

    /// Units of verification work of one signature (§11.2).
    #[must_use]
    pub fn work(self) -> u64 {
        match self {
            Self::Composite => 1,
            Self::SlhDsa => 10,
        }
    }

    /// The key id of a public key (§2.3).
    #[must_use]
    pub fn key_id(self, public_key: &[u8]) -> String {
        let value = digest::sha384(&[
            digest::prefix::KEY_ID,
            self.name().as_bytes(),
            b"\n",
            public_key,
        ]);
        format!("{}:{}", self.name(), crate::digest::to_lower_hex(&value))
    }

    /// Verifies one signature over the message `M` of §3.2.
    ///
    /// # Errors
    /// The code of the first failing check of §3.5.
    pub fn verify(self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Code> {
        if signature.len() != self.signature_len() {
            return Err(e::SIG_VALUE);
        }
        match self {
            Self::Composite => verify_composite(public_key, message, signature),
            Self::SlhDsa => {
                if verify_slhdsa(public_key, message, SLH_CONTEXT, signature) {
                    Ok(())
                } else {
                    Err(e::SIG_SLHDSA)
                }
            }
        }
    }
}

/// `M'` of RFC 10073 with an empty application context (§3.3).
#[must_use]
pub fn composite_message(message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(127);
    out.extend_from_slice(COMPOSITE_PREFIX);
    out.extend_from_slice(COMPOSITE_LABEL);
    out.push(0x00);
    out.extend_from_slice(&digest::sha512(&[message]));
    out
}

fn verify_composite(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Code> {
    let inner = composite_message(message);
    let (Some((lattice_key, curve_key)), Some((lattice_signature, curve_signature))) = (
        public_key.split_at_checked(MLDSA65_PUBLIC_KEY),
        signature.split_at_checked(MLDSA65_SIGNATURE),
    ) else {
        return Err(e::SIG_MLDSA);
    };
    if !verify_mldsa65(lattice_key, &inner, COMPOSITE_LABEL, lattice_signature) {
        return Err(e::SIG_MLDSA);
    }
    // The strict profile of version 1: every one of its codes becomes the one
    // code of this check.
    ed25519::verify(curve_key, curve_signature, &inner).map_err(|_| e::SIG_ED25519)
}

/// `ML-DSA.Verify` of FIPS 204 (pure, external) with ML-DSA-65. Outside the
/// composite it is used only for time-stamp tokens, with the empty context.
#[must_use]
pub fn verify_mldsa65(public_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
    let (Ok(key), Ok(signature)) = (
        EncodedVerifyingKey::<MlDsa65>::try_from(public_key),
        EncodedSignature::<MlDsa65>::try_from(signature),
    ) else {
        return false;
    };
    let Some(signature) = ml_dsa::Signature::<MlDsa65>::decode(&signature) else {
        return false;
    };
    ml_dsa::VerifyingKey::<MlDsa65>::decode(&key).verify_with_context(message, context, &signature)
}

/// True for the SEC 1 encoding of a public key on P-256 (time-stamp signers).
#[must_use]
pub fn is_p256_point(encoded: &[u8]) -> bool {
    p256::ecdsa::VerifyingKey::from_sec1_bytes(encoded).is_ok()
}

/// True for the SEC 1 encoding of a public key on P-384 (time-stamp signers).
#[must_use]
pub fn is_p384_point(encoded: &[u8]) -> bool {
    p384::ecdsa::VerifyingKey::from_sec1_bytes(encoded).is_ok()
}

/// `slh_verify` of FIPS 205 (pure, external) with SLH-DSA-SHA2-192s. The format
/// has one context for its own signatures (§3.4), which [`Suite::verify`] gives;
/// time-stamp tokens have the empty one (RFC 9814).
#[must_use]
pub fn verify_slhdsa(public_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
    let (Ok(key), Ok(signature)) = (
        slh_dsa::VerifyingKey::<Sha2_192s>::try_from(public_key),
        slh_dsa::Signature::<Sha2_192s>::try_from(signature),
    ) else {
        return false;
    };
    key.try_verify_with_context(message, context, &signature)
        .is_ok()
}

/// What a signature vouches for (§3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// An ordinary record.
    Record,
    /// A `weave.identity` record.
    IdentityEvent,
    /// A container manifest.
    Manifest,
}

impl Purpose {
    /// The word in the signed message.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Record => "record",
            Self::IdentityEvent => "identity-event",
            Self::Manifest => "manifest",
        }
    }
}

/// The signed message `M` of §3.2. `event` is `None` for an identity event.
#[must_use]
pub fn signed_message(
    purpose: Purpose,
    suite: Suite,
    identity: &str,
    event: Option<&str>,
    key: &str,
    digest: &str,
) -> Vec<u8> {
    [
        "weave-record/2/signature",
        purpose.name(),
        suite.name(),
        identity,
        event.unwrap_or("-"),
        key,
        digest,
    ]
    .join("\n")
    .into_bytes()
}
