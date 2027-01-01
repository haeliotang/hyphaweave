// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Checks T1–T9 of one receipt (§9.4).
//!
//! The strict DER walk, the certificate walk and the RSA and ECDSA
//! verification are those of version 1 ([`crate::timestamp`]). Version 2 adds
//! the algorithm table, the ML-DSA-65 (RFC 9882) and SLH-DSA-SHA2-192s (RFC 9814)
//! signers and the rule that all hashes of a token follow the signer's `digestAlgorithm`.

use crate::der::{self, universal};
use crate::time::Timestamp;
use crate::timestamp::{self as v1, HashAlgorithm};
use crate::v2::codes::{e, Code};
use crate::v2::digest::{self, EvidenceHash};
use crate::v2::limits;
use crate::v2::suites;

const ID_ML_DSA_65: &str = "2.16.840.1.101.3.4.3.18";
const ID_SLH_DSA_SHA2_192S: &str = "2.16.840.1.101.3.4.3.22";

/// Quantum status of a receipt, from the weakest to the strongest assumption (§9.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Quantum {
    /// RSA and ECDSA.
    Classical,
    /// ML-DSA-65.
    Lattice,
    /// SLH-DSA-SHA2-192s.
    HashBased,
}

impl Quantum {
    /// The name in reports (§12.6).
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Classical => "classical",
            Self::Lattice => "lattice",
            Self::HashBased => "hash-based",
        }
    }
}

/// Signer key of a row of the table of §9.4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Signer {
    Rsa,
    EcdsaP256,
    EcdsaP384,
    MlDsa65,
    SlhDsaSha2192s,
}

impl Signer {
    fn quantum(self) -> Quantum {
        match self {
            Self::Rsa | Self::EcdsaP256 | Self::EcdsaP384 => Quantum::Classical,
            Self::MlDsa65 => Quantum::Lattice,
            Self::SlhDsaSha2192s => Quantum::HashBased,
        }
    }
}

/// A row of the table of §9.4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Row {
    signer: Signer,
    hash: HashAlgorithm,
}

impl Row {
    fn name(self) -> Option<&'static str> {
        Some(match (self.signer, self.hash) {
            (Signer::Rsa, HashAlgorithm::Sha256) => "rsa-pkcs1-sha256",
            (Signer::Rsa, HashAlgorithm::Sha384) => "rsa-pkcs1-sha384",
            (Signer::Rsa, HashAlgorithm::Sha512) => "rsa-pkcs1-sha512",
            (Signer::EcdsaP256, HashAlgorithm::Sha256) => "ecdsa-p256-sha256",
            (Signer::EcdsaP384, HashAlgorithm::Sha256) => "ecdsa-p384-sha256",
            (Signer::EcdsaP256, HashAlgorithm::Sha384) => "ecdsa-p256-sha384",
            (Signer::EcdsaP384, HashAlgorithm::Sha384) => "ecdsa-p384-sha384",
            (Signer::MlDsa65, HashAlgorithm::Sha512) => "ml-dsa-65",
            (Signer::SlhDsaSha2192s, HashAlgorithm::Sha512) => "slh-dsa-sha2-192s",
            _ => return None,
        })
    }
}

/// A receipt that passed T1–T9.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    /// Row of the algorithm table.
    pub algorithm: &'static str,
    /// The quantum status of the row.
    pub quantum: Quantum,
    /// `genTime` truncated to milliseconds.
    pub gen_time: Timestamp,
    /// Exclusive upper bound `U` of §9.5; `None` when the accuracy is not usable
    /// or `U` is after the year 9999.
    pub upper_bound: Option<Timestamp>,
    /// Plain SHA-384 of the signer certificate.
    pub fingerprint: String,
}

/// Runs T1–T9. `imprint` is the value of §9.2, or `None` when it cannot be
/// computed; then no receipt has the right one.
///
/// # Errors
/// The code of the first failing step.
pub fn check(bytes: &[u8], hash: EvidenceHash, imprint: Option<&[u8]>) -> Result<Checked, Code> {
    let algorithm = match hash {
        EvidenceHash::Sha384 => v1::ID_SHA384,
        EvidenceHash::Sha512 => v1::ID_SHA512,
    };
    check_imprint(bytes, algorithm, imprint)
}

/// [`check`] with the object identifier of the imprint algorithm.
fn check_imprint(bytes: &[u8], expected: &str, imprint: Option<&[u8]>) -> Result<Checked, Code> {
    // T1.
    let token = v1::check_one_with(bytes, v1::names_signer_v2).map_err(|_| e::TS_SCHEMA)?;
    if !v1::is_oid(token.econtent_type, v1::ID_CT_TSTINFO) {
        return Err(e::TS_SCHEMA);
    }
    let econtent = token.econtent.ok_or(e::TS_SCHEMA)?;
    let info = v1::decode_tst_info(econtent).map_err(|_| e::TS_SCHEMA)?;
    if info.version != [0x01] {
        return Err(e::TS_SCHEMA);
    }
    let bare = [ID_ML_DSA_65, ID_SLH_DSA_SHA2_192S]
        .iter()
        .any(|name| v1::is_oid(token.signer.signature_algorithm, name));
    if bare && (token.signer.digest_parameters || token.signer.signature_parameters) {
        return Err(e::TS_SCHEMA);
    }
    // T2.
    if !v1::is_oid(info.imprint_algorithm, expected) || !info.imprint_parameters_ok {
        return Err(e::TS_IMPRINT);
    }
    // T3.
    if imprint != Some(info.hashed_message) {
        return Err(e::TS_IMPRINT);
    }
    // T4.
    let certificate = token.signer_certificate.as_ref().ok_or(e::TS_CMS)?;
    // T5.
    let (row, public_key) = row(
        token.signer.digest_algorithm,
        token.signer.signature_algorithm,
        certificate.spki,
    )
    .ok_or(e::TS_ALGORITHM)?;
    let algorithm = row.name().ok_or(e::TS_ALGORITHM)?;
    // T6 and the `messageDigest` of T7.
    let attributes = token.signer.signed_attributes.ok_or(e::TS_CMS)?;
    v1::check_signed_attributes(&token, certificate, econtent, row.hash, true)
        .map_err(|_| e::TS_CMS)?;
    // T7: the signature over the DER `SET OF` signed attributes.
    let signed = der::encode(0x31, attributes);
    let signature = token.signer.signature;
    let verified = match row.signer {
        Signer::Rsa => v1::verify_rsa(certificate.spki, row.hash, &signed, signature),
        Signer::EcdsaP256 | Signer::EcdsaP384 => {
            v1::verify_ecdsa(certificate.spki, row.hash, &signed, signature)
        }
        Signer::MlDsa65 => suites::verify_mldsa65(public_key, &signed, b"", signature),
        Signer::SlhDsaSha2192s => suites::verify_slhdsa(public_key, &signed, b"", signature),
    };
    if !verified {
        return Err(e::TS_CMS);
    }
    // T8: first `genTime` itself, then the certificate.
    let gen_time = v1::parse_generalized_time(info.gen_time).ok_or(e::TS_SCHEMA)?;
    if !v1::certificate_profile_ok(certificate) {
        return Err(e::TS_CERT);
    }
    // The exact times, with every fraction digit. A time before the year 1 is
    // outside every validity period.
    let exact = v1::exact_time(info.gen_time, false).ok_or(e::TS_CERT)?;
    let not_before = v1::exact_certificate_time(certificate.not_before).ok_or(e::TS_CERT)?;
    let not_after = v1::exact_certificate_time(certificate.not_after).ok_or(e::TS_CERT)?;
    if not_before.0.starts_with("0000") || exact < not_before || exact > not_after {
        return Err(e::TS_CERT);
    }
    // T9.
    let accuracy = v1::accuracy_micros(info.accuracy).map_err(|()| e::TS_SCHEMA)?;
    Ok(Checked {
        algorithm,
        quantum: row.signer.quantum(),
        gen_time,
        upper_bound: accuracy.and_then(|accuracy| upper_bound(gen_time, accuracy)),
        fingerprint: digest::plain_digest(certificate.raw),
    })
}

/// `U = gen_time + 1 ms + ceil(accuracy in µs / 1000) ms` (§9.5).
fn upper_bound(gen_time: Timestamp, accuracy_micros: i64) -> Option<Timestamp> {
    if !(0..=limits::MAX_ACCURACY_MICROS).contains(&accuracy_micros) {
        return None;
    }
    let accuracy = accuracy_micros.checked_add(999)?.checked_div(1000)?;
    let millis = gen_time
        .to_unix_millis()
        .checked_add(1)?
        .checked_add(accuracy)?;
    Timestamp::from_unix_millis(millis)
}

/// T5: the row of the table and the raw signer key.
fn row<'a>(digest: &[u8], signature: &[u8], spki: &'a [u8]) -> Option<(Row, &'a [u8])> {
    let is = |oid: &[u8], names: &[&str]| names.iter().any(|name| v1::is_oid(oid, name));
    let hash = if is(digest, &[v1::ID_SHA256]) {
        HashAlgorithm::Sha256
    } else if is(digest, &[v1::ID_SHA384]) {
        HashAlgorithm::Sha384
    } else if is(digest, &[v1::ID_SHA512]) {
        HashAlgorithm::Sha512
    } else {
        return None;
    };
    let (signer, public_key) = signer_key(spki)?;
    let algorithms: &[&str] = match (signer, hash) {
        (Signer::Rsa, HashAlgorithm::Sha256) => &[v1::RSA_ENCRYPTION, v1::SHA256_WITH_RSA],
        (Signer::Rsa, HashAlgorithm::Sha384) => &[v1::RSA_ENCRYPTION, v1::SHA384_WITH_RSA],
        (Signer::Rsa, HashAlgorithm::Sha512) => &[v1::RSA_ENCRYPTION, v1::SHA512_WITH_RSA],
        (Signer::EcdsaP256 | Signer::EcdsaP384, HashAlgorithm::Sha256) => &[v1::ECDSA_WITH_SHA256],
        (Signer::EcdsaP256 | Signer::EcdsaP384, HashAlgorithm::Sha384) => &[v1::ECDSA_WITH_SHA384],
        (Signer::MlDsa65, HashAlgorithm::Sha512) => &[ID_ML_DSA_65],
        (Signer::SlhDsaSha2192s, HashAlgorithm::Sha512) => &[ID_SLH_DSA_SHA2_192S],
        _ => return None,
    };
    is(signature, algorithms).then_some((Row { signer, hash }, public_key))
}

/// The signer key rules of §9.4 for a `subjectPublicKeyInfo`.
fn signer_key(spki: &[u8]) -> Option<(Signer, &[u8])> {
    let tlv = der::read_single(spki).ok()?;
    let mut sequence = v1::Seq::new(&tlv).ok()?;
    let algorithm = v1::algorithm_identifier(&sequence.next().ok()?).ok()?;
    let bits = v1::universal_primitive(&sequence.next().ok()?, universal::BIT_STRING).ok()?;
    sequence.finish().ok()?;
    // 0 unused bits in every row.
    let key = bits.strip_prefix(&[0x00])?;
    let signer = if v1::is_oid(algorithm.oid, v1::RSA_ENCRYPTION) {
        let is_null = algorithm
            .parameters
            .is_some_and(|tlv| tlv.raw == [0x05, 0x00]);
        (is_null && rsa_key_ok(key)?).then_some(Signer::Rsa)?
    } else if v1::is_oid(algorithm.oid, v1::ID_EC_PUBLIC_KEY) {
        let curve = algorithm
            .parameters
            .filter(|tlv| tlv.is_universal(universal::OID))?;
        // The uncompressed form; the libraries test that the point is on the
        // curve.
        if key.first() != Some(&0x04) {
            return None;
        }
        if v1::is_oid(curve.content, v1::PRIME256V1) {
            suites::is_p256_point(key).then_some(Signer::EcdsaP256)?
        } else if v1::is_oid(curve.content, v1::SECP384R1) {
            suites::is_p384_point(key).then_some(Signer::EcdsaP384)?
        } else {
            return None;
        }
    } else if v1::is_oid(algorithm.oid, ID_ML_DSA_65) {
        (algorithm.parameters.is_none() && key.len() == suites::MLDSA65_PUBLIC_KEY)
            .then_some(Signer::MlDsa65)?
    } else if v1::is_oid(algorithm.oid, ID_SLH_DSA_SHA2_192S) {
        (algorithm.parameters.is_none() && key.len() == suites::SLH_DSA_PUBLIC_KEY)
            .then_some(Signer::SlhDsaSha2192s)?
    } else {
        return None;
    };
    Some((signer, key))
}

/// A modulus of 2048–8192 bits and an odd exponent 65537 ≤ e < 2^32.
fn rsa_key_ok(key: &[u8]) -> Option<bool> {
    let tlv = der::read_single(key).ok()?;
    let mut sequence = v1::Seq::new(&tlv).ok()?;
    let modulus = v1::integer_value(&sequence.next().ok()?).ok()?;
    let exponent = v1::integer_value(&sequence.next().ok()?).ok()?;
    sequence.finish().ok()?;
    let modulus = v1::positive_integer_magnitude(modulus)?;
    let exponent = v1::positive_integer_magnitude(exponent)?;
    let leading = usize::try_from(modulus.first()?.leading_zeros()).ok()?;
    let bits = modulus.len().checked_mul(8)?.checked_sub(leading)?;
    Some(
        (2048..=8192).contains(&bits)
            && exponent.len() <= 4
            && v1::magnitude_cmp(exponent, &[0x01, 0x00, 0x01]) != std::cmp::Ordering::Less
            && exponent.last().is_some_and(|octet| octet & 1 == 1),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json;
    use crate::value::Value;

    /// The receipts of the archived version 1 cases, whose imprint is SHA-256,
    /// with the answers of `archive/v1/inherited.json`.
    #[test]
    fn inherited_receipts() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        let table = std::fs::read(root.join("archive/v1/inherited.json")).expect("table");
        let table = json::parse_value(&table).expect("JSON");
        let mut count = 0;
        for entry in table.as_array().expect("array") {
            let entry = entry.as_object().expect("object");
            if entry.get_str("layer") != Some("receipt") {
                continue;
            }
            let file = entry.get_str("file").expect("file");
            let imprint: Vec<u8> = entry
                .get_str("imprint")
                .expect("imprint")
                .as_bytes()
                .chunks(2)
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect();
            let bytes = std::fs::read(root.join(file)).expect("receipt");
            let found = match check_imprint(&bytes, v1::ID_SHA256, Some(&imprint)) {
                Ok(_) => "ok",
                Err(code) => code,
            };
            assert_eq!(
                entry.get("expected").and_then(Value::as_str),
                Some(found),
                "{file}"
            );
            count += 1;
        }
        assert!(count >= 190, "{count}");
    }
}
