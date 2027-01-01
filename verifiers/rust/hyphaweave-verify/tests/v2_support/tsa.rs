// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! A small time-stamping authority: RFC 3161 tokens over ECDSA P-256 or P-384,
//! ML-DSA-65 (RFC 9882) and SLH-DSA-SHA2-192s (RFC 9814). Its certificates are self-made; version 2 trusts
//! a fingerprint and never checks an issuer.

use hyphaweave_verify::der;
use ml_dsa::MlDsa65;
use p256::ecdsa::signature::hazmat::PrehashSigner;

use super::{seed, sha384, sha512, tlv};

const SHA256: &str = "2.16.840.1.101.3.4.2.1";
const SHA384: &str = "2.16.840.1.101.3.4.2.2";
const SHA512: &str = "2.16.840.1.101.3.4.2.3";
const ML_DSA_65: &str = "2.16.840.1.101.3.4.3.18";
const SLH_DSA_SHA2_192S: &str = "2.16.840.1.101.3.4.3.22";
const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";

enum Secret {
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
    MlDsa(Box<ml_dsa::SigningKey<MlDsa65>>),
    SlhDsa(Box<slh_dsa::SigningKey<slh_dsa::Sha2_192s>>),
}

pub struct Tsa {
    secret: Secret,
    pub certificate: Vec<u8>,
    name: Vec<u8>,
    serial: Vec<u8>,
}

/// What a token says; the tests change single members.
#[derive(Clone)]
pub struct Token {
    pub imprint_hash: &'static str,
    pub imprint: Vec<u8>,
    pub gen_time: String,
    /// Content of the `Accuracy` SEQUENCE.
    pub accuracy: Option<Vec<u8>>,
    /// Object identifier of the signer's `digestAlgorithm`.
    pub digest: &'static str,
    /// Object identifier of the signer's `signatureAlgorithm`.
    pub signature: &'static str,
    /// Context of an ML-DSA or SLH-DSA signature; RFC 9882 and RFC 9814 have the empty one.
    pub context: &'static [u8],
    /// Encodes `NULL` parameters in the signer's `digestAlgorithm`.
    pub null_parameters: bool,
}

fn oid(dotted: &str) -> Vec<u8> {
    der::encode(0x06, &der::oid(dotted))
}

fn algorithm(dotted: &str) -> Vec<u8> {
    tlv(0x30, &[&oid(dotted)])
}

fn set_of(mut items: Vec<Vec<u8>>) -> Vec<u8> {
    items.sort();
    items.concat()
}

fn hash_with(dotted: &str, data: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    match dotted {
        SHA256 => Sha256::digest(data).to_vec(),
        SHA384 => sha384(&[data]),
        _ => sha512(&[data]),
    }
}

impl Tsa {
    pub fn p256(number: u32) -> Self {
        let key =
            p256::ecdsa::SigningKey::from_slice(&seed("v2 test tsa p256", number)).expect("scalar");
        let point = key.verifying_key().to_sec1_point(false).as_bytes().to_vec();
        let curve = oid("1.2.840.10045.3.1.7");
        Self::with(
            Secret::P256(key),
            &tlv(0x30, &[&oid(EC_PUBLIC_KEY), &curve]),
            &point,
            "20200101000000Z",
        )
    }

    pub fn p384(number: u32) -> Self {
        let mut scalar = seed("v2 test tsa p384", number).to_vec();
        scalar.extend_from_slice(&[7; 16]);
        scalar[0] = 1;
        let key = p384::ecdsa::SigningKey::from_slice(&scalar).expect("scalar");
        let point = key.verifying_key().to_sec1_point(false).as_bytes().to_vec();
        let curve = oid("1.3.132.0.34");
        Self::with(
            Secret::P384(key),
            &tlv(0x30, &[&oid(EC_PUBLIC_KEY), &curve]),
            &point,
            "20200101000000Z",
        )
    }

    pub fn ml_dsa(number: u32) -> Self {
        let key =
            ml_dsa::SigningKey::<MlDsa65>::from_seed(&seed("v2 test tsa ml-dsa", number).into());
        let public = key
            .expanded_key()
            .verifying_key()
            .encode()
            .as_slice()
            .to_vec();
        Self::with(
            Secret::MlDsa(Box::new(key)),
            &algorithm(ML_DSA_65),
            &public,
            "20200101000000Z",
        )
    }

    pub fn slh_dsa(number: u32) -> Self {
        let part = |name: &str| {
            let seed = seed(&format!("v2 test tsa slh-dsa {name}"), number);
            <[u8; 24]>::try_from(&seed[..24]).expect("24 octets")
        };
        let key = slh_dsa::SigningKey::<slh_dsa::Sha2_192s>::slh_keygen_internal(
            &part("sk"),
            &part("prf"),
            &part("pk"),
        );
        let public = key.as_ref().to_bytes().to_vec();
        Self::with(
            Secret::SlhDsa(Box::new(key)),
            &algorithm(SLH_DSA_SHA2_192S),
            &public,
            "20200101000000Z",
        )
    }

    /// Makes the certificate; its own signature is never checked.
    fn with(secret: Secret, algorithm_id: &[u8], public: &[u8], not_before: &str) -> Self {
        let common_name = tlv(0x30, &[&oid("2.5.4.3"), &der::encode(0x0C, b"v2 test tsa")]);
        let name = tlv(0x30, &[&tlv(0x31, &[&common_name])]);
        let serial = der::encode(0x02, &[0x05]);
        let validity = tlv(
            0x30,
            &[
                &der::encode(0x18, not_before.as_bytes()),
                &der::encode(0x18, b"20600101000000Z"),
            ],
        );
        let spki = tlv(0x30, &[algorithm_id, &tlv(0x03, &[&[0], public])]);
        let usage = tlv(
            0x30,
            &[
                &oid("2.5.29.37"),
                &der::encode(0x01, &[0xFF]),
                &der::encode(0x04, &tlv(0x30, &[&oid("1.3.6.1.5.5.7.3.8")])),
            ],
        );
        let certificate_algorithm = algorithm("1.2.840.10045.4.3.2");
        let tbs = tlv(
            0x30,
            &[
                &der::encode(0xA0, &[0x02, 0x01, 0x02]),
                &serial,
                &certificate_algorithm,
                &name,
                &validity,
                &name,
                &spki,
                &der::encode(0xA3, &tlv(0x30, &[&usage])),
            ],
        );
        let certificate = tlv(
            0x30,
            &[
                &tbs,
                &certificate_algorithm,
                &der::encode(0x03, &[0, 0x30, 0]),
            ],
        );
        Self {
            secret,
            certificate,
            name,
            serial,
        }
    }

    /// The token content for an imprint.
    pub fn token(&self, hash: &str, imprint: &[u8], gen_time: &str) -> Token {
        let (digest, signature) = match self.secret {
            Secret::P256(_) => (SHA256, "1.2.840.10045.4.3.2"),
            Secret::P384(_) => (SHA384, "1.2.840.10045.4.3.3"),
            Secret::MlDsa(_) => (SHA512, ML_DSA_65),
            Secret::SlhDsa(_) => (SHA512, SLH_DSA_SHA2_192S),
        };
        Token {
            imprint_hash: if hash == "sha384" { SHA384 } else { SHA512 },
            imprint: imprint.to_vec(),
            gen_time: gen_time.to_owned(),
            accuracy: None,
            digest,
            signature,
            context: b"",
            null_parameters: false,
        }
    }

    pub fn stamp(&self, hash: &str, imprint: &[u8], gen_time: &str) -> Vec<u8> {
        self.issue(&self.token(hash, imprint, gen_time))
    }

    /// Signs a token and wraps it in a granted `TimeStampResp`.
    pub fn issue(&self, token: &Token) -> Vec<u8> {
        let accuracy = token
            .accuracy
            .as_ref()
            .map(|content| der::encode(0x30, content))
            .unwrap_or_default();
        let info = tlv(
            0x30,
            &[
                &der::encode(0x02, &[1]),
                &oid("1.2.3.4"),
                &tlv(
                    0x30,
                    &[
                        &algorithm(token.imprint_hash),
                        &der::encode(0x04, &token.imprint),
                    ],
                ),
                &der::encode(0x02, &[9]),
                &der::encode(0x18, token.gen_time.as_bytes()),
                &accuracy,
            ],
        );
        let content_type = oid("1.2.840.113549.1.9.16.1.4");
        let attribute = |name: &str, value: &[u8]| tlv(0x30, &[&oid(name), &tlv(0x31, &[value])]);
        let certificate_id = tlv(
            0x30,
            &[
                &algorithm(SHA384),
                &der::encode(0x04, &sha384(&[&self.certificate])),
            ],
        );
        let attributes = set_of(vec![
            attribute("1.2.840.113549.1.9.3", &content_type),
            attribute(
                "1.2.840.113549.1.9.4",
                &der::encode(0x04, &hash_with(token.digest, &info)),
            ),
            attribute(
                "1.2.840.113549.1.9.16.2.47",
                &tlv(0x30, &[&tlv(0x30, &[&certificate_id])]),
            ),
        ]);
        let signature = self.sign(token, &der::encode(0x31, &attributes));
        let digest_algorithm = if token.null_parameters {
            tlv(0x30, &[&oid(token.digest), &[0x05, 0x00]])
        } else {
            algorithm(token.digest)
        };
        let signer = tlv(
            0x30,
            &[
                &der::encode(0x02, &[1]),
                &tlv(0x30, &[&self.name, &self.serial]),
                &digest_algorithm,
                &der::encode(0xA0, &attributes),
                &algorithm(token.signature),
                &der::encode(0x04, &signature),
            ],
        );
        let signed_data = tlv(
            0x30,
            &[
                &der::encode(0x02, &[3]),
                &tlv(0x31, &[&digest_algorithm]),
                &tlv(
                    0x30,
                    &[&content_type, &der::encode(0xA0, &der::encode(0x04, &info))],
                ),
                &der::encode(0xA0, &self.certificate),
                &tlv(0x31, &[&signer]),
            ],
        );
        let content = tlv(
            0x30,
            &[
                &oid("1.2.840.113549.1.7.2"),
                &der::encode(0xA0, &signed_data),
            ],
        );
        let status = tlv(0x30, &[&der::encode(0x02, &[0])]);
        tlv(0x30, &[&status, &content])
    }

    fn sign(&self, token: &Token, attributes: &[u8]) -> Vec<u8> {
        let digest = hash_with(token.digest, attributes);
        match &self.secret {
            Secret::P256(key) => {
                let signature: p256::ecdsa::Signature = key.sign_prehash(&digest).expect("sign");
                signature.to_der().as_bytes().to_vec()
            }
            Secret::P384(key) => {
                let signature: p384::ecdsa::Signature = key.sign_prehash(&digest).expect("sign");
                signature.to_der().as_bytes().to_vec()
            }
            Secret::MlDsa(key) => key
                .expanded_key()
                .sign_deterministic(attributes, token.context)
                .expect("sign")
                .encode()
                .as_slice()
                .to_vec(),
            Secret::SlhDsa(key) => key
                .try_sign_with_context(attributes, token.context, None)
                .expect("sign")
                .to_bytes()
                .to_vec(),
        }
    }
}
