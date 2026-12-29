// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Evidence values, receipts and evidence bounds (§9).

use std::collections::{BTreeSet, HashSet};

use crate::json;
use crate::time::Timestamp;
use crate::v2::codes::{e, Code};
use crate::v2::digest::{self, prefix, EvidenceHash};
use crate::v2::policy::Policy;
use crate::v2::receipt::{self, Checked, Quantum};
use crate::value::{Object, Value};

/// The bytes of one receipt file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReceiptFile {
    /// There is no such file.
    Missing,
    /// The file is above the receipt limit.
    TooLarge,
    /// The complete file.
    Bytes(Vec<u8>),
}

/// One evidence set: the container's own set or a carried one.
#[derive(Clone, Debug)]
pub struct EvidenceSet {
    /// 0 for the own set, otherwise `<k>`.
    pub number: u32,
    /// All bytes of its manifest file.
    pub manifest: Vec<u8>,
    /// The array `signatures` of its attestation file.
    pub signatures: Value,
    /// Listed receipts: file digest and hash, in order.
    pub listed: Vec<(String, EvidenceHash)>,
    /// The files of the listed receipts, in order.
    pub files: Vec<ReceiptFile>,
    /// True when the set has a receipt file that is not listed.
    pub unlisted: bool,
    /// File digests in the `records` of its manifest.
    pub covered: HashSet<String>,
}

/// State of a receipt (§9.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Gives evidence.
    Good,
    /// Trusted, but its limit has passed and nothing renews it.
    Expired,
    /// No usable bound or no trusted certificate.
    Unusable,
    /// Failed a check.
    Invalid,
}

impl State {
    /// The word in the report.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Good => "good",
            Self::Expired => "expired",
            Self::Unusable => "unusable",
            Self::Invalid => "invalid",
        }
    }
}

/// One receipt after §9.4 and §9.5.
#[derive(Clone, Debug)]
pub struct Receipt {
    /// Set number.
    pub set: u32,
    /// Receipt number, from 1.
    pub index: usize,
    /// Listed hash.
    pub hash: EvidenceHash,
    /// State.
    pub state: State,
    /// The facts of a receipt that passed T1–T9.
    pub checked: Option<Checked>,
    /// Evidence status (only meaningful for a good receipt).
    pub status: Quantum,
}

impl Receipt {
    /// `U` of a good receipt.
    fn good_bound(&self) -> Option<Timestamp> {
        if self.state == State::Good {
            self.checked
                .as_ref()
                .and_then(|checked| checked.upper_bound)
        } else {
            None
        }
    }
}

/// An evidence bound with its evidence status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bound {
    /// `B`.
    pub at: Timestamp,
    /// The evidence status.
    pub quantum: Quantum,
}

/// The outcome of all evidence sets of a container.
#[derive(Clone, Debug, Default)]
pub struct Evidence {
    /// Own set, then carried sets, each in receipt order.
    pub receipts: Vec<Receipt>,
    /// `E_TS_*` and `E_TIME_STALE`.
    pub errors: BTreeSet<Code>,
    /// The best bound of each set, with the file digests it covers. Own set
    /// first.
    bounds: Vec<(u32, Bound, HashSet<String>)>,
}

impl Evidence {
    /// The evidence bound of a record file (§9.5).
    #[must_use]
    pub fn bound_of(&self, file_digest: &str) -> Option<Bound> {
        let mut best: Option<Bound> = None;
        for (_, bound, covered) in &self.bounds {
            if covered.contains(file_digest) && best.is_none_or(|best| bound.at < best.at) {
                best = Some(*bound);
            }
        }
        best
    }

    /// The evidence bound of the manifest signatures: the own set.
    #[must_use]
    pub fn own_bound(&self) -> Option<Bound> {
        self.bounds
            .iter()
            .find(|(set, ..)| *set == 0)
            .map(|(_, bound, _)| *bound)
    }

    /// True when a good `sha512` receipt of the own set has a bound not after
    /// `cutoff` (§6.3).
    #[must_use]
    pub fn hash_renewed_by(&self, cutoff: Timestamp) -> bool {
        self.receipts.iter().any(|receipt| {
            receipt.set == 0
                && receipt.hash == EvidenceHash::Sha512
                && receipt.good_bound().is_some_and(|bound| bound <= cutoff)
        })
    }
}

/// The evidence value of §9.2 for a receipt that covers `earlier` receipts.
/// `files` is the canonical form of the member `files`.
fn evidence_value(
    hash: EvidenceHash,
    files: &[u8],
    manifest: &str,
    earlier: &[String],
    signatures: &Value,
) -> Vec<u8> {
    // `files` sorts before every other member, so its canonical bytes can be
    // put in front of the rest without being parsed or copied again.
    let mut rest = Object::new();
    rest.insert("hash", hash.name());
    rest.insert("manifest", manifest);
    rest.insert(
        "receipts",
        earlier
            .iter()
            .map(|digest| Value::from(digest.as_str()))
            .collect::<Vec<_>>(),
    );
    rest.insert("signatures", signatures.clone());
    let rest = json::canonical_object_bytes(&rest);
    let rest = rest.strip_prefix(b"{").unwrap_or(&rest);
    hash.digest(&[prefix::EVIDENCE, b"{\"files\":", files, b",", rest])
}

/// The evidence digest of a container (§9.2): `sha384` and no receipts.
#[must_use]
pub fn evidence_digest(manifest: &[u8], signatures: &Value) -> String {
    let value = evidence_value(
        EvidenceHash::Sha384,
        b"null",
        &EvidenceHash::Sha384.file_hex(manifest),
        &[],
        signatures,
    );
    format!("sha384:{}", crate::digest::to_lower_hex(&value))
}

/// The canonical form of `F` of §9.2 from `(path, h(bytes))` pairs sorted by
/// path.
#[must_use]
pub fn renewal_files(files: &[(String, String)]) -> Vec<u8> {
    let items: Vec<Value> = files
        .iter()
        .map(|(path, digest)| {
            let mut object = Object::new();
            object.insert("digest", digest.as_str());
            object.insert("path", path.as_str());
            Value::Object(object)
        })
        .collect();
    json::canonical_value_bytes(&Value::Array(items))
}

/// True when every listed receipt exists with its digest and none is unlisted.
fn files_match(set: &EvidenceSet) -> bool {
    !set.unlisted
        && set.files.len() == set.listed.len()
        && set
            .files
            .iter()
            .zip(&set.listed)
            .all(|(file, (digest, _))| match file {
                ReceiptFile::Bytes(bytes) => digest::file_digest(bytes) == *digest,
                ReceiptFile::Missing | ReceiptFile::TooLarge => false,
            })
}

/// §9.4 for one set: each receipt with its facts or its code.
fn check_set(set: &EvidenceSet, files: Option<&[u8]>) -> Vec<Result<Checked, Code>> {
    if !files_match(set) {
        return set.listed.iter().map(|_| Err(e::TS_FILE)).collect();
    }
    let hashes = [EvidenceHash::Sha384, EvidenceHash::Sha512];
    // The hash of the manifest and of every earlier receipt, once per hash.
    let mut state = hashes.map(|hash| {
        let used = set.listed.iter().any(|(_, listed)| *listed == hash);
        (
            hash,
            used,
            used.then(|| hash.file_hex(&set.manifest)),
            Vec::<String>::new(),
        )
    });
    let mut out = Vec::with_capacity(set.listed.len());
    for (file, (_, hash)) in set.files.iter().zip(&set.listed) {
        let bytes: &[u8] = match file {
            ReceiptFile::Bytes(bytes) => bytes,
            ReceiptFile::Missing | ReceiptFile::TooLarge => &[],
        };
        let files = match hash {
            EvidenceHash::Sha384 => Some(b"null".as_slice()),
            EvidenceHash::Sha512 => files,
        };
        let imprint = state
            .iter()
            .find(|(candidate, ..)| candidate == hash)
            .and_then(|(_, _, manifest, earlier)| {
                Some(evidence_value(
                    *hash,
                    files?,
                    manifest.as_deref()?,
                    earlier,
                    &set.signatures,
                ))
            });
        out.push(receipt::check(bytes, *hash, imprint.as_deref()));
        for (hash, used, _, earlier) in &mut state {
            if *used {
                earlier.push(hash.file_hex(bytes));
            }
        }
    }
    out
}

/// Evaluates all evidence sets. `sets` is ordered by number; `files` is the
/// result of [`renewal_files`], or `None` when it cannot be computed.
#[must_use]
pub fn evaluate(sets: Vec<EvidenceSet>, files: Option<&[u8]>, policy: &Policy) -> Evidence {
    let mut evidence = Evidence::default();
    // Good `sha512` receipts of the own set renew every carried receipt.
    let mut own_renewals: Vec<(Timestamp, Quantum)> = Vec::new();
    for set in sets {
        if set.unlisted {
            evidence.errors.insert(e::TS_FILE);
        }
        let checks = check_set(&set, files);
        let mut receipts: Vec<Receipt> = Vec::with_capacity(checks.len());
        for (index, (check, (_, hash))) in checks.into_iter().zip(&set.listed).enumerate() {
            let checked = match check {
                Ok(checked) => Some(checked),
                Err(code) => {
                    evidence.errors.insert(code);
                    None
                }
            };
            receipts.push(Receipt {
                set: set.number,
                index: index.saturating_add(1),
                hash: *hash,
                state: if checked.is_some() {
                    State::Unusable
                } else {
                    State::Invalid
                },
                checked,
                status: Quantum::Classical,
            });
        }
        // From the last receipt to the first: `later` holds the bounds of the
        // good receipts that renew the current one.
        let mut later: Vec<(Timestamp, Quantum)> = if set.number == 0 {
            Vec::new()
        } else {
            own_renewals.clone()
        };
        for receipt in receipts.iter_mut().rev() {
            let Some(checked) = &receipt.checked else {
                continue;
            };
            let (Some(bound), Some(cutoff)) =
                (checked.upper_bound, policy.tsa_cutoff(&checked.fingerprint))
            else {
                continue;
            };
            if checked.gen_time > policy.evaluation_time {
                evidence.errors.insert(e::TIME_STALE);
            }
            let limit = match receipt.hash {
                EvidenceHash::Sha384 => earlier_of(cutoff, policy.digest_cutoff),
                EvidenceHash::Sha512 => cutoff,
            };
            let in_time = limit.is_none_or(|limit| policy.evaluation_time < limit);
            // The strongest status that a renewal in time gives.
            let renewal = limit.and_then(|limit| {
                later
                    .iter()
                    .filter(|(bound, _)| *bound <= limit)
                    .map(|(_, status)| *status)
                    .max()
            });
            let status = if in_time {
                Some(checked.quantum)
            } else {
                renewal.map(|renewal| renewal.min(checked.quantum))
            };
            if let Some(status) = status {
                receipt.state = State::Good;
                receipt.status = status;
                later.push((bound, status));
                if set.number == 0 && receipt.hash == EvidenceHash::Sha512 {
                    own_renewals.push((bound, status));
                }
            } else {
                receipt.state = State::Expired;
            }
        }
        // The smallest bound; the lowest number wins a tie.
        let mut best: Option<Bound> = None;
        for receipt in &receipts {
            if let Some(at) = receipt.good_bound() {
                if best.is_none_or(|best| at < best.at) {
                    best = Some(Bound {
                        at,
                        quantum: receipt.status,
                    });
                }
            }
        }
        if let Some(best) = best {
            evidence.bounds.push((set.number, best, set.covered));
        }
        evidence.receipts.append(&mut receipts);
    }
    evidence
}

/// The earlier of two optional instants; `None` means no limit.
#[must_use]
pub fn earlier_of(left: Option<Timestamp>, right: Option<Timestamp>) -> Option<Timestamp> {
    match (left, right) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (left, right) => left.or(right),
    }
}
