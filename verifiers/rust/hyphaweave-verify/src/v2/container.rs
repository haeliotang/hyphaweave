// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! The container gate G2–G8 and the container rules (§8, §11.3).

use std::collections::{BTreeSet, HashMap, HashSet};

use crate::digest::to_lower_hex;
use crate::v2::codes::{e, n, Code};
use crate::v2::digest::{self, BlobFacts, EvidenceHash};
use crate::v2::evidence::{self, EvidenceSet, ReceiptFile};
use crate::v2::grammar::{digest_hex, Origin};
use crate::v2::layout::{self, FileClass, Files, Stored};
use crate::v2::limits;
use crate::v2::manifest::{self, Attestation, Manifest, RecordEntry};
use crate::v2::record::{self, Body, Content, Parsed, RANK_LOCAL_ONLY};
use crate::v2::work::Work;

/// What is known of a container after its gate, as far as the gate passed.
#[derive(Debug, Default)]
pub struct Facts {
    /// Present when G3 passed.
    pub manifest: Option<Manifest>,
    /// Present when G3 passed.
    pub manifest_digest: Option<String>,
    /// Present when G4 passed.
    pub evidence_digest: Option<String>,
}

/// One record file of the target with its entry.
#[derive(Debug)]
pub struct TargetRecord {
    /// The manifest entry.
    pub entry: RecordEntry,
    /// R1–R5.
    pub parsed: Parsed,
}

/// A container that passed the gate.
#[derive(Debug)]
pub struct Gated {
    /// The own attestation file.
    pub attestation: Attestation,
    /// Records in manifest order.
    pub records: Vec<TargetRecord>,
    /// Evidence sets, own set first.
    pub sets: Vec<EvidenceSet>,
    /// The canonical list `F` of §9.2; `None` when it is not needed, or when a
    /// file above its class limit makes it unknown.
    pub renewal_files: Option<Vec<u8>>,
    /// The listed blobs.
    pub blobs: HashMap<String, BlobFacts>,
    /// True when a carried set was left out (`E_EVIDENCE_SET`).
    pub set_error: bool,
}

/// A carried set before its bytes are moved out of the files.
struct Carried {
    number: u32,
    attestation: Attestation,
    covered: HashSet<String>,
}

fn covered(manifest: &Manifest) -> HashSet<String> {
    manifest
        .records
        .iter()
        .map(|entry| entry.file_digest.clone())
        .collect()
}

/// The bytes of a JSON file, with the code for its absence.
fn json_file<'f>(files: &'f Files, path: &str, missing: Code) -> Result<&'f [u8], Code> {
    match files.get(path) {
        None => Err(missing),
        Some(Stored::Bytes(bytes)) => Ok(bytes),
        Some(Stored::Oversize | Stored::Blob(_)) => Err(e::JSON_SIZE),
    }
}

/// Runs G2–G8 on the files of a container. `facts` is filled as far as the
/// gate gets; `work` already holds the work of `--context`.
///
/// # Errors
/// The first violation.
pub fn gate(mut files: Files, facts: &mut Facts, mut work: Work) -> Result<Gated, Code> {
    // G2 and G3.
    let bytes = json_file(&files, layout::MANIFEST, e::MANIFEST_MISSING)?;
    let manifest = manifest::parse_manifest(bytes)?;
    let manifest_digest = digest::manifest_digest(bytes);
    let manifest = facts.manifest.insert(manifest);
    let manifest_digest = facts.manifest_digest.insert(manifest_digest);
    // G4.
    let attestation = manifest::parse_attestation(
        json_file(&files, layout::ATTESTATION, e::ATTESTATION_MISSING)?,
        manifest_digest,
        &manifest.signers,
    )?;
    facts.evidence_digest = Some(evidence::evidence_digest(
        bytes,
        &attestation.raw_signatures,
    ));
    // G5.
    let records = check_records(&files, manifest)?;
    // G6.
    let blobs = check_blobs(&files, manifest)?;
    // G7.
    match (&manifest.previous, files.get(layout::PREVIOUS)) {
        (None, None) => {}
        (None, Some(_)) => return Err(e::PREVIOUS_UNEXPECTED),
        (Some(_), None) => return Err(e::PREVIOUS_MISSING),
        (Some(link), Some(Stored::Bytes(bytes)))
            if manifest::previous_fits(bytes, link, manifest) => {}
        (Some(_), Some(_)) => return Err(e::PREVIOUS_LINK),
    }
    // G8. The carried sets are read here because the receipts of a set that is
    // left out are not counted.
    let (carried, set_error) = carried_sets(&files);
    work.add_signatures(&attestation.signatures);
    for record in &records {
        // The file passed R1–R4 even if it does not fit its entry (R5).
        if let Ok(content) = &record.parsed.content {
            work.add_record(&record.entry.file_digest, content);
        }
    }
    work.add_receipts(attestation.timestamps.len());
    for set in &carried {
        work.add_receipts(set.attestation.timestamps.len());
    }
    work.check()?;
    // R5, after the count.
    let records = records.into_iter().map(check_entry).collect();
    let renewal_files = attestation
        .timestamps
        .iter()
        .any(|(_, hash)| *hash == EvidenceHash::Sha512)
        .then(|| renewal_files(&files))
        .flatten();
    let own = Carried {
        number: 0,
        attestation: attestation.clone(),
        covered: covered(manifest),
    };
    let sets = std::iter::once(own)
        .chain(carried)
        .map(|set| evidence_set(&mut files, set))
        .collect();
    Ok(Gated {
        attestation,
        records,
        sets,
        renewal_files,
        blobs,
        set_error,
    })
}

/// G5. The records are parsed here; their own errors are not gate errors.
fn check_records(files: &Files, manifest: &Manifest) -> Result<Vec<TargetRecord>, Code> {
    let mut records = Vec::with_capacity(manifest.records.len());
    for entry in &manifest.records {
        let path = format!("records/{}.json", hex_of(&entry.digest));
        let bytes = json_file(files, &path, e::RECORD_MISSING)?;
        if digest::file_digest(bytes) != entry.file_digest {
            return Err(e::RECORD_FILE);
        }
        records.push(TargetRecord {
            entry: entry.clone(),
            parsed: record::parse(bytes),
        });
    }
    // Every listed file exists and the entries are distinct.
    if count(files, FileClass::Record) != manifest.records.len() {
        return Err(e::RECORD_EXTRA);
    }
    Ok(records)
}

/// G6.
fn check_blobs(files: &Files, manifest: &Manifest) -> Result<HashMap<String, BlobFacts>, Code> {
    let mut blobs = HashMap::with_capacity(manifest.blobs.len());
    for (digest, size) in &manifest.blobs {
        match files.get(&format!("blobs/sha384/{}", hex_of(digest))) {
            Some(Stored::Blob(facts)) if facts.digest == *digest && facts.size == *size => {
                blobs.insert(digest.clone(), facts.clone());
            }
            _ => return Err(e::BLOB),
        }
    }
    if count(files, FileClass::Blob) != manifest.blobs.len() {
        return Err(e::BLOB);
    }
    Ok(blobs)
}

fn hex_of(digest: &str) -> &str {
    digest_hex(digest).unwrap_or_default()
}

fn count(files: &Files, class: FileClass) -> usize {
    files
        .keys()
        .filter(|path| FileClass::of(path) == Some(class))
        .count()
}

/// R5 for a record of a container.
fn check_entry(mut record: TargetRecord) -> TargetRecord {
    let fits = record.parsed.heading.as_ref().is_some_and(|heading| {
        heading.digest == record.entry.digest
            && heading.id == record.entry.id
            && heading.kind == record.entry.kind
    });
    if record.parsed.content.is_ok() && !fits {
        record.parsed.content = Err(e::RECORD_ENTRY);
    }
    record
}

/// The well-formed carried sets (§9.3) and whether any was left out.
fn carried_sets(files: &Files) -> (Vec<Carried>, bool) {
    // For each number: whether every receipt is listed is judged later.
    let numbers: BTreeSet<u32> = files
        .keys()
        .filter_map(|path| match FileClass::of(path) {
            Some(
                FileClass::SetManifest(set)
                | FileClass::SetAttestation(set)
                | FileClass::SetReceipt(set, _),
            ) => Some(set),
            _ => None,
        })
        .collect();
    let gapless = numbers
        .iter()
        .zip(1..=limits::MAX_SETS)
        .filter(|(number, expected)| **number == *expected)
        .count()
        == numbers.len();
    if !gapless {
        return (Vec::new(), true);
    }
    let sets: Vec<Carried> = numbers
        .iter()
        .filter_map(|number| carried_set(files, *number))
        .collect();
    let left_out = sets.len() != numbers.len();
    (sets, left_out)
}

fn carried_set(files: &Files, number: u32) -> Option<Carried> {
    let bytes = |name: &str| match files.get(&format!("evidence/{number}/{name}")) {
        Some(Stored::Bytes(bytes)) => Some(bytes.as_slice()),
        _ => None,
    };
    let manifest_bytes = bytes("manifest.json")?;
    let manifest = manifest::parse_manifest(manifest_bytes).ok()?;
    let attestation = manifest::parse_attestation(
        bytes("manifest.sig.json")?,
        &digest::manifest_digest(manifest_bytes),
        &manifest.signers,
    )
    .ok()?;
    attestation
        .timestamps
        .iter()
        .all(|(_, hash)| *hash == EvidenceHash::Sha384)
        .then(|| Carried {
            number,
            attestation,
            covered: covered(&manifest),
        })
}

/// Moves the bytes of a set out of the files.
fn evidence_set(files: &mut Files, set: Carried) -> EvidenceSet {
    let directory = if set.number == 0 {
        "signatures".to_owned()
    } else {
        format!("evidence/{}", set.number)
    };
    let manifest_path = if set.number == 0 {
        layout::MANIFEST.to_owned()
    } else {
        format!("{directory}/manifest.json")
    };
    let manifest = match files.remove(&manifest_path) {
        Some(Stored::Bytes(bytes)) => bytes,
        _ => Vec::new(),
    };
    let listed = set.attestation.timestamps;
    let receipts = (1..=listed.len())
        .map(
            |number| match files.remove(&format!("{directory}/timestamp-{number}.tsr")) {
                None => ReceiptFile::Missing,
                Some(Stored::Bytes(bytes)) => ReceiptFile::Bytes(bytes),
                Some(Stored::Oversize | Stored::Blob(_)) => ReceiptFile::TooLarge,
            },
        )
        .collect();
    // The listed receipts are gone, so any receipt that is left is unlisted.
    let unlisted = files.keys().any(|path| match FileClass::of(path) {
        Some(FileClass::Receipt(_)) => set.number == 0,
        Some(FileClass::SetReceipt(number, _)) => set.number == number,
        _ => false,
    });
    EvidenceSet {
        number: set.number,
        manifest,
        signatures: set.attestation.raw_signatures,
        listed,
        files: receipts,
        unlisted,
        covered: set.covered,
    }
}

/// `F` of §9.2 over every file except those below `signatures/`.
fn renewal_files(files: &Files) -> Option<Vec<u8>> {
    let mut list = Vec::with_capacity(files.len());
    for (path, stored) in files {
        if path.starts_with("signatures/") {
            continue;
        }
        let value = match stored {
            Stored::Bytes(bytes) => to_lower_hex(&digest::sha512(&[digest::prefix::FILE, bytes])),
            Stored::Blob(facts) => facts.file_sha512.clone(),
            Stored::Oversize => return None,
        };
        list.push((path.clone(), value));
    }
    Some(evidence::renewal_files(&list))
}

/// The container rules of §7.7 and §8.6 and the container notice about
/// idempotency keys. `is_valid` tells for each record whether its verdict is
/// `valid`.
#[must_use]
pub fn check_rules(
    records: &[TargetRecord],
    is_valid: &[bool],
) -> (BTreeSet<Code>, BTreeSet<Code>) {
    let mut errors = BTreeSet::new();
    let mut notices = BTreeSet::new();
    let mut placeholders: HashSet<&str> = HashSet::new();
    let mut names: HashSet<(&Origin, &str, &str)> = HashSet::new();
    let mut idempotency: HashSet<(&Origin, &str)> = HashSet::new();
    for content in records.iter().filter_map(well_formed) {
        match content {
            Content::Erased(placeholder) => {
                let digest = placeholder.digest.as_str();
                names.insert((&placeholder.origin, &placeholder.id, digest));
                if !placeholders.insert(digest) {
                    errors.insert(e::ERASE_CONTRADICTION);
                }
            }
            Content::Normal(envelope) => {
                if envelope.rank() == RANK_LOCAL_ONLY {
                    errors.insert(e::LABEL_LOCAL_ONLY);
                }
                if let Some(agent) = &envelope.actor.agent {
                    if !idempotency.insert((&envelope.origin, &agent.idempotency_key)) {
                        notices.insert(n::IDEMPOTENCY_DUPLICATE);
                    }
                }
            }
        }
    }
    if records
        .iter()
        .any(|record| placeholders.contains(record.entry.digest.as_str()))
    {
        errors.insert(e::ERASE_CONTRADICTION);
    }
    for (record, is_valid) in records.iter().zip(is_valid) {
        let Some(Content::Normal(envelope)) = well_formed(record) else {
            continue;
        };
        let Body::Erasure { erased, .. } = &envelope.body else {
            continue;
        };
        let name = (&erased.origin, erased.id.as_str(), erased.digest.as_str());
        let present = names.contains(&name);
        if *is_valid && !present {
            errors.insert(e::ERASE_PLACEHOLDER);
        }
    }
    (errors, notices)
}

fn well_formed(record: &TargetRecord) -> Option<&Content> {
    record.parsed.content.as_ref().ok()
}
