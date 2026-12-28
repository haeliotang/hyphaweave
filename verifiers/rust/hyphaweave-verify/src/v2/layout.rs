// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Layout and reading of a container, directory or zip (§8.1, §8.2).

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::options::{ContainerInput, UsageError};
use crate::v2::codes::{e, Code};
use crate::v2::deflate;
use crate::v2::digest::{BlobFacts, BlobHasher};
use crate::v2::grammar::is_digest_hex;
use crate::v2::limits;
use crate::zip;

/// True when a path is a safe container-relative path: no absolute prefix, no
/// `.`/`..`/empty segments, no NUL bytes, no backslash.
fn is_safe_relative_path(path: &str) -> bool {
    if path.is_empty() || path.starts_with('/') || path.contains('\0') || path.contains('\\') {
        return false;
    }
    path.split('/')
        .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

/// `manifest.json`
pub const MANIFEST: &str = "manifest.json";
/// The attestation file.
pub const ATTESTATION: &str = "signatures/manifest.sig.json";
/// The previous manifest.
pub const PREVIOUS: &str = "previous/manifest.json";

/// The class of a path of the layout. Numbers above `u32::MAX` are kept as
/// `u32::MAX`; every such number is outside every range that is accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileClass {
    /// `manifest.json`
    Manifest,
    /// `signatures/manifest.sig.json`
    Attestation,
    /// `signatures/timestamp-<n>.tsr`
    Receipt(u32),
    /// `records/<96 hex>.json`
    Record,
    /// `blobs/sha384/<96 hex>`
    Blob,
    /// `previous/manifest.json`
    Previous,
    /// `evidence/<k>/manifest.json`
    SetManifest(u32),
    /// `evidence/<k>/manifest.sig.json`
    SetAttestation(u32),
    /// `evidence/<k>/timestamp-<n>.tsr`
    SetReceipt(u32, u32),
}

impl FileClass {
    /// The class of a path, or `None` outside the layout.
    #[must_use]
    pub fn of(path: &str) -> Option<Self> {
        match path {
            MANIFEST => return Some(Self::Manifest),
            ATTESTATION => return Some(Self::Attestation),
            PREVIOUS => return Some(Self::Previous),
            _ => {}
        }
        let (directory, rest) = path.split_once('/')?;
        match directory {
            "signatures" => receipt_number(rest).map(Self::Receipt),
            "records" => rest
                .strip_suffix(".json")
                .filter(|hex| is_digest_hex(hex))
                .map(|_| Self::Record),
            "blobs" => rest
                .strip_prefix("sha384/")
                .filter(|hex| is_digest_hex(hex))
                .map(|_| Self::Blob),
            "evidence" => {
                let (set, name) = rest.split_once('/')?;
                let set = positive_number(set)?;
                match name {
                    "manifest.json" => Some(Self::SetManifest(set)),
                    "manifest.sig.json" => Some(Self::SetAttestation(set)),
                    _ => receipt_number(name).map(|number| Self::SetReceipt(set, number)),
                }
            }
            _ => None,
        }
    }

    /// The first five rows of §11.2.
    fn limit(self) -> u64 {
        let limit = match self {
            Self::Manifest | Self::Previous | Self::SetManifest(_) => limits::MAX_MANIFEST_BYTES,
            Self::Attestation | Self::SetAttestation(_) => limits::MAX_ATTESTATION_BYTES,
            Self::Receipt(_) | Self::SetReceipt(..) => limits::MAX_RECEIPT_BYTES,
            Self::Record => limits::MAX_RECORD_BYTES,
            Self::Blob => return limits::MAX_BLOB_BYTES,
        };
        u64::try_from(limit).unwrap_or(u64::MAX)
    }
}

/// A decimal integer from 1 without leading zeros.
fn positive_number(text: &str) -> Option<u32> {
    let digits = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    (digits && !text.starts_with('0')).then(|| text.parse().unwrap_or(u32::MAX))
}

fn receipt_number(name: &str) -> Option<u32> {
    positive_number(name.strip_prefix("timestamp-")?.strip_suffix(".tsr")?)
}

/// What is kept of a file.
#[derive(Clone, Debug)]
pub enum Stored {
    /// The complete bytes.
    Bytes(Vec<u8>),
    /// The digests of a blob; its bytes are not kept.
    Blob(BlobFacts),
    /// Above the limit of its class.
    Oversize,
}

/// The files of a container by path.
pub type Files = BTreeMap<String, Stored>;

/// Collects one file as it is read.
enum Collector {
    Bytes(Vec<u8>),
    Blob(Box<BlobHasher>),
}

impl Collector {
    fn new(class: FileClass) -> Self {
        if class == FileClass::Blob {
            Self::Blob(Box::default())
        } else {
            Self::Bytes(Vec::new())
        }
    }

    fn update(&mut self, chunk: &[u8]) {
        match self {
            Self::Bytes(bytes) => bytes.extend_from_slice(chunk),
            Self::Blob(hasher) => hasher.update(chunk),
        }
    }

    fn finish(self) -> Stored {
        match self {
            Self::Bytes(bytes) => Stored::Bytes(bytes),
            Self::Blob(hasher) => Stored::Blob(hasher.finish()),
        }
    }
}

/// Reads a container (G1).
///
/// # Errors
/// The outer error is an I/O error (exit code 2); the inner one is
/// `E_CONTAINER_ZIP`, `E_CONTAINER_SIZE` or `E_CONTAINER_ENTRY`.
pub fn read(input: &ContainerInput) -> Result<Result<Files, Code>, UsageError> {
    let files = match input {
        ContainerInput::Directory(root) => read_directory(root)?,
        ContainerInput::Zip(bytes) => read_zip(bytes),
        ContainerInput::Files(files) => read_map(files),
    };
    Ok(files.and_then(|files| {
        let weight = files
            .iter()
            .filter(|(path, _)| path.ends_with(".json"))
            .fold(0u64, |total, (_, stored)| match stored {
                Stored::Bytes(bytes) => total.saturating_add(json_weight(bytes)),
                Stored::Blob(_) | Stored::Oversize => total,
            });
        if weight > limits::MAX_JSON_WEIGHT {
            return Err(e::CONTAINER_SIZE);
        }
        Ok(files)
    }))
}

/// The JSON weight of a file (§11.2): an upper bound for its number of values.
#[must_use]
pub fn json_weight(bytes: &[u8]) -> u64 {
    let count = bytes
        .iter()
        .filter(|octet| matches!(octet, b',' | b'[' | b'{'))
        .count();
    u64::try_from(count).unwrap_or(u64::MAX)
}

fn io_error(path: &Path, error: &std::io::Error) -> UsageError {
    UsageError(format!("{}: {error}", path.display()))
}

fn read_directory(root: &Path) -> Result<Result<Files, Code>, UsageError> {
    // Names and types only. The walk does not recurse.
    let mut found: Vec<(PathBuf, String, FileClass)> = Vec::new();
    let mut entries = 0usize;
    let mut outside = false;
    // The relative path is `None` below a name that is not valid UTF-8.
    let mut open: Vec<(PathBuf, Option<String>)> = vec![(root.to_path_buf(), Some(String::new()))];
    while let Some((directory, prefix)) = open.pop() {
        let listing = fs::read_dir(&directory).map_err(|error| io_error(&directory, &error))?;
        for entry in listing {
            let entry = entry.map_err(|error| io_error(&directory, &error))?;
            let path = entry.path();
            let kind = entry.file_type().map_err(|error| io_error(&path, &error))?;
            let relative = match (&prefix, entry.file_name().to_str()) {
                (Some(prefix), Some(name)) if prefix.is_empty() => Some(name.to_owned()),
                (Some(prefix), Some(name)) => Some(format!("{prefix}/{name}")),
                _ => None,
            };
            if kind.is_dir() {
                open.push((path, relative));
                continue;
            }
            entries = entries.saturating_add(1);
            if entries > limits::MAX_CONTAINER_ENTRIES {
                return Ok(Err(e::CONTAINER_SIZE));
            }
            let classified = relative
                .filter(|_| kind.is_file())
                .and_then(|relative| FileClass::of(&relative).map(|class| (relative, class)));
            match classified {
                Some((relative, class)) if !outside => found.push((path, relative, class)),
                Some(_) => {}
                None => outside = true,
            }
        }
    }
    if outside {
        return Ok(Err(e::CONTAINER_ENTRY));
    }
    // The sizes alone show the total and the files above their limits; neither is
    // read into memory.
    let mut lengths = Vec::with_capacity(found.len());
    let mut total = 0u64;
    for (path, _, class) in &found {
        let length = fs::symlink_metadata(path)
            .map_err(|error| io_error(path, &error))?
            .len();
        total = total.saturating_add(length.min(class.limit().saturating_add(1)));
        lengths.push(length);
    }
    if total > limits::MAX_CONTAINER_BYTES {
        return Ok(Err(e::CONTAINER_SIZE));
    }
    let mut files = Files::new();
    let mut total = 0u64;
    for ((path, relative, class), length) in found.into_iter().zip(lengths) {
        if length > class.limit() {
            total = total.saturating_add(class.limit().saturating_add(1));
            files.insert(relative, Stored::Oversize);
            continue;
        }
        let file = fs::File::open(&path).map_err(|error| io_error(&path, &error))?;
        // One byte more than the limit shows that a file is larger.
        let mut file = file.take(class.limit().saturating_add(1));
        let mut collector = Collector::new(class);
        let mut size = 0u64;
        let mut buffer = [0u8; 65_536];
        loop {
            let count = match file.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => count,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(io_error(&path, &error)),
            };
            let count_bytes = u64::try_from(count).unwrap_or(u64::MAX);
            size = size.saturating_add(count_bytes);
            total = total.saturating_add(count_bytes);
            if total > limits::MAX_CONTAINER_BYTES {
                return Ok(Err(e::CONTAINER_SIZE));
            }
            collector.update(buffer.get(..count).unwrap_or_default());
        }
        let stored = if size > class.limit() {
            Stored::Oversize
        } else {
            collector.finish()
        };
        files.insert(relative, stored);
    }
    Ok(Ok(files))
}

/// An in-memory container follows the rules of the directory form.
fn read_map(input: &BTreeMap<String, Vec<u8>>) -> Result<Files, Code> {
    if input.len() > limits::MAX_CONTAINER_ENTRIES {
        return Err(e::CONTAINER_SIZE);
    }
    let classes: Vec<FileClass> = input
        .keys()
        .map(|path| FileClass::of(path))
        .collect::<Option<_>>()
        .ok_or(e::CONTAINER_ENTRY)?;
    let mut files = Files::new();
    let mut total = 0u64;
    for ((path, bytes), class) in input.iter().zip(classes) {
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        total = total.saturating_add(size.min(class.limit().saturating_add(1)));
        if total > limits::MAX_CONTAINER_BYTES {
            return Err(e::CONTAINER_SIZE);
        }
        let stored = if size > class.limit() {
            Stored::Oversize
        } else {
            let mut collector = Collector::new(class);
            collector.update(bytes);
            collector.finish()
        };
        files.insert(path.clone(), stored);
    }
    Ok(files)
}

fn read_zip(bytes: &[u8]) -> Result<Files, Code> {
    if bytes.len() > limits::MAX_ZIP_BYTES {
        return Err(e::CONTAINER_SIZE);
    }
    let archive = zip::open(bytes)?;
    let mut members = Vec::with_capacity(archive.entries.len());
    let mut names: HashSet<&str> = HashSet::with_capacity(archive.entries.len());
    for entry in &archive.entries {
        // A directory entry is a name that ends with `/`; it is ignored for the
        // layout but passes the name checks (v1 §11.9 rule 4).
        let path = if entry.is_directory {
            entry.name.strip_suffix('/').unwrap_or(&entry.name)
        } else {
            &entry.name
        };
        if !is_safe_relative_path(path) || entry.is_symlink || !names.insert(path) {
            return Err(e::CONTAINER_ENTRY);
        }
        if !entry.is_directory {
            members.push((entry, FileClass::of(path).ok_or(e::CONTAINER_ENTRY)?));
        }
    }
    let mut files = Files::new();
    for (entry, class) in members {
        // The declared total is within 1 GiB, and `stream` never produces more
        // than the declared size, so a member above its class limit can be
        // checked completely without being kept.
        let keep = entry.uncompressed_size <= class.limit();
        if entry.method != 0 {
            let data = archive.compressed(entry).ok_or(e::CONTAINER_ZIP)?;
            if !deflate::is_strict(data, entry.uncompressed_size) {
                return Err(e::CONTAINER_ZIP);
            }
        }
        let mut collector = Collector::new(class);
        archive
            .stream(entry, u64::MAX, |chunk| {
                if keep {
                    collector.update(chunk);
                }
            })
            .map_err(|_| e::CONTAINER_ZIP)?;
        let stored = if keep {
            collector.finish()
        } else {
            Stored::Oversize
        };
        files.insert(entry.name.clone(), stored);
    }
    Ok(files)
}
