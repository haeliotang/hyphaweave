// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Reading the inputs of a version 2 command (§6.1, §11.1, §11.2). Every read
//! is bounded, and the kind of a path is known before it is opened.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::operator::{kind_of, read_limited, Kind};
use crate::options::{ContainerInput, UsageError};
use crate::v2::limits;

fn usage(option: &str, path: &Path, text: &str) -> UsageError {
    UsageError(format!("{option} {}: {text}", path.display()))
}

/// Reads a regular file; one above `limit` is `None`.
fn regular(option: &str, path: &Path, limit: usize) -> Result<Option<Vec<u8>>, UsageError> {
    if kind_of(option, path)? != Kind::RegularFile {
        return Err(usage(option, path, "not a regular file"));
    }
    read_limited(option, path, limit)
}

/// Reads a target file: at most one byte more than `limit`, which is enough to
/// see that the file is above it.
fn target(option: &str, path: &Path, limit: usize) -> Result<Vec<u8>, UsageError> {
    if kind_of(option, path)? != Kind::RegularFile {
        return Err(usage(option, path, "not a regular file"));
    }
    let io = |error: std::io::Error| usage(option, path, &error.to_string());
    let bound = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(io)?
        .take(bound)
        .read_to_end(&mut bytes)
        .map_err(io)?;
    Ok(bytes)
}

/// Reads `--policy <file>`.
///
/// # Errors
/// A [`UsageError`] for a path that is not a readable regular file within the
/// limit. The content is checked by [`crate::v2::Options::new`].
pub fn read_policy(path: &Path) -> Result<Vec<u8>, UsageError> {
    regular("--policy", path, limits::MAX_POLICY_BYTES)?
        .ok_or_else(|| usage("--policy", path, "larger than 1048576 bytes"))
}

/// Reads every file of `--context <dir>` whose name ends in `.json`. Other
/// entries and subdirectories are ignored.
///
/// # Errors
/// A [`UsageError`] for a path that is not a directory, for an entry with such
/// a name that is not a readable regular file within the record limit, and
/// above the limits of §11.2.
pub fn read_context(directory: &Path) -> Result<Vec<Vec<u8>>, UsageError> {
    const OPTION: &str = "--context";
    if kind_of(OPTION, directory)? != Kind::Directory {
        return Err(usage(OPTION, directory, "not a directory"));
    }
    let io = |error: std::io::Error| usage(OPTION, directory, &error.to_string());
    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(directory).map_err(io)? {
        let entry = entry.map_err(io)?;
        // A name that is not valid UTF-8 can end in `.json` too. A subdirectory
        // is ignored whatever its name is.
        if entry.file_name().as_encoded_bytes().ends_with(b".json")
            && !entry.file_type().map_err(io)?.is_dir()
        {
            paths.push(entry.path());
            if paths.len() > limits::MAX_CONTEXT_FILES {
                return Err(usage(OPTION, directory, "more than 50000 files"));
            }
        }
    }
    // The order never matters for the report; it makes error messages stable.
    paths.sort_unstable();
    let mut total = 0usize;
    let mut files = Vec::with_capacity(paths.len());
    for path in paths {
        // The specification asks for regular files; a link is not one.
        let metadata = fs::symlink_metadata(&path)
            .map_err(|error| usage(OPTION, &path, &error.to_string()))?;
        if !metadata.is_file() {
            return Err(usage(OPTION, &path, "not a regular file"));
        }
        let bytes = read_limited(OPTION, &path, limits::MAX_RECORD_BYTES)?
            .ok_or_else(|| usage(OPTION, &path, "larger than 1048576 bytes"))?;
        total = total.saturating_add(bytes.len());
        if total > limits::MAX_CONTEXT_BYTES {
            return Err(usage(OPTION, directory, "more than 268435456 bytes"));
        }
        files.push(bytes);
    }
    Ok(files)
}

/// Reads a record target.
///
/// # Errors
/// A [`UsageError`] for a path that is not a readable regular file.
pub fn read_record(path: &Path) -> Result<Vec<u8>, UsageError> {
    target("record", path, limits::MAX_RECORD_BYTES)
}

/// Opens a container target: a directory, or a regular file read as a zip. `None`
/// is a zip file above its limit; it is not read.
///
/// # Errors
/// A [`UsageError`] for any other or an unreadable path.
pub fn open_container(path: &Path) -> Result<Option<ContainerInput>, UsageError> {
    match kind_of("container", path)? {
        Kind::Directory => Ok(Some(ContainerInput::Directory(path.to_path_buf()))),
        Kind::RegularFile | Kind::Other => {
            let length = fs::metadata(path)
                .map_err(|error| usage("container", path, &error.to_string()))?
                .len();
            if usize::try_from(length).map_or(true, |length| length > limits::MAX_ZIP_BYTES) {
                return Ok(None);
            }
            target("container", path, limits::MAX_ZIP_BYTES)
                .map(|bytes| Some(ContainerInput::Zip(bytes)))
        }
    }
}
