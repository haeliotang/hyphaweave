// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Bounded reading of operator inputs (weave-record-2 §11.1).
//!
//! The kind of every operator path is established with `lstat` before it is
//! opened; a symbolic link is resolved and its target judged the same way, so
//! a FIFO, a device, a socket or a dangling link is rejected without ever
//! opening it (a FIFO can never block the verifier). Every read is bounded.

use std::fs;
use std::io::Read;
use std::path::Path;

use crate::options::UsageError;

/// The kind of an operator path after resolving symbolic links.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Directory,
    RegularFile,
    Other,
}

/// `lstat`s `path` and, for a symbolic link, judges the resolved target.
pub(crate) fn kind_of(option: &str, path: &Path) -> Result<Kind, UsageError> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| UsageError(format!("{option} {}: {error}", path.display())))?;
    let metadata = if metadata.file_type().is_symlink() {
        fs::metadata(path).map_err(|error| {
            UsageError(format!(
                "{option} {}: dangling symbolic link ({error})",
                path.display()
            ))
        })?
    } else {
        metadata
    };
    Ok(if metadata.is_dir() {
        Kind::Directory
    } else if metadata.is_file() {
        Kind::RegularFile
    } else {
        Kind::Other
    })
}

/// Reads a regular file with the bound `limit`; a larger file is `Ok(None)`.
pub(crate) fn read_limited(
    option: &str,
    path: &Path,
    limit: usize,
) -> Result<Option<Vec<u8>>, UsageError> {
    let file = fs::File::open(path)
        .map_err(|error| UsageError(format!("{option} {}: {error}", path.display())))?;
    let mut bytes = Vec::new();
    file.take(u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| UsageError(format!("{option} {}: {error}", path.display())))?;
    if bytes.len() > limit {
        Ok(None)
    } else {
        Ok(Some(bytes))
    }
}
