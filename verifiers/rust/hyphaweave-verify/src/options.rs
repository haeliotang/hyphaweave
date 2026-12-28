// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! The container source and the usage error.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

/// A container to verify.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContainerInput {
    /// A directory container. The library enumerates it recursively in sorted
    /// path order, so the verdict never depends on filesystem enumeration order.
    Directory(PathBuf),
    /// The bytes of a zip-form container.
    Zip(Vec<u8>),
    /// An already-materialised container: relative path -> bytes. Used by
    /// in-process conformance gates (byte-flip, ablation) and by embedders that
    /// receive the layout from elsewhere. Paths use `/` separators.
    Files(BTreeMap<String, Vec<u8>>),
}

/// A usage or I/O error. The CLI exits with code 2 and writes no report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageError(pub String);

impl fmt::Display for UsageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for UsageError {}
