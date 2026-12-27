// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Verifier inputs and options.
//!
//! The library never reads environment variables on its own; the CLI builds
//! [`VerifyOptions`] from its command line (and, for the test-only skip hook,
//! from `WEAVE_VERIFY_SKIP_CHECKS` when `--test-hooks` is given, §14.7). The
//! library API accepts raw bytes so that a caller embedding the verifier (for
//! example a mobile application) controls all I/O.
//!
//! The §14.7 check-skip hook exists only when the crate is built with the
//! `test-hooks` cargo feature (R3): a default build has no `skip_checks` field
//! at all, so an embedder cannot disable a check by accident.

use std::collections::BTreeMap;
#[cfg(feature = "test-hooks")]
use std::collections::BTreeSet;
use std::fmt;
use std::path::PathBuf;

use crate::error_codes::Code;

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

/// Everything the verifier needs besides the target itself.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifyOptions {
    /// Error codes whose checks are treated as passed (test-only hook, §14.7).
    /// Empty means normal operation. The report echoes the sorted registered
    /// codes in `checks_disabled`, so a report can never be silently degraded.
    /// Only present with the `test-hooks` cargo feature.
    #[cfg(feature = "test-hooks")]
    pub skip_checks: BTreeSet<String>,
    /// Raw bytes of the local keyset input (`--keys <dir>`): the top-level
    /// `*.json` records of that directory, in sorted file-name order.
    pub keyset: Vec<Vec<u8>>,
    /// A keyset directory was supplied (`--keys`), possibly empty: its records
    /// are then verified by themselves before the target, as the Python
    /// verifier does when it loads `--keys`.
    pub keyset_supplied: bool,
    /// L2 trust anchors (`--tsa-trust <pem>`): the file contents (PEM or DER).
    pub tsa_trust: Vec<Vec<u8>>,
    /// Optional previous container (`--previous <dir|zip>`).
    pub previous: Option<ContainerInput>,
    /// `--no-compromise-rescue`: no receipt is evidence for §9.4, so every
    /// signature by a key with a valid `key-compromise` revocation is
    /// `E_KEY_COMPROMISED`, in the container and in the keyset. Stricter than
    /// the specification; never the default (security/advisories, S-01).
    pub no_compromise_rescue: bool,
    /// `--strict-revocations`: every revocation record is judged in the world
    /// without any revocation, so the time a revocation claims decides nothing
    /// and no revocation disables another; all that are valid there take
    /// effect. Stricter than the specification; never the default
    /// (security/advisories, S-19).
    pub strict_revocations: bool,
}

impl VerifyOptions {
    /// Creates empty options (no keyset, no trust anchors, no skipping).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The options in use that are stricter than the specification, as the
    /// report names them in `strict_options`; empty in normal operation.
    #[must_use]
    pub fn strict_options(&self) -> Vec<&'static str> {
        let mut names = Vec::new();
        if self.no_compromise_rescue {
            names.push("no-compromise-rescue");
        }
        if self.strict_revocations {
            names.push("strict-revocations");
        }
        names
    }

    /// True when the named check is disabled by the test-only hook. Always
    /// false without the `test-hooks` feature.
    #[must_use]
    pub fn skipped(&self, code: Code) -> bool {
        #[cfg(feature = "test-hooks")]
        {
            !self.skip_checks.is_empty() && self.skip_checks.contains(code)
        }
        #[cfg(not(feature = "test-hooks"))]
        {
            let _ = code;
            false
        }
    }

    /// The report's `checks_disabled` (§14.6): the sorted, unique registered
    /// `E_*` codes of the active hook; empty unless the hook is active.
    #[must_use]
    pub fn checks_disabled(&self) -> Vec<Code> {
        #[cfg(feature = "test-hooks")]
        {
            crate::error_codes::ALL_ERROR_CODES
                .iter()
                .copied()
                .filter(|code| self.skip_checks.contains(*code))
                .collect::<BTreeSet<Code>>()
                .into_iter()
                .collect()
        }
        #[cfg(not(feature = "test-hooks"))]
        {
            Vec::new()
        }
    }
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
