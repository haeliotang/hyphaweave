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

/// The version of the `weave-record/1` specification text that is applied.
///
/// The format identifier is the same for both. Version 1.1 differs from 1.0 in
/// three rules about a compromised key: no receipt rescues a signature by a
/// key with a valid `key-compromise` revocation (§9.4); every revocation is
/// judged in the key state without revocations and all that are valid there
/// take effect (§9.5); and such a revocation always breaks the link to a
/// supplied previous container whose manifest the key signed (§11.5).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SpecVersion {
    /// Version 1.0, kept because a verifier never stops verifying an older
    /// version (§0.3). `--spec-version 1.0`.
    V1_0,
    /// Version 1.1, the default.
    #[default]
    V1_1,
}

impl SpecVersion {
    /// The value of `--spec-version` and of the report member `spec_version`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V1_0 => "1.0",
            Self::V1_1 => "1.1",
        }
    }

    /// Parses a `--spec-version` value.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "1.0" => Some(Self::V1_0),
            "1.1" => Some(Self::V1_1),
            _ => None,
        }
    }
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
    /// The version of the specification text (`--spec-version`); 1.1 unless
    /// the caller asks for 1.0.
    pub spec_version: SpecVersion,
    /// `--no-compromise-rescue`, read under version 1.0 only (version 1.1 has
    /// the rule itself): no receipt is evidence for §9.4, so every signature
    /// by a key with a valid `key-compromise` revocation is
    /// `E_KEY_COMPROMISED`, in the container and in the keyset
    /// (security/advisories, S-01).
    pub no_compromise_rescue: bool,
    /// `--strict-revocations`: every revocation record is judged in the world
    /// without any revocation, so the time a revocation claims decides nothing
    /// and no revocation disables another; all that are valid there take
    /// effect. Read under version 1.0 only; version 1.1 has the rule itself
    /// (security/advisories, S-19).
    pub strict_revocations: bool,
}

impl VerifyOptions {
    /// Creates empty options (no keyset, no trust anchors, no skipping).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// True when the rules of version 1.0 are in force.
    #[must_use]
    pub fn version_1_0(&self) -> bool {
        self.spec_version == SpecVersion::V1_0
    }

    /// §9.4: a receipt may rescue a signature by a compromised key. Only
    /// version 1.0 without `--no-compromise-rescue`.
    #[must_use]
    pub fn compromise_rescue(&self) -> bool {
        self.version_1_0() && !self.no_compromise_rescue
    }

    /// §9.5: revocations are ordered by the time they claim. Only version 1.0
    /// without `--strict-revocations`.
    #[must_use]
    pub fn revocations_ordered_by_claimed_time(&self) -> bool {
        self.version_1_0() && !self.strict_revocations
    }

    /// The report member `spec_version`: absent under version 1.0, whose
    /// reports never had it.
    #[must_use]
    pub fn reported_spec_version(&self) -> Option<&'static str> {
        (!self.version_1_0()).then(|| self.spec_version.as_str())
    }

    /// The options in use that are stricter than version 1.0, as the report
    /// names them in `strict_options`; empty in normal operation and always
    /// under version 1.1, where they change nothing.
    #[must_use]
    pub fn strict_options(&self) -> Vec<&'static str> {
        let mut names = Vec::new();
        if !self.version_1_0() {
            return names;
        }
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
