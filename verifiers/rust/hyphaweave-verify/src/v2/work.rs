// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Verification work (§11.2), counted before any signature is checked.

use std::collections::HashSet;

use crate::v2::codes::{e, Code};
use crate::v2::limits;
use crate::v2::record::{Content, Signature};

/// The work of one run.
#[derive(Clone, Debug, Default)]
pub struct Work {
    units: u64,
    counted: HashSet<String>,
}

impl Work {
    /// Counts signer entries.
    pub fn add_signatures(&mut self, signatures: &[Signature]) {
        for signature in signatures {
            self.units = self.units.saturating_add(signature.suite.work());
        }
    }

    /// Counts the signers of a record file; an identical file is counted once.
    pub fn add_record(&mut self, file_digest: &str, content: &Content) {
        if self.counted.insert(file_digest.to_owned()) {
            self.add_signatures(content.signatures());
        }
    }

    /// Counts listed receipts; their signer algorithms are not known yet.
    pub fn add_receipts(&mut self, count: usize) {
        let units = u64::try_from(count)
            .unwrap_or(u64::MAX)
            .saturating_mul(limits::RECEIPT_WORK);
        self.units = self.units.saturating_add(units);
    }

    /// The test of G8 and R5.
    ///
    /// # Errors
    /// `E_WORK_LIMIT`.
    pub fn check(&self) -> Result<(), Code> {
        if self.units > limits::MAX_WORK {
            Err(e::WORK_LIMIT)
        } else {
            Ok(())
        }
    }
}
