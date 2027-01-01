// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Limits of `weave-record/2` (§11.2 and the ranges of the shape tables).

/// One record file.
pub const MAX_RECORD_BYTES: usize = 1_048_576;
/// `manifest.json`, `previous/manifest.json` and a carried manifest.
pub const MAX_MANIFEST_BYTES: usize = 33_554_432;
/// An attestation file, own or carried.
pub const MAX_ATTESTATION_BYTES: usize = 1_048_576;
/// One receipt.
pub const MAX_RECEIPT_BYTES: usize = 1_048_576;
/// One blob.
pub const MAX_BLOB_BYTES: u64 = 1_073_741_824;
/// Files (directory form) or entries (zip form) of a container.
pub const MAX_CONTAINER_ENTRIES: usize = 200_000;
/// Total of all file sizes of a container.
pub const MAX_CONTAINER_BYTES: u64 = 1_073_741_824;
/// JSON weight of a container, and of the files of `--context`.
pub const MAX_JSON_WEIGHT: u64 = 10_000_000;
/// The zip file itself.
pub const MAX_ZIP_BYTES: usize = 1_140_850_688;
/// `manifest.records` entries.
pub const MAX_RECORDS: usize = 50_000;
/// `manifest.blobs` entries.
pub const MAX_BLOBS: usize = 10_000;
/// Receipts of one evidence set.
pub const MAX_RECEIPTS: usize = 64;
/// Carried evidence sets.
pub const MAX_SETS: u32 = 64;
/// Signers of a manifest or of a record that is not a `weave.identity` record.
pub const MAX_SIGNERS: usize = 4;
/// Signers of a `weave.identity` record.
pub const MAX_EVENT_SIGNERS: usize = 9;
/// Greatest `seq` and `epoch` of an identity event.
pub const MAX_SEQ: i64 = 1023;
/// Keys of one identity event.
pub const MAX_KEYS: usize = 16;
/// `cutoffs` entries of one identity event.
pub const MAX_CUTOFFS: usize = 256;
/// `refs` entries of a record.
pub const MAX_REFS: usize = 256;
/// `hints` entries of a reference.
pub const MAX_HINTS: usize = 8;
/// Files of `--context`.
pub const MAX_CONTEXT_FILES: usize = 50_000;
/// Total bytes of the files of `--context`.
pub const MAX_CONTEXT_BYTES: usize = 268_435_456;
/// The policy file.
pub const MAX_POLICY_BYTES: usize = 1_048_576;
/// `anchors` entries of the policy.
pub const MAX_ANCHORS: usize = 10_000;
/// `tsa` entries of the policy.
pub const MAX_TSA: usize = 256;
/// Verification work of one run, in units of §11.2.
pub const MAX_WORK: u64 = 200_000;
/// Units of work for a listed receipt.
pub const RECEIPT_WORK: u64 = 10;
/// Greatest usable accuracy of a receipt, in microseconds (§9.5).
pub const MAX_ACCURACY_MICROS: i64 = 86_400_000_000;
