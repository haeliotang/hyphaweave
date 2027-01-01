// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! `hyphaweave-verify`: an independent verifier for `weave-record/2`.
//!
//! This crate is written from the specification and the conformance vectors
//! only; it never reads the Python reference verifier. The entry points are
//! [`v2::verify_record`] and [`v2::verify_container`]; they take bytes or a
//! container source plus [`v2::Options`] and return a report. Everything is
//! offline and deterministic: the same input yields byte-identical reports on
//! every machine. The retired format `weave-record/1` is refused.
//!
//! The modules beside [`v2`] have what version 2 incorporates from the text of
//! version 1 (its §1.3): canonical JSON, base64url, strict Ed25519, the zip
//! structure, DER and RFC 3161 receipts. "§" in their comments is that text,
//! `archive/v1/spec/weave-record-1.md`, unless they say otherwise.

#![forbid(unsafe_code)]

pub mod b64;
pub mod der;
pub mod digest;
pub mod ed25519;
pub mod error_codes;
pub mod json;
pub mod labels;
pub mod limits;
pub mod operator;
pub mod options;
pub mod patterns;
pub mod time;
pub mod timestamp;
pub mod v2;
pub mod value;
pub mod zip;

pub use options::{ContainerInput, UsageError};

/// Version of this implementation, for `--version`.
pub const VERIFIER_VERSION: &str = env!("CARGO_PKG_VERSION");
