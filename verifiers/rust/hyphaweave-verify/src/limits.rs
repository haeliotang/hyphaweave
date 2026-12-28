// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Size and resource limits (§13). Every limit has a fixed error code in the
//! specification; module owners use these constants so the numbers appear in
//! exactly one place.

/// `MAX_CONTAINER_ENTRIES`: all zip entries (`readable/**` included), or every
/// file of a directory container (`manifest.json` included).
pub const MAX_CONTAINER_ENTRIES: usize = 200_000;
/// `MAX_CONTAINER_UNCOMPRESSED_BYTES`: total uncompressed bytes (1 GiB).
pub const MAX_CONTAINER_UNCOMPRESSED_BYTES: u64 = 1_073_741_824;
/// `MAX_JSON_DEPTH`: JSON value nesting depth (§1.9, §13, S3).
pub const MAX_JSON_DEPTH: usize = 32;
/// `MAX_LICENCE_NESTING`: parenthesis nesting of an SPDX expression (§8.7, S3).
pub const MAX_LICENCE_NESTING: usize = 16;
/// `MAX_TS_ACCURACY`: total RFC 3161 accuracy in seconds (§12.2 check 13, §13).
pub const MAX_TS_ACCURACY_SECONDS: i64 = 86_400;
