// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! The codes that the shared modules return. The closed registry of the
//! report is [`crate::v2::codes`].

/// A code of the registry.
pub type Code = &'static str;

/// Error codes (`E_*`). Every entry is a fixed ASCII identifier.
pub mod e {
    use super::Code;
    pub const JSON_INVALID: Code = "E_JSON_INVALID";
    pub const JSON_DUPLICATE_KEY: Code = "E_JSON_DUPLICATE_KEY";
    pub const JSON_NOT_CANONICAL: Code = "E_JSON_NOT_CANONICAL";
    pub const JSON_NUMBER_NOT_INTEGER: Code = "E_JSON_NUMBER_NOT_INTEGER";
    pub const JSON_NUMBER_RANGE: Code = "E_JSON_NUMBER_RANGE";
    pub const JSON_LONE_SURROGATE: Code = "E_JSON_LONE_SURROGATE";
    pub const JSON_SIZE: Code = "E_JSON_SIZE";
    pub const ENV_SIG_VALUE: Code = "E_ENV_SIG_VALUE";
    pub const SIG_INVALID: Code = "E_SIG_INVALID";
    pub const SIG_NONCANONICAL_A: Code = "E_SIG_NONCANONICAL_A";
    pub const SIG_NONCANONICAL_R: Code = "E_SIG_NONCANONICAL_R";
    pub const SIG_SMALL_ORDER_A: Code = "E_SIG_SMALL_ORDER_A";
    pub const SIG_SMALL_ORDER_R: Code = "E_SIG_SMALL_ORDER_R";
    pub const SIG_S_OUT_OF_RANGE: Code = "E_SIG_S_OUT_OF_RANGE";
    pub const SIG_MIXED_ORDER_A: Code = "E_SIG_MIXED_ORDER_A";
    pub const CONTAINER_SIZE: Code = "E_CONTAINER_SIZE";
    pub const CONTAINER_ZIP: Code = "E_CONTAINER_ZIP";
    pub const TS_SCHEMA: Code = "E_TS_SCHEMA";
    pub const TS_CMS: Code = "E_TS_CMS";
}
