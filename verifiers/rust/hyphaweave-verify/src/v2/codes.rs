// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Closed registry of `weave-record/2` codes (`spec/error-codes-2.md`).
//!
//! The registry is separate from the one of version 1: some names occur in
//! both, and only the meaning given in `spec/error-codes-2.md` applies here.
//! Every error code has exactly one verdict ([`is_unverifiable`]).

pub use crate::error_codes::Code;

/// Error codes (`E_*`).
pub mod e {
    use super::Code;
    pub const JSON_SIZE: Code = "E_JSON_SIZE";
    pub const JSON_INVALID: Code = "E_JSON_INVALID";
    pub const JSON_DUPLICATE_KEY: Code = "E_JSON_DUPLICATE_KEY";
    pub const JSON_NUMBER_NOT_INTEGER: Code = "E_JSON_NUMBER_NOT_INTEGER";
    pub const JSON_NUMBER_RANGE: Code = "E_JSON_NUMBER_RANGE";
    pub const JSON_LONE_SURROGATE: Code = "E_JSON_LONE_SURROGATE";
    pub const JSON_NOT_CANONICAL: Code = "E_JSON_NOT_CANONICAL";
    pub const ENV_FORMAT: Code = "E_ENV_FORMAT";
    pub const ENV_MISSING_FIELD: Code = "E_ENV_MISSING_FIELD";
    pub const ENV_UNKNOWN_FIELD: Code = "E_ENV_UNKNOWN_FIELD";
    pub const ENV_KIND_SYNTAX: Code = "E_ENV_KIND_SYNTAX";
    pub const ENV_ORIGIN: Code = "E_ENV_ORIGIN";
    pub const ENV_ID: Code = "E_ENV_ID";
    pub const ENV_STAGE: Code = "E_ENV_STAGE";
    pub const ENV_ACTOR: Code = "E_ENV_ACTOR";
    pub const ENV_TIME: Code = "E_ENV_TIME";
    pub const ENV_REFS: Code = "E_ENV_REFS";
    pub const ENV_LABELS: Code = "E_ENV_LABELS";
    pub const ENV_SALT: Code = "E_ENV_SALT";
    pub const ENV_BODY: Code = "E_ENV_BODY";
    pub const ENV_SIGNERS: Code = "E_ENV_SIGNERS";
    pub const ENV_SIGS: Code = "E_ENV_SIGS";
    pub const SUITE_UNKNOWN: Code = "E_SUITE_UNKNOWN";
    pub const SIG_REQUIRED: Code = "E_SIG_REQUIRED";
    pub const SIG_MISMATCH: Code = "E_SIG_MISMATCH";
    pub const SIG_VALUE: Code = "E_SIG_VALUE";
    pub const KEY_ID: Code = "E_KEY_ID";
    pub const KEY_UNKNOWN: Code = "E_KEY_UNKNOWN";
    pub const SIGNER_KEY: Code = "E_SIGNER_KEY";
    pub const SIG_MLDSA: Code = "E_SIG_MLDSA";
    pub const SIG_ED25519: Code = "E_SIG_ED25519";
    pub const SIG_SLHDSA: Code = "E_SIG_SLHDSA";
    pub const SIG_ABSENT: Code = "E_SIG_ABSENT";
    pub const SUITE_PROHIBITED: Code = "E_SUITE_PROHIBITED";
    pub const SUITE_CUTOFF: Code = "E_SUITE_CUTOFF";
    pub const KEY_CUTOFF: Code = "E_KEY_CUTOFF";
    pub const KEY_EXPIRED: Code = "E_KEY_EXPIRED";
    pub const IDENTITY_EVENT: Code = "E_IDENTITY_EVENT";
    pub const IDENTITY_SUCCESSION: Code = "E_IDENTITY_SUCCESSION";
    pub const IDENTITY_AUTH: Code = "E_IDENTITY_AUTH";
    pub const IDENTITY_UNTRUSTED: Code = "E_IDENTITY_UNTRUSTED";
    pub const IDENTITY_LOG: Code = "E_IDENTITY_LOG";
    pub const IDENTITY_PIN: Code = "E_IDENTITY_PIN";
    pub const IDENTITY_FORK: Code = "E_IDENTITY_FORK";
    pub const IDENTITY_POLICY: Code = "E_IDENTITY_POLICY";
    pub const IDENTITY_SUPERSEDED: Code = "E_IDENTITY_SUPERSEDED";
    pub const KIND_UNREGISTERED: Code = "E_KIND_UNREGISTERED";
    pub const KIND_BODY_SCHEMA: Code = "E_KIND_BODY_SCHEMA";
    pub const ACTOR_CLASS: Code = "E_ACTOR_CLASS";
    pub const DEP_MISSING: Code = "E_DEP_MISSING";
    pub const DEP_MISMATCH: Code = "E_DEP_MISMATCH";
    pub const DEP_NOT_VALID: Code = "E_DEP_NOT_VALID";
    pub const GRANT_ISSUER: Code = "E_GRANT_ISSUER";
    pub const GRANT_GRANTEE: Code = "E_GRANT_GRANTEE";
    pub const GRANT_SCOPE: Code = "E_GRANT_SCOPE";
    pub const GRANT_EXCEEDS: Code = "E_GRANT_EXCEEDS";
    pub const GRANT_PRINCIPAL: Code = "E_GRANT_PRINCIPAL";
    pub const GRANT_REVOKED: Code = "E_GRANT_REVOKED";
    pub const GRANT_EXPIRED: Code = "E_GRANT_EXPIRED";
    pub const GRANT_REVOKER: Code = "E_GRANT_REVOKER";
    pub const CONSENT_ACTOR: Code = "E_CONSENT_ACTOR";
    pub const CONSENT_REVOKER: Code = "E_CONSENT_REVOKER";
    pub const CONSENT_VALIDITY: Code = "E_CONSENT_VALIDITY";
    pub const CONSENT_REVOKED: Code = "E_CONSENT_REVOKED";
    pub const CONSENT_UNDECIDED: Code = "E_CONSENT_UNDECIDED";
    pub const LABEL_DOWNGRADE: Code = "E_LABEL_DOWNGRADE";
    pub const ERASE_BASIS: Code = "E_ERASE_BASIS";
    pub const ERASE_MISMATCH: Code = "E_ERASE_MISMATCH";
    pub const SEAL_MISMATCH: Code = "E_SEAL_MISMATCH";
    pub const WORK_LIMIT: Code = "E_WORK_LIMIT";
    pub const DIGEST_CUTOFF: Code = "E_DIGEST_CUTOFF";
    pub const CONTAINER_ZIP: Code = "E_CONTAINER_ZIP";
    pub const CONTAINER_SIZE: Code = "E_CONTAINER_SIZE";
    pub const CONTAINER_ENTRY: Code = "E_CONTAINER_ENTRY";
    pub const MANIFEST_MISSING: Code = "E_MANIFEST_MISSING";
    pub const MANIFEST_FORMAT: Code = "E_MANIFEST_FORMAT";
    pub const MANIFEST_SCHEMA: Code = "E_MANIFEST_SCHEMA";
    pub const MANIFEST_SIGNER: Code = "E_MANIFEST_SIGNER";
    pub const ATTESTATION_MISSING: Code = "E_ATTESTATION_MISSING";
    pub const ATTESTATION_SCHEMA: Code = "E_ATTESTATION_SCHEMA";
    pub const MANIFEST_DIGEST: Code = "E_MANIFEST_DIGEST";
    pub const RECORD_MISSING: Code = "E_RECORD_MISSING";
    pub const RECORD_FILE: Code = "E_RECORD_FILE";
    pub const RECORD_EXTRA: Code = "E_RECORD_EXTRA";
    pub const RECORD_ENTRY: Code = "E_RECORD_ENTRY";
    pub const BLOB: Code = "E_BLOB";
    pub const PREVIOUS_UNEXPECTED: Code = "E_PREVIOUS_UNEXPECTED";
    pub const PREVIOUS_MISSING: Code = "E_PREVIOUS_MISSING";
    pub const PREVIOUS_LINK: Code = "E_PREVIOUS_LINK";
    pub const LABEL_LOCAL_ONLY: Code = "E_LABEL_LOCAL_ONLY";
    pub const ERASE_PLACEHOLDER: Code = "E_ERASE_PLACEHOLDER";
    pub const ERASE_CONTRADICTION: Code = "E_ERASE_CONTRADICTION";
    pub const EVIDENCE_SET: Code = "E_EVIDENCE_SET";
    pub const TS_FILE: Code = "E_TS_FILE";
    pub const TS_SCHEMA: Code = "E_TS_SCHEMA";
    pub const TS_IMPRINT: Code = "E_TS_IMPRINT";
    pub const TS_ALGORITHM: Code = "E_TS_ALGORITHM";
    pub const TS_CMS: Code = "E_TS_CMS";
    pub const TS_CERT: Code = "E_TS_CERT";
    pub const TIME_STALE: Code = "E_TIME_STALE";
}

/// Notices (`N_*`).
pub mod n {
    use super::Code;
    pub const KEY_RETIRED: Code = "N_KEY_RETIRED";
    pub const SUITE_DEPRECATED: Code = "N_SUITE_DEPRECATED";
    pub const KIND_OPAQUE: Code = "N_KIND_OPAQUE";
    pub const NO_HUMAN_SIGNATURE: Code = "N_NO_HUMAN_SIGNATURE";
    pub const EVENT_SUPERSEDED: Code = "N_EVENT_SUPERSEDED";
    pub const REVOCATION_IGNORED: Code = "N_REVOCATION_IGNORED";
    pub const ERASE_OTHER_PARTY: Code = "N_ERASE_OTHER_PARTY";
    pub const CONTAINER_ONLY: Code = "N_CONTAINER_ONLY";
    pub const CONSENT_UNRESOLVED: Code = "N_CONSENT_UNRESOLVED";
    pub const LABEL_UNCHECKED: Code = "N_LABEL_UNCHECKED";
    pub const TIME_CLAIM: Code = "N_TIME_CLAIM";
    pub const SEAL_DETACHED: Code = "N_SEAL_DETACHED";
    pub const IDEMPOTENCY_DUPLICATE: Code = "N_IDEMPOTENCY_DUPLICATE";
    pub const PREVIOUS_V1: Code = "N_PREVIOUS_V1";
}

/// Limitations (`L_*`).
pub mod l {
    use super::Code;
    pub const OFFLINE_CONTEXT: Code = "L_OFFLINE_CONTEXT";
    pub const IDENTITY_FRESHNESS: Code = "L_IDENTITY_FRESHNESS";
    pub const IDENTITY_CONFLICT: Code = "L_IDENTITY_CONFLICT";
    pub const RETIRED_KEY: Code = "L_RETIRED_KEY";
    pub const REVOCATION_IGNORED: Code = "L_REVOCATION_IGNORED";
    pub const CONTAINER_ONLY: Code = "L_CONTAINER_ONLY";
    pub const TS_CLASSICAL: Code = "L_TS_CLASSICAL";
    pub const TS_NO_EVIDENCE: Code = "L_TS_NO_EVIDENCE";
    pub const PREVIOUS_UNVERIFIED: Code = "L_PREVIOUS_UNVERIFIED";
    pub const LABELS_ARE_CLAIMS: Code = "L_LABELS_ARE_CLAIMS";
    pub const LABEL_UNCHECKED: Code = "L_LABEL_UNCHECKED";
    pub const KIND_OPAQUE: Code = "L_KIND_OPAQUE";
    pub const SEAL_ONLY_BYTES: Code = "L_SEAL_ONLY_BYTES";
}

/// Every error code with the verdict `invalid`.
pub const INVALID_CODES: &[Code] = &[
    e::JSON_SIZE,
    e::JSON_INVALID,
    e::JSON_DUPLICATE_KEY,
    e::JSON_NUMBER_NOT_INTEGER,
    e::JSON_NUMBER_RANGE,
    e::JSON_LONE_SURROGATE,
    e::JSON_NOT_CANONICAL,
    e::ENV_FORMAT,
    e::ENV_MISSING_FIELD,
    e::ENV_UNKNOWN_FIELD,
    e::ENV_KIND_SYNTAX,
    e::ENV_ORIGIN,
    e::ENV_ID,
    e::ENV_STAGE,
    e::ENV_ACTOR,
    e::ENV_TIME,
    e::ENV_REFS,
    e::ENV_LABELS,
    e::ENV_SALT,
    e::ENV_BODY,
    e::ENV_SIGNERS,
    e::ENV_SIGS,
    e::SUITE_UNKNOWN,
    e::SIG_REQUIRED,
    e::SIG_MISMATCH,
    e::SIG_VALUE,
    e::KEY_ID,
    e::SIGNER_KEY,
    e::SIG_MLDSA,
    e::SIG_ED25519,
    e::SIG_SLHDSA,
    e::IDENTITY_EVENT,
    e::IDENTITY_SUCCESSION,
    e::IDENTITY_AUTH,
    e::IDENTITY_SUPERSEDED,
    e::KIND_UNREGISTERED,
    e::KIND_BODY_SCHEMA,
    e::ACTOR_CLASS,
    e::DEP_MISMATCH,
    e::GRANT_ISSUER,
    e::GRANT_GRANTEE,
    e::GRANT_SCOPE,
    e::GRANT_EXCEEDS,
    e::GRANT_PRINCIPAL,
    e::GRANT_REVOKER,
    e::CONSENT_ACTOR,
    e::CONSENT_REVOKER,
    e::CONSENT_VALIDITY,
    e::LABEL_DOWNGRADE,
    e::ERASE_BASIS,
    e::ERASE_MISMATCH,
    e::SEAL_MISMATCH,
    e::WORK_LIMIT,
    e::CONTAINER_ZIP,
    e::CONTAINER_SIZE,
    e::CONTAINER_ENTRY,
    e::MANIFEST_MISSING,
    e::MANIFEST_FORMAT,
    e::MANIFEST_SCHEMA,
    e::MANIFEST_SIGNER,
    e::ATTESTATION_MISSING,
    e::ATTESTATION_SCHEMA,
    e::MANIFEST_DIGEST,
    e::RECORD_MISSING,
    e::RECORD_FILE,
    e::RECORD_EXTRA,
    e::RECORD_ENTRY,
    e::BLOB,
    e::PREVIOUS_UNEXPECTED,
    e::PREVIOUS_MISSING,
    e::PREVIOUS_LINK,
    e::LABEL_LOCAL_ONLY,
    e::ERASE_PLACEHOLDER,
    e::ERASE_CONTRADICTION,
    e::EVIDENCE_SET,
    e::TS_FILE,
    e::TS_SCHEMA,
    e::TS_IMPRINT,
    e::TS_ALGORITHM,
    e::TS_CMS,
    e::TS_CERT,
];

/// Every error code with the verdict `unverifiable`.
pub const UNVERIFIABLE_CODES: &[Code] = &[
    e::KEY_UNKNOWN,
    e::SIG_ABSENT,
    e::SUITE_PROHIBITED,
    e::SUITE_CUTOFF,
    e::KEY_CUTOFF,
    e::KEY_EXPIRED,
    e::IDENTITY_UNTRUSTED,
    e::IDENTITY_LOG,
    e::IDENTITY_PIN,
    e::IDENTITY_FORK,
    e::IDENTITY_POLICY,
    e::DEP_MISSING,
    e::DEP_NOT_VALID,
    e::GRANT_REVOKED,
    e::GRANT_EXPIRED,
    e::CONSENT_REVOKED,
    e::CONSENT_UNDECIDED,
    e::DIGEST_CUTOFF,
    e::TIME_STALE,
];

/// Every notice.
pub const NOTICES: &[Code] = &[
    n::KEY_RETIRED,
    n::SUITE_DEPRECATED,
    n::KIND_OPAQUE,
    n::NO_HUMAN_SIGNATURE,
    n::EVENT_SUPERSEDED,
    n::REVOCATION_IGNORED,
    n::ERASE_OTHER_PARTY,
    n::CONTAINER_ONLY,
    n::CONSENT_UNRESOLVED,
    n::LABEL_UNCHECKED,
    n::TIME_CLAIM,
    n::SEAL_DETACHED,
    n::IDEMPOTENCY_DUPLICATE,
    n::PREVIOUS_V1,
];

/// Every limitation.
pub const LIMITATIONS: &[Code] = &[
    l::OFFLINE_CONTEXT,
    l::IDENTITY_FRESHNESS,
    l::IDENTITY_CONFLICT,
    l::RETIRED_KEY,
    l::REVOCATION_IGNORED,
    l::CONTAINER_ONLY,
    l::TS_CLASSICAL,
    l::TS_NO_EVIDENCE,
    l::PREVIOUS_UNVERIFIED,
    l::LABELS_ARE_CLAIMS,
    l::LABEL_UNCHECKED,
    l::KIND_OPAQUE,
    l::SEAL_ONLY_BYTES,
];

/// True when `code` makes its subject `unverifiable`; every other error code
/// makes it `invalid`.
#[must_use]
pub fn is_unverifiable(code: Code) -> bool {
    UNVERIFIABLE_CODES.contains(&code)
}
