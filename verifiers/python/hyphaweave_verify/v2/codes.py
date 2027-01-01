# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""The closed code registry of ``weave-record/2`` (``spec/error-codes-2.md``).

It is separate from :mod:`hyphaweave_verify.errors`, the registry of version 1:
several names occur in both with different meanings.
"""

from __future__ import annotations

INVALID = "invalid"
UNVERIFIABLE = "unverifiable"
VALID = "valid"
ERASED = "erased"

_INVALID_CODES = (
    "E_JSON_SIZE",
    "E_JSON_INVALID",
    "E_JSON_DUPLICATE_KEY",
    "E_JSON_NUMBER_NOT_INTEGER",
    "E_JSON_NUMBER_RANGE",
    "E_JSON_LONE_SURROGATE",
    "E_JSON_NOT_CANONICAL",
    "E_ENV_FORMAT",
    "E_ENV_MISSING_FIELD",
    "E_ENV_UNKNOWN_FIELD",
    "E_ENV_KIND_SYNTAX",
    "E_ENV_ORIGIN",
    "E_ENV_ID",
    "E_ENV_STAGE",
    "E_ENV_ACTOR",
    "E_ENV_TIME",
    "E_ENV_REFS",
    "E_ENV_LABELS",
    "E_ENV_SALT",
    "E_ENV_BODY",
    "E_ENV_SIGNERS",
    "E_ENV_SIGS",
    "E_SUITE_UNKNOWN",
    "E_SIG_REQUIRED",
    "E_SIG_MISMATCH",
    "E_SIG_VALUE",
    "E_KEY_ID",
    "E_SIGNER_KEY",
    "E_SIG_MLDSA",
    "E_SIG_ED25519",
    "E_SIG_SLHDSA",
    "E_IDENTITY_EVENT",
    "E_IDENTITY_SUCCESSION",
    "E_IDENTITY_AUTH",
    "E_IDENTITY_SUPERSEDED",
    "E_KIND_UNREGISTERED",
    "E_KIND_BODY_SCHEMA",
    "E_ACTOR_CLASS",
    "E_DEP_MISMATCH",
    "E_GRANT_ISSUER",
    "E_GRANT_GRANTEE",
    "E_GRANT_SCOPE",
    "E_GRANT_EXCEEDS",
    "E_GRANT_PRINCIPAL",
    "E_GRANT_REVOKER",
    "E_CONSENT_ACTOR",
    "E_CONSENT_REVOKER",
    "E_CONSENT_VALIDITY",
    "E_LABEL_DOWNGRADE",
    "E_ERASE_BASIS",
    "E_ERASE_MISMATCH",
    "E_SEAL_MISMATCH",
    "E_WORK_LIMIT",
    "E_CONTAINER_ZIP",
    "E_CONTAINER_SIZE",
    "E_CONTAINER_ENTRY",
    "E_MANIFEST_MISSING",
    "E_MANIFEST_FORMAT",
    "E_MANIFEST_SCHEMA",
    "E_MANIFEST_SIGNER",
    "E_ATTESTATION_MISSING",
    "E_ATTESTATION_SCHEMA",
    "E_MANIFEST_DIGEST",
    "E_RECORD_MISSING",
    "E_RECORD_FILE",
    "E_RECORD_EXTRA",
    "E_RECORD_ENTRY",
    "E_BLOB",
    "E_PREVIOUS_UNEXPECTED",
    "E_PREVIOUS_MISSING",
    "E_PREVIOUS_LINK",
    "E_LABEL_LOCAL_ONLY",
    "E_ERASE_PLACEHOLDER",
    "E_ERASE_CONTRADICTION",
    "E_EVIDENCE_SET",
    "E_TS_FILE",
    "E_TS_SCHEMA",
    "E_TS_IMPRINT",
    "E_TS_ALGORITHM",
    "E_TS_CMS",
    "E_TS_CERT",
)

_UNVERIFIABLE_CODES = (
    "E_KEY_UNKNOWN",
    "E_SIG_ABSENT",
    "E_SUITE_PROHIBITED",
    "E_SUITE_CUTOFF",
    "E_KEY_CUTOFF",
    "E_KEY_EXPIRED",
    "E_IDENTITY_UNTRUSTED",
    "E_IDENTITY_LOG",
    "E_IDENTITY_PIN",
    "E_IDENTITY_FORK",
    "E_IDENTITY_POLICY",
    "E_DEP_MISSING",
    "E_DEP_NOT_VALID",
    "E_GRANT_REVOKED",
    "E_GRANT_EXPIRED",
    "E_CONSENT_REVOKED",
    "E_CONSENT_UNDECIDED",
    "E_DIGEST_CUTOFF",
    "E_TIME_STALE",
)

#: Every error code with its one verdict.
ERROR_CODES: dict[str, str] = {
    **{code: INVALID for code in _INVALID_CODES},
    **{code: UNVERIFIABLE for code in _UNVERIFIABLE_CODES},
}

NOTICES = frozenset(
    {
        "N_KEY_RETIRED",
        "N_SUITE_DEPRECATED",
        "N_KIND_OPAQUE",
        "N_NO_HUMAN_SIGNATURE",
        "N_EVENT_SUPERSEDED",
        "N_REVOCATION_IGNORED",
        "N_ERASE_OTHER_PARTY",
        "N_CONTAINER_ONLY",
        "N_CONSENT_UNRESOLVED",
        "N_LABEL_UNCHECKED",
        "N_TIME_CLAIM",
        "N_SEAL_DETACHED",
        "N_IDEMPOTENCY_DUPLICATE",
        "N_PREVIOUS_V1",
    }
)

LIMITATIONS = frozenset(
    {
        "L_OFFLINE_CONTEXT",
        "L_IDENTITY_FRESHNESS",
        "L_IDENTITY_CONFLICT",
        "L_RETIRED_KEY",
        "L_REVOCATION_IGNORED",
        "L_CONTAINER_ONLY",
        "L_TS_CLASSICAL",
        "L_TS_NO_EVIDENCE",
        "L_PREVIOUS_UNVERIFIED",
        "L_LABELS_ARE_CLAIMS",
        "L_LABEL_UNCHECKED",
        "L_KIND_OPAQUE",
        "L_SEAL_ONLY_BYTES",
    }
)


class V2Error(Exception):
    """A check failed; ``code`` is a code of this registry."""

    def __init__(self, code: str, detail: str = "") -> None:
        if code not in ERROR_CODES:
            raise KeyError("%r is not a registered code" % (code,))
        super().__init__(detail or code)
        self.code = code


def is_invalid(code: str) -> bool:
    return ERROR_CODES[code] == INVALID


def verdict_of(code: str | None) -> str:
    return VALID if code is None else ERROR_CODES[code]


def choose(codes) -> str | None:
    """The signature rule of §11.4 over the outcomes of several entries.

    The first invalid outcome in array order wins; without one, the first
    unverifiable outcome; ``None`` when every entry passed.
    """
    unverifiable = None
    for code in codes:
        if code is None:
            continue
        if is_invalid(code):
            return code
        if unverifiable is None:
            unverifiable = code
    return unverifiable
