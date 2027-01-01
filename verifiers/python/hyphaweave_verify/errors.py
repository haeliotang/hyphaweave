# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""The two exceptions of the shared modules.

The codes of a report are those of :mod:`.v2.codes`. The modules outside ``v2`` raise
:class:`WeaveError` with a code of the closed set below; :mod:`.v2` maps it to a code of
its own registry or keeps it when both have it.
"""

from __future__ import annotations

ERROR_CODES: frozenset[str] = frozenset(
    {
        "E_CONTAINER_ZIP",
        "E_ENV_SIG_VALUE",
        "E_JSON_DUPLICATE_KEY",
        "E_JSON_INVALID",
        "E_JSON_LONE_SURROGATE",
        "E_JSON_NOT_CANONICAL",
        "E_JSON_NUMBER_NOT_INTEGER",
        "E_JSON_NUMBER_RANGE",
        "E_JSON_SIZE",
        "E_KEY_PUBLIC_KEY",
        "E_SIG_INVALID",
        "E_SIG_MIXED_ORDER_A",
        "E_SIG_NONCANONICAL_A",
        "E_SIG_NONCANONICAL_R",
        "E_SIG_SMALL_ORDER_A",
        "E_SIG_SMALL_ORDER_R",
        "E_SIG_S_OUT_OF_RANGE",
        "E_TS_CERT",
        "E_TS_CMS",
        "E_TS_SCHEMA",
    }
)


class UsageError(Exception):
    """A usage or I/O problem: exit code 2 and no report."""


class WeaveError(ValueError):
    """A check of a shared module failed. ``detail`` never appears in a report."""

    def __init__(self, code: str, detail: str | None = None) -> None:
        if code not in ERROR_CODES:
            raise KeyError(f"{code!r} is not a registered error code")
        super().__init__(detail or code)
        self.code = code
        self.detail = detail
