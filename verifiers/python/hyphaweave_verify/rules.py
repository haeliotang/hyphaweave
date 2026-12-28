# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0
"""Which version of the ``weave-record/1`` specification text is applied.

The format identifier is the same for both. Version 1.1 (the default) differs
from version 1.0 in three rules, all about a key that was compromised:

* §9.4: no timestamp receipt rescues a signature by a key with a valid
  ``key-compromise`` revocation. A receipt covers the content of a container,
  not its signatures, so it never showed when a signature was made.
* §9.5: every ``weave.key.revoked`` record is judged in the key state that
  holds no revocation, and every one that is valid there takes effect. The time
  a revocation claims orders nothing, and no revocation disables another.
* §11.5: a ``key-compromise`` revocation of a key that signed the manifest of a
  supplied previous container always breaks the link.

Version 1.0 stays available (``--spec-version 1.0``); a verifier never stops
verifying an older version (§0.3).
"""

from __future__ import annotations

import contextvars

SPEC_VERSION_1_0 = "1.0"
SPEC_VERSION_1_1 = "1.1"
SPEC_VERSIONS = (SPEC_VERSION_1_0, SPEC_VERSION_1_1)
DEFAULT_SPEC_VERSION = SPEC_VERSION_1_1

#: The version in force for the current verification.
SPEC_VERSION: contextvars.ContextVar[str] = contextvars.ContextVar(
    "spec_version", default=DEFAULT_SPEC_VERSION
)


def version_1_0() -> bool:
    """True when the rules of version 1.0 are in force."""
    return SPEC_VERSION.get() == SPEC_VERSION_1_0
