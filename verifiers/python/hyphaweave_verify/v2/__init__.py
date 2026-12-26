# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Verifier for the draft format ``weave-record/2`` (``spec/weave-record-2.md``).

Selected by the operator with ``--policy``; version 1 behaviour is unchanged.

* :mod:`.codes` -- the closed registry of codes;
* :mod:`.encoding` -- digests, identifiers and time arithmetic;
* :mod:`.suites` -- the only module that names a signature algorithm library;
* :mod:`.policy` -- the local policy, the only source of trust;
* :mod:`.records` -- record steps R1-R4;
* :mod:`.receipts`, :mod:`.evidence` -- timestamp receipts and evidence bounds;
* :mod:`.container` -- reading a container and its gate G1-G8;
* :mod:`.identity` -- identity logs;
* :mod:`.engine` -- signatures, dependencies and record verdicts;
* :mod:`.cli` -- inputs, report and exit codes.
"""

from __future__ import annotations

from typing import Sequence


def selected(arguments: Sequence[str]) -> bool:
    """Whether ``--policy`` is given as an option (§1.2)."""
    for argument in arguments:
        if argument == "--":
            return False
        if argument == "--policy" or argument.startswith("--policy="):
            return True
    return False
