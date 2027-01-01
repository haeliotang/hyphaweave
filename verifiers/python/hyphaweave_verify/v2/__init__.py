# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Verifier for the format ``weave-record/2`` (``spec/weave-record-2.md``).

The only format of this verifier. ``weave-record/1`` is retired (archive/v1/).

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
