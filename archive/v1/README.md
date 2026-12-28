<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# `weave-record/1`: retired

**Do not write version 1 records, and do not rely on a `valid` verdict about one.** The project owner retired the format
on 2026-12-29. Its successor is [`weave-record/2`](../../spec/weave-record-2.md). The verifiers in this repository refuse
version 1 files (`E_ENV_FORMAT`, `E_MANIFEST_FORMAT`).

## Why

The design of version 1.0 has three weaknesses, all rated high by this project. Every released verifier (1.0.0 to 1.0.2) is
affected, because the verifiers followed the text.

| | Weakness | Advisory |
|---|---|---|
| S-01 | a timestamp covers the content and not the signatures, so content stamped in advance can be signed later with a stolen key | [S-01](../../security/advisories/S-01-advisory-DRAFT.md) |
| S-19 | revocations are ordered by the time they claim, so a stolen key can disable its own revocation | [S-19](../../security/advisories/S-19-advisory-DRAFT.md) |
| S-20 | a key that nobody declared can act as a person | [S-20](../../security/advisories/S-20-advisory-DRAFT.md) |

A stricter text, version 1.1, refused these attacks but also refused honest signatures, and it still rested on Ed25519 and
SHA-256 alone. It was never released. As the format had no users outside the project, the owner replaced it.

This ends a promise that version 1.0 made in section 0.3: that a verifier never abandons an old version.

## What is here

| Path | Content |
|---|---|
| `spec/` | the text of version 1.1 (it also defines 1.0), kinds, error codes, manual verification |
| `schemas/` | JSON Schemas |
| `vectors/` | all test cases; `vectors/frozen/v1.0/` is the frozen set, unchanged and checked by `tools/check_frozen.py` |
| `crash_corpus/` | inputs that once crashed a verifier |
| `docs/` | findings, open questions, description of the old tools |
| `verifiers/` | descriptions of the old verifiers and the last verification report that covers them |
| `inherited.json` | see below |

These files are a record. They are not updated, and links inside them point to where files were at commit `9c5e2d8`.

**Two parts are still in use.** Version 2 takes some rules over from the version 1 text (canonical JSON, strict Ed25519, zip
structure, RFC 3161 checks); [its section 1.3](../../spec/weave-record-2.md) lists them. `inherited.json` is a table of what the version 1
cases say about these rules. `tools/v2/gen_inherited.py` makes it from the archived expectations, and the tests of both verifiers run it.

## Reading an old container

The code is only in the history of this repository: tag `v1.0.2` is the last released verifier (version 1.0), commit
`9c5e2d8` the last one with version 1 code (version 1.1 by default). Run one of them on its own, away from the current verifiers.
Read its verdict with the advisories in mind.

To keep the content of a version 1 container, check it, sign its content again as version 2 records or seal its exact bytes in one
(`weave.seal`, section 10 of the version 2 text). A seal shows the state at the time of sealing; it does not repair a
signature that was forged before.
