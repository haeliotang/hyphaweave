<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Plan for S-01, S-19 and S-20 in version 1

Findings: [S-01](S-01-advisory-DRAFT.md), [S-19](S-19-advisory-DRAFT.md), [S-20](S-20-advisory-DRAFT.md),
[the audit](../CRYPTO-AUDIT.md). This replaces the plan of 2026-12-28, which kept version 1.0 as the only text and
closed S-01 and S-19 with options of a release 1.0.3. That release was never made.

## Decided

| Decision | By |
|---|---|
| The findings are published together with the release that closes them; until then the branch `pqc/weave-record-2` is not pushed. Pushing, tagging and releasing each need the founder's word | founder, 2026-12-28 |
| No project has a key with a `key-compromise` revocation, so nobody is exposed to S-01 and S-19 today | founder's statement, 2026-12-28 |
| **Version 1.1 of the `weave-record/1` text**: the strict rules are the default, version 1.0 stays defined and can be chosen with `--spec-version 1.0`; the frozen set does not change; released as verifier 1.1.0 | founder, 2026-12-28 (#17) |
| Rotation material does not make a signer (S-20); the zip rules of the version 2 draft hold in version 1.1 | proposed under the founder's general approval, 2026-12-29 (#1, #2); **to be reviewed by the founder** |
| `weave-record/2` stays a draft; no outside cryptographer for now; every document says that the reviews were made by AI | founder, 2026-12-28 |

## Why the default changed

An option that is off by default protects only those who know the finding. The format identifier and every octet of a
record stay the same, so a 1.1 verifier reads all existing files. The price is that some verdicts change, listed in the
changelog. The promise that a verdict can be reproduced is kept by `--spec-version 1.0` and by the unchanged frozen set.

## Done on the branch

| | State |
|---|---|
| Version 1.1 rules in both verifiers: §5.3, §9.4, §9.5, §11.5, §11.9 | done, with a vector pair for every attack |
| The `--previous` variant of S-01 | closed under 1.1 (§11.5) |
| `tools/security_demos.py`: 8 attacks accepted under 1.0 and refused under 1.1, both verifiers, in CI | done |
| Drafts for the advisory on GitHub and for the projects that write version 1 records | [`OUTREACH-DRAFTS.md`](OUTREACH-DRAFTS.md), not sent |

## Still to do, each needs the founder's word

1. Review decisions 2026-12-29 #1 and #2.
2. Open a private security advisory on GitHub with the three texts.
3. Tell the projects that write version 1 records, before publication.
4. On one day: push the branch, merge, tag 1.1.0, publish the advisories.

## What stays open in version 1

- A receipt still does not cover signatures; version 1.1 stops counting it for them. Honest signatures made before
  a compromise fail too.
- Whoever holds a key that may revoke, a stolen one included, can revoke other keys and make honest records fail.
- A verifier run with `--spec-version 1.0`, or any release up to 1.0.2, accepts all the attacks.
