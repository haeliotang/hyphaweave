<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Plan for S-01, S-19 and S-20

Findings: [S-01](S-01-advisory-DRAFT.md), [S-19](S-19-advisory-DRAFT.md), [S-20](S-20-advisory-DRAFT.md), [the audit](../CRYPTO-AUDIT.md).

## Decided by the founder

| Decision | Date |
|---|---|
| Version 2 becomes the only format and version 1 is retired. The three findings are closed by the design of version 2 and not by a repaired version 1. This replaces the plan to release 1.1.0, and before that 1.0.3; neither was released | 2026-12-29 (#4) |
| The findings are published together with the release; until then the branch `pqc/weave-record-2` is not pushed. Pushing, merging, tagging, releasing and publishing each need the founder's word | 2026-12-28 |
| No outside cryptographer for now; every document says that the reviews were made by AI | 2026-12-28 |

Statements of the founder on which this rests: no project has a key with a `key-compromise` revocation, and nobody outside uses the format
yet.

## Still to do, each needs the founder's word

1. Open a private security advisory on GitHub with the three texts ([draft](OUTREACH-DRAFTS.md)).
2. Tell the projects that have version 1 records. They have to sign them again in version 2, which needs a writer first.
3. On one day: push the branch, merge, tag 2.0.0, publish the advisories, and mark the releases 1.0.0 to 1.0.2 as vulnerable. They stay
   downloadable from places outside our control.

## What stays

- Nothing repairs the copies of the released version 1 verifiers. They accept the attacks.
- Version 1 files that exist stay as weak as they are.
