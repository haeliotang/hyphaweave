<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Plan for S-01 and S-19 in version 1

Findings: [S-01](S-01-advisory-DRAFT.md), [S-19](S-19-advisory-DRAFT.md), [the audit](../CRYPTO-AUDIT.md).

## Decided (founder, 2026-12-28)

- No project has a key with a `key-compromise` revocation, so nobody is exposed today.
- Both findings are rated high and are published together, with release 1.0.3. Until then the branch
  `pqc/weave-record-2` is not pushed. Pushing, tagging and releasing each need the founder's word.
- The specification of version 1.0 does not change. Release 1.0.3 carries two options that are stricter than
  it and off by default, and a report names the options used.
- `weave-record/2` stays a draft: not adopted, not frozen.
- No outside cryptographer for now. The findings were confirmed, and the draft of version 2 reviewed, by AI
  agents; every document says so.

## Why not another way

`weave-record/1` version 1.0 is frozen. The frozen vector `key-lifecycle/compromise-rescued-by-timestamp` expects
`valid`, and other frozen vectors fix the order of mutual revocations, so no default verdict can change. A
version 1.1 of the specification would spend the freeze on rules that version 2 already replaces. A receipt
cannot be made to cover signatures without a new format.

## Done in the work tree

| | State |
|---|---|
| `--no-compromise-rescue` (S-01), both verifiers | done, tested |
| `--strict-revocations` (S-19), both verifiers | done, tested |
| Report member `strict_options` | done |
| `tools/security_demos.py`: every attack accepted by default and refused with its option, both verifiers, in CI | done |
| Guidance in the READMEs | done |
| Python: exact milliseconds; no stop on the year 0000 | done (found by the review) |

## Still to do

1. Release 1.0.3: version numbers and changelog section are prepared on the branch (2026-12-28). The tag
   needs the founder's word.
2. A private security advisory for the repository on GitHub with the two texts, then publication and the push
   of the branch on the same day. Needs the founder's word.
3. Tell the projects that write version 1 records to verify with both options, and to keep a receipt over the
   whole container file.
4. Record `--previous` (advisory S-01) as an open point of version 1: neither option covers it.

## Limits of the options

- They are off by default: a verifier run without them accepts both attacks.
- `--no-compromise-rescue` alone can be evaded through S-19; use both.
- With `--strict-revocations` a stolen key that may revoke can still make honest records fail.
- Neither covers the signature on a `--previous` manifest.
