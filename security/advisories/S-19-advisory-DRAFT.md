<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# DRAFT, not published: a stolen key can disable its own revocation in version 1

| | |
|---|---|
| Identifier | S-19 (advisory number: to be assigned) |
| Status | **draft for the founder; not reviewed, not published** |
| Affected | `weave-record/1` version 1.0, section 9.5 (order of revocations); both verifiers, every release up to 1.0.2 |
| Not affected | the draft `weave-record/2`. No kind of version 1 revocation was found that resists |
| Kind | design of the format: both verifiers follow the specification |
| Severity | our rating: high. No CVSS score was calculated. [to decide] |
| Found | 2026-12-27 by reading, demonstrated 2026-12-28, in an internal audit made by AI agents; no known use |

## Summary

Version 1 decides revocations one after another in the order of the time each record claims (`recorded_at`, then
digest). A revocation signed by a key that an earlier one revoked has no effect. The time is a claim of the signer.
A person who holds a stolen key can therefore write a revocation that claims an earlier time than the owner's,
and the owner's revocation loses its effect. Two ways were shown:

- with a stolen key of class `human` or `organization`: revoke a key that signed the owner's revocation. One such
  signer is enough, also when the revocation has several signatures;
- with a stolen key of any class: retire the stolen key itself at an earlier claimed time. The owner's revocation,
  if the stolen key is among its signers, is then invalid, and records that claim a time before the retirement
  are `valid`.

## What an attacker needs

1. A stolen key that the verification context knows.
2. The attacker's revocation reaches the verification, in the container or in the keyset.

No timestamp is involved, and a receipt does not help: the order uses claimed times only.

## Demonstration

With the public test keys, 2026-12-28, release 1.0.2. The keyset holds a `key-compromise` revocation of `human-2`
signed by `org-1`, effective 2026-11-04. A container signed with `human-2` holds a record signed with `human-2`.

| Container also holds | Python | Rust |
|---|---|---|
| nothing else | `invalid`, `E_KEY_COMPROMISED` | the same |
| a revocation of `org-1` signed with `human-2`, claiming 2026-11-02 | **`valid`, exit code 0** | the same |
| the same revocation, claiming 2026-11-05 | `invalid`, `E_KEY_COMPROMISED` | the same |

Second run: the owner's revocation is signed by `org-1` and by `human-2` itself. A container with a record that
claims 2026-11-01 and a retirement of `human-2`, signed with `human-2` and claiming 2026-11-02, is `valid`, exit
code 0, in both verifiers; so is one with a backdated revocation of `org-1` instead.

## What to do now

- After a compromise, do not rely on verdicts for records of the compromised key at all. Look at every
  `weave.key.revoked` record of the context, and treat one that is reported invalid as a warning, not as
  settled.
- No way to write a version 1 revocation that resists this was found.

## Fix

Version 1.0 is frozen and its verdicts do not change. [to decide.] The draft `weave-record/2` has no claimed
times in its identity log and is not affected.

## Limits of this advisory

The audit and its checks were made by AI agents; nobody outside the project has confirmed the finding or the
rating.

## Contact

support@inceptless.com
