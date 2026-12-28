<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Not yet published: a stolen key can disable its own revocation in version 1

| | |
|---|---|
| Identifier | S-19 (advisory number: to be assigned at publication) |
| Status | text and rating decided by the founder on 2026-12-28; **not published**; to be published with release 1.1.0, together with S-01 and S-20 |
| Affected | `weave-record/1` version 1.0, section 9.5 (order of revocations); both verifiers, every release up to 1.0.2 |
| Not affected | the draft `weave-record/2` |
| Kind | design of the format: both verifiers follow the specification |
| Severity | high (our rating; no CVSS score was calculated). Graver than S-01: it needs no preparation and no timestamp |
| Found | 2026-12-27 by reading, demonstrated 2026-12-28, in an internal audit made by AI agents. No known use; when this was written, no project had a key with a `key-compromise` revocation |
| Mitigation | release 1.1.0, whose default is version 1.1 of the specification text |

## Summary

Version 1 decides revocations one after another in the order of the time each record claims (`recorded_at`, then
digest, section 9.5). A revocation signed by a key that an earlier one revoked has no effect. The time is a claim
of the signer. A person who holds a stolen key can therefore write a revocation that is ordered before the
owner's, and the owner's revocation loses its effect. Records signed with the stolen key are then `valid`.

Two ways were shown:

- **Revoke the revoker.** The stolen key is declared `human` or `organization` in the verification context. The
  attacker revokes a key that signed the owner's revocation, with any reason, and claims an earlier time, or the
  same time and a record whose digest is smaller. One such signer is enough, also when the owner's revocation
  has several signatures. A stolen `device` key cannot do this.
- **Retire the stolen key first.** The owner's revocation is co-signed by the stolen key itself. The attacker
  retires that key at an earlier claimed time; the owner's revocation is then invalid, and records that claim a
  time before the retirement are `valid`. This works for a key of any class.

## What an attacker needs

1. A stolen key as described above.
2. The attacker's revocation reaches the verification, in the container or in the keyset.

No timestamp is involved, and a receipt does not help: the order uses claimed times only. A revocation that the
attacker disabled is not shown in the report of a container when it sits in the keyset.

One arrangement resists: when the keyset declaration of the stolen key has a `valid_from`, and the owner's
revocation claims a time before it, the attacker cannot claim an earlier time with that key. This was found by the
second reviewer; it is not a general remedy.

## Demonstration

`tools/security_demos.py` builds the cases from the public test keys. With release 1.0.2 of both verifiers, the
keyset holding a `key-compromise` revocation of `human-2` signed by `org-1`, effective 2026-11-04, and the
container signed with `human-2`:

| Container holds a record signed with `human-2` and | Verdict |
|---|---|
| nothing else | `invalid`, `E_KEY_COMPROMISED` |
| a revocation of `org-1` signed with `human-2`, claiming 2026-11-02 | **`valid`, exit code 0** |
| the same revocation, claiming 2026-11-05 | `invalid`, `E_KEY_COMPROMISED` |

With the owner's revocation signed by `org-1` and by `human-2`: a container with a record that claims 2026-11-01
and a retirement of `human-2` signed with `human-2`, claiming 2026-11-02, is **`valid`, exit code 0**.

## What to do

- Verify with release 1.1.0. Who must keep version 1.0 (`--spec-version 1.0`) should add
  `--strict-revocations`.
- Under version 1.0 without that option, do not rely on verdicts for records of a key that someone has tried to revoke: look at
  every `weave.key.revoked` record of the context yourself, the keyset's included.

## What version 1.1 changes

Under version 1.1 every key revocation is judged with no other revocation in force, and all that pass
their own checks take effect. The time a revocation claims then decides nothing, and no revocation disables
another: in the cases above the owner's revocation and the attacker's both count, and the records of the stolen
key are `E_KEY_COMPROMISED`. The price: whoever holds a key that may revoke, a stolen one included, can revoke
other keys and make honest records fail; that was possible before with a backdated revocation. More signatures
fail than under version 1.0. With `--spec-version 1.0` the option `--strict-revocations` applies this rule
alone, and the report names it in the member `strict_options`.

The draft `weave-record/2` has no claimed times in its identity log. A review found one place where it still
depends on a claim, the time in a grant revocation; draft 0.2 gives the granter an answer (its Appendix B, point 11).

## Limits of this advisory

The audit, the change and two reviews of an earlier form of this text were made by AI agents; the second reviewer was asked to refute
the finding and confirmed it with inputs of its own. Nobody outside the project has examined it.

## Contact

support@inceptless.com
