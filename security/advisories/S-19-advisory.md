<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# A stolen key can disable its own revocation in version 1

| | |
|---|---|
| Identifier | S-19 ([GHSA-qvxm-rwvv-wm7v](https://github.com/haeliotang/hyphaweave/security/advisories/GHSA-qvxm-rwvv-wm7v)) |
| Status | published on RELEASE-DATE with release 2.0.0, together with the other two of S-01, S-19 and S-20 |
| Affected | `weave-record/1` version 1.0, section 9.5 (order of revocations); both verifiers, releases 1.0.0 to 1.0.2 |
| Not affected | `weave-record/2` |
| Kind | design of the format: both verifiers follow the specification |
| Severity | high (our rating; no CVSS score was calculated). Graver than S-01: it needs no preparation and no timestamp |
| Found | 2026-12-27 by reading, demonstrated 2026-12-28, in an internal audit made by AI agents. No known use; when this was written, no project had a key with a `key-compromise` revocation |
| Mitigation | stop using `weave-record/1` and its verifiers. The format is retired; its successor `weave-record/2` comes with release 2.0.0 |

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

`tools/security_demos.py` (in commit `9c5e2d8`) builds the cases from the public test keys. With release 1.0.2 of both verifiers, the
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

- **Do not rely on a `valid` verdict about a version 1 file, and write no new ones.** There will be no fixed version 1 release.
- If you must judge an old record of a key that someone has tried to revoke, look at every `weave.key.revoked` record of the context
  yourself, the keyset's included.

## Why there is no fix in version 1

A stricter text (version 1.1, never released) refused these cases. The price was that whoever holds a key that may revoke, a stolen one included, can revoke other keys and make honest records fail. The format had no users outside the project, so its owner
retired it on 2026-12-29 instead. Version 1.1 and its verifiers are in the history at commit `9c5e2d8`.

## How version 2 answers it

Only an identity itself limits its keys, in a log that is ordered by hashes and not by claimed times. Two events that compete
are a fork, which is never valid until the owner recovers with a separate key that is kept offline (sections 5.4 to 5.6).
For grants, the granter can end a stolen agent key and undo what it revoked (section 7.3).

| Attack on version 2 | Test case in `vectors-v2/` | Verdict |
|---|---|---|
| a stolen control key races the owner | `identity/fork` | `unverifiable` |
| the owner answers with a recovery | `identity/recovery-beats-rotation` | `valid` for the owner |
| a record on the thief's branch after the recovery | `identity/thief-record-after-recovery` | `invalid` |
| the stolen key signs the recovery | `identity/recovery-by-control-key` | `invalid` |
| a revocation by a thief of the granter's key, after the compromise is declared | `grant/revocation-by-compromised-key` | `valid` for the grant |
| a stolen agent key ends what the agent delegated | `evidence/agent-disowned` | `valid` for the delegated grant |

The two verifiers agree on these cases. A review by AI looked for the same family of flaws in version 2 and found no way to have
a forged signature accepted once the owner has answered a compromise as the text asks. Until that answer reaches a verifier, a stolen key
works. This is not a proof and not an independent audit.

## Impact on the projects that use version 1

The two repositories that embed a version 1 verifier — Koinoweave (`kw-weave-intake`) and
Traceweave (`agent_os/weave_import`), both pinned to release 1.0.2 — import only a container the
verifier reports `valid`. An AI review built the cases from the public test keys and, each in a
throwaway copy with no change to its code, ran Koinoweave on both variants above and Traceweave
on the first one ("revoke the revoker"). The commits were `d3cb1c6` (Koinoweave) and `1ca102d`
(Traceweave):

- **The trick does not derive a capability.** In both variants the disabling record leaves an
  invalid record in the same container — the owner's disabled revocation (`E_KEY_REVOKED`), or,
  in the base case where the stolen key signs the grant, that grant (`E_KEY_COMPROMISED`). An
  invalid record makes the whole container invalid, and both repositories import only a `valid`
  container, so the container is rejected and nothing is stored or derived. Koinoweave rejected
  both variants; Traceweave rejected the "revoke the revoker" container (its variant-2 case was
  not run).

A separate limitation of Koinoweave came out of the same run and is not S-19. At `d3cb1c6`, a
`key-compromise` revocation of a granter key stops a grant only when it rides in the same container
as the grant, and there it makes the whole container invalid, so the grant is never stored.
Delivered on its own the revocation imports successfully, but Koinoweave does not apply a key
revocation that lives in another container, so a grant that was already imported keeps deriving. The
supported way to stop a grant is to revoke that grant (a `weave.grant` revocation, which Koinoweave
honours across imports) or to remove the trust root from the keyset. This is a matter for
Koinoweave, not a flaw in the format.

**Koinoweave has since removed this limitation** (commit `69c4c02`, its ADR 0011; on its `main` since
2026-12-31). A `key-compromise` revocation of the granter key in any accepted import now stops the
derivation of every grant signed by that key (`KWW-3019`), and a key revocation that cannot be
verified any more stops it too. The tests of that change passed in a separate copy. A build from
before this change still behaves as described above.

This was run with the public test keys; S-01 was not exercised against these two repositories,
and this is not an independent audit.

## Limits of this advisory

The audit, the change and two reviews of an earlier form of this text were made by AI agents; the second reviewer was asked to refute
the finding and confirmed it with inputs of its own. Nobody outside the project has examined it.

## Contact

support@inceptless.com
