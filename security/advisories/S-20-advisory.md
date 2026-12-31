<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# A key that nobody declared can act as a person in version 1

| | |
|---|---|
| Identifier | S-20 ([GHSA-4ww9-9rwf-6jww](https://github.com/haeliotang/hyphaweave/security/advisories/GHSA-4ww9-9rwf-6jww)) |
| Status | published on RELEASE-DATE with release 2.0.0, together with the other two of S-01, S-19 and S-20 |
| Affected | `weave-record/1` version 1.0, sections 5.1, 5.3 and 9.2 (material and class of rotated keys); both verifiers, releases 1.0.0 to 1.0.2 |
| Not affected | `weave-record/2` |
| Kind | design of the format: both verifiers follow the specification |
| Severity | high (our rating; no CVSS score was calculated) |
| Found | 2026-12-28 by the second review round, made by AI agents, and run again by the author of the audit. No known use |
| Mitigation | stop using `weave-record/1` and its verifiers. The format is retired; its successor `weave-record/2` comes with release 2.0.0 |

## Summary

A `weave.key.rotated` record carries the public key of the new key and is signed by the old and the new key. It
states no class for the new key (human, agent and so on). Version 1.0 takes the material from it and compares
`actor.type` with the class of a key only when the key has one. So a key that only a rotation record names can sign
any record as any class.

It gets worse with two unknown keys. A verifier that is given a keyset (`--keys`) refuses a declaration that a
new key signs for itself (`E_KEY_UNTRUSTED`). A rotation from one freshly made key to another freshly made key
passes the same keyset, and the second key then signs as `human`.

## What an attacker needs

Nothing but a container that the verifying party reads. No stolen key and no timestamp are needed. In the second
form below the attacker holds a declared agent key.

What the attacker gains: a record that claims a human actor is `valid` against the supplied keyset. The only sign is
the notice `N_KEY_TOFU`. What the attacker cannot do: sign with the key of a declared person, or change a record that
such a person signed. A reader who compares the key id of the actor with the ids that he or she knows is not deceived;
a reader who relies on the verdict and on `actor.type` is.

## Demonstration

`tools/security_demos.py` (in commit `9c5e2d8`) builds the cases from the public test keys. With version 1.0 of the text, which is what
release 1.0.2 applies, both verifiers, and a supplied keyset:

| Container | Version 1.0 | Version 1.1 |
|---|---|---|
| Two keys that nobody declared and a rotation from the first to the second; the second signs, as `human`, the erasure of a record of another person | **`valid`, exit code 0** | `unverifiable`, `E_KEY_UNKNOWN` |
| A key declared as `agent` rotates to an undeclared key; that key signs the same erasure as `human` | **`valid`, exit code 0** | `unverifiable`, `E_KEY_UNKNOWN` |

The vectors are `key-lifecycle/s20-rotation-between-undeclared-keys-acts-as-human` and
`key-lifecycle/s20-agent-rotates-to-key-acting-as-human` in `archive/v1/vectors/`. Version 1.1 was never released.

## What to do

- **Do not rely on a `valid` verdict about a version 1 file, and write no new ones.** There will be no fixed version 1 release.
- In an old report made with a keyset, take the notice `N_KEY_TOFU` as a reason not to rely on `actor.type`.

## Why there is no fix in version 1

A stricter text (version 1.1, never released) refused these cases. The price was that honest records signed with a rotated but undeclared key failed. The format had no users outside the project, so its owner
retired it on 2026-12-29 instead. Version 1.1 and its verifiers are in the history at commit `9c5e2d8`.

## How version 2 answers it

Trust starts only from the operator's policy file or from a grant of an identity that is trusted there, never from a record that
brings its own keys. The first event of an identity fixes its class, no later event can change it, and `actor.type` must equal it
(sections 5 and 6).

| Attack on version 2 | Test case in `vectors-v2/` | Verdict |
|---|---|---|
| an identity that nobody anchored signs | `identity/record-untrusted` | `unverifiable` |
| the anchor names a rotation instead of the first event | `identity/anchor-names-rotation` | `unverifiable` |
| a rotation changes the class to another one | `identity/class-changes` | `invalid` |
| a record claims another class than its signer has | `signature/class-mismatch` | `invalid` |
| an unanchored granter introduces an agent | `grant/grant-untrusted` | `unverifiable` |

The two verifiers agree on these cases. A review by AI looked for the same family of flaws in version 2 and found no way to have
a forged signature accepted once the owner has answered a compromise as the text asks. Until that answer reaches a verifier, a stolen key
works. This is not a proof and not an independent audit.

## Impact on the projects that use version 1

Two repositories in this project embed a version 1 verifier, both pinned to release 1.0.2:
Koinoweave (`kw-weave-intake`) derives a KW-001 capability from a human-signed root grant, and
Traceweave (`agent_os/weave_import`) imports and stores containers. An AI review built the
first S-20 container above from the public test keys and ran both, each in a throwaway copy with
no change to its code: Koinoweave at commit `d3cb1c6` and Traceweave at commit `1ca102d`. The
points below describe these commits; what Koinoweave changed afterwards follows them.

- **Koinoweave does not mint a capability from an S-20 grant.** The container is imported and
  stored (the verifier reports it `valid`), but `kw weave grant derive` refuses it (`KWW-3003`):
  the derivation requires the grant record to carry a valid signature by a declared human key —
  that is, not to carry `N_NO_HUMAN_SIGNATURE` — and a grant signed only by an undeclared key
  carries that notice. The forged grant is stored as a record but authorises nothing.
- **Traceweave accepts and stores the container** (`valid`, with `N_KEY_TOFU` and
  `N_NO_HUMAN_SIGNATURE`). It projects nothing into its own state and grants no capability, so
  the only consequence is the one named above: a reader who relies on the verdict and
  `actor.type` rather than on the key id is misled, exactly as at the verifier.
- **A forged erasure can block a legitimate capability (denial, not escalation).** The same
  undeclared key can instead sign a valid `weave.erasure` of the granter's own human declaration
  (the first form above: two undeclared keys, a rotation supplying the key's material). Koinoweave accepts that
  container, and derivation of a legitimate grant by that granter is then refused (`KWW-3018`:
  the granter declaration is erased). So an attacker with no declared key can stop a legitimate
  grant from becoming a capability. This was run against Koinoweave; Traceweave has no derivation
  to block.

**Koinoweave has since changed its import** (commit `a3f24ec`, its ADR 0013, still marked as proposed).
It accepts a container only if every key that signed a record or the manifest is declared, or is
linked by rotations to a declared key and acts in the class of that key. Otherwise it refuses the
container (`KWW-2017`) and stores nothing. So neither the forged grant nor the forged erasure above
is imported any more. The tests of that commit, which include the forged erasure, passed in a
separate copy. Three things stay open there:

- On 2026-12-31 the change was on a development branch of Koinoweave and not on its `main`.
- A container that an earlier build accepted is not checked again.
- A sender with a declared key can still stop a grant of somebody else in this way.

This was run with the public test keys; it is not an independent audit.

## Limits of this advisory

The finding, its confirmation and the change were made by AI agents. Nobody outside the project has examined it.

## Contact

support@inceptless.com
