<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Not yet published: a key that nobody declared can act as a person in version 1

| | |
|---|---|
| Identifier | S-20 (advisory number: to be assigned at publication) |
| Status | draft; the rating and the rule follow decision 2026-12-29 #1, which the founder has not reviewed yet; **not published**; to be published with release 1.1.0, together with S-01 and S-19 |
| Affected | `weave-record/1` version 1.0, sections 5.1, 5.3 and 9.2 (material and class of rotated keys); both verifiers, every release up to 1.0.2 |
| Not affected | the draft `weave-record/2` |
| Kind | design of the format: both verifiers follow the specification |
| Severity | high (our rating; no CVSS score was calculated) |
| Found | 2026-12-28 by the second review round, made by AI agents, and run again by the author of the audit. No known use |
| Mitigation | release 1.1.0, whose default is version 1.1 of the specification text |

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

`tools/security_demos.py` builds the cases from the public test keys. With version 1.0 of the text, which is what
release 1.0.2 applies, both verifiers, and a supplied keyset:

| Container | Version 1.0 | Version 1.1 |
|---|---|---|
| Two keys that nobody declared and a rotation from the first to the second; the second signs, as `human`, the erasure of a record of another person | **`valid`, exit code 0** | `unverifiable`, `E_KEY_UNKNOWN` |
| A key declared as `agent` rotates to an undeclared key; that key signs the same erasure as `human` | **`valid`, exit code 0** | `unverifiable`, `E_KEY_UNKNOWN` |

The vectors are `key-lifecycle/s20-rotation-between-undeclared-keys-acts-as-human` and
`key-lifecycle/s20-agent-rotates-to-key-acting-as-human`, with their `-v1-1` twins.

## What to do

- Verify with release 1.1.0. Its default is version 1.1.
- Publish a `weave.key.declared` record for every key that signs, the new key of a rotation included. Without it,
  records signed with a rotated key are `unverifiable` under version 1.1, also honest ones.
- With a release up to 1.0.2, or with `--spec-version 1.0`: treat `N_KEY_TOFU` in a report made with a keyset as a
  reason not to rely on `actor.type`, and look at every rotation record yourself.

## What version 1.1 changes

The material that a rotation record lists verifies one signature only: that of the new key on this rotation
record. For every other signature a key without a declaration is an undeclared key (`E_KEY_UNKNOWN`).

## Limits of this advisory

The finding, its confirmation and the change were made by AI agents. Nobody outside the project has examined it.

## Contact

support@inceptless.com
