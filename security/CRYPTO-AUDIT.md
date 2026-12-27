<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Cryptographic audit

Date: 2026-12-26, commit `27eef8b`. Method: four reviewers read one area each, a second reader tried to refute
every finding. This was an internal review by AI agents, **not an independent security audit**. Findings come from
reading unless the text says that something was run. Status is as of 2026-12-27.

Machine-readable inventory: [`crypto-inventory.json`](crypto-inventory.json) (CycloneDX 1.6, generated and checked by
`tools/crypto_inventory.py`).

## The finding that affects version 1 today

**S-01, critical: a version 1 timestamp does not cover signatures.** The receipt covers the manifest digest. The
manifest names records by digests that leave out `sigs`, and the manifest signature is not covered either. Section
9.4 lets a trusted receipt from before a compromise rescue a signature by the compromised key. An attacker who
prepares content and has it timestamped *before* stealing a key can sign it *afterwards*, and the old receipt then
counts as evidence for the new signature.

**Demonstrated on 2026-12-27** with public test keys: in the vector
`key-lifecycle/compromise-rescued-by-timestamp` the signature of the compromised key was replaced by a different
one, made now with another nonce; manifest and receipt stayed as they were. Both version 1 verifiers report
`valid`, exit 0. Limits: for a record in a container the attacker must have had the exact content, naming the victim's key,
timestamped by a trusted authority before the compromise, and the revocation must not itself be needed inside the container. The
second reader therefore considered "high" for version 1 taken alone. Three version 2 cases test the same class
of attack (`evidence/s-01-*` and `evidence/carried-other-signature`); none is accepted.

The receipt of a container also rescues signatures of **keyset** records (§9.4, outcome 1), which it does not
cover at all, so there not even the content has to be known in advance. **Demonstrated on 2026-12-28:** in
`key-lifecycle/receipt-rescues-keyset-owner-cosignature` a key declaration made and signed after the compromise
with the compromised owner key replaced the one in the keyset; both verifiers report `valid`, and `unverifiable`
without the owner's signature or without trust in the receipt. The attacker must get the record into the keyset
that the operator uses.

Version 1 is frozen and was not changed. Until a decision is made, a version 1 receipt should be read as "this
content existed", never as "this signature existed". `SECURITY.md` asks for private coordination of such reports,
and this repository is public: **publishing this branch publishes this finding.**

## Findings

Selected; the grouped rows show the highest severity among them. **"Solved in version 2" means: solved in the draft and
still open in version 1**, on which all real data rests.

| Id | Severity | Finding | Status |
|---|---|---|---|
| S-01 | critical | timestamps do not cover signatures | open in version 1; solved in version 2 (§9.2) |
| S-02, P-01, R-4 | critical | all authentication rests on Ed25519, RSA and ECDSA | open in version 1; solved in version 2 for records and manifests |
| S-03, P-03, R-5 | critical | unknown algorithms are ignored, so an added post-quantum signature could be stripped | solved in version 2 (closed registry, signers in signed content) |
| S-04 | high | replacing signatures inside a container is not visible | solved in version 2 for record signatures (file digests); a replaced manifest signature shows only with a receipt |
| S-05 | high | no recovery from the failure of an algorithm | solved in version 2 for the composite suite, with the limits of §13.4 (needs the recovery key; not for SLH-DSA; no new identities) |
| S-06, S-07 | high | rotation only by the old key; one broken root can admit others | solved in version 2 (recovery key; trust only from local anchors, or from a grant for the records under it) |
| S-09, P-02, R-7 | high | 2,048-byte limit excludes ML-DSA and SLH-DSA signatures | solved in version 2 |
| S-10 | high | an identity is a key | solved in version 2 (§5) |
| S-11, S-12, P-06, R-10 | high | timestamps are quantum-vulnerable, renewal incomplete | partly: ML-DSA-65 receipts and renewal rules exist, authorities are external |
| S-13 | high | a self-made rotation can supply key material | solved in version 2 |
| R-6 | high | no version dispatch | solved for the choice of version; the version 1 command still calls a version 2 file malformed, not unsupported |
| S-08, P-05, R-9 | medium | 128-bit key identifiers | solved in version 2 |
| S-14 | medium | manifest signer not bound to the publisher | solved in version 2 (§8.3); the actor of an unsigned record is still only a claim, reported as `authentication: container` |
| S-15, S-17 | medium | delegation, signature set | solved in version 2 (§7.3, §4.3) |
| S-18 | medium | mixing versions | solved in version 2 (§1.2, §4.5, §10) |
| S-19 | high | revocations are ordered by their *claimed* time (v1 §9.5): the thief of a key can backdate a revocation of a key that signed the owner's revocation (stolen key of class `human` or `organization`), or a retirement of the stolen key itself (any class, if that key co-signed the owner's revocation), and so disable that revocation. **Demonstrated on 2026-12-28** in both verifiers: with the owner's `key-compromise` revocation in the keyset, a container of the thief with a backdated revocation and a new record is `valid`, exit 0; without the backdated revocation, or with one that claims a later time, it is `invalid` (`E_KEY_COMPROMISED`). No timestamp is involved. See [`advisories/`](advisories/) | solved in version 2 (no claimed times); open in version 1 |
| R-2 | medium | Python accepts more ECDSA curves in receipts than Rust | open in version 1; version 2 names the curves |
| R-1 | medium | RSA exponents that the specification allows are refused, at different limits, by the two libraries | open in version 1; version 2 sets a common limit |
| R-3 | low | unused bits of an EC public key are not checked | **changed by the dependency upgrade:** `cryptography` 46.0.5 accepted such a key, 51.0.1 refuses it (run on the key loader). So the Python verifier now refuses a version 1 receipt with it and the Rust verifier does not. Version 2 requires 0 |
| P-08 | medium | `cryptography` 46.0.5 has published advisories | fixed: 51.0.1 |
| P-09 to P-13 | medium, low | no Python advisory scan, movable action tags, no package hashes, no `--locked`, no secret scan | changed in CI, not yet run on GitHub; the documented local install is unchanged |
| P-15 | medium | reproducible ML-DSA vectors | solved: deterministic signing in the test tools only |
| R-12, P-16, R-13 | medium, low | signature caches and archives grow with input | version 2 has weight and work limits; an archive within its size limit is still read into memory by the Rust verifier. Open in version 1: unbounded zip read |
| R-14 | low | the shipped Rust command contains the disclosed check-skip hook | unchanged in version 1; not available with `--policy` |
| W-01 to W-04 | high for migration | the writer library knows only version 1 and Ed25519, no rotation, key file too small | open, another repository |
| W-05, W-06 | low | key derivation memory is not fully wiped | open, another repository |

## Disagreements of the two version 1 verifiers found while attacking version 2

| Input | Python | Rust | Confirmed by |
|---|---|---|---|
| zip with a damaged extra field | accepted | refused | run on a version 1 container |
| zip entry with flag bit 0x40 | accepted | refused | run |
| ZIP64 entry with 8-byte data descriptor | refused | accepted | run |
| bytes after the central directory | accepted | refused | reading shared code only |
| deflate distance before the start of output | refused | accepted | reading shared code only |
| certificate lookup in a receipt with a malformed certificate | other code | other code | reading shared code only |
| EC public key with unused bits in a receipt | refused (since this branch) | accepted | key loader run; Rust by reading |
| RSA exponent between 2^33 and 2^64 | accepted | refused | reading |
| `record X --help` | exit 0 | exit 2 | run |

Version 2 settles each of them in its text. Version 1 was left alone, because changing a frozen verdict needs a
decision of its own.
