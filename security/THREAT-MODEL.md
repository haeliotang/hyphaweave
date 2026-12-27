<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Threat model

Scope: this repository, that is the format, the two offline verifiers, the vectors and the CI. The detailed
attack table for version 2 is specification §13.2; it is not repeated here.

## Assets

| Asset | Harm if it fails |
|---|---|
| authenticity of records and manifests | someone else's words are accepted as an identity's own |
| continuity of an identity over key and algorithm changes | an owner loses the identity, or a thief takes it |
| time evidence | a later forgery passes as an old, genuine signature |
| the same verdict from both verifiers | an input is accepted by one party and refused by another |
| the verifiers and vectors as shipped | every verdict |

Confidentiality is not an asset of this format: nothing is encrypted. (One hiding property exists: the random salt of
an erased personal record keeps its digest from confirming a guess of the content.) "Harvest now, decrypt later" therefore
does not apply. The matching long-term threat is **"harvest now, forge later"**: public keys are published in
the records, so a future quantum computer can sign for them.

## Adversaries

| Adversary | Can | Cannot (assumption) |
|---|---|---|
| Author of hostile input | choose every byte of target and `--context`, all claimed times, damaged copies, zip tricks | change the operator's policy file |
| Key thief | use stolen record, manifest or control keys | use the recovery key, unless that is stolen too |
| Quantum adversary | break Ed25519, RSA and ECDSA | break ML-DSA-65, SLH-DSA or SHA-2 |
| Cryptanalyst of lattices | break ML-DSA | break Ed25519 at the same time without a quantum computer; break SHA-2 |
| Withholder | leave out recoveries, revocations, newer logs | hide identity events up to a head that the operator has pinned. Withheld grant or consent revocations, and events after the pin, stay invisible |
| Supply-chain attacker | publish a malicious package version or move an action tag | match the pinned hashes and commits in CI. The documented local install checks no hashes, and CI uses the current stable Rust toolchain |

## Trust boundaries

1. **Policy file and how it was obtained.** The root of all trust in version 2.
2. **Input files.** Fully untrusted. Version 2: size and JSON weight are limited before parsing, work before signature
   checks. Version 1 has size limits only, and its Rust verifier reads a zip completely before any limit applies.
3. **Timestamp authorities.** External, trusted for time only, by certificate fingerprint. Mostly classical.
4. **Libraries.** `cryptography` (with its own OpenSSL), pycryptodome, RustCrypto crates, `curve25519-dalek`.
   Trusted to be correct; checked with public known-answer tests, not audited here.
5. **GitHub, PyPI, crates.io.** Distribution of code and tools; restricted by hashes, lock files and commit pins.

## Outside the model

Truth of a record's content, identity of a person, legal effect, side channels of a signer, a compromised
operator machine, a dishonest but trusted timestamp authority before its cutoff, completeness of what is shown.
