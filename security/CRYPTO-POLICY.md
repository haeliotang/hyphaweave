<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Cryptographic policy

Two different policies exist. They must not be confused.

| Policy | File | Decides |
|---|---|---|
| Repository policy | [`crypto-policy.json`](crypto-policy.json) | which algorithms code in this repository may use, and for what |
| Operator policy | the `--policy` file (`weave-policy/1`, specification §6) | which suites, identities and timestamp authorities one operator trusts |

There is no built-in operator policy and a container cannot supply one.

## Repository rules

| Algorithm | State | Allowed use | Standard |
|---|---|---|---|
| id-MLDSA65-Ed25519-SHA512 | approved | version 2 signatures | RFC 10073 |
| ML-DSA-65 | approved | part of the composite; timestamp authorities | FIPS 204, RFC 9882 |
| SLH-DSA-SHA2-192s | approved | version 2 recovery and fallback epoch | FIPS 205 |
| SHA-384, SHA-512 | approved | version 2 digests, composite pre-hash, timestamps | FIPS 180-4 |
| Ed25519 | legacy | version 1 verification; part of the composite, never alone in version 2 | RFC 8032 |
| SHA-256 | legacy | version 1; inside SLH-DSA; signatures of timestamp authorities; file manifests | FIPS 180-4 |
| RSA PKCS #1 v1.5, ECDSA P-256 and P-384 | external | only to verify timestamp authorities | RFC 8017, FIPS 186-5 |
| SHA-1, MD5 | prohibited | | |
| everything else | prohibited by default | | |

Not used, on purpose: FN-DSA (no final standard), the smaller SLH-DSA sets of SP 800-230 (draft), LMS and
XMSS (signer state), HashML-DSA and HashSLH-DSA, and any key encapsulation (nothing here to encapsulate for).

## Enforcement

- `tools/crypto_inventory.py --check` reads the sources and lock files and fails on an algorithm, purpose,
  package or import that is not listed. Nine exceptions (eleven uses) are pinned by file and count. Eight exceptions are in
  test code. The ninth is in shipped code: version 1 of the Python verifier has an order check for P-521 that the
  Rust verifier does not (audit finding R-2).
- `tools/check_secrets.py` fails on a private key that is not listed in `public-test-keys.json`.
- Primitives come from libraries, with one exception that predates this work: Ed25519. Both verifiers implement its
  strict profile themselves. Python has its own point arithmetic for the pre-checks and leaves the final equation to
  the library; Rust computes the equation on `curve25519-dalek`. The composite of version 2 uses the same code.
- The repository contains no implementation of ML-DSA, SLH-DSA or a hash.
  It does compute the RFC 10073 message representative, a fixed concatenation, and tests it with the vector of the RFC.
  `tools/edcraft.py` is a test-only Ed25519 tool for crafting malformed signatures and predates this work.

## Dates to plan for

NIST IR 8547 (final, 2026-10-27) deprecates classical signatures after 2030 and disallows them after 2035.
For version 1 containers this means: seal and timestamp them well before that (see
[the migration report](PQC-MIGRATION-REPORT.md)).
