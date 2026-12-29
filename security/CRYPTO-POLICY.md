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
| id-MLDSA65-Ed25519-SHA512 | approved | ordinary signatures | RFC 10073 |
| ML-DSA-65 | approved | part of the composite; timestamp authorities | FIPS 204, RFC 9882 |
| SLH-DSA-SHA2-192s | approved | recovery and fallback epoch; timestamp authorities | FIPS 205, RFC 9814, RFC 9909 |
| SHA-384, SHA-512 | approved | digests, composite pre-hash, timestamps | FIPS 180-4 |
| Ed25519 | approved | only as part of the composite, never alone | RFC 8032 |
| SHA-256 | legacy | inside SLH-DSA; signatures of timestamp authorities; file manifests; the digest of a sealed version 1 manifest | FIPS 180-4 |
| RSA PKCS #1 v1.5, ECDSA P-256 and P-384 | external | only to verify timestamp authorities | RFC 8017, FIPS 186-5 |
| SHA-1, MD5 | prohibited | | |
| everything else | prohibited by default | | |

Not used, on purpose: FN-DSA (no final standard), the smaller SLH-DSA sets of SP 800-230 (draft), LMS and
XMSS (signer state), HashML-DSA and HashSLH-DSA, and any key encapsulation (nothing here to encapsulate for).

## Enforcement

- `tools/crypto_inventory.py --check` reads the sources and lock files and fails on an algorithm, purpose,
  package or import that is not listed. Its exceptions are pinned by file and count and are all in test code that makes receipts or
  public test keys; the tool prints them.
- `tools/check_secrets.py` fails on a private key that is not listed in `public-test-keys.json`.
- Primitives come from libraries, with one exception that predates this work: Ed25519. Both verifiers implement its
  strict profile themselves. Python has its own point arithmetic for the pre-checks and leaves the final equation to
  the library; Rust computes the equation on `curve25519-dalek`. The composite uses this code.
- The repository contains no implementation of ML-DSA, SLH-DSA or a hash.
  It does compute the RFC 10073 message representative, a fixed concatenation, and tests it with the vector of the RFC.
  `tools/edcraft.py` is a test-only Ed25519 tool for crafting malformed signatures and predates this work.

## Dates to plan for

NIST IR 8547 (final, 2026-10-27) deprecates classical signatures after 2030 and disallows them after 2035.
No signature of version 2 rests on a classical algorithm alone. Timestamp authorities mostly do: give each a `cutoff` in the policy file and
renew before it.
