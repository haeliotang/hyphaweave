<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Cryptographic architecture

Status: `weave-record/2` was adopted on 2026-12-29 as the only format and released on RELEASE-DATE. `weave-record/1` is retired
([archive](../archive/v1/README.md)); the verifiers have no code for it. The decisions and their reasons are in [ADR 0001](../docs/adr/0001-cryptographic-agility-and-weave-record-2.md);
the normative text is [`spec/weave-record-2.md`](../spec/weave-record-2.md). This page only maps them.

## What this repository does with cryptography

It specifies a signed record format and verifies it offline. It has **no** key establishment, transport,
encryption, password storage or signing service. Signing code exists only in test tools, with public test
keys. Real keys, key files and signing belong to the separate writer library, which was read but not changed.

## Before and after

| Property | `weave-record/1` (retired) | `weave-record/2` |
|---|---|---|
| Record and manifest signature | Ed25519 | composite `id-MLDSA65-Ed25519-SHA512` (RFC 10073); both parts must verify |
| Recovery | none | SLH-DSA-SHA2-192s (FIPS 205), committed by hash in advance |
| Digest | SHA-256 | SHA-384, with a domain for each purpose |
| Key identifier | first 128 bits of SHA-256 | suite name and a complete SHA-384 |
| Identity | the key itself | random 256-bit identifier with a hash-linked event log |
| Unknown algorithm | entry ignored | refused; closed registry |
| Required signers | not in the signed content | listed in the signed content, exact match with the signatures |
| Trust in algorithms | built in | local policy file: `approved`, `deprecated` with cutoff, `prohibited` |
| Trust in identities | keyset given by the operator | anchors in the policy file, optional pin of the log head |
| Timestamp covers | manifest digest only | manifest, record files with their signatures, manifest signatures |
| Timestamp signer | RSA, ECDSA | RSA, ECDSA, ML-DSA-65 (RFC 9882), SLH-DSA-SHA2-192s (RFC 9814) |
| Selected by | | the only format; every other `format` value is refused |

## Where the code is

| Layer | Python verifier | Rust verifier |
|---|---|---|
| only place that calls signature libraries for version 2 records | `v2/suites.py` | `src/v2/suites.rs` |
| operator policy | `v2/policy.py` | `src/v2/policy.rs` |
| identity log, rotation, recovery | `v2/identity.py` | `src/v2/identity.rs`, `world.rs` |
| timestamps and evidence bound | `v2/receipts.py`, `v2/evidence.py` | `src/v2/receipt.rs`, `evidence.rs` |
| records, grants, consent, erasure | `v2/records.py`, `v2/engine.py` | `src/v2/record.rs`, `world.rs` |
| container and zip | `v2/container.py`, `zipread.py` | `src/v2/layout.rs`, `manifest.rs`, `deflate.rs`, `zip.rs` |

The two verifiers were first written from the specification by separate authors who did not read each other's
code. The expected results of `vectors-v2/` come from a third derivation, `tools/v2/oracle.py`, which imports
neither, except for defects of zip structure, receipts and the work limit, which each case states by hand. Integration and the repair of attack findings then worked on all three, so they are no longer strictly
independent. All authors were AI agents working from one text: a wrong rule in the text would not show as a
disagreement.

The modules outside `v2/` (JSON, base64url, times, Ed25519, DER, receipts, zip) were written for version 1 and carry the rules that
version 2 takes over from it (its section 1.3). What the version 1 test cases say about these rules is kept in
`archive/v1/inherited.json`, and the tests of both verifiers run it.

## Replacing an algorithm

1. *A suite weakens over time:* the operator sets it to `deprecated` with a cutoff. Signatures with
   timestamp evidence before the cutoff still count. No file and no identity changes.
2. *The composite suite fails:* the owner publishes an `algorithm-failure` recovery, signed only with the
   hash-based recovery key. The identity continues in an SLH-DSA epoch under the same identifier.
3. *A new algorithm is needed:* it is a new suite and therefore a new format version. The registry is
   closed on purpose; there is no negotiation and no silent fallback.
