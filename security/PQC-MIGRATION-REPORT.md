<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Post-quantum migration report

As of 2026-12-29. `weave-record/2` is a draft; no project writes it yet. This repository can verify it.

## Coverage

| Function | Before | Now | Post-quantum? |
|---|---|---|---|
| Record and manifest signatures, version 2 | did not exist | ML-DSA-65 with Ed25519, both required | yes, resting on ML-DSA-65 |
| Identity recovery, version 2 | did not exist | SLH-DSA-SHA2-192s | yes, resting on SHA-2 |
| Digests and key identifiers, version 2 | did not exist | SHA-384, complete | yes |
| Timestamps, version 2 | did not exist | ML-DSA-65, RSA or ECDSA, as the authority offers | only with an ML-DSA-65 authority; none was tested |
| Everything in version 1 | Ed25519, SHA-256, RSA, ECDSA | unchanged | **no** |
| Confidentiality | none in this repository | none | not applicable |
| Writer library, other projects | version 1 only | unchanged | **no** |

Reports state this for each signature and each piece of evidence (`quantum`: `hybrid`, `hash-based`, `lattice`,
`classical`, `none`).

## Standards

| Standard | State when checked (2026-12-26) | Used for |
|---|---|---|
| FIPS 204, FIPS 205 | final, 2024-08-13, no revision | ML-DSA-65, SLH-DSA-SHA2-192s |
| RFC 10073 | Proposed Standard, 2026-11 | composite signature |
| RFC 9882, RFC 3161 | RFC | ML-DSA in timestamp tokens |
| FIPS 180-4, RFC 8032, RFC 8017, FIPS 186-5 | final | hashes, Ed25519, classical timestamps |
| NIST IR 8547 | final, 2026-10-27 | dates for the end of classical signatures |
| NIST CSWP 39upd1 | 2026-06-29 | crypto agility |
| FIPS 203, RFC 10024 | final | not used: nothing to encapsulate |
| FN-DSA, SP 800-230 | not final | not used |

## Cost

Measured with `tools/v2/bench.py` on 2026-12-27; full data in
[`measurements-2026-12-27.json`](measurements-2026-12-27.json). Apple M1 Pro, 8 cores, 16 GB, macOS 27.3, load about 2.
Medians of bare library calls (`cryptography` 51.0.1, pycryptodome 4.8.0); the strict Ed25519 pre-checks of the
verifiers are not in them but dominate the Python verifier, which needs about 6 ms for each signed record.

| Suite | Public key | Signature | Key generation | Sign | Verify |
|---|---|---|---|---|---|
| Ed25519 (version 1) | 32 B | 64 B | 0.028 ms | 0.028 ms | 0.082 ms |
| ML-DSA-65 with Ed25519 | 1,984 B | 3,373 B | 0.127 ms | 0.294 ms (95 %: 0.84) | 0.156 ms |
| SLH-DSA-SHA2-192s | 48 B | 16,224 B | 12.5 ms | 176 ms | 1.03 ms |

| Complete verifier run on a version 2 container | Python time | Python memory | Rust time | Rust memory |
|---|---|---|---|---|
| start only (`--version`) | 196 ms | 41 MiB | 3.4 ms | 1.6 MiB |
| 101 signed records | 907 ms | 50 MiB | 35 ms | 6.1 MiB |
| 1,001 signed records | 6.40 s | 80 MiB | 0.30 s | 27 MiB |

CPU time was within 17 ms of wall time; both verifiers use one core. Storage: a minimal signed record
takes 5,362 bytes, the same record without signer and signature 394 bytes. The first event of an identity takes
23,759 bytes, mostly its signatures.

**Not measured:** phones, low-end or 32-bit devices, x86, Linux, energy, hardware keys, the run time at the work
limit (200,000 units; extrapolated to more than half an hour in Python).

## Moving from version 1

1. Adopt or change the draft (decisions in specification Appendix B), then freeze it.
2. Give the writer library version 2, a new key file and rotation. Another repository, needs its own approval.
3. Each owner creates a version 2 identity with new keys and hands out its first event digest through a separate channel.
4. Verify every version 1 container with the version 1 command, then seal its exact bytes in a version 2 record and
   have that container timestamped. **This has to happen while Ed25519 and the version 1 keys are still sound**; a
   seal does not repair a signature that was already forged.
5. Renew timestamps before the cutoff of their authority, and use an ML-DSA-65 authority when one can be tested.
6. Keep the version 1 verifier: old containers stay verifiable. Their acceptance evidence is not inherited by version 2.

**Going back.** Version 2 is reached only with `--policy`. Removing it does not affect version 1. The 1.1.0
verifiers change verdicts of version 1 for another reason, version 1.1 of its text; with `--spec-version 1.0` no
expectation of an older vector changed. One behaviour outside the vectors did change with `cryptography` 51: see R-3 in [the audit](CRYPTO-AUDIT.md). Going back to 46.0.5 (with the lock files)
would undo that, bring back its published advisories, and disable version 2 in Python, because it has no ML-DSA.
