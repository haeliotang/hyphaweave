<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Residual risks

As of 2026-12-29, most serious first.

| # | Risk | Why it remains | What would close it |
|---|---|---|---|
| 1 | No independent review | the format, both verifiers and all reviews were made by AI agents | an external cryptographic and code audit |
| 2 | One text, one kind of author: a wrong rule can be in both verifiers and the oracle | no outside implementation | review of the specification; a verifier by another team |
| 3 | Nobody can write version 2 records with real keys yet, and version 1 must not be written any more | the writer library is another repository and knows only version 1 | version 2 in the writer library, then a round trip between two projects |
| 4 | Releases 1.0.0 to 1.0.2 accept the attacks of S-01, S-19 and S-20 | they are published and cannot be recalled | publication of the advisories; nobody should use them |
| 5 | Version 1 records that exist rest on Ed25519 alone, and their timestamps do not cover signatures | their octets cannot change. A seal shows only the state at sealing | signing again what is still needed |
| 6 | A stolen key works until the owner notices and the answer reaches the verifier | inherent in every signature format | short validity, evidence for every container, fast distribution of recoveries |
| 7 | ML-DSA libraries are young; SLH-DSA in pycryptodome was first released on 2026-11-22; none of the post-quantum libraries is known to be audited or validated | the field is young | maintained, audited or validated modules |
| 8 | Timestamp authorities are mostly classical. Whoever breaks the key of one can make backdated receipts that rescue signatures after a cutoff; and `ml-dsa-65` and `slh-dsa-sha2-192s` receipts were tested only with receipts made here | no public authority found | a test with a real authority |
| 9 | If ML-DSA breaks, new evidence in practice rests on RSA or ECDSA. The format accepts SLH-DSA receipts (Appendix B, 14), but nobody is known to issue them | no authority with hash-based receipts is known | a public authority that signs with SLH-DSA-SHA2-192s |
| 10 | Recent cryptanalysis of ML-DSA, SLH-DSA and SHA-2 was **not** reviewed | the search was blocked by the research tool | a check by a cryptographer |
| 11 | A stolen recovery key without an owner's copy cannot be answered. Withheld recoveries and revocations cannot be seen offline; until the owner's recovery arrives, a thief's branch is accepted | inherent | a distribution channel; pins, which do not help for revocations |
| 12 | If the composite suite fails, new identities cannot be created; if both suites fail, nothing protects | adopted choice (Appendix B, 6) | another suite in a later version |
| 13 | Composite signatures have no strong unforgeability against quantum adversaries | property of RFC 10073 | signature bytes are never used as identifiers |
| 14 | Input within all limits can keep the Python verifier busy for more than half an hour; the Rust verifier reads a zip of up to about 1 GiB into memory | chosen limits | lower limits, or a time limit by the operator |
| 15 | Side channels, energy, phones, x86 and Linux were not measured locally | no such devices | CI on GitHub after a push; device tests |
| 16 | The policy file and the channel for the first event digest are the only root of trust; signatures of retired keys keep counting unless the owner sets a cutoff | adopted choice (Appendix B, 2) | operator discipline |
| 17 | The new CI has never run on GitHub | nothing was pushed | a push |
| 18 | `cryptography` 49 and later has no wheel for macOS on x86_64 | upstream | build from source there |

## Claims this project must not make

Not "FIPS validated", "independently audited", "quantum-safe" without naming the assumption, or "Hyphaweave is post-quantum" while no
real record is written in version 2. Passing tests is not a proof of security.

Allowed today: *"The record format, with a hybrid post-quantum signature and hash-based recovery, is implemented in two verifiers that agree on
662 test cases. It was reviewed by AI only."*
