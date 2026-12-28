<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Residual risks

As of 2026-12-29, most serious first.

| # | Risk | Why it remains | What would close it |
|---|---|---|---|
| 1 | Version 1 timestamps do not prove when a signature was made (S-01, demonstrated) | a receipt covers content only, and the format cannot change. Version 1.1 no longer lets a receipt rescue a signature, so honest ones from before a compromise fail too | sealing in version 2 |
| 2 | All real data is version 1 and rests on Ed25519 | version 2 is a draft; no writer | adoption, writer library, migration of each project |
| 3 | No independent review | everything here, including its reviews, was made by AI agents | an external cryptographic and code audit |
| 4 | One text, one kind of author: a wrong rule can be in both verifiers and the oracle | no outside implementation | review of the specification; a verifier by another team |
| 5 | ML-DSA libraries are young; SLH-DSA in pycryptodome was first released on 2026-11-22; none of the post-quantum libraries is known to be audited or validated | the field is young | maintained, audited or validated modules |
| 6 | Timestamp authorities are mostly classical. Whoever breaks the key of one can make backdated receipts that rescue signatures after a cutoff; and `ml-dsa-65` receipts were tested only with receipts made here | no public authority found | a test with a real authority |
| 7 | Recent cryptanalysis of ML-DSA, SLH-DSA and SHA-2 was **not** reviewed | the search was blocked by the research tool | a check by a cryptographer |
| 8 | A stolen recovery key without an owner's copy cannot be answered. Withheld recoveries and revocations cannot be seen offline; until the owner's recovery arrives, a thief's branch is accepted | inherent | a distribution channel; pins, which do not help for revocations |
| 9 | If the composite suite fails, new identities cannot be created; if both suites fail, nothing protects | choice of the draft (Appendix B, 6) | another suite in a later version |
| 10 | Composite signatures have no strong unforgeability against quantum adversaries | property of RFC 10073 | signature bytes are never used as identifiers |
| 11 | Input within all limits can keep the Python verifier busy for more than half an hour; the Rust verifier reads a zip of up to about 1 GiB into memory, in version 1 without any bound | chosen limits | lower limits, or a time limit by the operator |
| 12 | Other version 1 findings of [the audit](CRYPTO-AUDIT.md) stay open, and the two verifiers disagree on some malformed receipts and on files they cannot read ([second round](reviews/2026-12-28-second-round.md)). Under version 1.1 a receipt rescues no signature, so a disagreement concerns the level (L2) and the notices | the text of version 1 does not settle these points | rules as in version 2 §9.4 in a later version of the text |
| 13 | Side channels, energy, phones, x86 and Linux were not measured locally | no such devices | CI on GitHub after a push; device tests |
| 14 | The policy file and the channel for the first event digest are the only root of trust; signatures of retired keys keep counting unless the owner sets a cutoff | choice of the draft | operator discipline; Appendix B, 2 |
| 15 | The new CI has never run on GitHub | nothing was pushed | a push |
| 16 | `cryptography` 49 and later has no wheel for macOS on x86_64 | upstream | build from source there |
| 17 | In version 1 whoever holds a key that may revoke, a stolen one included, can revoke other keys and make honest records fail | version 1.1 closes the reverse case (S-19) by letting every revocation stand | version 2 |
| 18 | Releases up to 1.0.2, and any verifier run with `--spec-version 1.0`, accept the attacks of S-01, S-19 and S-20 | those releases exist; version 1.0 stays reproducible on purpose | release 1.1.0 and publication of the advisories |
| 19 | If ML-DSA breaks, no permitted timestamp algorithm of draft version 2 resists a quantum computer (Appendix B, 14). Points 10 to 13 have rules in draft 0.2 that the owner has not confirmed | no authority with hash-based receipts is known | decisions before freezing |

## Claims this project must not make

Not "FIPS validated", "independently audited", "quantum-safe" without naming the assumption, or "Hyphaweave is
post-quantum" while real records are version 1. Passing tests is not a proof of security.

Allowed today: *"A draft second version of the format, with a hybrid post-quantum signature and hash-based
recovery, is implemented in two verifiers that agree on 637 test cases."*
