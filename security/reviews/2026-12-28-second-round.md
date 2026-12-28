<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Second review round, 2026-12-28 and 29

**This was a review by AI agents. It is not an independent security audit.** The agents belong to the same family of
models as the author of the code, so a misunderstanding they share would not show.

**Later (2026-12-29):** version 1 was retired and draft 0.2 of version 2 was adopted. What is listed below about version 1 is history; "version 1.1" was
never released.

Three agents each took a part that the first round had listed as not examined, wrote their own inputs, and ran both
verifiers on a copy of commit `707ba61`. They could not change the repository. The author of the work ran the
findings again before changing anything.

| Part | Inputs | Result |
|---|---|---|
| A. Parsers: DER and receipts, zip, directories, JSON, memory | 415 | 65 disagreements between the verifiers; no forged signature accepted, no crash |
| B. Version 2 evidence: ML-DSA receipts, renewal with SHA-512, fallback epochs | about 585 | no forgery and no backdating; one shared limit that the text does not have; one gap in the draft |
| C. Erasure and the core of the Rust verifier, read line by line | fuzzing and hand-written cases, not counted | finding S-20, three faults in erasure, two smaller disagreements |

## Fixed

Each has a test case that fails without the fix.

| Finding | Who was wrong | Change |
|---|---|---|
| **S-20 (high).** A key that only a rotation record names can sign as any class; two undeclared keys pass a supplied keyset | the text of version 1.0 | version 1.1, §5.3; [advisory](../advisories/S-20-advisory-DRAFT.md) |
| 19 zip archives judged differently | the text leaves the points open | version 1.1, §11.9 |
| A placeholder could name the erasure record of another record as its proof | Rust | `E_ERASE_DIGEST_MISMATCH` |
| A second placeholder could carry an erased digest under another identity | both | refused |
| Receipts nested deeper than 64 levels were refused | Python; the same code serves version 2 | no depth limit, no recursion |
| base64url text of an impossible length accepted | Python | refused |
| Special files and links below `readable/` changed the verdict; a root file called `readable` escaped the size limits | Python | as the text says |
| No-break space between licence tokens accepted; edge spaces in `idempotency_key` and control characters in hints refused | Python | as the text says |
| `refs` entries that differ only by an empty `hints` counted as duplicates | Rust | compared as whole values |

## Open

None of these makes a verifier accept a signature that was not made with the key.

**Receipts.** On 92 hand-made receipts the two verifiers still disagree on 35. All are malformed or unusual; receipts of
common authorities are not among them.

- Times: Rust drops fractions when it compares a receipt time with the validity of the certificate, so it accepts a
  time less than a second after the end. Fractions of thousands of digits, the year 0000.
- Keys: curves P-521, secp256k1 and brainpool; hybrid points; unused bits; RSA keys without the NULL parameter.
- Structure: attributes of the wrong type or given twice, an `issuerSerial` that does not match, a second subject key
  identifier, empty extensions, decoy certificates, an empty status text, some ISO 2022 texts.

What it can change: whether a container has the level L2, and its notices. Under version 1.0 it could also decide a
rescue (§9.4); under version 1.1 a receipt rescues nothing. The draft of version 2 has rules for most of these points
(§9.4 there). Closing them in version 1 needs a decision on the text.

**Others.**

- A record target whose keyset files could not all be read can be `valid`, while a container with the same keyset is
  `unverifiable` (`E_DEPENDENCY_UNDECIDED`). Both verifiers agree; the text does not ask for it in a record target.
- A file that cannot be opened for lack of permission: Python says `invalid`, Rust stops with exit code 2.
- Some inputs are refused by both with different codes.
- The Rust verifier reads a whole archive into memory: 203 MiB for an archive of 200 MiB.
- Version 2 draft: when ML-DSA has failed, no permitted timestamp algorithm resists a quantum computer (Appendix B,
  point 14). A renewal with SHA-512 still depends on the policy pins, which are SHA-384 digests.
- A date conversion in the Rust verifier (`time.rs`) looked as if it could overflow for extreme years. No input was found
  that does it.

## Version 2, points 10 to 13

The [first review](../CRYPTO-AUDIT.md) had found four places where the draft lets something pass or fail on a claim.
Draft 0.2 has a rule for each, in the text, in both verifiers and in 23 new test cases. They are proposals: the project
owner has not confirmed them.

## Not examined

Side channels, the dependencies' own source code, a run on Linux or x86, receipts of a public authority with ML-DSA, and
the source of the Python verifier line by line.
