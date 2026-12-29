<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Verification report

**Overall: PARTIALLY ESTABLISHED.** `weave-record/2` and its two verifiers pass every check that was run. Nobody outside this project has
reviewed the work, no real record exists in this format, no writer supports it, and nothing has run on GitHub. All reviews were made by AI
agents; that is not an independent audit, and passing tests is not a proof of security.

The report for the retired version 1 and for the drafts of version 2 is
[in the archive](../archive/v1/verifiers/verification-report-2026-12-28.md). Its results are not evidence for the present code.

## What was run

Commit `0c155d6226baee68e047d7ad4e53f17858552485`, 2026-12-29, in a new clone with a new Python environment and a new Cargo target directory. The download caches and the
machine were not new. Apple M1 Pro, macOS 27.3, Python 3.12.12, Rust 1.94.0. The run left the work tree
unchanged. The commit that adds this report changes no other file.

| Check | Result |
|---|---|
| Hash-checked install, `pip check`, `pip-audit` | pass, no known vulnerability |
| `cargo-deny`, `cargo-audit` 0.23.0, `osv-scanner` 2.8.1 | pass, no known vulnerability |
| Archived version 1 material unchanged (`check_frozen.py`) | 712 files, 202 cases, pass |
| Schemas, external samples, known-answer tests, REUSE | pass |
| Crypto inventory | current: 14 algorithms in 47 files |
| Secret scan | self-test finds 14 planted secrets; 11,466 files scanned, 17 listed test-key files, nothing else |
| Regenerate the version 2 vectors | 662 cases, 0 differences |
| Conformance, Python and Rust | 662 cases, 0 failed; the two reports are byte-identical |
| Answers inherited from version 1 (`gen_inherited.py --check`, then both test suites) | 516 entries |
| Python tests | 1,325 passed |
| Rust format, clippy, tests | pass; 138 tests passed, 1 ignored there and run separately (byte flip, below) |
| Build with Rust 1.88.0, the stated minimum | pass |
| Differential fuzzing, Python against Rust | 4,500 inputs (seed 991230: 3,000; seed 1: 1,500), 0 findings |
| Byte flip, Rust | 176 cases, 2,502,047 octets changed, 0 not noticed; 1,245 octets that the format leaves free are exempt |
| Ablation, Python: remove one check at a time | 356 entries: 263 noticed by vectors, 88 by tests, 5 marked equivalent, 0 unnoticed |
| Ablation, Rust: remove one check at a time | 98 entries: 96 noticed by vectors, 2 marked equivalent, 0 unnoticed |

## Findings of this run

No wrong verdict of either verifier was found in this run. The runs made on the way to this commit found faults in the tests, now fixed:

- the generator of the inherited table silently skipped 71 receipt cases; it now counts them and names any it cannot use (445 entries became 516);
- ablation found 14 checks that could be removed unnoticed. One was redundant and was removed, one is equivalent, the others got direct tests or
  vectors. The last one was the check of the SLH-DSA key of a timestamp authority;
- the byte-flip test computed the free octets of a zip wrongly and failed twice; the exemption now follows the specification.

Limits of the evidence:

- ablation of the Rust verifier covers only its version 2 modules. Its shared layer (zip, timestamps, encodings) is covered by the inherited table
  and the byte flip, not by ablation;
- "equivalent" is a judgement, with its reason written beside each entry in the ablation catalogue;
- the byte flip was run with the Rust verifier only.

## Gates

| Gate | Status | Reason |
|---|---|---|
| G0 audit and threat model | PARTIAL | code, formats and dependencies audited by AI; recent cryptanalysis was not reviewed |
| G1 primitives, dependencies, policy | VERIFIED | known-answer tests, inventory, advisories and policy checks pass; no library is known to be validated |
| G2 agility and key lifecycle | PARTIAL | verified in both verifiers; no tool creates, stores or rotates real keys |
| G3 post-quantum key establishment | NOT APPLICABLE | this repository has no encryption, key exchange or transport |
| G4 post-quantum signatures | PARTIAL | verification works; no writer, no real record signed, no post-quantum timestamp authority tested |
| G5 continuity of protocol, data and history | PARTIAL | version 1 is retired by decision, its material is archived unchanged, sealing is tested; no real project migrated |
| G6 adversarial verification | PARTIAL | the attacks of S-01, S-19 and S-20 are refused in version 2; every check removed by ablation is noticed or marked equivalent; no outside review |
| G7 platforms, languages, performance | PARTIAL | Python and Rust agree on one machine; Linux, x86 and phones not run |
| G8 supply chain and CI | PARTIAL | pins, hashes and scans pass locally; the new CI has never run on GitHub |
| G9 clean reproduction | VERIFIED | new clone, on the same machine only |

## Not run

GitHub CI, the official CycloneDX schema, a public timestamp authority with ML-DSA-65 or SLH-DSA-SHA2-192s, any external audit.

## Repeat it

Set up as in [CONTRIBUTING.md](../CONTRIBUTING.md); every command is in [`.github/workflows/ci.yml`](../.github/workflows/ci.yml).
