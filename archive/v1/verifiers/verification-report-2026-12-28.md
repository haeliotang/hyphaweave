<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Verification report

**Overall: PARTIALLY ESTABLISHED.** The draft `weave-record/2` and its two verifiers pass every check that was run.
Real records are still version 1, which is classical and has two findings rated high (S-01, S-19) that only
options outside its specification answer. Nobody outside this
project has reviewed the work, and nothing has run on GitHub.

## What was run

Commit `4658b24`, 2026-12-27, in a new clone with a new Python environment and a new Cargo target directory. The
download caches and the machine were not new. Apple M1 Pro, macOS 27.3, Python 3.12.12, Rust 1.94.0. The
work tree was unchanged after the runs. Later commits change only documents in `security/`.

| Check | Result |
|---|---|
| Install from hashes, `pip check`, `pip-audit`, `cargo deny` | pass, no known vulnerability |
| Generators, index, frozen set, schemas, specification examples, REUSE | pass; 974 version 1 and 614 version 2 cases reproduced |
| Library known-answer tests | pass |
| Inventory, secret scan and its self-test | pass |
| Python tests | 1,087 passed, 1 skipped (the key loader already refuses that input) |
| Rust format, clippy, tests | pass; 238 passed, 3 slow gates ignored by default (below) |
| Version 1 and frozen vectors against the reports of the base commit `27eef8b` | byte-identical in both verifiers |
| Version 2 cases, both verifiers | 614 cases, 0 failed |
| Version 1 reports of the two verifiers compared | identical apart from the verifier's name |
| Crash fuzzing, Python and Rust | 0 failures |
| Differential fuzzing of version 2, seed 991227 | 3,000 inputs, 0 disagreements |
| Version 1 source ablation (Python) | pass: 434 changes, 396 noticed, 28 equivalent and 10 redundant as documented |
| Version 2 ablation | pass: 232 Python and 86 Rust changes; 312 noticed by cases, 1 by a test, 5 equivalent |

Run on the earlier commit `8309e38`; the verifier sources, vectors and Rust tests have not changed since:

| Check | Result |
|---|---|
| Build with Rust 1.88 | pass |
| Version 1 byte flips (Python) | pass: 633,595 changes, 0 survivors, 6,210 exempt as documented |
| Rust byte flips, containers | pass: 459,785 changes |

Two Rust gates of version 1 failed on `8309e38`, and in the same way on the base commit `27eef8b`, so they are
older than this work. They were repaired on 2026-12-28 and pass on the work tree of that day:

| Check | Result |
|---|---|
| Rust byte flips, records | pass: 31,361 changes, 1,049 exempt as documented. The exemption `sig/proposed-empty-sigs`, listed in `vectors/GATE-3-EXCEPTIONS.md`, was missing from the test |
| Rust ablation, version 1 | pass: 115 codes; 108 change a verdict of the committed cases; for 5 the verifier stops at an assertion of its fixed point and gives no verdict, which is counted as noticed and listed apart; 2 survivors as documented |

The first run of the version 1 ablation (Python), on `8309e38`, failed too, and that was caused by this work: four
anchors no longer matched functions that version 2 now shares. `4658b24` repairs the anchors. The changes they make
and the cases that must notice them are the same, and CI now checks the anchors first.

### Work tree of 2026-12-28, with the two stricter options

One run of every check on the work tree that adds `--strict-revocations`, the report member `strict_options`, the
correction of the millisecond conversion in Python, the probes for five codes and `tools/security_demos.py`:

| Check | Result |
|---|---|
| `cargo fmt --check`, release build, `cargo clippy` | pass |
| `cargo test` (fast tests) | 246 passed, 0 failed |
| Rust gates (`--ignored`, 3 tests, 3,572 s) | pass: 31,361 byte flips of records, 30,312 rejected, 1,049 exempt as documented; ablation 115 codes, 108 killed, 5 stopped at an assertion and each pinned by a probe, 2 survivors as documented |
| Version 1 and frozen vectors, both verifiers, against the reports of the base commit | byte-identical |
| `pytest` | 1,101 passed, 1 skipped, 1 failed. The failure was `test_inventory_is_current`: `security/crypto-inventory.json` did not list the new `tools/security_demos.py`. The inventory was generated again; after that `crypto_inventory.py --check` passes and `test_security_gates.py` passes (113 tests). The whole suite was not run a second time |
| `compare_reports.py` | 1,176 reports, all byte-identical between the verifiers |
| Conformance | 614 cases, 0 failed |
| `tools/security_demos.py --sweep`, both verifiers | pass: 9 cases; the 5 attacks are `valid` by default and refused with the option; 160 key-lifecycle container cases with each option |
| Both options together on the 15 key-lifecycle container cases with a trust anchor file | reports identical in both verifiers |
| Spec examples, schemas, frozen files, both generators, crash fuzz, secrets, REUSE, ablation self-test | pass |

The findings S-01 and S-19 and the draft of version 2 were each examined by a second AI agent with inputs of its
own. That is a review by AI and not an independent audit. Not examined by those agents: the Rust source line by
line, ASN.1 and zip parsing, SHA-512 renewal, ML-DSA receipts, fallback epochs, erasure. Not run: CI on GitHub,
`cargo audit`, osv-scanner.

Reported by the AI agents that attacked the verifiers, and not repeated: 102 hand-written forgeries, 840 random
scenarios and 1,248 re-signed mutants, on which both verifiers agreed after the fixes; 6,000 further differential
inputs with seed 20261227.

## Gates

| Gate | Status | Reason |
|---|---|---|
| G0 audit and threat model | PARTIAL | code, formats and dependencies audited; recent cryptanalysis was not reviewed |
| G1 primitives, dependencies, policy | VERIFIED | known-answer tests, inventory, advisories and policy checks pass; no library is known to be validated |
| G2 agility and key lifecycle | PARTIAL | verified in both verifiers; no tool creates, stores or rotates real version 2 keys |
| G3 post-quantum key establishment | NOT APPLICABLE | this repository has no encryption, key exchange or transport |
| G4 post-quantum signatures | PARTIAL | verification works; draft, no writer, no real record signed, no post-quantum timestamp authority tested |
| G5 continuity of protocol, data and history | PARTIAL | version 1 verdicts unchanged and sealing tested; no real project migrated; S-01 open |
| G6 adversarial verification | PARTIAL | version 2 attacks and ablations pass; S-01 and S-19 are demonstrated, refused only with options, and were confirmed by a second AI reviewer; no outside review |
| G7 platforms, languages, performance | PARTIAL | Python and Rust agree on one machine; Linux, x86 and phones not run |
| G8 supply chain and CI | PARTIAL | pins, hashes and scans pass locally; the new CI has never run on GitHub |
| G9 clean reproduction | VERIFIED | new clone, on the same machine only |

## Not run

GitHub CI, `cargo audit`, `osv-scanner`, the official CycloneDX schema, a public timestamp authority with ML-DSA-65,
any external audit.

## Repeat it

Set up as in [CONTRIBUTING.md](../CONTRIBUTING.md); every command is in
[`.github/workflows/ci.yml`](../.github/workflows/ci.yml).
