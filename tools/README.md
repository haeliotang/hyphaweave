<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Tools

They are for this repository only. Run them from its root with the environment of [CONTRIBUTING.md](../CONTRIBUTING.md). None uses the network.
The signing code here uses public test keys; it is not a writer for real records.

| Tool | Does |
|---|---|
| `check_schemas.py` | checks the schemas |
| `check_frozen.py` | the frozen set of the retired version 1 did not change |
| `check_external.py` | runs third-party data (RFC 8032, RFC 8785, Wycheproof) through the Python verifier's Ed25519 and JSON code |
| `check_secrets.py` | no private key except those listed in `security/public-test-keys.json` |
| `crypto_inventory.py` | cryptographic inventory; `--check` fails on anything outside `security/crypto-policy.json` |
| `wcj.py`, `edcraft.py` | canonical JSON writer; malformed Ed25519 signatures for tests |
| `v2/gen_vectors.py` | makes `vectors-v2/`; `--check` compares |
| `v2/oracle.py` | derives the expected reports from the specification, without a verifier |
| `v2/run_conformance.py` | runs one verifier on all cases, or two and compares their reports |
| `v2/diff_fuzz.py` | compares both verifiers on changed inputs |
| `v2/ablate.py` | removes one check at a time from a copy of a verifier; a test must notice |
| `v2/gen_inherited.py` | makes `archive/v1/inherited.json` from the version 1 cases |
| `v2/check_kat.py`, `v2/extract_external.py` | known-answer tests of the libraries and where they come from |
| `v2/bench.py` | measurements |
| `v2/build.py`, `cases_*.py`, `common.py`, `harness.py`, `tsa.py`, `ablate_catalogue.py` | parts of the above |

Every changed octet of the valid cases is tested by the Rust test `byte_flip` ([verifiers/rust](../verifiers/rust/README.md)).

## The inventory and the secret scan

`crypto_inventory.py` works with closed lists: an algorithm, purpose, package, import, lock file or programming language that it does
not know is a failure. After a reviewed change:

- give a new code location its purpose in `PURPOSE_RULES`;
- declare a hash that is chosen by a computed name in `COMPUTED`, after reading which names can occur;
- run `python tools/crypto_inventory.py` and commit the new inventory.

`EXCEPTIONS` lists the uses outside the policy with reason and exact number. They are printed on every run and never cover verifier code.

`check_secrets.py` accepts a private key only when `security/public-test-keys.json` lists the file with its SHA-256. `--suggest` prints
entries for new findings; the reason must be written by a person who has checked that the key is public test material.
