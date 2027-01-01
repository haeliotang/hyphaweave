<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# External known-answer tests for `weave-record/2`

Third-party test data for the two signature suites. `tools/v2/check_kat.py` runs it through the
Python libraries; it is not verifier input and no expected report depends on it. No tool uses the
network at check time.

| Directory | Source | Version | License |
|---|---|---|---|
| `wycheproof/` | `C2SP/wycheproof`, `testvectors_v1/mldsa_65_verify_test.json` | commit `cb2308fa39a7451e03405ef4796d62dc9924d82d` | Apache-2.0 |
| `acvp/` | `usnistgov/ACVP-Server`, `gen-val/json-files/*/internalProjection.json` | commit `3adf0837732eab0f801b387692b2db2166687208` | NIST-Software |
| `rfc10073/` | RFC 10073, Appendix E | RFC Editor copy | IETF Trust Legal Provisions |

The data for Ed25519 (RFC 8032, Wycheproof) and canonical JSON is described in [its own page](README-ed25519-jcs.md).

- `SOURCE.json`: URL, commit, license, extraction rule and the SHA-256 of the complete upstream file.
- `SHA256SUMS`: SHA-256 of every stored file.
- `EXPECTED_COUNTS.json`: the pinned numbers of accepted and refused tests of each run.
- `PROVENANCE.md` in each directory: what was extracted and how the results are used.

`python tools/v2/extract_external.py <download-dir> --check` repeats the extraction from the upstream
files, which are downloaded by hand under the names in `SOURCE.json`, and compares the octets.

Passing these tests shows agreement with this data. It is not a FIPS validation or an audit of a library.
