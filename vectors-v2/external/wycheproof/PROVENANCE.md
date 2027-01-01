<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Provenance: Wycheproof ML-DSA-65 verification tests

- Upstream: `C2SP/wycheproof`, `testvectors_v1/mldsa_65_verify_test.json`, commit
  `cb2308fa39a7451e03405ef4796d62dc9924d82d`, retrieved 2026-12-26.
- URL: <https://raw.githubusercontent.com/C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mldsa_65_verify_test.json>
- License: Apache-2.0; the upstream `LICENSE` is stored beside the data.
- Both files are stored verbatim. Their SHA-256 values are in `../SOURCE.json` and `../SHA256SUMS`.

All 210 tests are run: pure ML-DSA-65 (FIPS 204, external interface) with the context of the test.
`valid` must be accepted (79) and `invalid` refused (131); the file has no `acceptable` result. The
composite suite calls ML-DSA-65 in the same way with a fixed context (`spec/weave-record-2.md` §3.3).
