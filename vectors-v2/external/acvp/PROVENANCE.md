<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Provenance: NIST ACVP sample tests for signature verification

- Upstream: `usnistgov/ACVP-Server`, commit `3adf0837732eab0f801b387692b2db2166687208`, retrieved
  2026-12-26. Source: National Institute of Standards and Technology (NIST).
- License: the notice in the README of that repository, stored as `LICENSES/NIST-Software.txt`.

| stored file | upstream file | kept groups | tests |
|---|---|---|---|
| `ML-DSA-65-sigVer-external-pure.json` | `gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json` | `ML-DSA-65`, `external`, `pure` (tgId 3) | 15: 3 accepted, 12 refused |
| `SLH-DSA-SHA2-192s-sigVer-external-pure.json` | `gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json` | `SLH-DSA-SHA2-192s`, `external`, `pure` (tgId 21) | 14: 2 accepted, 12 refused |

**Notice of change.** The two files were changed on 2026-12-26: all other test groups were removed and
the JSON was written again with an indentation of one space (`tools/v2/extract_external.py`). No member
of a kept group was changed. The other groups test parameter sets, the internal interface and pre-hash
variants that the format does not use.

Every test is run with its own public key, message and context, and must give its `testPassed` value.
