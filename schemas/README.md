<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# JSON Schemas for `weave-record/2`

Draft 2020-12 schemas. They describe shapes and are not a verifier: canonical bytes, signatures, digests, identity logs,
grants and time evidence are rules of [the specification](../spec/weave-record-2.md), which wins if a schema differs from it.

| File in `v2/` | Describes |
|---|---|
| `common.json` | shared definitions |
| `envelope.json` | a record |
| `body-*.json` | the bodies of the registered kinds: identity, grant, consent, erasure, seal |
| `manifest.json`, `attestation.json` | `manifest.json` of a container and the file with its signatures |
| `policy.json` | the operator's policy file |
| `report.json` | the report of a verifier |

`python tools/check_schemas.py` checks the set. The schemas of version 1 are in [`archive/v1/schemas/`](../archive/v1/schemas/).
