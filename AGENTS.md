<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Constraints for agents working in this repository

- `weave-record/2` is the only format. Change its text, both verifiers, the oracle and the vectors together.
- `archive/v1/` is a record of the retired version 1: do not change it. Only `inherited.json` there is generated.
- Obey the permanent constraints in `docs/adr/0001-cryptographic-agility-and-weave-record-2.md`.
- Do not implement a cryptographic primitive or invent a combiner in a verifier. Use the pinned libraries.
- Do not use an algorithm that `security/crypto-policy.json` does not approve for that purpose.
- An unknown algorithm, suite or version is refused or unverifiable; it is never ignored and never `valid`.
- The Python and Rust verifiers are independent. Implement from the specification, not from the other verifier.
- Do not delete a test, loosen an assertion or change an expected result to make a gate pass.
- Never commit a real key. The keys under `vectors-v2/` and `archive/v1/vectors/` are public test keys.
- State only what was run. Do not claim FIPS validation, an independent audit or absolute security.
