<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Security policy

## Status of this repository

Hyphaweave publishes `weave-record/2`: specification, JSON Schemas, test cases and two offline verifiers. The format is adopted and not yet
released. Nothing here has had an independent security audit, and no module is claimed to have a FIPS validation; the reviews were made by AI
agents. What remains open is in [`security/RESIDUAL-RISKS.md`](security/RESIDUAL-RISKS.md). There is no warranty (see `LICENSING.md`).

| Version | State |
|---|---|
| 2.0.0 (`weave-record/2`) | adopted, not yet released |
| 1.0.0 to 1.0.2 (`weave-record/1`) | **vulnerable and retired**, no fix: do not use them. See [`security/advisories/`](security/advisories/) |

## Reporting a vulnerability

Send reports to **support@inceptless.com** — the only contact address for this
project. Do not open a public issue for a security report: the repository is
public now, and a public issue would disclose the problem before a fix exists.
Please report privately so we can coordinate disclosure.

Please include, when possible:

- what you observed and what you expected;
- the affected file(s) or component (specification text, schema, vector,
  verifier, or tooling);
- exact reproduction steps, and the commands and environment used;
- whether the issue is already public anywhere.

We will acknowledge the report, investigate it, and agree with you on a
disclosure date before any details are published. Please give us reasonable
time to fix the issue first. There is no bug bounty, and we cannot offer a
reward.

## In scope

- **Specification text** (`spec/`): a rule that is ambiguous, contradictory or
  wrong in a way that lets two honest independent implementations reach
  different conclusions, or that weakens the signature/digest construction.
- **The verifiers** (`verifiers/python/`, `verifiers/rust/`):
  - accepting what the specification refuses, or refusing what it accepts;
  - two different reports for the same input;
  - crashes, hangs or resource use beyond the limits of the specification;
  - a report that depends on anything but the input, or that claims a check that was not made.
- **Schemas** (`schemas/`): structural validation gaps that disagree with the
  specification.
- **Conformance vectors** (`vectors-v2/`): a vector whose input and
  `expected.json` disagree with the specification, a positive case that is
  actually invalid, a negative case that does not fail for the stated reason,
  or external data redistributed with the wrong license or provenance.
- **Tooling and CI** (`tools/`, `.github/workflows/ci.yml`): a gate that can
  report success without actually checking anything.

## Out of scope (not vulnerabilities)

- Documentation typos, wording preferences and non-security bugs.
- The absence of a network service, account system, storage service or sync
  layer: the project deliberately has none.
- Known weaknesses of the retired version 1 and of its verifiers in the history.
- The limits that the specification states in section 13.4, and what a report names under `limitations`: for example, that an offline
  verifier cannot see a withheld revocation.
- **The public test keys** in `vectors-v2/` and `archive/v1/vectors/`. They are published on purpose. Never use them for real records.
- The trust model: trust comes from the operator's policy file, and a signature proves which key signed bytes, not that the
  signed claims are true.
- Upstream data in `vectors-v2/external/`; report it to the upstream project.
- Anything requiring a live service or network interaction, because the
  verifier is offline by design.

## Handling of your report

We will keep the report confidential until the agreed disclosure date, credit
you in the fix if you want, and publish the fix (and a note on the impact) in
the repository's history and release notes once it is safe to do so.

## Contact

support@inceptless.com — only this address is used for security reports.
