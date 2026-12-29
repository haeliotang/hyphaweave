<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hyphaweave-mono-inverse.svg">
    <img src="assets/hyphaweave-mono.svg" width="120" alt="Hyphaweave — Two threads, braided">
  </picture>
</p>

# Hyphaweave

**The common thread between independent systems.**

Hyphaweave defines `weave-record/2`, a format for exchanging and referencing records across independent projects. Records are
exported into one common format and accepted verbatim, and a reference to a record names its origin, id and digest. Each project
keeps its own internal storage. This repository holds the specification, JSON Schemas, test cases and two offline verifiers.

## Status

- **Version 2.0 of the format is adopted (2026-12-29); release 2.0.0 is not made yet.** Until then a correction can still change the
  text.
- **Reviewed by AI only.** The design, both verifiers and their reviews were made by AI agents. There was no independent
  cryptographic review or audit, and no library used here is claimed to have a FIPS validation. Read
  [the residual risks](security/RESIDUAL-RISKS.md) first.
- **There is no writer yet.** This repository verifies; it does not create keys or records for real use.
- **`weave-record/1` is retired.** Its design has three weaknesses rated high
  ([S-01](security/advisories/S-01-advisory-DRAFT.md), [S-19](security/advisories/S-19-advisory-DRAFT.md),
  [S-20](security/advisories/S-20-advisory-DRAFT.md)), which affect releases 1.0.0 to 1.0.2. The current verifiers refuse version 1 files.
  Text, test cases and history are in [`archive/v1/`](archive/v1/README.md).

## What version 2 protects

| | |
|---|---|
| Signatures | an ordinary signature is ML-DSA-65 and Ed25519 together (RFC 10073), and both must verify |
| Lost or stolen keys | an identity survives its keys: rotation, and recovery with a hash-based key (SLH-DSA) that is kept offline |
| Timestamps | they cover the signatures and not only the content, so an old timestamp is no evidence for a signature made later |
| Trust | a local policy file names the accepted algorithms, identities and timestamp authorities; a container cannot supply it |
| Unknown algorithms | refused, never ignored |

A valid signature shows which key signed which bytes. It does not show that a statement is true or who a person is, and nothing is
encrypted. An offline verifier cannot see a revocation that was withheld from it.

## What is in this repository

| Path | Contents |
| --- | --- |
| [`spec/weave-record-2.md`](spec/weave-record-2.md) | the normative specification |
| [`spec/error-codes-2.md`](spec/error-codes-2.md) | error codes, notices and limitations of a report |
| [`schemas/`](schemas/) | JSON Schemas |
| [`vectors-v2/`](vectors-v2/) | 662 test cases with public test keys, and third-party known-answer tests |
| [`verifiers/python/`](verifiers/python/), [`verifiers/rust/`](verifiers/rust/) | the two verifiers |
| [`tools/`](tools/) | generator of the test cases, checks and gates |
| [`security/`](security/) | architecture, policy, inventory, audit, threat model, residual risks, verification report, advisories |
| [`docs/`](docs/) | [positioning](docs/positioning.md) and the [design decision](docs/adr/0001-cryptographic-agility-and-weave-record-2.md) |
| [`archive/v1/`](archive/v1/) | the retired version 1 |

## Using the verifier

It needs Python 3.11 or newer (tested with 3.12) and never uses the network. It is installed from this repository, not from PyPI.

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install -c verifiers/python/constraints.txt -e "verifiers/python[dev]"
```

```bash
hyphaweave-verify record <file> --policy <file> [--context <dir>]
hyphaweave-verify container <dir|zip> --policy <file> [--context <dir>]
```

For example, with a test case:

```bash
cd vectors-v2/container/directory
hyphaweave-verify container container --policy policy.json --context context
```

`--policy` is required: it says what you trust ([section 6](spec/weave-record-2.md)). `--context` is a directory with further records, such
as newer identity events and revocations. The report is one JSON object on standard output and is the same on every machine.
Exit status: `0` for `valid` or `erased`, `1` for `invalid` or `unverifiable`, `2` for wrong usage or an unreadable file. A check that
cannot be completed gives `unverifiable`, never `valid`.

The [Rust verifier](verifiers/rust/README.md) has the same commands and writes the same reports.

## Running the gates

The commands are in [`CONTRIBUTING.md`](CONTRIBUTING.md); [`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs them on GitHub. What was run and
with what result is in [the verification report](security/VERIFICATION-REPORT.md).

## Non-goals

Hyphaweave deliberately does **not** do the following:

- **No identity provider.** It does not decide who is a human, issue credentials
  or handle login. An identity is a random identifier with a log of its
  keys; whom it belongs to is the operator's decision.
- **No blockchain and no transparency log.** Time anchoring uses RFC 3161
  timestamps; records can carry timestamps from several services.
- **No sync service and no network.** The verifier is offline; the planned
  transport component moves files but provides no server, relay network or
  discovery.
- **No storage unification.** Each project keeps its internal storage.
- **No proof that facts are true.** A signature proves which key signed which
  bytes and that the bytes have not changed.
- **No global deletion guarantee.** Erasure constrains exported artifacts and
  references; copies that have already spread elsewhere are not promised to be
  deleted.
- **No exception channel for agents.** Strictest-label propagation and the
  `local-only` export refusal apply to agents exactly as they do to humans.

See [`docs/positioning.md`](docs/positioning.md) for the longer non-normative
version.

## Licensing

- Code, JSON Schemas and conformance vectors: **Apache-2.0**.
- Specification and documentation prose: **CC-BY-4.0**.
- Brand assets (`assets/`): the project logo is reserved under
  `LicenseRef-Inceptless-Brand`; it may be used to refer to the project, but not
  in a way that suggests official status or endorsement.
- External test data under `vectors-v2/external/` keeps the license of its
  upstream source, recorded next to the data.

See [`LICENSING.md`](LICENSING.md) for the full split and the SHA-256 of the
official license texts. Contributions require the Inceptless Contributor
License Agreement (CLA v1.0, in force since 2026-11-10, decisions #27/#28); the
repository is now public, but external contributions are accepted only once the
CLA signing check is active for it. See [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Security and contact

Security reports and all other contact: **support@inceptless.com**, the only address of this repository. Do not open a public issue
for a security report; see [`SECURITY.md`](SECURITY.md). The private keys in `vectors-v2/` and `archive/v1/vectors/` are public test
material and not leaked secrets.
