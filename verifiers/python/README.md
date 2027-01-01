<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# `hyphaweave-verify`: the Python verifier for `weave-record/2`

An offline, deterministic verifier for [`weave-record/2`](../../spec/weave-record-2.md). The specification, not this package, defines the
format. The package is installed from this repository; it is not on PyPI. It had no independent audit.

## Use

From the repository root:

```bash
python -m pip install -c verifiers/python/constraints.txt -e "verifiers/python[dev]"
hyphaweave-verify record <file> --policy <file> [--context <dir>]
hyphaweave-verify container <dir|zip> --policy <file> [--context <dir>]
```

`--policy` is the operator's trust: algorithms, identities and timestamp authorities (specification section 6). There is no built-in
one, and a container cannot supply one. `--context` is a directory of further records, for example newer identity events
and revocations; nothing in it is trusted by itself. `--help` and `--version` stand alone.

| Exit code | Meaning |
|---|---|
| 0 | `valid`, or `erased` for the placeholder of an erased record |
| 1 | `invalid` or `unverifiable`; the report has the codes |
| 2 | wrong usage, wrong policy or unreadable input; no report |

The report is one canonical JSON object on standard output (section 12). It depends only on the inputs: no clock, network,
locale or directory. `weave-record/1` files are refused; see [the archive](../../archive/v1/README.md).

## Code

| Module | Content |
|---|---|
| `cli.py`, `v2/cli.py` | command line |
| `canonical.py`, `encoding.py`, `grammar.py`, `times.py` | JSON, base64url, grammars, times |
| `ed25519.py` | strict Ed25519 checks; the final equation is the library's |
| `der_schema.py`, `timestamps.py` | strict DER, RFC 3161 receipts |
| `zipread.py` | zip structure |
| `v2/suites.py` | the only place that calls the signature libraries for records |
| `v2/policy.py`, `identity.py`, `records.py`, `engine.py` | policy, identity log, records, the order of the checks |
| `v2/container.py`, `receipts.py`, `evidence.py`, `report.py` | containers, timestamps, evidence, report |

## Dependencies

Exact versions are in `pyproject.toml`, hashes for CI in `requirements-ci.txt`.

| Package | For |
|---|---|
| `cryptography` 51.0.1 | Ed25519, ML-DSA-65, RSA, ECDSA, certificates |
| `pycryptodome` 4.8.0 | SLH-DSA-SHA2-192s |
| `asn1crypto` 1.5.1 | structure of timestamp receipts |
| `jsonschema` 4.23.0 | only the repository's tools and tests |

None of them is claimed to have a FIPS validation or an audit.

## Tests

```bash
python -m pytest verifiers/python/tests
```

The test cases that both verifiers share are in [`vectors-v2/`](../../vectors-v2/README.md).
