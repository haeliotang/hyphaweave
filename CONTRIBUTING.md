<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Contributing

The repository is public, and version 2.0 of the format is adopted but not released. The Inceptless Contributor License Agreement (CLA) is in force as
version 1.0 (2026-11-10, decision #27); every external contribution must pass
the CLA check before it can be merged. The rules below describe how this
repository is built and reviewed.

## Before you contribute: the CLA

Every contributor must accept the [Inceptless Contributor License Agreement,
version 1.0](CLA.md) **before a pull request can be merged**. The CLA allows
Inceptless to offer the projects under other terms while keeping every accepted
contribution available under its open-source license.

- The CLA v1.0 is **in force since 2026-11-10** (decision #27). The signing
  channel is [CLA Assistant](https://cla-assistant.io) (decision #28).
- Signing link: **https://cla-assistant.io/haeliotang/hyphaweave**. The
  repository is public now; the CLA signing check is provided by CLA Assistant.
  Until that check is active for this repository, maintainers will not merge
  external changes, and a pull request cannot be merged.
- This repository does **not** use a Developer Certificate of Origin (DCO).
  A `Signed-off-by` trailer is neither required nor sufficient.

## License of contributions

The project is licensed in layers: code, schemas and conformance vectors are
Apache-2.0; specification and documentation prose is CC-BY-4.0. By contributing
under the accepted CLA you agree that your contribution is distributed under
the license that applies to the part of the project you are contributing to.
See [LICENSING.md](LICENSING.md).

## Development setup

The reference verifier targets Python 3.11 or newer (CI uses 3.12).

```bash
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
python -m pip install -c verifiers/python/constraints.txt -e "verifiers/python[dev]"
python -m pip install reuse==5.0.2
```

Dependency versions are pinned in `verifiers/python/constraints.txt`. Only Python 3.12 is tested. The Rust verifier needs Rust 1.88
or newer.

Then run the gates from the repository root:

```bash
python -m pytest verifiers/python/tests -q
python tools/check_frozen.py
python tools/check_schemas.py
python tools/check_external.py
python tools/crypto_inventory.py --check
python tools/check_secrets.py --self-test
python tools/check_secrets.py
python tools/v2/check_kat.py
python tools/v2/gen_vectors.py --check
python tools/v2/gen_inherited.py --check
reuse lint

cargo fmt --manifest-path verifiers/rust/Cargo.toml --all --check
cargo clippy --locked --manifest-path verifiers/rust/Cargo.toml --all-targets -- -D warnings
cargo test --locked --manifest-path verifiers/rust/Cargo.toml --workspace
cargo build --locked --release --manifest-path verifiers/rust/Cargo.toml -p hyphaweave-verify-rs

RUST=verifiers/rust/target/release/hyphaweave-verify-rs
python tools/v2/run_conformance.py --verifier hyphaweave-verify --against "$RUST"
python tools/v2/diff_fuzz.py --verifier hyphaweave-verify --against "$RUST" --seed 1 --count 1500 --jobs 2
```

Two gates are slow:

```bash
python tools/v2/ablate.py --work-dir "$(mktemp -d)"
cargo test --locked --release --manifest-path verifiers/rust/Cargo.toml -p hyphaweave-verify --test byte_flip -- --include-ignored --nocapture
```

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs the same commands and the advisory scans.
A pull request must leave all of them passing. The workflow runs on GitHub once
changes are pushed; this document does not claim that a particular CI run
passed, so run the commands locally as well.

## Repository conventions

- **Language.** All repository text is English, except `README.zh-CN.md`, which
  is the Chinese translation of the root README. Contact addresses in the
  repository are `support@inceptless.com` only.
- **SPDX information.** Every file carries SPDX metadata under the REUSE
  convention. Markdown, Python and YAML files start with an inline header;
  JSON, binary test material and a few other files are covered by
  `REUSE.toml`. Do not add comments to `.json` files.
- **Canonical JSON.** Any JSON file that the format digests or signs must
  contain exactly the canonical bytes defined by the specification (WR-CJ),
  optionally followed by exactly one trailing LF. Do not hand-format those
  files with a pretty-printer; tools may regenerate them only through the
  canonical writer.
- **Test keys only.** The keys in `vectors-v2/` and `archive/v1/vectors/` are **deliberately public test material**. Never
  add a real private key, a real seed, personal data or anything from a keychain, and never use the test keys for anything
  but the tests.
- **Offline and deterministic.** The verifier must not use the network, the
  wall clock, the locale, the time zone, the current directory or environment
  variables in its output. Two runs on any machine must produce byte-identical
  JSON reports for the same input.
- **Expectations are derived, not observed.** The expected reports come from `tools/v2/oracle.py`, which follows the
  specification and imports no verifier, and each case also states its verdict and codes by hand. Never copy an
  expectation from the output of a verifier.
- **Tests must fail for the right reason.** A negative case names the exact error code; a rejection with a different code is
  a failing test.
- **Gates are not to be weakened.** The ablation removes one check at a time, and a test must notice each. The byte-flip gate changes
  every octet of every valid case.
- **The archive is a record.** Nothing in `archive/v1/` changes except the generated `inherited.json`.
- **Do not name third-party products or AI services in repository text.** Keep
  user-visible text focused on the format and the project.

## Changes to the format

A change is proposed in writing and approved by the founder before it reaches the specification. After release 2.0.0 a change that
makes a valid file invalid, or the reverse, needs a new format version, and so does a new algorithm. A proposal comes with the
text, the schema, both verifiers, the oracle and test cases. If a rule looks ambiguous, do not resolve it silently: raise it as an open
point (Appendix B of the specification).

## Pull request checklist

- [ ] The CLA check passes (the CLA is signed; the repository is public).
- [ ] The change is within one area (specification, schemas, vectors, verifier,
      tooling, repository metadata) where practical.
- [ ] New behaviour has tests, and negative test cases name their expected
      error code.
- [ ] `reuse lint` passes; new files carry SPDX information.
- [ ] All gates above pass locally; paste the commands and results in the pull
      request.

## Contact

Questions about contributing: support@inceptless.com.
