<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# `hyphaweave-verify-rs`: the Rust verifier for `weave-record/2`

An offline, deterministic verifier, written from [the specification](../../spec/weave-record-2.md), the error codes and the schemas, and not from the
Python verifier. For the same input both write the same report, byte for byte. It had no independent audit.

## Use

```bash
cargo build --locked --release --manifest-path verifiers/rust/Cargo.toml
verifiers/rust/target/release/hyphaweave-verify-rs record <file> --policy <file> [--context <dir>]
verifiers/rust/target/release/hyphaweave-verify-rs container <dir|zip> --policy <file> [--context <dir>]
```

Options, exit codes and report are those of [the Python verifier](../python/README.md). The minimum Rust version is 1.88. As a library:
`hyphaweave_verify::v2::{Options, verify_record, verify_container}`.

A zip file within its limit (1,140,850,688 bytes) is read into memory as a whole, and so is each file of a container except
blobs. Anything larger is refused by its size and not read.

## Code

| Path in `hyphaweave-verify/src/` | Content |
|---|---|
| `json.rs`, `value.rs`, `b64.rs`, `patterns.rs`, `time.rs` | JSON, encodings, grammars, times |
| `ed25519.rs` | strict Ed25519 on `curve25519-dalek` |
| `der.rs`, `timestamp.rs` | strict DER, RFC 3161 receipts |
| `zip.rs`, `v2/deflate.rs` | zip structure, deflate |
| `v2/suites.rs` | the only place that calls the signature libraries for records |
| `v2/policy.rs`, `identity.rs`, `world.rs`, `record.rs` | policy, identity log, context, records |
| `v2/container.rs`, `layout.rs`, `manifest.rs`, `receipt.rs`, `evidence.rs` | containers, timestamps, evidence |
| `v2/work.rs`, `limits.rs`, `report.rs` | work limit, sizes, report |

`hyphaweave-verify-rs/` is the command line only.

## Tests

```bash
cargo test --locked --manifest-path verifiers/rust/Cargo.toml --workspace
cargo test --locked --release --manifest-path verifiers/rust/Cargo.toml -p hyphaweave-verify --test byte_flip -- --include-ignored --nocapture
```

The second one changes every octet of every valid test case and takes long; it is ignored by default.

## Dependencies

Versions are pinned in `Cargo.lock`; all crates come from crates.io.

| crate | version | purpose | licence |
|---|---|---|---|
| `sha2` | 0.10.9 | SHA-256, SHA-384 and SHA-512 | MIT OR Apache-2.0 |
| `curve25519-dalek` | 5.1.0 | point and scalar arithmetic for the strict Ed25519 profile | BSD-3-Clause |
| `ml-dsa` | 0.1.3 | ML-DSA-65 verification | Apache-2.0 OR MIT |
| `slh-dsa` | 0.2.0 | SLH-DSA-SHA2-192s verification | Apache-2.0 OR MIT |
| `miniz_oxide` | 0.8.9 | raw deflate | MIT OR Zlib OR Apache-2.0 |
| `rsa` | 0.10.0 | RSA PKCS #1 v1.5 of timestamp authorities | MIT OR Apache-2.0 |
| `p256`, `p384` | 0.14.0 | ECDSA of timestamp authorities | Apache-2.0 OR MIT |
| `signature` | 3.0.0 | traits of the crates above | Apache-2.0 OR MIT |

None of them is claimed to have a FIPS validation or an audit.

### Transitive dependencies

These crates are not used directly by the verifier; their purpose is the
support role named here. Licence expressions are taken verbatim from the
crates' metadata and every one is accepted by `deny.toml`.

| crate | version | role | licence |
|---|---|---|---|
| `adler2` | 2.0.1 | DEFLATE checksum (`miniz_oxide`) | 0BSD OR MIT OR Apache-2.0 |
| `autocfg` | 1.5.1 | build-script compiler probe | Apache-2.0 OR MIT |
| `base16ct` | 1.0.0 | RustCrypto hex encoding | Apache-2.0 OR MIT |
| `base64ct` | 1.8.3 | RustCrypto base64 encoding (key decoding inside `rsa`/`spki`) | Apache-2.0 OR MIT |
| `block-buffer` | 0.10.4 | hashing trait support | MIT OR Apache-2.0 |
| `block-buffer` | 0.12.1 | hashing trait support | MIT OR Apache-2.0 |
| `cfg-if` | 1.0.5 | compile-time platform selection | MIT OR Apache-2.0 |
| `cmov` | 0.5.4 | constant-time conditional moves (`ctutils`) | Apache-2.0 OR MIT |
| `const-oid` | 0.10.3 | OID types inside `spki`/`pkcs1`/`pkcs8` (the verifier keeps its own OID table) | Apache-2.0 OR MIT |
| `cpubits` | 0.1.1 | word-size selection for `crypto-bigint` | MIT OR Apache-2.0 |
| `cpufeatures` | 0.2.17 | runtime CPU feature detection | MIT OR Apache-2.0 |
| `cpufeatures` | 0.3.1 | runtime CPU feature detection | MIT OR Apache-2.0 |
| `crypto-bigint` | 0.7.11 | big-integer arithmetic for RSA/ECDSA verification | Apache-2.0 OR MIT |
| `crypto-common` | 0.1.6 | RustCrypto trait glue | MIT OR Apache-2.0 |
| `crypto-common` | 0.2.2 | RustCrypto trait glue | MIT OR Apache-2.0 |
| `crypto-primes` | 0.7.2 | prime support pulled in by `rsa` (key generation, unused by the verifier) | Apache-2.0 OR MIT |
| `ctutils` | 0.4.8 | constant-time helpers for `crypto-bigint` | Apache-2.0 OR MIT |
| `curve25519-dalek-derive` | 0.1.1 | derive support for `curve25519-dalek` (SIMD backends, not built on the host) | MIT/Apache-2.0 |
| `der` | 0.8.3 | DER decoding of `SubjectPublicKeyInfo` inside `rsa`/`spki` only; receipts and certificates are walked by the verifier's own `der` module | Apache-2.0 OR MIT |
| `digest` | 0.10.7 | hashing trait layer | MIT OR Apache-2.0 |
| `digest` | 0.11.3 | hashing trait layer | MIT OR Apache-2.0 |
| `ecdsa` | 0.17.1 | ECDSA verification plumbing | Apache-2.0 OR MIT |
| `elliptic-curve` | 0.14.3 | elliptic-curve arithmetic plumbing | Apache-2.0 OR MIT |
| `ff` | 0.14.0 | finite-field trait layer | MIT/Apache-2.0 |
| `fiat-crypto` | 0.3.0 | generated field arithmetic (`curve25519-dalek` fiat backend; not built on the host) | MIT OR Apache-2.0 OR BSD-1-Clause |
| `generic-array` | 0.14.9 | fixed-size array types (`sha2` 0.10) | MIT |
| `group` | 0.14.0 | group trait layer | MIT/Apache-2.0 |
| `hmac` | 0.13.0 | HMAC for RFC 6979 deterministic nonces (signing only, unused) | MIT OR Apache-2.0 |
| `hybrid-array` | 0.4.15 | fixed-size array types (RustCrypto 0.11+) | MIT OR Apache-2.0 |
| `keccak` | 0.2.2 | permutation inside `shake`; pinned, because 0.2.3 needs Rust 1.89 | Apache-2.0 OR MIT |
| `libc` | 0.2.191 | platform shim | MIT OR Apache-2.0 |
| `module-lattice` | 0.2.7 | lattice arithmetic of `ml-dsa` | Apache-2.0 OR MIT |
| `num-traits` | 0.2.19 | numeric trait layer | MIT OR Apache-2.0 |
| `pem-rfc7468` | 1.0.0 | PEM support inside `spki`/`pkcs8` (trust anchors are decoded by the verifier itself) | Apache-2.0 OR MIT |
| `pkcs1` | 0.8.0 | PKCS#1 key types for `rsa` | Apache-2.0 OR MIT |
| `pkcs8` | 0.11.0 | PKCS#8 key encoding support | Apache-2.0 OR MIT |
| `primefield` | 0.14.0 | prime-field arithmetic (`p256`, `p384`) | Apache-2.0 OR MIT |
| `primeorder` | 0.14.0 | prime-order curve arithmetic (`p256`, `p384`) | Apache-2.0 OR MIT |
| `proc-macro2` | 1.0.107 | procedural-macro support (optional derives; not built on the host) | MIT OR Apache-2.0 |
| `quote` | 1.0.47 | procedural-macro support (not built on the host) | MIT OR Apache-2.0 |
| `rand_core` | 0.10.1 | RNG trait layer (no RNG is used at verification time) | MIT OR Apache-2.0 |
| `rfc6979` | 0.6.0 | deterministic nonce helper in `ecdsa` (signing only) | Apache-2.0 OR MIT |
| `rustc_version` | 0.4.1 | build-script compiler probe | MIT OR Apache-2.0 |
| `sec1` | 0.8.1 | EC point encoding support | Apache-2.0 OR MIT |
| `semver` | 1.0.28 | build-script version parsing | MIT OR Apache-2.0 |
| `serde` | 1.0.230 | optional serialisation in RustCrypto (not built on the host) | MIT OR Apache-2.0 |
| `serde_core` | 1.0.230 | optional serialisation (not built on the host) | MIT OR Apache-2.0 |
| `serde_derive` | 1.0.230 | optional serialisation (not built on the host) | MIT OR Apache-2.0 |
| `serdect` | 0.4.3 | optional constant-time serialisation (not built on the host) | Apache-2.0 OR MIT |
| `sha2` | 0.11.1 | SHA-2 (0.10 for the verifier; 0.11 inside `rsa`/`ecdsa` digests) | MIT OR Apache-2.0 |
| `shake` | 0.1.0 | SHAKE for `ml-dsa` and `slh-dsa` | MIT OR Apache-2.0 |
| `spki` | 0.8.1 | `SubjectPublicKeyInfo` decoding inside `rsa`/`p256`/`p384` | Apache-2.0 OR MIT |
| `sponge-cursor` | 0.1.0 | sponge state for `shake` | MIT OR Apache-2.0 |
| `subtle` | 2.6.1 | constant-time comparison helpers | BSD-3-Clause |
| `syn` | 2.0.119 | procedural-macro parser (not built on the host) | MIT OR Apache-2.0 |
| `syn` | 3.0.10 | procedural-macro parser (not built on the host) | MIT OR Apache-2.0 |
| `typenum` | 1.20.1 | type-level integers | MIT OR Apache-2.0 |
| `unicode-ident` | 1.0.27 | identifier parsing for `syn` (not built on the host) | (MIT OR Apache-2.0) AND Unicode-3.0 |
| `version_check` | 0.9.5 | build-script compiler probe | MIT/Apache-2.0 |
| `wnaf` | 0.14.1 | windowed scalar multiplication (`p256`, `p384`) | Apache-2.0 OR MIT |
| `zerocopy` | 0.8.66 | byte views inside `slh-dsa` | BSD-2-Clause OR Apache-2.0 OR MIT |
| `zerocopy-derive` | 0.8.66 | derive support for `zerocopy` | BSD-2-Clause OR Apache-2.0 OR MIT |
| `zeroize` | 1.9.1 | zeroing support in RustCrypto types | Apache-2.0 OR MIT |

### Supply-chain policy

`deny.toml` is enforced with `cargo deny check` (licences, bans, sources and
advisories). It allows exactly the licence identifiers that at least one crate
in the locked tree requires: Apache-2.0, MIT, BSD-3-Clause and Unicode-3.0.
Other identifiers appear only as alternatives inside OR expressions (0BSD,
BSD-1-Clause, Zlib) and are resolved by an allowed branch; add one to the allow list with a comment if a
future dependency requires it outright. crates.io is the only allowed source:
unknown registries and git dependencies are denied.

No advisory is ignored; `cargo audit` runs without `--ignore`.
