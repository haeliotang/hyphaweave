#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0
"""Gate: the cryptography used by this repository is inventoried and approved.

The tool scans the code under ``verifiers/`` and ``tools/`` and the lock files, and
builds ``security/crypto-inventory.json``, a CycloneDX 1.6 cryptography bill of
materials (CBOM). ``--check`` rebuilds it and fails when

1. the file on disk differs from the rebuilt one (a new, removed or changed
   algorithm use, crypto import, library version or lock file);
2. code uses an algorithm that ``security/crypto-policy.json`` does not list, that
   it prohibits, or that it does not approve for the purpose of that code;
3. code uses an algorithm in a place to which ``PURPOSE_RULES`` gives no purpose;
4. code imports a third-party module, or a lock file or manifest names a package,
   that is not classified below as cryptographic or not;
5. a lock file, or source code in a language the scanner cannot read, appears;
6. the inventory does not satisfy the CycloneDX 1.6 JSON schema (the copy in the
   hash-locked ``cyclonedx-python-lib``; no network).

Everything is a closed list: what is not known fails. The purpose of a use is
declared by path in ``PURPOSE_RULES``; it cannot be derived from the code.

Limits. The scan is static. Python is parsed (``ast``) and import aliases are
followed; Rust is scanned as text without comments. An algorithm that is chosen
only through run-time data (for example an object identifier in a certificate) is
seen through the library symbols that carry it out, not through the identifier. A
use that is deliberately hidden, or done by another program under a name that is
not a plain string, is not found. The versions of ``hashlib`` and the
interpreter's OpenSSL are not locked by this repository, and the inventory says so.

Exit status: 0 = pass, 1 = finding, 2 = usage or environment error.

Usage:
    python tools/crypto_inventory.py            # write the inventory
    python tools/crypto_inventory.py --check    # CI gate, writes nothing
"""

from __future__ import annotations

import argparse
import ast
import fnmatch
import hashlib
import json
import re
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator

REPO = Path(__file__).resolve().parent.parent
POLICY_REL = "security/crypto-policy.json"
INVENTORY_REL = "security/crypto-inventory.json"
SCAN_ROOTS = ("verifiers", "tools")
#: Only directories that .gitignore excludes, so committed code cannot hide in one.
SKIPPED_DIRS = frozenset({"__pycache__", ".venv", "build", "dist", ".pytest_cache"})
SKIPPED_PATHS = frozenset({"verifiers/rust/target"})
SKIPPED_DIR_SUFFIXES = (".egg-info",)

# --------------------------------------------------------------------------- #
# Lock files and packages (closed lists)
# --------------------------------------------------------------------------- #

PY_MANIFEST = "verifiers/python/pyproject.toml"
PY_CONSTRAINTS = "verifiers/python/constraints.txt"
PY_LOCK = "verifiers/python/requirements-ci.txt"
RS_LOCK = "verifiers/rust/Cargo.lock"
RS_VERIFIER_PACKAGE = "hyphaweave-verify"
RS_WORKSPACE_PACKAGES = frozenset({"hyphaweave-verify", "hyphaweave-verify-rs"})
LOCK_FILES = (PY_CONSTRAINTS, PY_LOCK, RS_LOCK)
LOCK_NAME = re.compile(
    r"^(Cargo\.lock|poetry\.lock|uv\.lock|pdm\.lock|Pipfile\.lock|pylock.*\.toml|"
    r"constraints.*\.txt|requirements.*\.txt|package-lock\.json|yarn\.lock|"
    r"pnpm-lock\.yaml|go\.sum)$"
)
#: Suffixes of code this tool has no scanner for. ``.sh`` and similar would be needed first.
UNSCANNED_CODE = frozenset(
    ".c .cc .cpp .h .hpp .go .js .mjs .cjs .ts .tsx .java .kt .swift .rb .pl .php .sh .bash "
    ".zsh .ps1 .pyx .pyi .ipynb .cs .m .mm .zig .so .dylib .dll .wasm".split()
)

#: Packages that carry out cryptography or are part of doing so.
CRYPTO_PYPI = {
    "cryptography": "OpenSSL-backed primitives and X.509",
    "pycryptodome": "SLH-DSA (FIPS 205)",
    "asn1crypto": "ASN.1 structures of RFC 3161 and CMS; no primitive",
}
CRYPTO_CARGO = {
    "sha2": "SHA-2",
    "curve25519-dalek": "Edwards25519 group and scalar arithmetic",
    "rsa": "RSA PKCS #1 v1.5 verification",
    "p256": "ECDSA P-256 verification",
    "p384": "ECDSA P-384 verification",
    "signature": "signature traits",
    "ml-dsa": "ML-DSA (FIPS 204)",
    "slh-dsa": "SLH-DSA (FIPS 205)",
    "crypto-bigint": "constant-time big integers",
    "crypto-common": "traits",
    "crypto-primes": "prime generation (transitive, not called)",
    "ctutils": "constant-time helpers",
    "cmov": "constant-time helpers",
    "curve25519-dalek-derive": "procedural macro",
    "digest": "digest traits",
    "ecdsa": "ECDSA",
    "elliptic-curve": "elliptic-curve traits",
    "ff": "finite-field traits",
    "fiat-crypto": "field arithmetic",
    "group": "group traits",
    "hmac": "HMAC (transitive, not called)",
    "keccak": "Keccak permutation (inside ML-DSA and SLH-DSA)",
    "module-lattice": "lattice arithmetic (inside ML-DSA)",
    "pkcs1": "key encoding",
    "pkcs8": "key encoding",
    "primefield": "finite-field arithmetic",
    "primeorder": "curve arithmetic",
    "rand_core": "random number traits (no generator enabled)",
    "rfc6979": "deterministic ECDSA nonces (transitive, signing only)",
    "sec1": "key encoding",
    "shake": "SHAKE (inside ML-DSA and SLH-DSA)",
    "spki": "key encoding",
    "sponge-cursor": "sponge state (inside SHAKE)",
    "subtle": "constant-time helpers",
    "wnaf": "scalar multiplication",
    "zeroize": "memory wiping",
}
OTHER_PYPI = frozenset(
    """attrs binaryornot boolean-py cachecontrol certifi cffi charset-normalizer click colorama
    cyclonedx-python-lib defusedxml filelock idna iniconfig jinja2 jsonschema
    jsonschema-specifications license-expression markdown-it-py markupsafe mdurl msgpack
    packageurl-python packaging pip pip-api pip-audit pip-requirements-parser platformdirs pluggy
    py-serializable pycparser pygments pyparsing pytest python-debian referencing requests reuse
    rich rpds-py setuptools sortedcontainers tomli tomli-w tomlkit typing-extensions
    urllib3""".split()
)
OTHER_CARGO = frozenset(
    """adler2 autocfg base16ct base64ct block-buffer cfg-if const-oid cpubits cpufeatures der
    generic-array hybrid-array libc miniz_oxide num-traits pem-rfc7468 proc-macro2 quote
    rustc_version semver serde serde_core serde_derive serdect syn typenum unicode-ident
    version_check zerocopy zerocopy-derive hyphaweave-verify hyphaweave-verify-rs""".split()
)

#: Import name -> locked package, for Python modules that touch cryptography.
PY_CRYPTO_MODULES = {
    "cryptography": "cryptography",
    "Crypto": "pycryptodome",
    "asn1crypto": "asn1crypto",
    "hashlib": "hashlib",
    "_hashlib": "hashlib",
}
#: Standard-library modules that would add cryptography the policy does not know.
PY_REFUSED_STDLIB = frozenset({"hmac", "ssl", "secrets", "crypt", "_ssl", "_sha1", "_md5", "_sha2",
                               "_sha3", "_blake2"})
PY_OTHER_MODULES = frozenset(
    {"attr", "attrs", "cyclonedx", "jsonschema", "jsonschema_specifications", "packaging",
     "pytest", "referencing", "rpds", "setuptools", "typing_extensions"}
)

# --------------------------------------------------------------------------- #
# Symbols -> algorithms
# --------------------------------------------------------------------------- #

COMPOSITE = "id-MLDSA65-Ed25519-SHA512"
RSA = "RSA-PKCS1-v1_5"
_HASH_NAMES = {
    "md5": "MD5", "sha1": "SHA-1", "sha224": "SHA-224", "sha256": "SHA-256",
    "sha384": "SHA-384", "sha512": "SHA-512", "sha512_224": "SHA-512/224",
    "sha512_256": "SHA-512/256", "sha3_224": "SHA3-224", "sha3_256": "SHA3-256",
    "sha3_384": "SHA3-384", "sha3_512": "SHA3-512", "shake_128": "SHAKE128",
    "shake_256": "SHAKE256", "shake128": "SHAKE128", "shake256": "SHAKE256",
    "blake2b": "BLAKE2b", "blake2s": "BLAKE2s", "blake3": "BLAKE3", "sm3": "SM3",
    "ripemd160": "RIPEMD-160",
}
_CURVES = {"SECP192R1": "ECDSA-P192", "SECP224R1": "ECDSA-P224", "SECP256R1": "ECDSA-P256",
           "SECP384R1": "ECDSA-P384", "SECP521R1": "ECDSA-P521", "SECP256K1": "ECDSA-secp256k1"}
#: Curve names in the spelling that ``cryptography`` reports at run time.
CURVE_STRINGS = {name.lower(): algorithm for name, algorithm in _CURVES.items()}
#: Curve names of pycryptodome; looked for only in files that import its ECC module.
ECC_STRINGS = {"P-192": "ECDSA-P192", "P-224": "ECDSA-P224", "P-256": "ECDSA-P256",
               "P-384": "ECDSA-P384", "P-521": "ECDSA-P521", "Ed25519": "Ed25519",
               "Ed448": "Ed448", "Curve25519": "X25519", "Curve448": "X448"}
#: The RFC 10073 signature label, written so that this file does not contain it.
LABEL_STRINGS = {"COMPSIG-" + "MLDSA65-Ed25519-SHA512": COMPOSITE}

#: A command name that would move cryptography out of the scanned code.
COMMAND_STRINGS = frozenset({"open" + "ssl"})

#: Module prefixes (longest match first). ``None``: no algorithm of its own.
#: ``*family``: the symbol does not name a parameter set; the file must name one.
PY_PREFIXES: dict[str, str | None] = {
    "cryptography": None,
    "cryptography.hazmat": "?",
    "cryptography.hazmat.primitives": None,
    "cryptography.hazmat.primitives.serialization": None,
    "cryptography.hazmat.primitives.asymmetric": None,
    "cryptography.hazmat.primitives.asymmetric.utils": None,
    "cryptography.hazmat.primitives.asymmetric.types": None,
    "cryptography.hazmat.primitives.asymmetric.ed25519": "Ed25519",
    "cryptography.hazmat.primitives.asymmetric.rsa": RSA,
    "cryptography.hazmat.primitives.asymmetric.padding": "?",
    "cryptography.hazmat.primitives.asymmetric.padding.PKCS1v15": RSA,
    "cryptography.hazmat.primitives.asymmetric.ec": "*family",
    "cryptography.hazmat.primitives.asymmetric.mldsa": "*mldsa",
    "cryptography.hazmat.primitives.hashes": "*hash",
    "cryptography.fernet": "?",
    "Crypto": "?",
    "Crypto.PublicKey": None,
    "Crypto.Signature": None,
    "Crypto.Hash": "*hash",
    "Crypto.PublicKey.SLHDSA": "*slhdsa",
    "Crypto.Signature.slhdsa": "*slhdsa",
    "Crypto.PublicKey.MLDSA": "*mldsa",
    "Crypto.Signature.mldsa": "*mldsa",
    "Crypto.PublicKey.Hybrid": "*hybrid",
    "Crypto.Signature.composite": "*hybrid",
    "Crypto.PublicKey.RSA": RSA,
    "Crypto.Signature.pkcs1_15": RSA,
    "Crypto.Signature.pss": "RSA-PSS",
    "Crypto.PublicKey.ECC": "*family",
    "Crypto.Signature.DSS": "*family",
    "asn1crypto": None,
    "hashlib": "*hash",
    "_hashlib": "?",
}
_NEUTRAL_HASH_SYMBOLS = frozenset(
    {"Hash", "HashAlgorithm", "HashContext", "new", "file_digest", "algorithms_available",
     "algorithms_guaranteed"}
)
_SLHDSA_SET = re.compile(r"SLH[-_]DSA[-_](SHA2|SHAKE)[-_](\w+)", re.ASCII)
_MLDSA_SET = re.compile(r"ML[-_]?DSA[-_]?(44|65|87)", re.ASCII)
_HYBRID_SET = re.compile(r"ML(?:DSA|KEM)\d+[-_]\w[\w-]*", re.ASCII)
_FAMILIES = {"*family": ("ECDSA-", "ec"), "*mldsa": ("ML-DSA-", "ML-DSA"),
             "*slhdsa": ("SLH-DSA-", "SLH-DSA"), "*hybrid": ("id-", "composite")}

RS_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
RS_RULES: tuple[tuple[re.Pattern[str], str | None, str], ...] = tuple(
    (re.compile(pattern, re.ASCII), algorithm, library)
    for pattern, algorithm, library in (
        (r"\bSha1\b|\bsha1::", "SHA-1", "sha1"),
        (r"\bMd5\b|\bmd5::", "MD5", "md5"),
        (r"\bSha224\b", "SHA-224", "sha2"),
        (r"\bSha256\b", "SHA-256", "sha2"),
        (r"\bSha384\b", "SHA-384", "sha2"),
        (r"\bSha512\b", "SHA-512", "sha2"),
        (r"\bSha512_(?:224|256)\b", "SHA-512/t", "sha2"),
        (r"\bSha3_\d+\b|\bsha3::", "SHA-3", "sha3"),
        (r"\bShake(?:128|256)\b", "SHAKE", "shake"),
        (r"\b[Bb]lake(?:2|3)\w*\b", "BLAKE", "blake"),
        (r"\bhmac::|\bHmac\b", "HMAC", "hmac"),
        (r"\bcurve25519_dalek::|\bed25519_dalek::", "Ed25519", "curve25519-dalek"),
        # Without the crate name: ``use rsa::{pss::VerifyingKey}`` splits the path.
        (r"\bpss\b|\bPss\w*\b", "RSA-PSS", "rsa"),
        (r"\boaep\b|\bOaep\w*\b|\bPkcs1v15Encrypt\b", "RSA-encryption", "rsa"),
        (r"\becdh\b|\bdiffie_hellman\b|\bEphemeralSecret\b", "ECDH", "elliptic-curve"),
        (r"\bmontgomery::|\bMontgomeryPoint\b|\bx25519\w*::", "X25519", "curve25519-dalek"),
        (r"\brsa::(?!pss\b|oaep\b|Pss|Oaep|Pkcs1v15Encrypt\b)", RSA, "rsa"),
        (r"\bp256::", "ECDSA-P256", "p256"),
        (r"\bp384::", "ECDSA-P384", "p384"),
        (r"\bp521::", "ECDSA-P521", "p521"),
        (r"\bk256::", "ECDSA-secp256k1", "k256"),
        (r"\bMlDsa44\b", "ML-DSA-44", "ml-dsa"),
        (r"\bMlDsa65\b", "ML-DSA-65", "ml-dsa"),
        (r"\bMlDsa87\b", "ML-DSA-87", "ml-dsa"),
        (r"\bSha2_192s\b", "SLH-DSA-SHA2-192s", "slh-dsa"),
        (r"\b(?:Sha2|Shake)_?(?:128s|128f|192f|256s|256f)\b|\bShake_?192s\b", "SLH-DSA-other",
         "slh-dsa"),
        (r"\bml_kem::|\bMlKem\w+\b", "ML-KEM", "ml-kem"),
    )
)
#: Crates whose use must come with a named parameter set in the same file.
RS_FAMILIES = {"ml_dsa": "ml-dsa", "slh_dsa": "slh-dsa"}
_FAMILY_ALGORITHMS = {"ml_dsa": ("ML-DSA-",), "slh_dsa": ("SLH-DSA-",)}

# --------------------------------------------------------------------------- #
# Purpose of a use, by path. The first row whose pattern matches the path and that
# names the algorithm decides. No row: the use fails.
# --------------------------------------------------------------------------- #

_V2_TIME = {
    "SHA-256": ("timestamp",), "SHA-384": ("timestamp", "v2-digest"),
    "SHA-512": ("timestamp",), RSA: ("timestamp-authority-verification",),
    "ECDSA-P256": ("timestamp-authority-verification",),
    "ECDSA-P384": ("timestamp-authority-verification",),
    "ML-DSA-65": ("v2-timestamp-authority",),
}
_V2 = {
    COMPOSITE: ("v2-signature",),
    "SLH-DSA-SHA2-192s": ("v2-recovery", "v2-fallback-signature"),
    "ML-DSA-65": ("composite-component",), "Ed25519": ("composite-component",),
    "SHA-384": ("v2-digest", "v2-key-id"), "SHA-512": ("composite-prehash",),
}
#: The single v2 module that calls the libraries, for signatures and for receipts.
_V2_SUITES = {
    name: tuple(dict.fromkeys((*_V2.get(name, ()), *_V2_TIME.get(name, ()))))
    for name in (*_V2, *(key for key in _V2_TIME if key not in _V2))
}
_V1_TIME = {
    "SHA-256": ("v1-verification", "timestamp"), "SHA-384": ("timestamp",),
    "SHA-512": ("timestamp",), RSA: ("timestamp-authority-verification",),
    "ECDSA-P256": ("timestamp-authority-verification",),
    "ECDSA-P384": ("timestamp-authority-verification",),
}
_V1 = {"SHA-256": ("v1-verification",), "Ed25519": ("v1-verification",)}
_ED = {**_V1, "SHA-512": ("ed25519-internal",)}
_FILES = {"SHA-256": ("file-manifest",)}

PURPOSE_RULES: tuple[tuple[str, dict[str, tuple[str, ...]]], ...] = (
    # -- weave-record/2 -------------------------------------------------------
    ("verifiers/python/hyphaweave_verify/v2/receipts.py", _V2_TIME),
    ("verifiers/python/hyphaweave_verify/v2/evidence.py", _V2_TIME),
    ("verifiers/rust/hyphaweave-verify/src/v2/receipt.rs", _V2_TIME),
    ("verifiers/rust/hyphaweave-verify/src/v2/evidence.rs", _V2_TIME),
    ("verifiers/python/hyphaweave_verify/v2/suites.py", _V2_SUITES),
    ("verifiers/rust/hyphaweave-verify/src/v2/suites.rs", _V2_SUITES),
    ("verifiers/python/hyphaweave_verify/v2/*", _V2),
    ("verifiers/rust/hyphaweave-verify/src/v2/*", _V2),
    ("tools/v2/*", {**_V2_SUITES, "SHA-256": ("file-manifest", "timestamp")}),
    # -- gate tools -----------------------------------------------------------
    ("tools/crypto_inventory.py", _FILES),
    ("tools/check_secrets.py", _FILES),
    ("tools/check_frozen.py", _FILES),
    # -- weave-record/1 -------------------------------------------------------
    ("verifiers/python/hyphaweave_verify/timestamps.py", _V1_TIME),
    ("verifiers/python/hyphaweave_verify/ed25519.py", _ED),
    ("verifiers/python/hyphaweave_verify/*", _V1),
    ("verifiers/rust/hyphaweave-verify/src/timestamp.rs", _V1_TIME),
    ("verifiers/rust/hyphaweave-verify/src/ed25519.rs", _ED),
    ("verifiers/rust/hyphaweave-verify/src/*", _V1),
    ("verifiers/python/tests/*v2*", _V2_SUITES),
    ("verifiers/rust/hyphaweave-verify/tests/*v2*", _V2_SUITES),
    ("verifiers/python/tests/*", {**_V1_TIME, **_ED}),
    ("verifiers/rust/*/tests/*", {**_V1_TIME, **_ED}),
    ("verifiers/rust/scripts/*", _ED),
    ("tools/*", {**_V1_TIME, **_ED}),
)


@dataclass(frozen=True)
class Computed:
    """Places that choose a hash by a computed name, which a static scan cannot read.

    The possible names were established by reading the code. The number of places is
    pinned, so a further one fails until it has been read as well.
    """

    sites: int
    algorithms: tuple[str, ...]
    basis: str


COMPUTED: dict[str, Computed] = {
    "verifiers/python/hyphaweave_verify/v2/evidence.py": Computed(
        2, ("SHA-384", "SHA-512"),
        "attestation entries whose member hash passed the schema (sha384 or sha512)",
    ),
    "verifiers/python/hyphaweave_verify/v2/receipts.py": Computed(
        2, ("SHA-256", "SHA-384", "SHA-512"),
        "names from the closed table suites.HASH_OIDS",
    ),
    "tools/v2/common.py": Computed(1, ("SHA-384", "SHA-512"), "imprint() of section 9.2"),
    "tools/v2/tsa.py": Computed(
        3, ("SHA-256", "SHA-384", "SHA-512"),
        "receipt variants of the generator; SHA-1 is imported by name and excepted below",
    ),
    "verifiers/python/tests/v2_material.py": Computed(
        5, ("SHA-256", "SHA-384", "SHA-512"),
        "receipts and evidence values that the tests build; the tests pass no other name",
    ),
}


@dataclass(frozen=True)
class PolicyException:
    """A use outside the policy that is known, explained and pinned to its exact extent."""

    path: str
    algorithm: str
    uses: int
    reason: str


_TEST_RECEIPT = (
    "Builds negative weave-record/2 test receipts that a verifier must refuse because of this "
    "algorithm. No verifier uses it."
)
_TEST_KEY = "Derives public test keys from their names. No verifier uses it and nothing relies on it."
EXCEPTIONS: tuple[PolicyException, ...] = (
    PolicyException(
        "tools/gen_vectors_extra.py", "SHA-1", 1,
        "Builds a negative weave-record/1 test receipt whose ESS signingCertificate (version 1) "
        "attribute is defined with SHA-1. The vector must be refused; nothing relies on the hash.",
    ),
    PolicyException(
        "verifiers/python/hyphaweave_verify/timestamps.py", "ECDSA-P521", 1,
        "The weave-record/1 Python verifier carries the P-521 group order and has no curve "
        "allowlist for RFC 3161 signers. Version 1 behaviour is frozen, so this is recorded, "
        "not approved. weave-record/2 refuses every curve except P-256 and P-384.",
    ),
    PolicyException("tools/v2/tsa.py", "SHA-1", 2, _TEST_RECEIPT),
    PolicyException("tools/v2/tsa.py", "RSA-PSS", 2, _TEST_RECEIPT),
    PolicyException("tools/v2/tsa.py", "ECDSA-P521", 1, _TEST_RECEIPT),
    PolicyException("tools/v2/tsa.py", "SHAKE256", 1, _TEST_KEY),
    PolicyException("tools/v2/build.py", "SHAKE256", 1, _TEST_KEY),
    PolicyException("verifiers/python/tests/v2_material.py", "SHAKE256", 1, _TEST_KEY),
    PolicyException(
        "verifiers/python/tests/test_v2_evidence.py", "ECDSA-P521", 1,
        "Creates a receipt signer key on a curve that weave-record/2 refuses; the test requires "
        "E_TS_ALGORITHM. No verifier uses it.",
    ),
)

# --------------------------------------------------------------------------- #
# Description of algorithms for the CBOM
# --------------------------------------------------------------------------- #

#: name -> (primitive, parameter set, curve, functions, classical bits, NIST category)
ALGORITHM_FACTS: dict[str, tuple[str, str | None, str | None, tuple[str, ...], int | None,
                                 int | None]] = {
    COMPOSITE: ("signature", "ML-DSA-65 + Ed25519 + SHA-512", None, ("verify",), None, 3),
    "SLH-DSA-SHA2-192s": ("signature", "SLH-DSA-SHA2-192s", None, ("verify",), 192, 3),
    "ML-DSA-65": ("signature", "65", None, ("verify",), 192, 3),
    "Ed25519": ("signature", None, "edwards25519", ("verify",), 128, 0),
    RSA: ("signature", None, None, ("verify",), None, 0),
    "ECDSA-P256": ("signature", None, "nist/P-256", ("verify",), 128, 0),
    "ECDSA-P384": ("signature", None, "nist/P-384", ("verify",), 192, 0),
    "ECDSA-P521": ("signature", None, "nist/P-521", ("verify",), 256, 0),
    "SHA-256": ("hash", "256", None, ("digest",), 128, 2),
    "SHA-384": ("hash", "384", None, ("digest",), 192, 4),
    "SHA-512": ("hash", "512", None, ("digest",), 256, 5),
    "SHAKE256": ("xof", "256", None, ("digest",), 256, 5),
    "RSA-PSS": ("signature", None, None, ("sign",), None, 0),
    "SHA-1": ("hash", "160", None, ("digest",), None, 0),
}


@dataclass(frozen=True)
class Use:
    """One (file, algorithm, library) with the symbols that show it."""

    path: str
    algorithm: str
    library: str
    symbols: tuple[str, ...]
    count: int


@dataclass
class Scan:
    uses: list[Use] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    #: (module, path) for every cryptographic import, with or without an algorithm.
    imports: set[tuple[str, str]] = field(default_factory=set)


# --------------------------------------------------------------------------- #
# Files
# --------------------------------------------------------------------------- #


def iter_files(repo: Path) -> Iterator[Path]:
    for root in SCAN_ROOTS:
        base = repo / root
        if not base.is_dir():
            continue
        stack = [base]
        while stack:
            for entry in sorted(stack.pop().iterdir()):
                if entry.is_symlink():
                    yield entry
                elif entry.is_dir():
                    if (entry.name in SKIPPED_DIRS or entry.name.endswith(SKIPPED_DIR_SUFFIXES)
                            or entry.relative_to(repo).as_posix() in SKIPPED_PATHS):
                        continue
                    stack.append(entry)
                else:
                    yield entry


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# --------------------------------------------------------------------------- #
# Python scanner
# --------------------------------------------------------------------------- #


class _Python(ast.NodeVisitor):
    def __init__(self, rel: str, local_modules: frozenset[str]) -> None:
        self.rel = rel
        self.local = local_modules
        self.names: dict[str, str] = {}
        self.found: dict[tuple[str, str], list[str]] = {}
        self.families: set[str] = set()
        self.problems: list[str] = []
        self.modules: set[str] = set()
        self.ecc_strings = False
        #: Lines where the algorithm is chosen by a value, not named.
        self.computed: list[tuple[int, str]] = []

    # -- imports --

    def _module(self, dotted: str, line: int) -> None:
        root = dotted.split(".")[0]
        if root in PY_CRYPTO_MODULES:
            self.modules.add(dotted)
            return
        if root in PY_REFUSED_STDLIB:
            self.problems.append(
                f"{self.rel}:{line}: import of {dotted!r}: a cryptographic standard-library module "
                "that the inventory does not cover"
            )
            return
        if root in PY_OTHER_MODULES or root in self.local or root in sys.stdlib_module_names:
            return
        self.problems.append(
            f"{self.rel}:{line}: import of {dotted!r}: not classified in tools/crypto_inventory.py"
        )

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self._module(alias.name, node.lineno)
            bound = alias.asname or alias.name.split(".")[0]
            self.names[bound] = alias.name if alias.asname else bound
            if alias.name.split(".")[0] in PY_CRYPTO_MODULES:
                self._symbol(alias.name, node.lineno)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.level or node.module is None:
            return
        self._module(node.module, node.lineno)
        crypto = node.module.split(".")[0] in PY_CRYPTO_MODULES
        for alias in node.names:
            dotted = f"{node.module}.{alias.name}"
            if crypto and alias.name == "*":
                self.problems.append(f"{self.rel}:{node.lineno}: star import from {node.module!r}")
                continue
            self.names[alias.asname or alias.name] = dotted
            if crypto:
                self._symbol(dotted, node.lineno)

    # -- references --

    def _dotted(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            return self.names.get(node.id)
        if isinstance(node, ast.Attribute):
            base = self._dotted(node.value)
            return None if base is None else f"{base}.{node.attr}"
        if isinstance(node, ast.Call):
            called = node.func
            name = called.id if isinstance(called, ast.Name) else (self._dotted(called) or "")
            if name in ("__import__", "importlib.import_module") and node.args:
                return self._dynamic_module(node)
        return None

    @staticmethod
    def _prefix(node: ast.AST) -> tuple[str, bool] | None:
        """The constant beginning of a string expression, and whether it is all of it."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value, True
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = _Python._prefix(node.left)
            return None if left is None else (left[0], False)
        if isinstance(node, ast.JoinedStr) and node.values:
            left = _Python._prefix(node.values[0])
            return None if left is None else (left[0], False)
        return None

    def _dynamic_module(self, node: ast.Call) -> str | None:
        prefix = self._prefix(node.args[0])
        if prefix and prefix[1]:
            return prefix[0]
        if prefix and "." in prefix[0] and prefix[0].split(".")[0] in self.local:
            return prefix[0].split(".")[0]
        return "?dynamic"

    def visit_Attribute(self, node: ast.Attribute) -> None:
        dotted = self._dotted(node)
        if dotted is not None and dotted.split(".")[0] in PY_CRYPTO_MODULES:
            self._symbol(dotted, node.lineno)
            inner: ast.AST = node
            while isinstance(inner, ast.Attribute):
                inner = inner.value
            if isinstance(inner, ast.Call):
                self.visit_Call(inner)
            return
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        dotted = self.names.get(node.id)
        if isinstance(node.ctx, ast.Load) and dotted and dotted.split(".")[0] in PY_CRYPTO_MODULES:
            self._symbol(dotted, node.lineno)

    def visit_Call(self, node: ast.Call) -> None:
        function = self._dotted(node.func) or (
            node.func.id if isinstance(node.func, ast.Name) else ""
        )
        if function in ("__import__", "importlib.import_module"):
            module = self._dynamic_module(node) if node.args else "?dynamic"
            if module == "?dynamic":
                self.problems.append(f"{self.rel}:{node.lineno}: import of a computed module name")
            elif module is not None:
                self._module(module, node.lineno)
        elif function == "getattr" and node.args:
            target = self._dotted(node.args[0])
            if target and target.split(".")[0] in PY_CRYPTO_MODULES:
                name = self._prefix(node.args[1]) if len(node.args) > 1 else None
                if name and name[1]:
                    self._symbol(f"{target}.{name[0]}", node.lineno)
                else:
                    self.computed.append((node.lineno, f"getattr({target}, ...)"))
        elif function in ("hashlib.new", "hashlib.file_digest", "hashlib.pbkdf2_hmac"):
            index = 1 if function.endswith("file_digest") else 0
            argument = node.args[index] if len(node.args) > index else None
            name = self._prefix(argument) if argument is not None else None
            if function.endswith("pbkdf2_hmac"):
                self._add("PBKDF2", "hashlib", "pbkdf2_hmac")
            elif name and name[1]:
                self._add(_HASH_NAMES.get(name[0].lower().replace("-", ""), name[0]), "hashlib",
                          f"{function}({name[0]!r})")
            elif argument is None or self._dotted(argument) is None:
                self.computed.append((node.lineno, f"{function}(...)"))
        self._computed_set(node.func, node.args[0] if node.args else None, node.lineno)
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        if not isinstance(node.value, (str, bytes)):
            return
        text = node.value if isinstance(node.value, str) else node.value.decode("latin-1")
        if text.rsplit("/", 1)[-1] in COMMAND_STRINGS:
            self.problems.append(f"{self.rel}:{node.lineno}: names the program {text!r}: "
                                 "cryptography outside the scanned code")
        if text in CURVE_STRINGS:
            self._add(CURVE_STRINGS[text], "cryptography", f"{text!r}")
        elif text in ECC_STRINGS and self.ecc_strings:
            self._add(ECC_STRINGS[text], "pycryptodome", f"{text!r}")
        elif text in LABEL_STRINGS:
            self._add(LABEL_STRINGS[text], "composition", "RFC 10073 label")

    def visit_BinOp(self, node: ast.BinOp) -> None:
        # The field prime 2**255 - 19: curve arithmetic written in this repository.
        if isinstance(node.op, ast.Sub) and ast.unparse(node).replace(" ", "") == "2**255-19":
            self._add("Ed25519", "in-tree", "field prime 2**255 - 19")
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        self._computed_set(node.value, node.slice, node.lineno)
        self.generic_visit(node)

    def _computed_set(self, target: ast.AST, argument: ast.AST | None, line: int) -> None:
        """``ParamSet("...")`` and ``ParamSet["..."]`` must name a constant set."""
        dotted = self._dotted(target) or ""
        if not (dotted.startswith("Crypto.") and dotted.endswith(".ParamSet")):
            return
        name = self._prefix(argument) if argument is not None else None
        if name and name[1]:
            self._symbol(f"{dotted}.{name[0]}", line)
        else:
            self.computed.append((line, f"{dotted}(...)"))

    # -- classification --

    def _add(self, algorithm: str, library: str, symbol: str) -> None:
        self.found.setdefault((algorithm, library), []).append(symbol)

    def _symbol(self, dotted: str, line: int) -> None:
        library = PY_CRYPTO_MODULES[dotted.split(".")[0]]
        parts = dotted.split(".")
        for length in range(len(parts), 0, -1):
            prefix = ".".join(parts[:length])
            if prefix in PY_PREFIXES:
                rule, rest = PY_PREFIXES[prefix], parts[length:]
                break
        else:  # pragma: no cover - every crypto root has a row
            raise AssertionError(dotted)
        if rule is None:
            # Below a neutral package only listed modules are known.
            if prefix in ("cryptography.hazmat.primitives", "Crypto.PublicKey", "Crypto.Signature",
                          "cryptography.hazmat.primitives.asymmetric") and rest:
                self.problems.append(f"{self.rel}:{line}: unknown cryptographic module {dotted}")
            return
        if rule == "?":
            if rest:
                self.problems.append(f"{self.rel}:{line}: unapproved or unknown symbol {dotted}")
            return
        # A signature module works with a key object, and the key module names the set.
        if rule[0] == "*" and rule != "*hash" and not dotted.startswith("Crypto.Signature."):
            self.families.add(rule)
        symbol = rest[0] if rest else ""
        below = ".".join(rest)
        if rule == "*hash":
            name = symbol.lower()
            if name in _HASH_NAMES:
                self._add(_HASH_NAMES[name], library, f"{parts[length - 1]}.{symbol}")
            elif symbol and symbol not in _NEUTRAL_HASH_SYMBOLS:
                self.problems.append(f"{self.rel}:{line}: unknown hash symbol {dotted}")
        elif rule == "*family":
            self.ecc_strings |= dotted.startswith("Crypto.PublicKey.ECC")
            if symbol in _CURVES:
                self._add(_CURVES[symbol], library, f"ec.{symbol}")
            elif symbol == "ECDH" or symbol.startswith(("SECT", "Brainpool")):
                self._add(symbol, library, f"ec.{symbol}")
        elif rule == "*mldsa":
            level = _MLDSA_SET.search(below)
            if level:
                self._add(f"ML-DSA-{level.group(1)}", library, below)
        elif rule == "*slhdsa":
            chosen = _SLHDSA_SET.search(below)
            if chosen:
                name = f"SLH-DSA-{chosen.group(1)}-{chosen.group(2).replace('_', '-')}"
                self._add(name, library, below)
        elif rule == "*hybrid":
            chosen = _HYBRID_SET.search(below)
            if chosen:
                name = chosen.group(0).upper().replace("_", "-")
                self._add(COMPOSITE if name == COMPOSITE[3:].upper() else f"id-{name}", library,
                          below)
        else:
            self._add(rule, library, symbol or parts[-1])


def scan_python(rel: str, text: str, local_modules: frozenset[str]) -> Scan:
    scan = Scan()
    try:
        tree = ast.parse(text, filename=rel)
    except (SyntaxError, ValueError) as exc:
        scan.problems.append(f"{rel}: cannot be parsed: {exc}")
        return scan
    visitor = _Python(rel, local_modules)
    # Imports first: a name can be used above its import, and string constants
    # name a parameter set only in files that import the family.
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            visitor.visit(node)
    visitor.found.clear()
    visitor.problems.clear()
    visitor.visit(tree)
    for (algorithm, library), symbols in visitor.found.items():
        scan.uses.append(Use(rel, algorithm, library, tuple(sorted(set(symbols))), len(symbols)))
    named = {algorithm for algorithm, _ in visitor.found}
    for family, (start, title) in _FAMILIES.items():
        if family in visitor.families and not any(name.startswith(start) for name in named):
            scan.problems.append(
                f"{rel}: uses the {title} module but names no parameter set or curve"
            )
    scan.problems.extend(visitor.problems)
    declared = COMPUTED.get(rel)
    if len(visitor.computed) != (declared.sites if declared else 0):
        scan.problems.append(
            f"{rel}: {len(visitor.computed)} places choose an algorithm by a computed name, "
            f"{declared.sites if declared else 0} are declared in COMPUTED: "
            + ", ".join(f"line {line} {what}" for line, what in visitor.computed)
        )
    if declared:
        scan.uses.extend(
            Use(rel, algorithm, "hashlib", ("chosen by name",), declared.sites)
            for algorithm in declared.algorithms
        )
    scan.imports = {(module, rel) for module in visitor.modules}
    return scan


# --------------------------------------------------------------------------- #
# Rust scanner
# --------------------------------------------------------------------------- #

_RS_SKIP = re.compile(
    r"""(?P<line>//[^\n]*)
      | (?P<block>/\*)
      | (?P<raw>\bb?r(?P<hashes>\#*)".*?"(?P=hashes))
      | (?P<string>b?"(?:\\.|[^"\\])*")
      | (?P<char>'(?:\\(?:u\{[^}]*\}|x[0-9a-fA-F]{2}|.)|[^'\\\n])')""",
    re.VERBOSE | re.DOTALL,
)


def rust_code(text: str) -> tuple[str, list[str]]:
    """Return *text* without comments and literals, and the string literals."""
    out: list[str] = []
    strings: list[str] = []
    position = 0
    while True:
        match = _RS_SKIP.search(text, position)
        if match is None:
            out.append(text[position:])
            return "".join(out), strings
        out.append(text[position:match.start()])
        out.append(" ")
        position = match.end()
        if match.group("block"):
            depth = 1
            while depth and position < len(text):
                opened, closed = text.find("/*", position), text.find("*/", position)
                if closed < 0:
                    position = len(text)
                elif 0 <= opened < closed:
                    depth, position = depth + 1, opened + 2
                else:
                    depth, position = depth - 1, closed + 2
        elif match.group("raw") or match.group("string"):
            literal = match.group(0)
            strings.append(literal[literal.index('"') + 1 : literal.rindex('"')])


def scan_rust(rel: str, text: str) -> Scan:
    scan = Scan()
    code, strings = rust_code(text)
    # ``use x::{...}`` and paths may contain white space around ``::``.
    code = re.sub(r"\s*::\s*", "::", code)
    names: set[str] = set()
    for pattern, algorithm, library in RS_RULES:
        hits = [match.group(0).rstrip(":") for match in pattern.finditer(code)]
        if hits and algorithm is not None:
            names.add(algorithm)
            scan.uses.append(Use(rel, algorithm, library, tuple(sorted(set(hits))), len(hits)))
    for label, algorithm in LABEL_STRINGS.items():
        count = sum(1 for value in strings if value == label)
        if count:
            scan.uses.append(Use(rel, algorithm, "composition", ("RFC 10073 label",), count))
    for root in sorted({*RS_FAMILIES, "sha2", "curve25519_dalek", "rsa", "p256", "p384",
                        "signature"}):
        if re.search(rf"\b{root}::|\buse {root}\b", code):
            scan.imports.add((root, rel))
            starts = _FAMILY_ALGORITHMS.get(root)
            if starts and not any(name.startswith(starts) for name in names):
                scan.problems.append(f"{rel}: uses {root} but names no parameter set")
    if re.search(r"\bextern\s+(?:\"[^\"]*\"\s*)?\{|\bextern\s+crate\b", code):
        scan.problems.append(f"{rel}: extern block or extern crate: not covered by the scanner")
    if re.search(r"\b(?:sha2|rsa|p256|p384|ml_dsa|slh_dsa|curve25519_dalek)\s+as\s", code):
        scan.problems.append(f"{rel}: a cryptographic crate is renamed; use its own name")
    return scan


# --------------------------------------------------------------------------- #
# Lock files
# --------------------------------------------------------------------------- #


@dataclass
class Locks:
    python: dict[str, str] = field(default_factory=dict)
    #: (name, version) -> checksum or None
    cargo: dict[tuple[str, str], str | None] = field(default_factory=dict)
    #: direct dependency of the verifier crate -> version
    cargo_direct: dict[str, str] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)


def canonical_package(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _pins(path: Path) -> dict[str, str]:
    pins: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if re.match(r"\s*(#|--hash|$)", line):
            continue
        match = re.match(r"^([A-Za-z0-9._-]+)==([A-Za-z0-9.+!_-]+)\s*(?:;[^\\]*)?\\?\s*$", line)
        if not match:
            raise ValueError(f"line is not an exact pin: {line[:80]!r}")
        pins[canonical_package(match.group(1))] = match.group(2)
    return pins


def read_locks(repo: Path) -> Locks:
    locks = Locks()
    problems = locks.problems
    try:
        locks.python = _pins(repo / PY_LOCK)
        constraints = _pins(repo / PY_CONSTRAINTS)
        project = tomllib.loads((repo / PY_MANIFEST).read_text(encoding="utf-8"))["project"]
        lock = tomllib.loads((repo / RS_LOCK).read_text(encoding="utf-8"))
    except (OSError, ValueError, KeyError) as exc:
        problems.append(f"a lock file or manifest cannot be read: {exc}")
        return locks

    for name, version in sorted(constraints.items()):
        if locks.python.get(name) != version:
            problems.append(f"{PY_CONSTRAINTS}: {name}=={version} differs from {PY_LOCK}")
    declared = list(project.get("dependencies", []))
    for extra in project.get("optional-dependencies", {}).values():
        declared.extend(extra)
    for requirement in declared:
        name, separator, version = requirement.partition("==")
        if not separator or locks.python.get(canonical_package(name)) != version.strip():
            problems.append(f"{PY_MANIFEST}: {requirement!r} is not the version locked in {PY_LOCK}")
    for name in sorted(locks.python):
        if name not in CRYPTO_PYPI and name not in OTHER_PYPI:
            problems.append(f"{PY_LOCK}: package {name!r} is not classified")

    for package in lock.get("package", []):
        name, version = package["name"], package["version"]
        locks.cargo[(name, version)] = package.get("checksum")
        if name not in CRYPTO_CARGO and name not in OTHER_CARGO:
            problems.append(f"{RS_LOCK}: package {name!r} is not classified")
        source = package.get("source")
        if name in RS_WORKSPACE_PACKAGES:
            if source is not None:
                problems.append(f"{RS_LOCK}: package {name!r} comes from {source!r}")
        elif source != "registry+https://github.com/rust-lang/crates.io-index":
            # No source: a path dependency, which can replace a crate of the same name.
            problems.append(f"{RS_LOCK}: package {name!r} comes from {source!r}")
        elif not package.get("checksum"):
            problems.append(f"{RS_LOCK}: package {name!r} has no checksum")
    for package in lock.get("package", []):
        if package["name"] != RS_VERIFIER_PACKAGE:
            continue
        for dependency in package.get("dependencies", []):
            name, _, version = dependency.partition(" ")
            versions = [v for n, v in locks.cargo if n == name]
            locks.cargo_direct[name] = version.split(" ")[0] or versions[0]

    for path in iter_files(repo):
        rel = path.relative_to(repo).as_posix()
        if LOCK_NAME.match(path.name) and rel not in LOCK_FILES:
            problems.append(f"{rel}: lock file is not in the inventory")
        if path.name == "Cargo.toml":
            problems.extend(_cargo_manifest_problems(rel, path, locks))
    return locks


def _cargo_manifest_problems(rel: str, path: Path, locks: Locks) -> list[str]:
    manifest = tomllib.loads(path.read_text(encoding="utf-8"))
    problems = []

    def tables(node: dict[str, Any]) -> Iterator[dict[str, Any]]:
        for key, value in node.items():
            if key in ("dependencies", "dev-dependencies", "build-dependencies"):
                yield value
            elif key in ("workspace", "target") or key.startswith("cfg("):
                if isinstance(value, dict):
                    yield from tables(value)

    for table in tables(manifest):
        for name, spec in table.items():
            if isinstance(spec, dict) and "package" in spec:
                problems.append(f"{rel}: dependency {name!r} renames a package")
            if not any(locked == name for locked, _ in locks.cargo):
                problems.append(f"{rel}: dependency {name!r} is not in {RS_LOCK}")
    return problems


# --------------------------------------------------------------------------- #
# Policy
# --------------------------------------------------------------------------- #


def load_policy(repo: Path) -> dict[str, dict[str, Any]]:
    document = json.loads((repo / POLICY_REL).read_text(encoding="utf-8"))
    if document.get("default") != "prohibited":
        raise ValueError(f"{POLICY_REL}: default must be 'prohibited'")
    algorithms: dict[str, dict[str, Any]] = {}
    for entry in document["algorithms"]:
        if entry["id"] in algorithms:
            raise ValueError(f"{POLICY_REL}: {entry['id']} is listed twice")
        if entry["state"] not in ("approved", "legacy", "external", "prohibited"):
            raise ValueError(f"{POLICY_REL}: {entry['id']} has the unknown state {entry['state']}")
        algorithms[entry["id"]] = entry
    return algorithms


def purposes_of(rel: str, algorithm: str) -> tuple[str, ...]:
    for pattern, table in PURPOSE_RULES:
        if fnmatch.fnmatchcase(rel, pattern):
            # The first matching path decides alone: v2 code must not inherit v1 purposes.
            return table.get(algorithm, ())
    return ()


def judge(uses: Iterable[Use], policy: dict[str, dict[str, Any]]) -> list[str]:
    """Policy problems of *uses*, including stale or outgrown exceptions."""
    problems: list[str] = []
    counts: dict[tuple[str, str], int] = {}
    for use in uses:
        key = (use.path, use.algorithm)
        counts[key] = counts.get(key, 0) + use.count
    excepted = {(item.path, item.algorithm): item for item in EXCEPTIONS}
    for (path, algorithm), count in sorted(counts.items()):
        if (path, algorithm) in excepted:
            allowed = excepted[(path, algorithm)].uses
            if count != allowed:
                problems.append(f"{path}: {algorithm}: {count} uses, the exception covers {allowed}")
            continue
        entry = policy.get(algorithm)
        if entry is None:
            problems.append(f"{path}: {algorithm} is not in {POLICY_REL} (default: prohibited)")
        elif entry["state"] == "prohibited":
            problems.append(f"{path}: {algorithm} is prohibited by {POLICY_REL}")
        else:
            purposes = purposes_of(path, algorithm)
            if not purposes:
                problems.append(f"{path}: {algorithm} has no purpose in PURPOSE_RULES for this path")
            for purpose in purposes:
                if purpose not in entry["purposes"]:
                    problems.append(f"{path}: {algorithm} is not approved for {purpose!r}")
    return problems


def stale_exceptions(repo: Path, uses: Iterable[Use]) -> list[str]:
    present = {(use.path, use.algorithm) for use in uses}
    return [
        f"{item.path}: the exception for {item.algorithm} is stale"
        for item in EXCEPTIONS
        if (repo / item.path).is_file() and (item.path, item.algorithm) not in present
    ]


# --------------------------------------------------------------------------- #
# Inventory
# --------------------------------------------------------------------------- #


def scan_repository(repo: Path) -> Scan:
    total = Scan()
    files = list(iter_files(repo))
    local = {"hyphaweave_verify", "conftest"}
    for path in files:
        if path.suffix == ".py":
            local.add(path.stem)
            if path.name == "__init__.py":
                local.add(path.parent.name)
    # A file name must not make a cryptographic or unknown module look local.
    local -= set(PY_CRYPTO_MODULES) | PY_REFUSED_STDLIB
    for path in files:
        rel = path.relative_to(repo).as_posix()
        if path.is_symlink():
            total.problems.append(f"{rel}: symbolic link in the scanned tree")
        elif path.suffix in UNSCANNED_CODE:
            total.problems.append(f"{rel}: code in a language this tool does not scan")
        elif path.suffix in (".py", ".rs"):
            text = path.read_text(encoding="utf-8")
            part = (scan_python(rel, text, frozenset(local)) if path.suffix == ".py"
                    else scan_rust(rel, text))
            total.uses.extend(part.uses)
            total.problems.extend(part.problems)
            total.imports |= part.imports
    total.uses.sort(key=lambda use: (use.path, use.algorithm, use.library))
    return total


def _role(path: str) -> str:
    if path.startswith("tools/") or "/scripts/" in path:
        return "tool"
    return "test" if "/tests/" in path else "verifier"


def _properties(pairs: Iterable[tuple[str, str]]) -> list[dict[str, str]]:
    return [{"name": f"hyphaweave:{name}", "value": value} for name, value in pairs]


def build_inventory(repo: Path, scan: Scan, locks: Locks,
                    policy: dict[str, dict[str, Any]]) -> dict[str, Any]:
    direct_python = {PY_CRYPTO_MODULES[module.split(".")[0]] for module, path in scan.imports
                     if path.endswith(".py")}
    libraries: dict[str, dict[str, Any]] = {}
    library_ref: dict[tuple[str, str], str] = {}

    ref = "library/python-hashlib"
    libraries[ref] = {
        "type": "library", "bom-ref": ref, "name": "hashlib",
        "description": "Python standard library, normally backed by the interpreter's OpenSSL",
        "properties": _properties([
            ("ecosystem", "python-stdlib"), ("relation", "direct"),
            ("version", "not locked by this repository; CI uses the CPython 3.12 runtime"),
        ]),
    }
    library_ref[("py", "hashlib")] = ref
    for name, role in sorted(CRYPTO_PYPI.items()):
        version = locks.python.get(name)
        if version is None:
            continue
        ref = f"pkg:pypi/{name}@{version}"
        libraries[ref] = {
            "type": "library", "bom-ref": ref, "name": name, "version": version,
            "description": role, "purl": ref,
            "properties": _properties([
                ("ecosystem", "pypi"), ("locked-by", PY_LOCK),
                ("relation", "direct" if name in direct_python else "declared, not imported"),
            ]),
        }
        library_ref[("py", name)] = ref
    for (name, version), checksum in sorted(locks.cargo.items()):
        if name not in CRYPTO_CARGO:
            continue
        ref = f"pkg:cargo/{name}@{version}"
        direct = locks.cargo_direct.get(name) == version
        libraries[ref] = {
            "type": "library", "bom-ref": ref, "name": name, "version": version,
            "description": CRYPTO_CARGO[name], "purl": ref,
            **({"hashes": [{"alg": "SHA-256", "content": checksum}]} if checksum else {}),
            "properties": _properties([
                ("ecosystem", "cargo"), ("locked-by", RS_LOCK),
                ("relation", "direct" if direct else "transitive"),
            ]),
        }
        if direct:
            library_ref[("rs", name)] = ref

    grouped: dict[tuple[str, str], list[Use]] = {}
    exceptions = {(item.path, item.algorithm): item for item in EXCEPTIONS}
    for use in scan.uses:
        if (use.path, use.algorithm) in exceptions:
            grouped.setdefault((use.algorithm, "exception"), []).append(use)
            continue
        for purpose in purposes_of(use.path, use.algorithm):
            grouped.setdefault((use.algorithm, purpose), []).append(use)

    algorithms: list[dict[str, Any]] = []
    provides: dict[str, set[str]] = {}
    for (algorithm, purpose), uses in sorted(grouped.items()):
        entry = policy.get(algorithm, {})
        ref = f"crypto/{algorithm}/{purpose}"
        facts = ALGORITHM_FACTS.get(algorithm, ("unknown", None, None, ("unknown",), None, None))
        primitive, parameter, curve, functions, classical, quantum = facts
        properties: dict[str, Any] = {"primitive": primitive}
        if parameter:
            properties["parameterSetIdentifier"] = parameter
        if curve:
            properties["curve"] = curve
        properties["certificationLevel"] = ["none"]
        properties["cryptoFunctions"] = list(functions)
        if classical is not None:
            properties["classicalSecurityLevel"] = classical
        if quantum is not None:
            properties["nistQuantumSecurityLevel"] = quantum
        refs = set()
        for use in uses:
            language = "py" if use.path.endswith(".py") else "rs"
            found = library_ref.get((language, use.library))
            if found:
                refs.add(found)
                provides.setdefault(found, set()).add(ref)
        details = [
            ("purpose", purpose),
            ("policy-state", entry.get("state", "not in policy")),
            ("quantum-status", entry.get("quantum", "broken-by-crqc" if quantum == 0
                                          else "not in policy")),
        ]
        if entry.get("standard"):
            details.append(("standard", entry["standard"]))
        details.extend(("library", item) for item in sorted(refs))
        if purpose == "exception":
            details.extend(("exception-reason", exceptions[(use.path, algorithm)].reason)
                           for use in uses)
        algorithms.append({
            "type": "cryptographic-asset", "bom-ref": ref, "name": algorithm,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": properties},
            "evidence": {"occurrences": [
                {"location": use.path, "symbol": ", ".join(use.symbols),
                 "additionalContext": f"role={_role(use.path)}; library={use.library}; "
                                      f"references={use.count}"}
                for use in uses
            ]},
            "properties": _properties(details),
        })

    files = [
        {"type": "file", "bom-ref": f"file/{rel}", "name": rel,
         "hashes": [{"alg": "SHA-256", "content": sha256_file(repo / rel)}],
         "properties": _properties([("role", "lock file")])}
        for rel in LOCK_FILES
    ]
    imports: dict[str, set[str]] = {}
    for module, path in scan.imports:
        imports.setdefault(module, set()).add(path)
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {"type": "application", "bom-ref": "hyphaweave", "name": "hyphaweave"},
            "licenses": [{"license": {"id": "Apache-2.0"}}],
            "properties": _properties([
                ("generated-by", "tools/crypto_inventory.py"),
                ("policy", POLICY_REL),
                ("scope", "code under verifiers/ and tools/, and its lock files"),
                ("claims", "No component is claimed to be FIPS validated or independently audited. "
                           "Security levels are the nominal levels of the algorithms, not a "
                           "statement about an implementation."),
            ]),
        },
        "components": algorithms + [libraries[key] for key in sorted(libraries)] + files,
        "dependencies": [
            {"ref": ref, "provides": sorted(targets)} for ref, targets in sorted(provides.items())
        ],
        "properties": _properties(
            (f"import:{module}", ", ".join(sorted(paths)))
            for module, paths in sorted(imports.items())
        ),
    }


def render(document: dict[str, Any]) -> str:
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


def schema_problems(text: str) -> list[str]:
    """Validate against the CycloneDX 1.6 strict schema shipped in the locked library."""
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator

    error = JsonStrictValidator(SchemaVersion.V1_6).validate_str(text)
    return [] if error is None else [f"not valid CycloneDX 1.6: {str(error)[:400]}"]


def analyse(repo: Path) -> tuple[list[str], dict[str, Any], Scan]:
    policy = load_policy(repo)
    scan = scan_repository(repo)
    locks = read_locks(repo)
    problems = [*locks.problems, *scan.problems, *judge(scan.uses, policy),
                *stale_exceptions(repo, scan.uses)]
    if locks.problems and not locks.cargo:
        return problems, {}, scan
    return problems, build_inventory(repo, scan, locks, policy), scan


def _difference(old: str, new: str) -> list[str]:
    import difflib

    lines = [line for line in difflib.unified_diff(old.splitlines(), new.splitlines(),
                                                   "inventory", "code", lineterm="", n=1)]
    return lines[:40] + (["..."] if len(lines) > 40 else [])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Cryptography inventory gate (CycloneDX CBOM).")
    parser.add_argument("--check", action="store_true", help="fail on any difference; write nothing")
    parser.add_argument("--repo", type=Path, default=REPO, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        problems, document, scan = analyse(args.repo)
        text = render(document)
        if document:
            problems.extend(schema_problems(text))
    except (OSError, ValueError, KeyError, ImportError) as exc:
        print(f"[crypto-inventory] ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    target = args.repo / INVENTORY_REL
    if args.check and document:
        current = target.read_text(encoding="utf-8") if target.is_file() else ""
        if current != text:
            problems.append(f"{INVENTORY_REL} does not match the code; review the change, then run "
                            "python tools/crypto_inventory.py")
            for line in _difference(current, text):
                print(f"[crypto-inventory]   {line}", file=sys.stderr)
    for problem in problems:
        print(f"[crypto-inventory] PROBLEM {problem}", file=sys.stderr)
    if problems:
        print(f"FAILED: {len(problems)} problem(s)", file=sys.stderr)
        return 1
    if not args.check:
        target.write_text(text, encoding="utf-8")
    for item in EXCEPTIONS:
        print(f"[crypto-inventory] exception: {item.path}: {item.algorithm} ({item.uses} use)")
    used = {use.algorithm for use in scan.uses}
    unused = sorted(name for name, entry in load_policy(args.repo).items()
                    if entry["state"] == "approved" and name not in used)
    if unused:
        print(f"[crypto-inventory] approved but not used by any code: {', '.join(unused)}")
    print(f"OK: {len(used)} algorithms in {len({use.path for use in scan.uses})} files, "
          f"{'inventory is current' if args.check else 'wrote ' + INVENTORY_REL}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
