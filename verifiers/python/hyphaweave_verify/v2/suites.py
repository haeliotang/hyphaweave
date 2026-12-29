# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""The closed registry of signature suites (§3) and of TSA algorithms (§9.4).

This is the only module of the package that names a cryptographic library. A
suite is one indivisible algorithm: callers get an error code or ``None`` and
cannot ask for one component of the composite.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Callable

from Crypto.PublicKey import SLHDSA
from Crypto.Signature import slhdsa
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

from .. import ed25519, timestamps
from ..encoding import decode_base64url
from . import encoding

COMPOSITE = "mldsa65-ed25519-sha512"
SLH_DSA = "slhdsa-sha2-192s"

_COMPOSITE_PREFIX = b"CompositeAlgorithmSignatures2025"
_COMPOSITE_LABEL = b"COMPSIG-MLDSA65-Ed25519-SHA512"
_SLH_CONTEXT = b"weave-record/2"
MLDSA65_PUBLIC_KEY = 1952
MLDSA65_SIGNATURE = 3309
SLH_DSA_PUBLIC_KEY = 48


@dataclass(frozen=True)
class Suite:
    name: str
    public_key_length: int
    signature_length: int
    quantum: str
    #: Units of verification work (§11.2).
    work: int
    _check: Callable[[bytes, bytes, bytes], "str | None"]

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> str | None:
        """``None`` if the signature verifies, otherwise the code of §3.5."""
        return self._check(public_key, message, signature)


def _verify_mldsa65(public_key: bytes, message: bytes, signature: bytes, context: bytes) -> bool:
    if len(public_key) != MLDSA65_PUBLIC_KEY or len(signature) != MLDSA65_SIGNATURE:
        return False
    try:
        MLDSA65PublicKey.from_public_bytes(public_key).verify(signature, message, context)
    except Exception:  # noqa: BLE001 - §3.5: every library refusal is a failure
        return False
    return True


def _verify_composite(public_key: bytes, message: bytes, signature: bytes) -> str | None:
    representative = (
        _COMPOSITE_PREFIX + _COMPOSITE_LABEL + b"\x00" + hashlib.sha512(message).digest()
    )
    if not _verify_mldsa65(
        public_key[:MLDSA65_PUBLIC_KEY],
        representative,
        signature[:MLDSA65_SIGNATURE],
        _COMPOSITE_LABEL,
    ):
        return "E_SIG_MLDSA"
    try:
        ed25519.verify_signature(
            public_key[MLDSA65_PUBLIC_KEY:], representative, signature[MLDSA65_SIGNATURE:]
        )
    except Exception:  # noqa: BLE001 - §3.5
        return "E_SIG_ED25519"
    return None


def _slh_dsa_verifies(public_key: bytes, message: bytes, signature: bytes, context: bytes) -> bool:
    try:
        key = SLHDSA.construct(param_set=SLHDSA.SLH_DSA_SHA2_192s, pk=public_key)
        slhdsa.new(key, context=context).verify(message, signature)
    except Exception:  # noqa: BLE001 - any refusal: the signature does not verify
        return False
    return True


def _verify_slh_dsa(public_key: bytes, message: bytes, signature: bytes) -> str | None:
    if not _slh_dsa_verifies(public_key, message, signature, context=_SLH_CONTEXT):
        return "E_SIG_SLHDSA"
    return None


#: The registry (§3.1). It is closed for this format version.
SUITES: dict[str, Suite] = {
    suite.name: suite
    for suite in (
        Suite(COMPOSITE, 1984, 3373, "hybrid", 1, _verify_composite),
        Suite(SLH_DSA, SLH_DSA_PUBLIC_KEY, 16224, "hash-based", 10, _verify_slh_dsa),
    )
}


def suite_name(key: str) -> str:
    """The suite part of a well-formed key id, registered or not."""
    return key.partition(":")[0]


def suite_of(key: str) -> Suite | None:
    return SUITES.get(suite_name(key))


def decode_exact(value: str, length: int) -> bytes | None:
    """Strict base64url of exactly ``length`` octets, else ``None``.

    The number of characters is tested first, so an oversized value costs nothing.
    """
    if len(value) != (length * 8 + 5) // 6:
        return None
    try:
        return decode_base64url(value, length)
    except ValueError:
        return None


def decode_signature(key: str, value: str) -> bytes | None:
    """The signature octets if ``value`` has the form of §3.5 for the suite of ``key``."""
    return decode_exact(value, SUITES[suite_name(key)].signature_length)


def public_key_matches(key: str, value: str) -> bool:
    """Whether ``value`` decodes strictly and gives the key id ``key`` (§2.3)."""
    suite = SUITES[suite_name(key)]
    raw = decode_exact(value, suite.public_key_length)
    return raw is not None and encoding.key_id(suite.name, raw) == key


def signature_message(
    *, purpose: str, identity: str, event: str | None, key: str, digest: str
) -> bytes:
    """The signed message ``M`` of §3.2."""
    return "\n".join(
        (
            "weave-record/2/signature",
            purpose,
            suite_name(key),
            identity,
            "-" if event is None else event,
            key,
            digest,
        )
    ).encode("ascii")


# ---------------------------------------------------------------------------
# Signer algorithms of time-stamping authorities (§9.4)
# ---------------------------------------------------------------------------

RSA_KEY = "1.2.840.113549.1.1.1"
EC_KEY = "1.2.840.10045.2.1"
MLDSA65_KEY = "2.16.840.1.101.3.4.3.18"
SLH_DSA_KEY = "2.16.840.1.101.3.4.3.22"
CURVES = {"1.2.840.10045.3.1.7": "p256", "1.3.132.0.34": "p384"}
_CURVES = {"p256": ec.SECP256R1, "p384": ec.SECP384R1}
HASH_OIDS = {
    "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
}
_HASHES = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}

#: (digest, signature algorithm OID, key type) -> name in the report.
_TSA_ROWS: dict[tuple[str, str, str], str] = {
    ("sha256", "1.2.840.113549.1.1.11", "rsa"): "rsa-pkcs1-sha256",
    ("sha384", "1.2.840.113549.1.1.12", "rsa"): "rsa-pkcs1-sha384",
    ("sha512", "1.2.840.113549.1.1.13", "rsa"): "rsa-pkcs1-sha512",
    ("sha256", RSA_KEY, "rsa"): "rsa-pkcs1-sha256",
    ("sha384", RSA_KEY, "rsa"): "rsa-pkcs1-sha384",
    ("sha512", RSA_KEY, "rsa"): "rsa-pkcs1-sha512",
    ("sha256", "1.2.840.10045.4.3.2", "p256"): "ecdsa-p256-sha256",
    ("sha256", "1.2.840.10045.4.3.2", "p384"): "ecdsa-p384-sha256",
    ("sha384", "1.2.840.10045.4.3.3", "p256"): "ecdsa-p256-sha384",
    ("sha384", "1.2.840.10045.4.3.3", "p384"): "ecdsa-p384-sha384",
    ("sha512", MLDSA65_KEY, "mldsa65"): "ml-dsa-65",
    ("sha512", SLH_DSA_KEY, "slhdsa"): "slh-dsa-sha2-192s",
}


def tsa_algorithm(digest: str | None, signature_oid: str, key_type: str) -> str | None:
    return None if digest is None else _TSA_ROWS.get((digest, signature_oid, key_type))


def tsa_quantum(algorithm: str) -> str:
    return {"ml-dsa-65": "lattice", "slh-dsa-sha2-192s": "hash-based"}.get(algorithm, "classical")


def is_curve_point(curve: str, point: bytes) -> bool:
    """Whether ``point`` is an uncompressed point on the curve."""
    size = {"p256": 32, "p384": 48}[curve]
    if len(point) != 1 + 2 * size or point[0] != 4:
        return False
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(_CURVES[curve](), point)
    except Exception:  # noqa: BLE001 - any refusal: not a usable point
        return False
    return True


def verify_tsa(algorithm: str, digest: str, public_key, message: bytes, signature: bytes) -> bool:
    """Verify a CMS signature over the DER ``SET OF`` signed attributes (T7).

    ``public_key`` is ``(modulus, exponent)`` for RSA, otherwise the key octets.
    """
    if algorithm == "ml-dsa-65":
        return _verify_mldsa65(public_key, message, signature, b"")
    if algorithm == "slh-dsa-sha2-192s":
        return _slh_dsa_verifies(public_key, message, signature, context=b"")  # RFC 9814
    hash_algorithm = _HASHES[digest]()
    try:
        if algorithm.startswith("rsa-"):
            modulus, exponent = public_key
            rsa.RSAPublicNumbers(exponent, modulus).public_key().verify(
                signature, message, padding.PKCS1v15(), hash_algorithm
            )
            return True
        curve = algorithm.split("-")[1]
        key = ec.EllipticCurvePublicKey.from_encoded_point(_CURVES[curve](), public_key)
        # v1 check 10: the value form of Ecdsa-Sig-Value.
        timestamps._check_ecdsa_signature_encoding(signature, key)
        key.verify(signature, message, ec.ECDSA(hash_algorithm))
    except Exception:  # noqa: BLE001 - any refusal: the signature does not verify
        return False
    return True
