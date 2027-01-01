# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Strict base64url, and the two version 1 names that version 2 records can hold.

Those are the form of a version 1 key id in ``origin`` and the version 1 manifest
digest that ``previous_manifest`` compares. Both are identifiers here, not evidence.

Every helper is pure: no clock, no environment, no I/O.
"""

from __future__ import annotations

import hashlib
from typing import Any

MANIFEST_DIGEST_DOMAIN = b"weave-record/1/manifest-digest\n"


_B64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
_B64URL_INDEX = {character: index for index, character in enumerate(_B64URL_ALPHABET)}


class EncodingError(ValueError):
    """A value is not a strict encoding of the required shape."""


# ---------------------------------------------------------------------------
# base64url (unpadded, RFC 4648 §5, canonical trailing bits)
# ---------------------------------------------------------------------------


def decode_base64url(value: str, expected_length: int | None = None) -> bytes:
    """Strictly decode unpadded base64url.

    Rejects padding, whitespace, ``+``/``/``, non-ASCII characters, computed
    lengths other than ``ceil(8 * expected_length / 6)`` and any non-zero
    unused trailing bits. With ``expected_length`` the decoded byte length and
    the canonical character count are enforced, which is what the format's
    fixed-size fields (16/32/64 bytes) require.
    """
    if not isinstance(value, str):
        raise EncodingError("base64url value must be a string")
    for character in value:
        if character not in _B64URL_INDEX:
            raise EncodingError("invalid base64url character %r" % character)
    if len(value) % 4 == 1:
        # One character beyond a whole group carries six bits and no octet:
        # no octet string encodes to such a length (RFC 4648 §3.5, unpadded).
        raise EncodingError("impossible base64url length %d" % len(value))
    accumulator = 0
    bits = 0
    decoded = bytearray()
    for character in value:
        accumulator = (accumulator << 6) | _B64URL_INDEX[character]
        bits += 6
        if bits >= 8:
            bits -= 8
            decoded.append((accumulator >> bits) & 0xFF)
    if bits and (accumulator & ((1 << bits) - 1)):
        raise EncodingError("non-zero unused trailing bits")
    data = bytes(decoded)
    if expected_length is not None:
        if len(data) != expected_length:
            raise EncodingError(
                "expected %d bytes, decoded %d" % (expected_length, len(data))
            )
        expected_characters = (expected_length * 8 + 5) // 6
        if len(value) != expected_characters:
            raise EncodingError(
                "expected %d base64url characters, found %d"
                % (expected_characters, len(value))
            )
    return data


# ---------------------------------------------------------------------------
# SHA-256 and digest strings
# ---------------------------------------------------------------------------


def sha256_hex(data: bytes) -> str:
    """Return lowercase hex SHA-256 of ``data``."""
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# Key ids (spec §2.5 + correction v0.1.1)
# ---------------------------------------------------------------------------

KEY_ID_PREFIX = "ed25519:"
KEY_ID_HEX_LENGTH = 32


def is_key_id(value: Any) -> bool:
    """Whether ``value`` is a structurally valid ``ed25519:<32 lowercase hex>`` id."""
    if not isinstance(value, str) or not value.startswith(KEY_ID_PREFIX):
        return False
    hex_digits = value[len(KEY_ID_PREFIX) :]
    if len(hex_digits) != KEY_ID_HEX_LENGTH:
        return False
    return all("0" <= character <= "9" or "a" <= character <= "f" for character in hex_digits)


# ---------------------------------------------------------------------------
# Record and manifest digests / signature messages
# ---------------------------------------------------------------------------


def manifest_digest(canonical_manifest_bytes: bytes) -> str:
    """Compute the manifest digest per spec §2.4 over canonical bytes."""
    if not isinstance(canonical_manifest_bytes, (bytes, bytearray)):
        raise TypeError("manifest bytes must be bytes")
    return "sha256:" + sha256_hex(MANIFEST_DIGEST_DOMAIN + bytes(canonical_manifest_bytes))


