# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Strict base64url, key ids and the version 1 manifest digest."""

from __future__ import annotations

import base64
import hashlib

import pytest

from hyphaweave_verify import encoding


def _encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def test_base64url_roundtrip_lengths() -> None:
    for length in (0, 1, 2, 3, 16, 31, 32, 64):
        data = bytes((index * 37 + 11) % 256 for index in range(length))
        encoded = _encode(data)
        assert "=" not in encoded
        assert encoding.decode_base64url(encoded) == data
    assert _encode(bytes(range(16))) == "AAECAwQFBgcICQoLDA0ODw"


def test_expected_character_counts() -> None:
    assert len(_encode(bytes(16))) == 22
    assert len(_encode(bytes(32))) == 43
    assert len(_encode(bytes(64))) == 86


@pytest.mark.parametrize(
    "value",
    [
        "AAAAAAAAAAAAAAAAAAAAAA==",  # padded
        "AAAAAAAAAAAAAAAAAAAAA",  # 21 chars: wrong length for 16 bytes
        "AA AAAAAAAAAAAAAAAAAAAA",  # whitespace
        "++++++++++++++++++++++",  # standard base64 alphabet
        "//////////////////////",
        "AAAAAAAAAAAAAAAAAAAAA\u00e9",  # non-ASCII
    ],
)
def test_decode_rejects_non_strict_alphabet_or_padding(value: str) -> None:
    with pytest.raises(encoding.EncodingError):
        encoding.decode_base64url(value, 16)


def test_decode_rejects_non_zero_unused_trailing_bits() -> None:
    # 22 characters for 16 bytes: the final character carries four unused bits.
    canonical_salt = _encode(bytes(16))
    assert canonical_salt[-1] in "AQgw"
    mutated = canonical_salt[:-1] + "B"  # B has a non-zero unused low bit
    with pytest.raises(encoding.EncodingError):
        encoding.decode_base64url(mutated, 16)


def test_decode_rejects_wrong_byte_length() -> None:
    with pytest.raises(encoding.EncodingError):
        encoding.decode_base64url(_encode(bytes(31)), 32)


@pytest.mark.parametrize(
    "value",
    [
        "ed25519:",
        "ed25519:1234",
        "ed25519:" + "A" * 32,  # uppercase hex
        "ED25519:" + "a" * 32,
        "rsa256:" + "a" * 32,
        "ed25519:" + "a" * 33,
        None,
        123,
    ],
)
def test_invalid_key_ids(value: object) -> None:
    assert not encoding.is_key_id(value)


def test_manifest_digest_over_supplied_bytes() -> None:
    manifest = b'{"format":"weave-record/1"}'
    expected = hashlib.sha256(b"weave-record/1/manifest-digest\n" + manifest).hexdigest()
    assert encoding.manifest_digest(manifest) == "sha256:" + expected


def test_valid_key_id() -> None:
    assert encoding.is_key_id("ed25519:" + "0f" * 16)


@pytest.mark.parametrize("value", ("A", "AAAAA"))
def test_decode_rejects_a_length_that_no_octets_have(value: str) -> None:
    with pytest.raises(encoding.EncodingError):
        encoding.decode_base64url(value)
