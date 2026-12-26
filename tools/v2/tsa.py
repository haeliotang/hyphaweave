#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Deterministic RFC 3161 receipts of a local test authority.

The DER is written by hand so that every defect is exactly the one asked for.
All keys are public test keys: the RSA key is the published one of
``vectors/keys/tsa/``, the others are derived from their names.
"""

from __future__ import annotations

import hashlib
from functools import lru_cache
from typing import Any

from common import ROOT, sha384, ts_to_ms

from Crypto.Hash import SHA1, SHA256, SHA384, SHA512
from Crypto.PublicKey import ECC, MLDSA, RSA
from Crypto.Signature import DSS, mldsa, pkcs1_15, pss

HASHES = {"sha1": SHA1, "sha256": SHA256, "sha384": SHA384, "sha512": SHA512}
OIDS = {
    "sha1": "1.3.14.3.2.26",
    "sha256": "2.16.840.1.101.3.4.2.1",
    "sha384": "2.16.840.1.101.3.4.2.2",
    "sha512": "2.16.840.1.101.3.4.2.3",
    "rsa": "1.2.840.113549.1.1.1",
    "rsa-pss": "1.2.840.113549.1.1.10",
    "sha256-rsa": "1.2.840.113549.1.1.11",
    "sha384-rsa": "1.2.840.113549.1.1.12",
    "sha512-rsa": "1.2.840.113549.1.1.13",
    "ec": "1.2.840.10045.2.1",
    "p256": "1.2.840.10045.3.1.7",
    "p384": "1.3.132.0.34",
    "p521": "1.3.132.0.35",
    "sha256-ecdsa": "1.2.840.10045.4.3.2",
    "sha384-ecdsa": "1.2.840.10045.4.3.3",
    "sha512-ecdsa": "1.2.840.10045.4.3.4",
    "ml-dsa-65": "2.16.840.1.101.3.4.3.18",
}
FACTS: dict[bytes, dict[str, Any]] = {}  # receipt bytes -> what the receipt says


def tlv(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    if len(body) < 128:
        return bytes([tag, len(body)]) + body
    size = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + body


def seq(*parts: bytes) -> bytes:
    return tlv(0x30, *parts)


def set_of(*parts: bytes, tag: int = 0x31) -> bytes:
    return tlv(tag, *sorted(parts))


def integer(value: int, tag: int = 2) -> bytes:
    return tlv(tag, value.to_bytes(value.bit_length() // 8 + 1, "big"))


def oid(dotted: str) -> bytes:
    first, second, *rest = map(int, dotted.split("."))
    out = b""
    for number in [first * 40 + second, *rest]:
        chunk = [number & 127]
        while number := number >> 7:
            chunk.append(number & 127 | 128)
        out += bytes(reversed(chunk))
    return tlv(6, out)


NULL = b"\x05\x00"


def algorithm(name: str, parameters: bytes = b"") -> bytes:
    return seq(oid(OIDS[name]), parameters)


def octets(data: bytes) -> bytes:
    return tlv(4, data)


def bits(data: bytes, unused: int = 0) -> bytes:
    return tlv(3, bytes([unused]) + data)


def compact(ts: str) -> str:
    return ts[:19].replace("-", "").replace(":", "").replace("T", "")


def utc(ts: str) -> bytes:
    return tlv(0x17, (compact(ts)[2:] + "Z").encode())


def name(common: str) -> bytes:
    return seq(set_of(seq(oid("2.5.4.3"), tlv(0x0C, common.encode()))))


@lru_cache(maxsize=None)
def private(kind: str) -> Any:
    if kind == "rsa":
        return RSA.import_key((ROOT / "vectors" / "keys" / "tsa" / "tsa.key.pem").read_bytes())
    seed = b"hyphaweave v2 public test key/tsa/" + kind.encode()
    if kind == "ml-dsa-65":
        return MLDSA.construct(param_set=MLDSA.ParamSet.ML_DSA_65, seed=hashlib.sha256(seed).digest())
    size = {"p256": 31, "p384": 47, "p521": 65}[kind]
    scalar = int.from_bytes(hashlib.shake_256(seed).digest(size), "big")
    return ECC.construct(curve={"p256": "P-256", "p384": "P-384", "p521": "P-521"}[kind], d=scalar)


def spki(kind: str) -> bytes:
    key = private(kind)
    if kind == "rsa":
        return seq(algorithm("rsa", NULL), bits(seq(integer(key.n), integer(key.e))))
    if kind == "ml-dsa-65":
        return seq(algorithm("ml-dsa-65"), bits(key.pk))
    size = {"p256": 32, "p384": 48, "p521": 66}[kind]
    point = b"\x04" + int(key.pointQ.x).to_bytes(size, "big") + int(key.pointQ.y).to_bytes(size, "big")
    return seq(algorithm("ec", oid(OIDS[kind])), bits(point))


def sign(kind: str, digest: str, data: bytes, scheme: str = "") -> bytes:
    key = private(kind)
    if kind == "ml-dsa-65":
        return mldsa.new(key, context=scheme.encode(), deterministic=True).sign(data)
    hashed = HASHES[digest].new(data)
    if scheme == "rsa-pss":
        return pss.new(key, salt_bytes=32, rand_func=lambda n: b"\x5a" * n).sign(hashed)
    if kind == "rsa":
        return pkcs1_15.new(key).sign(hashed)
    return DSS.new(key, "deterministic-rfc6979", encoding="der").sign(hashed)


@lru_cache(maxsize=None)
def certificate(kind: str, variant: str = "") -> bytes:
    """A self-signed certificate.  Variants: no-eku, wrong-ku, old, other."""
    label = "Hyphaweave v2 public test TSA %s %s" % (kind, variant)
    window = (
        ("2020-01-01T00:00:00", "2021-01-01T00:00:00")
        if variant == "old"
        else ("2020-01-01T00:00:00", "2049-12-31T23:59:59")
    )
    usage = bits(b"\x20", 5) if variant == "wrong-ku" else bits(b"\x80", 7)
    extensions = [seq(oid("2.5.29.15"), b"\x01\x01\xff", octets(usage))]
    if variant != "no-eku":
        extensions.append(seq(oid("2.5.29.37"), b"\x01\x01\xff", octets(seq(oid("1.3.6.1.5.5.7.3.8")))))
    if kind == "ml-dsa-65":
        how, digest = algorithm("ml-dsa-65"), "sha512"
    elif kind == "rsa":
        how, digest = algorithm("sha256-rsa", NULL), "sha256"
    else:
        how, digest = algorithm("sha256-ecdsa"), "sha256"
    serial = int.from_bytes(hashlib.sha256(label.encode()).digest()[:8], "big") >> 1
    body = seq(
        tlv(0xA0, integer(2)),
        integer(serial),
        how,
        name(label),
        seq(utc(window[0]), utc(window[1])),
        name(label),
        spki(kind),
        tlv(0xA3, seq(*extensions)),
    )
    return seq(body, how, bits(sign(kind, digest, body)))


def certificate_name(der: bytes) -> tuple[bytes, bytes]:
    """(issuer, serialNumber) as encoded; the certificate is one of ours."""

    def walk(data: bytes) -> list[bytes]:
        out = []
        while data:
            size, start = data[1], 2
            if size & 0x80:
                start += size & 0x7F
                size = int.from_bytes(data[2:start], "big")
            out.append(data[: start + size])
            data = data[start + size:]
        return out

    def inner(der: bytes) -> bytes:
        return der[2 + (der[1] & 0x7F if der[1] & 0x80 else 0):]

    parts = walk(inner(walk(inner(der))[0]))
    return parts[3], parts[1]


def receipt(
    imprint: bytes,
    *,
    hash: str = "sha384",
    key: str = "rsa",
    digest: str = "sha256",
    gen_time: str = "2027-02-01T00:00:00.000Z",
    accuracy: tuple[int | None, int | None, int | None] | None = None,
    variant: str = "",
    fault: str = "",
    fraction: str = "",
) -> bytes:
    """One DER ``TimeStampResp``.  ``fault`` names the single defect to build."""
    cert = certificate(key, variant)
    claimed = hash
    if fault == "imprint-algorithm":
        claimed = "sha512" if hash == "sha384" else "sha384"
        imprint = hashlib.new(claimed, imprint).digest()
    if fault == "imprint-value":
        imprint = bytes([imprint[0] ^ 1]) + imprint[1:]
    accuracy_der, accuracy_us = b"", 0
    if accuracy:
        parts = [
            integer(v, tag)
            for v, tag in zip(accuracy, (0x02, 0x80, 0x81))
            if v is not None
        ]
        accuracy_der = seq(*parts)
        accuracy_us = sum((v or 0) * w for v, w in zip(accuracy, (10**6, 1000, 1)))
    tst = seq(
        integer(2 if fault == "tst-version" else 1),
        oid("1.2.3.4.1"),
        seq(algorithm(claimed, NULL if fault != "no-parameters" else b""), octets(imprint)),
        integer(7),
        tlv(0x18, (compact(gen_time) + fraction + "Z").encode()),
        accuracy_der,
    )
    ess_hash = "sha512" if key == "ml-dsa-65" else "sha256"
    ess = seq(
        algorithm(ess_hash) if ess_hash != "sha256" else b"",
        octets(hashlib.new(ess_hash, cert if fault != "ess-hash" else b"other").digest()),
    )
    attributes = [
        seq(oid("1.2.840.113549.1.9.3"), set_of(oid("1.2.840.113549.1.9.16.1.4"))),
        seq(
            oid("1.2.840.113549.1.9.4"),
            set_of(octets(hashlib.new(digest, tst if fault != "message-digest" else b"other").digest())),
        ),
    ]
    if fault != "no-ess":
        attributes.append(seq(oid("1.2.840.113549.1.9.16.2.47"), set_of(seq(seq(ess)))))
    signed = set_of(*attributes)
    scheme = {"pss": "rsa-pss", "mldsa-context": "weave-record/2"}.get(fault, "")
    how = {
        "rsa": algorithm("rsa", NULL),
        "ml-dsa-65": algorithm("ml-dsa-65", NULL if fault == "mldsa-parameters" else b""),
    }.get(key) or algorithm(digest + "-ecdsa")
    if fault == "pss":
        sha = algorithm("sha256", NULL)
        how = algorithm(
            "rsa-pss",
            seq(
                tlv(0xA0, sha),
                tlv(0xA1, seq(oid("1.2.840.113549.1.1.8"), sha)),
                tlv(0xA2, integer(32)),
            ),
        )
    if fault == "mixed-hash":
        how = algorithm("sha384-rsa", NULL)
    signature = sign(key, digest, signed, scheme)
    if fault == "signature":
        signature = signature[:-1] + bytes([signature[-1] ^ 1])
    issuer, serial = certificate_name(cert)
    signer = seq(
        integer(1),
        seq(issuer, serial),
        algorithm(digest, b""),
        tlv(0xA0, *sorted(attributes)),
        how,
        octets(signature),
    )
    signed_data = seq(
        integer(3),
        set_of(algorithm(digest)),
        seq(oid("1.2.840.113549.1.9.16.1.4"), tlv(0xA0, octets(tst))),
        tlv(0xA0, cert) if fault != "no-certificate" else b"",
        set_of(signer),
    )
    out = seq(
        seq(integer(1 if fault == "status" else 0)),
        seq(oid("1.2.840.113549.1.7.2"), tlv(0xA0, signed_data)),
    )
    if fault == "trailing":
        out += b"\0"
    if fault == "not-der":
        out = b"not a receipt"
    row = "rsa-pkcs1-" + digest if key == "rsa" else "ecdsa-%s-%s" % (key, digest)
    early = {
        "status": "E_TS_SCHEMA", "trailing": "E_TS_SCHEMA", "not-der": "E_TS_SCHEMA",
        "tst-version": "E_TS_SCHEMA", "mldsa-parameters": "E_TS_SCHEMA",
    }.get(fault)
    late = {
        "no-certificate": "E_TS_CMS",
        "pss": "E_TS_ALGORITHM", "mixed-hash": "E_TS_ALGORITHM",
        "ess-hash": "E_TS_CMS", "no-ess": "E_TS_CMS", "message-digest": "E_TS_CMS",
        "signature": "E_TS_CMS", "mldsa-context": "E_TS_CMS",
    }.get(fault)
    if late is None and (key == "p521" or digest == "sha1" or (key == "ml-dsa-65" and digest != "sha512")):
        late = "E_TS_ALGORITHM"
    if late is None and variant in ("no-eku", "wrong-ku", "old"):
        late = "E_TS_CERT"
    if late is None and fault == "zero-millis":
        late = "E_TS_SCHEMA"
    FACTS[out] = {
        "early": early,
        "late": late,
        "hash": claimed,
        "imprint": imprint,
        "gen_time_us": ts_to_ms(gen_time[:19] + ".000Z") * 1000
        + int((fraction[1:] + "000000")[:6]),
        "accuracy_us": accuracy_us,
        "certificate": sha384(cert),
        "algorithm": "ml-dsa-65" if key == "ml-dsa-65" else row,
        "quantum": "lattice" if key == "ml-dsa-65" else "classical",
    }
    return out
