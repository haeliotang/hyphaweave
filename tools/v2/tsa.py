#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Deterministic RFC 3161 receipts of a local test authority.

The DER is written by hand so that every defect is exactly the one asked for.
All keys are public test keys: the RSA key is the published one of
``archive/v1/vectors/keys/tsa/``, the others are derived from their names. ``rsa-1024`` and
``rsa-e3`` are deliberately weak keys that a verifier has to refuse.
"""

from __future__ import annotations

import hashlib
import io
from functools import lru_cache
from typing import Any

from common import ROOT, sha384, ts_to_ms

from Crypto.Hash import SHA1, SHA256, SHA384, SHA512
from Crypto.PublicKey import ECC, MLDSA, RSA, SLHDSA
from Crypto.Signature import DSS, mldsa, pkcs1_15, pss, slhdsa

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
    "slh-dsa-sha2-192s": "2.16.840.1.101.3.4.3.22",
    "slh-dsa-sha2-192f": "2.16.840.1.101.3.4.3.23",
    "hash-slh-dsa-sha2-192s": "2.16.840.1.101.3.4.3.37",
}
SLH = "slh-dsa-sha2-192s"
PQ = {"ml-dsa-65": "lattice", SLH: "hash-based"}  # without parameters, always with SHA-512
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
KEY_IDENTIFIER = b"public test TSA key"


def algorithm(name: str, parameters: bytes = b"") -> bytes:
    return seq(oid(OIDS[name]), parameters)


def octets(data: bytes) -> bytes:
    return tlv(4, data)


def bits(data: bytes, unused: int = 0) -> bytes:
    if unused:  # DER: the unused bits are zero
        data = data[:-1] + bytes([data[-1] >> unused << unused])
    return tlv(3, bytes([unused]) + data)


def compact(ts: str) -> str:
    return ts[:19].replace("-", "").replace(":", "").replace("T", "")


def utc(ts: str) -> bytes:
    return tlv(0x17, (compact(ts)[2:] + "Z").encode())


def name(common: str) -> bytes:
    return seq(set_of(seq(oid("2.5.4.3"), tlv(0x0C, common.encode()))))


def derived(kind: str, size: int) -> bytes:
    """The octets that a test key is made of."""
    return hashlib.shake_256(b"hyphaweave v2 public test key/tsa/" + kind.encode()).digest(size)


@lru_cache(maxsize=None)
def private(kind: str) -> Any:
    if kind == "rsa":
        return RSA.import_key((ROOT / "archive" / "v1" / "vectors" / "keys" / "tsa" / "tsa.key.pem").read_bytes())
    if kind == "rsa-1024":
        return RSA.generate(1024, io.BytesIO(derived(kind, 1 << 20)).read, 65537)
    if kind == "rsa-e3":
        return RSA.generate(2048, io.BytesIO(derived(kind, 1 << 20)).read, 3)
    if kind == "ml-dsa-65":
        seed = b"hyphaweave v2 public test key/tsa/" + kind.encode()
        return MLDSA.construct(param_set=MLDSA.ParamSet.ML_DSA_65, seed=hashlib.sha256(seed).digest())
    if kind == SLH:
        parts = [derived(kind + "/%d" % i, 24) for i in range(3)]
        return SLHDSA.generate(param_set=SLHDSA.ParamSet.SLH_DSA_SHA2_192s, randfunc=lambda n: parts.pop(0))
    size = {"p256": 31, "p384": 47, "p521": 65}[kind]
    scalar = int.from_bytes(derived(kind, size), "big")
    return ECC.construct(curve={"p256": "P-256", "p384": "P-384", "p521": "P-521"}[kind], d=scalar)


def is_rsa(kind: str) -> bool:
    return kind.startswith("rsa")


def spki(kind: str, unused: int = 0, variant: str = "") -> bytes:
    key = private(kind)
    if is_rsa(kind):
        return seq(algorithm("rsa", NULL), bits(seq(integer(key.n), integer(key.e))))
    if kind in PQ:
        public = key.pk[:-1] if variant == "key-short" else key.pk
        name_ = variant if variant in OIDS else kind
        return seq(algorithm(name_, NULL if variant == "key-parameters" else b""), bits(public, unused))
    size = {"p256": 32, "p384": 48, "p521": 66}[kind]
    point = b"\x04" + int(key.pointQ.x).to_bytes(size, "big") + int(key.pointQ.y).to_bytes(size, "big")
    return seq(algorithm("ec", oid(OIDS[kind])), bits(point, unused))


def sign(kind: str, digest: str, data: bytes, scheme: str = "") -> bytes:
    key = private(kind)
    if kind == "ml-dsa-65":
        return mldsa.new(key, context=scheme.encode(), deterministic=True).sign(data)
    if kind == SLH:
        return slhdsa.new(key, context=scheme.encode(), deterministic=True).sign(data)
    hashed = HASHES[digest].new(data)
    if scheme == "rsa-pss":
        return pss.new(key, salt_bytes=32, rand_func=lambda n: b"\x5a" * n).sign(hashed)
    if is_rsa(kind):
        return pkcs1_15.new(key).sign(hashed)
    return DSS.new(key, "deterministic-rfc6979", encoding="der").sign(hashed)


@lru_cache(maxsize=None)
def certificate(kind: str, variant: str = "") -> bytes:
    """A self-signed certificate.  Variants: no-eku, wrong-ku, old, other, unused-bits,
    to-9999, key-id, slh-dsa-sha2-192f (the name of the key), key-short
    and key-parameters (post-quantum keys), and bad-extension and key-id-bad-extension, which are not X.509."""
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
    if variant.startswith("key-id"):
        extensions.append(seq(oid("2.5.29.14"), octets(octets(KEY_IDENTIFIER))))
    if variant.endswith("bad-extension"):
        extensions.append(tlv(0x80, b"\x01"))
    if kind in PQ:
        how, digest = algorithm(kind), "sha512"
    elif is_rsa(kind):
        how, digest = algorithm("sha256-rsa", NULL), "sha256"
    else:
        how, digest = algorithm("sha256-ecdsa"), "sha256"
    serial = int.from_bytes(hashlib.sha256(label.encode()).digest()[:8], "big") >> 1
    body = seq(
        tlv(0xA0, integer(2)),
        integer(serial),
        how,
        name(label),
        seq(utc(window[0]), utc(window[1]) if variant != "to-9999" else tlv(0x18, b"99991231235959Z")),
        name(label),
        spki(kind, unused=1 if variant == "unused-bits" else 0, variant=variant),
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
    form: str = "",
) -> bytes:
    """One DER ``TimeStampResp``.  ``fault`` names the single defect to build, ``form`` a
    permitted other encoding: imprint-bare, rsa-named, ess-sha384, issuer-serial or key-id
    (the ``sid`` is a subjectKeyIdentifier)."""
    cert = certificate(key, variant)
    claimed = hash
    if fault == "imprint-algorithm":
        claimed = "sha512" if hash == "sha384" else "sha384"
        imprint = hashlib.new(claimed, imprint).digest()
    if fault == "imprint-oid":  # the right octets under another name
        claimed = "sha512"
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
        seq(algorithm(claimed, NULL if form != "imprint-bare" else b""), octets(imprint)),
        integer(7),
        tlv(0x18, b"20270230120000Z" if fault == "gen-time" else (compact(gen_time) + fraction + "Z").encode()),
        accuracy_der,
    )
    ess_hash = "sha384" if form == "ess-sha384" else "sha512" if key in PQ else "sha256"
    issuer, serial = certificate_name(cert)
    issuer_serial = b""
    if form == "issuer-serial" or fault.startswith("ess-issuer") or fault == "ess-serial":
        general = tlv(0xA4, name("Another authority") if fault == "ess-issuer" else issuer)
        if fault == "ess-issuer-uri":
            general = tlv(0x86, b"https://tsa.example")
        issuer_serial = seq(seq(general), integer(5) if fault == "ess-serial" else serial)
    ess = seq(
        algorithm(ess_hash) if ess_hash != "sha256" else b"",
        octets(hashlib.new(ess_hash, cert if fault != "ess-hash" else b"other").digest()),
        issuer_serial,
    )
    attributes = [
        seq(oid("1.2.840.113549.1.9.3"), set_of(oid(
            "1.2.840.113549.1.9.16.1.4" if fault != "content-type" else "1.2.840.113549.1.7.1"))),
        seq(
            oid("1.2.840.113549.1.9.4"),
            set_of(octets(hashlib.new(digest, tst if fault != "message-digest" else b"other").digest())),
        ),
    ]
    if fault != "no-ess":
        attributes.append(seq(oid("1.2.840.113549.1.9.16.2.47"), set_of(seq(seq(ess)))))
    if fault.startswith("twice-"):
        attributes.append(attributes[("twice-content-type", "twice-message-digest", "twice-ess").index(fault)])
    signed = set_of(*attributes)
    scheme = {"pss": "rsa-pss", "pq-context": "weave-record/2"}.get(fault, "")
    how = {
        "rsa": algorithm("rsa", NULL),
        "rsa-1024": algorithm("rsa", NULL),
        "rsa-e3": algorithm("rsa", NULL),
        **{kind: algorithm(kind, NULL if fault == "pq-parameters" else b"") for kind in PQ},
    }.get(key) or algorithm(digest + "-ecdsa")
    if form == "rsa-named":
        how = algorithm(digest + "-rsa", NULL)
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
    if fault.startswith("named-"):  # the signature algorithm has another name than the key
        how = algorithm(fault[len("named-"):])
    signature = sign(key, digest, signed, scheme)
    if fault == "short-signature":
        signature = signature[:-1]
    if fault == "signature":
        signature = signature[:-1] + bytes([signature[-1] ^ 1])
    by_key = form == "key-id"
    signer = seq(
        integer(3 if by_key else 1),
        tlv(0x80, KEY_IDENTIFIER) if by_key else seq(issuer, serial),
        algorithm(digest, NULL if fault == "pq-digest-parameters" else b""),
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
    row = "rsa-pkcs1-" + digest if is_rsa(key) else "ecdsa-%s-%s" % (key, digest)
    early = {
        "status": "E_TS_SCHEMA", "trailing": "E_TS_SCHEMA", "not-der": "E_TS_SCHEMA",
        "tst-version": "E_TS_SCHEMA", "pq-parameters": "E_TS_SCHEMA",
        "pq-digest-parameters": "E_TS_SCHEMA",
    }.get(fault)
    if variant == "bad-extension":
        early = "E_TS_SCHEMA"
    late = {
        "no-certificate": "E_TS_CMS",
        "pss": "E_TS_ALGORITHM", "mixed-hash": "E_TS_ALGORITHM",
        "ess-hash": "E_TS_CMS", "no-ess": "E_TS_CMS", "message-digest": "E_TS_CMS",
        "signature": "E_TS_CMS", "pq-context": "E_TS_CMS", "short-signature": "E_TS_CMS", "content-type": "E_TS_CMS",
        "twice-content-type": "E_TS_CMS", "twice-message-digest": "E_TS_CMS", "twice-ess": "E_TS_CMS",
        "ess-issuer": "E_TS_CMS", "ess-issuer-uri": "E_TS_CMS", "ess-serial": "E_TS_CMS",
    }.get(fault)
    if variant == "key-id-bad-extension":
        late = "E_TS_CMS"
    if late is None and (key in ("rsa-1024", "rsa-e3") or variant in ("unused-bits", "key-short", "key-parameters") or variant in OIDS):
        late = "E_TS_ALGORITHM"
    if late is None and (key == "p521" or digest == "sha1" or (key in PQ and digest != "sha512") or fault.startswith("named-")):
        late = "E_TS_ALGORITHM"
    if late is None and fault == "gen-time":
        late = "E_TS_SCHEMA"
    beyond = variant != "to-9999" and compact(gen_time) + fraction > "20491231235959"
    if late is None and (beyond or variant in ("no-eku", "wrong-ku", "old")):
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
        "algorithm": key if key in PQ else row,
        "quantum": PQ.get(key, "classical"),
    }
    return out
