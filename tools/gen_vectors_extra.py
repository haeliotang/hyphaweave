#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Generate the second half of the ``weave-record/1`` conformance vectors.

This generator owns the ``erasure``, ``grant``, ``key-lifecycle``, ``container``
and ``integrity-levels`` categories.  The first half (``jcs``, ``digest``,
``sig``, ``ref``, ``stage``, ``actor``, ``labels``) is produced by
``tools/gen_vectors.py``; both write the same case format and are catalogued by
``tools/gen_index.py``.

Design rules (`vectors/README.md`):

* Every case's expected verdict and error codes are **hand-authored** in the
  table below from the contract text.  The generator never imports, runs or
  otherwise consults the reference verifier; the files are built with the
  independent helpers in :mod:`wcj`, :mod:`keyutil` and :mod:`recordlib` (own
  WR-CJ, own digests, own Ed25519 signing through ``cryptography``).
* A case directory contains either ``record.json`` (record target), a
  ``container/`` tree (container target) or ``container.zip`` (zip container
  target), plus exactly one canonical ``expected.json``.
* Containers under ``integrity-levels/`` with a claimed L2 level carry RFC 3161
  ``.tsr`` replies crafted deterministically from the published local test TSA
  key (``vectors/keys/tsa/``) with fixed genTime/signing time and RSA PKCS#1 v1.5
  signatures, so regeneration reproduces the committed bytes exactly; no
  OpenSSL, wall clock or network is involved.  The construction and the case
  matrix are documented in ``vectors/integrity-levels/README.md``.

Usage (from the repository root)::

    ./.venv/bin/python tools/gen_vectors_extra.py             # write cases
    ./.venv/bin/python tools/gen_vectors_extra.py --check     # verify on disk
    ./.venv/bin/python tools/gen_vectors_extra.py --only container
    ./.venv/bin/python tools/gen_vectors_extra.py --freeze --frozen-source-commit <sha>
                                              # copy the gate-7 frozen set
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import io
import json
import os
import shutil
import struct
import sys
import warnings
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Sequence

_TOOLS_DIR = Path(__file__).resolve().parent
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))

import keyutil
import recordlib
import wcj

from asn1crypto import cms as asn1_cms, tsp as asn1_tsp, x509 as asn1_x509
from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import hashes as crypto_hashes
from cryptography.hazmat.primitives import serialization as crypto_serialization
from cryptography.hazmat.primitives.asymmetric import padding as crypto_padding

REPO_ROOT = _TOOLS_DIR.parent
VECTORS_DIR = REPO_ROOT / "vectors"
TSA_DIR = VECTORS_DIR / "keys" / "tsa"
TSA_CERT_NAME = "tsa.crt.pem"

FORMAT = recordlib.FORMAT
PROJECT = recordlib.PROJECT


# ---------------------------------------------------------------------------
# Case model
# ---------------------------------------------------------------------------


@dataclass
class Case:
    category: str
    name: str
    target: str
    input: str
    verdict: str
    build: Callable[[Path], dict[str, bytes]]
    errors: tuple[str, ...] = ()
    notices: tuple[str, ...] = ()
    args: tuple[str, ...] = ()
    notes: str = ""
    expected_digest: bool = False
    expected_resolution: tuple[str, ...] | None = None
    expected_container: dict[str, Any] | None = None
    expected_input: dict[str, Any] | None = None
    limitations: tuple[str, ...] | None = None
    notices_absent: tuple[str, ...] | None = None
    records: tuple[dict[str, Any], ...] | None = None
    symlinks: tuple[tuple[str, str], ...] = ()

    @property
    def id(self) -> str:
        return "%s/%s" % (self.category, self.name)

    @property
    def case_dir(self) -> Path:
        return VECTORS_DIR / self.category / self.name


CASES: list[Case] = []
_CURRENT_CONTEXT: dict[str, Any] = {}


def declare(
    category: str,
    name: str,
    target: str,
    input_value: str,
    verdict: str,
    *,
    build: Callable[[Path], dict[str, bytes]],
    **kwargs: Any,
) -> None:
    cases_append = Case(
        category=category,
        name=name,
        target=target,
        input=input_value,
        verdict=verdict,
        build=build,
        **kwargs,
    )
    CASES.append(cases_append)


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------


def canonical(value: Any) -> bytes:
    """Canonical file bytes of a value (WR-CJ bytes plus one trailing LF)."""
    return wcj.dump_canonical_file(value)


def parse(data: bytes) -> Any:
    return wcj.parse_strict(data)


def note(record_id: str, **kwargs: Any) -> dict[str, Any]:
    return recordlib.note(record_id, **kwargs)


def key(name: str) -> keyutil.KeyMaterial:
    return recordlib.key(name)


def kid(name: str) -> str:
    return recordlib.kid(name)


def ktype(name: str) -> str:
    return recordlib.ktype(name)


def digest_of(record: dict[str, Any]) -> str:
    return recordlib.record_digest(record)


def as_zip(files: dict[str, bytes]) -> bytes:
    """Deterministic STORED zip of a container file map."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
        for path in sorted(files):
            info = zipfile.ZipInfo(path, date_time=(2026, 11, 10, 0, 0, 0))
            info.external_attr = 0o644 << 16
            info.create_system = 3
            archive.writestr(info, files[path])
    return buffer.getvalue()


def wrap(files: dict[str, bytes]) -> dict[str, bytes]:
    """Wrap internal container paths under the case-relative ``container/`` dir."""
    return {"container/" + path: data for path, data in files.items()}


def zip_wrap(files: dict[str, bytes]) -> dict[str, bytes]:
    return {"container.zip": as_zip(files)}


def container(records: Sequence[dict[str, Any]], **kwargs: Any) -> dict[str, bytes]:
    """Build a container from records and wrap it under ``container/``."""
    return wrap(recordlib.build_container(records, **kwargs))


def mutate(
    files: dict[str, bytes],
    mutator: Callable[[dict[str, Any]], dict[str, Any]],
    *,
    resign_with: Sequence[str] | None = ("human-1",),
) -> dict[str, bytes]:
    """Apply *mutator* to the container's manifest (optionally re-sealing)."""
    working = dict(files)
    return recordlib.mutate_manifest(working, mutator, resign_with=resign_with)


def mutate_sigfile(
    files: dict[str, bytes], mutator: Callable[[dict[str, Any]], dict[str, Any]]
) -> dict[str, bytes]:
    working = dict(files)
    recordlib.mutate_sigfile(working, mutator)
    return working


def replace(files: dict[str, bytes], path: str, data: bytes) -> dict[str, bytes]:
    working = dict(files)
    working[path] = data
    return working


def drop(files: dict[str, bytes], path: str) -> dict[str, bytes]:
    working = dict(files)
    del working[path]
    return working


RECORD_FILES = "records/"


def record_path(files: dict[str, bytes]) -> str:
    for path in sorted(files):
        if path.startswith(RECORD_FILES) and path.endswith(".json"):
            return path
    raise SystemExit("container has no records/ file")


# ---------------------------------------------------------------------------
# Crafted RFC 3161 timestamp replies (local test TSA, deterministic)
# ---------------------------------------------------------------------------
# Every L2 case timestamp is crafted here from the committed test TSA private
# key with asn1crypto + cryptography.  The construction is fully deterministic
# (fixed genTime, fixed signingTime, fixed serial numbers, fixed certificate
# hashes and RSA PKCS#1 v1.5 signatures), so regenerating the vectors reproduces
# the committed `.tsr` bytes exactly: no wall clock, no OpenSSL, no network and
# no `--bootstrap` step.  The test TSA key and certificates under
# `vectors/keys/tsa/` are deliberately published test material.

FIXED_GEN_TIME = datetime.datetime(2026, 11, 1, 0, 0, 0, tzinfo=datetime.timezone.utc)
FIXED_SIGNING_TIME = datetime.datetime(
    2026, 11, 10, 9, 52, 40, tzinfo=datetime.timezone.utc
)
TSA_POLICY = "1.2.3.4.1"

_CRAFTED_CERTS: dict[str, tuple[bytes, bytes]] = {}
_TSA_KEY: Any = None
_TSA_CERT_DER: bytes | None = None


def _sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _tsa_private_key() -> Any:
    global _TSA_KEY
    if _TSA_KEY is None:
        _TSA_KEY = crypto_serialization.load_pem_private_key(
            (TSA_DIR / "tsa.key.pem").read_bytes(), password=None
        )
    return _TSA_KEY


def _tsa_certificate_der() -> bytes:
    """DER bytes of the committed test TSA certificate (the normal signer)."""
    global _TSA_CERT_DER
    if _TSA_CERT_DER is None:
        _TSA_CERT_DER = crypto_x509.load_pem_x509_certificate(
            (TSA_DIR / TSA_CERT_NAME).read_bytes()
        ).public_bytes(crypto_serialization.Encoding.DER)
    return _TSA_CERT_DER


def _crafted_certificate(variant: str) -> tuple[bytes, bytes]:
    """A deterministic self-signed certificate for the test TSA key.

    Variants (all reuse the committed TSA public key, so tokens signed with the
    TSA private key verify against them):

    * ``no-eku``: no extendedKeyUsage extension at all;
    * ``expired``: validity window in the past (2020-2021);
    * ``wrong-anchor``: a valid timeStamping certificate that is not the leaf
      certificate used by the normal tokens (for anchor-mismatch cases).
    """
    cached = _CRAFTED_CERTS.get(variant)
    if cached is not None:
        return cached
    specifications: dict[str, tuple[str, int, tuple[int, int, int], tuple[int, int, int], bool]] = {
        "no-eku": (
            "Hyphaweave H0 test TSA (no EKU)",
            7001,
            (2026, 1, 1),
            (2126, 1, 1),
            False,
        ),
        "expired": (
            "Hyphaweave H0 test TSA (expired)",
            7002,
            (2020, 1, 1),
            (2021, 1, 1),
            True,
        ),
        "wrong-anchor": (
            "Hyphaweave H0 test TSA (wrong anchor)",
            7003,
            (2026, 1, 1),
            (2126, 1, 1),
            True,
        ),
        "ku-without-digital": (
            "Hyphaweave H0 test TSA (no digitalSignature)",
            7004,
            (2026, 1, 1),
            (2126, 1, 1),
            True,
        ),
        "eku-wrong": (
            "Hyphaweave H0 test TSA (wrong EKU)",
            7005,
            (2026, 1, 1),
            (2126, 1, 1),
            True,
        ),
    }
    common_name, serial, not_before, not_after, with_eku = specifications[variant]
    base = asn1_x509.Certificate.load(_tsa_certificate_der())
    subject_public_key_info = base["tbs_certificate"]["subject_public_key_info"]

    def time_value(year_month_day: tuple[int, int, int]) -> Any:
        year, month, day = year_month_day
        moment = datetime.datetime(year, month, day, tzinfo=datetime.timezone.utc)
        key = "utc_time" if 1950 <= year <= 2049 else "general_time"
        return asn1_x509.Time({key: moment})

    extensions = [
        asn1_x509.Extension(
            {
                "extn_id": "basic_constraints",
                "critical": True,
                "extn_value": asn1_x509.BasicConstraints({"ca": False}),
            }
        ),
        asn1_x509.Extension(
            {
                "extn_id": "key_usage",
                "critical": True,
                "extn_value": asn1_x509.KeyUsage(
                    {"key_encipherment"}
                    if variant == "ku-without-digital"
                    else {"digital_signature"}
                ),
            }
        ),
    ]
    if with_eku:
        extensions.append(
            asn1_x509.Extension(
                {
                    "extn_id": "extended_key_usage",
                    "critical": True,
                    "extn_value": asn1_x509.ExtKeyUsageSyntax(
                        ["code_signing"]
                        if variant == "eku-wrong"
                        else ["time_stamping"]
                    ),
                }
            )
        )
    name = asn1_x509.Name.build({"common_name": common_name})
    tbs = asn1_x509.TbsCertificate()
    tbs["version"] = "v3"
    tbs["serial_number"] = serial
    tbs["signature"] = {"algorithm": "sha256_rsa"}
    tbs["issuer"] = name
    validity = asn1_x509.Validity()
    validity["not_before"] = time_value(not_before)
    validity["not_after"] = time_value(not_after)
    tbs["validity"] = validity
    tbs["subject"] = name
    tbs["subject_public_key_info"] = subject_public_key_info
    tbs["extensions"] = extensions
    signature = _tsa_private_key().sign(
        tbs.dump(), crypto_padding.PKCS1v15(), crypto_hashes.SHA256()
    )
    certificate = asn1_x509.Certificate()
    certificate["tbs_certificate"] = tbs
    certificate["signature_algorithm"] = {"algorithm": "sha256_rsa"}
    certificate["signature_value"] = signature
    der = certificate.dump()
    pem = crypto_x509.load_der_x509_certificate(der).public_bytes(
        crypto_serialization.Encoding.PEM
    )
    _CRAFTED_CERTS[variant] = (der, pem)
    return der, pem


def _tst_info(
    imprint: bytes,
    *,
    hash_algorithm: str = "sha256",
    gen_time: datetime.datetime = FIXED_GEN_TIME,
    accuracy: tuple[int, int, int] | None = None,
) -> Any:
    """The TSTInfo payload of one crafted timestamp token.

    *accuracy* is ``(seconds, millis, micros)``; a component that is ``None`` is
    omitted, while an explicit integer (including 0) is written into the token.
    ``accuracy=None`` omits the Accuracy member entirely, which the profile
    treats as zero (revision-2 R3). T3 needs to express an explicit
    ``milliseconds = 0`` / ``microseconds = 0`` to exercise the "present
    component outside 1-999 is a format error" rule.
    """
    tst = asn1_tsp.TSTInfo()
    tst["version"] = "v1"
    tst["policy"] = TSA_POLICY
    tst["message_imprint"] = asn1_tsp.MessageImprint(
        {
            "hash_algorithm": {"algorithm": hash_algorithm},
            "hashed_message": imprint,
        }
    )
    tst["serial_number"] = 2
    tst["gen_time"] = gen_time
    if accuracy is not None:
        seconds, millis, micros = accuracy
        components: dict[str, int] = {}
        if seconds is not None:
            components["seconds"] = seconds
        if millis is not None:
            components["millis"] = millis
        if micros is not None:
            components["micros"] = micros
        tst["accuracy"] = components
    tst["ordering"] = False
    return tst


def _signed_attributes(
    tst_der: bytes,
    certificate_der: bytes,
    *,
    ess: str = "v2",
    message_digest_override: bytes | None = None,
    content_type_value: str = "tst_info",
) -> Any:
    """CMS signed attributes for one token; *ess* picks the ESS variant."""
    attributes = asn1_cms.CMSAttributes()
    attributes.append(
        asn1_cms.CMSAttribute(
            {"type": "content_type", "values": [content_type_value]}
        )
    )
    attributes.append(
        asn1_cms.CMSAttribute(
            {
                "type": "signing_time",
                "values": [asn1_cms.Time({"utc_time": FIXED_SIGNING_TIME})],
            }
        )
    )
    message_digest = (
        message_digest_override
        if message_digest_override is not None
        else _sha256_bytes(tst_der)
    )
    attributes.append(
        asn1_cms.CMSAttribute(
            {"type": "message_digest", "values": [message_digest]}
        )
    )
    if ess == "v2":
        attributes.append(
            asn1_cms.CMSAttribute(
                {
                    "type": "signing_certificate_v2",
                    "values": [
                        asn1_tsp.SigningCertificateV2(
                            {
                                "certs": [
                                    asn1_tsp.ESSCertIDv2(
                                        {
                                            "hash_algorithm": {"algorithm": "sha256"},
                                            "cert_hash": _sha256_bytes(certificate_der),
                                        }
                                    )
                                ]
                            }
                        )
                    ],
                }
            )
        )
    elif ess == "v1":
        attributes.append(
            asn1_cms.CMSAttribute(
                {
                    "type": "signing_certificate",
                    "values": [
                        asn1_tsp.SigningCertificate(
                            {
                                "certs": [
                                    asn1_tsp.ESSCertID(
                                        {
                                            "cert_hash": hashlib.sha1(
                                                certificate_der
                                            ).digest()
                                        }
                                    )
                                ]
                            }
                        )
                    ],
                }
            )
        )
    elif ess != "none":
        raise SystemExit("unknown ESS variant %r" % (ess,))
    return attributes


def _crafted_tsr(
    imprint: bytes,
    *,
    certificate_der: bytes | None = None,
    ess: str = "v2",
    include_certificate: bool = True,
    message_digest_override: bytes | None = None,
    tamper_signature: bool = False,
    status: int = 0,
    imprint_algorithm: str = "sha256",
    imprint_bytes: bytes | None = None,
    encap_content_type: str = "tst_info",
    attribute_content_type: str = "tst_info",
    signer_digest_algorithm: str = "sha256",
    certificates_override: Sequence[bytes] | None = None,
    accuracy: tuple[int | None, int | None, int | None] | None = None,
    gen_time: datetime.datetime | None = None,
) -> bytes:
    """Build one DER TimeStampResp deterministically (see module section note)."""
    signer_der = certificate_der if certificate_der is not None else _tsa_certificate_der()
    signer_certificate = asn1_x509.Certificate.load(signer_der)
    tst = _tst_info(
        imprint_bytes if imprint_bytes is not None else imprint,
        hash_algorithm=imprint_algorithm,
        accuracy=accuracy,
        gen_time=gen_time if gen_time is not None else FIXED_GEN_TIME,
    )
    attributes = _signed_attributes(
        tst.dump(),
        signer_der,
        ess=ess,
        message_digest_override=message_digest_override,
        content_type_value=attribute_content_type,
    )
    _digest_classes = {
        "sha256": crypto_hashes.SHA256,
        "sha384": crypto_hashes.SHA384,
        "sha512": crypto_hashes.SHA512,
    }
    signature = _tsa_private_key().sign(
        attributes.untag().dump(),
        crypto_padding.PKCS1v15(),
        _digest_classes[signer_digest_algorithm](),
    )
    if tamper_signature:
        signature = bytes([signature[0] ^ 0x01]) + signature[1:]
    signer_info = asn1_cms.SignerInfo()
    signer_info["version"] = "v1"
    signer_info["sid"] = asn1_cms.SignerIdentifier(
        {
            "issuer_and_serial_number": asn1_cms.IssuerAndSerialNumber(
                {
                    "issuer": signer_certificate.issuer,
                    "serial_number": signer_certificate.serial_number,
                }
            )
        }
    )
    signer_info["digest_algorithm"] = {"algorithm": signer_digest_algorithm}
    signer_info["signed_attrs"] = attributes
    signer_info["signature_algorithm"] = {"algorithm": "rsassa_pkcs1v15"}
    signer_info["signature"] = signature
    encapsulated = asn1_cms.EncapsulatedContentInfo(
        {
            "content_type": encap_content_type,
            "content": asn1_cms.ParsableOctetString(parsed=tst)
            if encap_content_type == "tst_info"
            else asn1_cms.ParsableOctetString(tst.dump()),
        }
    )
    signed_data = asn1_cms.SignedData()
    signed_data["version"] = "v3"
    signed_data["digest_algorithms"] = [{"algorithm": "sha256"}]
    signed_data["encap_content_info"] = encapsulated
    if certificates_override is not None:
        signed_data["certificates"] = [
            asn1_cms.CertificateChoices(
                {"certificate": asn1_x509.Certificate.load(der)}
            )
            for der in certificates_override
        ]
    elif include_certificate:
        signed_data["certificates"] = [
            asn1_cms.CertificateChoices({"certificate": signer_certificate})
        ]
    signed_data["signer_infos"] = [signer_info]
    token = asn1_cms.ContentInfo(
        {"content_type": "signed_data", "content": signed_data}
    )
    response = asn1_tsp.TimeStampResp()
    status_info = asn1_tsp.PKIStatusInfo()
    status_info["status"] = status
    response["status"] = status_info
    response["time_stamp_token"] = token
    return response.dump()


# Manifest attestation with the timestamp chain (spec §12; renewals included).


def _seal_with_timestamps(
    files: dict[str, bytes],
    manifest_value: dict[str, Any],
    entries: Sequence[tuple[str, bytes, str | None]],
) -> tuple[dict[str, bytes], str]:
    """Write manifest.json and signatures/manifest.sig.json with a TSR chain.

    *entries* is ``(relative path, tsr bytes, renews)`` in path order; the
    ``renews`` member points at the previous reply of the single chain (or is
    ``None`` for the chain head).
    """
    files["manifest.json"] = canonical(manifest_value)
    manifest_digest_value = recordlib.manifest_digest(files["manifest.json"])
    base_sigfile = recordlib.manifest_sigfile(manifest_digest_value, ("human-1",))
    timestamps = []
    for relative, data, renews in sorted(entries):
        files[relative] = data
        timestamps.append(
            {
                "path": relative,
                "digest": wcj.sha256_digest(data),
                "renews": renews,
            }
        )
    sigfile = {
        "digest": manifest_digest_value,
        "format": FORMAT,
        "signatures": base_sigfile["signatures"],
        "timestamps": timestamps,
    }
    files["signatures/manifest.sig.json"] = canonical(sigfile)
    return files, manifest_digest_value


def _build_timestamped_container(
    records: Sequence[dict[str, Any]],
    timestamp_builder: Callable[[bytes], Sequence[tuple[str, bytes, str | None]]],
    *,
    level: str = "L2",
    created_at: str = recordlib.T0,
    manifest_signers: Sequence[str] = ("human-1",),
) -> dict[str, bytes]:
    """Build a container and add the given timestamp chain to its sig file."""
    files = recordlib.build_container(
        records,
        level=level,
        created_at=created_at,
        manifest_signers=manifest_signers,
    )
    manifest_value = parse(files["manifest.json"])
    manifest_bytes = canonical(manifest_value)
    manifest_digest_value = recordlib.manifest_digest(manifest_bytes)
    imprint = bytes.fromhex(manifest_digest_value[len("sha256:") :])
    return _seal_with_timestamps(files, manifest_value, timestamp_builder(imprint))[0]


def _tampered_signature_value(value: str) -> bytes:
    """Decode one 64-byte base64url signature and flip its first bit."""
    raw = keyutil.b64url_decode(value, expected_len=64)
    return bytes([raw[0] ^ 0x01]) + raw[1:]


def _zip_with_traversal(files: dict[str, bytes]) -> bytes:
    """Deterministic STORED zip that also contains one path-escaping entry."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
        for path in sorted(files):
            info = zipfile.ZipInfo(path, date_time=(2026, 11, 10, 0, 0, 0))
            info.external_attr = 0o644 << 16
            info.create_system = 3
            archive.writestr(info, files[path])
        info = zipfile.ZipInfo("../escape.json", date_time=(2026, 11, 10, 0, 0, 0))
        info.external_attr = 0o644 << 16
        info.create_system = 3
        archive.writestr(info, b"{}\n")
    return buffer.getvalue()


def _previous_manifest_bytes(*, origin_instance: str | None = None) -> bytes:
    """Manifest bytes of a tiny valid L0 container (used as previous/)."""
    return recordlib.build_container(
        [recordlib.key_declaration("human-2")],
        level="L0",
        created_at=recordlib.EARLY,
        manifest_signers=("human-2",),
        origin_value=(
            None
            if origin_instance is None
            else recordlib.origin(origin_instance)
        ),
    )["manifest.json"]


def _chain_previous_digest() -> str:
    return recordlib.manifest_digest(_previous_manifest_bytes())


def _chain_container(
    case_dir: Path, *, mismatch: bool, origin_mismatch: bool = False
) -> dict[str, bytes]:
    """Build container c2 that embeds the previous manifest bytes.

    ``origin_mismatch`` makes the embedded previous manifest come from another
    origin (different instance key) while its digest still matches, which is
    the manifest-chain same-origin defect.
    """
    previous_bytes = _previous_manifest_bytes(
        origin_instance=(
            recordlib.kid("human-2") if origin_mismatch else None
        )
    )
    previous_digest = recordlib.manifest_digest(previous_bytes)
    if mismatch:
        previous_digest = "sha256:" + "22" * 32
    files = recordlib.build_container(
        [recordlib.key_declaration("human-1")],
        level="L0",
        created_at=recordlib.T1,
        manifest_signers=("human-1",),
        previous_manifest={"digest": previous_digest},
        previous_manifest_bytes=previous_bytes,
    )
    return wrap(files)


def _l0_with_chain_files() -> dict[str, bytes]:
    """L0 container whose manifest nevertheless claims a chain head."""
    built = recordlib.build_container(SIMPLE_RECORDS(), level="L0")

    def mutator(manifest: dict[str, Any]) -> dict[str, Any]:
        result = dict(manifest)
        result["chain"] = {"algorithm": "sha256", "head": "sha256:" + "77" * 32}
        return result

    return recordlib.mutate_manifest(built, mutator, resign_with=("human-1",))


def _previous_external_mismatch_files() -> dict[str, bytes]:
    """Chain-valid c2 plus a --previous container whose manifest differs."""
    files = _chain_container(Path("."), mismatch=False)
    # A genuinely different previous container: same origin, different contents
    # (different created_at), so its manifest digest differs from the embedded
    # previous/manifest.json that c2 commits to.
    other_bytes = recordlib.build_container(
        [recordlib.key_declaration("human-2")],
        level="L0",
        created_at=recordlib.T5,
        manifest_signers=("human-2",),
    )["manifest.json"]
    files["previous-container/manifest.json"] = other_bytes
    return files


def _previous_external_mismatch_files_checked() -> dict[str, bytes]:
    return _previous_external_mismatch_files()


def _manifest_sig_record_prefix_files() -> dict[str, bytes]:
    """A container whose manifest signature is made over the record domain."""
    files = recordlib.build_container(SIMPLE_RECORDS())
    sigfile = wcj.parse_strict(files["signatures/manifest.sig.json"])
    message = keyutil.SIG_DOMAIN + sigfile["digest"].encode("ascii")
    signature = recordlib.key("human-1").sign(message)
    sigfile["signatures"] = [
        {
            "alg": "ed25519",
            "key": recordlib.kid("human-1"),
            "value": keyutil.b64url_encode(signature),
        }
    ]
    files["signatures/manifest.sig.json"] = canonical(sigfile)
    return files


# ---------------------------------------------------------------------------
# container cases: layout, manifest, records/ blobs/, chain
# ---------------------------------------------------------------------------

# A single valid self-signed key declaration is enough for the container-level
# cases: the manifest checks must fail before any record verdict is produced.
SIMPLE_RECORDS = lambda: [recordlib.key_declaration("human-1")]  # noqa: E731


def _two_records() -> list[dict[str, Any]]:
    return [
        recordlib.key_declaration("human-1"),
        recordlib.signed(note("container-note-2"), "human-1"),
    ]


declare(
    "container",
    "l0-minimal",
    "container",
    "container",
    "valid",
    build=lambda case_dir: container(SIMPLE_RECORDS()),
    args=("--keys", "@keyset"),
    limitations=("L_OFFLINE_CONTEXT",),
    expected_container={
        "level_claimed": "L0",
        "level_verified": "L0",
        "chain": {"status": "absent"},
        "previous_manifest_digest": None,
        "record_count": 1,
    },
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes="SPECIAL CASE: the worked example of spec/offline-verification.md. One "
    "weave.key.declared record signed by its own key, an L0 manifest signed by "
    "that key, every byte canonical, nothing else. The byte-level manual "
    "sha256sum/openssl procedure still walks it end to end; record trust comes "
    "from the local trust input (--keys @keyset, revision-2 R2): without it the "
    "same bytes are unverifiable (see container/self-attested-root-untrusted).",
)

declare(
    "container",
    "manifest-unsigned",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_UNSIGNED",),
    build=lambda case_dir: mutate_sigfile(
        recordlib.build_container(SIMPLE_RECORDS()),
        lambda sigfile: {**sigfile, "signatures": []},
    ),
    notes="manifest attestation lists no signatures: a manifest MUST be signed "
    "(§11.3, I2); digest is correct and the container is otherwise sound.",
)

declare(
    "container",
    "manifest-sig-invalid",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_SIG_INVALID",),
    build=lambda case_dir: mutate_sigfile(
        recordlib.build_container(SIMPLE_RECORDS()),
        lambda sigfile: {
            **sigfile,
            "signatures": [
                {
                    **sigfile["signatures"][0],
                    "value": keyutil.b64url_encode(
                        _tampered_signature_value(sigfile["signatures"][0]["value"])
                    ),
                }
            ],
        },
    ),
    notes="A genuine manifest signature with one raw byte flipped must fail "
    "E_MANIFEST_SIG_INVALID (§2.4/§11.3).",
)

declare(
    "container",
    "manifest-digest-wrong",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_DIGEST",),
    build=lambda case_dir: mutate_sigfile(
        recordlib.build_container(SIMPLE_RECORDS()),
        lambda sigfile: {**sigfile, "digest": "sha256:" + "11" * 32},
    ),
    notes="signatures/manifest.sig.json.digest does not equal the §2.4 manifest "
    "digest; the digest check precedes signature verification (§14.5).",
)

declare(
    "container",
    "manifest-format-wrong",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_FORMAT",),
    build=lambda case_dir: mutate(
        recordlib.build_container(SIMPLE_RECORDS()),
        lambda manifest: {**manifest, "format": "weave-record/2"},
    ),
    notes="manifest.format is not weave-record/1; re-sealed so the digest and "
    "signature are internally consistent and only the format check fails.",
)

declare(
    "container",
    "manifest-version-unsupported",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_VERSION",),
    build=lambda case_dir: mutate(
        recordlib.build_container(SIMPLE_RECORDS()),
        lambda manifest: {**manifest, "manifest_version": 2},
    ),
    notes="H0 supports only manifest_version 1; an unknown integer version is "
    "unsupported (E_MANIFEST_VERSION), never silently accepted (K3).",
)

declare(
    "container",
    "record-extra",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_RECORD_EXTRA",),
    build=lambda case_dir: _record_extra_files(),
    notes="records/ contains a well-formed file that the manifest does not list "
    "(§11.6): every record file must be listed exactly once.",
)

declare(
    "container",
    "manifest-id-kind-mismatch",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_RECORDS",),
    build=lambda case_dir: _manifest_id_kind_mismatch_files(),
    notes="manifest.records[] entries claim the id and kind of the record they "
    "list; here the kind claim (weave.key.revoked) contradicts the envelope kind "
    "(weave.key.declared) inside records/<digest>.json while the digest is still "
    "correct. The manifest/records listing is inconsistent: E_MANIFEST_RECORDS "
    "(§11.2/§11.6). Re-sealed so only the cross-check fails.",
)

declare(
    "container",
    "record-missing",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_RECORD_MISSING",),
    build=lambda case_dir: drop(
        recordlib.build_container(SIMPLE_RECORDS()), record_path(
            recordlib.build_container(SIMPLE_RECORDS())
        )
    ),
    args=("--keys", "@keyset"),
    notes="A digest listed in manifest.records has no files/records/<hex>.json "
    "file (§11.6).",
)

declare(
    "container",
    "record-digest-mismatch",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_RECORD_DIGEST",),
    build=lambda case_dir: (
        lambda files: replace(
            files,
            record_path(files),
            canonical(note("container-tampered", body={"tampered": True})),
        )
    )(recordlib.build_container(SIMPLE_RECORDS())),
    args=("--keys", "@keyset"),
    notes="The records/ file content no longer hashes to its filename/manifest "
    "digest (§11.6).",
)

declare(
    "container",
    "manifest-records-unsorted",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_RECORDS",),
    build=lambda case_dir: mutate(
        recordlib.build_container(_two_records()),
        lambda manifest: {
            **manifest,
            "records": list(reversed(manifest["records"])),
        },
    ),
    notes="manifest.records must be sorted by digest ascending with unique "
    "digests (§11.2); two genuinely sorted entries are reversed here.",
)

declare(
    "container",
    "unknown-top-level-entry",
    "container",
    "container",
    "invalid",
    errors=("E_CONTAINER_ENTRY",),
    build=lambda case_dir: replace(
        recordlib.build_container(SIMPLE_RECORDS()), "notes.txt", b"not listed\n"
    ),
    notes="A file outside the closed container layout is E_CONTAINER_ENTRY "
    "(§11.1); the check runs during entry enumeration, before manifest checks.",
)

declare(
    "container",
    "zip-valid",
    "container",
    "container.zip",
    "valid",
    build=lambda case_dir: zip_wrap(recordlib.build_container(SIMPLE_RECORDS())),
    args=("--keys", "@keyset"),
    expected_container={"level_claimed": "L0", "level_verified": "L0"},
    notes="Positive zip form (§11.9): the same layout, STORED entries, POSIX "
    "relative paths; must verify like the directory form.",
)

declare(
    "container",
    "zip-traversal",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ENTRY",),
    build=lambda case_dir: {
        "container.zip": _zip_with_traversal(
            recordlib.build_container(SIMPLE_RECORDS())
        )
    },
    notes="A zip entry whose path escapes the container root must be rejected "
    "during safe entry enumeration (§11.1/§11.9), before any manifest parsing.",
)

declare(
    "container",
    "blobs-mismatch",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_BLOB",),
    build=lambda case_dir: _blobs_mismatch_files(),
    args=("--keys", "@keyset"),
    notes="blobs/sha256/<hex> content must hash to the manifest.blobs entry and "
    "match its size (§11.6); the bytes are altered after the manifest is sealed.",
)

declare(
    "container",
    "readable-ignored",
    "container",
    "container",
    "valid",
    build=lambda case_dir: replace(
        recordlib.build_container(SIMPLE_RECORDS()),
        "readable/notes.txt",
        b"human readable view, never hashed and never trusted\n",
    ),
    args=("--keys", "@keyset"),
    expected_container={"level_claimed": "L0", "level_verified": "L0"},
    notices=("N_READABLE_PRESENT",),
    notes="readable/ is a human view outside the digest (§11.8, I1): arbitrary "
    "bytes there must not change validity, and the entries are never "
    "decompressed or CRC-checked. The container contains a readable/ entry, so "
    "the report MUST carry N_READABLE_PRESENT (it is no longer optional).",
)

declare(
    "container",
    "chain-valid",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _chain_container(case_dir, mismatch=False),
    args=("--keys", "@keyset"),
    expected_container={
        "level_claimed": "L0",
        "level_verified": "L0",
        "previous_manifest_digest": _chain_previous_digest(),
    },
    notices=("N_PREVIOUS_SIG_UNVERIFIED",),
    limitations=("L_OFFLINE_CONTEXT", "L_PREVIOUS_SIG_UNVERIFIED"),
    notes="Container c2 embeds c1's manifest under previous/manifest.json and "
    "commits previous_manifest.digest == manifest-digest(c1 bytes) (§11.5, D1). "
    "The previous manifest's own signature is not re-verified, so the report "
    "MUST carry N_PREVIOUS_SIG_UNVERIFIED and the L_PREVIOUS_SIG_UNVERIFIED "
    "limitation identifier.",
)

declare(
    "container",
    "chain-digest-mismatch",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_CHAIN",),
    build=lambda case_dir: _chain_container(case_dir, mismatch=True),
    args=("--keys", "@keyset"),
    notes="previous_manifest.digest does not equal the digest of the embedded "
    "previous/manifest.json bytes (§11.5).",
)

declare(
    "container",
    "chain-missing",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_CHAIN_MISSING",),
    build=lambda case_dir: drop(
        _chain_container(case_dir, mismatch=False),
        "container/previous/manifest.json",
    ),
    args=("--keys", "@keyset"),
    notes="previous_manifest is non-null but previous/manifest.json is absent "
    "(§11.5, E_MANIFEST_CHAIN_MISSING).",
)

declare(
    "container",
    "chain-unexpected-file",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_CHAIN_UNEXPECTED",),
    build=lambda case_dir: replace(
        recordlib.build_container(SIMPLE_RECORDS()),
        "previous/manifest.json",
        _previous_manifest_bytes(),
    ),
    args=("--keys", "@keyset"),
    notes="previous_manifest is null but previous/ contains a manifest: an "
    "unexpected previous container is rejected (§11.5).",
)

declare(
    "container",
    "chain-origin-mismatch",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_CHAIN",),
    build=lambda case_dir: _chain_container(case_dir, mismatch=False, origin_mismatch=True),
    args=("--keys", "@keyset"),
    notes="previous_manifest.digest matches the embedded previous/manifest.json bytes, "
    "but that previous manifest belongs to a different origin. The manifest chain "
    "must stay within the same publisher origin (E_MANIFEST_CHAIN, D1).",
)

declare(
    "container",
    "l0-with-chain",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_LEVEL",),
    build=lambda case_dir: _l0_with_chain_files(),
    notes="A manifest claiming L0 with a non-null chain head: L0 is the level "
    "without an internal chain claim, so this level/contents contradiction is "
    "E_MANIFEST_LEVEL.",
)

declare(
    "container",
    "previous-external-mismatch",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_CHAIN",),
    build=lambda case_dir: _previous_external_mismatch_files_checked(),
    args=("--keys", "@keyset", "--previous", "previous-container"),
    notes="The embedded previous/manifest.json matches previous_manifest.digest, "
    "but the explicitly supplied --previous container has a different manifest "
    "digest: the external chain comparison fails (E_MANIFEST_CHAIN, D1/D2).",
)

declare(
    "container",
    "manifest-sig-record-prefix",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_SIG_INVALID",),
    build=lambda case_dir: _manifest_sig_record_prefix_files(),
    notes="The manifest signature is computed over the record domain prefix "
    "(weave-record/1/sig) instead of the manifest domain. A signature made for one "
    "purpose must never verify for the other (E_MANIFEST_SIG_INVALID, C4).",
)

declare(
    "container",
    "manifest-missing",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_MISSING",),
    build=lambda case_dir: drop(
        wrap(recordlib.build_container(SIMPLE_RECORDS())), "container/manifest.json"
    ),
    expected_input={"sha256": None, "size": None},
    notes="A container directory without manifest.json is E_MANIFEST_MISSING "
    "(§11.1), not "
    "a generic parse error.",
)



# ---------------------------------------------------------------------------
# erasure cases (§10, G3)
# ---------------------------------------------------------------------------


def erased_original(record_id: str = "erasure-original-1") -> dict[str, Any]:
    """The live record that is about to be erased (never exported)."""
    return note(record_id, body={"text": "sensitive original body"})


def erasure_record(
    original: dict[str, Any],
    *,
    record_id: str = "erasure-attestation-1",
    reason: str = "data-subject-request",
    signer: str = "human-1",
    actor_type: str | None = None,
    actor_override: dict[str, Any] | None = None,
    basis: dict[str, Any] | None = None,
    erased_digest: str | None = None,
    with_signature: bool = True,
) -> dict[str, Any]:
    original_digest = recordlib.record_digest(original)
    body = {
        "erased": recordlib.make_ref(
            original["origin"]["instance"],
            original["id"],
            erased_digest if erased_digest is not None else original_digest,
            kind=original["kind"],
        ),
        "reason": reason,
        "reason_note": None,
        "basis": basis,
    }
    record = recordlib.build_record(
        kind="weave.erasure",
        id=record_id,
        actor=(
            actor_override
            if actor_override is not None
            else recordlib.actor(signer, actor_type=actor_type)
        ),
        body=body,
        stage="accepted",
        recorded_at=recordlib.T4,
        origin_instance=kid(signer),
    )
    return recordlib.signed(record, signer) if with_signature else record


def erased_placeholder(
    original: dict[str, Any],
    attestation: dict[str, Any],
    *,
    digest: str | None = None,
) -> dict[str, Any]:
    """The replacement object for an erased record (exact §4.5 shape)."""
    return {
        "format": FORMAT,
        "kind": "weave.erased",
        "origin": original["origin"],
        "id": original["id"],
        "digest": digest if digest is not None else recordlib.record_digest(original),
        "attestation": recordlib.make_ref(
            attestation["origin"]["instance"],
            attestation["id"],
            recordlib.record_digest(attestation),
            kind="weave.erasure",
        ),
    }


def _erasure_valid_files() -> dict[str, bytes]:
    original = erased_original()
    attestation = erasure_record(original)
    placeholder = erased_placeholder(original, attestation)
    return container([placeholder, attestation])


ERASURE_ARGS = ("--keys", "@keyset")

declare(
    "erasure",
    "valid-container",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _erasure_valid_files(),
    args=ERASURE_ARGS,
    records=(
        {"id": "erasure-attestation-1", "verdict": "valid", "errors": []},
        {
            "id": "erasure-original-1",
            "verdict": "erased",
            "errors": [],
        },
    ),
    limitations=("L_ERASED_PLACEHOLDER", "L_OFFLINE_CONTEXT"),
    notes="Positive: the live record is replaced by a weaver.erased placeholder whose "
    "digest is the original record digest and whose attestation resolves to the "
    "signed weave.erasure record; the placeholder's own verdict is 'erased', the "
    "erasure record is valid, and both cross-checks hold (§10.2/§10.3, G3a/G3b).",
)

declare(
    "erasure",
    "unsigned",
    "record",
    "record.json",
    "invalid",
    errors=("E_SIG_REQUIRED",),
    build=lambda case_dir: {
        "record.json": canonical(
            erasure_record(
                erased_original(), record_id="erasure-unsigned-1", with_signature=False
            )
        )
    },
    args=ERASURE_ARGS,
    notes="A weave.erasure record MUST be per-record signed (§4.4); without sigs it "
    "is E_SIG_REQUIRED before any body/ref check.",
)

declare(
    "erasure",
    "reason-invalid",
    "record",
    "record.json",
    "invalid",
    errors=("E_KIND_BODY_SCHEMA",),
    build=lambda case_dir: {
        "record.json": canonical(
            erasure_record(erased_original(), reason="because-i-said-so")
        )
    },
    args=ERASURE_ARGS,
    notes="The erasure reason is a closed enum (§10.2); an unknown value is a kind "
    "body schema failure. Genuinely signed so the check is reached.",
)

declare(
    "erasure",
    "digest-mismatch",
    "container",
    "container",
    "invalid",
    errors=("E_ERASE_DIGEST_MISMATCH",),
    build=lambda case_dir: (
        lambda original, attestation: container(
            [
                erased_placeholder(
                    original,
                    attestation,
                    digest=recordlib.record_digest(original),
                ),
                attestation,
            ]
        )
    )(
        erased_original(),
        erasure_record(
            erased_original(), erased_digest="sha256:" + "33" * 32
        ),
    ),
    args=ERASURE_ARGS,
    notes="The erasure record's erased reference names a different digest than the "
    "placeholder it attests (§10.3): E_ERASE_DIGEST_MISMATCH.",
)

declare(
    "erasure",
    "attestation-missing",
    "container",
    "container",
    "invalid",
    errors=("E_ERASE_ATTESTATION",),
    build=lambda case_dir: container(
        [
            {
                "format": FORMAT,
                "kind": "weave.erased",
                "origin": recordlib.origin(kid("human-1")),
                "id": "erasure-orphan-1",
                "digest": "sha256:" + "44" * 32,
                "attestation": recordlib.make_ref(
                    kid("human-1"),
                    "no-such-erasure",
                    "sha256:" + "55" * 32,
                    kind="weave.erasure",
                ),
            }
        ]
    ),
    args=ERASURE_ARGS,
    notes="A placeholder whose attestation reference resolves to nothing is "
    "E_ERASE_ATTESTATION (§4.5/§10.3): an erasure claim without its attestation is not "
    "acceptable evidence.",
)

declare(
    "erasure",
    "contradiction",
    "container",
    "container",
    "invalid",
    errors=("E_ERASE_CONTRADICTION",),
    build=lambda case_dir: (
        lambda original, attestation: container(
            [original, erased_placeholder(original, attestation), attestation]
        )
    )(erased_original(), erasure_record(erased_original())),
    args=ERASURE_ARGS,
    notes="The same origin+id appears both as the live record and as an erased "
    "placeholder: erasure must replace the record, never coexist with it (§10.1, "
    "G3e: withdrawn records are appended, only erasure replaces).",
)

declare(
    "erasure",
    "actor-program-without-grant",
    "record",
    "record.json",
    "invalid",
    errors=("E_ERASE_ACTOR",),
    build=lambda case_dir: {
        "record.json": canonical(
            erasure_record(
                erased_original(),
                record_id="erasure-program-1",
                signer="program-1",
                actor_type="program",
            )
        )
    },
    args=ERASURE_ARGS,
    notes="Only a human may execute an erasure (§10.2, G3a): a program actor is "
    "E_ERASE_ACTOR invalid (the record is correctly signed by its own key, so the "
    "actor rule is the defect).",
)


# ---------------------------------------------------------------------------
# grant cases (§5.4/§5.5; principle "agents only propose unless granted")
# ---------------------------------------------------------------------------

GRANT_ARGS = ("--keys", "@keyset")
GRANT_ACTIONS = ["propose", "accept", "reject", "withdraw", "supersede", "erase", "grant"]


def parent_ref(grant: dict[str, Any]) -> dict[str, Any]:
    return recordlib.make_ref(
        grant["origin"]["instance"],
        grant["id"],
        recordlib.record_digest(grant),
        kind="weave.grant",
    )


def root_grant(
    *,
    record_id: str = "grant-root-1",
    granter: str = "human-1",
    grantee: str = "agent-1",
    kinds: Sequence[str] = ("example.note",),
    actions: Sequence[str] = ("propose", "accept"),
    scope: Sequence[str] = ("example",),
    valid_from: str = recordlib.T0,
    valid_until: str | None = recordlib.T9,
    recorded_at: str | None = None,
    transferable: bool = True,
    revocation: Sequence[str] | None = None,
) -> dict[str, Any]:
    """A root weave.grant issued by a human key (spec §5.5)."""
    body = {
        "action": "grant",
        "grant": {
            "grantee": {"key": kid(grantee)},
            "kinds": list(kinds),
            "actions": list(actions),
            "scope": list(scope),
            "valid_from": valid_from,
            "valid_until": valid_until,
            "transferable": transferable,
            "evidence": None,
            "remedy": None,
        },
    }
    if revocation is not None:
        body["grant"]["revocation"] = [kid(name) for name in revocation]
    record = recordlib.build_record(
        kind="weave.grant",
        id=record_id,
        actor=recordlib.actor(granter),
        body=body,
        stage="accepted",
        recorded_at=recorded_at if recorded_at is not None else valid_from,
        origin_instance=kid(granter),
    )
    return recordlib.signed(record, granter)


def delegated_grant(
    parent: dict[str, Any],
    *,
    record_id: str = "grant-sub-1",
    sub_granter: str = "agent-1",
    grantee: str = "agent-2",
    kinds: Sequence[str] = ("example.note",),
    actions: Sequence[str] = ("propose",),
    scope: Sequence[str] = ("example",),
    valid_from: str = recordlib.T1,
    valid_until: str | None = recordlib.T8,
    transferable: bool = False,
    recorded_at: str | None = None,
) -> dict[str, Any]:
    """A delegated sub-grant signed by an agent under a parent grant."""
    body = {
        "action": "grant",
        "grant": {
            "grantee": {"key": kid(grantee)},
            "kinds": list(kinds),
            "actions": list(actions),
            "scope": list(scope),
            "valid_from": valid_from,
            "valid_until": valid_until,
            "transferable": transferable,
            "evidence": None,
            "remedy": None,
        },
    }
    actor = recordlib.actor(
        sub_granter,
        model="example/model@1.2.3",
        on_behalf_of=kid("human-1"),
        grant=parent_ref(parent),
        idempotency_key="idem-" + record_id,
    )
    record = recordlib.build_record(
        kind="weave.grant",
        id=record_id,
        actor=actor,
        body=body,
        stage="accepted",
        recorded_at=recorded_at if recorded_at is not None else valid_from,
        origin_instance=kid(sub_granter),
    )
    return recordlib.signed(record, sub_granter)


def _agent_grant_without_parent() -> dict[str, Any]:
    """An agent-signed weave.grant whose actor.grant resolves to nothing."""
    body = {
        "action": "grant",
        "grant": {
            "grantee": {"key": kid("agent-2")},
            "kinds": ["example.note"],
            "actions": ["propose"],
            "scope": ["example"],
            "valid_from": recordlib.T1,
            "valid_until": recordlib.T8,
            "transferable": False,
            "evidence": None,
            "remedy": None,
        },
    }
    actor = recordlib.actor(
        "agent-1",
        model="example/model@1.2.3",
        on_behalf_of=kid("human-1"),
        grant=recordlib.make_ref(
            kid("human-1"), "no-such-parent-grant", "sha256:" + "77" * 32, kind="weave.grant"
        ),
        idempotency_key="idem-agent-grant-no-parent",
    )
    record = recordlib.build_record(
        kind="weave.grant",
        id="grant-agent-no-parent",
        actor=actor,
        body=body,
        stage="accepted",
        recorded_at=recordlib.T1,
        origin_instance=kid("agent-1"),
    )
    return recordlib.signed(record, "agent-1")


def grant_revocation(
    grant: dict[str, Any],
    *,
    record_id: str = "grant-revoke-1",
    signer: str = "human-1",
    effective_at: str = recordlib.T3,
    revokes_digest: str | None = None,
    revokes_ref: dict[str, Any] | None = None,
) -> dict[str, Any]:
    body = {
        "action": "revoke",
        "revoke": {
            "revokes": revokes_ref
            if revokes_ref is not None
            else recordlib.make_ref(
                grant["origin"]["instance"],
                grant["id"],
                revokes_digest
                if revokes_digest is not None
                else recordlib.record_digest(grant),
                kind="weave.grant",
            ),
            "effective_at": effective_at,
            "reason": None,
        },
    }
    record = recordlib.build_record(
        kind="weave.grant",
        id=record_id,
        actor=recordlib.actor(signer),
        body=body,
        stage="accepted",
        recorded_at=effective_at,
        origin_instance=kid(signer),
    )
    return recordlib.signed(record, signer)


def agent_action(
    grant: dict[str, Any],
    *,
    record_id: str = "agent-action-1",
    key_name: str = "agent-1",
    kind: str = "example.note",
    stage: str = "accepted",
    recorded_at: str = recordlib.T2,
) -> dict[str, Any]:
    """A record authored by an agent citing the given grant (§5.4)."""
    actor = recordlib.actor(
        key_name,
        model="example/model@1.2.3",
        on_behalf_of=kid("human-1"),
        grant=parent_ref(grant),
        idempotency_key="idem-" + record_id,
    )
    record = recordlib.build_record(
        kind=kind,
        id=record_id,
        actor=actor,
        body={"text": "agent action"},
        stage=stage,
        recorded_at=recorded_at,
    )
    return recordlib.signed(record, key_name)


declare(
    "grant",
    "valid-root",
    "record",
    "record.json",
    "valid",
    build=lambda case_dir: {
        "record.json": canonical(
            root_grant(
                kinds=("example.note", "example.receipt"),
                actions=("propose", "accept"),
            )
        )
    },
    args=GRANT_ARGS,
    expected_digest=True,
    notes="Baseline root grant: a human key issues kind, action, scope, validity "
    "and transferability for one agent; signed by the granter's key (§5.5).",
)

declare(
    "grant",
    "agent-grant-without-parent",
    "record",
    "record.json",
    "unverifiable",
    errors=("E_GRANT_UNRESOLVED",),
    build=lambda case_dir: {
        "record.json": canonical(
            _agent_grant_without_parent()
        )
    },
    args=GRANT_ARGS,
    notes="An agent-signed weave.grant is a delegated sub-grant. Its actor.grant "
    "reference is absent from the verification context, so the delegation cannot "
    "be checked: unverifiable E_GRANT_UNRESOLVED (§5.4/§5.5, registry distinction: "
    "E_GRANT_GRANTER is only for a parent that is resolvable but does not permit "
    "issuing grants — see grant/parent-not-authorising).",
)

declare(
    "grant",
    "parent-not-authorising",
    "container",
    "container",
    "invalid",
    errors=("E_GRANT_GRANTER",),
    build=lambda case_dir: (
        lambda parent: container(
            [
                parent,
                delegated_grant(parent, record_id="grant-sub-parent-not-authorising"),
            ]
        )
    )(
        root_grant(
            record_id="grant-root-not-authorising",
            kinds=("example.note",),
            actions=("propose", "accept", "grant"),
            transferable=True,
        )
    ),
    args=GRANT_ARGS,
    records=(
        {"id": "grant-root-not-authorising", "verdict": "valid", "errors": []},
        {
            "id": "grant-sub-parent-not-authorising",
            "verdict": "invalid",
            "errors": ["E_GRANT_GRANTER"],
        },
    ),
    notes="The parent grant IS resolvable and transferable, but its kinds list does "
    "not contain weave.grant (it only allows example.note) and therefore does not "
    "authorise issuing further grants. A resolvable parent that does not permit "
    "granting is invalid E_GRANT_GRANTER (§5.5) — the companion case to "
    "agent-grant-without-parent (unresolvable => unverifiable).",
)

declare(
    "grant",
    "sub-grant-parent-not-transferable",
    "container",
    "container",
    "invalid",
    errors=("E_GRANT_NOT_TRANSFERABLE",),
    build=lambda case_dir: (
        lambda parent: container(
            [parent, delegated_grant(parent, record_id="grant-sub-notransfer")]
        )
    )(
        root_grant(
            record_id="grant-root-notransfer",
            kinds=("weave.grant", "example.note"),
            actions=("grant", "propose", "accept"),
            transferable=False,
        )
    ),
    args=GRANT_ARGS,
    records=(
        {"id": "grant-root-notransfer", "verdict": "valid", "errors": []},
        {
            "id": "grant-sub-notransfer",
            "verdict": "invalid",
            "errors": ["E_GRANT_NOT_TRANSFERABLE"],
        },
    ),
    notes="A delegated sub-grant may only exist under a parent whose "
    "transferable=true (§5.5); a parent grant defaults to non-transferable in the "
    "decision draft, and delegation of a non-transferable grant is invalid.",
)

declare(
    "grant",
    "sub-grant-expands-kinds",
    "container",
    "container",
    "invalid",
    errors=("E_GRANT_DELEGATION_EXCEEDS",),
    build=lambda case_dir: (
        lambda parent: container(
            [
                parent,
                delegated_grant(
                    parent,
                    record_id="grant-sub-exceeds",
                    kinds=("example.note", "example.receipt"),
                ),
            ]
        )
    )(
        root_grant(
            record_id="grant-root-exceeds",
            kinds=("weave.grant", "example.note"),
            actions=("grant", "propose", "accept"),
            transferable=True,
        )
    ),
    args=GRANT_ARGS,
    notes="A sub-grant's kinds must be a subset of its parent's kinds and its "
    "validity window must be inside the parent's (§5.5): granting example.receipt "
    "under a parent that only allows example.note exceeds the delegation.",
)

declare(
    "grant",
    "kind-not-covered",
    "container",
    "container",
    "invalid",
    errors=("E_GRANT_NOT_APPLICABLE",),
    build=lambda case_dir: (
        lambda grant: container(
            [grant, agent_action(grant, record_id="agent-kind-not-covered", kind="example.receipt")]
        )
    )(
        root_grant(
            record_id="grant-root-kind",
            kinds=("example.note",),
            actions=("propose", "accept"),
        )
    ),
    args=GRANT_ARGS,
    notes="An agent record whose kind is not listed in the cited grant is invalid "
    "(§5.4, E_GRANT_NOT_APPLICABLE): the authorization must cover the kind.",
)

declare(
    "grant",
    "grantee-mismatch",
    "container",
    "container",
    "invalid",
    errors=("E_GRANT_GRANTEE_MISMATCH",),
    build=lambda case_dir: (
        lambda grant: container(
            [grant, agent_action(grant, record_id="agent-grantee-mismatch")]
        )
    )(
        root_grant(
            record_id="grant-root-grantee",
            grantee="agent-2",
            kinds=("example.note",),
            actions=("propose", "accept"),
        )
    ),
    args=GRANT_ARGS,
    notes="The cited grant is issued to agent-2 but the record is authored by "
    "agent-1: agent.key must equal grantee.key (§5.4, E_GRANT_GRANTEE_MISMATCH).",
)

declare(
    "grant",
    "expired",
    "container",
    "container",
    "unverifiable",
    errors=("E_GRANT_EXPIRED",),
    build=lambda case_dir: (
        lambda grant: container([grant, agent_action(grant, record_id="agent-expired", recorded_at=recordlib.T2)])
    )(
        root_grant(
            record_id="grant-root-expired",
            valid_from=recordlib.T0,
            valid_until=recordlib.T1,
        )
    ),
    args=GRANT_ARGS,
    notes="The cited grant expired before the record's claimed recorded_at: the "
    "authorization cannot be checked, so the record and container are "
    "unverifiable, not invalid (§5.4, E_GRANT_EXPIRED).",
)

declare(
    "grant",
    "revoked",
    "container",
    "container",
    "unverifiable",
    errors=("E_GRANT_REVOKED",),
    build=lambda case_dir: (
        lambda grant, revocation: container(
            [
                grant,
                revocation,
                agent_action(grant, record_id="agent-revoked", recorded_at=recordlib.T4),
            ]
        )
    )(
        root_grant(record_id="grant-root-revoked"),
        grant_revocation(
            root_grant(record_id="grant-root-revoked"),
            record_id="grant-revoke-effective",
            effective_at=recordlib.T3,
        ),
    ),
    args=GRANT_ARGS,
    notes="A revocation record is effective at T3; the later agent record (T4) "
    "cites the revoked grant, so it is unverifiable E_GRANT_REVOKED (§5.5/§9.6), "
    "not invalid. Records at or before effective_at would be unaffected.",
)

declare(
    "grant",
    "revoke-ref-not-grant",
    "container",
    "container",
    "invalid",
    errors=("E_GRANT_REVOKE_REF",),
    build=lambda case_dir: (
        lambda grant, first: container(
            [
                grant,
                first,
                grant_revocation(
                    grant,
                    record_id="grant-revoke-targets-revocation",
                    revokes_ref=parent_ref(first),
                ),
            ]
        )
    )(
        root_grant(record_id="grant-root-revoke-ref"),
        grant_revocation(
            root_grant(record_id="grant-root-revoke-ref"),
            record_id="grant-revoke-first",
            effective_at=recordlib.T3,
        ),
    ),
    args=GRANT_ARGS,
    notes="The revocation's revokes reference does resolve to a record of kind "
    "weave.grant, but that record is itself a revoke record (action != grant), so it "
    "is not an authorising grant: E_GRANT_REVOKE_REF invalid. This distinguishes "
    "the reference-resolution check from the authorising-action check.",
)

declare(
    "grant",
    "revocation-default-granter-valid",
    "container",
    "container",
    "valid",
    build=lambda case_dir: (
        lambda grant: container(
            [
                grant,
                grant_revocation(
                    grant, record_id="grant-revoke-default", signer="human-1"
                ),
            ]
        )
    )(
        root_grant(record_id="grant-root-default-granter")
    ),
    args=GRANT_ARGS,
    records=(
        {"id": "grant-root-default-granter", "verdict": "valid", "errors": []},
        {"id": "grant-revoke-default", "verdict": "valid", "errors": []},
    ),
    notes="Positive default revocation authority (Q10): with no explicit "
    "revocation list, the granter's own key may revoke the grant; the revokes "
    "reference resolves to an authorising grant and the revocation is valid.",
)

declare(
    "grant",
    "revoke-signer-not-qualified",
    "container",
    "container",
    "invalid",
    errors=("E_GRANT_REVOKE_SIGNER",),
    build=lambda case_dir: (
        lambda grant: container(
            [
                grant,
                grant_revocation(
                    grant, record_id="grant-revoke-program", signer="program-1"
                ),
            ]
        )
    )(
        root_grant(record_id="grant-root-revoke-signer")
    ),
    args=GRANT_ARGS,
    records=(
        {"id": "grant-root-revoke-signer", "verdict": "valid", "errors": []},
        {
            "id": "grant-revoke-program",
            "verdict": "invalid",
            "errors": ["E_GRANT_REVOKE_SIGNER"],
        },
    ),
    notes="A grant revocation must be signed by the original granter's key or by a "
    "declared human/organization key (§5.5). A program-key-signed revocation of a "
    "human-issued grant is E_GRANT_REVOKE_SIGNER invalid, even though the revokes "
    "reference itself resolves.",
)

declare(
    "grant",
    "agent-accepted-with-grant",
    "container",
    "container",
    "valid",
    build=lambda case_dir: (
        lambda grant: container(
            [grant, agent_action(grant, record_id="agent-covered-accepted")]
        )
    )(
        root_grant(
            record_id="grant-root-covered",
            kinds=("example.note",),
            actions=("propose", "accept"),
        )
    ),
    args=GRANT_ARGS,
    notices=("N_NO_HUMAN_SIGNATURE",),
    records=(
        {"id": "grant-root-covered", "verdict": "valid", "errors": []},
        {"id": "agent-covered-accepted", "verdict": "valid", "errors": []},
    ),
    notes="Positive agent authorization (§5.4): the grant lists example.note and "
    "the accept action, the grantee key equals actor.key, the record's recorded_at "
    "is inside the grant window and the grant is not revoked.",
)


# ---------------------------------------------------------------------------
# key-lifecycle cases (§9)
# ---------------------------------------------------------------------------


def record_signed_by(
    key_name: str,
    record_id: str,
    *,
    recorded_at: str = recordlib.T4,
    kind: str = "example.note",
    stage: str = "proposed",
) -> dict[str, Any]:
    record = recordlib.build_record(
        kind=kind,
        id=record_id,
        actor=recordlib.actor(key_name),
        body={"text": "signed after the key event"},
        stage=stage,
        recorded_at=recorded_at,
    )
    return recordlib.signed(record, key_name)


def key_rotation(
    *,
    record_id: str = "key-rotated-1",
    old_name: str = "key-old",
    new_name: str = "key-new",
    signers: Sequence[str] = ("key-old", "key-new"),
    recorded_at: str = recordlib.T2,
) -> dict[str, Any]:
    """A weave.key.rotated record signed by both the old and the new key (§9.2)."""
    body = {
        "new_key": kid(new_name),
        "new_public_key": key(new_name).public_b64url(),
        "old_key": kid(old_name),
        "old_public_key": key(old_name).public_b64url(),
        "reason": "scheduled rotation",
    }
    record = recordlib.build_record(
        kind="weave.key.rotated",
        id=record_id,
        actor=recordlib.actor(old_name),
        body=body,
        stage="accepted",
        recorded_at=recorded_at,
        origin_instance=kid(old_name),
    )
    return recordlib.signed(record, list(signers))


def undeclared_key_record() -> dict[str, Any]:
    """A record signed by a key that is deliberately not declared anywhere."""
    seed = hashlib.sha256(b"weave-record/1/test-key/undeclared-extra").digest()
    private = keyutil.private_from_seed(seed)
    public = keyutil.public_bytes(private)
    undeclared_id = keyutil.key_id(public)
    record = recordlib.build_record(
        kind="example.note",
        id="key-unknown-1",
        actor={"type": "human", "key": undeclared_id},
        body={"text": "whose key is this?"},
        stage="proposed",
        recorded_at=recordlib.T2,
        origin_instance=undeclared_id,
    )
    digest = recordlib.record_digest(record)
    signature = private.sign(keyutil.SIG_DOMAIN + digest.encode("ascii"))
    record["sigs"] = [
        {
            "alg": "ed25519",
            "key": undeclared_id,
            "value": keyutil.b64url_encode(signature),
        }
    ]
    return record


def declaration_with_mismatched_id() -> dict[str, Any]:
    """A declaration whose body.key contradicts its own public_key.

    The record is signed by the key whose raw bytes it publishes (human-1), so
    the signature verifies through the declaration's bootstrap key material and
    the first failing rule is the §2.5 derivation vs body.key (E_KEY_ID_-
    MISMATCH), not the signature.
    """
    body = {
        "algorithm": "ed25519",
        "key": kid("human-2"),
        "key_type": "human",
        "public_key": key("human-1").public_b64url(),
    }
    record = recordlib.build_record(
        kind="weave.key.declared",
        id="key-declared-id-mismatch",
        actor=recordlib.actor("human-2"),
        body=body,
        stage="accepted",
        recorded_at=recordlib.T0,
        origin_instance=kid("human-2"),
    )
    return recordlib.signed(record, "human-1")


def derived_key(name: str):
    """Deterministic synthetic key material not present in vectors/keys/."""
    seed = hashlib.sha256(b"weave-record/1/test-key/" + name.encode("ascii")).digest()
    private = keyutil.private_from_seed(seed)
    public = keyutil.public_bytes(private)
    return private, public, keyutil.key_id(public)


def _derived_signature(private, key_id: str, record: dict[str, Any]) -> dict[str, str]:
    digest = recordlib.record_digest(record)
    signature = private.sign(keyutil.SIG_DOMAIN + digest.encode("ascii"))
    return {
        "alg": "ed25519",
        "key": key_id,
        "value": keyutil.b64url_encode(signature),
    }


def declaration_with_validity(
    *, record_id: str, valid_until: str, valid_from: str = recordlib.T0
) -> dict[str, Any]:
    """A self-signed key declaration for a fresh key, with a validity window."""
    private, public, key_id = derived_key("expiring-key")
    body = {
        "algorithm": "ed25519",
        "key": key_id,
        "key_type": "human",
        "public_key": keyutil.b64url_encode(public),
        "valid_from": valid_from,
        "valid_until": valid_until,
    }
    record = recordlib.build_record(
        kind="weave.key.declared",
        id=record_id,
        actor={"type": "human", "key": key_id},
        body=body,
        stage="accepted",
        recorded_at=recordlib.T0,
        origin_instance=key_id,
    )
    # A non-root human declaration needs an established human/organization
    # cosignature (Q33); the keyset's self-attested root human-1 provides it.
    signatures = [_derived_signature(private, key_id, record)]
    signatures.append(recordlib.sig_entry(record, "human-1"))
    signatures.sort(key=lambda entry: entry["key"])
    record["sigs"] = signatures
    return record


def record_signed_by_derived(*, record_id: str, recorded_at: str) -> dict[str, Any]:
    private, _public, key_id = derived_key("expiring-key")
    record = recordlib.build_record(
        kind="example.note",
        id=record_id,
        actor={"type": "human", "key": key_id},
        body={"text": "signed with an expiring key"},
        stage="proposed",
        recorded_at=recorded_at,
        origin_instance=key_id,
    )
    record["sigs"] = [_derived_signature(private, key_id, record)]
    return record


LIFECYCLE_ARGS = ("--keys", "@keyset")

declare(
    "key-lifecycle",
    "declared-valid",
    "record",
    "record.json",
    "valid",
    build=lambda case_dir: {
        "record.json": canonical(
            recordlib.key_declaration(
                "human-2", owner="human-1", cosigners=("human-1",)
            )
        )
    },
    args=LIFECYCLE_ARGS,
    expected_digest=True,
    notes="Baseline weave.key.declared: the key publishes its own raw public key, "
    "the key id is the derivation, the declaration is self-signed and an already "
    "established human key cosigns it (Q33; non-root keys need a cosignature).",
)

declare(
    "key-lifecycle",
    "key-id-mismatch",
    "record",
    "record.json",
    "invalid",
    errors=("E_KEY_ID_MISMATCH",),
    build=lambda case_dir: {
        "record.json": canonical(declaration_with_mismatched_id())
    },
    args=LIFECYCLE_ARGS,
    notes="The declared key id is not the §2.5 derivation of the declared public "
    "key: key ids are claims until a declaration supplies the public key and the "
    "verifier recomputes the id (§2.5/§9.1, E_KEY_ID_MISMATCH). The record is "
    "signed by the key whose raw bytes it publishes, so the signature verifies "
    "and the key-id derivation is the first failing rule.",
)

declare(
    "key-lifecycle",
    "declared-not-self-signed",
    "record",
    "record.json",
    "invalid",
    errors=("E_KEY_DECLARED_NOT_SELF_SIGNED",),
    build=lambda case_dir: {
        "record.json": canonical(
            recordlib.key_declaration("human-1", signed_by="human-2")
        )
    },
    args=LIFECYCLE_ARGS,
    notes="A declaration MUST carry a signature by the declared key (§9.1). Here it "
    "carries only the owner's (human-2) signature over it: E_KEY_DECLARED_NOT_"
    "SELF_SIGNED. Note the generic §4.4 signature-presence rule is satisfied (the "
    "sigs array is non-empty and verifies), so this is the specific kind rule.",
)

declare(
    "key-lifecycle",
    "rotated-valid",
    "record",
    "record.json",
    "valid",
    build=lambda case_dir: {"record.json": canonical(key_rotation())},
    args=LIFECYCLE_ARGS,
    expected_digest=True,
    notes="Positive weave.key.rotated (§9.2): old and new public keys match their "
    "key ids, the actor is the old key, and the record is signed by both keys "
    "(rotation is a two-party statement).",
)

declare(
    "key-lifecycle",
    "rotation-missing-new-sig",
    "record",
    "record.json",
    "invalid",
    errors=("E_KEY_ROTATION_SIGS",),
    build=lambda case_dir: {
        "record.json": canonical(
            key_rotation(record_id="key-rotated-missing-new", signers=("key-old",))
        )
    },
    args=LIFECYCLE_ARGS,
    notes="A rotation is only valid when signed by BOTH the old and the new key "
    "(§9.2, E_KEY_ROTATION_SIGS); the old-key signature alone cannot authorize a "
    "new key.",
)

declare(
    "key-lifecycle",
    "retired-then-signed-after",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_REVOKED",),
    build=lambda case_dir: container(
        [
            recordlib.key_revocation(
                "key-old",
                reason="retired",
                effective_at=recordlib.T3,
                recorded_at=recordlib.T3,
                signer_name="human-1",
                record_id="key-revoked-key-old-retired",
            ),
            record_signed_by(
                "key-old", "record-after-retirement", recorded_at=recordlib.T4
            ),
        ]
    ),
    args=LIFECYCLE_ARGS,
    notes="A 'retired' revocation is not retroactive (§9.4): a signature made "
    "after effective_at is E_KEY_REVOKED invalid. The revocation record is signed "
    "by a human key, which the retiral rule allows.",
)

declare(
    "key-lifecycle",
    "compromise-retroactive",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_COMPROMISED",),
    build=lambda case_dir: container(
        [
            recordlib.key_revocation(
                "key-compromised",
                reason="key-compromise",
                effective_at=recordlib.T3,
                recorded_at=recordlib.T3,
                signer_name="human-1",
                record_id="key-revoked-key-compromised",
            ),
            record_signed_by(
                "key-compromised", "record-after-compromise", recorded_at=recordlib.T4
            ),
        ]
    ),
    args=LIFECYCLE_ARGS,
    notes="A key-compromise revocation is retroactive (§9.4): signatures after "
    "effective_at are E_KEY_COMPROMISED unless an earlier verified timestamp rescues "
    "them. Here there is no timestamp.",
)

declare(
    "key-lifecycle",
    "compromise-rescued-by-timestamp",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _compromise_rescue_files(case_dir),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container={
        "level_claimed": "L2",
        "level_verified": "L0",
        "anchor_verified": True,
    },
    records=(
        {"id": "key-revoked-key-compromised", "verdict": "valid", "errors": []},
        {"id": "record-before-compromise", "verdict": "valid", "errors": []},
    ),
    notes="Positive retroactive-compromise rescue (§9.4, E5): the record claims a "
    "recorded_at after effective_at, but the container has a verified L2 RFC 3161 "
    "timestamp whose genTime is at/before effective_at, proving the record existed "
    "before the compromise; it stays valid. effective_at is chosen after the "
    "committed TSR generation time (see vectors/integrity-levels/README.md).",
)

declare(
    "key-lifecycle",
    "unknown-key",
    "record",
    "record.json",
    "unverifiable",
    errors=("E_KEY_UNKNOWN",),
    build=lambda case_dir: {"record.json": canonical(undeclared_key_record())},
    notes="A signature by a key with no declaration anywhere in the context cannot "
    "be checked: the record is unverifiable E_KEY_UNKNOWN, not invalid (§9.4/§5.3); "
    "trust is TOFU but the key must be published first (§5.3).",
)


declare(
    "key-lifecycle",
    "key-expired",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_EXPIRED",),
    build=lambda case_dir: container(
        [
            declaration_with_validity(
                record_id="key-declared-expiring", valid_until=recordlib.T2
            ),
            record_signed_by_derived(
                record_id="record-after-key-expiry", recorded_at=recordlib.T4
            ),
        ]
    ),
    args=LIFECYCLE_ARGS,
    records=(
        {"id": "key-declared-expiring", "verdict": "valid", "errors": []},
        {
            "id": "record-after-key-expiry",
            "verdict": "invalid",
            "errors": ["E_KEY_EXPIRED"],
        },
    ),
    notes="A declared key with valid_until T2 signs a record whose claimed "
    "recorded_at is T4 > valid_until: the signature is E_KEY_EXPIRED invalid "
    "(§9.4). The declaration itself is valid and is published in the container.",
)

declare(
    "key-lifecycle",
    "public-key-invalid",
    "record",
    "record.json",
    "invalid",
    errors=("E_KEY_PUBLIC_KEY",),
    build=lambda case_dir: {
        "record.json": canonical(
            recordlib.key_declaration(
                "human-1",
                public_key_b64=keyutil.b64url_encode(b"\x00" * 31),
                signed_by="human-2",
            )
        )
    },
    args=LIFECYCLE_ARGS,
    notes="A declaration whose public_key is not strict unpadded base64url of "
    "exactly 32 bytes (here 31 bytes) is E_KEY_PUBLIC_KEY invalid (§2.6/§9.1): a "
    "key declaration must publish a canonical 32-byte point. The record is signed "
    "by an owner key (human-2) rather than treated as its own bootstrap key, so the "
    "declaration body check is the first failing rule.",
)

declare(
    "key-lifecycle",
    "rotation-same-key",
    "record",
    "record.json",
    "invalid",
    errors=("E_KEY_ROTATION_KEYS",),
    build=lambda case_dir: {
        "record.json": canonical(
            key_rotation(
                record_id="key-rotated-same",
                old_name="key-old",
                new_name="key-old",
                signers=("key-old",),
            )
        )
    },
    args=LIFECYCLE_ARGS,
    notes="A rotation must actually change the key; old_key == new_key is "
    "E_KEY_ROTATION_KEYS invalid (§9.2).",
)



# ---------------------------------------------------------------------------
# Revision-1 helpers: declared-key cosignatures, rotations, grant chains
# ---------------------------------------------------------------------------


def derived_declaration(
    *,
    record_id: str,
    key_name: str,
    key_type: str = "human",
    owner: str | None = None,
    owner_key_id: str | None = None,
    cosigners: Sequence[str] = ("human-1",),
    valid_from: str | None = None,
    valid_until: str | None = None,
    recorded_at: str = recordlib.T0,
) -> dict[str, Any]:
    """A declaration for fresh deterministic key material (not in vectors/keys)."""
    private, public, key_id = derived_key(key_name)
    body: dict[str, Any] = {
        "algorithm": "ed25519",
        "key": key_id,
        "key_type": key_type,
        "public_key": keyutil.b64url_encode(public),
    }
    if owner_key_id is not None:
        body["owner"] = owner_key_id
    elif owner is not None:
        body["owner"] = kid(owner)
    if valid_from is not None:
        body["valid_from"] = valid_from
    if valid_until is not None:
        body["valid_until"] = valid_until
    record = recordlib.build_record(
        kind="weave.key.declared",
        id=record_id,
        actor={"type": key_type, "key": key_id},
        body=body,
        stage="accepted",
        recorded_at=recorded_at,
        origin_instance=key_id,
    )
    signatures = [_derived_signature(private, key_id, record)]
    for cosigner in cosigners:
        signatures.append(recordlib.sig_entry(record, cosigner))
    signatures.sort(key=lambda entry: entry["key"])
    record["sigs"] = signatures
    return record


def derived_record(
    *, record_id: str, key_name: str, recorded_at: str, stage: str = "proposed"
) -> dict[str, Any]:
    private, _public, key_id = derived_key(key_name)
    record = recordlib.build_record(
        kind="example.note",
        id=record_id,
        actor={"type": "human", "key": key_id},
        body={"text": "signed by a derived key"},
        stage=stage,
        recorded_at=recorded_at,
        origin_instance=key_id,
    )
    record["sigs"] = [_derived_signature(private, key_id, record)]
    return record


def rotation_with_derived_new_key(
    *,
    record_id: str,
    old_name: str = "human-1",
    derived_name: str = "undeclared-rotation-key",
    recorded_at: str = recordlib.T2,
) -> dict[str, Any]:
    """Rotation whose new key is declared only by the rotation record itself."""
    private, public, key_id = derived_key(derived_name)
    body = {
        "new_key": key_id,
        "new_public_key": keyutil.b64url_encode(public),
        "old_key": kid(old_name),
        "old_public_key": key(old_name).public_b64url(),
    }
    record = recordlib.build_record(
        kind="weave.key.rotated",
        id=record_id,
        actor=recordlib.actor(old_name),
        body=body,
        stage="accepted",
        recorded_at=recorded_at,
        origin_instance=kid(old_name),
    )
    signatures = [
        recordlib.sig_entry(record, old_name),
        _derived_signature(private, key_id, record),
    ]
    signatures.sort(key=lambda entry: entry["key"])
    record["sigs"] = signatures
    return record


def rotation_pubkey_contradiction(*, record_id: str = "key-rotated-contradiction") -> dict[str, Any]:
    """Rotation whose new_public_key derives a different key id than new_key."""
    body = {
        "new_key": kid("human-2"),
        "new_public_key": key("key-new").public_b64url(),
        "old_key": kid("key-old"),
        "old_public_key": key("key-old").public_b64url(),
    }
    record = recordlib.build_record(
        kind="weave.key.rotated",
        id=record_id,
        actor=recordlib.actor("key-old"),
        body=body,
        stage="accepted",
        recorded_at=recordlib.T2,
        origin_instance=kid("key-old"),
    )
    return recordlib.signed(record, ["key-old", "key-new"])


# ---- grant-chain cases (delegated sub-grants and revocations) -------------

grant_parent_args = dict(
    kinds=("weave.grant", "example.note"),
    actions=("propose", "accept", "grant"),
    transferable=True,
)

declare(
    "grant",
    "sub-grant-expands-actions",
    "container",
    "container",
    "invalid",
    errors=("E_GRANT_DELEGATION_EXCEEDS",),
    build=lambda case_dir: (
        lambda parent: container(
            [
                parent,
                delegated_grant(
                    parent,
                    record_id="grant-sub-actions",
                    actions=("propose", "accept", "reject"),
                ),
            ]
        )
    )(
        root_grant(record_id="grant-root-actions", **grant_parent_args)
    ),
    args=GRANT_ARGS,
    notes="A sub-grant's actions must be a subset of the parent's actions; adding "
    "'reject' is an authority expansion (E_GRANT_DELEGATION_EXCEEDS, S3).",
)

declare(
    "grant",
    "sub-grant-window-starts-before-parent",
    "container",
    "container",
    "invalid",
    errors=("E_GRANT_DELEGATION_EXCEEDS",),
    build=lambda case_dir: (
        lambda parent: container(
            [
                parent,
                delegated_grant(
                    parent,
                    record_id="grant-sub-window-start",
                    valid_from=recordlib.T1,
                    valid_until=recordlib.T8,
                ),
            ]
        )
    )(
        root_grant(
            record_id="grant-root-window-start",
            valid_from=recordlib.T2,
            valid_until=recordlib.T9,
            **grant_parent_args
        )
    ),
    args=GRANT_ARGS,
    notes="The sub-grant starts before the parent grant: its validity window must "
    "be inside the parent's (E_GRANT_DELEGATION_EXCEEDS, S3).",
)

declare(
    "grant",
    "sub-grant-window-ends-after-parent",
    "container",
    "container",
    "invalid",
    errors=("E_GRANT_DELEGATION_EXCEEDS",),
    build=lambda case_dir: (
        lambda parent: container(
            [
                parent,
                delegated_grant(
                    parent,
                    record_id="grant-sub-window-end",
                    valid_from=recordlib.T1,
                    valid_until=recordlib.T9,
                ),
            ]
        )
    )(
        root_grant(
            record_id="grant-root-window-end",
            valid_from=recordlib.T0,
            valid_until=recordlib.T8,
            **grant_parent_args
        )
    ),
    args=GRANT_ARGS,
    notes="The sub-grant ends after the parent grant: its validity window must be "
    "inside the parent's (E_GRANT_DELEGATION_EXCEEDS, S3).",
)

declare(
    "grant",
    "sub-grant-scope-expands",
    "container",
    "container",
    "invalid",
    errors=("E_GRANT_DELEGATION_EXCEEDS",),
    build=lambda case_dir: (
        lambda parent: container(
            [
                parent,
                delegated_grant(
                    parent,
                    record_id="grant-sub-scope",
                    scope=("example", "another-scope"),
                ),
            ]
        )
    )(
        root_grant(record_id="grant-root-scope", scope=("example",), **grant_parent_args)
    ),
    args=GRANT_ARGS,
    notes="The sub-grant names a scope outside the parent's scope list; scope is "
    "compared as a string set for delegation purposes (E_GRANT_DELEGATION_EXCEEDS).",
)

declare(
    "grant",
    "parent-revoked",
    "container",
    "container",
    "unverifiable",
    errors=("E_GRANT_REVOKED",),
    build=lambda case_dir: (
        lambda parent, revocation: container(
            [
                parent,
                revocation,
                delegated_grant(
                    parent,
                    record_id="grant-sub-parent-revoked",
                    valid_from=recordlib.T4,
                    valid_until=recordlib.T8,
                    recorded_at=recordlib.T4,
                ),
            ]
        )
    )(
        root_grant(record_id="grant-root-parent-revoked", **grant_parent_args),
        grant_revocation(
            root_grant(record_id="grant-root-parent-revoked", **grant_parent_args),
            record_id="grant-revoke-parent",
            effective_at=recordlib.T3,
        ),
    ),
    args=GRANT_ARGS,
    notes="The parent grant was revoked at T3; the delegated sub-grant is recorded "
    "at T4. A revoked link anywhere in the chain makes the delegation action "
    "unverifiable E_GRANT_REVOKED (S3/§6).",
)

declare(
    "grant",
    "parent-expired",
    "container",
    "container",
    "unverifiable",
    errors=("E_GRANT_EXPIRED",),
    build=lambda case_dir: (
        lambda parent: container(
            [
                parent,
                delegated_grant(
                    parent,
                    record_id="grant-sub-parent-expired",
                    valid_from=recordlib.T0,
                    valid_until=recordlib.T3,
                    recorded_at=recordlib.T4,
                ),
            ]
        )
    )(
        root_grant(
            record_id="grant-root-parent-expired",
            valid_from=recordlib.T0,
            valid_until=recordlib.T3,
            **grant_parent_args
        )
    ),
    args=GRANT_ARGS,
    notes="The parent grant expired at T3 and the sub-grant is recorded at T4: the "
    "delegating authority is outside its validity window (unverifiable "
    "E_GRANT_EXPIRED).",
)

declare(
    "grant",
    "sub-grant-granter-mismatch",
    "container",
    "container",
    "invalid",
    errors=("E_GRANT_GRANTER",),
    build=lambda case_dir: (
        lambda parent: container(
            [
                parent,
                delegated_grant(parent, record_id="grant-sub-granter-mismatch"),
            ]
        )
    )(
        root_grant(
            record_id="grant-root-granter-mismatch",
            grantee="agent-2",
            **grant_parent_args
        )
    ),
    args=GRANT_ARGS,
    notes="The parent grant names agent-2 as grantee but the sub-grant is signed "
    "by agent-1: the parent does not authorise this sub-granter (E_GRANT_GRANTER).",
)

declare(
    "grant",
    "sub-grant-parent-lacks-grant-action",
    "container",
    "container",
    "invalid",
    errors=("E_GRANT_GRANTER",),
    build=lambda case_dir: (
        lambda parent: container(
            [
                parent,
                delegated_grant(parent, record_id="grant-sub-lacks-grant-action"),
            ]
        )
    )(
        root_grant(
            record_id="grant-root-lacks-grant-action",
            kinds=("weave.grant", "example.note"),
            actions=("propose", "accept"),
            transferable=True,
        )
    ),
    args=GRANT_ARGS,
    notes="The parent grant lists weave.grant in kinds but does not list the grant "
    "action in actions: it cannot authorise issuing further grants "
    "(E_GRANT_GRANTER).",
)

declare(
    "grant",
    "revoke-record-as-authority",
    "container",
    "container",
    "invalid",
    errors=("E_GRANT_GRANTER",),
    build=lambda case_dir: (
        lambda grant, revocation: container(
            [
                grant,
                revocation,
                _agent_action_citing(
                    revocation,
                    record_id="agent-cites-revocation",
                    recorded_at=recordlib.T4,
                ),
            ]
        )
    )(
        root_grant(record_id="grant-root-as-authority"),
        grant_revocation(
            root_grant(record_id="grant-root-as-authority"),
            record_id="grant-revoke-as-authority",
            effective_at=recordlib.T3,
        ),
    ),
    args=GRANT_ARGS,
    notes="An agent record cites a grant-revocation record as its authorisation: "
    "the cited record's action is not 'grant', so it does not authorise anything "
    "(E_GRANT_GRANTER).",
)

declare(
    "grant",
    "revocation-listed-key-valid",
    "container",
    "container",
    "valid",
    build=lambda case_dir: (
        lambda grant: container(
            [
                grant,
                grant_revocation(
                    grant, record_id="grant-revoke-listed", signer="program-1"
                ),
            ]
        )
    )(
        root_grant(record_id="grant-root-listed", revocation=("program-1",))
    ),
    args=GRANT_ARGS,
    records=(
        {"id": "grant-root-listed", "verdict": "valid", "errors": []},
        {"id": "grant-revoke-listed", "verdict": "valid", "errors": []},
    ),
    notes="Positive: the grant names program-1 in its revocation list, so a "
    "revocation signed by program-1 is authorised even though program-1 is not "
    "the granter (Q10 revocation officers).",
)

declare(
    "grant",
    "revocation-unlisted-human",
    "container",
    "container",
    "invalid",
    errors=("E_GRANT_REVOKE_SIGNER",),
    build=lambda case_dir: (
        lambda grant: container(
            [
                grant,
                grant_revocation(
                    grant, record_id="grant-revoke-unlisted", signer="human-2"
                ),
            ]
        )
    )(
        root_grant(record_id="grant-root-unlisted")
    ),
    args=GRANT_ARGS,
    notes="No longer may any human key revoke any grant (M-5): the revocation is "
    "signed by an unlisted key that is neither the granter nor its rotation "
    "successor, so it is E_GRANT_REVOKE_SIGNER.",
)

declare(
    "grant",
    "revocation-rotation-successor-valid",
    "container",
    "container",
    "valid",
    build=lambda case_dir: (
        lambda grant, rotation: container(
            [
                grant,
                rotation,
                grant_revocation(
                    grant, record_id="grant-revoke-successor", signer="key-new"
                ),
            ]
        )
    )(
        root_grant(record_id="grant-root-successor"),
        key_rotation(
            record_id="grant-granter-rotation",
            old_name="human-1",
            new_name="key-new",
            signers=("human-1", "key-new"),
            recorded_at=recordlib.T2,
        ),
    ),
    args=GRANT_ARGS,
    records=(
        {"id": "grant-root-successor", "verdict": "valid", "errors": []},
        {"id": "grant-granter-rotation", "verdict": "valid", "errors": []},
        {"id": "grant-revoke-successor", "verdict": "valid", "errors": []},
    ),
    notes="Positive: the revocation is signed by key-new, which an explicit "
    "weave.key.rotated record makes the rotation successor of the granter human-1; "
    "the default revocation officers include the granter's rotation successors.",
)

declare(
    "grant",
    "revoked-boundary-equal",
    "container",
    "container",
    "unverifiable",
    errors=("E_GRANT_REVOKED",),
    build=lambda case_dir: (
        lambda grant, revocation: container(
            [
                grant,
                revocation,
                agent_action(
                    grant, record_id="agent-boundary-equal", recorded_at=recordlib.T3
                ),
            ]
        )
    )(
        root_grant(record_id="grant-root-boundary"),
        grant_revocation(
            root_grant(record_id="grant-root-boundary"),
            record_id="grant-revoke-boundary",
            effective_at=recordlib.T3,
        ),
    ),
    args=GRANT_ARGS,
    notes="Equality belongs to revocation (Q11/M-2): a record whose recorded_at "
    "equals the revocation's effective_at is already revoked, so it is "
    "unverifiable E_GRANT_REVOKED.",
)


def _agent_action_citing(
    cited: dict[str, Any],
    *,
    record_id: str,
    recorded_at: str,
    kind: str = "example.note",
    stage: str = "accepted",
) -> dict[str, Any]:
    """An agent record whose actor.grant cites *cited* as its authorisation."""
    actor = recordlib.actor(
        "agent-1",
        model="example/model@1.2.3",
        on_behalf_of=kid("human-1"),
        grant=parent_ref(cited),
        idempotency_key="idem-" + record_id,
    )
    record = recordlib.build_record(
        kind=kind,
        id=record_id,
        actor=actor,
        body={"text": "agent action"},
        stage=stage,
        recorded_at=recorded_at,
    )
    return recordlib.signed(record, "agent-1")



# ---------------------------------------------------------------------------
# Revision-1 key-lifecycle edges (Q20/Q33/S2, M-2/M-4/M-11/M-12)
# ---------------------------------------------------------------------------

declare(
    "key-lifecycle",
    "declared-agent-without-owner",
    "record",
    "record.json",
    "invalid",
    errors=("E_KEY_OWNER_MISSING",),
    build=lambda case_dir: {
        "record.json": canonical(
            derived_declaration(
                record_id="key-declared-agent-no-owner",
                key_name="agent-no-owner",
                key_type="agent",
                owner=None,
            )
        )
    },
    args=LIFECYCLE_ARGS,
    notes="An agent key declaration without body.owner is E_KEY_OWNER_MISSING "
    "(Q33/S4): automated keys must be bound to an owning human/organization.",
)

declare(
    "key-lifecycle",
    "declared-agent-not-cosigned",
    "record",
    "record.json",
    "invalid",
    errors=("E_KEY_DECLARED_NOT_COSIGNED",),
    build=lambda case_dir: {
        "record.json": canonical(
            derived_declaration(
                record_id="key-declared-agent-not-cosigned",
                key_name="agent-not-cosigned",
                key_type="agent",
                owner="human-1",
                cosigners=(),
            )
        )
    },
    args=LIFECYCLE_ARGS,
    notes="An agent key declaration names an owner but carries only the self "
    "signature: the owner's cosignature is mandatory (E_KEY_DECLARED_NOT_COSIGNED, "
    "Q33/S4).",
)

declare(
    "key-lifecycle",
    "declared-agent-cosigned-valid",
    "record",
    "record.json",
    "valid",
    build=lambda case_dir: {
        "record.json": canonical(
            derived_declaration(
                record_id="key-declared-agent-cosigned",
                key_name="agent-cosigned",
                key_type="agent",
                owner="human-1",
                cosigners=("human-1",),
            )
        )
    },
    args=LIFECYCLE_ARGS,
    expected_digest=True,
    notes="Positive: an agent key declaration with owner=human-1 and the owner's "
    "cosignature (self-signature plus cosignature in sigs, sorted by key).",
)

declare(
    "key-lifecycle",
    "declared-human-owner-cosigned-valid",
    "record",
    "record.json",
    "valid",
    build=lambda case_dir: {
        "record.json": canonical(
            derived_declaration(
                record_id="key-declared-human-cosigned",
                key_name="human-cosigned",
                key_type="human",
                owner="human-1",
                cosigners=("human-1",),
            )
        )
    },
    args=LIFECYCLE_ARGS,
    expected_digest=True,
    notes="Positive: a human key declaration cosigned by the established root "
    "human key; non-root human/organization declarations need such a cosignature.",
)

declare(
    "key-lifecycle",
    "declared-human-self-attested-valid",
    "record",
    "record.json",
    "unverifiable",
    errors=("E_KEY_UNTRUSTED",),
    build=lambda case_dir: {
        "record.json": canonical(
            derived_declaration(
                record_id="key-declared-self-attested-human",
                key_name="self-attested-human",
                key_type="human",
                cosigners=(),
            )
        )
    },
    args=LIFECYCLE_ARGS,
    expected_digest=True,
    notices=("N_SELF_ATTESTED_ROOT_KEY",),
    notes="Revision-2 R2: a root key can only come from the verifier's local trust "
    "input (--keys). A self-signed human declaration that is not in the keyset and "
    "has no cosignature tracing to a trusted human/organization key is "
    "UNVERIFIABLE E_KEY_UNTRUSTED, with N_SELF_ATTESTED_ROOT_KEY because its only "
    "signature is its own; it can never become a root by claiming an early "
    "recorded_at.",
)

declare(
    "key-lifecycle",
    "compromise-backdated-forgery",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_COMPROMISED",),
    build=lambda case_dir: container(
        [
            recordlib.key_revocation(
                "key-compromised",
                reason="key-compromise",
                effective_at=recordlib.T3,
                recorded_at=recordlib.T3,
                signer_name="human-1",
                record_id="key-revoked-compromise-backdated",
            ),
            record_signed_by(
                "key-compromised", "record-backdated-forgery", recorded_at=recordlib.T1
            ),
        ]
    ),
    args=LIFECYCLE_ARGS,
    notes="S2: after a key-compromise revocation a signature by that key is only "
    "valid when a verified timestamp proves it existed at/before effective_at. Here "
    "the record backdates recorded_at to T1 (< T3) but has no timestamp, so it is "
    "still E_KEY_COMPROMISED invalid: recorded_at is only a claim.",
)

declare(
    "key-lifecycle",
    "retired-boundary-equal",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_REVOKED",),
    build=lambda case_dir: container(
        [
            recordlib.key_revocation(
                "key-old",
                reason="retired",
                effective_at=recordlib.T3,
                recorded_at=recordlib.T3,
                signer_name="human-1",
                record_id="key-revoked-retired-equal",
            ),
            record_signed_by(
                "key-old", "record-retired-boundary", recorded_at=recordlib.T3
            ),
        ]
    ),
    args=LIFECYCLE_ARGS,
    notes="Boundary Q11/M-2: recorded_at == effective_at belongs to the revocation, "
    "so the signature is E_KEY_REVOKED invalid.",
)

declare(
    "key-lifecycle",
    "retired-before-effective",
    "container",
    "container",
    "valid",
    build=lambda case_dir: container(
        [
            recordlib.key_revocation(
                "key-old",
                reason="retired",
                effective_at=recordlib.T3,
                recorded_at=recordlib.T3,
                signer_name="human-1",
                record_id="key-revoked-retired-before",
            ),
            record_signed_by(
                "key-old", "record-before-retirement", recorded_at=recordlib.T2
            ),
        ]
    ),
    args=LIFECYCLE_ARGS,
    records=(
        {"id": "key-revoked-retired-before", "verdict": "valid", "errors": []},
        {"id": "record-before-retirement", "verdict": "valid", "errors": []},
    ),
    notes="Positive boundary: a signature made before effective_at (T2 < T3) is "
    "unaffected by a retired revocation.",
)

declare(
    "key-lifecycle",
    "sign-before-valid-from",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_EXPIRED",),
    build=lambda case_dir: container(
        [
            derived_declaration(
                record_id="key-declared-valid-from",
                key_name="valid-from-key",
                valid_from=recordlib.T3,
            ),
            derived_record(
                record_id="record-before-valid-from",
                key_name="valid-from-key",
                recorded_at=recordlib.T1,
            ),
        ]
    ),
    args=LIFECYCLE_ARGS,
    notes="M-4/Q20: a signature made before the declared valid_from is "
    "E_KEY_EXPIRED invalid, symmetric with valid_until.",
)

declare(
    "key-lifecycle",
    "declaration-duplicate-earliest",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_EXPIRED",),
    build=lambda case_dir: container(
        [
            derived_declaration(
                record_id="key-declared-earliest-1",
                key_name="duplicate-key",
                recorded_at=recordlib.T0,
                valid_until=recordlib.T2,
            ),
            derived_declaration(
                record_id="key-declared-earliest-2",
                key_name="duplicate-key",
                recorded_at=recordlib.T1,
                valid_until=recordlib.T9,
            ),
            derived_record(
                record_id="record-duplicate-declaration",
                key_name="duplicate-key",
                recorded_at=recordlib.T4,
            ),
        ]
    ),
    args=LIFECYCLE_ARGS,
    notes="Q12: with two valid declarations for one key id the earliest claimed "
    "recorded_at governs (no pinning in H0). The first declaration's valid_until "
    "T2 makes the T4 signature E_KEY_EXPIRED.",
)

declare(
    "key-lifecycle",
    "rotation-pubkey-contradicts-id",
    "record",
    "record.json",
    "invalid",
    errors=("E_KEY_ROTATION_KEYS",),
    build=lambda case_dir: {
        "record.json": canonical(rotation_pubkey_contradiction())
    },
    args=LIFECYCLE_ARGS,
    notes="M-11: a rotation whose new_public_key derives a different key id than "
    "new_key is E_KEY_ROTATION_KEYS invalid; both required signatures verify, so "
    "the contradiction is the defect.",
)

declare(
    "key-lifecycle",
    "rotation-declares-new-key-valid",
    "container",
    "container",
    "valid",
    build=lambda case_dir: container(
        [
            rotation_with_derived_new_key(record_id="rotation-to-new-key"),
            derived_record(
                record_id="record-signed-by-rotation-key",
                key_name="undeclared-rotation-key",
                recorded_at=recordlib.T2,
            ),
        ]
    ),
    args=LIFECYCLE_ARGS,
    records=(
        {"id": "rotation-to-new-key", "verdict": "valid", "errors": []},
        {
            "id": "record-signed-by-rotation-key",
            "verdict": "valid",
            "errors": [],
        },
    ),
    notes="M-12 wording: a signing key must be declared either by a key "
    "declaration record OR by the rotation record itself. This rotation explicitly "
    "lists new_public_key, so that material is an explicit declaration and the "
    "later record signed by it is valid. H0 only forbids inferring keys that never "
    "appear in any record's material (rotation-chain following is allowed for the "
    "revocation-authority rule only); a fully undeclared signer is covered by the "
    "core key-lifecycle/unknown-key vector.",
)

declare(
    "key-lifecycle",
    "rotation-cycle-revocation",
    "container",
    "container",
    "invalid",
    errors=("E_GRANT_REVOKE_SIGNER",),
    build=lambda case_dir: (
        lambda grant, rotation_one, rotation_two: container(
            [
                grant,
                rotation_one,
                rotation_two,
                grant_revocation(
                    grant, record_id="grant-revoke-cycle", signer="key-new"
                ),
            ]
        )
    )(
        root_grant(record_id="grant-root-cycle"),
        key_rotation(
            record_id="rotation-cycle-a",
            old_name="human-1",
            new_name="key-old",
            signers=("human-1", "key-old"),
            recorded_at=recordlib.T2,
        ),
        key_rotation(
            record_id="rotation-cycle-b",
            old_name="key-old",
            new_name="human-1",
            signers=("key-old", "human-1"),
            recorded_at=recordlib.T3,
        ),
    ),
    args=GRANT_ARGS,
    notes="Q26 cycle case: the only possible reference graph cycle in this format "
    "is the key-id rotation graph. The two rotations form human-1 -> key-old -> "
    "human-1; a revocation signed by an unrelated key can never be shown to be a "
    "rotation successor, the traversal MUST terminate deterministically and the "
    "revocation is E_GRANT_REVOKE_SIGNER (not unverifiable, no hang).",
)


# ---------------------------------------------------------------------------
# Revision-1 erasure actors (M-10): organization, program-with-basis, agent
# ---------------------------------------------------------------------------

ERASURE_REVISION_ARGS = ("--keys", "@keyset")


def _erasure_actor_files(
    *,
    erasure_signer: str,
    actor_override: dict[str, Any] | None = None,
    actor_type: str | None = None,
    grant_grantee: str | None = None,
    use_basis: bool = False,
    basis_actions: Sequence[str] = ("erase",),
    reason: str = "data-subject-request",
) -> dict[str, bytes]:
    """Placeholder+attestation container for an organization/program/agent erasure."""
    original = erased_original("erasure-revision-original")
    records: list[dict[str, Any]] = []
    basis: dict[str, Any] | None = None
    if grant_grantee is not None:
        grant = root_grant(
            record_id="erasure-basis-grant",
            grantee=grant_grantee,
            kinds=("weave.erasure",),
            actions=tuple(basis_actions),
            scope=("example",),
        )
        records.append(grant)
        basis = parent_ref(grant)
    attestation = erasure_record(
        original,
        record_id="erasure-revision-attestation",
        reason=reason,
        signer=erasure_signer,
        actor_type=actor_type,
        actor_override=actor_override,
        basis=basis if use_basis else None,
    )
    placeholder = erased_placeholder(original, attestation)
    records.extend([placeholder, attestation])
    return container(records)


declare(
    "erasure",
    "actor-organization-valid",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _erasure_actor_files(
        erasure_signer="org-1", actor_type="organization"
    ),
    args=ERASURE_REVISION_ARGS,
    records=(
        {"id": "erasure-revision-attestation", "verdict": "valid", "errors": []},
        {"id": "erasure-revision-original", "verdict": "erased", "errors": []},
    ),
    notes="Positive M-10: an organization may execute an erasure (the previous rule "
    "limited the actor to human). The placeholder/attestation cross-checks hold.",
)

declare(
    "erasure",
    "actor-program-with-grant-valid",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _erasure_actor_files(
        erasure_signer="program-1",
        grant_grantee="program-1",
        use_basis=True,
        reason="retention-expired",
    ),
    args=ERASURE_REVISION_ARGS,
    notices=("N_NO_HUMAN_SIGNATURE",),
    records=(
        {"id": "erasure-revision-attestation", "verdict": "valid", "errors": []},
        {"id": "erasure-revision-original", "verdict": "erased", "errors": []},
    ),
    notes="Positive M-10: a program may execute an automatic retention-expiry "
    "erasure when body.basis references a resolvable grant that names the program "
    "key and the erase action. The accepted attestation has no human signature, so "
    "the N_NO_HUMAN_SIGNATURE notice is reported.",
)

declare(
    "erasure",
    "actor-agent-with-grant-valid",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _erasure_agent_files(),
    args=ERASURE_REVISION_ARGS,
    notices=("N_NO_HUMAN_SIGNATURE",),
    records=(
        {"id": "erasure-revision-attestation", "verdict": "valid", "errors": []},
        {"id": "erasure-revision-original", "verdict": "erased", "errors": []},
    ),
    notes="Positive M-10: an agent may execute an erasure (for example on behalf "
    "of a data subject) when its actor.grant covers kind weave.erasure and action "
    "erase; the accepted attestation lacks a human signature, so "
    "N_NO_HUMAN_SIGNATURE is reported.",
)


def _erasure_agent_files() -> dict[str, bytes]:
    original = erased_original("erasure-revision-original")
    grant = root_grant(
        record_id="erasure-basis-grant",
        grantee="agent-1",
        kinds=("weave.erasure",),
        # Accepted agent records need the generic "accept" action as well as the
        # kind-specific "erase" action (spec §5.4 + erasure kind page).
        actions=("accept", "erase"),
        scope=("example",),
    )
    actor = recordlib.actor(
        "agent-1",
        model="example/model@1.2.3",
        on_behalf_of=recordlib.kid("human-1"),
        grant=parent_ref(grant),
        idempotency_key="idem-erasure-agent",
    )
    attestation = erasure_record(
        original,
        record_id="erasure-revision-attestation",
        reason="data-subject-request",
        signer="agent-1",
        actor_override=actor,
    )
    placeholder = erased_placeholder(original, attestation)
    return container([grant, placeholder, attestation])



# ---------------------------------------------------------------------------
# integrity-levels cases (L0/L1/L2 and the RFC 3161 verification profile)
# ---------------------------------------------------------------------------

LEVEL_ARGS = ("--keys", "@keyset")
TSA_CERT = lambda: (TSA_DIR / TSA_CERT_NAME).read_bytes()  # noqa: E731
L2_ANCHOR = {"level_verified": "L0", "anchor_verified": True}
L2_NO_ANCHOR = {"level_verified": "L0", "anchor_verified": False}


def _with_certificate(variant: str, **kwargs: Any) -> Callable[[bytes], bytes]:
    """TSR factory whose signer certificate is a crafted TSA certificate variant."""
    certificate_der, _pem = _crafted_certificate(variant)
    return lambda imprint: _crafted_tsr(imprint, certificate_der=certificate_der, **kwargs)


def _crafted_l2_files(
    case_dir: Path,
    *,
    tsr_factory: Callable[[bytes], bytes] | None = None,
    cert_variant: str | None = None,
    trust_name: str | None = TSA_CERT_NAME,
    level: str = "L2",
) -> dict[str, bytes]:
    """Files of an L2 case with one crafted TSR and (optionally) a trust anchor."""
    factory = tsr_factory if tsr_factory is not None else _crafted_tsr

    def builder(imprint: bytes) -> list[tuple[str, bytes, str | None]]:
        return [("signatures/timestamp-1.tsr", factory(imprint), None)]

    files = _build_timestamped_container(SIMPLE_RECORDS(), builder, level=level)
    result = wrap(files)
    if trust_name is not None:
        if cert_variant is None:
            result[trust_name] = TSA_CERT()
        else:
            _der, pem = _crafted_certificate(cert_variant)
            result[trust_name] = pem
    return result


def _l2_ts_file_digest_files(case_dir: Path) -> dict[str, bytes]:
    """L2 files whose sig file lists a timestamp digest the TSR does not have."""
    def builder(imprint: bytes) -> list[tuple[str, bytes, str | None]]:
        return [("signatures/timestamp-1.tsr", _crafted_tsr(imprint), None)]

    files = _build_timestamped_container(SIMPLE_RECORDS(), builder, level="L2")
    files = mutate_sigfile(
        files,
        lambda sigfile: {
            **sigfile,
            "timestamps": [
                {**entry, "digest": "sha256:" + "99" * 32}
                for entry in sigfile["timestamps"]
            ],
        },
    )
    return {**wrap(files), TSA_CERT_NAME: TSA_CERT()}


def _l2_renewal_files(
    case_dir: Path,
    *,
    renews: str = "signatures/timestamp-1.tsr",
    renewal_imprint: str = "chain",
) -> dict[str, bytes]:
    """L2 files with a two-reply timestamp renewal chain.

    ``renewal_imprint="chain"`` gives the valid imprint
    ``SHA-256(previous .tsr bytes || manifest digest)``; ``"previous-only"``
    drops the manifest digest (an imprint mismatch).
    """

    def builder(imprint: bytes) -> list[tuple[str, bytes, str | None]]:
        first = _crafted_tsr(imprint)
        if renewal_imprint == "chain":
            second_imprint = _sha256_bytes(first + imprint)
        elif renewal_imprint == "previous-only":
            second_imprint = _sha256_bytes(first)
        else:  # pragma: no cover - defensive
            raise SystemExit("unknown renewal imprint mode %r" % (renewal_imprint,))
        second = _crafted_tsr(second_imprint)
        return [
            ("signatures/timestamp-1.tsr", first, None),
            ("signatures/timestamp-2.tsr", second, renews),
        ]

    files = _build_timestamped_container(SIMPLE_RECORDS(), builder, level="L2")
    return {**wrap(files), TSA_CERT_NAME: TSA_CERT()}


def _compromise_rescue_files(case_dir: Path) -> dict[str, bytes]:
    """L2 container where a verified timestamp rescues a compromised-key signature."""
    # The crafted TSR genTime is 2026-11-01T00:00:00Z; S2 requires genTime <=
    # effective_at, so the compromise takes effect after the proof of existence.
    effective_at = "2026-12-01T00:00:00.000Z"
    recorded_at = "2027-01-01T00:00:00.000Z"
    records = [
        recordlib.key_revocation(
            "key-compromised",
            reason="key-compromise",
            effective_at=effective_at,
            recorded_at=effective_at,
            signer_name="human-1",
            record_id="key-revoked-key-compromised",
        ),
        record_signed_by(
            "key-compromised", "record-before-compromise", recorded_at=recorded_at
        ),
    ]

    def builder(imprint: bytes) -> list[tuple[str, bytes, str | None]]:
        return [("signatures/timestamp-1.tsr", _crafted_tsr(imprint), None)]

    files = _build_timestamped_container(records, builder, level="L2")
    return {**wrap(files), TSA_CERT_NAME: TSA_CERT()}


declare(
    "integrity-levels",
    "l0-valid",
    "container",
    "container",
    "valid",
    build=lambda case_dir: container(SIMPLE_RECORDS(), level="L0"),
    args=LEVEL_ARGS,
    expected_container={
        "level_claimed": "L0",
        "level_verified": "L0",
        "chain": {"status": "absent"},
    },
    notes="L0 positive: only the export-time container signature, no internal chain "
    "claim and no timestamp; level_verified is L0 and chain.status is 'absent'.",
)

declare(
    "integrity-levels",
    "l1-valid",
    "container",
    "container",
    "valid",
    build=lambda case_dir: container(SIMPLE_RECORDS(), level="L1"),
    args=LEVEL_ARGS,
    notices=("N_CHAIN_CLAIM_UNVERIFIED",),
    expected_container={
        "level_claimed": "L1",
        "level_verified": "L0",
        "chain": {"status": "unverified"},
    },
    notes="L1 positive: chain head plus chain_index on every record is structurally "
    "complete, but an offline verifier cannot recompute an exported internal chain, "
    "so it must report level_verified=L0 and the notice N_CHAIN_CLAIM_UNVERIFIED "
    "instead of claiming the chain was verified.",
)

declare(
    "integrity-levels",
    "l1-no-head",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_L1_NO_HEAD",),
    build=lambda case_dir: _l1_without_chain(),
    args=LEVEL_ARGS,
    notes="A manifest claiming L1 without manifest.chain is structurally incomplete "
    "(E_MANIFEST_L1_NO_HEAD); the manifest digest and signature are valid.",
)

declare(
    "integrity-levels",
    "l1-no-position",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_L1_NO_POSITION",),
    build=lambda case_dir: _l1_without_position(),
    args=LEVEL_ARGS,
    notes="A manifest claiming L1 with chain present but a records[] entry lacking "
    "chain_index is incomplete (E_MANIFEST_L1_NO_POSITION).",
)

declare(
    "integrity-levels",
    "l2-valid",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _crafted_l2_files(case_dir),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container=dict(level_claimed="L2", **L2_ANCHOR),
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes="L2 positive: one crafted DER TimeStampResp whose messageImprint is "
    "{sha256, raw 32-byte manifest digest}, CMS signature verified against the "
    "committed test TSA certificate, genTime inside the certificate validity "
    "window; with --tsa-trust the timestamp verifies, anchor_verified is true and "
    "level_verified stays L0 (L2 = L0 + verified anchor, never a hash-chain claim).",
)

declare(
    "integrity-levels",
    "l2-no-timestamp",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_L2_NO_TIMESTAMP",),
    build=lambda case_dir: container(SIMPLE_RECORDS(), level="L2"),
    args=LEVEL_ARGS,
    expected_container=dict(level_claimed="L2", **L2_NO_ANCHOR),
    notes="A manifest claiming L2 must list at least one RFC 3161 timestamp "
    "(E_MANIFEST_L2_NO_TIMESTAMP); existing .tsr files are not implied.",
)

declare(
    "integrity-levels",
    "l2-without-trust",
    "container",
    "container",
    "unverifiable",
    errors=("E_TS_UNTRUSTED",),
    build=lambda case_dir: _crafted_l2_files(case_dir, trust_name=None),
    args=LEVEL_ARGS,
    expected_container=dict(level_claimed="L2", **L2_NO_ANCHOR),
    notes="Same L2 container without --tsa-trust: the timestamp is "
    "'present-unverified' and the container MUST be unverifiable E_TS_UNTRUSTED, "
    "never valid, even though the TSR parses.",
)

declare(
    "integrity-levels",
    "l2-imprint-mismatch",
    "container",
    "container",
    "invalid",
    errors=("E_TS_IMPRINT",),
    build=lambda case_dir: _crafted_l2_files(
        case_dir,
        tsr_factory=lambda imprint: _crafted_tsr(_sha256_bytes(b"wrong imprint")),
    ),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container=dict(level_claimed="L2", **L2_NO_ANCHOR),
    notes="The timestamp token's messageImprint.hashedMessage is not the raw 32-byte "
    "manifest digest (E_TS_IMPRINT); a timestamp over another document proves "
    "nothing about this manifest.",
)

declare(
    "integrity-levels",
    "l2-ts-file-digest",
    "container",
    "container",
    "invalid",
    errors=("E_TS_FILE",),
    build=lambda case_dir: _l2_ts_file_digest_files(case_dir),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container=dict(level_claimed="L2", **L2_NO_ANCHOR),
    notes="The signature file lists a timestamp digest that the committed .tsr "
    "bytes do not hash to (E_TS_FILE).",
)

declare(
    "integrity-levels",
    "l0-with-timestamp",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_LEVEL",),
    build=lambda case_dir: _crafted_l2_files(case_dir, level="L0", trust_name=None),
    args=LEVEL_ARGS,
    expected_container=dict(level_claimed="L0", level_verified="L0", anchor_verified=False),
    notes="L0 must not carry timestamps (E_MANIFEST_LEVEL); timestamps are only "
    "meaningful for a claimed L2.",
)

declare(
    "integrity-levels",
    "l2-cms-tampered",
    "container",
    "container",
    "invalid",
    errors=("E_TS_CMS",),
    build=lambda case_dir: _crafted_l2_files(
        case_dir, tsr_factory=lambda imprint: _crafted_tsr(imprint, tamper_signature=True)
    ),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container=dict(level_claimed="L2", **L2_NO_ANCHOR),
    notes="The CMS signature bytes are altered after signing: the signed attributes "
    "no longer verify (E_TS_CMS). A timestamp whose signature does not verify is "
    "invalid, never merely present-unverified.",
)

declare(
    "integrity-levels",
    "l2-ess-v1-only",
    "container",
    "container",
    "invalid",
    errors=("E_TS_CMS",),
    build=lambda case_dir: _crafted_l2_files(
        case_dir, tsr_factory=lambda imprint: _crafted_tsr(imprint, ess="v1")
    ),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container=dict(level_claimed="L2", **L2_NO_ANCHOR),
    notes="The token carries only the legacy ESS signingCertificate (v1, SHA-1) "
    "attribute instead of signingCertificateV2: E_TS_CMS. The archive profile "
    "requires ESS v2 so the signer certificate is bound under SHA-256.",
)

declare(
    "integrity-levels",
    "l2-ess-missing",
    "container",
    "container",
    "invalid",
    errors=("E_TS_CMS",),
    build=lambda case_dir: _crafted_l2_files(
        case_dir, tsr_factory=lambda imprint: _crafted_tsr(imprint, ess="none")
    ),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container=dict(level_claimed="L2", **L2_NO_ANCHOR),
    notes="The token has no ESS signing-certificate attribute at all (E_TS_CMS): "
    "without it the signer certificate is not bound to the signed attributes.",
)

declare(
    "integrity-levels",
    "l2-message-digest-wrong",
    "container",
    "container",
    "invalid",
    errors=("E_TS_CMS",),
    build=lambda case_dir: _crafted_l2_files(
        case_dir,
        tsr_factory=lambda imprint: _crafted_tsr(
            imprint, message_digest_override=_sha256_bytes(b"wrong digest")
        ),
    ),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container=dict(level_claimed="L2", **L2_NO_ANCHOR),
    notes="The signed messageDigest attribute does not equal SHA-256 of the "
    "eContent TSTInfo (E_TS_CMS), so the signature does not actually cover the "
    "timestamp statement (e.g. the genTime could have been swapped).",
)

declare(
    "integrity-levels",
    "l2-cert-not-in-token",
    "container",
    "container",
    "invalid",
    errors=("E_TS_CMS",),
    build=lambda case_dir: _crafted_l2_files(
        case_dir,
        tsr_factory=lambda imprint: _crafted_tsr(imprint, include_certificate=False),
    ),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container=dict(level_claimed="L2", **L2_NO_ANCHOR),
    notes="The signer certificate must be carried inside the token's certificates "
    "set; --tsa-trust does not substitute for it (E_TS_CMS).",
)

declare(
    "integrity-levels",
    "l2-eku-missing",
    "container",
    "container",
    "invalid",
    errors=("E_TS_CERT",),
    build=lambda case_dir: _crafted_l2_files(
        case_dir,
        tsr_factory=_with_certificate("no-eku"),
        cert_variant="no-eku",
        trust_name="tsa-crafted.pem",
    ),
    args=("--keys", "@keyset", "--tsa-trust", "tsa-crafted.pem"),
    expected_container=dict(level_claimed="L2", **L2_NO_ANCHOR),
    notes="The timestamp signer certificate has no id-kp-timeStamping extended key "
    "usage: E_TS_CERT. The certificate is supplied as the trust anchor so the "
    "failure is the EKU check, not the fingerprint comparison.",
)

declare(
    "integrity-levels",
    "l2-cert-expired",
    "container",
    "container",
    "invalid",
    errors=("E_TS_CERT",),
    build=lambda case_dir: _crafted_l2_files(
        case_dir,
        tsr_factory=_with_certificate("expired"),
        cert_variant="expired",
        trust_name="tsa-crafted.pem",
    ),
    args=("--keys", "@keyset", "--tsa-trust", "tsa-crafted.pem"),
    expected_container=dict(level_claimed="L2", **L2_NO_ANCHOR),
    notes="The signer certificate expired in 2021 while genTime is 2026: the "
    "certificate validity window must contain genTime (E_TS_CERT), independent of "
    "the wall clock.",
)

declare(
    "integrity-levels",
    "l2-digest-algorithm-unsupported",
    "container",
    "container",
    "invalid",
    errors=("E_TS_SCHEMA",),
    build=lambda case_dir: _crafted_l2_files(
        case_dir,
        tsr_factory=lambda imprint: _crafted_tsr(
            imprint,
            imprint_algorithm="sha1",
            imprint_bytes=_sha256_bytes(b"sha1 imprint")[:20],
        ),
    ),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container=dict(level_claimed="L2", **L2_NO_ANCHOR),
    notes="messageImprint.hashAlgorithm is sha1; the archive profile requires "
    "sha256 (E_TS_SCHEMA). The token itself is correctly signed, so only the "
    "algorithm restriction fails.",
)

declare(
    "integrity-levels",
    "l2-status-not-granted",
    "container",
    "container",
    "invalid",
    errors=("E_TS_SCHEMA",),
    build=lambda case_dir: _crafted_l2_files(
        case_dir, tsr_factory=lambda imprint: _crafted_tsr(imprint, status=1)
    ),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container=dict(level_claimed="L2", **L2_NO_ANCHOR),
    notes="PKIStatusInfo.status is grantedWithMods (1) instead of granted (0): "
    "E_TS_SCHEMA. Only an unmodified granted status is accepted.",
)

declare(
    "integrity-levels",
    "l2-anchor-mismatch",
    "container",
    "container",
    "unverifiable",
    errors=("E_TS_UNTRUSTED",),
    build=lambda case_dir: _crafted_l2_files(
        case_dir,
        cert_variant="wrong-anchor",
        trust_name="tsa-crafted.pem",
    ),
    args=("--keys", "@keyset", "--tsa-trust", "tsa-crafted.pem"),
    expected_container=dict(level_claimed="L2", **L2_NO_ANCHOR),
    notes="The supplied trust anchor's DER SHA-256 does not match the signer leaf "
    "certificate: the timestamp stays present-unverified and the container is "
    "unverifiable E_TS_UNTRUSTED.",
)

declare(
    "integrity-levels",
    "l2-renewal-chain-valid",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _l2_renewal_files(case_dir),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container=dict(level_claimed="L2", **L2_ANCHOR),
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes="Positive renewal chain: reply 1 timestamps the manifest digest "
    "(renews=null); reply 2 timestamps SHA-256(reply-1 bytes || manifest digest) "
    "and points renews at reply 1. The chain is structurally complete, every "
    "imprint verifies and the anchor matches: anchor_verified is true.",
)

declare(
    "integrity-levels",
    "l2-renewal-broken",
    "container",
    "container",
    "invalid",
    errors=("E_TS_RENEWAL",),
    build=lambda case_dir: _l2_renewal_files(
        case_dir, renews="signatures/timestamp-3.tsr"
    ),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container=dict(level_claimed="L2", **L2_NO_ANCHOR),
    notes="The second reply's renews member points at a reply that is not listed "
    "in the signature file: the renewal chain is broken (E_TS_RENEWAL), not a "
    "chain of one.",
)

declare(
    "integrity-levels",
    "l2-renewal-imprint-mismatch",
    "container",
    "container",
    "invalid",
    errors=("E_TS_IMPRINT",),
    build=lambda case_dir: _l2_renewal_files(case_dir, renewal_imprint="previous-only"),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container=dict(level_claimed="L2", **L2_NO_ANCHOR),
    notes="The second reply's imprint covers only the previous .tsr bytes instead of "
    "SHA-256(previous .tsr bytes || manifest digest): E_TS_IMPRINT. The renewal "
    "link itself is structurally present.",
)


# ---------------------------------------------------------------------------
# Ablation-closure vectors (each makes one otherwise-unpinned check the first
# failing check; expected codes are handwritten from the registry/spec)
# ---------------------------------------------------------------------------


def _chain_unexpected_zip_files() -> dict[str, bytes]:
    """A zip container whose manifest has no previous but carries previous/manifest.json.

    A zip without explicit directory entries has no ``previous/`` entry in the
    container's directory set, so only the first unexpected-previous branch (the
    embedded manifest file itself) can reject it.
    """
    files = recordlib.build_container(SIMPLE_RECORDS())
    files["previous/manifest.json"] = _previous_manifest_bytes()
    return {"container.zip": as_zip(files)}


def _blobs_extra_unlisted_files() -> dict[str, bytes]:
    """A container with a listed blob plus one extra blob file not in the manifest."""
    files = recordlib.build_container(
        SIMPLE_RECORDS(), blobs=[(b"listed blob data\n", b"")]
    )
    files["blobs/sha256/%s" % ("ab" * 32)] = b"unlisted blob\n"
    return files


def _chain_depth_grant_files() -> dict[str, bytes]:
    """A delegated grant chain deeper than the maximum depth (8)."""
    records: list[dict[str, Any]] = []
    parent = root_grant(
        record_id="grant-depth-root",
        kinds=("weave.grant", "example.note"),
        actions=("grant", "propose", "accept"),
        transferable=True,
    )
    records.append(parent)
    grantee = "agent-2"
    for index in range(10):
        sub_granter = "agent-1" if index % 2 == 0 else "agent-2"
        child = delegated_grant(
            parent,
            record_id="grant-depth-%d" % (index + 1),
            sub_granter=sub_granter,
            grantee=grantee,
            kinds=("weave.grant", "example.note"),
            actions=("grant", "propose", "accept"),
            valid_from=recordlib.T0,
            valid_until=recordlib.T9,
            transferable=True,
        )
        records.append(child)
        parent = child
        grantee = "agent-1" if index % 2 == 0 else "agent-2"
    return container(records)


declare(
    "container",
    "blobs-extra-unlisted",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_BLOB",),
    build=lambda case_dir: _blobs_extra_unlisted_files(),
    args=("--keys", "@keyset"),
    notes="blobs/ contains a content-addressed file that manifest.blobs does not "
    "list: the blobs directory and the manifest must agree exactly, so this is "
    "E_MANIFEST_BLOB (the blob tree is closed).",
)

declare(
    "grant",
    "chain-depth-exceeded",
    "container",
    "container",
    "unverifiable",
    errors=("E_GRANT_UNRESOLVED",),
    build=lambda case_dir: _chain_depth_grant_files(),
    args=GRANT_ARGS,
    records=(
        {"id": "grant-depth-9", "verdict": "valid", "errors": []},
        {
            "id": "grant-depth-10",
            "verdict": "unverifiable",
            "errors": ["E_GRANT_UNRESOLVED"],
        },
    ),
    notes="A delegated-authorisation chain longer than the maximum depth is "
    "unverifiable. T8 counts parent links from the cited grant to the root, so "
    "grant-depth-10 (citing depth-9) has a nine-link chain and is unverifiable "
    "E_GRANT_UNRESOLVED, while grant-depth-9 (citing depth-8, eight links) is "
    "still valid. The chain is built from distinct records (no digest cycles, "
    "which are impossible by construction).",
)

declare(
    "key-lifecycle",
    "declared-nonroot-human-not-cosigned",
    "record",
    "record.json",
    "unverifiable",
    errors=("E_KEY_UNTRUSTED",),
    build=lambda case_dir: {
        "record.json": canonical(
            derived_declaration(
                record_id="key-declared-nonroot-human",
                key_name="nonroot-human",
                key_type="human",
                recorded_at=recordlib.T1,
                cosigners=(),
            )
        )
    },
    args=LIFECYCLE_ARGS,
    notices=("N_SELF_ATTESTED_ROOT_KEY",),
    notes="Revision-2 R2: a non-root human declaration with only its own signature "
    "and no cosignature tracing to a trusted keyset root is UNVERIFIABLE "
    "E_KEY_UNTRUSTED (it is not a root, and roots come only from --keys), with "
    "N_SELF_ATTESTED_ROOT_KEY. The old revision-1 expectation (invalid "
    "E_KEY_DECLARED_NOT_COSIGNED) came from the record-time root-selection rule "
    "that R2 removes.",
)

declare(
    "key-lifecycle",
    "declared-validity-inverted",
    "record",
    "record.json",
    "invalid",
    errors=("E_KEY_VALIDITY",),
    build=lambda case_dir: {
        "record.json": canonical(
            derived_declaration(
                record_id="key-declared-inverted-window",
                key_name="inverted-window-key",
                key_type="human",
                valid_from=recordlib.T3,
                valid_until=recordlib.T2,
                cosigners=("human-1",),
            )
        )
    },
    args=LIFECYCLE_ARGS,
    notes="A declaration whose valid_from is later than its valid_until is "
    "E_KEY_VALIDITY invalid; self-signature and cosignature are both valid, so the "
    "window check is the failing rule.",
)

declare(
    "key-lifecycle",
    "revoke-effective-after-recorded",
    "record",
    "record.json",
    "invalid",
    errors=("E_KEY_REVOKE_EFFECTIVE",),
    build=lambda case_dir: {
        "record.json": canonical(
            recordlib.key_revocation(
                "key-old",
                reason="retired",
                effective_at=recordlib.T4,
                recorded_at=recordlib.T3,
                signer_name="human-1",
                record_id="key-revoked-effective-late",
            )
        )
    },
    args=LIFECYCLE_ARGS,
    notes="A revocation may not take effect after it was recorded: "
    "effective_at > recorded_at is E_KEY_REVOKE_EFFECTIVE invalid.",
)

declare(
    "key-lifecycle",
    "revoke-signer-unqualified",
    "record",
    "record.json",
    "invalid",
    errors=("E_KEY_REVOKE_SIGNER",),
    build=lambda case_dir: {
        "record.json": canonical(
            recordlib.key_revocation(
                "key-old",
                reason="key-compromise",
                effective_at=recordlib.T3,
                recorded_at=recordlib.T3,
                signer_name="program-1",
                record_id="key-revoked-unqualified-signer",
            )
        )
    },
    args=LIFECYCLE_ARGS,
    notes="A key-compromise revocation requires a human or organization signature; "
    "a program-key signature is E_KEY_REVOKE_SIGNER invalid.",
)

declare(
    "erasure",
    "actor-program-basis-lacks-erase",
    "container",
    "container",
    "invalid",
    errors=("E_ERASE_ACTOR",),
    build=lambda case_dir: _erasure_actor_files(
        erasure_signer="program-1",
        grant_grantee="program-1",
        use_basis=True,
        basis_actions=("accept",),
        reason="retention-expired",
    ),
    args=ERASURE_REVISION_ARGS,
    notes="A program/device erasure is only authorised when body.basis resolves to a "
    "grant that allows the erase action; a basis grant without 'erase' is "
    "E_ERASE_ACTOR invalid.",
)

declare(
    "integrity-levels",
    "l2-content-type-wrong",
    "container",
    "container",
    "invalid",
    errors=("E_TS_SCHEMA",),
    build=lambda case_dir: _crafted_l2_files(
        case_dir,
        tsr_factory=lambda imprint: _crafted_tsr(imprint, encap_content_type="data"),
    ),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container=dict(level_claimed="L2", **L2_NO_ANCHOR),
    notes="The CMS SignedData encapsulates content type id-data instead of "
    "id-ct-TSTInfo: the token is not a timestamp token (E_TS_SCHEMA).",
)

declare(
    "integrity-levels",
    "l2-signed-attrs-content-type-wrong",
    "container",
    "container",
    "invalid",
    errors=("E_TS_CMS",),
    build=lambda case_dir: _crafted_l2_files(
        case_dir,
        tsr_factory=lambda imprint: _crafted_tsr(
            imprint, attribute_content_type="data"
        ),
    ),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container=dict(level_claimed="L2", **L2_NO_ANCHOR),
    notes="The signed content_type attribute names id-data instead of id-ct-TSTInfo, "
    "so the signed attributes do not describe the encapsulated content "
    "(E_TS_CMS).",
)

declare(
    "integrity-levels",
    "l2-signer-digest-algorithm-unsupported",
    "container",
    "container",
    "invalid",
    errors=("E_TS_SCHEMA",),
    build=lambda case_dir: _crafted_l2_files(
        case_dir,
        tsr_factory=lambda imprint: _crafted_tsr(
            imprint, signer_digest_algorithm="sha384"
        ),
    ),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container=dict(level_claimed="L2", **L2_NO_ANCHOR),
    notes="signerInfo.digestAlgorithm is sha384; the archive profile requires sha256 "
    "for the signer digest algorithm (E_TS_SCHEMA).",
)

declare(
    "integrity-levels",
    "l2-key-usage-missing",
    "container",
    "container",
    "invalid",
    errors=("E_TS_CERT",),
    build=lambda case_dir: _crafted_l2_files(
        case_dir,
        tsr_factory=_with_certificate("ku-without-digital"),
        cert_variant="ku-without-digital",
        trust_name="tsa-crafted.pem",
    ),
    args=("--keys", "@keyset", "--tsa-trust", "tsa-crafted.pem"),
    expected_container=dict(level_claimed="L2", **L2_NO_ANCHOR),
    notes="The signer certificate carries a KeyUsage extension without "
    "digitalSignature: E_TS_CERT. An absent KeyUsage is tolerated, but a present "
    "one must allow digital signatures.",
)



declare(
    "container",
    "chain-unexpected-first",
    "container",
    "container.zip",
    "invalid",
    errors=("E_MANIFEST_CHAIN_UNEXPECTED",),
    build=lambda case_dir: _chain_unexpected_zip_files(),
    args=("--keys", "@keyset"),
    notes="Zip form of the unexpected-previous manifest: previous_manifest is null "
    "but the archive carries previous/manifest.json. With no explicit previous/ "
    "directory entry, only the embedded-file branch can reject this, which pins "
    "that first branch (E_MANIFEST_CHAIN_UNEXPECTED).",
)

declare(
    "integrity-levels",
    "l2-cert-not-matching-token",
    "container",
    "container",
    "invalid",
    errors=("E_TS_CMS",),
    build=lambda case_dir: _crafted_l2_files(
        case_dir,
        tsr_factory=lambda imprint: _crafted_tsr(
            imprint,
            certificates_override=[_crafted_certificate("wrong-anchor")[0]],
        ),
    ),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container=dict(level_claimed="L2", **L2_NO_ANCHOR),
    notes="The token carries a certificate set, but none of its certificates is the "
    "signer certificate named by signerInfo.sid: the signer certificate MUST be "
    "carried inside the token (E_TS_CMS), regardless of --tsa-trust.",
)

declare(
    "integrity-levels",
    "l2-eku-wrong-usage",
    "container",
    "container",
    "invalid",
    errors=("E_TS_CERT",),
    build=lambda case_dir: _crafted_l2_files(
        case_dir,
        tsr_factory=_with_certificate("eku-wrong"),
        cert_variant="eku-wrong",
        trust_name="tsa-crafted.pem",
    ),
    args=("--keys", "@keyset", "--tsa-trust", "tsa-crafted.pem"),
    expected_container=dict(level_claimed="L2", **L2_NO_ANCHOR),
    notes="The signer certificate has an extendedKeyUsage extension, but it does "
    "not include id-kp-timeStamping: E_TS_CERT. This pins the timestamping-profile "
    "branch separately from the missing-EKU branch.",
)


# ---------------------------------------------------------------------------
# Revision-2 vectors (决定 #42 R1-R5): ancestor revocation, local trust roots,
# timestamp accuracy and untrusted receipts
# ---------------------------------------------------------------------------


def _self_attested_human_declaration(
    *, record_id: str, key_name: str, recorded_at: str = recordlib.T0
) -> dict[str, Any]:
    """A human declaration carrying only its own signature (no cosignature)."""
    return derived_declaration(
        record_id=record_id,
        key_name=key_name,
        key_type="human",
        cosigners=(),
        recorded_at=recorded_at,
    )


def _agent_declaration_with_derived_owner(
    *,
    record_id: str,
    agent_key_name: str,
    owner_key_name: str,
    cosign: bool = True,
    recorded_at: str = recordlib.T0,
) -> dict[str, Any]:
    """An agent declaration whose owner is fresh (container-only) human material."""
    owner_private, _owner_public, owner_id = derived_key(owner_key_name)
    agent_private, agent_public, agent_id = derived_key(agent_key_name)
    body = {
        "algorithm": "ed25519",
        "key": agent_id,
        "key_type": "agent",
        "public_key": keyutil.b64url_encode(agent_public),
        "owner": owner_id,
    }
    record = recordlib.build_record(
        kind="weave.key.declared",
        id=record_id,
        actor={"type": "agent", "key": agent_id},
        body=body,
        stage="accepted",
        recorded_at=recorded_at,
        origin_instance=agent_id,
    )
    signatures = [_derived_signature(agent_private, agent_id, record)]
    if cosign:
        signatures.append(_derived_signature(owner_private, owner_id, record))
    signatures.sort(key=lambda entry: entry["key"])
    record["sigs"] = signatures
    return record


def _ancestor_revoked_files(*, note_recorded_at: str) -> dict[str, bytes]:
    """Root grant + delegated sub-grant + root revocation + a record citing the sub-grant.

    Revision-2 R1: the whole grant chain is evaluated at the record's own claimed
    recorded_at -- including ancestors. With the root revoked at T4, a note written
    at T5 is unverifiable E_GRANT_REVOKED; a note written at T3 (control) is valid.
    """
    root = root_grant(
        record_id="grant-ancestor-root",
        kinds=("weave.grant", "example.note"),
        actions=("propose", "accept", "grant"),
        transferable=True,
        valid_from=recordlib.T0,
        valid_until=recordlib.T9,
    )
    sub = delegated_grant(
        root,
        record_id="grant-ancestor-sub",
        sub_granter="agent-1",
        grantee="agent-2",
        kinds=("example.note",),
        actions=("propose", "accept"),
        valid_from=recordlib.T1,
        valid_until=recordlib.T8,
        transferable=False,
        recorded_at=recordlib.T1,
    )
    revocation = grant_revocation(
        root,
        record_id="grant-ancestor-revoke",
        effective_at=recordlib.T4,
    )
    note_by_agent = agent_action(
        sub,
        record_id="agent-ancestor-note",
        key_name="agent-2",
        stage="proposed",
        recorded_at=note_recorded_at,
    )
    return container([root, sub, revocation, note_by_agent])


def _compromise_accuracy_files(
    case_dir: Path,
    *,
    accuracy: tuple[int, int, int],
    effective_at: str,
) -> dict[str, bytes]:
    """L2 container whose only receipt has the given accuracy (R3 boundary)."""
    records = [
        recordlib.key_revocation(
            "key-compromised",
            reason="key-compromise",
            effective_at=effective_at,
            recorded_at=effective_at,
            signer_name="human-1",
            record_id="key-revoked-compromise-accuracy",
        ),
        record_signed_by(
            "key-compromised",
            "record-compromise-accuracy",
            recorded_at="2027-01-01T00:00:00.000Z",
        ),
    ]

    def builder(imprint: bytes) -> list[tuple[str, bytes, str | None]]:
        return [
            (
                "signatures/timestamp-1.tsr",
                _crafted_tsr(imprint, accuracy=accuracy),
                None,
            )
        ]

    files = _build_timestamped_container(records, builder, level="L2")
    return {**wrap(files), TSA_CERT_NAME: TSA_CERT()}


def _compromise_untrusted_timestamp_files(case_dir: Path) -> dict[str, bytes]:
    """L2 container with a receipt but no trust anchor (R4 untrusted receipt)."""
    effective_at = "2026-12-01T00:00:00.000Z"
    records = [
        recordlib.key_revocation(
            "key-compromised",
            reason="key-compromise",
            effective_at=effective_at,
            recorded_at=effective_at,
            signer_name="human-1",
            record_id="key-revoked-compromise-untrusted",
        ),
        record_signed_by(
            "key-compromised",
            "record-before-compromise-untrusted",
            recorded_at="2027-01-01T00:00:00.000Z",
        ),
    ]

    def builder(imprint: bytes) -> list[tuple[str, bytes, str | None]]:
        return [("signatures/timestamp-1.tsr", _crafted_tsr(imprint), None)]

    files = _build_timestamped_container(records, builder, level="L2")
    return wrap(files)


declare(
    "container",
    "self-attested-root-untrusted",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNTRUSTED",),
    build=lambda case_dir: container(SIMPLE_RECORDS()),
    notices=("N_SELF_ATTESTED_ROOT_KEY",),
    records=(
        {
            "id": "key-declared-human-1",
            "verdict": "unverifiable",
            "errors": ["E_KEY_UNTRUSTED"],
        },
    ),
    notes="Revision-2 R2, same bytes as container/l0-minimal but WITHOUT the local "
    "trust input: a root may only come from the verifier's keyset, never from a "
    "container record that merely self-signs, so the declaration is unverifiable "
    "E_KEY_UNTRUSTED with N_SELF_ATTESTED_ROOT_KEY. Byte-level checks still pass.",
)

declare(
    "grant",
    "ancestor-revoked-before-record",
    "container",
    "container",
    "unverifiable",
    errors=("E_GRANT_REVOKED",),
    build=lambda case_dir: _ancestor_revoked_files(note_recorded_at=recordlib.T5),
    args=GRANT_ARGS,
    records=(
        {
            "id": "agent-ancestor-note",
            "verdict": "unverifiable",
            "errors": ["E_GRANT_REVOKED"],
        },
    ),
    notes="Revision-2 R1: the whole authorisation chain is checked at the record's "
    "own claimed recorded_at, ancestors included. The root grant was revoked at "
    "T4 (11-05); the sub-grant was issued at T1 while the root was live, but the "
    "agent note is written at T5, so the chain is revoked as of T5 and the note is "
    "unverifiable E_GRANT_REVOKED (a second implementation evaluating ancestors at "
    "the sub-grant's time would wrongly accept it).",
)

declare(
    "grant",
    "ancestor-revoked-control-before-effective",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _ancestor_revoked_files(note_recorded_at=recordlib.T3),
    args=GRANT_ARGS,
    records=(
        {"id": "grant-ancestor-root", "verdict": "valid", "errors": []},
        {"id": "grant-ancestor-sub", "verdict": "valid", "errors": []},
        {"id": "grant-ancestor-revoke", "verdict": "valid", "errors": []},
        {"id": "agent-ancestor-note", "verdict": "valid", "errors": []},
    ),
    notes="Revision-2 R1 control: the same chain and revocation, but the note is "
    "written at T3, before the root's revocation took effect at T4; every record "
    "is valid and the container is valid.",
)

declare(
    "key-lifecycle",
    "backdated-container-root",
    "record",
    "record.json",
    "unverifiable",
    errors=("E_KEY_UNTRUSTED",),
    build=lambda case_dir: {
        "record.json": canonical(
            _self_attested_human_declaration(
                record_id="key-declared-backdated-container-root",
                key_name="backdated-container-human",
                recorded_at="2020-01-01T00:00:00.000Z",
            )
        )
    },
    args=LIFECYCLE_ARGS,
    notes="Revision-2 R2 (anti-verification b pin): backdating the claimed "
    "recorded_at to 2020 does not turn a container/target self-signed human "
    "declaration into a root. Roots come only from the local keyset, so this "
    "declaration is unverifiable E_KEY_UNTRUSTED with N_SELF_ATTESTED_ROOT_KEY "
    "rather than accepted by an earliest-recorded_at root election.",
)

declare(
    "key-lifecycle",
    "keyset-root-not-invalidated",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNTRUSTED", "E_KEY_UNKNOWN"),
    build=lambda case_dir: container(
        [
            _self_attested_human_declaration(
                record_id="key-declared-attacker-backdated",
                key_name="backdated-attacker",
                recorded_at="2020-01-01T00:00:00.000Z",
            ),
            recordlib.signed(note("keyset-root-note"), "human-1"),
            derived_record(
                record_id="attacker-signed-note",
                key_name="backdated-attacker",
                recorded_at=recordlib.T2,
            ),
        ]
    ),
    args=LIFECYCLE_ARGS,
    records=(
        {"id": "keyset-root-note", "verdict": "valid", "errors": []},
        {
            "id": "key-declared-attacker-backdated",
            "verdict": "unverifiable",
            "errors": ["E_KEY_UNTRUSTED"],
        },
        {
            "id": "attacker-signed-note",
            "verdict": "unverifiable",
            "errors": ["E_KEY_UNKNOWN"],
        },
    ),
    notes="Revision-2 R2: an attacker's backdated self-signed human declaration in "
    "the container is unverifiable and must not invalidate the local keyset root -- "
    "the human-1 notes stay valid, only the attacker's own records are unverifiable "
    "(its signing key never enters the key state, so its note is E_KEY_UNKNOWN). "
    "The container verdict is unverifiable, never invalid.",
)

declare(
    "key-lifecycle",
    "declared-owner-wrong-class",
    "record",
    "record.json",
    "invalid",
    errors=("E_KEY_OWNER_MISSING",),
    build=lambda case_dir: {
        "record.json": canonical(
            derived_declaration(
                record_id="key-declared-owner-wrong-class",
                key_name="owner-wrong-class-agent",
                key_type="agent",
                owner="agent-1",
                cosigners=("agent-1",),
            )
        )
    },
    args=LIFECYCLE_ARGS,
    notes="Revision-2 R5: body.owner must resolve to a human or organization "
    "declaration; an owner whose declared class is agent is invalid "
    "E_KEY_OWNER_MISSING (the owner is resolvable and has cosigned, but its class "
    "is wrong).",
)

declare(
    "key-lifecycle",
    "untrusted-owner-cosign",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNTRUSTED",),
    build=lambda case_dir: container(
        [
            _self_attested_human_declaration(
                record_id="key-declared-container-owner",
                key_name="container-only-owner",
                recorded_at=recordlib.T0,
            ),
            _agent_declaration_with_derived_owner(
                record_id="key-declared-untrusted-owner-agent",
                agent_key_name="untrusted-owner-agent",
                owner_key_name="container-only-owner",
                cosign=True,
                recorded_at=recordlib.T1,
            ),
        ]
    ),
    args=LIFECYCLE_ARGS,
    expected_container={"level_claimed": "L0", "level_verified": "L0"},
    records=(
        {
            "id": "key-declared-container-owner",
            "verdict": "unverifiable",
            "errors": ["E_KEY_UNTRUSTED"],
        },
        {
            "id": "key-declared-untrusted-owner-agent",
            "verdict": "unverifiable",
            "errors": ["E_KEY_UNTRUSTED"],
        },
    ),
    notices=("N_SELF_ATTESTED_ROOT_KEY",),
    notes="Revision-2 R2: an agent declaration is cosigned by its owner, but that "
    "owner is only a container self-signed human declaration that cannot trace to "
    "the local keyset root. The owner is untrusted, so the agent declaration is "
    "unverifiable E_KEY_UNTRUSTED (not invalid): the cosignature is there but the "
    "owner is not trusted.",
)

declare(
    "key-lifecycle",
    "compromise-accuracy-equality",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_COMPROMISED",),
    build=lambda case_dir: _compromise_accuracy_files(
        case_dir,
        accuracy=(1, None, None),
        effective_at="2026-11-01T00:00:01.000Z",
    ),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container={
        "level_claimed": "L2",
        "level_verified": "L0",
        "anchor_verified": True,
    },
    records=(
        {
            "id": "record-compromise-accuracy",
            "verdict": "invalid",
            "errors": ["E_KEY_COMPROMISED"],
        },
    ),
    notes="Revision-2 R3 equality boundary: the receipt's genTime is "
    "2026-11-01T00:00:00.000Z with accuracy 1 second, so genTime+accuracy equals "
    "the compromise effective_at T exactly; the rescue requires genTime+accuracy "
    "STRICTLY before T, so the compromised-key signature is invalid "
    "E_KEY_COMPROMISED.",
)

declare(
    "key-lifecycle",
    "compromise-accuracy-crossing",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_COMPROMISED",),
    build=lambda case_dir: _compromise_accuracy_files(
        case_dir,
        accuracy=(1, None, None),
        effective_at="2026-11-01T00:00:00.500Z",
    ),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container={
        "level_claimed": "L2",
        "level_verified": "L0",
        "anchor_verified": True,
    },
    records=(
        {
            "id": "record-compromise-accuracy",
            "verdict": "invalid",
            "errors": ["E_KEY_COMPROMISED"],
        },
    ),
    notes="Revision-2 R3 accuracy crossing: genTime (00:00:00.000) is earlier than "
    "T (00:00:00.500), but adding the receipt's 1-second accuracy crosses T, so the "
    "true timestamp is not provably before the compromise and the signature is "
    "invalid E_KEY_COMPROMISED. Accuracy must be taken into account.",
)

declare(
    "key-lifecycle",
    "compromise-untrusted-timestamp",
    "container",
    "container",
    "unverifiable",
    errors=("E_TS_UNTRUSTED",),
    build=lambda case_dir: _compromise_untrusted_timestamp_files(case_dir),
    args=("--keys", "@keyset"),
    expected_container={
        "level_claimed": "L2",
        "level_verified": "L0",
        "anchor_verified": False,
    },
    records=(
        {
            "id": "record-before-compromise-untrusted",
            "verdict": "unverifiable",
            "errors": ["E_TS_UNTRUSTED"],
        },
    ),
    notes="Revision-2 R4: the container carries a timestamp receipt but the "
    "verifier was given no --tsa-trust, so the rescue evidence exists yet cannot "
    "be trusted. Missing information yields unverifiable E_TS_UNTRUSTED for the "
    "compromised-key record and the container, never invalid. Without any receipt "
    "at all the record is invalid E_KEY_COMPROMISED (L0 cases).",
)

# ---------------------------------------------------------------------------
# S1 revision: keyset trust, revocation merging, ZIP64/zip edges, --previous,
# the differential-fuzz Python defects, ambiguity rulings, future grants, grant
# chain depth, TSA accuracy and limitation identifiers (decisions 2026-11-11
# #2; rulings S1/S2/S5/S6/S7/S8/S9/S10/S11/S12/S14).
# ---------------------------------------------------------------------------


def _keyset_copy(name: str) -> bytes:
    """Bytes of one committed keyset declaration (from vectors/keys/keyset)."""
    return (recordlib.KEYS_DIR / "keyset" / name).read_bytes()


def _wrap_internal(files: dict[str, bytes]) -> dict[str, bytes]:
    return {"container/" + path: data for path, data in files.items()}


def _manifest_signature_tampered(files: dict[str, bytes]) -> dict[str, bytes]:
    """Replace the manifest signature value with a bit-flipped copy."""

    def mutator(sigfile: dict[str, Any]) -> dict[str, Any]:
        entry = dict(sigfile["signatures"][0])
        entry["value"] = keyutil.b64url_encode(
            _tampered_signature_value(entry["value"])
        )
        return {**sigfile, "signatures": [entry]}

    return mutate_sigfile(files, mutator)


# -- S5: ZIP64 and archive edges -------------------------------------------------


_ZIP_EOCD_SIG = 0x06054B50
_ZIP64_EOCD_SIG = 0x06064B50
_ZIP64_LOCATOR_SIG = 0x07064B50
_ARCHIVE_PREFIX = b"WEAVE-ZIP-PREFIX-0123456789abcd\x00"
assert len(_ARCHIVE_PREFIX) == 32


def _zip_entries(
    files: dict[str, bytes],
    extra: Sequence[tuple[str, bytes, int, int]] = (),
) -> bytes:
    """Deterministic STORED zip; *extra* adds ``(name, data, create_system, attr)``."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
        for path in sorted(files):
            info = zipfile.ZipInfo(path, date_time=(2026, 11, 10, 0, 0, 0))
            info.external_attr = 0o644 << 16
            info.create_system = 3
            archive.writestr(info, files[path])
        for name, data, create_system, external_attr in extra:
            info = zipfile.ZipInfo(name, date_time=(2026, 11, 10, 0, 0, 0))
            info.create_system = create_system
            info.external_attr = external_attr
            archive.writestr(info, data)
    return buffer.getvalue()


def _patch_zip64(archive: bytes) -> bytes:
    """Rewrite a small STORED archive in ZIP64 form, keeping the real entries.

    The end-of-central-directory record's 16-bit entry counts are replaced by
    ``0xFFFF`` and a ZIP64 EOCD record plus locator (carrying the real small
    counts and the unchanged central-directory offset) are inserted directly
    before it. A reader that follows the ZIP64 path accepts the archive; the
    archived bytes are unchanged.
    """
    if len(archive) < 22:
        raise SystemExit("zip64 patch: archive too short")
    eocd_offset = len(archive) - 22
    signature, = struct.unpack_from("<I", archive, eocd_offset)
    if signature != _ZIP_EOCD_SIG:
        raise SystemExit("zip64 patch: no end-of-central-directory record")
    disk, cd_disk, entries_disk, entries_total, cd_size, cd_offset, comment = (
        struct.unpack_from("<HHHHIIH", archive, eocd_offset + 4)
    )
    if comment != 0:
        raise SystemExit("zip64 patch: archive comment not expected")
    if entries_total != entries_disk:
        raise SystemExit("zip64 patch: single-disk archive expected")
    zip64_eocd = (
        struct.pack("<I", _ZIP64_EOCD_SIG)
        + struct.pack("<Q", 44)  # size of the remainder of this record
        + struct.pack("<H", 45)  # version made by (4.5)
        + struct.pack("<H", 45)  # version needed (4.5)
        + struct.pack("<I", 0)  # this disk
        + struct.pack("<I", 0)  # disk with the central directory
        + struct.pack("<Q", entries_disk)
        + struct.pack("<Q", entries_total)
        + struct.pack("<Q", cd_size)
        + struct.pack("<Q", cd_offset)
    )
    locator = struct.pack("<IIQI", _ZIP64_LOCATOR_SIG, 0, eocd_offset, 1)
    eocd = bytearray(archive[eocd_offset:])
    struct.pack_into("<HH", eocd, 8, 0xFFFF, 0xFFFF)
    return archive[:eocd_offset] + zip64_eocd + locator + bytes(eocd)


def _zip64_files() -> dict[str, bytes]:
    """A valid container zip in ZIP64 form, with a zero-data directory entry."""
    internal = recordlib.build_container(SIMPLE_RECORDS())
    archive = _zip_entries(
        internal,
        extra=(("readable/", b"", 3, (0o40755 << 16) | 0x10),),
    )
    return {"container.zip": _patch_zip64(archive)}


def _zip_with_prefix() -> dict[str, bytes]:
    internal = recordlib.build_container(SIMPLE_RECORDS())
    return {"container.zip": _ARCHIVE_PREFIX + _zip_entries(internal)}


def _zip_with_trailing_bytes() -> dict[str, bytes]:
    internal = recordlib.build_container(SIMPLE_RECORDS())
    return {
        "container.zip": _zip_entries(internal)
        + b"TRAILING-BYTES-0123456789abcdef\x00"[:32]
    }


def _zip_dos_directory_attribute_with_data() -> dict[str, bytes]:
    internal = recordlib.build_container(SIMPLE_RECORDS())
    archive = _zip_entries(
        internal,
        extra=(
            ("readable/dir-entry", b"directory-attribute-but-has-data", 0, 0x10),
        ),
    )
    return {"container.zip": archive}


declare(
    "container",
    "zip64-valid",
    "container",
    "container.zip",
    "valid",
    build=lambda case_dir: _zip64_files(),
    args=("--keys", "@keyset"),
    expected_container={
        "level_claimed": "L0",
        "level_verified": "L0",
        "record_count": 1,
    },
    limitations=("L_OFFLINE_CONTEXT",),
    notes="S5/§11.9: ZIP64 MUST be accepted. The fixture is the ordinary "
    "deterministic STORED container zip rewritten in ZIP64 form (EOCD entry "
    "counts 0xFFFF, ZIP64 EOCD record + locator carrying the real small counts, "
    "central directory unchanged) and additionally contains a zero-data "
    "directory entry, which is ignored.",
)

declare(
    "container",
    "zip-prefix",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ZIP",),
    build=lambda case_dir: _zip_with_prefix(),
    notes="S5/§11.9: the archive MUST start at byte 0 with a local file header; "
    "32 deterministic bytes before the first local header are E_CONTAINER_ZIP "
    "(the conservative reading).",
)

declare(
    "container",
    "zip-trailing",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ZIP",),
    build=lambda case_dir: _zip_with_trailing_bytes(),
    notes="S5/§11.9: the end-of-central-directory record MUST end exactly at the "
    "last input byte; 32 trailing bytes are E_CONTAINER_ZIP.",
)

declare(
    "container",
    "zip-dos-directory-attribute-with-data",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ZIP",),
    build=lambda case_dir: _zip_dos_directory_attribute_with_data(),
    notes="S5/§11.9: an entry carrying the DOS directory attribute but non-zero "
    "data is not a directory entry and is E_CONTAINER_ZIP; zero-length "
    "directory entries are ignored instead.",
)

# -- S6: --previous with an absent chain ----------------------------------------


def _previous_without_chain_files() -> dict[str, bytes]:
    current = _wrap_internal(recordlib.build_container(SIMPLE_RECORDS()))
    previous = _wrap_internal(recordlib.build_container(SIMPLE_RECORDS()))
    result = dict(current)
    for path, data in previous.items():
        result["previous-container/" + path[len("container/") :]] = data
    return result


declare(
    "container",
    "previous-without-chain",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_CHAIN",),
    build=lambda case_dir: _previous_without_chain_files(),
    args=("--keys", "@keyset", "--previous", "previous-container"),
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes="S6/§11.5: the container has `previous_manifest: null`, but the caller "
    "supplies a previous container. A supplied --previous requires a non-null "
    "chain whose digest matches, so this is E_MANIFEST_CHAIN invalid (this is "
    "how a receiver detects a silently restarted chain). The previous-manifest "
    "chain is container step (10), after the record phase, so the container's "
    "record has already been processed and is reported valid; the invalid "
    "container error does not erase its verdict.",
)

# -- S7/S8: manifest signature continuation, listing multi-error, missing files --


def _manifest_signature_unverifiable_continues_files() -> dict[str, bytes]:
    files = _manifest_signature_tampered(recordlib.build_container(SIMPLE_RECORDS()))
    record_rel = record_path(files)
    original = files[record_rel]
    files[record_rel] = bytes([original[0] ^ 0x01]) + original[1:]
    return _wrap_internal(files)


def _record_extra_and_missing_files() -> dict[str, bytes]:
    files = recordlib.build_container(SIMPLE_RECORDS())
    record_rel = record_path(files)
    files["records/" + "ab" * 32 + ".json"] = files.pop(record_rel)
    return _wrap_internal(files)


def _manifest_sigfile_missing_files() -> dict[str, bytes]:
    return drop(
        _wrap_internal(recordlib.build_container(SIMPLE_RECORDS())),
        "container/signatures/manifest.sig.json",
    )


def _manifest_unknown_member_files() -> dict[str, bytes]:
    built = recordlib.build_container(SIMPLE_RECORDS())
    return _wrap_internal(
        recordlib.mutate_manifest(
            built, lambda manifest: {**manifest, "extra": 1}, resign_with=("human-1",)
        )
    )


def _attestation_unknown_member_files() -> dict[str, bytes]:
    return _wrap_internal(
        mutate_sigfile(
            recordlib.build_container(SIMPLE_RECORDS()),
            lambda sigfile: {**sigfile, "extra": 1},
        )
    )


declare(
    "container",
    "manifest-sig-unverifiable-continues",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_UNKNOWN", "E_MANIFEST_RECORD_DIGEST"),
    build=lambda case_dir: _manifest_signature_unverifiable_continues_files(),
    records=[],
    expected_container={"record_count": 1},
    notes="S7(2)/§14.5: an unverifiable manifest signature (here: no keyset, so "
    "the signing key is not available, E_KEY_UNKNOWN) MUST NOT stop record "
    "processing. The records-listing phase then finds a record file whose bytes "
    "do not match its digest (E_MANIFEST_RECORD_DIGEST), so both container "
    "errors are reported and no record verdicts are produced.",
)

declare(
    "container",
    "manifest-record-extra-and-missing",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_RECORD_EXTRA", "E_MANIFEST_RECORD_MISSING"),
    build=lambda case_dir: _record_extra_and_missing_files(),
    records=[],
    expected_container={"record_count": 1},
    notes="S8(1)/§11.6: the records-listing phase reports every independent "
    "defect it detects. The manifest lists a record file that was renamed, so "
    "that file is missing and the renamed file is extra (its name is "
    "well-formed but unlisted); the complete sorted set is reported.",
)

declare(
    "container",
    "manifest-unsigned-missing-sigfile",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_UNSIGNED",),
    build=lambda case_dir: _manifest_sigfile_missing_files(),
    records=[],
    notes="S8(2)/§11.1: the required attestation file signatures/manifest.sig.json "
    "is absent. The registry assigns the no-signatures condition to "
    "E_MANIFEST_UNSIGNED, not to a manifest schema error.",
)

declare(
    "container",
    "manifest-unknown-member",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_SCHEMA",),
    build=lambda case_dir: _manifest_unknown_member_files(),
    records=[],
    notes="F2/S8(6): the manifest is a closed object owned by §11.2; an unknown "
    "member is E_MANIFEST_SCHEMA (not the envelope-level E_ENV_UNKNOWN_FIELD).",
)

declare(
    "container",
    "attestation-unknown-member",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_SCHEMA",),
    build=lambda case_dir: _attestation_unknown_member_files(),
    records=[],
    notes="F2/S8(6): the attestation file is a closed object owned by §11.3; an "
    "unknown member is E_MANIFEST_SCHEMA.",
)

# -- S7(3): erasure crash regression and S7(4)/S8(3) declarations -----------------


def _erasure_missing_target() -> dict[str, Any]:
    attestation = erasure_record(erased_original())
    body = dict(attestation["body"])
    del body["erased"]
    mutated = {name: value for name, value in attestation.items() if name != "sigs"}
    mutated["body"] = body
    return recordlib.signed(mutated, "human-1")


declare(
    "erasure",
    "missing-target",
    "record",
    "record.json",
    "invalid",
    errors=("E_KIND_BODY_SCHEMA",),
    build=lambda case_dir: {"record.json": canonical(_erasure_missing_target())},
    args=ERASURE_ARGS,
    notes="S7(3): a weave.erasure body without the required `erased` reference is "
    "a kind body schema error (E_KIND_BODY_SCHEMA); the reference verifier used "
    "to crash on this input. The record is otherwise genuinely signed.",
)


def _declaration_without_public_key() -> dict[str, Any]:
    body = {
        "algorithm": "ed25519",
        "key": kid("human-2"),
        "key_type": "human",
    }
    record = recordlib.build_record(
        kind="weave.key.declared",
        id="key-declared-missing-public-key",
        actor=recordlib.actor("human-2"),
        body=body,
        stage="accepted",
        recorded_at=recordlib.T0,
        origin_instance=kid("human-2"),
    )
    return recordlib.signed(record, "human-2")


def _declared_unknown_alg_selfsig() -> dict[str, Any]:
    name = "agent-unknown-alg-selfsig"
    record = derived_declaration(
        record_id="key-declared-unknown-alg-selfsig",
        key_name=name,
        key_type="agent",
        owner="human-1",
        cosigners=("human-1",),
    )
    _private, _public, self_id = derived_key(name)
    for entry in record["sigs"]:
        if entry["key"] == self_id:
            entry["alg"] = "ed25518"
    return record


declare(
    "key-lifecycle",
    "declared-missing-public-key",
    "record",
    "record.json",
    "invalid",
    errors=("E_KEY_PUBLIC_KEY",),
    build=lambda case_dir: {
        "record.json": canonical(_declaration_without_public_key())
    },
    args=("--keys", "@keyset"),
    notes="S8(3): a weave.key.declared without body.public_key is invalid "
    "E_KEY_PUBLIC_KEY. The structure error precedes the trust judgement, and "
    "invalid is more conservative than unverifiable.",
)

declare(
    "key-lifecycle",
    "declared-unknown-alg-selfsig",
    "record",
    "record.json",
    "invalid",
    errors=("E_KEY_DECLARED_NOT_SELF_SIGNED",),
    build=lambda case_dir: {
        "record.json": canonical(_declared_unknown_alg_selfsig())
    },
    args=("--keys", "@keyset"),
    notes="S7(4): the declaration's self-signature entry uses an unknown "
    "algorithm and is ignored (§3.6), while the owner cosignature is a valid "
    "known-algorithm signature. A known-algorithm declared-key signature exists "
    "but not by the required signer, so the dedicated kind code "
    "E_KEY_DECLARED_NOT_SELF_SIGNED applies (not E_KEY_UNKNOWN).",
)

# -- S1: governing keyset class and window --------------------------------------


def _class_declaration(
    key_name: str, claimed_type: str, record_id: str, recorded_at: str
) -> dict[str, Any]:
    material = key(key_name)
    body = {
        "algorithm": "ed25519",
        "key": kid(key_name),
        "key_type": claimed_type,
        "public_key": material.public_b64url(),
    }
    record = recordlib.build_record(
        kind="weave.key.declared",
        id=record_id,
        actor={"type": claimed_type, "key": kid(key_name)},
        body=body,
        stage="accepted",
        recorded_at=recorded_at,
        origin_instance=kid(key_name),
    )
    return recordlib.signed(record, key_name)


def _human_act_note(
    key_name: str, record_id: str, recorded_at: str
) -> dict[str, Any]:
    record = recordlib.build_record(
        kind="example.note",
        id=record_id,
        actor={"type": "human", "key": kid(key_name)},
        body={"text": "human act"},
        stage="accepted",
        recorded_at=recorded_at,
        origin_instance=kid(key_name),
    )
    return recordlib.signed(record, key_name)


def _class_conflict_files(*, attack: bool) -> dict[str, bytes]:
    records: list[dict[str, Any]] = []
    if attack:
        records.append(
            _class_declaration(
                "agent-1",
                "human",
                "key-class-conflict-declaration",
                recordlib.EARLY,
            )
        )
    records.append(
        _human_act_note("agent-1", "key-class-conflict-note", recordlib.T4)
    )
    return _wrap_internal(recordlib.build_container(records))


def _windowed_human2_keyset() -> dict[str, bytes]:
    windowed = recordlib.key_declaration(
        "human-2",
        record_id="key-declared-human-2-windowed",
        valid_until=recordlib.T2,
    )
    return {
        "keyset/key-declared-human-1.json": _keyset_copy("key-declared-human-1.json"),
        "keyset/key-declared-human-2.json": canonical(windowed),
    }


def _window_attack_files() -> dict[str, bytes]:
    redeclared = recordlib.key_declaration(
        "human-2",
        record_id="key-declared-human-2-window-attack",
        recorded_at=recordlib.EARLY,
        valid_from=recordlib.EARLY,
        valid_until=recordlib.LATE,
    )
    note = _human_act_note("human-2", "key-window-attack-note", recordlib.T4)
    files = _windowed_human2_keyset()
    files.update(_wrap_internal(recordlib.build_container([redeclared, note])))
    return files


def _window_control_files() -> dict[str, bytes]:
    redeclared = recordlib.key_declaration(
        "human-2",
        record_id="key-declared-human-2-redeclaration-control",
        recorded_at=recordlib.EARLY,
    )
    note = _human_act_note("human-2", "key-window-control-note", recordlib.T4)
    return _wrap_internal(recordlib.build_container([redeclared, note]))


declare(
    "key-lifecycle",
    "redeclare-class-conflict",
    "container",
    "container",
    "invalid",
    errors=("E_ACTOR_KEY_TYPE_MISMATCH", "E_KEY_CLASS_CONFLICT"),
    build=lambda case_dir: _class_conflict_files(attack=True),
    args=("--keys", "@keyset"),
    records=(
        {
            "id": "key-class-conflict-declaration",
            "verdict": "invalid",
            "errors": ["E_KEY_CLASS_CONFLICT"],
        },
        {
            "id": "key-class-conflict-note",
            "verdict": "invalid",
            "errors": ["E_ACTOR_KEY_TYPE_MISMATCH"],
        },
    ),
    notes="S1/§5.3: `agent-1` is trusted from the local keyset as an agent, so a "
    "backdated self-signed re-declaration claiming `human` cannot reclassify it: "
    "the declaration is invalid E_KEY_CLASS_CONFLICT and the human-act record "
    "signed by that key stays E_ACTOR_KEY_TYPE_MISMATCH.",
)

declare(
    "key-lifecycle",
    "redeclare-class-conflict-control",
    "container",
    "container",
    "invalid",
    errors=("E_ACTOR_KEY_TYPE_MISMATCH",),
    build=lambda case_dir: _class_conflict_files(attack=False),
    args=("--keys", "@keyset"),
    records=(
        {
            "id": "key-class-conflict-note",
            "verdict": "invalid",
            "errors": ["E_ACTOR_KEY_TYPE_MISMATCH"],
        },
    ),
    notes="S1 control group: the same container without the malicious "
    "re-declaration has only the human-act mismatch, proving that the "
    "E_KEY_CLASS_CONFLICT vector's declaration is what drives the attack.",
)

declare(
    "key-lifecycle",
    "redeclare-window-attack",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_EXPIRED",),
    build=lambda case_dir: _window_attack_files(),
    args=("--keys", "keyset"),
    records=(
        {
            "id": "key-declared-human-2-window-attack",
            "verdict": "valid",
            "errors": [],
        },
        {
            "id": "key-window-attack-note",
            "verdict": "invalid",
            "errors": ["E_KEY_EXPIRED"],
        },
    ),
    notes="S1/§5.3: the local keyset declares human-2 with valid_until=T2. A "
    "backdated container re-declaration widening the window is same-class and "
    "therefore valid, but it MUST NOT override the keyset's class or window: "
    "the note signed by human-2 at T4 is E_KEY_EXPIRED.",
)

declare(
    "key-lifecycle",
    "redeclare-window-control",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _window_control_files(),
    args=("--keys", "@keyset"),
    records=(
        {
            "id": "key-declared-human-2-redeclaration-control",
            "verdict": "valid",
            "errors": [],
        },
        {"id": "key-window-control-note", "verdict": "valid", "errors": []},
    ),
    notes="S1 control: a same-class re-declaration that does not change the "
    "window is valid and leaves the trusted key usable, so the container is "
    "valid.",
)

# -- S2: order-independent revocations and keyset revocations --------------------


def _key_multi_revocation_files(order: str) -> dict[str, bytes]:
    note = _human_act_note("human-2", "key-multi-revocation-note", recordlib.T4)
    early = recordlib.key_revocation(
        "human-2",
        reason="retired",
        effective_at=recordlib.T2,
        recorded_at=recordlib.T3,
        record_id="key-revoked-human-2-early",
    )
    early_digest = recordlib.record_digest(early)
    for index in range(256):
        late = recordlib.key_revocation(
            "human-2",
            reason="retired",
            effective_at=recordlib.T6,
            recorded_at=recordlib.T7,
            record_id="key-revoked-human-2-late-%d" % index,
        )
        early_first = early_digest < recordlib.record_digest(late)
        if early_first == (order == "early-first"):
            return _wrap_internal(
                recordlib.build_container([note, early, late])
            )
    raise SystemExit("no deterministic revocation record id gives the requested order")


def _keyset_revocation_files() -> dict[str, bytes]:
    revocation = recordlib.key_revocation(
        "human-2",
        reason="retired",
        effective_at=recordlib.T2,
        recorded_at=recordlib.T3,
        record_id="key-revoked-human-2-keyset",
        signer_name="human-1",
    )
    note = _human_act_note("human-2", "key-keyset-revocation-note", recordlib.T4)
    files = {
        "keyset/key-declared-human-1.json": _keyset_copy(
            "key-declared-human-1.json"
        ),
        "keyset/key-declared-human-2.json": _keyset_copy(
            "key-declared-human-2.json"
        ),
        "keyset/key-revoked-human-2-keyset.json": canonical(revocation),
    }
    files.update(_wrap_internal(recordlib.build_container([note])))
    return files


declare(
    "key-lifecycle",
    "multi-revocation-order-a",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_REVOKED",),
    build=lambda case_dir: _key_multi_revocation_files("early-first"),
    args=("--keys", "@keyset"),
    records=(
        {
            "id": "key-multi-revocation-note",
            "verdict": "invalid",
            "errors": ["E_KEY_REVOKED"],
        },
    ),
    notes="S2/§9.4: two retired revocations of human-2 with different "
    "effective_at (T2 applies to the note at T4, T6 does not). This case has the "
    "revocation set in one numeric-digest order; the conclusion must be the "
    "same regardless of order.",
)

declare(
    "key-lifecycle",
    "multi-revocation-order-b",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_REVOKED",),
    build=lambda case_dir: _key_multi_revocation_files("late-first"),
    args=("--keys", "@keyset"),
    records=(
        {
            "id": "key-multi-revocation-note",
            "verdict": "invalid",
            "errors": ["E_KEY_REVOKED"],
        },
    ),
    notes="S2/§9.4: the same revocation set as multi-revocation-order-a, with "
    "record bytes chosen so the numeric digests (and therefore the manifest "
    "order) are reversed; the note is E_KEY_REVOKED in both orders because every "
    "effective revocation in the context counts.",
)

declare(
    "key-lifecycle",
    "keyset-revocation",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_REVOKED",),
    build=lambda case_dir: _keyset_revocation_files(),
    args=("--keys", "keyset"),
    records=(
        {
            "id": "key-keyset-revocation-note",
            "verdict": "invalid",
            "errors": ["E_KEY_REVOKED"],
        },
    ),
    notes="S2/§14.1: revocations supplied by the local keyset take part in key "
    "state exactly like container records. human-2 is revoked (retired, "
    "effective T2) in the keyset, so the note signed at T4 is E_KEY_REVOKED.",
)


_COMPROMISE_EARLY = "2026-10-31T00:00:00.000Z"
_COMPROMISE_LATE = "2026-11-02T00:00:00.000Z"


def _compromise_multi_revocation_files(order: str) -> dict[str, bytes]:
    note = record_signed_by(
        "key-compromised",
        "key-compromise-earliest-note",
        recorded_at=recordlib.T4,
        stage="accepted",
    )
    early = recordlib.key_revocation(
        "key-compromised",
        reason="key-compromise",
        effective_at=_COMPROMISE_EARLY,
        recorded_at=recordlib.T8,
        record_id="key-revoked-compromise-earliest",
    )
    early_digest = recordlib.record_digest(early)
    for index in range(256):
        late = recordlib.key_revocation(
            "key-compromised",
            reason="key-compromise",
            effective_at=_COMPROMISE_LATE,
            recorded_at=recordlib.T8,
            record_id="key-revoked-compromise-later-%d" % index,
        )
        early_first = early_digest < recordlib.record_digest(late)
        if early_first == (order == "early-first"):

            def builder(imprint: bytes):
                return [
                    ("signatures/timestamp-1.tsr", _crafted_tsr(imprint), None)
                ]

            files = _build_timestamped_container(
                [note, early, late], builder, level="L2"
            )
            return {**wrap(files), TSA_CERT_NAME: TSA_CERT()}
    raise SystemExit("no deterministic revocation record id gives the requested order")


declare(
    "key-lifecycle",
    "compromise-earliest-revocation-a",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_COMPROMISED",),
    build=lambda case_dir: _compromise_multi_revocation_files("early-first"),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    records=(
        {
            "id": "key-compromise-earliest-note",
            "verdict": "invalid",
            "errors": ["E_KEY_COMPROMISED"],
        },
    ),
    expected_container={
        "level_claimed": "L2",
        "level_verified": "L0",
        "anchor_verified": True,
    },
    notes="S2/§9.4: with two key-compromise revocations the rescue bound uses the "
    "earliest effective_at (2026-10-31). The trusted receipt's genTime "
    "(2026-11-01) is not before it, so the signature is not rescued: "
    "E_KEY_COMPROMISED. The revocation set is in one numeric-digest order.",
)

declare(
    "key-lifecycle",
    "compromise-earliest-revocation-b",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_COMPROMISED",),
    build=lambda case_dir: _compromise_multi_revocation_files("late-first"),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    records=(
        {
            "id": "key-compromise-earliest-note",
            "verdict": "invalid",
            "errors": ["E_KEY_COMPROMISED"],
        },
    ),
    expected_container={
        "level_claimed": "L2",
        "level_verified": "L0",
        "anchor_verified": True,
    },
    notes="S2/§9.4: same compromise revocation set as "
    "compromise-earliest-revocation-a in the reversed numeric-digest order; the "
    "earliest effective_at governs, so the conclusion does not depend on order.",
)

# -- S9: grants issued for future effect ---------------------------------------


def _preissued_grant() -> dict[str, Any]:
    return root_grant(
        record_id="grant-preissued-root",
        kinds=("example.note",),
        actions=("propose", "accept"),
        valid_from=recordlib.T1,
        valid_until=recordlib.T9,
        recorded_at=recordlib.T0,
    )


def _preissued_grant_covered_files() -> dict[str, bytes]:
    grant = _preissued_grant()
    note = agent_action(
        grant,
        record_id="grant-preissued-covered-note",
        recorded_at=recordlib.T2,
        stage="accepted",
    )
    return _wrap_internal(recordlib.build_container([grant, note]))


def _preissued_grant_before_valid_from_files() -> dict[str, bytes]:
    grant = _preissued_grant()
    note = agent_action(
        grant,
        record_id="grant-preissued-early-note",
        recorded_at=recordlib.T0,
        stage="accepted",
    )
    return _wrap_internal(recordlib.build_container([grant, note]))


declare(
    "grant",
    "root-valid-from-after-recorded",
    "record",
    "record.json",
    "valid",
    build=lambda case_dir: {
        "record.json": canonical(_preissued_grant())
    },
    args=GRANT_ARGS,
    limitations=("L_OFFLINE_CONTEXT",),
    notes="S9/§5.5.2: a grant may be issued for future effect. The grant record's "
    "own validity window is not compared with its own recorded_at, so this "
    "pre-issued root grant (recorded_at T0, valid_from T1) is valid.",
)

declare(
    "grant",
    "pre-issued-grant-covers-record",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _preissued_grant_covered_files(),
    args=GRANT_ARGS,
    records=(
        {"id": "grant-preissued-root", "verdict": "valid", "errors": []},
        {"id": "grant-preissued-covered-note", "verdict": "valid", "errors": []},
    ),
    notes="S9/§5.4: the grant covers other records at each covered record's own "
    "recorded_at; the agent note at T2 is inside the grant's T1..T9 window.",
)

declare(
    "grant",
    "record-before-grant-valid-from",
    "container",
    "container",
    "unverifiable",
    errors=("E_GRANT_EXPIRED",),
    build=lambda case_dir: _preissued_grant_before_valid_from_files(),
    args=GRANT_ARGS,
    records=(
        {
            "id": "grant-preissued-early-note",
            "verdict": "unverifiable",
            "errors": ["E_GRANT_EXPIRED"],
        },
    ),
    notes="S9/§5.4: a record covered by the pre-issued grant is judged at its own "
    "recorded_at; before valid_from the grant is not yet valid, so the note is "
    "unverifiable E_GRANT_EXPIRED.",
)

# -- S10: invalid revocations do not revoke; chain depth boundary ----------------


def _invalid_grant_revocation_ineffective_files() -> dict[str, bytes]:
    grant = root_grant(
        record_id="grant-invalid-revocation-target",
        kinds=("example.note",),
        actions=("propose", "accept"),
        valid_from=recordlib.T0,
        valid_until=recordlib.T9,
    )
    revocation = grant_revocation(
        grant,
        record_id="grant-invalid-revocation-record",
        signer="org-1",
        effective_at=recordlib.T2,
    )
    note = agent_action(
        grant,
        record_id="grant-invalid-revocation-note",
        recorded_at=recordlib.T4,
        stage="accepted",
    )
    return _wrap_internal(recordlib.build_container([grant, revocation, note]))


def _grant_chain_records(
    links: int,
) -> tuple[list[dict[str, Any]], dict[str, Any], str]:
    root = root_grant(
        record_id="grant-depth-root",
        kinds=("weave.grant", "example.note"),
        actions=("grant", "propose", "accept"),
        valid_from=recordlib.T0,
        valid_until=recordlib.T9,
        transferable=True,
    )
    records = [root]
    parent = root
    grantee = "agent-2"
    final_grantee = grantee
    for index in range(links):
        final_grantee = grantee
        sub_granter = "agent-1" if index % 2 == 0 else "agent-2"
        child = delegated_grant(
            parent,
            record_id="grant-depth-%d" % (index + 1),
            sub_granter=sub_granter,
            grantee=grantee,
            kinds=("weave.grant", "example.note"),
            actions=("grant", "propose", "accept"),
            valid_from=recordlib.T0,
            valid_until=recordlib.T9,
            transferable=True,
        )
        records.append(child)
        parent = child
        grantee = "agent-1" if index % 2 == 0 else "agent-2"
    return records, parent, final_grantee


def _grant_chain_files(links: int, *, note_id: str) -> dict[str, bytes]:
    records, deepest, final_grantee = _grant_chain_records(links)
    note = agent_action(
        deepest,
        record_id=note_id,
        key_name=final_grantee,
        recorded_at=recordlib.T4,
        stage="accepted",
    )
    return _wrap_internal(recordlib.build_container(records + [note]))


declare(
    "grant",
    "invalid-revocation-ineffective",
    "container",
    "container",
    "invalid",
    errors=("E_GRANT_REVOKE_SIGNER",),
    build=lambda case_dir: _invalid_grant_revocation_ineffective_files(),
    args=GRANT_ARGS,
    records=(
        {
            "id": "grant-invalid-revocation-target",
            "verdict": "valid",
            "errors": [],
        },
        {
            "id": "grant-invalid-revocation-record",
            "verdict": "invalid",
            "errors": ["E_GRANT_REVOKE_SIGNER"],
        },
        {
            "id": "grant-invalid-revocation-note",
            "verdict": "valid",
            "errors": [],
        },
    ),
    notes="S10(a)/§5.5.4: a grant revocation signed by an unauthorised key is "
    "invalid and does not revoke the target grant, so the agent note recorded "
    "after its effective_at stays valid; the container is invalid because of the "
    "bad revocation record itself.",
)

declare(
    "grant",
    "chain-depth-8-valid",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _grant_chain_files(8, note_id="grant-depth-8-note"),
    args=GRANT_ARGS,
    notes="S10/§5.5.2 step 7: the depth bound is an inclusive endpoint. Eight "
    "parent links (nine grants) from the deepest grant to the root are supported, "
    "so the chain and the record citing its deepest grant are valid.",
)

declare(
    "grant",
    "chain-depth-9-links",
    "container",
    "container",
    "unverifiable",
    errors=("E_GRANT_UNRESOLVED",),
    build=lambda case_dir: _grant_chain_files(9, note_id="grant-depth-9-note"),
    args=GRANT_ARGS,
    records=(
        {
            "id": "grant-depth-9",
            "verdict": "valid",
            "errors": [],
        },
        {
            "id": "grant-depth-9-note",
            "verdict": "unverifiable",
            "errors": ["E_GRANT_UNRESOLVED"],
        },
    ),
    notes="S10/T8/§5.5.2 step 7: the bound counts parent links from the cited "
    "grant to the root. The depth-9 grant record itself cites the depth-8 grant "
    "(eight links) and is valid; the note citing the depth-9 grant has nine "
    "links, so it is unverifiable E_GRANT_UNRESOLVED and the container is "
    "unverifiable.",
)

# -- S11/S12: TSA accuracy bound and limitation identifiers ---------------------






declare(
    "integrity-levels",
    "l2-without-trust-limitations",
    "container",
    "container",
    "unverifiable",
    errors=("E_TS_UNTRUSTED",),
    build=lambda case_dir: _crafted_l2_files(case_dir, trust_name=None),
    args=LEVEL_ARGS,
    expected_container={"level_claimed": "L2", "anchor_verified": False},
    limitations=(
        "L_CHAIN_CLAIM_UNVERIFIED",
        "L_OFFLINE_CONTEXT",
        "L_TSA_TRUST_UNVERIFIED",
    ),
    notes="S12/§14.9: the report lists limitation identifiers only. Timestamps "
    "are present but no matching anchor was supplied, so the container is "
    "unverifiable (E_TS_UNTRUSTED) and the report carries L_TSA_TRUST_UNVERIFIED "
    "plus the always-present L_OFFLINE_CONTEXT.",
)


def _context_trusted_tofu_files() -> dict[str, bytes]:
    private, public, key_id = derived_key("context-trusted-human")
    body = {
        "algorithm": "ed25519",
        "key": key_id,
        "key_type": "human",
        "public_key": keyutil.b64url_encode(public),
    }
    declaration = recordlib.build_record(
        kind="weave.key.declared",
        id="key-declared-context-trusted",
        actor={"type": "human", "key": key_id},
        body=body,
        stage="accepted",
        recorded_at=recordlib.T0,
        origin_instance=key_id,
    )
    signatures = [
        _derived_signature(private, key_id, declaration),
        recordlib.sig_entry(declaration, "human-1"),
    ]
    signatures.sort(key=lambda entry: entry["key"])
    declaration["sigs"] = signatures
    consent_body = {
        "purpose": "vector test consent",
        "scope": ["test-scope"],
        "valid_from": recordlib.T0,
        "valid_until": None,
        "data_subject": None,
        "terms": None,
    }
    consent = recordlib.build_record(
        kind="weave.consent.granted",
        id="consent-context-trusted",
        actor={"type": "human", "key": key_id},
        body=consent_body,
        stage="accepted",
        recorded_at=recordlib.T0,
        origin_instance=key_id,
    )
    consent["sigs"] = [_derived_signature(private, key_id, consent)]
    return _wrap_internal(recordlib.build_container([declaration, consent]))


declare(
    "key-lifecycle",
    "context-trusted-tofu-limitations",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _context_trusted_tofu_files(),
    args=("--keys", "@keyset"),
    notices=("N_KEY_TOFU",),
    limitations=("L_KEY_TRUST_TOFU", "L_OFFLINE_CONTEXT"),
    records=(
        {"id": "key-declared-context-trusted", "verdict": "valid", "errors": []},
        {"id": "consent-context-trusted", "verdict": "valid", "errors": []},
    ),
    notes="S12/§14.9: a fresh human key is declared in the container and trusted "
    "through the keyset root's cosignature. The signature material came from a "
    "context declaration, so the report carries N_KEY_TOFU and the limitation "
    "identifiers L_KEY_TRUST_TOFU and L_OFFLINE_CONTEXT.",
)

# -- S8(11): check-order precedence (crypto before lifecycle, file before renewal) --


def _compromise_sig_invalid_precedence_files() -> dict[str, bytes]:
    revocation = recordlib.key_revocation(
        "key-compromised",
        reason="key-compromise",
        effective_at=recordlib.T2,
        recorded_at=recordlib.T3,
        record_id="key-revoked-compromise-precedence",
    )
    note = record_signed_by(
        "key-compromised",
        "key-compromise-precedence-note",
        recorded_at=recordlib.T4,
        stage="accepted",
    )
    entries = [dict(entry) for entry in note["sigs"]]
    raw = keyutil.b64url_decode(entries[0]["value"], expected_len=64)
    entries[0]["value"] = keyutil.b64url_encode(bytes([raw[0] ^ 0x01]) + raw[1:])
    note["sigs"] = entries
    return _wrap_internal(recordlib.build_container([revocation, note]))


declare(
    "key-lifecycle",
    "compromise-sig-invalid-precedence",
    "container",
    "container",
    "invalid",
    errors=("E_SIG_INVALID",),
    build=lambda case_dir: _compromise_sig_invalid_precedence_files(),
    args=("--keys", "@keyset"),
    records=(
        {
            "id": "key-compromise-precedence-note",
            "verdict": "invalid",
            "errors": ["E_SIG_INVALID"],
        },
    ),
    notes="S8(11)/§14.5: the Ed25519 cryptographic steps run before the "
    "lifecycle checks. This record is signed by a key-compromise-revoked key "
    "AND its signature value is tampered, so the first failing check is the "
    "cryptographic one: E_SIG_INVALID, not E_KEY_COMPROMISED.",
)


def _l2_ts_file_before_renewal_files() -> dict[str, bytes]:
    def builder(imprint: bytes):
        first = _crafted_tsr(imprint)
        second = _crafted_tsr(_sha256_bytes(first + imprint))
        return [
            ("signatures/timestamp-1.tsr", first, None),
            (
                "signatures/timestamp-2.tsr",
                second,
                "signatures/timestamp-1.tsr",
            ),
        ]

    files = _build_timestamped_container(SIMPLE_RECORDS(), builder, level="L2")

    def mutator(sigfile: dict[str, Any]) -> dict[str, Any]:
        timestamps = [dict(entry) for entry in sigfile["timestamps"]]
        timestamps[0]["digest"] = "sha256:" + "99" * 32
        timestamps[1]["renews"] = "signatures/timestamp-3.tsr"
        return {**sigfile, "timestamps": timestamps}

    files = mutate_sigfile(files, mutator)
    return {**wrap(files), TSA_CERT_NAME: TSA_CERT()}


declare(
    "integrity-levels",
    "l2-ts-file-before-renewal",
    "container",
    "container",
    "invalid",
    errors=("E_TS_FILE",),
    build=lambda case_dir: _l2_ts_file_before_renewal_files(),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container={
        "level_claimed": "L2",
        "level_verified": "L0",
        "anchor_verified": False,
    },
    notes="S8(11)/§12.2: a listed receipt whose bytes do not match its listed "
    "digest (E_TS_FILE) is reported before the broken renewal chain "
    "(E_TS_RENEWAL): the listed checks run in order and report the first "
    "failing check. The receipt file itself is intact; only its listed digest "
    "is wrong.",
)


# ---------------------------------------------------------------------------
# S1-FIX1 T6: zip structure rules (decision 2026-11-11 #5 T6; spec §11.9)
# ---------------------------------------------------------------------------

_ZIP_LOCAL_SIG = 0x04034B50
_ZIP_CENTRAL_SIG = 0x02014B50
_ZIP_EOCD_SIG = 0x06054B50
_ZIP_DESCRIPTOR_SIG = 0x08074B50
_ZIP_UTF8_FLAG = 0x0800


def _zip_raw(
    entries: Sequence[tuple[str, bytes, int, int]],
    *,
    data_descriptor: bool = False,
    gaps: dict[int, int] | None = None,
    gap_before_central: int = 0,
    local_names: dict[int, bytes] | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Deterministic STORED zip writer over raw entries.

    ``entries`` is a sequence of ``(name, data, create_system, external_attr)``.
    Returns ``(archive_bytes, meta)``; *meta* carries the local-header and EOCD
    offsets so individual structural fields can be patched deterministically.
    ``gaps`` maps an entry index to zero bytes inserted before its local header;
    ``local_names`` overrides the local-header filename bytes only (the central
    directory keeps the real name).
    """
    gaps = gaps or {}
    local_names = local_names or {}
    output = bytearray()
    central = bytearray()
    local_meta: list[dict[str, Any]] = []
    for index, (name, data, create_system, external_attr) in enumerate(entries):
        output += b"\x00" * gaps.get(index, 0)
        name_bytes = name.encode("utf-8")
        header_name = local_names.get(index, name_bytes)
        local_offset = len(output)
        crc = zlib.crc32(data) & 0xFFFFFFFF
        if data_descriptor:
            flags = _ZIP_UTF8_FLAG | 0x0008
            local_crc = local_comp = local_uncomp = 0
        else:
            flags = _ZIP_UTF8_FLAG
            local_crc, local_comp, local_uncomp = crc, len(data), len(data)
        output += struct.pack(
            "<IHHHHHIIIHH",
            _ZIP_LOCAL_SIG,
            20,
            flags,
            0,  # compression method: stored
            0,
            0,
            local_crc,
            local_comp,
            local_uncomp,
            len(header_name),
            0,
        )
        output += header_name
        output += data
        if data_descriptor:
            output += struct.pack(
                "<IIII", _ZIP_DESCRIPTOR_SIG, crc, len(data), len(data)
            )
        central += struct.pack(
            "<IHHHHHHIIIHHHHHII",
            _ZIP_CENTRAL_SIG,
            (create_system << 8) | 20,
            20,
            flags,
            0,
            0,
            0,
            crc,
            len(data),
            len(data),
            len(name_bytes),
            0,
            0,
            0,
            0,
            external_attr,
            local_offset,
        )
        central += name_bytes
        local_meta.append(
            {
                "name": name,
                "offset": local_offset,
                "name_offset": local_offset + 30,
                "data_offset": local_offset + 30 + len(header_name),
            }
        )
    central_offset = len(output) + gap_before_central
    output += b"\x00" * gap_before_central
    output += central
    eocd_offset = len(output)
    output += struct.pack(
        "<IHHHHIIH",
        _ZIP_EOCD_SIG,
        0,
        0,
        len(entries),
        len(entries),
        len(central),
        central_offset,
        0,
    )
    meta = {
        "locals": local_meta,
        "central_offset": central_offset,
        "eocd_offset": eocd_offset,
        "entry_count": len(entries),
    }
    return bytes(output), meta


def _zip_patch(data: bytes, offset: int, fmt: str, *values: Any) -> bytes:
    result = bytearray(data)
    struct.pack_into(fmt, result, offset, *values)
    return bytes(result)


_STANDARD_ATTR = 0o100644 << 16
_SYMLINK_ATTR = 0o120777 << 16


def _zip_standard_entries(
    extra: Sequence[tuple[str, bytes, int, int]] = (),
) -> list[tuple[str, bytes, int, int]]:
    """Sorted standard container entries (raw zip entries) plus *extra*."""
    internal = recordlib.build_container(SIMPLE_RECORDS())
    entries = [(name, internal[name], 3, _STANDARD_ATTR) for name in sorted(internal)]
    return entries + list(extra)


def _zip_standard(
    **kwargs: Any,
) -> tuple[bytes, dict[str, Any]]:
    extra = kwargs.pop("extra", ())
    return _zip_raw(_zip_standard_entries(extra), **kwargs)


def _zip_local_field(
    archive: bytes, meta: dict[str, Any], field_name: str
) -> tuple[int, str]:
    positions = {
        "method": (8, "<H"),
        "crc": (14, "<I"),
        "compressed": (18, "<I"),
        "uncompressed": (22, "<I"),
    }
    relative, fmt = positions[field_name]
    return meta["locals"][0]["offset"] + relative, fmt


def _zip_local_mismatch(field_name: str, *, value: Any) -> dict[str, bytes]:
    archive, meta = _zip_standard()
    offset, fmt = _zip_local_field(archive, meta, field_name)
    if value is None:
        value = struct.unpack_from(fmt, archive, offset)[0] + 1
    return {"container.zip": _zip_patch(archive, offset, fmt, value)}


def _zip_local_name_mismatch() -> dict[str, bytes]:
    archive, _meta = _zip_standard(local_names={0: b"manifest.jsoN"})
    return {"container.zip": archive}


def _zip_gap_between_entries() -> dict[str, bytes]:
    archive, _meta = _zip_standard(gaps={1: 8})
    return {"container.zip": archive}


def _zip_gap_before_central() -> dict[str, bytes]:
    archive, _meta = _zip_standard(gap_before_central=8)
    return {"container.zip": archive}


def _zip_eocd_count(delta: int) -> dict[str, bytes]:
    archive, meta = _zip_standard()
    count = meta["entry_count"] + delta
    patched = _zip_patch(archive, meta["eocd_offset"] + 8, "<H", count)
    return {"container.zip": _zip_patch(patched, meta["eocd_offset"] + 10, "<H", count)}


def _zip64_eocd(archive: bytes, meta: dict[str, Any]) -> tuple[bytes, int]:
    """Patch the standard archive into ZIP64 form; return (zip64_bytes, eocd_offset)."""
    eocd_offset = meta["eocd_offset"]
    return _patch_zip64(archive), eocd_offset


def _zip64_eocd_count_mismatch() -> dict[str, bytes]:
    archive, meta = _zip_standard()
    patched, eocd_offset = _zip64_eocd(archive, meta)
    count = meta["entry_count"] + 1
    # ZIP64 EOCD record: sig(4) size(8) version(2+2) disk(4+4) counts(8+8)...
    patched = _zip_patch(patched, eocd_offset + 24, "<Q", count)
    return {"container.zip": _zip_patch(patched, eocd_offset + 32, "<Q", count)}


def _zip64_locator_offset_corrupt() -> dict[str, bytes]:
    archive, meta = _zip_standard()
    patched, eocd_offset = _zip64_eocd(archive, meta)
    # locator follows the 56-byte ZIP64 EOCD record: sig(4) disk(4) offset(8)...
    locator = eocd_offset + 56
    return {
        "container.zip": _zip_patch(patched, locator + 8, "<Q", eocd_offset + 1)
    }


def _zip_entry_data_overlap() -> dict[str, bytes]:
    """Entry 0's declared data range overlaps the next entry's local header."""
    archive, meta = _zip_standard()
    first = meta["locals"][0]
    actual_compressed = struct.unpack_from("<I", archive, first["offset"] + 18)[0]
    local_offset = first["offset"] + 18
    central_offset = meta["central_offset"] + 20
    patched = _zip_patch(archive, local_offset, "<I", actual_compressed + 8)
    return {
        "container.zip": _zip_patch(
            patched, central_offset, "<I", actual_compressed + 8
        )
    }


def _zip_readable_extra(name: str, data: bytes = b"x", attr: int = _STANDARD_ATTR):
    return _zip_standard(extra=((name, data, 3, attr),))[0]


def _zip_readable_dotdot() -> dict[str, bytes]:
    return {"container.zip": _zip_readable_extra("readable/../escape")}


def _zip_readable_absolute() -> dict[str, bytes]:
    return {"container.zip": _zip_readable_extra("/readable/x")}


def _zip_readable_symlink() -> dict[str, bytes]:
    return {"container.zip": _zip_readable_extra("readable/link", attr=_SYMLINK_ATTR)}


def _zip_readable_duplicate() -> dict[str, bytes]:
    archive, _meta = _zip_standard(
        extra=(
            ("readable/x", b"a", 3, _STANDARD_ATTR),
            ("readable/x", b"b", 3, _STANDARD_ATTR),
        )
    )
    return {"container.zip": archive}


def _zip_data_descriptor_valid() -> dict[str, bytes]:
    archive, _meta = _zip_standard(data_descriptor=True)
    return {"container.zip": archive}


declare(
    "container",
    "zip-local-central-uncompressed-size-mismatch",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ZIP",),
    build=lambda case_dir: _zip_local_mismatch("uncompressed", value=None),
    records=[],
    notes="T6/§11.9 rule 1: the local file header and the central directory "
    "must agree on the uncompressed size. The local header claims one byte "
    "more than the central directory, so the archive is E_CONTAINER_ZIP.",
)

declare(
    "container",
    "zip-local-central-crc-mismatch",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ZIP",),
    build=lambda case_dir: _zip_local_mismatch("crc", value=None),
    records=[],
    notes="T6/§11.9 rule 1: the local header CRC-32 must equal the central "
    "directory CRC-32; a mismatch is E_CONTAINER_ZIP.",
)

declare(
    "container",
    "zip-local-central-method-mismatch",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ZIP",),
    build=lambda case_dir: _zip_local_mismatch("method", value=8),
    records=[],
    notes="T6/§11.9 rule 1: the local header compression method (deflate) "
    "contradicts the central directory (stored); the archive is "
    "E_CONTAINER_ZIP before any decompression.",
)

declare(
    "container",
    "zip-local-central-name-mismatch",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ZIP",),
    build=lambda case_dir: _zip_local_name_mismatch(),
    records=[],
    notes="T6/§11.9 rule 1: the raw filename bytes must agree between the "
    "local header and the central directory; a one-byte name difference is "
    "E_CONTAINER_ZIP.",
)

declare(
    "container",
    "zip-entry-data-overlap",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ZIP",),
    build=lambda case_dir: _zip_entry_data_overlap(),
    records=[],
    notes="T6/§11.9 rule 2: every byte must have exactly one home. The first "
    "entry's declared compressed size is extended by 8 bytes in both the local "
    "header and the central directory, so its data range overlaps the next "
    "entry's local header. The field pair agrees (rule 1) but the layout "
    "overlaps, so the archive is E_CONTAINER_ZIP.",
)

declare(
    "container",
    "zip-gap-between-entries",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ZIP",),
    build=lambda case_dir: _zip_gap_between_entries(),
    records=[],
    notes="T6/§11.9 rule 2: every byte must have a home. Eight zero bytes "
    "between the first entry's data and the next local header are a gap, so "
    "the archive is E_CONTAINER_ZIP (all central-directory offsets are "
    "correct; only the byte layout is wrong).",
)

declare(
    "container",
    "zip-gap-before-central-directory",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ZIP",),
    build=lambda case_dir: _zip_gap_before_central(),
    records=[],
    notes="T6/§11.9 rule 2: the central directory must begin immediately "
    "after the last entry. Eight zero bytes before it are a gap, so the "
    "archive is E_CONTAINER_ZIP.",
)

declare(
    "container",
    "zip-eocd-count-plus-three",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ZIP",),
    build=lambda case_dir: _zip_eocd_count(3),
    records=[],
    notes="T6/§11.9 rule 3: the end-of-central-directory entry count must "
    "equal the actual parsed entry count; +3 is E_CONTAINER_ZIP.",
)

declare(
    "container",
    "zip-eocd-count-minus-one",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ZIP",),
    build=lambda case_dir: _zip_eocd_count(-1),
    records=[],
    notes="T6/§11.9 rule 3: an EOCD count one lower than the actual entry "
    "count would make a counting parser miss an entry; it is "
    "E_CONTAINER_ZIP.",
)

declare(
    "container",
    "zip64-eocd-count-mismatch",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ZIP",),
    build=lambda case_dir: _zip64_eocd_count_mismatch(),
    records=[],
    notes="T6/§11.9 rule 3: for a ZIP64 archive the ZIP64 EOCD entry count "
    "must equal the actual parsed count; +1 is E_CONTAINER_ZIP.",
)

declare(
    "container",
    "zip64-locator-corrupt-offset",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ZIP",),
    build=lambda case_dir: _zip64_locator_offset_corrupt(),
    records=[],
    notes="T6/§11.9 rule 3: the ZIP64 EOCD locator's offset must point at "
    "the ZIP64 EOCD record; a corrupted offset is E_CONTAINER_ZIP. This pins "
    "the version-independent (3.12/3.14) parsing required by T6.",
)

declare(
    "container",
    "readable-dotdot-entry",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ENTRY",),
    build=lambda case_dir: _zip_readable_dotdot(),
    records=[],
    notes="T6/§11.9 rule 4: a readable/ entry still goes through the path "
    "safety checks; a `..` segment is E_CONTAINER_ENTRY even though "
    "readable/ is never decompressed.",
)

declare(
    "container",
    "readable-absolute-path-entry",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ENTRY",),
    build=lambda case_dir: _zip_readable_absolute(),
    records=[],
    notes="T6/§11.9 rule 4: an absolute path under readable/ is "
    "E_CONTAINER_ENTRY (path safety applies to every entry).",
)

declare(
    "container",
    "readable-symlink-entry",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ENTRY",),
    build=lambda case_dir: _zip_readable_symlink(),
    records=[],
    notes="T6/§11.9 rule 4: a readable/ entry with the Unix symlink file type "
    "is E_CONTAINER_ENTRY; skipping decompression and CRC checking does not "
    "skip the entry-type check.",
)

declare(
    "container",
    "readable-duplicate-name",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ENTRY",),
    build=lambda case_dir: _zip_readable_duplicate(),
    records=[],
    notes="T6/§11.9 rule 4: duplicate entry names are E_CONTAINER_ENTRY even "
    "under readable/.",
)

declare(
    "container",
    "zip-data-descriptor-valid",
    "container",
    "container.zip",
    "valid",
    build=lambda case_dir: _zip_data_descriptor_valid(),
    args=("--keys", "@keyset"),
    expected_container={
        "level_claimed": "L0",
        "level_verified": "L0",
        "record_count": 1,
    },
    limitations=("L_OFFLINE_CONTEXT",),
    notes="T6/§11.9 rule 1 positive: a streaming archive whose entries set "
    "general-purpose flag bit 3 (data descriptor) and carry zero local "
    "sizes. The descriptor values equal the central directory, so the archive "
    "is accepted.",
)

# ---------------------------------------------------------------------------
# S1-FIX1 T13: rotated key material is checked before the signature equation
# ---------------------------------------------------------------------------


def _rotation_malformed_old_public_key() -> dict[str, bytes]:
    record = key_rotation(record_id="key-rotated-old-public-key-malformed")
    body = dict(record["body"])
    body["old_public_key"] = keyutil.b64url_encode(b"short")
    mutated = {name: value for name, value in record.items() if name != "sigs"}
    mutated["body"] = body
    return {"record.json": canonical(recordlib.signed(mutated, ["key-old", "key-new"]))}


declare(
    "key-lifecycle",
    "rotation-old-public-key-malformed",
    "record",
    "record.json",
    "invalid",
    errors=("E_KEY_ROTATION_KEYS",),
    build=lambda case_dir: _rotation_malformed_old_public_key(),
    args=("--keys", "@keyset"),
    notes="T13/§9.2: the declared old_public_key is not a strict unpadded "
    "base64url of exactly 32 bytes. Structural key-material validation runs "
    "before the signature equation, so the record is invalid "
    "E_KEY_ROTATION_KEYS (not E_SIG_NONCANONICAL_A).",
)

# ---------------------------------------------------------------------------
# S1-FIX1 T2: retired and compromise revocations are independent
# (decision 2026-11-11 #5 T2; spec §9.4)
# ---------------------------------------------------------------------------

# The crafted receipt genTime is 2026-11-01T00:00:00.000Z (fixed test TSA).
# A compromise effective time strictly after it is rescuable by a trusted
# receipt; a retired effective time at or before the note's recorded_at bites.
_MIXED_COMPROMISE_EARLY = "2026-11-01T00:00:01.000Z"
_MIXED_COMPROMISE_LATE = recordlib.T8
_MIXED_RETIRED_EARLY = recordlib.T2
_MIXED_RETIRED_LATE = recordlib.T9


def _mixed_revocation_files(scenario: str, *, trusted: bool) -> dict[str, bytes]:
    """L2 container with a retired and a compromise revocation of one key.

    *scenario* selects the effective-time relation; the record is always signed
    by the compromised key at T4 and the receipt is the fixed test-TSA token.
    """
    retired_effective: str
    compromise_effective: str
    if scenario == "retired-then-compromise":
        retired_effective = _MIXED_RETIRED_EARLY
        compromise_effective = _MIXED_COMPROMISE_LATE
    elif scenario == "compromise-then-retired":
        retired_effective = _MIXED_RETIRED_LATE
        compromise_effective = _MIXED_COMPROMISE_EARLY
    elif scenario == "rescue-but-retired":
        retired_effective = _MIXED_RETIRED_EARLY
        compromise_effective = _MIXED_COMPROMISE_EARLY
    else:  # pragma: no cover - defensive
        raise SystemExit("unknown mixed-revocation scenario %r" % (scenario,))
    records = [
        recordlib.key_revocation(
            "key-compromised",
            reason="retired",
            effective_at=retired_effective,
            recorded_at=retired_effective,
            record_id="mixed-revocation-retired",
        ),
        recordlib.key_revocation(
            "key-compromised",
            reason="key-compromise",
            effective_at=compromise_effective,
            recorded_at=compromise_effective,
            record_id="mixed-revocation-compromise",
        ),
        record_signed_by(
            "key-compromised",
            "mixed-revocation-note",
            recorded_at=recordlib.T4,
            stage="accepted",
        ),
    ]

    def builder(imprint: bytes) -> list[tuple[str, bytes, str | None]]:
        return [("signatures/timestamp-1.tsr", _crafted_tsr(imprint), None)]

    files = _build_timestamped_container(records, builder, level="L2")
    result = wrap(files)
    if trusted:
        result[TSA_CERT_NAME] = TSA_CERT()
    return result


_MIXED_CASES: tuple[tuple[str, bool, str, tuple[str, ...], bool], ...] = (
    # (scenario, trusted, container verdict, aggregated errors, anchor_verified)
    ("retired-then-compromise", True, "invalid", ("E_KEY_REVOKED",), True),
    (
        "retired-then-compromise",
        False,
        "invalid",
        ("E_KEY_REVOKED", "E_TS_UNTRUSTED"),
        False,
    ),
    ("compromise-then-retired", True, "valid", (), True),
    ("compromise-then-retired", False, "unverifiable", ("E_TS_UNTRUSTED",), False),
    ("rescue-but-retired", True, "invalid", ("E_KEY_REVOKED",), True),
    (
        "rescue-but-retired",
        False,
        "invalid",
        ("E_KEY_REVOKED", "E_TS_UNTRUSTED"),
        False,
    ),
)

for _scenario, _trusted, _verdict, _errors, _anchor in _MIXED_CASES:
    _name = "mixed-revocation-%s%s" % (
        _scenario,
        "" if _trusted else "-no-anchor",
    )
    if _verdict == "invalid":
        _note_verdict = "invalid"
        _note_errors = ("E_KEY_REVOKED",) if _scenario != "compromise-then-retired" else ()
    elif _verdict == "unverifiable":
        _note_verdict = "unverifiable"
        _note_errors = ("E_TS_UNTRUSTED",)
    else:
        _note_verdict = "valid"
        _note_errors = ()
    if _scenario == "retired-then-compromise":
        _notes = (
            "T2/§9.4: two revocations of the same key are evaluated independently. "
            "The retired revocation (effective T2) bites the T4 signature and can "
            "never be timestamp-rescued; the compromise revocation does not "
            "override it. The retired family produces invalid E_KEY_REVOKED; "
            "without an anchor the container also reports the untrusted-receipt "
            "condition E_TS_UNTRUSTED."
        )
    elif _scenario == "compromise-then-retired":
        _notes = (
            "T2/§9.4: the retired revocation (effective T9) does not bite the T4 "
            "signature, so only the compromise family applies; the trusted receipt "
            "predates the compromise effective time and rescues the signature. "
            "Without an anchor the outcome is unverifiable E_TS_UNTRUSTED."
        )
    else:
        _notes = (
            "T2/§9.4: the compromise family alone would rescue the signature with "
            "the trusted receipt, but the retired family also bites the T4 "
            "signature; the stricter invalid E_KEY_REVOKED wins in both variants."
        )
    declare(
        "key-lifecycle",
        _name,
        "container",
        "container",
        _verdict,
        errors=_errors,
        build=lambda case_dir, s=_scenario, t=_trusted: _mixed_revocation_files(
            s, trusted=t
        ),
        args=(
            ("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME)
            if _trusted
            else ("--keys", "@keyset")
        ),
        expected_container={
            "level_claimed": "L2",
            "level_verified": "L0",
            "anchor_verified": _anchor,
            "record_count": 3,
        },
        records=(
            {"id": "mixed-revocation-retired", "verdict": "valid", "errors": []},
            {"id": "mixed-revocation-compromise", "verdict": "valid", "errors": []},
            {
                "id": "mixed-revocation-note",
                "verdict": _note_verdict,
                "errors": list(_note_errors),
            },
        ),
        notes=_notes,
    )


# ---------------------------------------------------------------------------
# S1-FIX1 T3: TSA accuracy range vs unusable accuracy (decision 2026-11-11 #5)
# ---------------------------------------------------------------------------


def _accuracy_l2_files(
    case_dir: Path,
    accuracy: tuple[int | None, int | None, int | None] | None,
    *,
    tamper_signature: bool = False,
) -> dict[str, bytes]:
    """L2 container whose single crafted receipt carries *accuracy*."""
    return _crafted_l2_files(
        case_dir,
        tsr_factory=lambda imprint: _crafted_tsr(
            imprint,
            accuracy=accuracy,
            tamper_signature=tamper_signature,
        ),
    )


_ACCURACY_RECORD = {"id": "key-declared-human-1", "verdict": "valid", "errors": []}


declare(
    "integrity-levels",
    "l2-accuracy-millis-out-of-range",
    "container",
    "container",
    "invalid",
    errors=("E_TS_SCHEMA",),
    build=lambda case_dir: _accuracy_l2_files(case_dir, (None, 1000, None)),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container={
        "level_claimed": "L2",
        "level_verified": "L0",
        "anchor_verified": False,
    },
    records=(_ACCURACY_RECORD,),
    notes="T3(1)/§12.2 check 13: a present accuracy.milliseconds outside 1-999 "
    "is a malformed token component, not an unusable-but-valid receipt: "
    "E_TS_SCHEMA, container invalid.",
)

declare(
    "integrity-levels",
    "l2-accuracy-micros-zero-explicit",
    "container",
    "container",
    "invalid",
    errors=("E_TS_SCHEMA",),
    build=lambda case_dir: _accuracy_l2_files(case_dir, (None, None, 0)),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container={
        "level_claimed": "L2",
        "level_verified": "L0",
        "anchor_verified": False,
    },
    records=(_ACCURACY_RECORD,),
    notes="T3(1)/§12.2 check 13: an explicitly written accuracy.microseconds = 0 "
    "is a present component outside 1-999 (an absent component would count as "
    "0, but a written 0 is malformed): E_TS_SCHEMA, container invalid.",
)

declare(
    "integrity-levels",
    "l2-accuracy-over-limit",
    "container",
    "container",
    "unverifiable",
    errors=("E_TS_UNTRUSTED",),
    build=lambda case_dir: _accuracy_l2_files(case_dir, (86_401, None, None)),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container={
        "level_claimed": "L2",
        "level_verified": "L0",
        "anchor_verified": False,
        "timestamps": [{"state": "present-unverified"}],
    },
    records=(_ACCURACY_RECORD,),
    limitations=(
        "L_CHAIN_CLAIM_UNVERIFIED",
        "L_OFFLINE_CONTEXT",
        "L_TSA_TRUST_UNVERIFIED",
    ),
    notes="T3(2)/§12.2 check 13: an accuracy above MAX_TS_ACCURACY is not a "
    "format error. The receipt cannot support the L2 claim, so the container is "
    "unverifiable E_TS_UNTRUSTED (never invalid); the record itself is still "
    "processed and valid. (Revision 3 reported this input as invalid "
    "E_TS_SCHEMA; S1-FIX1 changes the conclusion.)",
)

declare(
    "integrity-levels",
    "l2-accuracy-overflow",
    "container",
    "container",
    "unverifiable",
    errors=("E_TS_UNTRUSTED",),
    build=lambda case_dir: _accuracy_l2_files(case_dir, (10**13, None, None)),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container={
        "level_claimed": "L2",
        "level_verified": "L0",
        "anchor_verified": False,
        "timestamps": [{"state": "present-unverified"}],
    },
    records=(_ACCURACY_RECORD,),
    limitations=(
        "L_CHAIN_CLAIM_UNVERIFIED",
        "L_OFFLINE_CONTEXT",
        "L_TSA_TRUST_UNVERIFIED",
    ),
    notes="T3(2)/§12.2 check 13: converting accuracy.seconds = 10^13 to "
    "microseconds overflows; the token is well formed but the accuracy is "
    "unusable, so the container is unverifiable E_TS_UNTRUSTED without "
    "crashing or claiming L2. (Revision 3 reported invalid E_TS_SCHEMA.)",
)

declare(
    "integrity-levels",
    "l2-accuracy-over-limit-tampered-cms",
    "container",
    "container",
    "invalid",
    errors=("E_TS_CMS",),
    build=lambda case_dir: _accuracy_l2_files(
        case_dir, (86_401, None, None), tamper_signature=True
    ),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container={
        "level_claimed": "L2",
        "level_verified": "L0",
        "anchor_verified": False,
    },
    records=(_ACCURACY_RECORD,),
    notes="T3(3)/§12.2: the checks run in numbered order and the first failing "
    "check decides. The CMS signature is tampered AND the accuracy is over the "
    "limit; CMS checks (rows 5-12) come before accuracy (row 13), so the "
    "container is invalid E_TS_CMS, not E_TS_SCHEMA/E_TS_UNTRUSTED.",
)

declare(
    "integrity-levels",
    "l2-submillisecond-rescue",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _submillisecond_rescue_files(),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container={
        "level_claimed": "L2",
        "level_verified": "L0",
        "anchor_verified": True,
        "record_count": 2,
    },
    records=(
        {"id": "submillisecond-compromise-revocation", "verdict": "valid", "errors": []},
        {"id": "submillisecond-rescued-note", "verdict": "valid", "errors": []},
    ),
    notes="T3(4)/§9.4: the rescue comparison truncates genTime to integer "
    "milliseconds first: genTime = T-0.5 ms becomes T-1 ms in the comparison, "
    "and 500 us of accuracy keeps genTime_ms*1000 + accuracy_us < T_ms*1000. "
    "The compromised-key signature is rescued, so the record and container are "
    "valid even though the raw genTime is only half a millisecond before T.",
)


def _submillisecond_rescue_files() -> dict[str, bytes]:
    """L2 container rescued by a sub-millisecond-precision receipt."""
    effective_at = "2026-11-01T00:00:00.001Z"
    records = [
        recordlib.key_revocation(
            "key-compromised",
            reason="key-compromise",
            effective_at=effective_at,
            recorded_at="2026-11-01T00:00:01.000Z",
            record_id="submillisecond-compromise-revocation",
        ),
        record_signed_by(
            "key-compromised",
            "submillisecond-rescued-note",
            recorded_at=recordlib.T4,
            stage="accepted",
        ),
    ]

    def builder(imprint: bytes) -> list[tuple[str, bytes, str | None]]:
        return [
            (
                "signatures/timestamp-1.tsr",
                _crafted_tsr(
                    imprint,
                    gen_time=datetime.datetime(
                        2026, 11, 1, 0, 0, 0, 500,
                        tzinfo=datetime.timezone.utc,
                    ),
                    accuracy=(None, None, 500),
                ),
                None,
            )
        ]

    files = _build_timestamped_container(records, builder, level="L2")
    return {**wrap(files), TSA_CERT_NAME: TSA_CERT()}

# ---------------------------------------------------------------------------
# S1-FIX1 T4: equal recorded_at declarations are ordered by record digest
# (decision 2026-11-11 #5 T4; spec §5.3/§9.1)
# ---------------------------------------------------------------------------

_TIE_KEY_NAME = "equal-time-declaration-key"


def _equal_time_declaration(
    private: Any,
    public: bytes,
    key_id: str,
    key_type: str,
    record_id: str,
) -> dict[str, Any]:
    body = {
        "algorithm": "ed25519",
        "key": key_id,
        "key_type": key_type,
        "public_key": keyutil.b64url_encode(public),
    }
    record = recordlib.build_record(
        kind="weave.key.declared",
        id=record_id,
        actor={"type": key_type, "key": key_id},
        body=body,
        stage="accepted",
        recorded_at=recordlib.T1,
        origin_instance=key_id,
    )
    signatures = [
        _derived_signature(private, key_id, record),
        recordlib.sig_entry(record, "human-1"),
    ]
    signatures.sort(key=lambda entry: entry["key"])
    record["sigs"] = signatures
    return record


_TIE_CACHE: dict[bool, tuple[dict[str, Any], dict[str, Any], Any, str]] = {}


def _equal_time_pair(
    *, human_first: bool
) -> tuple[dict[str, Any], dict[str, Any], Any, str]:
    """Human and organization declarations for one fresh key at the same time.

    The human declaration's record id is fixed; organization ids are searched so
    that the numeric record-digest order matches *human_first*. Both twins are
    fully deterministic.
    """
    cached = _TIE_CACHE.get(human_first)
    if cached is not None:
        return cached
    private, public, key_id = derived_key(_TIE_KEY_NAME)
    human = _equal_time_declaration(
        private, public, key_id, "human", "key-declared-equal-time-human"
    )
    human_digest = recordlib.record_digest(human)
    for index in range(512):
        organization = _equal_time_declaration(
            private,
            public,
            key_id,
            "organization",
            "key-declared-equal-time-organization-%d" % index,
        )
        organization_digest = recordlib.record_digest(organization)
        matches = (
            human_digest < organization_digest
            if human_first
            else organization_digest < human_digest
        )
        if matches:
            _TIE_CACHE[human_first] = (human, organization, private, key_id)
            return _TIE_CACHE[human_first]
    raise SystemExit("no deterministic organization id gives the requested order")


def _equal_time_note(private: Any, key_id: str) -> dict[str, Any]:
    record = recordlib.build_record(
        kind="example.note",
        id="key-declared-equal-time-note",
        actor={"type": "human", "key": key_id},
        body={"text": "human act by the tied key"},
        stage="accepted",
        recorded_at=recordlib.T4,
        origin_instance=key_id,
    )
    record["sigs"] = [_derived_signature(private, key_id, record)]
    return record


def _equal_time_files(*, human_first: bool) -> dict[str, bytes]:
    human, organization, private, key_id = _equal_time_pair(human_first=human_first)
    return _wrap_internal(
        recordlib.build_container(
            [human, organization, _equal_time_note(private, key_id)]
        )
    )


_HUMAN_FIRST_IDS = _equal_time_pair(human_first=True)[:2]
_ORGANIZATION_FIRST_IDS = _equal_time_pair(human_first=False)[:2]

declare(
    "key-lifecycle",
    "equal-time-declaration-digest-order-human-first",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_CLASS_CONFLICT",),
    build=lambda case_dir: _equal_time_files(human_first=True),
    args=("--keys", "@keyset"),
    records=(
        {
            "id": _HUMAN_FIRST_IDS[0]["id"],
            "verdict": "valid",
            "errors": [],
        },
        {
            "id": _HUMAN_FIRST_IDS[1]["id"],
            "verdict": "invalid",
            "errors": ["E_KEY_CLASS_CONFLICT"],
        },
        {"id": "key-declared-equal-time-note", "verdict": "valid", "errors": []},
    ),
    notes="T4(3)/§5.3: two context declarations for the same key id share a "
    "recorded_at, so the deterministic order is the record digest (smallest "
    "first). This twin has the human declaration's digest first: it governs the "
    "key's class and is valid, the organization declaration is invalid "
    "E_KEY_CLASS_CONFLICT, and the human-act note is valid.",
)

declare(
    "key-lifecycle",
    "equal-time-declaration-digest-order-organization-first",
    "container",
    "container",
    "invalid",
    errors=("E_ACTOR_KEY_TYPE_MISMATCH", "E_KEY_CLASS_CONFLICT"),
    build=lambda case_dir: _equal_time_files(human_first=False),
    args=("--keys", "@keyset"),
    records=(
        {
            "id": _ORGANIZATION_FIRST_IDS[0]["id"],
            "verdict": "invalid",
            "errors": ["E_KEY_CLASS_CONFLICT"],
        },
        {
            "id": _ORGANIZATION_FIRST_IDS[1]["id"],
            "verdict": "valid",
            "errors": [],
        },
        {
            "id": "key-declared-equal-time-note",
            "verdict": "invalid",
            "errors": ["E_ACTOR_KEY_TYPE_MISMATCH"],
        },
    ),
    notes="T4(3)/§5.3: the mirrored twin of the human-first case, where the "
    "organization declaration's digest is the smaller one. The organization "
    "class governs, the human declaration is invalid E_KEY_CLASS_CONFLICT, and "
    "the human-act note is invalid E_ACTOR_KEY_TYPE_MISMATCH. Together the two "
    "twins pin the digest tie-break independently of input order.",
)

# ---------------------------------------------------------------------------
# S1-FIX1 T9: a revocation signed by an already-revoked key is ineffective
# (decision 2026-11-11 #5 T9; spec §9.5)
# ---------------------------------------------------------------------------


def _revocation_by_retired_signer_files() -> dict[str, bytes]:
    retired_human_1 = recordlib.key_revocation(
        "human-1",
        reason="retired",
        effective_at=recordlib.T1,
        recorded_at=recordlib.T1,
        signer_name="human-2",
        record_id="key-revoked-human-1-retired",
    )
    ineffective = recordlib.key_revocation(
        "human-2",
        reason="retired",
        effective_at=recordlib.T3,
        recorded_at=recordlib.T3,
        signer_name="human-1",
        record_id="key-revoked-human-2-by-retired-signer",
    )
    note = recordlib.build_record(
        kind="example.note",
        id="revocation-target-note",
        actor=recordlib.actor("human-2"),
        body={"text": "the target key is not revoked"},
        stage="accepted",
        recorded_at=recordlib.T4,
    )
    note = recordlib.signed(note, "human-2")
    return _wrap_internal(
        recordlib.build_container([retired_human_1, ineffective, note])
    )


declare(
    "key-lifecycle",
    "revocation-signed-by-retired-key",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_REVOKED",),
    build=lambda case_dir: _revocation_by_retired_signer_files(),
    args=("--keys", "@keyset"),
    records=(
        {"id": "key-revoked-human-1-retired", "verdict": "valid", "errors": []},
        {
            "id": "key-revoked-human-2-by-retired-signer",
            "verdict": "invalid",
            "errors": ["E_KEY_REVOKED"],
        },
        {"id": "revocation-target-note", "verdict": "valid", "errors": []},
    ),
    notes="T9/§9.5: the revocation of human-2 is signed by human-1, but human-1 "
    "was already retired at T1. A revocation record must itself be valid to take "
    "effect, so this one is invalid E_KEY_REVOKED and revokes nothing; human-2's "
    "note stays valid and the container is invalid because of the bad "
    "revocation record.",
)


_MUTUAL_REVOCATION_CACHE: dict[bool, dict[str, Any]] = {}


def _mutual_revocation_records(*, human1_earlier: bool) -> dict[str, Any]:
    """The two mutual revocation records in the requested digest order."""
    cached = _MUTUAL_REVOCATION_CACHE.get(human1_earlier)
    if cached is not None:
        return cached
    by_human_1 = recordlib.key_revocation(
        "human-2",
        reason="retired",
        effective_at=recordlib.T2,
        recorded_at=recordlib.T2,
        signer_name="human-1",
        record_id="mutual-revocation-by-human-1",
    )
    by_human_1_digest = recordlib.record_digest(by_human_1)
    other = None
    for index in range(256):
        candidate = recordlib.key_revocation(
            "human-1",
            reason="retired",
            effective_at=recordlib.T2,
            recorded_at=recordlib.T2,
            signer_name="human-2",
            record_id="mutual-revocation-by-human-2-%d" % index,
        )
        candidate_first = recordlib.record_digest(candidate) < by_human_1_digest
        if candidate_first == (not human1_earlier):
            other = candidate
            break
    if other is None:
        raise SystemExit("no deterministic id gives the requested mutual order")
    cached = {"by_human_1": by_human_1, "by_human_2": other}
    _MUTUAL_REVOCATION_CACHE[human1_earlier] = cached
    return cached


def _mutual_revocation_files(*, human1_earlier: bool) -> dict[str, bytes]:
    records = _mutual_revocation_records(human1_earlier=human1_earlier)
    by_human_1 = records["by_human_1"]
    other = records["by_human_2"]
    note_human_1 = recordlib.build_record(
        kind="example.note",
        id="mutual-revocation-note-human-1",
        actor=recordlib.actor("human-1"),
        body={"text": "signed by human-1"},
        stage="accepted",
        recorded_at=recordlib.T4,
    )
    note_human_1 = recordlib.signed(note_human_1, "human-1")
    note_human_2 = recordlib.build_record(
        kind="example.note",
        id="mutual-revocation-note-human-2",
        actor=recordlib.actor("human-2"),
        body={"text": "signed by human-2"},
        stage="accepted",
        recorded_at=recordlib.T4,
    )
    note_human_2 = recordlib.signed(note_human_2, "human-2")
    return _wrap_internal(
        recordlib.build_container(
            [by_human_1, other, note_human_1, note_human_2]
        )
    )


declare(
    "key-lifecycle",
    "mutual-revocation-order-a",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_REVOKED",),
    build=lambda case_dir: _mutual_revocation_files(human1_earlier=True),
    args=("--keys", "@keyset"),
    records=(
        {
            "id": "mutual-revocation-by-human-1",
            "verdict": "valid",
            "errors": [],
        },
        {
            "id": _mutual_revocation_records(human1_earlier=True)["by_human_2"]["id"],
            "verdict": "invalid",
            "errors": ["E_KEY_REVOKED"],
        },
        {"id": "mutual-revocation-note-human-1", "verdict": "valid", "errors": []},
        {
            "id": "mutual-revocation-note-human-2",
            "verdict": "invalid",
            "errors": ["E_KEY_REVOKED"],
        },
    ),
    notes="T9/§9.5: two revocations with the same recorded_at are ordered by "
    "record digest. The human-1-signed revocation (smaller digest) is valid and "
    "revokes human-2; the later human-2-signed revocation is then signed by an "
    "already-revoked key, is invalid E_KEY_REVOKED and revokes nothing.",
)

declare(
    "key-lifecycle",
    "mutual-revocation-order-b",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_REVOKED",),
    build=lambda case_dir: _mutual_revocation_files(human1_earlier=False),
    args=("--keys", "@keyset"),
    records=(
        {
            "id": "mutual-revocation-by-human-1",
            "verdict": "invalid",
            "errors": ["E_KEY_REVOKED"],
        },
        {
            "id": _mutual_revocation_records(human1_earlier=False)["by_human_2"]["id"],
            "verdict": "valid",
            "errors": [],
        },
        {
            "id": "mutual-revocation-note-human-1",
            "verdict": "invalid",
            "errors": ["E_KEY_REVOKED"],
        },
        {"id": "mutual-revocation-note-human-2", "verdict": "valid", "errors": []},
    ),
    notes="T9/§9.5: the mirrored mutual-revocation twin. The human-2-signed "
    "revocation has the smaller digest, is valid and revokes human-1; the later "
    "human-1-signed revocation is invalid E_KEY_REVOKED. Together the twins pin "
    "the deterministic (recorded_at, digest) evaluation order.",
)

# ---------------------------------------------------------------------------
# S1-FIX1 T10: one TOFU criterion, including the manifest signature
# (decision 2026-11-11 #5 T10; spec §14.6/§14.9)
# ---------------------------------------------------------------------------


def _manifest_context_trusted_tofu_files() -> dict[str, bytes]:
    """J1-like container: the manifest is signed by a context-declared key."""
    private, public, key_id = derived_key("j1-manifest-device-key")
    body = {
        "algorithm": "ed25519",
        "key": key_id,
        "key_type": "device",
        "owner": recordlib.kid("human-1"),
        "public_key": keyutil.b64url_encode(public),
    }
    declaration = recordlib.build_record(
        kind="weave.key.declared",
        id="key-declared-j1-manifest-device",
        actor={"type": "device", "key": key_id},
        body=body,
        stage="accepted",
        recorded_at=recordlib.T0,
        origin_instance=key_id,
    )
    signatures = [
        _derived_signature(private, key_id, declaration),
        recordlib.sig_entry(declaration, "human-1"),
    ]
    signatures.sort(key=lambda entry: entry["key"])
    declaration["sigs"] = signatures
    files = recordlib.build_container([declaration], manifest_signers=("human-1",))
    manifest_digest_value = recordlib.manifest_digest(files["manifest.json"])
    signature = private.sign(
        recordlib.sig_message_for_manifest(manifest_digest_value)
    )
    files["signatures/manifest.sig.json"] = canonical(
        {
            "digest": manifest_digest_value,
            "format": FORMAT,
            "signatures": [
                {
                    "alg": "ed25519",
                    "key": key_id,
                    "value": keyutil.b64url_encode(signature),
                }
            ],
            "timestamps": [],
        }
    )
    return _wrap_internal(files)


declare(
    "container",
    "manifest-context-trusted-tofu",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _manifest_context_trusted_tofu_files(),
    args=("--keys", "@keyset"),
    notices_absent=("N_KEY_TOFU",),
    limitations=("L_KEY_TRUST_TOFU", "L_OFFLINE_CONTEXT"),
    records=(
        {"id": "key-declared-j1-manifest-device", "verdict": "valid", "errors": []},
    ),
    notes="T10/§14.9: the manifest is signed by a device key declared in the "
    "container and trusted through the keyset root's cosignature (the J1 shape). "
    "The manifest signature check used context-trusted material, so the report "
    "carries L_KEY_TRUST_TOFU; no record signature used context material, so no "
    "record carries N_KEY_TOFU.",
)

# ---------------------------------------------------------------------------
# S1-FIX1 T12: readable/ and previous-manifest notices after early failures
# (decision 2026-11-11 #5 T12)
# ---------------------------------------------------------------------------


def _readable_after_manifest_failure_files() -> dict[str, bytes]:
    files = recordlib.build_container(SIMPLE_RECORDS())
    files["readable/notes.txt"] = b"human readable view\n"
    manifest = parse(files["manifest.json"])
    manifest["extra"] = 1
    files["manifest.json"] = canonical(manifest)
    return _wrap_internal(files)


declare(
    "container",
    "readable-present-after-manifest-failure",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_SCHEMA",),
    build=lambda case_dir: _readable_after_manifest_failure_files(),
    args=("--keys", "@keyset"),
    notices=("N_READABLE_PRESENT",),
    records=[],
    notes="T12/§11.8: entry enumeration saw readable/ before the manifest "
    "structure check failed, so N_READABLE_PRESENT MUST still be reported even "
    "though the container is invalid E_MANIFEST_SCHEMA.",
)


def _previous_unverified_after_early_failure_files() -> dict[str, bytes]:
    files = _chain_container(Path("."), mismatch=False)
    manifest_path = "container/manifest.json"
    manifest = parse(files[manifest_path])
    manifest["extra"] = 1
    files[manifest_path] = canonical(manifest)
    return files


declare(
    "container",
    "previous-unverified-after-early-failure",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_SCHEMA",),
    build=lambda case_dir: _previous_unverified_after_early_failure_files(),
    args=("--keys", "@keyset"),
    notices=("N_PREVIOUS_SIG_UNVERIFIED",),
    limitations=("L_OFFLINE_CONTEXT", "L_PREVIOUS_SIG_UNVERIFIED"),
    records=[],
    notes="T12/§14.6: previous_manifest is non-null and the previous manifest's "
    "signature is not re-verified, so N_PREVIOUS_SIG_UNVERIFIED and "
    "L_PREVIOUS_SIG_UNVERIFIED are reported even though the manifest structure "
    "check later fails (E_MANIFEST_SCHEMA).",
)

# ---------------------------------------------------------------------------
# S1-FIX1 T16: oversize record file report shape (decision 2026-11-11 #5 T16)
# ---------------------------------------------------------------------------

_T16_RECORD_LIMIT = 1_048_576
_T16_OVERSIZE = _T16_RECORD_LIMIT + 1


def _t16_manifest_identity() -> dict[str, Any]:
    internal = recordlib.build_container([recordlib.key_declaration("human-1")])
    manifest_bytes = internal["manifest.json"]
    return {
        "sha256": recordlib.manifest_digest(manifest_bytes),
        "size": len(manifest_bytes),
    }


def _oversize_record_file_files() -> dict[str, bytes]:
    internal = recordlib.build_container([recordlib.key_declaration("human-1")])
    path = record_path(internal)
    original = internal[path]
    internal[path] = original + b" " * (_T16_OVERSIZE - len(original))
    return _wrap_internal(internal)


declare(
    "container",
    "oversize-record-file",
    "container",
    "container",
    "invalid",
    errors=("E_JSON_SIZE",),
    build=lambda case_dir: _oversize_record_file_files(),
    args=("--keys", "@keyset"),
    expected_input=_t16_manifest_identity(),
    expected_container={
        "created_at": recordlib.T0,
        "manifest_digest": _t16_manifest_identity()["sha256"],
        "level_claimed": "L0",
        "level_verified": "L0",
        "anchor_verified": False,
        "chain": {"status": "absent"},
        "previous_manifest_digest": None,
        "record_count": 1,
        "timestamps": [],
    },
    records=[],
    notes="T16/§14.6: a records/ file exceeds MAX_RECORD_BYTES (1,048,576) but "
    "the manifest itself is readable and structurally valid, so the failure is "
    "found at the records-listing stage: container invalid E_JSON_SIZE, "
    "records [], manifest-derived fields filled (record_count 1, "
    "manifest_digest set) and input identifies the raw manifest bytes (the "
    "two-tier rule). The oversize file is 1,048,577 bytes.",
)

# ---------------------------------------------------------------------------
# S1-FIX1 T17: previous non-zip path and backdated grants
# (decision 2026-11-11 #5 T17; review A L9/L4)
# ---------------------------------------------------------------------------


def _previous_non_zip_file_files() -> dict[str, bytes]:
    files = _wrap_internal(recordlib.build_container(SIMPLE_RECORDS()))
    files["previous.txt"] = b"this path exists and is readable but is not a zip\n"
    return files


declare(
    "container",
    "previous-non-zip-file",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_CHAIN",),
    build=lambda case_dir: _previous_non_zip_file_files(),
    args=("--keys", "@keyset", "--previous", "previous.txt"),
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes="T17/A-L9 + S1-FIX2 U1 + S1-FIX3 V7/L1/§11.5: a --previous path that "
    "exists and is readable but is not a usable container (here: a plain text "
    "file) is E_MANIFEST_CHAIN invalid. The previous-manifest chain is "
    "container step (10), after the record phase, so the container's record is "
    "processed and valid. This branch is pinned by the ablation mutation "
    "`previous-non-container-mapping` (the real catalogue id, not the earlier "
    "`previous-not-a-container` typo); per S1-FIX3 V7/L1 the mutation must "
    "weaken the check semantically (treat the unusable previous as an absent/"
    "valid link) so the vector turns red, not merely remap the code.",
)


def _backdated_grant_files() -> dict[str, bytes]:
    grant = root_grant(
        record_id="grant-backdated-root",
        kinds=("example.note",),
        actions=("propose", "accept"),
        valid_from=recordlib.T0,
        valid_until=recordlib.T1,
        recorded_at=recordlib.T3,
        transferable=True,
    )
    note = agent_action(
        grant,
        record_id="grant-backdated-covered-note",
        recorded_at=recordlib.T1,
        stage="accepted",
    )
    return _wrap_internal(recordlib.build_container([grant, note]))


declare(
    "grant",
    "backdated-grant-covers-record",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _backdated_grant_files(),
    args=GRANT_ARGS,
    records=(
        {"id": "grant-backdated-root", "verdict": "valid", "errors": []},
        {"id": "grant-backdated-covered-note", "verdict": "valid", "errors": []},
    ),
    notes="T17/review A L4/S9: a grant recorded after its own validity window is "
    "accepted (only covered records' recorded_at decides their authorisation). "
    "The grant is recorded at T3 with window T0..T1 and covers the agent note "
    "recorded at T1, so both are valid.",
)


# ---------------------------------------------------------------------------
# S1-FIX2 U1: a supplied --previous container may be given as a zip
# (decision 2026-11-11 #12 U1; spec §11.5)
# ---------------------------------------------------------------------------


def _previous_container_internal() -> dict[str, bytes]:
    """Internal files of the previous container c1 (same bytes as `previous/`)."""
    return recordlib.build_container(
        [recordlib.key_declaration("human-2")],
        level="L0",
        created_at=recordlib.EARLY,
        manifest_signers=("human-2",),
    )


def _previous_container_zip(*, defective: bool) -> bytes:
    internal = _previous_container_internal()
    if not defective:
        return as_zip(internal)
    entries = [
        (name, internal[name], 3, _STANDARD_ATTR) for name in sorted(internal)
    ]
    archive, _meta = _zip_raw(entries, gaps={1: 8})
    return archive


def _previous_zip_files(*, defective: bool) -> dict[str, bytes]:
    files = _chain_container(Path("."), mismatch=False)
    files["previous-container.zip"] = _previous_container_zip(defective=defective)
    return files


declare(
    "container",
    "previous-zip-valid",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _previous_zip_files(defective=False),
    args=("--keys", "@keyset", "--previous", "previous-container.zip"),
    expected_container={
        "level_claimed": "L0",
        "level_verified": "L0",
        "previous_manifest_digest": _chain_previous_digest(),
    },
    limitations=("L_OFFLINE_CONTEXT", "L_PREVIOUS_CONTENT_UNVERIFIED"),
    notices_absent=("N_PREVIOUS_SIG_UNVERIFIED",),
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes="U1 + S1-FIX3 V3/§11.5: the caller supplies the previous container in "
    "zip form. Only manifest.json and signatures/manifest.sig.json are read "
    "from it, its manifest digest matches previous_manifest.digest and its "
    "manifest signature verifies with the supplied keyset, so the link "
    "succeeds, the container is valid and L_PREVIOUS_CONTENT_UNVERIFIED is "
    "reported. Because the supplied previous signature was verified, "
    "N_PREVIOUS_SIG_UNVERIFIED/L_PREVIOUS_SIG_UNVERIFIED are not reported.",
)

declare(
    "container",
    "previous-zip-invalid",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_CHAIN",),
    build=lambda case_dir: _previous_zip_files(defective=True),
    args=("--keys", "@keyset", "--previous", "previous-container.zip"),
    expected_container={
        "level_claimed": "L0",
        "level_verified": "L0",
        "previous_manifest_digest": _chain_previous_digest(),
    },
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes="U1 + S1-FIX3 V1/V3/§11.5: the supplied previous container is a zip "
    "with a structural defect (eight zero bytes between two local headers). The "
    "previous path parses the zip only for structure, framing and the §13 "
    "limits; any read/structural failure of the supplied previous is "
    "E_MANIFEST_CHAIN invalid (never E_CONTAINER_ZIP) and must not crash. The "
    "previous-manifest chain is container step (10), after the record phase, so "
    "the record is processed and valid.",
)

# ---------------------------------------------------------------------------
# S1-FIX2 U2: §13 limits in the zip form
# (decision 2026-11-11 #12 U2; spec §11.9/§13)
# ---------------------------------------------------------------------------

_TWO_BLOB_SIZES = (600_000_000, 600_000_000)  # each < MAX_BLOB_BYTES, sum > 1 GiB
_READABLE_BIG_DECLARED = 1_073_741_825  # 1 GiB + 1: excluded from the total


def _deflated_tiny_payload() -> bytes:
    compressor = zlib.compressobj(9, zlib.DEFLATED, -15)
    return compressor.compress(b"x") + compressor.flush()


def _zip_declared_entries(
    entries: Sequence[tuple[str, bytes, int, int, int, int]],
    *,
    gaps: dict[int, int] | None = None,
) -> bytes:
    """Deterministic zip over (name, payload, method, usize, crc, attr) tuples.

    The declared uncompressed size is caller-controlled (the payload stays
    small), which is how the §13 declared-total and readable-exclusion rules are
    exercised without multi-gigabyte fixtures. ``gaps`` inserts that many zero
    bytes after the local entry with the given index (S1-FIX3 V7).
    """
    output = bytearray()
    central = bytearray()
    gap_after = gaps or {}
    for index, (name, payload, method, declared_size, crc, attr) in enumerate(entries):
        name_bytes = name.encode("utf-8")
        flags = _ZIP_UTF8_FLAG
        offset = len(output)
        output += struct.pack(
            "<IHHHHHIIIHH",
            _ZIP_LOCAL_SIG,
            20,
            flags,
            method,
            0,
            0,
            crc,
            len(payload),
            declared_size,
            len(name_bytes),
            0,
        )
        output += name_bytes
        output += payload
        central += struct.pack(
            "<IHHHHHHIIIHHHHHII",
            _ZIP_CENTRAL_SIG,
            (3 << 8) | 20,
            20,
            flags,
            method,
            0,
            0,
            crc,
            len(payload),
            declared_size,
            len(name_bytes),
            0,
            0,
            0,
            0,
            attr,
            offset,
        )
        central += name_bytes
        if index in gap_after:
            output += b"\x00" * gap_after[index]
    central_offset = len(output)
    output += central
    count = len(entries)
    output += struct.pack(
        "<IHHHHIIH",
        _ZIP_EOCD_SIG,
        0,
        0,
        count,
        count,
        len(central),
        central_offset,
        0,
    )
    return bytes(output)


def _zip_declared_standard_entries() -> list[tuple[str, bytes, int, int, int, int]]:
    entries = []
    for name, data, _create_system, attr in _zip_standard_entries():
        entries.append((name, data, 0, len(data), zlib.crc32(data) & 0xFFFFFFFF, attr))
    return entries


def _zip_declared_total_over_limit() -> dict[str, bytes]:
    entries = _zip_declared_standard_entries()
    payload = _deflated_tiny_payload()
    for label, declared in zip(("a", "b"), _TWO_BLOB_SIZES):
        entries.append(
            (
                "blobs/sha256/" + label * 64,
                payload,
                8,
                declared,
                0,
                _STANDARD_ATTR,
            )
        )
    return {"container.zip": _zip_declared_entries(entries)}


def _readable_declared_size_excluded() -> dict[str, bytes]:
    entries = _zip_declared_standard_entries()
    entries.append(
        (
            "readable/big.txt",
            _deflated_tiny_payload(),
            8,
            _READABLE_BIG_DECLARED,
            0,
            _STANDARD_ATTR,
        )
    )
    return {"container.zip": _zip_declared_entries(entries)}


declare(
    "container",
    "zip-declared-total-over-limit",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_SIZE",),
    build=lambda case_dir: _zip_declared_total_over_limit(),
    records=[],
    notes="U2/§13: two zip entries declare 600,000,000 uncompressed bytes each "
    "(each below MAX_BLOB_BYTES, sum over MAX_CONTAINER_UNCOMPRESSED_BYTES = "
    "1 GiB). The declared-size total is checked on the archive before entry "
    "processing, so this is invalid E_CONTAINER_SIZE (not E_CONTAINER_ZIP) "
    "with no per-record verdicts.",
)

declare(
    "container",
    "readable-declared-size-excluded",
    "container",
    "container.zip",
    "valid",
    build=lambda case_dir: _readable_declared_size_excluded(),
    args=("--keys", "@keyset"),
    expected_container={"level_claimed": "L0", "level_verified": "L0", "record_count": 1},
    notices=("N_READABLE_PRESENT",),
    limitations=("L_OFFLINE_CONTEXT",),
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes="U2/§11.9/§13: the archive also has a readable/big.txt entry that "
    "declares 1 GiB + 1 uncompressed bytes (its payload is a few deflated "
    "bytes). readable/** is never decompressed and is excluded from the "
    "declared-size total, so the archive stays valid and the entry count and "
    "record are unaffected.",
)

# ---------------------------------------------------------------------------
# S1-FIX2 U9: single-volume archives only — every disk field is checked
# (decision 2026-11-11 #12 U9; spec §11.9 rule 3)
# ---------------------------------------------------------------------------


def _zip_eocd_disk_number() -> dict[str, bytes]:
    archive, meta = _zip_standard()
    return {"container.zip": _zip_patch(archive, meta["eocd_offset"] + 4, "<H", 1)}


def _zip64_locator_total_disks() -> dict[str, bytes]:
    archive, meta = _zip_standard()
    patched = _patch_zip64(archive)
    locator = meta["eocd_offset"] + 56
    # locator: sig(4) disk-with-zip64-eocd(4) offset(8) total-disks(4)
    return {"container.zip": _zip_patch(patched, locator + 16, "<I", 2)}


declare(
    "container",
    "zip-disk-number-nonzero",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ZIP",),
    build=lambda case_dir: _zip_eocd_disk_number(),
    records=[],
    notes="U9/§11.9 rule 3: only single-volume archives are supported. The "
    "EOCD's \"number of this disk\" field is 1, not 0, so the archive is "
    "E_CONTAINER_ZIP.",
)

declare(
    "container",
    "zip64-locator-total-disks",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ZIP",),
    build=lambda case_dir: _zip64_locator_total_disks(),
    records=[],
    notes="U9/§11.9 rule 3: the ZIP64 EOCD locator's \"total number of disks\" "
    "field is 2 (a single-volume archive must have 1), so the archive is "
    "E_CONTAINER_ZIP.",
)

# ---------------------------------------------------------------------------
# S1-FIX2 U12: low zip findings L1/L2/L4/L5/L6
# (decision 2026-11-11 #12 U12; spec §11.9)
# ---------------------------------------------------------------------------


def _zip_data_descriptor_nonzero_local() -> dict[str, bytes]:
    archive, meta = _zip_standard(data_descriptor=True)
    offset = meta["locals"][0]["offset"]
    patched = _zip_patch(archive, offset + 14, "<I", 1)  # CRC
    patched = _zip_patch(patched, offset + 18, "<I", 1)  # compressed size
    patched = _zip_patch(patched, offset + 22, "<I", 1)  # uncompressed size
    return {"container.zip": patched}


def _zip_readable_local_central_crc_mismatch() -> dict[str, bytes]:
    extra_name = "readable/notes.txt"
    archive, meta = _zip_standard(
        extra=((extra_name, b"readable payload", 3, _STANDARD_ATTR),)
    )
    index = len(_zip_standard_entries())
    offset = meta["locals"][index]["offset"] + 14
    local_crc = struct.unpack_from("<I", archive, offset)[0]
    return {"container.zip": _zip_patch(archive, offset, "<I", local_crc + 1)}


def _zip_eocd_per_disk_count() -> dict[str, bytes]:
    archive, meta = _zip_standard()
    count = struct.unpack_from("<H", archive, meta["eocd_offset"] + 8)[0]
    return {
        "container.zip": _zip_patch(
            archive, meta["eocd_offset"] + 8, "<H", count + 1
        )
    }


def _zip64_sentinel_without_zip64() -> dict[str, bytes]:
    archive, meta = _zip_standard()
    return {
        "container.zip": _zip_patch(
            archive, meta["eocd_offset"] + 8, "<HH", 0xFFFF, 0xFFFF
        )
    }


def _zip_slash_name_with_data() -> dict[str, bytes]:
    archive, _meta = _zip_standard(
        extra=(("readable/dir/", b"data", 3, _STANDARD_ATTR),)
    )
    return {"container.zip": archive}


declare(
    "container",
    "zip-data-descriptor-nonzero-local-header",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ZIP",),
    build=lambda case_dir: _zip_data_descriptor_nonzero_local(),
    records=[],
    notes="U12/L1/§11.9 rule 1: with general-purpose flag bit 3 set (data "
    "descriptor), the local header's CRC and sizes MUST be zero (APPNOTE "
    "4.4.4). This local header carries non-zero values, so the archive is "
    "E_CONTAINER_ZIP.",
)

declare(
    "container",
    "readable-local-central-crc-mismatch",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ZIP",),
    build=lambda case_dir: _zip_readable_local_central_crc_mismatch(),
    records=[],
    notes="U12/L2/§11.9 rule 5: skipping decompression and CRC-over-data checks "
    "for readable/ entries does not skip rule 1 — the local header CRC must "
    "still equal the central-directory CRC. They differ here, so the archive "
    "is E_CONTAINER_ZIP.",
)

declare(
    "container",
    "zip-eocd-per-disk-count",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ZIP",),
    build=lambda case_dir: _zip_eocd_per_disk_count(),
    records=[],
    notes="U12/L4/§11.9 rule 3: the EOCD has two entry-count fields (entries on "
    "this disk, total entries); both must equal the actual entry count. Only "
    "the per-disk field is wrong here, so the archive is E_CONTAINER_ZIP.",
)

declare(
    "container",
    "zip64-sentinel-without-zip64",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ZIP",),
    build=lambda case_dir: _zip64_sentinel_without_zip64(),
    records=[],
    notes="U12/L5/§11.9 rule 3: the 0xFFFF entry-count sentinel is only valid "
    "when a ZIP64 EOCD record carries the true counts. This archive uses the "
    "sentinel with no ZIP64 EOCD/locator, so it is E_CONTAINER_ZIP.",
)

declare(
    "container",
    "zip-slash-name-with-data",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ZIP",),
    build=lambda case_dir: _zip_slash_name_with_data(),
    records=[],
    notes="U12/L6/§11.9 rule 4: an entry whose name ends with `/` is a "
    "directory entry and must carry no data; this readable/ entry has data and "
    "no DOS directory attribute, so the archive is E_CONTAINER_ZIP.",
)

# ---------------------------------------------------------------------------
# S1-FIX2 U3: the self-revocation exemption only covers a revocation's own
# validity, never prior revocations of the signing key
# (decision 2026-11-11 #12 U3; spec §9.5)
# ---------------------------------------------------------------------------


def _self_revocation_after_retirement_files() -> dict[str, bytes]:
    retired = recordlib.key_revocation(
        "key-compromised",
        reason="retired",
        effective_at=recordlib.T1,
        recorded_at=recordlib.T1,
        signer_name="human-1",
        record_id="retired-key-compromised-by-human-1",
    )
    self_revocation = recordlib.key_revocation(
        "key-compromised",
        reason="retired",
        effective_at=recordlib.T3,
        recorded_at=recordlib.T3,
        signer_name="key-compromised",
        record_id="self-revocation-after-retirement",
    )
    note = record_signed_by(
        "key-compromised",
        "note-after-retirement",
        recorded_at=recordlib.T4,
        stage="accepted",
    )
    return _wrap_internal(
        recordlib.build_container([retired, self_revocation, note])
    )


declare(
    "key-lifecycle",
    "self-revocation-after-retirement",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_REVOKED",),
    build=lambda case_dir: _self_revocation_after_retirement_files(),
    args=("--keys", "@keyset"),
    records=(
        {
            "id": "retired-key-compromised-by-human-1",
            "verdict": "valid",
            "errors": [],
        },
        {
            "id": "self-revocation-after-retirement",
            "verdict": "invalid",
            "errors": ["E_KEY_REVOKED"],
        },
        {
            "id": "note-after-retirement",
            "verdict": "invalid",
            "errors": ["E_KEY_REVOKED"],
        },
    ),
    notes="U3/§9.5: the key is already validly retired at T1, so its later "
    "self-signed revocation (recorded T3) is judged with the prior revocation "
    "applied: the self-revocation exemption only excludes R's own revocation "
    "effect, not earlier revocations of the same key. R is invalid "
    "E_KEY_REVOKED and revokes nothing; the original retirement stays "
    "effective, so the T4 note is invalid E_KEY_REVOKED too.",
)


def _backdated_self_compromise_ineffective_files() -> dict[str, bytes]:
    retired = recordlib.key_revocation(
        "key-compromised",
        reason="retired",
        effective_at=recordlib.T1,
        recorded_at=recordlib.T1,
        signer_name="human-1",
        record_id="retired-key-compromised-before-backdate",
    )
    honest_note = record_signed_by(
        "key-compromised",
        "honest-note-before-retirement",
        recorded_at="2026-11-01T12:00:00.000Z",
        stage="accepted",
    )
    backdated_compromise = recordlib.key_revocation(
        "key-compromised",
        reason="key-compromise",
        effective_at=recordlib.EARLY,
        recorded_at=recordlib.T3,
        signer_name="key-compromised",
        record_id="backdated-self-compromise-after-retirement",
    )
    return _wrap_internal(
        recordlib.build_container([retired, honest_note, backdated_compromise])
    )


declare(
    "key-lifecycle",
    "backdated-self-compromise-ineffective",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_REVOKED",),
    build=lambda case_dir: _backdated_self_compromise_ineffective_files(),
    args=("--keys", "@keyset"),
    records=(
        {
            "id": "retired-key-compromised-before-backdate",
            "verdict": "valid",
            "errors": [],
        },
        {
            "id": "honest-note-before-retirement",
            "verdict": "valid",
            "errors": [],
        },
        {
            "id": "backdated-self-compromise-after-retirement",
            "verdict": "invalid",
            "errors": ["E_KEY_REVOKED"],
        },
    ),
    notes="U3/§9.5: after the valid retirement at T1 the key self-signs a "
    "key-compromise revocation recorded at T3 whose effective_at is backdated "
    "before the retirement. The revocation record itself is judged with the "
    "prior retirement applied, so it is invalid E_KEY_REVOKED and has no "
    "effect. The honest note recorded before the retirement stays valid, which "
    "shows the backdated compromise did not reach back.",
)

# ---------------------------------------------------------------------------
# S1-FIX2 U4: the governing class is computed before and independently of the
# trust closure (decision 2026-11-11 #12 U4; spec §5.3)
# ---------------------------------------------------------------------------


def _keyset_without(*filenames: str) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    for path in sorted((recordlib.KEYS_DIR / "keyset").iterdir()):
        if path.name in filenames:
            continue
        files["keyset/" + path.name] = path.read_bytes()
    return files


def _nonmonotonic_closure_files() -> dict[str, bytes]:
    declaration_org = recordlib.key_declaration(
        "org-1",
        record_id="K-as-org-T0",
        recorded_at=recordlib.T0,
        key_type="organization",
        cosigners=("human-2",),
    )
    declaration_human = recordlib.key_declaration(
        "org-1",
        record_id="K-as-human-T1",
        recorded_at=recordlib.T1,
        key_type="human",
        cosigners=("human-1",),
    )
    declaration_younger = recordlib.key_declaration(
        "human-2",
        record_id="Y-human-T2",
        recorded_at=recordlib.T2,
        key_type="human",
        cosigners=("org-1",),
    )
    files = _wrap_internal(
        recordlib.build_container(
            [declaration_org, declaration_human, declaration_younger]
        )
    )
    files.update(
        _keyset_without(
            "key-declared-org-1.json", "key-declared-human-2.json"
        )
    )
    return files


declare(
    "key-lifecycle",
    "nonmonotonic-closure-class-conflict",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_CLASS_CONFLICT", "E_KEY_UNTRUSTED"),
    build=lambda case_dir: _nonmonotonic_closure_files(),
    args=("--keys", "keyset"),
    records=(
        {
            "id": "K-as-org-T0",
            "verdict": "unverifiable",
            "errors": ["E_KEY_UNTRUSTED"],
        },
        {
            "id": "K-as-human-T1",
            "verdict": "invalid",
            "errors": ["E_KEY_CLASS_CONFLICT"],
        },
        {
            "id": "Y-human-T2",
            "verdict": "unverifiable",
            "errors": ["E_KEY_UNTRUSTED"],
        },
    ),
    notes="U4/§5.3 non-monotone closure example. Keyset omits the org-1 and "
    "human-2 declarations; the container carries three context declarations: "
    "D_o = org-1 as organization @T0 cosigned by human-2, D_h = org-1 as human "
    "@T1 cosigned by the keyset root human-1, D_y = human-2 as human @T2 "
    "cosigned by org-1. Derivation per U4: (1) governing class comes from "
    "structurally valid declarations before/independently of trust, keyset "
    "first else smallest (recorded_at, record digest); org-1's earliest "
    "declaration is D_o @T0, so organization governs. (2) D_h claims human and "
    "is invalid E_KEY_CLASS_CONFLICT. (3) The closure runs afterwards and "
    "invalid declarations establish no trust: D_o's cosigner human-2 and D_y's "
    "cosigner org-1 have no trusted source (the dependency is circular), so "
    "D_o and D_y are unverifiable E_KEY_UNTRUSTED. Container invalid; no "
    "fixed point selects a different class.",
)

# ---------------------------------------------------------------------------
# S1-FIX2 U5: a keyset declaration of any class pins the governing class
# (decision 2026-11-11 #12 U5; spec §9.1)
# ---------------------------------------------------------------------------


def _keyset_device_class_pins_files() -> dict[str, bytes]:
    declaration = recordlib.key_declaration(
        "device-1",
        record_id="device-1-as-human",
        recorded_at=recordlib.T2,
        key_type="human",
        cosigners=("human-1",),
    )
    return _wrap_internal(recordlib.build_container([declaration]))


declare(
    "key-lifecycle",
    "keyset-device-class-pins",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_CLASS_CONFLICT",),
    build=lambda case_dir: _keyset_device_class_pins_files(),
    args=("--keys", "@keyset"),
    records=(
        {"id": "device-1-as-human", "verdict": "invalid", "errors": ["E_KEY_CLASS_CONFLICT"]},
    ),
    notes="U5/§5.3/§9.1: the local keyset declares device-1 as `device`, so "
    "device-1's governing class is device even though a device declaration "
    "does not establish a trust root. The container's later re-declaration of "
    "device-1 as `human` (even cosigned by the keyset root human-1) is invalid "
    "E_KEY_CLASS_CONFLICT.",
)

# ---------------------------------------------------------------------------
# S1-FIX2 U6: rotated key material counts as context-trusted for TOFU
# (decision 2026-11-11 #12 U6; spec §14.9)
# ---------------------------------------------------------------------------


def _rotated_material_tofu_files() -> dict[str, bytes]:
    rotation = key_rotation()
    note = record_signed_by(
        "key-new",
        "note-by-rotated-key",
        recorded_at=recordlib.T4,
        stage="accepted",
    )
    files = _wrap_internal(recordlib.build_container([rotation, note]))
    files.update(_keyset_without("key-declared-key-new.json"))
    return files


declare(
    "key-lifecycle",
    "rotated-material-tofu",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _rotated_material_tofu_files(),
    args=("--keys", "keyset"),
    notices=("N_KEY_TOFU",),
    limitations=(
        "L_KEY_TRUST_TOFU",
        "L_OFFLINE_CONTEXT",
        "L_UNKNOWN_KIND_OPAQUE",
    ),
    records=(
        {"id": "key-rotated-1", "verdict": "valid", "errors": []},
        {
            "id": "note-by-rotated-key",
            "verdict": "valid",
            "errors": [],
        },
    ),
    notes="U6/§14.9: the local keyset omits key-new's declaration. The note is "
    "signed by key-new and its material comes from the explicit new_public_key "
    "of the weave.key.rotated record in the container, which the single TOFU "
    "criterion counts as context-trusted: the record is valid, carries "
    "N_KEY_TOFU, and the report carries L_KEY_TRUST_TOFU (plus the "
    "always-present offline limitation and the opaque-kind limitation for the "
    "unregistered note kind).",
)

# ---------------------------------------------------------------------------
# S1-FIX2 U7: L_TSA_TRUST_UNVERIFIED requires a present-unverified receipt
# (decision 2026-11-11 #12 U7; spec §14.9)
# ---------------------------------------------------------------------------


declare(
    "integrity-levels",
    "l2-invalid-receipt-no-tsa-limitation",
    "container",
    "container",
    "invalid",
    errors=("E_TS_CMS",),
    build=lambda case_dir: _crafted_l2_files(
        case_dir,
        tsr_factory=lambda imprint: _crafted_tsr(
            imprint, tamper_signature=True
        ),
    ),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container={
        "level_claimed": "L2",
        "level_verified": "L0",
        "anchor_verified": False,
    },
    limitations=("L_CHAIN_CLAIM_UNVERIFIED", "L_OFFLINE_CONTEXT"),
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes="U7/§14.9: the receipt's CMS signature is tampered, so the receipt is "
    "rejected by a structural/CMS check with E_TS_CMS even though a matching "
    "anchor is supplied. L_TSA_TRUST_UNVERIFIED is reported only for a "
    "present-unverified receipt (structure/CMS fine but untrusted), so the "
    "exact limitations list is [L_CHAIN_CLAIM_UNVERIFIED, L_OFFLINE_CONTEXT] "
    "and does not contain L_TSA_TRUST_UNVERIFIED.",
)

# ---------------------------------------------------------------------------
# S1-FIX2 U8: an oversize record combines with MISSING/EXTRA
# (decision 2026-11-11 #12 U8; spec §14.5)
# ---------------------------------------------------------------------------


def _oversize_combination_internal(*, extra: bool) -> dict[str, bytes]:
    records = [
        recordlib.key_declaration("human-1"),
        recordlib.key_declaration(
            "human-2", recorded_at=recordlib.T1, cosigners=("human-1",)
        ),
    ]
    internal = recordlib.build_container(records)
    record_paths = sorted(
        path for path in internal if path.startswith("records/")
    )
    first = internal[record_paths[0]]
    internal[record_paths[0]] = first + b" " * (1_048_577 - len(first))
    if extra:
        internal["records/" + "0" * 64 + ".json"] = canonical(
            recordlib.key_declaration(
                "human-2", recorded_at=recordlib.T1, cosigners=("human-1",)
            )
        )
    else:
        del internal[record_paths[1]]
    return internal


def _oversize_combination_identity(*, extra: bool) -> dict[str, Any]:
    internal = _oversize_combination_internal(extra=extra)
    manifest_bytes = internal["manifest.json"]
    return {
        "sha256": recordlib.manifest_digest(manifest_bytes),
        "size": len(manifest_bytes),
    }


declare(
    "container",
    "oversize-record-with-missing",
    "container",
    "container",
    "invalid",
    errors=("E_JSON_SIZE", "E_MANIFEST_RECORD_MISSING"),
    build=lambda case_dir: _wrap_internal(
        _oversize_combination_internal(extra=False)
    ),
    args=("--keys", "@keyset"),
    expected_input=_oversize_combination_identity(extra=False),
    expected_container={
        "created_at": recordlib.T0,
        "manifest_digest": _oversize_combination_identity(extra=False)["sha256"],
        "level_claimed": "L0",
        "level_verified": "L0",
        "anchor_verified": False,
        "chain": {"status": "absent"},
        "previous_manifest_digest": None,
        "record_count": 2,
        "timestamps": [],
    },
    records=[],
    notes="U8/§14.5: the records-listing phase reports every independent "
    "violation it detects, sorted. One records/ file is 1,048,577 bytes "
    "(E_JSON_SIZE) and one manifest-listed record file is missing "
    "(E_MANIFEST_RECORD_MISSING), so container.errors is the sorted pair and "
    "no per-record verdicts are produced; the manifest-derived report fields "
    "stay filled and input identifies the raw manifest bytes.",
)

declare(
    "container",
    "oversize-record-with-extra",
    "container",
    "container",
    "invalid",
    errors=("E_JSON_SIZE", "E_MANIFEST_RECORD_EXTRA"),
    build=lambda case_dir: _wrap_internal(
        _oversize_combination_internal(extra=True)
    ),
    args=("--keys", "@keyset"),
    expected_input=_oversize_combination_identity(extra=True),
    expected_container={
        "created_at": recordlib.T0,
        "manifest_digest": _oversize_combination_identity(extra=True)["sha256"],
        "level_claimed": "L0",
        "level_verified": "L0",
        "anchor_verified": False,
        "chain": {"status": "absent"},
        "previous_manifest_digest": None,
        "record_count": 2,
        "timestamps": [],
    },
    records=[],
    notes="U8/§14.5: the same oversize record file (E_JSON_SIZE) together with "
    "an unlisted extra records/ file (E_MANIFEST_RECORD_EXTRA). The "
    "records-listing phase reports both independent violations, sorted; "
    "records is empty and the manifest-derived report fields stay filled.",
)

# ---------------------------------------------------------------------------
# S1-FIX3 V1/V3: a supplied --previous container is used only to link the
# chain (decision 2026-11-11 #14 V1/V3; spec §11.5)
# ---------------------------------------------------------------------------

V3_VALID_LIMITATIONS = ("L_OFFLINE_CONTEXT", "L_PREVIOUS_CONTENT_UNVERIFIED")
V3_NO_NOTICES = ("N_PREVIOUS_SIG_UNVERIFIED",)


def _stored_deflate(data: bytes) -> bytes:
    """Deterministic raw DEFLATE stream built only from stored blocks.

    Using our own stored-block framing (instead of ``zlib.compress``) keeps the
    committed bytes independent of the zlib version; corrupting such a stream
    (reserved block type) still makes the decoder raise ``zlib.error`` (V1).
    """
    chunks = [data[index : index + 65535] for index in range(0, len(data), 65535)]
    if not chunks:
        chunks = [b""]
    out = bytearray()
    for index, chunk in enumerate(chunks):
        out.append(0x01 if index == len(chunks) - 1 else 0x00)
        length = len(chunk)
        out += struct.pack("<HH", length, length ^ 0xFFFF)
        out += chunk
    return bytes(out)


def _stored_entry(name: str, data: bytes) -> tuple[str, bytes, int, int, int, int]:
    return (name, data, 0, len(data), zlib.crc32(data) & 0xFFFFFFFF, _STANDARD_ATTR)


def _stored_zip_entries(
    files: dict[str, bytes],
    extra: Sequence[tuple[str, bytes, int, int, int, int]] = (),
) -> list[tuple[str, bytes, int, int, int, int]]:
    entries = [_stored_entry(name, files[name]) for name in sorted(files)]
    entries.extend(extra)
    return entries


def _deflated_zip(files: dict[str, bytes]) -> bytes:
    entries = []
    for name in sorted(files):
        data = files[name]
        entries.append(
            (name, _stored_deflate(data), 8, len(data), zlib.crc32(data) & 0xFFFFFFFF, _STANDARD_ATTR)
        )
    return _zip_declared_entries(entries)


def _chain_files_for_previous(previous_internal: dict[str, bytes]) -> dict[str, bytes]:
    previous_bytes = previous_internal["manifest.json"]
    previous_digest = recordlib.manifest_digest(previous_bytes)
    files = recordlib.build_container(
        [recordlib.key_declaration("human-1")],
        level="L0",
        created_at=recordlib.T1,
        manifest_signers=("human-1",),
        previous_manifest={"digest": previous_digest},
        previous_manifest_bytes=previous_bytes,
    )
    return wrap(files)


def _prepend_previous_directory(
    files: dict[str, bytes], previous_internal: dict[str, bytes]
) -> dict[str, bytes]:
    result = dict(files)
    result.update(
        {"previous-container/" + path: data for path, data in previous_internal.items()}
    )
    return result


def _v3_expected_container(previous_internal: dict[str, bytes]) -> dict[str, Any]:
    return {
        "level_claimed": "L0",
        "level_verified": "L0",
        "previous_manifest_digest": recordlib.manifest_digest(
            previous_internal["manifest.json"]
        ),
    }


def _previous_ignores_record_corruption_files() -> dict[str, bytes]:
    previous = _previous_container_internal()
    record_paths = sorted(path for path in previous if path.startswith("records/"))
    data = previous[record_paths[0]]
    previous[record_paths[0]] = data[: len(data) // 2] + b"\x00"
    return _prepend_previous_directory(
        _chain_files_for_previous(previous), previous
    )


declare(
    "container",
    "previous-ignores-record-corruption",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _previous_ignores_record_corruption_files(),
    args=("--keys", "@keyset", "--previous", "previous-container"),
    expected_container=_v3_expected_container(_previous_container_internal()),
    limitations=V3_VALID_LIMITATIONS,
    notices_absent=V3_NO_NOTICES,
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes="S1-FIX3 V3/§11.5: the supplied previous container is read only for "
    "its manifest.json and signatures/manifest.sig.json; one record file inside "
    "it has a changed byte (its CRC/digest no longer match). The previous "
    "content is not verified, so the link still succeeds, the container is "
    "valid and L_PREVIOUS_CONTENT_UNVERIFIED is reported. N_PREVIOUS_SIG_UNVERIFIED "
    "is not reported: the supplied previous manifest's signature was verified.",
)


def _previous_ignores_duplicate_manifest_files() -> dict[str, bytes]:
    previous = _previous_container_internal()
    entries = _stored_zip_entries(
        previous, extra=(_stored_entry("manifest.json", b"{}\n"),)
    )
    files = _chain_files_for_previous(previous)
    files["previous-container.zip"] = _zip_declared_entries(entries)
    return files


declare(
    "container",
    "previous-ignores-duplicate-manifest",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_CHAIN",),
    build=lambda case_dir: _previous_ignores_duplicate_manifest_files(),
    args=("--keys", "@keyset", "--previous", "previous-container.zip"),
    expected_container=_v3_expected_container(_previous_container_internal()),
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes="S1-FIX3 V3/§11.5: a zip previous must contain exactly one "
    "non-directory manifest.json member. This archive has two (the first is the "
    "valid one); the duplicate makes the link unreadable, so the container is "
    "invalid E_MANIFEST_CHAIN. The rest of the archive is ignored, but the two "
    "read members are not optional.",
)


def _previous_ignores_evil_path_files() -> dict[str, bytes]:
    previous = _previous_container_internal()
    entries = _stored_zip_entries(
        previous, extra=(_stored_entry("../evil.json", b"{}\n"),)
    )
    files = _chain_files_for_previous(previous)
    files["previous-container.zip"] = _zip_declared_entries(entries)
    return files


declare(
    "container",
    "previous-ignores-evil-path",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _previous_ignores_evil_path_files(),
    args=("--keys", "@keyset", "--previous", "previous-container.zip"),
    expected_container=_v3_expected_container(_previous_container_internal()),
    limitations=V3_VALID_LIMITATIONS,
    notices_absent=V3_NO_NOTICES,
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes="S1-FIX3 V3/§11.5: the zip previous contains an extra ../evil.json "
    "member. Only structure, framing and the §13 limits are applied to a zip "
    "previous; entry-name safety and duplicate-name rules are not applied to "
    "the ignored members, so the link still succeeds and the container is "
    "valid with L_PREVIOUS_CONTENT_UNVERIFIED.",
)


def _previous_ignores_extra_zip_file_files() -> dict[str, bytes]:
    previous = _previous_container_internal()
    entries = _stored_zip_entries(
        previous, extra=(_stored_entry("junk.txt", b"junk\n"),)
    )
    files = _chain_files_for_previous(previous)
    files["previous-container.zip"] = _zip_declared_entries(entries)
    return files


declare(
    "container",
    "previous-ignores-extra-zip-file",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _previous_ignores_extra_zip_file_files(),
    args=("--keys", "@keyset", "--previous", "previous-container.zip"),
    expected_container=_v3_expected_container(_previous_container_internal()),
    limitations=V3_VALID_LIMITATIONS,
    notices_absent=V3_NO_NOTICES,
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes="S1-FIX3 V3/§11.5: the zip previous contains an extra top-level "
    "junk.txt member that no manifest lists. Extra members of a supplied "
    "previous are ignored (only manifest.json and signatures/manifest.sig.json "
    "are read), so the container is valid with L_PREVIOUS_CONTENT_UNVERIFIED.",
)


def _previous_ignores_extra_directory_file_files() -> dict[str, bytes]:
    previous = _previous_container_internal()
    previous["junk.txt"] = b"junk\n"
    return _prepend_previous_directory(
        _chain_files_for_previous(_previous_container_internal()), previous
    )


declare(
    "container",
    "previous-ignores-extra-directory-file",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _previous_ignores_extra_directory_file_files(),
    args=("--keys", "@keyset", "--previous", "previous-container"),
    expected_container=_v3_expected_container(_previous_container_internal()),
    limitations=V3_VALID_LIMITATIONS,
    notices_absent=V3_NO_NOTICES,
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes="S1-FIX3 V3/§11.5: the directory previous contains an extra junk.txt "
    "file. Extra files in a supplied previous are ignored (only manifest.json "
    "and signatures/manifest.sig.json are read as regular files), so the "
    "container is valid with L_PREVIOUS_CONTENT_UNVERIFIED.",
)


def _previous_ignores_record_symlink_files() -> dict[str, bytes]:
    previous = _previous_container_internal()
    return _prepend_previous_directory(
        _chain_files_for_previous(previous), previous
    )


declare(
    "container",
    "previous-ignores-record-symlink",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _previous_ignores_record_symlink_files(),
    args=("--keys", "@keyset", "--previous", "previous-container"),
    expected_container=_v3_expected_container(_previous_container_internal()),
    limitations=V3_VALID_LIMITATIONS,
    notices_absent=V3_NO_NOTICES,
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    symlinks=(("previous-container/records/evil.json", "../manifest.json"),),
    notes="S1-FIX3 V3/§11.5: inside the directory previous, records/evil.json "
    "is a symbolic link. Only manifest.json and signatures/manifest.sig.json "
    "are read from a supplied previous and they must be regular files; record "
    "entries are not read at all, so the link succeeds and the container is "
    "valid with L_PREVIOUS_CONTENT_UNVERIFIED.",
)


def _previous_ignores_missing_record_files() -> dict[str, bytes]:
    previous = _previous_container_internal()
    record_paths = sorted(path for path in previous if path.startswith("records/"))
    for path in record_paths:
        del previous[path]
    return _prepend_previous_directory(
        _chain_files_for_previous(previous), previous
    )


declare(
    "container",
    "previous-ignores-missing-record",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _previous_ignores_missing_record_files(),
    args=("--keys", "@keyset", "--previous", "previous-container"),
    expected_container=_v3_expected_container(_previous_container_internal()),
    limitations=V3_VALID_LIMITATIONS,
    notices_absent=V3_NO_NOTICES,
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes="S1-FIX3 V3/§11.5: the directory previous is missing its record "
    "file (the manifest still lists it). The previous content is not verified "
    "— only manifest.json and signatures/manifest.sig.json are read — so the "
    "link succeeds and the container is valid with L_PREVIOUS_CONTENT_UNVERIFIED.",
)


def _previous_bad_manifest_attestation_files() -> dict[str, bytes]:
    previous = _previous_container_internal()
    previous["signatures/manifest.sig.json"] = b"this is not a manifest attestation\n"
    return _prepend_previous_directory(
        _chain_files_for_previous(previous), previous
    )


declare(
    "container",
    "previous-ignores-bad-attestation",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_CHAIN",),
    build=lambda case_dir: _previous_bad_manifest_attestation_files(),
    args=("--keys", "@keyset", "--previous", "previous-container"),
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes="S1-FIX3 V3/§11.5 (recheck2 X3 row rewritten): the supplied "
    "previous's signatures/manifest.sig.json is not valid JSON. That file is "
    "one of the two members the verifier must read to verify the previous "
    "manifest signature, so the link cannot be established and the container "
    "is invalid E_MANIFEST_CHAIN (the old behaviour silently accepted it).",
)


def _timestamped_previous_internal() -> dict[str, bytes]:
    def builder(imprint: bytes) -> list[tuple[str, bytes, str | None]]:
        return [("signatures/timestamp-1.tsr", _crafted_tsr(imprint), None)]

    return _build_timestamped_container(
        [recordlib.key_declaration("human-2")],
        builder,
        level="L2",
        created_at=recordlib.EARLY,
        manifest_signers=("human-2",),
    )


def _previous_corrupt_timestamp_content_files() -> dict[str, bytes]:
    previous = _timestamped_previous_internal()
    tsr_path = "signatures/timestamp-1.tsr"
    previous[tsr_path] = b"\x30\x00corrupted timestamp content"
    return _prepend_previous_directory(
        _chain_files_for_previous(previous), previous
    )


declare(
    "container",
    "previous-ignores-corrupt-timestamp-content",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _previous_corrupt_timestamp_content_files(),
    args=("--keys", "@keyset", "--previous", "previous-container"),
    expected_container={
        "level_claimed": "L0",
        "level_verified": "L0",
        "previous_manifest_digest": recordlib.manifest_digest(
            _timestamped_previous_internal()["manifest.json"]
        ),
    },
    limitations=V3_VALID_LIMITATIONS,
    notices_absent=V3_NO_NOTICES,
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes="S1-FIX3 V3/§11.5: the supplied directory previous has a readable "
    "manifest.json and a valid, signature-checked "
    "signatures/manifest.sig.json, but the timestamp reply content "
    "(signatures/timestamp-1.tsr) is corrupted. Attestation timestamp contents "
    "are not verified when the container is used as a previous, so the link "
    "succeeds and the container is valid with L_PREVIOUS_CONTENT_UNVERIFIED.",
)


def _previous_zip_deflate_files(*, corrupt: bool) -> dict[str, bytes]:
    previous = _previous_container_internal()
    entries = []
    for name in sorted(previous):
        data = previous[name]
        compressed = _stored_deflate(data)
        if corrupt and name == "manifest.json":
            compressed = b"\xff" + compressed[1:]
        entries.append(
            (
                name,
                compressed,
                8,
                len(data),
                zlib.crc32(data) & 0xFFFFFFFF,
                _STANDARD_ATTR,
            )
        )
    files = _chain_files_for_previous(previous)
    files["previous-container.zip"] = _zip_declared_entries(entries)
    return files


declare(
    "container",
    "previous-zip-deflate-valid",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _previous_zip_deflate_files(corrupt=False),
    args=("--keys", "@keyset", "--previous", "previous-container.zip"),
    expected_container=_v3_expected_container(_previous_container_internal()),
    limitations=V3_VALID_LIMITATIONS,
    notices_absent=V3_NO_NOTICES,
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes="S1-FIX3 V1/§11.5: the supplied previous container is a zip whose "
    "members are DEFLATE-compressed (stored-block streams). The two read "
    "members decompress correctly, so the link succeeds and the container is "
    "valid with L_PREVIOUS_CONTENT_UNVERIFIED; the previous signature is "
    "verified, so N_PREVIOUS_SIG_UNVERIFIED is not reported.",
)

declare(
    "container",
    "previous-zip-deflate-corrupt",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_CHAIN",),
    build=lambda case_dir: _previous_zip_deflate_files(corrupt=True),
    args=("--keys", "@keyset", "--previous", "previous-container.zip"),
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes="S1-FIX3 V1/§11.5 (recheck2 X1): the manifest.json member of the "
    "DEFLATE-compressed previous zip has a corrupted compressed stream; the "
    "decoder raises zlib.error, which zipread maps to ZipStructureError and the "
    "previous path maps to E_MANIFEST_CHAIN. The process must not crash. The "
    "previous identity is not established, so no L_PREVIOUS_CONTENT_UNVERIFIED "
    "and no previous_manifest_digest are reported; the target record is still "
    "processed and valid.",
)

# ---------------------------------------------------------------------------
# S1-FIX3 V6: zip version-needed and per-entry disk number start
# (decision 2026-11-11 #14 V6; spec §11.9 rule 1/3)
# ---------------------------------------------------------------------------


def _zip_version_needed_too_high() -> dict[str, bytes]:
    archive, meta = _zip_standard()
    return {"container.zip": _zip_patch(archive, meta["central_offset"] + 6, "<H", 64)}


def _zip_entry_disk_start_nonzero() -> dict[str, bytes]:
    archive, meta = _zip_standard()
    return {"container.zip": _zip_patch(archive, meta["central_offset"] + 34, "<H", 1)}


declare(
    "container",
    "zip-version-needed-too-high",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ZIP",),
    build=lambda case_dir: _zip_version_needed_too_high(),
    records=[],
    notes="S1-FIX3 V6/§11.9 rule 1: the central-directory \"version needed to "
    "extract\" is 64 while the accepted range is 20..63 (the local-header "
    "version field is not constrained). The archive is E_CONTAINER_ZIP.",
)

declare(
    "container",
    "zip-entry-disk-start-nonzero",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ZIP",),
    build=lambda case_dir: _zip_entry_disk_start_nonzero(),
    records=[],
    notes="S1-FIX3 V6/§11.9 rule 3: only single-volume archives are supported; "
    "every per-entry central-directory \"disk number start\" field must be 0. "
    "This entry's field is 1, so the archive is E_CONTAINER_ZIP.",
)

# ---------------------------------------------------------------------------
# S1-FIX3 V7: §13 limits are checked before the remaining zip structure rules
# (decision 2026-11-11 #14 V7/L7; spec §11.9/§13)
# ---------------------------------------------------------------------------


def _zip_over_limit_and_structure_violation() -> dict[str, bytes]:
    entries = _zip_declared_standard_entries()
    payload = _deflated_tiny_payload()
    for label, declared in zip(("a", "b"), _TWO_BLOB_SIZES):
        entries.append(
            ("blobs/sha256/" + label * 64, payload, 8, declared, 0, _STANDARD_ATTR)
        )
    # Eight zero bytes between the first and the second local entry: the
    # archive is over the declared-size limit AND structurally invalid.
    return {"container.zip": _zip_declared_entries(entries, gaps={0: 8})}


declare(
    "container",
    "zip-over-limit-and-structure-violation",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_SIZE",),
    build=lambda case_dir: _zip_over_limit_and_structure_violation(),
    records=[],
    notes="S1-FIX3 V7/L7/§11.9/§13: the archive both exceeds the declared "
    "uncompressed total (two 600,000,000-byte declarations) and has an 8-byte "
    "gap between local entries. The §13 entry-count/declared-total limits are "
    "checked before the remaining zip structure rules, so the container is "
    "invalid E_CONTAINER_SIZE only; the structural violation is not reported.",
)

# ---------------------------------------------------------------------------
# S1-FIX3 V2: strict DER for timestamp replies (recomputed attestation digests)
# (decision 2026-11-11 #14 V2; spec §12.2 check 1)
# ---------------------------------------------------------------------------


class _DerNode:
    __slots__ = ("tag", "content", "children", "force_long")

    def __init__(
        self, tag: int, content: bytes | None, children: list["_DerNode"] | None
    ) -> None:
        self.tag = tag
        self.content = content
        self.children = children
        self.force_long = False


def _der_read_length(data: bytes, position: int) -> tuple[int, int]:
    first = data[position]
    position += 1
    if first < 0x80:
        return first, position
    count = first & 0x7F
    if count == 0:
        raise ValueError("indefinite-length DER is not supported")
    length = int.from_bytes(data[position : position + count], "big")
    return length, position + count


def _der_parse_node(data: bytes, position: int) -> tuple[_DerNode, int]:
    tag = data[position]
    position += 1
    length, position = _der_read_length(data, position)
    end = position + length
    if end > len(data):
        raise ValueError("DER node exceeds the buffer")
    if tag & 0x20:
        children: list[_DerNode] = []
        child_position = position
        while child_position < end:
            child, child_position = _der_parse_node(data, child_position)
            children.append(child)
        if child_position != end:
            raise ValueError("DER children do not fill their parent")
        return _DerNode(tag, None, children), end
    return _DerNode(tag, data[position:end], None), end


def _der_tree(data: bytes) -> _DerNode:
    node, end = _der_parse_node(data, 0)
    if end != len(data):
        raise ValueError("trailing data after the top-level DER object")
    return node


def _der_encode_length(length: int, *, force_long: bool) -> bytes:
    if length < 0x80 and not force_long:
        return bytes([length])
    raw = length.to_bytes(max(1, (length.bit_length() + 7) // 8), "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_encode(node: _DerNode) -> bytes:
    if node.children is None:
        body = node.content if node.content is not None else b""
    else:
        body = b"".join(_der_encode(child) for child in node.children)
    # A node built by hand may carry a multi-octet identifier (high tag number).
    identifier = node.tag if isinstance(node.tag, bytes) else bytes([node.tag])
    return (
        identifier
        + _der_encode_length(len(body), force_long=node.force_long)
        + body
    )


def _der_nonminimal_length(data: bytes) -> bytes:
    """Re-encode PKIStatusInfo with a long-form length for a short body."""
    tree = _der_tree(data)
    tree.children[0].force_long = True
    return _der_encode(tree)


def _der_signed_data_version_18(data: bytes) -> bytes:
    """Change SignedData.version from 3 to 18 (same one-byte encoding)."""
    tree = _der_tree(data)
    signed_data = tree.children[1].children[1].children[0]
    version = signed_data.children[0]
    if version.tag != 0x02 or version.content != b"\x03":
        raise SystemExit("unexpected SignedData version encoding")
    version.content = b"\x12"
    return _der_encode(tree)


def _der_truncated(data: bytes) -> bytes:
    """Drop the tail so strict whole-file DER decoding fails."""
    return data[:-20]


def _der_mutated_l2_files(
    case_dir: Path, mutation: Callable[[bytes], bytes]
) -> dict[str, bytes]:
    return _crafted_l2_files(
        case_dir, tsr_factory=lambda imprint: mutation(_crafted_tsr(imprint))
    )


for _name, _mutation, _why in (
    (
        "l2-ts-der-nonminimal-length",
        _der_nonminimal_length,
        "the PKIStatusInfo length is re-encoded in long form (30 81 03) for a "
        "three-byte body: BER-valid but not minimal DER (recheck2 M3 probe shape)",
    ),
    (
        "l2-ts-der-version-invalid",
        _der_signed_data_version_18,
        "SignedData.version is 18 instead of the required 3 (recheck2 fuzz "
        "tsa#363 shape); the field is outside the CMS signature coverage",
    ),
    (
        "l2-ts-der-truncated-with-digest",
        _der_truncated,
        "the receipt bytes are truncated, so the whole file is not one complete "
        "DER TimeStampResp",
    ),
):
    declare(
        "integrity-levels",
        _name,
        "container",
        "container",
        "invalid",
        errors=("E_TS_SCHEMA",),
        build=lambda case_dir, _mutation=_mutation: _der_mutated_l2_files(
            case_dir, _mutation
        ),
        args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
        expected_container=dict(level_claimed="L2", **L2_NO_ANCHOR),
        limitations=("L_CHAIN_CLAIM_UNVERIFIED", "L_OFFLINE_CONTEXT"),
        records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
        notes="S1-FIX3 V2/§12.2 check 1: "
        + _why
        + ". The attestation timestamp digest is recomputed over the mutated "
        "bytes, so the mutation reaches DER parsing instead of stopping at "
        "E_TS_FILE. Check 1 runs before the CMS checks: the receipt is rejected "
        "with E_TS_SCHEMA at the timestamp phase (step 11), after the records "
        "were processed. An invalid receipt is not present-unverified, so "
        "L_TSA_TRUST_UNVERIFIED is not reported; the exact limitations list is "
        "[L_CHAIN_CLAIM_UNVERIFIED, L_OFFLINE_CONTEXT].",
    )

# ---------------------------------------------------------------------------
# S1-FIX3 V5: a bad public_key is structural and never governs the class
# (decision 2026-11-11 #14 V5; spec §5.3/§14.1)
# ---------------------------------------------------------------------------


def _bad_public_key_does_not_govern_files() -> dict[str, bytes]:
    files = _wrap_internal(
        recordlib.build_container(
            [
                recordlib.key_declaration(
                    "org-1",
                    record_id="org1-bad-pk-human-T0",
                    recorded_at=recordlib.T0,
                    key_type="human",
                    public_key_b64="AAAA",
                    cosigners=("human-1",),
                ),
                recordlib.key_declaration(
                    "org-1",
                    record_id="org1-org-T1",
                    recorded_at=recordlib.T1,
                    key_type="organization",
                    cosigners=("human-1",),
                ),
            ]
        )
    )
    files.update(_keyset_without("key-declared-org-1.json"))
    return files


declare(
    "key-lifecycle",
    "bad-public-key-does-not-govern",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_PUBLIC_KEY",),
    build=lambda case_dir: _bad_public_key_does_not_govern_files(),
    args=("--keys", "keyset"),
    records=(
        {
            "id": "org1-bad-pk-human-T0",
            "verdict": "invalid",
            "errors": ["E_KEY_PUBLIC_KEY"],
        },
        {"id": "org1-org-T1", "verdict": "valid", "errors": []},
    ),
    notes="S1-FIX3 V5/§5.3/§14.1 (recheck2 M2/n4): the local keyset omits "
    "org-1's declaration. The earliest context declaration (T0) claims org-1 as "
    "human but its public_key is not 32-byte base64url: public_key is a "
    "structural property, so that declaration is not structurally valid, is "
    "invalid E_KEY_PUBLIC_KEY, and never governs the class. The later T1 "
    "organization declaration (cosigned by the keyset root human-1) is "
    "structurally valid, is the governing declaration, and is valid; there is "
    "no E_KEY_CLASS_CONFLICT. A declaration with a bad public_key inside a "
    "keyset is a usage error (exit 2), which the committed vector format "
    "cannot express; it is covered by a unit test and noted in vectors/README.md.",
)

# === END CASE SECTIONS ===


# ---------------------------------------------------------------------------
# Case writing / checking
# ---------------------------------------------------------------------------


def _manifest_id_kind_mismatch_files() -> dict[str, bytes]:
    """A container whose manifest entry kind contradicts its record envelope."""
    built = recordlib.build_container(SIMPLE_RECORDS())

    def mutator(manifest: dict[str, Any]) -> dict[str, Any]:
        result = dict(manifest)
        entries = [dict(entry) for entry in result["records"]]
        entries[0]["kind"] = "weave.key.revoked"
        result["records"] = entries
        return result

    return recordlib.mutate_manifest(built, mutator, resign_with=("human-1",))


def _record_extra_files() -> dict[str, bytes]:
    """A container with one extra records/ file that the manifest does not list."""
    extra = note("container-extra")
    files = recordlib.build_container(SIMPLE_RECORDS())
    files["records/%s.json" % recordlib.record_digest(extra)[len("sha256:") :]] = canonical(
        extra
    )
    return files


def _blobs_mismatch_files() -> dict[str, bytes]:
    """A container whose blob bytes no longer match manifest.blobs."""
    files = recordlib.build_container(
        SIMPLE_RECORDS(), blobs=[(b"blob data\n", b"")]
    )
    blob_path = [path for path in files if path.startswith("blobs/sha256/")][0]
    files[blob_path] = b"tampered blob bytes\n"
    return files



def _l1_without_chain() -> dict[str, bytes]:
    """Internal container files of an L1 manifest that claims no chain at all."""
    records = SIMPLE_RECORDS()
    files: dict[str, bytes] = {}
    for record in records:
        digest_hex = recordlib.record_digest(record)[len("sha256:") :]
        files["records/%s.json" % digest_hex] = canonical(record)
    manifest_value = recordlib.build_manifest(
        records, level="L1", chain=None, chain_indices=[0]
    )
    recordlib.seal_container(files, manifest_value, manifest_signers=("human-1",))
    return files


def _l1_without_position() -> dict[str, bytes]:
    """Internal container files of an L1 manifest with one record missing chain_index."""
    built = recordlib.build_container(SIMPLE_RECORDS(), level="L1")

    def mutator(manifest: dict[str, Any]) -> dict[str, Any]:
        result = dict(manifest)
        entries = [dict(entry) for entry in result["records"]]
        entries[0].pop("chain_index", None)
        result["records"] = entries
        return result

    return recordlib.mutate_manifest(built, mutator, resign_with=("human-1",))


# ---------------------------------------------------------------------------
# S1-FIX4 (Inceptless decision 2026-11-11 #16, W1-W11). Every expected
# conclusion below is hand-written from the specification text it cites; the
# generator never imports a verifier.
# ---------------------------------------------------------------------------

FIX4_PREVIOUS_ARGS = ("--keys", "@keyset", "--previous", "previous-container")
FIX4_LINKED = ("L_KEY_TRUST_TOFU", "L_OFFLINE_CONTEXT", "L_PREVIOUS_CONTENT_UNVERIFIED")
FIX4_UNLINKED = ("L_OFFLINE_CONTEXT", "L_PREVIOUS_SIG_UNVERIFIED")
FIX4_UNLINKED_TOFU = ("L_KEY_TRUST_TOFU", "L_OFFLINE_CONTEXT", "L_PREVIOUS_SIG_UNVERIFIED")


def _w1_sign_manifest_with_derived(files: dict[str, bytes], key_name: str) -> dict[str, bytes]:
    """Replace the manifest attestation signatures by one derived-key signature."""
    private, _public, key_id = derived_key(key_name)
    digest = recordlib.manifest_digest(files["manifest.json"])
    sigfile = parse(files["signatures/manifest.sig.json"])
    sigfile["signatures"] = [
        {
            "alg": "ed25519",
            "key": key_id,
            "value": keyutil.b64url_encode(
                private.sign(recordlib.sig_message_for_manifest(digest))
            ),
        }
    ]
    files["signatures/manifest.sig.json"] = canonical(sigfile)
    return files


def _w1_build(
    records: Sequence[dict[str, Any]],
    signer: tuple[str, str],
    *,
    created_at: str,
    previous_internal: dict[str, bytes] | None = None,
) -> dict[str, bytes]:
    """Internal files of one container signed by a keyset or a derived key."""
    kind_of_signer, name = signer
    kwargs: dict[str, Any] = {}
    if previous_internal is not None:
        previous_bytes = previous_internal["manifest.json"]
        kwargs["previous_manifest"] = {
            "digest": recordlib.manifest_digest(previous_bytes)
        }
        kwargs["previous_manifest_bytes"] = previous_bytes
    files = recordlib.build_container(
        records,
        created_at=created_at,
        manifest_signers=(name,) if kind_of_signer == "keyset" else ("human-1",),
        **kwargs,
    )
    if kind_of_signer == "derived":
        _w1_sign_manifest_with_derived(files, name)
    return files


def _w1_device_declaration(
    key_name: str, record_id: str, *, recorded_at: str = recordlib.T0
) -> dict[str, Any]:
    """A device declaration owned and cosigned by the keyset root human-1 (J1 shape)."""
    return derived_declaration(
        record_id=record_id,
        key_name=key_name,
        key_type="device",
        owner="human-1",
        cosigners=("human-1",),
        recorded_at=recorded_at,
    )


def _w1_device_with_derived_owner(
    key_name: str, owner_key_name: str, record_id: str
) -> dict[str, Any]:
    """A device declaration whose owner is container-only (untrusted) human material."""
    owner_private, _owner_public, owner_id = derived_key(owner_key_name)
    private, public, key_id = derived_key(key_name)
    record = recordlib.build_record(
        kind="weave.key.declared",
        id=record_id,
        actor={"type": "device", "key": key_id},
        body={
            "algorithm": "ed25519",
            "key": key_id,
            "key_type": "device",
            "owner": owner_id,
            "public_key": keyutil.b64url_encode(public),
        },
        stage="accepted",
        recorded_at=recordlib.T0,
        origin_instance=key_id,
    )
    signatures = [
        _derived_signature(private, key_id, record),
        _derived_signature(owner_private, owner_id, record),
    ]
    signatures.sort(key=lambda entry: entry["key"])
    record["sigs"] = signatures
    return record


def _w1_device_rotation(
    old_name: str, new_name: str, record_id: str, *, recorded_at: str = recordlib.T2
) -> dict[str, Any]:
    """A rotation between two derived device keys, listing both public keys."""
    old_private, old_public, old_id = derived_key(old_name)
    new_private, new_public, new_id = derived_key(new_name)
    record = recordlib.build_record(
        kind="weave.key.rotated",
        id=record_id,
        actor={"type": "device", "key": old_id},
        body={
            "new_key": new_id,
            "new_public_key": keyutil.b64url_encode(new_public),
            "old_key": old_id,
            "old_public_key": keyutil.b64url_encode(old_public),
            "reason": "scheduled rotation",
        },
        stage="accepted",
        recorded_at=recorded_at,
        origin_instance=old_id,
    )
    signatures = [
        _derived_signature(old_private, old_id, record),
        _derived_signature(new_private, new_id, record),
    ]
    signatures.sort(key=lambda entry: entry["key"])
    record["sigs"] = signatures
    return record


def _w1_revocation(
    key_name: str, *, reason: str, effective_at: str, record_id: str
) -> dict[str, Any]:
    """A revocation of a derived key, signed by the keyset root human-1."""
    _private, _public, key_id = derived_key(key_name)
    record = recordlib.build_record(
        kind="weave.key.revoked",
        id=record_id,
        actor=recordlib.actor("human-1"),
        body={"effective_at": effective_at, "key": key_id, "reason": reason},
        stage="accepted",
        recorded_at=effective_at,
        origin_instance=key_id,
    )
    return recordlib.signed(record, "human-1")


def _w1_pair_files(
    previous: dict[str, bytes], target: dict[str, bytes]
) -> dict[str, bytes]:
    return _prepend_previous_directory(wrap(target), previous)


_W1_DEVICE = "w1-device-key"
_W1_DEVICE_ID = "key-declared-w1-device"


def _w1_j1_shape_files() -> dict[str, bytes]:
    declaration = _w1_device_declaration(_W1_DEVICE, _W1_DEVICE_ID)
    previous = _w1_build([declaration], ("derived", _W1_DEVICE), created_at=recordlib.T1)
    target = _w1_build(
        [declaration], ("derived", _W1_DEVICE), created_at=recordlib.T5,
        previous_internal=previous,
    )
    return _w1_pair_files(previous, target)


declare(
    "container",
    "previous-device-key-target-context",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _w1_j1_shape_files(),
    args=FIX4_PREVIOUS_ARGS,
    limitations=FIX4_LINKED,
    notices_absent=("N_PREVIOUS_SIG_UNVERIFIED", "N_KEY_TOFU"),
    records=({"id": _W1_DEVICE_ID, "verdict": "valid", "errors": []},),
    notes="S1-FIX4 W1/§11.5 (the Koinoweave J1 shape): both manifests are signed by "
    "a device key that the keyset does not declare; the keyset holds only its owner "
    "(human-1). The device declaration, owner-cosigned, is in the target container, "
    "so the device key is a required key of the target verification context and is "
    "trusted in the target's closure: the supplied previous's signature verifies, "
    "the link holds and the container is valid with L_PREVIOUS_CONTENT_UNVERIFIED. "
    "Both signature checks used context material (L_KEY_TRUST_TOFU); no record "
    "signature did (no N_KEY_TOFU).",
)


def _w1_declared_only_in_previous_files() -> dict[str, bytes]:
    declaration = _w1_device_declaration(_W1_DEVICE, _W1_DEVICE_ID)
    previous = _w1_build([declaration], ("derived", _W1_DEVICE), created_at=recordlib.T1)
    target = _w1_build(
        [recordlib.key_declaration("human-1")], ("keyset", "human-1"),
        created_at=recordlib.T5, previous_internal=previous,
    )
    return _w1_pair_files(previous, target)


declare(
    "container",
    "previous-key-declared-only-in-previous",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_CHAIN",),
    build=lambda case_dir: _w1_declared_only_in_previous_files(),
    args=FIX4_PREVIOUS_ARGS,
    notices=("N_PREVIOUS_SIG_UNVERIFIED",),
    limitations=FIX4_UNLINKED,
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes="S1-FIX4 W1/§11.5 rule 1: the previous manifest is signed by a device key "
    "whose declaration exists only inside the previous container. The previous "
    "container's own records are never part of the verification context, so the "
    "key is not a required key of the target context and the link fails: invalid "
    "E_MANIFEST_CHAIN. The previous signature was not re-verified, so "
    "N_PREVIOUS_SIG_UNVERIFIED/L_PREVIOUS_SIG_UNVERIFIED are reported and "
    "L_PREVIOUS_CONTENT_UNVERIFIED is not.",
)

_W1_UNTRUSTED_OWNER = "w1-untrusted-owner"
_W1_UNTRUSTED_DEVICE = "w1-untrusted-device"


def _w1_untrusted_files() -> dict[str, bytes]:
    owner = _self_attested_human_declaration(
        record_id="key-declared-w1-untrusted-owner", key_name=_W1_UNTRUSTED_OWNER
    )
    device = _w1_device_with_derived_owner(
        _W1_UNTRUSTED_DEVICE, _W1_UNTRUSTED_OWNER, "key-declared-w1-untrusted-device"
    )
    previous = _w1_build([device], ("derived", _W1_UNTRUSTED_DEVICE), created_at=recordlib.T1)
    target = _w1_build(
        [owner, device], ("keyset", "human-1"), created_at=recordlib.T5,
        previous_internal=previous,
    )
    return _w1_pair_files(previous, target)


declare(
    "container",
    "previous-key-not-trusted-in-target",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_UNTRUSTED", "E_MANIFEST_CHAIN"),
    build=lambda case_dir: _w1_untrusted_files(),
    args=FIX4_PREVIOUS_ARGS,
    notices=("N_PREVIOUS_SIG_UNVERIFIED", "N_SELF_ATTESTED_ROOT_KEY"),
    limitations=FIX4_UNLINKED_TOFU,
    records=(
        {"id": "key-declared-w1-untrusted-device", "verdict": "unverifiable", "errors": ["E_KEY_UNTRUSTED"]},
        {"id": "key-declared-w1-untrusted-owner", "verdict": "unverifiable", "errors": ["E_KEY_UNTRUSTED"]},
    ),
    notes="S1-FIX4 W1/§11.5 rule 2: the previous manifest's signing key is declared "
    "in the target container, so its signature equation verifies with context "
    "material (L_KEY_TRUST_TOFU), but the declaration's owner is a self-attested "
    "human key outside the keyset: both declarations are unverifiable "
    "E_KEY_UNTRUSTED and the signing key is not trusted in the target's final "
    "trust closure, so the link fails with E_MANIFEST_CHAIN (invalid wins).",
)

_W1_OLD = "w1-rotated-old-device"
_W1_NEW = "w1-rotated-new-device"


def _w1_rotated_files() -> dict[str, bytes]:
    old_declaration = _w1_device_declaration(_W1_OLD, "key-declared-w1-old-device")
    previous = _w1_build([old_declaration], ("derived", _W1_OLD), created_at=recordlib.T1)
    new_declaration = _w1_device_declaration(
        _W1_NEW, "key-declared-w1-new-device", recorded_at=recordlib.T2
    )
    rotation = _w1_device_rotation(_W1_OLD, _W1_NEW, "key-rotated-w1-device", recorded_at=recordlib.T3)
    target = _w1_build(
        [new_declaration, rotation], ("derived", _W1_NEW), created_at=recordlib.T5,
        previous_internal=previous,
    )
    return _w1_pair_files(previous, target)


declare(
    "container",
    "previous-rotated-old-key-links",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _w1_rotated_files(),
    args=FIX4_PREVIOUS_ARGS,
    limitations=FIX4_LINKED,
    notices_absent=("N_PREVIOUS_SIG_UNVERIFIED",),
    records=(
        {"id": "key-declared-w1-new-device", "verdict": "valid", "errors": []},
        {"id": "key-rotated-w1-device", "verdict": "valid", "errors": []},
    ),
    notes="S1-FIX4 W1/§11.5 rules 1-2: the previous manifest was signed by an old "
    "device key that has since been rotated. The target no longer carries the old "
    "key's declaration; its rotation record lists old_public_key, so the old key is "
    "a §11.3 required key of the target context, and the rotation's new key has a "
    "valid owner-cosigned declaration, so the old key is trusted in the target's "
    "closure. The link holds: valid with L_PREVIOUS_CONTENT_UNVERIFIED and "
    "L_KEY_TRUST_TOFU.",
)

_W1_ROT_X = "w1-rotation-only-x"
_W1_ROT_Y = "w1-rotation-only-y"


def _w1_rotation_material_untrusted_files() -> dict[str, bytes]:
    previous = _w1_build(
        [recordlib.key_declaration("human-2")], ("derived", _W1_ROT_X), created_at=recordlib.T1
    )
    rotation = _w1_device_rotation(_W1_ROT_X, _W1_ROT_Y, "key-rotated-w1-untrusted", recorded_at=recordlib.T3)
    target = _w1_build(
        [recordlib.key_declaration("human-1"), rotation], ("keyset", "human-1"),
        created_at=recordlib.T5, previous_internal=previous,
    )
    return _w1_pair_files(previous, target)


declare(
    "container",
    "previous-rotation-material-untrusted",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_CHAIN",),
    build=lambda case_dir: _w1_rotation_material_untrusted_files(),
    args=FIX4_PREVIOUS_ARGS,
    notices=("N_PREVIOUS_SIG_UNVERIFIED",),
    limitations=FIX4_UNLINKED_TOFU,
    records=(
        {"id": "key-declared-human-1", "verdict": "valid", "errors": []},
        {"id": "key-rotated-w1-untrusted", "verdict": "valid", "errors": []},
    ),
    notes="S1-FIX4 W1/§11.5 rule 2 (docs/open-questions.md §6 entry 24): the "
    "previous manifest is signed by key X, which the target supplies only as the "
    "old_public_key of a valid rotation X->Y. Neither X nor Y has a declaration, so "
    "the rotation's new key is not trusted and explicit rotation material alone "
    "does not make X trusted: the equation verifies with context material "
    "(L_KEY_TRUST_TOFU) but the link fails with E_MANIFEST_CHAIN.",
)

_W1_INVALID_ROT_X = "x5-invalid-rotation-x"
_W1_INVALID_ROT_Y = "x5-invalid-rotation-y"


def _x5_invalid_rotation_files() -> dict[str, bytes]:
    """Previous signed by X; the target's only X material is an invalid rotation X->Y."""
    previous = _w1_build(
        [recordlib.key_declaration("human-2")], ("derived", _W1_INVALID_ROT_X),
        created_at=recordlib.T1,
    )
    rotation = _w1_device_rotation(
        _W1_INVALID_ROT_X, _W1_INVALID_ROT_Y, "key-rotated-x5-invalid", recorded_at=recordlib.T3
    )
    _old_private, _old_public, old_id = derived_key(_W1_INVALID_ROT_X)
    # Drop the old key's signature: only the new key signs (§9.2, E_KEY_ROTATION_SIGS).
    rotation["sigs"] = [entry for entry in rotation["sigs"] if entry["key"] != old_id]
    target = _w1_build(
        [recordlib.key_declaration("human-1"), rotation], ("keyset", "human-1"),
        created_at=recordlib.T5, previous_internal=previous,
    )
    return _w1_pair_files(previous, target)


declare(
    "container",
    "previous-invalid-rotation-supplies-no-material",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_ROTATION_SIGS", "E_MANIFEST_CHAIN"),
    build=lambda case_dir: _x5_invalid_rotation_files(),
    args=FIX4_PREVIOUS_ARGS,
    notices=("N_PREVIOUS_SIG_UNVERIFIED",),
    limitations=FIX4_UNLINKED,
    records=(
        {"id": "key-declared-human-1", "verdict": "valid", "errors": []},
        {"id": "key-rotated-x5-invalid", "verdict": "invalid", "errors": ["E_KEY_ROTATION_SIGS"]},
    ),
    notes="S1-FIX5 X5 (§11.5 rule 1, §5.3; decision 2026-11-12 #1): the previous "
    "manifest is signed by key X, and the only record of the target that lists X's "
    "public key is a rotation X->Y signed by Y alone, which is invalid "
    "(E_KEY_ROTATION_SIGS). An invalid rotation record supplies no key material, so X "
    "is not a required key of the target context: the link fails with "
    "E_MANIFEST_CHAIN, and since no equation was verified with context material "
    "there is no L_KEY_TRUST_TOFU (the target manifest itself is signed by the "
    "keyset root human-1).",
)


_W1_REVOKED = "w1-retired-device"


def _w1_retired_files(*, effective_at: str) -> dict[str, bytes]:
    declaration = _w1_device_declaration(_W1_REVOKED, "key-declared-w1-retired-device")
    previous = _w1_build([declaration], ("derived", _W1_REVOKED), created_at=recordlib.T3)
    revocation = _w1_revocation(
        _W1_REVOKED, reason="retired", effective_at=effective_at,
        record_id="key-revoked-w1-retired-device",
    )
    target = _w1_build(
        [declaration, revocation], ("keyset", "human-1"), created_at=recordlib.T5,
        previous_internal=previous,
    )
    return _w1_pair_files(previous, target)


declare(
    "container",
    "previous-signing-key-retired-before-previous",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_CHAIN",),
    build=lambda case_dir: _w1_retired_files(effective_at=recordlib.T2),
    args=FIX4_PREVIOUS_ARGS,
    notices=("N_PREVIOUS_SIG_UNVERIFIED",),
    limitations=FIX4_UNLINKED_TOFU,
    records=(
        {"id": "key-declared-w1-retired-device", "verdict": "valid", "errors": []},
        {"id": "key-revoked-w1-retired-device", "verdict": "valid", "errors": []},
    ),
    notes="S1-FIX4 W1/§11.5 rule 3: the target carries a valid retired revocation of "
    "the previous manifest's signing key effective at T2, and the previous manifest "
    "claims created_at T3 (after the revocation took effect). Under §9.4, evaluated "
    "at the previous created_at, the signature is revoked, so the link fails with "
    "E_MANIFEST_CHAIN (the equation itself verified with context material: "
    "L_KEY_TRUST_TOFU).",
)

declare(
    "container",
    "previous-signing-key-retired-after-previous",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _w1_retired_files(effective_at=recordlib.T4),
    args=FIX4_PREVIOUS_ARGS,
    limitations=FIX4_LINKED,
    notices_absent=("N_PREVIOUS_SIG_UNVERIFIED",),
    records=(
        {"id": "key-declared-w1-retired-device", "verdict": "valid", "errors": []},
        {"id": "key-revoked-w1-retired-device", "verdict": "valid", "errors": []},
    ),
    notes="S1-FIX4 W1/§11.5 rule 3 (control): the same retired revocation takes "
    "effect at T4, after the previous manifest's created_at T3. A revocation that "
    "takes effect later does not affect the historical link: valid with "
    "L_PREVIOUS_CONTENT_UNVERIFIED.",
)

_W1_COMPROMISED = "w1-compromised-device"


def _w1_compromised_files(*, previous_created_at: str = recordlib.EARLY) -> dict[str, bytes]:
    """Target L2 (receipt genTime T0 rescues the device key); compromise at T1.

    Only the previous manifest's ``created_at`` varies between the X2 cases.
    """
    declaration = _w1_device_declaration(_W1_COMPROMISED, "key-declared-w1-compromised-device")
    previous = _w1_build(
        [declaration], ("derived", _W1_COMPROMISED), created_at=previous_created_at
    )
    revocation = _w1_revocation(
        _W1_COMPROMISED, reason="key-compromise", effective_at=recordlib.T1,
        record_id="key-revoked-w1-compromised-device",
    )
    previous_bytes = previous["manifest.json"]
    files = recordlib.build_container(
        [declaration, revocation],
        level="L2",
        created_at=recordlib.T5,
        manifest_signers=("human-1",),
        previous_manifest={"digest": recordlib.manifest_digest(previous_bytes)},
        previous_manifest_bytes=previous_bytes,
    )
    manifest_value = parse(files["manifest.json"])
    imprint = bytes.fromhex(
        recordlib.manifest_digest(files["manifest.json"])[len("sha256:"):]
    )
    files, _digest = _seal_with_timestamps(
        files, manifest_value, [("signatures/timestamp-1.tsr", _crafted_tsr(imprint), None)]
    )
    result = _w1_pair_files(previous, files)
    result[TSA_CERT_NAME] = TSA_CERT()
    return result


_X2_RECORDS = (
    {"id": "key-declared-w1-compromised-device", "verdict": "valid", "errors": []},
    {"id": "key-revoked-w1-compromised-device", "verdict": "valid", "errors": []},
)

declare(
    "container",
    "previous-signing-key-compromised-after-previous",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _w1_compromised_files(),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME, "--previous", "previous-container"),
    notices_absent=("N_PREVIOUS_SIG_UNVERIFIED",),
    limitations=(
        "L_CHAIN_CLAIM_UNVERIFIED", "L_KEY_TRUST_TOFU", "L_OFFLINE_CONTEXT",
        "L_PREVIOUS_CONTENT_UNVERIFIED",
    ),
    expected_container=dict(level_claimed="L2", **L2_ANCHOR),
    records=_X2_RECORDS,
    notes="S1-FIX4 W1 / S1-FIX5 X2 (§11.5 rule 3; docs/open-questions.md §6 entry 24, "
    "decision 2026-11-12 #1): the target is an L2 container whose trusted receipt "
    "(genTime T0) rescues the device declaration from a key-compromise revocation "
    "effective at T1, so both records are valid. The previous manifest, signed by the "
    "compromised key, has created_at 2025-01-01, before T1. On the previous link a "
    "key-compromise revocation is judged like a retired one, against the previous "
    "created_at: its digest is already pinned by the target's trusted signature, so a "
    "compromise that takes effect later does not reach back into the link. The link "
    "holds (L_PREVIOUS_CONTENT_UNVERIFIED; the equation used context material, "
    "L_KEY_TRUST_TOFU), the timestamp phase runs and the receipt is verified: valid (a claimed L2 chain is never recomputed offline: L_CHAIN_CLAIM_UNVERIFIED).",
)

for _name, _created_at, _relation in (
    ("previous-signing-key-compromised-at-previous", recordlib.T1,
     "equals the compromise time T1"),
    ("previous-signing-key-compromised-before-previous", recordlib.T2,
     "is T2, after the compromise time T1"),
):
    declare(
        "container",
        _name,
        "container",
        "container",
        "invalid",
        errors=("E_MANIFEST_CHAIN",),
        build=lambda case_dir, _created_at=_created_at: _w1_compromised_files(
            previous_created_at=_created_at
        ),
        args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME, "--previous", "previous-container"),
        notices=("N_PREVIOUS_SIG_UNVERIFIED",),
        limitations=("L_CHAIN_CLAIM_UNVERIFIED", "L_KEY_TRUST_TOFU", "L_OFFLINE_CONTEXT", "L_PREVIOUS_SIG_UNVERIFIED"),
        expected_container={"level_claimed": "L2", "anchor_verified": False, "timestamps": []},
        records=_X2_RECORDS,
        notes="S1-FIX5 X2 (§11.5 rule 3; docs/open-questions.md §6 entry 24, decision "
        "2026-11-12 #1): the same target as previous-signing-key-compromised-after-"
        "previous (its receipt rescues both records), but the previous manifest's "
        "created_at " + _relation + ". On the previous link a key-compromise "
        "revocation is judged against the previous created_at exactly like a retired "
        "one: created_at >= T breaks the link, E_MANIFEST_CHAIN (the equation itself "
        "verified with context material: L_KEY_TRUST_TOFU). The pipeline stops at step "
        "(10): container.timestamps is [] and anchor_verified is false.",
    )


# ---------------------------------------------------------------------------
# S1-FIX4 W2: §11.9 rule 4 applies to every entry of a supplied previous zip
# ---------------------------------------------------------------------------


def _w2_central_offsets(archive: bytes) -> list[int]:
    """Offsets of the central-directory records of a plain (non-ZIP64) archive."""
    eocd = len(archive) - 22
    count = struct.unpack_from("<H", archive, eocd + 10)[0]
    position = struct.unpack_from("<I", archive, eocd + 16)[0]
    offsets = []
    for _ in range(count):
        offsets.append(position)
        name_length, extra_length, comment_length = struct.unpack_from(
            "<HHH", archive, position + 28
        )
        position += 46 + name_length + extra_length + comment_length
    return offsets


def _w2_previous_zip(variant: str) -> bytes:
    internal = _previous_container_internal()
    names = sorted(internal)
    record_index = next(index for index, name in enumerate(names) if name.startswith("records/"))
    entries = [_stored_entry(name, internal[name]) for name in names]
    if variant == "directory-with-data":
        data = b"xy"
        entries.append(
            ("previous/", data, 0, len(data), zlib.crc32(data) & 0xFFFFFFFF, _STANDARD_ATTR)
        )
        return _zip_declared_entries(entries)
    archive = bytearray(_zip_declared_entries(entries))
    central = _w2_central_offsets(bytes(archive))[record_index]
    if variant == "dos-directory-attribute":
        attr = struct.unpack_from("<I", archive, central + 38)[0]
        struct.pack_into("<I", archive, central + 38, attr | 0x10)
    elif variant == "encrypted":
        local = struct.unpack_from("<I", archive, central + 42)[0]
        flags = struct.unpack_from("<H", archive, central + 8)[0]
        struct.pack_into("<H", archive, central + 8, flags | 0x0001)
        struct.pack_into("<H", archive, local + 6, flags | 0x0001)
    else:  # pragma: no cover - defensive
        raise SystemExit("unknown W2 variant %r" % (variant,))
    return bytes(archive)


for _variant, _what in (
    ("directory-with-data", "an extra entry named previous/ (a directory name) that carries two data bytes"),
    ("dos-directory-attribute", "the records/ entry carries the DOS directory attribute in the central directory while holding data"),
    ("encrypted", "the records/ entry has the encryption flag set in both its local header and the central directory"),
):
    declare(
        "container",
        "previous-zip-rule4-" + _variant,
        "container",
        "container",
        "invalid",
        errors=("E_MANIFEST_CHAIN",),
        build=lambda case_dir, _variant=_variant: {
            **_chain_files_for_previous(_previous_container_internal()),
            "previous-container.zip": _w2_previous_zip(_variant),
        },
        args=("--keys", "@keyset", "--previous", "previous-container.zip"),
        notices=("N_PREVIOUS_SIG_UNVERIFIED",),
        limitations=FIX4_UNLINKED,
        records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
        notes="S1-FIX4 W2/§11.5/§11.9 rule 4: in the supplied previous zip, "
        + _what
        + ". That entry is not one of the two read members, but rules 1-4 of §11.9 "
        "apply to the framing of the whole archive, every entry included, so the "
        "previous is not a usable link: invalid E_MANIFEST_CHAIN (the same archive "
        "as a target container would be E_CONTAINER_ZIP).",
    )

# ---------------------------------------------------------------------------
# S1-FIX4 W5: the container pipeline stops at the failing stage
# ---------------------------------------------------------------------------


def _w5_target_with_previous(mutator: Callable[[dict[str, bytes]], None] | None = None,
                             previous: dict[str, bytes] | None = None) -> dict[str, bytes]:
    previous_internal = previous if previous is not None else _previous_container_internal()
    target = recordlib.build_container(
        [recordlib.key_declaration("human-1")],
        created_at=recordlib.T1,
        manifest_signers=("human-1",),
        previous_manifest={"digest": recordlib.manifest_digest(_previous_container_internal()["manifest.json"])},
        previous_manifest_bytes=_previous_container_internal()["manifest.json"],
    )
    if mutator is not None:
        mutator(target)
    return _prepend_previous_directory(wrap(target), previous_internal)


def _w5_drop_record(files: dict[str, bytes]) -> None:
    for path in [path for path in files if path.startswith("records/")]:
        del files[path]


_W5_EXTRA_BLOB = b"an unlisted blob\n"


def _w5_extra_blob(files: dict[str, bytes]) -> None:
    files["blobs/sha256/" + hashlib.sha256(_W5_EXTRA_BLOB).hexdigest()] = _W5_EXTRA_BLOB


def _w5_bad_signature_previous() -> dict[str, bytes]:
    previous = _previous_container_internal()
    sigfile = parse(previous["signatures/manifest.sig.json"])
    entry = sigfile["signatures"][0]
    entry["value"] = keyutil.b64url_encode(_tampered_signature_value(entry["value"]))
    previous["signatures/manifest.sig.json"] = canonical(sigfile)
    return previous


def _w5_embedded_mismatch(files: dict[str, bytes]) -> None:
    other = recordlib.build_container(
        [recordlib.key_declaration("human-2")],
        created_at=recordlib.T6,
        manifest_signers=("human-2",),
    )["manifest.json"]
    files["previous/manifest.json"] = other


declare(
    "container",
    "previous-not-read-after-listing-failure",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_RECORD_MISSING",),
    build=lambda case_dir: _w5_target_with_previous(_w5_drop_record),
    args=FIX4_PREVIOUS_ARGS,
    notices=("N_PREVIOUS_SIG_UNVERIFIED",),
    limitations=FIX4_UNLINKED,
    records=[],
    notes="S1-FIX4 W5/§14.5: the target's only record file is missing, an invalid "
    "error at step (7). The pipeline stops there: step (10) never runs, the valid "
    "supplied previous is never read, so L_PREVIOUS_CONTENT_UNVERIFIED is not "
    "reported and the previous signature counts as not re-verified "
    "(N_PREVIOUS_SIG_UNVERIFIED, L_PREVIOUS_SIG_UNVERIFIED).",
)

declare(
    "container",
    "previous-not-read-after-blob-failure",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_BLOB",),
    build=lambda case_dir: _w5_target_with_previous(_w5_extra_blob),
    args=FIX4_PREVIOUS_ARGS,
    notices=("N_PREVIOUS_SIG_UNVERIFIED",),
    limitations=FIX4_UNLINKED,
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes="S1-FIX4 W5/§14.5: the target carries an unlisted blob file, an invalid "
    "error at step (9). The record phase already ran (its verdict is reported), but "
    "the pipeline stops at step (9): the valid supplied previous is never read, so "
    "L_PREVIOUS_CONTENT_UNVERIFIED is not reported.",
)

declare(
    "container",
    "previous-bad-signature-after-blob-failure",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_BLOB",),
    build=lambda case_dir: _w5_target_with_previous(
        _w5_extra_blob, previous=_w5_bad_signature_previous()
    ),
    args=FIX4_PREVIOUS_ARGS,
    notices=("N_PREVIOUS_SIG_UNVERIFIED",),
    limitations=FIX4_UNLINKED,
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes="S1-FIX4 W5/§14.5: as previous-not-read-after-blob-failure, but the "
    "supplied previous's manifest signature is also broken. Step (10) does not run "
    "after the step-(9) error, so only E_MANIFEST_BLOB is reported, never "
    "E_MANIFEST_CHAIN.",
)

declare(
    "container",
    "previous-embedded-mismatch-supplied-verified",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_CHAIN",),
    build=lambda case_dir: _w5_target_with_previous(_w5_embedded_mismatch),
    args=FIX4_PREVIOUS_ARGS,
    limitations=("L_OFFLINE_CONTEXT", "L_PREVIOUS_CONTENT_UNVERIFIED"),
    notices_absent=("N_PREVIOUS_SIG_UNVERIFIED",),
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes="S1-FIX4 W5/§11.5 (order inside step (10)): the embedded "
    "previous/manifest.json is another manifest whose digest does not match "
    "previous_manifest.digest, while the supplied previous is the right one with a "
    "valid signature. Step (10) reads and verifies the supplied previous first, so "
    "L_PREVIOUS_CONTENT_UNVERIFIED is reported (one criterion) and the "
    "*_PREVIOUS_SIG_UNVERIFIED pair is not; the stage then reports its first "
    "failing check, the embedded digest mismatch: E_MANIFEST_CHAIN.",
)


def _w5_l2_blob_failure_files(case_dir: Path) -> dict[str, bytes]:
    files = _crafted_l2_files(case_dir, trust_name=None)
    files["container/blobs/sha256/" + hashlib.sha256(_W5_EXTRA_BLOB).hexdigest()] = _W5_EXTRA_BLOB
    return files


declare(
    "container",
    "timestamps-not-run-after-blob-failure",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_BLOB",),
    build=_w5_l2_blob_failure_files,
    args=("--keys", "@keyset"),
    expected_container={"level_claimed": "L2", "anchor_verified": False, "timestamps": []},
    limitations=("L_CHAIN_CLAIM_UNVERIFIED", "L_OFFLINE_CONTEXT"),
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes="S1-FIX4 W5/§14.5/§14.6: an L2 container with one well-formed receipt and "
    "no --tsa-trust (which alone would be E_TS_UNTRUSTED with "
    "L_TSA_TRUST_UNVERIFIED) also carries an unlisted blob, an invalid error at "
    "step (9). The timestamp phase (step 11) does not run: no E_TS_UNTRUSTED, no "
    "L_TSA_TRUST_UNVERIFIED, container.timestamps is [] and anchor_verified false.",
)

# ---------------------------------------------------------------------------
# S1-FIX4 W7: the zip check order (locate, parse, limits, remaining rules)
# ---------------------------------------------------------------------------


def _w7_over_limit_entries(*, directory_with_data: bool = False) -> list[tuple[str, bytes, int, int, int, int]]:
    entries = _zip_declared_standard_entries()
    payload = _deflated_tiny_payload()
    for label, declared in zip(("a", "b"), _TWO_BLOB_SIZES):
        entries.append(("blobs/sha256/" + label * 64, payload, 8, declared, 0, _STANDARD_ATTR))
    if directory_with_data:
        data = b"xy"
        entries.append(("readable/", data, 0, len(data), zlib.crc32(data) & 0xFFFFFFFF, _STANDARD_ATTR))
    return entries


def _w7_archive(variant: str) -> bytes:
    if variant == "directory-with-data":
        return _zip_declared_entries(_w7_over_limit_entries(directory_with_data=True))
    archive = bytearray(_zip_declared_entries(_w7_over_limit_entries()))
    first_central = _w2_central_offsets(bytes(archive))[0]
    if variant == "version-needed":
        struct.pack_into("<H", archive, first_central + 6, 64)
    elif variant == "disk-start":
        struct.pack_into("<H", archive, first_central + 34, 1)
    elif variant == "method":
        struct.pack_into("<H", archive, first_central + 10, 99)
    elif variant == "comment":
        comment = b"an archive comment"
        struct.pack_into("<H", archive, len(archive) - 2, len(comment))
        archive += comment
    elif variant == "prefix":
        # One leading byte with every offset shifted to match (the shape of a
        # self-extracting stub): the central directory still parses, so only
        # the phase-1 rule "a non-empty archive starts with a local header at
        # offset 0" rejects it.
        for central in _w2_central_offsets(bytes(archive)):
            local = struct.unpack_from("<I", archive, central + 42)[0]
            struct.pack_into("<I", archive, central + 42, local + 1)
        cd_offset = struct.unpack_from("<I", archive, len(archive) - 6)[0]
        struct.pack_into("<I", archive, len(archive) - 6, cd_offset + 1)
        archive = bytearray(b"\x00") + archive
    else:  # pragma: no cover - defensive
        raise SystemExit("unknown W7 variant %r" % (variant,))
    return bytes(archive)


for _variant, _code, _what in (
    ("version-needed", "E_CONTAINER_SIZE", "the first central-directory record's version needed to extract is 64 (a phase-4 rule)"),
    ("disk-start", "E_CONTAINER_SIZE", "the first central-directory record's disk number start is 1 (a phase-4 rule)"),
    ("method", "E_CONTAINER_SIZE", "the first central-directory record names compression method 99 (a phase-4 rule)"),
    ("comment", "E_CONTAINER_SIZE", "the end-of-central-directory record carries a non-empty archive comment (a phase-4 rule)"),
    ("directory-with-data", "E_CONTAINER_SIZE", "an entry named readable/ (a directory name) carries data (rule 4, a phase-4 rule)"),
    ("prefix", "E_CONTAINER_ZIP", "one byte precedes the first local file header while every offset is shifted to match, so the central directory parses but the archive fails phase 1 (a non-empty archive starts with a local header at offset 0) before the limits are reached"),
):
    declare(
        "container",
        "zip-over-limit-and-" + _variant,
        "container",
        "container.zip",
        "invalid",
        errors=(_code,),
        build=lambda case_dir, _variant=_variant: {"container.zip": _w7_archive(_variant)},
        records=[],
        notes="S1-FIX4 W7/§11.9 (order of the zip checks): the archive declares two "
        "600,000,000-byte blobs, above MAX_CONTAINER_UNCOMPRESSED_BYTES, and "
        + _what
        + ". Phases run locate -> parse central directory -> §13 limits -> remaining "
        "rules, so the container is invalid "
        + _code
        + " only.",
    )

# ---------------------------------------------------------------------------
# S1-FIX4 W9: the supplied-previous core checks pinned by vectors
# ---------------------------------------------------------------------------


def _w9_previous(variant: str) -> dict[str, bytes]:
    previous = _previous_container_internal()
    if variant == "signature-invalid":
        return _w5_bad_signature_previous()
    if variant == "attestation-digest-mismatch":
        sigfile = parse(previous["signatures/manifest.sig.json"])
        sigfile["digest"] = "sha256:" + "5a" * 32
        previous["signatures/manifest.sig.json"] = canonical(sigfile)
        return previous
    if variant == "attestation-symlink":
        previous["signatures/attestation-copy.json"] = previous.pop(
            "signatures/manifest.sig.json"
        )
        return previous
    raise SystemExit("unknown W9 variant %r" % (variant,))  # pragma: no cover


for _variant, _what, _links in (
    ("signature-invalid", "the attestation's ed25519 signature value is altered (one bit), so it does not verify over the previous manifest digest", ()),
    ("attestation-digest-mismatch", "the attestation's digest member names another manifest digest, while the signature still verifies over the real one", ()),
    ("attestation-symlink", "signatures/manifest.sig.json is a symbolic link to a valid attestation file in the same directory, not a regular file", (("previous-container/signatures/manifest.sig.json", "attestation-copy.json"),)),
):
    declare(
        "container",
        "previous-" + _variant,
        "container",
        "container",
        "invalid",
        errors=("E_MANIFEST_CHAIN",),
        build=lambda case_dir, _variant=_variant: _prepend_previous_directory(
            _chain_files_for_previous(_previous_container_internal()), _w9_previous(_variant)
        ),
        args=FIX4_PREVIOUS_ARGS,
        notices=("N_PREVIOUS_SIG_UNVERIFIED",),
        limitations=FIX4_UNLINKED,
        records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
        symlinks=_links,
        notes="S1-FIX4 W9/§11.5: in the supplied directory previous, "
        + _what
        + ". The link fails: invalid E_MANIFEST_CHAIN, the records are processed as "
        "usual and the previous signature counts as not re-verified.",
    )

# ---------------------------------------------------------------------------
# S1-FIX4 W3/W6: check 1 is a real DER check; the complete check order
# ---------------------------------------------------------------------------


def _w3_signed_data(tree: _DerNode) -> _DerNode:
    return tree.children[1].children[1].children[0]


def _w3_signer_info(tree: _DerNode) -> _DerNode:
    signed_data = _w3_signed_data(tree)
    return signed_data.children[-1].children[0]


def _w3_certificates(tree: _DerNode) -> _DerNode:
    for child in _w3_signed_data(tree).children:
        if child.tag == 0xA0:
            return child
    raise SystemExit("token has no certificates")


def _w3_node(tag: int, *, content: bytes | None = None, children: list[_DerNode] | None = None) -> _DerNode:
    return _DerNode(tag, content, children)


def _w3_oid(dotted: str) -> _DerNode:
    parts = [int(part) for part in dotted.split(".")]
    body = bytearray([40 * parts[0] + parts[1]])
    for value in parts[2:]:
        groups = []
        while True:
            groups.append(value & 0x7F)
            value >>= 7
            if not value:
                break
        for index, group in enumerate(reversed(groups)):
            body.append(group | (0x80 if index < len(groups) - 1 else 0))
    return _w3_node(0x06, content=bytes(body))


def _w3_int(value: int) -> _DerNode:
    return _w3_node(0x02, content=value.to_bytes(1, "big"))


def _w3_attribute(oid: str, values: list[_DerNode]) -> _DerNode:
    return _w3_node(0x30, children=[_w3_oid(oid), _w3_node(0x31, children=values)])


def _w3_sorted(nodes: list[_DerNode], *, reverse: bool) -> list[_DerNode]:
    ordered = sorted(nodes, key=_der_encode)
    if _der_encode(ordered[0]) == _der_encode(ordered[-1]):
        raise SystemExit("W3 SET OF fixture needs distinct components")
    return list(reversed(ordered)) if reverse else ordered


def _w3_digest_algorithms(tree: _DerNode, *, reverse: bool) -> None:
    algorithms = _w3_signed_data(tree).children[1]
    sha256 = algorithms.children[0]
    sha512 = _der_tree(_der_encode(sha256))
    oid = sha512.children[0]
    oid.content = oid.content[:-1] + b"\x03"
    algorithms.children = _w3_sorted([sha256, sha512], reverse=reverse)


def _w3_certificate_set(tree: _DerNode, *, reverse: bool) -> None:
    certificates = _w3_certificates(tree)
    extra = _der_tree(_crafted_certificate("wrong-anchor")[0])
    certificates.children = _w3_sorted(certificates.children + [extra], reverse=reverse)


def _w3_crls(tree: _DerNode, *, reverse: bool) -> None:
    signed_data = _w3_signed_data(tree)
    others = [
        _w3_node(0xA1, children=[_w3_oid("1.2.3.4.7.%d" % index), _w3_node(0x05, content=b"")])
        for index in (1, 2)
    ]
    crls = _w3_node(0xA1, children=_w3_sorted(others, reverse=reverse))
    position = next(index for index, child in enumerate(signed_data.children) if child.tag == 0xA0)
    signed_data.children.insert(position + 1, crls)


def _w3_unsigned_attrs(tree: _DerNode, attributes: list[_DerNode]) -> None:
    _w3_signer_info(tree).children.append(_w3_node(0xA1, children=attributes))


def _w3_two_unsigned(tree: _DerNode, *, reverse: bool) -> None:
    attributes = [_w3_attribute("1.2.3.4.8.%d" % index, [_w3_int(index)]) for index in (1, 2)]
    _w3_unsigned_attrs(tree, _w3_sorted(attributes, reverse=reverse))


def _w3_attr_values(tree: _DerNode, *, reverse: bool) -> None:
    values = _w3_sorted([_w3_int(1), _w3_int(2)], reverse=reverse)
    _w3_unsigned_attrs(tree, [_w3_attribute("1.2.3.4.8.3", values)])


def _w3_opaque_set(tree: _DerNode, *, reverse: bool) -> None:
    inner = _w3_node(0x31, children=_w3_sorted([_w3_int(1), _w3_int(2)], reverse=reverse))
    _w3_unsigned_attrs(tree, [_w3_attribute("1.2.3.4.8.4", [inner])])


def _w3_signed_attrs_unsorted(tree: _DerNode) -> None:
    signed_attrs = next(child for child in _w3_signer_info(tree).children if child.tag == 0xA0)
    signed_attrs.children = _w3_sorted(signed_attrs.children, reverse=True)


def _w3_rdn_certificate(*, reverse: bool) -> _DerNode:
    """The wrong-anchor certificate with a two-attribute subject RDN (never verified)."""
    certificate = _der_tree(_crafted_certificate("wrong-anchor")[0])
    tbs = certificate.children[0]
    subject = tbs.children[5]
    rdn = subject.children[0]
    organisation = _w3_node(
        0x30,
        children=[_w3_oid("2.5.4.10"), _w3_node(0x0C, content=b"Hyphaweave test")],
    )
    rdn.children = _w3_sorted(rdn.children + [organisation], reverse=reverse)
    return certificate


def _w3_rdn(tree: _DerNode, *, reverse: bool) -> None:
    certificates = _w3_certificates(tree)
    certificates.children = _w3_sorted(
        certificates.children + [_w3_rdn_certificate(reverse=reverse)], reverse=False
    )


def _w3_tst_info_edit(tree: _DerNode, edit: Callable[[_DerNode], None]) -> None:
    encapsulated = _w3_signed_data(tree).children[2]
    octets = encapsulated.children[1].children[0]
    tst_info = _der_tree(octets.content)
    edit(tst_info)
    octets.content = _der_encode(tst_info)


def _w3_tst_insert_ordering(value: bytes) -> Callable[[_DerNode], None]:
    def edit(tst_info: _DerNode) -> None:
        # TSTInfo: version, policy, messageImprint, serialNumber, genTime, ...
        tst_info.children.insert(5, _w3_node(0x01, content=value))

    return edit


def _w3_tst_serial_nonminimal(tst_info: _DerNode) -> None:
    serial = tst_info.children[3]
    if serial.tag != 0x02 or serial.content[0] >= 0x80:
        raise SystemExit("unexpected TSTInfo serialNumber encoding")
    serial.content = b"\x00" + serial.content


def _w3_tst_accuracy_millis_nonminimal(tst_info: _DerNode) -> None:
    accuracy = tst_info.children[5]
    if accuracy.tag != 0x30:
        raise SystemExit("unexpected TSTInfo accuracy position")
    millis = next(child for child in accuracy.children if child.tag == 0x80)
    millis.content = b"\x00" + millis.content


def _w3_indefinite(data: bytes) -> bytes:
    """Re-encode the outer TimeStampResp SEQUENCE with the BER indefinite form."""
    tree = _der_tree(data)
    body = b"".join(_der_encode(child) for child in tree.children)
    return b"\x30\x80" + body + b"\x00\x00"


def _w3_tree_mutation(mutate_tree: Callable[[_DerNode], None]) -> Callable[[bytes], bytes]:
    def mutation(data: bytes) -> bytes:
        tree = _der_tree(data)
        mutate_tree(tree)
        return _der_encode(tree)

    return mutation


def _w3_signer_info_version_2(tree: _DerNode) -> None:
    version = _w3_signer_info(tree).children[0]
    if version.content != b"\x01":
        raise SystemExit("unexpected SignerInfo version encoding")
    version.content = b"\x02"


def _x7_signer_certificate(tree: _DerNode) -> _DerNode:
    """The signer certificate of a crafted receipt (its only certificate)."""
    certificates = _w3_certificates(tree)
    if len(certificates.children) != 1:
        raise SystemExit("expected exactly the signer certificate")
    return certificates.children[0]


def _x7_signer_certificate_version_74(tree: _DerNode) -> None:
    """X7/M3: the signer certificate's TBSCertificate version is 74 (1e)."""
    version = _x7_signer_certificate(tree).children[0].children[0].children[0]
    if version.tag != 0x02 or version.content != b"\x02":
        raise SystemExit("unexpected certificate version encoding")
    version.content = b"\x4a"


def _x7_signer_extension_value_nonminimal(tree: _DerNode) -> None:
    """X7/M3: the signer certificate's basicConstraints value uses a long-form length."""
    tbs = _x7_signer_certificate(tree).children[0]
    extensions = next(child for child in tbs.children if child.tag == 0xA3).children[0]
    value = extensions.children[0].children[-1]
    if value.tag != 0x04:
        raise SystemExit("unexpected extension value encoding")
    inner = _der_tree(value.content)
    inner.force_long = True
    value.content = _der_encode(inner)


_W3_SCHEMA_EXPECTED = dict(
    errors=("E_TS_SCHEMA",),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container={
        "level_claimed": "L2",
        "level_verified": "L0",
        "anchor_verified": False,
        "timestamps": [
            {"index": 0, "path": "signatures/timestamp-1.tsr", "state": "invalid", "gen_time": None}
        ],
    },
    limitations=("L_CHAIN_CLAIM_UNVERIFIED", "L_OFFLINE_CONTEXT"),
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
)

_W3_WRONG_IMPRINT = b"\x5a" * 32

for _name, _mutation, _factory_kwargs, _why in (
    ("l2-ts-der-setof-digest-algorithms-unsorted",
     _w3_tree_mutation(lambda tree: _w3_digest_algorithms(tree, reverse=True)), {},
     "SignedData.digestAlgorithms (a universal SET OF) lists sha512 before sha256, which is not DER order (1a and 1c)"),
    ("l2-ts-der-setof-certificates-unsorted",
     _w3_tree_mutation(lambda tree: _w3_certificate_set(tree, reverse=True)), {},
     "SignedData.certificates ([0] IMPLICIT SET OF) carries the signer certificate and a second certificate out of DER order; only the schema re-encoding (1c) can see this implicitly tagged SET OF"),
    ("l2-ts-der-setof-crls-unsorted",
     _w3_tree_mutation(lambda tree: _w3_crls(tree, reverse=True)), {},
     "SignedData.crls ([1] IMPLICIT SET OF) carries two otherRevocationInfo entries out of DER order (1c)"),
    ("l2-ts-der-setof-signed-attrs-unsorted",
     _w3_tree_mutation(_w3_signed_attrs_unsorted), {},
     "SignerInfo.signedAttrs ([0] IMPLICIT SET OF) lists its attributes in descending instead of ascending DER order (1c)"),
    ("l2-ts-der-setof-unsigned-attrs-unsorted",
     _w3_tree_mutation(lambda tree: _w3_two_unsigned(tree, reverse=True)), {},
     "SignerInfo.unsignedAttrs ([1] IMPLICIT SET OF, outside the CMS signature) lists two attributes out of DER order (1c)"),
    ("l2-ts-der-setof-attr-values-unsorted",
     _w3_tree_mutation(lambda tree: _w3_attr_values(tree, reverse=True)), {},
     "an unsigned attribute's attrValues SET OF lists INTEGER 2 before INTEGER 1 (1a and 1c)"),
    ("l2-ts-der-setof-rdn-unsorted",
     _w3_tree_mutation(lambda tree: _w3_rdn(tree, reverse=True)), {},
     "a second, non-signer certificate's subject RelativeDistinguishedName (a SET OF AttributeTypeAndValue) is out of DER order"),
    ("l2-ts-der-setof-opaque-unsorted",
     _w3_tree_mutation(lambda tree: _w3_opaque_set(tree, reverse=True)), {},
     "the value of an unregistered unsigned attribute (type unknown to the verifier) is a universal SET whose INTEGER components are out of DER order; only the universal-rule scan (1a) can see inside a value of unknown type"),
    ("l2-ts-der-indefinite-length",
     _w3_indefinite, {},
     "the outer TimeStampResp SEQUENCE uses the BER indefinite length form (30 80 ... 00 00)"),
    ("l2-ts-der-trailing-byte",
     lambda data: data + b"\x00", {},
     "one byte follows the complete TimeStampResp, so the file is not exactly one DER object"),
    ("l2-ts-der-boolean-not-ff",
     _w3_tree_mutation(lambda tree: _w3_tst_info_edit(tree, _w3_tst_insert_ordering(b"\x01"))), {},
     "the TSTInfo carries ordering TRUE encoded as 0x01 instead of 0xFF (check 2 applies 1a-1c to the TSTInfo)"),
    ("l2-ts-der-integer-nonminimal",
     _w3_tree_mutation(lambda tree: _w3_tst_info_edit(tree, _w3_tst_serial_nonminimal)), {},
     "the TSTInfo serialNumber INTEGER carries a redundant leading 0x00 octet"),
    ("l2-ts-der-default-encoded",
     _w3_tree_mutation(lambda tree: _w3_tst_info_edit(tree, _w3_tst_insert_ordering(b"\x00"))), {},
     "the TSTInfo explicitly encodes ordering FALSE, its DEFAULT value, which DER omits; only the schema re-encoding of the TSTInfo (check 2 / 1c) can see this"),
    ("l2-ts-der-implicit-integer-nonminimal",
     _w3_tree_mutation(lambda tree: _w3_tst_info_edit(tree, _w3_tst_accuracy_millis_nonminimal)), {"accuracy": (1, 5, None)},
     "the TSTInfo accuracy.millis ([0] IMPLICIT INTEGER) is encoded with a redundant leading 0x00 octet; the context tag hides the INTEGER from the universal scan, the schema re-encoding (1c) rebuilds it"),
    ("l2-ts-signer-info-version-and-imprint",
     _w3_tree_mutation(_w3_signer_info_version_2), {"imprint_bytes": _W3_WRONG_IMPRINT},
     "SignerInfo.version is 2 (check 1) and messageImprint.hashedMessage is also wrong (check 4); W6: only the first failing check is reported, E_TS_SCHEMA, never E_TS_IMPRINT"),
    ("l2-ts-certificate-undecodable",
     _w3_tree_mutation(_x7_signer_certificate_version_74), {"imprint_bytes": _W3_WRONG_IMPRINT},
     "the signer certificate has TBSCertificate version 74, which does not decode as an X.509 certificate (1e; since S1-FIX5 X7/M3 1e decodes the signer certificate only), and the imprint is also wrong; W6: check 1 precedes check 4, so E_TS_SCHEMA"),
):
    declare(
        "integrity-levels",
        _name,
        "container",
        "container",
        "invalid",
        build=lambda case_dir, _mutation=_mutation, _factory_kwargs=_factory_kwargs: _crafted_l2_files(
            case_dir,
            tsr_factory=lambda imprint: _mutation(_crafted_tsr(imprint, **_factory_kwargs)),
        ),
        notes="S1-FIX4 W3/W6/§12.2 check 1: "
        + _why
        + ". The attestation digest is computed over the mutated bytes, so the "
        "receipt reaches decoding; check 1 completes before any later check, so the "
        "receipt is invalid with E_TS_SCHEMA and gen_time null, after the records "
        "were processed.",
        **_W3_SCHEMA_EXPECTED,
    )


def _w3_sorted_control(tree: _DerNode) -> None:
    _w3_digest_algorithms(tree, reverse=False)
    _w3_certificate_set(tree, reverse=False)
    _w3_crls(tree, reverse=False)
    attributes = [_w3_attribute("1.2.3.4.8.%d" % index, [_w3_int(index)]) for index in (1, 2)]
    attributes.append(_w3_attribute("1.2.3.4.8.3", _w3_sorted([_w3_int(1), _w3_int(2)], reverse=False)))
    attributes.append(
        _w3_attribute(
            "1.2.3.4.8.4",
            [_w3_node(0x31, children=_w3_sorted([_w3_int(1), _w3_int(2)], reverse=False))],
        )
    )
    _w3_unsigned_attrs(tree, _w3_sorted(attributes, reverse=False))


declare(
    "integrity-levels",
    "l2-ts-der-setof-sorted-control",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _crafted_l2_files(
        case_dir,
        tsr_factory=lambda imprint: _w3_tree_mutation(_w3_sorted_control)(_crafted_tsr(imprint)),
    ),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container=dict(level_claimed="L2", **L2_ANCHOR),
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes="S1-FIX4 W3/§12.2 check 1 (control): the receipt carries two digest "
    "algorithms, two certificates, two otherRevocationInfo entries and four "
    "unregistered unsigned attributes (one with two values, one whose value is a "
    "universal SET of unknown type), every SET OF in ascending DER order. Strict "
    "DER accepts it: the receipt verifies against the anchor, anchor_verified is "
    "true and the container is valid.",
)


def _w6_renewal_broken_with_schema_files(case_dir: Path) -> dict[str, bytes]:
    def builder(imprint: bytes) -> list[tuple[str, bytes, str | None]]:
        first = _crafted_tsr(imprint)
        second = _der_signed_data_version_18(_crafted_tsr(_sha256_bytes(first + imprint)))
        return [
            ("signatures/timestamp-1.tsr", first, None),
            ("signatures/timestamp-2.tsr", second, "signatures/timestamp-9.tsr"),
        ]

    files = _build_timestamped_container(SIMPLE_RECORDS(), builder, level="L2")
    return {**wrap(files), TSA_CERT_NAME: TSA_CERT()}


declare(
    "integrity-levels",
    "l2-renewal-broken-with-schema-receipt",
    "container",
    "container",
    "invalid",
    errors=("E_TS_RENEWAL",),
    build=_w6_renewal_broken_with_schema_files,
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container={
        "level_claimed": "L2",
        "anchor_verified": False,
        "timestamps": [
            {"index": 0, "path": "signatures/timestamp-1.tsr", "state": "invalid", "gen_time": None},
            {"index": 1, "path": "signatures/timestamp-2.tsr", "state": "invalid", "gen_time": None},
        ],
    },
    limitations=("L_CHAIN_CLAIM_UNVERIFIED", "L_OFFLINE_CONTEXT"),
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes="S1-FIX4 W6/§12.2 (complete check order, docs/open-questions.md §6 entry "
    "26): the second receipt's renews names an unlisted path (a broken chain, check "
    "14) and that receipt also has SignedData.version 18 (a check-1 failure). The "
    "chain shape is decided before any receipt is decoded, so only E_TS_RENEWAL is "
    "reported and every receipt is invalid with gen_time null.",
)


# S1-FIX4 W3/W5/W6: further pins (eContent scan, extension values, key type,
# cross-record stop).


def _w3_tst_opaque(tst_info: _DerNode) -> None:
    """Append TSTInfo.tsa = otherName whose value (an open type) is an unsorted SET."""
    value = _w3_node(0x31, children=_w3_sorted([_w3_int(1), _w3_int(2)], reverse=True))
    other_name = _w3_node(
        0xA0, children=[_w3_oid("1.2.3.4.9.1"), _w3_node(0xA0, children=[value])]
    )
    tst_info.children.append(_w3_node(0xA0, children=[other_name]))


for _name, _mutation, _why in (
    ("l2-ts-der-tstinfo-opaque-unsorted",
     _w3_tree_mutation(lambda tree: _w3_tst_info_edit(tree, _w3_tst_opaque)),
     "the TSTInfo carries a tsa name of the otherName form whose value (an open type unknown to the verifier) is a universal SET with its INTEGER components out of DER order; only the universal-rule scan of the TSTInfo (check 2, 1a) can see it"),
    ("l2-ts-der-extension-value-nonminimal",
     _w3_tree_mutation(_x7_signer_extension_value_nonminimal),
     "the signer certificate's basicConstraints extnValue holds its SEQUENCE with a long-form length for a short body (30 81 ..); an extension value is itself DER (1e, signer certificate only since S1-FIX5 X7/M3), although its OCTET STRING hides it from the receipt-level scan"),
):
    declare(
        "integrity-levels",
        _name,
        "container",
        "container",
        "invalid",
        build=lambda case_dir, _mutation=_mutation: _crafted_l2_files(
            case_dir, tsr_factory=lambda imprint: _mutation(_crafted_tsr(imprint))
        ),
        notes="S1-FIX4 W3/§12.2 check 1: "
        + _why
        + ". The receipt is invalid with E_TS_SCHEMA and gen_time null.",
        **_W3_SCHEMA_EXPECTED,
    )

# ---------------------------------------------------------------------------
# S1-FIX5 X1: check 1c follows X.690 and the module definitions only
# (decision 2026-11-12 #1). Every positive receipt here is fully re-signed with
# the published test TSA key: messageDigest is recomputed over the (possibly
# edited) eContent and the signature over DER(SET OF signedAttrs) is renewed.
# ---------------------------------------------------------------------------

_X1_MESSAGE_DIGEST_OID = _w3_oid("1.2.840.113549.1.9.4").content
_X1_SIGNING_CERTIFICATE_V2_OID = _w3_oid("1.2.840.113549.1.9.16.2.47").content


def _x1_resign(tree: _DerNode, sign: Callable[[bytes], bytes] | None = None) -> None:
    """Recompute messageDigest and re-sign the signed attributes in place.

    ``sign`` defaults to the test TSA's RSA PKCS#1 v1.5 SHA-256 signature.
    """
    signed_data = _w3_signed_data(tree)
    econtent = signed_data.children[2].children[1].children[0]
    signer_info = _w3_signer_info(tree)
    position = next(
        index for index, child in enumerate(signer_info.children) if child.tag == 0xA0
    )
    signed_attrs = signer_info.children[position]
    for attribute in signed_attrs.children:
        if attribute.children[0].content == _X1_MESSAGE_DIGEST_OID:
            attribute.children[1].children[0].content = _sha256_bytes(econtent.content)
    signed_attrs.children = sorted(signed_attrs.children, key=_der_encode)
    to_be_signed = _der_encode(_DerNode(0x31, None, signed_attrs.children))
    signature = next(
        child for child in signer_info.children[position + 1 :] if child.tag == 0x04
    )
    signature.content = (
        sign(to_be_signed)
        if sign is not None
        else _tsa_private_key().sign(
            to_be_signed, crypto_padding.PKCS1v15(), crypto_hashes.SHA256()
        )
    )


def _x1_resigned(mutate_tree: Callable[[_DerNode], None]) -> Callable[[bytes], bytes]:
    def mutation(data: bytes) -> bytes:
        tree = _der_tree(data)
        mutate_tree(tree)
        _x1_resign(tree)
        return _der_encode(tree)

    return mutation


def _x1_ess_hash_algorithm(with_null: bool) -> Callable[[_DerNode], None]:
    """Write ESSCertIDv2.hashAlgorithm explicitly: {sha256, NULL} or {sha256}."""

    def edit(tree: _DerNode) -> None:
        signed_attrs = next(
            child for child in _w3_signer_info(tree).children if child.tag == 0xA0
        )
        attribute = next(
            child
            for child in signed_attrs.children
            if child.children[0].content == _X1_SIGNING_CERTIFICATE_V2_OID
        )
        ess_cert_id = attribute.children[1].children[0].children[0].children[0]
        if ess_cert_id.children[0].tag != 0x04:
            raise SystemExit("ESSCertIDv2 already carries a hashAlgorithm")
        algorithm = [_w3_oid("2.16.840.1.101.3.4.2.1")]
        if with_null:
            algorithm.append(_w3_node(0x05, content=b""))
        ess_cert_id.children.insert(0, _w3_node(0x30, children=algorithm))

    return edit


def _x1_gen_time(text: bytes) -> Callable[[_DerNode], None]:
    def edit(tree: _DerNode) -> None:
        def set_gen_time(tst_info: _DerNode) -> None:
            gen_time = tst_info.children[4]
            if gen_time.tag != 0x18 or gen_time.content != b"20261101000000Z":
                raise SystemExit("unexpected TSTInfo genTime encoding")
            gen_time.content = text

        _w3_tst_info_edit(tree, set_gen_time)

    return edit


def _x1_unsigned_value(identifier: bytes, content: bytes) -> Callable[[_DerNode], None]:
    """One unregistered unsigned attribute whose single value has this identifier."""

    def edit(tree: _DerNode) -> None:
        value = _DerNode(identifier, content, None)
        _w3_unsigned_attrs(tree, [_w3_attribute("1.2.3.4.8.5", [value])])

    return edit


_X1_VALID_EXPECTED = dict(
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
)

for _name, _edit, _gen_time, _why in (
    ("l2-ts-der-ess-hash-algorithm-sha256-null", _x1_ess_hash_algorithm(True),
     "2026-11-01T00:00:00.000Z",
     "the ESS signingCertificateV2 ESSCertIDv2 writes hashAlgorithm {id-sha256, NULL} "
     "explicitly. The DEFAULT of that component (RFC 5035) is {algorithm id-sha256} "
     "with no parameters, encoded 30 0b 06 09 60 86 48 01 65 03 04 02 01; "
     "{id-sha256, NULL} is a different value, so DER must encode it"),
    ("l2-ts-der-unsigned-attr-context-tag-value", _x1_unsigned_value(b"\x80", b"\x01"),
     "2026-11-01T00:00:00.000Z",
     "an unregistered unsigned attribute carries one value encoded 80 01 01 (a "
     "context-specific [0] primitive). The value of an attribute type the verifier "
     "does not decode is an open type: only its TLV framing is judged (1a), it is "
     "never handed to a type decoder"),
    ("l2-ts-der-unsigned-attr-application-200-value",
     _x1_unsigned_value(b"\x5f\x81\x48", b"\x01"),
     "2026-11-01T00:00:00.000Z",
     "an unregistered unsigned attribute carries one value encoded 5f 81 48 01 01 "
     "([APPLICATION 200], high-tag-number form). The open-type value is judged by "
     "its TLV framing only"),
    ("l2-ts-der-high-tag-number-inner-zero-group",
     _x1_unsigned_value(b"\x5f\x81\x80\x00", b"\x01"),
     "2026-11-01T00:00:00.000Z",
     "an unregistered unsigned attribute carries one value encoded 5f 81 80 00 01 01: "
     "[APPLICATION 16384] in its minimal high-tag-number form. X.690 §8.1.2.4 only "
     "forbids 0x80 as the first subsequent octet; the inner 0x80 and 0x00 groups are "
     "part of the minimal base-128 form"),
    ("l2-ts-der-gentime-seven-fraction-digits", _x1_gen_time(b"20261101000000.1234567Z"),
     "2026-11-01T00:00:00.123Z",
     "the TSTInfo genTime is 20261101000000.1234567Z. X.690 §11.7 limits neither "
     "the number of fractional digits nor requires fewer; the time is compared as its "
     "raw DER form, never through a time object. gen_time floors to milliseconds "
     "(check 13): 00.123"),
):
    declare(
        "integrity-levels",
        _name,
        "container",
        "container",
        "valid",
        build=lambda case_dir, _edit=_edit: _crafted_l2_files(
            case_dir, tsr_factory=lambda imprint: _x1_resigned(_edit)(_crafted_tsr(imprint))
        ),
        expected_container={
            "level_claimed": "L2",
            "level_verified": "L0",
            "anchor_verified": True,
            "timestamps": [
                {
                    "index": 0,
                    "path": "signatures/timestamp-1.tsr",
                    "state": "verified",
                    "gen_time": _gen_time,
                }
            ],
        },
        notes="S1-FIX5 X1/§12.2 check 1c: "
        + _why
        + ". The receipt is fully re-signed with the test TSA key (messageDigest "
        "recomputed, signature over the signed attributes renewed), so it is strict "
        "DER, the CMS signature verifies and the container is valid.",
        **_X1_VALID_EXPECTED,
    )

for _name, _edit, _why in (
    ("l2-ts-der-ess-hash-algorithm-default-encoded", _x1_ess_hash_algorithm(False),
     "the ESSCertIDv2 writes hashAlgorithm {algorithm id-sha256} explicitly, which is "
     "exactly its DEFAULT value (RFC 5035), so DER omits it (X.690 §11.5)"),
    ("l2-ts-der-gentime-fraction-trailing-zero", _x1_gen_time(b"20261101000000.1230Z"),
     "the TSTInfo genTime is 20261101000000.1230Z; X.690 §11.7.3 omits trailing "
     "fractional zeros"),
    ("l2-ts-der-high-tag-number-nonminimal",
     _x1_unsigned_value(b"\x5f\x80\x81\x48", b"\x01"),
     "an unregistered unsigned attribute carries a value whose identifier 5f 80 81 48 "
     "starts its high-tag-number form with the octet 0x80, which X.690 §8.1.2.4.2 "
     "forbids (a non-minimal tag number)"),
):
    declare(
        "integrity-levels",
        _name,
        "container",
        "container",
        "invalid",
        build=lambda case_dir, _edit=_edit: _crafted_l2_files(
            case_dir, tsr_factory=lambda imprint: _x1_resigned(_edit)(_crafted_tsr(imprint))
        ),
        notes="S1-FIX5 X1/§12.2 check 1: "
        + _why
        + ". The receipt is otherwise fully re-signed with the test TSA key, so the "
        "only defect is the DER rule: invalid with E_TS_SCHEMA and gen_time null.",
        **_W3_SCHEMA_EXPECTED,
    )


_W6_EC_CERT: dict[str, bytes] = {}


def _w6_ec_certificate() -> bytes:
    """A timeStamping certificate carrying an EC P-256 key (test material only)."""
    cached = _W6_EC_CERT.get("der")
    if cached is not None:
        return cached
    from cryptography.hazmat.primitives.asymmetric import ec as crypto_ec

    private = crypto_ec.derive_private_key(
        int.from_bytes(hashlib.sha256(b"weave-record/1/test-tsa-ec").digest(), "big")
        % (2**255),
        crypto_ec.SECP256R1(),
    )
    spki = asn1_x509.PublicKeyInfo.load(
        private.public_key().public_bytes(
            crypto_serialization.Encoding.DER,
            crypto_serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    name = asn1_x509.Name.build({"common_name": "Hyphaweave H0 test TSA (EC key)"})
    tbs = asn1_x509.TbsCertificate()
    tbs["version"] = "v3"
    tbs["serial_number"] = 7006
    tbs["signature"] = {"algorithm": "sha256_rsa"}
    tbs["issuer"] = name
    validity = asn1_x509.Validity()
    validity["not_before"] = asn1_x509.Time({"utc_time": datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)})
    validity["not_after"] = asn1_x509.Time({"general_time": datetime.datetime(2126, 1, 1, tzinfo=datetime.timezone.utc)})
    tbs["validity"] = validity
    tbs["subject"] = name
    tbs["subject_public_key_info"] = spki
    tbs["extensions"] = [
        asn1_x509.Extension({"extn_id": "key_usage", "critical": True, "extn_value": asn1_x509.KeyUsage({"digital_signature"})}),
        asn1_x509.Extension({"extn_id": "extended_key_usage", "critical": True, "extn_value": asn1_x509.ExtKeyUsageSyntax(["time_stamping"])}),
    ]
    signature = _tsa_private_key().sign(tbs.dump(), crypto_padding.PKCS1v15(), crypto_hashes.SHA256())
    certificate = asn1_x509.Certificate()
    certificate["tbs_certificate"] = tbs
    certificate["signature_algorithm"] = {"algorithm": "sha256_rsa"}
    certificate["signature_value"] = signature
    _W6_EC_CERT["der"] = certificate.dump()
    return _W6_EC_CERT["der"]


declare(
    "integrity-levels",
    "l2-ts-signature-key-type-mismatch",
    "container",
    "container",
    "invalid",
    errors=("E_TS_CMS",),
    build=lambda case_dir: _crafted_l2_files(
        case_dir,
        tsr_factory=lambda imprint: _crafted_tsr(imprint, certificate_der=_w6_ec_certificate()),
    ),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    expected_container={
        "level_claimed": "L2",
        "level_verified": "L0",
        "anchor_verified": False,
        "timestamps": [
            {"index": 0, "path": "signatures/timestamp-1.tsr", "state": "invalid", "gen_time": "2026-11-01T00:00:00.000Z"}
        ],
    },
    limitations=("L_CHAIN_CLAIM_UNVERIFIED", "L_OFFLINE_CONTEXT"),
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes="S1-FIX4 W6/§12.2 (complete check order): the signer certificate carries an "
    "EC P-256 key while signerInfo.signatureAlgorithm is the allowlisted RSA PKCS#1 "
    "v1.5 identifier. Check 6 (allowlist) passes; the RSA algorithm cannot use the EC "
    "key, so the CMS signature does not verify: check 10, E_TS_CMS (not E_TS_CERT). "
    "Checks 1-4 passed, so gen_time is reported.",
)


# ---------------------------------------------------------------------------
# S1-FIX5 X6 (decision 2026-11-12 #2): the parameters of the signer's
# digestAlgorithm and signatureAlgorithm have a fixed form per algorithm
# (RFC 5754 §2, RFC 3370 §3.2, RFC 4055/8017, RFC 5758 §3.2). Every receipt is
# fully re-signed (RSA with the test TSA key; ECDSA deterministically, RFC 6979,
# with the test EC key of _w6_ec_certificate).
# ---------------------------------------------------------------------------


def _x6_ec_private_key() -> Any:
    """The private key of _w6_ec_certificate (same derivation, test material only)."""
    from cryptography.hazmat.primitives.asymmetric import ec as crypto_ec

    return crypto_ec.derive_private_key(
        int.from_bytes(hashlib.sha256(b"weave-record/1/test-tsa-ec").digest(), "big")
        % (2**255),
        crypto_ec.SECP256R1(),
    )


def _x6_ec_sign(data: bytes) -> bytes:
    from cryptography.hazmat.primitives.asymmetric import ec as crypto_ec

    return _x6_ec_private_key().sign(
        data, crypto_ec.ECDSA(crypto_hashes.SHA256(), deterministic_signing=True)
    )


_X6_NULL = b"null"
_X6_ABSENT = b"absent"
_X6_OTHER = b"other"  # an empty OCTET STRING: well framed, neither absent nor NULL


def _x6_algorithm(which: str, oid: str, parameters: bytes) -> Callable[[_DerNode], None]:
    """Rewrite the signer's digestAlgorithm or signatureAlgorithm."""

    def edit(tree: _DerNode) -> None:
        signer_info = _w3_signer_info(tree)
        if which == "digest":
            algorithm = signer_info.children[2]
        else:
            position = next(
                index for index, child in enumerate(signer_info.children) if child.tag == 0xA0
            )
            algorithm = signer_info.children[position + 1]
        if algorithm.tag != 0x30:
            raise SystemExit("unexpected SignerInfo algorithm position")
        children = [_w3_oid(oid)]
        if parameters == _X6_NULL:
            children.append(_w3_node(0x05, content=b""))
        elif parameters == _X6_OTHER:
            children.append(_w3_node(0x04, content=b""))
        algorithm.children = children

    return edit


def _x6_ec_pem() -> bytes:
    return crypto_x509.load_der_x509_certificate(_w6_ec_certificate()).public_bytes(
        crypto_serialization.Encoding.PEM
    )


def _x6_files(case_dir: Path, edit: Callable[[_DerNode], None], *, ec: bool) -> dict[str, bytes]:
    def factory(imprint: bytes) -> bytes:
        if not ec:
            return _x1_resigned(edit)(_crafted_tsr(imprint))
        tree = _der_tree(_crafted_tsr(imprint, certificate_der=_w6_ec_certificate()))
        edit(tree)
        _x1_resign(tree, _x6_ec_sign)
        return _der_encode(tree)

    files = _crafted_l2_files(case_dir, tsr_factory=factory)
    if ec:
        files[TSA_CERT_NAME] = _x6_ec_pem()
    return files


_X6_SHA256 = "2.16.840.1.101.3.4.2.1"
_X6_RSA = "1.2.840.113549.1.1.1"
_X6_SHA256_RSA = "1.2.840.113549.1.1.11"
_X6_ECDSA_SHA256 = "1.2.840.10045.4.3.2"

for _name, _edit, _ec, _why in (
    ("l2-ts-signer-digest-params-absent", _x6_algorithm("digest", _X6_SHA256, _X6_ABSENT), False,
     "signerInfo.digestAlgorithm is {id-sha256} with the parameters absent; RFC 5754 §2 "
     "requires accepting both the absent and the NULL form for SHA-2"),
    ("l2-ts-signer-digest-params-null", _x6_algorithm("digest", _X6_SHA256, _X6_NULL), False,
     "signerInfo.digestAlgorithm is {id-sha256, NULL} (the other RFC 5754 §2 form) and "
     "signatureAlgorithm is {rsaEncryption, NULL} (RFC 3370 §3.2)"),
    ("l2-ts-signer-sha256-rsa-params-null", _x6_algorithm("signature", _X6_SHA256_RSA, _X6_NULL), False,
     "signerInfo.signatureAlgorithm is {sha256WithRSAEncryption, NULL}; RFC 4055 §5 / "
     "RFC 5754 §3.2 make NULL the parameters a signer writes (absent is accepted too, X7)"),
    ("l2-ts-signer-ecdsa-params-absent", _x6_algorithm("signature", _X6_ECDSA_SHA256, _X6_ABSENT), True,
     "the receipt is signed with ECDSA P-256 (deterministic, RFC 6979) and "
     "signerInfo.signatureAlgorithm is {ecdsa-with-SHA256} with the parameters absent, as "
     "RFC 5758 §3.2 requires; the trust anchor is the EC test certificate"),
):
    declare(
        "integrity-levels",
        _name,
        "container",
        "container",
        "valid",
        build=lambda case_dir, _edit=_edit, _ec=_ec: _x6_files(case_dir, _edit, ec=_ec),
        expected_container={
            "level_claimed": "L2",
            "level_verified": "L0",
            "anchor_verified": True,
            "timestamps": [
                {
                    "index": 0,
                    "path": "signatures/timestamp-1.tsr",
                    "state": "verified",
                    "gen_time": "2026-11-01T00:00:00.000Z",
                }
            ],
        },
        notes="S1-FIX5 X6/§12.2 check 1c (decision 2026-11-12 #2): "
        + _why
        + ". The receipt is fully re-signed, so it is strict DER, its signer algorithm "
        "parameters have the permitted form, the CMS signature verifies and the container "
        "is valid.",
        **_X1_VALID_EXPECTED,
    )

for _name, _edit, _ec, _why in (
    ("l2-ts-signer-digest-params-other", _x6_algorithm("digest", _X6_SHA256, _X6_OTHER), False,
     "signerInfo.digestAlgorithm is {id-sha256} with an empty OCTET STRING as parameters; "
     "SHA-2 parameters must be absent or NULL (RFC 5754 §2)"),
    ("l2-ts-signer-rsa-params-absent", _x6_algorithm("signature", _X6_RSA, _X6_ABSENT), False,
     "signerInfo.signatureAlgorithm is {rsaEncryption} with the parameters absent; they "
     "must be NULL (RFC 3370 §3.2)"),
    ("l2-ts-signer-rsa-params-other", _x6_algorithm("signature", _X6_RSA, _X6_OTHER), False,
     "signerInfo.signatureAlgorithm is {rsaEncryption} with an empty OCTET STRING as "
     "parameters; they must be NULL (RFC 3370 §3.2)"),
    ("l2-ts-signer-ecdsa-params-null", _x6_algorithm("signature", _X6_ECDSA_SHA256, _X6_NULL), True,
     "the ECDSA-signed receipt writes signatureAlgorithm {ecdsa-with-SHA256, NULL}; the "
     "parameters must be absent (RFC 5758 §3.2)"),
    ("l2-ts-signer-ecdsa-params-other", _x6_algorithm("signature", _X6_ECDSA_SHA256, _X6_OTHER), True,
     "the ECDSA-signed receipt writes an empty OCTET STRING as signatureAlgorithm "
     "parameters; they must be absent (RFC 5758 §3.2)"),
):
    declare(
        "integrity-levels",
        _name,
        "container",
        "container",
        "invalid",
        build=lambda case_dir, _edit=_edit, _ec=_ec: _x6_files(case_dir, _edit, ec=_ec),
        notes="S1-FIX5 X6/§12.2 check 1 (decision 2026-11-12 #2): "
        + _why
        + ". The receipt is otherwise fully re-signed, so the only defect is the "
        "parameters form, a check-1 structure rule: invalid with E_TS_SCHEMA and "
        "gen_time null.",
        **_W3_SCHEMA_EXPECTED,
    )


# ---------------------------------------------------------------------------
# S1-FIX5 X7 (decision 2026-11-12 #3): time forms matched as whole strings (H1),
# sha*WithRSAEncryption parameters absent or NULL (M1), exactly one SignerInfo
# (M2), 1e decodes the signer certificate only (M3). Every receipt is fully
# re-signed with the test TSA key.
# ---------------------------------------------------------------------------


def _x7_second_signer_info(tree: _DerNode) -> None:
    """Add a second SignerInfo (a copy with another signature value), in DER order."""
    signer_infos = _w3_signed_data(tree).children[-1]
    copy = _der_tree(_der_encode(signer_infos.children[0]))
    copy.children[-1].content = b"\x00" * len(copy.children[-1].content)
    if copy.children[-1].tag != 0x04:
        raise SystemExit("unexpected SignerInfo layout")
    signer_infos.children = _w3_sorted(signer_infos.children + [copy], reverse=False)


def _x7_signer_info_version_3(tree: _DerNode) -> None:
    version = _w3_signer_info(tree).children[0]
    if version.tag != 0x02 or version.content != b"\x01":
        raise SystemExit("unexpected SignerInfo version encoding")
    version.content = b"\x03"


def _x7_non_signer(edit: Callable[[_DerNode], None]) -> Callable[[_DerNode], None]:
    """Add a second, non-signer certificate (the wrong-anchor test certificate), edited."""

    def mutate(tree: _DerNode) -> None:
        certificate = _der_tree(_crafted_certificate("wrong-anchor")[0])
        edit(certificate)
        certificates = _w3_certificates(tree)
        certificates.children = _w3_sorted(certificates.children + [certificate], reverse=False)

    return mutate


def _x7_outer_algorithm_params_octets(certificate: _DerNode) -> None:
    algorithm = certificate.children[1]
    if algorithm.tag != 0x30 or len(algorithm.children) != 2 or algorithm.children[1].tag != 0x05:
        raise SystemExit("unexpected certificate signatureAlgorithm encoding")
    algorithm.children[1] = _w3_node(0x04, content=b"")


def _x7_version_74(certificate: _DerNode) -> None:
    version = certificate.children[0].children[0].children[0]
    if version.tag != 0x02 or version.content != b"\x02":
        raise SystemExit("unexpected certificate version encoding")
    version.content = b"\x4a"


def _x7_extension_value_long_form(certificate: _DerNode) -> None:
    tbs = certificate.children[0]
    extensions = next(child for child in tbs.children if child.tag == 0xA3).children[0]
    value = extensions.children[0].children[-1]
    inner = _der_tree(value.content)
    inner.force_long = True
    value.content = _der_encode(inner)


for _name, _edit, _why in (
    ("l2-ts-signer-sha256-rsa-params-absent", _x6_algorithm("signature", _X6_SHA256_RSA, _X6_ABSENT),
     "signerInfo.signatureAlgorithm is {sha256WithRSAEncryption} with the parameters absent; "
     "RFC 4055 §5 and RFC 5754 §3.2 require accepting the absent form as well as NULL "
     "(X7/M1 corrects the X6 table)"),
    ("l2-ts-non-signer-certificate-params-octet-string", _x7_non_signer(_x7_outer_algorithm_params_octets),
     "a second, non-signer certificate writes its outer signatureAlgorithm parameters as 04 00 "
     "(an empty OCTET STRING). Since X7/M3 every component of SignedData.certificates other "
     "than the signer certificate is an open type, judged by its TLV framing only and never "
     "handed to a certificate decoder"),
    ("l2-ts-non-signer-certificate-undecodable", _x7_non_signer(_x7_version_74),
     "a second, non-signer certificate has TBSCertificate version 74; it is an open type "
     "(X7/M3), so only its framing is judged"),
    ("l2-ts-non-signer-extension-value-nonminimal", _x7_non_signer(_x7_extension_value_long_form),
     "a second, non-signer certificate's basicConstraints extnValue uses a long-form length; "
     "1e reads the signer certificate's extension values only (X7/M3), and the OCTET STRING "
     "content of an open type is not decoded"),
):
    declare(
        "integrity-levels",
        _name,
        "container",
        "container",
        "valid",
        build=lambda case_dir, _edit=_edit: _crafted_l2_files(
            case_dir, tsr_factory=lambda imprint: _x1_resigned(_edit)(_crafted_tsr(imprint))
        ),
        expected_container={
            "level_claimed": "L2",
            "level_verified": "L0",
            "anchor_verified": True,
            "timestamps": [
                {
                    "index": 0,
                    "path": "signatures/timestamp-1.tsr",
                    "state": "verified",
                    "gen_time": "2026-11-01T00:00:00.000Z",
                }
            ],
        },
        notes="S1-FIX5 X7/§12.2 check 1 (decision 2026-11-12 #3): "
        + _why
        + ". The receipt is fully re-signed with the test TSA key, so the CMS signature "
        "verifies and the container is valid.",
        **_X1_VALID_EXPECTED,
    )

for _name, _edit, _why in (
    ("l2-ts-der-unsigned-attr-utctime-trailing-newline",
     _x1_unsigned_value(b"\x17", b"260101000000Z\n"),
     "an unregistered unsigned attribute carries the UTCTime 260101000000Z followed by a line "
     "feed (17 0e .. 5a 0a); 1a requires exactly YYMMDDHHMMSSZ, matched against the whole "
     "content (X7/H1)"),
    ("l2-ts-der-unsigned-attr-gentime-trailing-newline",
     _x1_unsigned_value(b"\x18", b"20260101000000Z\n"),
     "an unregistered unsigned attribute carries the GeneralizedTime 20260101000000Z followed "
     "by a line feed; 1a matches the DER form against the whole content (X7/H1)"),
    ("l2-ts-der-gentime-trailing-newline", _x1_gen_time(b"20261101000000Z\n"),
     "the TSTInfo genTime is 20261101000000Z followed by a line feed; 1a and 1c match the DER "
     "form against the whole content (X7/H1)"),
    ("l2-ts-signer-sha256-rsa-params-other", _x6_algorithm("signature", _X6_SHA256_RSA, _X6_OTHER),
     "signerInfo.signatureAlgorithm is {sha256WithRSAEncryption} with an empty OCTET STRING as "
     "parameters; they must be absent or NULL (RFC 4055 §5, RFC 5754 §3.2)"),
    ("l2-ts-signer-info-version-3-with-issuer-serial", _x7_signer_info_version_3,
     "SignerInfo.version is 3 while its sid is issuerAndSerialNumber; RFC 5652 §5.3 requires "
     "version 1 for that sid form (X7, docs/open-questions.md §6 entry 35)"),
    ("l2-ts-signer-info-count-two", _x7_second_signer_info,
     "SignedData.signerInfos carries a second SignerInfo (a copy with another signature value, "
     "outside every signature) in DER order; RFC 3161 §2.4.2 allows no signature other than "
     "the TSA's, so check 1d requires exactly one SignerInfo (X7/M2)"),
):
    declare(
        "integrity-levels",
        _name,
        "container",
        "container",
        "invalid",
        build=lambda case_dir, _edit=_edit: _crafted_l2_files(
            case_dir, tsr_factory=lambda imprint: _x1_resigned(_edit)(_crafted_tsr(imprint))
        ),
        notes="S1-FIX5 X7/§12.2 check 1 (decision 2026-11-12 #3): "
        + _why
        + ". The receipt is otherwise fully re-signed with the test TSA key, so the only "
        "defect is that check-1 rule: invalid with E_TS_SCHEMA and gen_time null.",
        **_W3_SCHEMA_EXPECTED,
    )


def _w5_cross_record_stop_files() -> dict[str, bytes]:
    files = recordlib.build_container(
        [
            recordlib.note(
                "w5-local-only-note",
                labels={"sensitivity": "local-only"},
                salt=keyutil.b64url_encode(bytes(range(16))),
            )
        ]
    )
    files["blobs/sha256/" + hashlib.sha256(_W5_EXTRA_BLOB).hexdigest()] = _W5_EXTRA_BLOB
    return wrap(files)


declare(
    "container",
    "cross-record-failure-stops-pipeline",
    "container",
    "container",
    "invalid",
    errors=("E_LABEL_LOCAL_ONLY_EXPORTED",),
    build=lambda case_dir: _w5_cross_record_stop_files(),
    args=("--keys", "@keyset"),
    limitations=("L_LABELS_ARE_CLAIMS", "L_OFFLINE_CONTEXT", "L_UNKNOWN_KIND_OPAQUE"),
    records=({"id": "w5-local-only-note", "verdict": "valid", "errors": []},),
    notes="S1-FIX4 W5/§14.5: the container exports a local-only record (an invalid "
    "cross-record error at step (8)) and also carries an unlisted blob (step 9). The "
    "pipeline stops at step (8): E_MANIFEST_BLOB is not reported; the record verdict "
    "already produced is reported as usual.",
)


# ---------------------------------------------------------------------------
# S2 (decision 2026-11-15 #8): the H1 findings F38-F69 closed in the
# specification. Every expected conclusion below is hand-written from the
# specification text; positive receipts are fully re-signed with the test TSA
# key (the P-384 receipts with a deterministic RFC 6979 ECDSA key).
# ---------------------------------------------------------------------------

_S2_ARGS = ("--keys", "@keyset")
_S2_L2_ARGS = ("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME)


def _s2_declaration(
    name: str,
    *,
    record_id: str,
    key_type: str = "device",
    owner: str = "human-1",
    recorded_at: str = recordlib.T0,
    valid_from: str | None = None,
    cosigners: Sequence[str] = ("human-1",),
) -> dict[str, Any]:
    """A declaration of a derived key, self-signed and cosigned by *cosigners*."""
    private, public, key_id = derived_key(name)
    body: dict[str, Any] = {
        "algorithm": "ed25519",
        "key": key_id,
        "key_type": key_type,
        "public_key": keyutil.b64url_encode(public),
    }
    if owner is not None:
        body["owner"] = kid(owner)
    if valid_from is not None:
        body["valid_from"] = valid_from
    record = recordlib.build_record(
        kind="weave.key.declared",
        id=record_id,
        actor={"type": key_type, "key": key_id},
        body=body,
        stage="accepted",
        recorded_at=recorded_at,
        origin_instance=key_id,
    )
    signatures = [_derived_signature(private, key_id, record)]
    signatures += [recordlib.sig_entry(record, cosigner) for cosigner in cosigners]
    return {**record, "sigs": sorted(signatures, key=lambda entry: entry["key"])}


def _s2_revocation(
    revoked_key_id: str,
    *,
    reason: str,
    effective_at: str,
    record_id: str,
    signer: str = "human-1",
) -> dict[str, Any]:
    record = recordlib.build_record(
        kind="weave.key.revoked",
        id=record_id,
        actor=recordlib.actor(signer),
        body={"effective_at": effective_at, "key": revoked_key_id, "reason": reason},
        stage="accepted",
        recorded_at=effective_at,
        origin_instance=revoked_key_id,
    )
    return recordlib.signed(record, signer)


def _s2_derived_note(name: str, record_id: str, recorded_at: str, key_type: str = "device") -> dict[str, Any]:
    private, _public, key_id = derived_key(name)
    record = recordlib.build_record(
        kind="example.note",
        id=record_id,
        actor={"type": key_type, "key": key_id},
        body={"text": "signed by a derived key"},
        recorded_at=recorded_at,
        origin_instance=key_id,
    )
    return {**record, "sigs": [_derived_signature(private, key_id, record)]}


def _s2_sigs(record: dict[str, Any], states: dict[str, str]) -> list[dict[str, str]]:
    """The expected ``sigs`` report of *record*: its entries in order, with states."""
    return [{"key": entry["key"], "state": states[entry["key"]]} for entry in record["sigs"]]


# -- A1: F61-1/F38: a declaration of a compromised key is rescued only by a
#    verified, trusted, usable receipt (§9.4) ------------------------------------

_S2_COMPROMISED = "s2-compromised-device"


def _s2_compromised_records(*, effective_at: str = recordlib.T1) -> list[dict[str, Any]]:
    declaration = _s2_declaration(_S2_COMPROMISED, record_id="key-declared-s2-compromised-device")
    revocation = _s2_revocation(
        derived_key(_S2_COMPROMISED)[2],
        reason="key-compromise",
        effective_at=effective_at,
        record_id="key-revoked-s2-compromised-device",
    )
    return [declaration, revocation]


def _s2_compromised_files(
    *,
    tsr: Callable[[bytes], bytes] | None = None,
    anchor: bytes | None = None,
    level: str = "L2",
    effective_at: str = recordlib.T1,
    sigfile_edit: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> dict[str, bytes]:
    records = _s2_compromised_records(effective_at=effective_at)
    if level != "L2":
        return container(records, level=level)
    factory = tsr if tsr is not None else _crafted_tsr
    files = _build_timestamped_container(
        records, lambda imprint: [("signatures/timestamp-1.tsr", factory(imprint), None)]
    )
    if sigfile_edit is not None:
        files = mutate_sigfile(files, sigfile_edit)
    result = wrap(files)
    if anchor is not None:
        result[TSA_CERT_NAME] = anchor
    return result


def _s2_declaration_expected(verdict: str, errors: Sequence[str], self_state: str) -> dict[str, Any]:
    declaration = _s2_compromised_records()[0]
    states = {kid("human-1"): "valid", derived_key(_S2_COMPROMISED)[2]: self_state}
    return {
        "id": "key-declared-s2-compromised-device",
        "verdict": verdict,
        "errors": list(errors),
        "sigs": _s2_sigs(declaration, states),
    }


_S2_REVOCATION_VALID = {"id": "key-revoked-s2-compromised-device", "verdict": "valid", "errors": []}

declare(
    "key-lifecycle",
    "declaration-compromised-rescued",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _s2_compromised_files(anchor=TSA_CERT()),
    args=_S2_L2_ARGS,
    records=(_s2_declaration_expected("valid", (), "valid"), _S2_REVOCATION_VALID),
    notes="S2/F38/F61-1 control (§9.4 case 1): a device declaration recorded at T0 is "
    "self-signed by a key with a valid key-compromise revocation effective at T1. §9.4 "
    "judges every signature by the key, the declaration's own self-signature included; "
    "the container's verified, trusted receipt (genTime T0, no accuracy) is strictly "
    "before T1, so the self-signature is rescued and the declaration is valid.",
)

for _name, _tsr, _anchor, _container_errors, _verdict, _why in (
    ("declaration-compromised-receipt-trailing-byte",
     lambda imprint: _crafted_tsr(imprint) + b"\x00", True, ("E_TS_SCHEMA",), "invalid",
     "the only receipt carries one byte after its TimeStampResp (check 1, E_TS_SCHEMA)"),
    ("declaration-compromised-receipt-signature-tampered",
     lambda imprint: _crafted_tsr(imprint, tamper_signature=True), True, ("E_TS_CMS",), "invalid",
     "the only receipt's CMS signature is tampered (check 10, E_TS_CMS)"),
    ("declaration-compromised-receipt-imprint-mismatch",
     lambda imprint: _crafted_tsr(imprint, imprint_bytes=b"\x11" * 32), True, ("E_TS_IMPRINT",),
     "invalid", "the only receipt time-stamps another imprint (check 4, E_TS_IMPRINT)"),
    ("declaration-compromised-receipt-no-anchor",
     None, False, ("E_TS_UNTRUSTED",), "unverifiable",
     "no --tsa-trust anchor is supplied, so the receipt is present but untrusted (check 15)"),
    ("declaration-compromised-receipt-unusable-accuracy",
     lambda imprint: _crafted_tsr(imprint, accuracy=(86_401, None, None)), True,
     ("E_TS_UNTRUSTED",), "unverifiable",
     "the only receipt's accuracy is 86,401 s, above MAX_TS_ACCURACY: unusable evidence "
     "(check 13, T3)"),
):
    declare(
        "key-lifecycle",
        _name,
        "container",
        "container",
        _verdict,
        errors=tuple(sorted(set(_container_errors) | {"E_TS_UNTRUSTED"})),
        build=lambda case_dir, _tsr=_tsr, _anchor=_anchor: _s2_compromised_files(
            tsr=_tsr, anchor=TSA_CERT() if _anchor else None
        ),
        args=_S2_L2_ARGS if _anchor else _S2_ARGS,
        records=(
            _s2_declaration_expected("unverifiable", ("E_TS_UNTRUSTED",), "unverified"),
            _S2_REVOCATION_VALID,
        ),
        notes="S2/F61-1 (security; §9.4 case 2): the same container as "
        "declaration-compromised-rescued, but "
        + _why
        + ". Receipts are present and none is verified, trusted and usable, so the "
        "declaration's self-signature by the compromised key is unverifiable "
        "E_TS_UNTRUSTED (sigs state unverified, §14.6): a receipt that fails cannot rescue "
        "a declaration any more than any other record the key signed.",
    )

declare(
    "key-lifecycle",
    "declaration-compromised-receipt-after-compromise",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_COMPROMISED",),
    build=lambda case_dir: _s2_compromised_files(
        anchor=TSA_CERT(), effective_at="2026-10-31T00:00:00.000Z"
    ),
    args=_S2_L2_ARGS,
    records=(
        {
            "id": "key-declared-s2-compromised-device",
            "verdict": "invalid",
            "errors": ["E_KEY_COMPROMISED"],
        },
        _S2_REVOCATION_VALID,
    ),
    notes="S2/F38 (§9.4 case 3): the compromise takes effect on 2026-10-31, before the "
    "only receipt's genTime (2026-11-01). The receipt is verified, trusted and usable but "
    "does not place the declaration strictly before the compromise, so the declaration's "
    "self-signature is invalid E_KEY_COMPROMISED.",
)

declare(
    "key-lifecycle",
    "declaration-compromised-l0",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_COMPROMISED",),
    build=lambda case_dir: _s2_compromised_files(level="L0"),
    args=_S2_ARGS,
    records=(
        _s2_declaration_expected("invalid", ("E_KEY_COMPROMISED",), "unverified"),
        _S2_REVOCATION_VALID,
    ),
    notes="S2/F38 (§9.4 case 3): an L0 container has no timestamp evidence, so the "
    "declaration's self-signature by a key with a valid key-compromise revocation is "
    "invalid E_KEY_COMPROMISED.",
)


def _s2_window_files() -> dict[str, bytes]:
    declaration = _s2_declaration(
        "s2-window-device",
        record_id="key-declared-s2-window-device",
        recorded_at=recordlib.T1,
        valid_from=recordlib.T2,
    )
    note_record = _s2_derived_note("s2-window-device", "s2-window-note", recordlib.T3)
    return container([declaration, note_record])


declare(
    "key-lifecycle",
    "declaration-before-own-valid-from",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_EXPIRED",),
    build=lambda case_dir: _s2_window_files(),
    args=_S2_ARGS,
    records=(
        {"id": "key-declared-s2-window-device", "verdict": "invalid", "errors": ["E_KEY_EXPIRED"]},
        {"id": "s2-window-note", "verdict": "valid", "errors": []},
    ),
    notes="S2/F38 (§9.4 validity windows, §9.1 rule 6): the declaration is recorded at T1 "
    "and declares valid_from T2, so its own self-signature is outside the window: the "
    "declaration is invalid E_KEY_EXPIRED. The §9.4 judgement of the declaration's own "
    "signatures decides its verdict only; the declaration still supplies the key's "
    "material, class and window (§5.3), so a note signed by the key at T3 is valid.",
)


def _s2_cosigner_retired_files() -> dict[str, bytes]:
    revocation = recordlib.key_revocation(
        "human-2", reason="retired", effective_at=recordlib.T1, signer_name="human-1",
        record_id="key-revoked-s2-human-2",
    )
    declaration = _s2_declaration(
        "s2-cosigned-device",
        record_id="key-declared-s2-cosigned-device",
        owner="human-2",
        recorded_at=recordlib.T2,
        cosigners=("human-2",),
    )
    return container([revocation, declaration])


declare(
    "key-lifecycle",
    "declaration-cosigner-retired",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_REVOKED",),
    build=lambda case_dir: _s2_cosigner_retired_files(),
    args=_S2_ARGS,
    records=(
        {"id": "key-declared-s2-cosigned-device", "verdict": "invalid", "errors": ["E_KEY_REVOKED"]},
        {"id": "key-revoked-s2-human-2", "verdict": "valid", "errors": []},
    ),
    notes="S2/F38 (§9.4): the owner cosignature of a device declaration recorded at T2 is "
    "made by human-2, retired at T1. §9.4 judges every signature of the declaration, so the "
    "declaration is invalid E_KEY_REVOKED. (Whether such a declaration still establishes "
    "trust for its key is an open question for the founder; this case pins the "
    "declaration's own verdict only.)",
)


def _s2_rotation_old_retired_files() -> dict[str, bytes]:
    old_private, old_public, old_id = derived_key("s2-rotation-old")
    new_private, new_public, new_id = derived_key("s2-rotation-new")
    declaration = _s2_declaration("s2-rotation-old", record_id="key-declared-s2-rotation-old")
    revocation = _s2_revocation(
        old_id, reason="retired", effective_at=recordlib.T1,
        record_id="key-revoked-s2-rotation-old",
    )
    rotation = recordlib.build_record(
        kind="weave.key.rotated",
        id="key-rotated-s2-after-retirement",
        actor={"type": "device", "key": old_id},
        body={
            "new_key": new_id,
            "new_public_key": keyutil.b64url_encode(new_public),
            "old_key": old_id,
            "old_public_key": keyutil.b64url_encode(old_public),
        },
        stage="accepted",
        recorded_at=recordlib.T2,
        origin_instance=old_id,
    )
    rotation = {
        **rotation,
        "sigs": sorted(
            [
                _derived_signature(old_private, old_id, rotation),
                _derived_signature(new_private, new_id, rotation),
            ],
            key=lambda entry: entry["key"],
        ),
    }
    return container([declaration, revocation, rotation])


declare(
    "key-lifecycle",
    "rotation-old-key-retired",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_REVOKED",),
    build=lambda case_dir: _s2_rotation_old_retired_files(),
    args=_S2_ARGS,
    records=(
        {"id": "key-rotated-s2-after-retirement", "verdict": "invalid", "errors": ["E_KEY_REVOKED"]},
        {"id": "key-revoked-s2-rotation-old", "verdict": "valid", "errors": []},
    ),
    notes="S2/F38 (§9.4): a rotation recorded at T2 is signed by its old key, retired at "
    "T1. The old-key signature is verified against the rotation's own old_public_key, and "
    "§9.4 still judges it: the rotation is invalid E_KEY_REVOKED.",
)



# -- §14.5 steps (4)-(5) across entries: every entry is judged ----------------


def _s2_two_signer_files(*, unknown_second: bool) -> dict[str, bytes]:
    first_private, _first_public, first_id = derived_key("s2-two-signer-a")
    second_name = "s2-two-signer-undeclared" if unknown_second else "s2-two-signer-b"
    second_private, _second_public, second_id = derived_key(second_name)
    declarations = [_s2_declaration("s2-two-signer-a", record_id="key-declared-s2-two-signer-a")]
    if not unknown_second:
        declarations.append(
            _s2_declaration("s2-two-signer-b", record_id="key-declared-s2-two-signer-b")
        )
    record = recordlib.build_record(
        kind="example.note",
        id="s2-two-signer-note",
        actor={"type": "device", "key": first_id},
        body={"text": "two signers"},
        recorded_at=recordlib.T1,
        origin_instance=first_id,
    )
    entries = {
        first_id: _derived_signature(first_private, first_id, record),
        second_id: _derived_signature(second_private, second_id, record),
    }
    tampered = dict(entries[first_id])
    raw = bytearray(keyutil.b64url_decode(tampered["value"], expected_len=64))
    raw[32] ^= 0x01  # the low bit of S: R stays canonical and S stays below L
    tampered["value"] = keyutil.b64url_encode(bytes(raw))
    entries[first_id] = tampered
    if not first_id < second_id:
        raise SystemExit("the tampered entry must come first in key order")
    record = {**record, "sigs": [entries[first_id], entries[second_id]]}
    return container(declarations + [record])


declare(
    "key-lifecycle",
    "signature-entries-all-judged",
    "container",
    "container",
    "invalid",
    errors=("E_SIG_INVALID",),
    build=lambda case_dir: _s2_two_signer_files(unknown_second=False),
    args=_S2_ARGS,
    records=(
        {
            "id": "s2-two-signer-note",
            "verdict": "invalid",
            "errors": ["E_SIG_INVALID"],
            "sigs": [
                {"key": derived_key("s2-two-signer-a")[2], "state": "invalid"},
                {"key": derived_key("s2-two-signer-b")[2], "state": "valid"},
            ],
        },
    ),
    notes="S2 (§4.4 step 2: every ed25519 entry is verified; §14.6): the note's first "
    "entry fails the equation and its second entry is a good signature by a declared key. "
    "Every entry is judged and reports its own state (invalid, valid); the first failing "
    "entry decides the record's code, E_SIG_INVALID.",
)

declare(
    "key-lifecycle",
    "signature-key-resolution-before-equation",
    "container",
    "container",
    "invalid",
    errors=("E_SIG_INVALID",),
    build=lambda case_dir: _s2_two_signer_files(unknown_second=True),
    args=_S2_ARGS,
    records=(
        {
            "id": "s2-two-signer-note",
            "verdict": "invalid",
            "errors": ["E_SIG_INVALID"],
            "sigs": [
                {"key": derived_key("s2-two-signer-a")[2], "state": "invalid"},
                {"key": derived_key("s2-two-signer-undeclared")[2], "state": "unverified"},
            ],
        },
    ),
    notes="S2 (§14.5 steps (4) and (5)), expectation corrected by S2-FIX1 T2 (decision "
    "2026-11-15 #18; §4.4 step 2): the note's first entry is by a declared key and fails "
    "the equation; its second entry names a key that nothing declares. Key resolution "
    "(step (4)) covers every entry and every resolved entry is verified, and an invalid "
    "outcome beats an unverifiable one: a known-key signature that fails the equation makes "
    "the record invalid E_SIG_INVALID, and an entry by an undeclared key cannot lower it to "
    "unverifiable E_KEY_UNKNOWN. Every entry still reports its state (invalid, unverified).",
)

# -- F51 / F61-2 / F67: crash sites of the candidate key state ------------------


def _s2_body_variant(record: dict[str, Any], signers: Sequence[Any], edit: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
    body = dict(record["body"])
    edit(body)
    unsigned = {name: value for name, value in record.items() if name != "sigs"}
    unsigned["body"] = body
    signatures = []
    for signer in signers:
        if isinstance(signer, str):
            signatures.append(recordlib.sig_entry(unsigned, signer))
        else:
            private, key_id = signer
            signatures.append(_derived_signature(private, key_id, unsigned))
    return {**unsigned, "sigs": sorted(signatures, key=lambda entry: entry["key"])}


def _s2_crash_files(target: str, edit: Callable[[dict[str, Any]], None]) -> dict[str, bytes]:
    private, _public, key_id = derived_key("s2-crash-device")
    declaration = _s2_declaration("s2-crash-device", record_id="key-declared-s2-crash-device")
    # A revocation of the declaration-target cases is "retired" at T1, after the
    # declaration's T0 signatures, so §9.4 does not decide them before step (6).
    revocation = _s2_revocation(
        key_id, reason="key-compromise" if target == "revocation" else "retired",
        effective_at=recordlib.T1,
        record_id="key-revoked-s2-crash-device",
    )
    if target == "declaration":
        declaration = _s2_body_variant(declaration, [(private, key_id), "human-1"], edit)
    else:
        revocation = _s2_body_variant(revocation, ["human-1"], edit)
    return container([declaration, revocation])


def _s2_set(member: str, value: Any) -> Callable[[dict[str, Any]], None]:
    return lambda body: body.__setitem__(member, value)


def _s2_drop(member: str) -> Callable[[dict[str, Any]], None]:
    return lambda body: body.pop(member)


for _name, _target, _edit, _record_id, _verdict, _errors, _why in (
    ("crash-declaration-without-key", "declaration", _s2_drop("key"),
     "key-declared-s2-crash-device", "unverifiable", ("E_KEY_UNKNOWN",),
     "F51: the declaration has no body.key. Its self-signature names a key that nothing "
     "in the context declares, so key resolution (step (4)) makes it unverifiable "
     "E_KEY_UNKNOWN"),
    ("crash-declaration-without-key-type", "declaration", _s2_drop("key_type"),
     "key-declared-s2-crash-device", "invalid", ("E_KIND_BODY_SCHEMA",),
     "F67: the declaration has no body.key_type: E_KIND_BODY_SCHEMA"),
    ("crash-revocation-without-key", "revocation", _s2_drop("key"),
     "key-revoked-s2-crash-device", "invalid", ("E_KIND_BODY_SCHEMA",),
     "F51: the revocation has no body.key: E_KIND_BODY_SCHEMA"),
    ("crash-revocation-without-effective-at", "revocation", _s2_drop("effective_at"),
     "key-revoked-s2-crash-device", "invalid", ("E_KIND_BODY_SCHEMA",),
     "F67: the revocation has no body.effective_at: E_KIND_BODY_SCHEMA"),
    ("crash-revocation-effective-at-space", "revocation",
     _s2_set("effective_at", "2026-11-02 03:04:05.678Z"),
     "key-revoked-s2-crash-device", "invalid", ("E_KIND_BODY_SCHEMA",),
     "F61-2: body.effective_at has a space instead of T (§2.8): E_KIND_BODY_SCHEMA"),
    ("crash-revocation-effective-at-no-fraction", "revocation",
     _s2_set("effective_at", "2026-11-02T03:04:05Z"),
     "key-revoked-s2-crash-device", "invalid", ("E_KIND_BODY_SCHEMA",),
     "F67: body.effective_at has no fractional seconds (§2.8 requires exactly three): "
     "E_KIND_BODY_SCHEMA"),
    ("crash-revocation-effective-at-day-31", "revocation",
     _s2_set("effective_at", "2026-11-31T03:04:05.678Z"),
     "key-revoked-s2-crash-device", "invalid", ("E_KIND_BODY_SCHEMA",),
     "F67: body.effective_at names 31 November, not a calendar date (§2.8): "
     "E_KIND_BODY_SCHEMA"),
    ("crash-revocation-effective-at-second-60", "revocation",
     _s2_set("effective_at", "2026-11-02T03:04:60.000Z"),
     "key-revoked-s2-crash-device", "invalid", ("E_KIND_BODY_SCHEMA",),
     "F67: body.effective_at has second 60, which §2.8 does not permit: "
     "E_KIND_BODY_SCHEMA"),
):
    declare(
        "key-lifecycle",
        _name,
        "container",
        "container",
        _verdict,
        errors=_errors,
        build=lambda case_dir, _target=_target, _edit=_edit: _s2_crash_files(_target, _edit),
        args=_S2_ARGS,
        records=({"id": _record_id, "verdict": _verdict, "errors": list(_errors)},),
        notes="S2 (§13, §15: a verifier reports, it never crashes): "
        + _why
        + ". The record sits in a container next to a declaration and a key-compromise "
        "revocation of the same key, so the input reaches every stage that reads lifecycle "
        "bodies before their kind schema is checked.",
    )


# -- F61-3: rotation key-id grammar -------------------------------------------


def _s2_rotation_key_id_files(edit: Callable[[dict[str, Any]], None]) -> dict[str, bytes]:
    rotation = key_rotation(record_id="key-rotated-s2-key-id", old_name="human-1", new_name="key-new",
                            signers=("human-1", "key-new"))
    rotation = _s2_body_variant(rotation, ["human-1", "key-new"], edit)
    return container([rotation])


for _name, _edit, _why in (
    ("rotation-old-key-malformed", _s2_set("old_key", "ed25519:XYZ"),
     "body.old_key is a string that is not a key id"),
    ("rotation-new-key-wrong-type", _s2_set("new_key", 7),
     "body.new_key is a number"),
):
    declare(
        "key-lifecycle",
        _name,
        "container",
        "container",
        "invalid",
        errors=("E_KIND_BODY_SCHEMA",),
        build=lambda case_dir, _edit=_edit: _s2_rotation_key_id_files(_edit),
        args=_S2_ARGS,
        records=(
            {"id": "key-rotated-s2-key-id", "verdict": "invalid", "errors": ["E_KIND_BODY_SCHEMA"],
             "sigs": []},
        ),
        notes="S2/F61-3 (§9.2 rule 2, §14.5): "
        + _why
        + ". new_key and old_key are key ids of the body table; their grammar is part "
        "of the structural body check that runs before signature verification (T13) and "
        "precedes the key-material rule, which compares a public key with a well-formed "
        "key id: E_KIND_BODY_SCHEMA, not E_KEY_ROTATION_KEYS or a key-resolution outcome; "
        "no signature check runs (sigs []).",
    )


# -- F46 / F39 / F50 -------------------------------------------------------------


def _s2_unknown_alg_declaration() -> dict[str, Any]:
    declaration = recordlib.key_declaration("human-2", cosigners=("human-1",))
    return {**declaration, "sigs": [{**entry, "alg": "ed25519-x"} for entry in declaration["sigs"]]}


declare(
    "key-lifecycle",
    "declared-only-unknown-algorithm-entries",
    "record",
    "record.json",
    "unverifiable",
    errors=("E_SIG_UNVERIFIABLE",),
    build=lambda case_dir: {"record.json": canonical(_s2_unknown_alg_declaration())},
    args=_S2_ARGS,
    records=(
        {"id": "key-declared-human-2", "verdict": "unverifiable", "errors": ["E_SIG_UNVERIFIABLE"]},
    ),
    notes="S2/F46 (§4.4 step 5): every sigs entry of the declaration uses the unknown "
    "algorithm ed25519-x, so no known-algorithm signature by a declared key exists at all. "
    "Step 5 applies, not the dedicated code of step 4: the required signer (the declared "
    "key) is declared, so the record is unverifiable E_SIG_UNVERIFIABLE.",
)


def _s2_bad_public_key_and_key_files() -> dict[str, bytes]:
    declaration = recordlib.key_declaration(
        "human-2", record_id="key-declared-s2-bad-pk", public_key_b64="AAAA",
        cosigners=("human-1",),
    )
    declaration = _s2_body_variant(declaration, ["human-2", "human-1"], _s2_set("key", 9007199254740991))
    return container([declaration])


declare(
    "key-lifecycle",
    "declared-public-key-before-body-key",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_PUBLIC_KEY",),
    build=lambda case_dir: _s2_bad_public_key_and_key_files(),
    args=_S2_ARGS,
    records=(
        {"id": "key-declared-s2-bad-pk", "verdict": "invalid", "errors": ["E_KEY_PUBLIC_KEY"],
         "sigs": []},
    ),
    notes="S2/F50/F39 (§9.1 rule 1, T1, §14.5): the declaration's public_key is the "
    "malformed AAAA and its body.key is a number. A malformed public_key is decided before "
    "E_KIND_BODY_SCHEMA and before key resolution (step (4)), so it wins over the body.key "
    "defect, and no signature check runs: sigs is [] (§14.6).",
)


# -- F42: N_KEY_TOFU when the equation fails ----------------------------------


def _s2_tofu_failed_equation_files() -> dict[str, bytes]:
    declaration = _s2_declaration("s2-tofu-device", record_id="key-declared-s2-tofu-device")
    note_record = _s2_derived_note("s2-tofu-device", "s2-tofu-note", recordlib.T1)
    signature = dict(note_record["sigs"][0])
    signature["value"] = keyutil.b64url_encode(_tampered_signature_value(signature["value"]))
    note_record = {**note_record, "sigs": [signature]}
    return container([declaration, note_record])


declare(
    "key-lifecycle",
    "tofu-on-failed-equation",
    "container",
    "container",
    "invalid",
    errors=("E_SIG_INVALID",),
    build=lambda case_dir: _s2_tofu_failed_equation_files(),
    args=_S2_ARGS,
    records=(
        {"id": "s2-tofu-note", "verdict": "invalid", "errors": ["E_SIG_INVALID"],
         "notices": ["N_KEY_TOFU"]},
    ),
    notes="S2/F42 (§14.6 N_KEY_TOFU): the note's only signature is verified with key "
    "material from a container declaration (context material) and fails the equation. "
    "The check was context-trusted, so the record carries N_KEY_TOFU \"even if that "
    "signature or the record then fails\".",
)



def _s2_manifest_tofu_failed_files() -> dict[str, bytes]:
    files = _manifest_context_trusted_tofu_files()
    path = "container/signatures/manifest.sig.json"
    sigfile = parse(files[path])
    entry = dict(sigfile["signatures"][0])
    raw = bytearray(keyutil.b64url_decode(entry["value"], expected_len=64))
    raw[32] ^= 0x01
    entry["value"] = keyutil.b64url_encode(bytes(raw))
    sigfile["signatures"] = [entry] + list(sigfile["signatures"][1:])
    return {**files, path: canonical(sigfile)}


declare(
    "container",
    "manifest-tofu-failed-equation",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_SIG_INVALID",),
    build=lambda case_dir: _s2_manifest_tofu_failed_files(),
    args=_S2_ARGS,
    limitations=("L_OFFLINE_CONTEXT",),
    records=[],
    notes="S2/F42 (§11.5, §14.9 TOFU predicate): the manifest of "
    "container/manifest-context-trusted-tofu, signed by a container-declared device key, "
    "with its signature value altered. A manifest signature contributes to "
    "L_KEY_TRUST_TOFU only when the context material verified its equation; the failed "
    "equation is E_MANIFEST_SIG_INVALID, the pipeline stops at step (5) and the report "
    "carries no L_KEY_TRUST_TOFU.",
)

# -- F44: a present but structurally invalid reference target --------------------


def _s2_reference_target_files(target_edit: Callable[[dict[str, Any]], None]) -> dict[str, bytes]:
    target = note("s2-ref-target", body={"text": "target"})
    target_edit(target)
    source = note(
        "s2-ref-source",
        refs=[{"rel": "derived_from", "ref": recordlib.make_ref(
            kid("human-1"), "s2-ref-target", recordlib.record_digest(target)
        )}],
    )
    return container([target, source])


for _name, _edit, _target_error, _state, _notice, _why in (
    ("reference-to-structurally-invalid-target", lambda record: record["actor"].pop("key"),
     "E_ENV_ACTOR_KEY", "unverifiable", "N_REF_UNVERIFIABLE",
     "the target keeps a well-formed origin and id but fails its envelope (actor.key "
     "missing). A record with that origin and id is present but is itself not valid: "
     "unverifiable (§6.3)"),
    ("reference-to-target-with-malformed-origin",
     lambda record: record["origin"].__setitem__("instance", "ed25519:zz"),
     "E_ENV_ORIGIN", "missing", "N_REF_MISSING",
     "the target's own origin is malformed, so it has no identity: no record with the "
     "referenced origin and id exists, missing (§6.3, S2 sentence for tier b)"),
):
    declare(
        "container",
        _name,
        "container",
        "container",
        "invalid",
        errors=(_target_error,),
        build=lambda case_dir, _edit=_edit: _s2_reference_target_files(_edit),
        args=_S2_ARGS,
        notices=(_notice,),
        records=(
            {"id": "s2-ref-source", "verdict": "valid", "errors": [],
             "refs": [{"index": 0, "rel": "derived_from", "state": _state}]},
        ),
        notes="S2/F44: the source record references a target by its (well-formed) origin, "
        "id and the target's digest; " + _why + ". The container is invalid because of the "
        "target record itself.",
    )


# -- container-level findings: F40, F49, F54, F55, F56, F60 ----------------------

_S2_PREFIX_ARCHIVE = _zip_with_prefix()["container.zip"]

declare(
    "container",
    "zip-prefix-input-identity",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ZIP",),
    build=lambda case_dir: {"container.zip": _S2_PREFIX_ARCHIVE},
    expected_input={
        "sha256": "sha256:" + hashlib.sha256(_S2_PREFIX_ARCHIVE).hexdigest(),
        "size": len(_S2_PREFIX_ARCHIVE),
    },
    records=[],
    notes="S2/F40 (§14.6 input): for a zip container the input identity is the archive "
    "bytes, without exception: an archive that does not start with a local file header "
    "(32 prefix bytes, §11.9 phase 1, E_CONTAINER_ZIP) still reports the SHA-256 and size "
    "of the whole file.",
)


def _s2_entry_and_crc_archive() -> bytes:
    archive = bytearray(_zip_readable_extra("readable/../escape"))
    position = archive.find(b'{"actor"')
    if position < 0:
        raise SystemExit("record member data not found in the stored archive")
    archive[position + 20] ^= 0x01
    return bytes(archive)


declare(
    "container",
    "zip-entry-check-before-crc",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ENTRY",),
    build=lambda case_dir: {"container.zip": _s2_entry_and_crc_archive()},
    args=_S2_ARGS,
    records=[],
    notes="S2/F49 (§11.9 W7): the archive has a readable/../escape entry and one byte of a "
    "record member's stored data is flipped (its CRC no longer matches). Entry paths are "
    "judged for every entry before any content is decompressed or CRC-checked, so the "
    "container is E_CONTAINER_ENTRY, not E_CONTAINER_ZIP.",
)


def _s2_unlisted_receipt_l0_files() -> dict[str, bytes]:
    files = container(SIMPLE_RECORDS())
    files["container/signatures/timestamp-1.tsr"] = b""
    return files


declare(
    "container",
    "unlisted-receipt-file-l0",
    "container",
    "container",
    "invalid",
    errors=("E_TS_FILE",),
    build=lambda case_dir: _s2_unlisted_receipt_l0_files(),
    args=_S2_ARGS,
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes="S2/F54 (§11.3: every .tsr file in signatures/ MUST appear in timestamps): an L0 "
    "container whose attestation lists no receipt carries an empty "
    "signatures/timestamp-1.tsr. An unlisted receipt file is a file-check failure of the "
    "timestamp phase (§12.2 W6 step 1), E_TS_FILE, whatever the claimed level.",
)


def _s2_unlisted_receipt_l2_files(case_dir: Path) -> dict[str, bytes]:
    files = _crafted_l2_files(case_dir)
    files["container/signatures/timestamp-2.tsr"] = files["container/signatures/timestamp-1.tsr"]
    return files


declare(
    "integrity-levels",
    "l2-unlisted-receipt-file",
    "container",
    "container",
    "invalid",
    errors=("E_TS_FILE",),
    build=_s2_unlisted_receipt_l2_files,
    args=_S2_L2_ARGS,
    expected_container={
        "level_claimed": "L2",
        "anchor_verified": False,
        "timestamps": [
            {"index": 0, "path": "signatures/timestamp-1.tsr", "state": "invalid", "gen_time": None}
        ],
    },
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes="S2/F54 (§11.3, §12.2 W6 step 1): a valid L2 container carries a second, unlisted "
    "copy of its receipt as signatures/timestamp-2.tsr. The file checks fail (E_TS_FILE), "
    "so every listed receipt is invalid with gen_time null and nothing below runs.",
)


def _s2_l1_with_timestamp_files() -> dict[str, bytes]:
    files = _build_timestamped_container(
        SIMPLE_RECORDS(),
        lambda imprint: [("signatures/timestamp-1.tsr", _crafted_tsr(imprint), None)],
        level="L1",
    )
    return {**wrap(files), TSA_CERT_NAME: TSA_CERT()}


declare(
    "integrity-levels",
    "l1-lists-timestamp",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_LEVEL",),
    build=lambda case_dir: _s2_l1_with_timestamp_files(),
    args=_S2_L2_ARGS,
    records=[],
    notes="S2/F56 (§11.3: timestamps is empty for L0/L1, E_MANIFEST_LEVEL otherwise): an L1 "
    "manifest whose attestation lists a receipt fails the level/chain completeness step "
    "(§14.5 step (6)), before any record is verified.",
)


def _s2_misnamed_oversize_files() -> dict[str, bytes]:
    internal = recordlib.build_container(SIMPLE_RECORDS())
    internal["records/" + "AB" * 32 + ".json"] = b"{" + b" " * (_T16_OVERSIZE - 2) + b"}"
    return _wrap_internal(internal)


declare(
    "container",
    "oversize-record-file-misnamed",
    "container",
    "container",
    "invalid",
    errors=("E_JSON_SIZE", "E_MANIFEST_RECORD_EXTRA"),
    build=lambda case_dir: _s2_misnamed_oversize_files(),
    args=_S2_ARGS,
    records=[],
    notes="S2/F55 (§11.6 item 5, §13, §14.5 U8): records/ holds an unlisted file with an "
    "upper-case (so misnamed) hex name and 1,048,577 bytes. A records/ file is subject to "
    "MAX_RECORD_BYTES whether or not it is listed, so the records-listing phase reports "
    "both independent violations: E_MANIFEST_RECORD_EXTRA and E_JSON_SIZE.",
)


def _s2_deep_record_files() -> dict[str, bytes]:
    """A listed record nested 33 levels deep (MAX_JSON_DEPTH is 32).

    The record object is depth 1, ``body`` depth 2 and 31 nested arrays reach 33.
    The bytes are written by hand (JCS of ASCII strings and arrays is the
    sorted, separator-free JSON form); the digest is §2.2 over them.
    """
    deep = "[" * 31 + "]" * 31
    unsigned = (
        '{"actor":{"key":"%s","type":"human"},"body":{"deep":%s,"text":"deep"},'
        '"format":"weave-record/1","id":"s2-deep-record","kind":"example.note",'
        '"origin":{"instance":"%s","project":"example"},"recorded_at":"%s",'
        '"stage":"proposed"}' % (kid("human-1"), deep, kid("human-1"), recordlib.T0)
    ).encode("ascii")
    digest = "sha256:" + hashlib.sha256(keyutil.DIGEST_DOMAIN + unsigned).hexdigest()
    files = recordlib.build_container(SIMPLE_RECORDS())
    manifest = parse(files["manifest.json"])
    manifest["records"] = sorted(
        manifest["records"] + [{"digest": digest, "id": "s2-deep-record", "kind": "example.note"}],
        key=lambda entry: entry["digest"],
    )
    files["records/%s.json" % digest[len("sha256:"):]] = unsigned + b"\n"
    recordlib.seal_container(files, manifest)
    return _wrap_internal(files)


declare(
    "container",
    "record-nesting-above-limit",
    "container",
    "container",
    "invalid",
    errors=("E_JSON_SIZE",),
    build=lambda case_dir: _s2_deep_record_files(),
    args=_S2_ARGS,
    records=[],
    notes="S2/F60 (§1.9, §14.5 U8): a listed records/ file nests 33 levels deep. A depth "
    "above MAX_JSON_DEPTH is E_JSON_SIZE and, like any size violation of a records/ file, "
    "it is reported by the records-listing phase as E_JSON_SIZE (not as an unconfirmable "
    "digest, E_MANIFEST_RECORD_DIGEST); records [].",
)


# -- F44: present but structurally invalid targets are defined above; F58 (Y1):
#    identity is (origin.project, origin.instance, id) ---------------------------


def _s2_identity_reference_files() -> dict[str, bytes]:
    other_instance = note("s2-y1-target", key_name="human-2", body={"text": "human-2 copy"})
    wanted = note("s2-y1-target", body={"text": "the human-1 record that is not exported"})
    source = note(
        "s2-y1-source",
        refs=[{"rel": "derived_from", "ref": recordlib.make_ref(
            kid("human-1"), "s2-y1-target", recordlib.record_digest(wanted)
        )}],
    )
    return container([other_instance, source])


declare(
    "container",
    "reference-identity-includes-instance",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _s2_identity_reference_files(),
    args=_S2_ARGS,
    notices=("N_REF_MISSING",),
    records=(
        {"id": "s2-y1-source", "verdict": "valid", "errors": [],
         "refs": [{"index": 0, "rel": "derived_from", "state": "missing"}]},
    ),
    notes="S2/F58 (Y1; §4.1, §6.3): a record's identity is (origin.project, "
    "origin.instance, id). The reference names instance human-1 and id s2-y1-target; the "
    "context only has a record with that id under instance human-2 (another digest). No "
    "record with the referenced origin and id exists: missing, N_REF_MISSING (not "
    "unverifiable).",
)


def _s2_placeholder_other_instance_files() -> dict[str, bytes]:
    original = erased_original("s2-y1-erased")
    attestation = erasure_record(original, record_id="s2-y1-erasure")
    placeholder = erased_placeholder(original, attestation)
    placeholder = {**placeholder, "origin": recordlib.origin(kid("human-2"))}
    return container([placeholder, attestation])


declare(
    "erasure",
    "placeholder-of-another-instance",
    "container",
    "container",
    "invalid",
    errors=("E_ERASE_DIGEST_MISMATCH",),
    build=lambda case_dir: _s2_placeholder_other_instance_files(),
    args=ERASURE_ARGS,
    notes="S2/F58 (Y1; §10.3 rule 1): the erasure record erases (example, human-1, "
    "s2-y1-erased), but the only placeholder carries origin.instance human-2 (its digest is "
    "still the erased digest, which does not cover the placeholder's own origin). There is "
    "no placeholder with the erased record's identity: an origin/id mismatch, "
    "E_ERASE_DIGEST_MISMATCH.",
)


def _s2_two_instance_placeholders_files() -> dict[str, bytes]:
    records: list[dict[str, Any]] = []
    for signer in ("human-1", "human-2"):
        original = note("s2-y1-same-id", key_name=signer, body={"text": "erased by " + signer})
        attestation = erasure_record(original, record_id="s2-y1-erasure-" + signer, signer=signer)
        records += [erased_placeholder(original, attestation), attestation]
    return container(records)


declare(
    "erasure",
    "placeholders-same-id-two-instances",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _s2_two_instance_placeholders_files(),
    args=ERASURE_ARGS,
    notes="S2/F58 (Y1; §10.3 rule 3): two placeholders share project and id but have "
    "different instances (human-1 and human-2), each with its own signed erasure record. "
    "They are placeholders for two different targets, so there is no contradiction: valid, "
    "no E_ERASE_CONTRADICTION.",
)



def _s2_erasure_two_rules_files() -> dict[str, bytes]:
    original = erased_original("s2-f48-erased")
    attestation = erasure_record(original, record_id="s2-f48-erasure")
    placeholder = erased_placeholder(original, attestation, digest="sha256:" + "77" * 32)
    placeholder["attestation"] = {**placeholder["attestation"], "digest": "sha256:" + "66" * 32}
    return container([placeholder, attestation])


declare(
    "erasure",
    "cross-checks-reported-independently",
    "container",
    "container",
    "invalid",
    errors=("E_ERASE_ATTESTATION", "E_ERASE_DIGEST_MISMATCH"),
    build=lambda case_dir: _s2_erasure_two_rules_files(),
    args=ERASURE_ARGS,
    notes="S2/F48 (§10.3, §14.5: the failing stage reports every violation it finds): the "
    "placeholder's digest is not the erased digest (rule 1, E_ERASE_DIGEST_MISMATCH) and "
    "its attestation reference names another digest (rule 2, E_ERASE_ATTESTATION). Each "
    "rule is evaluated independently, so both codes are reported.",
)

# -- F68 (Z1): §5.5.2 step 6 walks the whole chain before the depth bound -------

_S2_LATE = "2026-11-11T00:00:00.000Z"


def _s2_deep_chain_files(
    *,
    note_at: str = recordlib.T4,
    revoke_root: bool = False,
    tenth_grant: bool = False,
) -> dict[str, bytes]:
    records, deepest, final_grantee = _grant_chain_records(9)
    if tenth_grant:
        other = "agent-2" if final_grantee == "agent-1" else "agent-1"
        records.append(
            delegated_grant(
                deepest,
                record_id="grant-depth-10",
                sub_granter=final_grantee,
                grantee=other,
                kinds=("weave.grant", "example.note"),
                actions=("grant", "propose", "accept"),
                valid_from=recordlib.T0,
                valid_until=recordlib.T9,
                transferable=True,
                recorded_at=note_at,
            )
        )
    else:
        records.append(
            agent_action(
                deepest, record_id="grant-depth-9-note", key_name=final_grantee,
                recorded_at=note_at, stage="accepted",
            )
        )
    if revoke_root:
        records.append(
            grant_revocation(records[0], record_id="grant-depth-root-revoked",
                             effective_at=recordlib.T2)
        )
    return _wrap_internal(recordlib.build_container(records))


for _name, _kwargs, _subject, _code, _why in (
    ("chain-depth-9-root-revoked", dict(revoke_root=True), "grant-depth-9-note",
     "E_GRANT_REVOKED",
     "the note citing the depth-9 grant (nine parent links, one beyond the bound) is "
     "recorded at T4, and the root grant is revoked by a valid revocation effective at T2. "
     "Step 6 judges the cited grant and every ancestor, so the revoked root, which lies "
     "beyond the depth bound, is found before step 7"),
    ("chain-depth-9-expired", dict(note_at=_S2_LATE), "grant-depth-9-note", "E_GRANT_EXPIRED",
     "the note citing the depth-9 grant is recorded after every grant's valid_until (T9). "
     "Step 6 (validity) precedes step 7 (depth)"),
    ("chain-depth-10-grant-root-revoked", dict(revoke_root=True, tenth_grant=True),
     "grant-depth-10", "E_GRANT_REVOKED",
     "a grant record cites the depth-9 grant, so its own parent chain has nine links; it is "
     "recorded at T4 and the root grant is revoked at T2. A grant record's ancestors are "
     "judged at its recorded_at by the same walk"),
    ("chain-depth-10-grant-expired", dict(note_at=_S2_LATE, tenth_grant=True),
     "grant-depth-10", "E_GRANT_EXPIRED",
     "a grant record citing the depth-9 grant is recorded after every ancestor's valid_until"),
):
    declare(
        "grant",
        _name,
        "container",
        "container",
        "unverifiable",
        errors=(_code,),
        build=lambda case_dir, _kwargs=_kwargs: _s2_deep_chain_files(**_kwargs),
        args=GRANT_ARGS,
        records=({"id": _subject, "verdict": "unverifiable", "errors": [_code]},),
        notes="S2/F68 (Z1; §5.5.2: the chain is evaluated in the listed order and the first "
        "failing check decides): " + _why + ", so the record is unverifiable " + _code
        + ", not E_GRANT_UNRESOLVED.",
    )


# -- F57 / F66: the universal rules of 1a inside an open type -------------------

_S2_VALID_L2 = dict(
    args=_S2_L2_ARGS,
    expected_container={
        "level_claimed": "L2",
        "level_verified": "L0",
        "anchor_verified": True,
        "timestamps": [
            {"index": 0, "path": "signatures/timestamp-1.tsr", "state": "verified",
             "gen_time": "2026-11-01T00:00:00.000Z"}
        ],
    },
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
)

for _name, _identifier, _content, _verdict, _why in (
    ("l2-ts-der-universal-tag-zero", b"\x00", b"", "invalid",
     "the value is 00 00: universal tag number 0 (end-of-contents), which X.690 reserves "
     "for the indefinite form; DER never contains it"),
    ("l2-ts-der-universal-tag-zero-nested", b"\x30", b"\x00\x00", "invalid",
     "the value is 30 02 00 00: a SEQUENCE holding universal tag 0"),
    ("l2-ts-der-enumerated-nonminimal", b"\x0a", b"\x00\x01", "invalid",
     "the value is 0a 02 00 01: an ENUMERATED with a redundant leading zero octet; "
     "ENUMERATED is encoded as an INTEGER (X.690 §8.4), so the INTEGER rule applies"),
    ("l2-ts-der-enumerated-minimal", b"\x0a", b"\x01", "valid",
     "the value is 0a 01 01, a minimal ENUMERATED (control)"),
    ("l2-ts-der-external-primitive", b"\x08", b"\x00", "invalid",
     "the value is 08 01 00: EXTERNAL in the primitive form; EXTERNAL is SEQUENCE-based "
     "and constructed-only (X.690 §8.18)"),
    ("l2-ts-der-embedded-pdv-primitive", b"\x0b", b"\x00", "invalid",
     "the value is 0b 01 00: EMBEDDED PDV in the primitive form (constructed-only, "
     "X.690 §8.19)"),
    ("l2-ts-der-character-string-primitive", b"\x1d", b"\x00", "invalid",
     "the value is 1d 01 00: the unrestricted CHARACTER STRING in the primitive form "
     "(constructed-only, X.690 §8.21)"),
    ("l2-ts-der-external-constructed", b"\x28", b"\x02\x01\x01", "valid",
     "the value is 28 03 02 01 01: EXTERNAL in the constructed form, judged by its "
     "framing only (control)"),
    ("l2-ts-der-embedded-pdv-constructed", b"\x2b", b"\x02\x01\x01", "valid",
     "the value is 2b 03 02 01 01: EMBEDDED PDV in the constructed form (control)"),
    ("l2-ts-der-character-string-constructed", b"\x3d", b"\x02\x01\x01", "valid",
     "the value is 3d 03 02 01 01: CHARACTER STRING in the constructed form (control)"),
):
    _expected = _S2_VALID_L2 if _verdict == "valid" else _W3_SCHEMA_EXPECTED
    declare(
        "integrity-levels",
        _name,
        "container",
        "container",
        _verdict,
        build=lambda case_dir, _identifier=_identifier, _content=_content: _crafted_l2_files(
            case_dir,
            tsr_factory=lambda imprint: _x1_resigned(_x1_unsigned_value(_identifier, _content))(
                _crafted_tsr(imprint)
            ),
        ),
        notes="S2/F57/F66 (§12.2 1a, decided by principle as X.690 in full for the universal "
        "types it names): the receipt gains one unregistered unsigned attribute (an open "
        "type, judged by its framing and the universal rules of 1a only); "
        + _why
        + ". The receipt is otherwise fully re-signed with the test TSA key.",
        **_expected,
    )


# -- F62 / F63 / F59: the signer certificate under 1e ---------------------------


def _s2_pem(der: bytes) -> bytes:
    """PEM text of DER bytes, written directly (no certificate decoder involved)."""
    import base64

    text = base64.b64encode(der).decode("ascii")
    lines = [text[index:index + 64] for index in range(0, len(text), 64)]
    return ("-----BEGIN CERTIFICATE-----\n" + "\n".join(lines)
            + "\n-----END CERTIFICATE-----\n").encode("ascii")


def _s2_signer_certificate(edit: Callable[[_DerNode], None]) -> bytes:
    """The committed TSA certificate, edited and its TBSCertificate re-signed."""
    certificate = _der_tree(_tsa_certificate_der())
    edit(certificate)
    signature = _tsa_private_key().sign(
        _der_encode(certificate.children[0]), crypto_padding.PKCS1v15(), crypto_hashes.SHA256()
    )
    certificate.children[2].content = b"\x00" + signature
    return _der_encode(certificate)


def _s2_tbs(certificate: _DerNode) -> _DerNode:
    return certificate.children[0]


def _s2_drop_version(certificate: _DerNode) -> None:
    tbs = _s2_tbs(certificate)
    if tbs.children[0].tag != 0xA0:
        raise SystemExit("TSA certificate has no explicit version")
    tbs.children.pop(0)


def _s2_set_version(value: int) -> Callable[[_DerNode], None]:
    def edit(certificate: _DerNode) -> None:
        _s2_tbs(certificate).children[0].children[0].content = bytes([value])

    return edit


def _s2_drop_extensions(certificate: _DerNode) -> None:
    tbs = _s2_tbs(certificate)
    tbs.children = [child for child in tbs.children if child.tag != 0xA3]


def _s2_add_issuer_unique_id(certificate: _DerNode) -> None:
    _s2_tbs(certificate).children.append(_w3_node(0x81, content=b"\x00\x5a"))


def _s2_chain(*edits: Callable[[_DerNode], None]) -> Callable[[_DerNode], None]:
    def edit(certificate: _DerNode) -> None:
        for step in edits:
            step(certificate)

    return edit


def _s2_subject_printable(text: bytes) -> Callable[[_DerNode], None]:
    def edit(certificate: _DerNode) -> None:
        tbs = _s2_tbs(certificate)
        subject_index = 5 if tbs.children[0].tag == 0xA0 else 4
        tbs.children[subject_index] = _w3_node(0x30, children=[_w3_node(0x31, children=[
            _w3_node(0x30, children=[_w3_oid("2.5.4.3"), _w3_node(0x13, content=text)])
        ])])

    return edit


def _s2_tbs_signature_params_octets(certificate: _DerNode) -> None:
    algorithm = _s2_tbs(certificate).children[2]
    if algorithm.tag != 0x30 or algorithm.children[1].tag != 0x05:
        raise SystemExit("unexpected TBSCertificate.signature encoding")
    algorithm.children[1] = _w3_node(0x04, content=b"")


def _s2_explicit_critical_false(certificate: _DerNode) -> None:
    extensions = next(child for child in _s2_tbs(certificate).children if child.tag == 0xA3)
    extension = extensions.children[0].children[0]
    extension.children[1] = _w3_node(0x01, content=b"\x00")


def _s2_certificate_files(
    case_dir: Path, certificate_der: bytes, *, anchor_is_signer: bool
) -> dict[str, bytes]:
    """L2 files whose receipt is signed under *certificate_der*.

    The trust anchor is that certificate when it is itself a well-formed anchor;
    otherwise the committed TSA certificate (a malformed anchor would be a usage
    error, §14.1, and a vector cannot express one).
    """
    files = _crafted_l2_files(
        case_dir,
        tsr_factory=lambda imprint: _crafted_tsr(imprint, certificate_der=certificate_der),
        trust_name=None,
    )
    files[TSA_CERT_NAME] = _s2_pem(certificate_der) if anchor_is_signer else TSA_CERT()
    return files


for _name, _edit, _verdict, _errors, _why in (
    ("l2-ts-signer-cert-v1-with-extensions", _s2_drop_version, "invalid", ("E_TS_SCHEMA",),
     "the signer certificate omits version (v1) but carries extensions; RFC 5280 "
     "§4.1.2.1/§4.1.2.9: extensions require v3"),
    ("l2-ts-signer-cert-v1-with-issuer-unique-id",
     _s2_chain(_s2_drop_version, _s2_drop_extensions, _s2_add_issuer_unique_id),
     "invalid", ("E_TS_SCHEMA",),
     "the signer certificate is v1 (version absent, no extensions) and carries "
     "issuerUniqueID; RFC 5280 §4.1.2.8: the unique identifiers require v2 or v3"),
    ("l2-ts-signer-cert-v2-with-issuer-unique-id",
     _s2_chain(_s2_set_version(1), _s2_drop_extensions, _s2_add_issuer_unique_id),
     "invalid", ("E_TS_CERT",),
     "the signer certificate is v2 with issuerUniqueID and no extensions: a well-formed "
     "X.509 certificate, so check 1 passes; without extensions it has no timeStamping EKU, "
     "so check 11 fails (E_TS_CERT)"),
    ("l2-ts-signer-cert-version-v4", _s2_set_version(3), "invalid", ("E_TS_SCHEMA",),
     "the signer certificate's version is 3 (v4), outside v1..v3"),
    ("l2-ts-signer-cert-subject-printable-at-star", _s2_subject_printable(b"a@b*"), "valid", (),
     "the signer certificate's subject CN is the PrintableString a@b*, whose characters "
     "are outside the PrintableString set; AttributeTypeAndValue.value is an open type "
     "(1c), judged by its framing only, so the certificate decodes and verifies"),
    ("l2-ts-signer-cert-tbs-signature-params-octets", _s2_tbs_signature_params_octets,
     "valid", (),
     "the signer certificate's TBSCertificate.signature parameters are 04 00; "
     "AlgorithmIdentifier.parameters is an open type outside the signer's SignerInfo "
     "algorithms (1c)"),
    ("l2-ts-signer-cert-outer-signature-params-octets", _x7_outer_algorithm_params_octets,
     "valid", (),
     "the signer certificate's outer signatureAlgorithm parameters are 04 00 (an open type, "
     "1c)"),
    ("l2-ts-signer-cert-extension-critical-false", _s2_explicit_critical_false,
     "invalid", ("E_TS_SCHEMA",),
     "the signer certificate's basicConstraints extension writes critical FALSE explicitly; "
     "Extension.critical is BOOLEAN DEFAULT FALSE (1c DEFAULT table), so the encoded "
     "default is a DER violation"),
):
    _certificate_expected: dict[str, Any] = dict(
        args=_S2_L2_ARGS,
        records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    )
    if _verdict == "valid":
        _certificate_expected["expected_container"] = {"anchor_verified": True}
    declare(
        "integrity-levels",
        _name,
        "container",
        "container",
        _verdict,
        errors=_errors,
        build=lambda case_dir, _edit=_edit, _anchor=(_errors != ("E_TS_SCHEMA",)): (
            _s2_certificate_files(case_dir, _s2_signer_certificate(_edit), anchor_is_signer=_anchor)
        ),
        notes="S2/F62/F63/F59 (§12.2 1e, decided by principle: the RFC 5280 module "
        "definition and its version constraints, never a parsing library's habits): "
        + _why
        + ". The certificate is re-signed with the test TSA key and the receipt carries it "
        "as signer certificate (ESS signingCertificateV2 updated). The case's trust anchor "
        "is that certificate when it is a well-formed X.509 certificate, otherwise the "
        "committed test TSA certificate (a malformed anchor is a usage error, §14.1).",
        **_certificate_expected,
    )


# -- F59 (Y2): TSTInfo extension critical FALSE and a non-null chain-head renews --


def _s2_tst_extension(critical: bytes | None) -> Callable[[_DerNode], None]:
    def edit(tree: _DerNode) -> None:
        def add(tst_info: _DerNode) -> None:
            parts = [_w3_oid("1.2.3.4.9.1")]
            if critical is not None:
                parts.append(_w3_node(0x01, content=critical))
            parts.append(_w3_node(0x04, content=b"\x05\x00"))
            tst_info.children.append(
                _w3_node(0xA1, children=[_w3_node(0x30, children=parts)])
            )

        _w3_tst_info_edit(tree, add)

    return edit


for _name, _critical, _verdict, _why in (
    ("l2-ts-tst-extension-critical-false", b"\x00", "invalid",
     "TSTInfo carries one extension that writes critical FALSE explicitly; "
     "Extension.critical is BOOLEAN DEFAULT FALSE for TSTInfo extensions too (1c DEFAULT "
     "table)"),
    ("l2-ts-tst-extension-critical-absent", None, "valid",
     "TSTInfo carries one extension with critical absent (control)"),
):
    declare(
        "integrity-levels",
        _name,
        "container",
        "container",
        _verdict,
        build=lambda case_dir, _critical=_critical: _crafted_l2_files(
            case_dir,
            tsr_factory=lambda imprint: _x1_resigned(_s2_tst_extension(_critical))(
                _crafted_tsr(imprint)
            ),
        ),
        notes="S2/F59 (Y2; §12.2 1c): " + _why + ". The edited TSTInfo is re-signed with "
        "the test TSA key (messageDigest recomputed).",
        **(_S2_VALID_L2 if _verdict == "valid" else _W3_SCHEMA_EXPECTED),
    )


def _s2_chain_head_renews_files(case_dir: Path, renews: str) -> dict[str, bytes]:
    files = _build_timestamped_container(
        SIMPLE_RECORDS(),
        lambda imprint: [("signatures/timestamp-1.tsr", _crafted_tsr(imprint), renews)],
    )
    return {**wrap(files), TSA_CERT_NAME: TSA_CERT()}


for _name, _renews, _why in (
    ("l2-ts-chain-head-renews-itself", "signatures/timestamp-1.tsr",
     "the single receipt's renews names its own path"),
    ("l2-ts-chain-head-renews-unlisted", "signatures/timestamp-7.tsr",
     "the single receipt's renews names a path that is not listed"),
):
    declare(
        "integrity-levels",
        _name,
        "container",
        "container",
        "invalid",
        errors=("E_TS_RENEWAL",),
        build=lambda case_dir, _renews=_renews: _s2_chain_head_renews_files(case_dir, _renews),
        args=_S2_L2_ARGS,
        records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
        notes="S2/F59 (Y2; §11.3, §12.4, §12.2 check 14): " + _why + ". renews is null for "
        "the first receipt of the chain and the chain has exactly one receipt with renews "
        "null, so the chain shape fails: E_TS_RENEWAL.",
    )


# -- F65: a P-384 ECDSA timestamp signer -------------------------------------

_S2_P384_ORDER = int(
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf"
    "581a0db248b0a77aecec196accc52973",
    16,
)
_S2_P384: dict[str, Any] = {}


def _s2_p384_key() -> Any:
    from cryptography.hazmat.primitives.asymmetric import ec as crypto_ec

    if "key" not in _S2_P384:
        scalar = int.from_bytes(
            hashlib.sha384(b"weave-record/1/test-tsa-p384").digest(), "big"
        ) % (_S2_P384_ORDER - 1) + 1
        _S2_P384["key"] = crypto_ec.derive_private_key(scalar, crypto_ec.SECP384R1())
    return _S2_P384["key"]


def _s2_p384_sign(message: bytes, digest: str) -> bytes:
    from cryptography.hazmat.primitives.asymmetric import ec as crypto_ec

    algorithm = crypto_hashes.SHA384() if digest == "sha384" else crypto_hashes.SHA256()
    return _s2_p384_key().sign(message, crypto_ec.ECDSA(algorithm, deterministic_signing=True))


def _s2_p384_certificate() -> bytes:
    """A deterministic self-signed P-384 timeStamping certificate (ECDSA, RFC 6979)."""
    if "certificate" in _S2_P384:
        return _S2_P384["certificate"]
    spki = _s2_p384_key().public_key().public_bytes(
        crypto_serialization.Encoding.DER,
        crypto_serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    name = asn1_x509.Name.build({"common_name": "Hyphaweave S2 test TSA P-384 (test only)"})
    tbs = asn1_x509.TbsCertificate()
    tbs["version"] = "v3"
    tbs["serial_number"] = 7384
    tbs["signature"] = {"algorithm": "sha384_ecdsa"}
    tbs["issuer"] = name
    validity = asn1_x509.Validity()
    validity["not_before"] = asn1_x509.Time(
        {"utc_time": datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)}
    )
    validity["not_after"] = asn1_x509.Time(
        {"general_time": datetime.datetime(2126, 1, 1, tzinfo=datetime.timezone.utc)}
    )
    tbs["validity"] = validity
    tbs["subject"] = name
    tbs["subject_public_key_info"] = asn1_x509.PublicKeyInfo.load(spki)
    tbs["extensions"] = [
        asn1_x509.Extension({"extn_id": "key_usage", "critical": True,
                             "extn_value": asn1_x509.KeyUsage({"digital_signature"})}),
        asn1_x509.Extension({"extn_id": "extended_key_usage", "critical": True,
                             "extn_value": asn1_x509.ExtKeyUsageSyntax(["time_stamping"])}),
    ]
    certificate = asn1_x509.Certificate()
    certificate["tbs_certificate"] = tbs
    certificate["signature_algorithm"] = {"algorithm": "sha384_ecdsa"}
    certificate["signature_value"] = _s2_p384_sign(tbs.dump(), "sha384")
    _S2_P384["certificate"] = certificate.dump()
    return _S2_P384["certificate"]


_S2_ECDSA_SHA256 = "1.2.840.10045.4.3.2"
_S2_ECDSA_SHA384 = "1.2.840.10045.4.3.3"
_S2_SHA256_RSA = "1.2.840.113549.1.1.11"


def _s2_p384_tsr(
    algorithm: str, *, with_null: bool = False, digest: str = "sha384", tamper: bool = False,
) -> Callable[[bytes], bytes]:
    def factory(imprint: bytes) -> bytes:
        tree = _der_tree(_crafted_tsr(imprint, certificate_der=_s2_p384_certificate()))
        signer_info = _w3_signer_info(tree)
        position = next(
            index for index, child in enumerate(signer_info.children) if child.tag == 0xA0
        )
        parts = [_w3_oid(algorithm)]
        if with_null:
            parts.append(_w3_node(0x05, content=b""))
        signer_info.children[position + 1] = _w3_node(0x30, children=parts)
        if algorithm == _S2_SHA256_RSA:
            _x1_resign(tree)
        else:
            _x1_resign(tree, sign=lambda message: _s2_p384_sign(message, digest))
        if tamper:
            signature = signer_info.children[position + 2]
            signature.content = signature.content[:-1] + bytes([signature.content[-1] ^ 0x01])
        return _der_encode(tree)

    return factory


def _s2_p384_files(case_dir: Path, factory: Callable[[bytes], bytes]) -> dict[str, bytes]:
    files = _crafted_l2_files(case_dir, tsr_factory=factory, trust_name=None)
    files[TSA_CERT_NAME] = _s2_pem(_s2_p384_certificate())
    return files


for _name, _factory, _verdict, _errors, _why in (
    ("l2-ts-signer-p384-sha384", _s2_p384_tsr(_S2_ECDSA_SHA384), "valid", (),
     "ecdsa-with-SHA384 with the parameters absent (RFC 5758 §3.2)"),
    ("l2-ts-signer-p384-sha256", _s2_p384_tsr(_S2_ECDSA_SHA256, digest="sha256"), "valid", (),
     "ecdsa-with-SHA256 with a P-384 key (the curve does not fix the hash)"),
    ("l2-ts-signer-p384-sha384-params-null", _s2_p384_tsr(_S2_ECDSA_SHA384, with_null=True),
     "invalid", ("E_TS_SCHEMA",),
     "ecdsa-with-SHA384 with NULL parameters; for ECDSA the parameters MUST be absent "
     "(§12.2 1c X6 table)"),
    ("l2-ts-signer-p384-signature-tampered", _s2_p384_tsr(_S2_ECDSA_SHA384, tamper=True),
     "invalid", ("E_TS_CMS",),
     "ecdsa-with-SHA384 whose signature's last octet is flipped after signing (check 10)"),
    ("l2-ts-signer-p384-with-rsa-algorithm", _s2_p384_tsr(_S2_SHA256_RSA, with_null=True),
     "invalid", ("E_TS_CMS",),
     "sha256WithRSAEncryption with the P-384 signer key: a key the allowlisted algorithm "
     "cannot use fails check 10 (E_TS_CMS), not check 6"),
):
    _p384_expected: dict[str, Any] = dict(
        args=_S2_L2_ARGS,
        records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    )
    if _verdict == "valid":
        _p384_expected["expected_container"] = {"anchor_verified": True}
    declare(
        "integrity-levels",
        _name,
        "container",
        "container",
        _verdict,
        errors=_errors,
        build=lambda case_dir, _factory=_factory: _s2_p384_files(case_dir, _factory),
        notes="S2/F65 (§12.2 checks 1c, 6, 10): the receipt's signer is a deterministic "
        "P-384 test certificate (self-signed, timeStamping EKU), and the receipt is signed "
        "with that key using RFC 6979 deterministic ECDSA; the case's trust anchor is that "
        "certificate. The SignerInfo uses " + _why + ".",
        **_p384_expected,
    )


# ---------------------------------------------------------------------------
# S2-FIX1 (decision 2026-11-15 #18): the founder's rulings Q1-Q5 and the
# review items T1-T8 of the S2 round. Every expected conclusion below is
# hand-written from the specification text.
# ---------------------------------------------------------------------------

# -- T1 / Q2: a signature that fails §9.4 gives no other key material or trust.
#    Only the signature of the key the record states for itself (a declaration's
#    body.key, a rotation's new_key) is left out when admission is decided (§5.3).


def _fix1_rotation_records(
    *, compromised: str, recorded_at: str = recordlib.T0
) -> list[dict[str, Any]]:
    """A device key declared at T0, rotated at *recorded_at*; *compromised* is
    ``"old"`` or ``"new"``: that key has a key-compromise revocation at T1."""
    old_private, old_public, old_id = derived_key("fix1-rotation-old")
    new_private, new_public, new_id = derived_key("fix1-rotation-new")
    declaration = _s2_declaration("fix1-rotation-old", record_id="key-declared-fix1-rotation-old")
    revocation = _s2_revocation(
        old_id if compromised == "old" else new_id,
        reason="key-compromise",
        effective_at=recordlib.T1,
        record_id="key-revoked-fix1-rotation",
    )
    rotation = recordlib.build_record(
        kind="weave.key.rotated",
        id="key-rotated-fix1",
        actor={"type": "device", "key": old_id},
        body={
            "new_key": new_id,
            "new_public_key": keyutil.b64url_encode(new_public),
            "old_key": old_id,
            "old_public_key": keyutil.b64url_encode(old_public),
        },
        stage="accepted",
        recorded_at=recorded_at,
        origin_instance=old_id,
    )
    rotation = {
        **rotation,
        "sigs": sorted(
            [
                _derived_signature(old_private, old_id, rotation),
                _derived_signature(new_private, new_id, rotation),
            ],
            key=lambda entry: entry["key"],
        ),
    }
    note_record = _s2_derived_note("fix1-rotation-new", "fix1-note-by-new-key", recordlib.T3)
    return [declaration, revocation, rotation, note_record]


def _fix1_rotation_expected(compromised: str) -> tuple[dict[str, Any], ...]:
    records = _fix1_rotation_records(compromised=compromised)
    rotation, note_record = records[2], records[3]
    old_id = derived_key("fix1-rotation-old")[2]
    new_id = derived_key("fix1-rotation-new")[2]
    if compromised == "old":
        rotation_states = {old_id: "unverified", new_id: "valid"}
        note_expected = {
            "id": "fix1-note-by-new-key",
            "verdict": "unverifiable",
            "errors": ["E_KEY_UNKNOWN"],
            "sigs": _s2_sigs(note_record, {new_id: "unverified"}),
        }
    else:
        rotation_states = {old_id: "valid", new_id: "unverified"}
        note_expected = {
            "id": "fix1-note-by-new-key",
            "verdict": "invalid",
            "errors": ["E_KEY_COMPROMISED"],
            "sigs": _s2_sigs(note_record, {new_id: "unverified"}),
        }
    declaration_expected: dict[str, Any] = {
        "id": "key-declared-fix1-rotation-old", "verdict": "valid", "errors": [],
    }
    if compromised == "old":
        # A1 (§9.4 case 3): the old key's own declaration (T0) is self-signed by a key
        # with a key-compromise revocation and the L0 container has no evidence.
        declaration_expected = {
            "id": "key-declared-fix1-rotation-old",
            "verdict": "invalid",
            "errors": ["E_KEY_COMPROMISED"],
            "sigs": _s2_sigs(records[0], {old_id: "unverified", kid("human-1"): "valid"}),
        }
    return (
        declaration_expected,
        {"id": "key-revoked-fix1-rotation", "verdict": "valid", "errors": []},
        {
            "id": "key-rotated-fix1",
            "verdict": "invalid",
            "errors": ["E_KEY_COMPROMISED"],
            "sigs": _s2_sigs(rotation, rotation_states),
        },
        note_expected,
    )


declare(
    "key-lifecycle",
    "rotation-old-key-compromised-backdated-note-by-new-key",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_COMPROMISED", "E_KEY_UNKNOWN"),
    build=lambda case_dir: container(_fix1_rotation_records(compromised="old"), level="L0"),
    args=_S2_ARGS,
    records=_fix1_rotation_expected("old"),
    notes="S2-FIX1 T1 (Q2; §5.3, §9.4 case 3): a device key has a valid key-compromise "
    "revocation effective at T1; a rotation from that old key to a new key claims T0, "
    "before the compromise, and the L0 container has no timestamp evidence at all (so "
    "the old key's own declaration is invalid E_KEY_COMPROMISED as well, A1). The "
    "rotation's old-key signature fails §9.4 (invalid E_KEY_COMPROMISED), and a signature "
    "that fails §9.4 gives another key neither material nor trust: the rotation supplies "
    "no new-key material, so a note signed by the new key at T3 is unverifiable "
    "E_KEY_UNKNOWN (sigs state unverified). Without this a thief holding the old key "
    "could backdate a rotation to a key of their own and sign valid records with it.",
)

declare(
    "key-lifecycle",
    "rotation-new-key-compromised-note-by-new-key",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_COMPROMISED",),
    build=lambda case_dir: container(_fix1_rotation_records(compromised="new"), level="L0"),
    args=_S2_ARGS,
    records=_fix1_rotation_expected("new"),
    notes="S2-FIX1 T1 (Q2; §5.3, §9.4 case 3): the same L0 container, but the key-compromise "
    "revocation names the new key. The rotation's new-key signature fails §9.4, so the "
    "rotation is invalid E_KEY_COMPROMISED; that is the signature of the key the rotation "
    "states for itself, the one signature left out when admission is decided (§5.3), so "
    "the rotation still supplies the new key's material and the note signed by the new "
    "key at T3 is judged under the new key's own lifecycle: invalid E_KEY_COMPROMISED, "
    "not unverifiable E_KEY_UNKNOWN.",
)


def _fix1_with_note(files_records: list[dict[str, Any]], name: str, note_id: str) -> dict[str, bytes]:
    return container(files_records + [_s2_derived_note(name, note_id, recordlib.T3)])


def _fix1_rotation_retired_records() -> list[dict[str, Any]]:
    files = _s2_rotation_old_retired_files()
    return [parse(data) for path, data in sorted(files.items()) if path.startswith("container/records/")]


def _fix1_cosigner_retired_records() -> list[dict[str, Any]]:
    files = _s2_cosigner_retired_files()
    return [parse(data) for path, data in sorted(files.items()) if path.startswith("container/records/")]


declare(
    "key-lifecycle",
    "rotation-old-key-retired-note-by-new-key",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_REVOKED", "E_KEY_UNKNOWN"),
    build=lambda case_dir: _fix1_with_note(
        _fix1_rotation_retired_records(), "s2-rotation-new", "fix1-note-by-rotated-in-key"
    ),
    args=_S2_ARGS,
    records=(
        {"id": "key-rotated-s2-after-retirement", "verdict": "invalid", "errors": ["E_KEY_REVOKED"]},
        {
            "id": "fix1-note-by-rotated-in-key",
            "verdict": "unverifiable",
            "errors": ["E_KEY_UNKNOWN"],
            "sigs": [{"key": derived_key("s2-rotation-new")[2], "state": "unverified"}],
        },
    ),
    notes="S2-FIX1 T1 (Q2; §5.3, §9.4): key-lifecycle/rotation-old-key-retired (a rotation "
    "recorded at T2 whose old key was retired at T1, invalid E_KEY_REVOKED) plus a note "
    "signed by the rotated-in key at T3. The old-key signature fails §9.4, so the "
    "rotation supplies no new-key material: the note is unverifiable E_KEY_UNKNOWN.",
)

declare(
    "key-lifecycle",
    "declaration-cosigner-retired-note-by-device",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_REVOKED", "E_KEY_UNKNOWN"),
    build=lambda case_dir: _fix1_with_note(
        _fix1_cosigner_retired_records(), "s2-cosigned-device", "fix1-note-by-cosigned-device"
    ),
    args=_S2_ARGS,
    records=(
        {"id": "key-declared-s2-cosigned-device", "verdict": "invalid", "errors": ["E_KEY_REVOKED"]},
        {
            "id": "fix1-note-by-cosigned-device",
            "verdict": "unverifiable",
            "errors": ["E_KEY_UNKNOWN"],
            "sigs": [{"key": derived_key("s2-cosigned-device")[2], "state": "unverified"}],
        },
    ),
    notes="S2-FIX1 T1 (Q2; §5.3, §9.4): key-lifecycle/declaration-cosigner-retired (a device "
    "declaration recorded at T2 whose owner cosignature is by human-2, retired at T1, "
    "invalid E_KEY_REVOKED) plus a note signed by the device key at T3. The owner "
    "cosignature fails §9.4, so the declaration gives the device key neither material nor "
    "trust: the note is unverifiable E_KEY_UNKNOWN.",
)


def _fix1_owner_compromised_records() -> list[dict[str, Any]]:
    revocation = recordlib.key_revocation(
        "human-2", reason="key-compromise", effective_at=recordlib.T1, signer_name="human-1",
        record_id="key-revoked-fix1-human-2",
    )
    declaration = _s2_declaration(
        "fix1-owner-compromised-device",
        record_id="key-declared-fix1-owner-compromised-device",
        owner="human-2",
        recorded_at=recordlib.T0,
        cosigners=("human-2",),
    )
    return [revocation, declaration]


declare(
    "key-lifecycle",
    "declaration-cosigner-compromised-note-by-device",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_COMPROMISED", "E_KEY_UNKNOWN"),
    build=lambda case_dir: _fix1_with_note(
        _fix1_owner_compromised_records(), "fix1-owner-compromised-device",
        "fix1-note-by-owner-compromised-device",
    ),
    args=_S2_ARGS,
    records=(
        {"id": "key-revoked-fix1-human-2", "verdict": "valid", "errors": []},
        {
            "id": "key-declared-fix1-owner-compromised-device",
            "verdict": "invalid",
            "errors": ["E_KEY_COMPROMISED"],
            "sigs": _s2_sigs(
                _fix1_owner_compromised_records()[1],
                {derived_key("fix1-owner-compromised-device")[2]: "valid",
                 kid("human-2"): "unverified"},
            ),
        },
        {
            "id": "fix1-note-by-owner-compromised-device",
            "verdict": "unverifiable",
            "errors": ["E_KEY_UNKNOWN"],
            "sigs": [{"key": derived_key("fix1-owner-compromised-device")[2], "state": "unverified"}],
        },
    ),
    notes="S2-FIX1 T1 (Q2; §5.3, §9.4 case 3): human-2 has a valid key-compromise "
    "revocation effective at T1. A new device declaration owned by human-2 claims T0 and "
    "carries human-2's owner cosignature; the L0 container has no timestamp evidence. The "
    "cosignature fails §9.4 (invalid E_KEY_COMPROMISED), so the declaration gives the "
    "device key neither material nor trust, and a note signed by the device at T3 is "
    "unverifiable E_KEY_UNKNOWN. Without this a thief holding human-2's key could "
    "backdate a declaration of a device key of their own.",
)


# -- T2: invalid beats unverifiable across signature entries (§4.4 step 2, §14.5) --


def _fix1_revoked_entry_and_unknown_key_files() -> dict[str, bytes]:
    first_private, _first_public, first_id = derived_key("fix1-retired-signer")
    second_private, _second_public, second_id = derived_key("fix1-undeclared-signer")
    declaration = _s2_declaration("fix1-retired-signer", record_id="key-declared-fix1-retired-signer")
    revocation = _s2_revocation(
        first_id, reason="retired", effective_at=recordlib.T1,
        record_id="key-revoked-fix1-retired-signer",
    )
    record = recordlib.build_record(
        kind="example.note",
        id="fix1-retired-and-undeclared-note",
        actor={"type": "device", "key": first_id},
        body={"text": "a retired signer and an undeclared signer"},
        recorded_at=recordlib.T2,
        origin_instance=first_id,
    )
    record = {
        **record,
        "sigs": sorted(
            [
                _derived_signature(first_private, first_id, record),
                _derived_signature(second_private, second_id, record),
            ],
            key=lambda entry: entry["key"],
        ),
    }
    return container([declaration, revocation, record])


def _fix1_revoked_entry_expected() -> dict[str, Any]:
    files = _fix1_revoked_entry_and_unknown_key_files()
    record = next(
        parse(data) for path, data in files.items()
        if path.startswith("container/records/")
        and parse(data).get("id") == "fix1-retired-and-undeclared-note"
    )
    return {
        "id": "fix1-retired-and-undeclared-note",
        "verdict": "invalid",
        "errors": ["E_KEY_REVOKED"],
        "sigs": _s2_sigs(
            record,
            {derived_key("fix1-retired-signer")[2]: "unverified",
             derived_key("fix1-undeclared-signer")[2]: "unverified"},
        ),
    }


declare(
    "key-lifecycle",
    "signature-revoked-entry-beats-unknown-key",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_REVOKED",),
    build=lambda case_dir: _fix1_revoked_entry_and_unknown_key_files(),
    args=_S2_ARGS,
    records=(_fix1_revoked_entry_expected(),),
    notes="S2-FIX1 T2 (§14.5 steps (4)-(5), §9.4; invalid beats unverifiable): a note "
    "recorded at T2 carries a good signature by a device key retired at T1 and a good "
    "signature by a key that nothing declares. The retired key's signature is invalid "
    "E_KEY_REVOKED under §9.4 (sigs state unverified) and the other entry's key cannot be "
    "resolved (unverified). The invalid outcome decides the record's code: invalid "
    "E_KEY_REVOKED, not unverifiable E_KEY_UNKNOWN.",
)


# -- Q1 (F47): an erasure's authorising grant. Present but itself invalid ->
#    E_ERASE_ACTOR (invalid); absent, outside its window or revoked ->
#    the grant codes (unverifiable, "cannot be established").


def _fix1_erasure_agent_files(
    *,
    grant_kwargs: dict[str, Any] | None = None,
    include_grant: bool = True,
    revoke_at: str | None = None,
    actions: Sequence[str] = ("accept", "erase"),
) -> dict[str, bytes]:
    original = erased_original("erasure-revision-original")
    grant = root_grant(
        record_id="erasure-basis-grant",
        grantee="agent-1",
        kinds=("weave.erasure",),
        actions=tuple(actions),
        scope=("example",),
        **(grant_kwargs or {}),
    )
    actor = recordlib.actor(
        "agent-1",
        model="example/model@1.2.3",
        on_behalf_of=recordlib.kid("human-1"),
        grant=parent_ref(grant),
        idempotency_key="idem-erasure-agent",
    )
    attestation = erasure_record(
        original,
        record_id="erasure-revision-attestation",
        reason="data-subject-request",
        signer="agent-1",
        actor_override=actor,
    )
    placeholder = erased_placeholder(original, attestation)
    records: list[dict[str, Any]] = []
    if include_grant:
        records.append(grant)
    if revoke_at is not None:
        records.append(
            grant_revocation(grant, record_id="erasure-basis-grant-revoked", effective_at=revoke_at)
        )
    return container(records + [placeholder, attestation])


def _fix1_erasure_program_files(*, include_grant: bool, invalid_grant: bool = False) -> dict[str, bytes]:
    original = erased_original("erasure-revision-original")
    grant = root_grant(
        record_id="erasure-basis-grant",
        grantee="program-1",
        kinds=("weave.erasure",),
        actions=("erase",),
        scope=("example",),
        **(dict(valid_from=recordlib.T9, valid_until=recordlib.T0) if invalid_grant else {}),
    )
    attestation = erasure_record(
        original,
        record_id="erasure-revision-attestation",
        reason="retention-expired",
        signer="program-1",
        basis=parent_ref(grant),
    )
    placeholder = erased_placeholder(original, attestation)
    return container(([grant] if include_grant else []) + [placeholder, attestation])


_FIX1_BAD_WINDOW = dict(valid_from=recordlib.T9, valid_until=recordlib.T0)

for _name, _build, _verdict, _attestation_errors, _other, _why in (
    ("actor-agent-grant-present-invalid",
     lambda case_dir: _fix1_erasure_agent_files(grant_kwargs=_FIX1_BAD_WINDOW),
     "invalid", ("E_ERASE_ACTOR",),
     ({"id": "erasure-basis-grant", "verdict": "invalid", "errors": ["E_KEY_VALIDITY"]},),
     "the agent's actor.grant resolves to a grant record that is present but itself invalid "
     "(its valid_from T9 is after its valid_until T0, E_KEY_VALIDITY). A present grant that "
     "is invalid is a disallowed signer basis: E_ERASE_ACTOR (invalid)"),
    ("actor-agent-grant-absent",
     lambda case_dir: _fix1_erasure_agent_files(include_grant=False),
     "unverifiable", ("E_GRANT_UNRESOLVED",), (),
     "the agent's actor.grant names a grant that is not in the container. The authorising "
     "grant cannot be established: E_GRANT_UNRESOLVED (unverifiable)"),
    ("actor-agent-grant-expired",
     lambda case_dir: _fix1_erasure_agent_files(grant_kwargs=dict(valid_until=recordlib.T3)),
     "unverifiable", ("E_GRANT_EXPIRED",),
     ({"id": "erasure-basis-grant", "verdict": "valid", "errors": []},),
     "the agent's grant is valid but its window ends at T3, before the erasure's recorded_at "
     "T4: E_GRANT_EXPIRED (unverifiable)"),
    ("actor-agent-grant-revoked",
     lambda case_dir: _fix1_erasure_agent_files(revoke_at=recordlib.T3),
     "unverifiable", ("E_GRANT_REVOKED",),
     ({"id": "erasure-basis-grant", "verdict": "valid", "errors": []},
      {"id": "erasure-basis-grant-revoked", "verdict": "valid", "errors": []}),
     "the agent's grant is revoked by its granter effective T3, before the erasure's "
     "recorded_at T4: E_GRANT_REVOKED (unverifiable)"),
    ("actor-agent-grant-expired-and-lacks-erase",
     lambda case_dir: _fix1_erasure_agent_files(
         grant_kwargs=dict(valid_until=recordlib.T3), actions=("accept",)
     ),
     "invalid", ("E_ERASE_ACTOR",),
     ({"id": "erasure-basis-grant", "verdict": "valid", "errors": []},),
     "the agent's grant does not allow the erase action (invalid) and its window also ends "
     "before the erasure (unverifiable). Invalid beats unverifiable: E_ERASE_ACTOR"),
    ("actor-program-basis-absent",
     lambda case_dir: _fix1_erasure_program_files(include_grant=False),
     "unverifiable", ("E_GRANT_UNRESOLVED",), (),
     "a program erasure's body.basis names a grant that is not in the container: the "
     "authorising grant cannot be established, E_GRANT_UNRESOLVED (unverifiable)"),
    ("actor-program-basis-present-invalid",
     lambda case_dir: _fix1_erasure_program_files(include_grant=True, invalid_grant=True),
     "invalid", ("E_ERASE_ACTOR",),
     ({"id": "erasure-basis-grant", "verdict": "invalid", "errors": ["E_KEY_VALIDITY"]},),
     "a program erasure's body.basis resolves to a grant record that is present but itself "
     "invalid (E_KEY_VALIDITY): E_ERASE_ACTOR (invalid)"),
):
    _attestation = {
        "id": "erasure-revision-attestation",
        "verdict": _verdict,
        "errors": list(_attestation_errors),
    }
    declare(
        "erasure",
        _name,
        "container",
        "container",
        "invalid" if _verdict == "invalid" or any(r["verdict"] == "invalid" for r in _other) else _verdict,
        errors=tuple(sorted(set(_attestation_errors) | {e for r in _other for e in r["errors"]})),
        build=_build,
        args=ERASURE_REVISION_ARGS,
        records=(_attestation,) + tuple(_other),
        notes="S2-FIX1 Q1 (F47; weave.erasure signer rules, error table): " + _why + ".",
    )


# -- Q3 (F69-1, F55 first part): the §4.4 step-5 outcome after the other rules of
#    step (7); the dedicated signer code of step 4 before the rules that consult
#    other records.


def _fix1_resign(record: dict[str, Any], signers: Sequence[str], *, unknown_alg: bool = False) -> dict[str, Any]:
    unsigned = {name: value for name, value in record.items() if name != "sigs"}
    result = recordlib.signed(unsigned, list(signers))
    if unknown_alg:
        result = {**result, "sigs": [{**entry, "alg": "ed25519-x"} for entry in result["sigs"]]}
    return result


def _fix1_expanding_sub_grant_files(signers: Sequence[str], *, unknown_alg: bool) -> dict[str, bytes]:
    parent = root_grant(
        record_id="grant-root-exceeds",
        kinds=("weave.grant", "example.note"),
        actions=("grant", "propose", "accept"),
        transferable=True,
    )
    child = delegated_grant(
        parent, record_id="grant-sub-exceeds", kinds=("example.note", "example.receipt")
    )
    return container([parent, _fix1_resign(child, signers, unknown_alg=unknown_alg)])


def _fix1_parent_expired_files() -> dict[str, bytes]:
    parent = root_grant(
        record_id="grant-root-parent-expired",
        valid_from=recordlib.T0,
        valid_until=recordlib.T3,
        kinds=("weave.grant", "example.note"),
        actions=("grant", "propose"),
        transferable=True,
    )
    child = delegated_grant(
        parent,
        record_id="grant-sub-parent-expired",
        valid_from=recordlib.T0,
        valid_until=recordlib.T3,
        recorded_at=recordlib.T4,
    )
    return container([parent, _fix1_resign(child, ["agent-1"], unknown_alg=True)])


declare(
    "grant",
    "sub-grant-expands-kinds-step5-outcome-last",
    "container",
    "container",
    "invalid",
    errors=("E_GRANT_DELEGATION_EXCEEDS",),
    build=lambda case_dir: _fix1_expanding_sub_grant_files(["agent-1"], unknown_alg=True),
    args=GRANT_ARGS,
    records=(
        {"id": "grant-sub-exceeds", "verdict": "invalid", "errors": ["E_GRANT_DELEGATION_EXCEEDS"]},
    ),
    notes="S2-FIX1 Q3 (F69-1; §4.4 step 5, §14.5): grant/sub-grant-expands-kinds whose only "
    "sigs entry (by agent-1, the sub-granter) uses the unknown algorithm ed25519-x. §4.4 "
    "step 5 applies (unverifiable E_SIG_UNVERIFIABLE), but that outcome is reported only "
    "after every other rule of step (7) has passed; the delegation check fails, so the "
    "record is invalid E_GRANT_DELEGATION_EXCEEDS.",
)

declare(
    "grant",
    "parent-expired-step5-outcome-last",
    "container",
    "container",
    "unverifiable",
    errors=("E_GRANT_EXPIRED",),
    build=lambda case_dir: _fix1_parent_expired_files(),
    args=GRANT_ARGS,
    records=(
        {"id": "grant-sub-parent-expired", "verdict": "unverifiable", "errors": ["E_GRANT_EXPIRED"]},
    ),
    notes="S2-FIX1 Q3 (F69-1): grant/parent-expired whose sub-grant's only sigs entry uses "
    "the unknown algorithm ed25519-x. The parent expired at T3 and the sub-grant is recorded "
    "at T4; the step-(7) chain rule fails (E_GRANT_EXPIRED) before the step-5 outcome "
    "(E_SIG_UNVERIFIABLE) would be reported, so the record is unverifiable E_GRANT_EXPIRED.",
)

declare(
    "grant",
    "sub-grant-granter-signer-before-delegation",
    "container",
    "container",
    "invalid",
    errors=("E_GRANT_GRANTER",),
    build=lambda case_dir: _fix1_expanding_sub_grant_files(["agent-2"], unknown_alg=False),
    args=GRANT_ARGS,
    records=(
        {"id": "grant-sub-exceeds", "verdict": "invalid", "errors": ["E_GRANT_GRANTER"]},
    ),
    notes="S2-FIX1 Q3 (F55 first part, first item; §14.5 step (7)): the expanding sub-grant "
    "of grant/sub-grant-expands-kinds is signed only by agent-2, a declared key that is not "
    "the sub-granter (agent-1), so §4.4 step 4 gives the dedicated signer code. The signer "
    "rule precedes the rules that consult other records (the delegated-chain checks), so "
    "the record is invalid E_GRANT_GRANTER, not E_GRANT_DELEGATION_EXCEEDS.",
)


def _fix1_class_conflict_unknown_alg_declaration() -> dict[str, Any]:
    material = key("device-1")
    body = {
        "algorithm": "ed25519",
        "key": material.key_id,
        "key_type": "program",
        "owner": kid("human-1"),
        "public_key": material.public_b64url(),
    }
    record = recordlib.build_record(
        kind="weave.key.declared",
        id="key-declared-fix1-device-1-as-program",
        actor={"type": "program", "key": material.key_id},
        body=body,
        stage="accepted",
        recorded_at=recordlib.T1,
        origin_instance=material.key_id,
    )
    return _fix1_resign(record, ["device-1", "human-1"], unknown_alg=True)


declare(
    "key-lifecycle",
    "declaration-class-conflict-before-step5-outcome",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_CLASS_CONFLICT",),
    build=lambda case_dir: container([_fix1_class_conflict_unknown_alg_declaration()]),
    args=_S2_ARGS,
    records=(
        {
            "id": "key-declared-fix1-device-1-as-program",
            "verdict": "invalid",
            "errors": ["E_KEY_CLASS_CONFLICT"],
        },
    ),
    notes="S2-FIX1 Q3 (F69-1; §4.4 step 5, §5.3): a container declaration re-declares the "
    "keyset's device-1 key as a program key; its two sigs entries (device-1 and the owner "
    "human-1) use the unknown algorithm ed25519-x, so §4.4 step 5 applies (unverifiable "
    "E_SIG_UNVERIFIABLE). That outcome waits until the other step-(7) rules have passed; "
    "the governing class (device, from the keyset) conflicts, so the record is invalid "
    "E_KEY_CLASS_CONFLICT.",
)


def _fix1_erasure_wrong_signer_files() -> dict[str, bytes]:
    original = erased_original("erasure-revision-original")
    grant = root_grant(
        record_id="erasure-basis-grant", grantee="program-1", kinds=("weave.erasure",),
        actions=("erase",), scope=("example",),
    )
    attestation = erasure_record(
        original,
        record_id="erasure-revision-attestation",
        reason="retention-expired",
        signer="program-1",
        basis=parent_ref(grant),
    )
    attestation = _fix1_resign(attestation, ["device-1"])
    placeholder = erased_placeholder(original, attestation)
    return container([placeholder, attestation])


declare(
    "erasure",
    "actor-program-signer-rule-before-basis-lookup",
    "container",
    "container",
    "invalid",
    errors=("E_ERASE_ACTOR",),
    build=lambda case_dir: _fix1_erasure_wrong_signer_files(),
    args=ERASURE_REVISION_ARGS,
    records=(
        {"id": "erasure-revision-attestation", "verdict": "invalid", "errors": ["E_ERASE_ACTOR"]},
    ),
    notes="S2-FIX1 Q1/Q3 (§14.5 step (7), weave.erasure signer rules): a program erasure "
    "whose body.basis names a grant that is not in the container (that alone is "
    "unverifiable E_GRANT_UNRESOLVED) is signed only by device-1, a declared key that is "
    "not the actor's (§4.4 step 4: the dedicated signer code E_ERASE_ACTOR). The signer "
    "rule precedes the lookup of the authorising grant, so the record is invalid "
    "E_ERASE_ACTOR.",
)


# -- Q5 (F68 open point): steps 1-5 of §5.5.2 are walked beyond the depth bound.
#    Step 1 needs every resolved parent to be a valid record, so a step-2..5
#    failure on a link reaches the records above it as step 1 (cascade).


def _fix1_deep_chain_bad_root_files(**root_kwargs: Any) -> dict[str, bytes]:
    root_args: dict[str, Any] = dict(
        record_id="grant-depth-root",
        kinds=("weave.grant", "example.note"),
        actions=("grant", "propose", "accept"),
        valid_from=recordlib.T0,
        valid_until=recordlib.T9,
        transferable=True,
    )
    root_args.update(root_kwargs)
    root = root_grant(**root_args)
    records = [root]
    parent = root
    grantee = "agent-2"
    final_grantee = grantee
    for index in range(9):
        final_grantee = grantee
        child = delegated_grant(
            parent,
            record_id="grant-depth-%d" % (index + 1),
            sub_granter="agent-1" if index % 2 == 0 else "agent-2",
            grantee=grantee,
            kinds=("weave.grant", "example.note"),
            actions=("grant", "propose", "accept"),
            valid_from=recordlib.T0,
            valid_until=recordlib.T9,
            transferable=True,
        )
        records.append(child)
        parent = child
        grantee = "agent-1" if index % 2 == 0 else "agent-2"
    records.append(
        agent_action(
            parent, record_id="grant-depth-9-note", key_name=final_grantee,
            recorded_at=recordlib.T4, stage="accepted",
        )
    )
    return _wrap_internal(recordlib.build_container(records))


for _name, _root_kwargs, _code, _why in (
    ("chain-depth-9-root-not-transferable", dict(transferable=False), "E_GRANT_NOT_TRANSFERABLE",
     "the root grant is not transferable, so the ninth link (grant-depth-1 to the root, "
     "beyond the depth bound for the note) fails step 3"),
    ("chain-depth-9-first-link-exceeds", dict(kinds=("weave.grant",)), "E_GRANT_DELEGATION_EXCEEDS",
     "the root grant covers only weave.grant, so the ninth link (grant-depth-1 to the root, "
     "beyond the depth bound for the note) fails step 5 (example.note is not in the parent)"),
):
    declare(
        "grant",
        _name,
        "container",
        "container",
        "invalid",
        errors=(_code, "E_GRANT_GRANTER"),
        build=lambda case_dir, _root_kwargs=_root_kwargs: _fix1_deep_chain_bad_root_files(
            **_root_kwargs
        ),
        args=GRANT_ARGS,
        records=(
            {"id": "grant-depth-1", "verdict": "invalid", "errors": [_code]},
            {"id": "grant-depth-2", "verdict": "invalid", "errors": ["E_GRANT_GRANTER"]},
            {"id": "grant-depth-9", "verdict": "invalid", "errors": ["E_GRANT_GRANTER"]},
            {"id": "grant-depth-9-note", "verdict": "invalid", "errors": ["E_GRANT_GRANTER"]},
        ),
        notes="S2-FIX1 Q5 (F68 open point; §5.5.2): grant/chain-depth-9-links (a note citing "
        "the depth-9 grant, nine parent links, one beyond the bound) where " + _why + ". "
        "Steps 1-5 are walked beyond the bound as well, and step 1 requires each resolved "
        "parent to be a valid record: grant-depth-1 is itself invalid (" + _code + "). "
        "Expectation changed by S2-FIX2 U2 (decision 2026-11-15 #22; Q6, step 1 in two "
        "tiers): a parent that is present but itself invalid makes its child invalid "
        "E_GRANT_GRANTER, so every grant above grant-depth-1 and the note are invalid "
        "E_GRANT_GRANTER. A failure beyond the bound is never hidden behind step 7, and "
        "the invalid outcome reaches the note (S2-FIX1 had E_GRANT_UNRESOLVED).",
    )


# -- T3: the §12.2 1a table, one universal tag number at a time (X.690) ---------

for _name, _identifier, _content, _verdict, _why in (
    # 7 ObjectDescriptor: a GraphicString (X.680), primitive only (§10.2), ISO 2022 (§11.4).
    ("l2-ts-der-1a-object-descriptor-primitive", b"\x07", b"A", "valid",
     "07 01 41: an ObjectDescriptor in the primitive form (control)"),
    ("l2-ts-der-1a-object-descriptor-constructed", b"\x27", b"\x07\x01A", "invalid",
     "27 03 07 01 41: an ObjectDescriptor in the constructed form; it is a restricted "
     "character string type, primitive only in DER (X.690 §10.2)"),
    ("l2-ts-der-1a-object-descriptor-escape", b"\x07", b"\x1b(B", "invalid",
     "07 03 1b 28 42: an ObjectDescriptor carrying the escape sequence ESC 2/8 4/2, which "
     "designates registration 6 as G0 although Table 3 (X.690 §8.23.5.2) already has it "
     "designated there; X.690 §11.4 allows a designation only of an entry that is not "
     "currently designated (expectation reasoned by S2-FIX2 U4, decision 2026-11-15 #22)"),
    # 9 REAL: §8.5, §11.3.
    ("l2-ts-der-1a-real-plus-zero", b"\x09", b"", "valid",
     "09 00: the REAL plus zero, no contents octets (X.690 §8.5.2; control)"),
    ("l2-ts-der-1a-real-binary-one", b"\x09", b"\x80\x00\x01", "valid",
     "09 03 80 00 01: the REAL 1 in binary form, base 2, F = 0, a one-octet exponent 0 and "
     "the odd mantissa 1 (X.690 §8.5.7, §11.3.1; control)"),
    ("l2-ts-der-1a-real-decimal-nr3", b"\x09", b"\x0315.E-1", "valid",
     "09 07 03 31 35 2e 45 2d 31: the REAL 1.5 as NR3 '15.E-1' (X.690 §11.3.2; control)"),
    ("l2-ts-der-1a-real-minus-zero", b"\x09", b"\x43", "valid",
     "09 01 43: the REAL minus zero (X.690 §8.5.9; control)"),
    ("l2-ts-der-1a-real-constructed", b"\x29", b"\x09\x00", "invalid",
     "29 02 09 00: a REAL in the constructed form (X.690 §8.5.1: primitive)"),
    ("l2-ts-der-1a-real-base-8", b"\x09", b"\x90\x00\x01", "invalid",
     "09 03 90 00 01: a binary REAL with base 8; DER uses base 2 (X.690 §11.3.1)"),
    ("l2-ts-der-1a-real-scaling-factor", b"\x09", b"\x84\x00\x01", "invalid",
     "09 03 84 00 01: a binary REAL with scaling factor F = 1; DER requires F = 0 "
     "(X.690 §11.3.1)"),
    ("l2-ts-der-1a-real-even-mantissa", b"\x09", b"\x80\x00\x02", "invalid",
     "09 03 80 00 02: a binary REAL whose mantissa 2 is even; DER chooses M odd "
     "(X.690 §11.3.1)"),
    ("l2-ts-der-1a-real-mantissa-leading-zero", b"\x09", b"\x80\x00\x00\x01", "invalid",
     "09 04 80 00 00 01: the mantissa 1 written in two octets; M in the fewest octets "
     "(X.690 §11.3.1)"),
    ("l2-ts-der-1a-real-exponent-nonminimal", b"\x09", b"\x81\x00\x00\x01", "invalid",
     "09 04 81 00 00 01: the exponent 0 written in two octets (format 01); E in the fewest "
     "octets (X.690 §11.3.1)"),
    ("l2-ts-der-1a-real-long-exponent-format", b"\x09", b"\x83\x01\x00\x01", "invalid",
     "09 04 83 01 00 01: the exponent 0 in the long format 11 with one octet; the fewest "
     "octets use format 00 (X.690 §8.5.7.4, §11.3.1)"),
    ("l2-ts-der-1a-real-decimal-nr1", b"\x09", b"\x011", "invalid",
     "09 02 01 31: a decimal REAL in the NR1 form; DER uses NR3 (X.690 §11.3.2.1)"),
    ("l2-ts-der-1a-real-decimal-trailing-zero", b"\x09", b"\x0310.E+0", "invalid",
     "09 07 03 31 30 2e 45 2b 30: NR3 '10.E+0', whose mantissa ends in 0 "
     "(X.690 §11.3.2.4)"),
    ("l2-ts-der-1a-real-decimal-plus-exponent", b"\x09", b"\x031.E+1", "invalid",
     "09 06 03 31 2e 45 2b 31: NR3 '1.E+1', a non-zero exponent with a PLUS SIGN "
     "(X.690 §11.3.2.6)"),
    ("l2-ts-der-1a-real-special-reserved", b"\x09", b"\x44", "invalid",
     "09 01 44: a special REAL octet that X.690 §8.5.9 reserves"),
    # 10 ENUMERATED: primitive only (§8.4).
    ("l2-ts-der-1a-enumerated-constructed", b"\x2a", b"\x0a\x01\x01", "invalid",
     "2a 03 0a 01 01: an ENUMERATED in the constructed form (X.690 §8.4: primitive)"),
    # 13 RELATIVE-OID: §8.20.
    ("l2-ts-der-1a-relative-oid-minimal", b"\x0d", b"\x81\x00\x03", "valid",
     "0d 03 81 00 03: the RELATIVE-OID {128 3}, each sub-identifier minimal (control)"),
    ("l2-ts-der-1a-relative-oid-nonminimal", b"\x0d", b"\x80\x01", "invalid",
     "0d 02 80 01: a RELATIVE-OID sub-identifier with a leading 0x80 octet; sub-identifiers "
     "use the fewest octets (X.690 §8.20.2)"),
    ("l2-ts-der-1a-relative-oid-truncated", b"\x0d", b"\x81", "invalid",
     "0d 01 81: a RELATIVE-OID whose last sub-identifier octet has bit 8 set "
     "(X.690 §8.20.2)"),
    ("l2-ts-der-1a-relative-oid-empty", b"\x0d", b"", "invalid",
     "0d 00: a RELATIVE-OID with no sub-identifier"),
    ("l2-ts-der-1a-relative-oid-constructed", b"\x2d", b"\x0d\x01\x01", "invalid",
     "2d 03 0d 01 01: a RELATIVE-OID in the constructed form (X.690 §8.20.1: primitive)"),
    # 14 TIME and 34 DURATION: rejected (§11.9 canonical form not judged).
    ("l2-ts-der-1a-time-rejected", b"\x0e", b"2026-11-15", "invalid",
     "0e 0a '2026-11-15': a TIME value; its DER canonical form (X.690 §11.9) needs an "
     "ISO 8601 parser this profile does not define, so 1a rejects TIME values"),
    ("l2-ts-der-1a-time-constructed", b"\x2e", b"\x0e\x01A", "invalid",
     "2e 03 0e 01 41: a TIME in the constructed form (X.690 §8.26.1.1: primitive)"),
    ("l2-ts-der-1a-duration-rejected", b"\x1f\x22", b"P1D", "invalid",
     "1f 22 03 'P1D': a DURATION value (universal 34), rejected like TIME"),
    # 31-33, 35, 36: primitive; rejected like TIME and DURATION (S2-FIX2 U4).
    ("l2-ts-der-1a-date-rejected", b"\x1f\x1f", b"2026-11-15", "invalid",
     "1f 1f 0a '2026-11-15': a DATE (universal 31) with well-formed contents; S2-FIX2 U4 "
     "(decision 2026-11-15 #22) rejects DATE values like TIME and DURATION (no module of "
     "check 1 uses the type; the profile does not judge its value notation)"),
    ("l2-ts-der-1a-date-not-utf8", b"\x1f\x1f", b"\xff", "invalid",
     "1f 1f 01 ff: a DATE whose contents are not UTF-8 (X.690 §8.26.2.2); a DATE is "
     "rejected in any case (S2-FIX2 U4)"),
    ("l2-ts-der-1a-date-time-constructed", b"\x3f\x21", b"\x0c\x01A", "invalid",
     "3f 21 03 0c 01 41: a DATE-TIME (universal 33) in the constructed form "
     "(X.690 §8.26.4.1: primitive)"),
    ("l2-ts-der-1a-oid-iri-rejected", b"\x1f\x23", b"/a", "invalid",
     "1f 23 02 '/a': an OID-IRI (universal 35) with well-formed contents; S2-FIX2 U4 "
     "(decision 2026-11-15 #22) rejects OID-IRI values like TIME and DURATION"),
    ("l2-ts-der-1a-relative-oid-iri-not-utf8", b"\x1f\x24", b"\xc0\x80", "invalid",
     "1f 24 02 c0 80: a RELATIVE-OID-IRI (universal 36) whose contents are an overlong, "
     "hence not UTF-8, sequence (X.690 §8.22.2); a RELATIVE-OID-IRI is rejected in any "
     "case (S2-FIX2 U4)"),
    # 28 UniversalString, 30 BMPString: whole code units (§8.23.7, §8.23.8).
    ("l2-ts-der-1a-universal-string-units", b"\x1c", b"\x00\x00\x00A", "valid",
     "1c 04 00 00 00 41: a UniversalString of one 4-octet unit (control)"),
    ("l2-ts-der-1a-universal-string-partial-unit", b"\x1c", b"\x00\x00A", "invalid",
     "1c 03 00 00 41: a UniversalString that is not whole 4-octet units (X.690 §8.23.7)"),
    ("l2-ts-der-1a-bmp-string-units", b"\x1e", b"\x00A", "valid",
     "1e 02 00 41: a BMPString of one 2-octet unit (control)"),
    ("l2-ts-der-1a-bmp-string-partial-unit", b"\x1e", b"A", "invalid",
     "1e 01 41: a BMPString that is not whole 2-octet units (X.690 §8.23.8)"),
    # ISO 2022 register types (§11.4).
    ("l2-ts-der-1a-teletex-string-plain", b"\x14", b"A", "valid",
     "14 01 41: a TeletexString without escape sequences (control)"),
    ("l2-ts-der-1a-general-string-escape", b"\x1b", b"\x1b(B", "invalid",
     "1b 03 1b 28 42: a GeneralString whose escape sequence ESC 2/8 4/2 designates "
     "registration 6 as G0 although Table 3 already has it designated there (X.690 §11.4; "
     "expectation reasoned by S2-FIX2 U4)"),
):
    _expected = _S2_VALID_L2 if _verdict == "valid" else _W3_SCHEMA_EXPECTED
    declare(
        "integrity-levels",
        _name,
        "container",
        "container",
        _verdict,
        build=lambda case_dir, _identifier=_identifier, _content=_content: _crafted_l2_files(
            case_dir,
            tsr_factory=lambda imprint: _x1_resigned(_x1_unsigned_value(_identifier, _content))(
                _crafted_tsr(imprint)
            ),
        ),
        notes="S2-FIX1 T3 (§12.2 1a table, X.690 per universal tag number): the receipt gains "
        "one unregistered unsigned attribute (an open type, judged by its framing and the "
        "universal rules of 1a only) whose value is " + _why + ". The receipt is otherwise "
        "fully re-signed with the test TSA key.",
        **_expected,
    )


# -- Q4 (F64): the check-10 key and signature-encoding bounds ---------------------
#    RSA modulus 2048-8192 bits; public exponent odd, 65537 <= e < 2^256; ECDSA
#    Ecdsa-Sig-Value a DER SEQUENCE of two minimal positive INTEGERs in [1, n-1].

_FIX1_RSA: dict[tuple[int, int], Any] = {}
_FIX1_SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71)


def _fix1_probable_prime(candidate: int) -> bool:
    """Deterministic Miller-Rabin with the first twenty primes as bases."""
    for prime in _FIX1_SMALL_PRIMES:
        if candidate % prime == 0:
            return candidate == prime
    exponent, rounds = candidate - 1, 0
    while exponent % 2 == 0:
        exponent //= 2
        rounds += 1
    for base in _FIX1_SMALL_PRIMES:
        value = pow(base, exponent, candidate)
        if value in (1, candidate - 1):
            continue
        for _ in range(rounds - 1):
            value = value * value % candidate
            if value == candidate - 1:
                break
        else:
            return False
    return True


def _fix1_prime(label: bytes, bits: int, public_exponent: int) -> int:
    """A deterministic prime of exactly *bits* bits from SHA-512 expansion of *label*."""
    counter = 0
    while True:
        stream = b""
        block = 0
        while len(stream) * 8 < bits:
            stream += hashlib.sha512(label + counter.to_bytes(4, "big") + bytes([block])).digest()
            block += 1
        candidate = int.from_bytes(stream, "big") >> (len(stream) * 8 - bits)
        candidate |= (3 << (bits - 2)) | 1
        while True:
            if _fix1_probable_prime(candidate):
                if _gcd(candidate - 1, public_exponent) == 1:
                    return candidate
                break
            candidate += 2
            if candidate.bit_length() != bits:
                break
        counter += 1


def _gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b
    return a


def _fix1_rsa_key(bits: int, public_exponent: int) -> Any:
    from cryptography.hazmat.primitives.asymmetric import rsa as crypto_rsa

    cached = _FIX1_RSA.get((bits, public_exponent))
    if cached is not None:
        return cached
    label = b"weave-record/1/test-tsa-rsa/%d/%d/" % (bits, public_exponent)
    p = _fix1_prime(label + b"p", bits // 2, public_exponent)
    q = _fix1_prime(label + b"q", bits // 2, public_exponent)
    if p < q:
        p, q = q, p
    phi = (p - 1) * (q - 1)
    d = pow(public_exponent, -1, phi // _gcd(p - 1, q - 1))
    key = crypto_rsa.RSAPrivateNumbers(
        p=p, q=q, d=d, dmp1=d % (p - 1), dmq1=d % (q - 1), iqmp=pow(q, -1, p),
        public_numbers=crypto_rsa.RSAPublicNumbers(public_exponent, p * q),
    ).private_key(unsafe_skip_rsa_key_validation=True)
    _FIX1_RSA[(bits, public_exponent)] = key
    return key


def _fix1_rsa_sign(key: Any, message: bytes) -> bytes:
    return key.sign(message, crypto_padding.PKCS1v15(), crypto_hashes.SHA256())


_FIX1_RSA_CERTIFICATES: dict[tuple[int, int], bytes] = {}


def _fix1_rsa_certificate(bits: int, public_exponent: int) -> bytes:
    """A deterministic self-signed timeStamping certificate for that RSA key."""
    cached = _FIX1_RSA_CERTIFICATES.get((bits, public_exponent))
    if cached is not None:
        return cached
    key = _fix1_rsa_key(bits, public_exponent)
    spki = key.public_key().public_bytes(
        crypto_serialization.Encoding.DER,
        crypto_serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    name = asn1_x509.Name.build(
        {"common_name": "Hyphaweave S2-FIX1 test TSA RSA-%d e=%d (test only)" % (bits, public_exponent)}
    )
    tbs = asn1_x509.TbsCertificate()
    tbs["version"] = "v3"
    tbs["serial_number"] = 8000 + bits % 1000
    tbs["signature"] = {"algorithm": "sha256_rsa", "parameters": None}
    tbs["issuer"] = name
    validity = asn1_x509.Validity()
    validity["not_before"] = asn1_x509.Time(
        {"utc_time": datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)}
    )
    validity["not_after"] = asn1_x509.Time(
        {"general_time": datetime.datetime(2126, 1, 1, tzinfo=datetime.timezone.utc)}
    )
    tbs["validity"] = validity
    tbs["subject"] = name
    tbs["subject_public_key_info"] = asn1_x509.PublicKeyInfo.load(spki)
    tbs["extensions"] = [
        asn1_x509.Extension({"extn_id": "key_usage", "critical": True,
                             "extn_value": asn1_x509.KeyUsage({"digital_signature"})}),
        asn1_x509.Extension({"extn_id": "extended_key_usage", "critical": True,
                             "extn_value": asn1_x509.ExtKeyUsageSyntax(["time_stamping"])}),
    ]
    certificate = asn1_x509.Certificate()
    certificate["tbs_certificate"] = tbs
    certificate["signature_algorithm"] = {"algorithm": "sha256_rsa", "parameters": None}
    certificate["signature_value"] = _fix1_rsa_sign(key, tbs.dump())
    _FIX1_RSA_CERTIFICATES[(bits, public_exponent)] = certificate.dump()
    return _FIX1_RSA_CERTIFICATES[(bits, public_exponent)]


def _fix1_rsa_files(case_dir: Path, bits: int, public_exponent: int) -> dict[str, bytes]:
    certificate = _fix1_rsa_certificate(bits, public_exponent)
    key = _fix1_rsa_key(bits, public_exponent)

    def factory(imprint: bytes) -> bytes:
        tree = _der_tree(_crafted_tsr(imprint, certificate_der=certificate))
        _x1_resign(tree, sign=lambda message: _fix1_rsa_sign(key, message))
        return _der_encode(tree)

    files = _crafted_l2_files(case_dir, tsr_factory=factory, trust_name=None)
    files[TSA_CERT_NAME] = _s2_pem(certificate)
    return files


def _fix1_ecdsa_signature_edit(edit: Callable[[bytes], bytes]) -> Callable[[bytes], bytes]:
    """The P-384 receipt (ecdsa-with-SHA384) with its Ecdsa-Sig-Value re-encoded."""

    def factory(imprint: bytes) -> bytes:
        tree = _der_tree(_s2_p384_tsr(_S2_ECDSA_SHA384)(imprint))
        signer_info = _w3_signer_info(tree)
        position = next(
            index for index, child in enumerate(signer_info.children) if child.tag == 0xA0
        )
        signature = next(
            child for child in signer_info.children[position + 1 :] if child.tag == 0x04
        )
        signature.content = edit(signature.content)
        return _der_encode(tree)

    return factory


def _fix1_ecdsa_components(value: bytes) -> tuple[bytes, bytes]:
    if value[0] != 0x30 or value[1] & 0x80:
        raise SystemExit("unexpected Ecdsa-Sig-Value shape")
    body = value[2:]
    r_length = body[1]
    r = body[2 : 2 + r_length]
    rest = body[2 + r_length :]
    s = rest[2 : 2 + rest[1]]
    return r, s


def _fix1_ecdsa_encode(r: bytes, s: bytes) -> bytes:
    body = b"\x02" + bytes([len(r)]) + r + b"\x02" + bytes([len(s)]) + s
    return b"\x30" + bytes([len(body)]) + body


def _fix1_ecdsa_r_padded(value: bytes) -> bytes:
    r, s = _fix1_ecdsa_components(value)
    return _fix1_ecdsa_encode(b"\x00" + r, s)


def _fix1_ecdsa_trailing(value: bytes) -> bytes:
    return value + b"\x00"


def _fix1_ecdsa_s_plus_order(value: bytes) -> bytes:
    r, s = _fix1_ecdsa_components(value)
    shifted = int.from_bytes(s, "big") + _S2_P384_ORDER
    content = shifted.to_bytes((shifted.bit_length() + 8) // 8, "big")
    return _fix1_ecdsa_encode(r, content)


for _name, _bits, _exponent, _verdict, _why in (
    ("l2-ts-check10-rsa-1024", 1024, 65537, "invalid",
     "a 1024-bit RSA modulus, below the 2048-bit lower bound"),
    ("l2-ts-check10-rsa-exponent-3", 2048, 3, "invalid",
     "a 2048-bit RSA key with public exponent 3, below 65537"),
    ("l2-ts-check10-rsa-exponent-2-pow-256-plus-1", 2048, (1 << 256) + 1, "invalid",
     "a 2048-bit RSA key with public exponent 2^256 + 1, at or above the 2^256 limit"),
    ("l2-ts-check10-rsa-exponent-65539", 2048, 65539, "valid",
     "a 2048-bit RSA key with public exponent 65539 (odd, inside the bounds; control)"),
):
    _expected: dict[str, Any] = dict(
        args=_S2_L2_ARGS,
        records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    )
    if _verdict == "valid":
        _expected["expected_container"] = {"anchor_verified": True}
    declare(
        "integrity-levels",
        _name,
        "container",
        "container",
        _verdict,
        errors=() if _verdict == "valid" else ("E_TS_CMS",),
        build=lambda case_dir, _bits=_bits, _exponent=_exponent: _fix1_rsa_files(
            case_dir, _bits, _exponent
        ),
        notes="S2-FIX1 Q4 (F64; §12.2 check 10): the receipt's signer is a deterministic "
        "self-signed timeStamping certificate for " + _why + "; the receipt is "
        "signed with that key (sha256WithRSAEncryption, RSA PKCS#1 v1.5, a valid "
        "signature) and the case's trust anchor is that certificate. Check 10 accepts RSA "
        "moduli of 2048 to 8192 bits and odd public exponents with 65537 <= e < 2^256; "
        "outside them the signature does not count (E_TS_CMS).",
        **_expected,
    )

for _name, _edit, _why in (
    ("l2-ts-check10-ecdsa-r-nonminimal", _fix1_ecdsa_r_padded,
     "r is re-encoded with a redundant leading 0x00 octet (not the shortest INTEGER)"),
    ("l2-ts-check10-ecdsa-trailing-octet", _fix1_ecdsa_trailing,
     "one 0x00 octet follows the Ecdsa-Sig-Value SEQUENCE"),
    ("l2-ts-check10-ecdsa-s-plus-order", _fix1_ecdsa_s_plus_order,
     "s is replaced by s + n (the same value modulo the P-384 order n, outside [1, n - 1])"),
):
    declare(
        "integrity-levels",
        _name,
        "container",
        "container",
        "invalid",
        errors=("E_TS_CMS",),
        build=lambda case_dir, _edit=_edit: _s2_p384_files(
            case_dir, _fix1_ecdsa_signature_edit(_edit)
        ),
        args=_S2_L2_ARGS,
        records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
        notes="S2-FIX1 Q4 (F64; §12.2 check 10): integrity-levels/l2-ts-signer-p384-sha384 "
        "(a valid ecdsa-with-SHA384 receipt by the deterministic P-384 test TSA) whose "
        "signature value is changed after signing: " + _why + ". The Ecdsa-Sig-Value must "
        "be a DER SEQUENCE of two shortest positive INTEGERs r, s in [1, n - 1] with no "
        "trailing octets (E_TS_CMS).",
    )


# -- T8 / review A low-1: readable/ and the limitations when the pipeline stops ---


def _fix1_readable_root_file(zip_form: bool) -> dict[str, bytes]:
    files = dict(recordlib.build_container(SIMPLE_RECORDS()))
    files["readable"] = b"a regular file named readable at the container root\n"
    if zip_form:
        return {"container.zip": as_zip(files)}
    return _wrap_internal(files)


for _name, _zip_form in (("readable-root-regular-file", False), ("readable-root-regular-file-zip", True)):
    declare(
        "container",
        _name,
        "container",
        "container.zip" if _zip_form else "container",
        "invalid",
        errors=("E_CONTAINER_ENTRY",),
        build=lambda case_dir, _zip_form=_zip_form: _fix1_readable_root_file(_zip_form),
        args=("--keys", "@keyset"),
        records=[],
        notices_absent=("N_READABLE_PRESENT",),
        notes="S2-FIX1 T8 (§11.1, §11.8): the container root holds a regular file named "
        "`readable`. `readable/` is a directory of the layout; a regular file of that name is "
        "not a readable/ entry but an entry outside the layout: E_CONTAINER_ENTRY (invalid), "
        "and no N_READABLE_PRESENT (" + ("zip form" if _zip_form else "directory form") + ").",
    )


def _fix1_readable_then_crc_mismatch() -> bytes:
    archive = bytearray(_zip_readable_extra("readable/notes.txt"))
    position = archive.find(b'{"actor"')
    if position < 0:
        raise SystemExit("record member data not found in the stored archive")
    archive[position + 20] ^= 0x01
    return bytes(archive)


declare(
    "container",
    "readable-reported-after-member-crc-failure",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ZIP",),
    build=lambda case_dir: {"container.zip": _fix1_readable_then_crc_mismatch()},
    args=("--keys", "@keyset"),
    records=[],
    notices=("N_READABLE_PRESENT",),
    notes="S2-FIX2 U7 (decision 2026-11-15 #22; §11.8, §11.9, §14.6), replacing S2-FIX1's "
    "readable-not-reported-after-zip-structure-failure: the archive has a well-formed "
    "readable/notes.txt entry and one byte of a record member's stored data is flipped, so "
    "the member's CRC-32 fails when it is read: E_CONTAINER_ZIP. Phases 1-4 of the zip "
    "check order and the entry checks passed, so the readable/ entry was observed before "
    "the member-level failure, and N_READABLE_PRESENT is reported.",
)

declare(
    "container",
    "readable-reported-after-entry-check-failure",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ENTRY",),
    build=lambda case_dir: {
        "container.zip": _zip_standard(
            extra=(
                ("readable/notes.txt", b"x", 3, _STANDARD_ATTR),
                ("records/link.json", b"x", 3, _SYMLINK_ATTR),
            )
        )[0]
    },
    args=("--keys", "@keyset"),
    records=[],
    notices=("N_READABLE_PRESENT",),
    notes="S2-FIX1 (review A low-1; §11.8, T6/F32): the archive's zip structure holds; its "
    "readable/notes.txt entry passes its own entry checks and a records/link.json entry has "
    "the Unix symlink type (E_CONTAINER_ENTRY). The entries were enumerated and the "
    "readable/ entry was observed, so N_READABLE_PRESENT is reported (control for "
    "readable-not-reported-after-central-directory-failure, S2-FIX2 U7).",
)


def _fix1_listing_failure(records: list[dict[str, Any]], corrupt_id: str) -> dict[str, bytes]:
    files = dict(recordlib.build_container(records))
    target = next(record for record in records if record.get("id") == corrupt_id)
    path = "records/%s.json" % recordlib.record_digest(target)[len("sha256:"):]
    files[path] = files[path].replace(b'"accepted"', b'"proposed"', 1)
    return _wrap_internal(files)


def _fix1_erasure_listing_failure() -> dict[str, bytes]:
    original = erased_original()
    attestation = erasure_record(original)
    placeholder = erased_placeholder(original, attestation)
    return _fix1_listing_failure([placeholder, attestation], attestation["id"])


def _fix1_labels_listing_failure() -> dict[str, bytes]:
    labelled = recordlib.note(
        "fix1-labelled-note", stage="accepted", labels={"sensitivity": "internal"}
    )
    other = recordlib.note("fix1-plain-note", stage="accepted")
    return _fix1_listing_failure(
        [recordlib.signed(labelled, "human-1"), recordlib.signed(other, "human-1")],
        "fix1-plain-note",
    )


for _name, _build, _what in (
    ("erased-placeholder-limitation-not-reported-after-listing-failure",
     _fix1_erasure_listing_failure,
     "a weave.erased placeholder and its erasure record; the erasure record's file is "
     "changed after sealing (its digest no longer matches the manifest). "
     "L_ERASED_PLACEHOLDER"),
    ("labels-limitation-not-reported-after-listing-failure",
     _fix1_labels_listing_failure,
     "a note carrying labels and a plain note; the plain note's file is changed after "
     "sealing. L_LABELS_ARE_CLAIMS"),
):
    declare(
        "container",
        _name,
        "container",
        "container",
        "invalid",
        errors=("E_MANIFEST_RECORD_DIGEST",),
        build=lambda case_dir, _build=_build: _build(),
        args=("--keys", "@keyset"),
        records=[],
        limitations=("L_OFFLINE_CONTEXT",),
        notes="S2-FIX1 (review A low-1; §14.5, §14.9): the container holds " + _what
        + " describes the records that are verified; the records-listing phase stops the "
        "container with E_MANIFEST_RECORD_DIGEST and records: [], no record is verified "
        "and the later checks are not run, so it is not reported.",
    )


# -- T4 / T7: F69-3, F69-4, F59 (CRL extension), review A medium-1 (anchor bundle) --

declare(
    "grant",
    "grantee-mismatch-before-window",
    "container",
    "container",
    "invalid",
    errors=("E_GRANT_GRANTEE_MISMATCH",),
    build=lambda case_dir: (
        lambda grant: container(
            [grant, agent_action(grant, record_id="agent-grantee-mismatch-late", recorded_at=_S2_LATE)]
        )
    )(
        root_grant(
            record_id="grant-root-grantee",
            grantee="agent-2",
            kinds=("example.note",),
            actions=("propose", "accept"),
        )
    ),
    args=GRANT_ARGS,
    records=(
        {"id": "agent-grantee-mismatch-late", "verdict": "invalid", "errors": ["E_GRANT_GRANTEE_MISMATCH"]},
    ),
    notes="S2-FIX1 T4 (F69-3; §5.4: the coverage checks are evaluated in the order of the "
    "list): grant/grantee-mismatch with the agent record recorded after the grant's "
    "valid_until (T9). The grantee check (invalid E_GRANT_GRANTEE_MISMATCH) comes before "
    "the window check (unverifiable E_GRANT_EXPIRED).",
)


def _fix1_rotation_unknown_alg_new_key() -> dict[str, Any]:
    old_private, old_public, old_id = derived_key("fix1-f69-4-old")
    new_private, new_public, new_id = derived_key("fix1-f69-4-new")
    rotation = recordlib.build_record(
        kind="weave.key.rotated",
        id="key-rotated-fix1-f69-4",
        actor={"type": "device", "key": old_id},
        body={
            "new_key": new_id,
            "new_public_key": keyutil.b64url_encode(new_public),
            "old_key": old_id,
            "old_public_key": keyutil.b64url_encode(old_public),
        },
        stage="accepted",
        recorded_at=recordlib.T1,
        origin_instance=old_id,
    )
    new_entry = {**_derived_signature(new_private, new_id, rotation), "alg": "ed25519-x"}
    return {
        **rotation,
        "sigs": sorted(
            [_derived_signature(old_private, old_id, rotation), new_entry],
            key=lambda entry: entry["key"],
        ),
    }


declare(
    "key-lifecycle",
    "rotation-own-material-declares-its-keys",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_ROTATION_SIGS",),
    build=lambda case_dir: container([_fix1_rotation_unknown_alg_new_key()]),
    args=_S2_ARGS,
    records=(
        {"id": "key-rotated-fix1-f69-4", "verdict": "invalid", "errors": ["E_KEY_ROTATION_SIGS"]},
    ),
    notes="S2-FIX1 T7 (F69-4; §4.4 steps 4-5, §9.2 rule 5): a rotation between two keys that "
    "no weave.key.declared record names. Its old-key entry verifies against the rotation's "
    "own old_public_key; its new-key entry uses the unknown algorithm ed25519-x. A key named "
    "with public material by a weave.key.rotated record is declared, so a known-algorithm "
    "signature by a declared key exists (step 4) and the missing new-key signature is the "
    "dedicated code: invalid E_KEY_ROTATION_SIGS, not unverifiable E_KEY_UNKNOWN (step 5).",
)


def _fix1_crl(critical: bytes | None) -> _DerNode:
    """A minimal CertificateList with one crlNumber extension (never verified)."""
    issuer = _der_tree(_der_encode(_s2_tbs(_der_tree(_tsa_certificate_der())).children[3]))
    extension_parts = [_w3_oid("2.5.29.20")]
    if critical is not None:
        extension_parts.append(_w3_node(0x01, content=critical))
    extension_parts.append(_w3_node(0x04, content=b"\x02\x01\x01"))
    algorithm = _w3_node(0x30, children=[_w3_oid("1.2.840.113549.1.1.11"), _w3_node(0x05, content=b"")])
    tbs = _w3_node(0x30, children=[
        _w3_node(0x02, content=b"\x01"),
        algorithm,
        issuer,
        _w3_node(0x17, content=b"260101000000Z"),
        _w3_node(0xA0, children=[_w3_node(0x30, children=[_w3_node(0x30, children=extension_parts)])]),
    ])
    algorithm_copy = _der_tree(_der_encode(algorithm))
    return _w3_node(0x30, children=[tbs, algorithm_copy, _w3_node(0x03, content=b"\x00\x5a")])


def _fix1_with_crl(critical: bytes | None) -> Callable[[_DerNode], None]:
    def edit(tree: _DerNode) -> None:
        signed_data = _w3_signed_data(tree)
        position = next(
            index for index, child in enumerate(signed_data.children) if child.tag == 0xA0
        )
        signed_data.children.insert(position + 1, _w3_node(0xA1, children=[_fix1_crl(critical)]))

    return edit


for _name, _critical, _verdict, _why in (
    ("l2-ts-crl-extension-critical-false", b"\x00", "invalid",
     "its crlNumber extension writes critical FALSE explicitly; Extension.critical is BOOLEAN "
     "DEFAULT FALSE (1c DEFAULT table: certificate, CRL, CRL-entry and TSTInfo extensions), "
     "so the encoded default is a DER violation (E_TS_SCHEMA)"),
    ("l2-ts-crl-extension-critical-absent", None, "valid",
     "its crlNumber extension omits critical (control)"),
    ("l2-ts-crl-extension-critical-true", b"\xff", "valid",
     "its crlNumber extension writes critical TRUE, which is not the default (control)"),
):
    _crl_expected = _S2_VALID_L2 if _verdict == "valid" else _W3_SCHEMA_EXPECTED
    declare(
        "integrity-levels",
        _name,
        "container",
        "container",
        _verdict,
        build=lambda case_dir, _critical=_critical: _crafted_l2_files(
            case_dir,
            tsr_factory=lambda imprint: _x1_resigned(_fix1_with_crl(_critical))(
                _crafted_tsr(imprint)
            ),
        ),
        notes="S2-FIX1 T7 (F59; §12.2 1c): the token's SignedData.crls carries one "
        "CertificateList (walked under the RFC 5280 module, never verified); " + _why + ".",
        **_crl_expected,
    )


def _fix1_utf8_subject(certificate: _DerNode) -> None:
    tbs = _s2_tbs(certificate)
    subject_index = 5 if tbs.children[0].tag == 0xA0 else 4
    tbs.children[subject_index] = _w3_node(0x30, children=[_w3_node(0x31, children=[
        _w3_node(0x30, children=[_w3_oid("2.5.4.3"),
                                 _w3_node(0x0C, content=b"Hyphaweave \xb9 anchor")])
    ])])


def _fix1_anchor_bundle_files(case_dir: Path) -> dict[str, bytes]:
    files = _crafted_l2_files(case_dir, trust_name=None)
    files[TSA_CERT_NAME] = TSA_CERT() + _s2_pem(_s2_signer_certificate(_fix1_utf8_subject))
    return files


declare(
    "integrity-levels",
    "l2-ts-anchor-bundle-subject-utf8-invalid",
    "container",
    "container",
    "valid",
    build=_fix1_anchor_bundle_files,
    args=_S2_L2_ARGS,
    expected_container={"anchor_verified": True},
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes="S2-FIX1 (review A medium-1 item 2; §14.1, §12.2 1e): the --tsa-trust file holds "
    "two certificates, the committed test TSA certificate and a second certificate whose "
    "subject CN is a UTF8String with the octet 0xb9 (not valid UTF-8). An anchor is judged "
    "by 1e only: the module walk with the 1b/1c rules, the version constraints and the 1a "
    "rules for every extnValue; AttributeTypeAndValue.value is an open type judged by its "
    "framing, so the second anchor is accepted (no usage error) and the receipt verifies "
    "against the first.",
)


# ---------------------------------------------------------------------------
# S2-FIX2 (decision 2026-11-15 #22): U1 (program/device erasure basis chain),
# U2 (Q6: §5.5.2 step 1 in two tiers), U4 (the §12.2 1a string and date rules),
# U5 (manifest signature entries: invalid first) and U7 (N_READABLE_PRESENT
# after member-level zip failures). Every expected conclusion below is
# hand-written from the specification text.
# ---------------------------------------------------------------------------

# -- U1: a program's or device's body.basis grant is judged at the erasure's
#    recorded_at like an agent's actor.grant (expired / revoked -> the grant codes).


def _fix2_erasure_basis_files(
    *, signer: str, grant_kwargs: dict[str, Any] | None = None, revoke_at: str | None = None
) -> dict[str, bytes]:
    original = erased_original("erasure-revision-original")
    grant = root_grant(
        record_id="erasure-basis-grant",
        grantee=signer,
        kinds=("weave.erasure",),
        actions=("erase",),
        scope=("example",),
        **(grant_kwargs or {}),
    )
    attestation = erasure_record(
        original,
        record_id="erasure-revision-attestation",
        reason="retention-expired",
        signer=signer,
        basis=parent_ref(grant),
    )
    placeholder = erased_placeholder(original, attestation)
    records: list[dict[str, Any]] = [grant]
    if revoke_at is not None:
        records.append(
            grant_revocation(grant, record_id="erasure-basis-grant-revoked", effective_at=revoke_at)
        )
    return container(records + [placeholder, attestation])


for _name, _signer, _kwargs, _code, _other, _why in (
    ("actor-program-basis-expired", "program-1", dict(grant_kwargs=dict(valid_until=recordlib.T3)),
     "E_GRANT_EXPIRED", ({"id": "erasure-basis-grant", "verdict": "valid", "errors": []},),
     "a program erasure recorded at T4 whose body.basis grant is valid but whose window "
     "ends at T3: the basis is outside its validity window at the erasure's recorded_at"),
    ("actor-program-basis-revoked", "program-1", dict(revoke_at=recordlib.T3),
     "E_GRANT_REVOKED",
     ({"id": "erasure-basis-grant", "verdict": "valid", "errors": []},
      {"id": "erasure-basis-grant-revoked", "verdict": "valid", "errors": []}),
     "a program erasure recorded at T4 whose body.basis grant is revoked by its granter "
     "effective T3, before the erasure"),
    ("actor-device-basis-expired", "device-1", dict(grant_kwargs=dict(valid_until=recordlib.T3)),
     "E_GRANT_EXPIRED", ({"id": "erasure-basis-grant", "verdict": "valid", "errors": []},),
     "the device form of actor-program-basis-expired: a device erasure recorded at T4 whose "
     "body.basis grant ends at T3"),
):
    declare(
        "erasure",
        _name,
        "container",
        "container",
        "unverifiable",
        errors=(_code,),
        build=lambda case_dir, _signer=_signer, _kwargs=_kwargs: _fix2_erasure_basis_files(
            signer=_signer, **_kwargs
        ),
        args=ERASURE_REVISION_ARGS,
        records=(
            {"id": "erasure-revision-attestation", "verdict": "unverifiable", "errors": [_code]},
        ) + tuple(_other),
        notes="S2-FIX2 U1 (decision 2026-11-15 #22; weave.erasure signer rules, S2-FIX1 Q1): "
        + _why + ". The basis covers the actor key, the kind and the erase action, and the "
        "validity of the grant chain at the erasure's recorded_at is judged last for every "
        "authorising grant, an agent's actor.grant and a program's or device's body.basis "
        "alike. A grant that cannot be established at that time gives the grant code: "
        + _code + " (unverifiable).",
    )


# -- U2 (Q6): §5.5.2 step 1 in two tiers. A parent (or cited) grant record that is
#    present but itself invalid -> E_GRANT_GRANTER (invalid); absent or present
#    but not valid for another reason -> E_GRANT_UNRESOLVED (unverifiable).

_FIX2_BAD_WINDOW = dict(valid_from=recordlib.T9, valid_until=recordlib.T0)


def _fix2_root(*, bad_window: bool = False, **kwargs: Any) -> dict[str, Any]:
    args: dict[str, Any] = dict(
        record_id="grant-fix2-root",
        kinds=("weave.grant", "example.note"),
        actions=("grant", "propose", "accept"),
        valid_from=recordlib.T0,
        valid_until=recordlib.T9,
        transferable=True,
    )
    if bad_window:
        args.update(_FIX2_BAD_WINDOW, recorded_at=recordlib.T0)
    args.update(kwargs)
    return root_grant(**args)


def _fix2_sub(parent: dict[str, Any]) -> dict[str, Any]:
    return delegated_grant(
        parent,
        record_id="grant-fix2-sub",
        sub_granter="agent-1",
        grantee="agent-2",
        kinds=("example.note",),
        actions=("propose", "accept"),
        valid_from=recordlib.T0,
        valid_until=recordlib.T9,
    )


def _fix2_note(grant: dict[str, Any], key_name: str) -> dict[str, Any]:
    return agent_action(
        grant, record_id="grant-fix2-note", key_name=key_name,
        recorded_at=recordlib.T4, stage="accepted",
    )


def _fix2_cited_invalid_files() -> dict[str, bytes]:
    root = _fix2_root(bad_window=True)
    return _wrap_internal(recordlib.build_container([root, _fix2_note(root, "agent-1")]))


def _fix2_parent_files(parent_state: str) -> dict[str, bytes]:
    root = _fix2_root(bad_window=parent_state == "invalid")
    if parent_state == "unverifiable":
        root = _fix1_resign(root, ["human-1"], unknown_alg=True)
    sub = _fix2_sub(root)
    records = [sub, _fix2_note(sub, "agent-2")]
    if parent_state != "absent":
        records.insert(0, root)
    return _wrap_internal(recordlib.build_container(records))


def _fix2_deep_chain_invalid_root_files() -> dict[str, bytes]:
    root = _fix2_root(record_id="grant-depth-root", bad_window=True)
    records = [root]
    parent = root
    grantee = "agent-2"
    final_grantee = grantee
    for index in range(10):
        final_grantee = grantee
        child = delegated_grant(
            parent,
            record_id="grant-depth-%d" % (index + 1),
            sub_granter="agent-1" if index % 2 == 0 else "agent-2",
            grantee=grantee,
            kinds=("weave.grant", "example.note"),
            actions=("grant", "propose", "accept"),
            valid_from=recordlib.T0,
            valid_until=recordlib.T9,
            transferable=True,
        )
        records.append(child)
        parent = child
        grantee = "agent-1" if index % 2 == 0 else "agent-2"
    records.append(
        agent_action(
            parent, record_id="grant-depth-10-note", key_name=final_grantee,
            recorded_at=recordlib.T4, stage="accepted",
        )
    )
    return _wrap_internal(recordlib.build_container(records))


_FIX2_ROOT_INVALID = {"id": "grant-fix2-root", "verdict": "invalid", "errors": ["E_KEY_VALIDITY"]}

for _name, _build, _verdict, _records, _why in (
    ("agent-record-cited-grant-present-invalid", _fix2_cited_invalid_files, "invalid",
     (_FIX2_ROOT_INVALID,
      {"id": "grant-fix2-note", "verdict": "invalid", "errors": ["E_GRANT_GRANTER"]}),
     "an agent note cites a root grant that is present in the container but itself invalid "
     "(its valid_from T9 is after its valid_until T0, E_KEY_VALIDITY). The cited "
     "authorisation is present but invalid: the note is invalid E_GRANT_GRANTER (§5.4, "
     "§5.5.2 step 1, first tier), not unverifiable E_GRANT_UNRESOLVED"),
    ("sub-grant-parent-present-invalid", lambda: _fix2_parent_files("invalid"), "invalid",
     (_FIX2_ROOT_INVALID,
      {"id": "grant-fix2-sub", "verdict": "invalid", "errors": ["E_GRANT_GRANTER"]},
      {"id": "grant-fix2-note", "verdict": "invalid", "errors": ["E_GRANT_GRANTER"]}),
     "a delegated sub-grant cites a root grant that is present but itself invalid "
     "(E_KEY_VALIDITY), and an agent note cites the sub-grant; the chain is well inside the "
     "depth bound. Step 1, first tier: the sub-grant is invalid E_GRANT_GRANTER, and so is "
     "the note, whose cited sub-grant is now present but invalid"),
    ("sub-grant-parent-absent", lambda: _fix2_parent_files("absent"), "unverifiable",
     ({"id": "grant-fix2-sub", "verdict": "unverifiable", "errors": ["E_GRANT_UNRESOLVED"]},
      {"id": "grant-fix2-note", "verdict": "unverifiable", "errors": ["E_GRANT_UNRESOLVED"]}),
     "control for sub-grant-parent-present-invalid: the parent root grant is not in the "
     "container. Step 1, second tier: the sub-grant is unverifiable E_GRANT_UNRESOLVED, and "
     "the note, whose cited sub-grant is present but unverifiable, is E_GRANT_UNRESOLVED too"),
    ("sub-grant-parent-present-unverifiable", lambda: _fix2_parent_files("unverifiable"),
     "unverifiable",
     ({"id": "grant-fix2-root", "verdict": "unverifiable", "errors": ["E_SIG_UNVERIFIABLE"]},
      {"id": "grant-fix2-sub", "verdict": "unverifiable", "errors": ["E_GRANT_UNRESOLVED"]},
      {"id": "grant-fix2-note", "verdict": "unverifiable", "errors": ["E_GRANT_UNRESOLVED"]}),
     "control for sub-grant-parent-present-invalid: the parent root grant is present but its "
     "only sigs entry uses an unknown algorithm (ed25519-x), so it is unverifiable "
     "E_SIG_UNVERIFIABLE (§4.4 step 5). A parent that is present but not valid for a reason "
     "other than an invalid verdict is the second tier: E_GRANT_UNRESOLVED for the sub-grant "
     "and for the note"),
    ("chain-depth-10-root-present-invalid", _fix2_deep_chain_invalid_root_files, "invalid",
     ({"id": "grant-depth-root", "verdict": "invalid", "errors": ["E_KEY_VALIDITY"]},
      {"id": "grant-depth-1", "verdict": "invalid", "errors": ["E_GRANT_GRANTER"]},
      {"id": "grant-depth-9", "verdict": "invalid", "errors": ["E_GRANT_GRANTER"]},
      {"id": "grant-depth-10", "verdict": "invalid", "errors": ["E_GRANT_GRANTER"]},
      {"id": "grant-depth-10-note", "verdict": "invalid", "errors": ["E_GRANT_GRANTER"]}),
     "a note cites the depth-10 grant of a chain of ten delegated grants, so its chain has "
     "ten links, two beyond the bound of 8; the parent at the tenth link, the root grant, is "
     "present but itself invalid (E_KEY_VALIDITY). Step 1, first tier, at every link: "
     "grant-depth-1 to grant-depth-10 are invalid E_GRANT_GRANTER (grant-depth-10's own "
     "chain also has more than eight links, which step 7 would make E_GRANT_UNRESOLVED), and "
     "so is the note. The invalid outcome beyond the bound is reported instead of the depth "
     "code, as the S2-FIX1 Q5 walk intends"),
):
    declare(
        "grant",
        _name,
        "container",
        "container",
        _verdict,
        errors=tuple(sorted({code for record in _records for code in record["errors"]})),
        build=lambda case_dir, _build=_build: _build(),
        args=GRANT_ARGS,
        records=_records,
        notes="S2-FIX2 U2 (decision 2026-11-15 #22; Q6, §5.5.2 step 1 in two tiers): "
        + _why + ".",
    )


# -- U4: the §12.2 1a rules for the string types (X.690 §8.23.5.3, Table 3,
#    §8.23.10, §11.4, §8.23.5.4) and the date and IRI types (rejected).

for _name, _identifier, _content, _verdict, _why in (
    ("l2-ts-der-1a-printable-string-escape", b"\x13", b"A\x1b(BA", "invalid",
     "13 05 41 1b 28 42 41: a PrintableString containing an escape sequence; X.690 "
     "§8.23.5.3 and Table 3 allow no explicit escape sequence in a PrintableString"),
    ("l2-ts-der-1a-ia5-string-escape", b"\x16", b"A\x1b(BA", "invalid",
     "16 05 41 1b 28 42 41: an IA5String containing an escape sequence (X.690 §8.23.5.3, "
     "Table 3: not allowed)"),
    ("l2-ts-der-1a-visible-string-escape", b"\x1a", b"A\x1b(BA", "invalid",
     "1a 05 41 1b 28 42 41: a VisibleString containing an escape sequence (X.690 "
     "§8.23.5.3, Table 3: not allowed)"),
    ("l2-ts-der-1a-numeric-string-escape", b"\x12", b"1\x1b(B1", "invalid",
     "12 05 31 1b 28 42 31: a NumericString containing an escape sequence (X.690 "
     "§8.23.5.3, Table 3: not allowed)"),
    ("l2-ts-der-1a-utf8-string-escape", b"\x0c", b"\x1b(B", "invalid",
     "0c 03 1b 28 42: a UTF8String containing an escape sequence; it is well-formed UTF-8, "
     "but X.690 §8.23.10 forbids escape sequences in a UTF8String"),
    ("l2-ts-der-1a-utf8-string-not-utf8", b"\x0c", b"\xff", "invalid",
     "0c 01 ff: a UTF8String whose contents are not well-formed UTF-8 (X.690 §8.23.10); "
     "pins the UTF-8 rule beside the escape rule of utf8-string-escape"),
    ("l2-ts-der-1a-ia5-string-plain", b"\x16", b"A", "valid",
     "16 01 41: an IA5String without an escape sequence (control)"),
    ("l2-ts-der-1a-teletex-string-designation", b"\x14", b"\x1b(BA", "valid",
     "14 04 1b 28 42 41: a TeletexString that designates registration 6 (ESC 2/8 4/2) as "
     "G0. Table 3 designates registration 102 as the TeletexString G0, so registration 6 is "
     "not currently designated and the designation is needed: X.690 §11.4 allows it, and "
     "1a no longer rejects every ESC octet"),
    ("l2-ts-der-1a-teletex-string-redundant-designation", b"\x14", b"\x1b(uA", "invalid",
     "14 04 1b 28 75 41: a TeletexString that designates registration 102 (ESC 2/8 7/5) as "
     "G0, where Table 3 already has it designated; X.690 §11.4 generates a designating "
     "escape sequence only for an entry that is not currently designated"),
    ("l2-ts-der-1a-teletex-string-not-smallest-set", b"\x14", b"\x1b)BA", "invalid",
     "14 04 1b 29 42 41: a TeletexString that designates the 94-character registration 6 "
     "into G1 (ESC 2/9 4/2); X.690 §11.4 designates into the smallest numbered G set that "
     "has an escape sequence for the entry, and a 94-character set has one for G0"),
    ("l2-ts-der-1a-general-string-designation-switch", b"\x1b", b"\x1b(uA\x1b(BA", "valid",
     "1b 08 1b 28 75 41 1b 28 42 41: a GeneralString that designates registration 102 as G0, "
     "then registration 6 again once it is no longer designated; each designation is of an "
     "entry not currently designated (X.690 §11.4)"),
    ("l2-ts-der-1a-teletex-string-incomplete-escape", b"\x14", b"A\x1b(", "invalid",
     "14 03 41 1b 28: a TeletexString ending inside an escape sequence (an intermediate "
     "octet without a final octet, ISO/IEC 2022 and X.690 §8.23.5)"),
    ("l2-ts-der-1a-graphic-string-announcer", b"\x19", b"\x1b AA", "invalid",
     "19 04 1b 20 41 41: a GraphicString beginning with the announcer ESC 2/0 4/1; X.690 "
     "§8.23.5.4 does not allow announcers unless the user of ASN.1 permits them, and no "
     "module of check 1 does"),
    ("l2-ts-der-1a-date-time-rejected", b"\x1f\x21", b"2026-11-15T00:00:00", "invalid",
     "1f 21 13 '2026-11-15T00:00:00': a DATE-TIME (universal 33) with well-formed "
     "contents, rejected like TIME and DURATION"),
    ("l2-ts-der-1a-time-of-day-rejected", b"\x1f\x20", b"00:00:00", "invalid",
     "1f 20 08 '00:00:00': a TIME-OF-DAY (universal 32) with well-formed contents, rejected "
     "like TIME and DURATION"),
    ("l2-ts-der-1a-relative-oid-iri-rejected", b"\x1f\x24", b"a", "invalid",
     "1f 24 01 'a': a RELATIVE-OID-IRI (universal 36) with well-formed contents, rejected "
     "like TIME and DURATION"),
):
    _expected = _S2_VALID_L2 if _verdict == "valid" else _W3_SCHEMA_EXPECTED
    declare(
        "integrity-levels",
        _name,
        "container",
        "container",
        _verdict,
        build=lambda case_dir, _identifier=_identifier, _content=_content: _crafted_l2_files(
            case_dir,
            tsr_factory=lambda imprint: _x1_resigned(_x1_unsigned_value(_identifier, _content))(
                _crafted_tsr(imprint)
            ),
        ),
        notes="S2-FIX2 U4 (decision 2026-11-15 #22; §12.2 1a table): the receipt gains one "
        "unregistered unsigned attribute (an open type, judged by its framing and the "
        "universal rules of 1a only) whose value is " + _why + ". The receipt is otherwise "
        "fully re-signed with the test TSA key.",
        **_expected,
    )


# -- U5: every manifest signature entry is judged; an entry of a declared key
#    whose equation fails is E_MANIFEST_SIG_INVALID even beside an undeclared key.

_FIX2_UNKNOWN_FIRST = "ed25519:" + "00" * 16
_FIX2_UNKNOWN_LAST = "ed25519:" + "ff" * 16


def _fix2_manifest_sig_files(*, unknown_key: str, forge: bool) -> dict[str, bytes]:
    def mutator(sigfile: dict[str, Any]) -> dict[str, Any]:
        genuine = dict(sigfile["signatures"][0])
        if forge:
            genuine["value"] = keyutil.b64url_encode(_tampered_signature_value(genuine["value"]))
        unknown = {"alg": "ed25519", "key": unknown_key, "value": genuine["value"]}
        entries = sorted([genuine, unknown], key=lambda entry: entry["key"])
        return {**sigfile, "signatures": entries}

    return _wrap_internal(mutate_sigfile(recordlib.build_container(SIMPLE_RECORDS()), mutator))


for _name, _unknown, _forge, _verdict, _code, _records, _why in (
    ("manifest-sig-invalid-beats-unknown-key", _FIX2_UNKNOWN_FIRST, True, "invalid",
     "E_MANIFEST_SIG_INVALID", [],
     "the manifest signatures are two ed25519 entries in key order: first an undeclared key "
     "ed25519:00…00, then human-1, whose value has one bit flipped. The human-1 entry is "
     "judged although the first entry's key is undeclared, and its failed equation is "
     "invalid: E_MANIFEST_SIG_INVALID, the pipeline stops at step (5)"),
    ("manifest-sig-invalid-before-unknown-key", _FIX2_UNKNOWN_LAST, True, "invalid",
     "E_MANIFEST_SIG_INVALID", [],
     "the order control of manifest-sig-invalid-beats-unknown-key: the forged human-1 entry "
     "comes first and the undeclared key ed25519:ff…ff second; the outcome does not depend "
     "on the entry order"),
    ("manifest-sig-unknown-key-beside-valid-entry", _FIX2_UNKNOWN_FIRST, False, "unverifiable",
     "E_KEY_UNKNOWN", [{"id": "key-declared-human-1", "verdict": "valid", "errors": []}],
     "control: the same two entries with the genuine human-1 signature. No entry is "
     "invalid, so the undeclared key decides: E_KEY_UNKNOWN (unverifiable), and the record "
     "pipeline still runs"),
):
    declare(
        "container",
        _name,
        "container",
        "container",
        _verdict,
        errors=(_code,),
        build=lambda case_dir, _unknown=_unknown, _forge=_forge: _fix2_manifest_sig_files(
            unknown_key=_unknown, forge=_forge
        ),
        args=("--keys", "@keyset"),
        records=_records,
        notes="S2-FIX2 U5 (decision 2026-11-15 #22 by principle, as S2-FIX1 T2 for record "
        "signatures; §11.3): " + _why + ".",
    )


# -- S2-FIX2b (decision 2026-11-15 #32): the §9.4 half of U5. A verified entry of a
#    declared key whose §9.4 outcome is invalid decides the manifest signature even
#    beside an undeclared key; an unverifiable §9.4 outcome leaves E_KEY_UNKNOWN.

_FIX2B_EFFECTIVE_AT = recordlib.T2
_FIX2B_CREATED_AT = recordlib.T3


def _fix2b_revocation(reason: str) -> dict[str, Any]:
    # human-1 (the manifest signing key) is revoked by human-2, effective at T2.
    return recordlib.key_revocation(
        "human-1",
        reason=reason,
        effective_at=_FIX2B_EFFECTIVE_AT,
        recorded_at=_FIX2B_EFFECTIVE_AT,
        signer_name="human-2",
    )


def _fix2b_with_unknown_first(files: dict[str, bytes]) -> dict[str, bytes]:
    def mutator(sigfile: dict[str, Any]) -> dict[str, Any]:
        genuine = dict(sigfile["signatures"][0])
        unknown = {"alg": "ed25519", "key": _FIX2_UNKNOWN_FIRST, "value": genuine["value"]}
        return {**sigfile, "signatures": sorted([genuine, unknown], key=lambda e: e["key"])}

    recordlib.mutate_sigfile(files, mutator)
    return files


def _fix2b_manifest_files(reason: str, *, unknown_first: bool) -> dict[str, bytes]:
    files = recordlib.build_container(
        [_fix2b_revocation(reason)], created_at=_FIX2B_CREATED_AT
    )
    if unknown_first:
        _fix2b_with_unknown_first(files)
    return _wrap_internal(files)


def _fix2b_untrusted_receipt_files() -> dict[str, bytes]:
    def builder(imprint: bytes) -> list[tuple[str, bytes, str | None]]:
        return [("signatures/timestamp-1.tsr", _crafted_tsr(imprint), None)]

    files = _build_timestamped_container(
        [_fix2b_revocation("key-compromise")], builder, level="L2",
        created_at=_FIX2B_CREATED_AT,
    )
    return _wrap_internal(_fix2b_with_unknown_first(files))


_FIX2B_SETUP = (
    "human-1, the manifest signing key, is revoked by human-2 with effective_at T2 "
    "(%s) and the manifest's created_at is T3 (%s)" % (_FIX2B_EFFECTIVE_AT, _FIX2B_CREATED_AT)
)

for _name, _reason, _unknown, _code, _why in (
    ("manifest-sig-retired-key-beats-unknown-key", "retired", True, "E_KEY_REVOKED",
     "a 'retired' revocation; the manifest signatures are two ed25519 entries in key order, "
     "first an undeclared key ed25519:00…00, then the genuine human-1 signature. The "
     "human-1 entry verifies and its key's §9.4 outcome at created_at is invalid "
     "(created_at >= effective_at): E_KEY_REVOKED, not the undeclared key's E_KEY_UNKNOWN"),
    ("manifest-sig-compromised-key-beats-unknown-key", "key-compromise", True,
     "E_KEY_COMPROMISED",
     "a 'key-compromise' revocation; the same two entries as "
     "manifest-sig-retired-key-beats-unknown-key. The L0 container lists no receipt, so no "
     "rescue is possible and the human-1 entry's §9.4 outcome is invalid: E_KEY_COMPROMISED, "
     "not E_KEY_UNKNOWN"),
    ("manifest-sig-retired-key-only-entry", "retired", False, "E_KEY_REVOKED",
     "a 'retired' revocation; control: the genuine human-1 signature is the only entry, "
     "with the same outcome as manifest-sig-retired-key-beats-unknown-key"),
    ("manifest-sig-compromised-key-only-entry", "key-compromise", False, "E_KEY_COMPROMISED",
     "a 'key-compromise' revocation; control: the genuine human-1 signature is the only "
     "entry, with the same outcome as manifest-sig-compromised-key-beats-unknown-key"),
):
    declare(
        "container",
        _name,
        "container",
        "container",
        "invalid",
        errors=(_code,),
        build=lambda case_dir, _reason=_reason, _unknown=_unknown: _fix2b_manifest_files(
            _reason, unknown_first=_unknown
        ),
        args=("--keys", "@keyset"),
        records=[],
        notes="S2-FIX2b (decision 2026-11-15 #32 by principle, the §9.4 half of S2-FIX2 U5; "
        "§11.3, §9.4): " + _FIX2B_SETUP + "; " + _why + ". The pipeline stops at the "
        "manifest signature's §9.4 judgement, so records is [].",
    )

declare(
    "container",
    "manifest-sig-untrusted-receipt-keeps-unknown-key",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNKNOWN", "E_TS_UNTRUSTED"),
    build=lambda case_dir: _fix2b_untrusted_receipt_files(),
    args=("--keys", "@keyset"),
    expected_container={
        "level_claimed": "L2",
        "level_verified": "L0",
        "anchor_verified": False,
    },
    records=[{"id": "key-revoked-human-1-key-compromise", "verdict": "valid", "errors": []}],
    notes="S2-FIX2b (decision 2026-11-15 #32 by principle; §11.3, §9.4 case 2): "
    + _FIX2B_SETUP + "; a 'key-compromise' revocation, an L2 container with one receipt "
    "and no --tsa-trust, and the same two manifest signature entries as "
    "manifest-sig-compromised-key-beats-unknown-key. The human-1 entry's §9.4 outcome is "
    "unverifiable (receipts present, none trusted), not invalid, so the undeclared key's "
    "E_KEY_UNKNOWN stays the manifest signature code and the record pipeline runs; "
    "E_TS_UNTRUSTED comes from the untrusted receipt at step (11).",
)

# -- U7: N_READABLE_PRESENT is not reported only when the archive fails before its
#    entries are enumerated (phases 1-4 of the zip check order).

declare(
    "container",
    "readable-not-reported-after-central-directory-failure",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ZIP",),
    build=lambda case_dir: {"container.zip": _zip_readable_extra("readable/notes.txt") + b"\x00"},
    args=("--keys", "@keyset"),
    records=[],
    notices_absent=("N_READABLE_PRESENT",),
    notes="S2-FIX2 U7 (decision 2026-11-15 #22; §11.8, §11.9, §14.6): the archive has a "
    "readable/notes.txt entry and one octet after its end-of-central-directory record, so "
    "phase 1 of the zip check order fails (the EOCD record does not end at the last input "
    "byte): E_CONTAINER_ZIP. No entry was enumerated, so the readable/ entry was never "
    "observed and N_READABLE_PRESENT is not reported (control for "
    "readable-reported-after-member-crc-failure).",
)



# ---------------------------------------------------------------------------
# S2-FIX3 (decision 2026-11-16 #1): differences found by the H1-S2 differential
# fuzzing (h1-findings F70-F82) and the sigs-absent erasure record. Every expected
# conclusion below is hand-written from the specification text.
# ---------------------------------------------------------------------------

# -- F72 (§5.3, Q2): a declaration in which a signature other than its subject
#    key's does not pass supplies no material, so trust is not handed on through it.


def _fix3_cosigned_human(name: str, record_id: str, recorded_at: str, cosigner: str) -> dict[str, Any]:
    """A human declaration of a derived key, self-signed and cosigned by derived *cosigner*."""
    declaration = _s2_declaration(
        name, record_id=record_id, key_type="human", owner=None, recorded_at=recorded_at,
        cosigners=(),
    )
    cosigner_private, _public, cosigner_id = derived_key(cosigner)
    extra = _derived_signature(cosigner_private, cosigner_id, declaration)
    return {**declaration, "sigs": sorted(declaration["sigs"] + [extra], key=lambda e: e["key"])}


def _fix3_retired_chain(depth: int) -> list[dict[str, Any]]:
    """human-1 (keyset) retired at T1; A declared at T2 cosigned by human-1; then
    *depth* further human declarations, each cosigned by the previous one; a note
    by the last key."""
    retirement = recordlib.key_revocation(
        "human-1", reason="retired", effective_at=recordlib.T1, signer_name="human-1",
        record_id="key-revoked-fix3-human-1",
    )
    first = _s2_declaration(
        "fix3-chain-a", record_id="key-declared-fix3-chain-a", key_type="human", owner=None,
        recorded_at=recordlib.T2, cosigners=("human-1",),
    )
    records = [retirement, first]
    previous = "fix3-chain-a"
    for index, name in enumerate(("fix3-chain-b", "fix3-chain-c")[:depth]):
        records.append(
            _fix3_cosigned_human(
                name, "key-declared-" + name, (recordlib.T3, recordlib.T4)[index], previous
            )
        )
        previous = name
    records.append(_s2_derived_note(previous, "fix3-note-by-chain-end", recordlib.T5, key_type="human"))
    return records


def _fix3_retired_chain_expected(depth: int) -> tuple[dict[str, Any], ...]:
    records = _fix3_retired_chain(depth)
    a_id = derived_key("fix3-chain-a")[2]
    expected: list[dict[str, Any]] = [
        {"id": "key-revoked-fix3-human-1", "verdict": "valid", "errors": []},
        {
            "id": "key-declared-fix3-chain-a",
            "verdict": "invalid",
            "errors": ["E_KEY_REVOKED"],
            "sigs": _s2_sigs(records[1], {kid("human-1"): "unverified", a_id: "valid"}),
        },
    ]
    previous_id = a_id
    for offset, name in enumerate(("fix3-chain-b", "fix3-chain-c")[:depth]):
        own_id = derived_key(name)[2]
        expected.append(
            {
                "id": "key-declared-" + name,
                "verdict": "unverifiable",
                "errors": ["E_KEY_UNKNOWN"],
                "notices": ["N_KEY_UNDECLARED"],
                "sigs": _s2_sigs(records[2 + offset], {previous_id: "unverified", own_id: "valid"}),
            }
        )
        previous_id = own_id
    expected.append(
        {
            "id": "fix3-note-by-chain-end",
            "verdict": "unverifiable",
            "errors": ["E_KEY_UNKNOWN"],
            "notices": ["N_KEY_UNDECLARED"],
            "sigs": [{"key": previous_id, "state": "unverified"}],
        }
    )
    return tuple(expected)


declare(
    "key-lifecycle",
    "declaration-cosigner-retired-trust-not-handed-on",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_REVOKED", "E_KEY_UNKNOWN"),
    build=lambda case_dir: container(_fix3_retired_chain(1)),
    args=_S2_ARGS,
    records=_fix3_retired_chain_expected(1),
    notes="S2-FIX3 F72 (decision 2026-11-16 #1; §5.3, Q2): human-1 (a keyset root) has a "
    "valid 'retired' revocation effective at T1. A human declaration of key A recorded at "
    "T2 is cosigned by human-1: that cosignature fails §9.4, so A's declaration is invalid "
    "E_KEY_REVOKED and supplies no key material at all. A human declaration of key B "
    "recorded at T3 is cosigned by A: A's signature has no material (unverified), so B's "
    "declaration is unverifiable E_KEY_UNKNOWN, not trusted through A; a note signed by B "
    "at T5 is unverifiable E_KEY_UNKNOWN. A key that gained trust only through a "
    "declaration that supplies no material never hands trust on.",
)

declare(
    "key-lifecycle",
    "declaration-cosigner-retired-trust-not-handed-on-twice",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_REVOKED", "E_KEY_UNKNOWN"),
    build=lambda case_dir: container(_fix3_retired_chain(2)),
    args=_S2_ARGS,
    records=_fix3_retired_chain_expected(2),
    notes="S2-FIX3 F72 (§5.3, Q2): declaration-cosigner-retired-trust-not-handed-on with "
    "one more link: key C, recorded at T4, is cosigned by B. B's declaration is "
    "unverifiable (its cosignature by A has no material), so it supplies no material "
    "either: C's declaration and the note signed by C at T5 are unverifiable "
    "E_KEY_UNKNOWN. A verifier whose fixed point keeps a declaration trusted on the "
    "strength of its own earlier verdict reports C and the note valid.",
)


def _fix3_extra_cosignature_records(kind: str) -> list[dict[str, Any]]:
    declaration = _s2_declaration(
        "fix3-extra-cosigned", record_id="key-declared-fix3-extra-cosigned", key_type="human",
        owner=None, recorded_at=recordlib.T1, cosigners=("human-2",),
    )
    if kind == "undeclared":
        private, _public, key_id = derived_key("fix3-undeclared-cosigner")
        extra = _derived_signature(private, key_id, declaration)
    else:
        # human-1's signature over another record: well encoded, but its §3.4
        # equation fails for this declaration.
        extra = {
            **recordlib.sig_entry(declaration, "human-1"),
            "value": recordlib.sig_entry(recordlib.note("fix3-foreign"), "human-1")["value"],
        }
    declaration = {**declaration, "sigs": sorted(declaration["sigs"] + [extra], key=lambda e: e["key"])}
    return [
        declaration,
        _s2_derived_note("fix3-extra-cosigned", "fix3-note-by-extra-cosigned", recordlib.T2, key_type="human"),
    ]


def _fix3_extra_cosignature_expected(kind: str) -> tuple[dict[str, Any], ...]:
    declaration = _fix3_extra_cosignature_records(kind)[0]
    own = derived_key("fix3-extra-cosigned")[2]
    if kind == "undeclared":
        declaration_expected = {
            "id": "key-declared-fix3-extra-cosigned",
            "verdict": "unverifiable",
            "errors": ["E_KEY_UNKNOWN"],
            "notices": ["N_KEY_UNDECLARED"],
            "sigs": _s2_sigs(declaration, {
                kid("human-2"): "valid", own: "valid",
                derived_key("fix3-undeclared-cosigner")[2]: "unverified",
            }),
        }
    else:
        declaration_expected = {
            "id": "key-declared-fix3-extra-cosigned",
            "verdict": "invalid",
            "errors": ["E_SIG_INVALID"],
            "sigs": _s2_sigs(declaration, {kid("human-1"): "invalid", kid("human-2"): "valid", own: "valid"}),
        }
    return (
        declaration_expected,
        {
            "id": "fix3-note-by-extra-cosigned",
            "verdict": "unverifiable",
            "errors": ["E_KEY_UNKNOWN"],
            "notices": ["N_KEY_UNDECLARED"],
            "sigs": [{"key": own, "state": "unverified"}],
        },
    )


declare(
    "key-lifecycle",
    "declaration-undeclared-cosigner-supplies-no-material",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNKNOWN",),
    build=lambda case_dir: container(_fix3_extra_cosignature_records("undeclared")),
    args=_S2_ARGS,
    records=_fix3_extra_cosignature_expected("undeclared"),
    notes="S2-FIX3 F72 (§5.3: a record supplies key material only when it passes every "
    "check other than the §9.4 effects on its subject key's signature): a human "
    "declaration recorded at T1, cosigned by human-2 (a keyset root) and carrying a "
    "further signature by a key that nothing declares. The declaration is unverifiable "
    "E_KEY_UNKNOWN (§14.5 step (4)), so it is not semantically valid and supplies no "
    "material: a note signed by the declared key at T2 is unverifiable E_KEY_UNKNOWN, "
    "although human-2's cosignature verified.",
)

declare(
    "key-lifecycle",
    "declaration-invalid-cosignature-supplies-no-material",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_UNKNOWN", "E_SIG_INVALID"),
    build=lambda case_dir: container(_fix3_extra_cosignature_records("invalid")),
    args=_S2_ARGS,
    records=_fix3_extra_cosignature_expected("invalid"),
    notes="S2-FIX3 F72 (§5.3, §4.4 step 2): the same declaration, but the further entry is "
    "human-1's signature over another record, so its §3.4 equation fails. "
    "The declaration is invalid E_SIG_INVALID (invalid beats the valid cosignature), not "
    "semantically valid, and supplies no material: the note signed by the declared key at "
    "T2 is unverifiable E_KEY_UNKNOWN.",
)


# -- F73 (§5.3, §9.1 rule 3): an owner resolves only through a structurally valid
#    declaration.


def _fix3_owner_sigs_absent_records() -> list[dict[str, Any]]:
    owner = _s2_declaration(
        "fix3-owner", record_id="key-declared-fix3-owner", key_type="human", owner=None, cosigners=()
    )
    owner = {key: value for key, value in owner.items() if key != "sigs"}
    owner_private, _owner_public, owner_id = derived_key("fix3-owner")
    device = _s2_declaration(
        "fix3-owned-device", record_id="key-declared-fix3-owned-device", recorded_at=recordlib.T1,
        cosigners=(),
    )
    device = {key: value for key, value in device.items() if key != "sigs"}
    device = {**device, "body": {**device["body"], "owner": owner_id}}
    device_private, _device_public, device_id = derived_key("fix3-owned-device")
    device = {
        **device,
        "sigs": sorted(
            [
                _derived_signature(device_private, device_id, device),
                _derived_signature(owner_private, owner_id, device),
            ],
            key=lambda e: e["key"],
        ),
    }
    return [owner, device]


declare(
    "key-lifecycle",
    "owner-declaration-sigs-absent",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_UNKNOWN", "E_SIG_REQUIRED"),
    build=lambda case_dir: container(_fix3_owner_sigs_absent_records()),
    args=_S2_ARGS,
    notices=("N_KEY_UNDECLARED",),
    records=(
        {"id": "key-declared-fix3-owner", "verdict": "invalid", "errors": ["E_SIG_REQUIRED"], "sigs": []},
        {
            "id": "key-declared-fix3-owned-device",
            "verdict": "unverifiable",
            "errors": ["E_KEY_UNKNOWN"],
            "sigs": _s2_sigs(
                _fix3_owner_sigs_absent_records()[1],
                {derived_key("fix3-owner")[2]: "unverified", derived_key("fix3-owned-device")[2]: "valid"},
            ),
        },
    ),
    notes="S2-FIX3 F73 (decision 2026-11-16 #1; §5.3, §9.1 rule 3): the only declaration "
    "of a human key (not in the keyset) has no sigs member (E_SIG_REQUIRED, check (3)); a "
    "device declaration names that key as its owner and carries the owner's cosignature. "
    "A declaration that fails the §14.1 structural group (sigs presence included) never "
    "takes part in class determination, so the owner cannot be resolved: the device "
    "declaration is unverifiable E_KEY_UNKNOWN, not E_KEY_UNTRUSTED (an owner that "
    "resolves but is not trusted). S2-FIX5 (decision 2026-11-16 #9; §5.3): that "
    "declaration supplies no material either, so the owner's cosignature on the device "
    "declaration is unverified (N_KEY_UNDECLARED); it was valid before S2-FIX5.",
)


# -- F74 (§9.2 rule 2, §14.5, §14.6): a rotation without new_public_key is
#    E_KEY_ROTATION_KEYS before the signature layer.


def _fix3_rotation(*, member: str | None) -> dict[str, Any]:
    new_private, new_public, new_id = derived_key("fix3-rotation-new")
    body: dict[str, Any] = {
        "new_key": new_id,
        "old_key": kid("key-old"),
        "old_public_key": key("key-old").public_b64url(),
        "reason": "scheduled rotation",
    }
    if member is not None:
        body[member] = keyutil.b64url_encode(new_public)
    record = recordlib.build_record(
        kind="weave.key.rotated",
        id="key-rotated-fix3",
        actor=recordlib.actor("key-old"),
        body=body,
        stage="accepted",
        recorded_at=recordlib.T2,
        origin_instance=kid("key-old"),
    )
    signatures = [recordlib.sig_entry(record, "key-old"), _derived_signature(new_private, new_id, record)]
    return {**record, "sigs": sorted(signatures, key=lambda e: e["key"])}


for _name, _member, _why in (
    ("rotation-new-public-key-missing", None,
     "a rotation from key-old to a key that nothing else declares has no new_public_key "
     "member"),
    ("rotation-new-public-key-renamed", "new_public_kez",
     "the same rotation with new_public_key renamed new_public_kez (an unknown member of "
     "the closed body as well)"),
):
    declare(
        "key-lifecycle",
        _name,
        "record",
        "record.json",
        "invalid",
        errors=("E_KEY_ROTATION_KEYS",),
        build=lambda case_dir, _member=_member: {
            "record.json": canonical(_fix3_rotation(member=_member))
        },
        args=LIFECYCLE_ARGS,
        records=({"id": "key-rotated-fix3", "sigs": []},),
        notes="S2-FIX3 F74 (decision 2026-11-16 #1; §9.2 rule 2, §14.5, §14.6): " + _why
        + "; both required signatures verify. new_public_key is required and MUST be strict "
        "base64url of exactly 32 bytes; a missing value fails that structural rule, which "
        "is part of the kind body check and runs before signature verification: "
        "E_KEY_ROTATION_KEYS (invalid), sigs [] (no signature check ran). Not the "
        "new key's E_KEY_UNKNOWN at the signature layer (unverifiable), nor "
        "E_KIND_BODY_SCHEMA after it.",
    )


# -- F75 (§11.9, §14.5): a layout violation and a member CRC failure of step (1)
#    are reported together.


def _fix3_readable_root_file_crc() -> bytes:
    files = dict(recordlib.build_container(SIMPLE_RECORDS()))
    files["readable"] = b"a regular file named readable at the container root\n"
    archive = bytearray(as_zip(files))
    position = archive.find(b'{"actor"')
    if position < 0:
        raise SystemExit("record member data not found in the stored archive")
    archive[position + 20] ^= 0x01
    return bytes(archive)


declare(
    "container",
    "readable-root-regular-file-zip-member-crc",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ENTRY", "E_CONTAINER_ZIP"),
    build=lambda case_dir: {"container.zip": _fix3_readable_root_file_crc()},
    args=("--keys", "@keyset"),
    records=[],
    notices_absent=("N_READABLE_PRESENT",),
    notes="S2-FIX3 F75 (decision 2026-11-16 #1; §11.1, §11.9, §14.5): "
    "container/readable-root-regular-file-zip with one byte of a record member's stored "
    "data flipped. The zip phases 1-4 and the entry checks pass; the root regular file "
    "named readable is outside the layout (E_CONTAINER_ENTRY) and the record member then "
    "fails its CRC-32 as it is read (E_CONTAINER_ZIP). Both are independent violations of "
    "container step (1), and the failing stage reports every violation it finds: both "
    "codes. No readable/ entry exists, so no N_READABLE_PRESENT.",
)


# -- F79 (§9.4, §14.5): only valid revocations affect the manifest signature, judged
#    at step (5), before the records listing.


def _fix3_mutual_manifest_after_files() -> dict[str, bytes]:
    files = _mutual_revocation_files(human1_earlier=True)
    records = [parse(data) for path, data in sorted(files.items()) if path.startswith("container/records/")]
    manifest = parse(files["container/manifest.json"])
    order = {entry["digest"]: index for index, entry in enumerate(manifest["records"])}
    records.sort(key=lambda record: order[recordlib.record_digest(record)])
    return container(records, created_at=recordlib.T9)


_FIX3_MUTUAL_RECORDS = (
    {"id": "mutual-revocation-by-human-1", "verdict": "valid", "errors": []},
    {
        "id": _mutual_revocation_records(human1_earlier=True)["by_human_2"]["id"],
        "verdict": "invalid",
        "errors": ["E_KEY_REVOKED"],
    },
    {"id": "mutual-revocation-note-human-1", "verdict": "valid", "errors": []},
    {"id": "mutual-revocation-note-human-2", "verdict": "invalid", "errors": ["E_KEY_REVOKED"]},
)

declare(
    "key-lifecycle",
    "mutual-revocation-order-a-manifest-after-both",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_REVOKED",),
    build=lambda case_dir: _fix3_mutual_manifest_after_files(),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=_FIX3_MUTUAL_RECORDS,
    notes="S2-FIX3 F79 (decision 2026-11-16 #1; §9.4, §9.5, §11.3): "
    "key-lifecycle/mutual-revocation-order-a with the manifest's created_at moved to T9, "
    "after both revocations (effective T2). §9.4 collects only valid revocations: by the "
    "§9.5 order the revocation of human-1 (signed by human-2, whose own revocation comes "
    "first) is invalid E_KEY_REVOKED and has no effect, so the manifest signature by "
    "human-1 passes §9.4 (container.errors []) and the records are reported as in the "
    "committed case. Counting every revocation record, valid or not, would stop the "
    "container with E_KEY_REVOKED at the manifest signature.",
)


def _fix3_broken_compromise_revocation() -> dict[str, Any]:
    # The signature value human-2 made over another record (the retired form): a
    # well-encoded signature whose §3.4 equation fails for this record.
    revocation = _fix2b_revocation("key-compromise")
    foreign = _fix2b_revocation("retired")["sigs"][0]["value"]
    return {**revocation, "sigs": [{**revocation["sigs"][0], "value": foreign}]}


def _fix3_broken_revocation_files(*, unknown_first: bool) -> dict[str, bytes]:
    files = recordlib.build_container(
        [_fix3_broken_compromise_revocation()], created_at=_FIX2B_CREATED_AT
    )
    if unknown_first:
        _fix2b_with_unknown_first(files)
    return _wrap_internal(files)


def _fix3_broken_revocation_expected() -> dict[str, Any]:
    return {
        "id": "key-revoked-human-1-key-compromise",
        "verdict": "invalid",
        "errors": ["E_SIG_INVALID"],
        "sigs": [{"key": kid("human-2"), "state": "invalid"}],
    }


declare(
    "container",
    "manifest-sig-invalid-compromise-revocation-not-counted",
    "container",
    "container",
    "invalid",
    errors=("E_SIG_INVALID",),
    build=lambda case_dir: _fix3_broken_revocation_files(unknown_first=False),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=(_fix3_broken_revocation_expected(),),
    notes="S2-FIX3 F79 (§9.4, §9.5): container/manifest-sig-compromised-key-only-entry with "
    "the key-compromise revocation's only signature replaced by human-2's signature over "
    "another record, so its §3.4 equation fails: the revocation is invalid E_SIG_INVALID "
    "and takes no effect. "
    "The manifest signature by human-1 passes §9.4 (container.errors []), and the "
    "pipeline reaches the records.",
)

declare(
    "container",
    "manifest-sig-invalid-compromise-revocation-keeps-unknown-key",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_UNKNOWN", "E_SIG_INVALID"),
    build=lambda case_dir: _fix3_broken_revocation_files(unknown_first=True),
    args=("--keys", "@keyset"),
    expected_container={"errors": ["E_KEY_UNKNOWN"]},
    records=(_fix3_broken_revocation_expected(),),
    notes="S2-FIX3 F79 (§9.4, §11.3): the same broken revocation with the two manifest "
    "signature entries of container/manifest-sig-compromised-key-beats-unknown-key (an "
    "undeclared key first, then human-1). The revocation is invalid and has no effect, so "
    "the human-1 entry's §9.4 outcome is valid and the undeclared key's E_KEY_UNKNOWN "
    "stays the manifest signature code (unverifiable, the records pipeline runs).",
)


def _fix3_unlisted_record_file() -> dict[str, bytes]:
    files = recordlib.build_container(
        [_fix2b_revocation("key-compromise")], created_at=_FIX2B_CREATED_AT
    )
    files["records/extra.json"] = b"{}\n"
    return _wrap_internal(files)


declare(
    "container",
    "manifest-sig-compromised-key-before-records-listing",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_COMPROMISED",),
    build=lambda case_dir: _fix3_unlisted_record_file(),
    args=("--keys", "@keyset"),
    records=[],
    notes="S2-FIX3 F79 (§9.4, §14.5): container/manifest-sig-compromised-key-only-entry "
    "plus an unlisted records/extra.json ({}). The manifest signature's §9.4 judgement is "
    "part of step (5) and precedes the records listing of step (7): the valid "
    "key-compromise revocation (computed internally from the records present) makes it "
    "E_KEY_COMPROMISED, and the pipeline stops there, so E_MANIFEST_RECORD_EXTRA is not "
    "reported.",
)


# -- F78 (§14.9, the S2 reading of F37): L_LABELS_ARE_CLAIMS and L_ERASED_* are
#    facts about the records as parsed.


def _fix3_labels_failing_envelope() -> dict[str, Any]:
    return {**note("labels-fix3-container"), "labels": {"sensitivity": "nope"}}


declare(
    "container",
    "labels-on-record-failing-envelope",
    "container",
    "container",
    "invalid",
    errors=("E_ENV_SENSITIVITY",),
    build=lambda case_dir: container([_fix3_labels_failing_envelope()]),
    args=("--keys", "@keyset"),
    limitations=("L_LABELS_ARE_CLAIMS", "L_OFFLINE_CONTEXT"),
    records=({"id": "labels-fix3-container", "verdict": "invalid", "errors": ["E_ENV_SENSITIVITY"]},),
    notes="S2-FIX3 F78 (decision 2026-11-16 #1; §14.9, the S2 reading of F37): the "
    "container's only record carries a labels member whose sensitivity is outside the "
    "vocabulary (E_ENV_SENSITIVITY, check (2)). L_LABELS_ARE_CLAIMS is a fact about the "
    "verified records as parsed: one carries a labels member, so it is reported although "
    "the record's envelope fails (the same reading as labels/labels-on-record-failing-envelope "
    "for a record target).",
)


# -- F80, F82 and the sigs-absent erasure record (§10.3).


def _fix3_org_erasure() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    original = erased_original("erasure-revision-original")
    attestation = erasure_record(
        original, record_id="erasure-revision-attestation", signer="org-1",
        actor_type="organization",
    )
    return original, attestation, erased_placeholder(original, attestation)


def _fix3_malformed_placeholder() -> dict[str, Any]:
    _original, _attestation, placeholder = _fix3_org_erasure()
    return {**placeholder, "sigs": []}


declare(
    "erasure",
    "placeholder-malformed-only",
    "container",
    "container",
    "invalid",
    errors=("E_ERASE_DIGEST_MISMATCH", "E_KIND_BODY_SCHEMA"),
    build=lambda case_dir: container([_fix3_malformed_placeholder(), _fix3_org_erasure()[1]]),
    args=ERASURE_REVISION_ARGS,
    expected_container={"errors": ["E_ERASE_DIGEST_MISMATCH"]},
    records=(
        {"id": "erasure-revision-original", "verdict": "invalid", "errors": ["E_KIND_BODY_SCHEMA"]},
        {"id": "erasure-revision-attestation", "verdict": "valid", "errors": []},
    ),
    notes="S2-FIX3 F80 (decision 2026-11-16 #1; §10.3, §4.5, S2/F48; invalid first): "
    "erasure/actor-organization-valid whose placeholder carries an extra sigs member, so "
    "it fails §4.5 (E_KIND_BODY_SCHEMA) and is not a placeholder for the cross-checks. "
    "The valid erasure record's erased reference therefore resolves to no placeholder in "
    "the container: rule 1, a missing placeholder, E_ERASE_DIGEST_MISMATCH.",
)

declare(
    "erasure",
    "erasure-without-placeholder",
    "container",
    "container",
    "invalid",
    errors=("E_ERASE_DIGEST_MISMATCH",),
    build=lambda case_dir: container([_fix3_org_erasure()[1]]),
    args=ERASURE_REVISION_ARGS,
    expected_container={"errors": ["E_ERASE_DIGEST_MISMATCH"]},
    records=({"id": "erasure-revision-attestation", "verdict": "valid", "errors": []},),
    notes="S2-FIX3 (§10.3 rule 1; the F80 ruling applied to its other half): the valid "
    "organization erasure record of erasure/actor-organization-valid without any "
    "placeholder. Rule 1 is evaluated for every valid erasure record: its erased "
    "reference resolves to no placeholder in the container, E_ERASE_DIGEST_MISMATCH, the "
    "same outcome as placeholder-malformed-only (a malformed placeholder is no placeholder).",
)


def _fix3_other_id_placeholder_files() -> dict[str, bytes]:
    files = _fix2_erasure_basis_files(signer="program-1", grant_kwargs=dict(valid_until=recordlib.T3))
    records = [parse(data) for path, data in sorted(files.items()) if path.startswith("container/records/")]
    manifest = parse(files["container/manifest.json"])
    order = {entry["digest"]: index for index, entry in enumerate(manifest["records"])}
    records.sort(key=lambda record: order[recordlib.record_digest(record)])
    edited = [
        {**record, "id": record["id"] + "-other"} if record.get("kind") == "weave.erased" else record
        for record in records
    ]
    return container(edited)


declare(
    "erasure",
    "placeholder-other-id-attests-unverifiable-erasure",
    "container",
    "container",
    "invalid",
    errors=("E_ERASE_DIGEST_MISMATCH", "E_GRANT_EXPIRED"),
    build=lambda case_dir: _fix3_other_id_placeholder_files(),
    args=ERASURE_REVISION_ARGS,
    expected_container={"errors": ["E_ERASE_DIGEST_MISMATCH"]},
    records=(
        {"id": "erasure-revision-attestation", "verdict": "unverifiable", "errors": ["E_GRANT_EXPIRED"]},
        {"id": "erasure-basis-grant", "verdict": "valid", "errors": []},
    ),
    notes="S2-FIX3 F82 (decision 2026-11-16 #1; §10.3 rule 1): erasure/actor-program-basis-expired "
    "(the program erasure is unverifiable E_GRANT_EXPIRED) whose placeholder's own id is "
    "changed to erasure-revision-original-other while its attestation still names the "
    "erasure record. The placeholder and its erasure record are both present, so the rules "
    "apply whatever the erasure's own verdict: the erased reference does not resolve to a "
    "placeholder with the same origin and id, E_ERASE_DIGEST_MISMATCH.",
)


def _fix3_attested_erasure_files(edit: str) -> dict[str, bytes]:
    original, attestation, _placeholder = _fix3_org_erasure()
    if edit == "sigs-absent":
        attestation = {key: value for key, value in attestation.items() if key != "sigs"}
    else:
        unsigned = {key: value for key, value in attestation.items() if key != "sigs"}
        unsigned = {**unsigned, "body": {**unsigned["body"], "reason": "not-a-reason"}}
        attestation = recordlib.signed(unsigned, "org-1")
    return container([erased_placeholder(original, attestation), attestation])


for _name, _edit, _code, _why, _sigs in (
    ("attested-erasure-sigs-absent", "sigs-absent", "E_SIG_REQUIRED",
     "has no sigs member (E_SIG_REQUIRED, check (3))", []),
    ("attested-erasure-body-schema", "body-schema", "E_KIND_BODY_SCHEMA",
     "has a body.reason outside the closed vocabulary (E_KIND_BODY_SCHEMA, check (6))",
     [{"key": kid("org-1"), "state": "valid"}]),
):
    declare(
        "erasure",
        _name,
        "container",
        "container",
        "invalid",
        errors=("E_ERASE_ATTESTATION", _code),
        build=lambda case_dir, _edit=_edit: _fix3_attested_erasure_files(_edit),
        args=ERASURE_REVISION_ARGS,
        expected_container={"errors": ["E_ERASE_ATTESTATION"]},
        records=(
            {"id": "erasure-revision-original", "verdict": "erased", "errors": []},
            {"id": "erasure-revision-attestation", "verdict": "invalid", "errors": [_code],
             "sigs": _sigs},
        ),
        notes="S2-FIX3 (decision 2026-11-16 #1, the sigs-absent erasure record; §10.3, "
        "§14.1): the placeholder's attestation names (by origin, id and digest) a "
        "weave.erasure record that " + _why + ". A record that fails the §14.1 structural "
        "group is not an erasure record for the cross-checks, as a placeholder that fails "
        "§4.5 is not a placeholder (S2/F48): the attestation does not resolve to the "
        "erasure record, E_ERASE_ATTESTATION.",
    )

declare(
    "erasure",
    "placeholder-malformed-record-target",
    "record",
    "record.json",
    "invalid",
    errors=("E_KIND_BODY_SCHEMA",),
    build=lambda case_dir: {"record.json": canonical(_fix3_malformed_placeholder())},
    args=ERASURE_REVISION_ARGS,
    limitations=("L_ERASED_PLACEHOLDER", "L_ERASED_STANDALONE", "L_OFFLINE_CONTEXT"),
    notes="S2-FIX3 F78 (§14.9, the S2 reading of F37): a record target that is a "
    "weave.erased record with an extra sigs member (E_KIND_BODY_SCHEMA, §4.5). "
    "L_ERASED_PLACEHOLDER and L_ERASED_STANDALONE are facts about the record as parsed "
    "(its kind is weave.erased), malformed or not, as for the records of a container.",
)


# ---------------------------------------------------------------------------
# S2-FIX4 (decision 2026-11-16 #4): the two differences the Rust follow-up's
# differential fuzzing left against S2-FIX3 (h1-findings F83, F84). Every expected
# conclusion below is hand-written from the specification text.
# ---------------------------------------------------------------------------

# -- F83 (§5.3, §11.3): a declaration whose other signature does not pass, and a
#    rotation that is not semantically valid, supply no material for the manifest
#    signature either: its entry is judged as an undeclared key's (E_KEY_UNKNOWN).


def _fix4_flip_hex(value: str) -> str:
    """Change the last hex digit before the final eight of a key id (an undeclared id)."""
    index = len(value) - 9
    digit = value[index]
    replacement = "0" if digit != "0" else "1"
    return value[:index] + replacement + value[index + 1:]


def _fix4_owner_altered_files() -> dict[str, bytes]:
    """previous-device-key-target-context with the target's device declaration altered.

    The declaration's ``owner`` names another (undeclared) key after both signatures
    were made, and the file keeps its listed name, so both of its signatures fail
    their equations and the listing reports the digest mismatch (the F83 mutant
    151115/2127511279114156445, made deterministic).
    """
    declaration = _w1_device_declaration(_W1_DEVICE, _W1_DEVICE_ID)
    previous = _w1_build([declaration], ("derived", _W1_DEVICE), created_at=recordlib.T1)
    target = _w1_build(
        [declaration], ("derived", _W1_DEVICE), created_at=recordlib.T5,
        previous_internal=previous,
    )
    path = "records/" + digest_of(declaration).split(":", 1)[1] + ".json"
    altered = parse(canonical(declaration))
    altered["body"]["owner"] = _fix4_flip_hex(altered["body"]["owner"])
    target[path] = canonical(altered)
    return _w1_pair_files(previous, target)


declare(
    "container",
    "manifest-signer-declaration-owner-altered",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_UNKNOWN", "E_MANIFEST_RECORD_DIGEST"),
    build=lambda case_dir: _fix4_owner_altered_files(),
    args=FIX4_PREVIOUS_ARGS,
    notices=("N_PREVIOUS_SIG_UNVERIFIED",),
    limitations=FIX4_UNLINKED,
    records=(),
    notes="S2-FIX4 F83 (decision 2026-11-16 #4; §5.3, §11.3): "
    "container/previous-device-key-target-context with the target's device "
    "declaration altered after signing (its owner names another key, the file keeps "
    "its listed name). Both of its signatures fail their equations, so under §5.3 it "
    "supplies no material of any kind, the manifest signature's included: the "
    "manifest entry by the device key is judged as an undeclared key's, E_KEY_UNKNOWN "
    "(unverifiable, the pipeline goes on), and no check used context material (no "
    "L_KEY_TRUST_TOFU). The records listing then stops the container with "
    "E_MANIFEST_RECORD_DIGEST (records: []), before the previous-manifest stage.",
)


def _fix4_key_type_absent_files() -> dict[str, bytes]:
    """manifest-context-trusted-tofu with ``body.key_type`` removed after signing.

    The declaration keeps its stale signatures and is listed under its new digest;
    the attestation names the new manifest digest but keeps the device key's
    signature over the original one (the F83 mutant 777001/2419576593931708853).
    """
    original = _manifest_context_trusted_tofu_files()
    original_sigfile = parse(original["container/signatures/manifest.sig.json"])
    declaration = None
    for path, data in original.items():
        if path.startswith("container/records/"):
            declaration = parse(data)
    assert declaration is not None
    altered = parse(canonical(declaration))
    del altered["body"]["key_type"]
    files = recordlib.build_container([altered], manifest_signers=("human-1",))
    sigfile = dict(original_sigfile)
    sigfile["digest"] = recordlib.manifest_digest(files["manifest.json"])
    files["signatures/manifest.sig.json"] = canonical(sigfile)
    return _wrap_internal(files)


declare(
    "container",
    "manifest-signer-declaration-key-type-absent",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_UNKNOWN", "E_SIG_INVALID"),
    build=lambda case_dir: _fix4_key_type_absent_files(),
    args=("--keys", "@keyset"),
    limitations=("L_OFFLINE_CONTEXT",),
    notices_absent=("N_KEY_TOFU",),
    records=(
        {"id": "key-declared-j1-manifest-device", "verdict": "invalid", "errors": ["E_SIG_INVALID"]},
    ),
    notes="S2-FIX4 F83 (decision 2026-11-16 #4; §5.3, §11.3): "
    "container/manifest-context-trusted-tofu with body.key_type removed from the "
    "device declaration after signing; the attestation names the new manifest digest "
    "but keeps the old signature. The declaration's owner cosignature fails its "
    "equation, so it supplies no material: the manifest entry is judged as an "
    "undeclared key's, E_KEY_UNKNOWN, not E_MANIFEST_SIG_INVALID (the equation is "
    "not evaluated), and the pipeline goes on to the records: the declaration is "
    "invalid E_SIG_INVALID (step (4) before the body schema). No check used context "
    "material.",
)


def _fix4_rotation_old_signature_fails_files() -> dict[str, bytes]:
    """rotated-material-tofu with key-old's signature broken and key-new signing the manifest."""
    rotation = key_rotation()
    old_id = kid("key-old")
    broken = []
    for entry in rotation["sigs"]:
        if entry["key"] == old_id:
            raw = bytearray(keyutil.b64url_decode(entry["value"]))
            raw[0] ^= 0x01
            entry = {**entry, "value": keyutil.b64url_encode(bytes(raw))}
        broken.append(entry)
    rotation = {**rotation, "sigs": broken}
    note = record_signed_by(
        "key-new", "note-by-rotated-key", recorded_at=recordlib.T4, stage="accepted"
    )
    files = _wrap_internal(
        recordlib.build_container([rotation, note], manifest_signers=("key-new",))
    )
    files.update(_keyset_without("key-declared-key-new.json"))
    return files


declare(
    "container",
    "manifest-signer-rotation-old-signature-fails",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_UNKNOWN", "E_SIG_INVALID"),
    build=lambda case_dir: _fix4_rotation_old_signature_fails_files(),
    args=("--keys", "keyset"),
    notices=("N_KEY_UNDECLARED",),
    limitations=("L_OFFLINE_CONTEXT",),
    records=(
        {"id": "key-rotated-1", "verdict": "invalid", "errors": ["E_SIG_INVALID"]},
        {"id": "note-by-rotated-key", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
    ),
    notes="S2-FIX4 F83 (decision 2026-11-16 #4; §5.3, §11.3): "
    "key-lifecycle/rotated-material-tofu with key-old's signature on the rotation "
    "broken and the manifest signed by key-new, which the case's keyset does not "
    "declare. The rotation is invalid E_SIG_INVALID, so it supplies no material "
    "(§5.3: only a semantically valid rotation does): the manifest entry by key-new "
    "is judged as an undeclared key's, E_KEY_UNKNOWN, and the note by key-new is "
    "unverifiable E_KEY_UNKNOWN. No check used context material (no "
    "L_KEY_TRUST_TOFU).",
)


def _fix4_previous_owner_body_absent_files() -> dict[str, bytes]:
    """previous-key-not-trusted-in-target with the owner declaration's ``body`` removed."""
    owner = _self_attested_human_declaration(
        record_id="key-declared-w1-untrusted-owner", key_name=_W1_UNTRUSTED_OWNER
    )
    owner = {name: value for name, value in owner.items() if name != "body"}
    device = _w1_device_with_derived_owner(
        _W1_UNTRUSTED_DEVICE, _W1_UNTRUSTED_OWNER, "key-declared-w1-untrusted-device"
    )
    previous = _w1_build([device], ("derived", _W1_UNTRUSTED_DEVICE), created_at=recordlib.T1)
    target = _w1_build(
        [owner, device], ("keyset", "human-1"), created_at=recordlib.T5,
        previous_internal=previous,
    )
    return _w1_pair_files(previous, target)


declare(
    "container",
    "previous-signer-owner-declaration-body-absent",
    "container",
    "container",
    "invalid",
    errors=("E_ENV_MISSING_FIELD", "E_KEY_UNKNOWN", "E_MANIFEST_CHAIN"),
    build=lambda case_dir: _fix4_previous_owner_body_absent_files(),
    args=FIX4_PREVIOUS_ARGS,
    notices=("N_KEY_UNDECLARED", "N_PREVIOUS_SIG_UNVERIFIED"),
    limitations=FIX4_UNLINKED,
    records=(
        {"id": "key-declared-w1-untrusted-device", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "key-declared-w1-untrusted-owner", "verdict": "invalid", "errors": ["E_ENV_MISSING_FIELD"]},
    ),
    notes="S2-FIX4 F83/F84 (decision 2026-11-16 #4; §5.3, §11.5, §14.9): "
    "container/previous-key-not-trusted-in-target with the owner declaration's body "
    "removed (the F84 mutant 151115/941868555482201572; E_ENV_MISSING_FIELD). The owner "
    "key then has no material, so the owner cosignature on the device declaration is "
    "unverified (E_KEY_UNKNOWN) and that declaration supplies no material (§5.3): the "
    "supplied previous's signature by the device key is not by a required key of the "
    "target context (E_MANIFEST_CHAIN), and since no context material verified any "
    "equation the report carries no L_KEY_TRUST_TOFU.",
)

def _fix4_self_attested_manifest_signer_files() -> dict[str, bytes]:
    """A manifest signed by a human key whose only declaration carries only its own signature."""
    declaration = _self_attested_human_declaration(
        record_id="key-declared-fix4-self-attested", key_name="fix4-self-attested"
    )
    files = recordlib.build_container([declaration], manifest_signers=("human-1",))
    return _wrap_internal(_w1_sign_manifest_with_derived(files, "fix4-self-attested"))


declare(
    "container",
    "manifest-signer-declared-untrusted",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNTRUSTED",),
    build=lambda case_dir: _fix4_self_attested_manifest_signer_files(),
    args=("--keys", "@keyset"),
    notices=("N_SELF_ATTESTED_ROOT_KEY",),
    limitations=("L_KEY_TRUST_TOFU", "L_OFFLINE_CONTEXT"),
    records=(
        {"id": "key-declared-fix4-self-attested", "verdict": "unverifiable", "errors": ["E_KEY_UNTRUSTED"]},
    ),
    notes="S2-FIX4 F83 guard (§11.3 T17/A-L8, §5.3): the manifest is signed by a human "
    "key whose only declaration carries only its own signature. The declaration has no "
    "other signature, so it supplies its material although it is untrusted "
    "(E_KEY_UNTRUSTED, N_SELF_ATTESTED_ROOT_KEY): the manifest entry's key resolves, "
    "the equation verifies with context material (L_KEY_TRUST_TOFU) and the container "
    "reports no E_KEY_UNKNOWN. Only a declaration whose other signature does not pass "
    "supplies no material (container/manifest-signer-declaration-*).",
)


# -- F84 (§14.9, §14.6): on a key-lifecycle record only the actor.key signature takes
#    part in the TOFU predicate; it counts when its material came from a context
#    record other than the record itself, even when its equation then fails.

_FIX4_HX = "fix4-context-human"


def _fix4_context_human() -> dict[str, Any]:
    """A human key declared in the container, cosigned by the keyset root human-1."""
    return _s2_declaration(
        _FIX4_HX, record_id="key-declared-fix4-context-human", key_type="human", owner=None,
        recorded_at=recordlib.T0, cosigners=("human-1",),
    )


def _fix4_body_key_absent(resign: bool) -> dict[str, Any]:
    """A second declaration of the context human key whose ``body.key`` is absent.

    ``actor.key`` still names the key, so its signature is verified against the
    first declaration's (context) material. Without *resign* both signatures are
    the ones made before ``body.key`` was removed and fail their equations.
    """
    declaration = _s2_declaration(
        _FIX4_HX, record_id="key-declared-fix4-body-key-absent", key_type="human", owner=None,
        recorded_at=recordlib.T1, cosigners=("human-1",),
    )
    altered = {name: value for name, value in declaration.items() if name != "sigs"}
    altered["body"] = {name: value for name, value in declaration["body"].items() if name != "key"}
    if resign:
        private, _public, key_id = derived_key(_FIX4_HX)
        signatures = [_derived_signature(private, key_id, altered), recordlib.sig_entry(altered, "human-1")]
    else:
        signatures = list(declaration["sigs"])
    altered["sigs"] = sorted(signatures, key=lambda entry: entry["key"])
    return altered


def _fix4_body_key_absent_expected(resign: bool) -> tuple[dict[str, Any], ...]:
    hx_id = derived_key(_FIX4_HX)[2]
    state = "valid" if resign else "invalid"
    record = _fix4_body_key_absent(resign)
    return (
        {"id": "key-declared-fix4-context-human", "verdict": "valid", "errors": [], "notices": []},
        {
            "id": "key-declared-fix4-body-key-absent",
            "verdict": "invalid",
            "errors": ["E_KIND_BODY_SCHEMA"] if resign else ["E_SIG_INVALID"],
            "notices": ["N_KEY_TOFU"],
            "sigs": _s2_sigs(record, {kid("human-1"): state, hx_id: state}),
        },
    )


for _resign, _name, _code, _why in (
    (False, "declaration-body-key-absent-actor-tofu-equation-fails", "E_SIG_INVALID",
     "Both signatures were made before body.key was removed, so both equations fail "
     "(E_SIG_INVALID): the actor.key check still used context material, and §14.9 "
     "counts a record signature check \"even when its equation then fails\" (S2/F42)."),
    (True, "declaration-body-key-absent-actor-tofu", "E_KIND_BODY_SCHEMA",
     "The record is re-signed after body.key was removed, so both equations hold and "
     "the record fails its body schema (E_KIND_BODY_SCHEMA, after the signatures)."),
):
    declare(
        "key-lifecycle",
        _name,
        "container",
        "container",
        "invalid",
        errors=(_code,),
        build=lambda case_dir, _resign=_resign: container(
            [_fix4_context_human(), _fix4_body_key_absent(_resign)]
        ),
        args=_S2_ARGS,
        notices=("N_KEY_TOFU",),
        limitations=("L_KEY_TRUST_TOFU", "L_OFFLINE_CONTEXT"),
        records=_fix4_body_key_absent_expected(_resign),
        notes="S2-FIX4 F84 (decision 2026-11-16 #4; §14.9, §14.6): a human key declared "
        "in the container (cosigned by human-1) and a second declaration of it whose "
        "body.key is absent (the F84 mutant 151115/4256477586932129590 in this shape). "
        "Its actor.key signature cannot use material the record states for its own key, "
        "so it is verified against the first declaration's, which is context material: "
        "the check is context-trusted, N_KEY_TOFU on that record and L_KEY_TRUST_TOFU. "
        + _why + " The first declaration's own self-signature uses its own material and "
        "is not context-trusted.",
    )


def _fix4_revocation_cosigned_by_context_key() -> list[dict[str, Any]]:
    revocation = _s2_revocation(
        kid("key-old"), reason="retired", effective_at=recordlib.T2,
        record_id="key-revoked-fix4-cosigned",
    )
    unsigned = {name: value for name, value in revocation.items() if name != "sigs"}
    private, _public, key_id = derived_key(_FIX4_HX)
    signatures = [recordlib.sig_entry(unsigned, "human-1"), _derived_signature(private, key_id, unsigned)]
    return [_fix4_context_human(), {**unsigned, "sigs": sorted(signatures, key=lambda e: e["key"])}]


declare(
    "key-lifecycle",
    "revocation-context-cosignature-not-tofu",
    "container",
    "container",
    "valid",
    build=lambda case_dir: container(_fix4_revocation_cosigned_by_context_key()),
    args=_S2_ARGS,
    notices_absent=("N_KEY_TOFU",),
    limitations=("L_OFFLINE_CONTEXT",),
    records=(
        {"id": "key-declared-fix4-context-human", "verdict": "valid", "errors": []},
        {"id": "key-revoked-fix4-cosigned", "verdict": "valid", "errors": []},
    ),
    notes="S2-FIX4 F84 (decision 2026-11-16 #4; §14.9, §14.6): a retirement of key-old "
    "by human-1 (keyset) cosigned by a human key declared only in the container. The "
    "cosignature verifies with context material, but on a key-lifecycle record only "
    "the actor.key signature takes part in the TOFU predicate: no N_KEY_TOFU, no "
    "L_KEY_TRUST_TOFU.",
)


def _fix4_device_cosigned_by_context_owner() -> list[dict[str, Any]]:
    owner_private, _owner_public, owner_id = derived_key(_FIX4_HX)
    device = _s2_declaration(
        "fix4-device", record_id="key-declared-fix4-device", key_type="device", owner=None,
        recorded_at=recordlib.T1, cosigners=(),
    )
    unsigned = {name: value for name, value in device.items() if name != "sigs"}
    unsigned["body"] = {**device["body"], "owner": owner_id}
    private, _public, key_id = derived_key("fix4-device")
    signatures = [_derived_signature(private, key_id, unsigned), _derived_signature(owner_private, owner_id, unsigned)]
    return [_fix4_context_human(), {**unsigned, "sigs": sorted(signatures, key=lambda e: e["key"])}]


declare(
    "key-lifecycle",
    "device-declaration-context-owner-cosignature-not-tofu",
    "container",
    "container",
    "valid",
    build=lambda case_dir: container(_fix4_device_cosigned_by_context_owner()),
    args=_S2_ARGS,
    notices_absent=("N_KEY_TOFU",),
    limitations=("L_OFFLINE_CONTEXT",),
    records=(
        {"id": "key-declared-fix4-context-human", "verdict": "valid", "errors": []},
        {"id": "key-declared-fix4-device", "verdict": "valid", "errors": []},
    ),
    notes="S2-FIX4 F84 (decision 2026-11-16 #4; §14.9, §14.6): a device declaration "
    "whose owner is a human key declared only in the container (cosigned by human-1), "
    "cosigned by that owner. The owner cosignature verifies with another context "
    "declaration's material, but a cosignature never takes part in the TOFU predicate "
    "on a key-lifecycle record, and the device key's own signature uses the material "
    "the record states for it: no N_KEY_TOFU, no L_KEY_TRUST_TOFU.",
)


# ---------------------------------------------------------------------------
# S2-FIX5 (decision 2026-11-16 #9): the two specification ambiguities the S2-FIX4
# differential fuzzing left. Every expected conclusion below is hand-written from
# the specification text.
# ---------------------------------------------------------------------------

# -- Material (§5.3): a declaration supplies verification material only when it
#    passes the §14.1 structural group and its other signatures pass; trust is not
#    required.

_FIX5_KEY = "fix5-unstructured-human"


def _fix5_unstructured_declaration(defect: str) -> dict[str, Any]:
    """A human declaration (cosigned by human-1) failing the structural group by *defect*.

    ``key_type``: the body has no ``key_type``, re-signed so both equations hold.
    ``sigs``: the record has no ``sigs`` member.
    """
    declaration = _s2_declaration(
        _FIX5_KEY, record_id="key-declared-fix5-" + defect + "-absent", key_type="human",
        owner=None, recorded_at=recordlib.T0, cosigners=("human-1",),
    )
    unsigned = {name: value for name, value in declaration.items() if name != "sigs"}
    if defect == "sigs":
        return unsigned
    unsigned["body"] = {name: value for name, value in declaration["body"].items() if name != "key_type"}
    private, _public, key_id = derived_key(_FIX5_KEY)
    signatures = [_derived_signature(private, key_id, unsigned), recordlib.sig_entry(unsigned, "human-1")]
    return {**unsigned, "sigs": sorted(signatures, key=lambda entry: entry["key"])}


for _defect, _code, _decl_sigs in (
    ("key-type", "E_KIND_BODY_SCHEMA", "valid"),
    ("sigs", "E_SIG_REQUIRED", None),
):
    def _fix5_note_files(_defect: str = _defect) -> dict[str, bytes]:
        declaration = _fix5_unstructured_declaration(_defect)
        note = _s2_derived_note(_FIX5_KEY, "fix5-note-by-unstructured-key", recordlib.T2, key_type="human")
        return container([declaration, note])

    def _fix5_note_expected(_defect: str = _defect, _code: str = _code, _decl_sigs: Any = _decl_sigs):
        declaration = _fix5_unstructured_declaration(_defect)
        key_id = derived_key(_FIX5_KEY)[2]
        entry: dict[str, Any] = {
            "id": declaration["id"], "verdict": "invalid", "errors": [_code],
        }
        if _decl_sigs is None:
            entry["sigs"] = []
        else:
            entry["sigs"] = _s2_sigs(declaration, {kid("human-1"): "valid", key_id: "valid"})
        return (
            entry,
            {
                "id": "fix5-note-by-unstructured-key",
                "verdict": "unverifiable",
                "errors": ["E_KEY_UNKNOWN"],
                "notices": ["N_KEY_UNDECLARED"],
                "sigs": [{"key": key_id, "state": "unverified"}],
            },
        )

    declare(
        "key-lifecycle",
        "declaration-" + _defect + "-absent-supplies-no-material",
        "container",
        "container",
        "invalid",
        errors=(_code, "E_KEY_UNKNOWN"),
        build=lambda case_dir, _f=_fix5_note_files: _f(),
        args=_S2_ARGS,
        notices=("N_KEY_UNDECLARED",),
        notices_absent=("N_KEY_TOFU",),
        limitations=("L_OFFLINE_CONTEXT",),
        records=_fix5_note_expected(),
        notes="S2-FIX5 (decision 2026-11-16 #9; §5.3): the only declaration of a human key "
        "(cosigned by the keyset root human-1) fails the §14.1 structural group — "
        + ("its body has no key_type (E_KIND_BODY_SCHEMA; re-signed, so both of its "
           "equations hold against the material it states for its own key)"
           if _defect == "key-type" else "it has no sigs member (E_SIG_REQUIRED)")
        + ". A declaration supplies verification material only when it passes the "
        "structural group and its other signatures pass, so a note signed by that key at T2 "
        "has no material: unverifiable E_KEY_UNKNOWN, N_KEY_UNDECLARED, and no TOFU.",
    )


def _fix5_cosigned_by_unstructured() -> list[dict[str, Any]]:
    """A human declaration cosigned by the key whose only declaration has no key_type."""
    return [
        _fix5_unstructured_declaration("key-type"),
        _fix3_cosigned_human(
            "fix5-cosigned-human", "key-declared-fix5-cosigned-human", recordlib.T1, _FIX5_KEY
        ),
    ]


declare(
    "key-lifecycle",
    "cosigner-declaration-key-type-absent",
    "container",
    "container",
    "invalid",
    errors=("E_KIND_BODY_SCHEMA", "E_KEY_UNKNOWN"),
    build=lambda case_dir: container(_fix5_cosigned_by_unstructured()),
    args=_S2_ARGS,
    notices=("N_KEY_UNDECLARED",),
    limitations=("L_OFFLINE_CONTEXT",),
    records=(
        {"id": "key-declared-fix5-key-type-absent", "verdict": "invalid", "errors": ["E_KIND_BODY_SCHEMA"]},
        {
            "id": "key-declared-fix5-cosigned-human",
            "verdict": "unverifiable",
            "errors": ["E_KEY_UNKNOWN"],
            "sigs": _s2_sigs(
                _fix5_cosigned_by_unstructured()[1],
                {derived_key(_FIX5_KEY)[2]: "unverified", derived_key("fix5-cosigned-human")[2]: "valid"},
            ),
        },
    ),
    notes="S2-FIX5 (decision 2026-11-16 #9; §5.3; the S2-FIX4 diff_fuzz shape "
    "151115/76065081092255476 as a cosignature): the cosigner's only declaration has no "
    "key_type (E_KIND_BODY_SCHEMA; both of its signatures verify), so it fails the §14.1 "
    "structural group and supplies no material: the cosignature on the second human "
    "declaration is unverified and that declaration is unverifiable E_KEY_UNKNOWN (not "
    "E_KEY_UNTRUSTED through a cosignature verified against that material). The "
    "key-lifecycle/owner-declaration-sigs-absent case is the sigs-absent form.",
)


def _fix5_manifest_signer_files() -> dict[str, bytes]:
    files = recordlib.build_container([_fix5_unstructured_declaration("key-type")], manifest_signers=("human-1",))
    return _wrap_internal(_w1_sign_manifest_with_derived(files, _FIX5_KEY))


declare(
    "container",
    "manifest-signer-declaration-not-structural",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_UNKNOWN", "E_KIND_BODY_SCHEMA"),
    build=lambda case_dir: _fix5_manifest_signer_files(),
    args=("--keys", "@keyset"),
    limitations=("L_OFFLINE_CONTEXT",),
    records=(
        {"id": "key-declared-fix5-key-type-absent", "verdict": "invalid", "errors": ["E_KIND_BODY_SCHEMA"]},
    ),
    notes="S2-FIX5 (decision 2026-11-16 #9; §5.3, §11.3): the manifest is signed by a key "
    "whose only declaration has no key_type (E_KIND_BODY_SCHEMA; both of its signatures "
    "verify). It fails the §14.1 structural group, so it supplies no material for the "
    "manifest signature either: the entry is judged as an undeclared key's, E_KEY_UNKNOWN "
    "(unverifiable, the pipeline goes on), and no check used context material.",
)

# -- Grant order (§5.4, §5.5.2 step 6): a grant both revoked and outside its window
#    at the evaluated time is E_GRANT_REVOKED.

declare(
    "grant",
    "revoked-and-expired",
    "container",
    "container",
    "unverifiable",
    errors=("E_GRANT_REVOKED",),
    build=lambda case_dir: (
        lambda grant: container(
            [
                grant,
                grant_revocation(grant, record_id="grant-revoke-fix5", effective_at=recordlib.T2),
                agent_action(grant, record_id="agent-revoked-and-expired", recorded_at=recordlib.T4),
            ]
        )
    )(
        root_grant(record_id="grant-root-fix5-revoked-expired", valid_from=recordlib.T0, valid_until=recordlib.T3)
    ),
    args=GRANT_ARGS,
    records=(
        {"id": "agent-revoked-and-expired", "verdict": "unverifiable", "errors": ["E_GRANT_REVOKED"]},
    ),
    notes="S2-FIX5 (decision 2026-11-16 #9; §5.4, §5.5.2 step 6): the cited grant's window "
    "ends at T3 and its revocation is effective at T2; the agent record is recorded at T4, "
    "when the grant is both revoked and expired. Revocation is listed first and is the "
    "more specific fact: E_GRANT_REVOKED, not E_GRANT_EXPIRED.",
)

declare(
    "erasure",
    "actor-program-basis-revoked-and-expired",
    "container",
    "container",
    "unverifiable",
    errors=("E_GRANT_REVOKED",),
    build=lambda case_dir: _fix2_erasure_basis_files(
        signer="program-1", grant_kwargs=dict(valid_until=recordlib.T3), revoke_at=recordlib.T3
    ),
    args=ERASURE_REVISION_ARGS,
    records=(
        {"id": "erasure-revision-attestation", "verdict": "unverifiable", "errors": ["E_GRANT_REVOKED"]},
        {"id": "erasure-basis-grant", "verdict": "valid", "errors": []},
        {"id": "erasure-basis-grant-revoked", "verdict": "valid", "errors": []},
    ),
    notes="S2-FIX5 (decision 2026-11-16 #9; §5.4, §5.5.2 step 6, weave.erasure signer "
    "rules): erasure/actor-program-basis-revoked with the basis grant's window also ending "
    "at T3 (the S2-FIX4 diff_fuzz shape 777001/3039271972030761147). At the erasure's "
    "recorded_at T4 the basis is both revoked and expired: E_GRANT_REVOKED.",
)


# ---------------------------------------------------------------------------
# S2-FIX6 (decision 2026-11-16 #13): the pre-merge reviews of the S2 round. Every
# expected conclusion below is hand-written from the specification text; the
# shapes are the reviewers' probes (review A: P1, P4, P5, P5c, P8, P9b, w1, w2 and
# their controls; review B: the class-conflict and mutual-cosignature shapes).
# ---------------------------------------------------------------------------


def _fix6_foreign_signature(record: dict[str, Any], signer: str) -> dict[str, Any]:
    """*record* plus a well-formed signature by keyset *signer* over another record."""
    entry = {
        **recordlib.sig_entry(record, signer),
        "value": recordlib.sig_entry(recordlib.note("fix6-foreign"), signer)["value"],
    }
    return {**record, "sigs": sorted(record["sigs"] + [entry], key=lambda e: e["key"])}


# -- Material scope (§5.3 "Material for a signature check", §9.4): the S2-FIX5 rule
#    covers cosignatures on declarations, owners and the manifest; a signature on any
#    other record needs a trusted or semantically valid declaration.

_FIX6_UNTRUSTED = "fix6-untrusted-human"


def _fix6_untrusted_declaration() -> dict[str, Any]:
    """A self-attested human declaration: structural, no other signature, untrusted."""
    return _s2_declaration(
        _FIX6_UNTRUSTED, record_id="key-declared-fix6-untrusted-human", key_type="human",
        owner=None, recorded_at=recordlib.T0, cosigners=(),
    )


def _fix6_forged_by_untrusted(record_id: str) -> dict[str, Any]:
    """A signature entry by the untrusted key whose equation fails on any other record."""
    private, _public, key_id = derived_key(_FIX6_UNTRUSTED)
    return _derived_signature(
        private, key_id, _s2_derived_note(_FIX6_UNTRUSTED, record_id, recordlib.T3, key_type="human")
    )


def _fix6_forged_note_records() -> list[dict[str, Any]]:
    note = _s2_derived_note(_FIX6_UNTRUSTED, "fix6-note-forged", recordlib.T2, key_type="human")
    note = {**note, "sigs": [_fix6_forged_by_untrusted("fix6-other-note")]}
    return [_fix6_untrusted_declaration(), note]


declare(
    "key-lifecycle",
    "note-by-untrusted-declared-key-forged",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNKNOWN", "E_KEY_UNTRUSTED"),
    build=lambda case_dir: container(_fix6_forged_note_records()),
    args=_S2_ARGS,
    notices=("N_KEY_UNDECLARED", "N_SELF_ATTESTED_ROOT_KEY"),
    limitations=("L_OFFLINE_CONTEXT",),
    records=(
        {
            "id": "fix6-note-forged",
            "verdict": "unverifiable",
            "errors": ["E_KEY_UNKNOWN"],
            "notices": ["N_KEY_UNDECLARED"],
            "sigs": [{"key": derived_key(_FIX6_UNTRUSTED)[2], "state": "unverified"}],
        },
        {"id": "key-declared-fix6-untrusted-human", "verdict": "unverifiable", "errors": ["E_KEY_UNTRUSTED"]},
    ),
    notes="S2-FIX6 (decision 2026-11-16 #13; §5.3, §9.4; review A probe P8): the only "
    "declaration of a human key is self-attested (structural, no other signature, "
    "untrusted). A note signed by that key with a signature whose equation fails is not "
    "verified against that declaration's material: a signature on a record other than a "
    "declaration or the manifest needs a trusted or semantically valid declaration, so the "
    "signature is unverified and the note unverifiable E_KEY_UNKNOWN with N_KEY_UNDECLARED, "
    "not invalid E_SIG_INVALID.",
)


def _fix6_forged_cosignature_records() -> list[dict[str, Any]]:
    declaration = _s2_declaration(
        "fix6-cosigned-human", record_id="key-declared-fix6-cosigned-human", key_type="human",
        owner=None, recorded_at=recordlib.T1, cosigners=(),
    )
    declaration = {
        **declaration,
        "sigs": sorted(
            declaration["sigs"] + [_fix6_forged_by_untrusted("fix6-foreign-note")],
            key=lambda e: e["key"],
        ),
    }
    return [_fix6_untrusted_declaration(), declaration]


declare(
    "key-lifecycle",
    "cosignature-by-untrusted-declared-key-forged",
    "container",
    "container",
    "invalid",
    errors=("E_SIG_INVALID", "E_KEY_UNTRUSTED"),
    build=lambda case_dir: container(_fix6_forged_cosignature_records()),
    args=_S2_ARGS,
    notices=("N_SELF_ATTESTED_ROOT_KEY",),
    notices_absent=("N_KEY_UNDECLARED",),
    limitations=("L_OFFLINE_CONTEXT",),
    records=(
        {
            "id": "key-declared-fix6-cosigned-human",
            "verdict": "invalid",
            "errors": ["E_SIG_INVALID"],
            "sigs": _s2_sigs(
                _fix6_forged_cosignature_records()[1],
                {derived_key("fix6-cosigned-human")[2]: "valid", derived_key(_FIX6_UNTRUSTED)[2]: "invalid"},
            ),
        },
        {"id": "key-declared-fix6-untrusted-human", "verdict": "unverifiable", "errors": ["E_KEY_UNTRUSTED"]},
    ),
    notes="S2-FIX6 (decision 2026-11-16 #13; §5.3; review A probe P9b): the same untrusted "
    "self-attested declaration, and a second human declaration carrying a cosignature by "
    "that key whose equation fails. A cosignature on a declaration is one of the places "
    "where a structural declaration supplies material without trust, so the cosignature "
    "is checked and fails: invalid E_SIG_INVALID (not E_KEY_UNKNOWN). Compare "
    "key-lifecycle/note-by-untrusted-declared-key-forged.",
)

_FIX6_CONFLICT = "fix6-class-conflict"


def _fix6_class_conflict_files() -> dict[str, bytes]:
    """D1 (device, T0) with a failing human-2 cosignature; D2 (human, T1) of the same key."""
    device = _fix6_foreign_signature(
        _s2_declaration(
            _FIX6_CONFLICT, record_id="key-declared-fix6-conflict-device", key_type="device",
            owner="human-1", recorded_at=recordlib.T0, cosigners=("human-1",),
        ),
        "human-2",
    )
    human = _s2_declaration(
        _FIX6_CONFLICT, record_id="key-declared-fix6-conflict-human", key_type="human",
        owner=None, recorded_at=recordlib.T1, cosigners=("human-1",),
    )
    files = recordlib.build_container([device, human], manifest_signers=("human-1",))
    return _wrap_internal(_w1_sign_manifest_with_derived(files, _FIX6_CONFLICT))


declare(
    "container",
    "manifest-signer-declaration-class-conflict",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_CLASS_CONFLICT", "E_SIG_INVALID"),
    build=lambda case_dir: _fix6_class_conflict_files(),
    args=("--keys", "@keyset"),
    notices_absent=("N_KEY_UNDECLARED",),
    limitations=("L_KEY_TRUST_TOFU", "L_OFFLINE_CONTEXT"),
    records=(
        {"id": "key-declared-fix6-conflict-device", "verdict": "invalid", "errors": ["E_SIG_INVALID"]},
        {"id": "key-declared-fix6-conflict-human", "verdict": "invalid", "errors": ["E_KEY_CLASS_CONFLICT"]},
    ),
    notes="S2-FIX6 (decision 2026-11-16 #13; §5.3, §11.3; review B high-1): the first "
    "declaration of the key (device, T0) carries a human-2 cosignature whose equation fails, "
    "so it supplies no material but still governs the class (§14.1 structural group). The "
    "second declaration (human, T1, cosigned by human-1) is invalid E_KEY_CLASS_CONFLICT, "
    "yet it passes the structural group and its other signature passes, so it supplies the "
    "material for the manifest signature (trust and semantic validity are not required "
    "there): the manifest entry verifies with context material (L_KEY_TRUST_TOFU) and the "
    "container reports no E_KEY_UNKNOWN.",
)

# -- Rooted material (§5.3): the least fixed point.


def _fix6_cycle_records() -> list[dict[str, Any]]:
    return [
        _fix3_cosigned_human("fix6-cycle-a", "key-declared-fix6-cycle-a", recordlib.T0, "fix6-cycle-b"),
        _fix3_cosigned_human("fix6-cycle-b", "key-declared-fix6-cycle-b", recordlib.T0, "fix6-cycle-a"),
    ]


def _fix6_cycle_files() -> dict[str, bytes]:
    files = recordlib.build_container(_fix6_cycle_records(), manifest_signers=("human-1",))
    return _wrap_internal(_w1_sign_manifest_with_derived(files, "fix6-cycle-a"))


declare(
    "container",
    "manifest-signer-mutual-cosignature-cycle",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNKNOWN",),
    build=lambda case_dir: _fix6_cycle_files(),
    args=("--keys", "@keyset"),
    notices=("N_KEY_UNDECLARED",),
    limitations=("L_OFFLINE_CONTEXT",),
    records=tuple(
        {
            "id": record["id"],
            "verdict": "unverifiable",
            "errors": ["E_KEY_UNKNOWN"],
            "notices": ["N_KEY_UNDECLARED"],
            "sigs": _s2_sigs(record, {derived_key(own)[2]: "valid", derived_key(other)[2]: "unverified"}),
        }
        for record, own, other in zip(
            _fix6_cycle_records(), ("fix6-cycle-a", "fix6-cycle-b"), ("fix6-cycle-b", "fix6-cycle-a")
        )
    ),
    notes="S2-FIX6 (decision 2026-11-16 #13; §5.3 rooted material; review B medium-3): two "
    "human declarations, each self-signed and cosigned only by the other's key; the "
    "manifest is signed by the first key alone. Material is the least fixed point: a "
    "declaration's other signature is verified only against material that does not depend "
    "on the declaration itself, so neither supplies material, both cosignatures are "
    "unverified (E_KEY_UNKNOWN, N_KEY_UNDECLARED) and the manifest entry is an undeclared "
    "key's: E_KEY_UNKNOWN. Assuming both supply material would verify every signature.",
)

# -- Owner lookup first (§9.1 rule 3, §14.5; F85): an owner that cannot be resolved is
#    E_KEY_UNKNOWN before the owner-cosignature rule and before the §4.4 step 5 outcome.

_FIX6_OWNER = "fix6-owner"
_FIX6_DEVICE = "fix6-owned-device"


def _fix6_owner_declaration(shape: str) -> dict[str, Any]:
    """The owner's only declaration: ``clean`` (cosigned by human-1), ``undeclared``
    (also cosigned by an undeclared key) or ``failing`` (also a failing human-2 entry)."""
    declaration = _s2_declaration(
        _FIX6_OWNER, record_id="key-declared-fix6-owner", key_type="human", owner=None,
        recorded_at=recordlib.T0, cosigners=("human-1",),
    )
    if shape == "undeclared":
        private, _public, key_id = derived_key("fix6-undeclared")
        extra = _derived_signature(private, key_id, declaration)
        return {**declaration, "sigs": sorted(declaration["sigs"] + [extra], key=lambda e: e["key"])}
    if shape == "failing":
        return _fix6_foreign_signature(declaration, "human-2")
    return declaration


def _fix6_owned_device(*, unknown_algorithm: bool = False, owner_cosigns: bool = False) -> dict[str, Any]:
    """A device declaration owned by fix6-owner, self-signed (and optionally owner-cosigned)."""
    declaration = _s2_declaration(
        _FIX6_DEVICE, record_id="key-declared-fix6-owned-device", key_type="device", owner=None,
        recorded_at=recordlib.T1, cosigners=(),
    )
    unsigned = {name: value for name, value in declaration.items() if name != "sigs"}
    unsigned["body"] = {**unsigned["body"], "owner": derived_key(_FIX6_OWNER)[2]}
    signers = [_FIX6_DEVICE] + ([_FIX6_OWNER] if owner_cosigns else [])
    signatures = []
    for name in signers:
        private, _public, key_id = derived_key(name)
        signatures.append(_derived_signature(private, key_id, unsigned))
    if unknown_algorithm:
        signatures = [{**entry, "alg": "ed25519-x"} for entry in signatures]
    return {**unsigned, "sigs": sorted(signatures, key=lambda e: e["key"])}


for _resolves in (False, True):
    for _unknown in (False, True):
        _owner_shape = "clean" if _resolves else "undeclared"
        _device_code = (
            ("E_SIG_UNVERIFIABLE" if _unknown else "E_KEY_DECLARED_NOT_COSIGNED")
            if _resolves
            else "E_KEY_UNKNOWN"
        )
        _owner_entry: dict[str, Any] = (
            {"id": "key-declared-fix6-owner", "verdict": "valid", "errors": []}
            if _resolves
            else {
                "id": "key-declared-fix6-owner",
                "verdict": "unverifiable",
                "errors": ["E_KEY_UNKNOWN"],
                "notices": ["N_KEY_UNDECLARED"],
            }
        )
        _errors = tuple(sorted({_device_code} | ({"E_KEY_UNKNOWN"} if not _resolves else set())))
        declare(
            "key-lifecycle",
            "owner-%s-device-%s"
            % ("resolves" if _resolves else "unresolved", "unknown-algorithm-only" if _unknown else "self-signed"),
            "container",
            "container",
            "invalid" if _device_code == "E_KEY_DECLARED_NOT_COSIGNED" else "unverifiable",
            errors=_errors,
            build=lambda case_dir, _s=_owner_shape, _u=_unknown: container(
                [_fix6_owner_declaration(_s), _fix6_owned_device(unknown_algorithm=_u)]
            ),
            args=_S2_ARGS,
            limitations=("L_OFFLINE_CONTEXT",),
            records=(
                {
                    "id": "key-declared-fix6-owned-device",
                    "verdict": "invalid" if _device_code == "E_KEY_DECLARED_NOT_COSIGNED" else "unverifiable",
                    "errors": [_device_code],
                    "sigs": [
                        {"key": derived_key(_FIX6_DEVICE)[2], "state": "ignored" if _unknown else "valid"}
                    ],
                },
                _owner_entry,
            ),
            notes="S2-FIX6 (decision 2026-11-16 #13; §9.1 rule 3, §14.5; F85, review A probes "
            + ("P5c" if _resolves else "P5")
            + ", review B medium-2): a device declaration naming fix6-owner as its owner is "
            + ("signed only with the unknown algorithm ed25519-x (§4.4 step 5)" if _unknown
               else "self-signed with ed25519 and carries no owner cosignature")
            + ". The owner's only declaration is cosigned by human-1"
            + (", so the owner resolves: "
               + ("the step-5 outcome E_SIG_UNVERIFIABLE (the signer key is declared)." if _unknown
                  else "the missing owner cosignature is E_KEY_DECLARED_NOT_COSIGNED (invalid).")
               if _resolves else
               " and by an undeclared key, so it supplies no material and the owner cannot be "
               "resolved: the owner lookup comes first, E_KEY_UNKNOWN, "
               + ("not the step-5 outcome." if _unknown
                  else "not E_KEY_DECLARED_NOT_COSIGNED, although no sigs entry is by the owner key.")),
        )


def _fix6_owner_cosigned_records() -> list[dict[str, Any]]:
    return [_fix6_owner_declaration("failing"), _fix6_owned_device(owner_cosigns=True)]


declare(
    "key-lifecycle",
    "owner-declaration-cosignature-fails-device-owner-cosigned",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_UNKNOWN", "E_SIG_INVALID"),
    build=lambda case_dir: container(_fix6_owner_cosigned_records()),
    args=_S2_ARGS,
    notices=("N_KEY_UNDECLARED",),
    limitations=("L_OFFLINE_CONTEXT",),
    records=(
        {
            "id": "key-declared-fix6-owned-device",
            "verdict": "unverifiable",
            "errors": ["E_KEY_UNKNOWN"],
            "notices": ["N_KEY_UNDECLARED"],
            "sigs": _s2_sigs(
                _fix6_owner_cosigned_records()[1],
                {derived_key(_FIX6_DEVICE)[2]: "valid", derived_key(_FIX6_OWNER)[2]: "unverified"},
            ),
        },
        {"id": "key-declared-fix6-owner", "verdict": "invalid", "errors": ["E_SIG_INVALID"]},
    ),
    notes="S2-FIX6 (decision 2026-11-16 #13; §5.3, §9.1 rule 3; F85, review A probe P4): the "
    "owner's only declaration carries a human-2 entry whose equation fails (invalid "
    "E_SIG_INVALID), so it supplies no material and the owner does not resolve. The device "
    "declaration is self-signed and cosigned by the owner key with a signature that would "
    "verify; that cosignature has no material (unverified, N_KEY_UNDECLARED) and the device "
    "declaration is unverifiable E_KEY_UNKNOWN.",
)

# -- Grant chain order (§5.5.2 step 6): revocation over the whole chain before any
#    window.


def _fix6_grant_chain(*, revoked: bool, grant_record: bool) -> dict[str, bytes]:
    """Root (T0-T9) revoked at T2 or not; a sub-grant to agent-2 valid T1-T3; at T4 an
    agent note citing it, or (``grant_record``) a further sub-grant recorded under it."""
    root = root_grant(
        record_id="grant-root-fix6", kinds=("weave.grant", "example.note"),
        actions=("propose", "accept", "grant"), transferable=True,
        valid_from=recordlib.T0, valid_until=recordlib.T9,
    )
    sub = delegated_grant(
        root, record_id="grant-sub-fix6", grantee="agent-2",
        kinds=("weave.grant", "example.note") if grant_record else ("example.note",),
        actions=("propose", "grant") if grant_record else ("propose",),
        valid_from=recordlib.T1, valid_until=recordlib.T3, recorded_at=recordlib.T1,
        transferable=grant_record,
    )
    if grant_record:
        last = delegated_grant(
            sub, record_id="grant-subsub-fix6", sub_granter="agent-2", grantee="agent-1",
            kinds=("example.note",), actions=("propose",),
            valid_from=recordlib.T1, valid_until=recordlib.T3, recorded_at=recordlib.T4,
        )
    else:
        last = agent_action(
            sub, record_id="agent-note-fix6", key_name="agent-2", stage="proposed",
            recorded_at=recordlib.T4,
        )
    records = [root, sub, last]
    if revoked:
        records.insert(1, grant_revocation(root, record_id="grant-root-fix6-revoke", effective_at=recordlib.T2))
    return container(records)


for _grant_record in (False, True):
    for _revoked in (True, False):
        _last_id = "grant-subsub-fix6" if _grant_record else "agent-note-fix6"
        _code = "E_GRANT_REVOKED" if _revoked else "E_GRANT_EXPIRED"
        declare(
            "grant",
            ("sub-grant-record-" if _grant_record else "")
            + ("ancestor-revoked-cited-expired" if _revoked else "cited-expired-ancestor-not-revoked"),
            "container",
            "container",
            "unverifiable",
            errors=(_code,),
            build=lambda case_dir, _r=_revoked, _g=_grant_record: _fix6_grant_chain(revoked=_r, grant_record=_g),
            args=GRANT_ARGS,
            records=(
                {"id": _last_id, "verdict": "unverifiable", "errors": [_code]},
                {"id": "grant-sub-fix6", "verdict": "valid", "errors": []},
                {"id": "grant-root-fix6", "verdict": "valid", "errors": []},
            ),
            notes="S2-FIX6 (decision 2026-11-16 #13; §5.5.2 step 6; review A medium-3 probe P1, "
            "review B low-3): root grant valid T0-T9, "
            + ("revoked at T2; " if _revoked else "not revoked; ")
            + "the sub-grant to agent-2 is valid T1-T3. At T4 "
            + ("a further sub-grant by agent-2 (a weave.grant record, judged at its own "
               "recorded_at) is recorded under it" if _grant_record
               else "an agent-2 note cites it")
            + ": the nearer link is expired"
            + (" and the root is revoked. Revocation is judged over the whole chain before any "
               "window, so the chain is E_GRANT_REVOKED, not E_GRANT_EXPIRED."
               if _revoked else
               " and nothing is revoked: E_GRANT_EXPIRED (the control of the "
               + ("sub-grant-record-" if _grant_record else "")
               + "ancestor-revoked-cited-expired case)."),
        )

# -- Governing window (§5.3): a declaration that is not semantically valid governs no
#    window (review A high 1, review B high-2; the specification text is unchanged).


def _fix6_window_device(
    name: str, record_id: str, owner: str, recorded_at: str, *, valid_until: str | None = None,
    cosigners: Sequence[str] = (), undeclared_cosigner: str | None = None,
) -> dict[str, Any]:
    private, public, key_id = derived_key(name)
    body: dict[str, Any] = {
        "algorithm": "ed25519",
        "key": key_id,
        "key_type": "device",
        "owner": kid(owner),
        "public_key": keyutil.b64url_encode(public),
    }
    if valid_until is not None:
        body["valid_until"] = valid_until
    record = recordlib.build_record(
        kind="weave.key.declared", id=record_id, actor={"type": "device", "key": key_id},
        body=body, stage="accepted", recorded_at=recorded_at, origin_instance=key_id,
    )
    signatures = [_derived_signature(private, key_id, record)]
    signatures += [recordlib.sig_entry(record, cosigner) for cosigner in cosigners]
    if undeclared_cosigner is not None:
        extra_private, _extra_public, extra_id = derived_key(undeclared_cosigner)
        signatures.append(_derived_signature(extra_private, extra_id, record))
    return {**record, "sigs": sorted(signatures, key=lambda e: e["key"])}


def _fix6_window_records(variant: str, *, clean: bool) -> list[dict[str, Any]]:
    """D1 (T0, valid_until T1), D2 (T2, no window), a note by the device key at T3.

    ``undeclared``: D1 also carries a cosignature by an undeclared key. ``compromised``:
    D1 is owned and cosigned by human-2, compromised at T1 (L0, no receipt). ``clean``
    gives the control in which D1 is semantically valid.
    """
    name = "fix6-window-" + variant
    records: list[dict[str, Any]] = []
    if variant == "compromised":
        records.append(
            recordlib.key_revocation(
                "human-2", reason="key-compromise", effective_at=recordlib.T1,
                signer_name="human-1", record_id="key-revoked-fix6-window-human-2",
            )
        )
    owner = "human-2" if variant == "compromised" and not clean else "human-1"
    records.append(
        _fix6_window_device(
            name, "key-declared-" + name + "-d1", owner, recordlib.T0, valid_until=recordlib.T1,
            cosigners=(owner,),
            undeclared_cosigner="fix6-window-extra-cosigner" if variant == "undeclared" and not clean else None,
        )
    )
    records.append(
        _fix6_window_device(name, "key-declared-" + name + "-d2", "human-1", recordlib.T2, cosigners=("human-1",))
    )
    records.append(_s2_derived_note(name, "fix6-window-" + variant + "-note", recordlib.T3, key_type="device"))
    return records


for _variant in ("undeclared", "compromised"):
    for _clean in (False, True):
        _name = "fix6-window-" + _variant
        _d1_entry: dict[str, Any] = {"id": "key-declared-" + _name + "-d1", "verdict": "valid", "errors": []}
        if not _clean:
            _d1_entry = (
                {"id": "key-declared-" + _name + "-d1", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]}
                if _variant == "undeclared"
                else {"id": "key-declared-" + _name + "-d1", "verdict": "invalid", "errors": ["E_KEY_COMPROMISED"]}
            )
        _records = [
            _d1_entry,
            (
                {"id": "key-declared-" + _name + "-d2", "verdict": "invalid", "errors": ["E_KEY_EXPIRED"]}
                if _clean
                else {"id": "key-declared-" + _name + "-d2", "verdict": "valid", "errors": []}
            ),
            (
                {"id": _name + "-note", "verdict": "invalid", "errors": ["E_KEY_EXPIRED"],
                 "sigs": [{"key": derived_key(_name)[2], "state": "unverified"}]}
                if _clean
                else {"id": _name + "-note", "verdict": "valid", "errors": [],
                      "notices": ["N_KEY_TOFU", "N_KIND_UNKNOWN_OPAQUE"],
                      "sigs": [{"key": derived_key(_name)[2], "state": "valid"}]}
            ),
        ]
        if _variant == "compromised":
            _records.append({"id": "key-revoked-fix6-window-human-2", "verdict": "valid", "errors": []})
        if _clean:
            _verdict, _errors = "invalid", ("E_KEY_EXPIRED",)
        elif _variant == "undeclared":
            _verdict, _errors = "unverifiable", ("E_KEY_UNKNOWN",)
        else:
            _verdict, _errors = "invalid", ("E_KEY_COMPROMISED",)
        declare(
            "key-lifecycle",
            ("window-from-valid-declaration-" + _variant + "-control")
            if _clean else ("window-not-from-invalid-declaration-" + _variant),
            "container",
            "container",
            _verdict,
            errors=_errors,
            build=lambda case_dir, _v=_variant, _c=_clean: container(_fix6_window_records(_v, clean=_c)),
            args=_S2_ARGS,
            notices=("N_KEY_TOFU",),
            limitations=(
                ("L_KEY_TRUST_TOFU", "L_OFFLINE_CONTEXT")
                if _clean
                else ("L_KEY_TRUST_TOFU", "L_OFFLINE_CONTEXT", "L_UNKNOWN_KIND_OPAQUE")
            ),
            records=tuple(_records),
            notes="S2-FIX6 (decision 2026-11-16 #13; §5.3 governing window; review A high 1 "
            + ("control w1c" if _clean and _variant == "undeclared" else
               "control w2c" if _clean else "w1" if _variant == "undeclared" else "w2")
            + ", review B high-2): two declarations of one device key, D1 at T0 with "
            "valid_until T1 and D2 at T2 without a window, both cosigned by their owner; a "
            "note by the device key at T3. "
            + ("D1 is semantically valid and governs the window, so D2 and the note are "
               "signed after valid_until: E_KEY_EXPIRED."
               if _clean else
               ("D1 also carries a cosignature by an undeclared key (unverifiable "
                "E_KEY_UNKNOWN)" if _variant == "undeclared" else
                "D1 is owned and cosigned by human-2, compromised at T1 with no receipt "
                "(invalid E_KEY_COMPROMISED)")
               + ", so it is not semantically valid and governs no window: D2 governs, D2 "
               "and the note are valid (the note with N_KEY_TOFU). Taking the window from D1 "
               "would make both E_KEY_EXPIRED."),
        )


def _fix6_untrusted_window_records() -> list[dict[str, Any]]:
    """Two self-attested human declarations of one derived key: D1 (T0, valid_until T1), D2 (T2)."""
    private, public, key_id = derived_key("fix6-window-untrusted")
    records = []
    for suffix, recorded_at, valid_until in (("d1", recordlib.T0, recordlib.T1), ("d2", recordlib.T2, None)):
        body: dict[str, Any] = {
            "algorithm": "ed25519",
            "key": key_id,
            "key_type": "human",
            "public_key": keyutil.b64url_encode(public),
        }
        if valid_until is not None:
            body["valid_until"] = valid_until
        record = recordlib.build_record(
            kind="weave.key.declared", id="key-declared-fix6-window-untrusted-" + suffix,
            actor={"type": "human", "key": key_id}, body=body, stage="accepted",
            recorded_at=recorded_at, origin_instance=key_id,
        )
        records.append({**record, "sigs": [_derived_signature(private, key_id, record)]})
    return records


declare(
    "key-lifecycle",
    "window-not-from-untrusted-declaration",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNTRUSTED",),
    build=lambda case_dir: container(_fix6_untrusted_window_records()),
    args=_S2_ARGS,
    notices=("N_SELF_ATTESTED_ROOT_KEY",),
    limitations=("L_OFFLINE_CONTEXT",),
    records=tuple(
        {
            "id": "key-declared-fix6-window-untrusted-" + suffix,
            "verdict": "unverifiable",
            "errors": ["E_KEY_UNTRUSTED"],
            "notices": ["N_SELF_ATTESTED_ROOT_KEY"],
            "sigs": [{"key": derived_key("fix6-window-untrusted")[2], "state": "valid"}],
        }
        for suffix in ("d1", "d2")
    ),
    notes="S2-FIX6 (decision 2026-11-16 #13; §9.1 rule 4, §5.3 governing window; F87 of "
    "the Rust follow-up): two self-attested human declarations of one key that no keyset "
    "root reaches, D1 at T0 with valid_until T1 and D2 at T2 without a window. Both are "
    "untrusted (E_KEY_UNTRUSTED, N_SELF_ATTESTED_ROOT_KEY). An untrusted declaration is not "
    "semantically valid and \"MUST NOT make any other declaration invalid\", so D1 governs "
    "no window: D2's self-signature is not E_KEY_EXPIRED.",
)


# ---------------------------------------------------------------------------
# S3 round: blob listing and blob file codes (§11.1, §11.2, §11.7, §13, §14.5)
# ---------------------------------------------------------------------------
#
# A malformed manifest.blobs (not an array, more than MAX_BLOBS entries, an entry
# that is not a closed {digest,size} object, a digest without the §2.7 digest-string
# grammar, a size that is not a non-negative integer) is E_MANIFEST_SCHEMA. A
# well-formed listing that names a digest other than sha256:<64 lowercase hex>, or
# whose digests are not strictly ascending, is E_MANIFEST_BLOB. Both are decided at
# the manifest-structure step, in a fixed order (the array, the count, then each
# entry in array order: shape, digest grammar and size, then the sha256 form; then
# the order), so the report carries records: []. The comparison with the files is
# step (9): every file in blobs/ or blobs/sha256/ that is not a listed blob,
# whatever its name, is E_MANIFEST_BLOB, in both container forms. A directory below
# blobs/ other than blobs/sha256/, or inside blobs/sha256/, is outside the layout:
# E_CONTAINER_ENTRY at step (1), in both forms.

_S3 = "S3 (blob codes; decision 2026-11-16 #44; MW2 reviews A and B)"
_S3_BLOB_A = b"s3 blob a\n"
_S3_BLOB_B = b"s3 blob b\n"
_S3_ABSENT = object()
_S3_RECORDS_VERIFIED = ({"id": "key-declared-human-1", "verdict": "valid", "errors": []},)


def _s3_entry(data: bytes) -> dict[str, Any]:
    return {"digest": recordlib.blob_digest(data), "size": len(data)}


def _s3_hex_digest(index: int) -> str:
    """A well-formed sha256 digest string; ascending with ``index``."""
    return "sha256:%064x" % index


def _s3_container(*blobs: bytes) -> dict[str, bytes]:
    """A sealed L0 container of SIMPLE_RECORDS whose blobs are listed and stored."""
    return recordlib.build_container(
        SIMPLE_RECORDS(), blobs=[(data, b"") for data in blobs] or None
    )


def _s3_listing(files: dict[str, bytes], listing: Any) -> dict[str, bytes]:
    """Set manifest.blobs to *listing* (``_S3_ABSENT`` removes it) and re-seal."""

    def mutator(manifest: dict[str, Any]) -> dict[str, Any]:
        result = dict(manifest)
        if listing is _S3_ABSENT:
            result.pop("blobs", None)
        else:
            result["blobs"] = listing
        return result

    return mutate(files, mutator)


def _s3_listed_a_plus(path: str, data: bytes) -> dict[str, bytes]:
    """Blob A listed and stored, plus one more file at *path* (not listed)."""
    files = _s3_container(_S3_BLOB_A)
    files[path] = data
    return files


def _s3_hex_a() -> str:
    return recordlib.blob_digest(_S3_BLOB_A)[len("sha256:") :]


def _s3_form(as_zip_form: bool) -> Callable[[dict[str, bytes]], dict[str, bytes]]:
    return zip_wrap if as_zip_form else (lambda files: files)


# -- Malformed listings: E_MANIFEST_SCHEMA at the manifest-structure step.

for _s3_name, _s3_listing_value, _s3_what in (
    ("blobs-listing-null", None, "manifest.blobs is null, which is not an array"),
    (
        "blobs-listing-entry-unknown-member",
        [{**_s3_entry(_S3_BLOB_A), "media_type": "text/plain"}],
        "the entry carries a third member (an entry is a closed {digest,size} object)",
    ),
    (
        "blobs-listing-size-string",
        [{"digest": recordlib.blob_digest(_S3_BLOB_A), "size": str(len(_S3_BLOB_A))}],
        "size is a string, not an integer",
    ),
    (
        "blobs-listing-size-negative",
        [{"digest": recordlib.blob_digest(_S3_BLOB_A), "size": -1}],
        "size is negative",
    ),
    (
        "blobs-listing-uppercase-hex",
        [{"digest": "sha256:" + _s3_hex_a().upper(), "size": len(_S3_BLOB_A)}],
        "the digest has uppercase hex digits, so it is not a digest string (§2.7 requires "
        "lowercase hex): a malformed value, not an unsupported algorithm",
    ),
    (
        "blobs-listing-digest-without-algorithm",
        [{"digest": _s3_hex_a(), "size": len(_S3_BLOB_A)}],
        "the digest is bare hex without '<alg>:', so it is not a digest string (§2.7)",
    ),
    (
        "blobs-listing-algorithm-name-malformed",
        [{"digest": "sha--256:" + _s3_hex_a(), "size": len(_S3_BLOB_A)}],
        "the algorithm name 'sha--256' does not match the §2.7 algorithm-name grammar "
        "(a hyphen is followed by at least one letter or digit)",
    ),
    (
        "blobs-listing-hex-too-long",
        [{"digest": "sha512:" + "0" * 129, "size": 0}],
        "the hexadecimal part has 129 characters; §2.7 allows at most 128, so this is not "
        "a digest string (a well-formed sha512 digest is E_MANIFEST_BLOB, see "
        "blobs-listing-unsupported-algorithm)",
    ),
    (
        "blobs-listing-malformed-then-unsupported",
        [
            {"digest": recordlib.blob_digest(_S3_BLOB_A), "size": "1"},
            {"digest": "sha512:" + "0" * 128, "size": 0},
        ],
        "the first entry's size is a string and the second entry names sha512: the entries "
        "are checked in array order and the first failing check decides (the converse is "
        "blobs-listing-unsupported-then-malformed)",
    ),
    (
        "blobs-listing-malformed-and-out-of-order",
        [
            {"digest": _s3_hex_digest(2), "size": 0},
            {"digest": _s3_hex_digest(1), "size": -1},
        ],
        "the digests are descending and the second entry's size is negative: the order is "
        "checked only after every entry",
    ),
):
    declare(
        "container",
        _s3_name,
        "container",
        "container",
        "invalid",
        errors=("E_MANIFEST_SCHEMA",),
        build=lambda case_dir, listing=_s3_listing_value: _s3_listing(
            _s3_container(), listing
        ),
        args=("--keys", "@keyset"),
        records=(),
        notes=_S3 + ": " + _s3_what + ". A malformed manifest.blobs is E_MANIFEST_SCHEMA "
        "(§11.2, §11.7), decided at the manifest-structure step, so records is [].",
    )


def _s3_many_entries(count: int) -> list[dict[str, Any]]:
    return [{"digest": _s3_hex_digest(index), "size": 0} for index in range(count)]


declare(
    "container",
    "blobs-listing-too-many",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_SCHEMA",),
    build=lambda case_dir: _s3_listing(_s3_container(), _s3_many_entries(10_001)),
    args=("--keys", "@keyset"),
    records=(),
    notes=_S3 + ": manifest.blobs has 10,001 well-formed, ascending, unique sha256 "
    "entries, one above MAX_BLOBS. The §13 table fixes MAX_BLOBS to E_MANIFEST_SCHEMA "
    "(Q24); the count is checked before any entry, at the manifest-structure step, so "
    "records is []. The boundary is blobs-listing-at-limit-files-missing.",
)

declare(
    "container",
    "blobs-listing-at-limit-files-missing",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_BLOB",),
    build=lambda case_dir: _s3_listing(_s3_container(), _s3_many_entries(10_000)),
    args=("--keys", "@keyset"),
    records=_S3_RECORDS_VERIFIED,
    notes=_S3 + ": manifest.blobs has exactly MAX_BLOBS (10,000) well-formed, ascending, "
    "unique sha256 entries, so the listing passes the manifest-structure step; none of "
    "the listed files exists, which the blob step (9) reports as E_MANIFEST_BLOB after "
    "the records were verified. The boundary of blobs-listing-too-many.",
)

# -- Well-formed listings that break §11.7: E_MANIFEST_BLOB at the manifest-structure step.

for _s3_name, _s3_build, _s3_what in (
    (
        "blobs-listing-unsupported-algorithm",
        lambda: _s3_listing(
            _s3_container(), [{"digest": "sha512:" + "0" * 128, "size": 0}]
        ),
        "the only entry names a well-formed sha512 digest string: structurally valid but "
        "unsupported (§2.7), and H0 blobs are sha256-only (§11.7, Q23)",
    ),
    (
        "blobs-listing-sha256-wrong-length",
        lambda: _s3_listing(
            _s3_container(), [{"digest": "sha256:" + "0" * 63, "size": 0}]
        ),
        "the only entry is a well-formed digest string 'sha256:' with 63 hex digits, which "
        "is not sha256:<64 lowercase hex> (§11.7)",
    ),
    (
        "blobs-listing-out-of-order",
        lambda: _s3_listing(
            _s3_container(_S3_BLOB_A, _S3_BLOB_B),
            sorted(
                [_s3_entry(_S3_BLOB_A), _s3_entry(_S3_BLOB_B)],
                key=lambda entry: entry["digest"],
                reverse=True,
            ),
        ),
        "two listed and stored blobs, listed in descending digest order",
    ),
    (
        "blobs-listing-duplicate-digest",
        lambda: _s3_listing(
            _s3_container(_S3_BLOB_A), [_s3_entry(_S3_BLOB_A), _s3_entry(_S3_BLOB_A)]
        ),
        "one stored blob listed twice: the digests are not unique (not strictly ascending)",
    ),
    (
        "blobs-listing-unsupported-then-malformed",
        lambda: _s3_listing(
            _s3_container(),
            [
                {"digest": "sha512:" + "0" * 128, "size": 0},
                {"digest": "sha512:" + "1" * 128, "size": "0"},
            ],
        ),
        "the first entry names sha512 and the second entry's size is a string: the entries "
        "are checked in array order (shape, digest grammar and size, then the sha256 form) "
        "and the first failing check decides",
    ),
):
    declare(
        "container",
        _s3_name,
        "container",
        "container",
        "invalid",
        errors=("E_MANIFEST_BLOB",),
        build=lambda case_dir, build=_s3_build: build(),
        args=("--keys", "@keyset"),
        records=(),
        notes=_S3 + ": " + _s3_what + ". A well-formed manifest.blobs that breaks a §11.7 "
        "rule is E_MANIFEST_BLOB, decided at the manifest-structure step, so records is [].",
    )

# -- The empty listing means no blobs.

declare(
    "container",
    "blobs-listing-empty-array",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _s3_listing(_s3_container(), []),
    args=("--keys", "@keyset"),
    limitations=("L_OFFLINE_CONTEXT",),
    expected_container={"level_claimed": "L0", "level_verified": "L0"},
    records=_S3_RECORDS_VERIFIED,
    notes=_S3 + ": manifest.blobs is the empty array and the container has no blobs/: an "
    "empty listing means no blobs, like an absent member (§11.2, §11.7).",
)

declare(
    "container",
    "blobs-listing-empty-array-with-blob-file",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_BLOB",),
    build=lambda case_dir: _s3_listing(_s3_container(_S3_BLOB_A), []),
    args=("--keys", "@keyset"),
    records=_S3_RECORDS_VERIFIED,
    notes=_S3 + ": manifest.blobs is the empty array while blobs/sha256/ holds a blob: a "
    "present blobs/ requires a non-empty listing (§11.7), reported by the blob step (9).",
)

# -- Files in blobs/ that are not listed blobs, whatever their names: E_MANIFEST_BLOB at
#    the blob step (9), in both container forms.

for _s3_name, _s3_path, _s3_zip, _s3_what in (
    (
        "blobs-extra-file-not-a-digest",
        "blobs/sha256/not-a-digest",
        False,
        "blobs/sha256/not-a-digest",
    ),
    (
        "blobs-extra-file-not-a-digest-zip",
        "blobs/sha256/not-a-digest",
        True,
        "blobs/sha256/not-a-digest, in the zip form",
    ),
    (
        "blobs-extra-file-hex-65",
        "blobs/sha256/" + "a" * 65,
        False,
        "a blobs/sha256/ file named by 65 hex digits",
    ),
    (
        "blobs-extra-file-at-blobs-root",
        "blobs/stray",
        False,
        "a file directly in blobs/ (blobs/stray)",
    ),
    (
        "blobs-extra-file-uppercase-hex-zip",
        None,
        True,
        "a copy of the listed blob under its name in uppercase hex, in the zip form (the "
        "directory form cannot hold both names on a case-insensitive file system)",
    ),
):
    declare(
        "container",
        _s3_name,
        "container",
        "container.zip" if _s3_zip else "container",
        "invalid",
        errors=("E_MANIFEST_BLOB",),
        build=lambda case_dir, path=_s3_path, as_zip_form=_s3_zip: _s3_form(as_zip_form)(
            _s3_listed_a_plus(
                path if path is not None else "blobs/sha256/" + _s3_hex_a().upper(),
                b"not listed\n" if path is not None else _S3_BLOB_A,
            )
        ),
        args=("--keys", "@keyset"),
        records=_S3_RECORDS_VERIFIED,
        notes=_S3 + ": blob A is listed and stored; the container also holds "
        + _s3_what
        + ". Every file in blobs/ or blobs/sha256/ that is not a listed blob is an extra "
        "file, whatever its name (§11.1), and the blob step (9) reports it as "
        "E_MANIFEST_BLOB after the records were verified.",
    )

declare(
    "container",
    "blobs-no-listing-extra-file-zip",
    "container",
    "container.zip",
    "invalid",
    errors=("E_MANIFEST_BLOB",),
    build=lambda case_dir: zip_wrap(
        {**_s3_container(), "blobs/sha256/not-a-digest": b"not listed\n"}
    ),
    args=("--keys", "@keyset"),
    records=_S3_RECORDS_VERIFIED,
    notes=_S3 + ": a zip container without manifest.blobs and without directory entries "
    "holds blobs/sha256/not-a-digest. blobs/ is present (the file is in it) while no blob "
    "is listed, and the file is an extra file (§11.1, §11.7): E_MANIFEST_BLOB at the blob "
    "step (9).",
)

# -- A file inside a directory below blobs/ other than blobs/sha256/, or inside
#    a subdirectory of blobs/sha256/, is outside the layout: E_CONTAINER_ENTRY at
#    entry enumeration (step 1), in both container forms. These cases hold a
#    file there; a zero-data zip directory entry alone is ignored (S3-FIX1/Z1).

for _s3_name, _s3_path, _s3_zip in (
    ("blobs-unknown-directory", "blobs/sha512/" + "0" * 128, False),
    ("blobs-unknown-directory-zip", "blobs/sha512/" + "0" * 128, True),
    ("blobs-sha256-subdirectory-zip", "blobs/sha256/sub/" + "0" * 64, True),
):
    declare(
        "container",
        _s3_name,
        "container",
        "container.zip" if _s3_zip else "container",
        "invalid",
        errors=("E_CONTAINER_ENTRY",),
        build=lambda case_dir, path=_s3_path, as_zip_form=_s3_zip: _s3_form(as_zip_form)(
            _s3_listed_a_plus(path, b"not listed\n")
        ),
        args=("--keys", "@keyset"),
        records=(),
        notes=_S3 + ": blob A is listed and stored; the container also holds "
        + _s3_path
        + (", in the zip form" if _s3_zip else "")
        + ". A file inside a directory below blobs/ other than blobs/sha256/, or inside "
        "a subdirectory of blobs/sha256/, is at a path the layout does not list (§11.1): "
        "E_CONTAINER_ENTRY at entry enumeration, in the directory and the zip form alike. "
        "It is the file that is rejected: in the zip form a zero-data directory entry on "
        "its own takes no part in the layout (§11.9 rule 4, S3-FIX1/Z1).",
    )


# ---------------------------------------------------------------------------
# S3-FIX1: zip directory entries, two older disagreements between the reference
# verifiers, and the digest-string grammar (§2.7, §9.1, §11.1, §11.7, §11.9;
# decision 2026-11-17 #5)
# ---------------------------------------------------------------------------
#
# In the zip form a zero-data directory entry takes no part in the layout or in
# whether blobs/ is present (§11.9 rule 4): blobs/ is present only through a file
# entry. It still passes the path-safety, symbolic-link and duplicate-name checks,
# so ../x/ or /abs/ is E_CONTAINER_ENTRY. A declaration signed only with unknown
# algorithms whose owner resolves but is not trusted is E_KEY_UNTRUSTED, not the
# step-5 E_SIG_UNVERIFIABLE. Every reader of a digest string applies the whole §2.7
# grammar. The actor, labels and ref cases of the round (the idempotency notice and
# the local-only rule over every record whose envelope structure passes, §5.4, §8.5;
# reference digests) are in tools/gen_vectors.py, which owns those categories.

_S3F = "S3-FIX1 (decision 2026-11-17 #5)"
_S3F_DIRECTORY_ATTR = (0o40755 << 16) | 0x10


def _s3f_zip_with_directories(files: dict[str, bytes], *directories: str) -> dict[str, bytes]:
    """The zip form of *files* plus zero-data directory entries after the files."""
    return {
        "container.zip": _zip_entries(
            files, extra=tuple((name, b"", 3, _S3F_DIRECTORY_ATTR) for name in directories)
        )
    }


# -- Zero-data directory entries are ignored for the layout and for whether blobs/
#    is present: valid (S3-FIX1/Z1).

for _s3f_name, _s3f_listing, _s3f_directories, _s3f_what in (
    (
        "zip-directory-entry-outside-layout",
        "absent",
        ("foo/",),
        "a zip without blobs holds one more entry, the zero-data directory entry foo/",
    ),
    (
        "blobs-directory-entry-unknown-listed-zip",
        "listed",
        ("blobs/sha512/",),
        "blob A is listed and stored, and the zip also holds the zero-data directory entry "
        "blobs/sha512/",
    ),
    (
        "blobs-directory-entry-unknown-unlisted-zip",
        "absent",
        ("blobs/sha512/",),
        "a zip without manifest.blobs holds the zero-data directory entry blobs/sha512/ and "
        "no file in blobs/",
    ),
    (
        "blobs-directory-entry-sha256-subdirectory-listed-zip",
        "listed",
        ("blobs/sha256/sub/",),
        "blob A is listed and stored, and the zip also holds the zero-data directory entry "
        "blobs/sha256/sub/",
    ),
    (
        "blobs-directory-entry-sha256-subdirectory-unlisted-zip",
        "absent",
        ("blobs/sha256/sub/",),
        "a zip without manifest.blobs holds the zero-data directory entry blobs/sha256/sub/ "
        "and no file in blobs/",
    ),
    (
        "blobs-directory-entry-sha256-only-zip",
        "absent",
        ("blobs/sha256/",),
        "a zip without manifest.blobs holds the zero-data directory entry blobs/sha256/ and "
        "no file in blobs/ (review B low-3)",
    ),
    (
        "blobs-directory-entries-empty-listing-zip",
        "empty",
        ("blobs/", "blobs/sha256/"),
        "manifest.blobs is the empty array and the zip holds the zero-data directory entries "
        "blobs/ and blobs/sha256/, and no file in blobs/",
    ),
):
    declare(
        "container",
        _s3f_name,
        "container",
        "container.zip",
        "valid",
        build=lambda case_dir, listing=_s3f_listing, directories=_s3f_directories: (
            _s3f_zip_with_directories(
                _s3_container(_S3_BLOB_A)
                if listing == "listed"
                else (_s3_listing(_s3_container(), []) if listing == "empty" else _s3_container()),
                *directories,
            )
        ),
        args=("--keys", "@keyset"),
        limitations=("L_OFFLINE_CONTEXT",),
        expected_container={"level_claimed": "L0", "level_verified": "L0"},
        records=_S3_RECORDS_VERIFIED,
        notes=_S3F + ": " + _s3f_what + ". A zero-data directory entry of the zip form is "
        "ignored for the layout of §11.1 and for whether blobs/ is present (§11.7 rule 3, "
        "§11.9 rule 4): blobs/ is present only through a file entry. The directory form is "
        "unchanged: a real directory outside the layout is E_CONTAINER_ENTRY, empty or not.",
    )

# -- A directory entry still passes the path-safety checks: E_CONTAINER_ENTRY
#    (S3-FIX1/Z2; before the fix H1 skipped directory entries and accepted these).

for _s3f_name, _s3f_directory in (
    ("zip-directory-entry-dotdot", "../x/"),
    ("zip-directory-entry-dotdot-nested", "a/../../x/"),
    ("zip-directory-entry-absolute", "/abs/"),
):
    declare(
        "container",
        _s3f_name,
        "container",
        "container.zip",
        "invalid",
        errors=("E_CONTAINER_ENTRY",),
        build=lambda case_dir, directory=_s3f_directory: _s3f_zip_with_directories(
            _s3_container(), directory
        ),
        args=("--keys", "@keyset"),
        records=(),
        notes=_S3F + ": a valid zip container also holds the zero-data directory entry "
        + _s3f_directory
        + ". A directory entry is ignored for the layout but not for path safety: its path, "
        "the name without the final '/', has a '..' segment or is absolute, so the zip is "
        "E_CONTAINER_ENTRY at entry enumeration (§11.9). The Rust verifier accepted this "
        "zip before the fix.",
    )


# -- The MAX_BLOBS count is checked before any entry (§11.7 check order; review A
#    ablation X3, which moved the count after the entries and stayed green).

declare(
    "container",
    "blobs-listing-too-many-first-unsupported",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_SCHEMA",),
    build=lambda case_dir: _s3_listing(
        _s3_container(),
        [{"digest": "sha512:" + "0" * 128, "size": 0}] + _s3_many_entries(10_000),
    ),
    args=("--keys", "@keyset"),
    records=(),
    notes=_S3F + ": manifest.blobs has 10,001 entries, one above MAX_BLOBS, and the first "
    "one names a well-formed sha512 digest. The entry count is checked before any entry "
    "(§11.7 check order), so the listing is E_MANIFEST_SCHEMA (§13, Q24), not the "
    "E_MANIFEST_BLOB of the first entry; records is [].",
)


# -- §4.4 step 5 waits for the owner's trust (S3-FIX1/R2, review A medium-3 R2).


def _s3f_owner_untrusted_records() -> list[dict[str, Any]]:
    owner = _s2_declaration(
        _FIX6_OWNER, record_id="key-declared-fix6-owner", key_type="human", owner=None,
        recorded_at=recordlib.T0, cosigners=("agent-1",),
    )
    return [owner, _fix6_owned_device(unknown_algorithm=True)]


declare(
    "key-lifecycle",
    "owner-untrusted-device-unknown-algorithm-only",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNTRUSTED",),
    build=lambda case_dir: container(_s3f_owner_untrusted_records()),
    args=_S2_ARGS,
    limitations=("L_OFFLINE_CONTEXT",),
    records=(
        {
            "id": "key-declared-fix6-owned-device",
            "verdict": "unverifiable",
            "errors": ["E_KEY_UNTRUSTED"],
            "sigs": [{"key": derived_key(_FIX6_DEVICE)[2], "state": "ignored"}],
        },
        {"id": "key-declared-fix6-owner", "verdict": "unverifiable", "errors": ["E_KEY_UNTRUSTED"]},
    ),
    notes=_S3F + ", review A medium-3 R2 (§9.1 rule 3, §4.4 step 5, §14.5): a device "
    "declaration naming fix6-owner as its owner is signed only with the unknown algorithm "
    "ed25519-x. The owner's only declaration is cosigned by agent-1, a declared key that is "
    "not a trusted root: it supplies material, so the owner resolves, but it is not trusted "
    "(E_KEY_UNTRUSTED). Whether the owner is trusted needs no signature of the device "
    "declaration, so it is one of the other step-(7) rules and is reported instead of the "
    "step-5 E_SIG_UNVERIFIABLE. The Rust verifier reported E_SIG_UNVERIFIABLE before the fix "
    "(compare owner-resolves-device-unknown-algorithm-only, whose owner is trusted).",
)


# -- The whole §2.7 grammar wherever a digest string is read (S3-FIX1/D1, review B
#    medium-2); the reference cases are in tools/gen_vectors.py.


def _s3f_placeholder_with_digest(digest: str) -> list[dict[str, Any]]:
    _original, attestation, placeholder = _fix3_org_erasure()
    return [{**placeholder, "digest": digest}, attestation]


for _s3f_name, _s3f_digest, _s3f_what in (
    (
        "placeholder-digest-algorithm-name-malformed",
        "sha--256:" + "0" * 64,
        "the algorithm name 'sha--256' breaks the §2.7 algorithm-name grammar",
    ),
    (
        "placeholder-digest-hex-too-long",
        "sha512:" + "0" * 129,
        "the hexadecimal part has 129 digits; §2.7 allows at most 128",
    ),
):
    declare(
        "erasure",
        _s3f_name,
        "container",
        "container",
        "invalid",
        errors=("E_ERASE_DIGEST_MISMATCH", "E_KIND_BODY_SCHEMA"),
        build=lambda case_dir, digest=_s3f_digest: container(_s3f_placeholder_with_digest(digest)),
        args=ERASURE_REVISION_ARGS,
        expected_container={"errors": ["E_ERASE_DIGEST_MISMATCH"]},
        records=(
            {"id": "erasure-revision-original", "verdict": "invalid", "errors": ["E_KIND_BODY_SCHEMA"]},
            {"id": "erasure-revision-attestation", "verdict": "valid", "errors": []},
        ),
        notes=_S3F + ", review B medium-2: the placeholder's digest is not a digest string: "
        + _s3f_what
        + ". The placeholder fails §4.5 (E_KIND_BODY_SCHEMA) and is not a placeholder for the "
        "cross-checks, so the valid erasure record's erased reference resolves to no "
        "placeholder: E_ERASE_DIGEST_MISMATCH (§10.3; as erasure/placeholder-malformed-only). "
        "The Python verifier accepted the malformed digest before the fix.",
    )


# ---------------------------------------------------------------------------
# S3-FIX2 (decision 2026-11-18 #2): only a name ending '/' makes a directory entry
# ---------------------------------------------------------------------------
#
# The DOS directory attribute (external attributes bit 4) does not make a zip
# entry a directory entry (§11.9 rule 4): a zero-data entry that carries it and
# whose name does not end with '/' is a zero-byte file for the layout, for whether
# blobs/ is present, for the §13 declared total and for the members of a supplied
# previous zip. The attribute matters to one rule only: an entry carrying it with
# data (a non-zero compressed or uncompressed size) is E_CONTAINER_ZIP. Before the
# fix the Rust verifier called such an entry a directory entry and accepted the
# blobs/sha256, blobs/x, foo, blobs and records/x zips below (narrow review high-1
# and medium-1 N1).

_S3F2 = "S3-FIX2 (decision 2026-11-18 #2)"
_S3F2_DOS_DIRECTORY = 0x10


def _s3f2_zip_with_dos_entry(name: str) -> dict[str, bytes]:
    """A valid zip container without manifest.blobs plus one zero-data entry *name*
    that carries only the DOS directory attribute (made by MS-DOS, no Unix mode)."""
    return {
        "container.zip": _zip_entries(
            _s3_container(), extra=((name, b"", 0, _S3F2_DOS_DIRECTORY),)
        )
    }


def _s3f2_declared_zip(extra: tuple[str, bytes, int, int, int, int]) -> dict[str, bytes]:
    """The stored entries of a valid container plus one caller-declared entry."""
    files = _s3_container()
    return {
        "container.zip": _zip_declared_entries(
            [_stored_entry(name, files[name]) for name in sorted(files)] + [extra]
        )
    }


def _s3f2_deflated_empty() -> bytes:
    compressor = zlib.compressobj(9, zlib.DEFLATED, -15)
    return compressor.compress(b"") + compressor.flush()


# -- A zero-data entry with the DOS directory attribute and no final '/' is a file.

for _s3f2_name, _s3f2_entry, _s3f2_errors, _s3f2_records, _s3f2_what in (
    (
        "zip-dos-attribute-blobs-sha256-unlisted",
        "blobs/sha256",
        ("E_MANIFEST_BLOB",),
        _S3_RECORDS_VERIFIED,
        "blobs/sha256 is a zero-byte file directly in blobs/, so blobs/ is present while "
        "no blob is listed, and the file is an extra blob file (§11.1, §11.7 rule 3): "
        "E_MANIFEST_BLOB at the blob step (9) (narrow review high-1)",
    ),
    (
        "zip-dos-attribute-blobs-file-unlisted",
        "blobs/x",
        ("E_MANIFEST_BLOB",),
        _S3_RECORDS_VERIFIED,
        "blobs/x is a zero-byte file directly in blobs/, so blobs/ is present while no "
        "blob is listed, and the file is an extra blob file (§11.1, §11.7 rule 3): "
        "E_MANIFEST_BLOB at the blob step (9) (narrow review high-1)",
    ),
    (
        "zip-dos-attribute-outside-layout",
        "foo",
        ("E_CONTAINER_ENTRY",),
        (),
        "foo is a zero-byte root file the layout does not list (§11.1): E_CONTAINER_ENTRY "
        "at entry enumeration (narrow review medium-1 N1)",
    ),
    (
        "zip-dos-attribute-blobs-root-file",
        "blobs",
        ("E_CONTAINER_ENTRY",),
        (),
        "blobs is a zero-byte root file the layout does not list (the blobs/ directory is "
        "not a file, §11.1): E_CONTAINER_ENTRY at entry enumeration (narrow review "
        "medium-1 N1)",
    ),
    (
        "zip-dos-attribute-records-extra",
        "records/x",
        ("E_MANIFEST_RECORD_EXTRA",),
        (),
        "records/x is a zero-byte file in records/ that manifest.records does not list "
        "(§11.6): E_MANIFEST_RECORD_EXTRA at the records listing, records is [] (narrow "
        "review medium-1 N1)",
    ),
):
    declare(
        "container",
        _s3f2_name,
        "container",
        "container.zip",
        "invalid",
        errors=_s3f2_errors,
        build=lambda case_dir, entry=_s3f2_entry: _s3f2_zip_with_dos_entry(entry),
        args=("--keys", "@keyset"),
        records=_s3f2_records,
        notes=_S3F2 + ": a valid zip container without manifest.blobs also holds the "
        "zero-data entry " + _s3f2_entry + ", which carries the DOS directory attribute "
        "(0x10) and whose name does not end with '/'. Only the final '/' makes a directory "
        "entry (§11.9 rule 4), so " + _s3f2_what + ". The Rust verifier called the entry a "
        "directory entry and accepted this zip before the fix.",
    )

declare(
    "container",
    "zip-dos-attribute-readable-file",
    "container",
    "container.zip",
    "valid",
    build=lambda case_dir: _s3f2_zip_with_dos_entry("readable/x"),
    args=("--keys", "@keyset"),
    notices=("N_READABLE_PRESENT",),
    limitations=("L_OFFLINE_CONTEXT",),
    expected_container={"level_claimed": "L0", "level_verified": "L0"},
    records=_S3_RECORDS_VERIFIED,
    notes=_S3F2 + ": a valid zip container also holds the zero-data entry readable/x, "
    "which carries the DOS directory attribute (0x10) and whose name does not end with "
    "'/'. Only the final '/' makes a directory entry (§11.9 rule 4), so readable/x is a "
    "readable/ file that passed its entry checks: the container is valid and reports "
    "N_READABLE_PRESENT (§11.8, §14.6). The Rust verifier called the entry a directory "
    "entry and did not report the notice before the fix.",
)

# -- A name ending '/' is a directory entry without the DOS directory attribute too.

for _s3f2_name, _s3f2_directory, _s3f2_system, _s3f2_attr, _s3f2_what in (
    (
        "zip-directory-entry-no-dos-attribute",
        "foo/",
        0,
        0,
        "external attributes 0, made by MS-DOS",
    ),
    (
        "blobs-directory-entry-no-dos-attribute-zip",
        "blobs/sha256/",
        3,
        0o40755 << 16,
        "a Unix directory mode without the DOS bit, made by Unix",
    ),
):
    declare(
        "container",
        _s3f2_name,
        "container",
        "container.zip",
        "valid",
        build=lambda case_dir, directory=_s3f2_directory, system=_s3f2_system,
        attr=_s3f2_attr: {
            "container.zip": _zip_entries(
                _s3_container(), extra=((directory, b"", system, attr),)
            )
        },
        args=("--keys", "@keyset"),
        limitations=("L_OFFLINE_CONTEXT",),
        expected_container={"level_claimed": "L0", "level_verified": "L0"},
        records=_S3_RECORDS_VERIFIED,
        notes=_S3F2 + ": a valid zip container without manifest.blobs also holds the "
        "zero-data directory entry " + _s3f2_directory + " with no DOS directory attribute ("
        + _s3f2_what + "). The final '/' alone makes a directory entry (§11.9 rule 4), and "
        "a zero-data directory entry takes no part in the layout or in whether blobs/ is "
        "present: valid.",
    )

# -- The DOS directory attribute without a final '/' does not take an entry out of
#    the §13 declared total.

declare(
    "container",
    "zip-dos-attribute-declared-total-over-limit",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_SIZE",),
    build=lambda case_dir: _s3f2_declared_zip(
        ("foo", _deflated_tiny_payload(), 8, _READABLE_BIG_DECLARED, 0, _S3F2_DOS_DIRECTORY)
    ),
    records=[],
    notes=_S3F2 + ": a valid zip container also holds the entry foo, which carries the DOS "
    "directory attribute (0x10), whose name does not end with '/' and which declares "
    "1,073,741,825 uncompressed bytes. Only directory entries (names ending '/') and "
    "readable/** are left out of the declared total (§11.9 W7 phase 3, §13), so the total "
    "is above MAX_CONTAINER_UNCOMPRESSED_BYTES: E_CONTAINER_SIZE in phase 3, before the "
    "phase-4 E_CONTAINER_ZIP that the attribute with data would give. The Rust verifier "
    "left the entry out of the total and reported E_CONTAINER_ZIP before the fix.",
)

# -- "Carries data" is a non-zero compressed or uncompressed size, for the DOS
#    directory attribute as for a name ending '/' (S3-FIX2/N1d).

declare(
    "container",
    "zip-dos-attribute-deflated-empty",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ZIP",),
    build=lambda case_dir: _s3f2_declared_zip(
        ("readable/x", _s3f2_deflated_empty(), 8, 0, 0, _S3F2_DOS_DIRECTORY)
    ),
    records=[],
    notes=_S3F2 + ", S3-FIX2/N1d: a valid zip container also holds the entry readable/x, "
    "deflated from zero bytes (two compressed bytes, uncompressed size 0), which carries "
    "the DOS directory attribute (0x10). An entry carries data when its compressed or "
    "uncompressed size is not zero, the same test as for a name ending '/', so this is "
    "E_CONTAINER_ZIP (§11.9 rule 4, checked for readable/ entries too). The Python "
    "reference verifier looked at the uncompressed size only and accepted this zip before "
    "the fix.",
)

# -- The two members of a supplied previous zip: an entry with the DOS directory
#    attribute and no final '/' is a member like any other.

declare(
    "container",
    "previous-zip-dos-attribute-duplicate-member",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_CHAIN",),
    build=lambda case_dir: {
        **_chain_container(Path("."), mismatch=False),
        "previous-container.zip": _zip_declared_entries(
            [
                _stored_entry(name, data)
                for name, data in sorted(_previous_container_internal().items())
            ]
            + [("manifest.json", b"", 0, 0, 0, _S3F2_DOS_DIRECTORY)]
        ),
    },
    args=("--keys", "@keyset", "--previous", "previous-container.zip"),
    expected_container={
        "level_claimed": "L0",
        "level_verified": "L0",
        "previous_manifest_digest": _chain_previous_digest(),
    },
    records=({"id": "key-declared-human-1", "verdict": "valid", "errors": []},),
    notes=_S3F2 + ": the supplied previous zip is container/previous-zip-valid's previous "
    "plus a second, zero-data entry manifest.json that carries the DOS directory "
    "attribute (0x10). Its name does not end with '/', so it is not a directory entry "
    "(§11.9 rule 4) and the archive holds two non-directory manifest.json entries: a "
    "duplicate member, E_MANIFEST_CHAIN (§11.5). The Rust verifier skipped the entry as a "
    "directory entry and linked the previous before the fix.",
)


# -- N_READABLE_PRESENT does not depend on the order of the central directory
#    (S3-FIX2/N2, decision 2026-11-18 #3; narrow review medium-2). Before the fix
#    the Rust verifier stopped at the first entry that failed its checks and did
#    not report the notice for a readable/ entry after it.


def _s3f2_zip_ordered(
    before: Sequence[tuple[str, bytes, int]], after: Sequence[tuple[str, bytes, int]] = ()
) -> dict[str, bytes]:
    """A valid container's files in zip form, *before* entries first, *after* last;
    each extra entry is ``(name, data, external attributes)`` made by Unix. A repeated
    name is written as asked (zipfile's duplicate-name warning is silenced)."""
    buffer = io.BytesIO()
    with warnings.catch_warnings(), zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
        warnings.simplefilter("ignore", UserWarning)

        def add(name: str, data: bytes, attr: int) -> None:
            info = zipfile.ZipInfo(name, date_time=(2026, 11, 10, 0, 0, 0))
            info.create_system = 3
            info.external_attr = attr
            archive.writestr(info, data)

        for name, data, attr in before:
            add(name, data, attr)
        files = _s3_container()
        for path in sorted(files):
            add(path, files[path], _STANDARD_ATTR)
        for name, data, attr in after:
            add(name, data, attr)
    return {"container.zip": buffer.getvalue()}


_S3F2_READABLE = ("readable/a", b"readable view\n", _STANDARD_ATTR)

for _s3f2_name, _s3f2_before, _s3f2_after, _s3f2_what in (
    (
        "readable-notice-after-unsafe-file-zip",
        (("../x", b"z", _STANDARD_ATTR), _S3F2_READABLE),
        (),
        "the file entry ../x comes first in the central directory and readable/a after it",
    ),
    (
        "readable-notice-after-unsafe-directory-zip",
        (("../x/", b"", _S3F_DIRECTORY_ATTR), _S3F2_READABLE),
        (),
        "the zero-data directory entry ../x/ comes first in the central directory and "
        "readable/a after it",
    ),
    (
        "readable-notice-before-unsafe-file-zip",
        (_S3F2_READABLE,),
        (("../x", b"z", _STANDARD_ATTR),),
        "readable/a comes first in the central directory and the file entry ../x last",
    ),
):
    declare(
        "container",
        _s3f2_name,
        "container",
        "container.zip",
        "invalid",
        errors=("E_CONTAINER_ENTRY",),
        notices=("N_READABLE_PRESENT",),
        build=lambda case_dir, before=_s3f2_before, after=_s3f2_after: _s3f2_zip_ordered(
            before, after
        ),
        args=("--keys", "@keyset"),
        records=(),
        notes=_S3F2 + ", S3-FIX2/N2 (decision 2026-11-18 #3): a valid zip container also "
        "holds readable/a and an entry whose path has a '..' segment; "
        + _s3f2_what
        + ". The unsafe entry is E_CONTAINER_ENTRY (§11.9), and readable/a passed its own "
        "entry checks, so N_READABLE_PRESENT is reported (§11.8) regardless of the "
        "entries' order in the central directory. The Rust verifier stopped at the first "
        "failing entry and did not report the notice when the unsafe entry came first.",
    )

declare(
    "container",
    "readable-duplicate-after-symlink-zip",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ENTRY",),
    build=lambda case_dir: _s3f2_zip_ordered(
        (("readable/a", b"target", _SYMLINK_ATTR), _S3F2_READABLE)
    ),
    args=("--keys", "@keyset"),
    records=(),
    notices_absent=("N_READABLE_PRESENT",),
    notes=_S3F2 + ", S3-FIX2/N2 (decision 2026-11-18 #3): a valid zip container also "
    "holds readable/a twice, first as a Unix symbolic link, then as a regular file. The "
    "link fails its own checks (§11.9), and its name is remembered all the same, so the "
    "regular file is a duplicate name and fails its checks too: E_CONTAINER_ENTRY, and no "
    "readable/ entry passed its own checks, so N_READABLE_PRESENT is not reported (§11.8). "
    "A verifier that checks every entry but forgets the names of failing ones would take "
    "the second readable/a for the first of its name and report the notice.",
)


# -- S4 (decision 2026-11-18 #4): two older disagreements of the signature layer that
#    the differential fuzz found (sigs class). H1: "declared human" in the
#    N_NO_HUMAN_SIGNATURE condition is the governing class, the record being verified
#    included, trusted or not (the Python verifier did not count a record target's own
#    declaration, nor an untrusted declaration). H2: a revocation signed by a key whose
#    declaration the revoked key cosigns is judged on that key's settled material (the
#    Rust verifier kept a provisional E_KEY_UNKNOWN when the revoked key signed the
#    manifest).

_S4 = "S4 (decision 2026-11-18 #4, decided by principle)"

declare(
    "key-lifecycle",
    "declared-human-org-cosigned-own-key-is-human",
    "record",
    "record.json",
    "valid",
    build=lambda case_dir: {
        "record.json": canonical(
            derived_declaration(
                record_id="key-declared-human-org-cosigned",
                key_name="human-org-cosigned",
                key_type="human",
                cosigners=("org-1",),
            )
        )
    },
    args=LIFECYCLE_ARGS,
    expected_digest=True,
    notices_absent=("N_NO_HUMAN_SIGNATURE",),
    notes=_S4 + ", S4/H1 (§4.4, §5.3): a record target that declares a fresh key as "
    "human, self-signed and cosigned by org-1 (a trusted organization key of the keyset); "
    "no human key of the keyset signs it. The declaration is valid. The record being "
    "verified is part of the verification context, so its own key is declared human (its "
    "governing class) and the valid self-signature is a valid signature by a key declared "
    "human: N_NO_HUMAN_SIGNATURE is not reported. The Python verifier did not register a "
    "record target in its own context and reported the notice.",
)


def _s4_untrusted_human_cosign_files() -> dict[str, bytes]:
    untrusted = derived_declaration(
        record_id="key-declared-human-untrusted",
        key_name="human-untrusted-cosigner",
        key_type="human",
        cosigners=(),
    )
    organization = derived_declaration(
        record_id="key-declared-org-cosigned-untrusted-human",
        key_name="org-cosigned-untrusted-human",
        key_type="organization",
        cosigners=("org-1",),
        recorded_at=recordlib.T1,
    )
    private, _public, key_id = derived_key("human-untrusted-cosigner")
    organization["sigs"].append(_derived_signature(private, key_id, organization))
    organization["sigs"].sort(key=lambda entry: entry["key"])
    return _wrap_internal(
        recordlib.build_container([untrusted, organization], created_at=recordlib.T3)
    )


declare(
    "key-lifecycle",
    "declared-org-cosigned-untrusted-human-container",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNTRUSTED",),
    notices=("N_SELF_ATTESTED_ROOT_KEY",),
    build=lambda case_dir: _s4_untrusted_human_cosign_files(),
    args=("--keys", "@keyset"),
    records=[
        {"id": "key-declared-human-untrusted", "verdict": "unverifiable",
         "errors": ["E_KEY_UNTRUSTED"]},
        {"id": "key-declared-org-cosigned-untrusted-human", "verdict": "valid",
         "errors": []},
    ],
    notices_absent=("N_NO_HUMAN_SIGNATURE",),
    notes=_S4 + ", S4/H1 (§4.4, §5.3): a container with two declarations of fresh keys. "
    "The first declares a key as human and is signed by that key only: untrusted "
    "(E_KEY_UNTRUSTED, N_SELF_ATTESTED_ROOT_KEY), but it passes the §14.1 structural "
    "group and has no other signature, so it supplies material for a cosignature on "
    "another declaration and governs its key's class. The second declares a key as "
    "organization, self-signed, cosigned by org-1 (trusted) and by the first key: valid. "
    "Its cosignature by the first key is a valid signature by a key declared human (trust "
    "is not part of the test), so N_NO_HUMAN_SIGNATURE is not reported. The Python "
    "verifier read the class of trusted declarations only and reported the notice.",
)


def _s4_revocation_by_owned_key_files() -> dict[str, bytes]:
    revocation = recordlib.key_revocation(
        "human-1",
        reason="retired",
        effective_at=recordlib.T2,
        recorded_at=recordlib.T2,
        signer_name="agent-1",
    )
    return _wrap_internal(recordlib.build_container([revocation], created_at=recordlib.T3))


declare(
    "container",
    "revocation-by-key-owned-by-manifest-key",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_REVOKE_SIGNER",),
    build=lambda case_dir: _s4_revocation_by_owned_key_files(),
    args=("--keys", "@keyset"),
    records=[
        {"id": "key-revoked-human-1-retired", "verdict": "invalid",
         "errors": ["E_KEY_REVOKE_SIGNER"]},
    ],
    notes=_S4 + ", S4/H2 (§9.3, §9.4, §9.5, §5.3): the manifest is signed by human-1 "
    "with created_at T3; the container's only record is a 'retired' revocation of human-1, "
    "effective at T2, made and signed by agent-1, whose keyset declaration human-1 cosigns "
    "as its owner. agent-1 is neither the revoked key nor a human/organization key, so the "
    "revocation is invalid (E_KEY_REVOKE_SIGNER) and revokes nothing: the manifest "
    "signature stays valid and the record pipeline runs. agent-1's declaration supplies "
    "its material whatever the revocation's outcome (its owner cosignature, recorded "
    "before T2, passes §9.4 either way), so the signature is valid, not E_KEY_UNKNOWN. The "
    "Rust verifier evaluated the revocation while it settled agent-1's declaration for "
    "the manifest signature check and kept that provisional E_KEY_UNKNOWN "
    "(N_KEY_UNDECLARED).",
)


_S5 = "S5 (decision 2026-11-18 #20)"
#: Between the recorded_at of org-1's keyset declaration (.002) and that of
#: key-compromised's (.005): a retirement of human-1 from here reaches the owner
#: cosignatures of the keyset declarations recorded at or after it.
_S5_MID = "2026-11-01T00:00:00.005Z"


def _s5_revocation(
    revoked: str,
    *,
    reason: str,
    effective_at: str,
    recorded_at: str,
    signers: Sequence[str],
    record_id: str,
) -> dict[str, Any]:
    record = recordlib.key_revocation(
        revoked,
        reason=reason,
        effective_at=effective_at,
        recorded_at=recorded_at,
        signer_name=signers[0],
        record_id=record_id,
    )
    record["sigs"] = sorted(
        (recordlib.sig_entry(record, name) for name in signers), key=lambda entry: entry["key"]
    )
    return record


def _s5_container(records: Sequence[dict[str, Any]], manifest_signer: str) -> dict[str, bytes]:
    return _wrap_internal(
        recordlib.build_container(
            records, created_at=recordlib.T3, manifest_signers=(manifest_signer,)
        )
    )


def _s5_retire_human_1(recorded_at: str = recordlib.T1) -> dict[str, Any]:
    return _s5_revocation(
        "human-1",
        reason="retired",
        effective_at=_S5_MID,
        recorded_at=recorded_at,
        signers=("org-1",),
        record_id="rev-human-1",
    )



def _s5_cosigned_by_fresh_key(
    record_id: str, key_name: str, cosigner_name: str, recorded_at: str
) -> dict[str, Any]:
    """A fresh key's declaration, self-signed and cosigned by another fresh key."""
    record = derived_declaration(
        record_id=record_id, key_name=key_name, cosigners=(), recorded_at=recorded_at
    )
    unsigned = {name: value for name, value in record.items() if name != "sigs"}
    private, _public, key_id = derived_key(cosigner_name)
    signatures = list(record["sigs"]) + [_derived_signature(private, key_id, unsigned)]
    signatures.sort(key=lambda entry: entry["key"])
    record["sigs"] = signatures
    return record

declare(
    "key-lifecycle",
    "container-revocation-reaches-keyset-declaration",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNKNOWN",),
    notices=("N_KEY_UNDECLARED",),
    build=lambda case_dir: _s5_container(
        [
            _s5_retire_human_1(),
            record_signed_by("program-1", "note-program-1", recorded_at=recordlib.T2),
        ],
        "org-1",
    ),
    args=("--keys", "@keyset"),
    records=[
        {"id": "rev-human-1", "verdict": "valid", "errors": []},
        {"id": "note-program-1", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
    ],
    notes=_S5 + ", S5/X1 (§9.4, §5.3): the container retires human-1 from "
    "2026-11-01T00:00:00.005Z, signed by org-1 (valid). program-1's keyset declaration is "
    "cosigned by its owner human-1 at .008, after that time, so the cosignature fails §9.4 "
    "and the declaration supplies no material: a note signed by program-1 is unverifiable "
    "E_KEY_UNKNOWN (N_KEY_UNDECLARED). The revocation is in the container and the "
    "declaration in the keyset; §9.4 collects the revocations of the whole verification "
    "context, and the keyset is part of it. The Python verifier judged the keyset on its "
    "own and found the note valid.",
)

declare(
    "container",
    "container-revocation-removes-keyset-manifest-material",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNKNOWN",),
    build=lambda case_dir: _s5_container([_s5_retire_human_1()], "program-1"),
    args=("--keys", "@keyset"),
    records=[{"id": "rev-human-1", "verdict": "valid", "errors": []}],
    notes=_S5 + ", S5/X1 (§9.4, §5.3, §11.3): as "
    "key-lifecycle/container-revocation-reaches-keyset-declaration, with the manifest "
    "signed by program-1 and no other record. The container's valid revocation of human-1 "
    "makes program-1's keyset declaration supply no material, also for the manifest "
    "signature: E_KEY_UNKNOWN at step (5), the record pipeline still runs. The Python "
    "verifier took the manifest key from the keyset judged on its own and found the "
    "container valid.",
)

declare(
    "key-lifecycle",
    "revocation-judged-before-later-owner-revocation",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _s5_container(
        [
            _s5_revocation(
                "program-1",
                reason="retired",
                effective_at=recordlib.T1,
                recorded_at=recordlib.T1,
                signers=("program-1",),
                record_id="rev-program-1",
            ),
            _s5_retire_human_1(recorded_at=recordlib.T2),
        ],
        "org-1",
    ),
    args=("--keys", "@keyset"),
    records=[
        {"id": "rev-program-1", "verdict": "valid", "errors": []},
        {"id": "rev-human-1", "verdict": "valid", "errors": []},
    ],
    notes=_S5 + ", S5/X2 (§9.5, decided by principle): program-1 retires itself at T1 "
    "(valid: the revoked key signs a retired revocation). Later, at T2, org-1 retires "
    "human-1 from 2026-11-01T00:00:00.005Z, which takes the material of program-1's keyset "
    "declaration (owner cosignature at .008). §9.5 judges the first revocation against the "
    "key state of the revocations ordered before it, the material included: the later "
    "revocation is ignored, program-1 has its material and both revocations are valid. "
    "Without the cutoff on the material, the first would be E_KEY_UNKNOWN; the Rust "
    "verifier gave that.",
)

declare(
    "key-lifecycle",
    "revocation-signer-material-from-earlier-world",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _s5_container(
        [
            _s5_revocation(
                "human-1",
                reason="retired",
                effective_at=recordlib.T2,
                recorded_at=recordlib.T2,
                signers=("human-1", "key-new"),
                record_id="rev-0",
            ),
            _s5_revocation(
                "human-1",
                reason="other",
                effective_at=recordlib.T3,
                recorded_at=recordlib.T3,
                signers=("key-new",),
                record_id="rev-1",
            ),
        ],
        "org-1",
    ),
    args=("--keys", "@keyset"),
    records=[
        {"id": "rev-0", "verdict": "valid", "errors": []},
        {"id": "rev-1", "verdict": "valid", "errors": []},
    ],
    notes=_S5 + ", S5/X2 (§9.4, §9.5): human-1 retires itself from T2, cosigned by "
    "key-new; key-new then revokes human-1 ('other') at T3, alone. key-new's keyset "
    "declaration is cosigned by its owner key-old, whose keyset declaration human-1 "
    "cosigned at .003, before T2: key-new keeps its material whatever the revocations do, "
    "so both revocations are valid (key-new is declared human). The Rust verifier found "
    "the second E_KEY_UNKNOWN: deciding whether the first revocation was valid, it "
    "needed key-new's material while that material's admission was still being decided, "
    "and kept the cycle guard's provisional answer. S5-FIX1: in the Rust verifier this "
    "case is pinned jointly by two mechanisms, the revocation ladder and the rule that a "
    "provisional answer is not memoised; turning off either one alone leaves it valid, "
    "turning off both (the ladder faithfully, together with the memo rule) makes rev-1 "
    "E_KEY_UNKNOWN.",
)

declare(
    "key-lifecycle",
    "trust-not-handed-on-after-container-revocation",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNKNOWN", "E_KEY_UNTRUSTED"),
    notices=("N_KEY_UNDECLARED", "N_SELF_ATTESTED_ROOT_KEY"),
    build=lambda case_dir: _s5_container(
        [
            _s5_retire_human_1(),
            derived_declaration(
                record_id="decl-fresh",
                key_name="s5-fresh",
                cosigners=("key-compromised",),
                recorded_at=recordlib.T2,
            ),
            derived_declaration(
                record_id="decl-fresh-again",
                key_name="s5-fresh",
                cosigners=(),
                recorded_at=recordlib.T3,
            ),
        ],
        "org-1",
    ),
    args=("--keys", "@keyset"),
    records=[
        {"id": "rev-human-1", "verdict": "valid", "errors": []},
        {"id": "decl-fresh", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "decl-fresh-again", "verdict": "unverifiable", "errors": ["E_KEY_UNTRUSTED"]},
    ],
    notes=_S5 + ", S5/X3 (§5.3, §9.1 rule 4): the container retires human-1 from "
    "2026-11-01T00:00:00.005Z, which takes the material of key-compromised's keyset "
    "declaration (owner cosignature at .005). A fresh key is declared human twice: first "
    "cosigned by key-compromised (E_KEY_UNKNOWN, N_KEY_UNDECLARED), then self-signed only. "
    "The first declaration is not semantically valid, so it establishes no trust, and "
    "the second is not 'already trusted' through it: E_KEY_UNTRUSTED with "
    "N_SELF_ATTESTED_ROOT_KEY. The Rust verifier built its trust closure on the signature "
    "equations alone and found the second declaration valid.",
)

declare(
    "key-lifecycle",
    "untrusted-declaration-governs-no-window-after-container-revocation",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNKNOWN", "E_KEY_UNTRUSTED"),
    notices=("N_KEY_UNDECLARED", "N_SELF_ATTESTED_ROOT_KEY"),
    build=lambda case_dir: _s5_container(
        [
            _s5_retire_human_1(),
            derived_declaration(
                record_id="decl-fresh-early",
                key_name="s5-fresh-window",
                cosigners=(),
                valid_from=recordlib.T3,
                recorded_at=recordlib.T1,
            ),
            derived_declaration(
                record_id="decl-fresh",
                key_name="s5-fresh-window",
                cosigners=("key-compromised",),
                recorded_at=recordlib.T2,
            ),
        ],
        "org-1",
    ),
    args=("--keys", "@keyset"),
    records=[
        {"id": "rev-human-1", "verdict": "valid", "errors": []},
        {"id": "decl-fresh-early", "verdict": "unverifiable", "errors": ["E_KEY_UNTRUSTED"]},
        {"id": "decl-fresh", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
    ],
    notes=_S5 + ", S5/X3 (§5.3: declarations that are not semantically valid never govern "
    "the window): as trust-not-handed-on-after-container-revocation, the container retires "
    "human-1 and so takes the material of key-compromised's keyset declaration. A fresh key "
    "is declared human first self-signed only, valid from 2026-11-04T09:10:11.012Z and "
    "recorded before that, then cosigned by key-compromised. The second declaration is not "
    "semantically valid (E_KEY_UNKNOWN), so the first is untrusted (E_KEY_UNTRUSTED, "
    "N_SELF_ATTESTED_ROOT_KEY) and governs no window: neither declaration's self-signature "
    "is outside a window. The Rust verifier took the window from the trust closure on the "
    "signature equations, in which the first declaration was trusted through the second, "
    "and reported E_KEY_EXPIRED for both.",
)

declare(
    "key-lifecycle",
    "mutual-trust-not-kept-from-earlier-world",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNKNOWN", "E_KEY_UNTRUSTED"),
    notices=("N_KEY_UNDECLARED", "N_SELF_ATTESTED_ROOT_KEY"),
    build=lambda case_dir: _s5_container(
        [
            _s5_retire_human_1(),
            derived_declaration(
                record_id="decl-x-self",
                key_name="s5-mutual-x",
                cosigners=(),
                recorded_at=recordlib.T0,
            ),
            derived_declaration(
                record_id="decl-x",
                key_name="s5-mutual-x",
                cosigners=("key-compromised",),
                recorded_at=recordlib.T1,
            ),
            _s5_cosigned_by_fresh_key("decl-y-by-x", "s5-mutual-y", "s5-mutual-x", recordlib.T2),
            derived_declaration(
                record_id="decl-y-self",
                key_name="s5-mutual-y",
                cosigners=(),
                recorded_at=recordlib.T3,
            ),
        ],
        "org-1",
    ),
    args=("--keys", "@keyset"),
    records=[
        {"id": "rev-human-1", "verdict": "valid", "errors": []},
        {"id": "decl-x-self", "verdict": "unverifiable", "errors": ["E_KEY_UNTRUSTED"]},
        {"id": "decl-x", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "decl-y-by-x", "verdict": "unverifiable", "errors": ["E_KEY_UNTRUSTED"]},
        {"id": "decl-y-self", "verdict": "unverifiable", "errors": ["E_KEY_UNTRUSTED"]},
    ],
    notes=_S5 + ", S5/X2 (§9.5, §5.3 least fixed point): before the container's revocation "
    "is decided, key-compromised trusts a fresh key X (decl-x), X trusts a fresh key Y "
    "(decl-y-by-x, X's material from its self-signed decl-x-self) and decl-y-self is "
    "already trusted through it. The revocation retires human-1, which takes the material "
    "of key-compromised's keyset declaration; in that world decl-x is E_KEY_UNKNOWN and X "
    "is untrusted, and Y's two declarations only vouch for each other, so both are "
    "E_KEY_UNTRUSTED. Each world of the §9.5 ladder is judged from no outcomes at all; a "
    "world that started from the previous world's outcomes kept Y trusted through the "
    "cycle.",
)

declare(
    "container",
    "symlink-mode-dos-host-readable-entry",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ENTRY",),
    notices_absent=("N_READABLE_PRESENT",),
    build=lambda case_dir: {
        "container.zip": _zip_standard(extra=(("readable/link", b"x", 0, _SYMLINK_ATTR),))[0]
    },
    records=[],
    notes=_S5 + ", S5/Z (§11.9, decided by principle): as "
    "container/readable-symlink-entry, with the readable/ entry's 'version made by' naming "
    "MS-DOS (host 0) instead of Unix. Its external attributes still carry the Unix "
    "symbolic-link mode, so it is a symbolic link: E_CONTAINER_ENTRY, and no readable/ "
    "entry passed its checks (no N_READABLE_PRESENT). The Rust verifier took only a Unix "
    "host's mode for a link and found the container valid.",
)

declare(
    "container",
    "symlink-mode-dos-host-records-entry",
    "container",
    "container.zip",
    "invalid",
    errors=("E_CONTAINER_ENTRY",),
    build=lambda case_dir: {
        "container.zip": _zip_standard(
            extra=(("records/link.json", b"x", 0, _SYMLINK_ATTR),)
        )[0]
    },
    records=[],
    notes=_S5 + ", S5/Z (§11.9, decided by principle): a records/ entry whose external "
    "attributes carry the Unix symbolic-link mode and whose 'version made by' names MS-DOS "
    "(host 0) is a symbolic link: E_CONTAINER_ENTRY at step (1), before any member is "
    "read. The Rust verifier read it as a regular file and reported "
    "E_MANIFEST_RECORD_EXTRA.",
)


# ---------------------------------------------------------------------------
# S5-FIX1 (decision 2026-11-19 #7 (10:20)): the first revision of the S5 round
# ---------------------------------------------------------------------------

_S5F = "S5-FIX1 (decision 2026-11-19 #7 (10:20))"
#: S5-FIX3 (decision 2026-11-21 #3, decided by principle, ratified by 2026-12-06 #1 ②): the third
#: revision of the S5 round (§5.3 alternating fixed point). The expectations of seven
#: S5-FIX1 / S5-FIX2 vectors change; each says so in its notes.
_S5F3 = "S5-FIX3 (decision 2026-11-21 #3)"
_S5F_E5 = "2026-11-01T00:00:00.005Z"
_S5F_E8 = "2026-11-01T00:00:00.008Z"


class _S5FreshKey:
    """A synthetic key that is not in vectors/keys/, usable by name through recordlib."""

    def __init__(self, name: str, key_type: str) -> None:
        private, public, key_id = derived_key("s5-fix1/" + name)
        self.name = name
        self.private_key = private
        self.public_raw = public
        self.key_id = key_id
        self.key_type = key_type

    def sign(self, message: bytes) -> bytes:
        return keyutil.sign(self.private_key, message)

    def public_b64url(self) -> str:
        return keyutil.b64url_encode(self.public_raw)


for _s5f_name, _s5f_type in (
    ("s5f-fa", "program"),
    ("s5f-f1", "human"),
    ("s5f-f2", "human"),
    ("s5f-f3", "organization"),
    ("s5f-f4", "human"),
    ("s5f-g2", "human"),
    ("s5f-g3", "organization"),
):
    recordlib._KEY_CACHE[_s5f_name] = _S5FreshKey(_s5f_name, _s5f_type)


def _s5f_container(
    records: Sequence[dict[str, Any]], manifest_signer: str = "human-1"
) -> dict[str, bytes]:
    return _wrap_internal(
        recordlib.build_container(
            records, created_at=recordlib.T5, manifest_signers=(manifest_signer,)
        )
    )


def _s5f_keyset_window_files(keyset_until: str, container_until: str) -> dict[str, bytes]:
    """S5-FIX1/K: the keyset declaration of s5f-fa loses its material, a container one remains."""
    keyset_declaration = recordlib.key_declaration(
        "s5f-fa",
        record_id="keyset-declaration-fa",
        recorded_at=_S5F_E8,
        owner="human-1",
        cosigners=("human-1",),
        valid_until=keyset_until,
    )
    container_declaration = recordlib.key_declaration(
        "s5f-fa",
        record_id="container-declaration-fa",
        recorded_at=recordlib.T0,
        owner="org-1",
        cosigners=("org-1",),
        valid_until=container_until,
    )
    files = _keyset_without()
    files["keyset/x-keyset-declaration-fa.json"] = recordlib.canonical_file(keyset_declaration)
    files.update(
        _s5f_container(
            [
                _s5_retire_human_1(),
                container_declaration,
                record_signed_by("s5f-fa", "note-fa", recorded_at=recordlib.T3),
            ],
            "org-1",
        )
    )
    return files


declare(
    "key-lifecycle",
    "keyset-window-kept-against-wider-container-window",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_EXPIRED",),
    notices=("N_KEY_TOFU",),
    build=lambda case_dir: _s5f_keyset_window_files(recordlib.T1, recordlib.T4),
    args=("--keys", "keyset"),
    records=[
        {"id": "rev-human-1", "verdict": "valid", "errors": []},
        {"id": "container-declaration-fa", "verdict": "valid", "errors": []},
        {"id": "note-fa", "verdict": "invalid", "errors": ["E_KEY_EXPIRED"]},
    ],
    notes=_S5F + ", S5-FIX1/K (§5.3 S1, §9.4; decided by principle): the keyset declares "
    "program key s5f-fa with valid_until T1, cosigned by its owner human-1 at .008; the "
    "container retires human-1 from .005, so that declaration supplies no material (S5/X1). "
    "A container declaration of s5f-fa (owner org-1, valid_until T4) supplies it, and a note "
    "signed by s5f-fa at T3 is checked against that material (N_KEY_TOFU: the key is accepted "
    "through the context) but under the keyset declaration's window: E_KEY_EXPIRED. The "
    "keyset declaration governs the key's window whatever its own outcome; the container "
    "declaration never takes it over. The Python verifier let the container declaration "
    "govern and found the note valid.",
)

declare(
    "key-lifecycle",
    "keyset-window-kept-against-narrower-container-window",
    "container",
    "container",
    "valid",
    notices=("N_KEY_TOFU",),
    build=lambda case_dir: _s5f_keyset_window_files(recordlib.T4, recordlib.T1),
    args=("--keys", "keyset"),
    records=[
        {"id": "rev-human-1", "verdict": "valid", "errors": []},
        {"id": "container-declaration-fa", "verdict": "valid", "errors": []},
        {"id": "note-fa", "verdict": "valid", "errors": []},
    ],
    notes=_S5F + ", S5-FIX1/K: as "
    "key-lifecycle/keyset-window-kept-against-wider-container-window with the two windows "
    "exchanged: the keyset declaration's window ends at T4 and the container declaration's "
    "at T1. The note at T3 is inside the keyset declaration's window, which governs: valid. "
    "The Python verifier took the container declaration's window and reported E_KEY_EXPIRED.",
)


def _s5f_keyset_receipt_files(with_note: bool) -> dict[str, bytes]:
    """S5-FIX1/X: a receipt over the container's manifest rescues a keyset cosignature."""
    effective_at = "2026-12-01T00:00:00.000Z"
    records = [
        recordlib.key_revocation(
            "human-1",
            reason="key-compromise",
            effective_at=effective_at,
            recorded_at=effective_at,
            signer_name="org-1",
            record_id="rev-human-1-compromise",
        )
    ]
    if with_note:
        records.append(
            record_signed_by(
                "program-1", "note-program-1", recorded_at="2027-01-01T00:00:00.000Z"
            )
        )
    files = recordlib.build_container(records, level="L2", created_at=recordlib.T0)
    manifest_value = parse(files["manifest.json"])
    digest_value = recordlib.manifest_digest(canonical(manifest_value))
    imprint = bytes.fromhex(digest_value[len("sha256:") :])
    files, digest_value = _seal_with_timestamps(
        files, manifest_value, [("signatures/timestamp-1.tsr", _crafted_tsr(imprint), None)]
    )
    signers = ("org-1",) if with_note else ("program-1",)
    sigfile = parse(files["signatures/manifest.sig.json"])
    sigfile["signatures"] = recordlib.manifest_sigfile(digest_value, signers)["signatures"]
    files["signatures/manifest.sig.json"] = canonical(sigfile)
    return {**wrap(files), TSA_CERT_NAME: TSA_CERT()}


declare(
    "key-lifecycle",
    "receipt-rescues-keyset-owner-cosignature",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _s5f_keyset_receipt_files(True),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    records=[
        {"id": "rev-human-1-compromise", "verdict": "valid", "errors": []},
        {"id": "note-program-1", "verdict": "valid", "errors": []},
    ],
    notes=_S5F + ", S5-FIX1/X (§9.4; decided by principle): the container compromises "
    "human-1 from 2026-12-01 and carries a trusted receipt whose genTime is 2026-11-01. "
    "program-1's keyset declaration is cosigned by its owner human-1; under §9.4 the "
    "receipt rescues that cosignature exactly as it rescues a container record's, so the "
    "declaration keeps its material and a note signed by program-1 is valid. The Python "
    "verifier judged the keyset without the container's receipts and reported the note "
    "E_KEY_UNKNOWN.",
)

declare(
    "container",
    "receipt-rescues-keyset-manifest-material",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _s5f_keyset_receipt_files(False),
    args=("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME),
    records=[{"id": "rev-human-1-compromise", "verdict": "valid", "errors": []}],
    notes=_S5F + ", S5-FIX1/X: as key-lifecycle/receipt-rescues-keyset-owner-cosignature "
    "with the manifest signed by program-1 and no note: the receipt rescues the owner "
    "cosignature of program-1's keyset declaration, which therefore supplies the manifest "
    "signature's material. The Python verifier reported E_KEY_UNKNOWN at step (5).",
)


def _s5f_keyset_revocation_signer_files() -> dict[str, bytes]:
    """S5-FIX1/X: a keyset revocation signed by a key that only the container declares."""
    revocation = _s5_revocation(
        "program-1",
        reason="retired",
        effective_at=recordlib.T1,
        recorded_at=recordlib.T1,
        signers=("s5f-f1",),
        record_id="keyset-rev-program-1",
    )
    files = _keyset_without()
    files["keyset/x-keyset-rev-program-1.json"] = recordlib.canonical_file(revocation)
    files.update(
        _s5f_container(
            [
                recordlib.key_declaration(
                    "s5f-f1",
                    record_id="declaration-f1",
                    recorded_at=recordlib.T0,
                    cosigners=("org-1",),
                ),
                record_signed_by("program-1", "note-program-1", recorded_at=recordlib.T2),
            ]
        )
    )
    return files


declare(
    "key-lifecycle",
    "keyset-revocation-signed-by-container-declared-key",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_REVOKED",),
    build=lambda case_dir: _s5f_keyset_revocation_signer_files(),
    args=("--keys", "keyset"),
    records=[
        {"id": "declaration-f1", "verdict": "valid", "errors": []},
        {"id": "note-program-1", "verdict": "invalid", "errors": ["E_KEY_REVOKED"]},
    ],
    notes=_S5F + ", S5-FIX1/X (§9.4, §5.3): the keyset carries a retirement of program-1 "
    "from T1 signed by human key s5f-f1, which only the container declares (cosigned by "
    "org-1). The keyset is judged in the whole verification context, so the container's "
    "declaration supplies the material of that signature, the revocation is valid and a "
    "note signed by program-1 at T2 is E_KEY_REVOKED. The Python verifier judged the "
    "keyset without the container's declarations and found the note valid.",
)


def _s5f_rotation_only_compromise_files() -> dict[str, bytes]:
    """S5-FIX1/R: a key-compromise revocation signed only by a key with rotation material."""
    return _s5f_container(
        [
            key_rotation(
                record_id="rot-human-1-g2",
                old_name="human-1",
                new_name="s5f-g2",
                signers=("human-1", "s5f-g2"),
                recorded_at=recordlib.T1,
            ),
            _s5_revocation(
                "s5f-g2",
                reason="key-compromise",
                effective_at=recordlib.T2,
                recorded_at=recordlib.T2,
                signers=("s5f-g2",),
                record_id="rev-g2-compromise",
            ),
        ]
    )


declare(
    "key-lifecycle",
    "compromise-revocation-by-rotation-material-key",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_REVOKE_SIGNER",),
    build=lambda case_dir: _s5f_rotation_only_compromise_files(),
    args=("--keys", "@keyset"),
    records=[
        {"id": "rot-human-1-g2", "verdict": "valid", "errors": []},
        {"id": "rev-g2-compromise", "verdict": "invalid", "errors": ["E_KEY_REVOKE_SIGNER"]},
    ],
    notes=_S5F + ", S5-FIX1/R (§9.3, §9.2 rule 4): human-1 rotates to the fresh key s5f-g2 "
    "(valid; s5f-g2 has the rotation's material and no declaration). A key-compromise "
    "revocation of s5f-g2 signed only by s5f-g2 needs a signature by a key declared human "
    "or organization; rotation material names no class, so it is E_KEY_REVOKE_SIGNER. The "
    "Rust verifier took the rotation's actor.type for the key's class and found the "
    "revocation valid. Decided by principle (the retired / other half extends decision "
    "2026-11-19 #7 ⑤; S5-FIX3 corrects the provenance, review B low 4 of S5-FIX2).",
)


def _s5f_l3_witness_files() -> dict[str, bytes]:
    """S5/X2 (L3): a cosignature whose key has rotation material only, from an expired key."""
    rotation = key_rotation(
        record_id="rot-f3-g3",
        old_name="s5f-f3",
        new_name="s5f-g3",
        signers=("s5f-f3", "s5f-g3"),
        recorded_at=recordlib.T3,
    )
    return _s5f_container(
        [
            recordlib.key_declaration(
                "s5f-f2", record_id="decl-f2-a", recorded_at=recordlib.T0, cosigners=("s5f-g3",)
            ),
            recordlib.key_declaration(
                "s5f-f3",
                record_id="decl-f3",
                recorded_at=_S5F_E5,
                cosigners=("s5f-f2",),
                valid_until=recordlib.T1,
            ),
            rotation,
            recordlib.key_declaration(
                "s5f-f2", record_id="decl-f2-b", recorded_at=recordlib.T4, cosigners=("human-1",)
            ),
        ]
    )


declare(
    "key-lifecycle",
    "rotation-material-from-expired-key-not-memoised",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_EXPIRED", "E_KEY_UNKNOWN"),
    build=lambda case_dir: _s5f_l3_witness_files(),
    args=("--keys", "@keyset"),
    records=[
        {"id": "decl-f2-a", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "decl-f3", "verdict": "valid", "errors": []},
        {"id": "rot-f3-g3", "verdict": "invalid", "errors": ["E_KEY_EXPIRED"]},
        {"id": "decl-f2-b", "verdict": "valid", "errors": []},
    ],
    notes=_S5F + ", S5/X2 (the provisional answers of a cycle guard are not memoised; "
    "review A medium 1): s5f-f2 is trusted through decl-f2-b (cosigned by human-1). decl-f3 "
    "is cosigned by s5f-f2 and is s5f-f3's only declaration, valid_until T1. The rotation "
    "of s5f-f3 to s5f-g3 at T3 is therefore E_KEY_EXPIRED, s5f-g3 gets no material, and "
    "decl-f2-a, cosigned by s5f-g3, is E_KEY_UNKNOWN. Deciding decl-f3's admission "
    "evaluates the rotation, which needs decl-f2-a, which needs the rotation: the Rust "
    "verifier memoised the cycle guard's provisional answer there and found the rotation "
    "and decl-f2-a valid (S5's H1 without that guard, review A's L3 witness). Since "
    "S5-FIX3/W every computation starts from no outcome and judges each record against the "
    "outcome of the pass before, so H1 has no admission memo or cycle guard any more; the "
    "case pins that a pass never reads a provisional answer.",
)


def _s5f_x3b_witness_files() -> dict[str, bytes]:
    """S5/X3 (X3b): admissions settled again under the windows of the refined closure."""
    return _s5f_container(
        [
            recordlib.key_declaration(
                "s5f-f3", record_id="decl-f3-a", recorded_at=recordlib.T0, valid_until=recordlib.T1
            ),
            recordlib.key_declaration(
                "s5f-f3",
                record_id="decl-f3-b",
                recorded_at=recordlib.T2,
                cosigners=("s5f-f1", "s5f-f4"),
                valid_until=recordlib.T0,
            ),
            recordlib.key_declaration(
                "s5f-f2",
                record_id="decl-f2",
                recorded_at=recordlib.T2,
                cosigners=("org-1", "s5f-f3"),
                valid_until=recordlib.T2,
            ),
            recordlib.key_declaration(
                "s5f-f1",
                record_id="decl-f1",
                recorded_at=recordlib.T4,
                cosigners=("s5f-f2",),
                valid_from=recordlib.T2,
            ),
        ]
    )


declare(
    "key-lifecycle",
    "admission-settled-again-under-refined-windows",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_EXPIRED", "E_KEY_UNKNOWN", "E_KEY_UNTRUSTED"),
    build=lambda case_dir: _s5f_x3b_witness_files(),
    args=("--keys", "@keyset"),
    records=[
        {"id": "decl-f3-a", "verdict": "unverifiable", "errors": ["E_KEY_UNTRUSTED"]},
        {"id": "decl-f3-b", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "decl-f2", "verdict": "valid", "errors": []},
        {"id": "decl-f1", "verdict": "invalid", "errors": ["E_KEY_EXPIRED"]},
    ],
    notes=_S5F + ", S5/X3 and S5-FIX1/W (§5.3; review A medium 3): decl-f3-a is s5f-f3's "
    "earliest declaration (valid_until T1) but only self-signed, so untrusted; decl-f3-b has "
    "a cosignature by a key no record declares (E_KEY_UNKNOWN). Neither is semantically "
    "valid, so s5f-f3 has no window and its cosignature on decl-f2 at T2 passes: decl-f2 "
    "(valid_until T2, cosigned by org-1) is valid. From the empty window hypothesis decl-f1 "
    "is valid too; under the next hypothesis s5f-f2's window is decl-f2's, which ends at "
    "T2, so s5f-f2's cosignature on decl-f1 at T4 fails §9.4 (E_KEY_EXPIRED), and that "
    "hypothesis is confirmed. Stopping after the first outcome, without settling the "
    "admissions again under its windows, leaves decl-f1 valid. S5-FIX2/W tries every window "
    "choice (twelve here) and finds that state the only consistent one; the outcome is "
    "unchanged.",
)


def _s5f_window_unique_state_files() -> dict[str, bytes]:
    """S5-FIX1/W: the one consistent state of a window/trust dependency."""
    return _s5f_container(
        [
            recordlib.key_declaration(
                "s5f-f4",
                record_id="decl-f4",
                recorded_at=recordlib.T1,
                cosigners=("human-1", "s5f-f2"),
                valid_until=recordlib.T2,
            ),
            recordlib.key_declaration(
                "s5f-f2", record_id="decl-f2-a", recorded_at=recordlib.T1, cosigners=("org-1", "s5f-f4")
            ),
            recordlib.key_declaration(
                "s5f-f2", record_id="decl-f2-b", recorded_at=recordlib.T2, valid_from=recordlib.T4
            ),
        ]
    )


declare(
    "key-lifecycle",
    "window-hypothesis-consistent-state",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNKNOWN",),
    notices=("N_KEY_UNDECLARED",),
    build=lambda case_dir: _s5f_window_unique_state_files(),
    args=("--keys", "@keyset"),
    records=[
        {"id": "decl-f4", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "decl-f2-a", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "decl-f2-b", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
    ],
    notes=_S5F + ", S5-FIX1/W (§5.3; decided by principle; review A high 3): decl-f4 "
    "(valid_until T2, cosigned by human-1 and s5f-f2 at T1) and decl-f2-a (no window, "
    "cosigned by org-1 and s5f-f4 at T1) depend on each other's windows; decl-f2-b "
    "(valid_from T4, self-signed only) is trusted through decl-f2-a. From the empty window "
    "hypothesis all three are semantically valid; under their windows (s5f-f2's governed by "
    "decl-f2-a, the earliest, which has none) they stay so: a consistent state, and the "
    "result. Every record is valid. The Rust verifier iterated from the closure on the "
    "equations down to a bound of 2n+3 refinements, oscillated, and kept the last phase "
    "(decl-f2-a E_KEY_UNKNOWN); with 2n+4 it gave this outcome. S5-FIX2/W tries every "
    "window choice (four here) and finds this state the only consistent one; the outcome is "
    "unchanged. " + _S5F3 + ", S5-FIX3/W (§5.3; decided, its code by principle): the state is the only "
    "consistent one, but only a case analysis over the windows finds it; the alternating "
    "fixed point does not decide s5f-f2's and s5f-f4's windows, so the three declarations "
    "stay undecided (E_KEY_UNKNOWN: a signature whose key's window is undecided at its "
    "instant, or a cosignature whose key has no material). Fail closed; the expectation "
    "changed from all three valid.",
)


def _s5f_window_cycle_files(manifest_signer: str = "human-1") -> dict[str, bytes]:
    """S5-FIX1/W: windows and trust that only undo each other leave the declarations undecided."""
    return _s5f_container(
        [
            recordlib.key_declaration(
                "s5f-f4", record_id="decl-f4-a", recorded_at=recordlib.T2, valid_until=recordlib.T3
            ),
            recordlib.key_declaration(
                "s5f-f1", record_id="decl-f1", recorded_at=recordlib.T4, cosigners=("org-1", "s5f-f4")
            ),
            recordlib.key_declaration(
                "s5f-f4", record_id="decl-f4-b", recorded_at=recordlib.T4, cosigners=("s5f-f1",)
            ),
        ],
        manifest_signer,
    )


declare(
    "key-lifecycle",
    "window-hypothesis-cycle-fails-closed",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNKNOWN", "E_KEY_UNTRUSTED"),
    notices=("N_SELF_ATTESTED_ROOT_KEY",),
    build=lambda case_dir: _s5f_window_cycle_files(),
    args=("--keys", "@keyset"),
    records=[
        {"id": "decl-f4-a", "verdict": "unverifiable", "errors": ["E_KEY_UNTRUSTED"]},
        {"id": "decl-f1", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "decl-f4-b", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
    ],
    notes=_S5F + ", S5-FIX1/W (§5.3; decided by principle; review A high 3, the NO-FP "
    "family): from the empty window hypothesis all three declarations are semantically "
    "valid (decl-f1 through org-1, decl-f4-b through s5f-f1, decl-f4-a as a duplicate of a "
    "trusted key). Under their windows s5f-f4's window is decl-f4-a's, ending at T3, so "
    "s5f-f4's cosignature on decl-f1 at T4 fails §9.4, decl-f1 and then decl-f4-b and "
    "decl-f4-a lose trust: the empty hypothesis again. The two hypotheses form a cycle, so "
    "the three declarations are undecided: no material, no window, no trust (fail closed). "
    "decl-f1 and decl-f4-b then have a cosignature with no material (E_KEY_UNKNOWN), and "
    "decl-f4-a is an untrusted self-signed declaration. The Rust verifier stopped at a bound "
    "of 2n+3 refinements, and the Python verifier at a bound of passes, each at a different "
    "phase. S5-FIX2/W tries every window choice (no window or decl-f4-a's for s5f-f4): "
    "neither is consistent, and the three declarations, valid in some but not all of the "
    "settled outcomes, are undecided; the outcome is unchanged. " + _S5F3 + ", S5-FIX3/W "
    "(§5.3; decided, its code by principle): there is no cycle any more (each computation of the "
    "alternating fixed point is a least fixed point and each round only narrows); the "
    "fixed point leaves the three declarations undecided, with the same outcome.",
)


declare(
    "container",
    "manifest-signer-from-undecided-declaration",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNKNOWN", "E_KEY_UNTRUSTED"),
    notices=("N_SELF_ATTESTED_ROOT_KEY",),
    build=lambda case_dir: _s5f_window_cycle_files("s5f-f4"),
    args=("--keys", "@keyset"),
    expected_container={"errors": ["E_KEY_UNKNOWN"]},
    records=[
        {"id": "decl-f4-a", "verdict": "unverifiable", "errors": ["E_KEY_UNTRUSTED"]},
        {"id": "decl-f1", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "decl-f4-b", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
    ],
    notes=_S5F + ", S5-FIX1/W (§5.3, §11.3; decided by principle): the records of "
    "key-lifecycle/window-hypothesis-cycle-fails-closed, with the manifest signed by s5f-f4. "
    "The window search leaves both declarations of s5f-f4 undecided, and an undecided "
    "declaration supplies no material, the material for the manifest signature included: "
    "the manifest signature's key is unknown (E_KEY_UNKNOWN at step (5)). decl-f4-a is "
    "signed by its subject key only, so the Python verifier, which withheld only "
    "declarations with a failed cosignature, took its material and passed the manifest "
    "signature. Under S5-FIX2/W the same three declarations are undecided; the outcome is "
    "unchanged.",
)


def _s5f_undecided_cosigned_files() -> dict[str, bytes]:
    """S5-FIX1/W: an undecided declaration is untrusted even with a trusted cosigner."""
    return _s5f_container(
        [
            recordlib.key_declaration(
                "s5f-f1",
                record_id="decl-f1-early",
                recorded_at=recordlib.T2,
                valid_until=recordlib.T0,
                cosigners=("s5f-f4",),
            ),
            recordlib.key_declaration(
                "s5f-f1", record_id="decl-f1-trusted", recorded_at=recordlib.T4, cosigners=("human-1",)
            ),
            recordlib.key_declaration(
                "s5f-f4", record_id="decl-f4", recorded_at=recordlib.T4, cosigners=("org-1", "s5f-f1")
            ),
        ],
        "org-1",
    )


declare(
    "key-lifecycle",
    "undecided-declaration-with-trusted-cosigner",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNKNOWN",),
    notices=("N_KEY_UNDECLARED",),
    build=lambda case_dir: _s5f_undecided_cosigned_files(),
    args=("--keys", "@keyset"),
    records=[
        {"id": "decl-f1-early", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "decl-f1-trusted", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "decl-f4", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
    ],
    notes=_S5F + ", S5-FIX1/W (§5.3; decided by principle; scc_12 s00133 of the directed "
    "corpus): decl-f1-early is s5f-f1's earliest declaration (valid_until T0) and is "
    "cosigned by s5f-f4; decl-f4 (T4) is cosigned by org-1 and by s5f-f1. With decl-f1-early "
    "in the window hypothesis, s5f-f1's window ends at T0, so its cosignature on decl-f4 "
    "fails §9.4, s5f-f4 gets no material and decl-f1-early loses its cosignature: the "
    "hypothesis without it comes back, and the two hypotheses form a cycle. decl-f1-early "
    "and decl-f4 are undecided: no material, no window, no trust. decl-f4 is reported as an "
    "untrusted declaration (E_KEY_UNTRUSTED) although org-1 cosigns it; decl-f1-early has a "
    "cosignature without material (E_KEY_UNKNOWN); decl-f1-trusted (cosigned by human-1) is "
    "valid. S5-FIX2/W tries every window choice (no window or decl-f1-early's for s5f-f1): "
    "neither is consistent; decl-f1-early and decl-f4 are valid in some but not all of the "
    "settled outcomes and are undecided, while decl-f1-trusted is valid in all of them and "
    "keeps its trust; the outcome is unchanged. " + _S5F3 + ", S5-FIX3/W (§5.3; decided, its code by principle): there is no consistent state (decl-f1-early valid needs s5f-f4's material, "
    "which needs s5f-f1's cosignature on decl-f4 at T4 inside s5f-f1's window, which holds "
    "only when decl-f1-early is not valid). s5f-f1 may take decl-f1-early's window or none, "
    "and decl-f1-trusted's own signature at T4 is inside one but not the other: undecided, "
    "like the cosignatures that decl-f1-early and decl-f4 depend on. All three are "
    "E_KEY_UNKNOWN; the S5-FIX2 outcome kept decl-f1-trusted valid only by leaving "
    "decl-f1-early out altogether. The expectation changed (decl-f1-trusted valid and decl-f4 "
    "E_KEY_UNTRUSTED before).",
)


def _s5f_provisional_component_files() -> dict[str, bytes]:
    """S5-FIX1: a component of cosigning declarations whose member was left provisional."""
    return _s5f_container(
        [
            recordlib.key_declaration("s5f-f3", record_id="decl-f3", recorded_at=recordlib.T0),
            key_rotation(
                record_id="rot-f1",
                old_name="s5f-f1",
                new_name="s5f-g2",
                signers=("s5f-f1", "s5f-g2"),
                recorded_at=_S5F_E5,
            ),
            recordlib.key_declaration(
                "s5f-f1",
                record_id="decl-f1-later",
                recorded_at=_S5F_E8,
                valid_from=recordlib.T3,
            ),
            recordlib.key_declaration(
                "s5f-f1",
                record_id="decl-f1-cosigned",
                recorded_at=_S5F_E5,
                cosigners=("s5f-f2", "s5f-f3"),
            ),
            recordlib.key_declaration(
                "s5f-f2",
                record_id="decl-f2",
                recorded_at=recordlib.T3,
                cosigners=("org-1", "s5f-f1"),
            ),
        ],
        "s5f-f2",
    )


declare(
    "key-lifecycle",
    "cosigning-component-settled-on-demand",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNTRUSTED",),
    notices=("N_SELF_ATTESTED_ROOT_KEY",),
    build=lambda case_dir: _s5f_provisional_component_files(),
    args=("--keys", "@keyset"),
    records=[
        {"id": "decl-f3", "verdict": "unverifiable", "errors": ["E_KEY_UNTRUSTED"]},
        {"id": "rot-f1", "verdict": "valid", "errors": []},
        {"id": "decl-f1-later", "verdict": "valid", "errors": []},
        {"id": "decl-f1-cosigned", "verdict": "valid", "errors": []},
        {"id": "decl-f2", "verdict": "valid", "errors": []},
    ],
    notes=_S5F + " (§5.3; rot_3 r00056 of review A's rotation generator): decl-f2 "
    "(cosigned by org-1 and s5f-f1) and decl-f1-cosigned (cosigned by s5f-f2 and the "
    "untrusted s5f-f3) depend on each other's material; s5f-f1 also has material from "
    "decl-f1-later and from rot-f1, so the component is grounded and every declaration of "
    "s5f-f1 and s5f-f2 is valid (decl-f1-later through the trust decl-f1-cosigned "
    "establishes). In H1, with the trust closure grown from empty (S5-FIX1/W), the "
    "admission of decl-f2 came out provisional (reading s5f-f1's rotation material "
    "evaluated a record) while the component's worklist ended, and decl-f1-cosigned was "
    "then forced to 'not admitted', as if only unsettled members had kept each other out: "
    "decl-f1-later became an untrusted self-attested declaration (E_KEY_UNTRUSTED). A "
    "member kept out by a provisional one is now left for on-demand computation too.",
)


def _s5f_manifest_window_files() -> dict[str, bytes]:
    """S5-FIX1/M: a manifest signature's window comes from semantically valid declarations only."""
    early = recordlib.key_declaration(
        "s5f-f4",
        record_id="decl-f4-early",
        recorded_at=recordlib.T0,
        cosigners=("s5f-f3",),
        valid_until=recordlib.T0,
    )
    trusted = recordlib.key_declaration(
        "s5f-f4", record_id="decl-f4-trusted", recorded_at=recordlib.T1, cosigners=("human-1",)
    )
    return _s5f_container([early, trusted], "s5f-f4")


declare(
    "container",
    "manifest-window-from-semantically-valid-declaration",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNKNOWN",),
    build=lambda case_dir: _s5f_manifest_window_files(),
    args=("--keys", "@keyset"),
    records=[
        {"id": "decl-f4-early", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "decl-f4-trusted", "verdict": "valid", "errors": []},
    ],
    notes=_S5F + ", S5-FIX1/M (§5.3, §11.3; the rule of S5/X3): the manifest is signed by "
    "s5f-f4 at T5. decl-f4-early (valid_until T0) is cosigned by a key no record declares, "
    "so it is not semantically valid (E_KEY_UNKNOWN) and governs no window; decl-f4-trusted "
    "(no window, cosigned by human-1) governs, and the manifest signature passes. The record "
    "keeps the container unverifiable. The Python verifier took the manifest signer's "
    "window from every structurally usable declaration, so decl-f4-early's, and reported "
    "E_KEY_EXPIRED at step (5).",
)


# ---------------------------------------------------------------------------
# S5-FIX2 (decision 2026-11-20 #10): the second revision of the S5 round
# ---------------------------------------------------------------------------

_S5F2 = "S5-FIX2 (decision 2026-11-20 #10)"


class _S5Fix2Key(_S5FreshKey):
    """A synthetic key of the second revision, not in vectors/keys/."""

    def __init__(self, name: str, key_type: str) -> None:
        private, public, key_id = derived_key("s5-fix2/" + name)
        self.name = name
        self.private_key = private
        self.public_raw = public
        self.key_id = key_id
        self.key_type = key_type


recordlib._KEY_CACHE["s5f2-g"] = _S5Fix2Key("s5f2-g", "human")
recordlib._KEY_CACHE["s5f2-m"] = _S5Fix2Key("s5f2-m", "human")
for _s5f2_index in range(1, 15):
    _s5f2_name = "s5f2-c%02d" % _s5f2_index
    recordlib._KEY_CACHE[_s5f2_name] = _S5Fix2Key(_s5f2_name, "human")


def _s5f2_oscillation_records() -> list[dict[str, Any]]:
    """The records of key-lifecycle/window-oscillation-fails-closed."""
    return [
        key_rotation(
            record_id="rot-0",
            old_name="s5f-f2",
            new_name="s5f2-g",
            signers=("s5f-f2", "s5f2-g"),
            recorded_at=_S5F_E8,
        ),
        recordlib.key_declaration(
            "s5f-f2",
            record_id="decl-f2-1",
            recorded_at=_S5F_E8,
            valid_from=_S5F_E5,
            valid_until=recordlib.T1,
            cosigners=("s5f2-g",),
        ),
        recordlib.key_declaration(
            "s5f-f1",
            record_id="decl-f1-1",
            recorded_at=recordlib.T2,
            valid_from=_S5F_E8,
            cosigners=("s5f-f2", "human-2"),
        ),
        recordlib.key_declaration(
            "s5f-f2", record_id="decl-f2-0", recorded_at=recordlib.T3, cosigners=("s5f-f1",)
        ),
    ]


def _s5f2_oscillation_files() -> dict[str, bytes]:
    """S5-FIX2/W: a window choice under which the passes oscillate confirms nothing."""
    return _s5f_container(_s5f2_oscillation_records())


declare(
    "key-lifecycle",
    "window-oscillation-fails-closed",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNKNOWN", "E_KEY_UNTRUSTED"),
    notices=("N_KEY_UNDECLARED",),
    build=lambda case_dir: _s5f2_oscillation_files(),
    args=("--keys", "@keyset"),
    records=[
        {"id": "decl-f1-1", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "decl-f2-0", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "decl-f2-1", "verdict": "unverifiable", "errors": ["E_KEY_UNTRUSTED"]},
        {"id": "rot-0", "verdict": "valid", "errors": []},
    ],
    notes=_S5F2 + ", S5-FIX2/W (§5.3; decided by principle; review A high 1, rot_5153 "
    "r00146 of review A's rotation generator, minimised): s5f-f2 rotates to s5f2-g at .008; "
    "decl-f2-1 (.008, window .005..T1) is cosigned by s5f2-g, decl-f1-1 (T2) by s5f-f2 and "
    "human-2, decl-f2-0 (T3) by s5f-f1. No window choice is consistent, and under the choice "
    "of decl-f1-1's and decl-f2-1's windows H1's passes oscillate between two outcomes. The "
    "three declarations are undecided: decl-f1-1 and decl-f2-1 are untrusted, decl-f2-0 has a "
    "cosignature without material. The first revision stopped H1's passes at the first "
    "repeated state, took one phase of the oscillation as a consistent state, and reported "
    "the outcome of the empty hypothesis (decl-f2-1 valid, decl-f1-1 and decl-f2-0 "
    "E_KEY_EXPIRED); one more pass gave the Python verifier's answer. " + _S5F3 + ", "
    "S5-FIX3/W (§5.3; decided, its code by principle): the name is historical, as no computation of "
    "the alternating fixed point oscillates (each is a least fixed point and each round only "
    "narrows). The three declarations stay undecided; decl-f1-1's cosignature by s5f-f2 is "
    "inside some but not all of s5f-f2's possible windows, so it is reported E_KEY_UNKNOWN "
    "(E_KEY_UNTRUSTED before: an undecided signature is E_KEY_UNKNOWN, option A of the "
    "decision); rot-0 stays valid.",
)


def _s5f2_oscillation_manifest_files() -> dict[str, bytes]:
    """S5-FIX2/W: a key id with one option takes part in no disagreement."""
    oscillation = _s5f2_oscillation_records()
    return _s5f_container(
        [
            *oscillation,
            recordlib.key_declaration("s5f2-m", record_id="decl-m", recorded_at=recordlib.T1),
        ],
        manifest_signer="s5f2-m",
    )


declare(
    "key-lifecycle",
    "window-oscillation-key-without-choice-kept",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNKNOWN", "E_KEY_UNTRUSTED"),
    notices=("N_KEY_UNDECLARED", "N_SELF_ATTESTED_ROOT_KEY"),
    build=lambda case_dir: _s5f2_oscillation_manifest_files(),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "decl-f1-1", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "decl-f2-0", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "decl-f2-1", "verdict": "unverifiable", "errors": ["E_KEY_UNTRUSTED"]},
        {"id": "decl-m", "verdict": "unverifiable", "errors": ["E_KEY_UNTRUSTED"]},
        {"id": "rot-0", "verdict": "valid", "errors": []},
    ],
    notes=_S5F2 + ", S5-FIX2/W (§5.3 step 3; decided by principle; rot_5153 r00146 of review "
    "A's rotation generator, where the first draft of this revision diverged): the records of "
    "key-lifecycle/window-oscillation-fails-closed, and decl-m (T1), a declaration of the "
    "fresh key s5f2-m signed by that key only, which signs the manifest. decl-m names no "
    "window, so s5f2-m has one option and takes part in no disagreement. No window choice is "
    "consistent; H1's passes oscillate under two choices and every choice that settles has "
    "the same outcome, so the declarations of the key ids with a choice to make (s5f-f1, "
    "s5f-f2) are undecided, and decl-m is not: an untrusted self-attested declaration, whose "
    "material passes the manifest signature. A draft that left every declaration taking part "
    "undecided gave H1 E_KEY_UNKNOWN for the manifest signature (decl-m without material), "
    "while the Python verifier, whose passes settle there, left only the declarations whose "
    "validity the settled outcomes disagree on undecided. " + _S5F3 + ", S5-FIX3/W (§5.3; "
    "decided, its code by principle): the name is historical. decl-f1-1 is reported E_KEY_UNKNOWN as in "
    "key-lifecycle/window-oscillation-fails-closed (E_KEY_UNTRUSTED before); decl-m takes no "
    "part in the undecided windows and its material passes the manifest signature as before.",
)


def _s5f2_two_states_files() -> dict[str, bytes]:
    """S5-FIX2/W: two consistent window choices leave what they disagree on undecided."""
    return _s5f_container(
        [
            recordlib.key_declaration(
                "s5f-f1", record_id="d1", recorded_at=recordlib.T1, cosigners=("org-1", "s5f-f2")
            ),
            recordlib.key_declaration(
                "s5f-f2", record_id="d2", recorded_at=recordlib.T1, cosigners=("org-1", "s5f-f1")
            ),
            recordlib.key_declaration(
                "s5f-f1",
                record_id="a2",
                recorded_at=recordlib.T2,
                cosigners=("human-1",),
                valid_until=recordlib.T0,
            ),
            recordlib.key_declaration(
                "s5f-f2",
                record_id="b2",
                recorded_at=recordlib.T2,
                cosigners=("human-1",),
                valid_until=recordlib.T0,
            ),
        ]
    )


declare(
    "key-lifecycle",
    "window-two-consistent-states-fail-closed",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNKNOWN",),
    build=lambda case_dir: _s5f2_two_states_files(),
    args=("--keys", "@keyset"),
    records=[
        {"id": "a2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "b2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "d1", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "d2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
    ],
    notes=_S5F2 + ", S5-FIX2/W (§5.3; decided by principle; review A high 2): d1 and d2 "
    "(T1, no window) declare s5f-f1 and s5f-f2, each cosigned by org-1 and by the other key; "
    "a2 and b2 (T2, valid_until T0) declare them again, cosigned by human-1. Two window "
    "choices are consistent: no window for either key (all four valid) and the windows of a2 "
    "and b2 (the cosignatures at T1 fail §9.4, d1 and d2 are not valid). Only a2 and b2 hold "
    "in both, so d1 and d2 are undecided (no material, window or trust) and a2 and b2 govern: "
    "every signature by the two keys after T0 is E_KEY_EXPIRED. The first revision took the "
    "state reached from the empty hypothesis, the widest, and reported all four valid. "
    + _S5F3 + ", S5-FIX3/W (§5.3; decided, its code by principle): in the wider of the two consistent "
    "states all four are valid, so 'certainly fails' does not hold either. The alternating "
    "fixed point leaves both keys' windows undecided (valid_until T0 or none), every "
    "signature by them after T0 is inside one but not the other, and all four declarations "
    "are E_KEY_UNKNOWN: undecided, not accepted. The expectation changed from E_KEY_EXPIRED "
    "on all four.",
)


def _s5f2_choice_limit_files() -> dict[str, bytes]:
    """S5-FIX2/W: 2^14 window choices; S5-FIX3/W decides them without a limit."""
    return _s5f_container(
        [
            recordlib.key_declaration(
                "s5f2-c%02d" % index,
                record_id="decl-c%02d" % index,
                recorded_at=recordlib.T1,
                valid_until=recordlib.T9,
                cosigners=("human-1",),
            )
            for index in range(1, 15)
        ]
    )


declare(
    "key-lifecycle",
    "window-many-keys-decided-without-limit",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _s5f2_choice_limit_files(),
    args=("--keys", "@keyset"),
    records=[
        {"id": "decl-c%02d" % index, "verdict": "valid", "errors": []}
        for index in range(1, 15)
    ],
    notes=_S5F2 + ", S5-FIX2/W (§5.3 step 5; decided by principle): fourteen fresh keys are "
    "each declared once, with a window (valid_until T9) and a cosignature by human-1. Each "
    "key can take no window or that one, so there are 2^14 = 16384 window choices, more than "
    "WINDOW_CHOICE_LIMIT (4096, and more than twice it): every declaration taking part is "
    "undecided, untrusted although human-1 cosigns it. Trying every choice would find the one "
    "consistent state, all fourteen valid. " + _S5F3 + ", S5-FIX3/W (§5.3; decided): renamed from key-lifecycle/window-choice-limit-fails-closed. No choice is "
    "enumerated and there is no limit: every signature here is made at T1, inside every "
    "window the keys may take, so the first round makes all fourteen certain, the second "
    "confirms it, and all fourteen are valid, as at e63ef40. The expectation changed from "
    "E_KEY_UNTRUSTED on all fourteen; the vector pins that many key ids are decided without "
    "any limit.",
)


def _s5f2_unreached_state_files() -> dict[str, bytes]:
    """S5-FIX2/W: the one consistent state, which the S5-FIX1 search did not reach."""
    return _s5f_container(
        [
            recordlib.key_declaration(
                "s5f-f2",
                record_id="decl-f2-0",
                recorded_at=recordlib.T2,
                valid_until=recordlib.T2,
                cosigners=("s5f-f1",),
            ),
            recordlib.key_declaration(
                "s5f-f1",
                record_id="decl-f1-1",
                recorded_at=recordlib.T3,
                valid_until=recordlib.T1,
                cosigners=("human-1", "s5f-f2"),
            ),
            recordlib.key_declaration(
                "s5f-f1", record_id="decl-f1-0", recorded_at=recordlib.T4, cosigners=("org-1",)
            ),
        ]
    )


declare(
    "key-lifecycle",
    "window-unique-state-not-reached-from-no-window",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNKNOWN",),
    notices=("N_KEY_UNDECLARED",),
    build=lambda case_dir: _s5f2_unreached_state_files(),
    args=("--keys", "@keyset"),
    records=[
        {"id": "decl-f1-0", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "decl-f1-1", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "decl-f2-0", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
    ],
    notes=_S5F2 + ", S5-FIX2/W (§5.3; decided by principle; review B medium 1, scc_13 s00233 "
    "of the directed corpus, minimised): decl-f2-0 (T2, valid_until T2) is cosigned by "
    "s5f-f1; decl-f1-1 (T3, valid_until T1) by human-1 and s5f-f2; decl-f1-0 (T4, no window) "
    "by org-1. One window choice is consistent: s5f-f2 takes decl-f2-0's window and s5f-f1 "
    "none. s5f-f2's cosignature on decl-f1-1 at T3 then fails §9.4 (E_KEY_EXPIRED), so "
    "decl-f1-1 is not semantically valid, s5f-f1's first valid declaration is decl-f1-0, and "
    "s5f-f1's cosignature on decl-f2-0 at T2 passes. The S5-FIX1 search started with no "
    "window, where all three are valid, so s5f-f1 took decl-f1-1's window (ending T1), "
    "decl-f2-0 fell, and the two hypotheses cycled: it failed closed (decl-f1-1 E_KEY_UNKNOWN, "
    "decl-f2-0 E_KEY_UNTRUSTED) although a unique consistent state exists, the gap review B "
    "named. e63ef40 gave this outcome. " + _S5F3 + ", S5-FIX3/W (§5.3; decided, its code by principle): the consistent state is unique, but only a case analysis over s5f-f1's and "
    "s5f-f2's windows reaches it; the alternating fixed point leaves the three declarations "
    "undecided, each with a signature whose key's window is undecided at its instant or "
    "whose key has no material (E_KEY_UNKNOWN). Fail closed; the expectation changed from "
    "E_KEY_EXPIRED on decl-f1-1 and the other two valid.",
)


# ---------------------------------------------------------------------------
# S5-FIX3 (decision 2026-11-21 #3): the third revision of the S5 round. The §5.3
# alternating fixed point (S5-FIX3/W) and the negative reads it decides together with
# the windows (S5-FIX3/N).
# ---------------------------------------------------------------------------


class _S5Fix3Key(_S5FreshKey):
    """A synthetic key of the third revision, not in vectors/keys/."""

    def __init__(self, name: str, key_type: str) -> None:
        private, public, key_id = derived_key("s5-fix3/" + name)
        self.name = name
        self.private_key = private
        self.public_raw = public
        self.key_id = key_id
        self.key_type = key_type


for _s5f3_name, _s5f3_type in (
    ("s5f3-h", "human"),
    ("s5f3-f", "human"),
    ("s5f3-g", "human"),
    ("s5f3-k", "human"),
    ("s5f3-z", "human"),
    ("s5f3-j", "human"),
    ("s5f3-d", "human"),
    ("s5f3-a1", "human"),
    ("s5f3-b1", "human"),
    ("s5f3-p1", "human"),
    ("s5f3-r1", "human"),
    ("s5f3-o1", "human"),
    ("s5f3-o2", "human"),
    ("s5f3-o3", "organization"),
    ("s5f3-o4", "human"),
    ("s5f3-o5", "human"),
):
    recordlib._KEY_CACHE[_s5f3_name] = _S5Fix3Key(_s5f3_name, _s5f3_type)
for _s5f3_index in range(12):
    _s5f3_name = "s5f3-i%02d" % _s5f3_index
    recordlib._KEY_CACHE[_s5f3_name] = _S5Fix3Key(_s5f3_name, "human")

_S5F3_E3 = "2026-11-01T00:00:00.003Z"


def _s5f3_note(record_id: str, key_name: str, recorded_at: str) -> dict[str, Any]:
    return recordlib.signed(
        recordlib.note(record_id, key_name=key_name, stage="accepted", recorded_at=recorded_at),
        key_name,
    )


def _s5f3_consent_grant(record_id: str) -> dict[str, Any]:
    record = recordlib.build_record(
        kind="weave.consent.granted",
        id=record_id,
        actor=recordlib.actor("human-1"),
        body={
            "purpose": "vector test consent",
            "scope": ["test-scope"],
            "valid_from": recordlib.T0,
            "valid_until": None,
            "data_subject": None,
            "terms": None,
        },
        stage="accepted",
        recorded_at=recordlib.T0,
    )
    return recordlib.signed(record, "human-1")


def _s5f3_ref(record: dict[str, Any], kind: str) -> dict[str, Any]:
    return recordlib.make_ref(
        record["origin"]["instance"], record["id"], recordlib.record_digest(record), kind=kind
    )


def _s5f3_declaration_of_h(**members: Any) -> dict[str, Any]:
    """x: declares s5f3-h (human, no window, cosigned by org-1) with extra envelope members."""
    material = recordlib.key("s5f3-h")
    record = recordlib.build_record(
        kind="weave.key.declared",
        id="x",
        actor=recordlib.actor("s5f3-h", actor_type="human"),
        body={
            "algorithm": "ed25519",
            "key": material.key_id,
            "key_type": "human",
            "public_key": material.public_b64url(),
        },
        stage="accepted",
        recorded_at=recordlib.T2,
        origin_instance=material.key_id,
        **members,
    )
    return recordlib.signed(record, ["s5f3-h", "org-1"])


def _s5f3_consent_files(revoker: str) -> dict[str, bytes]:
    """S5-FIX3/N: a consent revocation whose signer's material is the declaration it fails."""
    consent = _s5f3_consent_grant("c")
    declaration = _s5f3_declaration_of_h(
        labels={"sensitivity": "internal", "consent": _s5f3_ref(consent, "weave.consent.granted")}
    )
    revocation = recordlib.build_record(
        kind="weave.consent.revoked",
        id="r",
        actor=recordlib.actor(revoker),
        body={
            "revokes": _s5f3_ref(consent, "weave.consent.granted"),
            "effective_at": recordlib.T1,
            "reason": None,
        },
        stage="accepted",
        recorded_at=recordlib.T1,
    )
    return _s5f_container(
        [
            consent,
            declaration,
            recordlib.signed(revocation, revoker),
            _s5f3_note("n", "s5f3-h", recordlib.T3),
        ]
    )


def _s5f3_refkind_files(target_signer: str) -> dict[str, bytes]:
    """S5-FIX3/N: a reference kind claim whose target is valid only through the declaration."""
    target = _s5f3_note("t", target_signer, recordlib.T1)
    declaration = _s5f3_declaration_of_h(
        refs=[{"rel": "supersedes", "ref": _s5f3_ref(target, "weave.grant")}]
    )
    return _s5f_container([target, declaration, _s5f3_note("n", "s5f3-h", recordlib.T3)])


def _s5f3_swap_files() -> dict[str, bytes]:
    """S5-FIX3/W: two consistent states with the narrow windows first; notes after both."""
    return _s5f_container(
        [
            recordlib.key_declaration(
                "s5f-f1",
                record_id="d1",
                recorded_at=recordlib.T1,
                cosigners=("org-1", "s5f-f2"),
                valid_until=recordlib.T0,
            ),
            recordlib.key_declaration(
                "s5f-f2",
                record_id="d2",
                recorded_at=recordlib.T1,
                cosigners=("org-1", "s5f-f1"),
                valid_until=recordlib.T0,
            ),
            recordlib.key_declaration(
                "s5f-f1", record_id="a2", recorded_at=recordlib.T2, cosigners=("human-1",)
            ),
            recordlib.key_declaration(
                "s5f-f2", record_id="b2", recorded_at=recordlib.T2, cosigners=("human-1",)
            ),
            _s5f3_note("n1", "s5f-f1", recordlib.T3),
            _s5f3_note("n2", "s5f-f2", recordlib.T3),
        ]
    )


def _s5f3_narrow_first_files() -> dict[str, bytes]:
    """S5-FIX3/W: the certain first declarations name narrow windows; the later ones fail."""
    return _s5f_container(
        [
            recordlib.key_declaration(
                "s5f-f1",
                record_id="a2",
                recorded_at=recordlib.T2,
                cosigners=("human-1",),
                valid_until=recordlib.T0,
            ),
            recordlib.key_declaration(
                "s5f-f2",
                record_id="b2",
                recorded_at=recordlib.T2,
                cosigners=("human-1",),
                valid_until=recordlib.T0,
            ),
            recordlib.key_declaration(
                "s5f-f1", record_id="d1", recorded_at=recordlib.T3, cosigners=("org-1", "s5f-f2")
            ),
            recordlib.key_declaration(
                "s5f-f2", record_id="d2", recorded_at=recordlib.T3, cosigners=("org-1", "s5f-f1")
            ),
        ]
    )


def _s5f3_bhole_records(with_early: bool) -> list[dict[str, Any]]:
    """S5-FIX3/W: a cosigning pair with (or without) never-valid early declarations."""
    decl = recordlib.key_declaration
    records = [
        decl("s5f3-f", record_id="df1", recorded_at=recordlib.T1, cosigners=("human-1", "s5f3-g"), valid_until=recordlib.T2),
        decl("s5f3-f", record_id="df2", recorded_at=recordlib.T3, cosigners=("human-1",)),
        decl("s5f3-g", record_id="dg1", recorded_at=recordlib.T1, cosigners=("human-1", "s5f3-f"), valid_until=recordlib.T2),
        decl("s5f3-g", record_id="dg2", recorded_at=recordlib.T3, cosigners=("human-1",)),
        decl("s5f3-k", record_id="dk1", recorded_at=recordlib.T1, cosigners=("human-1", "s5f3-f"), valid_until=recordlib.T2),
        decl("s5f3-k", record_id="dk2", recorded_at=recordlib.T3, cosigners=("human-1",)),
        _s5f3_note("n", "s5f3-k", recordlib.T4),
    ]
    if with_early:
        records += [
            decl("s5f3-f", record_id="df0", recorded_at=recordlib.T0, cosigners=("human-1", "s5f3-z"), valid_from=recordlib.T5),
            decl("s5f3-g", record_id="dg0", recorded_at=recordlib.T0, cosigners=("human-1", "s5f3-z"), valid_from=recordlib.T5),
        ]
    return records


def _s5f3_retired_files() -> dict[str, bytes]:
    """S5-FIX3/W: a retired revocation and an undecided window on the same signature."""
    revocation = recordlib.build_record(
        kind="weave.key.revoked",
        id="rev-f1",
        actor=recordlib.actor("human-1"),
        body={
            "key": recordlib.key("s5f-f1").key_id,
            "reason": "retired",
            "effective_at": recordlib.T3,
        },
        stage="accepted",
        recorded_at=recordlib.T3,
    )
    files = _s5f3_swap_files()
    records = [
        recordlib.key_declaration(
            "s5f-f1",
            record_id="d1",
            recorded_at=recordlib.T1,
            cosigners=("org-1", "s5f-f2"),
            valid_until=recordlib.T0,
        ),
        recordlib.key_declaration(
            "s5f-f2",
            record_id="d2",
            recorded_at=recordlib.T1,
            cosigners=("org-1", "s5f-f1"),
            valid_until=recordlib.T0,
        ),
        recordlib.key_declaration(
            "s5f-f1", record_id="a2", recorded_at=recordlib.T2, cosigners=("human-1",)
        ),
        recordlib.key_declaration(
            "s5f-f2", record_id="b2", recorded_at=recordlib.T2, cosigners=("human-1",)
        ),
        recordlib.signed(revocation, "human-1"),
        _s5f3_note("n1", "s5f-f1", recordlib.T4),
    ]
    del files
    return _s5f_container(records)


def _s5f3_rotation_window_files() -> dict[str, bytes]:
    """S5-FIX3/W (M1): rotation material is checked against the key's window by key id."""
    keyset_declaration = recordlib.key_declaration(
        "s5f3-k",
        record_id="keyset-declaration-k",
        recorded_at=recordlib.T0,
        cosigners=("human-1", "s5f3-z"),
        valid_until=recordlib.T1,
    )
    files = _keyset_without()
    files["keyset/x-keyset-declaration-k.json"] = recordlib.canonical_file(keyset_declaration)
    files.update(
        _s5f_container(
            [
                key_rotation(
                    record_id="rot-k",
                    old_name="s5f3-j",
                    new_name="s5f3-k",
                    signers=("s5f3-j", "s5f3-k"),
                    recorded_at=_S5F3_E3,
                ),
                _s5f3_note("note-k", "s5f3-k", recordlib.T3),
            ]
        )
    )
    return files


def _s5f3_inverted_files() -> dict[str, bytes]:
    """S5-FIX3/W: twelve keys with a window each and one inverted-window declaration."""
    records = [
        recordlib.key_declaration(
            "s5f3-i%02d" % index,
            record_id="decl-i%02d" % index,
            recorded_at=recordlib.T1,
            valid_until=recordlib.T9,
            cosigners=("human-1",),
        )
        for index in range(12)
    ]
    records.append(
        recordlib.key_declaration(
            "s5f3-i00",
            record_id="decl-i00-inverted",
            recorded_at=recordlib.T2,
            valid_from=recordlib.T9,
            valid_until=recordlib.T3,
            cosigners=("human-1",),
        )
    )
    records.append(_s5f3_note("note-i00", "s5f3-i00", recordlib.T4))
    return _s5f_container(records)


def _s5f3_sat_unique_files() -> dict[str, bytes]:
    """S5-FIX3/W: the window gadget of the one-clause formula (x1), one consistent state."""
    decl = recordlib.key_declaration
    return _s5f_container(
        [
            decl("s5f3-a1", record_id="x1-da", recorded_at=recordlib.T1, cosigners=("org-1", "s5f3-b1"), valid_until=recordlib.T0),
            decl("s5f3-b1", record_id="x1-db", recorded_at=recordlib.T1, cosigners=("org-1", "s5f3-a1"), valid_until=recordlib.T0),
            decl("s5f3-a1", record_id="x1-a2", recorded_at=recordlib.T2, cosigners=("human-1",)),
            decl("s5f3-b1", record_id="x1-b2", recorded_at=recordlib.T2, cosigners=("human-1",)),
            decl("s5f3-p1", record_id="c1-e", recorded_at=recordlib.T1, cosigners=("org-1", "s5f3-r1", "s5f3-a1"), valid_until=recordlib.T1),
            decl("s5f3-r1", record_id="c1-g", recorded_at=recordlib.T2, cosigners=("org-1", "s5f3-p1")),
            decl("s5f3-p1", record_id="c1-e2", recorded_at=recordlib.T3, cosigners=("human-1",)),
        ]
    )



def _s5f3_propagation_files() -> dict[str, bytes]:
    """S5-FIX3/N: label propagation from an input valid only through the declaration."""
    target = recordlib.signed(
        recordlib.build_record(
            kind="example.note",
            id="t",
            actor=recordlib.actor("s5f3-h"),
            body={"text": "an internal input"},
            stage="accepted",
            recorded_at=recordlib.T1,
            labels={"sensitivity": "internal"},
        ),
        "s5f3-h",
    )
    declaration = _s5f3_declaration_of_h(
        refs=[{"rel": "derived_from", "ref": _s5f3_ref(target, "example.note")}]
    )
    return _s5f_container([target, declaration])


def _s5f3_consent_target_files() -> dict[str, bytes]:
    """S5-FIX3/N: a cited consent record valid only through the declaration citing it."""
    consent = _s5f3_consent_grant("c")
    withdrawal = recordlib.build_record(
        kind="weave.consent.revoked",
        id="t",
        actor=recordlib.actor("s5f3-h"),
        body={
            "revokes": _s5f3_ref(consent, "weave.consent.granted"),
            "effective_at": recordlib.T1,
            "reason": None,
        },
        stage="accepted",
        recorded_at=recordlib.T1,
    )
    withdrawal = recordlib.signed(withdrawal, "s5f3-h")
    declaration = _s5f3_declaration_of_h(
        labels={"sensitivity": "internal", "consent": _s5f3_ref(withdrawal, "weave.consent.revoked")}
    )
    return _s5f_container([consent, withdrawal, declaration])


def _s5f3_grant_revocation_files() -> dict[str, bytes]:
    """S5-FIX3/N: a grant revocation signed by the key of the declaration that reads it."""
    grant = root_grant(record_id="g", revocation=("human-1", "s5f3-h"))
    action = agent_action(grant, record_id="a", key_name="agent-1", recorded_at=recordlib.T3, stage="accepted")
    revocation = grant_revocation(grant, record_id="rv", signer="s5f3-h", effective_at=recordlib.T2)
    declaration = _s5f3_declaration_of_h(
        refs=[{"rel": "supersedes", "ref": _s5f3_ref(action, "weave.grant")}]
    )
    return _s5f_container([grant, action, revocation, declaration])


def _s5f3_duplicate_window_files() -> dict[str, bytes]:
    """S5-FIX3/W: two certain declarations of one key naming the same window."""
    decl = recordlib.key_declaration
    return _s5f_container(
        [
            decl("s5f3-d", record_id="d1", recorded_at=recordlib.T1, cosigners=("human-1",), valid_until=recordlib.T9),
            decl("s5f3-d", record_id="d2", recorded_at=recordlib.T2, cosigners=("human-1",), valid_until=recordlib.T9),
            _s5f3_note("n", "s5f3-d", recordlib.T3),
        ]
    )


_S5F3_O = {"f1": "s5f3-o1", "f2": "s5f3-o2", "f3": "s5f3-o3", "g": "s5f3-o4", "h": "s5f3-o5"}
_S5F3_E5 = "2026-11-01T00:00:00.005Z"
_S5F3_E8 = "2026-11-01T00:00:00.008Z"


def _s5f3_rotation_cosigner_files() -> dict[str, bytes]:
    """S5-FIX3/W: osc_8102 o00291 of review A's generator, minimised (fresh keys)."""
    o = _S5F3_O
    return _s5f_container(
        [
            recordlib.key_declaration(o["f3"], record_id="decl-f3-0", recorded_at=recordlib.T1, key_type="organization", cosigners=(o["f2"], o["g"]), valid_from=_S5F3_E5),
            recordlib.key_declaration(o["f2"], record_id="decl-f2-1", recorded_at=_S5F3_E3, cosigners=(o["f3"], "human-1"), valid_from=_S5F3_E3, valid_until=recordlib.T4),
            key_rotation(record_id="rot-1", old_name=o["f3"], new_name=o["h"], signers=(o["f3"], o["h"]), recorded_at=_S5F3_E5),
            key_rotation(record_id="rot-0", old_name=o["f1"], new_name=o["g"], signers=(o["f1"], o["g"]), recorded_at=_S5F3_E3),
        ],
        o["f2"],
    )


def _s5f3_rotation_chain_files() -> dict[str, bytes]:
    """S5-FIX3/W: osc_8101 o00035 of review A's generator, minimised (fresh keys)."""
    o = _S5F3_O
    return _s5f_container(
        [
            recordlib.key_declaration(o["f3"], record_id="decl-f3-1", recorded_at=recordlib.T3, key_type="organization", cosigners=("org-1", o["f1"])),
            recordlib.key_declaration(o["f1"], record_id="decl-f1-0", recorded_at=recordlib.T3, cosigners=(o["f3"],), valid_from=recordlib.T2, valid_until=recordlib.T3),
            recordlib.key_declaration(o["f1"], record_id="decl-f1-1", recorded_at=_S5F3_E8, cosigners=(o["g"],), valid_until=_S5F3_E3),
            key_rotation(record_id="rot-0", old_name=o["f1"], new_name=o["h"], signers=(o["f1"], o["h"]), recorded_at=recordlib.T0),
            key_rotation(record_id="rot-1", old_name=o["f3"], new_name=o["g"], signers=(o["f3"], o["g"]), recorded_at=_S5F3_E5),
        ],
        "org-1",
    )


def _s5f3_manifest_expired_files() -> dict[str, bytes]:
    """S5-FIX3/W: osc_8101 o00542 of review A's generator, minimised (fresh keys)."""
    o = _S5F3_O
    return _s5f_container(
        [
            recordlib.key_declaration(o["f3"], record_id="decl-f3-1", recorded_at=recordlib.T0, key_type="organization", cosigners=(o["f1"],), valid_from=_S5F3_E8, valid_until=_S5F3_E3),
            recordlib.key_declaration(o["f2"], record_id="decl-f2-0", recorded_at=recordlib.T2, cosigners=(o["f1"],)),
            recordlib.key_declaration(o["f3"], record_id="decl-f3-0", recorded_at=recordlib.T1, key_type="organization", cosigners=("org-1",)),
            recordlib.key_declaration(o["f1"], record_id="decl-f1-1", recorded_at=recordlib.T3, cosigners=(o["f2"],), valid_until=_S5F3_E8),
            recordlib.key_declaration(o["f1"], record_id="decl-f1-0", recorded_at=recordlib.T3, cosigners=(o["f3"],), valid_until=recordlib.T4),
        ],
        o["f1"],
    )


declare(
    "key-lifecycle",
    "negative-read-consent-cycle-undecided",
    "container",
    "container",
    "unverifiable",
    errors=("E_DEPENDENCY_UNDECIDED", "E_KEY_UNKNOWN"),
    notices=("N_KEY_UNDECLARED",),
    build=lambda case_dir: _s5f3_consent_files("s5f3-h"),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "c", "verdict": "valid", "errors": []},
        {"id": "n", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "r", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "x", "verdict": "unverifiable", "errors": ["E_DEPENDENCY_UNDECIDED"]},
    ],
    notes=_S5F3
    + ", S5-FIX3/N (§5.3 step 5, §8.6; decided, its code by principle; design §4.4 point 3): x declares "
    "the fresh key s5f3-h (no window, cosigned by org-1) and cites the consent c in "
    "labels.consent; r (T1) withdraws c from T1 and is signed by s5f3-h, whose only "
    "material is x. x valid gives s5f3-h material, r becomes valid and x fails "
    "E_CONSENT_REVOKED, which takes the material away again: an odd cycle through a consent "
    "revocation, with no window anywhere, and no consistent state. The negative read of r "
    "is decided with the windows: r is only possibly valid, so x is E_DEPENDENCY_UNDECIDED "
    "(not accepted, not failed), and r and n, signed by s5f3-h, have no certain material "
    "(E_KEY_UNKNOWN). Reading the revocation from the pass before made the passes oscillate: "
    "at e63ef40 both verifiers stopped in the phase where x is E_CONSENT_REVOKED; at e972c76 "
    "H1 still did, and only the Python verifier failed it closed, through S5-FIX2's "
    "oscillation tier.",
)


declare(
    "key-lifecycle",
    "negative-read-consent-control",
    "container",
    "container",
    "invalid",
    errors=("E_CONSENT_REVOKED", "E_KEY_UNKNOWN"),
    notices=("N_KEY_UNDECLARED",),
    build=lambda case_dir: _s5f3_consent_files("human-1"),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "c", "verdict": "valid", "errors": []},
        {"id": "n", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "r", "verdict": "valid", "errors": []},
        {"id": "x", "verdict": "invalid", "errors": ["E_CONSENT_REVOKED"]},
    ],
    notes=_S5F3
    + ", S5-FIX3/N (§5.3 step 5, §8.6; decided, its code by principle): the records of "
    "key-lifecycle/negative-read-consent-cycle-undecided with r signed by human-1 (keyset), so r is "
    "certainly valid and x is E_CONSENT_REVOKED; a declaration that fails step 9 is not "
    "semantically valid and supplies no material for the signatures on other records (§5.3 "
    "'Material for a signature check'), so n, signed by s5f3-h, is E_KEY_UNKNOWN.",
)


declare(
    "key-lifecycle",
    "negative-read-kind-claim-cycle-undecided",
    "container",
    "container",
    "unverifiable",
    errors=("E_DEPENDENCY_UNDECIDED", "E_KEY_UNKNOWN"),
    notices=("N_KEY_UNDECLARED", "N_REF_UNVERIFIABLE"),
    build=lambda case_dir: _s5f3_refkind_files("s5f3-h"),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "n", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "t", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "x", "verdict": "unverifiable", "errors": ["E_DEPENDENCY_UNDECIDED"]},
    ],
    notes=_S5F3
    + ", S5-FIX3/N (§5.3 step 5, §6.4; decided, its code by principle; design §4.4 point 3): x declares "
    "s5f3-h (no window, cosigned by org-1) and refers to t (supersedes) claiming kind "
    "weave.grant; t is an example.note signed by s5f3-h, whose only material is x. x valid "
    "makes t valid, the reference found and its kind claim contradicted "
    "(E_REF_KIND_MISMATCH), which takes s5f3-h's material away: the same odd cycle through "
    "a check that is made only when the target is valid. t is only possibly valid, so x is "
    "E_DEPENDENCY_UNDECIDED and t and n have no certain material (E_KEY_UNKNOWN). At "
    "e63ef40 the two verifiers stopped in different phases of the cycle (H1 x "
    "E_REF_KIND_MISMATCH, the Python verifier x valid).",
)


declare(
    "key-lifecycle",
    "negative-read-kind-claim-control",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_UNKNOWN", "E_REF_KIND_MISMATCH"),
    notices=("N_KEY_UNDECLARED", "N_KIND_UNKNOWN_OPAQUE"),
    build=lambda case_dir: _s5f3_refkind_files("human-1"),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "n", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "t", "verdict": "valid", "errors": []},
        {"id": "x", "verdict": "invalid", "errors": ["E_REF_KIND_MISMATCH"]},
    ],
    notes=_S5F3
    + ", S5-FIX3/N (§5.3 step 5, §6.4; decided, its code by principle): the records of "
    "key-lifecycle/negative-read-kind-claim-cycle-undecided with t signed by human-1, so t is certainly valid and x "
    "is E_REF_KIND_MISMATCH; x then supplies no material for the signatures on other records "
    "(a declaration that fails step 10 is not semantically valid, §5.3 'Material for a "
    "signature check'), so n is E_KEY_UNKNOWN.",
)


declare(
    "key-lifecycle",
    "window-swapped-two-states-notes-undecided",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNKNOWN",),
    notices=("N_KEY_TOFU",),
    build=lambda case_dir: _s5f3_swap_files(),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "a2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "b2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "d1", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "d2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "n1", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "n2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
    ],
    notes=_S5F3
    + ", S5-FIX3/W (§5.3; decided, its code by principle; review B FIX2 high 1, review A FIX2 high 3, "
    "witness_swap): d1 and d2 (T1, valid_until T0) declare s5f-f1 and s5f-f2, each cosigned "
    "by org-1 and by the other key; a2 and b2 (T2, no window) declare them again, cosigned "
    "by human-1; n1 and n2 (T3) are signed by s5f-f1 and s5f-f2. Two states are consistent: "
    "d1 and d2 valid (both keys' windows end at T0, n1 and n2 E_KEY_EXPIRED) and d1 and d2 "
    "not valid (no window, n1 and n2 valid). The alternating fixed point leaves both keys' "
    "windows undecided (valid_until T0 or none), so every record that depends on them is "
    "E_KEY_UNKNOWN: narrower than both consistent states, where S5-FIX2 reported n1 and n2 "
    "valid. A strict check that passes when some window contains the instant, or an outcome "
    "taken from the lenient computation, makes n1 and n2 valid.",
)


declare(
    "key-lifecycle",
    "window-narrow-first-declarations-certain",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_EXPIRED",),
    build=lambda case_dir: _s5f3_narrow_first_files(),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "a2", "verdict": "invalid", "errors": ["E_KEY_EXPIRED"]},
        {"id": "b2", "verdict": "invalid", "errors": ["E_KEY_EXPIRED"]},
        {"id": "d1", "verdict": "invalid", "errors": ["E_KEY_EXPIRED"]},
        {"id": "d2", "verdict": "invalid", "errors": ["E_KEY_EXPIRED"]},
    ],
    notes=_S5F3
    + ", S5-FIX3/W (§5.3 step 2; decided; review A FIX1 witness, "
    "multi_control_narrow_first): a2 and b2 (T2, valid_until T0, cosigned by human-1) are "
    "each key's first declaration and certainly valid; d1 and d2 (T3, no window) are "
    "cosigned by org-1 and by the other key. Each key's possible windows stop at its first "
    "certain declaration, so they are {[-, T0]} only: every signature after T0 is "
    "E_KEY_EXPIRED, certainly. Walking past the first certain declaration would add 'none' "
    "and leave all four undecided.",
)


declare(
    "key-lifecycle",
    "window-decided-in-three-rounds",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_EXPIRED", "E_KEY_UNKNOWN"),
    notices=("N_KEY_TOFU", "N_KEY_UNDECLARED"),
    build=lambda case_dir: _s5f_container(_s5f3_bhole_records(True)),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "df0", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "df1", "verdict": "valid", "errors": []},
        {"id": "df2", "verdict": "invalid", "errors": ["E_KEY_EXPIRED"]},
        {"id": "dg0", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "dg1", "verdict": "valid", "errors": []},
        {"id": "dg2", "verdict": "invalid", "errors": ["E_KEY_EXPIRED"]},
        {"id": "dk1", "verdict": "valid", "errors": []},
        {"id": "dk2", "verdict": "invalid", "errors": ["E_KEY_EXPIRED"]},
        {"id": "n", "verdict": "invalid", "errors": ["E_KEY_EXPIRED"]},
    ],
    notes=_S5F3
    + ", S5-FIX3/W (§5.3 step 6; decided, its code by principle; design bhole): s5f3-f and s5f3-g "
    "cosign each other's first declarations df1 and dg1 (T1, valid_until T2); each also has "
    "a never-valid earlier declaration (df0, dg0 at T0, valid_from T5, cosigned by the "
    "undeclared s5f3-z) and a later one (T3, no window); dk1 (T1, valid_until T2) declares "
    "s5f3-k cosigned by s5f3-f, dk2 (T3) declares it again; n (T4) is signed by s5f3-k. The "
    "unique consistent state, which the alternating fixed point reaches in three rounds: "
    "df1, dg1 and dk1 govern, so n and the later declarations are E_KEY_EXPIRED. Stopping "
    "after one round leaves them undecided.",
)


declare(
    "key-lifecycle",
    "window-decided-in-two-rounds",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_EXPIRED",),
    notices=("N_KEY_TOFU",),
    build=lambda case_dir: _s5f_container(_s5f3_bhole_records(False)),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "df1", "verdict": "valid", "errors": []},
        {"id": "df2", "verdict": "invalid", "errors": ["E_KEY_EXPIRED"]},
        {"id": "dg1", "verdict": "valid", "errors": []},
        {"id": "dg2", "verdict": "invalid", "errors": ["E_KEY_EXPIRED"]},
        {"id": "dk1", "verdict": "valid", "errors": []},
        {"id": "dk2", "verdict": "invalid", "errors": ["E_KEY_EXPIRED"]},
        {"id": "n", "verdict": "invalid", "errors": ["E_KEY_EXPIRED"]},
    ],
    notes=_S5F3
    + ", S5-FIX3/W (§5.3 step 6; decided): the records of "
    "key-lifecycle/window-decided-in-three-rounds without df0 and dg0; the fixed point is "
    "reached in two rounds, with the same outcome.",
)


declare(
    "key-lifecycle",
    "window-undecided-after-retired-revocation",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_REVOKED", "E_KEY_UNKNOWN"),
    notices=("N_KEY_TOFU",),
    build=lambda case_dir: _s5f3_retired_files(),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "a2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "b2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "d1", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "d2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "n1", "verdict": "invalid", "errors": ["E_KEY_REVOKED"]},
        {"id": "rev-f1", "verdict": "valid", "errors": []},
    ],
    notes=_S5F3
    + ", S5-FIX3/W (§5.3 step 6, §9.4; decided, its code by principle): the records of "
    "key-lifecycle/window-swapped-two-states-notes-undecided without n2, with n1 at T4 and "
    "a retired revocation of s5f-f1 effective at T3 (signed by human-1). n1's signature is "
    "inside some but not all of s5f-f1's possible windows and at or after the retired "
    "revocation: the revocation effects are judged after the windows' certain failure and "
    "before the undecided window, so n1 is E_KEY_REVOKED, not E_KEY_UNKNOWN.",
)


declare(
    "key-lifecycle",
    "window-applies-to-rotation-material",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_EXPIRED",),
    notices=("N_KEY_TOFU",),
    build=lambda case_dir: _s5f3_rotation_window_files(),
    args=("--keys", "keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "note-k", "verdict": "invalid", "errors": ["E_KEY_EXPIRED"]},
        {"id": "rot-k", "verdict": "valid", "errors": []},
    ],
    notes=_S5F3
    + ", S5-FIX3/W (§5.3, §9.4 M1; decided, the H1 fix by principle): the keyset declares s5f3-k "
    "(valid_until T1) with a cosignature by the undeclared s5f3-z, so the keyset "
    "declaration supplies no material but pins the key's window (S1, S5-FIX1/K); rot-k "
    "rotates s5f3-j to s5f3-k with explicit material; note-k (T3) is signed by s5f3-k, "
    "whose only material is the rotation's. The window applies by key id whatever supplies "
    "the material: note-k is E_KEY_EXPIRED. H1 before S5-FIX3 checked rotation material "
    "against no window and reported note-k valid.",
)


declare(
    "key-lifecycle",
    "window-inverted-declaration-takes-part",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_VALIDITY",),
    notices=("N_KEY_TOFU", "N_KIND_UNKNOWN_OPAQUE"),
    build=lambda case_dir: _s5f3_inverted_files(),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "decl-i00", "verdict": "valid", "errors": []},
        {"id": "decl-i00-inverted", "verdict": "invalid", "errors": ["E_KEY_VALIDITY"]},
        {"id": "decl-i01", "verdict": "valid", "errors": []},
        {"id": "decl-i02", "verdict": "valid", "errors": []},
        {"id": "decl-i03", "verdict": "valid", "errors": []},
        {"id": "decl-i04", "verdict": "valid", "errors": []},
        {"id": "decl-i05", "verdict": "valid", "errors": []},
        {"id": "decl-i06", "verdict": "valid", "errors": []},
        {"id": "decl-i07", "verdict": "valid", "errors": []},
        {"id": "decl-i08", "verdict": "valid", "errors": []},
        {"id": "decl-i09", "verdict": "valid", "errors": []},
        {"id": "decl-i10", "verdict": "valid", "errors": []},
        {"id": "decl-i11", "verdict": "valid", "errors": []},
        {"id": "note-i00", "verdict": "valid", "errors": []},
    ],
    notes=_S5F3
    + ", S5-FIX3/W (§5.3 step 1; decided; review A FIX2 high 1, limit_inverted): "
    "twelve fresh keys are each declared once (T1, valid_until T9, cosigned by human-1), "
    "and s5f3-i00 once more with an inverted window (valid_from T9 after valid_until T3). "
    "The inverted declaration takes part like any other but is never semantically valid "
    "(E_KEY_VALIDITY), so it changes nothing: all twelve are decided valid in the first "
    "round, without any limit, and note-i00 (T4) is valid.",
)


declare(
    "key-lifecycle",
    "window-unique-state-by-case-analysis-only",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNKNOWN",),
    notices=("N_KEY_UNDECLARED",),
    build=lambda case_dir: _s5f3_sat_unique_files(),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "c1-e", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "c1-e2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "c1-g", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "x1-a2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "x1-b2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "x1-da", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "x1-db", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
    ],
    notes=_S5F3
    + ", S5-FIX3/W (§5.3; decided, its code by principle; design §2.1, np_unique): the window gadget of "
    "the formula (x1): the variable x1 (two keys whose first declarations name [-, T0] and "
    "cosign each other, later ones no window) and one clause whose declaration c1-e is "
    "valid exactly when x1 is true. The one consistent state needs a case analysis on x1, "
    "which the alternating fixed point does not make (no way is known to decide such "
    "formulas in polynomial time): every declaration is undecided (E_KEY_UNKNOWN). Fail closed.",
)


declare(
    "key-lifecycle",
    "window-rotation-cosigner-undecided",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNKNOWN",),
    notices=("N_KEY_UNDECLARED", "N_NO_HUMAN_SIGNATURE"),
    build=lambda case_dir: _s5f3_rotation_cosigner_files(),
    args=("--keys", "@keyset"),
    expected_container={"errors": ["E_KEY_UNKNOWN"]},
    records=[
        {"id": "decl-f2-1", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "decl-f3-0", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "rot-0", "verdict": "valid", "errors": []},
        {"id": "rot-1", "verdict": "valid", "errors": []},
    ],
    notes=_S5F3
    + ", S5-FIX3/W (§5.3; decided, its code by principle; review A FIX2 high 2, osc_8102 o00291 of "
    "review A's generator, minimised, with fresh keys): decl-f3-0 (T1, organization, "
    "valid_from .005) is cosigned by s5f3-o2 and by s5f3-o4, whose material is rotation "
    "rot-0's; decl-f2-1 (.003, window .003..T4) by s5f3-o3 and human-1; rot-1 rotates "
    "s5f3-o3. The two declarations depend on each other's windows and stay undecided "
    "(E_KEY_UNKNOWN), and so is the manifest signature by s5f3-o2 (E_KEY_UNKNOWN; the "
    "record pipeline runs); the rotations are valid. At e972c76 the two verifiers disagreed "
    "here (H1's passes oscillated).",
)


declare(
    "key-lifecycle",
    "window-rotation-chain-undecided",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNKNOWN",),
    notices=("N_NO_HUMAN_SIGNATURE",),
    build=lambda case_dir: _s5f3_rotation_chain_files(),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "decl-f1-0", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "decl-f1-1", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "decl-f3-1", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "rot-0", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "rot-1", "verdict": "valid", "errors": []},
    ],
    notes=_S5F3
    + ", S5-FIX3/W (§5.3; decided, its code by principle; review A FIX2 high 2, osc_8101 o00035 of "
    "review A's generator, minimised, with fresh keys): s5f3-o1 has two declarations "
    "(decl-f1-1 at .008, valid_until .003, cosigned by s5f3-o4 whose material is rot-1's; "
    "decl-f1-0 at T3, window T2..T3, cosigned by s5f3-o3), and decl-f3-1 (T3) declares "
    "s5f3-o3 cosigned by org-1 and s5f3-o1; rot-0 rotates s5f3-o1 at T0. s5f3-o1's windows "
    "stay undecided, so its signatures on rot-0, decl-f1-0, decl-f1-1 and decl-f3-1 are "
    "E_KEY_UNKNOWN; rot-1 is valid. At e972c76 the two verifiers disagreed here.",
)


declare(
    "container",
    "manifest-signer-outside-every-window",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_EXPIRED",),
    build=lambda case_dir: _s5f3_manifest_expired_files(),
    args=("--keys", "@keyset"),
    expected_container={"errors": ["E_KEY_EXPIRED"]},
    records=[

    ],
    notes=_S5F3
    + ", S5-FIX3/W (§5.3, §11.3; decided; review A FIX2 high 1, osc_8101 o00542 "
    "of review A's generator, minimised, with fresh keys): the manifest is signed by "
    "s5f3-o1, whose declarations decl-f1-1 and decl-f1-0 (T3) name valid_until .008 and T4; "
    "the manifest's created_at (T5) is after both, so whatever window s5f3-o1 takes the "
    "manifest signature is outside it: E_KEY_EXPIRED, a definite failure that stops the "
    "container before the records. Reporting an instant outside every possible window as "
    "undecided gives E_KEY_UNKNOWN instead. decl-f3-1 names an inverted window and takes "
    "part like any other.",
)



declare(
    "key-lifecycle",
    "negative-read-propagation-cycle-undecided",
    "container",
    "container",
    "unverifiable",
    errors=("E_DEPENDENCY_UNDECIDED", "E_KEY_UNKNOWN"),
    notices=("N_KEY_UNDECLARED",),
    build=lambda case_dir: _s5f3_propagation_files(),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "t", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "x", "verdict": "unverifiable", "errors": ["E_DEPENDENCY_UNDECIDED"]},
    ],
    notes=_S5F3
    + ", S5-FIX3/N (§5.3 step 5, §8.4; decided, its code by principle): x declares the fresh key s5f3-h "
    "(no window, cosigned by org-1), carries no sensitivity and is derived_from t, an internal "
    "note signed by s5f3-h whose only material is x. x valid makes t valid, and then x fails "
    "label propagation, which takes the material away again: an odd cycle through label "
    "propagation. t is only possibly valid, so the propagation read of x is undecided: x is "
    "E_DEPENDENCY_UNDECIDED and t has no certain material (E_KEY_UNKNOWN). Pins the "
    "propagation call site of the negative read.",
)


declare(
    "key-lifecycle",
    "negative-read-consent-target-cycle-undecided",
    "container",
    "container",
    "unverifiable",
    errors=("E_DEPENDENCY_UNDECIDED", "E_KEY_UNKNOWN"),
    notices=("N_KEY_UNDECLARED",),
    build=lambda case_dir: _s5f3_consent_target_files(),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "c", "verdict": "valid", "errors": []},
        {"id": "t", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "x", "verdict": "unverifiable", "errors": ["E_DEPENDENCY_UNDECIDED"]},
    ],
    notes=_S5F3
    + ", S5-FIX3/N (§5.3 step 5, §8.6; decided, its code by principle): x declares the fresh key s5f3-h and "
    "cites t in labels.consent; t is a weave.consent.revoked of c, signed by s5f3-h, whose only "
    "material is x. x valid makes t a valid withdrawal record cited as consent, and x fails; "
    "x failed leaves t without material and x passes: an odd cycle through the cited consent "
    "record itself. t is only possibly valid, so x is E_DEPENDENCY_UNDECIDED and t is "
    "E_KEY_UNKNOWN. Pins the call site that reads the cited consent record (not its "
    "revocation, which key-lifecycle/negative-read-consent-cycle-undecided pins).",
)


declare(
    "key-lifecycle",
    "negative-read-grant-revocation-cycle-undecided",
    "container",
    "container",
    "unverifiable",
    errors=("E_DEPENDENCY_UNDECIDED", "E_GRANT_UNRESOLVED", "E_KEY_UNKNOWN"),
    notices=("N_KEY_UNDECLARED", "N_REF_UNVERIFIABLE"),
    build=lambda case_dir: _s5f3_grant_revocation_files(),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "a", "verdict": "unverifiable", "errors": ["E_GRANT_UNRESOLVED"]},
        {"id": "g", "verdict": "valid", "errors": []},
        {"id": "rv", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "x", "verdict": "unverifiable", "errors": ["E_DEPENDENCY_UNDECIDED"]},
    ],
    notes=_S5F3
    + ", S5-FIX3/N (§5.3 step 5, §9.3, §6.4; decided, its code by principle): g grants agent-1 and names "
    "s5f3-h as a revoker; rv (T2) revokes g and is signed by s5f3-h, whose only material is x; "
    "a (T3) is agent-1's action under g; x declares s5f3-h and cites a with the kind claim "
    "weave.grant (a is an example.note), a mismatch that counts only if a is valid. x valid "
    "makes rv valid and a revoked, so the claim is not contradicted and x stays valid; x "
    "failed leaves rv without material, a valid and the claim contradicted, so x stays "
    "failed: two consistent states through the grant revocation. rv is only "
    "possibly valid, so the revocation of g is undecided: a is E_GRANT_UNRESOLVED (not "
    "E_GRANT_REVOKED), x is E_DEPENDENCY_UNDECIDED and rv is E_KEY_UNKNOWN. Pins the grant "
    "revocation call site of the negative read.",
)


declare(
    "key-lifecycle",
    "window-duplicate-declarations-one-window",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _s5f3_duplicate_window_files(),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "d1", "verdict": "valid", "errors": []},
        {"id": "d2", "verdict": "valid", "errors": []},
        {"id": "n", "verdict": "valid", "errors": []},
    ],
    notes=_S5F3
    + ", S5-FIX3/W (§5.3 step 2; design P10; review A medium 1 of S5-FIX2): d1 (T1) and d2 "
    "(T2) both declare s5f3-d with valid_until T9, each cosigned by human-1; n (T3) is "
    "signed by s5f3-d. d1 is certain, so the key may take only its window, and a window "
    "named twice is the same window: everything is valid. Witnesses the reading that the "
    "windows a key may take are a set (the documented-equivalent ablation "
    "s5fix3-same-window-counted-twice).",
)


# ---------------------------------------------------------------------------
# S5-FIX4 (decision 2026-11-23 #3): the fourth revision of the S5 round. Positive
# reads (a check that passes only when another record is valid) read the negation
# through the fixed reads of S5-FIX3/N; the review evidence of S5-FIX3 as vectors.
# ---------------------------------------------------------------------------

_S5F4 = "S5-FIX4 (decision 2026-11-23 #3)"


def _s5f4_window_gadget() -> list[dict[str, Any]]:
    """S5-FIX4: review A's minimal gadget: s5f-f1 and s5f-f2 may take no window or valid_until T0.

    d1 and d2 (T1, valid_until T0) declare s5f-f1 and s5f-f2, each cosigned by org-1 and the
    other key; a2 and b2 (T2, no window) declare them again, cosigned by human-1. A signature
    by s5f-f1 at T0 is inside every window the key may take; one after T0 is undecided.
    """
    decl = recordlib.key_declaration
    return [
        decl("s5f-f1", record_id="d1", recorded_at=recordlib.T1, cosigners=("org-1", "s5f-f2"), valid_until=recordlib.T0),
        decl("s5f-f2", record_id="d2", recorded_at=recordlib.T1, cosigners=("org-1", "s5f-f1"), valid_until=recordlib.T0),
        decl("s5f-f1", record_id="a2", recorded_at=recordlib.T2, cosigners=("human-1",)),
        decl("s5f-f2", record_id="b2", recorded_at=recordlib.T2, cosigners=("human-1",)),
    ]


def _s5f4_consent_target_files() -> dict[str, bytes]:
    """S5-FIX4: a consent revocation whose consent grant is only possibly valid (review A minrevref m1)."""
    consent = recordlib.build_record(
        kind="weave.consent.granted",
        id="c1",
        actor=recordlib.actor("s5f-f1"),
        body={
            "purpose": "p",
            "scope": ["s"],
            "valid_from": recordlib.T0,
            "valid_until": None,
            "data_subject": None,
            "terms": None,
        },
        stage="accepted",
        recorded_at=recordlib.T3,
    )
    consent = recordlib.signed(consent, "s5f-f1")
    revocation = recordlib.build_record(
        kind="weave.consent.revoked",
        id="r1",
        actor=recordlib.actor("human-1"),
        body={
            "revokes": _s5f3_ref(consent, "weave.consent.granted"),
            "effective_at": recordlib.T4,
            "reason": None,
        },
        stage="accepted",
        recorded_at=recordlib.T4,
    )
    return _s5f_container(_s5f4_window_gadget() + [consent, recordlib.signed(revocation, "human-1")])


def _s5f4_grant_target_files() -> dict[str, bytes]:
    """S5-FIX4: a grant revocation whose grant is only possibly valid (review A minrevref m2)."""
    grant = root_grant(record_id="g", granter="s5f-f1", revocation=("human-1",), valid_from=recordlib.T3, recorded_at=recordlib.T3)
    revocation = grant_revocation(grant, record_id="gr", signer="human-1", effective_at=recordlib.T4)
    action = agent_action(grant, record_id="act", key_name="agent-1", recorded_at=recordlib.T5, stage="accepted")
    return _s5f_container(_s5f4_window_gadget() + [grant, revocation, action])


def _s5f4_successor_files() -> dict[str, bytes]:
    """S5-FIX4: a grant revocation signed by the granter's successor through a possibly valid rotation."""
    declaration = recordlib.key_declaration("s5f3-z", record_id="dz", recorded_at=recordlib.T1, cosigners=("human-1",))
    grant = root_grant(record_id="g", granter="s5f-f1", valid_from=recordlib.T0, recorded_at=recordlib.T0)
    rotation = key_rotation(record_id="rot", old_name="s5f-f1", new_name="s5f3-z", signers=("s5f-f1", "s5f3-z"), recorded_at=recordlib.T3)
    revocation = grant_revocation(grant, record_id="gr", signer="s5f3-z", effective_at=recordlib.T4)
    action = agent_action(grant, record_id="act", key_name="agent-1", recorded_at=recordlib.T5, stage="accepted")
    return _s5f_container(_s5f4_window_gadget() + [declaration, grant, rotation, revocation, action])


def _s5f4_material_records(revoker: str) -> list[dict[str, Any]]:
    """S5-FIX4: c, x (cites c in labels.consent) and r (withdraws c from T1, signed by *revoker*)."""
    consent = _s5f3_consent_grant("c")
    declaration = _s5f3_declaration_of_h(
        labels={"sensitivity": "internal", "consent": _s5f3_ref(consent, "weave.consent.granted")}
    )
    revocation = recordlib.build_record(
        kind="weave.consent.revoked",
        id="r",
        actor=recordlib.actor(revoker),
        body={
            "revokes": _s5f3_ref(consent, "weave.consent.granted"),
            "effective_at": recordlib.T1,
            "reason": None,
        },
        stage="accepted",
        recorded_at=recordlib.T1,
    )
    return [consent, declaration, recordlib.signed(revocation, revoker)]


def _s5f4_step10_records() -> list[dict[str, Any]]:
    """S5-FIX4: t (example.note of human-1) and x citing it with the kind claim weave.grant."""
    target = _s5f3_note("t", "human-1", recordlib.T1)
    declaration = _s5f3_declaration_of_h(
        refs=[{"rel": "supersedes", "ref": _s5f3_ref(target, "weave.grant")}]
    )
    return [target, declaration]


def _s5f4_tie_files(window_a: str | None, window_b: str | None) -> dict[str, bytes]:
    """S5-FIX4: two certain declarations of s5f3-h at the same instant naming different windows."""

    def window(until: str | None) -> dict[str, Any]:
        return {"valid_until": until} if until else {}

    first = recordlib.key_declaration("s5f3-h", record_id="da", recorded_at=recordlib.T2, cosigners=("human-1",), **window(window_a))
    second = recordlib.key_declaration("s5f3-h", record_id="db", recorded_at=recordlib.T2, cosigners=("org-1",), **window(window_b))
    return _s5f_container([first, second, _s5f3_note("n", "s5f3-h", recordlib.T3)])


declare(
    "key-lifecycle",
    "positive-read-consent-revocation-target-undecided",
    "container",
    "container",
    "unverifiable",
    errors=("E_DEPENDENCY_UNDECIDED", "E_KEY_UNKNOWN"),
    notices=("N_KEY_TOFU",),
    build=lambda case_dir: _s5f4_consent_target_files(),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "a2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "b2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "c1", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "d1", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "d2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "r1", "verdict": "unverifiable", "errors": ["E_DEPENDENCY_UNDECIDED"]},
    ],
    notes=_S5F4
    + ", S5-FIX3/N completed (§5.3 step 5, §8.6; S5-FIX4/P, decided by principle, decision "
    "2026-11-23 #3 ①, applying 2026-11-21 #3 ②; the code by principle, ③; review A high 1 of S5-FIX3, minrevref m1): d1, d2 (T1, "
    "valid_until T0) and a2, b2 (T2, no window) make the windows of s5f-f1 and s5f-f2 "
    "undecided (two consistent states). c1 is a consent grant signed by s5f-f1 at T3, valid "
    "in the state where s5f-f1 has no window and E_KEY_EXPIRED in the other; r1 (T4, signed "
    "by human-1) withdraws c1. A consent revocation passes only when its revokes target is "
    "valid, so r1 is valid in the first state: the strict computation does not find c1 valid "
    "but c1 is in the possible set, so r1 is E_DEPENDENCY_UNDECIDED (unverifiable), not "
    "E_CONSENT_REVOKE_REF (invalid), which both verifiers reported at S5-FIX3.",
)


declare(
    "key-lifecycle",
    "positive-read-grant-revocation-target-undecided",
    "container",
    "container",
    "unverifiable",
    errors=("E_GRANT_UNRESOLVED", "E_KEY_UNKNOWN"),
    notices=("N_KEY_TOFU",),
    build=lambda case_dir: _s5f4_grant_target_files(),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "a2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "act", "verdict": "unverifiable", "errors": ["E_GRANT_UNRESOLVED"]},
        {"id": "b2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "d1", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "d2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "g", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "gr", "verdict": "unverifiable", "errors": ["E_GRANT_UNRESOLVED"]},
    ],
    notes=_S5F4
    + ", S5-FIX3/N completed (§5.3 step 5, §5.5.4; S5-FIX4/P, decided by principle, decision "
    "2026-11-23 #3 ①, applying 2026-11-21 #3 ②; the code by principle, ③; review A high 1 "
    "of S5-FIX3, minrevref m2): the window "
    "gadget of key-lifecycle/positive-read-consent-revocation-target-undecided; g is a root "
    "grant of s5f-f1 (T3) to agent-1 naming human-1 as a revoker, gr (T4, signed by human-1) "
    "revokes g and act (T5) is agent-1's action under g. g is valid only in the state where "
    "s5f-f1 has no window, so gr, which passes only when g is valid, is E_GRANT_UNRESOLVED "
    "(unverifiable), not E_GRANT_REVOKE_REF (invalid), which both verifiers reported at "
    "S5-FIX3; act cannot establish g either (E_GRANT_UNRESOLVED).",
)


declare(
    "key-lifecycle",
    "positive-read-grant-revocation-successor-undecided",
    "container",
    "container",
    "unverifiable",
    errors=("E_GRANT_UNRESOLVED", "E_KEY_UNKNOWN"),
    notices=("N_KEY_TOFU",),
    build=lambda case_dir: _s5f4_successor_files(),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "a2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "act", "verdict": "unverifiable", "errors": ["E_GRANT_UNRESOLVED"]},
        {"id": "b2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "d1", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "d2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "dz", "verdict": "valid", "errors": []},
        {"id": "g", "verdict": "valid", "errors": []},
        {"id": "gr", "verdict": "unverifiable", "errors": ["E_GRANT_UNRESOLVED"]},
        {"id": "rot", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
    ],
    notes=_S5F4
    + ", S5-FIX3/N completed (§5.3 step 5, §5.5.4; S5-FIX4/P, decided by principle, decision "
    "2026-11-23 #3 ①, applying 2026-11-21 #3 ②; the code by principle, ③; a case that no "
    "decision names, found by the S5-FIX4 inventory of the checks that pass only when another "
    "record is valid): the window gadget of "
    "key-lifecycle/positive-read-consent-revocation-target-undecided; g is a root grant of "
    "s5f-f1 recorded at T0 (inside every window the key may take, so g is valid) with no "
    "revocation list; dz (T1, cosigned by human-1) declares s5f3-z; rot (T3) rotates s5f-f1 "
    "to s5f3-z and its old-key signature is undecided; gr (T4) revokes g and is signed by "
    "s5f3-z only, an authorised revoker only as the granter's rotation successor (§5.5.4). "
    "rot is valid in the state where s5f-f1 has no window, and gr with it; the strict "
    "computation does not find rot valid but it supplies its facts in the possible outcome, "
    "so gr is E_GRANT_UNRESOLVED (unverifiable), not E_GRANT_REVOKE_SIGNER (invalid), which "
    "both verifiers reported at S5-FIX3; act is E_GRANT_UNRESOLVED through the undecided "
    "revocation.",
)


declare(
    "key-lifecycle",
    "step9-failed-declaration-signs-manifest",
    "container",
    "container",
    "invalid",
    errors=("E_CONSENT_REVOKED",),
    build=lambda case_dir: _s5f_container(_s5f4_material_records("human-1"), "s5f3-h"),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "c", "verdict": "valid", "errors": []},
        {"id": "r", "verdict": "valid", "errors": []},
        {"id": "x", "verdict": "invalid", "errors": ["E_CONSENT_REVOKED"]},
    ],
    notes=_S5F4
    + ", §5.3 \"Material for a signature check\" (S2-FIX5; review A medium 3 and review B "
    "medium 2 of S5-FIX3, mat910): x declares s5f3-h (cosigned by org-1) and cites the "
    "consent c, which r (human-1) withdraws from T1, so x fails step (9) for certain "
    "(E_CONSENT_REVOKED). The manifest is signed by s5f3-h, whose only material is x. A "
    "declaration that fails a check other than the §14.1 structural group still supplies the "
    "material a manifest signature is verified against: the manifest signature passes and the "
    "container has no container error. Appendix A of S5-FIX3 said such a declaration supplies "
    "no material; S5-FIX4 corrects it to the reading of §5.3 that both verifiers implement.",
)


declare(
    "key-lifecycle",
    "step10-failed-declaration-signs-manifest",
    "container",
    "container",
    "invalid",
    errors=("E_REF_KIND_MISMATCH",),
    notices=("N_KIND_UNKNOWN_OPAQUE",),
    build=lambda case_dir: _s5f_container(_s5f4_step10_records(), "s5f3-h"),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "t", "verdict": "valid", "errors": []},
        {"id": "x", "verdict": "invalid", "errors": ["E_REF_KIND_MISMATCH"]},
    ],
    notes=_S5F4
    + ", §5.3 \"Material for a signature check\" (S2-FIX5; review A medium 3 of S5-FIX3, "
    "mat910): x declares s5f3-h and cites t (an example.note of human-1) with the kind claim "
    "weave.grant, so x fails step (10) for certain (E_REF_KIND_MISMATCH); the manifest is "
    "signed by s5f3-h, whose only material is x, and verifies: a declaration failing step "
    "(10) still supplies the material of a manifest signature.",
)


declare(
    "key-lifecycle",
    "step9-failed-declaration-cosigns",
    "container",
    "container",
    "invalid",
    errors=("E_CONSENT_REVOKED", "E_KEY_UNTRUSTED"),
    build=lambda case_dir: _s5f_container(
        _s5f4_material_records("human-1")
        + [recordlib.key_declaration("s5f-f1", record_id="y", recorded_at=recordlib.T3, cosigners=("s5f3-h",))],
        "human-1",
    ),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "c", "verdict": "valid", "errors": []},
        {"id": "r", "verdict": "valid", "errors": []},
        {"id": "x", "verdict": "invalid", "errors": ["E_CONSENT_REVOKED"]},
        {"id": "y", "verdict": "unverifiable", "errors": ["E_KEY_UNTRUSTED"]},
    ],
    notes=_S5F4
    + ", §5.3 \"Material for a signature check\" (S2-FIX5; review A medium 3 of S5-FIX3, "
    "mat910): the records of key-lifecycle/step9-failed-declaration-signs-manifest (x fails "
    "step (9) for certain) and y (T3), a declaration of s5f-f1 cosigned only by s5f3-h. The "
    "cosignature is verified against the material of x, which fails step (9), and passes; x "
    "establishes no trust (it is not semantically valid), so y is E_KEY_UNTRUSTED rather "
    "than E_KEY_UNKNOWN. e63ef40's H1 found y valid (a base divergence that S5-FIX3 closed).",
)


declare(
    "key-lifecycle",
    "equal-time-windows-earlier-digest-names-none",
    "container",
    "container",
    "valid",
    notices=("N_KEY_TOFU", "N_KIND_UNKNOWN_OPAQUE"),
    build=lambda case_dir: _s5f4_tie_files(recordlib.T1, None),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "da", "verdict": "valid", "errors": []},
        {"id": "db", "verdict": "valid", "errors": []},
        {"id": "n", "verdict": "valid", "errors": []},
    ],
    notes=_S5F4
    + ", §5.3 step 2, declaration-resolution order (S1; review A medium 4 of S5-FIX3, tiewin "
    "tie0): da (cosigned by human-1, valid_until T1) and db (cosigned by org-1, no window) "
    "both declare s5f3-h at the same recorded_at T2 and are both certain, so only the record "
    "digest orders them: db (sha256:0cfb583d...) comes before da (sha256:20dd0ea9...), governs, "
    "names no window, and n (T3, signed by s5f3-h) is valid. With the digest order reversed "
    "at the window resolution call site alone, da would govern and every record would be "
    "E_KEY_EXPIRED. This vector and the three equal-time-windows-earlier-digest-* vectors "
    "after it pin that call site in both verifiers.",
)


declare(
    "key-lifecycle",
    "equal-time-windows-earlier-digest-names-t1",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_EXPIRED",),
    notices=("N_KEY_TOFU",),
    build=lambda case_dir: _s5f4_tie_files(None, recordlib.T1),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "da", "verdict": "invalid", "errors": ["E_KEY_EXPIRED"]},
        {"id": "db", "verdict": "invalid", "errors": ["E_KEY_EXPIRED"]},
        {"id": "n", "verdict": "invalid", "errors": ["E_KEY_EXPIRED"]},
    ],
    notes=_S5F4
    + ", §5.3 step 2, declaration-resolution order (review A medium 4 of S5-FIX3, tiewin "
    "tie1): as key-lifecycle/equal-time-windows-earlier-digest-names-none with the windows "
    "swapped: da names no window, db names valid_until T1, and db (sha256:363f0f42...) comes "
    "before da (sha256:b1cd95f5...), so the window ends at T1 and da, db (T2) and n (T3) are "
    "E_KEY_EXPIRED.",
)


declare(
    "key-lifecycle",
    "equal-time-windows-earlier-digest-names-t1-later-t4",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_EXPIRED",),
    notices=("N_KEY_TOFU",),
    build=lambda case_dir: _s5f4_tie_files(recordlib.T1, recordlib.T4),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "da", "verdict": "invalid", "errors": ["E_KEY_EXPIRED"]},
        {"id": "db", "verdict": "invalid", "errors": ["E_KEY_EXPIRED"]},
        {"id": "n", "verdict": "invalid", "errors": ["E_KEY_EXPIRED"]},
    ],
    notes=_S5F4
    + ", §5.3 step 2, declaration-resolution order (review A medium 4 of S5-FIX3, tiewin "
    "tie2): da names valid_until T1 and db valid_until T4, both at T2; da "
    "(sha256:20dd0ea9...) comes before db (sha256:58fa9fa5...) and governs, so every record is "
    "E_KEY_EXPIRED; with db governing all would be valid.",
)


declare(
    "key-lifecycle",
    "equal-time-windows-earlier-digest-names-t4-later-t1",
    "container",
    "container",
    "valid",
    notices=("N_KEY_TOFU", "N_KIND_UNKNOWN_OPAQUE"),
    build=lambda case_dir: _s5f4_tie_files(recordlib.T4, recordlib.T1),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "da", "verdict": "valid", "errors": []},
        {"id": "db", "verdict": "valid", "errors": []},
        {"id": "n", "verdict": "valid", "errors": []},
    ],
    notes=_S5F4
    + ", §5.3 step 2, declaration-resolution order (review A medium 4 of S5-FIX3, tiewin "
    "tie3): da names valid_until T4 and db valid_until T1, both at T2; da "
    "(sha256:1b3b1d45...) comes before db (sha256:363f0f42...) and governs, so every record is "
    "valid; with db governing all would be E_KEY_EXPIRED.",
)


# ---------------------------------------------------------------------------
# S6 (decision 2026-11-28 #5): the three-valued ladder of §9.5 (S6/X2) and the
# rulings on the H1 families 1, 2, 4 and 5 and the rotation material neighbour
# (S6/F1a, S6/F1b, S6/F2, S6/F4, S6/F5, S6/N).
# ---------------------------------------------------------------------------

_S6 = "S6 (decision 2026-11-28 #5)"


def _s6_possible_revocation(
    revoked: str = "human-2", *, at: str = recordlib.T2, reason: str = "retired"
) -> dict[str, Any]:
    """kr: a revocation of *revoked* signed by s5f-f1 after T0 (its signature is undecided).

    With the window gadget of S5-FIX4 (:func:`_s5f4_window_gadget`) s5f-f1 may take no
    window or valid_until T0: kr is valid in the consistent state where it takes none and
    E_KEY_EXPIRED in the other, so the strict computation does not find it valid and the
    lenient one does (a possibly valid revocation, S6/X2).
    """
    return recordlib.key_revocation(
        revoked,
        reason=reason,
        effective_at=at,
        recorded_at=at,
        signer_name="s5f-f1",
        record_id="kr",
    )


def _s6_consent(record_id: str, signer: str, recorded_at: str, **window: Any) -> dict[str, Any]:
    body = {
        "purpose": "vector test consent",
        "scope": ["test-scope"],
        "valid_from": window.get("valid_from", recordlib.T0),
        "valid_until": window.get("valid_until"),
        "data_subject": None,
        "terms": None,
    }
    record = recordlib.build_record(
        kind="weave.consent.granted",
        id=record_id,
        actor=recordlib.actor(signer),
        body=body,
        stage="accepted",
        recorded_at=recorded_at,
    )
    return recordlib.signed(record, signer)


def _s6_consent_revocation(
    record_id: str, consent: dict[str, Any], signer: str, at: str
) -> dict[str, Any]:
    record = recordlib.build_record(
        kind="weave.consent.revoked",
        id=record_id,
        actor=recordlib.actor(signer),
        body={
            "revokes": _s5f3_ref(consent, "weave.consent.granted"),
            "effective_at": at,
            "reason": None,
        },
        stage="accepted",
        recorded_at=at,
    )
    return recordlib.signed(record, signer)


def _s6_signatures_files() -> dict[str, bytes]:
    """S6/X2: a note and a rotation signed by human-2 after its possibly valid revocation."""
    return _s5f_container(
        _s5f4_window_gadget()
        + [
            _s6_possible_revocation(),
            _s5f3_note("n", "human-2", recordlib.T3),
            key_rotation(
                record_id="rot",
                old_name="human-2",
                new_name="key-new",
                signers=("human-2", "key-new"),
                recorded_at=recordlib.T3,
            ),
        ]
    )


def _s6_certain_failure_files() -> dict[str, bytes]:
    """S6/X2: a consent with an inverted window signed by human-2 after kr."""
    return _s5f_container(
        _s5f4_window_gadget()
        + [
            _s6_possible_revocation(),
            _s6_consent("cv", "human-2", recordlib.T3, valid_from=recordlib.T4, valid_until=recordlib.T1),
        ]
    )


def _s6_consent_read_files() -> dict[str, bytes]:
    """S6/X2: a consent revocation signed by human-2 after kr, read by a note citing the consent."""
    consent = _s5f3_consent_grant("c")
    cited = recordlib.signed(
        recordlib.note(
            "y",
            key_name="human-1",
            stage="accepted",
            recorded_at=recordlib.T4,
            labels={"sensitivity": "internal", "consent": _s5f3_ref(consent, "weave.consent.granted")},
        ),
        "human-1",
    )
    return _s5f_container(
        _s5f4_window_gadget()
        + [
            _s6_possible_revocation(),
            consent,
            _s6_consent_revocation("r2", consent, "human-2", recordlib.T3),
            cited,
        ]
    )


def _s6_kind_claim_files() -> dict[str, bytes]:
    """S6/X2: a note whose reference claims a wrong kind for the possibly valid revocation kr."""
    revocation = _s6_possible_revocation()
    citing = recordlib.signed(
        recordlib.note(
            "y",
            key_name="human-1",
            stage="accepted",
            recorded_at=recordlib.T3,
            refs=[{"rel": "supersedes", "ref": _s5f3_ref(revocation, "weave.grant")}],
        ),
        "human-1",
    )
    return _s5f_container(_s5f4_window_gadget() + [revocation, citing])


def _s6_signer_class_records() -> list[dict[str, Any]]:
    """S6/X2, §9.3: kr revokes key-old and is signed by s5f3-h, human only by an undecided x.

    s5f3-h has the rotation material of rot (human-2 to s5f3-h, T1), so its signature on
    kr is verified; its class comes only from x, which cites the consent c that r withdraws
    from T1, and r is signed by s5f-f1 at T1 (undecided), so x is E_DEPENDENCY_UNDECIDED.
    """
    consent = _s5f3_consent_grant("c")
    declaration = _s5f3_declaration_of_h(
        labels={"sensitivity": "internal", "consent": _s5f3_ref(consent, "weave.consent.granted")}
    )
    return _s5f4_window_gadget() + [
        consent,
        _s6_consent_revocation("r", consent, "s5f-f1", recordlib.T1),
        key_rotation(
            record_id="rot",
            old_name="human-2",
            new_name="s5f3-h",
            signers=("human-2", "s5f3-h"),
            recorded_at=recordlib.T1,
        ),
        declaration,
        recordlib.key_revocation(
            "key-old",
            reason="retired",
            effective_at=recordlib.T3,
            recorded_at=recordlib.T3,
            signer_name="s5f3-h",
            record_id="kr",
        ),
        _s5f3_note("n", "key-old", recordlib.T4),
    ]


def _s6_manifest_files() -> dict[str, bytes]:
    """S6/X2, §11.3: the manifest is signed by human-2, which kr possibly revokes before T5."""
    return _s5f_container(_s5f4_window_gadget() + [_s6_possible_revocation()], "human-2")


def _s6_previous_internal() -> dict[str, bytes]:
    """The previous container: one declaration of human-2, its manifest signed by human-2 at T3."""
    return recordlib.build_container(
        [recordlib.key_declaration("human-2")],
        level="L0",
        created_at=recordlib.T3,
        manifest_signers=("human-2",),
    )


def _s6_previous_link_files() -> dict[str, bytes]:
    """S6/X2, §11.5: the target holds kr; the previous manifest is signed by human-2 at T3."""
    previous = _s6_previous_internal()
    previous_bytes = previous["manifest.json"]
    files = wrap(
        recordlib.build_container(
            _s5f4_window_gadget() + [_s6_possible_revocation()],
            level="L0",
            created_at=recordlib.T5,
            manifest_signers=("human-1",),
            previous_manifest={"digest": recordlib.manifest_digest(previous_bytes)},
            previous_manifest_bytes=previous_bytes,
        )
    )
    return _prepend_previous_directory(files, previous)


def _s6_no_state_files() -> dict[str, bytes]:
    """S6/X2: the consent cycle of key-lifecycle/negative-read-consent-cycle-undecided and kr.

    x declares s5f3-h (cosigned by org-1) and cites c; r, signed by s5f3-h, withdraws c
    from T1, so no state of the window and validity choices is consistent. kr, signed by
    s5f3-h, retires human-2 from T2 and n is a note of human-2 at T3.
    """
    consent = _s5f3_consent_grant("c")
    declaration = _s5f3_declaration_of_h(
        labels={"sensitivity": "internal", "consent": _s5f3_ref(consent, "weave.consent.granted")}
    )
    return _s5f_container(
        [
            consent,
            declaration,
            _s6_consent_revocation("r", consent, "s5f3-h", recordlib.T1),
            recordlib.key_revocation(
                "human-2",
                reason="retired",
                effective_at=recordlib.T2,
                recorded_at=recordlib.T2,
                signer_name="s5f3-h",
                record_id="kr",
            ),
            _s5f3_note("n", "human-2", recordlib.T3),
        ]
    )


def _s6_keyset_files() -> dict[str, bytes]:
    """S6/X2: a keyset whose revocation of human-2 is possibly valid (S5-FIX3/N cycle).

    x (keyset) declares s5f3-h and cites the consent c; r, signed by s5f3-h, withdraws c
    from T1; kr, signed by s5f3-h, retires human-2 from T2. x valid gives s5f3-h material,
    r valid and x E_CONSENT_REVOKED: the cycle of key-lifecycle/negative-read-consent-cycle-undecided,
    so x and r are undecided and kr is possibly valid.
    """
    consent = _s5f3_consent_grant("c")
    declaration = _s5f3_declaration_of_h(
        labels={"sensitivity": "internal", "consent": _s5f3_ref(consent, "weave.consent.granted")}
    )
    declaration = recordlib.signed(
        {name: value for name, value in declaration.items() if name != "sigs"}, "s5f3-h"
    )
    revocation = recordlib.key_revocation(
        "human-2",
        reason="retired",
        effective_at=recordlib.T2,
        recorded_at=recordlib.T2,
        signer_name="s5f3-h",
        record_id="kr",
    )
    return {
        "keyset/key-declared-human-1.json": _keyset_copy("key-declared-human-1.json"),
        "keyset/key-declared-human-2.json": _keyset_copy("key-declared-human-2.json"),
        "keyset/key-declared-org-1.json": _keyset_copy("key-declared-org-1.json"),
        "keyset/c.json": canonical(consent),
        "keyset/x.json": canonical(declaration),
        "keyset/r.json": canonical(_s6_consent_revocation("r", consent, "s5f3-h", recordlib.T1)),
        "keyset/kr.json": canonical(revocation),
    }


def _s6_target_note_files() -> dict[str, bytes]:
    files = _s6_keyset_files()
    files["record.json"] = canonical(_s5f3_note("n", "human-2", recordlib.T3))
    return files


def _s6_target_revocation_files() -> dict[str, bytes]:
    files = _s6_keyset_files()
    files["record.json"] = canonical(
        recordlib.key_revocation(
            "key-old",
            reason="retired",
            effective_at=recordlib.T3,
            recorded_at=recordlib.T3,
            signer_name="human-2",
            record_id="kr-target",
        )
    )
    return files


def _s6_cross_class_rotation_files() -> dict[str, bytes]:
    """S6/F1a: human-2 (human) rotates to org-1 (organization) with actor.type human."""
    return _s5f_container(
        [
            key_rotation(
                record_id="rot",
                old_name="human-2",
                new_name="org-1",
                signers=("human-2", "org-1"),
                recorded_at=recordlib.T1,
            )
        ]
    )


def _s6_cosigned_consent_files() -> dict[str, bytes]:
    """S6/F1b: a consent grant of org-1 also signed by human-1, and a grant of human-1 cosigned by org-1."""
    consent = _s6_consent("c", "org-1", recordlib.T1)
    consent = recordlib.signed(
        {name: value for name, value in consent.items() if name != "sigs"}, ["org-1", "human-1"]
    )
    grant = root_grant(record_id="g", granter="human-1", recorded_at=recordlib.T1)
    grant = recordlib.signed(
        {name: value for name, value in grant.items() if name != "sigs"}, ["human-1", "org-1"]
    )
    return _s5f_container([consent, grant])


def _s6_inverted_keyset_files() -> dict[str, bytes]:
    """S6/F2: the keyset declares human-2 with valid_from T2 after valid_until T1."""
    inverted = recordlib.key_declaration(
        "human-2",
        record_id="key-declared-human-2-inverted",
        valid_from=recordlib.T2,
        valid_until=recordlib.T1,
    )
    files = {
        "keyset/key-declared-human-1.json": _keyset_copy("key-declared-human-1.json"),
        "keyset/key-declared-human-2.json": canonical(inverted),
    }
    files.update(_s5f_container([_s5f3_note("n", "human-2", recordlib.T3)]))
    return files


def _s6_placeholder_rung_files(effective_at: str) -> dict[str, bytes]:
    """S6/F4: key-lifecycle/revocation-judged-before-later-owner-revocation with a bad first rung."""
    return _s5_container(
        [
            _s5_revocation(
                "program-1",
                reason="retired",
                effective_at=effective_at,
                recorded_at=recordlib.T1,
                signers=("program-1",),
                record_id="rev-program-1",
            ),
            _s5_retire_human_1(recorded_at=recordlib.T2),
        ],
        "org-1",
    )


def _s6_resigned(
    record: dict[str, Any],
    signers: Sequence[str],
    *,
    actor: dict[str, Any] | None = None,
    body: dict[str, Any] | None = None,
    drop: Sequence[str] = (),
) -> dict[str, Any]:
    """*record* with actor or body members changed or dropped, signed again by *signers*."""
    unsigned = {name: value for name, value in record.items() if name != "sigs"}
    if actor:
        unsigned["actor"] = {**unsigned["actor"], **actor}
    members = {name: value for name, value in unsigned["body"].items() if name not in drop}
    members.update(body or {})
    unsigned["body"] = members
    return recordlib.signed(unsigned, list(signers))


def _s6_rotation(**changes: Any) -> dict[str, Any]:
    """S6/F5, S6/N: a rotation of human-2 to key-new signed by both, with members changed."""
    record = key_rotation(
        record_id="rot",
        old_name="human-2",
        new_name="key-new",
        signers=("human-2", "key-new"),
        recorded_at=recordlib.T1,
    )
    return _s6_resigned(record, ("human-2", "key-new"), **changes)


_S6_GADGET = (
    "the window gadget of key-lifecycle/positive-read-consent-revocation-target-undecided "
    "(d1, d2, a2, b2: s5f-f1 and s5f-f2 may take no window or valid_until T0); kr (T2) "
    "retires human-2 from T2 and is signed by s5f-f1, whose signature after T0 is "
    "undecided, so kr is valid in the consistent state where s5f-f1 takes no window and "
    "not valid in the other: the strict computation of its world does not find it valid, "
    "the lenient one does, and kr is possibly valid (S6/X2)"
)


declare(
    "key-lifecycle",
    "ladder-possible-revocation-undecides-signatures",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNKNOWN",),
    notices=("N_KEY_TOFU",),
    build=lambda case_dir: _s6_signatures_files(),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "a2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "b2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "d1", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "d2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "kr", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "n", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "rot", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
    ],
    notes=_S6
    + ", S6/X2 (§5.3, §9.5, the three-valued ladder; decided, points 1 and 2 of the "
    "decision): " + _S6_GADGET + ". n (a note) and rot (a rotation to "
    "key-new) are signed by human-2 at T3: invalid E_KEY_REVOKED in the state where kr is "
    "valid, valid in the other. A possibly valid revocation takes no certain effect; a "
    "signature that passes the certain revocations and fails with kr in force as well is "
    "undecided, so both are unverifiable E_KEY_UNKNOWN. Up to S6 the ladder was two-valued: "
    "kr revoked nothing and both were valid, which the state where kr is valid rejects "
    "(osc_8101 o00495 and o00994, osc_8102 o00784 of the S5 corpora had that shape).",
)


declare(
    "key-lifecycle",
    "ladder-certain-failure-after-possible-revocation",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNKNOWN",),
    notices=("N_KEY_TOFU",),
    build=lambda case_dir: _s6_certain_failure_files(),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "a2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "b2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "cv", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "d1", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "d2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "kr", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
    ],
    notes=_S6
    + ", S6/X2 (§5.3, §9.5, §14.5; point 3 of the decision): " + _S6_GADGET + ". cv is a "
    "consent grant of human-2 at T3 whose valid_from (T4) is after its valid_until (T1): "
    "invalid in every consistent state (E_KEY_REVOKED where kr is valid, "
    "E_CONSENT_VALIDITY in the other). Its signature is undecided at step (5), before the "
    "kind rule of step (7), so it is reported unverifiable E_KEY_UNKNOWN, as an undecided "
    "window is (key-lifecycle/window-unique-state-not-reached-from-no-window): the price "
    "of the three-valued ladder in precision, which does not enumerate states. The "
    "expectation was E_CONSENT_VALIDITY with the two-valued ladder.",
)


declare(
    "key-lifecycle",
    "ladder-revocation-signer-class-undecided",
    "container",
    "container",
    "unverifiable",
    errors=("E_DEPENDENCY_UNDECIDED", "E_KEY_UNKNOWN"),
    notices=("N_KEY_TOFU",),
    build=lambda case_dir: _s5f_container(_s6_signer_class_records()),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "a2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "b2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "c", "verdict": "valid", "errors": []},
        {"id": "d1", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "d2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "kr", "verdict": "unverifiable", "errors": ["E_DEPENDENCY_UNDECIDED"]},
        {"id": "n", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "r", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "rot", "verdict": "valid", "errors": []},
        {"id": "x", "verdict": "unverifiable", "errors": ["E_DEPENDENCY_UNDECIDED"]},
    ],
    notes=_S6
    + ", S6/X2 (§9.3 three-valued, §5.3 step 5; point 2 of the decision, pf_9902 p00442 of "
    "the S5 corpora): the window gadget of "
    "key-lifecycle/positive-read-consent-revocation-target-undecided; r (T1, signed by "
    "s5f-f1, undecided) withdraws the consent c; rot (T1) rotates human-2 to s5f3-h, so "
    "s5f3-h has explicit material; x declares s5f3-h (human, cosigned by org-1) and cites "
    "c, so x is E_DEPENDENCY_UNDECIDED. kr (T3) retires key-old and is signed by s5f3-h "
    "only, whose signature is verified but which is declared human only by x. The strict "
    "computation does not find x valid, so the signer rule of §9.3 fails there; x is in "
    "Uv, so the failure is not certain: kr is E_DEPENDENCY_UNDECIDED, not invalid "
    "E_KEY_REVOKE_SIGNER (the two-valued reading, S5-FIX4/P), and possibly valid (the "
    "lenient computation finds x and kr valid). n, a note of key-old at T4, is then "
    "undecided (E_KEY_UNKNOWN) instead of valid.",
)


declare(
    "key-lifecycle",
    "ladder-possible-revocation-consent-read",
    "container",
    "container",
    "unverifiable",
    errors=("E_DEPENDENCY_UNDECIDED", "E_KEY_UNKNOWN"),
    notices=("N_KEY_TOFU",),
    build=lambda case_dir: _s6_consent_read_files(),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "a2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "b2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "c", "verdict": "valid", "errors": []},
        {"id": "d1", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "d2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "kr", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "r2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "y", "verdict": "unverifiable", "errors": ["E_DEPENDENCY_UNDECIDED"]},
    ],
    notes=_S6
    + ", S6/X2 (§5.3 step 5, §8.6; nf_9702 n00108 of the S5 corpora): " + _S6_GADGET
    + ". r2 (T3, signed by human-2) withdraws the consent c of human-1 from T3, and y (a "
    "note of human-1 at T4) cites c. r2 is undecided (E_KEY_UNKNOWN) through kr, so it is "
    "in Uv and the negative read of y is undecided: y is E_DEPENDENCY_UNDECIDED, not "
    "invalid E_CONSENT_REVOKED, which the two-valued ladder reported although the state "
    "where kr is valid has r2 not valid and y valid.",
)


declare(
    "key-lifecycle",
    "ladder-possible-revocation-kind-claim",
    "container",
    "container",
    "unverifiable",
    errors=("E_DEPENDENCY_UNDECIDED", "E_KEY_UNKNOWN"),
    notices=("N_KEY_TOFU",),
    build=lambda case_dir: _s6_kind_claim_files(),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "a2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "b2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "d1", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "d2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "kr", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "y", "verdict": "unverifiable", "errors": ["E_DEPENDENCY_UNDECIDED"]},
    ],
    notes=_S6
    + ", S6/X2 (§5.3 step 5, §6.4): " + _S6_GADGET + ". y (a note of human-1 at T3) "
    "cites kr with the kind claim weave.grant. The claim contradicts kr when kr is valid "
    "(E_REF_KIND_MISMATCH); kr is in Uv from its world on, so the read is undecided and y "
    "is E_DEPENDENCY_UNDECIDED. With the two-valued ladder kr was outside Uv and y was "
    "valid. The vector pins that a possibly valid revocation record joins Uv.",
)


declare(
    "key-lifecycle",
    "ladder-no-global-state-fails-closed",
    "container",
    "container",
    "unverifiable",
    errors=("E_DEPENDENCY_UNDECIDED", "E_KEY_UNKNOWN"),
    notices=("N_KEY_UNDECLARED",),
    build=lambda case_dir: _s6_no_state_files(),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "c", "verdict": "valid", "errors": []},
        {"id": "kr", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "n", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "r", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "x", "verdict": "unverifiable", "errors": ["E_DEPENDENCY_UNDECIDED"]},
    ],
    notes=_S6
    + ", S6/X2 (§5.3, §9.5; nf_9702 n00440 of the S5 corpora): the odd consent cycle of "
    "key-lifecycle/negative-read-consent-cycle-undecided (x declares s5f3-h and cites c, r "
    "signed by s5f3-h withdraws c), so no state of the world is consistent; kr (T2), "
    "signed by s5f3-h, retires human-2 and is possibly valid; n is a note of human-2 at "
    "T3. There is no global consistent state at all; the three-valued ladder still "
    "accepts nothing it cannot establish: n is E_KEY_UNKNOWN. The two-valued ladder found "
    "n valid.",
)


declare(
    "key-lifecycle",
    "ladder-record-target-possible-revocation",
    "record",
    "record.json",
    "unverifiable",
    errors=("E_KEY_UNKNOWN",),
    build=lambda case_dir: _s6_target_note_files(),
    args=("--keys", "keyset"),
    notes=_S6
    + ", S6/X2 (§9.5, a record target): the keyset holds human-1, human-2 and org-1 and "
    "the consent cycle of key-lifecycle/negative-read-consent-cycle-undecided (c, x "
    "declaring s5f3-h without a cosignature, as a keyset declaration needs none, and r "
    "signed by s5f3-h), and kr (T2), signed by s5f3-h, retiring human-2: kr is possibly "
    "valid. The target n is a note of human-2 at T3, outside its own context; it is "
    "judged against the keyset's outcome with kr held as possible, so its signature is "
    "undecided (E_KEY_UNKNOWN). The two-valued ladder found it valid.",
)


declare(
    "key-lifecycle",
    "ladder-revocation-target-possible-revocation",
    "record",
    "record.json",
    "unverifiable",
    errors=("E_KEY_UNKNOWN",),
    build=lambda case_dir: _s6_target_revocation_files(),
    args=("--keys", "keyset"),
    notes=_S6
    + ", S6/X2 (§9.5, a record target that is a revocation): the keyset of "
    "key-lifecycle/ladder-record-target-possible-revocation; the target kr-target (T3) "
    "retires key-old and is signed by human-2. It is judged in the world of the keyset "
    "revocations ordered before it, which holds kr as possibly valid, so its signature is "
    "undecided (E_KEY_UNKNOWN). The two-valued ladder found it valid.",
)


declare(
    "container",
    "manifest-signer-possible-revocation",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNKNOWN",),
    notices=("N_KEY_TOFU",),
    build=lambda case_dir: _s6_manifest_files(),
    args=("--keys", "@keyset"),
    expected_container={"errors": ["E_KEY_UNKNOWN"]},
    records=[
        {"id": "a2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "b2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "d1", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "d2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "kr", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
    ],
    notes=_S6
    + ", S6/X2 (§11.3): " + _S6_GADGET + ". The manifest is signed by human-2 at its "
    "created_at T5. The entry passes the certain revocations and fails with kr in force: "
    "an entry whose key cannot be established, E_KEY_UNKNOWN (the record pipeline runs), "
    "as an entry whose window is undecided (S5-FIX4/T). The two-valued ladder found the "
    "manifest signature valid.",
)


declare(
    "container",
    "previous-link-possible-revocation",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_UNKNOWN", "E_MANIFEST_CHAIN"),
    notices=("N_KEY_TOFU", "N_PREVIOUS_SIG_UNVERIFIED"),
    build=lambda case_dir: _s6_previous_link_files(),
    args=("--keys", "@keyset", "--previous", "previous-container"),
    expected_container={"errors": ["E_MANIFEST_CHAIN"]},
    records=[
        {"id": "a2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "b2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "d1", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "d2", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
        {"id": "kr", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
    ],
    notes=_S6
    + ", S6/X2 (§11.5; by principle): " + _S6_GADGET + ". The supplied previous container's "
    "manifest is signed by human-2 at its created_at T3, after kr's effective_at. The "
    "link is proved only when every previous signature entry passes in the target's key "
    "state; with kr possibly valid it cannot be proved, so the link fails "
    "(E_MANIFEST_CHAIN), as for an entry whose window is undecided. The two-valued ladder "
    "proved the link.",
)


declare(
    "key-lifecycle",
    "rotation-cross-class-invalid",
    "container",
    "container",
    "invalid",
    errors=("E_ACTOR_KEY_TYPE_MISMATCH",),
    build=lambda case_dir: _s6_cross_class_rotation_files(),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "rot", "verdict": "invalid", "errors": ["E_ACTOR_KEY_TYPE_MISMATCH"]},
    ],
    notes=_S6
    + ", S6/F1a (§9.2 rule 4; point 4 of the decision, the H1 reading, ak_9801 c00583 of "
    "the S5 corpora): rot rotates human-2 (human) to org-1 (organization), signed by "
    "both, with actor.type human. A cross-class rotation is invalid: each key's governing "
    "class (§5.3) is compared with actor.type after the two signer checks "
    "(E_ACTOR_KEY_TYPE_MISMATCH). The Python verifier found it valid up to S6.",
)


declare(
    "key-lifecycle",
    "signer-constrained-cosigners-not-compared",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _s6_cosigned_consent_files(),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "c", "verdict": "valid", "errors": []},
        {"id": "g", "verdict": "valid", "errors": []},
    ],
    notes=_S6
    + ", S6/F1b (§5.1 paragraph 2, Q30; point 5 of the decision, the H1 reading, ak_9801 "
    "r00252 of the S5 corpora): c is a consent grant of org-1 also signed by human-1, g a "
    "root grant of human-1 also signed by org-1. Both kinds are signer-constrained (§7.2): "
    "their additional signatures are governed by the kind page, so the class of human-1 "
    "on an organization's consent, and of org-1 on a human's grant, is not compared with "
    "actor.type; both are valid. The Python verifier reported E_ACTOR_KEY_TYPE_MISMATCH "
    "for both up to S6.",
)


declare(
    "key-lifecycle",
    "keyset-inverted-window-key-unknown",
    "container",
    "container",
    "unverifiable",
    errors=("E_KEY_UNKNOWN",),
    notices=("N_KEY_UNDECLARED",),
    build=lambda case_dir: _s6_inverted_keyset_files(),
    args=("--keys", "keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "n", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
    ],
    notes=_S6
    + ", S6/F2 (§5.3, §9.1 rule 5, §9.4; decided by principle, family 2 of decision "
    "2026-11-20 #1 ③, ks_1 k00260 of the S5 corpora): the keyset declares human-2 with "
    "valid_from T2 after valid_until T1. Such a declaration fails its own checks "
    "(E_KEY_VALIDITY) and establishes no trust, supplies no material and governs no "
    "window, so the note n of human-2 at T3 has a key with no material: E_KEY_UNKNOWN, "
    "not E_KEY_EXPIRED (e63ef40's H1 reading). Both verifiers already gave this outcome; "
    "the vector pins it.",
)


declare(
    "key-lifecycle",
    "ladder-rung-by-kind-effective-after-recorded",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_REVOKE_EFFECTIVE",),
    notices=("N_NO_HUMAN_SIGNATURE",),
    build=lambda case_dir: _s6_placeholder_rung_files("2027-01-01T00:00:00.000Z"),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "rev-human-1", "verdict": "valid", "errors": []},
        {"id": "rev-program-1", "verdict": "invalid", "errors": ["E_KEY_REVOKE_EFFECTIVE"]},
    ],
    notes=_S6
    + ", S6/F4 (§9.5; point 6 of the decision, decided): "
    "key-lifecycle/revocation-judged-before-later-owner-revocation with rev-program-1's "
    "effective_at moved to 2027-01-01, after its recorded_at T1. A record takes its place "
    "in the §9.5 order by its kind, whatever its validity: rev-program-1 is judged in the "
    "world before rev-human-1, where program-1 still has its material, and fails §9.3 "
    "(E_KEY_REVOKE_EFFECTIVE); it revokes nothing. Placed by structural validity or by the "
    "context-free checks instead, it would be judged in the last world, where "
    "rev-human-1 has taken program-1's material, and be E_KEY_UNKNOWN.",
)


declare(
    "key-lifecycle",
    "ladder-rung-by-kind-schema-invalid",
    "container",
    "container",
    "invalid",
    errors=("E_KIND_BODY_SCHEMA",),
    notices=("N_NO_HUMAN_SIGNATURE",),
    build=lambda case_dir: _s6_placeholder_rung_files("2026-02-29T00:00:00.000Z"),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "rev-human-1", "verdict": "valid", "errors": []},
        {"id": "rev-program-1", "verdict": "invalid", "errors": ["E_KIND_BODY_SCHEMA"]},
    ],
    notes=_S6
    + ", S6/F4 (§9.5; point 6 of the decision): as "
    "key-lifecycle/ladder-rung-by-kind-effective-after-recorded with an effective_at that "
    "is not a TS literal (2026-02-29). The record is still a rung by its kind, judged in "
    "the world before rev-human-1: its signature passes and its body fails the schema "
    "(E_KIND_BODY_SCHEMA). Placed by structural validity it would be E_KEY_UNKNOWN in the "
    "last world.",
)


declare(
    "key-lifecycle",
    "declaration-actor-key-differs-from-body-key",
    "record",
    "record.json",
    "invalid",
    errors=("E_ENV_ACTOR_KEY",),
    build=lambda case_dir: {
        "record.json": canonical(
            _s6_resigned(
                recordlib.key_declaration("human-2", record_id="d", recorded_at=recordlib.T1),
                ("human-2",),
                actor={"key": recordlib.kid("human-1")},
            )
        )
    },
    args=("--keys", "@keyset"),
    notes=_S6
    + ", S6/F5 (§9.1, the kind page's envelope requirement; point 7 of the decision, the "
    "Python reading, ak_9801 r00074 of the S5 corpora): a declaration of human-2 whose "
    "actor.key is human-1. The envelope requirement actor.key = body.key is the first "
    "kind rule of step (7): E_ENV_ACTOR_KEY. H1 reported E_ENV_ACTOR up to S6.",
)


declare(
    "key-lifecycle",
    "declaration-actor-key-before-owner",
    "record",
    "record.json",
    "invalid",
    errors=("E_ENV_ACTOR_KEY",),
    build=lambda case_dir: {
        "record.json": canonical(
            _s6_resigned(
                recordlib.key_declaration(
                    "agent-2", record_id="d", recorded_at=recordlib.T1, owner="human-1", cosigners=("human-1",)
                ),
                ("agent-2", "human-1"),
                actor={"key": recordlib.kid("agent-1")},
                drop=("owner",),
            )
        )
    },
    args=("--keys", "@keyset"),
    notes=_S6
    + ", S6/F5 (§9.1, §14.5 step (7); point 7 of the decision, ak_9801 c00116 of the S5 "
    "corpora): a declaration of agent-2 with no owner and actor.key agent-1. The envelope "
    "requirement comes before §9.1 rule 3: E_ENV_ACTOR_KEY, not E_KEY_OWNER_MISSING, which "
    "H1 reported up to S6.",
)


declare(
    "key-lifecycle",
    "declaration-actor-key-before-key-id",
    "record",
    "record.json",
    "invalid",
    errors=("E_ENV_ACTOR_KEY",),
    build=lambda case_dir: {
        "record.json": canonical(
            _s6_resigned(
                recordlib.key_declaration("human-2", record_id="d", recorded_at=recordlib.T1),
                ("human-2",),
                body={"key": recordlib.kid("human-1")},
            )
        )
    },
    args=("--keys", "@keyset"),
    notes=_S6
    + ", S6/F5 (§9.1, §14.5 step (7); point 7 of the decision, diff_fuzz seed 7177 of "
    "review A of S5-FIX4): a declaration whose body.key is human-1's key id, with "
    "human-2's public key and actor.key, signed by human-2. The envelope requirement "
    "comes before §9.1 rule 1: E_ENV_ACTOR_KEY, not E_KEY_ID_MISMATCH, which H1 reported "
    "up to S6.",
)


declare(
    "key-lifecycle",
    "declaration-owner-before-key-id",
    "record",
    "record.json",
    "invalid",
    errors=("E_KEY_OWNER_MISSING",),
    build=lambda case_dir: {
        "record.json": canonical(
            _s6_resigned(
                recordlib.key_declaration(
                    "agent-2", record_id="d", recorded_at=recordlib.T1, owner="human-1", cosigners=("human-1",)
                ),
                ("agent-2", "human-1"),
                actor={"key": recordlib.kid("agent-1")},
                body={"key": recordlib.kid("agent-1")},
                drop=("owner",),
            )
        )
    },
    args=("--keys", "@keyset"),
    notes=_S6
    + ", S6/F5 (§9.1, §14.5 step (7); point 7 of the decision, its sub-item: the order of "
    "the Python verifier): a declaration of agent-1's key id with agent-2's public key "
    "(rule 1 fails) and no owner (rule 3 fails). Rule 3's presence part comes before rule "
    "1: E_KEY_OWNER_MISSING, not E_KEY_ID_MISMATCH, which H1 reported up to S6.",
)


declare(
    "key-lifecycle",
    "rotation-actor-key-differs-from-old-key",
    "record",
    "record.json",
    "invalid",
    errors=("E_ENV_ACTOR_KEY",),
    build=lambda case_dir: {
        "record.json": canonical(_s6_rotation(actor={"key": recordlib.kid("key-new")}))
    },
    args=("--keys", "@keyset"),
    notes=_S6
    + ", S6/F5 (§9.2, the kind page's envelope requirement; point 7 of the decision): a "
    "rotation of human-2 to key-new, signed by both, whose actor.key is key-new. "
    "actor.key = body.old_key is the first kind rule of step (7): E_ENV_ACTOR_KEY. H1 "
    "reported E_ENV_ACTOR up to S6.",
)


declare(
    "key-lifecycle",
    "rotation-old-public-key-null",
    "record",
    "record.json",
    "invalid",
    errors=("E_KEY_ROTATION_KEYS",),
    build=lambda case_dir: {"record.json": canonical(_s6_rotation(body={"old_public_key": None}))},
    args=("--keys", "@keyset"),
    notes=_S6
    + ", S6/N (§9.2 rule 2, §14.5; point 8 of the decision, the H1 reading, ak_9801 c00091 "
    "of the S5 corpora): a rotation of human-2 to key-new whose old_public_key is null. "
    "A present old_public_key is key material whatever its value; null is a malformed "
    "value, E_KEY_ROTATION_KEYS, decided before the signatures (no signature is checked). "
    "The Python verifier read null as an absent member and reported E_KIND_BODY_SCHEMA at "
    "step (6) up to S6.",
)


# S6-FIX2 (the two reviews of S6): four vectors that pin what the 21 S6 vectors left
# open -- the family 5 order on the rotation side (review A medium 1) and the place of
# E_ACTOR_KEY_TYPE_MISMATCH in a declaration (review B low 3, review A low 3), the
# J2a shape of family 1 (b) (review B low 5) and a non-string old_public_key (review B
# low 6).


def _s6_j2a_grant_files() -> dict[str, bytes]:
    """S6/F1b: a root grant of org-1 also signed by human-1 (the shape J2a writes)."""
    grant = root_grant(record_id="g", granter="org-1", recorded_at=recordlib.T1)
    grant = recordlib.signed(
        {name: value for name, value in grant.items() if name != "sigs"}, ["org-1", "human-1"]
    )
    return _s5f_container([grant])


declare(
    "key-lifecycle",
    "rotation-actor-key-before-same-key",
    "record",
    "record.json",
    "invalid",
    errors=("E_ENV_ACTOR_KEY",),
    build=lambda case_dir: {
        "record.json": canonical(
            _s6_rotation(
                actor={"key": recordlib.kid("key-new")},
                body={
                    "new_key": recordlib.kid("human-2"),
                    "new_public_key": key("human-2").public_b64url(),
                },
            )
        )
    },
    args=("--keys", "@keyset"),
    notes=_S6
    + ", S6/F5 (§9.2, §14.5 step (7); point 7 of the decision; review A medium 1 of S6): "
    "a rotation of human-2 to human-2 itself (new_key and new_public_key equal old_key "
    "and old_public_key, so rule 2 passes and rule 1 fails, E_KEY_ROTATION_KEYS), signed "
    "by human-2 and key-new, whose actor.key is key-new. actor.key = body.old_key is the "
    "first kind rule of step (7), before rule 1: E_ENV_ACTOR_KEY, not "
    "E_KEY_ROTATION_KEYS, which H1 reported up to S6.",
)


declare(
    "key-lifecycle",
    "declaration-actor-type-before-owner",
    "record",
    "record.json",
    "invalid",
    errors=("E_ACTOR_KEY_TYPE_MISMATCH",),
    build=lambda case_dir: {
        "record.json": canonical(
            _s6_resigned(
                recordlib.key_declaration(
                    "agent-2", record_id="d", recorded_at=recordlib.T1, owner="human-1", cosigners=("human-1",)
                ),
                ("agent-2", "human-1"),
                actor={"type": "human"},
                drop=("owner",),
            )
        )
    },
    args=("--keys", "@keyset"),
    notes=_S6
    + ", S6/F5 (§9.1, §14.5 step (7); point 7 of the decision; review B low 3 and review A "
    "low 3 of S6): a declaration of agent-2 (key_type agent) with actor.key agent-2, "
    "actor.type human and no owner. actor.key equals body.key; the second envelope "
    "comparison, actor.type against body.key_type, comes before §9.1 rule 3: "
    "E_ACTOR_KEY_TYPE_MISMATCH, not E_KEY_OWNER_MISSING, which H1 reported up to S6.",
)


declare(
    "key-lifecycle",
    "signer-constrained-organization-grant-human-cosigner",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _s6_j2a_grant_files(),
    args=("--keys", "@keyset"),
    expected_container={"errors": []},
    records=[
        {"id": "g", "verdict": "valid", "errors": []},
    ],
    notes=_S6
    + ", S6/F1b (§5.1 paragraph 2, Q30; point 5 of the decision; review B low 5 of S6): g "
    "is a root grant of org-1 (actor.type organization) also signed by human-1, the shape "
    "of the grants J2a writes. weave.grant is signer-constrained (§7.2): the class of "
    "human-1 is not compared with actor.type, so g is valid "
    "(key-lifecycle/signer-constrained-cosigners-not-compared has the converse shapes).",
)


declare(
    "key-lifecycle",
    "rotation-old-public-key-number",
    "record",
    "record.json",
    "invalid",
    errors=("E_KEY_ROTATION_KEYS",),
    build=lambda case_dir: {"record.json": canonical(_s6_rotation(body={"old_public_key": 7}))},
    args=("--keys", "@keyset"),
    notes=_S6
    + ", S6/N (§9.2 rule 2, §14.5; point 8 of the decision; review B low 6 of S6): as "
    "key-lifecycle/rotation-old-public-key-null with old_public_key the number 7. A "
    "present old_public_key that is not a string is a malformed value, "
    "E_KEY_ROTATION_KEYS, decided before the signatures (no signature is checked).",
)


# ---------------------------------------------------------------------------
# V1 round (decision 2026-12-06 #1, version 1.0): the container context (V1/H,
# §0.2), the renewal chain (P6, §11.3, §12.2 check 14, §12.4) and the settled
# PROVISIONAL items P4 (§5.5.4), P5 and P9 (§5.5.2) and P12 (§5.5, §5.5.2).
# ---------------------------------------------------------------------------

_V1 = "V1 round (decision 2026-12-06 #1)"
_V1_TS_ARGS = ("--keys", "@keyset", "--tsa-trust", TSA_CERT_NAME)
_V1_TS_PATH = "signatures/timestamp-%s.tsr"
_V1_HUMAN_1 = {"id": "key-declared-human-1", "verdict": "valid", "errors": []}


def _v1_record_path(record: dict[str, Any]) -> str:
    return "records/%s.json" % recordlib.record_digest(record)[len("sha256:") :]


def _v1_context_files(variant: str) -> dict[str, bytes]:
    """V1/H: a container whose records/ directory holds one file the manifest does not list.

    ``material``: human-2's declaration, the manifest signer's only material, is in
    an unlisted file named by its digest; ``other-name``: the same file under a
    well-formed name that is not its digest; ``misnamed``: the same file under an
    upper-case hex name; ``revocation``: a revocation retiring the manifest key
    human-1 at T2 is in an unlisted file and the container is created at T3;
    ``listed-replaced``: the listed file of human-1's declaration holds human-2's;
    ``noncanonical``: as ``material``, but the file is pretty-printed JSON, not the
    canonical file form; ``oversize``: as ``material``, but human-2's declaration
    carries a ``body.note`` that makes its canonical file 1,048,577 bytes, one more
    than ``MAX_RECORD_BYTES``.
    """
    human_1 = recordlib.key_declaration("human-1")
    human_2 = recordlib.key_declaration("human-2")
    if variant == "revocation":
        revocation = recordlib.key_revocation(
            "human-1",
            reason="retired",
            effective_at=recordlib.T2,
            recorded_at=recordlib.T2,
            signer_name="human-2",
        )
        return recordlib.build_container(
            [human_1],
            created_at=recordlib.T3,
            extra_files={_v1_record_path(revocation): recordlib.canonical_file(revocation)},
        )
    if variant == "listed-replaced":
        files = recordlib.build_container([human_1], manifest_signers=("human-2",))
        files[_v1_record_path(human_1)] = recordlib.canonical_file(human_2)
        return files
    if variant == "noncanonical":
        data = json.dumps(human_2, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8")
        return recordlib.build_container(
            [human_1],
            manifest_signers=("human-2",),
            extra_files={_v1_record_path(human_2): data + b"\n"},
        )
    if variant == "oversize":
        short = len(recordlib.canonical_file(recordlib.key_declaration("human-2", note_text="")))
        large = recordlib.key_declaration("human-2", note_text="x" * (_T16_OVERSIZE - short))
        data = recordlib.canonical_file(large)
        assert len(data) == _T16_OVERSIZE, len(data)
        return recordlib.build_container(
            [human_1],
            manifest_signers=("human-2",),
            extra_files={_v1_record_path(large): data},
        )
    name = {
        "material": _v1_record_path(human_2),
        "other-name": "records/" + "a" * 64 + ".json",
        "misnamed": "records/%s.json"
        % recordlib.record_digest(human_2)[len("sha256:") :].upper(),
    }[variant]
    return recordlib.build_container(
        [human_1],
        manifest_signers=("human-2",),
        extra_files={name: recordlib.canonical_file(human_2)},
    )


declare(
    "container",
    "context-unlisted-record-supplies-key-material",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_RECORD_EXTRA",),
    build=lambda case_dir: _v1_context_files("material"),
    records=(),
    notes=_V1
    + ", V1/H (§0.2): the manifest is signed by human-2 and no keyset is supplied; "
    "human-2's declaration is only in a records/ file that the manifest does not list, "
    "named by its digest. The file parses as a JSON object in the canonical file form, "
    "so it is a record of the verification context and supplies human-2's material: the "
    "manifest signature verifies (no E_KEY_UNKNOWN) and the only failure is the "
    "unlisted file, E_MANIFEST_RECORD_EXTRA.",
)

declare(
    "container",
    "context-unlisted-revocation-takes-effect",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_REVOKED",),
    build=lambda case_dir: _v1_context_files("revocation"),
    args=("--keys", "@keyset"),
    records=(),
    notes=_V1
    + ", V1/H (§0.2): a valid revocation retiring the manifest key human-1 at T2 is only "
    "in an unlisted records/ file; the container is created and signed at T3. The "
    "unlisted file is part of the verification context, so the revocation takes effect "
    "and the manifest signature check stops with E_KEY_REVOKED before the records "
    "listing is compared.",
)

declare(
    "container",
    "context-unlisted-record-under-other-digest-name",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_RECORD_EXTRA",),
    build=lambda case_dir: _v1_context_files("other-name"),
    records=(),
    notes=_V1
    + ", V1/H (§0.2): as container/context-unlisted-record-supplies-key-material, but the "
    "unlisted file is records/<64 times 'a'>.json, a well-formed name that is not the "
    "digest of the record it holds. The context does not depend on the relation of a name "
    "to its digest: human-2's material is supplied and only E_MANIFEST_RECORD_EXTRA is "
    "reported.",
)

declare(
    "container",
    "context-listed-file-with-other-record",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_RECORD_DIGEST",),
    build=lambda case_dir: _v1_context_files("listed-replaced"),
    records=(),
    notes=_V1
    + ", V1/H (§0.2): the manifest lists human-1's declaration and is signed by human-2; the "
    "listed file holds human-2's declaration instead. A listed file is a record of the "
    "context whatever its name, so human-2's material is supplied and the signature "
    "verifies; the listed digest does not match the file, E_MANIFEST_RECORD_DIGEST.",
)

declare(
    "container",
    "context-misnamed-record-file-ignored",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_UNKNOWN", "E_MANIFEST_RECORD_EXTRA"),
    build=lambda case_dir: _v1_context_files("misnamed"),
    records=(),
    notes=_V1
    + ", V1/H (§0.2): as container/context-unlisted-record-supplies-key-material, but the "
    "unlisted file name is upper-case hex. A file of records/ that is not named "
    "<64 lowercase hex>.json supplies nothing to the context, so the manifest signer "
    "human-2 is unknown (E_KEY_UNKNOWN); the §11.6 listing check still sees the file "
    "(E_MANIFEST_RECORD_EXTRA).",
)

declare(
    "container",
    "context-unlisted-noncanonical-record-ignored",
    "container",
    "container",
    "invalid",
    errors=("E_KEY_UNKNOWN", "E_MANIFEST_RECORD_EXTRA"),
    build=lambda case_dir: _v1_context_files("noncanonical"),
    records=(),
    notes=_V1
    + ", V1/H (§0.2): as container/context-unlisted-record-supplies-key-material, but the "
    "unlisted file holds human-2's declaration as pretty-printed JSON, which parses as a "
    "JSON object but is not in the canonical file form (§1.8). Such a file supplies "
    "nothing to the context, so the manifest signer human-2 is unknown (E_KEY_UNKNOWN); "
    "the §11.6 listing check still sees the file (E_MANIFEST_RECORD_EXTRA).",
)

declare(
    "container",
    "context-unlisted-oversize-record-ignored",
    "container",
    "container",
    "invalid",
    errors=("E_JSON_SIZE", "E_KEY_UNKNOWN", "E_MANIFEST_RECORD_EXTRA"),
    build=lambda case_dir: _v1_context_files("oversize"),
    records=(),
    notes=_V1
    + ", V1/H (§0.2): as container/context-unlisted-record-supplies-key-material, but "
    "human-2's declaration carries a body.note that makes its canonical file 1,048,577 "
    "bytes, above MAX_RECORD_BYTES. A file above that limit supplies nothing to the "
    "context, so the manifest signer human-2 is unknown (E_KEY_UNKNOWN); the §11.6 listing "
    "check still sees the file, unlisted and above the limit (E_MANIFEST_RECORD_EXTRA, "
    "E_JSON_SIZE).",
)


def _v1_chain(
    numbers: Sequence[str],
    *,
    links: dict[str, str | None] | None = None,
    wrong_imprint: str | None = None,
) -> Callable[[bytes], list[tuple[str, bytes, str | None]]]:
    """Receipts timestamp-<n> for the decimal numerals *numbers*, chained in that order.

    Each receipt stamps ``SHA-256(<bytes of the receipt before it in the given
    order> || raw manifest digest)`` (the head stamps the raw manifest digest)
    and renews it, unless *links* overrides the ``renews`` value of a numeral;
    the receipt whose numeral is *wrong_imprint* stamps ``SHA-256(raw manifest
    digest)`` instead (a wrong imprint with distinct bytes).
    """

    def builder(imprint: bytes) -> list[tuple[str, bytes, str | None]]:
        entries: list[tuple[str, bytes, str | None]] = []
        previous_bytes: bytes | None = None
        previous_path: str | None = None
        for number in numbers:
            if number == wrong_imprint:
                stamped = _sha256_bytes(imprint)
            elif previous_bytes is None:
                stamped = imprint
            else:
                stamped = _sha256_bytes(previous_bytes + imprint)
            data = _crafted_tsr(stamped)
            path = _V1_TS_PATH % number
            renews = previous_path
            if links is not None and number in links:
                renews = links[number]
            entries.append((path, data, renews))
            previous_bytes, previous_path = data, path
        return entries

    return builder


def _v1_duplicate_digest_builder(non_adjacent: bool) -> Callable[[bytes], list[tuple[str, bytes, str | None]]]:
    """Receipts whose listed digests repeat (a byte copy of timestamp-1)."""

    def builder(imprint: bytes) -> list[tuple[str, bytes, str | None]]:
        first = _crafted_tsr(imprint)
        if not non_adjacent:
            return [
                (_V1_TS_PATH % 1, first, None),
                (_V1_TS_PATH % 2, first, _V1_TS_PATH % 1),
            ]
        second = _crafted_tsr(_sha256_bytes(first + imprint))
        return [
            (_V1_TS_PATH % 1, first, None),
            (_V1_TS_PATH % 2, second, _V1_TS_PATH % 1),
            (_V1_TS_PATH % 3, first, _V1_TS_PATH % 2),
        ]

    return builder


def _v1_l2_files(
    builder: Callable[[bytes], Sequence[tuple[str, bytes, str | None]]],
    *,
    zipped: bool = False,
    alter: str | None = None,
    duplicate_path: bool = False,
    unlisted: dict[str, bytes] | None = None,
) -> dict[str, bytes]:
    """An L2 container of SIMPLE_RECORDS() with the given receipts and the test anchor.

    *alter* flips the last bit of that receipt file after it was listed (an
    attestation file check failure); *duplicate_path* lists the second entry
    under the path of the first (both entries name the same file); *unlisted*
    adds files that the attestation does not list.
    """
    files = _build_timestamped_container(SIMPLE_RECORDS(), builder, level="L2")
    if unlisted:
        files.update(unlisted)
    if duplicate_path:
        sigfile = parse(files["signatures/manifest.sig.json"])
        entries = [dict(entry) for entry in sigfile["timestamps"]]
        del files[entries[1]["path"]]
        entries[1]["path"] = entries[0]["path"]
        entries[1]["renews"] = entries[0]["path"]
        files["signatures/manifest.sig.json"] = canonical({**sigfile, "timestamps": entries})
    if alter is not None:
        data = bytearray(files[alter])
        data[-1] ^= 0x01
        files[alter] = bytes(data)
    if zipped:
        return {"container.zip": as_zip(files), TSA_CERT_NAME: TSA_CERT()}
    return {**wrap(files), TSA_CERT_NAME: TSA_CERT()}


def _v1_ts(entries: Sequence[tuple[str, str]], *, gen_time_null: bool = False) -> list[dict[str, Any]]:
    """Expected ``container.timestamps[]``: (numeral, state) in report order."""
    result = []
    for index, (number, state) in enumerate(entries):
        item: dict[str, Any] = {"index": index, "path": _V1_TS_PATH % number, "state": state}
        if gen_time_null:
            item["gen_time"] = None
        result.append(item)
    return result


def _v1_chain_broken(entries: Sequence[str]) -> dict[str, Any]:
    return dict(
        level_claimed="L2",
        anchor_verified=False,
        timestamps=_v1_ts([(number, "invalid") for number in entries], gen_time_null=True),
    )


_V1_BIG = "1" * 4301
_V1_SCHEMA_CONTAINER = {"level_claimed": "L2", "timestamps": []}

declare(
    "integrity-levels",
    "l2-renewal-numbers-cross-digit-count",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _v1_l2_files(_v1_chain(["2", "10"])),
    args=_V1_TS_ARGS,
    expected_container=dict(
        L2_ANCHOR,
        level_claimed="L2",
        timestamps=_v1_ts([("2", "verified"), ("10", "verified")]),
    ),
    records=(_V1_HUMAN_1,),
    notes=_V1
    + ", P6 (§12.4): timestamp-2 is the chain head and timestamp-10 renews it. The array "
    "is sorted by path (timestamp-10 before timestamp-2), but only the renews links "
    "define the chain order; the receipt number increases along the chain (2 then 10, "
    "numbers need not be consecutive), so the chain is valid and the report lists the "
    "receipts in chain order from the head, index 0 being timestamp-2.",
)

declare(
    "integrity-levels",
    "l2-renewal-number-decreases",
    "container",
    "container",
    "invalid",
    errors=("E_TS_RENEWAL",),
    build=lambda case_dir: _v1_l2_files(_v1_chain(["10", "2"])),
    args=_V1_TS_ARGS,
    expected_container=_v1_chain_broken(["10", "2"]),
    records=(_V1_HUMAN_1,),
    notes=_V1
    + ", P6 (§12.2 check 14, §12.4): timestamp-10 is the head and timestamp-2 renews it, so "
    "the array order (10, 2) is the link order, but the receipt number decreases along the "
    "chain: E_TS_RENEWAL. Check 14 fails, so the report lists the receipts in array "
    "order, every one invalid with gen_time null.",
)

declare(
    "integrity-levels",
    "l2-renewal-three-receipts-chain-order",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _v1_l2_files(_v1_chain(["1", "2", "10"])),
    args=_V1_TS_ARGS,
    expected_container=dict(
        L2_ANCHOR,
        level_claimed="L2",
        timestamps=_v1_ts([("1", "verified"), ("2", "verified"), ("10", "verified")]),
    ),
    records=(_V1_HUMAN_1,),
    notes=_V1
    + ", P6 (§12.4): the chain timestamp-1 -> timestamp-2 -> timestamp-10, listed in path "
    "order (1, 10, 2). Each renewal stamps SHA-256(<bytes of the receipt that its renews "
    "names> || raw manifest digest), which for timestamp-10 is timestamp-2, not the array "
    "neighbour; the chain is valid and reported in chain order (1, 2, 10).",
)

declare(
    "integrity-levels",
    "l2-renewal-three-receipts-in-path-order",
    "container",
    "container",
    "invalid",
    errors=("E_TS_RENEWAL",),
    build=lambda case_dir: _v1_l2_files(_v1_chain(["1", "10", "2"])),
    args=_V1_TS_ARGS,
    expected_container=_v1_chain_broken(["1", "10", "2"]),
    records=(_V1_HUMAN_1,),
    notes=_V1
    + ", P6 (§12.2 check 14, §12.4): the chain timestamp-1 -> timestamp-10 -> timestamp-2 "
    "follows the path order of the array, but the receipt number decreases from 10 to 2 "
    "along the chain: E_TS_RENEWAL, every receipt invalid, reported in array order.",
)

declare(
    "integrity-levels",
    "l2-renewal-two-heads",
    "container",
    "container",
    "invalid",
    errors=("E_TS_RENEWAL",),
    build=lambda case_dir: _v1_l2_files(_v1_chain(["1", "2"], links={"2": None})),
    args=_V1_TS_ARGS,
    expected_container=_v1_chain_broken(["1", "2"]),
    records=(_V1_HUMAN_1,),
    notes=_V1
    + ", P6 (§12.2 check 14): both receipts have renews null, two chain heads: "
    "E_TS_RENEWAL, every receipt invalid, reported in array order.",
)

declare(
    "integrity-levels",
    "l2-renewal-fork",
    "container",
    "container",
    "invalid",
    errors=("E_TS_RENEWAL",),
    build=lambda case_dir: _v1_l2_files(
        _v1_chain(["1", "2", "3"], links={"3": _V1_TS_PATH % 1})
    ),
    args=_V1_TS_ARGS,
    expected_container=_v1_chain_broken(["1", "2", "3"]),
    records=(_V1_HUMAN_1,),
    notes=_V1
    + ", P6 (§12.2 check 14): timestamp-2 and timestamp-3 both renew timestamp-1, a "
    "receipt renewed by more than one receipt: E_TS_RENEWAL, every receipt invalid, "
    "reported in array order.",
)

declare(
    "integrity-levels",
    "l2-renewal-cycle-unreachable",
    "container",
    "container",
    "invalid",
    errors=("E_TS_RENEWAL",),
    build=lambda case_dir: _v1_l2_files(
        _v1_chain(["1", "2", "3"], links={"2": _V1_TS_PATH % 3, "3": _V1_TS_PATH % 2})
    ),
    args=_V1_TS_ARGS,
    expected_container=_v1_chain_broken(["1", "2", "3"]),
    records=(_V1_HUMAN_1,),
    notes=_V1
    + ", P6 (§12.2 check 14): timestamp-1 is the only head; timestamp-2 and timestamp-3 "
    "renew each other, a cycle that the chain from the head does not reach: "
    "E_TS_RENEWAL, every receipt invalid, reported in array order.",
)

declare(
    "integrity-levels",
    "l2-renewal-renews-not-a-path",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_SCHEMA",),
    build=lambda case_dir: _v1_l2_files(
        _v1_chain(["1", "2"], links={"2": "signatures/timestamp-01.tsr"})
    ),
    args=_V1_TS_ARGS,
    expected_container=_V1_SCHEMA_CONTAINER,
    records=(),
    notes=_V1
    + ", P6 (§11.3): timestamp-2's renews is the string signatures/timestamp-01.tsr, which "
    "does not match the path grammar (leading zero). A renews value that is neither null "
    "nor a receipt path is E_MANIFEST_SCHEMA, decided at the attestation file structure "
    "before any record is processed.",
)

declare(
    "integrity-levels",
    "l2-renewal-duplicate-digest-adjacent",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_SCHEMA",),
    build=lambda case_dir: _v1_l2_files(_v1_duplicate_digest_builder(False)),
    args=_V1_TS_ARGS,
    expected_container=_V1_SCHEMA_CONTAINER,
    records=(),
    notes=_V1
    + ", P6 (§11.3): timestamp-2.tsr is a byte copy of timestamp-1.tsr, so the two "
    "neighbouring timestamps[] entries carry the same digest: E_MANIFEST_SCHEMA, decided "
    "at the attestation file structure before any receipt is read.",
)

declare(
    "integrity-levels",
    "l2-renewal-duplicate-digest-non-adjacent",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_SCHEMA",),
    build=lambda case_dir: _v1_l2_files(_v1_duplicate_digest_builder(True)),
    args=_V1_TS_ARGS,
    expected_container=_V1_SCHEMA_CONTAINER,
    records=(),
    notes=_V1
    + ", P6 (§11.3): three receipts; timestamp-3.tsr is a byte copy of timestamp-1.tsr, so "
    "two entries that are not neighbours in the array carry the same digest: digests "
    "are unique over the whole listing, E_MANIFEST_SCHEMA.",
)

declare(
    "integrity-levels",
    "l2-renewal-duplicate-path",
    "container",
    "container",
    "invalid",
    errors=("E_MANIFEST_SCHEMA",),
    build=lambda case_dir: _v1_l2_files(_v1_chain(["1", "2"]), duplicate_path=True),
    args=_V1_TS_ARGS,
    expected_container=_V1_SCHEMA_CONTAINER,
    records=(),
    notes=_V1
    + ", P6 (§11.3): the second timestamps[] entry repeats the path "
    "signatures/timestamp-1.tsr (with its own digest): a listing that repeats a path is "
    "not sorted strictly by path, E_MANIFEST_SCHEMA.",
)

declare(
    "integrity-levels",
    "l2-renewal-imprint-error-chain-order",
    "container",
    "container",
    "invalid",
    errors=("E_TS_IMPRINT",),
    build=lambda case_dir: _v1_l2_files(_v1_chain(["2", "10"], wrong_imprint="10")),
    args=_V1_TS_ARGS,
    expected_container=dict(
        level_claimed="L2",
        anchor_verified=False,
        timestamps=_v1_ts([("2", "verified"), ("10", "invalid")]),
    ),
    records=(_V1_HUMAN_1,),
    notes=_V1
    + ", P6 (§12.2, §12.4): the chain timestamp-2 -> timestamp-10 passes check 14, but "
    "timestamp-10 stamps SHA-256(raw manifest digest) instead of SHA-256(<timestamp-2 "
    "bytes> || raw manifest digest): E_TS_IMPRINT. The file checks and check 14 passed, "
    "so the report lists the receipts in chain order: timestamp-2 verified at index 0, "
    "timestamp-10 invalid at index 1.",
)

declare(
    "integrity-levels",
    "l2-renewal-file-error-array-order",
    "container",
    "container",
    "invalid",
    errors=("E_TS_FILE",),
    build=lambda case_dir: _v1_l2_files(_v1_chain(["2", "10"]), alter=_V1_TS_PATH % 2),
    args=_V1_TS_ARGS,
    expected_container=_v1_chain_broken(["10", "2"]),
    records=(_V1_HUMAN_1,),
    notes=_V1
    + ", P6 (§12.2 complete check order step 1, §12.4): the chain timestamp-2 -> "
    "timestamp-10 is well formed, but the bytes of timestamp-2.tsr no longer match their "
    "listed digest: E_TS_FILE. The file checks fail, so check 14 does not run and the "
    "report lists the receipts in array order (10, 2), every one invalid.",
)

declare(
    "integrity-levels",
    "l2-renewal-unlisted-receipt-array-order",
    "container",
    "container",
    "invalid",
    errors=("E_TS_FILE",),
    build=lambda case_dir: _v1_l2_files(
        _v1_chain(["2", "10"]), unlisted={_V1_TS_PATH % 3: b"not a receipt"}
    ),
    args=_V1_TS_ARGS,
    expected_container=_v1_chain_broken(["10", "2"]),
    records=(_V1_HUMAN_1,),
    notes=_V1
    + ", P6 (§12.2 complete check order step 1, §12.4): the chain timestamp-2 -> "
    "timestamp-10 is well formed and both listed files match their digests, but "
    "signatures/ also holds timestamp-3.tsr, which the attestation does not list: "
    "E_TS_FILE. The file checks fail, so check 14 does not run and the report lists the "
    "receipts in array order (10, 2), not in chain order, every one invalid.",
)

declare(
    "integrity-levels",
    "l2-renewal-number-beyond-4300-digits",
    "container",
    "container.zip",
    "valid",
    build=lambda case_dir: _v1_l2_files(_v1_chain(["1", _V1_BIG]), zipped=True),
    args=_V1_TS_ARGS,
    expected_container=dict(
        L2_ANCHOR,
        level_claimed="L2",
        timestamps=_v1_ts([("1", "verified"), (_V1_BIG, "verified")]),
    ),
    records=(_V1_HUMAN_1,),
    notes=_V1
    + ", P6 (§12.4): timestamp-1 is the head and is renewed by a receipt whose number has "
    "4301 decimal digits. The receipt number is compared as a non-negative integer of any "
    "size (more digits is the larger number), so it increases along the chain and the "
    "chain is valid. Zip form only: a directory entry name of that length exceeds common "
    "file-system limits.",
)

declare(
    "integrity-levels",
    "l2-renewal-number-beyond-4300-digits-decreasing",
    "container",
    "container.zip",
    "invalid",
    errors=("E_TS_RENEWAL",),
    build=lambda case_dir: _v1_l2_files(_v1_chain([_V1_BIG, "1"]), zipped=True),
    args=_V1_TS_ARGS,
    expected_container=_v1_chain_broken(["1", _V1_BIG]),
    records=(_V1_HUMAN_1,),
    notes=_V1
    + ", P6 (§12.2 check 14, §12.4): the receipt whose number has 4301 decimal digits is "
    "the head and timestamp-1 renews it; the number decreases along the chain: "
    "E_TS_RENEWAL, every receipt invalid, reported in array order (timestamp-1 first).",
)


class _V1Key:
    """A synthetic human key that is not in vectors/keys/ (P4 rotation chains)."""

    def __init__(self, name: str) -> None:
        private, public, key_id = derived_key("v1-p4/" + name)
        self.name = name
        self.private_key = private
        self.public_raw = public
        self.key_id = key_id
        self.key_type = "human"

    def sign(self, message: bytes) -> bytes:
        return keyutil.sign(self.private_key, message)

    def public_b64url(self) -> str:
        return keyutil.b64url_encode(self.public_raw)


for _v1_name in ["v1-s%d" % _v1_index for _v1_index in range(1, 10)] + ["v1-t1"]:
    recordlib._KEY_CACHE[_v1_name] = _V1Key(_v1_name)


def _v1_p4_rotation(record_id: str, old: str, new: str, recorded_at: str = recordlib.T2) -> dict[str, Any]:
    return key_rotation(
        record_id=record_id,
        old_name=old,
        new_name=new,
        signers=(old, new),
        recorded_at=recorded_at,
    )


def _v1_p4_files(
    steps: int,
    signer: str,
    *,
    shortcut: bool = False,
    shortcut_to: str = "v1-s9",
    shortcut_id: str = "p4-rotation-t1",
) -> dict[str, bytes]:
    """P4: human-1 -> v1-s1 -> ... -> v1-s<steps>; the revocation is signed by *signer*.

    *shortcut* adds the rotations human-1 -> v1-t1 (record id *shortcut_id*) and
    v1-t1 -> *shortcut_to*.
    """
    grant = root_grant(record_id="p4-grant")
    names = ["human-1"] + ["v1-s%d" % index for index in range(1, steps + 1)]
    records = [grant]
    for step, (old, new) in enumerate(zip(names, names[1:]), start=1):
        records.append(_v1_p4_rotation("p4-rotation-%d" % step, old, new))
    if shortcut:
        records.append(_v1_p4_rotation(shortcut_id, "human-1", "v1-t1"))
        records.append(
            _v1_p4_rotation("p4-rotation-t1-" + shortcut_to[len("v1-") :], "v1-t1", shortcut_to)
        )
    records.append(grant_revocation(grant, record_id="p4-revocation", signer=signer))
    return container(records)


def _v1_p4_expected(revocation: dict[str, Any]) -> tuple[dict[str, Any], ...]:
    return ({"id": "p4-grant", "verdict": "valid", "errors": []}, revocation)


_V1_P4_VALID = {"id": "p4-revocation", "verdict": "valid", "errors": []}

declare(
    "grant",
    "revocation-successor-two-steps",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _v1_p4_files(2, "v1-s2"),
    args=GRANT_ARGS,
    records=_v1_p4_expected(_V1_P4_VALID),
    notes=_V1
    + ", P4 (§5.5.4): rotations human-1 -> v1-s1 -> v1-s2; the grant has no revocation "
    "list and the revocation is signed by v1-s2, reachable from the granter's key through "
    "2 valid rotations: a rotation successor, so the revocation is valid.",
)

declare(
    "grant",
    "revocation-successor-eight-steps",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _v1_p4_files(8, "v1-s8"),
    args=GRANT_ARGS,
    records=_v1_p4_expected(_V1_P4_VALID),
    notes=_V1
    + ", P4 (§5.5.4, S10): rotations human-1 -> v1-s1 -> ... -> v1-s8; v1-s8 is reachable "
    "through 8 valid rotations, the bound, so it is a rotation successor and the "
    "revocation it signs is valid.",
)

declare(
    "grant",
    "revocation-successor-nine-steps",
    "container",
    "container",
    "invalid",
    errors=("E_GRANT_REVOKE_SIGNER",),
    build=lambda case_dir: _v1_p4_files(9, "v1-s9"),
    args=GRANT_ARGS,
    records=_v1_p4_expected(
        {"id": "p4-revocation", "verdict": "invalid", "errors": ["E_GRANT_REVOKE_SIGNER"]}
    ),
    notes=_V1
    + ", P4 (§5.5.4, S10): rotations human-1 -> v1-s1 -> ... -> v1-s9; v1-s9 is reachable "
    "only through 9 rotations, beyond the bound of 8, so it is not a rotation successor "
    "and the revocation it signs is E_GRANT_REVOKE_SIGNER.",
)

declare(
    "grant",
    "revocation-successor-nine-steps-two-step-shortcut",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _v1_p4_files(9, "v1-s9", shortcut=True),
    args=GRANT_ARGS,
    records=_v1_p4_expected(_V1_P4_VALID),
    notes=_V1
    + ", P4 (§5.5.4): as grant/revocation-successor-nine-steps, plus the rotations "
    "human-1 -> v1-t1 -> v1-s9. The successor set is defined by the shortest path in the "
    "graph of valid rotations, whatever order an implementation explores it in: v1-s9 is "
    "2 rotations away and the revocation is valid.",
)

declare(
    "grant",
    "revocation-successor-shortcut-to-a-middle-key",
    "container",
    "container",
    "valid",
    # The record id of human-1 -> v1-t1 is chosen so that its record file sorts
    # after that of human-1 -> v1-s1: a walk over the rotations in record-file
    # order then reaches v1-s7 along the long chain first. The shortcut of
    # grant/revocation-successor-nine-steps-two-step-shortcut sorts before it, so
    # the two vectors together catch a first-visit walk in either order.
    build=lambda case_dir: _v1_p4_files(
        9, "v1-s9", shortcut=True, shortcut_to="v1-s7", shortcut_id="p4-rotation-shortcut-1"
    ),
    args=GRANT_ARGS,
    records=_v1_p4_expected(_V1_P4_VALID),
    notes=_V1
    + ", P4 (§5.5.4): rotations human-1 -> v1-s1 -> ... -> v1-s9, plus human-1 -> v1-t1 "
    "-> v1-s7. The revocation is signed by v1-s9: 9 rotations away along the long chain, "
    "but 4 through the shortcut to the middle key v1-s7 (human-1 -> v1-t1 -> v1-s7 -> "
    "v1-s8 -> v1-s9). The successor set is defined by the shortest path, whatever order "
    "an implementation explores the graph in, so v1-s9 is within the bound of 8 and the "
    "revocation is valid; a walk that fixes the depth of v1-s7 at its first visit along "
    "the long chain finds 9.",
)

declare(
    "grant",
    "revocation-successor-signer-in-cycle",
    "container",
    "container",
    "valid",
    build=lambda case_dir: container(
        [
            root_grant(record_id="p4-grant"),
            _v1_p4_rotation("p4-rotation-a", "human-1", "key-old"),
            _v1_p4_rotation("p4-rotation-b", "key-old", "human-1", recordlib.T3),
            grant_revocation(
                root_grant(record_id="p4-grant"), record_id="p4-revocation", signer="key-old"
            ),
        ]
    ),
    args=GRANT_ARGS,
    records=_v1_p4_expected(_V1_P4_VALID),
    notes=_V1
    + ", P4 (§5.5.4, §6.4): rotations human-1 -> key-old and key-old -> human-1 form a "
    "cycle in the key-id graph; the revocation is signed by key-old, one valid rotation "
    "away from the granter. A cycle does not prevent a match, so the revocation is valid.",
)

declare(
    "grant",
    "revocation-successor-rotation-recorded-later",
    "container",
    "container",
    "valid",
    build=lambda case_dir: container(
        [
            root_grant(record_id="p4-grant"),
            _v1_p4_rotation("p4-rotation-late", "human-1", "key-new", recordlib.T5),
            grant_revocation(
                root_grant(record_id="p4-grant"), record_id="p4-revocation", signer="key-new"
            ),
        ]
    ),
    args=GRANT_ARGS,
    records=_v1_p4_expected(_V1_P4_VALID),
    notes=_V1
    + ", P4 (§5.5.4): the rotation human-1 -> key-new claims recorded_at T5, after the "
    "revocation it authorises (effective and recorded at T3). The claimed times of the "
    "rotations do not change the successor set, so key-new is a successor and the "
    "revocation is valid.",
)


def _v1_p5_files(parent_kwargs: dict[str, Any], child_kwargs: dict[str, Any]) -> dict[str, bytes]:
    parent = root_grant(record_id="p5-parent", **parent_kwargs)
    return container([parent, delegated_grant(parent, record_id="p5-child", **child_kwargs)])


def _v1_p5_records(code: str) -> tuple[dict[str, Any], ...]:
    return (
        {"id": "p5-parent", "verdict": "valid", "errors": []},
        {"id": "p5-child", "verdict": "invalid", "errors": [code]},
    )


_V1_DELEGABLE = dict(kinds=("weave.grant", "example.note"), actions=("grant", "propose", "accept"))

declare(
    "grant",
    "chain-precedence-steps-2-and-3",
    "container",
    "container",
    "invalid",
    errors=("E_GRANT_GRANTER",),
    build=lambda case_dir: _v1_p5_files(
        dict(kinds=("weave.grant", "example.note"), actions=("propose", "accept"), transferable=False),
        {},
    ),
    args=GRANT_ARGS,
    records=_v1_p5_records("E_GRANT_GRANTER"),
    notes=_V1
    + ", P5 (§5.5.2): the parent's actions lack grant (step 2) and it is not transferable "
    "(step 3). Steps 1 to 5 are applied in order at each link and the first failing check "
    "decides: E_GRANT_GRANTER.",
)

declare(
    "grant",
    "chain-precedence-steps-3-and-4",
    "container",
    "container",
    "invalid",
    errors=("E_GRANT_NOT_TRANSFERABLE",),
    build=lambda case_dir: _v1_p5_files(
        dict(_V1_DELEGABLE, transferable=False, grantee="agent-2"), {}
    ),
    args=GRANT_ARGS,
    records=_v1_p5_records("E_GRANT_NOT_TRANSFERABLE"),
    notes=_V1
    + ", P5 (§5.5.2): the parent is not transferable (step 3) and its grantee is agent-2, "
    "not the sub-granter agent-1 (step 4). Step 3 comes first: E_GRANT_NOT_TRANSFERABLE.",
)

declare(
    "grant",
    "chain-precedence-steps-3-and-5",
    "container",
    "container",
    "invalid",
    errors=("E_GRANT_NOT_TRANSFERABLE",),
    build=lambda case_dir: _v1_p5_files(
        dict(_V1_DELEGABLE, transferable=False), dict(kinds=("example.receipt",))
    ),
    args=GRANT_ARGS,
    records=_v1_p5_records("E_GRANT_NOT_TRANSFERABLE"),
    notes=_V1
    + ", P5 (§5.5.2): the parent is not transferable (step 3) and the child names a kind "
    "the parent does not (step 5). Step 3 comes first: E_GRANT_NOT_TRANSFERABLE.",
)

declare(
    "grant",
    "chain-precedence-steps-4-and-5",
    "container",
    "container",
    "invalid",
    errors=("E_GRANT_GRANTER",),
    build=lambda case_dir: _v1_p5_files(
        dict(_V1_DELEGABLE, grantee="agent-2"), dict(kinds=("example.receipt",))
    ),
    args=GRANT_ARGS,
    records=_v1_p5_records("E_GRANT_GRANTER"),
    notes=_V1
    + ", P5 (§5.5.2): the parent's grantee is agent-2, not the sub-granter agent-1 (step "
    "4), and the child names a kind the parent does not (step 5). Step 4 comes first: "
    "E_GRANT_GRANTER.",
)

declare(
    "grant",
    "chain-precedence-steps-5-and-6",
    "container",
    "container",
    "invalid",
    errors=("E_GRANT_DELEGATION_EXCEEDS",),
    build=lambda case_dir: _v1_p5_files(
        dict(_V1_DELEGABLE, valid_until=recordlib.T3),
        dict(valid_until=recordlib.T8, recorded_at=recordlib.T4),
    ),
    args=GRANT_ARGS,
    records=_v1_p5_records("E_GRANT_DELEGATION_EXCEEDS"),
    notes=_V1
    + ", P5 (§5.5.2): the child's window ends at T8, after the parent's T3 (step 5), and "
    "the child is recorded at T4, when the parent is already outside its window (step 6). "
    "Step 5 is decided over the chain before step 6: the invalid "
    "E_GRANT_DELEGATION_EXCEEDS, not the unverifiable E_GRANT_EXPIRED.",
)


def _v1_p9_files(parent_scope: Sequence[str], child_scope: Sequence[str]) -> dict[str, bytes]:
    parent = root_grant(record_id="p9-parent", scope=parent_scope, **_V1_DELEGABLE)
    return container([parent, delegated_grant(parent, record_id="p9-child", scope=child_scope)])


def _v1_p9_records(code: str | None) -> tuple[dict[str, Any], ...]:
    child = (
        {"id": "p9-child", "verdict": "valid", "errors": []}
        if code is None
        else {"id": "p9-child", "verdict": "invalid", "errors": [code]}
    )
    return ({"id": "p9-parent", "verdict": "valid", "errors": []}, child)


declare(
    "grant",
    "sub-grant-scope-strict-subset",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _v1_p9_files(("example", "other"), ("example",)),
    args=GRANT_ARGS,
    records=_v1_p9_records(None),
    notes=_V1
    + ", P9 (§5.5.2 step 5): the child's scope [example] is a strict subset of the "
    "parent's [example, other]: the sub-grant is valid.",
)

declare(
    "grant",
    "sub-grant-scope-other-order",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _v1_p9_files(("example", "other"), ("other", "example")),
    args=GRANT_ARGS,
    records=_v1_p9_records(None),
    notes=_V1
    + ", P9 (§5.5.2 step 5): the child lists the parent's two scope strings in the other "
    "order. Scopes are compared as sets, the order is not significant: valid.",
)

declare(
    "grant",
    "sub-grant-scope-nfd-under-nfc",
    "container",
    "container",
    "invalid",
    errors=("E_GRANT_DELEGATION_EXCEEDS",),
    build=lambda case_dir: _v1_p9_files(("caf\u00e9",), ("cafe\u0301",)),
    args=GRANT_ARGS,
    records=_v1_p9_records("E_GRANT_DELEGATION_EXCEEDS"),
    notes=_V1
    + ", P9 (§5.5.2 step 5, Q4): the parent's scope is 'café' with U+00E9 (NFC), the "
    "child's is 'cafe' followed by U+0301 (NFD). Scope strings are compared as exact "
    "sequences of Unicode scalar values with no normalization, so the child's string is "
    "not in the parent's set: E_GRANT_DELEGATION_EXCEEDS.",
)

declare(
    "grant",
    "sub-grant-scope-case-differs",
    "container",
    "container",
    "invalid",
    errors=("E_GRANT_DELEGATION_EXCEEDS",),
    build=lambda case_dir: _v1_p9_files(("Example",), ("example",)),
    args=GRANT_ARGS,
    records=_v1_p9_records("E_GRANT_DELEGATION_EXCEEDS"),
    notes=_V1
    + ", P9 (§5.5.2 step 5, Q4): the parent's scope is 'Example', the child's 'example'. No "
    "case folding is applied: E_GRANT_DELEGATION_EXCEEDS.",
)


def _v1_p12_files(granter: str) -> dict[str, bytes]:
    grant = root_grant(record_id="p12-grant", granter=granter)
    return container([grant, agent_action(grant, record_id="p12-note", recorded_at=recordlib.T2)])


_V1_P12_RECORDS = (
    {"id": "p12-grant", "verdict": "unverifiable", "errors": ["E_GRANT_UNRESOLVED"]},
    {"id": "p12-note", "verdict": "unverifiable", "errors": ["E_GRANT_UNRESOLVED"]},
)

declare(
    "grant",
    "program-issued-grant",
    "container",
    "container",
    "unverifiable",
    errors=("E_GRANT_UNRESOLVED",),
    build=lambda case_dir: _v1_p12_files("program-1"),
    args=GRANT_ARGS,
    records=_V1_P12_RECORDS,
    notes=_V1
    + ", P12 (§5.5, §5.5.2): a weave.grant issued by program-1 (actor.type program) is "
    "neither a root grant (only a human or organization key issues one) nor a delegated "
    "sub-grant (only an agent carries actor.grant): unverifiable E_GRANT_UNRESOLVED, and "
    "the agent note citing it is E_GRANT_UNRESOLVED as well.",
)

declare(
    "grant",
    "device-issued-grant",
    "container",
    "container",
    "unverifiable",
    errors=("E_GRANT_UNRESOLVED",),
    build=lambda case_dir: _v1_p12_files("device-1"),
    args=GRANT_ARGS,
    records=_V1_P12_RECORDS,
    notes=_V1
    + ", P12 (§5.5, §5.5.2): as grant/program-issued-grant with the grant issued by "
    "device-1 (actor.type device): unverifiable E_GRANT_UNRESOLVED for the grant and for "
    "the agent note citing it.",
)


# ---------------------------------------------------------------------------
# v1.0.1 (decision 2026-12-09 #13): a kind claim on a reference that resolves to
# an erased placeholder is not checked (§6.3, "Exception — references resolved
# to `erased`"; Q32). These cases live in the erasure category because the
# erasure/placeholder helpers are here; the ref category is owned by
# tools/gen_vectors.py.
# ---------------------------------------------------------------------------

_V101 = "v1.0.1 (decision 2026-12-09 #13)"


def _v101_kind_claim_files(
    *,
    claim_kind: str | None,
    live_target: bool,
    signed_source: bool,
    rel: str = "supersedes",
    labels: dict[str, Any] | None = None,
) -> dict[str, bytes]:
    """An erasure (placeholder and attestation) plus a note whose refs[] entry
    carries a kind claim, aimed at the erased record or at a live note. The
    note is signed by human-1 or unsigned (an unregistered kind needs no
    signature inside a sealed container): the 1.0.0 verifiers failed the two
    differently (see the notes)."""
    original = erased_original("v101-erased-note")
    attestation = erasure_record(original, record_id="v101-erasure")
    placeholder = erased_placeholder(original, attestation)
    records: list[dict[str, Any]] = [placeholder, attestation]
    if live_target:
        target = note("v101-live-note")
        records.append(target)
    else:
        target = original
    source = note(
        "v101-source",
        refs=[
            {
                "rel": rel,
                "ref": recordlib.make_ref(
                    target["origin"]["instance"],
                    target["id"],
                    digest_of(target),
                    kind=claim_kind,
                ),
            }
        ],
        labels=labels,
    )
    if signed_source:
        source = recordlib.signed(source, "human-1")
    records.append(source)
    return container(records)


_V101_LIMITATIONS = ("L_ERASED_PLACEHOLDER", "L_OFFLINE_CONTEXT", "L_UNKNOWN_KIND_OPAQUE")
_V101_ERASURE_RECORDS = (
    {"id": "v101-erased-note", "verdict": "erased", "errors": []},
    {"id": "v101-erasure", "verdict": "valid", "errors": []},
)

declare(
    "erasure",
    "ref-kind-claim-to-erased-original-kind",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _v101_kind_claim_files(
        claim_kind="example.note", live_target=False, signed_source=True
    ),
    args=ERASURE_ARGS,
    records=_V101_ERASURE_RECORDS
    + (
        {
            "id": "v101-source",
            "verdict": "valid",
            "errors": [],
            "refs": [{"index": 0, "rel": "supersedes", "state": "erased"}],
        },
    ),
    limitations=_V101_LIMITATIONS,
    notes=_V101
    + " (§6.3 exception for erased, Q32): the note, signed by human-1, has a refs[] "
    "entry that claims kind example.note (the erased record's original kind, as the "
    "claim SHOULD name) and resolves to the weave.erased placeholder: state erased. The "
    "placeholder does not carry the original kind, so the claim is not checked: no "
    "E_REF_KIND_MISMATCH, the note and the container are valid. The 1.0.0 verifiers "
    "compared the claim with weave.erased and reported E_REF_KIND_MISMATCH.",
)

declare(
    "erasure",
    "ref-kind-claim-to-erased-other-kind",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _v101_kind_claim_files(
        claim_kind="weave.grant", live_target=False, signed_source=False
    ),
    args=ERASURE_ARGS,
    records=_V101_ERASURE_RECORDS
    + (
        {
            "id": "v101-source",
            "verdict": "valid",
            "errors": [],
            "refs": [{"index": 0, "rel": "supersedes", "state": "erased"}],
        },
    ),
    limitations=_V101_LIMITATIONS,
    notes=_V101
    + " (§6.3 exception for erased, Q32): as "
    "erasure/ref-kind-claim-to-erased-original-kind with the claim weave.grant, which "
    "is neither the erased record's original kind (example.note) nor weave.erased, and "
    "with the note unsigned. A claim on an erased reference is not checked at all, so "
    "it is still no contradiction: valid. On this input the 1.0.0 verifiers produced no "
    "report: the unsigned note was valid while the placeholder was not yet judged and "
    "the claim failed it afterwards, which stopped both (Python assertion, Rust panic, "
    "'a pass lost a positive fact').",
)

declare(
    "erasure",
    "ref-kind-claim-to-live-record-mismatch",
    "container",
    "container",
    "invalid",
    errors=("E_REF_KIND_MISMATCH",),
    build=lambda case_dir: _v101_kind_claim_files(
        claim_kind="weave.grant", live_target=True, signed_source=False
    ),
    args=ERASURE_ARGS,
    records=_V101_ERASURE_RECORDS
    + (
        {"id": "v101-live-note", "verdict": "valid", "errors": []},
        {
            "id": "v101-source",
            "verdict": "invalid",
            "errors": ["E_REF_KIND_MISMATCH"],
            "refs": [{"index": 0, "rel": "supersedes", "state": "found"}],
        },
    ),
    limitations=_V101_LIMITATIONS,
    notes=_V101
    + " (§6.3): control for erasure/ref-kind-claim-to-erased-other-kind. The same "
    "container with an erasure, but the note's refs[] entry claims weave.grant for the "
    "live note v101-live-note (kind example.note): state found, and a claim that "
    "contradicts a live target's kind is E_REF_KIND_MISMATCH, invalid. The exception "
    "covers erased references only.",
)


# ---------------------------------------------------------------------------
# v1.0.1 FIX1 (decision 2026-12-09 #20): the other kind claims of §6.3.
# A labels.consent reference resolved to erased is not kind-checked and gives
# N_CONSENT_UNRESOLVED; a placeholder's attestation kind claim is a container
# check; the kind claims on actor.grant, an erasure's basis, a grant's
# evidence and a consent's data_subject are checked as refs[] claims (read
# negatively, S5-FIX3/N); a kind name needs a dot (§7.1).
# ---------------------------------------------------------------------------

_V101F = "v1.0.1 FIX1 (decision 2026-12-09 #20)"


def _v101_resigned(record: dict[str, Any], signer: str, change: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
    """A copy of a signed record changed by ``change`` and signed again by ``signer``."""
    value = parse(canonical({name: item for name, item in record.items() if name != "sigs"}))
    change(value)
    return recordlib.signed(value, signer)


def _v101_consent_to_erased_files(
    *, consent_original: bool, claim: str | None, signed_source: bool, with_revocation: bool = False
) -> dict[str, bytes]:
    """A note whose labels.consent names an erased record (a consent grant or a note)."""
    if consent_original:
        original = _s5f3_consent_grant("v101-erased-consent")
    else:
        original = erased_original("v101-erased-consent")
    attestation = erasure_record(original, record_id="v101-consent-erasure")
    placeholder = erased_placeholder(original, attestation)
    records: list[dict[str, Any]] = [placeholder, attestation]
    if with_revocation:
        records.append(
            _s6_consent_revocation("v101-consent-revocation", original, "human-1", recordlib.T1)
        )
    source = note(
        "v101-consent-source",
        labels={
            "sensitivity": "internal",
            "consent": recordlib.make_ref(
                original["origin"]["instance"], original["id"], digest_of(original), kind=claim
            ),
        },
    )
    if signed_source:
        source = recordlib.signed(source, "human-1")
    records.append(source)
    return container(records)


_V101F_CONSENT_LIMITATIONS = (
    "L_ERASED_PLACEHOLDER",
    "L_LABELS_ARE_CLAIMS",
    "L_OFFLINE_CONTEXT",
    "L_UNKNOWN_KIND_OPAQUE",
)

_V101F_CONSENT_RECORDS = (
    {"id": "v101-erased-consent", "verdict": "erased", "errors": []},
    {"id": "v101-consent-erasure", "verdict": "valid", "errors": []},
)

declare(
    "erasure",
    "consent-to-erased-consent-signed-source",
    "container",
    "container",
    "valid",
    notices=("N_CONSENT_UNRESOLVED",),
    build=lambda case_dir: _v101_consent_to_erased_files(
        consent_original=True, claim="weave.consent.granted", signed_source=True
    ),
    args=ERASURE_ARGS,
    records=_V101F_CONSENT_RECORDS
    + (
        {
            "id": "v101-consent-source",
            "verdict": "valid",
            "errors": [],
            "notices": ["N_CONSENT_UNRESOLVED", "N_KIND_UNKNOWN_OPAQUE"],
        },
    ),
    limitations=_V101F_CONSENT_LIMITATIONS,
    notes=_V101F
    + " (spec/error-codes.md E_REF_KIND_MISMATCH: 'A reference resolved to erased is not "
    "kind-checked'; §5.3 step 5; §6.3 exception; Q32; §8.6): the note, signed by human-1, "
    "cites in labels.consent a weave.consent.granted record that was erased, claiming "
    "its original kind. The reference resolves to erased: the claim is not checked, the "
    "consent and its withdrawal cannot be established, so the note carries "
    "N_CONSENT_UNRESOLVED and stays valid (§8.6: an unresolvable consent reference "
    "'does not by itself change the record verdict'). The 1.0.0 verifiers reported "
    "E_REF_KIND_MISMATCH.",
)

declare(
    "erasure",
    "consent-to-erased-note-unsigned-source",
    "container",
    "container",
    "valid",
    notices=("N_CONSENT_UNRESOLVED",),
    build=lambda case_dir: _v101_consent_to_erased_files(
        consent_original=False, claim="weave.consent.granted", signed_source=False
    ),
    args=ERASURE_ARGS,
    records=_V101F_CONSENT_RECORDS
    + (
        {
            "id": "v101-consent-source",
            "verdict": "valid",
            "errors": [],
            "notices": ["N_CONSENT_UNRESOLVED", "N_KIND_UNKNOWN_OPAQUE"],
        },
    ),
    limitations=_V101F_CONSENT_LIMITATIONS,
    notes=_V101F
    + " (error-codes.md E_REF_KIND_MISMATCH; §5.3 step 5; §8.6): as "
    "erasure/consent-to-erased-consent-signed-source with the note unsigned and the "
    "erased record an example.note, while the claim names weave.consent.granted: a claim "
    "on an erased reference is not checked at all, so the note is valid with "
    "N_CONSENT_UNRESOLVED. On this input the 1.0.0 verifiers produced no report: the "
    "note was valid while the placeholder was not yet judged, and the consent check "
    "failed it afterwards ('a pass lost a positive fact': Python assertion, Rust panic).",
)

declare(
    "erasure",
    "consent-to-erased-consent-with-revocation",
    "container",
    "container",
    "invalid",
    errors=("E_CONSENT_REVOKE_REF",),
    notices=("N_CONSENT_UNRESOLVED",),
    build=lambda case_dir: _v101_consent_to_erased_files(
        consent_original=True,
        claim="weave.consent.granted",
        signed_source=False,
        with_revocation=True,
    ),
    args=ERASURE_ARGS,
    records=_V101F_CONSENT_RECORDS
    + (
        {
            "id": "v101-consent-revocation",
            "verdict": "invalid",
            "errors": ["E_CONSENT_REVOKE_REF"],
        },
        {
            "id": "v101-consent-source",
            "verdict": "valid",
            "errors": [],
            "notices": ["N_CONSENT_UNRESOLVED", "N_KIND_UNKNOWN_OPAQUE"],
        },
    ),
    limitations=_V101F_CONSENT_LIMITATIONS,
    notes=_V101F
    + " (§8.6, error-codes.md E_CONSENT_REVOKE_REF and E_REF_KIND_MISMATCH): the erased "
    "consent grant of erasure/consent-to-erased-consent-signed-source, a "
    "weave.consent.revoked record (human-1, effective T1) whose revokes names it, and an "
    "unsigned note citing it. revokes MUST resolve to a weave.consent.granted record; it "
    "resolves to erased, so the revocation is invalid E_CONSENT_REVOKE_REF (unchanged "
    "since 1.0.0) and is no withdrawal. The note's consent reference resolves to erased: "
    "not checked, N_CONSENT_UNRESOLVED, the note valid. The container is invalid through "
    "the revocation record only. On this input the 1.0.0 verifiers produced no report "
    "(the same lost positive fact as erasure/consent-to-erased-note-unsigned-source).",
)


def _v101_attestation_claim_files(claim: str | None) -> dict[str, bytes]:
    """A placeholder whose attestation reference claims ``claim`` for its erasure
    record, or carries no ``kind`` member at all when ``claim`` is None."""
    original = erased_original("v101-erased-note")
    attestation = erasure_record(original, record_id="v101-erasure")
    placeholder = erased_placeholder(original, attestation)
    if claim is None:
        del placeholder["attestation"]["kind"]
    else:
        placeholder["attestation"]["kind"] = claim
    return container([placeholder, attestation])


declare(
    "erasure",
    "attestation-kind-claim-mismatch",
    "container",
    "container",
    "invalid",
    errors=("E_REF_KIND_MISMATCH",),
    build=lambda case_dir: _v101_attestation_claim_files("weave.grant"),
    args=ERASURE_ARGS,
    expected_container={"errors": ["E_REF_KIND_MISMATCH"]},
    records=_V101_ERASURE_RECORDS,
    limitations=("L_ERASED_PLACEHOLDER", "L_OFFLINE_CONTEXT"),
    notes=_V101F
    + ", decided by principle (§6.3: 'Only references to live records — including the "
    "placeholder's attestation reference, which targets a live weave.erasure record — are "
    "checked for kind contradiction'; §10.3; weave.erased page rule 1; Appendix D): the "
    "placeholder's attestation reference resolves to its weave.erasure record but claims "
    "kind weave.grant. The contradiction is reported at the container stage of the §10.3 "
    "rules, as a container error E_REF_KIND_MISMATCH: the placeholder's own verdict stays "
    "erased and the erasure record valid. The 1.0.0 verifiers did not check this claim "
    "(the container was valid).",
)

declare(
    "erasure",
    "attestation-kind-without-dot",
    "container",
    "container",
    "invalid",
    errors=("E_ERASE_DIGEST_MISMATCH", "E_KIND_BODY_SCHEMA"),
    build=lambda case_dir: _v101_attestation_claim_files("weave-erasure"),
    args=ERASURE_ARGS,
    records=(
        {"id": "v101-erased-note", "verdict": "invalid", "errors": ["E_KIND_BODY_SCHEMA"]},
        {"id": "v101-erasure", "verdict": "valid", "errors": []},
    ),
    notes=_V101F
    + " (§7.1: 'A kind without a dot is syntactically invalid'; §4.5; §10.3): the "
    "placeholder's attestation claims kind weave-erasure, which matches the character "
    "pattern of §7.1 but has no dot, so it is no kind name and the reference object is "
    "malformed: the placeholder fails its §4.5 shape (E_KIND_BODY_SCHEMA, invalid) and "
    "is no placeholder for §10.3, so the valid erasure record has no placeholder "
    "(E_ERASE_DIGEST_MISMATCH). Before v1.0.1 H1 took '-' as a project separator and "
    "judged the placeholder erased and the container valid.",
)

_V102 = "v1.0.2 (decision 2026-12-12 #16)"

declare(
    "erasure",
    "attestation-kind-claim-absent",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _v101_attestation_claim_files(None),
    args=ERASURE_ARGS,
    records=_V101_ERASURE_RECORDS,
    limitations=("L_ERASED_PLACEHOLDER", "L_OFFLINE_CONTEXT"),
    notes=_V102
    + " (§6.1: a reference's kind member is optional and 'when present it is a claim "
    "about the referenced record's kind'; §6.3: 'A present kind that contradicts the "
    "resolved target's kind is E_REF_KIND_MISMATCH'; §10.3): control for "
    "erasure/attestation-kind-claim-mismatch. The placeholder's attestation reference "
    "resolves to its weave.erasure record and carries no kind member, so there is no "
    "claim to contradict: no E_REF_KIND_MISMATCH, the placeholder erased, the erasure "
    "record and the container valid. The v1.0.1 container check of the attestation "
    "claim already skipped an absent claim; no vector pinned that until v1.0.2.",
)


# ---------------------------------------------------------------------------
# v1.0.2 (decision 2026-12-13 #1, Q34): a reference whose target is erased in the
# container and live in the --keys keyset resolves to erased (weave.erased
# Purpose, §10.1, §10.6), not found. Each case carries its own keyset: the
# committed keyset plus, where named, the erased record itself.
# ---------------------------------------------------------------------------

_V102_OVERLAP = "v1.0.2 (decision 2026-12-13 #1, Q34)"


def _v102_overlap_files(
    original: dict[str, Any],
    referrer: dict[str, Any],
    *,
    keyset_extra: Sequence[dict[str, Any]],
    erasure_id: str = "v102-erasure",
) -> dict[str, bytes]:
    """A container with the erasure of ``original`` (placeholder and attestation)
    and ``referrer``, and a case-local keyset: the committed keyset plus
    ``keyset_extra`` (the erased record itself, or what else the case names)."""
    attestation = erasure_record(original, record_id=erasure_id)
    placeholder = erased_placeholder(original, attestation)
    files = container([placeholder, attestation, referrer])
    files.update(_keyset_without())
    for record in keyset_extra:
        files["keyset/%s.json" % record["id"]] = canonical(record)
    return files


def _v102_original_note(labels: dict[str, Any] | None = None) -> dict[str, Any]:
    """The erased record: a note signed by human-1 (so it is valid in the keyset)."""
    return recordlib.signed(
        note("v102-erased-note", body={"text": "sensitive original body"}, labels=labels),
        "human-1",
    )


def _v102_claim_files(claim: str | None, *, with_original: bool) -> dict[str, bytes]:
    """A note, signed by human-1, whose refs[] entry (supersedes) names the erased
    note with the kind claim ``claim`` (none when None)."""
    original = _v102_original_note()
    source = recordlib.signed(
        note(
            "v102-source",
            refs=[
                {
                    "rel": "supersedes",
                    "ref": recordlib.make_ref(
                        original["origin"]["instance"],
                        original["id"],
                        digest_of(original),
                        kind=claim,
                    ),
                }
            ],
        ),
        "human-1",
    )
    return _v102_overlap_files(
        original, source, keyset_extra=(original,) if with_original else ()
    )


_V102_NOTE_RECORDS = (
    {"id": "v102-erased-note", "verdict": "erased", "errors": []},
    {"id": "v102-erasure", "verdict": "valid", "errors": []},
)
_V102_ERASED_SOURCE = (
    {
        "id": "v102-source",
        "verdict": "valid",
        "errors": [],
        "refs": [{"index": 0, "rel": "supersedes", "state": "erased"}],
    },
)
_V102_ARGS = ("--keys", "keyset")

declare(
    "erasure",
    "erased-and-live-in-keyset-claim-weave-erased",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _v102_claim_files("weave.erased", with_original=True),
    args=_V102_ARGS,
    records=_V102_NOTE_RECORDS + _V102_ERASED_SOURCE,
    limitations=_V101_LIMITATIONS,
    notes=_V102_OVERLAP
    + " (weave.erased Purpose: 'every reference to the erased record resolves to the "
    "state erased instead of missing or found'; §10.1; §10.6; §14.1; §6.3 exception, "
    "Q32): the container erases the note v102-erased-note (signed by human-1) and holds "
    "a note, signed by human-1, whose refs[] entry names it and claims weave.erased; the "
    "case's keyset holds the committed keyset and the erased note itself, valid there. "
    "The reference matches the placeholder and the live keyset record at once: it "
    "resolves to erased, the claim is not checked, the note and the container are "
    "valid. On this input verifiers 1.0.0 to 1.0.1 produced no report: they tried found "
    "first, the keyset note became valid only in a later pass of the §5.3 fixed point, "
    "and the claim then failed the note that an earlier pass had found valid ('a pass "
    "lost a positive fact': Rust panic, Python assertion).",
)

declare(
    "erasure",
    "erased-and-live-in-keyset-claim-other-kind",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _v102_claim_files("weave.grant", with_original=True),
    args=_V102_ARGS,
    records=_V102_NOTE_RECORDS + _V102_ERASED_SOURCE,
    limitations=_V101_LIMITATIONS,
    notes=_V102_OVERLAP
    + " (weave.erased Purpose; §10.1; §10.6; §6.3 exception, Q32): as "
    "erasure/erased-and-live-in-keyset-claim-weave-erased with the claim weave.grant, "
    "which contradicts both the placeholder's kind and the keyset record's kind "
    "(example.note). The reference resolves to erased, so the claim is not checked: "
    "valid. Verifiers 1.0.0 to 1.0.1 produced no report (the same lost positive fact).",
)

declare(
    "erasure",
    "erased-and-live-in-keyset-claim-original-kind",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _v102_claim_files("example.note", with_original=True),
    args=_V102_ARGS,
    records=_V102_NOTE_RECORDS + _V102_ERASED_SOURCE,
    limitations=_V101_LIMITATIONS,
    notes=_V102_OVERLAP
    + " (weave.erased Purpose; §10.1; §10.6): control for "
    "erasure/erased-and-live-in-keyset-claim-other-kind with the claim example.note, the "
    "erased record's own kind. Valid, state erased. Verifiers 1.0.0 to 1.0.1 reported "
    "the same verdict with state found (no claim contradicted the live keyset record).",
)

declare(
    "erasure",
    "erased-and-live-in-keyset-no-claim",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _v102_claim_files(None, with_original=True),
    args=_V102_ARGS,
    records=_V102_NOTE_RECORDS + _V102_ERASED_SOURCE,
    limitations=_V101_LIMITATIONS,
    notes=_V102_OVERLAP
    + " (weave.erased Purpose; §10.1; §10.6): control with no kind claim. Valid, state "
    "erased. Verifiers 1.0.0 to 1.0.1 reported the same verdict with state found.",
)

declare(
    "erasure",
    "erased-not-in-keyset-claim-other-kind",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _v102_claim_files("weave.grant", with_original=False),
    args=_V102_ARGS,
    records=_V102_NOTE_RECORDS + _V102_ERASED_SOURCE,
    limitations=_V101_LIMITATIONS,
    notes=_V102_OVERLAP
    + " (§6.3 exception, Q32): control for erasure/erased-and-live-in-keyset-claim-"
    "other-kind with the erased note absent from the keyset: the reference matches only "
    "the placeholder and resolves to erased, the claim is not checked, valid. Unchanged "
    "since v1.0.1.",
)


def _v102_propagation_files() -> dict[str, bytes]:
    """A public note derived_from an internal note that the container erases and
    the keyset carries."""
    original = _v102_original_note(labels={"sensitivity": "internal"})
    source = recordlib.signed(
        note(
            "v102-source",
            labels={"sensitivity": "public"},
            refs=[
                {
                    "rel": "derived_from",
                    "ref": recordlib.make_ref(
                        original["origin"]["instance"], original["id"], digest_of(original)
                    ),
                }
            ],
        ),
        "human-1",
    )
    return _v102_overlap_files(original, source, keyset_extra=(original,))


declare(
    "erasure",
    "erased-and-live-in-keyset-propagation-unchecked",
    "container",
    "container",
    "valid",
    notices=("N_LABEL_PROPAGATION_UNCHECKED",),
    build=lambda case_dir: _v102_propagation_files(),
    args=_V102_ARGS,
    records=_V102_NOTE_RECORDS
    + (
        {
            "id": "v102-source",
            "verdict": "valid",
            "errors": [],
            "notices": ["N_KIND_UNKNOWN_OPAQUE", "N_LABEL_PROPAGATION_UNCHECKED"],
            "refs": [{"index": 0, "rel": "derived_from", "state": "erased"}],
        },
    ),
    limitations=(
        "L_ERASED_PLACEHOLDER",
        "L_LABELS_ARE_CLAIMS",
        "L_LABEL_PROPAGATION_UNCHECKED",
        "L_OFFLINE_CONTEXT",
        "L_UNKNOWN_KIND_OPAQUE",
    ),
    notes=_V102_OVERLAP
    + " (weave.erased Purpose; §10.1; §10.6; §8.4): a public note, signed by human-1, "
    "derived_from an internal note that the container erases and the keyset carries "
    "valid. The reference resolves to erased; the placeholder carries no labels, so "
    "strictest-label propagation cannot be checked for that input: "
    "N_LABEL_PROPAGATION_UNCHECKED, the note valid. Read as found, the keyset note's "
    "internal label would make the public note E_LABEL_DOWNGRADE. On this input "
    "verifiers 1.0.0 to 1.0.1 produced no report: the downgrade failed the note after an "
    "earlier pass had found it valid ('a pass lost a positive fact').",
)


def _v102_consent_files(*, withdrawn: bool) -> dict[str, bytes]:
    """A note whose labels.consent names a consent grant that the container erases
    and the keyset carries; with ``withdrawn`` the keyset also holds a withdrawal of
    it effective before the note, and the claim names the grant's own kind."""
    original = _s5f3_consent_grant("v102-erased-consent")
    source = recordlib.signed(
        note(
            "v102-consent-source",
            recorded_at=recordlib.T2,
            labels={
                "sensitivity": "internal",
                "consent": recordlib.make_ref(
                    original["origin"]["instance"],
                    original["id"],
                    digest_of(original),
                    kind="weave.consent.granted" if withdrawn else "weave.grant",
                ),
            },
        ),
        "human-1",
    )
    extra: list[dict[str, Any]] = [original]
    if withdrawn:
        extra.append(
            _s6_consent_revocation("v102-consent-revocation", original, "human-1", recordlib.T1)
        )
    return _v102_overlap_files(
        original, source, keyset_extra=extra, erasure_id="v102-consent-erasure"
    )


_V102_CONSENT_RECORDS = (
    {"id": "v102-erased-consent", "verdict": "erased", "errors": []},
    {"id": "v102-consent-erasure", "verdict": "valid", "errors": []},
    {
        "id": "v102-consent-source",
        "verdict": "valid",
        "errors": [],
        "notices": ["N_CONSENT_UNRESOLVED", "N_KIND_UNKNOWN_OPAQUE"],
    },
)

declare(
    "erasure",
    "erased-and-live-in-keyset-consent-claim-other-kind",
    "container",
    "container",
    "valid",
    notices=("N_CONSENT_UNRESOLVED",),
    build=lambda case_dir: _v102_consent_files(withdrawn=False),
    args=_V102_ARGS,
    records=_V102_CONSENT_RECORDS,
    limitations=_V101F_CONSENT_LIMITATIONS,
    notes=_V102_OVERLAP
    + " (weave.erased Purpose; §10.1; §10.6; error-codes.md E_REF_KIND_MISMATCH: 'A "
    "reference resolved to erased is not kind-checked'; §8.6): a note, signed by "
    "human-1, cites in labels.consent a weave.consent.granted record that the container "
    "erases and the keyset carries valid, claiming kind weave.grant. The reference "
    "resolves to erased: the claim is not checked and the consent cannot be "
    "established, so N_CONSENT_UNRESOLVED and the note valid. Read as found, the claim "
    "would contradict the live consent grant (E_REF_KIND_MISMATCH). On this input "
    "verifiers 1.0.0 to 1.0.1 produced no report ('a pass lost a positive fact').",
)

declare(
    "erasure",
    "erased-and-live-in-keyset-consent-withdrawn",
    "container",
    "container",
    "valid",
    notices=("N_CONSENT_UNRESOLVED",),
    build=lambda case_dir: _v102_consent_files(withdrawn=True),
    args=_V102_ARGS,
    records=_V102_CONSENT_RECORDS,
    limitations=_V101F_CONSENT_LIMITATIONS,
    notes=_V102_OVERLAP
    + " (weave.erased Purpose; §10.1; §10.6; §8.6): as "
    "erasure/erased-and-live-in-keyset-consent-claim-other-kind with the claim "
    "weave.consent.granted, the note recorded at T2, and in the keyset also a "
    "weave.consent.revoked (human-1, effective T1) that names the consent grant. The "
    "note's consent reference resolves to erased, so neither the consent nor its "
    "withdrawal is read: N_CONSENT_UNRESOLVED, the note valid. Read as found, the "
    "withdrawal would make the note E_CONSENT_REVOKED. On this input verifiers 1.0.0 to "
    "1.0.1 produced no report ('a pass lost a positive fact').",
)

def _v102_consent_revocation_files() -> dict[str, bytes]:
    """A consent withdrawal in the container whose revokes names a consent grant
    that the container erases and the keyset carries."""
    original = _s5f3_consent_grant("v102-erased-consent")
    revocation = _s6_consent_revocation(
        "v102-consent-revocation", original, "human-1", recordlib.T1
    )
    return _v102_overlap_files(
        original, revocation, keyset_extra=(original,), erasure_id="v102-consent-erasure"
    )


declare(
    "erasure",
    "erased-and-live-in-keyset-consent-revocation",
    "container",
    "container",
    "invalid",
    errors=("E_CONSENT_REVOKE_REF",),
    build=lambda case_dir: _v102_consent_revocation_files(),
    args=_V102_ARGS,
    records=(
        {"id": "v102-erased-consent", "verdict": "erased", "errors": []},
        {"id": "v102-consent-erasure", "verdict": "valid", "errors": []},
        {
            "id": "v102-consent-revocation",
            "verdict": "invalid",
            "errors": ["E_CONSENT_REVOKE_REF"],
        },
    ),
    notes=_V102_OVERLAP
    + " (weave.erased Purpose; §10.1; §10.6; §8.6; error-codes.md E_CONSENT_REVOKE_REF): "
    "a weave.consent.revoked record (human-1, effective T1) whose revokes names a "
    "weave.consent.granted record that the container erases and the keyset carries "
    "valid. revokes resolves to erased, not to a weave.consent.granted record, so the "
    "revocation is invalid E_CONSENT_REVOKE_REF, as when the keyset does not carry the "
    "consent grant (erasure/consent-to-erased-consent-with-revocation). This is a change "
    "of verdict: verifiers 1.0.0 to 1.0.1 resolved revokes to the live keyset grant "
    "(found) and judged the revocation and the container valid.",
)


def _v102_actor_grant_files(*, with_original: bool) -> dict[str, bytes]:
    """An agent note authorised through actor.grant by a grant that the container
    erases (and the keyset carries, with ``with_original``)."""
    grant = root_grant(record_id="v102-erased-grant")
    agent_note = recordlib.signed(
        note(
            "v102-agent-note",
            key_name="agent-1",
            actor_value=recordlib.agent_actor(
                grant=recordlib.make_ref(
                    grant["origin"]["instance"], grant["id"], digest_of(grant), kind="weave.grant"
                )
            ),
        ),
        "agent-1",
    )
    return _v102_overlap_files(
        grant,
        agent_note,
        keyset_extra=(grant,) if with_original else (),
        erasure_id="v102-grant-erasure",
    )


declare(
    "erasure",
    "erased-and-live-in-keyset-actor-grant",
    "container",
    "container",
    "unverifiable",
    errors=("E_GRANT_UNRESOLVED",),
    build=lambda case_dir: _v102_actor_grant_files(with_original=True),
    args=_V102_ARGS,
    records=(
        {"id": "v102-erased-grant", "verdict": "erased", "errors": []},
        {"id": "v102-grant-erasure", "verdict": "valid", "errors": []},
        {"id": "v102-agent-note", "verdict": "unverifiable", "errors": ["E_GRANT_UNRESOLVED"]},
    ),
    notes=_V102_OVERLAP
    + " (weave.erased Purpose; §10.1; §10.6; §5.5): an agent-1 note authorised through "
    "actor.grant by a grant of human-1 that the container erases and the keyset carries "
    "valid. The grant reference resolves to erased, not found, so the authorising grant "
    "cannot be established: E_GRANT_UNRESOLVED, the note unverifiable, as when the "
    "keyset does not carry the grant. This is a change of verdict: verifiers 1.0.0 to "
    "1.0.1 resolved the reference to the live keyset grant (found) and judged the note "
    "valid.",
)

declare(
    "erasure",
    "erased-not-in-keyset-actor-grant",
    "container",
    "container",
    "unverifiable",
    errors=("E_GRANT_UNRESOLVED",),
    build=lambda case_dir: _v102_actor_grant_files(with_original=False),
    args=_V102_ARGS,
    records=(
        {"id": "v102-erased-grant", "verdict": "erased", "errors": []},
        {"id": "v102-grant-erasure", "verdict": "valid", "errors": []},
        {"id": "v102-agent-note", "verdict": "unverifiable", "errors": ["E_GRANT_UNRESOLVED"]},
    ),
    notes=_V102_OVERLAP
    + " (§10.1; §5.4; error-codes.md E_GRANT_UNRESOLVED: a record's cited authorisation "
    "that 'cannot be resolved or checked in the verification context: absent, or present "
    "but not valid for a reason other than an invalid verdict'): control for "
    "erasure/erased-and-live-in-keyset-actor-grant with the erased grant absent from the "
    "keyset. The actor.grant reference matches only the placeholder and resolves to "
    "erased, which is no valid grant and no invalid verdict: E_GRANT_UNRESOLVED, the note "
    "unverifiable. The same verdict as when the keyset carries the grant live. Unchanged "
    "since v1.0.1.",
)


# A target that is itself a rung of the §9.5 ladder: a weave.key.revoked record,
# held fixed in each computation, so that in the first pass of a later world the
# reference can still meet the valid keyset copy before the placeholder is judged.


def _v102_rung() -> dict[str, Any]:
    """The erased record: a weave.key.revoked of human-2 (retired, effective T2,
    recorded T3) signed by human-1, valid in the keyset (§9.3)."""
    return recordlib.key_revocation(
        "human-2",
        reason="retired",
        effective_at=recordlib.T2,
        recorded_at=recordlib.T3,
        record_id="v102-erased-rung",
        signer_name="human-1",
    )


def _v102_rung_ref(rung: dict[str, Any], claim: str) -> dict[str, Any]:
    return recordlib.make_ref(rung["origin"]["instance"], rung["id"], digest_of(rung), kind=claim)


def _v102_rung_claim_files() -> dict[str, bytes]:
    """A note, signed by human-1, whose refs[] entry (supersedes) names the erased
    key revocation and claims weave.erased; the keyset carries the revocation."""
    rung = _v102_rung()
    source = recordlib.signed(
        note(
            "v102-source",
            refs=[{"rel": "supersedes", "ref": _v102_rung_ref(rung, "weave.erased")}],
        ),
        "human-1",
    )
    return _v102_overlap_files(
        rung, source, keyset_extra=(rung,), erasure_id="v102-rung-erasure"
    )


def _v102_rung_actor_grant_files() -> dict[str, bytes]:
    """An agent-1 note whose actor.grant names the erased key revocation, claiming
    weave.grant; the keyset carries the revocation."""
    rung = _v102_rung()
    agent_note = recordlib.signed(
        note(
            "v102-agent-note",
            key_name="agent-1",
            actor_value=recordlib.agent_actor(grant=_v102_rung_ref(rung, "weave.grant")),
        ),
        "agent-1",
    )
    return _v102_overlap_files(
        rung, agent_note, keyset_extra=(rung,), erasure_id="v102-rung-erasure"
    )


_V102_RUNG_RECORDS = (
    {"id": "v102-erased-rung", "verdict": "erased", "errors": []},
    {"id": "v102-rung-erasure", "verdict": "valid", "errors": []},
)

declare(
    "erasure",
    "erased-and-live-in-keyset-rung-claim-weave-erased",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _v102_rung_claim_files(),
    args=_V102_ARGS,
    records=_V102_RUNG_RECORDS + _V102_ERASED_SOURCE,
    limitations=_V101_LIMITATIONS,
    notes=_V102_OVERLAP
    + " (weave.erased Purpose: 'every reference to the erased record resolves to the "
    "state erased instead of missing or found'; §10.1; §10.6; §6.3 exception, Q32; "
    "§9.5): as erasure/erased-and-live-in-keyset-claim-weave-erased with the erased "
    "record a weave.key.revoked (human-2 retired, signed by human-1), which the keyset "
    "carries valid. The reference resolves to erased, so the claim weave.erased is not "
    "checked: the note and the container are valid. A key revocation is a rung of the "
    "§9.5 ladder and is held fixed in each computation, so the keyset copy is already "
    "valid when the placeholder is judged: verifier 1.0.1 did not stop on this input, "
    "it resolved the reference to the live keyset revocation (found) and judged the "
    "note invalid E_REF_KIND_MISMATCH (weave.erased against weave.key.revoked). This is "
    "a change of verdict: invalid to valid.",
)

declare(
    "erasure",
    "erased-and-live-in-keyset-rung-actor-grant",
    "container",
    "container",
    "unverifiable",
    errors=("E_GRANT_UNRESOLVED",),
    build=lambda case_dir: _v102_rung_actor_grant_files(),
    args=_V102_ARGS,
    records=_V102_RUNG_RECORDS
    + (
        {"id": "v102-agent-note", "verdict": "unverifiable", "errors": ["E_GRANT_UNRESOLVED"]},
    ),
    notes=_V102_OVERLAP
    + " (weave.erased Purpose; §10.1; §10.6; §5.4; §6.3 exception, Q32; error-codes.md "
    "E_GRANT_UNRESOLVED): an agent-1 note whose actor.grant names, with the claim "
    "weave.grant, a weave.key.revoked that the container erases and the keyset carries "
    "valid (a rung of the §9.5 ladder, held fixed in each computation). The reference "
    "resolves to erased, which is no valid grant and no invalid verdict, and its claim "
    "is not checked: E_GRANT_UNRESOLVED, the note unverifiable, as for "
    "erasure/erased-not-in-keyset-actor-grant. A positive read (§5.3 step 5) takes no "
    "positive fact from a key revocation in any state, so a reference that passes from "
    "found to erased within a computation removes only a failure. This is a change of "
    "verdict: verifier 1.0.1 resolved the reference to the live keyset revocation "
    "(found), which is no authorising weave.grant, and judged the note invalid "
    "E_GRANT_GRANTER.",
)


# A container that holds the erased record live next to its placeholder breaks
# §10.3 rule 3 (E_ERASE_CONTRADICTION); its records are still judged one by one.


def _v102_contradiction_claim_files() -> dict[str, bytes]:
    """The erased note live in the container next to its placeholder, and a note
    whose refs[] entry names it with the claim weave.grant."""
    original = _v102_original_note()
    attestation = erasure_record(original, record_id="v102-erasure")
    placeholder = erased_placeholder(original, attestation)
    source = recordlib.signed(
        note(
            "v102-source",
            refs=[
                {
                    "rel": "supersedes",
                    "ref": recordlib.make_ref(
                        original["origin"]["instance"],
                        original["id"],
                        digest_of(original),
                        kind="weave.grant",
                    ),
                }
            ],
        ),
        "human-1",
    )
    return container([original, placeholder, attestation, source])


declare(
    "erasure",
    "contradiction-ref-claim-other-kind",
    "container",
    "container",
    "invalid",
    errors=("E_ERASE_CONTRADICTION",),
    build=lambda case_dir: _v102_contradiction_claim_files(),
    args=ERASURE_ARGS,
    expected_container={"errors": ["E_ERASE_CONTRADICTION"]},
    records=({"id": "v102-erasure", "verdict": "valid", "errors": []},) + _V102_ERASED_SOURCE,
    limitations=_V101_LIMITATIONS,
    notes=_V102_OVERLAP
    + " (§10.3 rule 3; weave.erased Purpose; §10.1; §10.4 item 2; §6.3 exception, Q32): "
    "the container holds the note v102-erased-note live, its weave.erased placeholder "
    "and the erasure record, so it is invalid E_ERASE_CONTRADICTION; it also holds a "
    "note, signed by human-1, whose refs[] entry names the erased note with the claim "
    "weave.grant. The specification has no sentence for a reference into a container "
    "that breaks rule 3; this vector pins current behaviour, which reads the erasure "
    "text without exception: the reference matches the placeholder, resolves to erased "
    "and its claim is not checked, so that note is valid (the live copy and the "
    "placeholder share one id in the report and neither is pinned here). On this input "
    "verifier 1.0.1 produced no report (Rust panic, Python assertion, 'a pass lost a "
    "positive fact').",
)

declare(
    "erasure",
    "ref-kind-claim-weave-erased",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _v101_kind_claim_files(
        claim_kind="weave.erased", live_target=False, signed_source=True
    ),
    args=ERASURE_ARGS,
    records=_V101_ERASURE_RECORDS
    + (
        {
            "id": "v101-source",
            "verdict": "valid",
            "errors": [],
            "refs": [{"index": 0, "rel": "supersedes", "state": "erased"}],
        },
    ),
    limitations=_V101_LIMITATIONS,
    notes=_V101F
    + " (§6.3 exception for erased, Q32): as erasure/ref-kind-claim-to-erased-original-kind "
    "with the claim weave.erased, the one claim the 1.0.0 verifiers let pass on an erased "
    "reference (they compared the claim with weave.erased). The claim is not checked: "
    "valid, state erased.",
)

declare(
    "erasure",
    "derived-from-erased-propagation-unchecked",
    "container",
    "container",
    "valid",
    notices=("N_LABEL_PROPAGATION_UNCHECKED",),
    build=lambda case_dir: _v101_kind_claim_files(
        claim_kind=None,
        live_target=False,
        signed_source=False,
        rel="derived_from",
        labels={"sensitivity": "public"},
    ),
    args=ERASURE_ARGS,
    records=_V101_ERASURE_RECORDS
    + (
        {
            "id": "v101-source",
            "verdict": "valid",
            "errors": [],
            "notices": ["N_KIND_UNKNOWN_OPAQUE", "N_LABEL_PROPAGATION_UNCHECKED"],
            "refs": [{"index": 0, "rel": "derived_from", "state": "erased"}],
        },
    ),
    limitations=(
        "L_ERASED_PLACEHOLDER",
        "L_LABELS_ARE_CLAIMS",
        "L_LABEL_PROPAGATION_UNCHECKED",
        "L_OFFLINE_CONTEXT",
        "L_UNKNOWN_KIND_OPAQUE",
    ),
    notes=_V101F
    + " (§8.4, §6.3): an unsigned public note derived_from an erased record. The "
    "placeholder does not carry the input's labels, so strictest-label propagation cannot "
    "be checked for that input: N_LABEL_PROPAGATION_UNCHECKED, the note valid (the input "
    "is read only when valid, S5-FIX3/N, and a placeholder is never read so).",
)


def _v101_basis_claim_files(claim: str) -> dict[str, bytes]:
    """A program's erasure whose body.basis claims ``claim`` for its authorising grant."""
    original = erased_original("erasure-revision-original")
    grant = root_grant(
        record_id="erasure-basis-grant",
        grantee="program-1",
        kinds=("weave.erasure",),
        actions=("erase",),
        scope=("example",),
    )
    basis = recordlib.make_ref(
        grant["origin"]["instance"], grant["id"], digest_of(grant), kind=claim
    )
    attestation = erasure_record(
        original,
        record_id="erasure-revision-attestation",
        reason="retention-expired",
        signer="program-1",
        basis=basis,
    )
    placeholder = erased_placeholder(original, attestation)
    return container([grant, placeholder, attestation])


declare(
    "erasure",
    "basis-kind-claim-mismatch",
    "container",
    "container",
    "invalid",
    errors=("E_REF_KIND_MISMATCH",),
    build=lambda case_dir: _v101_basis_claim_files("example.note"),
    args=ERASURE_REVISION_ARGS,
    records=(
        {"id": "erasure-basis-grant", "verdict": "valid", "errors": []},
        {
            "id": "erasure-revision-attestation",
            "verdict": "invalid",
            "errors": ["E_REF_KIND_MISMATCH"],
        },
        {"id": "erasure-revision-original", "verdict": "erased", "errors": []},
    ),
    notes=_V101F
    + " (§6.3: 'A present kind that contradicts the resolved target's kind is "
    "E_REF_KIND_MISMATCH'): erasure/actor-program-with-grant-valid with the program's "
    "body.basis claiming kind example.note for its authorising weave.grant. The grant "
    "authorises the erasure (§10.2 reads the target's kind), and the claim contradicts "
    "the valid target: the erasure record is invalid E_REF_KIND_MISMATCH at step (10). "
    "The 1.0.0 verifiers did not check this claim (valid).",
)


def _v101_data_subject_files(*, erased: bool) -> dict[str, bytes]:
    """A consent grant whose data_subject claims weave.grant for a note (live or erased)."""
    subject = note("v101-subject", body={"text": "synthetic data subject"})
    records: list[dict[str, Any]] = []
    if erased:
        attestation = erasure_record(subject, record_id="v101-subject-erasure")
        records.extend([erased_placeholder(subject, attestation), attestation])
    else:
        subject = recordlib.signed(subject, "human-1")
        records.append(subject)
    consent = _v101_resigned(
        _s5f3_consent_grant("v101-consent"),
        "human-1",
        lambda value: value["body"].__setitem__(
            "data_subject", _s5f3_ref(subject, "weave.grant")
        ),
    )
    records.append(consent)
    return container(records)


declare(
    "container",
    "consent-data-subject-kind-claim-mismatch",
    "container",
    "container",
    "invalid",
    errors=("E_REF_KIND_MISMATCH",),
    build=lambda case_dir: _v101_data_subject_files(erased=False),
    args=("--keys", "@keyset"),
    records=(
        {"id": "v101-consent", "verdict": "invalid", "errors": ["E_REF_KIND_MISMATCH"]},
        {"id": "v101-subject", "verdict": "valid", "errors": []},
    ),
    notes=_V101F
    + " (§6.3): a weave.consent.granted record whose body.data_subject names a valid "
    "example.note while claiming kind weave.grant: the claim contradicts the live "
    "target, E_REF_KIND_MISMATCH at step (10). data_subject is otherwise not "
    "interpreted. The 1.0.0 verifiers did not resolve it (valid).",
)

declare(
    "erasure",
    "consent-data-subject-kind-claim-to-erased",
    "container",
    "container",
    "valid",
    build=lambda case_dir: _v101_data_subject_files(erased=True),
    args=ERASURE_ARGS,
    records=(
        {"id": "v101-consent", "verdict": "valid", "errors": []},
        {"id": "v101-subject", "verdict": "erased", "errors": []},
        {"id": "v101-subject-erasure", "verdict": "valid", "errors": []},
    ),
    notes=_V101F
    + " (§6.3 exception for erased, Q32): container/consent-data-subject-kind-claim-mismatch "
    "with the data subject's record erased: the reference resolves to erased and its "
    "claim is not checked, so the consent grant is valid.",
)


def _v101_agent_note_files(claim: str) -> dict[str, bytes]:
    """An agent note whose actor.grant claims ``claim`` for its covering grant."""
    grant = root_grant(record_id="v101-grant")
    actor = recordlib.actor(
        "agent-1",
        model="example/model@1.2.3",
        on_behalf_of=kid("human-1"),
        grant=recordlib.make_ref(
            grant["origin"]["instance"], grant["id"], digest_of(grant), kind=claim
        ),
        idempotency_key="idem-v101-agent-note",
    )
    record = recordlib.build_record(
        kind="example.note",
        id="v101-agent-note",
        actor=actor,
        body={"text": "agent action"},
        stage="proposed",
        recorded_at=recordlib.T2,
    )
    return container([grant, recordlib.signed(record, "agent-1")])


declare(
    "grant",
    "actor-grant-kind-claim-mismatch",
    "container",
    "container",
    "invalid",
    errors=("E_REF_KIND_MISMATCH",),
    build=lambda case_dir: _v101_agent_note_files("example.note"),
    args=GRANT_ARGS,
    records=(
        {"id": "v101-agent-note", "verdict": "invalid", "errors": ["E_REF_KIND_MISMATCH"]},
        {"id": "v101-grant", "verdict": "valid", "errors": []},
    ),
    notes=_V101F
    + " (§6.3; §4.2: actor.grant is 'a reference object (§6.1) whose target kind SHOULD "
    "be weave.grant'): a proposed agent note whose actor.grant names its covering, valid "
    "root grant while claiming kind example.note. §5.4 passes (it reads the target's "
    "kind); the claim contradicts the live target, E_REF_KIND_MISMATCH at step (10). The "
    "1.0.0 verifiers did not check this claim (valid).",
)


def _v101_evidence_files() -> dict[str, bytes]:
    """A root grant whose evidence claims weave.grant for a live note."""
    evidence = recordlib.signed(note("v101-evidence"), "human-1")
    grant = _v101_resigned(
        root_grant(record_id="v101-grant"),
        "human-1",
        lambda value: value["body"]["grant"].__setitem__(
            "evidence", _s5f3_ref(evidence, "weave.grant")
        ),
    )
    return container([evidence, grant])


declare(
    "grant",
    "evidence-kind-claim-mismatch",
    "container",
    "container",
    "invalid",
    errors=("E_REF_KIND_MISMATCH",),
    build=lambda case_dir: _v101_evidence_files(),
    args=GRANT_ARGS,
    records=(
        {"id": "v101-evidence", "verdict": "valid", "errors": []},
        {"id": "v101-grant", "verdict": "invalid", "errors": ["E_REF_KIND_MISMATCH"]},
    ),
    notes=_V101F
    + " (§6.3; §5.5.1 evidence: 'audit evidence; not machine-checked for "
    "authorisation'): a root grant whose evidence names a valid example.note while "
    "claiming kind weave.grant. Evidence is not evaluated for authorisation (§5.6), but "
    "it is a reference and its claim contradicts the live target: E_REF_KIND_MISMATCH at "
    "step (10). The 1.0.0 verifiers did not resolve it (valid).",
)


def _v101_undecided_files(member: str) -> dict[str, bytes]:
    """key-lifecycle/negative-read-kind-claim-cycle-undecided plus a record whose
    ``member`` reference claims weave.grant for t, which is only possibly valid."""
    target = _s5f3_note("t", "s5f3-h", recordlib.T1)
    declaration = _s5f3_declaration_of_h(
        refs=[{"rel": "supersedes", "ref": _s5f3_ref(target, "weave.grant")}]
    )
    claim = _s5f3_ref(target, "weave.grant")
    records = [target, declaration, _s5f3_note("n", "s5f3-h", recordlib.T3)]
    if member == "actor-grant":
        # A key-lifecycle record: its agent-only actor members are optional
        # (§4.2 exception, Q28) and §5.4 does not read its actor.grant, so the
        # claim is read by step (10) alone.
        private, public, agent_id = derived_key("v101-agent")
        record = recordlib.build_record(
            kind="weave.key.declared",
            id="r",
            actor={"type": "agent", "key": agent_id, "grant": claim},
            body={
                "algorithm": "ed25519",
                "key": agent_id,
                "key_type": "agent",
                "owner": kid("human-1"),
                "public_key": keyutil.b64url_encode(public),
            },
            stage="accepted",
            recorded_at=recordlib.T2,
            origin_instance=agent_id,
        )
        signatures = [
            _derived_signature(private, agent_id, record),
            recordlib.sig_entry(record, "human-1"),
        ]
        signatures.sort(key=lambda entry: entry["key"])
        record["sigs"] = signatures
    elif member == "basis":
        original = erased_original("v101-erased-note")
        record = erasure_record(original, record_id="r", basis=claim)
        records.append(erased_placeholder(original, record))
    elif member == "evidence":
        record = _v101_resigned(
            root_grant(record_id="r"),
            "human-1",
            lambda value: value["body"]["grant"].__setitem__("evidence", claim),
        )
    elif member == "data-subject":
        record = _v101_resigned(
            _s5f3_consent_grant("r"),
            "human-1",
            lambda value: value["body"].__setitem__("data_subject", claim),
        )
    else:
        raise ValueError(member)
    records.append(record)
    return _s5f_container(records)


_V101F_UNDECIDED_MEMBERS = (
    ("actor-grant", "actor.grant of an agent key declaration (signed by the agent key and its owner human-1)"),
    ("basis", "body.basis of a human-1 erasure (paired with its placeholder)"),
    ("evidence", "grant.evidence of a human-1 root grant"),
    ("data-subject", "body.data_subject of a human-1 consent grant"),
)

for _member, _what in _V101F_UNDECIDED_MEMBERS:
    _extra_records: tuple[dict[str, Any], ...] = ()
    if _member == "basis":
        _extra_records = ({"id": "v101-erased-note", "verdict": "erased", "errors": []},)
    declare(
        "key-lifecycle",
        "negative-read-kind-claim-%s-undecided" % _member,
        "container",
        "container",
        "unverifiable",
        errors=("E_DEPENDENCY_UNDECIDED", "E_KEY_UNKNOWN"),
        notices=("N_KEY_UNDECLARED", "N_REF_UNVERIFIABLE"),
        build=lambda case_dir, _member=_member: _v101_undecided_files(_member),
        args=("--keys", "@keyset"),
        expected_container={"errors": []},
        records=(
            {"id": "n", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
            {"id": "r", "verdict": "unverifiable", "errors": ["E_DEPENDENCY_UNDECIDED"]},
            {"id": "t", "verdict": "unverifiable", "errors": ["E_KEY_UNKNOWN"]},
            {"id": "x", "verdict": "unverifiable", "errors": ["E_DEPENDENCY_UNDECIDED"]},
        )
        + _extra_records,
        notes=_V101F
        + " (§6.3, §5.3 step 5, S5-FIX3/N): the records of "
        "key-lifecycle/negative-read-kind-claim-cycle-undecided, in which t is only possibly "
        "valid, plus r, whose %s claims kind weave.grant for t (an example.note). The claim "
        "is checked only when t is valid, and t is undecided, so r is E_DEPENDENCY_UNDECIDED "
        "(unverifiable), the same reading as a refs[] claim; a direct comparison with t's "
        "kind would report E_REF_KIND_MISMATCH. The 1.0.0 verifiers did not check this "
        "claim (r valid)." % _what,
    )


def build_expected(case: Case, files: dict[str, bytes]) -> dict[str, Any]:
    expected: dict[str, Any] = {
        "id": case.id,
        "category": case.category,
        "target": case.target,
        "input": case.input,
        "verdict": case.verdict,
        "errors": list(case.errors),
    }
    if case.notices:
        expected["notices"] = list(case.notices)
    if case.args:
        expected["args"] = list(case.args)
    if case.expected_digest:
        if case.target != "record":
            raise SystemExit("%s: expected_digest is only for record targets" % case.id)
        record = parse(files[case.input])
        expected["expected_digest"] = recordlib.record_digest(record)
    if case.expected_resolution is not None:
        expected["expected_resolution"] = list(case.expected_resolution)
    if case.expected_container is not None:
        expected["expected_container"] = case.expected_container
    if case.expected_input is not None:
        expected["expected_input"] = case.expected_input
    if case.limitations is not None:
        expected["limitations"] = list(case.limitations)
    if case.notices_absent is not None:
        expected["notices_absent"] = list(case.notices_absent)
    if case.records is not None:
        expected["records"] = list(case.records)
    if case.notes:
        expected["notes"] = case.notes
    return expected


def validate_case(case: Case, files: dict[str, bytes]) -> None:
    if case.verdict not in {"valid", "invalid", "unverifiable", "erased"}:
        raise SystemExit("%s: invalid verdict %r" % (case.id, case.verdict))
    if case.verdict == "invalid" and not case.errors:
        raise SystemExit("%s: invalid case must name expected error codes" % case.id)
    if case.verdict == "valid" and case.errors:
        raise SystemExit("%s: valid case may not expect error codes" % case.id)
    if case.target not in {"record", "container"}:
        raise SystemExit("%s: invalid target %r" % (case.id, case.target))
    if case.target == "record":
        if case.input not in files:
            raise SystemExit(
                "%s: input %r not among built files %s"
                % (case.id, case.input, sorted(files))
            )
    elif case.input == "container":
        if "container/manifest.json" not in files and "E_MANIFEST_MISSING" not in case.errors:
            raise SystemExit("%s: container case has no container/manifest.json" % case.id)
    elif case.input == "container.zip":
        if "container.zip" not in files:
            raise SystemExit("%s: zip case has no container.zip" % case.id)
    else:
        raise SystemExit("%s: container input must be container/container.zip" % case.id)
    for path in files:
        relative = Path(path)
        if relative.is_absolute() or ".." in relative.parts:
            raise SystemExit("%s: unsafe case file path %r" % (case.id, path))


def write_all(*, check: bool, only: str | None = None) -> list[str]:
    problems: list[str] = []
    selected = [case for case in CASES if only is None or case.category == only]
    # Remove case directories that no longer exist in the table (renamed or
    # dropped cases); the five categories below are owned entirely by this
    # generator, so no unrelated data lives under their category directories.
    for category in sorted({case.category for case in CASES}):
        if only is not None and category != only:
            continue
        category_dir = VECTORS_DIR / category
        if not category_dir.is_dir():
            continue
        wanted = {case.name for case in CASES if case.category == category}
        for child in sorted(category_dir.iterdir()):
            if child.is_dir() and child.name not in wanted:
                shutil.rmtree(child)
    seen: set[str] = set()
    for case in selected:
        if case.id in seen:
            raise SystemExit("duplicate case id %r" % case.id)
        seen.add(case.id)
        files = case.build(case.case_dir)
        # Builders may return internal container paths (manifest.json, records/...);
        # wrap those under the case-relative container/ dir that the runner reads.
        if (
            case.target == "container"
            and case.input == "container"
            and "manifest.json" in files
        ):
            files = wrap(files)
        validate_case(case, files)
        expected = build_expected(case, files)
        target_files = dict(files)
        target_files["expected.json"] = canonical(expected)
        case_dir = case.case_dir
        expected_links = dict(case.symlinks)
        if check:
            if not case_dir.is_dir():
                problems.append("missing case dir %s" % case_dir)
                continue
            existing: dict[str, bytes] = {}
            existing_links: dict[str, str] = {}
            for path in case_dir.rglob("*"):
                relative = str(path.relative_to(case_dir))
                if path.is_symlink():
                    existing_links[relative] = os.readlink(path)
                elif path.is_file():
                    existing[relative] = path.read_bytes()
            for name, data in sorted(target_files.items()):
                if name not in existing:
                    problems.append("missing %s/%s" % (case_dir, name))
                elif existing[name] != data:
                    problems.append("content mismatch %s/%s" % (case_dir, name))
            for name in sorted(existing):
                if name not in target_files:
                    problems.append("unexpected file %s/%s" % (case_dir, name))
            for name, link_target in sorted(expected_links.items()):
                if name not in existing_links:
                    problems.append("missing symlink %s/%s" % (case_dir, name))
                elif existing_links[name] != link_target:
                    problems.append("symlink mismatch %s/%s" % (case_dir, name))
            for name in sorted(existing_links):
                if name not in expected_links:
                    problems.append("unexpected symlink %s/%s" % (case_dir, name))
            continue
        if case_dir.exists():
            for path in sorted(case_dir.rglob("*"), reverse=True):
                if path.is_file() or path.is_symlink():
                    path.unlink()
                elif path.is_dir():
                    path.rmdir()
        case_dir.mkdir(parents=True, exist_ok=True)
        for name, data in target_files.items():
            destination = case_dir / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
        for name, link_target in sorted(expected_links.items()):
            destination = case_dir / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.symlink_to(link_target)
    return problems



# ---------------------------------------------------------------------------
# Frozen regression set (`vectors/README.md`, gate 7)
# ---------------------------------------------------------------------------

FREEZE_VERSION = "v1.0"

# S1-FIX1 T7: the revision-3 regeneration dropped these twelve representative
# cases although their conclusions were unchanged (the selection rule had picked
# lexicographically earlier cases instead). Candidate sets only grow until the
# formal freeze, so they are restored here and the freeze step keeps every case
# that is already in the candidate.
RESTORED_REPRESENTATIVES: tuple[str, ...] = (
    "container/record-digest-mismatch",
    "container/record-extra",
    "container/record-missing",
    "erasure/reason-invalid",
    "grant/revocation-unlisted-human",
    "integrity-levels/l2-content-type-wrong",
    "integrity-levels/l2-ts-file-digest",
    "key-lifecycle/keyset-root-not-invalidated",
    "key-lifecycle/public-key-invalid",
    "key-lifecycle/retired-boundary-equal",
    "ref/bad-hint-scheme",
    "sig/invalid-value",
)


def _all_case_expected() -> list[dict[str, Any]]:
    """Every generated case under vectors/<category>/<case-id>/ (frozen excluded)."""
    rows: list[dict[str, Any]] = []
    for expected_path in sorted(VECTORS_DIR.glob("*/*/expected.json")):
        if "frozen" in expected_path.parts:
            continue
        expected = wcj.parse_strict(expected_path.read_bytes())
        rows.append(
            {
                "id": expected["id"],
                "category": expected["category"],
                "case_dir": expected_path.parent,
                "expected": expected,
            }
        )
    return rows


def select_frozen_cases(rows: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """All positive cases plus one deterministic negative per error code family."""
    selected: dict[str, dict[str, Any]] = {}
    for row in rows:
        if row["expected"]["verdict"] in ("valid", "erased"):
            selected[row["id"]] = row
    by_code: dict[str, dict[str, Any]] = {}
    for row in rows:
        for code in row["expected"].get("errors", []):
            by_code.setdefault(code, row)
    for code in sorted(by_code):
        selected.setdefault(by_code[code]["id"], by_code[code])
    return [selected[case_id] for case_id in sorted(selected)]


def freeze_cases(
    *,
    source_commit: str,
    freeze_date: str,
    delta_markdown: str | None = None,
    preserve_existing: bool = False,
    selection_rule: str | None = None,
) -> int:
    """Copy the representative set verbatim into vectors/frozen/<version>/.

    ``delta_markdown`` is an optional reviewed "what changed in this
    regeneration" section appended to ``FROZEN.md`` before the checksums are
    computed (S17 requires every changed case to be listed with its old and new
    conclusion and the ruling it belongs to). The delta text is review
    documentation for one regeneration and is not committed separately, so a
    later ``--freeze`` run must supply the text for that regeneration itself.

    ``preserve_existing`` applies the "the candidate set only grows" policy: the
    cases already present in the destination are kept (copied from the current
    main corpus) and the ``RESTORED_REPRESENTATIVES`` are added on top, instead
    of recomputing the selection rule over the whole corpus. ``selection_rule``
    overrides the selection-rule sentence written into ``FROZEN.md``.
    """
    destination = VECTORS_DIR / "frozen" / FREEZE_VERSION
    # V1/F (decision 2026-12-06 #1 ④): a formally frozen set never changes. The
    # guard comes before any read or copy: --preserve-existing re-copies the
    # existing cases from the main corpus, which would rewrite frozen cases.
    frozen_doc = destination / "FROZEN.md"
    if frozen_doc.is_file() and "Status: FROZEN" in frozen_doc.read_text(encoding="utf-8"):
        raise SystemExit(
            "vectors/frozen/%s is formally frozen (FROZEN.md); --freeze never "
            "writes into a frozen set" % FREEZE_VERSION
        )
    rows = _all_case_expected()
    if preserve_existing:
        existing_ids: set[str] = set()
        if destination.is_dir():
            for expected_path in destination.glob("*/*/expected.json"):
                existing_ids.add(wcj.parse_strict(expected_path.read_bytes())["id"])
        by_id = {row["id"]: row for row in rows}
        selected_ids = existing_ids | set(RESTORED_REPRESENTATIVES)
        missing = sorted(selected_ids - set(by_id))
        if missing:
            raise SystemExit(
                "preserved/restored frozen cases missing from the main corpus: %s"
                % ", ".join(missing)
            )
        selected = [by_id[case_id] for case_id in sorted(selected_ids)]
    else:
        selected = select_frozen_cases(rows)
    if destination.exists():
        for path in sorted(destination.rglob("*"), reverse=True):
            if path.is_file() or path.is_symlink():
                path.unlink()
            elif path.is_dir():
                path.rmdir()
    destination.mkdir(parents=True, exist_ok=True)

    category_counts: dict[str, int] = {}
    verdict_counts: dict[str, int] = {}
    for row in selected:
        case_dir: Path = row["case_dir"]
        target = destination / row["category"] / case_dir.name
        target.mkdir(parents=True, exist_ok=True)
        for source in case_dir.rglob("*"):
            if not source.is_file():
                continue
            relative = source.relative_to(case_dir)
            destination_file = target / relative
            destination_file.parent.mkdir(parents=True, exist_ok=True)
            destination_file.write_bytes(source.read_bytes())
        category_counts[row["category"]] = category_counts.get(row["category"], 0) + 1
        verdict = row["expected"]["verdict"]
        verdict_counts[verdict] = verdict_counts.get(verdict, 0) + 1

    # The two header lines below are text written into the frozen README, not this
    # file's own licence statement; the markers keep REUSE (5.x and 6.x) from
    # reading them as one.
    # REUSE-IgnoreStart
    lines = [
        "<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->",
        "<!-- SPDX-License-Identifier: Apache-2.0 -->",
        # REUSE-IgnoreEnd
        "",
        "# Candidate frozen conformance vectors, %s" % FREEZE_VERSION,
        "",
        "> **Status: CANDIDATE — not yet formally frozen.** The conclusions in this",
        "> directory are a candidate regression set. They become formally frozen",
        "> (and must never change afterwards, K3) only when the format version is",
        "> accepted by its acceptance round trips; FROZEN.md then declares",
        "> `Status: FROZEN` (as `vectors/frozen/v1.0/FROZEN.md` does) and the",
        "> generator no longer writes into the directory. Until then the set may be",
        "> regenerated by the vector generators, but changes must be reviewed like",
        "> any other vector change. A later implementation or profile change adds new",
        "> vectors; the candidate cases are copied verbatim from a gated state of the",
        "> repository and keep their expected verdicts, error codes, notices, digests",
        "> and container bytes.",
        "",
        "- Freeze date: %s" % freeze_date,
        "- Source repository state: commit `%s`" % source_commit,
        "- Generated by: `tools/gen_vectors_extra.py --freeze` (only the copy step;",
        "  the cases themselves were generated by the independent generators).",
        "- Selection rule: "
        + (
            selection_rule
            or "**every positive case** (`valid`/`erased`) plus, for each error "
            "code that appears in any case, the lexicographically first case that "
            "expects it. This keeps at least one negative per registered error "
            "code while remaining deterministic."
        ),
        "",
        "- Case count: %d" % len(selected),
        "",
        "| Category | Cases |",
        "|---|---:|",
    ]
    for category in sorted(category_counts):
        lines.append("| `%s` | %d |" % (category, category_counts[category]))
    lines.extend(
        [
            "| **total** | **%d** |" % len(selected),
            "",
            "Verdicts: "
            + ", ".join(
                "`%s` %d" % (verdict, verdict_counts[verdict])
                for verdict in sorted(verdict_counts)
            )
            + ".",
            "",
            "Run the candidate regression set with:",
            "",
            "```bash",
            "hyphaweave-verify vectors vectors/frozen/%s" % FREEZE_VERSION,
            "```",
            "",
            "`SHA256SUMS` lists the SHA-256 of every file in this directory (except",
            "itself); `--check`-style verification of the inputs against it proves the",
            "frozen bytes were not edited.",
            "",
        ]
    )
    lines.extend(
        [
            "",
            "Formal-freeze condition: the acceptance round trips of the format version",
            "must have passed; only then may this candidate be declared frozen and its",
            "conclusions become permanently stable.",
            "",
        ]
    )
    if delta_markdown:
        lines.append(delta_markdown.rstrip("\n"))
        lines.append("")
    (destination / "FROZEN.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (destination / "FROZEN_CASE_COUNT").write_text(
        "%d\n" % len(selected), encoding="utf-8"
    )

    digest_lines = []
    for path in sorted(destination.rglob("*")):
        if not path.is_file() or path.name == "SHA256SUMS":
            continue
        digest_lines.append(
            "%s  %s" % (hashlib.sha256(path.read_bytes()).hexdigest(), path.relative_to(destination).as_posix())
        )
    (destination / "SHA256SUMS").write_text("\n".join(digest_lines) + "\n", encoding="utf-8")
    try:
        destination_label = destination.resolve().relative_to(REPO_ROOT)
    except ValueError:  # pragma: no cover - sandbox/QA override path
        destination_label = destination
    print(
        "wrote %d frozen case(s) under %s (%d categories)"
        % (len(selected), destination_label, len(category_counts))
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="compare regenerated output with the files on disk (exit 1 on drift)",
    )
    parser.add_argument(
        "--only",
        metavar="CATEGORY",
        help="regenerate one category only (erasure|grant|key-lifecycle|container|"
        "integrity-levels)",
    )
    parser.add_argument(
        "--freeze",
        action="store_true",
        help="copy the representative case set into vectors/frozen/FREEZE_VERSION as a "
        "candidate (gate 7); refused when that set is formally frozen",
    )
    parser.add_argument(
        "--frozen-source-commit",
        metavar="SHA",
        help="source repository commit recorded in FROZEN.md (required with --freeze)",
    )
    parser.add_argument(
        "--freeze-date",
        metavar="YYYY-MM-DD",
        help="freeze date recorded in FROZEN.md (default: today, UTC)",
    )
    parser.add_argument(
        "--frozen-delta",
        metavar="PATH",
        help="reviewed delta section appended to FROZEN.md (S17 regeneration "
        "documentation; read before the checksums are computed)",
    )
    parser.add_argument(
        "--preserve-existing",
        action="store_true",
        help="keep every case already in the candidate set and add the "
        "RESTORED_REPRESENTATIVES on top (candidate set only grows)",
    )
    parser.add_argument(
        "--selection-rule",
        metavar="TEXT",
        help="override the selection-rule sentence written into FROZEN.md",
    )
    arguments = parser.parse_args(argv)
    if arguments.freeze:
        if not arguments.frozen_source_commit:
            print("--freeze requires --frozen-source-commit SHA", file=sys.stderr)
            return 2
        import datetime

        freeze_date = arguments.freeze_date or datetime.datetime.now(
            datetime.timezone.utc
        ).strftime("%Y-%m-%d")
        delta_markdown = None
        if arguments.frozen_delta:
            delta_markdown = Path(arguments.frozen_delta).read_text(encoding="utf-8")
        return freeze_cases(
            source_commit=arguments.frozen_source_commit,
            freeze_date=freeze_date,
            delta_markdown=delta_markdown,
            preserve_existing=arguments.preserve_existing,
            selection_rule=arguments.selection_rule,
        )
    problems = write_all(check=arguments.check, only=arguments.only)
    if "hyphaweave_verify" in sys.modules:
        raise SystemExit("vector generator imported the reference verifier")
    if problems:
        for problem in problems:
            print("FAIL: %s" % problem, file=sys.stderr)
        return 1
    count = len([case for case in CASES if arguments.only in (None, case.category)])
    if arguments.check:
        print("ok: %d extra vector case(s) match the generator" % count)
    else:
        print("wrote %d extra vector case(s) under vectors/" % count)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
