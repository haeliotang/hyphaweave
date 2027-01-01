# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""One RFC 3161 receipt: steps T1-T9 of §9.4.

The strict DER judgement, the location of the signer certificate and the
certificate checks are those of version 1 (v1 §12.2), called unchanged. The
fields that the other steps need are read by position from the bytes that T1
has already walked against the module definitions.
"""

from __future__ import annotations

import datetime
import hashlib
from dataclasses import dataclass

from .. import der_schema, timestamps
from ..errors import WeaveError
from . import suites
from .codes import V2Error
from .encoding import civil_ms

_NULL = b"\x05\x00"
_ID_CONTENT_TYPE = der_schema.oid_content("1.2.840.113549.1.9.3")
_ID_MESSAGE_DIGEST = der_schema.oid_content("1.2.840.113549.1.9.4")
_ID_SIGNING_CERTIFICATE_V2 = der_schema.oid_content("1.2.840.113549.1.9.16.2.47")
_ID_TST_INFO = der_schema.oid_content("1.2.840.113549.1.9.16.1.4")

_HASHES = {der_schema.oid_content(oid): name for oid, name in suites.HASH_OIDS.items()}
_CURVES = {der_schema.oid_content(oid): name for oid, name in suites.CURVES.items()}
_RSA_KEY = der_schema.oid_content(suites.RSA_KEY)
_EC_KEY = der_schema.oid_content(suites.EC_KEY)
_MLDSA65 = der_schema.oid_content(suites.MLDSA65_KEY)
_SLH_DSA = der_schema.oid_content(suites.SLH_DSA_KEY)
_SIGNATURE_OIDS = {
    der_schema.oid_content(oid): oid for _digest, oid, _key in suites._TSA_ROWS
}


@dataclass(frozen=True)
class Receipt:
    """The facts of a receipt that passed T1-T9."""

    algorithm: str
    #: ``genTime`` truncated to milliseconds, on the scale of :func:`civil_ms`.
    gen_ms: int
    accuracy_us: int
    #: Plain SHA-384 of the signer certificate, as in the policy.
    fingerprint: str

    @property
    def upper_ms(self) -> int:
        """``U`` of §9.5, an exclusive upper bound."""
        return self.gen_ms + 1 + (self.accuracy_us + 999) // 1000


class _Node:
    """A TLV of an already walked DER value."""

    __slots__ = ("data", "tag", "start", "body", "end")

    def __init__(self, data: bytes, child: tuple[int, int, int, int, int]) -> None:
        tag_class, number, self.start, self.body, self.end = child
        self.data = data
        self.tag = (tag_class, number)

    @classmethod
    def parse(cls, data: bytes) -> "_Node":
        nodes = der_schema._children(data, 0, len(data))
        if len(nodes) != 1:
            raise V2Error("E_TS_SCHEMA", "not one value")
        return cls(data, nodes[0])

    @property
    def content(self) -> bytes:
        return self.data[self.body : self.end]

    @property
    def encoded(self) -> bytes:
        return self.data[self.start : self.end]

    def children(self) -> list["_Node"]:
        return [_Node(self.data, c) for c in der_schema._children(self.data, self.body, self.end)]


_UNIVERSAL_INTEGER, _UNIVERSAL_OCTETS = (0, 2), (0, 4)
_UNIVERSAL_SEQUENCE = (0, 16)
_CONTEXT_0 = (2, 0)
_DIRECTORY_NAME = (2, 4)


def _algorithm(node: _Node) -> tuple[bytes, bytes]:
    """``(algorithm OID content, parameters encoding or b"")``."""
    parts = node.children()
    return parts[0].content, parts[1].encoded if len(parts) > 1 else b""


def _hash_name(node: _Node) -> str | None:
    """The SHA-2 hash that an AlgorithmIdentifier names, parameters absent or NULL."""
    oid, parameters = _algorithm(node)
    return _HASHES.get(oid) if parameters in (b"", _NULL) else None


def _signer_key(spki: bytes) -> tuple[str, object]:
    """The key of the signer certificate as a row type of §9.4, else ``E_TS_ALGORITHM``."""
    algorithm_node, key_node = _Node.parse(spki).children()
    oid, parameters = _algorithm(algorithm_node)
    if key_node.content[:1] != b"\x00":
        raise V2Error("E_TS_ALGORITHM", "the public key has unused bits")
    key = key_node.content[1:]
    if oid == _RSA_KEY and parameters == _NULL:
        try:
            timestamps._validate_strict_der(key)
            outer = _Node.parse(key)
            numbers = outer.children()
        except (WeaveError, V2Error, der_schema.DerViolation, IndexError) as error:
            raise V2Error("E_TS_ALGORITHM", "malformed RSA key") from error
        if outer.tag == _UNIVERSAL_SEQUENCE and [n.tag for n in numbers] == [_UNIVERSAL_INTEGER] * 2:
            modulus, exponent = (int.from_bytes(n.content, "big", signed=True) for n in numbers)
            if (
                modulus > 0
                and 2048 <= modulus.bit_length() <= 8192
                and exponent % 2 == 1
                and 65537 <= exponent < 2**32
            ):
                return "rsa", (modulus, exponent)
    elif oid == _EC_KEY and parameters:
        named = _Node.parse(parameters)
        curve = _CURVES.get(named.content) if named.tag == (0, 6) else None
        if curve is not None and suites.is_curve_point(curve, key):
            return curve, key
    elif oid == _MLDSA65 and not parameters and len(key) == suites.MLDSA65_PUBLIC_KEY:
        return "mldsa65", key
    elif oid == _SLH_DSA and not parameters and len(key) == suites.SLH_DSA_PUBLIC_KEY:
        return "slhdsa", key
    raise V2Error("E_TS_ALGORITHM", "the signer key is not of a permitted type")


@dataclass(frozen=True)
class _SignerInfo:
    digest_oid: bytes
    digest_parameters: bytes
    digest: str | None
    signature_oid: bytes
    signature_parameters: bytes
    signed_attributes: "_Node | None"
    signature: bytes


def _signer_info(receipt: bytes) -> _SignerInfo:
    token = _Node.parse(receipt).children()[1]
    signed_data = token.children()[1].children()[0]
    parts = signed_data.children()[-1].children()[0].children()
    digest_oid, digest_parameters = _algorithm(parts[2])
    attributes = parts[3] if parts[3].tag == _CONTEXT_0 else None
    rest = parts[4:] if attributes is not None else parts[3:]
    signature_oid, signature_parameters = _algorithm(rest[0])
    return _SignerInfo(
        digest_oid,
        digest_parameters,
        _HASHES.get(digest_oid),
        signature_oid,
        signature_parameters,
        attributes,
        rest[1].content,
    )


def _issuer_and_serial(component: bytes) -> tuple[bytes, bytes] | None:
    """``(serialNumber octets, issuer encoding)`` by framing, or ``None``.

    Only the parts up to the issuer are looked at, so that a malformed rest does not
    hide the component that ``sid`` names (§9.4).
    """
    try:
        outer = _Node.parse(component)
        fields = outer.children()[0]
        if outer.tag != _UNIVERSAL_SEQUENCE or fields.tag != _UNIVERSAL_SEQUENCE:
            return None
        parts = fields.children()
        if parts[0].tag == _CONTEXT_0:  # version
            parts = parts[1:]
        if parts[0].tag != _UNIVERSAL_INTEGER:
            return None
        return parts[0].content, parts[2].encoded
    except (V2Error, der_schema.DerViolation, IndexError):
        return None


def _has_key_identifier(component: bytes, wanted: bytes) -> bool:
    """Whether a component passes v1 1e and carries this subjectKeyIdentifier."""
    try:
        facts = timestamps.check_certificate_1e(component, "certificate")
        for kind, _critical, value in facts.extensions:
            if kind == der_schema._ID_SUBJECT_KEY_IDENTIFIER:
                inner = _Node.parse(value)
                if inner.tag == _UNIVERSAL_OCTETS and inner.content == wanted:
                    return True
    except (WeaveError, V2Error, der_schema.DerViolation, IndexError):
        pass
    return False


def _signer_certificate(walk: der_schema.WalkContext) -> bytes | None:
    """The component of ``certificates`` that ``sid`` names (§9.4)."""
    sid = _Node.parse(walk.signer_identifiers[0])
    if sid.tag == _CONTEXT_0:
        return next((c for c in walk.certificates if _has_key_identifier(c, sid.content)), None)
    issuer, serial = sid.children()
    wanted = (serial.content, issuer.encoded)
    return next((c for c in walk.certificates if _issuer_and_serial(c) == wanted), None)


def _check_ess(value: _Node, certificate: bytes) -> bool:
    """T6: the first ESSCertIDv2 names the signer certificate."""
    certificates = value.children()[0].children()
    if not certificates:
        return False
    parts = certificates[0].children()
    serial, issuer = _issuer_and_serial(certificate)
    name: str | None = "sha256"  # the DEFAULT of ESSCertIDv2.hashAlgorithm
    if parts[0].tag == _UNIVERSAL_SEQUENCE:
        name = _hash_name(parts[0])
        parts = parts[1:]
    if name is None or hashlib.new(name, certificate).digest() != parts[0].content:
        return False
    if len(parts) == 1:
        return True
    # issuerSerial: SEQUENCE { issuer GeneralNames, serialNumber INTEGER }.
    names, number = parts[1].children()
    return number.content == serial and any(
        general.tag == _DIRECTORY_NAME and general.content == issuer
        for general in names.children()
    )


def _check_attributes(signer: _SignerInfo, content: bytes, certificate: bytes) -> bytes:
    """T6 and v1 check 9; returns the DER ``SET OF`` signed attributes."""
    if signer.signed_attributes is None:
        raise V2Error("E_TS_CMS", "no signed attributes")
    message_digest = hashlib.new(signer.digest, content).digest()
    checks = {
        _ID_SIGNING_CERTIFICATE_V2: lambda value: _check_ess(value, certificate),
        _ID_CONTENT_TYPE: lambda value: value.content == _ID_TST_INFO,
        _ID_MESSAGE_DIGEST: lambda value: value.content == message_digest,
    }
    found: set[bytes] = set()
    for attribute in signer.signed_attributes.children():
        kind, values = attribute.children()
        check = checks.get(kind.content)
        if check is None:
            continue
        if kind.content in found:
            raise V2Error("E_TS_CMS", "a signed attribute occurs twice")
        found.add(kind.content)
        entries = values.children()
        if len(entries) != 1 or not check(entries[0]):
            raise V2Error("E_TS_CMS", "a signed attribute is wrong")
    if found != set(checks):
        raise V2Error("E_TS_CMS", "a signed attribute is missing")
    # RFC 5652 §5.4: signed under the universal SET tag instead of [0].
    return b"\x31" + signer.signed_attributes.encoded[1:]


def _generalized_time(content: bytes) -> tuple[int, datetime.datetime | None]:
    """``(milliseconds, datetime for the v1 validity check)``."""
    text = content.decode("ascii")
    fraction = text[15:-1] if "." in text else ""
    fields = [int(text[0:4])] + [int(text[i : i + 2]) for i in range(4, 14, 2)]
    try:
        value = civil_ms(*fields, int((fraction + "000")[:3]))
    except ValueError as error:
        raise V2Error("E_TS_SCHEMA", "genTime is not a valid time") from error
    if fields[0] == 0:
        return value, None
    micros = int((fraction + "000000")[:6])
    return value, datetime.datetime(*fields, micros, tzinfo=datetime.timezone.utc)


def _exact_time(tag: int, content: bytes) -> tuple[str, str]:
    """A DER time as ``(YYYYMMDDHHMMSS, fraction digits)``, which compare exactly.

    DER has no trailing zero in a fraction, so the order of the digit strings is the
    order of the values.
    """
    text = content.decode("ascii").removesuffix("Z")
    if tag == 23:  # UTCTime, RFC 5280 §4.1.2.5.1
        text = ("19" if text[:2] >= "50" else "20") + text
    whole, _point, fraction = text.partition(".")
    return whole, fraction


def _accuracy_us(node: _Node | None) -> int:
    """T9: the format part of v1 check 13."""
    total = 0
    for part in node.children() if node is not None else []:
        value = int.from_bytes(part.content, "big", signed=True)
        if part.tag == _UNIVERSAL_INTEGER:
            if value < 0:
                raise V2Error("E_TS_SCHEMA", "accuracy seconds are negative")
            total += value * 1_000_000
        else:
            if not 1 <= value <= 999:
                raise V2Error("E_TS_SCHEMA", "an accuracy component is outside 1-999")
            total += value * (1000 if part.tag == _CONTEXT_0 else 1)
    return total


def _check(data: bytes, hash_name: str, imprint: bytes | None) -> Receipt:
    # T1: v1 checks 1 and 2.
    try:
        _signed, _info, content, certificate = timestamps._parse_tst_info(
            data, locate=_signer_certificate
        )
    except WeaveError as error:
        raise V2Error("E_TS_SCHEMA") from error
    signer = _signer_info(data)
    if signer.signature_oid in (_MLDSA65, _SLH_DSA) and (
        signer.signature_parameters or signer.digest_parameters
    ):
        raise V2Error("E_TS_SCHEMA", "id-ml-dsa-65 or id-slh-dsa-sha2-192s with parameters")
    tst = _Node.parse(content).children()
    # T2, T3.
    imprint_algorithm, imprint_value = tst[2].children()
    if _hash_name(imprint_algorithm) != hash_name:
        raise V2Error("E_TS_IMPRINT", "wrong imprint algorithm")
    if imprint_value.content != imprint:
        raise V2Error("E_TS_IMPRINT", "wrong imprint")
    # T4.
    if certificate is None:
        raise V2Error("E_TS_CMS", "no signer certificate")
    # T5.
    facts = der_schema.certificate_facts(certificate)
    key_type, key = _signer_key(facts.subject_public_key_info)
    signature_oid = _SIGNATURE_OIDS.get(signer.signature_oid, "")
    algorithm = suites.tsa_algorithm(signer.digest, signature_oid, key_type)
    if algorithm is None:
        raise V2Error("E_TS_ALGORITHM", "not a row of the table")
    # T6, T7.
    message = _check_attributes(signer, content, certificate)
    if not suites.verify_tsa(algorithm, signer.digest, key, message, signer.signature):
        raise V2Error("E_TS_CMS", "the CMS signature does not verify")
    # T8: genTime itself, then v1 checks 11 and 12.
    gen_ms, moment = _generalized_time(tst[4].content)
    if moment is None:
        raise V2Error("E_TS_CERT", "genTime is before every certificate")
    try:
        timestamps._check_signer_certificate(certificate, moment)
    except WeaveError as error:
        raise V2Error("E_TS_CERT") from error
    # The v1 check compares microseconds; a later digit counts as well.
    exact = _exact_time(24, tst[4].content)
    if not _exact_time(*facts.not_before) <= exact <= _exact_time(*facts.not_after):
        raise V2Error("E_TS_CERT", "genTime is outside the validity period")
    # T9.
    accuracy = tst[5] if len(tst) > 5 and tst[5].tag == _UNIVERSAL_SEQUENCE else None
    return Receipt(
        algorithm=algorithm,
        gen_ms=gen_ms,
        accuracy_us=_accuracy_us(accuracy),
        fingerprint="sha384:" + hashlib.sha384(certificate).hexdigest(),
    )


def check_receipt(data: bytes, hash_name: str, imprint: bytes | None) -> Receipt | V2Error:
    """T1-T9; a failure is returned, not raised."""
    try:
        return _check(data, hash_name, imprint)
    except V2Error as error:
        return error
    except Exception as error:  # noqa: BLE001 - untrusted DER must never escape
        # v1 §12.2: a decoding or structure failure is E_TS_SCHEMA wherever it is found.
        return V2Error("E_TS_SCHEMA", type(error).__name__)
