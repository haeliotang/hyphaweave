# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""RFC 3161 receipts: the parsing and certificate checks of version 1 §12.2.

weave-record-2 §1.3 incorporates checks 1, 2, 11 and 12 of that section; §9.4 adapts
them. The other checks (imprint, algorithms, CMS signature, trust) are in
:mod:`.v2.receipts`. Every failure here is ``E_TS_SCHEMA`` or ``E_TS_CERT``. No network
access, no wall clock, no trust store.
"""

from __future__ import annotations

import datetime as _datetime
import re

from asn1crypto import tsp

from . import der_schema
from .errors import WeaveError


#: Internal strict-DER violation marker (check 1a scan and the 1b/1c walk).
_DerViolation = der_schema.DerViolation

#: U1 exception audit: asn1crypto DER parsing/access on untrusted bytes raises
#: these built-in exception types only (no bare ``Exception`` catch remains).
_DER_ACCESS_ERRORS = (
    ValueError,
    TypeError,
    KeyError,
    IndexError,
    OverflowError,
    UnicodeError,
)


# ---------------------------------------------------------------------------
# Decoding (checks 1 and 2)
# ---------------------------------------------------------------------------


def _parse_tst_info(tsr_bytes: bytes, *, locate=der_schema.signer_certificate):
    """Checks 1-2 of §12.2, in the fixed W6 order.

    Check 1 (``E_TS_SCHEMA``) decodes **everything** before any later check
    runs, so a DER/structure failure anywhere in the receipt is never reported
    as a later check's code (W6, recheck3 M2):

    1a. the linear strict-DER scan of the whole file (exactly one TLV, no
        trailing data, definite minimal lengths, minimal high tag numbers,
        canonical universal primitives, sorted universal SET OF);
    1b/1c. the walk of :mod:`.der_schema`: the whole file decodes against the
        hand-written RFC 3161 / 5652 / 5280 / 5035 module definitions, and its
        DER re-encoding (SET OF sorted, no DEFAULT encoded, typed primitives
        rebuilt by X.690, open types re-emitted as decoded) equals the input;
        no parsing library takes part in this judgement (S1-FIX5 X1);
    1d. ``PKIStatusInfo.status`` is granted; the token is CMS ``SignedData``;
        ``SignedData.version`` is 3; every ``SignerInfo.version`` is 1 or 3;
    1e. every certificate carried in ``SignedData.certificates`` decodes as an
        X.509 certificate, and every extension value in it is one TLV obeying the
        universal DER rules of 1a.

    Check 2: the encapsulated content type is ``id-ct-TSTInfo`` and the
    TSTInfo bytes pass 1a-1c on their own with ``version == 1``.

    ``locate`` finds the signer certificate in the walk; version 2 has its own rule
    for malformed components (weave-record-2 §9.4).
    """
    # Check 1a.
    _validate_strict_der(tsr_bytes)
    # Checks 1b and 1c: schema decode and DER re-encoding (X1).
    walk = _require_der_reencoding(der_schema.TIME_STAMP_RESP, tsr_bytes, "TimeStampResp")
    # The values read by the later checks come from asn1crypto; it is only a
    # reader here (the DER judgement above did not consult it).
    try:
        response = tsp.TimeStampResp.load(tsr_bytes, strict=True)
    except _DER_ACCESS_ERRORS as error:
        raise WeaveError("E_TS_SCHEMA", "not a DER TimeStampResp") from error
    # Check 1d.
    try:
        status = response["status"]["status"].native
    except _DER_ACCESS_ERRORS as error:
        raise WeaveError("E_TS_SCHEMA", "TimeStampResp has no readable status") from error
    if status != "granted":
        raise WeaveError("E_TS_SCHEMA", "TimeStampResp status is not granted")
    token = response["time_stamp_token"]
    if token["content_type"].native != "signed_data":
        raise WeaveError("E_TS_SCHEMA", "timestamp token is not CMS signed data")
    signed_data = token["content"]
    try:
        signed_data_version = signed_data["version"].native
    except _DER_ACCESS_ERRORS as error:
        raise WeaveError("E_TS_SCHEMA", "SignedData has no readable version") from error
    if signed_data_version != "v3":
        raise WeaveError("E_TS_SCHEMA", "SignedData version is not 3")
    # X7/M2 (RFC 3161 §2.4.2: no signature other than the TSA's): exactly one
    # SignerInfo. Counted on the 1b/1c walk, not by a parsing library.
    if len(walk.signer_identifiers) != 1:
        raise WeaveError("E_TS_SCHEMA", "SignedData does not carry exactly one signerInfo")
    for signer_info in signed_data["signer_infos"]:
        try:
            signer_info_version = signer_info["version"].native
        except _DER_ACCESS_ERRORS as error:
            raise WeaveError("E_TS_SCHEMA", "signerInfo has no readable version") from error
        if signer_info_version not in ("v1", "v3"):
            raise WeaveError("E_TS_SCHEMA", "signerInfo version is not 1 or 3")
        # RFC 5652 §5.3: version 1 with issuerAndSerialNumber, 3 with
        # subjectKeyIdentifier (the sid's first identifier octet decides).
        expected_version = "v1" if walk.signer_identifiers[0][0] == 0x30 else "v3"
        if signer_info_version != expected_version:
            raise WeaveError("E_TS_SCHEMA", "signerInfo version does not match its sid")
    # Check 1e (X7/M3): only the signer certificate is decoded. The other
    # components of SignedData.certificates are open types (framing only, 1a).
    # The signer certificate is located by its sid on the raw TLVs, walked with
    # the RFC 5280 module definition (1b/1c rules), decoded as an X.509
    # certificate, and its extension values obey the universal rules of 1a.
    signer_certificate_der = locate(walk)
    if signer_certificate_der is not None:
        check_certificate_1e(signer_certificate_der, "signer certificate")
    # Check 2.
    encap = signed_data["encap_content_info"]
    if encap["content_type"].native != "tst_info":
        raise WeaveError("E_TS_SCHEMA", "timestamp token does not encapsulate TSTInfo")
    content = encap["content"]
    try:
        raw_content = content.contents
        _validate_strict_der(raw_content)
    except WeaveError:
        raise
    except _DER_ACCESS_ERRORS as error:
        raise WeaveError("E_TS_SCHEMA", "malformed TSTInfo") from error
    _require_der_reencoding(der_schema.TST_INFO, raw_content, "TSTInfo")
    try:
        tst_info = tsp.TSTInfo.load(raw_content, strict=True)
    except _DER_ACCESS_ERRORS as error:
        raise WeaveError("E_TS_SCHEMA", "malformed TSTInfo") from error
    try:
        version = tst_info["version"].native
    except _DER_ACCESS_ERRORS as error:
        raise WeaveError("E_TS_SCHEMA", "TSTInfo has no readable version") from error
    if version != "v1":
        raise WeaveError("E_TS_SCHEMA", "unsupported TSTInfo version")
    return signed_data, tst_info, raw_content, signer_certificate_der


def check_certificate_1e(certificate_der: bytes, label: str) -> der_schema.CertificateFacts:
    """§12.2 1e for one certificate: walk, re-encode, version rules, extension values.

    S2/F62/F63: the certificate is judged by the RFC 5280 module definition and
    X.690 only (1b/1c rules, the version constraints of the module, every
    ``extnValue`` one TLV under 1a); no parsing library decides whether it
    "decodes as an X.509 certificate". ``--tsa-trust`` anchors are judged by
    the same function (§14.1).
    """
    certificate_walk = _require_der_reencoding(der_schema.CERTIFICATE, certificate_der, label)
    try:
        facts = der_schema.certificate_facts(certificate_der)
        der_schema.check_certificate_version(facts)
    except (der_schema.DerViolation, IndexError) as error:
        raise WeaveError("E_TS_SCHEMA", "%s: %s" % (label, error)) from error
    for extension_value in certificate_walk.certificate_extension_values:
        _validate_strict_der(extension_value)
    return facts


def _require_der_reencoding(schema, data: bytes, label: str) -> der_schema.WalkContext:
    """§12.2 checks 1b/1c: decode against the module definitions, re-encode, compare.

    The walk (:mod:`.der_schema`) uses only X.690 and the RFC 3161 / 5652 / 5280
    / 5035 module definitions -- no parsing library: SET OF components are
    re-emitted in DER order, a component equal to its DEFAULT (the encodings in
    ``der_schema.DEFAULTS``) is a violation, typed primitives are rebuilt from
    their content octets by the X.690 rules for their type, time values are
    compared as their raw DER form, and open-type values are re-emitted as
    decoded. Any difference from the input is check 1's ``E_TS_SCHEMA``.
    """
    try:
        encoded, context = der_schema.reencode(schema, data)
    except der_schema.DerViolation as error:
        raise WeaveError(
            "E_TS_SCHEMA", "%s is not DER: %s" % (label, error)
        ) from error
    if encoded != data:
        raise WeaveError(
            "E_TS_SCHEMA", "%s is not in DER canonical form (re-encoding differs)" % label
        )
    return context


# ---------------------------------------------------------------------------
# Strict DER enforcement (V2/M3, §12.2 check 1)
# ---------------------------------------------------------------------------

#: Universal tag numbers whose DER encoding is always primitive (S2-FIX1 T3, the
#: §12.2 1a table): BOOLEAN, INTEGER, BIT STRING, OCTET STRING, NULL, OBJECT
#: IDENTIFIER, ObjectDescriptor (a GraphicString, X.690 §10.2), REAL (§8.5.1),
#: ENUMERATED (§8.4), UTF8String, RELATIVE-OID (§8.20.1), TIME (§8.26.1.1), the
#: restricted character string types (§10.2), UTCTime, GeneralizedTime, and DATE,
#: TIME-OF-DAY, DATE-TIME, DURATION (§8.26), OID-IRI and RELATIVE-OID-IRI (§8.21,
#: §8.22). SEQUENCE/SET and EXTERNAL/EMBEDDED PDV/CHARACTER STRING are constructed.
_DER_PRIMITIVE_UNIVERSAL = frozenset(
    {1, 2, 3, 4, 5, 6, 7, 9, 10, 12, 13, 14, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28,
     30, 31, 32, 33, 34, 35, 36}
)
#: S2-FIX1 T3: contents defined as UTF-8 by X.690 (UTF8String §8.23.10). DATE,
#: TIME-OF-DAY, DATE-TIME, OID-IRI and RELATIVE-OID-IRI are rejected instead
#: (S2-FIX2 U4).
_DER_UTF8_UNIVERSAL = frozenset({12})
#: S2-FIX2 U4: the types that carry no explicit escape sequence: NumericString,
#: PrintableString, IA5String, VisibleString (X.690 §8.23.5.3, Table 3 "No") and
#: UTF8String (§8.23.10). Their content contains no ESC (0x1B) octet.
_DER_NO_ESCAPE_UNIVERSAL = frozenset({12, 18, 19, 22, 26})
#: S2-FIX1 T3: the ISO 2022 register types under X.690 §11.4 (ObjectDescriptor,
#: TeletexString, VideotexString, GraphicString, GeneralString). S2-FIX2 U4: their
#: escape sequences are judged by §11.4 and §8.23.5.4 as far as the octets fix
#: them (:func:`_check_der_iso2022`), no longer rejected as a whole.
_DER_ISO2022_UNIVERSAL = frozenset({7, 20, 21, 25, 27})
#: S2-FIX1 T3: TIME (14) and DURATION (34): the §11.9 canonical form needs an
#: ISO 8601 interval/duration parser this profile does not define; 1a rejects them
#: (conservative; no module of check 1 uses them). S2-FIX2 U4: DATE (31),
#: TIME-OF-DAY (32), DATE-TIME (33), OID-IRI (35) and RELATIVE-OID-IRI (36) are
#: rejected on the same footing (their value notations are not judged either).
_DER_REJECTED_UNIVERSAL = frozenset({14, 31, 32, 33, 34, 35, 36})
#: S2-FIX2 U4: the default designations of X.690 Table 3 (§8.23.5.2) per ISO 2022
#: register type, as (set class, final octets) of the G0, C0 and C1 sets.
_ISO2022_DEFAULTS: dict[int, dict[str, tuple[str, bytes]]] = {
    7: {"G0": ("94", b"B")},  # ObjectDescriptor is a GraphicString
    20: {"G0": ("94", b"u"), "C0": ("C0", b"E"), "C1": ("C1", b"H")},  # TeletexString
    21: {"G0": ("94", b"u"), "C0": ("C0", b"@"), "C1": ("C1", b"A")},  # VideotexString
    25: {"G0": ("94", b"B")},  # GraphicString
    27: {"G0": ("94", b"B"), "C0": ("C0", b"@")},  # GeneralString
}
#: ISO/IEC 2022 designation intermediates: the G set they designate into and the
#: class of the designated set (94 or 96 graphic characters).
_ISO2022_G_SINGLE = {0x28: ("G0", "94"), 0x29: ("G1", "94"), 0x2A: ("G2", "94"),
                     0x2B: ("G3", "94"), 0x2D: ("G1", "96"), 0x2E: ("G2", "96"),
                     0x2F: ("G3", "96")}
#: The smallest numbered G set for which a designating escape sequence exists, per
#: set class (§11.4: "into the smallest numbered G or C set"): a 94-character set
#: has a G0 sequence, a 96-character set none (its smallest is G1).
_ISO2022_SMALLEST_G = {"94": "G0", "96": "G1", "94n": "G0", "96n": "G1"}
_DER_REAL_NR3 = re.compile(rb"-?[1-9](?:[0-9]*[1-9])?\.E(?:\+0|-?[1-9][0-9]*)")
#: S2/F66: EXTERNAL (8, X.690 §8.18), EMBEDDED PDV (11, §8.19) and the
#: unrestricted CHARACTER STRING (29, §8.21) are SEQUENCE-based and always use
#: the constructed form; their primitive form is a 1a violation.
_DER_CONSTRUCTED_ONLY_UNIVERSAL = frozenset({8, 11, 29})
_DER_GENERALIZED_TIME = re.compile(r"^(?:[0-9]{14}|[0-9]{14}\.[0-9]*[1-9])Z$")
_DER_UTC_TIME = re.compile(r"^[0-9]{12}Z$")


def _validate_strict_der(data: bytes) -> None:
    """Check 1a: the schema-independent DER rules, as a linear scan (V2, W3).

    This is the *first* half of check 1 only: it rejects trailing data,
    indefinite and non-minimal lengths, non-minimal high tag numbers,
    constructed encodings of primitive universal types, non-canonical BOOLEAN /
    INTEGER / BIT STRING / NULL / OID / time encodings, and a universal SET
    whose components are not in ascending DER order (every universal SET in the
    TimeStampResp, CMS and X.509 schemas is a SET OF, X.690 §11.6). It is cheap,
    so most malformed receipts stop here. It is **not** a substitute for the
    re-encoding of check 1c (:func:`_require_der_reencoding`), which knows the
    schema (implicitly tagged SET OF such as ``certificates``/``signedAttrs``,
    DEFAULT values) and is always run afterwards.
    """
    try:
        _scan_der(data, 0, len(data))
    except _DerViolation as error:
        raise WeaveError("E_TS_SCHEMA", "receipt is not strict DER: %s" % error) from error
    if not data:
        raise WeaveError("E_TS_SCHEMA", "receipt is empty")
    first_end = _scan_tlv_end(data, 0, len(data))
    if first_end != len(data):
        raise WeaveError("E_TS_SCHEMA", "receipt carries data after its TimeStampResp")


def _scan_tlv_end(data: bytes, position: int, end: int) -> int:
    """End offset of the (already validated) TLV at ``position``."""
    try:
        return _scan_tlv(data, position, end)[1]
    except _DerViolation as error:  # pragma: no cover - validated just before
        raise WeaveError("E_TS_SCHEMA", "receipt is not strict DER: %s" % error) from error


_DER_PRIMITIVE = 0
_DER_CONSTRUCTED = 1
_DER_SET = 2


def _scan_der(data: bytes, start: int, end: int) -> None:
    """Every TLV in ``data[start:end]``, at every depth.

    The walk keeps its own stack, so the nesting depth of a receipt is bounded
    only by its size (§13 limits the size, no section limits the depth): a
    receipt nested deeper than the interpreter's call stack is judged like any
    other, the same way the Rust verifier judges it.
    """
    # One frame per open constructed value: [position, end, is a SET, previous component].
    stack: list[list[Any]] = [[start, end, False, None]]
    while stack:
        frame = stack[-1]
        position = frame[0]
        if position >= frame[1]:
            stack.pop()
            continue
        content_start, content_end, form = _scan_tlv(data, position, frame[1])
        if frame[2]:
            # A universal SET: components in ascending DER order (X.690 §11.6).
            component = data[position:content_end]
            if frame[3] is not None and component < frame[3]:
                raise _DerViolation("SET OF components are not in DER order")
            frame[3] = component
        frame[0] = content_end
        if form != _DER_PRIMITIVE:
            stack.append([content_start, content_end, form == _DER_SET, None])


def _scan_tlv(data: bytes, position: int, end: int) -> tuple[int, int, int]:
    """One TLV header and, for a primitive, its content: (content start, content end, form)."""
    first = data[position]
    position += 1
    tag_class = first >> 6
    constructed = bool(first & 0x20)
    tag_number = first & 0x1F
    if tag_number == 0x1F:
        # X.690 §8.1.2.4: base 128, bit 8 set on every subsequent octet but the
        # last, and bits 7-1 of the *first* subsequent octet not all zero. Only
        # the first subsequent octet can make the form non-minimal; a zero group
        # later on (5f 81 80 00 = 16384) is part of a minimal encoding.
        tag_number = 0
        count = 0
        while True:
            if position >= end:
                raise _DerViolation("truncated high-tag-number form")
            byte = data[position]
            position += 1
            count += 1
            if count == 1 and byte == 0x80:
                raise _DerViolation("non-minimal high-tag-number form")
            if count <= 5:
                # Bounded accumulation: only "below 31" and the universal type
                # numbers matter here, and two or more octets are always >= 128.
                tag_number = (tag_number << 7) | (byte & 0x7F)
            if not byte & 0x80:
                break
        if tag_number < 0x1F:
            # X.690 §8.1.2.2/8.1.2.4: tag numbers 0-30 use the single-octet form.
            raise _DerViolation("high-tag-number form for a low tag")
    if position >= end:
        raise _DerViolation("missing length")
    first_length = data[position]
    position += 1
    if first_length & 0x80:
        length_octets = first_length & 0x7F
        if length_octets == 0:
            raise _DerViolation("indefinite length is not DER")
        if length_octets > 4:
            raise _DerViolation("length uses too many octets")
        if position + length_octets > end:
            raise _DerViolation("truncated length")
        if data[position] == 0:
            raise _DerViolation("length has a leading zero")
        length = int.from_bytes(data[position : position + length_octets], "big")
        if length < 0x80:
            raise _DerViolation("non-minimal long-form length")
        position += length_octets
    else:
        length = first_length
    content_end = position + length
    if content_end > end:
        raise _DerViolation("content runs past its container")
    if tag_class == 0:
        if tag_number == 0:
            # S2/F57 (X.690 §8.1.5, §8.3): universal tag number 0 is reserved
            # for the end-of-contents octets of the indefinite form, which DER
            # forbids; it never occurs, whatever its length.
            raise _DerViolation("universal tag number 0")
        if tag_number in (16, 17) or tag_number in _DER_CONSTRUCTED_ONLY_UNIVERSAL:
            if not constructed:
                raise _DerViolation("constructed-only universal type is primitive")
        elif constructed and tag_number in _DER_PRIMITIVE_UNIVERSAL:
            raise _DerViolation("primitive universal type is constructed")
        if tag_number == 1:
            if length != 1 or data[position] not in (0x00, 0xFF):
                raise _DerViolation("BOOLEAN is not canonical DER")
        elif tag_number in (2, 10):
            # S2/F57: ENUMERATED is encoded as an INTEGER (X.690 §8.4).
            _check_der_integer(data, position, content_end)
        elif tag_number == 3:
            if length < 1:
                raise _DerViolation("BIT STRING has no unused-bits octet")
            unused = data[position]
            if unused > 7:
                raise _DerViolation("BIT STRING unused-bit count is invalid")
            if length == 1 and unused != 0:
                raise _DerViolation("empty BIT STRING has unused bits")
            if unused and (data[content_end - 1] & ((1 << unused) - 1)):
                raise _DerViolation("BIT STRING has non-zero unused bits")
        elif tag_number == 5 and length != 0:
            raise _DerViolation("NULL is not empty")
        elif tag_number == 6:
            _check_der_oid(data, position, content_end)
        elif tag_number in (23, 24):
            text = data[position:content_end].decode("ascii", "replace")
            pattern = _DER_UTC_TIME if tag_number == 23 else _DER_GENERALIZED_TIME
            if not pattern.fullmatch(text):
                raise _DerViolation("time value is not canonical DER")
        elif tag_number in _DER_UTF8_UNIVERSAL:
            try:
                data[position:content_end].decode("utf-8")
            except UnicodeDecodeError as error:
                raise _DerViolation("UTF-8 content is not valid UTF-8") from error
            if 0x1B in data[position:content_end]:
                raise _DerViolation("an escape sequence in a UTF8String (X.690 §8.23.10)")
        elif tag_number in _DER_NO_ESCAPE_UNIVERSAL and 0x1B in data[position:content_end]:
            raise _DerViolation("an escape sequence in a string type that allows none")
        elif tag_number == 9:
            _check_der_real(data, position, content_end)
        elif tag_number == 13:
            _check_der_oid(data, position, content_end, "RELATIVE-OID")
        elif tag_number in _DER_REJECTED_UNIVERSAL:
            raise _DerViolation(
                "TIME, DURATION, DATE, TIME-OF-DAY, DATE-TIME, OID-IRI and "
                "RELATIVE-OID-IRI values are not accepted (§12.2 1a)"
            )
        elif tag_number == 28 and length % 4:
            raise _DerViolation("UniversalString is not whole 4-octet units")
        elif tag_number == 30 and length % 2:
            raise _DerViolation("BMPString is not whole 2-octet units")
        elif tag_number in _DER_ISO2022_UNIVERSAL and 0x1B in data[position:content_end]:
            _check_der_iso2022(tag_number, data[position:content_end])
    if not constructed:
        return position, content_end, _DER_PRIMITIVE
    if tag_class == 0 and tag_number == 17:
        return position, content_end, _DER_SET
    return position, content_end, _DER_CONSTRUCTED


def _iso2022_designation(sequence: bytes) -> tuple[str, str, bytes] | None:
    """Return ``(set, class, entry)`` when *sequence* (``ESC I... F``) designates.

    ISO/IEC 2022 designations: ``ESC 2/8..2/11 [I] F`` (94-set into G0..G3),
    ``ESC 2/13..2/15 [I] F`` (96-set into G1..G3), ``ESC 2/4 F`` with F in
    4/0..4/2 (94^n-set into G0), ``ESC 2/4 2/8..2/11 [I] F`` and
    ``ESC 2/4 2/13..2/15 [I] F`` (94^n / 96^n), ``ESC 2/1 F`` (C0) and
    ``ESC 2/2 F`` (C1). ``entry`` identifies the register entry: the octets
    after the set-selecting intermediate, the final octet included.
    """
    intermediates = sequence[1:]
    first = intermediates[0]
    if first == 0x21:
        return "C0", "C0", intermediates[1:]
    if first == 0x22:
        return "C1", "C1", intermediates[1:]
    if first in _ISO2022_G_SINGLE:
        target, size = _ISO2022_G_SINGLE[first]
        return target, size, intermediates[1:]
    if first == 0x24:
        if len(intermediates) == 2:
            return "G0", "94n", intermediates[1:]
        second = intermediates[1]
        if second in _ISO2022_G_SINGLE:
            target, size = _ISO2022_G_SINGLE[second]
            return target, size + "n", intermediates[2:]
    return None


def _check_der_iso2022(tag_number: int, content: bytes) -> None:
    """S2-FIX2 U4: the escape sequences of an ISO 2022 register type.

    Judged from the octets alone, starting from the Table 3 defaults
    (§8.23.5.2): every ESC (0x1B) begins a complete escape sequence (ISO/IEC
    2022: zero or more intermediates 2/0..2/15, then one final octet 3/0..7/14); no announcer
    (``ESC 2/0 F``, §8.23.5.4); a designation never names a register entry that
    is already designated as G0, G1, G2, G3, C0 or C1, and it designates into the
    smallest numbered G set that has an escape sequence for the entry's class
    (§11.4). Other escape sequences (invocations, for example) are not judged:
    whether one is needed depends on the characters, which 1a does not map.
    """
    designated: dict[str, tuple[str, bytes]] = dict(_ISO2022_DEFAULTS[tag_number])
    position = 0
    while True:
        position = content.find(b"\x1b", position)
        if position < 0:
            return
        cursor = position + 1
        while cursor < len(content) and 0x20 <= content[cursor] <= 0x2F:
            cursor += 1
        if cursor >= len(content) or not 0x30 <= content[cursor] <= 0x7E:
            raise _DerViolation("an incomplete ISO 2022 escape sequence")
        sequence = content[position : cursor + 1]
        position = cursor + 1
        if sequence[1] == 0x20:
            raise _DerViolation("an ISO 2022 announcer (X.690 §8.23.5.4)")
        designation = _iso2022_designation(sequence)
        if designation is None:
            continue
        target, size, entry = designation
        if (size, entry) in designated.values():
            raise _DerViolation("an ISO 2022 designation of an entry already designated (§11.4)")
        if target.startswith("G") and target != _ISO2022_SMALLEST_G[size]:
            raise _DerViolation("an ISO 2022 designation not into the smallest G set (§11.4)")
        designated[target] = (size, entry)


def _check_der_integer(data: bytes, start: int, end: int) -> None:
    if end <= start:
        raise _DerViolation("INTEGER is empty")
    if end - start > 1:
        if data[start] == 0x00 and data[start + 1] < 0x80:
            raise _DerViolation("INTEGER has a redundant leading zero")
        if data[start] == 0xFF and data[start + 1] >= 0x80:
            raise _DerViolation("INTEGER has a redundant leading 0xFF")


def _check_der_oid(
    data: bytes, start: int, end: int, name: str = "OBJECT IDENTIFIER"
) -> None:
    """X.690 §8.19.2 / §8.20.2: non-empty, every (sub-)identifier minimal and complete."""
    if end <= start:
        raise _DerViolation("%s is empty" % name)
    component_start = True
    position = start
    while position < end:
        byte = data[position]
        if component_start and byte == 0x80:
            raise _DerViolation("%s is not minimally encoded" % name)
        component_start = not byte & 0x80
        if not component_start and position == end - 1:
            raise _DerViolation("%s is truncated" % name)
        position += 1


def _check_der_real(data: bytes, start: int, end: int) -> None:
    """S2-FIX1 T3: a REAL under X.690 §8.5 and the DER restrictions of §11.3.

    Plus zero has no contents octets (§8.5.2). Binary form (§8.5.7, §11.3.1):
    base 2, scaling factor 0, the exponent in the fewest octets (formats 00/01/10
    for one to three octets; the long format 11 only for four or more, its first
    nine bits not all zeros or all ones), the mantissa N non-zero, odd and without
    a leading zero octet. Decimal form (§8.5.8, §11.3.2): NR3 only, written
    ``-?D...D.E`` with neither the first nor the last mantissa digit 0 and the
    exponent ``+0`` or without a plus sign or leading zero. Special values
    (§8.5.9): exactly one octet 0x40-0x43.
    """
    if end == start:
        return
    first = data[start]
    if first & 0x80:
        if first & 0x30:
            raise _DerViolation("REAL binary encoding does not use base 2")
        if first & 0x0C:
            raise _DerViolation("REAL binary scaling factor is not zero")
        exponent_format = first & 0x03
        position = start + 1
        if exponent_format < 3:
            exponent_length = exponent_format + 1
        else:
            if position >= end:
                raise _DerViolation("REAL exponent length octet is missing")
            exponent_length = data[position]
            position += 1
            if exponent_length < 4:
                raise _DerViolation("REAL long exponent format for a short exponent")
        if position + exponent_length > end:
            raise _DerViolation("REAL exponent is truncated")
        exponent = data[position : position + exponent_length]
        if exponent_length > 1 and (
            (exponent[0] == 0x00 and exponent[1] < 0x80)
            or (exponent[0] == 0xFF and exponent[1] >= 0x80)
        ):
            raise _DerViolation("REAL exponent is not in the fewest octets")
        mantissa = data[position + exponent_length : end]
        if not mantissa or mantissa[0] == 0x00:
            raise _DerViolation("REAL mantissa is empty or not in the fewest octets")
        if not mantissa[-1] & 0x01:
            raise _DerViolation("REAL mantissa is not odd")
        return
    if first & 0x40:
        if end - start != 1 or first > 0x43:
            raise _DerViolation("REAL special value is not one of the four defined octets")
        return
    if first != 0x03:
        raise _DerViolation("REAL decimal encoding is not the NR3 form")
    if not _DER_REAL_NR3.fullmatch(data[start + 1 : end]):
        raise _DerViolation("REAL NR3 text is not in the DER form of X.690 §11.3.2")


#: Group orders n of the two curves of §9.4 (FIPS 186-5).
_EC_ORDERS = {
    "secp256r1": int(
        "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16
    ),
    "secp384r1": int(
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF"
        "581A0DB248B0A77AECEC196ACCC52973",
        16,
    ),
}


def _check_ecdsa_signature_encoding(signature: bytes, public_key) -> None:
    """S2-FIX1 Q4: ``Ecdsa-Sig-Value`` is a DER SEQUENCE of two minimal positive
    INTEGERs r and s, each in [1, n - 1], with no trailing octets."""

    def read_tlv(data: bytes, position: int, expected_tag: int) -> tuple[bytes, int]:
        if position + 2 > len(data) or data[position] != expected_tag:
            raise WeaveError("E_TS_CMS", "ECDSA signature is not a DER Ecdsa-Sig-Value")
        length = data[position + 1]
        position += 2
        if length & 0x80:
            count = length & 0x7F
            if count == 0 or count > 2 or position + count > len(data) or data[position] == 0:
                raise WeaveError("E_TS_CMS", "ECDSA signature length is not DER")
            length = int.from_bytes(data[position : position + count], "big")
            if length < 0x80:
                raise WeaveError("E_TS_CMS", "ECDSA signature length is not DER")
            position += count
        if position + length > len(data):
            raise WeaveError("E_TS_CMS", "ECDSA signature is truncated")
        return data[position : position + length], position + length

    body, end = read_tlv(signature, 0, 0x30)
    if end != len(signature):
        raise WeaveError("E_TS_CMS", "ECDSA signature carries trailing octets")
    order = _EC_ORDERS[public_key.curve.name]
    position = 0
    for _name in ("r", "s"):
        content, position = read_tlv(body, position, 0x02)
        if not content or content[0] & 0x80:
            raise WeaveError("E_TS_CMS", "ECDSA %s is not a positive INTEGER" % _name)
        if len(content) > 1 and content[0] == 0x00 and content[1] < 0x80:
            raise WeaveError("E_TS_CMS", "ECDSA %s is not minimally encoded" % _name)
        value = int.from_bytes(content, "big")
        if value < 1 or value >= order:
            raise WeaveError("E_TS_CMS", "ECDSA %s is outside [1, n - 1]" % _name)
    if position != len(body):
        raise WeaveError("E_TS_CMS", "ECDSA signature has more than two components")


def _check_signer_certificate(certificate_der: bytes, gen_time_value: object) -> None:
    """Checks 11-12: timestamping EKU / key usage / validity at genTime.

    Read from the certificate walked by 1e (:func:`der_schema.certificate_facts`),
    not through a parsing library (S2/F63).
    """
    facts = der_schema.certificate_facts(certificate_der)
    gen_time = _to_aware_datetime(gen_time_value)
    extensions = {oid: value for oid, _critical, value in reversed(facts.extensions)}
    extended_key_usage = extensions.get(_ID_CE_EXT_KEY_USAGE)
    if extended_key_usage is None:
        raise WeaveError("E_TS_CERT", "signer certificate has no timeStamping EKU")
    try:
        purposes = der_schema.sequence_of_oids(extended_key_usage)
    except der_schema.DerViolation as error:
        raise WeaveError("E_TS_CERT", "signer certificate EKU is malformed") from error
    if _ID_KP_TIME_STAMPING not in purposes:
        raise WeaveError("E_TS_CERT", "signer certificate is not a timestamping certificate")
    key_usage = extensions.get(_ID_CE_KEY_USAGE)
    if key_usage is not None:
        try:
            bits = der_schema.bit_string_content(key_usage)
        except der_schema.DerViolation as error:
            raise WeaveError("E_TS_CERT", "signer certificate key usage is malformed") from error
        # digitalSignature is bit 0: the most significant bit of the first
        # content octet after the unused-bits octet.
        if len(bits) < 2 or not bits[1] & 0x80:
            raise WeaveError("E_TS_CERT", "signer certificate key usage lacks digitalSignature")
    not_before = _certificate_time(facts.not_before)
    not_after = _certificate_time(facts.not_after)
    if not_before > gen_time or not_after < gen_time:
        raise WeaveError("E_TS_CERT", "signer certificate is not valid at genTime")


_ID_CE_EXT_KEY_USAGE = der_schema.oid_content("2.5.29.37")
_ID_CE_KEY_USAGE = der_schema.oid_content("2.5.29.15")
_ID_KP_TIME_STAMPING = der_schema.oid_content("1.3.6.1.5.5.7.3.8")


def _certificate_time(value: tuple[int, bytes]) -> _datetime.datetime:
    """A certificate validity time (RFC 5280 §4.1.2.5) as an aware datetime.

    UTCTime ``YYMMDDHHMMSSZ`` (YY >= 50 is 19YY, otherwise 20YY) or
    GeneralizedTime ``YYYYMMDDHHMMSS[.f]Z``; 1a already fixed the DER form.
    """
    tag, content = value
    text = content.decode("ascii")
    try:
        if tag == 23:
            year = int(text[0:2])
            year += 1900 if year >= 50 else 2000
            rest = text[2:12]
            fraction = ""
        else:
            year = int(text[0:4])
            rest = text[4:14]
            fraction = text[15:-1] if "." in text else ""
        result = _datetime.datetime(
            year,
            int(rest[0:2]),
            int(rest[2:4]),
            int(rest[4:6]),
            int(rest[6:8]),
            int(rest[8:10]),
            int((fraction + "000000")[:6]) if fraction else 0,
            tzinfo=_datetime.timezone.utc,
        )
    except ValueError as error:
        raise WeaveError("E_TS_CERT", "signer certificate validity is not a valid time") from error
    return result


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _to_aware_datetime(value: object) -> _datetime.datetime:
    if not isinstance(value, _datetime.datetime):
        raise WeaveError("E_TS_SCHEMA", "genTime is not a timestamp")
    if value.tzinfo is None:
        return value.replace(tzinfo=_datetime.timezone.utc)
    return value


