# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""DER, X.509 and CMS encoding checks of an RFC 3161 receipt, below the receipt level."""

from __future__ import annotations

import ast
import base64

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from conftest import PACKAGE_ROOT, V1_VECTORS
from hyphaweave_verify import der_schema, timestamps
from hyphaweave_verify.errors import WeaveError

L2_CASES = V1_VECTORS / "integrity-levels"
TSA_PEM = V1_VECTORS / "keys" / "tsa" / "tsa.crt.pem"


# -- values and forms --------------------------------------------------------------


def _tlv(identifier: int, content: bytes) -> bytes:
    assert len(content) < 0x80
    return bytes([identifier, len(content)]) + content


#: id-sha256 = 2.16.840.1.101.3.4.2.1 (RFC 5754), content octets by hand:
#: 2*40+16 = 96 (0x60), 840 = 0x86 0x48, 1, 101 (0x65), 3, 4, 2, 1.
ID_SHA256 = bytes([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01])


def test_defaults_are_the_module_definition_values() -> None:
    # RFC 5035: hashAlgorithm AlgorithmIdentifier DEFAULT {algorithm id-sha256}
    # -- the parameters component is absent.
    assert der_schema.DEFAULTS["ESSCertIDv2.hashAlgorithm"] == _tlv(0x30, _tlv(0x06, ID_SHA256))
    # RFC 5280: version [0] EXPLICIT Version DEFAULT v1 (v1 = 0).
    assert der_schema.DEFAULTS["TBSCertificate.version"] == _tlv(0xA0, _tlv(0x02, b"\x00"))
    # RFC 5280 Extension.critical / RFC 3161 TSTInfo.ordering: BOOLEAN DEFAULT FALSE.
    assert der_schema.DEFAULTS["Extension.critical"] == _tlv(0x01, b"\x00")
    assert der_schema.DEFAULTS["TSTInfo.ordering"] == _tlv(0x01, b"\x00")
    assert set(der_schema.DEFAULTS) == {
        "ESSCertIDv2.hashAlgorithm",
        "TBSCertificate.version",
        "Extension.critical",
        "TSTInfo.ordering",
    }


def _ess_cert_id(hash_algorithm: bytes | None) -> bytes:
    body = (hash_algorithm or b"") + _tlv(0x04, b"\x11" * 32)
    return _tlv(0x30, body)


def test_ess_hash_algorithm_default_is_judged_by_value() -> None:
    schema = der_schema._ESS_CERT_ID_V2
    absent = _ess_cert_id(None)
    assert der_schema.reencode(schema, absent)[0] == absent
    with_null = _ess_cert_id(_tlv(0x30, _tlv(0x06, ID_SHA256) + b"\x05\x00"))
    assert der_schema.reencode(schema, with_null)[0] == with_null
    explicit_default = _ess_cert_id(_tlv(0x30, _tlv(0x06, ID_SHA256)))
    with pytest.raises(der_schema.DerViolation):
        der_schema.reencode(schema, explicit_default)


def test_generalized_time_is_compared_as_raw_content() -> None:
    schema = der_schema.GENERALIZED_TIME
    for text in (b"20261101000000Z", b"20261101000000.1234567Z", b"20261101000000.000000001Z"):
        encoded = _tlv(0x18, text)
        assert der_schema.reencode(schema, encoded)[0] == encoded
    for text in (b"20261101000000.10Z", b"20261101000000.Z", b"20261101000000+0000", b"202611010000Z"):
        with pytest.raises(der_schema.DerViolation):
            der_schema.reencode(schema, _tlv(0x18, text))


def test_open_type_values_are_never_type_decoded() -> None:
    schema = der_schema._ATTRIBUTE
    oid = _tlv(0x06, bytes([0x2A, 0x03, 0x04, 0x08, 0x05]))  # 1.2.3.4.8.5
    for value in (b"\x80\x01\x01", b"\x5f\x81\x48\x01\x01", b"\x5f\x81\x80\x00\x01\x01"):
        attribute = _tlv(0x30, oid + _tlv(0x31, value))
        assert der_schema.reencode(schema, attribute)[0] == attribute
        timestamps._validate_strict_der(attribute)


def test_high_tag_number_form_follows_x690_8_1_2_4() -> None:
    timestamps._validate_strict_der(bytes.fromhex("5f8180000101"))
    timestamps._validate_strict_der(bytes.fromhex("9f8180800001ff"))
    timestamps._validate_strict_der(bytes.fromhex("5f81480101"))
    # a long but minimal form: not limited by an implementation octet count
    timestamps._validate_strict_der(bytes.fromhex("5f8180808080800001ff"))
    for bad in ("5f8081480101", "5f050101", "5f1e0101"):
        with pytest.raises(WeaveError):
            timestamps._validate_strict_der(bytes.fromhex(bad))


def test_named_bit_list_drops_trailing_zero_bits() -> None:
    schema = der_schema.NAMED_BIT_STRING
    assert der_schema.reencode(schema, bytes.fromhex("03020780"))[0] == bytes.fromhex("03020780")
    # bit 0 set, encoded with 0 unused bits: DER requires 7 unused bits (X.690 §11.2.2)
    assert der_schema.reencode(schema, bytes.fromhex("03020080"))[0] != bytes.fromhex("03020080")
    assert der_schema.reencode(schema, bytes.fromhex("030100"))[0] == bytes.fromhex("030100")


def test_check_1c_does_not_consult_asn1crypto(monkeypatch) -> None:
    """The DER judgement module imports no parsing library and works without one."""
    source = (PACKAGE_ROOT / "hyphaweave_verify" / "der_schema.py").read_text()
    imported = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "re", "typing"}, imported

    import asn1crypto.core

    def refuse(*_arguments, **_keywords):
        raise AssertionError("asn1crypto was consulted by check 1c")

    monkeypatch.setattr(asn1crypto.core.Asn1Value, "dump", refuse)
    monkeypatch.setattr(asn1crypto.core.Asn1Value, "load", classmethod(refuse))
    for case in sorted(L2_CASES.glob("l2-ts-der-*")):
        for receipt in sorted((case / "container" / "signatures").glob("*.tsr")):
            data = receipt.read_bytes()
            try:
                timestamps._validate_strict_der(data)
                der_schema.reencode(der_schema.TIME_STAMP_RESP, data)
            except (WeaveError, der_schema.DerViolation):
                pass


def test_time_forms_reject_a_trailing_line_feed() -> None:
    for identifier, text in ((0x17, b"260101000000Z"), (0x18, b"20260101000000Z")):
        timestamps._validate_strict_der(bytes([identifier, len(text)]) + text)
        with pytest.raises(WeaveError):
            timestamps._validate_strict_der(bytes([identifier, len(text) + 1]) + text + b"\n")
        schema = der_schema.UTC_TIME if identifier == 0x17 else der_schema.GENERALIZED_TIME
        with pytest.raises(der_schema.DerViolation):
            der_schema.reencode(schema, bytes([identifier, len(text) + 1]) + text + b"\n")


def _valid_tsr() -> bytes:
    return (L2_CASES / "l2-valid/container/signatures/timestamp-1.tsr").read_bytes()


def test_strict_der_scan_accepts_valid_receipts() -> None:
    timestamps._validate_strict_der(_valid_tsr())


def test_strict_der_scan_rejects_nonminimal_length() -> None:
    raw = bytearray(_valid_tsr())
    # Rewrite the outer SEQUENCE length from 0x82 0xNN 0xNN to a non-minimal
    # 0x83 0x00 0xNN 0xNN form.
    raw[0:4] = bytes([0x30, 0x83, 0x00]) + bytes([raw[2]])
    with pytest.raises(WeaveError) as raised:
        timestamps._validate_strict_der(bytes(raw))
    assert raised.value.code == "E_TS_SCHEMA"


def test_strict_der_scan_rejects_ber_indefinite() -> None:
    raw = _valid_tsr()
    with pytest.raises(WeaveError) as raised:
        timestamps._validate_strict_der(b"\x30\x80" + raw[2:] + b"\x00\x00")
    assert raised.value.code == "E_TS_SCHEMA"


def test_sorted_open_type_set_is_not_rejected() -> None:
    """A universal SET of unknown type in ascending order passes check 1."""
    raw = _valid_tsr()
    assert der_schema.reencode(der_schema.TIME_STAMP_RESP, raw)[0] == raw
    timestamps._validate_strict_der(bytes.fromhex("3106020101020102"))
    with pytest.raises(WeaveError):
        timestamps._validate_strict_der(bytes.fromhex("3106020102020101"))


# -- ISO 2022 strings (X.690 §8.23.5, §11.4) ----------------------------------------

ESC = b"\x1b"


@pytest.mark.parametrize(
    "tag, content, accepted",
    [
        # GraphicString (25): G0 6 assumed.
        (25, ESC + b"(B", False),  # re-designates 6 as G0
        (25, ESC + b"(uA" + ESC + b"(BA", True),  # 102 then 6 again
        (25, ESC + b"$BAA", True),  # 94^n set B into G0 (short form)
        (25, ESC + b"$(BAA", True),  # 94^n set B into G0 (long form)
        (25, ESC + b"$BAA" + ESC + b"$(B", False),  # the same 94^n entry again
        (25, ESC + b"$)BAA", False),  # 94^n set into G1: G0 is smaller
        (25, ESC + b"-AA", True),  # 96-character set A into G1, its smallest set
        (25, ESC + b"-A" + ESC + b".A", False),  # the same 96 set again, into G2
        (25, ESC + b".AA", False),  # 96-character set into G2: G1 is smaller
        (25, ESC + b"nA", True),  # LS2: not a designation, not judged
        (25, ESC + b" A", False),  # announcer
        (25, ESC, False),  # lone ESC
        (25, ESC + b"(", False),  # intermediate without final
        (25, ESC + b"(\x7f", False),  # DEL is not a final octet
        # GeneralString (27): G0 6 and C0 1 assumed.
        (27, ESC + b"!@", False),  # re-designates C0 1
        (27, ESC + b"!E", True),  # C0 106 is not designated
        # TeletexString (20): G0 102, C0 106, C1 107 assumed.
        (20, ESC + b"\"H", False),  # re-designates C1 107
        (20, ESC + b"\"A", True),  # C1 73
        (20, ESC + b"(BA", True),  # 6 into G0 (needed)
        # VideotexString (21): G0 102, C0 1, C1 73 assumed.
        (21, ESC + b"\"A", False),  # re-designates C1 73
        (21, ESC + b"!E", True),
        # ObjectDescriptor (7) is a GraphicString.
        (7, ESC + b"(uA", True),
    ],
)
def test_iso2022_escape_sequences(tag: int, content: bytes, accepted: bool) -> None:
    if accepted:
        timestamps._check_der_iso2022(tag, content)
    else:
        with pytest.raises(timestamps._DerViolation):
            timestamps._check_der_iso2022(tag, content)


# -- Ecdsa-Sig-Value ---------------------------------------------------------------

_P256 = ec.generate_private_key(ec.SECP256R1()).public_key()


_N256 = timestamps._EC_ORDERS["secp256r1"]


def _sig(*components: bytes, trailing: bytes = b"") -> bytes:
    body = b"".join(b"\x02" + bytes([len(c)]) + c for c in components)
    return b"\x30" + bytes([len(body)]) + body + trailing


def _int(value: int) -> bytes:
    return value.to_bytes(value.bit_length() // 8 + 1, "big")


@pytest.mark.parametrize(
    "signature, accepted",
    [
        (_sig(_int(1), _int(1)), True),
        (_sig(_int(_N256 - 1), _int(5)), True),
        (_sig(_int(0), _int(1)), False),
        (_sig(_int(_N256), _int(1)), False),
        (_sig(b"\xff", _int(1)), False),
        (_sig(b"\x00\x01", _int(1)), False),
        (_sig(_int(1)), False),
        (_sig(_int(1), _int(1), _int(1)), False),
        (_sig(_int(1), _int(1), trailing=b"\x00"), False),
        (b"\x30\x81\x06" + _sig(_int(1), _int(1))[2:], False),
    ],
)
def test_ecdsa_signature_encoding(signature: bytes, accepted: bool) -> None:
    if accepted:
        timestamps._check_ecdsa_signature_encoding(signature, _P256)
    else:
        with pytest.raises(WeaveError) as raised:
            timestamps._check_ecdsa_signature_encoding(signature, _P256)
        assert raised.value.code == "E_TS_CMS"


# -- certificates (§12.2 1e) ---------------------------------------------------------


class _Node:
    def __init__(self, tag: int, content: bytes | None, children: list["_Node"] | None) -> None:
        self.tag = tag
        self.content = content
        self.children = children


def _parse(data: bytes, position: int = 0) -> tuple[_Node, int]:
    tag = data[position]
    position += 1
    first = data[position]
    position += 1
    if first & 0x80:
        count = first & 0x7F
        length = int.from_bytes(data[position : position + count], "big")
        position += count
    else:
        length = first
    end = position + length
    if tag & 0x20:
        children = []
        child_position = position
        while child_position < end:
            child, child_position = _parse(data, child_position)
            children.append(child)
        return _Node(tag, None, children), end
    return _Node(tag, data[position:end], None), end


def _encode(node: _Node) -> bytes:
    body = node.content if node.children is None else b"".join(_encode(c) for c in node.children)
    if len(body) < 0x80:
        length = bytes([len(body)])
    else:
        raw = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(raw)]) + raw
    return bytes([node.tag]) + length + body


def _tsa_der() -> bytes:
    text = TSA_PEM.read_text(encoding="ascii")
    body = "".join(line for line in text.splitlines() if not line.startswith("-----"))
    return base64.b64decode(body)


def _edited(edit) -> bytes:
    certificate, _end = _parse(_tsa_der())
    edit(certificate.children[0])
    return _encode(certificate)


def _drop_version(tbs: _Node) -> None:
    assert tbs.children[0].tag == 0xA0
    tbs.children.pop(0)


def _drop_extensions(tbs: _Node) -> None:
    tbs.children = [child for child in tbs.children if child.tag != 0xA3]


def _issuer_unique_id(tbs: _Node) -> None:
    tbs.children.append(_Node(0x81, b"\x00\x5a", None))


def _version(value: int):
    def edit(tbs: _Node) -> None:
        tbs.children[0].children[0].content = bytes([value])

    return edit


def _extension_value_long_form(tbs: _Node) -> None:
    extensions = next(child for child in tbs.children if child.tag == 0xA3).children[0]
    value = extensions.children[0].children[-1]
    inner, _end = _parse(value.content)
    body = inner.content if inner.children is None else b"".join(_encode(c) for c in inner.children)
    value.content = bytes([inner.tag, 0x81, len(body)]) + body


def _subject_printable(tbs: _Node) -> None:
    oid = _Node(0x06, bytes([0x55, 0x04, 0x03]), None)
    value = _Node(0x13, b"a@b*", None)
    tbs.children[5] = _Node(0x30, None, [_Node(0x31, None, [_Node(0x30, None, [oid, value])])])


def _chain(*edits):
    def edit(tbs: _Node) -> None:
        for step in edits:
            step(tbs)

    return edit



def test_committed_certificate_is_accepted() -> None:
    timestamps.check_certificate_1e(_tsa_der(), "certificate")


@pytest.mark.parametrize(
    "edit",
    [
        pytest.param(_drop_version, id="v1-with-extensions"),
        pytest.param(_chain(_drop_version, _drop_extensions, _issuer_unique_id), id="v1-with-unique-id"),
        pytest.param(_version(3), id="version-v4"),
        pytest.param(_extension_value_long_form, id="extension-value-nonminimal"),
    ],
)
def test_certificate_outside_1e_is_refused(edit) -> None:
    with pytest.raises(WeaveError) as raised:
        timestamps.check_certificate_1e(_edited(edit), "certificate")
    assert raised.value.code == "E_TS_SCHEMA"


@pytest.mark.parametrize(
    "edit",
    [
        pytest.param(_chain(_version(1), _drop_extensions, _issuer_unique_id), id="v2-with-unique-id"),
        pytest.param(_subject_printable, id="printable-string-outside-its-set"),
    ],
)
def test_certificate_inside_1e_is_accepted(edit) -> None:
    timestamps.check_certificate_1e(_edited(edit), "certificate")
