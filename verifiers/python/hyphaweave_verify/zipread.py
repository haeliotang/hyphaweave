# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Version-independent ZIP structure parser for container inputs (spec §11.9, T6).

The verifier parses the archive bytes itself: stdlib ``zipfile`` tolerance differs
between Python versions (notably around ZIP64 end-of-central-directory records),
so it must not decide a verdict. This module validates the complete structure:

* end-of-central-directory record (EOCD) at EOF with an empty comment;
* ZIP64 EOCD record + locator and ZIP64 central-directory extra fields, with
  entry counts, central-directory size/offset and every byte accounted for;
* central-directory entries parsed one by one (no whole-directory read);
* local file headers compared field by field against the central directory, or,
  with the data-descriptor flag, the data descriptor compared instead;
* every byte has a home: the first local header at offset 0, contiguous
  entries, the central directory immediately after the last entry, no gaps,
  overlaps or padding;
* bounded decompression (STORED copy / raw DEFLATE) with CRC-32 and declared
  size verification.

Structural violations raise :class:`ZipStructureError` with ``E_CONTAINER_ZIP``.
Per-entry path/type checks stay in :mod:`container`.

With ``settled`` the rules Z1-Z7 and Z9 of weave-record-2 §8.2 apply as well. They
settle points that version 1.0 of the version 1 text leaves open. weave-record-2 and
version 1.1 of the version 1 text (§11.9) use them; under version 1.0 callers do not
pass it, so its verdicts do not depend on them.
"""

from __future__ import annotations

import binascii
import hashlib
import struct
import zlib
from dataclasses import dataclass
from typing import BinaryIO, Iterator

from .errors import WeaveError

LOCAL_HEADER = b"PK\x03\x04"
CENTRAL_HEADER = b"PK\x01\x02"
END_OF_CENTRAL_DIRECTORY = b"PK\x05\x06"
ZIP64_END_OF_CENTRAL_DIRECTORY = b"PK\x06\x06"
ZIP64_LOCATOR = b"PK\x06\x07"
DATA_DESCRIPTOR = b"PK\x07\x08"

_LOCAL_HEADER_SIZE = 30
_CENTRAL_HEADER_SIZE = 46
_EOCD_SIZE = 22
_ZIP64_EOCD_MIN_SIZE = 56
_ZIP64_LOCATOR_SIZE = 20
_MAX_COMMENT = 65535

#: Decompression output chunk; memory stays bounded for blob streaming.
_READ_CHUNK = 1 << 20

FLAG_ENCRYPTED = 0x0001
FLAG_DATA_DESCRIPTOR = 0x0008
FLAG_STRONG_ENCRYPTION = 0x0040
FLAG_UTF8 = 0x0800
METHOD_STORED = 0
METHOD_DEFLATED = 8


class ZipStructureError(WeaveError):
    """A structural archive violation: always ``E_CONTAINER_ZIP``."""

    def __init__(self, detail: str) -> None:
        super().__init__("E_CONTAINER_ZIP", detail)


class ZipLimitError(ZipStructureError):
    """The archive exceeds a §13 entry-count or declared-total limit (V7/L7).

    It is a structural failure of the zip framing *class*, but the container
    layer reports it as the size error ``E_CONTAINER_SIZE`` (the caller maps it);
    a previous container maps it to ``E_MANIFEST_CHAIN`` like every other
    structural failure of the supplied previous.
    """


@dataclass(frozen=True)
class ZipEntry:
    """One central-directory entry plus its validated location in the archive."""

    raw_name: bytes
    name: str
    flags: int
    method: int
    crc: int
    compressed_size: int
    uncompressed_size: int
    local_offset: int
    data_offset: int
    entry_end: int
    external_attr: int
    #: §11.9 rule 4: a directory entry is a name ending "/". The DOS directory
    #: attribute does not make one; it only makes data ``E_CONTAINER_ZIP`` (FIX2).
    is_directory: bool
    has_data_descriptor: bool
    #: W7: central-directory fields judged in phase 4 (after the §13 limits).
    version_needed: int = 20
    disk_number_start: int = 0
    #: The central size fields hold a ZIP64 sentinel (weave-record-2 §8.2 Z1).
    has_zip64_sizes: bool = False

    @property
    def unix_mode(self) -> int:
        return self.external_attr >> 16


@dataclass(frozen=True)
class ZipArchive:
    """A fully structure-validated archive."""

    entries: tuple[ZipEntry, ...]
    has_zip64: bool


# ---------------------------------------------------------------------------
# Low-level readers
# ---------------------------------------------------------------------------


def _read_exact(handle: BinaryIO, length: int) -> bytes:
    data = handle.read(length)
    if len(data) != length:
        raise ZipStructureError("unexpected end of zip structure")
    return data


def _decode_name(raw_name: bytes, flags: int, *, settled: bool = False) -> str:
    """Decode an entry name: UTF-8 when flagged, CP437 otherwise (APPNOTE).

    With ``settled`` an unflagged name is one character per octet with that
    octet's value (ISO 8859-1), so two names are equal only for equal text and
    no code page table decides whether an entry is a duplicate.
    """
    try:
        if flags & FLAG_UTF8:
            return raw_name.decode("utf-8")
        if settled:
            return raw_name.decode("latin-1")
        return raw_name.decode("cp437")
    except UnicodeDecodeError as error:
        raise ZipStructureError("zip entry name is not decodable") from error


def _iter_extra_fields(extra: bytes) -> Iterator[tuple[int, bytes]]:
    cursor = 0
    while cursor < len(extra):
        if cursor + 4 > len(extra):
            raise ZipStructureError("truncated extra field header")
        field_id, size = struct.unpack_from("<HH", extra, cursor)
        cursor += 4
        if cursor + size > len(extra):
            raise ZipStructureError("truncated extra field data")
        yield field_id, extra[cursor : cursor + size]
        cursor += size


def _require_complete_extra(extra: bytes) -> None:
    """weave-record-2 §8.2 Z4: the whole extra field is a sequence of complete fields."""
    for _field_id, _field_data in _iter_extra_fields(extra):
        pass


# ---------------------------------------------------------------------------
# End of central directory and ZIP64
# ---------------------------------------------------------------------------


def _find_eocd(handle: BinaryIO, size: int) -> tuple[int, int]:
    """Locate the EOCD whose declared comment ends exactly at EOF."""
    window = min(size, _MAX_COMMENT + _EOCD_SIZE)
    handle.seek(size - window)
    tail = handle.read(window)
    position = tail.rfind(END_OF_CENTRAL_DIRECTORY)
    while position >= 0:
        if position + _EOCD_SIZE <= len(tail):
            comment_length = struct.unpack_from("<H", tail, position + 20)[0]
            if position + _EOCD_SIZE + comment_length == len(tail):
                return size - window + position, comment_length
        position = tail.rfind(END_OF_CENTRAL_DIRECTORY, 0, position)
    raise ZipStructureError("end-of-central-directory record not found")


@dataclass(frozen=True)
class _EndRecord:
    count_disk: int
    count_total: int
    cd_size: int
    cd_offset: int
    zip64_eocd_offset: int | None
    has_zip64: bool
    #: W7: rule-3 consistency/single-volume violations found while locating the
    #: records. They are reported in phase 4, after the §13 limits.
    deferred: tuple[str, ...] = ()


def _read_end_records(
    handle: BinaryIO, eocd_offset: int, *, settled: bool = False
) -> _EndRecord:
    """Phase 1: locate the EOCD and, when present, the ZIP64 locator and record.

    Only what is needed to *find* the central directory fails here
    (``E_CONTAINER_ZIP``): the EOCD signature, a ZIP64 sentinel without a
    locator, and a locator that does not point at a well-formed ZIP64 EOCD
    record ending at the locator. The single-volume and count/size consistency
    rules of §11.9 rule 3 are collected in ``deferred`` and judged in phase 4
    (W7), after the §13 limits.
    """
    handle.seek(eocd_offset)
    record = _read_exact(handle, _EOCD_SIZE)
    if record[:4] != END_OF_CENTRAL_DIRECTORY:
        raise ZipStructureError("bad end-of-central-directory signature")
    this_disk = struct.unpack_from("<H", record, 4)[0]
    central_directory_disk = struct.unpack_from("<H", record, 6)[0]
    count_disk = struct.unpack_from("<H", record, 8)[0]
    count_total = struct.unpack_from("<H", record, 10)[0]
    cd_size = struct.unpack_from("<I", record, 12)[0]
    cd_offset = struct.unpack_from("<I", record, 16)[0]
    deferred: list[str] = []
    # U9/§11.9 rule 3: single-volume archives only; both EOCD disk numbers are 0.
    if this_disk != 0 or central_directory_disk != 0:
        deferred.append("EOCD disk numbers are non-zero (multi-volume archive)")
    needs_zip64 = (
        count_disk == 0xFFFF
        or count_total == 0xFFFF
        or cd_size == 0xFFFFFFFF
        or cd_offset == 0xFFFFFFFF
    )
    locator_offset = eocd_offset - _ZIP64_LOCATOR_SIZE
    locator = b""
    if locator_offset >= 0:
        handle.seek(locator_offset)
        locator = _read_exact(handle, _ZIP64_LOCATOR_SIZE)
    if not locator.startswith(ZIP64_LOCATOR):
        if needs_zip64:
            raise ZipStructureError("ZIP64 sentinel without a ZIP64 locator")
        if count_disk != count_total:
            deferred.append("EOCD disk and total entry counts differ")
        return _EndRecord(
            count_disk, count_total, cd_size, cd_offset, None, False, tuple(deferred)
        )
    disk_number = struct.unpack_from("<I", locator, 4)[0]
    zip64_eocd_offset = struct.unpack_from("<Q", locator, 8)[0]
    total_disks = struct.unpack_from("<I", locator, 16)[0]
    # U9: the locator names disk 0 for the ZIP64 EOCD and a single-volume
    # archive has exactly one disk.
    if disk_number != 0:
        deferred.append("ZIP64 locator names a non-zero disk")
    if total_disks != 1:
        deferred.append("ZIP64 locator is not a single-volume archive")
    if zip64_eocd_offset + _ZIP64_EOCD_MIN_SIZE > locator_offset:
        raise ZipStructureError("ZIP64 EOCD offset is outside the archive")
    handle.seek(zip64_eocd_offset)
    zip64 = _read_exact(handle, _ZIP64_EOCD_MIN_SIZE)
    if zip64[:4] != ZIP64_END_OF_CENTRAL_DIRECTORY:
        raise ZipStructureError("bad ZIP64 end-of-central-directory signature")
    zip64_size = struct.unpack_from("<Q", zip64, 4)[0]
    if zip64_size < 44:
        raise ZipStructureError("ZIP64 EOCD record is too short")
    if zip64_eocd_offset + 12 + zip64_size != locator_offset:
        raise ZipStructureError("ZIP64 EOCD does not end at its locator")
    version_made = struct.unpack_from("<H", zip64, 12)[0]
    version_needed = struct.unpack_from("<H", zip64, 14)[0]
    disk = struct.unpack_from("<I", zip64, 16)[0]
    cd_disk = struct.unpack_from("<I", zip64, 20)[0]
    zip64_count_disk = struct.unpack_from("<Q", zip64, 24)[0]
    zip64_count_total = struct.unpack_from("<Q", zip64, 32)[0]
    zip64_cd_size = struct.unpack_from("<Q", zip64, 40)[0]
    zip64_cd_offset = struct.unpack_from("<Q", zip64, 48)[0]
    if disk != 0 or cd_disk != 0:
        deferred.append("ZIP64 EOCD names a non-zero disk")
    if not settled and ((version_made & 0xFF) > 63 or version_needed > 63):
        deferred.append("ZIP64 version fields are out of range")
    if zip64_count_disk != zip64_count_total:
        deferred.append("ZIP64 disk and total entry counts differ")
    if count_total not in (0xFFFF, zip64_count_total):
        deferred.append("EOCD entry count contradicts the ZIP64 EOCD")
    if count_disk not in (0xFFFF, zip64_count_total):
        deferred.append("EOCD disk entry count contradicts the ZIP64 EOCD")
    if cd_size not in (0xFFFFFFFF, zip64_cd_size):
        deferred.append("EOCD central-directory size contradicts the ZIP64 EOCD")
    if cd_offset not in (0xFFFFFFFF, zip64_cd_offset):
        deferred.append("EOCD central-directory offset contradicts the ZIP64 EOCD")
    return _EndRecord(
        count_disk=zip64_count_total,
        count_total=zip64_count_total,
        cd_size=zip64_cd_size,
        cd_offset=zip64_cd_offset,
        zip64_eocd_offset=zip64_eocd_offset,
        has_zip64=True,
        deferred=tuple(deferred),
    )


def _check_prefix(
    handle: BinaryIO, size: int, eocd_offset: int, end_record: _EndRecord
) -> None:
    """The archive must start at byte 0 with a local header (or an empty EOCD)."""
    if end_record.count_total and end_record.cd_offset != 0:
        # A non-empty archive: the first local header must be at offset 0.
        handle.seek(0)
        if _read_exact(handle, 4) != LOCAL_HEADER:
            raise ZipStructureError("bytes before the first local file header")
        return
    if size == _EOCD_SIZE and eocd_offset == 0:
        if end_record.count_total != 0 or end_record.cd_offset != 0:
            raise ZipStructureError("empty EOCD archive declares entries")
        return
    raise ZipStructureError("archive does not start with a local file header")


# ---------------------------------------------------------------------------
# Central directory
# ---------------------------------------------------------------------------


def _resolve_zip64_central(
    *, uncompressed_size: int, compressed_size: int, local_offset: int, extra: bytes
) -> tuple[int, int, int]:
    """Apply the ZIP64 extended-information extra field to central fields."""
    size64 = uncompressed_size == 0xFFFFFFFF
    comp64 = compressed_size == 0xFFFFFFFF
    offset64 = local_offset == 0xFFFFFFFF
    if not (size64 or comp64 or offset64):
        return (uncompressed_size, compressed_size, local_offset)
    for field_id, field_data in _iter_extra_fields(extra):
        if field_id != 0x0001:
            continue
        cursor = 0
        if size64:
            if cursor + 8 > len(field_data):
                raise ZipStructureError("truncated ZIP64 extra field (uncompressed size)")
            uncompressed_size = struct.unpack_from("<Q", field_data, cursor)[0]
            cursor += 8
        if comp64:
            if cursor + 8 > len(field_data):
                raise ZipStructureError("truncated ZIP64 extra field (compressed size)")
            compressed_size = struct.unpack_from("<Q", field_data, cursor)[0]
            cursor += 8
        if offset64:
            if cursor + 8 > len(field_data):
                raise ZipStructureError("truncated ZIP64 extra field (local offset)")
            local_offset = struct.unpack_from("<Q", field_data, cursor)[0]
        return (uncompressed_size, compressed_size, local_offset)
    raise ZipStructureError("ZIP64 sentinel without a ZIP64 extra field")


@dataclass(frozen=True)
class _CentralDirectory:
    """Phase 2 result: the framed entries plus the §13 quantities (W7)."""

    entries: list[ZipEntry]
    count: int
    declared_total: int


def _parse_central_directory(
    handle: BinaryIO,
    end_record: _EndRecord,
    *,
    keep: int | None = None,
    settled: bool = False,
    count_readable: bool = False,
) -> _CentralDirectory:
    """Phase 2: frame every central-directory record (W7).

    Only the record framing fails here: the signature, the fixed and
    variable-length parts lying inside the declared directory, the ZIP64
    extended-information field needed to read the sizes, a decodable name, and
    the records filling the declared directory size exactly. The per-entry
    rules (version needed, disk start, compression method, entry classes) are
    judged in phase 4, after the §13 limits. At most ``keep + 1`` entries are
    stored, so an archive declaring millions of entries is framed with bounded
    memory and still reaches the entry-count limit of phase 3.
    """
    count = end_record.count_total
    cd_offset = end_record.cd_offset
    end = cd_offset + end_record.cd_size
    entries: list[ZipEntry] = []
    declared_total = 0
    position = cd_offset
    parsed = 0
    for _ in range(count):
        if position + _CENTRAL_HEADER_SIZE > end:
            raise ZipStructureError("central directory entry runs past the directory")
        handle.seek(position)
        header = _read_exact(handle, _CENTRAL_HEADER_SIZE)
        if header[:4] != CENTRAL_HEADER:
            raise ZipStructureError("bad central-directory entry signature")
        version_needed, flags, method = struct.unpack_from("<HHH", header, 6)
        disk_number_start = struct.unpack_from("<H", header, 34)[0]
        crc, compressed_size, uncompressed_size = struct.unpack_from("<III", header, 16)
        name_length, extra_length, comment_length = struct.unpack_from("<HHH", header, 28)
        external_attr = struct.unpack_from("<I", header, 38)[0]
        local_offset = struct.unpack_from("<I", header, 42)[0]
        variable_length = name_length + extra_length + comment_length
        if position + _CENTRAL_HEADER_SIZE + variable_length > end:
            raise ZipStructureError("central directory entry runs past the directory")
        handle.seek(position + _CENTRAL_HEADER_SIZE)
        raw_name = _read_exact(handle, name_length)
        extra = _read_exact(handle, extra_length)
        _read_exact(handle, comment_length)
        if settled:
            _require_complete_extra(extra)
        has_zip64_sizes = 0xFFFFFFFF in (uncompressed_size, compressed_size)
        uncompressed_size, compressed_size, local_offset = _resolve_zip64_central(
            uncompressed_size=uncompressed_size,
            compressed_size=compressed_size,
            local_offset=local_offset,
            extra=extra,
        )
        name = _decode_name(raw_name, flags, settled=settled)
        is_directory = raw_name.endswith(b"/")
        if not is_directory and (count_readable or not _is_readable_entry(name)):
            declared_total += uncompressed_size
        parsed += 1
        if keep is None or len(entries) <= keep:
            entries.append(
                ZipEntry(
                    raw_name=raw_name,
                    name=name,
                    flags=flags,
                    method=method,
                    crc=crc,
                    compressed_size=compressed_size,
                    uncompressed_size=uncompressed_size,
                    local_offset=local_offset,
                    data_offset=0,
                    entry_end=0,
                    external_attr=external_attr,
                    is_directory=is_directory,
                    has_data_descriptor=bool(flags & FLAG_DATA_DESCRIPTOR),
                    version_needed=version_needed,
                    disk_number_start=disk_number_start,
                    has_zip64_sizes=has_zip64_sizes,
                )
            )
        position += _CENTRAL_HEADER_SIZE + variable_length
    if position != end:
        raise ZipStructureError("central directory size does not match its entries")
    return _CentralDirectory(entries=entries, count=parsed, declared_total=declared_total)


def _check_entry_rules(entry: ZipEntry, *, settled: bool = False) -> None:
    """Phase 4 per-entry rules: §11.9 rule 1 (version), rule 3 (disk), rule 4.

    Rule 4 (entry classes) lives here, in the shared parser, so a target
    container and a supplied previous container apply it to **every** entry
    (W2): a directory entry carrying data, a DOS-directory-attribute entry
    carrying data, an encrypted entry and an unsupported compression method are
    all ``E_CONTAINER_ZIP``.
    """
    if entry.version_needed > 63:
        raise ZipStructureError("unsupported zip version needed to extract")
    if entry.disk_number_start != 0:
        # V6/§11.9: single-volume archives only; no entry starts on another disk.
        raise ZipStructureError("central directory entry names a non-zero disk")
    if entry.flags & FLAG_ENCRYPTED:
        raise ZipStructureError("encrypted entries are not supported")
    if settled and entry.flags & FLAG_STRONG_ENCRYPTION:
        raise ZipStructureError("strongly encrypted entries are not supported")
    if entry.method not in (METHOD_STORED, METHOD_DEFLATED):
        raise ZipStructureError("unsupported compression method")
    if entry.is_directory and (entry.uncompressed_size or entry.compressed_size):
        raise ZipStructureError("a directory entry carries data")
    if entry.external_attr & 0x10 and (entry.uncompressed_size or entry.compressed_size):
        # DOS directory attribute on an entry that carries data (T6). "Carries
        # data" is the same test as for a name ending "/" just above: a non-zero
        # compressed or uncompressed size, so a deflated empty member (two
        # compressed bytes) with the attribute is rejected too (FIX2, as H1).
        raise ZipStructureError("a DOS directory-attribute entry carries data")


# ---------------------------------------------------------------------------
# Local headers, data descriptors and byte coverage
# ---------------------------------------------------------------------------


def _apply_local_zip64(
    *, uncompressed_size: int, compressed_size: int, extra: bytes
) -> tuple[int, int]:
    size64 = uncompressed_size == 0xFFFFFFFF
    comp64 = compressed_size == 0xFFFFFFFF
    if not (size64 or comp64):
        return (uncompressed_size, compressed_size)
    for field_id, field_data in _iter_extra_fields(extra):
        if field_id != 0x0001:
            continue
        cursor = 0
        if size64:
            if cursor + 8 > len(field_data):
                raise ZipStructureError("truncated local ZIP64 extra field")
            uncompressed_size = struct.unpack_from("<Q", field_data, cursor)[0]
            cursor += 8
        if comp64:
            if cursor + 8 > len(field_data):
                raise ZipStructureError("truncated local ZIP64 extra field")
            compressed_size = struct.unpack_from("<Q", field_data, cursor)[0]
        return (uncompressed_size, compressed_size)
    raise ZipStructureError("ZIP64 sentinel without a local ZIP64 extra field")


def _validate_local_headers(
    handle: BinaryIO, entries: list[ZipEntry], cd_offset: int, *, settled: bool = False
) -> list[ZipEntry]:
    resolved: list[ZipEntry] = []
    for entry in entries:
        handle.seek(entry.local_offset)
        header = _read_exact(handle, _LOCAL_HEADER_SIZE)
        if header[:4] != LOCAL_HEADER:
            raise ZipStructureError("bad local file header signature")
        version_needed, flags, method = struct.unpack_from("<HHH", header, 4)
        crc, compressed_size, uncompressed_size = struct.unpack_from("<III", header, 14)
        name_length, extra_length = struct.unpack_from("<HH", header, 26)
        handle.seek(entry.local_offset + _LOCAL_HEADER_SIZE)
        raw_name = _read_exact(handle, name_length)
        extra = _read_exact(handle, extra_length)
        if settled:
            _require_complete_extra(extra)
            if entry.has_data_descriptor and (compressed_size or uncompressed_size):
                # Z1: the fields themselves are zero, not a ZIP64 value behind them.
                raise ZipStructureError("a data-descriptor entry has non-zero local size fields")
        local_uncompressed, local_compressed = _apply_local_zip64(
            uncompressed_size=uncompressed_size,
            compressed_size=compressed_size,
            extra=extra,
        )
        if raw_name != entry.raw_name:
            raise ZipStructureError("local header filename contradicts the central directory")
        if flags != entry.flags:
            raise ZipStructureError("local header flags contradict the central directory")
        if method != entry.method:
            raise ZipStructureError("local header method contradicts the central directory")
        data_offset = entry.local_offset + _LOCAL_HEADER_SIZE + name_length + extra_length
        data_end = data_offset + entry.compressed_size
        if data_end > cd_offset:
            raise ZipStructureError("zip entry data overlaps the central directory")
        if entry.has_data_descriptor:
            if (crc, local_compressed, local_uncompressed) != (0, 0, 0):
                raise ZipStructureError(
                    "a data-descriptor entry has non-zero sizes in its local header"
                )
            entry_end = _validate_data_descriptor(
                handle, entry, data_end, cd_offset, wide=settled and entry.has_zip64_sizes
            )
        else:
            if crc != entry.crc:
                raise ZipStructureError("local header CRC contradicts the central directory")
            if local_compressed != entry.compressed_size:
                raise ZipStructureError(
                    "local header compressed size contradicts the central directory"
                )
            if local_uncompressed != entry.uncompressed_size:
                raise ZipStructureError(
                    "local header uncompressed size contradicts the central directory"
                )
            entry_end = data_end
        resolved.append(
            ZipEntry(
                raw_name=entry.raw_name,
                name=entry.name,
                flags=entry.flags,
                method=entry.method,
                crc=entry.crc,
                compressed_size=entry.compressed_size,
                uncompressed_size=entry.uncompressed_size,
                local_offset=entry.local_offset,
                data_offset=data_offset,
                entry_end=entry_end,
                external_attr=entry.external_attr,
                is_directory=entry.is_directory,
                has_data_descriptor=entry.has_data_descriptor,
                version_needed=entry.version_needed,
                disk_number_start=entry.disk_number_start,
                has_zip64_sizes=entry.has_zip64_sizes,
            )
        )
    return resolved


def _validate_data_descriptor(
    handle: BinaryIO, entry: ZipEntry, data_end: int, cd_offset: int, *, wide: bool = False
) -> int:
    """Validate the data descriptor after an entry's data; return its end offset.

    ``wide``: the two sizes have 8 octets (weave-record-2 §8.2 Z1).
    """
    layout = "<IQQ" if wide else "<III"
    length = struct.calcsize(layout)
    if data_end + length > cd_offset:
        raise ZipStructureError("truncated data descriptor")
    handle.seek(data_end)
    head = _read_exact(handle, 4)
    if head == DATA_DESCRIPTOR:
        if data_end + 4 + length > cd_offset:
            raise ZipStructureError("truncated data descriptor")
        values = _read_exact(handle, length)
        end = data_end + 4 + length
    else:
        values = head + _read_exact(handle, length - 4)
        end = data_end + length
    descriptor_crc, descriptor_compressed, descriptor_uncompressed = struct.unpack(
        layout, values
    )
    if descriptor_crc != entry.crc:
        raise ZipStructureError("data descriptor CRC contradicts the central directory")
    if descriptor_compressed != entry.compressed_size:
        raise ZipStructureError(
            "data descriptor compressed size contradicts the central directory"
        )
    if descriptor_uncompressed != entry.uncompressed_size:
        raise ZipStructureError(
            "data descriptor uncompressed size contradicts the central directory"
        )
    return end


def _validate_byte_coverage(entries: list[ZipEntry], end_record: _EndRecord) -> None:
    """Every byte before the central directory belongs to exactly one entry."""
    # The ZIP64 EOCD and its locator follow the central directory, so the byte
    # coverage boundary is always the central-directory start.
    boundary = end_record.cd_offset
    order = sorted(entries, key=lambda entry: entry.local_offset)
    expected = 0
    for entry in order:
        if entry.local_offset != expected:
            raise ZipStructureError("gap, padding or overlap between zip entries")
        if entry.entry_end < entry.data_offset:
            raise ZipStructureError("zip entry ends before its data")
        expected = entry.entry_end
    if expected != boundary:
        raise ZipStructureError("central directory does not immediately follow the last entry")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def _is_readable_entry(name: str) -> bool:
    # A root file named "readable" is not a readable/ entry (§11.8, S2-FIX1 T8).
    return name.startswith("readable/")


def parse_zip(
    handle: BinaryIO,
    *,
    max_entries: int | None = None,
    max_declared_total: int | None = None,
    settled: bool = False,
    count_readable: bool = False,
) -> ZipArchive:
    """Parse and structure-validate an archive read from ``handle`` (§11.9, W7).

    ``handle`` must be seekable. The order is fixed (§11.9 "Order of the zip
    checks"):

    1. locate the end-of-central-directory record (and the ZIP64 records); bytes
       after it and bytes before the first local header fail here;
    2. frame the central directory;
    3. the §13 entry-count and declared-total limits (:class:`ZipLimitError`,
       reported as ``E_CONTAINER_SIZE``); nothing after this runs on failure;
    4. every remaining structural rule: archive comment, single-volume and
       count consistency, per-entry version / disk / method / entry class, local
       headers versus the central directory, and byte coverage.

    Phases 1, 2 and 4 raise :class:`ZipStructureError` (``E_CONTAINER_ZIP``).

    ``settled`` applies the rules Z1-Z7 of weave-record-2 §8.2 (also used by
    version 1.1 of the version 1 text). With ``count_readable`` (version 2)
    ``readable/`` counts towards the declared total like every other path.
    """
    handle.seek(0, 2)
    size = handle.tell()
    # Phase 1: locate.
    if size < _EOCD_SIZE:
        raise ZipStructureError("file is too short to be a zip archive")
    eocd_offset, comment_length = _find_eocd(handle, size)
    end_record = _read_end_records(handle, eocd_offset, settled=settled)
    if end_record.cd_offset + end_record.cd_size > size:
        raise ZipStructureError("central directory extends past the end of the file")
    if not (settled and end_record.count_total == 0):  # Z7
        _check_prefix(handle, size, eocd_offset, end_record)
    # Phase 2: central-directory framing.
    directory = _parse_central_directory(
        handle,
        end_record,
        keep=max_entries,
        settled=settled,
        count_readable=count_readable,
    )
    # Phase 3: the §13 limits, before every remaining structural rule (V7/W7).
    if max_entries is not None and directory.count > max_entries:
        raise ZipLimitError("zip entry count exceeds MAX_CONTAINER_ENTRIES")
    if (
        max_declared_total is not None
        and directory.declared_total > max_declared_total
    ):
        raise ZipLimitError(
            "declared uncompressed total exceeds MAX_CONTAINER_UNCOMPRESSED_BYTES"
        )
    # Phase 4: the remaining structural rules.
    if comment_length != 0:
        raise ZipStructureError("a non-empty archive comment is not accepted")
    if end_record.deferred:
        raise ZipStructureError(end_record.deferred[0])
    entries = directory.entries
    for entry in entries:
        _check_entry_rules(entry, settled=settled)
    entries = _validate_local_headers(
        handle, entries, end_record.cd_offset, settled=settled
    )
    _validate_byte_coverage(entries, end_record)
    if settled:  # Z6
        end = end_record.cd_offset + end_record.cd_size
        if end != (end_record.zip64_eocd_offset if end_record.has_zip64 else eocd_offset):
            raise ZipStructureError("octets between the central directory and the end record")
    return ZipArchive(entries=tuple(entries), has_zip64=end_record.has_zip64)


def entry_container_end(zip_archive: ZipArchive) -> int:  # pragma: no cover - helper
    """Return the end offset of the last entry (the central directory start)."""
    return max((entry.entry_end for entry in zip_archive.entries), default=0)


# ---------------------------------------------------------------------------
# Content access
# ---------------------------------------------------------------------------


def read_entry_data(handle: BinaryIO, entry: ZipEntry, *, settled: bool = False) -> bytes:
    """Read, decompress and CRC-check one entry; returns its bytes."""
    data = b"".join(_iter_entry_chunks(handle, entry, settled=settled))
    if len(data) != entry.uncompressed_size:
        raise ZipStructureError("decompressed size contradicts the central directory")
    return data


def digest_entry(
    handle: BinaryIO, entry: ZipEntry, *, settled: bool = False
) -> tuple[str, int]:
    """Stream one entry, verify CRC/sizes and return ``(sha256_hex, size)``."""
    digest = hashlib.sha256()
    size = 0
    for chunk in _iter_entry_chunks(handle, entry, settled=settled):
        digest.update(chunk)
        size += len(chunk)
    if size != entry.uncompressed_size:
        raise ZipStructureError("decompressed size contradicts the central directory")
    return digest.hexdigest(), size


def _iter_entry_chunks(handle: BinaryIO, entry: ZipEntry, *, settled: bool = False):
    if entry.flags & FLAG_ENCRYPTED:
        raise ZipStructureError("encrypted entries are not supported")
    if entry.method not in (METHOD_STORED, METHOD_DEFLATED):
        raise ZipStructureError("unsupported compression method")
    if settled and entry.method == METHOD_DEFLATED and entry.compressed_size == 0:  # Z9
        raise ZipStructureError("no octets are not a deflate stream")
    if entry.compressed_size == 0 and entry.uncompressed_size == 0:
        if entry.crc != 0:
            raise ZipStructureError("empty entry has a non-zero CRC")
        return
    handle.seek(entry.data_offset)
    remaining_compressed = entry.compressed_size
    produced = 0
    crc = 0
    if entry.method == METHOD_STORED:
        if entry.compressed_size != entry.uncompressed_size:
            raise ZipStructureError("stored entry sizes differ")
        while remaining_compressed:
            chunk = handle.read(min(_READ_CHUNK, remaining_compressed))
            if not chunk:
                raise ZipStructureError("truncated stored entry")
            remaining_compressed -= len(chunk)
            produced += len(chunk)
            if produced > entry.uncompressed_size:
                raise ZipStructureError("stored entry exceeds its declared size")
            crc = binascii.crc32(chunk, crc)
            yield chunk
        if produced != entry.uncompressed_size:
            raise ZipStructureError("decompressed size contradicts the central directory")
        if crc & 0xFFFFFFFF != entry.crc:
            raise ZipStructureError("entry CRC-32 does not verify")
        return
    # V1/X1: an untrusted deflate stream must never escape as a crash. This is the
    # one sanctioned broad catch in the verifier: every exception raised while
    # inflating a member becomes a zip-structure failure. It covers the target
    # container and the previous container alike because both read members only
    # through this single helper.
    decompressor = zlib.decompressobj(-15)
    try:
        while remaining_compressed:
            chunk = handle.read(min(_READ_CHUNK, remaining_compressed))
            if not chunk:
                raise ZipStructureError("truncated deflate stream")
            remaining_compressed -= len(chunk)
            pending = chunk
            while pending:
                # Never decompress beyond the declared size (bomb defence).
                limit = min(_READ_CHUNK, entry.uncompressed_size - produced + 1)
                out = decompressor.decompress(pending, max(1, limit))
                pending = decompressor.unconsumed_tail
                if out:
                    produced += len(out)
                    if produced > entry.uncompressed_size:
                        raise ZipStructureError(
                            "deflate stream exceeds its declared uncompressed size"
                        )
                    crc = binascii.crc32(out, crc)
                    yield out
                if decompressor.unused_data:
                    raise ZipStructureError(
                        "compressed stream ends before its declared size"
                    )
        tail = decompressor.flush()
        if tail:
            produced += len(tail)
            if produced > entry.uncompressed_size:
                raise ZipStructureError(
                    "deflate stream exceeds its declared uncompressed size"
                )
            crc = binascii.crc32(tail, crc)
            yield tail
        if not decompressor.eof:
            raise ZipStructureError("truncated deflate stream")
        if decompressor.unused_data or decompressor.unconsumed_tail:
            raise ZipStructureError("compressed stream does not match its declared size")
    except ZipStructureError:
        raise
    except Exception as error:  # noqa: BLE001 - untrusted stream boundary (V1)
        raise ZipStructureError("deflate stream cannot be decoded") from error
    if produced != entry.uncompressed_size:
        raise ZipStructureError("decompressed size contradicts the central directory")
    if crc & 0xFFFFFFFF != entry.crc:
        raise ZipStructureError("entry CRC-32 does not verify")
