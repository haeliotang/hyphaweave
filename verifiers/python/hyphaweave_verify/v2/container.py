# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Containers: reading a directory or zip (§8.2) and the gate G1-G8 (§11.3)."""

from __future__ import annotations

import hashlib
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Iterable

from .. import encoding as v1_encoding, grammar, zipread
from ..errors import UsageError
from . import encoding, evidence, records, suites
from .codes import V2Error
from .encoding import is_digest, is_integer, is_ts
from .records import RecordFile, _array, _ascending, _closed, _need, _one_of, _Shape

MAX_MANIFEST_BYTES = 33_554_432
MAX_ATTESTATION_BYTES = 1_048_576
MAX_BLOB_BYTES = 1_073_741_824
MAX_ENTRIES = 200_000
MAX_TOTAL_BYTES = 1_073_741_824
MAX_ZIP_BYTES = 1_140_850_688
MAX_SETS = 64
MAX_WORK = 200_000
#: Units for a listed receipt; its signer algorithm is not known yet (§11.2).
RECEIPT_WORK = 10
MAX_JSON_WEIGHT = 10_000_000

MANIFEST = "manifest.json"
ATTESTATION = "signatures/manifest.sig.json"
PREVIOUS = "previous/manifest.json"

_CHUNK = 1 << 20
_NUMBER = r"([1-9][0-9]*)"
_RECORD = re.compile(r"records/([0-9a-f]{96})\.json")
_BLOB = re.compile(r"blobs/sha384/([0-9a-f]{96})")
_RECEIPT = re.compile(r"signatures/timestamp-" + _NUMBER + r"\.tsr")
_SET_JSON = re.compile(r"evidence/" + _NUMBER + r"/(manifest\.json|manifest\.sig\.json)")
_SET_RECEIPT = re.compile(r"evidence/" + _NUMBER + r"/timestamp-" + _NUMBER + r"\.tsr")


def _is_safe_relative_path(name: str) -> bool:
    if not name or name.startswith("/") or "\\" in name or "\x00" in name:
        return False
    if name.endswith("/"):
        return False
    segments = name.split("/")
    for segment in segments:
        if segment in ("", ".", ".."):
            return False
    return True


def class_limit(path: str) -> int | None:
    """The size limit of the class of a layout path; ``None`` outside the layout (§8.1)."""
    if path in (MANIFEST, PREVIOUS):
        return MAX_MANIFEST_BYTES
    if path == ATTESTATION:
        return MAX_ATTESTATION_BYTES
    if _RECORD.fullmatch(path):
        return records.MAX_RECORD_BYTES
    if _BLOB.fullmatch(path):
        return MAX_BLOB_BYTES
    if _RECEIPT.fullmatch(path) or _SET_RECEIPT.fullmatch(path):
        return evidence.MAX_RECEIPT_BYTES
    match = _SET_JSON.fullmatch(path)
    if match:
        return MAX_MANIFEST_BYTES if match.group(2) == MANIFEST else MAX_ATTESTATION_BYTES
    return None


@dataclass
class ContainerFile:
    """One file, read up to its class limit plus one byte.

    ``data`` is ``None`` for a blob, of which only size and digests are kept.
    """

    size: int
    data: bytes | None
    #: The sha512 file hash of §9.2, or ``None`` for a file above its class limit.
    sha512: str | None
    blob_digest: str | None = None
    seal_digest: str | None = None


@dataclass
class Container:
    """What reading and the gate found. ``gate_error`` is the only error if set."""

    files: dict[str, ContainerFile] = field(default_factory=dict)
    input_digest: str | None = None
    input_size: int | None = None
    gate_error: str | None = None
    #: Set by G3.
    manifest: dict[str, Any] | None = None
    manifest_digest: str | None = None
    #: Set by G4.
    attestation: dict[str, Any] | None = None
    signatures: tuple[bytes, ...] = ()
    evidence_digest: str | None = None
    #: Set by G8.
    records: list[RecordFile] = field(default_factory=list)
    sets: list[evidence.EvidenceSet] = field(default_factory=list)
    evidence_set_error: bool = False

    def evidence_files(self) -> list[tuple[str, str]] | None:
        """The listing ``F`` of §9.2 as ``(path, digest)`` pairs.

        ``None`` when a file is above its limit: ``F`` is then not computed.
        """
        listing = [
            (path, entry.sha512)
            for path, entry in self.files.items()
            if not path.startswith("signatures/")
        ]
        return None if any(digest is None for _path, digest in listing) else listing


# ---------------------------------------------------------------------------
# G1: reading and layout
# ---------------------------------------------------------------------------


def _read_file(chunks: Iterable[bytes], path: str) -> ContainerFile:
    """Consume ``chunks``; keep at most the class limit plus one byte."""
    limit = class_limit(path)
    is_blob = _BLOB.fullmatch(path) is not None
    sha512 = hashlib.sha512(encoding.FILE)
    blob = hashlib.sha384(encoding.BLOB)
    seal = hashlib.sha384(encoding.SEAL_ZIP)
    kept = bytearray()
    size = 0
    for chunk in chunks:
        chunk = chunk[: limit + 1 - size]
        size += len(chunk)
        sha512.update(chunk)
        if is_blob:
            blob.update(chunk)
            seal.update(chunk)
        else:
            kept.extend(chunk)
    file_sha512 = sha512.hexdigest() if size <= limit else None
    if is_blob:
        return ContainerFile(
            size, None, file_sha512,
            "sha384:" + blob.hexdigest(), "sha384:" + seal.hexdigest(),
        )
    return ContainerFile(size, bytes(kept), file_sha512)


def _walk(root: Path) -> list[tuple[bytes, bool]]:
    """``(relative path, is a regular file)`` of every entry that is not a directory."""
    found: list[tuple[bytes, bool]] = []
    pending = [b""]
    base = os.fsencode(root)
    while pending:
        relative = pending.pop()
        with os.scandir(os.path.join(base, relative)) as entries:
            for entry in entries:
                name = relative + b"/" + entry.name if relative else entry.name
                if entry.is_dir(follow_symlinks=False):
                    pending.append(name)
                    continue
                found.append((name, entry.is_file(follow_symlinks=False)))
                if len(found) > MAX_ENTRIES:
                    raise V2Error("E_CONTAINER_SIZE", "too many files")
    return found


def _open_regular(path: bytes) -> BinaryIO:
    """Open without following a link and without waiting for a FIFO."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    handle = os.fdopen(descriptor, "rb")
    if not stat.S_ISREG(os.fstat(descriptor).st_mode):
        handle.close()
        raise UsageError("a container file changed while it was read")
    return handle


def _limited_chunks(handle: BinaryIO, limit: int) -> Iterable[bytes]:
    remaining = limit
    while remaining:
        chunk = handle.read(min(_CHUNK, remaining))
        if not chunk:
            return
        remaining -= len(chunk)
        yield chunk


def _read_directory(root: Path) -> dict[str, ContainerFile]:
    names = []
    for raw, is_regular in _walk(root):
        try:
            name = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise V2Error("E_CONTAINER_ENTRY", "a name is not UTF-8") from None
        if not is_regular or class_limit(name) is None:
            raise V2Error("E_CONTAINER_ENTRY", "outside the layout")
        names.append(name)
    base = os.fsencode(root)
    paths = {name: os.path.join(base, os.fsencode(name)) for name in sorted(names)}
    # The total is known from the sizes alone; test it before reading anything.
    if (
        sum(min(os.lstat(path).st_size, class_limit(name) + 1) for name, path in paths.items())
        > MAX_TOTAL_BYTES
    ):
        raise V2Error("E_CONTAINER_SIZE", "total size")
    files: dict[str, ContainerFile] = {}
    total = 0
    for name, path in paths.items():
        with _open_regular(path) as handle:
            files[name] = _read_file(_limited_chunks(handle, class_limit(name) + 1), name)
        total += files[name].size
        if total > MAX_TOTAL_BYTES:  # a file grew after the test above
            raise V2Error("E_CONTAINER_SIZE", "total size")
    return files


def _read_zip(handle: BinaryIO) -> dict[str, ContainerFile]:
    try:
        archive = zipread.parse_zip(
            handle,
            max_entries=MAX_ENTRIES,
            max_declared_total=MAX_TOTAL_BYTES,
        )
    except zipread.ZipLimitError:
        raise V2Error("E_CONTAINER_SIZE", "entries or declared total") from None
    seen: set[str] = set()
    for entry in archive.entries:
        # A directory entry is checked like any other, without its final "/".
        name = entry.name[:-1] if entry.is_directory else entry.name
        if stat.S_ISLNK(entry.unix_mode) or not _is_safe_relative_path(name) or name in seen:
            raise V2Error("E_CONTAINER_ENTRY", "unsafe, linked or duplicate name")
        seen.add(name)
    members = [entry for entry in archive.entries if not entry.is_directory]
    if any(class_limit(entry.name) is None for entry in members):
        raise V2Error("E_CONTAINER_ENTRY", "outside the layout")
    return {
        entry.name: _read_file(zipread._iter_entry_chunks(handle, entry), entry.name)
        for entry in members
    }


def json_weight(data: bytes) -> int:
    """§11.2: an upper bound for the number of JSON values, without parsing."""
    return data.count(b",") + data.count(b"[") + data.count(b"{")


def _check_json_weight(files: dict[str, ContainerFile]) -> None:
    weight = 0
    for name, entry in files.items():
        if name.endswith(".json") and entry.size <= class_limit(name):
            weight += json_weight(entry.data)
    if weight > MAX_JSON_WEIGHT:
        raise V2Error("E_CONTAINER_SIZE", "JSON weight")


def _digest_input(handle: BinaryIO) -> str:
    state = hashlib.sha384()
    for chunk in iter(lambda: handle.read(_CHUNK), b""):
        state.update(chunk)
    return "sha384:" + state.hexdigest()


def _read(container: Container, path: Path, is_directory: bool) -> None:
    if is_directory:
        container.files = _read_directory(path)
        _check_json_weight(container.files)
        return
    # The operator may name the archive through a link, so this open follows it.
    with open(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as handle:
        status = os.fstat(handle.fileno())
        if not stat.S_ISREG(status.st_mode):
            raise UsageError("the container is not a regular file")
        if status.st_size > MAX_ZIP_BYTES:
            raise V2Error("E_CONTAINER_SIZE", "the zip file is too large")
        container.input_size = status.st_size
        container.input_digest = _digest_input(handle)
        try:
            container.files = _read_zip(handle)
        except zipread.ZipStructureError:
            raise V2Error("E_CONTAINER_ZIP") from None
        _check_json_weight(container.files)


# ---------------------------------------------------------------------------
# G2-G4: manifest and attestation file, also of carried evidence sets
# ---------------------------------------------------------------------------


def _check_previous_member(value: Any) -> None:
    if value is None:
        return
    _closed(value, ("digest", "format"))
    if value["format"] == encoding.V1_FORMAT:
        _need(encoding.is_v1_digest(value["digest"]))
    else:
        _need(value["format"] == encoding.FORMAT and is_digest(value["digest"]))


def check_manifest(manifest: dict[str, Any]) -> None:
    """§8.3."""
    if manifest.get("format") != encoding.FORMAT:
        raise V2Error("E_MANIFEST_FORMAT")
    try:
        _closed(
            manifest,
            ("format", "origin", "created_at", "records", "blobs", "previous_manifest", "signers"),
        )
        records.check_origin(manifest["origin"])
        _need(is_ts(manifest["created_at"]))
        for entry in _array(manifest["records"], 1, 50_000):
            _closed(entry, ("digest", "file_digest", "id", "kind"))
            _need(is_digest(entry["digest"]) and is_digest(entry["file_digest"]))
            _need(grammar.is_valid_id(entry["id"]) and grammar.is_kind_syntax(entry["kind"]))
        _ascending([entry["digest"] for entry in manifest["records"]])
        for entry in _array(manifest["blobs"], 0, 10_000):
            _closed(entry, ("digest", "size"))
            _need(is_digest(entry["digest"]) and is_integer(entry["size"], 0, MAX_BLOB_BYTES))
        _ascending([entry["digest"] for entry in manifest["blobs"]])
        _check_previous_member(manifest["previous_manifest"])
        records.check_signers(manifest["signers"], 1, 4, identity_event=False)
    except _Shape:
        raise V2Error("E_MANIFEST_SCHEMA") from None
    records.require_known_suites(signer["key"] for signer in manifest["signers"])
    publisher = manifest["origin"]["instance"]
    if all(signer["identity"] != publisher for signer in manifest["signers"]):
        raise V2Error("E_MANIFEST_SIGNER")


def check_attestation(
    attestation: dict[str, Any], manifest: dict[str, Any], digest: str
) -> tuple[bytes, ...]:
    """§8.4; returns the decoded manifest signatures."""
    try:
        _closed(attestation, ("format", "digest", "signatures", "timestamps"))
        _need(attestation["format"] == encoding.FORMAT and is_digest(attestation["digest"]))
        records.check_sigs(attestation["signatures"])
        for entry in _array(attestation["timestamps"], 0, 64):
            _closed(entry, ("digest", "hash"))
            _need(is_digest(entry["digest"]))
            _one_of(entry["hash"], ("sha384", "sha512"))
    except _Shape:
        raise V2Error("E_ATTESTATION_SCHEMA") from None
    if attestation["digest"] != digest:
        raise V2Error("E_MANIFEST_DIGEST")
    return records.match_signatures(manifest["signers"], attestation["signatures"])


def _load_manifest(data: bytes) -> tuple[dict[str, Any], str]:
    manifest = records.parse_canonical(data, MAX_MANIFEST_BYTES)
    check_manifest(manifest)
    return manifest, encoding.digest(encoding.MANIFEST, encoding.without_final_lf(data))


# ---------------------------------------------------------------------------
# G5-G8
# ---------------------------------------------------------------------------


def _check_record_files(container: Container) -> None:
    listed = set()
    for entry in container.manifest["records"]:
        path = "records/%s.json" % entry["digest"].partition(":")[2]
        listed.add(path)
        found = container.files.get(path)
        if found is None:
            raise V2Error("E_RECORD_MISSING")
        if found.size > records.MAX_RECORD_BYTES:
            raise V2Error("E_JSON_SIZE")
        if encoding.digest(encoding.FILE, found.data) != entry["file_digest"]:
            raise V2Error("E_RECORD_FILE")
    if any(_RECORD.fullmatch(path) and path not in listed for path in container.files):
        raise V2Error("E_RECORD_EXTRA")


def _check_blobs(container: Container) -> None:
    listed = set()
    for entry in container.manifest["blobs"]:
        path = "blobs/sha384/" + entry["digest"].partition(":")[2]
        listed.add(path)
        found = container.files.get(path)
        if (
            found is None
            or found.size != entry["size"]
            or found.blob_digest != entry["digest"]
        ):
            raise V2Error("E_BLOB")
    if any(_BLOB.fullmatch(path) and path not in listed for path in container.files):
        raise V2Error("E_BLOB")


def _check_previous(container: Container) -> None:
    """§8.5."""
    link = container.manifest["previous_manifest"]
    found = container.files.get(PREVIOUS)
    if link is None:
        if found is not None:
            raise V2Error("E_PREVIOUS_UNEXPECTED")
        return
    if found is None:
        raise V2Error("E_PREVIOUS_MISSING")
    try:
        previous = records.parse_canonical(found.data, MAX_MANIFEST_BYTES)
    except V2Error:
        raise V2Error("E_PREVIOUS_LINK") from None
    content = encoding.without_final_lf(found.data)
    if link["format"] == encoding.V1_FORMAT:
        digest = v1_encoding.manifest_digest(content)
    else:
        digest = encoding.digest(encoding.MANIFEST, content)
    origin = previous.get("origin")
    current = container.manifest["origin"]
    if (
        previous.get("format") != link["format"]
        or digest != link["digest"]
        or not isinstance(origin, dict)
        or origin.get("project") != current["project"]
        or (link["format"] == encoding.FORMAT and origin.get("instance") != current["instance"])
    ):
        raise V2Error("E_PREVIOUS_LINK")


def _receipt_files(container: Container) -> dict[int, dict[int, bytes]]:
    """Receipt number to octets, for every set number (0 is the own set)."""
    found: dict[int, dict[int, bytes]] = {}
    for path, entry in container.files.items():
        own, carried = _RECEIPT.fullmatch(path), _SET_RECEIPT.fullmatch(path)
        if own:
            found.setdefault(0, {})[_index(own.group(1))] = entry.data
        elif carried:
            number, index = _index(carried.group(1)), _index(carried.group(2))
            found.setdefault(number, {})[index] = entry.data
    return found


def _index(number: str) -> int:
    """A file number; one above every limit when it is too long to matter."""
    return int(number) if len(number) <= 6 else 10**6 + int(number[:6])


def _load_sets(container: Container) -> None:
    """The own set and the carried sets that are not left out (§9.3)."""
    receipt_files = _receipt_files(container)
    container.sets = [
        evidence.EvidenceSet(
            0,
            container.files[MANIFEST].data,
            container.manifest,
            container.attestation,
            receipt_files.get(0, {}),
        )
    ]
    numbers = {path.split("/")[1] for path in container.files if path.startswith("evidence/")}
    if numbers != {str(k) for k in range(1, len(numbers) + 1)} or len(numbers) > MAX_SETS:
        container.evidence_set_error = True
        return
    for k in range(1, len(numbers) + 1):
        base = "evidence/%d/" % k
        manifest_file = container.files.get(base + MANIFEST)
        attestation_file = container.files.get(base + "manifest.sig.json")
        try:
            if manifest_file is None or attestation_file is None:
                raise V2Error("E_EVIDENCE_SET")
            manifest, digest = _load_manifest(manifest_file.data)
            attestation = records.parse_canonical(attestation_file.data, MAX_ATTESTATION_BYTES)
            check_attestation(attestation, manifest, digest)
            if any(entry["hash"] != "sha384" for entry in attestation["timestamps"]):
                raise V2Error("E_EVIDENCE_SET")
        except V2Error:
            container.evidence_set_error = True
            continue
        container.sets.append(
            evidence.EvidenceSet(
                k, manifest_file.data, manifest, attestation, receipt_files.get(k, {})
            )
        )


def _load_records(container: Container) -> None:
    """R1-R5 of every listed record."""
    for entry in container.manifest["records"]:
        path = "records/%s.json" % entry["digest"].partition(":")[2]
        record = records.load_record(container.files[path].data, is_target=True)
        if record.well_formed and (
            record.digest != entry["digest"]
            or record.value["id"] != entry["id"]
            or record.kind != entry["kind"]
        ):
            record.error = "E_RECORD_ENTRY"
        container.records.append(record)


def record_work(files: Iterable[RecordFile]) -> int:
    """Work units of all files that pass R1-R4, identical files once (§11.2)."""
    seen: set[str] = set()
    units = 0
    for record in files:
        if record.error not in (None, "E_RECORD_ENTRY") or record.file_digest in seen:
            continue
        seen.add(record.file_digest)
        units += record.work
    return units


def _check_work(container: Container, context: list[RecordFile]) -> None:
    units = record_work([*container.records, *context])
    units += sum(suites.suite_of(signer["key"]).work for signer in container.manifest["signers"])
    units += RECEIPT_WORK * sum(len(entry.attestation["timestamps"]) for entry in container.sets)
    if units > MAX_WORK:
        raise V2Error("E_WORK_LIMIT")


def _run_gate(
    container: Container, path: Path, is_directory: bool, context: list[RecordFile]
) -> None:
    _read(container, path, is_directory)  # G1
    if MANIFEST not in container.files:  # G2, G3
        raise V2Error("E_MANIFEST_MISSING")
    manifest, digest = _load_manifest(container.files[MANIFEST].data)
    container.manifest, container.manifest_digest = manifest, digest
    if ATTESTATION not in container.files:  # G4
        raise V2Error("E_ATTESTATION_MISSING")
    attestation = records.parse_canonical(container.files[ATTESTATION].data, MAX_ATTESTATION_BYTES)
    container.signatures = check_attestation(attestation, manifest, digest)
    container.attestation = attestation
    container.evidence_digest = evidence.evidence_digest(
        container.files[MANIFEST].data, attestation["signatures"]
    )
    _check_record_files(container)  # G5
    _check_blobs(container)  # G6
    _check_previous(container)  # G7
    _load_records(container)
    _load_sets(container)
    _check_work(container, context)  # G8


def load(path: Path, *, is_directory: bool, context: list[RecordFile]) -> Container:
    """Read a container and run the gate; a failure is in ``gate_error``."""
    container = Container()
    try:
        _run_gate(container, path, is_directory, context)
    except V2Error as error:
        container.gate_error = error.code
    return container
