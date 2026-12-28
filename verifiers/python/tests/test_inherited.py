# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""The archived version 1 inputs for the shared layers (``tools/v2/gen_inherited.py``)."""

from __future__ import annotations

import io
import json

import pytest

from conftest import REPO_ROOT
from hyphaweave_verify import canonical, zipread
from hyphaweave_verify.errors import WeaveError
from hyphaweave_verify.v2 import container
from hyphaweave_verify.v2.codes import V2Error
from hyphaweave_verify.v2.receipts import check_receipt

TABLE = json.loads((REPO_ROOT / "archive/v1/inherited.json").read_text(encoding="utf-8"))


def _json(data: bytes, _entry: dict) -> str:
    value = canonical.parse_file_bytes(data)
    assert canonical.canonicalize(value) == data.removesuffix(b"\n")
    return "ok"


def _zip(data: bytes, _entry: dict) -> str:
    handle = io.BytesIO(data)
    archive = zipread.parse_zip(
        handle, max_entries=container.MAX_ENTRIES, max_declared_total=container.MAX_TOTAL_BYTES
    )
    for entry in archive.entries:
        if not entry.name.endswith("/"):
            for _ in zipread._iter_entry_chunks(handle, entry):
                pass
    return "ok"


def _receipt(data: bytes, entry: dict) -> str:
    result = check_receipt(data, "sha256", bytes.fromhex(entry["imprint"]))
    return result.code if isinstance(result, V2Error) else "ok"


JUDGES = {"json": _json, "zip": _zip, "receipt": _receipt}


def test_table_has_every_layer() -> None:
    count = {layer: sum(entry["layer"] == layer for entry in TABLE) for layer in JUDGES}
    assert count["json"] >= 200 and count["zip"] >= 90 and count["receipt"] >= 190, count


@pytest.mark.parametrize("entry", TABLE, ids=lambda entry: entry["file"].removeprefix("archive/v1/vectors/"))
def test_inherited(entry: dict) -> None:
    try:
        found = JUDGES[entry["layer"]]((REPO_ROOT / entry["file"]).read_bytes(), entry)
    except zipread.ZipLimitError:
        found = "E_CONTAINER_SIZE"
    except WeaveError as error:
        found = error.code
    assert found == entry["expected"]


@pytest.mark.parametrize("field", (16, 20), ids=("this-disk", "directory-disk"))
def test_zip64_end_record_names_disk_0(field: int) -> None:
    data = bytearray((REPO_ROOT / "archive/v1/vectors/container/zip64-valid/container.zip").read_bytes())
    assert _zip(bytes(data), {}) == "ok"
    data[data.index(b"PK\x06\x06") + field] = 1
    with pytest.raises(WeaveError) as raised:
        _zip(bytes(data), {})
    assert raised.value.code == "E_CONTAINER_ZIP"


def test_local_crc_beside_a_data_descriptor_is_0() -> None:
    data = bytearray((REPO_ROOT / "archive/v1/vectors/container/zip-data-descriptor-valid/container.zip").read_bytes())
    assert _zip(bytes(data), {}) == "ok"
    assert data[6] & 8 and data[14:18] == bytes(4)
    data[14] = 1
    with pytest.raises(WeaveError) as raised:
        _zip(bytes(data), {})
    assert raised.value.code == "E_CONTAINER_ZIP"


def test_unflagged_name_is_read_one_character_per_octet() -> None:
    file = "archive/v1/vectors/container/zip-settled-name-octet-not-a-code-page/container.zip"
    archive = zipread.parse_zip(io.BytesIO((REPO_ROOT / file).read_bytes()), max_entries=100, max_declared_total=10**8)
    names = [entry.name for entry in archive.entries]
    assert any("\x82" in name for name in names) and any("\u00e9" in name for name in names), names


def test_encrypted_entry_is_refused_before_it_is_read() -> None:
    data = bytearray((REPO_ROOT / "archive/v1/vectors/container/zip-valid/container.zip").read_bytes())
    data[6] |= 1
    data[data.index(b"PK\x01\x02") + 8] |= 1
    with pytest.raises(zipread.ZipStructureError):
        zipread.parse_zip(io.BytesIO(bytes(data)), max_entries=100, max_declared_total=10**8)


def test_zip64_sentinel_rule_itself_refuses() -> None:
    """Other rules refuse this archive as well, with the same code."""
    data = (REPO_ROOT / "archive/v1/vectors/container/zip64-sentinel-without-zip64/container.zip").read_bytes()
    with pytest.raises(zipread.ZipStructureError, match="ZIP64 sentinel"):
        zipread.parse_zip(io.BytesIO(data), max_entries=100, max_declared_total=10**8)
