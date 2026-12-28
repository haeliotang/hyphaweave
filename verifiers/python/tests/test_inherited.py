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
    assert count["json"] >= 200 and count["zip"] >= 90 and count["receipt"] >= 120, count


@pytest.mark.parametrize("entry", TABLE, ids=lambda entry: entry["file"].removeprefix("archive/v1/vectors/"))
def test_inherited(entry: dict) -> None:
    try:
        found = JUDGES[entry["layer"]]((REPO_ROOT / entry["file"]).read_bytes(), entry)
    except zipread.ZipLimitError:
        found = "E_CONTAINER_SIZE"
    except WeaveError as error:
        found = error.code
    assert found == entry["expected"]
