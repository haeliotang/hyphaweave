# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Paths that several test modules use."""

from __future__ import annotations

import pathlib

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
PACKAGE_ROOT = REPO_ROOT / "verifiers" / "python"
#: The vectors of the retired version 1: inputs for the layers that version 2 keeps.
V1_VECTORS = REPO_ROOT / "archive" / "v1" / "vectors"
