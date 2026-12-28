# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Smoke test: the CLI oracle matches every committed conformance vector."""

from __future__ import annotations

import pytest

from hyphaweave_verify import rules, vectors_runner

from conftest import VECTORS


def _suite_available() -> bool:
    return (VECTORS / "index.json").exists()


@pytest.mark.skipif(not _suite_available(), reason="vector suite is not generated")
def test_all_vectors_match() -> None:
    report = vectors_runner.run_vectors(VECTORS)
    failures = [case for case in report["cases"] if not case["ok"]]
    assert report["verdict"] == "valid", failures
    assert report["summary"]["mismatched"] == 0
    assert report["summary"]["matched"] == report["summary"]["case_count"]
    assert report["summary"]["case_count"] >= 100
    assert report["target"] == "vectors"
    assert report["report_version"] == "1"


@pytest.mark.skipif(not _suite_available(), reason="vector suite is not generated")
def test_vectors_report_shape_is_deterministic() -> None:
    first = vectors_runner.run_vectors(VECTORS)
    second = vectors_runner.run_vectors(VECTORS)
    from hyphaweave_verify import report as report_module

    assert report_module.serialize(first) == report_module.serialize(second)
    assert [case["id"] for case in first["cases"]] == [
        case["id"] for case in second["cases"]
    ]


@pytest.mark.skipif(not _suite_available(), reason="vector suite is not generated")
def test_frozen_vectors_match() -> None:
    # The frozen set is committed (V1/F); a missing directory is a failure, not
    # a skip, so a wrong path cannot pass silently.
    frozen = VECTORS / "frozen" / "v1.0"
    assert frozen.is_dir(), "frozen vector set vectors/frozen/v1.0 is missing"
    revision_two_marker = frozen / "container" / "self-attested-root-untrusted"
    assert revision_two_marker.is_dir(), "frozen set lacks a revision-2 case"
    # The frozen set is the set of version 1.0 and names no version.
    token = rules.SPEC_VERSION.set(rules.SPEC_VERSION_1_0)
    try:
        report = vectors_runner.run_vectors(frozen)
    finally:
        rules.SPEC_VERSION.reset(token)
    assert report["verdict"] == "valid", [
        case for case in report["cases"] if not case["ok"]
    ]
