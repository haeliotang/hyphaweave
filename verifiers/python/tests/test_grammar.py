# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""The whole-string grammars that versions 1 and 2 share."""

from __future__ import annotations

import pytest

from hyphaweave_verify import grammar, times


@pytest.mark.parametrize(
    "accepted, good",
    [
        (grammar.is_valid_project_slug, "hyphaweave"),
        (grammar.is_valid_model, "vendor/model@1.0"),
        (grammar.is_valid_hint, "https://example.org/x"),
        (grammar.is_kind_syntax, "weave.note"),
        (times.is_valid_timestamp, "2026-11-01T00:00:00.000Z"),
    ],
)
def test_whole_string_patterns_reject_a_trailing_line_feed(accepted, good) -> None:
    assert accepted(good)
    for bad in (good + "\n", "\n" + good, "", None, 7):
        assert not accepted(bad)


def test_kind_syntax() -> None:
    for name in ("example.note", "weave.key.declared", "a.b-c.d0", "a." + "b" * 126):
        assert grammar.is_kind_syntax(name)
    for name in ("weave-note", "Upper.case", "a..b", ".a", "a.", "a.0b", "a.b" * 100, "a." + "b" * 127):
        assert not grammar.is_kind_syntax(name)


def test_licence_nesting_bound() -> None:
    for depth, valid in ((16, True), (17, False), (5000, False)):
        assert grammar.is_valid_spdx_expression("(" * depth + "MIT" + ")" * depth) is valid


@pytest.mark.parametrize(
    "text, valid",
    [
        ("MIT", True), ("MIT OR Apache-2.0", True),
        ("(MIT OR Apache-2.0) AND GPL-2.0+ WITH Classpath-exception-2.0", True),
        ("MIT OR", False), (" AND MIT", False), ("MIT and Apache-2.0", False),
        ("(MIT", False), ("MIT)", False), ("MIT WITH", False), ("not a licence", False), ("", False),
        ("MIT\u00a0OR Apache-2.0", False), ("MIT\t\r\nOR Apache-2.0", True),
    ],
)
def test_licence_grammar(text: str, valid: bool) -> None:
    assert grammar.is_valid_spdx_expression(text) is valid
