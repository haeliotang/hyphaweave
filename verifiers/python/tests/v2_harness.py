# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Runs the version 2 commands in process and checks every report's shape."""

from __future__ import annotations

import io
import itertools
import json
import pathlib
import re
import sys
from typing import Any

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

import v2_material as m
from hyphaweave_verify import cli

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SCHEMAS = REPO_ROOT / "schemas" / "v2"
CODES = (REPO_ROOT / "spec" / "error-codes-2.md").read_text(encoding="utf-8")
REGISTRY = {
    code: {"inv": "invalid", "unv": "unverifiable"}[verdict]
    for code, verdict in re.findall(r"^\| `(E_[A-Z0-9_]+)` \| (inv|unv) \|", CODES, re.M)
}
NOTICES = set(re.findall(r"^\| `(N_[A-Z0-9_]+)` \|", CODES, re.M))
LIMITATIONS = set(re.findall(r"^\| `(L_[A-Z0-9_]+)` \|", CODES, re.M))

_loaded = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in SCHEMAS.glob("*.json")}
_registry = Registry().with_resources(
    (schema["$id"], Resource.from_contents(schema)) for schema in _loaded.values()
)


def validator(name: str) -> Draft202012Validator:
    return Draft202012Validator(_loaded[name], registry=_registry)


_REPORT = validator("report.json")


class _Stream(io.StringIO):
    """A text stream with a ``buffer``, as ``sys.stdout`` has."""

    def __init__(self) -> None:
        super().__init__()
        self.buffer = io.BytesIO()


def command(*arguments: str) -> tuple[int, bytes, str]:
    """``(exit code, standard output, standard error)`` of one command."""
    out, err = _Stream(), io.StringIO()
    saved = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = out, err
    try:
        code = cli.main(list(arguments))
    finally:
        sys.stdout, sys.stderr = saved
    return code, out.buffer.getvalue() + out.getvalue().encode(), err.getvalue()


def _check_report(code: int, output: bytes) -> dict[str, Any]:
    report = json.loads(output)
    assert output == m.cj(report) + b"\n"
    _REPORT.validate(report)
    assert code == (0 if report["verdict"] in ("valid", "erased") else 1)
    for entry in report["records"]:
        expected = REGISTRY[entry["error"]] if entry["error"] else None
        assert entry["verdict"] == expected or (
            expected is None and entry["verdict"] in ("valid", "erased")
        )
        assert set(entry["notices"]) <= NOTICES
    for error in (report["container"] or {"errors": []})["errors"]:
        assert error in REGISTRY
    assert set(report["limitations"]) <= LIMITATIONS
    return report


class Bench:
    """A scratch directory for the inputs of one test."""

    def __init__(self, root: pathlib.Path) -> None:
        self.root = root
        self._numbers = itertools.count(1)

    def path(self, name: str) -> pathlib.Path:
        return self.root / ("%d-%s" % (next(self._numbers), name))

    def context(self, contents: list[Any]) -> str:
        directory = self.path("context")
        directory.mkdir()
        for index, value in enumerate(contents):
            data = value if isinstance(value, bytes) else m.cj(value)
            (directory / ("%d.json" % index)).write_bytes(data)
        return str(directory)

    def policy(self, value: Any) -> str:
        path = self.path("policy.json")
        path.write_bytes(value if isinstance(value, bytes) else m.cj(value))
        return str(path)

    def run(
        self, kind: str, path: pathlib.Path | str, policy: Any, context: list[Any] | None = None
    ) -> dict[str, Any]:
        arguments = [kind, str(path), "--policy", self.policy(policy)]
        if context is not None:
            arguments += ["--context", self.context(context)]
        code, output, errors = command(*arguments)
        assert errors == "" and code in (0, 1), errors
        return _check_report(code, output)

    def record(self, value: Any, policy: Any, context: list[Any] | None = None) -> dict[str, Any]:
        path = self.path("record.json")
        path.write_bytes(value if isinstance(value, bytes) else m.cj(value))
        return self.run("record", path, policy, context)

    def error(self, value: Any, policy: Any, context: list[Any] | None = None) -> str | None:
        """The one error of a record target."""
        return self.record(value, policy, context)["records"][0]["error"]

    def box(self, box: m.Box, policy: Any, context: list[Any] | None = None) -> dict[str, Any]:
        """Verify as a directory and as a zip; both must agree apart from ``input``."""
        report = self.run("container", box.write(self.path("box")), policy, context)
        zipped = self.run("container", box.write_zip(self.path("box.zip")), policy, context)
        assert report["input"] == {"digest": None, "size": None}
        assert zipped["input"]["size"] is not None
        zipped["input"] = report["input"]
        assert zipped == report
        return report


def entry(report: dict[str, Any], record: dict[str, Any]) -> dict[str, Any]:
    """The report entry of a container record."""
    name = m.record_digest(record)
    return next(e for e in report["records"] if e["digest"] == name)
