#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0
"""Offline self-check of the weave-record/2 JSON Schemas (CI gate "Schema self-check").

The files under ``schemas/v2/`` are a closed list with their own ``$id`` base: exactly
the listed files, no duplicate members, Draft 2020-12 named and satisfied, every
``pattern`` compiles, and every ``$ref`` resolves to a sub-schema inside the set, with an
offline registry. The Python tests validate every input and report against the schemas.

    python tools/check_schemas.py

Exit code 0 means every check passed; anything else prints the problems found.
No network access, no wall clock, deterministic output.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from importlib import metadata
from pathlib import Path
from typing import Any, Iterator

try:
    from jsonschema import Draft202012Validator
    from referencing import Registry, Resource
    from referencing.jsonschema import DRAFT202012
except ImportError as exc:  # pragma: no cover - environment problem
    print(
        "schema-check: cannot import jsonschema/referencing (%s); "
        "run with ./.venv/bin/python tools/check_schemas.py" % (exc,),
        file=sys.stderr,
    )
    raise SystemExit(1)

PINNED_JSONSCHEMA = "4.23.0"

#: The weave-record/2 set: a closed list of its own (see check_v2_schemas).
V2_DIR = "v2"
V2_SCHEMA_BASE = "https://inceptless.com/hyphaweave/schemas/v2/"
V2_EXPECTED_SCHEMA_RELS = frozenset(
    {
        "attestation.json",
        "body-consent-granted.json",
        "body-consent-revoked.json",
        "body-erasure.json",
        "body-grant.json",
        "body-identity.json",
        "body-seal.json",
        "common.json",
        "envelope.json",
        "manifest.json",
        "policy.json",
        "report.json",
    }
)
#: Files other than schemas that may be in schemas/v2/.
V2_OTHER_FILES = frozenset({"README.md"})
DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"


class InputProblem(Exception):
    """A file could not be read/parsed as expected."""


def load_json_strict(path: Path) -> Any:
    """Load a JSON file, rejecting duplicate member names and invalid UTF-8."""

    def no_duplicate_members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        seen: set[str] = set()
        for key, _value in pairs:
            if key in seen:
                raise InputProblem(f"{path.name}: duplicate JSON member name {key!r}")
            seen.add(key)
        return dict(pairs)

    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise InputProblem(f"cannot read {path}: {exc}") from exc
    try:
        return json.loads(text, object_pairs_hook=no_duplicate_members)
    except InputProblem:
        raise
    except json.JSONDecodeError as exc:
        raise InputProblem(f"invalid JSON in {path}: {exc}") from exc


def _walk_refs(node: Any) -> Iterator[str]:
    """Yield every "$ref" string found anywhere in a schema document."""

    if isinstance(node, dict):
        for key, value in node.items():
            if key == "$ref" and isinstance(value, str):
                yield value
            else:
                yield from _walk_refs(value)
    elif isinstance(node, list):
        for item in node:
            yield from _walk_refs(item)


def _walk_patterns(node: Any) -> Iterator[str]:
    """Yield every "pattern" string found anywhere in a schema document."""

    if isinstance(node, dict):
        for key, value in node.items():
            if key == "pattern" and isinstance(value, str):
                yield value
            else:
                yield from _walk_patterns(value)
    elif isinstance(node, list):
        for item in node:
            yield from _walk_patterns(item)


def check_v2_schemas(directory: Path) -> tuple[list[str], dict[str, int]]:
    """Problems of the closed schema set under ``schemas/v2/``, and its counts."""

    stats = {"files": 0, "refs": 0}
    if not directory.is_dir():
        return [f"schemas directory not found: {directory}"], stats
    problems: list[str] = []
    docs: dict[str, dict[str, Any]] = {}
    for path in sorted(directory.rglob("*")):
        rel = path.relative_to(directory).as_posix()
        if path.is_symlink():
            problems.append(f"{V2_DIR}/{rel}: symbolic link")
            continue
        if path.is_dir() or rel in V2_OTHER_FILES or path.name == ".DS_Store":
            continue
        if rel not in V2_EXPECTED_SCHEMA_RELS:
            problems.append(
                f"unexpected file {V2_DIR}/{rel}; registered files are: "
                f"{', '.join(sorted(V2_EXPECTED_SCHEMA_RELS))}"
            )
            continue
        try:
            schema = load_json_strict(path)
        except InputProblem as exc:
            problems.append(f"{V2_DIR}/{rel}: {exc}")
            continue
        if not isinstance(schema, dict):
            problems.append(f"{V2_DIR}/{rel}: schema root must be a JSON object")
            continue
        docs[rel] = schema
        if schema.get("$schema") != DRAFT_2020_12:
            problems.append(f"{V2_DIR}/{rel}: $schema is not {DRAFT_2020_12!r}")
        if schema.get("$id") != V2_SCHEMA_BASE + rel:
            problems.append(
                f"{V2_DIR}/{rel}: $id is {schema.get('$id')!r}, "
                f"expected {V2_SCHEMA_BASE + rel!r}"
            )
        try:
            Draft202012Validator.check_schema(schema)
        except Exception as exc:  # jsonschema raises SchemaError
            problems.append(f"{V2_DIR}/{rel}: not a valid Draft 2020-12 schema: {exc}")
        for pattern in _walk_patterns(schema):
            try:
                re.compile(pattern)
            except re.error as exc:
                problems.append(f"{V2_DIR}/{rel}: pattern {pattern!r} does not compile: {exc}")
    for rel in sorted(V2_EXPECTED_SCHEMA_RELS.difference(docs)):
        problems.append(f"missing expected schema file {V2_DIR}/{rel}")
    stats["files"] = len(docs)
    if problems:
        # A partial registry would make every $ref result unreliable.
        return problems, stats

    # Only the files of this set: any other $ref fails.
    registry: Registry = Registry().with_resources(
        (V2_SCHEMA_BASE + rel, Resource.from_contents(schema, default_specification=DRAFT202012))
        for rel, schema in docs.items()
    )
    for rel, schema in sorted(docs.items()):
        resolver = registry.resolver(base_uri=V2_SCHEMA_BASE + rel)
        for ref in sorted(set(_walk_refs(schema))):
            stats["refs"] += 1
            try:
                target = resolver.lookup(ref).contents
            except Exception as exc:  # referencing raises several types
                problems.append(
                    f"{V2_DIR}/{rel}: $ref {ref!r} does not resolve inside schemas/{V2_DIR}/ "
                    f"({type(exc).__name__})"
                )
                continue
            if not isinstance(target, (dict, bool)):
                problems.append(f"{V2_DIR}/{rel}: $ref {ref!r} is not a schema")
    return problems, stats


def check_environment() -> tuple[list[str], tuple[str, str] | None]:
    problems: list[str] = []
    if sys.version_info < (3, 11):
        problems.append(
            f"Python >= 3.11 is required, found {sys.version.split()[0]}"
        )
    try:
        version = metadata.version("jsonschema")
    except metadata.PackageNotFoundError:
        problems.append(
            "jsonschema is not installed; run ./.venv/bin/python tools/check_schemas.py"
        )
        return problems, None
    if version != PINNED_JSONSCHEMA:
        problems.append(
            f"jsonschema {version} is installed but H0 pins {PINNED_JSONSCHEMA}; "
            "run ./.venv/bin/python tools/check_schemas.py"
        )
    referencing_version = metadata.version("referencing")
    if problems:
        return problems, None
    return problems, (version, referencing_version)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--schemas",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "schemas",
        help="schema directory (default: <repo>/schemas)",
    )
    args = parser.parse_args(argv)
    problems, environment = check_environment()
    if environment is None:
        for problem in problems:
            print(f"schema-check: {problem}", file=sys.stderr)
        print("FAILED: environment check failed", file=sys.stderr)
        return 1
    print(
        f"[schema-check] python {sys.version.split()[0]}, "
        f"jsonschema {environment[0]}, referencing {environment[1]}"
    )
    problems, stats = check_v2_schemas(args.schemas / V2_DIR)
    if problems:
        for problem in problems:
            print(f"[schema-check] PROBLEM schemas: {problem}", file=sys.stderr)
        print(f"FAILED: {len(problems)} schema problem(s)", file=sys.stderr)
        return 1
    print(
        f"[schema-check] schemas/{V2_DIR}: {stats['files']} files of the closed list, all "
        f"valid Draft 2020-12, {stats['refs']} $ref values resolved, $id base {V2_SCHEMA_BASE}"
    )
    print("OK: schema self-check passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
