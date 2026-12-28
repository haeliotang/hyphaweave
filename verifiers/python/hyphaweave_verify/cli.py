# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""The ``hyphaweave-verify`` command (``spec/weave-record-2.md`` §11.1).

The command line, the report and the exit codes are those of :mod:`.v2.cli`. The only
other requests are the single arguments ``--help`` and ``--version``.
"""

from __future__ import annotations

import sys
from typing import Sequence

from . import __version__
from .v2 import cli


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point; returns the process exit code."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments == ["--help"]:
        print(cli.USAGE)
        return 0
    if arguments == ["--version"]:
        print("%s %s (weave-record/2)" % (cli.PROGRAM, __version__))
        return 0
    return cli.main(arguments)


if __name__ == "__main__":  # pragma: no cover - exercised by python -m
    sys.exit(main())
