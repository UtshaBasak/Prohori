# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Entry point of the standalone ``prohori`` (built by ``scripts/build_app.py``).

Hooks for AI agents and the MCP proxy are written down as ``PYTHON -P -m prohori.…``. A standalone
program has no Python to name, so this one answers to those words itself, for Prohori's own parts
only: it is no way to run other code.
"""

import re
import runpy
import sys

OWN_PART = re.compile(r"prohori(?:\.[a-z_][a-z0-9_]*)*")


def main() -> None:
    rest = sys.argv[2:] if sys.argv[1:2] == ["-P"] else sys.argv[1:]
    if rest[:1] == ["-m"] and len(rest) > 1 and OWN_PART.fullmatch(rest[1]):
        sys.argv = [rest[1], *rest[2:]]
        runpy.run_module(sys.argv[0], run_name="__main__", alter_sys=True)
        return
    from prohori.cli import main as prohori

    prohori()


if __name__ == "__main__":
    main()
