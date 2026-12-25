# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Measure ``prohori file check`` and ``prohori mail check`` on the made-up files and mails in
``tests/unit/endpoint/file_samples.py`` and ``mail_samples.py``.

The counts go to ``results/file_check.json``; ``scripts/generate_results_table.py`` puts them in
``docs/ENDPOINT.md``. A test checks that the file matches the checker as it is.

    uv run python scripts/evaluate_files.py
"""

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results" / "file_check.json"


def evaluate() -> dict[str, Any]:
    from tests.unit.endpoint.file_samples import samples
    from tests.unit.endpoint.mail_samples import mail_samples

    from prohori.endpoint.content import files, mails

    return {
        "files": _score([(s.name, s.bad, files.look(s.name, s.data).serious) for s in samples()]),
        "mails": _score([(s.name, s.bad, mails.check(s.data).serious) for s in mail_samples()]),
    }


def _score(rows: list[tuple[str, bool, bool]]) -> dict[str, Any]:
    return {
        "bad": sum(bad for _name, bad, _told in rows),
        "good": sum(not bad for _name, bad, _told in rows),
        "found": sum(bad and told for _name, bad, told in rows),
        "wrongly_told": sum(told and not bad for _name, bad, told in rows),
        "missed": sorted(name for name, bad, told in rows if bad and not told),
    }


def main() -> int:
    results = evaluate()
    RESULTS.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8", newline="\n")
    for kind, row in results.items():
        print(
            f"{kind}: {row['found']} of {row['bad']} bad ones told, {row['wrongly_told']} wrongly"
        )
    return 0


if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))
    raise SystemExit(main())
