# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Measure ``prohori file check`` on the made-up files in ``tests/unit/endpoint/file_samples.py``.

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

    from prohori.endpoint.content.files import look

    made = samples()
    told = {id(s): look(s.name, s.data).serious for s in made}
    bad, good = [s for s in made if s.bad], [s for s in made if not s.bad]
    return {
        "bad": len(bad),
        "good": len(good),
        "found": sum(told[id(s)] for s in bad),
        "wrongly_told": sum(told[id(s)] for s in good),
        "missed": sorted(s.name for s in bad if not told[id(s)]),
    }


def main() -> int:
    results = evaluate()
    RESULTS.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"{results['found']} of {results['bad']} bad files told; wrote {RESULTS}")
    return 0


if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))
    raise SystemExit(main())
