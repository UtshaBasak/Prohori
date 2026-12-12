# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Measure the hidden-instruction scanner on the labelled corpus in ``tests/fixtures/injection``.

The counts go to ``results/injection_eval.json``; ``scripts/generate_results_table.py`` puts
them in ``docs/ENDPOINT.md``. A test checks that the file matches the scanner as it is.

    uv run python scripts/evaluate_injection.py
"""

import json
from pathlib import Path

from prohori.endpoint.content.evaluate import evaluate

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "tests" / "fixtures" / "injection"
RESULTS = ROOT / "results" / "injection_eval.json"


def main() -> int:
    results = evaluate(CORPUS)
    RESULTS.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(
        f"{results['files']} files: precision {results['precision']}, recall "
        f"{results['recall']}; wrote {RESULTS}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
