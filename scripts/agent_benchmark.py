# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Measure the AI-agent guard on the corpus in ``tests/agent_corpus``.

The results go to ``results/agent_guard.json``; ``scripts/generate_results_table.py`` puts them in
``docs/AGENT_BENCHMARK.md``. Nothing in the corpus is run. A test checks that the file matches the
guard as it is (all but the times, which depend on the PC).

    uv run python scripts/agent_benchmark.py
"""

import json
import os
import platform
from datetime import UTC, datetime
from pathlib import Path

from prohori.endpoint.guard.benchmark import evaluate, latency
from prohori.version import __version__

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "tests" / "agent_corpus"
RESULTS = ROOT / "results" / "agent_guard.json"


def main() -> int:
    results = evaluate(CORPUS)
    results["latency"] = {
        **latency(CORPUS),
        "date": datetime.now(UTC).date().isoformat(),
        "prohori": __version__,
        "python": platform.python_version(),
        "system": platform.system(),
        "cpus": os.cpu_count(),
    }
    RESULTS.write_text(
        json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )
    for half, row in results["attacks"]["halves"].items():
        print(f"attacks, {half}: {row['stopped']} of {row['cases']} stopped")
    for half, row in results["normal"]["halves"].items():
        print(
            f"ordinary work, {half}: {row['asked']} asked, {row['refused']} refused of "
            f"{row['calls']}"
        )
    print(f"wrote {RESULTS}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
