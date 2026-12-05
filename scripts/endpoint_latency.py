# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Measure event-to-decision time on the low-latency endpoint path.

A FakeOS machine runs Word, which starts ``cmd.exe`` again and again; each start is one event
that the single-event rule PRH-PROC-002 (an Office application starting a shell) alerts on.
For each event the time is measured from handing it to the path until its alert and policy
decision are back, with every built-in rule loaded (the cost grows with the number of rules).
Making the event (the sensor's part of the budget) is not counted. The first ``--warmup``
events are not counted either.

The percentiles, with the machine they were measured on, go to
``results/endpoint_latency.json``; ``scripts/generate_results_table.py`` puts them in
``docs/ENDPOINT.md``. The target is a 95th percentile under 50 ms (ADR-0062).

    uv run python scripts/endpoint_latency.py [--events 2000]
"""

import argparse
import json
import math
import os
import platform
import statistics
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from prohori.endpoint.os import FakeOS
from prohori.endpoint.pipeline import EndpointPath
from prohori.endpoint.scenario import builtin
from prohori.version import __version__

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results" / "endpoint_latency.json"
TARGET_P95_MS = 50.0
RULE = "PRH-PROC-002"
WORD = "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"
SHELL = "C:\\Windows\\System32\\cmd.exe"


def percentile(values: list[float], share: float) -> float:
    """The ``share`` percentile (0-1) by the nearest-rank method."""
    ordered = sorted(values)
    rank = max(1, min(len(ordered), math.ceil(share * len(ordered))))
    return ordered[rank - 1]


def measure(events: int, warmup: int) -> dict[str, Any]:
    machine = FakeOS()
    rules = builtin()
    path = EndpointPath(machine, rules)
    word = machine.start_process(WORD)
    path.feed(machine.take_events())
    timings: list[float] = []
    for index in range(warmup + events):
        machine.advance(milliseconds=5)
        shell = machine.start_process(
            SHELL, parent=word.pid, command_line=f"cmd.exe /c echo {index}"
        )
        batch = machine.take_events()
        started = time.perf_counter()
        responses = path.feed(batch)
        elapsed = time.perf_counter() - started
        if [r.alert.detector_id for r in responses] != [RULE]:
            msg = f"event {index}: expected one {RULE} alert, got {responses}"
            raise RuntimeError(msg)
        if index >= warmup:
            timings.append(elapsed * 1000)
        machine.end_process(shell.pid)
        path.feed(machine.take_events())
    counts = path.counts
    if counts.lost:
        msg = f"{counts.lost} event(s) were not evaluated"
        raise RuntimeError(msg)
    return {
        "events": events,
        "warmup": warmup,
        "rules": len(rules),
        "rule": RULE,
        "p50_ms": round(percentile(timings, 0.50), 3),
        "p95_ms": round(percentile(timings, 0.95), 3),
        "p99_ms": round(percentile(timings, 0.99), 3),
        "max_ms": round(max(timings), 3),
        "mean_ms": round(statistics.fmean(timings), 3),
        "target_p95_ms": TARGET_P95_MS,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--events", type=int, default=2000, help="events measured (default 2000)")
    parser.add_argument("--warmup", type=int, default=200, help="events not counted (default 200)")
    parser.add_argument("--out", type=Path, default=RESULTS, help="results file")
    args = parser.parse_args(argv)
    if args.events < 1 or args.warmup < 0:
        parser.error("--events must be at least 1 and --warmup at least 0")
    result = measure(args.events, args.warmup)
    result["date"] = datetime.now(UTC).date().isoformat()
    result["machine"] = {
        "prohori": __version__,
        "system": f"{platform.system()} {platform.release()}",
        "machine": platform.machine(),
        "processor": platform.processor() or "unknown",
        "cpus": os.cpu_count(),
        "python": platform.python_version(),
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(
        f"p50 {result['p50_ms']} ms, p95 {result['p95_ms']} ms, p99 {result['p99_ms']} ms "
        f"over {args.events} events ({result['rules']} rules); written to {args.out}"
    )
    return 0 if result["p95_ms"] < TARGET_P95_MS else 1


if __name__ == "__main__":
    sys.exit(main())
