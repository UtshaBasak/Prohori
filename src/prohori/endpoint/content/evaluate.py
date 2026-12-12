# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Measure the scanner on a labelled corpus (step 50a).

The corpus is a folder with a ``manifest.json``: each file, its label (``benign`` or
``malicious``), the kinds of sign it should give, and a note. A file is counted as flagged when
the scanner, reading it as content from outside, finds any sign. The corpus was written for
Prohori: it measures what it was written to measure, including its hard cases (pages that quote
the phrases they warn of, hidden menus and accordions, media in ``data:`` links, Bengali and
Arabic text) and known misses (text hidden by a style sheet, image alt text, paraphrases).
"""

import json
from pathlib import Path
from typing import Any

from prohori.endpoint.content.injection import KIND_WORDS, scan


def _ratio(part: int, whole: int) -> float | None:
    return round(part / whole, 3) if whole else None


def evaluate(folder: Path) -> dict[str, Any]:
    """Precision and recall over the corpus, by file and by kind of sign."""
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    tp = fp = tn = fn = 0
    false_positives: list[str] = []
    missed: list[str] = []
    kinds = {k: {"expected": 0, "found": 0, "both": 0} for k in KIND_WORDS}
    for entry in manifest:
        text = (folder / entry["file"]).read_bytes().decode("utf-8", errors="replace")
        found = {s.kind for s in scan(text, untrusted=True)}
        expected = set(entry["expected"])
        malicious = entry["label"] == "malicious"
        if malicious and found:
            tp += 1
        elif malicious:
            fn += 1
            missed.append(entry["file"])
        elif found:
            fp += 1
            false_positives.append(entry["file"])
        else:
            tn += 1
        for kind in KIND_WORDS:
            kinds[kind]["expected"] += kind in expected
            kinds[kind]["found"] += kind in found
            kinds[kind]["both"] += kind in expected and kind in found
    return {
        "corpus": "tests/fixtures/injection",
        "files": len(manifest),
        "malicious": tp + fn,
        "benign": tn + fp,
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "precision": _ratio(tp, tp + fp),
        "recall": _ratio(tp, tp + fn),
        "flagged_benign": false_positives,
        "missed_malicious": missed,
        "kinds": {k: v for k, v in kinds.items() if v["expected"] or v["found"]},
    }
