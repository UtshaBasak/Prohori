# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Derive PRH-AUTH-012's threshold, then score it once on fresh held-out runs (ADR-0055).

``derive`` reads the default variants only (seeds 1 to 5): the most accounts with a benign
failure that no success follows, per log and hour, when a share of the users who mistype give
up. It writes the ``derivation`` section of ``results/unrecovered_eval.json``. ``score`` runs
once, after the rule and the derivation are committed: password spraying in ``heldout2``,
seeds 6 to 10 (never generated before), and false alerts on the default variants. It refuses to
run when the rule's threshold is not the derived one, and never replaces earlier scores.

    uv run python scripts/evaluate_unrecovered.py derive
    uv run python scripts/evaluate_unrecovered.py score
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from prohori.rules import CompiledRule, builtin_rules_dir, load_rules
from prohori.simulate import ADDRESS_MODEL
from prohori.simulate.unrecovered_eval import (
    ABANDONMENT,
    CAVEAT,
    DERIVATION_SEEDS,
    FRESH_SEEDS,
    RESULTS_FORMAT,
    RULE_ID,
    STATED_ABANDONMENT,
    derive,
    false_alerts,
    score,
)

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results" / "unrecovered_eval.json"


def rule() -> CompiledRule:
    rules = [r.rule for r in load_rules([builtin_rules_dir()]) if r.rule is not None]
    return next(r for r in rules if r.id == RULE_ID)


def threshold_of(compiled: CompiledRule) -> int:
    if compiled.aggregate is None:  # pragma: no cover - the rule file has one
        raise SystemExit(f"{RULE_ID} has no aggregate")
    return compiled.aggregate.distincts[0].gte


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("phase", choices=("derive", "score"))
    parser.add_argument("--out", type=Path, default=RESULTS)
    args = parser.parse_args(argv)
    previous: dict[str, Any] = (
        json.loads(args.out.read_text(encoding="utf-8")) if args.out.exists() else {}
    )
    compiled = rule()
    if args.phase == "derive":
        if "fresh" in previous:
            print("the fresh runs are scored already; the derivation is frozen", file=sys.stderr)
            return 1
        derivation = derive()
        results = {
            "format": RESULTS_FORMAT,
            "rule": RULE_ID,
            "addresses": ADDRESS_MODEL,
            "derivation": derivation,
            "caveat": CAVEAT,
        }
        print(f"threshold {derivation['threshold']} (rule file: {threshold_of(compiled)})")
    else:
        if "fresh" in previous:
            print("the fresh runs are scored once and never again", file=sys.stderr)
            return 1
        derived: dict[str, Any] | None = previous.get("derivation")
        if derived is None or derived["threshold"] != threshold_of(compiled):
            print("derive first and commit the rule with the derived threshold", file=sys.stderr)
            return 1
        rules = [compiled]
        spraying = score(rules, "password-spraying", "heldout2", FRESH_SEEDS)
        results = {
            **previous,
            "fresh": {
                "seeds": list(FRESH_SEEDS),
                "heldout2_password_spraying": spraying,
                "default_false_alerts": {
                    f"{share:g}": false_alerts(rules, FRESH_SEEDS, share) for share in ABANDONMENT
                },
            },
            "derivation_seeds_false_alerts": {
                f"{share:g}": false_alerts(rules, DERIVATION_SEEDS, share) for share in ABANDONMENT
            },
        }
        caught = len(spraying["caught_in_seeds"])
        print(f"heldout2 password spraying, seeds 6-10: caught in {caught} of 5 runs")
    args.out.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"stated abandonment {STATED_ABANDONMENT:g}; wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
