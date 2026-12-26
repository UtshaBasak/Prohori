# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What a finished lab leads to: its rules, with their ATT&CK techniques and runbooks."""

from dataclasses import dataclass

from prohori.incidents.runbooks import load_guidance
from prohori.learn.evidence import builtin
from prohori.learn.model import Lab

MAX_ACTIONS = 3


@dataclass(frozen=True)
class RuleLesson:
    id: str
    title: str
    techniques: tuple[str, ...]
    #: The first steps of the rule's runbook.
    actions: tuple[str, ...]


def lesson(lab: Lab) -> list[RuleLesson]:
    rules = [r for r in builtin() if r.id in lab.rules]
    guidance = load_guidance(rules)
    return [
        RuleLesson(
            rule.id,
            rule.meta.title,
            tuple(
                t.removeprefix("attack.").upper()
                for t in rule.meta.attack_tags
                if t[7:9].strip("t").isdigit()
            ),
            guidance[rule.id].actions[:MAX_ACTIONS],
        )
        for rule in sorted(rules, key=lambda r: r.id)
    ]
