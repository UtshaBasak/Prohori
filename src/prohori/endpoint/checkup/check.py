# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What a check of ``prohori checkup`` is. The lists of the systems (:mod:`.checks`,
:mod:`.checks_linux`, :mod:`.checks_macos`) are made of these."""

from collections.abc import Callable
from dataclasses import dataclass

from prohori.endpoint.checkup.model import Area, Facts, Result, Risk, Status

#: (status, state, advice). An empty advice means the check's own ``fix`` text.
Outcome = tuple[Status, str, str]


@dataclass(frozen=True)
class Check:
    id: str
    area: Area
    title: str
    risk: Risk
    why: str
    fix: str
    evaluate: Callable[[Facts], Outcome]
    #: Registry values the check reads (gathered by the collector).
    registry: tuple[str, ...] = ()

    def run(self, facts: Facts) -> Result:
        try:
            status, state, advice = self.evaluate(facts)
        except (TypeError, ValueError, KeyError, AttributeError) as error:
            status, state, advice = Status.UNKNOWN, f"not understood ({type(error).__name__})", ""
        if status in {Status.WEAK, Status.AT_RISK} and not advice:
            advice = self.fix
        return Result(self.id, self.area, self.title, status, state, self.risk, self.why, advice)
