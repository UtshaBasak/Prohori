# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Commands a web page told somebody to paste into Windows (step 84a, ADR-0162).

A page says "to prove that you are human, press Windows+R, then Ctrl+V, then Enter". What lies in
the clipboard by then is a command that fetches a program and runs it. Windows keeps what was
typed into the Run window and into the address bar of Explorer, in the user's own registry. The
service looks there every few seconds and judges what is new.

Only a command that runs an interpreter **and** hides or fetches something is told and recorded.
What else is typed there is compared in memory and written down nowhere.
"""

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from prohori.schema import Event

ACTION = "prohori.run.pasted"
LOG_SOURCE = "prohori-run"
EVERY = timedelta(seconds=2)
MAX_SHOWN = 300
#: Programs of Windows that run what somebody else wrote.
_RUNS = re.compile(
    r"(?<![\w-])(?:powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|msiexec|certutil"
    r"|bitsadmin|curl|conhost|wt|forfiles|ssh)(?:\.exe)?(?![\w.-])",
    re.IGNORECASE,
)
#: Something is fetched, hidden or decoded, or the visible end is only a remark.
_ODD = re.compile(
    r"\bhttps?:|\\\\[\w.-]+[@\\]|\s[-/]e(?:nc?|ncodedcommand|c)?\s|\s[-/]w(?:indowstyle)?\s+(?:h|1)"
    r"|frombase64|downloadstring|invoke-|\biex\b|\biwr\b|\birm\b|\s#\s|\brem\s",
    re.IGNORECASE,
)


def is_suspicious(text: str) -> bool:
    return _RUNS.search(text) is not None and _ODD.search(text) is not None


@dataclass
class PasteWatch:
    #: What is in the Run window's list and the address bar's list now, by place and slot.
    read: Callable[[], Mapping[str, str]]
    clock: Callable[[], datetime]
    known: set[str] | None = None
    _last: datetime | None = None
    failed: int = 0
    told: int = 0
    _count: int = field(default=0)

    def poll(self, now: datetime) -> list[Event]:
        """The suspicious commands that are new since the last look; never raises."""
        if self._last is not None and now - self._last < EVERY:
            return []
        self._last = now
        try:
            texts = {text.strip() for text in self.read().values() if text.strip()}
        except OSError:
            self.failed += 1
            return []
        before, self.known = self.known, texts
        if before is None:  # what was typed before Prohori began
            return []
        return [self._event(text, now) for text in sorted(texts - before) if is_suspicious(text)]

    def _event(self, text: str, now: datetime) -> Event:
        self.told += 1
        shown = " ".join(text.split())[:MAX_SHOWN]
        return Event.model_validate(
            {
                "timestamp": now,
                "log_source": LOG_SOURCE,
                "event": {"action": ACTION, "category": "process", "outcome": "success"},
                "process": {"command_line": shown},
                "raw": f"{ACTION} {self.told} {now.isoformat()} {shown}",
            }
        )
