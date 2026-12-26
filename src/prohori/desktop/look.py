# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""\"Has my PC been hacked?\" in the app: one look at a time, in the background, reading only."""

import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from prohori.reports import clean


def look() -> dict[str, Any]:
    """The look of ``prohori help-me``, with account names taken out. Takes up to a minute."""
    from prohori.cli.help_me import look_at_this_pc
    from prohori.endpoint.lookback.render import as_dict

    return as_dict(look_at_this_pc())


@dataclass
class Looks:
    make: Callable[[], dict[str, Any]] = look
    now: Callable[[], datetime] = datetime.now
    running: bool = False
    problem: str = ""
    found: dict[str, Any] | None = None
    when: str = ""
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def start(self) -> None:
        """Begin a look, unless one is going on."""
        with self._lock:
            if self.running:
                return
            self.running = True
            self.problem = ""
        threading.Thread(target=self._go, name="prohori-look", daemon=True).start()

    def _go(self) -> None:
        try:
            self.found = self.make()
            self.when = f"{self.now():%Y-%m-%d %H:%M}"
        except Exception as error:  # whatever a system's logs come up with: the app goes on
            self.problem = f"The look did not work: {type(error).__name__}."
        finally:
            self.running = False

    def view(self) -> dict[str, Any]:
        found = self.found or {}
        return {
            "running": self.running,
            "problem": self.problem,
            "when": self.when,
            "verdict": found.get("verdict", ""),
            "findings": [
                {
                    "verdict": f["verdict"],
                    "what": clean(f["what"]),
                    "advice": clean(f["advice"]),
                    "examples": [clean(e, 200) for e in f["examples"][:3]],
                }
                for f in found.get("findings", [])
            ],
        }
