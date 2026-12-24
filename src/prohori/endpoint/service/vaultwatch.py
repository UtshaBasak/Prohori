# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The service fills the vault every few hours (step 64c, ADR-0123).

Nothing is copied until the policy names folders. When most of the known files are gone or
different at once, that is recorded and raised as PRH-RANSOM-004, and the copies made before stay.
"""

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, ClassVar

from prohori.endpoint.service.looks import Looks
from prohori.endpoint.vault import Run, Settings, Vault
from prohori.schema import Event

RECORD_KIND = "vault"
ACTION = "prohori.vault.mass_change"
#: After a start: the user's programs open first.
FIRST_DELAY = timedelta(minutes=10)


@dataclass
class Reading:
    run: Run | None = None
    error: str = ""
    #: How many files of the run were read back and found good, and how many were not.
    tested: int = 0
    damaged: int = 0


@dataclass
class VaultWatch(Looks[Reading]):
    what: ClassVar[str] = "your folders for the vault"
    thread_name: ClassVar[str] = "prohori-vault"

    def _failed(self, error: str) -> Reading:
        return Reading(error=error)

    def load(self, records: Iterable[dict[str, Any]]) -> None:
        """The newest record of earlier service runs."""
        for entry in records:
            if entry.get("kind") == RECORD_KIND and isinstance(entry.get("data"), dict):
                self.latest = {"time": entry.get("time"), **entry["data"]}

    def _finish(self, trigger: str, reading: Reading) -> None:
        if reading.run is None and not reading.error:  # no folder is named
            self.last_look = self.clock()
            return
        if reading.run is None:
            self._record_error(trigger, reading.error)
            return
        self.last_look = self.clock()
        data = {"trigger": trigger, **reading.run.summary()}
        data |= {"tested": reading.tested, "damaged": reading.damaged}
        self.latest = {"time": self.record(data), **data}
        if reading.run.mass_change:
            self.feed([_event(reading.run, self.last_look)])

    def status(self) -> dict[str, Any]:
        return {"running": self.running, **(self.latest or {})}


def reader(vault: Vault, settings: Callable[[], Settings]) -> Callable[[], Reading]:
    def read() -> Reading:
        chosen = settings()
        if not chosen.folders:
            return Reading()
        run = vault.back_up(chosen)
        good, damaged = vault.test(run.id)
        return Reading(run, tested=good, damaged=len(damaged))

    return read


def _event(run: Run, now: datetime) -> Event:
    return Event.model_validate(
        {
            "id": f"evt-vault-{run.id}",
            "timestamp": now,
            "log_source": "prohori",
            "event": {"action": ACTION, "category": "file", "outcome": "success"},
            "extra": {"vault_run": run.id, "files": len(run.files)},
            "raw": f"{ACTION} {run.id}",
        }
    )
