# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What Windows Firewall turned away, from its log file (step 66b, ADR-0127).

When its logging is on (``prohori checkup`` tells), Windows Firewall writes a line for each blocked
packet. The lines about incoming ones become ``network.blocked`` events, so that a computer that
tries one port after another is seen, also without Sysmon.

- **Reading starts at the end of the file:** what was blocked before the service ran is old.
- **An event has the time it was read,** a second or two after the packet. The file's own time is
  the PC's local one, in whole seconds, and would sort behind events already evaluated.
- **A flood is not followed line by line.** When more is written between two looks than
  :data:`MAX_READ`, the middle is skipped and counted.
- **The file is replaced** when it is full; a file that became shorter is read from its start.
"""

import ipaddress
import itertools
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from prohori.schema import Event

LOG_SOURCE = "windows-firewall-log"
BLOCKED = "network.blocked"
#: Bytes read in one look (some 10,000 lines).
MAX_READ = 1024 * 1024
MAX_EVENTS = 2000


def parse_line(line: str) -> dict[str, Any] | None:
    """A blocked incoming TCP or UDP packet as event fields; ``None`` for any other line.

    ``date time action protocol src-ip dst-ip src-port dst-port size flags ... path``"""
    words = line.split()
    if len(words) < 17 or words[0].startswith("#"):
        return None
    if words[2] != "DROP" or words[3] not in {"TCP", "UDP"} or "RECEIVE" not in words[16:]:
        return None
    try:
        source, target = ipaddress.ip_address(words[4]), ipaddress.ip_address(words[5])
        port = int(words[7])
    except ValueError:
        return None
    if not 0 <= port <= 65535 or target.is_multicast or source.is_loopback:
        return None
    return {
        "source": {"ip": str(source)},
        "destination": {"ip": str(target), "port": port},
        "extra": {"transport": words[3].lower(), "logged": f"{words[0]} {words[1]}"},
    }


@dataclass
class BlockedLog:
    """Follows the firewall's log file."""

    path: Path
    clock: Callable[[], datetime]
    events: int = 0
    #: Bytes skipped in floods.
    skipped: int = 0
    note: str = "not looked at yet"
    _at: int | None = None
    _rest: bytes = b""
    _count: "itertools.count[int]" = field(default_factory=itertools.count)

    def poll(self) -> list[Event]:
        """The packets blocked since the last call; never raises."""
        try:
            size = self.path.stat().st_size
            if self._at is None:
                self._at, self.note = size, "reading"
                return []
            if size < self._at:
                self._at, self._rest = 0, b""
            if size - self._at > MAX_READ:
                self.skipped += size - self._at - MAX_READ
                self._at, self._rest = size - MAX_READ, b""
            with self.path.open("rb") as file:
                file.seek(self._at)
                data = file.read(MAX_READ)
        except FileNotFoundError:
            self.note = "Windows Firewall writes no log"
            self._at = 0  # a log that appears later is new from its start
            return []
        except OSError as error:
            self.note = f"could not be read ({error.strerror or type(error).__name__})"
            return []
        self.note = "reading"
        self._at += len(data)
        *lines, self._rest = (self._rest + data).split(b"\n")
        self._rest = self._rest[-4096:]
        found = (parse_line(line.decode("ascii", "replace")) for line in lines)
        made = [self._event(fields) for fields in found if fields is not None]
        self.events += len(made)
        return made[-MAX_EVENTS:]

    def _event(self, fields: dict[str, Any]) -> Event:
        now = self.clock()
        source, target = fields["source"]["ip"], fields["destination"]
        return Event.model_validate(
            {
                **fields,
                "id": f"evt-fw-{now:%Y%m%d%H%M%S%f}-{next(self._count)}",
                "timestamp": now,
                "log_source": LOG_SOURCE,
                "event": {"action": BLOCKED, "category": "network", "outcome": "failure"},
                "raw": f"blocked {source} -> {target['ip']}:{target['port']}",
            }
        )

    def status(self) -> dict[str, Any]:
        return {"state": self.note, "blocked": self.events, "skipped_bytes": self.skipped}
