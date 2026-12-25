# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Pins that the user's programs cannot change unnoticed (step 90a).

The pin records lie in the user's home folder, where every program of the user can write, the MCP
server itself included. When the Prohori service runs, it keeps a fingerprint of them
(:mod:`prohori.endpoint.service.mcpseals`). Records that do not fit it any more are not believed:
the server is suspended until the user approves it, which then needs administrator rights.

Without the service the records are used as they are.
"""

import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from prohori.endpoint.mcp.pins import PinStore, Server, tool_hash

CHANGED = "the record of what you approved was changed by a program"
FULL = "the service keeps the approvals of 300 servers already, so this one needs yours"
COMMAND = "mcp_seal"
#: The service is asked again about a record that does not fit at most this often.
ASK_AGAIN_SECONDS = 1.0
#: The service's answer, or ``None`` when it does not run.
Ask = Callable[[dict[str, str]], dict[str, Any] | None]


@dataclass(frozen=True)
class Print:
    """The fingerprint of one server's record; an empty part is not known yet."""

    tools: str = ""
    instructions: str = ""


def server_key(name: str) -> str:
    return tool_hash(name)


def print_of(entry: Server | None) -> Print:
    if entry is None:
        return Print()
    tools = {name: tool_hash(tool) for name, tool in entry.tools.items()}
    return Print(tool_hash(tools) if entry.by else "", entry.instructions)


def ask_service(args: dict[str, str]) -> dict[str, Any] | None:
    """Asks the installed service; never raises, since a proxy without a service must run."""
    try:
        from prohori.endpoint.service import connect

        client = connect()
        answer = client.send(COMMAND, **args) if client is not None else None
    except Exception:
        return None
    return answer.result if answer is not None and answer.ok else None


class SealedPins(PinStore):
    """The pin records, compared with the service's fingerprints."""

    def __init__(self, root: Path | None = None, ask: Ask = ask_service) -> None:
        super().__init__(root)
        self._ask = ask
        self._seals: dict[str, Print] = {}
        self._asked: dict[str, float] = {}
        #: Servers the service has no place left for.
        self._full: set[str] = set()
        #: Who the service takes the caller for, once it answered.
        self.user = ""

    def _seal(self, name: str, given: Print) -> Print | None:
        answer = self._ask(
            {"server": server_key(name), "tools": given.tools, "instructions": given.instructions}
        )
        if answer is None:
            return None
        self.user = str(answer.get("user") or "")
        (self._full.add if answer.get("full") else self._full.discard)(name)
        return Print(str(answer.get("tools") or ""), str(answer.get("instructions") or ""))

    def kept(self, name: str) -> Print | None:
        """The fingerprint the service has now."""
        return self._seal(name, Print())

    def settled(self, name: str) -> None:
        """What is on file now was just pinned: the service takes the parts it does not know."""
        found = self._seal(name, print_of(super().server(name)))
        if found is not None:
            self._seals[name] = found

    def server(self, name: str) -> Server | None:
        entry = super().server(name)
        if name not in self._seals:
            if name not in self._asked:
                self._asked[name] = time.monotonic()
                self.settled(name)
            if name not in self._seals:
                return entry  # no service
        if self._fits(name, entry):
            return entry
        if time.monotonic() - self._asked.get(name, 0.0) > ASK_AGAIN_SECONDS:
            self._asked[name] = time.monotonic()
            self.settled(name)  # approved meanwhile, perhaps
            if self._fits(name, entry):
                return entry
        base = entry if entry is not None else Server(name=name)
        return replace(base, suspended=FULL if name in self._full else CHANGED)

    def _fits(self, name: str, entry: Server | None) -> bool:
        if name in self._full:
            return entry is None or not entry.by  # nothing is approved yet: nothing to protect
        seal, now = self._seals[name], print_of(entry)
        return all(
            not kept or kept == found
            for kept, found in ((seal.tools, now.tools), (seal.instructions, now.instructions))
        )
