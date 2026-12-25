# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What each user approved for each MCP server, out of reach of their programs (step 90a).

The MCP proxy runs as the user, and so does everything that could want to change its pins. So the
proxy gives the service a fingerprint of them, once: later the service only repeats it. A new one
needs administrator rights, which is what ``prohori mcp approve`` asks for.

The names of the servers stay with the user; the service knows them by a hash.
"""

import contextlib
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from prohori.endpoint import moving

#: More servers than this one user has not; a program must not fill the disk with made-up ones.
MAX_SERVERS = 300
_SHA = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class Seal:
    tools: str = ""
    instructions: str = ""


def problem(args: dict[str, Any]) -> str | None:
    """Why a request is not one about a seal, or ``None``."""
    if set(args) != {"server", "tools", "instructions"}:
        return "a seal names the server, its tools and its instructions"
    values = [args["server"], *(v for v in (args["tools"], args["instructions"]) if v != "")]
    if not all(isinstance(v, str) and _SHA.fullmatch(v) for v in values):
        return "a seal holds SHA-256 values only"
    return None


class McpSeals:
    """``file`` lies in the service's own folder; without one the seals last as long as it runs."""

    def __init__(self, file: Path | None = None) -> None:
        self.file = file
        self._seals: dict[str, dict[str, Seal]] = {}
        if file is not None:
            with contextlib.suppress(OSError, ValueError, TypeError, AttributeError):
                data = json.loads(file.read_text(encoding="utf-8"))
                self._seals = {
                    user: {server: Seal(**seal) for server, seal in servers.items()}
                    for user, servers in data.items()
                }

    def ask(self, user: str, server: str, given: Seal) -> tuple[Seal, bool]:
        """The seal in force, and whether it was only now set. What is set stays; a part that was
        empty so far is taken from ``given``."""
        servers = self._seals.setdefault(user, {})
        known = servers.get(server, Seal())
        merged = Seal(known.tools or given.tools, known.instructions or given.instructions)
        if merged == known or (server not in servers and len(servers) >= MAX_SERVERS):
            return known, False
        servers[server] = merged
        self._save()
        return merged, True

    def full(self, user: str, server: str) -> bool:
        """Whether nothing is kept for this server because too many others are."""
        servers = self._seals.get(user, {})
        return server not in servers and len(servers) >= MAX_SERVERS

    def replace(self, user: str, server: str, seal: Seal) -> None:
        self._seals.setdefault(user, {})[server] = seal
        self._save()

    def _save(self) -> None:
        if self.file is None:
            return
        data = {
            user: {server: asdict(seal) for server, seal in servers.items()}
            for user, servers in self._seals.items()
        }
        self.file.parent.mkdir(parents=True, exist_ok=True)
        fresh = self.file.with_suffix(".new")
        fresh.write_text(json.dumps(data, indent=1), encoding="utf-8")
        moving.replace(fresh, self.file)
