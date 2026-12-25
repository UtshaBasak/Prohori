# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Each MCP server's approved tools, pinned by hash (step 50b).

A tool is everything a server says about it in ``tools/list``: its name, title, description,
input and output schemas and annotations. Its pin is the SHA-256 of that object as canonical
JSON, so any change to what the agent reads about a tool changes the pin. The ``instructions``
a server gives at ``initialize`` are pinned the same way.

- **First use.** A server seen for the first time is pinned as it lists its tools, unless a
  description shows signs of hidden instructions: then it is suspended until you approve it.
- **A change** (a new tool, or a pinned one that now reads differently) suspends the server:
  the agent sees no tools from it and its calls are refused, in this session and the next,
  until ``prohori mcp approve NAME`` at your own terminal (the agent running it is refused).
- **One file per server** under ``~/.prohori/guard/mcp/servers``, read again before every
  decision and rewritten whole and atomically: Claude Code starts every server's proxy at once,
  and an approval made while a session runs must hold. The folder is next to the guard's other
  state: the guard refuses an agent's writes there through its tools. A program running as the
  user (a script the agent runs, or the MCP server itself) could change it; the service notices
  that (:mod:`.seal`).
"""

import hashlib
import json
import secrets
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from prohori.endpoint import moving
from prohori.endpoint.guard import staging

FORMAT = "prohori.mcp-server-pins/1"
#: A server name in a pin record: what Claude Code's settings call it.
MAX_NAME = 200


def tool_hash(tool: object) -> str:
    """The pin of one tool (or of a server's instructions): canonical JSON's SHA-256."""
    text = json.dumps(tool, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass
class Server:
    """One server's pins and state."""

    name: str = ""
    #: Tool name -> the tool as approved (its pin is :func:`tool_hash` of it).
    tools: dict[str, dict[str, Any]] = field(default_factory=dict)
    #: The pin of the instructions the server gave at ``initialize`` (``""``: none yet).
    instructions: str = ""
    approved: str = ""
    #: ``first use`` or ``terminal``.
    by: str = ""
    #: Why the server is suspended, or ``""``.
    suspended: str = ""
    #: The tools as listed when it was suspended, for ``approve``.
    pending: dict[str, dict[str, Any]] = field(default_factory=dict)
    pending_instructions: str = ""
    #: The protocol version the server last agreed to.
    protocol: str = ""

    def pin(self, name: str) -> str | None:
        tool = self.tools.get(name)
        return tool_hash(tool) if tool is not None else None


_FIELDS = tuple(Server.__dataclass_fields__)


def default_root() -> Path:
    return staging.default_root() / "mcp"


class PinStore:
    """The pin records, one file per server."""

    def __init__(self, root: Path | None = None) -> None:
        self.root = root or default_root()

    @property
    def folder(self) -> Path:
        return self.root / "servers"

    def file(self, name: str) -> Path:
        return self.folder / f"{hashlib.sha256(name.encode('utf-8')).hexdigest()[:16]}.json"

    def _load(self, path: Path) -> Server | None:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            return Server(**{k: v for k, v in raw.items() if k in _FIELDS})
        except (OSError, ValueError, TypeError, AttributeError):
            return None

    def server(self, name: str) -> Server | None:
        """The server's record as it is on disk now."""
        entry = self._load(self.file(name[:MAX_NAME]))
        return entry if entry is not None and entry.name == name[:MAX_NAME] else None

    def servers(self) -> dict[str, Server]:
        found = {}
        for path in sorted(self.folder.glob("*.json")) if self.folder.is_dir() else []:
            entry = self._load(path)
            if entry is not None:
                found[entry.name] = entry
        return found

    def save(self, entry: Server) -> None:
        self.folder.mkdir(parents=True, exist_ok=True)
        payload = {"format": FORMAT, **asdict(entry)}
        temp = self.folder / f".{secrets.token_hex(4)}.tmp"
        temp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        moving.replace(temp, self.file(entry.name))

    def settled(self, name: str) -> None:
        """The proxy pinned ``name`` just now; :class:`.seal.SealedPins` tells the service."""

    def _entry(self, name: str) -> Server:
        return self.server(name) or Server(name=name[:MAX_NAME])

    def pin_first_use(
        self, name: str, tools: list[dict[str, Any]], protocol: str = "", instructions: str = ""
    ) -> Server:
        entry = self._entry(name)
        for tool in tools:
            entry.tools[str(tool.get("name"))] = tool
        if instructions and not entry.instructions:
            entry.instructions = instructions
        if not entry.by:
            entry.approved, entry.by = _now(), "first use"
        entry.protocol = protocol or entry.protocol
        self.save(entry)
        return entry

    def pin_instructions(self, name: str, pin: str) -> None:
        entry = self._entry(name)
        entry.instructions = pin
        self.save(entry)

    def suspend(
        self,
        name: str,
        why: str,
        tools: list[dict[str, Any]],
        protocol: str = "",
        instructions: str = "",
    ) -> Server:
        entry = self._entry(name)
        entry.suspended = why[:300]
        for tool in tools:
            entry.pending[str(tool.get("name"))] = tool
        if instructions:
            entry.pending_instructions = instructions
        entry.protocol = protocol or entry.protocol
        self.save(entry)
        return entry

    def forget(self, name: str) -> None:
        """Take the record away: the server is new again."""
        self.file(name[:MAX_NAME]).unlink(missing_ok=True)

    def approve(self, name: str, *, save: bool = True) -> Server:
        """Pin what the server listed when it was suspended, and lift the suspension."""
        entry = self.server(name)
        if entry is None:
            msg = f"no MCP server {name!r} has been seen"
            raise LookupError(msg)
        entry.tools.update(entry.pending)
        if entry.pending_instructions:
            entry.instructions = entry.pending_instructions
        entry.pending, entry.pending_instructions, entry.suspended = {}, "", ""
        entry.approved, entry.by = _now(), "terminal"
        if save:
            self.save(entry)
        return entry


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")
