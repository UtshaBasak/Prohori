# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Wrapping MCP server entries in the proxy (step 50b).

Claude Code reads MCP servers from ``mcpServers`` in a project's ``.mcp.json`` and in
``~/.claude.json`` (the user's own servers at the top, each project's under ``projects``). A
local (stdio) entry runs ``command`` with ``args``; wrapping makes it run the proxy instead,
with the server's own command after ``--``::

    {"command": "npx", "args": ["-y", "some-server"]}
    {"command": "<python>", "args": ["-m", "prohori.endpoint.mcp.run", "--name", "files",
                                     "--", "npx", "-y", "some-server"]}

Everything else in the entry (``env``, ``cwd``) is kept as it is. Remote servers (``http``,
``sse``) have no process to wrap and are listed as such. Only the ``mcpServers`` parts of the
file are read or changed; nothing is shown from ``env``, which often holds keys.
"""

import json
import shutil
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from prohori.endpoint import moving

MODULE = "prohori.endpoint.mcp.run"


@dataclass(frozen=True)
class Change:
    #: ``user`` or ``project <folder>`` for ``~/.claude.json``; ``project`` for ``.mcp.json``.
    scope: str
    server: str
    #: ``wrapped``, ``already wrapped``, ``remote (not wrapped)`` or ``not a server entry``.
    action: str


def is_wrapped(entry: dict[str, Any]) -> bool:
    args = entry.get("args")
    return isinstance(args, list) and MODULE in args


def wrap_entry(name: str, entry: dict[str, Any], python: str) -> dict[str, Any]:
    given = entry.get("args")
    args: list[Any] = given if isinstance(given, list) else []
    return {
        **entry,
        "command": python,
        "args": ["-P", "-m", MODULE, "--name", name, "--", str(entry["command"]), *map(str, args)],
    }


def unwrap_entry(entry: dict[str, Any]) -> dict[str, Any]:
    args = [str(a) for a in entry.get("args") or []]
    rest = args[args.index("--") + 1 :] if "--" in args else []
    if not rest:
        return entry
    return {**entry, "command": rest[0], "args": rest[1:]}


def _groups(document: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    top = document.get("mcpServers")
    if isinstance(top, dict):
        yield ("user" if "projects" in document else "project"), top
    projects = document.get("projects")
    for folder, project in (projects if isinstance(projects, dict) else {}).items():
        servers = project.get("mcpServers") if isinstance(project, dict) else None
        if isinstance(servers, dict):
            yield f"project {folder}", servers


def wrap_document(
    document: dict[str, Any], python: str, *, undo: bool = False
) -> tuple[dict[str, Any], list[Change]]:
    """The document with every local server wrapped (or, with ``undo``, unwrapped)."""
    changes: list[Change] = []
    for scope, servers in _groups(document):
        for name, entry in list(servers.items()):
            if not isinstance(entry, dict):
                changes.append(Change(scope, name, "not a server entry"))
            elif entry.get("type", "stdio") != "stdio" or "command" not in entry:
                changes.append(Change(scope, name, "remote (not wrapped)"))
            elif undo:
                done = is_wrapped(entry)
                servers[name] = unwrap_entry(entry) if done else entry
                changes.append(Change(scope, name, "unwrapped" if done else "not wrapped"))
            elif is_wrapped(entry):
                changes.append(Change(scope, name, "already wrapped"))
            else:
                servers[name] = wrap_entry(name, entry, python)
                changes.append(Change(scope, name, "wrapped"))
    return document, changes


def wrap_file(
    path: Path, python: str, *, write: bool = False, undo: bool = False
) -> tuple[list[Change], Path | None]:
    """Wrap the servers in ``path``; with ``write``, the file is rewritten after a backup copy
    (returned). Raises ``ValueError`` for a file that is not a JSON object."""
    document = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        msg = f"{path} is not a JSON object"
        raise ValueError(msg)
    document, changes = wrap_document(document, python, undo=undo)
    backup = None
    if write and any(c.action in {"wrapped", "unwrapped"} for c in changes):
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        backup = path.with_name(f"{path.name}.prohori-backup-{stamp}")
        shutil.copy2(path, backup)
        temp = path.with_name(f".{path.name}.prohori-tmp")
        temp.touch(mode=0o600)  # it may hold keys: never open to others, not even for a moment
        shutil.copymode(path, temp)
        temp.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        moving.replace(temp, path)
    return changes, backup
