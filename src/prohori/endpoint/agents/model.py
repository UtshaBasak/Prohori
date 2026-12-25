# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What the AI setup checkup found (step 51a, ADR-0084).

- An :class:`Agent` is one AI agent or AI app found on the PC, with the configuration files
  that were looked at (:class:`ConfigFile`, each either checked or not checked, and why) and the
  MCP servers they start (:class:`McpServer`).
- A :class:`Finding` is one risky setting: what it is, where, why it matters, and what to do.
  Nothing in a finding holds a secret: a key found in a file is shown as ``[REDACTED:kind]``.
"""

import hashlib
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Risk(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


RISK_ORDER = {Risk.HIGH: 0, Risk.MEDIUM: 1, Risk.LOW: 2}


class Kind(StrEnum):
    """What kind of risky setting a finding is."""

    #: The agent acts without asking: a skip-permissions or auto-approve setting.
    AUTO_APPROVE = "auto-approve"
    #: An allow-list so broad it means "any shell command".
    BROAD_ALLOW = "broad-allow"
    #: An MCP server fetched from a package registry at its newest version on every start.
    UNPINNED_PACKAGE = "unpinned-package"
    #: An MCP server fetched from a web address or a git repository, not a registry.
    UNKNOWN_SOURCE = "unknown-source"
    #: A password, key or token written in plain text in a configuration file.
    PLAIN_SECRET = "plain-secret"  # noqa: S105 - a finding's kind
    #: Claude Code runs without Prohori's guard hook.
    NO_GUARD_HOOK = "no-guard-hook"
    #: Local MCP servers that do not run behind Prohori's MCP proxy.
    UNWRAPPED_MCP = "unwrapped-mcp"
    #: A local model server reachable from the network, not only from this PC.
    OPEN_MODEL_SERVER = "open-model-server"
    #: An instruction, memory or settings file other users of the PC may change.
    WRITABLE_BY_OTHERS = "writable-by-others"
    #: npm or pip installs packages in a way that lets a bad one act at once.
    CARELESS_INSTALL = "careless-install"


class FileStatus(StrEnum):
    CHECKED = "checked"
    #: Not read or not understood (broken, too large, a link, an unknown format): never guessed.
    NOT_CHECKED = "not checked"


@dataclass(frozen=True)
class ConfigFile:
    """One configuration file that was looked at."""

    agent: str
    path: str
    #: What it holds: ``settings``, ``mcp``, ``instructions`` ...
    role: str
    status: FileStatus
    #: Why it was not checked ("not valid JSON: line 3, column 5"); empty when checked.
    reason: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "agent": self.agent,
            "path": self.path,
            "role": self.role,
            "status": self.status.value,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class McpServer:
    """One MCP server entry in an agent's configuration."""

    agent: str
    path: str
    name: str
    #: ``stdio`` (a local program), ``http`` or ``sse`` (a remote address).
    transport: str
    #: The program and its arguments, with secrets redacted (empty for remote servers).
    command: str = ""
    #: The package it runs (``@scope/name@1.2.3``), when started by ``npx``, ``uvx`` and the like.
    package: str = ""
    wrapped: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "agent": self.agent,
            "path": self.path,
            "name": self.name,
            "transport": self.transport,
            "command": self.command,
            "package": self.package,
            "wrapped": self.wrapped,
        }


@dataclass(frozen=True)
class Change:
    """One value a fix changes in a file's text, or one entry it takes out of a list."""

    pointer: tuple[str | int, ...]
    old: Any
    #: The careful value; ``None`` takes ``old`` out of the list at ``pointer``.
    new: Any = None

    def as_dict(self) -> dict[str, Any]:
        row = {"pointer": list(self.pointer), "old": self.old}
        return {"op": "drop", **row} if self.new is None else {"op": "put", **row, "new": self.new}


@dataclass(frozen=True)
class Finding:
    """One risky setting, with why it matters and what to do."""

    kind: Kind
    agent: str
    risk: Risk
    title: str
    #: The file it is in (empty for a finding about a running program).
    path: str
    #: Where in the file: ``permissions.defaultMode``, ``mcpServers.github.env.GITHUB_TOKEN``.
    where: str
    #: What is set there, with any secret redacted.
    detail: str
    why: str
    fix: str
    #: A Prohori command that does the fix today, if there is one.
    command: str = ""
    #: The fix ``prohori agents fix`` can make (``hook``, ``wrap``, ``pin``, ``loopback``,
    #: ``credential``, ``ask``, ``narrow``, ``private``, ``install``), or empty when there is only
    #: advice.
    fix_kind: str = ""
    #: Where that fix changes things: a path of keys in the file, or a registry value.
    target: tuple[str | int, ...] = ()
    #: What the fixes ``ask`` and ``narrow`` change in the text of the file.
    changes: tuple[Change, ...] = ()

    @property
    def id(self) -> str:
        """A short id that stays the same from run to run while the setting stays."""
        key = "\0".join((self.kind.value, self.agent, self.path.casefold(), self.where))
        return hashlib.sha256(key.encode("utf-8")).hexdigest()[:10]

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind.value,
            "agent": self.agent,
            "risk": self.risk.value,
            "title": self.title,
            "path": self.path,
            "where": self.where,
            "detail": self.detail,
            "why": self.why,
            "fix": self.fix,
            "command": self.command,
            "fix_kind": self.fix_kind or None,
        }


@dataclass(frozen=True)
class Agent:
    """One AI agent or AI app found on the PC."""

    id: str
    name: str
    #: What shows it is there: a program, a folder, an extension.
    evidence: tuple[str, ...]
    files: tuple[ConfigFile, ...] = ()
    servers: tuple[McpServer, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "evidence": list(self.evidence),
            "files": [f.as_dict() for f in self.files],
            "mcp_servers": [s.as_dict() for s in self.servers],
        }


@dataclass(frozen=True)
class Inventory:
    """Everything the checkup found."""

    agents: tuple[Agent, ...]
    findings: tuple[Finding, ...]
    #: What could not be looked at all, and why ("listening ports: psutil is not installed").
    not_checked: tuple[str, ...] = field(default=())

    def ordered(self) -> list[Finding]:
        """The findings, most important first, then by agent and file."""
        return sorted(self.findings, key=lambda f: (RISK_ORDER[f.risk], f.agent, f.path, f.where))

    def as_dict(self) -> dict[str, Any]:
        counts = {risk.value: sum(f.risk is risk for f in self.findings) for risk in Risk}
        return {
            "agents": [a.as_dict() for a in self.agents],
            "findings": [f.as_dict() for f in self.ordered()],
            "summary": {"agents": len(self.agents), "findings": counts},
            "not_checked": list(self.not_checked),
        }
