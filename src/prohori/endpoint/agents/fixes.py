# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Fixes for what the AI setup checkup finds, each recorded so it can be undone (step 51b,
ADR-0085).

A fix runs as the user, on the user's own files and environment, never through the service:
a process running as SYSTEM writing into folders the user can write is how links are abused.
It is written to a journal **before** it is made, in the response engine's format
(:mod:`prohori.endpoint.response.journal`: an ``action`` record with ``phase: intent`` and its
undo, then ``done`` or ``failed``; an undo the same way with ``undo`` records), kept in an audit
log in ``~/.prohori/agents/journal``.

The fixes:

- ``hook``: add Prohori's guard hooks to ``~/.claude/settings.json``.
- ``wrap``: run a settings file's local MCP servers behind Prohori's MCP proxy.
- ``pin``: replace an MCP server's unpinned package with an exact version.
- ``loopback``: make ``OLLAMA_HOST`` in the user's environment listen on this PC only.
- ``credential``: move a key into the credential store (:mod:`.credentials`).
- ``ask``: have the agent ask again, where approval was switched off (step 89b).
- ``narrow``: take entries that allow anything out of an allow-list.
- ``private``: take away other users' right to change an agent's files.
- ``install``: have npm or pip install with care (:mod:`.installers`).

``hook``, ``wrap`` and ``credential`` read a strict JSON file and write it again; comments would be
lost, so other files get advice only. ``pin``, ``ask`` and ``narrow`` change the one value in the
text (:mod:`.textedit`), in JSON with comments, TOML and YAML as well. Each change is recorded as
the keys it touches, with the value before and after (never a secret: a pin's package name, a hook's
command, a server's name). An undo puts back exactly those keys, and only while they still hold what
Prohori wrote; if the whole file is unchanged since the fix, the copy kept before it is put back
byte for byte. Anything else changed in the file meanwhile (Claude Code rewrites ``~/.claude.json``
often) is kept.
"""

# ruff: noqa: PTH101, PTH116, PTH118, PTH119, PTH207
import glob
import hashlib
import json
import os
import re
import stat
import uuid
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from prohori.endpoint.agents import credentials, launch, textedit
from prohori.endpoint.agents.context import Places
from prohori.endpoint.agents.model import Change, Finding, Kind
from prohori.endpoint.audit import AuditLog, read_records
from prohori.endpoint.guard import agentfiles
from prohori.endpoint.guard.registry import ENVIRONMENT_KEYS, REG_SZ, Registry, Value
from prohori.endpoint.mcp import config as mcp_config
from prohori.endpoint.os.base import OperatingSystem, PathError
from prohori.endpoint.response.journal import ActionRecord, JournalState, Phase, State, replay

FIX_KINDS = (
    "hook",
    "wrap",
    "pin",
    "loopback",
    "credential",
    "ask",
    "narrow",
    "private",
    "install",
)
#: Changed in the text; everything else stays byte for byte.
_IN_TEXT = frozenset({"pin", "ask", "narrow"})
_MISSING: Any = object()
_INDENT = re.compile(r"^\{\s*\n([ \t]+)\S", re.S)


class FixError(Exception):
    """A fix or an undo that cannot be made, and why (shown to the user)."""


def default_root() -> Path:
    """Where fixes are recorded: ``~/.prohori/agents`` (the tests point this elsewhere)."""
    return Path(agentfiles.default_home()) / ".prohori" / "agents"


class Access(Protocol):
    """Who may change a file. The real ones are :mod:`.windows` and :class:`ModeBits`."""

    def read(self, path: str) -> str:
        """Its access list as text, to be put back later."""

    def restrict(self, path: str) -> None:
        """Take away other people's right to change it; what else they may stays."""

    def put_back(self, path: str, saved: str) -> None:
        """Give a file the access list that :meth:`read` told."""


class ModeBits:
    """Linux and macOS: the write bits for the group and everyone."""

    def read(self, path: str) -> str:
        return oct(stat.S_IMODE(os.stat(path).st_mode))

    def restrict(self, path: str) -> None:
        mode = stat.S_IMODE(os.stat(path).st_mode)
        os.chmod(path, mode & ~(stat.S_IWGRP | stat.S_IWOTH))

    def put_back(self, path: str, saved: str) -> None:
        os.chmod(path, int(saved, 8))


@dataclass(frozen=True)
class Plan:
    """A fix, worked out but not made."""

    kind: str
    finding: str
    #: The file or registry value it changes.
    target: str
    #: What changes, one line each, for the user to read before saying yes.
    lines: tuple[str, ...]
    #: The changes to a file (see the module note), or the new value of an environment value.
    ops: tuple[dict[str, Any], ...] = ()
    env: dict[str, Any] = field(default_factory=dict)
    #: A note shown after the fix (``restart Ollama``).
    after: str = ""


# ---------------------------------------------------------------- JSON paths


def _get(doc: Any, pointer: list[Any]) -> Any:  # noqa: ANN401 - JSON
    node = doc
    for key in pointer:
        if isinstance(node, dict) and isinstance(key, str) and key in node:  # noqa: SIM114 - mypy needs each
            node = node[key]
        elif isinstance(node, list) and isinstance(key, int) and 0 <= key < len(node):
            node = node[key]
        else:
            return _MISSING
    return node


def _set(doc: Any, pointer: list[Any], value: Any) -> None:  # noqa: ANN401 - JSON
    node = doc
    for key in pointer[:-1]:
        if isinstance(node, dict) and not isinstance(node.get(key), dict | list):
            node[key] = {}
        node = node[key]
    if value is _MISSING:
        if isinstance(node, dict):
            node.pop(pointer[-1], None)
        return
    node[pointer[-1]] = value


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _parse(text: str) -> dict[str, Any]:
    try:
        doc = json.loads(text.lstrip("﻿")) if text.strip() else {}
    except ValueError as error:
        msg = f"the file is not plain JSON ({error}); Prohori changes only plain JSON files"
        raise FixError(msg) from None
    if not isinstance(doc, dict):
        msg = "the file is not a set of settings"
        raise FixError(msg)
    return doc


def _dump(doc: dict[str, Any], like: str | None) -> str:
    """``doc`` as JSON, laid out like the file it replaces (indent, byte-order mark, CRLF)."""
    indent: str | int = 2
    if like:
        found = _INDENT.match(like.lstrip("﻿"))
        if found:
            indent = found.group(1)
    text = json.dumps(doc, indent=indent, ensure_ascii=False) + "\n"
    if like and "\r\n" in like:
        text = text.replace("\n", "\r\n")
    if like and like.startswith("﻿"):
        text = "﻿" + text
    return text


# ---------------------------------------------------------------- the changes


def _apply(
    doc: dict[str, Any], ops: tuple[dict[str, Any], ...] | list[dict[str, Any]], python: str
) -> None:
    """Make ``ops`` on ``doc``; raises :class:`FixError` if the file no longer holds what the
    fix was worked out from."""
    for op in ops:
        pointer = list(op["pointer"])
        current = _get(doc, pointer)
        if op["op"] == "set":
            if current != op["old"]:
                msg = f"{_show(pointer)} changed since it was checked; run the check again"
                raise FixError(msg)
            _set(doc, pointer, op["new"])
        elif op["op"] == "append":
            items = [] if current is _MISSING else current
            if not isinstance(items, list):
                msg = f"{_show(pointer)} is not a list"
                raise FixError(msg)
            _set(doc, pointer, [*items, op["item"]])
        elif op["op"] == "wrap":
            if not isinstance(current, dict) or mcp_config.is_wrapped(current):
                msg = f"MCP server {pointer[-1]!r} changed since it was checked"
                raise FixError(msg)
            _set(doc, pointer, mcp_config.wrap_entry(str(pointer[-1]), current, python))
        elif op["op"] == "credential":
            if not isinstance(current, str) or credentials.referenced(current):
                msg = f"{_show(pointer)} changed since it was checked; run the check again"
                raise FixError(msg)
            _set(doc, pointer, credentials.reference(op["account"]))


def _reverse(
    doc: dict[str, Any],
    ops: list[dict[str, Any]],
    secret_for: Callable[[str], str] | None = None,
) -> None:
    """Undo ``ops`` on ``doc``, newest first; raises :class:`FixError` when a key no longer
    holds what Prohori wrote (nothing is then changed). ``secret_for`` reads a moved key back
    from the credential store."""
    for op in reversed(ops):
        pointer = list(op["pointer"])
        current = _get(doc, pointer)
        if op["op"] == "set":
            if current != op["new"]:
                msg = f"{_show(pointer)} was changed after the fix; it is left as it is"
                raise FixError(msg)
            _set(doc, pointer, op["old"] if op.get("had", True) else _MISSING)
        elif op["op"] == "append":
            if not isinstance(current, list) or op["item"] not in current:
                msg = f"Prohori's entry in {_show(pointer)} is no longer there"
                raise FixError(msg)
            rest = list(current)
            rest.remove(op["item"])
            _set(doc, pointer, rest if rest or op.get("had") else _MISSING)
            parent = pointer[:-1]
            if parent and not op.get("had_parent", True) and _get(doc, parent) == {}:
                _set(doc, parent, _MISSING)
        elif op["op"] == "wrap":
            if not isinstance(current, dict) or not mcp_config.is_wrapped(current):
                msg = f"MCP server {pointer[-1]!r} is no longer behind the proxy"
                raise FixError(msg)
            _set(doc, pointer, mcp_config.unwrap_entry(current))
        elif op["op"] == "credential":
            if current != credentials.reference(op["account"]) or secret_for is None:
                msg = f"{_show(pointer)} was changed after the fix; it is left as it is"
                raise FixError(msg)
            _set(doc, pointer, secret_for(op["account"]))


_show = textedit.show


def _edit(text: str, path: str, ops: Iterable[dict[str, Any]]) -> str:
    """``text`` with the changes of ``pin``, ``ask`` and ``narrow`` made."""
    fmt = textedit.format_of(path)
    try:
        for op in ops:
            pointer = list(op["pointer"])
            if op["op"] == "drop":
                text = textedit.drop(text, fmt, pointer, op["old"])
            else:
                text = textedit.replace(text, fmt, pointer, op["old"], op["new"])
    except textedit.EditError as error:
        raise FixError(str(error)) from None
    return text


def _edit_back(text: str, path: str, ops: list[dict[str, Any]]) -> str:
    """The changes taken back, newest first, in a file that somebody changed since."""
    fmt = textedit.format_of(path)
    try:
        for op in reversed(ops):
            if op["op"] == "line":
                text = textedit.back(text, op["taken"], op["put"])
                continue
            pointer = list(op["pointer"])
            if op["op"] == "drop":
                text = textedit.insert(text, fmt, pointer, op["old"])
            elif textedit.value_at(text, fmt, pointer) != op["new"]:
                msg = f"{_show(pointer)} was changed after the fix; it is left as it is"
                raise FixError(msg)
            else:
                text = textedit.replace(text, fmt, pointer, op["new"], op["old"])
    except textedit.EditError as error:
        raise FixError(str(error)) from None
    return text


# ---------------------------------------------------------------- versions on this PC


def cached_versions(places: Places, registry: str, name: str) -> list[str]:
    """Versions of a package that ``npx`` or ``uvx`` already downloaded on this PC, newest
    last: the version that ran before is the natural one to pin."""
    found: set[str] = set()
    local = places.localappdata
    if registry == "npm":
        pattern = os.path.join(glob.escape(local), "npm-cache", "_npx", "*", "node_modules")
        for folder in glob.glob(pattern)[:200]:
            manifest = os.path.join(folder, *name.split("/"), "package.json")
            try:
                with open(manifest, encoding="utf-8") as handle:  # noqa: PTH123
                    version = json.load(handle).get("version")
            except (OSError, ValueError, AttributeError):
                continue
            if isinstance(version, str) and launch.valid_version("npm", version):
                found.add(version)
    else:
        bare = re.sub(r"\[.*\]$", "", name)
        wanted = re.sub(r"[-_.]+", "_", bare).casefold()
        roots = [
            os.path.join(local, "uv", "cache", "archive-v0", "*"),
            os.path.join(local, "uv", "cache", "archive-v0", "*", "Lib", "site-packages"),
        ]
        for root in roots:
            for info in glob.glob(os.path.join(root, "*.dist-info"))[:2000]:
                stem = os.path.basename(info)[: -len(".dist-info")]
                package, _, version = stem.rpartition("-")
                if re.sub(r"[-_.]+", "_", package).casefold() == wanted and version:
                    found.add(version)
    return sorted(found, key=_version_key)


def _version_key(version: str) -> tuple[Any, ...]:
    return tuple((0, int(p)) if p.isdigit() else (1, p) for p in re.split(r"[.+-]", version))


# ---------------------------------------------------------------- the fixer


class Fixer:
    """Works out, makes and undoes fixes. ``os`` reads and writes files (``FakeOS`` in tests),
    ``registry`` the user's environment; ``python`` is the interpreter the hooks and the
    proxy start; ``hook_settings`` are the settings ``prohori guard hook-config`` prints."""

    def __init__(
        self,
        os_backend: OperatingSystem,
        *,
        root: Path,
        python: str,
        hook_settings: dict[str, Any],
        registry: Registry | None = None,
        credential_store: credentials.Credentials | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        env_changed: Callable[[], None] = lambda: None,
        access: Access | None = None,
    ) -> None:
        self.os = os_backend
        self.root = root
        self.python = python
        self.hook_settings = hook_settings
        self.registry = registry
        self.credentials = credential_store
        self.clock = clock
        self.env_changed = env_changed
        self.access = access

    # ------------------------------------------------------------ planning

    def plan(self, finding: Finding, places: Places, version: str | None = None) -> Plan:
        """The fix for ``finding``; raises :class:`FixError` when there is none to make."""
        kind = finding.fix_kind
        if kind == "hook":
            return self._plan_hook(finding)
        if kind == "wrap":
            return self._plan_wrap(finding)
        if kind == "pin":
            return self._plan_pin(finding, places, version)
        if kind == "loopback":
            return self._plan_loopback(finding)
        if kind == "credential":
            return self._plan_credential(finding)
        if kind in {"ask", "narrow"}:
            return self._plan_changes(finding)
        if kind == "private":
            return self._plan_private(finding)
        if kind == "install":
            return self._plan_install(finding)
        msg = "Prohori has no fix for this finding; do what it says under What to do"
        raise FixError(msg)

    def _read(self, path: str, *, missing_ok: bool = False) -> str | None:
        try:
            text: str = self.os.read_text(path)
        except PathError as error:
            if missing_ok and not self.os.file_exists(path):
                return None
            raise FixError(str(error)) from None
        return text

    def _plan_hook(self, finding: Finding) -> Plan:
        text = self._read(finding.path, missing_ok=True)
        doc = _parse(text) if text is not None else {}
        hooks = doc.get("hooks")
        ops: list[dict[str, Any]] = []
        lines: list[str] = []
        wanted = self.hook_settings.get("hooks", {})
        for event, groups in wanted.items():
            current = hooks.get(event) if isinstance(hooks, dict) else None
            if current is not None and not isinstance(current, list):
                msg = f"hooks.{event} is not a list; fix it by hand"
                raise FixError(msg)
            for group in groups:
                if group in (current or []):
                    continue
                ops.append(
                    {
                        "op": "append",
                        "pointer": ["hooks", event],
                        "item": group,
                        "had": current is not None,
                        "had_parent": isinstance(hooks, dict),
                    }
                )
                lines.append(
                    f"add to hooks.{event}: {group['hooks'][0]['args'][1]} "
                    f"(matcher {group['matcher']})"
                )
        if not ops:
            msg = "Prohori's hooks are already in this file"
            raise FixError(msg)
        if text is None:
            lines.insert(0, "the file does not exist yet; it is created")
        return Plan("hook", finding.id, finding.path, tuple(lines), tuple(ops))

    def _plan_wrap(self, finding: Finding) -> Plan:
        doc = _parse(self._read(finding.path) or "")
        servers = _get(doc, list(finding.target))
        if not isinstance(servers, dict):
            msg = "the MCP servers are no longer where they were found"
            raise FixError(msg)
        ops = []
        lines = []
        for name, entry in servers.items():
            local = isinstance(entry, dict) and isinstance(entry.get("command"), str)
            remote = isinstance(entry, dict) and (
                "url" in entry or str(entry.get("type", "stdio")) not in {"stdio", ""}
            )
            if not local or remote or mcp_config.is_wrapped(entry) or entry.get("disabled"):
                continue
            ops.append({"op": "wrap", "pointer": [*finding.target, name]})
            lines.append(f"run MCP server {name!r} behind Prohori's proxy (its env is not touched)")
        if not ops:
            msg = "every local MCP server in this file already runs behind the proxy"
            raise FixError(msg)
        return Plan("wrap", finding.id, finding.path, tuple(lines), tuple(ops))

    def _plan_pin(self, finding: Finding, places: Places, version: str | None) -> Plan:
        text = self._read(finding.path) or ""
        pointer = list(finding.target)
        try:
            old = textedit.value_at(text, textedit.format_of(finding.path), pointer)
        except textedit.EditError as error:
            raise FixError(str(error)) from None
        if not isinstance(old, str):
            msg = "the package is no longer where it was found; run the check again"
            raise FixError(msg)
        registry = "npm" if finding.detail.startswith("npm ") else "python"
        if finding.kind is Kind.UNKNOWN_SOURCE:
            return self._plan_commit(finding, registry, old, version)
        name = launch.bare_name(registry, old)
        if version is None:
            known = cached_versions(places, registry, name)
            if len(known) != 1:
                seen = f" (on this PC: {', '.join(known[-5:])})" if known else ""
                msg = f"say which version of {name} to pin with --version{seen}"
                raise FixError(msg)
            version = known[0]
        if not launch.valid_version(registry, version):
            msg = f"{version!r} is not an exact version"
            raise FixError(msg)
        return self._pin(finding, old, launch.pinned_spec(registry, name, version))

    def _plan_commit(self, finding: Finding, registry: str, old: str, commit: str | None) -> Plan:
        if commit is None or not launch.valid_commit(commit):
            msg = (
                "say which commit you checked with --version, its whole hash of 40 characters "
                "(`git ls-remote ADDRESS HEAD` tells the newest)"
            )
            raise FixError(msg)
        if launch.clean(old) != old:
            msg = "a password or key stands in the address; take it out of the file first"
            raise FixError(msg)
        return self._pin(finding, old, launch.at_commit(registry, old, commit))

    def _pin(self, finding: Finding, old: str, new: str) -> Plan:
        change = Change(finding.target, old, new)
        line = f"{_show(list(finding.target))}: {old} -> {new}"
        return self._tried(Plan("pin", finding.id, finding.path, (line,), (change.as_dict(),)))

    def _plan_changes(self, finding: Finding) -> Plan:
        lines = []
        for change in finding.changes:
            where = _show(list(change.pointer))
            if change.new is None:
                lines.append(f"take {change.old!r} out of {where}")
            else:
                lines.append(f"{where}: {json.dumps(change.old)} -> {json.dumps(change.new)}")
        ops = tuple(c.as_dict() for c in finding.changes)
        after = "Restart the agent for this to apply." if finding.fix_kind == "ask" else ""
        return self._tried(
            Plan(finding.fix_kind, finding.id, finding.path, tuple(lines), ops, after=after)
        )

    def _tried(self, plan: Plan) -> Plan:
        """``plan``, if its changes can be made in the file as it is now."""
        _edit(self._read(plan.target) or "", plan.target, plan.ops)
        return plan

    def _plan_private(self, finding: Finding) -> Plan:
        if self.access is None:
            msg = "access lists cannot be changed here"
            raise FixError(msg)
        files = [str(p) for p in finding.target]
        lines = [f"only you and administrators may change {os.path.basename(p)}" for p in files]
        return Plan(
            "private",
            finding.id,
            finding.path,
            tuple(lines),
            tuple({"op": "access", "path": p} for p in files),
            after="Other users can still read the files, and make new ones in this folder. A "
            "program that replaces a file instead of changing it brings the old rights back.",
        )

    def _plan_install(self, finding: Finding) -> Plan:
        name, value, section = (str(p) for p in finding.target)
        text = self._read(finding.path, missing_ok=True)
        _new, taken, put = textedit.set_line(text or "", name, value, section)
        lines = [f"add the line {line.strip()!r}" for line in put.split("\n") if line.strip()]
        if taken:
            lines = [f"{taken.strip()} -> {put.strip()}"]
        if text is None:
            lines.insert(0, "the file does not exist yet; it is created")
        op = {"op": "line", "name": name, "value": value, "section": section}
        return Plan("install", finding.id, finding.path, tuple(lines), (op,), after=finding.fix)

    def _plan_loopback(self, finding: Finding) -> Plan:
        if self.registry is None:
            msg = "the user environment can be changed on Windows only"
            raise FixError(msg)
        name = str(finding.target[0])
        key = ENVIRONMENT_KEYS["user"]
        value = (self.registry.values(key) or {}).get(name)
        if value is None or not isinstance(value.data, str):
            msg = f"{name} is no longer set in your user environment"
            raise FixError(msg)
        port = re.search(r":(\d{1,5})/?$", value.data)
        new = "127.0.0.1" + (f":{port.group(1)}" if port else "")
        env = {"key": key, "name": name, "type": value.kind, "old": value.data, "new": new}
        return Plan(
            "loopback",
            finding.id,
            f"{key}\\{name}",
            (f"{name}: {value.data} -> {new}",),
            env=env,
            after="Restart Ollama (quit it from the tray and start it again) for this to apply.",
        )

    def _plan_credential(self, finding: Finding) -> Plan:
        if self.credentials is None:
            msg = "the credential store is not available here"
            raise FixError(msg)
        doc = _parse(self._read(finding.path) or "")
        pointer = list(finding.target)
        value = _get(doc, pointer)
        if not isinstance(value, str) or credentials.referenced(value):
            msg = "the key is no longer where it was found; run the check again"
            raise FixError(msg)
        entry_pointer = pointer[:-2]
        entry = _get(doc, entry_pointer)
        if not isinstance(entry, dict) or not isinstance(entry.get("command"), str):
            msg = "the key does not belong to a local MCP server"
            raise FixError(msg)
        server, var = str(entry_pointer[-1]), str(pointer[-1])
        account = f"{server}/{var}/{uuid.uuid4().hex[:8]}"
        ops: list[dict[str, Any]] = []
        lines: list[str] = []
        if not mcp_config.is_wrapped(entry):
            ops.append({"op": "wrap", "pointer": entry_pointer})
            lines.append(f"run MCP server {server!r} behind Prohori's proxy, which reads the key")
        ops.append({"op": "credential", "pointer": pointer, "account": account})
        lines.append(
            f"store the value of env.{var} in Windows Credential Manager as "
            f"{credentials.SERVICE!r} / {account!r}"
        )
        lines.append(f"env.{var} becomes {credentials.reference(account)}")
        return Plan(
            "credential",
            finding.id,
            finding.path,
            tuple(lines),
            tuple(ops),
            after="The key may already have been copied from the file: replace it with a new one "
            "where it was issued. To store the new key, undo this fix, put the new key in the "
            "file and fix it again.",
        )

    # ------------------------------------------------------------ the journal

    @contextmanager
    def _log(self) -> Iterator[AuditLog]:
        with AuditLog(self.root / "journal", clock=self.clock) as log:
            yield log

    def journal(self) -> JournalState:
        folder = self.root / "journal"
        return replay(read_records(folder)) if folder.is_dir() else JournalState()

    def fixes(self) -> list[ActionRecord]:
        return [a for a in self.journal().actions.values() if a.action.startswith("agents.")]

    # ------------------------------------------------------------ making it

    def apply(self, plan: Plan) -> str:
        """Make the fix; returns its id (for ``--undo``)."""
        action_id = uuid.uuid4().hex[:12]
        if plan.kind == "loopback":
            undo = {"kind": "loopback", **plan.env}
            with self._log() as log:
                self._intent(log, action_id, plan, undo)
                self._run(log, action_id, lambda: self._set_env(plan.env["new"], plan.env))
            return action_id
        if plan.kind == "private":
            return self._apply_private(action_id, plan)
        if plan.kind in _IN_TEXT or plan.kind == "install":
            return self._apply_text(action_id, plan)
        before = self._read(plan.target, missing_ok=plan.kind == "hook")
        doc = _parse(before) if before is not None else {}
        moving = {
            op["account"]: _get(doc, list(op["pointer"]))
            for op in plan.ops
            if op["op"] == "credential"
        }
        _apply(doc, list(plan.ops), self.python)
        after = _dump(doc, before)
        # No copy of a file a key is moved out of: it would keep the key on disk.
        keep = before is not None and not moving
        backup = str(self.root / "backups" / f"{action_id}.json") if keep else ""
        undo = {
            "kind": plan.kind,
            "path": plan.target,
            "ops": list(plan.ops),
            "existed": before is not None,
            "before": _sha(before) if before is not None else "",
            "after": _sha(after),
            "backup": backup,
        }

        def write() -> None:
            stored: list[str] = []
            try:
                for account, secret in moving.items():
                    self._store().set(account, str(secret))
                    stored.append(account)
                if backup and before is not None:
                    self.os.write_text(backup, before)
                self.os.write_text(plan.target, after)
            except (OSError, PathError, credentials.CredentialError) as error:
                for account in stored:  # the file still holds the key: take the copies away
                    self._store().delete(account)
                raise FixError(str(error)) from None

        with self._log() as log:
            self._intent(log, action_id, plan, undo)
            self._run(log, action_id, write)
        return action_id

    def _apply_text(self, action_id: str, plan: Plan) -> str:
        """A change in the text of a file (pin, ask, narrow, install)."""
        before = self._read(plan.target, missing_ok=plan.kind == "install")
        ops, backup = list(plan.ops), ""
        if plan.kind == "install":
            op = ops[0]
            after, taken, put = textedit.set_line(
                before or "", op["name"], op["value"], op["section"]
            )
            # No copy of the file: npm keeps its sign-in there. The lines are enough.
            ops = [{"op": "line", "taken": taken, "put": put}]
        else:
            after = _edit(before or "", plan.target, plan.ops)
            backup = str(self.root / "backups" / f"{action_id}.txt")
        undo = {
            "kind": plan.kind,
            "path": plan.target,
            "ops": ops,
            "existed": before is not None,
            "before": _sha(before) if before is not None else "",
            "after": _sha(after),
            "backup": backup,
        }

        def write() -> None:
            if backup:
                self.os.write_text(backup, before or "")
            self.os.write_text(plan.target, after)

        with self._log() as log:
            self._intent(log, action_id, plan, undo)
            self._run(log, action_id, write)
        return action_id

    def _apply_private(self, action_id: str, plan: Plan) -> str:
        access = self._access()
        try:
            saved = [(op["path"], access.read(op["path"])) for op in plan.ops]
        except OSError as error:
            raise FixError(str(error)) from None
        undo = {"kind": "private", "path": plan.target, "files": [list(s) for s in saved]}

        def restrict() -> None:
            done: list[tuple[str, str]] = []
            try:
                for path, was in saved:
                    access.restrict(path)
                    done.append((path, was))
            except OSError:
                for path, was in done:  # all of them or none
                    access.put_back(path, was)
                raise

        with self._log() as log:
            self._intent(log, action_id, plan, undo)
            self._run(log, action_id, restrict)
        return action_id

    def _access(self) -> Access:
        if self.access is None:
            msg = "access lists cannot be changed here"
            raise FixError(msg)
        return self.access

    def _intent(self, log: AuditLog, action_id: str, plan: Plan, undo: dict[str, Any]) -> None:
        log.append(
            "action",
            {
                "id": action_id,
                "phase": Phase.INTENT.value,
                "action": f"agents.{plan.kind}",
                "alert": "",
                "rule": plan.finding,
                "target": plan.target,
                "undo": undo,
                "approved": True,
            },
        )

    def _run(self, log: AuditLog, action_id: str, step: Callable[[], None]) -> None:
        try:
            step()
        except (OSError, PathError, FixError) as error:
            log.append(
                "action", {"id": action_id, "phase": Phase.FAILED.value, "error": str(error)}
            )
            raise FixError(str(error)) from None
        log.append("action", {"id": action_id, "phase": Phase.DONE.value})

    def _store(self) -> credentials.Credentials:
        if self.credentials is None:
            msg = "the credential store is not available here"
            raise FixError(msg)
        return self.credentials

    def _secret(self, account: str) -> str:
        try:
            secret = self._store().get(account)
        except credentials.CredentialError as error:
            raise FixError(str(error)) from None
        if secret is None:
            msg = f"the key {account!r} is no longer in the credential store"
            raise FixError(msg)
        return secret

    def _set_env(self, data: str, env: dict[str, Any]) -> None:
        assert self.registry is not None  # noqa: S101 - planned only with a registry
        self.registry.set_value(env["key"], env["name"], Value(int(env.get("type", REG_SZ)), data))
        self.env_changed()

    # ------------------------------------------------------------ undoing it

    def undo(self, action_id: str) -> str:
        """Undo a fix; returns what was done. Raises :class:`FixError` if it cannot be."""
        record = self.journal().actions.get(action_id)
        if record is None or not record.action.startswith("agents."):
            msg = f"no Prohori fix with the id {action_id!r}; see `prohori agents fix --list`"
            raise FixError(msg)
        if record.state not in {State.ACTIVE, State.PENDING} or record.undo is None:
            msg = f"fix {action_id} is {record.state.value}; there is nothing to undo"
            raise FixError(msg)
        undo = record.undo
        with self._log() as log:
            log.append("undo", {"id": action_id, "phase": Phase.INTENT.value, "reason": "user"})
            try:
                if undo["kind"] == "loopback":
                    detail = self._undo_env(undo)
                elif undo["kind"] == "private":
                    detail = self._undo_private(undo)
                else:
                    detail = self._undo_file(undo)
            except (OSError, PathError, FixError) as error:
                log.append(
                    "undo",
                    {
                        "id": action_id,
                        "phase": Phase.FAILED.value,
                        "reason": "user",
                        "error": str(error),
                    },
                )
                raise FixError(str(error)) from None
            log.append("undo", {"id": action_id, "phase": Phase.DONE.value, "reason": "user"})
        return detail

    def _undo_env(self, undo: dict[str, Any]) -> str:
        assert self.registry is not None  # noqa: S101
        value = (self.registry.values(undo["key"]) or {}).get(undo["name"])
        if value is None or value.data != undo["new"]:
            msg = f"{undo['name']} was changed after the fix; it is left as it is"
            raise FixError(msg)
        self._set_env(undo["old"], undo)
        return f"{undo['name']} is {undo['old']} again; restart Ollama for it to apply"

    def _undo_private(self, undo: dict[str, Any]) -> str:
        there = [(p, s) for p, s in undo["files"] if self.os.file_exists(p)]
        for path, saved in there:
            self._access().put_back(path, saved)
        return f"{len(there)} file(s) in {undo['path']} have their earlier access list again"

    def _undo_file(self, undo: dict[str, Any]) -> str:
        path = undo["path"]
        current = self._read(path, missing_ok=True)
        if current is None:
            msg = f"{path} is gone; there is nothing to undo"
            raise FixError(msg)
        backup = undo.get("backup") or ""
        if _sha(current) == undo["after"]:
            if not undo["existed"]:
                self.os.remove_file(path)
                return f"{path} was removed (Prohori had created it)"
            kept = self._read(backup) if backup else None
            if kept is not None and _sha(kept) == undo["before"]:
                self.os.write_text(path, kept)
                self.os.remove_file(backup)
                return f"{path} is as it was before the fix"
        if undo["kind"] in _IN_TEXT or undo["kind"] == "install":
            self.os.write_text(path, _edit_back(current, path, undo["ops"]))
            if backup:
                self.os.remove_file(backup)
            return f"Prohori's change to {path} was taken back; later changes were kept"
        doc = _parse(current)
        _reverse(doc, list(undo["ops"]), self._secret)
        self.os.write_text(path, _dump(doc, current))
        if backup:
            self.os.remove_file(backup)
        moved = [op["account"] for op in undo["ops"] if op["op"] == "credential"]
        for account in moved:
            try:
                self._store().delete(account)
            except credentials.CredentialError as error:
                msg = f"the key is back in {path}, but its copy in the store stays: {error}"
                raise FixError(msg) from None
        if moved:
            return f"the key is back in {path} and removed from the credential store"
        return f"Prohori's change to {path} was taken back; later changes were kept"
