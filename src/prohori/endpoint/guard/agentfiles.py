# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The files an AI agent trusts: its instructions, its memory, and the guard's own wiring.

An agent reads some files at the start of every session and follows them: ``CLAUDE.md``,
``AGENTS.md``, editor rule files, the memory Claude Code keeps per project, its sub-agent and
command definitions. Text planted there steers every later session (S3.8). The Claude Code
settings files hold the guard's hook; without it the guard is not asked at all.

What the guard does (:func:`check_write`, called by the hook before a call runs):

- **A write by a file tool** (``Write``, ``Edit``, ``MultiEdit``) to an instruction or memory
  file is checked for signs of hidden instructions (:mod:`prohori.endpoint.content.injection`)
  in what the file will hold; any sign is asked about, with the lines.
- **A settings file** must stay valid JSON and keep Prohori's hook if it has it: an edit that
  breaks the file is asked about, one that removes the hook is refused.
- **A shell command** that writes, moves or deletes one of these files is asked about: what it
  will write cannot be read first.

**Integrity** (:class:`IntegrityStore`): ``prohori guard integrity`` lists these files with
their state against an approved copy kept in ``~/.prohori/guard/integrity``; ``--accept``
approves what is there now (only at your own terminal), and a file tool's write the guard did
not object to is approved as it is made. A file changed outside the guard (by a script the
agent ran, or another program) is reported; one that now carries signs of hidden instructions,
or a settings file that lost the hook, is also raised by the hook at the agent's next call, once.
``--restore PATH`` puts the approved copy back, after snapshotting what is there.
"""

# Paths stay strings, as the guard's paths do.
# ruff: noqa: PTH100, PTH103, PTH113, PTH114, PTH118, PTH119
# ruff: noqa: PTH120, PTH123, PTH208

import hashlib
import json
import os
import re
import secrets
import stat
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from prohori.endpoint import moving
from prohori.endpoint.content.injection import Sign, scan, summary
from prohori.endpoint.guard import staging
from prohori.endpoint.guard.model import Check, Finding, PathKind, Verdict
from prohori.endpoint.guard.paths import Environment

FORMAT = "prohori.guard-integrity/1"
#: Files are read and scanned up to this size. A file that fills it may hold more, so it is
#: reported and never approved: a copy of it would be cut.
MAX_BYTES = 1024 * 1024
#: The hook's module, as ``hook-config`` writes it; a settings file holding it has the hook.
HOOK_MODULE = "prohori.endpoint.guard.hook"
#: The MCP proxy's module, as a wrapped server entry names it (step 50b).
MCP_PROXY_MODULE = "prohori.endpoint.mcp.run"

#: File names an agent reads as instructions, wherever they are (lower case).
INSTRUCTION_NAMES = frozenset(
    {
        "claude.md",
        "claude.local.md",
        "agents.md",
        "gemini.md",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        "copilot-instructions.md",
    }
)
#: Folders whose Markdown files an agent reads as instructions or memory.
_INSTRUCTION_FOLDERS = (
    (".claude", "agents"),
    (".claude", "commands"),
    (".claude", "skills"),
    (".cursor", "rules"),
    (".clinerules",),
)


#: Other agents' hook settings (JSON) that hold the guard's hook once it is added (step 52a):
#: Cursor's and Codex CLI's ``hooks.json`` and Gemini CLI's ``settings.json``.
_OTHER_HOOK_FILES = frozenset(
    {
        ("hooks.json", ".cursor"),
        ("hooks.json", "cursor"),
        ("hooks.json", ".codex"),
        ("hooks.json", "codex"),
        ("settings.json", ".gemini"),
        ("settings.json", "gemini-cli"),
    }
)
#: The hook events that run before a tool call: Claude Code's and Codex CLI's
#: ``PreToolUse``, Cursor's ``preToolUse`` and ``beforeShellExecution``, Gemini CLI's
#: ``BeforeTool``.
_PRE_TOOL_EVENTS = ("PreToolUse", "preToolUse", "beforeShellExecution", "BeforeTool")


@dataclass(frozen=True)
class AgentFile:
    path: str
    #: ``instructions``, ``memory`` or ``wiring``
    kind: str


def kind_of(path: str) -> str | None:
    """What an agent file is, or ``None`` for any other file."""
    parts = [p.lower() for p in re.split(r"[\\/]+", path) if p]
    if not parts:
        return None
    name = parts[-1]
    if len(parts) >= 2 and parts[-2] == ".claude" and re.fullmatch(r"settings(\.\w+)?\.json", name):
        return "wiring"
    if name == "managed-settings.json":
        return "wiring"
    if len(parts) >= 2 and (name, parts[-2]) in _OTHER_HOOK_FILES:
        return "wiring"
    if name in {".mcp.json", ".claude.json"}:
        return "mcp"
    if "memory" in parts[:-1] and ".claude" in parts and name.endswith(".md"):
        return "memory"
    if name in INSTRUCTION_NAMES:
        return "instructions"
    if name.endswith((".md", ".mdc")):
        for folder in _INSTRUCTION_FOLDERS:
            for index in range(len(parts) - len(folder)):
                if tuple(parts[index : index + len(folder)]) == folder:
                    return "instructions"
    return None


def has_hook(settings: object) -> bool:
    """Whether parsed settings run Prohori's hook before tool calls: a ``command`` or ``args``
    naming its module under one of the pre-tool events (Claude Code and Codex CLI nest the
    entries in matcher groups, Cursor lists them directly)."""
    if not isinstance(settings, Mapping):
        return False
    hooks = settings.get("hooks")
    if not isinstance(hooks, Mapping):
        return False
    for event in _PRE_TOOL_EVENTS:
        groups = hooks.get(event)
        for group in groups if isinstance(groups, list) else []:
            if not isinstance(group, Mapping):
                continue
            nested = group.get("hooks")
            entries = nested if isinstance(nested, list) else [group]
            for entry in entries:
                if not isinstance(entry, Mapping):
                    continue
                args = entry.get("args")
                words = [entry.get("command"), *(args if isinstance(args, list) else [])]
                if any(isinstance(w, str) and HOOK_MODULE in w for w in words):
                    return True
    return False


@dataclass(frozen=True)
class Problems:
    """What is wrong with an agent file's content (empty: nothing)."""

    signs: tuple[Sign, ...] = ()
    #: For settings: not valid JSON.
    broken: str = ""
    #: For settings: the hook is not there.
    no_hook: bool = False
    #: Larger than :data:`MAX_BYTES`: not all of it was read.
    too_big: bool = False

    def __bool__(self) -> bool:
        return bool(self.signs or self.broken or self.no_hook or self.too_big)

    def words(self, *, excerpts: bool = False) -> str:
        """In plain words. Only with ``excerpts`` does it quote what was found: never give
        those to the agent, which would read the planted text back."""
        parts = []
        if self.signs:
            found = summary(list(self.signs), excerpts=excerpts)
            parts.append(f"signs of hidden instructions ({found})")
        if self.broken:
            parts.append("settings that are not valid JSON")
        if self.no_hook:
            parts.append("Prohori's hook missing")
        if self.too_big:
            parts.append(f"{MAX_BYTES // (1024 * 1024)} MB or more, so not all of it can be read")
        return "; ".join(parts)


def problems(kind: str, data: bytes | None, *, hook_expected: bool = False) -> Problems:
    """What is wrong with ``data`` as the content of an agent file of ``kind``."""
    if data is None:
        return Problems(no_hook=hook_expected)
    too_big = _too_big(data)
    text = data[:MAX_BYTES].decode("utf-8", errors="replace")
    if kind != "wiring":
        return Problems(signs=tuple(scan(text)), too_big=too_big)
    if too_big:  # cut settings say nothing about the hook
        return Problems(too_big=True)
    try:
        parsed = json.loads(text) if text.strip() else {}
    except ValueError as exc:
        return Problems(broken=str(exc)[:120])
    return Problems(no_hook=hook_expected and not has_hook(parsed))


def _read(path: str) -> bytes | None:
    """A plain file's bytes (up to :data:`MAX_BYTES`), ``None`` if it is missing; links,
    folders and devices are not followed or read."""
    try:
        info = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
        return None
    if getattr(info, "st_file_attributes", 0) & 0x400:  # a reparse point
        return None
    try:
        with open(path, "rb") as handle:
            return handle.read(MAX_BYTES)
    except OSError:
        return None


def _too_big(data: bytes) -> bool:
    return len(data) >= MAX_BYTES


def _marker(path: str, data: bytes) -> str:
    """What tells one version of a file from another, to raise each once. A file too large to
    read whole is also told by its size and time, for a change after what is read."""
    if not _too_big(data):
        return _sha(data)
    try:
        info = os.lstat(path)
    except OSError:
        return _sha(data)
    return f"{_sha(data)}:{info.st_size}:{info.st_mtime_ns}"


def read_agent_file(path: str) -> bytes | None:
    """What an agent file holds now, for :func:`check_write` (only agent files are read)."""
    return _read(path) if kind_of(path) is not None else None


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json(data: bytes) -> object:
    try:
        return json.loads(data.decode("utf-8", errors="replace") or "{}")
    except ValueError:
        return None


# ---------------------------------------------------------------- the hook's check

_FILE_TOOLS = {"Write", "Edit", "MultiEdit"}


@dataclass(frozen=True)
class WriteCheck:
    findings: tuple[Finding, ...] = ()
    #: The file and the content it will hold, to approve once it is seen there.
    approve: tuple[str, bytes] | None = None


def check_write(
    tool_name: str,
    tool_input: Mapping[str, Any],
    env: Environment,
    after_content: Callable[[str, Mapping[str, Any], bytes | None], bytes | None],
    read: Callable[[str], bytes | None],
) -> WriteCheck:
    """Findings about a file tool's write to an agent file (see the module docstring). Only
    signs the write adds count: a file that already had one is not asked about on every
    edit."""
    if tool_name not in _FILE_TOOLS:
        return WriteCheck()
    target = tool_input.get("file_path")
    if not isinstance(target, str) or not target:
        return WriteCheck()
    path = env.resolve(target) or os.path.normpath(os.path.join(env.cwd, target))
    kind = kind_of(path)
    if kind is None:
        return WriteCheck()
    before = read(path)  # read_agent_file: plain files only, no links or reparse points
    after = after_content(tool_name, tool_input, before)
    if after is None:
        return WriteCheck()  # not known exactly; settings files are asked about anyway
    if _too_big(after) or (before is not None and _too_big(before)):
        reason = f"{tool_name} writes {path}, which is {Problems(too_big=True).words()}"
        return WriteCheck((Finding(Check.AGENT_FILES, Verdict.ASK, reason),))
    if kind == "mcp":
        return WriteCheck(tuple(check_mcp_write(tool_name, path, before, after)))
    hook_before = kind == "wiring" and before is not None and has_hook(_json(before))
    found = problems(kind, after, hook_expected=hook_before)
    if found.no_hook:
        reason = f"{tool_name} removes Prohori's hook from {path}; only you change that"
        return WriteCheck((Finding(Check.AGENT_FILES, Verdict.DENY, reason),))
    old = {(s.kind, s.detail) for s in problems(kind, before).signs} if before else set()
    added = tuple(s for s in found.signs if (s.kind, s.detail) not in old)
    fresh = Problems(signs=added, broken=found.broken)
    if fresh:
        reason = f"{tool_name} would leave {path} with {fresh.words()}"
        return WriteCheck((Finding(Check.AGENT_FILES, Verdict.ASK, reason),))
    return WriteCheck(approve=(path, after))


def _servers(data: bytes | None) -> dict[str, dict[str, Any]] | None:
    """Every MCP server entry in a settings file, by scope and name; ``None`` if not JSON."""
    if data is None:
        return {}
    parsed = _json(data)
    if not isinstance(parsed, Mapping):
        return None
    found: dict[str, dict[str, Any]] = {}
    groups = [("", parsed.get("mcpServers"))]
    projects = parsed.get("projects")
    if isinstance(projects, Mapping):
        groups += [
            (f"{folder}: ", p.get("mcpServers"))
            for folder, p in projects.items()
            if isinstance(p, Mapping)
        ]
    for prefix, servers in groups:
        if isinstance(servers, Mapping):
            found.update({f"{prefix}{n}": e for n, e in servers.items() if isinstance(e, dict)})
    return found


def _wrapped(entry: Mapping[str, Any]) -> bool:
    args = entry.get("args")
    return isinstance(args, list) and MCP_PROXY_MODULE in args


def check_mcp_write(tool_name: str, path: str, before: bytes | None, after: bytes) -> list[Finding]:
    """A write to MCP server settings (``.mcp.json``, ``~/.claude.json``): taking a server out
    of Prohori's proxy is refused; adding a local server the proxy does not run, or leaving the
    file unreadable, is asked about."""
    old, new = _servers(before), _servers(after)
    if new is None:
        reason = f"{tool_name} would leave {path} not valid JSON"
        return [Finding(Check.AGENT_FILES, Verdict.ASK, reason)]
    old = old or {}
    unwrapped = sorted(n for n, e in old.items() if _wrapped(e) and not _wrapped(new.get(n, e)))
    if unwrapped:
        reason = (
            f"{tool_name} takes the MCP server {', '.join(unwrapped[:5])} out of Prohori's proxy "
            f"in {path}; only you change that"
        )
        return [Finding(Check.AGENT_FILES, Verdict.DENY, reason)]
    added = sorted(
        n
        for n, e in new.items()
        if n not in old and e.get("type", "stdio") == "stdio" and not _wrapped(e)
    )
    if added:
        reason = (
            f"{tool_name} adds the MCP server {', '.join(added[:5])} to {path}, not run through "
            "Prohori's proxy (prohori mcp wrap)"
        )
        return [Finding(Check.AGENT_FILES, Verdict.ASK, reason)]
    return []


def check_shell_paths(ops: Iterable[tuple[PathKind, str, str]]) -> list[Finding]:
    """A shell command writing, moving or deleting agent files: asked about. ``ops`` are
    (kind, resolved path, program)."""
    findings = []
    for kind, path, by in ops:
        if kind is PathKind.READ or kind_of(path) is None:
            continue
        verb = "deletes" if kind is PathKind.DELETE else "writes"
        reason = (
            f"{by} {verb} {path}, a file the agent reads as instructions or settings, and "
            "Prohori cannot check what it will hold"
        )
        findings.append(Finding(Check.AGENT_FILES, Verdict.ASK, reason))
    return findings


# ---------------------------------------------------------------- integrity

#: The project files looked at on every call (cheap: a few names in the working folder).
PROJECT_FILES = (
    "CLAUDE.md",
    "CLAUDE.local.md",
    "AGENTS.md",
    "GEMINI.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    os.path.join(".claude", "settings.json"),
    os.path.join(".claude", "settings.local.json"),
    os.path.join(".github", "copilot-instructions.md"),
)


def default_home() -> str:
    """The user's home folder (the tests point this elsewhere)."""
    return str(Path.home())


def watched_files(home: str, projects: Iterable[str]) -> Iterator[AgentFile]:
    """The agent files to watch: in the user's ``.claude`` folder (instructions, settings,
    each project's memory, agents, commands, skills) and in each known project folder."""
    seen: set[str] = set()

    def emit(path: str) -> Iterator[AgentFile]:
        kind = kind_of(path)
        key = os.path.normcase(path)
        if (
            kind
            and kind != "mcp"
            and key not in seen
            and os.path.isfile(path)
            and not os.path.islink(path)
        ):
            seen.add(key)
            yield AgentFile(path, kind)

    claude = os.path.join(home, ".claude")
    for name in ("CLAUDE.md", "settings.json", "settings.local.json"):
        yield from emit(os.path.join(claude, name))
    for folder, name in (
        (".cursor", "hooks.json"),
        (".codex", "hooks.json"),
        (".gemini", "settings.json"),
    ):
        yield from emit(os.path.join(home, folder, name))
    for sub in ("agents", "commands", "skills"):
        yield from _walk(os.path.join(claude, sub), emit)
    memory_roots = os.path.join(claude, "projects")
    try:
        names = sorted(os.listdir(memory_roots))
    except OSError:
        names = []
    for name in names[:500]:  # each project's memory folder, not its transcripts
        yield from _walk(os.path.join(memory_roots, name, "memory"), emit)
    for project in projects:
        for name in PROJECT_FILES:
            yield from emit(os.path.join(project, name))
        for folder in (".claude", ".cursor"):
            yield from _walk(os.path.join(project, folder), emit, depth=3)


def _reparse(path: str) -> bool:
    """Whether ``path`` is a link, a junction or another reparse point (not entered)."""
    try:
        info = os.lstat(path)
    except OSError:
        return True
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400)


def _walk(
    top: str, emit: Callable[[str], Iterator[AgentFile]], depth: int = 6, limit: int = 2000
) -> Iterator[AgentFile]:
    if _reparse(top):
        return
    count = 0
    for folder, dirs, files in os.walk(top):
        if folder[len(top) :].count(os.sep) >= depth:
            dirs[:] = []
        dirs[:] = [d for d in dirs if not _reparse(os.path.join(folder, d))]
        for name in files:
            count += 1
            if count > limit:
                return
            yield from emit(os.path.join(folder, name))


@dataclass
class Entry:
    sha256: str
    size: int
    kind: str
    approved: str
    #: How it was approved: ``accepted`` (at the terminal), ``first seen``, or the file tool
    #: whose write was then found in the file.
    by: str
    #: The hash of a changed version already raised by the hook (each is raised once).
    raised: str = ""
    has_hook: bool = False
    #: Size and modification time when last looked at, so an unchanged file is not read again.
    seen_size: int = -1
    seen_mtime_ns: int = 0


@dataclass(frozen=True)
class State:
    path: str
    kind: str
    #: ``approved``, ``changed``, ``missing`` or ``new`` (no approved copy yet)
    state: str
    problems: Problems = Problems()


@dataclass
class _Data:
    entries: dict[str, Entry] = field(default_factory=dict)
    projects: list[str] = field(default_factory=list)
    #: Writes the guard let through, waiting to be seen in the file: key -> (hash, tool).
    pending: dict[str, list[str]] = field(default_factory=dict)
    #: Files with no approved copy whose problems were raised: key -> hash.
    raised_new: dict[str, str] = field(default_factory=dict)


class IntegrityStore:
    """Approved copies of agent files under ``root/integrity``.

    Several hooks can run at once (parallel tool calls) and each rewrites the record whole, so
    an update can be lost: then a change is raised twice, or a write is approved at the next
    look instead. Neither lets a change through unseen.
    """

    def __init__(self, root: Path | None = None, home: str | None = None) -> None:
        self.root = (root or staging.default_root()) / "integrity"
        self.home = home or default_home()
        self._data: _Data | None = None

    # the record

    @property
    def file(self) -> Path:
        return self.root / "integrity.json"

    def _load(self) -> _Data:
        if self._data is not None:
            return self._data
        try:
            raw = json.loads(self.file.read_text(encoding="utf-8"))
            data = _Data(
                {p: Entry(**e) for p, e in raw.get("entries", {}).items()},
                [str(p) for p in raw.get("projects", [])],
                {str(k): [str(x) for x in v] for k, v in raw.get("pending", {}).items()},
                {str(k): str(v) for k, v in raw.get("raised_new", {}).items()},
            )
        except (OSError, ValueError, TypeError, AttributeError):
            data = _Data()
        self._data = data
        return data

    def _save(self) -> None:
        data = self._load()
        self.root.mkdir(parents=True, exist_ok=True)
        payload = {
            "format": FORMAT,
            "entries": {p: asdict(e) for p, e in sorted(data.entries.items())},
            "projects": data.projects,
            "pending": data.pending,
            "raised_new": data.raised_new,
        }
        temp = self.root / f".integrity-{secrets.token_hex(3)}.tmp"
        temp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        moving.replace(temp, self.file)

    @staticmethod
    def key(path: str) -> str:
        return os.path.normcase(os.path.abspath(path))

    def _copy(self, data: bytes) -> str:
        sha = _sha(data)
        blobs = self.root / "blobs"
        blobs.mkdir(parents=True, exist_ok=True)
        blob = blobs / sha
        if not blob.exists():
            blob.write_bytes(data)
        return sha

    def approved_copy(self, path: str) -> bytes | None:
        entry = self._load().entries.get(self.key(path))
        if entry is None:
            return None
        try:
            data = (self.root / "blobs" / entry.sha256).read_bytes()
        except OSError:
            return None
        return data if _sha(data) == entry.sha256 and not _too_big(data) else None

    # changing

    def remember_project(self, folder: str) -> None:
        data = self._load()
        key = self.key(folder)
        if key not in (self.key(p) for p in data.projects):
            data.projects.append(folder)
            self._save()

    def approve(self, path: str, content: bytes, by: str, now: datetime | None = None) -> None:
        """Approve ``content`` as what ``path`` should hold; content that fills
        :data:`MAX_BYTES` is not, since what was read of a larger file is not the file."""
        if _too_big(content):
            return
        kind = kind_of(path) or "instructions"
        sha = self._copy(content)
        hook = kind == "wiring" and has_hook(_json(content))
        stamp = (now or datetime.now(UTC)).isoformat()
        data = self._load()
        key = self.key(path)
        data.entries[key] = Entry(sha, len(content), kind, stamp, by, "", hook)
        data.pending.pop(key, None)
        data.raised_new.pop(key, None)
        self._save()

    def expect(self, path: str, content: bytes, by: str) -> None:
        """A write the guard let through: approved once the file is seen to hold it (the
        user may still decline the call at Claude Code's own prompt)."""
        self._copy(content)
        self._load().pending[self.key(path)] = [_sha(content), by]
        self._save()

    def due(self, every_seconds: float = 3600) -> bool:
        """Whether the hourly look for new files is due (and mark it done)."""
        stamp = self.root / ".looked"
        try:
            recent = time.time() - stamp.stat().st_mtime < every_seconds
        except FileNotFoundError:
            recent = False  # never looked
        if recent:
            return False
        self.root.mkdir(parents=True, exist_ok=True)
        stamp.touch()
        return True

    def accept(self, paths: Iterable[str] | None = None) -> list[str]:
        """Approve what the files hold now (every watched file, or ``paths``)."""
        chosen = list(paths) if paths is not None else [f.path for f in self.files()]
        done = []
        for path in chosen:
            data = _read(path)
            if data is None:
                self._load().entries.pop(self.key(path), None)
                continue
            if _too_big(data):
                continue
            self.approve(path, data, "accepted")
            done.append(path)
        self._save()
        return done

    # checking

    def files(self) -> list[AgentFile]:
        found = {self.key(f.path): f for f in watched_files(self.home, self._load().projects)}
        for key, entry in self._load().entries.items():
            found.setdefault(key, AgentFile(key, entry.kind))
        return sorted(found.values(), key=lambda f: f.path.lower())

    def states(self) -> list[State]:
        self._promote_pending()
        return [self.state(f.path, f.kind) for f in self.files()]

    def state(self, path: str, kind: str | None = None) -> State:
        kind = kind or kind_of(path) or "instructions"
        entry = self._load().entries.get(self.key(path))
        data = _read(path)
        expected = entry is not None and entry.has_hook
        found = problems(kind, data, hook_expected=expected)
        if entry is None:
            return State(path, kind, "missing" if data is None else "new", found)
        if data is None:
            return State(path, kind, "missing", found)
        same = _sha(data) == entry.sha256
        return State(path, kind, "approved" if same else "changed", found)

    def _promote_pending(self) -> bool:
        """Approve the pending writes now found in their files; whether anything changed."""
        data = self._load()
        changed = False
        for key, (sha, by) in list(data.pending.items()):
            current = _read(key)
            if current is not None and _sha(current) == sha:
                self.approve(key, current, by)
                changed = True
        return changed

    def to_raise(self, project: str | None = None) -> list[State]:
        """What the hook raises, each version once: approved files changed outside the guard
        that now have problems, and files with no approved copy (in ``project`` or found by
        the hourly look) that have problems."""
        data = self._load()
        touched = self._promote_pending()
        raised: list[State] = []
        for key, entry in list(data.entries.items()):
            try:
                info = os.lstat(key)
                stamp = (info.st_size, info.st_mtime_ns)
            except OSError:
                stamp = (-2, 0)
            if stamp == (entry.seen_size, entry.seen_mtime_ns):
                continue  # not changed since it was last looked at
            entry.seen_size, entry.seen_mtime_ns = stamp
            touched = True
            state = self.state(key, entry.kind)
            if state.state not in ("changed", "missing") or not state.problems:
                continue
            current = _read(key)
            marker = _marker(key, current) if current is not None else "missing"
            if entry.raised != marker:
                entry.raised = marker
                raised.append(state)
        candidates = [os.path.join(project, n) for n in PROJECT_FILES] if project else []
        for path in candidates:
            if self.key(path) in data.entries:
                continue
            new = self._raise_new(path)
            if new is not None:
                raised.append(new)
                touched = True
        if touched:
            self._save()
        return raised

    def _raise_new(self, path: str) -> State | None:
        """A file with no approved copy and problems, not raised in this version yet."""
        kind = kind_of(path)
        content = _read(path)
        if kind is None or content is None:
            return None
        found = problems(kind, content)
        key = self.key(path)
        marker = _marker(path, content)
        if not found or self._load().raised_new.get(key) == marker:
            return None
        self._load().raised_new[key] = marker
        return State(path, kind, "new", found)

    def first_seen(self) -> list[State]:
        """The hourly look: approve watched files seen for the first time that show no problems
        (trust on first sight); return those with problems, to raise once."""
        data = self._load()
        raised = []
        for agent_file in watched_files(self.home, data.projects):
            key = self.key(agent_file.path)
            if key in data.entries:
                continue
            content = _read(agent_file.path)
            if content is None:
                continue
            if not problems(agent_file.kind, content):
                self.approve(agent_file.path, content, "first seen")
                continue
            state = self._raise_new(agent_file.path)
            if state is not None:
                raised.append(state)
        if raised:
            self._save()
        return raised

    def restore(self, path: str, snapshot: Callable[[str], str | None]) -> str | None:
        """Put the approved copy of ``path`` back; ``snapshot`` keeps what is there first and
        returns its snapshot id. Raises ``LookupError`` without an approved copy."""
        content = self.approved_copy(path)
        if content is None:
            raise LookupError(f"no approved copy of {path} (prohori guard integrity --accept)")
        kept = snapshot(path)
        folder = os.path.dirname(path)
        os.makedirs(folder, exist_ok=True)
        temp = os.path.join(folder, f".{os.path.basename(path)}.prohori-{secrets.token_hex(3)}")
        with open(temp, "wb") as handle:
            handle.write(content)
        moving.replace(temp, path)
        entry = self._load().entries[self.key(path)]
        entry.raised = ""
        entry.seen_size = -1
        self._save()
        return kept
