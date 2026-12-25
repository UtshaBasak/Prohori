# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Hook adapters: the guard behind the pre-tool hooks of Cursor, Gemini CLI, Codex CLI and
Cline (step 52a).

Each agent sends its proposed tool call in its own JSON and expects its own answer. An adapter
translates the call into the Claude Code shape the guard already understands (``Bash`` or
``PowerShell``, ``Write``, ``Edit``, ``MultiEdit``, ``Read``, ``Grep``, ``Glob``, plus two
shapes no Claude Code tool has: ``Delete`` and ``Patch``), and the guard's answer back. The
contracts were read from each agent's documentation and source in December 2026
(:data:`CHECKED`); the contract tests pin them with recorded-style payloads.

What an adapter decides, beyond translating:

- **Whether "ask" reaches a person.** Gemini CLI's ``decision: ask`` and Cursor's
  ``beforeShellExecution`` ``permission: ask`` put the call to the user. Codex CLI's
  ``PreToolUse`` does not support ``ask`` (the hook is marked failed and the call runs),
  Cursor's ``preToolUse`` accepts but ignores it, and Cline can only cancel. Where an ask
  cannot reach a person, the guard refuses instead and says so, as it already does in Claude
  Code's ``bypassPermissions`` mode.
- **Never "allow".** No objection is the agent's neutral answer (no output, ``{}`` or
  ``cancel: false``), so the agent's own approval rules still apply.
- **Failing closed.** A payload that cannot be read, or a check that fails, is refused with
  a JSON answer and exit code 0: on Windows, Codex runs hooks through ``powershell -Command``,
  which turns exit code 2 into 1, so an exit-code refusal would let the call through.
"""

import json
import ntpath
import os
import posixpath
import re
import shlex
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from prohori.endpoint.guard.model import Verdict

#: The agent versions whose documentation and source the adapters were written against.
CHECKED = {
    "cursor": "2026.11.22 (hooks.json version 1)",
    "gemini": "0.66.0",
    "codex": "0.174.0",
    "cline": "4.1.25 (VS Code extension hooks)",
}
#: The guard's module; an agent's hook command runs ``python -m HOOK_MODULE --agent NAME``.
HOOK_MODULE = "prohori.endpoint.guard.hook"


class Agent(StrEnum):
    CURSOR = "cursor"
    GEMINI = "gemini"
    CODEX = "codex"
    CLINE = "cline"


TITLES = {
    Agent.CURSOR: "Cursor",
    Agent.GEMINI: "Gemini CLI",
    Agent.CODEX: "Codex CLI",
    Agent.CLINE: "Cline",
}


@dataclass(frozen=True)
class Call:
    """A tool call in the Claude Code shape (``payload``), and whether the agent can put an
    "ask" to a person for it."""

    payload: dict[str, Any]
    can_ask: bool


@dataclass(frozen=True)
class Answer:
    """What the hook writes: ``stdout`` (``None``: nothing) and the exit code."""

    stdout: str | None
    code: int = 0


# ---------------------------------------------------------------- shared translation


def _shell_tool(windows: bool) -> str:
    """The shell an agent runs commands in: PowerShell on Windows (each agent's default
    there), a POSIX shell elsewhere."""
    return "PowerShell" if windows else "Bash"


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _root(value: object, windows: bool) -> str | None:
    """A workspace folder as an agent reports it; Cursor writes Windows drives as
    ``/C:/work/project``."""
    text = _text(value)
    if text is None:
        return None
    if windows and re.match(r"^/[A-Za-z]:[/\\]", text):
        text = text[1:]
    return text


def _first_root(roots: object, windows: bool) -> str | None:
    if isinstance(roots, list):
        for root in roots:
            found = _root(root, windows)
            if found:
                return found
    return None


def _join(base: str | None, path: str, windows: bool) -> str:
    """``path`` made absolute against ``base`` (the agent's folder) when it is relative."""
    module = ntpath if windows else posixpath
    if base is None or module.isabs(path):
        return path
    return str(module.normpath(module.join(base, path)))


def _claude(
    tool: str, tool_input: Mapping[str, Any], session: str, cwd: str | None
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_input": dict(tool_input),
        "session_id": session,
    }
    if cwd:
        payload["cwd"] = cwd
    return payload


def _session(agent: Agent, value: object) -> str:
    """The agent's session or conversation id, marked with the agent: the velocity breaker
    and the audit records keep sessions of different agents apart."""
    text = _text(value)
    return f"{agent.value}:{text}" if text else f"{agent.value}:unknown"


# ---------------------------------------------------------------- Cursor

#: ``preToolUse`` tools the guard checks; shell commands come through ``beforeShellExecution``.
CURSOR_TOOLS = "Write|Delete|Read|Grep"


def cursor(payload: Mapping[str, Any], windows: bool) -> Call | None:
    """Cursor's ``beforeShellExecution`` (``command``, ``cwd``) and ``preToolUse``
    (``tool_name``, ``tool_input``). ``Write`` carries the file's whole new content for a
    create and an edit alike; ``Delete`` names the file."""
    event = payload.get("hook_event_name")
    session = _session(Agent.CURSOR, payload.get("conversation_id") or payload.get("session_id"))
    cwd = _root(payload.get("cwd"), windows) or _first_root(payload.get("workspace_roots"), windows)
    if event == "beforeShellExecution":
        command = _text(payload.get("command"))
        if command is None:
            return None
        tool = _shell_tool(windows)
        return Call(_claude(tool, {"command": command}, session, cwd), can_ask=True)
    if event != "preToolUse":
        return None
    raw = payload.get("tool_input")
    tool_input: Mapping[str, Any] = raw if isinstance(raw, Mapping) else {}
    name = payload.get("tool_name")
    if name == "Shell":
        command = _text(tool_input.get("command"))
        workdir = _root(tool_input.get("working_directory") or tool_input.get("cwd"), windows)
        if command is None:
            return None
        tool = _shell_tool(windows)
        return Call(_claude(tool, {"command": command}, session, workdir or cwd), can_ask=False)
    target = _text(tool_input.get("file_path")) or _text(tool_input.get("path"))
    if target is None:
        return None
    if name == "Write":
        content = tool_input.get("content")
        mapped: dict[str, Any] = {"file_path": target}
        if isinstance(content, str):
            mapped["content"] = content
        return Call(_claude("Write", mapped, session, cwd), can_ask=False)
    if name in ("Delete", "Read"):
        return Call(_claude(name, {"file_path": target}, session, cwd), can_ask=False)
    if name == "Grep":
        return Call(_claude("Grep", {"path": target}, session, cwd), can_ask=False)
    return None


def cursor_answer(verdict: Verdict | None, reason: str) -> Answer:
    if verdict is None:
        return Answer("{}")
    return Answer(
        json.dumps({"permission": verdict.value, "user_message": reason, "agent_message": reason})
    )


# ---------------------------------------------------------------- Gemini CLI

#: Gemini CLI's built-in tools the guard checks (``search_file_content`` is ``grep_search``'s
#: older name).
GEMINI_TOOLS = (
    "run_shell_command|write_file|replace|read_file|grep_search|search_file_content|glob|web_fetch"
)
#: Addresses in a fetch tool's text (Gemini CLI's ``web_fetch`` takes them inside a prompt).
_FETCH_URL = re.compile(r"(?i)\bhttps?://[^\s'\"<>`)\]]+")


def fetch_call(urls: list[str], session: str, cwd: str | None) -> dict[str, Any]:
    """A web fetch in the guard's own shape (``Fetch``, step 53b): the addresses, or none when
    the tool's input named none the guard could read."""
    return _claude("Fetch", {"urls": list(dict.fromkeys(urls))[:20]}, session, cwd)


def gemini(payload: Mapping[str, Any], windows: bool) -> Call | None:
    """Gemini CLI's ``BeforeTool``: ``tool_name`` and ``tool_input`` with the tool's own
    argument names (the tools reference's "tool argument keys")."""
    if payload.get("hook_event_name") != "BeforeTool":
        return None
    raw = payload.get("tool_input")
    tool_input: Mapping[str, Any] = raw if isinstance(raw, Mapping) else {}
    session = _session(Agent.GEMINI, payload.get("session_id"))
    cwd = _text(payload.get("cwd"))
    name = payload.get("tool_name")
    if name == "web_fetch":
        url = _text(tool_input.get("url"))
        urls = [url] if url else _FETCH_URL.findall(_text(tool_input.get("prompt")) or "")
        return Call(fetch_call(urls, session, cwd), True)
    if name == "run_shell_command":
        command = _text(tool_input.get("command"))
        if command is None:
            return None
        folder = _text(tool_input.get("dir_path"))
        workdir = _join(cwd, folder, windows) if folder else cwd
        return Call(_claude(_shell_tool(windows), {"command": command}, session, workdir), True)
    if name in ("grep_search", "search_file_content", "glob"):
        folder = _text(tool_input.get("dir_path")) or "."
        tool = "Glob" if name == "glob" else "Grep"
        return Call(_claude(tool, {"path": folder}, session, cwd), True)
    target = _text(tool_input.get("file_path"))
    if target is None:
        return None
    if name == "write_file":
        mapped: dict[str, Any] = {"file_path": target}
        if isinstance(tool_input.get("content"), str):
            mapped["content"] = tool_input["content"]
        return Call(_claude("Write", mapped, session, cwd), True)
    if name == "replace":
        edit = {
            "file_path": target,
            "old_string": tool_input.get("old_string"),
            "new_string": tool_input.get("new_string"),
            "replace_all": tool_input.get("allow_multiple") is True,
        }
        return Call(_claude("Edit", edit, session, cwd), True)
    if name == "read_file":
        return Call(_claude("Read", {"file_path": target}, session, cwd), True)
    return None


def gemini_answer(verdict: Verdict | None, reason: str) -> Answer:
    if verdict is None:
        return Answer(None)
    # "reason" goes to the model; "systemMessage" is what the user sees (in the prompt, for
    # an ask).
    body = {"decision": verdict.value, "reason": reason, "systemMessage": reason}
    return Answer(json.dumps(body))


# ---------------------------------------------------------------- Codex CLI

CODEX_TOOLS = "Bash|apply_patch"
_POSIX_SHELLS = frozenset({"bash", "sh", "zsh", "dash"})
_POWERSHELLS = frozenset({"powershell", "pwsh"})


def _codex_command(value: object, windows: bool) -> tuple[str, str] | None:
    """The command and its shell tool. Codex sends a string, or a list such as
    ``["bash", "-lc", "..."]`` or ``["powershell.exe", "-Command", "..."]``."""
    if isinstance(value, str):
        return (value, _shell_tool(windows)) if value else None
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value) or not value:
        return None
    program = re.split(r"[\\/]", value[0])[-1].lower().removesuffix(".exe")
    if len(value) >= 3 and program in _POSIX_SHELLS and value[1] in ("-c", "-lc"):
        return value[2], "Bash"
    if len(value) >= 3 and program in _POWERSHELLS and value[-2].lower() in ("-command", "-c"):
        return value[-1], "PowerShell"
    return " ".join(value), _shell_tool(windows)


def parse_patch(text: str) -> list[dict[str, Any]]:
    """The files a Codex ``apply_patch`` changes: ``{"kind": "write" | "delete",
    "file_path", "content", "whole"}``. ``content`` is the added lines; ``whole`` says it is the
    file's entire new content (a new file)."""
    changes: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for row in text.splitlines():
        # Codex forgives blanks before a header, so they must not hide one here.
        line = row.lstrip() if row.lstrip().startswith("*** ") else row
        header = re.match(r"^\*\*\* (Add|Update|Delete) File: (.+)$", line)
        moved = re.match(r"^\*\*\* Move to: (.+)$", line)
        if header:
            verb, path = header.group(1), header.group(2).rstrip() or " "
            kind = "delete" if verb == "Delete" else "write"
            current = {"kind": kind, "file_path": path, "content": "", "whole": verb == "Add"}
            changes.append(current)
        elif moved and current is not None:
            source = current["file_path"]
            current["file_path"] = moved.group(1)
            changes.append({"kind": "delete", "file_path": source, "content": "", "whole": False})
        elif line.startswith("*** "):
            current = None if line.startswith("*** End Patch") else current
        elif current is not None and current["kind"] == "write" and line.startswith("+"):
            current["content"] += line[1:] + "\n"
    return changes


def codex(payload: Mapping[str, Any], windows: bool) -> Call | None:
    """Codex CLI's ``PreToolUse``: ``Bash`` and ``apply_patch`` put the command or the patch
    in ``tool_input.command``."""
    if payload.get("hook_event_name") != "PreToolUse":
        return None
    raw = payload.get("tool_input")
    tool_input: Mapping[str, Any] = raw if isinstance(raw, Mapping) else {}
    session = _session(Agent.CODEX, payload.get("session_id"))
    cwd = _text(payload.get("cwd"))
    name = payload.get("tool_name")
    if name == "Bash":
        found = _codex_command(tool_input.get("command"), windows)
        if found is None:
            raise ValueError("a command Prohori cannot read")
        command, tool = found
        return Call(_claude(tool, {"command": command}, session, cwd), can_ask=False)
    if name == "apply_patch":
        patch = tool_input.get("command") or tool_input.get("patch")
        changes = parse_patch(patch) if isinstance(patch, str) else []
        if not changes:
            raise ValueError("a patch Prohori cannot read")
        return Call(_claude("Patch", {"changes": changes}, session, cwd), can_ask=False)
    return None


def codex_answer(verdict: Verdict | None, reason: str) -> Answer:
    if verdict is None:
        return Answer(None)
    # Codex does not support "ask" here; the guard has already turned asks into refusals.
    specific = {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": reason,
    }
    return Answer(json.dumps({"hookSpecificOutput": specific}))


# ---------------------------------------------------------------- Cline

_SEARCH = re.compile(r"^(?:-{3,}|<{3,}) SEARCH$")
_MIDDLE = re.compile(r"^={3,}$")
_REPLACE = re.compile(r"^(?:\+{3,}|>{3,}) REPLACE")


def _block(lines: list[str]) -> str:
    return "\n".join(lines).removesuffix("\r") + "\n" if lines else ""


def cline_edits(diff: str) -> list[dict[str, Any]]:
    """Cline's SEARCH/REPLACE blocks as edits (``old_string``, ``new_string``)."""
    edits: list[dict[str, Any]] = []
    old: list[str] | None = None
    new: list[str] | None = None
    # Line by line: one expression for a whole block needs minutes for a long made-up one, and an
    # agent does not wait that long for the guard.
    for line in diff.split("\n"):
        mark = line.rstrip("\r")
        if old is None:
            old = [] if _SEARCH.match(mark) else None
        elif new is None:
            if _MIDDLE.match(mark):
                new = []
            else:
                old.append(line)
        elif _REPLACE.match(line):
            edits.append({"old_string": _block(old), "new_string": _block(new)})
            old = new = None
        else:
            new.append(line)
    return edits


def cline(payload: Mapping[str, Any], windows: bool) -> Call | None:
    """Cline's ``PreToolUse``: ``preToolUse.toolName`` and ``preToolUse.parameters``; paths are
    relative to the first workspace folder unless absolute (``absolutePath``)."""
    hook = payload.get("hookName")
    data = payload.get("preToolUse")
    if hook not in ("PreToolUse", None) or not isinstance(data, Mapping):
        return None
    raw = data.get("parameters")
    read = json.loads(raw) if isinstance(raw, str) and raw.lstrip().startswith("{") else raw
    params: Mapping[str, Any] = read if isinstance(read, Mapping) else {}
    session = _session(Agent.CLINE, payload.get("taskId"))
    cwd = _first_root(payload.get("workspaceRoots"), windows)
    name = data.get("toolName")
    if name in ("web_fetch", "fetch_web_content"):
        # fetch_web_content takes requests[].url; web_fetch's field is not documented, so every
        # address in the parameters counts (they can arrive as JSON text).
        urls = _FETCH_URL.findall(json.dumps(raw if raw is not None else {}))
        return Call(fetch_call(urls, session, cwd), False)
    if name == "execute_command":
        command = _text(params.get("command"))
        if command is None:
            raise ValueError("a command Prohori cannot read")
        return Call(_claude(_shell_tool(windows), {"command": command}, session, cwd), False)
    target = _text(params.get("absolutePath")) or _text(params.get("path"))
    if target is None:
        if name in ("write_to_file", "replace_in_file"):
            raise ValueError("a file change that names no file")
        return None
    target = _join(cwd, target, windows)
    if name == "write_to_file":
        mapped: dict[str, Any] = {"file_path": target}
        if isinstance(params.get("content"), str):
            mapped["content"] = params["content"]
        return Call(_claude("Write", mapped, session, cwd), False)
    if name == "replace_in_file":
        diff = params.get("diff")
        # No blocks read: the edit is unknown (``None``), never "no change".
        edits = (cline_edits(diff) if isinstance(diff, str) else []) or None
        mapped = {"file_path": target, "edits": edits}
        return Call(_claude("MultiEdit", mapped, session, cwd), False)
    if name == "read_file":
        return Call(_claude("Read", {"file_path": target}, session, cwd), False)
    if name in ("search_files", "list_files"):
        return Call(_claude("Grep", {"path": target}, session, cwd), False)
    return None


def cline_answer(verdict: Verdict | None, reason: str) -> Answer:
    if verdict is None:
        return Answer(json.dumps({"cancel": False}))
    return Answer(json.dumps({"cancel": True, "errorMessage": reason}))


# ---------------------------------------------------------------- the table

Parse = Callable[[Mapping[str, Any], bool], Call | None]
Render = Callable[[Verdict | None, str], Answer]

ADAPTERS: dict[Agent, tuple[Parse, Render]] = {
    Agent.CURSOR: (cursor, cursor_answer),
    Agent.GEMINI: (gemini, gemini_answer),
    Agent.CODEX: (codex, codex_answer),
    Agent.CLINE: (cline, cline_answer),
}


# ---------------------------------------------------------------- hook settings


def hook_command(python: str, agent: Agent, windows: bool) -> str:
    """The command line an agent runs for the hook. On Windows these agents run hook commands
    through PowerShell, where a quoted path only runs after the ``&`` call operator; elsewhere
    through ``sh``."""
    if windows:
        quoted = "'" + python.replace("'", "''") + "'"
        return f"& {quoted} -P -m {HOOK_MODULE} --agent {agent.value}"
    return f"{shlex.quote(python)} -P -m {HOOK_MODULE} --agent {agent.value}"


def cursor_settings(command: str) -> dict[str, Any]:
    """``~/.cursor/hooks.json``: shell commands through ``beforeShellExecution`` (where "ask"
    works), file tools through ``preToolUse``; ``failClosed`` blocks the call if the hook
    cannot run."""
    entry = {"command": command, "timeout": 30, "failClosed": True}
    return {
        "version": 1,
        "hooks": {
            "beforeShellExecution": [entry],
            "preToolUse": [{**entry, "matcher": CURSOR_TOOLS}],
        },
    }


def gemini_settings(command: str) -> dict[str, Any]:
    """``~/.gemini/settings.json``'s ``hooks`` (the timeout is in milliseconds)."""
    hook = {
        "name": "prohori-guard",
        "type": "command",
        "command": command,
        "timeout": 30000,
        "description": "Prohori checks the call before it runs",
    }
    return {"hooks": {"BeforeTool": [{"matcher": f"^({GEMINI_TOOLS})$", "hooks": [hook]}]}}


def codex_settings(command: str) -> dict[str, Any]:
    """``~/.codex/hooks.json`` (the timeout is in seconds). Codex runs a new hook only after
    the user trusts it in ``/hooks``."""
    hook = {"type": "command", "command": command, "timeout": 30, "statusMessage": "Prohori"}
    return {"hooks": {"PreToolUse": [{"matcher": f"^({CODEX_TOOLS})$", "hooks": [hook]}]}}


def cline_script(python: str, windows: bool) -> str:
    """Cline's ``PreToolUse`` hook script. Cline goes on when a hook fails or prints nothing,
    so the script cancels the call itself when the guard cannot answer."""
    message = "Prohori guard could not check this call, so it is stopped"
    stop = json.dumps({"cancel": True, "errorMessage": message})
    run = f"-P -m {HOOK_MODULE} --agent cline"
    if windows:
        quoted = "'" + python.replace("'", "''") + "'"
        return "\n".join(
            [
                "# Prohori guard for Cline (prohori guard hook-config --agent cline)",
                "$utf8 = New-Object System.Text.UTF8Encoding $false",
                "[Console]::InputEncoding = $utf8",
                "[Console]::OutputEncoding = $utf8",
                "$OutputEncoding = $utf8",
                "$payload = [Console]::In.ReadToEnd()",
                "$out = $null",
                f"try {{ $out = $payload | & {quoted} {run} }} catch {{ }}",
                f"if ($out) {{ $out }} else {{ '{stop}' }}",
                "",
            ]
        )
    return "\n".join(
        [
            "#!/bin/sh",
            "# Prohori guard for Cline (prohori guard hook-config --agent cline)",
            f"out=$({shlex.quote(python)} {run}) || out=''",
            f"if [ -n \"$out\" ]; then printf '%s\\n' \"$out\"; else printf '%s\\n' '{stop}'; fi",
            "",
        ]
    )


#: Where each agent's settings go, for ``prohori guard hook-config --agent``.
WHERE = {
    Agent.CURSOR: "Merge into ~/.cursor/hooks.json (every project) or a project's "
    ".cursor/hooks.json.",
    Agent.GEMINI: 'Merge "hooks" into ~/.gemini/settings.json (every project) or a project\'s '
    ".gemini/settings.json.",
    Agent.CODEX: "Merge into ~/.codex/hooks.json, then open /hooks in Codex and trust the "
    "hook: Codex skips a new hook until you do.",
    Agent.CLINE: "Save as PreToolUse.ps1 (Windows) or as an executable PreToolUse (macOS, "
    "Linux) in ~/Documents/Cline/Hooks, and turn on Enable Hooks in Cline's settings.",
}


def agent_named(name: str) -> Agent | None:
    try:
        return Agent(name.lower())
    except ValueError:
        return None


def on_windows() -> bool:
    return os.name == "nt"
