# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The AI setup checkup: which AI agents are on this PC and what in their setup is risky
(step 51a, ADR-0084). Read-only.

Each supported tool has a function that looks in the places its documentation names (recorded
with sources in the ADR), reads what it finds with :mod:`.read`, and reports through a
:class:`~.context.Context`. A setting whose storage the documentation does not give (Cursor's
run mode, Cline's and Roo Code's global auto-approve switches) is listed as not checked, never
guessed. The shared checks are here too: MCP server entries (:func:`_servers`), secrets
(:mod:`.secrets`), model servers open to the network and agent files other users may change.
"""

# ruff: noqa: PTH110, PTH112, PTH113, PTH118, PTH119, PTH120, PTH207, PTH208
import glob
import json
import os
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from prohori.endpoint.agents import exposure, installers, launch, read, secrets
from prohori.endpoint.agents.context import MAX_PROJECTS, Context, Places
from prohori.endpoint.agents.exposure import USER_ENVIRONMENT
from prohori.endpoint.agents.model import (
    Agent,
    Change,
    FileStatus,
    Finding,
    Inventory,
    Kind,
    McpServer,
    Risk,
)
from prohori.endpoint.agents.read import Parsed, Unreadable, is_link, load
from prohori.endpoint.guard import agentfiles
from prohori.endpoint.mcp import config as mcp_config

__all__ = ["Places", "check"]

_REMOTE_TYPES = frozenset({"http", "sse", "streamable-http", "streamablehttp", "ws"})
#: Allow-list entries that mean "any shell command" (Claude Code, Cursor CLI, Devin).
_ANY_SHELL = frozenset(
    {
        "bash",
        "bash(*)",
        "bash(**)",
        "bash(*:*)",
        "powershell",
        "powershell(*)",
        "powershell(**)",
        "shell(*)",
        "shell(**)",
        "exec(*)",
        "exec(**)",
    }
)
_ANY_MCP = frozenset({"mcp__*", "mcp(*)", "mcp(*:*)", "*:*"})


def _f(
    ctx: Context,
    kind: Kind,
    risk: Risk,
    title: str,
    path: str,
    where: str,
    detail: str,
    why: str,
    fix: str,
    command: str = "",
    *,
    fix_kind: str = "",
    target: tuple[str | int, ...] = (),
    changes: tuple[Change, ...] = (),
) -> None:
    if changes:
        fix_kind = "ask" if kind is Kind.AUTO_APPROVE else "narrow"
    ctx.findings.append(
        Finding(
            kind,
            ctx.agent,
            risk,
            title,
            path,
            where,
            detail,
            why,
            fix,
            command,
            fix_kind,
            target,
            changes,
        )
    )


def _join(*parts: str) -> str:
    return os.path.join(*parts)


def _exists(*paths: str) -> list[str]:
    return [p for p in paths if p and os.path.exists(p)]


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


# ---------------------------------------------------------------- shared checks


def _secrets(
    ctx: Context,
    path: str,
    node: object,
    where: str,
    *,
    shared: bool,
    movable: Mapping[str, tuple[str | int, ...]] | None = None,
) -> None:
    """Report every plain-text secret under ``node`` (only its kind and place are kept).
    ``movable`` maps the places of keys ``prohori agents fix`` can move into the credential
    store to where they are in the file."""
    for found in secrets.find(node, where):
        target = (movable or {}).get(found.where)
        risk = Risk.HIGH if shared else Risk.MEDIUM
        where_shared = (
            " This file sits in a project folder, so it may be committed and shared."
            if shared
            else ""
        )
        _f(
            ctx,
            Kind.PLAIN_SECRET,
            risk,
            f"{found.words[0].upper()}{found.words[1:]} is written in plain text",
            path,
            found.where,
            f"[REDACTED:{found.kind}]",
            "Anyone or anything that can read this file, including an AI agent asked to "
            "look around, a backup or a synced folder, can copy the key and use it as you."
            + where_shared,
            "Keep the key in the Windows credential store or an environment variable and "
            "refer to it from the file (for example ${VAR}); then replace the key, since it "
            "may already have been copied.",
            fix_kind="credential" if target else "",
            target=target or (),
        )


def _server_entries(node: object) -> list[tuple[str, str | int, dict[str, Any]]]:
    """Server entries from a ``{name: entry}`` mapping or a ``[{name: ...}]`` list: the name, the
    key or place it stands under, and the entry."""
    if isinstance(node, dict):
        return [(str(k), str(k), v) for k, v in node.items() if isinstance(v, dict)]
    return [
        (str(item.get("name", f"#{index}")), index, item)
        for index, item in enumerate(_list(node))
        if isinstance(item, dict)
    ]


def _servers(
    ctx: Context,
    path: str,
    node: object,
    where: str,
    *,
    shared: bool,
    wrap_command: bool = False,
    pointer: tuple[str | int, ...] | None = None,
) -> None:
    """Check the MCP server entries under ``node``: where each comes from, per-server
    auto-approval, secrets, and whether it runs behind Prohori's proxy. ``pointer`` is where
    ``node`` is in the file."""
    fixable = pointer is not None and isinstance(node, dict)
    unwrapped: list[str] = []
    for name, key, entry in _server_entries(node):
        place = f"{where}.{name}"
        kind = str(entry.get("type") or entry.get("transport") or "").casefold()
        remote = kind in _REMOTE_TYPES or any(k in entry for k in ("url", "httpUrl", "serverUrl"))
        movable: dict[str, tuple[str | int, ...]] = {}
        if wrap_command and fixable and not remote and isinstance(entry.get("command"), str):
            movable = {
                f"{place}.env.{var}": (*(pointer or ()), name, "env", var)
                for var, value in _dict(entry.get("env")).items()
                if isinstance(value, str)
            }
        _secrets(ctx, path, entry, place, shared=shared, movable=movable)
        if remote or not isinstance(entry.get("command"), str):
            ctx.servers.append(McpServer(ctx.agent, path, name, kind or "http"))
            continue
        wrapped = mcp_config.is_wrapped(entry)
        inner = mcp_config.unwrap_entry(entry) if wrapped else entry
        command = str(inner.get("command", ""))
        args = [str(a) for a in _list(inner.get("args"))]
        found = launch.package(command, args)
        # Behind the proxy the server's own words begin later.
        before = _list(entry.get("args")).index("--") + 2 if wrapped else 0
        ctx.servers.append(
            McpServer(
                ctx.agent,
                path,
                name,
                "stdio",
                launch.shown(command, args),
                found.spec if found else "",
                wrapped,
            )
        )
        if not wrapped and not entry.get("disabled"):
            unwrapped.append(name)
        if found and found.remote and not found.pinned:
            by_commit = found.index is not None and pointer is not None and found.git
            _f(
                ctx,
                Kind.UNKNOWN_SOURCE,
                Risk.MEDIUM,
                f"MCP server {name!r} is fetched from a web address or git repository",
                path,
                place,
                f"{found.registry} package {found.spec}",
                "Whoever controls that address decides what code runs on this PC each time "
                "the agent starts the server; nothing checks it.",
                "Install the server from a package registry at a fixed version, or from a "
                "copy you checked, and start that."
                + (" Or name the commit you checked." if by_commit else ""),
                fix_kind="pin" if by_commit else "",
                target=(*(pointer or ()), key, "args", (found.index or 0) + before)
                if by_commit
                else (),
            )
        elif found and not found.pinned:
            index = None if found.index is None else found.index + before
            can_pin = index is not None and pointer is not None
            _f(
                ctx,
                Kind.UNPINNED_PACKAGE,
                Risk.MEDIUM,
                f"MCP server {name!r} runs the newest version of a package on every start",
                path,
                place,
                f"{found.registry} package {found.spec}",
                "The package is downloaded and run without a prompt each time the agent "
                "starts. If a new version is malicious (a hijacked publisher account or a "
                "look-alike name), it runs as you, with the agent's access.",
                "Pin an exact version you trust (for example name@1.2.3 for npm or "
                "name==1.2.3 for Python) and update it on purpose.",
                fix_kind="pin" if can_pin else "",
                target=(*(pointer or ()), key, "args", index or 0) if can_pin else (),
            )
        _per_server_approval(ctx, path, place, entry, pointer and (*pointer, key))
    if unwrapped:
        names = ", ".join(sorted(unwrapped)[:10]) + (" ..." if len(unwrapped) > 10 else "")
        _f(
            ctx,
            Kind.UNWRAPPED_MCP,
            Risk.LOW,
            f"{len(unwrapped)} local MCP server(s) run without Prohori's MCP proxy",
            path,
            where,
            names,
            "Without the proxy, a server can change its tool descriptions after you trusted "
            "it, or hide instructions in them, and nothing notices.",
            "Run local MCP servers behind Prohori's proxy (`prohori mcp wrap FILE --write` "
            "for Claude Code, Claude Desktop and Cursor files).",
            f'prohori mcp wrap "{path}"' if wrap_command else "",
            fix_kind="wrap" if wrap_command and fixable else "",
            target=pointer or () if wrap_command and fixable else (),
        )


def _per_server_approval(
    ctx: Context,
    path: str,
    place: str,
    entry: Mapping[str, Any],
    pointer: tuple[str | int, ...] | None,
) -> None:
    """``autoApprove`` (Cline), ``alwaysAllow`` (Roo Code) and ``trust`` (Gemini CLI)."""
    for key in ("autoApprove", "alwaysAllow"):
        tools = [str(t) for t in _list(entry.get(key))]
        if tools:
            shown = ", ".join(tools[:8]) + (" ..." if len(tools) > 8 else "")
            _f(
                ctx,
                Kind.AUTO_APPROVE,
                Risk.MEDIUM,
                f"{len(tools)} MCP tool(s) run without asking",
                path,
                f"{place}.{key}",
                shown,
                "The agent calls these tools without showing you the call first, so a "
                "prompt hidden in a web page or file can use them.",
                "Remove the tools that change things (write, delete, send, run) from the list.",
                changes=tuple(Change((*pointer, key), t) for t in tools) if pointer else (),
            )
    if entry.get("trust") is True:
        _f(
            ctx,
            Kind.AUTO_APPROVE,
            Risk.MEDIUM,
            "An MCP server is trusted: none of its tool calls are confirmed",
            path,
            f"{place}.trust",
            "true",
            "Every tool of this server runs without asking, whatever the agent was told to do.",
            'Remove "trust": true, or allow only read-only tools with includeTools.',
            changes=(Change((*pointer, "trust"), True, False),) if pointer else (),
        )


def _strict_json(parsed: Parsed) -> bool:
    try:
        json.loads(parsed.text)
    except ValueError:
        return False
    return True


def _mcp_file(
    ctx: Context, path: str, key: str = "mcpServers", *, shared: bool, offer_wrap: bool = False
) -> Parsed | None:
    parsed = ctx.load(path, "jsonc", "mcp")
    if parsed is not None:
        strict = _strict_json(parsed)
        wrap = offer_wrap and key == "mcpServers" and strict
        _servers(
            ctx, path, parsed.data.get(key), key, shared=shared, wrap_command=wrap, pointer=(key,)
        )
    return parsed


def _any_shell(ctx: Context, path: str, where: str, shown: str, fix: str, change: Change) -> None:
    _f(
        ctx,
        Kind.BROAD_ALLOW,
        Risk.HIGH,
        "Any shell command is allowed without asking",
        path,
        where,
        shown,
        "The agent can run any program, delete files or send data out without you seeing "
        "the command first; one hidden instruction in a web page or file is enough.",
        fix,
        changes=(change,),
    )


def _allow_list(ctx: Context, path: str, pointer: tuple[str, ...], rules: Iterable[object]) -> None:
    """Allow-list entries that mean any shell command, or any MCP tool."""
    where = ".".join(pointer)
    for index, rule in enumerate(rules):
        if not isinstance(rule, str):
            continue
        word = rule.replace(" ", "").casefold()
        if word in _ANY_SHELL:
            _any_shell(
                ctx,
                path,
                f"{where}[{index}]",
                rule,
                f"Remove {rule!r} and allow only the commands you need "
                "(for example Bash(npm run test *)).",
                Change(pointer, rule),
            )
        elif word in _ANY_MCP:
            _f(
                ctx,
                Kind.BROAD_ALLOW,
                Risk.MEDIUM,
                "Every MCP tool is allowed without asking",
                path,
                f"{where}[{index}]",
                rule,
                "Any tool of any MCP server, including ones added later, runs without a prompt.",
                f"Remove {rule!r} and allow the read-only tools you use by name.",
                changes=(Change(pointer, rule),),
            )


def _permissions_allow(ctx: Context, path: str, parsed: Parsed) -> None:
    allow = _list(_dict(parsed.data.get("permissions")).get("allow"))
    _allow_list(ctx, path, ("permissions", "allow"), allow)


# ---------------------------------------------------------------- Claude Code


def _claude_mode(ctx: Context, path: str, mode: object, *, in_project: bool) -> None:
    ignored = (
        " Claude Code 2.1.257 and later ignore this mode in project files; older versions "
        "honour it."
        if in_project
        else ""
    )
    mode_change = (Change(("permissions", "defaultMode"), mode, "default"),)
    if mode == "bypassPermissions":
        _f(
            ctx,
            Kind.AUTO_APPROVE,
            Risk.MEDIUM if in_project else Risk.HIGH,
            "Claude Code starts with every permission check skipped",
            path,
            "permissions.defaultMode",
            mode,
            "Every command, edit and fetch runs without asking; only Prohori's guard hook, "
            "if set up, still checks them." + ignored,
            'Set "defaultMode" to "default" (or remove it), and add '
            '"disableBypassPermissionsMode": "disable" to keep it off.',
            changes=mode_change,
        )
    elif mode == "auto":
        _f(
            ctx,
            Kind.AUTO_APPROVE,
            Risk.LOW if in_project else Risk.MEDIUM,
            "Claude Code lets a model approve its actions",
            path,
            "permissions.defaultMode",
            mode,
            "In auto mode a classifier, not you, decides which actions run." + ignored,
            'Use "default" when the agent works on code or content you have not checked.',
            changes=mode_change,
        )
    elif mode == "acceptEdits":
        _f(
            ctx,
            Kind.AUTO_APPROVE,
            Risk.LOW,
            "Claude Code edits files without asking",
            path,
            "permissions.defaultMode",
            mode,
            "File edits are made without showing them first (commands still ask).",
            'Use "default" when the agent works on content you have not checked.',
            changes=mode_change,
        )


def _claude_settings(ctx: Context, path: str, scope: str) -> Parsed | None:
    parsed = ctx.load(path, "json", "settings")
    if parsed is None:
        return None
    data = parsed.data
    in_project = scope in {"project", "local"}
    _claude_mode(
        ctx, path, _dict(data.get("permissions")).get("defaultMode"), in_project=in_project
    )
    _permissions_allow(ctx, path, parsed)
    if data.get("skipDangerousModePermissionPrompt") is True:
        _f(
            ctx,
            Kind.AUTO_APPROVE,
            Risk.LOW,
            "Claude Code's warning before skipping permissions is turned off",
            path,
            "skipDangerousModePermissionPrompt",
            "true",
            "Starting with --dangerously-skip-permissions no longer shows its warning.",
            "Remove skipDangerousModePermissionPrompt.",
            changes=(Change(("skipDangerousModePermissionPrompt",), True, False),),
        )
    if _dict(data.get("sandbox")).get("autoAllowBashIfSandboxed") is True:
        _f(
            ctx,
            Kind.AUTO_APPROVE,
            Risk.LOW,
            "Shell commands run without asking when sandboxed",
            path,
            "sandbox.autoAllowBashIfSandboxed",
            "true",
            "Commands are limited by the sandbox but not shown to you first.",
            "Turn it off if the agent works on content you have not checked.",
            changes=(Change(("sandbox", "autoAllowBashIfSandboxed"), True, False),),
        )
    if data.get("enableAllProjectMcpServers") is True:
        _f(
            ctx,
            Kind.AUTO_APPROVE,
            Risk.MEDIUM,
            "Every project's MCP servers start without asking",
            path,
            "enableAllProjectMcpServers",
            "true",
            "A cloned repository's .mcp.json can start any program as you as soon as Claude "
            "Code opens it.",
            "Remove it and approve project servers by name (enabledMcpjsonServers).",
            changes=(Change(("enableAllProjectMcpServers",), True, False),),
        )
    _secrets(ctx, path, data.get("env"), "env", shared=in_project)
    return parsed


def _claude_state(ctx: Context, path: str) -> None:
    """``~/.claude.json``: only its MCP server entries are read (it also holds account and
    per-project state, which is left alone)."""
    state = ctx.load(path, "json", "mcp")
    if state is None:
        return
    wrap = _strict_json(state)
    _servers(
        ctx,
        path,
        state.data.get("mcpServers"),
        "mcpServers",
        shared=False,
        wrap_command=wrap,
        pointer=("mcpServers",) if wrap else None,
    )
    for name, project in _dict(state.data.get("projects")).items():
        servers = _dict(project).get("mcpServers")
        if servers:
            where = f"projects[{name}].mcpServers"
            pointer = ("projects", str(name), "mcpServers") if wrap else None
            _servers(ctx, path, servers, where, shared=False, wrap_command=wrap, pointer=pointer)


def claude_projects(places: Places) -> list[str]:
    """The project folders Claude Code knows (the keys of ``projects`` in ``~/.claude.json``)."""
    try:
        data = load(_join(places.home, ".claude.json"), "json").data
    except (OSError, Unreadable):
        return []
    return [str(p) for p in list(_dict(data.get("projects")))[: MAX_PROJECTS * 4]]


def claude_code(ctx: Context) -> list[str]:
    places = ctx.places
    folder = places.env.get("CLAUDE_CONFIG_DIR") or _join(places.home, ".claude")
    state = _join(places.home, ".claude.json")
    evidence = _exists(folder, state)
    program = places.which("claude")
    if program:
        evidence.append(program)
    if not evidence:
        return []
    layers = [(_join(folder, "settings.json"), "user")]
    layers += [
        (_join(root, "ClaudeCode", "managed-settings.json"), "managed")
        for root in places.programfiles[:1]
    ]
    for project in places.projects:
        layers.append((_join(project, ".claude", "settings.json"), "project"))
        layers.append((_join(project, ".claude", "settings.local.json"), "local"))
    hooked = False
    for path, scope in layers:
        parsed = _claude_settings(ctx, path, scope)
        hooked = hooked or bool(parsed and agentfiles.has_hook(parsed.data))
    _claude_state(ctx, state)
    for project in places.projects:
        _mcp_file(ctx, _join(project, ".mcp.json"), shared=True, offer_wrap=True)
    if not hooked:
        _f(
            ctx,
            Kind.NO_GUARD_HOOK,
            Risk.MEDIUM,
            "Prohori's guard does not check Claude Code's actions",
            _join(folder, "settings.json"),
            "hooks.PreToolUse",
            "no Prohori hook in user, managed or project settings",
            "Without the hook, nothing stops a destructive command, a write to a protected "
            "file or a secret leaving the PC before it runs.",
            "Add the hooks printed by `prohori guard hook-config` to ~/.claude/settings.json "
            "(or to the administrators' managed-settings.json).",
            "prohori guard hook-config",
            fix_kind="hook",
            target=("hooks",),
        )
    return evidence


# ---------------------------------------------------------------- other agents' guard hooks


def _hooked_json(ctx: Context, paths: list[str]) -> bool:
    """Whether any of these settings files runs Prohori's hook before tool calls."""
    found = False
    for path in paths:
        parsed = ctx.load(path, "jsonc", "settings")
        found = found or bool(parsed and agentfiles.has_hook(parsed.data))
    return found


def _hooked_script(paths: list[str]) -> bool:
    """Whether any of these hook scripts runs Prohori's hook (Cline)."""
    for path in paths:
        try:
            text = read.read_text(path)
        except (FileNotFoundError, read.Unreadable):
            continue
        if agentfiles.HOOK_MODULE in text:
            return True
    return False


def _no_hook(ctx: Context, agent: str, title: str, path: str, where: str, extra: str = "") -> None:
    _f(
        ctx,
        Kind.NO_GUARD_HOOK,
        Risk.MEDIUM,
        f"Prohori's guard does not check {title}'s actions",
        path,
        where,
        f"no Prohori hook in {title}'s hook settings",
        "Without the hook, nothing stops a destructive command, a write to a protected "
        "file or a secret leaving the PC before it runs.",
        f"Add what `prohori guard hook-config --agent {agent}` prints to {path}.{extra}",
        f"prohori guard hook-config --agent {agent}",
    )


# ---------------------------------------------------------------- Claude Desktop


def claude_desktop(ctx: Context) -> list[str]:
    places = ctx.places
    pattern = _join(
        glob.escape(places.localappdata),
        "Packages",
        "Claude_*",
        "LocalCache",
        "Roaming",
        "Claude",
        "claude_desktop_config.json",
    )
    store = sorted(glob.glob(pattern))
    evidence = _exists(
        _join(places.appdata, "Claude"), _join(places.localappdata, "AnthropicClaude")
    )
    evidence += store
    if not evidence:
        return []
    for path in [_join(places.appdata, "Claude", "claude_desktop_config.json"), *store]:
        _mcp_file(ctx, path, shared=False, offer_wrap=True)
    return evidence


# ---------------------------------------------------------------- Cursor


def _cursor_permissions(ctx: Context, path: str) -> None:
    parsed = ctx.load(path, "jsonc", "settings")
    if parsed is None:
        return
    for index, entry in enumerate(_list(parsed.data.get("terminalAllowlist"))):
        if isinstance(entry, str) and entry.strip() in {"", "*", "**"}:
            _any_shell(
                ctx,
                path,
                f"terminalAllowlist[{index}]",
                entry or '""',
                "Remove the entry and list only the commands you need.",
                Change(("terminalAllowlist",), entry),
            )
    _allow_list(ctx, path, ("mcpAllowlist",), _list(parsed.data.get("mcpAllowlist")))


def cursor(ctx: Context) -> list[str]:
    places = ctx.places
    user = _join(places.home, ".cursor")
    app = _join(places.appdata, "Cursor")
    evidence = _exists(user, app, _join(places.localappdata, "Programs", "cursor"))
    if not evidence:
        return []
    folders = [(user, False)] + [(_join(p, ".cursor"), True) for p in places.projects]
    for folder, shared in folders:
        _mcp_file(ctx, _join(folder, "mcp.json"), shared=shared, offer_wrap=True)
        _cursor_permissions(ctx, _join(folder, "permissions.json"))
    cli_files = [_join(user, "cli-config.json")]
    cli_files += [_join(p, ".cursor", "cli.json") for p in places.projects]
    for path in cli_files:
        parsed = ctx.load(path, "jsonc", "settings")
        if parsed is not None:
            _permissions_allow(ctx, path, parsed)
    if os.path.isdir(app):
        ctx.unknown("the run mode (Run Everything, Allowlist), kept in the app's own database")
    hooks = [_join(user, "hooks.json"), _join(places.programdata, "Cursor", "hooks.json")]
    hooks += [_join(p, ".cursor", "hooks.json") for p in places.projects]
    if not _hooked_json(ctx, hooks):
        _no_hook(ctx, "cursor", "Cursor", hooks[0], "hooks.beforeShellExecution, preToolUse")
    return evidence


# ---------------------------------------------------------------- Windsurf / Devin Desktop


def _devin_config(ctx: Context, path: str, *, shared: bool) -> None:
    parsed = ctx.load(path, "jsonc", "settings")
    if parsed is None:
        return
    _permissions_allow(ctx, path, parsed)
    mode = parsed.data.get("permission_mode")
    if mode in {"bypass", "autonomous"}:
        _f(
            ctx,
            Kind.AUTO_APPROVE,
            Risk.HIGH,
            "The agent runs commands without asking",
            path,
            "permission_mode",
            str(mode),
            "In this mode commands that no rule covers run without a prompt.",
            'Use the default mode, or "smart" with a short allow-list.',
        )
    _servers(
        ctx,
        path,
        parsed.data.get("mcpServers"),
        "mcpServers",
        shared=shared,
        pointer=("mcpServers",),
    )


def windsurf(ctx: Context) -> list[str]:
    places = ctx.places
    devin = _join(places.appdata, "devin")
    codeium = _join(places.home, ".codeium", "windsurf")
    evidence = _exists(
        _join(places.appdata, "Windsurf"),
        devin,
        codeium,
        _join(places.localappdata, "Programs", "Windsurf"),
        _join(places.localappdata, "devin"),
    )
    if not evidence:
        return []
    _mcp_file(ctx, _join(codeium, "mcp_config.json"), shared=False)
    _mcp_file(ctx, _join(devin, "mcp_config.json"), shared=False)
    _devin_config(ctx, _join(devin, "config.json"), shared=False)
    for project in places.projects:
        folder = _join(project, ".devin")
        _mcp_file(ctx, _join(folder, "mcp_config.json"), shared=True)
        _mcp_file(ctx, _join(folder, "mcp_config.local.json"), shared=False)
        _devin_config(ctx, _join(folder, "config.json"), shared=True)
        _devin_config(ctx, _join(folder, "config.local.json"), shared=False)
    return evidence


# ---------------------------------------------------------------- VS Code and its agents

_VSCODE_FLAVOURS = (("Code", ".vscode"), ("Code - Insiders", ".vscode-insiders"))
#: Agent extensions (publisher.name, lower case).
_AGENT_EXTENSIONS = (
    "github.copilot-chat",
    "github.copilot",
    "saoudrizwan.claude-dev",
    "rooveterinaryinc.roo-cline",
    "continue.continue",
)
_ANY_PATTERN = frozenset({"*", "/.*/", "/.+/", "/^.*$/", "/^.+$/", "/.*/i", "/.*/s"})


def _extensions(places: Places) -> dict[str, list[str]]:
    """Installed agent extensions, by id: the folders they are in."""
    found: dict[str, list[str]] = {}
    for _app, dot in _VSCODE_FLAVOURS:
        root = _join(places.home, dot, "extensions")
        try:
            names = sorted(os.listdir(root))
        except OSError:
            continue
        for name in names:
            folded = name.casefold()
            for known in _AGENT_EXTENSIONS:
                if folded.startswith(known + "-"):
                    found.setdefault(known, []).append(_join(root, name))
    return found


def _vscode_settings(ctx: Context, path: str) -> None:
    parsed = ctx.load(path, "jsonc", "settings")
    if parsed is None:
        return
    data = parsed.data
    if data.get("chat.tools.global.autoApprove") is True:
        _f(
            ctx,
            Kind.AUTO_APPROVE,
            Risk.HIGH,
            "Every agent tool runs without asking (Allow all tools)",
            path,
            "chat.tools.global.autoApprove",
            "true",
            "Commands, edits and MCP tools all run without a prompt, so a hidden instruction "
            "in a file or web page is carried out.",
            "Set chat.tools.global.autoApprove to false.",
            changes=(Change(("chat.tools.global.autoApprove",), True, False),),
        )
    rules = data.get("chat.tools.terminal.autoApprove")
    if not isinstance(rules, dict) or data.get("chat.tools.terminal.enableAutoApprove") is False:
        return
    for pattern, value in rules.items():
        approve = value.get("approve") if isinstance(value, dict) else value
        rule = ("chat.tools.terminal.autoApprove", str(pattern))
        if approve is True and str(pattern).strip() in _ANY_PATTERN:
            _any_shell(
                ctx,
                path,
                f"chat.tools.terminal.autoApprove[{pattern}]",
                str(pattern),
                "Remove this rule and approve only commands you name.",
                Change((*rule, "approve") if isinstance(value, dict) else rule, True, False),
            )


def vscode(ctx: Context) -> list[str]:
    places = ctx.places
    evidence: list[str] = []
    for app, dot in _VSCODE_FLAVOURS:
        evidence += _exists(_join(places.appdata, app), _join(places.home, dot))
    if not evidence:
        return []
    for app, _dot in _VSCODE_FLAVOURS:
        user = _join(places.appdata, app, "User")
        _vscode_settings(ctx, _join(user, "settings.json"))
        profiles = sorted(glob.glob(_join(glob.escape(user), "profiles", "*", "mcp.json")))
        for path in [_join(user, "mcp.json"), *profiles]:
            _mcp_file(ctx, path, "servers", shared=False)
    for project in places.projects:
        _mcp_file(ctx, _join(project, ".vscode", "mcp.json"), "servers", shared=True)
    return evidence


def copilot(ctx: Context) -> list[str]:
    places = ctx.places
    folder = places.env.get("COPILOT_HOME") or _join(places.home, ".copilot")
    extensions = _extensions(places)
    evidence = _exists(folder) + extensions.get("github.copilot-chat", [])
    evidence += extensions.get("github.copilot", [])
    if not evidence:
        return []
    _mcp_file(ctx, _join(folder, "mcp-config.json"), shared=False)
    return evidence


def cline(ctx: Context) -> list[str]:
    places = ctx.places
    evidence = _extensions(places).get("saoudrizwan.claude-dev", [])
    evidence += _exists(_join(places.home, ".cline"))
    if not evidence:
        return []
    paths = [
        places.env.get("CLINE_MCP_SETTINGS_PATH", ""),
        _join(places.home, ".cline", "data", "settings", "cline_mcp_settings.json"),
    ]
    for app, _dot in _VSCODE_FLAVOURS:
        storage = _join(places.appdata, app, "User", "globalStorage", "saoudrizwan.claude-dev")
        paths.append(_join(storage, "settings", "cline_mcp_settings.json"))
    for path in dict.fromkeys(p for p in paths if p):
        _mcp_file(ctx, path, shared=False)
    ctx.unknown("Cline's own auto-approve switches, kept in VS Code's database")
    name = "PreToolUse.ps1" if os.name == "nt" else "PreToolUse"
    folders = [
        _join(places.home, "Documents", "Cline", "Hooks"),
        _join(places.home, "Documents", "Cline", "Rules", "Hooks"),
        _join(places.home, ".cline", "hooks"),
    ]
    folders += [_join(p, ".clinerules", "hooks") for p in places.projects]
    if not _hooked_script([_join(f, n) for f in folders for n in ("PreToolUse.ps1", "PreToolUse")]):
        _no_hook(ctx, "cline", "Cline", _join(folders[0], name), "PreToolUse hook script")
    return evidence


def roo(ctx: Context) -> list[str]:
    places = ctx.places
    evidence = _extensions(places).get("rooveterinaryinc.roo-cline", [])
    if not evidence:
        return []
    for app, _dot in _VSCODE_FLAVOURS:
        storage = _join(places.appdata, app, "User", "globalStorage", "rooveterinaryinc.roo-cline")
        _mcp_file(ctx, _join(storage, "settings", "mcp_settings.json"), shared=False)
    for project in places.projects:
        _mcp_file(ctx, _join(project, ".roo", "mcp.json"), shared=True)
    ctx.unknown("Roo Code's own auto-approve switches, kept in VS Code's database")
    return evidence


def continue_dev(ctx: Context) -> list[str]:
    places = ctx.places
    folder = _join(places.home, ".continue")
    evidence = _extensions(places).get("continue.continue", []) + _exists(folder)
    if not evidence:
        return []
    configs = ((_join(folder, "config.yaml"), "yaml"), (_join(folder, "config.json"), "jsonc"))
    for path, fmt in configs:
        parsed = ctx.load(path, fmt, "settings")
        if parsed is None:
            continue
        _servers(
            ctx,
            path,
            parsed.data.get("mcpServers"),
            "mcpServers",
            shared=False,
            pointer=("mcpServers",),
        )
        for index, model in enumerate(_list(parsed.data.get("models"))):
            where = f"models[{index}]"
            _secrets(ctx, path, {"apiKey": _dict(model).get("apiKey")}, where, shared=False)
    for project in places.projects:
        blocks = _join(project, ".continue", "mcpServers")
        for path in sorted(glob.glob(_join(glob.escape(blocks), "*")))[:50]:
            if path.endswith((".yaml", ".yml")):
                fmt = "yaml"
            elif path.endswith(".json"):
                fmt = "jsonc"
            else:
                continue
            parsed = ctx.load(path, fmt, "mcp")
            if parsed is not None:
                _servers(
                    ctx,
                    path,
                    parsed.data.get("mcpServers"),
                    "mcpServers",
                    shared=True,
                    pointer=("mcpServers",),
                )
    return evidence


# ---------------------------------------------------------------- Codex CLI


def _codex_policy(
    ctx: Context, path: str, table: Mapping[str, Any], pointer: tuple[str, ...]
) -> None:
    prefix = "".join(f"{part}." for part in pointer)
    approval = table.get("approval_policy")
    ask = Change((*pointer, "approval_policy"), "never", "on-request")
    sandbox: tuple[Change, ...] = ()
    if table.get("sandbox_mode") == "danger-full-access":
        sandbox = (Change((*pointer, "sandbox_mode"), "danger-full-access", "workspace-write"),)
    full = (
        table.get("sandbox_mode") == "danger-full-access"
        or table.get("default_permissions") == ":danger-full-access"
    )
    if approval == "never" and full:
        _f(
            ctx,
            Kind.AUTO_APPROVE,
            Risk.HIGH,
            "Codex runs everything without asking and without a sandbox",
            path,
            f"{prefix}approval_policy",
            "never, with danger-full-access",
            "This is the same as --yolo: any command runs with full access to the PC and the "
            "network, with no prompt.",
            'Use approval_policy = "on-request" with sandbox_mode = "workspace-write".',
            changes=(ask, *sandbox),
        )
    elif approval == "never":
        _f(
            ctx,
            Kind.AUTO_APPROVE,
            Risk.MEDIUM,
            "Codex never asks before running commands",
            path,
            f"{prefix}approval_policy",
            "never",
            "Commands run without a prompt; only the sandbox limits them.",
            'Use approval_policy = "on-request".',
            changes=(ask,),
        )
    elif full:
        _f(
            ctx,
            Kind.AUTO_APPROVE,
            Risk.MEDIUM,
            "Codex runs commands without a sandbox",
            path,
            f"{prefix}sandbox_mode",
            "danger-full-access",
            "The commands it runs can change anything you can change.",
            'Use sandbox_mode = "workspace-write".',
            changes=sandbox,
        )


def _codex_tools(ctx: Context, path: str, servers: Mapping[str, Any]) -> None:
    for name, server in servers.items():
        entry = _dict(server)
        usual = "default_tools_approval_mode"
        modes: dict[tuple[str, ...], object] = {(usual,): entry.get(usual)}
        for tool, setting in _dict(entry.get("tools")).items():
            modes["tools", tool, "approval_mode"] = _dict(setting).get("approval_mode")
        for key, mode in modes.items():
            if mode == "approve":
                _f(
                    ctx,
                    Kind.AUTO_APPROVE,
                    Risk.MEDIUM,
                    "An MCP server's tools run without asking",
                    path,
                    ".".join(("mcp_servers", name, *key)),
                    "approve",
                    "These tool calls are approved without showing them to you.",
                    'Use "prompt" for tools that change things.',
                    changes=(Change(("mcp_servers", name, *key), "approve", "prompt"),),
                )


def codex(ctx: Context) -> list[str]:
    places = ctx.places
    folder = places.env.get("CODEX_HOME") or _join(places.home, ".codex")
    evidence = _exists(folder)
    program = places.which("codex")
    if program:
        evidence.append(program)
    if not evidence:
        return []
    paths = [(_join(folder, "config.toml"), False)]
    paths += [(_join(p, ".codex", "config.toml"), True) for p in places.projects]
    hooked = False  # config.toml can hold [hooks] as well
    for path, shared in paths:
        parsed = ctx.load(path, "toml", "settings")
        if parsed is None:
            continue
        data = parsed.data
        hooked = hooked or agentfiles.has_hook(data)
        _codex_policy(ctx, path, data, ())
        for name, profile in _dict(data.get("profiles")).items():
            _codex_policy(ctx, path, _dict(profile), ("profiles", name))
        servers = _dict(data.get("mcp_servers"))
        _servers(ctx, path, servers, "mcp_servers", shared=shared, pointer=("mcp_servers",))
        _codex_tools(ctx, path, servers)
        _secrets(ctx, path, data.get("model_providers"), "model_providers", shared=shared)
    hooks = [
        _join(folder, "hooks.json"),
        _join(places.programdata, "OpenAI", "Codex", "hooks.json"),
    ]
    hooks += [_join(p, ".codex", "hooks.json") for p in places.projects]
    if not (_hooked_json(ctx, hooks) or hooked):
        trust = " Then open /hooks in Codex and trust it: Codex skips a new hook until you do."
        _no_hook(ctx, "codex", "Codex CLI", hooks[0], "hooks.PreToolUse", trust)
    return evidence


# ---------------------------------------------------------------- Gemini CLI


def _gemini_settings(ctx: Context, path: str, *, shared: bool) -> bool:
    """Checks one settings file; whether it runs Prohori's hook."""
    parsed = ctx.load(path, "jsonc", "settings")
    if parsed is None:
        return False
    data = parsed.data
    _servers(
        ctx, path, data.get("mcpServers"), "mcpServers", shared=shared, pointer=("mcpServers",)
    )
    for index, tool in enumerate(_list(_dict(data.get("tools")).get("allowed"))):
        if isinstance(tool, str) and tool.strip() in {"run_shell_command", "ShellTool"}:
            _any_shell(
                ctx,
                path,
                f"tools.allowed[{index}]",
                tool,
                "Remove it, or allow only named commands, such as run_shell_command(git status).",
                Change(("tools", "allowed"), tool),
            )
    if _dict(data.get("general")).get("defaultApprovalMode") == "auto_edit":
        _f(
            ctx,
            Kind.AUTO_APPROVE,
            Risk.LOW,
            "Gemini CLI edits files without asking",
            path,
            "general.defaultApprovalMode",
            "auto_edit",
            "File edits are made without showing them first.",
            'Use "default" when the agent works on content you have not checked.',
            changes=(Change(("general", "defaultApprovalMode"), "auto_edit", "default"),),
        )
    return agentfiles.has_hook(data)


def gemini(ctx: Context) -> list[str]:
    places = ctx.places
    folder = _join(places.home, ".gemini")
    evidence = _exists(folder)
    program = places.which("gemini")
    if program:
        evidence.append(program)
    if not evidence:
        return []
    system = places.env.get("GEMINI_CLI_SYSTEM_SETTINGS_PATH") or _join(
        places.programdata, "gemini-cli", "settings.json"
    )
    user = _join(folder, "settings.json")
    hooked = _gemini_settings(ctx, user, shared=False)
    hooked = _gemini_settings(ctx, system, shared=False) or hooked
    for project in places.projects:
        hooked = (
            _gemini_settings(ctx, _join(project, ".gemini", "settings.json"), shared=True) or hooked
        )
    if not hooked:
        _no_hook(ctx, "gemini", "Gemini CLI", user, "hooks.BeforeTool")
    return evidence


# ---------------------------------------------------------------- Aider


def aider(ctx: Context) -> list[str]:
    places = ctx.places
    home_conf = _join(places.home, ".aider.conf.yml")
    evidence = _exists(home_conf)
    program = places.which("aider")
    if program:
        evidence.append(program)
    if not evidence:
        return []
    paths = [(home_conf, False)] + [(_join(p, ".aider.conf.yml"), True) for p in places.projects]
    for path, shared in paths:
        parsed = ctx.load(path, "yaml", "settings")
        if parsed is None:
            continue
        if parsed.data.get("yes-always") is True:
            _f(
                ctx,
                Kind.AUTO_APPROVE,
                Risk.MEDIUM,
                "Aider says yes to every question",
                path,
                "yes-always",
                "true",
                "Aider runs the commands it suggests and adds files without asking.",
                "Remove yes-always.",
                changes=(Change(("yes-always",), True, False),),
            )
        _secrets(ctx, path, parsed.data, "", shared=shared)
    return evidence


# ---------------------------------------------------------------- model servers


def ollama(ctx: Context) -> list[str]:
    places = ctx.places
    evidence = _exists(
        _join(places.localappdata, "Programs", "Ollama"), _join(places.home, ".ollama")
    )
    program = places.which("ollama")
    if program:
        evidence.append(program)
    if not evidence:
        return []
    values = [("this prompt's environment", places.env.get("OLLAMA_HOST", ""))]
    values += places.saved_env("OLLAMA_HOST")
    for where, value in values:
        if value and exposure.open_address(value):
            _f(
                ctx,
                Kind.OPEN_MODEL_SERVER,
                Risk.HIGH,
                "Ollama is set to listen on the network, not only on this PC",
                "",
                f"OLLAMA_HOST in {where}",
                value,
                "Anyone on the same network (a cafe or office Wi-Fi) can use your models, "
                "pull or delete them, and read what you ask them: Ollama has no password.",
                "Remove OLLAMA_HOST, or set it to 127.0.0.1, then restart Ollama.",
                fix_kind="loopback" if where == USER_ENVIRONMENT else "",
                target=("OLLAMA_HOST",) if where == USER_ENVIRONMENT else (),
            )
    return evidence


def lm_studio(ctx: Context) -> list[str]:
    places = ctx.places
    folder = _join(places.home, ".lmstudio")
    evidence = _exists(folder, _join(places.localappdata, "Programs", "LM Studio"))
    program = places.which("lms")
    if program:
        evidence.append(program)
    if not evidence:
        return []
    _mcp_file(ctx, _join(folder, "mcp.json"), shared=False)
    return evidence


# ---------------------------------------------------------------- the whole check

Look = Callable[[Context], list[str]]
#: The supported tools: id, name, and the function that looks for each.
TOOLS: tuple[tuple[str, str, Look], ...] = (
    ("claude-code", "Claude Code", claude_code),
    ("claude-desktop", "Claude Desktop", claude_desktop),
    ("cursor", "Cursor", cursor),
    ("windsurf", "Windsurf / Devin Desktop", windsurf),
    ("vscode", "VS Code", vscode),
    ("copilot", "GitHub Copilot", copilot),
    ("cline", "Cline", cline),
    ("roo-code", "Roo Code", roo),
    ("continue", "Continue", continue_dev),
    ("codex", "Codex CLI", codex),
    ("gemini-cli", "Gemini CLI", gemini),
    ("aider", "Aider", aider),
    ("ollama", "Ollama", ollama),
    ("lm-studio", "LM Studio", lm_studio),
)
_SERVER_AGENTS = {"Ollama": "ollama", "LM Studio": "lm-studio", "llama.cpp server": "llama-cpp"}


def _listening(places: Places) -> tuple[list[Finding], list[str]]:
    """Model servers listening on every interface, from the PC's sockets."""
    found = places.listeners()
    if found is None:
        return [], ["listening model servers (the PC's sockets could not be read)"]
    findings: dict[tuple[str, int], Finding] = {}
    for listener in found:
        server = exposure.model_server(listener)
        if server is None or not exposure.is_open(listener.address):
            continue
        agent = _SERVER_AGENTS.get(server, server)
        findings[(agent, listener.port)] = Finding(
            Kind.OPEN_MODEL_SERVER,
            agent,
            Risk.HIGH,
            f"{server} is listening on the network, not only on this PC",
            "",
            f"port {listener.port}",
            f"{listener.address}:{listener.port} ({listener.program or 'program unknown'})",
            "Anyone on the same network can send it requests: use your models, read what you "
            "ask them and, for some servers, add or delete models.",
            "Make it listen on 127.0.0.1 only (Ollama: remove OLLAMA_HOST; LM Studio: turn off "
            "Serve on Local Network), then restart it.",
        )
    return list(findings.values()), []


def _agent_files(places: Places) -> list[str]:
    """Instruction, memory and settings files agents read, in the profile and projects."""
    files = [f.path for f in agentfiles.watched_files(places.home, places.projects)]
    files += _exists(
        _join(places.home, ".gemini", "GEMINI.md"), _join(places.home, ".codex", "AGENTS.md")
    )
    return files


def _writable(places: Places, paths: Iterable[str]) -> list[Finding]:
    """One finding per folder whose agent files other users may change."""
    by_folder: dict[str, tuple[list[str], set[str]]] = {}
    for path in dict.fromkeys(paths):
        if not os.path.isfile(path) or is_link(path):
            continue
        who = places.writers(path)
        if who:
            names, groups = by_folder.setdefault(os.path.dirname(path), ([], set()))
            names.append(os.path.basename(path))
            groups.update(who)
    findings = []
    for folder, (names, groups) in sorted(by_folder.items()):
        shown = ", ".join(sorted(names)[:6]) + (" ..." if len(names) > 6 else "")
        findings.append(
            Finding(
                Kind.WRITABLE_BY_OTHERS,
                "agent-files",
                Risk.LOW,
                f"{len(names)} agent file(s) can be changed by other users of this PC",
                folder,
                shown,
                ", ".join(sorted(groups)),
                "An agent follows these files as instructions or settings. Another account on "
                "this PC, or a program running as it, could add instructions the agent then "
                "carries out as you. Folders on a second drive often allow this by default.",
                "Remove these groups' write rights from the folder (Properties > Security), "
                "or keep the project inside your user folder.",
                fix_kind="private",
                target=tuple(os.path.join(folder, name) for name in sorted(names)),
            )
        )
    return findings


def check(places: Places) -> Inventory:
    """Look for every supported tool and check what it finds. Only reads."""
    home = os.path.normcase(os.path.normpath(places.home))
    places = places.with_projects(claude_projects(places)).without(home)
    agents: list[Agent] = []
    findings: list[Finding] = []
    unknown: list[str] = []
    read_files: list[str] = []
    for ident, name, look in TOOLS:
        ctx = Context(ident, places)
        evidence = look(ctx)
        if not evidence:
            continue
        agents.append(Agent(ident, name, tuple(evidence), tuple(ctx.files), tuple(ctx.servers)))
        findings += ctx.findings
        unknown += [f"{name}: {what}" for what in ctx.unknowns]
        read_files += [f.path for f in ctx.files if f.status is FileStatus.CHECKED]
    listening, missing = _listening(places)
    findings += listening
    unknown += missing
    known = {a.id for a in agents}
    for finding in listening:
        if finding.agent not in known:
            known.add(finding.agent)
            label = next((n for i, n, _l in TOOLS if i == finding.agent), finding.agent)
            agents.append(Agent(finding.agent, label, (f"listening on {finding.where}",)))
    findings += _writable(places, [*_agent_files(places), *read_files])
    findings += installers.check(places)
    return Inventory(tuple(agents), tuple(findings), tuple(dict.fromkeys(unknown)))
