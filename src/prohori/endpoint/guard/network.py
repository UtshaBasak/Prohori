# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Network modes for agents' commands (step 53a, ADR-0091).

Each agent session runs in one of three modes, from the policy's ``guard.network`` (``mode``
for every agent, ``agents[]`` for one):

- ``open``: the guard does not look at where commands connect (sending data is still asked
  about, and secrets are still refused, as before).
- ``ask`` (the default): a command that connects to a host not on the allow-list is asked
  about. Where the agent cannot ask (Cursor, Codex CLI, Cline, a session that skips prompts),
  that means refused. Web fetches (``WebFetch``, and Gemini CLI's and Cline's, step 53b) are
  only recorded here: the agent asks before it fetches
  from a new site itself.
- ``allowlist``: such a command, or a ``WebFetch`` of such a host, is refused.

The allow-list is :data:`BUILTIN_HOSTS` (model services, package registries, code hosts; turned
off with ``builtin_hosts: false``) plus the policy's ``allow`` and the agent's own ``allow``.
``*.example.com`` takes the subdomains. ``localhost`` and loopback addresses are always allowed.
A host the guard cannot read (a variable, ``$(...)``) is asked about in ``ask`` and refused in
``allowlist``.

The allow-list lives in the policy, which only administrators can change: an agent cannot add
to it. There is no remembered approval, for the same reason (a file under the user's profile
is one the agent can write).

What is checked: shell commands (see :mod:`~prohori.endpoint.guard.destinations` for which
programs) and ``WebFetch`` addresses. What is not: what a script or program does once started,
and the agent's own connections (its model service); step 53c adds firewall rules for those.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from prohori.endpoint.guard.classify import classify
from prohori.endpoint.guard.destinations import (
    Destination,
    allowed,
    host_of,
    loopback,
    settings_file,
    settings_text,
)
from prohori.endpoint.guard.model import Check, Finding, PathKind, Verdict
from prohori.endpoint.guard.settings import AGENT_ALIASES, NETWORK_MODES, GuardSettings
from prohori.endpoint.guard.shell import Shell, parse

#: Hosts every agent may reach unless the policy turns them off: what coding normally needs.
BUILTIN_HOSTS: dict[str, tuple[str, ...]] = {
    "model services": (
        "api.anthropic.com",
        "api.openai.com",
        "generativelanguage.googleapis.com",
    ),
    "package registries": (
        "pypi.org",
        "files.pythonhosted.org",
        "registry.npmjs.org",
        "registry.yarnpkg.com",
        "crates.io",
        "index.crates.io",
        "static.crates.io",
        "proxy.golang.org",
        "sum.golang.org",
        "rubygems.org",
        "index.rubygems.org",
        "repo.maven.apache.org",
        "repo1.maven.org",
        "api.nuget.org",
        "www.nuget.org",
    ),
    "code hosts": (
        "github.com",
        "*.github.com",
        "*.githubusercontent.com",
        "gitlab.com",
        "bitbucket.org",
    ),
}

#: The tools that name an address: the field with it.
_URL_TOOLS = {"WebFetch": "url"}
_SHELL_TOOLS = {"Bash": Shell.BASH, "PowerShell": Shell.POWERSHELL, "Cmd": Shell.CMD}


def canonical(agent: str) -> str:
    agent = agent.lower()
    return AGENT_ALIASES.get(agent, agent)


@dataclass(frozen=True)
class Limits:
    """One agent's network mode and the hosts it may reach."""

    mode: str
    hosts: tuple[str, ...]


def limits_for(settings: GuardSettings, agent: str) -> Limits:
    mode = settings.network_mode
    hosts = [h for group in BUILTIN_HOSTS.values() for h in group]
    if not settings.network_builtin:
        hosts = []
    hosts.extend(settings.network_allow)
    name = canonical(agent) if agent else ""
    for rule in settings.network_agents:
        if name and canonical(rule.agent) == name:
            mode = rule.mode or mode
            hosts.extend(rule.allow)
    return Limits(mode if mode in NETWORK_MODES else "ask", tuple(dict.fromkeys(hosts)))


def call_destinations(tool_name: str, tool_input: Mapping[str, Any]) -> list[Destination]:
    """The hosts one tool call connects to, in order, each once."""
    found: list[Destination] = []
    if tool_name in _SHELL_TOOLS:
        command = tool_input.get("command")
        if isinstance(command, str):
            found = classify(parse(command, _SHELL_TOOLS[tool_name])).destinations
            found += _settings_writes(command, _SHELL_TOOLS[tool_name])
    elif tool_name in _URL_TOOLS:
        url = tool_input.get(_URL_TOOLS[tool_name])
        if isinstance(url, str) and url:
            found = [Destination(host_of(url), tool_name)]
    elif tool_name == "Fetch":
        urls = tool_input.get("urls")
        listed = [u for u in urls if isinstance(u, str)] if isinstance(urls, list) else []
        found = [Destination(host_of(u), "a web fetch") for u in listed]
        if not found:
            unread = "a web fetch names no address Prohori can read"
            found = [Destination(None, "a web fetch", unread)]
    elif tool_name in _FILE_TOOLS:
        found = _settings_edit(tool_name, tool_input)
    unique: dict[str | None, Destination] = {}
    for destination in found:
        unique.setdefault(destination.host, destination)
    return list(unique.values())


_FILE_TOOLS = {"Write": "file_path", "Edit": "file_path", "MultiEdit": "file_path"}


def _settings_writes(command: str, shell: Shell) -> list[Destination]:
    """A shell command that writes a settings file which redirects traffic (``echo proxy=...
    >> ~/.curlrc``): what it writes is not known, so where it points is not either."""
    return [
        Destination(
            None,
            op.by or "a command",
            f"{op.by or 'a command'} writes {op.target}, which sets where later commands "
            "connect, and what it writes cannot be read",
        )
        for op in classify(parse(command, shell)).paths
        if op.kind is PathKind.WRITE and settings_file(op.target)
    ]


def _settings_edit(tool_name: str, tool_input: Mapping[str, Any]) -> list[Destination]:
    """A file tool writing a settings file that redirects traffic: the hosts in the new text."""
    path = tool_input.get(_FILE_TOOLS[tool_name])
    if not isinstance(path, str) or not settings_file(path):
        return []
    texts = [tool_input.get("content"), tool_input.get("new_string")]
    edits = tool_input.get("edits")
    for edit in edits if isinstance(edits, list) else []:
        if isinstance(edit, Mapping):
            texts.append(edit.get("new_string"))
    name = path.replace("\\", "/").rsplit("/", 1)[-1]
    by = f"{tool_name} {name}"
    return [d for text in texts if isinstance(text, str) for d in settings_text(text, by)]


@dataclass(frozen=True)
class NetworkCheck:
    findings: list[Finding]
    #: The hosts the call connects to, for the audit record (``?`` for one not read).
    hosts: list[str]


def check(
    tool_name: str, tool_input: Mapping[str, Any], settings: GuardSettings, agent: str = ""
) -> NetworkCheck:
    """Findings about where the call connects, under the agent's network mode."""
    found = call_destinations(tool_name, tool_input)
    return judge(found, settings, agent, fetch=tool_name in (*_URL_TOOLS, "Fetch"))


def judge(
    found: list[Destination], settings: GuardSettings, agent: str = "", *, fetch: bool = False
) -> NetworkCheck:
    """Findings about ``found`` under the agent's network mode; ``fetch``: they come from a
    ``WebFetch``, which ``ask`` mode leaves to Claude Code."""
    found = [d for d in found if d.host is None or not loopback(d.host)]
    hosts = [d.host or "?" for d in found]
    limits = limits_for(settings, agent)
    if limits.mode == "open":
        return NetworkCheck([], hosts)
    verdict = Verdict.DENY if limits.mode == "allowlist" else Verdict.ASK
    findings: list[Finding] = []
    for destination in found:
        if verdict is Verdict.ASK and fetch:
            continue  # the agent asks before it fetches from a new site itself
        if destination.host is None and destination.reason:
            reason = destination.reason
        elif destination.host is None:
            reason = (
                f"{destination.by} connects to a host Prohori cannot read (a variable or a "
                "command's output)"
            )
        elif not allowed(destination.host, limits.hosts):
            reason = (
                f"{destination.by} connects to {destination.host}, which is not on the "
                "network allow-list (policy guard.network)"
            )
        else:
            continue
        findings.append(Finding(Check.DESTINATION, verdict, reason))
    return NetworkCheck(findings, hosts)
