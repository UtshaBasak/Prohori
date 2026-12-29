# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Where each command of ``prohori`` is in the desktop app, or why it is not there.

The app is meant to have everything a person needs. So this table names every command, and a test
fails for a new one that nobody thought about (``tests/unit/desktop/test_coverage.py``).
"""

import re

from prohori.desktop.tools import TOOLS

#: The command and the page of the app that does the same.
PLACES: dict[str, str] = {
    # logs
    "parse": "/",
    "detect": "/alerts",
    "incidents": "/incidents",
    "triage": "/",
    "report": "/incidents",
    "demo": "/",
    "rules list": "/rules",
    "ui": "/",
    "version": "/",
    "learn list": "/learn",
    "learn start": "/learn",
    "learn answer": "/learn",
    "learn hint": "/learn",
    # the service
    "service status": "/pc",
    "service install": "/pc",
    "service start": "/pc",
    "service update": "/pc",
    "service stop": "/pc",
    "service uninstall": "/pc",
    "service sysmon": "/pc",
    "summary": "/pc",
    "audit verify": "/pc/audit",
    "checkup": "/pc/checkup",
    "checkup fix": "/pc/checkup",
    "policy init": "/settings",
    "respond list": "/pc/actions",
    "respond undo": "/pc/actions",
    "respond release": "/help",
    "respond waiting": "/pc",
    "respond approve": "/pc",
    "respond decline": "/pc",
    "story list": "/pc/stories",
    "story show": "/pc/stories",
    "vault status": "/files",
    "neighbours refuse": "/network",
    "neighbours allow": "/network",
    "neighbours status": "/network",
    # help
    "check-pc": "/help/look",
    "help-me": "/help",
    # AI agents
    "agents check": "/agents",
    "agents fix": "/agents",
    "agents sessions": "/agents",
    "agents rollback": "/agents",
    "guard hook-config": "/agents",
    "guard staged": "/files",
    "guard restore": "/files",
}

PLACES.update({tool.command: f"/tool/{tool.id}" for tool in TOOLS.values()})

_SERVERS = (
    "runs the message queue and the databases of the Docker stack, which has pages of its own"
)
_AUTHORS = "for people who write rules and policies as files, in their editor"
_AGENTS = "called by AI agents and scripts, not by a person"
#: What stays on the command line, and why.
NOT_HERE: dict[str, str] = {
    **dict.fromkeys(
        (
            "pipeline replay",
            "pipeline tail",
            "pipeline run",
            "pipeline up",
            "pipeline down",
            "pipeline status",
            "pipeline load-labels",
            "pipeline load-results",
            "pipeline digest",
            "pipeline check-recall",
            "pipeline refresh-enrichment",
        ),
        _SERVERS,
    ),
    **dict.fromkeys(
        (
            "rules validate",
            "rules test",
            "rules import-sigma",
            "policy validate",
            "policy explain",
            "policy reload",
            "simulate",
        ),
        _AUTHORS,
    ),
    **dict.fromkeys(("guard check", "guard exec", "guard shell", "guard rm", "mcp seal"), _AGENTS),
    "guard purge": "deletes for good: asked at a terminal, where no AI agent can press the button",
    "guard resume": "lets a paused AI agent go on: asked at a terminal, for the same reason",
    "mcp approve": "approves changed tools of a server: at a terminal, for the same reason",
    "guard rollback": "takes back one step of a session; the app takes back the whole session",
    **dict.fromkeys(
        ("vault list", "vault test", "vault restore"),
        "only an administrator may read the copies; the page Files names the commands",
    ),
    "score": "needs the learned models, which would more than double the size of the app",
}

#: What the menus call the pages. A command whose page has no name here is shown as it is.
NAMES: dict[str, str] = {
    "/incidents": "Incidents",
    "/pc": "This PC",
    "/pc/stories": "What happened",
    "/pc/actions": "What Prohori did",
    "/pc/checkup": "Checkup",
    "/pc/audit": "Audit log",
    "/files": "Files",
    "/agents": "AI agents",
    "/network": "Network",
    "/help": "Help",
    "/settings": "Settings",
    **{f"/tool/{tool.id}": tool.title for tool in TOOLS.values()},
}
_COMMAND = re.compile(r"`prohori ([^`\n]{1,200})`")


def place_of(command: str) -> tuple[str, str] | None:
    """The name and the path of the page that does what ``command`` (without ``prohori``) does."""
    words = command.split()
    for length in range(len(words), 0, -1):
        path = PLACES.get(" ".join(words[:length]), "")
        if path in NAMES:
            return NAMES[path], path
    return None


def pieces(text: str) -> list[tuple[str, str]]:
    """The text in pieces, each with the page it leads to or nothing: whoever uses the app is sent
    to a page of it, not to a terminal."""
    found, begin = [], 0
    for match in _COMMAND.finditer(text):
        place = place_of(match[1])
        if place is None:
            continue
        found += [(text[begin : match.start()], ""), place]
        begin = match.end()
    return [piece for piece in (*found, (text[begin:], "")) if piece[0]]
