# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Where each command of ``prohori`` is in the desktop app, or why it is not there.

The app is meant to have everything a person needs. So this table names every command, and a test
fails for a new one that nobody thought about (``tests/unit/desktop/test_coverage.py``).
"""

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

#: Still to come, and the part of step 100 that brings it. Empty when the app is finished.
COMING: dict[str, str] = {
    **dict.fromkeys(
        (
            "url check",
            "url message",
            "file check",
            "mail check",
            "scan",
            "secrets scan",
            "password check",
            "outdated",
            "downloads check",
            "downloads list",
            "extensions check",
            "extensions block",
            "extensions unblock",
            "extensions blocked",
            "pkg check",
            "pkg lock",
            "pkg update",
            "model scan",
            "enrich",
            "intel update",
            "intel list",
            "intel lookup",
            "intel import",
            "intel remove",
        ),
        "100f",
    ),
    **dict.fromkeys(
        (
            "startup list",
            "startup disable",
            "startup restore",
            "credentials watch",
            "credentials unwatch",
            "credentials status",
            "credentials find",
            "decoys place",
            "decoys list",
            "decoys remove",
            "decoys refresh",
            "vault list",
            "vault test",
            "vault restore",
            "checkup protect",
            "connections",
            "router",
            "senses",
            "drill pc",
            "service look-now",
            "service test-message",
            "respond reset-limit",
            "respond recovery-script",
            "policy show",
            "audit show",
        ),
        "100g",
    ),
    **dict.fromkeys(
        (
            "agents session",
            "mcp wrap",
            "mcp pins",
            "mcp approve",
            "guard status",
            "guard destinations",
            "guard snapshots",
            "guard show",
            "guard rollback",
            "guard integrity",
            "drill agents",
        ),
        "100h",
    ),
    **dict.fromkeys(
        (
            "notify",
            "explain",
            "ask",
            "team new-key",
            "team collect",
            "team report",
            "team word",
            "learn reset",
        ),
        "100i",
    ),
}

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
    "score": "needs the learned models, which would more than double the size of the app",
}
