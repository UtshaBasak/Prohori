# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The AI-agent guard (step 48, ADR-0076): a policy check for what an agent wants to do.

An agent proposes an action (a command line, a file write, a read); the guard reads it and
answers ``allow`` (no objection), ``ask`` (the user decides) or ``deny``. It is wired into Claude
Code as a ``PreToolUse`` hook (:mod:`~prohori.endpoint.guard.hook`); ``prohori guard check``
shows the same decision for any command.

- :mod:`~prohori.endpoint.guard.shell` splits bash, PowerShell and cmd lines into commands.
- :mod:`~prohori.endpoint.guard.classify` says what each command does.
- :mod:`~prohori.endpoint.guard.paths` resolves paths and knows the protected areas.
- :mod:`~prohori.endpoint.guard.decide` judges it all.

Kept light on purpose: the hook starts as a new process for every tool call.
"""

from prohori.endpoint.guard.decide import check_command, check_paths, judge_path
from prohori.endpoint.guard.model import Check, Decision, Finding, PathKind, PathOp, Verdict
from prohori.endpoint.guard.paths import Area, Environment
from prohori.endpoint.guard.shell import Command, Shell, parse

__all__ = [
    "Area",
    "Check",
    "Command",
    "Decision",
    "Environment",
    "Finding",
    "PathKind",
    "PathOp",
    "Shell",
    "Verdict",
    "check_command",
    "check_paths",
    "judge_path",
    "parse",
]
