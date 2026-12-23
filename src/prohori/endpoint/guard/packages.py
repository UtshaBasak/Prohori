# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Is a package an agent wants to install what it seems (step 57a)?

Agents install packages on their own, sometimes under a name they made up or mistyped, and attackers
register such names. The names in a proposed install are compared with popular ones
(:mod:`prohori.supply.names`), and one that looks like another is put to the user, never refused:
an honest package can have a name close to a popular one. The policy's ``guard.packages`` can list
names that are fine, name the prefixes of private packages, or turn the check off.

The name lists are read only when a command installs something.
"""

from collections.abc import Iterable, Mapping
from fnmatch import fnmatchcase
from typing import Any

from prohori.endpoint.guard.classify import classify
from prohori.endpoint.guard.installs import Install
from prohori.endpoint.guard.model import Check, Finding, Verdict
from prohori.endpoint.guard.settings import GuardSettings
from prohori.endpoint.guard.shell import Shell, parse

_SHELL_TOOLS = {"Bash": Shell.BASH, "PowerShell": Shell.POWERSHELL, "Cmd": Shell.CMD}


def check(tool_name: str, tool_input: Mapping[str, Any], settings: GuardSettings) -> list[Finding]:
    """Findings about the packages a tool call would install."""
    shell, command = _SHELL_TOOLS.get(tool_name), tool_input.get("command")
    if shell is None or not isinstance(command, str) or settings.packages_mode == "off":
        return []
    return judge(classify(parse(command, shell)).installs, settings)


def judge(found: Iterable[Install], settings: GuardSettings) -> list[Finding]:
    wanted = [i for i in found if not _allowed(i.name, settings.packages_allow)]
    if not wanted or settings.packages_mode == "off":
        return []
    from prohori.supply.names import Ecosystem, check_name  # the lists take a moment to read

    findings = []
    for install in wanted:
        internal = settings.packages_internal
        for problem in check_name(install.name, Ecosystem(install.ecosystem), internal):
            reason = f"{install.by} would fetch {install.name}: {problem.reason}"
            findings.append(Finding(Check.PACKAGE, Verdict.ASK, reason))
    return findings


def _allowed(name: str, patterns: Iterable[str]) -> bool:
    return any(fnmatchcase(name.lower(), p.lower()) for p in patterns)
