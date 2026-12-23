# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Is a package an agent wants to install what it seems (step 57a)?

Agents install packages on their own, sometimes under a name they made up or mistyped, and attackers
register such names. The names in a proposed install are compared with popular ones
(:mod:`prohori.supply.names`), and one that looks like another is put to the user, never refused:
an honest package can have a name close to a popular one. The policy's ``guard.packages`` can list
names that are fine, name the prefixes of private packages, or turn the check off.

A package on the public list of malicious packages (step 57b, :mod:`prohori.supply.malicious`) is
refused, when that list has been downloaded with ``prohori pkg update``.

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
    # The lists take a moment to read, so only a command that installs something waits for them.
    from prohori.supply import malicious
    from prohori.supply.findings import MALICIOUS
    from prohori.supply.names import Ecosystem, check_name

    known = malicious.MaliciousList()
    findings = []
    for install in wanted:
        ecosystem = Ecosystem(install.ecosystem)
        internal = settings.packages_internal
        listed = malicious.check(known, install.name, ecosystem, install.version)
        for problem in listed:
            verdict = Verdict.DENY if problem.kind == MALICIOUS else Verdict.ASK
            reason = f"{install.by} would fetch {install.name}: {problem.reason}"
            findings.append(Finding(Check.PACKAGE, verdict, reason))
        if listed:
            continue
        for problem in check_name(install.name, ecosystem, internal):
            reason = f"{install.by} would fetch {install.name}: {problem.reason}"
            findings.append(Finding(Check.PACKAGE, Verdict.ASK, reason))
    return findings


def _allowed(name: str, patterns: Iterable[str]) -> bool:
    return any(fnmatchcase(name.lower(), p.lower()) for p in patterns)
