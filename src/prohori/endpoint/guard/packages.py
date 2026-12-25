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

With the policy's ``guard.packages.online`` (off by default) the public registry is asked about
names that are not popular (step 57c): a package that does not exist is refused, since the agent
made the name up and anyone could register it, and a very new one is asked about, as is one whose
newest version came from somebody new or was put up by hand for once (step 89a). A Go module that is
not found is only asked about: it may be a private one.
"""

import time
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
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
    from prohori.supply.names import Ecosystem, check_name, normalise, popular

    known = malicious.MaliciousList()
    findings, unfamiliar = [], []
    for install in wanted:
        ecosystem = Ecosystem(install.ecosystem)
        problems = malicious.check(known, install.name, ecosystem, install.version)
        problems = problems or check_name(install.name, ecosystem, settings.packages_internal)
        for problem in problems:
            verdict = Verdict.DENY if problem.kind == MALICIOUS else Verdict.ASK
            findings.append(_finding(install, verdict, problem.reason))
        # A private or refused name is not sent anywhere.
        private = any(p.kind in ("internal-name", "invalid-name", MALICIOUS) for p in problems)
        if not private and normalise(install.name, ecosystem) not in popular(ecosystem):
            unfamiliar.append(install)
    if settings.packages_online and unfamiliar:
        findings += _online(unfamiliar)
    return findings


def _finding(install: Install, verdict: Verdict, reason: str) -> Finding:
    return Finding(Check.PACKAGE, verdict, f"{install.by} would fetch {install.name}: {reason}")


#: At most this many names of one command are looked up; the rest is asked about.
MAX_LOOKED_UP = 10
#: Claude Code waits 30 seconds for the hook; all look-ups together get a part of that.
ONLINE_SECONDS = 10.0


def _online(wanted: list[Install]) -> list[Finding]:
    """What the public registry says about names that are not popular (the policy's
    ``guard.packages.online``)."""
    from prohori.supply import registry, remembered
    from prohori.supply.names import Ecosystem

    findings = []
    known, started = remembered.Remembered(), time.monotonic()
    with registry.make_client(timeout=4.0) as client:
        for number, install in enumerate(wanted):
            if number >= MAX_LOOKED_UP or time.monotonic() - started > ONLINE_SECONDS:
                reason = "there was no time to ask the registry about it"
                findings.append(_finding(install, Verdict.ASK, reason))
                continue
            ecosystem, now = Ecosystem(install.ecosystem), datetime.now(UTC)
            try:
                info = remembered.ask(install.name, ecosystem, client, now, known)
            except registry.RegistryError as error:
                reason = f"the registry could not be asked about it ({error})"
                findings.append(_finding(install, Verdict.ASK, reason))
                continue
            for problem in registry.judge(install.name, ecosystem, info, now):
                if problem.serious:
                    missing = problem.kind == "not-found" and ecosystem is not Ecosystem.GO
                    missing = missing or "quarantined" in problem.reason
                    verdict = Verdict.DENY if missing else Verdict.ASK
                    findings.append(_finding(install, verdict, problem.reason))
    return findings


def _allowed(name: str, patterns: Iterable[str]) -> bool:
    return any(fnmatchcase(name.lower(), p.lower()) for p in patterns)
