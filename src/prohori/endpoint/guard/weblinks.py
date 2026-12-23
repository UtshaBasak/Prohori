# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Is a site an agent wants to reach what it seems (step 59b)?

An agent follows links it read somewhere, and does not see that ``paypa1.com`` is not PayPal. The
sites a tool call connects to are judged by their address (:mod:`prohori.endpoint.content.links`),
and one that imitates a known site, or hides which site it is, is put to the user. It is never
refused, since an honest site can have a name close to a known one.

This holds in every network mode, also for a web fetch, which the ``ask`` mode otherwise leaves to
the agent's own question. Sites on the network allow-list are not judged. The policy's
``guard.links`` can list sites that are fine or turn the check off.
"""

from collections.abc import Iterable, Mapping
from typing import Any

from prohori.endpoint.guard.destinations import allowed, loopback
from prohori.endpoint.guard.model import Check, Finding, Verdict
from prohori.endpoint.guard.network import limits_for
from prohori.endpoint.guard.settings import GuardSettings

#: What is worth a question. The rest (a bare IP address, a program to download) is ordinary in an
#: agent's work, or the network check asks about it.
_KINDS = frozenset(
    {
        "look-alike",
        "mixed-letters",
        "name-inside",
        "other-ending",
        "before-at",
        "number",
        "backslash",
        "hidden-characters",
    }
)
#: At most this many sites of one call are judged.
MAX_SITES = 50


def check(
    tool_name: str,
    tool_input: Mapping[str, Any],
    hosts: Iterable[str],
    settings: GuardSettings,
    agent: str = "",
) -> list[Finding]:
    """Findings about the sites a call reaches; ``hosts`` are those the network check read."""
    if settings.links_mode == "off":
        return []
    if tool_name == "WebFetch":
        addresses = [tool_input.get("url")]
    elif tool_name == "Fetch":
        listed = tool_input.get("urls")
        addresses = list(listed) if isinstance(listed, list) else []
    else:
        addresses = [f"https://[{h}]/" if ":" in h else f"https://{h}/" for h in hosts if h != "?"]
    wanted = [a for a in addresses if isinstance(a, str) and a.strip()][:MAX_SITES]
    if not wanted:
        return []
    from prohori.endpoint.content import links  # only a call that reaches a site waits for it

    fine = (*limits_for(settings, agent).hosts, *settings.links_allow)
    findings = []
    for address in dict.fromkeys(wanted):
        try:
            report = links.check(address)
        except links.LinkError:
            continue
        if not report.host or loopback(report.host) or allowed(report.ascii_host, fine):
            continue
        for problem in report.findings:
            if problem.serious and problem.kind in _KINDS:
                name = report.host
                if report.ascii_host != report.host:
                    name += f" ({report.ascii_host})"
                reason = f"it reaches {name}: {problem.reason}"
                findings.append(Finding(Check.LINK, Verdict.ASK, reason))
    return findings
