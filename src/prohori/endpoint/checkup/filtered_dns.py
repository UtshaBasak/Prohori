# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Encrypted names with a filter against malware (step 86c, ADR-0169): what is wished, and judging.

The fix sets the DNS servers of Quad9 for every network adapter of the PC and has Windows ask them
only encrypted. Quad9 is a Swiss foundation that answers nothing for names known to belong to
malware and false sites. Windows 11 knows its address for encrypted questions already.

What was there before is kept for each adapter and put back exactly. If no name is found right
after the change, as in a company network that allows only its own servers, it fails and is undone.

The state is one entry for each adapter, with ``v4`` and ``v6``: the ``servers`` set by hand (none:
those the network gives) and ``doh``, how those asked encrypted are asked. ``None`` stands for a
family the adapter does not have. :mod:`.dns_windows` reads and writes it.
"""

import ipaddress
import uuid
from collections.abc import Callable
from typing import Any

SERVERS4 = ("9.9.9.9", "149.112.112.112")
SERVERS6 = ("2620:fe::fe", "2620:fe::9")
SERVERS = frozenset({*SERVERS4, *SERVERS6})
#: What stands for the wished state in the journal.
QUAD9 = "quad9"
#: A name whose finding shows that the servers answer.
PROBE = "example.com"
#: Encrypted, at the address Windows knows for this server; and at one entered by hand.
_KNOWN, _ENTERED = 1, 2

#: The adapters: the PC's own cards, and whatever leads to the internet, such as a VPN.
ADAPTERS = (
    "$routes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | "
    "ForEach-Object ifIndex); (Get-NetAdapter | Where-Object { $_.HardwareInterface -or "
    "$routes -contains $_.ifIndex } | ForEach-Object InterfaceGuid) -join ','"
)
#: Tries the servers.
TRY = (
    "Clear-DnsClientCache; $answer = $null; foreach ($turn in 1..5) { "
    f"$answer = Resolve-DnsName -Name '{PROBE}' -Type A -DnsOnly -ErrorAction "
    "SilentlyContinue; if ($answer) { break }; Start-Sleep -Seconds 2 }; "
    "if (-not $answer) { throw 'the filtered servers do not answer in this network' }"
)


def adapters(text: str) -> list[str]:
    """The adapters in the answer of :data:`ADAPTERS`, always in the same form."""
    return sorted({"{" + str(uuid.UUID(g)).upper() + "}" for g in text.strip().split(",") if g})


def wished(before: dict[str, Any]) -> dict[str, Any]:
    """The state with Quad9 for every adapter in ``before``."""

    def family(now: Any, servers: tuple[str, ...]) -> Any:  # noqa: ANN401 - JSON values
        if now is None:
            return None
        doh = {s: {"flags": _KNOWN, "template": ""} for s in servers}
        return {"servers": list(servers), "doh": doh}

    return {
        guid: {"v4": family(row["v4"], SERVERS4), "v6": family(row["v6"], SERVERS6)}
        for guid, row in before.items()
    }


def is_on(state: object) -> bool:
    """Whether every adapter asks Quad9, encrypted."""
    if not isinstance(state, dict) or not state:
        return False
    return all(
        set(row["v4"]["servers"]) == set(SERVERS4)
        and all(row["v4"]["doh"].get(s, {}).get("flags", 0) & (_KNOWN | _ENTERED) for s in SERVERS4)
        for row in state.values()
    )


def still_ours(now: object, before: object) -> dict[str, Any]:
    """Of the adapters known before, those that still ask Quad9: the undo is about them. Another may
    have come since, and one the user set anew is the user's."""
    if not isinstance(now, dict) or not isinstance(before, dict):
        return {}
    return {
        guid: row
        for guid, row in before.items()
        if guid in now and (is_on({guid: now[guid]}) or now[guid] == row)
    }


def same(now: object, before: object) -> bool:
    """Whether the adapters known before are as they were; one may have come since."""
    if not isinstance(now, dict) or not isinstance(before, dict):
        return False
    return all(now.get(guid) == row for guid, row in before.items() if guid in now)


def put(state: dict[str, Any], write: Callable[..., None], present: list[str]) -> None:
    """Writes ``state`` for the adapters that are still there. It comes from the journal, which is
    signed; what is no address is refused all the same.

    Raises:
        ValueError: for an entry that is no address, before anything is written.
    """
    for row in state.values():
        for family in ("v4", "v6"):
            for server in (row[family] or {"servers": []})["servers"]:
                ipaddress.ip_address(server)
    for guid in state.keys() & set(present):
        for family in ("v4", "v6"):
            if state[guid][family] is not None:
                write(guid, state[guid][family], v6=family == "v6")
