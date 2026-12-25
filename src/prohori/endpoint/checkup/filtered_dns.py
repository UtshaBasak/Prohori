# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Encrypted names with a filter against malware (step 86c, ADR-0169): the scripts and the judging.

The fix sets the DNS servers of Quad9 for every network adapter of the PC and has Windows ask them
only encrypted. Quad9 is a Swiss foundation that answers nothing for names known to belong to
malware and false sites. Windows 11 knows its address for encrypted questions already.

What was there before is kept for each adapter and put back exactly. If no name is found right
after the change, as in a company network that allows only its own servers, it fails and is undone.
"""

import json
from typing import Any

SERVERS4 = ("9.9.9.9", "149.112.112.112")
SERVERS6 = ("2620:fe::fe", "2620:fe::9")
SERVERS = frozenset({*SERVERS4, *SERVERS6})
#: What stands for the wished state in the journal.
QUAD9 = "quad9"
#: A name whose finding shows that the servers answer.
PROBE = "example.com"
#: ``DohFlags``: encrypted, with the address Windows knows for this server.
_ENCRYPTED = 1
_PLACE = (
    "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\InterfaceSpecificParameters\\$g"
    "\\DohInterfaceSettings"
)
_ADAPTERS = (
    "$routes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | "
    "ForEach-Object ifIndex); $cards = Get-NetAdapter | Where-Object { $_.HardwareInterface -or "
    "$routes -contains $_.ifIndex }; $cards = @($cards | Where-Object { "
    # A card that lent itself to a virtual switch has no addresses, so nothing to set.
    "@(Get-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction "
    "SilentlyContinue).Count -gt 0 }); "
)

READ = (
    _ADAPTERS
    + "$found = @{}; foreach ($card in $cards) { $g = $card.InterfaceGuid; "
    + "$row = @{ v4 = ''; v6 = ''; doh = @{} }; foreach ($kind in 'v4', 'v6') { "
    + "$service = if ($kind -eq 'v4') { 'Tcpip' } else { 'Tcpip6' }; "
    + '$key = "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\$service\\Parameters\\Interfaces\\$g"; '
    + "$value = (Get-ItemProperty -Path $key -Name NameServer -ErrorAction SilentlyContinue)"
    + '.NameServer; if ($value) { $row[$kind] = "$value" } }; '
    + "foreach ($family in 'Doh', 'Doh6') { "
    + f'foreach ($entry in @(Get-ChildItem -Path "{_PLACE}\\$family" -ErrorAction '
    + "SilentlyContinue)) { $flags = $entry.GetValue('DohFlags'); if ($null -ne $flags) { "
    + '$row.doh["$family\\$($entry.PSChildName)"] = [long]$flags } } }; $found["$g"] = $row }; '
    + "$found | ConvertTo-Json -Depth 4 -Compress"
)


def parse(text: str) -> dict[str, Any]:
    """The state in the answer of :data:`READ`, always in the same form."""
    found = json.loads(text or "{}") or {}
    return {
        str(guid).upper(): {
            "v4": _servers(row.get("v4")),
            "v6": _servers(row.get("v6")),
            "doh": {str(k): int(v) for k, v in sorted((row.get("doh") or {}).items())},
        }
        for guid, row in sorted(found.items())
    }


def _servers(value: object) -> str:
    return ",".join(str(value or "").replace(" ", ",").split(","))


def is_on(state: object) -> bool:
    """Whether every adapter asks Quad9, encrypted."""
    if not isinstance(state, dict) or not state:
        return False
    return all(
        set(row["v4"].split(",")) == set(SERVERS4)
        and all(row["doh"].get(f"Doh\\{server}") == _ENCRYPTED for server in SERVERS4)
        for row in state.values()
    )


def same(now: object, before: object) -> bool:
    """Whether the adapters known before are as they were; one may have come since."""
    if not isinstance(now, dict) or not isinstance(before, dict):
        return False
    return all(now.get(guid) == row for guid, row in before.items() if guid in now)


def script_on() -> str:
    """Sets every adapter to Quad9 and tries it."""
    lines = [_ADAPTERS, "foreach ($card in $cards) { $g = $card.InterfaceGuid; "]
    for family, servers in (("Doh", SERVERS4), ("Doh6", SERVERS6)):
        lines += [_flag(f"{family}\\{server}", _ENCRYPTED) for server in servers]
    every = ", ".join(f"'{s}'" for s in (*SERVERS4, *SERVERS6))
    lines.append(
        "Set-DnsClientServerAddress -InterfaceIndex $card.ifIndex "
        f"-ServerAddresses @({every}) }}; Clear-DnsClientCache; "
    )
    lines.append(
        "$answer = $null; foreach ($turn in 1..5) { "
        f"$answer = Resolve-DnsName -Name '{PROBE}' -Type A -DnsOnly -ErrorAction "
        "SilentlyContinue; if ($answer) { break }; Start-Sleep -Seconds 2 }; "
        "if (-not $answer) { throw 'the filtered servers do not answer in this network' }"
    )
    return "".join(lines)


def script_back(before: dict[str, Any]) -> str:
    """Puts the adapters in ``before`` back; one that is gone is left out."""
    lines = []
    for guid, row in before.items():
        lines.append(
            f"$g = '{_guid(guid)}'; $card = Get-NetAdapter -IncludeHidden | Where-Object "
            "{ $_.InterfaceGuid -eq $g }; if ($card -and (Get-NetIPInterface -InterfaceIndex "
            "$card.ifIndex -ErrorAction SilentlyContinue)) { "
        )
        kept = {str(k): int(v) for k, v in row["doh"].items()}
        for family, servers in (("Doh", SERVERS4), ("Doh6", SERVERS6)):
            for server in servers:
                name = f"{family}\\{server}"
                if name not in kept:
                    lines.append(
                        f'Remove-Item -Path "{_PLACE}\\{name}" -ErrorAction SilentlyContinue; '
                    )
        lines += [_flag(_entry(name), value) for name, value in kept.items()]
        lines.append(
            "Set-DnsClientServerAddress -InterfaceIndex $card.ifIndex -ResetServerAddresses; "
        )
        own = [s for s in (*row["v4"].split(","), *row["v6"].split(",")) if s]
        if own:
            every = ", ".join(f"'{_address(s)}'" for s in own)
            lines.append(
                "Set-DnsClientServerAddress -InterfaceIndex $card.ifIndex "
                f"-ServerAddresses @({every}); "
            )
        lines.append("}; ")
    return "".join(lines) + "Clear-DnsClientCache"


def _flag(name: str, value: int) -> str:
    return (
        f'New-Item -Path "{_PLACE}\\{name}" -Force | Out-Null; New-ItemProperty -Path '
        f'"{_PLACE}\\{name}" -Name DohFlags -PropertyType QWord -Value {int(value)} -Force | '
        "Out-Null; "
    )


# What is put back comes from the journal, which is signed; it goes into a script all the same.


def _guid(text: str) -> str:
    import uuid

    return "{" + str(uuid.UUID(text)).upper() + "}"


def _address(text: str) -> str:
    import ipaddress

    return str(ipaddress.ip_address(text))


def _entry(name: str) -> str:
    family, _, server = name.partition("\\")
    if family not in {"Doh", "Doh6"}:
        msg = f"not an entry of encrypted DNS: {name!r}"
        raise ValueError(msg)
    return f"{family}\\{_address(server)}"
