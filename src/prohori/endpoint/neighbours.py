# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Refusing what other devices of the network ask of this PC (step 71b, ADR-0134).

An infected device at home, or a stranger in a cafe, tries the doors that Windows keeps for file
sharing, remote control and remote administration. One firewall rule closes them for the local
network. It is one more undoable :class:`~prohori.endpoint.checkup.fixes.Fix`: made by the service
behind the administrator prompt, and taken back whole.

Only unasked connections **to** this PC are refused. What the PC asks others (opening a shared
folder of another computer, printing, the internet) works on.
"""

from prohori.endpoint.checkup.fixes import Fix, Kind, Setting

FIX_ID = "neighbours"
#: What is closed: port -> what it is for.
DOORS = {
    22: "remote terminal (SSH)",
    135: "remote administration (RPC)",
    139: "file sharing",
    445: "file sharing",
    3389: "Remote Desktop",
    5985: "remote administration (WinRM)",
    5986: "remote administration (WinRM)",
}


def refuse_fix() -> Fix:
    ports = ",".join(str(port) for port in DOORS)
    return Fix(
        FIX_ID,
        "Refuse connections from other devices of your network to this PC's file sharing, Remote "
        "Desktop, SSH and remote administration.",
        (Setting(Kind.NEIGHBOURS, ports, True, "firewall rule against neighbours"),),
        warning=(
            "Other computers can then no longer open shared folders of this PC, and you can no "
            "longer control it from another one. What this PC opens elsewhere works on."
        ),
        recheck=False,
    )
