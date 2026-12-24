# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The checks of ``prohori checkup`` on macOS (ADR-0150). Only what a user can read without a
prompt; Prohori does not watch a Mac, since live events need an entitlement from Apple.
"""

import re

from prohori.endpoint.checkup.checks import Check, Outcome
from prohori.endpoint.checkup.checks_linux import _unread
from prohori.endpoint.checkup.model import Area, Facts, Risk, Status


def _said(fact: str, on: str, off: str, bad: Status) -> object:
    """A check whose command answers with a fixed sentence."""

    def evaluate(facts: Facts) -> Outcome:
        value = facts.get(fact)
        if (outcome := _unread(value)) is not None:
            return outcome
        text = str(value or "").casefold()
        if on in text:
            return Status.OK, "on", ""
        if off in text:
            return bad, "off", ""
        return Status.UNKNOWN, "macOS' answer was not understood", ""

    return evaluate


def _setting(value: object) -> bool | None:
    """A yes-or-no setting of ``defaults read``; ``None`` when it is not set."""
    text = str(value or "").strip().casefold()
    return {"1": True, "true": True, "0": False, "false": False}.get(text)


def _updates(facts: Facts) -> Outcome:
    off = [
        name
        for key, name in (
            ("update.check", "looking for them"),
            ("update.critical", "security responses"),
            ("update.install", "macOS updates"),
        )
        if _setting(facts.get(key)) is False
    ]
    if "looking for them" in off:
        return Status.AT_RISK, "off: macOS does not look for updates", ""
    if off:
        return Status.WEAK, f"partly off: {', '.join(off)}", ""
    return Status.OK, "on", ""


def _guest(facts: Facts) -> Outcome:
    if _setting(facts.get("guest")):
        return Status.WEAK, "anybody can use this Mac as a guest", ""
    return Status.OK, "off", ""


def _auto_login(facts: Facts) -> Outcome:
    value = facts.get("autologin")
    if (outcome := _unread(value)) is not None:
        return outcome
    if value is None or "does not exist" in str(value):
        return Status.OK, "asks who you are", ""
    return Status.AT_RISK, "signs somebody in without a password", ""


def _remote_login(facts: Facts) -> Outcome:
    value = facts.get("services")
    if (outcome := _unread(value)) is not None:
        return outcome
    found = re.search(r'"com\.openssh\.sshd"\s*=>\s*(\w+)', str(value or ""))
    if found is None:
        return Status.UNKNOWN, "macOS does not say", ""
    if found[1] in {"enabled", "false"}:  # older versions say whether it is disabled
        return Status.WEAK, "on: this Mac accepts connections over SSH", ""
    return Status.OK, "off", ""


def _screen_lock(facts: Facts) -> Outcome:
    value = facts.get("screenlock")
    if (outcome := _unread(value)) is not None:
        return outcome
    text = str(value or "").casefold()
    if "immediate" in text:
        return Status.OK, "asks for the password at once", ""
    if "screenlock is off" in text:
        return Status.AT_RISK, "off: a woken Mac asks for nothing", ""
    seconds = re.search(r"delay is (\d+) second", text)
    if seconds is None:
        return Status.UNKNOWN, "macOS does not say", ""
    if int(seconds[1]) <= 60:
        return Status.OK, f"asks for the password after {seconds[1]} seconds", ""
    return Status.WEAK, f"asks for the password only after {seconds[1]} seconds", ""


def _check(
    id_: str, area: Area, title: str, risk: Risk, why: str, fix: str, evaluate: object
) -> Check:
    return Check(f"mac-{id_}", area, title, risk, why, fix, evaluate)  # type: ignore[arg-type]


MACOS_CHECKS: tuple[Check, ...] = (
    _check(
        "gatekeeper",
        Area.APPS,
        "Gatekeeper",
        Risk.HIGH,
        "Refuses programs that Apple has not checked, which most malware for Macs is.",
        "System Settings > Privacy & Security > Allow applications from: App Store & Known "
        "Developers.",
        _said("gatekeeper", "assessments enabled", "assessments disabled", Status.AT_RISK),
    ),
    _check(
        "firewall",
        Area.FIREWALL,
        "Firewall",
        Risk.MEDIUM,
        "Refuses connections from other devices to programs of yours.",
        "System Settings > Network > Firewall: turn it on.",
        _said("firewall", "is enabled", "is disabled", Status.WEAK),
    ),
    _check(
        "system-integrity",
        Area.DEVICE,
        "System Integrity Protection",
        Risk.HIGH,
        "Keeps even an administrator's program from changing macOS itself.",
        "Start the Mac in recovery mode, open Terminal and run csrutil enable.",
        _said("sip", "status: enabled", "status: disabled", Status.AT_RISK),
    ),
    _check(
        "filevault",
        Area.DEVICE,
        "Disk encryption (FileVault)",
        Risk.MEDIUM,
        "Without it, whoever takes the Mac may get at your files.",
        "System Settings > Privacy & Security > FileVault: turn it on and keep the recovery key.",
        _said("filevault", "filevault is on", "filevault is off", Status.WEAK),
    ),
    _check(
        "screen-lock",
        Area.DEVICE,
        "Password after sleep",
        Risk.MEDIUM,
        "Otherwise whoever finds the Mac asleep is you.",
        "System Settings > Lock Screen > Require password after screen saver begins: immediately.",
        _screen_lock,
    ),
    _check(
        "updates",
        Area.UPDATES,
        "Automatic updates",
        Risk.HIGH,
        "Most attacks use holes that an update closed weeks before.",
        "System Settings > General > Software Update > Automatic updates: turn all of them on.",
        _updates,
    ),
    _check(
        "auto-login",
        Area.UPDATES,
        "Sign-in at the start",
        Risk.HIGH,
        "A Mac that signs in by itself is open to whoever turns it on.",
        "System Settings > Users & Groups > Automatically log in as: Off.",
        _auto_login,
    ),
    _check(
        "guest",
        Area.UPDATES,
        "Guest account",
        Risk.LOW,
        "A guest needs no password and can start programs.",
        "System Settings > Users & Groups > Guest User: turn it off.",
        _guest,
    ),
    _check(
        "remote-login",
        Area.REMOTE,
        "Remote login (SSH)",
        Risk.LOW,
        "Lets other devices sign in to this Mac.",
        "System Settings > General > Sharing > Remote Login: turn it off if you do not use it.",
        _remote_login,
    ),
)
