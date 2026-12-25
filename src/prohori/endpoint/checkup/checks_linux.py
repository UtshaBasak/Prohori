# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The checks of ``prohori checkup`` on Linux (ADR-0150): pure functions from facts to results, as
in :mod:`.checks`. What decides is what the system says, not which distribution it is.
"""

import re

from prohori.endpoint.checkup.check import Check, Outcome
from prohori.endpoint.checkup.model import Area, Facts, Reason, Risk, Status, Unreadable

UPDATES_OK_DAYS = 14
UPDATES_STALE_DAYS = 45


def _unread(value: object) -> Outcome | None:
    """The outcome for a fact that could not be read, or ``None`` if it could."""
    if not isinstance(value, Unreadable):
        return None
    if value.reason is Reason.NEEDS_ADMIN:
        return Status.NEEDS_ADMIN, "only root can read it", ""
    return Status.UNKNOWN, value.detail or "could not be read", ""


def _lines(value: object) -> list[str]:
    text = value if isinstance(value, str) else ""
    return [x for x in (line.split("#", 1)[0].strip() for line in text.splitlines()) if x]


_INPUT_DROP = re.compile(r"hook input [^;]*;[^}]*?policy drop", re.DOTALL)


def _firewall(facts: Facts) -> Outcome:
    if any(re.fullmatch(r"ENABLED=[\"']?yes[\"']?", line) for line in _lines(facts.get("ufw"))):
        return Status.OK, "on (ufw)", ""
    if "active" in _lines(facts.get("firewalld")):
        return Status.OK, "on (firewalld)", ""
    rules = facts.get("nft")
    if isinstance(rules, Unreadable) and rules.reason is Reason.NEEDS_ADMIN:
        return Status.NEEDS_ADMIN, "neither ufw nor firewalld; only root can read other rules", ""
    if isinstance(rules, str) and _INPUT_DROP.search(rules):
        return Status.OK, "on (own rules of nftables)", ""
    return Status.AT_RISK, "off: nothing refuses incoming connections", ""


def _apt_value(text: str, name: str) -> str | None:
    found = re.search(rf'^{re.escape(name)} "([^"]*)";', text, re.MULTILINE)
    return found[1] if found else None


#: Fedora's own setting is "no": then updates wait on the disk.
_APPLY = re.compile(r"^\s*apply_updates\s*=\s*(?:yes|true|1|on)\b", re.MULTILINE | re.IGNORECASE)


def _automatic_updates(facts: Facts) -> Outcome:
    apt = facts.get("apt")
    if isinstance(apt, str) and apt.strip():
        upgrade = _apt_value(apt, "APT::Periodic::Unattended-Upgrade")
        if upgrade not in {None, "", "0"}:
            return Status.OK, "on (unattended-upgrades)", ""
        advice = (
            "Install it and turn it on: sudo apt install unattended-upgrades, then "
            "sudo dpkg-reconfigure -plow unattended-upgrades."
        )
        return Status.WEAK, "off: security updates wait for you", advice
    if "enabled" in _lines(facts.get("dnf_install")):
        return Status.OK, "on (dnf-automatic)", ""
    if "enabled" in _lines(facts.get("dnf")):
        if _APPLY.search(str(facts.get("dnf.settings") or "")):
            return Status.OK, "on (dnf-automatic)", ""
        advice = "Set apply_updates = yes in /etc/dnf/automatic.conf, below [commands]."
        return Status.WEAK, "updates are fetched, but not installed", advice
    if isinstance(facts.get("dnf"), str) and "fedora" in str(facts.get("os")).casefold():
        return Status.WEAK, "off: security updates wait for you", ""
    return Status.UNKNOWN, "Prohori knows only apt and dnf", ""


def _updates(facts: Facts) -> Outcome:
    days = facts.get("update.days")
    if not isinstance(days, int):
        return Status.UNKNOWN, "no record of the last look for updates", ""
    state = f"looked for updates {days} days ago"
    if days <= UPDATES_OK_DAYS:
        return Status.OK, state, ""
    return (Status.WEAK if days <= UPDATES_STALE_DAYS else Status.AT_RISK), state, ""


def _restart(facts: Facts) -> Outcome:
    if facts.get("restart"):
        return Status.WEAK, "an update waits for a restart", ""
    return Status.OK, "no update waits for a restart", ""


def _encryption(facts: Facts) -> Outcome:
    source, tree = facts.get("disks"), facts.get("tree")
    for fact in (source, tree):
        if (outcome := _unread(fact)) is not None:
            return outcome
    if not isinstance(source, str) or not source.split() or not isinstance(tree, str):
        return Status.UNKNOWN, "the disk could not be found", ""
    # The way from the root file system down to its disks, as lsblk --inverse lists it.
    name = source.split()[0].partition("[")[0].rsplit("/", 1)[-1]
    rows = [line.split() for line in tree.splitlines() if len(line.split()) == 2]
    start = next((n for n, row in enumerate(rows) if row[0] == name), None)
    if start is None:
        return Status.UNKNOWN, f"{source.split()[0]} is not a disk lsblk knows", ""
    for _name, kind in rows[start:]:
        if kind == "crypt":
            return Status.OK, "on (LUKS)", ""
        if kind == "disk":
            break
    return Status.WEAK, "off: whoever has the disk can read everything", ""


def _secure_boot(facts: Facts) -> Outcome:
    if not facts.get("efi"):
        return Status.NOT_APPLICABLE, "this PC does not start the UEFI way", ""
    value = facts.get("secureboot")
    if (outcome := _unread(value)) is not None:
        return outcome
    if value is None:
        return Status.UNKNOWN, "the firmware does not say", ""
    return (Status.OK, "on", "") if value == 1 else (Status.WEAK, "off", "")


def _access_control(facts: Facts) -> Outcome:
    if _lines(facts.get("selinux")) == ["1"]:
        return Status.OK, "on (SELinux)", ""
    if _lines(facts.get("selinux")) == ["0"]:
        advice = "sudo setenforce 1, and SELINUX=enforcing in /etc/selinux/config."
        return Status.AT_RISK, "SELinux only reports (permissive)", advice
    if _lines(facts.get("apparmor")) == ["Y"]:
        return Status.OK, "on (AppArmor)", ""
    return Status.WEAK, "off: neither AppArmor nor SELinux limits programs", ""


def _number(name: str, good: int, on: str, off: str, bad: Status) -> object:
    def evaluate(facts: Facts) -> Outcome:
        value = facts.get(name)
        if (outcome := _unread(value)) is not None:
            return outcome
        if value is None:
            return Status.UNKNOWN, "this kernel does not say", ""
        number = int(str(value).strip())
        return (Status.OK, on, "") if number >= good else (bad, off, "")

    return evaluate


def _links(facts: Facts) -> Outcome:
    values = [facts.get("symlinks"), facts.get("hardlinks")]
    for value in values:
        if (outcome := _unread(value)) is not None:
            return outcome
    if None in values:
        return Status.UNKNOWN, "this kernel does not say", ""
    if all(int(str(v).strip()) >= 1 for v in values):
        return Status.OK, "on", ""
    return Status.AT_RISK, "off: a user can trick a program of root with links", ""


def _sshd(facts: Facts, name: str) -> str | Outcome | None:
    """The value sshd uses for a setting: from sshd itself, else the first in its files, as sshd
    reads them (the folder is included at the top)."""
    effective = facts.get("sshd_effective")
    texts = [effective] if isinstance(effective, str) and "permitrootlogin" in effective else []
    if not texts:
        texts = [facts.get("sshd.d"), facts.get("sshd")]
        for text in texts:
            if (outcome := _unread(text)) is not None:
                return outcome
    for text in texts:
        for line in _lines(text):
            words = line.replace("=", " ").split()
            if words[0].casefold() == "match":
                break  # what follows counts for some users only
            if words[0].casefold() == name and len(words) > 1:
                return words[1].casefold()
    return None


def _no_ssh(facts: Facts) -> Outcome | None:
    if "active" not in _lines(facts.get("sshd_active")):
        return Status.OK, "no SSH server is running", ""
    return None


def _ssh_root(facts: Facts) -> Outcome:
    if (outcome := _no_ssh(facts)) is not None:
        return outcome
    value = _sshd(facts, "permitrootlogin")
    if isinstance(value, tuple):
        return value
    if value == "yes":
        return Status.AT_RISK, "root may sign in over SSH with a password", ""
    return Status.OK, "root cannot sign in over SSH with a password", ""


def _ssh_password(facts: Facts) -> Outcome:
    if (outcome := _no_ssh(facts)) is not None:
        return outcome
    value = _sshd(facts, "passwordauthentication")
    if isinstance(value, tuple):
        return value
    if value == "no":
        return Status.OK, "only keys are accepted", ""
    return Status.WEAK, "passwords are accepted, which attackers guess all day", ""


def _accounts(value: object) -> list[list[str]]:
    return [f for line in _lines(value) if len(f := line.split(":")) > 2]


def _empty_passwords(facts: Facts) -> Outcome:
    value = facts.get("shadow")
    if (outcome := _unread(value)) is not None:
        return outcome
    if value is None:
        return Status.UNKNOWN, "there is no /etc/shadow", ""
    open_to_all = [name for name, secret, *_ in _accounts(value) if not secret]
    if open_to_all:
        return Status.AT_RISK, f"no password: {', '.join(open_to_all[:5])}", ""
    return Status.OK, "every account has a password or is locked", ""


def _second_root(facts: Facts) -> Outcome:
    value = facts.get("passwd")
    if (outcome := _unread(value)) is not None:
        return outcome
    names = [f[0] for f in _accounts(value) if f[2] == "0"]
    others = [name for name in names if name != "root"]
    if others:
        return Status.AT_RISK, f"also root: {', '.join(others[:5])}", ""
    if not names:
        return Status.UNKNOWN, "no root account", ""
    return Status.OK, "only root is root", ""


def _sudo(facts: Facts) -> Outcome:
    texts = [facts.get("sudoers"), facts.get("sudoers.d")]
    for text in texts:
        if (outcome := _unread(text)) is not None:
            return outcome
    who = [
        line.split()[0]
        for text in texts
        for line in _lines(text)
        if re.search(r"NOPASSWD:\s*ALL\b", line)
    ]
    if who:
        return Status.WEAK, f"without a password for {', '.join(sorted(set(who))[:5])}", ""
    return Status.OK, "asks for the password", ""


def _guarded_files(facts: Facts) -> Outcome:
    modes = facts.get("modes") or {}
    if not modes:
        return Status.UNKNOWN, "the files were not found", ""
    bad = [name for name, (mode, owner) in modes.items() if owner != 0 or mode & 0o022]
    secret = [name for name in ("/etc/shadow",) if name in modes and modes[name][0] & 0o007]
    if bad or secret:
        return Status.AT_RISK, f"open to others than root: {', '.join(sorted({*bad, *secret}))}", ""
    return Status.OK, "only root can change them", ""


def _journal(facts: Facts) -> Outcome:
    if facts.get("journal"):
        return Status.OK, "kept across restarts", ""
    return Status.WEAK, "lost at every restart", ""


def _processor(facts: Facts) -> Outcome:
    value = facts.get("cpu")
    if (outcome := _unread(value)) is not None:
        return outcome
    if not value:
        return Status.UNKNOWN, "this kernel does not say", ""
    bad = sum(line.startswith("Vulnerable") for line in str(value).splitlines())
    if bad:
        return Status.WEAK, f"{bad} known holes without protection", ""
    return Status.OK, "known holes are closed or not there", ""


def _check(
    id_: str, area: Area, title: str, risk: Risk, why: str, fix: str, evaluate: object
) -> Check:
    return Check(f"linux-{id_}", area, title, risk, why, fix, evaluate)  # type: ignore[arg-type]


LINUX_CHECKS: tuple[Check, ...] = (
    _check(
        "firewall",
        Area.FIREWALL,
        "Firewall",
        Risk.HIGH,
        "Refuses connections from other devices to programs of yours that listen by accident.",
        "Turn it on: sudo ufw enable (Ubuntu, Debian) or sudo systemctl enable --now firewalld "
        "(Fedora). If you reach this PC over SSH, allow that first: sudo ufw allow ssh.",
        _firewall,
    ),
    _check(
        "access-control",
        Area.DEVICE,
        "Limits for programs (AppArmor or SELinux)",
        Risk.MEDIUM,
        "A program that is taken over can then do only what it was made for.",
        "Turn on what your distribution brings along: AppArmor on Ubuntu, SELinux on Fedora.",
        _access_control,
    ),
    _check(
        "secure-boot",
        Area.DEVICE,
        "Secure Boot",
        Risk.MEDIUM,
        "Starts only boot programs that are signed, so malware cannot start before Linux.",
        "Turn Secure Boot on in the PC's firmware settings, if your distribution supports it.",
        _secure_boot,
    ),
    _check(
        "disk-encryption",
        Area.DEVICE,
        "Disk encryption",
        Risk.MEDIUM,
        "Without it, whoever takes the PC or its disk can read all files.",
        "It is chosen when Linux is installed. Plan it for the next installation.",
        _encryption,
    ),
    _check(
        "memory-layout",
        Area.DEVICE,
        "Random memory layout",
        Risk.HIGH,
        "Makes it hard for an attack to find the place in memory it needs.",
        "Remove kernel.randomize_va_space from /etc/sysctl.conf and /etc/sysctl.d, then restart.",
        _number("aslr", 2, "on", "off or partly off", Status.AT_RISK),
    ),
    _check(
        "process-memory",
        Area.DEVICE,
        "Programs cannot read each other's memory",
        Risk.MEDIUM,
        "Otherwise any program of yours can take passwords and keys out of another one.",
        "Set kernel.yama.ptrace_scope = 1 in a file in /etc/sysctl.d, then sudo sysctl --system.",
        _number("ptrace", 1, "on", "off", Status.WEAK),
    ),
    _check(
        "links",
        Area.DEVICE,
        "Protection against tricks with links",
        Risk.MEDIUM,
        "Keeps a user from leading a program of root to another file.",
        "Set fs.protected_symlinks = 1 and fs.protected_hardlinks = 1 in /etc/sysctl.d.",
        _links,
    ),
    _check(
        "processor",
        Area.DEVICE,
        "Holes in the processor",
        Risk.LOW,
        "Known faults of processors let one program read what belongs to another.",
        "Install the updates of the kernel and the processor's microcode, then restart.",
        _processor,
    ),
    _check(
        "automatic-updates",
        Area.UPDATES,
        "Automatic security updates",
        Risk.MEDIUM,
        "Most attacks use holes that an update closed weeks before.",
        "Turn on automatic updates: sudo dnf install dnf-automatic, write [commands] and "
        "apply_updates = yes into /etc/dnf/automatic.conf, then sudo systemctl enable --now "
        "dnf-automatic.timer (dnf5-automatic.timer from Fedora 41 on).",
        _automatic_updates,
    ),
    _check(
        "updates",
        Area.UPDATES,
        "Last look for updates",
        Risk.HIGH,
        "A PC that does not look for updates keeps every hole that is found.",
        "Install them now: sudo apt update && sudo apt upgrade, or sudo dnf upgrade.",
        _updates,
    ),
    _check(
        "restart",
        Area.UPDATES,
        "Updates that wait for a restart",
        Risk.MEDIUM,
        "Until then the old kernel or library with its hole keeps running.",
        "Restart the PC.",
        _restart,
    ),
    _check(
        "empty-passwords",
        Area.UPDATES,
        "Accounts without a password",
        Risk.HIGH,
        "Anybody can sign in to such an account.",
        "Give it a password (sudo passwd NAME) or lock it (sudo passwd -l NAME).",
        _empty_passwords,
    ),
    _check(
        "second-root",
        Area.UPDATES,
        "A second root account",
        Risk.HIGH,
        "Attackers add one to come back, under a name nobody looks at.",
        "If you do not know the account, treat the PC as broken into; see `prohori help-me`.",
        _second_root,
    ),
    _check(
        "sudo",
        Area.UPDATES,
        "sudo asks for the password",
        Risk.MEDIUM,
        "Without the question, every program you start can become root at once.",
        "Remove NOPASSWD from the line, with sudo visudo.",
        _sudo,
    ),
    _check(
        "account-files",
        Area.UPDATES,
        "Rights of the account files",
        Risk.HIGH,
        "Whoever can change these files can become root.",
        "Give them back to root: sudo chown root FILE and sudo chmod go-w FILE.",
        _guarded_files,
    ),
    _check(
        "ssh-root",
        Area.REMOTE,
        "Root over SSH",
        Risk.HIGH,
        "Attackers know the name root, so only its password is left to guess.",
        "Set PermitRootLogin no in /etc/ssh/sshd_config, then sudo systemctl restart ssh.",
        _ssh_root,
    ),
    _check(
        "ssh-password",
        Area.REMOTE,
        "Passwords over SSH",
        Risk.MEDIUM,
        "A key cannot be guessed; a password can.",
        "Copy your key first (ssh-copy-id), try it, then set PasswordAuthentication no in "
        "/etc/ssh/sshd_config and restart ssh.",
        _ssh_password,
    ),
    _check(
        "journal",
        Area.LOGGING,
        "System log across restarts",
        Risk.LOW,
        "What happened before a restart is what you need after an attack.",
        "sudo mkdir -p /var/log/journal, then sudo systemctl restart systemd-journald.",
        _journal,
    ),
)
