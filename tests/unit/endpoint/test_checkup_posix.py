# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The checkup of Linux and macOS on made-up systems: every check, right and wrong, and what is read
from where. Nothing of the PC running the tests is read (R8)."""

import os
import sys
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.checkup import (
    Facts,
    Reason,
    Result,
    Status,
    System,
    Unreadable,
    checks_for,
    run_checks,
)
from prohori.endpoint.checkup import posix as p

ROOT_ONLY = Unreadable(Reason.NEEDS_ADMIN)
FAILED = Unreadable(Reason.FAILED, "OSError")
OK, WEAK, RISK = Status.OK, Status.WEAK, Status.AT_RISK
ADMIN, UNKNOWN, NONE = Status.NEEDS_ADMIN, Status.UNKNOWN, Status.NOT_APPLICABLE

LUKS = "vg-root lvm\ncrypt0 crypt\nsda3 part\nsda disk\nsdb1 part\nsdb disk\n"
PLAIN = "sda2 part\nsda disk\ncrypt1 crypt\nsdb disk\n"
NFT_DROP = "table inet f {\n chain in {\n  type filter hook input priority 0; policy drop;\n }\n}"
NFT_OPEN = NFT_DROP.replace("policy drop", "policy accept")
SSH_ON = {"sshd_active": "active\ninactive\n"}


def linux(check: str, **values: Any) -> Result:
    facts = Facts({k.replace("__", "."): v for k, v in values.items()}, system=System.LINUX)
    (result,) = run_checks(facts, [f"linux-{check}"])
    return result


def mac(check: str, **values: Any) -> Result:
    facts = Facts({k.replace("__", "."): v for k, v in values.items()}, system=System.MACOS)
    (result,) = run_checks(facts, [f"mac-{check}"])
    return result


@pytest.mark.parametrize(
    ("check", "values", "status"),
    [
        ("firewall", {"ufw": "# x\nENABLED=yes\n"}, OK),
        ("firewall", {"ufw": "ENABLED=no\n", "firewalld": "active\n"}, OK),
        ("firewall", {"ufw": "ENABLED=no\n", "firewalld": "inactive\n", "nft": ROOT_ONLY}, ADMIN),
        ("firewall", {"nft": NFT_DROP}, OK),
        ("firewall", {"nft": NFT_OPEN}, RISK),
        ("firewall", {}, RISK),
        ("automatic-updates", {"apt": 'APT::Periodic::Unattended-Upgrade "1";\n'}, OK),
        ("automatic-updates", {"apt": 'APT::Periodic::Unattended-Upgrade "0";\n'}, WEAK),
        ("automatic-updates", {"apt": 'APT::Architecture "amd64";\n'}, WEAK),
        ("automatic-updates", {"dnf": "disabled\nenabled\n"}, WEAK),
        ("automatic-updates", {"dnf": "enabled", "dnf.settings": "apply_updates = no"}, WEAK),
        (
            "automatic-updates",
            {"dnf": "enabled", "dnf.settings": "[commands]\n apply_updates=yes\n"},
            OK,
        ),
        ("automatic-updates", {"dnf_install": "enabled\n"}, OK),
        ("automatic-updates", {"dnf": "disabled\n", "os": "ID=fedora"}, WEAK),
        ("automatic-updates", {}, UNKNOWN),
        ("updates", {"update__days": 3}, OK),
        ("updates", {"update__days": 20}, WEAK),
        ("updates", {"update__days": 90}, RISK),
        ("updates", {"update__days": None}, UNKNOWN),
        ("restart", {"restart": True}, WEAK),
        ("restart", {"restart": False}, OK),
        ("disk-encryption", {"disks": "/dev/mapper/vg-root ext4\n", "tree": LUKS}, OK),
        ("disk-encryption", {"disks": "/dev/sda2[/@] btrfs\n", "tree": PLAIN}, WEAK),
        ("disk-encryption", {"disks": "overlay overlay\n", "tree": PLAIN}, UNKNOWN),
        ("disk-encryption", {"disks": None, "tree": None}, UNKNOWN),
        ("disk-encryption", {"disks": FAILED}, UNKNOWN),
        ("secure-boot", {"efi": False}, NONE),
        ("secure-boot", {"efi": True, "secureboot": 1}, OK),
        ("secure-boot", {"efi": True, "secureboot": 0}, WEAK),
        ("secure-boot", {"efi": True, "secureboot": None}, UNKNOWN),
        ("secure-boot", {"efi": True, "secureboot": FAILED}, UNKNOWN),
        ("access-control", {"selinux": "1"}, OK),
        ("access-control", {"selinux": "0"}, RISK),
        ("access-control", {"apparmor": "Y\n"}, OK),
        ("access-control", {"apparmor": "N\n"}, WEAK),
        ("memory-layout", {"aslr": "2\n"}, OK),
        ("memory-layout", {"aslr": "1\n"}, RISK),
        ("memory-layout", {}, UNKNOWN),
        ("memory-layout", {"aslr": "odd"}, UNKNOWN),
        ("memory-layout", {"aslr": ROOT_ONLY}, ADMIN),
        ("process-memory", {"ptrace": "1"}, OK),
        ("process-memory", {"ptrace": "0"}, WEAK),
        ("links", {"symlinks": "1", "hardlinks": "1"}, OK),
        ("links", {"symlinks": "1", "hardlinks": "0"}, RISK),
        ("links", {"symlinks": "1"}, UNKNOWN),
        ("links", {"symlinks": FAILED, "hardlinks": "1"}, UNKNOWN),
        ("ssh-root", {"sshd_active": "inactive\n"}, OK),
        ("ssh-root", {**SSH_ON, "sshd": "PermitRootLogin yes\n"}, RISK),
        ("ssh-root", {**SSH_ON, "sshd": "#PermitRootLogin yes\n"}, OK),
        (
            "ssh-root",
            {**SSH_ON, "sshd__d": "permitrootlogin no", "sshd": "PermitRootLogin yes"},
            OK,
        ),
        ("ssh-root", {**SSH_ON, "sshd": "Match User x\nPermitRootLogin yes\n"}, OK),
        ("ssh-root", {**SSH_ON, "sshd__d": ROOT_ONLY}, ADMIN),
        ("ssh-root", {**SSH_ON, "sshd_effective": "permitrootlogin yes\n"}, RISK),
        ("ssh-password", {"sshd_active": ""}, OK),
        ("ssh-password", {**SSH_ON, "sshd": "PasswordAuthentication=no\n"}, OK),
        ("ssh-password", {**SSH_ON, "sshd": ""}, WEAK),
        ("ssh-password", {**SSH_ON, "sshd": ROOT_ONLY}, ADMIN),
        ("empty-passwords", {"shadow": "root:*:1::::::\nme:$y$x:1::::::\n"}, OK),
        ("empty-passwords", {"shadow": "root:*:1::::::\nme::1::::::\n"}, RISK),
        ("empty-passwords", {"shadow": ROOT_ONLY}, ADMIN),
        ("empty-passwords", {}, UNKNOWN),
        (
            "second-root",
            {"passwd": "root:x:0:0::/root:/bin/sh\nme:x:1000:1000::/home/me:/bin/sh"},
            OK,
        ),
        ("second-root", {"passwd": "root:x:0:0::/root:/bin/sh\ntoor:x:0:0::/:/bin/sh"}, RISK),
        ("second-root", {"passwd": ""}, UNKNOWN),
        ("second-root", {"passwd": FAILED}, UNKNOWN),
        ("sudo", {"sudoers": "%sudo ALL=(ALL:ALL) ALL\n", "sudoers__d": ""}, OK),
        ("sudo", {"sudoers": "", "sudoers__d": "me ALL=(ALL) NOPASSWD: ALL\n"}, WEAK),
        ("sudo", {"sudoers": "", "sudoers__d": "me ALL=(ALL) NOPASSWD: /usr/bin/x\n"}, OK),
        ("sudo", {"sudoers": ROOT_ONLY}, ADMIN),
        ("account-files", {"modes": {"/etc/passwd": (0o644, 0), "/etc/shadow": (0o640, 0)}}, OK),
        ("account-files", {"modes": {"/etc/passwd": (0o666, 0)}}, RISK),
        ("account-files", {"modes": {"/etc/passwd": (0o644, 1000)}}, RISK),
        ("account-files", {"modes": {"/etc/shadow": (0o644, 0)}}, RISK),
        ("account-files", {}, UNKNOWN),
        ("journal", {"journal": True}, OK),
        ("journal", {"journal": False}, WEAK),
        ("processor", {"cpu": "Not affected\nMitigation: PTI\n"}, OK),
        ("processor", {"cpu": "Not affected\nVulnerable: no microcode\n"}, WEAK),
        ("processor", {"cpu": FAILED}, UNKNOWN),
        ("processor", {"cpu": ""}, UNKNOWN),
    ],
)
def test_linux(check: str, values: dict[str, Any], status: Status) -> None:
    result = linux(check, **values)
    assert result.status is status, result.state
    assert bool(result.advice) is result.needs_attention  # advice exactly when something is wrong


@pytest.mark.parametrize(
    ("check", "values", "status"),
    [
        ("gatekeeper", {"gatekeeper": "assessments enabled\n"}, OK),
        ("gatekeeper", {"gatekeeper": "assessments disabled\n"}, RISK),
        ("gatekeeper", {"gatekeeper": "?"}, UNKNOWN),
        ("gatekeeper", {"gatekeeper": FAILED}, UNKNOWN),
        ("firewall", {"firewall": "Firewall is enabled. (State = 1)"}, OK),
        ("firewall", {"firewall": "Firewall is disabled. (State = 0)"}, WEAK),
        ("system-integrity", {"sip": "System Integrity Protection status: enabled."}, OK),
        ("system-integrity", {"sip": "System Integrity Protection status: disabled."}, RISK),
        ("filevault", {"filevault": "FileVault is On.\n"}, OK),
        ("filevault", {"filevault": "FileVault is Off.\n"}, WEAK),
        ("updates", {"update__check": "1", "update__install": "1", "update__critical": "1"}, OK),
        ("updates", {"update__check": "The domain/default pair does not exist"}, OK),
        ("updates", {"update__critical": "0"}, WEAK),
        ("updates", {"update__check": "0"}, RISK),
        ("guest", {"guest": "1"}, WEAK),
        ("guest", {"guest": "0"}, OK),
        ("auto-login", {"autologin": "The domain/default pair of (x, y) does not exist"}, OK),
        ("auto-login", {"autologin": "me\n"}, RISK),
        ("auto-login", {"autologin": ROOT_ONLY}, ADMIN),
        ("remote-login", {"services": '"com.openssh.sshd" => disabled'}, OK),
        ("remote-login", {"services": '"com.openssh.sshd" => enabled'}, WEAK),
        ("remote-login", {"services": '"com.openssh.sshd" => true'}, OK),
        ("remote-login", {"services": ""}, UNKNOWN),
        ("remote-login", {"services": FAILED}, UNKNOWN),
        ("screen-lock", {"screenlock": "screenLock delay is immediate"}, OK),
        ("screen-lock", {"screenlock": "screenLock delay is 5 seconds"}, OK),
        ("screen-lock", {"screenlock": "screenLock delay is 900 seconds"}, WEAK),
        ("screen-lock", {"screenlock": "screenLock is off"}, RISK),
        ("screen-lock", {"screenlock": "?"}, UNKNOWN),
        ("screen-lock", {"screenlock": FAILED}, UNKNOWN),
    ],
)
def test_macos(check: str, values: dict[str, Any], status: Status) -> None:
    result = mac(check, **values)
    assert result.status is status, result.state
    assert bool(result.advice) is result.needs_attention


def test_every_check_has_a_name_of_its_own() -> None:
    ids = [c.id for system in System for c in checks_for(system)]
    assert len(ids) == len(set(ids))
    assert (len(checks_for(System.LINUX)), len(checks_for(System.MACOS))) == (18, 9)


# ---------------------------------------------------------------- reading


def test_the_pc_running_the_tests_is_not_read() -> None:
    with pytest.raises(RuntimeError):
        p.collect_linux()
    with pytest.raises(RuntimeError):
        p.collect_macos()


@pytest.mark.skipif(sys.platform == "win32", reason="needs POSIX files")
def test_what_is_read_on_linux(tmp_path: Path) -> None:
    files = {
        "etc/os-release": 'ID=ubuntu\nPRETTY_NAME="Ubuntu 24.04.3 LTS"\n',
        "etc/passwd": "root:x:0:0::/root:/bin/sh\n",
        "etc/ssh/sshd_config": "PermitRootLogin yes\n",
        "etc/ssh/sshd_config.d/50-a.conf": "PermitRootLogin no\n",
        "proc/sys/kernel/randomize_va_space": "2\n",
        "sys/devices/system/cpu/vulnerabilities/a": "Not affected\n",
        "var/lib/apt/periodic/update-success-stamp": "",
        "run/reboot-required": "",
    }
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    boot = tmp_path / p._EFI_SECURE_BOOT
    boot.parent.mkdir(parents=True)
    boot.write_bytes(b"\6\0\0\0\1")
    (tmp_path / "etc/passwd").chmod(0o666)
    stamp = tmp_path / "var/lib/apt/periodic/update-success-stamp"
    os.utime(stamp, (1000, 1000))
    asked: list[str] = []

    def command(arguments: tuple[str, ...]) -> str | None:
        asked.append(arguments[0])
        return "active\n" if "ssh.service" in arguments else None

    facts = p.collect_linux(tmp_path, command=command, now=lambda: 1000 + 86400 * 3.5)
    assert facts.describe() == "Ubuntu 24.04.3 LTS"
    assert all(program.startswith("/usr/") for program in asked)
    found = {r.id: r.status for r in run_checks(facts)}
    assert found["linux-ssh-root"] is OK  # the folder counts first
    assert found["linux-secure-boot"] is OK
    assert found["linux-account-files"] is RISK
    assert found["linux-restart"] is WEAK
    assert found["linux-updates"] is OK
    assert found["linux-memory-layout"] is OK


def test_what_is_read_on_a_mac() -> None:
    answers = {"-productVersion": "26.2\n", "--getglobalstate": "Firewall is enabled."}
    facts = p.collect_macos(command=lambda a: answers.get(a[-1], FAILED))
    assert facts.describe() == "macOS 26.2"
    found = {r.id: r.status for r in run_checks(facts)}
    assert found["mac-firewall"] is OK
    assert found["mac-gatekeeper"] is UNKNOWN
    assert p.collect_macos(command=lambda _: None).describe() == "macOS"


def test_files_and_commands_that_are_not_there(tmp_path: Path) -> None:
    assert p.read_text(tmp_path / "none") is None
    folder = p.read_text(tmp_path)
    assert isinstance(folder, Unreadable)
    assert p.run((str(tmp_path / "none"),)) is None
    assert p._last_byte(tmp_path / "none") is None
    assert p._days_since([tmp_path / "none"], 0) is None


def test_a_command_that_needs_root() -> None:
    denied = p.run((sys.executable, "-c", "import sys; sys.exit('Operation not permitted')"))
    assert isinstance(denied, Unreadable)
    assert denied.reason is Reason.NEEDS_ADMIN
    said = p.run((sys.executable, "-c", "import sys; print('off'); sys.exit(1)"))
    assert isinstance(said, str)
    assert said.strip() == "off"
