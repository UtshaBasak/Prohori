# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Paths of Windows and of Linux as text, and what is protected on Linux."""

import pytest

from prohori.endpoint import pathstyle as p
from prohori.endpoint.os import FakeOS
from prohori.endpoint.policy import never_touch_reason
from prohori.endpoint.protected import BUILTIN_PROTECTED_PATHS
from prohori.endpoint.response.targets import protected_by


@pytest.mark.parametrize(
    ("path", "key"),
    [
        ("C:/Users/Me/A.TXT", "c:\\users\\me\\a.txt"),
        ("\\\\?\\C:\\Temp\\", "c:\\temp"),
        ("/home/Me/A.txt/", "/home/Me/A.txt"),
        ("//usr//bin/../lib/x", "/usr/lib/x"),
        ("/tmp/a\\b", "/tmp/a\\b"),  # noqa: S108 - a made-up path
        ("/", "/"),
    ],
)
def test_path_key(path: str, key: str) -> None:
    assert p.path_key(path) == key


def test_parts_of_a_path_in_both_styles() -> None:
    assert p.join("C:\\Q\\", "act-1", "a") == "C:\\Q\\act-1\\a"
    assert p.join("/var/lib/prohori", "act-1", "a") == "/var/lib/prohori/act-1/a"
    assert (p.basename("C:\\x\\y"), p.basename("/x/y\\z")) == ("y", "y\\z")
    assert (p.dirname("C:\\x\\y"), p.dirname("/x/y")) == ("C:\\x", "/x")
    assert (p.root("D:\\x\\y"), p.root("/x/y")) == ("D:\\", "/")
    assert p.is_under("/usr/bin", "/usr")
    assert p.is_under("/usr", "/")
    assert not p.is_under("/usrlocal", "/usr")


@pytest.mark.parametrize(
    "path",
    [
        "/etc/passwd",
        "/usr/bin/sudo",
        "/tmp/../etc/passwd",  # noqa: S108 - a made-up path
        "/home/me/.ssh/id_ed25519",
        "/root/.gnupg/x",
        "/srv/site/.git/config",
        "/var/lib/prohori/audit/audit.jsonl",
    ],
)
def test_protected_on_linux(path: str) -> None:
    assert protected_by(FakeOS(), path, BUILTIN_PROTECTED_PATHS) is not None


@pytest.mark.parametrize(
    "path", ["/home/me/Downloads/x", "/srv/x", "/home/me/ETC/x", "/home/me/my.ssh/x", "/usrlocal/x"]
)
def test_not_protected_on_linux(path: str) -> None:
    assert protected_by(FakeOS(), path, BUILTIN_PROTECTED_PATHS) is None


def test_a_folder_of_the_policy_counts_on_linux() -> None:
    assert protected_by(FakeOS(), "/srv/data/x", ("/srv/data/",)) == "/srv/data/"


@pytest.mark.parametrize(
    "path",
    [
        "/usr/lib/systemd/systemd",
        "/usr/sbin/NetworkManager",
        "/usr/sbin/sshd",
        "/usr/bin/gnome-shell",
        "/opt/prohori/prohori-service",
    ],
)
def test_linux_programs_never_touched(path: str) -> None:
    assert never_touch_reason({"process.executable": path}) is not None


@pytest.mark.parametrize(
    "path",
    [
        "/tmp/systemd",  # noqa: S108 - a name anybody can take
        "/home/me/sshd",
        "/usr/bin/../../tmp/sshd",
        "/tmp/lsass",  # noqa: S108
        "/usr/bin/python3.13",
        "/opt/prohori-not/x",
    ],
)
def test_a_borrowed_name_protects_nothing_on_linux(path: str) -> None:
    name = path.rsplit("/", 1)[-1]
    assert never_touch_reason({"process.executable": path, "process.name": name}) is None
