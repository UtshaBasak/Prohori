# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The service reads where a user's programs write, and is neither led away nor held up."""

import os
import plistlib
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

from prohori.endpoint import homes
from prohori.endpoint.lookback.places_linux import _setting
from prohori.endpoint.lookback.places_macos import command_of
from prohori.endpoint.os import held
from prohori.endpoint.os.base import NotPermittedError
from prohori.endpoint.os.local import LocalOS
from prohori.endpoint.plainly import NotPlainError, blocks, open_plain, read_plain
from prohori.endpoint.service.mcpseals import MAX_SERVERS, McpSeals, Seal
from prohori.endpoint.service.protocol import ProtocolError, parse_request
from prohori.endpoint.service.startupwatch import id_of
from prohori.endpoint.vault import Settings, Vault

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="junctions are of Windows")
posix_only = pytest.mark.skipif(sys.platform == "win32", reason="pipes and links of Linux")


def _opens(path: str) -> None:
    os.close(open_plain(path))


def _junction(target: Path, link: Path) -> None:
    import _winapi

    _winapi.CreateJunction(str(target), str(link))  # type: ignore[attr-defined,unused-ignore]


def test_a_plain_file_is_read_up_to_a_limit(tmp_path: Path) -> None:
    file = tmp_path / "a.txt"
    file.write_bytes(b"x" * 5000)
    assert read_plain(str(file), 5000) == b"x" * 5000
    with pytest.raises(NotPlainError, match="more than 4999"):
        read_plain(str(file), 4999)
    with pytest.raises(OSError, match=r".*"):
        read_plain(str(tmp_path), 10)  # a folder
    with pytest.raises(FileNotFoundError):
        read_plain(str(tmp_path / "none"), 10)


def test_a_file_that_grows_meanwhile_ends_at_the_limit(tmp_path: Path) -> None:
    file = tmp_path / "a.txt"
    file.write_bytes(b"x" * (1 << 20))
    pieces = blocks(str(file), 3 << 20)
    next(pieces)
    with file.open("ab") as more:
        more.write(b"x" * (5 << 20))
    with pytest.raises(NotPlainError):
        list(pieces)


@posix_only
def test_pipes_devices_and_links_of_a_user_are_refused(tmp_path: Path) -> None:
    pipe, link, inside = tmp_path / "pipe", tmp_path / "link", tmp_path / "in"
    os.mkfifo(pipe)  # type: ignore[attr-defined,unused-ignore]
    (tmp_path / "real").mkdir()
    (tmp_path / "real" / "f").write_text("x")
    link.symlink_to(tmp_path / "real" / "f")
    inside.symlink_to(tmp_path / "real")
    for path in (pipe, link, Path("/dev/zero")):
        with pytest.raises(OSError, match=r".*"):
            _opens(str(path))
    if os.getuid() != 0:  # type: ignore[attr-defined,unused-ignore] # root's links are followed
        with pytest.raises(NotPlainError, match="somebody's link"):
            _opens(str(inside / "f"))
    for odd in ("etc/passwd", "/etc/../etc/passwd", "/"):
        with pytest.raises(NotPlainError):
            _opens(odd)


@posix_only
def test_what_a_desktop_notes_cannot_stop_the_service(tmp_path: Path) -> None:
    home = tmp_path.resolve() / "amina"
    (home / ".config").mkdir(parents=True)
    (home / "Dokumente").mkdir()
    notes = home / ".config" / "user-dirs.dirs"
    os.mkfifo(notes)  # type: ignore[attr-defined,unused-ignore]
    assert homes.home_of(home).folders == {}
    notes.unlink()
    notes.write_text('XDG_DOCUMENTS_DIR="$HOME/Dokumente"\nXDG_DESKTOP_DIR="$HOME/../x"\n')
    assert homes.home_of(home).folders == {"DOCUMENTS": home / "Dokumente"}


def test_blank_lines_do_not_take_time() -> None:
    assert _setting("\n" * 250_000 + "ExecStart = /bin/true\n", "ExecStart") == ["/bin/true"]


@windows_only
def test_a_folder_that_became_a_link_leads_nowhere(tmp_path: Path) -> None:
    (tmp_path / "system").mkdir()
    (tmp_path / "system" / "sam").write_text("secret")
    _junction(tmp_path / "system", tmp_path / "mine")
    with pytest.raises(NotPlainError, match="leads to"):
        _opens(str(tmp_path / "mine" / "sam"))
    assert read_plain(str(tmp_path / "system" / "sam"), 99) == b"secret"


@windows_only
def test_folders_are_held_while_a_file_is_moved(tmp_path: Path) -> None:
    home, system = tmp_path / "home", tmp_path / "system"
    (home / "docs").mkdir(parents=True)
    system.mkdir()
    with held.folders(str(home / "docs" / "a.txt")) as real:
        assert Path(real).name == "docs"
        with pytest.raises(PermissionError):
            (home / "docs").rename(home / "other")  # what would make room for a link
    (home / "docs").rename(home / "other")
    _junction(system, home / "docs")
    with (
        pytest.raises(NotPermittedError, match="is a link"),
        held.folders(str(home / "docs" / "a.txt")),
    ):
        pass


@windows_only
def test_a_file_that_arrived_elsewhere_is_taken_away(tmp_path: Path) -> None:
    system = tmp_path / "system"
    system.mkdir()
    (system / "a.dll").write_text("x")
    _junction(system, tmp_path / "docs")
    with pytest.raises(NotPermittedError, match="taken away"):
        held.verify(str(tmp_path / "docs" / "a.dll"), str(tmp_path / "docs"))
    assert list(system.iterdir()) == []


def test_a_waiting_link_is_not_written_through(tmp_path: Path) -> None:
    target, trap = tmp_path / "settings.json", tmp_path / "settings.json.tmp"
    target.write_text("old")
    trap.write_text("somebody else's")
    LocalOS.write_text(object(), str(target), "new")  # type: ignore[arg-type]
    LocalOS.write_text(object(), str(tmp_path / "fresh"), "new")  # type: ignore[arg-type]
    assert (target.read_text(), trap.read_text()) == ("new", "somebody else's")
    assert len(list(tmp_path.iterdir())) == 3
    if sys.platform != "win32":
        assert (tmp_path / "fresh").stat().st_mode & 0o777 == 0o600


def test_the_vault_stops_where_the_policy_says(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The size is looked at first, and a program can make the file grow in between."""
    folder = tmp_path.resolve() / "docs"
    folder.mkdir()
    (folder / "a.txt").write_bytes(b"x" * 100)
    vault = Vault(tmp_path / "vault", lambda: datetime(2026, 12, 25, tzinfo=UTC), lambda: 1 << 40)
    walk = Vault._walk

    def and_then_it_grows(self: Vault, *args: object) -> object:
        for path, info in walk(self, *args):  # type: ignore[arg-type]
            Path(path).write_bytes(b"x" * 5000)
            yield path, info

    monkeypatch.setattr(Vault, "_walk", and_then_it_grows)
    run = vault.back_up(Settings(folders=(str(folder),), max_file_bytes=1000))
    assert (run.copied, run.unreadable) == (0, 1)
    assert vault.size() == 0


def test_a_deeply_nested_request_is_refused_like_any_other() -> None:
    with pytest.raises(ProtocolError, match="not JSON"):
        parse_request(b"[" * 60_000)


def test_damaged_and_endless_property_lists_say_nothing() -> None:
    assert command_of(b"<plist><dict><key>a</key><date>never</date></dict></plist>") == ""
    assert command_of(plistlib.dumps({"ProgramArguments": 7})) == ""
    long = plistlib.dumps({"ProgramArguments": ["x" * 100_000] * 300}, fmt=plistlib.FMT_BINARY)
    assert len(command_of(long)) == 2000


def test_a_name_that_is_no_text_has_an_id_as_well() -> None:
    assert id_of("unit|\udcff.service").startswith("st-")


def test_a_service_without_a_place_for_a_seal_says_so() -> None:
    seals = McpSeals()
    for number in range(MAX_SERVERS):
        seals.ask("me", f"{number:064x}", Seal("a" * 64))
    assert not seals.full("me", f"{1:064x}")
    assert seals.full("me", "f" * 64)
    assert not seals.full("other", "f" * 64)
