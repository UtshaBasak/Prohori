# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Random files in the place of documents, shadow copies, folders Windows keeps closed, and whether
anything could be restored (step 83b). Every file is made up and lies in a temporary folder."""

import contextlib
import gzip
import os
import random
import threading
import zlib
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from prohori.cli.app import app
from prohori.endpoint.audit import AuditLog, MemoryKeyStore
from prohori.endpoint.checkup import Facts, Status, run_checks
from prohori.endpoint.checkup.collect import days_since
from prohori.endpoint.checkup.folders import parse, protect_fix, valid_folder
from prohori.endpoint.extensions.block import find_fix
from prohori.endpoint.os import FakeOS
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import ServiceCore
from prohori.endpoint.service.scramblewatch import (
    SOME,
    Look,
    ScrambleWatch,
    entropy,
    is_random,
    look_at,
)
from prohori.endpoint.service.shadowwatch import ids_in
from prohori.endpoint.vault import Settings, Vault
from prohori.schema import Event

NOW = datetime(2026, 12, 25, 9, 0, tzinfo=UTC)
CHANCE = random.Random(83).randbytes(70_000)  # noqa: S311 - the same in every run
TEXT = ("The quick brown fox jumps over the lazy dog. " * 2000).encode()
HOME = "C:\\Users\\me\\Documents"
ONE, TWO = (f"{{0000000{n}-0000-0000-0000-000000000000}}" for n in (1, 2))


# ---------------------------------------------------------------------- how random something is


def test_entropy() -> None:
    assert entropy(b"") == 0
    assert entropy(b"aaaa") == 0
    assert entropy(bytes(range(256))) == 8
    assert 4 < entropy(TEXT) < 5


@pytest.mark.parametrize("size", [512, 1000, 4096, 65_536])
def test_encrypted_data_is_random_at_every_length(size: int) -> None:
    for start in (0, 1000, 4000):
        assert is_random(CHANCE[start : start + size])


@pytest.mark.parametrize(
    "data",
    [
        TEXT,
        CHANCE[:100],  # too short to say anything
        b"PK\x03\x04" + CHANCE,
        b"\xff\xd8\xff\xe0" + CHANCE,
        b"\x00\x00\x00\x18ftypmp42" + CHANCE,
        gzip.compress(CHANCE),
        zlib.compress(TEXT) * 40,
        CHANCE.hex().encode(),
    ],
)
def test_ordinary_files_are_not(data: bytes) -> None:
    assert not is_random(data)


# ---------------------------------------------------------------------- looking at a folder


def _fill(folder: Path, names: Iterable[str], data: bytes) -> None:
    for name in names:
        (folder / name).write_bytes(data)


def test_a_folder_after_an_encryptor_and_after_a_photo_program(tmp_path: Path) -> None:
    now = datetime.now(UTC).timestamp()
    _fill(tmp_path, (f"old{n}.docx" for n in range(20)), CHANCE)
    for path in tmp_path.iterdir():
        os.utime(path, (now - 4000, now - 4000))
    assert look_at([str(tmp_path)], now) == Look()  # nothing new here
    _fill(tmp_path, (f"photo{n}.jpg" for n in range(9)), b"\xff\xd8" + CHANCE)
    assert not look_at([str(tmp_path)], now).scrambled
    (tmp_path / "sub").mkdir()
    _fill(tmp_path / "sub", (f"a{n}.docx.locked" for n in range(8)), CHANCE)
    (tmp_path / "sub" / "note.txt").write_text("pay " * 200, encoding="utf-8")
    found = look_at([str(tmp_path / "sub"), str(tmp_path / "gone")], now)
    assert (found.seen, found.random, found.scrambled) == (9, 8, True)


# ---------------------------------------------------------------------- the watcher


def _deleted(n: int, pid: int = 7, name: str = "file{}.docx", exe: str = "C:\\x.exe") -> Event:
    return Event.model_validate(
        {
            "timestamp": NOW + timedelta(milliseconds=100 * n),
            "log_source": "sysmon",
            "event": {"action": "file.deleted", "category": "file", "outcome": "success"},
            "file": {"path": f"{HOME}\\{name.format(n)}"},
            "process": {"pid": pid, "executable": exe, "name": "x.exe"},
            "raw": f"made up {n}",
        }
    )


class Watch:
    def __init__(self, look: Look) -> None:
        self.fed: list[Event] = []
        self.asked: list[list[str]] = []

        def looked(folders: Iterable[str], _now: float) -> Look:
            self.asked.append(list(folders))
            return look

        lock = contextlib.nullcontext()
        self.watch = ScrambleWatch(self.fed.extend, lock, lambda: NOW, looked)

    def delete(self, events: Iterable[Event]) -> None:
        for event in events:
            self.watch.observe([event])
            self.watch.wait(10)


BAD = Look(12, 11, f"{HOME}\\file.docx.locked")


def test_a_program_that_leaves_random_files_is_told_once_by_name() -> None:
    made = Watch(BAD)
    made.delete(_deleted(n) for n in range(SOME - 1))
    assert made.asked == []
    made.delete(_deleted(n) for n in range(SOME - 1, 60))
    assert made.asked == [[HOME]]
    (event,) = made.fed
    assert event.event.action == "prohori.files.scrambled"
    assert event.process is not None
    assert (event.process.pid, event.process.executable) == (7, "C:\\x.exe")
    assert event.extra["random"] == 11


def test_what_is_not_looked_at_or_not_told() -> None:
    fine = Watch(Look(12, 2))
    fine.delete(_deleted(n) for n in range(100))
    assert fine.fed == []
    assert len(fine.asked) == 1  # and not again at every deletion
    fine.delete([_deleted(n) for n in range(300, 330)])
    assert len(fine.asked) == 2
    other = Watch(BAD)
    other.delete(_deleted(n, name="file{}.obj") for n in range(100))  # a build cleaning up
    other.delete(_deleted(n * 100) for n in range(40))  # slowly, over minutes
    other.delete(_deleted(n, pid=n, name="b{}.docx") for n in range(100, 140))
    assert other.asked == []


def test_a_number_given_out_again_starts_from_nothing() -> None:
    made = Watch(BAD)
    made.delete(_deleted(n) for n in range(SOME - 1))
    made.delete(_deleted(n, exe="C:\\other.exe") for n in range(SOME, 2 * SOME - 1))
    assert made.asked == []


# ---------------------------------------------------------------------- the shadow copies


def test_ids_from_what_windows_answers() -> None:
    assert ids_in(f"{TWO}\r\n{ONE.lower()}\r\nnonsense\r\n") == [ONE, TWO]
    assert ids_in("") == []


class Rig:
    def __init__(self, folder: Path) -> None:
        self.machine = FakeOS()
        self.copies: list[str] | None = [ONE]
        self.folder = folder
        self.start()

    def start(self) -> None:
        keys = MemoryKeyStore(b"b" * 32)
        self.log = AuditLog(self.folder, clock=self.machine.now, keys=keys, fsync=False)
        self.core = ServiceCore(self.machine, self.log, builtin(), shadows=lambda: self.copies)
        self.core.start()

    def look(self, copies: list[str] | None) -> list[str]:
        self.copies = copies
        self.machine.advance(900)
        assert self.core.shadow_watch is not None
        self.core.shadow_watch.run("every")
        return [a["rule"] for a in self.core.recent]


def test_all_copies_gone_is_told_and_a_change_of_them_is_not(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    try:
        assert rig.look([]) == []  # there never were any
        assert rig.look([ONE, TWO]) == []
        assert rig.look([TWO]) == []  # Windows made room
        assert rig.look([ONE]) == []
        assert rig.look(None) == []  # could not be asked
        rig.log.close()
        rig.start()  # what is known survives a restart
        assert rig.look([]) == ["PRH-RANSOM-006"]
        assert rig.look([]) == ["PRH-RANSOM-006"]
    finally:
        rig.log.close()


def test_the_service_judges_real_files(tmp_path: Path) -> None:
    folder = tmp_path / "work"
    folder.mkdir()
    _fill(folder, (f"a{n}.docx.locked" for n in range(12)), CHANCE)
    machine = FakeOS()
    log = AuditLog(
        tmp_path / "audit", clock=machine.now, keys=MemoryKeyStore(b"b" * 32), fsync=False
    )
    core = ServiceCore(machine, log, builtin())
    core.start()
    try:
        core.scramble_watch._look = lambda _folders, _now: look_at(
            [str(folder)], datetime.now(UTC).timestamp()
        )
        core.feed([_deleted(n) for n in range(SOME)])
        core.scramble_watch.wait(10)
        assert [a["rule"] for a in core.recent] == ["PRH-RANSOM-005"]
        assert core.recent[0]["entities"]["process.pid"] == "7"
        assert threading.active_count() < 50
    finally:
        log.close()


# ---------------------------------------------------------------------- closed folders


@pytest.mark.parametrize(
    ("folder", "good"),
    [
        ("D:\\Work", True),
        ("C:\\Users\\me\\Projects\\it's mine", True),
        ("D:\\", False),
        ("D:", False),
        ("C:\\Windows\\Temp", False),
        ("C:\\Program Files\\x", False),
        ("D:\\a\\..\\b", False),
        ("D:\\$(calc)", False),
        ('D:\\a"b', False),
        ("Work", False),
        ("\\\\server\\share", False),
        ("D:\\" + "a\\" * 200, False),
    ],
)
def test_which_folders_can_be_protected(folder: str, good: bool) -> None:
    assert valid_folder(folder) is good
    fix = find_fix(f"protect-folder:{folder}")
    assert (fix is not None) is good
    if fix is not None:
        assert fix == protect_fix(folder)
        assert fix.settings[0].matches(True)
        assert not fix.settings[0].matches(None)


def test_other_ids_name_no_folder() -> None:
    assert parse("smb1") is None


# ---------------------------------------------------------------------- the checkup


def _check(name: str, values: dict[str, Any]) -> tuple[Status, str]:
    (found,) = run_checks(Facts(values), [name])
    return found.status, found.state


@pytest.mark.parametrize(
    ("backup", "status", "words"),
    [
        ({"file_history_days": 3, "onedrive": False}, Status.OK, "3 day(s) ago"),
        ({"file_history_days": 90, "onedrive": True}, Status.OK, "OneDrive"),
        ({"file_history_days": 90, "onedrive": False}, Status.WEAK, "90 days ago"),
        ({"file_history_days": None, "onedrive": False}, Status.WEAK, "none that Windows knows"),
        (None, Status.UNKNOWN, "not reported"),
    ],
)
def test_whether_there_is_a_backup(backup: Any, status: Status, words: str) -> None:
    found = _check("backup", {"backup": backup})
    assert found[0] is status
    assert words in found[1]


def test_who_may_write_to_the_closed_folders() -> None:
    on = {"EnableControlledFolderAccess": 1}
    known = {"AntivirusEnabled": True, "AMServiceEnabled": True, "AMRunningMode": "Normal"}
    base = {"defender.prefs": on, "defender.status": known, "av.products": ["Windows Defender"]}
    lists = {"allowed": ["C:\\Program Files\\a.exe"], "folders": ["D:\\Work"]}
    good = _check("controlled-folder-access", base | {"defender.folders": lists})
    assert good == (Status.OK, "on, with 1 folder(s) of your own")
    lists["allowed"].append("C:\\Users\\me\\AppData\\b.exe")
    weak = _check("controlled-folder-access", base | {"defender.folders": lists})
    assert weak[0] is Status.WEAK
    assert "b.exe" in weak[1]
    assert "a.exe" not in weak[1]


def test_days_since_a_time_of_windows() -> None:
    ticks = int((NOW.timestamp() - 3.5 * 86400 + 11_644_473_600) * 10_000_000)
    assert days_since(ticks, NOW) == 3
    assert days_since(0, NOW) is None


# ---------------------------------------------------------------------- could it be restored?


def test_the_vault_is_tried(tmp_path: Path) -> None:
    mine, root = tmp_path / "mine", tmp_path / "vault"
    mine.mkdir()
    _fill(mine, (f"{n}.txt" for n in range(5)), b"")
    for path in mine.iterdir():
        path.write_text(path.name * 100, encoding="utf-8")
    vault = Vault(root, lambda: NOW, lambda: 10**12)
    run = vault.back_up(Settings(folders=(str(mine),)))
    assert vault.test(run.id) == (5, [])
    assert vault.test(run.id, 2) == (2, [])
    runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})
    said = runner.invoke(app, ["vault", "test", "--dir", str(root)])
    assert (said.exit_code, "5 of 5" in said.output) == (0, True)
    blobs = sorted((root / "blobs").glob("*/*"))
    blobs[0].write_bytes(b"damaged")
    blobs[1].unlink()
    good, damaged = vault.test(run.id)
    assert (good, len(damaged)) == (3, 2)
    assert runner.invoke(app, ["vault", "test", run.id, "--dir", str(root)]).exit_code == 3
    assert runner.invoke(app, ["vault", "test", "none", "--dir", str(root)]).exit_code == 2
    assert runner.invoke(app, ["vault", "test", "--dir", str(tmp_path / "no")]).exit_code == 2
