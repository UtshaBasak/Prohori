# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Sticks, disk images and documents renamed in great numbers (step 85b)."""

import os
import struct
import threading
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from prohori.endpoint import drives, journal
from prohori.endpoint.audit import AuditLog, MemoryKeyStore
from prohori.endpoint.drives import DriveKind, kind_of
from prohori.endpoint.journal import NEW_NAME, OLD_NAME, Pairs, Rename, records
from prohori.endpoint.os import FakeOS
from prohori.endpoint.os.provenance import Origin, Signature
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import ServiceCore
from prohori.endpoint.service.drivewatch import FROM_DRIVE, ONTO_DRIVE, DriveWatch
from prohori.endpoint.service.renamewatch import RenameWatch, busiest, strange
from prohori.endpoint.service.scramblewatch import Look
from prohori.schema import Event

NOW = datetime(2026, 12, 25, 9, 0, tzinfo=UTC)
TOOL = "C:\\Users\\me\\AppData\\Roaming\\tool.exe"

# ---------------------------------------------------------------------- drives


@pytest.mark.parametrize(
    ("drive_type", "bus", "kind"),
    [
        (2, 7, DriveKind.STICK),
        (3, 7, DriveKind.STICK),
        (2, 12, DriveKind.STICK),
        (2, 0, DriveKind.STICK),
        (3, 15, DriveKind.IMAGE),
        (5, 15, DriveKind.IMAGE),
        (3, 17, None),
        (5, 11, None),
        (4, 7, None),
        (2, None, None),
        (3, None, None),
    ],
)
def test_what_a_drive_is(drive_type: int, bus: int | None, kind: DriveKind | None) -> None:
    assert kind_of(drive_type, bus) is kind


class Drives:
    def __init__(self, **found: DriveKind) -> None:
        self.found: dict[str, DriveKind] = found
        self.asked = 0

    def letters(self) -> int:
        return sum(1 << (ord(letter) - 65) for letter in {"C", *self.found})

    def read(self) -> Mapping[str, DriveKind]:
        self.asked += 1
        return self.found


def _event(action: str, program: str, command: str = "", path: str = "") -> Event:
    name, kind = program.rsplit("\\", 1)[-1], action.partition(".")[0]
    return Event.model_validate(
        {
            "timestamp": NOW,
            "log_source": "sysmon",
            "event": {"action": action, "category": kind, "outcome": "success"},
            "process": {"pid": 42, "name": name, "executable": program, "command_line": command},
            "file": {"path": path or None, "name": path.rsplit("\\", 1)[-1] or None},
            "raw": f"{action} {program} {command} {path}",
        }
    )


def started(program: str, command: str = "") -> Event:
    return _event("process.created", program, command)


def wrote(program: str, path: str) -> Event:
    return _event("file.created", program, path=path)


def _signature(path: str) -> Signature:
    return Signature.VALID if "signed" in path else Signature.NONE


def _watch(found: Drives) -> DriveWatch:
    return DriveWatch(found.letters, found.read, _signature, lambda: NOW)


@pytest.mark.parametrize(
    ("event", "field"),
    [
        (started("E:\\holiday.exe"), FROM_DRIVE),
        (started("e:\\a\\holiday.scr"), FROM_DRIVE),
        (started("C:\\Windows\\System32\\wscript.exe", 'wscript "E:\\a.vbs"'), FROM_DRIVE),
        (started("C:\\Windows\\System32\\cmd.exe", "cmd /c E:/start.bat"), FROM_DRIVE),
        (started("E:\\signed-setup.exe"), None),
        (started("D:\\tool.exe"), None),
        (started("C:\\Windows\\System32\\cmd.exe", "cmd /c dir https://a/b"), None),
        (started("C:\\Windows\\System32\\notepad.exe", "notepad E:\\a.txt"), None),
        (wrote(TOOL, "E:\\holiday.exe"), ONTO_DRIVE),
        (wrote(TOOL, "E:\\Pictures.lnk"), ONTO_DRIVE),
        (wrote("C:\\Windows\\System32\\wscript.exe", "E:\\a.vbs"), ONTO_DRIVE),
        (wrote(TOOL, "E:\\holiday.jpg"), None),
        (wrote(TOOL, "C:\\Users\\me\\a.exe"), None),
        (wrote("C:\\Windows\\explorer.exe", "E:\\a.exe"), None),
        (
            wrote("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "E:\\a.exe"),
            None,
        ),
        (wrote("C:\\Users\\me\\signed.exe", "E:\\a.exe"), None),
    ],
)
def test_which_programs_are_told(event: Event, field: str | None) -> None:
    (judged,) = _watch(Drives(E=DriveKind.STICK)).feed([event])
    assert {FROM_DRIVE, ONTO_DRIVE} & judged.extra.keys() == ({field} if field else set())


def test_images_count_only_when_they_came_later() -> None:
    found = Drives(V=DriveKind.IMAGE)
    watch = _watch(found)
    assert FROM_DRIVE not in watch.feed([started("V:\\tool.exe")])[0].extra
    found.found = {"V": DriveKind.IMAGE, "F": DriveKind.IMAGE}
    judged = watch.feed([started("F:\\letter.exe"), started("V:\\tool.exe")])
    assert [FROM_DRIVE in e.extra for e in judged] == [True, False]
    assert found.asked == 2
    found.found = {}
    watch.feed([started("C:\\a.exe")])
    found.found = {"V": DriveKind.IMAGE}  # the same letter, another image
    assert FROM_DRIVE in watch.feed([started("V:\\tool.exe")])[0].extra


def test_nothing_is_put_onto_an_image_and_all_is_told_once() -> None:
    found = Drives()
    watch = _watch(found)
    watch.feed([started("C:\\a.exe")])
    found.found = {"F": DriveKind.IMAGE, "E": DriveKind.STICK}
    judged = watch.feed([wrote(TOOL, "F:\\a.exe"), *[wrote(TOOL, "E:\\a.exe")] * 3])
    assert [ONTO_DRIVE in e.extra for e in judged] == [False, True, False, False]


def test_drives_that_cannot_be_asked_stop_nothing() -> None:
    def refuse() -> int:
        raise OSError

    watch = DriveWatch(refuse, dict, _signature, lambda: NOW)
    event = started("E:\\a.exe")
    assert watch.feed([event]) == [event]


# ---------------------------------------------------------------------- the journal


def _record(file: int, folder: int, reason: int, name: str, major: int = 2) -> bytes:
    text = name.encode("utf-16-le")
    length = -(-(60 + len(text)) // 8) * 8
    head = struct.pack(
        "<IHHQQqqIIIIHH", length, major, 0, file, folder, 1, 2, reason, 0, 0, 32, len(text), 60
    )
    return (head + text).ljust(length, b"\0")


def test_records_become_renames() -> None:
    closed = 0x80000000
    data = b"".join(
        [
            _record(7, 5, OLD_NAME, "a.docx"),
            _record(8, 5, OLD_NAME, "b.docx"),
            _record(7, 5, NEW_NAME, "a.docx.locked"),
            _record(7, 5, NEW_NAME | closed, "a.docx.locked"),
            _record(9, 5, NEW_NAME, "came from elsewhere"),
            _record(8, 6, NEW_NAME, "b.docx"),  # moved, not renamed
            _record(1, 1, NEW_NAME, "x", major=3),
        ]
    )
    assert Pairs().add(records(data)) == [Rename("a.docx", "a.docx.locked", 5)]


def test_a_name_may_come_in_two_answers_and_broken_ones_end_the_answer() -> None:
    pairs = Pairs()
    assert pairs.add(records(_record(7, 5, OLD_NAME, "a.txt"))) == []
    broken = _record(7, 5, NEW_NAME, "b.zz") + b"\xff" * 80
    assert pairs.add(records(broken)) == [Rename("a.txt", "b.zz", 5)]
    assert list(records(b"\0" * 100)) == []


@pytest.mark.parametrize(
    ("old", "new", "odd"),
    [
        ("letter.docx", "letter.docx.locked", True),
        ("letter.docx", "8f3a.k7q", True),
        ("photo.jpeg", "photo.jpg", False),
        ("photo.jpg", "holiday.jpg", False),
        ("a.tmp", "a.locked", False),
        ("letter.docx", "letter.DOCX", False),
        ("letter.docx", "letter", True),
    ],
)
def test_which_renames_are_strange(old: str, new: str, odd: bool) -> None:
    assert strange(Rename(old, new, 1)) is odd


def test_who_wrote_most() -> None:
    before = {"a.exe": 100, "b.exe": 5000}
    assert busiest(before, {"a.exe": 900, "b.exe": 5100, "c.exe": 50}) == "a.exe"
    assert busiest(before, {"a.exe": 200, "b.exe": 5100, "c.exe": 100}) == ""
    assert busiest(before, before) == ""


# ---------------------------------------------------------------------- the watch in the service


class FakeJournal:
    def __init__(self) -> None:
        self.waiting: list[Rename] = []
        self.broken = False
        self.folders: dict[int, str] = {}

    def renames(self) -> list[Rename]:
        if self.broken:
            raise PermissionError(13, "not allowed")
        found, self.waiting = self.waiting, []
        return found

    def path_of(self, folder: int) -> str:
        return self.folders.get(folder, "")


class Programs:
    def origin(self, _path: str) -> Origin | None:
        return None

    def signature(self, path: str) -> Signature:
        return _signature(path)

    def digest(self, _path: str) -> str:
        return ""


class Rig:
    def __init__(self, folder: Path) -> None:
        self.machine, self.journal, self.drives = FakeOS(), FakeJournal(), Drives()
        self.log = AuditLog(
            folder / "audit", clock=self.machine.now, keys=MemoryKeyStore(b"r" * 32), fsync=False
        )
        self.core = ServiceCore(
            self.machine,
            self.log,
            builtin(),
            programs=Programs(),
            drives=self.drives,
            journal=self.journal,
        )
        self.core.start()
        assert self.core.rename_watch is not None
        self.watch: RenameWatch = self.core.rename_watch
        self.watch._pause.set()  # no waiting for the hint
        self.looks = 0
        self.random = 10

        def look(_folders: Iterable[str], _now: float) -> Look:
            self.looks += 1
            return Look(12, self.random, "C:\\Users\\me\\Documents\\0.docx.locked")

        self.watch._look = look

    def rename(self, many: int) -> None:
        self.journal.waiting = [Rename(f"{n}.docx", f"{n}.docx.locked", 5) for n in range(many)]
        self.machine.advance(1)
        self.core.tick()
        self.watch.wait(10)

    def rules(self) -> list[str]:
        return [a["rule"] for a in self.core.recent]


def test_many_unreadable_documents_are_one_alert(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    with rig.log:
        rig.rename(11)
        assert rig.looks == 0
        rig.rename(11)
        assert rig.rules() == ["PRH-RANSOM-007"]
        rig.machine.advance(60)
        rig.rename(30)
        assert rig.rules() == ["PRH-RANSOM-007"]


def test_readable_documents_are_no_alert(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.random = 1
    with rig.log:
        rig.rename(40)
        rig.rename(40)  # not looked at again at once
        assert (rig.looks, rig.rules()) == (1, [])
        rig.machine.advance(30)
        rig.random = 12
        rig.rename(40)
        assert rig.rules() == ["PRH-RANSOM-007"]


def test_a_journal_that_cannot_be_read_stops_nothing(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    with rig.log:
        rig.journal.broken = True
        rig.rename(40)
        assert (rig.rules(), rig.watch.problem) == ([], "not allowed")
        rig.journal.broken = False
        rig.rename(40)
        assert (rig.rules(), rig.watch.problem) == (["PRH-RANSOM-007"], "")


def test_after_the_stop_nothing_is_told(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    go = threading.Event()

    def look(_folders: Iterable[str], _now: float) -> Look:
        go.wait(10)
        return Look(12, 12, "x")

    rig.watch._look = look
    with rig.log:
        rig.journal.waiting = [Rename(f"{n}.docx", f"{n}.zz", 5) for n in range(20)]
        rig.machine.advance(1)
        rig.core.tick()
        rig.core.on_stop("test")
        go.set()
        rig.watch.wait(10)
        assert rig.rules() == []


def test_real_files_are_looked_at_where_the_journal_says(tmp_path: Path) -> None:
    folder = tmp_path / "documents"
    folder.mkdir()
    for number in range(14):
        (folder / f"{number}.docx.locked").write_bytes(os.urandom(4000))
    source = FakeJournal()
    source.folders = {5: str(folder)}
    source.waiting = [Rename(f"{n}.docx", f"{n}.docx.locked", 5) for n in range(14)]
    told: list[Event] = []
    wrote = iter([{"a.exe": 0}, {"a.exe": 9000}])
    watch = RenameWatch(
        source,
        told.extend,
        threading.RLock(),
        lambda: datetime.now(UTC),
        written=lambda: next(wrote),
    )
    watch._pause.set()
    watch.tick(datetime.now(UTC))
    watch.wait(10)
    (event,) = told
    assert event.extra["renamed"] == 14
    assert (event.extra["new_ending"], event.extra["busiest_writer"]) == ("locked", "a.exe")
    assert event.file is not None
    assert (event.file.path or "").endswith(".locked")


def test_the_service_tells_programs_from_and_onto_sticks(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    with rig.log:
        rig.core.feed([started("C:\\signed.exe")])
        rig.drives.found = {"E": DriveKind.STICK}
        events = [started("E:\\holiday.exe"), wrote(TOOL, "E:\\holiday.exe")]
        now = rig.machine.now() + timedelta(milliseconds=1)
        rig.core.feed([e.model_copy(update={"timestamp": now}) for e in events])
        assert {"PRH-SPREAD-006", "PRH-SPREAD-007"} <= set(rig.rules())


def test_tests_cannot_read_this_pc(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(journal, "READ_BLOCKED", True)
    monkeypatch.setattr(drives, "READ_BLOCKED", True)
    for read in (journal.open_journal, drives.read, drives.letters):
        with pytest.raises(AssertionError, match="tests must not read this PC"):
            read()
