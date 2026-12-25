# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Decoys and the ransomware shield on Linux (step 91b): a made-up kernel that tells of changes,
made-up homes, and the service with both."""

import json
import os
import struct
import sys
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint import decoys
from prohori.endpoint.decoys import Kind
from prohori.endpoint.homes import DOCUMENTS, home_of, homes
from prohori.endpoint.sensors import linux_files as f
from prohori.endpoint.sensors.hub import ChannelState, SubscribeError
from prohori.endpoint.sensors.linux import LinuxEventParser
from prohori.endpoint.sensors.poller import ProcessInfo
from prohori.endpoint.service import decoywatch
from prohori.endpoint.service import linux as service
from prohori.endpoint.service.decoywatch import DecoyWatch
from prohori.endpoint.service.scramblewatch import SOME, Look, ScrambleWatch
from prohori.parsers.base import ParseError
from prohori.schema import Event

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="needs POSIX files")
T0 = datetime(2026, 12, 25, 9, 0, 0, tzinfo=UTC)


def info(kind: int, folder: bytes, name: str) -> bytes:
    body = struct.pack("=8sIi", b"fsid1234", len(folder) - 4, *struct.unpack("=i", folder[:4]))
    body += folder[4:] + name.encode() + b"\0"
    body += b"\0" * (-(4 + len(body)) % 4)
    return struct.pack("=BxH", kind, 4 + len(body)) + body


def message(mask: int, pid: int, *records: bytes, version: int = 3) -> bytes:
    body = b"".join(records)
    return struct.pack("=IBBHQii", 24 + len(body), version, 0, 24, mask, -1, pid) + body


def handle(path: str) -> bytes:
    return struct.pack("=i", 1) + path.encode().ljust(8, b"_")


class Kernel:
    def __init__(self, *refused: str) -> None:
        self.marked: dict[str, int] = {}
        self.waiting: list[bytes] = []
        self.refused = refused
        self.closed = False

    def mark(self, path: str, mask: int, *, folder: bool) -> None:
        assert folder is bool(mask & f.ONDIR)
        if path in self.refused:
            raise OSError(18, "other device")
        self.marked[path] = mask

    def handle(self, path: str) -> bytes:
        return handle(path)

    def read(self, timeout: float) -> bytes:
        assert timeout >= 0
        return self.waiting.pop(0) if self.waiting else b""

    def close(self) -> None:
        self.closed = True


def program(pid: int) -> ProcessInfo | None:
    if pid == 404:
        return None
    return ProcessInfo(pid, 1_700_000_000.0, "tool", "/opt/tool", "tool x", 1, "amina")


class Rig:
    def __init__(self, folder: Path) -> None:
        self.folder = folder
        (folder / "deep" / "er").mkdir(parents=True)
        for skipped in (".git", "node_modules"):
            (folder / skipped).mkdir()
        self.lure = folder / "Passwords old.txt"
        self.lure.write_text("x")
        self.kernel = Kernel()
        self.at = 100.0
        self.source = f.DocumentChanges(
            self.kernel,
            lambda: f.Watched((str(folder),), (str(self.lure),)),
            read=program,
            now=lambda: T0,
            clock=lambda: self.at,
        )

    def told(self, *messages: bytes) -> list[Event]:
        self.kernel.waiting.append(b"".join(messages))
        return [f.event_of(e.xml, "pc") for e in self.source.wait(0.1)]

    @property
    def here(self) -> bytes:
        return handle(str(self.folder))


@pytest.fixture
def rig(tmp_path: Path) -> Rig:
    return Rig(tmp_path / "Documents")


# ---------------------------------------------------------------------- the kernel's messages


def test_folders_with_documents_are_marked_and_others_are_not(rig: Rig) -> None:
    names = {os.path.relpath(p, rig.folder) for p in rig.kernel.marked}
    assert names == {".", "deep", os.path.join("deep", "er"), "Passwords old.txt"}  # noqa: PTH118
    assert rig.kernel.marked[str(rig.lure)] == f.ACCESS
    assert rig.source.marked == 3
    assert rig.source.note is None


def test_what_happened_to_a_document_and_who_did_it(rig: Rig) -> None:
    old, new = info(f.INFO_OLD, rig.here, "b.docx"), info(f.INFO_NEW, rig.here, "b.docx.x")
    events = rig.told(
        message(f.CLOSE_WRITE, 7, info(f.INFO_NAME, rig.here, "a.docx")),
        message(f.RENAME, 7, old, new),
        message(f.DELETE, 7, info(f.INFO_NAME, rig.here, "c.JPG")),
        message(f.CREATE | f.CLOSE_WRITE, 404, info(f.INFO_NAME, rig.here, "d.pdf")),
        message(f.CLOSE_WRITE, 7, info(f.INFO_NAME, rig.here, "program.o")),
        message(f.CLOSE_WRITE, 7, info(f.INFO_NAME, handle("elsewhere"), "a.docx")),
    )
    assert [(e.event.action, Path(e.file.path or "").name) for e in events if e.file] == [
        ("file.modified", "a.docx"),
        ("file.renamed", "b.docx"),
        ("file.deleted", "c.JPG"),
        ("file.created", "d.pdf"),
    ]
    first, renamed, deleted, ended = events
    assert first.process is not None
    assert (first.process.pid, first.process.executable) == (7, "/opt/tool")
    assert first.user is not None
    assert first.user.name == "amina"
    assert renamed.extra["new_name"] == "b.docx.x"
    assert deleted.file is not None
    assert deleted.file.extension == "jpg"
    assert ended.process is not None
    assert (ended.process.pid, ended.process.name) == (404, None)


def test_only_false_passwords_tell_of_reading(rig: Rig) -> None:
    events = rig.told(
        message(f.ACCESS, 7, info(f.INFO_NAME, rig.here, "Passwords old.txt")),
        message(f.ACCESS, 7, info(f.INFO_NAME, rig.here, "letter.txt")),
    )
    assert [(e.event.action, e.extra["access_mask"]) for e in events] == [("file.accessed", "0x1")]


def test_a_new_folder_is_marked_within_seconds(rig: Rig) -> None:
    (rig.folder / "new").mkdir()
    assert rig.told(message(f.CREATE | f.ONDIR, 7, info(f.INFO_NAME, rig.here, "new"))) == []
    assert str(rig.folder / "new") not in rig.kernel.marked
    rig.at += f.SOON_SECONDS
    rig.source.wait(0)
    assert str(rig.folder / "new") in rig.kernel.marked


def test_messages_the_kernel_had_to_drop_are_counted(rig: Rig) -> None:
    assert rig.told(message(f.OVERFLOW, 0)) == []
    assert (rig.source.take_lost(), rig.source.take_lost()) == (1, 0)


def test_a_program_that_just_ended_keeps_its_name(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    change = message(f.CLOSE_WRITE, 7, info(f.INFO_NAME, rig.here, "a.docx"))
    rig.told(change)
    monkeypatch.setattr(rig.source, "read", lambda _pid: None)
    rig.at += f.KNOWN_SECONDS + 1
    (event,) = rig.told(change)
    assert event.process is not None
    assert event.process.name == "tool"


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\0" * 10,
        message(8, 1, version=2),
        message(8, 1)[:-1] + b"\0" * 3,
        message(8, 1, struct.pack("=BxH", 2, 2)),
        message(8, 1, struct.pack("=BxH", 2, 400)),
        message(8, 1, struct.pack("=BxH", 2, 8) + b"\0" * 4),
    ],
)
def test_broken_messages_break_nothing(data: bytes) -> None:
    assert all(not told.name for told in f.read_messages(data))


@pytest.mark.parametrize(
    ("number", "state", "words"),
    [
        (1, ChannelState.DENIED, "root only"),
        (22, ChannelState.MISSING, "older than 5.17"),
        (5, ChannelState.MISSING, "fanotify"),
    ],
)
def test_why_the_kernel_does_not_tell(number: int, state: ChannelState, words: str) -> None:
    def refuse() -> f.Kernel:
        raise OSError(number, "no")

    with pytest.raises(SubscribeError, match=words) as raised:
        f.open_documents(lambda: T0, program, f.Watched, refuse)
    assert raised.value.state is state


def test_one_folder_of_another_kind_does_not_stop_the_rest(tmp_path: Path) -> None:
    good, other = tmp_path / "good", tmp_path / "other"
    good.mkdir()
    other.mkdir()
    kernel = Kernel(str(other))

    def both() -> f.Watched:
        return f.Watched((str(good), str(other), str(tmp_path / "gone")))

    source = f.open_documents(lambda: T0, program, both, lambda: kernel)
    assert "some folders are not watched" in str(source.note)
    with pytest.raises(SubscribeError):
        f.open_documents(lambda: T0, program, lambda: f.Watched((str(other),)), lambda: kernel)
    assert kernel.closed


def test_the_parser_reads_the_channel(rig: Rig) -> None:
    rig.kernel.waiting.append(message(f.DELETE, 7, info(f.INFO_NAME, rig.here, "a.docx")))
    (rendered,) = rig.source.wait(0.1)
    parser = LinuxEventParser("pc")
    event = parser.parse_rendered(rendered.xml, "documents:1")
    assert event is not None
    assert event.log_source == f.LOG_SOURCE
    with pytest.raises(ParseError, match="not a file change"):
        parser.parse_rendered("{}", "documents:2")


# ---------------------------------------------------------------------- homes and decoys


def test_folders_in_the_users_language(tmp_path: Path) -> None:
    home = tmp_path / "amina"
    for name in (".config", "Schreibtisch", "Dokumente", "Pictures", "outside"):
        (home / name).mkdir(parents=True)
    (tmp_path / "secret").mkdir()
    (home / ".config/user-dirs.dirs").write_text(
        "# made by the desktop\n"
        'XDG_DESKTOP_DIR="$HOME/Schreibtisch"\n'
        'XDG_DOCUMENTS_DIR="$HOME/Dokumente"\n'
        'XDG_MUSIC_DIR="$HOME/"\n'
        f'XDG_VIDEOS_DIR="{(tmp_path / "secret").as_posix()}"\n',
        encoding="utf-8",
    )
    found = home_of(home)
    assert {name: path.name for name, path in found.folders.items()} == {
        "DESKTOP": "Schreibtisch",
        "DOCUMENTS": "Dokumente",
        "PICTURES": "Pictures",
    }
    assert [p.name for p in found.with_decoys] == ["Schreibtisch", "Dokumente", "Pictures"]


def test_the_service_knows_the_decoys_of_everybody(tmp_path: Path) -> None:
    for name in ("amina", "karim"):
        (tmp_path / name / "Documents").mkdir(parents=True)
        decoys.place(tmp_path / name / "Documents")
    decoys.place_lures(decoys.lures(tmp_path / "amina"))
    passwd = tmp_path / "passwd"
    rows = [f"root:x:0:0::{tmp_path.as_posix()}:/bin/sh"]
    rows += [f"{n}:x:{1000 + i}:1::{(tmp_path / n).as_posix()}:/bin/sh"
             for i, n in enumerate(("amina", "karim", "gone"))]  # fmt: skip
    passwd.write_text("\n".join(rows), encoding="utf-8")
    if os.name == "posix":  # a drive letter has a colon in it
        assert [h.path.name for h in homes(passwd)] == ["amina", "karim"]
        kinds = list(service.find_decoys(passwd).values())
        assert (kinds.count(Kind.DECOY), kinds.count(Kind.LURE)) == (6, 1)
    assert list(homes(tmp_path / "none")) == []
    assert home_of(tmp_path / "amina").folders[DOCUMENTS].name == "Documents"


def test_each_goes_away_under_a_name_the_service_knows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "Documents").mkdir()
    lures = decoys.lures(tmp_path)
    decoys.place_lures(lures)
    decoys.place(tmp_path)
    gone: list[str] = []
    unlink = Path.unlink

    def note(self: Path, missing_ok: bool = False) -> None:
        gone.append(self.name)
        unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", note)
    decoys.remove(tmp_path)
    decoys.remove_lures(lures)
    named = [name for name in gone if name != decoys.HIDDEN_NAMES]
    assert len(named) == 4
    assert all(decoywatch._DRAFT.fullmatch(name) for name in named), named


@posix_only
def test_file_managers_leave_them_out(tmp_path: Path) -> None:
    notes = tmp_path / ".hidden"
    notes.write_text("mine\n")
    made = [path.name for path in decoys.place(tmp_path)]
    assert notes.read_text().splitlines() == ["mine", *made]
    decoys.remove(tmp_path)
    assert notes.read_text() == "mine\n"
    notes.unlink()
    decoys.place(tmp_path)
    decoys.remove(tmp_path)
    assert list(tmp_path.iterdir()) == []


def changed(action: str, path: str, **extra: Any) -> Event:
    return Event.model_validate(
        {
            "timestamp": T0,
            "log_source": f.LOG_SOURCE,
            "event": {"action": action, "category": "file", "outcome": "success"},
            "process": {"pid": 7, "name": "tool", "executable": "/opt/tool"},
            "file": {"path": path, "name": path.rpartition("/")[2]},
            "raw": path,
            "extra": extra,
        }
    )


def test_taking_decoys_away_is_no_alarm() -> None:
    path = "/home/amina/Documents/!prohori-decoy.docx"
    watch = DecoyWatch(lambda: {path.casefold(): Kind.DECOY}, lambda: T0)
    watch.look()

    def tag(event: Event) -> object:
        return watch.feed([event])[0].extra.get("decoy")

    assert tag(changed("file.renamed", path, new_name=".0123456789ab.tmp")) is None
    assert tag(changed("file.renamed", path, new_name="x.docx.locked")) == "changed"
    assert tag(changed("file.modified", path)) == "changed"


# ---------------------------------------------------------------------- the shield


@pytest.fixture
def looked() -> list[list[str]]:
    return []


@pytest.mark.parametrize(
    ("action", "extra", "expected"),
    [
        ("file.modified", {}, True),
        ("file.renamed", {"new_name": "a.docx.locked"}, True),
        ("file.renamed", {"new_name": "Better name.docx"}, False),
        ("file.created", {}, False),
        ("file.accessed", {}, False),
    ],
)
def test_written_over_and_renamed_documents_count(
    looked: list[list[str]], action: str, extra: dict[str, str], expected: bool
) -> None:
    fed: list[Event] = []

    def look(folders: Any, _now: float) -> Look:
        looked.append(list(folders))
        return Look(10, 9, "/home/amina/Documents/a.locked")

    watch = ScrambleWatch(fed.extend, threading.Lock(), lambda: T0, look)
    watch.observe(
        [changed(action, f"/home/amina/Documents/{n}.docx", **extra) for n in range(SOME)]
    )
    watch.wait(5)
    assert looked == ([["/home/amina/Documents"]] if expected else [])
    assert [e.event.action for e in fed] == (["prohori.files.scrambled"] if expected else [])
    if expected:
        assert fed[0].process is not None
        assert fed[0].process.pid == 7


def test_a_dozen_edits_a_minute_apart_do_not(looked: list[list[str]]) -> None:
    def look(_folders: object, _now: float) -> Look:
        looked.append([])
        return Look()

    watch = ScrambleWatch(lambda _e: None, threading.Lock(), lambda: T0, look)
    for n in range(SOME * 2):
        event = changed("file.modified", f"/home/amina/{n}.docx")
        watch.observe([event.model_copy(update={"timestamp": T0 + timedelta(seconds=30 * n)})])
    assert looked == []


def test_rendered_events_are_plain_json(rig: Rig) -> None:
    rig.kernel.waiting.append(message(f.DELETE, 7, info(f.INFO_NAME, rig.here, "ü.txt")))
    (rendered,) = rig.source.wait(0.1)
    assert json.loads(rendered.xml)["process"]["user"] == "amina"
