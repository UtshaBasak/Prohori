# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Programs are judged by their full path, not by Windows' short name for it (step 86a)."""

import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

from prohori.endpoint.service.longnames import full_names, long_path
from prohori.schema import Event, EventCategory
from prohori.schema.event import EventInfo, ProcessInfo


def event(path: str | None) -> Event:
    return Event(
        timestamp=datetime(2026, 12, 25, tzinfo=UTC),
        log_source="test",
        raw="x",
        event=EventInfo(action="process.created", category=EventCategory.PROCESS),
        process=ProcessInfo(pid=5, executable=path) if path else None,
    )


def named(path: str | None) -> tuple[str | None, list[str]]:
    asked: list[str] = []

    def look(text: str) -> str:
        asked.append(text)
        return text.replace("ME~1", "me and you")

    (found,) = full_names([event(path)], look)
    return (found.process.executable if found.process else None), asked


def test_a_short_name_is_written_out() -> None:
    assert named("C:\\Users\\ME~1\\x.exe")[0] == "C:\\Users\\me and you\\x.exe"


@pytest.mark.parametrize(
    "path", [None, "C:\\Users\\me\\x.exe", "/home/me/a~1", "\\\\far\\ME~1\\x.exe", "C:\\a~\\x.exe"]
)
def test_others_are_not_looked_up(path: str | None) -> None:
    assert named(path) == (path, [])


@pytest.mark.skipif(sys.platform != "win32", reason="only Windows has short names")
def test_what_windows_answers(tmp_path: Path) -> None:
    import ctypes

    folder = tmp_path / "a folder with a long name"
    folder.mkdir()
    room = ctypes.create_unicode_buffer(1000)
    short = ctypes.WinDLL("kernel32").GetShortPathNameW  # type: ignore[attr-defined,unused-ignore]
    assert short(str(folder), room, 1000)
    assert Path(long_path(room.value)) == folder.resolve()
    assert long_path("C:\\no\\such~1\\x.exe") == "C:\\no\\such~1\\x.exe"
