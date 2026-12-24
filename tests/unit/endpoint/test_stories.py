# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Separate alerts become one story (step 74a), on ``FakeOS`` with the built-in rules."""

import json
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint import stories
from prohori.endpoint.audit import AuditLog, MemoryKeyStore, read_records
from prohori.endpoint.os import FakeOS
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import ServiceCore
from prohori.endpoint.stories import Stories, Story, Touched, is_starter
from prohori.schema import Alert, Severity

EXPLORER = r"C:\Windows\explorer.exe"
SHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
WORD = r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"
EDITOR = r"C:\Program Files\Editor\editor.exe"
DROPPED = r"C:\Users\me\AppData\Roaming\helper\helper.exe"
RUN_KEY = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\helper"
#: Harmless: the encoded text is Write-Output.
HIDDEN = "powershell.exe -WindowStyle Hidden -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQA"


class Rig:
    def __init__(self, folder: Path) -> None:
        self.machine = FakeOS()
        self.folder = folder
        self.log: AuditLog | None = None
        self.core = self.start()
        self.desktop = self.machine.start_process(EXPLORER).pid

    def start(self) -> ServiceCore:
        if self.log is not None:
            self.core.on_stop("test")
            self.log.close()
        keys = MemoryKeyStore(b"s" * 32)
        self.log = AuditLog(self.folder / "audit", clock=self.machine.now, keys=keys, fsync=False)
        self.core = ServiceCore(self.machine, self.log, builtin())
        self.core.start()
        return self.core

    def run(self, program: str, parent: int | None = None, line: str = "") -> int:
        started = self.machine.start_process(
            program, parent=self.desktop if parent is None else parent, command_line=line or program
        )
        return started.pid

    def feed(self, after: float = 1) -> None:
        self.core.feed(self.machine.take_events())
        self.machine.advance(after)

    def alert(self, rule: str = "PRH-TEST-001", **entities: str) -> Alert:
        now = self.machine.now()
        return Alert(
            detector_id=rule,
            title="test",
            severity=Severity.LOW,
            event_ids=(f"evt-{rule}-{now.timestamp()}",),
            entities={k.replace("__", "."): v for k, v in entities.items()},
            first_seen=now,
            last_seen=now,
        )

    @property
    def told(self) -> list[Story]:
        return list(self.core.stories.stories.values())

    def saved(self) -> list[dict[str, Any]]:
        return [r["data"] for r in read_records(self.folder / "audit") if r["kind"] == "story"]


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[Rig]:
    made = Rig(tmp_path)
    yield made
    if made.log is not None:
        made.log.close()


def attack(rig: Rig) -> tuple[int, int]:
    """A document starts a shell, which puts a program there and makes it start by itself."""
    word = rig.run(WORD)
    shell = rig.run(SHELL, word, HIDDEN)
    rig.feed()
    rig.machine.write_file(DROPPED, by=shell)
    rig.machine.set_registry(RUN_KEY, DROPPED, by=shell)
    rig.feed()
    return word, shell


def test_an_attack_in_steps_is_one_story(rig: Rig) -> None:
    _word, shell = attack(rig)
    helper = rig.run(DROPPED, shell)
    rig.machine.connect("203.0.113.9", 443, by=helper)
    rig.feed()
    (story,) = rig.told
    assert story.program == WORD
    assert story.starter == EXPLORER
    assert {"EXEC", "PROC"} <= set(story.families)
    assert story.alert_count == len(story.alerts) >= 3
    touched = story.as_dict()["touched"]
    assert touched["programs"]["listed"] == [WORD, SHELL, DROPPED]
    assert touched["files"]["listed"] == [DROPPED]
    assert touched["registry"]["listed"] == [RUN_KEY]
    assert touched["connections"]["listed"] == ["203.0.113.9:443"]


def test_what_starts_at_the_next_sign_in_belongs_to_what_put_it_there(rig: Rig) -> None:
    attack(rig)
    before = rig.told[0].alert_count
    rig.machine.advance(3 * 24 * 3600)
    rig.start()
    helper = rig.run(DROPPED)  # started by the desktop, after a restart of the service
    rig.feed()
    story = rig.core.stories.alert(rig.alert(process__pid=str(helper)))
    assert story is not None
    assert story.id == "story-1"
    assert story.alert_count == before + 1


def test_an_alert_without_a_process_joins_by_the_file_it_names(rig: Rig) -> None:
    attack(rig)
    named = rig.core.stories.alert(rig.alert("PRH-WIN-021", extra__command=f'"{DROPPED}" /s'))
    assert named is rig.told[0]
    assert "WIN" in named.families
    assert rig.core.stories.alert(rig.alert("PRH-LAN-001", extra__router="192.0.2.1")) is None


def test_other_programs_stay_out(rig: Rig) -> None:
    attack(rig)
    editor = rig.run(EDITOR)
    rig.machine.write_file(r"C:\Users\me\notes.txt", by=editor)
    other = rig.run(SHELL, None, HIDDEN)  # another one, also from the desktop
    rig.feed()
    first, second = rig.told
    assert first.program == WORD
    assert second.program == SHELL
    assert r"C:\Users\me\notes.txt" not in first.touched.seen["files"]
    assert other


def test_two_stories_become_one_when_one_runs_what_the_other_wrote(rig: Rig) -> None:
    attack(rig)
    book = rig.core.stories
    late = rig.run(EDITOR)
    rig.feed()
    second = book.alert(rig.alert(process__pid=str(late)))
    assert second is not None
    assert second.id == "story-2"
    helper = rig.run(DROPPED, late)
    rig.feed()
    joined = book.alert(rig.alert("PRH-C2-001", process__pid=str(helper)))
    assert joined is not None
    assert [s.id for s in rig.told] == ["story-1"]
    assert EDITOR in joined.touched.seen["programs"]
    rig.core.save_stories(wait=False)
    rig.start()
    assert [s.id for s in rig.told] == ["story-1"]


def test_an_alert_hours_later_starts_a_new_story(rig: Rig) -> None:
    shell = rig.run(SHELL, None, HIDDEN)
    rig.feed()
    rig.machine.advance(3 * 3600)
    rig.core.stories.alert(rig.alert(process__pid=str(shell)))
    assert [s.id for s in rig.told] == ["story-1", "story-2"]


def test_a_process_number_that_is_used_again_is_another_process(rig: Rig) -> None:
    book = Stories()
    machine = FakeOS()
    first = machine.start_process(SHELL)
    events = machine.take_events()
    book.observe(events)
    again = events[0].model_copy(
        update={
            "id": "again",
            "timestamp": events[0].timestamp + timedelta(hours=1),
            "process": events[0].process.model_copy(update={"executable": EDITOR}),  # type: ignore[union-attr]
        }
    )
    book.observe([again])
    story = book.alert(rig.alert(process__pid=str(first.pid)))
    assert story is not None
    assert story.program == EDITOR
    assert SHELL not in story.touched.seen["programs"]


def test_running_programs_are_known_after_a_start(rig: Rig) -> None:
    book = Stories()
    word = rig.run(WORD)
    shell = rig.run(SHELL, word)
    book.seed(rig.machine.processes())
    story = book.alert(rig.alert(process__pid=str(shell)))
    assert story is not None
    assert (story.program, story.starter) == (WORD, EXPLORER)


def test_a_story_that_goes_on_is_written_once_a_minute(rig: Rig) -> None:
    _word, shell = attack(rig)
    count = len(rig.saved())
    for number in range(5):
        rig.machine.write_file(rf"C:\Users\me\{number}.txt", by=shell)
        rig.feed()
        rig.core.tick()
    assert len(rig.saved()) == count
    rig.machine.advance(60)
    rig.core.tick()
    assert len(rig.saved()) == count + 1
    rig.machine.advance(60)
    rig.core.tick()
    assert len(rig.saved()) == count + 1  # nothing new
    assert rig.saved()[-1]["touched"]["files"]["count"] >= 6


def test_long_lists_are_counted_and_fit_into_a_record(rig: Rig) -> None:
    _word, shell = attack(rig)
    for number in range(300):
        rig.machine.write_file(f"C:\\Users\\me\\{'x' * 300}\\{number}.txt", by=shell)
        rig.machine.write_file(f"C:\\Users\\me\\{number}\\{'x' * 300}.txt", by=shell)
    rig.feed()
    rig.core.save_stories(wait=False)
    data = rig.saved()[-1]
    assert data["touched"]["files"]["count"] > 300
    assert len(data["touched"]["files"]["listed"]) == stories.MAX_LISTED
    assert len(json.dumps(data)) < 60_000
    back = Story.from_dict(data)
    assert back.as_dict() == {k: v for k, v in data.items() if k != "joined"}


def test_only_so_many_are_kept(monkeypatch: pytest.MonkeyPatch, rig: Rig) -> None:
    monkeypatch.setattr(stories, "MAX_STORIES", 3)
    monkeypatch.setattr(stories, "MAX_PROCESSES", 10)
    monkeypatch.setattr(stories, "MAX_EVENTS", 10)
    for _ in range(12):
        rig.run(SHELL, None, HIDDEN)
        rig.feed()
    assert [s.id for s in rig.told] == ["story-10", "story-11", "story-12"]


def test_records_of_another_version_are_left_out() -> None:
    book = Stories()
    book.load([{"kind": "story", "data": {"id": "story-x"}}, {"kind": "story", "data": None}])
    assert not book.stories


@pytest.mark.parametrize(
    ("path", "starter"),
    [
        (EXPLORER, True),
        (r"C:\Program Files\Google\Chrome\Application\chrome.exe", True),
        (r"C:\Users\me\Downloads\explorer.exe", False),
        (SHELL, False),
        (None, False),
    ],
)
def test_who_starts_everything(path: str | None, starter: bool) -> None:
    assert is_starter(path) is starter


def test_each_thing_is_listed_once() -> None:
    touched = Touched()
    assert touched.add("files", "a")
    assert not touched.add("files", "a")
    assert not touched.add("files", "")
