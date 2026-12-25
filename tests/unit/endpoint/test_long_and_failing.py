# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What a user's programs can make long, or make fail, neither ends the service nor silences it."""

import json
import os
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.audit import AuditLog, MemoryKeyStore, read_records
from prohori.endpoint.audit.fitting import MOST, PART, length, parts, shortened
from prohori.endpoint.audit.log import MAX_RECORD_BYTES
from prohori.endpoint.connections import Row
from prohori.endpoint.os import FakeOS, provenance
from prohori.endpoint.os.provenance import Signature
from prohori.endpoint.scenario import builtin
from prohori.endpoint.sensors.channels import SECURITY_CHANNEL
from prohori.endpoint.sensors.hub import RenderedEvent
from prohori.endpoint.service import ServiceCore, filewatch, listenwatch, scramblewatch, trust
from prohori.endpoint.service import core as service_core
from prohori.endpoint.stories import Story, Touched
from prohori.schema import Event
from tests.unit.endpoint.sensor_fakes import Clock, security_process
from tests.unit.endpoint.test_sensors import Fed, make_hub

T0 = datetime(2026, 12, 25, 12, tzinfo=UTC)


def test_parts_are_measured_as_they_are_stored() -> None:
    names = ["\N{BENGALI LETTER KA}" * 200] * 100  # six bytes a letter
    found = list(parts(names))
    assert [name for part in found for name in part] == names
    assert len(found) > 1
    assert all(length(part) <= PART for part in found)
    assert list(parts([])) == [[]]
    assert list(parts(["x" * (PART * 2)])) == [["x" * (PART * 2)]]


def test_what_cannot_be_split_is_shortened_and_says_so() -> None:
    small = {"a": [1, 2], "b": "c"}
    assert shortened(small) == small
    big = shortened({"a": ["\N{BENGALI LETTER KA}" * 400] * 300, "n": 7, "d": {"x": "y" * 9000}})
    assert big["shortened"] is True
    assert big["n"] == 7
    assert length(big) <= MOST < MAX_RECORD_BYTES


class Made:
    def __init__(self, folder: Path) -> None:
        self.machine = FakeOS()
        self.folder = folder / "audit"
        self.log = AuditLog(
            self.folder, clock=self.machine.now, keys=MemoryKeyStore(b"l" * 32), fsync=False
        )
        self.core = ServiceCore(self.machine, self.log, builtin())
        self.core.start()

    def records(self, kind: str) -> list[dict[str, Any]]:
        return [r["data"] for r in read_records(self.folder) if r["kind"] == kind]


@pytest.fixture
def made(tmp_path: Path) -> Made:
    return Made(tmp_path)


def test_a_long_story_is_written_down_and_ends_nothing(made: Made) -> None:
    touched = Touched()
    for kind in Touched.KINDS:
        for number in range(60):
            touched.add(kind, f"{number}" + "\N{BENGALI LETTER KA}" * 190)
    alert = {"time": T0.isoformat(), "rule": "PRH-EXEC-006", "severity": "high"}
    story = Story("story-1", T0, T0, alerts=[alert] * 100, touched=touched, changed=True)
    assert length(story.as_dict()) > MAX_RECORD_BYTES
    made.core.stories.stories["story-1"] = story
    made.core.tick()
    (kept,) = made.records("story")
    assert (kept["id"], kept["shortened"]) == ("story-1", True)
    assert Story.from_dict(kept).id == "story-1"
    made.log.close()


def test_a_part_that_fails_does_not_keep_the_others_from_their_turn(
    made: Made, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(service_core, "GUARDED", True)

    def broken() -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(made.core.engine, "expire", broken)
    made.core.expire_every = timedelta(0)
    for _ in range(3):
        made.machine.advance(600)
        made.core.tick()
    assert len([r for r in made.records("heartbeat") if r["phase"] == "beat"]) == 3
    notes = [n for n in made.records("note") if n["event"] == "a part of the service failed"]
    assert notes == [
        {"event": "a part of the service failed", "part": "expiry", "error": "RuntimeError"}
    ]
    assert "boom" in made.core.status()["failures"]["expiry"]
    monkeypatch.undo()
    made.core.tick()
    assert "expiry" not in made.core.status()["failures"]
    made.log.close()


def test_a_full_disk_does_not_silence_a_watcher(
    made: Made, monkeypatch: pytest.MonkeyPatch
) -> None:
    def full(*_: object) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(made.log, "append", full)
    assert made.core._record("programs", {"a": 1})  # the watcher goes on to raise its alert
    status = made.core.status()
    assert status["records_lost"] == 1
    assert "No space" in status["failures"]["record programs"]
    monkeypatch.undo()
    made.log.close()


def _listener(number: int) -> Row:
    return Row(100 + number, f"C:\\Users\\me\\AppData\\Local\\Temp\\{number}.exe", 5000, "0.0.0.0")  # noqa: S104


def test_new_listeners_are_told_however_many_are_known(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(listenwatch, "MAX_KNOWN", 10)
    reading = [_listener(0)]
    records: list[dict[str, Any]] = []
    fed: list[Event] = []
    watch = listenwatch.ListenWatch(
        look=lambda: list(reading),
        record=lambda data: records.append(data) or T0.isoformat(),  # type: ignore[func-returns-value]
        feed=fed.extend,
        lock=threading.RLock(),
        clock=lambda: T0,
        signature=lambda _path: Signature.NONE,
    )
    watch.run("start")
    assert fed == []
    reading += [_listener(n) for n in range(1, 16)]
    watch.run("every")
    assert len(fed) == 15
    reading.append(_listener(99))
    watch.run("every")
    assert [e.process.pid for e in fed if e.process][-1] == 199
    assert watch.known is not None
    assert len(watch.known) == 10


def test_a_file_that_vanishes_does_not_end_the_look(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for number in range(12):
        (tmp_path / f"{number:02}.txt").write_bytes(os.urandom(20_000))
    real = os.lstat

    def lstat(path: Any) -> os.stat_result:
        if str(path).endswith("05.txt"):
            raise FileNotFoundError(2, "gone", str(path))
        return real(path)

    monkeypatch.setattr(os, "lstat", lstat)
    seen = filewatch.look_at([str(tmp_path)], {})
    assert seen.not_read == {}
    assert len(seen.files[str(tmp_path)]) == 11
    look = scramblewatch.look_at([str(tmp_path)], (tmp_path / "00.txt").stat().st_mtime)
    assert look.scrambled


def test_new_files_do_not_hide_a_changed_one() -> None:
    before = {"z": [1, 1, "a"], "y": [1, 1, "a"]}
    now = {"z": [1, 2, "b"], **{f"a{n}": [1, 1, "a"] for n in range(30)}}
    found = filewatch._changes(before, now)
    assert found[:3] == [("z", "changed"), ("y", "gone"), ("a0", "new")]


def test_one_odd_event_does_not_hold_up_the_others(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = Clock()
    made = make_hub(clock)
    real = made._parse

    def parse(item: RenderedEvent) -> Event | None:
        if item.record_id == 2:
            raise UnicodeEncodeError("utf-8", "\ud800", 0, 1, "surrogates not allowed")
        return real(item)

    monkeypatch.setattr(made, "_parse", parse)
    when = clock.now() - timedelta(seconds=30)
    made.put(
        [security_process(n, when, pid=900 + n, parent=1, command_line="x") for n in (1, 2, 3)]
    )
    fed = Fed()
    made.drain(fed, 0)
    assert len(fed.events) == 2
    stats = made.stats[SECURITY_CHANNEL]
    assert stats.errors == 1
    assert made._records[SECURITY_CHANNEL].mark == 3


def test_records_stay_json(made: Made) -> None:
    made.core._record("agent_files", {"changes": [{"path": "\ud800" * 9000}] * 40})
    (kept,) = made.records("agent_files")
    assert json.dumps(kept)
    made.log.close()


def test_a_signed_program_that_was_replaced_is_judged_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    program = r"C:\Users\me\AppData\Local\App\app.exe"
    now, signatures = [(10, 1)], [Signature.VALID]
    monkeypatch.setattr(trust, "stamp", lambda _path: now[0])
    asked: list[str] = []

    class Programs:
        def signature(self, path: str) -> Signature:
            asked.append(path)
            return signatures[0]

        def origin(self, _path: str) -> None:
            return None

    records: list[dict[str, Any]] = []
    watch = trust.TrustWatch(
        Programs(),  # type: ignore[arg-type]
        lambda _path: True,
        lambda data: records.append(data) or "",  # type: ignore[func-returns-value]
    )
    start = Event.model_validate(
        {
            "timestamp": T0,
            "log_source": "windows",
            "event": {"action": "process.created", "category": "process", "outcome": "success"},
            "process": {"pid": 7, "name": "app.exe", "executable": program},
            "raw": "x",
        }
    )
    watch.feed([start, start])
    assert asked == [program]
    now[0], signatures[0] = (11, 2), Signature.NONE
    watch.feed([start])
    assert len(asked) == 2


def test_programs_on_other_computers_are_not_opened(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(provenance, "check_signature", lambda _path: Signature.VALID)
    assert provenance.local_signature(r"C:\a\b.exe") is Signature.VALID
    assert provenance.local_signature(r"\\server\share\b.exe") is Signature.UNKNOWN
    assert provenance.stamp(r"\\server\share\b.exe") is None
