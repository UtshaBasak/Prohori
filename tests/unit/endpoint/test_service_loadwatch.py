# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Libraries put under honest programs, and readers of a browser's memory (step 85a)."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from prohori.endpoint.audit import AuditLog, MemoryKeyStore
from prohori.endpoint.os import FakeOS
from prohori.endpoint.os.provenance import Origin, Signature
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import ServiceCore
from prohori.endpoint.service.loadwatch import (
    AGAIN,
    COPY_OF_WINDOWS,
    NAME_OF_WINDOWS,
    READS_BROWSER,
    SIDE_LOADED,
    LoadWatch,
)
from prohori.endpoint.service.trust import installed
from prohori.schema import Event

NOW = datetime(2026, 12, 25, 9, 0, tzinfo=UTC)
OPEN = "C:\\Users\\me\\AppData\\Local\\Viewer"
NAMES = ["version.dll", "vulkan-1.dll", "calc.exe"]


class Clock:
    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> datetime:
        return self.now


class Signatures:
    def __init__(self) -> None:
        self.signed: set[str] = set()
        self.asked: list[str] = []

    def __call__(self, path: str) -> Signature:
        self.asked.append(path)
        return Signature.VALID if path in self.signed else Signature.NONE


def loaded(library: str, program: str = f"{OPEN}\\viewer.exe", signed: str = "false") -> Event:
    return _event(
        "process.image_loaded",
        program,
        {"signed": signed},
        file={"path": library, "name": library.rsplit("\\", 1)[-1]},
    )


def opened(program: str, target: str = "chrome.exe", rights: str = "0x1010") -> Event:
    return _event("process.accessed", program, {"target_name": target, "granted_access": rights})


def _event(action: str, program: str, extra: dict[str, str], **more: object) -> Event:
    return Event.model_validate(
        {
            "timestamp": NOW,
            "log_source": "sysmon",
            "event": {"action": action, "category": "process", "outcome": "success"},
            "process": {"pid": 42, "name": program.rsplit("\\", 1)[-1], "executable": program},
            "extra": extra,
            "raw": f"{action} {program} {extra} {more}",
            **more,
        }
    )


@pytest.fixture
def signatures() -> Signatures:
    return Signatures()


@pytest.fixture
def watch(signatures: Signatures) -> LoadWatch:
    return LoadWatch(lambda: NAMES, signatures, Clock())


@pytest.mark.parametrize(
    ("event", "why"),
    [
        (loaded(f"{OPEN}\\Version.dll"), NAME_OF_WINDOWS),
        (loaded("C:\\ProgramData\\x\\version.dll"), NAME_OF_WINDOWS),
        (loaded(f"{OPEN}\\helper.dll", f"{OPEN}\\Calc.exe"), COPY_OF_WINDOWS),
        (loaded(f"{OPEN}\\version.dll", signed="true"), None),
        (loaded(f"{OPEN}\\vulkan-1.dll"), None),
        (loaded(f"{OPEN}\\plugin.dll"), None),
        (loaded(f"{OPEN}\\sub\\helper.dll", f"{OPEN}\\calc.exe"), None),
        (loaded("C:\\Windows\\System32\\version.dll"), None),
        (loaded("C:\\Program Files\\Viewer\\version.dll"), None),
        (loaded("D:\\Games\\Mine\\version.dll"), None),
    ],
)
def test_which_libraries_are_told(watch: LoadWatch, event: Event, why: str | None) -> None:
    assert watch.feed([event])[0].extra.get(SIDE_LOADED) == why


@pytest.mark.parametrize(
    ("event", "told"),
    [
        (opened(f"{OPEN}\\tool.exe"), True),
        (opened(f"{OPEN}\\tool.exe", rights="0x1fffff"), True),
        (opened(f"{OPEN}\\tool.exe", target="Firefox.exe"), True),
        (opened(f"{OPEN}\\tool.exe", rights="0x1000"), False),
        (opened(f"{OPEN}\\tool.exe", rights="unknown"), False),
        (opened(f"{OPEN}\\tool.exe", target="notepad.exe"), False),
        (opened(f"{OPEN}\\signed.exe"), False),
        (opened(f"{OPEN}\\chrome.exe"), False),
        (opened("C:\\Program Files\\Safe\\safe.exe"), False),
        (opened("C:\\Windows\\System32\\rundll32.exe"), True),
        (opened(f"{OPEN}\\python.exe", rights="0x1fffff"), True),
        (opened(f"{OPEN}\\python.exe", rights="0x410"), False),
        (opened(f"{OPEN}\\python.exe"), False),
    ],
)
def test_who_may_read_a_browser(
    watch: LoadWatch, signatures: Signatures, event: Event, told: bool
) -> None:
    signatures.signed.add(f"{OPEN}\\signed.exe")
    assert (READS_BROWSER in watch.feed([event])[0].extra) is told


def test_who_started_the_browser_may_open_it(signatures: Signatures) -> None:
    parents = {500: 42}
    watch = LoadWatch(lambda: NAMES, signatures, Clock(), parents.get)

    def told(target: int) -> bool:
        event = opened(f"{OPEN}\\tool.exe", rights="0x1fffff")
        event = event.model_copy(update={"extra": {**event.extra, "target_pid": target}})
        return READS_BROWSER in watch.feed([event])[0].extra

    assert not told(500)  # it still runs, and Windows knows who started it
    start = _event("process.created", "C:\\x\\chrome.exe", {})
    child = start.model_dump(mode="json")
    child["process"] |= {"pid": 600, "parent": {"pid": 42}}
    watch.feed([Event.model_validate(child)])
    assert not told(600)
    assert told(700)


def test_the_same_is_told_once_and_signatures_are_kept(signatures: Signatures) -> None:
    clock = Clock()
    watch = LoadWatch(lambda: NAMES, signatures, clock)
    many = [opened(f"{OPEN}\\tool.exe") for _ in range(5)]
    assert sum(READS_BROWSER in e.extra for e in watch.feed(many)) == 1
    assert len(signatures.asked) == 1
    clock.now += AGAIN + timedelta(seconds=1)
    assert sum(READS_BROWSER in e.extra for e in watch.feed(many)) == 1
    assert len(signatures.asked) == 2


def test_names_that_cannot_be_read_are_tried_again(signatures: Signatures) -> None:
    answers: list[list[str] | None] = [None, NAMES]

    def read() -> list[str]:
        found = answers.pop(0)
        if found is None:
            raise PermissionError
        return found

    watch = LoadWatch(read, signatures, Clock())
    event = loaded(f"{OPEN}\\version.dll")
    assert SIDE_LOADED not in watch.feed([event])[0].extra
    assert SIDE_LOADED in watch.feed([event])[0].extra


def test_what_counts_as_installed() -> None:
    assert installed("C:\\Program Files (x86)\\a\\b.exe")
    assert not installed("C:\\Windows\\Temp\\b.exe")
    assert not installed("D:\\b.exe")


class Programs:
    def origin(self, _path: str) -> Origin | None:
        return None

    def signature(self, _path: str) -> Signature:
        return Signature.NONE

    def digest(self, _path: str) -> str:
        return ""


def test_the_service_alerts_on_both(tmp_path: Path) -> None:
    machine = FakeOS()
    log = AuditLog(tmp_path, clock=machine.now, keys=MemoryKeyStore(b"l" * 32), fsync=False)
    with log:
        core = ServiceCore(
            machine, log, builtin(), programs=Programs(), windows_names=lambda: NAMES
        )
        core.start()
        events = [loaded(f"{OPEN}\\version.dll"), opened(f"{OPEN}\\viewer.exe")]
        core.feed([e.model_copy(update={"timestamp": machine.now()}) for e in events])
        assert [a["rule"] for a in core.recent] == ["PRH-INJ-002", "PRH-SPY-006"]
