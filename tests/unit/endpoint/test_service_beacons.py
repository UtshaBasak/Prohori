# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""A program that reports at regular times (step 67)."""

import random
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.audit import AuditLog, MemoryKeyStore, read_records
from prohori.endpoint.os import FakeOS
from prohori.endpoint.os.provenance import Origin, Signature
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import ServiceCore
from prohori.endpoint.service.beacons import rhythm

BAD = "C:\\Users\\me\\AppData\\Roaming\\h.exe"
SIGNED = "C:\\Users\\me\\AppData\\Local\\Chat\\chat.exe"
T0 = datetime(2026, 12, 24, 9, tzinfo=UTC)


def at(gaps: list[float]) -> list[datetime]:
    times = [T0]
    for gap in gaps:
        times.append(times[-1] + timedelta(seconds=gap))
    return times


@pytest.mark.parametrize(
    ("gaps", "every"),
    [
        ([60.0] * 8, 60),
        ([55.0, 66, 60, 63, 52, 61, 58, 64], 60),
        ([60.0] * 4 + [30_000.0] + [60.0] * 5, 60),  # the PC slept
        ([60.0, 0.5] * 8, 60),  # two connections at each visit
        ([60.0] * 7, None),  # too few
        ([1.0] * 20, None),  # a busy program
        ([20_000.0] * 11, None),
        ([3.0, 200, 11, 40, 900, 7, 65, 300, 20, 2000], None),  # a person
    ],
)
def test_the_rhythm(gaps: list[float], every: float | None) -> None:
    found = rhythm(at(gaps))
    assert (found is None) == (every is None)
    if found is not None and every is not None:
        assert found == pytest.approx(every, abs=2)


def test_people_have_no_rhythm() -> None:
    """Random visits, as a person makes them, are hardly ever taken for a rhythm."""
    chance = random.Random(67)  # noqa: S311 - a fixed seed, no secret
    wrong = sum(
        rhythm(at([chance.expovariate(1 / 120) for _ in range(11)])) is not None
        for _ in range(2000)
    )
    assert wrong < 10


class Rig:
    def __init__(self, folder: Path) -> None:
        self.machine = FakeOS()
        self.folder = folder
        keys = MemoryKeyStore(b"b" * 32)
        self.log = AuditLog(folder / "audit", clock=self.machine.now, keys=keys, fsync=False)
        self.core = ServiceCore(self.machine, self.log, builtin(), programs=self)
        self.core.start()

    def origin(self, _path: str) -> Origin | None:
        return None

    def digest(self, _path: str) -> str:
        return ""

    def signature(self, path: str) -> Signature:
        return Signature.VALID if path == SIGNED else Signature.NONE

    def talk(self, path: str, count: int = 12, **where: Any) -> int:
        pid = self.machine.start_process(path).pid
        for _ in range(count):
            self.machine.advance(60)
            to = {"ip": "203.0.113.9", "port": 443, "domain": "c.example", **where}
            self.machine.connect(to.pop("ip"), to.pop("port"), by=pid, **to)
            self.core.feed(self.machine.take_events())
        return pid

    def alerts(self) -> list[dict[str, Any]]:
        found = [r["data"] for r in read_records(self.folder / "audit") if r["kind"] == "alert"]
        return [a for a in found if a["rule"].startswith("PRH-C2-")]


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[Rig]:
    made = Rig(tmp_path)
    yield made
    made.log.close()


def test_an_unsigned_program_that_reports_every_minute_is_alerted_once(rig: Rig) -> None:
    pid = rig.talk(BAD, 30)
    (alert,) = rig.alerts()
    assert alert["rule"] == "PRH-C2-001"
    assert alert["entities"]["process.pid"] == str(pid)
    assert alert["entities"]["process.executable"] == BAD


def test_signed_installed_and_local_talk_is_quiet(rig: Rig) -> None:
    rig.talk(SIGNED)
    rig.talk("C:\\Program Files\\Sync\\sync.exe")
    rig.talk(BAD, ip="127.0.0.1", domain=None)
    assert rig.alerts() == []
