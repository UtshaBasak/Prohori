# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The downloaded blocklists for live connections, and made-up names (step 86a)."""

import random
import string
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from prohori.endpoint.audit import AuditLog, MemoryKeyStore
from prohori.endpoint.os import FakeOS
from prohori.endpoint.os.provenance import Origin, Signature
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import ServiceCore, listwatch
from prohori.endpoint.service.listwatch import (
    AGAIN,
    GENERATED,
    LISTED,
    VOUCHED,
    ListWatch,
    looks_generated,
    own_part,
)
from prohori.intel.formats import ListType, ParsedList
from prohori.intel.store import IntelStore
from prohori.schema import Event

NOW = datetime(2026, 12, 25, 9, 0, tzinfo=UTC)
TOOL = "C:\\Users\\me\\AppData\\Roaming\\tool.exe"
BROWSER = "C:\\Program Files\\Browser\\browser.exe"
#: Two public addresses that stand for listed ones here; nothing is ever sent to them.
BAD, GOOD = "8.8.8.8", "1.1.1.1"


@pytest.mark.parametrize(
    ("name", "part"),
    [
        ("www.shop.co.uk", "shop"),
        ("shop.com.bd.", "shop"),
        ("A.B.Example.com", "example"),
        ("example.com", "example"),
        ("localhost", ""),
        ("x.io", "x"),
    ],
)
def test_the_part_somebody_registered(name: str, part: str) -> None:
    assert own_part(name) == part


@pytest.mark.parametrize(
    "name",
    [
        "stackoverflow.com",
        "wikipedia.org",
        "prothomalo.com",
        "bundesregierung.de",
        "programmiersprache.de",
        "przepisynadzis.pl",
        "d3a8f1q9zz7.cloudfront.net",
        "xn--mnchen-3ya.de",
        "qwrtz.com",
        "googleusercontent.com",
        "windowsupdate.com",
    ],
)
def test_honest_names(name: str) -> None:
    assert not looks_generated(name)


def test_about_half_of_the_names_drawn_by_chance_are_recognised() -> None:
    chance = random.Random(86)  # noqa: S311 - only has to be the same each time
    names = ["".join(chance.choices(string.ascii_lowercase, k=12)) + ".com" for _ in range(1000)]
    assert 400 < sum(map(looks_generated, names)) < 900


class Clock:
    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> datetime:
        return self.now


def _signature(path: str) -> Signature:
    return Signature.VALID if "signed" in path else Signature.NONE


def _event(action: str, program: str, **more: object) -> Event:
    kind = "dns" if action == "dns.query" else "network"
    return Event.model_validate(
        {
            "timestamp": NOW,
            "log_source": "sysmon",
            "event": {"action": action, "category": kind, "outcome": "success"},
            "process": {"pid": 42, "name": program.rsplit("\\", 1)[-1], "executable": program},
            "raw": f"{action} {program} {more}",
            **more,
        }
    )


def connected(program: str, address: str, initiated: str = "true") -> Event:
    return _event(
        "network.connection",
        program,
        destination={"ip": address, "port": 443},
        extra={"initiated": initiated},
    )


def looked_up(program: str, name: str) -> Event:
    return _event("dns.query", program, dns={"question": name})


def _save(folder: Path, name: str, kind: ListType, *entries: str) -> None:
    IntelStore(folder).save(
        name,
        ParsedList(entries=entries),
        list_type=kind,
        origin="import",
        title="made up",
        category="controller",
        sources=("test",),
        retrieved_at=NOW,
    )


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    found = tmp_path / "intel"
    _save(found, "bad-ones", ListType.IP, BAD)
    _save(found, "false-sites", ListType.DOMAIN, "bank.example")
    return found


@pytest.fixture
def watch(folder: Path) -> ListWatch:
    made = ListWatch(lambda: folder, _signature, Clock())
    made.renew()
    return made


def test_what_is_listed_is_marked(watch: ListWatch) -> None:
    judged = watch.feed(
        [
            connected(TOOL, BAD),
            connected(BROWSER, BAD),
            connected("C:\\Users\\me\\signed.exe", BAD),
            looked_up(BROWSER, "bank.example"),
            connected(TOOL, GOOD),
            connected(TOOL, "10.0.0.8"),
            connected("C:\\Users\\me\\other.exe", BAD, initiated="false"),
            looked_up(BROWSER, "www.bank.example"),
        ]
    )
    assert [e.extra.get(VOUCHED) for e in judged] == ["no", "yes", "yes", "yes"] + [None] * 4
    assert judged[0].extra[LISTED] == "bad-ones: controller"
    assert judged[3].extra[LISTED] == "false-sites: controller"
    assert {row["name"] for row in watch.status()["lists"]} == {"bad-ones", "false-sites"}


def test_the_same_is_told_once_an_hour(folder: Path) -> None:
    clock = Clock()
    watch = ListWatch(lambda: folder, _signature, clock)
    watch.renew()
    judged = watch.feed([connected(TOOL, BAD)] * 3)
    assert [LISTED in e.extra for e in judged] == [True, False, False]
    clock.now += AGAIN + timedelta(seconds=1)
    assert LISTED in watch.feed([connected(TOOL, BAD)])[0].extra


def test_new_lists_are_read_and_old_ones_serve_until_then(watch: ListWatch, folder: Path) -> None:
    assert watch._store is not None
    before = watch._store
    watch.renew()
    assert watch._store is before  # nothing changed
    _save(folder, "bad-ones", ListType.IP, GOOD, BAD)
    assert LISTED not in watch.feed([connected(TOOL, GOOD)])[0].extra
    watch.renew()
    assert LISTED in watch.feed([connected(TOOL, GOOD)])[0].extra
    for file in folder.iterdir():
        file.unlink()
    folder.rmdir()
    watch.renew()
    assert (watch.lists, watch.problem) == ([], "")
    assert LISTED not in watch.feed([connected(BROWSER, BAD)])[0].extra


def test_lists_that_are_too_large_are_left_alone(
    watch: ListWatch, folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(listwatch, "MAX_BYTES", 100)
    _save(folder, "more", ListType.IP, *(f"9.9.{a}.{b}" for a in range(3) for b in range(250)))
    watch.renew()
    assert "larger than" in watch.problem
    assert LISTED in watch.feed([connected(TOOL, BAD)])[0].extra  # those from before


def test_without_a_folder_nothing_happens() -> None:
    watch = ListWatch(lambda: None, _signature, Clock())
    watch.tick(NOW)
    watch.wait(10)
    event = connected(TOOL, BAD)
    assert watch.feed([event]) == [event]


class Programs:
    def origin(self, _path: str) -> Origin | None:
        return None

    def signature(self, path: str) -> Signature:
        return _signature(path)

    def digest(self, _path: str) -> str:
        return ""


def test_the_service_alerts(tmp_path: Path, folder: Path) -> None:
    machine = FakeOS()
    log = AuditLog(tmp_path / "a", clock=machine.now, keys=MemoryKeyStore(b"i" * 32), fsync=False)
    names = [f"{part}qwrtzpvbxk.example" for part in ("kjh", "xcv", "bnm", "plk", "gfd")]
    assert all(looks_generated(name) for name in names)
    with log:
        core = ServiceCore(machine, log, builtin(), programs=Programs(), blocklists=lambda: folder)
        core.start()
        core.tick()
        assert core.list_watch is not None
        core.list_watch.wait(10)
        events = [connected(TOOL, BAD), connected(BROWSER, BAD)]
        events += [looked_up(program, name) for program in (TOOL, BROWSER) for name in names]
        now = machine.now()
        core.feed([e.model_copy(update={"timestamp": now}) for e in events])
        assert sorted(a["rule"] for a in core.recent) == ["PRH-C2-005", "PRH-C2-006", "PRH-C2-007"]
        assert GENERATED not in core.list_watch.feed([looked_up(BROWSER, names[0])])[0].extra
        assert len(core.status()["blocklists"]["lists"]) == 2
