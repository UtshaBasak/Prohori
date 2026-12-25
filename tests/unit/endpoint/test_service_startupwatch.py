# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What starts by itself, compared by the service (step 65a); every entry is made up."""

import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.audit import AuditLog, MemoryKeyStore, read_records
from prohori.endpoint.lookback.places import Autostart, Oddity, Place, Places, moved_sites, oddity
from prohori.endpoint.os import FakeOS
from prohori.endpoint.os.provenance import Signature
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import Caller, LoopbackClient, ServiceCore
from prohori.endpoint.service.startupwatch import Look

RUN = "HKU\\S-1-5-21-1-1001\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\"
APP = Autostart(Place.RUN_KEY, "App", '"C:\\Program Files\\App\\app.exe"', RUN + "App")
BAD = Autostart(Place.RUN_KEY, "Helper", "C:\\Users\\me\\AppData\\h.exe", RUN + "Helper")
SCRIPT = Autostart(Place.TASK, "Sync", '"mshta.exe" C:\\Users\\me\\a.hta')
USER = Caller(user="S-1-5-21-1-1001", elevated=False, pid=44)
ADMIN = Caller(user="S-1-5-21-1-1001", elevated=True, pid=45)
DISABLE = """version: 1
mode: enforce
playbooks:
  - id: startup
    when: {rule: PRH-WIN-021}
    do: [disable_persistence]
    mode: enforce
"""


@pytest.mark.parametrize(
    ("entry", "reason"),
    [
        (APP, None),
        (BAD, Oddity.UNSIGNED),
        (SCRIPT, Oddity.HIDDEN),
        (Autostart(Place.WINLOGON, "Shell", "explorer.exe, C:\\x.exe"), Oddity.REPLACED),
        (Autostart(Place.DEBUGGER, "sethc.exe", "cmd.exe"), Oddity.REPLACED),
    ],
)
def test_what_is_odd(entry: Autostart, reason: Oddity | None) -> None:
    assert oddity(entry, lambda _path: Signature.NONE) is reason


class Rig:
    def __init__(self, folder: Path) -> None:
        self.machine = FakeOS()
        self.folder = folder
        self.places = Places(autostarts=[APP])
        self.policy = folder / "policy.yml"
        self.policy.write_text("version: 1\n", encoding="utf-8")
        self.log: AuditLog | None = None
        self.core = self.start()

    def signature(self, _path: str) -> Signature:
        return Signature.NONE

    def start(self) -> ServiceCore:
        if self.log is not None:
            self.log.close()
        keys = MemoryKeyStore(b"s" * 32)
        self.log = AuditLog(self.folder / "audit", clock=self.machine.now, keys=keys, fsync=False)
        self.core = ServiceCore(
            self.machine,
            self.log,
            builtin(),
            policy_file=self.policy,
            startup=lambda: Look(self.places),
            startup_signature=self.signature,
        )
        self.core.start()
        return self.core

    def look(self) -> None:
        self.machine.advance(1800)
        assert self.core.startup_watch is not None
        self.core.startup_watch.run("every")

    def alerts(self) -> list[dict[str, Any]]:
        return [r["data"] for r in read_records(self.folder / "audit") if r["kind"] == "alert"]

    def listed(self) -> list[dict[str, Any]]:
        answer = LoopbackClient(self.core.handle, USER).send("startup")
        assert answer.ok
        return list(answer.result["startup"])


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[Rig]:
    made = Rig(tmp_path)
    yield made
    if made.log is not None:
        made.log.close()


def test_the_first_look_is_a_baseline_and_new_odd_entries_alert_once(rig: Rig) -> None:
    rig.places.autostarts.append(SCRIPT)
    rig.look()
    assert rig.alerts() == []
    rig.places.autostarts.append(BAD)
    rig.look()
    rig.look()
    rig.start()
    rig.look()
    (alert,) = rig.alerts()
    assert alert["rule"] == "PRH-WIN-021"
    assert alert["entities"]["registry.path"] == RUN + "Helper"
    first = rig.listed()[0]
    assert (first["name"], bool(first["since"]), bool(first["odd"])) == ("Helper", True, True)


def test_many_entries_that_go_do_not_hide_an_odd_one_that_comes(rig: Rig) -> None:
    """60 long names taken away in the same look once made its record too long."""
    many = [
        Autostart(Place.RUN_KEY, name, "C:\\Program Files\\App\\app.exe", RUN + name)
        for name in (f"{n:02}" + "\N{BENGALI LETTER KA}" * 200 for n in range(60))
    ]
    rig.places.autostarts += many
    rig.look()
    rig.places.autostarts = [APP, BAD]
    rig.look()
    assert [a["rule"] for a in rig.alerts()] == ["PRH-WIN-021"]
    assert rig.core.startup_watch is not None
    known = rig.core.startup_watch.known
    rig.start()
    assert rig.core.startup_watch.known == known
    assert len(known or {}) == 2


def test_an_ordinary_new_entry_is_only_listed(rig: Rig) -> None:
    rig.places = Places()
    rig.look()
    rig.places.autostarts.append(APP)
    rig.look()
    assert rig.alerts() == []
    assert [(e["name"], e["odd"]) for e in rig.listed()] == [("App", "")]


def test_an_entry_that_is_changed_or_comes_back_is_alerted_again(rig: Rig) -> None:
    rig.look()
    rig.places.autostarts[0] = Autostart(APP.place, APP.name, "C:\\Temp\\x.exe", APP.item)
    rig.look()
    rig.places.autostarts.clear()
    rig.look()
    assert rig.listed() == []
    rig.places.autostarts.append(BAD)
    rig.look()
    assert len(rig.alerts()) == 2


def test_a_place_that_cannot_be_read_is_not_compared(rig: Rig) -> None:
    rig.places.autostarts.append(SCRIPT)
    rig.look()
    rig.places = Places(autostarts=[APP], not_read={"Scheduled tasks": "could not be read"})
    rig.look()
    rig.places = Places(autostarts=[APP, SCRIPT])
    rig.look()
    assert rig.alerts() == []


def test_a_playbook_disables_the_entry_and_the_undo_puts_it_back(rig: Rig) -> None:
    rig.policy.write_text(DISABLE, encoding="utf-8")
    rig.start()
    rig.look()
    rig.machine.set_registry(BAD.item, BAD.command, by=4312)
    rig.places.autostarts.append(BAD)
    rig.look()
    assert rig.machine.registry_read(BAD.item) is None
    actions = [r["data"] for r in read_records(rig.folder / "audit") if r["kind"] == "action"]
    done = next(a["id"] for a in actions if a.get("action") == "disable_persistence")
    assert LoopbackClient(rig.core.handle, ADMIN).send("undo", id=done).ok
    assert rig.machine.registry_read(BAD.item) == BAD.command


PROXY = Autostart(Place.BROWSING, "proxy", "192.0.2.7:8080")


def test_a_changed_browsing_setting_is_alerted_and_the_first_ones_are_not(rig: Rig) -> None:
    rig.places.settings.append(PROXY)
    rig.look()
    rig.start()
    rig.look()
    assert rig.alerts() == []
    rig.places.settings[0] = Autostart(Place.BROWSING, "proxy", "198.51.100.9:3128")
    rig.places.settings += moved_sites("203.0.113.5 www.paypal.com\n127.0.0.1 localhost\n")
    rig.look()
    rig.look()
    assert [a["rule"] for a in rig.alerts()] == ["PRH-WIN-022"] * 2


def test_the_first_setting_on_a_pc_without_any_is_alerted(rig: Rig) -> None:
    rig.look()
    rig.start()
    rig.places.settings.append(PROXY)
    rig.look()
    assert [a["rule"] for a in rig.alerts()] == ["PRH-WIN-022"]


def test_settings_that_could_not_be_read_are_not_compared(rig: Rig) -> None:
    rig.places = Places(not_read={"Browsing settings": "could not be read"})
    rig.look()
    rig.places = Places(settings=[PROXY])
    rig.look()
    assert rig.alerts() == []


def test_a_task_that_waits_is_odd_only_from_an_open_folder() -> None:
    def valid(_path: str) -> Signature:
        return Signature.VALID

    inside = "C:\\Users\\me\\AppData\\t.exe"
    assert oddity(Autostart(Place.TASK, "t", inside, trigger="once"), valid) is Oddity.WAITS
    assert oddity(Autostart(Place.TASK, "t", inside), valid) is None
    installed = '"C:\\Program Files\\t.exe"'
    assert oddity(Autostart(Place.TASK, "t", installed, trigger="idle"), valid) is None


def test_programs_are_judged_before_the_service_is_locked(rig: Rig) -> None:
    """Looking at a signature can take half a minute, and the service answers nobody meanwhile."""
    watch = rig.core.startup_watch
    assert watch is not None
    held: list[bool] = []

    def slow(_path: str) -> Signature:
        free = threading.Thread(target=lambda: held.append(not _taken(rig.core.lock)))
        free.start()
        free.join()
        return Signature.NONE

    rig.look()
    watch.signature = slow
    rig.places.autostarts.append(BAD)
    rig.look()
    assert held
    assert all(held)


def _taken(lock: Any) -> bool:
    if not lock.acquire(timeout=0.2):
        return True
    lock.release()
    return False
