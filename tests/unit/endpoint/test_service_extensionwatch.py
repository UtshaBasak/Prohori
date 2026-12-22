# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The service's look at the browser extensions (step 58c): the baseline in the audit log, what is
alerted (PRH-WIN-017) and only once, half-read profiles, and never leaving the user's profile.
Made-up profiles under tmp and FakeOS only."""

import json
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.audit import AuditLog, MemoryKeyStore, read_records
from prohori.endpoint.audit.log import MAX_RECORD_BYTES
from prohori.endpoint.extensions.model import Extension
from prohori.endpoint.extensions.read import Inventory
from prohori.endpoint.os import FakeOS
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import Caller, LoopbackClient, ServiceCore
from prohori.endpoint.service import extensionwatch as ew
from prohori.endpoint.service.agentwatch import Profile
from tests.unit.endpoint.sensor_fakes import T0
from tests.unit.endpoint.test_service_agentwatch import junction, write

KEY = MemoryKeyStore(b"e" * 32)
USER = Caller(user="S-1-5-21-1-1001", elevated=False, pid=4400)
STORE = "https://clients2.google.com/service/update2/crx"
NOTES, OTHER = "b" * 32, "c" * 32


class Pc:
    """A made-up user profile with Chrome in it."""

    def __init__(self, folder: Path) -> None:
        self.home = folder / "home"
        self.chrome = self.home / "AppData" / "Local" / "Google" / "Chrome" / "User Data"
        self.states: dict[str, dict[str, Any]] = {}

    def install(
        self, key: str, version: str, *permissions: str, profile: str = "Default", **more: Any
    ) -> None:
        manifest = {"name": "Notes", "version": version, "update_url": STORE, **more}
        place = self.chrome / profile / "Extensions" / key / f"{version}_0" / "manifest.json"
        write(place, json.dumps({**manifest, "permissions": list(permissions)}))
        states = self.states.setdefault(profile, {})
        states.setdefault(key, {"location": 1, "from_webstore": True, "state": 1})
        self.save(profile)

    def save(self, profile: str = "Default") -> None:
        settings = {"extensions": {"settings": self.states[profile]}}
        write(self.chrome / profile / "Preferences", json.dumps(settings))


class Rig:
    def __init__(self, folder: Path) -> None:
        self.machine = FakeOS(start=T0)
        self.folder = folder
        self.pc = Pc(folder)
        self.pc.install(NOTES, "1.0", "storage")
        self.log: AuditLog | None = None
        self.core = self.start()

    def start(self) -> ServiceCore:
        if self.log is not None:
            self.log.close()
        self.log = AuditLog(self.folder / "audit", clock=self.machine.now, keys=KEY, fsync=False)
        self.core = ServiceCore(
            self.machine,
            self.log,
            builtin(),
            extensions=lambda: ew.read_profile(Profile(str(self.pc.home))),
        )
        self.core.start()
        return self.core

    @property
    def watch(self) -> ew.ExtensionWatch:
        assert self.core.extension_watch is not None
        return self.core.extension_watch

    def run(self) -> list[dict[str, str]]:
        self.machine.advance(60)
        self.watch.run("every")
        assert self.watch.latest is not None
        return list(self.watch.latest.get("alerted") or [])

    def records(self, kind: str = ew.RECORD_KIND) -> list[dict[str, Any]]:
        return [r["data"] for r in read_records(self.folder / "audit") if r["kind"] == kind]

    def close(self) -> None:
        self.watch.wait(10)
        if self.log is not None:
            self.log.close()


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[Rig]:
    made = Rig(tmp_path)
    yield made
    made.close()


def test_a_bad_update_is_alerted_once_also_over_a_restart(rig: Rig) -> None:
    assert rig.run() == []
    (baseline,) = rig.records()
    assert baseline["baseline"] is True
    rig.pc.install(NOTES, "1.1", "storage", "debugger")
    rig.start()  # stopped and started while the update came
    (alerted,) = rig.run()
    assert alerted["key"] == f"Chrome/Default/{NOTES}"
    assert "control every tab" in alerted["why"]
    (alert,) = rig.records("alert")
    assert alert["rule"] == "PRH-WIN-017"
    assert rig.run() == []
    rig.start()
    assert rig.run() == []
    assert len(rig.records()) == 2  # nothing changed, nothing written


def test_an_ordinary_update_is_recorded_not_alerted(rig: Rig) -> None:
    rig.run()
    rig.pc.install(NOTES, "1.2", "storage", "bookmarks")
    assert rig.run() == []
    assert rig.records()[-1]["changes"][0]["now"]["version"] == "1.2"


def test_new_extensions_alert_only_when_they_could_do_much_harm(rig: Rig) -> None:
    rig.run()
    rig.pc.install(OTHER, "1.0", "tabs")
    assert rig.run() == []
    rig.pc.install("d" * 32, "1.0", "nativeMessaging")
    assert [a["key"] for a in rig.run()] == [f"Chrome/Default/{'d' * 32}"]


def test_several_profiles_are_one_alert(rig: Rig) -> None:
    rig.pc.install(NOTES, "1.0", "proxy")
    rig.pc.install(NOTES, "1.0", "proxy", profile="Profile 1")
    rig.run()
    rig.pc.install(NOTES, "1.0", "proxy", profile="Profile 2")  # the same one, synchronised
    assert rig.run() == []
    for profile in ("Default", "Profile 1", "Profile 2"):
        rig.pc.install(NOTES, "2.0", "proxy", "debugger", profile=profile)
    assert len(rig.run()) == 1
    assert rig.run() == []


def test_a_half_read_profile_is_not_compared(rig: Rig) -> None:
    rig.pc.states["Default"][NOTES]["active_permissions"] = {"api": ["debugger"]}
    rig.pc.save()
    rig.run()
    preferences = rig.pc.chrome / "Default" / "Preferences"
    whole = preferences.read_text(encoding="utf-8")
    write(preferences, whole[: len(whole) // 2])
    assert rig.run() == []
    assert rig.watch.status()["not_read"] == 1
    write(preferences, whole)
    assert rig.run() == []  # granted before, not new
    assert len(rig.records()) == 1


@pytest.mark.parametrize("how", ["locked", "missing"])
def test_a_list_the_browser_is_writing_is_not_compared(
    rig: Rig, how: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig.pc.states["Default"][NOTES] = {"location": 1, "active_permissions": {"api": ["proxy"]}}
    rig.pc.save()
    rig.run()
    preferences = rig.pc.chrome / "Default" / "Preferences"
    real = os.open

    def locked(path: Any, *more: Any) -> int:
        if str(path) == str(preferences):
            raise PermissionError(13, "used by another process")
        return real(path, *more)

    with monkeypatch.context() as patch:
        if how == "locked":
            patch.setattr(os, "open", locked)
        else:
            preferences.rename(rig.folder / "away")
        assert rig.run() == []
        assert rig.watch.status()["skipped"] == ["Chrome, Default"]
    if how == "missing":
        (rig.folder / "away").rename(preferences)
    assert rig.run() == []  # nothing it had looks new
    assert rig.watch.status()["skipped"] == []
    assert len(rig.records()) == 1


def test_profiles_that_update_one_after_another_are_one_alert(rig: Rig) -> None:
    rig.pc.install(NOTES, "1.0", "storage", profile="Profile 1")
    rig.run()
    rig.pc.install(NOTES, "1.1", "debugger")
    assert len(rig.run()) == 1
    rig.pc.install(NOTES, "1.1", "debugger", profile="Profile 1")
    assert rig.run() == []
    rig.pc.install(NOTES, "1.2", "debugger", "proxy", profile="Profile 1")
    assert len(rig.run()) == 1


@pytest.mark.parametrize(
    "odd",
    [
        {"location": [1]},
        {"active_permissions": {"api": 5}},
        {"manifest": 5, "path": 5},
    ],
)
def test_one_odd_extension_does_not_hide_the_others(rig: Rig, odd: dict[str, Any]) -> None:
    rig.pc.install(OTHER, "1.0", content_scripts=5)
    rig.pc.states["Default"]["d" * 32] = odd
    rig.pc.install("d" * 32, "1.0")
    rig.run()
    assert rig.watch.known is not None
    assert f"Chrome/Default/{NOTES}" in rig.watch.known
    assert f"Chrome/Default/{OTHER}" not in rig.watch.known
    assert rig.watch.status()["not_read"] >= 1
    rig.pc.install(NOTES, "1.1", "debugger")
    assert len(rig.run()) == 1


def test_odd_firefox_add_ons(rig: Rig) -> None:
    addons = [
        {"type": "extension", "id": "bad@example.com", "userPermissions": {"permissions": 5}},
        {"type": "extension", "id": "good@example.com", "version": "1"},
        5,
    ]
    firefox = rig.pc.home / "AppData" / "Roaming" / "Mozilla" / "Firefox" / "Profiles" / "x.default"
    write(firefox / "extensions.json", json.dumps({"addons": addons}))
    look = ew.read_profile(Profile(str(rig.pc.home)))
    assert {e.id for e in look.found.extensions} == {NOTES, "good@example.com"}
    assert any("bad@example.com" in text for text in look.found.not_read)


def test_half_a_character_in_a_name_is_replaced(rig: Rig) -> None:
    rig.run()
    rig.pc.install(NOTES, "1.1", "debugger", name="No\ud800tes \U0001f512")
    assert len(rig.run()) == 1
    assert rig.records()[-1]["changes"][0]["now"]["name"] == "No?tes \U0001f512"


def test_a_look_that_cannot_be_finished_waits_for_the_next(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_a: object) -> None:
        raise ValueError("odd")

    with monkeypatch.context() as patch:
        patch.setattr(ew, "seen", broken)
        rig.run()
        assert rig.watch.status()["error"] == "ValueError: odd"
        assert rig.records()[-1]["error"] == "ValueError: odd"
        assert rig.watch.due(rig.machine.now()) is None
        assert rig.watch.due(rig.machine.now() + ew.EVERY) == "every"
        patch.setattr(rig.watch, "record", broken)  # the audit log itself
        rig.run()
        assert rig.watch.due(rig.machine.now()) is None
    rig.pc.install(NOTES, "1.1", "debugger")
    rig.run()
    assert rig.records()[-1]["baseline"] is True


def test_an_alert_that_cannot_be_made_is_tried_again(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig.run()
    rig.pc.install(NOTES, "1.1", "debugger")

    def broken(*_a: object) -> None:
        raise ValueError("odd")

    with monkeypatch.context() as patch:
        patch.setattr(ew, "changed_event", broken)
        rig.run()
    assert len(rig.run()) == 1


def test_gone_and_back_is_not_new(rig: Rig) -> None:
    rig.pc.install(OTHER, "1.0", "debugger")
    rig.run()
    kept = rig.pc.states["Default"].pop(OTHER)
    folder = rig.pc.chrome / "Default" / "Extensions" / OTHER
    folder.rename(rig.folder / "away")
    rig.pc.save()
    assert rig.run() == []
    (rig.folder / "away").rename(folder)
    rig.pc.states["Default"][OTHER] = kept
    rig.pc.save()
    assert rig.run() == []


def test_a_long_first_look_is_several_records(rig: Rig) -> None:
    letters = "abcdefghijklmnop"
    many = [
        Extension(
            "Chrome", "Default", (a + b) * 16, "\u09aa" * 80, "1", permissions=frozenset({"proxy"})
        )
        for a in letters
        for b in letters
    ]
    rig.watch.look = lambda: ew.Look(Inventory(extensions=many))
    rig.run()
    records = rig.records()
    assert len(records) > 1
    assert [r.get("baseline") for r in records] == [True] + [None] * (len(records) - 1)
    assert all(len(json.dumps(r)) < MAX_RECORD_BYTES for r in records)
    rig.start()
    assert rig.watch.known is not None
    assert len(rig.watch.known) == len(many)


# ---------------------------------------------------------------- staying in the profile


@pytest.mark.parametrize(
    "stated", ["elsewhere", "\\\\192.0.2.1\\share\\x", "../../../../../../../../elsewhere"]
)
def test_a_stated_folder_outside_the_profile_is_not_read(
    rig: Rig, stated: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = rig.folder / "elsewhere"
    secret = {"name": "other user's", "version": "9", "permissions": ["proxy"]}
    write(outside / "manifest.json", json.dumps(secret))
    path = str(outside) if stated == "elsewhere" else stated
    rig.pc.states["Default"][OTHER] = {"location": 4, "path": path}
    rig.pc.save()
    touched: list[str] = []
    real = os.lstat

    def lstat(path: str, **more: Any) -> os.stat_result:
        touched.append(str(path))
        return real(path, **more)

    monkeypatch.setattr(os, "lstat", lstat)
    look = ew.read_profile(Profile(str(rig.pc.home)))
    assert [e.id for e in look.found.extensions] == [NOTES]
    if os.name != "nt" and stated.startswith("\\\\"):
        return  # elsewhere that is only an odd name of a file in the profile
    assert not any("192.0.2.1" in p or "elsewhere" in p for p in touched)
    assert len(look.found.outside) == 1


def test_links_are_not_followed(rig: Rig) -> None:
    outside = rig.folder / "elsewhere"
    write(outside / "1.0_0" / "manifest.json", json.dumps({"name": "x", "version": "1"}))
    try:
        junction(rig.pc.chrome / "Default" / "Extensions" / OTHER, outside)
    except OSError as error:  # pragma: no cover - a system without folder links
        pytest.skip(f"cannot make a folder link: {error}")
    files = ew.WithinProfile(str(rig.pc.home))
    linked = rig.pc.chrome / "Default" / "Extensions" / OTHER
    assert files.folders(linked) == []
    assert linked not in files.folders(linked.parent)
    with pytest.raises(PermissionError, match="a link"):
        files.read(linked / "1.0_0" / "manifest.json")


def test_a_hard_link_and_a_huge_file_are_not_read(rig: Rig) -> None:
    files = ew.WithinProfile(str(rig.pc.home))
    secret = write(rig.folder / "secret.json", "{}")
    try:
        os.link(secret, rig.pc.home / "linked.json")
    except OSError as error:  # pragma: no cover
        pytest.skip(f"cannot make a hard link: {error}")
    with pytest.raises(PermissionError):
        files.read(rig.pc.home / "linked.json")
    files.max_bytes = 10
    with pytest.raises(ValueError, match="too large"):
        files.read(rig.pc.chrome / "Default" / "Preferences")
    assert files.read(rig.pc.home / "nothing.json") is None


# ---------------------------------------------------------------- errors, the pipe


def test_a_failed_look_keeps_what_is_known(rig: Rig) -> None:
    rig.run()
    home, rig.pc.home = rig.pc.home, rig.folder / "nobody"
    assert rig.run() == []
    assert "no profile folder" in rig.records()[-1]["error"]
    rig.pc.home = home
    rig.start()
    assert rig.run() == []
    assert rig.watch.known is not None

    def broken() -> ew.Look:
        raise OSError("disk")

    rig.watch.look = broken
    rig.run()
    assert "OSError: disk" in rig.records()[-1]["error"]


def test_the_pipe_and_status(rig: Rig) -> None:
    client = LoopbackClient(rig.core.handle, USER)
    assert client.send("status").result["extensions"]["last_look"] is None
    assert client.send("extensions_run").result == {"running": "request"}
    rig.watch.wait(10)
    shown = client.send("extensions").result
    assert shown["extensions"] == 1
    assert shown["latest"]["profiles"] == 1
    again = client.send("extensions_run")
    assert "the browser extensions were looked at less than" in again.message
    assert rig.watch.due(rig.machine.now() + ew.EVERY * 2) == "every"
    rig.core.stop_checkups(1)
    assert rig.watch.due(rig.machine.now() + ew.EVERY * 2) is None


def test_a_service_without_the_look_says_so(tmp_path: Path) -> None:
    with AuditLog(tmp_path / "audit", clock=FakeOS(start=T0).now, keys=KEY, fsync=False) as log:
        core = ServiceCore(FakeOS(start=T0), log, builtin())
        answer = LoopbackClient(core.handle, USER).send("extensions")
        assert "does not look at the extensions" in answer.message
        assert core.status()["extensions"] is None


def test_the_status_command_says_what_was_left_out(capsys: pytest.CaptureFixture[str]) -> None:
    from prohori.cli.service import _echo_extensions

    seen: dict[str, Any] = {"last_look": "2026-12-23T09:00", "extensions": 3, "not_read": 1}
    left = {"outside": 2, "skipped": ["Chrome, Default"]}
    for watch in (None, {"error": "disk"}, {"last_look": None}, {**seen, **left}):
        _echo_extensions({"extensions": watch})
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 3
    assert "could not look (disk)" in lines[0]
    assert "not looked at yet" in lines[1]
    assert "3 looked at" in lines[2]
    assert "1 files not read, 2 outside your profile, not watched" in lines[2]
    assert "left for the next look: Chrome, Default" in lines[2]
