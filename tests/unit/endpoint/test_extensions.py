# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Browser extensions from made-up profiles: what each may do, where it came from, what changed."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from prohori.cli.app import app
from prohori.endpoint.extensions.history import MAX_VERSIONS, History
from prohori.endpoint.extensions.model import ALL_SITES, Extension, Risk, Source
from prohori.endpoint.extensions.read import read_all

runner = CliRunner()
NOW = datetime(2026, 12, 24, tzinfo=UTC)
STORE = "https://clients2.google.com/service/update2/crx"
NOTES, READER, HELPER, OLD, THEME, BUILTIN = (c * 32 for c in "abcdef")


def _json(file: Path, data: object) -> None:
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(json.dumps(data), encoding="utf-8")


def _unpack(profile: Path, key: str, version: str, **manifest: Any) -> None:
    whole = {"name": key[:4], "version": version, "update_url": STORE, **manifest}
    _json(profile / "Extensions" / key / f"{version}_0" / "manifest.json", whole)


@pytest.fixture
def pc(tmp_path: Path) -> dict[str, str]:
    """A PC with a Chrome and a Firefox profile."""
    chrome = tmp_path / "Local" / "Google" / "Chrome" / "User Data"
    profile = chrome / "Default"
    _unpack(profile, NOTES, "1.9.0", permissions=["storage"])
    _unpack(profile, NOTES, "1.10.0", permissions=["storage", "tabs", "https://a.example/*"])
    _unpack(
        profile,
        READER,
        "3.0",
        name="__MSG_appName__",
        default_locale="en",
        permissions=["cookies"],
        host_permissions=["<all_urls>"],
    )
    texts = {"APPNAME": {"message": "Page Reader"}}
    _json(profile / "Extensions" / READER / "3.0_0" / "_locales" / "en" / "messages.json", texts)
    _unpack(profile, THEME, "1", theme={})
    _unpack(profile, BUILTIN, "1")
    folder = tmp_path / "dev"
    scripts = [{"matches": ["*://*/*"]}]
    _json(
        folder / "manifest.json", {"name": "Helper", "version": "0.1", "content_scripts": scripts}
    )
    states = {
        NOTES: {"location": 1, "from_webstore": True, "state": 1},
        READER: {"location": 1, "from_webstore": True, "disable_reasons": [1]},
        HELPER: {"location": 4, "path": str(folder), "state": 0},
        OLD: {"location": 7, "manifest": {"name": "Old", "version": "2"}},
        BUILTIN: {"location": 5},
        "not-an-id": {},
    }
    _json(profile / "Secure Preferences", {"extensions": {"settings": states}})
    optional = {
        "active_permissions": {"api": ["history"], "explicit_host": ["https://b.example/*"]}
    }
    _json(profile / "Preferences", {"extensions": {"settings": {NOTES: optional}}})
    (chrome / "Crashpad").mkdir()
    fox = tmp_path / "Roaming" / "Mozilla" / "Firefox" / "Profiles" / "x.default"
    addons = [
        {
            "id": "blocker@example.com",
            "type": "extension",
            "version": "9",
            "defaultLocale": {"name": "Blocker"},
            "userPermissions": {"permissions": ["webRequest"], "origins": ["<all_urls>"]},
            "sourceURI": "https://addons.mozilla.org/x.xpi",
            "location": "app-profile",
        },
        {"id": "side@example.com", "type": "extension", "foreignInstall": True, "active": False},
        {
            "id": "work@example.com",
            "type": "extension",
            "installTelemetryInfo": {"source": "enterprise-policy"},
        },
        {"id": "try@example.com", "type": "extension", "location": "app-temporary"},
        {"id": "screenshots@mozilla.org", "type": "extension", "location": "app-builtin"},
        {"id": "dark@example.com", "type": "theme"},
        "odd",
    ]
    _json(fox / "extensions.json", {"addons": addons})
    return {"LOCALAPPDATA": str(tmp_path / "Local"), "APPDATA": str(tmp_path / "Roaming")}


def _by_name(environ: dict[str, str]) -> dict[str, Extension]:
    return {e.name: e for e in read_all(environ).extensions}


def test_chromium_profiles(pc: dict[str, str]) -> None:
    found = _by_name(pc)
    notes = found["aaaa"]
    assert (notes.version, notes.enabled, notes.source) == ("1.10.0", True, Source.STORE)
    assert notes.permissions == {"storage", "tabs", "history"}  # one was granted later
    assert notes.sites == {"https://a.example/*", "https://b.example/*"}
    assert (notes.risk, notes.key) == (Risk.MEDIUM, f"Chrome/Default/{NOTES}")
    reader = found["Page Reader"]
    assert (reader.enabled, reader.risk, reader.all_sites) == (False, Risk.HIGH, True)
    helper = found["Helper"]
    assert (helper.source, helper.risk, helper.enabled) == (Source.FOLDER, Risk.HIGH, False)
    assert (found["Old"].source, found["Old"].origin) == (Source.POLICY, "installed by a policy")
    assert "eeee" not in found  # a theme
    assert "ffff" not in found  # part of the browser


def test_firefox_profiles(pc: dict[str, str]) -> None:
    found = {e.id: e for e in read_all(pc).extensions if e.browser == "Firefox"}
    assert {k: e.source for k, e in found.items()} == {
        "blocker@example.com": Source.STORE,
        "side@example.com": Source.PROGRAM,
        "work@example.com": Source.POLICY,
        "try@example.com": Source.FOLDER,
    }
    assert found["blocker@example.com"].abilities == [
        (Risk.MEDIUM, "read and change everything on every site you visit"),
        (Risk.MEDIUM, "watch the addresses and forms you send"),
    ]
    assert not found["side@example.com"].enabled


def test_where_an_extension_came_from(pc: dict[str, str], tmp_path: Path) -> None:
    profile = tmp_path / "Local" / "Google" / "Chrome" / "User Data" / "Profile 2"
    kinds = {
        "a": {"location": 3, "from_webstore": True},
        "b": {"location": 6, "was_installed_by_default": True},
        "c": {"location": 99},
        "d": {"location": 1, "from_webstore": False},
    }
    for letter in kinds:
        address = "https://files.example.net/u" if letter == "d" else STORE
        _unpack(profile, letter * 32, "1", name=letter, update_url=address)
    settings = {letter * 32: state for letter, state in kinds.items()}
    _json(profile / "Preferences", {"extensions": {"settings": settings}})
    found = {e.name: e for e in read_all(pc).extensions if e.profile == "Profile 2"}
    assert found["a"].origin == "installed by another program, through the browser's store"
    assert found["b"].source is found["c"].source is Source.STORE
    assert (found["d"].source, found["d"].updates_from_store) == (Source.PROGRAM, False)


def _extension(**more: Any) -> Extension:
    values = {"browser": "Chrome", "profile": "Default", "id": "x", "name": "X", "version": "1"}
    return Extension(**{**values, "source": Source.STORE, **more})


@pytest.mark.parametrize(
    ("extension", "risk"),
    [
        (_extension(), Risk.LOW),
        (_extension(permissions=frozenset({"tabs"})), Risk.LOW),
        (_extension(permissions=frozenset({"cookies"})), Risk.MEDIUM),  # of no site
        (_extension(permissions=frozenset({"cookies"}), sites=frozenset({"a"})), Risk.MEDIUM),
        (_extension(permissions=frozenset({"cookies"}), sites=frozenset({ALL_SITES})), Risk.HIGH),
        (_extension(permissions=frozenset({"debugger"})), Risk.HIGH),
        (_extension(sites=frozenset({ALL_SITES})), Risk.MEDIUM),
        (_extension(sites=frozenset({ALL_SITES}), source=Source.UNKNOWN), Risk.HIGH),
    ],
)
def test_risk(extension: Extension, risk: Risk) -> None:
    assert extension.risk is risk


def test_an_extension_that_asks_for_more_is_noticed(tmp_path: Path) -> None:
    history = History(tmp_path / "extensions.json")
    first = _extension(permissions=frozenset({"storage"}))
    assert history.compare([first]) is None
    history.remember([first], NOW)
    assert history.compare([first]) == []
    grown = _extension(
        version="2",
        permissions=frozenset({"storage", "tabs", "cookies"}),
        sites=frozenset({ALL_SITES}),
    )
    (change,) = history.compare([grown]) or []
    assert (change.kind, change.before, change.serious) == ("more", "1", True)
    assert "sign-in cookies" in change.words
    assert "every site" in change.words
    assert "tab" not in change.words.split("cookies")[0]  # small things are left out
    moved = _extension(source=Source.FOLDER, permissions=frozenset({"storage"}))
    assert [c.kind for c in history.compare([moved]) or []] == ["source"]
    risky, plain = _extension(id="y", permissions=frozenset({"proxy"})), _extension(id="z")
    new = history.compare([risky, plain]) or []
    assert [(c.kind, c.serious) for c in new] == [("new", True), ("new", False)]


def test_the_history_stays_small_and_survives_damage(tmp_path: Path) -> None:
    history = History(tmp_path / "extensions.json")
    for number in range(MAX_VERSIONS + 5):
        history.remember([_extension(version=str(number))], NOW)
        history.remember([_extension(version=str(number))], NOW)  # the same look adds nothing
    kept = json.loads(history.file.read_text(encoding="utf-8"))["extensions"]["Chrome/Default/x"]
    assert [v["version"] for v in kept][-1] == str(MAX_VERSIONS + 4)
    assert len(kept) == MAX_VERSIONS
    for damage in ("{", "[]", '{"extensions": 5}'):
        history.file.write_text(damage, encoding="utf-8")
        assert history.compare([_extension()]) is None


def test_files_that_cannot_be_read_are_named(pc: dict[str, str], tmp_path: Path) -> None:
    profile = tmp_path / "Local" / "Google" / "Chrome" / "User Data" / "Default"
    (profile / "Preferences").write_text("{", encoding="utf-8")
    found = read_all(pc)
    assert len(found.not_read) == 1
    assert "Page Reader" in {e.name for e in found.extensions}
    assert read_all({}).profiles == 0


@pytest.fixture
def home(pc: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for name, value in pc.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("HOME", str(tmp_path))
    return tmp_path


def test_the_command(home: Path) -> None:
    result = runner.invoke(app, ["extensions", "check"])
    assert result.exit_code == 0, result.output
    assert (
        "Page Reader 3.0 (Chrome, Default, switched off), from the browser's store" in result.output
    )
    assert "can read sign-in cookies" in result.output
    assert "more can do little" in result.output
    assert "This was the first look" in result.output
    profile = home / "Local" / "Google" / "Chrome" / "User Data" / "Default"
    _unpack(profile, NOTES, "2.0", permissions=["proxy"])
    result = runner.invoke(app, ["extensions", "check", "--all"])
    assert result.exit_code == 3
    assert "send all your web traffic through another computer" in result.output
    assert "was 1.10.0" in result.output
    assert runner.invoke(app, ["extensions", "check"]).exit_code == 0  # told once
    data = json.loads(runner.invoke(app, ["extensions", "check", "-f", "json"]).stdout)
    assert (data["changes"], len(data["extensions"])) == ([], 8)
    result = runner.invoke(app, ["extensions", "check", "--no-history", "-f", "json"])
    assert json.loads(result.stdout)["changes"] is None


def test_a_pc_without_browsers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.delenv("APPDATA", raising=False)
    result = runner.invoke(app, ["extensions", "check", "--no-history"])
    assert (result.exit_code, "No Chrome, Edge, Brave or Firefox profile" in result.output) == (
        0,
        True,
    )
