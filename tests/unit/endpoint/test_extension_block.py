# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Blocking a browser extension and taking it back (step 58b), with a fake hardener and a fake
registry: nothing on this PC is read or changed (R8)."""

import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.checkup import Status
from prohori.endpoint.checkup.fixes import FIXES, Kind, Outcome, Setting
from prohori.endpoint.extensions.block import (
    POLICY_KEYS,
    block_id,
    find_fix,
    parse_block_id,
    valid_id,
)
from prohori.endpoint.extensions.read import chromium_folders
from prohori.endpoint.service import ErrorCode
from tests.unit.endpoint.test_checkup_fixes import Rig as FixerRig
from tests.unit.endpoint.test_service_hardening import USER
from tests.unit.endpoint.test_service_hardening import Rig as ServiceRig

READER, OTHER = "b" * 32, "c" * 32
CHROME = POLICY_KEYS["Chrome"]
BLOCKED = rf"{CHROME}\ExtensionInstallBlocklist"


@pytest.mark.parametrize("browser", POLICY_KEYS)
def test_a_block_and_its_undo_leave_everything_as_it_was(browser: str) -> None:
    rig = FixerRig()
    rig.status = Status.WEAK  # no check speaks for an extension, so none is asked
    before = dict(rig.hardener.values)
    fix = find_fix(block_id(browser, READER))
    assert fix is not None
    assert rig.fixer.apply(fix).outcome is Outcome.DONE
    target = rf"{POLICY_KEYS[browser]}\ExtensionInstallBlocklist\{READER}"
    assert rig.hardener.values[target] is True
    assert rig.fixer.apply(fix).outcome is Outcome.ALREADY
    assert rig.fixer.undo(fix).outcome is Outcome.UNDONE
    assert rig.hardener.values == before


def test_a_block_that_was_there_before_is_not_ours_to_undo() -> None:
    rig = FixerRig(values={rf"{BLOCKED}\{READER}": True})
    fix = find_fix(block_id("Chrome", READER))
    assert fix is not None
    assert rig.fixer.apply(fix).outcome is Outcome.ALREADY
    assert rig.fixer.undo(fix).outcome is Outcome.NOTHING_TO_UNDO
    assert rig.hardener.writes == []


@pytest.mark.parametrize(
    ("target", "value", "words"),
    [
        (rf"{CHROME}\ExtensionSettings", {"type": "string", "data": "{}"}, "Group Policy"),
        (rf"{CHROME}\ExtensionInstallAllowlist\{READER}", True, "ExtensionInstallAllowlist"),
        (rf"{CHROME}\ExtensionInstallForcelist\{READER}", True, "ExtensionInstallForcelist"),
    ],
)
def test_a_policy_that_wins_is_said(target: str, value: Any, words: str) -> None:
    rig = FixerRig(values={target: value})
    fix = find_fix(block_id("Chrome", READER))
    assert fix is not None
    result = rig.fixer.apply(fix)
    assert result.outcome is Outcome.REFUSED
    assert words in result.detail
    assert rig.records == []


@pytest.mark.parametrize(
    "fix_id",
    [
        "extension:firefox:" + READER,
        "extension:Chrome:" + READER,
        "extension:chrome:" + READER + "\n",
        "extension:chrome:" + "z" * 32,
        "extension:chrome:*",
        rf"extension:chrome:..\{READER}",
        "chrome:" + READER,
        "extension",
        "",
    ],
)
def test_only_the_fixed_form_names_a_block(fix_id: str) -> None:
    assert parse_block_id(fix_id) is None
    assert find_fix(fix_id) is None


def test_the_browsers_are_named_as_the_reader_names_them(tmp_path: Path) -> None:
    assert set(POLICY_KEYS) == set(chromium_folders({"LOCALAPPDATA": str(tmp_path)}))


def test_ids() -> None:
    assert parse_block_id(block_id("Edge", OTHER)) == ("Edge", OTHER)
    assert find_fix("autorun") is FIXES["autorun"]
    assert not valid_id("addon@example.com")


@pytest.fixture
def service(tmp_path: Path) -> Iterator[ServiceRig]:
    made = ServiceRig(tmp_path)
    yield made
    made.close()


def test_the_service_blocks_and_remembers_over_a_restart(service: ServiceRig) -> None:
    fix_id = block_id("Chrome", READER)
    assert service.client(USER).send("checkup_fix", id=fix_id).error is ErrorCode.NOT_PERMITTED
    assert service.fix(fix_id)["outcome"] == "done"
    service.start()
    listed = service.client(USER).send("checkup_fixes").result["in_effect"]
    assert [a["fix"] for a in listed] == [fix_id]
    assert service.fix(fix_id, undo=True)["outcome"] == "undone"
    assert rf"{BLOCKED}\{READER}" not in service.hardener.values


if sys.platform == "win32":
    import winreg

    from prohori.endpoint.checkup import harden_windows

    class FakeRegistry:
        """The few ``winreg`` calls the list code makes, over a dict of keys."""

        def __init__(self) -> None:
            self.keys: dict[str, dict[str, tuple[object, int]]] = {}

        def open(self, _hive: object, key: str, *_a: object) -> "Handle":
            if key not in self.keys:
                raise FileNotFoundError(key)
            return Handle(self.keys[key])

        def create(self, _hive: object, key: str, *_a: object) -> "Handle":
            return Handle(self.keys.setdefault(key, {}))

        def delete(self, _hive: object, key: str, *_a: object) -> None:
            del self.keys[key]

    class Handle:
        def __init__(self, values: dict[str, tuple[object, int]]) -> None:
            self.values = values

        def __enter__(self) -> "Handle":
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

    @pytest.fixture
    def registry(monkeypatch: pytest.MonkeyPatch) -> FakeRegistry:
        monkeypatch.setattr(harden_windows, "HARDEN_BLOCKED", False)
        fake = FakeRegistry()
        monkeypatch.setattr(winreg, "OpenKey", fake.open)
        monkeypatch.setattr(winreg, "CreateKeyEx", fake.create)
        monkeypatch.setattr(winreg, "DeleteKeyEx", fake.delete)
        monkeypatch.setattr(winreg, "QueryInfoKey", lambda h: (0, len(h.values), 0))
        monkeypatch.setattr(
            winreg, "EnumValue", lambda h, i: (list(h.values)[i], *list(h.values.values())[i])
        )
        monkeypatch.setattr(
            winreg, "SetValueEx", lambda h, n, _r, kind, data: h.values.update({n: (data, kind)})
        )
        monkeypatch.setattr(winreg, "DeleteValue", lambda h, n: h.values.pop(n))
        return fake

    KEY = BLOCKED.removeprefix("HKLM\\")
    ENTRY = Setting(Kind.LISTED, rf"{BLOCKED}\{READER}", True, "x")

    def test_other_entries_are_left_alone(registry: FakeRegistry) -> None:
        text = winreg.REG_SZ
        others = {"1": (OTHER, text), "3": ("*", text)}
        registry.keys[KEY] = dict(others)
        hardener = harden_windows.WindowsHardener()
        assert hardener.read(ENTRY) is None
        hardener.write(ENTRY, True)
        hardener.write(ENTRY, True)  # once is enough
        assert registry.keys[KEY] == {**others, "2": (READER, text)}
        assert hardener.read(ENTRY) is True
        hardener.write(ENTRY, None)
        hardener.write(ENTRY, None)
        assert registry.keys[KEY] == others

    def test_a_list_left_empty_is_removed(registry: FakeRegistry) -> None:
        hardener = harden_windows.WindowsHardener()
        hardener.write(ENTRY, None)
        hardener.write(ENTRY, True)
        assert registry.keys == {KEY: {"1": (READER, winreg.REG_SZ)}}
        hardener.write(ENTRY, None)
        assert registry.keys == {}

    def test_settings_written_as_keys_are_seen(registry: FakeRegistry) -> None:
        """Browsers read a policy that maps names to values from subkeys too, not only from JSON."""
        fix = find_fix(block_id("Chrome", READER))
        assert fix is not None
        fixer = FixerRig().fixer
        fixer.hardener = harden_windows.WindowsHardener()
        assert fixer._refusal(fix) is None
        settings = rf"{CHROME}\ExtensionSettings"
        registry.keys[settings.removeprefix("HKLM\\")] = {}
        assert "ExtensionSettings" in str(fixer._refusal(fix))
        with pytest.raises(harden_windows.HardenError):
            fixer.hardener.write(Setting(Kind.KEY, settings, True, "x"), True)

    def test_an_entry_with_an_address_counts(registry: FakeRegistry) -> None:
        forced = rf"{CHROME}\ExtensionInstallForcelist"
        registry.keys[forced.removeprefix("HKLM\\")] = {
            "1": (f"{READER};https://updates.example/x", winreg.REG_SZ)
        }
        setting = Setting(Kind.LISTED, rf"{forced}\{READER}", True, "x")
        assert harden_windows.WindowsHardener().read(setting) is True
        with pytest.raises(harden_windows.HardenError):
            harden_windows.WindowsHardener().write(setting, None)

    @pytest.mark.parametrize(
        ("target", "value"),
        [
            (rf"{BLOCKED}\*", True),
            (rf"HKLM\SOFTWARE\Policies\Example\ExtensionInstallBlocklist\{READER}", True),
            (rf"HKLM\SOFTWARE\Example\{READER}", None),
            (rf"{BLOCKED}\{READER}", "something"),
        ],
    )
    def test_nothing_else_is_written(registry: FakeRegistry, target: str, value: Any) -> None:
        with pytest.raises(harden_windows.HardenError):
            harden_windows.WindowsHardener().write(Setting(Kind.LISTED, target, True, "x"), value)
        assert registry.keys == {}
