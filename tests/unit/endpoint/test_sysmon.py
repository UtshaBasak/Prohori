# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Setting up Sysmon (step 46b): what to do on which PC, which program may run, and what
Prohori's configuration turns on and off. Nothing here touches Sysmon on a real PC."""

import xml.etree.ElementTree as ET
from pathlib import Path, PureWindowsPath

import pytest

from prohori.endpoint.sensors.sysmon import (
    CONFIG_NAME,
    Feature,
    Plan,
    SysmonState,
    config_in,
    describe,
    packaged_config,
    plan,
    trusted_binary,
)
from prohori.parsers.sysmon import SYSMON_EVENT_IDS

WINDOWS = PureWindowsPath("C:\\Windows")
INSTALLED = SysmonState(Feature.ABSENT, "Sysmon64", "C:\\Windows\\Sysmon64.exe", True, "SysmonDrv")


@pytest.mark.parametrize(
    ("state", "expected"),
    [
        (INSTALLED, Plan.RECONFIGURE),
        (
            SysmonState(Feature.ENABLED, "Sysmon", "C:\\Windows\\System32\\Sysmon.exe"),
            Plan.RECONFIGURE,
        ),
        (SysmonState(Feature.ENABLED), Plan.INSTALL),
        (SysmonState(Feature.DISABLED), Plan.ENABLE_AND_INSTALL),
        (SysmonState(Feature.ABSENT), Plan.UNAVAILABLE),
        (SysmonState(Feature.UNKNOWN), Plan.UNAVAILABLE),
    ],
)
def test_the_plan_for_each_pc(state: SysmonState, expected: Plan) -> None:
    assert plan(state) is expected
    assert describe(state)


def test_the_description_says_which_sysmon() -> None:
    assert "from Sysinternals" in describe(INSTALLED)
    built_in = SysmonState(Feature.ENABLED, "Sysmon", "C:\\Windows\\System32\\Sysmon.exe", True)
    assert "built in to Windows" in describe(built_in)
    assert "March 2026 update" in describe(SysmonState(Feature.ABSENT))


@pytest.mark.parametrize(
    ("command_line", "expected"),
    [
        ("C:\\Windows\\Sysmon64.exe", "C:\\Windows\\Sysmon64.exe"),
        ('"C:\\Windows\\Sysmon64.exe" -x', "C:\\Windows\\Sysmon64.exe"),
        ("%SystemRoot%\\Sysmon64.exe", "C:\\Windows\\Sysmon64.exe"),
        ("System32\\Sysmon.exe", "C:\\Windows\\System32\\Sysmon.exe"),
        ("C:\\Users\\me\\Sysmon64.exe", None),
        ("C:\\Windows\\..\\Users\\me\\Sysmon64.exe", None),
        ("C:\\WindowsApps\\Sysmon64.exe", None),
        ("", None),
        (None, None),
    ],
)
def test_only_a_sysmon_inside_the_windows_folder_is_trusted(
    command_line: str | None, expected: str | None
) -> None:
    found = trusted_binary(command_line, WINDOWS)
    assert (str(found) if found else None) == expected


def test_the_configuration_is_found_in_the_frozen_layout(tmp_path: Path) -> None:
    assert config_in(tmp_path) is None
    frozen = tmp_path / "_internal" / "prohori" / "endpoint" / "sensors" / CONFIG_NAME
    frozen.parent.mkdir(parents=True)
    frozen.write_text("<Sysmon/>", encoding="utf-8")
    assert config_in(tmp_path) == frozen


# ---------------------------------------------------------------------- the configuration

CONFIG = ET.parse(packaged_config()).getroot()  # noqa: S314 - our own file
FILTERING = CONFIG.find("EventFiltering")
assert FILTERING is not None


def _events() -> dict[str, list[ET.Element]]:
    found: dict[str, list[ET.Element]] = {}
    assert FILTERING is not None
    for group in FILTERING:
        for element in group:
            found.setdefault(element.tag, []).append(element)
    return found


def test_hashes_are_sha256_and_nothing_is_archived_or_captured() -> None:
    assert CONFIG.get("schemaversion") == "4.90"
    assert "SHA256" in (CONFIG.findtext("HashAlgorithms") or "")
    assert CONFIG.find("ArchiveDirectory") is None
    assert CONFIG.find("CaptureClipboard") is None


@pytest.mark.parametrize(
    "tag",
    ["FileDelete", "ClipboardChange", "FileBlockExecutable", "FileBlockShredding"],
)
def test_archiving_the_clipboard_and_blocking_are_off(tag: str) -> None:
    (element,) = _events()[tag]
    assert element.get("onmatch") == "include"
    assert len(element) == 0  # include nothing: off


def test_every_event_type_has_one_explicit_filter() -> None:
    for tag, elements in _events().items():
        assert len(elements) == 1, tag
        assert elements[0].get("onmatch") in {"include", "exclude"}, tag


def test_process_starts_network_and_dns_are_logged_whole() -> None:
    events = _events()
    for tag in ("ProcessCreate", "NetworkConnect", "DnsQuery"):
        (element,) = events[tag]
        assert element.get("onmatch") == "exclude"
        assert len(element) == 0


def test_every_logged_event_type_is_one_prohori_maps() -> None:
    ids = {
        "ProcessCreate": {1},
        "NetworkConnect": {3},
        "DriverLoad": {6},
        "ImageLoad": {7},
        "CreateRemoteThread": {8},
        "ProcessAccess": {10},
        "FileCreate": {11},
        "RegistryEvent": {12, 13, 14},
        "DnsQuery": {22},
        "FileDeleteDetected": {26},
    }
    logged = {
        tag
        for tag, (element,) in _events().items()
        if element.get("onmatch") == "exclude" or len(element) > 0
    }
    assert logged == set(ids)
    assert set().union(*ids.values()) <= SYSMON_EVENT_IDS
