# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori outdated`` on made-up programs and holes (step 88a). No list is fetched, and no
program of this PC is read."""

import json
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from prohori.cli import app, outdated
from prohori.endpoint import holes, programs
from prohori.endpoint.holes import KNOWN, Hole, Installed, ListError, compare, judge, parts, trim
from prohori.intel.update import DownloadError

NOW = datetime(2026, 12, 25, 9, tzinfo=UTC)
TODAY = NOW.date()
runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})

#: How the most common programs call themselves in Windows' list, a version with the made-up hole
#: "below 10.5", and one without it.
COMMON = [
    ("Google Chrome", "10.4.1.0", "10.5.0.0"),
    ("Microsoft Edge", "9.1.2", "10.5"),
    ("Brave", "9.1.62.153", "10.1.62.153"),
    ("Opera Stable 105.0.4970.60", "10.4", "105.0.4970.60"),
    ("Mozilla Firefox (x64 en-US)", "10.4", "10.5"),
    ("Mozilla Firefox 10.4.0 ESR (x64 de)", "10.4.0", "10.5.0"),
    ("Mozilla Thunderbird (x64 en-US)", "10.4.9", "10.5.1"),
    ("7-Zip 10.04 (x64)", "10.04", "10.50"),
    ("WinRAR 10.40 (64-bit)", "10.4.0", "10.50.0"),
    ("VLC media player", "10.4.20", "10.5.0"),
    ("Adobe Acrobat (64-bit)", "10.004.20272", "10.005.1"),
    ("Adobe Acrobat Reader DC - Deutsch", "10.004.20272", "10.005.1"),
    ("Zoom Workplace (64-bit)", "10.4.5 (51704)", "10.5.0 (1)"),
    ("Zoom", "10.4", "10.5.1"),
    ("TeamViewer", "10.4.8", "15.70.5"),
    ("AnyDesk", "ad 10.4.0", "ad 10.5.4"),
    ("ScreenConnect Client (0123456789abcdef)", "10.4.2", "10.5.0.9"),
    ("Notepad++ (64-bit x64)", "10.4.4", "10.5"),
    ("PuTTY release 10.4 (64-bit)", "10.4.0.0", "10.5.0.0"),
    ("WinSCP 10.4.3", "10.4.3", "10.5.1"),
    ("FileZilla 10.4.0", "10.4.0", "10.5"),
    ("Git", "10.4.0.2", "10.5.0.1"),
    ("Node.js", "10.4.0", "10.5.0"),
    ("OpenVPN 10.4-I001 amd64", "10.4.001", "10.5.001"),
    ("LibreOffice 10.4.1.2", "10.4.1.2", "10.5.0.3"),
    ("VMware Workstation", "10.4.0", "10.5.6"),
    ("Oracle VirtualBox 10.4.8", "10.4.8", "10.5.0"),
    ("Docker Desktop", "10.4.3", "10.5.0"),
    ("Cisco Secure Client - AnyConnect VPN", "10.4.00", "10.5.00"),
    ("FortiClient", "10.4.0.0780", "10.5.0.0001"),
    ("iTunes", "10.4.11", "10.5.4"),
    ("KeePass Password Safe 10.4", "10.4", "10.5"),
    ("Microsoft Visual Studio Code (User)", "10.4.1", "10.5.0"),
    ("Telegram Desktop", "10.4.6", "10.5.7"),
]


def _holes(name: str) -> list[Hole]:
    known = next(k for k in KNOWN if holes._is(k.pattern, Installed(name, "1")))
    product, _, edition = known.products[0].partition("@")
    return [Hole("CVE-0000-1", "made up", "2026-01-01", product, high="10.5", edition=edition)]


@pytest.mark.parametrize(("name", "old", "new"), COMMON, ids=lambda v: str(v)[:20])
def test_common_programs_are_known_and_compared_rightly(name: str, old: str, new: str) -> None:
    listed = _holes(name)
    (found,) = judge([Installed(name, old)], listed, TODAY)
    # Brave carries only the main number of Chrome.
    assert (len(found.holes), found.update_to) == (1, "10" if name == "Brave" else "10.5")
    assert judge([Installed(name, new)], listed, TODAY) == []


@pytest.mark.parametrize(
    "name",
    [
        "Google Chrome Beta",
        "Microsoft Edge WebView2 Runtime",
        "Git LFS version 3.4",
        "GitHub Desktop",
        "Zoom Outlook Plugin",
        "Adobe Acrobat Sign",
        "Node.jsx",
        "Python Launcher",
    ],
)
def test_other_programs_are_not_mistaken_for_them(name: str) -> None:
    assert not any(holes._is(k.pattern, Installed(name, "1")) for k in KNOWN if name != "Node.jsx")


@pytest.mark.parametrize(
    ("one", "other", "result"),
    [
        ("6.23", "6.23.0", 0),
        ("6.3", "6.23", -1),
        ("10.0", "9.99", 1),
        ("7.2.5 (51704)", "7.2.5", 1),
        ("", "1", -1),
    ],
)
def test_versions(one: str, other: str, result: int) -> None:
    assert compare(parts(one), parts(other)) == result


@pytest.mark.parametrize(
    ("hole", "hit", "free"),
    [
        ({"high": "2.0"}, ["1.9.9", "0.1"], ["2.0", "2.0.0", "3"]),
        ({"high": "2.0", "high_included": True}, ["2.0"], ["2.0.1"]),
        ({"low": "1.5", "high": "2.0"}, ["1.5", "1.9"], ["1.4", "2.0"]),
        ({"low": "1.5", "low_included": False, "high": "2.0"}, ["1.5.1"], ["1.5"]),
        ({"exact": "1.7"}, ["1.7", "1.7.0"], ["1.7.1", "1.6"]),
        ({"low": "3"}, ["3", "9"], ["2"]),
        ({}, ["1"], [""]),
    ],
)
def test_ranges(hole: dict[str, Any], hit: list[str], free: list[str]) -> None:
    made = Hole("CVE-0000-1", "", "", "a:b", **hole)
    assert all(map(made.hits, hit))
    assert not any(map(made.hits, free))


def test_to_which_version() -> None:
    def to(*made: dict[str, Any]) -> str:
        listed = [Hole(f"CVE-{n}", "", "", "7-zip:7-zip", **h) for n, h in enumerate(made)]
        return judge([Installed("7-Zip 1.0", "1.0")], listed, TODAY)[0].update_to

    assert to({"high": "9.2"}, {"high": "10.1"}) == "10.1"
    assert to({"high": "10.1"}, {"high": "9.2", "high_included": True}) == "10.1"
    assert to({"high": "9.2"}, {"high": "10.1", "high_included": True}) == ""
    assert to({"high": "9.2"}, {}) == ""


def test_own_ways_to_write_versions() -> None:
    java = Hole("CVE-0000-1", "", "", "oracle:jre", exact="1.8.0 update_51")
    assert judge([Installed("Java 8 Update 51 (64-bit)", "8.0.510.16")], [java], TODAY)
    assert not judge([Installed("Java 8 Update 431", "8.0.4310.10")], [java], TODAY)
    citrix = Hole("CVE-0000-1", "", "", "citrix:workspace", high="1904")
    assert judge([Installed("Citrix Workspace 1808", "18.8.0.1")], [citrix], TODAY)
    assert not judge([Installed("Citrix Workspace 2309", "23.9.0.99")], [citrix], TODAY)


def test_editions_are_kept_apart() -> None:
    listed = [
        Hole("CVE-0000-1", "", "", "mozilla:firefox", high="120.0"),
        Hole("CVE-0000-1", "", "", "mozilla:firefox", high="115.5", edition="esr"),
    ]
    assert not judge([Installed("Mozilla Firefox 115.9.0 ESR (x64)", "115.9.0")], listed, TODAY)
    assert judge([Installed("Mozilla Firefox (x64 en-US)", "115.9.0")], listed, TODAY)


def test_programs_without_updates() -> None:
    programs_ = [
        Installed("Microsoft Office Professional Plus 2021 - en-us", "16.0"),
        Installed("Microsoft Office Home and Student 2024 - en-us", "16.0"),
        Installed("Microsoft 365 - en-us", "16.0"),
        Installed("Adobe Flash Player 32 NPAPI", "32.0"),
        Installed("Java 7 Update 80", "7.0.800"),
        Installed("Java 8 Update 431", "8.0.4310"),
        Installed("Python 3.9.13 (64-bit)", "3.9.13"),
        Installed("Python 3.13.1 (64-bit)", "3.13.1"),
    ]
    told = {f.program.name.split(" ")[0] + f.program.version for f in judge(programs_, [], TODAY)}
    assert told == {"Microsoft16.0", "Adobe32.0", "Java7.0.800", "Python3.9.13"}
    assert len(judge(programs_, [], TODAY)) == 4
    assert not judge(programs_[:1], [], date(2026, 10, 1))  # not yet


# ---------------------------------------------------------------------- the database's answer


def _match(
    product: str, *, target: str = "*", sw: str = "*", version: str = "*", **more: str
) -> Any:
    criteria = f"cpe:2.3:a:{product}:{version}:*:*:*:{sw}:{target}:*:*"
    return {"vulnerable": True, "criteria": criteria, **more}


def _answer() -> dict[str, Any]:
    def entry(number: int, *nodes: list[Any]) -> dict[str, Any]:
        return {
            "cve": {
                "id": f"CVE-2026-{number}",
                "cisaVulnerabilityName": f"Hole {number}",
                "cisaExploitAdd": "2026-05-01",
                "configurations": [{"nodes": [{"cpeMatch": list(n)} for n in nodes]}],
            }
        }

    mac = {"vulnerable": False, "criteria": "cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*"}
    windows = {"vulnerable": False, "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}
    system = {"vulnerable": True, "criteria": "cpe:2.3:o:microsoft:windows_10:-:*:*:*:*:*:*:*"}
    return {
        "vulnerabilities": [
            entry(1, [_match("rarlab:winrar", versionEndExcluding="6.23")]),
            entry(2, [_match("google:chrome", versionEndExcluding="120.0")], [mac]),
            entry(3, [_match("google:chrome", versionEndExcluding="121.0")], [mac, windows]),
            entry(4, [_match("google:chrome", target="android", versionEndExcluding="122")]),
            entry(5, [_match("notepad-plus-plus:notepad\\+\\+", versionEndIncluding="8.8")]),
            entry(6, [_match("unknown:thing", versionEndExcluding="9")], [system]),
            entry(7, [_match("mozilla:firefox", sw="esr", versionStartIncluding="115")]),
            entry(8, [_match("oracle:jre", version="1.8.0")]),
        ]
    }


def test_what_is_kept_of_the_answer() -> None:
    kept = trim(_answer(), NOW)
    rows = {r["cve"][-1]: r for r in kept["holes"]}
    assert set(rows) == {"1", "3", "5", "7", "8"}
    assert kept["all"] == 8
    assert rows["5"]["product"] == "notepad-plus-plus:notepad\\+\\+"
    assert rows["5"]["high_included"] is True
    assert (rows["7"]["edition"], rows["7"]["low"]) == ("esr", "115")
    assert rows["8"]["exact"] == "1.8.0"
    with pytest.raises(ValueError, match="no list"):
        trim({"vulnerabilities": []}, NOW)


@pytest.fixture
def place(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    listed = [
        Installed("WinRAR 6.11 (64-bit)", "6.11.0"),
        Installed("Adobe Flash Player 32", "32.0"),
        Installed("Something else", "1.0"),
    ]
    monkeypatch.setattr(outdated, "_place", lambda: tmp_path / "x" / "holes.json")
    monkeypatch.setattr(programs, "read", lambda: listed)
    monkeypatch.setattr(outdated, "_fetch", lambda _start=0: json.dumps(_answer()).encode())
    return tmp_path / "x" / "holes.json"


def test_the_command(place: Path) -> None:
    result = runner.invoke(app, ["outdated"])
    assert result.exit_code == 3
    assert "Holes were not compared" in result.output
    assert "gets no updates since 2020-12-31" in result.output
    assert not place.exists()  # nothing is fetched unasked
    result = runner.invoke(app, ["outdated", "--update"])
    assert "8 holes in use" in result.output
    assert "attackers use 1 hole in this version" in result.output
    assert "update it to 6.23 or newer" in result.output
    assert "winget upgrade --id RARLab.WinRAR" in result.output
    data = json.loads(runner.invoke(app, ["outdated", "-f", "json"]).stdout)
    assert (data["programs"], data["compared"]) == (3, 1)
    assert data["found"][0]["holes"][0]["cve"] == "CVE-2026-1"
    assert [p.name for p in place.parent.iterdir()] == ["holes.json"]


def test_an_old_or_broken_list(place: Path) -> None:
    kept = trim(_answer(), datetime.now(UTC) - timedelta(days=40))
    place.parent.mkdir()
    place.write_text(json.dumps(kept), encoding="utf-8")
    assert "The list is 40 days old" in runner.invoke(app, ["outdated"]).output
    for text in ("{", '{"format": 9}', '{"format": 1, "holes": [{"x": 1}], "retrieved": "x"}'):
        place.write_text(text, encoding="utf-8")
        with pytest.raises(ListError):
            holes.load(place)
        assert runner.invoke(app, ["outdated"]).exit_code == 2


def test_a_fetch_that_fails_keeps_the_old_list(
    place: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner.invoke(app, ["outdated", "--update"])
    before = place.read_bytes()

    def fail() -> bytes:
        raise DownloadError("services.nvd.nist.gov: HTTP 503")

    monkeypatch.setattr(outdated, "_fetch", fail)
    result = runner.invoke(app, ["outdated", "--update"])
    assert result.exit_code == 2
    assert "HTTP 503" in result.output
    monkeypatch.setattr(outdated, "_fetch", lambda _start=0: b"<html>")
    assert runner.invoke(app, ["outdated", "--update"]).exit_code == 2
    assert place.read_bytes() == before


def test_nothing_found(place: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner.invoke(app, ["outdated", "--update"])
    monkeypatch.setattr(programs, "read", lambda: [Installed("WinRAR 7.13 (64-bit)", "7.13.0")])
    result = runner.invoke(app, ["outdated"])
    assert result.exit_code == 0
    assert "No program with a hole in use" in result.output


def test_what_is_asked_names_no_program() -> None:
    assert holes.SOURCE == (
        "https://services.nvd.nist.gov/rest/json/cves/2.0?hasKev&resultsPerPage=2000"
    )


def test_tests_cannot_read_this_pc() -> None:
    with pytest.raises(AssertionError, match="tests must not read this PC"):
        programs.read()
