# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The places where attackers hide (step 60b), with made-up entries: this PC is not read."""

import json
import sys

import pytest
from typer.testing import CliRunner

from prohori.cli import app, check_pc
from prohori.cli.exit_codes import ExitCode
from prohori.endpoint.lookback.places import Autostart, Place, Places, judge, program_of
from prohori.endpoint.os.provenance import Signature
from tests.unit.endpoint.test_lookback_logs import FakeHistory

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})
POWERSHELL = '"C:\\WINDOWS\\system32\\WindowsPowerShell\\v1.0\\powershell.exe"'
SMB_TASK = (
    f"{POWERSHELL} -ExecutionPolicy Unrestricted -NonInteractive -NoProfile -WindowStyle Hidden "
    '"& C:\\WINDOWS\\system32\\WindowsPowerShell\\v1.0\\Modules\\SmbShare\\DisableUnusedSmb1.ps1"'
)


def signature(path: str) -> Signature:
    return Signature.VALID if "signed" in path.lower() else Signature.NONE


def kinds(*commands: str, **more: object) -> list[str]:
    entries = [Autostart(Place.TASK, f"entry{n}", c) for n, c in enumerate(commands)]
    return [f.kind for f in judge(Places(entries, **more), signature)]  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "command",
    [
        "C:\\Windows\\system32\\svchost.exe -k netsvcs -p",
        '"C:\\Program Files\\Example\\tool.exe" --start',
        "C:\\Program Files\\Example App\\tool.exe --start",
        '"C:\\Users\\me\\AppData\\Local\\Signed\\app.exe" --hidden',
        "C:\\ProgramData\\Vendor\\signed.exe",
        "C:\\Windows\\system32\\rundll32.exe C:\\Windows\\system32\\example.dll,Run",
        SMB_TASK,  # Windows' own, on every PC
        "",
    ],
)
def test_ordinary_entries_are_left_alone(command: str) -> None:
    assert kinds(command) == []


@pytest.mark.parametrize(
    "command",
    [
        f"{POWERSHELL} -enc {'QQBBAEEA' * 6}",
        f"{POWERSHELL} -WindowStyle Hidden -Command Do-Something",
        f'{POWERSHELL} -w hidden -File "C:\\Users\\me\\AppData\\Local\\x.ps1"',
        "C:\\Windows\\System32\\wscript.exe C:\\ProgramData\\x.vbs",
        "C:\\Windows\\System32\\rundll32.exe C:\\Users\\Public\\x.dll,Run",
        "mshta https://example.com/x",
        '"C:\\Users\\me\\AppData\\Roaming\\start.vbs"',
    ],
)
def test_hidden_commands_and_scripts(command: str) -> None:
    assert kinds(command) == ["hidden-autostart"]


def test_an_unsigned_program_where_anybody_may_write() -> None:
    assert kinds("C:\\ProgramData\\x\\y.exe -s") == ["unsigned-autostart"]
    assert kinds('"C:\\Users\\me\\AppData\\Local\\some tool\\y.exe"') == ["unsigned-autostart"]
    (found,) = judge(
        Places([Autostart(Place.RUN_KEY, "Tool", "C:\\ProgramData\\y.exe")] * 7), signature
    )
    assert (found.count, len(found.examples)) == (7, 5)
    assert found.examples[0] == "Tool (at sign-in): C:\\ProgramData\\y.exe"


def test_ways_back_in() -> None:
    assert kinds(remote_desktop=True) == ["remote-desktop"]
    assert kinds(remote_desktop=False, exclusions=[], hosts="") == []
    assert kinds(exclusions=["C:\\x"]) == ["defender-exclusions"]


def test_the_hosts_file() -> None:
    honest = """# a comment
127.0.0.1 localhost
0.0.0.0 ads.google.com   # an ad blocker
192.0.2.5 server.home.example
not an address
192.0.2.6
"""
    assert kinds(hosts=honest) == []
    moved = "192.0.2.9 www.paypal.com\n0.0.0.0 definitionupdates.microsoft.com\n"
    (found,) = judge(Places(hosts=moved), signature)
    assert found.examples == (
        "www.paypal.com -> 192.0.2.9",
        "definitionupdates.microsoft.com -> 0.0.0.0",
    )


@pytest.mark.parametrize(
    ("command", "program"),
    [
        ('"C:\\a b\\c.exe" -x', "C:\\a b\\c.exe"),
        ("C:\\a b\\c.exe -x y.exe", "C:\\a b\\c.exe"),
        ("tool -x", "tool"),
        ("C:\\a b\\c.exe, -x", "C:\\a b\\c.exe"),
        (".exe y", ".exe"),
        ("a" * 200_000, "a" * 200_000),
        ("  ", ""),
    ],
)
def test_the_program_of_a_command(command: str, program: str) -> None:
    assert program_of(command) == program


def test_the_command_tells_them_together(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(check_pc, "open_history", FakeHistory)
    places = Places(remote_desktop=True, not_read={"Defender's exclusions": "no rights"})
    monkeypatch.setattr(check_pc, "read_places", lambda: places)
    shown = runner.invoke(app, ["check-pc"])
    assert shown.exit_code == ExitCode.ALERTS_FOUND, shown.output
    assert "  - Remote Desktop is on\n" in shown.output
    assert "Defender's exclusions: no rights" in shown.output
    assert "Hosts file: looked at" in shown.output
    data = json.loads(runner.invoke(app, ["check-pc", "-f", "json"]).stdout)
    assert data["findings"][0]["first"] is None
    assert data["places"]["Services"] == "looked at"


if sys.platform == "win32":
    import winreg

    from prohori.endpoint.lookback import places_windows

    TASKS = """<Tasks>
<!-- \\Example\\Updater -->
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Settings><Enabled>true</Enabled></Settings>
  <Actions><Exec><Command>"%SystemRoot%\\tool.exe"</Command>
    <Arguments>-a &quot;b &amp; c&quot;</Arguments></Exec></Actions>
</Task>
<!-- \\Off -->
<Task version="1.2" xmlns="x">
  <Settings><Enabled>false</Enabled></Settings>
  <Actions><Exec><Command>off.exe</Command></Exec></Actions>
</Task>
<!-- \\Com -->
<Task version="1.2" xmlns="x">
  <Actions><ComHandler><ClassId>{1}</ClassId></ComHandler></Actions>
</Task>
</Tasks>"""

    def test_scheduled_tasks_are_read_from_xml(monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SystemRoot", "C:\\Windows")
        (task,) = places_windows.tasks_in(TASKS)
        assert task == Autostart(
            Place.TASK,
            "Updater",
            '"C:\\Windows\\tool.exe" -a "b & c"',
            "C:\\Windows\\System32\\Tasks\\Example\\Updater",
        )

    @pytest.mark.parametrize(
        ("triggers", "waits_for"),
        [
            (
                "<TimeTrigger><StartBoundary>2027-01-01T00:00:00</StartBoundary></TimeTrigger>",
                "once",
            ),
            ("<TimeTrigger><Repetition><Interval>PT1H</Interval></Repetition></TimeTrigger>", ""),
            ("<IdleTrigger />", "idle"),
            ("<LogonTrigger />", ""),
        ],
    )
    def test_a_task_tells_what_it_waits_for(triggers: str, waits_for: str) -> None:
        text = TASKS.replace("  <Settings>", f"  <Triggers>{triggers}</Triggers>\n  <Settings>", 1)
        (task,) = places_windows.tasks_in(text)
        assert task.trigger == waits_for

    @pytest.fixture
    def fake_registry(monkeypatch: pytest.MonkeyPatch) -> dict[str, list[tuple[str, object]]]:
        """Values by the end of a key's path; no test reads this PC's registry."""
        made: dict[str, list[tuple[str, object]]] = {}

        def values(_hive: int, path: str) -> list[tuple[str, object]]:
            return next((v for k, v in made.items() if path.endswith(k)), [])

        class Key:
            def __enter__(self) -> "Key":
                return self

            def __exit__(self, *_error: object) -> None:
                return None

        monkeypatch.setattr(places_windows, "_values", values)
        monkeypatch.setattr(winreg, "OpenKey", lambda *_a: Key())
        monkeypatch.setattr(winreg, "QueryInfoKey", lambda _k: (1, 0, 0))
        monkeypatch.setattr(winreg, "EnumKey", lambda _k, _i: "one")
        return made

    def test_browsing_settings_are_read(
        fake_registry: dict[str, list[tuple[str, object]]],
    ) -> None:
        assert list(places_windows._browsing("S-1")) == []
        fake_registry["Internet Settings"] = [
            ("ProxyEnable", 1),
            ("ProxyServer", "192.0.2.7:8080"),
            ("AutoConfigURL", "http://a.example/p.pac"),
        ]
        fake_registry["Interfaces\\one"] = [("NameServer", "192.0.2.53"), ("DhcpNameServer", "x")]
        fake_registry["Google\\Chrome"] = [("HomepageLocation", "http://b.example")]
        fake_registry["Chrome\\ExtensionInstallForcelist"] = [("1", "abc;http://c.example")]
        found = {e.name: e.command for e in places_windows._browsing("S-1")}
        assert found == {
            "proxy": "192.0.2.7:8080",
            "proxy script": "http://a.example/p.pac",
            "DNS servers one": "192.0.2.53",
            "Chrome policy HomepageLocation": "http://b.example",
            "Chrome policy ExtensionInstallForcelist: abc;http://c.example": "abc;http://c.example",
        }

    def test_replaced_programs_are_read(
        fake_registry: dict[str, list[tuple[str, object]]],
    ) -> None:
        usual = [("Shell", "explorer.exe"), ("Userinit", "C:\\Windows\\system32\\userinit.exe,")]
        fake_registry["Winlogon"] = list(usual)
        assert [*places_windows._logon(), *places_windows._in_front()] == []
        fake_registry["Winlogon"] = [("Shell", "x.exe"), ("Userinit", "userinit.exe,y.exe")]
        fake_registry["Options\\one"] = [("Debugger", "cmd.exe")]
        found = [*places_windows._logon(), *places_windows._in_front()]
        assert [(e.place, e.name, e.command) for e in found] == [
            (Place.WINLOGON, "Shell", "x.exe"),
            (Place.WINLOGON, "Userinit", "userinit.exe,y.exe"),
            (Place.DEBUGGER, "one", "cmd.exe"),
        ]

    def test_the_users_own_variables_are_replaced() -> None:
        home = "C:\\Users\\me"
        assert (
            places_windows._expand("%AppData%\\a.exe", home) == f"{home}\\AppData\\Roaming\\a.exe"
        )

    def test_tests_cannot_read_the_pc() -> None:
        with pytest.raises(AssertionError, match="made-up"):
            places_windows.read()


@pytest.fixture(autouse=True)
def _on_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    """These are about Windows, wherever the tests run; Linux has its own."""
    monkeypatch.setattr("prohori.cli.check_pc.on_linux", lambda: False)
