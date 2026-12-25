# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Names of files, folders and arguments are data, whatever is in them (ADR-0190)."""

import json
import os
import shutil
import stat
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.checkup import filtered_dns
from prohori.endpoint.checkup.folders import valid_folder
from prohori.endpoint.guard.settings import McpRule
from prohori.endpoint.guard.shell import Shell, parse
from prohori.endpoint.guard.staging import Plan, command_for
from prohori.endpoint.mcp import allow
from prohori.endpoint.mcp.config import wrap_file
from prohori.endpoint.pwsh import quoted
from prohori.team.bundle import Names, TeamKey

ODD = "it\u2019s (Write-Output more) \u2018x\u201a \u201bend"


@pytest.mark.parametrize("word", [ODD, "plain", "it's", "\u2019", "a\u201cb"])
def test_a_quoted_word_is_one_word_to_our_own_reader(word: str) -> None:
    (command,) = parse(f"Remove-Item {quoted(word)}", Shell.POWERSHELL)
    assert command.argv == ("Remove-Item", word)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell")
def test_a_quoted_word_is_one_word_to_powershell(tmp_path: Path) -> None:
    script = tmp_path / "say.ps1"
    words = f"ConvertTo-Json -Compress @({quoted(ODD)}, {quoted('two')})"
    script.write_text(words, encoding="utf-8-sig")
    program = shutil.which("powershell")
    assert program is not None
    said = subprocess.run(  # noqa: S603 - it only prints the two words
        [program, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)],
        capture_output=True,
        check=True,
        timeout=60,
    ).stdout.decode("ascii", "replace")
    found = json.loads(said)
    assert len(found) == 2
    assert found[1] == "two"
    assert "Write-Output" in found[0]


def test_what_the_guard_writes_for_a_staged_delete_stays_one_command() -> None:
    line = command_for(
        Plan((f"C:\\repo\\{ODD}.log",), recursive=False), Shell.POWERSHELL, "py", "s"
    )
    (command,) = parse(line, Shell.POWERSHELL)
    assert command.argv[-1] == f"C:\\repo\\{ODD}.log"


def test_a_folder_with_such_a_quote_is_not_offered() -> None:
    assert valid_folder("D:\\Work")
    assert not valid_folder(f"D:\\{ODD}")


def test_the_reader_takes_long_dashes_and_typographic_quotes_as_powershell_does() -> None:
    (command,) = parse("Remove-Item \u2013Recurse \u201cC:\\a b\u201d", Shell.POWERSHELL)
    assert command.argv == ("Remove-Item", "-Recurse", "C:\\a b")
    (kept,) = parse("Get-Item a\u2013b.txt", Shell.POWERSHELL)
    assert kept.argv == ("Get-Item", "a\u2013b.txt")


# ---------------------------------------------------------------- MCP


RULE = McpRule(server="files", tool="*", paths=("/work",), hosts=("good.example",))


@pytest.mark.parametrize(
    "arguments",
    [
        {"filler": ["x"] * 9000, "path": "/etc/shadow"},
        {"url": "https://bad.example\\@good.example/x"},
    ],
)
def test_nothing_passes_an_allow_list_unseen(arguments: dict[str, Any]) -> None:
    assert allow.refusal([RULE], "files", "read", arguments, "/work") is not None


def test_a_deeply_hidden_path_is_refused_and_an_ordinary_call_is_not() -> None:
    deep: Any = {"path": "/etc/shadow"}
    for _ in range(30):
        deep = {"a": deep}
    assert allow.refusal([RULE], "files", "read", deep, "/work") is not None
    fine = {"path": "/work/a.txt", "url": "https://good.example/x", "list": ["x"] * 500}
    assert allow.refusal([RULE], "files", "read", fine, "/work") is None


@pytest.mark.skipif(os.name == "nt", reason="rights of files on Linux and macOS")
def test_wrapping_keeps_the_rights_of_the_settings(tmp_path: Path) -> None:
    file = tmp_path / "settings.json"
    file.write_text('{"mcpServers": {"notes": {"command": "node", "args": ["n.js"]}}}')
    file.chmod(0o600)
    wrap_file(file, sys.executable, write=True)
    assert stat.S_IMODE(file.stat().st_mode) == 0o600


# ---------------------------------------------------------------- team files and fixes


def test_names_in_findings_and_logs_are_replaced() -> None:
    names = Names(TeamKey(b"k" * 32))
    names.learn_texts([{"why": "C:\\Users\\Rina Akter\\AppData\\x could not be read"}])
    changed = names.replacer()("C:\\Users\\Rina Akter\\Documents and rina akter")
    assert "Rina" not in changed
    assert "Akter" not in changed
    assert "akter" not in changed


def test_the_undo_of_the_filtered_names_looks_at_each_adapter() -> None:
    def row(*servers: str, flags: int = 0) -> dict[str, Any]:
        return {
            "v4": {"servers": list(servers), "doh": {s: {"flags": flags} for s in servers}},
            "v6": None,
        }

    before = {"one": row("192.0.2.1"), "two": row("192.0.2.2"), "gone": row("192.0.2.3")}
    ours = row(*filtered_dns.SERVERS4, flags=filtered_dns._KNOWN)
    now = {"one": ours, "two": row("198.51.100.7"), "new": row("203.0.113.1")}
    assert filtered_dns.still_ours(now, before) == {"one": before["one"]}
    assert filtered_dns.still_ours({}, before) == {}
    assert datetime.now(UTC)
