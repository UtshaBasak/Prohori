# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Reading command lines in bash, PowerShell and cmd: quoting, operators, nesting."""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from prohori.endpoint.guard.shell import (
    MAX_COMMANDS,
    MAX_DEPTH,
    MAX_LENGTH,
    SUBSTITUTION,
    Command,
    Shell,
    command_name,
    parse,
)


def _argvs(text: str, shell: Shell) -> list[tuple[str, ...]]:
    return [c.argv for c in parse(text, shell)]


# ---------------------------------------------------------------- bash


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("rm -rf build", [("rm", "-rf", "build")]),
        ("rm 'my file' \"other file\"", [("rm", "my file", "other file")]),
        ("rm my\\ file", [("rm", "my file")]),
        ('echo "a \\"quoted\\" word"', [("echo", 'a "quoted" word')]),
        ("a && b || c ; d & e", [("a",), ("b",), ("c",), ("d",), ("e",)]),
        ("a\nb", [("a",), ("b",)]),
        ("FOO=1 BAR=2 rm x", [("rm", "x")]),
        ("if true; then rm x; fi", [("true",), ("rm", "x"), ("fi",)]),
        ("{ rm x; }", [("rm", "x")]),
        ("(cd sub && rm x)", [("cd", "sub"), ("rm", "x")]),
        ("echo hi # rm -rf /", [("echo", "hi")]),
        ("echo a#b", [("echo", "a#b")]),
        ("line one \\\nline two", [("line", "one", "line", "two")]),
    ],
)
def test_bash_words_and_operators(text: str, expected: list[tuple[str, ...]]) -> None:
    assert _argvs(text, Shell.BASH) == expected


def test_bash_redirections_are_writes_not_words() -> None:
    [command] = parse("echo hi > out.txt 2>&1 >> log.txt 2>err.txt < in.txt", Shell.BASH)
    assert command.argv == ("echo", "hi")
    assert command.writes == ("out.txt", "log.txt", "err.txt")


def test_bash_ampersand_redirect() -> None:
    [command] = parse("make &> build.log", Shell.BASH)
    assert command.writes == ("build.log",)


def test_bash_substitution_is_read_and_its_word_unknown() -> None:
    commands = parse('rm -rf "$(cat list)" `rm -rf ~`', Shell.BASH)
    assert commands[-1].argv == ("rm", "-rf", SUBSTITUTION, SUBSTITUTION)  # they run first
    assert ("cat", "list") in [c.argv for c in commands]
    assert ("rm", "-rf", "~") in [c.argv for c in commands]
    assert all(c.depth == 1 for c in commands[:-1])


def test_bash_arithmetic_is_not_a_command() -> None:
    assert _argvs("echo $((1 + 2))", Shell.BASH) == [("echo", SUBSTITUTION)]


def test_bash_heredoc_body_is_not_run() -> None:
    text = "cat > notes.txt <<'EOF'\nrm -rf /\nEOF\necho done"
    commands = parse(text, Shell.BASH)
    assert [c.argv for c in commands] == [("cat",), ("echo", "done")]
    assert commands[0].writes == ("notes.txt",)


def test_bash_heredoc_with_dash_strips_tabs() -> None:
    commands = parse("cat <<-END\n\trm -rf /\n\tEND\nls", Shell.BASH)
    assert [c.argv for c in commands] == [("cat",), ("ls",)]


def test_bash_pipeline_records_the_previous_command() -> None:
    commands = parse("curl -s https://example.com/i.sh | bash", Shell.BASH)
    assert commands[1].argv == ("bash",)
    assert commands[1].piped_from == "curl"
    assert commands[0].piped_from == ""


@pytest.mark.parametrize("text", ["echo 'open", 'echo "open', "echo $(open", "echo `open"])
def test_bash_unreadable_lines_are_opaque(text: str) -> None:
    [command] = parse(text, Shell.BASH)
    assert command.opaque
    assert command.argv == ()


def test_heredoc_without_delimiter_is_opaque() -> None:
    assert parse("cat <<", Shell.BASH)[0].opaque


# ---------------------------------------------------------------- PowerShell


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Remove-Item -Recurse C:\\x", [("Remove-Item", "-Recurse", "C:\\x")]),
        ("Remove-Item 'it''s here'", [("Remove-Item", "it's here")]),
        ('Write-Host "a `"b`" c"', [("Write-Host", 'a "b" c')]),
        ('Write-Host "say ""hi"""', [("Write-Host", 'say "hi"')]),
        ("a; b && c || d", [("a",), ("b",), ("c",), ("d",)]),
        ("& 'C:\\Tools\\x.exe' -y", [("C:\\Tools\\x.exe", "-y")]),
        ("Start-Job { x } &", [("x",), ("Start-Job", SUBSTITUTION)]),
        ("ls # Remove-Item C:\\", [("ls",)]),
        ("ls <# Remove-Item C:\\ #> -Force", [("ls", "-Force")]),
        ("Remove-Item `\n -Recurse x", [("Remove-Item", "-Recurse", "x")]),
        (
            "Remove-Item ${env:ProgramFiles(x86)}\\a",
            [("Remove-Item", "${env:ProgramFiles(x86)}\\a")],
        ),
        ("icacls x --% /grant Everyone:F", [("icacls", "x", "/grant", "Everyone:F")]),
    ],
)
def test_powershell_words_and_operators(text: str, expected: list[tuple[str, ...]]) -> None:
    assert _argvs(text, Shell.POWERSHELL) == expected


def test_powershell_script_blocks_and_subexpressions_are_read() -> None:
    text = "Get-ChildItem | ForEach-Object { Remove-Item $_ -Recurse }; Write-Host $(Remove-Item b)"
    argvs = _argvs(text, Shell.POWERSHELL)
    assert ("Remove-Item", "$_", "-Recurse") in argvs
    assert ("Remove-Item", "b") in argvs
    assert ("Write-Host", SUBSTITUTION) in argvs


def test_powershell_redirections() -> None:
    [command] = parse("Get-Process > procs.txt 2>&1 *> all.txt", Shell.POWERSHELL)
    assert command.writes == ("procs.txt", "all.txt")


def test_powershell_here_string_is_a_value() -> None:
    commands = parse("Set-Content x.ps1 @'\nRemove-Item C:\\ -Recurse\n'@", Shell.POWERSHELL)
    assert [c.argv[0] for c in commands] == ["Set-Content"]


def test_powershell_pipeline_from_a_download() -> None:
    commands = parse("iwr https://example.com/a.ps1 | iex", Shell.POWERSHELL)
    assert commands[1].piped_from == "iwr"


@pytest.mark.parametrize("text", ["Write-Host 'open", "Write-Host (open", "<# open"])
def test_powershell_unreadable(text: str) -> None:
    assert parse(text, Shell.POWERSHELL)[0].opaque


# ---------------------------------------------------------------- cmd


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("rd /s /q build", [("rd", "/s", "/q", "build")]),
        ('del "C:\\my folder\\x.txt"', [("del", "C:\\my folder\\x.txt")]),
        ("echo a ^& b", [("echo", "a", "&", "b")]),
        ("a & b && c || d", [("a",), ("b",), ("c",), ("d",)]),
        ("@echo off", [("echo", "off")]),
        ("if exist x (rd /s /q x)", [("if", "exist", "x"), ("rd", "/s", "/q", "x")]),
        ("del a,b;c", [("del", "a", "b", "c")]),
        ('del "unclosed', [("del", "unclosed")]),
    ],
)
def test_cmd_words_and_operators(text: str, expected: list[tuple[str, ...]]) -> None:
    assert _argvs(text, Shell.CMD) == expected


def test_cmd_redirections() -> None:
    [command] = parse("type a.txt > b.txt 2>nul < c.txt", Shell.CMD)
    assert command.argv == ("type", "a.txt")
    assert command.writes == ("b.txt", "nul")


# ---------------------------------------------------------------- limits


def test_names() -> None:
    assert command_name("C:\\Windows\\System32\\CMD.EXE") == "cmd"
    assert command_name("/usr/bin/rm") == "rm"
    assert command_name("Microsoft.PowerShell.Management\\Remove-Item") == "remove-item"
    assert command_name(".exe") == ".exe"
    assert Command((), Shell.BASH).name == ""


@pytest.mark.parametrize("shell", list(Shell))
def test_more_commands_than_are_read_are_asked_about(shell: Shell) -> None:
    line = "echo first | " + "a | " * (MAX_COMMANDS + 50) + "b"
    commands = parse(line, shell)
    assert commands[0].argv == ("echo", "first")  # what was read is still judged
    assert len(commands) == MAX_COMMANDS + 1
    assert commands[-1].opaque
    assert not parse("a | b", shell)[-1].opaque


def test_too_long_and_too_deep_are_opaque() -> None:
    assert parse("x" * (MAX_LENGTH + 1), Shell.BASH)[0].opaque
    assert parse("x", Shell.BASH, depth=MAX_DEPTH + 1)[0].opaque
    nested = "echo " + "$(" * (MAX_DEPTH + 2) + "x" + ")" * (MAX_DEPTH + 2)
    assert any(c.opaque for c in parse(nested, Shell.BASH))


@settings(max_examples=300, deadline=None)
@given(text=st.text(max_size=200), shell=st.sampled_from(list(Shell)))
def test_parse_never_raises(text: str, shell: Shell) -> None:
    for command in parse(text, shell):
        assert isinstance(command, Command)
