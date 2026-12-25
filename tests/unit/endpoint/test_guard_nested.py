# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Shells inside shells: the folder a command runs in, how each shell is handed its command, and
lines that repeat themselves. Only the decision is computed; no command text is run."""

import time

import pytest

from prohori.endpoint.guard.decide import check_command
from prohori.endpoint.guard.model import Check, Verdict
from prohori.endpoint.guard.paths import Environment
from prohori.endpoint.guard.shell import Shell
from prohori.endpoint.guard.touches import TouchKind, shell_touches

HOME = "C:\\Users\\u"
ENV = Environment(
    cwd=f"{HOME}\\proj",
    home=HOME,
    variables={"TEMP": f"{HOME}\\AppData\\Local\\Temp"},
    project=f"{HOME}\\proj",
)


def _verdict(text: str, shell: Shell = Shell.BASH) -> Verdict:
    return check_command(text, shell, ENV).verdict


def _checks(text: str, shell: Shell = Shell.BASH) -> set[Check]:
    return {f.check for f in check_command(text, shell, ENV).findings}


# ---------------------------------------------------------------- the folder


@pytest.mark.parametrize(
    ("text", "shell"),
    [
        ('bash -c "cd .. && rm -rf proj"', Shell.BASH),
        ('bash -c "cd ~ && rm -rf Documents"', Shell.BASH),
        ('powershell -Command "Set-Location ..; Remove-Item -Recurse proj"', Shell.POWERSHELL),
        ('cmd /c "cd .. && rd /s /q proj"', Shell.CMD),
        ('eval "cd ~" && rm -rf Documents', Shell.BASH),
        ("(cd ~ && rm -rf Documents)", Shell.BASH),
        ("cd ~ && echo $(rm -rf Documents)", Shell.BASH),
        ("pushd ~ && pushd /tmp && popd && rm -rf Documents", Shell.BASH),
        ("Push-Location ~; Remove-Item -Recurse Documents", Shell.POWERSHELL),
    ],
)
def test_cd_is_followed_where_it_holds(text: str, shell: Shell) -> None:
    assert _verdict(text, shell) is not Verdict.ALLOW


@pytest.mark.parametrize(
    "text",
    [
        "(cd ~ && ls) && rm -rf build",
        "x=$(cd ~ && pwd); rm -rf build",
        'bash -c "cd ~ && ls" && rm -rf build',
        "pushd ~ && ls && popd && rm -rf build",
        "cd sub && rm -rf build",
        "(cd sub && make); rm -rf dist",
        "cd ~/.ssh",
    ],
)
def test_a_cd_that_has_ended_no_longer_counts(text: str) -> None:
    assert _verdict(text) is Verdict.ALLOW


def test_the_copy_is_of_the_file_in_that_folder() -> None:
    found = shell_touches('bash -c "cd sub && rm a.txt"; rm b.txt', Shell.BASH, ENV).found
    files = sorted(t.target for t in found if t.kind is TouchKind.FILE)
    assert files == [f"{ENV.cwd}\\b.txt".lower(), f"{ENV.cwd}\\sub\\a.txt".lower()]


# ---------------------------------------------------------------- what each shell is handed


@pytest.mark.parametrize(
    "text",
    [
        'bash -o pipefail -c "git push --force"',
        'bash -euo pipefail -c "git push --force"',
        'bash --rcfile x -c "git push --force"',
        'bash -c -x "git push --force"',
        'sh -e -c -- "git push --force"',
        'cmd //c "git push --force"',
        "taskkill //F //IM MsMpEng.exe",
        "wsl bash -c 'git push --force'",
        'cmd /c bash -c "git push --force"',
        'powershell /c "git push --force"',
        'powershell /NoProfile /Command "git push --force"',
    ],
)
def test_the_command_a_shell_is_handed_is_read(text: str) -> None:
    assert _verdict(text) is Verdict.DENY


def test_a_path_with_two_slashes_stays_a_path() -> None:
    assert _verdict("robocopy //server/share build") is Verdict.ALLOW
    assert _verdict('cmd //c "dir //server/share"') is Verdict.ALLOW


# ---------------------------------------------------------------- the same thing over and over


@pytest.mark.parametrize(
    "text",
    [
        "alias a='" + "x;" * 300 + "'" + "\na" * 300,
        "alias a='bash -c \"" + "x;" * 300 + "\"'" + "\na" * 300,
        "v='x #" + "y" * 20_000 + "'" + "\n$v" * 1000,
        "echo '" + "x;" * 300 + "' > t.sh" + "\nbash t.sh" * 300,
        "(" * 20_000 + "ls" + ")" * 20_000,
    ],
    ids=["alias", "nested shell", "long value", "script", "parentheses"],
)
def test_a_line_that_repeats_itself_is_quick(text: str) -> None:
    started = time.monotonic()
    check_command(text + "\ngit push --force", Shell.BASH, ENV)
    assert time.monotonic() - started < 10
    assert _verdict(text + "\ngit push --force") is Verdict.DENY


def test_what_is_not_read_is_asked_about() -> None:
    text = "alias a='" + "x;" * 300 + "'" + "\na" * 300
    assert Check.HIDDEN in _checks(text)


@pytest.mark.parametrize("wrapper", ["nohup ", "env ", "nice ", "command "])
def test_many_wrappers_hide_nothing(wrapper: str) -> None:
    assert _verdict(wrapper * 2000 + "git push --force") is Verdict.DENY


def test_wrappers_that_take_turns_are_asked_about() -> None:
    assert _verdict("nohup sudo " * 500 + "ls") is Verdict.DENY
    assert Check.HIDDEN in _checks("xargs " * 500 + "ls")
