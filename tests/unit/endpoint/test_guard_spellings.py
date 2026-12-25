# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Other spellings of the same command in bash, PowerShell, cmd and Python. Only the decision is
computed; no command text is run."""

import pytest

from prohori.endpoint.guard.decide import check_command
from prohori.endpoint.guard.model import Verdict
from prohori.endpoint.guard.paths import Environment
from prohori.endpoint.guard.shell import Shell

HOME = "C:\\Users\\u"
ENV = Environment(
    cwd=f"{HOME}\\proj",
    home=HOME,
    variables={"TEMP": f"{HOME}\\AppData\\Local\\Temp"},
    project=f"{HOME}\\proj",
)
B, P, C = Shell.BASH, Shell.POWERSHELL, Shell.CMD


def _verdict(text: str, shell: Shell) -> Verdict:
    return check_command(text, shell, ENV).verdict


@pytest.mark.parametrize(
    ("text", "shell"),
    [
        # redirections
        ("echo x >& ~/.ssh/authorized_keys", B),
        ("sort < ~/.ssh/id_rsa", B),
        ("cd sub > ~/.ssh/authorized_keys", B),
        ("sort < %USERPROFILE%\\.ssh\\id_rsa", C),
        # cmd
        ("rd/s/q %USERPROFILE%\\Documents", C),
        ("if exist x rd /s /q %USERPROFILE%\\Documents", C),
        ("if not exist x ( echo ) else rd /s /q %USERPROFILE%\\Documents", C),
        ('if /i "%a%"=="b" rd /s /q %USERPROFILE%\\Documents', C),
        ("for %i in (a b) do rd /s /q %USERPROFILE%\\Documents", C),
        # PowerShell
        ("Remove-Item -Recurse -PSPath $env:USERPROFILE\\Documents", P),
        ("Remove-Item -Recurse -LP $env:USERPROFILE\\Documents", P),
        (". Remove-Item -Recurse $env:USERPROFILE\\Documents", P),
        ("$x=Remove-Item -Recurse $env:USERPROFILE\\Documents", P),
        ("$x = Remove-Item -Recurse $env:USERPROFILE\\Documents", P),
        ("Remove-Item -Recurse $env:USERPROFILE\\Documents -WhatIf:$null", P),
        ("Remove-Item -Recurse $env:USERPROFILE\\Documents -WhatIf:$w", P),
        ("Remove-Item -Recurse `\r\n $env:USERPROFILE\\Documents", P),
        ("Stop-Service Spooler,WinDefend", P),
        ("Stop-Process Spooler,MsMpEng", P),
        ("Start-Process git -Args 'push --force'", P),
        # bash
        ("$'git' push --force", B),
        ("echo $'it\\'s' && git push --force", B),
        ("time -p git push --force", B),
        ("env -S 'git push --force'", B),
        ("env --split-string='git push --force'", B),
        ("function f { git push --force; }; f", B),
        # Python
        ("python3.12 -m prohori guard resume", B),
        ("python -P -m prohori guard resume", B),
        ("py -3 -m prohori guard resume", B),
        ("python -X utf8 -m prohori guard resume", B),
    ],
)
def test_another_spelling_is_still_seen(text: str, shell: Shell) -> None:
    assert _verdict(text, shell) is not Verdict.ALLOW


@pytest.mark.parametrize(
    "text",
    [
        'python3.12 -c "import shutil; shutil.rmtree(x)"',
        'python -Bc "import shutil; shutil.rmtree(x)"',
        'python -X utf8 -c "import shutil; shutil.rmtree(x)"',
        'python -c"import shutil; shutil.rmtree(x)"',
    ],
)
def test_python_inline_code_is_read(text: str) -> None:
    assert _verdict(text, B) is Verdict.ASK


@pytest.mark.parametrize(
    ("text", "shell"),
    [
        ("make 2>&1 >&2", B),
        ("wc -l < notes.txt", B),
        ("cat >&- ; exec 3>&1", B),
        ("if exist build rd /s /q build", C),
        ("for %i in (*.txt) do type %i", C),
        ("Remove-Item -Recurse $env:USERPROFILE\\Documents -WhatIf", P),
        ("Remove-Item -Recurse $env:USERPROFILE\\Documents -WhatIf:$true", P),
        ("$task = 'format'", P),
        ("$x = Get-Content notes.txt", P),
        ("python -X utf8 script.py -c anything", B),
        ("python -m pytest -c pyproject.toml", B),
        ("time -p make", B),
    ],
)
def test_ordinary_work_stays_allowed(text: str, shell: Shell) -> None:
    assert _verdict(text, shell) is Verdict.ALLOW
