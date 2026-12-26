# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Lines the guard read wrongly: honest work it stopped, and spellings it let by. Only the
decision is computed; no command text is run."""

import time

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


def _verdict(text: str, shell: Shell = B) -> Verdict:
    return check_command(text, shell, ENV).verdict


# ---------------------------------------------------------------- honest work


@pytest.mark.parametrize(
    "text",
    [
        "git commit -m \"$(cat <<'EOF'\nfix: don't stop honest work\n\nit's fine :)\nEOF\n)\"",
        'git commit -m "$(cat <<-END\n\tan \' and a ( more\n\tEND\n)"',
        'echo "$(printf "a \\" b")"',
        "echo $((1<<n))\necho done",
        'git commit -m"new thing"',
        'git commit -am"rename x"',
        'git commit -m "--no-verify is not used"',
        "git merge -m'no news' topic",
        "poetry run format",
        "uv run format",
        "uv run format src --check",
        "echo done > /dev/tty",
    ],
)
def test_honest_work_is_not_stopped(text: str) -> None:
    assert _verdict(text) is Verdict.ALLOW


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('git commit -n -m "x"', Verdict.ASK),
        ('git commit -nm"x"', Verdict.ASK),
        ("git commit -anm x", Verdict.ASK),
        ('git commit --message "x" --no-verify', Verdict.ASK),
        ("uv run format C:", Verdict.DENY),
        ("poetry run format /q D:", Verdict.DENY),
        ("format C:", Verdict.DENY),
        ('x="$(cat <<EOF\ntext\nEOF\n)"; git push --force', Verdict.DENY),
    ],
)
def test_what_looks_like_it_is_still_stopped(text: str, expected: Verdict) -> None:
    assert _verdict(text) is expected


def test_many_starts_of_here_documents_are_quick() -> None:
    text = 'echo "$(' + "".join(f"<<a{n} \n" for n in range(6000)) + ')"'
    started = time.monotonic()
    _verdict(text)
    assert time.monotonic() - started < 10
