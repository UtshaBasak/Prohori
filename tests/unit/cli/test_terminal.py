# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""A command without any input does not wait for somebody to type."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from prohori.cli.terminal import asks_somebody

CHECK = "from prohori.cli.terminal import asks_somebody; print(asks_somebody())"


class Stream:
    def __init__(self, terminal: bool) -> None:
        self.terminal = terminal

    def isatty(self) -> bool:
        return self.terminal


def test_a_stand_in_is_believed() -> None:
    assert asks_somebody(Stream(True))
    assert not asks_somebody(Stream(False))


def test_the_empty_device_and_a_pipe_are_nobody() -> None:
    places = [str(Path(__file__).parents[3] / "src"), *filter(None, [os.environ.get("PYTHONPATH")])]
    for given in ({"stdin": subprocess.DEVNULL}, {"input": ""}):
        done = subprocess.run(  # noqa: S603 - this Python
            [sys.executable, "-c", CHECK],
            capture_output=True,
            text=True,
            check=True,
            timeout=60,
            env={**os.environ, "PYTHONPATH": os.pathsep.join(places)},
            **given,
        )
        assert done.stdout.strip() == "False", given


@pytest.mark.skipif(sys.platform == "win32", reason="Windows keeps the folder of a program")
def test_a_command_started_in_a_folder_that_is_gone_answers(tmp_path: Path) -> None:
    """A service manager or ``sudo -u`` can start it where the user may not read."""
    gone = tmp_path / "gone"
    gone.mkdir()
    places = [str(Path(__file__).parents[3] / "src"), *filter(None, [os.environ.get("PYTHONPATH")])]
    done = subprocess.run(
        ["/bin/sh", "-c", 'rmdir "$PWD"; exec "$0" -m prohori rules list', sys.executable],
        cwd=gone,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
        env={**os.environ, "PYTHONPATH": os.pathsep.join(places)},
    )
    assert done.returncode == 0, done.stderr
    assert "PRH-AUTH-001" in done.stdout
