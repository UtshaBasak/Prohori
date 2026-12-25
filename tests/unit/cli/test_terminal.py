# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""A command without any input does not wait for somebody to type."""

import io
import os
import subprocess
import sys
from pathlib import Path

import pytest

from prohori.cli.app import main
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


def test_a_folder_the_user_may_not_read_is_left(monkeypatch: pytest.MonkeyPatch) -> None:
    """``sudo -u somebody`` can start a command where that user may not read; the library for
    tables ended the program there, before it could answer."""

    def refuse(_cls: type[Path]) -> Path:
        raise PermissionError

    went: list[object] = []
    monkeypatch.setattr(Path, "cwd", classmethod(refuse))
    monkeypatch.setattr(os, "chdir", went.append)
    monkeypatch.setitem(main.__globals__, "app", lambda **_options: None)
    main()
    assert went == [Path(sys.executable).anchor]


def test_nobody_reads_the_output_any_more(monkeypatch: pytest.MonkeyPatch) -> None:
    """``prohori rules list | head`` on Windows: the pipe is closed, and that is no crash."""

    class Closed(io.StringIO):
        def flush(self) -> None:
            raise OSError(22, "Invalid argument")

    def app(**_options: object) -> None:
        raise OSError(22, "Invalid argument")

    monkeypatch.setitem(main.__globals__, "app", app)
    monkeypatch.setattr(sys, "stderr", io.StringIO())
    monkeypatch.setattr(sys, "stdout", io.StringIO())
    with pytest.raises(OSError, match="Invalid argument"):  # any other fault is still told
        main()
    monkeypatch.setattr(sys, "stdout", Closed())
    with pytest.raises(SystemExit) as ended:
        main()
    sys.stdout.close()
    assert ended.value.code == 1
