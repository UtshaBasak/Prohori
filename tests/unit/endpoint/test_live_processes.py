# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The list of processes when the system gives an old number to a new program.

psutil keeps what it learned about a number until the number is gone, and does not look whether it
belongs to somebody else by now (since 6.0). A list taken from there names the program that ended
long ago, and the new one is missing: from the tree of an agent that is to be frozen, for example.
"""

import subprocess
import sys
from collections.abc import Iterator
from typing import Any

import psutil
import pytest

from prohori.endpoint.os.live import live_processes


@pytest.fixture
def reused() -> Iterator[int]:
    """A program whose number psutil still knows as that of another one."""
    with subprocess.Popen([sys.executable, "-c", "input()"], stdin=subprocess.PIPE) as child:
        inside: Any = psutil
        list(psutil.process_iter())
        old: Any = psutil.Process(child.pid)
        old._create_time = old.create_time() - 5000
        old._ident = (child.pid, old._create_time)
        old._name, old._exe = "long-gone.exe", "C:\\long-gone.exe"
        inside._pmap[child.pid] = old
        yield child.pid
        child.kill()
    inside.process_iter.cache_clear()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows gives numbers out again soon")
def test_psutil_itself_names_the_program_that_ended(reused: int) -> None:
    """If this fails one day, psutil looks again, and live_processes is no longer needed."""
    # Only this one is asked for its name: any other program may end while the list is read.
    assert {p.pid: p for p in psutil.process_iter()}[reused].name() == "long-gone.exe"


def test_the_list_names_the_program_that_runs(reused: int) -> None:
    found = {p.pid: p for p in live_processes(psutil)}
    assert "python" in found[reused].name().casefold()
    assert abs(found[reused].create_time() - psutil.Process(reused).create_time()) < 1
