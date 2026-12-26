# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The processes that run now, each as what it is now.

``psutil.process_iter`` keeps what it learned about a process number until the number is gone. Since
psutil 6.0 it does not look whether the number belongs to another program by now. Windows gives
numbers out again within seconds, so on a busy PC a new program appeared under the name and the
start of one that had ended: it was not told as new, and was missing from the tree of an agent that
was frozen.
"""

from collections.abc import Iterator
from typing import Any


def live_processes(ps: Any) -> Iterator[Any]:  # noqa: ANN401 - psutil, or a stand-in for it
    """Every running process. Its name and the like are still kept from the last time; only whether
    it is the same program is asked anew."""
    for process in ps.process_iter():
        if process.is_running():
            yield process
            continue
        try:  # another program has the number now, or nobody
            yield ps.Process(process.pid)
        except (ps.NoSuchProcess, ps.AccessDenied):
            continue
