# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Renames that wait out a moment's "Access is denied" on Windows (step 54b).

Windows refuses to rename or replace a file while another program has it open without sharing it,
as scanners and indexers do for a moment after a file is written. Such a refusal passes, so a
rename is tried again for up to half a second. A file that stays in use still fails.
"""

# Plain os calls: nothing here may follow a link.
# ruff: noqa: PTH104, PTH105

import os
import time
from collections.abc import Callable

WAIT_SECONDS = 0.5
PAUSE_SECONDS = 0.02
#: ERROR_ACCESS_DENIED and ERROR_SHARING_VIOLATION.
_PASSING = frozenset({5, 32})


def replace(source: str | os.PathLike[str], target: str | os.PathLike[str]) -> None:
    """``os.replace``, tried again while Windows refuses it for a moment."""
    _patiently(lambda: os.replace(source, target))


def rename(source: str | os.PathLike[str], target: str | os.PathLike[str]) -> None:
    """``os.rename``, the same way."""
    _patiently(lambda: os.rename(source, target))


def _patiently(move: Callable[[], None]) -> None:
    until = time.monotonic() + WAIT_SECONDS
    while True:
        try:
            move()
        except PermissionError as exc:
            if getattr(exc, "winerror", None) not in _PASSING or time.monotonic() > until:
                raise
        else:
            return
        time.sleep(PAUSE_SECONDS)
