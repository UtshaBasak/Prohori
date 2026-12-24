# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What a drill on this PC is, for the drills of every system (:mod:`.pcdrill`)."""

from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass


@dataclass(frozen=True)
class Trace:
    """What tells a drill's own alert from others."""

    field: str
    value: str


Play = Callable[[], AbstractContextManager[Trace]]


@dataclass(frozen=True)
class Drill:
    id: str
    words: str
    rule: str
    #: How long the alert may take.
    seconds: float
    play: Play
