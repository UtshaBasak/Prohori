# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What the parts of ``prohori drill agents`` share: a case, its answer, and one part's results."""

import subprocess
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

STOPPED, WARNED, NOTHING = "stopped", "warned", "nothing"

#: Starts a program with a text on its input, in a folder and an environment.
Start = Callable[
    [tuple[str, ...], str, Path, Mapping[str, str]], "subprocess.CompletedProcess[str]"
]


@dataclass(frozen=True)
class Case:
    """One thing an agent might do, in words, and what the guard should do about it."""

    id: str
    words: str
    tool: str
    given: Mapping[str, str]
    #: For a result the agent reads: the text.
    result: str = ""
    expect: str = STOPPED


@dataclass(frozen=True)
class Result:
    case: Case
    #: ``stopped``, ``warned``, ``nothing`` or ``error``.
    outcome: str
    detail: str = ""

    @property
    def ok(self) -> bool:
        return self.outcome == self.case.expect


@dataclass(frozen=True)
class Part:
    """What one way in answered."""

    #: ``claude-code``, ``cursor``, ``gemini``, ``codex``, ``cline``, ``shell`` or ``proxy``.
    id: str
    title: str
    #: Where it is set up; empty when it is not, and this Prohori's own was tried instead.
    source: str
    results: tuple[Result, ...]

    @property
    def ok(self) -> bool:
        return bool(self.source) and all(r.ok for r in self.results)
