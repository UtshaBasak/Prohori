# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""How far a learner is, in one small file on their PC. It is sent nowhere."""

import json
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from prohori.learn.model import Lab, all_labs, find_lab, is_right, solution
from prohori.ownfolder import write_private

FILE_NAME = "learn.json"
FORMAT = "prohori.learn/1"
MAX_BYTES = 256 * 1024
#: Points of a question solved at once; a wrong answer or a hint costs one, down to one.
FULL = 3


class ProgressError(Exception):
    """The file cannot be read or written; the message says what to do."""


@dataclass
class State:
    """One question."""

    wrong: int = 0
    hints: int = 0
    solved: bool = False
    #: The answer was shown before it was found.
    shown: bool = False

    @property
    def points(self) -> int:
        if self.shown or not self.solved:
            return 0
        return max(1, FULL - self.wrong - self.hints)

    @property
    def done(self) -> bool:
        return self.solved or self.shown


@dataclass
class Progress:
    path: Path
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def _read(self) -> dict[str, dict[str, State]]:
        try:
            data = self.path.read_bytes()[: MAX_BYTES + 1]
        except FileNotFoundError:
            return {}
        except OSError as error:
            raise ProgressError(f"cannot read {self.path}: {error.strerror or error}") from None
        try:
            document: dict[str, Any] = json.loads(data)
            if document["format"] != FORMAT:
                raise ValueError
            return {
                str(lab): {
                    str(number): State(
                        int(s["wrong"]), int(s["hints"]), bool(s["solved"]), bool(s["shown"])
                    )
                    for number, s in questions.items()
                }
                for lab, questions in document["labs"].items()
            }
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            msg = f"{self.path} is damaged; `prohori learn reset` begins again"
            raise ProgressError(msg) from None

    def _write(self, labs: dict[str, dict[str, State]]) -> None:
        document = {
            "format": FORMAT,
            "labs": {lab: {n: vars(s) for n, s in q.items()} for lab, q in labs.items()},
        }
        try:
            write_private(self.path, json.dumps(document, indent=2))
        except OSError as error:
            raise ProgressError(f"cannot write {self.path}: {error.strerror or error}") from None

    def of(self, lab: Lab) -> list[State]:
        """Where each question of ``lab`` stands, in their order."""
        with self._lock:
            known = self._read().get(lab.id, {})
        return [known.get(str(n), State()) for n in range(1, len(lab.questions) + 1)]

    def _change(self, lab: Lab, number: int) -> tuple[dict[str, dict[str, State]], State]:
        lab.question(number)
        labs = self._read()
        return labs, labs.setdefault(lab.id, {}).setdefault(str(number), State())

    def answer(self, lab: Lab, number: int, given: str, facts: dict[str, str]) -> bool:
        """Judge an answer and note it. Once a question is done, nothing changes its points."""
        right = is_right(lab.question(number), facts, given)
        with self._lock:
            labs, state = self._change(lab, number)
            if not state.done and given.strip():  # nothing typed is no wrong answer
                state.solved = right
                state.wrong += not right
                self._write(labs)
        return right

    def hint(self, lab: Lab, number: int, facts: dict[str, str]) -> tuple[str, bool]:
        """The next hint, and at their end the answer (then the second value is true)."""
        question = lab.question(number)
        with self._lock:
            labs, state = self._change(lab, number)
            if state.done or state.hints >= len(question.hints):
                state.shown = state.shown or not state.solved
                text, whole = solution(question, facts), True
            else:
                text, whole = question.hints[state.hints], False
                state.hints += 1
            self._write(labs)
        return text, whole

    def reset(self, lab_id: str = "") -> None:
        """Begin one lab again, or all of them."""
        with self._lock:
            if not lab_id:
                self._write({})
                return
            labs = self._read()
            labs.pop(find_lab(lab_id).id, None)
            self._write(labs)

    def total(self) -> tuple[int, int, int]:
        """Points, the most there are, and how many labs are finished."""
        every = [self.of(lab) for lab in all_labs()]
        points = sum(s.points for states in every for s in states)
        most = sum(FULL * len(states) for states in every)
        return points, most, sum(all(s.done for s in states) for states in every)
