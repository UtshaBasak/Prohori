# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The labs as they are written in ``labs.yml``, and how an answer is judged."""

import re
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Any, Literal, Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

LABS_FILE = Path(__file__).with_name("labs.yml")
_CONFIG = ConfigDict(extra="forbid", frozen=True)
Text = Annotated[str, Field(min_length=1, max_length=2000)]


class LabError(ValueError):
    """There is no such lab or question, or a lab is written wrongly."""


class Question(BaseModel):
    model_config = _CONFIG

    ask: Text
    #: The choices, if it has any. The right one is among them.
    options: tuple[Text, ...] = ()
    #: The fact of the evidence that is the answer.
    fact: str = ""
    #: The answer itself, for questions about what to think or do.
    answer: str = ""
    hints: Annotated[tuple[Text, ...], Field(min_length=1)]
    why: Text

    @model_validator(mode="after")
    def _one_answer(self) -> Self:
        if bool(self.fact) == bool(self.answer):
            raise ValueError("a question has either a fact or an answer")
        if self.answer and self.answer not in self.options:
            raise ValueError("the answer is not among the options")
        return self


class Simulated(BaseModel):
    model_config = _CONFIG

    scenario: str
    seed: int


class Lab(BaseModel):
    """One lab. It has exactly one kind of evidence."""

    model_config = _CONFIG

    id: Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]{2,40}$")]
    title: Text
    level: Literal["easy", "middle", "hard"]
    minutes: Annotated[int, Field(ge=5, le=60)]
    story: Annotated[tuple[Text, ...], Field(min_length=1)]
    simulate: Simulated | None = None
    endpoint: dict[str, Any] | None = None
    commands: list[str] | None = None
    page: str | None = None
    message: str | None = None
    #: The rules that see this attack.
    rules: tuple[str, ...] = ()
    questions: Annotated[tuple[Question, ...], Field(min_length=2)]

    @model_validator(mode="after")
    def _one_kind(self) -> Self:
        kinds = (self.simulate, self.endpoint, self.commands, self.page, self.message)
        if sum(kind is not None for kind in kinds) != 1:
            raise ValueError("a lab has exactly one kind of evidence")
        return self

    def question(self, number: int) -> Question:
        """The question with that number, counted from 1."""
        if not 1 <= number <= len(self.questions):
            raise LabError(f"{self.id} has the questions 1 to {len(self.questions)}")
        return self.questions[number - 1]


@lru_cache(maxsize=1)
def all_labs() -> tuple[Lab, ...]:
    """Every lab, in the order they are meant to be done."""
    documents = yaml.safe_load(LABS_FILE.read_text(encoding="utf-8"))
    labs = tuple(Lab.model_validate(d) for d in documents)
    order = ("easy", "middle", "hard")
    return tuple(sorted(labs, key=lambda lab: order.index(lab.level)))


def find_lab(lab_id: str) -> Lab:
    for lab in all_labs():
        if lab.id == lab_id:
            return lab
    raise LabError("there is no lab of that name; `prohori learn list` shows them")


def solution(question: Question, facts: dict[str, str]) -> str:
    return question.answer or facts[question.fact]


def _plain(text: str) -> str:
    """Without what does not matter: capitals, blanks around, quotes, a full stop at the end."""
    return re.sub(r"\s+", " ", text).strip().strip("\"'`").rstrip(".").casefold()


def is_right(question: Question, facts: dict[str, str], given: str) -> bool:
    """Whether ``given`` is the answer; for a choice its number does as well."""
    wanted = solution(question, facts)
    text = given.strip()
    if question.options and text.isascii() and text.isdigit():
        number = int(text[:6])
        if 1 <= number <= len(question.options):
            return question.options[number - 1] == wanted
    return _plain(given) == _plain(wanted)
