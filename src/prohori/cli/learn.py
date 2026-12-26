# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori learn``: short labs on made-up data (step 98, ADR-0194)."""

from pathlib import Path
from typing import TYPE_CHECKING, Annotated

import typer

from prohori.cli.exit_codes import ExitCode
from prohori.ownfolder import config_folder

if TYPE_CHECKING:
    from prohori.learn.model import Lab
    from prohori.learn.progress import Progress

learn_app = typer.Typer(
    name="learn",
    help="Learn to read security events: short labs on made-up data, offline.",
    no_args_is_help=True,
    add_completion=False,
)
LabArgument = Annotated[str, typer.Argument(metavar="LAB", help="For example ssh-guessing.")]
NumberArgument = Annotated[
    int, typer.Argument(metavar="QUESTION", min=1, help="Its number, counted from 1.")
]


def _progress() -> "Progress":
    from prohori.learn.progress import FILE_NAME, Progress

    return Progress(config_folder() / FILE_NAME)


def _lab(lab_id: str) -> "Lab":
    from prohori.learn.model import LabError, find_lab

    try:
        return find_lab(lab_id)
    except LabError as error:
        raise typer.BadParameter(str(error), param_hint="LAB") from None


def _checked(lab: "Lab", number: int) -> None:
    from prohori.learn.model import LabError

    try:
        lab.question(number)
    except LabError as error:
        raise typer.BadParameter(str(error), param_hint="QUESTION") from None


def _stop(error: Exception) -> typer.Exit:
    typer.echo(f"error: {error}", err=True)
    return typer.Exit(ExitCode.USAGE)


@learn_app.command("list")
def list_command() -> None:
    """The labs, the easy ones first, and how far you are."""
    from prohori.learn.model import all_labs
    from prohori.learn.progress import ProgressError

    progress = _progress()
    try:
        for lab in all_labs():
            states = progress.of(lab)
            done = sum(s.done for s in states)
            mark = "done" if done == len(states) else f"{done}/{len(states)}"
            typer.echo(f"  {lab.id:<24} {lab.level:<7} {lab.minutes:>2} min  {mark:<5} {lab.title}")
        points, most, finished = progress.total()
    except ProgressError as error:
        raise _stop(error) from None
    typer.echo(f"{finished} of {len(all_labs())} labs done, {points} of {most} points.")
    typer.echo("Begin one: prohori learn start ssh-guessing (or in the browser: prohori ui)")


@learn_app.command("start")
def start_command(
    lab_id: LabArgument,
    out: Annotated[
        Path | None,
        typer.Option("--out", "-o", help="Folder for the lab's file (default: prohori-lab)."),
    ] = None,
) -> None:
    """Tell the story of a lab, write its file and ask its questions."""
    from prohori.learn.evidence import gather

    lab = _lab(lab_id)
    evidence = gather(lab)
    file = (out or Path("prohori-lab")) / evidence.name
    try:
        file.parent.mkdir(parents=True, exist_ok=True)
        if file.exists() and file.read_text(encoding="utf-8") != evidence.text:
            msg = f"{file} is there already and is not of this lab; name another folder"
            raise typer.BadParameter(msg, param_hint="--out")
        file.write_text(evidence.text, encoding="utf-8", newline="\n")
    except (OSError, UnicodeDecodeError) as error:
        raise typer.BadParameter(f"cannot write {file}: {error}", param_hint="--out") from None
    typer.echo(f"{lab.title} ({lab.level}, about {lab.minutes} minutes)\n")
    for line in lab.story:
        typer.echo(line)
    typer.echo(f"\nThe file: {file}")
    if evidence.look:
        typer.echo(f"Look at it with an editor, or: {evidence.look.replace('FILE', str(file))}")
    typer.echo("")
    for number, question in enumerate(lab.questions, start=1):
        typer.echo(f"{number}. {question.ask}")
        for choice, option in enumerate(question.options, start=1):
            typer.echo(f"     {choice}) {option}")
    typer.echo(f"\nAnswer: prohori learn answer {lab.id} 1 YOUR-ANSWER")
    typer.echo(f"Stuck:  prohori learn hint {lab.id} 1")


@learn_app.command("answer")
def answer_command(
    lab_id: LabArgument,
    number: NumberArgument,
    given: Annotated[
        list[str], typer.Argument(metavar="ANSWER...", help="Your answer; a choice by its number.")
    ],
) -> None:
    """Answer a question. Exit code 0: right; 3: not yet."""
    from prohori.learn.evidence import gather
    from prohori.learn.progress import ProgressError

    lab = _lab(lab_id)
    _checked(lab, number)
    progress = _progress()
    try:
        right = progress.answer(lab, number, " ".join(given), gather(lab).facts)
        states = progress.of(lab)
    except ProgressError as error:
        raise _stop(error) from None
    if not right:
        typer.echo(f"Not yet. A hint: prohori learn hint {lab.id} {number}")
        raise typer.Exit(ExitCode.ALERTS_FOUND)
    typer.echo(f"Right. {lab.question(number).why}")
    if all(s.done for s in states):
        _finish(lab, sum(s.points for s in states))
        return
    following = next(n for n, s in enumerate(states, start=1) if not s.done)
    typer.echo(f"Next: {following}. {lab.question(following).ask}")


def _finish(lab: "Lab", points: int) -> None:
    from prohori.learn.lesson import lesson
    from prohori.learn.progress import FULL

    typer.echo(f"\nLab done: {points} of {FULL * len(lab.questions)} points.")
    for rule in lesson(lab):
        typer.echo(f"  {rule.id}: {rule.title}")
        if rule.techniques:
            typer.echo(f"      ATT&CK: {', '.join(rule.techniques)}")
        for action in rule.actions:
            typer.echo(f"      - {action}")


@learn_app.command("hint")
def hint_command(lab_id: LabArgument, number: NumberArgument) -> None:
    """The next hint for a question. After the last one, the answer (then it gives no points)."""
    from prohori.learn.evidence import gather
    from prohori.learn.progress import ProgressError

    lab = _lab(lab_id)
    _checked(lab, number)
    try:
        text, whole = _progress().hint(lab, number, gather(lab).facts)
    except ProgressError as error:
        raise _stop(error) from None
    typer.echo(f"The answer: {text}\n{lab.question(number).why}" if whole else f"Hint: {text}")


@learn_app.command("reset")
def reset_command(
    lab_id: Annotated[
        str, typer.Argument(metavar="[LAB]", help="Only this lab (default: all of them).")
    ] = "",
) -> None:
    """Forget your answers and begin again."""
    from prohori.learn.progress import ProgressError

    if lab_id:
        _lab(lab_id)
    try:
        _progress().reset(lab_id)
    except ProgressError as error:
        raise _stop(error) from None
    typer.echo(f"Your answers{f' in {lab_id}' if lab_id else ''} are forgotten.")
