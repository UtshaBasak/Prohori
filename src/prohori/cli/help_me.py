# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori help-me``: "I think I've been hacked", and what to do now (step 61a)."""

import io
import json
import os
import sys
from pathlib import Path
from typing import Annotated

import typer

from prohori.cli import check_pc, checkup, contain
from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.cli.respond import make_machine
from prohori.cli.terminal import asks_somebody
from prohori.endpoint.checkup import run_checks
from prohori.endpoint.helpme import linux as on_linux
from prohori.endpoint.helpme.plans import PLANS, Question, Situation
from prohori.endpoint.helpme.render import NOTES, plan_dict, plan_page, plan_text
from prohori.endpoint.helpme.words import QUESTIONS, SITUATIONS, UI
from prohori.endpoint.lookback.logs import Report
from prohori.endpoint.lookback.remote import (
    protections_off,
    remote_access,
    remote_programs,
    unsigned_programs,
    unsigned_running,
)
from prohori.endpoint.lookback.render import as_bundle, as_dict, as_text
from prohori.endpoint.lookback.words import Language, number
from prohori.endpoint.os.provenance import check_signature
from prohori.endpoint.service import Client
from prohori.endpoint.service.contain import Contain
from prohori.parsers import sanitize

#: How far back the look at the PC goes: a scam or an attack one worries about is recent.
DAYS = 30
#: Situations in which something on this PC may have to be stopped at once.
CONTAINED = frozenset({Situation.SCAM, Situation.RANSOMWARE, Situation.PROGRAM})
#: At most this many unknown programs are asked about.
MAX_OFFERS = 5
_NO = {"n", "no", "না"}
_YES = {"y", "yes", "হ্যাঁ"}


def at_terminal() -> bool:
    """Whether somebody can answer questions. Replaced in tests."""
    return asks_somebody() and sys.stdout.isatty()


def _choose(language: Language) -> Situation:
    typer.echo(UI[language]["title"])
    typer.echo("")
    typer.echo(UI[language]["which"])
    choices = list(Situation)
    for place, situation in enumerate(choices, 1):
        typer.echo(f"  {number(place, language)}. {SITUATIONS[language][situation]}")
    while True:
        answer = typer.prompt(UI[language]["number"], default="", show_default=False).strip()
        if answer.isdecimal() and 1 <= int(answer) <= len(choices):  # Bangla digits count too
            return choices[int(answer) - 1]


def _ask(question: str, language: Language) -> bool | None:
    """Yes, no, or ``None`` for not sure."""
    while True:
        prompt = f"{question} ({UI[language]['answer']})"
        answer = typer.prompt(prompt, default="", show_default=False).strip().lower()
        if answer in _YES:
            return True
        if answer in _NO:
            return False
        if not answer:
            return None


def look_at_this_pc() -> Report:
    """The look back of ``check-pc``, with programs that run now and protections that are off."""
    report, places = check_pc.read_report(DAYS)
    machine = make_machine()
    processes = machine.processes()
    if check_pc.on_linux():
        from prohori.endpoint.lookback.linux import running

        report.findings += remote_access(processes, places.autostarts, linux=True)
        report.findings += running(processes)
        report.findings += protections_off(run_checks(checkup.collect_facts()), linux=True)
        report.sort()
        return report
    report.findings += remote_access(processes, places.autostarts, made_as=machine.made_as)
    report.findings += unsigned_running(unsigned_programs(processes, check_signature, os.getpid()))
    report.findings += protections_off(run_checks(checkup.collect_facts()))
    report.sort()
    return report


def _offer_programs(client: Client, situation: Situation, language: Language) -> None:
    """Offer to freeze what may let a stranger in, or to set aside a program nobody knows."""
    machine = make_machine()
    processes = machine.processes()  # read again: the look took a while
    remote = remote_programs(processes, machine.made_as)
    contain.offer_programs(client, Contain.FREEZE, remote, _ask, language)
    if situation is Situation.PROGRAM and not check_pc.on_linux():
        unknown = unsigned_programs(processes, check_signature, os.getpid())
        shown = unknown[:MAX_OFFERS]
        contain.offer_programs(client, Contain.SET_ASIDE, shown, _ask, language)


def help_me_command(
    situation: Annotated[
        Situation | None,
        typer.Argument(help="What happened; without it, Prohori asks.", show_default=False),
    ] = None,
    language: Annotated[
        Language, typer.Option("--language", "-l", help="en (English) or bn (Bangla).")
    ] = Language.EN,
    look: Annotated[
        bool | None,
        typer.Option(
            "--look/--no-look",
            help="Whether to look at this PC as well; without it, Prohori asks.",
            show_default=False,
        ),
    ] = None,
    page: Annotated[
        Path | None, typer.Option("--output", "-o", help="Also save the plan as a page (HTML).")
    ] = None,
    bundle: Annotated[
        Path | None,
        typer.Option(
            "--bundle",
            help="Save a ZIP file for your bank, the police or somebody who helps you. Looks at "
            "this PC.",
        ),
    ] = None,
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """I think I've been hacked: what do I do? Asks a few questions, then says what to do, in order
    and in plain words, whom to call, and where the advice comes from. Can look at this PC too.
    Works without internet and sends nothing. At a terminal it offers to cut this PC off for an hour
    or to stop a program; it changes nothing without your yes."""
    check_pc.refuse_existing(page, bundle)
    if language is Language.BN and isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(encoding="utf-8")
    asking = output is OutputFormat.TABLE and at_terminal()
    if situation is None:
        if not asking:
            names = ", ".join(Situation)
            typer.echo(f"error: say what happened: prohori help-me {{{names}}}", err=True)
            raise typer.Exit(ExitCode.USAGE)
        situation = _choose(language)
    plan = PLANS[situation]
    linux = check_pc.on_linux()
    own_words = on_linux.UI[language] if linux else {}
    ui = {**UI[language], **own_words}
    if bundle is not None and (look is False or not plan.checks):
        typer.echo("error: --bundle needs a look at the PC with the problem", err=True)
        raise typer.Exit(ExitCode.USAGE)
    answers: dict[Question, bool] = {}
    if asking:
        for question in plan.questions:
            answer = _ask(QUESTIONS[language][question], language)
            if answer is not None:
                answers[question] = answer
        typer.echo("")
    # The plan comes before the slow look at the PC, and is saved first: its first step may be to
    # pull the plug.
    if output is OutputFormat.TABLE:
        typer.echo(plan_text(situation, answers, language, linux=linux))
    if page is not None:
        check_pc.save(page, plan_page(situation, answers, language, linux=linux).encode())
    report = None
    client = None
    if plan.checks:
        if look is None and bundle is None and asking:
            typer.echo("")
            look = _ask(UI[language]["here"], language)
        if look and asking and situation in CONTAINED:
            client = contain.ready()
            typer.echo("")
            if client is None:
                typer.echo(ui["by-hand"])
            elif answers.get(Question.ACCESS, True):
                contain.offer_cut_off(client, _ask, language)
        if look or bundle is not None:
            typer.echo("", err=True)
            typer.echo(UI[language]["looking"], err=True)
            report = look_at_this_pc()
    if output is OutputFormat.JSON:
        data = plan_dict(situation, answers, language, linux=linux)
        data["this_pc"] = as_dict(report) if report is not None else None
        typer.echo(json.dumps(data, indent=2, ensure_ascii=language is Language.EN))
    elif report is not None:
        typer.echo(f"\n{UI[language]['looked']}\n")
        typer.echo(as_text(report, DAYS, language))
        if client is not None:
            typer.echo("")
            _offer_programs(client, situation, language)
    if bundle is not None and report is not None:
        extra = {
            f"plan-{tongue}.html": plan_page(situation, answers, tongue, linux=linux)
            for tongue in Language
        }
        check_pc.save(bundle, as_bundle(report, DAYS, {"what-happened.txt": NOTES, **extra}))
        typer.echo(sanitize(f"{bundle}: {_BUNDLE_NOTE[language]}"), err=True)


_BUNDLE_NOTE = {
    Language.EN: "look at the report, and give it only to somebody you trust.",
    Language.BN: "আগে রিপোর্টটি দেখে নিন, আর শুধু বিশ্বস্ত কাউকে দিন।",
}
