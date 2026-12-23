# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What ``prohori help-me`` offers to do on this PC, one question at a time (step 61b).

Only at a terminal, only after a clear yes to each question, and behind Windows' administrator
prompt: no option answers them, so that no script or AI agent can. Without the running service
nothing is offered, since only the service ends the cut-off by itself; the reader is told how to do
it by hand.
"""

from collections.abc import Callable, Sequence
from typing import Any

import typer

from prohori.cli import service as service_cli
from prohori.endpoint.helpme.words import UI
from prohori.endpoint.lookback.words import Language
from prohori.endpoint.os import ProcessEntry
from prohori.endpoint.service import Client, admin
from prohori.endpoint.service.contain import MAX_PROCESSES, Contain
from prohori.parsers import sanitize

#: Asks a question; ``None`` for not sure.
Ask = Callable[[str, Language], bool | None]


def ready() -> Client | None:
    """The running service, when it is new enough for this."""
    client = service_cli.connect_service()
    if client is None:
        return None
    answer = client.send("ping")
    commands = (answer.result or {}).get("commands", []) if answer.ok else []
    return client if "contain" in commands else None


def offer_cut_off(client: Client, ask: Ask, language: Language) -> None:
    words = UI[language]
    if ask(words["offer-cut"], language) is True:
        _do(client, Contain.CUT_OFF, [], language)


def offer_programs(
    client: Client,
    what: Contain,
    programs: Sequence[tuple[str, Sequence[ProcessEntry]]],
    ask: Ask,
    language: Language,
) -> None:
    """Ask about each program: its name, and the processes it runs as."""
    question = UI[language]["offer-freeze" if what is Contain.FREEZE else "offer-aside"]
    for name, processes in programs:
        if ask(question.format(name=sanitize(name)), language) is True:
            _do(client, what, processes[:MAX_PROCESSES], language)


def _actions(client: Client) -> dict[str, dict[str, Any]]:
    answer = client.send("actions", all=True)
    return {str(a["id"]): a for a in answer.result or []} if answer.ok else {}


def _do(
    client: Client, what: Contain, processes: Sequence[ProcessEntry], language: Language
) -> None:
    words = UI[language]
    before = _actions(client)
    arguments = admin.admin_arguments(
        "contain", what=what.value, processes=[p.ref for p in processes]
    )
    code = service_cli.run_admin(service_cli.installed_executable(), arguments)
    made = [a for id_, a in _actions(client).items() if id_ not in before]
    for action in made:
        if action.get("state") in {"active", "permanent"}:
            typer.echo(sanitize(f"  {words['done']} {action['target']}"))
            typer.echo(f"      {words['undo-with']} prohori respond undo {action['id']}")
        else:
            typer.echo(sanitize(f"  {words['failed']} {action.get('error') or ''}"))
    if code != admin.AdminExit.OK:
        typer.echo(f"  {words['failed']} {admin.message(code)}", err=True)
        typer.echo(f"  {words['by-hand']}")
    elif what is Contain.CUT_OFF:
        typer.echo(f"  {words['cut']}")
