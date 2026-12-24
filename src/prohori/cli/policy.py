# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori policy``: check an endpoint policy file and explain what it would decide.

Neither command acts on anything: ``explain`` runs the same decision function the endpoint
service will use and prints the result.
"""

import json
import sys
from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError
from rich.console import Console
from rich.text import Text

from prohori.cli import service as service_cli
from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.cli.suppressions import detector_ids
from prohori.endpoint.policy import (
    DEFAULT_POLICY,
    Decision,
    Policy,
    PolicyFileError,
    decide,
    format_duration,
    load_policy,
    policy_warnings,
)
from prohori.endpoint.service import admin
from prohori.parsers import sanitize
from prohori.rules import builtin_rules_dir, load_rules
from prohori.schema import Alert

MAX_INPUT_BYTES = 32 * 1024 * 1024

policy_app = typer.Typer(
    name="policy",
    help="Check an endpoint policy file and explain what it would decide (nothing is acted on).",
    no_args_is_help=True,
    add_completion=False,
)

FormatOption = Annotated[OutputFormat, typer.Option("--format", "-f", help="Output format.")]


def _rules_naming_a_process() -> set[str]:
    """The built-in rules whose alerts say which running process they are about."""
    rules = [r.rule for r in load_rules([builtin_rules_dir()]) if r.rule is not None]
    return {
        rule.id
        for rule in rules
        if rule.meta.names_process
        or (rule.aggregate is not None and "process.pid" in rule.aggregate.group_by)
    }


def _builtin_rule_ids() -> set[str]:
    rules = [r.rule for r in load_rules([builtin_rules_dir()]) if r.rule is not None]
    return detector_ids(rules)


def _load(file: Path, hint: str) -> Policy:
    if not file.is_file():
        raise typer.BadParameter(f"not found: {file}", param_hint=hint)
    try:
        return load_policy(file)
    except PolicyFileError as exc:
        name = sanitize(str(exc.file))
        typer.echo(f"INVALID  {name}", err=True)
        for problem in exc.errors:
            typer.echo(f"  {sanitize(problem.format(name))}", err=True)
        typer.echo("the policy file is invalid; nothing was used from it", err=True)
        raise typer.Exit(ExitCode.USAGE) from None


@policy_app.command("validate")
def validate_command(
    file: Annotated[Path, typer.Argument(metavar="FILE", help="Policy file (YAML).")],
) -> None:
    """Check a policy file: every problem is printed with its line and field, exit code 2.

    Warnings (expired allow entries, modes above the global mode, names that match no
    built-in rule) are printed too, with exit code 0.
    """
    policy = _load(file, "FILE")
    name = sanitize(str(file))
    typer.echo(
        f"OK  {name}: version {policy.version}, mode {policy.mode.value}, "
        f"{len(policy.allow)} allow entr{'y' if len(policy.allow) == 1 else 'ies'}, "
        f"{len(policy.playbooks)} playbook(s), {len(policy.quotas)} quota(s)"
    )
    warnings = policy_warnings(policy, _builtin_rule_ids(), naming=_rules_naming_a_process())
    for warning in warnings:
        typer.echo(f"warning: {sanitize(warning.item)}: {sanitize(warning.message)}", err=True)


def _read_alerts(file: str) -> list[Alert]:
    if file == "-":
        data = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
    else:
        path = Path(file)
        if not path.is_file():
            raise typer.BadParameter(f"file not found: {file}", param_hint="ALERTS")
        with path.open("rb") as handle:
            data = handle.read(MAX_INPUT_BYTES + 1)
    if len(data) > MAX_INPUT_BYTES:
        msg = f"file is larger than {MAX_INPUT_BYTES // (1024 * 1024)} MiB"
        raise typer.BadParameter(msg, param_hint="ALERTS")
    text = data.decode("utf-8", errors="replace").lstrip("﻿")
    try:
        document = json.loads(text)
    except json.JSONDecodeError:  # JSON Lines, as `prohori detect -f json` writes
        lines = [line for line in text.splitlines() if line.strip()]
    except RecursionError:
        raise typer.BadParameter("the JSON is nested too deeply", param_hint="ALERTS") from None
    else:
        items = document if isinstance(document, list) else [document]
        lines = [json.dumps(item) for item in items]
    alerts: list[Alert] = []
    for number, line in enumerate(lines, start=1):
        try:
            alerts.append(Alert.model_validate_json(line))
        except ValidationError as exc:
            first = exc.errors()[0]
            where = ".".join(str(p) for p in first["loc"]) or "document"
            message = sanitize(f"alert {number}: {where}: {first['msg']}")[:300]
            raise typer.BadParameter(message, param_hint="ALERTS") from None
    if not alerts:
        raise typer.BadParameter("no alert in the file", param_hint="ALERTS")
    return alerts


def _as_json(decision: Decision) -> dict[str, object]:
    return {
        "alert": decision.alert_id,
        "rule": decision.detector_id,
        "outcome": decision.outcome.value,
        "mode": decision.mode.value,
        "actions": [a.value for a in decision.actions],
        "playbook": decision.playbook.id if decision.playbook else None,
        "allow": decision.allow.id if decision.allow else None,
        "also_matched": list(decision.also_matched),
        "dropped": [{"action": a.value, "reason": r} for a, r in decision.dropped],
        "reasons": list(decision.reasons),
    }


_SAYS = {
    "nothing": "nothing would be done",
    "observe": "observe only: the alert is shown and these actions are listed, not taken",
    "ask": "ask: Prohori would propose these actions and wait for you",
    "enforce": "enforce: Prohori would take these actions, then tell you",
}


def _print(console: Console, alert: Alert, decision: Decision) -> None:
    console.print(
        Text.assemble(
            (sanitize(alert.id), "bold"),
            f"  {sanitize(alert.detector_id)} ({alert.severity.value})  ",
            sanitize(alert.title),
        )
    )
    console.print(Text(f"  outcome: {_SAYS[decision.outcome.value]}"))
    if decision.actions:
        ttl = f" for {format_duration(decision.playbook.ttl)}" if decision.playbook else ""
        actions = ", ".join(a.value for a in decision.actions)
        console.print(Text(f"  actions: {actions}{ttl}"))
    for reason in decision.reasons:
        console.print(Text(f"  why: {sanitize(reason)}"))
    for action, reason in decision.dropped:
        console.print(Text(f"  left out: {action.value}: {sanitize(reason)}"))
    if decision.also_matched:
        console.print(
            Text(f"  also matched, not used: {', '.join(decision.also_matched)} (first match wins)")
        )


@policy_app.command("explain")
def explain_command(
    alerts_file: Annotated[
        str,
        typer.Argument(
            metavar="ALERTS",
            help="Alert JSON: one alert, an array, or the JSON Lines of `prohori detect -f "
            "json`; '-' reads standard input.",
        ),
    ],
    policy_file: Annotated[
        Path | None,
        typer.Option(
            "--policy",
            help="Policy file. Default: the built-in policy (observe, no playbooks).",
            show_default=False,
        ),
    ] = None,
    alert_id: Annotated[
        str | None, typer.Option("--alert", help="Explain only this alert id.", show_default=False)
    ] = None,
    output: FormatOption = OutputFormat.TABLE,
) -> None:
    """Show which playbook would fire for each alert, at which mode, and why. Nothing is done."""
    policy = DEFAULT_POLICY if policy_file is None else _load(policy_file, "--policy")
    alerts = _read_alerts(alerts_file)
    if alert_id is not None:
        alerts = [a for a in alerts if a.id == alert_id]
        if not alerts:
            msg = f"no alert {sanitize(alert_id)[:80]!r} in the file"
            raise typer.BadParameter(msg, param_hint="--alert")
    decisions = [(alert, decide(alert, policy)) for alert in alerts]
    if output is OutputFormat.JSON:
        typer.echo(json.dumps([_as_json(d) for _, d in decisions], indent=2))
        return
    console = Console(highlight=False, soft_wrap=True)
    if policy_file is None:
        console.print(
            Text("Using the built-in policy (observe, no playbooks); give --policy FILE.\n")
        )
    for alert, decision in decisions:
        _print(console, alert, decision)
    console.print(Text("\nNothing was done: `prohori policy explain` never acts."))


@policy_app.command("reload")
def reload_command() -> None:
    """Let the running service read its policy file again (needs administrator rights). A file with
    an error changes nothing: the policy before it stays in force."""
    if service_cli.connect_service() is None:
        typer.echo(f"error: {service_cli.NOT_RUNNING}", err=True)
        raise typer.Exit(ExitCode.SERVICE_DOWN)
    executable = service_cli.installed_executable()
    code = service_cli.run_admin(executable, admin.admin_arguments("reload-policy"))
    if code != admin.AdminExit.OK:
        refused = "the policy was not loaded; `prohori service status` says why"
        why = refused if code == admin.AdminExit.NOT_CONTAINED else admin.message(code)
        typer.echo(f"error: {why}", err=True)
        raise typer.Exit(ExitCode.SERVICE_FAILED)
    typer.echo("The service follows the policy file as it is now.")
