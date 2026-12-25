# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori checkup``: which protections of the PC are on, what each means, and what to do.

``prohori checkup`` only reads. When the Prohori service runs, it asks the service for a fresh
run (step 47d): the service reads as SYSTEM, so every check has an answer, and reads the
installing user's own settings. Otherwise, or with ``--local``, it reads from this prompt, where
a few checks need an administrator prompt (the TPM's state, the audit policy, optional
features) and say so; nothing is guessed.

``prohori checkup fix ID`` (step 47b) makes one fix through the running service, behind the
administrator prompt, after saying what it changes and asking; ``--undo ID`` puts back what
Prohori recorded before; ``--list`` shows the fixes and those in effect.
"""

import json
import os
import sys
import time
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated, Any

import typer

from prohori.cli import service as service_cli
from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.endpoint.checkup import (
    STATUS_LABELS,
    Area,
    Facts,
    Result,
    Status,
    System,
    WindowsVersion,
    attention_order,
    checks_for,
    folders,
    run_checks,
)
from prohori.endpoint.checkup.fixes import FIX_IDS, FIXES, Fix
from prohori.endpoint.extensions.block import find_fix
from prohori.endpoint.service import Client, admin
from prohori.parsers import sanitize

checkup_app = typer.Typer(
    name="checkup",
    help="Check which protections of this PC are on, and what to do about those that are not.",
    add_completion=False,
)

_STATUS_WIDTH = max(len(label) for label in STATUS_LABELS.values()) + 2
#: How long to wait for the service's run (reading takes a few seconds; one may be running).
SERVICE_WAIT_SECONDS = 120.0
#: How often to ask whether it has finished.
SERVICE_POLL_SECONDS = 1.0


@dataclass(frozen=True)
class Reading:
    """What was read, and where: by the service (as SYSTEM) or in this prompt."""

    facts: Facts
    results: list[Result]
    source: str
    checked_at: str


def collect_facts() -> Facts:
    """Read this PC's security settings (read-only). Replaced in tests."""
    if sys.platform == "win32":
        from prohori.endpoint.checkup import windows

        return windows.collect()
    else:
        from prohori.endpoint.checkup import posix

        return posix.collect()


def this_system() -> System:
    """Which system's checks count here. Replaced in tests."""
    known = {"win32": System.WINDOWS, "darwin": System.MACOS}
    return known.get(sys.platform, System.LINUX)


def _service_reading(client: Client) -> Reading | None:
    """A fresh run by the service, or ``None`` (the caller then reads locally)."""
    first = client.send("checkup")
    if not first.ok:
        return None  # an older service, or one without the checkup
    before = (first.result.get("latest") or {}).get("time")
    asked = client.send("checkup_run")
    if not asked.ok and "running" not in asked.message and "ago" not in asked.message:
        return None
    deadline = time.monotonic() + SERVICE_WAIT_SECONDS
    while True:
        answer = client.send("checkup")
        if not answer.ok:
            return None
        latest = answer.result.get("latest")
        fresh = isinstance(latest, dict) and (not asked.ok or latest.get("time") != before)
        if answer.result.get("running") is None and fresh:
            break
        if time.monotonic() > deadline:
            return None
        time.sleep(SERVICE_POLL_SECONDS)
    return _reading_of(latest)


def _reading_of(latest: dict[str, Any]) -> Reading | None:
    if latest.get("error") or not isinstance(latest.get("windows_info"), dict):
        return None
    try:
        system = System(latest.get("system", System.WINDOWS))
        windows = WindowsVersion.from_dict(latest["windows_info"])
        results = [Result.from_dict(r) for r in latest.get("results") or []]
    except ValueError:
        return None
    if not results:
        return None
    facts = Facts(
        {},
        windows,
        elevated=bool(latest.get("elevated")),
        system=system,
        name=str(latest.get("windows") or ""),
    )
    return Reading(facts, results, "service", str(latest.get("time")))


def _read(*, local: bool) -> Reading:
    if not local:
        client = service_cli.connect_service()
        if client is not None:
            found = _service_reading(client)
            if found is not None:
                return found
            typer.echo(
                "The Prohori service could not run the checkup; reading from this prompt.",
                err=True,
            )
    facts = collect_facts()
    return Reading(facts, run_checks(facts), "prompt", datetime.now(UTC).isoformat())


def summary(results: list[Result]) -> dict[str, int]:
    counts = Counter(r.status.value for r in results)
    return {status.value: counts.get(status.value, 0) for status in Status}


def _summary_line(results: list[Result]) -> str:
    counts = summary(results)
    parts = [f"{counts[s.value]} {STATUS_LABELS[s].lower()}" for s in Status if counts[s.value]]
    return "Summary: " + ", ".join(parts) + "."


def _echo_table(reading: Reading, results: list[Result], *, details: bool) -> None:
    facts = reading.facts
    typer.echo(f"Security checkup: {sanitize(facts.describe())}")
    windows = facts.system is System.WINDOWS
    if reading.source == "service":
        who = "SYSTEM, with your settings" if windows else "root"
        typer.echo(f"Read by the Prohori service (as {who}) at {sanitize(reading.checked_at)}.")
    admin_needed = sum(r.status is Status.NEEDS_ADMIN for r in results)
    if admin_needed:
        typer.echo(
            f"Not run as administrator: {admin_needed} check(s) need an administrator prompt "
            "to read."
            if windows
            else f"Not run as root: {admin_needed} check(s) can be read by root only (sudo)."
        )
    title_width = max(len(r.title) for r in results) + 2
    for area in Area:
        rows = [r for r in results if r.area is area]
        if not rows:
            continue
        typer.echo(f"\n{area.value}")
        for r in rows:
            label = STATUS_LABELS[r.status].ljust(_STATUS_WIDTH)
            typer.echo(f"  {label}{r.title.ljust(title_width)}{sanitize(r.state)}")
            if details:
                typer.echo(f"  {'':{_STATUS_WIDTH}}Why: {r.why}")
    flagged = attention_order(results)
    if flagged:
        typer.echo("\nWhat needs attention (most important first)")
        for number, r in enumerate(flagged, 1):
            typer.echo(
                f"{number:>3}. {r.title}: {sanitize(r.state)} "
                f"({STATUS_LABELS[r.status].lower()}, {r.risk.value} risk)"
            )
            typer.echo(f"     Why it matters: {r.why}")
            typer.echo(f"     What to do: {r.advice}")
            if r.id in FIXES:
                typer.echo(f"     Prohori can do it: prohori checkup fix {r.id}")
    else:
        typer.echo("\nNothing needs attention.")
    typer.echo(f"\n{_summary_line(results)}")
    typer.echo("Prohori changed nothing; every check only reads.")


@checkup_app.callback(invoke_without_command=True)
def checkup_command(
    ctx: typer.Context,
    check: Annotated[
        list[str] | None,
        typer.Option("--check", "-c", help="Run only this check (repeatable); see --list."),
    ] = None,
    list_checks: Annotated[bool, typer.Option("--list", help="List the checks and exit.")] = False,
    details: Annotated[
        bool, typer.Option("--details", help="Say why each check matters, not only the flagged.")
    ] = False,
    local: Annotated[
        bool,
        typer.Option("--local", help="Read from this prompt instead of asking the service."),
    ] = False,
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """Check which protections of this PC are on: antivirus, firewall, device security, updates,
    remote access and logging. Read-only; nothing is changed. Asks the Prohori service when it
    runs (it reads everything, as SYSTEM)."""
    if ctx.invoked_subcommand is not None:
        return
    known = [c.id for c in checks_for(this_system())]
    if list_checks:
        for check_id in known:
            typer.echo(check_id)
        return
    unknown = sorted(set(check or ()) - set(known))
    if unknown:
        typer.echo(
            f"error: no check named {', '.join(unknown)}; see `prohori checkup --list`", err=True
        )
        raise typer.Exit(ExitCode.USAGE)
    reading = _read(local=local)
    facts = reading.facts
    wanted = set(check or ())
    results = [r for r in reading.results if not wanted or r.id in wanted]
    if output is OutputFormat.JSON:
        typer.echo(
            json.dumps(
                {
                    "checked_at": reading.checked_at,
                    "source": reading.source,
                    "system": {"kind": facts.system.value, "name": facts.describe()},
                    "windows": {
                        "product": facts.windows.product,
                        "edition": facts.windows.edition,
                        "build": facts.windows.build,
                        "ubr": facts.windows.ubr,
                        "server": facts.windows.server,
                    },
                    "elevated": facts.elevated,
                    "summary": summary(results),
                    "results": [
                        {**r.as_dict(), "fix": r.id if r.id in FIXES else None} for r in results
                    ],
                },
                indent=2,
            )
        )
        return
    _echo_table(reading, results, details=details or bool(check))


def _remote_session() -> bool:
    """Whether this prompt runs in a Remote Desktop session."""
    return os.environ.get("SESSIONNAME", "").upper().startswith("RDP-")


def _describe(fix: Fix, *, undo: bool, err: bool, again: str) -> None:
    """What the fix changes (to standard error when the output is JSON)."""
    if undo:
        typer.echo(
            err=err,
            message=f"This undoes Prohori's fix {fix.id}: what was there before is put back.",
        )
    else:
        typer.echo(err=err, message=f"{fix.summary} It changes:")
        for setting in fix.settings:
            typer.echo(err=err, message=f"  - {setting.label}")
        if fix.warning:
            typer.echo(err=err, message=f"Note: {fix.warning}")
    if fix.restart:
        typer.echo(err=err, message="It takes effect after a restart.")
    typer.echo(err=err, message="Windows will ask for administrator rights.")
    typer.echo(err=err, message=f"To {'make it again' if undo else 'undo it'}: `{again}`.")


def _list_fixes(client: Client | None, output: OutputFormat) -> None:
    in_effect: list[dict[str, object]] = []
    if client is not None:
        answer = client.send("checkup_fixes")
        if answer.ok:
            in_effect = list(answer.result.get("in_effect", []))
    active = {str(a.get("fix")) for a in in_effect}
    if output is OutputFormat.JSON:
        typer.echo(
            json.dumps(
                {"fixes": [f.as_dict() for f in FIXES.values()], "in_effect": in_effect}, indent=2
            )
        )
        return
    for other in sorted(active - set(FIX_IDS)):
        typer.echo(f"  {sanitize(other)}  in effect")
    width = max(len(i) for i in FIX_IDS) + 2
    for fix in FIXES.values():
        mark = "in effect" if fix.id in active else ""
        restart = " (restart)" if fix.restart else ""
        typer.echo(f"  {fix.id.ljust(width)}{fix.summary}{restart}  {mark}".rstrip())
    if client is None:
        typer.echo("")
        typer.echo("The Prohori service is not running, so fixes in effect cannot be shown.")


def _last_job(client: Client, fix_id: str) -> dict[str, object] | None:
    answer = client.send("checkup_fixes")
    if not answer.ok:
        return None
    jobs = [j for j in answer.result.get("jobs", []) if j.get("fix") == fix_id]
    return jobs[-1] if jobs else None


@checkup_app.command("fix")
def fix_command(
    fix_id: Annotated[str | None, typer.Argument(help="The check to fix (see --list).")] = None,
    undo: Annotated[
        bool, typer.Option("--undo", help="Put back what Prohori changed for this check.")
    ] = False,
    list_fixes: Annotated[
        bool, typer.Option("--list", help="List the fixes and which are in effect.")
    ] = False,
    yes: service_cli.YesOption = False,
    allow_remote_session: Annotated[
        bool,
        typer.Option(
            "--allow-remote-session",
            help="Turn Remote Desktop off even from a Remote Desktop session (it ends it).",
        ),
    ] = False,
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """Fix what the checkup found, or undo a fix. Each fix runs in the Prohori service behind
    the administrator prompt, records what it changes first, and can be undone."""
    if this_system() is not System.WINDOWS:
        typer.echo(
            "error: Prohori makes these changes on Windows only; `prohori checkup` says what to do",
            err=True,
        )
        raise typer.Exit(ExitCode.USAGE)
    if list_fixes or fix_id is None:
        _list_fixes(service_cli.connect_service(), output)
        return
    fix = find_fix(fix_id)
    if fix is None:
        typer.echo(
            f"error: Prohori has no fix for {fix_id!r}; see `prohori checkup fix --list`", err=True
        )
        raise typer.Exit(ExitCode.USAGE)
    if fix.id == "remote-desktop" and not undo and _remote_session() and not allow_remote_session:
        typer.echo(
            "error: this prompt runs in a Remote Desktop session, which turning Remote Desktop "
            "off would end; run it at the PC, or add --allow-remote-session",
            err=True,
        )
        raise typer.Exit(ExitCode.USAGE)
    again = f"prohori checkup fix {fix.id}" if undo else f"prohori checkup fix --undo {fix.id}"
    make_fix(fix, undo=undo, yes=yes, output=output, again=again)


@checkup_app.command("protect")
def protect_command(
    folder: Annotated[str, typer.Argument(metavar="FOLDER", help="Its whole path, D:\\Work.")],
    undo: Annotated[bool, typer.Option("--undo", help="Open the folder again.")] = False,
    yes: service_cli.YesOption = False,
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """Have Windows itself let only programs it knows write into one more folder. It works before
    the first file is lost, while Controlled folder access is on."""
    if this_system() is not System.WINDOWS:
        typer.echo("error: only Windows can keep a folder closed this way", err=True)
        raise typer.Exit(ExitCode.USAGE)
    chosen = folder.replace("/", "\\").rstrip("\\")  # Git Bash and many tools write D:/Work
    fix = folders.parse(f"{folders.PREFIX}{chosen}")
    if fix is None:
        typer.echo("error: name a folder of yours by its whole path, such as D:\\Work", err=True)
        raise typer.Exit(ExitCode.USAGE)
    again = f'prohori checkup protect "{chosen}"' + ("" if undo else " --undo")
    make_fix(fix, undo=undo, yes=yes, output=output, again=again)


def make_fix(fix: Fix, *, undo: bool, yes: bool, output: OutputFormat, again: str) -> None:
    """Say what the fix (or its undo) changes, ask, and have the service do it. ``again`` is the
    command that takes it back."""
    client = service_cli.connect_service()
    if client is None:
        typer.echo(f"error: {service_cli.NOT_RUNNING} Fixes are made by the service.", err=True)
        raise typer.Exit(ExitCode.SERVICE_DOWN)
    _describe(fix, undo=undo, err=output is OutputFormat.JSON, again=again)
    if not yes and not typer.confirm("Go ahead?", default=False):
        typer.echo("Nothing changed.")
        raise typer.Exit(ExitCode.OK)
    executable = service_cli.installed_executable()
    code = service_cli.run_admin(
        executable, admin.admin_arguments("checkup-fix", fix=fix.id, undo=undo)
    )
    job = _last_job(client, fix.id)
    result = job.get("result") if isinstance(job, dict) else None
    if output is OutputFormat.JSON:
        typer.echo(json.dumps({"exit": code, "job": job}, indent=2))
    elif isinstance(result, dict):
        typer.echo(sanitize(str(result.get("detail", ""))))
    if code != admin.AdminExit.OK:
        typer.echo(f"error: {admin.message(code)}", err=True)
        raise typer.Exit(ExitCode.SERVICE_FAILED)
