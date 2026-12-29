# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori service``: install, start, stop, remove and talk to the Prohori service.

Installing, starting, stopping and removing need administrator rights. The command asks for the
administrator prompt and runs only Prohori's own executable behind it, never your Python
(:mod:`prohori.endpoint.service.admin`). The command group is ``service``, not ``agent``, so it
is never confused with the AI agents that Prohori guards (``prohori agents`` in later steps).
"""

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Annotated, Any

import typer

from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.endpoint.response import CONTAINMENT
from prohori.endpoint.sensors.channels import SYSMON_CHANNEL
from prohori.endpoint.sensors.sysmon import BACKUP_NAME, Feature, Plan, SysmonState, describe, plan
from prohori.endpoint.service import (
    Client,
    ProtocolError,
    Response,
    ServiceUnavailableError,
    UntrustedServerError,
    admin,
    connect,
)
from prohori.endpoint.service.layout import (
    DEFAULT_LAYOUT,
    EXE_NAME,
    LINUX_LAYOUT,
    MACOS_LAYOUT,
    ServiceState,
)
from prohori.parsers import sanitize

service_app = typer.Typer(
    name="service",
    help="Install, start, stop, remove and check the Prohori service that protects this PC.",
    no_args_is_help=True,
    add_completion=False,
)

NOT_RUNNING = (
    "The Prohori service is not running on this PC, so nothing is being watched in the background."
)


#: Set it to 1 to raise the administrator prompt even from an elevated prompt (the live test
#: uses it to run the same path as an ordinary user).
ALWAYS_PROMPT = "PROHORI_ALWAYS_PROMPT"
YesOption = Annotated[bool, typer.Option("--yes", "-y", help="Do not ask for confirmation.")]


def connect_service() -> Client | None:
    """A verified client for the installed service, or ``None``. Replaced in tests."""
    return connect()


def query_service() -> ServiceState:
    """What Windows says about the service (any user may ask). Replaced in tests."""
    if sys.platform == "win32":
        from prohori.endpoint.service import installer

        return installer.query()
    elif sys.platform == "linux":
        from prohori.endpoint.service import linux

        return linux.query()
    elif sys.platform == "darwin":
        from prohori.endpoint.service import macos

        return macos.query()
    else:  # every branch written out, so mypy checks each platform
        return ServiceState(installed=False)


def current_user() -> str | None:
    """The SID of the user running this command, admitted to the pipe. Replaced in tests."""
    if sys.platform == "win32":
        from prohori.endpoint.service import pipe

        return pipe.current_user_sid()
    else:
        return None


def query_sysmon() -> SysmonState:
    """What this PC has of Sysmon (any user may ask). Replaced in tests."""
    if sys.platform == "win32":
        from prohori.endpoint.sensors import sysmon_windows

        return sysmon_windows.sysmon_state()
    else:
        return SysmonState(Feature.UNKNOWN)


def run_admin(executable: Path, args: list[str]) -> int:
    """Run ``executable --admin ...`` as administrator and return its exit code. From an
    elevated prompt the same steps run here, without a new prompt. Replaced in tests."""
    if sys.platform == "win32":
        from prohori.endpoint.service import elevate

        if elevate.is_elevated() and args[1:2] == ["update"]:
            # The new build judges itself: it knows which version has to answer.
            return subprocess.run([str(executable), *args], check=False).returncode  # noqa: S603
        if elevate.is_elevated() and os.environ.get(ALWAYS_PROMPT) != "1":
            from prohori.endpoint.service import acl, installer

            acl.own_as_administrators()  # what these steps write must count as an administrator's
            return admin.run(args[1:], installer.SystemControl(), report=_to_stderr)
        return elevate.relaunch(executable, args)
    elif sys.platform == "linux":
        from prohori.endpoint.service import linux

        if not linux.is_root():
            typer.echo(f"error: {NEEDS_ROOT}", err=True)
            raise typer.Exit(ExitCode.USAGE)
        return admin.run(args[1:], linux.LinuxControl(), report=_to_stderr)
    elif sys.platform == "darwin":
        from prohori.endpoint.service import linux, macos

        if not linux.is_root():
            typer.echo(f"error: {NEEDS_ROOT}", err=True)
            raise typer.Exit(ExitCode.USAGE)
        return admin.run(args[1:], macos.MacControl(), report=_to_stderr)
    else:
        typer.echo("error: the Prohori service runs on Windows, Linux and macOS only", err=True)
        raise typer.Exit(ExitCode.USAGE)


#: Sudo's own path does not hold the folder of the environment, hence the full path.
NEEDS_ROOT = (
    "this needs root. Run it again with sudo and the full path of the command, for example "
    "sudo /opt/prohori/bin/prohori service status"
)


def _to_stderr(text: str) -> None:
    """The last line of what went wrong, without the name of the exception's class."""
    last = text.strip().splitlines()[-1]
    head, colon, rest = last.partition(": ")
    typer.echo(sanitize(rest if colon and " " not in head else last), err=True)


def _admin(executable: Path, args: list[str], done: str) -> None:
    code = run_admin(executable, args)
    if code != admin.AdminExit.OK:
        # On Linux the reason was just written here; there is no Windows event log to point to.
        failed = on_linux() and code == admin.AdminExit.FAILED
        typer.echo(f"error: {'it failed' if failed else admin.message(code)}", err=True)
        raise typer.Exit(ExitCode.SERVICE_FAILED)
    typer.echo(done)


def _confirm(question: str, yes: bool) -> None:
    if not yes and not typer.confirm(question, default=False):
        typer.echo("Nothing changed.")
        raise typer.Exit(ExitCode.OK)


def _wait_for_service(seconds: float = 90) -> Client | None:
    """At its start the service asks Windows for the rules of the firewall before it answers; on a
    busy PC that alone has taken half a minute."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        client = connect_service()
        if client is not None:
            return client
        time.sleep(0.5)
    return None


def send(client: Client, cmd: str, **args: object) -> Response:
    """Send a command; connection and trust problems end the command with a clear message."""
    try:
        return client.send(cmd, **args)
    except UntrustedServerError as error:
        typer.echo(
            f"warning: {sanitize(str(error))}. This could be a program pretending to be "
            "Prohori; nothing was sent.",
            err=True,
        )
        raise typer.Exit(ExitCode.SERVICE_DOWN) from None
    except (ServiceUnavailableError, ProtocolError, OSError) as error:
        typer.echo(f"error: {sanitize(str(error))}", err=True)
        raise typer.Exit(ExitCode.SERVICE_DOWN) from None


def _line(label: str, value: Any) -> str:  # noqa: ANN401 - any JSON value
    return f"  {label + ':':<18} {sanitize(str(value))}"


@service_app.command("status")
def status_command(
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """Show whether the service is running, in which mode, and what needs attention."""
    client = connect_service()
    if client is None:
        state = query_service()
        if output is OutputFormat.JSON:
            typer.echo(json.dumps({"running": False, "installed": state.installed}))
        else:
            typer.echo(NOT_RUNNING)
            if state.installed:
                typer.echo(f"  It is installed ({state.state}); start it: prohori service start")
            else:
                typer.echo("  It is not installed; see: prohori service install --help")
        raise typer.Exit(ExitCode.SERVICE_DOWN)
    answer = send(client, "status")
    if not answer.ok:
        typer.echo(f"error: {sanitize(answer.message)}", err=True)
        raise typer.Exit(ExitCode.SERVICE_DOWN)
    status = dict(answer.result)
    if output is OutputFormat.JSON:
        typer.echo(json.dumps({"running": True, **status}, indent=2))
        return
    typer.echo("The Prohori service is running.")
    level = status.get("level")
    typer.echo(_line("mode", f"{status.get('mode')}{f' (level {level})' if level else ''}"))
    typer.echo(_line("running since", status.get("started")))
    typer.echo(_line("actions in effect", status.get("in_effect")))
    waiting = status.get("proposals")
    how = " (see: prohori respond waiting)" if waiting else ""
    typer.echo(_line("waiting for you", f"{waiting}{how}"))
    if status.get("breaker_tripped"):
        typer.echo(
            "  Prohori limited itself (too many actions) and asks before acting; "
            "`prohori respond reset-limit` lets it act again."
        )
    gap = status.get("last_gap")
    if gap:
        typer.echo(
            f"  Prohori was stopped without notice from {sanitize(str(gap.get('since')))} to "
            f"{sanitize(str(gap.get('until')))}; something may have stopped it."
        )
    for problem in status.get("policy_problems") or []:
        typer.echo(f"  policy problem (the previous policy stays in force): {sanitize(problem)}")
    for problem in status.get("journal_problems") or []:
        typer.echo(f"  audit log problem: {sanitize(problem)}")
    copy = status.get("audit_copy")
    if isinstance(copy, dict):
        where = f"{copy.get('folder')}: {copy.get('state')}"
        typer.echo(f"  Second copy of the audit log's state: {sanitize(where)}")
    _echo_checkup(status)
    _echo_agent_files(status)
    _echo_extensions(status)
    _echo_agents(status)
    _echo_messages(status)
    _echo_notify(status)
    _echo_sensors(status)


def _echo_messages(status: dict[str, Any]) -> None:
    """The windows on the user's screen."""
    messages = status.get("messages")
    if not isinstance(messages, dict):
        return
    if not messages.get("screen"):
        typer.echo("  Messages on the screen: off (policy)")
        return
    notes = [f"{messages.get('shown')} shown"]
    if messages.get("waiting"):
        why = {"nobody": "nobody signed in", "failed": "no window could be opened"}
        notes.append(f"{messages['waiting']} waiting")
        if reason := why.get(str(messages.get("last"))):
            notes.append(reason)
    typer.echo(f"  Messages on the screen: {', '.join(notes)}")


def _echo_notify(status: dict[str, Any]) -> None:
    """Webhook, Slack and mail."""
    notify = status.get("notify")
    if not isinstance(notify, dict):
        return
    if notify.get("problem"):
        typer.echo(f"  Messages elsewhere: notify.env: {sanitize(str(notify['problem']))}")
    for name, channel in dict(notify.get("channels") or {}).items():
        if not channel.get("screen"):
            typer.echo(f"  Messages by {sanitize(name)}: off (policy)")
            continue
        failed = ", the last try failed" if channel.get("last") == "failed" else ""
        waiting = f", {channel['waiting']} waiting" if channel.get("waiting") else ""
        typer.echo(f"  Messages by {sanitize(name)}: {channel.get('shown')} sent{waiting}{failed}")


def _echo_checkup(status: dict[str, Any]) -> None:
    """The service's own checkup: when it last ran, and whether its audit log checks out."""
    checkup = status.get("checkup")
    if not isinstance(checkup, dict):
        return
    if checkup.get("running"):
        typer.echo("  Security checkup: running now")
    last = checkup.get("last_run")
    if not last:
        typer.echo("  Security checkup: not run yet (it runs a few minutes after the start)")
        return
    attention = checkup.get("attention")
    found = "" if attention is None else f", {attention} need attention (prohori checkup)"
    typer.echo(f"  Security checkup: last run {sanitize(str(last))}{found}")
    if checkup.get("audit_ok") is False:
        typer.echo("  The audit log no longer verifies: run prohori audit verify")


def _echo_agent_files(status: dict[str, Any]) -> None:
    """The service's look at the AI agent's files: when, how many, and how many have problems."""
    watch = status.get("agent_files")
    if not isinstance(watch, dict):
        return
    if watch.get("error"):
        typer.echo(f"  Agent files: could not look ({sanitize(str(watch['error']))})")
        return
    last = watch.get("last_look")
    if not last:
        typer.echo("  Agent files: not looked at yet (the service looks every half hour)")
        return
    problems = watch.get("with_problems") or 0
    found = f", {problems} with problems (prohori guard integrity)" if problems else ""
    typer.echo(f"  Agent files: {watch.get('files')} looked at {sanitize(str(last))}{found}")


def _echo_extensions(status: dict[str, Any]) -> None:
    """The service's look at the browser extensions."""
    watch = status.get("extensions")
    if not isinstance(watch, dict):
        return
    if watch.get("error"):
        typer.echo(f"  Browser extensions: could not look ({sanitize(str(watch['error']))})")
        return
    last = watch.get("last_look")
    if not last:
        typer.echo("  Browser extensions: not looked at yet (the service looks every hour)")
        return
    notes = []
    if watch.get("not_read"):
        notes.append(f"{watch['not_read']} files not read")
    if watch.get("outside"):
        notes.append(f"{watch['outside']} outside your profile, not watched")
    if watch.get("skipped"):
        notes.append(f"left for the next look: {'; '.join(map(str, watch['skipped']))}")
    left = sanitize("".join(f", {note}" for note in notes))
    typer.echo(
        f"  Browser extensions: {watch.get('extensions')} looked at {sanitize(str(last))}{left}"
    )


def _echo_agents(status: dict[str, Any]) -> None:
    """The AI agents' process trees the service follows (step 52c)."""
    agents = status.get("agents")
    if not isinstance(agents, dict):
        return
    trees = [t for t in agents.get("trees") or [] if isinstance(t, dict)]
    copies = "on" if agents.get("copies_folders") else "off (the policy cannot restore)"
    typer.echo(f"  AI agents followed: {len(trees)}; copies of their folders {copies}")
    for tree in trees:
        typer.echo(
            f"    {sanitize(str(tree.get('agent')))} ({sanitize(str(tree.get('root')))}): "
            f"{tree.get('processes')} running, {tree.get('deleted')} files deleted; "
            f"{sanitize(str(tree.get('copy')))}"
        )
    if agents.get("not_tracked"):
        typer.echo(f"    {agents['not_tracked']} processes not followed (too many at once)")


def _echo_sensors(status: dict[str, Any]) -> None:
    """The live event channels: which are read, and what Prohori cannot see."""
    sensors = status.get("sensors")
    if not isinstance(sensors, dict):
        return
    typer.echo(_line("events evaluated", status.get("events")))
    if status.get("events_lost"):
        typer.echo(
            f"  {status['events_lost']} events not seen by every rule: late ones (only the "
            "single-event rules saw them) or unreadable ones"
        )
    typer.echo("  Event channels:")
    for channel in sensors.get("channels") or []:
        if not isinstance(channel, dict):
            continue
        line = f"    {sanitize(str(channel.get('name')))}: {sanitize(str(channel.get('state')))}"
        if channel.get("state") == "reading":
            line += f", {channel.get('mapped', 0)} events"
        typer.echo(line)
    gaps = [g for g in sensors.get("gaps") or [] if isinstance(g, str)]
    if gaps:
        typer.echo("  What Prohori cannot see:")
        for gap in gaps:
            typer.echo(f"    - {sanitize(gap)}")


@service_app.command("install")
def install_command(
    source: Annotated[
        Path | None,
        typer.Option(
            "--from",
            help="Windows: the unpacked service build, the folder with prohori-service.exe.",
            show_default=False,
        ),
    ] = None,
    start: Annotated[
        bool, typer.Option("--start/--no-start", help="Start the service once installed.")
    ] = True,
    yes: YesOption = False,
) -> None:
    """Install the service: on Windows from a build (asks for the administrator prompt), on Linux
    from the environment of root this command runs in (with sudo).

    Windows: it is copied to a new folder in C:\\Program Files\\Prohori, starts with Windows in
    observe mode (it only reports), and lets you, SYSTEM and administrators talk to it. Create a
    System Restore point first.
    """
    if on_linux():
        _install_linux(source, start, yes)
        return
    if source is None:
        raise typer.BadParameter("name the folder of the service build", param_hint="--from")
    executable = source / EXE_NAME
    if not executable.is_file():
        raise typer.BadParameter(f"no {EXE_NAME} in {source}", param_hint="--from")
    if query_service().installed:
        typer.echo(f"error: {admin.message(admin.AdminExit.ALREADY_INSTALLED)}", err=True)
        raise typer.Exit(ExitCode.SERVICE_FAILED)
    typer.echo(
        f"This installs the Prohori service from {sanitize(str(source))} into "
        f"{DEFAULT_LAYOUT.install_dir}, with its data in {DEFAULT_LAYOUT.data_dir}.\n"
        "It runs in the background as SYSTEM, starts with Windows, and only reports (observe "
        "mode) until you change the policy. Windows will ask for administrator rights.\n"
        "Create a System Restore point first if you have not."
    )
    _confirm("Install the Prohori service?", yes)
    args = admin.admin_arguments(
        "install", source=source.resolve(), user_sid=current_user(), start=start
    )
    _admin(executable, args, "The Prohori service is installed.")
    if start:
        _until_it_answers()


@service_app.command("update")
def update_command(
    source: Annotated[
        Path | None,
        typer.Option(
            "--from",
            help="The unpacked newer service build, the folder with prohori-service.exe.",
            show_default=False,
        ),
    ] = None,
    yes: YesOption = False,
) -> None:
    """Windows: put a newer build in the place of the installed service (asks for the
    administrator prompt).

    The policy, the audit log and everything in effect stay. If the new one does not start and
    answer, the one before is put back.
    """
    if on_linux():
        typer.echo(
            "error: here the service runs from its Python environment. Update prohori there, then: "
            "sudo prohori service stop, sudo prohori service start",
            err=True,
        )
        raise typer.Exit(ExitCode.USAGE)
    if source is None:
        raise typer.BadParameter("name the folder of the newer build", param_hint="--from")
    executable = source / EXE_NAME
    if not executable.is_file():
        raise typer.BadParameter(f"no {EXE_NAME} in {source}", param_hint="--from")
    if not query_service().installed:
        typer.echo(f"error: {admin.message(admin.AdminExit.NOT_INSTALLED)}", err=True)
        raise typer.Exit(ExitCode.SERVICE_FAILED)
    typer.echo(
        f"This replaces the installed Prohori service with the build in {sanitize(str(source))}. "
        "It is stopped for a moment. Windows will ask for administrator rights."
    )
    _confirm("Update the Prohori service?", yes)
    paused = query_service().state == "stopped"
    args = admin.admin_arguments("update", source=source.resolve())
    done = "The Prohori service is updated."
    if paused:
        done += " It is stopped, so the new version is tried when you start it."
    _admin(executable, args, done)


def _until_it_answers() -> None:
    """Say that it runs only when it answers: the system calls it running a moment before."""
    if _wait_for_service() is None:
        typer.echo("warning: the service was started but does not answer yet", err=True)
        raise typer.Exit(ExitCode.SERVICE_DOWN)
    typer.echo("It is running. Check it any time with: prohori service status")


def on_linux() -> bool:
    """Whether the service runs from this Python, as on Linux and a Mac. Replaced in tests."""
    return sys.platform in {"linux", "darwin"}


def on_mac() -> bool:
    """Replaced in tests."""
    return sys.platform == "darwin"


def _install_linux(source: Path | None, start: bool, yes: bool) -> None:
    if source is not None:
        raise typer.BadParameter("Linux needs no build; leave it out", param_hint="--from")
    if query_service().installed:
        typer.echo(f"error: {admin.message(admin.AdminExit.ALREADY_INSTALLED)}", err=True)
        raise typer.Exit(ExitCode.SERVICE_FAILED)
    typer.echo(
        f"This lets {'launchd' if on_mac() else 'systemd'} run Prohori from {sys.prefix} as root, "
        f"now and at every start, with its data in {data_dir()}.\n"
        "It only reports (observe mode) until you change the policy."
    )
    _confirm("Install the Prohori service?", yes)
    args = admin.admin_arguments("install", source=Path(sys.prefix), start=start)
    _admin(Path(sys.executable), args, "The Prohori service is installed.")
    if start:
        _until_it_answers()


def data_dir() -> Path:
    if on_mac():
        return MACOS_LAYOUT.data_dir
    return (LINUX_LAYOUT if on_linux() else DEFAULT_LAYOUT).data_dir


def installed_executable() -> Path:
    """The installed service's own executable, from the service control manager; refused if it
    is not a Prohori executable in the install folder. On Linux the steps run in this command."""
    state = query_service()
    if not state.installed:
        typer.echo(f"error: {admin.message(admin.AdminExit.NOT_INSTALLED)}", err=True)
        raise typer.Exit(ExitCode.SERVICE_FAILED)
    if on_linux():
        return Path(sys.executable)
    executable = DEFAULT_LAYOUT.installed(state.command_line)
    if executable is None:
        typer.echo(
            f"error: the Prohori service runs {sanitize(state.command_line)}, which is not "
            f"Prohori's executable under {DEFAULT_LAYOUT.install_dir}; nothing was started",
            err=True,
        )
        raise typer.Exit(ExitCode.SERVICE_FAILED)
    return executable


@service_app.command("start")
def start_command() -> None:
    """Start the installed service (asks for the administrator prompt)."""
    executable = installed_executable()
    _admin(executable, ["--admin", "start"], "The Prohori service is started.")
    _until_it_answers()


@service_app.command("stop")
def stop_command(yes: YesOption = False) -> None:
    """Stop the service (asks for the administrator prompt).

    Nothing watches the PC until it is started again; actions in effect stay in effect.
    """
    executable = installed_executable()
    typer.echo("While the service is stopped, nothing watches this PC.")
    _confirm("Stop the Prohori service?", yes)
    _admin(executable, ["--admin", "stop"], "The Prohori service is stopped.")


@service_app.command("look-now")
def look_now_command() -> None:
    """Have the service look now instead of later: at the security settings, your agents' files, the
    browser extensions, what starts by itself, drivers, devices and the network. What it finds
    becomes an alert; `service status` and `story list` show it a moment later."""
    client = connect_service()
    if client is None:
        typer.echo(f"error: {NOT_RUNNING}", err=True)
        raise typer.Exit(ExitCode.SERVICE_DOWN)
    answer = send(client, "look_now")
    if not answer.ok:
        typer.echo(f"error: {sanitize(answer.message)}", err=True)
        raise typer.Exit(ExitCode.SERVICE_FAILED)
    for row in answer.result:
        said = "looking" if row["started"] else sanitize(str(row["detail"]))
        typer.echo(f"  {sanitize(str(row['what']))}: {said}")


@service_app.command("test-message")
def test_message_command() -> None:
    """Have the service show and send one test message, to see that it arrives (asks for the
    administrator prompt). `service status` says afterwards what became of it."""
    executable = installed_executable()
    told = "One message goes to your screen and to every channel of notify.env."
    _admin(executable, ["--admin", "test-message"], told)


def _actions_in_effect() -> list[dict[str, Any]]:
    client = connect_service()
    if client is None:
        return []
    answer = send(client, "actions")
    return list(answer.result or []) if answer.ok else []


@service_app.command("uninstall")
def uninstall_command(
    remove_data: Annotated[
        bool,
        typer.Option(
            "--remove-data",
            help="Also delete the data folder: the audit log, the quarantine and "
            "the policy (refused while quarantined files or disabled entries are recorded).",
        ),
    ] = False,
    yes: YesOption = False,
) -> None:
    """Remove the service (asks for the administrator prompt).

    First every temporary containment is undone (frozen processes, network blocks, isolation);
    if that fails, nothing is removed. Quarantined files and disabled startup entries stay as
    they are, and the data folder with the audit log is kept unless --remove-data.
    """
    executable = installed_executable()
    actions = _actions_in_effect()
    containment = [a for a in actions if a.get("action") in CONTAINMENT]
    kept = [a for a in actions if a.get("action") not in CONTAINMENT]
    typer.echo(f"Undone first: {len(containment)} containment action(s) in effect.")
    for item in containment:
        typer.echo(
            f"  {sanitize(str(item.get('id')))} {sanitize(str(item.get('action')))} "
            f"{sanitize(str(item.get('target')))}"
        )
    if kept:
        typer.echo(f"Kept as they are: {len(kept)} quarantined file(s) or disabled entries.")
    if remove_data:
        typer.echo(f"The data folder {data_dir()} will be deleted, audit log too.")
    else:
        typer.echo(f"The data folder {data_dir()} (audit log, quarantine) is kept.")
    _confirm("Remove the Prohori service?", yes)
    args = admin.admin_arguments("uninstall", remove_data=remove_data)
    _admin(executable, args, "The Prohori service is removed.")


SYSMON_TERMS = "https://learn.microsoft.com/sysinternals/license-terms"


def _sysmon_channel_state() -> str | None:
    client = connect_service()
    if client is None:
        return None
    answer = send(client, "status")
    sensors = (answer.result or {}).get("sensors") if answer.ok else None
    for channel in (sensors or {}).get("channels") or []:
        if isinstance(channel, dict) and channel.get("name") == SYSMON_CHANNEL:
            return str(channel.get("state"))
    return None


@service_app.command("sysmon")
def sysmon_command(
    install: Annotated[
        bool,
        typer.Option(
            "--install",
            help="Install Sysmon with Prohori's configuration, or give an installed Sysmon "
            "Prohori's configuration (asks for the administrator prompt).",
        ),
    ] = False,
    yes: YesOption = False,
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """Show whether Sysmon is installed, or set it up for Prohori.

    Sysmon (Microsoft) logs process starts with hashes, network connections, DNS lookups and
    file and registry changes, which Windows does not log by default. Prohori never ships it: it
    is built into recent Windows (an optional feature) or installed from Sysinternals.
    """
    state = query_sysmon()
    step = plan(state)
    if not install:
        reading = _sysmon_channel_state()
        if output is OutputFormat.JSON:
            typer.echo(
                json.dumps(
                    {
                        "feature": state.feature.value,
                        "service": state.service,
                        "running": state.running,
                        "plan": step.value,
                        "prohori_reads_it": reading == "reading",
                    }
                )
            )
            return
        typer.echo(describe(state))
        if reading is not None:
            typer.echo(
                "Prohori reads its events."
                if reading == "reading"
                else f"Prohori's service does not read it ({sanitize(reading)})."
            )
        if step is not Plan.UNAVAILABLE:
            typer.echo("Set it up for Prohori: prohori service sysmon --install")
        return
    executable = installed_executable()
    if step is Plan.UNAVAILABLE:
        typer.echo(f"error: {admin.message(admin.AdminExit.SYSMON_UNAVAILABLE)}", err=True)
        raise typer.Exit(ExitCode.SERVICE_FAILED)
    if step is Plan.RECONFIGURE:
        typer.echo(
            f"Sysmon is installed (service {sanitize(state.service or '')}). Its configuration "
            "will be replaced with Prohori's; the current one is saved first to "
            f"{DEFAULT_LAYOUT.state_dir / BACKUP_NAME} (restore it with `reg import`)."
        )
    else:
        if step is Plan.ENABLE_AND_INSTALL:
            typer.echo("Windows' built-in Sysmon will be turned on (a restart may be needed).")
        typer.echo(
            "Sysmon will be installed with Prohori's configuration (clipboard capture and "
            "copies of deleted files are off). Installing it accepts Microsoft's licence terms "
            f"for Sysmon: {SYSMON_TERMS}"
        )
    _confirm("Go ahead?", yes)
    args = ["--admin", "sysmon"]
    if step is not Plan.RECONFIGURE:
        args.append("--accept-eula")
    _admin(
        executable,
        args,
        "Sysmon is set up. Prohori starts reading its events within a minute "
        "(`prohori service status` shows it).",
    )
