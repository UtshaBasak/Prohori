# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``python -m prohori.endpoint.mcp.run --name NAME -- COMMAND...``: the proxy as a process
(step 50b).

Claude Code starts this in place of the MCP server; it starts the server and passes each
newline-delimited JSON-RPC message through :class:`~prohori.endpoint.mcp.proxy.Proxy`, one
thread per direction. The server's standard error passes straight through. When either side
ends, the server's input is closed; when the proxy ends normally, the server is stopped, and on
Windows the processes it started too. It also ends when the proxy is killed (:mod:`.lifetime`).
A suspension is written to standard error (Claude Code keeps it in its MCP log) and sent to the
Prohori service, when one runs, which raises PRH-WIN-012.
"""

import contextlib
import json
import os
import subprocess
import sys
import threading
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import IO, Any

from prohori.endpoint.guard import record as service
from prohori.endpoint.guard.settings import McpRule
from prohori.endpoint.mcp import lifetime
from prohori.endpoint.mcp.pins import PinStore
from prohori.endpoint.mcp.proxy import Out, Proxy, invalid
from prohori.endpoint.mcp.seal import SealedPins
from prohori.endpoint.onpath import on_path

ALERT_COMMAND = "mcp_alert"
#: The made-up server of ``prohori drill agents``.
DRILL = ("-m", "prohori.endpoint.mcp.drillserver")


def _say(text: str) -> None:
    """A line on standard error (Claude Code keeps a server's in its MCP log)."""
    sys.stderr.write(f"prohori mcp: {text}\n")
    sys.stderr.flush()


def program(command: Sequence[str]) -> list[str]:
    """The command with its program found on ``PATH`` (``npx`` is ``npx.cmd`` on Windows)."""
    found = on_path(command[0])
    return [found or command[0], *command[1:]]


def pins_for(command: Sequence[str]) -> PinStore:
    """The records of what was approved. Those of the drill begin anew each time, in a folder of its
    own: were the service to keep them, the next drill would look like a record somebody changed."""
    if tuple(command[1:]) == DRILL and command[0] == sys.executable:
        return PinStore()
    return SealedPins()


def send_alert(server: str, why: str, data: dict[str, Any]) -> None:
    """Tell the user and the service that a server was suspended."""
    _say(f"suspended {server!r}: {why}")
    service.send({"server": server[:200], "why": why[:300], **data}, command=ALERT_COMMAND)


def _stop(process: subprocess.Popen[bytes]) -> None:
    """Stop the server and what it started (``npx`` starts node, for one)."""
    if process.poll() is not None:
        return
    # Windows: the process and every one it started
    taskkill = Path(os.environ.get("SYSTEMROOT", "C:\\Windows")) / "System32" / "taskkill.exe"
    if os.name == "nt" and taskkill.is_file():
        subprocess.run(  # noqa: S603 - taskkill, the server's own process id
            [str(taskkill), "/F", "/T", "/PID", str(process.pid)],
            capture_output=True,
            check=False,
            timeout=30,
        )
    process.kill()
    process.wait(timeout=30)


class Pump:
    """Moves messages both ways through one :class:`Proxy` (its state behind one lock)."""

    def __init__(self, proxy: Proxy, client_out: IO[bytes], server_in: IO[bytes]) -> None:
        self.proxy = proxy
        self.client_out = client_out
        self.server_in = server_in
        self._lock = threading.Lock()
        self._client_lock = threading.Lock()

    def _send(self, outs: list[Out], original: tuple[object, str] | None = None) -> None:
        for out in outs:
            if original is not None and out.message is original[0]:
                text = original[1]  # passed on unchanged: as it came, byte for byte
            else:
                text = json.dumps(out.message, ensure_ascii=False)
            line = (text + "\n").encode("utf-8")
            if out.to == "server":
                self.server_in.write(line)
                self.server_in.flush()
            else:
                with self._client_lock:
                    self.client_out.write(line)
                    self.client_out.flush()

    def _messages(self, source: IO[bytes], handle: Callable[[object], list[Out]]) -> None:
        for raw in source:
            text = raw.decode("utf-8", errors="replace").strip()
            if not text:
                continue
            try:
                message = json.loads(text)
            except ValueError:
                self._bad_line(handle, text)
                continue
            with self._lock:
                outs = handle(message)
            self._send(outs, (message, text))

    def _bad_line(self, handle: Callable[[object], list[Out]], text: str) -> None:
        if handle == self.proxy.from_client:
            self._send([Out("client", invalid(text))])
        else:  # a server must write only messages; anything else is dropped, and said
            _say(f"dropped a line that is not JSON: {text[:120]!r}")

    def from_client(self, source: IO[bytes]) -> None:
        try:
            self._messages(source, self.proxy.from_client)
        except (OSError, ValueError):  # the server went away while a message was sent
            return
        finally:
            with contextlib.suppress(OSError):
                self.server_in.close()

    def from_server(self, source: IO[bytes]) -> None:
        try:
            self._messages(source, self.proxy.from_server)
        except (OSError, ValueError):
            return


def run(
    name: str,
    command: Sequence[str],
    *,
    rules: tuple[McpRule, ...] = (),
    secret_allow_paths: tuple[str, ...] = (),
    pins: PinStore | None = None,
    stdin: IO[bytes] | None = None,
    stdout: IO[bytes] | None = None,
    env: Mapping[str, str] | None = None,
) -> int:
    """Run ``command`` as the MCP server ``name`` behind the proxy; its exit code. ``env`` is
    the server's environment (by default the proxy's own)."""
    proxy = Proxy(
        name,
        pins or PinStore(),
        rules,
        alert=lambda why, data: send_alert(name, why, data),
        secret_allow_paths=secret_allow_paths,
    )
    process = lifetime.start(
        program(command),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        env=dict(env) if env is not None else None,
    )
    if process.stdin is None or process.stdout is None:  # pragma: no cover - PIPE was given
        msg = "the server's input and output could not be opened"
        raise OSError(msg)
    pump = Pump(proxy, stdout or sys.stdout.buffer, process.stdin)
    client = threading.Thread(
        target=pump.from_client, args=(stdin or sys.stdin.buffer,), daemon=True
    )
    client.start()
    try:
        pump.from_server(process.stdout)
        return process.wait()
    finally:
        _stop(process)
        for stream in (process.stdin, process.stdout):
            with contextlib.suppress(OSError):
                stream.close()


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point: ``--name NAME -- COMMAND...`` (``prohori mcp wrap`` writes this). The
    allow-lists come from the installed policy, which only administrators can change."""
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) < 4 or args[0] != "--name" or args[2] != "--":
        _say("usage: python -m prohori.endpoint.mcp.run --name NAME -- COMMAND...")
        return 2
    from prohori.endpoint.agents.credentials import CredentialError, resolve
    from prohori.endpoint.guard.hook import installed_settings

    try:
        env = resolve(os.environ)  # keys moved to the credential store (step 51c)
    except CredentialError as error:
        _say(f"MCP server {args[1]!r} was not started: {error}")
        return 2
    settings = installed_settings()
    return run(
        args[1],
        args[3:],
        rules=settings.mcp_rules,
        secret_allow_paths=settings.secret_allow_paths,
        pins=pins_for(args[3:]),
        env=env,
    )


if __name__ == "__main__":
    raise SystemExit(main())
