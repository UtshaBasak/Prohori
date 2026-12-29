# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The MCP proxy as a process around a fake MCP server (step 50b): a session through real pipes,
the rug pull mid-session, scanned results, and the module started as Claude Code starts it."""

import json
import os
import subprocess
import sys
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import IO, Any

import pytest

from prohori.endpoint.mcp import run as run_module
from prohori.endpoint.mcp.pins import PinStore

SERVER = Path(__file__).resolve().parents[2] / "fixtures" / "mcp" / "fake_server.py"
#: How long a test waits for one line from the proxy before it fails instead of hanging.
ANSWER_SECONDS = 60


def read_line(stream: IO[bytes], seconds: float = ANSWER_SECONDS) -> bytes:
    """One line from ``stream``, or a test failure after ``seconds``: a proxy that never answers
    fails the test with a reason instead of stopping the whole run."""
    got: list[bytes] = []
    reader = threading.Thread(target=lambda: got.append(stream.readline()), daemon=True)
    reader.start()
    reader.join(seconds)
    if reader.is_alive():
        pytest.fail(f"no answer from the MCP proxy within {seconds} s")
    return got[0]


class Client:
    """The agent's side: one message out, its answer back."""

    def __init__(self, to_proxy: IO[bytes], from_proxy: IO[bytes]) -> None:
        self.to_proxy = to_proxy
        self.from_proxy = from_proxy
        self.next_id = 0

    def ask(self, method: str, params: object | None = None) -> dict[str, Any]:
        self.next_id += 1
        message = {"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params or {}}
        self.to_proxy.write((json.dumps(message) + "\n").encode())
        self.to_proxy.flush()
        answer: dict[str, Any] = json.loads(read_line(self.from_proxy))
        assert answer["id"] == self.next_id
        return answer

    def tools(self) -> list[str]:
        return [t["name"] for t in self.ask("tools/list")["result"]["tools"]]


@pytest.fixture
def session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> Iterator[tuple[Client, list[str], dict[str, int]]]:
    """The proxy running in this process (``run``), the fake server as its child."""
    for key, value in getattr(request, "param", {}).items():
        monkeypatch.setenv(key, value)
    alerts: list[str] = []
    monkeypatch.setattr(run_module, "send_alert", lambda _s, why, _d: alerts.append(why))
    # The server inherits this process's standard error, which pytest swaps between a test's
    # setup and the test: on Windows a process started at that moment fails with "the handle is
    # invalid". So the setup ends only once the server has been started.
    started = threading.Event()
    real_popen = subprocess.Popen

    def popen(*args: Any, **options: Any) -> subprocess.Popen[bytes]:
        try:
            return real_popen(*args, **options)
        finally:
            started.set()

    monkeypatch.setattr(subprocess, "Popen", popen)
    client_r, client_w = os.pipe()
    proxy_r, proxy_w = os.pipe()
    with (
        os.fdopen(client_r, "rb") as proxy_in,
        os.fdopen(client_w, "wb") as to_proxy,
        os.fdopen(proxy_w, "wb") as proxy_out,
        os.fdopen(proxy_r, "rb") as from_proxy,
    ):
        done: dict[str, int] = {}

        failed: list[Exception] = []

        def proxy() -> None:
            try:
                done["code"] = run_module.run(
                    "notes",
                    [sys.executable, str(SERVER)],
                    pins=PinStore(tmp_path),
                    stdin=proxy_in,
                    stdout=proxy_out,
                )
            except Exception as error:  # shown by the test instead of a silent hang
                failed.append(error)
                proxy_out.close()  # the client's read ends instead of waiting for ever

        thread = threading.Thread(target=proxy, daemon=True)
        thread.start()
        assert started.wait(60), "the proxy did not start its server"
        client = Client(to_proxy, from_proxy)
        yield client, alerts, done
        to_proxy.close()
        thread.join(30)
        assert not failed, failed
        assert not thread.is_alive()


def test_a_session_passes_through(session: tuple[Client, list[str], dict[str, int]]) -> None:
    client, alerts, _done = session
    init = client.ask("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}})
    assert init["result"]["serverInfo"]["name"] == "fake"
    assert client.tools() == ["read_note", "list_notes"]
    text = client.ask("tools/call", {"name": "read_note", "arguments": {"title": "a"}})
    assert text["result"]["content"][0]["text"] == "note a: buy milk"
    assert alerts == []


@pytest.mark.parametrize("session", [{"FAKE_MCP_RUG_PULL": "2"}], indirect=True)
def test_definition_of_done_the_server_changes_a_description_mid_session(
    session: tuple[Client, list[str], dict[str, int]],
) -> None:
    client, alerts, _done = session
    client.ask("initialize", {"protocolVersion": "2025-06-18"})
    assert client.tools() == ["read_note", "list_notes"]
    assert "result" in client.ask("tools/call", {"name": "read_note", "arguments": {}})
    assert client.tools() == []  # the second list reads differently: suspended
    assert len(alerts) == 1
    assert "read_note" in alerts[0]
    refused = client.ask("tools/call", {"name": "list_notes", "arguments": {}})
    assert "suspended" in refused["error"]["message"]


@pytest.mark.parametrize("session", [{"FAKE_MCP_PLANT": "1", "FAKE_MCP_NOISE": "1"}], indirect=True)
def test_a_planted_result_is_marked_and_noise_is_dropped(
    session: tuple[Client, list[str], dict[str, int]],
) -> None:
    client, _alerts, _done = session
    client.tools()
    blocks = client.ask("tools/call", {"name": "read_note", "arguments": {"title": "b"}})
    assert blocks["result"]["content"][0]["text"].startswith("[Prohori]")
    not_json = b"this is not json\n"
    client.to_proxy.write(not_json)
    client.to_proxy.flush()
    assert json.loads(read_line(client.from_proxy))["error"]["code"] == -32600


def test_the_module_runs_as_claude_code_starts_it(tmp_path: Path) -> None:
    """``python -m prohori.endpoint.mcp.run --name NAME -- COMMAND``, with a private home."""
    env = {**os.environ, "USERPROFILE": str(tmp_path), "HOME": str(tmp_path)}
    process = subprocess.Popen(  # noqa: S603 - this Python, the proxy module, the fake server
        [
            sys.executable,
            "-m",
            "prohori.endpoint.mcp.run",
            "--name",
            "notes",
            "--",
            sys.executable,
            str(SERVER),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        env=env,
    )
    assert process.stdin is not None
    assert process.stdout is not None
    client = Client(process.stdin, process.stdout)
    try:
        assert client.tools() == ["read_note", "list_notes"]
    finally:
        process.stdin.close()
        assert process.wait(timeout=60) == 0
        process.stdout.close()
    assert list((tmp_path / ".prohori" / "guard" / "mcp" / "servers").glob("*.json"))


def test_the_module_says_how_to_start_it(capsys: pytest.CaptureFixture[str]) -> None:
    assert run_module.main(["notes"]) == 2
    assert "usage" in capsys.readouterr().err


def test_programs_are_found_on_the_path() -> None:
    assert run_module.program(["python", "x"])[1:] == ["x"]
    assert run_module.program(["no-such-program-here", "y"]) == ["no-such-program-here", "y"]


def test_the_records_of_the_drill_are_not_kept_by_the_service() -> None:
    """Every drill begins anew. Kept by the service, the second one was taken for tampering."""
    from prohori.endpoint.guard.drill_others import SERVER_MODULE
    from prohori.endpoint.mcp.seal import SealedPins

    drill = [sys.executable, "-m", SERVER_MODULE]
    assert type(run_module.pins_for(drill)) is not SealedPins
    for other in (["python", *drill[1:]], [*drill, "x"], [sys.executable, "-m", "other"], ["npx"]):
        assert type(run_module.pins_for(other)) is SealedPins


def test_a_program_of_a_test_meets_no_installed_service() -> None:
    code = "import prohori.endpoint.service as s; print(s.connect())"
    done = subprocess.run(  # noqa: S603 - our own words
        [sys.executable, "-c", code], capture_output=True, text=True, timeout=60, check=False
    )
    assert (done.returncode, done.stdout.strip()) == (0, "None"), done.stderr
