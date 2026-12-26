# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The address, the browser, the command, and one real run over loopback."""

import os
import re
import signal
import socket
import subprocess
import sys
import webbrowser
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from prohori.cli import app
from prohori.ui import server
from tests.unit.ui.conftest import make_incident, write_folder

runner = CliRunner()


@pytest.fixture(autouse=True)
def own_folder(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> Path:
    """No test writes into the real folder of the person who runs it."""
    folder = tmp_path_factory.mktemp("home")
    for name in ("LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_CACHE_HOME"):
        monkeypatch.setenv(name, str(folder))
    return folder


@pytest.fixture
def served(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """What would be served and opened, without doing either."""
    seen: list[Any] = []

    def serve(application: object, listener: socket.socket) -> None:
        listener.close()
        seen.append(application)

    def browser(url: str) -> bool:
        seen.append(url)
        return True

    monkeypatch.setattr(server, "serve", serve)
    monkeypatch.setattr(server, "open_browser", browser)
    return seen


def test_the_browser_gets_a_ticket_and_the_person_the_link(
    served: list[Any], tmp_path: Path
) -> None:
    write_folder(tmp_path, [make_incident(1)])
    done = runner.invoke(app, ["ui", str(tmp_path), "--port", "0"])
    assert done.exit_code == 0, done.output
    opened, application = served
    printed = re.findall(r"http://127\.0\.0\.1:\d+/open\?key=\S+", done.output)
    assert len(printed) == 1
    assert len(done.output.splitlines()) == 1
    assert "Ctrl+C" in done.output
    assert opened != printed[0]
    access = application.access
    assert printed[0].endswith(access.key)
    assert access.admits(opened.partition("key=")[2])


def test_only_the_link_is_printed_when_asked(served: list[Any], tmp_path: Path) -> None:
    write_folder(tmp_path, [make_incident(1)])
    done = runner.invoke(app, ["ui", str(tmp_path), "--port", "0", "--no-open"])
    assert "Open this link: http://" in done.output
    assert len(served) == 1


def test_other_computers_are_warned_about(
    served: list[Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    listener = server.listen("127.0.0.1", 0)
    monkeypatch.setattr(server, "listen", lambda *_: listener)
    done = runner.invoke(app, ["ui", "--host", "192.0.2.5", "--no-open"])
    assert "not encrypted" in done.output
    assert served[0].access.answers_to("192.0.2.5:80")


def test_mistakes_are_told_before_anything_opens(served: list[Any], tmp_path: Path) -> None:
    assert runner.invoke(app, ["ui", str(tmp_path / "nowhere")]).exit_code == 2
    write_folder(tmp_path, [make_incident(1)])
    with server.listen("127.0.0.1", 0) as taken:
        port = str(taken.getsockname()[1])
        done = runner.invoke(app, ["ui", str(tmp_path), "--port", port])
    assert done.exit_code == 2
    assert "another port" in " ".join(done.output.split())
    assert served == []


def test_an_address_that_is_none() -> None:
    with pytest.raises(server.AddressError, match="not an address"):
        server.listen("no such host", 0)


def test_the_address_to_open() -> None:
    with server.listen("127.0.0.1", 0) as listener:
        port = listener.getsockname()[1]
        assert server.address_of(listener, "0.0.0.0") == f"http://127.0.0.1:{port}/"  # noqa: S104
        assert server.address_of(listener, "::1") == f"http://[::1]:{port}/"
    assert server.link("http://localhost:1/", "a b") == "http://localhost:1/open?key=a+b"
    assert server.own_name()


def test_no_browser_without_a_screen(monkeypatch: pytest.MonkeyPatch) -> None:
    opened: list[str] = []

    def remember(url: str) -> bool:
        opened.append(url)
        return True

    monkeypatch.setattr(webbrowser, "open", remember)
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    assert not server.open_browser("http://x/")
    monkeypatch.setenv("DISPLAY", ":0")
    assert server.open_browser("http://x/")
    assert opened == ["http://x/"]
    monkeypatch.setattr(sys, "platform", "darwin")
    assert server.can_open_browser()

    def broken(_url: str) -> bool:
        raise webbrowser.Error("none")

    monkeypatch.setattr(webbrowser, "open", broken)
    assert not server.open_browser("http://x/")


def test_a_real_run(tmp_path: Path) -> None:
    """The command as a user starts it, over loopback, until it is stopped."""
    write_folder(tmp_path, [make_incident(1)])
    command = [sys.executable, "-m", "prohori", "ui", str(tmp_path), "--port", "0", "--no-open"]
    running = subprocess.Popen(  # noqa: S603 - this Python, our own code
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env={**os.environ, "PYTHONUNBUFFERED": "1"},
    )
    try:
        assert running.stdout is not None
        link = running.stdout.readline().split("link: ")[1].split(" ")[0]
        with httpx.Client(trust_env=False, timeout=30, follow_redirects=True) as client:
            answer = client.get(link)
            assert answer.status_code == 200
            assert "Incident number 1" in answer.text
            assert "server" not in answer.headers
            if sys.platform != "win32":  # Windows sends Ctrl+C to a whole console only
                running.send_signal(signal.SIGINT)
                assert running.wait(timeout=30) == 0
                assert running.stderr is not None
                assert "Traceback" not in running.stderr.read()
    finally:
        running.kill()
        running.communicate(timeout=30)
