# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori pkg check`` and ``prohori pkg lock``."""

import json
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from prohori.cli import pkg
from prohori.cli.app import app
from prohori.cli.exit_codes import ExitCode
from prohori.supply import registry

runner = CliRunner()


def test_check_offline() -> None:
    result = runner.invoke(app, ["pkg", "check", "requests", "some-odd-tool"])
    assert result.exit_code == 0
    assert "nothing odd found" in result.output
    assert "--online asks the registry" in result.output
    result = runner.invoke(app, ["pkg", "check", "-e", "npm", "1odash", "-f", "json"])
    assert result.exit_code == ExitCode.ALERTS_FOUND
    (found,) = json.loads(result.output)["packages"]
    assert found["findings"][0]["kind"] == "confusable"


def test_check_online(monkeypatch: pytest.MonkeyPatch) -> None:
    def answer(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500 if "broken" in str(request.url) else 404)

    def client() -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(answer))

    monkeypatch.setattr(registry, "make_client", client)
    result = runner.invoke(app, ["pkg", "check", "--online", "made-up-name", "broken-one", "a b"])
    assert result.exit_code == ExitCode.ALERTS_FOUND
    assert "PyPI has no such package" in result.output
    assert "could not be asked: pypi.org answered with HTTP 500" in result.output
    assert "not a name PyPI accepts" in result.output


def test_lock(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    file = tmp_path / "requirements.txt"
    file.write_text(f"flask==3.0 --hash=sha256:{'a' * 64}\n", encoding="utf-8")
    result = runner.invoke(app, ["pkg", "lock", str(file)])
    assert (result.exit_code, "every package has a hash" in result.output) == (0, True)
    file.write_text("flask==3.0\n", encoding="utf-8")
    result = runner.invoke(app, ["pkg", "lock", str(file)])
    assert (result.exit_code, "flask: it has no hash" in result.output) == (3, True)
    assert json.loads(runner.invoke(app, ["pkg", "lock", str(file), "-f", "json"]).output)
    assert runner.invoke(app, ["pkg", "lock", str(tmp_path / "x.lock")]).exit_code == 2

    monkeypatch.setattr(pkg, "MAX_NOTES", 1)
    lock = tmp_path / "package-lock.json"
    entry = {
        "resolved": "https://registry.npmjs.org/a.tgz",
        "integrity": "x",
        "hasInstallScript": True,
    }
    packages = {f"node_modules/{n}": entry for n in ("esbuild", "react")}
    lock.write_text(json.dumps({"packages": packages}), encoding="utf-8")
    result = runner.invoke(app, ["pkg", "lock", str(lock)])
    assert result.exit_code == 0
    assert "and 1 more notes" in result.output
    assert "ignore-scripts" in result.output
