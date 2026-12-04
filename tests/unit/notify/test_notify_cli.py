# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori notify`` and ``--notify`` on ``triage`` and the lite pipeline."""

import json
import re
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from prohori.cli import app
from prohori.cli.exit_codes import ExitCode
from prohori.notify import channels as channels_module
from prohori.simulate import simulate, write
from tests.unit.notify.conftest import ACCOUNT, ROOT, SAMPLE, SECRET, SLACK, WEBHOOK, FakeServer

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})
LOGS = ROOT / "samples" / "logs"


def _plain(output: str) -> str:
    """Usage errors are drawn in a box that may wrap and colour the text; compare words only."""
    text = re.sub(r"\x1b\[[0-9;]*m", "", output)
    text = re.sub(r"[\u2500-\u257f|+]", " ", text)  # box-drawing and ASCII borders
    return " ".join(text.split())


@pytest.fixture
def webhook(monkeypatch: pytest.MonkeyPatch, server: FakeServer) -> FakeServer:
    monkeypatch.setenv("PROHORI_NOTIFY_WEBHOOK_URL", WEBHOOK)
    monkeypatch.setenv("PROHORI_NOTIFY_WEBHOOK_SECRET", SECRET)
    monkeypatch.setattr(channels_module, "BACKOFF", (0.0, 0.0))  # no waiting between tries
    return server


def _secrets_absent(*texts: str) -> None:
    for text in texts:
        for secret in ("receiver-token", "slack-token", SECRET):
            assert secret not in text


def test_without_channels_it_is_a_usage_error() -> None:
    result = runner.invoke(app, ["notify", str(SAMPLE)])
    assert result.exit_code == ExitCode.USAGE
    assert "no notification channel is configured" in _plain(result.output)


def test_notify_sends_once(webhook: FakeServer) -> None:
    first = runner.invoke(app, ["notify", str(SAMPLE)])
    assert first.exit_code == 0, first.output
    assert "webhook (hooks.example.com)" in first.stderr
    assert ": sent" in first.stderr
    assert len(webhook.requests) == 1
    assert ACCOUNT not in webhook.requests[0].content.decode("utf-8")
    second = runner.invoke(app, ["notify", str(SAMPLE)])
    assert "skipped: already sent" in second.stderr
    third = runner.invoke(app, ["notify", str(SAMPLE), "--again"])
    assert ": sent" in third.stderr
    assert len(webhook.requests) == 2
    _secrets_absent(first.output, second.output, third.output)


def test_dry_run_prints_and_sends_nothing(
    webhook: FakeServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PROHORI_NOTIFY_SLACK_URL", SLACK)
    result = runner.invoke(app, ["notify", str(SAMPLE), "--dry-run", "-c", "slack"])
    assert result.exit_code == 0, result.output
    assert "--- slack:" in result.stdout
    preview = result.stdout.split("\n", 1)[1]
    assert json.loads(preview)["unfurl_links"] is False
    assert not webhook.requests
    _secrets_absent(result.output)


def test_a_failed_delivery_exits_1(webhook: FakeServer) -> None:
    webhook.handlers = [lambda r: httpx.Response(500)]
    result = runner.invoke(app, ["notify", str(SAMPLE)])
    assert result.exit_code == ExitCode.NOTIFY_FAILED
    assert "failed: webhook (hooks.example.com): HTTP 500 after 3 attempts" in result.stderr
    _secrets_absent(result.output)


def test_min_severity_and_unknown_channel(webhook: FakeServer) -> None:
    skipped = runner.invoke(app, ["notify", str(SAMPLE), "--min-severity", "critical"])
    assert skipped.exit_code == 0
    assert ": sent" in skipped.stderr  # the sample is critical
    email = runner.invoke(app, ["notify", str(SAMPLE), "-c", "email"])
    assert email.exit_code == ExitCode.USAGE
    assert "not configured: email" in _plain(email.output)


def test_triage_notify(webhook: FakeServer, tmp_path: Path) -> None:
    args = ["triage", str(LOGS / "account-takeover.jsonl"), "-o", str(tmp_path / "t"), "--notify"]
    result = runner.invoke(app, args)
    assert result.exit_code == ExitCode.ALERTS_FOUND, result.output
    assert ": sent" in result.stderr
    assert len(webhook.requests) == 1
    webhook.handlers = [lambda r: httpx.Response(500)]
    again = runner.invoke(app, [*args, "--exit-zero"])
    assert again.exit_code == 0  # a notification problem never changes triage's exit code
    assert "skipped: already sent" in again.stderr


def test_triage_notify_checks_settings_first(tmp_path: Path) -> None:
    out = tmp_path / "t"
    result = runner.invoke(
        app, ["triage", str(LOGS / "account-takeover.jsonl"), "-o", str(out), "--notify"]
    )
    assert result.exit_code == ExitCode.USAGE
    assert not out.exists()


def test_pipeline_replay_notifies_once_per_incident(
    webhook: FakeServer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PROHORI_NOTIFY_MIN_SEVERITY", "low")  # the scan is a medium incident
    monkeypatch.delenv("PROHORI_NOTIFY_STATE")  # the default: in the pipeline state folder
    write(simulate("web-scanning", seed=1), tmp_path / "sim")
    log = tmp_path / "sim" / "web-scanning.log"
    state = tmp_path / "state"
    args = ["pipeline", "replay", str(log), "--state", str(state), "--no-enrich", "--notify"]
    first = runner.invoke(app, args)
    assert first.exit_code == 0, first.output
    assert len(webhook.requests) == 1
    assert (state / "notify.sqlite3").is_file()
    again = runner.invoke(app, args)
    assert again.exit_code == 0, again.output
    assert len(webhook.requests) == 1  # the same incident is not sent twice
    published = runner.invoke(
        app, ["pipeline", "replay", str(log), "--bootstrap", "localhost:9092", "--notify"]
    )
    assert published.exit_code == ExitCode.USAGE


def test_pipeline_survives_a_broken_notifier(
    webhook: FakeServer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from prohori.cli import notify as notify_cli

    def broken(*args: object) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(notify_cli, "send", broken)
    write(simulate("web-scanning", seed=1), tmp_path / "sim")
    log = tmp_path / "sim" / "web-scanning.log"
    args = ["pipeline", "replay", str(log), "--state", str(tmp_path / "s"), "--no-enrich"]
    result = runner.invoke(app, [*args, "--notify", "-f", "json"])
    assert result.exit_code == 0, result.output
    metrics = json.loads(result.stdout[result.stdout.index("{") :])
    assert metrics["stages"]["incidents"]["notify_errors"] == 1
    assert metrics["tables"]["incidents"] == 1
