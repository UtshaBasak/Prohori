# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori explain``: off by default, the payload preview, mock answers and fallbacks."""

import json
import secrets
from pathlib import Path

import pytest
from typer.testing import CliRunner

from prohori.cli import app
from prohori.cli.exit_codes import ExitCode
from prohori.llm import payload as payload_module
from tests.unit.llm.conftest import (
    SAMPLE,
    SECRET_KEY,
    USER,
    isolated_settings,
    no_network,
    personal_incident,
)

__all__ = ["isolated_settings", "no_network"]  # autouse: no network, no real settings

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})


@pytest.fixture
def incident_file(tmp_path: Path) -> Path:
    path = tmp_path / "incident.json"
    path.write_text(personal_incident().model_dump_json(), encoding="utf-8")
    return path


def test_off_by_default_exits_cleanly(incident_file: Path) -> None:
    result = runner.invoke(app, ["explain", str(incident_file)])
    assert result.exit_code == 0, result.output
    assert "The LLM analyst is off" in result.stdout
    assert "nothing was sent" in result.stdout


def test_show_payload_prints_the_redacted_payload(incident_file: Path) -> None:
    result = runner.invoke(app, ["explain", str(incident_file), "--show-payload", "--mask-ips"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["id"] == personal_incident().id
    assert USER not in result.stdout
    assert "203.0.113.7" not in result.stdout
    assert "nothing was sent" in result.stderr


def test_mock_provider_answers(incident_file: Path) -> None:
    result = runner.invoke(app, ["explain", str(incident_file), "--provider", "mock"])
    assert result.exit_code == 0, result.output
    assert "## Summary" in result.stdout
    assert "by mock" in result.stderr
    kept = runner.invoke(
        app, ["explain", str(incident_file), "--provider", "mock", "--keep-pseudonyms"]
    )
    assert "[user:" in kept.stdout


def test_gemini_without_a_key_falls_back(incident_file: Path) -> None:
    result = runner.invoke(app, ["explain", str(incident_file), "--provider", "gemini"])
    assert result.exit_code == 0, result.output
    assert "local, without the model" in result.stderr
    assert "nothing was sent: GEMINI_API_KEY is not set" in result.stderr
    assert "## Summary" in result.stdout


def test_gemini_with_a_key_warns_about_the_free_tier(
    incident_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from prohori.cli import explain as explain_cli
    from tests.unit.llm.test_providers import _answer, _client

    monkeypatch.setenv("GEMINI_API_KEY", SECRET_KEY)
    monkeypatch.setenv("PROHORI_LLM_PROVIDER", "gemini")
    from prohori.llm.provider import GeminiProvider

    monkeypatch.setattr(
        explain_cli,
        "make_provider",
        lambda name, settings, model: GeminiProvider(
            settings.api_key,
            model or settings.model_for(name),
            timeout=settings.timeout,
            client=_client(_answer("## Summary\nfrom gemini")),
        ),
    )
    result = runner.invoke(app, ["explain", str(incident_file)])
    assert result.exit_code == 0, result.output
    assert "free tier" in result.stderr
    assert "from gemini" in result.stdout
    assert "900 tokens in, 120 out" in result.stderr
    assert SECRET_KEY not in result.output
    monkeypatch.setenv("PROHORI_LLM_TIER", "paid")
    paid = runner.invoke(app, ["explain", str(incident_file)])
    assert "free tier" not in paid.stderr


def test_redaction_failure_sends_nothing(
    incident_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(payload_module, "find_leaks", lambda text, values: ["x"])
    result = runner.invoke(app, ["explain", str(incident_file), "--provider", "mock"])
    assert result.exit_code == ExitCode.REDACTION_FAILED
    assert "nothing was sent" in result.stderr


def test_bad_settings_and_input(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PROHORI_LLM_PROVIDER", "openai")
    bad = runner.invoke(app, ["explain", str(SAMPLE)])
    assert bad.exit_code == ExitCode.USAGE
    monkeypatch.delenv("PROHORI_LLM_PROVIDER")
    missing = runner.invoke(app, ["explain", str(tmp_path / "none.json")])
    assert missing.exit_code == ExitCode.USAGE


def test_ask_offline_shows_the_matching_sources() -> None:
    result = runner.invoke(app, ["ask", "how do I respond to password spraying?"])
    assert result.exit_code == 0, result.output
    assert "nothing was sent: the LLM analyst is off" in result.stderr
    assert "## Best matching sources" in result.stdout
    assert "Password Spraying" in result.stdout


def test_ask_with_mock_about_an_incident(incident_file: Path) -> None:
    result = runner.invoke(
        app, ["ask", "what happened?", "--provider", "mock", "-f", str(incident_file)]
    )
    assert result.exit_code == 0, result.output
    assert "Answer by mock" in result.stderr
    assert "Sources:" in result.stdout
    assert "[S1]" in result.stdout
    preview = runner.invoke(app, ["ask", "q", "-f", str(incident_file), "--show-payload"])
    assert preview.exit_code == 0
    assert USER not in preview.stdout
    assert runner.invoke(app, ["ask", "q", "--show-payload"]).exit_code == ExitCode.USAGE
    assert runner.invoke(app, ["ask", "  "]).exit_code == ExitCode.USAGE


def test_explain_reports_a_rejected_answer(
    incident_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from prohori.cli import explain as explain_cli
    from prohori.llm.provider import MockProvider

    monkeypatch.setattr(
        explain_cli, "MockProvider", lambda: MockProvider(script=["Block 198.51.100.250 now."])
    )
    result = runner.invoke(app, ["explain", str(incident_file), "--provider", "mock"])
    assert result.exit_code == 0, result.output
    assert "the answer was rejected" in result.stderr
    assert "198.51.100.250" in result.stderr
    assert "## Summary" in result.stdout


PROVIDERS = ["none", "mock", "gemini", "ollama", "openai-compatible"]


def test_show_payload_is_identical_for_every_provider(
    incident_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The redaction key and fence nonce are random per run; fix them to compare runs.
    monkeypatch.setattr(payload_module, "new_nonce", lambda: "0123abcd")
    monkeypatch.setattr(secrets, "token_bytes", lambda n: b"k" * n)
    monkeypatch.setenv("PROHORI_LLM_BASE_URL", "https://api.example.com/v1")  # not even checked
    shown = {
        name: runner.invoke(
            app, ["explain", str(incident_file), "--show-payload", "--provider", name]
        )
        for name in PROVIDERS
    }
    for name, result in shown.items():
        assert result.exit_code == 0, (name, result.output)
        assert "nothing was sent" in result.stderr
    assert len({r.stdout for r in shown.values()}) == 1
    assert USER not in shown["ollama"].stdout


def _fake_http(monkeypatch: pytest.MonkeyPatch, answer: dict[str, object]) -> list[str]:
    """Route the CLI's providers to an in-process fake server; return the URLs requested."""
    import httpx

    from prohori.llm import provider as provider_module

    urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        urls.append(str(request.url))
        return httpx.Response(200, json=answer)

    monkeypatch.setattr(
        provider_module,
        "make_client",
        lambda endpoint, timeout: httpx.Client(transport=httpx.MockTransport(handler)),
    )
    return urls


def test_ollama_runs_locally(incident_file: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    urls = _fake_http(
        monkeypatch,
        {
            "message": {"content": "## Summary\nfrom ollama"},
            "prompt_eval_count": 5,
            "eval_count": 2,
        },
    )
    monkeypatch.setenv("PROHORI_LLM_MODEL", "llama3.2")
    result = runner.invoke(
        app, ["explain", str(incident_file), "--provider", "ollama", "--max-tool-calls", "0"]
    )
    assert result.exit_code == 0, result.output
    assert "a model on this machine (127.0.0.1); nothing leaves it" in result.stderr
    assert "by ollama (llama3.2, 5 tokens in, 2 out)" in result.stderr
    assert "free tier" not in result.stderr
    assert "from ollama" in result.stdout
    assert urls == ["http://127.0.0.1:11434/api/chat"]
    # A cloud model is asked for through the same server, and is not run here.
    result = runner.invoke(
        app,
        ["explain", str(incident_file), "--provider", "ollama", "--model", "big:120b-cloud"],
    )
    assert "sent to Ollama's cloud" in result.stderr
    assert "nothing leaves it" not in result.stderr


def test_ollama_needs_a_model_and_a_local_url(
    incident_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    urls = _fake_http(monkeypatch, {})
    no_model = runner.invoke(app, ["explain", str(incident_file), "--provider", "ollama"])
    assert no_model.exit_code == 0, no_model.output
    assert "nothing was sent: PROHORI_LLM_MODEL is not set" in no_model.stderr
    monkeypatch.setenv("PROHORI_LLM_BASE_URL", "http://192.0.2.7:11434")
    remote = runner.invoke(
        app, ["explain", str(incident_file), "--provider", "ollama", "--model", "m"]
    )
    assert "nothing was sent" in remote.stderr
    assert "PROHORI_LLM_ALLOW_REMOTE" in remote.stderr
    assert "## Summary" in remote.stdout
    assert urls == []


def test_openai_compatible_remote_warns(
    incident_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    urls = _fake_http(monkeypatch, {"choices": [{"message": {"content": "## Summary\nhosted"}}]})
    monkeypatch.setenv("PROHORI_LLM_PROVIDER", "openai-compatible")
    monkeypatch.setenv("PROHORI_LLM_BASE_URL", "https://api.example.com/v1")
    monkeypatch.setenv("PROHORI_LLM_MODEL", "some-model")
    monkeypatch.setenv("PROHORI_LLM_API_KEY", SECRET_KEY)
    result = runner.invoke(app, ["explain", str(incident_file), "--max-tool-calls", "0"])
    assert result.exit_code == 0, result.output
    assert "sent to api.example.com" in result.stderr
    assert "by openai-compatible (some-model)" in result.stderr
    assert "hosted" in result.stdout
    assert SECRET_KEY not in result.output
    assert urls == ["https://api.example.com/v1/chat/completions"]
