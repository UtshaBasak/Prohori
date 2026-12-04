# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``-f pdf`` for ``prohori report``, ``triage`` and ``demo``."""

import io
import re
from pathlib import Path

import pytest
from pypdf import PdfReader
from typer.testing import CliRunner

from prohori.cli import app
from prohori.cli import report as report_module
from prohori.cli.exit_codes import ExitCode
from prohori.reports.pdf import MissingPdfExtraError
from tests.unit.enrich.conftest import isolated_settings, no_network
from tests.unit.reports.conftest import pdf_text

__all__ = ["isolated_settings", "no_network"]  # autouse: no network, no real cache or keys

ROOT = Path(__file__).resolve().parents[3]
(SAMPLE,) = (ROOT / "samples" / "incidents").glob("INC-*.json")
LOGS = ROOT / "samples" / "logs"
runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})


def _plain(output: str) -> str:
    """Usage errors are drawn in a box that may wrap and colour the text; compare words only."""
    text = re.sub(r"\x1b\[[0-9;]*m", "", output)
    text = re.sub(r"[\u2500-\u257f|+]", " ", text)  # box-drawing and ASCII borders
    return " ".join(text.split())


def test_report_writes_a_pdf(tmp_path: Path) -> None:
    out = tmp_path / "report.pdf"
    result = runner.invoke(app, ["report", str(SAMPLE), "-f", "pdf", "-o", str(out)])
    assert result.exit_code == 0, result.output
    assert "(pdf, INC-" in result.stderr
    data = out.read_bytes()
    assert data.startswith(b"%PDF-")
    assert "## Summary" not in pdf_text(data)
    assert "Score breakdown" in pdf_text(data)


def test_report_pdf_to_a_pipe_and_redacted() -> None:
    result = runner.invoke(app, ["report", str(SAMPLE), "-f", "pdf", "--redact-ips"])
    assert result.exit_code == 0, result.output
    text = pdf_text(result.stdout_bytes)
    assert "u-2001" not in text
    assert "203.0.113.7" not in text
    assert "[user:" in text


def test_report_pdf_is_not_written_to_a_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(report_module, "_stdout_is_terminal", lambda: True)
    result = runner.invoke(app, ["report", str(SAMPLE), "-f", "pdf"])
    assert result.exit_code == ExitCode.USAGE
    assert "--output FILE" in _plain(result.output)


def test_a_missing_extra_is_a_usage_error_before_any_work(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def missing() -> None:
        raise MissingPdfExtraError

    monkeypatch.setattr(report_module, "check_pdf_support", missing)
    report = runner.invoke(app, ["report", str(SAMPLE), "-f", "pdf", "-o", str(tmp_path / "x")])
    assert report.exit_code == ExitCode.USAGE
    assert "pip install 'prohori[pdf]'" in _plain(report.output)
    out = tmp_path / "t"
    triage = runner.invoke(
        app, ["triage", str(LOGS / "account-takeover.jsonl"), "-o", str(out), "-f", "pdf"]
    )
    assert triage.exit_code == ExitCode.USAGE
    assert not out.exists()
    demo = runner.invoke(app, ["demo", "-o", str(tmp_path / "d"), "-f", "pdf"])
    assert demo.exit_code == ExitCode.USAGE
    assert not (tmp_path / "d").exists()
    assert runner.invoke(app, ["report", str(SAMPLE)]).exit_code == 0  # other formats still work


def test_triage_writes_pdfs_and_replaces_them(tmp_path: Path) -> None:
    out = tmp_path / "t"
    sample = str(LOGS / "account-takeover.jsonl")
    first = runner.invoke(app, ["triage", sample, "-o", str(out), "-f", "pdf"])
    assert first.exit_code == ExitCode.ALERTS_FOUND, first.output
    (pdf,) = out.glob("INC-*.pdf")
    reader = PdfReader(io.BytesIO(pdf.read_bytes()))
    assert reader.metadata is not None
    assert reader.metadata.get("/Title") == f"Incident {pdf.stem}"
    assert "u-2001" in pdf_text(pdf.read_bytes())
    again = runner.invoke(app, ["triage", sample, "-o", str(out), "--redact-ips", "-f", "md"])
    assert again.exit_code == ExitCode.ALERTS_FOUND
    assert not list(out.glob("INC-*.pdf"))  # the unredacted PDF from the first run is gone
