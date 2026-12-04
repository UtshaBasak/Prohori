# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""PDF reports: markup in the data stays text, Bangla is shaped, big incidents still render."""

import builtins
import io
import json
import time
from importlib import resources
from typing import Any

import pytest
from pypdf import PdfReader

from prohori.reports import ReportFormat, make_report, make_report_bytes, render, render_bytes
from prohori.reports.pdf import MAX_TIMELINE_ROWS, MissingPdfExtraError, check_pdf_support
from prohori.schema import Incident
from tests.unit.reports.conftest import pdf_text

#: ReportLab paragraph markup that would read files, make links or change the layout if live.
MARKUP = (
    '<img src="file:///etc/passwd"/> <onDraw name="x" label="y"/> '
    '<a href="javascript:alert(1)">click</a> <font size="900">big</font> '
    '<link href="http://evil.example">l</link> <br/> & &amp; &#60; '
    "‮evil‬ \x1b[31mred\x1b[0m"
)
BANGLA = "ক্ষ স্থ"  # the conjuncts ksha and stha


def _with(sample: Incident, **changes: Any) -> Incident:
    data = json.loads(sample.model_dump_json())
    data.update(changes)
    return Incident.model_validate(data)


def _hostile(sample: Incident) -> Incident:
    data = json.loads(sample.model_dump_json())
    data["title"] = f"Title {MARKUP}"
    data["limitations"] = [f"Limitation {MARKUP}"]
    data["recommended_actions"] = [f"Action {MARKUP}"]
    data["alerts"][0]["explanation"] = f"Explanation {MARKUP}"
    data["alerts"][0]["title"] = f"Alert {MARKUP}"
    data["timeline"][0]["description"] = f"Event {MARKUP}"
    data["entities"]["user.name"] = [f"user {MARKUP}"[:256]]
    data["score_breakdown"][0]["reason"] = f"Reason {MARKUP}"
    return Incident.model_validate(data)


def test_markup_in_the_data_is_shown_as_text(sample: Incident) -> None:
    data = render_bytes(_hostile(sample), ReportFormat.PDF)
    text = pdf_text(data)
    for literal in ('<img src="file:///etc/passwd"/>', "<onDraw", "<font", '<a href="javascript'):
        assert literal in text, literal
    assert "& &amp; &#60;" in text  # entities are not decoded either
    assert "\x1b" not in text
    raw = data.decode("latin-1")
    for live in ("/URI", "/Link", "/JavaScript", "/Subtype /Image", "/Launch", "/EmbeddedFile"):
        assert live not in raw, live


def test_metadata_holds_only_the_incident_id(sample: Incident) -> None:
    reader = PdfReader(io.BytesIO(render_bytes(_hostile(sample), ReportFormat.PDF)))
    meta: dict[str, Any] = dict(reader.metadata or {})
    assert meta.get("/Title") == f"Incident {sample.id}"
    assert not meta.get("/Author")
    assert not meta.get("/Subject")
    assert "Title" not in json.dumps({k: str(v) for k, v in meta.items()}).replace("/Title", "")


def test_output_is_reproducible(sample: Incident) -> None:
    first = render_bytes(sample, ReportFormat.PDF)
    assert first.startswith(b"%PDF-")
    assert first == render_bytes(sample, ReportFormat.PDF)
    meta: dict[str, Any] = dict(PdfReader(io.BytesIO(first)).metadata or {})
    assert str(meta.get("/CreationDate", "")).startswith("D:2000")  # ReportLab's fixed date


def test_bangla_is_shaped(sample: Incident, monkeypatch: pytest.MonkeyPatch) -> None:
    import reportlab.pdfbase.ttfonts as ttfonts

    incident = _with(sample, title=f"Bangla {BANGLA}")
    shaped = render_bytes(incident, ReportFormat.PDF)
    monkeypatch.setattr(ttfonts, "uharfbuzz", None)  # the same document without shaping
    unshaped = render_bytes(incident, ReportFormat.PDF)
    assert shaped != unshaped
    plain = render_bytes(_with(sample, title="Bangla none"), ReportFormat.PDF)
    assert plain == render_bytes(_with(sample, title="Bangla none"), ReportFormat.PDF)


def test_worst_case_incident_renders(sample: Incident) -> None:
    long_token = "x" * 1024  # no space to break at
    data = json.loads(sample.model_dump_json())
    data["title"] = long_token
    row = data["timeline"][0] | {"description": long_token}
    data["timeline"] = [row] * (MAX_TIMELINE_ROWS + 500)
    data["entities"] = {f"field.{n}": [long_token[:256]] * 20 for n in range(30)}
    data["limitations"] = [long_token] * 50
    data["alerts"] = [data["alerts"][0] | {"explanation": long_token}] * 40
    incident = Incident.model_validate(data)
    start = time.perf_counter()
    text = pdf_text(render_bytes(incident, ReportFormat.PDF))
    assert time.perf_counter() - start < 120
    assert "500 more timeline entries are not shown" in text


def test_text_and_byte_paths_agree(sample: Incident) -> None:
    for fmt in ReportFormat:
        if fmt.binary:
            with pytest.raises(ValueError, match="bytes"):
                render(sample, fmt)
            with pytest.raises(ValueError, match="bytes"):
                make_report(sample, fmt)
        else:
            assert render_bytes(sample, fmt) == render(sample, fmt).encode("utf-8")
            assert make_report_bytes(sample, fmt) == make_report(sample, fmt).encode("utf-8")


def test_redacted_pdf_names_no_account(sample: Incident) -> None:
    accounts = {v for f, vs in sample.entities.items() if f.startswith("user.") for v in vs}
    assert accounts
    text = pdf_text(make_report_bytes(sample, ReportFormat.PDF, redact=True, key=b"k" * 32))
    for account in accounts:
        assert account not in text
    assert "[user:" in text


def test_a_missing_extra_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    real_import = builtins.__import__

    def no_harfbuzz(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "uharfbuzz":
            raise ImportError(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_harfbuzz)
    with pytest.raises(MissingPdfExtraError, match=r"prohori\[pdf\]"):
        check_pdf_support()


def test_fonts_and_their_licence_are_packaged() -> None:
    folder = resources.files("prohori.reports") / "fonts"
    for name in ("HindSiliguri-Regular.ttf", "HindSiliguri-Bold.ttf", "OFL.txt"):
        assert (folder / name).is_file(), name
    assert "SIL Open Font License" in (folder / "OFL.txt").read_text(encoding="utf-8")
