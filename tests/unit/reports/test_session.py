# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""An agent session as HTML and PDF: the golden page, and text that must stay text."""

import os
from dataclasses import replace
from datetime import UTC, timedelta, timezone
from html import escape
from pathlib import Path

from prohori.endpoint.guard import sessions
from prohori.endpoint.guard.sessions import Session, Step
from prohori.reports import session as report
from prohori.reports.pdf import MAX_TIMELINE_ROWS
from prohori.version import __version__
from tests.unit.endpoint.test_guard_dlp import GITHUB
from tests.unit.endpoint.test_guard_sessions import _recorded
from tests.unit.reports.conftest import pdf_text
from tests.unit.reports.test_pdf import MARKUP

GOLDEN = Path(__file__).parents[2] / "golden" / "guard" / "session.html"
EXPORTED = 1_798_110_000.0


def test_the_page_of_a_recorded_session_matches_the_golden_file() -> None:
    """Set PROHORI_UPDATE_GOLDEN=1 to rewrite it after an intended change."""
    (session,) = _recorded()
    page = report.render_html(report.build_view(session, exported=EXPORTED, zone=UTC))
    text = page.decode("utf-8").replace(f"prohori {__version__}", "prohori VERSION")
    if os.environ.get("PROHORI_UPDATE_GOLDEN"):
        GOLDEN.write_text(text, encoding="utf-8", newline="\n")
    assert text == GOLDEN.read_text(encoding="utf-8")


def test_the_pdf_tells_the_same_story() -> None:
    (session,) = _recorded()
    view = report.build_view(session, exported=EXPORTED, zone=UTC)
    data = report.render_pdf(view)
    assert data == report.render_pdf(view)  # the same input, the same bytes
    text = " ".join(pdf_text(data).split())
    for shown in (
        "changed 4 files, ran 7 commands, 1 refused",
        "pay.example.com",
        "git push --force origin main",
        "Undo all of it: prohori agents rollback",
        "4 of 13 steps have a record in the audit log",
        "They are not signed",
    ):
        assert shown in text, shown


def _hostile() -> Session:
    steps = (
        Step(1.0, "Bash", f"echo {MARKUP}", "ran", reason=MARKUP, checks=(MARKUP,)),
        Step(2.0, MARKUP, MARKUP, "ran", hosts=(MARKUP,), snapshot=MARKUP),
        Step(
            3.0,
            "Write",
            "x",
            "ran",
            items=({"kind": "file", "target": MARKUP, "type": "missing"},),
            left={MARKUP: "changed"},
        ),
    )
    return Session(MARKUP, MARKUP, MARKUP, steps)


def test_markup_in_a_session_is_shown_as_text() -> None:
    view = report.build_view(
        _hostile(), exported=EXPORTED, zone=UTC, model_summary=(MARKUP, MARKUP)
    )
    page = report.render_html(view).decode("utf-8")
    assert escape('<img src="file:///etc/passwd"/>', quote=False).split(" ")[0] in page
    for live in ("<img", "<a ", "<font", "<link", "<onDraw", "<script", "\x1b", "\u202e"):
        assert live not in page, live
    data = report.render_pdf(view)
    assert "<onDraw" in pdf_text(data)
    raw = data.decode("latin-1")
    for live in ("/URI", "/Link", "/JavaScript", "/Subtype /Image", "/Launch", "/EmbeddedFile"):
        assert live not in raw, live


def test_secrets_the_log_kept_are_replaced() -> None:
    path = f"/w/shop/{GITHUB}.txt"
    step = Step(
        1.0,
        "Write",
        path,
        "ran",
        reason=f"holds {GITHUB}",
        items=({"kind": "file", "target": path, "type": "missing"},),
        left={path: "changed"},
    )
    view = report.build_view(
        Session("aaa", "claude-code", f"/w/{GITHUB}", (step,)), exported=EXPORTED, zone=UTC
    )
    page = report.render_html(view).decode()
    for shown in (page, pdf_text(report.render_pdf(view)).replace("\n", "")):
        assert GITHUB not in shown
        assert "[REDACTED:" in shown


def test_what_the_reader_must_know_is_said() -> None:
    (session,) = _recorded(audited=False)
    zone = timezone(timedelta(hours=6))
    view = report.build_view(
        replace(session, id="cursor:unknown"),
        exported=EXPORTED,
        zone=zone,
        model_summary=("It tidied the shop.", "llama3.2"),
    )
    assert view["warning"] == sessions.SEVERAL
    assert view["undo"] == ""  # such a session cannot be rolled back
    assert "UTC+06:00" in view["notes"][0]
    assert not any("audit log" in note for note in view["notes"])
    for shown in (report.render_html(view).decode(), pdf_text(report.render_pdf(view))):
        words = " ".join(shown.split())
        assert "It tidied the shop." in words
        assert "language model (llama3.2)" in words
        assert "several sessions together" in words


def test_a_very_long_session_still_renders() -> None:
    steps = tuple(
        Step(float(n), "Bash", "x" * 1000, "ran", reason="y" * 1000)
        for n in range(MAX_TIMELINE_ROWS + 25)
    )
    view = report.build_view(Session("aaa", "claude-code", "", steps), exported=EXPORTED, zone=UTC)
    assert len(view["steps"]) == MAX_TIMELINE_ROWS + 25
    page = report.render_html(view).decode()
    assert page.count("<tr><td") == MAX_TIMELINE_ROWS + 25
    assert "None known." in page
    assert "25 more steps are not shown" in " ".join(pdf_text(report.render_pdf(view)).split())
