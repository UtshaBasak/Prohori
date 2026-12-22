# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""One agent session as a self-contained HTML page or a PDF (step 54c, ADR-0097).

The same story as ``prohori agents session ID``, whole instead of a page at a time, for keeping or
for showing to someone else. Commands, paths, host names, the session id and a model's summary are
all text someone else chose, so every string is searched for secrets again (the session log replaced
them in commands only), cleaned and then escaped by the format, as in the
incident reports: Jinja2 autoescaping and a policy without scripts or outside content for HTML,
:class:`~prohori.reports.pdf.PdfLayout` for PDF.
"""

from dataclasses import replace
from datetime import UTC, datetime, tzinfo
from typing import Any

from prohori.endpoint.guard import dlp, sessions
from prohori.endpoint.guard.sessions import Session, Step
from prohori.reports.pdf import MAX_TIMELINE_ROWS, PdfLayout
from prohori.reports.render import MAX_TEXT, _environment, clean
from prohori.version import __version__

COMMANDS_NOTE = (
    "The commands that put things back work only on the PC the session ran on, and only while "
    "Prohori keeps the copies (14 days unless the policy says otherwise, less when they grow "
    "large)."
)
SOURCE_NOTE = (
    "Made from the session log, snapshots and staged deletes on that PC. They are not signed: a "
    "program running as the same user could have changed them."
)
PRIVACY_NOTE = (
    "Passwords and keys Prohori recognised are replaced. Everything else is shown as it was: file "
    "and folder names (often with an account name), commands and host names. Read it before you "
    "share it."
)
MODEL_NOTE = (
    "Written by a language model ({model}) on the same PC. It can be wrong; the lists below "
    "are the record."
)


def _shown(text: str, limit: int = MAX_TEXT) -> str:
    """``text`` ready to be shown: one clean line, without the secrets Prohori recognises."""
    return clean(dlp.redact(clean(text, 10 * MAX_TEXT)), limit)


def build_view(
    session: Session,
    *,
    exported: float,
    zone: tzinfo | None = None,
    model_summary: tuple[str, str] | None = None,
) -> dict[str, Any]:
    """Everything the two formats show, as cleaned plain data. ``zone`` is this PC's unless
    given; ``model_summary`` is the text and the model's name."""
    offset = datetime.fromtimestamp(session.start, UTC).astimezone(zone).isoformat()[-6:]
    made = sessions.clock(exported, zone, "%Y-%m-%d %H:%M")
    undo = sessions.undo_command(session)
    text, model = model_summary or ("", "")
    return {
        "id": clean(session.id, 100),
        "headline": _shown(sessions.headline(session, zone), 1000),
        "project": _shown(session.project),
        "warning": "" if session.one_session else sessions.SEVERAL,
        "model_text": clean(text, 2000),
        "model_note": MODEL_NOTE.format(model=clean(model, 100)) if text else "",
        "files": [_shown(line) for line in sessions.file_lines(session, every=True)],
        "hosts": [
            {"name": _shown(host), "calls": count}
            for host, count in sorted(session.hosts().items())
        ],
        "steps": [_step(step, session.project, zone) for step in session.steps],
        "undo": clean(undo) if undo else "",
        "notes": [
            f"Times are the PC's own (UTC{offset} when the session began).",
            COMMANDS_NOTE,
            SOURCE_NOTE,
            *(clean(note) for note in sessions.audit_notes(session)),
            PRIVACY_NOTE,
            f"Exported {made} by prohori {__version__}.",
        ],
        "generator": f"prohori {__version__}",
    }


def _step(step: Step, project: str, zone: tzinfo | None) -> dict[str, Any]:
    step = replace(step, what=dlp.redact(step.what))  # before step_line cuts it
    return {
        "time": sessions.clock(step.at, zone, "%Y-%m-%d %H:%M:%S"),
        "outcome": step.outcome,
        "what": _shown(sessions.step_line(step, project)),
        "notes": [_shown(note) for note in sessions.step_notes(step)],
    }


def render_html(view: dict[str, Any]) -> bytes:
    text = _environment(html=True).get_template("session.html.j2").render(**view)
    return text.encode("utf-8")


def render_pdf(view: dict[str, Any]) -> bytes:
    """The view as PDF bytes.

    Raises:
        MissingPdfExtraError: if the ``pdf`` extra is not installed.
    """
    doc = PdfLayout()
    doc.heading("What an AI agent did", doc.title)
    doc.add(view["headline"])
    doc.add(f"Session {view['id']}")
    if view["project"]:
        doc.add(f"Project folder: {view['project']}")
    if view["warning"]:
        doc.add(view["warning"])
    if view["model_text"]:
        doc.heading("Summary")
        doc.add(view["model_text"])
        doc.add(view["model_note"])
    doc.heading("Files changed")
    files = view["files"]
    doc.bullets(files[:MAX_TIMELINE_ROWS] or ["None known."])
    _rest(doc, len(files) - MAX_TIMELINE_ROWS, "files")
    if view["hosts"]:
        doc.heading("Hosts its commands named")
        hosts = view["hosts"][:MAX_TIMELINE_ROWS]
        doc.table(["Host", "Calls"], [[h["name"], h["calls"]] for h in hosts], [0.85, 0.15])
        _rest(doc, len(view["hosts"]) - MAX_TIMELINE_ROWS, "hosts")
    doc.heading("What happened")
    steps = view["steps"]
    rows: list[list[object]] = [
        [s["time"], s["outcome"], [s["what"], *s["notes"]]] for s in steps[:MAX_TIMELINE_ROWS]
    ]
    doc.table(["Time", "Result", "What"], rows, [0.19, 0.13, 0.68])
    _rest(doc, len(steps) - MAX_TIMELINE_ROWS, "steps")
    if view["undo"]:
        doc.add(f"Undo all of it: {view['undo']}")
    doc.heading("About this report")
    doc.bullets(view["notes"])
    return doc.build(title=f"Agent session {view['id']}", footer=f"Prohori session {view['id']}")


def _rest(doc: PdfLayout, more: int, what: str) -> None:
    if more > 0:
        doc.add(f"{more:,} more {what} are not shown; the HTML export lists them all.")
