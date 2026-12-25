# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""One story of the endpoint service as a self-contained HTML page or a PDF (step 74c, ADR-0141).

What ``prohori story show ID`` tells, whole, for keeping or for showing to somebody who helps.
Paths, names and addresses were chosen by programs, maybe by an attacker: they are searched for
secrets, account names are taken out, and they are cleaned and escaped as in the other reports.
"""

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from prohori.llm.session import Redactor
from prohori.reports.pdf import PdfLayout
from prohori.reports.render import _environment, clean
from prohori.version import __version__

KINDS = {
    "programs": "Programs that ran",
    "files": "Files written or deleted",
    "registry": "Settings changed (registry)",
    "connections": "Connections",
    "devices": "Devices plugged in shortly before or meanwhile",
}
NOTES = (
    "Alerts are signs, not proof. A tool for administrators or an installer can look the same.",
    "Listed is what Windows' logs and Sysmon reported. Files that were only read are not.",
    "Account names and the passwords and keys Prohori recognised are replaced. Program names, "
    "folders and addresses are shown as they were: read it before you share it.",
)
MODEL_NOTE = (
    "Written by a language model ({model}) on the same PC. It can be wrong; the lists below "
    "are the record."
)


def _time(text: str) -> str:
    return clean(text[:19].replace("T", " "), 30)


def build_view(
    story: dict[str, Any],
    *,
    exported: float,
    home: Path | None = None,
    model_summary: tuple[str, str] | None = None,
) -> dict[str, Any]:
    """Everything the two formats show, as cleaned plain data. ``story`` is the service's answer;
    ``model_summary`` is the text and the model's name."""
    listed = [text for part in story["touched"].values() for text in part["listed"]]
    private = Redactor([story["program"], story["starter"], *listed], "", home or Path.home())

    def shown(text: object) -> str:
        return clean(private(str(text or "")))

    text, model = model_summary or ("", "")
    made = datetime.fromtimestamp(exported, UTC).strftime("%Y-%m-%d %H:%M")
    return {
        "id": clean(story["id"], 60),
        "severity": clean(story["severity"], 20),
        "began": _time(story["began"]),
        "program": shown(story["program"]) or "a program that was not seen",
        "starter": shown(story["starter"]),
        "signs": [clean(sign, 60) for sign in story.get("signs", [])],
        "model_text": clean(text, 2000),
        "model_note": MODEL_NOTE.format(model=clean(model, 100)) if text else "",
        "alerts": [
            {
                "time": _time(a["time"]),
                "severity": clean(a["severity"], 20),
                "rule": clean(a["rule"], 64),
                "title": clean(a["title"]),
                "program": shown(a.get("program")),
            }
            for a in story["alerts"]
        ],
        "more_alerts": max(0, story["alert_count"] - len(story["alerts"])),
        "touched": [
            {
                "title": title,
                "count": story["touched"][kind]["count"],
                "listed": [shown(x) for x in story["touched"][kind]["listed"]],
                "more": max(
                    0, story["touched"][kind]["count"] - len(story["touched"][kind]["listed"])
                ),
            }
            for kind, title in KINDS.items()
            if story["touched"][kind]["count"]
        ],
        "actions": [
            f"{clean(a['time'][:19].replace('T', ' '), 30)}: {clean(a['action'], 60)}, "
            f"{shown(a['target'])} ({clean(a['state'], 30)})"
            for a in story["actions"]
        ]
        + [f"{clean(p['action'], 60)}: waits for an answer" for p in story["proposals"]],
        "notes": [
            "Times are in UTC.",
            *NOTES,
            f"Exported {made} UTC by prohori {__version__}.",
        ],
        "generator": f"prohori {__version__}",
    }


def render_html(view: dict[str, Any]) -> bytes:
    return _environment(html=True).get_template("story.html.j2").render(**view).encode("utf-8")


def render_pdf(view: dict[str, Any]) -> bytes:
    """The view as PDF bytes.

    Raises:
        MissingPdfExtraError: if the ``pdf`` extra is not installed.
    """
    doc = PdfLayout()
    doc.heading("What happened on this PC", doc.title)
    doc.add(f"{view['id']}, {view['severity']}. Began {view['began']} UTC with {view['program']}.")
    if view["starter"]:
        doc.add(f"Started by {view['starter']}")
    if view["signs"]:
        doc.add(f"Signs: {', '.join(view['signs'])}")
    if view["model_text"]:
        doc.heading("Summary")
        doc.add(view["model_text"])
        doc.add(view["model_note"])
    doc.heading("Alerts")
    rows: list[list[object]] = [
        [a["time"], a["severity"], [f"{a['rule']}: {a['title']}", a["program"]]]
        for a in view["alerts"]
    ]
    doc.table(["Time", "Severity", "What"], rows, [0.19, 0.13, 0.68])
    if view["more_alerts"]:
        doc.add(f"{view['more_alerts']:,} more alerts are counted, not listed.")
    for part in view["touched"]:
        doc.heading(f"{part['title']} ({part['count']:,})")
        doc.bullets(part["listed"])
        if part["more"]:
            doc.add(f"{part['more']:,} more are counted, not listed.")
    doc.heading("What Prohori did")
    doc.bullets(view["actions"] or ["Nothing: it only told you."])
    doc.heading("About this report")
    doc.bullets(view["notes"])
    return doc.build(title=f"Story {view['id']}", footer=f"Prohori {view['id']}")
