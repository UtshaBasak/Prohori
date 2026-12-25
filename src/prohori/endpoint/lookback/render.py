# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The answer of ``prohori check-pc`` as text, as a page, and as a bundle for a helper (step 60c).

**The bundle** is for somebody who helps: the report in both languages, the same as JSON, and the
records of the system behind the findings, and no others. Passwords and keys the guard knows are
replaced; names of accounts, computers, files and addresses are not, and its ``READ-ME.txt`` says
so. Nothing is sent anywhere.
"""

import html
import io
import json
import zipfile
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from prohori.endpoint.guard.dlp import redact
from prohori.endpoint.lookback import words_linux
from prohori.endpoint.lookback.logs import Coverage, Finding, Report, System, Verdict
from prohori.endpoint.lookback.words import WORDS, Language, day, finding_words, number
from prohori.endpoint.sensors.hub import ChannelState
from prohori.parsers import sanitize


@dataclass
class _Part:
    """One finding, in words."""

    title: str
    advice: str
    examples: list[str]


@dataclass
class _View:
    """What both the text and the page show."""

    title: str
    answer: str
    groups: list[tuple[str, list[_Part]]] = field(default_factory=list)
    far: str = ""
    logs: list[str] = field(default_factory=list)
    places_title: str = ""
    places: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def words_for(report: Report, language: Language) -> dict[str, str]:
    """The words of this answer; some differ on Linux."""
    own = words_linux.WORDS[language] if report.system is System.LINUX else {}
    return {**WORDS[language], **own}


def _view(report: Report, days: int, language: Language) -> _View:
    words = words_for(report, language)
    view = _View(words["title"], words[report.verdict.value])
    for verdict in (Verdict.SIGNS, Verdict.LOOK):
        found = [_part(f, language) for f in report.findings if f.verdict is verdict]
        if found:
            view.groups.append((words[f"head-{verdict.value}"], found))
    view.far = words["far"].format(days=number(days, language))
    view.logs = [sanitize(_covered(c, report, language)) for c in report.coverage]
    if report.places:
        view.places_title = words["places"]
        for place in report.places:
            why = report.not_read.get(place)
            view.places.append(f"{place}: {words.get(why, why) if why else words['looked-at']}")
    if report.not_read or any(c.state is ChannelState.DENIED for c in report.coverage):
        view.notes.append(words["admin"])
    view.notes.append(words["limits"])
    return view


def _part(finding: Finding, language: Language) -> _Part:
    words = WORDS[language]
    what, advice = finding_words(finding, language)
    count = number(finding.count, language)
    if finding.first is None or finding.last is None:
        when = f" ({count})" if finding.count > 1 else ""
    else:
        first, last = day(finding.first, language), day(finding.last, language)
        times = words["once"] if finding.count == 1 else words["times"].format(count=count)
        same = first == last
        span = words["on"].format(day=last) if same else words["between"]
        when = f" ({times}, {span.format(first=first, last=last)})"
    examples = [sanitize(redact(text)) for text in finding.examples]
    return _Part(f"{what}{when}", advice, examples)


#: Logs whose own name says little.
_LOG_NAMES = {
    "PowerShellCore": "PowerShell 7",
    "TaskScheduler": "Task Scheduler",
    "WMI-Activity": "WMI",
    "TerminalServices-LocalSessionManager": "Remote Desktop",
    "journal": "Journal",
}


def _covered(coverage: Coverage, report: Report, language: Language) -> str:
    words = words_for(report, language)
    name = coverage.log.removeprefix("Microsoft-Windows-").removesuffix("/Operational")
    name = _LOG_NAMES.get(name, name)
    if coverage.state is not ChannelState.READING:
        return f"{name}: {words.get(coverage.state.value, words['failed'])}"
    if coverage.oldest is None:
        return f"{name}: {words['empty']}"
    start = max(coverage.oldest, report.since)
    if coverage.cut_at is not None:
        start = max(start, coverage.cut_at)
    text = f"{name}: {words['back-to'].format(day=day(start, language))}"
    if coverage.cut_at is not None:
        return f"{text} ({words['cut']})"
    return text if start == report.since else f"{text} ({words['no-older']})"


def as_text(report: Report, days: int, language: Language) -> str:
    view = _view(report, days, language)
    lines = [view.answer]
    for heading, parts in view.groups:
        lines += ["", heading]
        for part in parts:
            lines.append(f"  - {part.title}")
            lines += [f"      {text}" for text in (*part.examples, part.advice)]
    lines += ["", view.far, *(f"  {line}" for line in view.logs)]
    if view.places:
        lines += ["", view.places_title, *(f"  {line}" for line in view.places)]
    for note in view.notes:
        lines += ["", note]
    return "\n".join(lines)


PAGE_STYLE = """
:root { color-scheme: light dark; }
body { font: 1rem/1.6 "Segoe UI", "Nirmala UI", "Noto Sans Bengali", sans-serif; max-width: 46rem;
  margin: 2rem auto; padding: 0 1rem; }
.answer { font-size: 1.25rem; border-left: 0.4rem solid; padding: 0.4rem 1rem; }
.signs { border-color: #b3261e; } .look { border-color: #b26a00; }
.nothing { border-color: #2e7d32; }
code { display: block; overflow-wrap: anywhere; font: 0.9rem/1.5 Consolas, monospace; }
"""


def as_page(report: Report, days: int, language: Language) -> str:
    """A page that stands alone: no script, and nothing loaded from anywhere."""
    view, text = _view(report, days, language), html.escape
    body = [f"<h1>{text(view.title)}</h1>"]
    body.append(f'<p class="answer {report.verdict.value}">{text(view.answer)}</p>')
    for heading, parts in view.groups:
        body.append(f"<h2>{text(heading)}</h2>")
        for part in parts:
            examples = "".join(f"<code>{text(example)}</code>" for example in part.examples)
            body.append(f"<h3>{text(part.title)}</h3>{examples}<p>{text(part.advice)}</p>")
    for heading, items in ((view.far, view.logs), (view.places_title, view.places)):
        if items:
            listed = "".join(f"<li>{text(item)}</li>" for item in items)
            body.append(f"<h2>{text(heading)}</h2><ul>{listed}</ul>")
    body += [f"<p>{text(note)}</p>" for note in view.notes]
    made = WORDS[language]["made"].format(day=day(report.until, language))
    body.append(f"<p><small>{text(made)}</small></p>")
    return (
        f'<!doctype html>\n<html lang="{language.value}"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{text(view.title)}</title><style>{PAGE_STYLE}</style></head>\n"
        f"<body>{chr(10).join(body)}</body></html>\n"
    )


def as_dict(report: Report) -> dict[str, Any]:
    def text(moment: datetime | None) -> str | None:
        return moment.isoformat() if moment else None

    return {
        "verdict": report.verdict.value,
        "since": text(report.since),
        "until": text(report.until),
        "findings": [
            {
                "verdict": f.verdict.value,
                "kind": f.kind,
                "what": f.what,
                "advice": f.advice,
                "count": f.count,
                "first": text(f.first),
                "last": text(f.last),
                "examples": [redact(example) for example in f.examples],
            }
            for f in report.findings
        ],
        "places": {p: report.not_read.get(p, "looked at") for p in report.places},
        "logs": [
            {
                "log": c.log,
                "state": c.state.value,
                "oldest": text(c.oldest),
                "records": c.records,
                "cut_at": text(c.cut_at),
                "note": c.note,
            }
            for c in report.coverage
        ],
    }


_READ_ME = """\
What is in here
===============

report-en.html, report-bn.html   the answer, in English and Bangla
report.json                      the same, for programs
records/                         the records of the system behind the findings, and no others
plan-en.html, plan-bn.html       what to do now (from `prohori help-me` only)
what-happened.txt                questions to fill in (from `prohori help-me` only)

Before you give this to somebody
================================

Passwords and keys that Prohori recognises were replaced. Names of accounts, computers, programs and
files, commands and network addresses are still in it: whoever helps you needs them. Give it only to
somebody you trust, and look at the report first.

Prohori sent nothing anywhere. Do not run anything a stranger sends you back.
"""


def as_bundle(report: Report, days: int, extra: Mapping[str, str] | None = None) -> bytes:
    """A ZIP file for somebody who helps; ``extra`` holds more files, by name."""
    made = io.BytesIO()
    with zipfile.ZipFile(made, "w", zipfile.ZIP_DEFLATED) as bundle:
        bundle.writestr("READ-ME.txt", _READ_ME)
        for name, text in (extra or {}).items():
            bundle.writestr(name, text)
        for language in Language:
            bundle.writestr(f"report-{language.value}.html", as_page(report, days, language))
        bundle.writestr("report.json", json.dumps(as_dict(report), indent=2))
        for kind, records in report.records.items():
            listed = "\n".join(redact(record) for record in records)
            if report.system is System.LINUX:
                bundle.writestr(f"records/{kind}.txt", f"{listed}\n")
            else:
                bundle.writestr(f"records/{kind}.xml", f"<Events>\n{listed}\n</Events>\n")
    return made.getvalue()
