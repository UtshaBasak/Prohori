# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""A plan of ``prohori help-me`` as text, as a page and as JSON (step 61a, ADR-0114)."""

import html
from collections.abc import Mapping
from datetime import datetime
from typing import Any

from prohori.endpoint.helpme import linux as on_linux
from prohori.endpoint.helpme.plans import (
    ABROAD,
    CONTACTS,
    REVIEWED,
    SOURCES,
    Phase,
    Question,
    Situation,
    Step,
    steps_for,
)
from prohori.endpoint.helpme.words import ABROAD as ABROAD_WORDS
from prohori.endpoint.helpme.words import CONTACTS as CONTACT_WORDS
from prohori.endpoint.helpme.words import SITUATIONS, STEPS, UI
from prohori.endpoint.lookback.render import PAGE_STYLE
from prohori.endpoint.lookback.words import Language, day, number

Answers = Mapping[Question, bool]

#: For the bundle: what a bank, the police or the national CERT asks for.
NOTES = """\
What happened (fill this in; add photographs to this folder)
============================================================

When did it begin, and when did you notice?
ঘটনা কখন শুরু হয়, আর কখন টের পান?


What happened, in order?
পরপর কী কী ঘটেছে?


Phone numbers, e-mail or web addresses, names they used:
তাদের ফোন নম্বর, ইমেইল বা ওয়েব ঠিকানা, যে নাম ব্যবহার করেছে:


Payments (amount, time, transaction ID, account they went to):
লেনদেন (টাকার পরিমাণ, সময়, ট্রানজেকশন আইডি, কোন অ্যাকাউন্টে গেছে):


What have you done since?
এরপর আপনি কী কী করেছেন?


Never write a password, PIN or one-time code here.
এখানে কখনো পাসওয়ার্ড, পিন বা ওয়ান-টাইম কোড লিখবেন না।
"""


def step_words(step: Step, language: Language, linux: bool) -> tuple[str, str]:
    """What to do, and how, on this system."""
    own = on_linux.STEPS[language] if linux else {}
    return own.get(step.id) or STEPS[language][step.id]


def _numbered(steps: tuple[Step, ...]) -> dict[str, int]:
    """The sources the steps name, numbered as they first appear."""
    order = dict.fromkeys(key for step in steps for key in step.sources)
    return {key: place for place, key in enumerate(order, 1)}


def _reviewed(language: Language) -> str:
    moment = datetime.fromisoformat(REVIEWED + "T12:00:00")
    return UI[language]["reviewed"].format(day=day(moment, language))


def plan_text(
    situation: Situation, answers: Answers, language: Language, *, linux: bool = False
) -> str:
    words, steps = UI[language], steps_for(situation, answers, linux=linux)
    sources = _numbered(steps)
    lines = [SITUATIONS[language][situation], "", words["calm"], words["phone"]]
    place = 0
    for phase in Phase:
        lines += ["", words[phase.value]]
        for step in (s for s in steps if s.phase is phase):
            place += 1
            what, how = step_words(step, language, linux)
            marks = "".join(f"[{sources[key]}]" for key in step.sources)
            lines += [f"  {number(place, language)}. {what}", f"     {how} {marks}"]
    lines += ["", words["doubt"], "", words["contacts"]]
    for contact in CONTACTS:
        lines.append(f"  {contact.number}  {CONTACT_WORDS[language][contact.id]}")
        lines.append(f"      {contact.url}")
    lines += ["", words["elsewhere"]]
    for contact in ABROAD:
        lines.append(f"  {contact.number}  {ABROAD_WORDS[language][contact.id]}")
        lines.append(f"      {contact.url}")
    lines += ["", words["sources"]]
    lines += [f"  [{n}] {SOURCES[k].publisher}: {SOURCES[k].url}" for k, n in sources.items()]
    lines.append(f"  {_reviewed(language)}")
    return "\n".join(lines)


def plan_page(
    situation: Situation, answers: Answers, language: Language, *, linux: bool = False
) -> str:
    """The plan as a page to print or keep: no script, and nothing loaded from anywhere."""
    words, steps, text = UI[language], steps_for(situation, answers, linux=linux), html.escape
    sources = _numbered(steps)
    title = f"{words['title']}: {SITUATIONS[language][situation]}"
    body = [f"<h1>{text(SITUATIONS[language][situation])}</h1>"]
    body.append(f'<p class="answer look">{text(words["calm"])} {text(words["phone"])}</p>')
    place = 1
    for phase in Phase:
        chosen = [s for s in steps if s.phase is phase]
        items = []
        for step in chosen:
            what, how = step_words(step, language, linux)
            marks = "".join(f'<a href="#s{sources[k]}">[{sources[k]}]</a>' for k in step.sources)
            items.append(f"<li><strong>{text(what)}</strong><br>{text(how)} {marks}</li>")
        listed = "".join(items)
        body.append(f'<h2>{text(words[phase.value])}</h2><ol start="{place}">{listed}</ol>')
        place += len(chosen)
    body.append(f"<p><strong>{text(words['doubt'])}</strong></p>")
    listed = "".join(
        f"<li><strong>{text(c.number)}</strong> {text(CONTACT_WORDS[language][c.id])}<br>"
        f"{_link(c.url)}</li>"
        for c in CONTACTS
    )
    body.append(f"<h2>{text(words['contacts'])}</h2><ul>{listed}</ul>")
    listed = "".join(
        f"<li><strong>{text(c.number)}</strong> {text(ABROAD_WORDS[language][c.id])}<br>"
        f"{_link(c.url)}</li>"
        for c in ABROAD
    )
    body.append(f"<p>{text(words['elsewhere'])}</p><ul>{listed}</ul>")
    listed = "".join(
        f'<li id="s{n}">{text(SOURCES[k].publisher)}: {text(SOURCES[k].title)}<br>'
        f"{_link(SOURCES[k].url)}</li>"
        for k, n in sources.items()
    )
    body.append(f"<h2>{text(words['sources'])}</h2><ol>{listed}</ol>")
    body.append(f"<p><small>{text(_reviewed(language))}</small></p>")
    return (
        f'<!doctype html>\n<html lang="{language.value}"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{text(title)}</title><style>{PAGE_STYLE}li {{ margin: 0.5rem 0; "
        f"overflow-wrap: anywhere; }}</style></head>\n<body>{chr(10).join(body)}</body></html>\n"
    )


def _link(url: str) -> str:
    return f'<a href="{html.escape(url)}" rel="noreferrer">{html.escape(url)}</a>'


def plan_dict(
    situation: Situation, answers: Answers, language: Language, *, linux: bool = False
) -> dict[str, Any]:
    steps = steps_for(situation, answers, linux=linux)
    named = _numbered(steps)
    return {
        "situation": situation.value,
        "language": language.value,
        "reviewed": REVIEWED,
        "answers": {q.value: a for q, a in answers.items()},
        "steps": [
            {
                "id": step.id,
                "phase": step.phase.value,
                "what": step_words(step, language, linux)[0],
                "how": step_words(step, language, linux)[1],
                "sources": [SOURCES[key].url for key in step.sources],
            }
            for step in steps
        ],
        "contacts": [
            {"number": c.number, "for": CONTACT_WORDS[language][c.id], "url": c.url}
            for c in CONTACTS
        ],
        "abroad": [
            {"number": c.number, "for": ABROAD_WORDS[language][c.id], "url": c.url} for c in ABROAD
        ],
        "sources": [{"publisher": SOURCES[k].publisher, "url": SOURCES[k].url} for k in named],
    }
