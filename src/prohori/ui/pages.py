# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The pages. Each only reads, says in one sentence what it shows, and works without scripts.

Whatever comes from a log goes through :func:`prohori.reports.clean` and Jinja's escaping.
"""

import contextlib
import re
import sys
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypeVar
from urllib.parse import parse_qs, urlencode

from jinja2 import ChoiceLoader, Environment, PackageLoader, StrictUndefined
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from prohori.desktop.acts import LEVEL_NAMES
from prohori.desktop.checks import CheckError
from prohori.desktop.coverage import pieces
from prohori.desktop.plans import ActError
from prohori.desktop.running import Given
from prohori.desktop.tools import GROUPS, TOOLS, Group, Kind, Tool, of_group
from prohori.desktop.updates import WIDGETS
from prohori.endpoint.checkup.fixes import FIXES
from prohori.endpoint.helpme.plans import Phase, Situation
from prohori.endpoint.helpme.render import plan_dict
from prohori.endpoint.helpme.words import SITUATIONS, UI
from prohori.endpoint.lookback.words import Language
from prohori.endpoint.neighbours import DOORS, FIX_ID
from prohori.endpoint.policy.templates import WHAT, Level
from prohori.incidents.runbooks import load_guidance
from prohori.learn.evidence import gather
from prohori.learn.lesson import lesson
from prohori.learn.model import Lab, LabError, all_labs, find_lab, solution
from prohori.learn.progress import FULL, Progress, ProgressError
from prohori.reports import RedactionNote, ReportFormat, build_view, clean, render_bytes
from prohori.reports import story as story_report
from prohori.reports.pdf import MissingPdfExtraError
from prohori.rules import CompiledRule, builtin_rules_dir, load_rules
from prohori.schema import DetectorKind, Incident, Severity
from prohori.ui.access import API_PATH, Access, Guarded, Refusal, on_this_pc, same
from prohori.ui.api import Api
from prohori.ui.clock import here, shown
from prohori.ui.data import AlertHit, Found, Source, SourceError, Wanted
from prohori.ui.glossary import GLOSSARY
from prohori.ui.lookup import Lookups
from prohori.ui.pc import NotAnsweredError, NotRunningError, ThisPc, tell_story
from prohori.ui.plain import MARKS, Mark, tell
from prohori.ui.tokens import Pairing, TokenError, TokenFile
from prohori.version import __version__

if TYPE_CHECKING:
    from prohori.desktop.desk import Desk
    from prohori.desktop.own import Own
    from prohori.desktop.running import Runner
    from prohori.desktop.services import Services

T = TypeVar("T")
PAGE_SIZE = 50
MAX_PAGE = 100_000
MAX_SEARCH = 200
MAX_FORM = 1024
#: The same for a form somebody types a message into; a letter can come as nine.
MAX_TYPED = 2_000_000
#: Lines of a lab's file shown on its page; the whole file can be kept.
LAB_LINES = 60
LATEST = 5
#: A folder may have been written with ``--redact``; nothing in it says so.
AS_STORED = RedactionNote(users=False, ips=False, replaced=0, unknown=True)
MENU = (
    ("/", "Overview", "home"),
    ("/incidents", "Incidents", "bell"),
    ("/alerts", "Alerts", "warn"),
    ("/rules", "Rules", "list"),
    ("/pc", "This PC", "pc"),
    ("/learn", "Learn", "book"),
    ("/connect", "Connect", "link"),
    ("/help", "Help", "help"),
)
APP_MENU = (
    ("/", "Home", "home"),
    ("/tools/checks", "Check", "search"),
    ("/pc", "This PC", "pc"),
    ("/incidents", "Incidents", "bell"),
    ("/tools/more", "More", "list"),
    ("/extensions", "Extensions", "grid"),
    ("/learn", "Learn", "book"),
    ("/help", "Help", "help"),
    ("/settings", "Settings", "settings"),
)
#: The pictures of the tools and of what may have happened.
SIGNS = {
    "link": "link",
    "message": "message",
    "mail": "mail",
    "file": "file",
    "program": "box",
    "password": "key",
    "passwords": "key",
    "outdated": "clock",
    "extensions": "grid",
    "startup": "clock",
    "passwords-watch": "key",
    "decoys": "file",
    "folder-shield": "lock",
    "connections": "network",
    "router": "network",
    "senses": "person",
    "drill": "ok",
    "agent-session": "bot",
    "agent-files": "file",
    "mcp-wrap": "shield",
    "agent-drill": "ok",
    "explain": "message",
    "ask": "help",
    "send": "mail",
    "team-report": "list",
    "scam": "message",
    "ransomware": "lock",
    "account": "person",
    "lost": "pc",
}
RELEASES = "https://github.com/UtshaBasak/Prohori/releases"
#: The pages a widget may bring up.
WIDGET_PAGES = {
    "home": "/",
    "pc": "/pc",
    "checkup": "/pc/checkup",
    "stories": "/pc/stories",
    "help": "/help",
    "look": "/help/look",
    "drill": "/tool/drill",
    "undo": "/act?do=release&about=all",
    "link": "/tool/link",
    "message": "/tool/message",
}
#: A line of an answer that gives a reason, behind how serious it is.
_REASON = re.compile(r"^ {1,20}(?:critical|high|medium|low) {1,20}(\S.*)$", re.MULTILINE)
#: The command a line of the week names at its end.
_IN_BRACKETS = re.compile(r" \(prohori [a-z -]+\)")
MEDIA = {
    ReportFormat.HTML: "text/html",
    ReportFormat.MARKDOWN: "text/markdown",
    ReportFormat.JSON: "application/json",
    ReportFormat.CSV: "text/csv",
    ReportFormat.PDF: "application/pdf",
}
ERRORS = {
    401: (
        "This page needs its key",
        "Prohori shows its pages only to the browser it opened. Look at the window where "
        "prohori ui runs and open the link there, or start prohori ui again.",
    ),
    403: ("Not possible from there", "Open the page of Prohori again and use its own button."),
    404: ("Not found", "There is nothing here. It may have been removed since the list was made."),
    405: ("Not possible", "These pages only show things; nothing can be changed here."),
    409: ("That was not done", ""),
    413: ("Too long", "More was sent than Prohori reads here."),
    421: (
        "Wrong address",
        "Prohori was asked under a name that is not its own. Use the address prohori ui printed.",
    ),
    500: ("Something went wrong", "Prohori could not make this page. Nothing was changed."),
    503: ("The data cannot be read now", ""),
}


def environment() -> Environment:
    made = Environment(
        loader=ChoiceLoader(
            [
                PackageLoader("prohori.ui", "templates"),
                PackageLoader("prohori.reports", "templates"),  # the body of a report, the style
            ]
        ),
        autoescape=True,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    made.globals["pieces"] = lambda text: [(text, "")]  # only the app has pages for commands
    return made


@dataclass
class Rules:
    """The built-in rules, read when a page first needs them (it takes a second or two)."""

    _rules: dict[str, CompiledRule] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def all(self) -> dict[str, CompiledRule]:
        with self._lock:
            if not self._rules:
                reports = load_rules([builtin_rules_dir()])
                rules = [r.rule for r in reports if r.rule is not None]
                self._rules = {r.id: r for r in sorted(rules, key=lambda r: r.id)}
            return self._rules


def _time(value: datetime) -> str:
    return shown(value)


#: What the service leaves out of a story in its list.
_NO_DETAILS: dict[str, Any] = {
    "starter": "",
    "alerts": [],
    "touched": {kind: {"count": 0, "listed": []} for kind in story_report.KINDS},
    "actions": [],
    "proposals": [],
}


def _mark(severity: str) -> Mark:
    return MARKS[Severity(severity)] if severity in set(Severity) else MARKS[Severity.MEDIUM]


def _incident_row(incident: Incident) -> dict[str, Any]:
    return {
        "id": incident.id,
        "title": clean(incident.title, 200),
        "mark": MARKS[incident.severity],
        "score": f"{incident.score:g}",
        "last": _time(incident.last_seen),
        "alerts": len(incident.alerts),
    }


def _alert_row(hit: AlertHit) -> dict[str, Any]:
    alert = hit.alert
    return {
        "rule": clean(alert.detector_id, 64),
        "is_rule": alert.detector_kind is DetectorKind.RULE,
        "title": clean(alert.title, 200),
        "mark": MARKS[alert.severity],
        "last": _time(alert.last_seen),
        "about": [clean(v, 80) for v in list(alert.entities.values())[:4]],
        "incident": hit.incident_id,
    }


def _wanted(request: Request) -> tuple[Wanted, int]:
    """What the address asks for; what makes no sense is left out rather than refused."""
    asked = request.query_params
    severity = asked.get("severity", "")
    page = asked.get("page", "1")
    number = int(page) if page.isascii() and page.isdigit() and len(page) <= 6 else 1
    return (
        Wanted(
            text=clean(asked.get("q", ""), MAX_SEARCH),
            severity=Severity(severity) if severity in set(Severity) else None,
            rule=clean(asked.get("rule", ""), 64),
        ),
        min(max(number, 1), MAX_PAGE),
    )


def _listed(
    ask: Callable[[Wanted, int, int], Found[T]], wanted: Wanted, page: int
) -> tuple[Found[T], int]:
    """One page of a list, the last one when it has become shorter than that."""
    found = ask(wanted, (page - 1) * PAGE_SIZE, PAGE_SIZE)
    last = max(1, -(-found.total // PAGE_SIZE))
    if page > last:
        return ask(wanted, (last - 1) * PAGE_SIZE, PAGE_SIZE), last
    return found, page


def _pager(path: str, wanted: Wanted, page: int, total: int) -> dict[str, Any]:
    last = max(1, -(-total // PAGE_SIZE))
    kept = {
        "q": wanted.text,
        "severity": wanted.severity.value if wanted.severity else "",
        "rule": wanted.rule,
    }

    def to(number: int) -> str:
        asked = {k: v for k, v in kept.items() if v} | {"page": str(number)}
        return f"{path}?{urlencode(asked)}"

    return {
        "page": page,
        "last": last,
        "before": to(page - 1) if page > 1 else "",
        "after": to(page + 1) if page < last else "",
    }


class Pages:
    """The pages over one source."""

    def __init__(
        self,
        source: Source,
        access: Access,
        tokens: TokenFile,
        pc: ThisPc,
        progress: Progress,
        desk: "Desk | None" = None,
    ) -> None:
        self.source = source
        self.access = access
        self.tokens = tokens
        self.pc = pc
        self.progress = progress
        self.desk = desk
        if desk is not None and desk.runner is not None:
            desk.runner.incident = self._incident_file
        self.pairing = Pairing()
        #: What the widget for checks used last.
        self.widget_tool = "link"
        self.rules = Rules()
        if desk is not None:
            desk.tidy.tokens = tokens
        self.templates = environment()
        if desk is not None and desk.runner is not None:
            self.templates.globals["pieces"] = pieces

    # ------------------------------------------------------------------ making a page

    def show(
        self, template: str, request: Request | None, code: int = 200, **view: object
    ) -> Response:
        text = self.templates.get_template(template).render(
            menu=APP_MENU if self.desk is not None else MENU,
            here=request.url.path if request is not None else "",
            version=__version__,
            back=self._way_back(template, request, code),
            # whoever is not let in is not told what there would be
            #: Whether the page may offer to do something: in the app only.
            acts=self.desk is not None and self.desk.acts is not None,
            fixes=FIXES,
            runs=self.desk is not None and self.desk.runner is not None,
            own=self.desk is not None and self.desk.own is not None,
            source=clean(self.source.name, 120) if request is not None else "",
            severities=[(s.value, MARKS[s]) for s in reversed(Severity)],
            **view,
        )
        return Response(text, code, media_type="text/html")

    def _way_back(self, template: str, request: Request | None, code: int) -> bool:
        """Whether the page has a button that leads back; in a browser there is one already."""
        if self.desk is None or request is None or template == "widget.html.j2":
            return False
        query = f"?{request.url.query}" if request.url.query else ""
        keep = request.method == "GET" and code == 200 and template != "act.html.j2"
        return self.desk.trail.note(f"{request.url.path}{query}", keep=keep)

    def go_back(self, request: Request) -> Response:
        return RedirectResponse(self._desk(request).trail.back(), status_code=303)

    def problem(self, status: int, request: Request | None, text: str = "") -> Response:
        title, said = ERRORS.get(status, ERRORS[500])
        return self.show(
            "problem.html.j2",
            request,
            status,
            title=title,
            text=text or said,
        )

    # ------------------------------------------------------------------ the pages

    def overview(self, request: Request, problem: str = "") -> Response:
        if self.desk is not None:
            found = self.source.overview(LATEST)
            return self.show(
                "home.html.j2",
                request,
                code=400 if problem else 200,
                problem=problem,
                last=self.desk.checks.last,
                can_stay=self.desk.beside is not None,
                newer=self.desk.updates.newer(),
                ask_updates=not self.desk.updates.choices().asked,
                update_page=self.desk.update_page,
                state=self._state(),
                service=self._service(),
                swap=self.desk.copied.last if self.desk.copied is not None else None,
                proof=self.access.form_proof(),
                latest=[_incident_row(i) for i in found.latest],
                total=sum(found.severities.values()),
            )
        found = self.source.overview(LATEST)
        return self.show(
            "overview.html.j2",
            request,
            counts=[(s.value, MARKS[s], found.severities[s]) for s in reversed(Severity)],
            total=sum(found.severities.values()),
            alerts=found.alerts,
            latest=[_incident_row(i) for i in found.latest],
            left_out=self.source.left_out(),
        )

    def incidents(self, request: Request) -> Response:
        wanted, page = _wanted(request)
        found, page = _listed(self.source.incidents, wanted, page)
        return self.show(
            "incidents.html.j2",
            request,
            rows=[_incident_row(i) for i in found.items],
            total=found.total,
            wanted=wanted,
            pager=_pager("/incidents", wanted, page, found.total),
            left_out=self.source.left_out(),
            kept=self.desk.tidy.kept() if self.desk is not None else [],
        )

    def _incident(self, request: Request) -> Incident:
        incident = self.source.incident(request.path_params["id"])
        if incident is None:
            raise HTTPException(404)
        return incident

    def incident(self, request: Request) -> Response:
        incident = self._incident(request)
        return self.show(
            "incident.html.j2",
            request,
            told=tell(incident),
            mark=MARKS[incident.severity],
            formats=[f.value for f in ReportFormat],
            **build_view(incident, redaction=AS_STORED),
        )

    def report(self, request: Request) -> Response:
        """The report as ``prohori report`` makes it, to keep."""
        if request.path_params["format"] not in set(ReportFormat):
            raise HTTPException(404)
        fmt = ReportFormat(request.path_params["format"])
        incident = self._incident(request)
        try:
            data = render_bytes(incident, fmt, redaction=AS_STORED)
        except MissingPdfExtraError as error:
            return self.problem(503, request, clean(error))
        # The id fits the pattern of the schema: letters, digits and dashes.
        name = f'attachment; filename="{incident.id}.{fmt.value}"'
        return Response(data, media_type=MEDIA[fmt], headers={"Content-Disposition": name})

    def alerts(self, request: Request) -> Response:
        wanted, page = _wanted(request)
        found, page = _listed(self.source.alerts, wanted, page)
        return self.show(
            "alerts.html.j2",
            request,
            rows=[_alert_row(h) for h in found.items],
            total=found.total,
            wanted=wanted,
            hint=self.source.hint,
            pager=_pager("/alerts", wanted, page, found.total),
            left_out=self.source.left_out(),
        )

    def rule_list(self, request: Request) -> Response:
        wanted, _ = _wanted(request)
        text = wanted.text.casefold()
        rows = [
            {
                "id": rule.id,
                "title": rule.meta.title,
                "mark": MARKS[rule.meta.severity],
                "tags": ", ".join(rule.meta.attack_tags),
            }
            for rule in self.rules.all().values()
            if (wanted.severity is None or rule.meta.severity is wanted.severity)
            and text in f"{rule.id}\n{rule.meta.title}\n{' '.join(rule.meta.tags)}".casefold()
        ]
        return self.show(
            "rules.html.j2", request, rows=rows, wanted=wanted, every=len(self.rules.all())
        )

    def rule(self, request: Request) -> Response:
        rule = self.rules.all().get(request.path_params["id"])
        if rule is None:
            text = "Prohori has no built-in rule of that name. It may be one of your own."
            return self.problem(404, request, text)
        guidance = load_guidance([rule])[rule.id]
        return self.show(
            "rule.html.j2",
            request,
            id=rule.id,
            title=rule.meta.title,
            mark=MARKS[rule.meta.severity],
            description=rule.meta.description or "",
            status=rule.meta.status.value,
            tags=rule.meta.attack_tags,
            honest=guidance.false_positives,
            actions=[clean(a) for a in guidance.actions],
        )

    # ------------------------------------------------------------------ this PC

    def _of_pc(self, page: Callable[[Request], Response]) -> Callable[[Request], Response]:
        """``page`` for somebody at this PC, and a plain word when there is nothing to ask."""

        def shown(request: Request) -> Response:
            if not on_this_pc(request):
                text = "What happens on this PC is shown on this PC only, not to other computers."
                return self.problem(403, request, text)
            try:
                return page(request)
            except NotRunningError:
                return self.show("pc_off.html.j2", request, text="", service=self._service())
            except NotAnsweredError as error:
                return self.show("pc_off.html.j2", request, text=clean(error), service=None)

        return shown

    def pc_status(self, request: Request) -> Response:
        status = self.pc.status()
        if self.desk is not None:  # each has its place in the app
            status["week"] = [_IN_BRACKETS.sub("", line) for line in status["week"]]
        old = self._outdated(status["runs_version"])
        return self.show("pc.html.j2", request, service=self._service(), outdated=old, **status)

    def pc_stories(self, request: Request) -> Response:
        rows = []
        for story in self.pc.stories():
            view = story_report.build_view({**_NO_DETAILS, **story}, exported=0)
            rows.append(
                {
                    "id": view["id"],
                    "program": view["program"],
                    "mark": _mark(view["severity"]),
                    "last": shown(story.get("last_alert")) or "-",
                    "alerts": int(story.get("alert_count") or 0),
                }
            )
        return self.show("pc_stories.html.j2", request, rows=rows)

    def pc_story(self, request: Request) -> Response:
        """One story with everything it reached; account names and secrets are taken out."""
        story = self.pc.story(request.path_params["id"])
        view = story_report.build_view(story, exported=time.time())
        told = tell_story(view, story)
        mark = _mark(view["severity"])
        return self.show("pc_story.html.j2", request, told=told, mark=mark, **view)

    def pc_actions(self, request: Request) -> Response:
        return self.show("pc_actions.html.j2", request, rows=self.pc.actions())

    def pc_checkup(self, request: Request) -> Response:
        found = self.pc.checkup()
        titles = {row["id"]: row["title"] for row in (*found["flagged"], *found["others"])}
        made = [{**m, "title": titles.get(m["id"], m["id"])} for m in self._fixes_made()]
        #: What Prohori did already, but the PC or the last look does not show yet.
        settled = {m["id"]: m for m in made if m["restart"] or found["looking"]}
        proof = self.access.form_proof() if self.desk is not None else ""
        return self.show(
            "pc_checkup.html.j2", request, made=made, settled=settled, proof=proof, **found
        )

    async def look_again(self, request: Request) -> Response:
        """Ask the service for a new checkup; that needs no administrator."""
        acts = self._desk(request).acts
        if acts is None:
            raise HTTPException(404)
        await self._form(request)
        try:
            await run_in_threadpool(acts.look_again)
        except ActError as error:
            return self.problem(409, request, clean(error))
        return RedirectResponse("/pc/checkup", status_code=303)

    def pc_audit(self, request: Request) -> Response:
        return self.show("pc_audit.html.j2", request, found=self.pc.audit())

    # ------------------------------------------------------------------ help

    def help(self, request: Request) -> Response:
        words = SITUATIONS[Language.EN]
        return self.show(
            "help.html.j2",
            request,
            situations=[(s.value, words[s]) for s in Situation],
            signs=SIGNS | {"program": "box"},
            glossary=GLOSSARY,
        )

    def plan(self, request: Request) -> Response:
        """What to do after an attack, from public guidance, in English or Bangla."""
        asked = request.path_params["id"]
        if asked not in set(Situation):
            raise HTTPException(404)
        situation = Situation(asked)
        language = Language.BN if request.query_params.get("l") == "bn" else Language.EN
        plan = plan_dict(situation, {}, language, linux=sys.platform == "linux")
        return self.show(
            "plan.html.j2",
            request,
            plan=plan,
            language=language.value,
            situation=SITUATIONS[language][situation],
            words=UI[language],
            phases=[(p.value, UI[language][p.value]) for p in Phase],
        )

    def look(self, request: Request) -> Response:
        looks = self.desk.looks if self.desk is not None and on_this_pc(request) else None
        view = looks.view() if looks is not None else None
        return self.show("look.html.j2", request, look=view, proof=self.access.form_proof())

    async def start_look(self, request: Request) -> Response:
        desk = self._desk(request)
        await self._form(request)
        desk.looks.start()
        return RedirectResponse("/help/look", status_code=303)

    # ------------------------------------------------------------------ the desktop app

    async def check_file(self, request: Request) -> Response:
        """A log file from the app's own form."""
        desk = self._desk(request)
        try:
            fields, name, place = await desk.take(request)
            try:
                if not same(fields.get("proof", ""), self.access.form_proof()):
                    raise HTTPException(403)
                await desk.check(place, name)
            finally:
                place.unlink(missing_ok=True)
        except CheckError as error:
            return await run_in_threadpool(self.overview, request, clean(error))
        return RedirectResponse("/", status_code=303)

    async def check_sample(self, request: Request) -> Response:
        desk = self._desk(request)
        await self._form(request)
        try:
            await run_in_threadpool(desk.check_sample)
        except CheckError as error:
            return await run_in_threadpool(self.overview, request, clean(error))
        return RedirectResponse("/", status_code=303)

    def act(self, request: Request) -> Response:
        """What somebody is about to do, to be read before it is done."""
        asked = request.query_params
        try:
            planned = self._desk(request).plan(asked.get("do", ""), asked.get("about", ""))
        except ActError as error:
            return self.problem(409, request, clean(error))
        return self.show("act.html.j2", request, plan=planned, proof=self.access.form_proof())

    async def do_act(self, request: Request) -> Response:
        desk = self._desk(request)
        form = await self._form(request)
        words = (form.get("do", ""), form.get("about", ""), form.get("seen", ""))
        try:
            planned = await run_in_threadpool(desk.do, *words)
        except ActError as error:
            return self.problem(409, request, clean(error, 600))
        return RedirectResponse(planned.back, status_code=303)

    def files(self, request: Request) -> Response:
        """Files that can come back: deleted by an agent, put aside, or copied by the service."""
        own = self._own(request)
        try:
            vault = self.pc.vault()
        except (NotRunningError, NotAnsweredError):
            vault = None
        acts = self._desk(request).acts
        brought = str(acts.brought) if acts is not None and acts.brought is not None else ""
        return self.show(
            "files.html.j2", request, rows=own.stagings(), vault=vault, brought=brought
        )

    def agents(self, request: Request) -> Response:
        own = self._own(request)
        return self.show(
            "agents.html.j2",
            request,
            made=own.made(),
            sessions=own.history(),
            **own.findings(),
        )

    def _own(self, request: Request) -> "Own":
        own = self._desk(request).own
        if own is None:
            raise HTTPException(404)
        return own

    def _state(self) -> dict[str, Any]:
        """This PC in one line and a few cards, for the home page."""
        nothing = {"watched": False, "outdated": False, "problem": "", "things": 0, "weak": 0}
        unread = False
        try:
            status = self.pc.status()
        except NotRunningError:
            return nothing
        except NotAnsweredError as error:
            return nothing | {"problem": clean(error)}
        try:
            found = self.pc.checkup()
            weak, unread = len(found["flagged"]), bool(found["error"])
        except (NotRunningError, NotAnsweredError):
            weak, unread = 0, True  # not known, and that is said
        old = self._outdated(status["runs_version"])
        return {
            "watched": True,
            "problem": "",
            "things": len(status["waiting"]) + len(status["problems"]) + old,
            "outdated": old,
            "waiting": len(status["waiting"]),
            "weak": weak,
            "unread": unread,
            "mode": status["mode"],
            "in_effect": status["in_effect"],
        }

    def _widget(self, kind: str) -> dict[str, Any]:
        """What a widget shows, for its own window and for the page where it is chosen."""
        view: dict[str, Any] = {"kind": kind, "job": None}
        if kind == "status":
            view["state"] = self._state()
            view["question"] = ""
            if view["state"].get("waiting"):
                with contextlib.suppress(NotRunningError, NotAnsweredError):
                    view["question"] = next((w["wants"] for w in self.pc.status()["waiting"]), "")
        elif kind == "happened":
            try:
                view["rows"] = [
                    {
                        "program": _program(s),
                        "mark": _mark(str(s.get("severity"))),
                        "when": _here(s.get("last_alert")),
                    }
                    for s in self.pc.stories()[:4]
                ]
            except (NotRunningError, NotAnsweredError):
                view["rows"] = None
        elif kind == "check":
            view |= self._checked()
        return view

    def _checked(self) -> dict[str, Any]:
        """The last thing checked in the widget: the verdict, and the reasons in a line each."""
        desk = self.desk
        runner = desk.runner if desk is not None else None
        job = runner.jobs.get(self.widget_tool) if runner is not None else None
        why = (
            [clean(m.group(1), 160) for m in _REASON.finditer(job.text)] if job is not None else []
        )
        return {"job": job, "why": why[:3], "tool": self.widget_tool}

    def widget(self, request: Request) -> Response:
        """One of the small windows of the desktop."""
        self._desk(request)
        kind = request.path_params["id"]
        if kind not in WIDGETS:
            raise HTTPException(404)
        view = self._widget(kind)
        return self.show("widget.html.j2", request, w=view, proof=self.access.form_proof())

    def widgets(self, request: Request) -> Response:
        """All of them as they look now, each to be put on the desktop or taken away."""
        desk = self._desk(request)
        if desk.beside is None:
            raise HTTPException(404)
        chosen = desk.updates.choices()
        return self.show(
            "widgets.html.j2",
            request,
            shown=[(self._widget(kind), WIDGETS[kind]) for kind in WIDGETS],
            chosen=chosen.widgets,
            on_top=chosen.on_top,
            proof=self.access.form_proof(),
        )

    async def choose_widget(self, request: Request) -> Response:
        desk = self._desk(request)
        form = await self._form(request)
        kind, do = form.get("kind", ""), form.get("do", "")
        if desk.beside is None or (kind not in WIDGETS and do != "top"):
            raise HTTPException(404)
        try:
            if do == "top":
                await run_in_threadpool(desk.updates.keep_on_top, form.get("on") == "on")
            elif do == "add":
                await run_in_threadpool(desk.updates.add_widget, kind)
            else:
                await run_in_threadpool(desk.updates.drop_widget, kind)
        except OSError as error:
            raise SourceError(f"The settings cannot be saved: {error.strerror}") from None
        await run_in_threadpool(desk.beside.follow, desk.updates.choices().stay)
        return RedirectResponse("/widgets", status_code=303)

    async def widget_check(self, request: Request) -> Response:
        """A link or a whole message; which of them it is shows by itself."""
        runner = self._runner(request)
        text = (await self._form(request, MAX_TYPED)).get("text", "").strip()
        a_link = len(text.split()) == 1
        with contextlib.suppress(ActError):  # one is being checked: that one is shown
            if text:
                tool = TOOLS["link" if a_link else "message"]
                given = Given({"link": text} if a_link else {"text": text})
                await run_in_threadpool(runner.begin, tool, given)
                self.widget_tool = tool.id
        return RedirectResponse("/widget/check", status_code=303)

    async def widget_open(self, request: Request) -> Response:
        """Bring up the window of the app, at the page the widget is about."""
        desk = self._desk(request)
        form = await self._form(request)
        kind, page = form.get("kind", ""), WIDGET_PAGES.get(form.get("page", ""))
        if desk.beside is None or kind not in WIDGETS or page is None:
            raise HTTPException(404)
        base = f"{request.url.scheme}://{request.url.netloc}"
        await run_in_threadpool(desk.beside.show, f"{base}{page}")
        return RedirectResponse(f"/widget/{kind}", status_code=303)

    def _fixes_made(self) -> list[dict[str, Any]]:
        """For the app's buttons; without an answer there are none."""
        if self.desk is None:
            return []
        try:
            return self.pc.fixes()
        except (NotRunningError, NotAnsweredError):
            return []

    def network(self, request: Request) -> Response:
        """Who in the network may reach this PC."""
        self._desk(request)
        try:
            made = [f["id"] for f in self.pc.fixes()]
        except (NotRunningError, NotAnsweredError):
            made = None
        return self.show(
            "network.html.j2",
            request,
            refused=made is not None and FIX_ID in made,
            running=made is not None,
            doors=list(dict.fromkeys(DOORS.values())),
        )

    # ------------------------------------------------------------------ the other commands

    def _incident_file(self, incident_id: str) -> str | None:
        incident = self.source.incident(incident_id)
        return incident.model_dump_json() if incident is not None else None

    def _runner(self, request: Request) -> "Runner":
        runner = self._desk(request).runner
        if runner is None:
            raise HTTPException(404)
        return runner

    def tools(self, request: Request) -> Response:
        """One group of tools."""
        self._runner(request)
        asked = request.path_params["id"]
        if asked not in set(Group):
            raise HTTPException(404)
        group = Group(asked)
        title, about = GROUPS[group]
        rows = of_group(group, windows=sys.platform == "win32")
        groups = [(g.value, GROUPS[g][0]) for g in Group]
        return self.show(
            "tools.html.j2",
            request,
            group=group.value,
            title=title,
            about=about,
            often=[t for t in rows if t.id in SIGNS],
            rarely=[t for t in rows if t.id not in SIGNS],
            signs=SIGNS,
            groups=groups,
        )

    def _tool(self, request: Request) -> Tool:
        tool = TOOLS.get(request.path_params["id"])
        if tool is None:
            raise HTTPException(404)
        return tool

    def tool(self, request: Request, problem: str = "") -> Response:
        """One tool: its fields, and what came of it the last time."""
        runner, tool = self._runner(request), self._tool(request)
        incidents = []
        if any(f.kind is Kind.INCIDENT for f in tool.fields):
            found = self.source.incidents(Wanted(), 0, PAGE_SIZE).items
            incidents = [(i.id, f"{clean(i.title, 120)} ({_time(i.last_seen)})") for i in found]
        return self.show(
            "tool.html.j2",
            request,
            code=400 if problem else 200,
            tool=tool,
            group=GROUPS[tool.group][0],
            job=runner.jobs.get(tool.id),
            problem=problem,
            incidents=incidents,
            upload=any(f.kind is Kind.FILE for f in tool.fields),
            proof=self.access.form_proof(),
        )

    async def use_tool(self, request: Request) -> Response:
        runner, tool = self._runner(request), self._tool(request)
        place: Path | None = None
        try:
            if any(f.kind is Kind.FILE for f in tool.fields):
                fields, name, place = await self._desk(request).take(request)
                if not same(fields.get("proof", ""), self.access.form_proof()):
                    raise HTTPException(403)
            else:
                fields, name = await self._form(request, MAX_TYPED), ""
            if tool.changes and fields.get("read") != "on":
                raise ActError("Read what changes, and tick that you did.")
            await run_in_threadpool(runner.begin, tool, Given(fields, place, name))
        except (ActError, CheckError) as error:
            return await run_in_threadpool(self.tool, request, clean(error))
        finally:
            if place is not None:
                place.unlink(missing_ok=True)
        return RedirectResponse(f"/tool/{tool.id}", status_code=303)

    async def clear_tool(self, request: Request) -> Response:
        """Forget the answer; the app has it in its memory only."""
        runner, tool = self._runner(request), self._tool(request)
        await self._form(request)
        job = runner.jobs.get(tool.id)
        if job is not None and not job.running:
            runner.jobs.pop(tool.id, None)
        return RedirectResponse(f"/tool/{tool.id}", status_code=303)

    async def clear_look(self, request: Request) -> Response:
        looks = self._desk(request).looks
        await self._form(request)
        if not looks.running:
            looks.found, looks.problem = None, ""
        return RedirectResponse("/help/look", status_code=303)

    def _services(self, request: Request) -> "Services":
        services = self._desk(request).services
        if services is None:
            raise HTTPException(404)
        return services

    def services(self, request: Request, problem: str = "") -> Response:
        view = {"parts": self._services(request).view(), "problem": problem}
        code = 400 if problem else 200
        proof = self.access.form_proof()
        return self.show("services.html.j2", request, code=code, proof=proof, **view)

    async def save_services(self, request: Request) -> Response:
        services = self._services(request)
        form = await self._form(request, MAX_TYPED)
        try:
            await run_in_threadpool(services.save, form)
        except ValueError as error:
            text = f"That cannot be right: {clean(error)}."
            return await run_in_threadpool(self.services, request, text)
        except OSError as error:
            raise SourceError(f"It cannot be saved: {error.strerror}") from None
        return RedirectResponse("/settings/services", status_code=303)

    def _service(self) -> dict[str, Any] | None:
        """How it stands with the service itself, for the app's buttons."""
        if self.desk is None or self.desk.acts is None:
            return None
        return self.desk.acts.guardian.view()

    def _outdated(self, version: str) -> bool:
        """Whether the protection is older than the app; only the app has a button for it."""
        if self.desk is None or self.desk.acts is None:
            return False
        return self.desk.acts.guardian.outdated(version)

    async def answer_updates(self, request: Request) -> Response:
        """Yes or no to the one question of the first start."""
        desk = self._desk(request)
        form = await self._form(request)
        try:
            await run_in_threadpool(desk.updates.answer, form.get("updates") == "on")
        except OSError as error:
            raise SourceError(f"The answer cannot be saved: {error.strerror}") from None
        await run_in_threadpool(desk.updates.look)
        return RedirectResponse("/", status_code=303)

    def _level(self) -> dict[str, Any]:
        """The level in force, for the settings, and whether there is a service to choose for."""
        try:
            level, own = self.pc.level()
        except (NotRunningError, NotAnsweredError):
            return {"running": False, "level": "", "own_policy": False}
        return {"running": True, "level": level, "own_policy": own}

    def settings(self, request: Request) -> Response:
        desk = self._desk(request)
        return self.show(
            "settings.html.j2",
            request,
            look=desk.updates.choices().look_for_updates,
            watch=desk.updates.choices().watch_copied,
            can_watch=desk.copied is not None,
            can_stay=desk.beside is not None,
            stay=desk.updates.choices().stay,
            can_start=desk.beside is not None and desk.beside.can_start,
            starts=desk.beside is not None and desk.beside.starts(),
            folder=str(desk.checks.folder),
            **self._level(),
            levels=[(v.value, LEVEL_NAMES[v], WHAT[v]) for v in Level],
            proof=self.access.form_proof(),
        )

    async def change_settings(self, request: Request) -> Response:
        desk = self._desk(request)
        form = await self._form(request)
        try:
            chosen = (form.get("updates") == "on", form.get("copied") == "on")
            await run_in_threadpool(desk.updates.choose, *chosen, form.get("stay") == "on")
            if desk.beside is not None:
                await run_in_threadpool(desk.beside.start_with_pc, form.get("start") == "on")
        except OSError as error:
            raise SourceError(f"The settings cannot be saved: {error.strerror}") from None
        desk.follow_choices()
        await run_in_threadpool(desk.updates.look)
        return RedirectResponse("/settings", status_code=303)

    def _desk(self, request: Request) -> "Desk":
        """Only the app has it, and only on the PC it runs on."""
        if self.desk is None or not on_this_pc(request):
            raise HTTPException(404)
        return self.desk

    # ------------------------------------------------------------------ learning

    def labs(self, request: Request) -> Response:
        rows = []
        for lab in all_labs():
            states = self.progress.of(lab)
            rows.append({"lab": lab, "done": sum(s.done for s in states), "of": len(states)})
        points, most, finished = self.progress.total()
        return self.show(
            "labs.html.j2", request, rows=rows, points=points, most=most, finished=finished
        )

    def _lab(self, request: Request) -> Lab:
        try:
            return find_lab(request.path_params["id"])
        except LabError:
            raise HTTPException(404) from None

    def lab(self, request: Request, said: dict[str, object] | None = None) -> Response:
        """A lab: its story, its file and its questions, with what was found so far."""
        lab = self._lab(request)
        evidence = gather(lab)
        states = self.progress.of(lab)
        questions = [
            {
                "ask": q.ask,
                "options": q.options,
                "hints": q.hints[: state.hints],
                "state": state,
                "answer": solution(q, evidence.facts) if state.done else "",
                "why": q.why if state.done else "",
            }
            for q, state in zip(lab.questions, states, strict=True)
        ]
        done = all(s.done for s in states)
        lines = evidence.text.splitlines()
        return self.show(
            "lab.html.j2",
            request,
            lab=lab,
            evidence=evidence,
            shown="\n".join(clean(line, 400) for line in lines[:LAB_LINES]),
            more=max(0, len(lines) - LAB_LINES),
            questions=questions,
            said=said or {"number": 0, "right": None},
            proof=self.access.form_proof(),
            points=sum(s.points for s in states),
            most=FULL * len(states),
            lesson=lesson(lab) if done else [],
        )

    def lab_file(self, request: Request) -> Response:
        evidence = gather(self._lab(request))
        headers = {"Content-Disposition": f'attachment; filename="{evidence.name}"'}
        return Response(evidence.text, media_type="text/plain", headers=headers)

    async def lab_answer(self, request: Request) -> Response:
        """An answer, or the wish for a hint. All it changes is the learner's own progress."""
        form = await self._form(request)
        return await run_in_threadpool(self._judge, request, form)

    def _judge(self, request: Request, form: dict[str, str]) -> Response:
        lab = self._lab(request)
        text = form.get("question", "")
        number = int(text) if text.isascii() and text.isdigit() and len(text) < 4 else 0
        facts = gather(lab).facts
        try:
            if "hint" in form:
                self.progress.hint(lab, number, facts)
                right = None
            else:
                right = self.progress.answer(lab, number, form.get("answer", ""), facts)
        except LabError:
            raise HTTPException(404) from None
        return self.lab(request, {"number": number, "right": right})

    async def _form(self, request: Request, limit: int = MAX_FORM) -> dict[str, str]:
        """The fields of one of Prohori's own forms, and of no other page's."""
        body = b""
        async for part in request.stream():
            body += part
            if len(body) > limit:
                raise HTTPException(413)
        fields = parse_qs(body.decode("ascii", "replace"), keep_blank_values=True)
        if not same(fields.get("proof", [""])[0], self.access.form_proof()):
            raise HTTPException(403)
        return {name: values[0] for name, values in fields.items()}

    # ------------------------------------------------------------------ connecting a browser

    def connect(self, request: Request) -> Response:
        code, seconds, outcome = self.pairing.shown()
        return self.show(
            "connect.html.j2",
            request,
            digits=f"{code[:3]} {code[3:]}" if code else "",
            minutes=max(1, round(seconds / 60)),
            outcome=outcome,
            proof=self.access.form_proof(),
            app=self.desk is not None,
            connected=[
                {"id": b.mark, "kind": b.kind, "since": clean(b.since, 40)}
                for b in self.tokens.connected()
            ],
        )

    def extensions(self, request: Request) -> Response:
        """The extensions for browsers and VS Code, and how to get them."""
        self._desk(request)
        return self.show(
            "extensions.html.j2",
            request,
            files=f"{RELEASES}/download/v{__version__}",
            release=f"{RELEASES}/tag/v{__version__}",
            connected=len(self.tokens.connected()),
        )

    async def new_code(self, request: Request) -> Response:
        """The one form that makes something: a code, for five minutes."""
        await self._form(request)
        self.pairing.new()
        return RedirectResponse("/connect", status_code=303)

    # ------------------------------------------------------------------ the way in, style, errors

    def way_in(self, request: Request) -> Response:
        if self.access.admits(request.query_params.get("key", "")):
            wanted = request.query_params.get("to", "")
            widget = self.desk is not None and wanted in WIDGETS
            return self.access.let_in(f"/widget/{wanted}" if widget else "/")
        return self.problem(401, None)

    def style(self, _request: Request) -> Response:
        get = self.templates.get_template
        text = get("style.html.j2").render() + get("ui.css.j2").render()
        return Response(text, media_type="text/css")

    def icon(self, _request: Request) -> Response:
        text = self.templates.get_template("icon.svg.j2").render()
        return Response(text, media_type="image/svg+xml")

    def on_http_error(self, request: Request, error: Exception) -> Response:
        status = error.status_code if isinstance(error, HTTPException) else 500
        response = self._failed(status, request)
        if isinstance(error, HTTPException) and error.headers:
            response.headers.update(error.headers)
        return response

    def on_source_error(self, request: Request, error: Exception) -> Response:
        return self.problem(503, request, clean(error))

    def on_crash(self, request: Request, _error: Exception) -> Response:
        return self._failed(500, request)

    def _app_places(self) -> dict[str, Callable[[Request], Response]]:
        return {
            "/settings": self.settings,
            "/act": self.act,
            "/back": self.go_back,
            "/extensions": self.extensions,
            "/widget/{id}": self.widget,
            "/widgets": self.widgets,
            "/files": self.files,
            "/agents": self.agents,
            "/network": self.network,
            "/tools/{id}": self.tools,
            "/tool/{id}": self.tool,
            "/settings/services": self.services,
        }

    def _failed(self, status: int, request: Request) -> Response:
        """An error page, or for a program the same in short."""
        if request.url.path.startswith(API_PATH):
            return JSONResponse({"error": ERRORS.get(status, ERRORS[500])[0]}, status)
        return self.problem(status, request)

    def routes(self) -> list[Route]:
        places: Mapping[str, Callable[[Request], Response]] = {
            "/": self.overview,
            "/incidents": self.incidents,
            "/incidents/{id}": self.incident,
            "/incidents/{id}/report.{format}": self.report,
            "/alerts": self.alerts,
            "/rules": self.rule_list,
            "/rules/{id}": self.rule,
            "/connect": self.connect,
            "/learn": self.labs,
            "/learn/{id}": self.lab,
            "/learn/{id}/file": self.lab_file,
            "/pc": self._of_pc(self.pc_status),
            "/pc/stories": self._of_pc(self.pc_stories),
            "/pc/stories/{id}": self._of_pc(self.pc_story),
            "/pc/actions": self._of_pc(self.pc_actions),
            "/pc/checkup": self._of_pc(self.pc_checkup),
            "/pc/audit": self._of_pc(self.pc_audit),
            **(self._app_places() if self.desk is not None else {}),
            "/help": self.help,
            "/help/look": self.look,
            "/help/plan/{id}": self.plan,
            "/open": self.way_in,
            "/static/ui.css": self.style,
            "/static/icon.svg": self.icon,
        }
        pages = [Route(path, handler, methods=["GET"]) for path, handler in places.items()]
        forms = {"/connect": self.new_code, "/learn/{id}": self.lab_answer}
        if self.desk is not None:
            forms |= {
                "/check": self.check_file,
                "/check/sample": self.check_sample,
                "/settings": self.change_settings,
                "/updates": self.answer_updates,
                "/act": self.do_act,
                "/widget/check": self.widget_check,
                "/widget/open": self.widget_open,
                "/widgets": self.choose_widget,
                "/pc/checkup": self.look_again,
                "/tool/{id}": self.use_tool,
                "/tool/{id}/clear": self.clear_tool,
                "/help/look/clear": self.clear_look,
                "/settings/services": self.save_services,
                "/help/look": self.start_look,
            }
        return [*(Route(p, f, methods=["POST"]) for p, f in forms.items()), *pages]


def build_app(
    source: Source,
    access: Access,
    lookups: Lookups,
    tokens: TokenFile,
    pc: ThisPc,
    progress: Progress,
    desk: "Desk | None" = None,
) -> Guarded:
    """The whole application, ready for a server; with a ``desk`` as the desktop app has it."""
    pages = Pages(source, access, tokens, pc, progress, desk)
    api = Api(source, lookups, tokens, pages.pairing)
    app = Starlette(
        routes=[*api.routes(), *pages.routes()],
        exception_handlers={
            HTTPException: pages.on_http_error,
            SourceError: pages.on_source_error,
            TokenError: pages.on_source_error,
            ProgressError: pages.on_source_error,
            Exception: pages.on_crash,
        },
    )
    app.router.redirect_slashes = False  # the redirect would name the host of the request
    refused = {s: bytes(pages.problem(s, None).body).decode("utf-8") for s in (401, 421)}
    return Guarded(app, access, Refusal(refused))


def _program(story: dict[str, Any]) -> str:
    view = story_report.build_view({**_NO_DETAILS, **story}, exported=0)
    return clean(view["program"], 60).replace("\\", "/").rsplit("/", 1)[-1]


def _here(moment: object, now: datetime | None = None) -> str:
    """A time as the clock of this PC shows it, short: ``today 16:52``."""
    try:
        at = here(datetime.fromisoformat(str(moment)))
    except ValueError:
        return ""
    days = (here(now or datetime.now(UTC)).date() - at.date()).days
    day = {0: "today", 1: "yesterday"}.get(days, f"{at:%d %b}")
    return f"{day} {at:%H:%M}"
