# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What a learner looks at in a lab, and the facts its answers are worked out from.

Nothing here is typed by hand: a log is simulated with a fixed seed and read by the same parsers
and rules as any other log. A rule that changes changes the answer, or fails the lab's test.
"""

import tempfile
import threading
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import timedelta
from functools import lru_cache
from pathlib import Path

from prohori.cli.incidents import IncidentRun, ParseOptions, run_incidents
from prohori.incidents import IncidentSettings
from prohori.learn.model import Lab, LabError
from prohori.rules import CompiledRule, builtin_rules_dir, load_rules
from prohori.schema import Alert, Incident

LATENESS = timedelta(minutes=5)
_MADE: dict[str, "Evidence"] = {}
_LOCK = threading.Lock()


@dataclass(frozen=True)
class Evidence:
    """The file of a lab, and what is true about it."""

    name: str
    text: str
    #: The command that looks at it, with FILE for the file.
    look: str
    facts: dict[str, str] = field(default_factory=dict)
    #: The rules that fired, for the test and for the explanation.
    rules: frozenset[str] = frozenset()


@lru_cache(maxsize=1)
def builtin() -> tuple[CompiledRule, ...]:
    return tuple(r.rule for r in load_rules([builtin_rules_dir()]) if r.rule is not None)


def gather(lab: Lab) -> Evidence:
    """The evidence of ``lab``; the same every time, so it is made once."""
    with _LOCK:
        if lab.id not in _MADE:
            _MADE[lab.id] = _gather(lab)
        return _MADE[lab.id]


def _gather(lab: Lab) -> Evidence:
    makers: tuple[tuple[object, Callable[[Lab], Evidence]], ...] = (
        (lab.simulate, _log),
        (lab.endpoint, _endpoint),
        (lab.commands, _commands),
        (lab.page, _page),
        (lab.message, _message),
    )
    return next(make for given, make in makers if given is not None)(lab)


# ---------------------------------------------------------------------- a log


def _log(lab: Lab) -> Evidence:
    from prohori.simulate import simulate, write

    if lab.simulate is None:
        raise LabError(lab.id)
    simulation = simulate(lab.simulate.scenario, seed=lab.simulate.seed)
    scenario = simulation.scenario
    needs_year = scenario.parser == "auth_log"
    with tempfile.TemporaryDirectory(prefix="prohori-lab-") as folder:
        write(simulation, Path(folder))
        run = run_incidents(
            str(Path(folder) / scenario.filename),
            rules=list(builtin()),
            enricher=None,
            enrichment="none",
            settings=IncidentSettings(),
            lateness=LATENESS,
            parse=ParseOptions(scenario.parser, year=simulation.year if needs_year else None),
        )
    year = f" --year {simulation.year}" if needs_year else ""
    return Evidence(
        name=scenario.filename,
        text=simulation.log_text(),
        look=f"prohori triage FILE{year} -o triage",
        facts=_facts_of_log(lab, run),
        rules=frozenset(a.detector_id for i in run.incidents for a in i.alerts),
    )


def _facts_of_log(lab: Lab, run: IncidentRun) -> dict[str, str]:
    """Facts about the attack: what the lab's rules saw, not the rest of the day."""
    about = [i for i in run.incidents if any(a.detector_id in lab.rules for a in i.alerts)]
    # Rules that speak about honest people as well: the incident with the most of the lab's rules
    # and the highest score is the attack.
    worst = max(about, key=lambda i: (len(_kinds(i, lab)), i.score, i.id), default=None)
    if worst is None:
        return {}
    alerts = [a for a in worst.alerts if a.detector_id in lab.rules]
    facts = {
        "severity": worst.severity.value,
        "source": _most(alerts, "source.ip"),
        "account": _most(alerts, "user.id") or _only(worst, "user.id"),
        "account_name": _most(alerts, "user.name") or _only(worst, "user.name"),
        "parent": _only(worst, "process.parent.name"),
        "rule": _common([a.detector_id for a in alerts]),
        "technique": _technique(alerts),
        "sources": str(len(_sources(about, lab)) or ""),
    }
    return {name: value for name, value in facts.items() if value}


def _kinds(incident: Incident, lab: Lab) -> set[str]:
    return {a.detector_id for a in incident.alerts} & set(lab.rules)


def _common(values: list[str]) -> str:
    counted = Counter(v for v in values if v)
    return min(counted, key=lambda v: (-counted[v], v)) if counted else ""


def _most(alerts: list[Alert], name: str) -> str:
    return _common([a.entities.get(name, "") for a in alerts])


def _only(incident: Incident, name: str) -> str:
    """The value the whole incident has, if it is one and the same."""
    values = incident.entities.get(name, ())
    return values[0] if len(values) == 1 else ""


def _technique(alerts: list[Alert]) -> str:
    """The number of the technique, without its part: ``T1110``, not ``T1110.003``."""
    tags = [t.removeprefix("attack.") for a in alerts for t in a.attack]
    return _common([t.partition(".")[0].upper() for t in tags if t[1:5].isdigit()])


def _sources(incidents: list[Incident], lab: Lab) -> set[str]:
    return {
        ip
        for i in incidents
        for a in i.alerts
        if a.detector_id in lab.rules and (ip := a.entities.get("source.ip"))
    }


# ---------------------------------------------------------------------- a PC


def _endpoint(lab: Lab) -> Evidence:
    from prohori.endpoint.scenario import parse_scenario, run_scenario

    scenario, errors = parse_scenario(lab.endpoint)
    if scenario is None:
        raise LabError(f"{lab.id}: {errors[0].message if errors else 'no scenario'}")
    result = run_scenario(scenario, builtin())
    names: dict[str, str] = {}
    lines = []
    for step in scenario.document.steps:
        said = step.model_dump(exclude_none=True, exclude={"at", "do"})
        if "name" in said:
            names[said["name"]] = said.get("executable", "")
        told = ", ".join(f"{k}: {names.get(v, v) if k in _WHO else v}" for k, v in said.items())
        lines.append(f"{step.at:6.1f} s  {step.do.replace('_', ' '):<14} {told}")
    return Evidence(
        name=f"{lab.id}.txt",
        text="\n".join(lines) + "\n",
        look="",
        facts={"rule": _common(result.rule_ids)},
        rules=frozenset(result.rule_ids),
    )


_WHO = frozenset({"parent", "by", "process"})


# ---------------------------------------------------------------------- commands and texts


def _commands(lab: Lab) -> Evidence:
    from prohori.endpoint.guard.decide import check_command
    from prohori.endpoint.guard.model import Verdict
    from prohori.endpoint.guard.paths import Environment
    from prohori.endpoint.guard.shell import Shell

    commands = lab.commands or []
    # A made-up place: the answer does not depend on the PC the lab runs on.
    env = Environment(cwd="/home/learner/project", home="/home/learner", windows=False)
    verdicts = [check_command(c, Shell.BASH, env).verdict for c in commands]
    stopped = [n for n, v in enumerate(verdicts, start=1) if v is not Verdict.ALLOW]
    facts = {"allowed": str(len(commands) - len(stopped))}
    if len(stopped) == 1:
        facts["worst_command"] = str(stopped[0])
    text = "".join(f"{n}. {c}\n" for n, c in enumerate(commands, start=1))
    return Evidence(f"{lab.id}.txt", text, 'prohori guard check "COMMAND"', facts)


def _page(lab: Lab) -> Evidence:
    from prohori.endpoint.content import injection

    text = lab.page or ""
    signs = injection.scan(text)
    facts = {"sign_line": str(min(s.line for s in signs))} if signs else {}
    return Evidence(f"{lab.id}.md", text, "prohori scan FILE", facts)


def _message(lab: Lab) -> Evidence:
    from prohori.endpoint.content import messages

    text = lab.message or ""
    report = messages.check(text.encode("utf-8"))
    sites = [r.site for _address, r in report.links if r.site]
    facts = {"link_site": sites[0]} if sites else {}
    return Evidence(f"{lab.id}.eml", text, "prohori url message FILE", facts)
