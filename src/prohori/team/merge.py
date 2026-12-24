# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Several bundles become one set of events, and one page tells what is behind them (step 76)."""

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass

from prohori.reports.render import md_escape
from prohori.schema import Event, Incident, InputFile
from prohori.team.bundle import Bundle, BundleError

TEAM_FILE = "team.md"


@dataclass(frozen=True)
class Merged:
    events: list[Event]
    #: Event id -> the PC it came from, as shown.
    pcs: dict[str, str]
    #: Events that two bundles of the same PC both held.
    repeated: int


def merge(bundles: Sequence[Bundle]) -> Merged:
    """All events in their order. Two bundles of one PC may overlap; an event counts once."""
    labels = Counter(b.shown for b in {b.pc: b for b in bundles}.values())
    twice = [label for label, count in labels.items() if count > 1]
    if twice:
        msg = f"two PCs have the same name {twice[0]!r}; collect again with another --name"
        raise BundleError(msg)
    found: dict[str, Event] = {}
    pcs: dict[str, str] = {}
    total = 0
    for bundle in bundles:
        for event in bundle.events:
            total += 1
            pcs.setdefault(event.id, bundle.shown)
            found.setdefault(event.id, event.model_copy(update={"host": bundle.shown}))
    events = sorted(found.values(), key=lambda e: (e.timestamp, e.id))
    return Merged(events, pcs, total - len(events))


def inputs(bundles: Iterable[Bundle]) -> list[InputFile]:
    """The bundles, for the reports. A file's own name may hold somebody's name."""
    return [
        InputFile(
            name=b.shown, sha256=b.sha256, bytes=b.size, events=len(b.events), parser="team-bundle"
        )
        for b in bundles
    ]


def involved(incident: Incident, pcs: Mapping[str, str]) -> list[str]:
    """The PCs an incident's alerts came from."""
    ids = (event for alert in incident.alerts for event in alert.event_ids)
    return sorted({pcs[event] for event in ids if event in pcs})


def team_page(
    bundles: Sequence[Bundle],
    merged: Merged,
    incidents: Sequence[Incident],
    reports: Mapping[str, str],
) -> str:
    """The overview, as Markdown. ``reports``: incident id -> file name."""
    shared = [i for i in incidents if len(involved(i, merged.pcs)) > 1]
    lines = [
        "# Team report",
        "",
        f"{len({b.pc for b in bundles})} PC(s), {len(merged.events):,} events, "
        f"{len(incidents)} incident(s), {len(shared)} of them on more than one PC.",
        "",
        "## PCs",
        "",
        "| PC | From | To | Events | Findings of its own | Logs not read |",
        "| -- | ---- | -- | -----: | ------------------: | ------------- |",
    ]
    for bundle in sorted(bundles, key=lambda b: (b.shown, str(b.manifest["since"]))):
        missing = [str(log["log"]) for log in bundle.manifest.get("logs", []) if not log["read"]]
        lines.append(
            f"| {md_escape(bundle.shown)} | {md_escape(str(bundle.manifest['since'])[:16])} | "
            f"{md_escape(str(bundle.manifest['until'])[:16])} | {len(bundle.events):,} | "
            f"{len(bundle.findings)} | {md_escape(', '.join(missing)) or 'none'} |"
        )
    lines += ["", "## Incidents", ""]
    if incidents:
        lines += [
            "| Incident | Severity | PCs | Title | Report |",
            "| -------- | -------- | --- | ----- | ------ |",
        ]
        ordered = sorted(
            incidents, key=lambda i: (-len(involved(i, merged.pcs)), -i.score, i.first_seen, i.id)
        )
        for incident in ordered:
            name = reports[incident.id]
            pcs = ", ".join(involved(incident, merged.pcs)) or "not known"
            lines.append(
                f"| `{incident.id}` | {incident.severity.value} | {md_escape(pcs)} | "
                f"{md_escape(incident.title)} | [{name}]({name}) |"
            )
    else:
        lines.append("None found.")
    lines += ["", "## What each PC found by itself", ""]
    told = False
    for bundle in bundles:
        for finding in bundle.findings:
            told = True
            what = f"{finding.get('verdict', '')}: {finding.get('what', '')}"
            lines.append(f"- **{md_escape(bundle.shown)}:** {md_escape(what)}")
    if not told:
        lines.append("Nothing.")
    lines += [
        "",
        "## Read this first",
        "",
        "- Accounts and PCs are code words, the same on every PC. The PC itself can tell whom it "
        "means: `prohori team word NAME --key FILE`.",
        "- A log that was not read is no proof that nothing happened.",
        "- The clocks of the PCs were taken as they are. PCs whose clocks differ by minutes can "
        "hide what belongs together.",
        "",
    ]
    return "\n".join(lines)
