# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The parts of the website's own pages that are made from ``site_features.py`` and from results."""

import importlib.util
import json
from collections.abc import Callable
from html import escape
from pathlib import Path

from prohori.learn.model import all_labs
from prohori.rules import builtin_rules_dir, load_rules
from prohori.version import __version__
from scripts.site_features import GROUPS, Feature, Group

ROOT = Path(__file__).resolve().parents[1]
#: Timed trials shown on the first page: their name in results/live_drills.json, in everyday words.
TRIALS = {
    "password-reader": "A program reads your saved passwords",
    "hidden-powershell": "A script hides what it does",
    "in-place": "A program rewrites your files, as ransomware does",
    "keyboard": "A script follows your keyboard",
    "port-sweep": "A program looks for other PCs to spread to",
    "agent-deletes": "An AI helper's program deletes files",
    "microphone": "An unknown program uses the microphone",
}
PICTURES = "assets/app"


def icon(name: str) -> str:
    """One of the theme's icons, to stand inside the page."""
    package = importlib.util.find_spec("material")
    if package is None or package.origin is None:
        raise SystemExit("the theme is missing: uv sync --group site")
    place = Path(package.origin).parent / "templates/.icons/material" / f"{name}.svg"
    return place.read_text("utf-8").replace("<svg ", '<svg aria-hidden="true" ', 1).strip()


def later(since: str) -> bool:
    """Whether ``since`` is a version that is not out yet."""

    def numbers(version: str) -> tuple[int, ...]:
        return tuple(int(n) for n in version.split("."))

    return bool(since) and numbers(since) > numbers(__version__)


def when(since: str) -> str:
    if later(since):
        return f'<span class="when later">Comes with version {escape(since)}</span>'
    return '<span class="when now">Works today</span>'


def slug(group: Group, feature: Feature) -> str:
    words = "".join(c if c.isalnum() else " " for c in feature.name.lower().replace("'", ""))
    return f"{group.id}-{'-'.join(words.split())}"


def counted(text: str) -> str:
    """Numbers come from the program, not from whoever wrote the sentence."""
    if "RULES" in text:
        text = text.replace("RULES", str(len(load_rules([builtin_rules_dir()]))))
    return text.replace("LABS", str(len(all_labs())))


def pictures(name: str, says: str, up: str = "") -> str:
    """A picture of the app, for the light and for the dark theme."""
    return "".join(
        f'<img src="{up}{PICTURES}/{name}-{scheme}.webp#only-{scheme}" alt="{escape(says)}" '
        f'width="{WIDTH}" height="{HEIGHTS[name]}" loading="lazy">'
        for scheme in ("light", "dark")
    )


#: The size of the pictures, so that nothing jumps while they load.
WIDTH = 1520
HEIGHTS = {"home": 860, "link": 848, "pc": 1048, "help": 1240, "learn": 940}


def address(more: str, up: str) -> str:
    """The page of a document of docs/ on the site, or a page of the site itself."""
    if more.startswith("/"):
        return up + more[1:]
    page, _, part = more.partition("#")
    folder = page.removesuffix("README.md").removesuffix(".md")
    folder = f"{folder}/" if folder and not folder.endswith("/") else folder
    return f"{up}reference/{folder}{'#' + part if part else ''}"


def card(group: Group, feature: Feature, up: str) -> str:
    name = escape(counted(feature.name))
    lines = [
        f'<li class="feature"><h3 id="{slug(group, feature)}">{name}</h3>',
        f"<p>{escape(counted(feature.about))}</p>",
    ]
    if feature.type:
        lines.append(f'<p class="type"><code>prohori {escape(feature.type)}</code></p>')
    link = ""
    if feature.more:
        link = f'<a href="{address(feature.more, up)}" aria-label="Read more: {name}">Read more</a>'
    lines.append(f'<p class="foot">{when(feature.since)}{link}</p></li>')
    return "\n".join(lines)


def all_features() -> str:
    """The page with everything: a list to jump, and the groups with their cards."""
    up = "../"
    jumps = "".join(
        f'<li><a href="#{g.id}">{icon(g.icon)}<span>{escape(g.title)}</span></a></li>'
        for g in GROUPS
    )
    out = [f'<ul class="jumps">{jumps}</ul>', ""]
    for group in GROUPS:
        out += ['<div class="head" markdown>', "<div markdown>", ""]
        out += [f"## {group.title} {{ #{group.id} }}", "", group.about, "", "</div>"]
        if group.picture:
            shown = pictures(group.picture, group.picture_says, up)
            out.append(f'<div class="window">{shown}</div>')
        out += ["</div>", ""]
        cards = "\n".join(card(group, f, up) for f in group.features)
        out += [f'<ul class="features">\n{cards}\n</ul>', ""]
    return "\n".join(out)


def index_of_features() -> str:
    """Every feature by its name, for the first page."""
    out = []
    for group in GROUPS:
        names = "".join(
            f'<li><a href="features/#{slug(group, f)}">{escape(counted(f.name))}</a></li>'
            for f in group.features
        )
        out.append(
            f'<section><h3>{icon(group.icon)}<a href="features/#{group.id}">'
            f"{escape(group.title)}</a></h3><ul>{names}</ul></section>"
        )
    return f'<div class="index">{"".join(out)}</div>'


def trials() -> str:
    """How fast Prohori noticed harmless copies of attacks, as bars."""
    found = json.loads((ROOT / "results" / "live_drills.json").read_text("utf-8"))["drills"]
    rows = sorted((found[name]["median"], name) for name in TRIALS)
    longest = max(seconds for seconds, _ in rows)
    out = []
    for seconds, name in rows:
        done = "frozen" if "frozen" in found[name]["until"] else "you are told"
        out.append(
            f"<li><span>{escape(TRIALS[name])}</span>"
            f'<span class="bar"><i style="width:{seconds / longest * 100:.0f}%"></i></span>'
            f"<strong>{seconds:.1f} s</strong> <em>{done}</em></li>"
        )
    times = min(found[name]["times"] for name in TRIALS)
    return (
        f'<ul class="trials">{"".join(out)}</ul><p class="small">The middle of at least {times} '
        "trials each on GitHub's Windows machines, with harmless copies of attacks. A program is "
        "frozen only where you allow that. Your PC may be slower.</p>"
    )


def app_state() -> str:
    return when(next(f for g in GROUPS for f in g.features if f.name == "The app").since)


def app_note() -> str:
    """For the first page, as long as the app that its pictures show is not out."""
    app = next(f for g in GROUPS for f in g.features if f.name == "The app")
    if not later(app.since):
        return ""
    return (
        f"The pictures show the app, which comes with version {escape(app.since)}. "
        "Today Prohori runs in a terminal."
    )


#: What stands in the pages, as ``<!-- name -->``, and what comes in its place.
PARTS: dict[str, Callable[[], str]] = {
    "all features": all_features,
    "index of features": index_of_features,
    "trials": trials,
    "app state": app_state,
    "app note": app_note,
    "today": lambda: when(""),
    "how many features": lambda: str(sum(len(g.features) for g in GROUPS)),
}
PARTS |= {
    f"icon {name}": (lambda name=name: icon(name))
    for name in (
        "alert-octagon-outline",
        "file-search-outline",
        "magnify-scan",
        "robot-outline",
        "school-outline",
        "shield-check",
    )
}
PARTS |= {
    f"picture {g.picture}": (lambda g=g: pictures(g.picture, g.picture_says))
    for g in GROUPS
    if g.picture
}


def fill(text: str) -> str:
    for name, make in PARTS.items():
        mark = f"<!-- {name} -->"
        if mark in text:
            text = text.replace(mark, make())
    return text
