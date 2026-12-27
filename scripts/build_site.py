# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Build the website into build/website/site: its own pages, the documents of docs/, and a recording
of ``prohori demo``.

    uv run --group site python scripts/build_site.py            # build it
    uv run --group site python scripts/build_site.py --stage    # only put the pages together
"""

import argparse
import base64
import hashlib
import html
import importlib.util
import json
import posixpath
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from prohori.ui.glossary import GLOSSARY

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:  # run as a program, this folder stands there and not the one above
    sys.path.insert(0, str(ROOT))
from scripts import site_pages  # noqa: E402

WEBSITE = ROOT / "website"
BUILD = ROOT / "build" / "website"
SOURCE = BUILD / "source"
REPOSITORY = "https://github.com/UtshaBasak/Prohori"
SEED = 1
SCENARIOS = {
    "account-takeover": "Somebody guesses a password, gets in, and changes where the money goes",
    "ssh-bruteforce": "Somebody tries many passwords on a server",
    "web-scanning": "Somebody searches a website for open doors",
}
#: What the page about an incident shows.
SHOWN = (
    "title",
    "severity",
    "score",
    "score_breakdown",
    "first_seen",
    "last_seen",
    "timeline",
    "attack",
    "recommended_actions",
)
#: Names of headings as GitHub makes them. It names Python code, which a plain YAML file cannot.
SLUGS = """
      slugify: !!python/object/apply:pymdownx.slugs.slugify { kwds: { case: lower } }"""
LINK = re.compile(r"(\]\()([^)\s#]+)((?:#[^)\s]*)?\))")
#: Already in the menu, under a name of their own.
NAMED = {"APP.md", "EXTENSIONS.md", "GITHUB_ACTION.md", "LEARN.md", "LIBRARY.md", "README.md"}
NAMED |= {"RULES.md", "UI.md"}
#: The other documents, by what somebody comes for. One that is in no list stands under "More".
MENU = {
    "Protecting a PC": ("ENDPOINT.md", "THREAT_MODEL.md", "NOTIFY.md", "TEAM.md"),
    "Looking into logs": (
        "INCIDENTS.md",
        "REPORTS.md",
        "ENRICHMENT.md",
        "PARSERS.md",
        "SCHEMA.md",
        "LLM_ANALYST.md",
        "SIMULATOR.md",
    ),
    "How well it works": (
        "AS_INSTALLED.md",
        "AGENT_BENCHMARK.md",
        "PERFORMANCE.md",
        "ANOMALY.md",
        "MODEL_CARD.md",
        "DATASETS.md",
    ),
    "On servers": ("PIPELINE.md", "DASHBOARD.md", "WAREHOUSE.md", "ORCHESTRATION.md"),
    "How it is made": (
        "ARCHITECTURE.md",
        "DECISIONS.md",
        "SUPPLY_CHAIN.md",
        "RELEASING.md",
        "LICENSES.md",
    ),
}
#: Found last by the search: long, and not about using Prohori.
BEHIND = {"DECISIONS.md", "LICENSES.md", "RELEASING.md"}


def outside(text: str, page: str) -> str:
    """The links of ``page`` (its path in docs/) that leave docs/, turned to the repository."""

    def turn(match: re.Match[str]) -> str:
        target = match[2]
        if re.match(r"[a-z]+:", target):
            return match[0]
        path = posixpath.normpath(posixpath.join("docs", posixpath.dirname(page), target))
        kept = path.startswith("docs/") and (ROOT / path).is_file()
        if kept:
            return match[0]
        kind = "tree" if (ROOT / path).is_dir() else "blob"
        return f"{match[1]}{REPOSITORY}/{kind}/main/{path}{match[3]}"

    return LINK.sub(turn, text)


def quieter(page: str) -> str:
    """The head of a document: a search shows the pages for everybody before it, and those about
    how Prohori was made last."""
    return f"---\nsearch:\n  boost: {0.2 if page in BEHIND else 0.6}\n---\n\n"


def words() -> str:
    lines = ["# The words", "", "The words Prohori uses that not everybody knows.", ""]
    for word, meaning in GLOSSARY:
        lines += [f"**{word}**", f":   {meaning}", ""]
    return "\n".join(lines)


def demo(folder: Path) -> None:
    subprocess.run(  # noqa: S603 - our own command
        [sys.executable, "-m", "prohori", "demo", "--seed", str(SEED), "--out", str(folder)],
        check=True,
        capture_output=True,
    )


def record(folder: Path, out: Path) -> list[str]:
    """The reports and the data of a finished demo; the lines that show the reports."""
    (out / "data").mkdir(parents=True, exist_ok=True)
    (out / "reports").mkdir(exist_ok=True)
    tops: list[dict[str, Any]] = []
    lines: list[str] = []
    for name, told in SCENARIOS.items():
        text = (folder / name / "incidents.jsonl").read_text(encoding="utf-8")
        incidents = [json.loads(line) for line in text.splitlines()]
        top = max(incidents, key=lambda i: (i["score"], i["id"]))
        tops.append({key: top[key] for key in SHOWN})
        shutil.copyfile(folder / name / f"{top['id']}.html", out / "reports" / f"{name}.html")
        lines += [
            f"### {told}",
            "",
            f'<iframe class="report" sandbox="" loading="lazy" src="reports/{name}.html" '
            f'title="Report: {told}"></iframe>',
            "",
            f"[This report on a page of its own](reports/{name}.html)",
            "",
        ]
    data = json.dumps(tops, indent=1, sort_keys=True) + "\n"
    (out / "data" / "incidents.json").write_text(data, encoding="utf-8", newline="\n")
    return lines


def title(path: Path) -> str:
    first = next(ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.startswith("# "))
    return first[2:].replace("`", "")


def stage() -> None:
    shutil.rmtree(BUILD, ignore_errors=True)
    shutil.copytree(WEBSITE / "pages", SOURCE)
    for path in SOURCE.rglob("*.md"):
        text = site_pages.fill(path.read_text(encoding="utf-8"))
        path.write_text(text, encoding="utf-8", newline="\n")
    shutil.copyfile(ROOT / "src/prohori/reports/fonts/OFL.txt", SOURCE / "assets/fonts/OFL.txt")
    reference = SOURCE / "reference"
    tracked = subprocess.run(
        ["git", "ls-files", "-z", "docs"],  # noqa: S607
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    for name in filter(None, tracked.split("\0")):
        page = name.removeprefix("docs/")
        target = reference / page
        target.parent.mkdir(parents=True, exist_ok=True)
        if page.endswith(".md"):
            text = (ROOT / name).read_text(encoding="utf-8")
            text = quieter(page) + outside(text, page)
            target.write_text(text, encoding="utf-8", newline="\n")
        else:
            shutil.copyfile(ROOT / name, target)
    shutil.copyfile(ROOT / "packaging" / "icons" / "prohori.png", SOURCE / "assets" / "prohori.png")
    (SOURCE / "guide" / "words.md").write_text(words(), encoding="utf-8", newline="\n")
    with tempfile.TemporaryDirectory() as folder:
        demo(Path(folder))
        lines = record(Path(folder), SOURCE / "demo")
    page_of_demo = SOURCE / "demo" / "index.md"
    text = page_of_demo.read_text(encoding="utf-8").replace("<!-- reports -->", "\n".join(lines))
    page_of_demo.write_text(text, encoding="utf-8", newline="\n")


def name_the_search() -> None:
    """The theme's search box has no name for a screen reader; its own part, with one."""
    package = importlib.util.find_spec("material")
    if package is None or package.origin is None:
        raise SystemExit("the theme is missing: uv sync --group site")
    text = (Path(package.origin).parent / "templates/partials/search.html").read_text("utf-8")
    if text.count('role="dialog"') != 1:
        raise SystemExit("the search box of the theme changed: look at name_the_search")
    shutil.copytree(WEBSITE / "theme", BUILD / "theme")
    part = BUILD / "theme" / "partials" / "search.html"
    part.parent.mkdir(exist_ok=True)
    part.write_text(text.replace('role="dialog"', 'role="dialog" aria-label="Search"'), "utf-8")


def settings() -> Path:
    """mkdocs.yml with every document of docs/ in its menu."""
    text = (WEBSITE / "mkdocs.yml").read_text(encoding="utf-8")
    place = "      permalink: true"
    if text.count(place) != 1:
        raise SystemExit("website/mkdocs.yml: the place for the names of headings is gone")
    text = text.replace(place, place + SLUGS)
    pages = {p.name: p for p in sorted((SOURCE / "reference").glob("*.md")) if p.name not in NAMED}
    menu = ["      - reference/README.md"]
    if "CLI.md" in pages:
        menu.append("      - Every command: reference/CLI.md")
        del pages["CLI.md"]
    parts = {name: [pages.pop(page) for page in listed] for name, listed in MENU.items()}
    if pages:
        parts["More"] = list(pages.values())
    for name, listed in parts.items():
        menu.append(f"      - {name}:")
        menu += [f"          - {json.dumps(title(p))}: reference/{p.name}" for p in listed]
    path = WEBSITE / ".mkdocs.built.yml"
    path.write_text(text.rstrip() + "\n" + "\n".join(menu) + "\n", encoding="utf-8", newline="\n")
    return path


def hashes(texts: Iterable[str]) -> str:
    """The Content-Security-Policy sources of these texts."""
    sums = {base64.b64encode(hashlib.sha256(t.encode()).digest()).decode() for t in texts}
    return "".join(f" 'sha256-{s}'" for s in sorted(sums))


def allow_only_what_is_there(page: str) -> str:
    """``page`` with the hashes of its own small scripts and styles in the place of the words."""

    def inside(tag: str) -> list[str]:
        return re.findall(rf"<{tag}(?![^>]*\ssrc=)[^>]*>(.*?)</{tag}>", page, re.DOTALL)

    marks = [html.unescape(t) for t in re.findall(r'<[^<>]*\sstyle="([^"]*)"', page)]
    styles = hashes(inside("style") + marks)
    if marks:  # those of single elements, such as a column of numbers, need the word as well
        styles = f" 'unsafe-hashes'{styles}"
    page = page.replace(" INLINE-SCRIPTS", hashes(inside("script")), 1)
    return page.replace(" INLINE-STYLES", styles, 1)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--stage", action="store_true", help="only put the pages together")
    args = parser.parse_args(argv)
    stage()
    if args.stage:
        return 0
    name_the_search()
    config = settings()
    try:
        command = [sys.executable, "-m", "mkdocs", "build", "--strict", "-f", str(config)]
        code = subprocess.run(command, check=False).returncode  # noqa: S603 - a fixed command
        if code == 0:
            for path in (BUILD / "site").rglob("*.html"):
                text = allow_only_what_is_there(path.read_text(encoding="utf-8"))
                path.write_text(text, encoding="utf-8", newline="\n")
        return code
    finally:
        config.unlink()


if __name__ == "__main__":
    raise SystemExit(main())
