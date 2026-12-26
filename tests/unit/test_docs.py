# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Generated documentation stays in sync with the code."""

import json
import re
from pathlib import Path

from scripts import generate_examples

ROOT = Path(__file__).resolve().parents[2]


def test_example_reports_are_current() -> None:
    assert generate_examples.main(["--check"]) == 0


def test_demo_image_exists_and_is_referenced() -> None:
    image = ROOT / "docs" / "images" / "demo.svg"
    assert image.read_text(encoding="utf-8").startswith("<svg")
    assert "docs/images/demo.svg" in (ROOT / "README.md").read_text(encoding="utf-8")


def test_cli_reference_lists_every_command() -> None:
    from prohori.cli import app

    text = (ROOT / "docs" / "CLI.md").read_text(encoding="utf-8")
    from prohori.cli.app import PLACES

    assert {c.name for c in app.registered_commands} == {"version"}
    for name in ("version", *PLACES):
        assert f"`prohori {name}" in text, name


def test_readme_facts_match_the_code() -> None:
    """README numbers that describe the code, not results, are pinned to the code."""
    from prohori.rules import builtin_rules_dir, load_rules
    from prohori.rules.attack import ATTACK_VERSION
    from prohori.simulate import SCENARIOS

    text = (ROOT / "README.md").read_text(encoding="utf-8")
    rules = [r.rule for r in load_rules([builtin_rules_dir()]) if r.rule is not None]
    assert f"{len(rules)} readable YAML rules" in text
    assert f"Run the {len(rules)} built-in rules" in text
    for rule in rules:
        assert f"| {rule.meta.id} |" in text, rule.meta.id
    assert len(SCENARIOS) == 15
    assert "Fifteen labelled attack scenarios" in text
    assert f"MITRE ATT&CK v{ATTACK_VERSION}" in text
    assert f"badge/MITRE%20ATT%26CK-v{ATTACK_VERSION}-" in text


def test_the_pages_name_this_version() -> None:
    """A release that forgets a page fails here."""
    from prohori.version import __version__

    def text(name: str) -> str:
        return (ROOT / name).read_text(encoding="utf-8")

    assert f"**Status: v{__version__}" in text("README.md")
    assert f"Today (v{__version__})" in text("README.md")
    assert f"| v{__version__} |" in text("README.md")
    assert f"**Status: v{__version__}" in text("docs/ENDPOINT.md")
    assert f'"prohori[endpoint]=={__version__}"' in text("docs/ENDPOINT.md")
    assert f"verify-tag v{__version__}" in text("docs/RELEASING.md")
    assert f"Reviewed for v{__version__} on" in text("docs/THREAT_MODEL.md")


def test_the_docs_name_the_images_the_stack_runs() -> None:
    compose = (ROOT / "pipeline" / "docker-compose.yml").read_text(encoding="utf-8")
    pipeline = (ROOT / "docs" / "PIPELINE.md").read_text(encoding="utf-8")
    names = {"redpanda": "Redpanda", "postgres": "PostgreSQL", "grafana": "Grafana"}
    found = dict(re.findall(r"image: (?:\w+/)?(\w+):v?([\d.]+)", compose))
    assert found.keys() >= names.keys()
    for image, name in names.items():
        assert re.search(rf"{name} v?{re.escape(found[image])}\b", pipeline), image
    dashboard = (ROOT / "docs" / "DASHBOARD.md").read_text(encoding="utf-8")
    assert f"grafana/grafana:{found['grafana']}`" in dashboard


def test_the_fuzzer_knows_every_parser() -> None:
    from prohori import parsers

    harness = (ROOT / "fuzz" / "fuzz_parsers.py").read_text(encoding="utf-8")
    for name in parsers.__all__:
        if name.endswith("Parser") and name != "LineParser":
            assert f"    {name}(" in harness, name


def test_the_architecture_names_every_package() -> None:
    text = (ROOT / "docs" / "ARCHITECTURE.md").read_text(encoding="utf-8")
    for folder in (ROOT / "src" / "prohori").iterdir():
        if (folder / "__init__.py").exists():
            assert f"| `prohori.{folder.name}` |" in text, folder.name


def test_the_docs_say_how_many_rules_are_measured() -> None:
    results = json.loads((ROOT / "results" / "rules_eval.json").read_text(encoding="utf-8"))
    from prohori.rules import builtin_rules_dir, load_rules

    total = len(load_rules([builtin_rules_dir()]))
    without = len(results["not_evaluated"])
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert f"recall of the {total - without} rules" in readme
    simulator = (ROOT / "docs" / "SIMULATOR.md").read_text(encoding="utf-8")
    assert f"{without} of {total} rules" in simulator


def test_core_coverage_floor_names_real_packages() -> None:
    """The packages CI holds to the core coverage floor are still there."""
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    line = next(x for x in workflow.splitlines() if "--include=" in x)
    patterns = line.split("--include=")[1].split()[0].strip("\"'").split(",")
    assert len(patterns) >= 6
    for pattern in patterns:
        assert (ROOT / pattern.removesuffix("/*")).is_dir(), pattern
