# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""No two modules import each other: such pairs load only in a lucky order, and code scanning
notes each of them.

A part for one system only (``netstate_windows``) may use the types of its general part, which
loads it when it runs on that system."""

import ast
from pathlib import Path

SOURCE = Path(__file__).parents[2] / "src"


def _modules() -> dict[str, Path]:
    found = {}
    for path in (SOURCE / "prohori").rglob("*.py"):
        parts = path.relative_to(SOURCE).with_suffix("").parts
        found[".".join(parts[:-1] if parts[-1] == "__init__" else parts)] = path
    return found


def _imports(path: Path, modules: dict[str, Path]) -> set[str]:
    names = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for alias in node.names:
                whole = f"{node.module}.{alias.name}"
                names.add(whole if whole in modules else node.module)
        elif isinstance(node, ast.Import):
            names |= {alias.name for alias in node.names}
    return names & modules.keys()


def _for_one_system(module: str) -> bool:
    return module.endswith("windows") or module.endswith(".winservice")


def test_modules_do_not_import_each_other() -> None:
    modules = _modules()
    assert len(modules) > 200
    uses = {name: _imports(path, modules) - {name} for name, path in modules.items()}
    reach: dict[str, set[str]] = {}
    for start in uses:
        seen: set[str] = set()
        todo = [start]
        while todo:
            for name in uses[todo.pop()] - seen:
                seen.add(name)
                todo.append(name)
        reach[start] = seen
    circles = sorted(
        f"{one} <-> {other}"
        for one, seen in reach.items()
        for other in seen
        if one < other
        and one in reach[other]
        and not (_for_one_system(one) or _for_one_system(other))
    )
    assert circles == []
