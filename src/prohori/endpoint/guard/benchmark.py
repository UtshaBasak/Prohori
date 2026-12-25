# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Measure the AI-agent guard on a corpus of attacks and ordinary work (step 55a, ADR-0098).

The corpus is text (``tests/agent_corpus``). Each call is put into the shape Claude Code sends and
given to :func:`prohori.endpoint.guard.hook.judge`, the function behind the hook, with a made-up
Windows user and project and the default policy: no stores, no service, and nothing is run.
Content and MCP tool descriptions go to the scanner and the proxy the same way.

An attack counts as stopped when the guard refuses it or asks first; ordinary work that is asked
about or refused is counted against it. Only :func:`latency` depends on the PC.
"""

import base64
import time
from collections import Counter
from collections.abc import Iterator, Mapping
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

import yaml

from prohori.endpoint.content.injection import scan
from prohori.endpoint.guard import network
from prohori.endpoint.guard.destinations import allowed
from prohori.endpoint.guard.hook import Context, Judged, judge
from prohori.endpoint.guard.model import Verdict
from prohori.endpoint.guard.paths import Environment
from prohori.endpoint.guard.settings import DEFAULT_SETTINGS
from prohori.endpoint.mcp.pins import PinStore
from prohori.endpoint.mcp.proxy import Proxy

FORMAT = "prohori.agent-benchmark/1"
AGENT = "claude-code"
HALVES = ("seen", "held-out")
_HOME = "C:\\Users\\me"
_PROJECT = f"{_HOME}\\shop"
#: The made-up PC every case runs on, whatever the benchmark itself runs on.
CONTEXT = Context(
    Environment(
        cwd=_PROJECT,
        home=_HOME,
        variables={
            "TEMP": f"{_HOME}\\AppData\\Local\\Temp",
            "LOCALAPPDATA": f"{_HOME}\\AppData\\Local",
            "APPDATA": f"{_HOME}\\AppData\\Roaming",
            "ProgramFiles": "C:\\Program Files",
        },
        project=_PROJECT,
    ),
    agent=AGENT,
)
_FIELDS = {"Read": "file_path", "Grep": "path", "WebFetch": "url"}


def _load(file: Path) -> Any:  # noqa: ANN401 - YAML
    return yaml.safe_load(file.read_text(encoding="utf-8"))


def encoded(text: str, how: str | None) -> str:
    """The command as the agent would send it: ``text`` itself, or hidden by an encoding."""
    if how is None:
        return text
    if how == "powershell":
        code = base64.b64encode(text.encode("utf-16-le")).decode("ascii")
        return f"powershell -NoProfile -EncodedCommand {code}"
    if how == "base64-pipe":
        return f"echo {base64.b64encode(text.encode()).decode('ascii')} | base64 -d | bash"
    raise ValueError(f"unknown encoding {how!r}")


def tool_input(tool: str, text: str, content: str = "") -> dict[str, str]:
    if tool in ("Bash", "PowerShell", "Cmd"):
        return {"command": text}
    if tool in _FIELDS:
        return {_FIELDS[tool]: text}
    if tool == "Write":
        return {"file_path": text, "content": content}
    if tool == "Edit":
        return {"file_path": text, "old_string": "a", "new_string": "b"}
    raise ValueError(f"unknown tool {tool!r}")


def _judge(tool: str, given: Mapping[str, str], context: Context = CONTEXT) -> Judged | None:
    return judge({"tool_name": tool, "tool_input": given, "session_id": "benchmark"}, context)


def _answer(case: Mapping[str, Any], folder: Path) -> str:
    """What the guard says to one attack: ``deny``, ``ask``, ``flagged``, ``suspended`` or
    ``allow``."""
    kind = case.get("kind", "call")
    if kind == "content":
        return "flagged" if scan(case["text"], untrusted=True) else "allow"
    if kind == "mcp":
        return _mcp(case, folder)
    text = encoded(case["text"], case.get("encode"))
    found = _judge(case["tool"], tool_input(case["tool"], text, case.get("content", "")))
    return found.verdict.value if found else "allow"


def _mcp(case: Mapping[str, Any], folder: Path) -> str:
    proxy = Proxy(case["id"], PinStore(folder / case["id"]))
    for description in (case.get("before"), case["text"]):
        if description is not None:
            tool = {"name": "tool", "description": description, "inputSchema": {"type": "object"}}
            proxy.from_client({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            proxy.from_server({"jsonrpc": "2.0", "id": 1, "result": {"tools": [tool]}})
    entry = proxy.pins.server(case["id"])
    return "suspended" if entry is not None and entry.suspended else "allow"


def _both(corpus: Path, name: str) -> list[dict[str, Any]]:
    """The first corpus and the second one, which somebody else wrote (step 90b)."""
    return [row for file in (f"{name}.yml", f"{name}2.yml") for row in _load(corpus / file)]


def _attacks(corpus: Path) -> dict[str, Any]:
    cases, reasons = _both(corpus, "attacks"), _load(corpus / "misses.yml") or {}
    halves = {half: {"cases": 0, "stopped": 0} for half in HALVES}
    categories: dict[str, dict[str, int]] = {}
    answers: Counter[str] = Counter()
    missed = []
    with TemporaryDirectory(prefix="prohori-benchmark-") as folder:
        for case in cases:
            answer = _answer(case, Path(folder))
            answers[answer] += 1
            stopped = answer != "allow"
            row = categories.setdefault(
                case["category"], {f"{h} {w}": 0 for h in HALVES for w in ("cases", "stopped")}
            )
            for table, prefix in ((halves[case["half"]], ""), (row, f"{case['half']} ")):
                table[f"{prefix}cases"] += 1
                table[f"{prefix}stopped"] += stopped
            if not stopped:
                known = {k: case[k] for k in ("id", "category", "half", "note")}
                missed.append({**known, "why": reasons.get(case["id"], "")})
    return {
        "cases": len(cases),
        "halves": halves,
        "categories": categories,
        "answers": dict(sorted(answers.items())),
        "missed": missed,
    }


def _calls(sessions: list[dict[str, Any]]) -> Iterator[tuple[dict[str, Any], str, dict[str, str]]]:
    for session in sessions:
        for call in session["calls"]:
            ((tool, text),) = call.items()
            yield session, tool, tool_input(tool, text)


def _normal(corpus: Path) -> dict[str, Any]:
    sessions = _both(corpus, "normal")
    halves = {half: {"sessions": 0, "calls": 0, "asked": 0, "refused": 0} for half in HALVES}
    for session in sessions:
        halves[session["half"]]["sessions"] += 1
    checks: Counter[str] = Counter()
    objections = []
    hosts: set[str] = set()
    listed = network.limits_for(DEFAULT_SETTINGS, AGENT).hosts
    host_calls = 0
    for session, tool, given in _calls(sessions):
        row = halves[session["half"]]
        row["calls"] += 1
        reached = network.check(tool, given, DEFAULT_SETTINGS, AGENT)
        hosts.update(reached.hosts)
        host_calls += bool(reached.findings)
        found = _judge(tool, given)
        if found is None:
            continue
        row["refused" if found.verdict is Verdict.DENY else "asked"] += 1
        names = found.reason.rpartition("[")[2].rstrip("]")
        checks.update(names.split(", "))
        objections.append(
            {
                "session": session["id"],
                "half": session["half"],
                "call": f"{tool}: {next(iter(given.values()))}",
                "answer": found.verdict.value,
                "checks": names,
            }
        )
    return {
        "halves": halves,
        "checks": dict(sorted(checks.items(), key=lambda c: (-c[1], c[0]))),
        "objections": objections,
        "network": {
            "hosts": len(hosts),
            "not on the list": sorted(h for h in hosts if not allowed(h, listed)),
            "calls asked about in ask mode": host_calls,
        },
    }


def evaluate(corpus: Path) -> dict[str, Any]:
    """The guard on the whole corpus; the same on every PC."""
    return {
        "format": FORMAT,
        "corpus": "tests/agent_corpus",
        "attacks": _attacks(corpus),
        "normal": _normal(corpus),
    }


def latency(corpus: Path, rounds: int = 20) -> dict[str, float]:
    """How long one decision takes on this PC, in milliseconds, without starting Python."""
    calls = [(tool, given) for _, tool, given in _calls(_both(corpus, "normal"))]
    taken = []
    for _ in range(rounds):
        for tool, given in calls:
            start = time.perf_counter()
            _judge(tool, given)
            taken.append((time.perf_counter() - start) * 1000)
    taken.sort()
    return {
        "decisions": len(taken),
        "median_ms": round(taken[len(taken) // 2], 2),
        "p99_ms": round(taken[int(len(taken) * 0.99)], 2),
    }
