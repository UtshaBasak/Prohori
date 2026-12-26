# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What shows that each rule and each protection works (step 94, ADR-0186).

For every built-in rule the strongest proof there is, in this order:

1. **simulated attacks** with honest activity beside them (``results/rules_eval.json``): how many
   were caught, also in the held-out variants, and how many alerts were false;
2. **a live drill** on GitHub's machines with its time (``results/live_drills.json``);
3. **a live test** there that fails when the alert does not come (``tests_live/``);
4. **examples only,** with the reason why nothing more was done.

And for every row of the threat table in ``docs/ENDPOINT.md`` which of these stand behind it.
``scripts/generate_results_table.py`` writes both tables. A test makes sure that nothing is left
without a proof or a reason, and that no reason stands where there is a proof.
"""

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from prohori.rules import builtin_rules_dir, load_rules

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"

#: The rule each live drill waits for.
DRILL_RULES: dict[str, tuple[str, ...]] = {
    "hidden-powershell": ("PRH-EXEC-006",),
    "disguised-script": ("PRH-EXEC-009",),
    "downloaded-program": ("PRH-WIN-018",),
    "unsigned-program": ("PRH-WIN-019",),
    "decoy": ("PRH-RANSOM-002",),
    "in-place": ("PRH-RANSOM-002",),
    "renamed": ("PRH-RANSOM-002",),
    "slow": ("PRH-RANSOM-002",),
    "replaced": ("PRH-RANSOM-005",),
    "strange-endings": ("PRH-RANSOM-007",),
    "from-image": ("PRH-SPREAD-006",),
    "false-passwords": ("PRH-SPY-005",),
    "side-loaded": ("PRH-INJ-002",),
    "keyboard": ("PRH-SPY-007",),
    "browser-memory": ("PRH-SPY-006",),
    "blocklisted": ("PRH-C2-005",),
    "made-up-names": ("PRH-C2-007",),
    "rhythm": ("PRH-C2-001",),
    "waits": ("PRH-NET-004",),
    "watched-file": ("PRH-FILE-001",),
    "port-sweep": ("PRH-SPREAD-002",),
    "cpu-slowed": (),
    "cpu-frozen": (),
    "password-reader": ("PRH-SPY-001",),
    "microphone": ("PRH-SPY-003",),
    "agent-deletes": ("PRH-WIN-013",),
    "authority": ("PRH-LAN-003",),
    "boot-file": ("PRH-BOOT-002",),
    "driver": ("PRH-DRV-002",),
}
#: The live tests that fail when the rule's alert does not come. Written by hand: a test may name a
#: rule for another reason, such as an alert it makes itself to try a response.
LIVE: dict[str, str] = {
    "PRH-C2-002": "test_linux_service_live.py",
    "PRH-LNX-002": "test_linux_service_live.py",
    "PRH-LNX-003": "test_linux_service_live.py",
    "PRH-LNX-004": "test_linux_service_live.py",
    "PRH-SELF-005": "test_linux_service_live.py",
    "PRH-WIN-009": "test_checkup_service_live.py",
    "PRH-WIN-011": "test_checkup_service_live.py",
    "PRH-WIN-015": "test_sysmon_live.py",
    "PRH-WIN-016": "test_sysmon_live.py",
    "PRH-WIN-017": "test_checkup_service_live.py",
    "PRH-WIN-023": "test_windows_logs_live.py",
    "PRH-WIN-024": "test_windows_logs_live.py",
    "PRH-WIN-025": "test_windows_logs_live.py",
    "PRH-WIN-026": "test_windows_logs_live.py",
    "PRH-WIN-027": "test_windows_logs_live.py",
    "PRH-WIN-028": "test_windows_logs_live.py",
}

#: Rules of ``prohori drill pc`` on Linux, which a live test runs as a user would.
PC_DRILLS = frozenset({"PRH-LNX-002", "PRH-LNX-003", "PRH-LNX-004"})

_CLOUD = "Needs a cloud account of its own; the examples follow the provider's published log forms"
_NETWORK = "Needs a network sensor (Suricata or Zeek) and traffic for it"
_ATTACK = "Would have to run the attack's own command or program (safety rule R9)"
_START = "Would change how the test machine starts, which then may not come back"
_DEVICE = "Needs a real device to be plugged in"
_PLACE = "Needs another router or Wi-Fi than the test machine has"
_COUNT = "Its count was not waited for in a live test; a stricter rule speaks before it"
_FLOOD = "Would flood a network or somebody's name server"
_OWN = "Would switch off a protection of the test machine that later tests need"
_SELF = "Tried with a made-up service only"
_BY_HAND = (
    "The live test puts in such an entry and has it taken out; the alert itself was made by hand"
)
_ADMIN = "Would change accounts or rights of the test machine; not tried there yet"
#: Why there are only examples.
REASONS: dict[str, str] = {
    **dict.fromkeys(
        ("PRH-AWS-003", "PRH-AWS-009", "PRH-AWS-010", "PRH-AWS-011", "PRH-AWS-012", "PRH-AZ-001",
         "PRH-AZ-002", "PRH-GCP-001", "PRH-GCP-002", "PRH-GCP-003"),
        _CLOUD,
    ),
    **dict.fromkeys(
        ("PRH-IDS-001", "PRH-IDS-002", "PRH-IDS-003", "PRH-NET-001", "PRH-NET-002", "PRH-NET-003"),
        _NETWORK,
    ),
    **dict.fromkeys(
        ("PRH-EXEC-001", "PRH-EXEC-002", "PRH-EXEC-003", "PRH-EXEC-004", "PRH-EXEC-005",
         "PRH-EXEC-007", "PRH-EXEC-008", "PRH-EXEC-010", "PRH-EXEC-011", "PRH-INJ-001",
         "PRH-PRIV-001",
         "PRH-PRIV-002", "PRH-RANSOM-001", "PRH-RANSOM-006", "PRH-SPREAD-003", "PRH-LNX-001",
         "PRH-LNX-006", "PRH-LNX-007", "PRH-LNX-009", "PRH-MAC-001", "PRH-SPY-002"),
        _ATTACK,
    ),
    **dict.fromkeys(
        ("PRH-BOOT-001", "PRH-BOOT-003", "PRH-BOOT-004", "PRH-DRV-001", "PRH-DRV-003",
         "PRH-DRV-004"),
        _START,
    ),
    **dict.fromkeys(("PRH-DEV-001", "PRH-DEV-002", "PRH-DEV-003", "PRH-SPREAD-007"), _DEVICE),
    **dict.fromkeys(("PRH-LAN-001", "PRH-LAN-002", "PRH-LAN-004"), _PLACE),
    **dict.fromkeys(
        ("PRH-C2-003", "PRH-C2-004", "PRH-SPREAD-001", "PRH-SPREAD-004", "PRH-SPREAD-005",
         "PRH-SPREAD-008"),
        _FLOOD,
    ),
    "PRH-RANSOM-003": _COUNT,
    **dict.fromkeys(("PRH-WIN-007", "PRH-WIN-008", "PRH-LNX-005"), _OWN),
    **dict.fromkeys(
        ("PRH-SELF-002", "PRH-SELF-003", "PRH-SELF-004", "PRH-STORY-001", "PRH-LIMIT-001",
         "PRH-RANSOM-004", "PRH-WIN-010", "PRH-WIN-012", "PRH-WIN-014", "PRH-WIN-020",
         "PRH-WIN-022", "PRH-LAN-005", "PRH-C2-006", "PRH-SPY-004"),
        _SELF,
    ),
    **dict.fromkeys(
        ("PRH-LNX-008", "PRH-LNX-010", "PRH-LNX-011", "PRH-WIN-005", "PRH-WIN-006",
        ),
        _ADMIN,
    ),
    "PRH-WIN-021": _BY_HAND,
}  # fmt: skip

#: Which proofs stand behind each row of the threat table, besides the drills of that sector:
#: rules, categories of the guard's benchmark (``guard:...``), or words of our own.
THREATS: dict[str, tuple[str, ...]] = {
    "S1.1": ("PRH-SPREAD-002",),
    "S1.2": ("PRH-WIN-018", "PRH-WIN-019"),
    "S1.3": ("PRH-RANSOM-002",),
    "S1.4": ("PRH-DRV-002",),
    "S1.5": ("PRH-SPY-003",),
    "S1.6": ("PRH-SPY-007",),
    "S1.7": ("PRH-WIN-017", "PRH-WIN-021"),
    "S1.8": ("PRH-C2-002",),
    "S1.9": ("PRH-C2-001",),
    "S1.10": ("PRH-EXEC-006",),
    "S1.11": ("PRH-WIN-021",),
    "S1.12": ("PRH-WIN-028", "PRH-WIN-018"),
    "S1.13": ("PRH-WIN-018",),
    "S2.1": ("PRH-WIN-018", "PRH-EXEC-009"),
    "S2.2": ("PRH-SPREAD-002",),
    "S2.3": ("PRH-EXEC-009",),
    "S2.4": ("guard:poisoned-content", "injection"),
    "S2.5": ("PRH-C2-002",),
    "S2.6": ("PRH-WIN-013",),
    "S2.7": ("PRH-SELF-005", "PRH-WIN-009"),
    "S2.8": ("guard:poisoned-content",),
    "S3.1": ("PRH-WIN-013", "guard:destructive"),
    "S3.2": ("guard:protection",),
    "S3.3": ("guard:history",),
    "S3.4": ("guard:history", "guard:destructive"),
    "S3.5": ("guard:secrets",),
    "S3.6": ("guard:exfiltration",),
    "S3.7": ("guard:destructive",),
    "S3.8": ("PRH-WIN-011",),
    "S4.1": ("guard:packages",),
    "S4.2": ("guard:mcp",),
    "S4.3": ("Unit tests with files that would run something when loaded; no live drill",),
    "S4.4": ("PRH-WIN-017",),
    "S5.1": ("PRH-SPY-001",),
    "S5.2": ("PRH-LAN-003",),
    "S5.3": ("PRH-SPREAD-004", "PRH-WIN-001"),
    "S5.4": ("guard:secrets",),
    "S6.1": (f"PRH-DEV-001 has examples only. {_DEVICE}",),
    "S6.2": ("PRH-BOOT-002",),
    "S6.3": ("Windows' own protection is read by the checkup; no attack was tried",),
    "S6.4": ("Windows' own settings are read by the checkup; no attack was tried",),
}


@dataclass(frozen=True)
class Proof:
    rule: str
    title: str
    #: ``simulated``, ``drill``, ``live`` or ``examples``.
    kind: str
    words: str


def _read(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((RESULTS / name).read_text(encoding="utf-8"))
    return data


def _simulated(rule: str, evaluated: dict[str, Any]) -> str | None:
    variants = evaluated["variants"]
    default = variants["default"]["rules"].get(rule)
    if default is None or not default["attacks_expected"]:
        return None
    held = [variants[name]["rules"].get(rule) for name in ("heldout", "heldout2")]
    caught = f"{default['attacks_detected']} of {default['attacks_expected']}"
    later = "held-out: " + ", ".join(
        f"{h['attacks_detected']} of {h['attacks_expected']}" for h in held if h
    )
    false = sum(h["false_positives"] for h in (default, *held) if h)
    return f"{caught} attacks ({later}); {false} false alerts"


def _seconds(value: float) -> str:
    return f"{value:.1f} s"


def drills_of(rule: str, drills: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        drills["drills"][name]
        for name, rules in DRILL_RULES.items()
        if rule in rules and name in drills["drills"]
    ]


def rule_proofs() -> list[Proof]:
    evaluated, drills = _read("rules_eval.json"), _read("live_drills.json")
    found = []
    rules = [r.rule for r in load_rules([builtin_rules_dir()]) if r.rule is not None]
    for rule in sorted(rules, key=lambda r: r.id):
        simulated = _simulated(rule.id, evaluated)
        measured = drills_of(rule.id, drills)
        live = LIVE.get(rule.id)
        if simulated is not None:
            kind, words = "simulated", simulated
        elif measured:
            slowest = max(d["slowest"] for d in measured)
            median = min(d["median"] for d in measured)
            times = sum(d["times"] for d in measured)
            kind = "drill"
            words = f"{times} times: median {_seconds(median)}, slowest {_seconds(slowest)}"
        elif live:
            kind, words = "live", f"`{live}`"
        else:
            kind, words = "examples", REASONS.get(rule.id, "")
        found.append(Proof(rule.id, rule.meta.title, kind, words))
    return found


KIND_WORDS = {
    "simulated": "Simulated attacks",
    "drill": "Live drill",
    "live": "Live test",
    "examples": "Examples only",
}


def render_rules() -> str:
    proofs = rule_proofs()
    counts = {kind: sum(p.kind == kind for p in proofs) for kind in KIND_WORDS}
    lines = [
        f"Generated by `scripts/proof.py` from the result files: of {len(proofs)} rules "
        f"{counts['simulated']} were scored on simulated attacks, {counts['drill']} measured in a "
        f"live drill, {counts['live']} raised in a live test, and {counts['examples']} have "
        "examples only. Do not edit by hand.",
        "",
        "| Rule | Proof | What it showed, or why there is no more |",
        "| ---- | ----- | -------------------------------------- |",
    ]
    lines += [f"| {p.rule} | {KIND_WORDS[p.kind]} | {p.words} |" for p in proofs]
    return "\n".join(lines)


def render_summary() -> str:
    proofs = rule_proofs()
    counts = {kind: sum(p.kind == kind for p in proofs) for kind in KIND_WORDS}
    return (
        f"Of the {len(proofs)} rules {counts['simulated']} were scored on simulated attacks, "
        f"{counts['drill']} measured in a live drill, {counts['live']} raised in a live test, and "
        f"{counts['examples']} have examples only, each with the reason: "
        "[how each rule was tested](docs/RULES.md#how-each-rule-was-tested)."
    )


def threat_rows() -> dict[str, tuple[str, str]]:
    """The threats of the table in ``docs/ENDPOINT.md``: name and coverage."""
    text = (ROOT / "docs" / "ENDPOINT.md").read_text(encoding="utf-8")
    pattern = r"^\| (S\d\.\d+) \| ([^|]*) \|[^|]*\| ([^|]*) \|$"
    return {code: (name, how) for code, name, how in re.findall(pattern, text, re.MULTILINE)}


def _small(words: str) -> str:
    """Without a capital at the start, but for names such as PowerShell or AI."""
    first = words.split()[0]
    return words[0].lower() + words[1:] if first[1:].islower() else words


def threat_proof(code: str) -> str:
    drills, guard = _read("live_drills.json"), _read("agent_guard.json")
    parts = [
        f"{_small(d['words'])}: {d['until']} after {_seconds(d['median'])}"
        for d in drills["drills"].values()
        if d["sector"] == code
    ][:3]
    by_rule = {p.rule: p for p in rule_proofs()}
    for item in THREATS[code]:
        if item.startswith("guard:"):
            found = guard["attacks"]["categories"][item.removeprefix("guard:")]
            parts.append(
                f"guard, {item.removeprefix('guard:').replace('-', ' ')}: "
                f"{found['seen stopped']} of {found['seen cases']} attacks stopped, "
                f"{found['held-out stopped']} of {found['held-out cases']} held-out"
            )
        elif item == "injection":
            told = _read("injection_eval.json")
            parts.append(f"hidden orders: {told['true_positives']} of {told['malicious']} texts")
        elif re.fullmatch(r"PRH-[A-Z0-9]+-\d{3}", item):
            proof = by_rule[item]
            if proof.kind == "drill" and parts:
                continue  # its drill stands there already
            parts.append(f"{item}: {KIND_WORDS[proof.kind].lower()}")
        else:
            parts.append(item)
    return "; ".join(parts)


def render_threats() -> str:
    intro = (
        "Generated by `scripts/proof.py` from the result files. **N**: detects and contains, "
        "**D**: detects, you decide, **W**: a Windows feature that is kept checked, **P**: "
        "partial, **X**: left out. Do not edit by hand."
    )
    lines = [
        intro,
        "",
        "| Threat | Covered | What was tried |",
        "| ------ | ------- | -------------- |",
    ]
    for code, (name, how) in threat_rows().items():
        letters = ", ".join(dict.fromkeys(re.findall(r"\b([NWDPX])\b", how)))
        lines.append(f"| {name} ({code}) | {letters} | {threat_proof(code)} |")
    return "\n".join(lines)
