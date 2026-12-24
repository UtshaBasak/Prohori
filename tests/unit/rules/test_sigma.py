# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Tests for the Sigma importer (``prohori rules import-sigma``).

The Sigma rules here are written for these tests; no SigmaHQ rule is copied.
"""

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml
from hypothesis import given, settings
from hypothesis import strategies as st
from typer.testing import CliRunner

from prohori.cli import app
from prohori.cli.exit_codes import ExitCode
from prohori.rules import load_rules
from prohori.rules.compiler import CompiledRule, compile_rule
from prohori.rules.sigma import (
    DRL_URL,
    Conversion,
    convert_documents,
    convert_file,
    convert_rule,
    import_rules,
    load_mappings,
    to_yaml,
)
from prohori.schema import Event

ROOT = Path(__file__).resolve().parents[3]
FIXTURES = ROOT / "tests" / "fixtures" / "sigma"
SAMPLES = ROOT / "samples" / "logs"
T = datetime(2026, 10, 24, 14, 0, tzinfo=UTC)
runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})

PROCESS = {"product": "windows", "category": "process_creation"}


def sigma(
    selection: object, *, logsource: dict[str, str] | None = None, **extra: Any
) -> dict[str, Any]:
    """A minimal Sigma rule with one selection (or a whole ``detection`` via ``detection=``)."""
    rule: dict[str, Any] = {
        "title": "Test rule",
        "id": "5f0c7a1e-0000-4000-8000-000000000001",
        "status": "test",
        "level": "medium",
        "logsource": logsource or PROCESS,
        "detection": extra.pop("detection", None)
        or {"selection": selection, "condition": "selection"},
    }
    rule.update(extra)
    return rule


def converted(document: dict[str, Any]) -> Conversion:
    result = convert_rule(document, "test.yml")
    assert result.converted, result.reason
    return result


def skipped(document: dict[str, Any]) -> str:
    result = convert_rule(document, "test.yml")
    assert not result.converted
    assert result.reason
    return result.reason


def compiled(result: Conversion) -> CompiledRule:
    outcome = compile_rule(result.document)
    assert outcome.rule is not None, outcome.errors
    return outcome.rule


def process(
    command_line: str = "", image: str = "C:\\Windows\\System32\\cmd.exe", **extra: Any
) -> Event:
    return Event.model_validate(
        {
            "timestamp": T,
            "log_source": "sysmon",
            "event": {"action": "process.created", "category": "process", "outcome": "success"},
            "process": {"executable": image, "command_line": command_line or None},
            "host": "ws01.corp.example",
            "raw": command_line or "x",
            **extra,
        }
    )


def fires(result: Conversion, event: Event) -> bool:
    return compiled(result).matches_filter(event)


# ---------------------------------------------------------------------- mapping data


def test_mappings_are_packaged_and_point_to_real_fields() -> None:
    from prohori.schema import is_valid_path

    mappings = load_mappings()
    assert {m.name for m in mappings} >= {
        "linux-auth",
        "webserver",
        "windows-security",
        "windows-process-creation",
        "aws-cloudtrail",
        "zeek-conn",
        "suricata-alert",
    }
    for mapping in mappings:
        for target in mapping.fields.values():
            assert is_valid_path(target) or target.startswith("extra."), (mapping.name, target)
        names = [m.name for m in mappings]
        assert names.count(mapping.name) == 1
    matches = [tuple(sorted(m.match.items())) for m in mappings]
    assert len(matches) == len(set(matches))


# ---------------------------------------------------------------------- hand-written fixtures


@pytest.mark.parametrize(
    ("fixture", "sample", "alerts"),
    [
        ("process-creation-encoded-powershell.yml", "windows-sysmon.jsonl", 1),
        ("process-creation-encoded-powershell.yml", "windows-security.jsonl", 0),
        ("windows-security-rdp-guessing.yml", "windows-security.jsonl", 2),
        ("windows-security-rdp-guessing.yml", "auth.log", 0),
        ("webserver-probes.yml", "access.log", 3),
        ("webserver-probes.yml", "suricata-eve.json", 2),
        ("webserver-path-traversal.yml", "access.log", 1),
        ("linux-sshd-invalid-user.yml", "auth.log", 2),
        ("linux-sshd-invalid-user.yml", "journald.json", 2),
        ("cloudtrail-logging-stopped.yml", "aws-cloudtrail.json", 1),
        ("zeek-telnet.yml", "zeek-conn.json", 2),
        ("sysmon-dns-update-domain.yml", "windows-sysmon.jsonl", 1),
        ("sysmon-service-imagepath.yml", "windows-sysmon.jsonl", 1),
        ("suricata-web-shell.yml", "suricata-eve.json", 1),
        ("suricata-web-shell.yml", "zeek-conn.json", 0),
    ],
)
def test_fixtures_convert_validate_and_fire(
    fixture: str, sample: str, alerts: int, tmp_path: Path
) -> None:
    out = tmp_path / "rules"
    (result,) = import_rules([FIXTURES / fixture], out)
    assert result.converted, result.reason
    assert all(report.ok for report in load_rules([out]))
    args = ["detect", str(SAMPLES / sample), "--rules", str(out), "--no-builtin", "-f", "json"]
    if sample == "auth.log":
        args += ["--year", "2026"]
    outcome = runner.invoke(app, args)
    found = [json.loads(line) for line in outcome.stdout.splitlines() if line.strip()]
    assert len(found) == alerts, outcome.stdout[-2000:]
    assert all(a["detector_id"] == result.rule_id for a in found)
    assert all("(Sigma, by Prohori tests)" in a["title"] for a in found)


def test_a_script_rule_converts_and_fires(tmp_path: Path) -> None:
    out = tmp_path / "rules"
    (result,) = import_rules([FIXTURES / "ps-script-clipboard.yml"], out)
    assert result.converted, result.reason

    def block(number: int, text: str, path: str) -> str:
        channel = "Microsoft-Windows-PowerShell/Operational"
        data = {"MessageNumber": "1", "MessageTotal": "1", "ScriptBlockText": text, "Path": path}
        winlog = {
            "channel": channel,
            "computer_name": "WS01",
            "event_id": "4104",
            "provider_name": "Microsoft-Windows-PowerShell",
            "record_id": str(number),
            "event_data": data,
        }
        return json.dumps({"@timestamp": f"2026-12-23T09:00:0{number}.000Z", "winlog": winlog})

    log = tmp_path / "powershell.jsonl"
    lines = [
        block(1, "$x = Get-Clipboard", ""),
        block(2, "$x = Get-Clipboard", "C:\\Admin\\paste.ps1"),
        block(3, "Get-Date", ""),
    ]
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    args = ["detect", str(log), "--rules", str(out), "--no-builtin", "-f", "json"]
    outcome = runner.invoke(app, args)
    (alert,) = [json.loads(line) for line in outcome.stdout.splitlines() if line.strip()]
    assert alert["detector_id"] == result.rule_id


def test_every_fixture_converts() -> None:
    results = [convert_file(file) for file in sorted(FIXTURES.glob("*.yml"))]
    assert len(results) == 11
    assert all(r.converted for r in results), [(r.source, r.reason) for r in results]


# ---------------------------------------------------------------------- one test per modifier


def test_plain_values_keep_wildcards_and_case() -> None:
    result = converted(sigma({"Image": "*\\powershell.exe"}))
    assert result.rule["detection"]["selection"] == {"process.executable": "*\\powershell.exe"}
    assert fires(result, process(image="C:\\WINDOWS\\System32\\PowerShell.exe"))
    assert not fires(result, process(image="C:\\Windows\\System32\\cmd.exe"))


def test_logsource_filter_and_category() -> None:
    result = converted(sigma({"Image": "*\\cmd.exe"}))
    assert result.rule["logsource"] == {"category": "process"}
    assert result.rule["detection"]["logsource_filter"] == {"event.action": "process.created"}
    assert result.rule["detection"]["condition"] == "logsource_filter and (selection)"
    other = process().model_copy(
        update={"event": process().event.model_copy(update={"action": "process.accessed"})}
    )
    assert not fires(result, other)


@pytest.mark.parametrize(
    ("modifier", "value", "expected_key", "expected", "matching", "other"),
    [
        (
            "contains",
            "-nop",
            "process.command_line|contains",
            "-nop",
            "powershell -NOP -c x",
            "powershell -c x",
        ),
        (
            "startswith",
            "powershell",
            "process.command_line|startswith",
            "powershell",
            "PowerShell -c x",
            "cmd /c powershell",
        ),
        (
            "endswith",
            ".ps1",
            "process.command_line|endswith",
            ".ps1",
            "run C:\\x\\a.PS1",
            "a.ps1 now",
        ),
        ("contains", "a*b", "process.command_line", "*a*b*", "xx a then b xx", "b then a"),
        ("startswith", "a?c", "process.command_line", "a?c*", "abc and more", "ac"),
        ("endswith", "*.exe", "process.command_line", "*.exe", "run x.exe", "x.exe now"),
        (
            "contains",
            "50\\*",
            "process.command_line|contains",
            "50*",
            "discount 50* off",
            "discount 500 off",
        ),
        (
            "contains",
            "C:\\Temp\\",
            "process.command_line|contains",
            "C:\\Temp\\",
            "copy C:\\temp\\x",
            "copy C:\\tmp\\x",
        ),
        ("contains", "a\\\\b", "process.command_line|contains", "a\\b", "x a\\b y", "x a\\\\\\b y"),
        ("endswith", "*\\", "process.command_line", "*\\\\", "dir C:\\", "dir C:"),
    ],
)
def test_text_modifiers(
    modifier: str, value: str, expected_key: str, expected: str, matching: str, other: str
) -> None:
    result = converted(sigma({f"CommandLine|{modifier}": value}))
    assert result.rule["detection"]["selection"] == {expected_key: expected}
    assert fires(result, process(matching))
    assert not fires(result, process(other))


def test_contains_all() -> None:
    result = converted(sigma({"CommandLine|contains|all": ["-enc", "hidden"]}))
    assert result.rule["detection"]["selection"] == {
        "process.command_line|contains|all": ["-enc", "hidden"]
    }
    assert fires(result, process("powershell -w hidden -enc AAAA"))
    assert not fires(result, process("powershell -enc AAAA"))


def test_wildcard_values_with_all_become_globs() -> None:
    result = converted(sigma({"CommandLine|contains|all": ["a*b", "zz"]}))
    assert result.rule["detection"]["selection"] == {"process.command_line|all": ["*a*b*", "*zz*"]}
    assert fires(result, process("a..b..zz"))
    assert not fires(result, process("a..b"))


@pytest.mark.parametrize(
    ("modifiers", "key", "matching", "other"),
    [
        ("re", "process.command_line|re|cased", "Invoke-Thing", "invoke-thing"),
        ("re|i", "process.command_line|re", "invoke-thing", "Invoke-Other"),
    ],
)
def test_regex_case(modifiers: str, key: str, matching: str, other: str) -> None:
    result = converted(sigma({f"CommandLine|{modifiers}": "Invoke-Thing$"}))
    assert result.rule["detection"]["selection"] == {key: "Invoke-Thing$"}
    assert fires(result, process(matching))
    assert not fires(result, process(other))


def test_regex_flags_become_inline_flags() -> None:
    result = converted(sigma({"CommandLine|re|m|s": "^a.b$"}))
    assert result.rule["detection"]["selection"] == {"process.command_line|re|cased": "(?ms)^a.b$"}
    assert fires(result, process("x\na\nb"))


def test_unsupported_regex_is_reported() -> None:
    assert "not valid" in skipped(sigma({"CommandLine|re": "(?<=a)b"}))


def test_cidr_exists_and_comparisons() -> None:
    logsource = {"product": "windows", "category": "network_connection"}
    result = converted(
        sigma(
            {
                "DestinationIp|cidr": "203.0.113.0/24",
                "DestinationPort|gte": 1024,
                "DestinationHostname|exists": False,
            },
            logsource=logsource,
        )
    )
    assert result.rule["detection"]["selection"] == {
        "destination.ip|cidr": "203.0.113.0/24",
        "destination.port|gte": 1024,
        "destination.domain|exists": False,
    }
    event = Event.model_validate(
        {
            "timestamp": T,
            "log_source": "sysmon",
            "event": {"action": "network.connection", "category": "network"},
            "destination": {"ip": "203.0.113.9", "port": 4444},
            "raw": "x",
        }
    )
    assert fires(result, event)


def test_cased_on_a_normalised_field_is_skipped() -> None:
    assert "normalises host" in skipped(sigma({"Computer|cased": "WS01"}))
    assert converted(sigma({"CommandLine|cased": "Run"}))


def test_windash_writes_every_dash() -> None:
    result = converted(sigma({"CommandLine|windash|contains": [" -enc ", " /e "]}))
    values = result.rule["detection"]["selection"]["process.command_line|contains"]
    assert " -enc " in values
    assert " /enc " in values
    assert " \u2013enc " in values
    assert " \u2014e " in values
    assert len(values) == 10
    assert fires(result, process("powershell /enc AAAA"))


def test_empty_value_also_matches_a_missing_field() -> None:
    result = converted(sigma({"CommandLine": ""}))
    assert result.rule["detection"]["selection"] == {"process.command_line": [None, ""]}
    assert fires(result, process(""))
    assert any("empty value" in note for note in result.notes)


def test_null_and_numbers() -> None:
    result = converted(sigma({"CommandLine": None, "ProcessId": 4242}))
    assert result.rule["detection"]["selection"] == {
        "process.command_line": None,
        "process.pid": 4242,
    }


def test_keywords_search_the_original_line() -> None:
    logsource = {"product": "linux", "service": "sshd"}
    result = converted(sigma(["Invalid user", "*not allowed*"], logsource=logsource))
    # One value has a wildcard, so every value becomes a glob (contains takes literal text).
    assert result.rule["detection"]["selection"] == {"raw": ["*Invalid user*", "*not allowed*"]}
    assert result.rule["logsource"] == {"log_source": "sshd"}
    assert any("never match" in note for note in result.notes)


def test_value_translation_for_console_sign_ins() -> None:
    logsource = {"product": "aws", "service": "cloudtrail"}
    result = converted(
        sigma(
            {"eventName": "ConsoleLogin", "responseElements.ConsoleLogin": "Failure"},
            logsource=logsource,
        )
    )
    assert result.rule["detection"]["selection"] == {
        "extra.event_name": "ConsoleLogin",
        "event.outcome": "failure",
    }


# ---------------------------------------------------------------------- conditions


def test_quantifiers_are_expanded_before_the_filter_is_added() -> None:
    detection = {
        "selection_a": {"Image": "*\\a.exe"},
        "selection_b": {"CommandLine|contains": "x"},
        "filter_main": {"ParentImage": "*\\b.exe"},
        "condition": "all of selection_* and not 1 of filter_*",
    }
    result = converted(sigma(None, detection=detection))
    assert result.rule["detection"]["condition"] == (
        "logsource_filter and ((selection_a and selection_b) and not (filter_main))"
    )
    them = converted(sigma(None, detection={**detection, "condition": "1 of them"}))
    assert (
        (them.rule["detection"]["condition"])
        == "logsource_filter and ((selection_a or selection_b or filter_main))"
    )


def test_list_of_conditions_and_unused_selections() -> None:
    detection = {
        "a": {"Image": "*\\a.exe"},
        "b": {"Image": "*\\b.exe"},
        "c": {"Image": "*\\c.exe"},
        "condition": ["a", "b"],
    }
    result = converted(sigma(None, detection=detection))
    assert "c" not in result.rule["detection"]
    assert any("selection c is not used" in note for note in result.notes)
    assert result.rule["detection"]["condition"] == "logsource_filter and ((a) or (b))"


def test_a_selection_named_like_the_filter_keeps_its_name() -> None:
    detection = {"logsource_filter": {"Image": "*\\a.exe"}, "condition": "logsource_filter"}
    result = converted(sigma(None, detection=detection))
    assert result.rule["detection"]["condition"] == "logsource_filter_ and (logsource_filter)"


def test_count_by_becomes_an_aggregate() -> None:
    logsource = {"product": "windows", "service": "security"}
    detection = {
        "selection": {"EventID": 4625},
        "timeframe": "10m",
        "condition": "selection | count() by IpAddress > 9",
    }
    result = converted(sigma(None, logsource=logsource, detection=detection))
    assert result.rule["detection"]["aggregate"] == {
        "group_by": ["source.ip"],
        "window": "10m",
        "count_gte": 10,
    }
    assert result.rule["detection"]["condition"] == "(selection) and aggregate"
    distinct = converted(
        sigma(
            None,
            logsource=logsource,
            detection={
                **detection,
                "condition": "selection | count(TargetUserName) by IpAddress >= 5",
            },
        )
    )
    assert distinct.rule["detection"]["aggregate"]["distinct"] == {
        "field": "user.name",
        "gte": 5,
    }


@pytest.mark.parametrize(
    ("condition", "timeframe", "reason"),
    [
        ("selection | count() by IpAddress > 9", None, "needs a timeframe"),
        ("selection | count() > 9", "5m", "without 'by'"),
        ("selection | count() by IpAddress < 9", "5m", "only > and >="),
        ("selection | count() by Nope > 9", "5m", "Nope is not mapped"),
        ("selection | count(IpAddress) by WorkstationName > 0", "5m", "at least 2"),
        ("selection | count() by IpAddress > 9", "1M", "timeframe"),
        ("selection | count() by IpAddress > 9", "30d", "between 1s and 7d"),
        ("selection | max(LogonType) by IpAddress > 9", "5m", "only count() by"),
        ("selection | near other", "5m", "'near' is deprecated in Sigma"),
        ("2 of selection*", None, "'2 of' is not supported"),
        ("1 of nothing_*", None, "no selection matches"),
        ("selection and missing", None, "not a selection"),
    ],
)
def test_unsupported_conditions(condition: str, timeframe: str | None, reason: str) -> None:
    detection: dict[str, Any] = {"selection": {"EventID": 4625}, "condition": condition}
    if timeframe:
        detection["timeframe"] = timeframe
    logsource = {"product": "windows", "service": "security"}
    assert reason in skipped(sigma(None, logsource=logsource, detection=detection))


# ---------------------------------------------------------------------- what is skipped


@pytest.mark.parametrize(
    ("document", "reason"),
    [
        (sigma({"CommandLine|base64offset|contains": "IE*"}), "without wildcards"),
        (sigma({"CommandLine|fieldref|contains": "Image"}), "fieldref with contains"),
        (sigma({"CommandLine|wide|contains": "x"}), "not supported together"),
        (sigma({"CommandLine|base64|wide": "x"}), "UTF-16 encoding after base64"),
        (sigma({"CommandLine|expand": "%x%"}), "modifier expand"),
        (sigma({"User": "NT AUTHORITY\\SYSTEM"}), "field User is not mapped"),
        (
            sigma({"Image": "x"}, logsource={"product": "macos", "category": "process_creation"}),
            "no mapping for logsource",
        ),
        (sigma({"Image": "x"}, status="deprecated"), "status 'deprecated'"),
        (sigma({"Image": "x"}, level="catastrophic"), "unknown level"),
        (sigma({"Image": "x"}, title=""), "no title"),
        ({**sigma({"Image": "x"}), "correlation": {"type": "event_count"}}, "correlation"),
        ({**sigma({"Image": "x"}), "action": "global"}, "collections"),
        (
            sigma({"EventID": 4698}, logsource={"product": "windows", "service": "security"}),
            "event ids 4698",
        ),
        (
            sigma(
                {"EventID": 4728, "TargetUserName": "Domain Admins"},
                logsource={"product": "windows", "service": "security"},
            ),
            "TargetUserName means something else",
        ),
        (
            sigma(
                {"TargetUserName": "admin"}, logsource={"product": "windows", "service": "security"}
            ),
            "TargetUserName means something else",
        ),
        (
            sigma(
                {"c-uri": "x"},
                logsource={"category": "webserver"},
                detection={"keywords": ["x"], "condition": "keywords"},
            ),
            "keyword searches",
        ),
        (sigma({"CommandLine|contains": ""}), "matches everything"),
        (sigma({"CommandLine|contains": ["a", ["b"]]}), "needs text values"),
        (sigma({"CommandLine|re": 5}), "must be a string"),
        (sigma({"CommandLine|i": "x"}), "flags without |re"),
        (sigma({"CommandLine|contains|startswith": "x"}), "more than one operator"),
        (sigma({"CommandLine": []}), "empty list"),
        (sigma({}), "is empty"),
        (sigma(None, detection={"sel-1": {"Image": "x"}, "condition": "sel-1"}), "selection name"),
        (sigma(None, detection={"selection": {"Image": "x"}}), "no detection condition"),
        (sigma({"Image": "x"}, logsource=None) | {"logsource": "windows"}, "no logsource"),
        ("not a mapping", "not a Sigma rule"),
    ],
)
def test_skipped_with_a_reason(document: object, reason: str) -> None:
    result = convert_rule(document, "x.yml")
    assert not result.converted
    assert reason in (result.reason or ""), result.reason


def test_supported_and_unsupported_event_ids_together() -> None:
    logsource = {"product": "windows", "service": "security"}
    result = converted(sigma({"EventID": [4625, 4698]}, logsource=logsource))
    assert any("4698 are not read" in note for note in result.notes)
    group = converted(sigma({"EventID": 4625, "TargetUserName": "admin"}, logsource=logsource))
    assert group.rule["detection"]["selection"]["user.name"] == "admin"


def test_metadata() -> None:
    document = sigma(
        {"Image": "*\\a.exe"},
        author="Someone Else",
        description="What it finds.",
        tags=[
            "attack.execution",
            "attack.t1059",
            "attack.defense_evasion",
            "attack.g0001",
            "cve.2021-44228",
            "Bad Tag!",
        ],
        references=["https://example.org/a", "not a link", "https://example.org/b c"],
        falsepositives=["Admins"],
        level="informational",
        status="stable",
    )
    result = converted(document)
    rule = result.rule
    assert rule["id"] == "SIGMA-5F0C7A1E000040008000000000000001"
    assert rule["title"] == "Test rule (Sigma, by Someone Else)"
    assert (rule["status"], rule["severity"], rule["author"]) == ("stable", "low", "Someone Else")
    assert rule["description"].startswith("What it finds. Converted from the Sigma rule")
    assert "Detection Rule License 1.1" in rule["description"]
    assert rule["references"] == ["https://example.org/a", DRL_URL]
    assert rule["tags"] == [
        "attack.execution",
        "attack.t1059",
        "attack.defense_evasion",
        "cve.2021-44228",
    ]
    assert any("attack.g0001" in note and "bad tag!" in note for note in result.notes)
    assert any("attack.defense_evasion" in note and "not verified" in note for note in result.notes)
    assert rule["falsepositives"] == ["Admins"]
    no_id = converted({**document, "id": None})
    assert re.fullmatch(r"SIGMA-[0-9A-F]{12}", no_id.rule["id"])


def test_yaml_output_reads_back_and_names_the_licence() -> None:
    result = converted(sigma({"CommandLine|contains": ["yes", "on", "~", "0x1fffff", "4624"]}))
    text = to_yaml(result)
    assert text.startswith("# Converted by prohori rules import-sigma from test.yml\n")
    assert DRL_URL in text
    data = yaml.safe_load(text)
    assert data == result.document
    assert data["detection"]["selection"]["process.command_line|contains"] == [
        "yes",
        "on",
        "~",
        "0x1fffff",
        "4624",
    ]
    with pytest.raises(ValueError, match="nothing to write"):
        to_yaml(Conversion(source="x"))


@settings(max_examples=150, deadline=None)
@given(
    st.recursive(
        st.none() | st.booleans() | st.integers() | st.text(max_size=20),
        lambda inner: (
            st.lists(inner, max_size=4) | st.dictionaries(st.text(max_size=12), inner, max_size=4)
        ),
        max_leaves=20,
    ),
    st.sampled_from(
        [None, PROCESS, {"category": "webserver"}, {"product": "linux", "service": "auth"}]
    ),
)
def test_arbitrary_input_never_raises(detection: object, logsource: object) -> None:
    document = {"title": "x", "logsource": logsource, "detection": detection}
    result = convert_rule(document)
    assert result.converted or result.reason
    if result.converted:
        assert compile_rule(result.document).rule is not None


# ---------------------------------------------------------------------- files and the command


def test_unreadable_and_multi_document_files(tmp_path: Path) -> None:
    two = tmp_path / "two.yml"
    two.write_text("title: a\n---\ntitle: b\n", encoding="utf-8")
    # From 1.3 every document of a file is converted (correlation rules keep their rules there).
    assert [r.source for r in convert_documents(two)] == ["two.yml#1", "two.yml#2"]
    assert convert_file(two).reason == "the rule has no logsource"
    bad = tmp_path / "bad.yml"
    bad.write_bytes(b"\xff\xfe")
    assert "cannot read the file" in (convert_file(bad).reason or "")


def test_command(tmp_path: Path) -> None:
    out = tmp_path / "out"
    result = runner.invoke(app, ["rules", "import-sigma", str(FIXTURES), "--out", str(out)])
    assert result.exit_code == ExitCode.OK, result.output
    assert "11 converted, 0 skipped" in result.stdout
    assert "note: Prohori keeps the query string" in result.stdout
    assert len(list(out.glob("*.yml"))) == 11
    validated = runner.invoke(app, ["rules", "validate", str(out)])
    assert validated.exit_code == 0, validated.stdout
    # A second run does not overwrite without --force.
    again = runner.invoke(
        app, ["rules", "import-sigma", str(FIXTURES), "-o", str(out), "-f", "json"]
    )
    assert again.exit_code == ExitCode.INVALID_RULES
    rows = json.loads(again.stdout)
    assert all("exists in the output directory" in r["reason"] for r in rows)
    forced = runner.invoke(app, ["rules", "import-sigma", str(FIXTURES), "-o", str(out), "--force"])
    assert forced.exit_code == ExitCode.OK


def test_command_errors_and_duplicates(tmp_path: Path) -> None:
    missing = runner.invoke(
        app, ["rules", "import-sigma", str(tmp_path / "nope"), "-o", str(tmp_path)]
    )
    assert missing.exit_code == ExitCode.USAGE
    file = tmp_path / "file.txt"
    file.write_text("x", encoding="utf-8")
    not_dir = runner.invoke(app, ["rules", "import-sigma", str(FIXTURES), "-o", str(file)])
    assert not_dir.exit_code == ExitCode.USAGE
    source = tmp_path / "in"
    source.mkdir()
    text = (FIXTURES / "zeek-telnet.yml").read_text(encoding="utf-8")
    (source / "a.yml").write_text(text, encoding="utf-8")
    (source / "b.yml").write_text(text, encoding="utf-8")
    (source / "c.yml").write_text("title: [unclosed\n", encoding="utf-8")
    result = runner.invoke(app, ["rules", "import-sigma", str(source), "-o", str(tmp_path / "o")])
    assert result.exit_code == ExitCode.OK
    assert "SKIPPED   b.yml: same rule id as a.yml" in result.stdout
    assert "SKIPPED   c.yml: cannot read the file" in result.stdout
    empty = tmp_path / "empty"
    empty.mkdir()
    none = runner.invoke(app, ["rules", "import-sigma", str(empty), "-o", str(tmp_path / "o2")])
    assert none.exit_code == ExitCode.INVALID_RULES
    assert "No Sigma rule files found." in none.stdout


# ---------------------------------------------------------------------- 1.3: encodings, fieldref


def test_base64_and_base64offset() -> None:
    rule = converted(sigma({"CommandLine|base64offset|contains": "http://"})).rule
    assert rule["detection"]["selection"] == {
        "process.command_line|contains": ["aHR0cDovL", "h0dHA6Ly", "odHRwOi8v"]
    }
    plain = converted(sigma({"CommandLine|base64": "hello"})).rule
    assert plain["detection"]["selection"] == {"process.command_line": "aGVsbG8="}


def test_wide_before_base64offset() -> None:
    rule = converted(sigma({"CommandLine|wide|base64offset|contains": "Report"})).rule
    values = rule["detection"]["selection"]["process.command_line|contains"]
    assert values[0] == "UgBlAHAAbwByAHQA"  # "Report" as UTF-16LE, base64
    assert len(values) == 3
    for encoding, first in (("utf16be", "AFIAZQBwAG8AcgB0"), ("utf16", "//5SAGUAcABvAHIAdA")):
        found = converted(sigma({f"CommandLine|{encoding}|base64offset|contains": "Report"}))
        assert found.rule["detection"]["selection"]["process.command_line|contains"][0] == first


def test_fieldref() -> None:
    rule = converted(sigma({"ParentImage|fieldref": "Image"})).rule
    assert rule["detection"]["selection"] == {
        "process.parent.executable|fieldref": "process.executable"
    }
    outcome = compiled(converted(sigma({"ParentImage|fieldref": "Image"})))
    assert outcome is not None
    assert "is not mapped" in skipped(sigma({"ParentImage|fieldref": "NoSuchField"}))


# ---------------------------------------------------------------------- 1.3: correlation rules

BASE = """title: Failed sign-in
id: 5f0c7a1e-0000-4000-8000-0000000000a1
name: failed_logon
status: test
level: low
logsource: {product: windows, service: security}
detection:
  selection:
    EventID: 4625
  condition: selection
"""
SUCCESS = """title: Successful sign-in
id: 5f0c7a1e-0000-4000-8000-0000000000a2
name: good_logon
status: test
level: low
logsource: {product: windows, service: security}
detection:
  selection:
    EventID: 4624
  condition: selection
"""


def _file(tmp_path: Path, *documents: str) -> Path:
    file = tmp_path / "correlation.yml"
    file.write_text("\n---\n".join(documents), encoding="utf-8")
    return file


def _correlation(kind: str, rules: str, condition: str, extra: str = "") -> str:
    return f"""title: Many failed sign-ins
id: 5f0c7a1e-0000-4000-8000-0000000000c1
status: test
level: high
correlation:
  type: {kind}
  rules: {rules}
  group-by: [IpAddress]
  timespan: 10m
  condition: {condition}
{extra}"""


def test_event_count_correlation(tmp_path: Path) -> None:
    results = convert_documents(
        _file(tmp_path, BASE, _correlation("event_count", "[failed_logon]", "{gte: 20}"))
    )
    assert [r.converted for r in results] == [True, True]
    rule = results[1].rule
    assert results[1].source == "correlation.yml#2"
    assert rule["detection"]["aggregate"] == {
        "group_by": ["source.ip"],
        "window": "10m",
        "count_gte": 20,
    }
    assert rule["detection"]["condition"].endswith(") and aggregate")
    assert rule["severity"] == "high"


def test_value_count_correlation(tmp_path: Path) -> None:
    corr = _correlation("value_count", "failed_logon", "{gt: 9, field: TargetUserName}")
    (_, result) = convert_documents(_file(tmp_path, BASE, corr))
    assert result.rule["detection"]["aggregate"]["distinct"] == {"field": "user.name", "gte": 10}


def test_temporal_ordered_correlation_and_generate_false(tmp_path: Path) -> None:
    hidden = BASE.replace("level: low", "level: low\ngenerate: false")
    corr = _correlation("temporal_ordered", "[failed_logon, good_logon]", "{gte: 2}")
    first, second, third = convert_documents(_file(tmp_path, hidden, SUCCESS, corr))
    assert not first.converted
    assert first.reason == "generate: false (used only by correlation rules)"
    assert second.converted
    rule = third.rule
    assert rule["detection"]["sequence"]["steps"] == [
        {"selection": "step1"},
        {"selection": "step2"},
    ]
    assert rule["detection"]["condition"] == "sequence"
    assert compile_rule(rule).rule is not None


@pytest.mark.parametrize(
    ("correlation", "reason"),
    [
        (_correlation("temporal", "[failed_logon, good_logon]", "{gte: 2}"), "unordered temporal"),
        (_correlation("event_count", "[missing]", "{gte: 2}"), "is not among the rules read"),
        (_correlation("event_count", "[failed_logon, good_logon]", "{gte: 2}"), "several rules"),
        (_correlation("event_count", "[failed_logon]", "{lte: 2}"), "only gte or gt"),
        (_correlation("value_count", "[failed_logon]", "{gte: 5, field: Nope}"), "not mapped"),
        (_correlation("sum", "[failed_logon]", "{gte: 2}"), "is not supported"),
    ],
)
def test_correlations_skipped_with_a_reason(tmp_path: Path, correlation: str, reason: str) -> None:
    result = convert_documents(_file(tmp_path, BASE, SUCCESS, correlation))[-1]
    assert not result.converted
    assert reason in (result.reason or "")


def test_a_correlation_alone_needs_its_rules() -> None:
    document = {"title": "x", "correlation": {"type": "event_count"}}
    assert "same file" in skipped(document)


def test_too_many_documents(tmp_path: Path) -> None:
    file = _file(tmp_path, *[BASE] * 21)
    (result,) = convert_documents(file)
    assert "more than 20 YAML documents" in (result.reason or "")


# ------------------------------------------------- 1.3 (step 38d): correlations across files


def test_correlation_naming_a_rule_of_another_file(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "base.yml").write_text(BASE, encoding="utf-8")
    (rules / "zz-correlation.yml").write_text(
        _correlation("event_count", "[failed_logon]", "{gte: 20}"), encoding="utf-8"
    )
    results = import_rules([rules], tmp_path / "out")
    assert [(r.source, r.converted) for r in results] == [
        ("base.yml", True),
        ("zz-correlation.yml", True),
    ]
    assert results[1].rule["detection"]["aggregate"]["count_gte"] == 20


def test_correlation_with_an_ambiguous_name_is_skipped(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "a.yml").write_text(BASE, encoding="utf-8")
    other = BASE.replace("0000000000a1", "0000000000a9")
    (rules / "b.yml").write_text(other, encoding="utf-8")
    (rules / "c.yml").write_text(
        _correlation("event_count", "[failed_logon]", "{gte: 20}"), encoding="utf-8"
    )
    results = import_rules([rules], tmp_path / "out")
    (correlation,) = [r for r in results if r.source == "c.yml"]
    assert not correlation.converted
    assert correlation.reason == "rule 'failed_logon' is named in several files (a.yml, b.yml)"


def test_a_rule_in_the_same_file_wins_over_other_files(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "a.yml").write_text(BASE.replace("0000000000a1", "0000000000a9"), encoding="utf-8")
    (rules / "b.yml").write_text(
        "\n---\n".join([BASE, _correlation("event_count", "[failed_logon]", "{gte: 5}")]),
        encoding="utf-8",
    )
    results = import_rules([rules], tmp_path / "out")
    assert all(r.converted for r in results), [r.reason for r in results]


def test_correlation_naming_a_missing_rule(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "c.yml").write_text(
        _correlation("event_count", "[nowhere]", "{gte: 20}"), encoding="utf-8"
    )
    (result,) = import_rules([rules], tmp_path / "out")
    assert result.reason == "rule 'nowhere' is not among the rules read or was not converted"
