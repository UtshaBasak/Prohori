# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``source.asn`` before detection (step 94a), with a made-up database."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from prohori.cli import detect
from prohori.cli.app import app
from prohori.enrich.asn import from_file, with_networks
from prohori.enrich.config import EnrichSettings
from prohori.enrich.provider import ProviderError
from prohori.schema import Event, get_field

RULE = """id: MY-ASN-001
title: Many accounts from one provider
status: test
severity: medium
description: Made up for the test.
author: Prohori
tags: [attack.credential_access, attack.t1110]
logsource: {category: authentication}
detection:
  failed: {event.action: auth.signin.failure}
  aggregate:
    group_by: [source.asn]
    window: 1h
    distinct: {field: user.id, gte: 3}
  condition: failed and aggregate
"""


def event(ip: str | None, **source: Any) -> Event:
    return Event.model_validate(
        {
            "timestamp": datetime(2026, 12, 25, tzinfo=UTC),
            "log_source": "app",
            "event": {
                "action": "auth.signin.failure",
                "category": "authentication",
                "outcome": "failure",
            },
            "source": {"ip": ip, **source},
            "raw": str(ip),
        }
    )


def test_public_addresses_get_their_network_and_each_is_asked_once() -> None:
    asked: list[str] = []

    def number_of(address: Any) -> int | None:
        asked.append(str(address))
        return {"8.8.8.8": 15169}.get(str(address))

    events = [event(ip) for ip in ("8.8.8.8", "8.8.8.8", "1.1.1.1", "192.168.1.4", None)]
    found = list(with_networks(events, number_of))
    assert [e.source.asn for e in found] == [15169, 15169, None, None, None]
    assert asked == ["8.8.8.8", "1.1.1.1"]
    assert get_field(found[0], "source.asn") == 15169
    assert '"asn"' not in found[2].model_dump_json()
    kept = next(iter(with_networks([event("8.8.8.8", asn=64510)], number_of)))
    assert kept.source.asn == 64510


def test_a_file_that_is_not_there(tmp_path: Path) -> None:
    with pytest.raises(ProviderError, match="not found"):
        from_file(tmp_path / "none.mmdb")


def test_a_rule_of_ones_own_counts_by_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rule, log = tmp_path / "rule.yml", tmp_path / "app.jsonl"
    rule.write_text(RULE, encoding="utf-8")
    failed = {
        "action": "auth.signin.failure",
        "category": "authentication",
        "outcome": "failure",
    }
    rows = [
        json.dumps(
            {
                "time": f"2026-12-25T09:0{n}:00Z",
                "log_type": "security",
                "event": failed,
                "request_id": f"r{n}",
                "source": {"ip": f"8.8.{n}.8"},
                "user": {"id": f"u-{n}"},
            }
        )
        for n in range(4)
    ]
    log.write_text("\n".join(rows), encoding="utf-8")
    runner = CliRunner()
    args = ["detect", str(log), "--parser", "app_json", "--no-builtin", "-r", str(rule)]
    assert runner.invoke(app, args).exit_code == 0
    monkeypatch.setattr(EnrichSettings, "load", lambda: EnrichSettings())
    refused = runner.invoke(app, [*args, "--asn"])
    assert refused.exit_code == 2
    assert "GEOLITE2_ASN_DB" in refused.output
    monkeypatch.setattr(detect, "_networks", lambda: lambda _address: 15169)
    found = runner.invoke(app, [*args, "--asn"])
    assert found.exit_code == 3, found.output
