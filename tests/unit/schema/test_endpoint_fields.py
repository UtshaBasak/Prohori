# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Fields added for endpoint defense in 1.3: ``file.entropy``, ``device.*``, ``power.state``."""

from datetime import UTC, datetime
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

from prohori.rules import compile_rule
from prohori.schema import (
    FIELD_PATHS,
    Event,
    EventCategory,
    PowerState,
    from_json,
    get_field,
    to_json,
)

WHEN = datetime(2026, 10, 24, 9, 0, tzinfo=UTC)
NEW_PATHS = {
    "file.entropy",
    "device.type",
    "device.name",
    "device.vendor_id",
    "device.product_id",
    "device.bus",
    "device.id",
    "power.state",
}


def _event(**groups: Any) -> Event:
    return Event.model_validate(
        {
            "timestamp": WHEN,
            "log_source": "endpoint",
            "event": {"action": "device.connected", "category": "device"},
            "raw": "x",
            **groups,
        }
    )


def test_new_paths_are_fields() -> None:
    assert NEW_PATHS <= FIELD_PATHS
    assert {"device", "host"} <= {c.value for c in EventCategory}


def test_unset_new_fields_leave_old_events_unchanged() -> None:
    old = _event(file={"path": "C:\\a.txt", "size": 3})
    text = to_json(old)
    assert '"entropy"' not in text
    assert '"device":{' not in text
    assert '"power":{' not in text
    assert text.endswith(
        '"file":{"path":"C:\\\\a.txt","name":null,"extension":null,"size":3,"zone":null},'
        '"raw":"x","extra":{}}'
    )


def test_device_ids_are_lower_cased_and_checked() -> None:
    event = _event(device={"type": "keyboard", "vendor_id": " 046D ", "product_id": "C31C"})
    assert get_field(event, "device.vendor_id") == "046d"
    assert get_field(event, "device.product_id") == "c31c"
    for bad in ("46d", "04 6d", "zzzz", "046d0"):
        with pytest.raises(ValidationError):
            _event(device={"vendor_id": bad})


@pytest.mark.parametrize("entropy", [-0.1, 8.01, float("nan"), float("inf")])
def test_entropy_is_bits_per_byte(entropy: float) -> None:
    with pytest.raises(ValidationError):
        _event(file={"entropy": entropy})


def test_power_state_is_a_closed_list() -> None:
    assert get_field(_event(power={"state": "wake"}), "power.state") == "wake"
    with pytest.raises(ValidationError):
        _event(power={"state": "reboot"})


hex_ids = st.text("0123456789abcdefABCDEF", min_size=4, max_size=4)
devices = st.fixed_dictionaries(
    {},
    optional={
        "type": st.sampled_from(["keyboard", "storage", "camera", "network"]),
        "name": st.text(st.characters(exclude_categories=["Cs"]), max_size=40),
        "vendor_id": hex_ids,
        "product_id": hex_ids,
        "bus": st.sampled_from(["usb", "thunderbolt", "pci", "bluetooth"]),
        "id": st.text(st.characters(exclude_categories=["Cs"]), max_size=80),
    },
)


@settings(derandomize=True, max_examples=200)
@given(
    device=st.one_of(st.none(), devices),
    state=st.one_of(st.none(), st.sampled_from(PowerState)),
    entropy=st.one_of(st.none(), st.floats(0.0, 8.0)),
)
def test_round_trip(
    device: dict[str, str] | None, state: PowerState | None, entropy: float | None
) -> None:
    groups: dict[str, object] = {}
    if device is not None:
        groups["device"] = device
    if state is not None:
        groups["power"] = {"state": state}
    if entropy is not None:
        groups["file"] = {"entropy": entropy}
    event = _event(**groups)
    again = from_json(Event, to_json(event))
    assert again == event
    assert to_json(again) == to_json(event)
    for path in NEW_PATHS:
        get_field(again, path)  # every new path reads, set or not


RULE = {
    "id": "TST-DEV-001",
    "title": "Test rule",
    "status": "test",
    "severity": "medium",
}


def test_rules_accept_the_new_fields() -> None:
    result = compile_rule(
        {
            **RULE,
            "detection": {
                "selection": {
                    "device.type": "keyboard",
                    "device.vendor_id": "046d",
                    "file.entropy|gte": 7.5,
                    "power.state": "wake",
                },
                "condition": "selection",
            },
        }
    )
    assert result.errors == []
    assert result.rule is not None


@pytest.mark.parametrize(
    "field", ["device.class", "device.vendor", "power.status", "file.entrophy"]
)
def test_rules_reject_misspelled_fields(field: str) -> None:
    result = compile_rule(
        {**RULE, "detection": {"selection": {field: "x"}, "condition": "selection"}}
    )
    assert result.rule is None
    assert any("unknown field" in e.message for e in result.errors)
