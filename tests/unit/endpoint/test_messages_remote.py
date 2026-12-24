# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Messages to a webhook, Slack and by mail (step 80b); the channels are made up."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import ClassVar

import pytest

from prohori.endpoint.policy import Action
from prohori.endpoint.policy.model import MessageSettings
from prohori.endpoint.response.engine import Handled, Result, Status
from prohori.endpoint.service.layout import LINUX_LAYOUT, PRIVATE_SDDL
from prohori.endpoint.service.messages import REMOTE_FOOTER, Shown, Teller
from prohori.endpoint.service.remote import Remote, message, through
from prohori.notify.channels import NotifyConfigError, NotifyError, own_authority
from prohori.notify.message import Message
from prohori.schema import Alert, Severity

NOW = datetime(2026, 12, 25, 9, 0, tzinfo=UTC)
WEBHOOK = (
    "PROHORI_NOTIFY_WEBHOOK_URL=https://hooks.example.com/secret-part\n"
    f"PROHORI_NOTIFY_WEBHOOK_SECRET={'s' * 32}\n"
)


def _alert(n: int = 1) -> Alert:
    return Alert(
        detector_id="PRH-EXEC-006",
        title="PowerShell runs hidden",
        severity=Severity.HIGH,
        event_ids=(f"evt-{n}",),
        entities={
            "process.executable": "C:\\Users\\jane.doe\\Downloads\\update.exe",
            "destination.ip": "198.51.100.7",
            "user.name": "jane.doe",
        },
        first_seen=NOW,
        last_seen=NOW,
    )


def _done(action: Action = Action.SUSPEND_PROCESS, n: int = 1) -> Handled:
    return Handled((Result(action, Status.DONE, f"act-{n}", "ok"),))


class Channel:
    name: ClassVar[str] = "webhook"

    def __init__(self) -> None:
        self.sent: list[Message] = []
        self.fail = False

    def describe(self) -> str:
        return "made up"

    def preview(self, message: Message) -> str:
        return message.text

    def send(self, message: Message) -> None:
        if self.fail:
            raise NotifyError("no")
        self.sent.append(message)


@pytest.fixture(autouse=True)
def _by_hand(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Teller, "_start", lambda _self: None)


def _remote(tmp_path: Path, text: str, policy: MessageSettings | None = None) -> Remote:
    file = tmp_path / "notify.env"
    file.write_text(text, encoding="utf-8")
    return Remote(file, lambda: policy or MessageSettings(), lambda: NOW, {})


def _with(remote: Remote, channel: Channel, label: str = "") -> Teller:
    teller = remote.tellers["webhook"]
    teller._show = through(channel, label)
    return teller


def test_what_leaves_the_pc(tmp_path: Path) -> None:
    channel = Channel()
    teller = _with(_remote(tmp_path, WEBHOOK), channel, "the shop's PC")
    teller.alert(_alert(), _done())
    teller.step()
    (sent,) = channel.sent
    assert sent.subject == "[Prohori] the shop's PC: Prohori froze a program: update.exe"
    assert REMOTE_FOOTER in sent.text
    document = json.loads(sent.body())
    assert document["label"] == "the shop's PC"
    assert document["messages"] == [
        {
            "kind": "done",
            "what": "Prohori froze a program: update.exe",
            "why": "PowerShell runs hidden",
            "rule": "PRH-EXEC-006",
            "severity": "high",
            "time": "2026-12-25T09:00:00Z",
            "ids": ["act-1"],
            "lines": [],
        }
    ]
    assert "jane" not in sent.text + sent.subject + json.dumps(document)


@pytest.mark.parametrize(("redact", "shown"), [("accounts", True), ("all", False)])
def test_addresses_are_left_out_on_request(tmp_path: Path, redact: str, shown: bool) -> None:
    channel = Channel()
    text = f"{WEBHOOK}PROHORI_NOTIFY_REDACT={redact}\n"
    teller = _with(_remote(tmp_path, text), channel)
    teller.alert(_alert(), _done(Action.BLOCK_ADDRESS))
    teller.step()
    assert ("198.51.100.7" in channel.sent[0].text) is shown
    assert ("(address left out)" in channel.sent[0].text) is not shown


def test_high_alerts_are_sent_though_no_window_opens_for_them(tmp_path: Path) -> None:
    channel = Channel()
    teller = _with(_remote(tmp_path, WEBHOOK), channel)
    teller.alert(_alert(), Handled(()))
    teller.step()
    assert channel.sent[0].subject == "[Prohori] Prohori raised a high alert: update.exe"


def test_a_failed_delivery_waits_and_goes_with_the_next(tmp_path: Path) -> None:
    channel = Channel()
    remote = _remote(tmp_path, WEBHOOK)
    teller = _with(remote, channel)
    channel.fail = True
    teller.alert(_alert(), _done())
    assert teller.step() == 300
    assert remote.status()["channels"]["webhook"]["last"] == "failed"
    channel.fail = False
    teller.alert(_alert(2), _done(n=2))
    teller.step()
    (sent,) = channel.sent
    assert sent.subject.endswith("(and 1 more)")
    assert "act-1" in sent.text
    assert "act-2" in sent.text


def test_what_waits_survives_a_reload(tmp_path: Path) -> None:
    remote = _remote(tmp_path, WEBHOOK)
    remote.tellers["webhook"].alert(_alert(), _done())
    remote.load()
    assert remote.status()["channels"]["webhook"]["waiting"] == 1
    remote.file.unlink()
    remote.load()
    assert remote.status() == {"channels": {}, "problem": None}


def test_the_policy_turns_it_off(tmp_path: Path) -> None:
    remote = _remote(tmp_path, WEBHOOK, MessageSettings(send=False))
    remote.tellers["webhook"].alert(_alert(), _done())
    assert remote.status()["channels"]["webhook"]["waiting"] == 0


@pytest.mark.parametrize(
    "text",
    [
        "PROHORI_NOTIFY_WEBHOOK_URL=http://hooks.example.com/secret-part\n"
        f"PROHORI_NOTIFY_WEBHOOK_SECRET={'s' * 32}\n",
        "PROHORI_NOTIFY_WEBHOOK_URL=https://hooks.example.com/secret-part\n",
        f"{WEBHOOK}PROHORI_NOTIFY_CA_FILE=/nowhere/secret-part.pem\n",
        f"{WEBHOOK}PROHORI_NOTIFY_MIN_SEVERITY=loud\n",
        "# nothing here\n",
    ],
)
def test_a_wrong_file_is_named_without_its_secrets(tmp_path: Path, text: str) -> None:
    remote = _remote(tmp_path, text)
    assert remote.tellers == {}
    assert remote.problem
    assert "secret-part" not in remote.problem


def test_the_environment_and_other_files_do_not_count(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PROHORI_NOTIFY_SLACK_URL", "https://hooks.slack.com/services/T/B/x")
    remote = _remote(tmp_path, WEBHOOK)
    assert set(remote.tellers) == {"webhook"}
    remote.file.unlink()
    remote.load()
    assert remote.tellers == {}


def test_the_file_lies_where_only_administrators_read() -> None:
    folders = dict(LINUX_LAYOUT.folders())
    assert folders[LINUX_LAYOUT.notify_file.parent] == PRIVATE_SDDL


def test_a_test_message_is_told_even_twice(tmp_path: Path) -> None:
    channel = Channel()
    now = [NOW]
    file = tmp_path / "notify.env"
    file.write_text(WEBHOOK, encoding="utf-8")
    teller = _with(Remote(file, MessageSettings, lambda: now[0], {}), channel)
    for _ in range(2):
        teller.test()
        assert teller.step() == 0
        now[0] += timedelta(seconds=1)
    assert [m.subject for m in channel.sent] == ["[Prohori] Prohori can reach you"] * 2
    assert "Nothing happened" in channel.sent[0].text


def test_an_authority_of_ones_own() -> None:
    assert own_authority("") is None
    with pytest.raises(NotifyConfigError):
        own_authority(__file__)


def test_a_label_is_one_plain_line(tmp_path: Path) -> None:
    channel = Channel()
    teller = _with(_remote(tmp_path, WEBHOOK), channel, "")
    teller.alert(_alert(), _done())
    notes = teller._due(NOW)
    from prohori.endpoint.service.messages import Telling

    sent = message(Telling("t", "x", 1, tuple(notes)), "a\nb")
    assert "\n" not in sent.subject
    assert teller.status()["last"] is None or teller.status()["last"] == Shown.READ
