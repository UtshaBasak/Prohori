# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What a notification says: a short, redacted, allow-listed summary of one incident.

Only these fields leave the machine: id, title, severity, score, confidence, the time range,
the generated summary, the main score factors, the rules that fired, the ATT&CK techniques and
the first recommended actions. The timeline (request paths, user agents and other text an
attacker controls) and enrichment data are never sent.

Redaction uses :class:`prohori.reports.Redactor` with one key per :class:`MessageBuilder`, so an
account keeps its pseudonym across the notifications of one run, and fails closed exactly as
reports do: if an original value would remain, :class:`prohori.reports.RedactionError` is raised
and nothing is sent.
"""

import json
import os
from dataclasses import dataclass
from typing import Any

from prohori.notify.settings import Redaction
from prohori.reports import RedactionError, Redactor, build_view, clean, find_leaks
from prohori.reports.redact import incident_strings
from prohori.schema import Incident
from prohori.version import __version__

FORMAT = "prohori.notification/1"
#: Recommended actions included.
MAX_ACTIONS = 5


@dataclass(frozen=True)
class Message:
    incident_id: str
    severity: str
    subject: str  # one line
    text: str  # plain text, for email and Slack
    document: dict[str, Any]  # the webhook's JSON document

    def body(self) -> bytes:
        """The webhook body: serialised once, so the signature covers the bytes sent."""
        return json.dumps(self.document, ensure_ascii=False, sort_keys=True).encode("utf-8")


class MessageBuilder:
    """Builds messages with one redaction key for its lifetime."""

    def __init__(self, redaction: Redaction, key: bytes | None = None) -> None:
        self.redaction = redaction
        self._key = key if key is not None else os.urandom(32)

    def build(self, incident: Incident) -> Message:
        """The message for ``incident``.

        Raises:
            RedactionError: if redaction would leave a personal value (nothing may be sent).
        """
        shown = incident
        statement = "Not redacted: account names, ids and IP addresses are shown as logged."
        if self.redaction is not Redaction.NONE:
            redactor = Redactor(self._key, ips=self.redaction is Redaction.ALL)
            shown = redactor.redact(incident)
            leaks = find_leaks("\n".join(incident_strings(shown)), redactor.replaced)
            if leaks:
                raise RedactionError(len(leaks))
            what = "accounts" + (" and IP addresses" if self.redaction is Redaction.ALL else "")
            statement = f"Redacted: {what} are replaced by pseudonyms."
        view = build_view(shown)
        rules = [f"{r['id']} {r['title']}" for r in view["appendix"]["rules"]]
        techniques = [t for tactic in view["tactics"] for t in tactic["techniques"]]
        actions = view["actions"][:MAX_ACTIONS]
        subject = clean(
            f"[Prohori] {view['severity'].upper()} incident {view['id']}: {view['title']}", 250
        )
        lines = [
            f"{view['title']}",
            "",
            f"Incident: {view['id']}",
            f"Severity: {view['severity']} (score {view['score']}, "
            f"{view['confidence']} confidence)",
            f"Time: {view['first_seen']} to {view['last_seen']}",
            "",
            view["summary"],
        ]
        if view["key_factors"]:
            lines += ["", "Main factors:", *(f"- {f}" for f in view["key_factors"])]
        lines += ["", "Rules:", *(f"- {r}" for r in rules)]
        if techniques:
            lines += ["", "ATT&CK:", *(f"- {t}" for t in sorted(set(techniques)))]
        if actions:
            lines += ["", "Recommended actions:", *(f"{n}. {a}" for n, a in enumerate(actions, 1))]
        lines += ["", statement, f"Sent by prohori {__version__}."]
        document = {
            "format": FORMAT,
            "incident": {
                "id": view["id"],
                "title": view["title"],
                "severity": view["severity"],
                "score": float(view["score"]),
                "confidence": view["confidence"],
                "first_seen": shown.first_seen.isoformat().replace("+00:00", "Z"),
                "last_seen": shown.last_seen.isoformat().replace("+00:00", "Z"),
                "summary": view["summary"],
                "key_factors": view["key_factors"],
                "rules": [r["id"] for r in view["appendix"]["rules"]],
                "attack": sorted(set(techniques)),
                "recommended_actions": actions,
            },
            "redaction": self.redaction.value,
            "sent_by": f"prohori {__version__}",
        }
        return Message(
            incident_id=view["id"],
            severity=view["severity"],
            subject=subject,
            text="\n".join(lines),
            document=document,
        )


__all__ = ["FORMAT", "Message", "MessageBuilder", "RedactionError"]
