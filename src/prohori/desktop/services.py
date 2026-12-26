# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Keys and addresses of services the user set up, in one file that only the user can read.

It has the form of the command line's ``.env``, so the same code reads it. A secret is shown to
nobody again, not even on the page where it was typed.
"""

from dataclasses import dataclass
from pathlib import Path

from prohori.enrich.config import read_env_file
from prohori.ownfolder import write_private

FILE_NAME = "services.env"
MAX_VALUE = 500


@dataclass(frozen=True)
class Setting:
    name: str
    label: str
    secret: bool = False
    choices: tuple[tuple[str, str], ...] = ()


PARTS: tuple[tuple[str, str, tuple[Setting, ...]], ...] = (
    (
        "Looking up addresses",
        "Free keys from AbuseIPDB and VirusTotal. They are only asked when you tick it.",
        (
            Setting("ABUSEIPDB_API_KEY", "Key of AbuseIPDB", secret=True),
            Setting("VIRUSTOTAL_API_KEY", "Key of VirusTotal", secret=True),
            Setting("ABUSECH_AUTH_KEY", "Key of abuse.ch, for more lists", secret=True),
        ),
    ),
    (
        "Explanations by a language model",
        "With Ollama everything stays on this PC. Gemini and others get the incident without "
        "account names; on Gemini's free plan Google may use what is sent.",
        (
            Setting(
                "PROHORI_LLM_PROVIDER",
                "Which one",
                choices=(
                    ("none", "None"),
                    ("ollama", "Ollama, on this PC"),
                    ("gemini", "Google Gemini"),
                    ("openai-compatible", "Another service"),
                ),
            ),
            Setting("PROHORI_LLM_MODEL", "Name of the model"),
            Setting("GEMINI_API_KEY", "Key of Gemini", secret=True),
            Setting("PROHORI_LLM_BASE_URL", "Address of the other service"),
            Setting("PROHORI_LLM_API_KEY", "Its key", secret=True),
        ),
    ),
    (
        "Sending incidents",
        "By mail, to Slack or to an address of your own.",
        (
            Setting("PROHORI_NOTIFY_SMTP_HOST", "Mail: the server that sends"),
            Setting("PROHORI_NOTIFY_SMTP_USER", "Mail: your name there"),
            Setting("PROHORI_NOTIFY_SMTP_PASSWORD", "Mail: your password there", secret=True),
            Setting("PROHORI_NOTIFY_EMAIL_FROM", "Mail: from"),
            Setting("PROHORI_NOTIFY_EMAIL_TO", "Mail: to"),
            Setting("PROHORI_NOTIFY_SLACK_URL", "Slack: the address of the webhook", secret=True),
            Setting("PROHORI_NOTIFY_WEBHOOK_URL", "Webhook: the address", secret=True),
            Setting("PROHORI_NOTIFY_WEBHOOK_SECRET", "Webhook: the key to sign with", secret=True),
        ),
    ),
)
NAMES = {s.name: s for _title, _about, settings in PARTS for s in settings}


@dataclass
class Services:
    path: Path

    def values(self) -> dict[str, str]:
        return read_env_file(self.path, NAMES)

    def view(self) -> list[dict[str, object]]:
        """For the page: what is set, without any secret."""
        known = self.values()
        return [
            {
                "title": title,
                "about": about,
                "settings": [
                    {
                        "name": s.name,
                        "label": s.label,
                        "secret": s.secret,
                        "choices": s.choices,
                        "set": bool(known.get(s.name)),
                        "value": "" if s.secret else known.get(s.name, ""),
                    }
                    for s in settings
                ],
            }
            for title, about, settings in PARTS
        ]

    def save(self, given: dict[str, str]) -> None:
        """Keep what was typed. An empty secret stays as it is; ``forget-NAME`` takes it away.

        Raises:
            ValueError: if a value cannot be one.
        """
        known = self.values()
        for name, setting in NAMES.items():
            value = given.get(name, "").strip()
            if len(value) > MAX_VALUE or any(c in value for c in "\r\n\0"):
                raise ValueError(setting.label)
            if value:
                if setting.choices and value not in dict(setting.choices):
                    raise ValueError(setting.label)
                known[name] = value
            elif not setting.secret or given.get(f"forget-{name}") == "on":
                known.pop(name, None)
        lines = [f'{name}="{value}"' for name, value in sorted(known.items())]
        write_private(self.path, "\n".join(["# Prohori: keys and addresses", *lines, ""]))
