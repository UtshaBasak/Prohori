# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Produce a finished report: optional redaction, the leak check and rendering in one call."""

import os

from prohori.reports.redact import Redactor, find_leaks, incident_strings
from prohori.reports.render import RedactionNote, ReportFormat, ReportSource, render_bytes
from prohori.schema import Incident


class RedactionError(ValueError):
    """Redaction left personal values in the report; nothing should be written."""

    def __init__(self, count: int) -> None:
        super().__init__(f"{count} value(s) could not be redacted")
        self.count = count


def make_report(
    incident: Incident,
    fmt: ReportFormat,
    *,
    source: ReportSource | None = None,
    redact: bool = False,
    redact_ips: bool = False,
    key: bytes | None = None,
) -> str:
    """Render ``incident`` in a text format; see :func:`make_report_bytes`.

    Raises:
        RedactionError: if an original value would remain in the report.
        ValueError: for PDF, which is bytes.
    """
    if fmt.binary:
        raise ValueError(f"{fmt.value} reports are bytes; use make_report_bytes")
    return make_report_bytes(
        incident, fmt, source=source, redact=redact, redact_ips=redact_ips, key=key
    ).decode("utf-8")


def make_report_bytes(
    incident: Incident,
    fmt: ReportFormat,
    *,
    source: ReportSource | None = None,
    redact: bool = False,
    redact_ips: bool = False,
    key: bytes | None = None,
) -> bytes:
    """Render ``incident`` in any format; with ``redact`` or ``redact_ips``, redact it first and
    fail closed.

    ``key`` is the redaction key (a fresh random one when omitted).

    Raises:
        RedactionError: if an original value would remain in the report.
        prohori.reports.pdf.MissingPdfExtraError: for PDF without the ``pdf`` extra.
    """
    if not (redact or redact_ips):
        return render_bytes(incident, fmt, source=source)
    redactor = Redactor(key if key is not None else os.urandom(32), ips=redact_ips)
    redacted = redactor.redact(incident)
    # Every value a report shows comes from these strings. Checking them, rather than the
    # rendered output, avoids matching Prohori's own words (JSON keys, the CSS ":root", "from"
    # in the summary) against an attacker-chosen account name such as "root". It runs before
    # rendering, so nothing is drawn from a redaction that failed.
    leaks = find_leaks("\n".join(incident_strings(redacted)), redactor.replaced)
    if leaks:
        raise RedactionError(len(leaks))
    note = RedactionNote(users=True, ips=redact_ips, replaced=len(redactor.replaced))
    return render_bytes(redacted, fmt, source=source, redaction=note)
