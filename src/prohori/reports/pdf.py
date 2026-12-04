# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Render the report view model as a PDF with ReportLab (the ``pdf`` extra).

The PDF shows the same sections as the Markdown and HTML reports, from the same view model
(:func:`prohori.reports.render.build_view`), so redaction and the fail-closed check apply
unchanged.

ReportLab paragraphs are a markup language: ``<img src=...>`` would read a file or a URL into the
document, ``<a href>`` would make a link and ``<font>`` would change the layout. Every value is
therefore XML-escaped before it reaches a paragraph (:func:`_text`), and nothing else is ever
passed as markup. Text is shaped with HarfBuzz, so Bangla conjuncts and vowel signs are drawn
correctly, in one bundled font (Hind Siliguri, SIL Open Font License 1.1) that covers Latin and
Bengali; each paragraph uses one font, since a font change inside a shaped paragraph breaks
shaping. The output is reproducible: no creation time or random document id.
"""

import io
from importlib import resources
from typing import Any
from xml.sax.saxutils import escape

from prohori.version import __version__

#: Timeline rows shown in the PDF; the rest are counted (the other formats list them all).
MAX_TIMELINE_ROWS = 1000

FONT = "ProhoriSans"
FONT_BOLD = "ProhoriSans-Bold"
_FONT_FILES = {FONT: "HindSiliguri-Regular.ttf", FONT_BOLD: "HindSiliguri-Bold.ttf"}


class MissingPdfExtraError(ImportError):
    """The ``pdf`` extra (ReportLab with HarfBuzz shaping) is not installed."""

    def __init__(self) -> None:
        super().__init__(
            "PDF reports need the 'pdf' extra: pip install 'prohori[pdf]' (or uv sync --extra pdf)"
        )


def check_pdf_support() -> None:
    """Raise :class:`MissingPdfExtraError` unless ReportLab and uharfbuzz can be imported."""
    try:
        import reportlab  # noqa: F401
        import uharfbuzz  # type: ignore[import-untyped]  # noqa: F401
    except ImportError as exc:
        raise MissingPdfExtraError from exc


def _register_fonts() -> None:
    from reportlab.lib.fonts import addMapping
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont

    registered = set(pdfmetrics.getRegisteredFontNames())
    folder = resources.files("prohori.reports") / "fonts"
    for name, filename in _FONT_FILES.items():
        if name not in registered:
            with resources.as_file(folder / filename) as path:
                pdfmetrics.registerFont(TTFont(name, str(path)))
    addMapping(FONT, 0, 0, FONT)
    addMapping(FONT, 1, 0, FONT_BOLD)


def _text(value: object) -> str:
    """A value as paragraph text: escaped, so it is never read as markup."""
    return escape(str(value), {'"': "&quot;"})


def render_pdf(view: dict[str, Any]) -> bytes:
    """The report for ``view`` (from ``build_view``) as PDF bytes.

    Raises:
        MissingPdfExtraError: if the ``pdf`` extra is not installed.
    """
    check_pdf_support()
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        Flowable,
        KeepTogether,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    _register_fonts()

    def style(name: str, size: float, leading: float, *, font: str = FONT, **extra: Any) -> Any:  # noqa: ANN401
        # One font per paragraph, shaped with HarfBuzz; long tokens are split, never overflow.
        return ParagraphStyle(
            name,
            fontName=font,
            fontSize=size,
            leading=leading,
            shaping=1,
            splitLongWords=1,
            bulletFontName=font,
            **extra,
        )

    body = style("body", 9, 12, spaceAfter=3)
    cell = style("cell", 8, 10)
    code = style("code", 7, 9)
    bullet = style("bullet", 9, 12, spaceAfter=3, leftIndent=10, bulletIndent=0)
    title = style("title", 16, 20, font=FONT_BOLD, spaceAfter=6)
    h2 = style("h2", 12, 15, font=FONT_BOLD, spaceBefore=10, spaceAfter=4)
    h3 = style("h3", 10, 13, font=FONT_BOLD, spaceBefore=6, spaceAfter=2)
    th = style("th", 8, 10, font=FONT_BOLD)

    width = A4[0] - 30 * mm
    story: list[Flowable] = []

    def para(value: object, style: ParagraphStyle = body) -> Paragraph:
        return Paragraph(_text(value), style)

    def heading(value: object, style: ParagraphStyle = h2) -> None:
        story.append(para(value, style))

    def bullets(items: list[str], *, numbered: bool = False) -> None:
        for number, item in enumerate(items, start=1):
            mark = f"{number}." if numbered else "•"
            story.append(Paragraph(_text(item), bullet, bulletText=mark))

    def table(
        header: list[str],
        rows: list[list[object]],
        fractions: list[float],
        styles: list[ParagraphStyle] | None = None,
    ) -> None:
        styles = styles or [cell] * len(header)
        data = [[Paragraph(_text(h), th) for h in header]]
        data += [[Paragraph(_text(v), styles[i]) for i, v in enumerate(row)] for row in rows]
        widths = [width * f for f in fractions]
        grid = Table(data, colWidths=widths, repeatRows=1, splitInRow=1, hAlign="LEFT")
        grid.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8ecef")),
                    ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#b0b8bf")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 2),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
                ]
            )
        )
        story.append(grid)
        story.append(Spacer(1, 4))

    story.append(para(view["title"], title))
    table(
        ["Field", "Value"],
        [
            ["Incident", view["id"]],
            ["Status", view["status"]],
            ["Severity", f"{view['severity']} (score {view['score']})"],
            ["Confidence", view["confidence"]],
            ["First seen", view["first_seen"]],
            ["Last seen", view["last_seen"]],
        ],
        [0.25, 0.75],
    )

    heading("Summary")
    story.append(para(view["summary"]))
    if view["key_factors"]:
        story.append(para("Main factors:"))
        bullets(view["key_factors"])

    heading("Timeline")
    timeline = view["timeline"]
    shown = timeline[:MAX_TIMELINE_ROWS]
    table(
        ["Time", "Kind", "What happened"],
        [[e["time"], e["kind"], e["description"]] for e in shown],
        [0.24, 0.1, 0.66],
    )
    if len(timeline) > len(shown):
        story.append(
            para(
                f"{len(timeline) - len(shown):,} more timeline entries are not shown; the JSON, "
                "HTML and Markdown reports list them all."
            )
        )

    heading("Indicators")
    if not view["indicators"]:
        story.append(para("No indicators."))
    for indicator in view["indicators"]:
        heading(f"{indicator['type']}: {indicator['value']}", h3)
        if not indicator["enrichment"]:
            story.append(para("No enrichment."))
            continue
        rows: list[list[object]] = []
        for result in indicator["enrichment"]:
            data = "; ".join(f"{k}: {v}" for k, v in result["data"])
            if result["note"]:
                data += f" ({result['note']})"
            rows.append([result["provider"], result["retrieved"], data])
        table(["Provider", "Retrieved", "Data"], rows, [0.18, 0.24, 0.58])

    heading("Affected entities")
    table(
        ["Field", "Values"],
        [[field, ", ".join(values)] for field, values in view["entities"]],
        [0.25, 0.75],
        [code, cell],
    )

    heading("Evidence")
    for alert in view["alerts"]:
        events = ", ".join(alert["event_ids"])
        if alert["more_events"]:
            events += f" and {alert['more_events']} more"
        story.append(
            KeepTogether(
                [
                    para(f"{alert['rule']} {alert['title']} ({alert['severity']})", h3),
                    Paragraph(
                        _text(f"{alert['first_seen']} to {alert['last_seen']}"),
                        bullet,
                        bulletText="•",
                    ),
                ]
            )
        )
        bullets([alert["explanation"], f"Events: {events}"])

    heading("ATT&CK mapping")
    story.append(para(f"Enterprise ATT&CK v{view['attack_version']}."))
    table(
        ["Tactic", "Techniques"],
        [[t["name"], ", ".join(t["techniques"]) or "-"] for t in view["tactics"]],
        [0.25, 0.75],
    )
    if view["unverified_tags"]:
        story.append(
            para(
                f"Not verified against ATT&CK v{view['attack_version']}: "
                + ", ".join(view["unverified_tags"])
            )
        )

    heading("Score breakdown")
    table(
        ["Points", "Reason"],
        [[points, reason] for reason, points in view["score_breakdown"]]
        + [[view["score"], "Total"]],
        [0.12, 0.88],
    )

    heading("Recommended actions")
    story.append(para("Prohori only recommends actions; it never changes anything itself."))
    if view["actions"]:
        bullets(view["actions"], numbered=True)
    else:
        story.append(para("No runbook actions for these rules."))

    heading("Confidence and limitations")
    story.append(para(f"Confidence: {view['confidence']}."))
    bullets(view["limitations"] or ["None recorded."])

    appendix = view["appendix"]
    heading("Appendix")
    heading("Rules fired", h3)
    table(
        ["Rule", "Title", "Alerts", "Rule file SHA-256"],
        [[r["id"], r["title"], r["alerts"], r["sha256"] or "-"] for r in appendix["rules"]],
        [0.16, 0.34, 0.08, 0.42],
        [cell, cell, cell, code],
    )
    heading("Inputs", h3)
    if appendix["inputs"]:
        table(
            ["File", "Parser", "Events", "Bytes", "SHA-256"],
            [
                [i["name"], i["parser"], i["events"], i["bytes"], i["sha256"]]
                for i in appendix["inputs"]
            ],
            [0.22, 0.12, 0.09, 0.11, 0.46],
            [cell, cell, cell, cell, code],
        )
    else:
        story.append(para("Not recorded."))
    heading("Versions", h3)
    versions = [
        f"Incident built with: {appendix['built_with']} (enrichment: {appendix['enrichment']})",
        f"Report rendered with: {appendix['rendered_with']}",
        f"ATT&CK: Enterprise v{view['attack_version']}",
    ]
    if appendix["source"]:
        source = appendix["source"]
        versions.append(f"Incident file: {source['name']}, SHA-256 {source['sha256']}")
    bullets(versions)
    heading("Privacy", h3)
    story.append(para(appendix["redaction"]))

    incident_id = str(view["id"])

    def footer(canvas: Any, doc: Any) -> None:  # noqa: ANN401 - ReportLab's untyped objects
        canvas.saveState()
        canvas.setFont(FONT, 7)
        # drawString is plain text, never markup; the id matches ^INC-[A-Za-z0-9-]+$.
        canvas.drawString(15 * mm, 10 * mm, f"Prohori incident report {incident_id}")
        canvas.drawRightString(A4[0] - 15 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    out = io.BytesIO()
    document = SimpleDocTemplate(
        out,
        pagesize=A4,
        leftMargin=15 * mm,
        rightMargin=15 * mm,
        topMargin=15 * mm,
        bottomMargin=18 * mm,
        title=f"Incident {incident_id}",
        author="",
        subject="",
        creator=f"prohori {__version__}",
        producer=f"prohori {__version__}",
        keywords=[],
        invariant=1,  # no creation time or random document id: the same input, the same bytes
    )
    document.build(story, onFirstPage=footer, onLaterPages=footer)
    return out.getvalue()
