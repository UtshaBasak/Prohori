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


class PdfLayout:
    """One document being put together: escaped text in, PDF bytes out.

    Raises:
        MissingPdfExtraError: if the ``pdf`` extra is not installed.
    """

    def __init__(self) -> None:
        check_pdf_support()
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle
        from reportlab.lib.units import mm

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

        self.body = style("body", 9, 12, spaceAfter=3)
        self.cell = style("cell", 8, 10)
        self.code = style("code", 7, 9)
        self.bullet = style("bullet", 9, 12, spaceAfter=3, leftIndent=10, bulletIndent=0)
        self.title = style("title", 16, 20, font=FONT_BOLD, spaceAfter=6)
        self.h2 = style("h2", 12, 15, font=FONT_BOLD, spaceBefore=10, spaceAfter=4)
        self.h3 = style("h3", 10, 13, font=FONT_BOLD, spaceBefore=6, spaceAfter=2)
        self.th = style("th", 8, 10, font=FONT_BOLD)
        self.page = A4
        self.mm = mm
        self.width = A4[0] - 30 * mm
        self.story: list[Any] = []

    def para(self, value: object, style: Any = None, **extra: Any) -> Any:  # noqa: ANN401
        """``value`` as a paragraph, escaped; the only way text gets into the document."""
        from reportlab.platypus import Paragraph

        return Paragraph(_text(value), style or self.body, **extra)

    def add(self, value: object) -> None:
        self.story.append(self.para(value))

    def heading(self, value: object, style: Any = None) -> None:  # noqa: ANN401
        self.story.append(self.para(value, style or self.h2))

    def bullets(self, items: list[str], *, numbered: bool = False) -> None:
        for number, item in enumerate(items, start=1):
            mark = f"{number}." if numbered else "•"
            self.story.append(self.para(item, self.bullet, bulletText=mark))

    def table(
        self,
        header: list[str],
        rows: list[list[object]],
        fractions: list[float],
        styles: list[Any] | None = None,
    ) -> None:
        """A table; a cell that is a list gets its first item as text and the rest in small
        print under it."""
        from reportlab.lib import colors
        from reportlab.platypus import Spacer, Table, TableStyle

        columns = styles or [self.cell] * len(header)

        def cell(value: object, style: Any) -> Any:  # noqa: ANN401
            if isinstance(value, list):
                return [self.para(v, self.code if n else style) for n, v in enumerate(value)]
            return self.para(value, style)

        data = [[self.para(h, self.th) for h in header]]
        data += [[cell(v, columns[i]) for i, v in enumerate(row)] for row in rows]
        widths = [self.width * f for f in fractions]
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
        self.story.append(grid)
        self.story.append(Spacer(1, 4))

    def build(self, *, title: str, footer: str) -> bytes:
        """The document; ``footer`` goes on every page, as plain text."""
        from reportlab.platypus import SimpleDocTemplate

        mm = self.mm

        def draw(canvas: Any, doc: Any) -> None:  # noqa: ANN401 - ReportLab's untyped objects
            canvas.saveState()
            canvas.setFont(FONT, 7)
            canvas.drawString(15 * mm, 10 * mm, footer)  # plain text, never markup
            canvas.drawRightString(self.page[0] - 15 * mm, 10 * mm, f"Page {doc.page}")
            canvas.restoreState()

        out = io.BytesIO()
        document = SimpleDocTemplate(
            out,
            pagesize=self.page,
            leftMargin=15 * mm,
            rightMargin=15 * mm,
            topMargin=15 * mm,
            bottomMargin=18 * mm,
            title=title,
            author="",
            subject="",
            creator=f"prohori {__version__}",
            producer=f"prohori {__version__}",
            keywords=[],
            invariant=1,  # no creation time or random document id: the same input, the same bytes
        )
        document.build(self.story, onFirstPage=draw, onLaterPages=draw)
        return out.getvalue()


def render_pdf(view: dict[str, Any]) -> bytes:
    """The report for ``view`` (from ``build_view``) as PDF bytes.

    Raises:
        MissingPdfExtraError: if the ``pdf`` extra is not installed.
    """
    doc = PdfLayout()
    from reportlab.platypus import KeepTogether

    doc.heading(view["title"], doc.title)
    doc.table(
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

    doc.heading("Summary")
    doc.add(view["summary"])
    if view["key_factors"]:
        doc.add("Main factors:")
        doc.bullets(view["key_factors"])

    doc.heading("Timeline")
    timeline = view["timeline"]
    shown = timeline[:MAX_TIMELINE_ROWS]
    doc.table(
        ["Time", "Kind", "What happened"],
        [[e["time"], e["kind"], e["description"]] for e in shown],
        [0.24, 0.1, 0.66],
    )
    if len(timeline) > len(shown):
        doc.add(
            f"{len(timeline) - len(shown):,} more timeline entries are not shown; the JSON, "
            "HTML and Markdown reports list them all."
        )

    doc.heading("Indicators")
    if not view["indicators"]:
        doc.add("No indicators.")
    for indicator in view["indicators"]:
        doc.heading(f"{indicator['type']}: {indicator['value']}", doc.h3)
        if not indicator["enrichment"]:
            doc.add("No enrichment.")
            continue
        rows: list[list[object]] = []
        for result in indicator["enrichment"]:
            data = "; ".join(f"{k}: {v}" for k, v in result["data"])
            if result["note"]:
                data += f" ({result['note']})"
            rows.append([result["provider"], result["retrieved"], data])
        doc.table(["Provider", "Retrieved", "Data"], rows, [0.18, 0.24, 0.58])

    doc.heading("Affected entities")
    doc.table(
        ["Field", "Values"],
        [[field, ", ".join(values)] for field, values in view["entities"]],
        [0.25, 0.75],
        [doc.code, doc.cell],
    )

    doc.heading("Evidence")
    for alert in view["alerts"]:
        events = ", ".join(alert["event_ids"])
        if alert["more_events"]:
            events += f" and {alert['more_events']} more"
        doc.story.append(
            KeepTogether(
                [
                    doc.para(f"{alert['rule']} {alert['title']} ({alert['severity']})", doc.h3),
                    doc.para(
                        f"{alert['first_seen']} to {alert['last_seen']}",
                        doc.bullet,
                        bulletText="•",
                    ),
                ]
            )
        )
        doc.bullets([alert["explanation"], f"Events: {events}"])

    doc.heading("ATT&CK mapping")
    doc.add(f"Enterprise ATT&CK v{view['attack_version']}.")
    doc.table(
        ["Tactic", "Techniques"],
        [[t["name"], ", ".join(t["techniques"]) or "-"] for t in view["tactics"]],
        [0.25, 0.75],
    )
    if view["unverified_tags"]:
        doc.add(
            f"Not verified against ATT&CK v{view['attack_version']}: "
            + ", ".join(view["unverified_tags"])
        )

    doc.heading("Score breakdown")
    doc.table(
        ["Points", "Reason"],
        [[points, reason] for reason, points in view["score_breakdown"]]
        + [[view["score"], "Total"]],
        [0.12, 0.88],
    )

    doc.heading("Recommended actions")
    doc.add("Prohori only recommends actions; it never changes anything itself.")
    if view["actions"]:
        doc.bullets(view["actions"], numbered=True)
    else:
        doc.add("No runbook actions for these rules.")

    doc.heading("Confidence and limitations")
    doc.add(f"Confidence: {view['confidence']}.")
    doc.bullets(view["limitations"] or ["None recorded."])

    appendix = view["appendix"]
    doc.heading("Appendix")
    doc.heading("Rules fired", doc.h3)
    doc.table(
        ["Rule", "Title", "Alerts", "Rule file SHA-256"],
        [[r["id"], r["title"], r["alerts"], r["sha256"] or "-"] for r in appendix["rules"]],
        [0.16, 0.34, 0.08, 0.42],
        [doc.cell, doc.cell, doc.cell, doc.code],
    )
    doc.heading("Inputs", doc.h3)
    if appendix["inputs"]:
        doc.table(
            ["File", "Parser", "Events", "Bytes", "SHA-256"],
            [
                [i["name"], i["parser"], i["events"], i["bytes"], i["sha256"]]
                for i in appendix["inputs"]
            ],
            [0.22, 0.12, 0.09, 0.11, 0.46],
            [doc.cell, doc.cell, doc.cell, doc.cell, doc.code],
        )
    else:
        doc.add("Not recorded.")
    doc.heading("Versions", doc.h3)
    versions = [
        f"Incident built with: {appendix['built_with']} (enrichment: {appendix['enrichment']})",
        f"Report rendered with: {appendix['rendered_with']}",
        f"ATT&CK: Enterprise v{view['attack_version']}",
    ]
    if appendix["source"]:
        source = appendix["source"]
        versions.append(f"Incident file: {source['name']}, SHA-256 {source['sha256']}")
    doc.bullets(versions)
    doc.heading("Privacy", doc.h3)
    doc.add(appendix["redaction"])

    # The id matches ^INC-[A-Za-z0-9-]+$.
    return doc.build(title=f"Incident {view['id']}", footer=f"Prohori incident report {view['id']}")
