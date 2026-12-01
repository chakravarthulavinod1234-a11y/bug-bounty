"""PDF report renderer built on reportlab platypus.

Produces a genuine multi-page document: cover page, automatic table of contents,
section headings, repeated-header ``LongTable`` tables, paragraph-wrapped prose,
code blocks, and "Page n of m" footers drawn on every page.

Robustness rules honoured here:

* every free-text value goes through ``Paragraph`` (never raw ``Table`` strings),
  so long URLs and unicode titles wrap instead of raising ``LayoutError``;
* URL/code styles use ``wordWrap='CJK'`` so unhyphenated long tokens break;
* a table never exceeds the frame width, and a cell that still cannot fit is
  truncated with an ellipsis rather than allowed to explode the layout.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Iterable, Sequence
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    KeepTogether,
    LongTable,
    NextPageTemplate,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

from reporting.generators.base import (
    SEVERITY_COLOR,
    SEVERITY_LABEL,
    SEVERITY_MEANING,
    SEVERITY_ORDER,
    SEVERITY_SLA,
)

logger = logging.getLogger(__name__)

# --------------------------------------------------------------------------- #
# Fonts: prefer a real Unicode TTF so en-dashes/quotes never raise
# --------------------------------------------------------------------------- #
_FONT_CANDIDATES = (
    ("/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
     "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf"),
    ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
     "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
    ("/usr/share/fonts/truetype/freefont/FreeSans.ttf",
     "/usr/share/fonts/truetype/freefont/FreeSansBold.ttf"),
)

BODY_FONT = "Helvetica"
BOLD_FONT = "Helvetica-Bold"


def _register_fonts() -> tuple[str, str]:
    """Register a Unicode font family once; fall back to Helvetica."""
    global BODY_FONT, BOLD_FONT
    if BODY_FONT not in {"Helvetica"} or "NexusSans" in pdfmetrics.getRegisteredFontNames():
        return BODY_FONT, BOLD_FONT
    for regular, bold in _FONT_CANDIDATES:
        try:
            if not (Path(regular).exists() and Path(bold).exists()):
                continue
            pdfmetrics.registerFont(TTFont("NexusSans", regular))
            pdfmetrics.registerFont(TTFont("NexusSans-Bold", bold))
            BODY_FONT, BOLD_FONT = "NexusSans", "NexusSans-Bold"
            return BODY_FONT, BOLD_FONT
        except Exception as exc:  # pragma: no cover - font trouble must not fail a report
            logger.warning("could not register font %s: %s", regular, exc)
    logger.info("falling back to built-in Helvetica for PDF text")
    return BODY_FONT, BOLD_FONT


# --------------------------------------------------------------------------- #
# Palette
# --------------------------------------------------------------------------- #
INK = colors.HexColor("#0b1220")
INK_SOFT = colors.HexColor("#334155")
MUTED = colors.HexColor("#64748b")
RULE = colors.HexColor("#cbd5e1")
ROW_ALT = colors.HexColor("#f7f9fc")
PANEL = colors.HexColor("#f1f5f9")
NAVY = colors.HexColor("#16243c")
ACCENT = colors.HexColor("#1d4ed8")
CODE_BG = colors.HexColor("#0f172a")
CODE_INK = colors.HexColor("#e2e8f0")


def _severity_color(severity: str) -> colors.Color:
    return colors.HexColor(SEVERITY_COLOR.get(severity, "#475569"))


# --------------------------------------------------------------------------- #
# Styles
# --------------------------------------------------------------------------- #
def _styles() -> dict[str, ParagraphStyle]:
    _register_fonts()
    base = getSampleStyleSheet()
    body = ParagraphStyle(
        "NexusBody", parent=base["BodyText"], fontName=BODY_FONT, fontSize=9,
        leading=12.6, textColor=INK_SOFT, alignment=TA_LEFT, spaceAfter=4,
    )
    return {
        "cover_kicker": ParagraphStyle(
            "CoverKicker", parent=body, fontName=BOLD_FONT, fontSize=8.5, leading=11,
            textColor=colors.HexColor("#93c5fd"), spaceAfter=3,
        ),
        "cover_title": ParagraphStyle(
            "CoverTitle", parent=body, fontName=BOLD_FONT, fontSize=27, leading=31,
            textColor=colors.white, spaceAfter=8,
        ),
        "cover_target": ParagraphStyle(
            "CoverTarget", parent=body, fontName=BODY_FONT, fontSize=12, leading=16,
            textColor=colors.HexColor("#bfdbfe"), wordWrap="CJK",
        ),
        "cover_label": ParagraphStyle(
            "CoverLabel", parent=body, fontName=BODY_FONT, fontSize=9, leading=12,
            textColor=colors.HexColor("#94a3b8"), wordWrap="CJK",
        ),
        "h1": ParagraphStyle(
            "H1", parent=body, fontName=BOLD_FONT, fontSize=15, leading=19, textColor=INK,
            spaceBefore=10, spaceAfter=5,
        ),
        "h2": ParagraphStyle(
            "H2", parent=body, fontName=BOLD_FONT, fontSize=11.5, leading=15, textColor=INK,
            spaceBefore=9, spaceAfter=3,
        ),
        "h3": ParagraphStyle(
            "H3", parent=body, fontName=BOLD_FONT, fontSize=9.2, leading=12,
            textColor=MUTED, spaceBefore=7, spaceAfter=2,
        ),
        "body": body,
        "small": ParagraphStyle("Small", parent=body, fontSize=8, leading=10.6, textColor=MUTED),
        "cell": ParagraphStyle("Cell", parent=body, fontSize=7.8, leading=10, wordWrap="CJK",
                               spaceAfter=0),
        "cell_head": ParagraphStyle(
            "CellHead", parent=body, fontName=BOLD_FONT, fontSize=7.2, leading=9.4,
            textColor=INK_SOFT, wordWrap="CJK", spaceAfter=0,
        ),
        "cell_bold": ParagraphStyle(
            "CellBold", parent=body, fontName=BOLD_FONT, fontSize=7.8, leading=10,
            wordWrap="CJK", spaceAfter=0,
        ),
        "mono_cell": ParagraphStyle(
            "MonoCell", parent=body, fontName=BODY_FONT, fontSize=7.2, leading=9.6,
            textColor=INK_SOFT, wordWrap="CJK", spaceAfter=0,
        ),
        "chip": ParagraphStyle(
            "Chip", parent=body, fontName=BOLD_FONT, fontSize=7, leading=9,
            textColor=colors.white, alignment=1,
        ),
        "code": ParagraphStyle(
            "Code", parent=body, fontName=BODY_FONT, fontSize=6.6, leading=8.6,
            textColor=CODE_INK, wordWrap="CJK", spaceAfter=0, backColor=CODE_BG,
            borderPadding=(3, 4, 3, 4),
        ),
        "toc": ParagraphStyle("Toc", parent=body, fontSize=9, leading=14, textColor=INK_SOFT),
    }


# --------------------------------------------------------------------------- #
# Table helpers
# --------------------------------------------------------------------------- #
def _p(value: Any, style: ParagraphStyle, limit: int | None = None) -> Paragraph:
    """Escape + wrap arbitrary text into a ``Paragraph`` (layout-safe)."""
    text = "" if value is None else str(value)
    if limit is not None and len(text) > limit:
        text = text[: limit - 1] + "\u2026"
    return Paragraph(escape(text), style)


_COL_WIDTH = 0.0  # set per document


def _widths(shares: Sequence[float]) -> list[float]:
    total = sum(shares) or 1.0
    return [_COL_WIDTH * share / total for share in shares]


def _data_table(
    header: Sequence[str],
    rows: Iterable[Sequence[Any]],
    shares: Sequence[float],
    styles: dict[str, ParagraphStyle],
    zebra: bool = True,
) -> LongTable | None:
    body: list[list[Any]] = [
        [_p(cell, styles["cell_head"], 90) for cell in header]
    ]
    row_count = 0
    for row in rows:
        body.append(
            [
                cell
                if isinstance(cell, Paragraph)
                else _p(cell, styles["cell"], 700)
                for cell in row
            ]
        )
        row_count += 1
    if row_count == 0:
        return None
    table = LongTable(body, colWidths=_widths(shares), repeatRows=1, hAlign="LEFT")
    commands: list[tuple[Any, ...]] = [
        ("BACKGROUND", (0, 0), (-1, 0), PANEL),
        ("LINEBELOW", (0, 0), (-1, 0), 0.8, RULE),
        ("LINEBELOW", (0, 1), (-1, -1), 0.25, colors.HexColor("#e8edf4")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 3.2),
        ("RIGHTPADDING", (0, 0), (-1, -1), 3.2),
        ("TOPPADDING", (0, 0), (-1, -1), 2.4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2.4),
    ]
    if zebra and row_count > 1:
        for index in range(2, row_count + 1, 2):
            commands.append(("BACKGROUND", (0, index), (-1, index), ROW_ALT))
    table.setStyle(TableStyle(commands))
    return table


def _severity_cell(severity: str, styles: dict[str, ParagraphStyle]) -> Paragraph:
    label = SEVERITY_LABEL.get(severity, severity.title())
    return Paragraph(
        escape(label),
        ParagraphStyle(
            f"Chip-{severity}", parent=styles["chip"], backColor=_severity_color(severity),
            borderPadding=(1.5, 2, 1.5, 2), fontSize=6.6,
        ),
    )


def _kv_table(rows: Sequence[tuple[str, Any]], styles: dict[str, ParagraphStyle]) -> Table:
    body = [
        [_p(key, styles["cell_bold"], 60), _p("-" if value in (None, "") else value, styles["cell"], 400)]
        for key, value in rows
    ]
    table = Table(body, colWidths=_widths((1, 2.2)), hAlign="LEFT")
    table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("BACKGROUND", (0, 0), (0, -1), PANEL),
                ("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.HexColor("#e8edf4")),
                ("LEFTPADDING", (0, 0), (-1, -1), 3.5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 3.5),
                ("TOPPADDING", (0, 0), (-1, -1), 2.6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2.6),
            ]
        )
    )
    return table


def _callout(
    title: str, text: str, styles: dict[str, ParagraphStyle], tone: str = "info"
) -> Table:
    accent = {"info": ACCENT, "warn": colors.HexColor("#c2410c"), "danger": colors.HexColor("#b91c1c")}[tone]
    background = {"info": colors.HexColor("#eff6ff"), "warn": colors.HexColor("#fff7ed"),
                  "danger": colors.HexColor("#fef2f2")}[tone]
    inner = [
        [_p(title, ParagraphStyle("CalloutTitle", parent=styles["cell_bold"], fontSize=8.2, textColor=accent))],
        [_p(text, styles["cell"], 3000)],
    ]
    table = Table(inner, colWidths=_widths((1,)), hAlign="LEFT")
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), background),
                ("LINEBEFORE", (0, 0), (0, -1), 3, accent),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    return table


# --------------------------------------------------------------------------- #
# Document template with page numbers
# --------------------------------------------------------------------------- #
class _ReportDoc(BaseDocTemplate):
    """Multi-template doc: a navy cover page, then a plain body with footers."""

    def __init__(self, filename: str, context: dict[str, Any], **kwargs: Any) -> None:
        super().__init__(filename, **kwargs)
        self.context = context
        self.total_pages = 0
        frame = Frame(
            self.leftMargin, self.bottomMargin, self.width, self.height, id="body",
            leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0,
        )
        cover_frame = Frame(
            self.leftMargin, self.bottomMargin, self.width, self.height, id="cover",
            leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0,
        )
        self.addPageTemplates(
            [
                PageTemplate(id="cover", frames=[cover_frame], onPage=self._draw_cover),
                PageTemplate(id="body", frames=[frame], onPage=self._draw_body),
            ]
        )

    # -- page furniture ------------------------------------------------ #
    def _draw_cover(self, canvas: Any, doc: Any) -> None:  # noqa: ARG002
        """Full-bleed navy cover.

        Cover flowables all use light text, so the panel has to cover the whole
        page: a partial band would leave labels sitting on white.
        """
        page_w, page_h = A4
        canvas.saveState()
        canvas.setFillColor(NAVY)
        canvas.rect(0, 0, page_w, page_h, stroke=0, fill=1)
        # Accent rules: a bright slim bar at the very top and a deeper footer band.
        canvas.setFillColor(ACCENT)
        canvas.rect(0, page_h - 3.2 * mm, page_w, 3.2 * mm, stroke=0, fill=1)
        canvas.setFillColor(colors.HexColor("#101b2e"))
        canvas.rect(0, 0, page_w, 26 * mm, stroke=0, fill=1)
        canvas.setFillColor(colors.HexColor("#243a5c"))
        canvas.rect(0, 26 * mm, page_w, 0.5 * mm, stroke=0, fill=1)
        canvas.restoreState()

    def _draw_body(self, canvas: Any, doc: Any) -> None:
        page_w, page_h = A4
        canvas.saveState()
        # header rule + title
        canvas.setStrokeColor(RULE)
        canvas.setLineWidth(0.4)
        canvas.line(self.leftMargin, page_h - 13 * mm, page_w - self.rightMargin, page_h - 13 * mm)
        canvas.setFont(BOLD_FONT, 7)
        canvas.setFillColor(MUTED)
        canvas.drawString(self.leftMargin, page_h - 11 * mm, "Nexus Security Scanner")
        target = self.context["target"]["url"]
        canvas.drawRightString(
            page_w - self.rightMargin, page_h - 11 * mm, _clip(target, 78)
        )
        # footer
        canvas.line(self.leftMargin, 13 * mm, page_w - self.rightMargin, 13 * mm)
        canvas.setFont(BODY_FONT, 7)
        canvas.drawString(
            self.leftMargin,
            9.5 * mm,
            f"Scan {self.context['meta']['scan_id']} - {self.context['executive_summary']['counts']['critical']} critical / "
            f"{self.context['executive_summary']['counts']['high']} high",
        )
        canvas.drawRightString(
            page_w - self.rightMargin, 9.5 * mm, f"Page {doc.page} of {self.total_pages or '?'}"
        )
        canvas.restoreState()


def _clip(text: str, limit: int) -> str:
    text = str(text or "")
    return text if len(text) <= limit else text[: limit - 1] + "\u2026"


# --------------------------------------------------------------------------- #
# Main renderer
# --------------------------------------------------------------------------- #
def render_pdf(context: dict[str, Any], path: Path) -> Path:
    """Render ``context`` into a multi-page PDF at ``path``."""
    global _COL_WIDTH
    styles = _styles()
    path.parent.mkdir(parents=True, exist_ok=True)

    margin_x = 15 * mm
    doc = _ReportDoc(
        str(path),
        context,
        pagesize=A4,
        leftMargin=margin_x,
        rightMargin=margin_x,
        topMargin=17 * mm,
        bottomMargin=17 * mm,
        title=f"Nexus Security Report - {context['target']['root_domain'] or context['target']['url']}",
        author="Nexus Security Scanner",
        subject="External attack surface and disclosure assessment",
    )
    _COL_WIDTH = doc.width

    story: list[Any] = []
    story.extend(_cover_flowables(context, styles))
    story.append(NextPageTemplate("body"))
    story.append(PageBreak())
    story.extend(_body_flowables(context, styles))

    # Pass 1: dry run to learn the page count for "Page n of m".
    try:
        import copy

        probe = _ReportDoc(
            "/dev/null", context, pagesize=A4, leftMargin=margin_x, rightMargin=margin_x,
            topMargin=17 * mm, bottomMargin=17 * mm,
        )
        probe.build(copy.deepcopy(story))
        doc.total_pages = probe.page
    except Exception as exc:  # pragma: no cover - page count is cosmetic
        logger.warning("PDF page-count pre-pass failed: %s", exc)
        doc.total_pages = 0

    doc.build(story)
    logger.info("wrote PDF report %s (%d bytes, %d pages)", path, path.stat().st_size, doc.total_pages)
    return path


# --------------------------------------------------------------------------- #
# Cover
# --------------------------------------------------------------------------- #
def _cover_flowables(context: dict[str, Any], styles: dict[str, ParagraphStyle]) -> list[Any]:
    target = context["target"]
    meta = context["meta"]
    timing = context["timing"]
    assessment = context["final_assessment"]
    counts = context["executive_summary"]["counts"]

    story: list[Any] = [Spacer(1, 16 * mm)]
    story.append(_p("NEXUS SECURITY SCANNER", styles["cover_kicker"]))
    story.append(_p("External Attack Surface", styles["cover_title"]))
    story.append(_p("& Disclosure Assessment", styles["cover_title"]))
    story.append(Spacer(1, 5 * mm))
    story.append(_p(target["url"], styles["cover_target"], 300))
    story.append(Spacer(1, 2 * mm))
    label = target["label"] or ""
    if target.get("root_domain"):
        label = f"{label}  |  root domain {target['root_domain']}"
    story.append(_p(label, styles["cover_label"], 200))
    story.append(Spacer(1, 10 * mm))

    facts = [
        ("Scan ID", meta["scan_id"]),
        ("Report date", timing["generated_at_display"]),
        ("Scan status", context["status"]["status_label"]),
        ("Duration", timing["duration_display"]),
        ("Findings", str(context["executive_summary"]["total_findings"])),
        ("Risk score", f"{assessment['risk_score']} / 100"),
        ("Risk rating", assessment["risk_rating"]),
        ("Scanner version", meta["scanner_version"]),
        ("Hosts", str(context["attack_surface"]["hosts"])),
        ("Endpoints", str(context["attack_surface"]["endpoints"])),
        ("Critical", str(counts["critical"])),
        ("High", str(counts["high"])),
    ]
    rows = [
        [_p(facts[i][0], styles["cover_kicker"]), _p(facts[i + 1][0], styles["cover_kicker"])]
        for i in range(0, len(facts) - 1, 2)
    ]
    values = [
        [
            _p(_clip(facts[i][1], 40), ParagraphStyle("CoverVal", parent=styles["cell_bold"],
                                                      fontSize=9, textColor=colors.white)),
            _p(_clip(facts[i + 1][1], 40), ParagraphStyle("CoverVal2", parent=styles["cell_bold"],
                                                          fontSize=9, textColor=colors.white)),
        ]
        for i in range(0, len(facts) - 1, 2)
    ]
    grid_body: list[list[Any]] = []
    for row, value_row in zip(rows, values):
        grid_body.append(row)
        grid_body.append(value_row)
    grid = Table(grid_body, colWidths=_widths((1, 1)), hAlign="LEFT")
    grid.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.white),
                ("LINEBELOW", (0, 0), (-1, -1), 0.3, colors.HexColor("#2b4260")),
                ("TOPPADDING", (0, 0), (-1, -1), 2.4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2.4),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ]
        )
    )
    story.append(grid)
    story.append(Spacer(1, 9 * mm))

    rating = Paragraph(
        escape(f"OVERALL RISK: {assessment['risk_rating'].upper()}"),
        ParagraphStyle(
            "Rating", parent=styles["chip"], fontSize=10, leading=14, alignment=1,
            backColor=_severity_color(
                {"Critical": "critical", "High": "high", "Medium": "medium",
                 "Low": "low", "Minimal": "informational"}[assessment["risk_rating"]]
            ),
            borderPadding=(4, 8, 4, 8),
        ),
    )
    badge = Table([[rating]], colWidths=_widths((1,)), hAlign="LEFT")
    badge.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), 0),
                               ("TOPPADDING", (0, 0), (-1, -1), 0)]))
    story.append(badge)

    story.append(Spacer(1, 12 * mm))
    story.append(
        _p(
            "Confidential. Prepared for the authorized owner of the target above. All testing was "
            "non-destructive and rate limited; no exploitation, brute force or credential use was "
            "performed. Secret values are masked throughout this document.",
            ParagraphStyle("CoverNote", parent=styles["body"], fontSize=7.6, leading=10.4,
                           textColor=colors.HexColor("#94a3b8")),
            600,
        )
    )
    return story


# --------------------------------------------------------------------------- #
# Body
# --------------------------------------------------------------------------- #
def _body_flowables(context: dict[str, Any], styles: dict[str, ParagraphStyle]) -> list[Any]:
    story: list[Any] = []
    target = context["target"]
    surface = context["attack_surface"]
    counts = context["executive_summary"]["counts"]
    total = context["executive_summary"]["total_findings"]

    toc_items = [
        "1  Executive Summary",
        "2  Target Information",
        "3  Scan Configuration",
        "4  Start, End and Duration",
        "5  Completion Status",
        "6  Phase Results",
        "7  Attack Surface Overview",
        "8  Subdomains",
        "9  Hosts",
        "10 Technology Fingerprinting",
        "11 Endpoint Inventory",
        "12 Sensitive Information",
        "13 Security Vulnerabilities",
        "14 Evidence",
        "15 Severity Classification",
        "16 Confidence Scores",
        "17 Business Impact",
        "18 Remediation Guidance",
        "19 Limitations and Unavailable Checks",
        "20 Final Security Assessment",
        "A  Appendix: DNS, API routes, JavaScript, Cloud and OSINT",
    ]
    story.append(_p("Contents", styles["h1"]))
    for item in toc_items:
        story.append(_p(item, styles["toc"]))
    story.append(Spacer(1, 4 * mm))

    # ---------------- 1 executive summary ---------------- #
    story.append(_p("1  Executive Summary", styles["h1"]))
    story.append(_p(context["executive_summary"]["narrative"], styles["body"], 4000))

    summary_rows = [
        [
            _severity_cell(sev, styles),
            _p(str(counts[sev]), styles["cell_bold"]),
            # Full sentence: reportlab wraps it, a hard slice would clip mid-word.
            _p(SEVERITY_MEANING[sev], styles["cell"]),
        ]
        for sev in SEVERITY_ORDER
    ]
    table = _data_table(
        ["Severity", "Count", "Interpretation"],
        summary_rows,
        (0.75, 0.42, 5.43),
        styles,
        zebra=False,
    )
    if table is not None:
        story.append(table)

    story.append(_p("Top risks", styles["h2"]))
    top_rows = [
        [
            _p(str(index + 1), styles["cell"]),
            _p(risk["title"], styles["cell_bold"], 220),
            _severity_cell(risk["severity"], styles),
            _p(f"{risk['confidence_pct']}%", styles["cell"]),
            _p(risk["affected_url"] or "-", styles["mono_cell"], 300),
        ]
        for index, risk in enumerate(context["executive_summary"]["top_risks"])
    ]
    table = _data_table(
        ["#", "Finding", "Severity", "Conf.", "Location"],
        top_rows,
        (0.4, 2.6, 0.85, 0.5, 2.6),
        styles,
    )
    if table is not None:
        story.append(table)
    else:
        story.append(_p("No critical or high severity risks were identified.", styles["small"]))

    category_rows = [
        [_p(category, styles["mono_cell"]), _p(str(count), styles["cell"])]
        for category, count in context["executive_summary"]["findings_by_category"].items()
    ]
    if category_rows:
        story.append(_p("Findings by category", styles["h2"]))
        table = _data_table(["Category", "Count"], category_rows, (4, 1), styles)
        if table is not None:
            story.append(table)

    # ---------------- 2 target ---------------- #
    story.append(_p("2  Target Information", styles["h1"]))
    story.append(
        _kv_table(
            [
                ("Target URL", target["url"]),
                ("Root domain", target["root_domain"] or "-"),
                ("Root host", target["root_host"] or "-"),
                ("Label", target["label"]),
                ("Authorization confirmed", "Yes" if target["authorization_confirmed"] else "No"),
                ("Approved hosts", ", ".join(target["approved_hosts"][:24]) or "-"),
                ("Third-party hosts (not scanned)", len(target["third_party_hosts"])),
                ("Rejected hosts", len(target["rejected_hosts"])),
            ],
            styles,
        )
    )
    if target["scope_rules"]:
        story.append(_p("Scope rules", styles["h2"]))
        rows = [(_pretty(key), value) for key, value in target["scope_rules"].items()]
        story.append(_kv_table(rows, styles))
    if target["safety"]:
        story.append(_p("Rules of engagement", styles["h2"]))
        for item in target["safety"]:
            story.append(_bullet(item, styles))

    # ---------------- 3 configuration ---------------- #
    story.append(_p("3  Scan Configuration", styles["h1"]))
    story.append(
        _p(
            "Effective engine settings for this run (process defaults merged with per-scan overrides).",
            styles["small"],
        )
    )
    for group in context["configuration"]["groups"]:
        story.append(_p(group["group"], styles["h2"]))
        story.append(
            _kv_table([(row["key"], row["value"]) for row in group["rows"]], styles)
        )
    if context["configuration"]["overrides"]:
        story.append(_p("Per-scan overrides", styles["h2"]))
        story.append(
            _kv_table(
                [(_pretty(key), value) for key, value in context["configuration"]["overrides"].items()],
                styles,
            )
        )

    # ---------------- 4 timing ---------------- #
    timing = context["timing"]
    story.append(_p("4  Start, End and Duration", styles["h1"]))
    story.append(
        _kv_table(
            [
                ("Created", timing["created_at_display"]),
                ("Started", timing["started_at_display"]),
                ("Finished", timing["finished_at_display"]),
                ("Duration", timing["duration_display"]),
                ("Duration (seconds)", timing["duration_seconds"]),
                ("Report generated", timing["generated_at_display"]),
                ("HTTP requests issued", context["status"]["requests_total"]),
            ],
            styles,
        )
    )

    # ---------------- 5 status ---------------- #
    status = context["status"]
    story.append(_p("5  Completion Status", styles["h1"]))
    story.append(
        _kv_table(
            [
                ("Scan status", status["status_label"]),
                ("Progress", f"{status['progress']}%"),
                ("Phases completed", f"{status['completed_phases']} / {status['total_phases']}"),
                ("Partial phases", status["partial_phases"]),
                ("Failed phases", status["failed_phases"]),
                ("Skipped / unsupported", status["skipped_phases"]),
                ("Scan error", status["error"] or "-"),
            ],
            styles,
        )
    )
    phase_rows = [
        [
            _p(str(phase["number"]), styles["cell"]),
            _p(phase["name"], styles["cell_bold"], 120),
            _p(phase["status_label"], styles["cell"]),
            _p(phase["duration_display"], styles["cell"]),
            _p(str(phase["requests_made"]), styles["cell"]),
            _p(str(phase["findings_count"]), styles["cell"]),
            _p(
                (phase["message"] or "-")
                + ("  Limitations: " + "; ".join(phase["limitations"]) if phase["limitations"] else ""),
                styles["cell"],
                500,
            ),
        ]
        for phase in context["phases"]
    ]
    table = _data_table(
        ["#", "Phase", "Status", "Time", "Req", "Find", "Message / limitations"],
        phase_rows,
        (0.35, 1.5, 0.8, 0.7, 0.4, 0.4, 3.6),
        styles,
    )
    if table is not None:
        story.append(table)

    # ---------------- 6 phase results ---------------- #
    story.append(_p("6  Phase Results", styles["h1"]))
    story.append(
        _p(
            "Each of the eleven phases with its true status and reported limitations. A phase that "
            "could not run its checks reports partial, skipped or unsupported instead of completed.",
            styles["small"],
        )
    )
    for phase in context["phases"]:
        block: list[Any] = [
            _p(f"{phase['number']}.  {phase['name']}", styles["h2"]),
            _p(
                f"Status: {phase['status_label']}   |   {phase['duration_display']}   |   "
                f"{phase['requests_made']} requests   |   {phase['findings_count']} finding(s)   |   "
                f"{phase['key']}",
                styles["small"],
            ),
            _p(phase["message"] or "The phase returned no message.", styles["body"], 1200),
        ]
        if phase["error"]:
            block.append(_callout("Phase error", phase["error"], styles, "danger"))
        if phase["limitations"]:
            block.append(_p("Limitations", styles["h3"]))
            block.extend(_bullet(item, styles) for item in phase["limitations"])
        if phase["stats_pairs"]:
            block.append(
                _kv_table([(row["key"], row["value"]) for row in phase["stats_pairs"]], styles)
            )
        block.append(Spacer(1, 1.6 * mm))
        story.append(KeepTogether(block))

    # ---------------- 7 attack surface ---------------- #
    story.append(_p("7  Attack Surface Overview", styles["h1"]))
    surface_rows = [
        ("Hosts discovered", surface["hosts"]),
        ("Live hosts (HTTP < 500)", surface["live_hosts"]),
        ("Subdomains", surface["subdomains"]),
        ("Resolved subdomains", surface["resolved_subdomains"]),
        ("DNS records", surface["dns_records"]),
        ("Endpoints", surface["endpoints"]),
        ("Parameters", surface["parameters"]),
        ("Unique parameter names", surface["unique_parameter_names"]),
        ("JavaScript files", surface["javascript_files"]),
        ("API routes", surface["api_routes"]),
        ("Technologies (unique)", surface["technologies"]),
        ("Technology instances", surface["technology_instances"]),
        ("Assets (all kinds)", surface["assets"]),
        ("Cloud references", surface["cloud_references"]),
        ("OSINT artifacts", surface["osint_artifacts"]),
        ("Admin interfaces", surface["admin_interfaces"]),
        ("Documentation endpoints", surface["documentation_endpoints"]),
        ("Debug interfaces", surface["debug_interfaces"]),
    ]
    story.append(_kv_table(surface_rows, styles))

    if context["assets"]["by_kind"]:
        story.append(_p("Assets by kind", styles["h2"]))
        table = _data_table(
            ["Kind", "Count"],
            [[_p(kind, styles["mono_cell"]), _p(str(count), styles["cell"])]
             for kind, count in context["assets"]["by_kind"].items()],
            (4, 1),
            styles,
        )
        if table is not None:
            story.append(table)

    # ---------------- 8 subdomains ---------------- #
    story.append(_p("8  Subdomains", styles["h1"]))
    table = _data_table(
        ["Subdomain", "Resolved", "IP addresses", "In scope", "Source"],
        [
            [
                _p(sub["name"], styles["mono_cell"], 200),
                _p("Yes" if sub["resolved"] else "No", styles["cell"]),
                _p(sub["ip_display"], styles["mono_cell"], 150),
                _p("Yes" if sub["in_scope"] else "No", styles["cell"]),
                _p(sub["source"] or "-", styles["cell"], 60),
            ]
            for sub in context["subdomains"]
        ],
        (2.4, 0.7, 2.0, 0.7, 1.2),
        styles,
    )
    story.append(table if table is not None
                 else _p("No subdomains were enumerated (passive enumeration may be unavailable).",
                         styles["small"]))

    # ---------------- 9 hosts ---------------- #
    story.append(_p("9  Hosts", styles["h1"]))
    table = _data_table(
        ["Hostname", "IP", "Status", "Server", "Title", "Technologies"],
        [
            [
                _p(f"{host['hostname']}{':' + str(host['port']) if host['port'] else ''}",
                   styles["mono_cell"], 120),
                _p(host["ip"] or "-", styles["mono_cell"], 60),
                _p(host["status_code"] if host["status_code"] is not None else "-", styles["cell"]),
                _p(host["server"] or "-", styles["cell"], 90),
                _p(host["title"] or "-", styles["cell"], 140),
                _p(host["technologies_display"] or "-", styles["cell"], 160),
            ]
            for host in context["hosts"]
        ],
        (1.6, 1.0, 0.55, 1.4, 2.0, 2.0),
        styles,
    )
    story.append(table if table is not None else _p("No live hosts were recorded.", styles["small"]))

    # ---------------- 10 technologies ---------------- #
    story.append(_p("10  Technology Fingerprinting", styles["h1"]))
    story.append(
        _p(
            f"{context['technologies']['total']} technology instance(s), "
            f"{context['technologies']['unique']} unique name(s), "
            f"{context['technologies']['with_version']} with a version string.",
            styles["small"],
        )
    )
    for group in context["technologies"]["groups"]:
        story.append(_p(f"{group['category_label']} ({group['count']})", styles["h2"]))
        table = _data_table(
            ["Technology", "Version", "Hosts", "Conf.", "Source"],
            [
                [
                    _p(item["name"], styles["cell_bold"], 90),
                    _p(item["version"], styles["mono_cell"], 60),
                    _p(item["hosts_display"] or "-", styles["mono_cell"], 200),
                    _p(f"{item['confidence_pct']}%", styles["cell"]),
                    _p(item["source"] or "-", styles["cell"], 40),
                ]
                for item in group["items"]
            ],
            (1.6, 0.9, 2.6, 0.55, 0.9),
            styles,
        )
        if table is not None:
            story.append(table)

    # ---------------- 11 endpoints ---------------- #
    story.append(_p("11  Endpoint Inventory", styles["h1"]))
    endpoints = context["endpoints"]
    limit = context["endpoint_table_limit"]
    note = f"{len(endpoints)} endpoint(s) discovered."
    if len(endpoints) > limit:
        note += (
            f" Showing the first {limit} rows in this PDF for readability; the JSON and CSV "
            f"exports contain all {len(endpoints)}."
        )
    story.append(_p(note, styles["small"]))
    table = _data_table(
        ["Method", "URL", "Status", "Content type", "Parameters", "Source"],
        [
            [
                _p(endpoint["method"], styles["mono_cell"]),
                _p(endpoint["url"], styles["mono_cell"], 400),
                _p(endpoint["status_code"] if endpoint["status_code"] is not None else "-",
                   styles["cell"]),
                _p(endpoint["content_type"] or "-", styles["cell"], 60),
                _p(endpoint["params_display"] or "-", styles["mono_cell"], 120),
                _p(endpoint["source"] or "-", styles["cell"], 50),
            ]
            for endpoint in endpoints[:limit]
        ],
        (0.7, 3.4, 0.55, 1.1, 1.6, 1.0),
        styles,
    )
    story.append(table if table is not None else _p("No endpoints were discovered.", styles["small"]))
    if len(endpoints) > limit:
        story.append(
            _p(f"... and {len(endpoints) - limit} more endpoint(s) available in the JSON/CSV export.",
               styles["small"])
        )

    # ---------------- 12 sensitive information ---------------- #
    sensitive = context["sensitive_information"]
    story.append(_p("12  Sensitive Information", styles["h1"]))
    story.append(
        _p("Credentials and sensitive values found in public resources. Values are masked; the raw "
           "secret is never written into a report.", styles["small"])
    )
    table = _data_table(
        ["Finding", "Kind", "Severity", "Masked value", "Location", "Conf."],
        [
            [
                _p(item["title"], styles["cell_bold"], 180),
                _p(item["kind"], styles["mono_cell"], 70),
                _severity_cell(item["severity"], styles),
                _p(item["value_masked"], styles["mono_cell"], 60),
                _p(item["location"], styles["mono_cell"], 240),
                _p(f"{item['confidence_pct']}%", styles["cell"]),
            ]
            for item in sensitive["items"]
        ],
        (2.0, 0.9, 0.8, 1.2, 2.6, 0.5),
        styles,
    )
    story.append(table if table is not None
                 else _p("No sensitive-information findings were recorded.", styles["small"]))

    # ---------------- 13 vulnerabilities ---------------- #
    story.append(PageBreak())
    story.append(_p("13  Security Vulnerabilities", styles["h1"]))
    story.append(
        _p("All findings grouped by severity, each with confidence, detection method and remediation.",
           styles["small"])
    )
    for severity, group in context["findings_by_severity"].items():
        story.append(
            _p(f"{SEVERITY_LABEL[severity]} - {len(group)} finding(s)", styles["h2"])
        )
        for finding in group:
            story.extend(_finding_flowables(finding, styles))

    # ---------------- 14 evidence ---------------- #
    story.append(PageBreak())
    story.append(_p("14  Evidence", styles["h1"]))
    story.append(
        _p("Request/response excerpts and code references backing each finding. Text is redacted "
           "and truncated; the complete evidence is stored under the scan evidence directory.",
           styles["small"])
    )
    any_evidence = False
    for finding in context["findings"]:
        if not finding["has_evidence"]:
            continue
        any_evidence = True
        story.append(
            _p(
                f"#{finding['number']}  {finding['title']}  ({finding['severity_label']}, "
                f"{finding['confidence_pct']}% confidence)",
                styles["h2"],
            )
        )
        for index, ev in enumerate(finding["evidence"], start=1):
            chunks: list[Any] = [
                _p(f"Record {index} - {ev['type']}" + (f" - {ev['path']}" if ev["path"] else ""),
                   styles["h3"])
            ]
            if ev["request"]:
                chunks.append(_p("Request", styles["small"]))
                chunks.append(_p(ev["request"], styles["code"], 1600))
            if ev["response"]:
                chunks.append(_p("Response excerpt", styles["small"]))
                chunks.append(_p(ev["response"], styles["code"], 1600))
            chunks.append(Spacer(1, 1.4 * mm))
            story.append(KeepTogether(chunks))
        if finding["evidence_total"] > len(finding["evidence"]):
            story.append(
                _p(f"Showing {len(finding['evidence'])} of {finding['evidence_total']} evidence records.",
                   styles["small"])
            )
    if not any_evidence:
        story.append(_p("No evidence records were stored for this scan.", styles["small"]))

    # ---------------- 15 severity legend ---------------- #
    story.append(PageBreak())
    story.append(_p("15  Severity Classification", styles["h1"]))
    table = _data_table(
        ["Severity", "Definition", "SLA", "Count", "Share"],
        [
            [
                _severity_cell(row["severity"], styles),
                _p(row["meaning"], styles["cell"], 400),
                _p(row["sla"], styles["cell"]),
                _p(str(row["count"]), styles["cell_bold"]),
                _p(f"{row['percent']}%", styles["cell"]),
            ]
            for row in context["severity_legend"]
        ],
        (0.8, 4.4, 0.9, 0.5, 0.6),
        styles,
        zebra=False,
    )
    if table is not None:
        story.append(table)

    # ---------------- 16 confidence ---------------- #
    story.append(_p("16  Confidence Scores", styles["h1"]))
    story.append(
        _p(
            f"Mean confidence across {total} finding(s): "
            f"{context['confidence']['average_pct']}%.  "
            + "  ".join(f"{b['label']}: {b['count']}" for b in context["confidence"]["buckets"]),
            styles["body"],
        )
    )
    table = _data_table(
        ["#", "Finding", "Severity", "Conf.", "Validation", "Detection method"],
        [
            [
                _p(str(index + 1), styles["cell"]),
                _p(item["title"], styles["cell"], 200),
                _severity_cell(item["severity"], styles),
                _p(f"{item['confidence_pct']}%", styles["cell_bold"]),
                _p(item["validation_status"].replace("_", " "), styles["cell"], 40),
                _p(item["detection_method"] or "-", styles["cell"], 160),
            ]
            for index, item in enumerate(context["confidence"]["items"])
        ],
        (0.35, 2.6, 0.85, 0.55, 1.0, 2.0),
        styles,
    )
    story.append(table if table is not None else _p("No findings to score.", styles["small"]))

    # ---------------- 17 business impact ---------------- #
    story.append(_p("17  Business Impact", styles["h1"]))
    story.append(_callout("Aggregate impact", context["business_impact"]["aggregate"], styles))
    for item in context["business_impact"]["items"]:
        story.append(_p(item["title"], styles["h2"]))
        story.append(
            _p(
                f"{item['severity_label']}"
                + (f" - CVSS {item['cvss_score']}" if item["cvss_score"] is not None else "")
                + (f" - {', '.join(item['cwe'])}" if item["cwe"] else ""),
                styles["small"],
            )
        )
        story.append(_p(item["impact"], styles["body"], 1600))
        if item["attack_scenario"]:
            story.append(_p("Attack scenario: " + item["attack_scenario"], styles["body"], 1600))

    # ---------------- 18 remediation ---------------- #
    story.append(_p("18  Remediation Guidance", styles["h1"]))
    table = _data_table(
        ["#", "Finding", "Severity", "SLA", "Remediation"],
        [
            [
                _p(str(index + 1), styles["cell"]),
                _p(item["title"], styles["cell_bold"], 160),
                _severity_cell(item["severity"], styles),
                _p(item["sla"], styles["cell"]),
                _p(item["remediation"], styles["cell"], 900),
            ]
            for index, item in enumerate(context["remediation"]["items"])
        ],
        (0.35, 1.9, 0.8, 0.8, 4.1),
        styles,
    )
    story.append(table if table is not None else _p("No remediation items.", styles["small"]))

    # ---------------- 19 limitations ---------------- #
    story.append(_p("19  Limitations and Unavailable Checks", styles["h1"]))
    if context["limitations"]["global"]:
        story.append(_p("Global limitations", styles["h2"]))
        story.extend(_bullet(item, styles) for item in context["limitations"]["global"])
    if context["limitations"]["by_phase"]:
        story.append(_p("Per-phase limitations", styles["h2"]))
        table = _data_table(
            ["Phase", "Limitation"],
            [[_p(phase_key, styles["mono_cell"], 60), _p(item, styles["cell"], 600)]
             for phase_key, items in context["limitations"]["by_phase"].items()
             for item in items],
            (1.3, 5.7),
            styles,
        )
        if table is not None:
            story.append(table)
    story.append(
        _callout(
            "Scope of assurance",
            "This assessment observes the publicly reachable surface only. Anything behind "
            "authentication, inside a private network, or reachable only through a write action "
            "was not exercised.",
            styles,
            "warn",
        )
    )

    # ---------------- 20 final assessment ---------------- #
    story.append(_p("20  Final Security Assessment", styles["h1"]))
    assessment = context["final_assessment"]
    story.append(
        _kv_table(
            [
                ("Risk score", f"{assessment['risk_score']} / 100"),
                ("Risk rating", assessment["risk_rating"]),
                ("Mean confidence", f"{context['confidence']['average_pct']}%"),
                ("Phases completed",
                 f"{status['completed_phases']} / {status['total_phases']}"),
                ("Critical / High", f"{counts['critical']} / {counts['high']}"),
            ],
            styles,
        )
    )
    story.append(_p(assessment["narrative"], styles["body"], 4000))

    if assessment["remediation_priority"]:
        story.append(_p("Remediation priority", styles["h2"]))
        table = _data_table(
            ["Priority", "Finding", "Severity", "SLA", "Location"],
            [
                [
                    _p(str(item["priority"]), styles["cell"]),
                    _p(item["title"], styles["cell_bold"], 200),
                    _severity_cell(item["severity"], styles),
                    _p(item["sla"], styles["cell"]),
                    _p(item["affected_url"] or "-", styles["mono_cell"], 240),
                ]
                for item in assessment["remediation_priority"]
            ],
            (0.6, 2.6, 0.8, 0.8, 2.2),
            styles,
        )
        if table is not None:
            story.append(table)

    story.append(_p("Prioritized next actions", styles["h2"]))
    for index, action in enumerate(assessment["next_actions"], start=1):
        story.append(
            _bullet(
                f"[{action['priority']}] {action['action']}  ({action['where']})",
                styles,
                numbered=index,
            )
        )

    # ---------------- appendix ---------------- #
    story.append(PageBreak())
    story.append(_p("A  Appendix: DNS, API Routes, JavaScript, Cloud and OSINT", styles["h1"]))

    story.append(_p("DNS records", styles["h2"]))
    table = _data_table(
        ["Name", "Type", "Value", "TTL", "Source"],
        [
            [
                _p(record["name"], styles["mono_cell"], 160),
                _p(record["type"], styles["mono_cell"]),
                _p(record["value"], styles["mono_cell"], 260),
                _p(record["ttl"] if record["ttl"] is not None else "-", styles["cell"]),
                _p(record["source"], styles["cell"], 40),
            ]
            for record in context["dns_records"]
        ],
        (1.8, 0.6, 3.2, 0.5, 0.9),
        styles,
    )
    story.append(table if table is not None
                 else _p("No DNS records were captured.", styles["small"]))

    story.append(_p(f"API routes ({len(context['api_routes'])})", styles["h2"]))
    table = _data_table(
        ["Method", "URL", "Kind", "Source"],
        [
            [
                _p(route["method"], styles["mono_cell"]),
                _p(route["url"], styles["mono_cell"], 320),
                _p(route["kind"], styles["cell"]),
                _p(route["source"] or "-", styles["cell"], 40),
            ]
            for route in context["api_routes"][:200]
        ],
        (0.7, 4.4, 0.8, 1.1),
        styles,
    )
    story.append(table if table is not None
                 else _p("No API routes were extracted.", styles["small"]))
    if len(context["api_routes"]) > 200:
        story.append(_p(f"... and {len(context['api_routes']) - 200} more (see JSON/CSV).",
                        styles["small"]))

    js_files = context["javascript"]["files"]
    story.append(
        _p(f"JavaScript files ({context['javascript']['count']}, "
           f"{context['javascript']['total_bytes']} bytes)", styles["h2"])
    )
    table = _data_table(
        ["URL", "Size", "SHA-256", "Source"],
        [
            [
                _p(js["url"], styles["mono_cell"], 300),
                _p(js["size_display"], styles["cell"]),
                _p(js["sha256_short"] or "-", styles["mono_cell"], 40),
                _p(js["source"] or "-", styles["cell"], 40),
            ]
            for js in js_files[:200]
        ],
        (4.0, 0.7, 1.2, 1.1),
        styles,
    )
    story.append(table if table is not None
                 else _p("No JavaScript files were collected.", styles["small"]))
    if len(js_files) > 200:
        story.append(_p(f"... and {len(js_files) - 200} more (see JSON/CSV).", styles["small"]))

    story.append(_p(f"Cloud and storage references ({len(context['cloud_references'])})",
                    styles["h2"]))
    table = _data_table(
        ["Kind", "Value", "Source"],
        [
            [
                _p(asset["kind"], styles["mono_cell"]),
                _p(asset["value"], styles["mono_cell"], 300),
                _p(asset["source"] or "-", styles["cell"], 40),
            ]
            for asset in context["cloud_references"][:150]
        ],
        (1.0, 4.5, 1.5),
        styles,
    )
    story.append(table if table is not None
                 else _p("No cloud references were discovered.", styles["small"]))

    story.append(_p(f"OSINT artifacts ({len(context['osint_artifacts'])})", styles["h2"]))
    table = _data_table(
        ["Kind", "Value", "Source"],
        [
            [
                _p(asset["kind"], styles["mono_cell"]),
                _p(asset["value"], styles["mono_cell"], 300),
                _p(asset["source"] or "-", styles["cell"], 40),
            ]
            for asset in context["osint_artifacts"][:150]
        ],
        (1.0, 4.5, 1.5),
        styles,
    )
    story.append(table if table is not None
                 else _p("No OSINT artifacts were recorded.", styles["small"]))

    if context["reports"]:
        story.append(_p("Previously generated reports", styles["h2"]))
        table = _data_table(
            ["Format", "Filename", "Size", "Created"],
            [
                [
                    _p(report["format"], styles["mono_cell"]),
                    _p(report["filename"], styles["mono_cell"], 120),
                    _p(f"{report['size_bytes']} B", styles["cell"]),
                    _p(str(report["created_at"]), styles["cell"]),
                ]
                for report in context["reports"]
            ],
            (0.8, 3.4, 0.9, 1.9),
            styles,
        )
        if table is not None:
            story.append(table)

    return story


def _finding_flowables(finding: dict[str, Any], styles: dict[str, ParagraphStyle]) -> list[Any]:
    block: list[Any] = [
        _p(
            f"#{finding['number']}  {finding['title']}",
            ParagraphStyle(
                f"FindingTitle{finding['number']}", parent=styles["h2"],
                borderPadding=(2, 3, 2, 3), backColor=colors.HexColor("#f1f5f9"),
            ),
            300,
        )
    ]
    meta_rows = [
        ("Severity", finding["severity_label"]),
        ("Confidence", f"{finding['confidence_pct']}%"),
        ("Category", finding["category"]),
        ("Affected URL", finding["affected_url"] or finding["affected_asset"] or "-"),
        ("Detection method", finding["detection_method"] or "-"),
        ("Validation", finding["validation_status"].replace("_", " ")),
        ("CWE / CVE", ", ".join(finding["cwe"] or finding["cve"] or []) or "-"),
        ("CVSS", finding["cvss_score"] if finding["cvss_score"] is not None else "-"),
        ("Remediation SLA", finding["sla"]),
    ]
    block.append(_kv_table(meta_rows, styles))
    if finding["description"]:
        block.append(_p("Description", styles["h3"]))
        block.append(_p(finding["description"], styles["body"], 1600))
    if finding["impact"]:
        block.append(_p("Business impact", styles["h3"]))
        block.append(_p(finding["impact"], styles["body"], 1200))
    if finding["attack_scenario"]:
        block.append(_p("Attack scenario", styles["h3"]))
        block.append(_p(finding["attack_scenario"], styles["body"], 1200))
    if finding["remediation"]:
        block.append(_p("Remediation", styles["h3"]))
        block.append(_p(finding["remediation"], styles["body"], 1200))
    block.append(Spacer(1, 2.4 * mm))
    return block


def _bullet(text: Any, styles: dict[str, ParagraphStyle], numbered: int | None = None) -> Paragraph:
    marker = f"{numbered}." if numbered is not None else "\u2022"
    style = ParagraphStyle(
        f"Bullet{numbered or 'x'}",
        parent=styles["body"],
        leftIndent=10,
        bulletIndent=0,
        spaceAfter=2,
    )
    return Paragraph(escape(str(text or "")), style, bulletText=marker)


def _pretty(key: str) -> str:
    return str(key).replace("_", " ").strip().capitalize()
