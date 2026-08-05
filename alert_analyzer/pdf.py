"""Render an `AnalysisResult` as a PDF.

Not a screenshot of the terminal output. The text report draws bars out of block
characters and pads columns with spaces because that is all a terminal offers;
a PDF has real geometry, so bars are drawn rectangles, tables paginate with
repeating headers, and long alert names wrap instead of being truncated to fit
a fixed column. The *content* is the same set of facts in the same order, so a
reader who knows the text report can follow this one.

Two deliberate additions the terminal cannot make:

* every page is stamped with the source file and a page number, because a
  printed page of counts with no provenance is not evidence of anything;
* the footer carries a sensitivity marker, since an export profile is a list of
  live hostnames and asset names and tends to get emailed.

`reportlab` is pure Python — no cairo, no pango, no headless browser — so this
adds nothing to the system-level install.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import pandas as pd
from reportlab.graphics.shapes import Drawing, Rect
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4, LETTER, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from .analyze import AnalysisResult, Breakdown
from .loader import LoadResult

PAGE_SIZES = {"a4": A4, "letter": LETTER}

# Restrained, print-safe palette. Bars are one hue so length carries the
# comparison; severity is the single exception because its ordering is the
# point of the column.
INK = colors.HexColor("#1a1a1a")
MUTED = colors.HexColor("#6b6b6b")
RULE = colors.HexColor("#d4d4d4")
BAND = colors.HexColor("#f5f5f5")
BAR = colors.HexColor("#4a6fa5")

SEVERITY_COLOURS = {
    "critical": colors.HexColor("#a4303f"),
    "high": colors.HexColor("#c8683a"),
    "medium": colors.HexColor("#c8a33a"),
    "low": colors.HexColor("#5a8ca8"),
    "informational": colors.HexColor("#8a8a8a"),
    "info": colors.HexColor("#8a8a8a"),
}

DEFAULT_FOOTER = "Contains tenant data — handle per your data-classification policy."


@dataclass
class PdfOptions:
    """Knobs the CLI exposes. Defaults produce the report you usually want."""

    page_size: str = "a4"
    landscape_mode: bool = False
    top: int = 15
    show_columns: bool = True
    show_time: bool = True
    title: str | None = None
    footer_note: str = DEFAULT_FOOTER


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle(
            "title",
            parent=base["Title"],
            fontSize=17,
            leading=21,
            textColor=INK,
            alignment=TA_LEFT,
            spaceAfter=2,
        ),
        "subtitle": ParagraphStyle(
            "subtitle",
            parent=base["Normal"],
            fontSize=9,
            leading=12,
            textColor=MUTED,
            spaceAfter=10,
        ),
        # keepWithNext stops a section heading being orphaned at the foot of a
        # page with its table overleaf.
        "h2": ParagraphStyle(
            "h2",
            parent=base["Heading2"],
            fontSize=12,
            leading=15,
            textColor=INK,
            spaceBefore=12,
            spaceAfter=5,
            keepWithNext=1,
        ),
        "body": ParagraphStyle(
            "body", parent=base["Normal"], fontSize=9, leading=12.5, textColor=INK
        ),
        "bullet": ParagraphStyle(
            "bullet",
            parent=base["Normal"],
            fontSize=9.5,
            leading=13,
            textColor=INK,
            leftIndent=10,
            bulletIndent=1,
            spaceAfter=3,
        ),
        "cell": ParagraphStyle(
            "cell", parent=base["Normal"], fontSize=8, leading=10, textColor=INK
        ),
        "cellhead": ParagraphStyle(
            "cellhead", parent=base["Normal"], fontSize=8, leading=10, textColor=MUTED
        ),
        "mono": ParagraphStyle(
            "mono", parent=base["Normal"], fontName="Courier", fontSize=8, leading=10, textColor=INK
        ),
    }


def _bar(value: float, largest: float, width: float, colour: colors.Color = BAR) -> Drawing:
    """A proportional bar as real geometry.

    Scaled against the largest value in its own section, never across sections —
    the same rule the text report follows, for the same reason: a bar that
    compares across breakdowns invites a comparison that means nothing.
    """
    height = 5.0
    drawing = Drawing(width, height)
    if largest > 0 and value > 0:
        filled = max(1.0, width * float(value) / float(largest))
        drawing.add(Rect(0, 0.5, filled, height - 1, fillColor=colour, strokeColor=None))
    return drawing


def _severity_colour(label: object) -> colors.Color:
    return SEVERITY_COLOURS.get(str(label).strip().lower(), BAR)


def _table(
    rows: list[list],
    widths: list[float],
    *,
    align_right: list[int] | None = None,
    repeat_header: bool = True,
) -> Table:
    """A banded table with a header that repeats across page breaks."""
    table = Table(rows, colWidths=widths, repeatRows=1 if repeat_header else 0, hAlign="LEFT")
    style = [
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("TEXTCOLOR", (0, 0), (-1, 0), MUTED),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("LINEBELOW", (0, 0), (-1, 0), 0.6, RULE),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, BAND]),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 2.5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]
    for col in align_right or []:
        style.append(("ALIGN", (col, 0), (col, -1), "RIGHT"))
    table.setStyle(TableStyle(style))
    return table


def _fmt(value: object, limit: int = 90) -> str:
    """Escape for Paragraph and clip runaway free-text cells."""
    text = "—" if value is None else str(value)
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _page_furniture(source_name: str, footer_note: str):
    """Stamp every page with provenance, sensitivity and a page number."""

    def draw(canvas, doc):
        canvas.saveState()
        width, height = doc.pagesize
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(MUTED)
        canvas.drawString(18 * mm, height - 10 * mm, source_name)
        canvas.drawRightString(width - 18 * mm, height - 10 * mm, f"page {canvas.getPageNumber()}")
        canvas.setLineWidth(0.4)
        canvas.setStrokeColor(RULE)
        canvas.line(18 * mm, height - 12 * mm, width - 18 * mm, height - 12 * mm)
        if footer_note:
            canvas.line(18 * mm, 13 * mm, width - 18 * mm, 13 * mm)
            canvas.drawString(18 * mm, 9 * mm, footer_note)
        canvas.restoreState()

    return draw


def _header_story(result: AnalysisResult, load: LoadResult | None, st, opts: PdfOptions) -> list:
    name = load.path.name if load else "alert export"
    story = [
        Paragraph(_fmt(opts.title or f"XSIAM alert export — {name}"), st["title"]),
        Paragraph(
            f"{result.rows:,} rows &times; {result.columns} columns · "
            f"generated {datetime.now().strftime('%Y-%m-%d %H:%M')}",
            st["subtitle"],
        ),
    ]
    if load is not None:
        meta = [["parsed as", f"{load.delimiter_name}-delimited, {load.encoding}"]]
        if load.parsed_dates:
            meta.append(["dates parsed", ", ".join(load.parsed_dates)])
        if result.roles:
            meta.append(
                ["recognised", ", ".join(f"{r}={c}" for r, c in sorted(result.roles.items()))]
            )
        # The role map is the reader's key to every column name below it, so it
        # wraps to as many lines as it needs rather than being clipped.
        rows = [
            [Paragraph(k, st["cellhead"]), Paragraph(_fmt(v, 600), st["cell"])] for k, v in meta
        ]
        story.append(_table(rows, [28 * mm, 130 * mm], repeat_header=False))
    return story


def _observations_story(result: AnalysisResult, load: LoadResult | None, st) -> list:
    story: list = []
    if result.observations:
        story.append(Paragraph("What stands out", st["h2"]))
        for note in result.observations:
            story.append(Paragraph(_fmt(note, 400), st["bullet"], bulletText="•"))

    quality: list[str] = []
    if load is not None and load.ragged_lines:
        quality.append(
            f"{load.ragged_lines:,} line(s) do not have the same field count as the header — "
            f"extra values were dropped and gaps padded, so check for an unquoted "
            f"{load.delimiter_name} inside a free-text field"
        )
    if result.duplicate_rows:
        quality.append(f"{result.duplicate_rows:,} fully duplicated rows")
    if result.empty_columns:
        quality.append(
            f"{len(result.empty_columns)} always-empty column(s): "
            f"{', '.join(result.empty_columns[:8])}"
        )
    if result.constant_columns:
        quality.append(
            f"{len(result.constant_columns)} single-value column(s): "
            f"{', '.join(result.constant_columns[:8])}"
        )
    if quality:
        story.append(Paragraph("Data quality", st["h2"]))
        for note in quality:
            story.append(Paragraph(_fmt(note, 400), st["bullet"], bulletText="•"))
    return story


def _columns_story(result: AnalysisResult, st, usable: float) -> list:
    rows = [["column", "type", "fill", "unique", "most common"]]
    for p in result.profiles:
        label = p.name + (f" [{p.role}]" if p.role else "")
        top = "—" if p.top_value is None else f"{_fmt(p.top_value, 40)} ({p.top_count:,})"
        rows.append(
            [
                Paragraph(_fmt(label, 60), st["cell"]),
                Paragraph(_fmt(p.dtype, 20), st["cell"]),
                f"{100 - p.null_pct:.0f}%",
                f"{p.unique:,}",
                Paragraph(top, st["cell"]),
            ]
        )
    w = [usable * f for f in (0.28, 0.15, 0.08, 0.10, 0.39)]
    return [
        Paragraph(f"Columns — {result.columns}", st["h2"]),
        _table(rows, w, align_right=[2, 3]),
    ]


def _breakdown_story(bd: Breakdown, st, usable: float, top: int) -> list:
    shown = bd.counts.head(top)
    largest = float(shown.iloc[0]) if len(shown) else 0.0
    denominator = float(bd.total_values) or 1.0

    heading = f"{bd.column} — {bd.distinct:,} distinct in {bd.total_rows:,} populated rows"
    if bd.exploded:
        heading += f" ({bd.total_values:,} tags; multi-value cells split)"

    bar_w = usable * 0.24
    rows = [["value", "count", "share", ""]]
    use_severity = bd.role == "severity"
    for value, count in shown.items():
        pct = 100 * count / denominator
        colour = _severity_colour(value) if use_severity else BAR
        rows.append(
            [
                Paragraph(_fmt(value, 70), st["cell"]),
                f"{int(count):,}",
                f"{pct:.1f}%",
                _bar(count, largest, bar_w, colour),
            ]
        )
    remainder = bd.distinct - len(shown)
    if remainder > 0:
        rest = int(bd.counts.iloc[top:].sum())
        rows.append(
            [
                Paragraph(f"<i>… {remainder:,} more values</i>", st["cell"]),
                f"{rest:,}",
                f"{100 * rest / denominator:.1f}%",
                "",
            ]
        )
    w = [usable * 0.46, usable * 0.13, usable * 0.13, bar_w]
    return [Paragraph(_fmt(heading, 160), st["h2"]), _table(rows, w, align_right=[1, 2])]


def _numerics_story(result: AnalysisResult, st, usable: float) -> list:
    if not result.numerics:
        return []
    rows = [["column", "count", "sum", "mean", "median", "min", "max"]]
    for n in result.numerics:
        rows.append(
            [
                Paragraph(_fmt(n.column, 40), st["cell"]),
                f"{n.count:,}",
                f"{n.total:,.0f}",
                f"{n.mean:,.1f}",
                f"{n.median:,.1f}",
                f"{n.minimum:,.0f}",
                f"{n.maximum:,.0f}",
            ]
        )
    w = [usable * f for f in (0.28, 0.12, 0.14, 0.12, 0.12, 0.11, 0.11)]
    return [Paragraph("Measures", st["h2"]), _table(rows, w, align_right=list(range(1, 7)))]


def _time_story(result: AnalysisResult, st, usable: float) -> list:
    time = result.time
    if time is None:
        return []
    story = [Paragraph(f"Time — {time.column}", st["h2"])]
    facts = [
        ["first", str(time.first)],
        ["last", str(time.last)],
        ["span", f"{time.span_days:,.2f} days over {len(time.per_day):,} day(s)"],
        [
            "busiest day",
            f"{pd.Timestamp(time.busiest_day).date()} "
            f"({time.busiest_day_count:,} rows; median {time.median_daily:,.0f}/day)",
        ],
    ]
    story.append(
        _table(
            [[Paragraph(k, st["cellhead"]), Paragraph(_fmt(v, 120), st["cell"])] for k, v in facts],
            [28 * mm, 120 * mm],
            repeat_header=False,
        )
    )

    daily = time.per_day
    if len(daily) > 1:
        largest = float(daily.max())
        bar_w = usable * 0.55
        # A long export would print a page of days; the ends carry the shape.
        window = daily if len(daily) <= 21 else pd.concat([daily.head(10), daily.tail(10)])
        rows = [["day", "rows", ""]]
        for i, (day, count) in enumerate(window.items()):
            if len(daily) > 21 and i == 10:
                rows.append(
                    [Paragraph(f"<i>… {len(daily) - 20} day(s) omitted</i>", st["cell"]), "", ""]
                )
            rows.append(
                [str(pd.Timestamp(day).date()), f"{int(count):,}", _bar(count, largest, bar_w)]
            )
        story.append(Spacer(1, 4))
        story.append(Paragraph("Rows per day", st["body"]))
        story.append(_table(rows, [usable * 0.20, usable * 0.13, bar_w], align_right=[1]))

    hourly = time.per_hour
    if int(hourly.sum()) > 0:
        largest = float(hourly.max())
        bar_w = usable * 0.55
        rows = [["hour", "rows", ""]]
        for hour, count in hourly.items():
            rows.append([f"{int(hour):02d}:00", f"{int(count):,}", _bar(count, largest, bar_w)])
        story.append(Spacer(1, 6))
        story.append(
            Paragraph("Rows per hour of day (local to the export's timestamps)", st["body"])
        )
        story.append(_table(rows, [usable * 0.20, usable * 0.13, bar_w], align_right=[1]))
    return story


def _groupings_story(result: AnalysisResult, st, usable: float) -> list:
    story: list = []
    for title, frame in result.groupings.items():
        story.append(Paragraph(f"Grouping — {_fmt(title, 120)}", st["h2"]))
        if frame.empty:
            story.append(Paragraph("(no rows)", st["body"]))
            continue
        keys = [c for c in frame.columns if c not in {"count", "pct"}]
        largest = float(frame["count"].max()) if len(frame) else 0.0
        bar_w = usable * 0.22
        rows = [[" / ".join(keys), "count", "pct", ""]]
        for _, row in frame.iterrows():
            label = " / ".join(str(row[k]) for k in keys)
            rows.append(
                [
                    Paragraph(_fmt(label, 80), st["cell"]),
                    f"{int(row['count']):,}",
                    f"{row['pct']:.1f}%",
                    _bar(row["count"], largest, bar_w),
                ]
            )
        story.append(
            _table(
                [rows[0]] + rows[1:],
                [usable * 0.48, usable * 0.13, usable * 0.13, bar_w],
                align_right=[1, 2],
            )
        )
    return story


def build_story(
    result: AnalysisResult, load: LoadResult | None, opts: PdfOptions, usable: float
) -> list:
    """Assemble the flowables. Separated from `render_pdf` so it can be tested."""
    st = _styles()
    story: list = []
    story += _header_story(result, load, st, opts)
    story += _observations_story(result, load, st)
    if opts.show_columns:
        story += _columns_story(result, st, usable)
    for bd in result.breakdowns:
        story += _breakdown_story(bd, st, usable, opts.top)
    story += _numerics_story(result, st, usable)
    if opts.show_time:
        story += _time_story(result, st, usable)
    story += _groupings_story(result, st, usable)
    return story


def render_pdf(
    result: AnalysisResult,
    destination: str | Path,
    load: LoadResult | None = None,
    opts: PdfOptions | None = None,
) -> Path:
    """Write the analysis to `destination` as a PDF. Returns the path written."""
    opts = opts or PdfOptions()
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)

    pagesize = PAGE_SIZES.get(opts.page_size.lower(), A4)
    if opts.landscape_mode:
        pagesize = landscape(pagesize)

    margin = 18 * mm
    usable = pagesize[0] - 2 * margin
    source_name = load.path.name if load else "alert export"

    doc = SimpleDocTemplate(
        str(destination),
        pagesize=pagesize,
        leftMargin=margin,
        rightMargin=margin,
        topMargin=16 * mm,
        bottomMargin=18 * mm,
        title=opts.title or f"XSIAM alert export — {source_name}",
        author="cortex-xsiam-toolkit",
        subject="Offline profile of a Cortex XSIAM alert export",
    )
    furniture = _page_furniture(source_name, opts.footer_note)
    doc.build(
        build_story(result, load, opts, usable),
        onFirstPage=furniture,
        onLaterPages=furniture,
    )
    return destination


__all__ = ["PdfOptions", "render_pdf", "build_story", "PAGE_SIZES", "DEFAULT_FOOTER"]
