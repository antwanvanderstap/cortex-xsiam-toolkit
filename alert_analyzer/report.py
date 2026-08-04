"""Render an `AnalysisResult` as text a human reads, or JSON a script consumes.

The text layout answers questions in the order they get asked: what did I open,
what stands out, what are the columns, how do the values distribute, when did it
happen. Bars are proportional to the largest value in their own section, so they
compare within a breakdown and never across one.
"""

from __future__ import annotations

import json
from typing import Any

import pandas as pd

from .analyze import AnalysisResult, Breakdown
from .loader import LoadResult

WIDTH = 88
BAR_WIDTH = 24
_BLOCK = "█"


def _rule(title: str) -> str:
    return f"\n{title}\n{'─' * min(WIDTH, max(len(title), 40))}"


def _bar(value: float, largest: float) -> str:
    if largest <= 0:
        return ""
    filled = int(round(BAR_WIDTH * value / largest))
    return _BLOCK * max(filled, 1 if value > 0 else 0)


def _truncate(text: object, limit: int) -> str:
    s = str(text)
    return s if len(s) <= limit else s[: limit - 1] + "…"


def _format_breakdown(bd: Breakdown, top: int) -> list[str]:
    shown = bd.counts.head(top)
    largest = float(shown.iloc[0]) if len(shown) else 0.0
    header = f"{bd.column}  —  {bd.distinct:,} distinct in {bd.total_rows:,} populated rows"
    if bd.exploded:
        # Percentages are of tags, not rows, once a row can carry two values —
        # say so, otherwise the column reads as summing to more than 100%.
        header += f" ({bd.total_values:,} tags; multi-value cells split)"
    lines = [_rule(header)]
    denominator = float(bd.total_values) or 1.0
    for value, count in shown.items():
        pct = 100 * count / denominator
        lines.append(
            f"  {_truncate(value, 44):<44} {int(count):>8,}  {pct:>5.1f}%  {_bar(count, largest)}"
        )
    remainder = bd.distinct - len(shown)
    if remainder > 0:
        rest = int(bd.counts.iloc[top:].sum())
        lines.append(
            f"  {f'… {remainder:,} more values':<44} {rest:>8,}  {100 * rest / denominator:>5.1f}%"
        )
    return lines


def _format_numerics(result: AnalysisResult) -> list[str]:
    if not result.numerics:
        return []
    lines = [_rule("Measures")]
    lines.append(
        f"  {'column':<30} {'count':>8} {'sum':>12} {'mean':>10} "
        f"{'median':>10} {'min':>10} {'max':>10}"
    )
    for n in result.numerics:
        lines.append(
            f"  {_truncate(n.column, 30):<30} {n.count:>8,} {n.total:>12,.0f} "
            f"{n.mean:>10,.1f} {n.median:>10,.1f} {n.minimum:>10,.0f} {n.maximum:>10,.0f}"
        )
    return lines


def _format_time(result: AnalysisResult) -> list[str]:
    time = result.time
    if time is None:
        return []
    lines = [_rule(f"Time — {time.column}")]
    lines.append(f"  first        : {time.first}")
    lines.append(f"  last         : {time.last}")
    lines.append(f"  span         : {time.span_days:,.2f} days over {len(time.per_day):,} day(s)")
    lines.append(
        f"  busiest day  : {pd.Timestamp(time.busiest_day).date()} "
        f"({time.busiest_day_count:,} rows; median {time.median_daily:,.0f}/day)"
    )

    daily = time.per_day
    if len(daily) > 1:
        lines.append("")
        lines.append("  rows per day")
        largest = float(daily.max())
        # A long export would print a page of days; the ends are what matter.
        window = daily if len(daily) <= 21 else pd.concat([daily.head(10), daily.tail(10)])
        for i, (day, count) in enumerate(window.items()):
            if len(daily) > 21 and i == 10:
                lines.append(f"  {'…':<12} {'':>8} {len(daily) - 20} day(s) omitted")
            lines.append(
                f"  {pd.Timestamp(day).date()!s:<12} {int(count):>8,}  {_bar(count, largest)}"
            )

    hourly = time.per_hour
    if int(hourly.sum()) > 0:
        lines.append("")
        lines.append("  rows per hour of day (local to the export's timestamps)")
        largest = float(hourly.max())
        for hour, count in hourly.items():
            lines.append(f"  {int(hour):02d}:00        {int(count):>8,}  {_bar(count, largest)}")
    return lines


def _format_columns(result: AnalysisResult) -> list[str]:
    lines = [_rule(f"Columns — {result.columns}")]
    lines.append(f"  {'column':<30} {'type':<16} {'fill':>6} {'unique':>8}  most common")
    for p in result.profiles:
        role = f" [{p.role}]" if p.role else ""
        name = _truncate(p.name + role, 30)
        top = "—" if p.top_value is None else f"{_truncate(p.top_value, 22)} ({p.top_count:,})"
        lines.append(
            f"  {name:<30} {_truncate(p.dtype, 16):<16} "
            f"{100 - p.null_pct:>5.0f}% {p.unique:>8,}  {top}"
        )
    return lines


def _format_groupings(result: AnalysisResult) -> list[str]:
    lines: list[str] = []
    for title, frame in result.groupings.items():
        lines.append(_rule(f"Grouping — {title}"))
        if frame.empty:
            lines.append("  (no rows)")
            continue
        keys = [c for c in frame.columns if c not in {"count", "pct"}]
        width = max(24, min(60, WIDTH - 24))
        lines.append(f"  {' / '.join(keys)[:width]:<{width}} {'count':>8} {'pct':>7}")
        for _, row in frame.iterrows():
            label = " / ".join(str(row[k]) for k in keys)
            lines.append(
                f"  {_truncate(label, width):<{width}} {int(row['count']):>8,} {row['pct']:>6.1f}%"
            )
    return lines


def render_text(
    result: AnalysisResult,
    load: LoadResult | None = None,
    *,
    top: int = 15,
    show_columns: bool = True,
    show_time: bool = True,
) -> str:
    """Full text report."""
    lines: list[str] = []
    if load is not None:
        lines.append(f"XSIAM alert export — {load.path.name}")
        lines.append("═" * WIDTH)
        lines.append(f"  parsed as   : {load.delimiter_name}-delimited, {load.encoding}")
        lines.append(f"  shape       : {load.rows:,} rows × {load.columns} columns")
        if load.parsed_dates:
            lines.append(f"  dates parsed: {', '.join(load.parsed_dates)}")
        if result.roles:
            recognised = ", ".join(f"{r}={c}" for r, c in sorted(result.roles.items()))
            lines.append(f"  recognised  : {recognised}")
    else:
        lines.append(f"XSIAM alert export — {result.rows:,} rows × {result.columns} columns")
        lines.append("═" * WIDTH)

    if result.observations:
        lines.append(_rule("What stands out"))
        for note in result.observations:
            lines.append(f"  • {note}")

    quality: list[str] = []
    if load is not None and load.ragged_lines:
        quality.append(
            f"{load.ragged_lines:,} line(s) do not have the same field count as the header — "
            "extra values were dropped and gaps padded, so check for an unquoted "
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
        lines.append(_rule("Data quality"))
        lines.extend(f"  • {q}" for q in quality)

    if show_columns:
        lines.extend(_format_columns(result))

    for bd in result.breakdowns:
        lines.extend(_format_breakdown(bd, top))

    lines.extend(_format_numerics(result))

    if show_time:
        lines.extend(_format_time(result))

    lines.extend(_format_groupings(result))
    lines.append("")
    return "\n".join(lines)


def _jsonable(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, pd.Timestamp):
        return value.isoformat()
    try:
        if pd.isna(value):
            return None
    except (TypeError, ValueError):  # arrays and containers — not scalars
        pass
    if hasattr(value, "item"):  # numpy scalar
        return value.item()
    return value


def render_json(result: AnalysisResult, load: LoadResult | None = None) -> str:
    """Same content as the text report, shaped for a script or a dashboard."""
    payload: dict[str, Any] = {
        "rows": result.rows,
        "columns": result.columns,
        "roles": result.roles,
        "observations": result.observations,
        "duplicate_rows": result.duplicate_rows,
        "empty_columns": result.empty_columns,
        "constant_columns": result.constant_columns,
        "column_profiles": [
            {
                "name": p.name,
                "role": p.role,
                "dtype": p.dtype,
                "non_null": p.non_null,
                "null_pct": p.null_pct,
                "unique": p.unique,
                "top_value": _jsonable(p.top_value),
                "top_count": p.top_count,
            }
            for p in result.profiles
        ],
        "breakdowns": {
            bd.column: {
                "role": bd.role,
                "distinct": bd.distinct,
                "populated_rows": bd.total_rows,
                "counted_values": bd.total_values,
                "exploded": bd.exploded,
                "counts": {str(k): int(v) for k, v in bd.counts.items()},
            }
            for bd in result.breakdowns
        },
        "measures": {
            n.column: {
                "role": n.role,
                "count": n.count,
                "sum": n.total,
                "mean": n.mean,
                "median": n.median,
                "min": n.minimum,
                "max": n.maximum,
            }
            for n in result.numerics
        },
        "groupings": {
            title: frame.astype(object).where(frame.notna(), None).to_dict(orient="records")
            for title, frame in result.groupings.items()
        },
    }
    if result.time is not None:
        t = result.time
        payload["time"] = {
            "column": t.column,
            "first": t.first.isoformat(),
            "last": t.last.isoformat(),
            "span_days": t.span_days,
            "busiest_day": pd.Timestamp(t.busiest_day).date().isoformat(),
            "busiest_day_count": t.busiest_day_count,
            "median_daily": t.median_daily,
            "per_day": {pd.Timestamp(k).date().isoformat(): int(v) for k, v in t.per_day.items()},
            "per_hour": {int(k): int(v) for k, v in t.per_hour.items()},
            "per_weekday": {str(k): int(v) for k, v in t.per_weekday.items()},
        }
    if load is not None:
        payload["source"] = {
            "path": str(load.path),
            "encoding": load.encoding,
            "delimiter": load.delimiter_name,
            "renamed_columns": load.renamed,
            "parsed_dates": load.parsed_dates,
            "parsed_numeric": load.parsed_numeric,
            "ragged_lines": load.ragged_lines,
        }
    return json.dumps(payload, indent=2, default=str)
