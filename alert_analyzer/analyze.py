"""Turn a loaded export into the facts an analyst would ask for first.

Three layers, deliberately separate:

* **Profile** — what the columns are: type, fill rate, cardinality. Structural,
  says nothing about security.
* **Breakdowns** — counts per value for the dimensions worth counting, plus any
  cross-tabs asked for. This is the "grouping and counts of types" layer.
* **Observations** — the few statements worth reading out loud: which alert
  names dominate the queue, whether volume is concentrated on one host, whether
  a day spikes. Each is derived from the layers above, and each is phrased as a
  measurement, not a recommendation — the analyser does not know your tenant.

Nothing here prints. `report.py` renders, `cli.py` drives.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

import pandas as pd

from .schema import (
    DEFAULT_DIMENSIONS,
    IDENTIFIER_ROLES,
    MULTIVALUE_ROLES,
    resolve_roles,
)

# A column with more distinct values than this is an identifier or free text,
# not a dimension — counting it produces a list as long as the file.
MAX_DIMENSION_CARDINALITY = 200

# Below this share of distinct-to-total, a column is repetitive enough to group
# by even if its absolute cardinality is high (e.g. 500 hostnames in 50k rows).
DIMENSION_UNIQUE_RATIO = 0.30

# Few enough distinct values to be worth counting whatever the ratio says. The
# ratio test alone rejects everything in a short export — in 5 rows, a perfectly
# good 3-value status column is 60% distinct.
SMALL_DIMENSION_CARDINALITY = 20

_MULTIVALUE_SPLIT = re.compile(r"\s*[,;|]\s*")


@dataclass
class ColumnProfile:
    name: str
    dtype: str
    non_null: int
    null_pct: float
    unique: int
    top_value: object | None
    top_count: int
    role: str | None = None


@dataclass
class Breakdown:
    """Counts per distinct value of one column."""

    column: str
    role: str | None
    total_rows: int  # rows where the column has a value
    distinct: int
    counts: pd.Series  # value -> count, descending
    exploded: bool = False  # cells were split on , ; | before counting

    @property
    def total_values(self) -> int:
        """Counted occurrences. Same as `total_rows` unless cells were split."""
        return int(self.counts.sum())

    def head(self, n: int) -> pd.Series:
        return self.counts.head(n)


@dataclass
class NumericSummary:
    """Distribution of a numeric column — counting its values would be noise."""

    column: str
    role: str | None
    count: int
    total: float
    mean: float
    median: float
    minimum: float
    maximum: float


@dataclass
class TimeProfile:
    column: str
    first: pd.Timestamp
    last: pd.Timestamp
    span_days: float
    per_day: pd.Series
    per_hour: pd.Series
    per_weekday: pd.Series
    busiest_day: object
    busiest_day_count: int
    median_daily: float


@dataclass
class AnalysisResult:
    rows: int
    columns: int
    roles: dict[str, str]
    profiles: list[ColumnProfile]
    breakdowns: list[Breakdown]
    numerics: list[NumericSummary]
    time: TimeProfile | None
    groupings: dict[str, pd.DataFrame] = field(default_factory=dict)
    observations: list[str] = field(default_factory=list)
    duplicate_rows: int = 0
    empty_columns: list[str] = field(default_factory=list)
    constant_columns: list[str] = field(default_factory=list)


def _explode_multivalue(series: pd.Series) -> pd.Series:
    """Split comma/semicolon/pipe-joined cells into one row per value."""
    return (
        series.dropna()
        .astype("string")
        .str.strip("[]")
        .str.split(_MULTIVALUE_SPLIT)
        .explode()
        .str.strip()
        .replace("", None)
        .dropna()
    )


def profile_columns(df: pd.DataFrame, roles: dict[str, str]) -> list[ColumnProfile]:
    """One row of structural facts per column."""
    by_column = {col: role for role, col in roles.items()}
    profiles: list[ColumnProfile] = []
    total = len(df)
    for col in df.columns:
        series = df[col]
        non_null = int(series.notna().sum())
        counts = series.value_counts(dropna=True)
        profiles.append(
            ColumnProfile(
                name=col,
                dtype=str(series.dtype),
                non_null=non_null,
                null_pct=0.0 if not total else round(100 * (total - non_null) / total, 1),
                unique=int(counts.size),
                top_value=counts.index[0] if counts.size else None,
                top_count=int(counts.iloc[0]) if counts.size else 0,
                role=by_column.get(col),
            )
        )
    return profiles


def candidate_dimensions(df: pd.DataFrame, roles: dict[str, str]) -> list[str]:
    """Columns worth counting values of, in report order.

    Known roles come first and in the order they matter operationally; anything
    else that looks categorical follows, so a tenant-specific column the alias
    map has never heard of still gets broken down.
    """
    by_column = {col: role for role, col in roles.items()}
    ordered: list[str] = []
    for role in DEFAULT_DIMENSIONS:
        col = roles.get(role)
        if col and col in df.columns and df[col].notna().any():
            ordered.append(col)

    total = len(df)
    for col in df.columns:
        if col in ordered or by_column.get(col) in IDENTIFIER_ROLES:
            continue
        series = df[col]
        if pd.api.types.is_datetime64_any_dtype(series) or not series.notna().any():
            continue
        # Measures get a distribution, not a value count — "11 appeared 13
        # times" tells you nothing about an event-count column. Booleans are
        # numeric to pandas but are genuinely categorical, so they stay.
        if pd.api.types.is_numeric_dtype(series) and not pd.api.types.is_bool_dtype(series):
            continue
        unique = series.nunique(dropna=True)
        if unique <= 1:
            continue  # constant — reported separately, no breakdown value
        ratio = unique / total if total else 1.0
        if unique <= SMALL_DIMENSION_CARDINALITY or (
            unique <= MAX_DIMENSION_CARDINALITY and ratio <= DIMENSION_UNIQUE_RATIO
        ):
            ordered.append(col)
    return ordered


def build_breakdown(df: pd.DataFrame, column: str, role: str | None = None) -> Breakdown:
    """Value counts for one column, exploding multi-valued cells where relevant."""
    exploded = role in MULTIVALUE_ROLES
    series = _explode_multivalue(df[column]) if exploded else df[column].dropna()
    counts = series.value_counts(dropna=True)
    # Categoricals keep unused levels in value_counts; drop the zeroes so the
    # report shows what is in the file, not what the scale allows.
    counts = counts[counts > 0].sort_values(ascending=False)
    return Breakdown(
        column=column,
        role=role,
        total_rows=int(df[column].notna().sum()),
        distinct=int(counts.size),
        counts=counts,
        exploded=exploded,
    )


def summarise_numerics(df: pd.DataFrame, roles: dict[str, str]) -> list[NumericSummary]:
    """Min/median/max/total for each measure column."""
    by_column = {col: role for role, col in roles.items()}
    summaries: list[NumericSummary] = []
    for col in df.columns:
        series = df[col]
        if not pd.api.types.is_numeric_dtype(series) or pd.api.types.is_bool_dtype(series):
            continue
        if by_column.get(col) in IDENTIFIER_ROLES:
            continue
        values = series.dropna()
        if values.empty:
            continue
        summaries.append(
            NumericSummary(
                column=col,
                role=by_column.get(col),
                count=int(values.size),
                total=float(values.sum()),
                mean=float(values.mean()),
                median=float(values.median()),
                minimum=float(values.min()),
                maximum=float(values.max()),
            )
        )
    return summaries


def build_time_profile(df: pd.DataFrame, column: str) -> TimeProfile | None:
    """Volume over time for the chosen timestamp column."""
    series = df[column].dropna()
    if series.empty or not pd.api.types.is_datetime64_any_dtype(series):
        return None
    per_day = series.dt.floor("D").value_counts().sort_index()
    per_hour = series.dt.hour.value_counts().reindex(range(24), fill_value=0).sort_index()
    per_weekday = (
        series.dt.day_name()
        .value_counts()
        .reindex(
            ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"],
            fill_value=0,
        )
    )
    first, last = series.min(), series.max()
    return TimeProfile(
        column=column,
        first=first,
        last=last,
        span_days=round((last - first).total_seconds() / 86400, 2),
        per_day=per_day,
        per_hour=per_hour,
        per_weekday=per_weekday,
        busiest_day=per_day.idxmax(),
        busiest_day_count=int(per_day.max()),
        median_daily=float(per_day.median()),
    )


def group_by(df: pd.DataFrame, columns: list[str], top: int = 20) -> pd.DataFrame:
    """Count rows per combination of `columns`, biggest group first."""
    missing = [c for c in columns if c not in df.columns]
    if missing:
        raise KeyError(f"no such column(s): {', '.join(missing)}")
    grouped = (
        df.groupby(columns, dropna=False, observed=True)
        .size()
        .reset_index(name="count")
        .sort_values("count", ascending=False)
    )
    total = len(df)
    grouped["pct"] = (100 * grouped["count"] / total).round(1) if total else 0.0
    return grouped.head(top).reset_index(drop=True)


def _observe(
    df: pd.DataFrame,
    roles: dict[str, str],
    breakdowns: list[Breakdown],
    time: TimeProfile | None,
    duplicate_rows: int,
) -> list[str]:
    """The handful of statements worth putting at the top of the report."""
    notes: list[str] = []
    total = len(df)
    if not total:
        return ["The file parsed to zero rows — check the delimiter and header line."]

    by_role = {b.role: b for b in breakdowns if b.role}

    name = by_role.get("alert_name")
    if name is not None and name.distinct > 1:
        top3 = name.counts.head(3)
        share = 100 * top3.sum() / name.total_rows
        if share >= 40:
            listed = ", ".join(f"{v!s} ({c:,})" for v, c in top3.items())
            notes.append(
                f"{len(top3)} of {name.distinct:,} alert names carry "
                f"{share:.0f}% of the volume: {listed}."
            )

    sev = by_role.get("severity")
    if sev is not None:
        high = sum(int(c) for v, c in sev.counts.items() if str(v).lower() in {"high", "critical"})
        notes.append(
            f"Severity mix: {high:,} of {sev.total_rows:,} rows "
            f"({100 * high / sev.total_rows:.0f}%) are high or critical."
        )

    for role, label in (("host", "host"), ("user", "user")):
        bd = by_role.get(role)
        if bd is None or bd.distinct < 2:
            continue
        top_value, top_count = bd.counts.index[0], int(bd.counts.iloc[0])
        share = 100 * top_count / bd.total_rows
        if share >= 25:
            notes.append(
                f"Volume is concentrated on one {label}: {top_value!s} accounts for "
                f"{top_count:,} rows ({share:.0f}% of rows with a {label})."
            )

    if time is not None and time.median_daily and len(time.per_day) >= 3:
        ratio = time.busiest_day_count / time.median_daily
        if ratio >= 2:
            day = pd.Timestamp(time.busiest_day).date()
            notes.append(
                f"{day} is a spike: {time.busiest_day_count:,} rows against a median of "
                f"{time.median_daily:,.0f}/day ({ratio:.1f}×)."
            )

    if duplicate_rows:
        notes.append(
            f"{duplicate_rows:,} fully duplicated rows ({100 * duplicate_rows / total:.1f}%) — "
            "either the export overlaps a previous one or dedup is not collapsing them."
        )

    if "alert_id" in roles:
        ids = df[roles["alert_id"]]
        repeated = int(ids.notna().sum() - ids.nunique(dropna=True))
        if repeated > 0:
            notes.append(
                f"The alert ID column repeats {repeated:,} time(s) — rows are not one-per-alert, "
                "so counts below are row counts, not distinct alerts."
            )
    return notes


def analyse(
    df: pd.DataFrame,
    *,
    roles: dict[str, str] | None = None,
    group_specs: list[list[str]] | None = None,
    group_top: int = 20,
) -> AnalysisResult:
    """Profile, break down and summarise a loaded export.

    Args:
        df: normalised frame, as produced by `loader.load_table`.
        roles: role -> column map; re-derived from the columns when omitted.
        group_specs: extra multi-column groupings to compute, e.g.
            `[["severity", "alert_name"]]`.
        group_top: rows to keep per grouping.
    """
    roles = roles if roles is not None else resolve_roles(list(df.columns))
    profiles = profile_columns(df, roles)

    breakdowns = [
        build_breakdown(df, col, {c: r for r, c in roles.items()}.get(col))
        for col in candidate_dimensions(df, roles)
    ]

    numerics = summarise_numerics(df, roles)

    time = None
    if ts := roles.get("timestamp"):
        time = build_time_profile(df, ts)

    groupings: dict[str, pd.DataFrame] = {}
    specs = list(group_specs or [])
    # A severity × name cross-tab is the one grouping worth computing unasked:
    # it is how you tell "loud but informational" from "rare and critical".
    if not specs and "severity" in roles and "alert_name" in roles:
        specs.append([roles["severity"], roles["alert_name"]])
    for spec in specs:
        groupings[" × ".join(spec)] = group_by(df, spec, top=group_top)

    duplicate_rows = int(df.duplicated().sum())
    empty = [c for c in df.columns if df[c].isna().all()]
    constant = [c for c in df.columns if c not in empty and df[c].nunique(dropna=True) == 1]

    return AnalysisResult(
        rows=len(df),
        columns=df.shape[1],
        roles=roles,
        profiles=profiles,
        breakdowns=breakdowns,
        numerics=numerics,
        time=time,
        groupings=groupings,
        observations=_observe(df, roles, breakdowns, time, duplicate_rows),
        duplicate_rows=duplicate_rows,
        empty_columns=empty,
        constant_columns=constant,
    )
