"""Get an XSIAM export off disk and into a DataFrame that can be reasoned about.

The awkward part of this component is not the analysis, it is the file. An
export named `alerts.tsv` may be any of:

* UTF-8, UTF-8 with a BOM, or UTF-16 (Excel writes UTF-16 when you "Save As"
  a tab-delimited file on Windows, and the tenant's operator often does);
* tab-, comma-, semicolon- or pipe-delimited regardless of the extension;
* carrying quoted description fields that themselves contain tabs and newlines;
* headed with titles (`Detection Timestamp`) or raw fields (`_time`).

So: sniff the encoding, sniff the delimiter, verify the parse produced more than
one column, and only then normalise. Every parse decision is recorded on
`LoadResult` so the report can show what was assumed rather than silently
getting it wrong.
"""

from __future__ import annotations

import csv
import io
import re
import warnings
from dataclasses import dataclass, field
from pathlib import Path

import pandas as pd

from .schema import IDENTIFIER_ROLES, SEVERITY_ORDER, resolve_roles

# Ordered by how much evidence a successful decode gives us. The BOM-bearing
# codecs go first because their BOM makes them self-identifying; latin-1 is last
# because it decodes literally any byte sequence and so can never fail, which
# makes it a fallback and never a detection.
_ENCODINGS: tuple[str, ...] = ("utf-8-sig", "utf-16", "utf-8", "cp1252", "latin-1")

_DELIMITERS: tuple[str, ...] = ("\t", ",", ";", "|")

# Strings XSIAM uses for "no value". Empty and "-" are common in UI exports,
# "N/A"/"null"/"None" show up via XQL. Treated as missing so a column of them
# does not read as a populated dimension with one dominant value.
_NA_VALUES: tuple[str, ...] = ("", "-", "N/A", "n/a", "NA", "null", "NULL", "None", "(null)", "nan")


def is_textlike(series: pd.Series) -> bool:
    """True for a column of strings under either pandas dtype regime.

    pandas 2 gives string columns `object` dtype; pandas 3 gives them the
    dedicated `str` dtype, for which `is_object_dtype` is False. Checking only
    the former silently skips every string column on pandas 3.
    """
    return bool(
        pd.api.types.is_object_dtype(series)
        or (
            pd.api.types.is_string_dtype(series)
            and not isinstance(series.dtype, pd.CategoricalDtype)
        )
    )


@dataclass
class LoadResult:
    """A parsed export plus the decisions that produced it."""

    frame: pd.DataFrame
    path: Path
    encoding: str
    delimiter: str
    rows: int
    columns: int
    renamed: dict[str, str] = field(default_factory=dict)
    roles: dict[str, str] = field(default_factory=dict)
    parsed_dates: list[str] = field(default_factory=list)
    parsed_numeric: list[str] = field(default_factory=list)
    ragged_lines: int = 0  # rows whose field count differs from the header's

    @property
    def delimiter_name(self) -> str:
        return {"\t": "tab", ",": "comma", ";": "semicolon", "|": "pipe"}.get(
            self.delimiter, repr(self.delimiter)
        )


def _decode(path: Path) -> tuple[str, str]:
    """Return (text, encoding). Raises ValueError if nothing decodes."""
    raw = path.read_bytes()
    if not raw.strip():
        raise ValueError(f"{path} is empty")
    for encoding in _ENCODINGS:
        try:
            text = raw.decode(encoding)
        except (UnicodeDecodeError, UnicodeError):
            continue
        # A UTF-16 file read as UTF-8 usually decodes into NUL-riddled text
        # rather than failing outright, and vice versa. Reject any decode whose
        # result still contains NULs — that is the tell that we guessed wrong.
        if "\x00" in text:
            continue
        return text, encoding
    raise ValueError(f"could not decode {path} as any of {', '.join(_ENCODINGS)}")


def _sniff_delimiter(text: str, override: str | None = None) -> str:
    """Pick the delimiter by counting consistent occurrences in the header block."""
    if override:
        return override
    sample = "\n".join(text.splitlines()[:50])
    try:
        return csv.Sniffer().sniff(sample, delimiters="".join(_DELIMITERS)).delimiter
    except csv.Error:
        # Sniffer gives up on single-column files and on ragged samples. Fall
        # back to whichever candidate splits the header into the most fields.
        header = text.splitlines()[0]
        best = max(_DELIMITERS, key=header.count)
        return best if header.count(best) else "\t"


def _count_ragged(text: str, delimiter: str) -> int:
    """Count rows whose field count differs from the header's.

    Done with `csv.reader` rather than by counting delimiters, so quoted fields
    and embedded newlines are handled the same way the real parse handles them.
    A ragged row is not fatal — pandas truncates the extras and pads the gaps —
    but it means values were lost or invented, which the report must say.
    """
    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
    try:
        header = next(reader)
    except StopIteration:
        return 0
    expected = len(header)
    ragged = 0
    for row in reader:
        if row and len(row) != expected:
            ragged += 1
    return ragged


def normalise_columns(columns: list[str]) -> dict[str, str]:
    """Map original header -> snake_case name, de-duplicating collisions.

    `Detection Timestamp` -> `detection_timestamp`, `MITRE Tactic ID & Name` ->
    `mitre_tactic_id_and_name`. Two headers that normalise to the same name get
    a `_2`, `_3` suffix rather than pandas' silent `.1`, because a duplicated
    column is usually a sign the export was stitched together and the analyst
    should be able to see both.
    """
    mapping: dict[str, str] = {}
    seen: dict[str, int] = {}
    for original in columns:
        name = str(original).strip().lower()
        name = name.replace("&", " and ")
        name = re.sub(r"[^\w]+", "_", name).strip("_")
        name = re.sub(r"_{2,}", "_", name) or "column"
        if name in seen:
            seen[name] += 1
            name = f"{name}_{seen[name]}"
        else:
            seen[name] = 1
        mapping[original] = name
    return mapping


def _coerce_datetimes(df: pd.DataFrame, timestamp_col: str | None) -> list[str]:
    """Parse date-ish columns in place; return the names that took."""
    parsed: list[str] = []
    candidates = {c for c in df.columns if re.search(r"time|date|_ts$|timestamp", c)}
    if timestamp_col:
        candidates.add(timestamp_col)
    for col in candidates:
        if df[col].isna().all() or pd.api.types.is_datetime64_any_dtype(df[col]):
            continue
        series = df[col]
        # XSIAM emits epoch milliseconds through the API and formatted strings
        # through the UI. An all-digit column in a plausible epoch range is the
        # former; anything else goes to the general parser.
        digits = series.dropna().astype(str).str.fullmatch(r"\d{10}|\d{13}")
        if len(digits) and digits.all():
            unit = "ms" if len(str(series.dropna().iloc[0])) == 13 else "s"
            # to_datetime rejects `unit` on a string column, so go via numbers.
            converted = pd.to_datetime(
                pd.to_numeric(series, errors="coerce"), unit=unit, errors="coerce"
            )
        else:
            converted = pd.to_datetime(series, errors="coerce", format="mixed", utc=False)
        # Only keep the conversion if it explains most of the column. A
        # half-parsed column is worse than an untouched string one.
        populated = series.notna().sum()
        if populated and converted.notna().sum() / populated >= 0.8:
            df[col] = converted
            parsed.append(col)
    return sorted(parsed)


def _coerce_numeric(df: pd.DataFrame, skip: set[str]) -> list[str]:
    """Turn string columns that are really numbers into numbers; return names.

    `skip` holds the identifier columns — an alert ID is digits but is not a
    quantity, and converting it invites someone to take its mean.
    """
    parsed: list[str] = []
    for col in df.columns:
        if col in skip or not is_textlike(df[col]):
            continue
        series = df[col]
        populated = series.notna().sum()
        if not populated:
            continue
        converted = pd.to_numeric(series, errors="coerce")
        if converted.notna().sum() / populated >= 0.95:
            df[col] = converted
            parsed.append(col)
    return parsed


def _order_severity(df: pd.DataFrame, severity_col: str | None) -> None:
    """Make severity an ordered categorical so it sorts by rank, not alphabet."""
    if not severity_col or severity_col not in df.columns:
        return
    lowered = df[severity_col].astype("string").str.strip().str.lower()
    known = set(lowered.dropna().unique())
    # Anything the tenant uses that is not in the canonical scale is appended
    # rather than dropped — losing rows to an unexpected label would be worse
    # than an imperfect ordering.
    levels = [s for s in SEVERITY_ORDER if s in known]
    levels += sorted(known - set(levels))
    if levels:
        df[severity_col] = pd.Categorical(lowered, categories=levels, ordered=True)


def load_table(
    path: str | Path,
    *,
    delimiter: str | None = None,
    encoding: str | None = None,
) -> LoadResult:
    """Read a delimited export into a normalised DataFrame.

    Args:
        path: the `.tsv` (or any delimited file) to read.
        delimiter: force a delimiter instead of sniffing.
        encoding: force an encoding instead of sniffing.

    Returns:
        A `LoadResult` holding the frame and every parse decision made.
    """
    path = Path(path)
    if encoding:
        text = path.read_text(encoding=encoding)
    else:
        text, encoding = _decode(path)

    delimiter = _sniff_delimiter(text, delimiter)

    def _read(sep: str) -> pd.DataFrame:
        return pd.read_csv(
            io.StringIO(text),
            sep=sep,
            dtype=str,
            # Without this, pandas "repairs" a row that has more fields than the
            # header by promoting the first column to the index — which shifts
            # every value one column left and yields a report that is wrong
            # everywhere at once. Better to lose the stray field than the
            # alignment, and `_count_ragged` says how often that happened.
            index_col=False,
            na_values=list(_NA_VALUES),
            keep_default_na=True,
            skip_blank_lines=True,
            engine="python",  # tolerates embedded newlines in quoted description fields
        )

    with warnings.catch_warnings():
        # The length-mismatch ParserWarning is expected; it is reported through
        # LoadResult.ragged_lines instead of printed mid-report.
        warnings.simplefilter("ignore", pd.errors.ParserWarning)
        frame = _read(delimiter)
        if frame.shape[1] == 1 and delimiter != "\t":
            # A single column means the delimiter guess was wrong; a genuine
            # one-column export is rare enough to be worth one retry on tab.
            retry = _read("\t")
            if retry.shape[1] > 1:
                frame, delimiter = retry, "\t"

    ragged_lines = _count_ragged(text, delimiter)

    renamed = normalise_columns(list(frame.columns))
    frame = frame.rename(columns=renamed)
    # Strip whitespace once, here, so every downstream count treats "High " and
    # "High" as the same value.
    for col in frame.columns:
        if is_textlike(frame[col]):
            frame[col] = frame[col].str.strip().replace(dict.fromkeys(_NA_VALUES, None))

    roles = resolve_roles(list(frame.columns))
    parsed_dates = _coerce_datetimes(frame, roles.get("timestamp"))
    skip_numeric = {roles[r] for r in IDENTIFIER_ROLES if r in roles} | set(parsed_dates)
    parsed_numeric = _coerce_numeric(frame, skip_numeric)
    _order_severity(frame, roles.get("severity"))

    return LoadResult(
        frame=frame,
        path=path,
        encoding=encoding,
        delimiter=delimiter,
        rows=len(frame),
        columns=frame.shape[1],
        renamed=renamed,
        roles=roles,
        parsed_dates=parsed_dates,
        parsed_numeric=parsed_numeric,
        ragged_lines=ragged_lines,
    )


def load_alerts(path: str | Path, **kwargs) -> pd.DataFrame:
    """Convenience wrapper for interactive use — the frame, without the metadata."""
    return load_table(path, **kwargs).frame


def to_csv(frame: pd.DataFrame, destination: str | Path) -> Path:
    """Write the normalised frame out as UTF-8 CSV.

    This is the "converted to csv" artefact: same rows, but with the headers
    snake_cased, blanks unified to empty, and timestamps in ISO 8601 — i.e. a
    file that Excel, another pandas session, or a `COPY` into a database will
    all read the same way.
    """
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    frame.to_csv(destination, index=False, encoding="utf-8", date_format="%Y-%m-%dT%H:%M:%S")
    return destination
