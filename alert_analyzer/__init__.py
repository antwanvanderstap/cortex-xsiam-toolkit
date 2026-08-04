"""Offline profiling of Cortex XSIAM alert exports.

Load a `.tsv` the tenant handed you, normalise it, and get a report that says
what is actually in it — volumes, dimensions, time span, and which handful of
alert names are producing most of the noise.

    from alert_analyzer import load_alerts, analyse

    df = load_alerts("alerts.tsv")
    result = analyse(df)
"""

from __future__ import annotations

from .analyze import AnalysisResult, analyse
from .loader import LoadResult, load_alerts, load_table, to_csv

__all__ = [
    "AnalysisResult",
    "LoadResult",
    "analyse",
    "load_alerts",
    "load_table",
    "to_csv",
]
