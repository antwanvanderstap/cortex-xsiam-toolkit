"""Tests for PDF rendering.

A PDF is awkward to assert on, so these check the two things that actually
break: that a real file is produced and parses as a PDF, and that the pure
functions feeding it behave. Anything requiring a human eye (layout, spacing)
is out of scope here by design — it is verified by looking at the output.

Skipped wholesale when reportlab is absent, since it is an optional dependency.
"""

from __future__ import annotations

import pandas as pd
import pytest

from alert_analyzer.analyze import analyse
from alert_analyzer.loader import load_table

pytest.importorskip("reportlab", reason="reportlab is an optional dependency")

from alert_analyzer.pdf import (  # noqa: E402  - must follow importorskip
    DEFAULT_FOOTER,
    PAGE_SIZES,
    PdfOptions,
    _bar,
    _fmt,
    _severity_colour,
    build_story,
    render_pdf,
)

SAMPLE = "alert_analyzer/sample_alerts.tsv"


@pytest.fixture(scope="module")
def analysed():
    load = load_table(SAMPLE)
    return analyse(load.frame, roles=load.roles), load


class TestRenderPdf:
    def test_writes_a_real_pdf(self, analysed, tmp_path):
        result, load = analysed
        out = render_pdf(result, tmp_path / "report.pdf", load)
        assert out.exists()
        raw = out.read_bytes()
        assert raw.startswith(b"%PDF-"), "not a PDF"
        assert raw.rstrip().endswith(b"%%EOF"), "truncated PDF"
        assert len(raw) > 5_000

    def test_is_multi_page_and_carries_metadata(self, analysed, tmp_path):
        result, load = analysed
        raw = render_pdf(result, tmp_path / "r.pdf", load).read_bytes()
        pages = raw.count(b"/Type /Page") - raw.count(b"/Type /Pages")
        assert pages >= 2
        assert b"cortex-xsiam-toolkit" in raw

    def test_creates_missing_parent_directories(self, analysed, tmp_path):
        result, load = analysed
        out = render_pdf(result, tmp_path / "nested" / "deep" / "r.pdf", load)
        assert out.exists()

    def test_renders_without_a_load_result(self, analysed, tmp_path):
        # Callers analysing an in-memory frame have no LoadResult to pass.
        result, _ = analysed
        assert render_pdf(result, tmp_path / "r.pdf", None).exists()

    def test_page_size_and_orientation_change_the_output(self, analysed, tmp_path):
        result, load = analysed
        a4 = render_pdf(result, tmp_path / "a4.pdf", load, PdfOptions(page_size="a4"))
        land = render_pdf(
            result, tmp_path / "l.pdf", load, PdfOptions(page_size="a4", landscape_mode=True)
        )
        assert a4.read_bytes() != land.read_bytes()

    def test_unknown_page_size_falls_back_rather_than_raising(self, analysed, tmp_path):
        result, load = analysed
        assert render_pdf(
            result, tmp_path / "r.pdf", load, PdfOptions(page_size="foolscap")
        ).exists()

    def test_sections_can_be_suppressed(self, analysed, tmp_path):
        result, load = analysed
        full = render_pdf(result, tmp_path / "full.pdf", load, PdfOptions())
        lean = render_pdf(
            result,
            tmp_path / "lean.pdf",
            load,
            PdfOptions(show_columns=False, show_time=False),
        )
        assert len(lean.read_bytes()) < len(full.read_bytes())

    def test_empty_frame_does_not_crash(self, tmp_path):
        result = analyse(pd.DataFrame({"severity": pd.Series(dtype="object")}))
        assert render_pdf(result, tmp_path / "empty.pdf", None).exists()


class TestStory:
    def test_top_limits_rows_per_breakdown(self, analysed):
        result, load = analysed
        few = build_story(result, load, PdfOptions(top=3), 500)
        many = build_story(result, load, PdfOptions(top=15), 500)
        assert len(str(many)) > len(str(few))

    def test_title_override_is_used(self, analysed):
        result, load = analysed
        story = build_story(result, load, PdfOptions(title="Q3 posture review"), 500)
        assert any("Q3 posture review" in str(getattr(f, "text", "")) for f in story)


class TestHelpers:
    def test_bar_is_proportional(self):
        wide = _bar(100, 100, 200)
        narrow = _bar(25, 100, 200)
        assert wide.contents[0].width > narrow.contents[0].width
        assert wide.contents[0].width == pytest.approx(200)

    def test_zero_and_empty_bars_draw_nothing(self):
        assert _bar(0, 100, 200).contents == []
        assert _bar(5, 0, 200).contents == []

    def test_tiny_value_still_gets_a_visible_bar(self):
        # A 0.1% slice must not round away to an invisible sliver.
        assert _bar(1, 10_000, 200).contents[0].width >= 1.0

    def test_severity_colours_are_distinct_and_case_insensitive(self):
        assert _severity_colour("HIGH") == _severity_colour("high")
        assert _severity_colour("critical") != _severity_colour("low")

    def test_unknown_severity_falls_back_to_the_default_bar_colour(self):
        assert _severity_colour("banana") == _severity_colour("also-not-a-severity")

    def test_fmt_escapes_markup(self):
        # Paragraph parses its input as markup; an unescaped < breaks the build.
        assert _fmt("<script>&") == "&lt;script&gt;&amp;"

    def test_fmt_clips_long_values(self):
        assert len(_fmt("x" * 500, 40)) == 40

    def test_fmt_handles_none(self):
        assert _fmt(None) == "—"

    def test_page_sizes_registered(self):
        assert {"a4", "letter"} <= set(PAGE_SIZES)

    def test_footer_marks_sensitivity(self):
        assert "tenant data" in DEFAULT_FOOTER.lower()
