"""Offline tests for the platform-wide content search.

The script lives in scripts/ and nothing in `xsoar_dev` imports it; these tests
import it the way a user runs it and stand in a fake client for the tenant.

The cases here are the ones where a wrong answer is quiet:

  * a three-letter term read as a substring, so "atm" reports every
    "automation" and the real hits drown;
  * a surface that was refused reported as "no matches", which reads as "the
    address is gone" when nobody looked;
  * an unrecognised reply shape turned into an empty list, same failure;
  * a hit found in a nested task or a mapping key with no path back to it.
"""

from __future__ import annotations

import json

import find_references as fr
import pytest

from xsoar_dev.client import CortexApiError

PLAYBOOK = {
    "id": "pb-42",
    "name": "ATM Alert Escalation",
    "tasks": {
        "3": {
            "task": {"name": "Notify owner"},
            "scriptarguments": {"to": {"simple": "first.lastname@corp.example.com"}},
        }
    },
}

NOISE = {
    "id": "pb-9",
    "name": "Automatic containment",
    "description": "Runs automation for treatment of a format violation",
}


def hits_for(item: dict, *terms: fr.Term) -> list[fr.Hit]:
    patterns = {term.text: term.pattern() for term in terms}
    return fr.search_item("playbooks", item, list(terms), patterns, width=60)


# --------------------------------------------------------------------------
# Terms
# --------------------------------------------------------------------------


def test_short_terms_default_to_boundary_matching():
    """'atm' inside 'automation' is the whole reason this default exists."""
    assert fr.Term(text="atm").resolved_match == fr.BOUNDARY
    assert not hits_for(NOISE, fr.Term(text="atm"))


@pytest.mark.parametrize(
    "text", ["ATM Alert Escalation", "atm_alerts@corp", "ATM-Ops", "svc.atm.prod", "(atm)"]
)
def test_boundary_matching_still_finds_identifiers(text):
    """Not \\b: an underscore or a dot is a boundary, or every identifier misses."""
    assert fr.Term(text="atm").pattern().search(text)


def test_boundary_matching_rejects_letters_and_digits_either_side():
    pattern = fr.Term(text="atm").pattern()
    for text in ("automation", "treatment", "format", "atm2b", "1atm"):
        assert not pattern.search(text), text


def test_long_terms_are_substrings_so_a_surname_finds_the_address():
    term = fr.Term(text="lastname")
    assert term.resolved_match == fr.SUBSTRING
    assert term.pattern().search("first.lastname@corp.example.com")


def test_match_can_be_forced_either_way(tmp_path):
    path = tmp_path / "t.yaml"
    path.write_text("terms:\n  - text: atm\n    match: substring\n")
    terms, _ = fr.load_terms(path, [], None)
    assert terms[0].resolved_match == fr.SUBSTRING
    assert hits_for(NOISE, terms[0])


def test_a_bad_regex_fails_loudly_rather_than_matching_nothing():
    with pytest.raises(SystemExit):
        fr.Term(text="svc_[a-z", match=fr.REGEX).pattern()


def test_terms_file_without_terms_is_refused(tmp_path):
    path = tmp_path / "t.yaml"
    path.write_text("name: no terms here\n")
    with pytest.raises(SystemExit):
        fr.load_terms(path, [], None)


def test_command_line_terms_need_no_file():
    terms, definition = fr.load_terms(None, ["@corp.example.com"], None)
    assert [t.text for t in terms] == ["@corp.example.com"]
    assert definition == {}


# --------------------------------------------------------------------------
# Matching
# --------------------------------------------------------------------------


def test_a_hit_carries_the_path_to_the_field_it_was_found_in():
    (hit,) = hits_for(PLAYBOOK, fr.Term(text="lastname"))
    assert hit.item == "ATM Alert Escalation"
    assert hit.item_id == "pb-42"
    assert hit.where == "tasks.3.scriptarguments.to.simple"
    assert "first.lastname@corp.example.com" in hit.excerpt


def test_field_names_are_searched_and_labelled_as_such():
    """A recipient is as often a mapping key as a value."""
    item = {"name": "Mapper", "mapping": {"first.lastname@corp.example.com": "owner"}}
    (hit,) = hits_for(item, fr.Term(text="lastname"))
    assert hit.where.endswith("(field name)")


def test_integer_values_are_searchable_so_an_id_term_works():
    (hit,) = hits_for({"name": "R", "rule_id": 90210}, fr.Term(text="90210"))
    assert hit.where == "rule_id"


def test_excerpt_shows_context_around_a_match_in_a_long_value():
    text = "x" * 400 + "needle" + "y" * 400
    (hit,) = hits_for({"name": "R", "body": text}, fr.Term(text="needle"))
    assert "needle" in hit.excerpt
    assert hit.excerpt.startswith("…") and hit.excerpt.endswith("…")
    assert len(hit.excerpt) < 100


# --------------------------------------------------------------------------
# Reply shapes
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "reply",
    [
        [{"name": "a"}],
        {"reply": [{"name": "a"}]},
        {"objects": [{"name": "a"}]},
        {"playbooks": [{"name": "a"}]},
        {"reply": {"objects": [{"name": "a"}]}},
    ],
)
def test_records_are_found_whatever_the_endpoint_wraps_them_in(reply):
    assert fr.first_list_of_dicts(reply) == [{"name": "a"}]


def test_an_unrecognised_reply_is_none_not_an_empty_list():
    """An empty list here would read as 'searched it, nothing there'."""
    assert fr.first_list_of_dicts({"unexpected": "shape"}) is None
    assert fr.first_list_of_dicts({}) == []


# --------------------------------------------------------------------------
# Degrading
# --------------------------------------------------------------------------


class FakeClient:
    """Answers correlations/get, and refuses whatever it is told to."""

    def __init__(self, *, status: int | None = None, body: str = "") -> None:
        self.status = status
        self.body = body

    def post(self, endpoint: str, payload: dict | None = None) -> dict:
        if self.status:
            raise CortexApiError(self.status, self.body, endpoint)
        return {"objects": [PLAYBOOK, NOISE]}


LASTNAME = fr.Term(text="lastname")


def run_one(client, surface_key="correlations", terms=(LASTNAME,)):
    patterns = {term.text: term.pattern() for term in terms}
    return fr.run_surface(
        fr.BY_KEY[surface_key],
        client,
        xsoar=None,
        terms=list(terms),
        patterns=patterns,
        cap=500,
        width=60,
    )


def test_a_searched_surface_reports_what_it_covered():
    result = run_one(FakeClient())
    assert result.status == "searched"
    assert result.count == 2
    assert len(result.hits) == 1


def test_a_refused_surface_is_not_reported_as_no_matches():
    body = json.dumps({"reply": {"err_extra": "Insufficient permissions for api key"}})
    result = run_one(FakeClient(status=403, body=body))
    assert result.status == "refused"
    assert not result.searched
    assert "Insufficient permissions" in result.detail


def test_a_missing_route_is_told_apart_from_a_refusal():
    result = run_one(FakeClient(status=500, body="... generated by waitress ..."))
    assert result.status == "absent"


def test_an_unrecognised_reply_fails_the_surface_rather_than_emptying_it():
    class Odd(FakeClient):
        def post(self, endpoint, payload=None):
            return {"unexpected": "shape"}

    result = run_one(Odd())
    assert result.status == "failed"
    assert not result.searched


def test_exit_code_is_nonzero_when_no_surface_could_be_searched(monkeypatch, capsys):
    """Zero matches out of zero surfaces searched must not look like success."""
    monkeypatch.setattr(fr, "load_profile", lambda name: _profile())
    monkeypatch.setattr(fr, "CortexClient", lambda profile, timeout=90: FakeClient(status=403))
    code = fr.main(["-t", "lastname", "--surface", "correlations"])
    assert code == 1
    assert "no surface could be searched" in capsys.readouterr().out


def _profile():
    class P:
        name = "default"
        public_api_url = "https://api-example.xdr.us.paloaltonetworks.com"

    return P()


def test_writing_results_inside_the_repository_is_refused():
    with pytest.raises(SystemExit):
        fr.safe_output_dir(str(fr._REPO_ROOT / "reports"))


# --------------------------------------------------------------------------
# Paging
# --------------------------------------------------------------------------


class RepeatingClient:
    """The /automation/search behaviour: every page is the same full set.

    Measured live — the endpoint ignores `size` and answered every request with
    all 652 automations. A loop that stops on "shorter page than I asked for"
    never stops against this.
    """

    def __init__(self, records: int = 5) -> None:
        self.rows = [{"id": f"a{i}", "name": f"automation {i}"} for i in range(records)]
        self.calls = 0

    def post(self, endpoint: str, payload: dict | None = None) -> dict:
        self.calls += 1
        if self.calls > 20:
            raise AssertionError("paging did not terminate")
        return {"objects": list(self.rows)}


def test_a_repeating_endpoint_ends_the_pull_instead_of_looping():
    client = RepeatingClient(records=fr.PAGE_SIZE + 5)
    pages, _ = fr.fetch_cortex(client, fr.BY_KEY["correlations"], cap=10_000)
    assert client.calls == 2  # one page, one that proved it repeats
    assert len(pages.items) == fr.PAGE_SIZE + 5
    assert "pages overlap" in pages.overlap_note()


def test_records_are_deduplicated_by_id():
    pages = fr.Pages(cap=100)
    assert pages.add([{"id": "1"}, {"id": "2"}]) == 2
    assert pages.add([{"id": "2"}, {"id": "3"}]) == 1
    assert [row["id"] for row in pages.items] == ["1", "2", "3"]
    assert pages.records == 4


def test_records_without_an_id_are_deduplicated_by_content():
    """Lookup rows have no id; two identical rows are still one row of content."""
    pages = fr.Pages(cap=100)
    pages.add([{"user": "a"}, {"user": "b"}])
    assert pages.add([{"user": "b"}]) == 0


def test_the_cap_is_reported_rather_than_silently_applied():
    pages = fr.Pages(cap=2)
    pages.add([{"id": "1"}, {"id": "2"}, {"id": "3"}])
    assert pages.full and len(pages.items) == 2


def test_a_label_passed_in_is_not_itself_searched():
    """A lookup called ..._atm_... otherwise reports 'atm' on every row it has."""
    patterns = {"atm": fr.Term(text="atm").pattern()}
    hits = fr.search_item(
        "lookups",
        {"Service_Account": "svc_payments"},
        [fr.Term(text="atm")],
        patterns,
        60,
        name="atm_service_account_list[4]",
        ident="atm_service_account_list",
    )
    assert hits == []


def test_a_row_that_really_holds_the_term_is_still_reported_with_its_label():
    patterns = {"atm": fr.Term(text="atm").pattern()}
    (hit,) = fr.search_item(
        "lookups",
        {"Service_Account": "manage_atm"},
        [fr.Term(text="atm")],
        patterns,
        60,
        name="atm_service_account_list[3]",
        ident="atm_service_account_list",
    )
    assert hit.where == "Service_Account"
    assert hit.item.endswith("[3]")


class TestSurfaceSelection:
    def args(self, **overrides):
        import argparse

        base = {"surface": [], "skip": [], "all_surfaces": False}
        return argparse.Namespace(**{**base, **overrides})

    def test_the_default_set_leaves_out_the_opt_in_surfaces(self):
        keys = [s.key for s in fr.chosen_surfaces(self.args(), {})]
        assert "correlations" in keys and "asm-rules" not in keys

    def test_skip_drops_the_slow_surface_from_the_default_set(self):
        keys = [s.key for s in fr.chosen_surfaces(self.args(skip=["lookups"]), {})]
        assert "lookups" not in keys and "playbooks" in keys

    def test_the_terms_file_can_choose_the_surfaces(self):
        keys = [s.key for s in fr.chosen_surfaces(self.args(), {"surfaces": ["lists"]})]
        assert keys == ["lists"]

    def test_the_flag_outranks_the_terms_file(self):
        keys = [
            s.key
            for s in fr.chosen_surfaces(self.args(surface=["playbooks"]), {"surfaces": ["lists"]})
        ]
        assert keys == ["playbooks"]

    def test_an_unknown_surface_is_refused_rather_than_ignored(self):
        with pytest.raises(SystemExit):
            fr.chosen_surfaces(self.args(skip=["lookup"]), {})

    def test_skipping_everything_is_refused(self):
        with pytest.raises(SystemExit):
            fr.chosen_surfaces(self.args(surface=["lists"], skip=["lists"]), {})
