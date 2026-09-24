"""Offline tests for copying correlation rules from PROD into DEV.

The mistake worth designing against is the one clone_dataset.py already
names: two profiles on one command line, and a whole rule written onto the
wrong tenant. So the tests are about which tenant may be written to, which
rule on it is the same rule, and that what arrives is what left — under the
target's id, not the source's.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
import sync_correlation as sc
import update_correlation as uc

RULE = {
    "rule_id": 1766,
    "name": "KB SIEM TEST - Management Auditing",
    "action": "ALERTS",
    "is_enabled": True,
    "xql_query": "dataset = management_auditing\n| fields _time, user_name, email, *\n",
    "alert_fields": {"sourceaccount": "email"},
    "severity": "SEV_020_LOW",
    "mitre_defs": {"TA0040 - Impact": ["T1565 - Data Manipulation"]},
}
DISABLED = {**RULE, "rule_id": 227, "name": "KB SIEM - Off", "is_enabled": False}
SOURCE = [RULE, DISABLED]


def profile(name, url):
    return SimpleNamespace(name=name, public_api_url=url)


# --------------------------------------------------------------------------
# which rules, and what goes to the target


def test_enabled_rules_are_copied_and_disabled_ones_are_left_out_and_said():
    copies, left_out, missing, _ = sc.plan(SOURCE, [], [1766, 227, 999])
    assert [c.source["rule_id"] for c in copies] == [1766]
    assert [r["rule_id"] for r in left_out] == [227]
    assert missing == [999]
    copies, left_out, _, _ = sc.plan(SOURCE, [], [1766, 227], include_disabled=True)
    assert [c.source["rule_id"] for c in copies] == [1766, 227] and left_out == []


def test_a_rule_the_target_lacks_is_inserted_without_an_id():
    (copy,) = sc.plan(SOURCE, [], [1766])[0]
    assert copy.twin is None and copy.action == "insert"
    assert "rule_id" not in copy.body
    assert {k: v for k, v in copy.body.items() if k != "rule_id"} == {
        k: v for k, v in RULE.items() if k != "rule_id"
    }


def test_a_rule_the_target_has_by_name_is_updated_under_the_targets_id():
    on_target = {**RULE, "rule_id": 41, "alert_fields": {}, "xql_query": "dataset = old"}
    (copy,) = sc.plan(SOURCE, [on_target, {**RULE, "rule_id": 5, "name": "Other"}], [1766])[0]
    assert copy.twin["rule_id"] == 41 and copy.action == "update rule 41 (same name)"
    assert copy.body["rule_id"] == 41
    assert copy.body["xql_query"] == RULE["xql_query"]
    assert copy.body["alert_fields"] == RULE["alert_fields"]


def test_the_target_is_matched_by_name_and_never_by_the_sources_id():
    """DEV's own rule 1766 is somebody else's rule."""
    stranger = {**RULE, "rule_id": 1766, "name": "DEV's own rule"}
    (copy,) = sc.plan(SOURCE, [stranger], [1766])[0]
    assert copy.twin is None and "rule_id" not in copy.body


# --------------------------------------------------------------------------
# a name held more than once: PROD has 38 such, on two rules each, e.g.
# 'RQ-SM-003954-11 - IP-KVM Device Detected' as 1379 (processes) and 1592 (files)

KVM = {**RULE, "rule_id": 1379, "name": "RQ-SM-003954-11 - IP-KVM Device Detected"}
KVM2 = {**KVM, "rule_id": 1592, "xql_query": "preset = xdr_file\n| fields _time, *\n"}
PAIR = [KVM, KVM2]


def _ids(copies):
    return [(c.source["rule_id"], c.twin["rule_id"] if c.twin else None) for c in copies]


def test_a_name_the_source_holds_twice_is_inserted_twice_when_the_target_has_neither():
    copies, _, _, ambiguous = sc.plan(PAIR, [], [1379, 1592])
    assert _ids(copies) == [(1379, None), (1592, None)] and ambiguous == []


def test_copies_of_one_name_are_matched_to_the_targets_by_content():
    """The rerun after --all: each source rule updates its own copy, not the first."""
    on_target = [{**KVM2, "rule_id": 88}, {**KVM, "rule_id": 87}]
    copies, _, _, ambiguous = sc.plan(PAIR, on_target, [1379, 1592])
    assert _ids(copies) == [(1379, 87), (1592, 88)] and ambiguous == []
    assert [c.body["rule_id"] for c in copies] == [87, 88]


def test_a_copy_a_sibling_holds_is_the_siblings_and_the_other_rule_is_inserted():
    """The run died between the two inserts; the second still goes."""
    copies, _, _, ambiguous = sc.plan(PAIR, [{**KVM, "rule_id": 87}], [1379, 1592])
    assert _ids(copies) == [(1379, 87), (1592, None)] and ambiguous == []


def test_a_copy_no_rule_of_the_name_holds_is_not_picked_for_either_and_the_run_goes_on():
    stranger = {**KVM, "rule_id": 87, "xql_query": "dataset = edited_in_dev"}
    other = {**RULE, "rule_id": 3, "name": "KB SIEM - Other"}
    copies, _, _, ambiguous = sc.plan([*PAIR, other], [stranger], [1379, 1592, 3])
    assert _ids(copies) == [(3, None)]
    assert [r["rule_id"] for r, _ in ambiguous] == [1379, 1592]
    for _, why in ambiguous:
        assert "the source holds" in why and "(87)" in why and "which is it?" in why


def test_two_rules_of_one_name_on_the_target_skip_that_rule_and_not_the_run():
    twins = [{**RULE, "rule_id": 1, "xql_query": "a"}, {**RULE, "rule_id": 2, "xql_query": "b"}]
    other = {**RULE, "rule_id": 3, "name": "KB SIEM - Other"}
    copies, _, _, ambiguous = sc.plan([RULE, other], twins, [1766, 3])
    assert [c.source["rule_id"] for c in copies] == [3]
    ((rule, why),) = ambiguous
    assert rule["rule_id"] == 1766 and "2 rules on the target are named" in why
    # but the one that holds the source's content is the source's
    assert sc.plan([RULE], [{**RULE, "rule_id": 1}, twins[1]], [1766])[0][0].twin["rule_id"] == 1
    with pytest.raises(uc.Refused, match="hold the same content"):
        sc.twin_of([{**RULE, "rule_id": 1}, {**RULE, "rule_id": 2}], RULE)


def test_content_is_matched_as_it_would_be_sent():
    """--disabled writes is_enabled false; the copy on the target is still ours."""
    on_target = [{**KVM, "rule_id": 87, "is_enabled": False}]
    copies, _, _, ambiguous = sc.plan(PAIR, on_target, [1379, 1592], disabled=True)
    assert _ids(copies) == [(1379, 87), (1592, None)] and ambiguous == []
    assert sc.plan(PAIR, on_target, [1379, 1592])[3] != []  # sent enabled, 87 is nobody's


def test_copies_may_be_written_disabled_and_stripped_of_a_key():
    (copy,) = sc.plan(SOURCE, [], [1766], disabled=True, drop=("mitre_defs",))[0]
    assert copy.body["is_enabled"] is False and "mitre_defs" not in copy.body
    assert RULE["is_enabled"] is True and "mitre_defs" in RULE


def test_the_csv_names_the_rules_in_its_own_order(tmp_path):
    path = tmp_path / "m.csv"
    path.write_text(
        "rule_id,rule_name,alert_field,xql_column,status,apply\n"
        "227,Off,a,b,proposed,yes\n1766,On,a,b,proposed,yes\n227,Off,c,d,proposed,yes\n"
        "5,Not,c,d,proposed,\n",
        encoding="utf-8",
    )
    assert sc.csv_rule_ids(uc.approved_rows(path)) == [227, 1766]


def test_all_names_every_rule_once_in_the_sources_order():
    # get returns some rules twice; --all must not copy one twice.
    assert sc.all_rule_ids([RULE, DISABLED, RULE]) == [1766, 227]
    copies, left_out, missing, _ = sc.plan([RULE, DISABLED, RULE], [], sc.all_rule_ids(SOURCE))
    assert [c.source["rule_id"] for c in copies] == [1766]
    assert [r["rule_id"] for r in left_out] == [227] and missing == []


def test_all_does_not_combine_with_a_csv_or_a_rule(monkeypatch, capsys):
    for argv in (["--all", "--rule", "1"], ["--all", "--csv", "x.csv"], []):
        monkeypatch.setattr("sys.argv", ["sync_correlation", *argv])
        with pytest.raises(SystemExit) as exc:
            sc.main()
        assert exc.value.code == 2
    assert "--all" in capsys.readouterr().err


# --------------------------------------------------------------------------
# which tenant may be written to


def test_the_target_must_read_as_a_test_tenant_and_not_be_the_source():
    prod, dev = profile("default", "https://api-kpax"), profile("xsiam_dev", "https://api-qvkpax")
    sc.check_tenants(prod, dev)
    with pytest.raises(uc.Refused, match="same tenant"):
        sc.check_tenants(prod, profile("prod2", "https://api-kpax"))
    with pytest.raises(uc.Refused, match="does not look like a test tenant"):
        sc.check_tenants(dev, prod)


# --------------------------------------------------------------------------
# what arrives is what left


class _Tenant:
    """A target that stores what it is sent, assigning an id to a new rule."""

    def __init__(self, rules, honest=True):
        self.rules = list(rules)
        self.honest = honest
        self.sent = []

    def post(self, endpoint, payload):
        if endpoint.endswith("/get"):
            return {"reply": {"objects": self.rules}}
        (rule,) = payload["request_data"]
        self.sent.append(rule)
        if not self.honest:
            return {"reply": True}
        stored = {**rule, "rule_id": rule.get("rule_id") or 900 + len(self.rules)}
        self.rules = [r for r in self.rules if r.get("rule_id") != stored["rule_id"]] + [stored]
        return {"reply": True}


def test_an_inserted_rule_is_verified_by_its_new_id_and_the_id_reported(monkeypatch, capsys):
    monkeypatch.setattr(sc, "backup", lambda rule, name: "/nowhere")
    target = _Tenant([])
    (copy,) = sc.plan(SOURCE, [], [1766])[0]
    fresh = sc.send(target, "xsiam_dev", copy, "/insert")
    assert fresh["rule_id"] == 900 and "rule_id" not in target.sent[0]
    assert "rule 1766 is rule 900 on the target" in capsys.readouterr().out


def test_the_second_insert_of_one_name_is_verified_too(monkeypatch, capsys):
    """What stopped the --all run on 2026-09-23: 1379 became 87, 1592 became 88, and
    a by-name verification of 88 found both and refused."""
    monkeypatch.setattr(sc, "backup", lambda rule, name: "/nowhere")
    target = _Tenant([])
    copies = sc.plan(PAIR, [], [1379, 1592])[0]
    held = set()
    for copy, want in zip(copies, (900, 901), strict=True):
        fresh = sc.send(target, "xsiam_dev", copy, "/insert", held)
        assert fresh["rule_id"] == want and sc.same(fresh, copy.body)
        held.add(fresh["rule_id"])
    assert "rule 1592 is rule 901 on the target" in capsys.readouterr().out


def test_an_insert_that_left_two_new_rules_or_none_is_not_verified(monkeypatch, capsys):
    monkeypatch.setattr(sc, "backup", lambda rule, name: "/nowhere")
    target = _Tenant([{**KVM2, "rule_id": 5}])
    (copy,) = sc.plan([KVM], [], [1379])[0]
    assert sc.send(target, "xsiam_dev", copy, "/insert", set()) is None  # 5 and 901 are new
    assert sc.send(target, "xsiam_dev", copy, "/insert", {5, 901})["rule_id"] == 902
    assert sc.send(target, "xsiam_dev", copy, "/insert", {5, 901, 902, 903}) is None


def test_an_updated_rule_is_backed_up_first_and_sent_under_the_targets_id(monkeypatch):
    saved = []
    monkeypatch.setattr(sc, "backup", lambda rule, name: saved.append((rule, name)) or "/x")
    on_target = {**RULE, "rule_id": 41, "alert_fields": {}}
    target = _Tenant([on_target])
    (copy,) = sc.plan(SOURCE, target.rules, [1766])[0]
    assert sc.send(target, "xsiam_dev", copy, "/insert")["rule_id"] == 41
    assert saved == [(on_target, "xsiam_dev")]
    assert target.sent[0]["rule_id"] == 41


def test_a_target_that_says_yes_and_keeps_nothing_is_not_verified(monkeypatch, capsys):
    monkeypatch.setattr(sc, "backup", lambda rule, name: "/nowhere")
    target = _Tenant([], honest=False)
    (copy,) = sc.plan(SOURCE, [], [1766])[0]
    assert sc.send(target, "xsiam_dev", copy, "/insert") is None
    assert "NOT VERIFIED" in capsys.readouterr().out
