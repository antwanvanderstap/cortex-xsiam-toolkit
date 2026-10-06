"""Offline tests for the ASM pages.

The tenant's answers are built by hand in the shapes the queries return. What
the script adds — which category a rule belongs to, what happened to a
category's alerts, who owns an asset or who should get it instead — is held to
the cases that shaped it: a rule the catalogue names differently, a category
whose takeover alerts were closed by the playbook, an asset whose only CMDB
record carries no owner, and a network finding routed by its hosting provider.
"""

from __future__ import annotations

from collections import Counter

import asm_pages as ap
import pytest

NET = {
    "On Prem": "NOC",
    "cloud": "CNS",
    "other": "CAEM (triage)",
    "cloud_providers": ["Amazon Web Services"],
}


def cat(name, rules, *, network=False, default="AppSec", watch=()):
    return ap.Category(
        name=name,
        tier="P3",
        rules=rules,
        techniques=["T1190"],
        owner="X",
        also_involved=[],
        steps=[],
        level_today="L2",
        level_with_additions="L3",
        additions=[],
        exceptions=[],
        main_gap="",
        fallback={"network": True} if network else {"default": default},
        watch_rules=list(watch),
    )


CATALOGUE = [
    {
        "attack_surface_rule_name": "Malicious Domain Takeover - Gambling Sites",
        "attack_surface_rule_id": "Takeover",
    },
    {
        "attack_surface_rule_name": "CNAME Record Points To Non-Existing Resource",
        "attack_surface_rule_id": "Cname",
    },
    {"attack_surface_rule_name": "IKEv1  Server", "attack_surface_rule_id": "IkeV1Server"},
]


def test_shipped_config_and_techniques_load_and_agree():
    doc, cats = ap.load_config()
    techniques = {r["id"] for r in ap.load_techniques()}
    assert len(cats) == 13 and doc["as_of"]
    for c in cats:
        assert set(c.techniques) <= techniques, c.name
        assert all(s["state"] in ap.STEP for s in c.steps), c.name


def test_rules_resolve_by_name_ignoring_case_and_spacing_and_pins_win():
    dns = cat(
        "DNS",
        [
            ("Malicious Domain Takeover - Gambling Sites", None),
            ("cname record points to non-existing resource", None),
        ],
    )
    vpn = cat(
        "VPN",
        [("IKEv1 Server", None), ("Expiring Domain", "ExpiringDomain"), ("Not A Rule", None)],
        network=True,
    )
    to_cats, names, missing = ap.resolve_rules([dns, vpn], CATALOGUE)
    assert dns.rule_ids == ["Takeover", "Cname"]
    assert vpn.rule_ids == ["IkeV1Server", "ExpiringDomain"]
    assert to_cats["ExpiringDomain"] == ["VPN"]
    assert names["Takeover"] == "Malicious Domain Takeover - Gambling Sites"
    assert missing == ["Not A Rule"]


def test_summary_names_watched_rule_closed_by_playbook_and_rules_never_closed():
    dns = cat("DNS", [("t", "Takeover"), ("c", "Cname")], watch=["Takeover"])
    ap.resolve_rules([dns], [])
    states = ap.tally_states(
        [
            {"rule_id": "Takeover", "state": "playbook", "n": 3},
            {"rule_id": "Cname", "state": "rescan", "n": 10},
            {"rule_id": "Cname", "state": "open", "n": 3},
        ]
    )
    s = ap.summarise(dns, states, {"Takeover": "Malicious Domain Takeover", "Cname": "CNAME"})
    assert (s["total"], s["open"], s["playbook"], s["rescan"]) == (16, 3, 3, 10)
    assert "3 closed by the Autoclosure playbook" in s["note"]
    assert "Malicious Domain Takeover: 3 of 3 closed by the playbook." in s["note"]
    assert "Never closed by a playbook: CNAME." in s["note"]


def test_summary_of_a_quiet_category():
    s3 = cat("S3", [("s3", "S3")])
    ap.resolve_rules([s3], [])
    assert ap.summarise(s3, {}, {})["note"] == "No alerts in the window."


@pytest.mark.parametrize(
    ("network", "provider", "team"),
    [
        (True, "On Prem", "NOC"),
        (True, "Amazon Web Services", "CNS"),
        (True, "Akamai Technologies", "CAEM (triage)"),
        (False, "On Prem", "AppSec"),
    ],
)
def test_fallback_routes_network_findings_by_provider(network, provider, team):
    assert ap.fallback(cat("C", [], network=network), provider, NET) == team


def test_ownership_rows_classify_direct_parent_unowned_and_missing():
    vpn = cat("VPN", [("v", "VpnDevice")], network=True)
    hdr = cat("Headers", [("h", "Hsts")])
    to_cats, _, _ = ap.resolve_rules([vpn, hdr], [])
    hosts = [
        {
            "host": "1.1.1.1",
            "alerts": 2,
            "open": 1,
            "rules": ["VpnDevice"],
            "last_seen": 1791000000000,
        },
        {
            "host": "2.2.2.2",
            "alerts": 1,
            "open": 0,
            "rules": ["VpnDevice"],
            "last_seen": 1791000000000,
        },
        {
            "host": "3.3.3.3",
            "alerts": 1,
            "open": 1,
            "rules": ["VpnDevice"],
            "last_seen": 1791000000000,
        },
        {
            "host": "www.example.com",
            "alerts": 5,
            "open": 0,
            "rules": ["Hsts", "Unmapped"],
            "last_seen": 1791000000000,
        },
    ]
    cmdb = [{"host": "1.1.1.1"}, {"host": "2.2.2.2"}, {"host": "3.3.3.3"}]
    direct = [{"host": "1.1.1.1", "gname": "Cloud Network Services"}]
    parent = [
        {"host": "1.1.1.1", "gname": "Ignored"},
        {"host": "2.2.2.2", "gname": "Branch Infras"},
    ]
    providers = [
        {"host": "3.3.3.3", "provider": "On Prem", "svc": 1},
        {"host": "www.example.com", "provider": "Akamai Technologies", "svc": 2},
    ]
    rows = {
        r["host"]: r
        for r in ap.ownership_rows(hosts, cmdb, direct, parent, providers, to_cats, [vpn, hdr], NET)
    }
    assert (rows["1.1.1.1"]["status"], rows["1.1.1.1"]["group"], rows["1.1.1.1"]["route"]) == (
        ap.OWNER,
        "Cloud Network Services",
        "direct",
    )
    assert (rows["2.2.2.2"]["group"], rows["2.2.2.2"]["route"]) == (
        "Branch Infras",
        "via relationship",
    )
    assert (rows["3.3.3.3"]["status"], rows["3.3.3.3"]["fallback"]) == (ap.NO_OWNER, "NOC")
    web = rows["www.example.com"]
    assert (web["status"], web["kind"], web["categories"], web["fallback"]) == (
        ap.NOT_IN,
        "Domain",
        ["Headers", "Other"],
        "AppSec",
    )
    assert web["last"] == "2026-10-03"


def test_pages_render_as_standalone_documents():
    doc, cats = ap.load_config()
    to_cats, names, _ = ap.resolve_rules(cats, [])
    states = {rid: Counter(open=1) for rid in to_cats}
    summaries = {c.name: ap.summarise(c, states, names) for c in cats}
    page = ap.render_coverage(
        doc, cats, ap.load_techniques(), summaries, states, 90, "2026-10-06 12:00"
    )
    assert page.startswith("<!doctype html>") and page.rstrip().endswith("</html>")
    assert page.count('class="wf"') == 13 and "<script>" in page
    rows = ap.ownership_rows(
        [{"host": "1.1.1.1", "alerts": 1, "open": 1, "rules": [], "last_seen": None}],
        [],
        [],
        [],
        [],
        to_cats,
        cats,
        NET,
    )
    gaps = ap.render_ownership(rows, cats, NET, 90, "2026-10-06 12:00")
    assert "<code>1.1.1.1</code>" in gaps and "ASM Ownership Gaps" in gaps


def test_output_refused_inside_the_repository(tmp_path):
    with pytest.raises(SystemExit, match="inside the repository"):
        ap.safe_dir(ap.REPO / "reports")
    assert ap.safe_dir(tmp_path / "out").is_dir()
