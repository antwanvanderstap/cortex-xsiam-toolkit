"""Rebuild the two ASM pages: ATT&CK coverage with category workflows, and ownership gaps.

    python scripts/asm_pages.py                      # both pages, last 90 days
    python scripts/asm_pages.py --page ownership --days 30
    python scripts/asm_pages.py --out-dir ~/Downloads

Each page is one standalone HTML file that opens from disk.

What the pages say
------------------
``ASM-ATTACK-Coverage.html`` maps each ASM rule category to the ATT&CK techniques
behind it, the XSIAM content that covers each technique, what happens to the
category's alerts today, and a proposed workflow with the automation level PROD
can reach now and with named additions.

``ASM-Ownership-Gaps.html`` lists every asset named on an ASM alert and whether
an owning team can be found for it in the ServiceNow CMDB: directly (the
record's assignment group) or through the CMDB relationship table (the owner of
the record's parent, such as a router or an F5). An asset without an owner gets
a proposed fallback team. ``asm_ownership_gaps.csv`` holds the same register.

Where each part comes from
--------------------------
Read live, by XQL (about 15 quota units for both pages over 90 days, most of it
the CMDB relationship join):

* ``alerts`` — ASM alerts (``alert_source = ENUM.ASM``) by rule and how they
  ended: closed by the Autoclosure playbook (comment "Auto-resolved"), resolved
  by an ASM rescan, closed some other way, or still open. The asset is read from
  the alert name; the alert has no host column.
* ``servicenow_cmdb_*`` — XSIAM's copy of the ServiceNow CMDB. Empty reference
  fields are ``""``, not null, and references are ``{"link", "value"}`` JSON.
* ``external_services`` — the hosting provider ASM records for each IP and domain.

Read live over the REST API: the attack surface rule catalogue, which turns the
rule *names* in the config into rule ids.

Authored, in the repo: ``config/asm_categories.yaml`` (categories, their rules,
techniques, owners, workflow steps, fallback teams) and
``config/asm_techniques.yaml`` (one row per technique with the
PROD playbooks, scripts and integrations). The team-allocation findings
(playbook and list review of XSIAM and XSOAR) are authored too and dated by the
config's ``as_of``; rerun that review before trusting them past that date.

Nothing is written to the tenant. The pages and the CSV name tenant hosts and
are refused inside the repository.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import html
import os
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "src"))
sys.path.insert(0, str(REPO))

from asm.rules import RULE_ID, fetch_rules  # noqa: E402
from xsoar_dev.client import CortexClient  # noqa: E402
from xsoar_dev.xql import XqlError, run_query  # noqa: E402

CONFIG = REPO / "config" / "asm_categories.yaml"
TECHNIQUES = REPO / "config" / "asm_techniques.yaml"
CSS = REPO / "scripts" / "templates" / "asm_pages.css"
DEFAULT_OUT = Path("~/xsiam/output/asm-pages")
RULE_NAME = "attack_surface_rule_name"
FONTS = (
    '<link rel="preconnect" href="https://fonts.googleapis.com">'
    '<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>'
    '<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Archivo:wght@500;700;800'
    '&family=IBM+Plex+Sans:wght@400;500;600&family=IBM+Plex+Mono:wght@400;500&display=swap">'
)
e = html.escape

# ---------------------------------------------------------------------------- queries

ASM = "dataset = alerts | filter alert_source = ENUM.ASM"

# The asset an alert is about. ASM names alerts "<issue> at <host>:<port>",
# "Certificate <name> <hash> will expire on …" or "<domain> has …".
HOST = (
    "| alter host = lowercase(coalesce("
    'arrayindex(regextract(alert_name, " at ([^ :]+)(?::[0-9]+)?$"), 0), '
    'arrayindex(regextract(alert_name, "^Certificate ([^ ]+) "), 0), '
    'arrayindex(regextract(alert_name, "^([A-Za-z0-9*._-]+\\.[A-Za-z]{2,}) "), 0)))\n'
    '| alter host = replex(host, "^\\*\\.", "")'
)

Q_STATES = f"""{ASM}
| alter st = to_string(resolution_status), rc = to_string(resolution_comment)
| alter state = if(st contains "AUTO", "rescan", if(st contains "NEW" or st contains "UNDER", "open", if(rc contains "Auto-resolved", "playbook", "other")))
| comp count() as n by rule_id, state"""

Q_HOSTS = f"""{ASM}
{HOST}
| alter isopen = if(to_string(resolution_status) contains "NEW" or to_string(resolution_status) contains "UNDER", 1, 0)
| filter host != null
| comp count() as alerts, sum(isopen) as open, values(rule_id) as rules, max(_time) as last_seen by host"""

CMDB_KEY = (
    '| alter key = lowercase(if(ip_address != null and ip_address != "", ip_address, '
    'if(fqdn != null and fqdn != "", fqdn, name)))\n    | filter key != null and key != ""'
)

Q_CMDB = f"""{ASM}
{HOST}
| filter host != null | comp count() as n by host
| join type=inner (dataset = servicenow_cmdb_cmdb_ci_raw
    {CMDB_KEY}
    | comp count() as cis by key) as c c.key = host
| fields host, cis"""

GROUP_NAME = (
    "| join type=left (dataset = servicenow_cmdb_sys_user_group_raw | alter gid = sys_id, gname = name "
    "| fields gid, gname | dedup gid) as g g.gid = ag"
)

Q_OWNER_DIRECT = f"""{ASM}
{HOST}
| filter host != null | comp count() as n by host
| join type=inner (dataset = servicenow_cmdb_cmdb_ci_raw
    {CMDB_KEY} and assignment_group != null and assignment_group != ""
    | alter ag = json_extract_scalar(assignment_group, "$.value") | fields key, ag | dedup key) as c c.key = host
{GROUP_NAME}
| fields host, gname"""

Q_OWNER_PARENT = f"""{ASM}
{HOST}
| filter host != null | comp count() as n by host
| join type=inner (dataset = servicenow_cmdb_cmdb_ci_raw
    {CMDB_KEY}
    | alter cid = sys_id | fields key, cid | dedup key, cid) as c c.key = host
| join type=inner (dataset = servicenow_cmdb_cmdb_rel_ci_raw
    | alter mine = json_extract_scalar(child, "$.value"), other = json_extract_scalar(parent, "$.value")
    | fields mine, other | dedup mine, other) as r r.mine = cid
| join type=inner (dataset = servicenow_cmdb_cmdb_ci_raw
    | filter assignment_group != null and assignment_group != ""
    | alter rid = sys_id, ag = json_extract_scalar(assignment_group, "$.value") | fields rid, ag | dedup rid) as o o.rid = other
{GROUP_NAME}
| fields host, gname"""

Q_PROVIDER = f"""{ASM}
{HOST}
| filter host != null | comp count() as n by host
| join type=inner (dataset = external_services
    | alter d = arrayconcat(IPS, DOMAINS) | arrayexpand d
    | alter key = lowercase(d), provider = arrayindex(PROVIDER_NAMES, 0)
    | comp count() as svc by key, provider) as p p.key = host
| fields host, provider, svc"""


def query(client: CortexClient, xql: str, days: int, label: str) -> list[dict]:
    try:
        result = run_query(client, xql, minutes=days * 1440, limit=5000, wait=600)
    except XqlError as exc:
        raise SystemExit(f"✗ {label}: {exc}") from exc
    print(f"  {label}: {len(result.rows)} rows, {result.cost:.2f} quota", file=sys.stderr)
    if result.truncated:
        print(
            f"  ! {label}: {result.matched} matched, only {len(result.rows)} fetched",
            file=sys.stderr,
        )
    return result.rows


# ---------------------------------------------------------------------------- config


@dataclass
class Category:
    name: str
    tier: str
    rules: list[tuple[str, str | None]]  # (name, pinned id)
    techniques: list[str]
    owner: str
    also_involved: list[str]
    steps: list[dict]
    level_today: str
    level_with_additions: str
    additions: list[str]
    exceptions: list[str]
    main_gap: str
    fallback: dict
    watch_rules: list[str] = field(default_factory=list)
    rule_ids: list[str] = field(default_factory=list)


def load_config(path: Path = CONFIG) -> tuple[dict, list[Category]]:
    doc = yaml.safe_load(path.read_text())
    cats = []
    for c in doc["categories"]:
        rules = [(r["name"], r.get("id")) if isinstance(r, dict) else (r, None) for r in c["rules"]]
        cats.append(
            Category(
                name=c["name"],
                tier=c["tier"],
                rules=rules,
                techniques=c["techniques"],
                owner=c["owner"],
                also_involved=c.get("also_involved") or [],
                steps=c["steps"],
                level_today=c["level_today"],
                level_with_additions=c["level_with_additions"],
                additions=c.get("additions") or [],
                exceptions=c.get("exceptions") or [],
                main_gap=c["main_gap"],
                fallback=c["fallback"],
                watch_rules=c.get("watch_rules") or [],
            )
        )
    return doc, cats


def load_techniques(path: Path = TECHNIQUES) -> list[dict]:
    return yaml.safe_load(path.read_text())["techniques"]


def normal(name: str) -> str:
    return " ".join(name.lower().split())


def resolve_rules(
    cats: list[Category], catalogue: list[dict]
) -> tuple[dict[str, list[str]], dict[str, str], list[str]]:
    """Give each category its rule ids. Returns id → categories, id → display name, unresolved names."""
    by_name = {normal(r.get(RULE_NAME) or ""): r.get(RULE_ID) for r in catalogue}
    to_cats: dict[str, list[str]] = {}
    names: dict[str, str] = {}
    missing = []
    for cat in cats:
        cat.rule_ids = []
        for name, pinned in cat.rules:
            rid = pinned or by_name.get(normal(name))
            if not rid:
                missing.append(name)
                continue
            cat.rule_ids.append(rid)
            names.setdefault(rid, name)
            to_cats.setdefault(rid, []).append(cat.name)
    return to_cats, names, missing


# ---------------------------------------------------------------------------- shaping

STATES = ("playbook", "rescan", "other", "open")


def tally_states(rows: list[dict]) -> dict[str, Counter]:
    out: dict[str, Counter] = {}
    for r in rows:
        out.setdefault(r.get("rule_id") or "", Counter())[r["state"]] += int(r["n"])
    return out


def summarise(cat: Category, states: dict[str, Counter], names: dict[str, str]) -> dict:
    """What happened to a category's alerts, as counts and one sentence."""
    total = Counter()
    for rid in cat.rule_ids:
        total.update(states.get(rid, Counter()))
    n = sum(total.values())
    fired = [rid for rid in cat.rule_ids if sum(states.get(rid, Counter()).values())]
    never = [names.get(r, r) for r in fired if not states[r]["playbook"]]
    if not n:
        note = "No alerts in the window."
    else:
        parts = []
        if total["playbook"]:
            parts.append(f"{total['playbook']:,} closed by the Autoclosure playbook without review")
        if total["rescan"]:
            parts.append(f"{total['rescan']:,} resolved by ASM rescan")
        if total["other"]:
            parts.append(f"{total['other']:,} closed another way")
        if total["open"]:
            parts.append(f"{total['open']:,} open")
        note = "No team allocated. " + ", ".join(parts) + "."
        for rid in cat.watch_rules:
            got = states.get(rid, Counter())
            if got["playbook"]:
                note += f" {names.get(rid, rid)}: {got['playbook']} of {sum(got.values())} closed by the playbook."
        if never and len(never) < len(fired):
            note += " Never closed by a playbook: " + ", ".join(never) + "."
        elif never:
            note += " No rule in this category runs a closing playbook."
    return {
        "total": n,
        "open": total["open"],
        "playbook": total["playbook"],
        "rescan": total["rescan"],
        "other": total["other"],
        "note": note,
    }


def fallback(cat: Category | None, provider: str, net: dict) -> str:
    if cat is None:
        return net.get("other", "CAEM (triage)")
    if cat.fallback.get("network"):
        if provider == "On Prem":
            return net.get("On Prem", "NOC")
        if provider in set(net.get("cloud_providers") or []):
            return net.get("cloud", "CNS")
        return net.get("other", "CAEM (triage)")
    return cat.fallback.get("default", "CAEM (triage)")


OWNER, NO_OWNER, NOT_IN = "Owner found", "In CMDB, no owner", "Not in CMDB"


def ownership_rows(hosts, cmdb, direct, parent, providers, to_cats, cats, net) -> list[dict]:
    """One row per asset: where it sits, which categories it is in, and who owns it."""
    order = [c.name for c in cats]
    by_name = {c.name: c for c in cats}
    in_cmdb = {r["host"] for r in cmdb}
    owner: dict[str, tuple[str, str]] = {}
    for route, rows in (("direct", direct), ("via relationship", parent)):
        for r in rows:
            owner.setdefault(r["host"], (r.get("gname") or "Unknown group", route))
    prov: dict[str, Counter] = {}
    for r in providers:
        prov.setdefault(r["host"], Counter())[r.get("provider") or "Unknown"] += int(
            r.get("svc") or 1
        )
    out = []
    for h in hosts:
        host = h["host"]
        rules = h["rules"] if isinstance(h["rules"], list) else [h["rules"]]
        # Alerts from before 2026-01 carry no rule_id; they land in Other.
        names = {c for rid in rules for c in to_cats.get(rid, ["Other"])} or {"Other"}
        catlist = sorted(names, key=lambda c: order.index(c) if c in order else len(order))
        provider = prov[host].most_common(1)[0][0] if host in prov else "Unknown"
        if host in owner:
            status, group, route = OWNER, owner[host][0], owner[host][1]
        else:
            status, group, route = (NO_OWNER if host in in_cmdb else NOT_IN), "", ""
        last = h.get("last_seen")
        out.append(
            {
                "host": host,
                "kind": "IP" if re.fullmatch(r"[0-9.]+", host) else "Domain",
                "provider": provider,
                "categories": catlist,
                "rules": sorted(rules),
                "alerts": int(h["alerts"]),
                "open": int(h.get("open") or 0),
                "last": dt.datetime.fromtimestamp(int(last) / 1000, dt.UTC).strftime("%Y-%m-%d")
                if last
                else "",
                "status": status,
                "group": group,
                "route": route,
                "fallback": "" if group else fallback(by_name.get(catlist[0]), provider, net),
            }
        )
    out.sort(key=lambda r: (r["status"] == OWNER, -r["open"], -r["alerts"], r["host"]))
    return out


# ---------------------------------------------------------------------------- rendering


def document(title: str, body: str, script: str = "") -> str:
    return (
        f'<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        f'<meta name="viewport" content="width=device-width, initial-scale=1">\n<title>{e(title)}</title>\n'
        f"{FONTS}\n<style>\n{CSS.read_text()}</style>\n</head>\n<body>\n{body}\n"
        + (f"<script>\n{script}\n</script>\n" if script else "")
        + "</body>\n</html>\n"
    )


def pct(a: int, b: int) -> str:
    return f"{round(100 * a / b)}%" if b else "–"


def coverage_level(text: str) -> str:
    t = text.lower()
    return "gap" if t.startswith("gap") else "covered" if t.startswith("covered") else "partial"


def _chips(xs: list[str], cls: str = "") -> str:
    if not xs:
        return '<span class="none">None</span>'
    out = []
    for x in xs:
        m = re.match(r"^(M\d{4})\s+(.*)$", x)
        out.append(
            f'<li class="chip {cls}"><code>{m[1]}</code> {e(m[2])}</li>'
            if m
            else f'<li class="chip {cls}">{e(x)}</li>'
        )
    return '<ul class="chips">' + "".join(out) + "</ul>"


def _slug(name: str) -> str:
    return "wf-" + re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


STEP = {
    "auto": ("Automated today", "s-auto"),
    "approve": ("Today, after approval", "s-approve"),
    "manual": ("Manual", "s-manual"),
    "add": ("Needs an integration", "s-add"),
}

FILTER_JS = """(function () {
  var level = "all", q = document.getElementById("q");
  var cards = Array.prototype.slice.call(document.querySelectorAll(".tech"));
  var buttons = document.querySelectorAll("[data-filter]");
  function apply() {
    var t = q.value.trim().toLowerCase(), n = 0;
    cards.forEach(function (c) {
      var ok = (level === "all" || c.dataset.level === level) && (!t || c.dataset.search.indexOf(t) !== -1);
      c.hidden = !ok; if (ok) n++;
    });
    document.getElementById("shown").textContent = n + " shown";
    document.getElementById("empty").hidden = n !== 0;
  }
  function setLevel(v) { level = v; buttons.forEach(function (x) { x.setAttribute("aria-pressed", String(x.dataset.filter === v)); }); }
  buttons.forEach(function (b) { b.addEventListener("click", function () { setLevel(b.dataset.filter); apply(); }); });
  q.addEventListener("input", apply);
  function reveal() {
    var id = decodeURIComponent(location.hash.slice(1)), el = id && document.getElementById(id);
    if (el && el.hidden) { setLevel("all"); q.value = ""; apply(); el.scrollIntoView(); }
  }
  window.addEventListener("hashchange", reveal);
  apply(); reveal();
})();"""


def render_coverage(
    doc: dict,
    cats: list[Category],
    techniques: list[dict],
    summaries: dict[str, dict],
    states: dict[str, Counter],
    days: int,
    generated: str,
) -> str:
    byid = {r["id"]: r for r in techniques}
    cnt = Counter(coverage_level(r["coverage"]) for r in techniques)
    all_states = Counter()
    for c in states.values():
        all_states.update(c)
    total = sum(all_states.values())
    fired = [rid for rid, c in states.items() if sum(c.values())]
    pb_rules = sum(1 for rid in fired if states[rid]["playbook"])

    trs, wf = [], []
    for c in cats:
        s = summaries[c.name]
        techs = [t for t in c.techniques if t in byid]
        lv = [coverage_level(byid[t]["coverage"]) for t in techs]
        k = {x: lv.count(x) for x in ("covered", "partial", "gap")}
        tl = "".join(
            f'<a class="tl {lvl}" href="#{t}" title="{e(byid[t]["technique"])}">{t}</a>'
            for t, lvl in zip(techs, lv, strict=True)
        )
        bar = "".join(
            f'<span class="{cls}" style="flex:{k[a]}"></span>'
            for a, cls in (("covered", "o"), ("partial", "c"), ("gap", "n"))
            if k[a]
        )
        trs.append(
            f'<tr><th scope="row"><a href="#{_slug(c.name)}">{e(c.name)}</a><span class="sub">{e(c.tier)}</span></th>'
            f'<td class="num">{len(c.rules)}</td><td class="num">{s["total"]:,}<span class="sub">{s["open"]} open</span></td>'
            f'<td><div class="tls">{tl}</div></td>'
            f'<td><div class="mini" role="img" aria-label="{k["covered"]} covered, {k["partial"]} partial, {k["gap"]} gap">{bar}</div>'
            f'<div class="counts"><span class="ok">{k["covered"]}</span> / <span class="warn">{k["partial"]}</span> / <span class="bad">{k["gap"]}</span></div></td>'
            f'<td class="today">{e(s["note"])}</td>'
            f'<td><span class="lvl">{e(c.level_today.split(" ")[0])}</span> → <span class="lvl hi">{e(c.level_with_additions.split(" ")[0])}</span></td></tr>'
        )
        steps = "".join(
            f'<li class="{STEP[st["state"]][1]}"><span class="phase">{e(st["phase"])}</span><span class="what">{e(st["action"])}</span>'
            f'<span class="state">{STEP[st["state"]][0]}</span></li>'
            for st in c.steps
        )
        lis = lambda xs, none: "".join(f"<li>{e(x)}</li>" for x in xs) or f"<li>{none}</li>"  # noqa: E731
        wf.append(f'''<article class="wf" id="{_slug(c.name)}">
  <header class="wfhead"><div><h3>{e(c.name)}</h3><p class="meta"><span>{e(c.tier)}</span><span>{len(c.rules)} rules</span><span>{s["total"]:,} alerts in {days} days, {s["open"]} open</span></p></div>
  <div class="levels"><div><span class="cap">Today</span><span class="lvl">{e(c.level_today)}</span></div><div><span class="cap">With additions</span><span class="lvl hi">{e(c.level_with_additions)}</span></div></div></header>
  <p class="today-box"><b>Today:</b> {e(s["note"])}</p>
  <div class="wfgrid">
    <div class="field"><h4>Proposed owner</h4><p class="owner">{e(c.owner)}</p><h4 class="mt">Also involved</h4><ul class="plain">{lis(c.also_involved, "None")}</ul></div>
    <div class="field"><h4>Workflow</h4><ol class="steps">{steps}</ol></div>
  </div>
  <div class="wfgrid2">
    <div class="field"><h4>Main gap</h4><p>{e(c.main_gap)}</p><h4 class="mt">Additions that raise the level</h4><ul class="plain">{lis(c.additions, "None needed")}</ul></div>
    <div class="field"><h4>Rule exceptions</h4><ul class="plain">{lis(c.exceptions, "None")}</ul></div>
  </div>
</article>''')

    cards = []
    for r in techniques:
        lv = coverage_level(r["coverage"])
        nc = r.get("not_configured") or ""
        search = " ".join(str(v) for v in r.values()).lower()
        cards.append(f'''<article class="tech {lv}" id="{e(r["id"])}" data-level="{lv}" data-search="{e(search)}">
  <header><div class="idline"><code class="tid">{e(r["id"])}</code><span class="pill {lv}">{e(r["coverage"])}</span></div>
  <h3>{e(r["technique"])}</h3><p class="meta"><span class="tactic">{e(r["tactic"])}</span><span>{" · ".join(e(x) for x in r["categories"])}</span></p></header>
  {f'<p class="note">{e(r["note"])}</p>' if r.get("note") else ""}
  <div class="field"><h4>ATT&amp;CK mitigations</h4>{_chips(r["mitigations"], "mit")}</div>
  <div class="grid3"><div class="field"><h4>Playbooks</h4>{_chips(r["playbooks"])}</div>
  <div class="field"><h4>Scripts</h4>{_chips(r["scripts"])}</div>
  <div class="field"><h4>Integrations (configured)</h4>{_chips(r["integrations"])}</div></div>
  {f'<div class="field"><h4>Installed but not configured, or missing</h4><p class="missing">{e(nc)}</p></div>' if nc else ""}
</article>''')
    gaps = "".join(
        f'<li><a href="#{e(r["id"])}"><code>{e(r["id"])}</code></a> {e(r["technique"])}</li>'
        for r in techniques
        if coverage_level(r["coverage"]) == "gap"
    )
    as_of = doc.get("as_of", "")

    body = f'''<div class="wrap">
  <section>
    <h1>ASM ATT&amp;CK Coverage</h1>
    <p class="lede">The ATT&amp;CK techniques behind each ASM rule category, the XSIAM PROD content that covers them, which teams handle ASM findings today, and a proposed workflow per category with the level of automation PROD can reach.</p>
    <p class="source">Alert figures: XSIAM PROD, last {days} days, generated {generated} · Content inventory and team-allocation review: {e(as_of)}</p>
    <nav class="toc" aria-label="Sections"><a href="#teams">Team allocation today</a><a href="#categories">Coverage by rule category</a><a href="#workflows">Workflows by category</a><a href="#techniques">Techniques</a></nav>
  </section>

  <section class="section" id="teams">
    <h2 class="sec">Team allocation today</h2>
    <div class="panel callout">
      <h2>No ASM rule or category is allocated to a team</h2>
      <p>As of the {e(as_of)} review, no playbook in XSIAM PROD or XSOAR PROD assigns an ASM finding to a team, queue, owner or ServiceNow assignment group, and XSOAR has no ASM incident type or playbook.</p>
      <div class="figs">
        <div><b>{total:,}</b><span>ASM alerts, {days} days</span></div>
        <div class="bad"><b>{all_states["playbook"]:,}</b><span>closed by Autoclosure ({pct(all_states["playbook"], total)})</span></div>
        <div><b>{all_states["rescan"]:,}</b><span>resolved by ASM rescan</span></div>
        <div><b>{all_states["other"]:,}</b><span>closed another way</span></div>
        <div class="bad"><b>{all_states["open"]:,}</b><span>open</span></div>
      </div>
    </div>
    <div class="summary">
      <div class="panel">
        <h2>What happens to an ASM alert</h2>
        <ul>
          <li><b>{pb_rules} of the {len(fired)} rules that fired had alerts closed by Key - CDA - ASM Alert Autoclosure.</b> It runs the scanner check, tags the alert, then closes it as "Auto-resolved", whatever the check found.</li>
          <li><b>{len(fired) - pb_rules} rules had no alert closed by a playbook.</b> Their alerts stay open until an ASM rescan stops seeing the finding.</li>
          <li><b>The stock ASM flow is installed but idle.</b> Cortex ASM - ASM Alert (service-owner email, remediation guidance) and its copy Key - CDA - ASM Alerts ran on no ASM alert at the review.</li>
        </ul>
      </div>
      <div class="panel">
        <h2>Routing that exists and can be reused</h2>
        <ul>
          <li><b>Team catalogue.</b> The XSIAM list CDA_AssignmentGroupsLabels names the security and IT teams (below).</li>
          <li><b>App ownership.</b> The list Key-ServiceOfferings maps each application (TLA) to a ServiceNow assignment group, owner and group manager, refreshed from ServiceNow. The FIM playbooks use it to route a host to its owner's assignment group.</li>
          <li><b>Field-driven routing.</b> Key - CDA - Paging Operations opens a ServiceNow incident to the alert's assignment-group field; Key - CDA - Administrative Tasks sets the team name.</li>
          <li><b>XSOAR queues.</b> XSOAR playbooks set a queue (SOC-SIEM, SOC-PHISH, SOC-AUTOMATION) and a team name. XSIAM cases forwarded to XSOAR run Key - XDR Generic Incident and land in SOC-SIEM / SOC.</li>
        </ul>
      </div>
    </div>
    <div class="summary">
      <div class="panel">
        <h2>Teams in the catalogue that ASM workflows need</h2>
        <ul class="teams">
          <li><code>CAEM</code> Cyber Adversary &amp; Exposure Management</li><li><code>NOC</code> Network Operations</li>
          <li><code>CNS</code> Cloud Network Services</li><li><code>AppSec</code> Application Security</li>
          <li><code>IAM</code> Identity and Access Management</li><li><code>CTR</code> Cyber Threat Response</li>
          <li><code>ThreatIntel</code> Threat Intelligence</li><li><code>EUT</code> End User Technology</li>
          <li><code>LitSupport</code> Information Protection</li><li><code>SecEng</code> Security Engineering</li>
        </ul>
      </div>
      <div class="panel">
        <h2>What ASM routing still needs</h2>
        <ul>
          <li>An ASM alert names a hostname, IP or domain, not an application. See the ownership-gaps page for how many assets the CMDB can place.</li>
          <li>Some owners are not in the catalogue: DNS zone owner, domain registrar owner, PKI, Fraud / Brand Protection and Comms.</li>
          <li>XSOAR's team names (for example SOC) do not match the catalogue labels (CTR). Pick one vocabulary for XSIAM.</li>
        </ul>
      </div>
    </div>
  </section>

  <section class="section" id="categories">
    <h2 class="sec">Coverage by rule category</h2>
    <p class="intro">One row per ASM rule category. A technique can belong to more than one category. Select a category to open its workflow, or a technique ID to open its entry.</p>
    <div class="panel"><div class="tablewrap"><table class="wide-table">
      <thead><tr><th scope="col">Rule category</th><th scope="col" class="num">Rules</th><th scope="col" class="num">Alerts, {days} d</th><th scope="col">Techniques</th><th scope="col">Covered / Partial / Gap</th><th scope="col">Handled today</th><th scope="col">Automation level</th></tr></thead>
      <tbody>{"".join(trs)}</tbody>
    </table></div></div>
  </section>

  <section class="section" id="workflows">
    <h2 class="sec">Workflows by category</h2>
    <p class="intro">A proposed workflow for each category. No team allocation exists today, so every owner is a proposal drawn from the team catalogue and needs confirming with that team.</p>
    <div class="panel">
      <h2>Automation levels</h2>
      <ul class="levelkey">
        <li><b>L1 Enrich</b>Context is gathered automatically.</li>
        <li><b>L2 Route</b>A ticket reaches the owning team automatically, with context and remediation guidance.</li>
        <li><b>L3 Act with approval</b>The playbook contains or remediates after an analyst approves.</li>
        <li><b>L4 Remediate and verify</b>No human step. The confirmation scan closes the alert.</li>
      </ul>
      <div class="statekey"><span style="--k:var(--ok)">Automated today</span><span style="--k:var(--info)">Today, after approval</span><span style="--k:var(--warn)">Manual</span><span style="--k:var(--bad)">Needs an integration</span></div>
    </div>
    <div class="wflist">{"".join(wf)}</div>
  </section>

  <section class="section" id="techniques">
    <h2 class="sec">Techniques</h2>
    <div class="summary">
      <div class="panel">
        <h2>Coverage of {len(techniques)} techniques</h2>
        <div class="bar" role="img" aria-label="{cnt["covered"]} covered, {cnt["partial"]} partial, {cnt["gap"]} gap"><span class="o" style="flex:{cnt["covered"]}"></span><span class="c" style="flex:{cnt["partial"]}"></span><span class="n" style="flex:{cnt["gap"]}"></span></div>
        <div class="legend"><span><b>{cnt["covered"]}</b>covered</span><span><b>{cnt["partial"]}</b>partial</span><span><b>{cnt["gap"]}</b>gap</span></div>
        <p class="count">Covered: an end-to-end playbook path exists on a configured integration. Partial: enrichment or some steps only. Gap: nothing technique-specific. Coverage means the content is available; ASM alerts do not run it today.</p>
      </div>
      <div class="panel"><h2>Gaps</h2><ul class="gaplist">{gaps}</ul></div>
    </div>
    <div class="controls" role="toolbar" aria-label="Filter techniques">
      <button type="button" data-filter="all" aria-pressed="true">All {len(techniques)}</button>
      <button type="button" data-filter="covered" aria-pressed="false">Covered {cnt["covered"]}</button>
      <button type="button" data-filter="partial" aria-pressed="false">Partial {cnt["partial"]}</button>
      <button type="button" data-filter="gap" aria-pressed="false">Gap {cnt["gap"]}</button>
      <input id="q" type="search" placeholder="Search technique, mitigation, playbook…" aria-label="Search techniques">
      <span class="count" id="shown"></span>
    </div>
    <div class="list">{"".join(cards)}<p class="empty" id="empty" hidden>No techniques match this filter.</p></div>
  </section>

  <footer>
    <p>Alert outcomes are read live from the alerts dataset. The technique content inventory (config/asm_techniques.yaml), the workflows (config/asm_categories.yaml) and the team-allocation review are authored and dated {e(as_of)}.</p>
    <p>Mitigations are ATT&amp;CK's own list for each technique. Detection rules were not in scope.</p>
  </footer>
</div>'''
    return document("ASM ATT&CK Coverage", body, FILTER_JS)


REGISTER_JS = """(function () {
  var rows = Array.prototype.slice.call(document.querySelectorAll("#rows tr"));
  var fs = document.getElementById("fs"), fc = document.getElementById("fc"), fp = document.getElementById("fp"), fo = document.getElementById("fo"), q = document.getElementById("q");
  function apply() {
    var t = q.value.trim().toLowerCase(), n = 0;
    rows.forEach(function (r) {
      var ok = (!fs.value || r.dataset.status === fs.value) && (!fc.value || r.dataset.cat.split("|").indexOf(fc.value) !== -1)
        && (!fp.value || r.dataset.prov === fp.value) && (!fo.checked || r.dataset.open === "1") && (!t || r.dataset.s.indexOf(t) !== -1);
      r.hidden = !ok; if (ok) n++;
    });
    document.getElementById("shown").textContent = n + " of " + rows.length + " assets";
    document.getElementById("empty").hidden = n !== 0;
  }
  [fs, fc, fp, fo].forEach(function (el) { el.addEventListener("change", apply); });
  q.addEventListener("input", apply);
  apply();
})();"""


def breakdown(rows: list[dict], keys: list[str], keyf, fb) -> list[tuple]:
    out = []
    for k in keys:
        sub = [r for r in rows if k in keyf(r)]
        if not sub:
            continue
        c = Counter(r["status"] for r in sub)
        teams = Counter(fb(k, r) for r in sub if r["status"] != OWNER)
        out.append(
            (
                k,
                len(sub),
                c[OWNER],
                c[NO_OWNER],
                c[NOT_IN],
                sum(1 for r in sub if r["status"] != OWNER and r["open"]),
                ", ".join(x for x, _ in teams.most_common(3)) or "–",
            )
        )
    return out


def _btable(data: list[tuple], first: str) -> str:
    trs = "".join(
        f'<tr><th scope="row">{e(k)}</th><td class="num">{n}</td><td><div class="sbar" role="img" '
        f'aria-label="{o} owner found, {cm} in CMDB without owner, {nc} not in CMDB"><span class="o" style="flex:{o}"></span>'
        f'<span class="c" style="flex:{cm}"></span><span class="n" style="flex:{nc}"></span></div></td>'
        f'<td class="num ok">{o}</td><td class="num warn">{cm}</td><td class="num bad">{nc}</td><td class="num">{pct(o, n)}</td>'
        f'<td class="num">{op}</td><td>{e(fb)}</td></tr>'
        for k, n, o, cm, nc, op, fb in data
    )
    return (
        '<div class="tablewrap"><table class="bt"><thead><tr>'
        f'<th scope="col">{first}</th><th scope="col" class="num">Assets</th><th scope="col">Ownership</th>'
        '<th scope="col" class="num">Owner found</th><th scope="col" class="num">In CMDB, no owner</th>'
        '<th scope="col" class="num">Not in CMDB</th><th scope="col" class="num">Owned</th>'
        '<th scope="col" class="num">Unowned with open alerts</th><th scope="col">Proposed fallback</th>'
        f"</tr></thead><tbody>{trs}</tbody></table></div>"
    )


def render_ownership(
    rows: list[dict], cats: list[Category], net: dict, days: int, generated: str
) -> str:
    n = len(rows)
    s = Counter(r["status"] for r in rows)
    unowned = [r for r in rows if r["status"] != OWNER]
    alerts_all, alerts_un = sum(r["alerts"] for r in rows), sum(r["alerts"] for r in unowned)
    open_all, open_un = sum(r["open"] for r in rows), sum(r["open"] for r in unowned)
    by_name = {c.name: c for c in cats}
    order = [c.name for c in cats] + ["Other"]
    used = [c for c in order if any(c in r["categories"] for r in rows)]
    provs = [p for p, _ in Counter(r["provider"] for r in rows).most_common()]
    bycat = breakdown(
        rows,
        used,
        lambda r: r["categories"],
        lambda k, r: fallback(by_name.get(k), r["provider"], net),
    )
    byprov = breakdown(rows, provs, lambda r: [r["provider"]], lambda k, r: r["fallback"])
    groups = Counter(r["group"] for r in rows if r["group"])
    grp_li = (
        "".join(
            f"<li><b>{e(g)}</b> <span class='muted'>{c} assets</span></li>"
            for g, c in groups.most_common()
        )
        or "<li>None</li>"
    )
    cls = {OWNER: "s-o", NO_OWNER: "s-c", NOT_IN: "s-n"}
    trs = []
    for r in rows:
        own = (
            f'{e(r["group"])}<span class="sub">{e(r["route"])}</span>'
            if r["group"]
            else f'<span class="muted">Fallback:</span> {e(r["fallback"])}'
        )
        search = " ".join(
            [
                r["host"],
                r["provider"],
                r["status"],
                r["group"],
                r["fallback"],
                *r["categories"],
                *r["rules"],
            ]
        ).lower()
        trs.append(
            f'<tr data-status="{e(r["status"])}" data-cat="{e("|".join(r["categories"]))}" data-prov="{e(r["provider"])}" '
            f'data-open="{1 if r["open"] else 0}" data-s="{e(search)}">'
            f'<td class="asset"><code>{e(r["host"])}</code><span class="sub">{r["kind"]} · {e(r["provider"])}</span></td>'
            f'<td><span class="st {cls[r["status"]]}">{e(r["status"])}</span></td><td>{own}</td>'
            f'<td class="cats">{"<br>".join(e(c) for c in r["categories"])}<span class="sub">{e(", ".join(r["rules"]))}</span></td>'
            f'<td class="num">{r["alerts"]}</td><td class="num{" hot" if r["open"] else ""}">{r["open"]}</td><td class="num">{r["last"]}</td></tr>'
        )
    opt = lambda xs: "".join(f'<option value="{e(x)}">{e(x)}</option>' for x in xs)  # noqa: E731

    body = f'''<div class="wrap">
  <section>
    <h1>ASM Ownership Gaps</h1>
    <p class="lede">Every asset named on an ASM alert in the last {days} days, and whether an owning team can be found for it from the ServiceNow CMDB data in XSIAM. Assets without an owner get a proposed fallback team, so a workflow can still route them.</p>
    <p class="source">XSIAM PROD · ASM alerts, last {days} days, generated {generated} · ServiceNow CMDB as ingested into XSIAM · ASM external services</p>
  </section>
  <section class="stats">
    <div class="stat"><b>{n}</b><span>assets on ASM alerts</span></div>
    <div class="stat ok"><b>{s[OWNER]}</b><span>owner found ({pct(s[OWNER], n)})</span></div>
    <div class="stat bad"><b>{n - s[OWNER]}</b><span>no owner ({pct(n - s[OWNER], n)})</span></div>
    <div class="stat"><b>{alerts_un:,}</b><span>of {alerts_all:,} alerts on unowned assets</span></div>
    <div class="stat bad"><b>{open_un}</b><span>of {open_all} open alerts on unowned assets</span></div>
  </section>
  <section class="panel">
    <h2>Where ownership breaks down</h2>
    <div class="bigbar" role="img" aria-label="{s[OWNER]} owner found, {s[NO_OWNER]} in CMDB without owner, {s[NOT_IN]} not in CMDB"><span class="o" style="flex:{s[OWNER]}"></span><span class="c" style="flex:{s[NO_OWNER]}"></span><span class="n" style="flex:{s[NOT_IN]}"></span></div>
    <div class="key"><span style="--k:var(--ok)">Owner found: {s[OWNER]}</span><span style="--k:var(--warn)">In CMDB, no owner: {s[NO_OWNER]}</span><span style="--k:var(--bad)">Not in CMDB: {s[NOT_IN]}</span></div>
    <ul class="plain">
      <li><b>In CMDB, no owner.</b> The asset matches a CMDB record, but only an IP-address, network-interface or DNS-alias record that carries no owner, and no relationship leads to one that does.</li>
      <li><b>Not in CMDB.</b> No CMDB record has this IP or name. Most are web names behind a CDN, cloud or SaaS provider, and certificate names.</li>
      <li><b>ASM's own attribution.</b> ASM can tag IP ranges and domains with a business unit; at the last check none of its external services carried one.</li>
    </ul>
  </section>
  <section class="panel">
    <h2>By rule category</h2>
    <p class="muted">An asset with findings in several categories counts once in each, so its open alerts may come from another category.</p>
    {_btable(bycat, "Rule category")}
  </section>
  <section class="panel">
    <h2>By hosting provider</h2>
    <p class="muted">The provider ASM recorded for the asset's service. Unknown: the asset has no current ASM service record, mostly certificate names.</p>
    {_btable(byprov, "Provider")}
  </section>
  <section class="grid2">
    <div class="panel"><h2>Owners the CMDB returns</h2><ul class="groups">{grp_li}</ul></div>
    <div class="panel">
      <h2>Closing the gap</h2>
      <ul class="plain">
        <li><b>Route by fallback now.</b> Network findings go by provider (on-prem to NOC, cloud to CNS); application findings go to AppSec, login portals to IAM, inventory to CAEM.</li>
        <li><b>Configure ASM attribution.</b> Tag IP ranges and domains with a business unit in ASM, so the owner arrives on every finding.</li>
        <li><b>Link DNS names to applications in ServiceNow.</b> The Infoblox DNS records carry no owner. Linked to their application, they would resolve through the existing application-owner table (Key-ServiceOfferings).</li>
        <li><b>Map CDN properties to applications.</b> The CDN configuration knows which application each hostname serves.</li>
      </ul>
    </div>
  </section>
  <section class="panel" id="register">
    <h2>Asset register</h2>
    <div class="controls" role="toolbar" aria-label="Filter assets">
      <label for="fs">Ownership <select id="fs"><option value="">All</option>{opt([OWNER, NO_OWNER, NOT_IN])}</select></label>
      <label for="fc">Category <select id="fc"><option value="">All</option>{opt(used)}</select></label>
      <label for="fp">Provider <select id="fp"><option value="">All</option>{opt(provs)}</select></label>
      <label for="fo"><input type="checkbox" id="fo"> Open alerts only</label>
      <input type="search" id="q" placeholder="Search asset, rule, team…" aria-label="Search assets">
      <span class="count" id="shown"></span>
    </div>
    <div class="tablewrap"><table class="reg">
      <thead><tr><th scope="col">Asset</th><th scope="col">Ownership</th><th scope="col">Owner, or proposed fallback</th><th scope="col">Categories and rules</th><th scope="col" class="num">Alerts</th><th scope="col" class="num">Open</th><th scope="col" class="num">Last seen</th></tr></thead>
      <tbody id="rows">{"".join(trs)}</tbody>
    </table></div>
    <p class="empty" id="empty" hidden>No assets match these filters.</p>
  </section>
  <footer>
    <p>Method: the asset is read from each ASM alert's name (host, IP or certificate name; a leading wildcard is dropped) and matched to CMDB records by IP address, FQDN or name. An owner is the record's assignment group; where the record has none, the assignment group of its parent in the CMDB relationship table is used.</p>
    <p>The CMDB data is XSIAM's copy of ServiceNow, not a live query. Fallback teams are proposals (config/asm_categories.yaml) and need confirming with each team.</p>
  </footer>
</div>'''
    return document("ASM Ownership Gaps", body, REGISTER_JS)


# ---------------------------------------------------------------------------- output

CSV_COLUMNS = [
    "Asset",
    "Type",
    "Provider",
    "Categories",
    "Rules",
    "Alerts",
    "Open",
    "Last seen",
    "Ownership",
    "Owner group",
    "Owner route",
    "Proposed fallback team",
]


def safe_dir(raw: Path) -> Path:
    out = raw.expanduser().resolve()
    if out == REPO or REPO in out.parents:
        raise SystemExit(
            f"refusing to write tenant data inside the repository ({out}). The pages name tenant hosts; use {DEFAULT_OUT}"
        )
    out.mkdir(parents=True, exist_ok=True)
    return out


def write(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    os.chmod(path, 0o600)
    print(f"✓ {path}")


def write_csv(path: Path, rows: list[dict]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        w = csv.writer(handle)
        w.writerow(CSV_COLUMNS)
        for r in rows:
            w.writerow(
                [
                    r["host"],
                    r["kind"],
                    r["provider"],
                    "; ".join(r["categories"]),
                    "; ".join(r["rules"]),
                    r["alerts"],
                    r["open"],
                    r["last"],
                    r["status"],
                    r["group"],
                    r["route"],
                    r["fallback"],
                ]
            )
    os.chmod(path, 0o600)
    print(f"✓ {path}")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="asm_pages",
        description="Rebuild the ASM ATT&CK coverage page and the ASM ownership-gaps page as standalone HTML.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument(
        "--page",
        choices=["coverage", "ownership", "all"],
        default="all",
        help="which page to build (default all)",
    )
    ap.add_argument("--days", type=int, default=90, help="ASM alert window in days (default 90)")
    ap.add_argument(
        "--out-dir",
        type=Path,
        default=DEFAULT_OUT,
        help=f"where to write (default {DEFAULT_OUT}; refused inside the repo)",
    )
    ap.add_argument(
        "-p", "--profile", default=None, help="credentials profile (default: the default profile)"
    )
    ap.add_argument("--timeout", type=int, default=60, help="REST timeout in seconds")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    out = safe_dir(args.out_dir)
    doc, cats = load_config()
    client = CortexClient.from_profile(args.profile, timeout=args.timeout)
    to_cats, names, missing = resolve_rules(cats, fetch_rules(client))
    if missing:
        print(
            f"  ! rule names not in the catalogue (add an id: in {CONFIG.name}): {', '.join(missing)}",
            file=sys.stderr,
        )
    generated = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    if args.page in ("coverage", "all"):
        states = tally_states(query(client, Q_STATES, args.days, "alert outcomes by rule"))
        summaries = {c.name: summarise(c, states, names) for c in cats}
        write(
            out / "ASM-ATTACK-Coverage.html",
            render_coverage(doc, cats, load_techniques(), summaries, states, args.days, generated),
        )
    if args.page in ("ownership", "all"):
        hosts = query(client, Q_HOSTS, args.days, "assets on ASM alerts")
        rows = ownership_rows(
            hosts,
            query(client, Q_CMDB, args.days, "CMDB matches"),
            query(client, Q_OWNER_DIRECT, args.days, "CMDB owners, direct"),
            query(client, Q_OWNER_PARENT, args.days, "CMDB owners, via relationship"),
            query(client, Q_PROVIDER, args.days, "hosting providers"),
            to_cats,
            cats,
            doc.get("network_fallback") or {},
        )
        write(
            out / "ASM-Ownership-Gaps.html",
            render_ownership(rows, cats, doc.get("network_fallback") or {}, args.days, generated),
        )
        write_csv(out / "asm_ownership_gaps.csv", rows)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
