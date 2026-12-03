"""Check the tenant's custom playbooks against Confluence, and publish the pages that are missing.

    # the plan: which playbooks have a page, which do not, which pages are behind (reads only)
    python scripts/publish_playbook_docs.py --parent <page id> \
        --from-dir ~/xsiam/output/playbook-docs-2026-11-09

    # the same against the tenant as it is now, keeping what it answered
    python scripts/publish_playbook_docs.py --parent <page id> \
        --save-dir ~/xsiam/output/playbook-docs-$(date +%F)

    # look at what would be sent, as Confluence storage markup
    python scripts/publish_playbook_docs.py --parent <page id> --from-dir ... \
        --preview ~/xsiam/output/confluence-preview

    # write: one page first, then the rest
    python scripts/publish_playbook_docs.py --parent <page id> --from-dir ... \
        --only "Key - CDA - VPN Alerts" --apply
    python scripts/publish_playbook_docs.py --parent <page id> --from-dir ... --apply

    # refresh the pages this script made whose playbook has changed since
    python scripts/publish_playbook_docs.py --parent <page id> --apply --update

The three steps
---------------
1. **XSIAM.** The playbooks and their run history are read exactly as
   ``document_playbooks.py`` reads them (same ``--profile``, ``--days``,
   ``--from-dir``, ``--save-dir``, ``--audit``), and each page starts as the
   Markdown that script renders. Only tenant-made playbooks are taken unless
   ``--include-system`` is given.
2. **Confluence.** Every page below ``--parent`` is listed and matched to a
   playbook by title. A matched page's body is read for the ``Tenant Version``
   it was written from: equal to the playbook's version is *current*, lower is
   *stale*.
3. **Publish**, with ``--apply`` only. A playbook with no page gets one, as a
   child of ``--parent``. ``--update`` also rewrites stale pages, but only the
   ones that carry this script's mark; a page somebody made or reworked by hand
   is reported and left alone unless ``--force`` names the risk. Each write is
   read back and compared.

How Confluence is reached
-------------------------
There is no Confluence credential on this machine. The pages are read and
written through the Atlassian Confluence Cloud integration of an XSIAM tenant
(``--confluence-profile``, DEV by default), by running its commands in the war
room of ``--investigation`` with ``POST /xsoar/entry/execute/sync``. So every
call leaves an entry in that war room, and the pages are authored by the
integration's service account. Arguments travel in the request's ``args`` map,
not in the command line, so a page body needs no quoting.

The pages hold alert names, mailbox addresses and the arguments playbooks pass,
so ``--preview`` and ``--save-dir`` are refused inside the repository.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
import time
import urllib.parse
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from html import escape
from pathlib import Path

import urllib3

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import document_playbooks as dp  # noqa: E402

MARK = "publish_playbook_docs.py"
# the pages made by hand say "Version on tenant", some of them in a table cell
VERSION_RE = re.compile(r"(?:Tenant Version|Version on tenant)(?:\s|:|<[^>]+>)*(\d+)")
TOO_LARGE = "uploaded as a file"
ERROR_ENTRY = 4
SEARCH_PAGE = 50
CREATE_ATTEMPTS = 3
LANDED_WAIT = 30  # seconds for Confluence's search to see a page that was just made
RETRY_WAITS = (
    5,
    15,
    30,
    60,
    120,
    120,
    120,
    120,
    120,
)  # seconds; the tenant's gateway answers 500 in bursts

# ---------------------------------------------------------------------------
# Markdown (the subset document_playbooks.py writes) -> Confluence storage
# ---------------------------------------------------------------------------

LINK_RE = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")
# runs of three or more asterisks are decoration in task names, and stay as typed
BOLD_RE = re.compile(r"(?<!\*)\*\*(?=[^\s*])(.+?)(?<=[^\s*])\*\*(?!\*)")
STAR_RE = re.compile(r"(?<![\w*=])\*(?=[^\s*])(.+?)(?<=[^\s*])\*(?![\w*])")
UNDER_RE = re.compile(r"(?<![\w])_(?=\S)(.+?)(?<=\S)_(?![\w])")


def page_link(title: str, text: str) -> str:
    body = text.replace("]]>", "]]]]><![CDATA[>")
    return (
        f'<ac:link><ri:page ri:content-title="{escape(title, quote=True)}" />'
        f"<ac:plain-text-link-body><![CDATA[{body}]]></ac:plain-text-link-body></ac:link>"
    )


def inline(text: str, titles: dict[str, str]) -> str:
    """One line of Markdown as storage markup. ``titles`` maps a page slug to its title."""
    held: list[str] = []  # finished link markup, kept out of the way of escaping

    def hold(markup: str) -> str:
        held.append(markup)
        return f"\x00{len(held) - 1}\x00"

    def link(m: re.Match) -> str:
        label, target = m.group(1), m.group(2).strip()
        if re.match(r"https?://", target):
            return hold(f'<a href="{escape(target, quote=True)}">{escape(label, quote=False)}</a>')
        slug = target.rsplit("/", 1)[-1].removesuffix(".md")
        if slug in titles:
            return hold(page_link(titles[slug], label))
        return label

    out: list[str] = []
    for i, part in enumerate(re.split(r"`([^`]*)`", text)):
        if i % 2:
            out.append(f"<code>{escape(part, quote=False)}</code>")
            continue
        part = escape(LINK_RE.sub(link, part), quote=False)
        part = BOLD_RE.sub(r"<strong>\1</strong>", part)
        part = STAR_RE.sub(r"<em>\1</em>", part)
        part = UNDER_RE.sub(r"<em>\1</em>", part)
        out.append(re.sub(r"\x00(\d+)\x00", lambda m: held[int(m.group(1))], part))
    return "".join(out)


def split_row(line: str) -> list[str]:
    line = line.strip()
    if line.startswith("|"):
        line = line[1:]
    if line.endswith("|") and not line.endswith("\\|"):
        line = line[:-1]
    return [c.replace("\\|", "|").strip() for c in re.split(r"(?<!\\)\|", line)]


def table_markup(lines: list[str], titles: dict[str, str]) -> str:
    rows = [split_row(line) for line in lines]
    header: list[str] | None = None
    if len(rows) > 1 and all(re.fullmatch(r":?-{3,}:?", c) for c in rows[1]):
        header, rows = rows[0], rows[2:]
    out = ['<table data-layout="wide"><tbody>']
    keyed = header is not None and not any(header)  # the two-column facts table
    if header and not keyed:
        cells = "".join(f"<th><p>{inline(c, titles)}</p></th>" for c in header)
        out.append(f"<tr>{cells}</tr>")
    for row in rows:
        cells = []
        for n, c in enumerate(row):
            tag = "th" if keyed and n == 0 else "td"
            cells.append(f"<{tag}><p>{inline(c, titles)}</p></{tag}>")
        out.append(f"<tr>{''.join(cells)}</tr>")
    out.append("</tbody></table>")
    return "".join(out)


def markdown_to_storage(md: str, titles: dict[str, str]) -> str:
    """Storage markup for one rendered playbook page, without its title line and footer."""
    lines = md.rstrip().splitlines()
    # the generator's own footer: a rule, then one italic "Generated from" line
    for n in range(len(lines) - 1, max(len(lines) - 6, 0), -1):
        if lines[n].strip() == "---":
            lines = lines[:n]
            break
    out: list[str] = []
    para: list[str] = []

    def flush() -> None:
        if para:
            out.append(f"<p>{inline(' '.join(para), titles)}</p>")
            para.clear()

    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if not stripped:
            flush()
        elif stripped.startswith("# "):
            flush()  # the page title; Confluence shows its own
        elif m := re.match(r"(#{2,6}) (.*)", stripped):
            flush()
            level = len(m.group(1)) - 1
            out.append(f"<h{level}>{inline(m.group(2), titles)}</h{level}>")
        elif stripped == "---":
            flush()
            out.append("<hr />")
        elif stripped.startswith("|"):
            flush()
            block = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                block.append(lines[i])
                i += 1
            out.append(table_markup(block, titles))
            continue
        elif stripped.startswith("- "):
            flush()
            items = []
            while i < len(lines) and lines[i].strip().startswith("- "):
                items.append(f"<li><p>{inline(lines[i].strip()[2:], titles)}</p></li>")
                i += 1
            out.append(f"<ul>{''.join(items)}</ul>")
            continue
        else:
            para.append(stripped)
        i += 1
    flush()
    return "".join(out)


def summary_panel(doc: dp.Doc, pull: dp.Pull) -> str:
    facts = [
        "<strong>Summary</strong>",
        f"Playbook ID: <code>{escape(doc.pid, quote=False)}</code>",
        f"Tenant Version: {escape(str(doc.data.get('version', '')), quote=False)}",
        f"Tasks: {len(doc.data.get('tasks') or {})}",
        f"Read from {escape(pull.tenant, quote=False)} on {escape(pull.pulled_at, quote=False)}",
        f"Generated by <code>scripts/{MARK}</code> in the XSIAM toolkit. A refresh replaces "
        "this page, so change the playbook on the tenant and not the text here.",
    ]
    return (
        '<ac:structured-macro ac:name="info" ac:schema-version="1"><ac:rich-text-body>'
        f"<p>{'<br />'.join(facts)}</p></ac:rich-text-body></ac:structured-macro>"
    )


def check_markup(body: str) -> None:
    """Refuse markup Confluence would reject: it has to be well-formed XML."""
    ET.fromstring(f'<r xmlns:ac="urn:ac" xmlns:ri="urn:ri">{body}</r>')


# ---------------------------------------------------------------------------
# Confluence, through a tenant's integration
# ---------------------------------------------------------------------------


class ConfluenceError(RuntimeError):
    pass


class Confluence:
    def __init__(self, profile: str, investigation: str, timeout: int) -> None:
        from xsoar_dev.client import xsoar_client

        self.xsoar = xsoar_client(profile)
        self.investigation = investigation
        self.timeout = timeout

    def _request(self, path: str, method: str, body=None, response_type: str = "object"):
        from demisto_client.demisto_api.rest import ApiException  # type: ignore

        try:
            data, _status, _headers = self.xsoar.generic_request(
                path, method, body=body, response_type=response_type, _request_timeout=self.timeout
            )
        except ApiException as exc:
            raise ConfluenceError(f"{method} {path}: {exc.status} {str(exc.body)[:200]}") from exc
        except (OSError, urllib3.exceptions.HTTPError) as exc:
            # a dropped connection is the same outage as a 5xx, and is retried like one
            raise ConfluenceError(f"{method} {path}: 503 connection failed: {exc}") from exc
        return data

    def command(self, name: str, *, retry: bool = True, **args: str):
        """Run one integration command and hand back its raw reply.

        A read is sent again when the gateway answers 5xx. A write is not
        (``retry=False``): the page may have been made all the same, and a
        second send would make a second one.
        """
        body = {
            "investigationId": self.investigation,
            "data": f"!{name} raw-response=true",
            "args": {k: {"simple": str(v)} for k, v in args.items() if v is not None},
        }
        for wait in (*RETRY_WAITS, None) if retry else (None,):
            try:
                entries = self._request("/entry/execute/sync", "POST", body)
                break
            except ConfluenceError as exc:
                if wait is None or not re.search(r": 5\d\d ", str(exc)):
                    raise
                dp.progress(f"{name}: gateway error, again in {wait}s")
                time.sleep(wait)
        if isinstance(entries, str):
            entries = json.loads(entries)
        if isinstance(entries, dict):
            entries = [entries]
        entries = [e for e in entries or [] if isinstance(e, dict)]
        if not entries:
            raise ConfluenceError(f"{name}: the tenant returned no entry")
        for entry in entries:
            if entry.get("type") == ERROR_ENTRY:
                raise ConfluenceError(f"{name}: {str(entry.get('contents'))[:500]}")
        entry = entries[0]
        contents = entry.get("contents")
        if isinstance(contents, str) and len(contents) < 200 and TOO_LARGE in contents:
            contents = self._download(entry)
        if isinstance(contents, str):
            try:
                contents = json.loads(contents)
            except ValueError as exc:
                raise ConfluenceError(f"{name}: unexpected reply: {contents[:300]}") from exc
        return contents

    def _download(self, entry: dict) -> str:
        """A reply over the war room's size limit arrives as a file entry."""
        entry_id = urllib.parse.quote(str(entry.get("id")), safe="")
        text = self._request(f"/entry/download/{entry_id}", "GET", response_type="str")
        if isinstance(text, bytes):
            return text.decode("utf-8")
        if isinstance(text, str) and text[:2] in ("b'", 'b"'):
            return ast.literal_eval(text).decode("utf-8")
        return str(text)

    def search(self, cql: str, expand: str) -> list[dict]:
        rows: list[dict] = []
        seen: set[str] = set()
        token = None
        while True:
            reply = self.command(
                "confluence-cloud-content-search",
                query=cql,
                expand=expand,
                limit=SEARCH_PAGE,
                next_page_token=token,
            )
            if not isinstance(reply, dict):
                return rows
            fresh = [r for r in reply.get("results") or [] if str(r.get("id")) not in seen]
            rows.extend(fresh)
            seen.update(str(r.get("id")) for r in fresh)
            nxt = (reply.get("_links") or {}).get("next") or ""
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(nxt).query)
            token = (query.get("cursor") or query.get("next_page_token") or [None])[0]
            if not token or not fresh:
                return rows

    def page(self, page_id: str) -> dict | None:
        """One page with its body. Nothing else is expanded: a long page with its
        version and space history goes over the war room's size limit, and the
        file the tenant then offers cannot be downloaded with this key."""
        rows = self.search(f"id={page_id}", "body.storage")
        return rows[0] if rows else None

    def child_titled(self, parent: str, title: str) -> dict | None:
        rows = self.search(f"ancestor = {parent} and type = page", "version")
        return next((r for r in rows if norm(r.get("title", "")) == norm(title)), None)

    def space_id(self, page_id: str) -> str:
        reply = self.command("confluence-cloud-page-list", id=page_id)
        rows = reply.get("results") if isinstance(reply, dict) else reply
        if not rows or not rows[0].get("spaceId"):
            raise ConfluenceError(f"page {page_id}: not found, or no space id in the reply")
        return str(rows[0]["spaceId"])

    def create(self, space_id: str, parent: str, title: str, body: str) -> str:
        reply = self.command(
            "confluence-cloud-page-create",
            retry=False,
            space_id=space_id,
            parent_id=parent,
            title=title,
            status="current",
            body_value=body,
            body_representation="storage",
        )
        if not isinstance(reply, dict) or not reply.get("id"):
            raise ConfluenceError(f"create '{title}': no page id in the reply: {str(reply)[:300]}")
        return str(reply["id"])

    def update(self, page_id: str, version: int, title: str, body: str, message: str) -> None:
        self.command(
            "confluence-cloud-page-update",
            retry=False,
            page_id=page_id,
            version_number=version,
            title=title,
            status="current",
            body_value=body,
            body_representation="storage",
            version_message=message,
        )


# ---------------------------------------------------------------------------
# The plan
# ---------------------------------------------------------------------------


def norm(title: str) -> str:
    return " ".join(str(title).split()).casefold()


@dataclass
class Row:
    doc: dp.Doc
    page: dict | None = None  # the Confluence search result, when a page has this title
    page_version: int | None = None  # the Tenant Version written on that page
    ours: bool = False  # the page carries this script's mark

    @property
    def tenant_version(self) -> int:
        try:
            return int(self.doc.data.get("version") or 0)
        except (TypeError, ValueError):
            return 0

    @property
    def state(self) -> str:
        if self.page is None:
            return "missing"
        if self.page_version is None:
            return "unknown"
        return "current" if self.page_version >= self.tenant_version else "stale"

    @property
    def action(self) -> str:
        if self.state == "missing":
            return "create"
        if self.state == "stale":
            return "update" if self.ours else "update (hand-made page: needs --force)"
        return ""


def select(docs: dict[str, dp.Doc], include_system: bool, only: list[str]) -> list[dp.Doc]:
    chosen = [d for d in docs.values() if include_system or not d.data.get("system")]
    if only:
        wanted = {norm(n) for n in only}
        found = {norm(d.name) for d in chosen}
        if missing := sorted(wanted - found):
            raise SystemExit(f"--only: no such playbook in the pull: {', '.join(missing)}")
        chosen = [d for d in chosen if norm(d.name) in wanted]
    return sorted(chosen, key=lambda d: (not d.top_runs, -d.runs, d.name))


def plan(docs: list[dp.Doc], pages: list[dict], confluence: Confluence | None) -> list[Row]:
    by_title = {norm(p.get("title", "")): p for p in pages}
    rows = []
    for doc in docs:
        row = Row(doc, by_title.get(norm(doc.name)))
        if row.page is not None and confluence is not None:
            try:
                full = confluence.page(str(row.page["id"])) or {}
            except ConfluenceError as exc:  # one unreadable page is "unknown", not the end
                dp.progress(f"{doc.name}: page not readable ({str(exc)[:80]})")
                full = {}
            body = ((full.get("body") or {}).get("storage") or {}).get("value") or ""
            row.page = {**row.page, **{k: v for k, v in full.items() if k != "body"}}
            row.ours = MARK in body
            if m := VERSION_RE.search(body):
                row.page_version = int(m.group(1))
        rows.append(row)
    return rows


def page_url(page: dict, base: str) -> str:
    return base + str((page.get("_links") or {}).get("webui") or f"/pages/{page.get('id')}")


def print_plan(rows: list[Row], pages: list[dict], docs_total: int, base: str) -> None:
    width = max((len(r.doc.name) for r in rows), default=10)
    print(f"{'Playbook':<{width}}  {'Tenant':>6}  {'Page':>6}  {'State':<8}  Action")
    for r in sorted(rows, key=lambda r: (r.state, r.doc.name.casefold())):
        page_v = "" if r.page_version is None else f"v{r.page_version}"
        print(
            f"{r.doc.name:<{width}}  {'v' + str(r.tenant_version):>6}  {page_v:>6}  "
            f"{r.state:<8}  {r.action}"
        )
    counts: dict[str, int] = {}
    for r in rows:
        counts[r.state] = counts.get(r.state, 0) + 1
    summary = ", ".join(f"{n} {s}" for s, n in sorted(counts.items()))
    print(f"\n{len(rows)} playbooks of {docs_total} in the pull: {summary}")
    matched = {str(r.page["id"]) for r in rows if r.page}
    if others := [p for p in pages if str(p.get("id")) not in matched]:
        print("\nPages under the parent that match no selected playbook (left alone):")
        for p in others:
            print(f"  {p.get('title')}  {page_url(p, base)}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Check the tenant's custom playbooks against their Confluence pages and "
        "publish the missing ones."
    )
    p.add_argument("--parent", required=True, help="id of the Confluence page the pages go under")
    p.add_argument("--profile", help="tenant whose playbooks are documented (default: default)")
    p.add_argument("--days", type=int, default=90, help="run window for 'active' (default 90)")
    p.add_argument("--from-dir", help="a document_playbooks.py --save-dir, instead of the tenant")
    p.add_argument("--save-dir", help="keep the tenant's answers here; outside the repository")
    p.add_argument("--audit", help="a search_logs.py management --json export (who changed what)")
    p.add_argument("--include-system", action="store_true", help="also vendor playbooks")
    p.add_argument("--only", action="append", default=[], help="one playbook by name; repeatable")
    p.add_argument("--preview", help="write each page's storage markup here; outside the repo")
    p.add_argument(
        "--confluence-profile",
        default="xsiam_dev",
        help="tenant whose Confluence integration is used (default: xsiam_dev)",
    )
    p.add_argument(
        "--investigation",
        default="9701",
        help="issue whose war room runs the Confluence commands (default: 9701)",
    )
    p.add_argument("--offline", action="store_true", help="do not contact Confluence at all")
    p.add_argument("--apply", action="store_true", help="create the missing pages")
    p.add_argument("--update", action="store_true", help="with --apply: rewrite stale pages too")
    p.add_argument("--force", action="store_true", help="with --update: hand-made pages as well")
    p.add_argument("--limit", type=int, help="write at most this many pages in one run")
    p.add_argument("--timeout", type=int, default=120, help="seconds per API call (default 120)")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.offline and args.apply:
        raise SystemExit("--offline and --apply contradict each other")
    preview = dp.outside_repo(Path(args.preview), "--preview") if args.preview else None

    if args.from_dir:
        pull = dp.Pull.load(Path(args.from_dir).expanduser())
    else:
        pull = dp.collect(args.profile, args.days, args.timeout)
        if args.save_dir:
            pull.save(dp.outside_repo(Path(args.save_dir), "--save-dir"))
    audit = dp.load_audit(Path(args.audit) if args.audit else None)
    docs, _names = dp.build(pull, audit)
    docs_by_name = {d.name: d for d in docs.values()}
    automations = dp.automation_index(pull)
    chosen = select(docs, args.include_system, args.only)

    confluence = None
    pages: list[dict] = []
    base = ""
    if not args.offline:
        confluence = Confluence(args.confluence_profile, args.investigation, args.timeout)
        dp.progress(f"listing the Confluence pages under {args.parent}")
    try:
        if confluence is not None:
            pages = confluence.search(f"ancestor = {args.parent} and type = page", "version")
        rows = plan(chosen, pages, confluence)
    except ConfluenceError as exc:
        raise SystemExit(f"Confluence could not be read, so there is no plan: {exc}") from exc
    if confluence is not None:
        probe = next((r.page for r in rows if r.page), None) or (pages[0] if pages else {})
        self_link = str((probe.get("_links") or {}).get("self") or "")
        base = self_link.split("/rest/")[0]

    # links go to pages that exist or that this run could make; others stay plain text
    existing = {norm(p.get("title", "")): str(p.get("title")) for p in pages}
    titles = {
        d.slug: existing.get(norm(d.name), d.name)
        for d in docs.values()
        if norm(d.name) in existing or args.include_system or not d.data.get("system")
    }

    def body_of(doc: dp.Doc) -> str:
        md = dp.render_playbook(doc, docs, docs_by_name, automations, pull)
        body = summary_panel(doc, pull) + markdown_to_storage(md, titles)
        check_markup(body)
        return body

    if preview:
        preview.mkdir(parents=True, exist_ok=True)
        for row in rows:
            (preview / f"{row.doc.slug}.xml").write_text(body_of(row.doc))
        dp.progress(f"wrote {len(rows)} previews to {preview}")

    print_plan(rows, pages, len(docs), base)
    if not args.apply:
        print("\nNothing was written. --apply creates the missing pages.")
        return 0

    todo = [r for r in rows if r.state == "missing"]
    if args.update:
        todo += [r for r in rows if r.state == "stale" and (r.ours or args.force)]
    if args.limit is not None:
        todo = todo[: args.limit]
    if not todo:
        print("\nNothing to write.")
        return 0
    assert confluence is not None
    space_id = confluence.space_id(args.parent)
    failed = 0
    print()
    for row in todo:
        title = row.doc.name
        try:
            body = body_of(row.doc)
            if row.page is None:
                page_id = ""
                for attempt in range(CREATE_ATTEMPTS):
                    try:
                        page_id = confluence.create(space_id, args.parent, title, body)
                        break
                    except ConfluenceError as exc:
                        # an error after the send says nothing about whether the page
                        # exists, so look for it before sending the same page again
                        dp.progress(f"{title}: create answered an error ({str(exc)[:80]})")
                        time.sleep(LANDED_WAIT)
                        if landed := confluence.child_titled(args.parent, title):
                            page_id = str(landed["id"])
                            break
                        if attempt == CREATE_ATTEMPTS - 1:
                            raise
                verb = "created"
            else:
                page_id = str(row.page["id"])
                number = int((row.page.get("version") or {}).get("number") or 0)
                if not number:
                    raise ConfluenceError("the page's version number is not in the reply")
                confluence.update(
                    page_id,
                    number + 1,
                    str(row.page.get("title") or title),
                    body,
                    f"Refreshed from the tenant, playbook v{row.tenant_version}",
                )
                verb = "updated"
            back = {}
            for wait in (0, 10, 20, 40):  # the search index trails a write by some seconds
                time.sleep(wait)
                if back := confluence.page(page_id) or {}:
                    break
            stored = ((back.get("body") or {}).get("storage") or {}).get("value") or ""
            m = VERSION_RE.search(stored)
            if MARK not in stored or not m or int(m.group(1)) != row.tenant_version:
                raise ConfluenceError(f"page {page_id} read back without the expected content")
            print(f"{verb}  {title}  {page_url(back, base)}")
        except (ConfluenceError, ET.ParseError) as exc:
            failed += 1
            print(f"FAILED   {title}: {exc}", file=sys.stderr)
    print(f"\n{len(todo) - failed} written, {failed} failed.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
