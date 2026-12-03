"""Document the playbooks that run on a Cortex XSIAM tenant, as Markdown pages for Confluence.

    # every playbook that ran on PROD in the last 90 days, one page each plus an index
    python scripts/document_playbooks.py \
        --out ~/Documents/work/keybank/reports/2026-11-09_prod-active-playbooks

    # keep what the tenant answered, and re-render from it without the tenant
    python scripts/document_playbooks.py \
        --save-dir ~/xsiam/output/playbook-docs-2026-11-09 --out ~/xsiam/output/docs
    python scripts/document_playbooks.py \
        --from-dir ~/xsiam/output/playbook-docs-2026-11-09 --out ~/xsiam/output/docs

    # with who last changed each playbook, from a management audit log export
    python scripts/search_logs.py management --since 400d --type XSOAR --json --limit 30000 \
        > ~/xsiam/output/audit-xsoar.json
    python scripts/document_playbooks.py \
        --from-dir ... --audit ~/xsiam/output/audit-xsoar.json --out ...

What "active" means here
------------------------
XSIAM wires playbooks to alerts through *playbook triggers*, and no API route
this key can reach lists them (``/playbook/triggers`` and its spellings answer
303 to the console's 404 page; the ``public_api`` guesses answer 500). So this
takes the tenant's own history instead: a playbook is active when it ran on an
issue in the window (``playbook_runs``, 90 days by default), and every
sub-playbook such a playbook names is documented with it, whether or not the
branch that calls it ran. What triggered a top-level playbook is read off the
alerts it ran on: the alert names, sources and severities, with counts.

Where the content comes from
----------------------------
* ``GET /xsoar/playbook/<id>/yaml`` — the console's own export, and the only
  read of a playbook this key's role is allowed for roughly half of them
  (``GET /playbook/<id>`` and ``/playbook/search`` answer 403 or omit those;
  see sync_content.py). The YAML names sub-playbooks by *name*, so names are
  resolved to ids through the listing and a year of ``playbook_runs``.
* ``/automation/search`` and ``playbook_tasks`` — what the automations a task
  calls are called and, for the ones the role cannot load, at least their ids.
* ``playbook_runs``, ``playbook_tasks`` and ``alerts`` by XQL — runs by final
  status, the alerts behind each top-level run, and the tasks that errored.

Nothing is written to the tenant. The pages hold alert names, mailbox
addresses and the arguments playbooks pass, so ``--out`` and ``--save-dir``
are refused inside the repository.
"""

from __future__ import annotations

import argparse
import ast
import collections
import json
import os
import re
import sys
import urllib.parse
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from xsoar_dev.client import CortexClient, xsoar_client  # noqa: E402
from xsoar_dev.config import load_profile  # noqa: E402
from xsoar_dev.xql import run_query  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
LIMIT = 20000
PAGE = 1000
TOP_ALERTS = 25

RUNS_XQL = (
    "dataset = playbook_runs | sort desc _time | dedup entity_id, playbook_id "
    "| comp count() as runs, count_distinct(entity_id) as issues, max(_time) as last_run, "
    "min(_time) as first_run, values(parent_playbooks) as parents "
    "by playbook_id, playbook_name, is_sub_playbook, playbook_status"
)
YEAR_XQL = "dataset = playbook_runs | comp count() as runs by playbook_id, playbook_name"
ALERTS_XQL = (
    "dataset = playbook_runs | sort desc _time | dedup entity_id, playbook_id "
    "| filter is_sub_playbook = false or is_sub_playbook = null "
    "| alter alert_id = to_integer(entity_id) | fields alert_id, entity_id, playbook_id "
    "| join type = left (dataset = alerts | fields alert_id, alert_name, alert_source, severity) "
    "as a a.alert_id = alert_id "
    "| comp count_distinct(entity_id) as issues by playbook_id, alert_name, alert_source, severity"
)
SCRIPTS_XQL = (
    'dataset = playbook_tasks | filter script_id != null and script_id != "" '
    "| comp count() as n by script_id, script_name"
)
ERRORS_XQL = (
    'dataset = playbook_tasks | filter task_status = "Error" '
    "| comp count() as errors, count_distinct(entity_id) as issues, max(_time) as last "
    "by task_playbook_id, task_name, script_name"
)


def progress(message: str) -> None:
    if sys.stderr.isatty():
        print(f"\r\033[K  {message}", end="", file=sys.stderr, flush=True)
    else:
        print(f"  {message}", file=sys.stderr, flush=True)


def outside_repo(path: Path, what: str) -> Path:
    path = path.expanduser().resolve()
    if path == REPO or REPO in path.parents:
        raise SystemExit(
            f"refusing to write tenant content inside the repository ({path}); "
            f"give {what} a path outside it"
        )
    return path


def stamp(ms) -> str:
    try:
        return datetime.fromtimestamp(int(ms) / 1000, UTC).strftime("%Y-%m-%d %H:%M UTC")
    except (TypeError, ValueError):
        return str(ms or "")


def day(ms) -> str:
    return stamp(ms)[:10]


# --------------------------------------------------------------------------- collect


@dataclass
class Pull:
    """Everything the tenant answered, in the shape the renderer reads."""

    tenant: str = ""
    profile: str = ""
    pulled_at: str = ""
    days: int = 90
    runs: list[dict] = field(default_factory=list)
    year: list[dict] = field(default_factory=list)
    alerts: list[dict] = field(default_factory=list)
    scripts: list[dict] = field(default_factory=list)
    errors: list[dict] = field(default_factory=list)
    listed: list[dict] = field(default_factory=list)
    automations: list[dict] = field(default_factory=list)
    playbooks: dict[str, str] = field(default_factory=dict)  # id -> YAML text
    unreadable: dict[str, str] = field(default_factory=dict)  # id or name -> why
    notes: list[str] = field(default_factory=list)

    def save(self, folder: Path) -> None:
        folder.mkdir(parents=True, exist_ok=True)
        os.chmod(folder, 0o700)
        meta = {
            k: getattr(self, k)
            for k in ("tenant", "profile", "pulled_at", "days", "unreadable", "notes")
        }
        for name, value in [
            ("meta", meta),
            ("runs", self.runs),
            ("year", self.year),
            ("alerts", self.alerts),
            ("scripts", self.scripts),
            ("errors", self.errors),
            ("listed", self.listed),
            ("automations", self.automations),
        ]:
            path = folder / f"{name}.json"
            path.write_text(json.dumps(value, indent=1, default=str))
            os.chmod(path, 0o600)
        pb_dir = folder / "playbooks"
        pb_dir.mkdir(exist_ok=True)
        for pid, text in self.playbooks.items():
            path = pb_dir / f"{pid}.yml"
            path.write_text(text)
            os.chmod(path, 0o600)

    @classmethod
    def load(cls, folder: Path) -> Pull:
        pull = cls()
        meta = json.loads((folder / "meta.json").read_text())
        for k, v in meta.items():
            setattr(pull, k, v)
        for name in ("runs", "year", "alerts", "scripts", "errors", "listed", "automations"):
            path = folder / f"{name}.json"
            if path.exists():
                setattr(pull, name, json.loads(path.read_text()))
        for path in sorted((folder / "playbooks").glob("*.yml")):
            pull.playbooks[path.stem] = path.read_text()
        return pull


class Tenant:
    def __init__(self, profile_name: str | None, timeout: int) -> None:
        self.profile = load_profile(profile_name)
        self.client = CortexClient(self.profile, timeout=timeout)
        self.xsoar = xsoar_client(self.profile.name)
        self.timeout = timeout

    def xql(self, query: str, minutes: int, limit: int = LIMIT) -> list[dict]:
        result = run_query(self.client, query, minutes=minutes, limit=limit, wait=300)
        return result.rows

    def _xsoar(self, path: str, method: str, body=None, response_type: str = "object"):
        from demisto_client.demisto_api.rest import ApiException  # type: ignore

        try:
            data, _status, _headers = self.xsoar.generic_request(
                path, method, body=body, response_type=response_type, _request_timeout=self.timeout
            )
        except ApiException as exc:
            raise RuntimeError(f"{exc.status} {str(exc.body or '')[:120]}") from exc
        if isinstance(data, str) and response_type == "object":
            data = json.loads(data)
        return data

    def search(self, path: str, key: str) -> list[dict]:
        reply = self._xsoar(path, "POST", {"query": "", "page": 0, "size": PAGE})
        rows = reply.get(key) if isinstance(reply, dict) else reply
        return [r for r in rows or [] if isinstance(r, dict)]

    def playbook_yaml(self, playbook_id: str) -> str:
        text = self._xsoar(
            f"/playbook/{urllib.parse.quote(playbook_id, safe='')}/yaml", "GET", response_type="str"
        )
        if isinstance(text, bytes):
            return text.decode("utf-8")
        if isinstance(text, str) and text[:2] in ("b'", 'b"'):
            # demisto-py hands the body back as the repr of the bytes.
            return ast.literal_eval(text).decode("utf-8")
        return str(text)


def sub_names(playbook: dict) -> set[str]:
    """The sub-playbooks a playbook's tasks name (by name in the YAML export, rarely by id)."""
    out: set[str] = set()
    for task in (playbook.get("tasks") or {}).values():
        if task.get("type") == "playbook":
            inner = task.get("task") or {}
            ref = inner.get("playbookId") or inner.get("playbookName")
            if ref and str(ref).strip():
                out.add(str(ref).strip())
    return out


def collect(profile_name: str | None, days: int, timeout: int) -> Pull:
    tenant = Tenant(profile_name, timeout)
    pull = Pull(
        tenant=tenant.profile.public_api_url,
        profile=tenant.profile.name,
        days=days,
        pulled_at=datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
    )
    print(f"tenant : {pull.tenant}\nprofile: {pull.profile}\n", file=sys.stderr)
    minutes = days * 1440

    progress(f"runs by playbook and final status, last {days} days")
    pull.runs = tenant.xql(RUNS_XQL, minutes, 5000)
    progress("alerts behind each top-level run")
    pull.alerts = tenant.xql(ALERTS_XQL, minutes)
    progress("automations the tasks ran")
    pull.scripts = tenant.xql(SCRIPTS_XQL, minutes, 5000)
    progress("tasks that errored")
    pull.errors = tenant.xql(ERRORS_XQL, minutes, 5000)
    progress("a year of runs, for names")
    pull.year = tenant.xql(YEAR_XQL, 365 * 1440, 5000)
    progress("playbook listing")
    pull.listed = tenant.search("/playbook/search", "playbooks")
    progress("automation listing")
    pull.automations = tenant.search("/automation/search", "scripts")

    name_to_id: dict[str, str] = {}
    for row in pull.year:
        name_to_id.setdefault(str(row.get("playbook_name")).strip(), str(row.get("playbook_id")))
    for item in pull.listed:
        name_to_id[str(item.get("name")).strip()] = str(item.get("id"))
    known_ids = {str(item.get("id")) for item in pull.listed} | {
        str(r.get("playbook_id")) for r in pull.year
    }

    wanted = list(dict.fromkeys(str(r["playbook_id"]) for r in pull.runs if r.get("playbook_id")))
    queue: list[str] = list(wanted)
    seen: set[str] = set()
    while queue:
        ref = queue.pop(0)
        if ref in seen:
            continue
        seen.add(ref)
        pid = ref if ref in known_ids or ref in pull.playbooks else name_to_id.get(ref)
        if pid is None:
            pull.unreadable[ref] = (
                "named as a sub-playbook, but no playbook of that name is listed or ran in a year"
            )
            continue
        if pid in pull.playbooks:
            continue
        progress(f"playbook {len(pull.playbooks) + 1}: {ref[:60]}")
        try:
            text = tenant.playbook_yaml(pid)
            data = yaml.safe_load(text)
        except Exception as exc:  # noqa: BLE001 — one unreadable playbook is a note, not the end
            pull.unreadable[pid] = f"{ref}: {str(exc)[:160]}"
            continue
        if not isinstance(data, dict):
            pull.unreadable[pid] = f"{ref}: the export was not a playbook"
            continue
        pull.playbooks[pid] = text
        name_to_id.setdefault(str(data.get("name")).strip(), pid)
        queue.extend(n for n in sub_names(data) if n not in seen)
    progress("")
    print(file=sys.stderr)
    return pull


# --------------------------------------------------------------------------- model


@dataclass
class Doc:
    pid: str
    data: dict
    slug: str
    roles: set[str] = field(default_factory=set)  # "top", "sub"
    runs: int = 0
    runs_by_role: collections.Counter = field(
        default_factory=collections.Counter
    )  # top / sub / unknown
    issues: int = 0
    status: collections.Counter = field(default_factory=collections.Counter)
    last_run: int = 0
    first_run: int = 0
    parents_seen: set[str] = field(default_factory=set)
    alerts: list[dict] = field(default_factory=list)
    errors: list[dict] = field(default_factory=list)
    callers: set[str] = field(default_factory=set)  # pids
    changed: dict | None = None

    @property
    def name(self) -> str:
        return str(self.data.get("name") or self.pid).strip()

    @property
    def role(self) -> str:
        if self.roles >= {"top", "sub"}:
            return "Top-level and sub-playbook"
        if "top" in self.roles:
            return "Top-level"
        if "sub" in self.roles:
            return "Sub-playbook"
        return "Sub-playbook (referenced; no run in the window)"

    @property
    def top_runs(self) -> int:
        return self.runs_by_role.get("top", 0)

    @property
    def sub_runs(self) -> int:
        return self.runs_by_role.get("sub", 0)

    @property
    def runs_text(self) -> str:
        if not self.runs:
            return "none (referenced only)"
        if self.top_runs and self.sub_runs:
            return (
                f"{self.runs:,}: {self.top_runs:,} as the top-level playbook, "
                f"{self.sub_runs:,} as a sub-playbook (one run per issue)"
            )
        return f"{self.runs:,} (one per issue)"

    @property
    def named_alerts(self) -> list[dict]:
        named = [a for a in self.alerts if a.get("alert_name")]
        named.sort(key=lambda a: -int(a.get("issues") or 0))
        return named

    @property
    def unnamed_runs(self) -> int:
        return sum(int(a.get("issues") or 0) for a in self.alerts if not a.get("alert_name"))

    @property
    def is_job(self) -> bool:
        """Runs without an alert: a scheduled job, or a playbook run by hand."""
        if "job" in self.name.lower().split(" - ") or self.name.lower().startswith(
            ("key - job", "kb - job")
        ):
            return True
        return "top" in self.roles and not self.named_alerts and self.unnamed_runs > 0


def heading_anchor(name: str) -> str:
    """The anchor GitHub-style renderers give a heading.

    Lowercased, punctuation dropped, spaces to hyphens.
    """
    return re.sub(r"[^\w\- ]", "", name.strip().lower()).replace(" ", "-")


def slugify(name: str, taken: set[str], pid: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "playbook"
    if slug in taken:
        slug = f"{slug}-{pid[:8]}"
    taken.add(slug)
    return slug


def row_role(row: dict) -> str:
    """The run row's own word on whether it was a sub-playbook.

    Rows older than the column say nothing.
    """
    flag = str(row.get("is_sub_playbook")).lower()
    if flag in ("false", "0"):
        return "top"
    if flag in ("true", "1"):
        return "sub"
    return "unknown"


def build(pull: Pull, audit: list[dict]) -> tuple[dict[str, Doc], dict[str, str]]:
    docs: dict[str, Doc] = {}
    taken: set[str] = set()
    for pid, text in pull.playbooks.items():
        data = yaml.safe_load(text)
        docs[pid] = Doc(pid=pid, data=data, slug=slugify(str(data.get("name") or pid), taken, pid))
    names = {d.name: pid for pid, d in docs.items()}
    for item in pull.listed:
        names.setdefault(str(item.get("name")).strip(), str(item.get("id")))
    for row in pull.year:
        names.setdefault(str(row.get("playbook_name")).strip(), str(row.get("playbook_id")))

    for row in pull.runs:
        doc = docs.get(str(row.get("playbook_id")))
        if doc is None:
            continue
        doc.roles.add(row_role(row))
        n = int(row.get("runs") or 0)
        doc.runs += n
        doc.runs_by_role[row_role(row)] += n
        doc.issues += int(row.get("issues") or 0)
        doc.status[str(row.get("playbook_status") or "unknown")] += n
        doc.last_run = max(doc.last_run, int(row.get("last_run") or 0))
        doc.first_run = min(doc.first_run or 1 << 62, int(row.get("first_run") or 1 << 62))
        for parent in row.get("parents") or []:
            if parent:
                doc.parents_seen.add(str(parent))
    for row in pull.alerts:
        doc = docs.get(str(row.get("playbook_id")))
        if doc is not None:
            doc.alerts.append(row)
    for row in pull.errors:
        doc = docs.get(str(row.get("task_playbook_id")))
        if doc is not None:
            doc.errors.append(row)
    for pid, doc in docs.items():
        for ref in sub_names(doc.data):
            sub = docs.get(ref) or docs.get(names.get(ref, ""))
            if sub is not None:
                sub.callers.add(pid)
    # Rows from before the tenant recorded is_sub_playbook say nothing about the role; a playbook
    # known only from such rows is a sub-playbook if something documented calls it, else top-level.
    for doc in docs.values():
        if "unknown" in doc.roles:
            doc.roles.discard("unknown")
            if not doc.roles & {"top", "sub"}:
                doc.roles.add("sub" if (doc.callers or doc.parents_seen) else "top")
            # count the undated rows with whichever role the dated rows (or the callers)
            # say is the usual one
            usual = (
                "sub"
                if doc.runs_by_role.get("sub", 0) >= doc.runs_by_role.get("top", 0)
                and "sub" in doc.roles
                else "top"
            )
            doc.runs_by_role[usual] += doc.runs_by_role.pop("unknown", 0)

    # who changed it, from the management audit log:
    # "playbookName: <name>, ID: <id>" under entity XSOAR
    changes: dict[str, list[dict]] = collections.defaultdict(list)
    oldest = 0
    for row in audit:
        if str(row.get("AUDIT_ENTITY") or "") != "XSOAR" or "Playbook" not in str(
            row.get("AUDIT_ENTITY_SUBTYPE") or ""
        ):
            continue
        text = str(row.get("AUDIT_DESCRIPTION") or "")
        m = re.search(r"playbookName:\s*(.*?),\s*ID:\s*(\S+)", text)
        if not m:
            continue
        when = int(row.get("AUDIT_INSERT_TIME") or 0)
        oldest = min(oldest or when, when)
        pid = m.group(2)
        doc = docs.get(pid) or docs.get(names.get(m.group(1).strip(), ""))
        if doc is not None:
            changes[doc.pid].append(
                {
                    "when": when,
                    "who": row.get("AUDIT_OWNER_EMAIL") or row.get("AUDIT_OWNER_NAME"),
                    "what": row.get("AUDIT_ENTITY_SUBTYPE"),
                }
            )
    for doc in docs.values():
        rows = sorted(changes.get(doc.pid, []), key=lambda c: -c["when"])
        if rows:
            doc.changed = {
                "last": rows[0],
                "count": len(rows),
                "who": sorted({str(c["who"]) for c in rows}),
                "since": oldest,
            }
        elif oldest:
            doc.changed = {"last": None, "count": 0, "who": [], "since": oldest}
    return docs, names


# --------------------------------------------------------------------------- render helpers


def fix_text(value) -> str:
    """Repair UTF-8 that was read as Mac Roman or cp1252.

    Rule names with emoji reach the alerts dataset that way.
    """
    text = str(value if value is not None else "")
    if any(ord(ch) > 127 for ch in text):
        for codec in ("mac_roman", "cp1252"):
            try:
                repaired = text.encode(codec).decode("utf-8")
            except (UnicodeEncodeError, UnicodeDecodeError):
                continue
            if repaired != text:
                return repaired
    return text


def cell(value) -> str:
    text = " ".join(fix_text(value).split())
    return text.replace("|", "\\|").replace("<", "&lt;")


def table(headers: list[str], rows: list[list]) -> str:
    if not rows:
        return "_None._\n"
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out += ["| " + " | ".join(cell(c) for c in r) + " |" for r in rows]
    return "\n".join(out) + "\n"


def value_text(value) -> str:
    """A playbook value as the editor shows it: a literal, ${context}, or a transformed path."""
    if value is None:
        return ""
    if isinstance(value, (str, int, float, bool)):
        return str(value)
    if isinstance(value, list):
        return ", ".join(value_text(v) for v in value)
    if isinstance(value, dict):
        if not value:
            return ""
        if "simple" in value:
            return value_text(value["simple"])
        if "complex" in value and isinstance(value["complex"], dict):
            c = value["complex"]
            path = ".".join(
                p for p in (str(c.get("root") or ""), str(c.get("accessor") or "")) if p
            )
            ops = [
                str(t.get("operator")) for t in c.get("transformers") or [] if isinstance(t, dict)
            ]
            filters = c.get("filters") or []
            text = "${" + path + "}"
            if filters:
                text += " [filtered]"
            if ops:
                text += " → " + ", ".join(ops)
            return text
        return json.dumps(value, default=str)
    return str(value)


def shorten(text: str, n: int = 90) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= n else text[: n - 1] + "…"


def condition_text(task: dict) -> str:
    parts = []
    for branch in task.get("conditions") or []:
        label = branch.get("label")
        clauses = []
        for group in branch.get("condition") or []:
            ands = []
            for c in group or []:
                left = value_text((c.get("left") or {}).get("value"))
                right = value_text((c.get("right") or {}).get("value"))
                op = c.get("operator") or ""
                ands.append(f"{left} {op} {right}".strip())
            if ands:
                clauses.append(" AND ".join(ands))
        parts.append(
            f"**{label}** when " + (" OR ".join(clauses) if clauses else "(script decides)")
        )
    if not parts and (task.get("task") or {}).get("scriptName"):
        parts.append(f"decided by `{task['task']['scriptName']}`")
    return "; ".join(parts) if parts else "manual decision"


def args_text(task: dict, limit: int = 4) -> str:
    args = task.get("scriptarguments") or {}
    pairs = [f"{k}={shorten(value_text(v), 50)}" for k, v in args.items() if value_text(v) != ""]
    extra = f" (+{len(pairs) - limit} more)" if len(pairs) > limit else ""
    return "; ".join(pairs[:limit]) + extra


def what_it_calls(task: dict, docs_by_name: dict[str, Doc], automations: dict[str, dict]) -> str:
    inner = task.get("task") or {}
    kind = task.get("type")
    if kind == "playbook":
        ref = str(
            inner.get("playbookId") or inner.get("playbookName") or inner.get("name") or ""
        ).strip()
        doc = docs_by_name.get(ref)
        return (
            f"Sub-playbook [{ref}]({doc.slug}.md)"
            if doc
            else f"Sub-playbook **{ref}** (not on the tenant)"
        )
    if kind == "condition":
        return condition_text(task)
    if kind == "collection":
        msg = task.get("message") or {}
        qs = [
            value_text(q.get("labelarg") or q.get("label"))
            for q in (task.get("form") or {}).get("questions") or []
        ]
        to = value_text(msg.get("to"))
        sla = task.get("sla") or {}
        sla_text = ", ".join(f"{v} {k}" for k, v in sla.items() if v) or "none"
        return (
            f"Asks {to or 'the analyst'}: "
            + "; ".join(shorten(q, 60) for q in qs if q)
            + f" (SLA {sla_text})"
        )
    if kind == "title":
        return "_section_"
    if kind == "start":
        return "start"
    if kind == "aiTask":
        return "AI task"
    script = str(inner.get("script") or "")
    if inner.get("iscommand") and "|||" in script:
        brand, command = script.split("|||", 1)
        brand = brand or inner.get("brand") or ""
        call = f"`!{command}`" + (
            f" via {brand}" if brand and brand != "Builtin" else " (built-in)"
        )
    else:
        name = inner.get("scriptName") or script or inner.get("name")
        auto = automations.get(str(name)) or automations.get(str(script))
        call = f"`{name}`"
        if auto and auto.get("system"):
            call += " (system script)"
    args = args_text(task)
    return call + (f" — {args}" if args else "")


def next_text(task: dict) -> str:
    nexts = task.get("nexttasks") or {}
    parts = []
    for label, targets in nexts.items():
        shown = {"#none#": "", "#default#": "else", "#error#": "on error"}.get(label, label)
        targets = ", ".join(str(t) for t in targets or [])
        parts.append(f"{shown} → {targets}" if shown else targets)
    return "; ".join(parts) or "end"


def on_error(task: dict) -> str:
    if (task.get("nexttasks") or {}).get("#error#"):
        return "error path"
    if task.get("continueonerror"):
        return "continue"
    return "stop"


def ordered_tasks(data: dict) -> list[tuple[str, dict]]:
    """Tasks in execution order from the start task, then any the walk never reached."""
    tasks = data.get("tasks") or {}
    order: list[str] = []
    seen: set[str] = set()
    stack = [str(data.get("starttaskid") or "0")]
    while stack:
        tid = stack.pop()
        if tid in seen or tid not in tasks:
            continue
        seen.add(tid)
        order.append(tid)
        nexts = tasks[tid].get("nexttasks") or {}
        # follow #none# first, then labelled branches in order, so a straight line reads straight
        branches = list(nexts.items())
        branches.sort(key=lambda kv: (kv[0] != "#none#", kv[0] == "#error#"))
        for _label, targets in reversed(branches):
            for t in reversed(targets or []):
                stack.append(str(t))
    for tid in sorted(tasks, key=lambda t: (len(t), t)):
        if tid not in seen:
            order.append(tid)
    return [(tid, tasks[tid]) for tid in order]


FIELD_REF = re.compile(r"\$\{(?:issue|alert|incident)\.([A-Za-z0-9_]+)")
LIST_REF = re.compile(r"\$\{lists\.([^}.]+)")


def fields_read(text: str) -> list[str]:
    return sorted({m.group(1) for m in FIELD_REF.finditer(text)})


def lists_used(data: dict, text: str) -> list[str]:
    names = {m.group(1) for m in LIST_REF.finditer(text)}
    for task in (data.get("tasks") or {}).values():
        for key, value in (task.get("scriptarguments") or {}).items():
            if key.lower() in ("listname", "list_name", "list"):
                v = value_text(value)
                if v and not v.startswith("${"):
                    names.add(v)
    return sorted(names)


def fields_set(data: dict) -> list[str]:
    out: set[str] = set()
    for task in (data.get("tasks") or {}).values():
        script = str((task.get("task") or {}).get("script") or "")
        if script.split("|||")[-1] in (
            "setIncident",
            "setAlert",
            "setIssue",
            "setParentIncidentFields",
        ):
            out |= {
                k for k in (task.get("scriptarguments") or {}) if k not in ("id", "customFields")
            }
        for fm in task.get("fieldMapping") or []:
            if fm.get("incidentfield"):
                out.add(str(fm["incidentfield"]))
    return sorted(out)


def integrations(data: dict) -> list[str]:
    out: set[str] = set()
    for task in (data.get("tasks") or {}).values():
        inner = task.get("task") or {}
        script = str(inner.get("script") or "")
        if inner.get("iscommand") and "|||" in script:
            brand, command = script.split("|||", 1)
            brand = brand or inner.get("brand") or ""
            if brand and brand != "Builtin":
                out.add(f"{brand}: `!{command}`")
            elif not brand:
                out.add(f"(any instance): `!{command}`")
    return sorted(out)


def automations_used(data: dict, automations: dict[str, dict]) -> list[tuple[str, str]]:
    out: dict[str, str] = {}
    for task in (data.get("tasks") or {}).values():
        inner = task.get("task") or {}
        if task.get("type") not in ("regular", "condition"):
            continue
        if inner.get("iscommand"):
            continue
        name = str(inner.get("scriptName") or inner.get("script") or "").strip()
        if not name or "|||" in name:
            continue
        auto = automations.get(name)
        if auto is None:
            note = (
                "tenant-made; not readable by this key's role"
                if name.startswith(("Key", "KB"))
                else "not found on the tenant by this key"
            )
        elif auto.get("system"):
            note = "system script"
        else:
            note = "tenant-made"
            if auto.get("comment"):
                note += f" — {shorten(auto['comment'], 100)}"
        out[name] = note
    return sorted(out.items())


# --------------------------------------------------------------------------- render


def render_playbook(
    doc: Doc,
    docs: dict[str, Doc],
    docs_by_name: dict[str, Doc],
    automations: dict[str, dict],
    pull: Pull,
) -> str:
    data = doc.data
    text = pull.playbooks[doc.pid]
    md: list[str] = []
    md.append(f"# {doc.name}\n")
    desc = " ".join(str(data.get("description") or "").split())
    md.append((desc or "_No description in the playbook._") + "\n")

    completed = doc.status.get("completed", 0)
    rate = f"{100 * completed / doc.runs:.0f}%" if doc.runs else "–"
    meta = [
        ["Role", doc.role + (" · scheduled job" if doc.is_job else "")],
        ["Playbook id", f"`{doc.pid}`"],
        ["Version on tenant", str(data.get("version", ""))],
        ["Tasks", str(len(data.get("tasks") or {}))],
        [f"Runs, last {pull.days} days", doc.runs_text],
        ["Final status", ", ".join(f"{k} {v:,}" for k, v in doc.status.most_common()) or "–"],
        ["Completed", rate],
        [
            "First / last run in window",
            f"{day(doc.first_run)} / {stamp(doc.last_run)}" if doc.runs else "–",
        ],
    ]
    if doc.changed:
        since = day(doc.changed["since"])
        if doc.changed["last"]:
            last = doc.changed["last"]
            meta.append(
                [
                    f"Changes since {since} (audit log)",
                    f"{doc.changed['count']} by {', '.join(doc.changed['who'])}; last "
                    f"{stamp(last['when'])} by {last['who']} ({last['what']})",
                ]
            )
        else:
            meta.append([f"Changes since {since} (audit log)", "none recorded"])
    md.append(table(["", ""], meta))

    # what starts it
    md.append("## What starts it\n")
    if "top" in doc.roles:
        named = doc.named_alerts
        rows = [
            [
                a.get("alert_name"),
                a.get("alert_source"),
                a.get("severity"),
                f"{int(a.get('issues') or 0):,}",
            ]
            for a in named[:TOP_ALERTS]
        ]
        if len(named) > TOP_ALERTS:
            rest = sum(int(a.get("issues") or 0) for a in named[TOP_ALERTS:])
            rows.append([f"… {len(named) - TOP_ALERTS} more alert names", "", "", f"{rest:,}"])
        if rows:
            md.append(
                f"Alerts this playbook ran on as the top-level playbook, last {pull.days} days "
                "(the playbook trigger itself is not readable through the API; this is the "
                "observed wiring):\n"
            )
            md.append(table(["Alert name", "Source", "Severity", "Issues"], rows))
        if doc.is_job and not rows:
            md.append(
                f"Runs without an alert: a scheduled job, or started by hand. "
                f"{doc.unnamed_runs:,} such runs in the window.\n"
            )
        elif doc.unnamed_runs:
            md.append(
                f"_{doc.unnamed_runs:,} further runs were not on an alert in the window (a job "
                "run, a manual run, or an alert older than the window)._\n"
            )
        if not rows and not doc.unnamed_runs:
            md.append(
                "_Ran as a top-level playbook, but no alert rows were found for its issues._\n"
            )
    if doc.callers or doc.parents_seen or "sub" in doc.roles:
        callers = sorted({docs[c].name for c in doc.callers})
        links = [f"[{n}]({docs_by_name[n].slug}.md)" for n in callers]
        if not links:
            md.append(
                "Called as a sub-playbook by: _(no documented parent names it; see run history)_\n"
            )
        elif len(links) <= 5:
            md.append("Called as a sub-playbook by: " + ", ".join(links) + "\n")
        else:
            md.append(
                f"Called as a sub-playbook by {len(links)} playbooks:\n\n"
                + "\n".join(f"- {link}" for link in links)
                + "\n"
            )
        extra = sorted(doc.parents_seen - set(callers))
        if extra:
            md.append(
                "Also seen as parent in run history: " + ", ".join(f"`{p}`" for p in extra) + "\n"
            )

    # inputs and outputs
    inputs = data.get("inputs") or []
    if inputs:
        md.append("## Inputs\n")
        md.append(
            table(
                ["Input", "Default / source", "Required", "Description"],
                [
                    [
                        i.get("key"),
                        shorten(value_text(i.get("value")), 80),
                        "yes" if i.get("required") else "",
                        i.get("description"),
                    ]
                    for i in inputs
                ],
            )
        )
    outputs = data.get("outputs") or []
    if outputs:
        md.append("## Outputs\n")
        md.append(
            table(
                ["Context path", "Type", "Description"],
                [[o.get("contextPath"), o.get("type"), o.get("description")] for o in outputs],
            )
        )

    # flow
    md.append("## Flow\n")
    md.append(
        "Tasks in execution order from the start task. *Next* names task numbers; a label before "
        "the arrow is the condition branch taken.\n"
    )
    rows = []
    for tid, task in ordered_tasks(data):
        inner = task.get("task") or {}
        kind = task.get("type") or ""
        if kind == "start":
            continue
        name = inner.get("name") or ""
        if kind == "title":
            rows.append([tid, f"**{name}**", "section", "", "", next_text(task)])
            continue
        loop = task.get("loop") or {}
        does = what_it_calls(task, docs_by_name, automations)
        if loop and (loop.get("iscommand") or loop.get("exitCondition") or loop.get("forEach")):
            does += " _(loops)_"
        tdesc = " ".join(str(inner.get("description") or "").split())
        if (
            tdesc
            and kind not in ("playbook",)
            and tdesc != name
            and not tdesc.startswith("commands.local.")
        ):
            does += f" · _{shorten(tdesc, 160)}_"
        rows.append(
            [
                tid,
                name,
                kind,
                does,
                on_error(task) if kind in ("regular", "playbook", "aiTask") else "",
                next_text(task),
            ]
        )
    md.append(table(["#", "Task", "Type", "What it does", "On error", "Next"], rows))

    # dependencies
    md.append("## Dependencies\n")
    subs = sorted(sub_names(data))
    if subs:
        items = []
        for ref in subs:
            d = docs_by_name.get(ref) or docs.get(ref)
            items.append(
                f"- [{ref}]({d.slug}.md)"
                if d
                else f"- **{ref}** — not on the tenant (the task will fail or be skipped)"
            )
        md.append("**Sub-playbooks**\n\n" + "\n".join(items) + "\n")
    autos = automations_used(data, automations)
    if autos:
        md.append(
            "**Automations**\n\n" + "\n".join(f"- `{n}` — {note}" for n, note in autos) + "\n"
        )
    ints = integrations(data)
    if ints:
        md.append("**Integration commands**\n\n" + "\n".join(f"- {i}" for i in ints) + "\n")
    lists = lists_used(data, text)
    if lists:
        md.append("**Lists**\n\n" + "\n".join(f"- {n}" for n in lists) + "\n")
    read = fields_read(text)
    if read:
        md.append(
            "**Alert fields read** (`issue.*` / `alert.*` / `incident.*`): "
            + ", ".join(f"`{f}`" for f in read)
            + "\n"
        )
    written = fields_set(data)
    if written:
        md.append("**Fields set**: " + ", ".join(f"`{f}`" for f in written) + "\n")
    if not (subs or autos or ints or lists or read or written):
        md.append("_None beyond built-in commands._\n")

    # manual steps
    manual = [
        (tid, t)
        for tid, t in ordered_tasks(data)
        if t.get("type") == "collection"
        or (
            t.get("type") == "regular"
            and not (t.get("task") or {}).get("scriptName")
            and not (t.get("task") or {}).get("script")
        )
    ]
    if manual:
        md.append("## Manual steps\n")
        md.append(
            table(
                ["#", "Task", "Kind", "Detail"],
                [
                    [
                        tid,
                        (t.get("task") or {}).get("name"),
                        "data collection" if t.get("type") == "collection" else "manual task",
                        what_it_calls(t, docs_by_name, automations)
                        if t.get("type") == "collection"
                        else shorten((t.get("task") or {}).get("description") or "", 160),
                    ]
                    for tid, t in manual
                ],
            )
        )

    # errors
    md.append(f"## Error points, last {pull.days} days\n")
    errs = sorted(doc.errors, key=lambda e: -int(e.get("errors") or 0))
    if errs:
        md.append(
            "Tasks of this playbook that ended in Error, from the task history. A script error "
            "usually carries no message; the alerts it fails on say why (see "
            "`audit_playbook_failures.py`).\n"
        )
        md.append(
            table(
                ["Task", "Script", "Errors", "Issues", "Last"],
                [
                    [
                        e.get("task_name"),
                        e.get("script_name") or "",
                        f"{int(e.get('errors') or 0):,}",
                        f"{int(e.get('issues') or 0):,}",
                        stamp(e.get("last")),
                    ]
                    for e in errs[:15]
                ],
            )
        )
    else:
        md.append("_No task of this playbook ended in Error in the window._\n")

    md.append(
        f"\n---\n_Generated from {pull.tenant} on {pull.pulled_at} by "
        "`scripts/document_playbooks.py`; "
        f"playbook export v{data.get('version', '')}._\n"
    )
    return "\n".join(md)


def render_index(
    docs: dict[str, Doc], pull: Pull, names: dict[str, str], automations: dict[str, dict]
) -> str:
    md: list[str] = []
    md.append("# XSIAM PROD playbooks: what runs, and what each one does\n")
    md.append(
        f"Tenant {pull.tenant}, read {pull.pulled_at}. Window: the last {pull.days} days of "
        "playbook runs.\n"
    )
    tops = sorted([d for d in docs.values() if "top" in d.roles], key=lambda d: -d.top_runs)
    subs = sorted(
        [d for d in docs.values() if "top" not in d.roles or "sub" in d.roles],
        key=lambda d: (-d.sub_runs, d.name),
    )
    both = [d for d in tops if d in subs]
    total_runs = sum(d.runs for d in docs.values())
    md.append("## Scope\n")
    md.append(
        f"- **{len(tops)} top-level playbooks** ran on issues in the window ({total_runs:,} runs "
        "in all, sub-playbook runs included).\n"
        f"- **{len(subs)} sub-playbooks** are documented with them: "
        f"{sum(1 for d in subs if d.sub_runs)} ran as sub-playbooks, "
        f"{sum(1 for d in subs if not d.runs)} are named by a parent but did not run"
        + (f"; {len(both)} appear in both tables because they ran both ways.\n" if both else ".\n")
        + "- Each playbook has its own page under `playbooks/`, with the alerts that start it, "
        "inputs, the task flow, what it depends on, manual steps and its recent error points.\n"
        + "- XSIAM's playbook triggers (Settings → Automation → Playbook Triggers) are not "
        "readable through the API, so *what starts it* is the observed wiring: the alert names "
        "each top-level playbook ran on. A playbook that is wired but had no alert in the window "
        "is not here.\n"
    )
    md.append("## Top-level playbooks\n")
    rows = []
    for d in tops:
        named = d.named_alerts
        trig = "; ".join(shorten(fix_text(a["alert_name"]), 45) for a in named[:3])
        if len(named) > 3:
            trig += f" (+{len(named) - 3} more)"
        if d.is_job and not named:
            trig = "no alert: scheduled job or run by hand"
        completed = d.status.get("completed", 0)
        rows.append(
            [
                f"[{d.name}](playbooks/{d.slug}.md)",
                f"{d.top_runs:,}",
                f"{100 * completed / d.runs:.0f}%" if d.runs else "",
                f"{d.status.get('failed', 0):,}",
                f"{d.status.get('waiting', 0):,}",
                day(d.last_run),
                trig or "–",
            ]
        )
    md.append(
        "One run is one (issue, playbook) pair; *Runs* counts the runs where this was the "
        "top-level playbook. "
        "*Completed*, *Failed* and *Waiting* are over all its runs; *Waiting* is a run paused at "
        "a manual or data-collection task.\n"
    )
    md.append(
        table(
            [
                "Playbook",
                "Runs",
                "Completed",
                "Failed",
                "Waiting",
                "Last run",
                "Started by (top alert names)",
            ],
            rows,
        )
    )
    md.append("## Sub-playbooks\n")
    rows = []
    for d in subs:
        callers = sorted({docs[c].name for c in d.callers})
        rows.append(
            [
                f"[{d.name}](playbooks/{d.slug}.md)",
                f"{d.sub_runs:,}" if d.sub_runs else "0",
                f"{100 * d.status.get('completed', 0) / d.runs:.0f}%" if d.runs else "",
                day(d.last_run) if d.runs else "",
                "; ".join(shorten(c, 50) for c in callers[:3])
                + (f" (+{len(callers) - 3})" if len(callers) > 3 else ""),
            ]
        )
    md.append("*Runs* counts the runs where this was called as a sub-playbook.\n")
    md.append(table(["Playbook", "Runs", "Completed", "Last run", "Called by"], rows))

    # gaps
    md.append("## Gaps the export shows\n")
    gaps: list[str] = []
    missing_subs: dict[str, set[str]] = collections.defaultdict(set)
    missing_autos: dict[str, set[str]] = collections.defaultdict(set)
    docs_by_name = {d.name: d for d in docs.values()}
    for d in docs.values():
        for ref in sub_names(d.data):
            if ref not in docs_by_name and ref not in docs:
                missing_subs[ref].add(d.name)
        for name, note in automations_used(d.data, automations):
            if "not found" in note:
                missing_autos[name].add(d.name)
    if missing_subs:
        gaps.append(
            "**Sub-playbooks named by a task but not on the tenant** (the task errors or is "
            "skipped when reached):\n\n"
            + "\n".join(
                f"- `{ref}` — in {', '.join(sorted(ps))}"
                for ref, ps in sorted(missing_subs.items())
            )
        )
    if missing_autos:
        gaps.append(
            "**Automations named by a task that this key could not find on the tenant** (pack "
            "scripts not installed, or renamed):\n\n"
            + "\n".join(
                f"- `{ref}` — in {', '.join(sorted(ps))}"
                for ref, ps in sorted(missing_autos.items())
            )
        )
    gone = [
        (pid, why)
        for pid, why in pull.unreadable.items()
        if "Item not found" in why or "500" in why
    ]
    if gone:
        gaps.append(
            "**Playbooks that ran in the window but no longer exist on the tenant**:\n\n"
            + "\n".join(f"- `{pid}` — {why.split(':')[0]}" for pid, why in gone)
        )
    unresolved = [
        (ref, why) for ref, why in pull.unreadable.items() if "no playbook of that name" in why
    ]
    if unresolved and not missing_subs:
        gaps.append(
            "**Names that could not be resolved to a playbook**:\n\n"
            + "\n".join(f"- `{r}`" for r, _ in unresolved)
        )
    md.append("\n\n".join(gaps) + "\n" if gaps else "_None._\n")

    md.append("## How to read the pages\n")
    md.append(
        "- *Runs* count (issue, playbook) pairs: a playbook that ran twice on one issue is one "
        "run. *Issues* is the distinct issues.\n"
        "- *Completed / failed / waiting* is the run's final status in the window; *waiting* "
        "means paused at a manual or data-collection task, not crashed.\n"
        "- The *Flow* table is the playbook's tasks in execution order; `${...}` is a context or "
        "alert-field reference as the editor shows it, and `→ op` a transformer applied to it.\n"
        "- *Dependencies* list sub-playbooks, automations, integration commands and lists the "
        "tasks name, and the alert fields the YAML reads or sets.\n"
        "- *Error points* come from the task history, not from the playbook definition.\n"
    )
    md.append("## Method and limits\n")
    md.append(
        f"- Source: the console's YAML export of each playbook (`GET /xsoar/playbook/<id>/yaml`), "
        f"the `playbook_runs`, `playbook_tasks` and `alerts` datasets over {pull.days} days, and "
        "the automation listing.\n"
        "- The API key's role cannot read about half of the house playbooks through the JSON "
        "routes or load their automations, so automation descriptions are missing for those; the "
        "YAML export is complete for every playbook here.\n"
        "- Playbook triggers, the trigger order and their alert filters are console-only; the "
        "alert-name tables are a substitute, not the configuration.\n"
        "- Values shown are as configured, including mailbox addresses and list names; this "
        "document is for internal use.\n"
        f"- Regenerate: `python scripts/document_playbooks.py --days {pull.days} --out <folder>` "
        "in the cortex-xsiam-toolkit.\n"
    )
    if pull.notes:
        md.append("\n".join(f"- {n}" for n in pull.notes) + "\n")
    return "\n".join(md)


def automation_index(pull: Pull) -> dict[str, dict]:
    """Automations by name and by id, with the task history filling in the unreadable ones."""
    automations: dict[str, dict] = {}
    for a in pull.automations:
        automations[str(a.get("name"))] = a
        automations[str(a.get("id"))] = a
    for row in pull.scripts:
        automations.setdefault(
            str(row.get("script_name")),
            {"name": row.get("script_name"), "id": row.get("script_id"), "system": False},
        )
    return automations


def render(pull: Pull, out: Path, audit: list[dict]) -> None:
    docs, names = build(pull, audit)
    docs_by_name = {d.name: d for d in docs.values()}
    automations = automation_index(pull)
    out.mkdir(parents=True, exist_ok=True)
    pb_dir = out / "playbooks"
    pb_dir.mkdir(exist_ok=True)
    for stale in pb_dir.glob("*.md"):
        stale.unlink()
    for doc in docs.values():
        (pb_dir / f"{doc.slug}.md").write_text(
            render_playbook(doc, docs, docs_by_name, automations, pull)
        )
    (out / "README.md").write_text(render_index(docs, pull, names, automations))

    # one file with everything, for a single Confluence page or a search;
    # links become heading anchors
    def anchored(text: str) -> str:
        for d in docs.values():
            text = text.replace(f"(playbooks/{d.slug}.md)", f"(#{heading_anchor(d.name)})").replace(
                f"({d.slug}.md)", f"(#{heading_anchor(d.name)})"
            )
        return text

    parts = [anchored(render_index(docs, pull, names, automations))]
    for d in sorted(
        docs.values(), key=lambda d: (not d.top_runs, -d.top_runs, -d.sub_runs, d.name)
    ):
        parts.append(anchored(render_playbook(d, docs, docs_by_name, automations, pull)))
    (out / "ALL_PLAYBOOKS.md").write_text("\n\n---\n\n".join(parts))
    print(
        f"wrote {len(docs)} playbook pages, README.md and ALL_PLAYBOOKS.md to {out}",
        file=sys.stderr,
    )


def load_audit(path: Path | None) -> list[dict]:
    if path is None:
        return []
    raw = path.expanduser().read_text()
    start = raw.find("[\n")
    if start < 0:
        start = raw.find("[")
    rows, _end = json.JSONDecoder().raw_decode(raw[start:])
    return [r for r in rows if isinstance(r, dict)]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Document the playbooks that run on a Cortex XSIAM tenant, as Markdown for "
        "Confluence."
    )
    p.add_argument("--profile", help="credentials.yaml profile (default: default)")
    p.add_argument(
        "--days", type=int, default=90, help="run window that defines 'active' (default 90)"
    )
    p.add_argument(
        "--out",
        required=True,
        help="folder for README.md, ALL_PLAYBOOKS.md and playbooks/*.md; outside the repository",
    )
    p.add_argument(
        "--save-dir",
        help="keep the tenant's answers here, for --from-dir later; outside the repository",
    )
    p.add_argument("--from-dir", help="render from a --save-dir instead of reading the tenant")
    p.add_argument(
        "--audit",
        help="a search_logs.py management --json export; adds who last changed each playbook",
    )
    p.add_argument("--timeout", type=int, default=120, help="seconds per API call (default 120)")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    out = outside_repo(Path(args.out), "--out")
    if args.from_dir:
        pull = Pull.load(Path(args.from_dir).expanduser())
    else:
        pull = collect(args.profile, args.days, args.timeout)
        if args.save_dir:
            pull.save(outside_repo(Path(args.save_dir), "--save-dir"))
    render(pull, out, load_audit(Path(args.audit) if args.audit else None))
    return 0


if __name__ == "__main__":
    sys.exit(main())
