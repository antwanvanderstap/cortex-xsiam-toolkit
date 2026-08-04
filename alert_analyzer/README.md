# alert_analyzer

Point it at an alert export and it tells you what is in the file: volumes,
dimensions, time distribution, and which handful of alert names are producing
most of the queue.

```bash
python -m alert_analyzer alerts.tsv
```

Everything runs locally against a file on disk. No tenant, no credentials, no
network — so it is safe to run against an export you were handed before you have
API access, and it shares nothing with the rest of the toolkit.

---

## What it does

1. **Reads the export.** Sniffs the encoding and the delimiter rather than
   trusting the extension, because `alerts.tsv` is frequently UTF-16 (Excel's
   "save as tab delimited" on Windows) and occasionally comma-separated.
2. **Normalises it.** Headers to `snake_case`, blanks and `-`/`N/A`/`null`
   unified to missing, timestamps parsed (formatted strings *and* epoch
   milliseconds), counts to numbers, severity to an **ordered** scale so
   `critical` sorts above `low` instead of below it.
3. **Recognises the fields.** `Detection Timestamp` and `_time` are the same
   thing under two export paths; both resolve to the `timestamp` role. Same for
   `Host Name` / `agent_hostname`, `User Name` /
   `actor_effective_username`, and the rest of [`schema.py`](schema.py).
   Unrecognised columns are still profiled and still groupable — the map only
   decides what gets special treatment.
4. **Reports.** Column profile, value counts per dimension, measures, time
   distribution, cross-tabs, and a short "what stands out" section.

## Usage

```bash
python -m alert_analyzer alerts.tsv                       # full report
python -m alert_analyzer alerts.tsv --csv alerts.csv      # also write the CSV
python -m alert_analyzer alerts.tsv --group-by severity,alert_name
python -m alert_analyzer alerts.tsv -g host -g mitre_tactic
python -m alert_analyzer alerts.tsv --top 30 --no-time
python -m alert_analyzer alerts.tsv --json > profile.json
```

| Flag | Effect |
|---|---|
| `--csv PATH` | write the normalised table as UTF-8 CSV (headers snake_cased, timestamps ISO 8601) |
| `-g`, `--group-by` | comma-separated columns **or roles** to cross-tabulate; repeatable |
| `-n`, `--top` | values shown per breakdown (default 15) |
| `--delimiter`, `--encoding` | force the format instead of sniffing |
| `--no-columns`, `--no-time` | drop those sections |
| `--json` | machine-readable output instead of the text report |

`--group-by` accepts roles, so `-g host,severity` works whether the export calls
the column `Host Name` or `agent_hostname`.

Try it against the bundled synthetic export:

```bash
python -m alert_analyzer alert_analyzer/sample_alerts.tsv --top 8
```

```
XSIAM alert export — sample_alerts.tsv
════════════════════════════════════════════════════════════════════
  parsed as   : tab-delimited, utf-8-sig
  shape       : 242 rows × 17 columns

What stands out
────────────────────────────────────────
  • 3 of 9 alert names carry 71% of the volume: Suspicious PowerShell
    encoded command (119), Failed logon burst (34), Port scan detected (19).
  • Severity mix: 36 of 242 rows (15%) are high or critical.
  • Volume is concentrated on one host: KB-LT-4471 accounts for 96 rows (40%).
  • 2026-07-28 is a spike: 79 rows against a median of 14/day (5.9×).
  • 2 fully duplicated rows (0.8%) — either the export overlaps a previous
    one or dedup is not collapsing them.
```

## From Python

The CLI is a thin wrapper; the pieces are meant to be imported into a notebook
when you want to go past the report.

```python
from alert_analyzer import load_table, analyse
from alert_analyzer.analyze import group_by

load = load_table("alerts.tsv")     # .frame, plus every parse decision made
df = load.frame                     # a normal DataFrame — do whatever you like
result = analyse(df, roles=load.roles, group_specs=[["host_name", "alert_name"]])

group_by(df, ["severity", "alert_name"], top=10)
df[df["severity"] >= "high"].groupby("host_name").size()   # ordered severity
```

## Install

```bash
pip install -r alert_analyzer/requirements.txt
```

`pandas` is the only runtime dependency. Both pandas 2 and 3 are supported.

## What it does not do

- **No interpretation of your tenant.** Observations are measurements
  ("three names carry 71% of volume"), not recommendations. Whether that alert
  should be tuned, suppressed, or is exactly what you wanted is a judgement the
  analyser cannot make — take it to
  [`rule_creator/INTAKE_TEMPLATE.md`](../rule_creator/INTAKE_TEMPLATE.md).
- **No charts.** Text and JSON. The JSON is there so you can feed a dashboard.
- **No dedup or correlation logic.** It counts rows as the export gives them.
  If the alert ID column repeats, the report says so and keeps calling them rows.
- **No tenant access.** It reads a file. Pulling alerts over the API is
  [`scripts/example_list_alerts.py`](../scripts/example_list_alerts.py); the two
  are not wired together.
- **No redaction.** The export stays on your disk and nothing is sent anywhere,
  but the CSV it writes carries the same hostnames and usernames the TSV did.
  For anything leaving the machine, see [`xql_creator/`](../xql_creator/).

## Layout

| File | Role |
|---|---|
| [`loader.py`](loader.py) | encoding/delimiter sniffing, header normalisation, type coercion |
| [`schema.py`](schema.py) | the alias map — every spelling XSIAM has for a field |
| [`analyze.py`](analyze.py) | profiles, breakdowns, groupings, observations |
| [`report.py`](report.py) | text and JSON rendering |
| [`cli.py`](cli.py) | argument parsing and exit codes |
| [`test_analyzer.py`](test_analyzer.py) | offline tests, fixtures written in-test |
| [`sample_alerts.tsv`](sample_alerts.tsv) | 242 synthetic rows — fake hosts, fake users |

`sample_alerts.tsv` is generated, not captured. It contains no tenant data.
