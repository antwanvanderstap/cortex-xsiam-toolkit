# <TICKET> — <Rule name>

**Source ticket:** <ref>  ·  **Requester:** <name / team>  ·  **Date:** <YYYY-MM-DD>
**Status:** intake / drafted / baselined / promoted

---

## 1. Detection intent

**Behavior (one sentence):**

**True positive looks like:**

**Who acts on it, and what they do:**

**Detection-only or drives remediation:**

**Cost of a miss:**
**Cost of a false positive:**

---

## 2. Data availability

> Fill from the tenant. `dataset = <name> | fields * | limit 5`. Not from memory.

### Source A

| | |
|---|---|
| Dataset name (confirmed) | |
| Raw or XDM datamodel | |
| Retention | |
| Ingest lag | |
| Rows/day | |

Fields used:

| Field | Sample value | Notes |
|---|---|---|
| | | |

### Source B

| | |
|---|---|
| Dataset name (confirmed) | |
| Raw or XDM datamodel | |
| Retention | |
| Ingest lag | |
| Rows/day | |

Fields used:

| Field | Sample value | Notes |
|---|---|---|
| | | |

### Join

**Key:**
**Fallback key if hit rate is low:**
**Measured join hit rate:** ___%

---

## 3. Rule mechanics

| | |
|---|---|
| Trigger type | real-time / scheduled |
| Schedule | |
| Lookback window | |
| **Deduplication key** | |
| Suppression window | |
| Grouping | per row / aggregated |

---

## 4. Issue output

| | |
|---|---|
| Name | |
| Description | |
| Severity | static `<value>` / derived from column `<col>` |
| Category | |
| MITRE tactic | |
| MITRE technique | |

Severity mapping, if derived:

| Condition | Severity |
|---|---|
| | |

**Drill-down query:**

```sql
```

---

## 5. Field mapping

| Query output column | XSIAM alert field |
|---|---|
| | |

Fields the playbook reads (must all appear above):

---

## 6. Exclusions

**Exception source:**
**Schema:**

| Column | Type | Notes |
|---|---|---|
| | | |

**Expiry handling:**

**Known-benign populations to carve out:**
-

---

## 7. Routing

| | |
|---|---|
| Assignment queue | |
| Notification policy | |
| Playbook | |
| Approval gate | |

---

## 8. Validation

**30d retro-run volume:** ___ rows / ___ distinct dedup keys

**Expected noise sources:**

| Source | Excluded / accepted |
|---|---|
| | |

**Acceptance criteria** (pass/fail):
- [ ]
- [ ]
- [ ]

**Post-remediation validation:**

---

## Query

```sql
```

## Open questions / assumptions

-
