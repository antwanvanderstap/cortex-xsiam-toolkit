"""Mapping from the many names XSIAM gives a field to one canonical role.

Two export paths produce two different vocabularies for the same data:

* the **Alerts table** in the UI exports human column titles — `Alert Name`,
  `Detection Timestamp`, `Host Name`;
* an **XQL query** exports the raw dataset fields — `alert_name`, `_time`,
  `agent_hostname`.

Rather than guess per file, every known spelling is listed here and collapsed to
a role (`alert_name`, `timestamp`, `host`, …). The analyser only ever asks for
roles, so both export styles produce the same report. Unknown columns are not
dropped — they keep their normalised name and are still profiled and groupable;
the map only decides which columns get *special* treatment.
"""

from __future__ import annotations

# role -> the normalised column names that mean it, best spelling first.
# Matching is exact against the snake_cased header (see loader.normalise_columns).
FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "alert_id": ("alert_id", "internal_id", "id", "external_id", "event_id"),
    "alert_name": ("alert_name", "name", "alert", "rule_name", "detector_name"),
    "severity": ("severity", "alert_severity", "sev", "priority"),
    "category": ("category", "alert_category", "event_sub_type", "sub_type", "alert_type"),
    "source": (
        "alert_source",
        "source",
        "detected_by",
        "product",
        "vendor",
        "agent_data_collection_status",
    ),
    "status": ("status", "alert_status", "state", "resolution_status"),
    "action": ("action", "action_pretty", "alert_action_status", "action_status"),
    "verdict": ("verdict", "file_verdict", "wildfire_verdict"),
    "timestamp": (
        "detection_timestamp",
        "detection_time",
        "_time",
        "timestamp",
        "creation_time",
        "created",
        "event_timestamp",
        "alert_time",
        "local_insert_ts",
    ),
    "host": (
        "host_name",
        "hostname",
        "agent_hostname",
        "endpoint_name",
        "host",
        "agent_name",
        "device_name",
    ),
    "user": (
        "user_name",
        "username",
        "actor_effective_username",
        "user",
        "account_name",
        "actor_primary_username",
    ),
    "process": (
        "initiator_name",
        "process_name",
        "actor_process_image_name",
        "causality_actor_process_image_name",
        "initiated_by",
        "cgo_name",
    ),
    "src_ip": ("source_ip", "src_ip", "action_local_ip", "local_ip", "source_address"),
    "dst_ip": ("destination_ip", "dest_ip", "dst_ip", "action_remote_ip", "remote_ip"),
    "mitre_tactic": (
        "mitre_tactic_id_and_name",
        "mitre_tactics",
        "mitre_tactic",
        "tactic",
        "mitre_tactic_name",
    ),
    "mitre_technique": (
        "mitre_technique_id_and_name",
        "mitre_techniques",
        "mitre_technique",
        "technique",
        "mitre_technique_name",
    ),
    "case_id": ("case_id", "incident_id", "issue_id", "parent_incident_id"),
    "assignee": ("assigned_to", "assignee", "owner", "assigned_to_pretty"),
    "description": ("description", "alert_description", "details", "message"),
    "event_count": ("number_of_events", "event_count", "events", "count", "hits"),
}

# Roles worth breaking down by default when present. Ordered by how often they
# are the answer to "why is this queue full?".
DEFAULT_DIMENSIONS: tuple[str, ...] = (
    "severity",
    "alert_name",
    "category",
    "source",
    "status",
    "action",
    "verdict",
    "mitre_tactic",
    "mitre_technique",
    "host",
    "user",
    "process",
)

# Roles that identify a single occurrence — never useful as a breakdown, since
# every row is its own group.
IDENTIFIER_ROLES: frozenset[str] = frozenset({"alert_id", "description", "case_id"})

# XSIAM severity is an ordered scale, not an unordered label. Ordering it means
# sorts, mins and maxes come out in operational order instead of alphabetical
# ("critical" < "high" < "informational" < "low" is nonsense).
SEVERITY_ORDER: tuple[str, ...] = ("informational", "unknown", "low", "medium", "high", "critical")

# Fields whose cell may hold several values. XSIAM joins them with a comma;
# XQL array columns arrive as a JSON-ish list. Split before counting so a row
# tagged with two tactics counts once against each, not once against the pair.
MULTIVALUE_ROLES: frozenset[str] = frozenset({"mitre_tactic", "mitre_technique"})


def resolve_roles(columns: list[str]) -> dict[str, str]:
    """Map role -> actual column name, for the roles present in `columns`.

    Earlier aliases win, so a file carrying both `detection_timestamp` and
    `_time` resolves `timestamp` to the former.
    """
    present = set(columns)
    resolved: dict[str, str] = {}
    for role, aliases in FIELD_ALIASES.items():
        for alias in aliases:
            if alias in present:
                resolved[role] = alias
                break
    return resolved
