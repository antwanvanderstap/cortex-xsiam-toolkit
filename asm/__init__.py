"""Attack Surface Management (ASM) — the tenant's rule configuration and its alerts.

Two questions this package answers, which live in different places on the API:

* **What is ASM configured to look for?**  :mod:`asm.rules`, over the
  ``get_attack_surface_rules`` REST endpoint.
* **What has it actually found?**  :mod:`asm.alerts`, over XQL against the
  ``alerts`` dataset.
* **What can it actively confirm?**  :mod:`asm.tests`, the Attack Surface
  Testing catalogue and per-service test results, REST only.

They join on one field: an alert's ``rule_id`` is a rule's
``attack_surface_rule_id``. That join is the point of the package — a rule
list on its own does not tell you which rules earn their place, and an alert
list on its own does not tell you what was never enabled to fire.
"""

from asm.alerts import ASM_SOURCE_FILTER, search_alerts, summarise_alerts
from asm.rules import diff_rules, fetch_rules, summarise_rules
from asm.tests import fetch_services, fetch_vulnerability_tests, summarise_tests

__all__ = [
    "ASM_SOURCE_FILTER",
    "diff_rules",
    "fetch_rules",
    "fetch_services",
    "fetch_vulnerability_tests",
    "search_alerts",
    "summarise_alerts",
    "summarise_rules",
    "summarise_tests",
]
