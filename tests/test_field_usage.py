"""Offline tests for reading field usage out of playbooks and automations.

The shapes are the ones the tenant's content actually has. What matters is
telling a read from a write, and not inventing fields out of ordinary code.
"""

from __future__ import annotations

from xsoar_dev.field_usage import automation_usage, by_field, playbook_usage


def task(script="", arguments=None, **extra):
    return {"task": {"scriptName": script}, "scriptArguments": arguments or {}, **extra}


def test_a_playbook_reads_fields_under_any_of_the_roots_names():
    playbook = {
        "name": "P",
        "tasks": {
            "1": task(
                "Print", {"value": {"simple": "${alert.sourceaccount} on ${incident.hostName}"}}
            ),
            "2": task("Print", {"value": {"simple": "issue.remoteip"}}),
        },
    }
    assert playbook_usage(playbook).reads == {"sourceaccount", "hostname", "remoteip"}


def test_a_complex_value_is_a_read_whether_the_field_is_on_the_root_or_the_accessor():
    playbook = {
        "tasks": {
            "1": task("X", {"a": {"complex": {"root": "incident", "accessor": "targeteduser"}}}),
            "2": task("X", {"a": {"complex": {"root": "alert.labels", "accessor": "Email/from"}}}),
            "3": task("X", {"a": {"complex": {"root": "Account", "accessor": "Username"}}}),
        }
    }
    assert playbook_usage(playbook).reads == {"targeteduser", "labels"}


def test_a_set_task_writes_its_arguments_and_its_custom_fields():
    playbook = {
        "tasks": {
            "1": task(
                "Builtin|||setAlert",
                {
                    "id": {"simple": "7"},
                    "severity": {"simple": "3"},
                    "customFields": {"simple": '{"vaultname": "x", "localhost": "y"}'},
                    "owner": {},
                },
            ),
            "2": task("Builtin|||closeInvestigation", {"closeReason": {"simple": "Resolved"}}),
        }
    }
    usage = playbook_usage(playbook)
    assert usage.writes == {"severity", "vaultname", "localhost"}
    assert usage.reads == set()


def test_a_field_mapping_is_a_write():
    playbook = {"tasks": {"1": task("ad-get-user", fieldMapping=[{"incidentfield": "Manager"}])}}
    assert playbook_usage(playbook).writes == {"manager"}


def test_a_word_that_only_contains_a_root_is_not_a_read():
    playbook = {"tasks": {"1": task("X", {"a": {"simple": "myincident.foo and Core.alert.bar"}})}}
    assert not playbook_usage(playbook)


SCRIPT = """
context = demisto.incidents()[0]['CustomFields']  # incident fields
main_con = demisto.incidents()[0]
other = {}
host = context.get('sourcehostname', 'N/A')
user = context["sourceaccount"]
name = main_con.get('name')
ticket = demisto.incident().get('CustomFields', {}).get('servicenowticketnumber')
parent = demisto.incident()["CustomFields"]["xsiamparentincident"]
ignored = other.get('notafield')
demisto.executeCommand("setIncident", {'proxyblockstatus': status, "id": 4})
execute_command('setIncident', {'customFields': {'maxlogoffset': 0, 'nested': {'deep': 1}}})
"""


def test_an_automation_reads_custom_fields_directly_and_through_a_variable():
    usage = automation_usage({"name": "A", "script": SCRIPT})
    assert usage.reads == {
        "sourcehostname",
        "sourceaccount",
        "name",
        "servicenowticketnumber",
        "xsiamparentincident",
    }


def test_an_automation_writes_the_keys_of_the_literal_it_sets_and_no_deeper():
    usage = automation_usage({"name": "A", "script": SCRIPT})
    assert usage.writes == {"proxyblockstatus", "maxlogoffset", "nested"}


def test_an_automation_without_code_touches_nothing():
    assert not automation_usage({"name": "A"})


def test_usage_is_gathered_per_field():
    found = by_field(
        [
            playbook_usage(
                {"name": "P", "tasks": {"1": task("X", {"a": {"simple": "alert.name"}})}}
            ),
            automation_usage({"name": "A", "script": SCRIPT}),
        ]
    )
    assert found["name"].read_by == ["playbook: P", "automation: A"]
    assert found["proxyblockstatus"].written_by == ["automation: A"]
