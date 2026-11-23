"""Content checks for the never-halting triage lookups: every optional lookup of the typed triage sub-playbooks runs through
`GuardianLookup`, in place of the direct command task, and the playbook's wiring and layout are exactly what they were."""
import ast
import hashlib
import json
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
PACK = ROOT / "Packs" / "GuardianXSIAM"
PLAYBOOKS = PACK / "Playbooks"
SCRIPT_DIR = PACK / "Scripts" / "GuardianLookup"

SUB_PLAYBOOKS = ["GuardianTriageAttackPath", "GuardianTriageCloudChange", "GuardianTriageCodeRisk", "GuardianTriageDataExposure",
                 "GuardianTriageEndpointThreat", "GuardianTriageExcessivePrivilege", "GuardianTriageIdentityThreat",
                 "GuardianTriageMisconfiguration", "GuardianTriageVulnerability"]

#: The task that each direct lookup became, by playbook and task id.
LOOKUP_TASKS = {
    "GuardianTriageAttackPath": {"3": "core-search-assets", "4": "core-get-issues", "6": "asm-list-asset-internet-exposure"},
    "GuardianTriageCloudChange": {"4": "core-search-assets", "8": "core-get-IP-analytics-prevalence"},
    "GuardianTriageCodeRisk": {"3": "core-get-appsec-issues", "5": "core-get-issues"},
    "GuardianTriageDataExposure": {"3": "asm-list-asset-internet-exposure"},
    "GuardianTriageEndpointThreat": {"3": "core-get-endpoints", "4": "core-list-risky-hosts",
                                     "6": "core-get-hash-analytics-prevalence", "7": "core-get-contributing-event"},
    "GuardianTriageExcessivePrivilege": {"6": "core-get-issues"},
    "GuardianTriageIdentityThreat": {"3": "core-list-risky-users", "6": "core-get-IP-analytics-prevalence"},
    "GuardianTriageMisconfiguration": {"3": "asm-list-asset-internet-exposure", "6": "core-get-issues"},
    "GuardianTriageVulnerability": {"2": "core-get-vulnerabilities", "4": "core-get-vulnerabilities",
                                    "6": "asm-list-asset-internet-exposure", "8": "core-get-issues"},
}
#: The keys of a task that the replacement changes; every other key stays as it was.
CHANGED_TASK_KEYS = {"scriptarguments"}
CHANGED_INNER_KEYS = {"script", "iscommand"}


def _path(name):
    return PLAYBOOKS / "playbook-{}.yml".format(name)


def _current(name):
    return yaml.safe_load(_path(name).read_text())


BASELINE = json.loads((Path(__file__).parent / "fixtures" / "lookup_baseline.json").read_text())["playbooks"]


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _lookup_commands():
    """The fixed set and the argument names of each command, read from the script source (no import needed)."""
    tree = ast.parse((SCRIPT_DIR / "GuardianLookup.py").read_text())
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "GUARDIAN_LOOKUP_COMMANDS" for t in node.targets):
            return ast.literal_eval(node.value)
    raise AssertionError("GUARDIAN_LOOKUP_COMMANDS not found")


def _declared_arguments():
    return {a["name"] for a in yaml.safe_load((SCRIPT_DIR / "GuardianLookup.yml").read_text())["args"]}


def _list_data(name):
    return json.loads((PACK / "Lists" / "list-{}.json".format(name)).read_text())["data"]


def _lookup_tasks(doc):
    return {k: t for k, t in doc["tasks"].items() if t["type"] == "regular" and t["task"]["script"] == "GuardianLookup"}


@pytest.mark.parametrize("name", SUB_PLAYBOOKS)
def test_the_wiring_and_the_layout_are_exactly_what_they_were(name):
    """Against the checked-in baseline (the task ids, links and `view:` text of the playbooks before the lookups were replaced),
    so the test does not depend on git history."""
    before, after = BASELINE[name], _current(name)
    assert set(after["tasks"]) == set(before["tasks"]) and after["starttaskid"] == before["starttaskid"]
    for key, task in before["tasks"].items():
        assert after["tasks"][key].get("nexttasks") == task["nexttasks"], (name, key)
        assert after["tasks"][key]["view"] == task["view"], (name, key)  # the operator's hand layout
        assert after["tasks"][key]["id"] == task["id"] and after["tasks"][key]["taskid"] == task["taskid"], (name, key)
    assert after["view"] == before["view"]


@pytest.mark.parametrize("name", SUB_PLAYBOOKS)
def test_only_the_lookup_tasks_changed_and_only_in_what_they_run(name):
    """Every key of a task other than what it runs and its arguments is as it was, so the guards, the continue-on-error
    settings, the names and the descriptions are untouched; a task that is not a lookup is entirely unchanged."""
    before, after = BASELINE[name], _current(name)
    assert _digest({k: v for k, v in after.items() if k != "tasks"}) == before["top"]
    assert {k for k, t in before["tasks"].items() if t.get("lookup")} == set(LOOKUP_TASKS[name])
    for key, old in before["tasks"].items():
        new = after["tasks"][key]
        if key not in LOOKUP_TASKS[name]:
            assert _digest(new) == old["whole"], (name, key)
            continue
        assert old["script"].startswith("|||"), (name, key)
        assert _digest({k: v for k, v in new.items() if k not in CHANGED_TASK_KEYS and k != "task"}) == old["rest"], (name, key)
        assert _digest({k: v for k, v in new["task"].items() if k not in CHANGED_INNER_KEYS}) == old["task_rest"], (name, key)
        assert new["task"]["iscommand"] is False
        # the original arguments are all still passed, with the command added
        assert {k: v for k, v in new["scriptarguments"].items() if k != "command"} == old["scriptarguments"], (name, key)


def test_the_baseline_fixture_covers_the_nine_playbooks_and_the_twenty_one_lookups():
    assert sorted(BASELINE) == sorted(SUB_PLAYBOOKS)
    assert sum(1 for p in BASELINE.values() for t in p["tasks"].values() if t.get("lookup")) == 21


@pytest.mark.parametrize("name", SUB_PLAYBOOKS)
def test_no_direct_lookup_command_task_remains(name):
    assert "|||" not in _path(name).read_text()
    assert not [k for k, t in _current(name)["tasks"].items() if t["task"].get("iscommand") and t["task"]["script"].startswith("|||")]


@pytest.mark.parametrize("name", SUB_PLAYBOOKS)
def test_every_replaced_task_runs_the_lookup_with_a_command_of_the_fixed_set_and_declared_arguments(name):
    fixed, declared = _lookup_commands(), _declared_arguments()
    tasks = _lookup_tasks(_current(name))
    assert {k: t["scriptarguments"]["command"]["simple"] for k, t in tasks.items()} == LOOKUP_TASKS[name]
    for key, task in tasks.items():
        command = task["scriptarguments"]["command"]["simple"]
        assert command in fixed, (name, key)
        passed = set(task["scriptarguments"]) - {"command"}
        assert passed and passed <= set(fixed[command]), (name, key, passed)  # the script reads no other argument for it
        assert passed <= declared, (name, key, passed - declared)  # the platform drops an argument the script does not declare
        assert task["task"]["iscommand"] is False and task["continueonerror"] is True
        assert task["continueonerrortype"] == "continue" and "skipunavailable" not in task


def test_twenty_one_lookups_are_replaced_and_the_fixed_set_is_exactly_what_they_use():
    assert sum(len(v) for v in LOOKUP_TASKS.values()) == 21
    found = {t["scriptarguments"]["command"]["simple"] for name in SUB_PLAYBOOKS for t in _lookup_tasks(_current(name)).values()}
    assert found == set(_lookup_commands())
    assert sum(len(_lookup_tasks(_current(name))) for name in SUB_PLAYBOOKS) == 21


def test_the_other_playbooks_run_no_lookup():
    assert not _lookup_tasks(_current("GuardianTriageOther"))
    assert not _lookup_tasks(_current("GuardianTriageAndInvestigateIssue"))
    assert "GuardianLookup" not in _path("GuardianAgentLoop").read_text()


def test_the_lookup_is_operator_owned_denylisted_and_never_a_tool():
    denied = set(json.loads(_list_data("guardian_tool_denylist"))["denied"])
    allowed = set(json.loads(_list_data("guardian_tool_allowlist"))["commands"])
    assert "GuardianLookup" in denied and "GuardianLookup" not in allowed
    for name in ("guardian_policy", "guardian_preapproved"):
        assert "GuardianLookup" not in _list_data(name), name


def test_the_lookup_script_is_cortex_only_and_read_only():
    doc = yaml.safe_load((SCRIPT_DIR / "GuardianLookup.yml").read_text())
    assert doc["marketplaces"] == ["marketplacev2"] and doc["commonfields"]["id"] == "GuardianLookup"
    assert all(c.startswith(("core-get-", "core-list-", "core-search-", "asm-list-")) for c in _lookup_commands())
