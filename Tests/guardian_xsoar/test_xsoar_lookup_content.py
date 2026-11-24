"""The `GuardianLookup` tasks of the six typed triage playbooks of the XSOAR 6 edition, frozen as the Cortex edition's lookup test freezes
its own: which tasks run a lookup, with which command and arguments, where they sit and what leads to and from them. The baseline file
is checked in, so a change to a lookup (a new one, a moved one, other arguments) shows up here and has to be made on purpose."""
import json
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
PLAYBOOKS = ROOT / "Packs" / "Guardian" / "Playbooks"
BASELINE = json.loads((Path(__file__).parent / "fixtures" / "lookup_baseline.json").read_text())["playbooks"]
GUARDIAN_LOOKUP_COMMANDS = {"ip", "domain", "url", "file", "endpoint", "cve", "GetUserData", "GetEndpointData"}


def _playbook(name):
    return yaml.safe_load((PLAYBOOKS / "playbook-{}.yml".format(name)).read_text())


def _lookups(doc):
    return {key: task for key, task in doc["tasks"].items() if task["type"] == "regular" and task["task"].get("script") == "GuardianLookup"}


def _guards(doc, key):
    return sorted(k for k, t in doc["tasks"].items() if t["type"] == "condition" and any(key in v for v in (t.get("nexttasks") or {}).values()))


@pytest.mark.parametrize("name", sorted(BASELINE))
def test_the_lookup_tasks_are_exactly_the_baseline(name):
    doc, before = _playbook(name), BASELINE[name]["lookups"]
    assert sorted(_lookups(doc)) == sorted(before)
    for key, task in _lookups(doc).items():
        expected = before[key]
        assert task["task"]["name"] == expected["name"] and task["taskid"] == expected["taskid"], (name, key)
        assert {a: v["simple"] for a, v in task["scriptarguments"].items()} == expected["arguments"], (name, key)
        assert task["nexttasks"] == expected["nexttasks"], (name, key)
        assert json.loads(task["view"])["position"] == expected["view"], (name, key)
        assert task["continueonerror"] is expected["continueonerror"] is True and task["task"]["iscommand"] is expected["iscommand"] is False
        assert _guards(doc, key) == expected["guards"], (name, key)


@pytest.mark.parametrize("name", sorted(BASELINE))
def test_every_frozen_lookup_runs_a_command_of_the_fixed_set(name):
    for key, expected in BASELINE[name]["lookups"].items():
        assert expected["arguments"]["command"] in GUARDIAN_LOOKUP_COMMANDS, (name, key)


def test_the_baseline_covers_the_six_playbooks_and_their_sixteen_lookups():
    assert sorted(BASELINE) == ["GuardianTriageDataExposure", "GuardianTriageEndpointThreat", "GuardianTriageIdentityThreat",
                                "GuardianTriageNetworkThreat", "GuardianTriagePhishing", "GuardianTriageVulnerability"]
    assert sum(len(v["lookups"]) for v in BASELINE.values()) == 20
