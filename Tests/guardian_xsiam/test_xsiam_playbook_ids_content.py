"""Content checks for the task ids of the Cortex XSIAM edition's playbooks.

The server keeps one task definition per task id across all playbooks, and the last playbook imported wins. Two playbooks that
share a task id therefore get each other's task: a copy of a playbook that keeps the ids of its original runs the wrong task in
one of the two. Every task of every playbook of the pack must have an id that no other playbook uses.
"""
import collections
from pathlib import Path

import yaml

PLAYBOOKS = Path(__file__).resolve().parents[2] / "Packs" / "GuardianXSIAM" / "Playbooks"


def _playbooks():
    files = sorted(PLAYBOOKS.glob("playbook-*.yml"))
    assert files
    return {f.name: yaml.safe_load(f.read_text()) for f in files}


def _owners(field):
    """``{id: sorted playbook file names}`` for the task ids read by ``field(task)``."""
    owners = collections.defaultdict(set)
    for name, spec in _playbooks().items():
        for task in spec["tasks"].values():
            owners[field(task)].add(name)
    return {ident: sorted(names) for ident, names in owners.items()}


def _shared(owners):
    return {ident: names for ident, names in owners.items() if len(names) > 1}


def test_no_taskid_is_used_by_two_playbooks():
    assert _shared(_owners(lambda task: task["taskid"])) == {}


def test_no_inner_task_id_is_used_by_two_playbooks():
    assert _shared(_owners(lambda task: task["task"]["id"])) == {}


def test_every_taskid_is_unique_within_its_playbook():
    for name, spec in _playbooks().items():
        ids = [task["taskid"] for task in spec["tasks"].values()]
        assert len(ids) == len(set(ids)), name


def test_the_taskid_of_every_task_equals_its_inner_task_id():
    different = [(name, key) for name, spec in _playbooks().items() for key, task in spec["tasks"].items()
                 if task["taskid"] != task["task"]["id"]]
    assert different == []
