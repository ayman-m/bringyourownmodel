"""Wiring checks for the XSOAR 6 pack, the counterpart of `Tests/guardian_xsiam/test_cortex_native_content.py`: every command that a
playbook task or a text the model reads names exists, the playbooks reference only what the pack ships, every playbook's graph is
connected, and the skills a route names are shipped, enabled and small enough to preload."""
import functools
import json
import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
PACK = ROOT / "Packs" / "Guardian"
LISTS = PACK / "Lists"
PLAYBOOKS = PACK / "Playbooks"

#: What a playbook task may run that the pack does not ship: the platform's own scripts and commands. One explicit list, so a
#: task that names anything else (a typo, a renamed automation) fails here.
PLATFORM_BUILT_INS = {"DeleteContext", "SearchIncidentsV2", "closeInvestigation"}
#: What the size limit for a skill that a route preloads is (the Cortex edition's test uses the same one: about 3,000 tokens).
SKILL_PRELOAD_LIMIT = 12000


def _list_data(name):
    return json.loads((LISTS / "list-{}.json".format(name)).read_text())["data"]


@functools.lru_cache(maxsize=None)
def _script_ymls():
    return tuple(yaml.safe_load(path.read_text()) for path in sorted((PACK / "Scripts").glob("*/*.yml")))


@functools.lru_cache(maxsize=None)
def _pack_automations():
    """Every automation name a task may run: the `name` and the `commonfields.id` of each script yml (a few are not the folder's name, for
    example `guardian-stop` and `guardian-probe-model`)."""
    names = set()
    for doc in _script_ymls():
        names.add(doc.get("name"))
        names.add((doc.get("commonfields") or {}).get("id"))
    return {name for name in names if name}


@functools.lru_cache(maxsize=None)
def _integration_commands():
    commands = set()
    for path in sorted((PACK / "Integrations").glob("*/*.yml")):
        commands |= {c["name"] for c in yaml.safe_load(path.read_text())["script"].get("commands") or []}
    return commands


@functools.lru_cache(maxsize=None)
def _playbooks():
    return {path.name: yaml.safe_load(path.read_text()) for path in sorted(PLAYBOOKS.glob("playbook-*.yml"))}


@functools.lru_cache(maxsize=None)
def _model_facing_texts():
    texts = {}
    for name in ("guardian_prompt_head", "guardian_prompt_tail", "guardian_prompt_report", "guardian_persona", "guardian_skills_index"):
        texts[name] = _list_data(name)
    for path in sorted(LISTS.glob("list-guardian_skill_*.json")):
        texts[path.stem] = json.loads(path.read_text())["data"]
    for file, doc in _playbooks().items():
        for item in doc.get("inputs") or []:
            value = item.get("value")
            value = value.get("simple") if isinstance(value, dict) else value
            if isinstance(value, str):
                texts["{}:{}".format(file, item["key"])] = value
    return texts


def _named_guardian_commands(text):
    """The Guardian automations (`GuardianXxx`) and Guardian commands (`guardian-xxx`) that a text names. Names of platform or third-party
    commands (`getIncidents`, the reputation commands, ...) are not checked here: the allowlist decides which of those the model may call."""
    return set(re.findall(r"\bGuardian[A-Z][A-Za-z]+\b", text)) | set(re.findall(r"\bguardian-[a-z]+(?:-[a-z]+)*\b", text))


@pytest.mark.parametrize("name", sorted(_model_facing_texts()))
def test_every_guardian_command_a_text_the_model_reads_names_exists(name):
    text = _model_facing_texts()[name]
    known = _pack_automations() | _integration_commands()
    # a name such as `GuardianIncidentEvidence` in a sentence is a command; `GuardianTriage` as a prefix of a field or a key is not a name here
    missing = sorted(n for n in _named_guardian_commands(text) if n not in known)
    assert missing == [], "{} names Guardian commands that the pack does not ship: {}".format(name, missing)


def test_every_guardian_command_on_the_allowlist_exists():
    commands = json.loads(_list_data("guardian_tool_allowlist"))["commands"]
    known = _pack_automations() | _integration_commands()
    missing = [c for c in commands if (c.startswith("Guardian") or c.startswith("guardian-")) and c not in known]
    assert missing == []


def test_every_playbook_task_runs_a_script_or_command_that_the_pack_ships_or_the_explicit_built_in_list_names():
    known = _pack_automations() | _integration_commands() | PLATFORM_BUILT_INS
    problems = []
    for file, doc in _playbooks().items():
        for key, task in doc["tasks"].items():
            script = (task.get("task") or {}).get("script")
            if not script or script == "-":
                continue
            if script.startswith("|||"):
                script = script[3:]
            if script not in known:
                problems.append((file, key, script))
    assert problems == []


def test_every_sub_playbook_a_playbook_calls_is_shipped():
    shipped = {doc["name"] for doc in _playbooks().values()}
    problems = []
    for file, doc in _playbooks().items():
        for key, task in doc["tasks"].items():
            called = (task.get("task") or {}).get("playbookName")
            if called and called not in shipped:
                problems.append((file, key, called))
    assert problems == []


def test_the_playbook_file_names_and_ids_agree_with_the_names_the_tasks_call():
    for file, doc in _playbooks().items():
        assert doc["id"] == doc["name"], file


@pytest.mark.parametrize("file", sorted(_playbooks()))
def test_every_playbook_graph_is_connected_and_every_next_task_exists(file):
    doc = _playbooks()[file]
    tasks = doc["tasks"]
    assert str(doc["starttaskid"]) in tasks
    reachable, todo = set(), [str(doc["starttaskid"])]
    while todo:
        current = todo.pop()
        if current in reachable:
            continue
        reachable.add(current)
        for targets in (tasks[current].get("nexttasks") or {}).values():
            for target in targets:
                assert str(target) in tasks, (file, current, target)
                todo.append(str(target))
    assert reachable == set(tasks), (file, sorted(set(tasks) - reachable))


def _routed_skills():
    table = json.loads(_list_data("guardian_incident_routes"))
    return {row["skill"] for row in table["routes"] if row.get("skill")} | {table["default"]["skill"]}


def test_every_skill_the_routing_table_names_is_shipped_and_enabled():
    index = {entry["name"]: entry for entry in json.loads(_list_data("guardian_skills_index"))}
    skills = _routed_skills() - {""}
    assert skills
    for skill in skills:
        assert skill in index and index[skill].get("enabled") is True, skill
        assert (LISTS / "list-guardian_skill_{}.json".format(skill)).exists(), skill


def test_every_indexed_skill_has_a_body_and_every_body_is_indexed():
    index = {entry["name"] for entry in json.loads(_list_data("guardian_skills_index"))}
    bodies = {path.stem.replace("list-guardian_skill_", "") for path in LISTS.glob("list-guardian_skill_*.json")}
    assert index == bodies


@pytest.mark.xfail(strict=True, reason="the XSOAR pack ships one large investigation skill (xsoar_case_investigation); a model with a small input "
                   "budget is not given it in advance and loads it with GuardianSkillRead. Small per-family skills are a planned item; "
                   "when they exist this test starts to pass and the strict expected failure must then be removed.")
def test_the_skills_a_route_names_are_small_enough_to_preload_on_a_small_model():
    for skill in sorted(_routed_skills() - {""}):
        body = json.loads((LISTS / "list-guardian_skill_{}.json".format(skill)).read_text())["data"]
        assert len(body) <= SKILL_PRELOAD_LIMIT, (skill, len(body))
