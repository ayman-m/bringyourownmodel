"""Tests for scripts/generate_session_playbooks.py: the three session playbooks, the conversion of the playbooks that start a session,
the eleven deprecated copies, and the rules of the loop."""

import importlib.util
import json
import re
import shutil
from pathlib import Path

import pytest
import yaml

MODULE_PATH = Path(__file__).with_name("generate_session_playbooks.py")
SPEC = importlib.util.spec_from_file_location("generate_session_playbooks_under_test", MODULE_PATH)
gp = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gp)

PACK_DIR = gp.REPO_ROOT / "Packs" / "Guardian"
REAL_PLAYBOOKS = PACK_DIR / "Playbooks"
DEPRECATED_NAMES = [gp.deprecated_name(n) for n in (gp.TURN_PLAYBOOK, gp.SESSION_PLAYBOOK, gp.INVESTIGATE_PLAYBOOK, gp.MAIN, *gp.TYPES)]
NEW_NAMES = [gp.TURN_PLAYBOOK, gp.SESSION_PLAYBOOK, gp.INVESTIGATE_PLAYBOOK]
RESUME = gp.RESUME_PLAYBOOK  # a fourth new playbook, with no deprecated copy
COPIED = [gp.MAIN] + gp.TYPES


@pytest.fixture()
def root(tmp_path):
    shutil.copytree(REAL_PLAYBOOKS, tmp_path / "Packs" / "Guardian" / "Playbooks")
    return tmp_path


def _load(path):
    return yaml.safe_load(Path(path).read_text())


def _starter(name):
    return _load(REAL_PLAYBOOKS / f"playbook-{name}.yml")


def _new(name):
    return _load(REAL_PLAYBOOKS / gp.NEW_FILES[name])


def _deprecated(name):
    return _load(REAL_PLAYBOOKS / gp.DEPRECATED_FILES[name])


def _copy(name):
    return _load(REAL_PLAYBOOKS / gp.copy_file_name(name))


def _session_calls(spec):
    return [t for t in spec["tasks"].values() if (t.get("task") or {}).get("playbookName") == gp.SESSION_PLAYBOOK]


def _tick_tasks(spec):
    return [t for t in spec["tasks"].values() if (t.get("task") or {}).get("script") == gp.TICK]


def _by_name(spec):
    return {t["task"]["name"]: t for t in spec["tasks"].values()}


def _task_ids(spec):
    return [t["taskid"] for t in spec["tasks"].values()] + [t["task"]["id"] for t in spec["tasks"].values()]


def _unconvert(text):
    """The text of a starter as it was before it was converted: the session call turned back into a tick task."""
    lines = text.split("\n")
    at = lines.index("      playbookName: Guardian Session")
    assert lines[at + 1] == "      type: playbook"
    lines[at], lines[at + 1] = "      script: 'GuardianReasoningTick'", "      type: regular"
    outer = max(i for i in range(at) if lines[i] == "    type: playbook")
    lines[outer] = "    type: regular"
    return "\n".join(lines)


def test_the_pack_holds_what_the_generator_produces():
    assert gp.stale_files() == []


def test_the_generator_owns_the_starters_the_four_playbooks_and_the_eleven_deprecated_copies():
    files = gp.expected_files()
    assert len(files) == 10 + 4 + 11
    assert {gp.REPO_ROOT / "Packs" / "Guardian" / "Playbooks" / f"playbook-{n}.yml" for n in gp.STARTERS} <= set(files)
    names = sorted(_load(p)["name"] for p in REAL_PLAYBOOKS.glob("playbook-*.yml") if p in files and _load(p)["name"] not in gp.STARTERS)
    assert names == sorted(NEW_NAMES + [RESUME] + DEPRECATED_NAMES)
    assert not hasattr(gp, "ORIGINALS_USE_NEW_MODE")


def test_every_generated_playbook_has_its_name_as_its_id():
    for name in NEW_NAMES + [RESUME]:
        spec = _new(name)
        assert spec["id"] == spec["name"] == name and spec["marketplaces"] == ["xsoar"] and spec["fromversion"] == "6.10.0"
    for name in NEW_NAMES:
        spec = _deprecated(name)
        assert spec["id"] == spec["name"] == gp.deprecated_name(name)
    for name in COPIED:
        spec = _copy(name)
        assert spec["id"] == spec["name"] == gp.deprecated_name(name)


def test_no_generated_playbook_shares_a_task_id_with_its_source_or_with_another_playbook():
    """The server keeps one task definition per task id across all playbooks, so a shared id makes one playbook run the task of the other."""
    generated = {name: _new(name) for name in NEW_NAMES + [RESUME]}
    generated.update({gp.deprecated_name(n): _deprecated(n) for n in NEW_NAMES})
    generated.update({gp.deprecated_name(n): _copy(n) for n in COPIED})
    assert sorted(generated) == sorted(NEW_NAMES + [RESUME] + DEPRECATED_NAMES)
    owner = {}
    for name, spec in generated.items():
        assert all(task["taskid"] == task["task"]["id"] for task in spec["tasks"].values())
        taken = [t["taskid"] for t in spec["tasks"].values()]
        assert len(taken) == len(set(taken)), name
        for ident in taken:
            assert owner.setdefault(ident, name) == name, (ident, owner[ident], name)
    for path in REAL_PLAYBOOKS.glob("playbook-*.yml"):
        spec = _load(path)
        if spec["name"] not in generated:
            assert not set(_task_ids(spec)) & set(owner), spec["name"]


def test_every_generated_playbook_has_the_key_of_each_task_as_its_id_and_the_ids_are_unique():
    """The server keys a running task by its top-level id, so a copied task that kept the id of its source overwrote the task that had that
    id as its key."""
    generated = {name: _new(name) for name in NEW_NAMES + [RESUME]}
    generated.update({gp.deprecated_name(n): _deprecated(n) for n in NEW_NAMES})
    generated.update({gp.deprecated_name(n): _copy(n) for n in COPIED})
    assert len(generated) == len(NEW_NAMES) + 1 + len(DEPRECATED_NAMES)
    for name, spec in generated.items():
        assert [key for key, task in spec["tasks"].items() if task["id"] != key] == [], name
        ids = [task["id"] for task in spec["tasks"].values()]
        assert len(ids) == len(set(ids)), name
        assert gp.key_problems(spec) == [], name


def test_the_investigate_playbook_has_its_24_tasks_with_their_keys_as_ids():
    spec = _new(gp.INVESTIGATE_PLAYBOOK)
    assert list(spec["tasks"]) == ["0", "1", "2", "3", "4", "5", "6", "7", "38", "39", "42", "40", "41", "13", "12", "14", "16", "17",
                                   "36", "47", "31", "91", "32", "33"]
    assert {key: task["id"] for key, task in spec["tasks"].items()} == {key: key for key in spec["tasks"]}


def test_a_builder_that_leaves_a_copied_tasks_old_id_or_a_link_to_an_absent_task_is_refused_when_the_playbook_is_finished():
    spec = _new(gp.INVESTIGATE_PLAYBOOK)
    spec["tasks"]["12"]["id"] = "4"
    with pytest.raises(SystemExit) as caught:
        gp._finish(spec)
    assert "task key 12 has id 4" in str(caught.value)
    spec = _new(gp.INVESTIGATE_PLAYBOOK)
    spec["tasks"]["7"]["nexttasks"] = {"#none#": ["999"]}
    with pytest.raises(SystemExit) as caught:
        gp._finish(spec)
    assert "999" in str(caught.value)


def test_the_ids_are_the_same_on_every_run_and_do_not_depend_on_the_folder(root):
    first = {p.name: t for p, t in gp.expected_files().items()}
    second = {p.name: t for p, t in gp.expected_files().items()}
    elsewhere = {p.name: t for p, t in gp.expected_files(root).items()}
    assert first == second == elsewhere
    assert gp.task_id("a", "1") == gp.task_id("a", "1") and gp.task_id("a", "1") not in (gp.task_id("b", "1"), gp.task_id("a", "2"))


# -- the three playbooks ------------------------------------------------------------------------------------------------------

def _inputs(spec):
    return {item["key"]: item["value"] for item in spec["inputs"]}


def _walk(spec, start=None):
    """Task keys in the order a depth-first walk over every branch meets them."""
    seen, stack = [], [start or spec["starttaskid"]]
    while stack:
        current = stack.pop()
        if current in seen:
            continue
        seen.append(current)
        stack.extend(reversed([t for targets in (spec["tasks"][current].get("nexttasks") or {}).values() for t in targets]))
    return seen


def test_the_session_playbook_begins_then_branches_on_the_driver_and_publishes_last():
    spec = _new(gp.SESSION_PLAYBOOK)
    tasks = spec["tasks"]
    assert [tasks[k]["task"]["name"] for k in ("0", "24", "20")] == ["", "Clear the earlier session marker", "Begin the session"]
    clear, begin = tasks["24"], tasks["20"]
    assert clear["task"]["script"] == "DeleteContext" and clear["scriptarguments"]["key"] == {"simple": "Guardian.Session,Guardian.Wait"}
    assert begin["task"]["script"] == gp.TURN and begin["scriptarguments"] == {
        "session_action": {"simple": "begin"}, "driver": {"simple": "${inputs.driver}"}, "resume": {"simple": "${inputs.resume}"}}
    assert tasks["22"]["nexttasks"] == {"started": ["26"], "#default#": ["25"]}
    assert tasks["26"]["nexttasks"] == {"loop": ["1"], "scheduled": ["23"], "#default#": ["25"]}
    assert tasks["25"]["task"]["name"] == "Ended - the Guardian session could not start" and tasks["25"]["nexttasks"] == {"#none#": ["2"]}
    assert tasks["1"]["task"]["playbookName"] == gp.TURN_PLAYBOOK and tasks["1"]["nexttasks"] == {"#none#": ["21"]}
    assert tasks["23"]["task"]["script"] == gp.TICK and tasks["23"]["nexttasks"] == {"#none#": ["21"]}
    assert tasks["21"]["scriptarguments"] == {"session_action": {"simple": "publish"}} and tasks["21"]["nexttasks"] == {"#none#": ["2"]}
    assert tasks["2"]["type"] == "title" and not tasks["2"].get("nexttasks")


def test_a_session_that_could_not_start_never_reaches_a_driver_or_the_publish_task():
    """The default branch of each of the two conditions on the begin task's answer ends on the "could not start" title, so only a session
    that started, with a known driver, gets to the loop, the tick or the publish task."""
    spec = _new(gp.SESSION_PLAYBOOK)
    tasks = spec["tasks"]
    for condition in ("22", "26"):
        assert tasks[condition]["nexttasks"]["#default#"] == ["25"]
    assert _walk(spec, "25") == ["25", "2"]
    only_through = {key: [k for k, t in tasks.items() if any(key in v for v in (t.get("nexttasks") or {}).values())] for key in ("1", "23", "21", "26")}
    assert only_through == {"1": ["26"], "23": ["26"], "21": ["1", "23"], "26": ["22"]}
    started = tasks["22"]["conditions"][0]["condition"][0][0]
    assert started["left"]["value"]["simple"] == "Guardian.Session.ok" and started["right"]["value"]["simple"] == "true"
    assert [c["condition"][0][0]["right"]["value"]["simple"] for c in tasks["26"]["conditions"]] == ["loop", "scheduled"]
    assert [c["condition"][0][0]["left"]["value"]["simple"] for c in tasks["26"]["conditions"]] == ["Guardian.Session.driver"] * 2


def test_begin_tolerates_errors_so_that_a_crash_ends_on_the_could_not_start_branch_and_every_script_task_of_a_pass_tolerates_errors():
    session = _new(gp.SESSION_PLAYBOOK)["tasks"]
    assert session["20"]["continueonerror"] is True and session["20"]["continueonerrortype"] == "continue"
    assert session["24"]["continueonerror"] is True
    for spec in (_new(gp.TURN_PLAYBOOK), _deprecated(gp.TURN_PLAYBOOK)):
        scripts = [t for t in spec["tasks"].values() if t["task"].get("script")]
        assert [t["task"]["name"] for t in scripts] == ["Run one Guardian model turn", "Check whether the wait is over"]
        # a failed task of a pass must not put the incident's playbook into an error state in the middle of a session
        assert all(t["continueonerror"] is True and t["continueonerrortype"] == "continue" for t in scripts), spec["name"]
        assert not [t for t in spec["tasks"].values() if (t.get("scriptarguments") or {}).get("session_action") == {"simple": "ping"}]


def test_the_loop_repeats_the_pass_playbook_and_never_reaches_its_maximum_because_the_script_is_given_the_same_number():
    spec = _new(gp.SESSION_PLAYBOOK)
    loop = spec["tasks"]["1"]
    assert loop["type"] == "playbook" and loop["continueonerror"] is False and loop["separatecontext"] is False
    assert loop["loop"]["max"] == gp.LOOP_MAX_PASSES == 500 and loop["loop"]["wait"] == gp.LOOP_PAUSE_SECONDS == 3
    assert loop["scriptarguments"]["loop_max"] == {"simple": str(loop["loop"]["max"])}
    assert set(loop["scriptarguments"]) == set(gp.SESSION_ARGS) | {"loop_max"}
    assert all(loop["scriptarguments"][name] == {"simple": "${inputs.%s}" % name} for name in gp.SESSION_ARGS)
    (group,) = loop["loop"]["builtincondition"]
    assert [(c["left"]["value"]["simple"], c["right"]["value"]["simple"]) for c in group] == [
        ("Guardian.Loop.status", "done"), ("Guardian.Loop.status", "stopped"), ("Guardian.Loop.status", "error"), (gp.CONTINUE_PATH, "false")]


def test_the_turn_playbook_runs_the_turn_checks_the_wait_and_parks_on_a_tagged_manual_task():
    spec = _new(gp.TURN_PLAYBOOK)
    tasks = spec["tasks"]
    assert sorted(tasks) == ["0", "1", "11", "12", "13", "14", "2"] and tasks["0"]["nexttasks"] == {"#none#": ["1"]}
    turn, check = tasks["1"], tasks["11"]
    assert turn["task"]["script"] == gp.TURN and turn["continueonerror"] is True
    assert turn["scriptarguments"] == dict({name: {"simple": "${inputs.%s}" % name} for name in gp.SESSION_ARGS},
                                           loop_max={"simple": "${inputs.loop_max}"})
    assert turn["nexttasks"] == {"#none#": ["11"]}
    assert check["scriptarguments"] == {"session_action": {"simple": "check"}} and check["continueonerror"] is True
    assert check["nexttasks"] == {"#none#": ["12"]}
    assert tasks["12"]["nexttasks"] == {"waiting": ["14"], "#default#": ["2"]}
    assert tasks["14"]["nexttasks"] == {"waiting": ["13"], "#default#": ["2"]}
    manual = tasks["13"]
    assert manual["task"]["name"] == "Wait for the approval or the analyst" and manual["type"] == "regular"
    assert manual["task"]["tags"] == [gp.WAIT_TAG] == ["guardian-wait"] and "script" not in manual["task"]
    assert manual["nexttasks"] == {"#none#": ["2"]}
    assert not [t for t in tasks.values() if t["task"].get("tags") and t is not manual]


def test_the_wait_task_is_reached_only_when_the_check_says_still_waiting_and_the_turn_ended_waiting():
    """Two conditions of one test each, so that no stale answer of an earlier pass parks a session that is not waiting."""
    tasks = _new(gp.TURN_PLAYBOOK)["tasks"]
    tests = [(tasks[k]["conditions"][0]["condition"][0][0]["left"]["value"]["simple"],
              tasks[k]["conditions"][0]["condition"][0][0]["right"]["value"]["simple"]) for k in ("12", "14")]
    assert tests == [("Guardian.Wait.resolved", "no"), ("Guardian.Loop.step.reason", "waiting")]
    for spec in [_new(n) for n in NEW_NAMES] + [_deprecated(n) for n in NEW_NAMES]:
        for task in spec["tasks"].values():
            for branch in task.get("conditions") or []:
                assert len(branch["condition"]) == 1 and len(branch["condition"][0]) == 1, (spec["name"], task["task"]["name"])
    paths = [k for k, t in tasks.items() if "13" in sum((t.get("nexttasks") or {}).values(), [])]
    assert paths == ["14"]


def test_the_session_and_pass_playbooks_have_no_input_defaults():
    for spec in (_new(gp.SESSION_PLAYBOOK), _new(gp.TURN_PLAYBOOK), _deprecated(gp.SESSION_PLAYBOOK), _deprecated(gp.TURN_PLAYBOOK)):
        assert all(item["value"] == {} for item in spec["inputs"]), spec["name"]
    assert [i["key"] for i in _new(gp.SESSION_PLAYBOOK)["inputs"]] == list(gp.INPUT_ORDER) + ["driver", "resume"]
    assert [i["key"] for i in _new(gp.TURN_PLAYBOOK)["inputs"]] == list(gp.INPUT_ORDER) + ["loop_max"]
    assert set(gp.INPUT_ORDER) == set(gp.SESSION_ARGS)


def _follow_path(spec, follow):
    """The keys of the tasks reached from the start, taking ``follow(task)`` (one next task key) at each step."""
    order, key = [], spec["starttaskid"]
    while key is not None and key not in order:
        order.append(key)
        key = follow(spec["tasks"][key])
    return order


def _main_path(task):
    """The way a run goes when every check passes: the first branch of a task, `proceed`, `done` or the only next task."""
    links = task.get("nexttasks") or {}
    for label in ("proceed", "done", "#none#"):
        if label in links:
            return links[label][0]
    return links["#default#"][0] if "#default#" in links and not {"nomodel"} & set(links) else (links.get("#default#") or [None])[0]


INVESTIGATE_STAGES = [
    ("regular", "GuardianKillSwitchCheck"), ("condition", None), ("regular", "GuardianJobGuardCheck"), ("condition", None),
    ("regular", "GuardianIncidentRoute"), ("condition", None), ("regular", "GuardianModelChoice"), ("regular", "GuardianModelProfileCheck"),
    ("regular", "GuardianIncidentEvidence"), ("regular", "GuardianPromptBuilder"), ("regular", "GuardianToolCatalogBuilder"),
    ("regular", "DeleteContext"), ("regular", "GuardianSkillRead"), ("playbook", gp.SESSION_PLAYBOOK), ("condition", None),
    ("regular", "GuardianRunCapture"), ("regular", "GuardianIncidentSummary"), ("regular", "GuardianReportBuild"), ("title", None)]


def _investigate_path(spec):
    """The run of a hand-run investigation that goes well: the route says a model session is needed, and the session ends done."""
    def follow(task):
        links = task.get("nexttasks") or {}
        if "nomodel" in links:
            return links["#default#"][0]
        return _main_path(task)
    return _follow_path(spec, follow)[1:]


def test_the_investigate_playbook_runs_the_stages_of_the_triage_parents_investigation_half_in_order():
    spec = _new(gp.INVESTIGATE_PLAYBOOK)
    tasks = spec["tasks"]
    path = _investigate_path(spec)
    assert [(tasks[k]["type"], (tasks[k]["task"].get("script") or tasks[k]["task"].get("playbookName")) if tasks[k]["type"] != "condition" else None)
            for k in path] == INVESTIGATE_STAGES
    assert tasks[path[-1]]["task"]["name"] == "Done"
    # no triage step and no severity write
    scripts = {t["task"].get("script") for t in tasks.values()}
    assert not scripts & {"GuardianTriageResult", "GuardianTriageApply", "GuardianIncidentDuplicateCheck"}
    assert all(t["task"].get("playbookName") in (None, gp.SESSION_PLAYBOOK) for t in tasks.values())


def test_the_investigate_playbook_checks_the_status_of_the_session_before_the_capture_and_ends_on_a_title_otherwise():
    spec = _new(gp.INVESTIGATE_PLAYBOOK)
    tasks = spec["tasks"]
    (session_key,) = [k for k, t in tasks.items() if t["type"] == "playbook"]
    (check_key,) = tasks[session_key]["nexttasks"]["#none#"]
    check = tasks[check_key]
    assert check["type"] == "condition" and check["task"]["name"] == "Did the session finish?"
    assert check["conditions"][0]["condition"][0][0]["left"]["value"]["simple"] == "Guardian.Loop.status"
    assert tasks[check["nexttasks"]["done"][0]]["task"]["script"] == "GuardianRunCapture"
    assert tasks[check["nexttasks"]["#default#"][0]]["task"]["name"] == "Ended - the session did not finish"
    # nothing after the session runs without passing the check
    assert set(_reachable_skipping(spec, check_key)) & {k for k, t in tasks.items() if t["task"].get("script") in (
        "GuardianRunCapture", "GuardianIncidentSummary", "GuardianReportBuild")} == set()


def _reachable_skipping(spec, removed):
    seen, stack = set(), [spec["starttaskid"]]
    while stack:
        current = stack.pop()
        if current in seen or current == removed:
            continue
        seen.add(current)
        stack.extend(t for targets in (spec["tasks"][current].get("nexttasks") or {}).values() for t in targets)
    return seen


def test_the_investigate_playbook_is_made_of_copies_of_the_parents_own_tasks_so_that_they_cannot_drift():
    spec, parent, other = _new(gp.INVESTIGATE_PLAYBOOK)["tasks"], _starter(gp.MAIN)["tasks"], _starter("GuardianTriageOther")["tasks"]
    copies = {"1": (parent, "1"), "2": (parent, "2"), "3": (parent, "3"), "4": (parent, "4"), "5": (parent, "5"), "6": (parent, "6"),
              "7": (parent, "7"), "38": (parent, "38"), "39": (parent, "39"), "42": (parent, "42"), "40": (parent, "40"),
              "41": (parent, "41"), "13": (other, "3"), "12": (other, "4"), "14": (other, "5"), "17": (other, "6"),
              "36": (parent, "36"), "47": (parent, "47"), "31": (parent, "31"), "32": (parent, "32"), "33": (parent, "33")}
    texts = gp.INVESTIGATE_TASK_TEXTS
    for key, (source_playbook, source_key) in copies.items():
        mine, original = spec[key], source_playbook[source_key]
        assert mine["type"] == original["type"] and mine["task"].get("script") == original["task"].get("script"), key
        assert mine["task"].get("playbookName") == original["task"].get("playbookName"), key
        assert mine.get("conditions") == original.get("conditions"), key
        assert mine.get("continueonerror") == original.get("continueonerror") and mine.get("continueonerrortype") == original.get("continueonerrortype"), key
        if key == "13":
            assert mine["scriptarguments"]["key"] == {"simple": "Guardian.Loop,Guardian.Step"}
            assert {k: v for k, v in mine["scriptarguments"].items() if k != "key"} == {k: v for k, v in original["scriptarguments"].items() if k != "key"}
        else:
            assert mine.get("scriptarguments") == original.get("scriptarguments"), key
        assert (mine["task"]["description"] == original["task"]["description"]) == (key not in texts), key
    # the session task is the one that investigates on the route's skill, with the prompt of this playbook
    session = spec["14"]["scriptarguments"]
    assert session["skill"] == {"simple": "${Guardian.Route.skill}"} and session["use_prebuilt"] == {"simple": "true"}
    assert session["prompt"] == {"simple": "${inputs.prompt}"} and session["scope_to_incident"] == {"simple": "true"}
    assert set(session) <= set(gp.SESSION_CALL_ARGS)


def test_every_task_of_the_investigate_playbook_but_the_two_safety_checks_continues_on_error_as_in_the_parent():
    spec = _new(gp.INVESTIGATE_PLAYBOOK)["tasks"]
    safety = {"1", "3"}
    assert spec["1"]["task"]["script"] == "GuardianKillSwitchCheck" and spec["3"]["task"]["script"] == "GuardianJobGuardCheck"
    for key, task in spec.items():
        if task["type"] in ("regular", "playbook") and key not in safety:
            assert task["continueonerror"] is True and task["continueonerrortype"] == "continue", key
    for key in safety:  # a check that fails ends in the Halted task: the condition after it only lets "true" through
        assert spec[key]["continueonerror"] is True and spec[spec[key]["nexttasks"]["#none#"][0]]["nexttasks"]["#default#"]


def test_the_investigate_playbook_has_ids_of_its_own_and_its_inputs_come_from_the_originals():
    spec = _new(gp.INVESTIGATE_PLAYBOOK)
    assert all(t["taskid"] == t["task"]["id"] == gp.task_id(gp.INVESTIGATE_PLAYBOOK, k) for k, t in spec["tasks"].items())
    others = {t["taskid"] for name in (gp.MAIN, "GuardianTriageOther") for t in _starter(name)["tasks"].values()}
    assert not {t["taskid"] for t in spec["tasks"].values()} & others
    inputs = {k: (v or {}).get("simple") for k, v in _inputs(spec).items()}
    evaluation = {k: (v or {}).get("simple") for k, v in _inputs(_starter("GuardianEvalInvestigate")).items()}
    parent = {k: (v or {}).get("simple") for k, v in _inputs(_starter(gp.MAIN)).items()}
    assert sorted(inputs) == ["apply_changes", "investigate_max_ticks", "max_ticks", "prompt"]
    assert inputs["prompt"] == evaluation["prompt"] and inputs["apply_changes"] == parent["apply_changes"]
    assert (inputs["investigate_max_ticks"] or "") == (parent["investigate_max_ticks"] or "")
    declared = {i["key"] for i in spec["inputs"]}
    used = set(re.findall(r"inputs\.([a-z_]+)", json.dumps(spec["tasks"])))
    assert used <= declared, used - declared


def test_the_deprecated_copy_of_the_investigate_playbook_keeps_the_tasks_it_had():
    old = _deprecated(gp.INVESTIGATE_PLAYBOOK)
    assert sorted(old["tasks"], key=int) == ["0", "1", "2", "3", "4", "5", "6", "90", "91"]
    assert old["tasks"]["3"]["scriptarguments"]["key"] == {"simple": "Guardian.Loop,Guardian.Step"}
    assert old["tasks"]["4"]["scriptarguments"] == {name: {"simple": "${inputs.%s}" % name} for name in gp.SESSION_ARGS}
    assert old["tasks"]["5"]["nexttasks"] == {"done": ["6"], "#default#": ["91"]} and old["tasks"]["6"]["task"]["name"] == "Done"
    assert old["description"] == gp.deprecated_description(gp.INVESTIGATE_PLAYBOOK, gp.INVESTIGATE_BASIC_DESCRIPTION)
    assert "end to end" not in old["description"]


def test_the_resume_playbook_has_the_kill_switch_check_clears_nothing_and_continues_the_stored_session():
    spec = _new(RESUME)
    tasks = spec["tasks"]
    loop = _starter("GuardianAgentLoop")["tasks"]
    check, condition, halted = tasks["1"], tasks["2"], tasks["90"]
    assert check["task"]["script"] == "GuardianKillSwitchCheck" and condition["conditions"] == loop["2"]["conditions"]
    assert halted["task"]["name"] == loop["90"]["task"]["name"] and condition["nexttasks"] == {"proceed": ["4"], "#default#": ["90"]}
    # nothing deletes the stored session, and the only task that runs a script is the kill switch check
    assert [t["task"]["script"] for t in tasks.values() if t["task"].get("script")] == ["GuardianKillSwitchCheck"]
    assert "DeleteContext" not in yaml.safe_dump(spec)
    session = tasks["4"]
    assert session["task"]["playbookName"] == gp.SESSION_PLAYBOOK and session["scriptarguments"] == {
        "prompt": {"simple": "(continue the stored session)"}, "scope_to_incident": {"simple": "true"}, "resume": {"simple": "only"}}
    assert tasks["5"]["nexttasks"] == {"done": ["6"], "#default#": ["91"]} and tasks["6"]["task"]["name"] == "Done"
    # nothing continued (no stored session, a finished one with no message, an unreadable one) is not "Done": its own end
    assert session["nexttasks"] == {"#none#": ["7"]} and tasks["7"]["nexttasks"] == {"continued": ["5"], "#default#": ["92"]}
    assert tasks["7"]["conditions"][0]["condition"][0][0]["left"]["value"]["simple"] == "Guardian.Session.ok"
    assert tasks["92"]["task"]["name"] == "Ended - nothing was continued" and not tasks["92"].get("nexttasks")
    assert "Ended - nothing was continued" in spec["description"]
    assert spec["inputs"] == [] and "setPlaybook" in spec["description"] and "clears nothing" in spec["description"]
    assert "resume=only" in spec["description"] and "never starts a new session" in spec["description"]
    # every other playbook that continues a session passes resume=true (what GuardianAgentLoop does)
    assert _starter("GuardianAgentLoop")["tasks"]["8"]["scriptarguments"]["resume"] == {"simple": "true"}


def test_the_resume_playbook_has_no_deprecated_copy_and_its_arguments_are_ones_the_session_takes():
    assert gp.deprecated_name(RESUME) not in DEPRECATED_NAMES and RESUME not in gp.DEPRECATED_FILES
    assert set(_new(RESUME)["tasks"]["4"]["scriptarguments"]) <= set(gp.SESSION_CALL_ARGS)


def test_the_layout_puts_the_first_branch_in_the_column_and_every_other_branch_400_px_to_the_right():
    def at(spec, key):
        return json.loads(spec["tasks"][key]["view"])["position"]

    session = _new(gp.SESSION_PLAYBOOK)
    assert at(session, "1")["x"] == at(session, "26")["x"] == 450 and at(session, "23")["x"] == 850 and at(session, "25")["x"] == 1250
    assert at(session, "23")["y"] == at(session, "1")["y"]
    turn = _new(gp.TURN_PLAYBOOK)
    assert {at(turn, k)["x"] for k in turn["tasks"]} == {450}
    for name in NEW_NAMES:
        for spec in (_new(name), _deprecated(name)):
            places = [tuple(json.loads(t["view"])["position"].values()) for t in spec["tasks"].values()]
            assert len(places) == len(set(places)), spec["name"]
            dims = json.loads(spec["view"])["paper"]["dimensions"]
            assert all(dims["x"] <= x <= dims["x"] + dims["width"] and dims["y"] <= y <= dims["y"] + dims["height"] for x, y in places)


# -- the deprecated copies ----------------------------------------------------------------------------------------------------

def test_a_deprecated_copy_of_a_new_playbook_is_the_new_playbook_under_the_old_name_and_calls_the_new_ones():
    for name in NEW_NAMES:
        new, old = _new(name), _deprecated(name)
        assert old["description"].startswith(gp.DEPRECATED % name) and old["description"].startswith("Deprecated: kept for one release so that")
        if name == gp.INVESTIGATE_PLAYBOOK:  # the first release's tasks: see test_the_deprecated_copy_of_the_investigate_playbook_keeps_the_tasks_it_had
            continue
        assert new["description"] == old["description"].split("\n\n", 1)[1]
        assert list(old["tasks"]) == list(new["tasks"]) and not set(_task_ids(old)) & set(_task_ids(new))
        for key, task in new["tasks"].items():
            copied = old["tasks"][key]
            assert copied == dict(task, taskid=copied["taskid"], task=dict(task["task"], id=copied["task"]["id"])), (name, key)
            assert copied["taskid"] == gp.task_id(gp.deprecated_name(name), key)
        assert {k: v for k, v in old.items() if k not in ("id", "name", "description", "tasks")} == \
            {k: v for k, v in new.items() if k not in ("id", "name", "description", "tasks")}
    old_session = _deprecated(gp.SESSION_PLAYBOOK)
    assert old_session["tasks"]["1"]["task"]["playbookName"] == gp.TURN_PLAYBOOK
    called = [t["task"]["playbookName"] for t in _deprecated(gp.INVESTIGATE_PLAYBOOK)["tasks"].values() if t["type"] == "playbook"]
    assert called == [gp.SESSION_PLAYBOOK]


def test_a_copy_of_a_starter_equals_the_converted_starter_except_its_names_ids_and_description():
    for name in COPIED:
        original, new = _starter(name), _copy(name)
        assert list(new["tasks"]) == list(original["tasks"]) and len(_session_calls(new)) == 1 and not _tick_tasks(new)
        assert not set(_task_ids(new)) & set(_task_ids(original))
        assert new["description"].startswith("Deprecated: kept for one release so that incident types pointing at it keep working. Use '%s'." % name)
        assert new["description"].split("\n\n", 1)[1].strip() == original["description"].strip()
        for ident, task in original["tasks"].items():
            copied = new["tasks"][ident]
            assert copied["taskid"] == copied["task"]["id"] == gp.task_id(gp.deprecated_name(name), task["taskid"])
            if name == gp.MAIN and (task.get("task") or {}).get("playbookName") in gp.TYPES:
                assert copied["task"]["playbookName"] == task["task"]["playbookName"] + gp.SUFFIX
                continue
            assert copied == dict(task, taskid=copied["taskid"], task=dict(task["task"], id=copied["task"]["id"])), (name, ident)
        assert new["inputs"] == original["inputs"] and new["outputs"] == original["outputs"] and new["view"] == original["view"]


def test_the_copies_of_the_starters_call_the_new_session_playbook_and_the_main_copy_calls_the_type_copies():
    for name in COPIED:
        (call,) = _session_calls(_copy(name))
        assert call["task"]["playbookName"] == gp.SESSION_PLAYBOOK
    spec = _copy(gp.MAIN)
    called = sorted(t["task"]["playbookName"] for t in spec["tasks"].values() if t["type"] == "playbook")
    assert called == sorted([gp.SESSION_PLAYBOOK] + [t + gp.SUFFIX for t in gp.TYPES])


# -- the conversion of the starters -------------------------------------------------------------------------------------------

def test_every_starter_calls_the_session_playbook_in_the_place_of_its_tick_task_with_the_same_arguments():
    arguments = {
        gp.MAIN: {"prompt": "${inputs.prompt}", "skill": "xsoar_triage", "use_prebuilt": "true", "scope_to_incident": "true",
                  "assessment_mode": "triage", "max_ticks": "${inputs.triage_max_ticks}"},
        # the one starter that a re-run continues (it has no clear task): the session is resumed, not begun again
        "GuardianAgentLoop": {"prompt": "${inputs.prompt}", "skill": "${inputs.skill}", "use_prebuilt": "true", "resume": "true"},
        "GuardianEvalInvestigate": {"prompt": "${inputs.prompt}", "skill": "${inputs.skill}", "use_prebuilt": "true"},
    }
    for name in gp.STARTERS:
        (call,) = _session_calls(_starter(name))
        assert not _tick_tasks(_starter(name)) and call["type"] == "playbook" and call["separatecontext"] is False
        assert "script" not in call["task"] and call["task"]["iscommand"] is False
        passed = {k: v["simple"] for k, v in call["scriptarguments"].items()}
        assert "driver" not in passed
        assert ("resume" in passed) == (name == "GuardianAgentLoop"), name
        if name in arguments:
            assert passed == arguments[name], name
        elif name != gp.MAIN:
            assert passed.pop("continue_run_totals") == "true" and passed.pop("use_prebuilt") == "true" and passed["prompt"] == "${inputs.prompt}"


def test_a_starter_is_converted_in_place_by_changing_three_lines_and_a_second_run_changes_nothing(root):
    directory = root / "Packs" / "Guardian" / "Playbooks"
    path = directory / "playbook-GuardianTriageOther.yml"
    converted = path.read_text()
    old = _unconvert(converted)
    path.write_text(old)
    assert len(_tick_tasks(yaml.safe_load(old))) == 1
    assert gp.main(["--check"], root) == 1
    assert gp.main([], root) == 0
    assert path.read_text() == converted
    assert gp.main(["--check"], root) == 0
    before = {p.name: p.read_text() for p in directory.glob("playbook-*.yml")}
    assert gp.main([], root) == 0
    assert {p.name: p.read_text() for p in directory.glob("playbook-*.yml")} == before
    changed = [(a, b) for a, b in zip(old.split("\n"), converted.split("\n")) if a != b]
    assert len(changed) == 3 and len(old.split("\n")) == len(converted.split("\n"))


def test_a_task_added_by_hand_to_a_converted_starter_survives_and_reaches_the_copy(root):
    directory = root / "Packs" / "Guardian" / "Playbooks"
    path = directory / "playbook-GuardianTriageOther.yml"
    spec = _load(path)
    spec["tasks"]["70"] = {"id": "70", "taskid": "0f9ccaa2-8f9c-4f0a-9d83-2f7e3f2fdb11", "type": "title",
                           "task": {"id": "0f9ccaa2-8f9c-4f0a-9d83-2f7e3f2fdb11", "version": -1, "name": "Added by hand", "type": "title",
                                    "iscommand": False, "brand": ""}, "separatecontext": False,
                           "view": '{"position": {"x": 1, "y": 2}}'}
    path.write_text(yaml.dump(spec, sort_keys=False))
    assert [p.name for p in gp.stale_files(root)] == ["playbook-GuardianTriageOtherNoScheduling.yml"]
    assert gp.main([], root) == 0 and gp.main(["--check"], root) == 0
    assert "70" in _load(path)["tasks"] and "70" in _load(directory / "playbook-GuardianTriageOtherNoScheduling.yml")["tasks"]


def test_check_notices_a_changed_starter_and_a_hand_edited_generated_playbook(root, capsys):
    assert gp.main(["--check"], root) == 0
    original = root / "Packs" / "Guardian" / "Playbooks" / "playbook-GuardianTriageOther.yml"
    spec = _load(original)
    spec["description"] = str(spec["description"]) + " More."
    original.write_text(yaml.dump(spec, sort_keys=False))
    assert [p.name for p in gp.stale_files(root)] == ["playbook-GuardianTriageOtherNoScheduling.yml"]
    assert gp.main([], root) == 0 and gp.main(["--check"], root) == 0
    generated = root / "Packs" / "Guardian" / "Playbooks" / gp.NEW_FILES[gp.SESSION_PLAYBOOK]
    assert "wait: 3" in generated.read_text()
    generated.write_text(generated.read_text().replace("wait: 3", "wait: 1"))
    assert gp.main(["--check"], root) == 1 and gp.NEW_FILES[gp.SESSION_PLAYBOOK] in capsys.readouterr().out


def test_a_starter_that_neither_has_a_tick_task_nor_calls_the_session_playbook_is_refused(root):
    original = root / "Packs" / "Guardian" / "Playbooks" / "playbook-GuardianTriagePhishing.yml"
    spec = _load(original)
    (call,) = _session_calls(spec)
    call["task"]["playbookName"] = "Something"
    original.write_text(yaml.dump(spec, sort_keys=False))
    with pytest.raises(SystemExit, match="GuardianReasoningTick"):
        gp.expected_files(root)


def test_a_task_with_an_argument_the_session_does_not_take_is_refused_whether_it_runs_the_tick_or_the_session(root):
    path = root / "Packs" / "Guardian" / "Playbooks" / "playbook-GuardianTriageOther.yml"
    spec = _load(path)
    _session_calls(spec)[0]["scriptarguments"]["new_argument"] = {"simple": "x"}
    path.write_text(yaml.dump(spec, sort_keys=False))
    with pytest.raises(SystemExit, match="new_argument"):
        gp.expected_files(root)
    ticked = _load(REAL_PLAYBOOKS / "playbook-GuardianTriageOther.yml")
    (task,) = _session_calls(ticked)
    task["scriptarguments"]["new_argument"] = {"simple": "x"}
    task["task"].pop("playbookName")
    task["task"]["script"] = gp.TICK
    with pytest.raises(SystemExit, match="new_argument"):
        gp.convert(ticked, "GuardianTriageOther")


def test_convert_leaves_a_converted_playbook_as_it_is_and_accepts_it_for_a_copy_but_refuses_a_playbook_without_a_session_call():
    original = _starter("GuardianTriageOther")
    assert gp.convert(original, "GuardianTriageOther") == original
    renamed = gp.convert(original, "GuardianTriageOther", rename=True)
    assert renamed["name"] == renamed["id"] == "GuardianTriageOther (no scheduling)"
    assert renamed == _copy("GuardianTriageOther")
    plain = _starter("GuardianHousekeeping")
    with pytest.raises(SystemExit):
        gp.convert(plain, "GuardianHousekeeping")
    with pytest.raises(SystemExit):
        gp.convert(plain, "GuardianHousekeeping", rename=True)


def test_the_text_conversion_and_the_data_conversion_of_a_tick_task_agree():
    for name in gp.STARTERS:
        text = (REAL_PLAYBOOKS / f"playbook-{name}.yml").read_text()
        ticked = _unconvert(text)
        assert yaml.safe_load(gp.convert_text(ticked, name)) == gp.convert(yaml.safe_load(ticked), name)
        assert gp.convert_text(ticked, name) == text and gp.convert_text(text, name) == text


# -- every argument of the tick reaches the script ----------------------------------------------------------------------------

def test_every_tick_argument_is_forwarded_through_the_whole_chain():
    """starter -> Guardian Session -> Guardian Session Turn -> GuardianReasoningTurn, and Guardian Session -> GuardianReasoningTick."""
    wanted = {name: {"simple": "${inputs.%s}" % name} for name in gp.SESSION_ARGS}
    assert set(gp.SESSION_ARGS) == {"prompt", "skill", "scope_to_incident", "use_prebuilt", "assessment_mode", "max_ticks",
                                    "continue_run_totals"}
    declared = lambda script: {a["name"] for a in _load(PACK_DIR / "Scripts" / script / f"{script}.yml")["args"]}
    assert set(gp.SESSION_ARGS) <= declared(gp.TICK) and set(gp.SESSION_ARGS) | {"session_action", "driver", "resume", "loop_max"} <= declared(gp.TURN)
    for name in gp.STARTERS:
        (call,) = _session_calls(_starter(name))
        assert set(call["scriptarguments"]) <= set(gp.SESSION_CALL_ARGS), name
    session = _new(gp.SESSION_PLAYBOOK)
    assert {item["key"] for item in session["inputs"]} == set(gp.SESSION_ARGS) | {"driver", "resume"}
    assert {k: v for k, v in session["tasks"]["1"]["scriptarguments"].items() if k != "loop_max"} == wanted
    assert session["tasks"]["23"]["scriptarguments"] == wanted
    turn_pb = _new(gp.TURN_PLAYBOOK)
    assert {item["key"] for item in turn_pb["inputs"]} == set(gp.SESSION_ARGS) | {"loop_max"}
    assert {k: v for k, v in turn_pb["tasks"]["1"]["scriptarguments"].items() if k != "loop_max"} == wanted
    assert _deprecated(gp.INVESTIGATE_PLAYBOOK)["tasks"]["4"]["scriptarguments"] == wanted  # the first release's session task
    investigate = _new(gp.INVESTIGATE_PLAYBOOK)
    assert set(investigate["tasks"]["14"]["scriptarguments"]) == set(gp.SESSION_ARGS)  # the hand-run investigation passes them all
    for spec in (session, turn_pb):
        for task in spec["tasks"].values():
            script = task["task"].get("script")
            if script in (gp.TURN, gp.TICK):
                assert set(task["scriptarguments"]) <= declared(script), (spec["name"], task["task"]["name"])
