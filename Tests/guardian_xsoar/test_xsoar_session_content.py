"""Content checks for the session playbooks of the XSOAR 6 edition: which playbook may run the tick, how every starter reaches
`Guardian Session`, and where a playbook goes after the session depending on how the session ended."""
import json
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
PACK = ROOT / "Packs" / "Guardian"
PLAYBOOKS = PACK / "Playbooks"
LISTS = PACK / "Lists"
SESSION = "Guardian Session"
TURN = "Guardian Session Turn"
INVESTIGATE = "Guardian Investigate This Incident"
PARENT = "GuardianTriageAndInvestigateIncident"
TYPES = ["GuardianTriageDataExposure", "GuardianTriageEndpointThreat", "GuardianTriageIdentityThreat", "GuardianTriageNetworkThreat",
         "GuardianTriageOther", "GuardianTriagePhishing", "GuardianTriageVulnerability"]
STARTERS = [PARENT] + TYPES + ["GuardianAgentLoop", "GuardianEvalInvestigate"]


def _playbook(name):
    return yaml.safe_load((PLAYBOOKS / "playbook-{}.yml".format(name)).read_text())


def _all():
    return {path.name: yaml.safe_load(path.read_text()) for path in sorted(PLAYBOOKS.glob("playbook-*.yml"))}


def _session_tasks(doc):
    return [(k, t) for k, t in doc["tasks"].items() if t["type"] == "playbook" and t["task"].get("playbookName") == SESSION]


def _only_session(doc):
    (key, task), = _session_tasks(doc)
    return key, task


def _named(doc, name):
    (key, task), = [(k, t) for k, t in doc["tasks"].items() if t["task"]["name"] == name]
    return key, task


def _status_check(doc, task):
    """The condition the session task leads to: the status it tests, and where each branch goes."""
    (target,) = task["nexttasks"]["#none#"]
    condition = doc["tasks"][target]
    assert condition["type"] == "condition"
    (branch,) = condition["conditions"]
    (group,) = branch["condition"]
    (test,) = group
    assert test["operator"] == "isEqualString" and test["left"] == {"value": {"simple": "Guardian.Loop.status"}, "iscontext": True}
    return target, branch["label"], test["right"]["value"]["simple"], condition["nexttasks"]


def test_no_playbook_runs_the_tick_except_guardian_session_and_its_deprecated_copy():
    """The scheduled driver is chosen inside `Guardian Session`; `Guardian Session (no scheduling)` is that playbook under its old name."""
    runs = sorted(doc["name"] for doc in _all().values() if any(t["task"].get("script") == "GuardianReasoningTick" for t in doc["tasks"].values()))
    assert runs == [SESSION, SESSION + " (no scheduling)"]


def test_every_starter_and_every_copy_has_exactly_one_session_task_and_the_session_playbooks_have_none():
    for name in STARTERS + [n + "NoScheduling" for n in [PARENT] + TYPES] + ["GuardianInvestigateThisIncident",
                                                                           "GuardianInvestigateThisIncidentNoScheduling"]:
        assert len(_session_tasks(_playbook(name))) == 1, name
    for name in ("GuardianSession", "GuardianSessionNoScheduling", "GuardianSessionTurn", "GuardianSessionTurnNoScheduling"):
        assert not _session_tasks(_playbook(name)), name
    called = [t for doc in _all().values() for t in doc["tasks"].values() if t["type"] == "playbook" and t["task"].get("playbookName") == TURN]
    assert len(called) == 2  # Guardian Session, and its deprecated copy


def test_every_session_task_is_a_sub_playbook_task_that_keeps_the_context_of_its_parent():
    for doc in _all().values():
        for _key, task in _session_tasks(doc):
            assert task["separatecontext"] is False and "script" not in task["task"] and task["task"]["type"] == "playbook", doc["name"]


def test_the_session_playbook_names_both_drivers_and_the_setting_ships_the_loop():
    settings = json.loads(json.loads((LISTS / "list-guardian_settings.json").read_text())["data"])
    assert settings["session_driver"] == "loop"
    comment = settings["_comment_session_driver"]
    for phrase in ("loop", "scheduled", "Guardian Session Turn", "driver", "450"):
        assert phrase in comment, phrase
    xsiam = json.loads(json.loads((ROOT / "Packs" / "GuardianXSIAM" / "Lists" / "list-guardian_settings.json").read_text())["data"])
    assert "session_driver" not in xsiam


# -- the status checks after the session ------------------------------------------------------------------------------------

def test_a_type_playbook_runs_the_run_capture_only_for_a_session_that_ended_done():
    for name in TYPES:
        doc = _playbook(name)
        key, session = _only_session(doc)
        check, label, value, branches = _status_check(doc, session)
        assert (label, value) == ("done", "done") and set(branches) == {"done", "#default#"}, name
        (capture,) = branches["done"]
        assert doc["tasks"][capture]["task"]["script"] == "GuardianRunCapture"
        (otherwise,) = branches["#default#"]
        assert doc["tasks"][otherwise]["type"] == "title" and doc["tasks"][otherwise]["task"]["name"] == "Done"
        assert doc["tasks"][capture]["nexttasks"]["#none#"] == [otherwise]


def test_the_triage_parent_ends_on_a_stopped_triage_session_and_falls_back_on_an_error():
    doc = _playbook(PARENT)
    _key, session = _only_session(doc)
    assert session["task"]["name"] == "Run the triage session"
    check, label, value, branches = _status_check(doc, session)
    assert (label, value) == ("stopped", "stopped") and set(branches) == {"stopped", "#default#"}
    (stopped,) = branches["stopped"]
    assert doc["tasks"][stopped]["type"] == "title" and doc["tasks"][stopped]["task"]["name"] == "Ended - the triage session was stopped"
    assert not doc["tasks"][stopped].get("nexttasks")
    (validate,) = branches["#default#"]
    assert doc["tasks"][validate]["task"]["script"] == "GuardianTriageResult"


def test_the_triage_parent_goes_on_to_the_conclusion_only_when_the_investigation_session_ended_done():
    doc = _playbook(PARENT)
    branches = [t for t in doc["tasks"].values() if t["type"] == "playbook" and t["task"]["playbookName"] in TYPES]
    assert len(branches) == 7
    targets = {t["nexttasks"]["#none#"][0] for t in branches}
    assert len(targets) == 1
    check = doc["tasks"][targets.pop()]
    assert check["task"]["name"] == "Did the investigation finish?" and check["type"] == "condition"
    (branch,) = check["conditions"]
    assert branch["label"] == "done" and branch["condition"][0][0]["right"]["value"]["simple"] == "done"
    assert branch["condition"][0][0]["left"]["value"]["simple"] == "Guardian.Loop.status"
    assert doc["tasks"][check["nexttasks"]["done"][0]]["task"]["name"] == "Write the investigation conclusion"
    other = doc["tasks"][check["nexttasks"]["#default#"][0]]
    assert other["type"] == "title" and other["task"]["name"] == "Ended - the investigation did not finish" and not other.get("nexttasks")


def test_the_agent_loop_builds_the_report_only_for_a_session_that_ended_done_and_the_eval_playbook_has_no_check():
    doc = _playbook("GuardianAgentLoop")
    _key, session = _only_session(doc)
    check, label, value, branches = _status_check(doc, session)
    assert (label, value) == ("done", "done")
    assert doc["tasks"][branches["done"][0]]["task"]["script"] == "GuardianReportBuild"
    other = doc["tasks"][branches["#default#"][0]]
    assert other["type"] == "title" and other["task"]["name"] == "Ended - the session did not finish"
    evaluation = _playbook("GuardianEvalInvestigate")
    _key, session = _only_session(evaluation)
    assert [evaluation["tasks"][t]["task"]["name"] for t in session["nexttasks"]["#none#"]] == ["Done"]


def test_the_generated_investigate_playbook_checks_the_status_and_ends_on_a_title_otherwise():
    doc = _playbook("GuardianInvestigateThisIncident")
    _key, session = _only_session(doc)
    check, label, value, branches = _status_check(doc, session)
    assert (label, value) == ("done", "done")
    assert doc["tasks"][branches["done"][0]]["task"]["name"] == "Done"
    assert doc["tasks"][branches["#default#"][0]]["task"]["name"] == "Ended - the session did not finish"


def _reachable_without(doc, removed):
    seen, stack = set(), [str(doc["starttaskid"])]
    while stack:
        current = stack.pop()
        if current in seen or current == removed:
            continue
        seen.add(current)
        stack.extend(t for targets in (doc["tasks"][current].get("nexttasks") or {}).values() for t in targets)
    return seen


def test_the_triage_playbooks_clear_the_loop_state_before_their_session_so_that_the_status_check_never_reads_an_old_session():
    """A session that cannot start leaves Guardian.Loop as it is. Every way to the session task goes through a task that deletes
    Guardian.Loop, so the check after it then finds no status and takes its other branch."""
    for name in [PARENT] + TYPES:
        doc = _playbook(name)
        key, _task = _only_session(doc)
        clears = [k for k, t in doc["tasks"].items() if t["task"].get("script") == "DeleteContext"
                  and "Guardian.Loop" in str(t["scriptarguments"]["key"]["simple"]).split(",")]
        assert len(clears) == 1, name
        assert key not in _reachable_without(doc, clears[0]), name


def test_the_agent_loop_does_not_clear_the_loop_state_so_that_a_second_run_continues_the_earlier_session():
    doc = _playbook("GuardianAgentLoop")
    assert not [t for t in doc["tasks"].values() if t["task"].get("script") == "DeleteContext"]


def test_the_generated_investigate_playbook_clears_the_loop_state_before_the_session():
    doc = _playbook("GuardianInvestigateThisIncident")
    key, _task = _only_session(doc)
    (clear,) = [k for k, t in doc["tasks"].items() if t["task"].get("script") == "DeleteContext"]
    assert doc["tasks"][clear]["scriptarguments"]["key"]["simple"] == "Guardian.Loop,Guardian.Step" and key not in _reachable_without(doc, clear)


def test_the_resume_playbook_continues_the_stored_session_so_it_clears_nothing_and_passes_resume():
    """A person cannot give `!setPlaybook` an input, so this playbook is how a stopped or failed session is continued by hand. A task
    that deleted Guardian.Loop (or the session's List) before the session would turn the continuation into a new session."""
    doc = _playbook("GuardianResumeSession")
    assert doc["name"] == "Guardian Resume Session" and doc["id"] == doc["name"] and doc["inputs"] == []
    assert not [t for t in doc["tasks"].values() if t["task"].get("script") in ("DeleteContext", "deleteContext")]
    assert "Guardian.Loop" not in json.dumps([t.get("scriptarguments") for t in doc["tasks"].values()])
    key, session = _only_session(doc)
    arguments = {name: value["simple"] for name, value in session["scriptarguments"].items()}
    assert arguments == {"prompt": "(continue the stored session)", "scope_to_incident": "true", "resume": "only"}
    check, label, value, branches = _status_check(doc, session)
    assert (label, value) == ("done", "done") and doc["tasks"][branches["done"][0]]["task"]["name"] == "Done"
    assert doc["tasks"][branches["#default#"][0]]["task"]["name"] == "Ended - the session did not finish"
    # the kill switch is checked first, as in the playbook that starts an investigation by hand
    assert doc["tasks"][doc["tasks"]["0"]["nexttasks"]["#none#"][0]]["task"]["script"] == "GuardianKillSwitchCheck"


def test_the_resume_playbook_has_task_ids_that_no_other_playbook_uses():
    resume = _playbook("GuardianResumeSession")
    ids = {t["taskid"] for t in resume["tasks"].values()}
    assert all(t["taskid"] == t["task"]["id"] for t in resume["tasks"].values()) and len(ids) == len(resume["tasks"])
    for name, doc in _all().items():
        if doc["name"] != resume["name"]:
            assert not ids & ({t["taskid"] for t in doc["tasks"].values()} | {t["task"]["id"] for t in doc["tasks"].values()}), name


def test_the_tasks_added_after_the_session_have_a_view_a_task_id_of_their_own_and_no_two_tasks_share_a_place():
    for name in STARTERS:
        doc = _playbook(name)
        places = [tuple(json.loads(t["view"])["position"].values()) for t in doc["tasks"].values()]
        assert len(places) == len(set(places)), name
        assert all(t["id"] == k and t["taskid"] == t["task"]["id"] for k, t in doc["tasks"].items()), name


# -- what the conditions compare ------------------------------------------------------------------------------------------

#: The context values the three session playbooks test, and the output of the turn script that documents each. They are text: a
#: playbook condition compares them with a string operator, and nobody has measured how the server compares a JSON boolean or a
#: number with text.
TEXT_VALUES = {
    "Guardian.Session.ok": "Guardian.Session.ok", "Guardian.Session.driver": "Guardian.Session.driver",
    "Guardian.Wait.resolved": "Guardian.Wait.resolved", "Guardian.Loop.step.reason": "Guardian.Step.reason",
    "Guardian.Loop.status": "Guardian.Loop.status",
    # the kill switch check that Guardian Investigate This Incident copies from GuardianAgentLoop
    "Guardian.Preflight.KillSwitch.proceed": "Guardian.Preflight.KillSwitch.proceed",
}
#: The one value a session playbook tests that a script writes as a boolean: the fourth exit condition of the loop in Guardian Session,
#: from before the loop and the status checks were changed. The status conditions end the loop first; this one is the fallback for a
#: turn that leaves no final status.
BOOLEAN_EXIT_VALUE = "Guardian.Loop.step.continue"
SESSION_PLAYBOOK_FILES = ["GuardianSession", "GuardianSessionNoScheduling", "GuardianSessionTurn", "GuardianSessionTurnNoScheduling",
                          "GuardianInvestigateThisIncident", "GuardianInvestigateThisIncidentNoScheduling", "GuardianResumeSession"]


def _tests_of(doc):
    """``(task name, left value, operator, right value)`` of every condition of a playbook, the loop exit conditions included."""
    found = []
    for task in doc["tasks"].values():
        groups = [group for branch in task.get("conditions") or [] for group in branch["condition"]]
        groups += (task.get("loop") or {}).get("builtincondition") or []
        for group in groups:
            for test in group:
                found.append((task["task"]["name"], test["left"]["value"]["simple"], test["operator"], test["right"]["value"]["simple"]))
    return found


def test_the_conditions_of_the_session_playbooks_compare_only_values_that_the_scripts_write_as_text():
    outputs = {}
    for script in ("GuardianReasoningTurn", "GuardianKillSwitchCheck"):
        outputs.update({o["contextPath"]: o["type"] for o in yaml.safe_load(
            (PACK / "Scripts" / script / (script + ".yml")).read_text())["outputs"]})
    for path, documented in TEXT_VALUES.items():
        assert outputs[documented] == "String", path
    for file_name in SESSION_PLAYBOOK_FILES:
        tests = _tests_of(_playbook(file_name))
        assert tests, file_name
        for name, left, operator, right in tests:
            assert operator == "isEqualString", (file_name, name)
            assert left in TEXT_VALUES or left == BOOLEAN_EXIT_VALUE, (file_name, name, left)
            if left == BOOLEAN_EXIT_VALUE:
                assert name == "Run the session in a loop" and right == "false", (file_name, name)


def test_the_exit_conditions_of_the_session_loop_are_the_four_listed_here():
    loop = _playbook("GuardianSession")["tasks"]["1"]["loop"]
    (group,) = loop["builtincondition"]
    assert [(c["left"]["value"]["simple"], c["operator"], c["right"]["value"]["simple"], c["ignorecase"]) for c in group] == [
        ("Guardian.Loop.status", "isEqualString", "done", True), ("Guardian.Loop.status", "isEqualString", "stopped", True),
        ("Guardian.Loop.status", "isEqualString", "error", True), ("Guardian.Loop.step.continue", "isEqualString", "false", True)]
