"""Tests for scripts/generate_session_playbooks.py: the eleven playbooks, the loop's rules, and the one-line switch."""

import copy
import importlib.util
import shutil
from pathlib import Path

import pytest
import yaml

MODULE_PATH = Path(__file__).with_name("generate_session_playbooks.py")
SPEC = importlib.util.spec_from_file_location("generate_session_playbooks_under_test", MODULE_PATH)
gp = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gp)

REAL_PLAYBOOKS = gp.REPO_ROOT / "Packs" / "Guardian" / "Playbooks"
NEW_NAMES = [gp.TURN_PLAYBOOK, gp.SESSION_PLAYBOOK, gp.INVESTIGATE_PLAYBOOK, gp.MAIN + gp.SUFFIX] + [t + gp.SUFFIX for t in gp.TYPES]


@pytest.fixture()
def root(tmp_path):
    shutil.copytree(REAL_PLAYBOOKS, tmp_path / "Packs" / "Guardian" / "Playbooks")
    return tmp_path


def _load(path):
    return yaml.safe_load(Path(path).read_text())


def _tick_tasks(spec):
    return [t for t in spec["tasks"].values() if (t.get("task") or {}).get("script") == gp.TICK]


def _chain(spec):
    order, current = [], spec["starttaskid"]
    while current and current not in order:
        order.append(current)
        targets = (spec["tasks"][current].get("nexttasks") or {}).get("#none#") or []
        current = targets[0] if targets else None
    return order


def test_the_pack_holds_what_the_generator_produces():
    assert gp.stale_files() == []


def test_the_default_keeps_the_originals_and_adds_the_copies():
    assert gp.ORIGINALS_USE_NEW_MODE is False
    files = gp.expected_files()
    names = sorted(_load(p)["name"] for p, text in files.items() if text is not None)
    assert names == sorted(NEW_NAMES)
    for name in [gp.MAIN] + gp.TYPES:
        assert (REAL_PLAYBOOKS / f"playbook-{name}.yml") not in files
        assert len(_tick_tasks(_load(REAL_PLAYBOOKS / f"playbook-{name}.yml"))) == 1


def test_every_new_playbook_has_its_name_as_its_id():
    for name, file_name in [(n, gp.NEW_FILES[n]) for n in gp.NEW_FILES] + [(t + gp.SUFFIX, gp.copy_file_name(t)) for t in [gp.MAIN] + gp.TYPES]:
        spec = _load(REAL_PLAYBOOKS / file_name)
        assert spec["id"] == spec["name"] == name and spec["marketplaces"] == ["xsoar"] and spec["fromversion"] == "6.10.0"


def _task_ids(spec):
    return [t["taskid"] for t in spec["tasks"].values()] + [t["task"]["id"] for t in spec["tasks"].values()]


def test_no_generated_playbook_shares_a_task_id_with_its_source_or_with_another_playbook():
    """The server keeps one task definition per task id across all playbooks, so a shared id makes one playbook run the task of the other."""
    generated = {name: _load(REAL_PLAYBOOKS / file_name) for name, file_name in
                 [(n, gp.NEW_FILES[n]) for n in gp.NEW_FILES] + [(t + gp.SUFFIX, gp.copy_file_name(t)) for t in [gp.MAIN] + gp.TYPES]}
    assert sorted(generated) == sorted(NEW_NAMES)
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


def test_a_copy_has_its_own_ids_and_every_other_key_of_each_task_is_its_originals():
    for name in [gp.MAIN] + gp.TYPES:
        original, new = _load(REAL_PLAYBOOKS / f"playbook-{name}.yml"), _load(REAL_PLAYBOOKS / gp.copy_file_name(name))
        assert list(new["tasks"]) == list(original["tasks"])
        assert not set(_task_ids(new)) & set(_task_ids(original))
        for ident, task in original["tasks"].items():
            copied = new["tasks"][ident]
            assert copied["taskid"] == copied["task"]["id"] == gp.task_id(name + gp.SUFFIX, task["taskid"])
            assert copied["view"] == task["view"] and copied["id"] == task["id"]


def test_the_ids_are_the_same_on_every_run_and_do_not_depend_on_the_folder(root):
    first = {p.name: t for p, t in gp.expected_files().items() if t is not None}
    second = {p.name: t for p, t in gp.expected_files().items() if t is not None}
    elsewhere = {p.name: t for p, t in gp.expected_files(root).items() if t is not None}
    assert first == second == elsewhere
    assert gp.task_id("a", "1") == gp.task_id("a", "1") and gp.task_id("a", "1") not in (gp.task_id("b", "1"), gp.task_id("a", "2"))


def test_the_copies_differ_from_their_originals_only_in_the_session_call_and_the_names():
    for name in [gp.MAIN] + gp.TYPES:
        original, new = _load(REAL_PLAYBOOKS / f"playbook-{name}.yml"), _load(REAL_PLAYBOOKS / gp.copy_file_name(name))
        assert not _tick_tasks(new)
        for ident, task in original["tasks"].items():
            copied = new["tasks"][ident]
            if (task.get("task") or {}).get("script") == gp.TICK:
                assert copied["type"] == "playbook" and copied["task"]["playbookName"] == gp.SESSION_PLAYBOOK
                assert copied["scriptarguments"] == task["scriptarguments"] and copied.get("continueonerror") == task.get("continueonerror")
                assert copied["nexttasks"] == task["nexttasks"] and copied["view"] == task["view"]
            elif name == gp.MAIN and (task.get("task") or {}).get("playbookName") in gp.TYPES:
                assert copied["task"]["playbookName"] == task["task"]["playbookName"] + gp.SUFFIX
            else:
                assert copied == dict(task, taskid=copied["taskid"], task=dict(task["task"], id=copied["task"]["id"]))
        assert new["inputs"] == original["inputs"] and new["outputs"] == original["outputs"] and new["view"] == original["view"]
        assert new["description"].startswith("(No scheduling variant.)")


def test_the_main_copy_calls_the_seven_type_copies_and_nothing_else_of_the_originals():
    spec = _load(REAL_PLAYBOOKS / gp.copy_file_name(gp.MAIN))
    called = sorted(t["task"]["playbookName"] for t in spec["tasks"].values() if t["type"] == "playbook")
    assert called == sorted([gp.SESSION_PLAYBOOK] + [t + gp.SUFFIX for t in gp.TYPES])


def test_the_session_playbook_resets_first_loops_the_turn_and_publishes_last():
    spec = _load(REAL_PLAYBOOKS / gp.NEW_FILES[gp.SESSION_PLAYBOOK])
    tasks = spec["tasks"]
    order = _chain(spec)
    assert [tasks[i]["type"] for i in order] == ["start", "regular", "playbook", "regular", "title"]
    assert tasks[order[1]]["scriptarguments"]["session_action"]["simple"] == "reset"
    assert tasks[order[2]]["task"]["playbookName"] == gp.TURN_PLAYBOOK
    assert tasks[order[3]]["scriptarguments"]["session_action"]["simple"] == "publish"
    loop = tasks[order[2]]
    assert loop["continueonerror"] is False and loop["loop"]["max"] == gp.LOOP_MAX_PASSES and loop["loop"]["wait"] == gp.LOOP_PAUSE_SECONDS
    conditions = [op["left"]["value"]["simple"] for group in loop["loop"]["builtincondition"] for op in group]
    assert conditions == ["Guardian.Loop.status"] * 3 + ["Guardian.Loop.step.continue"]
    assert set(loop["scriptarguments"]) == set(gp.SESSION_ARGS)
    assert all(item["value"] == {} for item in spec["inputs"])  # the calling task passes every input


def test_the_turn_playbook_pings_first_and_tolerates_only_the_turn():
    spec = _load(REAL_PLAYBOOKS / gp.NEW_FILES[gp.TURN_PLAYBOOK])
    ping, turn = (spec["tasks"][i] for i in _chain(spec)[1:3])
    assert ping["scriptarguments"] == {"session_action": {"simple": "ping"}} and not ping.get("continueonerror")
    assert turn["task"]["script"] == gp.TURN and turn["continueonerror"] is True
    assert set(turn["scriptarguments"]) == set(gp.SESSION_ARGS)


def test_the_investigate_playbook_clears_the_context_then_runs_the_session_on_its_own_incident():
    spec = _load(REAL_PLAYBOOKS / gp.NEW_FILES[gp.INVESTIGATE_PLAYBOOK])
    order = _chain(spec)
    assert [spec["tasks"][i]["task"].get("script") for i in order[1:3]] == ["DeleteContext", gp.TURN]
    inputs = {item["key"]: item["value"].get("simple") for item in spec["inputs"]}
    original = {item["key"]: (item["value"] or {}).get("simple") for item in _load(REAL_PLAYBOOKS / "playbook-GuardianEvalInvestigate.yml")["inputs"]}
    assert inputs["scope_to_incident"] == "true" and inputs["prompt"] == original["prompt"] and inputs["skill"] == original["skill"]


def test_the_inputs_of_the_turn_playbook_take_the_triage_prompt_of_the_agent_loop():
    spec = _load(REAL_PLAYBOOKS / gp.NEW_FILES[gp.TURN_PLAYBOOK])
    inputs = {item["key"]: item["value"].get("simple") for item in spec["inputs"]}
    loop = {item["key"]: (item["value"] or {}).get("simple") for item in _load(REAL_PLAYBOOKS / "playbook-GuardianAgentLoop.yml")["inputs"]}
    assert inputs["prompt"] == loop["prompt"] and inputs["skill"] == loop["skill"]
    assert [item["key"] for item in spec["inputs"]] == list(gp.INPUT_ORDER) and set(gp.INPUT_ORDER) == set(gp.SESSION_ARGS)


def test_check_notices_a_changed_original_and_a_hand_edited_copy(root, capsys):
    assert gp.main(["--check"], root) == 0
    original = root / "Packs" / "Guardian" / "Playbooks" / "playbook-GuardianTriageOther.yml"
    spec = _load(original)
    spec["description"] = str(spec["description"]) + " More."
    original.write_text(yaml.dump(spec, sort_keys=False))
    assert [p.name for p in gp.stale_files(root)] == ["playbook-GuardianTriageOtherNoScheduling.yml"]
    assert gp.main([], root) == 0 and gp.main(["--check"], root) == 0
    copy_path = root / "Packs" / "Guardian" / "Playbooks" / gp.NEW_FILES[gp.SESSION_PLAYBOOK]
    copy_path.write_text(copy_path.read_text().replace("wait: 15", "wait: 1"))
    assert gp.main(["--check"], root) == 1 and gp.NEW_FILES[gp.SESSION_PLAYBOOK] in capsys.readouterr().out


def test_a_pack_without_a_tick_task_in_an_original_is_refused(root):
    original = root / "Packs" / "Guardian" / "Playbooks" / "playbook-GuardianTriagePhishing.yml"
    spec = _load(original)
    for task in _tick_tasks(spec):
        task["task"]["script"] = "Something"
    original.write_text(yaml.dump(spec, sort_keys=False))
    with pytest.raises(SystemExit, match="GuardianReasoningTick"):
        gp.expected_files(root)


def test_a_tick_task_with_an_argument_the_session_does_not_take_is_refused(root):
    original = root / "Packs" / "Guardian" / "Playbooks" / "playbook-GuardianTriageOther.yml"
    spec = _load(original)
    _tick_tasks(spec)[0]["scriptarguments"]["new_argument"] = {"simple": "x"}
    original.write_text(yaml.dump(spec, sort_keys=False))
    with pytest.raises(SystemExit, match="new_argument"):
        gp.expected_files(root)


# -- the one-line switch ------------------------------------------------------------------------------------------------------

def _apply(root, flag):
    for path, text in gp.expected_files(root, flag).items():
        if text is None:
            path.unlink(missing_ok=True)
        else:
            path.write_text(text)


def test_the_switch_changes_the_originals_instead_of_adding_copies(root):
    directory = root / "Packs" / "Guardian" / "Playbooks"
    _apply(root, True)
    assert gp.stale_files(root, True) == []
    for name in [gp.MAIN] + gp.TYPES:
        assert not (directory / gp.copy_file_name(name)).exists()
        converted = _load(directory / f"playbook-{name}.yml")
        assert converted["name"] == name and not _tick_tasks(converted)
        calls = [t for t in converted["tasks"].values() if (t.get("task") or {}).get("playbookName") == gp.SESSION_PLAYBOOK]
        assert len(calls) == 1 and calls[0]["type"] == "playbook"
    main = _load(directory / f"playbook-{gp.MAIN}.yml")
    called = sorted(t["task"]["playbookName"] for t in main["tasks"].values() if t["type"] == "playbook")
    assert called == sorted([gp.SESSION_PLAYBOOK] + gp.TYPES)
    assert (directory / gp.NEW_FILES[gp.SESSION_PLAYBOOK]).exists()


def test_the_switch_is_idempotent_and_a_run_removes_copies_that_are_left(root):
    directory = root / "Packs" / "Guardian" / "Playbooks"
    _apply(root, False)
    assert (directory / gp.copy_file_name(gp.MAIN)).exists()
    _apply(root, True)
    first = {p.name: p.read_text() for p in directory.glob("playbook-*.yml")}
    _apply(root, True)
    assert {p.name: p.read_text() for p in directory.glob("playbook-*.yml")} == first
    assert len(first) == 17 + 3  # the pack's playbooks plus the three new session playbooks, and no copies


def test_convert_leaves_a_converted_playbook_as_it_is_and_refuses_a_copy_of_one(root):
    original = _load(root / "Packs" / "Guardian" / "Playbooks" / "playbook-GuardianTriageOther.yml")
    converted = gp.convert(original, "GuardianTriageOther", rename=False)
    assert gp.convert(converted, "GuardianTriageOther", rename=False) == converted
    with pytest.raises(SystemExit):
        gp.convert(copy.deepcopy(converted), "GuardianTriageOther", rename=True)


# -- every argument of the tick reaches the script ---------------------------------------------------------------------------

def test_every_tick_argument_is_forwarded_through_the_whole_chain():
    """copy's session task -> Guardian Session -> Guardian Session Turn -> GuardianReasoningTurn, for each of the seven arguments."""
    wanted = {name: {"simple": "${inputs.%s}" % name} for name in gp.SESSION_ARGS}
    assert set(gp.SESSION_ARGS) == {"prompt", "skill", "scope_to_incident", "use_prebuilt", "assessment_mode", "max_ticks",
                                    "continue_run_totals"}
    tick_args = {a["name"] for a in _load(gp.REPO_ROOT / "Packs" / "Guardian" / "Scripts" / "GuardianReasoningTick" / "GuardianReasoningTick.yml")["args"]}
    assert set(gp.SESSION_ARGS) <= tick_args
    turn_args = {a["name"] for a in _load(gp.REPO_ROOT / "Packs" / "Guardian" / "Scripts" / "GuardianReasoningTurn" / "GuardianReasoningTurn.yml")["args"]}
    assert set(gp.SESSION_ARGS) <= turn_args
    # the tick tasks of the originals pass some of the arguments; the copies pass those same ones, unchanged, to the session playbook
    for name in [gp.MAIN] + gp.TYPES:
        original_task = _tick_tasks(_load(REAL_PLAYBOOKS / f"playbook-{name}.yml"))[0]
        copied = [t for t in _load(REAL_PLAYBOOKS / gp.copy_file_name(name))["tasks"].values()
                  if (t.get("task") or {}).get("playbookName") == gp.SESSION_PLAYBOOK][0]
        assert copied["scriptarguments"] == original_task["scriptarguments"]
        assert set(copied["scriptarguments"]) <= set(gp.SESSION_ARGS)
    session = _load(REAL_PLAYBOOKS / gp.NEW_FILES[gp.SESSION_PLAYBOOK])
    loop = [t for t in session["tasks"].values() if t["type"] == "playbook"][0]
    assert loop["scriptarguments"] == wanted
    assert {item["key"] for item in session["inputs"]} == set(gp.SESSION_ARGS)
    turn_pb = _load(REAL_PLAYBOOKS / gp.NEW_FILES[gp.TURN_PLAYBOOK])
    script_task = [t for t in turn_pb["tasks"].values() if t["task"].get("script") == gp.TURN and "session_action" not in t["scriptarguments"]][0]
    assert script_task["scriptarguments"] == wanted
    assert {item["key"] for item in turn_pb["inputs"]} == set(gp.SESSION_ARGS)
    investigate = _load(REAL_PLAYBOOKS / gp.NEW_FILES[gp.INVESTIGATE_PLAYBOOK])
    assert [t for t in investigate["tasks"].values() if t["type"] == "playbook"][0]["scriptarguments"] == wanted
