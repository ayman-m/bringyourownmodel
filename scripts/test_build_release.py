"""Tests for the release build: the three editions, what the Cortex platform package leaves out and why, and the reference check.

The first group reads the real pack source and proves that every item the platform package leaves out is one that nothing
which stays runs. The second group runs the subset and the check on a small synthetic pack zip.
"""

import importlib.util
import io
import json
import re
import sys
import zipfile
from pathlib import Path

import pytest
import yaml

MODULE_PATH = Path(__file__).with_name("build_release.py")
SPEC = importlib.util.spec_from_file_location("build_release_under_test", MODULE_PATH)
br = importlib.util.module_from_spec(SPEC)
sys.modules["build_release_under_test"] = br
SPEC.loader.exec_module(br)

PACK = br.ROOT / "Packs" / "GuardianXSIAM"
CALL = br.CALL_PATTERN


def _script_code(name):
    """A script's own code: the .py without the shared block that is copied into it."""
    text = (PACK / "Scripts" / name / f"{name}.py").read_text(encoding="utf-8")
    start, end = text.find("# <GUARDIAN_COMMON_INJECT>"), text.find("# </GUARDIAN_COMMON_INJECT>")
    return text[:start] + text[end:] if 0 <= start < end else text


def _kept_scripts():
    return sorted(p.name for p in (PACK / "Scripts").iterdir() if p.is_dir() and p.name not in br.left_out_scripts())


# --- the editions ------------------------------------------------------------------------------------------------------

def test_there_are_three_editions_from_two_source_folders():
    assert list(br.EDITIONS) == ["xsoar", "xsiam", "platform"]
    assert {e["pack"] for e in br.EDITIONS.values()} == {"Guardian", "GuardianXSIAM"}
    assert [br.EDITIONS[k]["label"] for k in br.EDITIONS] == ["XSOAR", "XSIAM", "Cortex-Platform"]
    assert [br.EDITIONS[k]["pack_name"] for k in ("xsiam", "platform")] == ["Guardian for Cortex XSIAM", "Guardian for the Cortex platform"]
    assert [br.EDITIONS[k]["subset"] for k in br.EDITIONS] == [False, False, True]
    assert sorted(p.name for p in (br.ROOT / "Packs").iterdir() if p.is_dir()) == ["Base", "Guardian", "GuardianXSIAM"]  # no third pack folder


def test_every_edition_has_its_guide_manual_and_runbook():
    for key, edition in br.EDITIONS.items():
        for field in ("guide", "manual", "runbook"):
            path = br.ROOT / "docs" / edition[field]
            assert path.is_file(), (key, field, path)
        for doc in edition["docs"]:
            assert (br.ROOT / "docs" / doc).is_file(), (key, doc)


# --- what the platform package leaves out, proved against the source ------------------------------------------------------

def test_everything_left_out_exists_in_the_source():
    scripts = {p.name for p in (PACK / "Scripts").iterdir() if p.is_dir()}
    assert br.left_out_scripts() <= scripts
    playbooks = {yaml.safe_load(f.read_text())["id"] for f in (PACK / "Playbooks").glob("playbook-*.yml")}
    assert set(br.PLATFORM_LEFT_OUT["job_playbooks"]) <= playbooks
    for folder in br.PLATFORM_LEFT_OUT["folders"]:
        assert (PACK / folder).is_dir() and any((PACK / folder).iterdir()), folder
    assert set(br.PLATFORM_LAYOUT_NAMES) == br.source_names("GuardianXSIAM")["layouts"]


def test_the_left_out_scripts_are_the_ones_that_serve_the_layouts_and_the_soc_agent_flow():
    tags = {}
    for name in br.left_out_scripts():
        tags[name] = set(yaml.safe_load((PACK / "Scripts" / name / f"{name}.yml").read_text()).get("tags") or [])
    expected_tag = {"dynamic-section", "dynamic-indicator-section", "incident-action-button", "indicator-action-button"}
    assert all(t & expected_tag for t in tags.values()), {n: t for n, t in tags.items() if not t & expected_tag}
    for name in br.PLATFORM_LEFT_OUT["layout_scripts"] + br.PLATFORM_LEFT_OUT["button_scripts"] + br.PLATFORM_LEFT_OUT["soc_agent_scripts"]:
        # every layout binding of a left-out script is in a layout that is left out too
        layouts = [f.name for f in (PACK / "Layouts").glob("*.json") if f'"{name}"' in f.read_text()]
        if name != "GuardianToolRegistryRefresh":
            assert layouts or name in br.PLATFORM_LEFT_OUT["soc_agent_scripts"], name


def test_no_script_that_stays_runs_a_script_that_is_left_out():
    for owner in _kept_scripts():
        code = _script_code(owner)
        for name in br.left_out_scripts():
            assert not re.search(CALL.format(re.escape(name)), code), f"{owner} runs {name}"


def test_no_playbook_that_stays_runs_an_item_that_is_left_out():
    drop = set(br.PLATFORM_LEFT_OUT["job_playbooks"])
    for f in (PACK / "Playbooks").glob("playbook-*.yml"):
        body = yaml.safe_load(f.read_text())
        if body["id"] in drop:
            continue
        for tid, task in body["tasks"].items():
            spec = task["task"]
            for field in ("script", "playbookName"):
                value = str(spec.get(field) or "").removeprefix("|||")
                # a script and a playbook can share a name: the script GuardianHousekeeping stays, the playbook does not
                if field == "script":
                    assert value not in br.left_out_scripts(), (f.name, tid, value)
                else:
                    assert value not in drop, (f.name, tid, value)


def test_the_layout_recommended_actions_script_stays_because_a_playbook_runs_it():
    gate = yaml.safe_load((PACK / "Playbooks" / "playbook-GuardianApprovalGate.yml").read_text())
    assert any(t["task"].get("script") == "GuardianLayoutRecommendedActions" for t in gate["tasks"].values())
    assert "GuardianLayoutRecommendedActions" not in br.left_out_scripts()


def test_the_scripts_that_a_left_out_job_playbook_ran_stay_runnable_by_hand():
    for name in br.PLATFORM_LEFT_OUT["job_playbooks"]:
        body = yaml.safe_load((PACK / "Playbooks" / f"playbook-{name}.yml").read_text())
        scripts = {t["task"].get("script") for t in body["tasks"].values() if t["task"].get("script")}
        runs = scripts - {"closeInvestigation"}
        assert runs and runs <= {p.name for p in (PACK / "Scripts").iterdir()} - br.left_out_scripts(), (name, scripts)
        assert "exists to give the scheduled Job" in body["description"]  # the reason it leaves with the Jobs
    # the model-adaptation playbook says it is also run by hand, so it stays
    adaptation = yaml.safe_load((PACK / "Playbooks" / "playbook-GuardianModelAdaptation.yml").read_text())
    assert "by hand" in adaptation["description"] and "GuardianModelAdaptation" not in br.PLATFORM_LEFT_OUT["job_playbooks"]


def test_a_name_that_a_script_or_playbook_that_stays_also_carries_is_not_counted_as_left_out():
    names = br.left_out_names("GuardianXSIAM")
    assert "GuardianHousekeeping" not in names and "GuardianCaseCapture" not in names  # the scripts stay
    assert "GuardianEvalScore" in names and "GuardianIntakeSweep" in names             # a playbook and a Job only
    assert names >= br.left_out_scripts() and set(br.PLATFORM_LAYOUT_NAMES) <= names


def test_the_source_text_that_ships_in_both_cortex_editions_does_not_name_a_job_or_a_layout():
    """The lists and playbooks are the same files in both Cortex editions, so they speak of 'the scheduled Job' and 'the layout'."""
    names = br.left_out_names("GuardianXSIAM")
    skip = {"list-guardian_tool_denylist.json"}
    for f in sorted((PACK / "Lists").glob("list-*.json")) + sorted((PACK / "Playbooks").glob("playbook-*.yml")):
        if f.name in skip or f.stem.removeprefix("playbook-") in br.PLATFORM_LEFT_OUT["job_playbooks"]:
            continue
        for name in names:
            assert not re.search(r"(?<![A-Za-z0-9_])" + re.escape(name) + r"(?![A-Za-z0-9_])", f.read_text()), (f.name, name)


# --- the subset and the reference check, on a synthetic pack zip -----------------------------------------------------------

def _zip(files):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        for name, content in files.items():
            zf.writestr(name, content if isinstance(content, (str, bytes)) else json.dumps(content))
    return buffer.getvalue()


def _script(name, code="pass", tags=None):
    return yaml.safe_dump({"commonfields": {"id": name}, "name": name, "script": code, "tags": tags or []})


def _playbook(name, tasks=()):
    return yaml.safe_dump({"id": name, "name": name, "tasks": {str(i): {"task": {"script": s}} for i, s in enumerate(tasks)}})


def _pack(extra=None):
    files = {
        "pack_metadata.json": {"name": "Guardian for Cortex", "currentVersion": "9.9.9"},
        "metadata.json": {"name": "Guardian for Cortex", "contentItems": {
            "automation": [{"name": "GuardianLayoutTrace"}, {"name": "GuardianCore"}], "playbook": [{"name": "GuardianHousekeeping"}, {"name": "GuardianAgentLoop"}],
            "job": [{"name": "GuardianHousekeeping"}], "layoutscontainer": [{"name": "GuardianAgentRunLayout"}], "indicatorfield": [{"name": "x"}]}},
        "Scripts/script-GuardianLayoutTrace.yml": _script("GuardianLayoutTrace", tags=["dynamic-section"]),
        "Scripts/script-GuardianCore.yml": _script("GuardianCore", "x = 1"),
        "Scripts/script-GuardianHousekeeping.yml": _script("GuardianHousekeeping"),
        "Playbooks/playbook-GuardianHousekeeping.yml": _playbook("GuardianHousekeeping", ["GuardianHousekeeping"]),
        "Playbooks/playbook-GuardianAgentLoop.yml": _playbook("GuardianAgentLoop", ["GuardianCore"]),
        "Layouts/layoutscontainer-GuardianAgentRunLayout.json": {"id": "GuardianAgentRunLayout"},
        "Jobs/job-guardianhousekeeping.json": {"name": "GuardianHousekeeping"},
        "IndicatorTypes/reputation-SOC_Agent.json": {"id": "SOC Agent"},
        "IndicatorFields/f.json": {"id": "indicator_socagentstate"},
        "IncidentTypes/incidenttype-guardian_agent_run.json": {"id": "Guardian Agent Run", "layout": "GuardianAgentRunLayout", "playbookId": "GuardianAgentLoop"},
        "Lists/list-guardian_settings.json": {"name": "guardian_settings", "data": "{}"},
        "ReleaseNotes/1_0_0.md": "layouts: GuardianLayoutTrace", "ReleaseNotes/1_0_1.md": "fixes", "README.md": "Guardian",
    }
    files.update(extra or {})
    return files


def _write(tmp_path, files, name="pack.zip"):
    path = tmp_path / name
    path.write_bytes(_zip(files))
    return path


def test_the_subset_removes_the_folders_the_scripts_and_the_job_playbooks_and_keeps_the_rest(tmp_path, monkeypatch):
    monkeypatch.setattr(br, "PLATFORM_LEFT_OUT", dict(br.PLATFORM_LEFT_OUT, layout_scripts=("GuardianLayoutTrace",), button_scripts=(),
                                                      soc_agent_scripts=(), job_playbooks=("GuardianHousekeeping",)))
    path = _write(tmp_path, _pack())
    removed = br.make_platform_subset(path)
    names = set(zipfile.ZipFile(path).namelist())
    assert "Scripts/script-GuardianLayoutTrace.yml" not in names and "Playbooks/playbook-GuardianHousekeeping.yml" not in names
    assert "Scripts/script-GuardianHousekeeping.yml" in names  # the script of the same name stays
    assert not [n for n in names if n.split("/")[0] in ("Layouts", "Jobs", "IndicatorTypes", "IndicatorFields")]
    assert {"Scripts/script-GuardianCore.yml", "Playbooks/playbook-GuardianAgentLoop.yml", "Lists/list-guardian_settings.json"} <= names
    assert removed["scripts"] == ["Scripts/script-GuardianLayoutTrace.yml"] and removed["playbooks"] == ["Playbooks/playbook-GuardianHousekeeping.yml"]
    assert not [n for n in names if n.startswith("ReleaseNotes/")]  # they describe the layouts and Jobs of the full pack


def test_the_subset_rewrites_metadata_and_clears_the_layout_of_the_issue_types(tmp_path, monkeypatch):
    monkeypatch.setattr(br, "PLATFORM_LEFT_OUT", dict(br.PLATFORM_LEFT_OUT, layout_scripts=("GuardianLayoutTrace",), button_scripts=(),
                                                      soc_agent_scripts=(), job_playbooks=("GuardianHousekeeping",)))
    path = _write(tmp_path, _pack())
    br.make_platform_subset(path)
    zf = zipfile.ZipFile(path)
    meta = json.loads(zf.read("metadata.json"))["contentItems"]
    assert [i["name"] for i in meta["automation"]] == ["GuardianCore"] and [i["name"] for i in meta["playbook"]] == ["GuardianAgentLoop"]
    assert not {"job", "layoutscontainer", "indicatorfield"} & set(meta)
    issue_type = json.loads(zf.read("IncidentTypes/incidenttype-guardian_agent_run.json"))
    assert issue_type["layout"] == "" and issue_type["playbookId"] == "GuardianAgentLoop"  # the type stays; only the layout reference goes
    assert json.loads(zf.read("Lists/list-guardian_settings.json")) == {"name": "guardian_settings", "data": "{}"}  # lists are untouched


def test_the_pack_name_is_patched_in_both_metadata_files_and_the_id_is_not(tmp_path):
    path = _write(tmp_path, _pack({"metadata.json": {"name": "x", "id": "GuardianXSIAM", "contentItems": {}},
                                   "pack_metadata.json": {"name": "x", "id": "GuardianXSIAM"}}))
    br.set_pack_name(path, "Guardian for the Cortex platform")
    zf = zipfile.ZipFile(path)
    for member in ("metadata.json", "pack_metadata.json"):
        body = json.loads(zf.read(member))
        assert body["name"] == "Guardian for the Cortex platform" and body["id"] == "GuardianXSIAM"


NAMES = {"GuardianLayoutAssessment", "GuardianAgentRunLayout", "GuardianIntakeSweep"}


def test_the_check_passes_a_clean_package(tmp_path):
    path = _write(tmp_path, _pack())
    left = ("ReleaseNotes/1_0_0.md", "Scripts/script-GuardianLayoutAssessment.yml", "Layouts/layoutscontainer-GuardianAgentRunLayout.json",
            "IncidentTypes/incidenttype-guardian_agent_run.json", "metadata.json")
    clean = _write(tmp_path, {k: v for k, v in _pack().items() if k not in left}, "clean.zip")
    assert br.references_to_left_out(clean, NAMES, {"README.md": "Install Guardian."}) == []
    assert br.references_to_left_out(path, NAMES, {})  # the unmodified pack still names them


def test_the_check_finds_a_playbook_task_a_command_call_a_list_a_type_and_a_document(tmp_path):
    files = {k: v for k, v in _pack().items() if k.startswith(("pack_metadata", "Scripts/script-GuardianCore"))}
    files.update({
        "Playbooks/playbook-A.yml": _playbook("A", ["GuardianLayoutAssessment"]),
        "Scripts/script-B.yml": _script("B", "demisto.executeCommand('GuardianLayoutAssessment', {})"),
        "Scripts/script-C.yml": _script("C", "guardian_execute(\"GuardianLayoutAssessment\", {})"),
        "Lists/list-x.json": {"name": "x", "data": "see GuardianIntakeSweep"},
        "IncidentTypes/t.json": {"id": "t", "layout": "GuardianAgentRunLayout"},
    })
    found = br.references_to_left_out(_write(tmp_path, files), NAMES, {"README.md": "Create GuardianIntakeSweep by hand."})
    text = "\n".join(found)
    for needle in ("Playbooks/playbook-A.yml: task 0 runs the script GuardianLayoutAssessment", "Scripts/script-B.yml: runs the command GuardianLayoutAssessment",
                   "Scripts/script-C.yml: runs the command GuardianLayoutAssessment", "Lists/list-x.json: names GuardianIntakeSweep",
                   "IncidentTypes/t.json: names GuardianAgentRunLayout", "README.md: names GuardianIntakeSweep"):
        assert needle in text, needle


def test_a_name_in_a_comment_of_a_script_is_not_a_call(tmp_path):
    files = {"pack_metadata.json": {}, "Scripts/script-B.yml": _script("B", "# the GuardianLayoutAssessment section shows this\nx = 1")}
    assert br.references_to_left_out(_write(tmp_path, files), NAMES, {}) == []


def test_deny_entries_may_name_a_command_that_does_not_exist(tmp_path):
    policy = {"name": "guardian_policy", "data": json.dumps({"GuardianLayoutAssessment": "deny", "ip": "allow"})}
    denylist = {"name": "guardian_tool_denylist", "data": json.dumps({"denied": ["GuardianLayoutAssessment"]})}
    files = {"pack_metadata.json": {}, "Lists/list-guardian_policy.json": policy, "Lists/list-guardian_tool_denylist.json": denylist}
    assert br.references_to_left_out(_write(tmp_path, files), NAMES, {}) == []
    policy["data"] = json.dumps({"GuardianLayoutAssessment": "allow"})
    files["Lists/list-guardian_policy.json"] = policy
    assert br.references_to_left_out(_write(tmp_path, files), NAMES, {})  # an allow or approval entry for it would be a real reference


def test_the_expected_counts_of_the_platform_edition_follow_the_source():
    full, platform = br.expected_counts("GuardianXSIAM"), br.expected_counts("GuardianXSIAM", "platform")
    assert full["Scripts"] - platform["Scripts"] == len(br.left_out_scripts()) == 21
    assert full["Playbooks"] - platform["Playbooks"] == 4
    assert (platform["Jobs"], platform["Layouts"], platform["IndicatorTypes"], platform["IndicatorFields"]) == (0, 0, 0, 0)
    assert (full["Jobs"], full["Layouts"], full["IndicatorTypes"], full["IndicatorFields"]) == (6, 2, 1, 10)
    assert full["Lists"] == platform["Lists"] and full["Integrations"] == platform["Integrations"]  # lists are not patched or dropped
    assert br.expected_counts("GuardianXSIAM", "xsiam") == full


def test_a_task_that_runs_a_dropped_script_or_playbook_is_found_even_when_a_kept_item_has_the_same_name(tmp_path):
    """The script GuardianHousekeeping stays and its playbook does not: a script task of that name is fine, a task that starts the
    dropped playbook is not, and neither is a command call of a dropped script that a kept script shares a name with."""
    names = {"GuardianLayoutAssessment"}   # the name that no kept item shares
    scripts, playbooks = {"GuardianLayoutAssessment"}, {"GuardianHousekeeping"}
    sub_playbook = yaml.safe_dump({"id": "Parent", "tasks": {"1": {"task": {"playbookName": "GuardianHousekeeping"}},
                                                             "2": {"task": {"playbookId": "GuardianHousekeeping"}}}})
    files = {"pack_metadata.json": {}, "Playbooks/playbook-Parent.yml": sub_playbook,
             "Playbooks/playbook-Fine.yml": _playbook("Fine", ["GuardianHousekeeping"])}
    found = br.references_to_left_out(_write(tmp_path, files), names, {}, scripts, playbooks)
    assert found == ["Playbooks/playbook-Parent.yml: task 1 starts the playbook GuardianHousekeeping",
                     "Playbooks/playbook-Parent.yml: task 2 starts the playbook GuardianHousekeeping"]
    shared = {"pack_metadata.json": {}, "Playbooks/playbook-Fine.yml": _playbook("Fine", ["GuardianHousekeeping"])}
    assert br.references_to_left_out(_write(tmp_path, shared, "shared.zip"), names, {}, {"GuardianHousekeeping"}, set())
    assert not br.references_to_left_out(_write(tmp_path, shared, "shared2.zip"), names, {}, scripts, playbooks)


def test_an_integration_that_runs_a_dropped_command_is_found(tmp_path):
    integration = yaml.safe_dump({"commonfields": {"id": "I"}, "script": {"script": "def f():\n    return demisto.executeCommand('GuardianLayoutAssessment', {})\n"}})
    clean = yaml.safe_dump({"commonfields": {"id": "I"}, "script": {"script": "def f():\n    return 1  # GuardianLayoutAssessment\n"}})
    found = br.references_to_left_out(_write(tmp_path, {"Integrations/integration-I.yml": integration}), NAMES, {})
    assert found == ["Integrations/integration-I.yml: runs the command GuardianLayoutAssessment"]
    assert br.references_to_left_out(_write(tmp_path, {"Integrations/integration-I.yml": clean}, "c.zip"), NAMES, {}) == []




# --- the model integrations ----------------------------------------------------------------------------------------------------

def test_both_packs_ship_the_same_five_provider_integrations_and_each_offers_the_contract_command():
    names = {}
    for pack in ("Guardian", "GuardianXSIAM"):
        folders = sorted(p.name for p in (br.ROOT / "Packs" / pack / "Integrations").iterdir() if p.is_dir())
        names[pack] = folders
        for folder in folders:
            doc = yaml.safe_load((br.ROOT / "Packs" / pack / "Integrations" / folder / f"{folder}.yml").read_text())
            assert "guardian-llm-chat" in [c["name"] for c in doc["script"]["commands"]], (pack, folder)
            assert doc["marketplaces"] == [br.PACKS[pack]], (pack, folder)
    assert names["Guardian"] == names["GuardianXSIAM"] == ["GuardianCohere", "GuardianFoundry", "GuardianGLM", "GuardianOpenAI", "GuardianVertex"]


def test_the_standalone_integrations_exist_in_both_packs():
    for integration in br.STANDALONE_INTEGRATIONS:
        for pack in ("Guardian", "GuardianXSIAM"):
            assert (br.ROOT / "Packs" / pack / "Integrations" / integration / f"{integration}.yml").is_file(), (pack, integration)
    assert "GuardianOpenAI" in br.STANDALONE_INTEGRATIONS



# --- the generated items of the XSOAR 6 pack -----------------------------------------------------------------------------------

def test_the_build_runs_the_injector_first_then_the_generators_and_then_checks_each(monkeypatch):
    calls = []

    def fake_run(command, **kwargs):
        calls.append([Path(command[1]).name] + command[2:])

        class Done:
            returncode, stdout, stderr = 0, "", ""
        return Done()

    monkeypatch.setattr(br.subprocess, "run", fake_run)
    br.run_build_steps(check_only=False)
    assert calls == [["inject_common.py"], ["inject_common.py", "--check"], ["generate_turn.py"], ["generate_turn.py", "--check"],
                     ["generate_session_playbooks.py"], ["generate_session_playbooks.py", "--check"]]
    calls.clear()
    br.run_build_steps(check_only=True)
    assert calls == [["inject_common.py", "--check"], ["generate_turn.py", "--check"], ["generate_session_playbooks.py", "--check"]]


def test_the_build_fails_when_a_generated_file_is_out_of_date(monkeypatch, capsys):
    class Stale:
        returncode, stdout, stderr = 1, "generate_turn.py: 1 file(s) differ", ""

    monkeypatch.setattr(br.subprocess, "run", lambda *a, **k: Stale())
    with pytest.raises(SystemExit):
        br.run_build_steps(check_only=True)
    assert "out of date" in capsys.readouterr().err


def test_deploy_generates_after_the_injector_and_before_the_upload():
    lines = (br.ROOT / "scripts" / "deploy.sh").read_text().splitlines()
    commands = [i for i, line in enumerate(lines) if line.startswith(("python3 scripts/", '"$SDK" upload'))]
    steps = [lines[i] for i in commands]
    assert steps[:3] == ["python3 scripts/inject_common.py", "python3 scripts/generate_turn.py", "python3 scripts/generate_session_playbooks.py"]
    assert steps[3].startswith('"$SDK" upload')


def test_the_generated_script_has_no_loose_python_file_beside_it():
    folder = br.ROOT / "Packs" / "Guardian" / "Scripts" / "GuardianReasoningTurn"
    assert sorted(p.name for p in folder.iterdir() if p.suffix == ".py") == ["GuardianReasoningTurn.py", "GuardianReasoningTurn_test.py"]
    assert not list((br.ROOT / "Packs").rglob("guardian_turn_tail.py"))


def test_the_xsoar_pack_holds_the_turn_automation_and_the_eleven_new_playbooks():
    names = br.source_names("Guardian")
    assert "GuardianReasoningTurn" in names["scripts"]
    assert len([n for n in names["playbooks"] if n.endswith("(no scheduling)")]) == 11
    assert {"Guardian Session Turn (no scheduling)", "Guardian Session (no scheduling)", "Guardian Investigate This Incident (no scheduling)",
            "GuardianTriageAndInvestigateIncident (no scheduling)"} <= names["playbooks"]


# --- no two playbooks of a package share a task id ---------------------------------------------------------------------------

def _task(key, taskid, inner=None):
    return {"id": key, "taskid": taskid, "task": {"id": inner or taskid, "name": "t"}}


def _id_playbook(name, *tasks):
    return yaml.safe_dump({"id": name, "name": name, "tasks": {t["id"]: t for t in tasks}})


def test_two_playbooks_that_share_a_taskid_are_named_with_the_id(tmp_path):
    one, two = "7f1b0c1e-0000-4000-8000-000000000001", "7f1b0c1e-0000-4000-8000-000000000002"
    path = _write(tmp_path, {"Playbooks/playbook-A.yml": _id_playbook("A", _task("0", one), _task("1", two)),
                             "Playbooks/playbook-B.yml": _id_playbook("B", _task("0", one), _task("5", "7f1b0c1e-0000-4000-8000-000000000003"))})
    problems = br.shared_task_id_problems(zipfile.ZipFile(path))
    assert problems == [f"playbooks 'A' and 'B' share the task.id {one}", f"playbooks 'A' and 'B' share the taskid {one}"]


def test_two_playbooks_that_share_only_an_inner_task_id_are_named_too(tmp_path):
    shared = "7f1b0c1e-0000-4000-8000-000000000009"
    path = _write(tmp_path, {"Playbooks/playbook-A.yml": _id_playbook("A", _task("0", "7f1b0c1e-0000-4000-8000-00000000000a", shared)),
                             "Playbooks/playbook-B.yml": _id_playbook("B", _task("0", "7f1b0c1e-0000-4000-8000-00000000000b", shared))})
    assert br.shared_task_id_problems(zipfile.ZipFile(path)) == [f"playbooks 'A' and 'B' share the task.id {shared}"]


def test_a_task_id_used_twice_inside_one_playbook_is_not_a_shared_id_and_distinct_ids_pass(tmp_path):
    ident = "7f1b0c1e-0000-4000-8000-000000000010"
    path = _write(tmp_path, {"Playbooks/playbook-A.yml": _id_playbook("A", _task("0", ident), _task("1", ident)),
                             "Playbooks/playbook-B.yml": _id_playbook("B", _task("0", "7f1b0c1e-0000-4000-8000-000000000011")),
                             "Scripts/script-S.yml": _script("S")})
    assert br.shared_task_id_problems(zipfile.ZipFile(path)) == []


def test_the_verification_of_a_package_fails_on_a_shared_task_id(tmp_path, monkeypatch, capsys):
    ident = "7f1b0c1e-0000-4000-8000-000000000020"
    monkeypatch.setattr(br, "expected_counts", lambda pack, edition=None: {
        "Integrations": 0, "Scripts": 0, "Playbooks": 2, "Lists": 0, "Jobs": 0, "Layouts": 0, "IndicatorTypes": 0, "IndicatorFields": 0})
    files = {"Playbooks/playbook-A.yml": _id_playbook("A", _task("0", ident)), "Playbooks/playbook-B.yml": _id_playbook("B", _task("0", ident))}
    with pytest.raises(SystemExit):
        br.verify_zip("Guardian", "xsoar", _write(tmp_path, files), [])
    assert f"playbooks 'A' and 'B' share the taskid {ident}" in capsys.readouterr().err
    files["Playbooks/playbook-B.yml"] = _id_playbook("B", _task("0", "7f1b0c1e-0000-4000-8000-000000000021"))
    assert br.verify_zip("Guardian", "xsoar", _write(tmp_path, files, "ok.zip"), [])["Playbooks"] == 2


# --- every task of a playbook has its key as its id ------------------------------

def _linked_playbook(name, tasks):
    return yaml.safe_dump({"id": name, "name": name, "tasks": tasks})


def test_a_task_whose_id_is_not_its_key_is_named_with_both(tmp_path):
    tasks = {"0": {"id": "0", "nexttasks": {"#none#": ["12"]}}, "12": {"id": "4"}, "13": {"id": "4"}}
    path = _write(tmp_path, {"Playbooks/playbook-A.yml": _linked_playbook("A", tasks)})
    assert br.task_key_problems(zipfile.ZipFile(path)) == [
        "playbook 'A': the task with key 12 has the id 4", "playbook 'A': the task with key 13 has the id 4"]


def test_a_task_without_an_id_is_named_too(tmp_path):
    path = _write(tmp_path, {"Playbooks/playbook-A.yml": _linked_playbook("A", {"0": {"id": "0"}, "1": {}})})
    assert br.task_key_problems(zipfile.ZipFile(path)) == ["playbook 'A': the task with key 1 has the id None"]


def test_playbooks_whose_task_ids_are_their_keys_pass_and_other_files_are_not_read(tmp_path):
    tasks = {"0": {"id": "0", "nexttasks": {"#none#": ["1"]}}, "1": {"id": "1"}}
    path = _write(tmp_path, {"Playbooks/playbook-A.yml": _linked_playbook("A", tasks), "Scripts/script-S.yml": _script("S")})
    assert br.task_key_problems(zipfile.ZipFile(path)) == []


def test_the_verification_of_a_package_fails_on_a_task_whose_id_is_not_its_key(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(br, "expected_counts", lambda pack, edition=None: {
        "Integrations": 0, "Scripts": 0, "Playbooks": 1, "Lists": 0, "Jobs": 0, "Layouts": 0, "IndicatorTypes": 0, "IndicatorFields": 0})
    bad = {"0": {"id": "0", "taskid": "a", "task": {"id": "a"}, "nexttasks": {"#none#": ["3"]}}, "3": {"id": "4", "taskid": "b", "task": {"id": "b"}}}
    with pytest.raises(SystemExit):
        br.verify_zip("Guardian", "xsoar", _write(tmp_path, {"Playbooks/playbook-A.yml": _linked_playbook("A", bad)}), [])
    assert "playbook 'A': the task with key 3 has the id 4" in capsys.readouterr().err
    good = {"0": bad["0"], "3": {"id": "3", "taskid": "b", "task": {"id": "b"}}}
    assert br.verify_zip("Guardian", "xsoar", _write(tmp_path, {"Playbooks/playbook-A.yml": _linked_playbook("A", good)}, "ok.zip"), [])["Playbooks"] == 1


def test_the_report_shows_a_path_inside_the_repository_relative_and_one_outside_it_absolute(tmp_path):
    inside = br.ROOT / "release" / "Guardian-X.zip"
    assert br.display_path(inside) == str(Path("release") / "Guardian-X.zip")
    outside = tmp_path / "out" / "Guardian-X.zip"
    assert br.display_path(outside) == str(outside) and Path(br.display_path(outside)).is_absolute()
    # --out is joined to the repository root, so a relative value stays inside it and an absolute one replaces it
    assert br.display_path((br.ROOT / "release").resolve() / "a.zip") == str(Path("release") / "a.zip")
    assert (br.ROOT / str(tmp_path / "out")).resolve() == (tmp_path / "out").resolve()


# --- the output folder is never deleted as a tree -----------------------------------------------------------------------------

def test_a_missing_or_empty_output_folder_is_fine_and_the_missing_one_is_created(tmp_path):
    assert br.out_folder_problem(tmp_path / "new") is None
    (tmp_path / "empty").mkdir()
    assert br.out_folder_problem(tmp_path / "empty") is None
    br.prepare_out_folder(tmp_path / "new" / "deeper")
    assert (tmp_path / "new" / "deeper").is_dir()


def test_a_folder_with_old_packages_is_reused_and_only_those_files_are_deleted_one_by_one(tmp_path, monkeypatch):
    for name in ("Guardian-XSOAR-v1.zip", "Guardian-XSOAR-v1.zip.sha256", "Guardian-Cortex-Manual-Upload-v2.zip"):
        (tmp_path / name).write_text("old")
    assert br.out_folder_problem(tmp_path) is None
    monkeypatch.setattr(br.shutil, "rmtree", lambda *a, **k: pytest.fail("a folder tree must never be removed"))
    br.prepare_out_folder(tmp_path)
    assert tmp_path.is_dir() and list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("name", ["notes.txt", "Guardian-notes.txt", "release.zip", "Guardian-X.zip.bak"])
def test_a_folder_with_a_foreign_file_fails_by_naming_it_before_anything_is_deleted(tmp_path, name):
    (tmp_path / "Guardian-XSOAR-v1.zip").write_text("old")
    (tmp_path / name).write_text("mine")
    problem = br.out_folder_problem(tmp_path)
    assert problem and str(tmp_path / name) in problem and "empty or a new folder" in problem
    assert (tmp_path / "Guardian-XSOAR-v1.zip").exists() and (tmp_path / name).exists()


def test_a_folder_with_a_sub_folder_a_link_or_a_path_that_is_a_file_fails(tmp_path):
    (tmp_path / "Guardian-sub.zip").mkdir()  # a folder with a package's name is still a folder
    assert str(tmp_path / "Guardian-sub.zip") in br.out_folder_problem(tmp_path)
    (tmp_path / "Guardian-sub.zip").rmdir()
    (tmp_path / "target.txt").write_text("x")
    (tmp_path / "Guardian-link.zip").symlink_to(tmp_path / "target.txt")
    assert str(tmp_path / "Guardian-link.zip") in br.out_folder_problem(tmp_path)  # a link is refused, whatever its name
    plain = tmp_path / "plainfile"
    plain.write_text("x")
    assert "is not a folder" in br.out_folder_problem(plain)


def test_the_build_checks_the_output_folder_before_it_runs_anything(tmp_path, monkeypatch, capsys):
    (tmp_path / "keep.txt").write_text("mine")
    monkeypatch.setattr(sys, "argv", ["build_release.py", "--out", str(tmp_path)])
    monkeypatch.setattr(br, "run_build_steps", lambda **k: pytest.fail("the build steps ran before the folder was checked"))
    with pytest.raises(SystemExit):
        br.main()
    assert "keep.txt" in capsys.readouterr().err and (tmp_path / "keep.txt").exists()


def test_the_platform_edition_keeps_the_ledger_and_trace_sections_because_the_new_commands_run_them():
    left_out = br.left_out_scripts()
    for name in ("GuardianLayoutToolLedger", "GuardianLayoutTrace"):
        assert name not in left_out and (br.ROOT / "Packs" / "GuardianXSIAM" / "Scripts" / name).is_dir()
    for name in ("GuardianApprovals", "GuardianLedger", "GuardianTrace"):
        assert name not in left_out and (br.ROOT / "Packs" / "GuardianXSIAM" / "Scripts" / name).is_dir()
    assert "GuardianLayoutAssessment" in left_out  # the other sections of the two layouts still go


# --- the guide and the content reference of the Cortex platform package --------------------------------------------------------

def _staged_platform(tmp_path):
    files = {f"Integrations/integration-{name}.yml": f"name: {name}\n" for name in br.STANDALONE_INTEGRATIONS}
    zip_path = _write(tmp_path, files, "platform-pack.zip")
    stage = tmp_path / "stage"
    br.stage_package(stage, "platform", zip_path, [])
    return stage


def test_the_platform_copy_puts_a_short_preface_right_under_the_title_with_the_left_out_names():
    names = {"GuardianLayoutAssessment", "GuardianAgentRunLayout", "GuardianIntakeSweep"}
    text = "# Title\n\nFirst paragraph.\n\n## Part\n"
    copy = br.platform_copy(text, names)
    lines = copy.split("\n")
    assert lines[0] == "# Title" and lines[1] == "" and lines[2].startswith("> **Cortex platform package.**") and lines[3] == ""
    assert "covers all three editions (XSOAR 6, Cortex XSIAM and the Cortex platform)" in lines[2] and "describes the full" not in lines[2]
    assert "this package is a subset of the full Cortex XSIAM edition" in lines[2]
    assert "The layouts, the Jobs, the indicator type and its fields, and these automations and playbooks are not part of it:" in lines[2]
    assert "`GuardianAgentRunLayout`, `GuardianIntakeSweep`, `GuardianLayoutAssessment`" in lines[2]  # sorted, as code
    assert lines[2].endswith("Where the text is about one of them, it does not apply here.")
    assert lines[4:] == ["First paragraph.", "", "## Part", ""] and lines[0] == "# Title"
    assert br.platform_copy("no title here\n", names).endswith("no title here\n")


def test_the_platform_package_ships_the_guide_and_the_content_reference_as_copies_with_the_preface(tmp_path):
    stage = _staged_platform(tmp_path)
    names = br.left_out_names("GuardianXSIAM")
    for name in ("GUARDIAN_GUIDE.md", "CONTENT_REFERENCE.md"):
        shipped = (stage / "docs" / name).read_text()
        source = (br.ROOT / "docs" / name).read_text()
        preface = br.platform_copy("# T\n", names).split("\n")[2]
        shipped_lines, source_lines = shipped.split("\n"), source.split("\n")
        # the staging also turns links that only work in the repository into plain text, so the lines are compared by count
        assert shipped_lines[1:3] == ["", preface] and len(shipped_lines) == len(source_lines) + 2 and shipped_lines[3] == ""
        title = source.split("\n", 1)[0]
        assert shipped.startswith(title + "\n\n> **Cortex platform package.**")
        assert shipped.count("> **Cortex platform package.**") == 1
    # the other documents carry no preface
    for name in ("GUARDIAN_LLM_CHAT_CONTRACT.md", "MODEL_SETUP.md", "CORTEX_PLATFORM_RUNBOOK.md"):
        assert "> **Cortex platform package.**" not in (stage / "docs" / name).read_text()


def test_the_reference_check_leaves_the_two_cut_documents_alone_for_that_edition_only(tmp_path):
    stage = _staged_platform(tmp_path)
    names = br.left_out_names("GuardianXSIAM")
    empty = _write(tmp_path, {"README.md": "Guardian"}, "empty.zip")
    exempt = br.package_docs(stage, "platform")
    assert "docs/GUARDIAN_GUIDE.md" not in exempt and "docs/CONTENT_REFERENCE.md" not in exempt and "docs/MODEL_SETUP.md" in exempt
    assert br.references_to_left_out(empty, names, exempt) == []
    everything = br.package_docs(stage)  # without the edition nothing is exempt
    assert "docs/GUARDIAN_GUIDE.md" in everything
    found = br.references_to_left_out(empty, names, everything)
    assert any(line.startswith("docs/GUARDIAN_GUIDE.md: names ") for line in found) and any(line.startswith("docs/CONTENT_REFERENCE.md: names ") for line in found)
    # a document that is not exempt is still checked
    assert br.references_to_left_out(empty, names, dict(exempt, **{"docs/MODEL_SETUP.md": "see GuardianLayoutAssessment"})) == [
        "docs/MODEL_SETUP.md: names GuardianLayoutAssessment"]
    assert br.EDITIONS["platform"]["cut_docs"] == ("GUARDIAN_GUIDE.md", "CONTENT_REFERENCE.md") and "cut_docs" not in br.EDITIONS["xsiam"]
