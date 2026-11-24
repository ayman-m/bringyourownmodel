#!/usr/bin/env python3
"""Generate the session playbooks of the XSOAR 6 pack, and keep the playbooks that start a session in line with them.

A Guardian model session has two drivers. The scheduled driver is the automation GuardianReasoningTick, which schedules its own next
turn through the server. The loop driver is the automation GuardianReasoningTurn (see generate_turn.py), which does one turn and
schedules nothing; a playbook repeats it, one model turn per pass. Which driver a session uses is decided when it begins (the
`driver` input, else `session_driver` in guardian_settings, else `loop`), so every playbook that starts a session calls one
sub-playbook, "Guardian Session", and never the tick itself. This script writes:

    Guardian Session Turn                    one pass of the loop driver: the turn, then the wait for a person when the turn ends waiting
    Guardian Session                         takes the arguments of the tick: begins the session, then runs the loop driver (the pass
                                              playbook repeated, then publish) or the scheduled driver (one tick task)
    Guardian Investigate This Incident       the per-incident investigation, started by hand; calls Guardian Session
    Guardian Resume Session                  continues the stored session of the incident, started by hand (a person cannot pass an input
                                              to !setPlaybook, so "run Guardian Session with resume=true" is not something they can do);
                                              calls Guardian Session with resume=true and clears nothing
    <starter>                                the ten playbooks that start a session (GuardianTriageAndInvestigateIncident, the seven
                                              GuardianTriage<Type> playbooks, GuardianAgentLoop, GuardianEvalInvestigate): the task that
                                              ran GuardianReasoningTick is converted, once and in place, into a call of Guardian Session
    <name> (no scheduling)                   eleven deprecated copies, kept for one release so that incident types that point at one of
                                              them keep a playbook: the three playbooks above and the eight starters that the main
                                              playbook and the type playbooks make up (the main copy calls the type copies)

A starter that has been converted is left as it is by later runs, so a task that was added to it by hand survives; the copies are
rebuilt from the converted starters. Every task of a generated playbook has an id of its own (see task_id): the server keeps one
task definition per task id across all playbooks, so a copy that kept the ids of its original would be given the original's task,
or the other way round. The inputs of Guardian Investigate This Incident take their default prompt and skill from
GuardianEvalInvestigate, so a change to that prompt reaches it. Guardian Session and Guardian Session Turn have no input defaults:
an empty value from the caller must never pick up a default prompt.

The generated files are never edited by hand. Playbook layout belongs to the operator, though: if a generated playbook has been
rearranged in a tenant, copy that tenant's `view:` blocks into the file before pushing it.

Usage:
    python3 scripts/generate_session_playbooks.py            write the files
    python3 scripts/generate_session_playbooks.py --check    change nothing; exit 1 and name every file that differs
"""
from __future__ import annotations

import copy
import pathlib
import re
import sys
import uuid

import yaml

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
PACK = "Guardian"
SUFFIX = " (no scheduling)"
TICK = "GuardianReasoningTick"
TURN = "GuardianReasoningTurn"
TURN_PLAYBOOK = "Guardian Session Turn"
SESSION_PLAYBOOK = "Guardian Session"
INVESTIGATE_PLAYBOOK = "Guardian Investigate This Incident"
RESUME_PLAYBOOK = "Guardian Resume Session"
#: The prompt of a resumed session. A session that exists ignores a prompt, and the argument must not be empty.
RESUME_PROMPT = "(continue the stored session)"
#: The condition and the title of the resume playbook that tell a continued session from one that never began.
CONTINUED_ID = "7"
NOT_CONTINUED_ID = "92"
MAIN = "GuardianTriageAndInvestigateIncident"
TYPES = ["GuardianTriageDataExposure", "GuardianTriageEndpointThreat", "GuardianTriageIdentityThreat", "GuardianTriageNetworkThreat",
         "GuardianTriageOther", "GuardianTriagePhishing", "GuardianTriageVulnerability"]
#: The playbooks that start a session.
STARTERS = [MAIN] + TYPES + ["GuardianAgentLoop", "GuardianEvalInvestigate"]
#: The namespace of the task ids of the generated playbooks. Never change it: every id would change with it.
ID_NAMESPACE = uuid.UUID("5f0e2b9c-7a41-4d3e-9b86-2c1d4a7e8f03")
#: The arguments the session playbook takes from a starter: the arguments of the tick that a starter passes.
SESSION_ARGS = ("prompt", "skill", "scope_to_incident", "use_prebuilt", "assessment_mode", "max_ticks", "continue_run_totals")
#: What a task that calls the session playbook may pass: the tick's arguments and the two that choose how the session begins.
SESSION_CALL_ARGS = SESSION_ARGS + ("driver", "resume")
#: The order of the inputs in the playbook editor.
INPUT_ORDER = ("prompt", "skill", "scope_to_incident", "assessment_mode", "max_ticks", "continue_run_totals", "use_prebuilt")
#: The loop reads Guardian.Loop.step.continue, not Guardian.Step.continue: the last context write of a turn is Guardian.Loop.
CONTINUE_PATH = "Guardian.Loop.step.continue"
#: The pause between two passes. Measured on a server: the next pass sees the previous pass's context write even with no pause. The
#: pause only gives an inbox event, written by whoever completed the wait task, time to land.
LOOP_PAUSE_SECONDS = 3
#: The most passes of the loop. The turn script ends the session before this (it is given the same number as loop_max), because a
#: loop that reaches it ends the playbook as failed.
LOOP_MAX_PASSES = 500
#: The tag of the manual task a session waits on. Whoever resolves the wait completes the task by this tag.
WAIT_TAG = "guardian-wait"
DEPRECATED = "Deprecated: kept for one release so that incident types pointing at it keep working. Use '%s'."

#: File names of the generated playbooks, by playbook name.
NEW_FILES = {
    TURN_PLAYBOOK: "playbook-GuardianSessionTurn.yml",
    SESSION_PLAYBOOK: "playbook-GuardianSession.yml",
    INVESTIGATE_PLAYBOOK: "playbook-GuardianInvestigateThisIncident.yml",
    RESUME_PLAYBOOK: "playbook-GuardianResumeSession.yml",
}
#: The deprecated copies of the three playbooks above keep the file names they have always had.
DEPRECATED_FILES = {
    TURN_PLAYBOOK: "playbook-GuardianSessionTurnNoScheduling.yml",
    SESSION_PLAYBOOK: "playbook-GuardianSessionNoScheduling.yml",
    INVESTIGATE_PLAYBOOK: "playbook-GuardianInvestigateThisIncidentNoScheduling.yml",
}

INPUT_DESCRIPTIONS = {
    "prompt": "The investigation task of the session. The first turn of a session starts from it; a later turn resumes the stored session.",
    "skill": "Optional skill name for the session (see guardian_skills_index).",
    "scope_to_incident": "When true the session may read only its own incident (getIncidents and getEntries for another incident are "
                         "refused). With true, the conclusion also asks for a case note and a memory entry when those tools are offered.",
    "assessment_mode": "Optional: triage or verdict. Passed to the reasoning script as it is.",
    "max_ticks": "Optional: the turn limit of the session. Empty uses the model size's default.",
    "continue_run_totals": "true: the session continues the incident's run totals (ticks, cost, tool activity) instead of starting them at "
                           "zero. Used for an investigation session that follows a triage session on the same incident.",
    "use_prebuilt": "true: the first turn uses the system prompt and the tool list that earlier tasks of the calling playbook built. "
                    "false or empty: the first turn builds them itself. A playbook that has no such tasks leaves it false.",
    "driver": "loop or scheduled: how the session runs. Empty uses session_driver in guardian_settings (loop when that is not set).",
    "resume": "true keeps the stored session (what GuardianAgentLoop passes): a running session continues, nothing stored begins a new "
              "one, and an ended session is re-opened only when a chat message is waiting that it has not applied. only is the "
              "operator's deliberate continue (what Guardian Resume Session passes): a stopped or failed session is re-opened, a finished "
              "one only for an unapplied chat message, and with nothing stored nothing starts. Empty or false starts a new session.",
    "loop_max": "The most passes the loop that calls this playbook may make (its max). The turn script ends the session before the "
                "loop would reach it.",
    "apply_changes": "Passed to the investigation conclusion (GuardianIncidentSummary stage=investigation), as the triage parent passes it.",
    "investigate_max_ticks": "Optional: the turn limit of the investigation model, passed to the model choice. Empty uses the size's default.",
}
TURN_ID = "1"
CHECK_ID = "11"
LOOP_ID = "1"
DONE_ID = "2"


class _Text(str):
    """A multi-line string, written as a literal block."""


yaml.add_representer(_Text, lambda dumper, data: dumper.represent_scalar("tag:yaml.org,2002:str", str(data), style="|" if "\n" in data else None))


def _literal_blocks(node):
    if isinstance(node, dict):
        return {key: _literal_blocks(value) for key, value in node.items()}
    if isinstance(node, list):
        return [_literal_blocks(item) for item in node]
    if isinstance(node, str) and "\n" in node:
        return _Text(node)
    return node


def dump(spec: dict) -> str:
    return yaml.dump(_literal_blocks(spec), sort_keys=False, allow_unicode=True, width=120)


def task_id(playbook: str, source: str) -> str:
    """The id of a task of a generated playbook. It is the same on every run and differs between playbooks. ``source`` is the key of
    the task in a playbook this script builds, and the id of the task in the original for a copy."""
    return str(uuid.uuid5(ID_NAMESPACE, "%s/%s" % (playbook, source)))


def own_ids(spec: dict, source=lambda key, task: key) -> None:
    """Give every task of ``spec`` its own id, written to ``taskid`` and to ``task.id``, which the playbooks keep equal."""
    for key, task in spec["tasks"].items():
        ident = task_id(spec["name"], source(key, task))
        task["taskid"] = ident
        task["task"]["id"] = ident


def playbooks_dir(root: pathlib.Path) -> pathlib.Path:
    return root / "Packs" / PACK / "Playbooks"


def load_playbook(root: pathlib.Path, name: str) -> dict:
    return yaml.safe_load((playbooks_dir(root) / f"playbook-{name}.yml").read_text())


def deprecated_name(name: str) -> str:
    return name + SUFFIX


def copy_file_name(name: str) -> str:
    return f"playbook-{name}NoScheduling.yml"


def deprecated_description(new_name: str, description: str) -> str:
    return DEPRECATED % new_name + "\n\n" + str(description or "").strip()


# -- layout ---------------------------------------------------------------------------------------------------------------------

COLUMN_WIDTH = 400
ROW_HEIGHT = 175
CARD_WIDTH = 380


def _position(x: int, y: int) -> str:
    return '{\n  "position": {\n    "x": %d,\n    "y": %d\n  }\n}' % (x, y)


def _targets(task: dict) -> list:
    return [target for targets in (task.get("nexttasks") or {}).values() for target in targets]


def _layout(spec: dict) -> None:
    """The first branch of every task continues the column of the task; every other branch that has not been placed yet starts a
    column of its own, 400 px to the right of the last one. The row of a task is the length of the longest way to it, so a task that
    several branches meet sits below all of them."""
    tasks = spec["tasks"]
    start = spec["starttaskid"]
    depth, pending = {start: 0}, [start]
    while pending:
        current = pending.pop()
        for target in _targets(tasks[current]):
            if depth.get(target, -1) < depth[current] + 1:
                depth[target] = depth[current] + 1
                pending.append(target)
    column, next_column = {start: 0}, [1]

    def place(current: str) -> None:
        for index, target in enumerate(_targets(tasks[current])):
            if target in column:
                continue
            if index == 0:
                column[target] = column[current]
            else:
                column[target] = next_column[0]
                next_column[0] += 1
            place(target)

    place(start)
    for key, task in tasks.items():
        task["view"] = _position(450 + COLUMN_WIDTH * column[key], 50 + ROW_HEIGHT * depth[key])
    spec["view"] = _paper(max(column.values()), max(depth.values()))


def _paper(columns: int, rows: int) -> str:
    return ('{\n  "linkLabelsPosition": {},\n  "paper": {\n    "dimensions": {\n      "height": %d,\n      "width": %d,\n      "x": 450,\n'
            '      "y": 50\n    }\n  }\n}' % (ROW_HEIGHT * rows + 175, CARD_WIDTH + COLUMN_WIDTH * columns))


# -- the tasks the new playbooks are made of -----------------------------------------------------------------------------------

def _start(next_id: str) -> dict:
    return {"id": "0", "taskid": "", "type": "start",
            "task": {"id": "", "version": -1, "name": "", "iscommand": False, "brand": "", "description": ""},
            "nexttasks": {"#none#": [next_id]}, "separatecontext": False, "view": ""}


def _done(ident: str = DONE_ID) -> dict:
    return {"id": ident, "taskid": "", "type": "title",
            "task": {"id": "", "version": -1, "name": "Done", "type": "title", "iscommand": False, "brand": ""},
            "separatecontext": False, "view": ""}


def _title(ident: str, name: str, description: str, next_id: str | None = None) -> dict:
    task = {"id": ident, "taskid": "", "type": "title",
            "task": {"id": "", "version": -1, "name": name, "description": description, "type": "title", "iscommand": False, "brand": ""},
            "separatecontext": False, "view": ""}
    if next_id:
        task["nexttasks"] = {"#none#": [next_id]}
    return task


def _tolerate(task: dict) -> dict:
    task["continueonerror"] = True
    task["continueonerrortype"] = "continue"
    return task


def _script_task(ident: str, name: str, description: str, arguments: dict, next_id: str, tolerate_failure: bool, script: str = TURN) -> dict:
    task = {"id": ident, "taskid": "", "type": "regular",
            "task": {"id": "", "version": -1, "name": name, "description": description, "script": script, "type": "regular",
                     "iscommand": False, "brand": ""},
            "scriptarguments": arguments, "nexttasks": {"#none#": [next_id]}, "separatecontext": False, "view": ""}
    return _tolerate(task) if tolerate_failure else task


def _manual_task(ident: str, name: str, description: str, tag: str, next_id: str) -> dict:
    return {"id": ident, "taskid": "", "type": "regular",
            "task": {"id": "", "version": -1, "name": name, "description": description, "tags": [tag], "type": "regular",
                     "iscommand": False, "brand": ""},
            "nexttasks": {"#none#": [next_id]}, "separatecontext": False, "view": ""}


def _context_condition(path: str, value: str) -> dict:
    return {"operator": "isEqualString", "left": {"value": {"simple": path}, "iscontext": True},
            "right": {"value": {"simple": value}}, "ignorecase": True}


def _condition_task(ident: str, name: str, description: str, branches: list, default: str) -> dict:
    """A condition task. ``branches`` is a list of ``(label, context path, value, target)``: the branch is taken when the path equals
    the value. Every condition task of the generated playbooks tests one thing, so that nothing depends on how the server reads
    several tests in one group."""
    return {"id": ident, "taskid": "", "type": "condition",
            "task": {"id": "", "version": -1, "name": name, "description": description, "type": "condition", "iscommand": False,
                     "brand": ""},
            "nexttasks": dict([(label, [target]) for label, _path, _value, target in branches] + [("#default#", [default])]),
            "separatecontext": False,
            "conditions": [{"label": label, "condition": [[_context_condition(path, value)]]} for label, path, value, _target in branches],
            "view": ""}


def _session_arguments() -> dict:
    return {name: {"simple": "${inputs.%s}" % name} for name in SESSION_ARGS}


def _inputs(keys, defaults: dict | None = None) -> list:
    """The inputs of a session playbook. An input that is absent from ``defaults`` has none."""
    defaults = defaults or {}
    return [{"key": name, "value": {"simple": defaults[name]} if defaults.get(name) not in (None, "") else {}, "required": False,
             "description": INPUT_DESCRIPTIONS[name], "playbookInputQuery": None} for name in keys]


def key_problems(spec: dict) -> list:
    """What is wrong with the top-level ``id`` of the tasks of ``spec``: the server keys a running task by that id, so it must be
    the task's key in ``tasks``, which makes the ids unique. A task copied from another playbook and given a new key keeps the old
    id unless the builder sets it, and two tasks then overwrite one another in the incident's copy."""
    problems = ["%s: task key %s has id %s" % (spec["name"], key, task.get("id")) for key, task in spec["tasks"].items()
                if str(task.get("id")) != str(key)]
    targets = [str(target) for task in spec["tasks"].values() for targets in (task.get("nexttasks") or {}).values() for target in targets]
    problems += ["%s: a next task is %s, which is not a key" % (spec["name"], target) for target in targets if target not in
                 {str(key) for key in spec["tasks"]}]
    if str(spec.get("starttaskid")) not in {str(key) for key in spec["tasks"]}:
        problems.append("%s: the start task %s is not a key" % (spec["name"], spec.get("starttaskid")))
    return problems


def _finish(spec: dict) -> dict:
    problems = key_problems(spec)
    if problems:
        raise SystemExit("error: a generated playbook has tasks whose id is not their key, or links to a task that is absent: "
                         + "; ".join(problems))
    _layout(spec)
    own_ids(spec)
    return spec


def build_turn_playbook(name: str = TURN_PLAYBOOK, description: str | None = None) -> dict:
    wait_id, turn_ended_id = "13", "14"
    tasks = {
        "0": _start(TURN_ID),
        TURN_ID: _script_task(
            TURN_ID, "Run one Guardian model turn",
            "Runs one model turn and saves Guardian.Loop and Guardian.Step. A failure here is tolerated so the loop above can read "
            "Guardian.Loop and decide.",
            dict(_session_arguments(), loop_max={"simple": "${inputs.loop_max}"}), CHECK_ID, True),
        CHECK_ID: _script_task(
            CHECK_ID, "Check whether the wait is over",
            "Runs the turn script with session_action=check, which writes Guardian.Wait: resolved is no only while the session is still "
            "waiting for an approval or an answer that nobody has given. A failure is tolerated and counts as a wait that is over.",
            {"session_action": {"simple": "check"}}, "12", True),
        "12": _condition_task(
            "12", "Still waiting?",
            "Continues to the wait task only when the check says that the wait is not over.",
            [("waiting", "Guardian.Wait.resolved", "no", turn_ended_id)], DONE_ID),
        turn_ended_id: _condition_task(
            turn_ended_id, "Did the turn end waiting?",
            "Guardian.Wait is left over from an earlier pass when the check failed, so the wait task is reached only when this turn also "
            "ended waiting: a session that is not waiting is never parked.",
            [("waiting", "Guardian.Loop.step.reason", "waiting", wait_id)], DONE_ID),
        wait_id: _manual_task(
            wait_id, "Wait for the approval or the analyst",
            "The session is waiting for an approval or an answer. This task is completed, by its tag %s, when the approval is approved, "
            "denied or expired, when the analyst answers, and when the session is stopped; then the next pass reads what happened. "
            "Nothing runs while it waits. Completing it by hand ends the wait too." % WAIT_TAG, WAIT_TAG, DONE_ID),
        DONE_ID: _done(),
    }
    spec = {
        "id": name, "version": -1, "name": name,
        "description": description or TURN_DESCRIPTION,
        "starttaskid": "0", "tasks": tasks, "view": "", "inputs": _inputs(INPUT_ORDER + ("loop_max",)),
        "outputs": [{"contextPath": "Guardian.Step", "description": "The last pass's result: run_id, status (running, done, stopped, "
                     "error, unknown), turns_run, continue, reason and elapsed_seconds.", "type": "unknown"}],
        "fromversion": "6.10.0", "marketplaces": ["xsoar"]}
    return _finish(spec)


def _status_check(ident: str, done_target: str, other_target: str) -> dict:
    return _condition_task(
        ident, "Did the session finish?",
        "Continues only when the session ended done. A session that was stopped, ended in error or could not start leaves Guardian.Loop "
        "without that status; the reason was posted to the War Room by the session itself.",
        [("done", "Guardian.Loop.status", "done", done_target)], other_target)


def build_session_playbook(name: str = SESSION_PLAYBOOK, description: str | None = None) -> dict:
    started_id, driver_id, ended_id = "22", "26", "25"
    tasks = {
        "0": _start("24"),
        "24": _script_task(
            "24", "Clear the earlier session marker",
            "Deletes Guardian.Session and Guardian.Wait, the answers of an earlier session. Without this a session that cannot begin "
            "could be taken for the one before it.",
            {"key": {"simple": "Guardian.Session,Guardian.Wait"}, "subplaybook": {"simple": "no"}}, "20", True, script="DeleteContext"),
        "20": _script_task(
            "20", "Begin the session",
            "Chooses the driver (the driver input, else session_driver in guardian_settings, else loop) and writes it as Guardian.Session. "
            "For the loop driver it also takes the session over: a new owner token and an empty state, or the stored state when resume is "
            "true. It never fails the task: Guardian.Session.ok says whether the session could start.",
            {"session_action": {"simple": "begin"}, "driver": {"simple": "${inputs.driver}"}, "resume": {"simple": "${inputs.resume}"}},
            started_id, True),
        started_id: _condition_task(
            started_id, "Could the session start?",
            "Continues only when the begin task says that the session started; otherwise the session does not run.",
            [("started", "Guardian.Session.ok", "true", driver_id)], ended_id),
        driver_id: _condition_task(
            driver_id, "Which driver?",
            "The loop driver repeats the pass playbook; the scheduled driver runs the reasoning script, which schedules its own turns. "
            "Anything else does not run the session.",
            [("loop", "Guardian.Session.driver", "loop", LOOP_ID), ("scheduled", "Guardian.Session.driver", "scheduled", "23")], ended_id),
        LOOP_ID: {
            "id": LOOP_ID, "taskid": "", "type": "playbook",
            "task": {"id": "", "version": -1, "name": "Run the session in a loop",
                     "description": "Repeats '%s' until the session has ended. The exit condition reads the incident's own context. The "
                                    "loop must never reach its maximum (that ends the playbook as failed): the turn script ends the "
                                    "session before it does." % TURN_PLAYBOOK,
                     "playbookName": TURN_PLAYBOOK, "type": "playbook", "iscommand": False, "brand": ""},
            "nexttasks": {"#none#": ["21"]},
            "scriptarguments": dict(_session_arguments(), loop_max={"simple": str(LOOP_MAX_PASSES)}), "separatecontext": False,
            "continueonerror": False,
            "loop": {"iscommand": False, "exitCondition": "", "wait": LOOP_PAUSE_SECONDS, "max": LOOP_MAX_PASSES,
                     "builtincondition": [[_context_condition("Guardian.Loop.status", "done"), _context_condition("Guardian.Loop.status", "stopped"),
                                           _context_condition("Guardian.Loop.status", "error"), _context_condition(CONTINUE_PATH, "false")]]},
            "view": ""},
        "23": _script_task(
            "23", "Run the session with scheduled commands",
            "The scheduled driver: the reasoning script runs the whole session, scheduling its own next turn through the server until the "
            "model concludes, a kill switch is thrown or the turn limit is reached.", _session_arguments(), "21", True, script=TICK),
        "21": _script_task(
            "21", "Publish the final session state",
            "Writes the stored session state into Guardian.Loop in the incident context and reads it back from the server (up to three "
            "attempts, 5 s apart), so that layouts and later tasks see the finished session even if the last turn's context write "
            "was lost. A session that did not end done gets one line in the War Room that says why.",
            {"session_action": {"simple": "publish"}}, DONE_ID, True),
        ended_id: _title(
            ended_id, "Ended - the Guardian session could not start",
            "The begin task could not start the session (see Guardian.Session.reason and the line it posted), so no model turn was run.",
            DONE_ID),
        DONE_ID: _done(),
    }
    spec = {
        "id": name, "version": -1, "name": name, "description": description or SESSION_DESCRIPTION, "starttaskid": "0", "tasks": tasks,
        "view": "", "inputs": _inputs(INPUT_ORDER + ("driver", "resume")),
        "outputs": [
            {"contextPath": "Guardian.Loop", "description": "The state of the session: status (running, done, stopped, error), the "
             "conversation, the cost and the verdict or the triage block.", "type": "unknown"},
            {"contextPath": "Guardian.Step", "description": "The last pass's result: run_id, status, turns_run, continue, reason and "
             "elapsed_seconds.", "type": "unknown"},
            {"contextPath": "Guardian.Session", "description": "How the session began: ok, driver (loop or scheduled), begun_at, resume "
             "and, when ok is false, reason.", "type": "unknown"}],
        "fromversion": "6.10.0", "marketplaces": ["xsoar"]}
    return _finish(spec)


def build_basic_investigate_playbook(defaults: dict, source: dict, name: str, description: str) -> dict:
    """The short hand-run playbook of the first release (kill switch check, clear the state, one session, a status check): what the
    deprecated copy `Guardian Investigate This Incident (no scheduling)` keeps. ``source`` is GuardianAgentLoop: its kill switch check,
    the condition after it and the Halted task are copied."""
    check, condition, halted = (copy.deepcopy(source["tasks"][key]) for key in ("1", "2", "90"))
    check["nexttasks"] = {"#none#": ["2"]}
    condition["nexttasks"] = {"proceed": ["3"], "#default#": ["90"]}
    tasks = {
        "0": _start("1"),
        "1": check,
        "2": condition,
        "90": halted,
        "3": {"id": "3", "taskid": "", "type": "regular",
              "task": {"id": "", "version": -1, "name": "Clear the previous session state",
                       "description": "Deletes Guardian.Loop and Guardian.Step, the state of an earlier session on this incident. Without "
                                      "this the status check after the session could take an earlier session's status for this one's, "
                                      "and the reasoning script refuses to start on an incident whose earlier session has a final status.",
                       "script": "DeleteContext", "type": "regular", "iscommand": False, "brand": ""},
              "nexttasks": {"#none#": ["4"]},
              "scriptarguments": {"key": {"simple": "Guardian.Loop,Guardian.Step"}, "subplaybook": {"simple": "no"}},
              "separatecontext": False, "continueonerror": True, "continueonerrortype": "continue", "view": ""},
        "4": {"id": "4", "taskid": "", "type": "playbook",
              "task": {"id": "", "version": -1, "name": "Run the investigation session",
                       "description": "Runs the model session of this incident through '%s', which chooses the driver and ends the "
                                      "session by itself." % SESSION_PLAYBOOK,
                       "playbookName": SESSION_PLAYBOOK, "type": "playbook", "iscommand": False, "brand": ""},
              "nexttasks": {"#none#": ["5"]}, "scriptarguments": _session_arguments(), "separatecontext": False,
              "continueonerror": True, "continueonerrortype": "continue", "view": ""},
        "5": _status_check("5", "6", "91"),
        "91": _title("91", "Ended - the session did not finish",
                     "The session was stopped, ended in error or could not start. The reason is in the War Room, posted by the session."),
        "6": _done("6"),
    }
    spec = {
        "id": name, "version": -1, "name": name, "description": description, "starttaskid": "0",
        "tasks": tasks, "view": "", "inputs": _inputs(INPUT_ORDER, dict(defaults, scope_to_incident="true", use_prebuilt="false")),
        "outputs": [
            {"contextPath": "Guardian.Loop", "description": "The state of the session: status (running, done, stopped, error), the "
             "conversation, the cost and the verdict.", "type": "unknown"},
            {"contextPath": "Guardian.Step", "description": "The last pass's result: run_id, status, turns_run, continue, reason and "
             "elapsed_seconds.", "type": "unknown"}],
        "fromversion": "6.10.0", "marketplaces": ["xsoar"]}
    return _finish(spec)


def _task_of(playbook: dict, key: str, nexttasks: dict | None = None) -> dict:
    """A copy of a task of an original playbook, with its links replaced when ``nexttasks`` is given. The ids are derived again by
    ``_finish``; nothing else of the task changes, so its arguments cannot drift from the original's."""
    task = copy.deepcopy(playbook["tasks"][key])
    if nexttasks is not None:
        task["nexttasks"] = nexttasks
    return task


#: Where a copied task's own description speaks of the triage: ``{key: (new name or None, description)}``.
INVESTIGATE_TASK_TEXTS = {
    "13": ("Clear the earlier session state",
           "Deletes Guardian.Loop and Guardian.Step, the state of an earlier session on this incident, so that the session below starts its "
           "own loop and the status check after it cannot take an earlier session's status for this one's."),
    "38": (None, "Chooses the model and turn limit of the investigation from guardian_model_routing. This playbook has no triage result, so "
                 "the level is medium; the level's model and max_ticks come from guardian_model_routing, and the input investigate_max_ticks, "
                 "when set, wins over the level's max_ticks. The result is at Guardian.ModelChoiceCurrent."),
    "42": (None, "Gathers the evidence packet and leaves it at Guardian.Evidence, sized by the numbers that \"Resolve the investigation model "
                 "profile\" just wrote, so a smaller investigation model never pins a packet larger than its own budget. The same read-only, "
                 "audited commands as the triage parent run. When it fails, the run goes on without a packet."),
    "12": (None, "Loads the skill the incident route chose (Guardian.Route.skill) so the model session can carry it in its system prompt. "
                 "A skill that cannot be loaded never stops the run."),
}
#: The inputs of the hand-run investigation that are not the session's own: the two the copied tasks read.
INVESTIGATE_EXTRA_INPUTS = ("apply_changes", "investigate_max_ticks")


def build_investigate_playbook(defaults: dict, converted: dict, name: str = INVESTIGATE_PLAYBOOK, description: str | None = None) -> dict:
    """The hand-run investigation of one incident: the stages of the investigation half of the triage parent, with no triage step and
    no severity write. Every task but the session task and the two status/halt tasks is a copy of a task of the parent (``MAIN``) or of
    the playbook that investigates on the route's skill (``GuardianTriageOther``), so that the arguments cannot drift:

    kill switch check and condition, job guard check and condition, route, "needs a model session?" (a note and the end when not),
    choose the investigation model, resolve its profile, gather the evidence, build the system prompt and the tool list, clear the
    earlier session state, load the routed skill, run the session (`Guardian Session`, on the routed skill), a status check, and on done
    the run capture, the investigation conclusion and the report."""
    parent, other = converted[MAIN], converted["GuardianTriageOther"]
    tasks = {
        "0": _start("1"),
        "1": _task_of(parent, "1", {"#none#": ["2"]}),
        "2": _task_of(parent, "2", {"proceed": ["3"], "#default#": ["32"]}),
        "3": _task_of(parent, "3", {"#none#": ["4"]}),
        "4": _task_of(parent, "4", {"proceed": ["5"], "#default#": ["33"]}),
        "5": _task_of(parent, "5", {"#none#": ["6"]}),
        "6": _task_of(parent, "6", {"nomodel": ["7"], "#default#": ["38"]}),
        "7": _task_of(parent, "7", {"#none#": ["31"]}),
        "38": _task_of(parent, "38", {"#none#": ["39"]}),
        "39": _task_of(parent, "39", {"#none#": ["42"]}),
        "42": _task_of(parent, "42", {"#none#": ["40"]}),
        "40": _task_of(parent, "40", {"#none#": ["41"]}),
        "41": _task_of(parent, "41", {"#none#": ["13"]}),
        "13": _task_of(other, "3", {"#none#": ["12"]}),
        "12": _task_of(other, "4", {"#none#": ["14"]}),
        "14": _task_of(other, "5", {"#none#": ["16"]}),
        "16": _status_check("16", "17", "91"),
        "17": _task_of(other, "6", {"#none#": ["36"]}),
        "36": _task_of(parent, "36", {"#none#": ["47"]}),
        "47": _task_of(parent, "47", {"#none#": ["31"]}),
        "31": _task_of(parent, "31"),
        "91": _title("91", "Ended - the session did not finish",
                     "The session was stopped, ended in error or could not start. The reason is in the War Room, posted by the session."),
        "32": _task_of(parent, "32"),
        "33": _task_of(parent, "33"),
    }
    # A copied task keeps the id it had in its source playbook, and several of them are given a new key: the id of every task is its key.
    for key, task in tasks.items():
        task["id"] = key
    # The arguments of every copied task are the original's. Where a description speaks of the triage that this playbook does not run,
    # it says what the task does here instead; the session's earlier state is cleared with its step, as the first release of this
    # playbook did.
    tasks["13"]["scriptarguments"]["key"] = {"simple": "Guardian.Loop,Guardian.Step"}
    for key, (title, text) in INVESTIGATE_TASK_TEXTS.items():
        tasks[key]["task"]["name"] = title or tasks[key]["task"]["name"]
        tasks[key]["task"]["description"] = text
    parent_inputs = {item["key"]: (item.get("value") or {}).get("simple") for item in parent["inputs"]}
    inputs = _inputs(("prompt", "max_ticks") + INVESTIGATE_EXTRA_INPUTS, dict(
        defaults, max_ticks="", **{key: parent_inputs.get(key) for key in INVESTIGATE_EXTRA_INPUTS}))
    spec = {
        "id": name, "version": -1, "name": name, "description": description or INVESTIGATE_DESCRIPTION, "starttaskid": "0",
        "tasks": tasks, "view": "", "inputs": inputs,
        "outputs": [
            {"contextPath": "Guardian.Loop", "description": "The state of the session: status (running, done, stopped, error), the "
             "conversation, the cost and the verdict.", "type": "unknown"},
            {"contextPath": "Guardian.Step", "description": "The last pass's result: run_id, status, turns_run, continue, reason and "
             "elapsed_seconds.", "type": "unknown"}],
        "fromversion": "6.10.0", "marketplaces": ["xsoar"]}
    return _finish(spec)


def build_resume_playbook(source: dict, name: str = RESUME_PLAYBOOK, description: str | None = None) -> dict:
    """``source`` is GuardianAgentLoop, as for the investigation playbook: its kill switch check, the condition after it and the Halted
    task are copied. There is no task that clears the session state: the stored session is what is continued."""
    check, condition, halted = (copy.deepcopy(source["tasks"][key]) for key in ("1", "2", "90"))
    check["nexttasks"] = {"#none#": ["2"]}
    condition["nexttasks"] = {"proceed": ["4"], "#default#": ["90"]}
    tasks = {
        "0": _start("1"),
        "1": check,
        "2": condition,
        "90": halted,
        "4": {"id": "4", "taskid": "", "type": "playbook",
              "task": {"id": "", "version": -1, "name": "Continue the stored session",
                       "description": "Runs '%s' with resume=only: the session that is stored for this incident continues with its "
                                      "transcript (a session that was stopped or ended in error is re-opened; a session that ended done "
                                      "is re-opened only when it has a chat message it has not applied yet). With no stored session, or a "
                                      "finished one and no message, nothing starts: the session does not begin and the next task says "
                                      "so (the next task, 'Was a session continued?', tells the two apart: it reads Guardian.Session.ok, "
                                      "which this run's begin task wrote). The prompt is ignored when a session exists; it is a "
                                      "placeholder because the argument must not be empty." % SESSION_PLAYBOOK,
                       "playbookName": SESSION_PLAYBOOK, "type": "playbook", "iscommand": False, "brand": ""},
              "nexttasks": {"#none#": [CONTINUED_ID]},
              "scriptarguments": {"prompt": {"simple": RESUME_PROMPT}, "scope_to_incident": {"simple": "true"}, "resume": {"simple": "only"}},
              "separatecontext": False, "continueonerror": True, "continueonerrortype": "continue", "view": ""},
        CONTINUED_ID: _condition_task(
            CONTINUED_ID, "Was a session continued?",
            "Continues to the check of the session's status only when this run's begin task said that the session was taken up "
            "(Guardian.Session.ok is true). Otherwise nothing was continued, and Guardian.Loop still holds whatever an earlier session "
            "left there, which must not be read as the result of this run.",
            [("continued", "Guardian.Session.ok", "true", "5")], NOT_CONTINUED_ID),
        NOT_CONTINUED_ID: _title(
            NOT_CONTINUED_ID, "Ended - nothing was continued",
            "There is no stored session on this incident, or the stored session has finished and no chat message is waiting for it, "
            "or its state could not be read. The line the session posted to the War Room says which. No model call was made."),
        "5": _status_check("5", "6", "91"),
        "91": _title("91", "Ended - the session did not finish",
                     "The session was stopped, ended in error or could not start. The reason is in the War Room, posted by the session."),
        "6": _done("6"),
    }
    spec = {
        "id": name, "version": -1, "name": name, "description": description or RESUME_DESCRIPTION, "starttaskid": "0",
        "tasks": tasks, "view": "", "inputs": [],
        "outputs": [
            {"contextPath": "Guardian.Loop", "description": "The state of the session: status (running, done, stopped, error), the "
             "conversation, the cost and the verdict.", "type": "unknown"},
            {"contextPath": "Guardian.Step", "description": "The last pass's result: run_id, status, turns_run, continue, reason and "
             "elapsed_seconds.", "type": "unknown"}],
        "fromversion": "6.10.0", "marketplaces": ["xsoar"]}
    return _finish(spec)


TURN_DESCRIPTION = (
    "One pass of a Guardian model session under the loop driver: a task runs GuardianReasoningTurn (the reasoning script made for "
    "sub-playbooks), which makes one model turn, runs the tools the model asks for through the security gate, saves the session state "
    "and reports in Guardian.Loop.step whether another turn is wanted. A turn that ends waiting for an approval or an answer then "
    "parks on a manual task tagged %s, after a check that the wait is not over already; whoever resolves the wait completes that task. "
    "It is the body that 'Guardian Session' repeats." % WAIT_TAG)

SESSION_DESCRIPTION = (
    "A Guardian model session as a sub-playbook. It takes the arguments of GuardianReasoningTick and replaces a GuardianReasoningTick "
    "task: it begins the session (which chooses the driver: the driver input, else session_driver in guardian_settings, else loop), then "
    "either repeats '%s' with a short pause until the session has ended, at most %d passes, and publishes the final state into "
    "Guardian.Loop (loop driver), or runs the reasoning script, which schedules its own turns (scheduled driver). A session that "
    "could not begin does not run. It does not clear the old Guardian.Loop; the calling playbook does that before it, and checks "
    "Guardian.Loop.status after it." % (TURN_PLAYBOOK, LOOP_MAX_PASSES))

INVESTIGATE_BASIC_DESCRIPTION = (
    "Investigates THIS incident with a Guardian model session: checks the kill switch, clears the old session state, runs '%s' and ends "
    "at a task that says whether the session finished. The prompt, the skill and the verdict block are those of the pack's per-incident "
    "investigation playbook (GuardianEvalInvestigate); scope_to_incident is true, so the session reads only this incident. Start it "
    "with !setPlaybook name=\"%s\". Do not start it while another Guardian session runs on the incident."
    % (SESSION_PLAYBOOK, INVESTIGATE_PLAYBOOK))


INVESTIGATE_DESCRIPTION = (
    "Investigates THIS incident end to end, by hand, with the stages of the investigation half of '%s': checks the kill switch and the "
    "Job guard, routes the incident to a skill, chooses the model and resolves its profile, gathers the evidence packet, builds the "
    "system prompt and the tool list, loads the routed skill and runs '%s', and when the session finished remembers the outcome, writes "
    "the investigation conclusion and builds the Guardian report. There is no triage step and no severity write. The tasks are copies of "
    "that playbook's own, made when the pack is built, so the two cannot drift. A session that did not finish ends at a task that "
    "says so. Start it with !setPlaybook name=\"%s\". Do not start it while another Guardian session runs on the incident."
    % (MAIN, SESSION_PLAYBOOK, INVESTIGATE_PLAYBOOK))


RESUME_DESCRIPTION = (
    "Continues the Guardian session that is stored for THIS incident, with its transcript: checks the kill switch, then runs '%s' with "
    "resume=only and ends at a task that says whether the session finished. It clears nothing, so the stored session is what runs. A "
    "session that was stopped or ended in error is re-opened; a session that ended done is re-opened only when it has a chat message "
    "(!guardian-chat) that it has not applied yet, and without one, or with no stored session, nothing starts and the playbook ends at "
    "'Ended - nothing was continued' (not at 'Done', which means a session that was continued and finished). It never starts a new "
    "session. Start it with !setPlaybook name=\"%s\"; it replaces the playbook that is attached "
    "to the incident now. Do not start it while another Guardian session runs on the incident."
    % (SESSION_PLAYBOOK, RESUME_PLAYBOOK))


def input_defaults(spec: dict) -> dict:
    return {item["key"]: (item.get("value") or {}).get("simple") for item in spec["inputs"]}


# -- the playbooks that start a session ----------------------------------------------------------------------------------------

def tick_tasks(spec: dict) -> list:
    return [(ident, task) for ident, task in spec["tasks"].items() if (task.get("task") or {}).get("script") == TICK]


def session_calls(spec: dict) -> list:
    return [(ident, task) for ident, task in spec["tasks"].items() if (task.get("task") or {}).get("playbookName") == SESSION_PLAYBOOK]


def _refuse_unknown_arguments(name: str, task: dict) -> None:
    unknown = set(task.get("scriptarguments") or {}) - set(SESSION_CALL_ARGS)
    if unknown:
        raise SystemExit("error: %s: the task that starts the session passes arguments the session playbook does not take: %s"
                         % (name, sorted(unknown)))


def convert(spec: dict, name: str, rename: bool = False) -> dict:
    """``spec`` with its GuardianReasoningTick task replaced by a call to the session playbook, with the task's id, name, arguments,
    next tasks and place unchanged. A playbook that already calls the session playbook is returned as it is. With ``rename`` the
    result is the deprecated copy "<name> (no scheduling)": the main playbook's calls to the type playbooks call the copies, every
    task has an id of its own, and the description says that the copy is deprecated."""
    spec = copy.deepcopy(spec)
    ticks = tick_tasks(spec)
    if len(ticks) > 1:
        raise SystemExit("error: %s: expected exactly one %s task, found %d" % (name, TICK, len(ticks)))
    if ticks:
        task = ticks[0][1]
        _refuse_unknown_arguments(name, task)
        inner = task["task"]
        inner.pop("script", None)
        inner.update({"playbookName": SESSION_PLAYBOOK, "type": "playbook", "iscommand": False, "brand": ""})
        task["type"] = "playbook"
    calls = session_calls(spec)
    if len(calls) != 1:
        raise SystemExit("error: %s: expected exactly one %s task, found none, and %d calls of %s: it is not a converted playbook"
                         % (name, TICK, len(calls), SESSION_PLAYBOOK))
    _refuse_unknown_arguments(name, calls[0][1])
    if not rename:
        return spec
    if name == MAIN:
        called = 0
        for other in spec["tasks"].values():
            inner_other = other.get("task") or {}
            if other.get("type") == "playbook" and inner_other.get("playbookName") in TYPES:
                old = inner_other["playbookName"]
                inner_other["playbookName"] = deprecated_name(old)
                inner_other["name"] = inner_other.get("name", "").replace(old, deprecated_name(old))
                called += 1
        if called != len(TYPES):
            raise SystemExit("error: %s: expected %d type sub-playbook tasks, found %d" % (name, len(TYPES), called))
    spec["name"] = deprecated_name(name)
    if "id" in spec:
        spec["id"] = deprecated_name(name)
    own_ids(spec, lambda key, task: task["taskid"])
    spec["description"] = deprecated_description(name, spec.get("description"))
    return spec


_TICK_SCRIPT_LINE = re.compile(r"""^      script:\s*['"]?%s['"]?\s*$""" % TICK)
_TASK_KEY_LINE = re.compile(r"^  \S")


def convert_text(text: str, name: str) -> str:
    """The text of a starter with its tick task turned into a call of the session playbook, changing only the task's type, its
    script line and its inner type, so that the rest of the file stays as the operator and the editor left it. A text without a tick
    task is returned as it is."""
    lines = text.split("\n")
    hits = [i for i, line in enumerate(lines) if _TICK_SCRIPT_LINE.match(line)]
    if not hits:
        return text
    if len(hits) != 1:
        raise SystemExit("error: %s: expected exactly one %s task, found %d" % (name, TICK, len(hits)))
    script = hits[0]
    first = max(i for i in range(script) if _TASK_KEY_LINE.match(lines[i]))
    outer = [i for i in range(first, script) if re.match(r"^    type:\s*regular\s*$", lines[i])]
    inner = [i for i in range(script, len(lines)) if re.match(r"^      type:\s*regular\s*$", lines[i])]
    if len(outer) != 1 or not inner:
        raise SystemExit("error: %s: the %s task is not laid out the way convert_text reads it" % (name, TICK))
    lines[outer[0]] = "    type: playbook"
    lines[script] = "      playbookName: %s" % SESSION_PLAYBOOK
    lines[inner[0]] = "      type: playbook"
    converted = "\n".join(lines)
    if yaml.safe_load(converted) != convert(yaml.safe_load(text), name):
        raise SystemExit("error: %s: the text conversion and the data conversion of the %s task differ" % (name, TICK))
    return converted


# -- what the pack must hold ---------------------------------------------------------------------------------------------------

def expected_files(root: pathlib.Path = REPO_ROOT) -> dict:
    """``{path: text}`` for every file this script owns."""
    directory = playbooks_dir(root)
    files, converted = {}, {}
    for name in STARTERS:
        path = directory / f"playbook-{name}.yml"
        text = convert_text(path.read_text(), name)
        converted[name] = convert(yaml.safe_load(text), name)
        files[path] = text
    investigate_defaults = input_defaults(converted["GuardianEvalInvestigate"])
    turn, session = build_turn_playbook(), build_session_playbook()
    investigate = build_investigate_playbook(investigate_defaults, converted)
    resume = build_resume_playbook(converted["GuardianAgentLoop"])
    for new_name, spec in ((TURN_PLAYBOOK, turn), (SESSION_PLAYBOOK, session), (INVESTIGATE_PLAYBOOK, investigate), (RESUME_PLAYBOOK, resume)):
        files[directory / NEW_FILES[new_name]] = dump(spec)
    files[directory / DEPRECATED_FILES[TURN_PLAYBOOK]] = dump(build_turn_playbook(
        deprecated_name(TURN_PLAYBOOK), deprecated_description(TURN_PLAYBOOK, TURN_DESCRIPTION)))
    files[directory / DEPRECATED_FILES[SESSION_PLAYBOOK]] = dump(build_session_playbook(
        deprecated_name(SESSION_PLAYBOOK), deprecated_description(SESSION_PLAYBOOK, SESSION_DESCRIPTION)))
    files[directory / DEPRECATED_FILES[INVESTIGATE_PLAYBOOK]] = dump(build_basic_investigate_playbook(
        investigate_defaults, converted["GuardianAgentLoop"], deprecated_name(INVESTIGATE_PLAYBOOK),
        deprecated_description(INVESTIGATE_PLAYBOOK, INVESTIGATE_BASIC_DESCRIPTION)))
    for name in [MAIN] + TYPES:
        files[directory / copy_file_name(name)] = dump(convert(converted[name], name, rename=True))
    return files


def stale_files(root: pathlib.Path = REPO_ROOT) -> list:
    return [path for path, text in expected_files(root).items() if not path.exists() or path.read_text() != text]


def main(argv=None, root: pathlib.Path = REPO_ROOT) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv not in ([], ["--check"]):
        print("usage: generate_session_playbooks.py [--check]", file=sys.stderr)
        return 2
    if argv == ["--check"]:
        stale = stale_files(root)
        if stale:
            print("generate_session_playbooks.py: %d file(s) differ from what the pack's playbooks produce:" % len(stale))
            for path in stale:
                print("  - %s" % path.relative_to(root))
            print("run: python3 scripts/generate_session_playbooks.py")
            return 1
        print("generate_session_playbooks.py: the %d session playbooks are current" % len(expected_files(root)))
        return 0
    written = 0
    for path, text in expected_files(root).items():
        if not path.exists() or path.read_text() != text:
            path.write_text(text)
            written += 1
            print("generate_session_playbooks.py: wrote %s" % path.relative_to(root))
    print("generate_session_playbooks.py: %d file(s) written" % written)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
