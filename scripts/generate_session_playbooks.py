#!/usr/bin/env python3
"""Generate the "(no scheduling)" playbooks of the XSOAR 6 pack from the pack's own playbooks.

GuardianReasoningTick schedules its next turn through the server. The automation GuardianReasoningTurn (see generate_turn.py) does
one turn and schedules nothing; these playbooks run it in a loop, one model turn per pass. This script writes eleven playbooks:

    Guardian Session Turn (no scheduling)                    one pass: check that the script loads, then one model turn
    Guardian Session (no scheduling)                         reset the stored state, repeat the pass, publish and verify;
                                                              takes the arguments of the tick and replaces a tick task
    Guardian Investigate This Incident (no scheduling)       the per-incident investigation, started by hand
    GuardianTriageAndInvestigateIncident (no scheduling)     copy of the main playbook
    GuardianTriage<Type> (no scheduling)                     copies of the seven type playbooks (data exposure, endpoint,
                                                              identity, network, other, phishing, vulnerability)

A copy has the same tasks as its original, except that the task running GuardianReasoningTick calls "Guardian Session (no scheduling)"
with the same arguments, and the main copy calls the copies of the type playbooks. Every task of a generated playbook has an id of
its own (see task_id): the server keeps one task definition per task id across all playbooks, so a copy that kept the ids of its
original would be given the original's task, or the other way round. The inputs of the three new session playbooks take their
default prompt and skill from GuardianAgentLoop and GuardianEvalInvestigate, so a change to those prompts reaches them.

Which mode the pack ships is the single setting ORIGINALS_USE_NEW_MODE below:

    False (the default)  the original playbooks stay as they are and the copies are written next to them
    True                 the eight original playbooks themselves are changed to call the session playbook, and the copies are
                         not written (a copy that is already there is reported, and deleted by a run without --check)

The generated files are never edited by hand. Playbook layout belongs to the operator, though: if a generated playbook has been
rearranged in a tenant, copy that tenant's `view:` blocks into the file before pushing it.

Usage:
    python3 scripts/generate_session_playbooks.py            write the files
    python3 scripts/generate_session_playbooks.py --check    change nothing; exit 1 and name every file that differs
"""
from __future__ import annotations

import copy
import pathlib
import sys
import uuid

import yaml

#: The one choice of this script. See the module docstring.
ORIGINALS_USE_NEW_MODE = False

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
PACK = "Guardian"
SUFFIX = " (no scheduling)"
TICK = "GuardianReasoningTick"
TURN = "GuardianReasoningTurn"
TURN_PLAYBOOK = "Guardian Session Turn (no scheduling)"
SESSION_PLAYBOOK = "Guardian Session (no scheduling)"
INVESTIGATE_PLAYBOOK = "Guardian Investigate This Incident (no scheduling)"
MAIN = "GuardianTriageAndInvestigateIncident"
TYPES = ["GuardianTriageDataExposure", "GuardianTriageEndpointThreat", "GuardianTriageIdentityThreat", "GuardianTriageNetworkThreat",
         "GuardianTriageOther", "GuardianTriagePhishing", "GuardianTriageVulnerability"]
#: The namespace of the task ids of the generated playbooks. Never change it: every id would change with it.
ID_NAMESPACE = uuid.UUID("5f0e2b9c-7a41-4d3e-9b86-2c1d4a7e8f03")
#: The arguments the session playbook takes: the arguments of the tick that the flow passes.
SESSION_ARGS = ("prompt", "skill", "scope_to_incident", "use_prebuilt", "assessment_mode", "max_ticks", "continue_run_totals")
#: The order of the inputs in the playbook editor.
INPUT_ORDER = ("prompt", "skill", "scope_to_incident", "assessment_mode", "max_ticks", "continue_run_totals", "use_prebuilt")
#: The loop reads Guardian.Loop.step.continue, not Guardian.Step.continue: the last context write of a turn is Guardian.Loop.
CONTINUE_PATH = "Guardian.Loop.step.continue"
LOOP_PAUSE_SECONDS = 15
LOOP_MAX_PASSES = 100

#: File names of the new playbooks, by playbook name.
NEW_FILES = {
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
    "use_prebuilt": "GuardianAgentLoop sets this to true because its earlier tasks build the system prompt and the tool list. These "
                    "playbooks have no such tasks, so the first turn builds them itself (false). Leave it false.",
}
TURN_ID = "1"
PING_ID = "10"
LOOP_ID = "1"
RESET_ID = "20"
PUBLISH_ID = "21"
CLEAR_ID = "3"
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


def copy_file_name(name: str) -> str:
    return f"playbook-{name}NoScheduling.yml"


# -- the three new playbooks ---------------------------------------------------------------------------------------------------

def _position(y: int) -> str:
    return '{\n  "position": {\n    "x": 450,\n    "y": %d\n  }\n}' % y


def _paper() -> str:
    return '{\n  "linkLabelsPosition": {},\n  "paper": {\n    "dimensions": {\n      "height": 385,\n      "width": 380,\n      "x": 450,\n      "y": 50\n    }\n  }\n}'


def _start(next_id: str) -> dict:
    return {"id": "0", "taskid": "", "type": "start",
            "task": {"id": "", "version": -1, "name": "", "iscommand": False, "brand": "", "description": ""},
            "nexttasks": {"#none#": [next_id]}, "separatecontext": False, "view": _position(50)}


def _done() -> dict:
    return {"id": DONE_ID, "taskid": "", "type": "title",
            "task": {"id": "", "version": -1, "name": "Done", "type": "title", "iscommand": False, "brand": ""},
            "separatecontext": False, "view": _position(0)}


def _script_task(ident: str, name: str, description: str, arguments: dict, next_id: str, tolerate_failure: bool) -> dict:
    task = {"id": ident, "taskid": "", "type": "regular",
            "task": {"id": "", "version": -1, "name": name, "description": description, "script": TURN, "type": "regular",
                     "iscommand": False, "brand": ""},
            "scriptarguments": arguments, "nexttasks": {"#none#": [next_id]}, "separatecontext": False, "view": ""}
    if tolerate_failure:
        task["continueonerror"] = True
        task["continueonerrortype"] = "continue"
    return task


def _pass_arguments() -> dict:
    return {name: {"simple": "${inputs.%s}" % name} for name in SESSION_ARGS}


def _inputs(defaults: dict, scope: str) -> list:
    """The inputs of a session playbook. ``defaults`` maps an input name to its default text, or is ``None`` for a playbook whose
    caller passes every input; an input that is absent has no default."""
    values = dict(defaults, scope_to_incident=scope, use_prebuilt="false") if defaults is not None else {}
    return [{"key": name, "value": {"simple": values[name]} if values.get(name) not in (None, "") else {}, "required": False,
             "description": INPUT_DESCRIPTIONS[name], "playbookInputQuery": None} for name in INPUT_ORDER]


def _layout(spec: dict) -> None:
    """One column, in the order the tasks run."""
    tasks = spec["tasks"]
    order, current = [], spec["starttaskid"]
    while current and current not in order:
        order.append(current)
        targets = (tasks[current].get("nexttasks") or {}).get("#none#") or []
        current = targets[0] if targets else None
    for position, ident in enumerate(order):
        tasks[ident]["view"] = _position(50 + 175 * position)


def build_turn_playbook(defaults: dict) -> dict:
    tasks = {
        "0": _start(PING_ID),
        PING_ID: _script_task(
            PING_ID, "Check that the turn script loads",
            "Runs the turn script with session_action=ping, which does nothing else. If the script cannot run at all (an import error, "
            "a missing script) this task fails and, because errors are not tolerated here, the loop stops at once instead of "
            "repeating a pass that cannot work.", {"session_action": {"simple": "ping"}}, TURN_ID, False),
        TURN_ID: _script_task(
            TURN_ID, "Run one Guardian model turn",
            "Runs one model turn and saves Guardian.Loop and Guardian.Step. A failure here is tolerated so the loop above can read "
            "Guardian.Loop and decide.", _pass_arguments(), DONE_ID, True),
        DONE_ID: _done(),
    }
    spec = {
        "id": TURN_PLAYBOOK, "version": -1, "name": TURN_PLAYBOOK,
        "description": "One pass of a Guardian model session, without any scheduling: a task runs GuardianReasoningTurn (the "
                       "reasoning script made for sub-playbooks), which makes one model turn, runs the tools the model asks for "
                       "through the security gate, saves the session state in Guardian.Loop and reports in Guardian.Step whether "
                       "another turn is wanted. It is the body that 'Guardian Session (no scheduling)' repeats.",
        "starttaskid": "0", "tasks": tasks, "view": _paper(), "inputs": _inputs(defaults, "false"),
        "outputs": [{"contextPath": "Guardian.Step", "description": "The last pass's result: run_id, status (running, done, stopped, "
                     "error, unknown), turns_run, continue, reason and elapsed_seconds.", "type": "unknown"}],
        "fromversion": "6.10.0", "marketplaces": ["xsoar"]}
    _layout(spec)
    own_ids(spec)
    return spec


def _loop_condition(path: str, value: str) -> dict:
    return {"operator": "isEqualString", "left": {"value": {"simple": path}, "iscontext": True},
            "right": {"value": {"simple": value}}, "ignorecase": True}


def build_session_playbook(defaults: dict | None, name: str = SESSION_PLAYBOOK, scope: str = "false", description: str = "",
                           clear_context: bool = False) -> dict:
    loop_next = PUBLISH_ID
    first = CLEAR_ID if clear_context else RESET_ID
    tasks = {
        "0": _start(first),
        RESET_ID: _script_task(
            RESET_ID, "Reset the stored session state",
            "Empties the List copy of the session state of this incident (guardian_loopstate_<incident id>), so that a new session "
            "does not resume an earlier one. The context copy is cleared before this task.", {"session_action": {"simple": "reset"}},
            LOOP_ID, True),
        LOOP_ID: {
            "id": LOOP_ID, "taskid": "", "type": "playbook",
            "task": {"id": "", "version": -1, "name": "Run the session in a loop",
                     "description": "Repeats '%s' until the session has ended. The exit condition reads the incident's own context."
                                    % TURN_PLAYBOOK,
                     "playbookName": TURN_PLAYBOOK, "type": "playbook", "iscommand": False, "brand": ""},
            "nexttasks": {"#none#": [loop_next]}, "scriptarguments": _pass_arguments(), "separatecontext": False,
            "continueonerror": False,
            "loop": {"iscommand": False, "exitCondition": "", "wait": LOOP_PAUSE_SECONDS, "max": LOOP_MAX_PASSES,
                     "builtincondition": [[_loop_condition("Guardian.Loop.status", "done"), _loop_condition("Guardian.Loop.status", "stopped"),
                                           _loop_condition("Guardian.Loop.status", "error"), _loop_condition(CONTINUE_PATH, "false")]]},
            "view": ""},
        PUBLISH_ID: _script_task(
            PUBLISH_ID, "Publish the final session state",
            "Writes the stored session state into Guardian.Loop in the incident context and reads it back from the server (up to three "
            "attempts, 5 s apart), so that layouts and later tasks see the finished session even if the last turn's context write "
            "was lost.", {"session_action": {"simple": "publish"}}, DONE_ID, True),
        DONE_ID: _done(),
    }
    if clear_context:
        tasks[CLEAR_ID] = {
            "id": CLEAR_ID, "taskid": "", "type": "regular",
            "task": {"id": "", "version": -1, "name": "Clear the previous session state",
                     "description": "Deletes Guardian.Loop and Guardian.Step, the state of an earlier session on this incident. Without "
                                    "this the reasoning script refuses to start on an incident whose earlier session has a final status.",
                     "script": "DeleteContext", "type": "regular", "iscommand": False, "brand": ""},
            "nexttasks": {"#none#": [RESET_ID]},
            "scriptarguments": {"key": {"simple": "Guardian.Loop,Guardian.Step"}, "subplaybook": {"simple": "no"}},
            "separatecontext": False, "continueonerror": True, "continueonerrortype": "continue", "view": ""}
    spec = {
        "id": name, "version": -1, "name": name, "description": description, "starttaskid": "0", "tasks": tasks, "view": _paper(),
        "inputs": _inputs(defaults, scope),
        "outputs": [{"contextPath": "Guardian.Step", "description": "The last pass's result: run_id, status, turns_run, continue, "
                     "reason and elapsed_seconds.", "type": "unknown"}],
        "fromversion": "6.10.0", "marketplaces": ["xsoar"]}
    _layout(spec)
    own_ids(spec)
    return spec


SESSION_DESCRIPTION = (
    "A Guardian model session without command polling, as a sub-playbook. It takes the arguments of GuardianReasoningTick and is "
    "meant to replace a GuardianReasoningTick task: it resets the stored copy of the session state, repeats '%s' with a 15 s pause "
    "(each pass is one model turn, at most 100 passes) until the session is done, stopped or in error, then publishes the final "
    "state into Guardian.Loop in the incident context and verifies it landed, so the tasks after it read Guardian.Loop as they do "
    "after the tick. It does not clear the old Guardian.Loop; the calling playbook does that before it." % TURN_PLAYBOOK)

INVESTIGATE_DESCRIPTION = (
    "Investigates THIS incident with a Guardian model session, without command polling: clears the old session state, then repeats "
    "'%s' with a 15 s pause until the session is done, stopped or in error (at most 100 passes). The prompt, the skill and the "
    "verdict block are those of the pack's per-incident investigation playbook (GuardianEvalInvestigate); scope_to_incident is "
    "true, so the session reads only this incident. Start it with !setPlaybook name=\"%s\". Do not start it while another Guardian "
    "session runs on the incident." % (TURN_PLAYBOOK, INVESTIGATE_PLAYBOOK))


def input_defaults(spec: dict) -> dict:
    return {item["key"]: (item.get("value") or {}).get("simple") for item in spec["inputs"]}


# -- the copies of the originals -----------------------------------------------------------------------------------------------

def tick_tasks(spec: dict) -> list:
    return [(ident, task) for ident, task in spec["tasks"].items() if (task.get("task") or {}).get("script") == TICK]


def convert(spec: dict, name: str, rename: bool) -> dict:
    """``spec`` with its GuardianReasoningTick task replaced by a call to the session playbook. With ``rename`` the result is the
    copy "<name> (no scheduling)", and the main playbook's calls to the type playbooks call the copies. A playbook that no longer
    has a tick task but already calls the session playbook is returned as it is (the originals, once converted)."""
    spec = copy.deepcopy(spec)
    ticks = tick_tasks(spec)
    if not ticks:
        calls = [t for t in spec["tasks"].values() if (t.get("task") or {}).get("playbookName") == SESSION_PLAYBOOK]
        if len(calls) != 1 or rename:
            raise SystemExit("error: %s: expected exactly one %s task, found none, and it is not a converted playbook" % (name, TICK))
        return spec
    if len(ticks) != 1:
        raise SystemExit("error: %s: expected exactly one %s task, found %d" % (name, TICK, len(ticks)))
    ident, task = ticks[0]
    unknown = set(task.get("scriptarguments") or {}) - set(SESSION_ARGS)
    if unknown:
        raise SystemExit("error: %s: the tick task passes arguments the session playbook does not take: %s" % (name, sorted(unknown)))
    inner = task["task"]
    inner.pop("script", None)
    inner.update({"playbookName": SESSION_PLAYBOOK, "type": "playbook", "iscommand": False, "brand": ""})
    task["type"] = "playbook"
    if rename and name == MAIN:
        called = 0
        for other in spec["tasks"].values():
            inner_other = other.get("task") or {}
            if other.get("type") == "playbook" and inner_other.get("playbookName") in TYPES:
                old = inner_other["playbookName"]
                inner_other["playbookName"] = old + SUFFIX
                inner_other["name"] = inner_other.get("name", "").replace(old, old + SUFFIX)
                called += 1
        if called != len(TYPES):
            raise SystemExit("error: %s: expected %d type sub-playbook tasks, found %d" % (name, len(TYPES), called))
    if rename:
        spec["name"] = name + SUFFIX
        if "id" in spec:
            spec["id"] = name + SUFFIX
        own_ids(spec, lambda key, task: task["taskid"])
        spec["description"] = ("(No scheduling variant.) " + str(spec.get("description") or "").strip() +
                               "\n\nThis copy has the same tasks as %s except that the model session runs through the sub-playbook '%s' "
                               "(sub-playbook passes instead of command polling)%s. The original is untouched." % (
                                   name, SESSION_PLAYBOOK, "; the type sub-playbooks it calls are the '(no scheduling)' copies"
                                   if name == MAIN else ""))
    return spec


# -- what the pack must hold ---------------------------------------------------------------------------------------------------

def expected_files(root: pathlib.Path = REPO_ROOT, originals_use_new_mode: bool = ORIGINALS_USE_NEW_MODE) -> dict:
    """``{path: text}`` for every file this script owns; the text is ``None`` for a file that must not exist."""
    directory = playbooks_dir(root)
    triage_defaults = input_defaults(load_playbook(root, "GuardianAgentLoop"))
    investigate_defaults = input_defaults(load_playbook(root, "GuardianEvalInvestigate"))
    files = {
        directory / NEW_FILES[TURN_PLAYBOOK]: dump(build_turn_playbook(triage_defaults)),
        directory / NEW_FILES[SESSION_PLAYBOOK]: dump(build_session_playbook(None, description=SESSION_DESCRIPTION)),
        directory / NEW_FILES[INVESTIGATE_PLAYBOOK]: dump(build_session_playbook(
            investigate_defaults, name=INVESTIGATE_PLAYBOOK, scope="true", description=INVESTIGATE_DESCRIPTION, clear_context=True)),
    }
    for name in [MAIN] + TYPES:
        original = load_playbook(root, name)
        copy_path = directory / copy_file_name(name)
        if originals_use_new_mode:
            files[directory / f"playbook-{name}.yml"] = dump(convert(original, name, rename=False))
            files[copy_path] = None
        else:
            files[copy_path] = dump(convert(original, name, rename=True))
    return files


def stale_files(root: pathlib.Path = REPO_ROOT, originals_use_new_mode: bool = ORIGINALS_USE_NEW_MODE) -> list:
    stale = []
    for path, text in expected_files(root, originals_use_new_mode).items():
        if text is None:
            if path.exists():
                stale.append(path)
        elif not path.exists() or path.read_text() != text:
            stale.append(path)
    return stale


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
        if text is None:
            if path.exists():
                path.unlink()
                print("generate_session_playbooks.py: deleted %s" % path.relative_to(root))
        elif not path.exists() or path.read_text() != text:
            path.write_text(text)
            written += 1
            print("generate_session_playbooks.py: wrote %s" % path.relative_to(root))
    print("generate_session_playbooks.py: %d file(s) written" % written)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
