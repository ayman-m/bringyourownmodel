"""Tests for GuardianReasoningTurn, the generated one-turn automation (scripts/generate_turn.py builds it from the tick).

The script is executed with the real CommonServerPython and the stock demistomock; guardian_reasoning_tick_run is replaced by a
fake turn that does what the tick does at its end: the late-chat merge, then the persist. The drift test at the top fails when the
generated files are not what the tick and scripts/guardian_turn_tail.py produce.
"""
import importlib.util
import json
import re
from pathlib import Path

import pytest
import yaml

import demistomock as demisto_mock

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[3]
SPEC = importlib.util.spec_from_file_location("generate_turn_under_test", REPO_ROOT / "scripts" / "generate_turn.py")
generate_turn = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(generate_turn)


@pytest.fixture(autouse=True)
def pauses(monkeypatch):
    """The script pauses between the tries of a save and of a publish: record the pauses, never sleep."""
    import time

    seen = []
    monkeypatch.setattr(time, "sleep", seen.append)
    return seen


@pytest.fixture(scope="module")
def script():
    return (HERE / "GuardianReasoningTurn.py").read_text()


@pytest.fixture()
def ns(script):
    space = {"__name__": "turn_under_test"}
    exec(compile(script, "GuardianReasoningTurn.py", "exec"), space)
    return space


class FakeServer:
    """The commands the script uses (getList, setList, createList, getContext) and the context writes, in order."""

    def __init__(self, monkeypatch, context_loop=None, list_text=None, committed=None, list_write_fails=False, lands_after=0):
        self.calls = []
        self.ctx_writes = []
        self.lists = {} if list_text is None else {"guardian_loopstate_77": list_text}
        self.context_loop = context_loop          # what demisto.context() and the first getContext hold
        self.committed = committed
        self.list_write_fails = list_write_fails
        self.lands_after = lands_after            # writes of Guardian.Loop to ignore before one lands
        self.posted = []
        self.schedules = []                       # every scheduleEntry the script asked for
        self.schedule_reply = "ok"                # "ok", "error", "raise" or "no id"
        self.field_writes = []                    # the custom fields each save of the incident wrote, in order
        self.incident_fields = {}
        monkeypatch.setattr(demisto_mock, "executeCommand", self.execute)
        monkeypatch.setattr(demisto_mock, "setContext", self.set_context)
        monkeypatch.setattr(demisto_mock, "error", lambda *a, **k: None)
        monkeypatch.setattr(demisto_mock, "incident", lambda: {"id": "77"})
        monkeypatch.setattr(demisto_mock, "results", lambda value: self.posted.append(value))
        monkeypatch.setattr(demisto_mock, "context", lambda: {"Guardian": {"Loop": context_loop}} if context_loop is not None else {})

    def set_context(self, key, value):
        self.ctx_writes.append((key, json.loads(json.dumps(value))))
        if key == "Guardian.Loop":
            if self.lands_after > 0:
                self.lands_after -= 1
            else:
                self.committed = json.loads(json.dumps(value))

    def execute(self, command, args):
        self.calls.append((command, dict(args)))
        name = args.get("listName")
        if command == "getList":
            if name not in self.lists:
                return [{"Type": 4, "ContentsFormat": "text", "Contents": "Item not found (9)"}]
            return [{"Type": 1, "ContentsFormat": "text", "Contents": self.lists[name]}]
        if command in ("setList", "createList"):
            if self.list_write_fails:
                return [{"Type": 4, "ContentsFormat": "text", "Contents": "disk full"}]
            if command == "setList" and name not in self.lists:
                return [{"Type": 4, "ContentsFormat": "text", "Contents": "Item not found (9)"}]
            self.lists[name] = args["listData"]
            return [{"Type": 1, "ContentsFormat": "text", "Contents": "Done"}]
        if command == "scheduleEntry":
            self.schedules.append(dict(args))
            if self.schedule_reply == "raise":
                raise RuntimeError("the scheduler fell over")
            if self.schedule_reply == "error":
                return [{"Type": 4, "ContentsFormat": "text", "Contents": "scheduling is not available"}]
            if self.schedule_reply == "no id":
                return [{"Type": 1, "ContentsFormat": "text", "Contents": "scheduled"}]
            return [{"Type": 1, "ContentsFormat": "json", "Contents": {"id": "entry-{}@77".format(len(self.schedules))}}]
        if command == "getContext":
            loop = self.committed if self.committed is not None else self.context_loop
            return [{"Type": 1, "ContentsFormat": "json", "Contents": {"context": {"Guardian": {"Loop": loop} if loop is not None else {}}}}]
        if command == "demisto-api-post":
            body = json.loads(args["body"])
            if args["uri"] == "/incidents/search":
                found = [{"id": "77", "version": 1, "CustomFields": dict(self.incident_fields)}]
                return [{"Type": 1, "ContentsFormat": "json", "Contents": {"response": {"total": 1, "data": found}}}]
            if args["uri"] == "/incident":
                self.incident_fields.update(body.get("CustomFields") or {})
                self.field_writes.append(dict(body.get("CustomFields") or {}))
                return [{"Type": 1, "ContentsFormat": "json", "Contents": {"response": body}}]
        return []

    def run_statuses(self):
        """The `guardianrunstatus` values written, in order."""
        return [fields["guardianrunstatus"] for fields in self.field_writes if "guardianrunstatus" in fields]

    def names(self):
        return [c for c, _ in self.calls]

    def final_loop_write(self):
        return [v for k, v in self.ctx_writes if k == "Guardian.Loop"][-1]


def run_turn(ns, server, monkeypatch, state=None, merge=True, status_after="running", args=None, seen=None, job_name=None, raises=None,
             reschedule=None, narration="tick: called ip 198.51.100.23", during=None):
    """Run main() with a fake turn. `seen` collects what the turn could read of Guardian.Loop. `reschedule` overrides whether the
    fake turn asks for another one (by default it does when `status_after` is running). `during` runs in the middle of the turn,
    before its state is saved."""
    monkeypatch.setattr(demisto_mock, "args", lambda: dict({"prompt": "p"}, **(args or {})))

    def fake_run(a):
        if during:
            during()
        if raises:
            raise raises
        if seen is not None:
            seen["loop"] = ns["guardian_ctx_read"]("Loop")
            seen["tick"] = ns["guardian_ctx_read"]("Loop.tick")
        if state is None:
            return {"reschedule": False, "narration": narration if narration != "tick: called ip 198.51.100.23" else "nothing to do",
                    "cadence": None, "next_args": {}, "loop_state": None}
        if merge:
            ns["guardian_tick_persist_with_merge"](state, 0, "77")
        else:
            ns["guardian_tick_persist"](state)
        return {"reschedule": (status_after == "running") if reschedule is None else reschedule, "narration": narration, "cadence": 15,
                "next_args": {}, "loop_state": state}

    ns["guardian_reasoning_tick_run"] = fake_run
    ns["guardian_tick_resolve_job_name"] = lambda: job_name
    reported = []
    ns["guardian_tick_report_job_guard"] = lambda name, status: reported.append((name, status))
    ns["main"]()
    return reported


def packed(ns, state):
    return ns["guardian_loopstate_pack"](state)


def state_of(tick, session="s1", status="running", **extra):
    return dict({"status": status, "run_id": "77", "tick": tick, "session_id": session, "messages": [{"role": "user", "content": "x"}]}, **extra)


# -- the generated files ------------------------------------------------------------------------------------------------------
def test_the_generated_files_are_current():
    stale = generate_turn.stale_files(REPO_ROOT)
    assert stale == [], "run python3 scripts/generate_turn.py: " + ", ".join(str(p.relative_to(REPO_ROOT)) for p in stale)


def test_the_generated_script_has_no_scheduling_code(script):
    body = script.split("\ndef main():\n")[1]
    assert "ScheduledCommand(" not in body and "guardian_tick_poll_timeout" not in body and "scheduled_command" not in body


def test_the_generated_yml_describes_a_one_turn_script_without_polling():
    spec = yaml.safe_load((HERE / "GuardianReasoningTurn.yml").read_text())
    assert spec["script"] == "-" and "polling" not in spec and spec["timeout"] == "600ns"
    assert spec["name"] == spec["commonfields"]["id"] == "GuardianReasoningTurn"
    assert spec["dockerimage"] == "demisto/python3:3.11.10.116949" and "runas" not in spec
    assert next(a for a in spec["args"] if a["name"] == "prompt")["required"] is False
    action = next(a for a in spec["args"] if a["name"] == "session_action")
    assert action["predefined"] == ["begin", "check", "publish", "reset", "ping"]
    assert [a["name"] for a in spec["args"]][-3:] == ["driver", "resume", "loop_max"]
    assert next(a for a in spec["args"] if a["name"] == "loop_max")["defaultValue"] == "100"
    assert "chain_token" not in [a["name"] for a in spec["args"]]
    assert {"Guardian.Session.ok", "Guardian.Wait.resolved", "Guardian.Step.waiting"} <= {o["contextPath"] for o in spec["outputs"]}
    assert {"Guardian.Step.continue", "Guardian.Loop.step", "Guardian.Step.state_source"} <= {o["contextPath"] for o in spec["outputs"]}


def test_the_script_keeps_the_platform_imports_of_the_split_layout(script):
    assert "import demistomock as demisto  # noqa: F401\n" in script
    assert "from CommonServerPython import *  # noqa: F401\n" in script


def test_everything_between_the_docstring_and_main_is_the_ticks_own_code(script):
    tick = (HERE.parent / "GuardianReasoningTick" / "GuardianReasoningTick.py").read_text().split("\ndef main():\n")[0]
    tick_code = tick[tick.index('"""', 3) + 3:]
    turn_code = script.split("\ndef main():\n")[0]
    assert turn_code[turn_code.index('"""', 3) + 3:].startswith(tick_code.rstrip("\n"))


def test_the_shared_block_in_the_script_is_the_one_inject_common_writes(script):
    spec = importlib.util.spec_from_file_location("inject_common_under_test", REPO_ROOT / "scripts" / "inject_common.py")
    inject = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(inject)
    common = REPO_ROOT / "Packs" / "Guardian" / "Scripts" / "GuardianCommon" / "GuardianCommon.py"
    block = inject.extract_common_block(common.read_text(), common)
    existing, expected = inject.rendered_injection(HERE / "GuardianReasoningTurn.py", block)
    assert existing == expected


# -- the end of a turn: entries first, the context last, the Loop write the very last -----------------------------------------
def test_a_turn_that_wants_another_one_writes_step_and_then_loop_last(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(1))
    run_turn(ns, server, monkeypatch, state_of(2))
    assert [k for k, _ in server.ctx_writes] == ["Guardian.Step", "Guardian.Loop"]
    loop = server.final_loop_write()
    assert loop["tick"] == 2 and loop["step"]["continue"] is True and loop["step"]["status"] == "running" and loop["step"]["reason"] == "turns_done"
    assert server.ctx_writes[0][1] == loop["step"]
    # no entry carries a context output: nothing may come after the Loop write
    for entry in server.posted:
        assert not entry.get("EntryContext")
        assert not any(key in entry for key in ("PollingCommand", "NextRun", "PollingArgs", "Timeout", "PollingItemsRemaining"))
    assert any("Guardian step: 1 turn(s) run in" in str(e.get("HumanReadable")) for e in server.posted)


def test_the_state_is_not_written_to_the_context_while_the_turn_runs(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(1))
    original = ns["main"]
    seen_at_persist = []

    def watching(*a, **k):
        pass

    run_turn(ns, server, monkeypatch, state_of(2))
    order = server.names()
    assert "setList" in order  # the List copy is written during the turn, the context copy only at the end
    assert server.ctx_writes[-1][0] == "Guardian.Loop"


def test_a_turn_with_nothing_to_say_posts_no_empty_entry(ns, monkeypatch):
    # a run that only waits for an approval or an answer has an empty narration: no entry is posted for it
    server = FakeServer(monkeypatch, context_loop=state_of(1))
    run_turn(ns, server, monkeypatch, state_of(2), narration="")
    texts = [str(e.get("HumanReadable") or e.get("Contents") or "") for e in server.posted]
    assert texts and all(text.strip() for text in texts)
    assert any("Guardian step:" in text for text in texts)


def test_a_concluding_turn_reports_to_the_job_guard_and_ends_with_the_final_state(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(4))
    state = state_of(5, status="done", verdict={"verdict": "Inconclusive", "confidence": 20}, cost_usd=0.1)
    reported = run_turn(ns, server, monkeypatch, state, status_after="done", job_name="job1")
    loop = server.final_loop_write()
    assert loop["status"] == "done" and loop["verdict"]["verdict"] == "Inconclusive" and loop["step"]["continue"] is False
    assert loop["step"]["reason"] == "session_ended" and reported == [("job1", "done")]
    assert all(not e.get("EntryContext") for e in server.posted)


def test_a_refused_turn_writes_step_only_when_it_has_no_state(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(3, status="stopped"), list_text="x")
    run_turn(ns, server, monkeypatch, None)
    assert [k for k, _ in server.ctx_writes] == ["Guardian.Step"]
    fields = server.ctx_writes[0][1]
    assert fields["status"] == "stopped" and fields["continue"] is False and fields["reason"] == "session_ended"


def test_a_first_turn_that_fails_before_a_session_exists_ends_the_loop_with_a_minimal_error_state(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None)
    run_turn(ns, server, monkeypatch, None, narration="'prompt' is required on the first tick\nsecond line")
    assert [k for k, _ in server.ctx_writes] == ["Guardian.Step", "Guardian.Loop"]  # the Loop write is the last one
    step = server.ctx_writes[0][1]
    assert step["status"] == "error" and step["continue"] is False and step["state_source"] == "none"
    loop = server.final_loop_write()
    assert loop["status"] == "error" and loop["tick"] == 0 and loop["run_id"] == "77"
    assert loop["stall_reason"] == "'prompt' is required on the first tick" and loop["step"] == step
    assert loop["session_id"].startswith("no-session-") and set(loop) == {"status", "tick", "run_id", "session_id", "stall_reason", "step"}


def test_the_minimal_error_state_is_never_written_to_the_list(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None)
    run_turn(ns, server, monkeypatch, None)
    assert ns["guardian_loopstate_unpack"](server.lists.get("guardian_loopstate_77")) is None  # no state in the List


def test_a_first_turn_that_failed_has_no_stall_reason_text_of_its_own_when_the_narration_is_empty(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None)
    run_turn(ns, server, monkeypatch, None, narration="\n  \n")
    assert server.final_loop_write()["stall_reason"] == "the first turn failed before a session started"


def test_the_session_playbook_loop_ends_on_the_minimal_error_state():
    """Read the exit conditions of the generated session playbook and check that the state a failed first turn leaves satisfies one."""
    playbook = yaml.safe_load((HERE.parent.parent / "Playbooks" / "playbook-GuardianSession.yml").read_text())
    loop = playbook["tasks"]["1"]["loop"]
    groups = loop["builtincondition"]
    assert len(groups) == 1  # one group: its conditions are alternatives, any one ends the loop
    context = {"Guardian.Loop.status": "error"}
    ends = [c for c in groups[0] if c["left"]["value"]["simple"] in context
            and str(c["right"]["value"]["simple"]).lower() == context[c["left"]["value"]["simple"]].lower()]
    assert ends, "no exit condition matches Guardian.Loop.status == error"


def test_publish_after_a_failed_first_turn_reports_cleanly(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None)
    run_turn(ns, server, monkeypatch, None)
    server.posted.clear()
    monkeypatch.setattr(demisto_mock, "args", lambda: {"session_action": "publish"})
    ns["main"]()  # return_error would exit the script
    assert any("Nothing to publish" in str(e.get("HumanReadable")) for e in server.posted if isinstance(e, dict))
    assert not any(isinstance(e, dict) and e.get("Type") == 4 for e in server.posted)


def test_a_refused_turn_that_leaves_a_running_session_ends_it_with_status_error(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(3), list_text=packed(ns, state_of(3)))
    run_turn(ns, server, monkeypatch, None, narration="the kill switch halted the turn")
    loop = server.final_loop_write()
    assert loop["status"] == "error" and loop["tick"] == 3 and loop["session_id"] == "s1"
    assert "ended without asking for another turn while the session was still 'running'" in loop["stall_reason"]
    assert "the kill switch halted the turn" in loop["stall_reason"]
    assert server.ctx_writes[0][1]["status"] == "error" == loop["step"]["status"]


def test_a_first_turn_with_no_prompt_still_asks_for_one(script):
    resumed = script.split("if not isinstance(loop_state, dict) or not loop_state.get(\"messages\"):")[1].split("prompt_arg = args.get(\"prompt\")")
    assert len(resumed) == 2 and "'prompt' is required on the first tick" in script


def test_an_exception_writes_step_and_the_error_and_puts_the_names_back(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(1))
    original = (ns["guardian_ctx_read"], ns["guardian_ctx_write"], ns["guardian_tick_read_context_fresh"], ns["guardian_tick_merge_late_pending_input"])
    with pytest.raises(SystemExit):
        run_turn(ns, server, monkeypatch, raises=RuntimeError("boom"))
    fields = server.ctx_writes[0][1]
    assert fields["status"] == "error" and fields["continue"] is False and fields["reason"] == "tick_error"
    assert any(isinstance(p, dict) and p.get("Type") == 4 and "boom" in str(p.get("Contents")) for p in server.posted)
    assert (ns["guardian_ctx_read"], ns["guardian_ctx_write"], ns["guardian_tick_read_context_fresh"], ns["guardian_tick_merge_late_pending_input"]) == original


def test_the_names_are_put_back_after_a_normal_turn(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(1))
    original = (ns["guardian_ctx_read"], ns["guardian_ctx_write"], ns["guardian_tick_read_context_fresh"], ns["guardian_tick_merge_late_pending_input"])
    run_turn(ns, server, monkeypatch, state_of(2))
    assert (ns["guardian_ctx_read"], ns["guardian_ctx_write"], ns["guardian_tick_read_context_fresh"], ns["guardian_tick_merge_late_pending_input"]) == original


# -- a session that cannot continue is never left running ---------------------------------------------------------------------
def test_a_turn_that_ends_without_asking_for_another_one_while_running_ends_the_session_with_status_error(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(1))
    run_turn(ns, server, monkeypatch, state_of(2), reschedule=False, narration="tick 2: nothing left to schedule")
    assert [k for k, _ in server.ctx_writes] == ["Guardian.Step", "Guardian.Loop"]
    step, loop = server.ctx_writes[0][1], server.final_loop_write()
    assert step["status"] == "error" and step["reason"] == "no_reschedule" and step["continue"] is False
    assert loop["status"] == "error" == loop["step"]["status"] and loop["tick"] == 2 and loop["session_id"] == "s1"
    assert "ended without asking for another turn while the session was still 'running'" in loop["stall_reason"]
    assert "tick 2: nothing left to schedule" in loop["stall_reason"]
    assert loop["messages"] == state_of(2)["messages"]  # the transcript is kept


def test_the_list_copy_of_a_session_that_cannot_continue_carries_the_error_too(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(1))
    run_turn(ns, server, monkeypatch, state_of(2), reschedule=False)
    stored = ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"])
    assert stored["status"] == "error" and stored["tick"] == 2 and "ended without asking" in stored["stall_reason"]
    assert json.loads(server.lists["guardian_loopstate_77"])["status"] == "error"
    assert "inflight" not in json.loads(server.lists["guardian_loopstate_77"])
    assert server.ctx_writes[0][1]["list_saved"] is True


def test_an_exception_leaves_the_session_in_status_error_in_the_state_too(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(1), list_text=packed(ns, state_of(1)))
    with pytest.raises(SystemExit):
        run_turn(ns, server, monkeypatch, raises=RuntimeError("boom"))
    step, loop = server.ctx_writes[0][1], server.final_loop_write()
    assert step["status"] == "error" == loop["status"] == loop["step"]["status"]
    assert "the turn raised an exception" in loop["stall_reason"] and "boom" in loop["stall_reason"]
    assert ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"])["status"] == "error"


def test_a_turn_that_asks_for_another_one_is_left_running(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(1))
    run_turn(ns, server, monkeypatch, state_of(2))
    loop = server.final_loop_write()
    assert loop["status"] == "running" and "stall_reason" not in loop and loop["step"]["status"] == "running"
    assert ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"])["status"] == "running"


@pytest.mark.parametrize("status", ["done", "stopped", "error"])
def test_a_session_that_ended_is_not_rewritten_as_an_error(ns, monkeypatch, status):
    server = FakeServer(monkeypatch, context_loop=state_of(1))
    run_turn(ns, server, monkeypatch, state_of(2, status=status), status_after=status, reschedule=False)
    loop = server.final_loop_write()
    assert loop["status"] == status == loop["step"]["status"] and "stall_reason" not in loop


# -- read precedence ----------------------------------------------------------------------------------------------------------
def test_a_list_without_a_token_is_used_when_it_is_the_same_session_and_newer(ns, monkeypatch):
    stored = state_of(5, marker="from-list")
    server = FakeServer(monkeypatch, context_loop=state_of(3, marker="from-context"), list_text=packed(ns, stored))
    seen = {}
    run_turn(ns, server, monkeypatch, state_of(6), seen=seen)
    assert seen["loop"]["marker"] == "from-list" and seen["tick"] == 5
    assert server.ctx_writes[0][1]["state_source"] == "list"


def test_a_list_without_a_token_with_the_same_tick_is_used_and_called_context(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(3), list_text=packed(ns, state_of(3, marker="from-list")))
    seen = {}
    run_turn(ns, server, monkeypatch, state_of(4), seen=seen)
    assert seen["loop"]["marker"] == "from-list" and server.ctx_writes[0][1]["state_source"] == "context"


@pytest.mark.parametrize("stored,context", [
    (state_of(2, marker="old"), state_of(3, marker="ctx")),                       # the List copy is older
    (state_of(9, session="other", marker="old"), state_of(3, marker="ctx")),       # another session
    (state_of(9, marker="x"), state_of(3, status="stopped", marker="ctx")),        # a stop in the context wins
])
def test_the_context_copy_is_used_otherwise_when_the_list_has_no_token(ns, monkeypatch, stored, context):
    server = FakeServer(monkeypatch, context_loop=context, list_text=packed(ns, stored))
    seen = {}
    run_turn(ns, server, monkeypatch, state_of(4), seen=seen)
    assert seen["loop"]["marker"] == "ctx" and server.ctx_writes[0][1]["state_source"] == "context"


@pytest.mark.parametrize("list_text", [None, "{}", "not json", json.dumps({"v": 9, "state": "x"}), json.dumps({"v": 1, "state": "@@@"})])
def test_a_missing_empty_or_damaged_list_is_ignored(ns, monkeypatch, list_text):
    server = FakeServer(monkeypatch, context_loop=state_of(3, marker="ctx"), list_text=list_text)
    seen = {}
    run_turn(ns, server, monkeypatch, state_of(4), seen=seen)
    assert seen["loop"]["marker"] == "ctx"


def test_a_list_without_a_token_is_not_resumed_when_the_context_holds_no_session(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None, list_text=packed(ns, state_of(9)))
    seen = {}
    run_turn(ns, server, monkeypatch, state_of(0, session="new"), seen=seen)
    assert seen["loop"] is None


# -- the write ----------------------------------------------------------------------------------------------------------------
def test_the_state_goes_to_the_list_during_the_turn_and_round_trips(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(1))
    state = state_of(2)
    state["messages"].append({"role": "tool", "content": "log ${incident.id} and ${x.y} " + "z" * 400000})
    run_turn(ns, server, monkeypatch, state)
    # first write: the List does not exist yet, so setList fails and createList makes it
    assert server.names().count("setList") == 2 and server.names().count("createList") == 1  # the start mark, then the result
    value = server.lists["guardian_loopstate_77"]
    assert "${" not in value and len(value) < 20000  # compressed, nothing for the platform to substitute
    back = ns["guardian_loopstate_unpack"](value)
    assert back["messages"][-1]["content"].startswith("log ${incident.id} and ${x.y} z") and len(back["messages"][-1]["content"]) == len(state["messages"][-1]["content"])
    assert json.loads(value)["tick"] == 2 and json.loads(value)["session_id"] == "s1"


def test_a_second_write_uses_setlist_only(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(1), list_text=packed(ns, state_of(1)))
    run_turn(ns, server, monkeypatch, state_of(2))
    assert server.names().count("setList") == 2 and "createList" not in server.names()  # the start mark, then the result


def test_one_fresh_context_read_serves_the_merge_and_the_stop_check(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(1))
    run_turn(ns, server, monkeypatch, state_of(2))
    assert server.names().count("getContext") == 1


def test_a_persist_without_a_merge_reads_the_committed_state_once_itself(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(1))
    run_turn(ns, server, monkeypatch, state_of(2), merge=False)
    assert server.names().count("getContext") == 1


def test_a_committed_stop_wins_in_both_copies(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(1), committed={"status": "stopped", "stall_reason": "stopped by the analyst"})
    run_turn(ns, server, monkeypatch, state_of(5))
    stored = ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"])
    assert stored["status"] == "stopped" and stored["tick"] == 5 and stored["stall_reason"] == "stopped by the analyst"
    loop = server.final_loop_write()
    assert loop["status"] == "stopped" and loop["tick"] == 5 and loop["step"]["status"] == "stopped"


def test_a_running_committed_state_changes_nothing(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(1), committed=state_of(1))
    run_turn(ns, server, monkeypatch, state_of(2, status="done"), status_after="done")
    assert server.final_loop_write()["status"] == "done"


def test_when_the_committed_state_cannot_be_read_the_state_is_still_saved(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(1))
    original = server.execute

    def broken(command, args):
        if command == "getContext":
            return [{"Type": 4, "ContentsFormat": "text", "Contents": "boom"}]
        return original(command, args)

    monkeypatch.setattr(demisto_mock, "executeCommand", broken)
    run_turn(ns, server, monkeypatch, state_of(2))
    assert server.final_loop_write()["tick"] == 2


def test_if_the_list_cannot_be_written_the_session_ends_in_error_in_the_context_copy(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(1), list_write_fails=True)
    run_turn(ns, server, monkeypatch, state_of(2), job_name="job1")
    loop = server.final_loop_write()
    assert loop["tick"] == 2 and loop["step"]["list_saved"] is False
    assert loop["status"] == "error" and loop["stall_reason"] == "the session state could not be saved"
    assert loop["step"]["continue"] is False and loop["step"]["reason"] == "state_not_saved" and loop["step"]["status"] == "error"


def test_the_step_says_where_the_state_came_from_and_how_big_the_list_value_was(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(1))
    run_turn(ns, server, monkeypatch, state_of(2))
    step = server.final_loop_write()["step"]
    assert step["list_saved"] is True and step["list_bytes"] == len(server.lists["guardian_loopstate_77"]) and step["state_source"] == "context"


def test_two_turns_in_one_process_do_not_share_state(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(1), committed={"status": "stopped"})
    run_turn(ns, server, monkeypatch, state_of(2))
    assert server.final_loop_write()["status"] == "stopped"
    server.committed = None
    server.ctx_writes.clear()
    run_turn(ns, server, monkeypatch, state_of(3))
    assert server.final_loop_write()["status"] == "running"


# -- new session and end of session -------------------------------------------------------------------------------------------
def test_publish_writes_the_list_copy_into_the_context_and_checks_it_landed(ns, monkeypatch):
    final = state_of(8, status="done", verdict={"verdict": "Benign"})
    server = FakeServer(monkeypatch, context_loop=state_of(7), list_text=packed(ns, final))
    monkeypatch.setattr(demisto_mock, "args", lambda: {"session_action": "publish"})
    ns["main"]()
    assert [k for k, _ in server.ctx_writes] == ["Guardian.Loop"] and server.final_loop_write()["status"] == "done"
    assert server.committed["tick"] == 8 and any("verified in the context on attempt 1" in str(p.get("HumanReadable")) for p in server.posted)


def test_publish_does_nothing_when_the_context_already_matches(ns, monkeypatch):
    final = state_of(8, status="done")
    server = FakeServer(monkeypatch, context_loop=final, list_text=packed(ns, final), committed=dict(final, step={"continue": False}))
    monkeypatch.setattr(demisto_mock, "args", lambda: {"session_action": "publish"})
    ns["main"]()
    assert server.ctx_writes == []


def test_publish_retries_after_a_pause_when_the_write_did_not_land(ns, monkeypatch):
    final = state_of(8, status="done")
    server = FakeServer(monkeypatch, context_loop=state_of(7), list_text=packed(ns, final), lands_after=1)
    pauses = []
    monkeypatch.setattr("time.sleep", lambda seconds: pauses.append(seconds))
    monkeypatch.setattr(demisto_mock, "args", lambda: {"session_action": "publish"})
    ns["main"]()
    assert len([1 for k, _ in server.ctx_writes if k == "Guardian.Loop"]) == 2 and pauses == [5]
    assert server.committed["tick"] == 8 and any("attempt 2" in str(p.get("HumanReadable")) for p in server.posted)


def test_publish_that_never_lands_is_an_error_after_three_attempts(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(7), list_text=packed(ns, state_of(8, status="done")), lands_after=99)
    monkeypatch.setattr("time.sleep", lambda seconds: None)
    monkeypatch.setattr(demisto_mock, "args", lambda: {"session_action": "publish"})
    with pytest.raises(SystemExit):
        ns["main"]()
    assert len([1 for k, _ in server.ctx_writes if k == "Guardian.Loop"]) == 3


def test_publish_with_no_stored_state_is_not_an_error(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(7))
    monkeypatch.setattr(demisto_mock, "args", lambda: {"session_action": "publish"})
    ns["main"]()
    assert server.ctx_writes == [] and any("Nothing to publish" in str(p.get("HumanReadable")) for p in server.posted)

# -- the repeat guard (T1) ----------------------------------------------------------------------------------------------------
def with_mark(ns, state, turn, attempt, session=None):
    record = json.loads(packed(ns, state))
    record["inflight"] = {"turn": turn, "attempt": attempt, "started_at": "2026-11-12T07:00:00Z"}
    if session:
        record["session_id"] = session
    return json.dumps(record)


def test_a_turn_is_marked_started_before_the_model_call_and_the_mark_is_gone_when_it_finishes(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(1), list_text=packed(ns, state_of(1)))
    marks = []
    original = server.execute

    def spy(command, args):
        if command == "setList":
            marks.append(json.loads(args["listData"]).get("inflight"))
        return original(command, args)

    monkeypatch.setattr(demisto_mock, "executeCommand", spy)
    run_turn(ns, server, monkeypatch, state_of(2))
    assert marks[0] == {"turn": 1, "attempt": 1, "started_at": marks[0]["started_at"], "attempt_started_at": marks[0]["started_at"]} and marks[1] is None
    assert "inflight" not in json.loads(server.lists["guardian_loopstate_77"])


def test_the_first_unfinished_start_is_retried_once_as_attempt_two(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(2), list_text=with_mark(ns, state_of(2), 2, 1))
    marks = []
    original = server.execute

    def spy(command, args):
        if command == "setList":
            marks.append(json.loads(args["listData"]).get("inflight"))
        return original(command, args)

    monkeypatch.setattr(demisto_mock, "executeCommand", spy)
    run_turn(ns, server, monkeypatch, state_of(3))
    assert marks[0]["attempt"] == 2 and server.final_loop_write()["tick"] == 3


def test_the_second_unfinished_start_ends_the_session_with_status_error_and_one_clear_line(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(2), list_text=with_mark(ns, state_of(2), 2, 2))
    ns["guardian_reasoning_tick_run"] = lambda a: (_ for _ in ()).throw(AssertionError("no model call may happen"))
    monkeypatch.setattr(demisto_mock, "args", lambda: {"prompt": "p"})
    ns["main"]()
    lines = [e["HumanReadable"] for e in server.posted if isinstance(e, dict) and "model turn 3 was started 2 times" in str(e.get("HumanReadable"))]
    assert len(lines) == 1 and "time limit" in lines[0] and "turns before it are kept" in lines[0]
    loop = server.final_loop_write()
    assert loop["status"] == "error" and loop["tick"] == 2 and loop["messages"] and "model turn 3" in loop["stall_reason"]
    assert loop["step"]["continue"] is False and loop["step"]["reason"] == "turn_killed" and loop["step"]["status"] == "error"
    stored = ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"])
    assert stored["status"] == "error" and "inflight" not in json.loads(server.lists["guardian_loopstate_77"])
    assert [k for k, _ in server.ctx_writes] == ["Guardian.Step", "Guardian.Loop"]


def test_the_second_start_of_a_turn_keeps_the_time_of_the_first_in_its_mark(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(2), list_text=with_mark(ns, state_of(2), 2, 1))  # attempt 1 started 07:00:00
    marks = []
    original = server.execute

    def spy(command, args):
        if command == "setList":
            marks.append(json.loads(args["listData"]).get("inflight"))
        return original(command, args)

    monkeypatch.setattr(demisto_mock, "executeCommand", spy)
    ns["guardian_tick_now"] = lambda: NOW
    run_turn(ns, server, monkeypatch, state_of(3))
    assert marks[0]["attempt"] == 2 and marks[0]["started_at"] == "2026-11-12T07:00:00Z" and marks[0]["attempt_started_at"] == HEARTBEAT
    # a first start has its own time as both
    server = FakeServer(monkeypatch, context_loop=state_of(1), list_text=packed(ns, state_of(1)))
    marks.clear()
    monkeypatch.setattr(demisto_mock, "executeCommand", spy)
    original = server.execute
    run_turn(ns, server, monkeypatch, state_of(2))
    assert marks[0]["attempt"] == 1 and marks[0]["started_at"] == marks[0]["attempt_started_at"] == HEARTBEAT


def test_the_line_that_ends_the_session_shows_the_first_start_and_counts_the_turn_from_one(ns, monkeypatch):
    # the header's `inflight.turn` counts from 0; the line says "model turn 3" for turn 2, with the first start (not the second attempt's)
    record = json.loads(packed(ns, state_of(2)))
    record["inflight"] = {"turn": 2, "attempt": 2, "started_at": "2026-11-12T07:00:00Z", "attempt_started_at": "2026-11-12T07:09:00Z"}
    server = FakeServer(monkeypatch, context_loop=state_of(2), list_text=json.dumps(record))
    ns["guardian_reasoning_tick_run"] = lambda a: (_ for _ in ()).throw(AssertionError("no model call may happen"))
    monkeypatch.setattr(demisto_mock, "args", lambda: {"prompt": "p"})
    ns["main"]()
    (line,) = [e["HumanReadable"] for e in server.posted if isinstance(e, dict) and "was started 2 times" in str(e.get("HumanReadable"))]
    assert "model turn 3 was started 2 times and never finished (first start 2026-11-12T07:00:00Z)" in line
    assert "07:09:00" not in line and "turn 2" not in line


def test_the_pass_that_ends_the_session_refreshes_the_heartbeat_of_the_header(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(2), list_text=with_mark(ns, state_of(2), 2, 2))
    ns["guardian_reasoning_tick_run"] = lambda a: (_ for _ in ()).throw(AssertionError("no model call may happen"))
    ns["guardian_tick_now"] = lambda: NOW
    monkeypatch.setattr(demisto_mock, "args", lambda: {"prompt": "p"})
    before = json.loads(server.lists["guardian_loopstate_77"]).get("heartbeat")
    ns["main"]()
    header = json.loads(server.lists["guardian_loopstate_77"])
    assert header["status"] == "error" and header["heartbeat"] == HEARTBEAT and before != HEARTBEAT


def test_the_guard_also_covers_a_first_turn_that_has_no_state_yet(ns, monkeypatch):
    record = json.dumps({"v": 1, "saved_at": "x", "inflight": {"turn": 0, "attempt": 2, "started_at": "2026-11-12T07:00:00Z"}})
    server = FakeServer(monkeypatch, context_loop=None, list_text=record)
    ns["guardian_reasoning_tick_run"] = lambda a: (_ for _ in ()).throw(AssertionError("no model call may happen"))
    monkeypatch.setattr(demisto_mock, "args", lambda: {"prompt": "p"})
    ns["main"]()
    loop = server.final_loop_write()
    assert loop["status"] == "error" and "model turn 1 was started 2 times" in loop["stall_reason"] and loop["step"]["continue"] is False


@pytest.mark.parametrize("mark", [{"turn": 1, "attempt": 2}, {"turn": 2, "attempt": 2, "session": "other"}])
def test_a_mark_of_another_turn_or_session_is_stale_and_counts_as_a_first_start(ns, monkeypatch, mark):
    text = with_mark(ns, state_of(2), mark["turn"], mark["attempt"], mark.get("session"))
    server = FakeServer(monkeypatch, context_loop=state_of(2), list_text=text)
    run_turn(ns, server, monkeypatch, state_of(3))
    assert server.final_loop_write()["tick"] == 3 and server.final_loop_write()["status"] == "running"


def test_a_turn_that_writes_no_result_takes_its_mark_out(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(2), list_text=packed(ns, state_of(2)))
    run_turn(ns, server, monkeypatch, None)   # the fake turn returns without a persist (a refused turn)
    assert "inflight" not in json.loads(server.lists["guardian_loopstate_77"])


def test_ping_runs_nothing_else(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(2), list_text=packed(ns, state_of(2)))
    monkeypatch.setattr(demisto_mock, "args", lambda: {"session_action": "ping"})
    ns["main"]()
    assert server.calls == [] and server.ctx_writes == []

# -- the end of a session leaves a stub (T3) ----------------------------------------------------------------------------------
def test_publish_leaves_only_a_stub_in_the_list_and_a_later_run_starts_clean(ns, monkeypatch):
    final = state_of(8, status="done")
    server = FakeServer(monkeypatch, context_loop=state_of(7), list_text=packed(ns, final))
    monkeypatch.setattr(demisto_mock, "args", lambda: {"session_action": "publish"})
    ns["main"]()
    stub = json.loads(server.lists["guardian_loopstate_77"])
    assert stub == {"v": 1, "stub": True, "session_id": "s1", "tick": 8, "status": "done", "saved_at": stub["saved_at"]} and len(server.lists["guardian_loopstate_77"]) < 200
    assert ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"]) is None
    # a new run on the same incident: the first task clears the context, the turn finds no state to resume
    server2 = FakeServer(monkeypatch, context_loop=None, list_text=server.lists["guardian_loopstate_77"])
    seen = {}
    run_turn(ns, server2, monkeypatch, state_of(0, session="new"), seen=seen)
    assert seen["loop"] is None and server2.final_loop_write()["session_id"] == "new"


def test_an_exception_after_the_tick_saved_a_final_state_keeps_that_status_in_the_step_and_the_state(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(1))
    monkeypatch.setattr(demisto_mock, "args", lambda: {"prompt": "p"})

    def fake_run(a):
        ns["guardian_tick_persist_with_merge"](state_of(2, status="done"), 0, "77")
        raise RuntimeError("boom after the conclusion")

    ns["guardian_reasoning_tick_run"] = fake_run
    with pytest.raises(SystemExit):
        ns["main"]()
    step, loop = server.ctx_writes[0][1], server.final_loop_write()
    assert step["status"] == "done" == loop["status"] == loop["step"]["status"]
    assert "stall_reason" not in loop
    assert ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"])["status"] == "done"


# -- the List owns the state, behind a token fence ------------------------------------------------------------------------------
def owned(ns, state, token="tok-1", **header):
    """A List value of a session that was begun: the header names the owner."""
    return ns["guardian_loopstate_pack"](state, dict({"token": token, "driver": "loop", "begun_at": "2026-11-23T10:00:00Z", "passes": 3}, **header))


def header_of(server):
    return json.loads(server.lists["guardian_loopstate_77"])


def test_an_owned_list_resumes_even_when_the_context_copy_is_gone(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(5, marker="from-list")))
    seen = {}
    run_turn(ns, server, monkeypatch, state_of(6), seen=seen)
    assert seen["loop"]["marker"] == "from-list" and seen["tick"] == 5
    assert server.ctx_writes[0][1]["state_source"] == "list"


def test_an_owned_list_is_used_whatever_the_context_copy_says(ns, monkeypatch):
    # a newer tick, another session and a stop of another run in the context: the List is the source of truth
    server = FakeServer(monkeypatch, context_loop=state_of(9, session="other", status="stopped", marker="ctx", session_token="tok-old"),
                        list_text=owned(ns, state_of(2, marker="from-list")))
    seen = {}
    run_turn(ns, server, monkeypatch, state_of(3), seen=seen)
    assert seen["loop"]["marker"] == "from-list" and server.final_loop_write()["status"] == "running"


def test_an_owned_list_without_a_state_is_a_new_session_and_never_falls_back_to_the_context(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(9, marker="old"), list_text=owned(ns, None, status="running", passes=0))
    seen = {}
    run_turn(ns, server, monkeypatch, state_of(0, session="new"), seen=seen)
    assert seen["loop"] is None and seen["tick"] is None
    assert server.ctx_writes[0][1]["state_source"] == "none" and server.final_loop_write()["session_id"] == "new"


def test_a_pass_keeps_the_owner_the_start_time_and_counts_itself(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(5), passes=4, pass_limit=45))
    seen = {}
    run_turn(ns, server, monkeypatch, state_of(6), seen=seen)
    header = header_of(server)
    assert (header["token"], header["driver"], header["begun_at"], header["passes"], header["pass_limit"]) == ("tok-1", "loop", "2026-11-23T10:00:00Z", 5, 45)
    assert header["status"] == "running" and header["tick"] == 6 and header["session_id"] == "s1" and "inflight" not in header
    assert seen["loop"]["passes"] == 5  # the state the tick reads says which pass this is
    state = ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"])
    assert state["session_token"] == "tok-1" and state["driver"] == "loop" and state["passes"] == 5
    mirror = server.final_loop_write()
    assert mirror["session_token"] == "tok-1" and mirror["driver"] == "loop" and mirror["passes"] == 5


def test_the_start_mark_writes_the_heartbeat_and_the_pass_count_with_the_header_intact(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(5), passes=7, heartbeat="2026-11-23T10:05:00Z"))
    marks = []
    original = server.execute

    def spy(command, args):
        if command == "setList":
            marks.append(json.loads(args["listData"]))
        return original(command, args)

    monkeypatch.setattr(demisto_mock, "executeCommand", spy)
    run_turn(ns, server, monkeypatch, state_of(6))
    mark = marks[0]
    assert mark["inflight"]["turn"] == 5 and mark["passes"] == 8 and mark["token"] == "tok-1" and mark["begun_at"] == "2026-11-23T10:00:00Z"
    assert mark["heartbeat"] != "2026-11-23T10:05:00Z" and mark["heartbeat"].endswith("Z")


def test_a_session_without_a_token_is_adopted_with_a_first_write_against_an_absent_token(ns, monkeypatch):
    # an older version began this session: the List has no token, the context copy and the List copy are chosen as before
    server = FakeServer(monkeypatch, context_loop=state_of(3), list_text=packed(ns, state_of(3, marker="from-list")))
    seen = {}
    run_turn(ns, server, monkeypatch, state_of(4), seen=seen)
    header = header_of(server)
    assert len(header["token"]) == 32 and header["driver"] == "loop" and header["passes"] == 4  # an older state starts at its turn count
    assert seen["loop"]["marker"] == "from-list" and seen["loop"]["passes"] == 4
    assert ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"])["session_token"] == header["token"]
    assert server.final_loop_write()["session_token"] == header["token"]
    # the next pass owns it
    again = FakeServer(monkeypatch, context_loop=server.final_loop_write(), list_text=server.lists["guardian_loopstate_77"])
    run_turn(ns, again, monkeypatch, state_of(5))
    assert header_of(again)["token"] == header["token"] and header_of(again)["passes"] == 5


def test_a_first_turn_of_a_session_that_was_never_begun_makes_its_own_token(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None)
    run_turn(ns, server, monkeypatch, state_of(0))
    header = header_of(server)
    assert len(header["token"]) == 32 and header["passes"] == 1


def test_a_pass_whose_session_was_begun_again_before_it_saved_writes_nothing_more(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(5)))
    newer = owned(ns, None, token="tok-2", status="running", passes=0)

    def begin_again():
        server.lists["guardian_loopstate_77"] = newer

    run_turn(ns, server, monkeypatch, state_of(6), during=begin_again, job_name="job1")
    assert server.lists["guardian_loopstate_77"] == newer  # the newer session's List was not overwritten, the mark was not removed over it
    assert server.ctx_writes == []                         # no Guardian.Step, no Guardian.Loop
    lines = [e for e in server.posted if isinstance(e, dict) and "superseded by a newer run" in str(e.get("HumanReadable"))]
    assert len(lines) == 1 and lines[0]["Contents"]["continue"] is False and lines[0]["Contents"]["reason"] == "superseded"
    assert not any("Guardian step:" in str(e.get("HumanReadable")) for e in server.posted if isinstance(e, dict))


def test_a_pass_that_finds_the_list_taken_over_at_the_mark_stops_before_the_model_call(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(5)))
    original = server.execute
    reads = []

    def swap_after_the_install_read(command, args):
        result = original(command, args)
        if command == "getList":
            reads.append(1)
            if len(reads) == 1:  # the install has read it: a newer session writes its header now
                server.lists["guardian_loopstate_77"] = owned(ns, None, token="tok-2", status="running", passes=0)
        return result

    monkeypatch.setattr(demisto_mock, "executeCommand", swap_after_the_install_read)
    ns["guardian_reasoning_tick_run"] = lambda a: (_ for _ in ()).throw(AssertionError("no model call may happen"))
    monkeypatch.setattr(demisto_mock, "args", lambda: {"prompt": "p"})
    ns["main"]()
    assert header_of(server)["token"] == "tok-2" and "state" not in header_of(server) and server.ctx_writes == []
    assert any("superseded by a newer run" in str(e.get("HumanReadable")) for e in server.posted if isinstance(e, dict))


def test_a_refused_pass_does_not_remove_its_mark_over_a_newer_session(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(5)))
    newer = owned(ns, None, token="tok-2", status="running", passes=0)
    run_turn(ns, server, monkeypatch, None, during=lambda: server.lists.__setitem__("guardian_loopstate_77", newer))
    assert server.lists["guardian_loopstate_77"] == newer and server.ctx_writes == []


def test_a_tick_that_reports_itself_superseded_ends_the_pass_without_writes(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(5)))
    monkeypatch.setattr(demisto_mock, "args", lambda: {"prompt": "p"})
    reported = []
    ns["guardian_tick_report_job_guard"] = lambda *a: reported.append(a)
    ns["guardian_tick_resolve_job_name"] = lambda: "job1"
    ns["guardian_reasoning_tick_run"] = lambda a: {"reschedule": False, "narration": "older chain", "cadence": None, "next_args": {},
                                                   "loop_state": None, "report_job_guard": False, "superseded": True}
    ns["main"]()
    assert server.ctx_writes == [] and reported == []
    assert any("superseded by a newer run" in str(e.get("HumanReadable")) for e in server.posted if isinstance(e, dict))


def test_a_committed_stop_of_another_session_does_not_stop_this_one(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(5)),
                        committed={"status": "stopped", "stall_reason": "an old session", "session_token": "tok-old"})
    run_turn(ns, server, monkeypatch, state_of(6))
    assert server.final_loop_write()["status"] == "running"


def test_a_committed_stop_of_this_session_or_of_an_older_version_wins(ns, monkeypatch):
    for committed in ({"status": "stopped", "session_token": "tok-1", "stall_reason": "x"}, {"status": "stopped", "stall_reason": "x"}):
        server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(5)), committed=committed)
        run_turn(ns, server, monkeypatch, state_of(6))
        assert server.final_loop_write()["status"] == "stopped" and server.final_loop_write()["stall_reason"] == "x"


def test_the_start_time_of_the_session_is_known_to_the_tick_during_the_pass_only(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(5)))
    during = {}
    run_turn(ns, server, monkeypatch, state_of(6), during=lambda: during.update(begun=ns["GUARDIAN_TICK_BEGUN_AT"], chain=ns["GUARDIAN_TICK_USE_CHAIN_TOKEN"]))
    assert during == {"begun": "2026-11-23T10:00:00Z", "chain": False} and ns["GUARDIAN_TICK_BEGUN_AT"] is None


def test_a_header_that_cannot_be_read_is_not_overwritten(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(5)))
    original = server.execute
    reads = []

    def failing_second_read(command, args):
        if command == "getList":
            reads.append(1)
            if len(reads) >= 2:
                return [{"Type": 4, "ContentsFormat": "text", "Contents": "the server is busy"}]
        return original(command, args)

    monkeypatch.setattr(demisto_mock, "executeCommand", failing_second_read)
    before = server.lists["guardian_loopstate_77"]
    run_turn(ns, server, monkeypatch, state_of(6))
    assert server.lists["guardian_loopstate_77"] == before  # no write was made without being able to tell who owns the List
    assert server.ctx_writes[0][1]["list_saved"] is False
    assert server.final_loop_write()["status"] == "error" and server.ctx_writes[0][1]["reason"] == "state_not_saved"
    assert not any("superseded" in str(e.get("HumanReadable")) for e in server.posted if isinstance(e, dict))  # a failed read is not a newer owner


# -- begin: the session starts, the driver is chosen, the loop driver takes the state over ---------------------------------------
NOW = 1_800_000_000


def run_action(ns, monkeypatch, action, **args):
    monkeypatch.setattr(demisto_mock, "args", lambda: dict({"session_action": action}, **args))
    ns["guardian_tick_now"] = lambda: NOW
    ns["main"]()


def session_write(server):
    return [v for k, v in server.ctx_writes if k == "Guardian.Session"][-1]


def entries(server):
    return [str(e.get("HumanReadable")) for e in server.posted if isinstance(e, dict)]


def test_begin_for_the_loop_driver_takes_the_session_over_and_writes_the_context_copy_last(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(9, marker="of an earlier session"), list_text=owned(ns, state_of(9), token="tok-old"))
    ns["guardian_reasoning_tick_run"] = lambda a: (_ for _ in ()).throw(AssertionError("no turn may run"))
    run_action(ns, monkeypatch, "begin", driver="loop")
    header = header_of(server)
    assert header["driver"] == "loop" and header["passes"] == 0 and header["status"] == "running" and header["token"] != "tok-old"
    assert len(header["token"]) == 32 and header["begun_at"].endswith("Z") and "state" not in header and "inflight" not in header
    assert [k for k, _ in server.ctx_writes] == ["Guardian.Session", "Guardian.Loop"]  # the context copy is the last write
    session = session_write(server)
    assert session == {"ok": "true", "driver": "loop", "begun_at": header["begun_at"], "resume": False}
    mirror = server.final_loop_write()
    assert mirror == {"status": "running", "session_token": header["token"], "driver": "loop", "run_id": "77",
                      "step": {"continue": True, "reason": "begin"}}
    assert any("Guardian session begun with the loop driver" in line for line in entries(server))


def test_reset_is_begin(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None, list_text=packed(ns, state_of(9)))
    run_action(ns, monkeypatch, "reset")
    assert header_of(server)["token"] and "state" not in header_of(server) and session_write(server)["ok"] == "true"


def test_the_state_of_an_earlier_session_is_gone_after_begin_and_the_next_pass_starts_a_new_one(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(9, marker="old"), list_text=owned(ns, state_of(9, marker="old"), token="tok-old"))
    run_action(ns, monkeypatch, "begin")
    token = header_of(server)["token"]
    again = FakeServer(monkeypatch, context_loop=server.final_loop_write(), list_text=server.lists["guardian_loopstate_77"])
    seen = {}
    run_turn(ns, again, monkeypatch, state_of(0, session="new"), seen=seen)
    assert seen["loop"] is None and header_of(again)["token"] == token and header_of(again)["passes"] == 1


def test_the_driver_is_the_argument_then_the_setting_then_loop(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None)
    run_action(ns, monkeypatch, "begin")
    assert session_write(server)["driver"] == "loop"
    server = FakeServer(monkeypatch, context_loop=None)
    server.lists["guardian_settings"] = json.dumps({"session_driver": "scheduled"})
    run_action(ns, monkeypatch, "begin")
    assert session_write(server)["driver"] == "scheduled"
    server = FakeServer(monkeypatch, context_loop=None)
    server.lists["guardian_settings"] = json.dumps({"session_driver": "scheduled"})
    run_action(ns, monkeypatch, "begin", driver="loop")
    assert session_write(server)["driver"] == "loop"


def test_an_invalid_driver_gives_one_line_and_falls_back(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None)
    server.lists["guardian_settings"] = json.dumps({"session_driver": "scheduled"})
    run_action(ns, monkeypatch, "begin", driver="turbo")
    assert session_write(server)["driver"] == "scheduled"
    lines = [line for line in entries(server) if "turbo" in line]
    assert len(lines) == 1 and "not loop or scheduled" in lines[0] and "begun with the scheduled driver" in lines[0]
    server = FakeServer(monkeypatch, context_loop=None)
    server.lists["guardian_settings"] = json.dumps({"session_driver": "fast"})
    run_action(ns, monkeypatch, "begin")
    assert session_write(server)["driver"] == "loop" and any("session_driver 'fast' is not loop or scheduled" in line for line in entries(server))


def test_begin_for_the_scheduled_driver_writes_only_the_session_and_no_list(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(9, status="done"), list_text=owned(ns, state_of(9)))
    before = server.lists["guardian_loopstate_77"]
    run_action(ns, monkeypatch, "begin", driver="scheduled")
    assert [k for k, _ in server.ctx_writes] == ["Guardian.Session"] and session_write(server)["driver"] == "scheduled"
    assert "setList" not in server.names() and "createList" not in server.names() and server.lists["guardian_loopstate_77"] == before


@pytest.mark.parametrize("status,mode,reopened", [("stopped", "only", True), ("error", "only", True), ("running", "only", False),
                                                  ("stopped", "true", False), ("error", "true", False), ("running", "true", False), ("done", "true", False)])
def test_begin_with_resume_for_the_scheduled_driver_reopens_a_stopped_or_errored_context_state_only_for_resume_only(ns, monkeypatch, status, mode, reopened):
    context = state_of(5, status=status, force_conclude=True, force_conclude_reason="x", awaiting_analyst={"question": "q"}, awaiting_ticks=3,
                       pending={"approval_id": "a-1"})
    server = FakeServer(monkeypatch, context_loop=context)
    run_action(ns, monkeypatch, "begin", driver="scheduled", resume=mode)
    assert session_write(server)["resume"] is True
    writes = [v for k, v in server.ctx_writes if k == "Guardian.Loop"]
    if not reopened:
        assert writes == []
        return
    state = writes[-1]
    assert state["status"] == "running" and state["force_conclude"] is False and state["force_conclude_reason"] is None
    assert state["awaiting_analyst"] is None and state["awaiting_ticks"] == 0 and state["pending"] == {"approval_id": "a-1"} and state["tick"] == 5


def test_begin_with_resume_for_the_loop_driver_keeps_the_list_state_reopened_with_a_new_token(ns, monkeypatch):
    state = state_of(5, status="stopped", stall_reason="stopped by an analyst", pending={"approval_id": "a-1"}, awaiting_analyst={"question": "q"},
                     passes=33, pass_limit=45)
    server = FakeServer(monkeypatch, context_loop=state_of(2, marker="stale"), list_text=owned(ns, state, passes=33, pass_limit=45))
    run_action(ns, monkeypatch, "begin", driver="loop", resume="only")
    header = header_of(server)
    kept = ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"])
    assert header["token"] != "tok-1" and header["passes"] == 0 and header["status"] == "running" and header["tick"] == 5
    assert kept["status"] == "running" and kept["pending"] == {"approval_id": "a-1"} and kept["awaiting_analyst"] is None
    assert kept["session_token"] == header["token"] and kept["passes"] == 0 and "pass_limit" not in kept and kept["messages"]
    mirror = server.final_loop_write()
    assert mirror["status"] == "running" and mirror["tick"] == 5 and mirror["step"] == {"continue": True, "reason": "begin"}
    assert [k for k, _ in server.ctx_writes] == ["Guardian.Session", "Guardian.Loop"] and session_write(server)["resume"] is True


def test_begin_with_resume_leaves_a_done_session_done_and_says_the_loop_need_not_continue(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(7, status="done")))
    run_action(ns, monkeypatch, "begin", resume="true")
    mirror = server.final_loop_write()
    assert mirror["status"] == "done" and mirror["step"]["continue"] is False
    assert ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"])["status"] == "done"


def test_begin_with_resume_falls_back_to_a_context_state_with_messages_and_then_to_a_new_session(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(4, status="error"))
    run_action(ns, monkeypatch, "begin", resume="only")
    assert ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"])["tick"] == 4 and server.final_loop_write()["status"] == "running"
    server = FakeServer(monkeypatch, context_loop=None)
    run_action(ns, monkeypatch, "begin", resume="true")
    assert "state" not in header_of(server) and any("no session to resume" in line for line in entries(server))
    assert server.final_loop_write()["step"] == {"continue": True, "reason": "begin"}


def test_a_begin_that_cannot_write_the_list_fails_softly_and_writes_no_context_copy(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(3), list_text="x", list_write_fails=True)
    run_action(ns, monkeypatch, "begin")  # must not raise: no SystemExit, no error entry
    assert [k for k, _ in server.ctx_writes] == ["Guardian.Session"]
    session = session_write(server)
    assert session["ok"] == "false" and session["driver"] == "loop" and "could not be written" in session["reason"]
    assert not any(isinstance(e, dict) and e.get("Type") == 4 for e in server.posted)
    assert any("could not begin" in line and "could not be written" in line for line in entries(server))


def test_a_begin_that_raises_fails_softly_too(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None)
    ns["guardian_loopstate_write"] = lambda *a: (_ for _ in ()).throw(RuntimeError("the server fell over"))
    run_action(ns, monkeypatch, "begin", driver="loop")
    assert session_write(server)["ok"] == "false" and "the server fell over" in session_write(server)["reason"]
    assert [k for k, _ in server.ctx_writes] == ["Guardian.Session"] and not any(isinstance(e, dict) and e.get("Type") == 4 for e in server.posted)


# -- the pass budget and the turn limit ---------------------------------------------------------------------------------------
def test_a_session_that_used_more_passes_than_its_limit_ends_in_error_without_a_model_turn(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(30), passes=45, pass_limit=45))
    ns["guardian_reasoning_tick_run"] = lambda a: (_ for _ in ()).throw(AssertionError("no model call may happen"))
    monkeypatch.setattr(demisto_mock, "args", lambda: {"prompt": "p"})
    ns["main"]()
    loop = server.final_loop_write()
    assert loop["status"] == "error" and loop["step"]["reason"] == "pass_limit" and loop["step"]["continue"] is False
    assert "it used its 45 passes without finishing" in loop["stall_reason"] and loop["tick"] == 30
    assert ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"])["status"] == "error"
    assert header_of(server)["token"] == "tok-1"


def test_a_session_within_its_limit_runs(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(30), passes=44, pass_limit=45))
    run_turn(ns, server, monkeypatch, state_of(31))
    assert server.final_loop_write()["tick"] == 31 and header_of(server)["passes"] == 45


@pytest.mark.parametrize("given,expected", [
    ({}, "50"), ({"loop_max": "100"}, "50"), ({"loop_max": "200"}, "150"), ({"loop_max": "70"}, "20"), ({"loop_max": ""}, "50"),
    ({"loop_max": "many"}, "50"), ({"loop_max": "10"}, "1"),
    ({"max_ticks": "20"}, "20"), ({"max_ticks": "60"}, "50"), ({"max_ticks": ""}, "50"), ({"max_ticks": "x", "loop_max": "100"}, "50"),
    ({"max_ticks": "100", "loop_max": "200"}, "100"), ({"max_ticks": "200", "loop_max": "200"}, "150"),
])
def test_the_turn_limit_the_tick_gets_is_lowered_to_the_loop_max_minus_fifty(ns, monkeypatch, given, expected):
    server = FakeServer(monkeypatch, context_loop=state_of(1))
    got = {}
    monkeypatch.setattr(demisto_mock, "args", lambda: dict({"prompt": "p"}, **given))

    def fake_run(a):
        got.update(a)
        return {"reschedule": False, "narration": "n", "cadence": None, "next_args": {}, "loop_state": None}

    ns["guardian_reasoning_tick_run"] = fake_run
    ns["main"]()
    assert got["max_ticks"] == expected and got["prompt"] == "p"


def test_a_turn_that_waits_says_so_in_its_step(ns, monkeypatch):
    for state, kind in ((state_of(2, pending={"approval_id": "a-1", "since_epoch": 1, "deadline_epoch": 2}), "approval"),
                        (state_of(2, awaiting_analyst={"question": "q", "since_epoch": 1, "deadline_epoch": 2}), "analyst")):
        server = FakeServer(monkeypatch, context_loop=state_of(1))
        run_turn(ns, server, monkeypatch, state)
        step = server.final_loop_write()["step"]
        assert step["reason"] == "waiting" and step["waiting"] == kind and step["continue"] is True
    server = FakeServer(monkeypatch, context_loop=state_of(1))
    run_turn(ns, server, monkeypatch, state_of(2))
    assert server.final_loop_write()["step"]["reason"] == "turns_done" and "waiting" not in server.final_loop_write()["step"]


# -- check: has the wait been resolved while the playbook was getting to its manual task ---------------------------------------
def waiting_state(kind="approval", **extra):
    base = state_of(3, **({"pending": {"approval_id": "a-1", "since_epoch": NOW - 60, "deadline_epoch": NOW + 3000}} if kind == "approval"
                          else {"awaiting_analyst": {"question": "q", "since_epoch": NOW - 60, "deadline_epoch": NOW + 1700}}))
    base.update(extra)
    return base


def check(ns, monkeypatch, state, token="tok-1", ledger=None, inbox=None, queued=None, server_kw=None):
    context = {"Inbox": inbox} if inbox is not None else {}
    server = FakeServer(monkeypatch, context_loop=state, list_text=owned(ns, state, token=token) if state is not None else None, **(server_kw or {}))
    server.lists["guardian_approvals_ledger"] = json.dumps(ledger if ledger is not None else [{"approval_id": "a-1", "status": "pending"}])
    if inbox is not None or queued is not None:
        loop = {"pending_user_input": queued} if queued is not None else {}
        monkeypatch.setattr(demisto_mock, "context", lambda: {"Guardian": dict(context, Loop=loop)})
    run_action(ns, monkeypatch, "check")
    writes = [v for k, v in server.ctx_writes if k == "Guardian.Wait"]
    assert len(writes) == 1 and [k for k, _ in server.ctx_writes] == ["Guardian.Wait"]
    return writes[0]


def test_check_says_no_while_an_approval_is_still_pending_before_its_deadline(ns, monkeypatch):
    answer = check(ns, monkeypatch, waiting_state())
    assert answer == {"resolved": "no", "kind": "approval", "why": "still waiting", "wake": "scheduled"}


def test_check_says_no_while_a_question_is_still_unanswered_before_its_deadline(ns, monkeypatch):
    assert check(ns, monkeypatch, waiting_state("analyst"))["resolved"] == "no"


@pytest.mark.parametrize("ledger,why", [([{"approval_id": "a-1", "status": "approved"}], "approved"), ([{"approval_id": "a-1", "status": "denied"}], "denied"),
                                        ([{"approval_id": "a-1", "status": "expired"}], "expired"), ([], "not readable")])
def test_check_says_yes_when_the_approval_is_no_longer_pending(ns, monkeypatch, ledger, why):
    answer = check(ns, monkeypatch, waiting_state(), ledger=ledger)
    assert answer["resolved"] == "yes" and answer["kind"] == "approval" and why in answer["why"]


def test_check_says_yes_at_or_after_the_deadline_and_when_there_is_none(ns, monkeypatch):
    late = state_of(3, pending={"approval_id": "a-1", "since_epoch": NOW - 4000, "deadline_epoch": NOW})
    assert check(ns, monkeypatch, late)["resolved"] == "yes"
    no_clock = state_of(3, pending={"approval_id": "a-1"})
    assert check(ns, monkeypatch, no_clock)["resolved"] == "yes"


@pytest.mark.parametrize("state,token", [
    (state_of(3, status="done"), "tok-1"), (state_of(3, status="stopped", pending={"approval_id": "a-1", "deadline_epoch": NOW + 99}), "tok-1"),
    (state_of(3), "tok-1"),                                   # running and not waiting
    (None, "tok-1"),                                          # no state
])
def test_check_says_yes_when_the_session_is_not_a_running_waiting_one(ns, monkeypatch, state, token):
    assert check(ns, monkeypatch, state, token=token)["resolved"] == "yes"


def test_check_says_yes_for_a_session_without_an_owner(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=waiting_state(), list_text=packed(ns, waiting_state()))
    server.lists["guardian_approvals_ledger"] = json.dumps([{"approval_id": "a-1", "status": "pending"}])
    run_action(ns, monkeypatch, "check")
    assert [v for k, v in server.ctx_writes if k == "Guardian.Wait"][-1]["resolved"] == "yes"


def event(kind, event_id="e1", text="x"):
    return {"id": event_id, "time": "2026-11-23T10:00:00.000000Z", "kind": kind, "text": text, "by": "", "args": {}}


@pytest.mark.parametrize("kind,event_kind,resolved", [
    ("approval", "stop", "yes"), ("approval", "wake", "yes"), ("approval", "chat", "no"), ("approval", "compact", "no"),
    ("analyst", "stop", "yes"), ("analyst", "wake", "yes"), ("analyst", "chat", "yes"), ("analyst", "compact", "no"),
])
def test_check_reads_the_inbox(ns, monkeypatch, kind, event_kind, resolved):
    assert check(ns, monkeypatch, waiting_state(kind), inbox=[event(event_kind)])["resolved"] == resolved


def test_check_ignores_events_the_session_has_applied_and_reads_a_single_event_dict(ns, monkeypatch):
    assert check(ns, monkeypatch, waiting_state(inbox_seen=["e1"]), inbox=[event("stop")])["resolved"] == "no"
    assert check(ns, monkeypatch, waiting_state(), inbox=event("stop"))["resolved"] == "yes"


def test_check_says_yes_when_an_analyst_message_of_the_older_queue_is_waiting(ns, monkeypatch):
    answer = check(ns, monkeypatch, waiting_state("analyst"), queued=["please look at host-42"])
    assert answer["resolved"] == "yes" and "analyst message" in answer["why"]
    assert check(ns, monkeypatch, waiting_state("approval"), queued=["please look at host-42"])["resolved"] == "no"


def test_check_says_yes_whenever_it_fails(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=waiting_state(), list_text=owned(ns, waiting_state()))
    original = server.execute

    def broken(command, args):
        if command == "getList" and args.get("listName") == "guardian_approvals_ledger":
            raise RuntimeError("the ledger fell over")
        return original(command, args)

    monkeypatch.setattr(demisto_mock, "executeCommand", broken)
    run_action(ns, monkeypatch, "check")
    answer = [v for k, v in server.ctx_writes if k == "Guardian.Wait"][-1]
    assert answer["resolved"] == "yes"
    ns["guardian_loopstate_read_record"] = lambda incident_id: (_ for _ in ()).throw(RuntimeError("no list"))
    server.ctx_writes.clear()
    run_action(ns, monkeypatch, "check")
    answer = [v for k, v in server.ctx_writes if k == "Guardian.Wait"][-1]
    assert answer["resolved"] == "yes" and "check failed" in answer["why"]


def test_a_second_check_replaces_the_first(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=waiting_state(), list_text=owned(ns, waiting_state()))
    server.lists["guardian_approvals_ledger"] = json.dumps([{"approval_id": "a-1", "status": "pending"}])
    run_action(ns, monkeypatch, "check")
    server.lists["guardian_approvals_ledger"] = json.dumps([{"approval_id": "a-1", "status": "approved"}])
    run_action(ns, monkeypatch, "check")
    writes = [(k, v["resolved"]) for k, v in server.ctx_writes if k == "Guardian.Wait"]
    assert writes == [("Guardian.Wait", "no"), ("Guardian.Wait", "yes")]  # the same key: setContext replaces it


# -- publish: the loop ended; the session may not have ----------------------------------------------------------------------
def test_publish_marks_a_session_that_is_still_running_as_error_and_says_how_it_ended(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(6), list_text=owned(ns, state_of(7), passes=12, begun_at="2026-11-23T09:00:00Z"))
    run_action(ns, monkeypatch, "publish")
    loop = server.final_loop_write()
    assert loop["status"] == "error" and loop["stall_reason"] == "the loop ended while the session was running" and loop["tick"] == 7
    lines = [line for line in entries(server) if line.startswith("Guardian session ended with status")]
    assert lines == ["Guardian session ended with status error: the loop ended while the session was running"]
    stub = header_of(server)
    assert stub["stub"] is True and stub["token"] == "tok-1" and stub["driver"] == "loop" and stub["begun_at"] == "2026-11-23T09:00:00Z" and stub["passes"] == 12
    assert stub["status"] == "error" and "state" not in stub


_HELD = {"evidence_index": [{"id": "H1", "file": "guardian-evidence-history-77-1.json", "file_id": "", "kind": "history", "pending": True}],
         "history_buffer": {"id": "H1", "messages": [{"role": "tool", "content": "cleared"}]}}


@pytest.mark.parametrize("driver", ["loop", "scheduled"])
def test_publish_writes_out_the_history_buffer_of_a_session_it_marks_error(ns, monkeypatch, driver):
    files = []
    ns["fileResult"] = lambda name, data: files.append((name, data)) or {"Type": 3, "File": name, "FileID": "fid-h"}
    held = json.loads(json.dumps(_HELD))
    if driver == "loop":
        server = FakeServer(monkeypatch, context_loop=state_of(6), list_text=owned(ns, state_of(7, **held)))
    else:
        server = FakeServer(monkeypatch, context_loop=state_of(4, **held))
        monkeypatch.setattr(demisto_mock, "context", lambda: {"Guardian": {"Loop": state_of(4, **json.loads(json.dumps(_HELD))),
                                                                           "Session": {"ok": True, "driver": "scheduled"}}})
    run_action(ns, monkeypatch, "publish")
    loop = server.final_loop_write()
    assert loop["status"] == "error" and "history_buffer" not in loop
    assert loop["evidence_index"][0]["file_id"] == "fid-h" and not loop["evidence_index"][0].get("pending")
    assert [name for name, _data in files] == ["guardian-evidence-history-77-1.json"]
    assert json.loads(files[0][1]) == [{"role": "tool", "content": "cleared"}]


def test_publish_says_nothing_about_a_session_that_ended_done_and_names_one_that_was_stopped(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(6), list_text=owned(ns, state_of(7, status="done")))
    run_action(ns, monkeypatch, "publish")
    assert not any(line.startswith("Guardian session ended") for line in entries(server))
    server = FakeServer(monkeypatch, context_loop=state_of(6), list_text=owned(ns, state_of(7, status="stopped", stall_reason="stopped by dana: wrong case")))
    run_action(ns, monkeypatch, "publish")
    assert "Guardian session ended with status stopped: stopped by dana: wrong case" in entries(server)
    assert server.final_loop_write()["status"] == "stopped"


def test_publish_does_not_overwrite_a_session_that_was_begun_again_meanwhile(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(7)))
    original = server.execute
    reads = []

    def swap(command, args):
        result = original(command, args)
        if command == "getList":
            reads.append(1)
            if len(reads) == 1:
                server.lists["guardian_loopstate_77"] = owned(ns, None, token="tok-2", status="running", passes=0)
        return result

    monkeypatch.setattr(demisto_mock, "executeCommand", swap)
    run_action(ns, monkeypatch, "publish")
    assert header_of(server)["token"] == "tok-2" and "state" not in header_of(server) and server.ctx_writes == []
    assert any("a newer run of the session owns" in line for line in entries(server))


def test_publish_for_the_scheduled_driver_touches_no_session_list_and_closes_a_session_that_did_not_finish(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(4))
    monkeypatch.setattr(demisto_mock, "context", lambda: {"Guardian": {"Loop": state_of(4), "Session": {"ok": True, "driver": "scheduled"}}})
    run_action(ns, monkeypatch, "publish")
    assert not any(c in server.names() for c in ("setList", "createList"))
    assert not any(c == "getList" and a["listName"].startswith("guardian_loopstate_") for c, a in server.calls)
    loop = server.final_loop_write()
    assert loop["status"] == "error" and loop["stall_reason"] == "the scheduled chain ended before the session finished"
    assert "Guardian session ended with status error: the scheduled chain ended before the session finished" in entries(server)


def test_publish_for_the_scheduled_driver_leaves_a_finished_session_alone(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(4, status="done"))
    monkeypatch.setattr(demisto_mock, "context", lambda: {"Guardian": {"Loop": state_of(4, status="done"), "Session": {"driver": "scheduled"}}})
    run_action(ns, monkeypatch, "publish")
    assert server.ctx_writes == [] and not any(line.startswith("Guardian session ended") for line in entries(server))


def test_a_publish_that_is_overtaken_before_the_context_write_writes_nothing_and_leaves_the_new_header(ns, monkeypatch):
    # the session was begun again between the publish's read of the List and its write of Guardian.Loop
    server = FakeServer(monkeypatch, context_loop=state_of(6), list_text=owned(ns, state_of(7, status="done")))
    original = server.execute
    reads = []

    def swap_after_the_first_read(command, args):
        result = original(command, args)
        if command == "getList":
            reads.append(1)
            if len(reads) == 1:
                server.lists["guardian_loopstate_77"] = owned(ns, None, token="tok-2", status="running", passes=0)
        return result

    monkeypatch.setattr(demisto_mock, "executeCommand", swap_after_the_first_read)
    run_action(ns, monkeypatch, "publish")
    assert server.ctx_writes == [] and header_of(server)["token"] == "tok-2" and "stub" not in header_of(server)
    assert any("a newer run of the session owns" in line for line in entries(server))


def test_the_stub_is_written_behind_the_fence_too(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(6), list_text=owned(ns, state_of(7, status="done")))
    original = server.execute
    reads = []

    def swap_after_the_owner_check(command, args):
        result = original(command, args)
        if command == "getList" and args.get("listName") == "guardian_loopstate_77":
            reads.append(1)
            if len(reads) == 2:  # the publish read the header, then confirmed the owner: a new session begins before it writes the stub
                server.lists["guardian_loopstate_77"] = owned(ns, None, token="tok-2", status="running", passes=0)
        return result

    monkeypatch.setattr(demisto_mock, "executeCommand", swap_after_the_owner_check)
    run_action(ns, monkeypatch, "publish")
    assert header_of(server)["token"] == "tok-2" and "stub" not in header_of(server)  # the new session's header was not replaced by the old stub


def test_a_publish_that_cannot_confirm_the_owner_does_not_write_the_context_copy(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(6), list_text=owned(ns, state_of(7, status="done")))
    original = server.execute
    reads = []

    def busy_after_the_first_read(command, args):
        if command == "getList" and args.get("listName") == "guardian_loopstate_77":
            reads.append(1)
            if len(reads) > 1:
                return [{"Type": 4, "ContentsFormat": "text", "Contents": "the server is busy"}]
        return original(command, args)

    monkeypatch.setattr(demisto_mock, "executeCommand", busy_after_the_first_read)
    monkeypatch.setattr("time.sleep", lambda seconds: None)
    with pytest.raises(SystemExit):
        run_action(ns, monkeypatch, "publish")
    assert server.ctx_writes == []


def test_begin_with_resume_for_the_scheduled_driver_drops_the_loop_drivers_bookkeeping(ns, monkeypatch):
    context = state_of(5, status="stopped", passes=40, pass_limit=45, session_token="tok-1", driver="loop", step={"continue": False},
                       chain_token="old-chain")
    server = FakeServer(monkeypatch, context_loop=context)
    run_action(ns, monkeypatch, "begin", driver="scheduled", resume="only")
    state = [v for k, v in server.ctx_writes if k == "Guardian.Loop"][-1]
    assert state["status"] == "running" and state["driver"] == "scheduled" and state["tick"] == 5
    assert not {"passes", "pass_limit", "session_token", "step"} & set(state)


# -- a session whose List cannot be written ends; a List that cannot be read is retried and then ends it ---------------------------
def lines_of(server):
    return [str(e.get("HumanReadable")) for e in server.posted if isinstance(e, dict)]


def test_a_pass_whose_state_cannot_be_saved_ends_the_session_with_one_line_and_continue_false(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(5)), list_write_fails=True)
    reported = run_turn(ns, server, monkeypatch, state_of(6), job_name="job1")
    step, loop = server.ctx_writes[0][1], server.final_loop_write()
    assert loop["status"] == "error" and loop["stall_reason"] == "the session state could not be saved" and loop["tick"] == 6
    assert step["continue"] is False and step["reason"] == "state_not_saved" and step["status"] == "error" and step["list_saved"] is False
    assert loop["step"] == step and [k for k, _ in server.ctx_writes] == ["Guardian.Step", "Guardian.Loop"]
    saved_lines = [line for line in lines_of(server) if "could not be saved" in line]
    assert len(saved_lines) == 1 and "status error" in saved_lines[0]
    assert not any("superseded" in line for line in lines_of(server)) and reported == [("job1", "error")]


def test_a_pass_that_saved_its_state_is_not_ended(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(5)))
    run_turn(ns, server, monkeypatch, state_of(6))
    loop = server.final_loop_write()
    assert loop["status"] == "running" and loop["step"]["continue"] is True and loop["step"]["reason"] == "turns_done"


def unreadable(server, monkeypatch, fail=True):
    """Make every read of the session's List fail (a busy server), as the install of a pass sees it."""
    original = server.execute

    def execute(command, args):
        if fail and command == "getList" and args.get("listName") == "guardian_loopstate_77":
            server.calls.append((command, dict(args)))
            return [{"Type": 4, "ContentsFormat": "text", "Contents": "the server is busy"}]
        return original(command, args)

    monkeypatch.setattr(demisto_mock, "executeCommand", execute)


def run_unreadable(ns, monkeypatch, context_loop):
    server = FakeServer(monkeypatch, context_loop=context_loop, list_text=owned(ns, state_of(5)))
    unreadable(server, monkeypatch)
    ns["guardian_reasoning_tick_run"] = lambda a: (_ for _ in ()).throw(AssertionError("no turn may run when the List cannot be read"))
    monkeypatch.setattr(demisto_mock, "args", lambda: {"prompt": "p"})
    ns["main"]()
    return server


def test_a_pass_that_cannot_read_the_list_does_nothing_and_asks_for_another_pass(ns, monkeypatch):
    server = run_unreadable(ns, monkeypatch, state_of(5, step={"continue": True, "reason": "turns_done"}))
    assert "setList" not in server.names() and "createList" not in server.names()
    step = server.ctx_writes[0][1]
    assert step["continue"] is True and step["read_failures"] == 1 and step["reason"] == "state_unreadable" and step["turns_run"] == 0
    loop = server.final_loop_write()
    assert loop["step"] == step and loop["status"] == "running" and loop["tick"] == 5  # the context copy is the last good one, plus the step
    assert not any("superseded" in line for line in lines_of(server))
    assert any("could not read the session state (1 of 3" in line for line in lines_of(server))


def test_a_pass_that_cannot_read_the_list_and_has_no_context_copy_writes_only_the_step(ns, monkeypatch):
    server = run_unreadable(ns, monkeypatch, None)
    assert [k for k, _ in server.ctx_writes] == ["Guardian.Step"] and server.ctx_writes[0][1]["continue"] is True


def test_the_third_read_failure_in_a_row_ends_the_session(ns, monkeypatch):
    context = state_of(5, step={"continue": True, "reason": "state_unreadable", "read_failures": 1})
    server = run_unreadable(ns, monkeypatch, context)
    assert server.final_loop_write()["step"]["read_failures"] == 2 and server.final_loop_write()["status"] == "running"
    context = state_of(5, step={"continue": True, "reason": "state_unreadable", "read_failures": 2})
    server = run_unreadable(ns, monkeypatch, context)
    loop = server.final_loop_write()
    assert loop["status"] == "error" and loop["stall_reason"] == "the session state could not be read"
    assert loop["step"]["continue"] is False and loop["step"]["read_failures"] == 3 and loop["step"]["status"] == "error"
    assert [line for line in lines_of(server) if "could not be read (3 times in a row, 1 in all)" in line]
    assert "setList" not in server.names()


def test_the_count_comes_from_guardian_step_when_the_context_copy_has_none(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(5)))
    unreadable(server, monkeypatch)
    monkeypatch.setattr(demisto_mock, "context", lambda: {"Guardian": {"Step": {"read_failures": 2}}})
    monkeypatch.setattr(demisto_mock, "args", lambda: {"prompt": "p"})
    ns["main"]()
    loop = server.final_loop_write()
    assert loop["status"] == "error" and loop["stall_reason"] == "the session state could not be read" and loop["session_id"].startswith("no-session-")


def test_a_pass_that_reads_the_list_resets_the_count(ns, monkeypatch):
    first = run_unreadable(ns, monkeypatch, state_of(5, step={"continue": True, "reason": "state_unreadable", "read_failures": 1}))
    mirror = first.final_loop_write()
    assert mirror["step"]["read_failures"] == 2
    good = FakeServer(monkeypatch, context_loop=mirror, list_text=owned(ns, state_of(5)))
    run_turn(ns, good, monkeypatch, state_of(6))
    after_success = good.final_loop_write()
    assert "read_failures" not in after_success["step"] and "read_failures" not in good.ctx_writes[0][1]
    again = run_unreadable(ns, monkeypatch, after_success)
    assert again.final_loop_write()["step"]["read_failures"] == 1 and again.final_loop_write()["status"] == "running"


def test_begin_with_resume_does_not_begin_over_a_list_it_cannot_read(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(4, status="error"), list_text=owned(ns, state_of(4, status="error")))
    unreadable(server, monkeypatch)
    run_action(ns, monkeypatch, "begin", resume="true")
    session = session_write(server)
    assert session["ok"] == "false" and "could not be read" in session["reason"] and "setList" not in server.names()
    assert [k for k, _ in server.ctx_writes] == ["Guardian.Session"]




# -- the save is tried three times before it is declared failed ------------------------------------------------------------------
def failing_list_reads(server, monkeypatch, fail_on):
    """Make the n-th read of the session's List (1 is the install's, 2 the start mark's check, 3 the save's) fail with a busy server."""
    original = server.execute
    reads = []

    def execute(command, args):
        if command == "getList" and args.get("listName") == "guardian_loopstate_77":
            reads.append(1)
            if len(reads) in fail_on:
                return [{"Type": 4, "ContentsFormat": "text", "Contents": "the server is busy"}]
        return original(command, args)

    monkeypatch.setattr(demisto_mock, "executeCommand", execute)
    return reads


def test_a_save_whose_check_fails_once_succeeds_on_the_second_try_and_the_session_goes_on(ns, monkeypatch, pauses):
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(5)))
    reads = failing_list_reads(server, monkeypatch, {3})
    run_turn(ns, server, monkeypatch, state_of(6))
    loop = server.final_loop_write()
    assert loop["status"] == "running" and loop["tick"] == 6 and loop["step"]["continue"] is True and loop["step"]["list_saved"] is True
    assert header_of(server)["tick"] == 6 and pauses == [2] and len(reads) == 4  # install, mark, the failed check, the second try


def test_a_save_that_fails_three_times_ends_the_session_after_pausing_two_and_four_seconds(ns, monkeypatch, pauses):
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(5)))
    failing_list_reads(server, monkeypatch, {3, 4, 5})
    run_turn(ns, server, monkeypatch, state_of(6))
    loop = server.final_loop_write()
    assert loop["status"] == "error" and loop["stall_reason"] == "the session state could not be saved" and loop["step"]["reason"] == "state_not_saved"
    assert pauses == [2, 4] and header_of(server)["tick"] == 5  # the List still holds the state of the turn before


def test_a_write_that_fails_is_tried_three_times_too(ns, monkeypatch, pauses):
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(5)))
    original = server.execute
    sets = []

    def flaky(command, args):
        if command == "setList" and not json.loads(args["listData"]).get("inflight"):
            sets.append(1)
            if len(sets) == 1:
                return [{"Type": 4, "ContentsFormat": "text", "Contents": "disk full"}]
        return original(command, args)

    monkeypatch.setattr(demisto_mock, "executeCommand", flaky)
    run_turn(ns, server, monkeypatch, state_of(6))
    assert server.final_loop_write()["status"] == "running" and len(sets) == 2 and pauses == [2]


def test_a_save_that_finds_the_token_changed_is_superseded_at_once_and_never_retried(ns, monkeypatch, pauses):
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(5)))
    original = server.execute
    reads = []

    def swap_after_the_mark(command, args):
        if command == "getList" and args.get("listName") == "guardian_loopstate_77":
            reads.append(1)
            if len(reads) == 3:  # the start mark is written: a newer session begins before the save checks the header
                server.lists["guardian_loopstate_77"] = owned(ns, None, token="tok-2", status="running", passes=0)
        return original(command, args)

    monkeypatch.setattr(demisto_mock, "executeCommand", swap_after_the_mark)
    run_turn(ns, server, monkeypatch, state_of(6))
    assert len(reads) == 3 and pauses == [] and server.ctx_writes == []  # install, mark, one check of the save: no second try
    assert any("superseded by a newer run" in str(e.get("HumanReadable")) for e in server.posted if isinstance(e, dict))


# -- failed-read passes are counted in all too -------------------------------------------------------------------------------------
def test_the_tenth_failed_read_pass_in_all_ends_the_session_even_when_they_were_not_in_a_row(ns, monkeypatch):
    context = state_of(5, step={"continue": True, "reason": "turns_done", "read_failures_total": 9})  # a pass in between did read
    server = run_unreadable(ns, monkeypatch, context)
    loop = server.final_loop_write()
    assert loop["step"]["read_failures"] == 1 and loop["step"]["read_failures_total"] == 10
    assert loop["status"] == "error" and loop["stall_reason"] == "the session state could not be read" and loop["step"]["continue"] is False
    assert any("1 times in a row, 10 in all" in line for line in lines_of(server))


def test_a_pass_that_reads_carries_the_total_forward_while_the_count_in_a_row_starts_again(ns, monkeypatch):
    first = run_unreadable(ns, monkeypatch, state_of(5, step={"continue": True, "read_failures": 1, "read_failures_total": 4}))
    mirror = first.final_loop_write()
    assert mirror["step"]["read_failures"] == 2 and mirror["step"]["read_failures_total"] == 5 and mirror["status"] == "running"
    good = FakeServer(monkeypatch, context_loop=mirror, list_text=owned(ns, state_of(5)))
    run_turn(ns, good, monkeypatch, state_of(6))
    carried = good.final_loop_write()["step"]
    assert "read_failures" not in carried and carried["read_failures_total"] == 5 and good.ctx_writes[0][1]["read_failures_total"] == 5
    again = run_unreadable(ns, monkeypatch, good.final_loop_write())
    assert again.final_loop_write()["step"]["read_failures"] == 1 and again.final_loop_write()["step"]["read_failures_total"] == 6


def test_a_session_that_never_failed_a_read_has_no_total_in_its_step(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(5)))
    run_turn(ns, server, monkeypatch, state_of(6))
    assert "read_failures_total" not in server.final_loop_write()["step"]


# -- publish on an unreadable List ---------------------------------------------------------------------------------------------------
def test_publish_retries_the_read_and_publishes_when_a_later_try_works(ns, monkeypatch, pauses):
    server = FakeServer(monkeypatch, context_loop=state_of(6), list_text=owned(ns, state_of(7, status="done")))
    failing_list_reads(server, monkeypatch, {1, 2})
    run_action(ns, monkeypatch, "publish")
    assert server.final_loop_write()["status"] == "done" and pauses[:2] == [5, 5]


def test_publish_on_a_list_that_stays_unreadable_returns_a_normal_entry_and_leaves_the_context_alone(ns, monkeypatch, pauses):
    server = FakeServer(monkeypatch, context_loop=state_of(4, status="error", stall_reason="the session state could not be saved"),
                        list_text=owned(ns, state_of(4, status="done")))
    unreadable(server, monkeypatch)
    run_action(ns, monkeypatch, "publish")  # must not exit: no return_error
    assert server.ctx_writes == [] and pauses == [5, 5]
    assert not any(isinstance(e, dict) and e.get("Type") == 4 for e in server.posted)
    assert any("could not be read after 3 tries" in line and "left as it is" in line for line in entries(server))


def test_publish_does_not_overwrite_an_error_the_context_already_says_with_an_older_list_state(ns, monkeypatch):
    context = state_of(7, status="error", stall_reason="the session state could not be saved", session_token="tok-1")
    server = FakeServer(monkeypatch, context_loop=context, list_text=owned(ns, state_of(6)))  # the List still says running, turn 6
    run_action(ns, monkeypatch, "publish")
    assert server.ctx_writes == [] and header_of(server)["tick"] == 6 and "stub" not in header_of(server)
    assert any("already says error (the session state could not be saved)" in line for line in entries(server))
    assert "Guardian session ended with status error: the session state could not be saved" in entries(server)


def test_publish_still_publishes_a_list_state_of_another_session_over_an_error_in_the_context(ns, monkeypatch):
    context = state_of(7, session="old", status="error", session_token="tok-old")
    server = FakeServer(monkeypatch, context_loop=context, list_text=owned(ns, state_of(6)))
    run_action(ns, monkeypatch, "publish")
    assert server.final_loop_write()["session_id"] == "s1" and server.final_loop_write()["stall_reason"] == "the loop ended while the session was running"


# -- the run status fields (`guardianrunstatus`, `guardianheartbeat`): what the turn script writes outside the tick's own save -------
HEARTBEAT = "2027-01-15T08:00:00Z"  # NOW


def run_turn_at_now(ns, server, monkeypatch, state, **kwargs):
    ns["guardian_tick_now"] = lambda: NOW
    return run_turn(ns, server, monkeypatch, state, **kwargs)


def run_pass(ns, monkeypatch, tick_run=None):
    ns["guardian_tick_now"] = lambda: NOW
    ns["guardian_reasoning_tick_run"] = tick_run or (lambda a: (_ for _ in ()).throw(AssertionError("no turn may run")))
    monkeypatch.setattr(demisto_mock, "args", lambda: {"prompt": "p"})
    ns["main"]()


def test_begin_writes_queued_and_the_heartbeat_for_both_drivers(ns, monkeypatch):
    for driver in ("loop", "scheduled"):
        server = FakeServer(monkeypatch, context_loop=None)
        run_action(ns, monkeypatch, "begin", driver=driver)
        assert server.run_statuses() == ["queued"] and server.field_writes[0]["guardianheartbeat"] == HEARTBEAT


def test_begin_writes_queued_again_when_the_incident_already_says_queued(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None)
    server.incident_fields["guardianrunstatus"] = "queued"
    monkeypatch.setattr(demisto_mock, "incident", lambda: {"id": "77", "CustomFields": {"guardianrunstatus": "queued"}})
    run_action(ns, monkeypatch, "begin")
    assert server.run_statuses() == ["queued"]  # a new session: its heartbeat starts now


def test_begin_that_resumes_a_done_session_keeps_the_status_done(ns, monkeypatch):
    for driver, kwargs in (("loop", {"list_text": owned(ns, state_of(7, status="done"))}), ("scheduled", {"context_loop": state_of(7, status="done")})):
        server = FakeServer(monkeypatch, **dict({"context_loop": None}, **kwargs))
        run_action(ns, monkeypatch, "begin", driver=driver, resume="true")
        assert server.run_statuses() == ["done"]


def test_begin_that_reopens_a_stopped_session_writes_queued(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(7, status="stopped")))
    run_action(ns, monkeypatch, "begin", resume="only")
    assert server.run_statuses() == ["queued"]


def reopened_state(ns, server, driver):
    """The state a `begin` left: the List for the loop driver, the context copy for the scheduled one."""
    if driver == "loop":
        return ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"])
    return [v for k, v in server.ctx_writes if k == "Guardian.Loop"][-1]


WATCHDOG_REASON = "stalled: no heartbeat for 11 minutes"


@pytest.mark.parametrize("driver", ["loop", "scheduled"])
@pytest.mark.parametrize("status", ["stopped", "error", "done"])
def test_a_re_opened_session_carries_the_reason_of_its_earlier_end_as_reopened_from_and_has_no_stall_reason(ns, monkeypatch, driver, status):
    stored = state_of(7, status=status, stall_reason=WATCHDOG_REASON, reopened_from={"status": "error", "reason": "older", "at": "2026-01-01T00:00:00Z"})
    server = begin_stored(ns, monkeypatch, driver, stored, [CHAT], "true")
    state = reopened_state(ns, server, driver)
    assert state["status"] == "running" and state["stall_reason"] is None and state["tick"] == 7
    assert state["reopened_from"] == {"status": status, "reason": WATCHDOG_REASON, "at": HEARTBEAT}  # one record: the older one is replaced
    if driver == "loop":
        assert server.final_loop_write()["stall_reason"] is None and server.final_loop_write()["reopened_from"]["reason"] == WATCHDOG_REASON


@pytest.mark.parametrize("driver", ["loop", "scheduled"])
def test_a_re_opened_session_with_no_reason_text_records_an_empty_reason(ns, monkeypatch, driver):
    server = begin_stored(ns, monkeypatch, driver, state_of(7, status="done"), [CHAT], "true")
    assert reopened_state(ns, server, driver)["reopened_from"] == {"status": "done", "reason": "", "at": HEARTBEAT}


@pytest.mark.parametrize("driver", ["loop", "scheduled"])
def test_a_session_that_was_still_running_is_continued_with_neither_reopened_from_nor_a_cleared_reason(ns, monkeypatch, driver):
    older = {"status": "stopped", "reason": "older", "at": "2026-01-01T00:00:00Z"}
    server = begin_stored(ns, monkeypatch, driver, state_of(7, stall_reason="kept as it was", reopened_from=older), [], "only")
    if driver == "loop":
        state = reopened_state(ns, server, driver)
        assert state["stall_reason"] == "kept as it was" and state["reopened_from"] == older
    else:
        assert [v for k, v in server.ctx_writes if k == "Guardian.Loop"] == []  # nothing was changed in the context copy


@pytest.mark.parametrize("driver", ["loop", "scheduled"])
def test_the_begin_line_says_what_was_re_opened_in_three_forms(ns, monkeypatch, driver):
    # with the reason, with no reason text, and (no second sentence) for a session that was still running
    cases = [(state_of(7, status="stopped", stall_reason=WATCHDOG_REASON), "only",
              "Guardian session begun with the {} driver (resumed). It had ended stopped: {}.".format(driver, WATCHDOG_REASON)),
             (state_of(7, status="error"), "only", "Guardian session begun with the {} driver (resumed). It had ended error.".format(driver)),
             (state_of(7, status="running", stall_reason="x"), "only", "Guardian session begun with the {} driver (resumed).".format(driver))]
    for stored, mode, line in cases:
        server = begin_stored(ns, monkeypatch, driver, stored, [], mode)
        assert line in entries(server), entries(server)


def test_the_begin_line_of_a_new_session_and_of_a_resume_that_began_a_new_one_names_no_earlier_end(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None)
    run_action(ns, monkeypatch, "begin", driver="loop")
    assert "Guardian session begun with the loop driver." in entries(server)
    server = begin_stored(ns, monkeypatch, "loop", None, [], "true")
    assert not any("It had ended" in line for line in entries(server))


def test_a_pass_of_a_re_opened_session_does_not_bring_the_old_reason_back(ns, monkeypatch):
    # the committed copy is what begin wrote: running, no reason; the pass ends the session done
    reopened = state_of(8, status="done", stall_reason=None, reopened_from={"status": "stopped", "reason": WATCHDOG_REASON, "at": HEARTBEAT})
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(7)),
                        committed=state_of(7, stall_reason=None, reopened_from=reopened["reopened_from"]))
    run_turn(ns, server, monkeypatch, reopened, status_after="done")
    stored = ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"])
    assert stored["status"] == "done" and not stored.get("stall_reason") and stored["reopened_from"]["reason"] == WATCHDOG_REASON
    assert not server.final_loop_write().get("stall_reason")


def test_a_re_opened_session_that_ends_error_or_stopped_later_shows_only_the_new_reason(ns, monkeypatch):
    earlier = {"status": "stopped", "reason": WATCHDOG_REASON, "at": HEARTBEAT}
    errored = state_of(8, status="error", stall_reason="the model call failed", reopened_from=earlier)
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(7)), committed=state_of(7, stall_reason=None, reopened_from=earlier))
    run_turn(ns, server, monkeypatch, errored, status_after="error")
    stored = ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"])
    assert ns["guardian_turn_ended_line"](stored) == "Guardian session ended with status error: the model call failed"
    # a stop that came in during the pass: its reason is the committed one, not the earlier end's
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(7)),
                        committed={"status": "stopped", "stall_reason": "stopped by dana: wrong case", "session_token": "tok-1"})
    run_turn(ns, server, monkeypatch, state_of(8, stall_reason=None, reopened_from=earlier))
    stored = ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"])
    assert ns["guardian_turn_ended_line"](stored) == "Guardian session ended with status stopped: stopped by dana: wrong case"
    # a stop with no reason text does not bring the old one back either
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(7)),
                        committed={"status": "stopped", "stall_reason": None, "session_token": "tok-1"})
    run_turn(ns, server, monkeypatch, state_of(8, stall_reason=None, reopened_from=earlier))
    stored = ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"])
    assert ns["guardian_turn_ended_line"](stored) == "Guardian session ended with status stopped: no reason recorded"


def test_a_begin_that_fails_writes_no_status(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(3), list_text="x", list_write_fails=True)
    run_action(ns, monkeypatch, "begin")
    assert server.field_writes == []


def test_begin_writes_no_status_when_incident_fields_are_off(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None)
    server.lists["guardian_settings"] = json.dumps({"incident_fields_enabled": False})
    run_action(ns, monkeypatch, "begin")
    assert server.field_writes == []


def test_a_pass_that_ends_the_session_for_its_pass_limit_writes_error(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(30), passes=45, pass_limit=45))
    run_pass(ns, monkeypatch)
    assert server.run_statuses() == ["error"] and server.field_writes[0]["guardianheartbeat"] == HEARTBEAT


def test_a_pass_that_finds_its_turn_started_twice_writes_error(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(2), list_text=with_mark(ns, state_of(2), 2, 2))
    run_pass(ns, monkeypatch)
    assert server.run_statuses() == ["error"]


def test_a_turn_that_cannot_continue_writes_error(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(1))
    run_turn_at_now(ns, server, monkeypatch, state_of(2), reschedule=False, narration="tick 2: nothing left to schedule")
    assert server.run_statuses() == ["error"]


def test_a_pass_whose_state_cannot_be_saved_writes_error(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(5)), list_write_fails=True)
    run_turn_at_now(ns, server, monkeypatch, state_of(6))
    assert server.run_statuses() == ["error"]


def test_the_read_failure_that_ends_the_session_writes_error_and_the_earlier_ones_do_not(ns, monkeypatch):
    server = run_unreadable(ns, monkeypatch, state_of(5, step={"continue": True, "reason": "state_unreadable", "read_failures": 1}))
    assert server.run_statuses() == []
    server = run_unreadable(ns, monkeypatch, state_of(5, step={"continue": True, "reason": "state_unreadable", "read_failures": 2}))
    assert server.run_statuses() == ["error"]


def test_a_turn_that_concludes_writes_the_final_status_once_when_the_tick_did_not(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(1))
    run_turn_at_now(ns, server, monkeypatch, state_of(2, status="done"), status_after="done")
    assert server.run_statuses() == ["done"]


def test_a_turn_writes_no_status_when_the_incident_already_holds_it_or_the_pass_was_superseded(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(1))
    monkeypatch.setattr(demisto_mock, "incident", lambda: {"id": "77", "CustomFields": {"guardianrunstatus": "done"}})
    run_turn_at_now(ns, server, monkeypatch, state_of(2, status="done"), status_after="done")
    assert server.field_writes == []
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(5)))
    run_pass(ns, monkeypatch, lambda a: {"reschedule": False, "narration": "older", "cadence": None, "next_args": {}, "loop_state": None,
                                         "report_job_guard": False, "superseded": True})
    assert server.field_writes == []


def test_publish_writes_the_final_status_of_the_session_it_publishes(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(6), list_text=owned(ns, state_of(7, status="done")))
    run_action(ns, monkeypatch, "publish")
    assert server.run_statuses() == ["done"]
    server = FakeServer(monkeypatch, context_loop=state_of(6), list_text=owned(ns, state_of(7)))
    run_action(ns, monkeypatch, "publish")  # still running when the loop ended: error
    assert server.run_statuses() == ["error"]


def test_publish_writes_nothing_when_the_incident_already_holds_the_status(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(6), list_text=owned(ns, state_of(7, status="done")))
    monkeypatch.setattr(demisto_mock, "incident", lambda: {"id": "77", "CustomFields": {"guardianrunstatus": "done"}})
    run_action(ns, monkeypatch, "publish")
    assert server.field_writes == []


# -- continuing a session that ended done (the chat message that has not been applied yet) -------------------------------------------
def inbox_event(event_id, kind, text="", when="2027-01-15T07:00:00.000000Z", **args):
    return {"id": event_id, "time": when, "kind": kind, "text": text, "by": "alice", "args": args}


def run_begin_with_inbox(ns, monkeypatch, server, events, **args):
    """`begin` with an inbox in the incident context (the FakeServer's context holds only Guardian.Loop, so it is replaced)."""
    loop = server.context_loop
    monkeypatch.setattr(demisto_mock, "context", lambda: {"Guardian": dict({"Inbox": events}, **({"Loop": loop} if loop is not None else {}))})
    run_action(ns, monkeypatch, "begin", **args)


def test_a_resumed_loop_session_that_ended_done_is_re_opened_when_a_chat_message_has_not_been_applied(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(7, status="done", inbox_seen=["old"], force_conclude=True)))
    run_begin_with_inbox(ns, monkeypatch, server, [inbox_event("old", "chat", "applied"), inbox_event("c1", "chat", "one more thing")], resume="true")
    state = ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"])
    assert state["status"] == "running" and state["force_conclude"] is False and state["tick"] == 7 and state["inbox_seen"] == ["old"]
    assert [e["id"] for e in ns["guardian_tick_inbox_unseen"](state, [inbox_event("c1", "chat", "one more thing")])] == ["c1"]
    mirror = server.final_loop_write()
    assert mirror["status"] == "running" and mirror["step"] == {"continue": True, "reason": "begin"}
    assert server.run_statuses() == ["queued"]


def test_a_resumed_scheduled_session_that_ended_done_is_re_opened_the_same_way(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(7, status="done", driver="scheduled", passes=3, session_token="x"))
    run_begin_with_inbox(ns, monkeypatch, server, [inbox_event("c1", "chat", "one more thing")], driver="scheduled", resume="true")
    loop = server.final_loop_write()
    assert loop["status"] == "running" and loop["driver"] == "scheduled" and "passes" not in loop and "session_token" not in loop
    assert server.run_statuses() == ["queued"]


@pytest.mark.parametrize("events,seen", [
    ([], []),                                                                              # nothing was said
    ([inbox_event("c1", "chat", "applied already")], ["c1"]),                             # a message that the session has applied
    ([inbox_event("c1", "chat", "   ")], []),                                              # an empty message
    ([inbox_event("s1", "stop", "enough")], []),                                           # a stop never re-opens anything
    ([inbox_event("k1", "compact", keep_recent="4"), inbox_event("w1", "wake")], []),      # nor does a compaction request or a wake
])
def test_a_resumed_session_that_ended_done_stays_done_without_a_chat_message_it_has_not_applied(ns, monkeypatch, events, seen):
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(7, status="done", inbox_seen=seen)))
    run_begin_with_inbox(ns, monkeypatch, server, events, resume="true")
    assert ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"])["status"] == "done"
    assert server.final_loop_write()["step"]["continue"] is False and server.run_statuses() == ["done"]
    server = FakeServer(monkeypatch, context_loop=state_of(7, status="done", inbox_seen=seen))
    run_begin_with_inbox(ns, monkeypatch, server, events, driver="scheduled", resume="true")
    assert [v for k, v in server.ctx_writes if k == "Guardian.Loop"] == []  # the scheduled copy is left as it is


def test_a_session_that_ended_done_is_never_re_opened_by_a_begin_without_resume(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state_of(7, status="done")))
    run_begin_with_inbox(ns, monkeypatch, server, [inbox_event("c1", "chat", "one more thing")])
    assert "state" not in header_of(server)  # a new session: no state at all


def test_a_session_stopped_by_the_stop_command_is_continued_without_stopping_again(ns, monkeypatch):
    stopped = state_of(7, status="stopped", stall_reason="stopped by an analyst: x; no pass was running", inbox_seen=["s1"], pending=None)
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, stopped))
    run_begin_with_inbox(ns, monkeypatch, server, [inbox_event("s1", "stop", "x"), inbox_event("c1", "chat", "carry on")], resume="true")
    state = ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"])
    assert state["status"] == "running"
    unseen = ns["guardian_tick_inbox_unseen"](state, [inbox_event("s1", "stop", "x"), inbox_event("c1", "chat", "carry on")])
    assert [e["id"] for e in unseen] == ["c1"]  # the stop is applied already; the message is not


def test_a_pass_never_re_opens_an_ended_session_for_a_chat_message(ns, monkeypatch):
    # the loop driver has its own rule (begin with resume); the rule of the scheduled chain's first run is switched off here
    assert ns["GUARDIAN_TICK_USE_CHAIN_TOKEN"] is False
    done = state_of(7, status="done")
    server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, done))
    monkeypatch.setattr(demisto_mock, "context", lambda: {"Guardian": {"Inbox": [inbox_event("c1", "chat", "one more thing")]}})
    ns["guardian_tick_now"] = lambda: NOW
    monkeypatch.setattr(demisto_mock, "args", lambda: {"prompt": "p"})
    ns["main"]()
    state = ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"])
    assert state["status"] == "done"
    assert not any(c == "guardian-llm-chat" for c in server.names())
    assert ns["guardian_tick_reopen_for_chat"](dict(done), [inbox_event("c1", "chat", "one more thing")]) is True  # the helper alone would


# -- the two kinds of resume: `true` (GuardianAgentLoop) and `only` (Guardian Resume Session) -----------------------------------------------
CHAT = inbox_event("c1", "chat", "one more thing")


def begin_stored(ns, monkeypatch, driver, state, events, mode, list_driver=True):
    """`begin` over a stored session: for the loop driver it is the List, for the scheduled driver the context copy."""
    if driver == "loop":
        server = FakeServer(monkeypatch, context_loop=None, list_text=owned(ns, state) if state is not None else None)
    else:
        server = FakeServer(monkeypatch, context_loop=state)
    run_begin_with_inbox(ns, monkeypatch, server, events, driver=driver, resume=mode)
    return server


def stored_status(ns, server, driver):
    if driver == "loop":
        text = server.lists.get("guardian_loopstate_77")
        state = ns["guardian_loopstate_unpack"](text) if text else None
        return state["status"] if state else None
    writes = [v for k, v in server.ctx_writes if k == "Guardian.Loop"]
    return writes[-1]["status"] if writes else None


@pytest.mark.parametrize("driver", ["loop", "scheduled"])
@pytest.mark.parametrize("mode", ["true", "only"])
def test_a_running_session_continues_for_both_kinds_of_resume(ns, monkeypatch, driver, mode):
    server = begin_stored(ns, monkeypatch, driver, state_of(5, status="running", pending={"approval_id": "a-1"}), [], mode)
    assert session_write(server)["ok"] == "true" and session_write(server)["resume"] is True
    if driver == "loop":
        kept = ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"])
        assert kept["status"] == "running" and kept["tick"] == 5 and kept["pending"] == {"approval_id": "a-1"} and kept["passes"] == 0
        assert header_of(server)["token"] != "tok-1" and header_of(server)["passes"] == 0  # the pass count starts again
    else:
        assert [v for k, v in server.ctx_writes if k == "Guardian.Loop"] == []


@pytest.mark.parametrize("driver", ["loop", "scheduled"])
def test_resume_true_with_nothing_stored_begins_a_new_session(ns, monkeypatch, driver):
    server = begin_stored(ns, monkeypatch, driver, None, [], "true")
    assert session_write(server)["ok"] == "true" and session_write(server)["resume"] is True
    if driver == "loop":
        assert "state" not in header_of(server) and any("no session to resume" in line for line in entries(server))


@pytest.mark.parametrize("driver", ["loop", "scheduled"])
@pytest.mark.parametrize("status", ["done", "stopped", "error"])
def test_resume_true_reopens_an_ended_session_only_for_an_unapplied_chat_message(ns, monkeypatch, driver, status):
    # a session that !guardian-stop, the watchdog, the kill switch or an error ended is not revived by running its playbook again
    left = begin_stored(ns, monkeypatch, driver, state_of(7, status=status, pending={"approval_id": "a-1"}), [], "true")
    assert session_write(left)["ok"] == "true" and stored_status(ns, left, driver) in (status, None)
    reopened = begin_stored(ns, monkeypatch, driver, state_of(7, status=status, pending={"approval_id": "a-1"}, force_conclude=True), [CHAT], "true")
    assert stored_status(ns, reopened, driver) == "running"
    state = (ns["guardian_loopstate_unpack"](reopened.lists["guardian_loopstate_77"]) if driver == "loop"
             else [v for k, v in reopened.ctx_writes if k == "Guardian.Loop"][-1])
    assert state["tick"] == 7 and state["pending"] == {"approval_id": "a-1"} and state["force_conclude"] is False  # the turn count and the approval stay


@pytest.mark.parametrize("driver", ["loop", "scheduled"])
def test_resume_true_leaves_an_ended_session_as_it_is_for_a_chat_message_it_has_applied_or_an_empty_one_or_another_event(ns, monkeypatch, driver):
    for events, seen in (([CHAT], ["c1"]), ([inbox_event("c1", "chat", "  ")], []), ([inbox_event("s1", "stop", "x")], []),
                         ([inbox_event("k1", "compact", keep_recent="3")], []), ([inbox_event("w1", "wake")], [])):
        server = begin_stored(ns, monkeypatch, driver, state_of(7, status="stopped", inbox_seen=seen), events, "true")
        assert stored_status(ns, server, driver) in ("stopped", None)


@pytest.mark.parametrize("driver", ["loop", "scheduled"])
@pytest.mark.parametrize("status", ["stopped", "error"])
def test_resume_only_reopens_a_stopped_or_errored_session_without_a_chat_message(ns, monkeypatch, driver, status):
    server = begin_stored(ns, monkeypatch, driver, state_of(7, status=status, pending={"approval_id": "a-1"}, awaiting_analyst={"question": "q"}), [], "only")
    assert session_write(server)["ok"] == "true" and stored_status(ns, server, driver) == "running"
    state = (ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"]) if driver == "loop"
             else [v for k, v in server.ctx_writes if k == "Guardian.Loop"][-1])
    assert state["tick"] == 7 and state["pending"] == {"approval_id": "a-1"} and state["awaiting_analyst"] is None
    if driver == "loop":
        assert state["passes"] == 0 and server.final_loop_write()["step"] == {"continue": True, "reason": "begin"}
    assert server.run_statuses() == ["queued"]


@pytest.mark.parametrize("driver", ["loop", "scheduled"])
def test_resume_only_reopens_a_done_session_for_an_unapplied_chat_message(ns, monkeypatch, driver):
    server = begin_stored(ns, monkeypatch, driver, state_of(7, status="done"), [CHAT], "only")
    assert session_write(server)["ok"] == "true" and stored_status(ns, server, driver) == "running"


@pytest.mark.parametrize("driver", ["loop", "scheduled"])
def test_resume_only_refuses_a_done_session_with_no_chat_message_and_changes_nothing(ns, monkeypatch, driver):
    for events, seen in (([], []), ([CHAT], ["c1"]), ([inbox_event("s1", "stop", "x")], [])):
        server = begin_stored(ns, monkeypatch, driver, state_of(7, status="done", inbox_seen=seen), events, "only")
        session = session_write(server)
        assert session["ok"] == "false" and session["reason"] == "the session has finished; send a chat message first to continue it"
        assert [k for k, _ in server.ctx_writes] == ["Guardian.Session"] and server.field_writes == []
        assert not any(c in server.names() for c in ("setList", "createList"))
        assert any("could not begin" in line and "send a chat message first" in line for line in entries(server))
        assert "Guardian Resume Session" not in " ".join(entries(server))


@pytest.mark.parametrize("driver", ["loop", "scheduled"])
def test_resume_only_with_nothing_stored_starts_nothing(ns, monkeypatch, driver):
    server = begin_stored(ns, monkeypatch, driver, None, [CHAT], "only")
    session = session_write(server)
    assert session["ok"] == "false" and session["reason"] == "there is no session to continue on this incident"
    assert [k for k, _ in server.ctx_writes] == ["Guardian.Session"] and server.field_writes == [] and server.lists == {}
    assert "Guardian Resume Session" not in " ".join(entries(server))


def test_resume_only_with_a_deleted_state_starts_nothing(ns, monkeypatch):
    # the List still has a header (a session was begun), but no state and no context copy is left
    header_only = ns["guardian_loopstate_pack"](None, {"token": "tok-1", "driver": "loop", "status": "running", "passes": 0})
    server = FakeServer(monkeypatch, context_loop=None, list_text=header_only)
    run_begin_with_inbox(ns, monkeypatch, server, [], resume="only")
    assert session_write(server)["ok"] == "false" and header_of(server)["token"] == "tok-1"


def test_the_resume_argument_is_read_as_true_only_or_a_new_session(ns):
    mode = ns["guardian_turn_resume_mode"]
    assert [mode(v) for v in ("true", "TRUE", "yes", "1", "only", " Only ", "false", "", None, "perhaps")] == [
        "true", "true", "true", "true", "only", "only", None, None, None, None]


# -- a stored state with no transcript is "nothing stored" -------------------------------------------------------------------------------
#: What a session that never got a transcript leaves: closed by `!guardian-stop`, by the watchdog, and by the turn's own guard.
NO_TRANSCRIPT = {
    "stop": {"tick": 0, "run_id": "77", "session_id": "no-session-77", "status": "stopped", "pending": None, "awaiting_analyst": None,
             "stall_reason": "stopped by an analyst: x; no pass was running", "inbox_seen": ["s1"]},
    "watchdog": {"tick": 0, "run_id": "77", "session_id": "no-session-77", "status": "stopped", "pending": None, "awaiting_analyst": None,
                 "stall_reason": "stalled: no heartbeat for 40 minutes"},
    "guard": {"tick": 0, "run_id": "77", "session_id": "guard-77", "status": "error",
              "stall_reason": "Guardian stopped this session: model turn 1 was started 2 times and never finished"},
}


@pytest.mark.parametrize("driver", ["loop", "scheduled"])
@pytest.mark.parametrize("closed_by", sorted(NO_TRANSCRIPT))
def test_resume_only_with_a_state_that_has_no_transcript_starts_nothing(ns, monkeypatch, driver, closed_by):
    server = begin_stored(ns, monkeypatch, driver, dict(NO_TRANSCRIPT[closed_by]), [CHAT], "only")
    session = session_write(server)
    assert session["ok"] == "false" and session["reason"] == "there is no session to continue on this incident"
    assert [k for k, _ in server.ctx_writes] == ["Guardian.Session"] and server.field_writes == []
    assert not any(c in server.names() for c in ("setList", "createList"))  # the List of the loop case is not written
    assert "Guardian Resume Session" not in " ".join(entries(server)) and "(continue the stored session)" not in json.dumps(server.ctx_writes)


@pytest.mark.parametrize("driver", ["loop", "scheduled"])
@pytest.mark.parametrize("closed_by", sorted(NO_TRANSCRIPT))
def test_resume_true_with_a_state_that_has_no_transcript_begins_a_new_session_with_its_real_prompt(ns, monkeypatch, driver, closed_by):
    server = begin_stored(ns, monkeypatch, driver, dict(NO_TRANSCRIPT[closed_by]), [CHAT], "true")
    assert session_write(server)["ok"] == "true" and session_write(server)["resume"] is True
    if driver == "loop":
        # no state is carried over: the first pass starts a new session from the prompt it is given
        assert "state" not in header_of(server) and header_of(server)["token"] != "tok-1"
        assert server.final_loop_write()["step"] == {"continue": True, "reason": "begin"} and server.final_loop_write()["status"] == "running"
        assert any("no session to resume" in line for line in entries(server))
    else:
        assert [v for k, v in server.ctx_writes if k == "Guardian.Loop"] == []  # the minimal copy is left for the tick, which starts afresh


@pytest.mark.parametrize("driver", ["loop", "scheduled"])
def test_resume_true_does_not_re_open_a_session_that_was_closed_from_outside_for_a_chat_that_was_already_in_the_inbox(ns, monkeypatch, driver):
    closed = state_of(7, status="stopped", stall_reason="stalled: no heartbeat for 40 minutes", inbox_seen=["c1"])
    before = begin_stored(ns, monkeypatch, driver, dict(closed), [CHAT], "true")
    assert stored_status(ns, before, driver) in ("stopped", None)
    after = begin_stored(ns, monkeypatch, driver, dict(closed), [CHAT, inbox_event("c2", "chat", "sent after the close")], "true")
    assert stored_status(ns, after, driver) == "running"


# -- check: one wake-up per wait, for the minute after its deadline ---------------------------------------------------------------
def wake_minute(epoch):
    import time as _time
    return _time.gmtime(epoch + 60).tm_min


def test_check_schedules_one_wake_up_for_the_minute_after_the_deadline_and_records_it_in_the_header(ns, monkeypatch):
    state = waiting_state()
    server = FakeServer(monkeypatch, context_loop=state, list_text=owned(ns, state))
    server.lists["guardian_approvals_ledger"] = json.dumps([{"approval_id": "a-1", "status": "pending"}])
    ns["guardian_tick_now"] = lambda: NOW
    run_action(ns, monkeypatch, "check")
    deadline = NOW + 3000
    minute = wake_minute(deadline)
    assert server.schedules == [{"command": "!guardian-wake wait=approval:a-1 deadline={} minute={}".format(deadline, minute),
                                 "cron": "{} * * * *".format(minute), "times": 1}]
    header = json.loads(server.lists["guardian_loopstate_77"])
    assert header["wake"] == {"wait": "approval:a-1", "at": HEARTBEAT, "entry": "entry-1@77"} and header["token"] == "tok-1"
    assert ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"])["pending"]["approval_id"] == "a-1"  # the state is untouched
    assert [v for k, v in server.ctx_writes if k == "Guardian.Wait"][-1]["wake"] == "scheduled"
    assert not [e for e in server.posted if isinstance(e, dict) and "could not be scheduled" in str(e.get("HumanReadable"))]


def test_a_second_check_of_the_same_wait_schedules_nothing_and_a_new_wait_schedules_again(ns, monkeypatch):
    state = waiting_state()
    server = FakeServer(monkeypatch, context_loop=state, list_text=owned(ns, state))
    server.lists["guardian_approvals_ledger"] = json.dumps([{"approval_id": "a-1", "status": "pending"}, {"approval_id": "a-2", "status": "pending"}])
    ns["guardian_tick_now"] = lambda: NOW
    run_action(ns, monkeypatch, "check")
    run_action(ns, monkeypatch, "check")
    assert len(server.schedules) == 1 and [v["wake"] for k, v in server.ctx_writes if k == "Guardian.Wait"] == ["scheduled", "scheduled"]
    other = waiting_state()
    other["pending"] = {"approval_id": "a-2", "since_epoch": NOW - 30, "deadline_epoch": NOW + 2000}
    server.lists["guardian_loopstate_77"] = owned(ns, other)  # the session was woken, ran, and parked on another approval: no `wake` in its header
    run_action(ns, monkeypatch, "check")
    assert len(server.schedules) == 2 and "wait=approval:a-2 " in server.schedules[1]["command"]


def test_a_question_wait_is_named_by_its_start_and_has_its_own_deadline(ns, monkeypatch):
    state = waiting_state("analyst")
    server = FakeServer(monkeypatch, context_loop=state, list_text=owned(ns, state))
    run_action(ns, monkeypatch, "check")
    assert server.schedules[0]["command"].startswith("!guardian-wake wait=analyst:{} deadline={} ".format(NOW - 60, NOW + 1700))
    assert json.loads(server.lists["guardian_loopstate_77"])["wake"]["wait"] == "analyst:{}".format(NOW - 60)


@pytest.mark.parametrize("deadline, minute", [
    (1_800_000_000, 1),            # 08:00:00 -> the minute after is 08:01
    (1_800_000_000 + 59 * 60 + 30, 0),   # 08:59:30 -> 09:00:30: the minute rolls over the hour
    (1_800_000_000 + 59 * 60, 0),        # 08:59:00 -> 09:00
    (1_800_000_000 + 58 * 60 + 59, 59),  # 08:58:59 -> 08:59:59: still the 59th minute
    (1_800_000_000 + 15 * 3600 + 59 * 60 + 30, 0),   # 23:59:30 -> 00:00:30 of the next day
    (1_800_000_000 + 37 * 60 + 10, 38),
])
def test_the_cron_minute_is_the_utc_minute_of_the_deadline_plus_a_minute(ns, deadline, minute):
    assert ns["guardian_turn_wake_minute"](deadline) == minute


@pytest.mark.parametrize("reply", ["error", "raise", "no id"])
def test_a_schedule_that_fails_parks_anyway_says_so_once_and_leaves_the_wait_to_the_sweep(ns, monkeypatch, reply):
    state = waiting_state()
    server = FakeServer(monkeypatch, context_loop=state, list_text=owned(ns, state))
    server.lists["guardian_approvals_ledger"] = json.dumps([{"approval_id": "a-1", "status": "pending"}])
    server.schedule_reply = reply
    before = server.lists["guardian_loopstate_77"]
    run_action(ns, monkeypatch, "check")
    answer = [v for k, v in server.ctx_writes if k == "Guardian.Wait"][-1]
    assert answer["resolved"] == "no" and answer["wake"].startswith("not scheduled: ")
    lines = [str(e.get("HumanReadable")) for e in server.posted if isinstance(e, dict) and "could not be scheduled" in str(e.get("HumanReadable"))]
    assert len(lines) == 1 and "hourly housekeeping sweep ends it" in lines[0]
    assert [e for e in server.posted if isinstance(e, dict) and e.get("IgnoreAutoExtract")] and server.lists["guardian_loopstate_77"] == before


def test_a_header_write_that_fails_does_not_stop_the_pass_from_parking(ns, monkeypatch):
    state = waiting_state()
    server = FakeServer(monkeypatch, context_loop=state, list_text=owned(ns, state))
    server.lists["guardian_approvals_ledger"] = json.dumps([{"approval_id": "a-1", "status": "pending"}])
    original = server.execute

    def refusing(command, args):
        if command == "setList" and args.get("listName") == "guardian_loopstate_77":
            return [{"Type": 4, "ContentsFormat": "text", "Contents": "disk full"}]
        return original(command, args)

    monkeypatch.setattr(demisto_mock, "executeCommand", refusing)
    run_action(ns, monkeypatch, "check")
    answer = [v for k, v in server.ctx_writes if k == "Guardian.Wait"][-1]
    assert answer["resolved"] == "no" and answer["wake"] == "scheduled" and len(server.schedules) == 1


def test_no_wake_up_is_scheduled_when_the_check_says_yes(ns, monkeypatch):
    for state in (waiting_state(), ):
        server = FakeServer(monkeypatch, context_loop=state, list_text=owned(ns, state))
        server.lists["guardian_approvals_ledger"] = json.dumps([{"approval_id": "a-1", "status": "approved"}])
        run_action(ns, monkeypatch, "check")
        assert server.schedules == [] and "wake" not in [v for k, v in server.ctx_writes if k == "Guardian.Wait"][-1]


def test_a_wake_up_lives_as_long_as_its_wait_in_the_header(ns, monkeypatch):
    waiting = waiting_state()
    kept = json.loads(ns["guardian_loopstate_pack"](waiting, {"token": "t", "wake": {"wait": "approval:a-1", "at": "x", "entry": "e"}}))
    assert kept["wake"]["wait"] == "approval:a-1"
    ended = json.loads(ns["guardian_loopstate_pack"](state_of(4), {"token": "t", "wake": {"wait": "approval:a-1", "at": "x", "entry": "e"}}))
    assert "wake" not in ended and "wake" in ns["GUARDIAN_LOOPSTATE_HEADER_KEYS"]


# -- the request of a pass is the request of the pass before it, plus what that pass appended ------------------------------------
class PassServer(FakeServer):
    """FakeServer that also answers what a real pass of the tick calls: the prompt and tool-list builders, the model, the tool
    bridge and the cost ledger. `requests` holds the text of every model request at the time it was made."""

    def __init__(self, monkeypatch, completions, catalog):
        super().__init__(monkeypatch)
        self.completions = completions
        self.catalog = catalog
        self.requests = []
        self.lists["guardian_settings"] = json.dumps({"model_tier": "large"})

    def execute(self, command, args):
        if command == "GuardianPromptBuilder":
            return [{"Type": 1, "Contents": {"prompt": "SYSTEM PROMPT", "meta": {}}}]
        if command == "GuardianToolCatalogBuilder":
            return [{"Type": 1, "Contents": {"catalog": json.loads(json.dumps(self.catalog, sort_keys=True))}}]
        if command == "guardian-llm-chat":
            self.requests.append((json.dumps(args["messages"]), json.dumps(args.get("tools"))))
            return [{"Type": 1, "Contents": self.completions[min(len(self.requests), len(self.completions)) - 1]}]
        if command == "GuardianToolBridge":
            result = {"tool_call_id": args.get("tool_call_id"), "tool_name": args.get("tool_name"), "status": "ok", "ok": True,
                      "result": {"Score": 1}, "error": None}
            return [{"Type": 1, "Contents": {"tool_result": result, "audit": {}}}]
        if command == "GuardianCostLedger":
            tokens = {"prompt_tokens": 10, "completion_tokens": 5, "cached_tokens": 0, "total_tokens": 15}
            return [{"Type": 1, "Contents": {"usd": 0.001, "tokens": tokens}}]
        return super().execute(command, args)


def model_reply(content=None, tool_call=None):
    message = {"role": "assistant", "content": content}
    if tool_call:
        message["tool_calls"] = [tool_call]
    return {"choices": [{"index": 0, "message": message}], "content_filter": False,
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}}


def test_every_pass_sends_the_request_of_the_pass_before_plus_what_that_pass_appended(ns, monkeypatch):
    catalog = [{"type": "function", "function": {"name": "ip", "description": "Reputation of an IP address.",
                                                 "parameters": {"type": "object", "properties": {"ip": {"type": "string"}}}}},
               {"type": "function", "function": {"name": "getEntries", "description": "War Room entries.",
                                                 "parameters": {"type": "object", "properties": {"id": {"type": "string"}}}}}]
    replies = [
        model_reply(tool_call={"id": "call_1", "type": "function", "function": {"name": "ip", "arguments": "{\"ip\": \"192.0.2.7\"}"}}),
        model_reply(tool_call={"id": "call_2", "type": "function", "function": {"name": "getEntries", "arguments": "{\"id\": \"77\"}"}}),
        model_reply(content="Verdict: benign"),
    ]
    server = PassServer(monkeypatch, replies, catalog)
    monkeypatch.setattr(demisto_mock, "args", lambda: {"prompt": "Investigate 192.0.2.7"})

    for _pass in range(3):
        ns["main"]()

    assert len(server.requests) == 3
    assert ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"])["status"] == "done"
    for (earlier_messages, earlier_tools), (later_messages, later_tools) in zip(server.requests, server.requests[1:]):
        assert later_messages.startswith(earlier_messages[:-1]) and later_messages[len(earlier_messages) - 1] == ","
        assert later_tools == earlier_tools


# -- a pass keeps the session's tool list and what it stored, through the List -------------------------------------------------
class StoringPassServer(PassServer):
    """PassServer whose bridge cuts the first result (and hands back the full payload), records every bridge call, and whose
    tool-list builder answers a different list after the first build (as `!guardian-tools` or a sub-agent would)."""

    def __init__(self, monkeypatch, ns, completions, catalog):
        super().__init__(monkeypatch, completions, catalog)
        self.bridge_args = []
        self.builds = 0
        self.files = []
        ns["fileResult"] = lambda name, data: self.files.append((name, data)) or {"Type": 3, "File": name, "FileID": "fid-{}".format(len(self.files))}

    def execute(self, command, args):
        if command == "GuardianToolCatalogBuilder":
            self.builds += 1
            if self.builds > 1:
                return [{"Type": 1, "Contents": {"catalog": [{"type": "function", "function": {"name": "whois"}}]}}]
        if command == "GuardianToolBridge":
            self.bridge_args.append(dict(args))
            if len(self.bridge_args) == 1:
                result = {"tool_call_id": args.get("tool_call_id"), "tool_name": args.get("tool_name"), "status": "ok", "ok": True,
                          "result": "head...tail", "error": None, "truncated": True, "truncation_note": "cut."}
                return [{"Type": 1, "Contents": {"tool_result": result, "audit": {}, "full_payload": {"rows": [{"n": n} for n in range(99)]}}}]
        return super().execute(command, args)


def test_a_pass_stores_a_cut_result_and_a_later_pass_reads_it_with_the_tool_list_it_began_with(ns, monkeypatch):
    catalog = [{"type": "function", "function": {"name": "ip", "description": "ip", "parameters": {"type": "object", "properties": {}}}},
               {"type": "function", "function": {"name": "GuardianEvidenceRead", "description": "reads",
                                                 "parameters": {"type": "object", "properties": {}}}}]
    replies = [
        model_reply(tool_call={"id": "call_1", "type": "function", "function": {"name": "ip", "arguments": "{\"ip\": \"192.0.2.7\"}"}}),
        model_reply(tool_call={"id": "call_2", "type": "function", "function": {"name": "GuardianEvidenceRead",
                                                                                "arguments": "{\"evidence\": \"E1\", \"mode\": \"info\"}"}}),
        model_reply(content="Verdict: benign"),
    ]
    server = StoringPassServer(monkeypatch, ns, replies, catalog)
    monkeypatch.setattr(demisto_mock, "args", lambda: {"prompt": "Investigate 192.0.2.7"})

    ns["main"]()
    state = ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"])
    assert state["evidence_index"][0]["id"] == "E1" and state["evidence_index"][0]["file"] == "guardian-evidence-ip-call_1.json"
    assert [t["function"]["name"] for t in json.loads(state["tool_catalog_json"])] == ["ip", "GuardianEvidenceRead"]

    for _pass in range(2):
        ns["_GUARDIAN_TICK_STORED_TEXTS"].update(session=None, texts={})  # each pass is a new process: nothing in memory
        ns["main"]()

    read = json.loads(server.bridge_args[1]["tool_args"])
    assert read["file"] == "guardian-evidence-ip-call_1.json" and read["file_id"] == "fid-1"
    assert len({tools for _messages, tools in server.requests}) == 1  # the same tool list on every pass
    tool_message = [m for m in json.loads(server.requests[1][0]) if m["role"] == "tool"][0]
    assert json.loads(tool_message["content"])["evidence"]["id"] == "E1"


class DispatchingPassServer(PassServer):
    """PassServer whose bridge answers a sub-agent dispatch the way the bridge passes one on (the specialist's stored file entry,
    then the dispatch's answer naming it in `stored`), runs the real GuardianEvidenceRead for a read, and whose War Room holds
    the file entries the passes posted."""

    def __init__(self, monkeypatch, completions, catalog, tmp_path):
        super().__init__(monkeypatch, completions, catalog)
        self.tmp_path = tmp_path
        self.reads = []
        spec = importlib.util.spec_from_file_location("reader_for_turn_test", HERE.parent / "GuardianEvidenceRead" / "GuardianEvidenceRead.py")
        self.reader = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.reader)
        monkeypatch.setattr(demisto_mock, "getFilePath", lambda entry_id: {"name": "x", "path": str(tmp_path / entry_id)})

    def war_room(self):
        files = [e for e in self.posted if isinstance(e, dict) and e.get("Type") == 3]
        return [dict(e, ID="{}@77".format(n)) for n, e in enumerate(files, 1)]

    def execute(self, command, args):
        if command == "getEntries":
            wanted = set((args.get("filter") or {}).get("tags") or [])
            return [e for e in self.war_room() if not wanted or wanted & set(e.get("Tags") or [])]
        if command == "GuardianToolBridge" and args.get("tool_name") == "GuardianSubagentDispatch":
            number = json.loads(args["tool_args"])["evidence_from"]
            name = "guardian-evidence-subagent-url-s1.json"
            (self.tmp_path / "1@77").write_text(json.dumps({"rows": [{"url": "http://example.org/7", "note": "SPECIALIST-DATA"}]}))
            record = {"id": "E{}".format(number), "file": name, "file_id": "f-sub", "kind": "result", "tool": "url", "bytes": 80,
                      "lines": 1, "shape": "rows", "origin": "subagent"}
            result = {"tool_call_id": args.get("tool_call_id"), "tool_name": "GuardianSubagentDispatch", "status": "ok", "ok": True,
                      "result": {"summary": "one bad url, stored as E{}".format(number), "stored": [record]}, "error": None}
            return [{"Type": 3, "File": name, "FileID": "f-sub", "Contents": ""},
                    {"Type": 1, "Contents": {"tool_result": result, "audit": {}}}]
        if command == "GuardianToolBridge" and args.get("tool_name") == "GuardianEvidenceRead":
            read_args = json.loads(args["tool_args"])
            self.reads.append(read_args)
            try:
                answer, status, error = self.reader.guardian_evidence_read(read_args), "ok", None
            except self.reader.GuardianEvidenceReadError as exc:
                answer, status, error = None, "error", str(exc)
            result = {"tool_call_id": args.get("tool_call_id"), "tool_name": "GuardianEvidenceRead", "status": status,
                      "ok": status == "ok", "result": answer, "error": error}
            return [{"Type": 1, "Contents": {"tool_result": result, "audit": {}}}]
        return super().execute(command, args)


def test_a_result_a_specialist_stored_is_read_by_the_next_turn_through_the_bridge(ns, monkeypatch, tmp_path):
    catalog = [{"type": "function", "function": {"name": name, "description": name, "parameters": {"type": "object", "properties": {}}}}
               for name in ("GuardianSubagentDispatch", "GuardianEvidenceRead")]
    replies = [
        model_reply(tool_call={"id": "call_1", "type": "function", "function": {
            "name": "GuardianSubagentDispatch", "arguments": "{\"specialist\": \"phishing-analyst\", \"task\": \"check the url\"}"}}),
        model_reply(tool_call={"id": "call_2", "type": "function", "function": {
            "name": "GuardianEvidenceRead", "arguments": "{\"evidence\": \"E1\", \"mode\": \"search\", \"pattern\": \"SPECIALIST\"}"}}),
        model_reply(content="Verdict: malicious"),
    ]
    server = DispatchingPassServer(monkeypatch, replies, catalog, tmp_path)
    monkeypatch.setattr(demisto_mock, "args", lambda: {"prompt": "Investigate the url"})

    ns["main"]()
    state = ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"])
    assert [(r["id"], r["file_id"], r.get("origin")) for r in state["evidence_index"]] == [("E1", "f-sub", "subagent")]
    assert [e["File"] for e in server.war_room()] == ["guardian-evidence-subagent-url-s1.json"]  # passed on, tagged

    ns["_GUARDIAN_TICK_STORED_TEXTS"].update(session=None, texts={})  # the next pass is a new process: nothing in memory
    ns["main"]()

    assert server.reads == [dict(evidence="E1", mode="search", pattern="SPECIALIST", file="guardian-evidence-subagent-url-s1.json",
                                 file_id="f-sub", limit_bytes=server.reads[0]["limit_bytes"])]
    state = ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"])
    tool_message = [m for m in state["messages"] if m.get("role") == "tool" and m.get("tool_call_id") == "call_2"][-1]
    assert "SPECIALIST-DATA" in tool_message["content"] and '"status": "ok"' in tool_message["content"]


def test_a_state_the_list_cannot_take_with_its_history_buffer_is_saved_after_the_buffer_is_written_out(ns, monkeypatch):
    server = FakeServer(monkeypatch)
    files = []
    ns["fileResult"] = lambda name, data: files.append((name, data)) or {"Type": 3, "File": name, "FileID": "fid-h"}
    original = server.execute

    def refuse_a_state_with_a_buffer(command, args):
        if command in ("setList", "createList") and args.get("listName") == "guardian_loopstate_77":
            state = ns["guardian_loopstate_unpack"](args["listData"])
            if isinstance(state, dict) and state.get("history_buffer"):
                return [{"Type": 4, "ContentsFormat": "text", "Contents": "the list is too large"}]
        return original(command, args)

    monkeypatch.setattr(demisto_mock, "executeCommand", refuse_a_state_with_a_buffer)
    state = state_of(4, evidence_index=[{"id": "H1", "file": "guardian-evidence-history-77-1.json", "file_id": "", "kind": "history",
                                         "pending": True}],
                     history_buffer={"id": "H1", "messages": [{"role": "tool", "content": "cleared"}]})
    run_turn(ns, server, monkeypatch, state)

    saved = ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"])
    assert "history_buffer" not in saved and saved["evidence_index"][0]["file_id"] == "fid-h" and len(files) == 1
    assert json.loads(files[0][1]) == [{"role": "tool", "content": "cleared"}]


def test_a_loop_driven_session_the_kill_switch_halts_writes_out_the_history_buffer_its_list_state_holds(ns, monkeypatch):
    files = []
    ns["fileResult"] = lambda name, data: files.append((name, data)) or {"Type": 3, "File": name, "FileID": "fid-h"}
    held = state_of(5, evidence_index=[{"id": "H1", "file": "guardian-evidence-history-77-1.json", "file_id": "", "kind": "history",
                                        "pending": True}],
                    history_buffer={"id": "H1", "messages": [{"role": "tool", "content": "cleared"}]})
    server = FakeServer(monkeypatch, context_loop=state_of(3), list_text=packed(ns, held))  # the context copy has no buffer
    run_turn(ns, server, monkeypatch, None, narration="Guardian Agent Loop halted by kill switch",
             during=lambda: ns["guardian_tick_mark_status_only"]("stopped"))
    saved = ns["guardian_loopstate_unpack"](server.lists["guardian_loopstate_77"])
    assert saved["status"] == "stopped" and "history_buffer" not in saved
    assert saved["evidence_index"][0]["file_id"] == "fid-h" and not saved["evidence_index"][0].get("pending")
    assert [name for name, _data in files] == ["guardian-evidence-history-77-1.json"]
    assert json.loads(files[0][1]) == [{"role": "tool", "content": "cleared"}]


def test_a_session_the_turn_script_ends_in_error_writes_its_history_buffer_out(ns, monkeypatch):
    files = []
    ns["fileResult"] = lambda name, data: files.append((name, data)) or {"Type": 3, "File": name, "FileID": "fid-h"}
    server = FakeServer(monkeypatch, context_loop=state_of(1))
    state = state_of(2, **{"evidence_index": [{"id": "H1", "file": "guardian-evidence-history-77-1.json", "file_id": "", "kind": "history", "pending": True}],
                "history_buffer": {"id": "H1", "messages": [{"role": "tool", "content": "cleared"}]}})
    run_turn(ns, server, monkeypatch, state, reschedule=False, narration="tick 2: nothing left to schedule")
    loop = server.final_loop_write()
    assert loop["status"] == "error" and "history_buffer" not in loop and len(files) == 1
