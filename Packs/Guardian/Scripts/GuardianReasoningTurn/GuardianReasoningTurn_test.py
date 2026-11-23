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
        if command == "getContext":
            loop = self.committed if self.committed is not None else self.context_loop
            return [{"Type": 1, "ContentsFormat": "json", "Contents": {"context": {"Guardian": {"Loop": loop} if loop is not None else {}}}}]
        return []

    def names(self):
        return [c for c, _ in self.calls]

    def final_loop_write(self):
        return [v for k, v in self.ctx_writes if k == "Guardian.Loop"][-1]


def run_turn(ns, server, monkeypatch, state=None, merge=True, status_after="running", args=None, seen=None, job_name=None, raises=None,
             reschedule=None, narration="tick: called ip 198.51.100.23"):
    """Run main() with a fake turn. `seen` collects what the turn could read of Guardian.Loop. `reschedule` overrides whether the
    fake turn asks for another one (by default it does when `status_after` is running)."""
    monkeypatch.setattr(demisto_mock, "args", lambda: dict({"prompt": "p"}, **(args or {})))

    def fake_run(a):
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
    return ns["guardian_turn_store_pack"](state)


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
    assert action["predefined"] == ["reset", "publish", "ping"]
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
    assert ns["guardian_turn_store_unpack"](server.lists.get("guardian_loopstate_77")) is None  # no state in the List


def test_a_first_turn_that_failed_has_no_stall_reason_text_of_its_own_when_the_narration_is_empty(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None)
    run_turn(ns, server, monkeypatch, None, narration="\n  \n")
    assert server.final_loop_write()["stall_reason"] == "the first turn failed before a session started"


def test_the_session_playbook_loop_ends_on_the_minimal_error_state():
    """Read the exit conditions of the generated session playbook and check that the state a failed first turn leaves satisfies one."""
    playbook = yaml.safe_load((HERE.parent.parent / "Playbooks" / "playbook-GuardianSessionNoScheduling.yml").read_text())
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
    stored = ns["guardian_turn_store_unpack"](server.lists["guardian_loopstate_77"])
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
    assert ns["guardian_turn_store_unpack"](server.lists["guardian_loopstate_77"])["status"] == "error"


def test_a_turn_that_asks_for_another_one_is_left_running(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(1))
    run_turn(ns, server, monkeypatch, state_of(2))
    loop = server.final_loop_write()
    assert loop["status"] == "running" and "stall_reason" not in loop and loop["step"]["status"] == "running"
    assert ns["guardian_turn_store_unpack"](server.lists["guardian_loopstate_77"])["status"] == "running"


@pytest.mark.parametrize("status", ["done", "stopped", "error"])
def test_a_session_that_ended_is_not_rewritten_as_an_error(ns, monkeypatch, status):
    server = FakeServer(monkeypatch, context_loop=state_of(1))
    run_turn(ns, server, monkeypatch, state_of(2, status=status), status_after=status, reschedule=False)
    loop = server.final_loop_write()
    assert loop["status"] == status == loop["step"]["status"] and "stall_reason" not in loop


# -- read precedence ----------------------------------------------------------------------------------------------------------
def test_the_list_copy_is_used_when_it_is_the_same_session_and_newer(ns, monkeypatch):
    stored = state_of(5, marker="from-list")
    server = FakeServer(monkeypatch, context_loop=state_of(3, marker="from-context"), list_text=packed(ns, stored))
    seen = {}
    run_turn(ns, server, monkeypatch, state_of(6), seen=seen)
    assert seen["loop"]["marker"] == "from-list" and seen["tick"] == 5
    assert server.ctx_writes[0][1]["state_source"] == "list"


def test_the_list_copy_with_the_same_tick_is_used_and_called_context(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(3), list_text=packed(ns, state_of(3, marker="from-list")))
    seen = {}
    run_turn(ns, server, monkeypatch, state_of(4), seen=seen)
    assert seen["loop"]["marker"] == "from-list" and server.ctx_writes[0][1]["state_source"] == "context"


@pytest.mark.parametrize("stored,context", [
    (state_of(2, marker="old"), state_of(3, marker="ctx")),                       # the List copy is older
    (state_of(9, session="other", marker="old"), state_of(3, marker="ctx")),       # another session
    (state_of(9, marker="x"), state_of(3, status="stopped", marker="ctx")),        # a stop in the context wins
])
def test_the_context_copy_is_used_otherwise(ns, monkeypatch, stored, context):
    server = FakeServer(monkeypatch, context_loop=context, list_text=packed(ns, stored))
    seen = {}
    run_turn(ns, server, monkeypatch, state_of(4), seen=seen)
    assert seen["loop"]["marker"] == "ctx" and server.ctx_writes[0][1]["state_source"] == "context"


@pytest.mark.parametrize("list_text", [None, "{}", "not json", json.dumps({"v": 9, "state": "x"}), json.dumps({"v": 1, "state": "@@@"})])
def test_a_missing_empty_or_damaged_list_copy_is_ignored(ns, monkeypatch, list_text):
    server = FakeServer(monkeypatch, context_loop=state_of(3, marker="ctx"), list_text=list_text)
    seen = {}
    run_turn(ns, server, monkeypatch, state_of(4), seen=seen)
    assert seen["loop"]["marker"] == "ctx"


def test_a_list_copy_is_never_resumed_when_the_context_holds_no_session(ns, monkeypatch):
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
    back = ns["guardian_turn_store_unpack"](value)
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
    stored = ns["guardian_turn_store_unpack"](server.lists["guardian_loopstate_77"])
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


def test_if_the_list_cannot_be_written_the_context_copy_is_still_written_and_the_step_says_so(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=state_of(1), list_write_fails=True)
    run_turn(ns, server, monkeypatch, state_of(2))
    loop = server.final_loop_write()
    assert loop["tick"] == 2 and loop["step"]["list_saved"] is False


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
def test_reset_empties_the_list_copy_and_runs_no_turn(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None, list_text=packed(ns, state_of(9)))
    ns["guardian_reasoning_tick_run"] = lambda a: (_ for _ in ()).throw(AssertionError("no turn may run"))
    monkeypatch.setattr(demisto_mock, "args", lambda: {"session_action": "reset"})
    ns["main"]()
    assert server.lists["guardian_loopstate_77"] == "{}" and server.ctx_writes == []
    # a later first turn finds nothing to resume
    assert ns["guardian_turn_store_unpack"](server.lists["guardian_loopstate_77"]) is None


def test_reset_on_a_list_that_does_not_exist_is_fine(ns, monkeypatch):
    server = FakeServer(monkeypatch, context_loop=None)
    monkeypatch.setattr(demisto_mock, "args", lambda: {"session_action": "reset"})
    ns["main"]()
    assert "guardian_loopstate_77" not in server.lists and not any(p.get("Type") == 4 for p in server.posted if isinstance(p, dict))


def test_reset_that_fails_is_an_error(ns, monkeypatch):
    FakeServer(monkeypatch, context_loop=None, list_text="x", list_write_fails=True)
    monkeypatch.setattr(demisto_mock, "args", lambda: {"session_action": "reset"})
    with pytest.raises(SystemExit):
        ns["main"]()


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
    assert marks[0] == {"turn": 1, "attempt": 1, "started_at": marks[0]["started_at"]} and marks[1] is None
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
    stored = ns["guardian_turn_store_unpack"](server.lists["guardian_loopstate_77"])
    assert stored["status"] == "error" and "inflight" not in json.loads(server.lists["guardian_loopstate_77"])
    assert [k for k, _ in server.ctx_writes] == ["Guardian.Step", "Guardian.Loop"]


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
    assert ns["guardian_turn_store_unpack"](server.lists["guardian_loopstate_77"]) is None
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
    assert ns["guardian_turn_store_unpack"](server.lists["guardian_loopstate_77"])["status"] == "done"
