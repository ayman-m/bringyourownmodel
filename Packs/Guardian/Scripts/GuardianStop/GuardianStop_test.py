import json

import pytest

import GuardianStop as stop

NOW = 1_800_000_000
HEARTBEAT_FRESH = "2027-01-15T07:55:00Z"    # five minutes before NOW
HEARTBEAT_STALE = "2027-01-15T07:00:00Z"    # an hour before NOW


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    """The script's clock is fixed, and the pauses of the wake-up are recorded, never slept."""
    import time

    monkeypatch.setattr(stop, "guardian_stop_now", lambda: NOW)
    seen = []
    monkeypatch.setattr(time, "sleep", seen.append)
    return seen


class FakeServer:
    """The commands the script uses and what it wrote: `lists` (name -> text), `ctx` (the incident context), `ctx_writes` (setContext paths),
    `fields` (the custom fields written to the incident), `tasks` (taskComplete calls) and `commands` (every command, in order)."""

    def __init__(self, monkeypatch, incident_id="77", lists=None, context=None, task_reply=None, write_error=None):
        self.lists = dict(lists or {})
        self.ctx = dict(context or {})
        self.ctx_writes = []
        self.fields = {}
        self.tasks = []
        self.audits = []
        self.audit_error = None
        self.commands = []
        self.task_reply = task_reply
        self.write_error = write_error
        monkeypatch.setattr(stop.demisto, "executeCommand", self.execute)
        monkeypatch.setattr(stop.demisto, "context", lambda: self.ctx)
        monkeypatch.setattr(stop.demisto, "setContext", self.set_context)
        monkeypatch.setattr(stop.demisto, "incident", lambda: {"id": incident_id} if incident_id else {})
        monkeypatch.setattr(stop.demisto, "error", lambda msg: None)
        monkeypatch.setattr(stop.demisto, "debug", lambda msg: None)

    def set_context(self, path, value):
        self.ctx_writes.append(path)
        cur = self.ctx
        parts = path.split(".")
        for part in parts[:-1]:
            cur = cur.setdefault(part, {})
        cur[parts[-1]] = json.loads(json.dumps(value))
        return {"status": True}

    def execute(self, command, args):
        self.commands.append(command)
        name = args.get("listName")
        if command == "getList":
            if name not in self.lists:
                return [{"Type": 4, "Contents": "Item not found (9)"}]
            return [{"Type": 1, "Contents": self.lists[name]}]
        if command in ("setList", "createList"):
            if self.write_error:
                return [{"Type": 4, "Contents": self.write_error}]
            self.lists[name] = args["listData"]
            return [{"Type": 1, "Contents": "Done"}]
        if command == "GuardianAuditWrite":
            self.audits.append(dict(args))
            if self.audit_error:
                return [{"Type": 4, "Contents": self.audit_error}]
            return [{"Type": 1, "Contents": "Guardian audit row written"}]
        if command == "taskComplete":
            self.tasks.append(dict(args))
            return self.task_reply if self.task_reply is not None else [{"Type": 1, "Contents": '{"id":["7"]}'}]
        if command == "demisto-api-post":
            body = json.loads(args["body"])
            if args["uri"] == "/incidents/search":
                found = [{"id": "77", "version": 1, "CustomFields": dict(self.fields)}]
                return [{"Type": 1, "Contents": {"response": {"total": 1, "data": found}}}]
            if args["uri"] == "/incident":
                self.fields.update(body.get("CustomFields") or {})
                return [{"Type": 1, "Contents": {"response": body}}]
        raise AssertionError("unexpected command dispatched: {} {}".format(command, args))

    def writes(self):
        """What changed outside the context: List writes, field writes."""
        return [c for c in self.commands if c in ("setList", "createList")] + (["fields"] if self.fields else [])


def settings_list(**values):
    return {"guardian_settings": json.dumps(values)}


def ledger(*rows):
    return {"guardian_approvals_ledger": json.dumps(list(rows))}


def state_of(status="running", **extra):
    return dict({"status": status, "run_id": "77", "tick": 4, "session_id": "s1", "messages": [{"role": "user", "content": "x"}]}, **extra)


def owned(state, heartbeat=HEARTBEAT_FRESH, token="tok-1", **header):
    """A List value of a loop session that was begun: the header names the owner."""
    return stop.guardian_loopstate_pack(dict(state, heartbeat=heartbeat) if heartbeat else state,
                                         dict({"token": token, "driver": "loop", "begun_at": "2027-01-15T06:00:00Z", "passes": 3}, **header))


def waiting_for_approval(**extra):
    return state_of(pending={"approval_id": "a-1", "kind": "tool", "since_epoch": NOW - 600, "deadline_epoch": NOW + 3000}, **extra)


def header_of(server):
    return json.loads(server.lists["guardian_loopstate_77"])


# --- guardian_stop_resolve_incident_id / no session / already ended ------------------------------------------------------------------


def test_another_incident_is_a_usage_error(monkeypatch):
    FakeServer(monkeypatch, incident_id="123")
    ok, result = stop.guardian_stop_run("why", "456")
    assert ok is False and "456" in result["error"] and "123" in result["error"]


def test_with_no_session_it_is_an_error_and_nothing_is_written(monkeypatch):
    server = FakeServer(monkeypatch)
    ok, result = stop.guardian_stop_run("why")
    assert ok is False and result["error"] == "No session is running on this incident; there is nothing to stop."
    assert server.writes() == [] and server.ctx_writes == []


def test_a_session_state_that_cannot_be_read_is_not_called_no_session(monkeypatch):
    server = FakeServer(monkeypatch)
    monkeypatch.setattr(stop, "guardian_session_view", lambda incident_id: {"found": False, "readable": False, "status": None})
    ok, result = stop.guardian_stop_run("why")
    assert ok is False and "could not be read" in result["error"] and server.writes() == []


@pytest.mark.parametrize("status", ["done", "stopped", "error"])
def test_a_session_that_has_ended_is_left_alone_and_no_event_is_made(monkeypatch, status):
    server = FakeServer(monkeypatch, lists={"guardian_loopstate_77": owned(state_of(status), heartbeat=HEARTBEAT_STALE)})
    ok, result = stop.guardian_stop_run("why")
    assert ok is True and result["how"] == "ended" and result["status"] == status and "event" not in result
    assert server.writes() == [] and server.ctx_writes == [] and server.tasks == []
    assert stop.guardian_stop_narrate(result) == "The session on this incident has already ended (status {}); nothing was changed.".format(status)


def test_the_ended_context_copy_of_a_scheduled_session_is_left_alone_too(monkeypatch):
    server = FakeServer(monkeypatch, context={"Guardian": {"Loop": state_of("done")}})
    ok, result = stop.guardian_stop_run()
    assert ok is True and result["how"] == "ended" and server.ctx_writes == []


# --- a pass is in flight, or the session is parked ---------------------------------------------------------------------------------


def test_a_live_session_gets_a_stop_event_and_nothing_else(monkeypatch):
    server = FakeServer(monkeypatch, lists=dict({"guardian_loopstate_77": owned(state_of())}, **settings_list(stalled_run_minutes=15)))
    ok, result = stop.guardian_stop_run("enough")
    assert ok is True and result["how"] == "pass"
    event = result["event"]
    assert event["kind"] == "stop" and event["text"] == "enough" and len(event["id"]) == 16
    assert server.writes() == [] and server.ctx_writes == [] and server.tasks == []
    assert "stops at the end of its current pass" in stop.guardian_stop_narrate(result)


def test_a_session_parked_on_a_wait_is_woken_and_nothing_is_written(monkeypatch):
    server = FakeServer(monkeypatch, lists={"guardian_loopstate_77": owned(waiting_for_approval(), heartbeat=HEARTBEAT_STALE)})
    ok, result = stop.guardian_stop_run("enough")
    assert ok is True and result["how"] == "wake" and result["event"]["kind"] == "stop"
    assert server.tasks == [{"id": "guardian-wait"}]
    assert server.writes() == [] and server.ctx_writes == []  # the next pass applies the stop; the state is not written here
    assert "woken" in stop.guardian_stop_narrate(result)


def test_the_wake_is_tried_before_the_state_is_written_and_a_fresh_heartbeat_keeps_the_pass_in_charge(monkeypatch):
    nothing = [{"Type": 1, "Contents": '{"id":null}'}]
    server = FakeServer(monkeypatch, lists={"guardian_loopstate_77": owned(waiting_for_approval(), heartbeat=HEARTBEAT_FRESH)}, task_reply=nothing)
    ok, result = stop.guardian_stop_run("enough")
    assert ok is True and result["how"] == "pass" and len(server.tasks) == 4
    assert server.writes() == [] and server.ctx_writes == []


# --- no pass can be running: the command writes the final state itself ---------------------------------------------------------------------


def test_a_session_with_no_pass_in_flight_is_stopped_by_the_command_in_the_list_the_context_and_the_status_field(monkeypatch):
    row = {"approval_id": "a-1", "status": "pending", "requested_by": "agent", "tool_name": "setIncident"}
    server = FakeServer(monkeypatch, lists=dict({"guardian_loopstate_77": owned(waiting_for_approval(), heartbeat=HEARTBEAT_STALE, passes=7, pass_limit=45)},
                                                **dict(settings_list(stalled_run_minutes=15), **ledger(row))),
                        task_reply=[{"Type": 1, "Contents": '{"id":null}'}])
    ok, result = stop.guardian_stop_run("false alarm")
    assert ok is True and result["how"] == "written" and result["approval_expired"] is True
    reason = "stopped by an analyst: false alarm; no pass was running"
    state = stop.guardian_loopstate_unpack(server.lists["guardian_loopstate_77"])
    assert state["status"] == "stopped" and state["stall_reason"] == reason and state["pending"] is None and state["awaiting_analyst"] is None
    assert state["tick"] == 4 and state["messages"] and result["event"]["id"] in state["inbox_seen"]
    header = header_of(server)
    assert header["token"] == "tok-1" and header["driver"] == "loop" and header["passes"] == 7 and header["pass_limit"] == 45
    assert header["status"] == "stopped" and "inflight" not in header and "waiting" not in header
    assert server.ctx["Guardian"]["Loop"]["status"] == "stopped" and server.ctx["Guardian"]["Loop"]["stall_reason"] == reason
    assert json.loads(server.lists["guardian_approvals_ledger"])[0]["status"] == "expired"
    assert json.loads(server.lists["guardian_approvals_ledger"])[0]["resolved_by"] == "system:stop"
    assert server.fields["guardianrunstatus"] == "stopped"
    assert stop.guardian_stop_narrate(result).endswith("so it has been stopped now: status stopped; the pending approval was expired.")


def test_a_session_with_no_heartbeat_at_all_counts_as_having_no_pass_in_flight(monkeypatch):
    server = FakeServer(monkeypatch, lists={"guardian_loopstate_77": owned(state_of(), heartbeat=None)})
    ok, result = stop.guardian_stop_run()
    assert ok is True and result["how"] == "written"
    assert stop.guardian_loopstate_unpack(server.lists["guardian_loopstate_77"])["stall_reason"] == "stopped by an analyst; no pass was running"


def test_the_stall_limit_comes_from_the_settings(monkeypatch):
    lists = {"guardian_loopstate_77": owned(state_of(), heartbeat=HEARTBEAT_FRESH)}  # five minutes old
    server = FakeServer(monkeypatch, lists=dict(lists, **settings_list(stalled_run_minutes=3)))
    assert stop.guardian_stop_run("x")[1]["how"] == "pass"  # raised to 12: five minutes without a heartbeat is a pass that is running
    stale = {"guardian_loopstate_77": owned(state_of(), heartbeat=HEARTBEAT_STALE)}
    server = FakeServer(monkeypatch, lists=dict(stale, **settings_list(stalled_run_minutes=3)))
    assert stop.guardian_stop_run("x")[1]["how"] == "written"
    server = FakeServer(monkeypatch, lists=dict(lists, **settings_list(stalled_run_minutes=30)))
    assert stop.guardian_stop_run("x")[1]["how"] == "pass"
    server = FakeServer(monkeypatch, lists=dict(lists, **settings_list(stalled_run_minutes="soon")))  # unusable: the default of 15
    assert stop.guardian_stop_run("x")[1]["how"] == "pass"


def test_an_approved_action_that_never_ran_is_marked_as_not_run_and_the_pending_state_is_dropped(monkeypatch):
    row = {"approval_id": "a-1", "status": "approved", "requested_by": "agent", "resolved_by": "alice", "consumed": False}
    server = FakeServer(monkeypatch, lists=dict({"guardian_loopstate_77": owned(waiting_for_approval(), heartbeat=HEARTBEAT_STALE)}, **ledger(row)),
                        task_reply=[{"Type": 1, "Contents": '{"id":null}'}])
    ok, result = stop.guardian_stop_run("x")
    assert ok is True and result["approval_expired"] is False and result["approval_not_run_by"] == "alice"
    saved = json.loads(server.lists["guardian_approvals_ledger"])[0]
    assert saved["status"] == "expired" and saved["resolved_by"] == "alice" and saved["expired_by"] == "system"
    assert saved["reason"] == "approved but not run: the session was stopped before the action ran"
    state = stop.guardian_loopstate_unpack(server.lists["guardian_loopstate_77"])
    assert state["pending"] is None  # so that nothing runs it later
    assert state["stall_reason"] == "stopped by an analyst: x; no pass was running; approval a-1 (approved by alice) was not run"
    assert "marked as not run" in stop.guardian_stop_narrate(result)


def test_the_stop_event_is_marked_applied_so_a_continued_session_is_not_stopped_again(monkeypatch):
    server = FakeServer(monkeypatch, lists={"guardian_loopstate_77": owned(state_of(inbox_seen=["e1", "e2"]), heartbeat=HEARTBEAT_STALE)})
    ok, result = stop.guardian_stop_run("x")
    state = stop.guardian_loopstate_unpack(server.lists["guardian_loopstate_77"])
    assert state["inbox_seen"] == ["e1", "e2", result["event"]["id"]]
    # the tick's own check of what is unseen: the event the command made is not
    inbox = [dict(result["event"])]
    assert stop.guardian_inbox_events(inbox)[0]["id"] in state["inbox_seen"]


def test_a_session_that_has_begun_and_has_no_state_gets_a_minimal_final_state(monkeypatch):
    server = FakeServer(monkeypatch, lists={"guardian_loopstate_77": stop.guardian_loopstate_pack(None, {"token": "tok-1", "driver": "loop", "status": "running", "passes": 0})})
    ok, result = stop.guardian_stop_run("x")
    assert ok is True and result["how"] == "written"
    state = stop.guardian_loopstate_unpack(server.lists["guardian_loopstate_77"])
    assert state["status"] == "stopped" and state["run_id"] == "77" and state["tick"] == 0 and header_of(server)["token"] == "tok-1"


def test_a_session_that_was_begun_again_meanwhile_is_not_overwritten(monkeypatch):
    server = FakeServer(monkeypatch, lists={"guardian_loopstate_77": owned(state_of(), heartbeat=HEARTBEAT_STALE)})
    original = server.execute
    reads = []

    def swap(command, args):
        reply = original(command, args)
        if command == "getList" and args["listName"].startswith("guardian_loopstate_"):
            reads.append(1)
            if len(reads) == 2:  # the fence's own read of the header: another run owns the List by now
                server.lists["guardian_loopstate_77"] = owned(state_of(), heartbeat=HEARTBEAT_FRESH, token="tok-2")
                return original(command, args)
        return reply

    monkeypatch.setattr(stop.demisto, "executeCommand", swap)
    ok, result = stop.guardian_stop_run("x")
    assert ok is False and "newer run of the session" in result["error"]
    assert header_of(server)["token"] == "tok-2" and server.ctx_writes == [] and server.fields == {}


def test_a_final_state_that_cannot_be_written_is_an_error_and_writes_nothing_else(monkeypatch):
    server = FakeServer(monkeypatch, lists={"guardian_loopstate_77": owned(state_of(), heartbeat=HEARTBEAT_STALE)}, write_error="disk full")
    ok, result = stop.guardian_stop_run("x")
    assert ok is False and "could not be written" in result["error"]
    assert server.ctx_writes == [] and server.fields == {}


def test_a_session_of_the_scheduled_driver_with_no_pass_in_flight_is_stopped_in_the_context_only(monkeypatch):
    server = FakeServer(monkeypatch, context={"Guardian": {"Loop": state_of(driver="scheduled", heartbeat=HEARTBEAT_STALE, awaiting_analyst={"since_epoch": 1, "deadline_epoch": 2})}})
    ok, result = stop.guardian_stop_run("done here")
    assert ok is True and result["how"] == "written"
    loop = server.ctx["Guardian"]["Loop"]
    assert loop["status"] == "stopped" and loop["stall_reason"] == "stopped by an analyst: done here; no pass was running" and loop["awaiting_analyst"] is None
    assert "setList" not in server.commands and "createList" not in server.commands and server.tasks == []
    assert result["event"]["id"] in loop["inbox_seen"] and server.fields["guardianrunstatus"] == "stopped"


def test_a_session_of_the_scheduled_driver_with_a_fresh_heartbeat_gets_the_event_only(monkeypatch):
    server = FakeServer(monkeypatch, context={"Guardian": {"Loop": state_of(driver="scheduled", heartbeat=HEARTBEAT_FRESH)}})
    ok, result = stop.guardian_stop_run("x")
    assert ok is True and result["how"] == "pass" and server.ctx_writes == [] and server.tasks == []


def test_no_status_field_is_written_when_incident_fields_are_off(monkeypatch):
    server = FakeServer(monkeypatch, lists=dict({"guardian_loopstate_77": owned(state_of(), heartbeat=HEARTBEAT_STALE)}, **settings_list(incident_fields_enabled=False)))
    ok, result = stop.guardian_stop_run("x")
    assert ok is True and result["how"] == "written" and server.fields == {}


def test_an_ended_list_of_an_earlier_loop_session_does_not_hide_a_running_scheduled_session(monkeypatch):
    ended = owned(state_of("stopped"), heartbeat=HEARTBEAT_STALE)
    server = FakeServer(monkeypatch, lists={"guardian_loopstate_77": ended}, context={"Guardian": {"Loop": state_of(driver="scheduled", heartbeat=HEARTBEAT_FRESH)}})
    ok, result = stop.guardian_stop_run("x")
    assert ok is True and result["how"] == "pass" and server.ctx_writes == []


def test_a_session_that_has_just_begun_has_a_sign_of_life_from_its_start_time_or_the_incident_field(monkeypatch):
    # no heartbeat in the header or the state yet: begun_at is the sign of life
    begun = stop.guardian_loopstate_pack(None, {"token": "tok-1", "driver": "loop", "status": "running", "passes": 0, "begun_at": HEARTBEAT_FRESH})
    server = FakeServer(monkeypatch, lists={"guardian_loopstate_77": begun})
    assert stop.guardian_stop_run("x")[1]["how"] == "pass" and server.ctx_writes == []
    # the incident's own heartbeat field counts too
    server = FakeServer(monkeypatch, lists={"guardian_loopstate_77": owned(state_of(), heartbeat=HEARTBEAT_STALE)})
    monkeypatch.setattr(stop.demisto, "incident", lambda: {"id": "77", "CustomFields": {"guardianheartbeat": HEARTBEAT_FRESH}})
    assert stop.guardian_stop_run("x")[1]["how"] == "pass"
    # nothing anywhere: dead
    server = FakeServer(monkeypatch, lists={"guardian_loopstate_77": stop.guardian_loopstate_pack(None, {"token": "tok-1", "driver": "loop", "status": "running"})})
    assert stop.guardian_stop_run("x")[1]["how"] == "written"


def test_a_stale_stub_of_an_earlier_loop_session_does_not_hide_a_running_scheduled_session(monkeypatch):
    stub = stop.guardian_loopstate_stub({"status": "done", "session_id": "s0", "tick": 9}, {"token": "old", "driver": "loop"})
    server = FakeServer(monkeypatch, lists={"guardian_loopstate_77": stub}, context={"Guardian": {"Loop": state_of(driver="scheduled", heartbeat=HEARTBEAT_FRESH)}})
    ok, result = stop.guardian_stop_run("x")
    assert ok is True and result["how"] == "pass"


# --- main ------------------------------------------------------------------------------------------------------------------------------


def test_main_returns_the_stop_as_an_append_to_the_inbox(monkeypatch):
    FakeServer(monkeypatch, lists={"guardian_loopstate_77": owned(state_of())})
    monkeypatch.setattr(stop.demisto, "args", lambda: {"reason": "enough"})

    import CommonServerPython as csp

    csp.RESULTS.clear()
    stop.main()

    assert len(csp.RESULTS) == 1
    result = csp.RESULTS[0]
    assert result.outputs_prefix == "Guardian.Inbox" and result.outputs_key_field == "id"
    assert result.outputs["kind"] == "stop" and result.outputs["text"] == "enough"


def test_main_for_an_ended_session_makes_no_event(monkeypatch):
    FakeServer(monkeypatch, lists={"guardian_loopstate_77": owned(state_of("done"))})
    monkeypatch.setattr(stop.demisto, "args", lambda: {})

    import CommonServerPython as csp

    csp.RESULTS.clear()
    stop.main()

    assert len(csp.RESULTS) == 1 and csp.RESULTS[0].outputs is None and "already ended" in csp.RESULTS[0].readable_output


def test_main_with_no_session_calls_return_error(monkeypatch):
    FakeServer(monkeypatch)
    monkeypatch.setattr(stop.demisto, "args", lambda: {})

    import CommonServerPython as csp

    csp.RESULTS.clear()
    with pytest.raises(SystemExit) as exc_info:
        stop.main()
    assert "nothing to stop" in str(exc_info.value) and len(csp.RESULTS) == 0


def stop_reason(server):
    return stop.guardian_loopstate_unpack(server.lists["guardian_loopstate_77"])["stall_reason"]


def _stored_status(server):
    return stop.guardian_loopstate_unpack(server.lists["guardian_loopstate_77"])["status"]


def _DEAD_SERVER(monkeypatch, row, pending, **kwargs):
    lists = dict({"guardian_loopstate_77": owned(state_of(pending=pending), heartbeat=HEARTBEAT_STALE)}, **(ledger(row) if row else {}))
    audit_error = kwargs.pop("audit_error", None)
    server = FakeServer(monkeypatch, lists=lists, task_reply=[{"Type": 1, "Contents": '{"id":null}'}], **kwargs)  # no wait task is active
    server.audit_error = audit_error
    return server


def _DEAD(monkeypatch, row, pending):
    server = _DEAD_SERVER(monkeypatch, row, pending)
    ok, result = stop.guardian_stop_run("why")
    assert ok is True
    return server, result


# --- an approval that will never run, the audit row and the name of the user ----------------------------------------------------------


def _dead_session(monkeypatch, row=None, caller=None):
    pending = {"approval_id": "a-1", "kind": "tool", "since_epoch": NOW - 600, "deadline_epoch": NOW + 3000}
    if caller is not None:
        monkeypatch.setattr(stop.demisto, "callingContext", caller, raising=False)
    return _DEAD(monkeypatch, row, pending)


@pytest.mark.parametrize("row", [
    {"approval_id": "a-1", "status": "approved", "resolved_by": "alice", "consumed": True},
    {"approval_id": "a-1", "status": "approved", "kind": "plan", "resolved_by": "alice", "steps": [{"consumed": True}, {"consumed": False}]},
    {"approval_id": "a-1", "status": "denied"},
    {"approval_id": "a-1", "status": "expired"},
])
def test_a_consumed_denied_or_expired_approval_is_never_touched(monkeypatch, row):
    server, result = _dead_session(monkeypatch, row)
    assert result["how"] == "written" and result["approval_not_run_by"] is None and result["approval_expired"] is False
    assert json.loads(server.lists["guardian_approvals_ledger"])[0] == row
    assert "was not run" not in stop_reason(server)


def test_a_plan_approved_with_no_step_run_is_marked_as_not_run(monkeypatch):
    row = {"approval_id": "a-1", "status": "approved", "kind": "plan", "resolved_by": "bob", "steps": [{"consumed": False}, {"consumed": False}]}
    server, result = _dead_session(monkeypatch, row)
    assert result["approval_not_run_by"] == "bob" and json.loads(server.lists["guardian_approvals_ledger"])[0]["status"] == "expired"


def test_a_pending_approval_is_expired_with_the_stall_reason(monkeypatch):
    server, result = _dead_session(monkeypatch, {"approval_id": "a-1", "status": "pending", "requested_by": "agent"})
    saved = json.loads(server.lists["guardian_approvals_ledger"])[0]
    assert result["approval_expired"] is True and saved["status"] == "expired" and saved["resolved_by"] == "system:stop"


def test_the_approval_is_settled_only_after_the_final_state_was_written(monkeypatch):
    row = {"approval_id": "a-1", "status": "pending"}
    pending = {"approval_id": "a-1", "kind": "tool", "since_epoch": NOW - 600, "deadline_epoch": NOW + 3000}
    server = _DEAD_SERVER(monkeypatch, row, pending)
    monkeypatch.setattr(stop, "guardian_stop_write_final", lambda *args: False)
    ok, result = stop.guardian_stop_run("x")
    assert ok is False and json.loads(server.lists["guardian_approvals_ledger"])[0]["status"] == "pending" and server.audits == []


def test_every_stop_that_does_something_is_an_audit_row_and_a_stop_that_does_nothing_is_not(monkeypatch):
    server, result = _dead_session(monkeypatch, None)
    assert result["audited"] is True and server.audits == [{
        "action": "guardian-stop", "target": "77", "status": "ok", "actor": "analyst", "run_id": "77",
        "detail": {"how": "written", "reason": "why", "status_before": "stopped", "named_by_the_platform": False}}]
    live = FakeServer(monkeypatch, context={"Guardian": {"Loop": state_of(driver="scheduled", heartbeat=HEARTBEAT_FRESH)}})
    ok, result = stop.guardian_stop_run("enough")
    assert result["how"] == "pass" and result["audited"] is True and [a["detail"]["how"] for a in live.audits] == ["pass"]
    ended = FakeServer(monkeypatch, context={"Guardian": {"Loop": state_of("done")}})
    ok, result = stop.guardian_stop_run("x")
    assert result["how"] == "ended" and ended.audits == []


def test_a_failed_audit_row_does_not_undo_the_stop_and_is_said(monkeypatch):
    pending = {"approval_id": "a-1", "kind": "tool", "since_epoch": NOW - 600, "deadline_epoch": NOW + 3000}
    server = _DEAD_SERVER(monkeypatch, None, pending, audit_error="audit list busy")
    monkeypatch.setattr(stop.demisto, "args", lambda: {"reason": "x"})

    import CommonServerPython as csp

    csp.RESULTS.clear()
    stop.main()
    assert _stored_status(server) == "stopped" and server.audits  # the stop was done, and the row was tried
    assert "WARNING: the audit row could not be written." in csp.RESULTS[0].readable_output


def test_the_user_who_ran_the_command_is_named_in_the_event_the_reason_and_the_audit_row_when_the_platform_gives_the_name(monkeypatch):
    server, result = _dead_session(monkeypatch, None, caller={"context": {"User": {"username": "alice"}}})
    assert result["event"]["by"] == "alice" and "stopped by alice: why; no pass was running" == stop_reason(server)
    assert server.audits[0]["actor"] == "alice" and server.audits[0]["detail"]["named_by_the_platform"] is True


@pytest.mark.parametrize("calling,expected", [
    ({"context": {"User": {"name": "Bob Example"}}}, "Bob Example"),
    ({"context": {"ParentEntry": {"user": "carol"}}}, ""),                         # the entry that started the run is not the person
    ({"context": {"User": {"username": "  "}, "ParentEntry": {"user": "dave"}}}, ""),
    ({"context": {"User": {"username": "  ", "name": "Erin Example"}}}, "Erin Example"),
    ({"context": {"User": "not a dict"}}, ""),
    ({"context": {}}, ""),
    ({}, ""),
    (None, ""),
])
def test_the_name_of_the_caller_is_read_defensively_and_left_empty_when_the_platform_gives_none(monkeypatch, calling, expected):
    monkeypatch.setattr(stop.demisto, "callingContext", calling, raising=False)
    assert stop.guardian_stop_caller() == expected


def test_no_name_is_claimed_when_none_was_read(monkeypatch):
    server, result = _dead_session(monkeypatch, None, caller={})
    assert result["event"]["by"] == "" and stop_reason(server) == "stopped by an analyst: why; no pass was running"


def _chat_event(event_id, text="please look again"):
    return {"id": event_id, "time": "2027-01-15T07:30:00.000000Z", "kind": "chat", "text": text, "by": "alice", "args": {}}


def _unapplied_chats(state, inbox):
    seen = set(state.get("inbox_seen") or [])
    return [event["id"] for event in stop.guardian_inbox_events(inbox) if event["kind"] == "chat" and event["text"].strip() and event["id"] not in seen]


def test_the_final_state_marks_every_event_in_the_inbox_as_applied_and_a_message_sent_after_is_not(monkeypatch):
    inbox = [_chat_event("c1"), _chat_event("c2", "an answer to a question nobody read")]
    server = FakeServer(monkeypatch, lists={"guardian_loopstate_77": owned(state_of(inbox_seen=["c0"]), heartbeat=HEARTBEAT_STALE)}, context={"Guardian": {"Inbox": inbox}},
                        task_reply=[{"Type": 1, "Contents": '{"id":null}'}])
    ok, result = stop.guardian_stop_run("x")
    assert ok is True and result["how"] == "written"
    state = stop.guardian_loopstate_unpack(server.lists["guardian_loopstate_77"])
    assert state["inbox_seen"] == ["c0", "c1", "c2", result["event"]["id"]]
    # what the tick's reopen rule and `resume` look at: an earlier message no longer re-opens the session, a later one does
    assert _unapplied_chats(state, inbox) == [] and _unapplied_chats(state, inbox + [_chat_event("c3")]) == ["c3"]


def test_the_audit_detail_of_a_stop_survives_the_redactor_and_the_scrubber_that_the_audit_write_applies(monkeypatch):
    # `session_status` was masked as `***` (the word "session" marks a key as secret-ish); a detail must come out as it went in
    server, result = _dead_session(monkeypatch, None)
    (audit,) = server.audits
    assert "session_status" not in audit["detail"] and "status_before" in audit["detail"]
    assert stop.guardian_redact(audit["detail"]) == audit["detail"]
    text = json.dumps(audit["detail"])
    assert stop.guardian_scrub_secrets(text) == text


def test_a_stalled_run_limit_under_twelve_minutes_is_raised_to_twelve(monkeypatch):
    for stored, used in ((3, 12), (11, 12), (12, 12), (15, 15), (40, 40)):
        FakeServer(monkeypatch, lists=settings_list(stalled_run_minutes=stored))
        assert stop.guardian_stop_settings()["stalled_run_minutes"] == used, stored


def test_a_session_stopped_here_writes_its_history_buffer_out(monkeypatch):
    posted = []
    monkeypatch.setattr(stop, "fileResult", lambda name, data: posted.append((name, data)) or {"Type": 3, "File": name, "FileID": "fid-h"})
    monkeypatch.setattr(stop.demisto, "results", lambda entry: None)
    monkeypatch.setattr(stop.demisto, "context", lambda: {})
    state = dict({"status": "running", "tick": 4, "run_id": "77"}, **{"evidence_index": [{"id": "H1", "file": "guardian-evidence-history-77-1.json", "file_id": "", "kind": "history", "pending": True}],
                "history_buffer": {"id": "H1", "messages": [{"role": "tool", "content": "cleared"}]}})
    final = stop.guardian_stop_final_state({"state": state}, "77", {"id": "s1", "kind": "stop", "text": "", "by": "", "args": {}}, "stopped")
    assert final["status"] == "stopped" and "history_buffer" not in final and final["evidence_index"][0]["file_id"] == "fid-h"
    assert json.loads(posted[0][1]) == [{"role": "tool", "content": "cleared"}]
