import json

import pytest

import GuardianApprovalResolve as resolve


@pytest.fixture(autouse=True)
def pauses(monkeypatch):
    """The wake-up of a parked session pauses between its tries: record the pauses, never sleep."""
    import time

    seen = []
    monkeypatch.setattr(time, "sleep", seen.append)
    return seen


# --- fixtures / test harness --------------------------------------------------


def _install(monkeypatch, ledger=None, command_handlers=None):
    """Wires demisto.executeCommand for getList/setList (a real, mutating
    in-memory ledger -- setList updates the SAME list object in place so a
    test can inspect it after the call), addEntries, GuardianAuditWrite, and
    GetTime. Any other command dispatched raises AssertionError.

    :return: `(ledger_list, audit_calls, notes)`.
    """
    ledger_list = [] if ledger is None else ledger
    audit_calls = []
    notes = []

    def handle_get_list(args):
        assert args["listName"] == "guardian_approvals_ledger"
        return [{"Type": 1, "Contents": json.dumps(ledger_list)}]

    def handle_set_list(args):
        assert args["listName"] == "guardian_approvals_ledger"
        new_rows = json.loads(args["listData"])
        ledger_list[:] = new_rows
        return [{"Type": 1, "Contents": "Done: list updated"}]

    def handle_add_entries(args):
        notes.append(args)
        return [{"Type": 1, "Contents": "Done"}]

    def handle_audit(args):
        audit_calls.append(args)
        return [{"Type": 1, "Contents": "Guardian audit row written: action=x status=y target=z"}]

    def handle_get_time(args):
        return [{"Type": 1, "Contents": "2026-07-05T12:00:00Z"}]

    handlers = {
        "getList": handle_get_list,
        "setList": handle_set_list,
        "addEntries": handle_add_entries,
        "GuardianAuditWrite": handle_audit,
        "GetTime": handle_get_time,
    }
    if command_handlers:
        handlers.update(command_handlers)

    def fake_execute(command, args):
        if command not in handlers:
            raise AssertionError("unexpected command dispatched: {} {}".format(command, args))
        return handlers[command](args)

    monkeypatch.setattr(resolve.demisto, "executeCommand", fake_execute)
    monkeypatch.setattr(resolve.demisto, "error", lambda msg: None)

    return ledger_list, audit_calls, notes


def _pending_row(**overrides):
    row = {
        "approval_id": "approval-1",
        "kind": "tool",
        "tool_name": "setIncident",
        "tool_args": {"id": "1"},
        "canonical_args": '{"id": "1"}',
        "risk_tier": "soft",
        "status": "pending",
        "requested_by": "agent",
        "resolved_by": None,
        "resolved_ts": None,
        "reason": None,
        "confirm_provided": False,
        "consumed": False,
    }
    row.update(overrides)
    return row


# --- guardian_approval_resolve_run: usage errors ------------------------------


def test_blank_approval_id_is_a_usage_error(monkeypatch):
    _install(monkeypatch)
    ok, result = resolve.guardian_approval_resolve_run("")
    assert ok is False
    assert "required" in result["error"]


def test_invalid_action_is_a_usage_error(monkeypatch):
    _install(monkeypatch, ledger=[_pending_row()])
    ok, result = resolve.guardian_approval_resolve_run("approval-1", action="destroy")
    assert ok is False
    assert "must be one of" in result["error"]


def test_unknown_approval_id_is_a_usage_error(monkeypatch):
    _install(monkeypatch, ledger=[])
    ok, result = resolve.guardian_approval_resolve_run("nope")
    assert ok is False
    assert "not found" in result["error"]


def test_ledger_unreadable_is_reported_fail_closed(monkeypatch):
    def broken_get_list(args):
        return [{"Type": 4, "Contents": "connection refused"}]

    _install(monkeypatch, command_handlers={"getList": broken_get_list})
    ok, result = resolve.guardian_approval_resolve_run("approval-1")
    assert ok is False
    assert "unreadable" in result["error"]


def test_already_resolved_row_cannot_be_resolved_twice(monkeypatch):
    ledger, _audit, _notes = _install(monkeypatch, ledger=[_pending_row(status="approved")])
    ok, result = resolve.guardian_approval_resolve_run("approval-1", action="deny")
    assert ok is False
    assert "already resolved" in result["error"]
    assert ledger[0]["status"] == "approved"  # untouched


# --- self-resolve prevention ---------------------------------------------------


def test_self_resolve_rejected_when_actor_is_agent(monkeypatch):
    ledger, _audit, _notes = _install(monkeypatch, ledger=[_pending_row()])
    ok, result = resolve.guardian_approval_resolve_run("approval-1", actor="agent")
    assert ok is False
    assert "self-resolve rejected" in result["error"]
    assert ledger[0]["status"] == "pending"  # untouched


def test_self_resolve_rejected_case_insensitively(monkeypatch):
    _install(monkeypatch, ledger=[_pending_row()])
    ok, result = resolve.guardian_approval_resolve_run("approval-1", actor="Agent")
    assert ok is False
    assert "self-resolve rejected" in result["error"]


def test_self_resolve_rejected_when_actor_matches_requested_by(monkeypatch):
    """Generalized form: reject whenever the resolver equals the ledger row's
    own requested_by, not just the literal string "agent" -- today
    requested_by is always "agent" (covered by the case above), but this is
    the SECOND, generic layer described in the module docstring."""
    ledger, _audit, _notes = _install(monkeypatch, ledger=[_pending_row(requested_by="some-automation")])
    ok, result = resolve.guardian_approval_resolve_run("approval-1", actor="some-automation")
    assert ok is False
    assert "must differ from the requester" in result["error"]


def test_normal_human_actor_is_accepted(monkeypatch):
    _install(monkeypatch, ledger=[_pending_row()])
    ok, result = resolve.guardian_approval_resolve_run("approval-1", actor="alice")
    assert ok is True
    assert result["resolved_by"] == "alice"


def test_default_actor_is_analyst_when_none_given(monkeypatch):
    _install(monkeypatch, ledger=[_pending_row()])
    ok, result = resolve.guardian_approval_resolve_run("approval-1")
    assert ok is True
    assert result["resolved_by"] == "analyst"


# --- the approve path ----------------------------------------------------------


def test_approve_flips_status_records_resolver_and_writes_audit(monkeypatch):
    ledger, audit_calls, notes = _install(monkeypatch, ledger=[_pending_row()])

    ok, result = resolve.guardian_approval_resolve_run("approval-1", actor="alice")

    assert ok is True
    assert result == {
        "approval_id": "approval-1",
        "status": "approved",
        "resolved_by": "alice",
        "kind": "tool",
        "tool_name": "setIncident",
        "posted_to_war_room": True,
        "wait_completed": False,
        "wait": "none_parked",
        "ts_warning": None,
    }
    assert ledger[0]["status"] == "approved"
    assert ledger[0]["resolved_by"] == "alice"
    assert ledger[0]["resolved_ts"] == "2026-07-05T12:00:00Z"
    assert ledger[0]["consumed"] is False  # resolution alone never consumes the token

    assert len(notes) == 1
    assert "APPROVED" in notes[0]["entries"][0]["Contents"]
    assert "approval-1" in notes[0]["entries"][0]["Contents"]

    assert len(audit_calls) == 1
    assert audit_calls[0]["action"] == "setIncident"
    assert audit_calls[0]["status"] == "approved"
    assert audit_calls[0]["actor"] == "alice"
    assert audit_calls[0]["target"] == "approval-1"


def test_deny_flips_status_and_records_reason(monkeypatch):
    ledger, audit_calls, _notes = _install(monkeypatch, ledger=[_pending_row()])

    ok, result = resolve.guardian_approval_resolve_run("approval-1", action="deny", reason="not needed", actor="bob")

    assert ok is True
    assert result["status"] == "denied"
    assert ledger[0]["status"] == "denied"
    assert ledger[0]["reason"] == "not needed"
    assert ledger[0]["resolved_by"] == "bob"
    assert audit_calls[0]["status"] == "denied"


def test_plan_kind_audit_action_is_generic(monkeypatch):
    plan_row = {
        "approval_id": "plan-1",
        "kind": "plan",
        "status": "pending",
        "steps": [{"tool_name": "setIncident"}, {"tool_name": "closeInvestigation"}],
        "requested_by": "agent",
    }
    _ledger, audit_calls, notes = _install(monkeypatch, ledger=[plan_row])

    ok, result = resolve.guardian_approval_resolve_run("plan-1", actor="carol")

    assert ok is True
    assert result["kind"] == "plan"
    assert result["tool_name"] is None
    assert audit_calls[0]["action"] == "GuardianPlanApprove"
    assert "Steps:** 2" in notes[0]["entries"][0]["Contents"]


# --- credential-tier typed-CONFIRM ceremony --------------------------------


def test_credential_tier_approve_requires_exact_confirm(monkeypatch):
    ledger, _audit, _notes = _install(monkeypatch, ledger=[_pending_row(risk_tier="credential")])

    ok, result = resolve.guardian_approval_resolve_run("approval-1")
    assert ok is False
    assert "confirm=CONFIRM" in result["error"]
    assert ledger[0]["status"] == "pending"  # untouched


def test_credential_tier_approve_rejects_wrong_confirm_value(monkeypatch):
    _install(monkeypatch, ledger=[_pending_row(risk_tier="credential")])
    ok, result = resolve.guardian_approval_resolve_run("approval-1", confirm="yes please")
    assert ok is False
    assert "confirm=CONFIRM" in result["error"]


def test_credential_tier_approve_is_case_sensitive_confirm(monkeypatch):
    _install(monkeypatch, ledger=[_pending_row(risk_tier="credential")])
    ok, result = resolve.guardian_approval_resolve_run("approval-1", confirm="confirm")
    assert ok is False


def test_credential_tier_approve_succeeds_with_exact_confirm(monkeypatch):
    ledger, _audit, _notes = _install(monkeypatch, ledger=[_pending_row(risk_tier="credential")])
    ok, result = resolve.guardian_approval_resolve_run("approval-1", confirm="CONFIRM", actor="alice")
    assert ok is True
    assert ledger[0]["status"] == "approved"
    assert ledger[0]["confirm_provided"] is True


def test_credential_tier_deny_needs_no_confirm(monkeypatch):
    """Denial never executes anything -- no ceremony required, regardless of
    risk tier."""
    ledger, _audit, _notes = _install(monkeypatch, ledger=[_pending_row(risk_tier="credential")])
    ok, result = resolve.guardian_approval_resolve_run("approval-1", action="deny", actor="alice")
    assert ok is True
    assert ledger[0]["status"] == "denied"


def test_soft_tier_approve_needs_no_confirm(monkeypatch):
    ledger, _audit, _notes = _install(monkeypatch, ledger=[_pending_row(risk_tier="soft")])
    ok, result = resolve.guardian_approval_resolve_run("approval-1")
    assert ok is True
    assert ledger[0]["status"] == "approved"


# --- resilience: a note/audit failure never blocks the resolution itself ---


def test_war_room_note_failure_does_not_block_resolution(monkeypatch):
    def failing_add_entries(args):
        return [{"Type": 4, "Contents": "addEntries down"}]

    ledger, _audit, _notes = _install(monkeypatch, ledger=[_pending_row()], command_handlers={"addEntries": failing_add_entries})
    ok, result = resolve.guardian_approval_resolve_run("approval-1")
    assert ok is True
    assert ledger[0]["status"] == "approved"
    assert result["posted_to_war_room"] is False


def test_audit_failure_does_not_block_resolution(monkeypatch):
    def failing_audit(args):
        return [{"Type": 4, "Contents": "audit down"}]

    ledger, _audit, _notes = _install(monkeypatch, ledger=[_pending_row()], command_handlers={"GuardianAuditWrite": failing_audit})
    ok, result = resolve.guardian_approval_resolve_run("approval-1")
    assert ok is True
    assert ledger[0]["status"] == "approved"


# --- structural self-resolve boundary: never on the allowlist/policy ----------


def test_guardian_approve_and_deny_are_absent_from_allowlist_and_policy():
    """The REAL self-resolve boundary (see the .py module docstring's
    "OPERATOR-ONLY" section): neither command name may EVER appear in
    guardian_tool_allowlist or guardian_policy, or the agent's own
    tool-calling path would be able to reach them through
    GuardianToolBridge. This test reads the actual pack-seeded List JSON
    files so a future accidental addition fails CI immediately."""
    import pathlib

    lists_dir = pathlib.Path(__file__).resolve().parents[2] / "Lists"

    allowlist_data = json.loads(json.loads((lists_dir / "list-guardian_tool_allowlist.json").read_text())["data"])
    policy_data = json.loads(json.loads((lists_dir / "list-guardian_policy.json").read_text())["data"])

    allowlist_commands = set(allowlist_data.get("commands") or [])
    policy_keys = set(policy_data.keys())

    for forbidden in ("guardian-approve", "guardian-deny", "GuardianApprovalResolve", "GuardianDeny"):
        assert forbidden not in allowlist_commands, "{} must never be on guardian_tool_allowlist".format(forbidden)
        assert forbidden not in policy_keys, "{} must never be a guardian_policy key".format(forbidden)


# --- main() smoke tests --------------------------------------------------------


def test_main_success_returns_command_results(monkeypatch):
    _install(monkeypatch, ledger=[_pending_row()])
    monkeypatch.setattr(resolve.demisto, "args", lambda: {"approval_id": "approval-1"})

    import CommonServerPython as csp

    csp.RESULTS.clear()
    resolve.main()

    assert len(csp.RESULTS) == 1
    result = csp.RESULTS[0]
    assert result.outputs["status"] == "approved"
    assert "APPROVED" in result.readable_output


def test_main_missing_approval_id_calls_return_error(monkeypatch):
    import pytest

    _install(monkeypatch)
    monkeypatch.setattr(resolve.demisto, "args", lambda: {})

    import CommonServerPython as csp

    csp.RESULTS.clear()
    with pytest.raises(SystemExit) as exc_info:
        resolve.main()
    assert "required" in str(exc_info.value)
    assert len(csp.RESULTS) == 0


def test_main_self_resolve_calls_return_error(monkeypatch):
    import pytest

    _install(monkeypatch, ledger=[_pending_row()])
    monkeypatch.setattr(resolve.demisto, "args", lambda: {"approval_id": "approval-1", "actor": "agent"})

    import CommonServerPython as csp

    csp.RESULTS.clear()
    with pytest.raises(SystemExit) as exc_info:
        resolve.main()
    assert "self-resolve" in str(exc_info.value)


def test_the_resolution_note_is_posted_with_ignore_auto_extract(monkeypatch):
    _ledger, _audit, notes = _install(monkeypatch, ledger=[_pending_row(tool_args={"ip": "198.51.100.7"})])

    ok, _result = resolve.guardian_approval_resolve_run("approval-1", actor="alice")

    assert ok is True
    assert notes[0]["entries"][0]["IgnoreAutoExtract"] is True


# --- waking a session that is parked on the approval -----------------------------------------------------------------------------


def _parked_header(kind="approval", approval_id="approval-1", driver="loop", status="running"):
    state = {"status": status, "session_id": "s1", "tick": 4}
    if kind == "approval":
        state["pending"] = {"approval_id": approval_id, "since_epoch": 100, "deadline_epoch": 3700}
    return resolve.guardian_loopstate_pack(state, {"token": "t", "driver": driver, "begun_at": "2026-11-23T09:00:00Z", "passes": 3})


def _install_with_session(monkeypatch, ledger, headers=None, task_replies=None, current="5"):
    """The ledger harness plus the session Lists (`headers`: incident id to List value) and `taskComplete` (`task_replies`: replies in
    order, the last one repeating). Returns `(ledger, commands, task_calls)`; `commands` is every command in the order it was run."""
    commands = []
    task_calls = []
    replies = list(task_replies or [[{"Type": 1, "Contents": '{"id":["7"]}'}]])
    ledger_list, _audit, _notes = _install(monkeypatch, ledger=ledger)
    ledger_handlers = resolve.demisto.executeCommand

    def execute(command, args):
        commands.append(command)
        if command == "getList" and str(args["listName"]).startswith("guardian_loopstate_"):
            text = (headers or {}).get(args["listName"][len("guardian_loopstate_"):])
            if text is None:
                return [{"Type": 4, "Contents": "Item not found (9)"}]
            return [{"Type": 1, "Contents": text}]
        if command == "taskComplete":
            task_calls.append(dict(args))
            return replies.pop(0) if len(replies) > 1 else replies[0]
        return ledger_handlers(command, args)

    monkeypatch.setattr(resolve.demisto, "executeCommand", execute)
    monkeypatch.setattr(resolve.demisto, "incident", lambda: {"id": current})
    return ledger_list, commands, task_calls


def test_an_approval_wakes_the_session_that_is_parked_on_it_in_this_incident(monkeypatch):
    _ledger, commands, task_calls = _install_with_session(monkeypatch, [_pending_row(incident_id="5")], {"5": _parked_header()})

    ok, result = resolve.guardian_approval_resolve_run("approval-1", actor="alice")

    assert ok is True and result["wait_completed"] is True
    assert task_calls == [{"id": "guardian-wait"}]
    # the wake comes after the ledger, the note and the audit row
    assert commands.index("taskComplete") > max(i for i, c in enumerate(commands) if c in ("setList", "addEntries", "GuardianAuditWrite"))


def test_an_approval_of_another_incident_names_that_incident(monkeypatch):
    _ledger, _commands, task_calls = _install_with_session(
        monkeypatch, [_pending_row(incident_id="12")], {"12": _parked_header()}, current="5")

    ok, result = resolve.guardian_approval_resolve_run("approval-1", actor="alice")

    assert ok is True and result["wait_completed"] is True
    assert task_calls == [{"id": "guardian-wait", "incidentId": "12"}]


def test_the_run_id_names_the_incident_when_the_row_has_no_incident_id(monkeypatch):
    _ledger, _commands, task_calls = _install_with_session(monkeypatch, [_pending_row(run_id="12")], {"12": _parked_header()})
    resolve.guardian_approval_resolve_run("approval-1", actor="alice")
    assert task_calls == [{"id": "guardian-wait", "incidentId": "12"}]


def test_a_denial_wakes_the_session_too(monkeypatch):
    _ledger, _commands, task_calls = _install_with_session(monkeypatch, [_pending_row(incident_id="5")], {"5": _parked_header()})
    ok, result = resolve.guardian_approval_resolve_run("approval-1", action="deny", actor="bob")
    assert ok is True and result["status"] == "denied" and result["wait_completed"] is True and len(task_calls) == 1


def test_a_resolution_that_lands_before_the_wait_task_is_active_is_retried_up_to_four_times(monkeypatch, pauses):
    nothing = [{"Type": 1, "Contents": '{"id":null}'}]
    done = [{"Type": 1, "Contents": '{"id":["7"]}'}]
    _ledger, _commands, task_calls = _install_with_session(
        monkeypatch, [_pending_row(incident_id="5")], {"5": _parked_header()}, task_replies=[nothing, nothing, done])
    ok, result = resolve.guardian_approval_resolve_run("approval-1")
    assert ok is True and result["wait_completed"] is True and len(task_calls) == 3 and pauses == [3, 3]

    _ledger, _commands, task_calls = _install_with_session(
        monkeypatch, [_pending_row(incident_id="5")], {"5": _parked_header()}, task_replies=[nothing])
    pauses.clear()
    ok, result = resolve.guardian_approval_resolve_run("approval-1")
    assert ok is True and result["wait_completed"] is False and len(task_calls) == 4 and pauses == [3, 3, 3]


@pytest.mark.parametrize("header", [None, "scheduled", "other_approval", "ended", "analyst"])
def test_no_wake_is_tried_unless_a_loop_session_waits_for_this_approval(monkeypatch, header):
    headers = {
        None: {},
        "scheduled": {"5": _parked_header(driver="scheduled")},
        "other_approval": {"5": _parked_header(approval_id="approval-2")},
        "ended": {"5": _parked_header(status="done")},
        "analyst": {"5": _parked_header(kind="analyst")},
    }[header]
    ledger, _commands, task_calls = _install_with_session(monkeypatch, [_pending_row(incident_id="5")], headers)
    ok, result = resolve.guardian_approval_resolve_run("approval-1")
    assert ok is True and result["wait_completed"] is False and task_calls == [] and ledger[0]["status"] == "approved"


def test_a_row_with_no_incident_wakes_nothing_and_a_failed_ledger_save_wakes_nothing(monkeypatch):
    _ledger, _commands, task_calls = _install_with_session(monkeypatch, [_pending_row()], {"5": _parked_header()})
    ok, result = resolve.guardian_approval_resolve_run("approval-1")
    assert ok is True and result["wait_completed"] is False and task_calls == []

    _ledger, _commands, task_calls = _install_with_session(monkeypatch, [_pending_row(incident_id="5")], {"5": _parked_header()})
    failing = resolve.demisto.executeCommand
    monkeypatch.setattr(resolve.demisto, "executeCommand",
                        lambda command, args: [{"Type": 4, "Contents": "disk full"}] if command == "setList" else failing(command, args))
    ok, result = resolve.guardian_approval_resolve_run("approval-1")
    assert ok is False and task_calls == []


def test_the_war_room_text_says_whether_a_session_was_woken(monkeypatch):
    import CommonServerPython as csp

    _install_with_session(monkeypatch, [_pending_row(incident_id="5")], {"5": _parked_header()})
    monkeypatch.setattr(resolve.demisto, "args", lambda: {"approval_id": "approval-1"})
    csp.RESULTS.clear()
    resolve.main()
    assert "continues now" in csp.RESULTS[0].readable_output and csp.RESULTS[0].outputs["wait_completed"] is True

    _install_with_session(monkeypatch, [_pending_row(incident_id="5")], {})
    csp.RESULTS.clear()
    resolve.main()
    assert "No session was woken" in csp.RESULTS[0].readable_output


# --- a request that is no longer pending: what the analyst who answers late is told ---------------------------------------------

def _closed_row(**overrides):
    return _pending_row(**overrides)


def test_a_request_that_expired_in_the_sweep_says_so_since_when_by_whom_and_why(monkeypatch):
    row = _closed_row(status="expired", resolved_by="system:housekeeping", resolved_ts="2026-11-24T10:05:00Z", reason="sla_expired (pending 61.0m >= 60m SLA)")
    _install(monkeypatch, ledger=[row])
    ok, result = resolve.guardian_approval_resolve_run("approval-1")
    text = result["error"]
    assert ok is False and "is already resolved (status='expired')" in text and "cannot resolve twice" in text
    assert "since 2026-11-24T10:05:00Z" in text and "set by system:housekeeping" in text and "reason: sla_expired (pending 61.0m >= 60m SLA)" in text
    assert "counted as denied and the action was not run" in text and "ask the agent to request it again with !guardian-chat" in text


def test_a_request_that_expired_because_the_session_was_stopped_says_so_and_a_missing_time_is_said(monkeypatch):
    row = _closed_row(status="expired", resolved_by="system:stop", reason="stopped by an analyst: wrong case; no pass was running")
    _install(monkeypatch, ledger=[row])
    ok, result = resolve.guardian_approval_resolve_run("approval-1", action="deny")
    text = result["error"]
    assert ok is False and "since a time that was not recorded" in text and "set by system:stop" in text
    assert "reason: stopped by an analyst: wrong case; no pass was running" in text and "the action was not run" in text and "!guardian-chat" in text


def test_a_denied_request_says_it_was_denied_and_the_action_was_not_run(monkeypatch):
    row = _closed_row(status="denied", resolved_by="dana", resolved_ts="2026-11-24T11:00:00Z", reason="not during the change window")
    _install(monkeypatch, ledger=[row])
    ok, result = resolve.guardian_approval_resolve_run("approval-1")
    text = result["error"]
    assert ok is False and "(status='denied')" in text and "set by dana" in text and "reason: not during the change window" in text
    assert "It was denied, so the action was not run." in text and "!guardian-chat" in text


def test_an_approved_request_says_the_agent_runs_it_and_nothing_is_left_to_resolve(monkeypatch):
    row = _closed_row(status="approved", resolved_by="dana", resolved_ts="2026-11-24T11:00:00Z")
    _install(monkeypatch, ledger=[row])
    ok, result = resolve.guardian_approval_resolve_run("approval-1")
    text = result["error"]
    assert ok is False and "(status='approved')" in text and "reason: none given" in text
    assert "the agent runs an approved request once at its next pass, or has run it already" in text and "!guardian-chat" not in text


def test_the_reason_of_a_closed_request_is_scrubbed_and_cut_and_the_answer_stays_an_error(monkeypatch):
    row = _closed_row(status="expired", resolved_by="system:stop", reason="x api_key=sk-FAKEFAKEFAKEFAKEFAKE0123456789 " + "y" * 400)
    _install(monkeypatch, ledger=[row])
    ok, result = resolve.guardian_approval_resolve_run("approval-1")
    assert ok is False and "FAKEFAKE" not in result["error"] and len(result["error"]) < 900 and set(result) == {"error"}


def test_a_request_that_was_approved_and_never_run_says_who_approved_it_when_and_that_it_did_not_run(monkeypatch):
    row = _closed_row(status="expired", resolved_by="dana", resolved_ts="2026-11-24T11:00:00Z", expired_by="system",
                      reason="approved but not run: the session was stopped before the action ran")
    _install(monkeypatch, ledger=[row])
    ok, result = resolve.guardian_approval_resolve_run("approval-1")
    text = result["error"]
    assert ok is False and "(status='expired')" in text and "cannot resolve twice" in text
    assert "It was approved by dana at 2026-11-24T11:00:00Z and was not run: approved but not run: the session was stopped before the action ran." in text
    assert "The approval was never used, so the action did not happen." in text and "!guardian-chat" in text
    assert "counted as denied" not in text and "set by" not in text  # the expiry is not the approver's act
    # a row with the reason only (no expired_by) is recognised too
    row = _closed_row(status="expired", resolved_by="dana", resolved_ts="2026-11-24T11:00:00Z", reason="approved but not run: the session stalled before the action ran")
    _install(monkeypatch, ledger=[row])
    assert "was approved by dana at 2026-11-24T11:00:00Z and was not run" in resolve.guardian_approval_resolve_run("approval-1")[1]["error"]


# --- what the reply says about the wait: parked and missed is not "none was parked" ---------------------------------------------------

def _reply_lines(monkeypatch, result):
    import CommonServerPython as csp

    csp.RESULTS.clear()
    monkeypatch.setattr(resolve, "guardian_approval_resolve_run", lambda **kwargs: (True, dict(result)))
    monkeypatch.setattr(resolve.demisto, "args", lambda: {"approval_id": "approval-1"})
    resolve.main()
    return csp.RESULTS[0].readable_output.splitlines()


def test_the_wait_state_tells_a_session_that_is_parked_and_missed_from_none_parked(monkeypatch):
    assert resolve.guardian_resolve_wait_state({"tried": True, "completed": True, "attempts": 1}) == "woken"
    assert resolve.guardian_resolve_wait_state({"tried": True, "completed": False, "attempts": 4}) == "parked_not_woken"
    assert resolve.guardian_resolve_wait_state({"tried": False, "reason": "the session waits for another approval"}) == "none_parked"
    assert resolve.guardian_resolve_wait_state({"tried": False}) == "none_parked"
    assert resolve.guardian_resolve_wait_state({"tried": False, "reason": "the wake-up failed: boom"}) == "wake_failed"


def test_a_parked_session_that_the_attempts_missed_is_said_to_be_parked_and_left_to_the_sweep(monkeypatch):
    nothing = [{"Type": 1, "Contents": '{"id":null}'}]
    _ledger, _commands, task_calls = _install_with_session(monkeypatch, [_pending_row(incident_id="5")], {"5": _parked_header()}, task_replies=[nothing])
    ok, result = resolve.guardian_approval_resolve_run("approval-1")
    assert ok is True and result["wait"] == "parked_not_woken" and result["wait_completed"] is False and len(task_calls) == 4
    last = _reply_lines(monkeypatch, result)[-1]
    assert last == "The session is parked on this approval but could not be woken just now; the hourly housekeeping sweep wakes it."


def test_no_session_parked_still_says_none_was_woken_and_a_woken_one_says_it_continues(monkeypatch):
    _install_with_session(monkeypatch, [_pending_row(incident_id="5")], {})
    ok, none_parked = resolve.guardian_approval_resolve_run("approval-1")
    _install_with_session(monkeypatch, [_pending_row(incident_id="5")], {"5": _parked_header()})
    ok, woken = resolve.guardian_approval_resolve_run("approval-1")
    assert none_parked["wait"] == "none_parked" and woken["wait"] == "woken"
    assert _reply_lines(monkeypatch, none_parked)[-1] == "No session was woken: none was parked on this approval. A running session reads the resolution at its next pass."
    assert _reply_lines(monkeypatch, woken)[-1] == "The session was parked on this approval and continues now."
