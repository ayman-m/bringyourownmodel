import pytest

import GuardianCompactCommand as compact_cmd


# --- fixtures / test harness --------------------------------------------------


def _install(monkeypatch, incident_id="999", list_text=None, list_error=None):
    """Wires demisto.context/setContext, demisto.incident and the commands the script may use. `ctx["_writes"]` keeps every
    setContext path and `ctx["_commands"]` every command that was run: the script must make no model call and write no Guardian.Loop."""
    ctx = {"_writes": [], "_commands": []}

    def fake_set_context(path, value):
        ctx["_writes"].append(path)
        return {"status": True}

    def execute(command, args):
        ctx["_commands"].append(command)
        if command == "getList" and str(args.get("listName", "")).startswith("guardian_loopstate_"):
            if list_error:
                return [{"Type": 4, "Contents": list_error}]
            if list_text is None:
                return [{"Type": 4, "Contents": "Item not found (9)"}]
            return [{"Type": 1, "Contents": list_text}]
        raise AssertionError("unexpected command dispatched: {} {}".format(command, args))

    monkeypatch.setattr(compact_cmd.demisto, "context", lambda: {key: value for key, value in ctx.items() if not key.startswith("_")})
    monkeypatch.setattr(compact_cmd.demisto, "setContext", fake_set_context)
    monkeypatch.setattr(compact_cmd.demisto, "incident", lambda: {"id": incident_id} if incident_id else {})
    monkeypatch.setattr(compact_cmd.demisto, "error", lambda msg: None)
    monkeypatch.setattr(compact_cmd.demisto, "info", lambda msg: None)
    monkeypatch.setattr(compact_cmd.demisto, "executeCommand", execute)
    return ctx


def _loop(status="running", **extra):
    return {"Loop": dict({"messages": [{"role": "system", "content": "x"}, {"role": "user", "content": "y"}], "tick": 3, "status": status}, **extra)}


# --- guardian_compact_cmd_resolve_incident_id ----------------------------------


def test_resolve_incident_id_defaults_to_current(monkeypatch):
    _install(monkeypatch, incident_id="123")
    ok, incident_id, error = compact_cmd.guardian_compact_cmd_resolve_incident_id(None)
    assert ok is True and incident_id == "123" and error is None


def test_resolve_incident_id_rejects_mismatch(monkeypatch):
    _install(monkeypatch, incident_id="123")
    ok, incident_id, error = compact_cmd.guardian_compact_cmd_resolve_incident_id("456")
    assert ok is False and "456" in error and "123" in error


# --- guardian_compact_cmd_run ---------------------------------------------------


def test_mismatched_incident_id_is_a_usage_error(monkeypatch):
    _install(monkeypatch, incident_id="123")
    ok, result = compact_cmd.guardian_compact_cmd_run("456")
    assert ok is False and "456" in result["error"]


def test_with_no_session_it_is_an_error_that_there_is_nothing_to_compact(monkeypatch):
    ctx = _install(monkeypatch)
    ok, result = compact_cmd.guardian_compact_cmd_run()
    assert ok is False and result["error"] == "Nothing to compact: no session is running on this incident."
    assert ctx["_writes"] == []


@pytest.mark.parametrize("status", ["done", "stopped", "error"])
def test_with_an_ended_session_there_is_nothing_to_compact(monkeypatch, status):
    ctx = _install(monkeypatch)
    ctx["Guardian"] = _loop(status=status)
    ok, result = compact_cmd.guardian_compact_cmd_run()
    assert ok is False and "Nothing to compact" in result["error"] and "(status {})".format(status) in result["error"]


def test_a_running_session_gets_one_compact_event_and_no_model_call_and_no_loop_write(monkeypatch):
    ctx = _install(monkeypatch)
    ctx["Guardian"] = _loop()
    ok, result = compact_cmd.guardian_compact_cmd_run()
    assert ok is True
    event = result["event"]
    assert event["kind"] == "compact" and event["args"] == {} and len(event["id"]) == 16
    assert ctx["_writes"] == [] and "GuardianCompact" not in ctx["_commands"] and "guardian-llm-chat" not in ctx["_commands"]


def test_keep_recent_travels_as_the_events_argument_the_session_reads(monkeypatch):
    ctx = _install(monkeypatch)
    ctx["Guardian"] = _loop()
    ok, result = compact_cmd.guardian_compact_cmd_run(keep_recent="4")
    assert ok is True and result["event"]["args"] == {"keep_recent": "4"} and result["keep_recent"] == 4
    ok, result = compact_cmd.guardian_compact_cmd_run(keep_recent="0")
    assert ok is True and result["event"]["args"] == {"keep_recent": "0"}


@pytest.mark.parametrize("value", ["abc", "-3", "2.5"])
def test_a_bad_keep_recent_is_a_usage_error(monkeypatch, value):
    ctx = _install(monkeypatch)
    ctx["Guardian"] = _loop()
    ok, result = compact_cmd.guardian_compact_cmd_run(keep_recent=value)
    assert ok is False and "'keep_recent' must be a whole number" in result["error"]


def test_a_full_inbox_refuses_the_request(monkeypatch):
    ctx = _install(monkeypatch)
    events = [{"id": "e{:03d}".format(i), "time": "2026-11-23T10:00:{:02d}.000000Z".format(i % 60), "kind": "chat", "text": "x", "by": "", "args": {}}
              for i in range(compact_cmd.GUARDIAN_INBOX_MAX_EVENTS)]
    ctx["Guardian"] = dict(_loop(), Inbox=events)
    ok, result = compact_cmd.guardian_compact_cmd_run()
    assert ok is False and "holds 200 messages that the session has not applied yet" in result["error"] and "!DeleteContext key=Guardian.Inbox" in result["error"]


def test_narrate_says_when_the_session_compacts(monkeypatch):
    assert "at its next pass." in compact_cmd.guardian_compact_cmd_narrate({"keep_recent": None})
    assert "keeping the 4 newest message(s) as they are" in compact_cmd.guardian_compact_cmd_narrate({"keep_recent": 4})


# --- main() smoke tests --------------------------------------------------------


def test_main_returns_the_event_as_an_append_to_the_inbox(monkeypatch):
    ctx = _install(monkeypatch)
    ctx["Guardian"] = _loop()
    monkeypatch.setattr(compact_cmd.demisto, "args", lambda: {"keep_recent": "6"})

    import CommonServerPython as csp

    csp.RESULTS.clear()
    compact_cmd.main()

    assert len(csp.RESULTS) == 1
    result = csp.RESULTS[0]
    assert result.outputs_prefix == "Guardian.Inbox" and result.outputs_key_field == "id"
    assert result.outputs["kind"] == "compact" and result.outputs["args"] == {"keep_recent": "6"}
    assert "Compaction requested" in result.readable_output and ctx["_writes"] == []


def test_main_no_session_calls_return_error(monkeypatch):
    _install(monkeypatch)
    monkeypatch.setattr(compact_cmd.demisto, "args", lambda: {})

    import CommonServerPython as csp

    csp.RESULTS.clear()
    with pytest.raises(SystemExit) as exc_info:
        compact_cmd.main()
    assert "Nothing to compact" in str(exc_info.value)
    assert len(csp.RESULTS) == 0


# --- the session of a loop driver is read from its List ------------------------------------------------------------------------------


def _owned(state, status="running"):
    return compact_cmd.guardian_loopstate_pack(state, {"token": "t", "driver": "loop", "begun_at": "2026-11-23T09:00:00Z", "passes": 3, "status": status})


def test_the_session_list_is_the_source_of_truth_when_a_loop_session_owns_it(monkeypatch):
    ctx = _install(monkeypatch, list_text=_owned({"status": "done", "session_id": "s1", "tick": 5}))
    ctx["Guardian"] = _loop(status="running")  # the context copy is behind
    ok, result = compact_cmd.guardian_compact_cmd_run()
    assert ok is False and "(status done)" in result["error"]
    ctx = _install(monkeypatch, list_text=_owned({"status": "running", "session_id": "s1", "tick": 5}))
    ok, result = compact_cmd.guardian_compact_cmd_run()
    assert ok is True and result["event"]["kind"] == "compact"


def test_a_session_state_that_cannot_be_read_is_not_called_no_session(monkeypatch):
    _install(monkeypatch, list_error="the server is busy")
    ok, result = compact_cmd.guardian_compact_cmd_run()
    assert ok is False and "could not be read" in result["error"]


def test_events_the_session_has_applied_do_not_count_towards_a_full_inbox(monkeypatch):
    ctx = _install(monkeypatch)
    events = [{"id": "e{:03d}".format(i), "time": "2026-11-23T10:{:02d}:{:02d}.000000Z".format(*divmod(i, 60)), "kind": "chat", "text": "x", "by": "", "args": {}}
              for i in range(300)]
    ctx["Guardian"] = dict(_loop(inbox_seen=[event["id"] for event in events]), Inbox=events)
    ok, result = compact_cmd.guardian_compact_cmd_run()
    assert ok is True and result["event"]["kind"] == "compact"
    # 200 that wait are refused, whatever else the session has applied
    ctx["Guardian"] = dict(_loop(inbox_seen=[event["id"] for event in events[:100]]), Inbox=events[100:])
    ok, result = compact_cmd.guardian_compact_cmd_run()
    assert ok is False and "holds 200 messages that the session has not applied yet" in result["error"]
    # 199 that wait are accepted
    ctx["Guardian"] = dict(_loop(inbox_seen=[event["id"] for event in events[:101]]), Inbox=events[100:])
    assert compact_cmd.guardian_compact_cmd_run()[0] is True
