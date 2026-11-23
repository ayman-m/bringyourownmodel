import json

import pytest

import GuardianChatCommand as chat


@pytest.fixture(autouse=True)
def pauses(monkeypatch):
    """The wake-up of a parked session pauses between its tries: record the pauses, never sleep."""
    import time

    seen = []
    monkeypatch.setattr(time, "sleep", seen.append)
    return seen


# --- fixtures / test harness --------------------------------------------------


def _install(monkeypatch, incident_id="999", list_text=None, list_error=None, task_reply=None):
    """Wires demisto.context/setContext with a real-shaped in-memory dict, demisto.incident, and the commands the script uses: `getList`
    of the session List (`list_text`: its value, None for no List, `list_error`: a read that fails) and `taskComplete` (`task_reply`).
    The returned dict also keeps what the script did: `ctx["_writes"]` (every setContext path) and `ctx["_tasks"]` (every taskComplete)."""
    ctx = {"_writes": [], "_tasks": []}

    def fake_set_context(path, value):
        ctx["_writes"].append(path)
        return {"status": True}

    def execute(command, args):
        if command == "getList":
            if list_error:
                return [{"Type": 4, "Contents": list_error}]
            if list_text is None:
                return [{"Type": 4, "Contents": "Item not found (9)"}]
            return [{"Type": 1, "Contents": list_text}]
        if command == "taskComplete":
            ctx["_tasks"].append(dict(args))
            return task_reply if task_reply is not None else [{"Type": 1, "Contents": '{"id":["7"]}'}]
        raise AssertionError("unexpected command dispatched: {} {}".format(command, args))

    monkeypatch.setattr(chat.demisto, "context", lambda: {key: value for key, value in ctx.items() if not key.startswith("_")})
    monkeypatch.setattr(chat.demisto, "setContext", fake_set_context)
    monkeypatch.setattr(chat.demisto, "incident", lambda: {"id": incident_id} if incident_id else {})
    monkeypatch.setattr(chat.demisto, "error", lambda msg: None)
    monkeypatch.setattr(chat.demisto, "info", lambda msg: None)
    monkeypatch.setattr(chat.demisto, "executeCommand", execute)
    return ctx


def _loop(status="running", **extra):
    return {"Loop": dict({"messages": [{"role": "system", "content": "x"}], "tick": 3, "status": status}, **extra)}


def _owned(state=None, driver="loop", status="running"):
    return chat.guardian_loopstate_pack(state, {"token": "t", "driver": driver, "begun_at": "2026-11-23T09:00:00Z", "passes": 3, "status": status})


def _waiting_for_analyst():
    return _owned({"status": "running", "awaiting_analyst": {"since_epoch": 100, "deadline_epoch": 1900}, "session_id": "s1", "tick": 3})


# --- guardian_chat_resolve_incident_id -----------------------------------------


def test_resolve_incident_id_defaults_to_current(monkeypatch):
    _install(monkeypatch, incident_id="123")
    ok, incident_id, error = chat.guardian_chat_resolve_incident_id(None)
    assert ok is True
    assert incident_id == "123"
    assert error is None


def test_resolve_incident_id_accepts_matching_value(monkeypatch):
    _install(monkeypatch, incident_id="123")
    ok, incident_id, error = chat.guardian_chat_resolve_incident_id("123")
    assert ok is True
    assert incident_id == "123"


def test_resolve_incident_id_rejects_mismatch(monkeypatch):
    _install(monkeypatch, incident_id="123")
    ok, incident_id, error = chat.guardian_chat_resolve_incident_id("456")
    assert ok is False
    assert "456" in error
    assert "123" in error


# --- guardian_chat_command_run -------------------------------------------------


def test_blank_message_is_a_usage_error(monkeypatch):
    _install(monkeypatch)
    ok, result = chat.guardian_chat_command_run("   ")
    assert ok is False
    assert "required" in result["error"]


def test_mismatched_incident_id_is_a_usage_error(monkeypatch):
    _install(monkeypatch, incident_id="123")
    ok, result = chat.guardian_chat_command_run("hello", requested_incident_id="456")
    assert ok is False
    assert "456" in result["error"]


def test_with_no_session_nothing_is_recorded_and_the_command_says_to_start_one(monkeypatch):
    ctx = _install(monkeypatch)
    ok, result = chat.guardian_chat_command_run("hello there")
    assert ok is False
    assert result["error"] == "No session is running on this incident; start one first."
    assert ctx["_writes"] == [] and ctx["_tasks"] == []


def test_a_skeleton_left_by_an_older_version_is_no_session(monkeypatch):
    ctx = _install(monkeypatch)
    ctx["Guardian"] = {"Loop": {"pending_user_input": ["old"]}}
    ok, result = chat.guardian_chat_command_run("hello")
    assert ok is False and "No session is running" in result["error"]


def test_a_session_state_that_cannot_be_read_is_not_called_no_session(monkeypatch):
    ctx = _install(monkeypatch, list_error="the server is busy")
    ok, result = chat.guardian_chat_command_run("hello")
    assert ok is False and "could not be read" in result["error"] and ctx["_writes"] == []


def test_a_message_to_a_running_session_is_one_chat_event_and_no_loop_write(monkeypatch):
    ctx = _install(monkeypatch)
    ctx["Guardian"] = _loop()
    ok, result = chat.guardian_chat_command_run("second message")
    assert ok is True and result["ended"] is False and result["status"] == "running"
    event = result["event"]
    assert event["kind"] == "chat" and event["text"] == "second message" and len(event["id"]) == 16
    assert ctx["_writes"] == []  # the command writes no Guardian.Loop (nor anything else): the entry it returns appends the event


def test_the_session_list_is_the_source_of_truth_when_a_loop_session_owns_it(monkeypatch):
    ctx = _install(monkeypatch, list_text=_owned({"status": "done", "session_id": "s1", "tick": 5}))
    ctx["Guardian"] = _loop(status="running")  # the context copy is behind
    ok, result = chat.guardian_chat_command_run("one more thing")
    assert ok is True and result["ended"] is True and result["status"] == "done"
    ctx = _install(monkeypatch, list_text=_owned(None, status="running"))  # begun, no state yet
    ok, result = chat.guardian_chat_command_run("early")
    assert ok is True and result["status"] == "running"


@pytest.mark.parametrize("status", ["done", "stopped", "error"])
def test_a_message_to_an_ended_session_is_recorded_with_the_way_to_continue_it(monkeypatch, status):
    ctx = _install(monkeypatch)
    ctx["Guardian"] = _loop(status=status)
    ok, result = chat.guardian_chat_command_run("one more thing")
    assert ok is True and result["ended"] is True and result["event"]["text"] == "one more thing"
    assert ctx["_writes"] == []  # the ended session is left exactly as it was
    text = "\n".join(chat.guardian_chat_narrate(result))
    assert text.startswith("The session on this incident has ended (status {}). Your message is recorded but the session is not running.".format(status))
    assert "run the playbook 'Guardian Resume Session' on this incident" in text
    assert '!setPlaybook name="Guardian Resume Session"' in text and "replaces the playbook that is attached now" in text


def test_a_full_inbox_refuses_the_message(monkeypatch):
    ctx = _install(monkeypatch)
    events = [{"id": "e{:03d}".format(i), "time": "2026-11-23T10:00:{:02d}.000000Z".format(i % 60), "kind": "chat", "text": "x", "by": "", "args": {}}
              for i in range(chat.GUARDIAN_INBOX_MAX_EVENTS)]
    ctx["Guardian"] = dict(_loop(), Inbox=events)
    ok, result = chat.guardian_chat_command_run("one too many")
    assert ok is False and "holds 200 messages that the session has not applied yet" in result["error"] and "!DeleteContext key=Guardian.Inbox" in result["error"]
    ctx["Guardian"]["Inbox"] = events[1:]
    ok, result = chat.guardian_chat_command_run("room for one")
    assert ok is True


def test_a_message_longer_than_an_event_can_hold_says_it_was_cut(monkeypatch):
    ctx = _install(monkeypatch)
    ctx["Guardian"] = _loop()
    ok, result = chat.guardian_chat_command_run("m" * 5000)
    assert ok is True and len(result["event"]["text"]) == chat.GUARDIAN_INBOX_TEXT_MAX_CHARS
    assert "The message was cut to 4000 characters." in chat.guardian_chat_narrate(result)


# --- waking a session that is parked on its question ----------------------------------------------------------------------------


def test_a_message_wakes_a_session_that_is_parked_on_a_question(monkeypatch):
    ctx = _install(monkeypatch, list_text=_waiting_for_analyst())
    ok, result = chat.guardian_chat_command_run("Yes, contain it.")
    assert ok is True and result["woken"] is True
    assert ctx["_tasks"] == [{"id": "guardian-wait"}]
    assert "continues now" in "\n".join(chat.guardian_chat_narrate(result))


@pytest.mark.parametrize("header", [
    _owned({"status": "running", "pending": {"approval_id": "a1", "since_epoch": 1, "deadline_epoch": 2}, "session_id": "s1"}),  # an approval, not a question
    _owned({"status": "running", "session_id": "s1", "tick": 2}),                                                                     # not waiting
    _owned({"status": "done", "session_id": "s1", "tick": 2}),                                                                        # ended
    _waiting_for_analyst().replace('"driver":"loop"', '"driver":"scheduled"'),                                                      # not a loop session
])
def test_no_wake_is_tried_unless_a_loop_session_waits_for_an_analyst(monkeypatch, header):
    ctx = _install(monkeypatch, list_text=header)
    ok, result = chat.guardian_chat_command_run("hello")
    assert ok is True and result["woken"] is False and ctx["_tasks"] == []


def test_the_message_is_recorded_even_when_the_wake_finds_nothing_to_complete(monkeypatch, pauses):
    ctx = _install(monkeypatch, list_text=_waiting_for_analyst(), task_reply=[{"Type": 1, "Contents": '{"id":null}'}])
    ok, result = chat.guardian_chat_command_run("Yes.")
    assert ok is True and result["woken"] is False and len(ctx["_tasks"]) == 4 and pauses == [3, 3, 3]
    assert "adds it to the transcript at its next pass" in "\n".join(chat.guardian_chat_narrate(result))


# --- narration ---------------------------------------------------------------------------------------------------------------------


def test_narrate_running_not_woken():
    lines = chat.guardian_chat_narrate({"ended": False, "status": "running", "cut": False, "woken": False})
    assert lines == ["Message recorded. The agent adds it to the transcript at its next pass."]


# --- main() smoke tests --------------------------------------------------------


def test_main_returns_the_event_as_an_append_to_the_inbox(monkeypatch):
    ctx = _install(monkeypatch)
    ctx["Guardian"] = _loop()
    monkeypatch.setattr(chat.demisto, "args", lambda: {"message": "hello"})

    import CommonServerPython as csp

    csp.RESULTS.clear()
    chat.main()

    assert len(csp.RESULTS) == 1
    result = csp.RESULTS[0]
    assert result.outputs_prefix == "Guardian.Inbox" and result.outputs_key_field == "id"
    assert result.outputs["kind"] == "chat" and result.outputs["text"] == "hello"
    assert "Message recorded" in result.readable_output
    assert ctx["_writes"] == []


def test_main_with_no_session_calls_return_error(monkeypatch):
    _install(monkeypatch)
    monkeypatch.setattr(chat.demisto, "args", lambda: {"message": "hello"})

    import CommonServerPython as csp

    csp.RESULTS.clear()
    with pytest.raises(SystemExit) as exc_info:
        chat.main()
    assert "No session is running on this incident; start one first." in str(exc_info.value)
    assert len(csp.RESULTS) == 0


def test_main_blank_message_calls_return_error(monkeypatch):
    _install(monkeypatch)
    monkeypatch.setattr(chat.demisto, "args", lambda: {"message": ""})

    import CommonServerPython as csp

    csp.RESULTS.clear()
    with pytest.raises(SystemExit) as exc_info:
        chat.main()
    assert "required" in str(exc_info.value)
    assert len(csp.RESULTS) == 0


def test_main_mismatched_incident_id_calls_return_error(monkeypatch):
    _install(monkeypatch, incident_id="123")
    monkeypatch.setattr(chat.demisto, "args", lambda: {"message": "hi", "incident_id": "999"})

    import CommonServerPython as csp

    csp.RESULTS.clear()
    with pytest.raises(SystemExit) as exc_info:
        chat.main()
    assert "999" in str(exc_info.value)
    assert len(csp.RESULTS) == 0


def test_events_the_session_has_applied_do_not_count_towards_a_full_inbox(monkeypatch):
    ctx = _install(monkeypatch)
    events = [{"id": "e{:03d}".format(i), "time": "2026-11-23T10:{:02d}:{:02d}.000000Z".format(*divmod(i, 60)), "kind": "chat", "text": "x", "by": "", "args": {}}
              for i in range(300)]
    ctx["Guardian"] = dict(_loop(inbox_seen=[event["id"] for event in events]), Inbox=events)
    ok, result = chat.guardian_chat_command_run("x")
    assert ok is True and result["event"]["kind"] == "chat"
    # 200 that wait are refused, whatever else the session has applied
    ctx["Guardian"] = dict(_loop(inbox_seen=[event["id"] for event in events[:100]]), Inbox=events[100:])
    ok, result = chat.guardian_chat_command_run("x")
    assert ok is False and "holds 200 messages that the session has not applied yet" in result["error"]
    # 199 that wait are accepted
    ctx["Guardian"] = dict(_loop(inbox_seen=[event["id"] for event in events[:101]]), Inbox=events[100:])
    assert chat.guardian_chat_command_run("x")[0] is True
