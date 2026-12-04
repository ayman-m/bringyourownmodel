# The part of GuardianReasoningTurn that is not the tick's: scripts/generate_turn.py appends it to the code of
# GuardianReasoningTick that comes before the tick's main(), and the names used here come from that code. It is not run on its own.
GUARDIAN_TURN_FINAL_STATUSES = ("done", "stopped", "error")
#: The scheduled chain's token (see the tick) is not used here: the sub-playbook loop is the chain.
GUARDIAN_TICK_USE_CHAIN_TOKEN = False

#: Where the session state lives: see the `guardian_loopstate_*` helpers of the shared block (one List per incident, the primary
#: copy, behind a token fence) and `Guardian.Loop` in the incident context, the copy this script writes as the very last thing it does.
GUARDIAN_TURN_USE_STORE = True
GUARDIAN_TURN_DRIVER = "loop"
GUARDIAN_TURN_MAX_ATTEMPTS = 2
#: A pass that cannot read the session's List does nothing and asks for another pass; this many reads in a row that fail end the session,
#: and so do this many failed-read passes in all (a pass that could not read is not counted as a pass, so the loop's own limit never sees it).
GUARDIAN_TURN_READ_FAILURE_LIMIT = 3
GUARDIAN_TURN_READ_FAILURE_TOTAL_LIMIT = 10
#: The token-checked save of the state is tried this many times, with these pauses (seconds) between the tries, before it is declared failed.
GUARDIAN_TURN_SAVE_ATTEMPTS = 3
GUARDIAN_TURN_SAVE_PAUSES = (2, 4)
GUARDIAN_TURN_UNSAVED_REASON = "the session state could not be saved"
GUARDIAN_TURN_UNREAD_REASON = "the session state could not be read"
GUARDIAN_TURN_DRIVERS = ("loop", "scheduled")
GUARDIAN_TURN_DEFAULT_DRIVER = "loop"
#: What the playbook's loop may repeat at most when it does not say (the `max` of the loop of a playbook from before `loop_max`
#: existed). The turn limit of a session is lowered to this minus GUARDIAN_TURN_LOOP_MAX_MARGIN, so that the session always ends
#: before the loop would: a loop that reaches its `max` ends the playbook as failed.
GUARDIAN_TURN_DEFAULT_LOOP_MAX = 100
GUARDIAN_TURN_LOOP_MAX_MARGIN = 50
GUARDIAN_TURN_PUBLISH_ATTEMPTS = 3
GUARDIAN_TURN_PUBLISH_PAUSE_SECONDS = 5
#: The tick's own functions, captured before this script re-points the names.
_GUARDIAN_TURN_TICK_READ = guardian_ctx_read
_GUARDIAN_TURN_TICK_WRITE = guardian_ctx_write
_GUARDIAN_TURN_TICK_READ_FRESH = guardian_tick_read_context_fresh
_GUARDIAN_TURN_TICK_MERGE = guardian_tick_merge_late_pending_input
#: `loop`/`armed`: the committed Guardian.Loop seen by the late-chat merge's fresh read just before the persist, consumed by the
#: write. `override`: the state a read of Guardian.Loop returns instead of the context copy (the List copy when it is newer, or
#: always when the List is `owned`: a session that was begun with a token reads only the List, whatever the context says).
#: `staged`: the state of the last persist, written to the context at the end. `source`: where the turn's state came from.
#: `token`: the token of the session this pass belongs to; `fence`: the token the List must hold for the next write (an older
#: session that had no token is adopted with a first write against an absent token). `superseded`: a newer run of the session
#: owns the List, so this pass writes nothing more. `header`: what the List's header keeps from one pass to the next.
def guardian_turn_fresh_seen():
    return {"loop": None, "armed": False, "override": None, "owned": False, "staged": None, "source": "none", "stored": None,
            "store_bytes": 0, "record": None, "start_state": None, "marked": False, "persisted": False, "trip": None, "token": None,
            "fence": None, "passes": 0, "header": {}, "superseded": False, "save_failed": False, "read_failed": False}


_GUARDIAN_TURN_SEEN = guardian_turn_fresh_seen()
GUARDIAN_TURN_SUPERSEDED_LINE = "Guardian: this pass was superseded by a newer run of the session; its result is discarded."


def guardian_turn_incident_id():
    return (demisto.incident() or {}).get("id")


def guardian_turn_now_iso():
    import time as _time
    return _time.strftime("%Y-%m-%dT%H:%M:%SZ", _time.gmtime(guardian_tick_now()))


def guardian_turn_write_run_status(status, always=False):
    """Write `guardianrunstatus` and the heartbeat for a status the session reached outside the tick's own save (it has begun, or it
    ended in a way the tick did not see). Compared with what this run wrote last, else with the incident as it was when the script
    began, so that the settings are not read for nothing; `always` writes whatever the incident holds. Honours
    `incident_fields_enabled`. Never raises. Returns True when written."""
    try:
        known = _GUARDIAN_TICK_RUN_STATUS["written"] or guardian_tick_run_status_known()
        if status == known and not always:
            return False
        settings = guardian_tick_load_list_json(GUARDIAN_SETTINGS_LIST_NAME)
        state = {}
        guardian_tick_apply_field_setting(state, settings["data"] if settings["ok"] and isinstance(settings["data"], dict) else {})
        return guardian_tick_sync_run_status(state, guardian_turn_incident_id(), status, always=always)
    except Exception as ex:
        demisto.debug("GuardianReasoningTurn: could not write the run status: {}".format(ex))
        return False


def guardian_turn_stamp(state):
    """A copy of ``state`` that says which session run and driver wrote it, and which pass this was (``None`` for no state)."""
    if not isinstance(state, dict):
        return None
    seen = _GUARDIAN_TURN_SEEN
    stamped = dict(state)
    stamped["session_token"] = seen["token"]
    stamped["driver"] = GUARDIAN_TURN_DRIVER
    if seen["passes"]:
        stamped["passes"] = seen["passes"]
    return stamped


def guardian_turn_commit(state, **header):
    """Save ``state`` in the List behind the token fence, with this pass's header (token, driver, begun_at, passes) and whatever
    else ``header`` adds. Returns ``(saved, bytes)``. When the List holds another token the pass is superseded: nothing is
    written, ``seen["superseded"]`` is set and no later write of the pass happens and it is not tried again. A save that fails for any
    other reason (the header could not be read, the write failed) is tried up to GUARDIAN_TURN_SAVE_ATTEMPTS times in all, pausing
    between the tries, because one busy moment of the server must not end a session."""
    import time as _time
    seen = _GUARDIAN_TURN_SEEN
    stamped = guardian_turn_stamp(state)
    if stamped is not None and header.get("heartbeat"):
        stamped["heartbeat"] = header["heartbeat"]
    fields = dict(seen["header"], token=seen["token"], driver=GUARDIAN_TURN_DRIVER, passes=seen["passes"])
    fields.update(header)
    if stamped is None:
        fields.setdefault("status", "running")
    packed = guardian_loopstate_pack(stamped, fields)
    result = False
    for attempt in range(GUARDIAN_TURN_SAVE_ATTEMPTS):
        result = guardian_loopstate_write_fenced(guardian_turn_incident_id(), packed, seen["fence"])
        if result is True or result == "superseded":
            break
        if attempt < GUARDIAN_TURN_SAVE_ATTEMPTS - 1:
            _time.sleep(GUARDIAN_TURN_SAVE_PAUSES[min(attempt, len(GUARDIAN_TURN_SAVE_PAUSES) - 1)])
    if result == "superseded":
        seen["superseded"] = True
        return False, len(packed)
    if result is True:
        seen["fence"] = seen["token"]
    return result is True, len(packed)


def guardian_turn_number(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else -1


def guardian_turn_choose(context_loop, stored):
    """The state a session that has no token starts from (one that an older version began): the List copy when the context copy is
    the same session and the List copy is at least as new (by turn count); otherwise the context copy (``None`` for it: a
    session that has not started, which a List without a token never resumes). A context copy that says `stopped` always wins:
    it is how an analyst stopped such a session. A session that was begun with a token reads only its List: see `owned`."""
    if not isinstance(context_loop, dict) or not isinstance(stored, dict):
        return None
    if context_loop.get("status") == "stopped" or stored.get("session_id") != context_loop.get("session_id"):
        return None
    return stored if guardian_turn_number(stored.get("tick")) >= guardian_turn_number(context_loop.get("tick")) else None


def guardian_turn_read(key, default=None):
    """The tick's `guardian_ctx_read`, re-pointed: reads of Guardian.Loop (whole or a sub-path) see the List copy when it was chosen,
    and never the context copy when the session is owned (a session without a state yet is a new session)."""
    seen = _GUARDIAN_TURN_SEEN
    override = seen["override"]
    head = str(key).split(".")[0]
    if head != GUARDIAN_LOOP_CONTEXT_KEY or (override is None and not seen["owned"]):
        value = _GUARDIAN_TURN_TICK_READ(key, default)
        if str(key) == GUARDIAN_LOOP_CONTEXT_KEY and isinstance(value, dict) and seen["passes"]:
            value = dict(value, passes=seen["passes"])  # the pass count is part of the state the tick reads
        return value
    if override is None:
        return default
    if str(key) == GUARDIAN_LOOP_CONTEXT_KEY:
        return json.loads(json.dumps(override))
    value = demisto.get(override, str(key)[len(head) + 1:], default)
    return json.loads(json.dumps(value)) if value is not None else default


def guardian_turn_read_fresh(incident_id):
    """The tick's fresh context read. While the late-chat merge runs it, the committed Guardian.Loop is remembered so the write
    that follows does not read it a second time."""
    result = _GUARDIAN_TURN_TICK_READ_FRESH(incident_id)
    if _GUARDIAN_TURN_SEEN["armed"] and result.get("ok"):
        loop = demisto.get(result["data"], "{}.{}".format(GUARDIAN_CONTEXT_NAMESPACE, GUARDIAN_LOOP_CONTEXT_KEY), {})
        _GUARDIAN_TURN_SEEN["loop"] = loop if isinstance(loop, dict) else {}
    return result


def guardian_turn_merge(loop_state, tick_top_pending_count, incident_id):
    _GUARDIAN_TURN_SEEN["armed"] = True
    try:
        return _GUARDIAN_TURN_TICK_MERGE(loop_state, tick_top_pending_count, incident_id)
    finally:
        _GUARDIAN_TURN_SEEN["armed"] = False


def guardian_turn_committed_loop():
    """The committed Guardian.Loop for the write that is about to happen: the one the merge just read, else a read of its own."""
    seen = _GUARDIAN_TURN_SEEN["loop"]
    _GUARDIAN_TURN_SEEN["loop"] = None
    if isinstance(seen, dict):
        return seen
    fresh = _GUARDIAN_TURN_TICK_READ_FRESH(guardian_turn_incident_id())
    if not fresh["ok"]:
        demisto.error("GuardianReasoningTurn: committed Guardian.Loop read failed, the stop check is skipped: {}".format(fresh["error"]))
        return None
    loop = demisto.get(fresh["data"], "{}.{}".format(GUARDIAN_CONTEXT_NAMESPACE, GUARDIAN_LOOP_CONTEXT_KEY), {})
    return loop if isinstance(loop, dict) else {}


def guardian_turn_write(key, value):
    """The tick's `guardian_ctx_write`, re-pointed. The whole-state write of `Guardian.Loop` is NOT written to the context here:
    the state goes to the List now (behind the token fence) and is kept (staged) for the context write that ends the script. If the
    committed status is `stopped` (and the committed copy belongs to this session) the stop wins: the state is saved with that
    status. A pass that was superseded writes nothing: the answer says so, and the tick ends the run."""
    seen = _GUARDIAN_TURN_SEEN
    if str(key) != GUARDIAN_LOOP_CONTEXT_KEY or not isinstance(value, dict) or not GUARDIAN_TURN_USE_STORE:
        return _GUARDIAN_TURN_TICK_WRITE(key, value)
    if seen["superseded"]:
        return {"status": False, "via": "superseded"}
    committed = guardian_turn_committed_loop()
    if (isinstance(committed, dict) and committed.get("status") == "stopped"
            and committed.get("session_token") in (None, "", seen["token"])):
        value["status"] = "stopped"
        if committed.get("stall_reason"):
            value["stall_reason"] = committed["stall_reason"]
    value.update(guardian_turn_stamp(value))
    saved, size = guardian_turn_commit(value)
    if not saved and not seen["superseded"] and value.get("history_buffer") and guardian_tick_flush_history(value):
        # a state the List could not take with its history buffer is saved without it: the buffer is now its history file
        saved, size = guardian_turn_commit(value)
    if seen["superseded"]:
        return {"status": False, "via": "superseded"}
    seen["stored"] = saved
    seen["persisted"] = True
    seen["store_bytes"] = size
    if not saved:
        seen["save_failed"] = True
    seen["staged"] = json.loads(json.dumps(value, default=str))
    return {"status": True, "via": "staged"}


def guardian_turn_install():
    """Choose the starting state, re-point the four names the tick looks up when it runs, and return the function that puts them
    back. The List is always read first. A List whose header has a token is OWNED: the pass starts from the state it holds (a
    session with no state yet is a new session) and never from the context copy. A List with no token (a session that an older
    version began) is adopted: the state is chosen between the two copies as before, and the pass makes the session a token."""
    seen = _GUARDIAN_TURN_SEEN
    seen.clear()
    seen.update(guardian_turn_fresh_seen())
    _GUARDIAN_TICK_RUN_STATUS["written"] = None
    context_loop = _GUARDIAN_TURN_TICK_READ(GUARDIAN_LOOP_CONTEXT_KEY)
    record, stored, read_ok = (None, None, True)
    if GUARDIAN_TURN_USE_STORE:
        record, stored, read_ok = guardian_loopstate_read_record(guardian_turn_incident_id())
    seen["read_failed"] = not read_ok
    record = record if isinstance(record, dict) else None
    seen["record"] = record
    held = record or {}
    token = held.get("token") if isinstance(held.get("token"), str) and held.get("token") else None
    begun_at = held.get("begun_at") if isinstance(held.get("begun_at"), str) else None
    if token:
        seen.update(owned=True, token=token, fence=token, override=stored, start_state=stored, source="list" if stored else "none")
        prior = held.get("passes") if isinstance(held.get("passes"), int) and not isinstance(held.get("passes"), bool) else None
    else:
        seen["token"] = guardian_turn_new_token()
        seen["start_state"] = context_loop if isinstance(context_loop, dict) else None
        if isinstance(context_loop, dict):
            seen["source"] = "context"
            chosen = guardian_turn_choose(context_loop, stored)
            if chosen is not None:
                seen["override"] = chosen
                seen["start_state"] = chosen
                if guardian_turn_number(chosen.get("tick")) > guardian_turn_number(context_loop.get("tick")):
                    seen["source"] = "list"
        prior = None
    start = seen["start_state"]
    if prior is None:
        prior = int(start["tick"]) if isinstance(start, dict) and guardian_turn_number(start.get("tick")) >= 0 else 0
    seen["passes"] = prior + 1
    seen["header"] = {"begun_at": begun_at, "pass_limit": held.get("pass_limit"), "wake": held.get("wake")}  # a wake-up lives as long as its wait
    if isinstance(seen["override"], dict):
        seen["override"]["passes"] = seen["passes"]
    globals()["GUARDIAN_TICK_BEGUN_AT"] = begun_at
    names = {"guardian_ctx_read": guardian_turn_read, "guardian_ctx_write": guardian_turn_write,
             "guardian_tick_read_context_fresh": guardian_turn_read_fresh, "guardian_tick_merge_late_pending_input": guardian_turn_merge}
    originals = {name: globals()[name] for name in names}
    globals().update(names)

    def restore():
        globals().update(originals)
        globals()["GUARDIAN_TICK_BEGUN_AT"] = None

    return restore


def guardian_turn_new_token():
    import uuid
    return uuid.uuid4().hex


def guardian_turn_start_key():
    """The number that names this turn: the turn count of the state it starts from (0 on a first turn)."""
    state = _GUARDIAN_TURN_SEEN["start_state"]
    return guardian_turn_number(state.get("tick")) if isinstance(state, dict) and guardian_turn_number(state.get("tick")) >= 0 else 0


def guardian_turn_guard():
    """Called once before the model call. A turn is 'started' when the List holds an `inflight` mark for the same turn of the same
    session, written by an earlier pass that never wrote the turn's result (the script was stopped at its time limit, or died).
    Returns ``{"trip": text or None, "attempt": n}``: the second pass in which the turn is found unfinished twice ends the session."""
    record = _GUARDIAN_TURN_SEEN["record"] if isinstance(_GUARDIAN_TURN_SEEN["record"], dict) else {}
    inflight = record.get("inflight") if isinstance(record.get("inflight"), dict) else None
    key = guardian_turn_start_key()
    start = _GUARDIAN_TURN_SEEN["start_state"]
    same_session = (not isinstance(start, dict)) or record.get("session_id") in (None, start.get("session_id"))
    if not inflight or inflight.get("turn") != key or not same_session:
        return {"trip": None, "attempt": 1}
    unfinished = int(inflight.get("attempt") or 1)
    if unfinished >= GUARDIAN_TURN_MAX_ATTEMPTS:
        return {"trip": "Guardian stopped this session: model turn {} was started {} times and never finished (first start {}). The script was "
                        "most likely stopped at its time limit while waiting for a tool or the model. The turns before it are kept; the "
                        "session ends with status error.".format(key + 1, unfinished, inflight.get("started_at")), "attempt": unfinished}
    return {"trip": None, "attempt": unfinished + 1}


def guardian_turn_mark(attempt):
    """Write the turn's start mark into the List together with the state it starts from, the heartbeat and the pass count, before
    the model call."""
    now = guardian_turn_now_iso()
    earlier = _GUARDIAN_TURN_SEEN["record"].get("inflight") if isinstance(_GUARDIAN_TURN_SEEN["record"], dict) else None
    # `started_at` is the first start of this turn: it is kept when the attempt count goes up, for the line that ends the session
    first = earlier.get("started_at") if attempt > 1 and isinstance(earlier, dict) and earlier.get("started_at") else now
    inflight = {"turn": guardian_turn_start_key(), "attempt": attempt, "started_at": first, "attempt_started_at": now}
    _GUARDIAN_TURN_SEEN["marked"] = guardian_turn_commit(_GUARDIAN_TURN_SEEN["start_state"], inflight=inflight, heartbeat=guardian_turn_now_iso())[0]


def guardian_turn_trip_state(text):
    """The state of a session ended by the guard: the state it started from (a minimal one when there is none), status error."""
    state = _GUARDIAN_TURN_SEEN["start_state"]
    state = json.loads(json.dumps(state, default=str)) if isinstance(state, dict) else {
        "tick": 0, "run_id": str(guardian_turn_incident_id()), "session_id": "guard-" + str(guardian_turn_incident_id())}
    state["status"] = "error"
    state["stall_reason"] = text
    return state


GUARDIAN_TURN_NOTE_MAX_CHARS = 300


def guardian_turn_first_line(text):
    """The first non-empty line of ``text``, on one line and cut to GUARDIAN_TURN_NOTE_MAX_CHARS ('' when there is none)."""
    for line in str(text or "").splitlines():
        if line.strip():
            return " ".join(line.split())[:GUARDIAN_TURN_NOTE_MAX_CHARS]
    return ""


def guardian_turn_dead_end_state(current, step, note):
    """The state of a session that cannot continue: no further turn will run, and the status is not final. With a state to
    start from, a copy of it with status error and a stall_reason that says what happened. With none (a first turn that failed
    before a session existed), a minimal state: status error, turn 0, the run id, a session id that matches no real session."""
    line = guardian_turn_first_line(note)
    if not isinstance(current, dict):
        run_id = str(step.get("run_id"))
        return {"status": "error", "tick": 0, "run_id": run_id, "session_id": "no-session-" + run_id,
                "stall_reason": line or "the first turn failed before a session started"}
    state = json.loads(json.dumps(current, default=str))
    if step.get("reason") == "tick_error":
        why = "the turn raised an exception and the session cannot continue"
    else:
        why = "the turn ended without asking for another turn while the session was still '{}'".format(current.get("status") or "unknown")
    state["status"] = "error"
    state["stall_reason"] = "{}: {}".format(why, line) if line else why
    return state


def guardian_turn_superseded_step(step):
    """The step of a pass that was superseded: it ends here, and nothing of it is written to the context."""
    return dict(step, **{"continue": False, "reason": "superseded", "status": step.get("status") or "unknown", "list_saved": False})


def guardian_turn_finish(step, note=None):
    """The end of the script, and its ONLY context writes: Guardian.Step, then Guardian.Loop LAST. Guardian.Loop carries the same
    fields under `step`, because the Step write does not survive when it is not the last one. Whatever entries the script posted
    have been posted before this. The state is the one this turn staged; a turn that persisted nothing (refused, no prompt) writes
    the state it started from, so the context copy follows the List copy.

    The step's status follows the state when the state is final, and a final status is never overwritten. A pass that ends without another turn must not leave a session that looks alive: when the state it ends with is not final
    (the turn raised, or ended without asking for another turn), the state becomes status error with a stall_reason built from
    ``note``, the List copy is written with it, and the step says error too. When there is no state at all (a first turn that
    failed before a session existed), a minimal error state is written to the context only, as the last write: the playbook
    loop's exit conditions read Guardian.Loop, so without it they would repeat the failed turn.

    A pass that finds the List owned by another token (the session was started again while this pass ran) writes nothing at all:
    it posts one line and ends."""
    seen = _GUARDIAN_TURN_SEEN
    state = seen["staged"]
    if state is None:
        state = seen["override"]
    current = state if state is not None else seen["start_state"]
    if not seen["superseded"]:
        if isinstance(current, dict) and current.get("status") in GUARDIAN_TURN_FINAL_STATUSES:
            # a session that has ended keeps the status it ended with, whatever the step was told (an exception after the
            # tick saved a final state, for example)
            step["status"] = current["status"]
        elif not step.get("continue"):
            state = guardian_turn_dead_end_state(current, step, note)
            step["status"] = "error"
            guardian_tick_flush_history(state)
            if isinstance(current, dict) and GUARDIAN_TURN_USE_STORE:
                step["list_saved"], step["list_bytes"] = guardian_turn_commit(state)
                seen["persisted"] = True
        if seen["marked"] and not seen["persisted"] and not seen["superseded"]:
            # the turn ended without writing a result (refused, failed): take the start mark out, it is not unfinished
            guardian_turn_commit(seen["start_state"])
    if seen["superseded"]:
        return_results(CommandResults(readable_output=GUARDIAN_TURN_SUPERSEDED_LINE, raw_response=guardian_turn_superseded_step(step)))
        return
    if step.get("status") in GUARDIAN_TURN_FINAL_STATUSES:
        # normally the tick has written it with its save; this covers the ends it did not see (trip, pass limit, dead end, unsaved)
        guardian_turn_write_run_status(step["status"])
    _GUARDIAN_TURN_TICK_WRITE("Step", step)
    if isinstance(state, dict):
        state["step"] = step
        _GUARDIAN_TURN_TICK_WRITE(GUARDIAN_LOOP_CONTEXT_KEY, state)


def guardian_turn_truthy(value):
    return str(value or "").strip().lower() in ("true", "1", "yes")


def guardian_turn_positive_int(value, default):
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    return number if number > 0 else default


def guardian_turn_resolve_driver(argument):
    """``(driver, lines)``: the driver of a new session: the `driver` argument, else `session_driver` in `guardian_settings`, else
    `loop`. A value that is neither `loop` nor `scheduled` is passed over, with a line that says so."""
    lines = []
    wanted = str(argument or "").strip().lower()
    if wanted in GUARDIAN_TURN_DRIVERS:
        return wanted, lines
    if wanted:
        lines.append("The session driver '{}' is not loop or scheduled; the setting decides instead.".format(wanted[:40]))
    settings = guardian_tick_load_list_json(GUARDIAN_SETTINGS_LIST_NAME)
    data = settings["data"] if settings["ok"] and isinstance(settings["data"], dict) else {}
    configured = str(data.get("session_driver") or "").strip().lower()
    if configured in GUARDIAN_TURN_DRIVERS:
        return configured, lines
    if configured:
        lines.append("guardian_settings.session_driver '{}' is not loop or scheduled; the loop driver is used.".format(configured[:40]))
    return GUARDIAN_TURN_DEFAULT_DRIVER, lines


GUARDIAN_TURN_NO_SESSION_REASON = "there is no session to continue on this incident"
GUARDIAN_TURN_FINISHED_REASON = "the session has finished; send a chat message first to continue it"


def guardian_turn_resume_mode(value):
    """The kind of resume the `resume` argument asks for: ``"only"`` (the operator's deliberate continue: `Guardian Resume Session`),
    ``"true"`` (`true`, `1` or `yes`: what `GuardianAgentLoop` passes), or ``None`` (a new session)."""
    text = str(value or "").strip().lower()
    if text == "only":
        return "only"
    return "true" if text in ("true", "1", "yes") else None


def guardian_turn_unapplied_chat(state):
    """Whether the inbox holds a `chat` event with text that the session ``state`` has not applied yet."""
    events = guardian_tick_inbox_unseen(state, _GUARDIAN_TURN_TICK_READ(GUARDIAN_INBOX_CONTEXT_KEY))
    return any(event["kind"] == "chat" and event["text"].strip() for event in events)


def guardian_turn_resume_state(state, mode):
    """``(state, refusal)``: the stored session ``state`` as a resume of kind ``mode`` takes it up, or why it cannot be taken up.

    A session that is still running continues, and one that is not stored (or is stored without a transcript) is a new session
    (``(None, None)``) for ``"true"`` and a refusal for ``"only"``, which never starts one. A session that has ended (done, stopped or error) is re-opened (status running, the
    re-open fields cleared, the turn count kept, `pending` kept) when the inbox holds a chat message that it has not applied yet. Without
    one, ``"true"`` leaves it as it is (so a session that `!guardian-stop`, the watchdog, the kill switch or an error ended is not
    revived by running its playbook again), and ``"only"`` re-opens a stopped or errored one and refuses a done one. The state is a copy.
    A re-opened session carries `reopened_from` and no `stall_reason` (see guardian_tick_reopen); one that was only continued is untouched."""
    if not isinstance(state, dict) or not state.get("status") or not state.get("messages"):
        # a state with no transcript (a session stopped or stalled before its first pass, or whose first turn was killed twice) holds
        # nothing to continue: the tick would build a new session from the prompt argument, which a resume does not have
        return None, (GUARDIAN_TURN_NO_SESSION_REASON if mode == "only" else None)
    state = json.loads(json.dumps(state, default=str))
    status = state["status"]
    if status not in GUARDIAN_TURN_FINAL_STATUSES:
        return state, None
    if guardian_turn_unapplied_chat(state) or (mode == "only" and status in ("stopped", "error")):
        guardian_tick_reopen(state)
        return state, None
    if mode == "only":
        return None, GUARDIAN_TURN_FINISHED_REASON
    return state, None


def guardian_turn_reopened_note(before, after):
    """The sentence `begin` adds when the session it took up had ended: ``" It had ended stopped: <reason>."`` (only ``" It had ended
    <status>."`` with no reason text). Empty for a session that was running, or that was not re-opened. ``before`` and ``after`` are
    the stored state as it was and as the resume left it."""
    if (not isinstance(before, dict) or before.get("status") not in GUARDIAN_TURN_FINAL_STATUSES
            or not isinstance(after, dict) or after.get("status") != "running" or not isinstance(after.get("reopened_from"), dict)):
        return ""
    old = after["reopened_from"]
    reason = str(old.get("reason") or "").strip().rstrip(".")
    return " It had ended {}{}.".format(old.get("status"), ": " + reason if reason else "")


def guardian_turn_begin(args, incident_id):
    """`session_action=begin` (and its alias `reset`): a new session starts, or with `resume` the stored one is taken up (see
    guardian_turn_resume_state for the two kinds of resume, `true` and `only`). The driver is chosen here (`driver`, else `session_driver` in `guardian_settings`, else `loop`) and written as
    `Guardian.Session`, which the playbook branches on.

    The loop driver takes the session over: a new token is written into the incident's List, with no state (or with the old state,
    re-opened, when resuming), and the context copy `Guardian.Loop` is written last. The scheduled driver needs nothing but
    `Guardian.Session` (and, when resuming, a `Guardian.Loop` that ended made running again, by the same rules). A resume that cannot
    continue (`only` with no session, or with a session that has finished and has no chat message waiting) is a failure, below, and
    changes nothing.

    Never raises and never returns an error entry: a session that cannot start must not put the incident's playbook into an error
    state. A failure is `Guardian.Session {ok: "false", driver, reason}` (`ok` is text, "true" or "false", so that a playbook condition compares it with a string operator), the only context write, and one line that says why.
    Returns the line to show."""
    driver = GUARDIAN_TURN_DEFAULT_DRIVER
    notes = []
    _GUARDIAN_TICK_RUN_STATUS["written"] = None
    try:
        driver, notes = guardian_turn_resolve_driver(args.get("driver"))
        mode = guardian_turn_resume_mode(args.get("resume"))
        resume = mode is not None
        begun_at = guardian_turn_now_iso()
        reopened = None
        reopened_note = ""
        if driver == "scheduled":
            context_loop = _GUARDIAN_TURN_TICK_READ(GUARDIAN_LOOP_CONTEXT_KEY)
            if resume:
                resumed, refusal = guardian_turn_resume_state(context_loop, mode)
                if refusal:
                    return guardian_turn_begin_failed(driver, refusal, notes)
                if resumed is not None and resumed.get("status") != context_loop.get("status"):
                    reopened = resumed
                reopened_note = guardian_turn_reopened_note(context_loop, resumed)
            if reopened is not None:
                # the context copy may be the loop driver's: its pass count, pass limit and token mean nothing to the scheduled tick
                for key in ("passes", "pass_limit", "session_token", "step"):
                    reopened.pop(key, None)
                reopened["driver"] = "scheduled"
        else:
            token = guardian_turn_new_token()
            state = None
            if resume:
                _record, state, read_ok = guardian_loopstate_read_record(incident_id)
                if not read_ok:
                    return guardian_turn_begin_failed(driver, "the existing session state in {} could not be read".format(
                        guardian_loopstate_name(incident_id)), notes)
                if state is None:
                    context_loop = _GUARDIAN_TURN_TICK_READ(GUARDIAN_LOOP_CONTEXT_KEY)
                    state = context_loop if isinstance(context_loop, dict) and context_loop.get("messages") else None
                stored = state
                state, refusal = guardian_turn_resume_state(state, mode)
                if refusal:
                    return guardian_turn_begin_failed(driver, refusal, notes)
                reopened_note = guardian_turn_reopened_note(stored, state)
                if state is None:
                    notes.append("There was no session to resume: a new one begins.")
            if state is not None:
                state.update({"session_token": token, "driver": GUARDIAN_TURN_DRIVER, "passes": 0})
                state.pop("pass_limit", None)
            header = {"token": token, "driver": GUARDIAN_TURN_DRIVER, "begun_at": begun_at, "passes": 0, "status": "running"}
            if not guardian_loopstate_write(incident_id, guardian_loopstate_pack(state, header)):
                return guardian_turn_begin_failed(driver, "the session state in {} could not be written".format(
                    guardian_loopstate_name(incident_id)), notes)
            mirror = dict(state) if state is not None else {"status": "running", "session_token": token, "driver": GUARDIAN_TURN_DRIVER,
                                                            "run_id": str(incident_id)}
            mirror["step"] = {"continue": mirror.get("status") not in GUARDIAN_TURN_FINAL_STATUSES, "reason": "begin"}
        _GUARDIAN_TURN_TICK_WRITE("Session", {"ok": "true", "driver": driver, "begun_at": begun_at, "resume": resume})
        if driver == "scheduled":
            if reopened is not None:
                _GUARDIAN_TURN_TICK_WRITE(GUARDIAN_LOOP_CONTEXT_KEY, reopened)
            began_with = reopened if reopened is not None else context_loop if resume else None
        else:
            _GUARDIAN_TURN_TICK_WRITE(GUARDIAN_LOOP_CONTEXT_KEY, mirror)
            began_with = state
        # a session that ends where it began (a resumed one that was done) keeps its final status; every other one is queued
        began_status = began_with.get("status") if isinstance(began_with, dict) else None
        guardian_turn_write_run_status(began_status if began_status in GUARDIAN_TURN_FINAL_STATUSES else "queued", always=True)
        return " ".join(notes + ["Guardian session begun with the {} driver{}.{}".format(
            driver, " (resumed)" if resume else "", reopened_note)])
    except Exception as ex:
        return guardian_turn_begin_failed(driver, "an error stopped it: {}".format(guardian_scrub_secrets(str(ex))[:200]), notes)


def guardian_turn_begin_failed(driver, reason, notes):
    """`Guardian.Session {ok: "false"}` as the only context write of a `begin` that could not start the session, and its line."""
    try:
        _GUARDIAN_TURN_TICK_WRITE("Session", {"ok": "false", "driver": driver, "reason": reason})
    except Exception as ex:
        demisto.error("GuardianReasoningTurn: could not write Guardian.Session: {}".format(ex))
    return " ".join(notes + ["Guardian session could not begin: {}.".format(reason)])


#: The command that ends a wait at its deadline (see GuardianWake), and what the schedule is called in the answer of `check`.
GUARDIAN_TURN_WAKE_COMMAND = "guardian-wake"


def guardian_turn_wait_id(wait):
    """What names one wait: ``approval:<approval id>`` or ``analyst:<since_epoch>``. The same text is in the command that is scheduled."""
    if wait.get("kind") == "approval":
        return "approval:{}".format(wait.get("approval_id"))
    return "analyst:{}".format(wait.get("since_epoch"))


def guardian_turn_wake_minute(deadline_epoch):
    """The UTC minute of the hour of the moment one minute after the deadline: the minute the wake-up is scheduled for."""
    import time as _time
    return _time.gmtime(int(deadline_epoch) + 60).tm_min


def guardian_turn_schedule_wake(incident_id, held, state, wait):
    """Schedule ONE `!guardian-wake` for the minute after the deadline of the wait the pass is about to park on, unless the header says
    that one was scheduled for this very wait. Returns ``(wake, line)``: `wake` is ``"scheduled"`` or ``"not scheduled: <why>"`` (the
    answer's key), `line` is the line to show when it could not be scheduled, else ``None``. Never raises: the pass parks whatever
    happens here, and the hourly sweep ends a wait that nothing else ends."""
    wait_id = guardian_turn_wait_id(wait)
    try:
        earlier = held.get("wake")
        if isinstance(earlier, dict) and earlier.get("wait") == wait_id:
            return "scheduled", None
        minute = guardian_turn_wake_minute(wait["deadline_epoch"])
        command = "!{} wait={} deadline={} minute={}".format(GUARDIAN_TURN_WAKE_COMMAND, wait_id, wait["deadline_epoch"], minute)
        result = guardian_execute("scheduleEntry", {"command": command, "cron": "{} * * * *".format(minute), "times": 1})
        if not result["ok"]:
            raise ValueError("the server refused it: {}".format(guardian_scrub_secrets(str(result["error"]))[:120]))
        contents = None
        for entry in result["data"] or []:
            if isinstance(entry, dict) and entry.get("Contents") is not None:
                contents = entry["Contents"]
        entry_id = contents.get("id") if isinstance(contents, dict) else None
        if not isinstance(entry_id, str) or not entry_id:
            raise ValueError("the server's answer holds no entry id")
        header = {key: held[key] for key in GUARDIAN_LOOPSTATE_HEADER_KEYS if held.get(key) is not None}
        header["wake"] = {"wait": wait_id, "at": guardian_turn_now_iso(), "entry": entry_id}
        # a failed header write is tolerated: the next check would schedule a second wake-up for this wait, which does no harm
        guardian_loopstate_write_fenced(incident_id, guardian_loopstate_pack(state, header), held.get("token"))
        return "scheduled", None
    except Exception as ex:
        why = guardian_scrub_secrets(str(ex))[:160]
        return "not scheduled: {}".format(why), ("Guardian: this wait could not be scheduled to end at its deadline ({}); the hourly housekeeping "
                                                 "sweep ends it.".format(why))


def guardian_turn_check(incident_id):
    """`session_action=check`: has the wait that the session parked on been resolved while the playbook was getting to its manual
    task? Writes `Guardian.Wait {resolved: yes|no, kind, why}`. `no` only when the session is owned, running and waiting, before its
    deadline, the approval is still pending in the ledger (read fresh) and nothing in the inbox needs it to run (no unseen
    `stop` or `wake`, no chat for a question, no queued chat message of the older kind). Anything else, and any failure, is `yes`: a
    session that is parked must never hang.

    When the answer is `no` (the pass is about to park) one `!guardian-wake` is scheduled for the minute after the wait's deadline, so
    that a wait nobody answers ends within about a minute of its limit: `Guardian.Wait.wake` says `scheduled`, or `not scheduled: <why>`
    with one line in the War Room (the hourly sweep then ends the wait). Nothing here fails the task or raises."""
    answer = {"resolved": "yes", "kind": None, "why": "the check could not be made"}
    view = {}
    try:
        answer = guardian_turn_check_answer(incident_id, view)
    except Exception as ex:
        answer = {"resolved": "yes", "kind": None, "why": "the check failed: {}".format(guardian_scrub_secrets(str(ex))[:120])}
    line = None
    if answer.get("resolved") == "no" and view.get("wait"):
        answer["wake"], line = guardian_turn_schedule_wake(incident_id, view["record"], view["state"], view["wait"])
    try:
        _GUARDIAN_TURN_TICK_WRITE("Wait", answer)
    except Exception as ex:
        demisto.error("GuardianReasoningTurn: could not write Guardian.Wait: {}".format(ex))
    if line:
        return_results(CommandResults(readable_output=line, ignore_auto_extract=True))
    return answer


def guardian_turn_check_answer(incident_id, view=None):
    record, state, _read_ok = guardian_loopstate_read_record(incident_id)  # a read that failed is "no owner": the answer is yes
    held = record or {}
    if not held.get("token") or not isinstance(state, dict):
        return {"resolved": "yes", "kind": None, "why": "the session is not owned by a loop"}
    if state.get("status") != "running":
        return {"resolved": "yes", "kind": None, "why": "the session is {}".format(state.get("status"))}
    wait = _guardian_loopstate_waiting(state)
    if wait is None:
        return {"resolved": "yes", "kind": None, "why": "the session is not waiting"}
    kind = wait["kind"]
    deadline = wait.get("deadline_epoch")
    if not isinstance(deadline, int) or isinstance(deadline, bool) or guardian_tick_now() >= deadline:
        return {"resolved": "yes", "kind": kind, "why": "the deadline has passed or is not known"}
    if kind == "approval":
        ledger = guardian_tick_load_approvals_ledger()
        row = guardian_tick_find_approval(ledger["data"], wait.get("approval_id"))
        if not isinstance(row, dict) or row.get("status") != "pending":
            return {"resolved": "yes", "kind": kind, "why": "the approval is {}".format(row.get("status") if isinstance(row, dict) else "not readable")}
    for event in guardian_tick_inbox_unseen(state, _GUARDIAN_TURN_TICK_READ(GUARDIAN_INBOX_CONTEXT_KEY)):
        if event["kind"] in ("stop", "wake") or (event["kind"] == "chat" and kind == "analyst"):
            return {"resolved": "yes", "kind": kind, "why": "an unseen {} event is waiting".format(event["kind"])}
    if kind == "analyst":
        queued = _GUARDIAN_TURN_TICK_READ(GUARDIAN_LOOP_CONTEXT_KEY + ".pending_user_input")
        if isinstance(queued, list) and queued:
            return {"resolved": "yes", "kind": kind, "why": "an analyst message is waiting"}
    if isinstance(view, dict):
        view.update(record=held, state=state, wait=wait)
    return {"resolved": "no", "kind": kind, "why": "still waiting"}


def guardian_turn_publish(incident_id):
    """`session_action=publish`: the session has ended (or the loop did). With the loop driver the List copy is written to
    Guardian.Loop (the only context write of this run) and read back from the server, again after a pause if it did not land; a
    state that is not final becomes `error` first (the loop ended while the session was running), behind the token fence. With
    the scheduled driver (`Guardian.Session.driver`) there is no List: a state that is not final becomes `error` (the chain ended
    before the session did). Returns the text to show, whether it went well, and the state that was published (``None`` when there was
    none)."""
    import time as _time
    session = _GUARDIAN_TURN_TICK_READ("Session")
    if isinstance(session, dict) and session.get("driver") == "scheduled":
        return guardian_turn_publish_scheduled()
    name = guardian_loopstate_name(incident_id)
    for attempt in range(1, GUARDIAN_TURN_PUBLISH_ATTEMPTS + 1):
        record, stored, read_ok = guardian_loopstate_read_record(incident_id)
        if read_ok:
            break
        if attempt < GUARDIAN_TURN_PUBLISH_ATTEMPTS:
            _time.sleep(GUARDIAN_TURN_PUBLISH_PAUSE_SECONDS)
    if not read_ok:
        return ("Nothing was published: {} could not be read after {} tries. Guardian.Loop in the context was left as it is.".format(
            name, GUARDIAN_TURN_PUBLISH_ATTEMPTS)), True, None
    if stored is None:
        return "Nothing to publish: {} holds no session state.".format(name), True, None
    context_loop = _GUARDIAN_TURN_TICK_READ(GUARDIAN_LOOP_CONTEXT_KEY)
    if (isinstance(context_loop, dict) and context_loop.get("status") == "error" and stored.get("status") not in GUARDIAN_TURN_FINAL_STATUSES
            and (context_loop.get("session_id") == stored.get("session_id")
                 or (record or {}).get("token") and context_loop.get("session_token") == (record or {}).get("token"))):
        # the pass that ended this session wrote the context copy, and the List holds the state from before: the copy is the newer one
        return ("Guardian.Loop in the context already says error ({}); the List copy is older and was not published.".format(
            context_loop.get("stall_reason") or "no reason recorded")), True, context_loop
    notes = []
    if stored.get("status") not in GUARDIAN_TURN_FINAL_STATUSES:
        stored["status"] = "error"
        stored["stall_reason"] = "the loop ended while the session was running"
        # an ended session writes its history buffer out, as every other final status does (this runs in the session's incident)
        guardian_tick_flush_history(stored)
        kept = {key: value for key, value in (record or {}).items() if key in GUARDIAN_LOOPSTATE_HEADER_KEYS and key != "inflight"}
        written = guardian_loopstate_write_fenced(incident_id, guardian_loopstate_pack(stored, kept), (record or {}).get("token"))
        if written == "superseded":
            return "Nothing to publish: a newer run of the session owns {}.".format(name), True, None
        notes.append("The session was still running when the loop ended; it is marked error.")

    def landed():
        fresh = _GUARDIAN_TURN_TICK_READ_FRESH(incident_id)
        loop = demisto.get(fresh["data"], "{}.{}".format(GUARDIAN_CONTEXT_NAMESPACE, GUARDIAN_LOOP_CONTEXT_KEY), {}) if fresh["ok"] else {}
        return (isinstance(loop, dict) and loop.get("session_id") == stored.get("session_id")
                and guardian_turn_number(loop.get("tick")) == guardian_turn_number(stored.get("tick")) and loop.get("status") == stored.get("status"))

    token = (record or {}).get("token")

    def owner():
        """True while the List still holds the token this publish read, False once another run owns it, ``None`` when the header
        cannot be read."""
        ok, current, _state = _guardian_loopstate_fetch(incident_id)
        if not ok:
            return None
        return ((current or {}).get("token") or None) == (token or None)

    def stub():
        return guardian_loopstate_write_fenced(incident_id, guardian_loopstate_stub(stored, record), token) is True

    for attempt in range(1, GUARDIAN_TURN_PUBLISH_ATTEMPTS + 1):
        if landed():
            stubbed = stub()
            return " ".join(notes + ["Guardian.Loop in the context matches {} (status {}, turn {}); nothing to publish. The List holds a stub now: {}.".format(
                name, stored.get("status"), stored.get("tick"), "yes" if stubbed else "no, the stub write failed")]), True, stored
        # a publish that was still in flight when the session was begun again must not write the old session over the new one
        still_mine = owner()
        if still_mine is False:
            return "Nothing to publish: a newer run of the session owns {}.".format(name), True, None
        if still_mine:
            _GUARDIAN_TURN_TICK_WRITE(GUARDIAN_LOOP_CONTEXT_KEY, stored)
            if landed():
                stubbed = stub()
                return " ".join(notes + ["Published Guardian.Loop from {} (status {}, turn {}); verified in the context on attempt {}. The List holds a stub now: {}.".format(
                    name, stored.get("status"), stored.get("tick"), attempt, "yes" if stubbed else "no, the stub write failed")]), True, stored
        _time.sleep(GUARDIAN_TURN_PUBLISH_PAUSE_SECONDS)
    return "Guardian.Loop from {} did not land in the context after {} attempts.".format(name, GUARDIAN_TURN_PUBLISH_ATTEMPTS), False, stored


def guardian_turn_publish_scheduled():
    """The end of a session that the scheduled chain drove: nothing to copy. A state that is still not final means the chain ended
    (it timed out, or died) before the session finished."""
    state = _GUARDIAN_TURN_TICK_READ(GUARDIAN_LOOP_CONTEXT_KEY)
    if not isinstance(state, dict) or not state.get("status"):
        return "Nothing to publish: the scheduled session left no state.", True, None
    if state["status"] not in GUARDIAN_TURN_FINAL_STATUSES:
        state = dict(state, status="error", stall_reason="the scheduled chain ended before the session finished")
        guardian_tick_flush_history(state)
        _GUARDIAN_TURN_TICK_WRITE(GUARDIAN_LOOP_CONTEXT_KEY, state)
    return "The scheduled session ended with status {}.".format(state["status"]), True, state


def guardian_turn_ended_line(state):
    """The one line for a session that did not end `done`, or ``None``."""
    if not isinstance(state, dict) or state.get("status") in (None, "done"):
        return None
    return "Guardian session ended with status {}: {}".format(state["status"], state.get("stall_reason") or "no reason recorded")


def guardian_turn_read_failure_counts():
    """``(in a row, in all)``: the failed-read passes the context says this session has had so far, from the step the last pass wrote
    (in `Guardian.Loop.step`, else in `Guardian.Step`)."""
    context_loop = _GUARDIAN_TURN_TICK_READ(GUARDIAN_LOOP_CONTEXT_KEY)
    step = context_loop.get("step") if isinstance(context_loop, dict) and isinstance(context_loop.get("step"), dict) else None
    if step is None:
        last = _GUARDIAN_TURN_TICK_READ("Step")
        step = last if isinstance(last, dict) else {}

    def count(key):
        value = step.get(key)
        return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0

    return count("read_failures"), count("read_failures_total")


def guardian_turn_read_failed(started, run_id):
    """The pass could not read the session's List, so it knows nothing and does nothing: no turn, no write to the List, and not "superseded"
    (that needs a header that was read). It asks for another pass and counts the failures in a row (`read_failures`) and in all
    (`read_failures_total`) in `Guardian.Step` and in `Guardian.Loop.step`, where the last pass that did write left the context copy.
    The third failure in a row, or the tenth in all, ends the session with status error. A pass that does read resets the count in a
    row (its own step has none) and carries the total forward."""
    import time as _time
    context_loop = _GUARDIAN_TURN_TICK_READ(GUARDIAN_LOOP_CONTEXT_KEY)
    previous_row, previous_total = guardian_turn_read_failure_counts()
    count, total = previous_row + 1, previous_total + 1
    ending = count >= GUARDIAN_TURN_READ_FAILURE_LIMIT or total >= GUARDIAN_TURN_READ_FAILURE_TOTAL_LIMIT
    status = context_loop.get("status") if isinstance(context_loop, dict) else None
    step = {"run_id": run_id, "status": "error" if ending else (status or "running"), "turns_run": 0, "continue": not ending,
            "reason": "state_unreadable", "read_failures": count, "read_failures_total": total,
            "elapsed_seconds": int(_time.time() - started), "state_source": "none", "list_saved": False, "list_bytes": 0}
    if ending:
        return_results(CommandResults(readable_output="Guardian stopped this session: {} ({} times in a row, {} in all). It ends with status error.".format(
            GUARDIAN_TURN_UNREAD_REASON, count, total)))
    else:
        return_results(CommandResults(readable_output="Guardian could not read the session state ({} of {} tries in a row, {} of {} in all); this pass did nothing.".format(
            count, GUARDIAN_TURN_READ_FAILURE_LIMIT, total, GUARDIAN_TURN_READ_FAILURE_TOTAL_LIMIT)))
    if ending:
        guardian_turn_write_run_status("error")
    _GUARDIAN_TURN_TICK_WRITE("Step", step)
    loop = dict(context_loop) if isinstance(context_loop, dict) else None
    if ending:
        loop = loop or {"tick": 0, "run_id": str(run_id), "session_id": "no-session-" + str(run_id)}
        loop["status"] = "error"
        loop["stall_reason"] = GUARDIAN_TURN_UNREAD_REASON
    if loop is not None:
        loop["step"] = step
        _GUARDIAN_TURN_TICK_WRITE(GUARDIAN_LOOP_CONTEXT_KEY, loop)


def guardian_turn_tick_args(args):
    """The tick's arguments for this pass: the turn limit is lowered to `loop_max` minus GUARDIAN_TURN_LOOP_MAX_MARGIN (a playbook that
    does not say gets GUARDIAN_TURN_DEFAULT_LOOP_MAX), whatever `max_ticks` and `MAX_TICKS` say. The tick only ever lowers its
    limit, so this can never raise one."""
    arguments = dict(args)
    cap = max(guardian_turn_positive_int(arguments.get("loop_max"), GUARDIAN_TURN_DEFAULT_LOOP_MAX) - GUARDIAN_TURN_LOOP_MAX_MARGIN, 1)
    if guardian_turn_positive_int(arguments.get("max_ticks"), cap + 1) > cap:
        arguments["max_ticks"] = str(cap)
    return arguments


def guardian_turn_end_in_error(text, reason, turns_run, started, run_id):
    """End the session in status error before a model turn runs: the guard found the turn started twice and never finished
    (`turn_killed`), or the session used its passes (`pass_limit`). The state it had is kept with the reason; one line says what happened."""
    import time as _time
    seen = _GUARDIAN_TURN_SEEN
    state = guardian_turn_trip_state(text)
    guardian_tick_flush_history(state)
    seen["staged"] = state
    seen["stored"], seen["store_bytes"] = guardian_turn_commit(state, heartbeat=guardian_turn_now_iso())  # a pass like any other: it moves the heartbeat
    seen["persisted"] = True
    fields = {"run_id": run_id, "status": "error", "turns_run": turns_run, "continue": False, "reason": reason,
              "elapsed_seconds": int(_time.time() - started), "state_source": seen["source"], "list_saved": seen["stored"], "list_bytes": 0}
    if not seen["superseded"]:
        return_results(CommandResults(readable_output=text))
    guardian_turn_finish(fields)


def guardian_turn_step_fields(outcome, started, clock, run_id):
    """The Guardian.Step fields GuardianReasoningStep writes, for one turn: ``continue`` is true when the turn wants
    another one (the tick's ``reschedule``), ``turns_run`` is always 1. The status is the loop status after this turn: from
    the outcome's own state when the turn built one, else the state the turn started with (a refused or failed turn leaves
    it unchanged). ``state_source`` (context or list) and ``list_saved`` say where the turn's state came from and whether the
    List copy was written."""
    loop_state = outcome.get("loop_state") if isinstance(outcome, dict) else None
    status = loop_state.get("status") if isinstance(loop_state, dict) else None
    if not status:
        stored = guardian_ctx_read(GUARDIAN_LOOP_CONTEXT_KEY)
        status = stored.get("status") if isinstance(stored, dict) else None
    again = bool(outcome.get("reschedule")) if isinstance(outcome, dict) else False
    waiting = _guardian_loopstate_waiting(loop_state) if again else None
    if again:
        status = status or "running"
        reason = "waiting" if waiting else "turns_done"
    else:
        status = status or "unknown"
        reason = "session_ended" if status in GUARDIAN_TURN_FINAL_STATUSES else "no_reschedule"
    fields = {
        "run_id": run_id,
        "status": status,
        "turns_run": 1,
        "continue": again,
        "reason": reason,
        "elapsed_seconds": int(clock() - started),
        "state_source": _GUARDIAN_TURN_SEEN["source"],
        "list_saved": _GUARDIAN_TURN_SEEN["stored"],
        "list_bytes": _GUARDIAN_TURN_SEEN["store_bytes"],
    }
    if waiting:
        fields["waiting"] = waiting["kind"]
    return fields


def guardian_turn_step_results(fields):
    """The War Room line for the turn. It carries no context output: any context write after the state's own would take its place."""
    return CommandResults(
        readable_output="Guardian step: {turns_run} turn(s) run in {elapsed_seconds} s, session {status}, "
                        "run again: {cont} ({reason}). State from the {state_source} copy; List copy saved: {list_saved} "
                        "({list_bytes} bytes).".format(cont=str(fields["continue"]).lower(), **fields))


def main():
    import time

    started = time.time()
    run_id = guardian_turn_incident_id()
    action = str(demisto.args().get("session_action") or "").strip().lower()
    if action == "ping":
        return_results(CommandResults(readable_output="GuardianReasoningTurn is loaded and runs."))
        return
    if action in ("begin", "reset"):
        return_results(CommandResults(readable_output=guardian_turn_begin(demisto.args(), run_id)))
        return
    if action == "check":
        guardian_turn_check(run_id)
        return
    if action == "publish":
        _GUARDIAN_TICK_RUN_STATUS["written"] = None
        text, ok, published = guardian_turn_publish(run_id)
        if isinstance(published, dict) and published.get("status") in GUARDIAN_TURN_FINAL_STATUSES:
            guardian_turn_write_run_status(published["status"])
        return_results(CommandResults(readable_output=text))
        line = guardian_turn_ended_line(published)
        if line:
            return_results(CommandResults(readable_output=line))
        if not ok:
            return_error(text)
        return
    restore = guardian_turn_install()
    seen = _GUARDIAN_TURN_SEEN
    if seen["read_failed"]:
        restore()
        guardian_turn_read_failed(started, run_id)
        return
    verdict = guardian_turn_guard() if GUARDIAN_TURN_USE_STORE else {"trip": None, "attempt": 1}
    if verdict["trip"]:
        restore()
        guardian_turn_end_in_error(verdict["trip"], "turn_killed", 0, started, run_id)
        return
    limit = seen["header"].get("pass_limit")
    if isinstance(limit, int) and not isinstance(limit, bool) and seen["passes"] > limit:
        restore()
        guardian_turn_end_in_error("Guardian stopped this session: it used its {} passes without finishing.".format(limit),
                                   "pass_limit", 0, started, run_id)
        return
    if GUARDIAN_TURN_USE_STORE:
        guardian_turn_mark(verdict["attempt"])
    if seen["superseded"]:
        restore()
        guardian_turn_finish({"run_id": run_id, "status": "unknown", "turns_run": 0, "continue": False, "reason": "superseded",
                              "elapsed_seconds": int(time.time() - started), "state_source": seen["source"], "list_saved": False, "list_bytes": 0})
        return
    try:
        outcome = guardian_reasoning_tick_run(guardian_turn_tick_args(demisto.args()))
    except Exception as ex:  # belt-and-suspenders -- guardian_reasoning_tick_run itself should never raise
        restore()
        fields = {"run_id": run_id, "status": "error", "turns_run": 1, "continue": False, "reason": "tick_error",
                  "elapsed_seconds": int(time.time() - started), "state_source": seen["source"],
                  "list_saved": seen["stored"], "list_bytes": seen["store_bytes"]}
        if not seen["superseded"]:
            return_results(guardian_turn_step_results(fields))
        guardian_turn_finish(fields, guardian_scrub_secrets(str(ex))[:200])
        if not seen["superseded"]:
            return_error("GuardianReasoningTurn failed unexpectedly: {}".format(ex))
        return
    restore()

    unsaved = False
    if seen["save_failed"] and not seen["superseded"] and not outcome.get("superseded"):
        # the state of this pass could not be written to the List: the next pass would start from the same turn again and never get
        # further, so the session ends here, in the context copy
        unsaved = True
        failed_state = json.loads(json.dumps(seen["staged"] or {}, default=str))
        failed_state.update({"status": "error", "stall_reason": GUARDIAN_TURN_UNSAVED_REASON})
        seen["staged"] = failed_state
        outcome = dict(outcome, reschedule=False, loop_state=failed_state)
        return_results(CommandResults(readable_output="Guardian stopped this session: {}. It ends with status error.".format(GUARDIAN_TURN_UNSAVED_REASON)))
    if outcome.get("superseded"):
        seen["superseded"] = True
    # No ScheduledCommand here: the caller (a sub-playbook loop) decides whether another turn follows, from
    # Guardian.Loop.step.continue and Guardian.Loop.status.
    if not seen["superseded"] and not outcome["reschedule"] and outcome.get("report_job_guard", True):
        # The session just concluded. Report to GuardianJobGuard when this was a Job-spawned run -- keyed off
        # outcome["loop_state"] (this execution's own return value), never a fresh demisto.context() read.
        job_name = guardian_tick_resolve_job_name()
        if job_name:
            loop_status = (outcome.get("loop_state") or {}).get("status")
            guardian_tick_report_job_guard(job_name, loop_status)

    # Entries first, context last. The narration carries no context output (the tick's concluding Guardian.Loop outputs are inside the
    # state written below).
    step = guardian_turn_step_fields(outcome, started, time.time, run_id)
    if unsaved:
        step["reason"] = "state_not_saved"
    failed_reads_so_far = guardian_turn_read_failure_counts()[1]
    if failed_reads_so_far:
        step["read_failures_total"] = failed_reads_so_far  # the total belongs to the session: a pass that read carries it forward
    if not seen["superseded"]:
        if outcome["narration"]:
            return_results(CommandResults(readable_output=outcome["narration"]))
        return_results(guardian_turn_step_results(step))
    guardian_turn_finish(step, outcome["narration"])


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
