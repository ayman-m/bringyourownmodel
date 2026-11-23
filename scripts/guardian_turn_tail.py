# The part of GuardianReasoningTurn that is not the tick's: scripts/generate_turn.py appends it to the code of
# GuardianReasoningTick that comes before the tick's main(), and the names used here come from that code. It is not run on its own.
GUARDIAN_TURN_FINAL_STATUSES = ("done", "stopped", "error")

import base64
import zlib

#: Where the session state lives. On a live server, once a War Room note that holds an indicator (an IP address, a 32-hex string)
#: has been posted during a run, only the LAST context write of that run is applied and the earlier ones are dropped. Guardian
#: flags its own notes so that no indicator is extracted from them, but a tool or a note written by someone else can still
#: do it. So this script keeps the state in a List of its own, one per incident (the primary copy), and writes the Guardian.Loop
#: copy in the incident context as the very last thing it does.
GUARDIAN_TURN_STORE_PREFIX = "guardian_loopstate_"
GUARDIAN_TURN_STORE_VERSION = 1
GUARDIAN_TURN_USE_STORE = True
GUARDIAN_TURN_NOT_FOUND_HINT = "item not found"
GUARDIAN_TURN_MAX_ATTEMPTS = 2
GUARDIAN_TURN_PUBLISH_ATTEMPTS = 3
GUARDIAN_TURN_PUBLISH_PAUSE_SECONDS = 5
#: The tick's own functions, captured before this script re-points the names.
_GUARDIAN_TURN_TICK_READ = guardian_ctx_read
_GUARDIAN_TURN_TICK_WRITE = guardian_ctx_write
_GUARDIAN_TURN_TICK_READ_FRESH = guardian_tick_read_context_fresh
_GUARDIAN_TURN_TICK_MERGE = guardian_tick_merge_late_pending_input
#: `loop`/`armed`: the committed Guardian.Loop seen by the late-chat merge's fresh read just before the persist, consumed by the
#: write. `override`: the state a read of Guardian.Loop returns instead of the context copy (the List copy when it is newer).
#: `staged`: the state of the last persist, written to the context at the end. `source`: where the turn's state came from.
_GUARDIAN_TURN_SEEN = {"loop": None, "armed": False, "override": None, "staged": None, "source": "none", "stored": None, "store_bytes": 0,
                       "record": None, "start_state": None, "marked": False, "persisted": False, "trip": None}


def guardian_turn_store_name(incident_id):
    return "{}{}".format(GUARDIAN_TURN_STORE_PREFIX, incident_id)


def guardian_turn_store_pack(state, inflight=None):
    """The List value for ``state``: a small JSON record with what is needed to compare copies, and the state itself as
    zlib-compressed base64. Base64 because the platform substitutes `${...}` in every string argument of a command and a
    transcript or a tool result may hold that text; compressed because the state reaches 270 KB and more."""
    import time as _time
    record = {"v": GUARDIAN_TURN_STORE_VERSION, "saved_at": _time.strftime("%Y-%m-%dT%H:%M:%SZ", _time.gmtime())}
    if isinstance(state, dict):
        raw = json.dumps(state, default=str, separators=(",", ":")).encode("utf-8")
        record.update({"enc": "zlib-b64", "session_id": state.get("session_id"), "tick": state.get("tick"), "status": state.get("status"),
                       "json_bytes": len(raw), "state": base64.b64encode(zlib.compress(raw, 6)).decode("ascii")})
    if inflight:
        record["inflight"] = inflight
    return json.dumps(record, separators=(",", ":"))


def guardian_turn_store_stub(state):
    """What is left in the List when a session has ended and been published: no transcript, only what says how it ended."""
    import time as _time
    state = state if isinstance(state, dict) else {}
    return json.dumps({"v": GUARDIAN_TURN_STORE_VERSION, "stub": True, "session_id": state.get("session_id"), "tick": state.get("tick"),
                       "status": state.get("status"), "saved_at": _time.strftime("%Y-%m-%dT%H:%M:%SZ", _time.gmtime())}, separators=(",", ":"))


def guardian_turn_store_unpack(text):
    """The state dict held by a List value, or ``None`` (empty, reset, other version, damaged)."""
    try:
        record = json.loads(text) if isinstance(text, str) else text
        if not isinstance(record, dict) or record.get("v") != GUARDIAN_TURN_STORE_VERSION or not record.get("state"):
            return None
        state = json.loads(zlib.decompress(base64.b64decode(record["state"])).decode("utf-8"))
        return state if isinstance(state, dict) else None
    except Exception:
        return None


def guardian_turn_store_read_record(incident_id):
    """``(record, state)`` of this incident's List: the small JSON record (or ``None``) and the state it holds (or ``None``). One
    `getList`; a List that does not exist is not an error."""
    result = guardian_execute("getList", {"listName": guardian_turn_store_name(incident_id)})
    if not result["ok"]:
        if GUARDIAN_TURN_NOT_FOUND_HINT not in (result["error"] or "").lower():
            demisto.error("GuardianReasoningTurn: reading {} failed: {}".format(guardian_turn_store_name(incident_id), result["error"]))
        return None, None
    text = guardian_tick_last_contents(result["data"])
    try:
        record = json.loads(text) if isinstance(text, str) else text
    except Exception:
        record = None
    return (record if isinstance(record, dict) else None), guardian_turn_store_unpack(text)


def guardian_turn_store_read(incident_id):
    """The stored state of this incident's session, or ``None``."""
    return guardian_turn_store_read_record(incident_id)[1]


def guardian_turn_store_write(incident_id, value):
    """Save ``value`` text in the incident's List, creating it on the first write (`setList` only updates; `createList` makes it,
    the way GuardianMemory does). True when saved."""
    name = guardian_turn_store_name(incident_id)
    result = guardian_execute("setList", {"listName": name, "listData": value})
    if not result["ok"] and GUARDIAN_TURN_NOT_FOUND_HINT in (result["error"] or "").lower():
        result = guardian_execute("createList", {"listName": name, "listData": value})
    if not result["ok"]:
        demisto.error("GuardianReasoningTurn: saving {} failed: {}".format(name, result["error"]))
    return bool(result["ok"])


def guardian_turn_store_reset(incident_id):
    """Empty the incident's List (a new session starts). A List that does not exist needs nothing. True when nothing is left to resume."""
    result = guardian_execute("setList", {"listName": guardian_turn_store_name(incident_id), "listData": "{}"})
    if result["ok"]:
        return True
    return GUARDIAN_TURN_NOT_FOUND_HINT in (result["error"] or "").lower()


def guardian_turn_number(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else -1


def guardian_turn_choose(context_loop, stored):
    """The state this turn starts from: the List copy when the context copy is the same session and the List copy is at least as
    new (by turn count); otherwise the context copy (``None`` for it: a session that has not started, which the List never
    resumes). A context copy that says `stopped` always wins: it is how an analyst stops a session."""
    if not isinstance(context_loop, dict) or not isinstance(stored, dict):
        return None
    if context_loop.get("status") == "stopped" or stored.get("session_id") != context_loop.get("session_id"):
        return None
    return stored if guardian_turn_number(stored.get("tick")) >= guardian_turn_number(context_loop.get("tick")) else None


def guardian_turn_read(key, default=None):
    """The tick's `guardian_ctx_read`, re-pointed: reads of Guardian.Loop (whole or a sub-path) see the List copy when it was chosen."""
    override = _GUARDIAN_TURN_SEEN["override"]
    head = str(key).split(".")[0]
    if override is None or head != GUARDIAN_LOOP_CONTEXT_KEY:
        return _GUARDIAN_TURN_TICK_READ(key, default)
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
    fresh = _GUARDIAN_TURN_TICK_READ_FRESH((demisto.incident() or {}).get("id"))
    if not fresh["ok"]:
        demisto.error("GuardianReasoningTurn: committed Guardian.Loop read failed, the stop check is skipped: {}".format(fresh["error"]))
        return None
    loop = demisto.get(fresh["data"], "{}.{}".format(GUARDIAN_CONTEXT_NAMESPACE, GUARDIAN_LOOP_CONTEXT_KEY), {})
    return loop if isinstance(loop, dict) else {}


def guardian_turn_write(key, value):
    """The tick's `guardian_ctx_write`, re-pointed. The whole-state write of `Guardian.Loop` is NOT written to the context here:
    the state goes to the List now and is kept (staged) for the context write that ends the script. If the committed status is
    `stopped` the stop wins: the state is saved with that status."""
    if str(key) != GUARDIAN_LOOP_CONTEXT_KEY or not isinstance(value, dict) or not GUARDIAN_TURN_USE_STORE:
        return _GUARDIAN_TURN_TICK_WRITE(key, value)
    committed = guardian_turn_committed_loop()
    if isinstance(committed, dict) and committed.get("status") == "stopped":
        value["status"] = "stopped"
        if committed.get("stall_reason"):
            value["stall_reason"] = committed["stall_reason"]
    packed = guardian_turn_store_pack(value)
    _GUARDIAN_TURN_SEEN["stored"] = guardian_turn_store_write((demisto.incident() or {}).get("id"), packed)
    _GUARDIAN_TURN_SEEN["persisted"] = True
    _GUARDIAN_TURN_SEEN["store_bytes"] = len(packed)
    _GUARDIAN_TURN_SEEN["staged"] = json.loads(json.dumps(value, default=str))
    return {"status": True, "via": "staged"}


def guardian_turn_install():
    """Choose the starting state, re-point the four names the tick looks up when it runs, and return the function that puts them
    back. The List is read only when the context holds a session (a first turn has nothing to resume)."""
    seen = _GUARDIAN_TURN_SEEN
    seen.update({"loop": None, "armed": False, "override": None, "staged": None, "source": "none", "stored": None, "store_bytes": 0,
                 "record": None, "start_state": None, "marked": False, "persisted": False, "trip": None})
    context_loop = _GUARDIAN_TURN_TICK_READ(GUARDIAN_LOOP_CONTEXT_KEY)
    record, stored = (None, None)
    if GUARDIAN_TURN_USE_STORE:
        record, stored = guardian_turn_store_read_record((demisto.incident() or {}).get("id"))
    seen["record"] = record
    seen["start_state"] = context_loop if isinstance(context_loop, dict) else None
    if isinstance(context_loop, dict):
        seen["source"] = "context"
        chosen = guardian_turn_choose(context_loop, stored)
        if chosen is not None:
            seen["override"] = chosen
            seen["start_state"] = chosen
            if guardian_turn_number(chosen.get("tick")) > guardian_turn_number(context_loop.get("tick")):
                seen["source"] = "list"
    names = {"guardian_ctx_read": guardian_turn_read, "guardian_ctx_write": guardian_turn_write,
             "guardian_tick_read_context_fresh": guardian_turn_read_fresh, "guardian_tick_merge_late_pending_input": guardian_turn_merge}
    originals = {name: globals()[name] for name in names}
    globals().update(names)

    def restore():
        globals().update(originals)

    return restore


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
    """Write the turn's start mark into the List together with the state it starts from, before the model call."""
    import time as _time
    inflight = {"turn": guardian_turn_start_key(), "attempt": attempt, "started_at": _time.strftime("%Y-%m-%dT%H:%M:%SZ", _time.gmtime())}
    packed = guardian_turn_store_pack(_GUARDIAN_TURN_SEEN["start_state"], inflight)
    _GUARDIAN_TURN_SEEN["marked"] = guardian_turn_store_write((demisto.incident() or {}).get("id"), packed)


def guardian_turn_trip_state(text):
    """The state of a session ended by the guard: the state it started from (a minimal one when there is none), status error."""
    state = _GUARDIAN_TURN_SEEN["start_state"]
    state = json.loads(json.dumps(state, default=str)) if isinstance(state, dict) else {
        "tick": 0, "run_id": str((demisto.incident() or {}).get("id")), "session_id": "guard-" + str((demisto.incident() or {}).get("id"))}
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


def guardian_turn_finish(step, note=None):
    """The end of the script, and its ONLY context writes: Guardian.Step, then Guardian.Loop LAST. Guardian.Loop carries the same
    fields under `step`, because the Step write does not survive when it is not the last one. Whatever entries the script posted
    have been posted before this. The state is the one this turn staged; a turn that persisted nothing (refused, no prompt) writes
    the state it started from, so the context copy follows the List copy.

    The step's status follows the state when the state is final, and a final status is never overwritten. A pass that ends without another turn must not leave a session that looks alive: when the state it ends with is not final
    (the turn raised, or ended without asking for another turn), the state becomes status error with a stall_reason built from
    ``note``, the List copy is written with it, and the step says error too. When there is no state at all (a first turn that
    failed before a session existed), a minimal error state is written to the context only, as the last write: the playbook
    loop's exit conditions read Guardian.Loop, so without it they would repeat the failed turn."""
    seen = _GUARDIAN_TURN_SEEN
    incident_id = (demisto.incident() or {}).get("id")
    state = seen["staged"]
    if state is None:
        state = seen["override"]
    current = state if state is not None else seen["start_state"]
    if isinstance(current, dict) and current.get("status") in GUARDIAN_TURN_FINAL_STATUSES:
        # a session that has ended keeps the status it ended with, whatever the step was told (an exception after the
        # tick saved a final state, for example)
        step["status"] = current["status"]
    elif not step.get("continue"):
        state = guardian_turn_dead_end_state(current, step, note)
        step["status"] = "error"
        if isinstance(current, dict) and GUARDIAN_TURN_USE_STORE:
            packed = guardian_turn_store_pack(state)
            step["list_saved"] = guardian_turn_store_write(incident_id, packed)
            step["list_bytes"] = len(packed)
            seen["persisted"] = True
    if seen["marked"] and not seen["persisted"]:
        # the turn ended without writing a result (refused, failed): take the start mark out, it is not unfinished
        guardian_turn_store_write(incident_id, guardian_turn_store_pack(seen["start_state"]))
    _GUARDIAN_TURN_TICK_WRITE("Step", step)
    if isinstance(state, dict):
        state["step"] = step
        _GUARDIAN_TURN_TICK_WRITE(GUARDIAN_LOOP_CONTEXT_KEY, state)


def guardian_turn_session_action(action, incident_id):
    """`session_action=reset`: a new session starts, so the List copy of an earlier one is emptied. `session_action=publish`: the
    session has ended; the List copy is written to Guardian.Loop (the only context write of this run) and read back from the
    server, again after a pause if it did not land. Returns the text to show and whether it went well."""
    import time as _time
    if action == "reset":
        ok = guardian_turn_store_reset(incident_id)
        return ("Session state in {} emptied.".format(guardian_turn_store_name(incident_id)) if ok
                else "The session state in {} could not be emptied.".format(guardian_turn_store_name(incident_id))), ok
    stored = guardian_turn_store_read(incident_id)
    if stored is None:
        return "Nothing to publish: {} holds no session state.".format(guardian_turn_store_name(incident_id)), True
    def landed():
        fresh = _GUARDIAN_TURN_TICK_READ_FRESH(incident_id)
        loop = demisto.get(fresh["data"], "{}.{}".format(GUARDIAN_CONTEXT_NAMESPACE, GUARDIAN_LOOP_CONTEXT_KEY), {}) if fresh["ok"] else {}
        return (isinstance(loop, dict) and loop.get("session_id") == stored.get("session_id")
                and guardian_turn_number(loop.get("tick")) == guardian_turn_number(stored.get("tick")) and loop.get("status") == stored.get("status"))

    for attempt in range(1, GUARDIAN_TURN_PUBLISH_ATTEMPTS + 1):
        if landed():
            stubbed = guardian_turn_store_write(incident_id, guardian_turn_store_stub(stored))
            return "Guardian.Loop in the context matches {} (status {}, turn {}); nothing to publish. The List holds a stub now: {}.".format(
                guardian_turn_store_name(incident_id), stored.get("status"), stored.get("tick"), "yes" if stubbed else "no, the stub write failed"), True
        _GUARDIAN_TURN_TICK_WRITE(GUARDIAN_LOOP_CONTEXT_KEY, stored)
        if landed():
            stubbed = guardian_turn_store_write(incident_id, guardian_turn_store_stub(stored))
            return "Published Guardian.Loop from {} (status {}, turn {}); verified in the context on attempt {}. The List holds a stub now: {}.".format(
                guardian_turn_store_name(incident_id), stored.get("status"), stored.get("tick"), attempt, "yes" if stubbed else "no, the stub write failed"), True
        _time.sleep(GUARDIAN_TURN_PUBLISH_PAUSE_SECONDS)
    return "Guardian.Loop from {} did not land in the context after {} attempts.".format(
        guardian_turn_store_name(incident_id), GUARDIAN_TURN_PUBLISH_ATTEMPTS), False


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
    if again:
        status = status or "running"
        reason = "turns_done"
    else:
        status = status or "unknown"
        reason = "session_ended" if status in GUARDIAN_TURN_FINAL_STATUSES else "no_reschedule"
    return {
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


def guardian_turn_step_results(fields):
    """The War Room line for the turn. It carries no context output: any context write after the state's own would take its place."""
    return CommandResults(
        readable_output="Guardian step: {turns_run} turn(s) run in {elapsed_seconds} s, session {status}, "
                        "run again: {cont} ({reason}). State from the {state_source} copy; List copy saved: {list_saved} "
                        "({list_bytes} bytes).".format(cont=str(fields["continue"]).lower(), **fields))


def main():
    import time

    started = time.time()
    run_id = (demisto.incident() or {}).get("id")
    action = str(demisto.args().get("session_action") or "").strip().lower()
    if action == "ping":
        return_results(CommandResults(readable_output="GuardianReasoningTurn is loaded and runs."))
        return
    if action in ("reset", "publish"):
        text, ok = guardian_turn_session_action(action, run_id)
        return_results(CommandResults(readable_output=text))
        if not ok:
            return_error(text)
        return
    restore = guardian_turn_install()
    verdict = guardian_turn_guard() if GUARDIAN_TURN_USE_STORE else {"trip": None, "attempt": 1}
    if verdict["trip"]:
        restore()
        state = guardian_turn_trip_state(verdict["trip"])
        _GUARDIAN_TURN_SEEN["staged"] = state
        _GUARDIAN_TURN_SEEN["stored"] = guardian_turn_store_write(run_id, guardian_turn_store_pack(state))
        _GUARDIAN_TURN_SEEN["persisted"] = True
        fields = {"run_id": run_id, "status": "error", "turns_run": 0, "continue": False, "reason": "turn_killed",
                  "elapsed_seconds": int(time.time() - started), "state_source": _GUARDIAN_TURN_SEEN["source"],
                  "list_saved": _GUARDIAN_TURN_SEEN["stored"], "list_bytes": 0}
        return_results(CommandResults(readable_output=verdict["trip"]))
        guardian_turn_finish(fields)
        return
    if GUARDIAN_TURN_USE_STORE:
        guardian_turn_mark(verdict["attempt"])
    try:
        outcome = guardian_reasoning_tick_run(demisto.args())
    except Exception as ex:  # belt-and-suspenders -- guardian_reasoning_tick_run itself should never raise
        restore()
        fields = {"run_id": run_id, "status": "error", "turns_run": 1, "continue": False, "reason": "tick_error",
                  "elapsed_seconds": int(time.time() - started), "state_source": _GUARDIAN_TURN_SEEN["source"],
                  "list_saved": _GUARDIAN_TURN_SEEN["stored"], "list_bytes": _GUARDIAN_TURN_SEEN["store_bytes"]}
        return_results(guardian_turn_step_results(fields))
        guardian_turn_finish(fields, guardian_scrub_secrets(str(ex))[:200])
        return_error("GuardianReasoningTurn failed unexpectedly: {}".format(ex))
        return
    restore()

    # No ScheduledCommand here: the caller (a sub-playbook loop) decides whether another turn follows, from
    # Guardian.Loop.step.continue and Guardian.Loop.status.
    if not outcome["reschedule"] and outcome.get("report_job_guard", True):
        # The session just concluded. Report to GuardianJobGuard when this was a Job-spawned run -- keyed off
        # outcome["loop_state"] (this execution's own return value), never a fresh demisto.context() read.
        job_name = guardian_tick_resolve_job_name()
        if job_name:
            loop_status = (outcome.get("loop_state") or {}).get("status")
            guardian_tick_report_job_guard(job_name, loop_status)

    # Entries first, context last. The narration carries no context output (the tick's concluding Guardian.Loop outputs are inside the
    # state written below).
    step = guardian_turn_step_fields(outcome, started, time.time, run_id)
    return_results(CommandResults(readable_output=outcome["narration"]))
    return_results(guardian_turn_step_results(step))
    guardian_turn_finish(step, outcome["narration"])


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
