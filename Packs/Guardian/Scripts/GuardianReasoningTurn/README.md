## GuardianReasoningTurn

One model turn of the Guardian reasoning session, with no scheduled follow-up: the loop driver. A playbook loop starts each turn, where `GuardianReasoningTick` schedules its own next one. The loop is repeated until the session has ended; it never needs a scheduled command to work.

The script is generated. Everything before its `main()` is the code of `GuardianReasoningTick`, unchanged; `main()` is `scripts/guardian_turn_tail.py`. Do not edit `GuardianReasoningTurn.py` or `GuardianReasoningTurn.yml` by hand: change the tick or the tail and run `python3 scripts/generate_turn.py` (`--check` reports files that are out of date; the unit tests and the release build run it).

### The session state: the List owns it

The state is kept in a List of its own per incident, `guardian_loopstate_<incident id>`. The List is the source of truth; `Guardian.Loop` in the incident context is a copy that a pass writes last. The List value is a small header and the state (compressed, so that the platform has no `${...}` text to substitute). The header says who owns the session and how far it has come:

| Header key | Meaning |
|---|---|
| `token` | the run of the session that owns the List; `session_action=begin` makes a new one |
| `driver` | `loop` |
| `begun_at`, `heartbeat`, `saved_at` | when the session began, when the last pass started, when the value was written |
| `status`, `session_id`, `tick` | copied from the state |
| `passes`, `pass_limit` | how many passes the session has used, and how many it may use (its turn limit plus 20) |
| `waiting` | what the session waits for: `{kind: approval, approval_id, since_epoch, deadline_epoch}` or `{kind: analyst, since_epoch, deadline_epoch}` |
| `inflight` | the mark of a turn that has started and not finished (see below) |

A pass reads the List first and, when the header has a token, starts from the state it holds and never from `Guardian.Loop`: a session whose context copy was deleted is still resumed, and a session that has been begun and has no state yet is a new one. A List with no token belongs to a session that an older version began: the state is chosen between the two copies as before, and the pass gives the session a token.

Every write of a pass to the List is fenced: the pass re-reads the header and writes only when the token is still its own. A pass that finds another token (the playbook was run again, or the session was begun again, while it worked) is superseded: it writes nothing more, not even the context copy, posts one line and reports `continue` false. **Known limit:** a pass that is superseded keeps the tool calls it made, the ledger rows it wrote and the incident field writes it made before its save; only its state (the List copy and `Guardian.Loop`) is discarded. The read and the write are two calls, so a write that lands between them is not caught; the window is a few hundred milliseconds. A header that cannot be read is not written over.

A pass whose save to the List fails (and was not superseded) ends the session: `Guardian.Loop` gets status `error` with the reason "the session state could not be saved", `step.continue` false and `step.reason` `state_not_saved`, because every later pass would start from the same turn and never get further. A pass that cannot READ the List (as opposed to finding none) knows nothing, so it does nothing and reports `continue` true with `step.reason` `state_unreadable`; the failures in a row are counted in `step.read_failures` (in `Guardian.Step` and in `Guardian.Loop.step`), a pass that reads resets the count, and the third in a row ends the session with the reason "the session state could not be read". The save is checked against the token and tried up to three times (pausing 2 and 4 seconds) before it counts as failed; a try that finds another token is superseded at once and not retried. The failed-read passes of a session are also counted in all (`step.read_failures_total`, carried forward by the passes that did read): the tenth ends the session like the third in a row. A failed read is never taken for a newer owner. `publish` retries an unreadable List within its three attempts and then returns a normal entry that says so, leaving `Guardian.Loop` as it is; it does not publish a List state over a context copy that already says `error` for the same session.

### What one run does

1. `session_action` empty runs a model turn. It reads the state, marks the turn as started in the List (with the heartbeat and the pass count), makes one model turn exactly as the tick does (kill switch, inbox, waits, model call, tool calls through `GuardianToolBridge`, cost, compaction), and saves the new state in the List.
2. It posts its entries, then writes `Guardian.Step` and, last, `Guardian.Loop` with the same fields inside it as `step`. A loop reads `Guardian.Loop.step.continue`. When the turn ended because the session waits for an approval or an answer, `step.reason` is `waiting` and `step.waiting` says for what.

If the same turn is found started and unfinished twice (the script was stopped at its time limit), the session ends with status `error` and one War Room line names the turn. A session that has used more passes than its limit ends the same way without a turn ("used its N passes without finishing"). The turn limit of a session is lowered to `loop_max` minus 50, and the tick makes the session conclude one pass before its pass limit, so that the session ends before the playbook's loop reaches its `max` (a loop that does ends the playbook as failed).

### Arguments

The arguments of `GuardianReasoningTick` (without `chain_token`), with `prompt` optional (needed on the first turn of a session only), and:

| Argument | Meaning |
|---|---|
| `session_action` | `begin` starts a session; `reset` is the same. `check` writes `Guardian.Wait`. `publish` ends it. `ping` only proves that the script loads. Empty runs a model turn. |
| `driver` | With `begin`: `loop` or `scheduled`. Empty: `session_driver` in `guardian_settings`, else `loop`. |
| `resume` | With `begin`, two kinds. `true` (what `GuardianAgentLoop` passes): a running session continues, nothing stored begins a new session, and a session that has ended (done, stopped or error) is re-opened only when the inbox holds a `chat` message with text that it has not applied yet (and otherwise left as it is). `only` (what `Guardian Resume Session` passes): a running session continues, a stopped or errored one is re-opened without a message, a done one only for an unapplied chat message; with nothing stored, or a done session and no message, nothing starts and `Guardian.Session` says `ok: "false"` with the reason ("there is no session to continue on this incident", "the session has finished; send a chat message first to continue it"). A reopened session keeps its turn count, its question and forced-conclusion fields are cleared, `pending` is kept and its pass count starts again. The reason of its earlier end is cleared from `stall_reason` and kept as `reopened_from` (`status`, `reason`, `at`). A `stop`, `compact` or `wake` event never re-opens anything. |
| `loop_max` | The `max` of the playbook's loop (default 100, what a playbook from before this argument gets). |

`begin` writes `guardianrunstatus` (`queued`, or the final status of a resumed session that stays ended) and `guardianheartbeat`; the tick writes them as the status changes, and the pass ends that the tick did not see (an error, a trip, the pass limit) and `publish` write the final status. `begin` never fails the task. A session that cannot start writes `Guardian.Session {ok: "false", driver, reason}` and one line; on success `Guardian.Session {ok: "true", driver, begun_at, resume}`. `ok` is the text "true" or "false", never a boolean, so that a playbook condition compares it with a string operator. For the loop driver it writes a new token into the List (no state, or the old state re-opened when resuming) and, last, the context copy. For the scheduled driver it writes only `Guardian.Session` (and, when resuming, a stopped or errored `Guardian.Loop` made running again).

`check` answers whether the wait the turn ended on is still on: `Guardian.Wait {resolved: yes|no, kind, why}`. It says `no` only for a session that is owned, running and waiting, before its deadline, with the approval still pending in the ledger and nothing in the inbox that needs the session to run (a `stop`, a `wake`, a chat message for a question). Anything else, and any failure, says `yes`: a parked session must never hang. When it says `no` (the pass is about to park) it schedules ONE `!guardian-wake` (see `GuardianWake`) for the minute after the wait's deadline, unless the record header already holds a `wake` for this very wait: `Guardian.Wait.wake` is `scheduled`, or `not scheduled: <why>` with one line in the War Room, and the hourly sweep then ends the wait as before. The header's `wake` ({wait, at, entry}) lives as long as its wait. The wait is named `approval:<approval id>` or `analyst:<since_epoch>`; the cron minute is the UTC minute of the deadline plus 60 seconds.

`publish` ends the session. With the loop driver a state that is not final becomes `error` ("the loop ended while the session was running"), the List copy is written into `Guardian.Loop` and read back (up to three attempts), the List keeps a stub with the header, and a session that did not end `done` gets one line that says how it ended. With `Guardian.Session.driver` `scheduled` there is no List: a state that is not final becomes `error` ("the scheduled chain ended before the session finished").

### Outputs

`Guardian.Step` (`status`, `continue`, `reason`, `waiting`, `turns_run`, `elapsed_seconds`, `state_source`, `list_saved`, `list_bytes`), `Guardian.Loop` (whose `step` field holds the same values), `Guardian.Session` and `Guardian.Wait`.

### Limits

The script's time limit is 600 seconds: the model call and every tool call of one turn must finish inside it. The loop driver never waits inside a pass: a session that waits for an approval or an answer returns with `step.reason` `waiting` and the playbook parks it.
