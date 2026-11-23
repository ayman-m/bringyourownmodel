## GuardianReasoningTurn

One model turn of the Guardian reasoning session, with no scheduled follow-up. It is for a server where the scheduled command that `GuardianReasoningTick` uses to start its next turn does not work: a playbook loop starts each turn instead (`Guardian Session (no scheduling)`).

The script is generated. Everything before its `main()` is the code of `GuardianReasoningTick`, unchanged; `main()` is `scripts/guardian_turn_tail.py`. Do not edit `GuardianReasoningTurn.py` or `GuardianReasoningTurn.yml` by hand: change the tick or the tail and run `python3 scripts/generate_turn.py` (`--check` reports files that are out of date; the unit tests and the release build run it).

### What one run does

1. Reads the session state. It is kept in a List of its own per incident, `guardian_loopstate_<incident id>`, and in `Guardian.Loop` in the incident context. The List copy is used when it belongs to the same session and is at least as new. A context copy with status `stopped` always wins, which is how an analyst stops a session.
2. Marks the turn as started in the List, makes one model turn exactly as the tick does (kill switch, model call, tool calls through `GuardianToolBridge`, cost, compaction), and saves the new state in the List.
3. Posts its entries, then writes `Guardian.Step` and, last, `Guardian.Loop` with the same fields inside it as `step`. A loop reads `Guardian.Loop.step.continue`.

It never schedules anything. If the same turn is found started and unfinished twice (the script was stopped at its time limit), the session ends with status `error` and one War Room line names the turn.

### Arguments

The arguments of `GuardianReasoningTick`, with `prompt` optional (needed on the first turn of a session only), and:

| Argument | Meaning |
|---|---|
| `session_action` | `reset`: empty the List copy (the first task of a new session). `publish`: write the List copy into `Guardian.Loop` and read it back, up to three attempts (the last task after the loop). `ping`: only prove that the script loads. Empty runs a model turn. |

### Outputs

`Guardian.Step` (`status`, `continue`, `reason`, `turns_run`, `elapsed_seconds`, `state_source`, `list_saved`, `list_bytes`) and `Guardian.Loop`, whose `step` field holds the same values.

### Limits

The script's time limit is 600 seconds: the model call and every tool call of one turn must finish inside it. Approvals, questions to the analyst and chat during a run are not validated in this mode.
