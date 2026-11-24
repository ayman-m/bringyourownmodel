## GuardianWake

`!guardian-wake wait=<wait id> deadline=<epoch> minute=<M>` ends the wait of a session that is parked on a manual task, at the wait's deadline. You do not run it by hand: the reasoning script schedules it, once per wait, when a pass is about to park (`GuardianReasoningTurn` with `session_action=check`). It is an operator command: it is not on the agent's allowlist or policy and is in the code-level operator-only sets of `GuardianToolBridge` and `GuardianToolCatalogBuilder`.

### What it does

It reads the record header and the state of the incident it runs in and does one of four things.

- The session is not owned by a loop, not running, not waiting, or waits for another wait than the one named: it returns nothing at all (no entry).
- The wait is the one named and its deadline has come (the time is at least the deadline minus 5 seconds): it completes the wait task (up to three attempts). When it did, it says "Guardian: the wait ended at its deadline; the session continues." When it did not, it says nothing: the pass that is running, or the hourly housekeeping sweep, deals with it. The pass that runs next finds the deadline passed and does what it always did (an approval counts as denied, a question is given up).
- The wait is the one named and the deadline is more than 5 seconds away (a wait longer than an hour, or a server whose cron runs on a local time with an offset): it schedules itself once more and returns nothing. The offset of the server's schedule clock is `(minute - the UTC minute it really ran at) mod 60`, taken as 0 within two minutes of 0, and the next `cron` minute is the UTC minute of (deadline + 60 seconds) plus that offset, mod 60.
- It never raises and never returns an error entry: a failure is logged and the run ends with nothing.

The hourly sweep (`GuardianHousekeeping`) stays as the backstop: it still wakes a wait that is over, and a wait whose wake-up could not be scheduled is left to it.

### Script Data

| **Name** | **Description** |
| --- | --- |
| Script Type | python3 |
| Tags | - |
| Cortex XSOAR Version | 6.10.0 |

### Inputs

| **Argument Name** | **Description** |
| --- | --- |
| wait | `approval:<approval id>` or `analyst:<since_epoch>`. |
| deadline | The deadline of the wait, in seconds since the epoch. |
| minute | The minute of the hour this run was scheduled for. |

### Outputs

There is no context output. The run returns one line when it ended a wait, and nothing otherwise.
