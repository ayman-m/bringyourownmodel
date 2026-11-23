## GuardianStop

`!guardian-stop [reason=...]` stops the Guardian session on this incident. It is an operator command: it is not on the agent's allowlist or policy and is listed in the code-level operator-only sets of `GuardianToolBridge` and `GuardianToolCatalogBuilder`.

### What it does

1. Reads the session on the incident: the List `guardian_loopstate_<incident id>` when the playbook loop owns the session, else the context copy `Guardian.Loop`. A session that has already ended (done, stopped, error) is left as it is: the command says so and writes nothing. With no session it returns an error.
2. Appends a `stop` event to `Guardian.Inbox` (the entry the command returns does it). The session applies the event at its next pass: it ends with status `stopped` and the reason, an approval that is still pending is expired, and a stop that reaches the inbox while a pass works is found by that pass just before it saves.
   A session that is parked on a wait for an approval or an answer is woken first: the command completes its wait task (`guardian_wait_complete`, which acts only on a running loop session that waits), so that the next pass reads the event.
3. When the session's heartbeat is missing or older than `stalled_run_minutes` in `guardian_settings` (15 by default), no pass can be running and nothing would ever apply the event, so the command writes the final state itself: status `stopped`, `stall_reason` "stopped by an analyst: <reason>; no pass was running", a `pending` approval expired (an approval that is already approved, denied or expired is not touched), the question to the analyst dropped and every event in the incident's inbox (the stop event included) marked as applied, so that a message sent while the session was dead does not re-open it. The List is written behind the token its header holds, so a session that was begun again meanwhile is not overwritten, and then the context copy. `guardianrunstatus` becomes `stopped` when issue fields are enabled.
   An approval of the session that is still `pending` is expired. One that a person approved but that was never run is marked as not run: the approver stays in `resolved_by`, and the `stall_reason` names the approval and the approver. A consumed approval is never touched.
4. Otherwise a pass may be in flight and the command says the session stops at the end of it.

### Who is named, and the audit row

The stop event's `by`, and the name in the `stall_reason` ("stopped by <name>: <reason>"), are the name of the user who ran the command when the platform gives it in the script's calling context (`User.username`, else `User.name`: the keys that name the person; the entry that started the run is not used, because for a stop run by a playbook or an automation it would name the wrong user); otherwise they are empty and the text says "an analyst". Every stop that does something (a wake, a stop left to the live pass, or a final state written by the command) is also recorded as an audit row (`GuardianAuditWrite`: action `guardian-stop`, the incident, the reason, what it did). A stop that finds the session already ended writes nothing. If the row cannot be written the answer says so and the stop still stands.

### Script Data

| **Name** | **Description** |
| --- | --- |
| Script Type | python3 |
| Tags | - |
| Cortex XSOAR Version | 6.10.0 |

### Inputs

| **Argument Name** | **Description** |
| --- | --- |
| reason | Optional reason, recorded as "stopped by an analyst: <reason>". |
| incident_id | Optional. Must be the current incident. |

### Outputs

| **Path** | **Description** | **Type** |
| --- | --- | --- |
| Guardian.Inbox.id | The id of the inbox event that carries the stop. | String |
| Guardian.Inbox.time | When the event was made (ISO-8601 UTC). | String |
| Guardian.Inbox.kind | Always stop. | String |
| Guardian.Inbox.text | The reason given with the stop, if any. | String |
