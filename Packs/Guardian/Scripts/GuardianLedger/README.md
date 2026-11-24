## GuardianLedger

`!guardian-ledger` shows the tool-call ledger of this incident's Guardian session as markdown in the War Room. Use it where the incident type has no layout, so that the Guardian tab is not there: the Cortex platform has no layouts, and not every XSOAR customer attaches them.

### What it does

It runs `GuardianLayoutToolLedger` with `format=markdown` and returns that text, so the command and the section of the Guardian tab show the same thing, held to 30,000 bytes (the most recent calls are kept, and the last line says how many are not shown). It reads the current incident only, and it writes nothing: no List, no context, no incident field. There is nothing to show before the session's first tool call: the answer says so.

It is an operator command: it is not on the agent's allowlist or policy, and it is in the code-level operator-only sets of `GuardianToolBridge` and `GuardianToolCatalogBuilder`.

### Script Data

| **Name** | **Description** |
| --- | --- |
| Script Type | python3 |
| Tags | - |
| Cortex XSOAR Version | 6.10.0 |

### Inputs

There are no arguments.

### Outputs

There is no context output: the command returns its text.
