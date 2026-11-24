## GuardianApprovals

`!guardian-approvals [all=true]` lists the pending approvals of the approvals ledger as a markdown table. Use it where the incident type has no layout, so that the approvals section of the Guardian tab is not there: without it nothing else shows the approval id that `!guardian-approve` and `!guardian-deny` need.

### What it shows

One row per pending approval, oldest first: the approval id, the incident, the command (a plan shows as `plan, N steps`), a short summary of its arguments (from the ledger's redacted copy, scrubbed again and cut to 120 characters; the exact original that an approval runs is never printed), the risk tier, when it was requested, until when it waits and who requested it ("Waits until" is the time of the request plus `approval_sla_minutes` in `guardian_settings`, 60 by default; after it the approval counts as denied). By default only this incident is listed; with `all=true` every incident, at most 50 rows, with a line that says how many are not shown. With no pending row the answer is one line that says so.

It is read-only: it reads `guardian_approvals_ledger` and `guardian_settings` and writes nothing. It is an operator command: it is not on the agent's allowlist or policy, and it is in the code-level operator-only sets of `GuardianToolBridge` and `GuardianToolCatalogBuilder`.

### Script Data

| **Name** | **Description** |
| --- | --- |
| Script Type | python3 |
| Tags | - |
| Cortex XSOAR Version | 6.10.0 |

### Inputs

| **Argument Name** | **Description** |
| --- | --- |
| all | `true` lists the pending approvals of every incident. Default: this incident only. |

### Outputs

There is no context output: the command returns its table.
