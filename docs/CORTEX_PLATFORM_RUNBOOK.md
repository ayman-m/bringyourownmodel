# Guardian for the Cortex platform: operator runbook

This is the day-to-day guide for the Cortex platform edition (`Packs/GuardianXSIAM`, installed from `Guardian-Cortex-Platform-v<version>.zip`): the Cortex XSIAM edition without layouts, Jobs and indicator types, and without the items that exist only to serve them. Both behave the same at run time. For the XSOAR 6 edition see [`OPERATOR_RUNBOOK.md`](OPERATOR_RUNBOOK.md); the differences are in `Packs/GuardianXSIAM/DIVERGENCE.md` in the repository.
Installation is in the install guide of the download (`README.md`); the commands below are typed in an issue's War Room or in the Playground.

## 1. Install and first checks

1. Install the pack (install script, console pack upload or item by item) and **adopt the playbooks**: a pack install leaves the playbooks "not adopted", and attaching one to an issue then fails with *playbook is not adopted*. `tools/adopt_playbooks.py` does it.
2. There is no Job to create. Put the maintenance in your calendar (section 3).
3. Run `!GuardianBootstrap` once (from an issue's War Room) to create the runtime lists, then `!GuardianHealthCheck`. Content this edition leaves out is reported as "not in this edition", not as a failure.
4. Dashboards and widgets are not installed by the Cortex platform (use the `!GuardianWidget...` commands, or import the Guardian Performance dashboard); the issue fields and issue types are.

## 2. The model

Configure **Guardian Foundry**, **Guardian Vertex**, **Guardian OpenAI-Compatible** or **Guardian Cohere** as in [`MODEL_SETUP.md`](MODEL_SETUP.md); a cloud tenant cannot reach a model on a private network, so run the instance on an **engine** that can. Check it with `!guardian-model`, then `!guardian-probe-model`.

The model size follows the model: it is read from the model catalogue (`guardian_model_catalog`) on every run, and so is the turn limit per run (25 small, 40 medium, 60 large; `max_ticks` under `overrides` in `guardian_model_profile` changes it). Set `guardian_settings.model_tier` (pack-seeded, so install the pack again to change it) only for a model that is not in the catalogue.
A model in the catalogue gets its documented limits with no command at all: the "Resolve model profile" task saves them when the first investigation starts. A self-hosted model has to be measured: `!guardian-probe-model`, then `!GuardianModelProfileUpdate`.

## 3. Maintenance by hand (what replaces the Jobs)

A tenant without Jobs runs nothing on a schedule, so these are manual steps. The install guide gives the reasons; in short:

| Task | Command | When |
|---|---|---|
| Housekeeping: consolidate audit buffers, rotate `guardian_audit` rows older than `audit_retention_days` (30) into daily lists, expire approvals pending longer than `approval_sla_minutes` (60), remove expired memory, run the stalled-run watchdog (a session with no sign of life for `stalled_run_minutes`, 15, is closed as `stopped` and its run status becomes `stalled`; nothing is restarted) | `!GuardianHousekeeping` (Playground or an issue's War Room) | monthly; weekly on a busy tenant; whenever the health check warns that `guardian_audit` passes 256 KB (it reached 160 KB on one tenant after a few weeks) |
| Model adaptation: measure the model and save `guardian_model_profile` | `!guardian-probe-model`, then `!GuardianModelProfileUpdate` (or run the playbook `GuardianModelAdaptation`) | after the first install, after changing the model or the provider instance, and monthly. Needed mostly for a self-hosted model: a catalogue model gets its documented limits with no command |
| Memory capture of closed issues | `!GuardianCaseCapture` | if wanted; a per-run memory row is already stored by a playbook task after each investigation |
| Evaluation cases from closed issues, and scoring | `!GuardianEvalHarvest`, `!GuardianEval action=score` | if wanted |
| Triage of the queue | attach `GuardianAgentLoop` to issues by hand or with an automation rule (always through the playbook) | when you choose |

Housekeeping is a documented manual run, not capped inline where the audit rows are written, on purpose: the audit List is a shared read-append-write and the sweep is by design its single writer for rotation, so trimming inside concurrent writers could drop rows.

## 4. Running an investigation

- **On an existing issue:** attach a playbook, either with an automation rule or in the issue's War Room (`!DeleteContext key=Guardian`, then `!setPlaybook name=GuardianInvestigateIssue`). `GuardianInvestigateIssue` runs one investigation; `GuardianTriageAndInvestigateIssue` rates the issue first (severity and phase, behind guards) and then investigates by type; `GuardianAgentLoop` is the loop for a *Guardian Agent Run* issue.
  Always run the loop through its playbook: a bare War Room command re-runs only every 75 to 120 seconds and its chain dies at the first timeout.
- **Choose the scope.** A production tenant raises thousands of issues an hour and most are posture findings. Attach the playbook with an automation rule that matches the issues you want (a narrow filter, or threat detections), not to everything; the install guide has the table of modes.
- **A run** takes about 20 seconds between turns inside a playbook; an investigation of four to six turns takes a few minutes. The agent writes `guardianverdict`, `guardianconfidence`, `guardianattacktechniques`, `guardiantickcount` and `guardiancostusd` onto the issue it investigates (not on a Job run, which has no issue).
- **After the run** the report step (`GuardianReportBuild`) asks the run's model for the structured report and saves it as `Guardian.Report`; the report is posted as one markdown War Room note tagged `guardian-report`, and the conclusion also goes to the marked Guardian section of the issue's description. There is no report page in this edition (no layouts): the note and the description section are the report. It costs up to three model calls (charged to the cost ledger under the trigger `report_build`) and never fails the run; set `report_enabled` to `false` in `guardian_settings` to skip it, or `report_note_enabled` to `false` to skip only the note. `GuardianInvestigateIssue` does not build a report.
- **Optional lookups** of the typed triage playbooks run through `GuardianLookup`, which records a failing or missing command as a note instead of stopping the playbook.
- **Waits.** When the agent asks for an approval the session waits `approval_sla_minutes` (60) and then treats the request as denied: the model is told and goes on to its conclusion. A question to the analyst waits `awaiting_minutes` (30), then the model goes on with its own judgement. Both are counted in time, not in turns. While it waits the session polls once a minute and makes no model call.
- **Stopping one session.** `!guardian-stop reason="..."` in the issue's War Room stops the session of that issue: it ends at its next run with status `stopped` and the reason (and, when the platform gives the name, who ran the command). An approval that is still pending is expired, and one that was approved but never ran is marked as not run. A session that has already ended is left as it is. The kill switch (section 6) stops every session.
- **Continuing a session that has ended.** Send a message with `!guardian-chat`, then run the playbook that started the session again (`GuardianAgentLoop` or `GuardianInvestigateIssue`): that run re-opens the session and applies the message. A run with no message waiting does not re-open it, and a triage playbook run again starts a new session.
- **Where a session stands.** Every session writes two issue fields, on any issue type: *Guardian Run Status* (`guardianrunstatus`: `queued`, `running`, `waiting_approval`, `waiting_analyst`, `done`, `error`, `stopped` or `stalled`) and *Guardian Heartbeat* (`guardianheartbeat`, its last sign of life). They are written only when `incident_fields_enabled` is true in `guardian_settings`. Nothing sweeps on a schedule in this edition, so a session that died keeps the status `running` until the next `!GuardianHousekeeping` run closes it as stalled.

## 5. Policy and the console that is not here

There is no SOC Agent layout and so no console that edits the tool policy. Policy changes are made in the repository: edit the control-plane Lists (`guardian_policy`, `guardian_tool_allowlist`, `guardian_tool_denylist`, `guardian_preapproved`, the persona and the prompts) under `Packs/GuardianXSIAM/Lists` and install the pack again. They are pack-seeded and read-only once installed, by design: the agent can never widen its own envelope.
There is no runtime allowlist: `guardian_tool_allowlist_runtime` never exists on this edition, and the tool bridge uses the static `guardian_tool_allowlist` (a missing runtime list is never treated as allow-all).
Approvals are resolved with `!guardian-approve` and `!guardian-deny`, the kill switch with `!guardian-killswitch`, compaction with `!guardian-compact`; `!guardian-approvals` lists the pending approvals with the id that `!guardian-approve` needs (this issue; `all=true` for every issue, oldest first, at most 50 rows; `all=true` shows the pending approvals of every issue to anyone who can run the command, so restrict `!guardian-approvals` like `!guardian-approve` and `!guardian-deny` where roles are restricted), the playbook `GuardianApprovalGate` shows the pending approvals of an issue, and `!GuardianLayoutRecommendedActions` shows them as text. This edition has no layouts, so `!guardian-ledger` and `!guardian-trace` show the tool-call ledger and the reasoning trace of an issue's session as markdown.

## 6. What the agent can do here

The same bridge as the XSOAR 6 edition: kill switch, denylist, default-deny allowlist, policy, approval, audit. The reader of stored results, `GuardianEvidenceRead`, is always offered and allowed even when the allowlist does not name it (the one name with that standing): it reads only the redacted results this issue's sessions stored, so it opens nothing new; every other gate of the bridge (kill switch, denylist, policy, approval) still applies to it, on every path. Cortex-native reads (`core-get-issues`, `core-get-cases`, `core-get-endpoints`, `core-list-risky-hosts`, `core-list-risky-users`, `xdr-xql-generic-query` and the others on `guardian_tool_allowlist`) are offered;
every other `core-*` or `xdr-*` command that is not a read is both absent from the allowlist and `require_approval` in the policy, and shown at the destructive tier if an operator ever allowlists one. `core-api-*` and `demisto-api-*` are denied.
Approve or deny a parked action with `!guardian-approve approval_id=<id>` (add `confirm=CONFIRM` for a credential-class action) and `!guardian-deny approval_id=<id> reason="..."`; the agent can never approve its own request. Set an issue's *Guardian Approval Mode* to `bypass` only for the narrow pre-approved class (high-impact actions stay gated); widening it needs a code change as well as a List change.
The kill switch halts all agent activity within one poll cycle: `!guardian-killswitch state=on reason="..."`, and `state=off` to resume. `!guardian-compact` asks a session to compact its transcript at its next run (the session makes the one billed model call, not the command), `!guardian-stop` stops one session, `!guardian-cost` shows spend and `!guardian-tools` lists the commands installed on the tenant that Guardian may not use.
Restrict the approval commands and the kill switch to your approver roles before production.

## 7. Health

`!GuardianHealthCheck` is read-only: it checks the package, the Lists, the integrations, the model, the core scripts and the tool chokepoint, and returns PASS, WARN or FAIL with the likely cause and the fix. A whole class of content that is not installed (here: the layouts, the Jobs, the indicator type) is reported as "not in this edition"; a class that is only partly installed is a FAIL. It always carries one WARN, "this edition has no scheduled housekeeping" (expected here: run `!GuardianHousekeeping` by hand), and it warns when `guardian_audit` passes 256 KB: run the housekeeping sweep.

## 8. Known limits

- No Guardian tab, no SOC Agent console, no scheduled maintenance: see sections 3 and 5.
- A tick takes about 20 seconds between turns inside a playbook.
- No pre-process rule (it never fires on the Cortex platform) and no installed dashboard other than the Guardian Performance dashboard you import.
