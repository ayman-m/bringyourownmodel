# Guardian for Cortex XSIAM: operator runbook

This is the day-to-day guide for the full Cortex XSIAM edition (`Packs/GuardianXSIAM`, installed from `Guardian-XSIAM-v<version>.zip`). For the XSOAR 6 edition see [`OPERATOR_RUNBOOK.md`](OPERATOR_RUNBOOK.md); the differences are in `Packs/GuardianXSIAM/DIVERGENCE.md` in the repository.
Installation is in the install guide of the download (`README.md`); the commands below are typed in an issue's War Room or in the Playground.

## 1. Install and first checks

1. Install the pack (install script, console pack upload, `demisto-sdk upload -x -z` or item by item) and **adopt the playbooks**: a pack install leaves the playbooks "not adopted", and attaching one to an issue or running it from a Job then fails with *playbook is not adopted*. `tools/adopt_playbooks.py` does it.
2. Create the Jobs (`tools/create_jobs.py`; `GuardianHousekeeping` is created enabled because nothing else keeps the audit list, approvals and memory in bounds, the other Jobs are created disabled, and the intake sweep stays off until you enable it).
3. Run `!GuardianBootstrap` once (from an issue's War Room) to create the runtime lists, then `!GuardianHealthCheck`.
4. Dashboards and widgets are not installed by Cortex XSIAM (use the `!GuardianWidget...` commands, or import the Guardian Performance dashboard); the layouts, the issue fields and the SOC Agent indicator type are.

## 2. The model

Configure **Guardian Foundry**, **Guardian Vertex**, **Guardian OpenAI-Compatible** or **Guardian Cohere** as in [`MODEL_SETUP.md`](MODEL_SETUP.md); a cloud tenant cannot reach a model on a private network, so run the instance on an **engine** that can. Check it with `!guardian-model`, then `!guardian-probe-model`.

The model size follows the model: it is read from the model catalogue (`guardian_model_catalog`) on every run, and so is the turn limit per run (25 small, 40 medium, 60 large; `max_ticks` under `overrides` in `guardian_model_profile` changes it). Set `guardian_settings.model_tier` (pack-seeded, so install the pack again to change it) only for a model that is not in the catalogue.
A model in the catalogue gets its documented limits with no command at all: the "Resolve model profile" task saves them when the first investigation starts. A self-hosted model has to be measured: `!guardian-probe-model`, then `!GuardianModelProfileUpdate`.

## 3. Jobs

Six Jobs are defined in `tools/jobs/job-*.json` and created by `tools/create_jobs.py` (housekeeping enabled, the rest disabled; `--no-housekeeping` creates it disabled too); the type is the platform default. A Job run is a `job-<id>` investigation with no issue attached, so it cannot write verdict fields back and builds no report.

| Job | Playbook | Every | What it does |
|---|---|---|---|
| `GuardianIntakeSweep` | `GuardianAgentLoop` | 6 hours | Triages the real issue queue read-only with a model. **Do not enable it on a tenant you do not want triaged by a model.** |
| `GuardianHousekeeping` | `GuardianHousekeeping` | 1 hour | Consolidates audit buffers, rotates `guardian_audit` rows older than `audit_retention_days` (30) into daily lists, expires approvals pending longer than `approval_sla_minutes` (60), removes expired memory, runs the stalled-run watchdog |
| `GuardianCaseCapture` | `GuardianCaseCapture` | 4 hours | Writes a memory row for each closed issue Guardian reached a verdict on |
| `GuardianEvalScore` | `GuardianEvalScore` | 1 hour | Scores evaluation runs |
| `GuardianEvalHarvest` | `GuardianEvalHarvest` | 24 hours | Turns closed issues into evaluation cases |
| `GuardianModelAdaptation` | `GuardianModelAdaptation` | 24 hours | Probes the enabled model and saves `guardian_model_profile` |

`GuardianJobGuard` disables a Job after repeated failures and will not start a run while the kill switch is on. To run a playbook once without a schedule, create a Job that fires once and delete it afterwards.

## 4. Running an investigation

- **On an existing issue:** attach a playbook, either with an automation rule or in the issue's War Room (`!DeleteContext key=Guardian`, then `!setPlaybook name=GuardianInvestigateIssue`). `GuardianInvestigateIssue` runs one investigation; `GuardianTriageAndInvestigateIssue` rates the issue first (severity and phase, behind guards) and then investigates by type; `GuardianAgentLoop` is the loop for a *Guardian Agent Run* issue.
  Always run the loop through its playbook: a bare War Room command re-runs only every 75 to 120 seconds and its chain dies at the first timeout.
- **Choose the scope.** A production tenant raises thousands of issues an hour and most are posture findings. Attach the playbook with an automation rule that matches the issues you want (a narrow filter, or threat detections), not to everything; the install guide has the table of modes.
- **A run** takes about 20 seconds between turns inside a playbook; an investigation of four to six turns takes a few minutes. The agent writes `guardianverdict`, `guardianconfidence`, `guardianattacktechniques`, `guardiantickcount` and `guardiancostusd` onto the issue it investigates (not on a Job run, which has no issue).
- **After the run** the report step (`GuardianReportBuild`) asks the run's model for the structured report and saves it as `Guardian.Report`; the report is posted as one markdown War Room note tagged `guardian-report`, and the conclusion also goes to the marked Guardian section of the issue's description. On the **Guardian** tab of the issue the report is drawn as a page in three sections (Guardian Assessment, Guardian Attack Story, Guardian Findings); `!GuardianLayoutAssessment part=all` in the War Room shows all of it as text. It costs up to three model calls (charged to the cost ledger under the trigger `report_build`) and never fails the run; set `report_enabled` to `false` in `guardian_settings` to skip it, or `report_note_enabled` to `false` to skip only the note. `GuardianInvestigateIssue` does not build a report.
- **Optional lookups** of the typed triage playbooks run through `GuardianLookup`, which records a failing or missing command as a note instead of stopping the playbook.
- **Waits.** When the agent asks for an approval the session waits `approval_sla_minutes` (60) and then treats the request as denied: the model is told and goes on to its conclusion. A question to the analyst waits `awaiting_minutes` (30), then the model goes on with its own judgement. Both are counted in time, not in turns. While it waits the session polls once a minute and makes no model call.
- **Stopping one session.** `!guardian-stop reason="..."` in the issue's War Room stops the session of that issue: it ends at its next run with status `stopped` and the reason (and, when the platform gives the name, who ran the command). An approval that is still pending is expired, and one that was approved but never ran is marked as not run. A session that has already ended is left as it is. The kill switch (section 6) stops every session.
- **Continuing a session that has ended.** Send a message with `!guardian-chat`, then run the playbook that started the session again (`GuardianAgentLoop` or `GuardianInvestigateIssue`): that run re-opens the session and applies the message. A run with no message waiting does not re-open it, and a triage playbook run again starts a new session.
- **Where a session stands.** Every session writes two issue fields, on any issue type: *Guardian Run Status* (`guardianrunstatus`: `queued`, `running`, `waiting_approval`, `waiting_analyst`, `done`, `error`, `stopped` or `stalled`) and *Guardian Heartbeat* (`guardianheartbeat`, its last sign of life). They are written only when `incident_fields_enabled` is true in `guardian_settings`.

## 5. The layouts and the SOC Agent console

- **Guardian tab** (`GuardianAgentRunLayout`): the verdict, the report page, the recommended actions waiting for approval, the Tool-Call Ledger (held to 30,000 bytes: the newest calls are kept and a last line says how many are not shown; the full record is in `guardian_audit` and the War Room) and the reasoning trace, with buttons to approve, deny, reply, compact and pause or resume all runs. The same content as text: `!GuardianLayoutTrace`, `!GuardianLayoutToolLedger`, `!GuardianLayoutRecommendedActions`.
- **SOC Agent indicator** (`GuardianSocAgentLayout`): readiness, the effective tool allowlist, the persona and the memory metadata, with **Refresh Tools** (discovers the commands installed on the tenant), **Validate Tools**, **Apply Policy**, pause and resume, **New Investigation** and **Export Config**. **Apply Policy** writes the runtime allowlist `guardian_tool_allowlist_runtime` and audits it; the pack's own `guardian_tool_allowlist` never changes, and without a runtime allowlist the bridge uses the static one (a missing runtime list is never treated as allow-all).
- The control-plane Lists (`guardian_policy`, `guardian_tool_allowlist`, `guardian_tool_denylist`, `guardian_preapproved`, the persona and the prompts) are pack-seeded and read-only once installed: change them by editing the JSON under `Packs/GuardianXSIAM/Lists` and installing the pack again, so the agent can never widen its own envelope.

## 6. What the agent can do here

The same bridge as the XSOAR 6 edition: kill switch, denylist, default-deny allowlist, policy, approval, audit. The reader of stored results, `GuardianEvidenceRead`, is always offered and allowed even when the allowlist does not name it (the one name with that standing): it reads only the redacted results this issue's sessions stored, so it opens nothing new; every other gate of the bridge (kill switch, denylist, policy, approval) still applies to it, on every path. Cortex-native reads (`core-get-issues`, `core-get-cases`, `core-get-endpoints`, `core-list-risky-hosts`, `core-list-risky-users`, `xdr-xql-generic-query` and the others on `guardian_tool_allowlist`) are offered;
every other `core-*` or `xdr-*` command that is not a read is both absent from the allowlist and `require_approval` in the policy, and shown at the destructive tier if an operator ever allowlists one. `core-api-*` and `demisto-api-*` are denied.
Approve or deny a parked action with `!guardian-approve approval_id=<id>` (add `confirm=CONFIRM` for a credential-class action) and `!guardian-deny approval_id=<id> reason="..."`; `!guardian-approvals [all=true]` lists the pending approvals with their ids (`all=true` shows every issue's pending approvals to anyone who can run it: restrict it like `!guardian-approve` and `!guardian-deny` where roles are restricted), and `!guardian-ledger` and `!guardian-trace` show the tool-call ledger and the reasoning trace as markdown (the text form of two sections of the Guardian tab); the agent can never approve its own request. Set an issue's *Guardian Approval Mode* to `bypass` only for the narrow pre-approved class (high-impact actions stay gated); widening it needs a code change as well as a List change.
The kill switch halts all agent activity within one poll cycle: `!guardian-killswitch state=on reason="..."`, and `state=off` to resume. `!guardian-compact` asks a session to compact its transcript at its next run (the session makes the one billed model call, not the command), `!guardian-stop` stops one session, `!guardian-cost` shows spend and `!guardian-tools` lists the commands installed on the tenant that Guardian may not use.
Restrict the approval commands and the kill switch to your approver roles before production.

## 7. Housekeeping and health

The hourly `GuardianHousekeeping` Job keeps `guardian_audit`, the approvals ledger and memory in bounds and closes stalled sessions (it sees only sessions that have an issue). It finds sessions by `guardianrunstatus`; one that shows no sign of life for `stalled_run_minutes` (15; a session that waits for a person gets the length of its wait and one more hour) is closed as `stopped`, its run status becomes `stalled` and its pending approval is released. The sweep never restarts a session. `!GuardianHealthCheck` is read-only: it checks the package, the Lists, the integrations, the model, the core scripts, the Jobs, the SOC Agent indicator type and fields, and the tool chokepoint, and returns PASS, WARN or FAIL with the likely cause and the fix. A whole class of content that is not installed is reported as "not in this edition"; a class that is partly installed is a FAIL. It warns when `GuardianHousekeeping` is missing or disabled, and when `guardian_audit` passes 256 KB, whether or not the Job exists. A tenant on the Cortex platform has no Jobs: the check says so with one warning, and `!GuardianHousekeeping` is run by hand.

## 8. Known limits

- The stalled-run watchdog only sees runs that have an issue.
- A tick takes about 20 seconds between turns inside a playbook.
- No pre-process rule (it never fires on Cortex XSIAM) and no installed dashboard other than the Guardian Performance dashboard you import.
