# Guardian for Cortex XSIAM: manual upload, file by file

Use this package only when you cannot install the pack (the **Guardian-XSIAM-v<version>.zip** download does that in one step, with the install script, the console pack upload or `demisto-sdk`).
Here every file is imported **one at a time**, in order. The files are prepared for that: they are not the same as the files inside the pack.

**Why a separate package.** A pack install reads each item in the pack's own format. The console's one-by-one upload does not: it takes the **file name** as the item's name and the **file text** as its content.
That is harmless for scripts, integrations and playbooks (the name is inside the file) but wrong for Lists, where a pack's list file is a wrapper around the data. A list uploaded from a pack file ends up named
`list-guardian_policy` and holds the whole wrapper, so Guardian cannot read it. In this package the `Lists/` files hold **only the data** and are named exactly as the list must be named.

**Limits.**
- Items imported one by one are ordinary content, not an installed pack. The lists that hold the security policy are **editable** by operators; with a pack install they are locked. The agent itself is still blocked from writing them, because `GuardianToolBridge` and its denylist refuse those writes either way.
- You repeat the import for every upgrade.
- This package has no `Jobs/` folder and no `tools/` folder. The Jobs are created from the main download (`tools/create_jobs.py` and `tools/jobs/`) or by hand, as step 10 says.
- The console documents an import button for few content types (marked below). For the rest, use the API call, or the pack install.

## Lists: do this exactly

Settings > Configurations > Object Setup > **Lists** > **Add a List**. For each file in `Lists/`:
1. **Name** = the file name without its extension (for example `guardian_policy`). Never `list-guardian_policy`.
2. **Type** = the type in the table below.
3. **Content** = the whole file, as is.

| List name | Type | File | What it is |
|---|---|---|---|
| `guardian_policy` | JSON | `Lists/guardian_policy.json` | Which commands need a human's approval |
| `guardian_tool_allowlist` | JSON | `Lists/guardian_tool_allowlist.json` | The only tools the agent may use or be offered |
| `guardian_tool_denylist` | JSON | `Lists/guardian_tool_denylist.json` | Commands and lists the agent can never touch |
| `guardian_preapproved` | JSON | `Lists/guardian_preapproved.json` | The narrow set of actions allowed to run without a person |
| `guardian_settings` | JSON | `Lists/guardian_settings.json` | Limits and tuning for every run |
| `guardian_persona` | JSON | `Lists/guardian_persona.json` | Who the agent is and how it behaves |
| `guardian_prompt_head` | JSON | `Lists/guardian_prompt_head.json` | The start of the system prompt |
| `guardian_prompt_tail` | JSON | `Lists/guardian_prompt_tail.json` | The end of the system prompt |
| `guardian_prompt_report` | JSON | `Lists/guardian_prompt_report.json` | The prompt of the report step (the step has a built-in copy, so an older install still works) |
| `guardian_pricing` | JSON | `Lists/guardian_pricing.json` | Per-model prices, so cost can be calculated |
| `guardian_model_catalog` | JSON | `Lists/guardian_model_catalog.json` | Documented context limits of commonly used models, so a known model needs no probe |
| `guardian_skills_index` | JSON | `Lists/guardian_skills_index.json` | The menu of skills the agent can load |
| `guardian_kb_soc_investigation` | JSON | `Lists/guardian_kb_soc_investigation.json` | Searchable investigation guides |
| `guardian_issue_routes` | JSON | `Lists/guardian_issue_routes.json` | Which skill and evidence each kind of issue gets |
| `guardian_xql_templates` | JSON | `Lists/guardian_xql_templates.json` | Ready-made XQL queries for the common questions |
| `guardian_triage_types` | JSON | `Lists/guardian_triage_types.json` | The severities and investigation types a triage run may name |
| `guardian_model_routing` | JSON | `Lists/guardian_model_routing.json` | Which model the triage session and each investigation level uses; every model is empty as shipped (the provider instance's own model) |
| `guardian_skill_cortex_issue_reference` | Markdown | `Lists/guardian_skill_cortex_issue_reference.md` | Skill: issues, cases and where their data lives |
| `guardian_skill_cortex_xql` | Markdown | `Lists/guardian_skill_cortex_xql.md` | Skill: write XQL safely and cheaply (templates, fields, cost) |
| `guardian_skill_cortex_case_investigation` | Markdown | `Lists/guardian_skill_cortex_case_investigation.md` | Skill: investigate an issue end to end |
| `guardian_skill_cortex_detection_investigation` | Markdown | `Lists/guardian_skill_cortex_detection_investigation.md` | Skill: threat detections |
| `guardian_skill_cortex_posture_misconfiguration` | Markdown | `Lists/guardian_skill_cortex_posture_misconfiguration.md` | Skill: cloud misconfiguration and Kubernetes findings |
| `guardian_skill_cortex_identity_risk` | Markdown | `Lists/guardian_skill_cortex_identity_risk.md` | Skill: identity and entitlement risk |
| `guardian_skill_cortex_vulnerability_triage` | Markdown | `Lists/guardian_skill_cortex_vulnerability_triage.md` | Skill: vulnerable and risky packages |
| `guardian_skill_cortex_attack_path` | Markdown | `Lists/guardian_skill_cortex_attack_path.md` | Skill: attack paths |
| `guardian_skill_cortex_data_health` | Markdown | `Lists/guardian_skill_cortex_data_health.md` | Skill: data-collection health (silent source, modeling yield, misrouted events) |
| `guardian_skill_build_cortex_playbook` | Markdown | `Lists/guardian_skill_build_cortex_playbook.md` | Skill: build a playbook from examples |
| `guardian_skill_cortex_triage` | Markdown | `Lists/guardian_skill_cortex_triage.md` | Skill: triage an issue (severity and type) |

Check each list after you add it: in the War Room (or the Playground) run `!getList listName=guardian_policy`. The result must start with the list's own content (for the policy: `{"_comment": ...`), not with `{"id": "guardian_policy", "version": -1, ...`.
A list that shows a wrapper like that was loaded from a pack file: delete it and add it again from this package.

## Order and where to import

| Step | Content type | Folder | Needs | Console (as documented) | API |
|---|---|---|---|---|---|
| 1 | Issue fields | `IncidentFields/` | nothing | Settings > Configurations > Object Setup > Issues > **Fields** > New Field. The guide describes **export** of fields; no import is documented | `POST /incidentfields/import` |
| 2 | Indicator fields | `IndicatorFields/` | nothing | Settings > Configurations > Object Setup > Indicators > **Fields** > New Field. No import documented | `POST /incidentfields/import` |
| 3 | Lists (what each one does: [`../CONTENT_REFERENCE.md`](../CONTENT_REFERENCE.md#1-lists)) | `Lists/` | nothing | Settings > Configurations > Object Setup > **Lists** > **Add a List**. No import documented | `POST /lists/save` |
| 4 | Integrations | `Integrations/` | nothing | No console import is documented | `POST /settings/integration-conf/upload` |
| 5 | Automations | `Scripts/` | nothing (no order among the 91) | No console import is documented (an object created "by importing a file" counts as a custom object) | `POST /automation/import` |
| 6 | Playbooks | `Playbooks/` | the automations (the playbooks run the pack's automations, among them `GuardianReportBuild` and `GuardianLookup`, plus commands of the Core, XQL and Attack Surface Management integrations). **Upload the ten `GuardianTriage<Type>` sub-playbooks before `GuardianTriageAndInvestigateIssue`**, which calls them | No console import is documented. Their YAML carries `adopted: true`, so a playbook saved through the API is already adopted | `POST /playbook/save/yaml` |
| 7 | Layouts | `Layouts/` | the fields and the automations (the layout's sections run `GuardianLayoutAssessment`, `GuardianLayoutAssessmentStory`, `GuardianLayoutAssessmentFindings`, `GuardianLayoutRecommendedActions`, `GuardianLayoutToolLedger` and `GuardianLayoutTrace`, and its buttons the `GuardianButton...` automations) | Settings > Configurations > Object Setup > Issues > **Layouts** > **Import** (JSON): documented | `POST /layouts/import` |
| 8 | Issue types | `IncidentTypes/` | the layout and the playbooks | No page for importing issue types is documented | `POST /incidenttypes/import` |
| 9 | Indicator type | `IndicatorTypes/` | the indicator layout (step 7) | Settings > Configurations > Object Setup > Indicators > **Types** > New. No import documented | `POST /reputation/import` |
| 10 | Jobs | not in this package | the playbooks | **Investigation & Response > Automation > Jobs** > **New Job** > Time triggered > **Create new job** (no import documented). Settings in the table below | `POST /jobs`, or `tools/create_jobs.py` and `tools/jobs/` from the main download |
| 11 | Model instance | | the integrations | Settings > Configurations > Integrations, add an instance | see MODEL_SETUP |

Skip the widgets and the `Dashboards/` folder: Cortex XSIAM does not install them, and that dashboard is in the XSOAR format. There is no pre-process rule.

**Jobs by hand (step 10).** A Job is time triggered and recurring; the type is the platform default. Leave `GuardianIntakeSweep` out unless you want a model to triage the real issue queue. **Enable `GuardianHousekeeping`** when you create it (`tools/create_jobs.py` creates it enabled, the other Jobs disabled): it is the only thing that expires pending approvals, rotates the audit list, reaps old memory rows and watches for stalled runs, and the health check warns while it is off. Leave the other Jobs disabled until the model works.

| Job | Playbook | Every |
|---|---|---|
| `GuardianIntakeSweep` | `GuardianAgentLoop` | 6 hours |
| `GuardianHousekeeping` | `GuardianHousekeeping` | 1 hour |
| `GuardianCaseCapture` | `GuardianCaseCapture` | 4 hours |
| `GuardianEvalScore` | `GuardianEvalScore` | 1 hour |
| `GuardianEvalHarvest` | `GuardianEvalHarvest` | 24 hours |
| `GuardianModelAdaptation` | `GuardianModelAdaptation` | 24 hours |

**What is new in the automations and playbooks.** `GuardianReportBuild` builds the structured report of a run (the last task of `GuardianAgentLoop` and `GuardianTriageAndInvestigateIssue`) and `GuardianLookup` runs the optional lookups of the nine typed triage playbooks without stopping them when a command is missing; both are used by playbooks, so import them first. Upgrading to 1.0.6: import the two new issue fields `guardianrunstatus` and `guardianheartbeat` first (every session writes them and the stalled-run watchdog finds sessions by them); replace the Lists `guardian_settings` and `guardian_tool_denylist`; then upload every automation again (the shared code in all of them changed; four are new: `guardian-stop`, `guardian-approvals`, `guardian-ledger` and `guardian-trace`) and the playbook `GuardianHousekeeping`. Upload the layout `GuardianAgentRunLayout` again as well (it shows the two fields). Do the upgrade when no Guardian session is running. Upgrading to 1.0.7: replace the Lists `guardian_settings`, `guardian_tool_allowlist`, `guardian_policy` and `guardian_prompt_tail`; upload every automation again (the shared code in all of them changed; one is new: `GuardianEvidenceRead`, the reader of stored results) and the provider integration you use (its chat command takes a new optional argument). No playbook changed. What the model sees inline does not change; it is offered one more tool, which the tool bridge allows even when a runtime allowlist written before this version does not name it. On a tenant with restricted roles, restrict `guardian-stop` and `guardian-approvals` like the approval commands.
`GuardianLayoutAssessment` draws the report on the Guardian tab, in three sections (`GuardianLayoutAssessmentStory` and `GuardianLayoutAssessmentFindings` are the second and third); import all three before the layout. The report is also posted as a War Room note tagged `guardian-report`.

**Dashboard (optional, after the first runs).** `XSIAMDashboards/dashboard-GuardianPerformance.json` is a native Cortex dashboard of 17 XQL widgets over the `issues` dataset: verdicts, confidence, cost, ticks, model, tool calls, tool failures, approvals, calibration-gate actions and the latest runs. Import it from **Dashboards & Reports > Dashboard Manager > Import** (JSON); you become its owner and its access is Restricted until you share it. It reads the fields Guardian writes on each issue (`guardianverdict`, `guardianconfidence`, `guardiancostusd`, `guardiantickcount`, `guardianmodel`, `guardiantoolcalls`, `guardiantoolfailures`, `guardianapprovalsrequested`, `guardiantoolsused`, `guardiangateaction`), so import the issue fields first. Runs made before the activity fields existed show verdict, confidence, cost and ticks only. Every widget runs an XQL query, so each refresh uses compute units from the tenant's daily XQL quota.

**API payloads** (when you use the API column). Send each file on its own, one call at a time, with a pause between calls:
- Fields and indicator fields: a JSON file `{"incidentFields": [ <the file's content> ]}`, as multipart form field `file`.
- Incident types and the indicator type: a JSON file holding an **array** with the file's content as its one element, as multipart form field `file`.
- Layouts, integrations, automations (scripts) and playbooks: the file as it is, as multipart form field `file`.
- Lists: a JSON body `{"id": "<name>", "name": "<name>", "data": "<the file's whole text>", "type": "json" or "markdown", "version": -1}`.

**After the last step**, add a model provider (step 11), then run `!GuardianHealthCheck` in the Playground or in any issue: it reports what is missing or wrong, with the fix.

**Upgrading by hand to 1.0.3.** Import again, in the same order: the lists `guardian_prompt_report` (new), `guardian_settings` (new `report_enabled` and `report_max_calls`) and `guardian_tool_denylist`; the automations `GuardianReportBuild` and `GuardianLookup` (new), `GuardianLayoutAssessment`, `GuardianLayoutAssessmentStory` and `GuardianLayoutAssessmentFindings` (new), `GuardianLayoutRecommendedActions`, `GuardianLayoutToolLedger`, `GuardianToolBridge`, `GuardianHealthCheck` and `GuardianReasoningTick`; the playbooks `GuardianAgentLoop`, `GuardianApprovalGate`, `GuardianTriageAndInvestigateIssue` and the nine typed `GuardianTriage<Type>` sub-playbooks (sub-playbooks first); and the layout `GuardianAgentRunLayout`. Before you import a playbook over one that you rearranged in the editor, copy its layout (the `view` blocks) into the file, or the import undoes your arrangement.
