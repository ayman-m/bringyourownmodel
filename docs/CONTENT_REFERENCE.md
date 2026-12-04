# Guardian content reference: what each object is for

This page explains the role of every object in the Guardian packs, one content type at a time, so you know what you are importing and what each piece does.
It applies to all three editions (Cortex XSOAR 6, Cortex XSIAM and the Cortex platform; the last is a subset of the Cortex XSIAM pack made at build time, without the layouts, Jobs and indicator types and the items that exist only to serve them); where they differ, the text says so. Counts are for the XSOAR 6 pack unless stated.

| Chapter | Status |
|---|---|
| [1. Lists](#1-lists) | written |
| [3. Automations (scripts)](#3-automations-scripts) | written |
| [4. Playbooks](#4-playbooks-the-session-playbooks) and [5. Incident fields](#5-incident-fields-the-run-status-fields) | the session playbooks and the run status fields only |
| 2. Integrations, the rest of 4. Playbooks and 5. Incident fields and types, 6. Layouts, 7. Widgets and dashboard, 8. Jobs, 9. Pre-process rule | written as each is reviewed |

---

## 1. Lists

**What a List is.** A named piece of data stored on the server, readable and writable by automations (`!getList`, `!setList`). Guardian uses Lists for three different jobs:
its **rules** (what the agent may do), its **text** (what the model is told), and its **state** (what happened). The 17 Lists listed below are rules, text and reference data. State is kept in
**runtime Lists** that Guardian creates itself (last section).

**Why this matters for import.** A List installed from a pack becomes protected content: it cannot be changed with `!setList` afterwards. That is deliberate. The rules that limit the agent
live in these Lists, so the agent can never widen its own limits from inside a run. To change a rule or a prompt, edit the List's JSON file and install the pack again. Lists have no
dependencies, so they can be imported in any order, but they must exist before the first run.

| # | List | Kind | One-line role |
|---|---|---|---|
| 1 | `guardian_policy` | rules | Which commands need a human's approval |
| 2 | `guardian_tool_allowlist` | rules | The only tools the agent may use or be offered |
| 3 | `guardian_tool_denylist` | rules | Commands and lists the agent can never touch |
| 4 | `guardian_preapproved` | rules | The narrow set of actions allowed to run without a human |
| 5 | `guardian_settings` | settings | Limits and tuning for every run |
| 6 | `guardian_persona` | text | Who the agent is and how it behaves |
| 7 | `guardian_prompt_head` | text | The start of the system prompt |
| 8 | `guardian_prompt_tail` | text | The end of the system prompt: methodology and discipline |
| 9 | `guardian_pricing` | settings | Per-model prices, so cost can be calculated |
| 10 | `guardian_skills_index` | text | The menu of skills the agent can load |
| 11-14 | `guardian_skill_*` (four lists) | text | The skills themselves |
| 15 | `guardian_kb_soc_investigation` | content | A searchable knowledge base of investigation guides |
| 16 | `guardian_model_catalog` | reference | Documented context limits of commonly used models, so a known model needs no probe |
| 17 | `guardian_prompt_report` | text | The prompt of the report step: its rules and the schema of each of its three calls |

The XSOAR 6 pack has 21 Lists (these 17, plus incident routes, triage types, model routing and a fifth skill). The Cortex pack, and so both Cortex editions, has 28: the same rules, prompts and reference data, with its own issue routes, XQL templates and skills. `guardian_prompt_report` is in all three editions.

### 1. `guardian_policy`: the approval policy

**Role.** It decides, for each command the agent asks to run, what happens next. It maps a command name to one of three **tiers**:

| Tier | What happens when the agent asks for the command |
|---|---|
| `allow` | It runs. |
| `require_approval` | It does **not** run. It is parked in the approvals queue until a person runs `!guardian-approve` (once, single-use) or `!guardian-deny`. |
| `deny` | It never runs, as if it were on the denylist. |

**What it contains.** The XSOAR 6 pack ships 41 entries, all `require_approval`: every command that changes something.
- Incident, indicator, list and playbook writes: `setIncident`, `closeInvestigation`, `createNewIncident`, `setList`, `addToList`, `createList`, `deleteList`, `setPlaybook`, `importPlaybook`, `taskComplete`, `createNewIndicator`, `setIndicator`.
- Guardian's own control automations: jobs, persona, settings and skills writers, and the simulated containment `GuardianContainmentSimulate`.
- Cortex XDR response commands (15): isolate or un-isolate an endpoint, blocklist or quarantine files, run scripts or kill processes on an endpoint, delete endpoints, tag changes, `xdr-update-incident`, `xdr-set-user-role`.
- Mail (5): `send-mail`, `reply-mail`, and Exchange delete, move and mark-as-junk.
- Splunk writes (2): `splunk-submit-event`, `splunk-job-create`.

The Cortex platform pack adds every non-read `core-*` and `xdr-*` command of the Cortex platform, also as `require_approval`. Commands that only read are not listed: they are controlled by the allowlist.

**Where it is used.**
- **`GuardianToolBridge`** enforces it. It is step 4 of the bridge's order (kill switch, denylist, allowlist, **policy**, approval, run, audit).
- **`GuardianPromptBuilder`** reads it to write an *Action policy* section into the system prompt, so the model knows in advance which commands will wait for a person. If the list cannot be read,
  the prompt says to assume every state-changing command needs approval (the policy fails closed).
- `GuardianSubagentDispatch` uses it to keep specialist sub-agents to tools that are not gated.

**How it fits with the other rules.** A command reaches the policy only if it is on the allowlist **or** is a key in the policy; a command in neither is denied by default. A command on the
allowlist but absent from the policy is a read and runs. `guardian_preapproved` can let a few `require_approval` commands skip the human step, only in `bypass` mode (see its entry).

**Changing it.** Edit `Lists/list-guardian_policy.json` and install the pack again. The agent cannot change it: `setList` and `addToList` on any target are themselves `require_approval`, and
writes to this list are on the denylist. Review changes to this file with care, because it controls what can run without a person.

### 2. `guardian_tool_allowlist`: what the agent may use

**Role.** The curated list of **read-oriented** tools. It does two jobs: `GuardianToolCatalogBuilder` turns it into the tool definitions the model is *offered* (and that is the lever for keeping the tool list within the model's token budget), and
`GuardianToolBridge` refuses any command that is neither on it nor in the policy.
**Contents.** 34 commands on XSOAR 6 (40 on the Cortex platform): case data (`getIncidents`, `getEntries`, `SearchIncidentsV2`, `findIndicators`), enrichment (`ip`, `domain`, `url`, `file`, `whois`, `endpoint`, WildFire, Unit 42, MITRE),
hunting (`splunk-search`, `xdr-get-*`, mailbox read), and Guardian's own tools (`GuardianMemory`, `GuardianKBSearch`, `GuardianSkillRead`, `GuardianCaseNote`, `GuardianAskAnalyst`, `GuardianPlanApprove`, `GuardianSubagentDispatch`, and others).
The Cortex platform adds `core-get-issues`, `core-get-cases`, `core-get-endpoints`, risky hosts and users, and `xdr-xql-generic-query`. A command that is not installed on your tenant is dropped from the offered list automatically.
**Changing it.** Edit the JSON and install again (or use the SOC Agent layout's policy tools, which write the runtime copy the layout manages).

### 3. `guardian_tool_denylist`: what the agent can never touch

**Role.** A hard stop that wins over every other rule. It has two parts: `protected_lists`, the 13 control Lists the agent may never write (policy, allowlist, denylist, kill switch, approvals, audit, pre-approved, prompts, persona,
settings, skills), and `denied`, specific commands and arguments: `setList` or `addToList` aimed at a control list, integration and API-key management (`setIntegration`, `configureInstance`, `createAPIKey`, the Guardian key and instance
writers), the generic REST verbs (`demisto-api-post`, `demisto-api-delete`, `core-api-delete`, and so on), pack installs, incident deletion, and the commands that schedule work (`scheduleEntry`, `ScheduleCommand`, `stopScheduleEntry`: a scheduled command runs later, outside the bridge, with no approval-gated use, so the agent never has them even when an operator's runtime allowlist names them; Guardian's own scripts call them directly and are not affected). `taskComplete` is not on the denylist: it stays a human-gated capability (`require_approval` in `guardian_policy`).
**Why.** Defense in depth: even if the allowlist were misconfigured, these remain refused. It is enforced at step 2 of the bridge, and the denied tools are never shown to the model.

### 4. `guardian_preapproved`: the only actions that may skip a human

**Role.** A small map of `{command, argument constraints}` classes that may run **without** a person, and only when **all** of these hold: the issue's *Guardian Approval Mode* is `bypass`; the command is `require_approval` in the policy;
it is not a destructive or credential-class action; it matches a class here; and it is also in the code-side `GUARDIAN_AUTO_APPROVABLE_COMMANDS` set inside `GuardianToolBridge`. Today there are two classes: `xdr-endpoint-tag-add` (tag value limited to a
small allowed set) and `GuardianContainmentSimulate` (an inert test action). Everything else, including isolation, quarantine, script execution, close, mail and settings changes, always waits for a person in every mode.
**Changing it.** Widening autonomy needs a code change as well as an edit to this list. The list alone can never add a command to autonomy.

### 5. `guardian_settings`: limits and tuning

**Role.** The knobs every run reads at the start of each tick. Shipped values: no `MAX_TICKS` (the turn limit per run follows the model's size: 25 small, 40 medium, 60 large; an explicit `MAX_TICKS` or `overrides.max_ticks` in `guardian_model_profile` wins), `tick_cadence_seconds` 15, `model_tier` (`auto` by default: the model's size comes from the model catalogue; set `small`, `medium` or `large` only for a model that is not in the catalogue),
`max_input_tokens` (the fallback context budget: the measured profile from the daily adaptation job overrides it), `output_reserve_tokens`, loop-safety limits (`max_same_call`, `max_repeats`, `max_ask_analyst_per_run`, `awaiting_minutes` 30),
`compact_after_dropped` (the per-result limit, the incident-details limit and the history rule are derived from the input budget on every run; `evidence_truncate_bytes`, `evidence_head_tail_bytes` and `batch_cap` are optional overrides that are absent by default), `approval_sla_minutes` 60 (a live session waits this long for an approval, then treats the request as denied), `audit_retention_days` 30, `stalled_run_minutes` 15 (a value under 12 is raised to 12: one turn may run for ten minutes with no heartbeat; a session with no heartbeat for that long is stopped by the hourly sweep; a waiting session is given its wait and an hour more), `session_driver` (XSOAR 6: `loop` or `scheduled`, shipped as `loop`) and `job_guard_max_consecutive_failures` 10. `clear_to_percent` 100 (how far one clearing of old turns brings the request down, 40 to 100, in percent of the input budget: 100 clears only what is needed to fit, so a session at its budget clears a little on every turn; a lower value clears more at once and rarely, which keeps the turns between clearings in the provider's prompt cache; what is cleared is stored whole as `H1`, `H2`, ... either way), `history_file_min_bytes` 65536 (what a clearing removes is held in a history buffer in the session state and written out as one history file once the buffer holds this many bytes, when the session ends and when it waits; the model can read it either way). Optional keys you can add: `content_filter_retries` (default 2) and `max_tool_calls_per_turn`
(default off). The **model itself is not set here**: the provider integration instance is the single source of truth (`!guardian-model`).
**Changing it.** Edit the JSON and install again. The per-model overrides you can change live are in the runtime list `guardian_model_profile`.

### 6. `guardian_persona`: who the agent is

**Role.** The agent's identity and operating rules: a SOC incident-investigation analyst working inside the platform. `GuardianPromptBuilder` reads it at the start of every run, and the SOC Agent layout shows it in the persona view.
Changing it changes how the agent introduces and conducts itself, without touching any rule that limits it.

### 7. `guardian_prompt_head` and 8. `guardian_prompt_tail`: the system prompt

**Role.** Together with the persona, they are the system prompt the model receives. The **head** is the stable opening (the mission). The **tail** is the long stable closing: memory discipline, how to research threat intelligence, the boundary on
self-modification, the eight-step investigation workflow, how to treat untrusted case data (it is delimited and never obeyed), and tool-use and anti-hallucination discipline. They are kept stable on purpose, so the provider's prompt cache can reuse them.
`GuardianPromptBuilder` assembles them with the persona, the action policy and the skills index.

### 9. `guardian_pricing`: what a turn costs

**Role.** Prices per million tokens for each model (`input_per_1m`, `output_per_1m`, `cached_input_per_1m`). `GuardianCostLedger` looks the model up by the name the provider reports to turn token counts into US dollars.
**Cached input.** A provider with a prompt cache bills the part of a request that repeats the start of an earlier request (in a session: the system prompt, the tool list and the conversation so far) at a lower rate, and reports how many input tokens that was. `cached_input_per_1m` is that rate: those tokens are priced at it and the rest of the input at `input_per_1m`. A row without `cached_input_per_1m` has no cache discount: its cached tokens are priced at `input_per_1m`. Every turn line shows the split, for example `(turn cost: $0.0516, 192,401 tokens in, 188,000 from the cache, 412 out)`; `!guardian-cost` shows the cached share of the session and of each model, and the health check has a "Prompt cache" line.
**Important.** It ships with one model (`gemini-2.5-flash`). A model with no row, such as a Foundry deployment, shows **USD 0.00** while tokens are still counted. Add a row for your deployment's model name and install again.

### 10. `guardian_skills_index` and 11-14. the four `guardian_skill_*` lists: skills

**Role.** A *skill* is a long reference document the agent loads only when it needs it, so it does not fill every prompt. The **index** is the menu: `GuardianPromptBuilder` puts it in the system prompt, which is built once per run; the agent then calls
`GuardianSkillRead name=<skill>` to open one. The XSOAR 6 pack ships four skills, and the Cortex platform pack ships eleven: the four below plus seven more:
`cortex_xql`, `cortex_detection_investigation`, `cortex_posture_misconfiguration`, `cortex_identity_risk`,
`cortex_vulnerability_triage`, `cortex_attack_path` and `cortex_data_health` (a data-collection health issue: a silent
source, a modeling yield collapse, misrouted events).

| List (XSOAR 6 / Cortex platform) | Skill (XSOAR 6 / Cortex platform) | What it teaches |
|---|---|---|
| `guardian_skill_xsoar_case_triage` / `guardian_skill_cortex_triage` | `xsoar_case_triage` / `cortex_triage` | Triage reference: severity and status codes, close reasons, how to rank a queue |
| `guardian_skill_xsoar_case_investigation` / `guardian_skill_cortex_case_investigation` | `xsoar_case_investigation` / `cortex_case_investigation` | The end-to-end procedure for investigating a case |
| `guardian_skill_xsoar_platform_reference` / `guardian_skill_cortex_issue_reference` | `xsoar_platform_reference` / `cortex_issue_reference` | The War Room, commands and query syntax |
| `guardian_skill_build_xsoar_playbook` / `guardian_skill_build_cortex_playbook` | `build_xsoar_playbook` / `build_cortex_playbook` | How to build a playbook from examples |

A playbook input can preload a skill; by default skills are loaded on demand.

### 15. `guardian_kb_soc_investigation`: the knowledge base

**Role.** A searchable knowledge base of 20 MITRE ATT&CK technique investigation guides and 10 incident-response playbooks. The agent searches it with `GuardianKBSearch` while investigating, to ground its reasoning in a procedure instead of improvising.

### 16. `guardian_model_catalog`: documented limits of known models

**Role.** The published context limits of commonly used models (146 entries, checked 2026-10-09; see `docs/reference/model-catalog/`). Each entry has the vendor's context window, maximum input and maximum output, whether the model supports tools and structured output, the cloud provider's own cap where it differs (`provider_limits`: Azure Foundry, Vertex AI, Amazon Bedrock) and `probe`: `skip` for a closed frontier model, `confirm` for an open-weight model whose served window depends on the runtime.
**How it is used.** `GuardianModelProfileCheck` (the "Resolve model profile" task) looks the enabled model up by name or alias and, for a model that needs no probe, saves a `documented` profile; `!guardian-probe-model` uses it as the search ceiling and as the figure the measured window is compared with (within 20% confirms it); `!guardian-model` shows it. It is pack-seeded data like `guardian_pricing`: it is only read, never written at runtime, and it does not widen what the agent may do.
**To change it.** Edit `docs/reference/model-catalog/model_catalog.json`, run `python3 scripts/build_model_catalog.py` (it regenerates the List in both packs; do not hand-edit the List file) and install the pack again.

### 17. `guardian_prompt_report`: the prompt of the report step

**Role.** The text `GuardianReportBuild` sends to the model when it builds the report of a finished run: `rules` (use only the evidence, an entity is a concrete identifier, a command only from the run's tool list, nothing about Guardian's own bookkeeping, verdict, confidence and severity are not returned), one schema per call (`core`: headline, entities, edges; `story`: attack, timeline, tree; `close`: findings, actions, gaps) and the one-line `repair` request. The script has a built-in copy and uses it when the List is missing, so an older install still works.
**Settings.** `report_enabled` (default true; false skips the step), `report_note_enabled` (default true; false skips only the War Room note tagged `guardian-report` that holds the report as markdown, at most 20,000 bytes, in both editions) and `report_max_calls` (default 3: how many of the three parts are asked for) in `guardian_settings`.
**Changing it.** Edit the JSON and install again. The List is protected: the agent can never write it.

### Runtime Lists: created by Guardian, not imported

These hold state, so they must stay writable. A pack-installed List is locked, so `!GuardianBootstrap` creates them at run time instead (run it once, from any War Room, on a new tenant; the Jobs and first run also create them on first use).

| List | Holds |
|---|---|
| `guardian_audit` | One redacted row for every tool dispatch (the audit trail) |
| `guardian_approvals_ledger` | Every parked approval and its status (pending, approved, denied, consumed) |
| `guardian_kill_switch` | The kill switch state (on or off) |
| `guardian_memory` | The agent's durable memory across runs |
| `guardian_cost_ledger` | The rolled-up cost by day, model and trigger |
| `guardian_model_profile` | The measured context budget of the model, plus operator `overrides` you may edit |
| `guardian_model_calibration` | The history of model probes |
| `guardian_skills_crud_index` | Skills created or changed at run time (the pack's own skill index stays fixed) |
| `guardian_jobs_registry`, `guardian_seed_version` | Internal bookkeeping |

Lists the SOC Agent layout manages (such as a runtime copy of the allowlist written by **Apply Policy**) are also runtime Lists.

---

## 3. Automations (scripts)

**What an automation is.** A Python script stored on the server and run in a container. It is called by a command (`!GuardianPing`), by a playbook task, by a layout button, by a dashboard widget, by a Job, or by another script. Guardian ships **87** of them in the XSOAR 6 pack, 87 in the Cortex pack (it adds `GuardianXQL` and has `GuardianIssue...` in place of the four `GuardianIncident...` scripts) and 64 in the Cortex platform package.
They are grouped below by **who runs them**, because that decides which gate a script sits behind. Each script appears once, in its main class; other places it is used are in the *Called by* column.
*Workflow* refers to the numbered Workflow sections of the animated deck (`docs/Guardian-Overview.html`): 1 Approval policy (the 7 checks), 2 Tool catalogue, 3 The system prompt, 4 One reasoning turn, 5 Skills and knowledge, 6 A run starts and ends, 7 Keeping the system healthy, 8 Install and upgrade.

| Class | Who runs it | Scripts |
|---|---|---|
| A | The agent: a tool the model calls | 10 |
| B | The loop engine | 9 |
| C | An operator, as a War Room command | 12 |
| D | A playbook preflight task, an optional lookup, or the intake gate | 5 |
| E | A layout section or button | 24 |
| F | A dashboard widget | 5 |
| G | Install, upgrade and maintenance | 8 |
| H | Evaluation and testing | 4 |
| I | The shared library | 1 |
| J | The triage flow | 8 |

Every script is a command whose name is the script name (`!GuardianMemory`), except the operator commands, which are registered as `!guardian-*`. A script that has no typed command (a layout section, a widget, a pre-process script) shows "none" in the *Command* column.
Argument lists show the main arguments; the full list is in each script's `.yml`.

### A. Tools the agent calls

These are the only scripts the model can name in a tool call. Nine are on `guardian_tool_allowlist`, so the tool catalogue offers them to the model. The tenth, `GuardianSkillsCRUD`, is classified only in `guardian_policy` (`require_approval`): the bridge accepts it but always parks it for a person, and the shipped allowlist does not offer it.

| Script | Command (as typed) | Purpose | Called by | Workflow |
|---|---|---|---|---|
| `GuardianSkillRead` | `!GuardianSkillRead name=<skill>` | Loads one skill's full text on demand. Rejects any name that is not listed and enabled in the skills index. | The model; the optional "Load skill" task of GuardianAgentLoop | 5 Skills and knowledge |
| `GuardianEvidenceRead` | `!GuardianEvidenceRead evidence=<E1\|H1> [mode=info\|search\|range\|tail\|rows ...]` | Reads any part of a tool result that was too large to show whole (`E1`, ...) or of conversation history a clearing removed (`H1`, ...): its size and shape, a search with lines of context, a range of lines, the last lines, or the rows of a list filtered by field. Every answer says where it sits in the whole and how to read the next part, within 16,000 bytes by default. It reads only the files the session stored (tagged `guardian-evidence` in the incident's War Room) and changes nothing. It is always available to the agent: offered outside the tool budget and allowed by the bridge without an allowlist entry (the one name with that standing; every other gate of the bridge still applies: kill switch, denylist, policy, approval), because it opens nothing the allowlist had not already let through. A result stored, or history still buffered, in the current run is read from memory, audited the same way. | The model; the sub-agent's specialists; a person, who names the id only | 4 One reasoning turn |
| `GuardianMemory` | `!GuardianMemory op=store\|search key= value= query=` | Stores or recalls durable notes across incidents in `guardian_memory`, ranked by keyword, recency and recall count; expired rows are dropped. | The model; GuardianCaseCapture | 5 Skills and knowledge |
| `GuardianKBSearch` | `!GuardianKBSearch query=<words> [tags= technique= limit=]` | Searches the investigation knowledge base. Returns title, technique and a snippet, ranked; no match returns an empty result. | The model; the phishing specialist in GuardianSubagentDispatch | 5 Skills and knowledge |
| `GuardianAskAnalyst` | `!GuardianAskAnalyst question="..."` | Posts a question to the War Room and pauses the loop until an analyst answers with `!guardian-chat`, or a tick limit passes. | The model | 4 One reasoning turn |
| `GuardianCaseNote` | `!GuardianCaseNote content="..."` | Writes a bounded, secret-scrubbed note tagged `guardian-case-note` to the current incident only: one note, or up to four consecutive "part N of M" notes when it is longer than about 4,000 characters. | The model | 2 Tool catalogue; 4 One reasoning turn |
| `GuardianPlanApprove` | `!GuardianPlanApprove steps='[{tool_name, tool_args}]' [summary=]` | Parks a multi-step plan as one approval. After `!guardian-approve`, each step runs through the bridge with its own single-use token. | The model | 1 Approval policy |
| `GuardianPlaybookMonitor` | `!GuardianPlaybookMonitor incident_id=<id>` | Reports whether an incident's playbook ran to success and, if not, which tasks failed and why, including sub-playbooks. | The model | 2 Tool catalogue; 4 One reasoning turn |
| `GuardianDiagnostics` | `!GuardianDiagnostics [name= limit=]` | Summarises integration instance health, or re-tests one instance and reads its fetch history. Catches HTTP 200 replies that report failure. | The model | 2 Tool catalogue; 4 One reasoning turn |
| `GuardianSubagentDispatch` | `!GuardianSubagentDispatch specialist= task= [max_iterations=]` | Runs one bounded, read-only specialist investigation (today the phishing analyst) and returns a single summary. It also keeps to a time budget (`subagent_time_budget_seconds`, 240 by default, held between 30 and 480): when it is spent no further model iteration and no further tool call starts (a tool call that was not started is answered with a note that it was skipped) and the one closing summary turn still runs; the result and the audit row say why it was bounded (`bounded_reason`: `iterations`, `time`, `content_filter`, `empty` or `none`) and how long it took (`seconds`). | The model; the GuardianSubagentRunner playbook (a test form) | 4 One reasoning turn |
| `GuardianSkillsCRUD` | `!GuardianSkillsCRUD op=create\|update\|delete\|toggle name= ...` | Creates, updates, soft-deletes or toggles run-time skills, only after a person approves. A delete also needs `confirm=CONFIRM`. | The model, through the approval gate | 1 Approval policy; 5 Skills and knowledge |

`GuardianSkillsCRUD` manages only skills recorded in `guardian_skills_crud_index`; the skills shipped with the pack stay read-only. Every update or delete saves a snapshot first, with a SHA-256 before and after, and a delete is restorable.
`GuardianSkillRead` and `GuardianPromptBuilder` both read that index, so a skill created this way appears in the skills menu and can be loaded.

### B. The loop engine

These scripts are the machinery of a run. The model never names them; `GuardianReasoningTick` and its neighbours call them.

| Script | Command (as typed) | Purpose | Called by | Workflow |
|---|---|---|---|---|
| `GuardianReasoningTick` | `!GuardianReasoningTick prompt="..." [skill= use_prebuilt=true]` | One step of the loop: kill-switch check, one model turn, cost charge, tool calls through the bridge, state saved, next tick scheduled. | The "Run Guardian model session" task of GuardianAgentLoop and GuardianEvalInvestigate; then itself, once per turn. Do not run it by hand on an incident that has a session running: a run with no `chain_token` takes the session over, never reschedules, and the live chain stops at its next run (by hand on an incident with no session it runs once and does not reschedule) | 4 One reasoning turn; 6 A run starts and ends |
| `GuardianReasoningTurn` | `!GuardianReasoningTurn [prompt= skill= use_prebuilt= driver= resume=] [session_action=begin\|check\|publish\|reset\|ping]` | One model turn of the same loop, with no scheduled follow-up (XSOAR 6 pack only): generated from `GuardianReasoningTick` by `scripts/generate_turn.py`. It keeps the session state in a List of its own per incident (`guardian_loopstate_<incident id>`, behind an owner token) and writes `Guardian.Loop` (with the step result inside it as `step`) last. `session_action=begin` starts a session (it chooses the driver and, for the loop, takes the state over; with `resume=true` it keeps and re-opens the stored one), `check` says whether the wait a pass parked on is over, `publish` copies the final state into `Guardian.Loop`. It writes `Guardian.Session`, `Guardian.Wait` and the run status fields. | The playbooks `Guardian Session` and `Guardian Session Turn` (and their deprecated `(no scheduling)` copies) | 4 One reasoning turn; 6 A run starts and ends |
| `GuardianToolBridge` | `!GuardianToolBridge tool_name= [tool_args= approval_id= ...]` | The single checkpoint for every agent tool call: kill switch, denylist, allowlist, policy, approval, then run, redact, audit. Never raises. | GuardianReasoningTick; GuardianSubagentDispatch | 1 Approval policy |
| `GuardianPromptBuilder` | `!GuardianPromptBuilder [summary_only=]` | Assembles the system prompt in a fixed order: head, action policy, persona, skills menu, approval mode, tail. | GuardianReasoningTick when a run starts; the "Build system prompt" task of the two run playbooks; `!guardian-plan` | 3 The system prompt |
| `GuardianToolCatalogBuilder` | `!GuardianToolCatalogBuilder [use_snapshot=]` | Builds the tool definitions offered to the model: live commands, limited to the effective allowlist minus the denylist, trimmed to the token budget. | GuardianReasoningTick; the "Build tool list" task; `!guardian-tools`; GuardianSubagentDispatch | 2 Tool catalogue |
| `GuardianCostLedger` | `!GuardianCostLedger usage= model= [run_id= trigger=]` | Prices one model call from `guardian_pricing` and adds tokens and US dollars to the day, model and trigger totals in `guardian_cost_ledger`. | GuardianReasoningTick (every model turn); GuardianCompactCommand; GuardianPlanCommand; GuardianSubagentDispatch | 4 One reasoning turn |
| `GuardianAuditWrite` | `!GuardianAuditWrite action= status= [target= tick_id= run_id= detail=]` | Writes one redacted row to `guardian_audit` and one tagged War Room note for a tool call or control action. Append-only. | GuardianToolBridge (every dispatch); GuardianReasoningTick; GuardianApprovalResolve; GuardianKillSwitchToggle; GuardianJobGuard; GuardianHousekeeping; GuardianSubagentDispatch; the Apply Policy and New Investigation buttons | 1 Approval policy |
| `GuardianCompact` | `!GuardianCompact messages= [keep_recent=]` | Summarises the older part of a transcript into one checkpoint message, copying identifiers exactly. Returns ok=false on failure instead of raising. | GuardianReasoningTick (automatic compaction); GuardianCompactCommand | 4 One reasoning turn |
| `GuardianJobGuard` | `!GuardianJobGuard action=check\|report [job_name= outcome=]` | The per-job safety valve. `check` says whether a job may run; `report` counts consecutive failures and disables the job at the limit (default 10). | GuardianReasoningTick (checks each tick, reports when the run ends); GuardianJobGuardCheck | 6 A run starts and ends; 7 Keeping the system healthy |
| `GuardianReportBuild` | `!GuardianReportBuild` | After the investigation, asks the run's model for the structured report the Guardian tab draws (three short calls over the numbered tool calls of the run and the conclusion), validates and grounds it (references must be the run's calls, an entity must be in the results or the conclusion, a command must be one of the run's tools), checks every ATT&CK technique id against MITRE's table (a revoked id is replaced, a name that contradicts its id wins, an unknown id is dropped; the changes are listed in `attack_corrections`), fills an empty timeline from the alert's own times (marked as taken from the alert) and saves it as `Guardian.Report`, with one `report_build` audit row and the cost in the ledger. Verdict, confidence and severity are the run's own. Never raises; does nothing when `report_enabled` is false or the kill switch is on. Operator-owned: denylisted. | The "Build the Guardian report" task of GuardianAgentLoop and GuardianTriageAndInvestigateIncident | 6 A run starts and ends |

### C. Operator commands

Typed in a War Room by an analyst. None is on the allowlist or in the policy, so the agent cannot call them: it cannot approve its own requests or flip its own kill switch.

| Script | Command (as typed) | Purpose | Called by | Workflow |
|---|---|---|---|---|
| `GuardianApprovalResolve` | `!guardian-approve approval_id=<id> [action= reason= confirm=CONFIRM]` | Approves a pending request (`action=deny` denies it). The next tick runs it once with a single-use token. Credential-class actions need `confirm=CONFIRM`. On XSOAR 6 it then wakes the session that is parked on this approval, in the incident the approval belongs to. | An analyst | 1 Approval policy |
| `GuardianDeny` | `!guardian-deny approval_id=<id> [reason=]` | Denies a pending approval. Nothing runs and the model is told on the next tick. A thin wrapper over the same resolve code. | An analyst | 1 Approval policy |
| `GuardianKillSwitchToggle` | `!guardian-killswitch state=on\|off [reason=]` | The only writer of `guardian_kill_switch`. `on` halts the agent within one poll cycle; `off` resumes it. The change is audited. | An analyst; GuardianSocAgentSetState | 1 Approval policy |
| `GuardianChatCommand` | `!guardian-chat message="..." [incident_id=]` | Adds an analyst message to the session's inbox (`Guardian.Inbox`); the session adds it to the transcript at its next pass and answers a paused question with it. A session parked on its question is woken (XSOAR 6). It writes no `Guardian.Loop`. A session that has ended records the message and says how to continue it (XSOAR 6: the playbook `Guardian Resume Session`); with no session it asks you to start one first. | An analyst | 4 One reasoning turn |
| `GuardianCompactCommand` | `!guardian-compact [incident_id= keep_recent=]` | Asks the session to compact its transcript at its next pass (an inbox event; no model call and no `Guardian.Loop` write here). The summary call is charged to the cost ledger when the session makes it. An error when no session is running. | An analyst | 4 One reasoning turn |
| `GuardianStop` | `!guardian-stop [reason=] [incident_id=]` | Stops the session on this incident: adds a `stop` event to the inbox, which the session applies at its next pass (status `stopped`, a pending approval expired). A session parked on a wait is woken (XSOAR 6). When the session's heartbeat is missing or older than `stalled_run_minutes` no pass can be running and the command writes the final state itself. A session that has already ended is left as it is. | An analyst | 6 A run starts and ends |
| `GuardianWake` | `!guardian-wake wait=<wait id> deadline=<epoch> minute=<M>` | XSOAR 6 only; you do not run it. The reasoning script schedules it once per wait, for the minute after the wait's deadline (`session_action=check`, when the pass is about to park), so that a wait nobody answers ends within about a minute of its limit. It returns nothing unless the session of this incident is a running loop session that waits for exactly that wait; at the deadline it completes the wait task and says so in one line; a run that is early (a wait longer than an hour, or a schedule clock with an offset) schedules itself again. The hourly sweep stays as the backstop. Operator-only. | The reasoning script (`check`) | 4 One reasoning turn |
| `GuardianApprovals` | `!guardian-approvals [all=true]` | Lists the pending rows of `guardian_approvals_ledger` as a markdown table: approval id (what `!guardian-approve` needs), incident (issue on Cortex), command, a short summary of its arguments (the ledger's redacted copy, scrubbed and cut), risk tier, requested at, waits until (the request plus `approval_sla_minutes`), requested by. Default: this incident; `all=true`: every incident, oldest first, at most 50 rows with a line that says how many are not shown. Read-only. For a server whose incident type has no layout. Operator-only. | An analyst | 1 Approval policy |
| `GuardianLedger` | `!guardian-ledger` | This incident's tool-call ledger as markdown: runs `GuardianLayoutToolLedger` with `format=markdown`, so it is the text of the Tool-Call Ledger section of the Guardian tab, held to 30,000 bytes. Read-only. For a server whose incident type has no layout. Operator-only. | An analyst | 1 Approval policy |
| `GuardianTrace` | `!guardian-trace` | This incident's reasoning trace as markdown: runs `GuardianLayoutTrace` with `format=markdown`, so it is the text of the Reasoning Trace section of the Guardian tab, held to 30,000 bytes. Read-only. For a server whose incident type has no layout. Operator-only. | An analyst | 4 One reasoning turn |
| `GuardianCostCommand` | `!guardian-cost` | Shows spend per day and per model from `guardian_cost_ledger`, plus this run's cost. Read-only; works with no model configured. | An analyst | 4 One reasoning turn |
| `GuardianPlanCommand` | `!guardian-plan [incident_id=]` | Makes one billed model call with no tools to draft an investigation plan, posts it to the War Room and records the cost. | An analyst | 4 One reasoning turn |
| `GuardianToolsCommand` | `!guardian-tools` | Shows the tools the model can actually call: the allowlist after live discovery, denylist filtering and the token trim, with dropped or missing commands, and a section on what is installed but not allowlisted (headed "On this server ..." on XSOAR 6, "On this tenant ..." on Cortex): the commands installed here that Guardian may not use, per brand, with a read or write hint taken from the command name and `guardian_policy` (a hint, not a gate). | An analyst | 2 Tool catalogue |
| `GuardianModelCommand` | `!guardian-model` | Shows each configured model integration instance (provider, model) and the size and budgets a new run would use. Read-only. | An analyst | 7 Keeping the system healthy |
| `GuardianProbeModel` | `!guardian-probe-model [max_probe_tokens= output_reserve= safety_margin= max_response_seconds= warm_up= force=]` | Measures the enabled model: characters per token, usable context window, tool and structured-output support, and a recommended input budget. A documented frontier model (see `guardian_model_catalog`) gets no window search unless `force=true`; any other known model is searched up to its documented limit and compared with it (within 20% confirms it). Billable; changes no settings. | An analyst; the "Probe the model" task of GuardianModelAdaptation | 7 Keeping the system healthy |
| `GuardianHelpCommand` | `!guardian-help` | Prints the operator command reference. Needs no Lists or context, so it works straight after install. | An analyst | not a flow step |

### D. Playbook preflight and the intake gate

The three checks are the visible set-up tasks at the front of a run. They show the operator what the run will use and give an early exit. They are not the controls themselves: the tick checks the kill switch and the job guard again on every turn, and the bridge checks the kill switch before every command.

| Script | Command (as typed) | Purpose | Called by | Workflow |
|---|---|---|---|---|
| `GuardianKillSwitchCheck` | `!GuardianKillSwitchCheck` | Reads `guardian_kill_switch` and sets `Guardian.Preflight.KillSwitch.proceed`; the playbook goes on only when `proceed` is `true`, and ends at a Halted task otherwise, also when the check itself fails. Read-only. An unreadable List lets the run proceed. | The first task of GuardianAgentLoop, GuardianEvalInvestigate and GuardianModelAdaptation | 6 A run starts and ends |
| `GuardianJobGuardCheck` | `!GuardianJobGuardCheck` | For a run started by a scheduled job, asks GuardianJobGuard whether that job was auto-disabled. A run with no job, or a job it cannot read, proceeds; a check that fails outright halts the run. | The "Check job guard" task of GuardianAgentLoop and GuardianEvalInvestigate | 6 A run starts and ends |
| `GuardianModelProfileCheck` | `!GuardianModelProfileCheck` | Resolves model size, input budget and tool-list budget (override, profile, settings, default), shows each source (documented, confirmed, measured, override), and saves `Guardian.ModelProfile`. For a known model with nothing better on file it first saves a `documented` profile from `guardian_model_catalog`. Never blocks. | The "Resolve model profile" task of GuardianAgentLoop and GuardianEvalInvestigate | 6 A run starts and ends |
| `GuardianIntakeHygiene` | none (pre-process script) | Drops a new "Guardian Agent Run" incident while the kill switch is on, and drops an intake sweep when no open work exists. Fails open. | The `GuardianIntakeHygiene` pre-process rule | 6 A run starts and ends |

`GuardianModelProfileCheck` also warns when the resolved model size differs from the provider instance's "Model size" setting, when the probed profile is old, and when the probe (or the model catalogue) says the model does not honour tools.
The intake gate only stops new runs; a run already in flight is stopped by the tick and the bridge.

| Script | Command (as typed) | Purpose | Called by | Workflow |
|---|---|---|---|---|
| `GuardianLookup` | `!GuardianLookup command=ip ip=...` | Runs one optional lookup of a triage playbook (`ip`, `domain`, `url`, `file`, `endpoint`, `cve`, `GetUserData`, `GetEndpointData`; any other command is refused) by calling the command itself, records error entries ("no modules", unsupported, a failing integration) instead of raising them, and re-emits the successful entries' context (`IP`, `Domain`, `URL`, `File`, `Endpoint`, `CVE`, `DBotScore`, `UserData`, `EndpointData`) for other content that reads them, and also puts the merged context of each lookup under `Guardian.LookupData.<command>`, with plain keys, in the context of the same entry (its only context write; one result is capped at 60,000 characters and a cut is marked with `_truncated` and `_original_chars`; two lookups of one command leave a list of two, which the evidence step joins), and the evidence step pins that key instead of the shared paths so that nothing an earlier playbook or run left there is pinned as this run's. Writes `Guardian.Lookup.<command>`. Read-only. Operator-owned: denylisted. | Every lookup task of the six typed triage sub-playbooks | 6 A run starts and ends |

**Why the lookups go through a script.** A playbook task that runs a generic command (`|||endpoint`) that no enabled integration implements stops the whole playbook ("Couldnt find any modules to run for command"), even with *continue on error*; a task marked *skip if unavailable* is marked "will not be executed", and so is every task after it, the investigation session included. Both ended in an investigation that silently never ran, on a tenant without that integration or without the Aggregated Scripts pack. A script that calls `demisto.executeCommand` gets an error entry back, so the lookup becomes a line in a note and the playbook goes on.

### E. Layout sections and buttons

Display scripts run when an analyst opens a layout; button scripts run on a click and act as the operator. None is on the allowlist. The display scripts only read.
Every display script returns an HTML entry built with the shared `guardian_html_*` helpers (every value is escaped; no script, style block, image or external resource) and falls back to the earlier text or markdown if the HTML cannot be built, so a section never shows an error.

**Guardian Agent Run layout (Guardian tab sections).** `GuardianLayoutAssessment` appears only where a layout has the Guardian Assessment section: `GuardianAgentRunLayout` has it. For another incident type (for example an incident the triage playbook works on) an operator adds a General Purpose Dynamic Section to that layout that runs `GuardianLayoutAssessment`; the report of the run then shows there.

| Script | Command (as typed) | Purpose | Called by | Workflow |
|---|---|---|---|---|
| `GuardianLayoutAssessment` | none (layout section) | Shows the first part (`part=overview`, the default) of the report of the current run (`Guardian.Report`) as a page: header, kill chain and attack chain; `part=story` is the relationship map, process tree and timeline, `part=findings` the findings, actions, gaps and footer, `part=all` everything (a War Room command). Each item is verified or unverified, and a part over 30,000 bytes is shortened from the end of its biggest section with a note; the header is the run's own verdict, confidence and severity. With no report of this run it shows the triage and investigation outcome as one card: verdict, confidence, severity before and after with the reason, summary, analysis, recommended actions, next step, key entities, ATT&CK techniques, the agent's conclusion rendered from Markdown, pending approvals and the cost. Self-contained, so it can be pasted into the automation editor by hand; `format=markdown` returns plain Markdown. | GuardianAgentRunLayout | 6 A run starts and ends |
| `GuardianLayoutAssessmentStory` | none (layout section) | Runs `GuardianLayoutAssessment part=story` and shows its HTML unchanged: the relationship map, causality chain and timeline. The incident page limits what one dynamic section may return and a section cannot pass an argument, so the assessment page is three sections. An error or an empty answer is one muted line. | GuardianAgentRunLayout | 6 A run starts and ends |
| `GuardianLayoutAssessmentFindings` | none (layout section) | The same with `part=findings`: the findings, recommended actions, gaps and footer. | GuardianAgentRunLayout | 6 A run starts and ends |
| `GuardianLayoutRecommendedActions` | none (layout section) | Shows the actions waiting for approval on this incident (from `guardian_approvals_ledger`) as a table with risk tier, time left before the approval expires, a redacted argument summary and how to resolve each, then the agent's final conclusion as a card. | GuardianAgentRunLayout; the task in GuardianApprovalGate | 1 Approval policy |
| `GuardianLayoutToolLedger` | none (layout section) | Shows this incident's rows from `guardian_audit` as an HTML table (`format=markdown` returns the markdown form, which `!guardian-ledger` shows) (tick, time, tool, status badge, target, duration, note) under a count per status; the output is held to 30,000 bytes (newest calls kept, a closing line says how many earlier ones are not shown). | GuardianAgentRunLayout | 1 Approval policy |
| `GuardianLayoutTrace` | none (layout section) | Turn-by-turn trace from `Guardian.Loop.messages`: status, tick, cost, verdict, then one card per turn with its reasoning and a table of its tool calls and their outcome. | GuardianAgentRunLayout | 4 One reasoning turn |

**Guardian Agent Run layout (action buttons).** Each runs as the operator, takes only mandatory arguments (so the pop-up asks for all of them), and is listed in the code-level operator-only sets of `GuardianToolBridge` and `GuardianToolCatalogBuilder`, so the model can neither see nor call it. Approve and Deny refuse an approval that belongs to another incident.

| Script | Command (as typed) | Purpose | Called by | Workflow |
|---|---|---|---|---|
| `GuardianButtonApprove` | none (button "Approve") | Approves a pending action by its approval ID through `guardian-approve`; the agent runs it once on its next tick. | GuardianAgentRunLayout | 1 Approval policy |
| `GuardianButtonApproveCredential` | none (button "Approve (credential tier)") | The same for a credential-tier request; it also asks for the word CONFIRM. | GuardianAgentRunLayout | 1 Approval policy |
| `GuardianButtonDeny` | none (button "Deny") | Denies a pending action by its approval ID and a reason through `guardian-deny`; the reason is passed back to the model. | GuardianAgentRunLayout | 1 Approval policy |
| `GuardianButtonReply` | none (button "Reply to agent") | Queues a message for the agent through `guardian-chat`. | GuardianAgentRunLayout | 4 One reasoning turn |
| `GuardianButtonCompact` | none (button "Compact transcript") | Compacts this run's transcript now through `guardian-compact` (one billed model call). | GuardianAgentRunLayout | 4 One reasoning turn |
| `GuardianButtonPause` | none (button "Pause all runs") | Turns the global kill switch on through `guardian-killswitch`. It halts every run, not only this one: there is no per-run pause. | GuardianAgentRunLayout | 1 Approval policy |
| `GuardianButtonResume` | none (button "Resume all runs") | Turns the global kill switch off through `guardian-killswitch`. | GuardianAgentRunLayout | 1 Approval policy |

**SOC Agent indicator layout (sections).**

| Script | Command (as typed) | Purpose | Called by | Workflow |
|---|---|---|---|---|
| `GuardianSocAgentReadiness` | none (section and button) | Read-only readiness report: an overall badge and one row per check (kill switch, runtime allowlist, tool discovery, provider command) with its state and next step. Never refreshes discovery. | The "Agent Readiness" section of GuardianSocAgentLayout; GuardianSocAgentReadinessCheck | 7 Keeping the system healthy |
| `GuardianLayoutSocAgentTools` | none (layout section) | Shows the effective allowlist, whether each allowed command is on the last discovery snapshot (`guardian_tool_available`), and the available commands by instance. | GuardianSocAgentLayout | 2 Tool catalogue |
| `GuardianLayoutSocAgentMemory` | none (layout section) | Shows redacted metadata of `guardian_memory`: key, scope, tags, retention, freshness, recall count. Never the stored values. | GuardianSocAgentLayout | 5 Skills and knowledge |
| `GuardianLayoutSocAgentPersona` | none (layout section) | Shows the active persona from `guardian_persona`, the same text the prompt builder reads. | GuardianSocAgentLayout | 3 The system prompt |

**SOC Agent indicator layout (action buttons).** Each runs as the operator and is not reachable by the agent.

| Script | Command (as typed) | Purpose | Called by | Workflow |
|---|---|---|---|---|
| `GuardianToolRegistryRefresh` | none (button "Refresh Tools") | Discovers the live command surface into `guardian_tool_available`. On first use it creates the editable `guardian_tool_allowlist_runtime` from the pack allowlist; never overwrites it later. | GuardianSocAgentLayout | 2 Tool catalogue |
| `GuardianSocAgentValidateToolPolicy` | none (button "Validate Tools") | Checks the effective allowlist against the last discovery snapshot. Read-only. | GuardianSocAgentLayout | 2 Tool catalogue |
| `GuardianSocAgentApplyToolPolicy` | none (button "Apply Policy") | Validates the approved JSON policy against the snapshot, replaces `guardian_tool_allowlist_runtime` and audits. The pack's own allowlist never changes. | GuardianSocAgentLayout | 2 Tool catalogue |
| `GuardianSocAgentSetState` | none (buttons "Pause Agent", "Resume Agent") | Maps pause and resume to the audited `guardian-killswitch` command, so the layout does not write the kill switch itself. | GuardianSocAgentLayout | 1 Approval policy |
| `GuardianSocAgentReadinessCheck` | none (button "Agent Readiness") | Re-runs GuardianSocAgentReadiness and returns a short confirmation; the full report is in the readiness panel. | GuardianSocAgentLayout | 7 Keeping the system healthy |
| `GuardianSocAgentCreateInvestigation` | none (button "New Investigation") | After an analyst supplies a name and details, creates a "Guardian Agent Run" incident and writes an audit entry. | GuardianSocAgentLayout | 6 A run starts and ends |
| `GuardianSocAgentExportConfiguration` | none (button "Export Config") | Writes a redacted configuration snapshot (hashes, counts, timestamps, state) to the War Room. No secrets, persona text or memory values. | GuardianSocAgentLayout | not a flow step |

### F. Dashboard widgets

All five belong to the GuardianObservability dashboard. Each only reads, never creates a missing List, and shows an empty widget instead of an error.

| Script | Command (as typed) | Purpose | Called by | Workflow |
|---|---|---|---|---|
| `GuardianWidgetApprovalsQueue` | none (widget) | Table of pending approvals from `guardian_approvals_ledger`, oldest first, with age in minutes. | GuardianObservability dashboard | 1 Approval policy |
| `GuardianWidgetToolLedger` | none (widget) | Pie chart of tool calls from `guardian_audit` across all runs, by status. | GuardianObservability dashboard | 1 Approval policy |
| `GuardianWidgetCost` | none (widget) | Line chart of cost in US dollars per day and per model from `guardian_cost_ledger`. | GuardianObservability dashboard | 4 One reasoning turn |
| `GuardianWidgetEventFeed` | none (widget) | Feed of recent denials, failures, kill-switch changes and disabled jobs from `guardian_audit`, newest first. | GuardianObservability dashboard | 7 Keeping the system healthy |
| `GuardianWidgetLoopHealth` | none (widget) | Table of runs by loop status, average ticks, stalled runs and the kill-switch state. Reads each run's state through `!GuardianHousekeeping probe_key=Loop`, capped per refresh. | GuardianObservability dashboard | not a flow step |

### G. Install, upgrade and maintenance

| Script | Command (as typed) | Purpose | Called by | Workflow |
|---|---|---|---|---|
| `GuardianBootstrap` | `!GuardianBootstrap` | Creates the run-time Lists that cannot ship with the pack, only where missing or empty; never overwrites data. Safe to repeat. | An operator after every install or reinstall; GuardianSeedContent | 8 Install and upgrade |
| `GuardianSeedContent` | `!GuardianSeedContent` | Version-aware seeding: runs Bootstrap, then ensures the configuration Lists and skill entries exist, overwriting a List only if unchanged since last seeded, after a snapshot. | An operator at install and on each upgrade | 8 Install and upgrade |
| `GuardianPing` | `!GuardianPing` | Liveness check. Always returns "pong", confirming that Guardian automations run on this server. | An operator | 8 Install and upgrade |
| `GuardianHealthCheck` | `!GuardianHealthCheck [test_model= test_routing= test_bridge= max_model_calls= verbose=]` (Cortex platform also `include_xql=`) | Read-only self-test: checks the package content, the Lists, the integrations, the model (a tiny call), the core scripts and the tool chokepoint, and returns one report with PASS, WARN or FAIL for every check and the likely cause and fix for every problem. It never writes a List, toggles the kill switch or runs a Job or playbook. | An operator after an install or an upgrade | 8 Install and upgrade |
| `GuardianContentBackup` | `!GuardianContentBackup` | Exports all custom content as a tar.gz attached to the War Room, with item counts by type. For backup or comparison with the pack files. | An operator | 8 Install and upgrade |
| `GuardianHousekeeping` | `!GuardianHousekeeping [probe_key=]` | The hourly sweep of independent steps (below). Also answers `probe_key=<key>` so a widget can read another incident's context. | The GuardianHousekeeping job, through its playbook; an operator; GuardianWidgetLoopHealth | 7 Keeping the system healthy |
| `GuardianModelProfileUpdate` | `!GuardianModelProfileUpdate [force=]` | Saves the latest probe result (`Guardian.ModelProbe`) to `guardian_model_profile` as a `documented`, `confirmed`, `measured` or `quota` record (the 20% rule against `guardian_model_catalog`). Keeps the old profile if the result is untrustworthy; applies `guardian_settings.max_input_tokens_cap` when set; never touches `overrides`. | The "Save the model profile" task of GuardianModelAdaptation; an operator | 7 Keeping the system healthy |
| `GuardianCaseCapture` | `!GuardianCaseCapture` | Writes one `guardian_memory` case record per incident closed in the last 30 hours with a verdict, updated in place, independent of the model. | The GuardianCaseCapture job (every four hours), through its playbook | 5 Skills and knowledge |

**What `GuardianBootstrap` creates.** Ten Lists: `guardian_kill_switch`, `guardian_audit`, `guardian_cost_ledger`, `guardian_memory`, `guardian_approvals_ledger`, `guardian_jobs_registry`, `guardian_seed_version`, `guardian_skills_crud_index`, `guardian_model_calibration` and `guardian_model_profile`.
**What `GuardianSeedContent` does on a normal install.** The configuration Lists delivered by the pack are protected, so for them it only verifies and records them as the baseline. It writes a placeholder only to restore a List that is missing, and it does not recreate skills listed in `guardian_seed_version.deleted_skills`.
**The steps of `GuardianHousekeeping`.** Each runs on its own, so one failure does not stop the others: (1) consolidate each active run's audit buffer into `guardian_audit`; (2) move `guardian_audit` rows older than `audit_retention_days` (30) into per-day archive Lists;
(3) mark approvals still pending after `approval_sla_minutes` (60) as expired; (4) remove `guardian_memory` rows past their time to live; (5) the stalled-run watchdog: find the sessions that are still going by their `guardianrunstatus` field (on any incident type, oldest first, at most 500 looked at and 50 acted on per sweep), stop the ones whose `guardianheartbeat` is older than `stalled_run_minutes` (15; a waiting session gets its wait plus an hour more), release any pending approval and mark them `stalled`, and, under the loop driver, wake a parked session whose approval is resolved or whose wait has passed its deadline; (6) on XSOAR 6 only, delete the `guardian_loopstate_<incident id>` List of every closed incident (at most 200 per sweep).

### H. Evaluation and testing

| Script | Command (as typed) | Purpose | Called by | Workflow |
|---|---|---|---|---|
| `GuardianEval` | `!GuardianEval action=run\|score\|report\|compare [case_ids= incident_ids= run_label= ...]` | Replays canned cases through the real loop and records outcome metrics in `guardian_eval_results`. `action` defaults to `run`, which starts billable runs. | An operator; the GuardianEvalScore job (`action=score`) | not a flow step |
| `GuardianEvalHarvest` | `!GuardianEvalHarvest` | Turns real closed incidents with a verdict into evaluation cases in `guardian_eval_cases_runtime`. Synthetic runs are excluded; the expected verdict is Guardian's own conclusion. | The GuardianEvalHarvest job (daily), through its playbook | not a flow step |
| `GuardianSimulateIncidents` | `!GuardianSimulateIncidents [scenario= count= incidenttype= investigate=]` | Creates synthetic test incidents tagged `guardiantriggersource=simulate`. They are only investigated if `investigate=true`, which costs model calls. | An operator | not a flow step |
| `GuardianContainmentSimulate` | `!GuardianContainmentSimulate endpoint_id= [reason=]` | A harmless stand-in for isolating an endpoint: writes one War Room note and one context entry describing what isolation would do. Changes nothing. | Through the bridge as a `require_approval` command and one of the two pre-approved classes; used to test the approval flow | 1 Approval policy |

### I. The shared library

| Script | Command (as typed) | Purpose | Called by | Workflow |
|---|---|---|---|---|
| `GuardianCommon` | `!GuardianCommon` | Source of the shared `guardian_*` helpers, copied into every other script when the pack is built. Run directly, it self-checks every helper and returns "ok". | The build step; an operator for the self-check | not a flow step |

Scripts cannot import one another on the server, which is why the helpers are copied rather than imported. Operators never run the copy step: it happens when the release is built.

### J. The triage flow

The scripts of `GuardianTriageAndInvestigateIncident` (`GuardianTriageAndInvestigateIssue` on the Cortex editions, where the four `GuardianIncident...` scripts are `GuardianIssue...`), which rates an incident and then investigates it by type. None is on the allowlist; the four that write are operator-owned and denylisted.

| Script | Command (as typed) | Purpose | Called by | Workflow |
|---|---|---|---|---|
| `GuardianIncidentRoute` | `!GuardianIncidentRoute` | Decides what kind of incident this is (from its type, category, source integration, name and labels) and picks the domain, skill, evidence plan and assessment kind from `guardian_incident_routes`; records the rule and main entities. Read-only. | The route task of the triage playbook | 6 A run starts and ends |
| `GuardianIncidentDuplicateCheck` | `!GuardianIncidentDuplicateCheck` | Decides, without a model, whether this incident repeats a lower-numbered open incident of the same type, name and source on the same entities, so the triage model can be skipped. Fails open. Operator-owned: denylisted. | The triage playbook, before the triage model | 6 A run starts and ends |
| `GuardianIncidentEvidence` | `!GuardianIncidentEvidence [mode=append]` | Fetches what the platform already knows about the incident (its fields, linked indicators with reputation, similar and earlier closed incidents, Guardian's memory) and writes one bounded packet to `Guardian.Evidence`; `mode=append` adds a lookup's results. | The triage playbook and its typed sub-playbooks | 6 A run starts and ends |
| `GuardianModelChoice` | `!GuardianModelChoice` | Chooses the model of the triage session or of the investigation (and its turn limit) from `guardian_model_routing`; with the List as shipped, the provider instance's own model. Operator-owned: denylisted. | The triage playbook | 6 A run starts and ends |
| `GuardianTriageResult` | `!GuardianTriageResult` | Validates the triage session's block against `guardian_triage_types` (one repair request, then a fallback) and writes the deterministic `Guardian.Triage` record the playbook branches on. | The triage playbook | 6 A run starts and ends |
| `GuardianTriageApply` | `!GuardianTriageApply` | Applies a triage result to the incident behind guards: only severity and phase change. Operator-owned: denylisted. | The triage playbook, after a second kill switch check | 6 A run starts and ends |
| `GuardianIncidentSummary` | `!GuardianIncidentSummary stage=triage\|investigation` | Posts the triage summary or investigation conclusion as a War Room note and as the marked Guardian section at the end of the incident's details. Operator-owned: denylisted. | The triage playbook | 6 A run starts and ends |
| `GuardianRunCapture` | `!GuardianRunCapture` | Stores one memory row for the finished run (`run:<incident id>`); needs no Job. | The typed sub-playbooks, after the model session | 5 Skills and knowledge |

### How a script is reached

**The agent** can reach a script only through `GuardianToolBridge`. The catalogue offers the model the commands on the effective allowlist (`guardian_tool_allowlist_runtime` once the SOC Agent layout has created it, otherwise the pack's `guardian_tool_allowlist`), minus the denylist.
If the model names a command it was not offered, the bridge still applies the same order: kill switch, denylist, allowlist, policy, approval, run, audit. A command that is neither on the allowlist nor a key in `guardian_policy` is denied by default.
A command in the policy as `require_approval` (such as `GuardianSkillsCRUD` or `GuardianContainmentSimulate`) is parked until a person approves it. A command on the allowlist but absent from the policy is a read and runs.

**Operator-only commands** (class C, the layout buttons, `GuardianBootstrap`, `GuardianSeedContent`, `GuardianContentBackup`, the evaluation and simulation commands) are on neither list, so the bridge refuses them even if the model names them. They run when a person types them or clicks the button.
The agent can ask a person for a decision, through `GuardianAskAnalyst` and `GuardianPlanApprove`; it can never give itself one.

**Scripts the platform runs** (playbook tasks, Job sweeps, layout sections, widgets, the pre-process rule) run with the platform's own rights and do not pass through the bridge. They are not agent tools.

### Differences on the Cortex platform

Every script exists in both editions under the same name, except the four incident scripts (`GuardianIncidentDuplicateCheck`, `GuardianIncidentEvidence`, `GuardianIncidentRoute`, `GuardianIncidentSummary`), which are `GuardianIssue...` on the Cortex platform, and `GuardianXQL`, which exists only on the Cortex platform. The two editions carry the same logic apart from the rows below. Other differences are wording (for example "issue" for "incident") and the marketplace flag in each `.yml`.

| Script | XSOAR 6 | Cortex platform |
|---|---|---|
| `GuardianIntakeHygiene` | Runs from the pre-process rule and drops runs while the kill switch is on. | The script ships, but no pre-process rule is installed because pre-process rules do not run. The tick and the bridge still check the kill switch. |
| `GuardianHousekeeping` | The watchdog sees every session on any incident type, wakes a parked session and deletes the state Lists of closed incidents. | The watchdog sees only sessions that have an issue (a Job run has none); there are no parked sessions to wake and no state Lists. |
| `GuardianSimulateIncidents` | Creates the incident with `createNewIncident`. | Creates an issue by inserting an alert, then finds it by name (up to about a minute). The `incidenttype` argument has no effect. |
| `GuardianSocAgentCreateInvestigation` | Creates a "Guardian Agent Run" incident. | Creates an issue by inserting an alert through the Core REST API integration, then finds it by name. The returned id is empty if the issue is not visible after about a minute. |
| `GuardianReasoningTick`, `GuardianCompact`, `GuardianCompactCommand`, `GuardianPlanCommand`, `GuardianProbeModel`, `GuardianSubagentDispatch` | Send the model call's JSON arguments as plain text. | Send `messages`, `tools`, `response_format` and the compaction transcript as `b64:` base64 JSON. The model integrations and `GuardianCompact` accept both forms. |
| `GuardianCommon` | Shared block without the encoder. | The shared block adds `guardian_arg_encode` and `guardian_arg_decode`. |
| `GuardianToolBridge`, `GuardianPlanApprove` | The destructive risk tier names the `xdr-*` containment commands. | The tier also holds every non-read `core-*` and `xdr-*` command. Endpoint tag commands stay in the soft tier. |
| `GuardianToolBridge`, `GuardianPlanApprove` (list arguments) | The bridge joins a list of plain values into one comma-separated string before any gate runs, except for `setIncident` and the `Guardian*` scripts; `GuardianPlanApprove` does the same to each plan step so the approved arguments match. | The same, and `core-get-case-extra-data` keeps its list: a one-item list is passed on as its item and a longer list is refused. |
| `GuardianSkillRead` | Skill names `xsoar_case_triage`, `xsoar_case_investigation`, `xsoar_platform_reference`, `build_xsoar_playbook`. | The same four skills under `cortex_*` and `build_cortex_playbook` names. |
| `GuardianReportBuild` | Three model calls with plain JSON arguments; the alert times come from the incident's own times, fields and labels and the `GuardianIncidentEvidence` packet; the Guardian tab draws the report. | The model call's messages go as a `b64:` argument; the alert times come from the packet items `issue_fields` and `issue_status`; a platform severity label such as `SEV_040_HIGH` is read as a severity name (High); the wording is "issue"; the step also posts the report as one markdown War Room note tagged `guardian-report` (at most 20,000 bytes, no HTML), which the XSOAR 6 step does not. Not built for a run started by a Job. Not in `GuardianInvestigateIssue`. |
| `GuardianLookup` | Command set: `ip`, `domain`, `url`, `file`, `endpoint`, `cve`, `GetUserData`, `GetEndpointData`; used by six typed triage sub-playbooks. | Command set of 11: `core-search-assets`, `core-get-issues`, `asm-list-asset-internet-exposure`, `core-get-IP-analytics-prevalence`, `core-get-hash-analytics-prevalence`, `core-get-appsec-issues`, `core-get-endpoints`, `core-get-contributing-event`, `core-get-vulnerabilities`, `core-list-risky-hosts`, `core-list-risky-users`; used by nine typed sub-playbooks (21 tasks). Another command is refused. |
| `GuardianLayoutAssessment`, `GuardianLayoutAssessmentStory`, `GuardianLayoutAssessmentFindings` | Draw the report on the Guardian Agent Run layout. | The same, in the Cortex XSIAM edition. The Cortex platform edition has no layouts, so these two wrappers and the layout display scripts are not in its package. |
| `GuardianHealthCheck` | Checks the Jobs (a missing or disabled `GuardianHousekeeping` is a WARN) and the layouts, and warns when `guardian_audit` passes 256 KB; no notion of a missing class. | Reports a whole class of content that is not installed (layout sections and buttons, the SOC Agent automations, the playbooks that only a Job runs, the layouts, the Jobs, the indicator type and its fields) as "not in this edition" and keeps FAIL for a class that is partly installed; an edition without Jobs always carries one WARN that housekeeping is not scheduled. |
| `GuardianHousekeeping`, `GuardianCaseCapture`, `GuardianEvalHarvest`, `GuardianEval` (the Job-run work) | Run from Jobs. | Run from Jobs in the Cortex XSIAM edition. The Cortex platform edition has no Jobs and runs the automations by hand (`!GuardianHousekeeping`, `!GuardianCaseCapture`, `!GuardianEvalHarvest`, `!GuardianEval action=score`). |
| The five widget scripts (class F) | Installed with the dashboard. | In the pack, but the platform does not install the dashboard and widgets. |
| Scripts called by playbooks (class D, the Job sweeps) | Run once the pack is installed. | Run only after the pack's playbooks are adopted. |

The Cortex pack also adds six read commands to the allowlist (`core-get-issues`, `core-get-cases`, `core-get-endpoints`, `core-list-risky-hosts`, `core-list-risky-users`, `xdr-xql-generic-query`); these are native commands, not Guardian scripts.

### Scripts not yet in a workflow

These have no natural step in the eight flows and can be added later: `GuardianHelpCommand`, `GuardianSocAgentExportConfiguration`, `GuardianWidgetLoopHealth` (a dashboard widget, left out on purpose), `GuardianEval`, `GuardianEvalHarvest`, `GuardianSimulateIncidents` and `GuardianCommon`.

---

## 4. Playbooks (the session playbooks)

Only the playbooks that run a model session are described here. Every playbook that starts a session (`GuardianTriageAndInvestigateIncident`, the seven `GuardianTriage<Type>` playbooks, `GuardianAgentLoop`, `GuardianEvalInvestigate`) calls `Guardian Session` where it once ran `GuardianReasoningTick`. XSOAR 6 pack only.

| Playbook | What it is |
|---|---|
| `Guardian Session` | One model session as a sub-playbook. It takes the arguments of `GuardianReasoningTick` plus `driver` and `resume`. It begins the session (`GuardianReasoningTurn session_action=begin`), then branches on the driver: `loop` repeats `Guardian Session Turn` (3 seconds apart, at most 500 passes) and publishes the final state; `scheduled` runs one `GuardianReasoningTick` task. A session that could not begin runs nothing. |
| `Guardian Session Turn` | One pass of the loop driver: the turn, a check whether a wait is over, and, while the session waits for an approval or an analyst, a manual task tagged `guardian-wait` that whoever resolves the wait completes. |
| `Guardian Resume Session` | Continues the stored session of the incident with its transcript, started by hand (`!setPlaybook name="Guardian Resume Session"`). It checks the kill switch, then runs `Guardian Session` with `resume=only` and clears nothing. A stopped or failed session is re-opened; a session that ended `done` is re-opened only for a chat message it has not applied yet, and otherwise (or with no stored session) nothing starts and the playbook ends at `Ended - nothing was continued`, not at `Done`. It never starts a new session. |
| `Guardian Investigate This Incident` | The per-incident investigation, started by hand, with the stages of the investigation half of `GuardianTriageAndInvestigateIncident` (no triage step, no severity write): kill switch check and Job guard, route, model choice and profile, evidence, system prompt and tool list, clears the old session state, loads the routed skill, runs `Guardian Session`, and on `done` the run capture, the investigation conclusion and the report. Its tasks are generated from the parent's own. |

The eleven playbooks named `... (no scheduling)` are deprecated copies of these and of the triage playbooks, kept for one release; the health check names every incident type that still runs one.

---

## 5. Incident fields (the run status fields)

| Field (`cliName`) | Type | What it holds |
|---|---|---|
| `guardianrunstatus` | short text | How the session is doing: `queued`, `running`, `waiting_approval`, `waiting_analyst`, `done`, `error`, `stopped` or `stalled`. One token, so a search needs no quoting. Associated to every incident type. Written when the status changes; `stalled` is written by the hourly sweep. |
| `guardianheartbeat` | date | The time of the session's last sign of life: written with the status and with every model turn's cost. Associated to every incident type. The watchdog and `!guardian-stop` use it to tell a dead session from a live one. |

Both are written only when `incident_fields_enabled` is true in `guardian_settings`. They are shown in the Guardian Agent Run layout next to `guardiantickcount`.
