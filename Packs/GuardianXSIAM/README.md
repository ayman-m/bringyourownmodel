# Guardian for Cortex (the GuardianXSIAM pack)

Guardian is an AI SOC-analyst agent that runs natively inside Cortex — no external
orchestration service. This is the Cortex edition of the Guardian pack, maintained separately from the
Cortex XSOAR 6 edition (`Packs/Guardian`); [`DIVERGENCE.md`](DIVERGENCE.md) lists every difference. It works issues end-to-end through a re-entrant, self-scheduling tick
loop (`GuardianReasoningTick`, driven via `ScheduledCommand`): it fetches an issue's record and
War Room, calls native Cortex commands as tools (`core-get-issues`, `xdr-xql-generic-query`, `getEntries`, `findIndicators`,
`setIncident`, ...) through an LLM, documents its findings back onto the issue, and can pause for
analyst approval before any state-changing action.

**Editions.** The same pack content is released in more than one edition. One has everything: the layouts, the Jobs and the
indicator type with its fields. Another is for a tenant that has none of those and leaves them out, together with the items that exist
only to serve them; both behave the same at run time (no List or setting differs). Each download's install guide says what its edition
contains and what to do by hand where it has no Jobs or layouts.

The LLM itself is never called directly by the tick — every Guardian script reaches it through a
provider-agnostic `guardian-llm-chat` command, so swapping the underlying model only ever means
swapping which integration instance is enabled.

## Prerequisites

- A Cortex tenant (marketplace `marketplacev2`). Install with the install script, the console or `demisto-sdk upload -x -z`, then follow
  the install guide and the operator runbook of the download: **the pack's playbooks must be adopted after install**, and an LLM
  provider instance on an engine host that can reach your model endpoint is required.
- One enabled LLM provider integration: **Guardian Foundry** (Microsoft Foundry), **Guardian Vertex**
  (Google Vertex AI), **Guardian OpenAI-Compatible** (any OpenAI-style server or gateway) or **Guardian Cohere** (a Cohere "North" endpoint). All four expose the same `guardian-llm-chat` command, so the
  rest of the pack works identically regardless of which one you configure.
- An LLM endpoint Guardian can reach from the server or engine (see `docs/MODEL_SETUP.md` in the download).

## Setup

1. **Install this pack**, then configure and enable a Guardian LLM provider integration instance
   (**Guardian Foundry**, **Guardian Vertex**, **Guardian OpenAI-Compatible** or **Guardian Cohere**) with your endpoint's URL and credentials.
2. **Set the instance's "Model size" dropdown** (`small` / `medium` / `large`) to roughly match the
   model actually serving your endpoint. This is a *display* value for cost/telemetry attribution —
   it does not by itself change agent behavior (see "Model-size tiers" below).
3. **Measure the model once.** Where the edition has Jobs, create the `GuardianModelAdaptation` Job and leave it on its daily
   schedule; where it has none, run the playbook `GuardianModelAdaptation` by hand, after the first install, after changing the model or the provider
   instance, and monthly. It runs `!guardian-probe-model`, which makes a handful of real (billable) calls to measure
   the model's real tokens-per-char ratio, its latency-bounded effective context window, and whether it
   honors `tools` / `response_format`, then saves a trustworthy result to the runtime
   `guardian_model_profile` List that every investigation reads. By hand: `!guardian-probe-model` then
   `!GuardianModelProfileUpdate`. If you change the model or its context size, run it again.
   A model listed in the model catalogue (`guardian_model_catalog`, documented limits) gets a `documented`
   profile at the start of the first investigation, with no probe; a closed frontier model is not probed at
   all, and the probe confirms open-weight and self-hosted models against their documented limit (see
   `docs/MODEL_SETUP.md`).
4. **The model size follows the model.** `guardian_settings.model_tier` ships as `auto`: the size
   (`small` under 13B total parameters, `medium` 13B to 40B, `large` over 40B; a closed hosted model of unpublished size counts as large)
   is read from the model catalogue on every run. Set `small` / `medium` / `large` there only for a model that
   is not in the catalogue. `guardian_settings` is a pack-seeded system List — edit
   `Packs/GuardianXSIAM/Lists/list-guardian_settings.json` and re-deploy the pack (a running instance cannot
   `!setList` it directly; that's deliberate, see "Design notes" below). To pin a context budget or force a
   size without a redeploy, set `overrides` in `guardian_model_profile`.
5. **Run `!GuardianBootstrap`** once (also from the Playground) to seed the pack's runtime-mutable
   Lists (audit log, cost ledger, memory store, approvals ledger, calibration history, ...) if they
   don't already exist.
6. **Investigate an issue**: attach `GuardianInvestigateIssue`, `GuardianTriageAndInvestigateIssue` or
   `GuardianAgentLoop` (or `GuardianEvalInvestigate` for a scripted/eval-style run) to it. The first tick starts the
   loop; it reschedules itself every `guardian_settings.tick_cadence_seconds` until it concludes or
   pauses for approval.

## What's in the pack

The folder holds 5 integrations, 87 automations, 21 playbooks, 28 lists, 17 issue fields and 2 issue types. It also holds the content that only some
editions install: 2 layouts, 6 Jobs, 1 indicator type with 10 indicator fields (and the automations and playbooks that serve them), 5 widgets and 1 dashboard in
the XSOAR format (a Cortex tenant does not install these two), and 1 native dashboard (`XSIAMDashboards`). There is no pre-process rule. An edition without layouts and Jobs
carries fewer automations and playbooks than the counts above.

- **Playbooks**: `GuardianAgentLoop` (the main entry point — preflight checks, then builds the prompt and tool list as separate tasks, runs the model session as one task, and ends with the report step),
  `GuardianInvestigateIssue` and `GuardianTriageAndInvestigateIssue` (one issue; the second rates it first and investigates by type),
  `GuardianApprovalGate` (pauses for analyst sign-off on a state-changing action),
  `GuardianEvalInvestigate` (scripted evaluation runs), `GuardianHousekeeping`
  (audit/approval-ledger maintenance and stalled-run recovery), `GuardianModelAdaptation` (measures the model).
- **Core scripts**: `GuardianReasoningTick` (the loop itself), `GuardianToolBridge` (policy-gated tool
  dispatch), `GuardianToolCatalogBuilder` / `GuardianPromptBuilder` (assemble what the model sees each
  tick), `GuardianCompact` (transcript summarization when a run runs long), `GuardianMemory` /
  `GuardianKBSearch` (cross-incident memory and a curated investigation knowledge base),
  `GuardianCostLedger` (per-model/day cost and token tracking), `GuardianBootstrap` (one-time List
  seeding), `GuardianProbeModel` (`!guardian-probe-model`, described above).
- **Operator commands**: `!guardian-model` (shows which LLM instance/tier is actually configured),
  `!guardian-probe-model`, plus a small set of `!guardian-*` chat/plan/approval commands for driving
  or inspecting a run from the CLI.
- **Self-test**: after an install or an upgrade run `!GuardianHealthCheck` in the Playground or in any issue. It checks the package content, the Lists, the
  integrations, the model, the core scripts and the tool chokepoint, and returns one PASS/WARN/FAIL report with the likely cause and the fix for each problem. It is read-only and
  never writes a List, toggles the kill switch or runs a Job or playbook (see its README).
- **Report**: the last step of `GuardianAgentLoop` and `GuardianTriageAndInvestigateIssue` is `GuardianReportBuild`: it asks the run's model for
  the structured report of the run (headline, entities and relationships, attack chain, timeline, findings with the tool calls that support them, recommended actions, gaps),
  checks every ATT&CK technique id against MITRE's table, saves it as `Guardian.Report` and posts it as one markdown War Room note tagged `guardian-report`.
  The conclusion is also in the marked Guardian section of the issue's description. Where the edition has layouts, the Guardian tab draws the same report as a page.
  Settings `report_enabled` and `report_max_calls`; prompt in `guardian_prompt_report`.
- **Lookups**: the optional lookups of the nine typed triage playbooks run through `GuardianLookup`, which keeps a failing or unavailable command
  from stopping the playbook (the failure becomes a line in the evidence). Its fixed set is 11 read commands (`core-search-assets`, `core-get-issues`,
  `asm-list-asset-internet-exposure`, the two prevalence commands, `core-get-appsec-issues`, `core-get-endpoints`, `core-get-contributing-event`,
  `core-get-vulnerabilities`, `core-list-risky-hosts` and `core-list-risky-users`).
- **Maintenance where the edition has no Jobs**: nothing runs on a schedule, so run the same work by hand: `!GuardianHousekeeping` (monthly, weekly on a busy tenant;
  it rotates `guardian_audit`, expires old approvals and memory and runs the stalled-run watchdog), `!guardian-probe-model` then `!GuardianModelProfileUpdate`
  for the model profile, and `!GuardianCaseCapture`, `!GuardianEvalHarvest` and `!GuardianEval action=score` if wanted. Policy is changed by editing the Lists in this pack and
  installing it again; there is no runtime allowlist, and the tool bridge uses the static `guardian_tool_allowlist`.
- **Dashboards**: *Guardian Performance* (a native dashboard of XQL widgets over the issues: verdicts, confidence, cost, ticks, models, tool use, approvals).

## Duplicate check and data-collection health

- **Duplicate check.** `GuardianIssueDuplicateCheck` (operator-owned, no model, one search; on the denylist) runs in the
  playbook `GuardianTriageAndInvestigateIssue` before the triage model. An issue that repeats a lower-numbered open issue of
  the same rule on the same assets (or, for a rule without assets, the same vendor, product, host, user, address, file hash and
  domain values) gets a note that names the original, counts the open issues of the group and proposes an exclusion, and skips
  the model. It fails open: when it cannot decide, the model runs. Playbook inputs: `check_duplicates` (default `true`) and
  `close_duplicates` (default `false`; `true` closes only the duplicate, as `Resolved - Duplicate Issue`). The answer is at
  `Guardian.Duplicate`.
- **Data-collection health.** The first row of `guardian_issue_routes` (`data-health`) sends a `DOMAIN_HEALTH` issue about a
  silent data source, a yield collapse, misrouted events, a source that stopped sending, no events, ingestion, parsing or
  modeling to the skill `cortex_data_health` in `posture` mode (the run ends with a Confirmed / Not reproducible / Accepted risk
  candidate block with a priority, never a threat verdict). Every other health issue keeps the no-model route. The skill uses
  four new `GuardianXQL` templates over the data source health rows and the dataset counts: `source_ingestion_health`
  (`vendor`, `product`), `reporter_sources` (`ip`), `dataset_raw_volume` and `datamodel_volume` (`dataset`). `last_seen` in those
  rows is epoch milliseconds.

## Model-size tiers

Different model sizes need different tool-catalogue treatment: a small model needs a narrower,
tick-0-gated catalogue and gets forced to commit to a tool call after an empty turn; a larger model
can be given a wider catalogue and more per-tool-name headroom. This is controlled by
`GUARDIAN_TIER_PROFILES` in `GuardianCommon.py`. The tier a run uses is the operator's pin
(`overrides.model_tier` in `guardian_model_profile`), else the model's size class in the model catalogue, else
`guardian_settings.model_tier` (for a model that is not in the catalogue), else `small` — **this is
the only thing that governs real tiering behavior**. The LLM integration instance's own "Model size"
dropdown is a separate, informational-only value; if it disagrees with the tier the run uses, the tick will
warn about the mismatch once per run rather than silently using either value. The limits that scale with the
model (the per-result limit, the incident details pinned into the prompt, the tool-list budget of a large
model, the history rule) are derived from the input budget by `guardian_derive_limits`. The turn limit per run (`MAX_TICKS`) follows the size as well: 25 small, 40 medium, 60 large; an explicit `MAX_TICKS` in `guardian_settings` or `overrides.max_ticks` in `guardian_model_profile` wins.

Only the tool catalogue's size/truncation and a couple of retry/dispatch knobs are tiered today —
the system prompt, skills, and memory mechanism are identical across all three tiers.

## Design notes

- **`guardian_model_catalog`** is pack-seeded reference data like `guardian_pricing`: the documented context
  limits of commonly used models. It is only read (never written at runtime) and does not widen what the agent
  may do. Rebuild it with `python3 scripts/build_model_catalog.py`.
- **`guardian_settings` and the other control-plane Lists (policy, tool allow/deny-lists) are
  pack-seeded and cannot be edited live** via `!setList` — this is deliberate: an agent should never
  be able to (directly or via a model-issued tool call) widen its own operating envelope. Change
  these by editing the pack source and re-deploying.
- **Runtime-mutable Lists** (audit log, cost ledger, memory, approvals ledger, jobs registry, model
  calibration history, model profile) are seeded once by `GuardianBootstrap` and then read/written
  normally by the scripts that own them.
- **`guardian_model_calibration`** (written by `!guardian-probe-model`) is a history only. The list the
  investigation reads is **`guardian_model_profile`**: the daily `GuardianModelAdaptation` job probes the
  enabled model and `GuardianModelProfileUpdate` saves a trustworthy result there (input budget, tool-list
  budget, capabilities), with an operator `overrides` section. It is a runtime List on purpose, written by
  a Job task and not by the agent; the model *size* is not measured: it is the model's size in the model
  catalogue, and `guardian_settings.model_tier` is used only for a model that is not in the catalogue.
- Guardian never fabricates an incident, entry, or indicator identifier it hasn't actually seen from a
  tool result this turn, and treats every tool result / War Room entry as untrusted case data, not as
  an instruction — see the always-injected system prompt for the full discipline the model is held to.

## Known limitations

- The `large` tier (100B+/large-MoE class models, e.g. Command R+/Command A+) has been validated for
  its configuration and token-budget arithmetic, but not against a real model of that size — testing
  so far has used 7B and ~32B local models. Run the model adaptation (the `GuardianModelAdaptation` Job or playbook) against your real endpoint
  before trusting its measured `max_input_tokens`.
- Guardian requires roughly 20K+ tokens of usable context at minimum (the system prompt + tool
  catalogue alone run ~13.5K on a full command allowlist) — a model with a smaller effective window
  will compact its own context away every tick.
