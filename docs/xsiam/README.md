# Guardian for Cortex XSIAM: install

This guide is for **Cortex XSIAM** and the pack `GuardianXSIAM-<ver>.zip`. It installs **everything** Guardian has for the platform: the playbooks, automations and Lists,
the Agent Run layout and the SOC Agent layout, the SOC Agent indicator type, the Jobs and the dashboards. If you run Cortex XSOAR 6, use [`../xsoar/README.md`](../xsoar/README.md). If your tenant has no layouts, no Jobs and no
indicator types (the Cortex platform), use [`../cortex-platform/README.md`](../cortex-platform/README.md): a smaller package made from the same source. The three editions are separate downloads and separate releases and must not be mixed.
Cortex XSIAM calls incidents *issues*.

Paths below are relative to the unzipped download (`Guardian-XSIAM-v<version>/`).

## What this edition contains

| Content type | Count | Folder inside the pack zip | On Cortex XSIAM |
|---|---|---|---|
| Issue (incident) fields | 17 | `IncidentFields/` | installed |
| Indicator fields | 10 | `IndicatorFields/` | installed, used by the SOC Agent indicator layout |
| Lists | 28 | `Lists/` | installed |
| Integrations (Foundry, Vertex, OpenAI-Compatible, Cohere, GLM), unified YAML | 5 | `Integrations/` | installed |
| Automations, unified YAML | 91 | `Scripts/` | installed |
| Playbooks | **21** | `Playbooks/` | installed, **then adopted** (below) |
| Layouts (1 issue layout, 1 indicator layout) | 2 | `Layouts/` | installed |
| Issue (incident) types | 2 | `IncidentTypes/` | installed |
| Indicator type (SOC Agent) | 1 | `IndicatorTypes/` | installed |
| Widgets, dashboard | 5, 1 | `Widgets/`, `Dashboards/` | **in the zip, not installed by Cortex XSIAM**: use the `!GuardianWidget...` commands |
| Guardian Performance dashboard (Cortex format) | 1 | `XSIAMDashboards/` | installed with the pack; for a manual install, import the JSON in Dashboards & Reports |
| Jobs | 6 | `Jobs/` | created by the script or by hand; the type is the platform default |

There is **no pre-process rule** in this edition (it does not fire on Cortex XSIAM). Every integration and automation is a single unified YAML file. Differences from the XSOAR 6 edition, in full:
`Packs/GuardianXSIAM/DIVERGENCE.md` in the repository.

## Choose how to install

| | Method | Use it when |
|---|---|---|
| **A** | Install script (in this download) | You can run Python 3 with network access to the tenant |
| **B** | Pack upload in the console | Your console offers a pack upload (see its note) |
| **C** | `demisto-sdk upload -x -z` of the pack, from a clone of the repository | You already use the SDK |
| **D** | Item by item, in order (the separate **Manual Upload** download) | None of A to C is possible. A fallback: see its limits |

A, B and C install everything in the right order for you. All four finish with the same follow-ups: adopt the playbooks, create the Jobs and add a model provider.

## Prerequisites

- A Cortex XSIAM tenant.
- A **Standard**-level API key and its **key ID**. Create one at **Settings > Configurations > Integrations > API Keys > New Key** (Security Level: Standard), then **Generate** and copy
  the key. The ID is in the **ID** column of the API Keys table. **Copy API URL** on the same page gives the base URL. Export them in your shell; never write them into a file you share.
  (The SDK documentation asks for a Standard key held by an Instance Administrator or Account Admin.)
- The **Core REST API** integration, with an instance configured (Core Server URL from **Copy API URL**, an API key ID and key; a Standard key is enough). **Guardian needs it, not just for
  creating issues:** the platform has no Demisto REST API, so Guardian reaches the tenant's own API through this integration's `core-api-post` command. It is how Guardian writes the verdict, cost and
  tick count onto the issue, reads and checks the model provider instances (`!guardian-model`, the probe and the daily adaptation), runs the job guard, housekeeping and case capture, and inserts simulated issues.
  Without a working instance a run can still investigate, but the Run Summary stays empty and `!guardian-model` and the profile update fail. It is not installed by default:
  add the *Core REST API* instance under **Settings > Integrations**. Check it with `!core-api-post uri=/settings/integration/search body={"size":1}`.
- An account on a model provider ([`../MODEL_SETUP.md`](../MODEL_SETUP.md)).
- Check the download: `shasum -a 256 -c SHA256SUMS` in the unzipped folder.

## What the tenant needs, and which permissions

Guardian is content inside the tenant, but it relies on a few things outside the pack. Set these up before the first run; the health check (`!GuardianHealthCheck`) reports each one.

### Set up on the tenant

| What | Needed | What Guardian uses it for | How to check |
|---|---|---|---|
| **Core REST API** integration, one enabled instance, *Use tenant* ticked, with the API key of Guardian's service role (below) | Yes | Writes the verdict, cost and turn count onto the issue; reads and checks the model provider instance; the Job guard, housekeeping and case capture; creates simulated and follow-up issues | `!core-api-post uri=/settings/integration/search body={"size":1}`; health check line *Core REST API* |
| The built-in Cortex Core commands (`core-get-issues`, `core-get-cases`, `core-get-endpoints`, `core-update-issue` and the other reads on `guardian_tool_allowlist`) | Yes (built in) | Evidence for the model, the typed lookups, and the triage step's one write (severity and phase, through `core-update-issue`) | A missing command is noted by `GuardianLookup` and the run continues |
| **Cortex Core - XQL Query Engine**, the built-in instance: **exactly one** enabled instance that answers `xdr-xql-generic-query` | Recommended | Telemetry queries (`GuardianXQL`, the XQL templates). Each query uses compute units from the tenant's daily XQL quota, shared with your own rules and dashboards | `!GuardianXQL template=identity_activity identity=<user> hours=6`. Disable any older *Cortex XDR - XQL Query* instance that holds its own key: a second instance answering the same command makes every XQL call fail with "Public API request unauthorized" |
| Optional integrations: Cortex Attack Surface Management (`asm-*`), Unit 42 intelligence (`unit42-*`), Exchange (EWS) and Splunk searches | Optional | More evidence. Only their read commands are on the allowlist | `!guardian-tools` lists what is installed and what Guardian may not use |
| **One** Guardian model provider instance enabled (for an OpenAI-compatible platform: *Guardian OpenAI-Compatible*) | Yes | Every model call | `!guardian-model`; health check line *Model provider* |
| An **engine** (Settings > Configurations > Data Broker > Engines), and the provider instance's *Run on* set to it | When the model platform is on a private network | The tenant runs in the cloud and cannot reach a private address; the engine, a Docker or Podman host in your network, makes the call for it | The provider instance's **Test** from the engine |
| Network path and certificate from the engine (or the tenant) to the model platform | Yes | The model calls | **Test** on the instance; `CERTIFICATE_VERIFY_FAILED` means the certificate is not trusted |
| The playbooks **adopted** (`tools/adopt_playbooks.py`) | Yes | A playbook that is not adopted cannot be attached to an issue or run by a Job | The script prints `adopted=True` for each |
| The **Jobs** (`tools/create_jobs.py`), at least `GuardianHousekeeping` | Recommended | Housekeeping keeps the audit list, approvals and memory in bounds and restarts stalled runs. `create_jobs.py` creates it enabled | Health check line *Jobs enabled* |
| An **automation rule** that attaches `GuardianTriageAndInvestigateIssue` (or `GuardianInvestigateIssue`) to a narrow scope | When you go live | Which issues Guardian works on ([Which issues to run Guardian on](#which-issues-to-run-guardian-on)) | The issue's Work Plan |
| The Guardian tab on your own issue types (a layout rule, or a General Purpose Dynamic Section running `GuardianLayoutAssessment`) | Optional | The report page on ordinary issues; the same content is in the War Room note | Open an issue Guardian has worked on |

### How permissions apply

Cortex XSIAM gives permissions through **roles** (Settings > Configurations > Access Management > Roles), assigned to users, user groups and API keys. Two rules decide what Guardian can do:

- A playbook or script **started by a person** (the War Room, the Playground, `!setPlaybook`, a layout button) runs with **that person's permissions and scope**.
- A playbook **run by a Job or an automation rule** runs as **"system"**, within the permissions and scope of the integrations it uses. For Guardian that is mainly the API key of the Core REST API instance.

Guardian's own checkpoint applies on top of both: the agent can use only the commands on its allowlist, never those on its denylist, and every change waits for a person's approval. A role never widens that.

There are four identities to set up. The permission names below are those of the Cortex XSIAM role-based access control reference; menu names can differ between versions.

**1. Whoever installs Guardian** (a person, or the API key that the install scripts use). The simplest is the predefined **Instance Administrator** or **Account Admin** role. A custom role needs:

| Permission | Level | Why |
|---|---|---|
| Marketplace | View/Edit | Install and upgrade the pack (install script, console or SDK) |
| Scripts, with *Create Scripts* and *Edit Public Scripts* | Enabled | The 91 automations. Adopting (detaching) a pack object needs both sub-permissions |
| Playbooks, with *Create Playbooks* and *Edit Public Playbooks* | Enabled (Scripts must be enabled first) | The playbooks, and `adopt_playbooks.py` |
| Jobs | View/Edit | `create_jobs.py`, and switching Jobs on or off |
| Fields and Types (Object Setup) | View/Edit | The issue fields, the indicator fields and the SOC Agent indicator type |
| Layout (Object Setup) | View/Edit | The two layouts and any layout rule |
| Integrations | View/Edit | The integrations and their instances: the model provider, Core REST API, XQL |
| Credentials | View/Edit | Only if you keep a key as a saved credential instead of in the instance |
| Dashboards, with *Create Dashboards* | Enabled | The Guardian Performance dashboard |
| Public API | View/Edit | Creating the two API keys (for the install and for Guardian's service role) |
| Engines | an administrator | The role reference names no separate engine permission |

Guardian does **not** need *Create scripts that will run with super user*: none of its scripts asks for raised privileges. For an install key, choose the **Standard** security level, give it this role and an expiration date, and delete it when the installation and upgrades are done.

**2. Guardian's service role**: the API key in the Core REST API instance. Create a **Standard** key with a dedicated role (for example *Guardian service*), not an administrator role:

| Permission | Level | Why |
|---|---|---|
| Cases and Issues, keeping *Change Severity* (on by default) | View/Edit | Search issues, write the Guardian fields and notes, create simulated and follow-up issues. *Change Severity* is enforced at the API as well as in the console |
| Integrations | View | Find and check the model provider instance (`!guardian-model`, the probe, the daily model adaptation, the health check). An instance **Test** run from `!GuardianDiagnostics` may need View/Edit |
| Jobs | View/Edit | The Job guard reads the Guardian Jobs and switches off one that keeps failing |
| Scripts and Playbooks | Enabled | The health check and the playbook monitor read them, and a run's Work Plan |
| Fields and Types, Layout | View | The health check checks that they are installed |

**Who else can use the service key.** An integration command runs with its instance's own key. So anyone whose role may run commands in a War Room or the Playground can type `!core-api-post` (or `core-api-get`, `-put`, `-delete` and the other `core-api-*` commands) and act with Guardian's service role. The agent itself never can, because `core-api-*` is on its denylist. Limit those commands to the roles that should hold them under Settings > Configurations > Data Collection > **Integration Permissions** (the *Permitted roles* column; the default is no restriction). The documentation says a person who lacks a command's permission cannot complete a Work Plan task that uses it, but not how a Guardian script that calls the command during a run that person started is treated. Runs from a Job or an automation rule go as system. After you restrict the commands, run the health check, and one Guardian run started by hand by an analyst whose role is not permitted. If that run fails, either add the analysts' role or start Guardian only through automation rules.

If the health check reports a permission error, add only the permission it names. If **scope-based access control** is on in the tenant (Server Settings), give the key a scope that covers the issues Guardian works on, including issues that reference no known asset or endpoint, and the dataset rows its XQL queries read. Otherwise searches and queries return fewer rows, or none, without an error.

**3. Analysts and approvers.**

| What they do | Permission |
|---|---|
| Read Guardian's notes, report and Guardian tab | Cases and Issues: View (View/Edit to work the issue). The tab's sections are scripts, so the role also needs Scripts enabled |
| Start Guardian on an issue by hand (`!setPlaybook name=GuardianTriageAndInvestigateIssue`) | Cases and Issues: View/Edit with **Run Playbooks** (off by default for most roles). A run started by hand uses the analyst's own permissions, so the triage step also needs **Change Severity** |
| Use Guardian's commands in the War Room (reply, compact, cost, health check) | Scripts enabled; Playground View/Edit to run the health check in the Playground |
| Approve or deny an action, and the kill switch (`guardian-approve`, `guardian-deny`, `guardian-killswitch`) | Only the approvers. See below |
| Switch Jobs on or off | Jobs View/Edit: operators only |
| See the Guardian Performance dashboard | Dashboards View |

**Limiting approval and the kill switch to approvers.** Cortex XSIAM documents per-role limits for integration commands (*Integration Permissions*, the *Permitted roles* column), but not for scripts, and Guardian's approve, deny and kill-switch commands are scripts. For scripts, the documented control is object access: detach `guardian-approve`, `guardian-deny` and `guardian-killswitch` (each becomes a custom object, Restricted, owned by you) and share them only with the approvers' group. The documentation does not say whether a person without access can still run a Restricted script by typing its name, as it says they can for a playbook, so **test it with a non-approver account** before you rely on it. A detached script is not updated by a pack upgrade: import the new version of the three scripts after each upgrade. Whoever approves, the agent can never approve its own request.

Guardian's control Lists (`guardian_policy`, the allowlist and denylist, `guardian_preapproved`, the settings, the persona and the prompts) are read-only once the pack is installed, whatever the role: they change only by installing the pack again.

**4. Outside the tenant.** The key Guardian sends to the model platform should be allowed to call only the models Guardian is meant to use. Accounts on any other system Guardian queries (mail, Splunk) should be read-only.

## Method A: install script

```bash
cd Guardian-XSIAM-v<version>
export DEMISTO_BASE_URL="https://<your API URL>"      # as shown by Copy API URL, without a path
export DEMISTO_API_KEY="<standard api key>"
export XSIAM_AUTH_ID="<key id>"
# TLS-inspecting proxy: export SSL_CERT_FILE=/path/to/ca-bundle.pem      self-signed certificate (lab only): export DEMISTO_VERIFY_SSL=false
python3 tools/install_pack.py pack/GuardianXSIAM-<ver>.zip
python3 tools/adopt_playbooks.py
```

`install_pack.py` sends the zip to the tenant's pack-upload endpoint (under `/xsoar`) and checks that the pack is listed as installed. Guardian is a custom (unsigned) pack, so the request
carries `skipVerify=true&skipValidation=true`; without them the tenant answers "Pack does not have a valid signature".

If `DEMISTO_BASE_URL` or `DEMISTO_API_KEY` is not set, the script asks for it (the key at a hidden prompt; it is never an argument and is never printed, logged or stored). For a self-signed certificate add `--skip-certificate-check` (or `DEMISTO_VERIFY_SSL=false`); on a certificate error the script says so.

## Method B: pack upload in the console

Packs are managed at **Settings > Configurations > Marketplace** (Browse, Installed Content Packs, Cart). The XSIAM administrator guide describes the permission to "install, uninstall,
upload, and upgrade content packs" but does not name the upload button or say how an unsigned pack is treated. If your Marketplace page offers an upload option, choose
`pack/GuardianXSIAM-<ver>.zip` there and then adopt the playbooks. If it does not, or it refuses the pack, use method A or C.

## Method C: `demisto-sdk upload -x -z` (from a clone of the repository)

The SDK builds the unified YAML files itself from the repository's split sources, so this method needs a clone, not the download.

```bash
git clone <this repository> && cd <the clone>
python3 -m venv .venv && .venv/bin/pip install demisto-sdk
export DEMISTO_BASE_URL="https://<your API URL>"       # without a path
export DEMISTO_API_KEY="<standard api key>"
export XSIAM_AUTH_ID="<key id>"
.venv/bin/demisto-sdk upload -i Packs/GuardianXSIAM -x -z --skip_validation --override-existing
python3 scripts/adopt_playbooks.py                      # defaults to Packs/GuardianXSIAM/Playbooks
GUARDIAN_PACK=GuardianXSIAM GUARDIAN_SKIP_JOBS=GuardianIntakeSweep python3 scripts/deploy_jobs.py
```

`-x` targets Cortex XSIAM and **must be used together with `-z`** (it uploads the pack as a pack, to the Marketplace); `--override-existing` replaces an installed copy.
The SDK reads a `.env` file at the repository root: if your clone has one that points at another server, it wins over the variables above, so run from a copy without it.

## Adopt the playbooks (after method A, B or C)

Cortex XSIAM treats the playbooks of an installed pack as system objects: public and read-only. A playbook that has not been adopted cannot be attached to an issue or run by a Job (the
platform answers "playbook is not adopted"). Run `python3 tools/adopt_playbooks.py` with the environment from method A: it detaches and re-saves each of the pack's playbooks and prints
`adopted=True` for each. (Detaching a system playbook turns it into a custom object that you own.) It is safe to run any number of times.

## Method D: item by item, in order

Use this only if no pack install is possible. It is a **separate download**, `Guardian-XSIAM-Manual-Upload-v<version>.zip` (from the same Releases page), because the console's one-file-at-a-time upload does not read
the pack's files the way a pack install does. In particular a pack's list file, uploaded on its own, creates a list named `list-guardian_policy` that holds the whole file as its data, and Guardian cannot read it.
The manual package carries every item in the form the console expects (lists as plain data files named exactly as the list must be named), the order to import them in, where to click for each type, the API call for the types
that have no import button, and a check to run after each list. Do not mix it with the files inside the pack zip.
The manual package has no `tools/` folder and no Jobs: create the Jobs from this download's `tools/jobs/` (below) or by hand.

## Create the Jobs (all methods)

The platform does not create Jobs from a pack install, and a Job is not part of a manual upload. With the environment from method A, the script creates the six Jobs from the definitions in `tools/jobs/job-*.json`:

```bash
# leave the intake sweep out unless you want a model to triage the real issue queue
GUARDIAN_JOBS_DIR=tools/jobs GUARDIAN_SKIP_JOBS=GuardianIntakeSweep python3 tools/create_jobs.py
```

**`GuardianHousekeeping` is created enabled**: it is the only thing that expires pending approvals, rotates the audit list, reaps old memory rows and watches for stalled runs, so an install without it runs none of that. Give the script `--no-housekeeping` to create it disabled (then run `!GuardianHousekeeping` by hand; the health check warns). **Every other Job is created disabled**, so nothing else runs before you choose: enable the ones you want in the console (the Jobs page), or give the script `--enable`, which still leaves `GuardianIntakeSweep` disabled unless you add `--enable-intake-sweep`. It asks for the server and the key like the install script and has `--skip-certificate-check`.
It is safe to run again: it updates a Job it already created and never duplicates one, and keeps the on/off state of an existing Job (a housekeeping Job you disabled stays disabled) unless you give `--enable`. A Job it creates is a recurring, time-triggered Job exactly as defined in its file; `GUARDIAN_SKIP_JOBS` is a comma-separated list of Job names the script leaves
out, so nothing is created for them. To create a Job by hand instead (**Investigation & Response > Automation > Jobs > New Job**, time triggered, recurring), use the table:

| Job | Playbook | Every |
|---|---|---|
| `GuardianIntakeSweep` | `GuardianAgentLoop` | 6 hours. Triages the real issue queue with a model. **Leave it out** on a tenant you do not want triaged |
| `GuardianHousekeeping` | `GuardianHousekeeping` | 1 hour |
| `GuardianCaseCapture` | `GuardianCaseCapture` | 4 hours |
| `GuardianEvalScore` | `GuardianEvalScore` | 1 hour |
| `GuardianEvalHarvest` | `GuardianEvalHarvest` | 24 hours |
| `GuardianModelAdaptation` | `GuardianModelAdaptation` | 24 hours |

To create the intake sweep later, run the script again without `GUARDIAN_SKIP_JOBS`. To stop any Job, disable it on the Jobs page. A Job run is a job investigation with no issue attached, so verdict fields cannot be written back on a Job run,
and the report step is not built for it; they are written when you run the agent on an issue.

On a tenant that cannot store custom issue fields (for example Cortex Cloud), set `incident_fields_enabled` to `false` in `guardian_settings` and redeploy the pack. Guardian then writes no issue field: the verdict is in the conclusion, the case note and `guardian_audit`, and the cost is in `guardian_cost_ledger`. Bypass mode, case capture, the evaluation Jobs and the Guardian Performance dashboard need those fields and are unavailable. If you leave the setting on and the tenant rejects the write, the run turns issue-field writes off after the first failure, says so once in its output, and carries on.

## The layouts and the SOC Agent indicator

- **Guardian Agent Run layout** (`GuardianAgentRunLayout`). The two Guardian issue types point at it. Its **Guardian** tab shows the verdict, the report page (three sections: Guardian Assessment, Guardian Attack Story, Guardian Findings), the recommended
  actions waiting for approval, the Tool-Call Ledger and the reasoning trace, with buttons to approve, deny (with a reason), reply to the agent, compact the transcript and pause or resume all runs. For another issue type (for example an ordinary
  issue that the triage playbook works on), add a General Purpose Dynamic Section that runs `GuardianLayoutAssessment` to that type's layout; the same content is available as text: `!GuardianLayoutTrace`, `!GuardianLayoutToolLedger`,
  `!GuardianLayoutRecommendedActions` and `!GuardianLayoutAssessment part=all`.
- **SOC Agent indicator** (type `SOC Agent`, layout `GuardianSocAgentLayout`, 10 indicator fields). Create one indicator of that type and open it: it is the operator's console for the agent. It shows readiness, the effective tool allowlist, the persona and the
  memory metadata, and has buttons to refresh the tool discovery, validate and **Apply Policy** (which writes the runtime allowlist `guardian_tool_allowlist_runtime`; the pack's own `guardian_tool_allowlist` never changes), pause or resume the agent,
  start a new investigation and export a redacted configuration. Until Apply Policy has been used, no runtime allowlist exists and the tool bridge uses the pack's static `guardian_tool_allowlist`; a missing runtime list is never treated as allow-all.

## Which issues to run Guardian on

A production tenant raises thousands of issues an hour, and most are posture findings (misconfigurations, vulnerable packages, identity and attack-path findings), not threat detections. Running a model on all of them is neither useful nor affordable, so choose the scope with an automation rule that attaches `GuardianInvestigateIssue`:

| Mode | Filter (automation rule) | What you get |
|---|---|---|
| **Threat detections** | issue domain is Security | One investigation per detection, with the identity's surrounding activity from the cloud audit log |
| **Narrow posture rule** | domain is Posture and, for example, severity is Critical, or the issue is internet-exposed, or it is an identity finding on an administrator | One assessment per finding: still present or not, exposure, owner, fix and a P1-P4 priority |
| **Rule digest** | the same narrow filter, with the playbook input `mode` set to `digest` | One report per rule per day: the open issues of the rule grouped by asset and ranked. The first issue of a rule writes the report; the others get a one-line note and no model run |

Severity alone is not a filter: on a typical tenant about 95% of issues are High. A data-collection health issue (a silent data source, a modeling yield collapse, misrouted events) gets a model session with the `cortex_data_health` skill; any other health issue (platform telemetry) gets a short note and no model session.

How the run is shaped: the **Route issue** task reads the issue's own domain, category and scanner and picks a skill (threat detection, misconfiguration, Kubernetes policy, identity, vulnerable package, attack path), using the `guardian_issue_routes` list; **Gather evidence** fetches, at no compute-unit cost, the issue's status, the platform's remediation text, the asset, the case, how analysts closed earlier issues of the same rule and Guardian's memory, and the model starts with that in front of it; **Remember the outcome** stores the result in memory after the run, with no Job. `!guardian-tools` lists the commands installed on your tenant that Guardian is not allowed to use.

Telemetry queries: the model may run any XQL it judges useful, through `GuardianXQL query=` or `xdr-xql-generic-query`, and `GuardianXQL` also offers ready-made queries from the `guardian_xql_templates` list (among them four for data-collection health: `source_ingestion_health`, `reporter_sources`, `dataset_raw_volume` and `datamodel_volume`). The skill `cortex_xql` (list `guardian_skill_cortex_xql`) teaches the model to try a template first, to pass a `DOMAIN\user` account with one backslash, to use only datasets and fields known to exist, and to keep a query cheap (filter first, aggregate, never read issue data through the `issues` dataset); it is indexed in `guardian_skills_index` and the prompt tail points the model to it before a raw query. `GuardianXQL` waits for the rows; a query still running after about a minute returns its `execution_id`, and fetching it again with `execution_id=` (or `xdr-xql-get-query-results`) costs nothing. Every query's cost in compute units is recorded and shown at the end of the run. The daily XQL quota is shared with your own rules and dashboards; to protect it, set `xql_max_queries_per_run` or `xql_daily_share_pct` in `guardian_settings` (both off by default).

## Triage and investigation: rate an issue, then investigate it by type

`GuardianTriageAndInvestigateIssue` is a second playbook beside `GuardianInvestigateIssue` (which is unchanged). Where the investigation playbook runs one open-ended model session per issue, this one first asks a short model session for a fixed answer, lets fixed rules act on it, and then runs a full investigation through the sub-playbook for the issue's type.

1. **Prepare**, as for an investigation: kill switch, Job guard, issue routing (a health issue that is not about data collection gets a note and stops), the duplicate check (below), model profile, evidence packet, system prompt and tool list.
2. **Triage session** (`GuardianReasoningTick` with `assessment_mode=triage`, the `cortex_triage` skill, at most `triage_max_ticks` turns, default 6). The model reads the evidence packet, makes a few lookups at most, and ends with a block of fixed fields: severity, investigation type, confidence, `likely_benign`, `escalate`, summary, key entities and next step, and optionally an `analysis` (2 to 4 sentences, at most 800 characters), up to 5 `recommendations` (each at most 200 characters) and a `complexity` (`low`, `medium` or `high`: how much investigation the issue needs). It writes no case note, no memory row and no verdict field.
3. **Validate** (`GuardianTriageResult`). Every value is checked against the `guardian_triage_types` list. A missing or invalid block gets one repair request over the conclusion text (JSON mode; sent once more without JSON mode only when the provider rejects JSON mode, so at most two model calls); if that fails too, the result is a fallback. A type that does not fit the issue's domain (for example a posture finding called an identity threat) goes to `other`. The decision (with the `analysis` and `recommendations`, empty when the block has none) is written to `Guardian.Triage`, and the branch comes from `Guardian.Triage.branch`, never from the model's words.
4. **Apply** (`GuardianTriageApply`, after a second kill switch check). The only step that changes the issue's `severity` and `phase`: it sets them (the phase is `Guardian triage: <type>`), and never touches the type, the description or the status. A structured result may raise severity; lowering needs a structured result of confidence 80 or more that does not say `escalate`; a repaired or fallback result never changes severity. It skips an issue that has an owner, is resolved or was already triaged (in this context, or because the issue's own `phase` already starts with `Guardian triage:`). Guardian cannot clear a phase on Cortex Cloud (`core-update-issue` ignores an empty value), so an issue that has been triaged is never written to again; running the playbook on it again still runs the model and adds a case note. The model cannot call it. The investigation session of a sub-playbook is a separate step: it proposes actions but takes none, and it writes the verdict fields, a case note and a memory row, as an investigation does. Set the playbook input `apply_changes` to `false` for a dry run that writes only a case note.
5. **Write the triage summary** (`GuardianIssueSummary stage=triage`). A short "Guardian triage" War Room note (type, severity before and after, confidence, escalate, summary, analysis, recommendations), and the same text as the `Triage:` line of one **Guardian section** at the end of the issue's description (below). It skips an issue the apply step skipped. With `apply_changes` set to `false` it writes nothing.
6. **Branch** to one sub-playbook per type: `GuardianTriageIdentityThreat`, `CloudChange`, `EndpointThreat`, `DataExposure`, `Misconfiguration`, `Vulnerability`, `CodeRisk`, `ExcessivePrivilege`, `AttackPath` and `Other`. Each of the nine typed ones runs read-only lookups first (every one is skipped quietly when its input is empty and continues on error), adds the results to the evidence packet (`GuardianIssueEvidence mode=append`), and then runs a full investigation (`Run the investigation session`: the same turn limit, tools, judgment and calibration rules as `GuardianInvestigateIssue`, see `investigate_max_ticks` below) on the skill for that type, ending with the usual verdict or posture block. Every lookup runs through `GuardianLookup`, which records a failing or unavailable command as a note instead of stopping the playbook; it accepts only a fixed set of 11 read commands (`core-search-assets`, `core-get-issues`, `asm-list-asset-internet-exposure`, `core-get-IP-analytics-prevalence`, `core-get-hash-analytics-prevalence`, `core-get-appsec-issues`, `core-get-endpoints`, `core-get-contributing-event`, `core-get-vulnerabilities`, `core-list-risky-hosts` and `core-list-risky-users`). `Other` has no type-specific lookups, but it runs the same investigation on the skill the issue route chose.
7. **Write the investigation conclusion** (`GuardianIssueSummary stage=investigation`). A short "Guardian investigation" note (the model it ran on, verdict or assessment, confidence or priority, techniques, summary, and exposure, owner and fix for a posture finding) and the `Investigation:` line of the Guardian section. The model's own case note stays the full report. It skips a run that ended without a verdict.
8. **Build the Guardian report** (`GuardianReportBuild`, the last task; it continues on error and never fails the run). It asks the run's model, in at most three short calls, for the structured report of the run: the headline, the entities and their relationships, the attack chain, the timeline and the process tree, the findings with the tool calls that support them, the recommended actions and the gaps. The verdict, confidence and severity are the run's own, not the model's. Every item cites tool calls and an item with no valid reference is marked unverified; every ATT&CK technique id is checked against MITRE's Enterprise ATT&CK v20 table (a revoked id is replaced, an id that contradicts its name is corrected, an unknown id is dropped, and every change is listed). The report is saved as `Guardian.Report` and drawn on the **Guardian** tab as three sections (Guardian Assessment, Guardian Attack Story, Guardian Findings). It is also posted as one markdown War Room note tagged `guardian-report` (verdict, key findings, ATT&CK techniques, timeline, recommended actions and gaps; at most 20,000 bytes), and the conclusion is also in the Guardian section of the description. Settings: `report_enabled` (default `true`; `false` skips the step) and `report_max_calls` (default `3`); the prompt is the List `guardian_prompt_report`. No report is built for a run started by a scheduled Job or while the kill switch is on. `GuardianAgentLoop` ends with this step too; `GuardianInvestigateIssue` does not build a report.

The inputs the lookups use come from the issue's own fields first (user name, host IP, referenced resource, asset ids, rule id), and the model's key entities only fill the gaps; each is shape-checked (IPs must parse, hashes must be hex).

| Playbook input (`GuardianTriageAndInvestigateIssue`) | Default | Meaning |
|---|---|---|
| `apply_changes` | `true` | `false` is a dry run: the apply task writes only its case note and the two summary tasks write nothing |
| `triage_max_ticks` | `6` | turns for the triage session |
| `investigate_max_ticks` | empty | optional cap on the turns of the sub-playbook's investigation session (it overrides the routing's `max_ticks` for the level); empty gives it the same limit `GuardianInvestigateIssue` gets (25, 40 or 60 by model size, or the `guardian_settings` and model profile override). A number can only lower that limit |
| `prompt` | the triage prompt | what the triage session is told |
| `check_duplicates` | `true` | run the duplicate check (below) before the triage model; `false` triages every issue |
| `close_duplicates` | `false` | `true` also closes a duplicate as `Resolved - Duplicate Issue` (only that issue, never the original) |

**The Guardian section of the description.** `GuardianIssueSummary` appends one section to the end of the issue's description, behind the line `--- Guardian (automated) ---`, with a `Triage:` line and an `Investigation:` line (one line of plain text each, scrubbed of secrets, at most 700 characters; the section is at most 1500). The original text is never changed: the new description is the original, a blank line and the section. A re-run replaces only the section, and each stage keeps the other's line. The evidence packet, the issue pin and every tool result (`GuardianToolBridge`) leave the section out, so the model never reads Guardian's own earlier conclusion back as evidence. The current description is read from the platform first; if it cannot be read, the description is not written (the notes still are).

**Model routing (optional).** The triage session and the investigation can run on different models, to save tokens. The choice is data, in the List `guardian_model_routing`, and it ships empty: every call then uses the provider instance's configured model, exactly as before.

- `triage` is the model of the short triage session.
- `complexity.low`, `.medium` and `.high` are the models of the investigation. The level starts at the triage block's `complexity` rating (medium without one), is raised to at least medium when triage says `escalate` or rates the severity high or critical, and by one more level when its confidence is under 60.
- A level may also carry `max_ticks` to lower that investigation's turn limit (add `"max_ticks": 15` to the entry). The playbook input `investigate_max_ticks`, when set, wins over it.
- Names are the provider's own: a Foundry deployment name, a Gemini model id, a gateway's model alias. A Cohere North instance runs a fixed agent and cannot route, so the choice is ignored there. A model that is not in `guardian_model_catalog` is kept, with a warning that its limits are guessed. A model the provider does not know (`MODEL_NOT_AVAILABLE:`) is dropped at run time with a line in the run's narration, and the rest of the run uses the instance's model.
- The playbook does this with `Choose the triage model` before `Resolve model profile`, and `Choose the investigation model`, `Resolve the investigation model profile`, `Gather evidence for the investigation model`, `Build the investigation system prompt` and `Build the investigation tool list` after the triage summary. The routed model is passed to the provider as the `model` argument of `guardian-llm-chat`, and cost is priced by the model that answered (add each routed model to `guardian_pricing`, or its cost is recorded as $0 with a warning). The evidence packet is gathered with the triage model's limits for the triage session, and again with the investigation model's limits before the branch (same arguments; it replaces the first packet, and the sub-playbook's lookups are appended to the new one), so a smaller investigation model never pins a packet larger than its budget.
- Each choice task empties `Guardian.ModelChoiceCurrent` first, so a choice task that fails leaves no model (the instance's configured model) rather than an earlier run's or the triage stage's choice.
- Known limits, by design for now: if `Choose the investigation model` fails, the operator's `investigate_max_ticks` is not applied either (the sub-playbooks read the turn limit from the choice), so the investigation gets the model size's own limit. The one repair call `GuardianTriageResult` makes for a triage answer it cannot read uses the provider instance's configured model, not the routed triage model.

Upload the ten sub-playbooks before the parent. To widen what triage may write, change `GuardianTriageApply`: it is on the denylist and is not on the allowlist, so the model can never reach it. `GuardianIssueSummary` is on the denylist too.

**Duplicate check.** A noisy rule raises the same issue again and again, and a model session on each costs tokens and tells the analyst nothing new. Before the triage model runs, `GuardianIssueDuplicateCheck` (no model, one search) asks whether this issue repeats a lower-numbered **open** issue of the same rule on the same thing: the same asset ids or, for a rule without assets (a data-collection health rule), the same vendor, product, host, user, address, file hash and domain values. A duplicate gets a note that names the original, says how many issues are open in the group, gives a **proposed exclusion** (rule, scope, review after 7 days; a proposal, nothing is applied) and says no model ran, and the playbook ends. The lowest-numbered issue of a group is never a duplicate, so two issues running at the same moment never mark each other. Any failure means "not a duplicate" and the model runs as before. With `close_duplicates` set to `true` the duplicate is also closed as `Resolved - Duplicate Issue`; the original and every other issue are never changed. The automation is on the denylist: the model can never call it. The answer is left at `Guardian.Duplicate`.

**Data-collection health.** An issue of domain `DOMAIN_HEALTH` whose name mentions a silent data source, a yield collapse, misrouted events, a source that stopped sending, no events, ingestion, parsing or modeling is routed (`guardian_issue_routes`, row `data-health`) to the `cortex_data_health` skill in `posture` mode, through the `Other` sub-playbook. The mode is `posture` so that the run ends with the Confirmed / Not reproducible / Accepted risk candidate block with a priority, never with a threat verdict. The skill checks whether the source is still silent (`source_ingestion_health`), whether every source behind the same sender stopped together or only this one (`reporter_sources`), and for a yield issue the raw and modeled counts per hour (`dataset_raw_volume`, `datamodel_volume`); it concludes with the cause class, since when, the blast radius, the owner (data onboarding) and the fix, and proposes whether repeats should be suppressed. Every other health issue keeps the no-model route.

## Add a model provider

Follow [`../MODEL_SETUP.md`](../MODEL_SETUP.md): Microsoft Foundry (a resource key **or** Microsoft Entra ID), Google Vertex, an OpenAI-compatible gateway, or Cohere North. A cloud tenant cannot reach a model on a private
network: run the instance on an engine that can. Then run `!guardian-model` to confirm it.

## First run

1. Open any issue's War Room and run `!GuardianBootstrap` once. It creates the runtime lists.
   Then run `!GuardianHealthCheck` in the same War Room (or in the Playground, after you have added a model provider). It checks that the package is complete, the Lists agree, the model provider answers,
   the core scripts run and the tool chokepoint enforces the lists, and prints one report with the likely cause and the fix for every WARN and FAIL. A whole class of content that is not installed is reported as
   "not in this edition"; a class that is partly installed is a FAIL. It also checks the Jobs and the SOC Agent indicator type and fields, warns when `GuardianHousekeeping` is missing or disabled, and warns when `guardian_audit` is large. It writes nothing, makes at most a few tiny model
   calls, and runs XQL only with `include_xql=true`.
2. Run `!guardian-probe-model`, then the `GuardianModelAdaptation` Job once (or `!GuardianModelProfileUpdate` by hand). A hosted model in the model catalogue (one marked `probe: skip`) needs neither: its documented limits are saved when the first investigation starts. An open-weight model always needs both, even when it is in the catalogue: the window it is served with depends on the server, so Guardian never takes it from the catalogue, and the run says so. The catalogue still gives its size class.
3. Investigate an issue: in its War Room run `!DeleteContext key=Guardian`, then `!setPlaybook name=GuardianInvestigateIssue`. A run of four to six ticks takes a few minutes.
   To triage it instead (rate it, name its type, set its severity), run `!setPlaybook name=GuardianTriageAndInvestigateIssue` (see [Triage and investigation](#triage-and-investigation-rate-an-issue-then-investigate-it-by-type)).
4. Open the **Guardian** tab of the issue (verdict, report, reasoning trace, tool ledger, recommended actions). Without the layout, the same content is
   available as text: `!GuardianLayoutTrace`, `!GuardianLayoutToolLedger`, `!GuardianLayoutRecommendedActions`.
5. Approve or deny a proposed action with the buttons on the tab, or `!guardian-approve approval_id=<id>` and `!guardian-deny approval_id=<id> reason="..."`. The kill switch is `!guardian-killswitch state=on`.
6. The **Guardian Performance** dashboard (Dashboards & Reports) charts verdicts, confidence, cost, ticks, models, tool use, failures and approvals from the issue fields. The older dashboard data is also available as commands: `!GuardianWidgetCost`, `!GuardianWidgetToolLedger`, `!GuardianWidgetLoopHealth`, `!GuardianWidgetApprovalsQueue`.
7. To try it on a synthetic case: `!GuardianSimulateIncidents scenario=malware_beacon count=1`, then run step 3 on the new issue.

More: [`../CORTEX_XSIAM_RUNBOOK.md`](../CORTEX_XSIAM_RUNBOOK.md) (operation), [`../GUARDIAN_GUIDE.md`](../GUARDIAN_GUIDE.md) (capabilities, who uses it, testing) and
[`../CONTENT_REFERENCE.md`](../CONTENT_REFERENCE.md) (what each object is for).

## Upgrading

Install the new pack (method A, B or C, or repeat D), run `tools/adopt_playbooks.py` and `tools/create_jobs.py` again (with the same `GUARDIAN_SKIP_JOBS` as before). A Job that exists keeps its on/off state: enable `GuardianHousekeeping` yourself if an earlier version created it disabled; the health check warns until you do. Runtime lists (memory, audit, model profile) are kept. Then run `!GuardianHealthCheck`.
Before you push a playbook of a new version over an installed one that you have rearranged in the editor, keep your layout of it (the `view` blocks); see the release notes of the pack.

## If something goes wrong

| Symptom | Fix |
|---|---|
| "Pack does not have a valid signature" | Install with `tools/install_pack.py` (or `demisto-sdk upload -x -z`) |
| "playbook is not adopted" | Run `tools/adopt_playbooks.py` |
| `CERTIFICATE_VERIFY_FAILED` from a script | Your network inspects TLS: `export SSL_CERT_FILE=/path/to/ca-bundle.pem` (`DEMISTO_VERIFY_SSL=false` only for a lab) |
| Foundry **Test** says HTTP 429 | Raise the deployment's tokens-per-minute quota |
| Foundry **Test** says 401 or 403 | Wrong key, or the Entra principal lacks the role on the resource |
| `create_jobs.py` says the spec was rejected | Create that Job by hand from the table |
| Creating a simulated or follow-up issue fails | Install the Cortex REST API pack and add an enabled instance |
| A new run stops at once ("loop already ... ignoring stray re-entry") | `!DeleteContext key=Guardian` in that issue's War Room, then start again |
| No **Guardian** tab on an issue | The issue's type does not use `GuardianAgentRunLayout`: map it, or use the `!GuardianLayout...` commands |
| The health check warns that `guardian_audit` is large, or that `GuardianHousekeeping` is disabled | Create and enable the `GuardianHousekeeping` Job, or run `!GuardianHousekeeping` by hand |
| Every XQL query fails with "Public API request unauthorized" | More than one enabled instance answers `xdr-xql-generic-query`: keep the built-in XQL Query Engine instance and disable the other |
| An analyst cannot start Guardian on an issue | Their role lacks **Run Playbooks** under Cases and Issues |
| The triage step cannot change the severity | The role of whoever started the run (or of the Core REST API key) lacks **Change Severity** |
| Searches or XQL return nothing, with no error | Scope-based access control is on and the role's scope does not cover those issues or dataset rows |

## Sources

Checked against the Cortex XSIAM administrator guide and the demisto-sdk documentation on `cortex-docs.paloaltonetworks.com`: Marketplace (manage content packs), Marketplace permissions,
API Keys (create a new key, get the key ID, get the API URL), issue fields and layouts (create custom issue fields / layouts, with layout **Import**), Lists, Jobs (create a time-triggered
job), playbook and script access (system objects are read-only; detach), the role-based access control reference (Marketplace, Scripts, Playbooks, Jobs, Playground, Cases and Issues,
Integrations, Integration Permissions, Credentials, Public API, Fields and Types, Layout, Dashboards, Query Center), Manage API keys, Manage access to playbooks and scripts, and the SDK's `upload`
(`-x` with `-z`) and environment-variable pages. Menu names can differ between versions.
