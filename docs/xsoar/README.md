# Guardian for Cortex XSOAR 6: install

This guide is for **Cortex XSOAR 6** (6.10 or later) and the pack `Guardian-<ver>.zip`. If you run Cortex platform, use
[`../cortex-platform/README.md`](../cortex-platform/README.md): the two editions are different content, in separate downloads and separate releases, and must not be mixed.

Paths below are relative to the unzipped download (`Guardian-XSOAR-v<version>/`).

## What this edition contains

| Content type | Count | Folder inside the pack zip |
|---|---|---|
| Incident fields | 17 | `IncidentFields/` |
| Indicator fields | 10 | `IndicatorFields/` |
| Lists | 21 | `Lists/` |
| Integrations (Foundry, Vertex, OpenAI-Compatible, Cohere, GLM), unified YAML | 5 | `Integrations/` |
| Automations, unified YAML | 92 | `Scripts/` |
| Playbooks (eleven of them deprecated `(no scheduling)` copies, kept for one release) | 32 | `Playbooks/` |
| Layouts (1 incident layout, 1 indicator layout) | 2 | `Layouts/` |
| Incident types | 2 | `IncidentTypes/` |
| Indicator type | 1 | `IndicatorTypes/` |
| Widgets | 5 | `Widgets/` |
| Dashboard | 1 | `Dashboards/` |
| Pre-process rule | 1 | `PreProcessRules/` |
| Jobs | 6 | `Jobs/` |

Every integration and automation in the pack zip is a single unified YAML file: you never build anything.

## Choose how to install

Two clear paths, both from the one pack zip `pack/Guardian-<ver>.zip` in this download. Both install everything in the right order and finish with the same follow-ups
([After the install](#after-the-install-what-you-set-up-by-hand) and [Test and validate](#test-and-validate)).

| | Method | Use it when |
|---|---|---|
| **A** | **Install script** (`tools/install_pack.py`, in this download) | You can run Python 3.8 or later with network access to the server. It asks for the server and the key, so nothing has to be exported |
| **B** | **Pack upload in the console** (Marketplace > gear > Upload Content Packs) | You prefer the console, or no machine with Python can reach the server |
| C | `demisto-sdk` upload of the pack, from a clone of the repository | You already use the SDK |
| D | Item by item, in order (the separate **Manual Upload** download) | None of A to C is possible. A fallback: see its limits |

## Prerequisites

- Cortex XSOAR 6.10 or later.
- An **API key** of an administrator (Settings > Integrations > API Keys > **Get Your Key**). A key has the roles of the user who creates it. Needed by method A, by the Jobs script and by the
  Core REST API instance (see below); not by method B.
- For methods A and C and for the Jobs script: **Python 3.8 or later** (standard library only; no `pip install`). Check with `py -3 --version` (Windows) or `python3 --version`. If it is
  missing: on Windows, the installer from <https://www.python.org/downloads/> (keep the `py` launcher ticked) or *Python 3* from the Microsoft Store; on macOS, the same download or `brew install python`; on Linux,
  your package manager (`apt install python3`, `dnf install python3`).
- An account on a model provider ([`../MODEL_SETUP.md`](../MODEL_SETUP.md)).
- Check the download: `shasum -a 256 -c SHA256SUMS` in the unzipped folder (Windows: `certutil -hashfile <file> SHA256`, and compare with the line in `SHA256SUMS`).
- On a server with no internet access, the Docker images in [the table below](#air-gapped-servers-the-docker-images) must already be on the server.

## Method A: install script

```
cd Guardian-XSOAR-v<version>
py -3 tools\install_pack.py pack\Guardian-<ver>.zip          (Windows)
python3 tools/install_pack.py pack/Guardian-<ver>.zip         (macOS, Linux)
```

The script asks for **the server** (an IP address, a host name or a URL; it becomes `https://...`) and **the API key** (typed hidden). To skip the questions set `DEMISTO_BASE_URL` and
`DEMISTO_API_KEY` in your shell first. The key is never an argument of the script (it would stay in the shell history), and the script never prints, logs or stores it.

- **A self-signed or internal certificate:** add `--skip-certificate-check` (or set `DEMISTO_VERIFY_SSL=false`). Without it, a certificate error stops the script and says so.
  Behind a TLS-inspecting proxy, `export SSL_CERT_FILE=/path/to/ca-bundle.pem` is the better fix.
- The script sends the zip to the server's pack-upload endpoint and then checks that the pack is listed as installed. Guardian is a custom (unsigned) pack, so the request
  carries `skipVerify=true&skipValidation=true`; the API documents `skipVerify` as the option "when uploading a custom or dev pack".

## Method B: pack upload in the console

1. **Marketplace**, then the **gear icon**, then **Upload Content Packs**, and choose `pack/Guardian-<ver>.zip`. (The Cortex XSOAR admin guide describes this button in its
   offline-install procedure; the SDK documentation calls the same button "Upload pack".)
2. Wait for the install to finish.

**If the console refuses the pack as not signed:** the server configuration `content.pack.verify` (default `true`) controls whether custom packs that are not provided by
Cortex XSOAR are imported. Set it to `false` under **Settings > About > Troubleshooting > Add Server Configuration** (key, value, Save), upload again, and set it back if
your policy requires. Or use method A, which does not depend on it.

## Method C: `demisto-sdk` upload (from a clone of the repository)

The SDK builds the unified YAML files itself from the repository's split sources, so this method needs a clone, not the download.

```bash
git clone <this repository> && cd <the clone>
python3 -m venv .venv && .venv/bin/pip install demisto-sdk
export DEMISTO_BASE_URL="https://<your server>"
export DEMISTO_API_KEY="<api key>"
unset XSIAM_AUTH_ID                      # if it is set, the SDK switches to Cortex platform mode
.venv/bin/demisto-sdk upload -i Packs/Guardian -z --skip_validation --override-existing
python3 scripts/deploy_jobs.py           # the SDK does not create Jobs (housekeeping is created enabled, the others disabled; see "Create the Jobs")
```

`-z` zips the pack and uploads it as a pack (the same result as method B); `--override-existing` replaces an installed copy. `bash scripts/deploy.sh` does the same and also
re-syncs the shared helper code first. The repository is already shaped the way the SDK needs (a git repository, `Packs/`, `.private-repo-settings`, `Tests/secrets_white_list.json`).

## Method D: item by item, in order

Use this only if no pack install is possible. It is a **separate download**, `Guardian-XSOAR-Manual-Upload-v<version>.zip` (from the same Releases page), because the console's one-file-at-a-time upload does not read
the pack's files the way a pack install does. In particular a pack's list file, uploaded on its own, creates a list named `list-guardian_policy` that holds the whole file as its data, and Guardian cannot read it.
The manual package carries every item in the form the console expects (lists as plain data files named exactly as the list must be named), the order to import them in, where to click for each type, the API call for the types
that have no import button, and a check to run after each list. Do not mix it with the files inside the pack zip.

## Create the Jobs (all methods)

The platform does not create Jobs from a pack install. Create the six Jobs with the script (recommended), from the unzipped download:

```
python3 tools/create_jobs.py          (macOS, Linux)
py -3 tools\create_jobs.py             (Windows)
```

It reads the Job definitions from `tools/jobs/`. Like the install script, it asks for the server and the key unless
`DEMISTO_BASE_URL` and `DEMISTO_API_KEY` are set, never takes the key as an argument, and has `--skip-certificate-check`.

**`GuardianHousekeeping` is created enabled.** It is the only thing that expires pending approvals, rotates the audit list, reaps old memory rows and watches for stalled runs, so an install without it
runs none of that and the audit list grows without limit. Add `--no-housekeeping` to create it disabled (then run `!GuardianHousekeeping` by hand, and expect a WARN from the health check).
**Every other Job is created disabled**, so nothing else runs before you choose. A Job is disabled with its `forceDisable` setting, the one the console's own *Disable* action sets (the pack's job guard uses the same field);
the script reads each Job back and tells you if one is still enabled. Enable the others in the console afterwards ([which ones](#jobs-which-to-enable)), or run the script with `--enable` to create them enabled:
`--enable` leaves **`GuardianIntakeSweep` disabled** (it reads the incident queue with a model on every run); add `--enable-intake-sweep` for that one too.
It is safe to run again: it updates a Job it already created, never duplicates one, and keeps the on/off state of a Job that exists (a housekeeping Job you disabled stays disabled) unless you give `--enable`.

Or create them by hand (**Jobs** > **New Job** > Time triggered; recurring; **close previous run** on); the same settings are in `tools/jobs/job-*.json`:

| Job | Incident type | Playbook | Every |
|---|---|---|---|
| `GuardianIntakeSweep` | Guardian Agent Run | `GuardianAgentLoop` | 6 hours |
| `GuardianHousekeeping` | Unclassified | `GuardianHousekeeping` | 1 hour |
| `GuardianCaseCapture` | Unclassified | `GuardianCaseCapture` | 4 hours |
| `GuardianEvalScore` | Unclassified | `GuardianEvalScore` | 1 hour |
| `GuardianEvalHarvest` | Unclassified | `GuardianEvalHarvest` | 24 hours |
| `GuardianModelAdaptation` | Unclassified | `GuardianModelAdaptation` | 24 hours |

## After the install: what you set up by hand

A pack carries content. It cannot hold a credential, choose which of your incident types get Guardian, or decide what runs on a schedule, so these steps are yours. Console paths are those of
XSOAR 6.14; menu names can differ between versions. Anything marked **(not verified)** could not be checked against a live server when this guide was written.

### 1. The model provider instance (exactly one)

Why by hand: an instance holds a credential, and a pack never ships one. Add **exactly one** Guardian provider and disable the others. Follow [`../MODEL_SETUP.md`](../MODEL_SETUP.md) for each provider's fields. In short, at
**Settings > Integrations**, search the integration name, **Add instance**, fill the fields, press **Test**:

| Provider | Integration | Credential | Engine needed? |
|---|---|---|---|
| Microsoft Foundry (Azure) | **Guardian Foundry** | the resource key, or a Microsoft Entra ID service principal (client secret or certificate) | No (cloud endpoint) |
| Google Vertex AI | **Guardian Vertex** | the service-account JSON key (role `roles/aiplatform.user`) | No (cloud endpoint) |
| Any OpenAI-compatible server or gateway (LiteLLM, vLLM, SGLang, Ollama, OpenAI) | **Guardian OpenAI-Compatible** | the API key (bearer by default), or none | Only when the server cannot reach the gateway |
| Cohere North (private) | **Guardian Cohere** | the bearer token and the agent id | Only when the server cannot reach the North URL |

- **An engine** is needed only for a model endpoint the server cannot reach (a private gateway or North): **Settings > Integrations > Engines > Create New Engine**, install it on a host that can reach the model, and set the
  instance's **Run on** to it (MODEL_SETUP.md, "Where the integration runs, and engines").
- Press **Test**, then in the Playground run `!guardian-llm-chat user_message="Reply with the single word OK"`: it answers `OK` with the model name and token counts. `!guardian-model` shows the live provider, deployment and size.
- **OpenAI-compatible gateway:** for a certificate from an internal authority, tick **Trust any certificate (not secure)** on the instance. If the turn after a tool call never gets an answer, set **Tool results** to `text`. A thinking model needs a generous **Max output tokens** and **Request timeout**; the worked example is in MODEL_SETUP.md.
- **Cohere North:** if the turn after a tool call never gets an answer, set **Tool results** to `text` (the default is `native`). Conversation mode `per_run` is recommended.
- For a model that is **not** in the catalogue (self-hosted, open weights), run `!guardian-probe-model` and then the `GuardianModelAdaptation` job once (it measures the model and saves its profile). A catalogued cloud model gets its documented limits with no command.

### 2. The Core REST API integration instance

Why by hand: the integration is not installed with Guardian, and its instance needs a key. **Guardian needs it, not an optional extra.** Every Guardian script that writes to the server goes through
this integration's `demisto-api-post` command (or its `core-api-post` alias; the code tries both): it writes the verdict, confidence, cost and tick count onto the incident and the *Guardian* section
of the incident's details, searches incidents, reads the model provider instances (`!guardian-model`, the probe and the model adaptation), and reads and pauses Jobs (the job guard, housekeeping, the health check).
Without a working instance a run can still investigate, but the Run Summary stays empty and `!guardian-model` and the profile update fail.

1. **Settings > Integrations > Instances**, search **Core REST API**, **Add instance**.
2. Give it the server's own URL and an API key whose user may read and write content (incidents, Jobs, integrations). The health check's own advice is "a Standard API key that may read and write content".
   The fields of this dialog on 6.14 were not checked **(not verified)**; use a dedicated service user rather than a person's key.
3. **Test**, then check it from the Playground: `!demisto-api-post uri=/incidents/search body={"filter":{"page":0,"size":1}}` (or `!core-api-post ...`). `!GuardianHealthCheck` reports it as *Core REST API*.

### 3. Connect Guardian to your own incident types

Why by hand: Guardian does not take over your incident types. Attaching a playbook that calls a model is a decision about cost, data and who may see it, so you choose which types get it. The pack installs two
types of its own, **Guardian Agent Run** and **Guardian Eval Case**, which never start on their own.

1. **The default playbook.** **Settings > Objects Setup > Incidents > Types**, edit your type, and set its default playbook to **`GuardianTriageAndInvestigateIncident`**.
   Either leave *run automatically* **on**, so every new incident of the type is triaged and investigated, or leave it off and start it per incident: `!setPlaybook name="GuardianTriageAndInvestigateIncident"` in the
   incident's War Room, or the **Playbook** tab. Start by hand for the first few incidents, and turn autorun on once you have watched the cost. **(the labels of these fields were not checked on a 6.14 console)**
2. **The fields.** The 15 Guardian incident fields are associated with **Guardian Agent Run** only. Associate them with your type (**Settings > Objects Setup > Incidents > Fields**, open the field,
   *Associated incident types*), so the verdict, confidence, cost and tool counts can be stored and shown. **(not verified: whether a value is kept for a field that is not associated with the type)**
3. **The Guardian tab.** Either:
   - set your type's layout to **`GuardianAgentRunLayout`** (the Guardian tab with the report page, approval buttons, reasoning trace and tool ledger; your own layout's tabs are not shown for that type), or
   - **add the Guardian sections to your own layout:** **Settings > Objects Setup > Incidents > Layouts**, edit your layout, add a tab, and add these dynamic sections (the automation is the section's script):
     `GuardianLayoutAssessment`, `GuardianLayoutAssessmentStory`, `GuardianLayoutAssessmentFindings`, `GuardianLayoutRecommendedActions`, `GuardianLayoutTrace`, `GuardianLayoutToolLedger`;
     and these buttons: `GuardianButtonApprove`, `GuardianButtonApproveCredential`, `GuardianButtonDeny`, `GuardianButtonReply`, `GuardianButtonCompact`, `GuardianButtonPause`, `GuardianButtonResume`.
     These automations carry the tags the layout editor offers for dynamic sections and buttons.
4. **The routes.** The List `guardian_incident_routes` maps an incident's type, category and source to a family, a domain and an evidence plan, and the runbook says to add a row for each of your own types.
   After a pack install the List is read-only ([Pack items are read-only](#pack-items-are-read-only)): change `Lists/list-guardian_incident_routes.json` and install the changed pack, or use method D, where the Lists stay editable.
   Without a row the incident is routed by its name and labels only. **(not verified: whether the console lets an administrator edit a pack's List on 6.14)**

### Jobs: which to enable

`create_jobs.py` creates `GuardianHousekeeping` enabled and the other five disabled. If you created the Jobs by hand, or with `--no-housekeeping`, enable `GuardianHousekeeping` in the console (**Jobs**, select the Job, enable it); enable the others when you are ready:

| Job | What it does | Enable? |
|---|---|---|
| `GuardianHousekeeping` (hourly) | Consolidates audit rows, rotates `guardian_audit`, expires old approvals and memory, stops a stalled session and wakes a parked one. No model call | **Yes**: created enabled by `create_jobs.py`; the health check warns while it is off |
| `GuardianModelAdaptation` (daily) | Measures the model (`!guardian-probe-model`) and saves its profile. A few small model calls a day | **Yes** for a self-hosted or private model; optional for a catalogued cloud model |
| `GuardianCaseCapture` (every 4 hours) | Stores one memory row for each closed incident that has a verdict. No model call | Optional |
| `GuardianEvalHarvest` (daily), `GuardianEvalScore` (hourly) | Build and score an evaluation set from closed incidents | Only if you run evaluations |
| `GuardianIntakeSweep` (every 6 hours) | **Works through the open incident queue with a model**, read-only, in a *Guardian Agent Run* incident of its own. It costs tokens on every run | **Last, and only on purpose**, after the model works and you have checked the cost |

### The API key's user and role

Why it matters: a key has the roles of the user who creates it, and Guardian's writes run with the Core REST API instance's key. Use an **administrator** key for the install (method A and the Jobs script). For the
Core REST API instance use a key of a dedicated user that may read and write content only (the smallest role that is enough was not tested **(not verified)**). Delete keys you no longer need
(**Settings > Integrations > API Keys**). The script never stores the key; the Core REST API instance stores its key encrypted, like any integration credential.

### Pack items are read-only

A pack install marks every item **system**, so the console and the API refuse to change it ("Item is system and cannot be modified (100001)"). This is by design: the control Lists
(`guardian_policy`, `guardian_tool_allowlist`, `guardian_tool_denylist`, `guardian_preapproved`, `guardian_settings`, the persona and the prompts) cannot be widened by the agent or by a `setList`.

- **To change a Guardian item:** a playbook can be **detached** in the console (the detached copy is yours to edit; it no longer receives upgrades). An automation can be replaced only by a console import after
  *Detach* (the project's notes record this for pack-owned automations on XSIAM; **not verified on 6.14**). A pack List cannot be edited. For the control Lists, change the JSON under `Lists/` in the repository and
  upload a newer version of the pack.
- **To upgrade:** upload the newer `Guardian-<ver>.zip` (method A or B). A pack install replaces the items the pack owns and removes the ones it no longer ships; your runtime Lists (memory, audit, model profile) are kept.
  Then run `tools/create_jobs.py` again and `!GuardianBootstrap`.
- Do not widen autonomy by editing a List alone: the commands that may run without a person are also fixed in code (`GUARDIAN_AUTO_APPROVABLE_COMMANDS` in `GuardianToolBridge`).

### Air-gapped servers: the Docker images

The automations and integrations run in Docker images. A server that cannot reach Docker Hub must already hold these (Settings > About > Troubleshooting > Docker Hub images, or your own registry); the tags are read from the pack's files:

| Image | Used by |
|---|---|
| `demisto/python3:3.11.10.116949` | all 92 automations, and the integrations Guardian Cohere, Guardian OpenAI-Compatible and Guardian GLM |
| `demisto/crypto:1.0.0.13447173` | the integration Guardian Foundry |
| `demisto/googleapi-python3:1.0.0.10507473` | the integration Guardian Vertex |

### First runs

Run `!GuardianBootstrap` once in the Playground: it creates the runtime Lists (kill switch, audit, cost ledger, memory, approvals ledger, model profile and the others) with defaults, never overwrites a List that has content, and is safe to run again.
The pack cannot ship these Lists because the agent writes to them. Then continue with the checklist below.

## Test and validate

Work through these in order. Each line says what a good result looks like.

1. **`!GuardianHealthCheck`** in the Playground. It checks that the package is complete, the Lists agree, the model provider is set up and answers, the core scripts run, the Core REST API instance works and the tool chokepoint enforces the lists. It writes nothing
   and makes at most a few tiny model calls. **A good result:** the last line reads `Overall: PASS -- N PASS, 0 WARN, 0 FAIL` (SKIP lines are fine). Before the model instance exists (step 1 above) you will see FAIL lines for the provider and the model:
   that is expected. A WARN that `GuardianHousekeeping` is disabled or missing is not information: enable the Job (see [which to enable](#jobs-which-to-enable)). Every WARN and FAIL has a likely cause and a fix in the report.
2. **`!guardian-model`**: the live provider, deployment (model), size class and budgets. **Good:** the provider and model you configured, and exactly one provider enabled.
3. **A test incident, start to finish.** Create an incident of type **Guardian Agent Run** (**Incidents > New Incident**) and click **Investigate** if it sits in *Pending* (it never starts by itself); or create an incident of your own type
   with the playbook attached (step 3 above). **Good:**
   - a **Guardian triage** note appears first in the War Room (severity, type, confidence, a short analysis), and the incident's severity and phase are set (your own type with the triage playbook only);
   - the investigation runs for several turns, each turn's reasoning and tool calls visible in the War Room, and ends with a **Guardian investigation** note and a verdict;
   - the **Guardian** tab shows the verdict, confidence and severity, the report in three sections (Guardian Assessment, Attack Story, Findings), the Recommended Actions, the reasoning trace and the tool-call ledger;
   - the **fields** `guardianverdict`, `guardianconfidence`, `guardianattacktechniques`, `guardiancostusd` and `guardiantickcount` are filled (they stay empty if the Core REST API instance does not work);
   - **time and cost:** in the lab, a full investigation took about 90 seconds in 5 turns on Microsoft Foundry (`gpt-5-mini`), and a median of about 42 seconds and $0.007 on Google Vertex (Gemini 2.5 Flash) over a 46-case benchmark. Yours depends on the model
     and the case. The cost is on the incident (`guardiancostusd`) and on the dashboard's cost widget.
4. **An approval round trip.** When the agent proposes a state-changing action, the tool bridge holds it and posts an approval instead of running it. **Good:** the Tool Ledger on the Guardian tab shows the action as *pending*; approve with the **Approve** button
   (or `!guardian-approve approval_id=<id>`; deny with the **Deny** button or `!guardian-deny approval_id=<id> reason="..."`; a credential-class action also needs `confirm=CONFIRM`); the ledger then shows it as executed (or denied, and a denied action never runs).
5. **The kill switch.** `!guardian-killswitch state=on reason="test"` halts all agent activity. **Good:** a running loop exits cleanly on its next tick, every tool dispatch is denied (including pre-approved ones), and a run
   started while it is on does no work; `!guardian-killswitch state=off` resumes. Test it once on a test incident before you rely on it. The state is in the List `guardian_kill_switch` (**Settings > Advanced > Lists**).
6. **Where the audit is.** Every tool call is an immutable row in the List **`guardian_audit`** (**Settings > Advanced > Lists**) and a War Room entry; the Tool-Call Ledger on the Guardian tab shows the current incident's rows. Approvals are in `guardian_approvals_ledger`,
   cost in `guardian_cost_ledger`. These Lists are protected: the agent cannot rewrite them.

More: [`../OPERATOR_RUNBOOK.md`](../OPERATOR_RUNBOOK.md) (operation) and [`../GUARDIAN_GUIDE.md`](../GUARDIAN_GUIDE.md) (capabilities, who uses it, testing).

## Triage and investigation of one incident

To have Guardian rate an incident and then investigate it, attach the playbook **`GuardianTriageAndInvestigateIncident`**
to the incident (as its type's playbook, or `!setPlaybook name="GuardianTriageAndInvestigateIncident"` in its War Room).
It runs a short triage session that ends with a fixed block (severity, type, confidence, and optionally an analysis,
recommendations and a complexity rating), sets the incident's severity and phase behind guards, writes a "Guardian
triage" note, and then runs a full investigation through the sub-playbook for the incident's type (`GuardianTriagePhishing`,
`IdentityThreat`, `EndpointThreat`, `NetworkThreat`, `DataExposure`, `Vulnerability`, or `GuardianTriageOther`, which
investigates on the skill the incident route chose). The triage summary and the conclusion are also kept in one section
at the end of the incident's details, behind the line `--- Guardian (automated) ---`; the original text is never
changed. That write uses the Core REST API integration Guardian already needs.

**Model routing (optional).** The protected list `guardian_model_routing` ships empty: every call uses the provider
instance's configured model, exactly as before. Fill it (edit `Lists/list-guardian_model_routing.json` and redeploy) to
send the triage session and each investigation complexity level to a model of your choice; the routing rules are in
[`../OPERATOR_RUNBOOK.md`](../OPERATOR_RUNBOOK.md). Only this playbook routes: the *Guardian Agent Run* incidents and the
intake Job (`GuardianAgentLoop`) always use the configured model.

Upgrading from a version with `GuardianTriageIncident`: that playbook is now `GuardianTriageAndInvestigateIncident`.
Re-point any incident type or Job that used the old name, then delete the old playbook.

**If the scheduled follow-up runs do not work on your server** (a session stops after its first turn), the pack also holds the same
flow without scheduled commands: attach `GuardianTriageAndInvestigateIncident (no scheduling)` instead. The original playbooks are
unchanged and nothing uses the new mode until you attach it. How it works, its limits and how to go back:
[`../OPERATOR_RUNBOOK.md`](../OPERATOR_RUNBOOK.md#running-a-session-without-scheduled-commands-the-no-scheduling-playbooks).

## Upgrading

Install the new pack (method A, B or C, or repeat D), run `tools/create_jobs.py` again (a Job that exists keeps its on/off state, so enable `GuardianHousekeeping` yourself if an earlier version created it disabled; the health check warns until you do) and `!GuardianBootstrap`, and keep your runtime lists (memory, audit, model profile): a pack install does not delete them.
Then run `!GuardianHealthCheck`.

## If something goes wrong

| Symptom | Fix |
|---|---|
| The console says the pack is not signed | Set `content.pack.verify` to `false` (method B), or use `tools/install_pack.py` |
| The script says the TLS certificate was not accepted, or `CERTIFICATE_VERIFY_FAILED` | A self-signed or internal certificate: run again with `--skip-certificate-check`. A network that inspects TLS: `export SSL_CERT_FILE=/path/to/ca-bundle.pem` |
| The script says the server refused the API key (401 or 403) | The key is wrong, was cut when copied, was revoked, or its user is not an administrator |
| `python3: command not found`, or `'py' is not recognized` | Python is not installed or not on the PATH: see Prerequisites. On Windows try `py -3`, then `python`; on macOS and Linux `python3`, then `python` |
| `demisto-sdk` behaves as if it were on Cortex platform | `unset XSIAM_AUTH_ID` |
| Foundry **Test** says HTTP 429 | Raise the deployment's tokens-per-minute quota |
| Foundry **Test** says 401 or 403 | Wrong key, or the Entra principal lacks the role on the resource |
| `create_jobs.py` says the spec was rejected | Create that Job by hand from the table |
| `create_jobs.py` says a Job is still enabled | Disable it in the console (Jobs page) before the model is set up |
| The verdict and cost fields stay empty | The Core REST API instance is missing, disabled or its key cannot write: see "The Core REST API integration instance" |
| A new run stops at once ("loop already ... ignoring stray re-entry") | `!DeleteContext key=Guardian` in that incident's War Room, then start again |
| A *Guardian Agent Run* incident sits in Pending | By design: it never starts on its own. Click Investigate, or let the intake job triage normal incidents |

## Sources

Checked against the Cortex XSOAR 6.14 administrator guide and the demisto-sdk and XSOAR API documentation on `cortex-docs.paloaltonetworks.com`: Marketplace > Upload Content Packs
(install a content pack offline); server configurations (`content.pack.verify`) and Add Server Configuration (Marketplace troubleshooting); API Keys; Lists; Incident Fields; Incident
Types; Pre-Process Rules; Jobs (create a time-triggered job); dashboards and the widget library; the content-packs API (`skipVerify`, `skipValidation`); the SDK's `upload`,
`zip-packs` and environment-variable pages. Menu names can differ between versions.

The sections *After the install* and *Test and validate* were checked against this repository's own guides and code (`MODEL_SETUP.md`, `OPERATOR_RUNBOOK.md`, `GUARDIAN_GUIDE.md`, the health check and the shared helper that writes through the Core REST API); what is marked *not verified* was not checked against a live server.
