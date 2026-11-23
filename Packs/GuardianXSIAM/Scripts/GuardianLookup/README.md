Operator-owned automation that runs one optional lookup of a triage playbook without ever stopping the playbook. The nine
typed triage sub-playbooks (`GuardianTriageIdentityThreat`, `EndpointThreat`, `CloudChange`, `DataExposure`,
`Misconfiguration`, `Vulnerability`, `CodeRisk`, `ExcessivePrivilege` and `AttackPath`) run every asset, issue, risk,
prevalence, vulnerability, exposure and detection-event lookup through it. The model never calls it: it is on the
denylist and not on the allowlist.

## Why it exists
---

A playbook task that runs a generic command (`|||core-get-issues`) that no enabled integration implements stops the whole
playbook ("Couldnt find any modules to run for command ... - stopping playbook"), even with *continue on error*. A task
marked *skip if unavailable* is marked "will not be executed", and so is every task after it, the investigation session
included. Both end in an investigation that never runs, with no error. A script that calls `demisto.executeCommand` gets
error entries back instead, so a missing integration becomes a line in a note.

## Script Data
---

| **Name** | **Description** |
| --- | --- |
| Script Type | python3 |
| Tags | - |
| Cortex Version | 6.10.0 |

## Commands it runs
---

Exactly these eleven read-only commands; anything else is refused with a note and nothing is run.

| **Command** | **Arguments** | **Leaves its result in** |
| --- | --- | --- |
| `core-search-assets` | `asset_ids`, `asset_names`, `page_size` | `Core.Asset` |
| `core-get-issues` | `asset_ids`, `rule_id`, `status`, `page_size`, `output_keys` | `Core.Issue` |
| `asm-list-asset-internet-exposure` | `name`, `ip_address` | `ASM.AssetInternetExposure` |
| `core-get-IP-analytics-prevalence` | `ip_address` | `Core.AnalyticsPrevalence.Ip` |
| `core-get-hash-analytics-prevalence` | `sha256` | `Core.AnalyticsPrevalence.Hash` |
| `core-get-appsec-issues` | `issue_name`, `status`, `limit` | `Core.AppsecIssue` |
| `core-get-endpoints` | `hostname`, `limit` | `Core.Endpoint` |
| `core-get-contributing-event` | `alert_ids`, `limit` | `Core.ContributingEvent` |
| `core-get-vulnerabilities` | `issue_id`, `cve_id`, `limit` | `Core.VulnerabilityIssue` |
| `core-list-risky-hosts` | `host_id` | `Core.RiskyHost` |
| `core-list-risky-users` | `user_id` | `Core.RiskyUser` |

## Inputs
---

| **Argument Name** | **Description** |
| --- | --- |
| command | Required. One of the eleven commands above. |
| asset_ids | Comma-separated Cortex asset ids (`core-search-assets`, `core-get-issues`). |
| asset_names | Comma-separated asset names (`core-search-assets`). |
| rule_id | The detection rule id (`core-get-issues`). |
| status | Comma-separated issue statuses (`core-get-issues`, `core-get-appsec-issues`). |
| page_size | The maximum number of results (`core-search-assets`, `core-get-issues`). |
| output_keys | Comma-separated issue fields to return (`core-get-issues`). |
| name | The asset name (`asm-list-asset-internet-exposure`). |
| ip_address | The IP address (`asm-list-asset-internet-exposure`, `core-get-IP-analytics-prevalence`). |
| sha256 | The SHA-256 hash of the file (`core-get-hash-analytics-prevalence`). |
| issue_name | The application-security issue name (`core-get-appsec-issues`). |
| limit | The maximum number of results (`core-get-appsec-issues`, `core-get-endpoints`, `core-get-contributing-event`, `core-get-vulnerabilities`). |
| hostname | The host name of the endpoint (`core-get-endpoints`). |
| alert_ids | Comma-separated alert ids (`core-get-contributing-event`). |
| issue_id | The id of the issue whose vulnerability record to read (`core-get-vulnerabilities`). |
| cve_id | The CVE id (`core-get-vulnerabilities`). |
| host_id | The host to read the risk record of (`core-list-risky-hosts`). |
| user_id | The user to read the risk record of (`core-list-risky-users`). |

Only the arguments of the chosen command are read; empty ones are dropped, and when none is left nothing is run.

## What it does
---

1. Calls `demisto.executeCommand(command, args)`. A generic command runs on every enabled integration that implements it,
   as `|||` does.
2. Records the error entries (including "no modules" and "unsupported") and never raises them; an exception from the call
   itself is recorded too.
3. Re-emits the successful entries' context, merged, in one entry. These are the paths the playbooks' "Add enrichment to the
   evidence packet" task (`GuardianIssueEvidence mode=append`) reads, so nothing there changes.
4. Writes `Guardian.Lookup.<command>` and a one-line note.

It is read-only. It does not change the issue.

## Outputs
---

| **Path** | **Description** | **Type** |
| --- | --- | --- |
| Guardian.Lookup.<command>.ok | True when at least one entry came back that is not an error. | Boolean |
| Guardian.Lookup.<command>.error | The error entries' text (secrets masked), or why nothing was run. | String |
| Guardian.Lookup.<command>.seconds | How long the lookup took. | Number |
| Core.Asset, Core.Issue, ASM.AssetInternetExposure, Core.AnalyticsPrevalence, Core.AppsecIssue, Core.Endpoint, Core.ContributingEvent, Core.VulnerabilityIssue, Core.RiskyHost, Core.RiskyUser | The context of the successful entries, as the command returned it. | Unknown |

## Timeout
---

The automation keeps the default script timeout (`timeout: '0'`, as every Guardian automation does).

## Command Example
```!GuardianLookup command=core-get-endpoints hostname=WS-0142 limit=5```
