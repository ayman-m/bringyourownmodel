Operator-owned automation that turns a finished Guardian run into the structured report the Guardian tab of an Agent Run
incident draws. It is the last task of `GuardianAgentLoop` and of the investigation branch of
`GuardianTriageAndInvestigateIncident`, runs after the investigation and does not change it. The model never calls it: it
is on the denylist and not on the allowlist.

## Script Data
---

| **Name** | **Description** |
| --- | --- |
| Script Type | python3 |
| Tags | - |
| Cortex XSOAR Version | 6.10.0 |

## Inputs
---

There are no arguments. It reads the run's state (`Guardian.Loop`, `Guardian.Triage`, `Guardian.TriageApply`,
`Guardian.ToolCatalog`), the incident, the Lists `guardian_settings`, `guardian_kill_switch` and `guardian_prompt_report`,
and, for a run that was compacted, `guardian_dropped_transcript_archive`.

## What it does
---

1. **Evidence.** Every tool call of the run, in order, numbered `t1`..`tn`: the tool, its arguments and the head of its
   result. Procedure and self-referential tools (skill reads, knowledge base search, memory, analyst questions, case notes,
   plan approval) are left out. The heads are cut so that the largest prompt fits the run's input budget; when even the
   shortest heads do not fit, the oldest calls are left out.
2. **Three model calls**, one per part, in this order: the headline, entities and relationships (`core`); the attack chain,
   timeline and process tree (`story`, given the entity ids of `core`); the findings, recommended actions and gaps
   (`close`). They use the model of the run, with no tools and no JSON mode: the JSON is taken out of the reply text. A reply
   with no usable JSON gets one repair request ("return only the JSON object"). Each call is charged to the cost ledger
   under the trigger `report_build`.
3. **Not asked of the model.** The verdict, confidence and severity come from the run's recorded verdict
   (`Guardian.Loop.verdict`, else the incident's `guardianverdict` and `guardianconfidence`) and the severity change
   `GuardianTriageApply` made, so the page always matches the incident fields.
4. **Validation.** Enums, list caps and string lengths are applied (the same ones the page applies). A reference that is not
   one of the run's calls is dropped, and an item with no valid reference is shown as unverified. An entity found neither in
   the tool results nor in the conclusion is dropped; one found only in the conclusion has no references. A generic word
   ("workstation") is not an entity. An action's command must be a command of the run's tool list, and an action about
   Guardian's own bookkeeping is dropped. Secrets in any text are masked.
5. **ATT&CK check.** Before the report is stored, every technique id in it is checked against the MITRE ATT&CK table built
   into the script (see below). Rules, in order: a current id whose name matches is kept, with the official name; a revoked
   id is replaced by the technique that replaced it (T1086 becomes T1059.001); when the id and the name disagree and the name
   is exactly the official name of another technique, the name wins (T1566.001 written for "Spearphishing Link" becomes
   T1566.002; a name that several techniques carry is told apart by the id's parent technique, then by the tactic); an
   unknown or retired id takes the id of a matching name, or else loses the id and keeps its text; anything else is left
   alone, so a defensible but weaker choice is never second-guessed. The attack chain is checked with its names; the timeline
   and the process tree follow its corrections and then the table; in free text (headline, evidence, events, findings,
   actions, gaps) a replaced id is swapped in place. Every change is listed in `Guardian.Report.attack_corrections` and in the
   step's War Room note. The tactic list is ATT&CK v20's fifteen tactics; the old name Defense Evasion still lands on Stealth,
   which kept its id (TA0005).
   The verdict block's own technique list is corrected too, with the same rules for an id on its own: `Guardian.Loop.verdict.techniques`
   (what the page chips draw) and the issue's ATT&CK techniques field (`guardianattacktechniques`, unless the run has field writes
   off). The verdict keeps its own convention of techniques without sub-techniques, so a replaced id is collapsed to its
   technique (T1086 becomes T1059); a valid list is left as written. These corrections are listed in `attack_corrections`
   too, and `Guardian.Report.verdict_techniques` says what was changed and whether it was written.
6. **An empty timeline.** When the report has no timeline (the model returned none, or the part failed), it is filled from the
   alert's own times, each event marked "(taken from the alert)" with the source `alert` and no reference: the incident's
   `occurred` and `created` times, and the time fields and labels of the incident and of the pre-fetched evidence packet.
   Only a full time is used (ISO-8601 with a zone, or epoch seconds or milliseconds of 10 or 13 digits within a month before
   and a day after the creation time); a date alone, a time with no zone, an unset zero value, SLA, due, modified and closed
   fields, and every other number are skipped. No time is ever computed or guessed. These events count as verified (the alert
   is their source): they are not in the unverified count, and the page marks them "from the alert".
7. **When it does not run.** `report_enabled` false, the kill switch on (read again before every later call), or a run started
   by a scheduled Job (`guardiantriggersource` starts with `job:`, for example the intake sweep): no model call, no report, and
   the old `Guardian.Report` is deleted. When the fixed text of the prompts does not fit the run's input budget, no call is
   made and `errors` says so. Only the archive rows of this run's own session (`Guardian.Loop.session_id`) are read.
8. **War Room note.** The report is also posted as one markdown note in the War Room (tag `guardian-report`, no HTML,
   `IgnoreAutoExtract`, at most 20,000 bytes): the verdict, the key findings with the tool calls they rest on, the ATT&CK
   techniques, the timeline, the recommended actions and the gaps. An incident type without the Guardian tab shows no report
   page, and this note keeps the report in the War Room as a record. Text from tool results is escaped so it cannot become a
   link, an image or a tag. The Guardian section of the incident's details is not touched. `Guardian.Report.war_room_note`
   says `posted`, `none`, `off` (`report_note_enabled` is false) or `failed: reason`.
9. **Output.** `Guardian.Report`, one `report_build` audit row, and a short War Room note (calls, seconds, entities,
   techniques, unverified items, errors).

## Settings
---

| **Setting** (`guardian_settings`) | **Description** |
| --- | --- |
| report_enabled | `true` by default. `false` skips the step: no model call, nothing written, and the tab shows the assessment card. |
| report_note_enabled | `true` by default. `false` skips the War Room note and nothing else: the report is still built and kept in `Guardian.Report`. |
| report_max_calls | `3` by default: how many of the three parts are asked for. Repair requests are extra. |

The prompt text is the deploy-time List `guardian_prompt_report`; the script has a built-in copy for a tenant where the List
is missing. With the kill switch on, the step does nothing.

## When it fails
---

It never fails the playbook. On an error `Guardian.Report` holds `errors` and no `report`, and the page shows the assessment
card. The page shows a report only while its `run_id`, `tick` and `fingerprint` match the run state, so a report of an earlier run is never
shown.

## Outputs
---

| **Path** | **Description** | **Type** |
| --- | --- | --- |
| Guardian.Report.v | The record version (1). | Number |
| Guardian.Report.run_id | The run the report is about. | String |
| Guardian.Report.tick | The run's tick when the report was built. | Number |
| Guardian.Report.fingerprint | The run's last assistant fingerprint when the report was built; the page shows the report only while it matches. | String |
| Guardian.Report.generated_at | When the report was built (UTC). | String |
| Guardian.Report.model | The model that answered. | String |
| Guardian.Report.calls | Model calls made, repair requests included. | Number |
| Guardian.Report.tokens | Tokens used by those calls. | Number |
| Guardian.Report.cost_usd | Cost of those calls in USD. | Number |
| Guardian.Report.seconds | Time the step took. | Number |
| Guardian.Report.report | The validated report, or null when no part gave one. | Unknown |
| Guardian.Report.refs | The tool calls the report cites: id to tool and arguments. | Unknown |
| Guardian.Report.errors | What went wrong, if anything. | Unknown |
| Guardian.Report.attack_corrections | Every change the ATT&CK check made: `{given, used, reason}`; `used` is empty when the id was dropped. | Unknown |
| Guardian.Report.verdict_techniques | The verdict's technique lists the step corrected: `{loop, field}` with `given`, `used` and `status`. | Unknown |
| Guardian.Report.war_room_note | Whether the report was also posted as a War Room note: posted, none, off or failed: reason. | String |
| Guardian.Report.timeline_from_alert | Timeline events taken from the alert because the model returned none. | Number |

## Command Example
```!GuardianReportBuild```

## ATT&CK reference data
---

The table the check uses (current techniques and sub-techniques with their official names, revoked and deprecated ids with the
technique that replaced them) is generated from MITRE's official STIX data for Enterprise ATT&CK, never written by hand. It sits
between the `# <ATTACK_TABLE>` markers in `GuardianReportBuild.py`, with the ATT&CK version in the first comment line. To refresh it,
download `enterprise-attack/enterprise-attack.json` from <https://github.com/mitre-attack/attack-stix-data> and run
`python3 scripts/build_attack_table.py PATH/TO/enterprise-attack.json` (add `--check` to only report whether it is out of date).

MITRE ATT&CK® is a registered trademark of The MITRE Corporation. The ATT&CK data is Copyright 2015-2026, The MITRE Corporation,
and is used under the [ATT&CK Terms of Use](https://attack.mitre.org/resources/terms-of-use/). MITRE's licence, which asks that any
copy reproduces its copyright designation and the licence, is reproduced here from
<https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt>:

> License
> -------
> The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK® for research,
> development, and commercial purposes. Any copy you make for such purposes is authorized provided that you reproduce
> MITRE's copyright designation and this license in any such copy.
>
> "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."
>
> Disclaimers
> -----------
> MITRE does not claim ATT&CK enumerates all possibilities for the types of actions and behaviors documented as part
> of its adversary model and framework of techniques. Using the information contained within ATT&CK to address or cover
> full categories of techniques will not guarantee full defensive coverage as there may be undisclosed techniques or
> variations on existing techniques not documented by ATT&CK.
>
> ALL DOCUMENTS AND THE INFORMATION CONTAINED THEREIN ARE PROVIDED ON AN "AS IS" BASIS AND THE CONTRIBUTOR, THE
> ORGANIZATION HE/SHE REPRESENTS OR IS SPONSORED BY (IF ANY), THE MITRE CORPORATION, ITS BOARD OF TRUSTEES, OFFICERS,
> AGENTS, AND EMPLOYEES, DISCLAIM ALL WARRANTIES, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTY THAT
> THE USE OF THE INFORMATION THEREIN WILL NOT INFRINGE ANY RIGHTS OR ANY IMPLIED WARRANTIES OF MERCHANTABILITY OR
> FITNESS FOR A PARTICULAR PURPOSE.
