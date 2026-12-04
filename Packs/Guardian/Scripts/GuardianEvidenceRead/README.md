Reads any part of a result Guardian stored whole. A tool result larger than the inline limit reaches the model as its head and
its tail; the whole result is posted to the incident's War Room as a file tagged `guardian-evidence` and registered in the
session state under an id (`E1`, `E2`, ...). Every part of the conversation a clearing removes is stored the same way as
history (`H1`, `H2`, ...). The model reads any part of either with this tool instead of running the original tool again. It
reads only the files the session stored and changes nothing.

## Script Data
---

| **Name** | **Description** |
| --- | --- |
| Script Type | python3 |
| Tags | - |
| Cortex XSOAR Version | 6.10.0 |

## Inputs
---

| **Argument Name** | **Description** |
| --- | --- |
| evidence | The id of the stored result (`E1`, ...) or history (`H1`, ...). A person names only this; the script finds the file from the session state. |
| mode | `info` (the default): the size, the lines and the shape (the lists of objects the file holds and their fields). `search`: the lines that match `pattern`. `range`: lines from `start_line`, or bytes from `offset`. `tail`: the last lines. `rows`: the rows of a list of objects. |
| pattern, regex | `search`: the text to find (case-insensitive), or a regular expression with `regex=true`. A pattern that does not compile, or that nests a repeat inside a repeat, is refused; a scan stops after 5 seconds and says where. |
| context_lines, max_matches, start_match | `search`: the lines shown around each match (2; at most 10), the matches per answer (20; at most 200), and the first match to show. |
| start_line, line_count | `range` and `tail`: the first line (1) and how many lines (200). |
| offset, length | `range`: a byte offset and a length, for a line too long to show whole (a long line is shown as a window of 2,000 characters that names its offset). |
| path, fields, where, start_row, row_count | `rows`: which list (`info` names them; `$` is the top level), the fields to keep, conditions joined by commas (`field=value` equals, `field~text` contains, case-insensitive; all must hold), the first matching row and how many rows (50). |
| max_bytes | The largest answer, 16,000 bytes by default. |
| file, file_id, limit_bytes | Filled in by the reasoning loop (the stored file it resolved from the id, and the largest answer that fits the turn); never offered to the model. |

## Always available
---

The agent always has this tool: the tool catalogue offers it after the tool budget is applied, outside that budget, and GuardianToolBridge allows it even when the allowlist in force does not name it (it is the one name with that standing). That is safe because it opens nothing new: it reads only files this incident's Guardian sessions stored, which are the redacted results of calls the allowlist had already let through, and history of the same session. Every other gate of the bridge still applies: the kill switch, the denylist (an operator who denies it on `guardian_tool_denylist` removes it, and the model is then told that a stored result cannot be read from inside the session), the operator-only set, an allowlist or policy that cannot be read, `guardian_policy` (a `deny` or `require_approval` tier for it) and the approval it asks for. Every call is audited.

A result the reasoning loop (or a sub-agent dispatch) stored in the current run, and history still held in the session's buffer, is answered from memory by the same code, without running this script, only when the bridge would run the call outright: the same gate code, in the same order, decides. Any other call goes through the bridge, which answers it as it answers any call. An answer from memory is audited too.

## What it may read
---

Only a file a record of the session's evidence index (in the session state of this incident) names, and whose whole name
matches `guardian-evidence-<letters, digits, dot, colon, dash, underscore>.json`, found among the entries tagged
`guardian-evidence` only (never among the other attachments). A record with a file id opens only the entry with that exact id;
a record with no file id (the server gave none) opens the newest tagged entry with its name. A
file or file id that no record names is refused, whoever asks (the reasoning loop through the bridge, an approved call, a
person). When the session state cannot be read the tool refuses and says so: the files are still in the War Room. When the
model asks for an id the session did not store, the reasoning loop answers with the ids that exist and does not run the
tool.

## Outputs
---

None in context. The answer (the War Room text, and the raw result the reasoning loop hands to the model) always says where it
sits in the whole (lines a to b of n, matches a to b of n, rows a to b of n matching) and, when there is more, the exact
arguments for the next part.

## Command Example
---

`!GuardianEvidenceRead evidence=E1 mode=rows path=data where="action=logon,user~admin" fields=host,user,time`
