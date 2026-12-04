"""GuardianReportBuild -- turn a finished Guardian run into the structured `Guardian.Report` the incident page draws.

The investigation is not touched. This is a separate step after it (the last task of `GuardianAgentLoop` and of the
investigation branch of `GuardianTriageAndInvestigateIncident`). It asks the run's model for a JSON report in three
focused calls, so every reply stays small:

- core: headline, entities, edges;
- story: attack, timeline, tree (given the entity ids from core);
- close: findings, actions, gaps.

Input: the run's transcript (`Guardian.Loop.messages`, plus the dropped-transcript archive when the run was compacted),
the conclusion, the recorded verdict (`Guardian.Loop.verdict`, else the incident's `guardianverdict` and
`guardianconfidence` fields), the severity change `GuardianTriageApply` made, and the tool names in
`Guardian.ToolCatalog`.

- **Evidence.** Every tool call of the run in order, numbered t1..tn: the tool, its arguments and the head of its result.
  Procedure and self-referential tools (`GUARDIAN_REPORT_SKIP_TOOLS`) are left out. The heads are cut so the largest of the
  three prompts fits the run's input budget (`model_params.max_input_tokens` at `GUARDIAN_CHARS_PER_ESTIMATED_TOKEN`
  characters per token), less a reserve of one group's reply: that budget already leaves room for the provider's reply
  (`output_reserve_tokens`), so the reserve is not counted twice. When even the shortest heads do not fit, the oldest
  calls are left out.
- **Model calls.** One `guardian-llm-chat` call per group, no tools and no `response_format` (a provider may ignore it):
  the JSON is taken out of the text. A reply with no usable JSON gets ONE repair request ("return only the JSON object").
  `report_max_calls` (`guardian_settings`, default 3) is the number of groups asked for, in the order above; repair
  requests are extra. The model is the one the run was routed to.
- **Not asked of the model.** Verdict, confidence and severity come from the run's own record, so the page always agrees
  with the incident fields.
- **Validation and grounding.** Enums, caps and string lengths are the ones the page applies (`GuardianLayoutAssessment`).
  A ref that is not an evidence id is dropped. An entity value found neither in the evidence results nor in the conclusion
  is dropped; one found only in the conclusion keeps an empty ref list, so the page shows it as unverified. A command in
  an action must be in the run's tool list, and an action about Guardian's own bookkeeping is dropped.

Output: `Guardian.Report` (written with `setContext`, so a re-run replaces it):

    {v, run_id, tick, fingerprint, generated_at, model, calls, tokens, cost_usd, seconds, report, refs, errors}

`report` is the merged report (or null when no group gave one) and `refs` maps each cited evidence id to
`{tool, summary}`, built here from the evidence list and never taken from the model. One `report_build` audit row is
written, each call is charged through `GuardianCostLedger`, and a short note goes to the War Room. The page shows the
report only while `run_id`, `tick` and `fingerprint` (the run's last assistant fingerprint) match the run state, so a report of
an earlier run on the same incident is never shown.

It never raises. A failure writes `Guardian.Report` with `errors` and no report, and the page falls back to the
assessment card. With `report_enabled` false in `guardian_settings`, with the kill switch on, or for a run started by a
scheduled Job (`guardiantriggersource` starting with `job:`, such as the intake sweep, which investigates the whole queue
and has no single incident to report on) it makes no model call and writes no report; it deletes `Guardian.Report`, so a
report of an earlier run cannot be shown. The kill switch is read again before every later model call. When the fixed
text of the prompts does not fit the run's input budget it makes no call and says so in `errors`. It is operator-owned: denylisted and not on the allowlist, so the model can never call it.
"""

import json
import re
import time
from datetime import datetime, timezone

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401

# <GUARDIAN_COMMON_INJECT>
# <GUARDIAN_COMMON>
# ---------------------------------------------------------------------------
# Everything between this marker and the matching closing marker below is
# shared code that is copied into every Guardian script that carries a
# placeholder region. The block is self-contained: it relies on `demisto`,
# `json` and the `CommonServerPython` star-import (standard boilerplate at the
# top of every Guardian script) and on nothing else in this file.
# ---------------------------------------------------------------------------

#: Substrings (case-insensitive) of a dict key that mark its value as
#: secret-ish and therefore subject to masking by ``guardian_redact``.
#: Substring matching intentionally over-redacts (e.g. "api_key_id" still
#: masks) because silent leakage is the worse failure mode for a SOC audit
#: trail.
#:
#: The bare substring "key" is deliberately not included: it would match any
#: field named "key" -- for example the lookup key of a stored memory note,
#: which is not a secret -- and mask legitimate data to "***" before the model
#: or an analyst sees it. Instead the secret-bearing compound shapes are
#: enumerated individually: every `*_key` credential field
#: (access/secret/signing/encryption/decryption/master/hmac/consumer/ssh/
#: private/api key) still masks. `session`/`jwt`/`secret` (present as their own
#: substrings) transitively cover `session_key`/`jwt_key`/`secret_key`, so
#: those are not repeated.
GUARDIAN_SENSITIVE_KEY_SUBSTRINGS = (
    "password",
    "passwd",
    "pwd",
    "token",
    "api_key",
    "apikey",
    "api-key",
    "access_key",
    "secret",
    "secret_key",
    "signing_key",
    "encryption_key",
    "decryption_key",
    "master_key",
    "hmac_key",
    "consumer_key",
    "ssh_key",
    "credential",
    "authorization",
    "auth",
    "private_key",
    "bearer",
    "cookie",
    "otp",
    "pin",
    "session",
    "access_token",
    "refresh_token",
    "client_secret",
    "jwt",
    "signature",
)

#: Mask written in place of a redacted secret value.
GUARDIAN_REDACTED_VALUE = "***"

#: Cap applied ONLY to the mask substituted for a value redacted under a
#: sensitive key (belt-and-suspenders in case ``GUARDIAN_REDACTED_VALUE`` ever
#: grows past this). Deliberately NOT applied to non-secret string values --
#: a generic size cap on arbitrary tool output is a SEPARATE 16KB mechanism
#: that lives in GuardianToolBridge, not here. Capping every string here
#: would silently truncate legitimate tool evidence before the model (or an
#: analyst reading the War Room) ever sees it.
GUARDIAN_MAX_VALUE_LEN = 512

#: DBotScore integer -> label, the only four values XSOAR's reputation model
#: defines. Anything else (out of range / not an int) maps to "Unknown".
GUARDIAN_DBOT_LABELS = {0: "Unknown", 1: "Good", 2: "Suspicious", 3: "Bad"}

#: The Go zero-value timestamp XSOAR stores in `dueDate` when no SLA timer is
#: running. Any timestamp starting with this prefix means "no SLA", not a
#: real date in the year 1 — treat it as null or it poisons date sorts.
GUARDIAN_NO_SLA_DATE_PREFIX = "0001-01-01"

#: Context namespace every Guardian read/write lives under, so Guardian's
#: incident-scoped state can never collide with another pack's Context keys.
GUARDIAN_CONTEXT_NAMESPACE = "Guardian"

#: XSOAR entry Type for an error War Room entry (`entryTypes['error']` in
#: CommonServerPython). Hardcoded here too so this block has no dependency
#: beyond `demisto`/`json` when pasted into a consumer script.
GUARDIAN_ERROR_ENTRY_TYPE = 4

#: Entry Type of a warning War Room entry (`entryTypes['warning']`, what `return_warning` writes).
GUARDIAN_WARNING_ENTRY_TYPE = 11

#: Platform-client failure phrases (`... failed client execute - error: request to
#: [...] returned non-whitelisted status [500] ...`). A command that reports a failed platform
#: call through `return_warning` leaves them as the plain-string Contents of ONE warning entry
#: (Type 11) and nothing else. Only that shape is read for this wording (see guardian_execute):
#: a note, a stored List, a memory value or a war-room entry read back can QUOTE the same text
#: as data, and must never turn into an error. Deliberately the framework's own wording only --
#: never the bare word "error", and never the entry Type alone: some integrations warn on an
#: empty result.
_GUARDIAN_HTTP_FAILURE_TEXT_PATTERN_STR = r"(?i)non-whitelisted status \[\d{3}\]|failed client execute"

#: Commands that read Guardian's own stored data (Lists, war-room entries, incidents, context)
#: and every `Guardian*` script. Their replies are data that may quote a failed lookup, so the
#: failure-wording rule is never applied to them, whatever the shape of the reply.
_GUARDIAN_STORED_DATA_READERS = frozenset(("getlist", "getentries", "getincidents", "getcontext"))

#: Message substrings that mark a failed `executeCommand` entry as an auth
#: failure (never worth blind-retrying) vs. a transient one (worth retrying).
_GUARDIAN_AUTH_ERROR_HINTS = (
    "unauthorized",
    "unauthenticated",
    "authentication failed",
    "invalid api key",
    "invalid credentials",
    "access denied",
    "forbidden",
    " 401",
    "(401)",
    " 403",
    "(403)",
)
_GUARDIAN_RETRYABLE_ERROR_HINTS = (
    "timed out",
    "timeout",
    "rate limit",
    "too many requests",
    "temporarily unavailable",
    "connection reset",
    "connection refused",
    "service unavailable",
    " 429",
    "(429)",
    " 502",
    "(502)",
    " 503",
    "(503)",
    " 504",
    "(504)",
    "internal server error",
)


def guardian_envelope(ok, data=None, error=None, retryable=False, is_auth_error=False):
    """Build the canonical Guardian tool-result envelope.

    Every Guardian helper/bridge that can fail returns this exact shape so
    callers (including the LLM-facing tool bridge) can branch on failure
    without inspecting exceptions or provider-specific error shapes.

    :param ok: ``True`` if the operation succeeded.
    :type ok: ``bool``
    :param data: The successful payload, or partial/raw data on failure.
    :param error: Human-readable error message, or ``None`` on success.
    :type error: ``str`` or ``None``
    :param retryable: ``True`` if retrying the same call might succeed later
        (e.g. rate limit, transient 5xx). Never ``True`` alongside
        ``is_auth_error``.
    :type retryable: ``bool``
    :param is_auth_error: ``True`` if the failure looks like an
        authentication/authorization problem (retrying without fixing
        credentials will never help).
    :type is_auth_error: ``bool``
    :return: ``{"ok", "data", "error", "retryable", "is_auth_error"}``
    :rtype: ``dict``
    """
    return {
        "ok": bool(ok),
        "data": data,
        "error": error,
        "retryable": bool(retryable),
        "is_auth_error": bool(is_auth_error),
    }


def _guardian_classify_error_text(message):
    """Classify a single error message as auth-error and/or retryable.

    :param message: The error text to inspect.
    :type message: ``str``
    :return: ``(is_auth_error, retryable)``
    :rtype: ``tuple(bool, bool)``
    """
    text = (message or "").lower()
    is_auth_error = any(hint in text for hint in _GUARDIAN_AUTH_ERROR_HINTS)
    retryable = (not is_auth_error) and any(hint in text for hint in _GUARDIAN_RETRYABLE_ERROR_HINTS)
    return is_auth_error, retryable


def _guardian_entry_carries_data(candidate):
    """True when a War Room entry holds a payload a caller can use.

    An empty entry, an error entry and a warning that only holds text are not data.
    """
    if not isinstance(candidate, dict):
        return False
    if candidate.get("Type") == GUARDIAN_ERROR_ENTRY_TYPE:
        return False
    candidate_contents = candidate.get("Contents")
    if candidate_contents in (None, "", [], {}):
        return False
    # another warning that only holds text is not data; any other entry is
    return not (candidate.get("Type") == GUARDIAN_WARNING_ENTRY_TYPE and isinstance(candidate_contents, str))


def _guardian_entry_is_stored(entry):
    """True for an entry that `getEntries` read back from the War Room: a stored entry has an ID."""
    entry_id = entry.get("ID")
    return entry_id is not None and str(entry_id).strip() != ""


def _guardian_entry_source(entry):
    """The brand and instance an entry came from, as ``brand/instance`` (empty when it carries neither)."""
    metadata = entry.get("Metadata") if isinstance(entry.get("Metadata"), dict) else {}
    brand = metadata.get("brand") or entry.get("Brand") or ""
    instance = metadata.get("instance") or entry.get("ModuleName") or ""
    parts = [str(part) for part in (brand, instance) if part]
    if len(parts) == 2 and parts[0] == parts[1]:
        parts = parts[:1]
    return "/".join(parts)


def _guardian_entry_error_text(entry, message):
    """Prefix an error message with the brand and instance that produced it, when the entry names them."""
    source = _guardian_entry_source(entry)
    return f"[{source}] {message}" if source else message


def guardian_execute(command, args, using=None, partial_ok=False):
    """Run an XSOAR command via ``demisto.executeCommand`` with the Guardian
    no-silent-success discipline.

    ``demisto.executeCommand`` **never raises** on command failure — it
    returns a list of War Room entries, some of which may carry
    ``Type == 4`` (``entryTypes['error']``). Callers that only check "did an
    exception happen?" will read a failed containment action as a success.
    A failure that arrives some other way also counts, in one confirmed shape only: the
    reply is warning entries (``return_warning``, ``Type == 11``) whose string Contents
    carry the platform client's failure wording, and no other entry carries data. A
    warning without that wording is not an error, a warning next to data is not an
    error, and a note, a stored List or a war-room entry that merely quotes the wording
    is data (the wording is never read in the replies of ``getList``, ``getEntries``,
    ``getIncidents``, ``getContext`` or a ``Guardian*`` script).
    This wraps the call, inspects **every** returned entry, and returns
    ``ok=False`` if **any** entry is an error entry — this function itself
    also never raises (a Python exception from the call itself, e.g. a bad
    command name, is caught and turned into a ``retryable`` envelope).
    One exception: ``getEntries`` returns the War Room's STORED entries, and an old red entry
    (it carries an ``ID``) is data of that read, not a failure of this call.

    :param command: The XSOAR command / script name to run (e.g. ``"ip"``,
        ``"setIncident"``).
    :type command: ``str``
    :param args: Command arguments.
    :type args: ``dict``
    :param using: Optional integration instance name to pin the command to
        (passed through as the ``using`` arg XSOAR recognizes).
    :type using: ``str`` or ``None``
    :param partial_ok: Only for a plain read that several integration instances may answer. When
        some entries are errors and at least one other entry carries data, the call is ``ok`` and
        the error messages are returned under one extra key, ``partial_errors``. Leave it off for
        any command that changes something: one failed instance must stay a failure.
    :type partial_ok: ``bool``
    :return: A :func:`guardian_envelope`. ``data`` on success is the raw list
        of War Room entries returned by ``executeCommand`` (callers needing a
        single JSON payload should pull ``entry["Contents"]`` themselves —
        multi-entry results are common and this helper doesn't guess which
        entry the caller wants). Every error message names the brand and instance of its entry
        when the entry has them.
    :rtype: ``dict``
    """
    import json  # defensive: this block is injected verbatim into other
    # scripts (see module docstring) and must not depend on the consuming
    # script's top-level `import json` actually being present.

    call_args = dict(args) if args else {}
    if using:
        call_args["using"] = using

    try:
        entries = demisto.executeCommand(command, call_args)
    except Exception as exc:  # still never raise outward — convert to envelope
        return guardian_envelope(
            False,
            error=f"executeCommand raised for '{command}': {exc}",
            retryable=True,
        )

    if not entries:
        return guardian_envelope(True, data=[])

    command_name = str(command or "")
    stored_entries_are_data = command_name.lower() == "getentries"
    error_messages = []
    is_auth_error = False
    retryable = False
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if entry.get("Type") == GUARDIAN_ERROR_ENTRY_TYPE:
            if stored_entries_are_data and _guardian_entry_is_stored(entry):
                continue
            # Redact BEFORE flattening to text -- mirrors the success path
            # (GuardianToolBridge's guardian_bridge_shape_result also runs
            # guardian_redact on the structured Contents before
            # serializing). A failing entry's Contents can be a dict an
            # upstream integration returned verbatim (e.g. echoing back the
            # request it rejected, api_key included) -- guardian_redact
            # masks any dict value under a sensitive key; it is a no-op on
            # an already-scalar string Contents (nothing to structurally
            # redact there -- see guardian_scrub_secrets below for that
            # free-form-string case, applied by callers at their own
            # error-string chokepoint).
            contents = guardian_redact(entry.get("Contents"))
            if isinstance(contents, str) and contents:
                message = contents
            elif contents is not None:
                message = json.dumps(contents, default=str)
            else:
                message = entry.get("HumanReadable") or f"{command} failed"
            error_messages.append(_guardian_entry_error_text(entry, message))
            entry_auth, entry_retryable = _guardian_classify_error_text(message)
            is_auth_error = is_auth_error or entry_auth
            retryable = retryable or entry_retryable

    # An error that did not arrive as a Type 4 entry: the confirmed shape is a command that
    # reports a failed platform call through `return_warning` -- ONE warning entry (Type 11)
    # whose string Contents carry the platform client's own failure wording (see
    # _GUARDIAN_HTTP_FAILURE_TEXT_PATTERN_STR), with no other entry carrying data. Nothing
    # else is read for that wording: a Type 1 note, a stored List (`getList` returns it as a
    # JSON string), a memory value or a war-room entry read back can quote the same words
    # as data. A warning without the wording, or next to a data entry, is a normal result and
    # is passed through unchanged, and so is any data that merely mentions the word "error".
    reads_stored_data = command_name.lower() in _GUARDIAN_STORED_DATA_READERS or command_name.startswith("Guardian")
    if not error_messages and not reads_stored_data:
        import re  # defensive: see the module docstring

        if not any(_guardian_entry_carries_data(entry) for entry in entries):
            for entry in entries:
                if not isinstance(entry, dict) or entry.get("Type") != GUARDIAN_WARNING_ENTRY_TYPE:
                    continue
                contents = entry.get("Contents")
                if not isinstance(contents, str) or not re.search(_GUARDIAN_HTTP_FAILURE_TEXT_PATTERN_STR, contents):
                    continue
                try:
                    parsed = json.loads(contents)
                except (TypeError, ValueError):
                    parsed = None
                if isinstance(parsed, (dict, list)):
                    continue  # a JSON document is data that quotes the wording, not a failure report
                error_messages.append(_guardian_entry_error_text(entry, contents))
                entry_auth, entry_retryable = _guardian_classify_error_text(contents)
                is_auth_error = is_auth_error or entry_auth
                retryable = retryable or entry_retryable

    # Auth precedence: a multi-entry response can independently OR in an
    # auth-flavored entry AND a retryable-flavored entry (e.g. one "401
    # Unauthorized" entry plus one "503" entry in the same executeCommand
    # response). guardian_envelope's contract is that retryable is never
    # True alongside is_auth_error -- retrying without fixing credentials
    # will never help regardless of what else looked transient.
    retryable = retryable and not is_auth_error

    if error_messages and partial_ok and any(_guardian_entry_carries_data(entry) for entry in entries):
        # A plain read answered by several instances: the healthy one returned the rows. The
        # failures are handed back so the caller can say which instance failed.
        partial = guardian_envelope(True, data=entries)
        partial["partial_errors"] = error_messages
        return partial

    if error_messages:
        return guardian_envelope(
            False,
            data=entries,
            error="; ".join(error_messages),
            retryable=retryable,
            is_auth_error=is_auth_error,
        )

    return guardian_envelope(True, data=entries)


def guardian_project_incident(inc):
    """Project a raw XSOAR incident object down to Guardian's 9-field
    summary, so the model/audit trail never carries a full incident's worth
    of tokens for a routine lookup.

    :param inc: A raw incident dict (e.g. from ``demisto.incident()`` or an
        ``incidents/search`` result).
    :type inc: ``dict``
    :return: ``{id,name,type,severity,status,owner,created,modified,due_date}``
    :rtype: ``dict``
    """
    inc = inc or {}
    return {
        "id": inc.get("id"),
        "name": inc.get("name"),
        "type": inc.get("type"),
        "severity": inc.get("severity"),
        "status": inc.get("status"),
        "owner": inc.get("owner"),
        "created": inc.get("created"),
        "modified": inc.get("modified"),
        "due_date": guardian_normalize_due(inc.get("dueDate")),
    }


def guardian_dbot_label(score):
    """Map a DBotScore integer (0-3) to its label.

    :param score: A DBotScore value, or anything score-like (numeric string
        also accepted).
    :return: One of ``"Unknown"``, ``"Good"``, ``"Suspicious"``, ``"Bad"``.
        Anything unparseable or out of the 0-3 range also maps to
        ``"Unknown"`` rather than raising.
    :rtype: ``str``
    """
    try:
        score_int = int(score)
    except (TypeError, ValueError):
        return "Unknown"
    return GUARDIAN_DBOT_LABELS.get(score_int, "Unknown")


def guardian_normalize_due(due):
    """Normalize an XSOAR SLA/``dueDate`` timestamp.

    XSOAR stores the Go zero-value ``"0001-01-01T00:00:00Z"`` in ``dueDate``
    when no SLA timer is running. Left as-is, that timestamp sorts *before*
    every real deadline and silently poisons "what's most overdue" logic.
    This normalizes any ``0001-01-01``-prefixed value to ``None``.

    :param due: The raw ``dueDate`` value (or anything else — non-strings
        pass through unchanged).
    :return: ``None`` if ``due`` is the Go zero-value timestamp, else ``due``
        unchanged.
    """
    if isinstance(due, str) and due.startswith(GUARDIAN_NO_SLA_DATE_PREFIX):
        return None
    return due


#: ATT&CK technique-id grammar: ``T####`` or a sub-technique ``T####.###``.
#: Kept as a plain string, not a pre-compiled pattern -- this constant lives
#: inside the injected GUARDIAN_COMMON block (see module docstring) and a
#: module-level ``re.compile(...)`` would need ``re`` imported at that same
#: module scope, which every consuming script isn't guaranteed to have done.
GUARDIAN_TECHNIQUE_PATTERN_STR = r"^T\d{4}(?:\.\d{3})?$"


def guardian_normalize_techniques(value):
    """Normalize a raw ATT&CK technique-id collection into a clean, sorted list.

    Shared by every Guardian surface that ingests model-authored technique ids
    (the reasoning loop's verdict-telemetry write, the eval scorer) so they
    can never drift out of sync on what counts as a valid id.

    :param value: A ``list`` of technique-id-like strings, a single
        comma/whitespace-separated string (``"T1566, T1078"``), or ``None``.
    :return: Uppercased, whitespace-trimmed ids matching the ATT&CK grammar
        (``T####`` or ``T####.###``), with any sub-technique collapsed to its
        parent (``T1566.001`` -> ``T1566``), de-duplicated and sorted.
        Anything that doesn't match the grammar is silently dropped.
        ``None``/empty input -> ``[]``.
    :rtype: ``list`` of ``str``
    """
    import re  # defensive: this block is injected verbatim into other
    # scripts (see module docstring) and must not depend on the consuming
    # script's top-level `import re` actually being present.

    if isinstance(value, str):
        items = re.split(r"[,\s]+", value)
    elif isinstance(value, list):
        items = value
    else:
        items = []
    techniques = set()
    for item in items:
        if item is None:
            continue
        candidate = str(item).strip().upper()
        if not candidate:
            continue
        if not re.match(GUARDIAN_TECHNIQUE_PATTERN_STR, candidate):
            continue
        techniques.add(candidate.split(".")[0])
    return sorted(techniques)


def guardian_estimate_tokens(text):
    """Bias-low token estimate for a chunk of text.

    Uses the ``chars / 4`` heuristic Guardian uses throughout (matches
    typical English/code tokenization closely enough for budgeting), plus a
    flat ``+5`` so short/empty strings never estimate to zero tokens (message
    envelopes, role markers, etc. always cost a handful of tokens even when
    the payload is empty).

    :param text: The text to estimate. Non-strings are JSON-serialized first
        (so callers can pass a dict/list tool result directly).
    :return: Estimated token count.
    :rtype: ``int``
    """
    import json  # defensive: see guardian_execute's identical local import
    # -- this injected block must not depend on the consuming script's
    # top-level `import json` actually being present.

    if text is None:
        text = ""
    elif not isinstance(text, str):
        text = json.dumps(text, default=str)
    return (len(text) // 4) + 5


def _guardian_is_sensitive_key(key, sensitive_substrings):
    """Return ``True`` if ``key`` (a dict key) looks secret-ish."""
    if not isinstance(key, str):
        return False
    lowered = key.lower()
    return any(substr in lowered for substr in sensitive_substrings)


def _guardian_redact_value(key, value, sensitive_substrings):
    """Redact a single value, recursing into dicts and lists.

    ``key`` is ``None`` for list elements, which have no key name to check —
    those are never masked and are never length-capped either: this function
    only shortens a string when it is substituting the redaction mask itself
    (see ``GUARDIAN_MAX_VALUE_LEN``). A non-secret string is returned exactly
    as given, no matter how long, so legitimate tool output and evidence is
    never silently truncated before it reaches the model or an analyst.

    Leaf-key scope: only a **leaf** string value whose own dict key matches a
    sensitive substring is masked. A sensitive parent key whose value is
    itself a dict or list is recursed into (not masked wholesale), so a nested
    leaf with a non-matching key name is not masked even under a
    sensitive-looking parent, e.g. ``{"credentials": {"value": "secret"}}``
    leaves ``"secret"`` untouched because the leaf key is ``"value"``, not
    ``"credentials"``. This is an intentional limitation of the leaf-key
    design.
    """
    if isinstance(value, dict):
        return _guardian_redact_walk(value, sensitive_substrings)
    if isinstance(value, list):
        return [_guardian_redact_value(None, item, sensitive_substrings) for item in value]
    if isinstance(value, str):
        if key is not None and _guardian_is_sensitive_key(key, sensitive_substrings):
            return GUARDIAN_REDACTED_VALUE[:GUARDIAN_MAX_VALUE_LEN]
        return value
    return value


def _guardian_redact_walk(obj, sensitive_substrings):
    if isinstance(obj, dict):
        return {k: _guardian_redact_value(k, v, sensitive_substrings) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_guardian_redact_value(None, item, sensitive_substrings) for item in obj]
    return obj


def guardian_redact(obj, extra_keys=None):
    """Redact secret-ish values and cap oversized strings, recursively.

    Applied **at capture time** (before anything is written to Context, the
    War Room, or an audit row) — never as a post-hoc scrub, since a scrub
    that only checks top-level keys misses nested secrets.

    Behavior:

    - Any dict value whose **key name** contains one of
      ``GUARDIAN_SENSITIVE_KEY_SUBSTRINGS`` (plus ``extra_keys``, if given),
      case-insensitively, is replaced with ``"***"`` — but only if the value
      is itself a string (non-string secrets, e.g. a nested dict of
      credentials, are recursed into instead of masked wholesale, which means
      a non-matching **leaf** key nested under a sensitive-looking parent key
      is NOT masked — see ``_guardian_redact_value`` for an example).
    - Every other string value is returned **unchanged, uncapped** — this
      function does NOT size-cap generic tool output; that is a separate
      16KB mechanism in GuardianToolBridge. Capping here would risk silently
      truncating legitimate evidence before the model/analyst sees it.
    - Dicts and lists are walked recursively; non-string/dict/list scalars
      (int, float, bool, ``None``) pass through unchanged.

    :param obj: The value to redact — typically a tool-call args/result
        dict, but any JSON-like structure is accepted.
    :param extra_keys: Additional sensitive key substrings (case-insensitive)
        to merge with the built-in list, for callers with domain-specific
        secret field names.
    :type extra_keys: ``list`` or ``None``
    :return: A redacted deep copy of ``obj``. The input is never mutated.
    """
    sensitive_substrings = tuple(s.lower() for s in GUARDIAN_SENSITIVE_KEY_SUBSTRINGS)
    if extra_keys:
        sensitive_substrings = sensitive_substrings + tuple(s.lower() for s in extra_keys)
    return _guardian_redact_walk(obj, sensitive_substrings)


#: Regex pattern STRINGS (not pre-compiled: this module-level block must stay
#: usable with nothing bound at parse time beyond plain string/tuple literals)
#: used to mask common secret shapes inside a FREE-FORM string -- the
#: scalar-string counterpart to ``guardian_redact``'s structural, key-based
#: masking (which only touches a dict VALUE found under a sensitive KEY, and
#: cannot help with a secret sitting inside an arbitrary string's own
#: contents, e.g. raw error text an upstream integration returned). Applied in
#: this order by ``guardian_scrub_secrets``:
#: 1. ``Authorization: Bearer <token>`` headers -- matched WHOLE (keyword +
#:    token together) before the generic key=value rule below gets a chance
#:    to partially match just the word "Bearer" as if it were the secret
#:    value and leave the real token behind unmasked.
#: 2. Common provider API-key prefixes (OpenAI/Stripe-style ``sk-``/``pk-``/
#:    ``rk-``, GitHub's ``ghp-``/``gho-``/``ghu-``/``ghs-``, Slack's
#:    ``xox[baprs]-``, ...).
#: 3. ``key=value`` / ``key: value`` pairs where ``key`` looks secret-ish.
#:    Deliberately excludes "authorization" from this keyword list -- the
#:    dedicated Bearer pattern above already owns that phrasing, and letting
#:    both patterns compete over the same text is what causes the
#:    partial-match problem described above.
#: 4. Connection-string passwords (``scheme://user:PASSWORD@host``) -- masks
#:    only the password segment, so the (non-secret) username stays legible.
#: 5. Any other long (20+ char) contiguous base64/hex-alphabet run that ALSO
#:    contains at least one digit, as a catch-all -- intentionally broad
#:    (silent leakage is the worse failure mode here, the same tradeoff
#:    ``guardian_redact``'s own key-substring matching), but the digit
#:    requirement is a deliberate, narrow guard against the most common false
#:    positive this catch-all would otherwise produce: a plain
#:    lowercase_with_underscores identifier (e.g. a List name like
#:    ``guardian_tool_denylist`` -- 22 characters, past the 20-char floor, and
#:    made up entirely of characters this charset allows) that is not a secret
#:    at all. Real tokens and hashes overwhelmingly contain at least one
#:    digit; a plain identifier typically does not.
#:    With ``keep_identifiers=True`` (opt-in, for text Guardian itself writes
#:    -- case notes, memory values) rule 5 alone skips a matched token that
#:    is a plain identifier: a UUID, a bare 40/64-hex hash or asset id, or a
#:    multi-part name (see ``_guardian_is_plain_identifier``). Rules 1-4 are
#:    unaffected by the flag, except that a cloud resource id (Azure / AWS ARN /
#:    GCP path, see ``_GUARDIAN_RESOURCE_ID_PATTERN_STR``) is lifted out first and
#:    restored last, so no rule can mask a slice of it.
_GUARDIAN_BEARER_PATTERN_STR = r"(?i)\bbearer\s+[A-Za-z0-9._-]{10,}"
_GUARDIAN_PROVIDER_KEY_PATTERN_STR = r"\b(?:sk|pk|rk|ghp|gho|ghu|ghs|xox[baprs])-[A-Za-z0-9_-]{10,}"
_GUARDIAN_SECRET_KV_PATTERN_STR = (
    r"(?i)\b(api[_-]?key|apikey|access[_-]?key|secret[_-]?key|token|password|passwd|pwd|secret|"
    r"client[_-]?secret|private[_-]?key)\b(\s*[:=]\s*)(['\"]?)([^\s'\",;]{3,})(['\"]?)"
)
_GUARDIAN_CONN_STRING_PASSWORD_PATTERN_STR = r"(://[^:@/\s]+:)([^@/\s]+)(@)"
_GUARDIAN_LONG_TOKEN_PATTERN_STR = (
    r"(?<![A-Za-z0-9+/=_-])(?=[A-Za-z0-9+/=_-]*[0-9])[A-Za-z0-9+/=_-]{20,}(?![A-Za-z0-9+/=_-])"
)
# Identifier shapes that ``guardian_scrub_secrets(keep_identifiers=True)``
# lets through rule 5. UUID: 8-4-4-4-12 hex, either case. Hash/asset id:
# EXACTLY 40 (sha1) or 64 (sha256) hex chars -- 32 hex (md5-sized, also a
# common secret length) stays masked. A multi-part name is split on ``-``
# and ``_`` only; every part must match the word-like pattern: all
# lowercase, all uppercase, one-or-more Capitalized words (letters only),
# all digits, or any alphanumeric part of at most 4 characters (a lowercase-letters-then-digits part such as ``nodepool1`` only beside a 6+ digit part); and at least
# one part must be letters-only with 3+ characters.
_GUARDIAN_UUID_PATTERN_STR = (
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
_GUARDIAN_HEX_ID_PATTERN_STR = r"(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})"
_GUARDIAN_NAME_PART_PATTERN_STR = r"(?:[a-z]+|[A-Z]+|(?:[A-Z][a-z]+)+|[0-9]+|[A-Za-z0-9]{1,4})"
_GUARDIAN_POOL_PART_PATTERN_STR = r"[a-z]+[0-9]{1,4}"
# A part may also be lowercase letters followed by 1-4 digits (``nodepool1``) but ONLY in a token
# that also has an all-digit part of 6+ digits: the default AKS node-pool scale set
# ``aks-nodepool1-<8 digits>-vmss[_<n>]``. Without that hash a generated passphrase such as
# ``word-word7-word`` would be kept, so it stays masked.
# A token that starts with a provider key prefix is never a name (``ghp_...``, ``AKIA-...``).
_GUARDIAN_KEY_PREFIX_PATTERN_STR = r"(?i:sk|pk|rk|ghp|gho|ghu|ghs|ghr|github|xox[a-z]?|akia)"
# Cloud resource identifiers kept by ``guardian_scrub_secrets(keep_identifiers=True)``
# (never rule 5's catch-all: its charset includes ``/`` so it would mask a path up
# to its first ``.``). Each shape is anchored on a fixed provider prefix and only
# spans path-safe characters -- a trailing ``.`` / ``:`` (end of sentence) is left
# outside, and ``=``, ``?``, ``&`` and whitespace end the id. Azure:
# ``/subscriptions/<uuid>/...``. AWS: ``arn:aws[-partition]:service:region:account:resource``.
# GCP: ``projects/<id>/...`` (optionally the full ``//<svc>.googleapis.com/`` name).
_GUARDIAN_RESOURCE_ID_PATTERN_STR = (
    r"(?<![A-Za-z0-9_.:/-])(?:"
    r"/(?i:subscriptions)/" + _GUARDIAN_UUID_PATTERN_STR + r"(?:/[A-Za-z0-9._()~-]*[A-Za-z0-9_)])*"
    r"|arn:aws(?:-[a-z]+)*:[a-z0-9-]*:[a-z0-9-]*:[0-9]*:[A-Za-z0-9_./:*+@-]*[A-Za-z0-9_*]"
    r"|(?://[a-z0-9.-]+\.googleapis\.com/)?projects/[A-Za-z0-9_.-]*[A-Za-z0-9_](?:/[A-Za-z0-9._-]*[A-Za-z0-9_])+"
    r")"
)
_GUARDIAN_RESOURCE_PLACEHOLDER = "\x00GRID{}\x00"
# The secret shape looked for INSIDE a kept resource id: an unbroken run of 20+ base64-alphabet
# characters (no ``-`` or ``_``, so the parts of a name such as ``vm_OsDisk_1_<32 hex>`` are
# separate runs) that has an uppercase letter and a digit -- an access key, a base64 secret.
# All-lowercase runs (a storage account name, an ECS task id, a managed-disk hex suffix) are
# resource names and are kept, so a lowercase hex secret inside an id survives; a provider
# key (``sk-...``) is masked by its own rule.
_GUARDIAN_RESOURCE_SEGMENT_TOKEN_PATTERN_STR = r"[A-Za-z0-9+/=]{20,}"


def _guardian_is_plain_identifier(token):
    """True if ``token`` (a rule-5 catch-all match) is a plain identifier --
    a UUID, a 40/64-hex hash, or a multi-part name -- rather than a probable
    secret. See the ``_GUARDIAN_*_PATTERN_STR`` constants above for the exact
    shapes. A token containing ``/``, ``+`` or ``=`` is never a multi-part
    name (base64 secrets), an empty part (``a--b``) disqualifies it, and at
    least one part must be letters-only with 3+ characters.
    """
    import re  # defensive: see guardian_scrub_secrets

    if re.fullmatch(_GUARDIAN_UUID_PATTERN_STR, token) or re.fullmatch(_GUARDIAN_HEX_ID_PATTERN_STR, token):
        return True
    if "/" in token or "+" in token or "=" in token:
        return False
    parts = re.split(r"[-_]", token)
    if len(parts) < 3:
        return False
    if re.fullmatch(_GUARDIAN_KEY_PREFIX_PATTERN_STR, parts[0]):
        return False
    has_hash = any(re.fullmatch(r"[0-9]{6,}", part) for part in parts)
    if not all(
        re.fullmatch(_GUARDIAN_NAME_PART_PATTERN_STR, part)
        or (has_hash and re.fullmatch(_GUARDIAN_POOL_PART_PATTERN_STR, part))
        for part in parts
    ):
        return False
    # At least one real word (3+ letters): keeps product-key / recovery-code shapes such as
    # ``a1b2-c3d4-e5f6-g7h8-i9j0`` and digit-only runs masked.
    return any(re.fullmatch(r"[A-Za-z]{3,}", part) for part in parts)


def _guardian_scrub_resource_id(resource_id):
    """Mask a secret hiding inside ONE cloud resource id lifted by ``keep_identifiers``.

    The id is checked segment by segment (split on ``/`` and ``:``, the separators are kept).
    A segment is masked where it carries a provider key (``sk-...``) or an unbroken 20+
    character run with both an uppercase letter and a digit (see
    ``_GUARDIAN_RESOURCE_SEGMENT_TOKEN_PATTERN_STR``). GUIDs, resource-group names and
    resource names -- storage accounts, managed-disk names, ECS task ids -- survive, so the id
    stays usable as a ``resource=`` argument. The cost: a lowercase hex secret inside an id is kept.

    :param resource_id: A resource id matched by ``_GUARDIAN_RESOURCE_ID_PATTERN_STR``.
    :type resource_id: ``str``
    :return: The id with any secret segment replaced by ``***``.
    :rtype: ``str``
    """
    import re  # defensive: see guardian_scrub_secrets

    def _mask_run(match):
        run = match.group(0)
        if re.search(r"[A-Z]", run) and re.search(r"[0-9]", run):
            return GUARDIAN_REDACTED_VALUE
        return run

    pieces = re.split(r"([/:])", resource_id)
    for index in range(0, len(pieces), 2):
        segment = re.sub(_GUARDIAN_PROVIDER_KEY_PATTERN_STR, GUARDIAN_REDACTED_VALUE, pieces[index])
        pieces[index] = re.sub(_GUARDIAN_RESOURCE_SEGMENT_TOKEN_PATTERN_STR, _mask_run, segment)
    return "".join(pieces)


def guardian_scrub_secrets(text, keep_identifiers=False):
    """Pattern-mask common secret shapes inside a FREE-FORM string.

    ``guardian_redact`` structurally cannot help here -- it only ever masks
    a dict VALUE whose own KEY looks secret-ish, never scans an arbitrary
    string's contents. This is the complementary layer for exactly that
    case: a failing tool call's flattened error text is free-form (a raw
    HTTP error body, a driver exception message, an upstream integration
    echoing back what it rejected) and real examples routinely embed a
    credential directly in the sentence, e.g. ``"401 Unauthorized: invalid
    api_key 'sk-abc123...'"`` or a DB connection string with an embedded
    password. See the module-level pattern constants just above this
    function for the exact shapes matched and the order they are applied in
    (order matters -- more specific patterns run first so a generic rule
    cannot partially match a keyword like "Bearer" and leave the real token
    next to it unmasked).

    Every match is replaced with ``"***"`` -- the whole match for the
    provider-key-prefix/bearer/catch-all patterns (nothing worth preserving
    around those), but only the captured secret VALUE for the key=value and
    connection-string patterns, so surrounding context (e.g. ``"password="``,
    the connection string's username) stays legible for a human/analyst
    reading the scrubbed text.

    :param text: The text to scrub.
    :type text: ``str`` or ``None``
    :param keep_identifiers: Default ``False`` keeps the strict catch-all
        (right for error and tool-failure text, where unlabelled keys leak).
        ``True`` makes the catch-all (rule 5 only) skip plain identifiers --
        UUIDs, 40/64-hex hashes and asset ids, multi-part names such as
        ``STATUS_250_RESOLVED_FIXED`` -- for text Guardian writes itself (case
        notes, memory) where a SOC needs those ids. Cloud resource ids (Azure
        ``/subscriptions/<uuid>/...``, AWS ``arn:aws...``, GCP ``projects/...``) are also
        kept, including as a ``resource=`` value, except that a ``/``- or ``:``-separated
        segment holding a provider key or a long mixed-case token with a digit is masked (a GUID,
        a resource-group name or a resource name is kept). Rules 1-4 still mask a secret anywhere outside
        those id spans.
    :type keep_identifiers: ``bool``
    :return: The scrubbed string, or the original value unchanged if it was
        falsy (``None``/``""`` -- nothing to scrub).
    :rtype: ``str`` or the original falsy value
    """
    import re  # defensive: this block is injected verbatim into other
    # scripts (see module docstring) and must not depend on the consuming
    # script's top-level `import re` actually being present.

    if not text:
        return text

    def _mask_kv(match):
        return "{}{}{}{}{}".format(
            match.group(1), match.group(2), match.group(3), GUARDIAN_REDACTED_VALUE, match.group(5)
        )

    def _mask_conn_string(match):
        return "{}{}{}".format(match.group(1), GUARDIAN_REDACTED_VALUE, match.group(3))

    # keep_identifiers: lift cloud resource ids out of the text behind NUL-delimited
    # placeholders (no rule's charset matches NUL), scrub the rest, then put them back.
    # A secret next to an id (``?sig=...``, ``key sk-...``) is still outside the span.
    resource_ids = []
    if keep_identifiers:

        def _lift_resource_id(match):
            resource_ids.append(_guardian_scrub_resource_id(match.group(0)))
            return _GUARDIAN_RESOURCE_PLACEHOLDER.format(len(resource_ids) - 1)

        text = re.sub(_GUARDIAN_RESOURCE_ID_PATTERN_STR, _lift_resource_id, text)

    scrubbed = re.sub(_GUARDIAN_BEARER_PATTERN_STR, "Bearer {}".format(GUARDIAN_REDACTED_VALUE), text)
    scrubbed = re.sub(_GUARDIAN_PROVIDER_KEY_PATTERN_STR, GUARDIAN_REDACTED_VALUE, scrubbed)
    scrubbed = re.sub(_GUARDIAN_SECRET_KV_PATTERN_STR, _mask_kv, scrubbed)
    scrubbed = re.sub(_GUARDIAN_CONN_STRING_PASSWORD_PATTERN_STR, _mask_conn_string, scrubbed)
    def _mask_long_token(match):
        token = match.group(0)
        if keep_identifiers and _guardian_is_plain_identifier(token):
            return token
        return GUARDIAN_REDACTED_VALUE

    scrubbed = re.sub(_GUARDIAN_LONG_TOKEN_PATTERN_STR, _mask_long_token, scrubbed)
    for index, resource_id in enumerate(resource_ids):
        scrubbed = scrubbed.replace(_GUARDIAN_RESOURCE_PLACEHOLDER.format(index), resource_id)
    return scrubbed


def guardian_ctx_read(key, default=None):
    """Read a value from incident Context under the ``Guardian.<key>``
    namespace.

    :param key: Dotted sub-path under the ``Guardian`` namespace (e.g.
        ``"state.tick_count"`` reads ``Guardian.state.tick_count``).
    :type key: ``str``
    :param default: Returned if the path isn't present.
    :return: The stored value, or ``default``.
    """
    ctx = demisto.context() or {}
    return demisto.get(ctx, f"{GUARDIAN_CONTEXT_NAMESPACE}.{key}", default)


def guardian_ctx_write(key, value):
    """Write a value to incident Context under the ``Guardian.<key>``
    namespace via ``demisto.setContext``.

    :param key: Dotted sub-path under the ``Guardian`` namespace (e.g.
        ``"state.tick_count"`` writes ``Guardian.state.tick_count``).
    :type key: ``str``
    :param value: The value to store (must be JSON-serializable — Context is
        persisted server-side as JSON).
    :return: The raw ``demisto.setContext`` result (``{"status": True}`` on
        the mock; the real server returns an operation-result object).
    """
    return demisto.setContext(f"{GUARDIAN_CONTEXT_NAMESPACE}.{key}", value)


#: `demisto-api-post`'s primary command name, plus the `core-api-post` alias
#: some servers expose instead (both take the same `uri`/`body` args and wrap
#: the raw HTTP response under a `"response"` key). Tried in this order; the
#: second is only attempted if the first looks unregistered, never as a blind
#: retry of a real failure.
_GUARDIAN_REST_POST_COMMANDS = ("demisto-api-post", "core-api-post")


def _guardian_rest_last_contents(entries):
    """Pull the last non-``None`` ``Contents`` value out of an
    `executeCommand` entry list. A private, block-local copy of the small
    reducer that Guardian scripts keep for themselves -- underscore-prefixed
    and scoped to this REST helper so it can never collide with a consuming
    script's own identically-shaped local helper once this block is copied
    into that script.
    """
    contents = None
    for entry in entries or []:
        if isinstance(entry, dict) and entry.get("Contents") is not None:
            contents = entry["Contents"]
    return contents


def _guardian_rest_post(uri, body_obj):
    """POST `body_obj` (JSON-serialized here) to XSOAR's own REST API at
    `uri`, via the Core REST API integration.

    Tries ``demisto-api-post`` first, falling back to ``core-api-post`` only
    when the FIRST attempt's error text suggests the command itself isn't
    registered on this server (e.g. the "was not found in module" wording
    XSOAR emits for an unknown command/script name) or the raw
    `executeCommand` call itself raised. Any OTHER failure (an HTTP 4xx/5xx
    the API itself returned, an optimistic-lock error, an auth failure) is a
    real error that is surfaced as-is -- never masked behind a second, blind
    attempt with the other command name.

    :param uri: The XSOAR REST path, e.g. ``"/incidents/search"``,
        ``"/incident"``.
    :type uri: ``str``
    :param body_obj: The JSON request body as a plain Python dict/list --
        callers never pre-serialize it themselves.
    :return: A :func:`guardian_envelope`; ``data`` on success is the
        PARSED response body (the integration's own inner ``"response"``
        payload -- e.g. the raw ``/incidents/search`` or ``/incident`` JSON,
        never the ``executeCommand`` entry-list wrapper). An entry whose
        ``Contents`` isn't a dict carrying a dict-shaped ``"response"`` (e.g.
        a bad `uri` silently falling through to the server's HTML SPA shell)
        is itself treated as a failure -- Type != 4 alone is NOT proof of a
        usable REST response.
    :rtype: ``dict``
    """
    import json  # defensive: this block is injected verbatim into other
    # scripts (see module docstring) and must not depend on the consuming
    # script's top-level `import json` actually being present.

    body_json = json.dumps(body_obj, default=str)
    last_result = None
    for command in _GUARDIAN_REST_POST_COMMANDS:
        result = guardian_execute(command, {"uri": uri, "body": body_json})
        if result["ok"]:
            contents = _guardian_rest_last_contents(result["data"])
            response = contents.get("response") if isinstance(contents, dict) else None
            if not isinstance(response, dict):
                return guardian_envelope(
                    False,
                    error="{} succeeded but returned an unexpected response shape for {}".format(command, uri),
                )
            return guardian_envelope(True, data=response)

        last_result = result
        error_text = (result.get("error") or "").lower()
        looks_unregistered = (
            "not found in module" in error_text
            or "unsupported command" in error_text  # "Unsupported Command : demisto-api-post , verify you have proper integration enabled"
            or "executecommand raised for" in error_text
        )
        if not looks_unregistered:
            return guardian_envelope(
                False,
                error="{} failed for {}: {}".format(command, uri, result["error"]),
                retryable=result["retryable"],
                is_auth_error=result["is_auth_error"],
            )
        # else: this command looks unregistered on this server -- try the next
        # alias in _GUARDIAN_REST_POST_COMMANDS before giving up.

    return guardian_envelope(
        False,
        error="no Core REST API command available for {} (tried {})".format(
            uri, ", ".join(_GUARDIAN_REST_POST_COMMANDS)
        ),
        retryable=(last_result or {}).get("retryable", False),
    )


#: Pauses (seconds) before each retry of an incident write that lost a version collision (`errOptimisticLock`):
#: the analyst's edit that won it is usually done within a moment, so a short wait lets the next read-merge-write
#: succeed. The number of pauses is the number of retries.
_GUARDIAN_FIELD_WRITE_RETRY_PAUSES = (0.5, 1, 2)

#: Wording of a server-side failure (an HTTP 5xx from the platform client or the REST API) that a later call can survive.
_GUARDIAN_FIELD_WRITE_SERVER_ERROR_PATTERN_STR = (
    r"(?i)status[ :]*\[?5\d\d\]?|\(5\d\d\)|\bhttp[ /\d.]*5\d\d\b|internal server error|bad gateway|"
    r"service unavailable|gateway time-?out"
)


def _guardian_field_write_retryable(error_text, classified_retryable=False):
    """True when a failed incident-field write is worth trying again later: a version collision, a timeout or a
    server-side (5xx) failure. Anything else (a field the incident type does not have, a missing incident, a
    permission or authentication failure, a malformed reply) is permanent: the same call fails the same way.

    :param error_text: The failure text.
    :param classified_retryable: ``retryable`` as `guardian_execute` already classified it (timeouts, 429, 502-504).
    :rtype: ``bool``
    """
    import re  # defensive: see the module docstring

    text = (error_text or "").lower()
    if "optimistic lock" in text or "erroptimisticlock" in text:
        return True
    return bool(classified_retryable) or bool(re.search(_GUARDIAN_FIELD_WRITE_SERVER_ERROR_PATTERN_STR, text))


def guardian_set_incident_fields(incident_id, fields, details=None):
    """Persist `fields` onto an incident's `CustomFields` via the REST
    full-object merge -- the only form that reliably persists custom-field
    writes: the `setIncident` COMMAND form silently fails for custom fields
    (it returns "missing argument (7)", or a bare "done" with nothing
    persisted), while `POST /incident` (a full-object upsert -- a partial
    body is treated as a create and fails) persists when given the
    incident's current full object with the merged `CustomFields`.

    This is meant for a script's own harness-internal bookkeeping (cost,
    tick-count, and similar telemetry the reasoning loop keeps on itself --
    never a value a model's tool call asked for). That bookkeeping includes
    the reasoning loop's own fixed-allowlist verdict self-assessment written
    at conclusion (`guardianverdict`/`guardianconfidence`/
    `guardianattacktechniques`/`guardianblastradius`, built key-by-key from
    four hardcoded cliNames by `guardian_tick_write_verdict_telemetry` --
    never the parsed block passed through whole, so no extra model-authored
    key can smuggle a CustomField write). This helper therefore deliberately
    bypasses GuardianToolBridge/`guardian_policy`: `guardian_policy` gates a
    bare `setIncident` as `require_approval` for ANY target (the right
    default for a model-requested field edit), which would wrongly park the
    harness's own telemetry writes behind a human approval gate. A
    model-requested incident-field edit must still go through
    GuardianToolBridge, never this helper.

    Sequence: read the incident fresh (`/incidents/search` by `filter.id`),
    merge `fields` into its `CustomFields` (capital C, keyed by lowercase
    cliName), `POST /incident` with the FULL merged object. On a detected
    `errOptimisticLock` failure (the version drifted between this helper's
    own read and write -- a narrow race window, since read-then-write is not
    atomic), retries the whole read-merge-write cycle with a fresh read up to
    three times, pausing 0.5, 1 and 2 seconds before them, before giving up.
    Never raises -- every failure mode (incident not found, a REST error, a
    malformed response shape) resolves to a :func:`guardian_envelope`. On a
    failure its ``retryable`` flag says whether trying again later can help
    (a version collision that outlasted the retries, a timeout, a 5xx) or the
    failure is permanent.

    :param incident_id: The incident id to update (e.g.
        ``demisto.incident().get("id")``).
    :type incident_id: ``str`` or ``int``
    :param fields: ``{cliName: value}`` to merge into `CustomFields`.
        Number-typed Guardian fields (``guardiancostusd``,
        ``guardianconfidence``, ``guardiantickcount``, ...) MUST be passed as
        a real ``int``/``float``, never a numeric string -- this helper
        merges values exactly as given, it does not coerce types.
    :type fields: ``dict``
    :param details: Optional, for an operator-owned writer of the incident's
        top-level ``details`` text (GuardianIncidentSummary). A function that
        takes the ``details`` text of the record this helper has just read and
        returns the new text, or ``None`` to leave it unchanged. It is called
        on every attempt with that attempt's fresh read, so a retry after an
        optimistic-lock collision rebuilds the text from the newest record
        and never writes over a change made in between. It is called only when
        the record holds ``details`` as a string (an empty string counts): a
        record without it is not written, because an empty text cannot be
        assumed. No other top-level field is ever changed by this helper.
    :type details: ``callable`` or ``None``
    :return: A :func:`guardian_envelope`; ``data`` on success is
        ``{"id": incident_id, "fields": fields}``, plus ``"details_written"``
        (whether the details text was changed) when `details` is given.
    :rtype: ``dict``
    """
    if not incident_id:
        return guardian_envelope(False, error="guardian_set_incident_fields: missing incident_id")
    if not fields and details is None:
        return guardian_envelope(True, data={"id": incident_id, "fields": {}})

    import time  # defensive: see the module docstring

    last_error = None
    last_retryable = False
    last_is_auth_error = False
    for attempt in range(len(_GUARDIAN_FIELD_WRITE_RETRY_PAUSES) + 1):  # retries only a detected optimistic-lock collision
        if attempt:
            time.sleep(_GUARDIAN_FIELD_WRITE_RETRY_PAUSES[attempt - 1])
        read_result = _guardian_rest_post("/incidents/search", {"filter": {"id": [str(incident_id)]}})
        if not read_result["ok"]:
            return guardian_envelope(
                False,
                error="guardian_set_incident_fields: incident read failed: {}".format(read_result["error"]),
                retryable=_guardian_field_write_retryable(read_result["error"], read_result["retryable"])
                and not read_result["is_auth_error"],
                is_auth_error=read_result["is_auth_error"],
            )

        response = read_result["data"]
        records = response.get("data") if isinstance(response, dict) else None
        if not records or not isinstance(records[0], dict):
            return guardian_envelope(
                False, error="guardian_set_incident_fields: incident '{}' not found".format(incident_id)
            )

        incident = records[0]
        details_written = False
        if details is not None:
            current = incident.get("details")
            if not isinstance(current, str):
                return guardian_envelope(
                    False, error="guardian_set_incident_fields: incident '{}' was read without its details text, so "
                                 "the details are not written".format(incident_id)
                )
            try:
                new_details = details(current)
            except Exception as exc:  # the caller's builder must never turn into a raise here
                return guardian_envelope(
                    False, error="guardian_set_incident_fields: building the new details failed: {}".format(exc)
                )
            if isinstance(new_details, str) and new_details != current:
                incident["details"] = new_details
                details_written = True
        if fields:
            custom_fields = incident.get("CustomFields")
            custom_fields = dict(custom_fields) if isinstance(custom_fields, dict) else {}
            custom_fields.update(fields)
            incident["CustomFields"] = custom_fields
        data = {"id": incident_id, "fields": fields or {}}
        if details is not None:
            data["details_written"] = details_written
            if not fields and not details_written:
                return guardian_envelope(True, data=data)

        write_result = _guardian_rest_post("/incident", incident)
        if write_result["ok"]:
            return guardian_envelope(True, data=data)

        last_error = write_result["error"]
        last_retryable = _guardian_field_write_retryable(last_error, write_result["retryable"])
        last_is_auth_error = write_result["is_auth_error"]
        if "optimistic lock" not in (last_error or "").lower() and "erroptimisticlock" not in (
            last_error or ""
        ).lower():
            # Not a version-collision -- a second attempt would fail exactly
            # the same way, so don't spend it.
            break

    return guardian_envelope(
        False,
        error="guardian_set_incident_fields: incident write failed: {}".format(last_error),
        retryable=last_retryable and not last_is_auth_error,
        is_auth_error=last_is_auth_error,
    )


# ---------------------------------------------------------------------------
# The model catalogue (`guardian_model_catalog`): lookup. A model is found by id or alias; the lookup lives
# here, in the shared block, because every script that reads the run's model numbers resolves the model's size
# class from the catalogue (see guardian_resolve_model_params), not only the four that handle documented limits.
# ---------------------------------------------------------------------------

GUARDIAN_CATALOG_LIST_NAME = "guardian_model_catalog"

#: Alias prefixes that name a platform. `foundry:Cohere-command-a` is the alias `Cohere-command-a`; a
#: colon after any other word (`command-r:35b`) is part of the name, not a prefix.
GUARDIAN_CATALOG_ALIAS_PREFIXES = ("foundry", "bedrock", "vertex", "hf", "oci", "ollama")

#: The Foundry "Model" dropdown: this choice means "use the free-text deployment name instead".
GUARDIAN_CATALOG_CHOICE_PARAM = "model_choice"
GUARDIAN_CATALOG_CHOICE_CUSTOM = "Custom (use the deployment name below)"

#: The "Catalogue model name" of the OpenAI-compatible integration: the public model that a gateway alias serves. When an
#: instance has it, the catalogue is searched by this name, because the alias (the `model` param) is not in the catalogue.
GUARDIAN_CATALOG_LABEL_PARAM = "model_label"

_GUARDIAN_CATALOG_DATE_SUFFIXES = (
    r"[-@](\d{4})-(\d{2})-(\d{2})$",
    r"[-@](\d{4})(\d{2})(\d{2})$",
    r"[-@](\d{2})(\d{2})$",
)


def _guardian_catalog_strip_date(name):
    """Remove a trailing dated suffix: -YYYY-MM-DD, -YYYYMMDD, @YYYYMMDD or -MMDD. The month must be
    01-12 and the day 01-31, so a year-month suffix such as -2506 is not taken for a date."""
    import re  # defensive local import: this block is injected into scripts that may not import re
    for pattern in _GUARDIAN_CATALOG_DATE_SUFFIXES:
        match = re.search(pattern, name)
        if match:
            month, day = int(match.group(match.lastindex - 1)), int(match.group(match.lastindex))
            if 1 <= month <= 12 and 1 <= day <= 31:
                return name[:match.start()]
    return name


def _guardian_catalog_strip_prefix(name):
    """Remove a provider path prefix: publishers/google/models/x, models/x or meta/llama-x -> the last segment."""
    return name.rsplit("/", 1)[-1] if "/" in name else name


def _guardian_catalog_candidates(name):
    """The strings to try for ``name``, in order: exact, dated suffix removed, provider prefix removed,
    both removed. Lower-cased, de-duplicated."""
    base = str(name or "").strip().lower()
    if not base:
        return []
    unprefixed = _guardian_catalog_strip_prefix(base)
    ordered = [base, _guardian_catalog_strip_date(base), unprefixed, _guardian_catalog_strip_date(unprefixed)]
    seen = []
    for item in ordered:
        if item and item not in seen:
            seen.append(item)
    return seen


def _guardian_catalog_index(catalog):
    """``(strong, weak)`` lookup tables, lower-cased key -> model. Strong keys are the ids, the aliases as
    stored, and the exact ids of versioned provider rows; weak keys are aliases with their platform prefix
    removed. The first model in the List wins a key."""
    strong, weak = {}, {}
    models = catalog.get("models") if isinstance(catalog, dict) else None
    for model in models if isinstance(models, list) else []:
        if not isinstance(model, dict) or not isinstance(model.get("id"), str):
            continue
        strong.setdefault(model["id"].lower(), model)
        for alias in model.get("aliases") or []:
            if not isinstance(alias, str):
                continue
            strong.setdefault(alias.lower(), model)
            prefix, separator, rest = alias.partition(":")
            if separator and rest and prefix.lower() in GUARDIAN_CATALOG_ALIAS_PREFIXES:
                weak.setdefault(rest.lower(), model)
        for row in model.get("provider_limits") or []:
            for version in (row.get("versions") or []) if isinstance(row, dict) else []:
                if isinstance(version, str):
                    strong.setdefault(version.lower(), model)
    return strong, weak


def guardian_catalog_lookup(catalog, name):
    """The catalogue model for ``name``, or ``None``. Case-insensitive, on the id or any alias.

    The exact name is tried first; then with a dated suffix removed (-YYYY-MM-DD, -YYYYMMDD, @YYYYMMDD,
    -MMDD); then with a provider prefix removed (publishers/google/models/x, meta/llama-x, models/x).

    :param catalog: The parsed List: ``{"checked": "...", "models": [...]}``.
    :param name: A configured or provider-reported model name.
    :return: The model dict, or ``None``.
    """
    strong, weak = _guardian_catalog_index(catalog)
    for candidate in _guardian_catalog_candidates(name):
        model = strong.get(candidate) or weak.get(candidate)
        if model is not None:
            return model
    return None


def guardian_catalog_called_model(params):
    """The model name an integration instance SENDS in its requests, from its parameter list
    (``[{"name", "value"}, ...]``): the Foundry "Model" dropdown choice unless it is the Custom option, else the
    free-text model / deployment name. ``None`` when neither is set. It ignores the Catalogue model name, so a run that
    is routed to the instance's own model is recognised as not routed."""
    choice, model = None, None
    for param in params if isinstance(params, list) else []:
        if not isinstance(param, dict):
            continue
        if param.get("name") == GUARDIAN_CATALOG_CHOICE_PARAM:
            choice = param.get("value")
        elif param.get("name") == "model":
            model = param.get("value")
    choice = choice.strip() if isinstance(choice, str) else ""
    if choice and choice != GUARDIAN_CATALOG_CHOICE_CUSTOM:
        return choice
    model = model.strip() if isinstance(model, str) else ""
    return model or None


def guardian_catalog_configured_model(params):
    """The model name to look up in the catalogue for an integration instance: the "Catalogue model name"
    (``model_label``) when the instance has one, else the name the instance sends (:func:`guardian_catalog_called_model`).
    ``None`` when none is set."""
    for param in params if isinstance(params, list) else []:
        if isinstance(param, dict) and param.get("name") == GUARDIAN_CATALOG_LABEL_PARAM:
            label = param.get("value")
            if isinstance(label, str) and label.strip():
                return label.strip()
    return guardian_catalog_called_model(params)


def guardian_catalog_parse(contents):
    """The catalogue dict from a ``getList`` entry's ``Contents`` (a JSON string or a dict), or ``None``."""
    import json  # defensive: the consuming script may not import it at the top
    if isinstance(contents, str):
        try:
            contents = json.loads(contents)
        except ValueError:
            return None
    if isinstance(contents, dict) and isinstance(contents.get("models"), list):
        return contents
    return None


def guardian_catalog_load():
    """Read the `guardian_model_catalog` List. Never raises; a missing or unreadable List gives ``None``
    (the callers then fall back to the probe, as before the catalogue existed)."""
    result = guardian_execute("getList", {"listName": GUARDIAN_CATALOG_LIST_NAME})
    if not result["ok"]:
        return None
    contents = None
    for entry in result["data"] or []:
        if isinstance(entry, dict) and entry.get("Contents") is not None:
            contents = entry["Contents"]
    return guardian_catalog_parse(contents)


#: Model-size profiles: the knobs that relax as the model gets more capable. Keyed by the same string an
#: operator picks on the LLM provider integration's "Model size" dropdown (the `model_tier` parameter of
#: GuardianCohere), so there is one vocabulary end to end (dropdown option -> guardian_settings.model_tier /
#: the catalogue's size_class -> this dict's keys -> the audit row / !guardian-model output). Which key a run
#: uses is worked out by guardian_resolve_model_params: the operator's pin, else the model's size in the model
#: catalogue, else guardian_settings.model_tier, else "small".
#:
#: What a profile contains: tool-catalogue breadth and verbosity, and how aggressively the loop recovers
#: from degenerate turns. What no profile ever contains, at any size: every GuardianToolBridge dispatch
#: gate (kill-switch, denylist, allowlist, policy, approval), audit, cost accounting, the
#: repeated-call and runaway-cost backstops (max_same_call, max_repeats, MAX_TICKS), grounding
#: (guardian_tick_incident_context_message, and guardian_bridge_run_set_incident ignoring the model's own
#: `id`), and every anti-fabrication prompt rule. Those are security controls and correctness invariants,
#: and none of them may be keyed off this table. Sampling temperature is also absent: no LLM vendor
#: publishes model-size-specific sampling guidance, so there is nothing to tier it against.
#:
#:   - ``tier0_gate``: whether guardian_tick_select_catalog_tier narrows tick 0's offered catalogue to the
#:     tier-0 evidence-gathering subset (see GUARDIAN_TICK_TIER0_COMMANDS in GuardianReasoningTick) until a
#:     real evidence call has succeeded. Small models return empty turns more often when offered a wide
#:     schema from tick 0; a more capable model does not, and the gate would only keep it from using
#:     findIndicators, GuardianKBSearch or parallel scoping on tick 0.
#:   - ``max_ticks``: the turn limit per run (MAX_TICKS): 25 small, 40 medium, 60 large. A larger model keeps
#:     a long transcript coherent and can use the turns; an explicit ``guardian_settings.MAX_TICKS`` or
#:     ``overrides.max_ticks`` in guardian_model_profile still wins. It is a cost backstop, not a gate.
#:   - ``max_tool_def_tokens``: the tool-schema token budget GuardianToolCatalogBuilder priority-truncates
#:     the allowlist against. It is a harness budget, not a provider-published limit (Cohere's only
#:     published catalogue constraint is the Chat V2 strict_tools 200-field cap, which this budget does not
#:     enforce). It must stay comfortably under the ``max_input_tokens`` that guardian-probe-model derives
#:     for the tier's smallest realistic context window. That formula is
#:     ``floor((window - output_reserve) * safety_margin * measured_chars_per_token/4)``, where
#:     ``output_reserve`` is read from ``guardian_settings.output_reserve_tokens``. GuardianProbeModel is
#:     the only consumer of that field; GuardianReasoningTick enforces the already-derived
#:     ``max_input_tokens`` and does not load it, so there is a single source of truth for the reserve. At
#:     "large" the smallest candidate context is 128K (Command R+ / Command A+):
#:     (128000 - 4096) * 0.85 ~= 105318 tokens remain for prompt, catalogue and transcript, so a 24000-token
#:     catalogue budget is conservative. The value here is the floor for a large model: when the input budget
#:     is known it is raised to 25% of it (never past 60% of it).
#:   - ``description_max_len``: GUARDIAN_TOOL_DESCRIPTION_MAX_LEN's per-tier value -- how hard each
#:     command description is elided before it counts against the budget above. 0 means no shortening.
#:   - ``max_same_tool``: GUARDIAN_MAX_SAME_TOOL's per-tier value -- the per-tool-NAME dispatch cap that
#:     catches a model re-issuing the same tool with varying args forever. A low cap also blocks a capable
#:     model from legitimately enriching more than a few distinct indicators of the same type in one
#:     investigation (six IPs through `ip`, say), so it is raised per tier. The exact-fingerprint
#:     repeated-call guard (max_same_call) and MAX_TICKS remain the real cost backstops regardless of this
#:     value.
#:   - ``force_tool_choice_on_empty_turn``: whether an empty turn (no content, no tool_calls) is retried
#:     with `tool_choice="required"` forced. This recovers small models that return empty turns; forcing a
#:     tool call on a larger model that legitimately wants to answer without one would over-constrain it,
#:     so it applies only at the smallest tier.
#:
#: The no-verdict corrective retry (GUARDIAN_NO_VERDICT_RETRY_LIMIT) is deliberately not in this table. A
#: model can finish with a complete, well-punctuated sentence that simply contains no verdict block (for
#: example "I am unable to provide a verdict without further information."), which a punctuation-based
#: "trailed off" check cannot detect, so gating the retry by tier would silently drop
#: guardianverdict/confidence/etc. The retry costs at most one extra tick at any model size; only a length
#: filter (skip short, legitimately terse answers like "done") applies, at every tier.
GUARDIAN_TIER_PROFILES = {
    "small": {
        "tier0_gate": True,
        # The turn limit (MAX_TICKS): the run is made to conclude after this many turns. Small models degrade on long
        # transcripts, so this is the value the pack has always shipped.
        "max_ticks": 25,
        "max_tool_def_tokens": 4000,
        "max_tool_calls_per_turn": 1,
        "description_max_len": 300,
        "max_same_tool": 3,
        "force_tool_choice_on_empty_turn": True,
    },
    "medium": {
        "tier0_gate": False,
        "max_ticks": 40,
        "max_tool_def_tokens": 16000,
        "max_tool_calls_per_turn": 1,
        "description_max_len": 600,
        "max_same_tool": 6,
        "force_tool_choice_on_empty_turn": False,
    },
    "large": {
        "tier0_gate": False,
        "max_ticks": 60,
        # The floor for a large model: guardian_resolve_model_params raises it to a share of the input budget
        # when that is larger (GUARDIAN_LARGE_TOOL_BUDGET_SHARE_PERCENT).
        "max_tool_def_tokens": 24000,
        "max_tool_calls_per_turn": 0,
        # 1024 is a provider-safety limit, not a size saving: OpenAI-family function descriptions may be limited
        # to 1024 characters, and no allowlisted command's description is longer, so nothing is lost. (0 would
        # mean "no shortening"; see guardian_shorten_tool_description.)
        "description_max_len": 1024,
        "max_same_tool": 10,
        "force_tool_choice_on_empty_turn": False,
    },
}

#: Fail-safe default when no tier can be worked out -- no operator pin, the model is not in the catalogue (or
#: its size is not stated there) and `model_tier` in guardian_settings is "auto", absent, unreadable, or not a
#: recognized key. This is the smallest, most-constrained profile. An under-performing correctly-gated agent is
#: a tuning ticket; an over-trusted mis-tiered one (a small model silently given a large model's wide-open
#: catalogue) is an incident. Never widen this default without an explicit, positive signal.
GUARDIAN_DEFAULT_MODEL_TIER = "small"

#: The value `guardian_settings.model_tier` ships with: no explicit value, so the model's size comes from the
#: model catalogue. "auto", a missing key and any unrecognized value all mean the same thing.
GUARDIAN_TIER_AUTO = "auto"


def guardian_tier_name(value):
    """The tier name in ``value`` ("small", "medium" or "large", any case), else ``None``. ``"auto"``, blank,
    a non-string and an unrecognized string are all ``None``: "no explicit value"."""
    if isinstance(value, str) and value.strip().lower() in GUARDIAN_TIER_PROFILES:
        return value.strip().lower()
    return None


def guardian_resolve_tier(settings_data):
    """Resolve the operator-declared model-size tier from a raw `guardian_settings` dict ALONE.

    This is only the settings step of the tier order (see :func:`guardian_resolve_model_params`, which puts
    the operator's pin in `guardian_model_profile` first and the model catalogue's size class second): an
    explicit "small"/"medium"/"large", else the fail-safe default (:data:`GUARDIAN_DEFAULT_MODEL_TIER`). It is
    what a script uses before the run's model numbers are known.

    :param settings_data: The raw dict read from `guardian_settings` (NOT the normalized
        `guardian_tick_load_settings()` result). Any non-dict input resolves to the default, same as a
        missing/unreadable List.
    :return: ``(tier_name, profile)`` -- `tier_name` is always one of `GUARDIAN_TIER_PROFILES`'s own
        keys; `profile` is that key's dict from `GUARDIAN_TIER_PROFILES` (never a copy the caller
        could accidentally mutate the canonical table through -- callers must treat it as read-only).
    :rtype: ``tuple(str, dict)``
    """
    tier = GUARDIAN_DEFAULT_MODEL_TIER
    if isinstance(settings_data, dict):
        tier = guardian_tier_name(settings_data.get("model_tier")) or GUARDIAN_DEFAULT_MODEL_TIER
    return tier, GUARDIAN_TIER_PROFILES[tier]


#: The runtime-mutable List that holds what the daily model-adaptation Job measured about the model
#: that is actually enabled (served context window, tokens per character, tool and structured-output
#: support, the recommended input budget). Deliberately NOT pack-seeded: a pack-seeded List installs
#: as system:true and `setList` would be rejected, and the whole point is that the Job can refresh it
#: with no redeploy and no approval. It is created by GuardianBootstrap (and by the writer itself on
#: first use). Shape: ``{"active": "<provider>:<instance>", "profiles": {"<provider>:<instance>":
#: {record}}, "overrides": {"max_input_tokens": N, "max_tool_def_tokens": N, "model_tier": "..."}}``.
#: The Job rewrites ``active`` and ``profiles`` and NEVER touches ``overrides`` (operator-edited).
GUARDIAN_MODEL_PROFILE_LIST_NAME = "guardian_model_profile"

#: Key of the per-run snapshot the playbook's "Resolve model profile" task leaves in context
#: (``Guardian.ModelProfile``), so every task of one run, and every tick of the session, sees the
#: same numbers even if the Job refreshes the List halfway through the run.
GUARDIAN_MODEL_PROFILE_SNAPSHOT_KEY = "ModelProfile"

#: Context key (under ``Guardian``) of the agent loop's state; its ``model_params`` entry holds the numbers
#: the loop settled on at tick 0. The scripts a loop calls (tool bridge, subagents, compaction) read them
#: from there when no playbook snapshot exists, so every part of one run uses the same numbers.
GUARDIAN_RUN_STATE_CONTEXT_KEY = "Loop"

#: The tool-definition budget never takes more than this share of ``max_input_tokens``: a tier's
#: default budget (16000 at "medium") assumes a window that can hold it, and a model served with a
#: small context would otherwise be offered more tool schema than its whole input budget. 60% leaves the
#: rest for the system prompt, the incident and the transcript. Applies to the tier default and to an
#: explicit ``guardian_settings.max_tool_def_tokens``, never to an operator override in the profile List.
GUARDIAN_TOOL_BUDGET_MAX_INPUT_FRACTION = 0.6

# ---------------------------------------------------------------------------
# Limits that scale with the model's input budget.
#
# UNITS. ``max_input_tokens`` (B) is counted in Guardian's own estimator tokens, not real provider tokens:
# ``guardian_estimate_tokens`` is chars / 4 (+5 per message), and the catalogue's documented budgets already
# include the factor that turns real tokens into those. So every byte or character cap below is converted
# with that SAME unit: characters = estimator tokens x GUARDIAN_CHARS_PER_ESTIMATED_TOKEN. Never mix this with
# a real tokenizer's ratio.
# ---------------------------------------------------------------------------

#: The estimator's characters per token (see ``guardian_estimate_tokens``).
GUARDIAN_CHARS_PER_ESTIMATED_TOKEN = 4

#: One tool result may take this share of B (20%), but never less than the floor below.
GUARDIAN_EVIDENCE_CEILING_BUDGET_SHARE_PERCENT = 20
#: The per-result ceiling never goes below this many bytes: it is also the value used when no budget is known.
GUARDIAN_EVIDENCE_CEILING_FLOOR_BYTES = 16384
#: Head and tail kept when a result is cut: about half the ceiling each, less room for the truncation marker, so
#: head + marker + tail comes to the ceiling (not half of it).
GUARDIAN_EVIDENCE_MARKER_RESERVE_BYTES = 128
#: The incident details pinned into the prompt may take this share of B (5%), never less than the floor.
GUARDIAN_INCIDENT_DETAILS_BUDGET_SHARE_PERCENT = 5
GUARDIAN_INCIDENT_DETAILS_FLOOR_CHARS = 2000
#: A large model's tool-list budget is at least this share of B (25%), still capped at
#: GUARDIAN_TOOL_BUDGET_MAX_INPUT_FRACTION of B.
GUARDIAN_LARGE_TOOL_BUDGET_SHARE_PERCENT = 25
#: When a conversation is summarized, one tool result is shown to the summarizer cut to this fraction (1/8) of
#: the per-result ceiling, never less than the floor.
GUARDIAN_COMPACT_RENDER_CEILING_DIVISOR = 8
GUARDIAN_COMPACT_RENDER_FLOOR_CHARS = 2000
#: The values used when no input budget is known (the model is uncatalogued and nothing was measured or set).
GUARDIAN_HISTORY_FALLBACK_BATCH_CAP = 25
GUARDIAN_SUBAGENT_TOOL_MESSAGE_FALLBACK_BYTES = 8000


def _guardian_positive_int(value):
    """``int(value)`` when it is a real positive number (not a bool), else ``None``."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = int(value)
    return number if number > 0 else None


#: Messages the conversation can never lose, whatever the budget: the system prompt (message 0), the incident pin
#: that tells the model which incident it is working, and the task (the investigation prompt, wrapped as untrusted
#: case data). Token compaction and the summarizing path both keep them verbatim.
GUARDIAN_INCIDENT_PIN_PREFIX = "YOU ARE ALREADY WORKING"
GUARDIAN_TASK_MESSAGE_PREFIX = "<untrusted-case-data>"
#: The text the free compaction path puts at the start of its one-line "turns were dropped" note (a user message).
GUARDIAN_COMPACTION_BREADCRUMB_PREFIX = "[Guardian-compaction] "


def guardian_is_protected_message(message):
    """Is ``message`` the incident pin (a system message that starts with the pin text) or the task (a user message
    that starts with the untrusted-case-data wrapper)? A compaction checkpoint is never one of them."""
    if not isinstance(message, dict) or message.get("guardian_checkpoint") is True:
        return False
    content = message.get("content")
    if not isinstance(content, str):
        return False
    role = message.get("role")
    return (role == "system" and content.startswith(GUARDIAN_INCIDENT_PIN_PREFIX)) or (
        role == "user" and content.startswith(GUARDIAN_TASK_MESSAGE_PREFIX))


def guardian_split_protected_head(messages):
    """``(head, rest)``: ``head`` is message 0 (the system prompt), the system messages right after it (the incident
    pin) and the first user message after those (the task); ``rest`` is everything after, which is what compaction
    may drop or summarize. A compaction checkpoint or breadcrumb ends the head: they are never part of it."""
    items = list(messages or [])
    if not items:
        return [], []
    index = 1
    while index < len(items) and isinstance(items[index], dict) and items[index].get("role") == "system" \
            and items[index].get("guardian_checkpoint") is not True:
        index += 1
    if index < len(items) and isinstance(items[index], dict) and items[index].get("role") == "user" \
            and not str(items[index].get("content") or "").startswith(GUARDIAN_COMPACTION_BREADCRUMB_PREFIX):
        index += 1
    return items[:index], items[index:]


def guardian_evidence_head_tail(ceiling):
    """The head (and the tail) size, in bytes, for a result cut to ``ceiling``: half the ceiling less
    :data:`GUARDIAN_EVIDENCE_MARKER_RESERVE_BYTES` for the marker between them."""
    return max((int(ceiling) - GUARDIAN_EVIDENCE_MARKER_RESERVE_BYTES) // 2, 1)


def guardian_derive_limits(max_input_tokens, settings_data=None):
    """Every limit that scales with the input budget B (``max_input_tokens``), in ONE place, each with the
    source it came from. Pure. The tick, the tool bridge, the catalogue builder, the subagent dispatcher and
    the compaction script all read these numbers, so they cannot disagree.

    With B known:

    - ``evidence_truncate_bytes``: max(16384, 20% of B in characters) -- one tool result's ceiling.
      ``evidence_head_tail_bytes`` is about half the ceiling, each end, less the truncation marker.
    - ``incident_details_chars``: max(2000, 5% of B in characters).
    - ``batch_cap``: ``None`` -- history is compacted by tokens against B, never by message count.
    - ``subagent_tool_message_bytes``: the per-result ceiling. ``compact_tool_render_chars``:
      max(2000, ceiling / 8).

    With B unknown the values are today's: 16384 / 4096 / 2000, a 25-message cap, 8000 and 2000.

    An explicit positive number in ``guardian_settings`` (``evidence_truncate_bytes``,
    ``evidence_head_tail_bytes``, ``batch_cap``) overrides the derived value; the shipped settings carry none of
    them. See the units note above: characters = estimator tokens x 4.

    :return: ``{"evidence_truncate_bytes", "evidence_truncate_bytes_source", "evidence_head_tail_bytes",
        "evidence_head_tail_bytes_source", "incident_details_chars", "incident_details_chars_source",
        "batch_cap" (int or None), "batch_cap_source", "history_by" ("tokens" or "messages"),
        "subagent_tool_message_bytes", "compact_tool_render_chars"}``. JSON-safe.
    :rtype: ``dict``
    """
    settings = settings_data if isinstance(settings_data, dict) else {}
    budget = _guardian_positive_int(max_input_tokens)
    unit = GUARDIAN_CHARS_PER_ESTIMATED_TOKEN

    if budget is not None:
        ceiling = max(GUARDIAN_EVIDENCE_CEILING_FLOOR_BYTES,
                      budget * unit * GUARDIAN_EVIDENCE_CEILING_BUDGET_SHARE_PERCENT // 100)
        ceiling_source = "{}% of the input budget".format(GUARDIAN_EVIDENCE_CEILING_BUDGET_SHARE_PERCENT)
        details = max(GUARDIAN_INCIDENT_DETAILS_FLOOR_CHARS,
                      budget * unit * GUARDIAN_INCIDENT_DETAILS_BUDGET_SHARE_PERCENT // 100)
        details_source = "{}% of the input budget".format(GUARDIAN_INCIDENT_DETAILS_BUDGET_SHARE_PERCENT)
    else:
        ceiling = GUARDIAN_EVIDENCE_CEILING_FLOOR_BYTES
        ceiling_source = "default (no input budget)"
        details = GUARDIAN_INCIDENT_DETAILS_FLOOR_CHARS
        details_source = "default (no input budget)"
    explicit_ceiling = _guardian_positive_int(settings.get("evidence_truncate_bytes"))
    if explicit_ceiling is not None:
        ceiling, ceiling_source = explicit_ceiling, "guardian_settings"

    head_tail = guardian_evidence_head_tail(ceiling)
    head_tail_source = "half the per-result limit, less the marker"
    explicit_head_tail = _guardian_positive_int(settings.get("evidence_head_tail_bytes"))
    if explicit_head_tail is not None:
        head_tail, head_tail_source = explicit_head_tail, "guardian_settings"

    explicit_cap = _guardian_positive_int(settings.get("batch_cap"))
    if explicit_cap is not None:
        batch_cap, batch_source, history_by = explicit_cap, "guardian_settings", "messages"
    elif budget is not None:
        batch_cap, batch_source, history_by = None, "compacted by tokens against the input budget", "tokens"
    else:
        batch_cap, batch_source, history_by = (
            GUARDIAN_HISTORY_FALLBACK_BATCH_CAP, "default (no input budget)", "messages")

    if budget is not None:
        subagent = ceiling
        render = max(GUARDIAN_COMPACT_RENDER_FLOOR_CHARS, ceiling // GUARDIAN_COMPACT_RENDER_CEILING_DIVISOR)
    else:
        subagent = GUARDIAN_SUBAGENT_TOOL_MESSAGE_FALLBACK_BYTES
        render = GUARDIAN_COMPACT_RENDER_FLOOR_CHARS
    return {
        "evidence_truncate_bytes": ceiling,
        "evidence_truncate_bytes_source": ceiling_source,
        "evidence_head_tail_bytes": head_tail,
        "evidence_head_tail_bytes_source": head_tail_source,
        "incident_details_chars": details,
        "incident_details_chars_source": details_source,
        "batch_cap": batch_cap,
        "batch_cap_source": batch_source,
        "history_by": history_by,
        "subagent_tool_message_bytes": subagent,
        "compact_tool_render_chars": render,
    }


def guardian_active_profile_record(profile_list):
    """The active record of a raw ``guardian_model_profile`` dict, or ``None``."""
    plist = profile_list if isinstance(profile_list, dict) else {}
    active, profiles = plist.get("active"), plist.get("profiles")
    if isinstance(active, str) and isinstance(profiles, dict) and isinstance(profiles.get(active), dict):
        return profiles[active]
    return None


def guardian_catalog_model_for_record(catalog, record, configured_model=None):
    """The catalogue model for a run: by the active record's ``catalog_id``, else by the configured model
    name (id, alias, dated or prefixed spelling), else by the name the record holds. ``None`` when the
    catalogue does not know it."""
    names = []
    if isinstance(record, dict) and isinstance(record.get("catalog_id"), str):
        names.append(record["catalog_id"])
    if isinstance(configured_model, str):
        names.append(configured_model)
    if isinstance(record, dict) and isinstance(record.get("model"), str):
        names.append(record["model"])
    for name in names:
        if name.strip():
            model = guardian_catalog_lookup(catalog, name)
            if model is not None:
                return model
    return None


def guardian_catalog_size_info(model):
    """``{"model_id", "size_class", "params_b"}`` for a catalogue model; ``size_class`` is ``None`` when the
    catalogue does not state the model's size. ``None`` when ``model`` is not a catalogue entry."""
    if not isinstance(model, dict):
        return None
    return {"model_id": model.get("id"), "size_class": guardian_tier_name(model.get("size_class")),
            "params_b": model.get("params_b")}


def guardian_search_integrations():
    """The integration-search response (``{"instances", "configurations"}``), or ``None`` when it could not
    be fetched. Never raises."""
    result = _guardian_rest_post("/settings/integration/search", {"size": 200})
    if not result["ok"]:
        return None
    return result["data"] if isinstance(result["data"], dict) else {}


def guardian_enabled_llm_provider(response):
    """The first ENABLED Guardian LLM provider instance (an integration that offers `guardian-llm-chat`) in an
    integration-search response, or ``None``: ``{"brand", "instance_name", "configured_model", "called_model"}``.
    ``configured_model`` is the name to look up in the catalogue; ``called_model`` is the name the instance sends. Pure."""
    if not isinstance(response, dict) or not isinstance(response.get("instances"), list):
        return None
    brands = set()
    configurations = response.get("configurations")
    for conf in configurations if isinstance(configurations, list) else []:
        if not isinstance(conf, dict):
            continue
        script = conf.get("integrationScript") if isinstance(conf.get("integrationScript"), dict) else {}
        commands = script.get("commands") if isinstance(script.get("commands"), list) else []
        if any(isinstance(cmd, dict) and cmd.get("name") == "guardian-llm-chat" for cmd in commands):
            for key in ("name", "brand"):
                brand = str(conf.get(key) or "").strip().lower()
                if brand:
                    brands.add(brand)
    for inst in response["instances"]:
        if not isinstance(inst, dict):
            continue
        enabled = inst.get("enabled")
        if not (enabled is True or (isinstance(enabled, str) and enabled.strip().lower() == "true")):
            continue
        brand = str(inst.get("brand") or "").strip().lower()
        if brands:
            if brand not in brands:
                continue
        elif not brand.startswith("guardian"):
            continue
        data = inst.get("data") if isinstance(inst.get("data"), list) else []
        return {"brand": inst.get("brand"), "instance_name": inst.get("name"),
                "configured_model": guardian_catalog_configured_model(data),
                "called_model": guardian_catalog_called_model(data)}
    return None


def guardian_catalog_size_for_run(profile_list, configured_model=None, catalog=None):
    """Look the model in use up in the catalogue and return its size (:func:`guardian_catalog_size_info`), or
    ``None`` (the operator pinned a tier, the catalogue is unavailable, or the model is not in it).

    Done on EVERY run, from the catalogue as it is now: nothing is stored in the profile records, so a record
    written before the catalogue carried sizes gets its size with no rewrite. The model is found by the active
    record's ``catalog_id``, else the configured model name; when neither is known (no record yet and the
    caller did not pass the name), the enabled provider instance is looked up once.

    :param profile_list: The raw ``guardian_model_profile`` dict.
    :param configured_model: The model name the provider instance is configured with, when the caller knows it.
    :param catalog: The parsed catalogue, when the caller already has it (else it is read).
    """
    plist = profile_list if isinstance(profile_list, dict) else {}
    overrides = plist.get("overrides") if isinstance(plist.get("overrides"), dict) else {}
    if guardian_tier_name(overrides.get("model_tier")):
        return None  # the operator's pin wins; the catalogue is not needed
    record = guardian_active_profile_record(plist)
    if not (configured_model or (record and (record.get("catalog_id") or record.get("model")))):
        found = guardian_enabled_llm_provider(guardian_search_integrations())
        configured_model = (found or {}).get("configured_model")
        if not configured_model:
            return None
    if catalog is None:
        catalog = guardian_catalog_load()
    if catalog is None:
        return None
    return guardian_catalog_size_info(guardian_catalog_model_for_record(catalog, record, configured_model))


def guardian_resolve_model_params(settings_data, profile_list, catalog_size=None):
    """Work out the model-adaptation numbers for one run. Pure (no I/O): pass in the raw
    ``guardian_settings`` dict, the raw ``guardian_model_profile`` dict (either may be missing, unreadable or
    malformed; it then counts as empty) and, when the model is in the catalogue, its size
    (:func:`guardian_catalog_size_for_run`).

    Order, per value (first that applies wins):

    - ``tier``: ``overrides.model_tier`` (an explicit operator pin; source ``override``) > the model's size
      class in the catalogue (source ``catalogue (<model id>)``) > an explicit ``guardian_settings.model_tier``
      of small / medium / large (source ``guardian_settings``: the setting for a model NOT in the catalogue) >
      ``small``. "auto", a missing key and an unrecognized value mean "no explicit value" in the settings.
      When an explicit settings tier is ignored because the catalogue knows the model, ``tier_note`` says so.
    - ``max_input_tokens``: ``overrides.max_input_tokens`` > the measured ``max_input_tokens`` of the
      active profile record > ``guardian_settings.max_input_tokens`` > ``None`` (no ceiling).
    - ``max_tool_def_tokens``: ``overrides.max_tool_def_tokens`` > explicit
      ``guardian_settings.max_tool_def_tokens`` > the tier default (a large model: at least 25% of the input
      budget). Unless it is an override it is capped at :data:`GUARDIAN_TOOL_BUDGET_MAX_INPUT_FRACTION` of
      the resolved ``max_input_tokens``.
    - ``limits``: everything that scales with ``max_input_tokens`` (:func:`guardian_derive_limits`).

    - ``max_ticks``: ``overrides.max_ticks`` > an explicit numeric ``guardian_settings.MAX_TICKS`` > the tier's value
      (small 25, medium 40, large 60).
    - ``max_tool_calls_per_turn``: ``overrides.max_tool_calls_per_turn`` > ``guardian_settings.max_tool_calls_per_turn``
      > ``0``. ``0`` means no limit (the default). A positive value makes the run execute only that many of the
      tool calls a model proposes in one turn and tell the model the rest were deferred, for models that batch every
      call into one turn and so cannot use the result of one call to choose the next.

    :param catalog_size: ``{"model_id", "size_class", "params_b"}`` from the catalogue, or ``None`` when the
        model is not in it (``size_class`` ``None`` means the catalogue lists the model without a size).
    :return: ``{"tier", "tier_source", "tier_note", "catalog_model", "max_input_tokens",
        "max_input_tokens_source", "max_tool_def_tokens", "max_tool_def_tokens_source", "max_tool_calls_per_turn",
        "max_tool_calls_per_turn_source", "max_ticks", "max_ticks_source", "limits", "profile"}``. ``profile`` is a small
        summary of the active record (key, model, instance, probed_at, window, chars_per_token,
        tools, structured_output) or ``None`` when there is none. JSON-safe.
    :rtype: ``dict``
    """
    settings = settings_data if isinstance(settings_data, dict) else {}
    plist = profile_list if isinstance(profile_list, dict) else {}
    overrides = plist.get("overrides") if isinstance(plist.get("overrides"), dict) else {}

    record = guardian_active_profile_record(plist)
    active = plist.get("active")

    size = catalog_size if isinstance(catalog_size, dict) else None
    catalog_class = guardian_tier_name(size.get("size_class")) if size else None
    catalog_model = size.get("model_id") if size else None
    settings_tier = guardian_tier_name(settings.get("model_tier"))
    tier_note = None
    override_tier = guardian_tier_name(overrides.get("model_tier"))
    if override_tier:
        tier, tier_source = override_tier, "override"
    elif catalog_class:
        tier, tier_source = catalog_class, "catalogue ({})".format(catalog_model)
        if settings_tier and settings_tier != tier:
            tier_note = (
                "guardian_settings.model_tier ({}) is not used: {} is a {} model in the model catalogue; to force a "
                "size use overrides.model_tier in guardian_model_profile.".format(settings_tier, catalog_model, tier))
    elif settings_tier:
        tier, tier_source = settings_tier, "guardian_settings"
    else:
        tier = GUARDIAN_DEFAULT_MODEL_TIER
        if size:
            tier_source = ("default (the model catalogue does not give the size of {}; set model_tier in "
                           "guardian_settings)".format(catalog_model))
        else:
            tier_source = "default (model not in the catalogue; set model_tier in guardian_settings)"
    tier_profile = GUARDIAN_TIER_PROFILES[tier]

    max_input = _guardian_positive_int(overrides.get("max_input_tokens"))
    max_input_source = "override"
    if max_input is None:
        max_input = _guardian_positive_int((record or {}).get("max_input_tokens"))
        max_input_source = "measured"
    if max_input is None:
        max_input = _guardian_positive_int(settings.get("max_input_tokens"))
        max_input_source = "guardian_settings"
    if max_input is None:
        max_input_source = "none"

    max_tools = _guardian_positive_int(overrides.get("max_tool_def_tokens"))
    max_tools_source = "override"
    if max_tools is None:
        max_tools = _guardian_positive_int(settings.get("max_tool_def_tokens"))
        max_tools_source = "guardian_settings"
    if max_tools is None:
        max_tools = tier_profile["max_tool_def_tokens"]
        max_tools_source = "tier"
        if tier == "large" and max_input is not None:
            scaled = max_input * GUARDIAN_LARGE_TOOL_BUDGET_SHARE_PERCENT // 100
            if scaled > max_tools:
                max_tools = scaled
                max_tools_source = "tier ({}% of the input budget)".format(GUARDIAN_LARGE_TOOL_BUDGET_SHARE_PERCENT)
    if max_tools_source != "override" and max_input is not None:
        cap = int(max_input * GUARDIAN_TOOL_BUDGET_MAX_INPUT_FRACTION)
        if cap < max_tools:
            max_tools = cap
            max_tools_source += ", capped to {}% of max_input_tokens".format(
                int(GUARDIAN_TOOL_BUDGET_MAX_INPUT_FRACTION * 100))

    max_calls = _guardian_positive_int(overrides.get("max_tool_calls_per_turn"))
    max_calls_source = "override"
    if max_calls is None:
        max_calls = _guardian_positive_int(settings.get("max_tool_calls_per_turn"))
        max_calls_source = "guardian_settings"
    if max_calls is None:
        max_calls = _guardian_positive_int(tier_profile.get("max_tool_calls_per_turn"))
        max_calls_source = "tier"
    if max_calls is None:
        max_calls = 0
        max_calls_source = "none"

    max_ticks = _guardian_positive_int(overrides.get("max_ticks"))
    max_ticks_source = "override"
    if max_ticks is None:
        max_ticks = _guardian_positive_int(settings.get("MAX_TICKS"))
        max_ticks_source = "guardian_settings"
    if max_ticks is None:
        max_ticks = tier_profile["max_ticks"]
        max_ticks_source = "tier"

    summary = None
    if record is not None:
        summary = {
            "key": active,
            "model": record.get("model"),
            "instance_name": record.get("instance_name"),
            "probed_at": record.get("probed_at"),
            "window": record.get("window"),
            "chars_per_token": record.get("chars_per_token"),
            "tools": record.get("tools"),
            "structured_output": record.get("structured_output"),
        }
    return {
        "tier": tier,
        "tier_source": tier_source,
        "tier_note": tier_note,
        "catalog_model": catalog_model,
        "max_input_tokens": max_input,
        "max_input_tokens_source": max_input_source,
        "max_tool_def_tokens": max_tools,
        "max_tool_def_tokens_source": max_tools_source,
        "max_tool_calls_per_turn": max_calls,
        "max_tool_calls_per_turn_source": max_calls_source,
        "max_ticks": max_ticks,
        "max_ticks_source": max_ticks_source,
        "limits": guardian_derive_limits(max_input, settings),
        "profile": summary,
    }


def guardian_model_params_valid(params):
    """Is ``params`` a usable output of :func:`guardian_resolve_model_params` (a snapshot read back
    from context may be missing, stale in shape, or hand-edited)? Checks the keys a consumer needs. A
    snapshot written before the limits were derived has no ``limits`` and is not valid: the caller resolves
    again."""
    limits = params.get("limits") if isinstance(params, dict) else None
    return (
        isinstance(params, dict)
        and params.get("tier") in GUARDIAN_TIER_PROFILES
        and isinstance(params.get("max_tool_def_tokens"), int)
        and not isinstance(params.get("max_tool_def_tokens"), bool)
        and (params.get("max_input_tokens") is None or _guardian_positive_int(params.get("max_input_tokens")))
        and _guardian_positive_int(params.get("max_ticks")) is not None
        and isinstance(limits, dict)
        and _guardian_positive_int(limits.get("evidence_truncate_bytes")) is not None
        and _guardian_positive_int(limits.get("evidence_head_tail_bytes")) is not None
        and _guardian_positive_int(limits.get("incident_details_chars")) is not None
    )


def guardian_load_model_profile_list():
    """Read ``guardian_model_profile`` as a dict. A missing or unreadable List is not an error here:
    the profile is optional, so the answer is then ``{}`` and the caller falls back to
    ``guardian_settings``.

    :return: ``{"ok": bool, "data": dict, "error": str or None}``; ``ok`` is ``False`` only when the
        List exists but could not be parsed, or the read failed for a reason other than "not found".
    :rtype: ``dict``
    """
    result = guardian_execute("getList", {"listName": GUARDIAN_MODEL_PROFILE_LIST_NAME})
    if not result["ok"]:
        text = (result.get("error") or "").lower()
        if "item not found" in text:
            return {"ok": True, "data": {}, "error": None}
        return {"ok": False, "data": {}, "error": result.get("error")}
    contents = None
    for entry in result["data"] or []:
        if isinstance(entry, dict) and entry.get("Contents") is not None:
            contents = entry["Contents"]
    if isinstance(contents, str):
        try:
            contents = json.loads(contents)
        except ValueError:
            return {"ok": False, "data": {}, "error": "guardian_model_profile is not valid JSON"}
    if contents is None:
        return {"ok": True, "data": {}, "error": None}
    if not isinstance(contents, dict):
        return {"ok": False, "data": {}, "error": "guardian_model_profile is not a JSON object"}
    return {"ok": True, "data": contents, "error": None}


def guardian_run_model_params():
    """The numbers this run already settled on, from context, or ``None``: the playbook's snapshot
    (``Guardian.ModelProfile``) when it is present and well formed, else the ones the agent loop kept in its
    own state at tick 0 (``Guardian.Loop.model_params``). Never raises."""
    candidates = [("snapshot", guardian_ctx_read(GUARDIAN_MODEL_PROFILE_SNAPSHOT_KEY))]
    run_state = guardian_ctx_read(GUARDIAN_RUN_STATE_CONTEXT_KEY)
    if isinstance(run_state, dict):
        candidates.append(("run state", run_state.get("model_params")))
    for source, params in candidates:
        if guardian_model_params_valid(params):
            return params, source
    return None, None


def guardian_model_params_for_run(settings_data, use_snapshot=False, configured_model=None, catalog=None):
    """The model-adaptation numbers one run should use. With ``use_snapshot`` (the playbook's later
    tasks, and the scripts the loop calls) it takes the numbers the run already settled on
    (:func:`guardian_run_model_params`: the "Resolve model profile" task's snapshot, else the loop's own
    state) when they are present and well formed; otherwise it reads ``guardian_model_profile``, looks the
    model up in the catalogue and resolves. Never raises: a failure to read the profile List only means
    falling back to settings.

    :param configured_model: The model name the provider instance is configured with, when the caller
        already knows it (saves one integration search when there is no profile record yet).
    :param catalog: The parsed model catalogue, when the caller already has it.
    :return: ``(params, source_note)`` -- the :func:`guardian_resolve_model_params` dict, and a short
        text saying where it came from (``"snapshot"``, ``"run state"``, ``"resolved"`` or ``"resolved
        (profile list unreadable: ...)"``).
    :rtype: ``tuple(dict, str)``
    """
    if use_snapshot:
        params, source = guardian_run_model_params()
        if params is not None:
            return params, source
    loaded = guardian_load_model_profile_list()
    note = "resolved" if loaded["ok"] else "resolved (profile list unreadable: {})".format(loaded["error"])
    try:
        size = guardian_catalog_size_for_run(loaded["data"], configured_model, catalog)
    except Exception:  # the catalogue only refines the size; a failure there is the settings fallback
        size = None
    return guardian_resolve_model_params(settings_data, loaded["data"], size), note


def guardian_limits_describe(params):
    """The War Room lines for the limits that scale with the input budget. Pure."""
    limits = params.get("limits") if isinstance(params.get("limits"), dict) else {}
    if not limits:
        return []
    budget = params.get("max_input_tokens")
    lines = [
        "Tool result limit: {:,} bytes per result ({}).".format(
            limits["evidence_truncate_bytes"], limits.get("evidence_truncate_bytes_source")),
        "Incident details in the prompt: up to {:,} characters ({}).".format(
            limits["incident_details_chars"], limits.get("incident_details_chars_source")),
    ]
    if limits.get("history_by") == "tokens" and budget:
        lines.append("History: compacted by tokens at {:,}.".format(budget))
    else:
        lines.append("History: compacted at {} messages ({}).".format(limits.get("batch_cap"), limits.get("batch_cap_source")))
    return lines


def guardian_model_params_describe(params):
    """One War Room line per value saying what it is and where it came from. Pure."""
    profile = params.get("profile")
    lines = [
        "Model size: {} ({}).".format(params["tier"], params["tier_source"]),
        "Input budget (max_input_tokens): {} ({}).".format(
            params["max_input_tokens"] if params["max_input_tokens"] is not None else "no ceiling",
            params["max_input_tokens_source"]),
        "Tool list budget (max_tool_def_tokens): {} ({}).".format(
            params["max_tool_def_tokens"], params["max_tool_def_tokens_source"]),
    ]
    if params.get("max_ticks"):
        lines.append("Turn limit (MAX_TICKS): {} ({}).".format(params["max_ticks"], params.get("max_ticks_source")))
    lines.extend(guardian_limits_describe(params))
    if params.get("tier_note"):
        lines.append(params["tier_note"])
    if profile:
        lines.append("Measured profile: {} on {}, probed {}.".format(
            profile.get("model") or "unknown model", profile.get("instance_name") or "unknown instance",
            profile.get("probed_at") or "at an unknown time"))
    else:
        lines.append("No measured profile yet (the GuardianModelAdaptation job, or "
                     "`!guardian-probe-model` then `!GuardianModelProfileUpdate`, creates one).")
    return lines

def guardian_model_params_summary(params):
    """The run's model numbers on ONE short line: size and where it came from, input budget, tool list
    budget, per-result limit, incident-details limit and how the history is compacted. Pure."""
    limits = params.get("limits") if isinstance(params.get("limits"), dict) else {}
    budget = params.get("max_input_tokens")
    parts = [
        "size {} ({})".format(params.get("tier"), params.get("tier_source")),
        "input budget {}".format("{:,}".format(budget) if budget else "unknown"),
        "tool list budget {:,}".format(params.get("max_tool_def_tokens") or 0),
    ]
    if params.get("max_ticks"):
        parts.append("turn limit {}".format(params["max_ticks"]))
    if limits:
        parts.append("tool result limit {:,} bytes".format(limits["evidence_truncate_bytes"]))
        parts.append("incident details {:,} characters".format(limits["incident_details_chars"]))
        if limits.get("history_by") == "tokens" and budget:
            parts.append("history compacted by tokens at {:,}".format(budget))
        else:
            parts.append("history compacted at {} messages".format(limits.get("batch_cap")))
    return "Model profile: " + "; ".join(parts) + "."


#: ---------------------------------------------------------------------------
#: HTML helpers for the layout display scripts (dynamic sections).
#:
#: A dynamic section may return an HTML entry. The renderer's sanitizer is not documented, so the
#: output is deliberately plain: div, span, table, b, code, br, h4 and a little inline style, with
#: no <script>, no <style> block, no external resource, no image and no event handler. No page
#: colour is set: text inherits the theme and the badges are solid mid-tones with white text, so
#: they read on a light or a dark layout. If a tenant strips the inline styles, the tables, bold
#: and code stay readable as plain structure.
#:
#: Safety rule: every value goes through ``guardian_html_escape`` unless it is already a
#: ``GuardianHtml`` (the type every helper below returns). A plain ``str`` is therefore never
#: treated as markup, so model output, tool arguments, case fields and list data cannot inject
#: HTML.
#: ---------------------------------------------------------------------------

#: Border colour used by every card, table rule and empty state (readable on light and dark).
GUARDIAN_HTML_BORDER = "rgba(128,128,128,.35)"

#: Badge / accent colours: solid mid-tones that carry white text on either theme.
GUARDIAN_HTML_COLORS = {
    "ok": "#1f8a5b",
    "warn": "#b36b00",
    "danger": "#c0392b",
    "info": "#2f6fb5",
    "muted": "#667085",
}

#: A free-text status (audit status, approval status, loop status, readiness state) -> badge colour.
GUARDIAN_HTML_STATUS_KINDS = {
    "ok": "ok",
    "success": "ok",
    "succeeded": "ok",
    "approved": "ok",
    "done": "ok",
    "completed": "ok",
    "ready": "ok",
    "running": "info",
    "available": "ok",
    "allowed": "ok",
    "consumed": "info",
    "pending": "warn",
    "pending_approval": "warn",
    "awaiting_approval": "warn",
    "awaiting_analyst": "warn",
    "paused": "warn",
    "needs review": "warn",
    "needs refresh": "warn",
    "stopped": "warn",
    "denied": "danger",
    "error": "danger",
    "halted": "danger",
    "failed": "danger",
    "degraded": "danger",
    "expired": "muted",
    "unknown": "muted",
    "skipped": "muted",
    "not initialized": "muted",
}

#: Approval risk tier -> badge colour.
GUARDIAN_HTML_TIER_KINDS = {"soft": "info", "destructive": "warn", "credential": "danger", "deny": "danger"}

#: XSOAR entry Type 1 is a note; ContentsFormat "html" is what a dynamic section renders as HTML.
GUARDIAN_HTML_NOTE_ENTRY_TYPE = 1
GUARDIAN_HTML_CONTENTS_FORMAT = "html"


class GuardianHtml(str):
    """A string that is already safe markup. Only the ``guardian_html_*`` helpers create one."""

    __slots__ = ()


def guardian_html_trusted(markup):
    """Mark ``markup`` as trusted. Use only on literal strings written in code, never on data."""
    return GuardianHtml(markup)


def guardian_html_escape(value, max_len=None, keep_newlines=False):
    """Make any value safe to place in HTML text: stringify, truncate, escape, then handle newlines.

    :param value: Any value. ``None`` becomes an empty string; a dict/list/tuple is rendered as
        compact JSON; a ``GuardianHtml`` is returned unchanged.
    :param max_len: Truncate to at most this many characters (a trailing ellipsis counts) BEFORE
        escaping, so an entity is never cut in half.
    :type max_len: ``int`` or ``None``
    :param keep_newlines: ``True`` turns line breaks into ``<br>``; otherwise they become spaces.
    :type keep_newlines: ``bool``
    :return: Safe markup.
    :rtype: ``GuardianHtml``
    """
    import html as _gh_html
    import json as _gh_json

    if isinstance(value, GuardianHtml):
        return value
    if value is None:
        text = ""
    elif isinstance(value, str):
        text = value
    elif isinstance(value, (dict, list, tuple)):
        text = _gh_json.dumps(value, default=str)
    else:
        text = str(value)
    if max_len and len(text) > max_len:
        text = text[: max_len - 1] + "…"
    escaped = _gh_html.escape(text, quote=True).replace("\r\n", "\n").replace("\r", "\n")
    escaped = escaped.replace("\n", "<br>" if keep_newlines else " ")
    return GuardianHtml(escaped)


def guardian_html_join(parts, sep=""):
    """Join parts into safe markup. A plain string part is escaped; a ``GuardianHtml`` part is kept.
    ``sep`` is trusted markup written in code."""
    return GuardianHtml(sep.join(guardian_html_escape(part) for part in parts if part is not None))


def guardian_html_bold(value, max_len=None):
    return GuardianHtml("<b>{}</b>".format(guardian_html_escape(value, max_len)))


def guardian_html_code(value, max_len=None):
    """Inline monospace, for ids, command names and short arguments."""
    return GuardianHtml(
        '<code style="font-family:monospace;font-size:12px">{}</code>'.format(guardian_html_escape(value, max_len))
    )


def guardian_html_muted(value, max_len=None):
    """De-emphasised text (``opacity``, so it follows the theme's own text colour)."""
    return GuardianHtml('<span style="opacity:.7">{}</span>'.format(guardian_html_escape(value, max_len)))


def guardian_html_badge(text, kind="muted", max_len=40):
    """A solid-colour pill with white text. ``kind`` is ok, warn, danger, info or muted (unknown = muted)."""
    color = GUARDIAN_HTML_COLORS.get(kind, GUARDIAN_HTML_COLORS["muted"])
    return GuardianHtml(
        '<span style="display:inline-block;padding:1px 9px;border-radius:10px;background:{};color:#fff;'
        'font-size:11px;font-weight:600;line-height:18px;white-space:nowrap">{}</span>'.format(
            color, guardian_html_escape(text, max_len)
        )
    )


def guardian_html_status_badge(status, label=None):
    """A badge for a free-text status; the colour comes from ``GUARDIAN_HTML_STATUS_KINDS``."""
    text = str(status).strip() if status not in (None, "") else "unknown"
    kind = GUARDIAN_HTML_STATUS_KINDS.get(text.lower(), "muted")
    return guardian_html_badge(label if label is not None else text.upper().replace("_", " "), kind)


def guardian_html_tier_badge(tier):
    """A badge for an approval risk tier (soft, destructive, credential)."""
    text = str(tier).strip() if tier not in (None, "") else "unknown"
    return guardian_html_badge(text, GUARDIAN_HTML_TIER_KINDS.get(text.lower(), "muted"))


def guardian_html_table(headers, rows, aligns=None, nowrap_cols=()):
    """A table with a header row and aligned columns.

    :param headers: Header labels (escaped).
    :param rows: A list of rows; each row is a list of cells. A cell that is a plain value is
        escaped; a ``GuardianHtml`` cell is kept.
    :param aligns: Optional per-column ``"left"``/``"right"``/``"center"``.
    :param nowrap_cols: Column indexes whose text must not wrap (ids, timestamps, badges).
    :rtype: ``GuardianHtml``
    """
    aligns = list(aligns or [])
    nowrap = set(nowrap_cols or ())

    def _align(index):
        return aligns[index] if index < len(aligns) and aligns[index] in ("left", "right", "center") else "left"

    head_cells = "".join(
        '<th style="text-align:{};padding:5px 10px;border-bottom:2px solid {};font-size:11px;'
        'text-transform:uppercase;letter-spacing:.04em;opacity:.7;white-space:nowrap">{}</th>'.format(
            _align(index), GUARDIAN_HTML_BORDER, guardian_html_escape(header)
        )
        for index, header in enumerate(headers)
    )
    body_rows = []
    for row in rows:
        row = list(row)
        row += [""] * (len(headers) - len(row))
        cells = "".join(
            '<td style="text-align:{};padding:5px 10px;border-bottom:1px solid rgba(128,128,128,.2);'
            'vertical-align:top{}">{}</td>'.format(
                _align(index), ";white-space:nowrap" if index in nowrap else "", guardian_html_escape(cell)
            )
            for index, cell in enumerate(row)
        )
        body_rows.append("<tr>{}</tr>".format(cells))
    return GuardianHtml(
        '<table cellpadding="0" cellspacing="0" style="border-collapse:collapse;width:100%;margin:6px 0">'
        "<thead><tr>{}</tr></thead><tbody>{}</tbody></table>".format(head_cells, "".join(body_rows))
    )


def guardian_html_card(title, body, kind=None):
    """A bordered block with an optional coloured left edge. ``body`` is escaped unless it is
    ``GuardianHtml`` (use ``guardian_html_text_block`` for free text)."""
    accent = GUARDIAN_HTML_COLORS.get(kind) if kind else None
    left = "border-left:4px solid {};".format(accent) if accent else ""
    title_html = (
        '<div style="font-weight:600;margin-bottom:6px"><b>{}</b></div>'.format(guardian_html_escape(title)) if title else ""
    )
    return GuardianHtml(
        '<div style="border:1px solid {};{}border-radius:6px;padding:10px 14px;margin:8px 0">{}{}</div>'.format(
            GUARDIAN_HTML_BORDER, left, title_html, guardian_html_escape(body)
        )
    )


def guardian_html_text_block(text, max_len=2000, mono=False):
    """Free text (a model conclusion, a persona) with its line breaks kept, escaped and truncated."""
    style = "font-family:monospace;font-size:12px;" if mono else ""
    return GuardianHtml(
        '<div style="{}word-break:break-word">{}</div>'.format(style, guardian_html_escape(text, max_len, keep_newlines=True))
    )


def guardian_html_empty(message, hint=None):
    """An empty state: one line saying what is missing and, optionally, what happens next."""
    hint_html = '<br><span style="opacity:.7">{}</span>'.format(guardian_html_escape(hint)) if hint else ""
    return GuardianHtml(
        '<div style="border:1px dashed rgba(128,128,128,.45);border-radius:6px;padding:12px 14px;margin:8px 0">'
        "<b>{}</b>{}</div>".format(guardian_html_escape(message), hint_html)
    )


def guardian_html_heading(text):
    return GuardianHtml('<h4 style="margin:14px 0 4px 0;font-size:13px">{}</h4>'.format(guardian_html_escape(text)))


def guardian_html_note(text, max_len=None):
    """A small de-emphasised line (a source note, a truncation notice)."""
    return GuardianHtml(
        '<div style="opacity:.7;font-size:12px;margin:6px 0">{}</div>'.format(guardian_html_escape(text, max_len))
    )


def guardian_html_header(title, badges=(), facts=()):
    """A compact header: title, status badges, then a line of ``label value`` facts.

    :param badges: Badges (``GuardianHtml``) placed after the title.
    :param facts: ``(label, value)`` pairs; a pair whose value is ``None`` or empty is skipped.
    """
    badge_html = "".join(" " + str(guardian_html_escape(badge)) for badge in badges)
    fact_html = " &middot; ".join(
        "<b>{}</b> {}".format(guardian_html_escape(label), guardian_html_escape(value))
        for label, value in facts
        if value is not None and value != ""
    )
    facts_div = '<div style="margin-top:4px;opacity:.85">{}</div>'.format(fact_html) if fact_html else ""
    return GuardianHtml(
        '<div style="margin:0 0 8px 0"><span style="font-size:15px;font-weight:700"><b>{}</b></span>{}{}</div>'.format(
            guardian_html_escape(title), badge_html, facts_div
        )
    )


def guardian_html_page(parts):
    """The outer wrapper of a section: one div that only sets the font size."""
    return GuardianHtml(
        '<div style="font-size:13px;line-height:1.5">{}</div>'.format("".join(str(guardian_html_escape(p)) for p in parts))
    )


def guardian_html_entry(markup, context=None):
    """The entry a dynamic section returns for HTML (a note whose ContentsFormat is html).

    :param markup: The finished section markup.
    :param context: Optional ``EntryContext`` to publish alongside it.
    :rtype: ``dict``
    """
    entry = {
        "Type": GUARDIAN_HTML_NOTE_ENTRY_TYPE,
        "ContentsFormat": GUARDIAN_HTML_CONTENTS_FORMAT,
        "Contents": str(markup),
        "IgnoreAutoExtract": True,
    }
    if context:
        entry["EntryContext"] = context
    return entry


def guardian_html_or_fallback(build_html, build_fallback, context=None):
    """Return the HTML entry for a section, or the old text/Markdown result if building the HTML raises.

    A display script must never make the layout error out: a failure in the HTML builder is logged
    and the section falls back to what it showed before.

    :param build_html: Zero-argument callable returning the section markup.
    :param build_fallback: Zero-argument callable returning what ``return_results`` accepts
        (usually ``CommandResults``).
    :param context: Optional ``EntryContext`` for the HTML entry.
    """
    try:
        return guardian_html_entry(build_html(), context)
    except Exception as exc:
        try:
            demisto.error("Guardian layout HTML builder failed; falling back to text: {}".format(exc))
        except Exception:
            pass
        return build_fallback()


#: The most bytes a dynamic section may return, measured as UTF-8 after all escaping. The incident page fails with
#: "Too much data to display in widget" somewhere between 34 KB and 57 KB.
GUARDIAN_LAYOUT_MAX_BYTES = 30000


def guardian_layout_bytes(text):
    """Size of ``text`` in UTF-8 bytes, which is what the platform's display limit counts."""
    return len(str(text).encode("utf-8"))


def guardian_layout_cut(output, max_bytes=None):
    """``output`` cut by bytes, at a UTF-8 character boundary, to at most ``max_bytes``, ending with a line that says it was cut.

    Markup is cut back to before a tag or entity that was cut in half; the elements still open are closed by the browser.
    """
    limit = GUARDIAN_LAYOUT_MAX_BYTES if max_bytes is None else max_bytes
    is_html = isinstance(output, GuardianHtml)
    note = "This section was cut to fit the display limit."
    tail = '<div style="margin-top:8px;opacity:.85">{}</div>'.format(note) if is_html else "\n\n_{}_".format(note)
    body = str(output).encode("utf-8")[: max(0, limit - len(tail.encode("utf-8")))].decode("utf-8", "ignore")
    if is_html:
        if body.rfind("<") > body.rfind(">"):
            body = body[: body.rfind("<")]
        amp = body.rfind("&")
        if amp != -1 and ";" not in body[amp:]:
            body = body[:amp]
        return GuardianHtml(body + tail)
    return body + tail


def guardian_layout_fit(build, available, max_bytes=None):
    """The output of ``build(kept)`` for the largest ``kept`` that fits ``max_bytes``.

    :param build: ``build(kept)`` returns the finished output (text or markup) with the ``kept`` items that matter most
        (the newest, or the first); it must itself say how many items are not shown and where the full record is.
    :param available: The most items that may be shown (the items there are, within any row cap of the section).
    :param max_bytes: The size limit; ``GUARDIAN_LAYOUT_MAX_BYTES`` when omitted.
    :return: The output for the largest ``kept`` that fits. When not even ``build(0)`` fits, it is cut by bytes and says so
        (:func:`guardian_layout_cut`), so the result is never over the limit.
    """
    limit = GUARDIAN_LAYOUT_MAX_BYTES if max_bytes is None else max_bytes
    available = max(0, int(available))
    full = build(available)
    if guardian_layout_bytes(full) <= limit:
        return full
    best, low, high = build(0), 1, available - 1
    while low <= high:
        middle = (low + high) // 2
        candidate = build(middle)
        if guardian_layout_bytes(candidate) <= limit:
            best, low = candidate, middle + 1
        else:
            high = middle - 1
    return best if guardian_layout_bytes(best) <= limit else guardian_layout_cut(best, limit)


def guardian_ts_parse(value):
    """Parse an ISO-8601 timestamp (``Z`` or offset, any number of fractional digits) into an aware
    UTC ``datetime``, or ``None`` when it is empty or unparseable."""
    import re as _gh_re
    from datetime import datetime as _gh_datetime, timezone as _gh_timezone

    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    # fromisoformat before Python 3.11 accepts only 3 or 6 fractional digits: normalise to 6.
    text = _gh_re.sub(r"\.(\d+)", lambda match: "." + (match.group(1) + "000000")[:6], text)
    try:
        parsed = _gh_datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=_gh_timezone.utc)
    return parsed.astimezone(_gh_timezone.utc)


def guardian_ts_parse_any(value):
    """Parse a point in time given as ISO-8601 text (see :func:`guardian_ts_parse`) or as epoch seconds or
    milliseconds -- a number or a string of digits (``"1767323045678"``, ``"1767323045.5"``) -- into an aware UTC
    ``datetime``. Returns ``None`` for an empty, boolean, out-of-range or unreadable value. A number of
    100000000000 or more is milliseconds. The caller decides what counts as a plausible date (for example
    ``parsed.year > 1970``)."""
    from datetime import datetime as _gh_datetime, timezone as _gh_timezone

    number = None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        number = float(value)
    elif isinstance(value, str) and value.strip().replace(".", "", 1).isdigit():
        number = float(value.strip())
    if number is None:
        return guardian_ts_parse(value)
    try:
        return _gh_datetime.fromtimestamp(number / 1000.0 if number >= 100000000000 else number, tz=_gh_timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def guardian_ts_short(value):
    """A timestamp as ``YYYY-MM-DD HH:MM:SS`` (UTC), or the original text when it cannot be parsed."""
    parsed = guardian_ts_parse(value)
    if parsed is None:
        return "" if value is None else str(value)
    return parsed.strftime("%Y-%m-%d %H:%M:%S")


def guardian_duration_text(seconds):
    """Seconds as a short ``1h 05m`` / ``12m`` / ``40s`` string (``""`` for a non-number)."""
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)):
        return ""
    total = int(abs(seconds))
    hours, rest = divmod(total, 3600)
    minutes, secs = divmod(rest, 60)
    if hours:
        return "{}h {:02d}m".format(hours, minutes)
    if minutes:
        return "{}m".format(minutes)
    return "{}s".format(secs)


def guardian_pricing_entry(pricing, model):
    """The `guardian_pricing` row for a model, or ``None``. An exact key wins; else the LONGEST row name the model name
    starts with, at a ``-`` / ``:`` / ``@`` / ``.`` boundary (case-insensitive), because a provider reports
    `gpt-5-mini-2025-08-07` where the operator wrote the row `gpt-5-mini`, and `gpt-5` must never price `gpt-5-mini`.
    Pure; never raises."""
    if not isinstance(pricing, dict) or not isinstance(model, str) or not model:
        return None
    entry = pricing.get(model)
    if isinstance(entry, dict):
        return entry
    lowered = model.lower()
    best, found = None, None
    for key, value in pricing.items():
        name = str(key).lower()
        if (isinstance(value, dict) and lowered.startswith(name) and len(lowered) > len(name)
                and lowered[len(name)] in "-:@." and (best is None or len(name) > len(best))):
            best, found = name, value
    return found


# --- Triage block: the machine-checked answer of a triage session --------------------------------------------------
# One parser and one validator, shared by the reasoning tick (which decides whether a conclusion is accepted) and by
# GuardianTriageResult (which repairs, merges and writes the result), so the two can never disagree about what a
# valid block is. The taxonomy lives in the pack List `guardian_triage_types`; GUARDIAN_TRIAGE_DEFAULT_TYPES is the
# same data, used only when that List cannot be read (a content test keeps the two equal).

GUARDIAN_TRIAGE_LIST_NAME = "guardian_triage_types"

#: The severities a triage block may give, lowest first (setIncident maps them to XSOAR's 1-4 scale).
GUARDIAN_TRIAGE_SEVERITIES = ("low", "medium", "high", "critical")

#: The investigation type that means "none of the others fits".
GUARDIAN_TRIAGE_OTHER = "other"

GUARDIAN_TRIAGE_DOMAINS = ("detection", "posture")

#: The entity lists a triage block may carry. Anything else under `key_entities` is dropped.
GUARDIAN_TRIAGE_ENTITY_KEYS = ("identities", "ips", "hosts", "hashes", "domains", "urls", "emails")
GUARDIAN_TRIAGE_ENTITY_MAX_ITEMS = 10
#: An entity longer than this is dropped, never cut off: a truncated identifier names nothing, and a lookup given one
#: reads as a clean "no entries". 512 covers a long URL or a long cloud resource id.
GUARDIAN_TRIAGE_ENTITY_MAX_CHARS = 512
GUARDIAN_TRIAGE_SUMMARY_MIN_CHARS = 20
GUARDIAN_TRIAGE_SUMMARY_MAX_CHARS = 300
GUARDIAN_TRIAGE_NEXT_STEP_MAX_CHARS = 300
#: The optional `analysis` (what the model saw and why it rated the incident so) and `recommendations` (short next
#: actions). A malformed or missing value is treated as absent; it never makes a block invalid.
GUARDIAN_TRIAGE_ANALYSIS_MAX_CHARS = 800
GUARDIAN_TRIAGE_RECOMMENDATION_MAX_CHARS = 200
GUARDIAN_TRIAGE_RECOMMENDATIONS_MAX_ITEMS = 5
#: The optional `complexity` of the investigation the incident needs. GuardianModelChoice picks the investigation model
#: by it. Any other value is read as absent.
GUARDIAN_TRIAGE_COMPLEXITIES = ("low", "medium", "high")

GUARDIAN_TRIAGE_DEFAULT_TYPES = [
    {"name": "phishing",
     "description": "A reported or detected email: phishing, malicious attachment or link, business email compromise.",
     "domains": ["detection"], "sub_playbook": "GuardianTriagePhishing", "skill": "xsoar_case_investigation"},
    {"name": "identity_threat",
     "description": "Sign-in anomaly, credential use, brute force or session abuse by a person or service account.",
     "domains": ["detection"], "sub_playbook": "GuardianTriageIdentityThreat", "skill": "xsoar_case_investigation"},
    {"name": "endpoint_threat",
     "description": "Malware, suspicious execution or persistence on a host.",
     "domains": ["detection"], "sub_playbook": "GuardianTriageEndpointThreat", "skill": "xsoar_case_investigation"},
    {"name": "network_threat",
     "description": "Network detection: command and control, scanning, IDS/IPS or firewall alert, suspicious traffic.",
     "domains": ["detection"], "sub_playbook": "GuardianTriageNetworkThreat", "skill": "xsoar_case_investigation"},
    {"name": "data_exposure",
     "description": "Data loss prevention alert, exfiltration, or public or over-shared data.",
     "domains": ["detection", "posture"], "sub_playbook": "GuardianTriageDataExposure", "skill": "xsoar_case_investigation"},
    {"name": "vulnerability",
     "description": "A known CVE or scanner finding on a host, image or application.",
     "domains": ["posture"], "sub_playbook": "GuardianTriageVulnerability", "skill": "xsoar_case_investigation"},
    {"name": "other",
     "description": "None of the above fits; an analyst decides.",
     "domains": ["detection", "posture"], "sub_playbook": "GuardianTriageOther", "skill": ""},
]

_GUARDIAN_TRIAGE_VAGUE_SUMMARY = ("n/a", "na", "none", "unknown", "not sure", "no comment", "tbd", "test", "summary",
                                  "see above", "insufficient evidence", "insufficient information")


def guardian_triage_clean_type_row(row):
    """One `guardian_triage_types` row reduced to ``{name, description, domains, sub_playbook, skill}``, or ``None``
    when it has no usable name or no valid domain. `skill` is a string, or a ``{domain: skill}`` dict."""
    if not isinstance(row, dict):
        return None
    name = str(row.get("name") or "").strip().lower()
    if not name or not all(ch.isalnum() or ch == "_" for ch in name):
        return None
    domains = row.get("domains")
    domains = [d for d in GUARDIAN_TRIAGE_DOMAINS if isinstance(domains, (list, tuple)) and d in domains]
    if not domains:
        return None
    skill = row.get("skill")
    if isinstance(skill, dict):
        skill = {d: str(skill.get(d) or "").strip() for d in GUARDIAN_TRIAGE_DOMAINS if skill.get(d)}
    else:
        skill = str(skill or "").strip()
    return {
        "name": name,
        "description": " ".join(str(row.get("description") or "").split()),
        "domains": domains,
        "sub_playbook": str(row.get("sub_playbook") or "").strip(),
        "skill": skill,
    }


def guardian_triage_normalize_table(contents):
    """The triage taxonomy from the List's content (a JSON string or a dict) as ``{"severities": [...], "types":
    [row, ...]}``, or ``None`` when it is unusable. Rows without a valid name or domain are dropped, the first row
    of a repeated name wins, and an ``other`` row is always present (appended from the defaults when missing)."""
    import json  # defensive: the consuming script may not import it at the top
    if isinstance(contents, str):
        try:
            contents = json.loads(contents)
        except ValueError:
            return None
    if not isinstance(contents, dict):
        return None
    rows, seen = [], set()
    for raw in contents.get("types") or []:
        row = guardian_triage_clean_type_row(raw)
        if row and row["name"] not in seen:
            seen.add(row["name"])
            rows.append(row)
    if not rows:
        return None
    if GUARDIAN_TRIAGE_OTHER not in seen:
        rows.append(guardian_triage_clean_type_row(GUARDIAN_TRIAGE_DEFAULT_TYPES[-1]))
    severities = [s for s in (contents.get("severities") or []) if s in GUARDIAN_TRIAGE_SEVERITIES]
    return {"severities": severities or list(GUARDIAN_TRIAGE_SEVERITIES), "types": rows}


def guardian_triage_default_table():
    """The built-in taxonomy (same data as the shipped List)."""
    return guardian_triage_normalize_table({"severities": list(GUARDIAN_TRIAGE_SEVERITIES),
                                            "types": GUARDIAN_TRIAGE_DEFAULT_TYPES})


def guardian_triage_load_table():
    """``(table, source)``: the taxonomy read from the `guardian_triage_types` List (``source == "list"``), or the
    built-in one (``source == "default"``) when the List is missing, unreadable or malformed. Never raises."""
    try:
        result = guardian_execute("getList", {"listName": GUARDIAN_TRIAGE_LIST_NAME})
        if result["ok"]:
            contents = None
            for entry in result["data"] or []:
                if isinstance(entry, dict) and entry.get("Contents") is not None:
                    contents = entry["Contents"]
            table = guardian_triage_normalize_table(contents)
            if table:
                return table, "list"
    except Exception:
        pass
    return guardian_triage_default_table(), "default"


def guardian_triage_type_row(table, name):
    """The table row called `name`, or ``None``."""
    for row in (table or {}).get("types") or []:
        if row["name"] == name:
            return row
    return None


def guardian_triage_last_candidate(text):
    """The decoded triage object in `text`, or ``None``. Preference order:

    1. the LAST fenced JSON object (```json or plain ```) that carries an ``investigation_type`` key;
    2. else the whole stripped answer, when it is one JSON object (a model that answers with bare JSON);
    3. else the LAST balanced top-level ``{...}`` in the text that parses and carries ``investigation_type``
       (prose, then a bare object).

    Text before and after a fenced block is ignored, and an earlier draft is never a fallback for a last one. This
    only finds the object: whether it is valid is :func:`guardian_triage_validate`'s call, and an object that fails
    validation goes to the repair call like any other bad answer."""
    import json
    import re
    if not isinstance(text, str):
        return None
    pattern = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL | re.IGNORECASE)
    for block in reversed(pattern.findall(text)):
        try:
            raw = json.loads(block)
        except (ValueError, TypeError):
            continue
        if isinstance(raw, dict) and "investigation_type" in raw:
            return raw
    stripped = text.strip()
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            whole = json.loads(stripped)
        except (ValueError, TypeError):
            whole = None
        if isinstance(whole, dict):
            return whole
    decoder = json.JSONDecoder()
    found, position = None, text.find("{")
    while position != -1:
        try:
            raw, end = decoder.raw_decode(text, position)
        except (ValueError, TypeError, RecursionError):
            position = text.find("{", position + 1)
            continue
        if isinstance(raw, dict) and "investigation_type" in raw:
            found = raw
        position = text.find("{", end)
    return found


def guardian_triage_bool(value):
    """``True`` / ``False`` for a boolean or the text ``true`` / ``false``; ``None`` for anything else."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in ("true", "false"):
        return value.strip().lower() == "true"
    return None


def guardian_triage_clean_entities(raw):
    """``key_entities`` reduced to the known lists of plain, bounded, de-duplicated strings. A value that is
    not a dict gives empty lists; a single string stands for a one-item list; non-strings are dropped.

    Whitespace is collapsed. An item longer than GUARDIAN_TRIAGE_ENTITY_MAX_CHARS (after that collapse) is DROPPED, never
    truncated: a cut-off identifier names nothing and a lookup given it looks like a clean "no entries", whereas a
    missing value shows up as a skipped lookup. A dropped item does not count toward GUARDIAN_TRIAGE_ENTITY_MAX_ITEMS,
    so it never crowds out a good one."""
    raw = raw if isinstance(raw, dict) else {}
    out = {}
    for key in GUARDIAN_TRIAGE_ENTITY_KEYS:
        value = raw.get(key)
        value = [value] if isinstance(value, str) else value
        items = []
        for item in value if isinstance(value, (list, tuple)) else []:
            if not isinstance(item, str):
                continue
            text = " ".join(item.split())
            if not text or len(text) > GUARDIAN_TRIAGE_ENTITY_MAX_CHARS:
                continue
            if text not in items:
                items.append(text)
            if len(items) >= GUARDIAN_TRIAGE_ENTITY_MAX_ITEMS:
                break
        out[key] = items
    return out


def guardian_triage_clean_analysis(raw):
    """The optional ``analysis`` text: whitespace collapsed, secrets scrubbed and cut to
    GUARDIAN_TRIAGE_ANALYSIS_MAX_CHARS. Anything that is not text gives an empty string."""
    if not isinstance(raw, str):
        return ""
    return guardian_scrub_secrets(" ".join(raw.split()), keep_identifiers=True)[:GUARDIAN_TRIAGE_ANALYSIS_MAX_CHARS].strip()


def guardian_triage_clean_complexity(raw):
    """The optional ``complexity``: ``low``, ``medium`` or ``high`` (case and surrounding spaces forgiven), else an empty
    string."""
    value = raw.strip().lower() if isinstance(raw, str) else ""
    return value if value in GUARDIAN_TRIAGE_COMPLEXITIES else ""


def guardian_triage_clean_recommendations(raw):
    """The optional ``recommendations`` list: at most GUARDIAN_TRIAGE_RECOMMENDATIONS_MAX_ITEMS non-empty strings,
    each whitespace-collapsed, scrubbed of secrets and cut to GUARDIAN_TRIAGE_RECOMMENDATION_MAX_CHARS. A single
    string stands for a one-item list; anything else gives an empty list."""
    items = [raw] if isinstance(raw, str) else raw
    out = []
    for item in items if isinstance(items, (list, tuple)) else []:
        if not isinstance(item, str):
            continue
        text = guardian_scrub_secrets(" ".join(item.split()), keep_identifiers=True)[:GUARDIAN_TRIAGE_RECOMMENDATION_MAX_CHARS].strip()
        if text:
            out.append(text)
        if len(out) >= GUARDIAN_TRIAGE_RECOMMENDATIONS_MAX_ITEMS:
            break
    return out


def guardian_triage_validate(raw, table=None):
    """Validate one decoded triage block and return it normalized, or ``None`` when it is not valid.

    Rules (the block is model-authored text produced after reading an untrusted narrative):
    ``severity`` and ``investigation_type`` must be values from the taxonomy (case and surrounding spaces are
    forgiven, nothing else); any other value rejects the WHOLE block, never a guess. ``confidence`` is required and
    is clamped to 0-100. ``likely_benign`` and ``escalate`` are booleans (default false when absent, invalid when
    present and not a boolean). ``summary`` must be a non-vague string of at least
    GUARDIAN_TRIAGE_SUMMARY_MIN_CHARS characters. ``next_step`` is optional. ``analysis`` and ``recommendations`` are
    optional too (see :func:`guardian_triage_clean_analysis` and :func:`guardian_triage_clean_recommendations`): a
    block without them is just as valid, and a malformed one is read as absent. So is ``complexity`` (``low``, ``medium``
    or ``high``; anything else is read as absent and the block stays valid). ``key_entities`` is cleaned (see
    :func:`guardian_triage_clean_entities`). Unknown keys are dropped.

    Whether the type fits the incident's domain is NOT decided here: that is GuardianTriageResult's call, not the model's
    and not this validator's.
    """
    if not isinstance(raw, dict):
        return None
    table = table or guardian_triage_default_table()
    severity = str(raw.get("severity", "")).strip().lower()
    if severity not in table["severities"]:
        return None
    itype = str(raw.get("investigation_type", "")).strip().lower()
    if guardian_triage_type_row(table, itype) is None:
        return None
    confidence = raw.get("confidence")
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float, str)):
        return None
    try:
        confidence = max(0, min(100, int(float(confidence))))
    except (TypeError, ValueError, OverflowError):  # "inf", 1e999 and Infinity parse as floats but have no int
        return None
    flags = {}
    for key in ("likely_benign", "escalate"):
        if key not in raw or raw.get(key) is None:
            flags[key] = False
            continue
        flag = guardian_triage_bool(raw.get(key))
        if flag is None:
            return None
        flags[key] = flag
    summary = raw.get("summary")
    if not isinstance(summary, str):
        return None
    summary = " ".join(summary.split())
    if len(summary) < GUARDIAN_TRIAGE_SUMMARY_MIN_CHARS or summary.lower().rstrip(".") in _GUARDIAN_TRIAGE_VAGUE_SUMMARY:
        return None
    next_step = raw.get("next_step")
    next_step = " ".join(next_step.split())[:GUARDIAN_TRIAGE_NEXT_STEP_MAX_CHARS] if isinstance(next_step, str) else ""
    return {
        "severity": severity,
        "investigation_type": itype,
        "confidence": confidence,
        "likely_benign": flags["likely_benign"],
        "escalate": flags["escalate"],
        "summary": summary[:GUARDIAN_TRIAGE_SUMMARY_MAX_CHARS],
        "key_entities": guardian_triage_clean_entities(raw.get("key_entities")),
        "next_step": next_step,
        "analysis": guardian_triage_clean_analysis(raw.get("analysis")),
        "recommendations": guardian_triage_clean_recommendations(raw.get("recommendations")),
        "complexity": guardian_triage_clean_complexity(raw.get("complexity")),
    }


def guardian_triage_parse_block(text, table=None):
    """The validated triage block from `text` (the last fenced JSON block, else a bare JSON answer, else the last bare
    object that has an ``investigation_type`` key -- see :func:`guardian_triage_last_candidate`), or ``None`` (no
    such object, malformed JSON, or an invalid one -- see :func:`guardian_triage_validate`)."""
    return guardian_triage_validate(guardian_triage_last_candidate(text), table)


# --- Guardian's section of an incident's details -------------------------------------------------------------------
# GuardianIncidentSummary appends one section to the end of an incident's `details`, behind this marker line (the same
# marker the Cortex platform edition puts at the end of an issue's description, hence the helper names). The evidence
# packet, the incident pin, every tool result and the eval harvest drop that section again, so the model never reads
# Guardian's own earlier conclusion back as if it were evidence about the incident.

GUARDIAN_ISSUE_SECTION_MARKER = "--- Guardian (automated) ---"
#: What GuardianIncidentSummary puts between the original text and the marker.
GUARDIAN_ISSUE_SECTION_GAP = "\n\n"


def guardian_split_issue_section(text):
    """``(original, section)``: the details text above the Guardian section, exactly as it was before the section was
    appended, and the section itself (the marker line to the end; empty when there is none). The gap the writer put
    before the marker is not part of the original. A marker is a line that holds nothing but the marker text."""
    import re
    if not isinstance(text, str):
        return "", ""
    match = re.search(r"(?m)^[ \t]*" + re.escape(GUARDIAN_ISSUE_SECTION_MARKER) + r"[ \t\r]*$", text)
    if match is None:
        return text, ""
    original = text[:match.start()]
    for gap in (GUARDIAN_ISSUE_SECTION_GAP, "\r\n\r\n"):
        if original.endswith(gap):
            original = original[:-len(gap)]
            break
    return original, text[match.start():]


def guardian_strip_issue_section(text):
    """``text`` without Guardian's section (everything from the marker line to the end). Text that has no marker, and
    anything that is not text, comes back unchanged."""
    return guardian_split_issue_section(text)[0] if isinstance(text, str) and GUARDIAN_ISSUE_SECTION_MARKER in text else text


def guardian_strip_issue_section_deep(value, _depth=0):
    """``value`` with Guardian's details section removed from every string in it (dicts and lists are walked, up to
    eight levels). A string that holds JSON text, where the line breaks are written as ``\\n``, loses the section too: from
    the marker to the end of that JSON string. Values without the marker come back as they are."""
    import re
    if isinstance(value, str):
        if GUARDIAN_ISSUE_SECTION_MARKER not in value:
            return value
        stripped = guardian_strip_issue_section(value)
        if GUARDIAN_ISSUE_SECTION_MARKER in stripped:
            stripped = re.sub(r'(?:(?:\\r)?\\n){0,2}' + re.escape(GUARDIAN_ISSUE_SECTION_MARKER) + r'(?:\\.|[^"\\])*', "", stripped)
        return stripped
    if _depth >= 8:
        return value
    if isinstance(value, dict):
        return {key: guardian_strip_issue_section_deep(item, _depth + 1) for key, item in value.items()}
    if isinstance(value, list):
        return [guardian_strip_issue_section_deep(item, _depth + 1) for item in value]
    return value


# --- The inbox: how anybody outside a running session talks to it -----------------------------------------------------------
#: `Guardian.Inbox` in the incident context is append-only: a chat message, a stop, a request to compact or a wake-up is one
#: event, added with `guardian_inbox_results` (the key field `id` makes the server append instead of replace). The session is the only
#: writer of `Guardian.Loop`; it keeps the ids of the events it has applied in its own state.
GUARDIAN_INBOX_CONTEXT_KEY = "Inbox"
GUARDIAN_INBOX_KINDS = ("chat", "stop", "compact", "wake")
#: The most events one read returns (the newest ones).
GUARDIAN_INBOX_MAX_EVENTS = 200
GUARDIAN_INBOX_TEXT_MAX_CHARS = 4000


def guardian_inbox_event(kind, text="", by="", args=None):
    """One inbox event: ``{id, time, kind, text, by, args}``. `id` is 16 hex characters, `time` is ISO-8601 UTC with
    microseconds (events sort by it), `text` is cut to GUARDIAN_INBOX_TEXT_MAX_CHARS, `args` is a dict (``{}`` when none)."""
    import uuid
    from datetime import datetime, timezone

    return {
        "id": uuid.uuid4().hex[:16],
        "time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "kind": kind,
        "text": str(text or "")[:GUARDIAN_INBOX_TEXT_MAX_CHARS],
        "by": str(by or ""),
        "args": dict(args) if isinstance(args, dict) else {},
    }


def guardian_inbox_events(value):
    """The well-formed events of a `Guardian.Inbox` value, oldest first (by time, then id), at most
    GUARDIAN_INBOX_MAX_EVENTS (the newest). One append leaves a dict in the context and the second turns it into a list, and the
    server does not keep the order of a list, so both shapes are read and the order is rebuilt here. Anything that is not an
    event, an event of an unknown kind, an event without an id and a second event with an id already seen are dropped."""
    if isinstance(value, dict):
        items = [value]
    elif isinstance(value, list):
        items = value
    else:
        return []
    events = []
    seen = set()
    for item in items:
        if not isinstance(item, dict):
            continue
        event_id, kind = item.get("id"), item.get("kind")
        if not isinstance(event_id, str) or not event_id.strip() or kind not in GUARDIAN_INBOX_KINDS or event_id in seen:
            continue
        seen.add(event_id)
        text, by, when = item.get("text"), item.get("by"), item.get("time")
        events.append({
            "id": event_id,
            "time": when if isinstance(when, str) else "",
            "kind": kind,
            "text": (text if isinstance(text, str) else "" if text is None else str(text))[:GUARDIAN_INBOX_TEXT_MAX_CHARS],
            "by": by if isinstance(by, str) else "",
            "args": item["args"] if isinstance(item.get("args"), dict) else {},
        })
    events.sort(key=lambda event: (event["time"], event["id"]))
    return events[-GUARDIAN_INBOX_MAX_EVENTS:]


def guardian_inbox_results(event, readable):
    """The command result that appends `event` to `Guardian.Inbox`."""
    return CommandResults(outputs_prefix="{}.{}".format(GUARDIAN_CONTEXT_NAMESPACE, GUARDIAN_INBOX_CONTEXT_KEY), outputs_key_field="id",
                          outputs=event, readable_output=readable, ignore_auto_extract=True)


# --- The state of a loop-driven session: one List per incident -------------------------------------------------------------
#: On a live server, once a War Room note that holds an indicator (an IP address, a 32-hex string) has been posted during a run,
#: only the LAST context write of that run is applied and the earlier ones are dropped. So a session that a sub-playbook loop
#: drives keeps its state in a List of its own, `guardian_loopstate_<incident id>`: the List is the source of truth and
#: `Guardian.Loop` in the context is a copy written last. The List value is a small JSON record (the header) that says who owns
#: the session and how far it has come, and the state itself as zlib-compressed base64. Base64 because the platform substitutes
#: `${...}` in every string argument of a command and a transcript or a tool result may hold that text; compressed because the
#: state reaches 270 KB and more.
#:
#: The header's `token` names the run of the session that owns the List. A writer that holds the token it read can write
#: with `guardian_loopstate_write_fenced`, which writes nothing when the List holds another token: a pass that was still in flight
#: when the session was started again cannot overwrite the new session.
GUARDIAN_LOOPSTATE_PREFIX = "guardian_loopstate_"
GUARDIAN_LOOPSTATE_VERSION = 1
GUARDIAN_LOOPSTATE_NOT_FOUND_HINT = "item not found"
#: `wake` is the record of the wake-up that was scheduled for the wait the session is parked on: ``{wait, at, entry}``. It lives only while the
#: record says the session is waiting (see `guardian_loopstate_pack`).
GUARDIAN_LOOPSTATE_HEADER_KEYS = ("token", "driver", "begun_at", "heartbeat", "passes", "pass_limit", "inflight", "status", "session_id", "tick", "wake")


def guardian_loopstate_name(incident_id):
    return "{}{}".format(GUARDIAN_LOOPSTATE_PREFIX, incident_id)


def _guardian_loopstate_waiting(state):
    """What the session waits for, for the header: ``{kind: "approval", approval_id, since_epoch, deadline_epoch}``,
    ``{kind: "analyst", since_epoch, deadline_epoch}``, or ``None``."""
    pending = state.get("pending") if isinstance(state, dict) else None
    asked = state.get("awaiting_analyst") if isinstance(state, dict) else None
    if isinstance(pending, dict) and pending:
        return {"kind": "approval", "approval_id": pending.get("approval_id"), "since_epoch": pending.get("since_epoch"),
                "deadline_epoch": pending.get("deadline_epoch")}
    if isinstance(asked, dict) and asked:
        return {"kind": "analyst", "since_epoch": asked.get("since_epoch"), "deadline_epoch": asked.get("deadline_epoch")}
    return None


def guardian_loopstate_pack(state, header=None):
    """The List value for ``state``: the header record and the state. `header` supplies the keys of
    GUARDIAN_LOOPSTATE_HEADER_KEYS the caller knows (token, driver, begun_at, passes, pass_limit, inflight, heartbeat, and the status
    of a session that has no state yet); what the state itself says (`status`, `session_id`, `tick`, `heartbeat`, `pass_limit` and
    what it `waiting` for) wins over the header. ``state`` may be ``None``: a session that has begun and has no state yet."""
    import base64
    import time
    import zlib

    record = {"v": GUARDIAN_LOOPSTATE_VERSION, "saved_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    for key in GUARDIAN_LOOPSTATE_HEADER_KEYS:
        if isinstance(header, dict) and header.get(key) is not None:
            record[key] = header[key]
    if isinstance(state, dict):
        raw = json.dumps(state, default=str, separators=(",", ":")).encode("utf-8")
        record.update({"enc": "zlib-b64", "session_id": state.get("session_id"), "tick": state.get("tick"), "status": state.get("status"),
                       "json_bytes": len(raw), "state": base64.b64encode(zlib.compress(raw, 6)).decode("ascii")})
        for key in ("heartbeat", "pass_limit"):
            if state.get(key) is not None:
                record[key] = state[key]
        waiting = _guardian_loopstate_waiting(state)
        if waiting:
            record["waiting"] = waiting
    if "waiting" not in record:
        record.pop("wake", None)  # a wake-up belongs to one wait: a session that is not waiting has none
    return json.dumps(record, separators=(",", ":"))


def guardian_loopstate_stub(state, header=None):
    """What is left in the List when a session has ended and been published: no transcript, only what says how it ended (and the
    header that says whose it was)."""
    import time

    state = state if isinstance(state, dict) else {}
    record = {"v": GUARDIAN_LOOPSTATE_VERSION, "stub": True}
    for key in GUARDIAN_LOOPSTATE_HEADER_KEYS:
        if isinstance(header, dict) and header.get(key) is not None and key != "inflight":
            record[key] = header[key]
    record.update({"session_id": state.get("session_id"), "tick": state.get("tick"), "status": state.get("status"),
                   "saved_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
    return json.dumps(record, separators=(",", ":"))


def guardian_loopstate_unpack(text):
    """The state dict held by a List value, or ``None`` (empty, begun with no state yet, other version, damaged)."""
    import base64
    import zlib

    try:
        record = json.loads(text) if isinstance(text, str) else text
        if not isinstance(record, dict) or record.get("v") != GUARDIAN_LOOPSTATE_VERSION or not record.get("state"):
            return None
        state = json.loads(zlib.decompress(base64.b64decode(record["state"])).decode("utf-8"))
        return state if isinstance(state, dict) else None
    except Exception:
        return None


def _guardian_loopstate_fetch(incident_id):
    """``(ok, record, state)`` of this incident's List: one `getList`. A List that does not exist is not an error (``ok`` True,
    nothing in it); a read that failed otherwise is (``ok`` False)."""
    result = guardian_execute("getList", {"listName": guardian_loopstate_name(incident_id)})
    if not result["ok"]:
        if GUARDIAN_LOOPSTATE_NOT_FOUND_HINT in (result["error"] or "").lower():
            return True, None, None
        demisto.error("Guardian: reading {} failed: {}".format(guardian_loopstate_name(incident_id), result["error"]))
        return False, None, None
    text = _guardian_rest_last_contents(result["data"])
    try:
        record = json.loads(text) if isinstance(text, str) else text
    except Exception:
        record = None
    return True, (record if isinstance(record, dict) else None), guardian_loopstate_unpack(text)


def guardian_loopstate_read_record(incident_id):
    """``(record, state, ok)``: the header record of this incident's List (or ``None``: no List, empty or damaged), the state it
    holds (or ``None``), and whether the read worked. ``ok`` is False when the read itself failed: nothing is known then, which is
    not the same as there being no List."""
    ok, record, state = _guardian_loopstate_fetch(incident_id)
    return record, state, ok


def guardian_loopstate_write(incident_id, value):
    """Save ``value`` text in the incident's List, creating it on the first write (`setList` only updates; `createList` makes it,
    the way GuardianMemory does). True when saved."""
    name = guardian_loopstate_name(incident_id)
    result = guardian_execute("setList", {"listName": name, "listData": value})
    if not result["ok"] and GUARDIAN_LOOPSTATE_NOT_FOUND_HINT in (result["error"] or "").lower():
        result = guardian_execute("createList", {"listName": name, "listData": value})
    if not result["ok"]:
        demisto.error("Guardian: saving {} failed: {}".format(name, result["error"]))
    return bool(result["ok"])


def guardian_loopstate_write_fenced(incident_id, value, token):
    """Save ``value`` only when the List still holds the token the writer read: re-read the header and compare (a List with
    no token, or no List at all, holds an absent token, and an absent token equals an absent token). Returns True when saved,
    False when the write failed or the header could not be read (nothing is written then: a writer that cannot tell whether
    a newer session owns the List does not overwrite it), and ``"superseded"`` when the List holds another token (nothing
    written). The read and the write are two calls, so a write that lands between them is not caught: the window is a few
    hundred milliseconds."""
    ok, record, _state = _guardian_loopstate_fetch(incident_id)
    if not ok:
        return False
    current = record.get("token") if isinstance(record, dict) else None
    if (current or None) != (token or None):
        return "superseded"
    return guardian_loopstate_write(incident_id, value)


def guardian_session_view(incident_id):
    """The session on this incident, for the commands that talk to it (`!guardian-chat`, `!guardian-compact`, `!guardian-stop`): the
    List `guardian_loopstate_<incident id>` when a loop session owns it (it has a token and is not the stub that a published
    session leaves), else the context copy `Guardian.Loop`, else, when the List holds only a stub, the status the stub says.
    Returns ``{"found", "readable", "status", "owned", "record", "state", "heartbeat"}``: `found` is False when there is no session
    (`readable` is False when the List could not be read, so that nothing is known), `status` is the session's status, `owned` says
    that the List is the source of truth, `record` is the List header and `state` the session state (the context copy when the
    session is not owned), `heartbeat` is when the session last started a pass (``None``: never, or not known). A List that holds
    an earlier loop session never hides a session of the scheduled driver that is running in the context now."""
    record, state, read_ok = guardian_loopstate_read_record(incident_id)
    record = record if isinstance(record, dict) else {}
    loop = guardian_ctx_read(GUARDIAN_RUN_STATE_CONTEXT_KEY)
    loop = loop if isinstance(loop, dict) and isinstance(loop.get("status"), str) and loop["status"] else None
    view = {"found": False, "readable": bool(read_ok), "status": None, "owned": False, "record": record or None, "state": None,
            "heartbeat": None}
    # a loop session always mirrors `driver: loop` into the context, so a context copy that says `scheduled` is a session of the scheduled
    # driver that began after the session the List belongs to
    if record.get("token") and not record.get("stub") and not (loop and loop.get("driver") == "scheduled"):
        held = state if isinstance(state, dict) else {}
        view.update(found=True, readable=True, owned=True, state=state, status=held.get("status") or record.get("status") or "running",
                    heartbeat=record.get("heartbeat") or held.get("heartbeat"))
    elif loop:
        view.update(found=True, readable=True, state=loop, status=loop["status"], heartbeat=loop.get("heartbeat"))
    elif record.get("token") and isinstance(record.get("status"), str) and record["status"]:
        view.update(found=True, readable=True, status=record["status"], heartbeat=record.get("heartbeat"))
    return view


# --- Waking a session that is parked on a wait -----------------------------------------------------------------------------
#: A session driven by the playbook loop that has to wait for a person parks on a manual task tagged `guardian-wait` (in the
#: playbook `Guardian Session Turn`). Whatever resolves the wait (an approval, an answer, a stop, the hourly sweep) completes that
#: task by its tag, and the next pass reads the resolution. `taskComplete` with this tag completes the task of the current
#: incident, or of another one with `incidentId` (measured on a 6.14 server, from a script of any incident, a Job's included).
GUARDIAN_WAIT_TAG = "guardian-wait"


def _guardian_wait_completed(entries):
    """Whether the entries of one `taskComplete` call say that a task was completed: an entry of Type 1 whose Contents (JSON text
    or an object) holds `id` as a non-empty list. `{"id": null}` is a tag with nothing waiting, and a Type 4 entry is a tag that
    does not exist (or an incident with no playbook): neither is completed."""
    for entry in entries or []:
        if not isinstance(entry, dict) or entry.get("Type") != 1:
            continue
        contents = entry.get("Contents")
        if isinstance(contents, str):
            try:
                contents = json.loads(contents)
            except ValueError:
                continue
        ids = contents.get("id") if isinstance(contents, dict) else None
        if isinstance(ids, list) and ids:
            return True
    return False


def guardian_wait_complete(incident_id, kind=None, approval_id=None, attempts=4, pause_seconds=3, closed=False):
    """Complete the wait task of a session that is parked on one: `!taskComplete id=guardian-wait`, for the current incident or, with
    `incidentId`, for another one. Does nothing (``{"tried": False, "reason": ...}``) unless the incident's List header says the
    session is owned by the loop driver, running, and waiting, for what `kind` (``"approval"`` or ``"analyst"``) and `approval_id`
    name when they are given. A resolution can land between the pass's last check and the moment its manual task becomes active, and
    `taskComplete` then answers that nothing is waiting: it is tried up to `attempts` times, `pause_seconds` apart, and stops at the
    first completion. Each attempt is one command. Never raises; returns ``{"tried": True, "completed", "attempts"}``.

    `closed` is for the one caller that has just closed a session that was parked (the hourly sweep): the header no longer says that it
    waits, so none of the checks above is made and the wait task is completed by its tag. Every other caller leaves it False."""
    import time

    try:
        if not closed:
            record, _state, _ok = guardian_loopstate_read_record(incident_id)
            held = record if isinstance(record, dict) else {}
            waiting = held.get("waiting") if isinstance(held.get("waiting"), dict) else None
            if held.get("driver") != "loop" or held.get("status") != "running" or not waiting:
                return {"tried": False, "reason": "the session is not a running one that waits on the loop driver"}
            if kind and waiting.get("kind") != kind:
                return {"tried": False, "reason": "the session waits for {}, not for {}".format(waiting.get("kind"), kind)}
            if approval_id and waiting.get("approval_id") != approval_id:
                return {"tried": False, "reason": "the session waits for another approval"}
        try:
            current = str((demisto.incident() or {}).get("id") or "")
        except Exception:
            current = ""
        command_args = {"id": GUARDIAN_WAIT_TAG}
        if str(incident_id) != current:
            command_args["incidentId"] = str(incident_id)
        done = 0
        for number in range(max(int(attempts), 1)):
            if number:
                time.sleep(pause_seconds)
            done += 1
            try:
                if _guardian_wait_completed(demisto.executeCommand("taskComplete", dict(command_args))):
                    return {"tried": True, "completed": True, "attempts": done}
            except Exception as exc:  # a failed attempt is a task that was not completed
                demisto.debug("Guardian: taskComplete for incident {} failed: {}".format(incident_id, exc))
        return {"tried": True, "completed": False, "attempts": done}
    except Exception as exc:
        demisto.debug("Guardian: could not wake the session of incident {}: {}".format(incident_id, exc))
        return {"tried": False, "reason": "the wake-up failed: {}".format(str(exc)[:120])}


# --- Stored results: a tool result or a cleared part of the transcript, kept whole for the model to read -----------------
#: A tool result larger than the inline limit, and every part of the transcript a clearing removes, is posted whole as a
#: War Room file with this tag and registered in the session's `evidence_index` under an id (`E1`, `E2`, ... for results,
#: `H1`, ... for cleared history). The model reads any part of it with GuardianEvidenceRead, which reads only such files.
GUARDIAN_EVIDENCE_TAG = "guardian-evidence"
GUARDIAN_EVIDENCE_READER = "GuardianEvidenceRead"
GUARDIAN_EVIDENCE_FILE_PATTERN_STR = r"^guardian-evidence-[A-Za-z0-9.:_-]+\.json$"
GUARDIAN_EVIDENCE_SHAPE_MAX_CHARS = 400
GUARDIAN_EVIDENCE_ARGS_MAX_CHARS = 160


def guardian_evidence_file_ok(name):
    """Whether ``name`` is the name of a file Guardian stores (and so one GuardianEvidenceRead may read). The whole name must
    match: `$` alone would also accept a name that ends in a newline."""
    return isinstance(name, str) and bool(re.fullmatch(GUARDIAN_EVIDENCE_FILE_PATTERN_STR, name))


def guardian_evidence_text(payload):
    """The text a stored payload is kept as: a string as it is, anything else as indented JSON (one value per line, so the
    lines of the file can be searched and read in ranges)."""
    if isinstance(payload, str):
        return payload
    try:
        return json.dumps(payload, indent=2, default=str)
    except Exception:
        return str(payload)


def guardian_evidence_shape(payload, text=None):
    """A short description of a stored payload: for JSON, the paths that hold a list of objects with their number of rows and
    the field names of the first rows (``$`` is the top level, ``a.b`` a key path); for text, its lines. Pure."""
    text = guardian_evidence_text(payload) if text is None else text
    lines = text.count("\n") + 1
    if isinstance(payload, str):
        return "text, {} line(s)".format(lines)
    found = []

    def walk(value, path, depth):
        if len(found) >= 6 or depth > 4:
            return
        if isinstance(value, list):
            rows = [item for item in value[:50] if isinstance(item, dict)]
            if rows:
                fields = []
                for row in rows[:3]:
                    fields.extend(str(key) for key in row if str(key) not in fields)
                found.append("{}: {} rows ({})".format(path or "$", len(value), ", ".join(fields[:12])))
            return
        if isinstance(value, dict):
            for key, inner in value.items():
                walk(inner, "{}.{}".format(path, key) if path else str(key), depth + 1)

    walk(payload, "", 0)
    kind = "JSON list" if isinstance(payload, list) else "JSON object" if isinstance(payload, dict) else "JSON value"
    if not found and isinstance(payload, dict):
        found.append("keys: " + ", ".join(str(key) for key in list(payload)[:15]))
    shape = "{}, {} line(s){}".format(kind, lines, "; " + "; ".join(found) if found else "")
    return shape[:GUARDIAN_EVIDENCE_SHAPE_MAX_CHARS]


def guardian_evidence_args(arguments):
    """A tool call's arguments in short, secrets scrubbed, for the record of a stored result."""
    if isinstance(arguments, str):
        try:
            arguments = json.loads(arguments) if arguments.strip() else {}
        except ValueError:
            pass
    try:
        text = arguments if isinstance(arguments, str) else json.dumps(arguments, sort_keys=True, default=str)
    except Exception:
        text = str(arguments)
    return guardian_scrub_secrets(text or "")[:GUARDIAN_EVIDENCE_ARGS_MAX_CHARS]


def guardian_evidence_next_id(index, prefix="E"):
    """The next free id of ``prefix`` (``E`` or ``H``) in an evidence index."""
    numbers = [0]
    for record in index if isinstance(index, list) else []:
        record_id = str(record.get("id") or "") if isinstance(record, dict) else ""
        if record_id.startswith(prefix) and record_id[len(prefix):].isdigit():
            numbers.append(int(record_id[len(prefix):]))
    return "{}{}".format(prefix, max(numbers) + 1)


def guardian_evidence_post(name, text):
    """Post ``text`` as the War Room file ``name``, tagged GUARDIAN_EVIDENCE_TAG. Returns ``(file_id, error)``: the file id
    the server gave it (``""`` when it gave none) and ``None``, or ``(None, error text)`` when it could not be posted. Never
    raises."""
    try:
        entry = fileResult(name, text)
        if not isinstance(entry, dict):
            return None, "the file entry could not be made"
        entry["Tags"] = [GUARDIAN_EVIDENCE_TAG]
        # A stored result repeats indicators; an entry that holds them is otherwise auto-extracted (the server may not keep
        # this flag on a file entry; it is harmless).
        entry["IgnoreAutoExtract"] = True
        demisto.results(entry)
        return str(entry.get("FileID") or ""), None
    except Exception as exc:
        return None, str(exc)[:200]


def guardian_evidence_record(index, kind, name, file_id, text, payload, tick, tool=None, arguments=None, **extra):
    """Add the record of a stored file to ``index`` (a list, changed in place) and return it: ``{id, file, file_id, kind, tool,
    args, bytes, lines, shape, tick}`` plus ``extra`` (for example `covers` of a history file, or `origin`)."""
    record = {
        "id": guardian_evidence_next_id(index, "H" if kind == "history" else "E"),
        "file": name,
        "file_id": file_id or "",
        "kind": kind,
        "tool": tool or "",
        "args": guardian_evidence_args(arguments) if arguments is not None else "",
        "bytes": len(text.encode("utf-8", errors="replace")),
        "lines": text.count("\n") + 1,
        "shape": guardian_evidence_shape(payload, text),
        "tick": tick,
    }
    record.update({key: value for key, value in extra.items() if value is not None})
    index.append(record)
    return record


def guardian_evidence_find(index, evidence_id):
    """The record of ``evidence_id`` (``E3``, ``h2``) in an evidence index, or ``None``."""
    wanted = str(evidence_id or "").strip().upper()
    for record in index if isinstance(index, list) else []:
        if isinstance(record, dict) and str(record.get("id") or "").upper() == wanted:
            return record
    return None


def guardian_evidence_ids(index):
    """The ids of an evidence index, in the order they were stored."""
    return [str(record.get("id")) for record in index if isinstance(record, dict) and record.get("id")] \
        if isinstance(index, list) else []


def guardian_evidence_note(record, reader=True):
    """What the model is told about a stored result: its id, its size, and how to read it."""
    if not reader:
        return ("The whole result ({:,} bytes) is stored in the War Room as {} (file {}); it cannot be read from inside this "
                "session, because the reader of stored results is not offered.".format(record["bytes"], record["id"], record["file"]))
    return ("The whole result ({:,} bytes) is stored as {}. Read any part of it with {} evidence={} (mode=search to find a "
            "value, mode=rows to filter rows, mode=range or mode=tail to read lines) instead of running the tool again.".format(
                record["bytes"], record["id"], GUARDIAN_EVIDENCE_READER, record["id"]))


# --- Reading a stored result: GuardianEvidenceRead's answer on a text ------------------------------------------------
# The tool reads the text from its War Room file; a script that stored the text in this run answers from memory with the
# same code, so a specialist can read inside its dispatch what it stored there.
GUARDIAN_EVREAD_MODES = ("info", "search", "range", "tail", "rows")
GUARDIAN_EVREAD_DEFAULT_MAX_BYTES = 16000
GUARDIAN_EVREAD_MIN_MAX_BYTES = 1000
#: The largest answer when the caller passes no limit and the run's own numbers cannot be read.
GUARDIAN_EVREAD_FALLBACK_LIMIT_BYTES = 64000
GUARDIAN_EVREAD_DEFAULT_LINES = 200
GUARDIAN_EVREAD_MAX_LINES = 5000
GUARDIAN_EVREAD_DEFAULT_CONTEXT = 2
GUARDIAN_EVREAD_MAX_CONTEXT = 10
GUARDIAN_EVREAD_DEFAULT_MATCHES = 20
GUARDIAN_EVREAD_MAX_MATCHES = 200
GUARDIAN_EVREAD_DEFAULT_ROWS = 50
GUARDIAN_EVREAD_MAX_ROWS = 1000
#: A line longer than this is shown as a window of this many characters (around the match, for a search), with the byte
#: offset to read the rest with `mode=range offset=... length=...`.
GUARDIAN_EVREAD_LINE_CHARS = 2000
GUARDIAN_EVREAD_PATTERN_MAX_CHARS = 300
#: A regular-expression search stops scanning after this many seconds and says so.
GUARDIAN_EVREAD_SCAN_SECONDS = 5.0
#: A nested quantifier such as `(a+)+` can make one line take minutes to match: such a pattern is refused.
GUARDIAN_EVREAD_NESTED_QUANTIFIER_STR = r"\([^()]*[+*][^()]*\)\s*[+*{]"


class GuardianEvidenceReadError(Exception):
    """A request this script answers with an error the caller can act on."""


def guardian_evread_int(args, name, default, low, high):
    raw = args.get(name)
    if raw in (None, ""):
        return default
    try:
        value = int(str(raw).strip())
    except ValueError:
        raise GuardianEvidenceReadError("`{}` must be a whole number, got {!r}.".format(name, raw))
    return max(low, min(value, high))


def guardian_evread_limit(args):
    """The largest answer allowed: the `limit_bytes` the reasoning script passes (half of what one result may take in the
    turn), else half of the run's inline limit, else GUARDIAN_EVREAD_FALLBACK_LIMIT_BYTES."""
    limit = guardian_evread_int(args, "limit_bytes", 0, 0, 10 ** 9)
    if not limit:
        try:
            params, _source = guardian_run_model_params()
            limit = (_guardian_positive_int(((params or {}).get("limits") or {}).get("evidence_truncate_bytes")) or 0) // 2
        except Exception:
            limit = 0
    return max(limit or GUARDIAN_EVREAD_FALLBACK_LIMIT_BYTES, GUARDIAN_EVREAD_MIN_MAX_BYTES)


def guardian_evread_json(text):
    try:
        return json.loads(text)
    except ValueError:
        return None


def guardian_evread_offsets(lines):
    """The byte offset at which each line starts."""
    offsets, position = [], 0
    for line in lines:
        offsets.append(position)
        position += len(line.encode("utf-8", errors="replace")) + 1
    return offsets


def guardian_evread_window(line, number, offset, center=None):
    """A line as shown: whole when short, else a window of GUARDIAN_EVREAD_LINE_CHARS characters (around ``center``, a character
    position) with where the rest is."""
    if len(line) <= GUARDIAN_EVREAD_LINE_CHARS:
        return line
    start = 0 if center is None else max(0, min(center - GUARDIAN_EVREAD_LINE_CHARS // 2, len(line) - GUARDIAN_EVREAD_LINE_CHARS))
    end = start + GUARDIAN_EVREAD_LINE_CHARS
    byte_start = offset + len(line[:start].encode("utf-8", errors="replace"))
    return "{}{}{} [line {} is {:,} characters; this shows characters {:,} to {:,}; read more with mode=range offset={} length=N]".format(
        "..." if start else "", line[start:end], "..." if end < len(line) else "", number, len(line), start + 1, min(end, len(line)),
        byte_start)


def guardian_evread_size(value):
    return len(json.dumps(value, default=str).encode("utf-8", errors="replace"))


def guardian_evread_next(evidence, mode, **args):
    return " ".join(["evidence={}".format(evidence), "mode={}".format(mode)] + ["{}={}".format(k, v) for k, v in args.items()])


def guardian_evread_info(evidence, name, text, payload, limit):
    lines = text.split("\n")
    answer = {
        "evidence": evidence, "file": name, "bytes": len(text.encode("utf-8", errors="replace")), "lines": len(lines),
        "json": payload is not None, "shape": guardian_evidence_shape(payload if payload is not None else text, text),
        "how": "mode=search pattern=<text> finds a value; mode=range start_line=<n> line_count=<n> reads lines (offset=<byte> "
               "length=<n> reads bytes); mode=tail line_count=<n> reads the end",
    }
    paths = guardian_evread_row_paths(payload)
    if paths:
        answer["row_lists"] = [{"path": path, "rows": len(rows)} for path, rows in paths]
        answer["how"] += "; mode=rows path=<path> fields=<a,b> where=<field=value,field~text> filters rows"
    return answer


def guardian_evread_range(evidence, text, args, limit, tail=False):
    if not tail and args.get("offset") not in (None, ""):
        total = len(text.encode("utf-8", errors="replace"))
        offset = guardian_evread_int(args, "offset", 0, 0, total)
        length = guardian_evread_int(args, "length", limit - 600, 1, max(limit - 600, 1))
        chunk = text.encode("utf-8", errors="replace")[offset:offset + length].decode("utf-8", errors="replace")
        answer = {"evidence": evidence, "mode": "range", "bytes": "{:,} to {:,} of {:,}".format(offset, offset + len(chunk.encode("utf-8")), total),
                  "text": chunk}
        if offset + length < total:
            answer["next"] = guardian_evread_next(evidence, "range", offset=offset + length, length=length)
        return answer
    lines = text.split("\n")
    count = guardian_evread_int(args, "line_count", GUARDIAN_EVREAD_DEFAULT_LINES, 1, GUARDIAN_EVREAD_MAX_LINES)
    if tail:
        first = max(len(lines) - count + 1, 1)
    else:
        first = guardian_evread_int(args, "start_line", 1, 1, max(len(lines), 1))
    offsets = guardian_evread_offsets(lines)
    shown, used = [], 600
    number = first
    while number <= len(lines) and number < first + count:
        line = guardian_evread_window(lines[number - 1], number, offsets[number - 1])
        cost = len(line.encode("utf-8", errors="replace")) + 12
        if shown and used + cost > limit:
            break
        shown.append("{}: {}".format(number, line))
        used += cost
        number += 1
    answer = {"evidence": evidence, "mode": "tail" if tail else "range",
              "lines": "{} to {} of {}".format(first, number - 1, len(lines)), "text": "\n".join(shown)}
    if number <= len(lines):
        answer["next"] = guardian_evread_next(evidence, "range", start_line=number, line_count=count)
    return answer


def guardian_evread_matcher(args):
    pattern = str(args.get("pattern") or "")
    if not pattern:
        raise GuardianEvidenceReadError("`pattern` is required for mode=search.")
    if len(pattern) > GUARDIAN_EVREAD_PATTERN_MAX_CHARS:
        raise GuardianEvidenceReadError("`pattern` is longer than {} characters.".format(GUARDIAN_EVREAD_PATTERN_MAX_CHARS))
    if not argToBoolean(args.get("regex") or "false"):
        needle = pattern.lower()
        return lambda line: line.lower().find(needle)
    if re.search(GUARDIAN_EVREAD_NESTED_QUANTIFIER_STR, pattern):
        raise GuardianEvidenceReadError("The regular expression nests a repeat inside a repeat (for example `(a+)+`), which can "
                                        "take minutes on one line; write it without the nesting.")
    try:
        compiled = re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        raise GuardianEvidenceReadError("The regular expression does not compile: {}".format(exc))

    def find(line):
        found = compiled.search(line)
        return found.start() if found else -1

    return find


def guardian_evread_search(evidence, text, args, limit):
    find = guardian_evread_matcher(args)
    context = guardian_evread_int(args, "context_lines", GUARDIAN_EVREAD_DEFAULT_CONTEXT, 0, GUARDIAN_EVREAD_MAX_CONTEXT)
    wanted = guardian_evread_int(args, "max_matches", GUARDIAN_EVREAD_DEFAULT_MATCHES, 1, GUARDIAN_EVREAD_MAX_MATCHES)
    start = guardian_evread_int(args, "start_match", 1, 1, 10 ** 9)
    lines = text.split("\n")
    offsets = guardian_evread_offsets(lines)
    import time  # defensive local import, as in guardian_wait_complete

    began = time.time()
    hits, stopped = [], None
    for index, line in enumerate(lines):
        if time.time() - began > GUARDIAN_EVREAD_SCAN_SECONDS:
            stopped = index + 1
            break
        position = find(line)
        if position >= 0:
            hits.append((index, position))
    shown, used, last = [], 600, start - 1
    for number, (index, position) in enumerate(hits[start - 1:start - 1 + wanted], start):
        block = []
        for near in range(max(index - context, 0), min(index + context + 1, len(lines))):
            mark = ">" if near == index else " "
            block.append("{}{}: {}".format(mark, near + 1, guardian_evread_window(
                lines[near], near + 1, offsets[near], position if near == index else None)))
        entry = {"match": number, "line": index + 1, "text": "\n".join(block)}
        cost = guardian_evread_size(entry)
        if shown and used + cost > limit:
            break
        shown.append(entry)
        used += cost
        last = number
    answer = {"evidence": evidence, "mode": "search", "matches": "{} to {} of {}".format(start if shown else 0, last, len(hits)),
              "found": shown}
    if stopped:
        answer["note"] = "The scan stopped at line {} of {} after {:.0f} seconds; a plain-text pattern is faster.".format(
            stopped, len(lines), GUARDIAN_EVREAD_SCAN_SECONDS)
    if last < len(hits):
        extra = {"pattern": args.get("pattern")}
        if argToBoolean(args.get("regex") or "false"):
            extra["regex"] = "true"
        answer["next"] = guardian_evread_next(evidence, "search", start_match=last + 1, max_matches=wanted, **extra)
    return answer


def guardian_evread_row_paths(payload):
    """``[(path, rows)]``: every list of objects in a JSON payload (`$` is the top level, `a.b` a key path)."""
    found = []

    def walk(value, path, depth):
        if depth > 5:
            return
        if isinstance(value, list):
            if value and any(isinstance(item, dict) for item in value[:50]):
                found.append((path or "$", value))
            return
        if isinstance(value, dict):
            for key, inner in value.items():
                walk(inner, "{}.{}".format(path, key) if path else str(key), depth + 1)

    if payload is not None:
        walk(payload, "", 0)
    return found


def guardian_evread_field(row, field):
    value = row
    for part in field.split("."):
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def guardian_evread_conditions(raw):
    conditions = []
    for part in [p.strip() for p in str(raw or "").split(",") if p.strip()]:
        for operator in ("~", "="):
            if operator in part:
                field, value = part.split(operator, 1)
                conditions.append((field.strip(), operator, value.strip().lower()))
                break
        else:
            raise GuardianEvidenceReadError("`where` takes conditions joined by commas, `field=value` or `field~text`; got {!r}.".format(part))
    return conditions


def guardian_evread_holds(row, conditions):
    for field, operator, value in conditions:
        found = guardian_evread_field(row, field)
        text = found if isinstance(found, str) else json.dumps(found, default=str) if found is not None else ""
        text = text.lower()
        if (operator == "=" and text != value) or (operator == "~" and value not in text):
            return False
    return True


def guardian_evread_rows(evidence, payload, args, limit):
    paths = guardian_evread_row_paths(payload)
    if not paths:
        raise GuardianEvidenceReadError("{} holds no list of objects; use mode=search or mode=range.".format(evidence))
    path = str(args.get("path") or "").strip()
    chosen = [rows for found, rows in paths if found == (path or "$")] if path else ([paths[0][1]] if len(paths) == 1 else [])
    if not chosen:
        raise GuardianEvidenceReadError("{} `path` names the list to read; the lists are: {}.".format(
            "Unknown" if path else "Several lists:", ", ".join("{} ({} rows)".format(p, len(r)) for p, r in paths)))
    rows = chosen[0]
    conditions = guardian_evread_conditions(args.get("where"))
    fields = [f.strip() for f in (argToList(args.get("fields")) or []) if str(f).strip()]
    start = guardian_evread_int(args, "start_row", 1, 1, 10 ** 9)
    count = guardian_evread_int(args, "row_count", GUARDIAN_EVREAD_DEFAULT_ROWS, 1, GUARDIAN_EVREAD_MAX_ROWS)
    matching = [(number, row) for number, row in enumerate(rows, 1) if isinstance(row, dict) and guardian_evread_holds(row, conditions)]
    shown, used, last = [], 600, start - 1
    for position, (number, row) in enumerate(matching[start - 1:start - 1 + count], start):
        kept = {"row": number}
        kept.update({field: guardian_evread_field(row, field) for field in fields} if fields else row)
        cost = guardian_evread_size(kept) + 2
        if shown and used + cost > limit:
            break
        shown.append(kept)
        used += cost
        last = position
    answer = {"evidence": evidence, "mode": "rows", "path": path or [p for p, r in paths if r is rows][0],
              "rows": "{} to {} of {} matching ({} rows in all)".format(start if shown else 0, last, len(matching), len(rows)),
              "found": shown}
    if last < len(matching):
        extra = {key: args.get(key) for key in ("path", "fields", "where") if args.get(key) not in (None, "")}
        answer["next"] = guardian_evread_next(evidence, "rows", start_row=last + 1, row_count=count, **extra)
    return answer


def guardian_evread_fit(answer, limit):
    """Make sure an answer is within ``limit`` bytes: the text, then the list of results, is cut until it fits."""
    while guardian_evread_size(answer) > limit:
        if isinstance(answer.get("found"), list) and len(answer["found"]) > 1:
            answer["found"] = answer["found"][:-1]
            answer["note"] = "The answer was cut to fit {:,} bytes; ask for fewer at a time.".format(limit)
        elif isinstance(answer.get("text"), str) and answer["text"]:
            answer["text"] = answer["text"][:max(len(answer["text"]) - max(guardian_evread_size(answer) - limit, 200), 0)]
            answer["note"] = "The answer was cut to fit {:,} bytes; ask for a smaller part.".format(limit)
        else:
            break
    return answer


def guardian_evidence_answer(args, evidence, name, text):
    """The answer of GuardianEvidenceRead for one stored text: the same code whether the text was read from its War Room file
    (the tool) or is held in memory by the script that stored it in this run, so both give the same bytes. Raises
    GuardianEvidenceReadError for a request it cannot answer."""
    mode = str(args.get("mode") or "info").strip().lower()
    if mode not in GUARDIAN_EVREAD_MODES:
        raise GuardianEvidenceReadError("`mode` must be one of {}.".format(", ".join(GUARDIAN_EVREAD_MODES)))
    ceiling = guardian_evread_limit(args)
    limit = guardian_evread_int(args, "max_bytes", min(GUARDIAN_EVREAD_DEFAULT_MAX_BYTES, ceiling), GUARDIAN_EVREAD_MIN_MAX_BYTES,
                                ceiling)
    payload = guardian_evread_json(text) if mode in ("info", "rows") else None
    if mode == "info":
        answer = guardian_evread_info(evidence, name, text, payload, limit)
    elif mode == "search":
        answer = guardian_evread_search(evidence, text, args, limit)
    elif mode == "rows":
        if payload is None:
            raise GuardianEvidenceReadError("{} is not JSON, so it has no rows; use mode=search or mode=range.".format(evidence))
        answer = guardian_evread_rows(evidence, payload, args, limit)
    else:
        answer = guardian_evread_range(evidence, text, args, limit, tail=mode == "tail")
    return guardian_evread_fit(answer, limit)


#: The one tool whose stored-result files are passed on to the War Room: the sub-agent dispatch posts the results its
#: specialist could not see whole, and a script's entries come back to the script that ran it, not to the War Room.
GUARDIAN_EVIDENCE_SUBAGENT_TOOL = "GuardianSubagentDispatch"


def guardian_evidence_stored_records(value):
    """The `stored` records of a sub-agent dispatch's answer: ``value`` is that answer (a dict), or a list of entry contents
    that holds it. ``[]`` when there are none."""
    if isinstance(value, list):
        value = next((item for item in reversed(value) if isinstance(item, dict) and isinstance(item.get("stored"), list)), None)
    records = value.get("stored") if isinstance(value, dict) else None
    return [record for record in records if isinstance(record, dict)] if isinstance(records, list) else []


def guardian_evidence_named_entries(entries, records):
    """``(named, others)``: the file entries that a stored record names by file name AND file id, and every other entry,
    unchanged and in order."""
    wanted = {(str(record.get("file") or ""), str(record.get("file_id") or "")) for record in records
              if guardian_evidence_file_ok(record.get("file"))}
    named, others = [], []
    for entry in entries or []:
        key = (str(entry.get("File") or ""), str(entry.get("FileID") or "")) if isinstance(entry, dict) else None
        (named if key in wanted else others).append(entry)
    return named, others


def guardian_evidence_flush_history(state):
    """Write a session's history buffer (`history_buffer`: the messages its clearings removed, held under one history id) out as
    that id's War Room file, and register the file. The buffer is kept when the post fails, so a later write can try again.
    Returns the text written, or ``None``. Called by the reasoning loop at a threshold, at a wait and when it ends a session
    (its kill-switch and JobGuard exits included), and by GuardianStop, which runs in the session's own incident. Never called
    from another incident (a Job's, for example): the file would land there, so a session closed from elsewhere keeps its
    buffer in its state, where a read is answered from it."""
    buffer = state.get("history_buffer") if isinstance(state, dict) else None
    if not isinstance(buffer, dict):
        return None
    record = guardian_evidence_find(state.get("evidence_index"), buffer.get("id"))
    messages = buffer.get("messages") or []
    if record is None or not messages:
        state.pop("history_buffer", None)
        return None
    text = guardian_evidence_text(list(messages))
    file_id, error = guardian_evidence_post(record["file"], text)
    if error is not None:
        demisto.error("Guardian: failed to write the history {}: {}".format(record["file"], error))
        state["history_failures"] = int(state.get("history_failures") or 0) + 1
        return None
    record.update(file_id=file_id, bytes=len(text.encode("utf-8", errors="replace")), lines=text.count("\n") + 1,
                  shape=guardian_evidence_shape(list(messages), text))
    record.pop("pending", None)
    state.pop("history_buffer", None)
    return text


# --- GuardianToolBridge's gates, shared ---------------------------------------------------------------------------------
# The checks GuardianToolBridge runs before it executes a call (its Steps 1 to 4). They live here so that a GuardianEvidenceRead
# call answered without the bridge (from what the reasoning loop or a sub-agent dispatch stored in this run) is allowed by the same
# code, in the same order: see guardian_bridge_reader_allowed below. The bridge itself calls them unchanged.

#: The runtime-mutable kill-switch List (createList-bootstrapped by
#: GuardianBootstrap, never pack-seeded, so it stays writable). Shape:
#: `{"enabled": bool}`.
GUARDIAN_KILL_SWITCH_LIST_NAME = "guardian_kill_switch"

#: The pack-seeded, read-only anti-self-escape denylist. Shape:
#: `{"_comment", "protected_lists": [...], "denied": [...]}`.
GUARDIAN_DENYLIST_LIST_NAME = "guardian_tool_denylist"

#: The pack-seeded, read-only approval-gate policy. Shape: a flat
#: `{command_name: tier}` map (plus a few `_comment*`/`_note*` metadata keys
#: that never collide with a real command name).
GUARDIAN_POLICY_LIST_NAME = "guardian_policy"

#: The pack-seeded baseline remains available only until the first Guardian
#: bootstrap / SOC Agent refresh creates the editable runtime selection.
#: Runtime List read failures are fail-closed; only a definitive not-found
#: response falls back to the pack List.
GUARDIAN_STATIC_ALLOWLIST_LIST_NAME = "guardian_tool_allowlist"
GUARDIAN_RUNTIME_ALLOWLIST_LIST_NAME = "guardian_tool_allowlist_runtime"
GUARDIAN_ALLOWLIST_LIST_NAME = GUARDIAN_STATIC_ALLOWLIST_LIST_NAME  # legacy/test compatibility
GUARDIAN_LIST_NOT_FOUND_HINT = "item not found"

# These runtime Lists are operator/control-plane state even though XSOAR must
# create them at runtime to keep them editable. Merge them into the pack
# denylist's protected-list set in code so an agent can never use generic
# setList/addToList/createList/deleteList to widen its own callable surface or
# forge the discovery view. The dedicated SOC Agent refresh automation writes
# them directly, outside the LLM bridge.
GUARDIAN_RUNTIME_PROTECTED_LISTS = frozenset(
    ("guardian_tool_allowlist_runtime", "guardian_tool_available")
)

#: The one name the default-deny gate allows when the allowlist in force does not name it: GuardianEvidenceRead, the reader of
#: stored results. It is safe because it opens nothing new: it reads only files this incident's Guardian sessions stored, which
#: are the redacted results of calls the allowlist had already let through (and history of the same session). Everything
#: else still applies to it, in the same order: the kill switch, the denylist (an operator who denies it gets it denied), the
#: operator-only set, an unreadable allowlist, the policy tiers, and the audit row. No other name may be added here.
GUARDIAN_BRIDGE_ALWAYS_ALLOWED = frozenset({"GuardianEvidenceRead"})

# Keep this exact operator-control boundary in code as well as the editable
# Lists. It is intentionally duplicated in GuardianToolCatalogBuilder so a
# user-selected runtime command is neither shown to the model nor callable
# through a forged/off-catalogue tool call.
GUARDIAN_OPERATOR_ONLY_COMMANDS = frozenset(
    (
        "guardian-approve",
        "guardian-deny",
        "guardian-killswitch",
        "guardian-stop",
        "guardian-approvals",
        "guardian-ledger",
        "guardian-trace",
        "guardian-wake",
        "guardian-tools",
        "guardian-model",
        "guardian-cost",
        "guardian-help",
        "guardian-compact",
        "guardian-plan",
        "guardian-probe-model",
        "GuardianBootstrap",
        "GuardianAuditWrite",
        "GuardianContentBackup",
        "GuardianCostLedger",
        "GuardianEval",
        "GuardianHousekeeping",
        "GuardianIntakeHygiene",
        "GuardianJobGuard",
        "GuardianSeedContent",
        "GuardianSimulateIncidents",
        "GuardianToolCatalogBuilder",
        "GuardianToolBridge",
        "GuardianToolRegistryRefresh",
        "GuardianReasoningTick",
        # Incident-layout action buttons (operator clicks, never a model tool call).
        "GuardianButtonApprove",
        "GuardianButtonApproveCredential",
        "GuardianButtonDeny",
        "GuardianButtonReply",
        "GuardianButtonCompact",
        "GuardianButtonPause",
        "GuardianButtonResume",
    )
)

#: The pack-seeded, read-only runtime settings List -- this bridge reads an optional explicit
#: `evidence_truncate_bytes` / `evidence_head_tail_bytes` from it (through the shared limit derivation).
GUARDIAN_SETTINGS_LIST_NAME = "guardian_settings"

#: The pack-seeded, read-only pre-approved-containment allow-map -- see the
#: module docstring's "PRE-APPROVED AUTONOMOUS CONTAINMENT" section. Shape:
#: `{"_comment", "classes": [{"command", "arg_constraints", "description"},
#: ...]}`. Never mutated at runtime (pack-seeded config Lists are read-only by
#: construction).
GUARDIAN_PREAPPROVED_LIST_NAME = "guardian_preapproved"

#: `CustomFields` cliName for the incident field that selects manual vs.
#: bypass autonomy mode (`IncidentFields/incidentfield-guardianapprovalmode.
#: json`). This bridge reads it in `guardian_bridge_get_approval_mode`;
#: GuardianPromptBuilder reads the same field.
GUARDIAN_APPROVAL_MODE_FIELD = "guardianapprovalmode"
GUARDIAN_APPROVAL_MODE_VALUES = ("manual", "bypass")
GUARDIAN_APPROVAL_MODE_DEFAULT = "manual"

#: The only tiers `guardian_policy` may map a command to. Anything else is a
#: data-quality problem in the policy List itself and is treated as
#: fail-closed deny, never guessed at.
GUARDIAN_POLICY_VALID_TIERS = ("allow", "require_approval", "deny")

#: Commands whose primary target is named by a `listName` argument -- the
#: generic `protected_lists` cross-check (see module docstring's
#: "SELF-ESCAPE PREVENTION" section) applies to these four; other commands
#: aren't list-mutating and have no `listName` argument to check.
#: `createList` is explicitly included even though its name suggests pure
#: creation: XSOAR's real `createList` command CREATES-OR-OVERWRITES --
#: calling it against an EXISTING list name (e.g. `guardian_tool_denylist`)
#: silently replaces that list's content, same as `setList` would. Without
#: `createList` here, a bare `createList {listName:"guardian_tool_denylist",
#: listData:"{\"denied\":[]}"}` call would sail past the bare-name denylist
#: check (it's not `setList`/`addToList`) and the arg-level
#: `command:targetList` rules (none spelled out for `createList`), reaching
#: this `protected_lists` cross-check as the last line of defense --
#: overwriting the fail-closed denylist with valid-but-empty content would
#: disarm this entire security boundary in one call if this cross-check
#: didn't also cover `createList`/`deleteList`. `guardian_policy` also tiers
#: both `require_approval` as a second, independent layer, and the
#: default-deny allowlist gate (see the module docstring's "DEFAULT-DENY
#: ALLOWLIST ENFORCEMENT" section) denies any command that is neither
#: allowlisted nor policy-classified. `deleteList` is included for the same
#: reason from the other direction: deleting a protected list out from under
#: the bridge is just as much a self-escape as overwriting it.
GUARDIAN_LIST_MUTATING_COMMANDS = ("setList", "addToList", "createList", "deleteList")

#: Risk-tier ceremony: commands whose real-world blast radius is
#: destructive/hard-to-reverse get a louder War Room card. This is
#: purely a PRESENTATION classification -- whether a command needs approval
#: AT ALL is still decided exclusively by `guardian_policy`'s tier; a command
#: absent from this set (and not credential-flavored, see
#: `GUARDIAN_RISK_TIER_CREDENTIAL_SUBSTRINGS` below) defaults to the least-
#: alarming "soft" tier, which is safe precisely because it never affects
#: whether/how the gate itself is enforced, only how the ask is worded.
GUARDIAN_RISK_TIER_DESTRUCTIVE_COMMANDS = frozenset(
    (
        "closeInvestigation",
        "deleteList",
        "GuardianJobsDelete",
        "xdr-isolate-endpoint",
        "xdr-endpoint-isolate",
        "xdr-unisolate-endpoint",
        "xdr-blocklist-files",
        "xdr-file-quarantine",
        "xdr-quarantine-files",
        "xdr-endpoint-scan-execute",
        "xdr-run-script",
        "xdr-kill-process-script-execute",
        "xdr-file-delete-script-execute",
        "xdr-delete-endpoints",
        "xdr-set-user-role",
        "ews-delete-items",
        "ews-move-item",
        "ews-mark-item-as-junk",
    )
)

#: Substrings (case-insensitive) of a command NAME that mark it credential-
#: class regardless of whether it's individually enumerated -- like
#: `GUARDIAN_SENSITIVE_KEY_SUBSTRINGS`, it errs toward over-classification
#: (silent under-classification is the worse failure mode). Every
#: credential-touching command in the catalogue (`GuardianApiKeysCreate`/
#: `Rotate`/`Revoke`, `createAPIKey`, ...) is outright denylisted (see
#: `guardian_tool_denylist`), never merely `require_approval`-tiered, so this
#: classification covers a future `guardian_policy` entry that DOES
#: `require_approval` something credential-shaped: it gets the typed-CONFIRM
#: ceremony automatically. See :func:`guardian_bridge_risk_tier` for the
#: other reachable path: `GuardianSkillsCRUD` reuses this same tier -- by
#: ARGUMENT, not name -- for its `op=delete`.
GUARDIAN_RISK_TIER_CREDENTIAL_SUBSTRINGS = ("apikey", "api_key", "credential", "secret")

#: Commands whose arguments carry a Splunk SPL query that Splunk runs as-is.
#: `splunk-search` is on the curated read-only allowlist, but SPL itself is
#: not read-only -- so for these commands (and only these) the risk tier also
#: looks at argument VALUES, see :func:`guardian_bridge_spl_write_commands`.
GUARDIAN_SPL_QUERY_COMMANDS = frozenset(("splunk-search", "splunk-job-create"))

#: SPL commands that write events, lookups, models or summaries, send mail or
#: alert actions (`sendalert` also creates ES notables/risk events), delete
#: events, or run a search/script/SQL statement this bridge cannot see
#: (`map`, `savedsearch`, `script`/`run`, `dbxquery`). Any of them in a
#: Splunk query promotes the call to the "destructive" tier, which holds it
#: for human approval in every mode (see `guardian_tool_bridge_run`).
#: Deliberately over-inclusive: a false positive costs one approval, a miss
#: lets the agent change Splunk unattended. Not a complete boundary -- a
#: macro (backtick) expands server-side where this scan cannot follow, and
#: apps add their own custom commands -- so the Splunk account behind the
#: SplunkPy instance must itself be read-only (see OPERATOR_RUNBOOK.md).
GUARDIAN_SPL_WRITE_COMMANDS = frozenset(
    (
        "collect",
        "summaryindex",
        "tscollect",
        "mcollect",
        "meventcollect",
        "outputlookup",
        "outputcsv",
        "outputtext",
        "delete",
        "sendemail",
        "sendalert",
        "fit",
        "map",
        "savedsearch",
        "script",
        "run",
        "dbxquery",
        "dbxoutput",
    )
)

#: An SPL command name is the first word of a query or the first word after a
#: pipe or a subsearch's opening bracket. Case-insensitive, like SPL itself.
#: Quoted strings are NOT stripped: a pipe inside quotes over-matches (safe
#: direction), and it keeps `map search="... | outputlookup ..."` visible.
_GUARDIAN_SPL_COMMAND_PATTERN_STR = r"(?:^|[|\[])\s*([A-Za-z_]\w*)"

#: `GuardianSkillsCRUD` is an agent self-modification surface (the agent
#: editing its own skill instructions) whose `delete` op is destructive
#: (a skill's live List is removed, though soft-deleted/restorable), so it
#: gets the stronger typed-CONFIRM ceremony. Risk
#: tier is otherwise classified purely by COMMAND NAME (see
#: `guardian_bridge_risk_tier`), which cannot distinguish `op=delete` from
#: `op=create`/`update`/`toggle` within the SAME command -- so this ONE
#: command+arg pair is special-cased to the `"credential"` tier (the only
#: typed-CONFIRM lane this codebase has) rather than inventing a second
#: ceremony. The resulting War Room note's "CREDENTIAL-CLASS ACTION" heading
#: is a known, accepted cosmetic mismatch for a skill-delete -- the human
#: approver still sees the full tool name, args, and risk tier line, so the
#: request is never misleading about WHAT is being asked for.
GUARDIAN_RISK_TIER_TYPED_CONFIRM_COMMAND = "GuardianSkillsCRUD"
GUARDIAN_RISK_TIER_TYPED_CONFIRM_OP_VALUE = "delete"


def guardian_bridge_spl_write_commands(tool_name, parsed_args):
    """Return the write-capable SPL commands in a Splunk query call.

    Scans every top-level string argument of a :data:`GUARDIAN_SPL_QUERY_COMMANDS`
    call (not only ``query``, so a renamed argument can't slip past) for a
    command in :data:`GUARDIAN_SPL_WRITE_COMMANDS`, including inside
    subsearches. The values are matched, never logged.

    :return: The matched command names, lower-cased and sorted; ``[]`` for any
        other command or a query with no write-capable command.
    :rtype: ``list`` of ``str``
    """
    if tool_name not in GUARDIAN_SPL_QUERY_COMMANDS or not isinstance(parsed_args, dict):
        return []
    found = set()
    for value in parsed_args.values():
        if isinstance(value, str):
            found.update(name.lower() for name in re.findall(_GUARDIAN_SPL_COMMAND_PATTERN_STR, value))
    return sorted(found & GUARDIAN_SPL_WRITE_COMMANDS)


def guardian_bridge_risk_tier(tool_name, parsed_args=None):
    """Classify `tool_name` and argument *names* into a risk tier.

    A command's name is not the whole security boundary: a nominally read-only
    command carrying an API key, password, bearer token, or similar credential
    can disclose a secret or make an otherwise harmless-looking request
    privileged. The classifier therefore inspects only top-level argument
    names using the same sensitive-key vocabulary as redaction; it never reads
    or logs the argument values while making this decision.

    The one exception is a Splunk query command: SPL can write, send and
    delete, so a query containing a write-capable command is "destructive"
    even though `splunk-search` itself is allowlisted as read-only -- see
    :func:`guardian_bridge_spl_write_commands`.

    KNOWN LIMITATION: a secret nested one level down (``{"lookup":
    {"api_key": ...}}``) or under a key that avoids every substring in
    ``GUARDIAN_SENSITIVE_KEY_SUBSTRINGS`` (e.g. ``"cred"``, which doesn't
    contain "credential") is invisible to this check -- the same miss that
    ``guardian_redact`` accepts (silent under-classification over over-eager
    masking of legitimate fields). Beyond being unmasked in a log, such a call
    is also not promoted to the credential tier. Deepening the scan
    (recursing into nested values, widening the vocabulary) is a real design
    trade-off against false positives and cost.

    :param tool_name: The command name (already `.strip()`-ped by the
        caller).
    :type tool_name: ``str``
    :param parsed_args: The parsed tool-call arguments, if any. Sensitive
        top-level key names promote the call to ``credential``; the existing
        ``GuardianSkillsCRUD op=delete`` rule remains a separate typed-
        operation rule.
    :type parsed_args: ``dict`` or ``None``
    :return: ``"credential"``, ``"destructive"``, or ``"soft"``.
    :rtype: ``str``
    """
    lowered = (tool_name or "").lower()
    if any(sub in lowered for sub in GUARDIAN_RISK_TIER_CREDENTIAL_SUBSTRINGS):
        return "credential"
    sensitive_key_names = tuple(s.lower() for s in GUARDIAN_SENSITIVE_KEY_SUBSTRINGS)
    if isinstance(parsed_args, dict) and any(
        _guardian_is_sensitive_key(key, sensitive_key_names) for key in parsed_args
    ):
        return "credential"
    if (
        tool_name == GUARDIAN_RISK_TIER_TYPED_CONFIRM_COMMAND
        and isinstance(parsed_args, dict)
        and parsed_args.get("op") == GUARDIAN_RISK_TIER_TYPED_CONFIRM_OP_VALUE
    ):
        return "credential"
    if tool_name in GUARDIAN_RISK_TIER_DESTRUCTIVE_COMMANDS:
        return "destructive"
    if guardian_bridge_spl_write_commands(tool_name, parsed_args):
        return "destructive"
    return "soft"


def guardian_bridge_get_approval_mode():
    """Read the current incident's ``guardianapprovalmode`` CustomField,
    FRESH, on every call -- never cached across ticks or even across two calls
    within the same tick. GuardianPromptBuilder reads the same field.

    ``demisto.incident()`` returns ``{}`` in the Playground (no incident
    context there) -- expected, not an error; that (and any other
    unrecognized value) resolves to the ``"manual"`` default, which is the
    SAFER of the two values (this function never defaults to ``"bypass"``).

    :return: ``"manual"`` or ``"bypass"``.
    :rtype: ``str``
    """
    try:
        incident = demisto.incident() or {}
    except Exception:
        incident = {}
    custom_fields = incident.get("CustomFields") if isinstance(incident, dict) else None
    mode = custom_fields.get(GUARDIAN_APPROVAL_MODE_FIELD) if isinstance(custom_fields, dict) else None
    if mode not in GUARDIAN_APPROVAL_MODE_VALUES:
        return GUARDIAN_APPROVAL_MODE_DEFAULT
    return mode


def _guardian_bridge_shape_repr(value):
    """Short, safe-to-log description of an unexpected value's shape."""
    if isinstance(value, dict):
        return "dict with keys {}".format(sorted(str(k) for k in value.keys()))
    return "{} ({!r})".format(type(value).__name__, value)[:200]


def guardian_bridge_load_list_json(list_name):
    """Read + JSON-parse one Guardian config List's `data` payload via
    `guardian_execute('getList', ...)`.

    Every gate this bridge consults (`guardian_kill_switch`,
    `guardian_tool_denylist`, `guardian_policy`, `guardian_settings`) is a
    List read of this exact shape, so this is the single reducer all four
    call.

    :param list_name: The XSOAR List name.
    :type list_name: ``str``
    :return: A :func:`guardian_envelope`; ``data`` is the parsed JSON value
        (dict or list) on success.
    :rtype: ``dict``
    """
    result = guardian_execute("getList", {"listName": list_name})
    if not result["ok"]:
        return guardian_envelope(
            False,
            error="failed to read '{}': {}".format(list_name, result["error"]),
            retryable=result["retryable"],
            is_auth_error=result["is_auth_error"],
        )

    contents = None
    for entry in result["data"] or []:
        if isinstance(entry, dict) and entry.get("Contents") is not None:
            contents = entry["Contents"]

    if contents is None:
        return guardian_envelope(False, error="getList '{}' returned no Contents".format(list_name))

    if isinstance(contents, str):
        text = contents.strip()
        if not text:
            return guardian_envelope(False, error="getList '{}' returned blank Contents".format(list_name))
        try:
            parsed = json.loads(text)
        except ValueError as exc:
            return guardian_envelope(
                False,
                error="NEEDS_CONTEXT: '{}' Contents is a string but not valid JSON: {}".format(list_name, exc),
            )
    elif isinstance(contents, (dict, list)):
        parsed = contents
    else:
        return guardian_envelope(
            False,
            error="NEEDS_CONTEXT: '{}' Contents has unexpected type {}".format(
                list_name, _guardian_bridge_shape_repr(contents)
            ),
        )

    return guardian_envelope(True, data=parsed)


def guardian_bridge_check_kill_switch():
    """Step 1: read `guardian_kill_switch`. See the module docstring's
    "FAIL-OPEN VS FAIL-CLOSED" section -- this is the ONE fail-open gate in
    the whole bridge, by design, but ONLY in `manual` mode (the default).

    SECURITY-CRITICAL: when `guardian_bridge_get_approval_mode()` reports
    `"bypass"` for this incident (pre-approved autonomous containment is
    active -- see the module docstring), a degraded (unreadable/malformed) read
    instead fails CLOSED (halted). An unreadable kill switch in `bypass`
    mode could otherwise silently mask a genuine operator halt request for
    as long as the List stays unreadable, exactly while auto-execution
    keeps running with no human in the loop -- the one scenario the kill
    switch exists to guard against. The approval mode is read ONLY on this
    already-degraded path (`demisto.incident()` is never consulted on the
    common, healthy-List path below), so the clean case pays no extra cost.

    :return: ``{"halted": bool, "note": str or None}``. ``note`` is set on
        the degraded (unreadable/malformed) path, describing what happened
        (also logged via ``demisto.error``) -- ``None`` on the clean path.
    :rtype: ``dict``
    """
    load_result = guardian_bridge_load_list_json(GUARDIAN_KILL_SWITCH_LIST_NAME)
    if not load_result["ok"]:
        if guardian_bridge_get_approval_mode() == "bypass":
            note = (
                "guardian_kill_switch unreadable ({}) -- autonomous bypass mode is ACTIVE for this "
                "incident, so this degraded read fails CLOSED (halted) instead of open: an unreadable "
                "kill switch must never silently mask a halt request while pre-approved auto-execution "
                "keeps running unattended.".format(load_result["error"])
            )
            demisto.error("GuardianToolBridge: {}".format(note))
            return {"halted": True, "note": note}
        note = (
            "guardian_kill_switch unreadable ({}) -- manual mode treats an unreadable kill switch as "
            "NOT halted (a deliberate fail-OPEN for this one gate only in manual mode; the denylist "
            "and policy gates below are always fail-CLOSED, and this same gate fails CLOSED instead "
            "when the incident is in bypass mode).".format(load_result["error"])
        )
        demisto.error("GuardianToolBridge: {}".format(note))
        return {"halted": False, "note": note}

    data = load_result["data"]
    if not isinstance(data, dict):
        if guardian_bridge_get_approval_mode() == "bypass":
            note = (
                "guardian_kill_switch content has unexpected shape ({}) -- autonomous bypass mode is "
                "ACTIVE for this incident, so this fails CLOSED (halted) instead of open.".format(
                    _guardian_bridge_shape_repr(data)
                )
            )
            demisto.error("GuardianToolBridge: {}".format(note))
            return {"halted": True, "note": note}
        note = "guardian_kill_switch content has unexpected shape ({}) -- treated as NOT halted.".format(
            _guardian_bridge_shape_repr(data)
        )
        demisto.error("GuardianToolBridge: {}".format(note))
        return {"halted": False, "note": note}

    return {"halted": data.get("enabled") is True, "note": None}


def guardian_bridge_split_denylist_entries(denied):
    """Split `guardian_tool_denylist`'s `denied` array into bare command
    names (full exclusion) and `command:targetList` argument-level rules.

    The arg-level rules are returned as `(command, target)` TUPLES, for exact
    dispatch-time matching against a real call's arguments (GuardianToolCatalogBuilder
    keeps the raw `"command:target"` strings, since it only reports them).

    :param denied: The denylist's `denied` array.
    :type denied: ``list``
    :return: ``(bare_names: set, arg_rules: set of (str, str) tuples)``
    :rtype: ``tuple(set, set)``
    """
    bare_names = set()
    arg_rules = set()
    for entry in denied or []:
        if not isinstance(entry, str) or not entry:
            continue
        if ":" in entry:
            command, _, target = entry.partition(":")
            if command and target:
                arg_rules.add((command, target))
        else:
            bare_names.add(entry)
    return bare_names, arg_rules


def guardian_bridge_check_denylist(tool_name, parsed_args):
    """Step 2: the security boundary. Enforces both the bare denylist and
    the arg-level self-escape rule (see the module docstring's "SELF-ESCAPE
    PREVENTION" section for the two-part enforcement).

    Fail-closed: an unreadable/malformed `guardian_tool_denylist` denies the
    call rather than allowing it through.

    :param tool_name: The command the model wants to call.
    :type tool_name: ``str``
    :param parsed_args: The parsed tool-call arguments (used to read the
        `listName` argument for the arg-level check).
    :type parsed_args: ``dict``
    :return: A :func:`guardian_envelope`; ``ok=True`` means "not denied,
        proceed to the policy check"; ``ok=False`` means denied, with
        ``error`` explaining why.
    :rtype: ``dict``
    """
    load_result = guardian_bridge_load_list_json(GUARDIAN_DENYLIST_LIST_NAME)
    if not load_result["ok"]:
        return guardian_envelope(
            False,
            error="guardian_tool_denylist unreadable -- fail-closed deny: {}".format(load_result["error"]),
        )

    data = load_result["data"]
    if not isinstance(data, dict) or not isinstance(data.get("denied"), list):
        return guardian_envelope(
            False,
            error="NEEDS_CONTEXT: guardian_tool_denylist shape unexpected (missing/invalid 'denied' "
            "array, got {}) -- fail-closed deny.".format(_guardian_bridge_shape_repr(data)),
        )

    bare_names, arg_rules = guardian_bridge_split_denylist_entries(data["denied"])

    if tool_name in bare_names:
        return guardian_envelope(False, error="'{}' is on the bare guardian_tool_denylist".format(tool_name))

    protected_lists = data.get("protected_lists")
    protected_lists = set(protected_lists) if isinstance(protected_lists, list) else set()
    protected_lists.update(GUARDIAN_RUNTIME_PROTECTED_LISTS)
    target_list_name = parsed_args.get("listName") if isinstance(parsed_args, dict) else None
    if isinstance(target_list_name, str):
        # Whitespace-normalize ONLY -- NOT lowercased. XSOAR list names are
        # case-SENSITIVE server-side, so lowercasing here would silently
        # treat two distinct real Lists (e.g. "Guardian_Policy" vs.
        # "guardian_policy") as the same one, which could deny a legitimate
        # call against an unrelated, differently-cased list. A leading/
        # trailing space, on the other hand, has no such legitimate use --
        # XSOAR resolves the list server-side by exact name, so " guardian_
        # policy " and "guardian_policy" already name the SAME real list;
        # stripping here just closes a whitespace-padding dodge of this
        # in-memory comparison, it doesn't change what the server resolves.
        target_list_name = target_list_name.strip()

    if target_list_name:
        if (tool_name, target_list_name) in arg_rules:
            return guardian_envelope(
                False,
                error="'{}' targeting protected list '{}' is denied by denylist rule '{}:{}'".format(
                    tool_name, target_list_name, tool_name, target_list_name
                ),
            )
        if tool_name in GUARDIAN_LIST_MUTATING_COMMANDS and target_list_name in protected_lists:
            return guardian_envelope(
                False,
                error="'{}' targeting '{}' is denied -- '{}' is a protected_list in "
                "guardian_tool_denylist (self-escape prevention)".format(
                    tool_name, target_list_name, target_list_name
                ),
            )

    return guardian_envelope(True)


def guardian_bridge_validate_allowlist_payload(data, list_name):
    """Normalize an allowlist payload to its valid command-name set."""
    if isinstance(data, dict) and isinstance(data.get("commands"), list):
        commands = data["commands"]
    elif isinstance(data, list):
        commands = data
    else:
        return guardian_envelope(
            False,
            error="NEEDS_CONTEXT: {} shape unexpected (expected a dict with a 'commands' array, or a bare "
            "array, got {}) -- fail-closed deny.".format(list_name, _guardian_bridge_shape_repr(data)),
        )
    return guardian_envelope(True, data={name for name in commands if isinstance(name, str) and name})


def guardian_bridge_load_effective_allowlist():
    """Load the operator-managed allowlist, falling back only before bootstrap."""
    runtime = guardian_bridge_load_list_json(GUARDIAN_RUNTIME_ALLOWLIST_LIST_NAME)
    if runtime["ok"]:
        checked = guardian_bridge_validate_allowlist_payload(runtime["data"], GUARDIAN_RUNTIME_ALLOWLIST_LIST_NAME)
        if not checked["ok"]:
            return checked
        return guardian_envelope(True, data={"commands": checked["data"], "source": "runtime"})
    if GUARDIAN_LIST_NOT_FOUND_HINT not in (runtime["error"] or "").lower():
        return guardian_envelope(
            False,
            error="guardian_tool_allowlist_runtime unreadable -- fail-closed deny: {}".format(runtime["error"]),
            retryable=runtime["retryable"],
            is_auth_error=runtime["is_auth_error"],
        )

    baseline = guardian_bridge_load_list_json(GUARDIAN_STATIC_ALLOWLIST_LIST_NAME)
    if not baseline["ok"]:
        return guardian_envelope(
            False,
            error="guardian_tool_allowlist unreadable -- fail-closed deny: {}".format(baseline["error"]),
            retryable=baseline["retryable"],
            is_auth_error=baseline["is_auth_error"],
        )
    checked = guardian_bridge_validate_allowlist_payload(baseline["data"], GUARDIAN_STATIC_ALLOWLIST_LIST_NAME)
    if not checked["ok"]:
        return checked
    return guardian_envelope(True, data={"commands": checked["data"], "source": "baseline_fallback"})


def guardian_bridge_check_allowlist(tool_name):
    """Step 3: the default-deny permitted-set gate. See the module
    docstring's "DEFAULT-DENY ALLOWLIST ENFORCEMENT" section for the
    vulnerability this closes: without this gate, ANY command that is neither
    on the bare `guardian_tool_denylist` NOR present in `guardian_policy` would
    execute ungated -- e.g. a model-emitted, off-catalogue
    `demisto-api-post {uri, body}` call reaching XSOAR's entire REST API.

    This function only answers "is `tool_name` on the read-only curated
    allowlist?" -- the OTHER half of the permitted-set OR ("present in
    `guardian_policy`") is answered by `guardian_bridge_check_policy`'s own
    `in_policy` field; `guardian_tool_bridge_run` combines both.

    Fail-closed, the SAME way `guardian_bridge_check_denylist` is: an
    unreadable/malformed `guardian_tool_allowlist` denies the call
    OUTRIGHT (``ok=False``) -- regardless of what `guardian_policy` would
    otherwise say -- for the same "can't confirm the negative, so fail
    closed" reason as the denylist. This bridge cannot safely
    compute the permitted-command set without being able to read this
    List, and the safer failure mode is denying every call while the List
    is unreadable, not silently falling back to "policy alone decides."

    The editable runtime List wins after it is created. Before then, only a
    conclusive "item not found" response falls back to the pack baseline.
    Both sources accept either `{"commands": [...]}` or a bare array.

    :param tool_name: The command the model wants to call (already
        canonicalized -- stripped of leading/trailing whitespace -- by
        `guardian_tool_bridge_run` before this is called).
    :type tool_name: ``str``
    :return: A :func:`guardian_envelope`; ``data`` is
        ``{"on_allowlist": bool, "source": str}`` when ``ok=True``. ``ok=False`` means the
        allowlist itself could not be read/parsed -- callers MUST treat
        that as an outright deny, never as "not on allowlist, fall through
        to policy."
    :rtype: ``dict``
    """
    load_result = guardian_bridge_load_effective_allowlist()
    if not load_result["ok"]:
        return guardian_envelope(
            False, error=load_result["error"], retryable=load_result["retryable"], is_auth_error=load_result["is_auth_error"]
        )
    return guardian_envelope(
        True,
        data={
            "on_allowlist": tool_name in load_result["data"]["commands"],
            "source": load_result["data"]["source"],
        },
    )


def guardian_bridge_check_policy(tool_name):
    """Step 4: the approval-gate policy tier check.

    Fail-closed: an unreadable/malformed `guardian_policy` denies the call.
    An unrecognized (non-`GUARDIAN_POLICY_VALID_TIERS`) tier value is a
    data-quality problem in the policy List itself and is ALSO treated as
    fail-closed deny, never guessed at.

    `require_approval` is a REAL gate: see
    `guardian_tool_bridge_run`'s own handling of `policy_check["decision"]
    == "require_approval"` for the park/resolve/consume/re-dispatch flow --
    this function itself only classifies the tier, it doesn't gate.

    :param tool_name: The command the model wants to call.
    :type tool_name: ``str``
    :return: ``{"decision": "allow"|"deny"|"require_approval", "in_policy":
        bool, "error": str or None}``. ``in_policy`` is ``True`` only when
        `tool_name` is an explicit key in `guardian_policy` (i.e. a
        deliberately-classified command) -- ``False`` when `guardian_policy`
        itself was unreadable/malformed (nothing could be checked) AND when
        it was readable but simply didn't mention `tool_name`. The
        default-deny gate (`guardian_tool_bridge_run`) uses this to tell
        "known-but-untiered" apart from "never classified at all" -- the
        latter is the off-catalogue-command case, denied UNLESS the command
        is separately on `guardian_tool_allowlist`.
    :rtype: ``dict``
    """
    load_result = guardian_bridge_load_list_json(GUARDIAN_POLICY_LIST_NAME)
    if not load_result["ok"]:
        return {
            "decision": "deny",
            "in_policy": False,
            "error": "guardian_policy unreadable -- fail-closed deny: {}".format(load_result["error"]),
        }

    data = load_result["data"]
    if not isinstance(data, dict):
        return {
            "decision": "deny",
            "in_policy": False,
            "error": "NEEDS_CONTEXT: guardian_policy has unexpected shape ({}) -- fail-closed deny.".format(
                _guardian_bridge_shape_repr(data)
            ),
        }

    tier = data.get(tool_name)
    in_policy = tier is not None

    if tier is None:
        # Absent from guardian_policy entirely: this alone does not mean
        # "proceed" -- `in_policy=False` here signals
        # `guardian_tool_bridge_run`'s default-deny gate to check whether
        # `tool_name` is at least on `guardian_tool_allowlist` before
        # trusting this "allow". A command that is on NEITHER List is
        # denied by that gate before this "allow" decision is ever acted
        # on.
        return {"decision": "allow", "in_policy": False, "error": None}

    if tier == "deny":
        return {
            "decision": "deny",
            "in_policy": True,
            "error": "'{}' is tier 'deny' in guardian_policy".format(tool_name),
        }

    if tier == "require_approval":
        return {"decision": "require_approval", "in_policy": True, "error": None}

    if tier == "allow":
        return {"decision": "allow", "in_policy": True, "error": None}

    return {
        "decision": "deny",
        "in_policy": in_policy,
        "error": "NEEDS_CONTEXT: guardian_policy tier for '{}' is {!r}, not one of {} -- "
        "fail-closed deny.".format(tool_name, tier, GUARDIAN_POLICY_VALID_TIERS),
    }


def guardian_bridge_reader_allowed(parsed_args):
    """Whether GuardianToolBridge would run GuardianEvidenceRead with ``parsed_args`` outright: its Steps 1 to 4, in its order
    and through the same functions (the kill switch with its bypass-mode rule, the denylist, the operator-only set, the
    allowlist with the reader's standing, an unreadable allowlist or policy, the policy tier and the risk tier). Only then may
    a read be answered without the bridge. Every other outcome (halted, denied, needs an approval) sends the call through the
    bridge, which gives its own status and message and writes its own audit row. Never raises: an error answers False."""
    tool_name = GUARDIAN_EVIDENCE_READER
    parsed_args = parsed_args if isinstance(parsed_args, dict) else {}
    try:
        if guardian_bridge_check_kill_switch()["halted"]:
            return False
        if not guardian_bridge_check_denylist(tool_name, parsed_args)["ok"] or tool_name in GUARDIAN_OPERATOR_ONLY_COMMANDS:
            return False
        allowlist_check = guardian_bridge_check_allowlist(tool_name)
        if not allowlist_check["ok"]:
            return False
        on_allowlist = allowlist_check["data"]["on_allowlist"] or tool_name in GUARDIAN_BRIDGE_ALWAYS_ALLOWED
        policy_check = guardian_bridge_check_policy(tool_name)
        if policy_check["decision"] == "deny" or (not on_allowlist and not policy_check["in_policy"]):
            return False
        if guardian_bridge_risk_tier(tool_name, parsed_args) in ("destructive", "credential"):
            return False
        return policy_check["decision"] == "allow"
    except Exception as exc:
        demisto.debug("Guardian: the reader's gate could not be checked: {}".format(exc))
        return False


# </GUARDIAN_COMMON>
# </GUARDIAN_COMMON_INJECT>

# --- constants ---------------------------------------------------------------------------------------------------

GUARDIAN_REPORT_LIST_NAME = "guardian_prompt_report"
GUARDIAN_REPORT_SETTINGS_LIST = "guardian_settings"
GUARDIAN_REPORT_KILL_SWITCH_LIST = "guardian_kill_switch"
GUARDIAN_REPORT_ARCHIVE_LIST = "guardian_dropped_transcript_archive"
GUARDIAN_REPORT_JOB_TRIGGER_PREFIX = "job:"
GUARDIAN_REPORT_CONTEXT_KEY = "Report"
GUARDIAN_REPORT_VERSION = 1
GUARDIAN_REPORT_TRIGGER = "report_build"
GUARDIAN_REPORT_ACTION = "report_build"
GUARDIAN_REPORT_ACTOR = "report"
GUARDIAN_REPORT_DEFAULT_MAX_CALLS = 3
GUARDIAN_REPORT_GROUPS = ("core", "story", "close")
GUARDIAN_REPORT_GROUP_KEYS = {
    "core": ("headline", "entities", "edges"),
    "story": ("attack", "timeline", "tree"),
    "close": ("findings", "actions", "gaps"),
}

#: Tools whose calls are not evidence: they read procedure or the agent's own notes, or write to the case.
GUARDIAN_REPORT_SKIP_TOOLS = frozenset((
    "GuardianSkillRead", "GuardianKBSearch", "GuardianMemory", "GuardianAskAnalyst", "GuardianCaseNote",
    "GuardianPlanApprove",
))

GUARDIAN_REPORT_MAX_EVIDENCE = 200
GUARDIAN_REPORT_HEAD_MAX_CHARS = 3000
GUARDIAN_REPORT_HEAD_MIN_CHARS = 60
GUARDIAN_REPORT_ARGS_MAX_CHARS = 300
GUARDIAN_REPORT_TASK_MAX_CHARS = 1500
GUARDIAN_REPORT_REPLY_RESERVE_TOKENS = 2048
GUARDIAN_REPORT_DEFAULT_INPUT_TOKENS = 28258
GUARDIAN_REPORT_CONCLUSION_SHARE_PERCENT = 25
GUARDIAN_REPORT_CONCLUSION_FLOOR_CHARS = 2000
#: Room kept in every prompt for the entity list that the story and close groups are given.
GUARDIAN_REPORT_ENTITY_LIST_CHARS = 4000
GUARDIAN_REPORT_TOOL_LIST_MAX_CHARS = 2400
GUARDIAN_REPORT_CUT_MARK = " ...[cut]"
GUARDIAN_REPORT_REPAIR_REPLY_MAX_CHARS = 4000
GUARDIAN_REPORT_ERROR_MAX_CHARS = 200
GUARDIAN_REPORT_MODEL_ERROR_TAGS = ("MODEL_NOT_AVAILABLE:", "MODEL_SELECTION_UNSUPPORTED:")

#: Caps, enums and string lengths. `GuardianLayoutAssessment` applies the same ones when it draws the report; a content
#: test keeps the two copies equal.
GUARDIAN_REPORT_CAPS = {"entities": 20, "edges": 30, "attack": 15, "timeline": 25, "tree": 30, "findings": 10,
                        "actions": 8, "gaps": 5}
GUARDIAN_REPORT_ETYPES = ("user", "host", "process", "file", "ip", "domain", "url", "email", "hash", "cloud", "other")
GUARDIAN_REPORT_ROLES = ("victim", "attacker", "infra", "asset", "tool", "other")
GUARDIAN_REPORT_REPS = ("malicious", "suspicious", "benign", "unknown")
GUARDIAN_REPORT_RELS = ("logged_on", "ran", "spawned", "wrote", "connected", "resolved", "downloaded", "sent", "received",
                        "authenticated", "accessed", "other")
GUARDIAN_REPORT_FLAGS = ("malicious", "suspicious")
GUARDIAN_REPORT_VERDICTS = ("malicious", "suspicious", "benign", "inconclusive")
GUARDIAN_REPORT_SEVERITIES = ("informational", "low", "medium", "high", "critical")
#: The `src` of a timeline event taken from the alert's own times. Only this script sets it (a model's `src` of that name is
#: cleared), and the page counts such an event as verified.
GUARDIAN_REPORT_ALERT_SOURCE = "alert"
GUARDIAN_REPORT_OWNERS = ("guardian", "analyst")
GUARDIAN_REPORT_TACTICS = ("Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
                           "Privilege Escalation", "Stealth", "Defense Impairment", "Credential Access", "Discovery", "Lateral Movement",
                           "Collection", "Command and Control", "Exfiltration", "Impact")
GUARDIAN_REPORT_TACTIC_ALIAS = {
    "reconnaissance": 0, "recon": 0, "ta0043": 0, "resourcedevelopment": 1, "resourcedev": 1, "ta0042": 1,
    "initialaccess": 2, "ta0001": 2, "execution": 3, "ta0002": 3, "persistence": 4, "ta0003": 4,
    "privilegeescalation": 5, "privesc": 5, "ta0004": 5, "stealth": 6, "ta0005": 6, "defenseevasion": 6, "defenceevasion": 6,
    "defenseimpairment": 7, "defenceimpairment": 7, "impairdefenses": 7, "ta0112": 7,
    "credentialaccess": 8, "credaccess": 8, "ta0006": 8, "discovery": 9, "ta0007": 9, "lateralmovement": 10,
    "lateralmvmt": 10, "ta0008": 10, "collection": 11, "ta0009": 11, "commandandcontrol": 12, "commandcontrol": 12,
    "c2": 12, "ta0011": 12, "exfiltration": 13, "exfil": 13, "ta0010": 13, "impact": 14, "ta0040": 14,
}
GUARDIAN_REPORT_LIMITS = {"headline": 140, "reason": 160, "value": 120, "tactic": 40, "tech": 16, "name": 60, "evidence": 160,
                          "event": 160, "src": 24, "cmd": 160, "pid": 10, "time": 30, "finding": 200, "action": 160,
                          "action_cmd": 200, "gap": 200, "ref_tool": 40, "ref_summary": 200}
GUARDIAN_REPORT_ID_PATTERN = re.compile(r"^[A-Za-z0-9_.\-]{1,12}$")
#: A value that names a kind of thing, not a thing. The prompt forbids these as entities; this is the same rule in code.
GUARDIAN_REPORT_GENERIC_VALUES = frozenset((
    "workstation", "server", "host", "hostname", "user", "username", "account", "attacker", "victim", "malware", "file",
    "process", "ip", "ip address", "domain", "url", "email", "hash", "endpoint", "system", "network", "device", "unknown",
    "n/a", "none", "laptop", "desktop", "machine", "computer", "client", "website", "link", "attachment",
))
#: An action about Guardian's own bookkeeping (its incident fields, notes, memory), which is never a recommendation.
GUARDIAN_REPORT_BOOKKEEPING_PATTERN = re.compile(
    r"guardian(?:verdict|confidence|blastradius|attacktechniques|costusd|tickcount|model|toolcalls|toolfailures|toolsused|"
    r"gateaction|approvalmode|approvalsrequested|triggersource|evalrunlabel)|"
    r"guardian(?:casenote|memory|skillread|askanalyst|kbsearch)", re.I)

# The prompt text is a deploy-time List (`guardian_prompt_report`); this copy is used when the List is missing or malformed,
# and a content test keeps the two equal.
GUARDIAN_REPORT_DEFAULT_PROMPTS = {
    "rules": (
        "You write the structured report of a FINISHED Guardian security investigation. You get the task the investigation "
        "was given, the EVIDENCE (the run's tool results, each numbered t1, t2, ...), the investigation's CONCLUSION and the "
        "TOOLS the run could call. Return ONE JSON object and nothing else: no prose, no Markdown.\n"
        "\n"
        "Rules:\n"
        "- Use only facts that appear in the EVIDENCE or the CONCLUSION. Never invent a host, user, IP, domain, hash, process, "
        "time or technique. Copy values exactly as written. If there is nothing for a section, return an empty list.\n"
        "- \"ref\" lists the evidence ids that show the item (for example [\"t2\"]). The CONCLUSION is not evidence: a fact "
        "found only in the conclusion gets \"ref\": [].\n"
        "- An entity is a concrete identifier copied from the evidence: a user name, host name, process image, file name or "
        "path, IP address, domain, URL, email address, hash or cloud resource id. A generic word (\"workstation\", "
        "\"server\", \"attacker\", \"malware\") or a label (\"suspicious file\") is never an entity.\n"
        "- Times are ISO 8601 UTC, taken from the evidence only.\n"
        "- Strings are plain text, short, no HTML or Markdown. Respect every list cap.\n"
        "- The verdict, confidence and severity of the report come from the run's own record. Do not return them.\n"
        "- An action's \"cmd\" may only name a command from the TOOLS list. When no listed command fits, leave \"cmd\" out. "
        "Never propose an action about Guardian's own bookkeeping (Guardian incident fields, case notes, memory, or the "
        "verdict itself).\n"
    ),
    "core": (
        "Return exactly these keys:\n"
        "{\"v\":1,\n"
        " \"headline\": str<=140 (one sentence: what happened and how sure),\n"
        " \"entities\": [<=20 {\"id\":\"e1\",\"type\": user|host|process|file|ip|domain|url|email|hash|cloud|other, "
        "\"value\": str<=120,\n"
        "              \"rep\": malicious|suspicious|benign|unknown, \"role\": victim|attacker|infra|asset|tool|other, "
        "\"ref\":[ids]}],\n"
        " \"edges\": [<=30 {\"from\":\"e1\",\"to\":\"e2\",\"rel\": logged_on|ran|spawned|wrote|connected|resolved|"
        "downloaded|sent|received|\n"
        "            authenticated|accessed|other, \"time\"?: iso, \"ref\":[ids]}]   (\"from REL to\", e.g. a process "
        "connected to an ip)\n"
        "}"
    ),
    "story": (
        "Return exactly these keys:\n"
        "{\"v\":1,\n"
        " \"attack\": [<=15 {\"tactic\": ATT&CK enterprise tactic name, \"tech\": \"T1071.001\", \"name\": str<=60, "
        "\"time\"?: iso,\n"
        "            \"evidence\": str<=160, \"ents\": [entity ids], \"ref\":[ids]}]   (only techniques the evidence "
        "shows),\n"
        " \"timeline\": [<=25 {\"t\": iso, \"event\": str<=160, \"src\": str<=24 (data source), \"ents\": [entity ids], "
        "\"tech\"?: str,\n"
        "              \"ref\":[ids]}]   (only events with a time in the evidence),\n"
        " \"tree\": [<=30 {\"id\":\"n1\",\"parent\": \"n0\"|null, \"ent\"?: entity id, \"name\": str<=60, "
        "\"cmd\"?: str<=160, \"pid\"?: str,\n"
        "          \"flag\"?: malicious|suspicious, \"tech\"?: str, \"ref\":[ids]}]   (the process tree, only if the "
        "evidence has one)\n"
        "}\n"
        "Use the entity ids already defined (listed below); do not create new entities."
    ),
    "close": (
        "Return exactly these keys:\n"
        "{\"v\":1,\n"
        " \"findings\": [<=10 {\"text\": str<=200, \"ref\":[ids]}]   (the key facts, each tied to its evidence),\n"
        " \"actions\": [<=8 {\"p\": 1|2|3, \"action\": str<=160, \"owner\": \"guardian\"|\"analyst\", "
        "\"approval\": true|false,\n"
        "             \"cmd\"?: str<=200}]   (approval true for anything that changes a system; \"cmd\" only from the "
        "TOOLS list),\n"
        " \"gaps\": [<=5 str<=200]   (what the investigation could not establish)\n"
        "}"
    ),
    "repair": "Return only the JSON object.",
}


# --- the ATT&CK reference table ---------------------------------------------------------------------------------------

# <ATTACK_TABLE>
# MITRE ATT&CK(R) Enterprise v20.0 (2026-10-13). Generated by scripts/build_attack_table.py from MITRE's STIX data: do not edit by hand.
# Copyright 2015-2026, The MITRE Corporation. MITRE ATT&CK and ATT&CK are registered trademarks of The MITRE Corporation.
# (c) 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.
# License: The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK(R) for research, development, and commercial purposes. Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy.
# Full licence and disclaimers: https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt
GUARDIAN_ATTACK_VERSION = "20.0"
#: `id|official name`, one current technique or sub-technique per line.
GUARDIAN_ATTACK_CURRENT_TEXT = """\
T1001|Data Obfuscation
T1001.001|Junk Data
T1001.002|Steganography
T1001.003|Protocol or Service Impersonation
T1003|OS Credential Dumping
T1003.001|LSASS Memory
T1003.002|Security Account Manager
T1003.003|NTDS
T1003.004|LSA Secrets
T1003.005|Cached Domain Credentials
T1003.006|DCSync
T1003.007|Proc Filesystem
T1003.008|/etc/passwd and /etc/shadow
T1005|Data from Local System
T1006|Direct Volume Access
T1007|System Service Discovery
T1008|Fallback Channels
T1010|Application Window Discovery
T1011|Exfiltration Over Other Network Medium
T1011.001|Exfiltration Over Bluetooth
T1012|Query Registry
T1014|Rootkit
T1016|System Network Configuration Discovery
T1016.001|Internet Connection Discovery
T1016.002|Wi-Fi Discovery
T1018|Remote System Discovery
T1020|Automated Exfiltration
T1020.001|Traffic Duplication
T1021|Remote Services
T1021.001|Remote Desktop Protocol
T1021.002|SMB/Windows Admin Shares
T1021.003|Distributed Component Object Model
T1021.004|SSH
T1021.005|VNC
T1021.006|Windows Remote Management
T1021.007|Cloud Services
T1021.008|Direct Cloud VM Connections
T1025|Data from Removable Media
T1027|Obfuscated Files or Information
T1027.001|Binary Padding
T1027.002|Software Packing
T1027.003|Steganography
T1027.004|Compile After Delivery
T1027.005|Indicator Removal from Tools
T1027.006|HTML Smuggling
T1027.007|Dynamic API Resolution
T1027.008|Stripped Payloads
T1027.009|Embedded Payloads
T1027.010|Command Obfuscation
T1027.011|Fileless Storage
T1027.012|LNK Icon Smuggling
T1027.013|Encrypted/Encoded File
T1027.014|Polymorphic Code
T1027.015|Compression
T1027.016|Junk Code Insertion
T1027.017|SVG Smuggling
T1027.018|Invisible Unicode
T1029|Scheduled Transfer
T1030|Data Transfer Size Limits
T1033|System Owner/User Discovery
T1036|Masquerading
T1036.001|Invalid Code Signature
T1036.002|Right-to-Left Override
T1036.003|Rename Legitimate Utilities
T1036.004|Masquerade Task or Service
T1036.005|Match Legitimate Resource Name or Location
T1036.006|Space after Filename
T1036.007|Double File Extension
T1036.008|Masquerade File Type
T1036.009|Break Process Trees
T1036.010|Masquerade Account Name
T1036.011|Overwrite Process Arguments
T1036.012|Browser Fingerprint
T1037|Boot or Logon Initialization Scripts
T1037.001|Logon Script (Windows)
T1037.002|Login Hook
T1037.003|Network Logon Script
T1037.004|RC Scripts
T1037.005|Startup Items
T1039|Data from Network Shared Drive
T1040|Network Sniffing
T1041|Exfiltration Over C2 Channel
T1046|Network Service Discovery
T1047|Windows Management Instrumentation
T1048|Exfiltration Over Alternative Protocol
T1048.001|Exfiltration Over Symmetric Encrypted Non-C2 Protocol
T1048.002|Exfiltration Over Asymmetric Encrypted Non-C2 Protocol
T1048.003|Exfiltration Over Unencrypted Non-C2 Protocol
T1049|System Network Connections Discovery
T1052|Exfiltration Over Physical Medium
T1052.001|Exfiltration over USB
T1053|Scheduled Task/Job
T1053.002|At
T1053.003|Cron
T1053.005|Scheduled Task
T1053.006|Systemd Timers
T1053.007|Container Orchestration Job
T1055|Process Injection
T1055.001|Dynamic-link Library Injection
T1055.002|Portable Executable Injection
T1055.003|Thread Execution Hijacking
T1055.004|Asynchronous Procedure Call
T1055.005|Thread Local Storage
T1055.008|Ptrace System Calls
T1055.009|Proc Memory
T1055.011|Extra Window Memory Injection
T1055.012|Process Hollowing
T1055.013|Process Doppelg\u00e4nging
T1055.014|VDSO Hijacking
T1055.015|ListPlanting
T1056|Input Capture
T1056.001|Keylogging
T1056.002|GUI Input Capture
T1056.003|Web Portal Capture
T1056.004|Credential API Hooking
T1057|Process Discovery
T1059|Command and Scripting Interpreter
T1059.001|PowerShell
T1059.002|AppleScript
T1059.003|Windows Command Shell
T1059.004|Unix Shell
T1059.005|Visual Basic
T1059.006|Python
T1059.007|JavaScript
T1059.008|Network Device CLI
T1059.009|Cloud API
T1059.010|AutoHotKey & AutoIT
T1059.011|Lua
T1059.012|Hypervisor CLI
T1059.013|Container CLI/API
T1068|Exploitation for Privilege Escalation
T1069|Permission Groups Discovery
T1069.001|Local Groups
T1069.002|Domain Groups
T1069.003|Cloud Groups
T1070|Indicator Removal
T1070.003|Clear Command History
T1070.004|File Deletion
T1070.005|Network Share Connection Removal
T1070.006|Timestomp
T1070.007|Clear Network Connection History and Configurations
T1070.008|Clear Mailbox Data
T1070.009|Clear Persistence
T1070.010|Relocate Malware
T1071|Application Layer Protocol
T1071.001|Web Protocols
T1071.002|File Transfer Protocols
T1071.003|Mail Protocols
T1071.004|DNS
T1071.005|Publish/Subscribe Protocols
T1072|Software Deployment Tools
T1074|Data Staged
T1074.001|Local Data Staging
T1074.002|Remote Data Staging
T1078|Valid Accounts
T1078.001|Default Accounts
T1078.002|Domain Accounts
T1078.003|Local Accounts
T1078.004|Cloud Accounts
T1080|Taint Shared Content
T1082|System Information Discovery
T1083|File and Directory Discovery
T1087|Account Discovery
T1087.001|Local Account
T1087.002|Domain Account
T1087.003|Email Account
T1087.004|Cloud Account
T1090|Proxy
T1090.001|Internal Proxy
T1090.002|External Proxy
T1090.003|Multi-hop Proxy
T1090.004|Domain Fronting
T1091|Replication Through Removable Media
T1092|Communication Through Removable Media
T1095|Non-Application Layer Protocol
T1098|Account Manipulation
T1098.001|Additional Cloud Credentials
T1098.002|Additional Email Delegate Permissions
T1098.003|Additional Cloud Roles
T1098.004|SSH Authorized Keys
T1098.005|Device Registration
T1098.006|Additional Container Cluster Roles
T1098.007|Additional Local or Domain Groups
T1102|Web Service
T1102.001|Dead Drop Resolver
T1102.002|Bidirectional Communication
T1102.003|One-Way Communication
T1104|Multi-Stage Channels
T1105|Ingress Tool Transfer
T1106|Native API
T1110|Brute Force
T1110.001|Password Guessing
T1110.002|Password Cracking
T1110.003|Password Spraying
T1110.004|Credential Stuffing
T1111|Multi-Factor Authentication Interception
T1112|Modify Registry
T1113|Screen Capture
T1114|Email Collection
T1114.001|Local Email Collection
T1114.002|Remote Email Collection
T1114.003|Email Forwarding Rule
T1115|Clipboard Data
T1119|Automated Collection
T1120|Peripheral Device Discovery
T1123|Audio Capture
T1124|System Time Discovery
T1125|Video Capture
T1127|Trusted Developer Utilities Proxy Execution
T1127.001|MSBuild
T1127.002|ClickOnce
T1127.003|JamPlus
T1129|Shared Modules
T1132|Data Encoding
T1132.001|Standard Encoding
T1132.002|Non-Standard Encoding
T1133|External Remote Services
T1134|Access Token Manipulation
T1134.001|Token Impersonation/Theft
T1134.002|Create Process with Token
T1134.003|Make and Impersonate Token
T1134.004|Parent PID Spoofing
T1134.005|SID-History Injection
T1135|Network Share Discovery
T1136|Create Account
T1136.001|Local Account
T1136.002|Domain Account
T1136.003|Cloud Account
T1137|Office Application Startup
T1137.001|Office Template Macros
T1137.002|Office Test
T1137.003|Outlook Forms
T1137.004|Outlook Home Page
T1137.005|Outlook Rules
T1137.006|Add-ins
T1140|Deobfuscate/Decode Files or Information
T1176|Software Extensions
T1176.001|Browser Extensions
T1176.002|IDE Extensions
T1185|Browser Session Hijacking
T1187|Forced Authentication
T1189|Drive-by Compromise
T1190|Exploit Public-Facing Application
T1195|Supply Chain Compromise
T1195.001|Compromise Software Dependencies and Development Tools
T1195.002|Compromise Software Supply Chain
T1195.003|Compromise Hardware Supply Chain
T1197|BITS Jobs
T1199|Trusted Relationship
T1200|Hardware Additions
T1201|Password Policy Discovery
T1202|Indirect Command Execution
T1203|Exploitation for Client Execution
T1204|User Execution
T1204.001|Malicious Link
T1204.002|Malicious File
T1204.003|Malicious Image
T1204.004|Malicious Copy and Paste
T1204.005|Malicious Library
T1205|Traffic Signaling
T1205.001|Port Knocking
T1205.002|Socket Filters
T1207|Rogue Domain Controller
T1210|Exploitation of Remote Services
T1211|Exploitation for Stealth
T1212|Exploitation for Credential Access
T1213|Data from Information Repositories
T1213.001|Confluence
T1213.002|Sharepoint
T1213.003|Code Repositories
T1213.004|Customer Relationship Management Software
T1213.005|Messaging Applications
T1213.006|Databases
T1216|System Script Proxy Execution
T1216.001|PubPrn
T1216.002|SyncAppvPublishingServer
T1217|Browser Information Discovery
T1218|System Binary Proxy Execution
T1218.001|Compiled HTML File
T1218.002|Control Panel
T1218.003|CMSTP
T1218.004|InstallUtil
T1218.005|Mshta
T1218.007|Msiexec
T1218.008|Odbcconf
T1218.009|Regsvcs/Regasm
T1218.010|Regsvr32
T1218.011|Rundll32
T1218.012|Verclsid
T1218.013|Mavinject
T1218.014|MMC
T1218.015|Electron Applications
T1219|Remote Access Tools
T1219.001|IDE Tunneling
T1219.002|Remote Desktop Software
T1219.003|Remote Access Hardware
T1220|XSL Script Processing
T1221|Template Injection
T1222|File and Directory Permissions Modification
T1222.001|Windows Permissions
T1222.002|Linux and Mac Permissions
T1480|Execution Guardrails
T1480.001|Environmental Keying
T1480.002|Mutual Exclusion
T1482|Domain Trust Discovery
T1484|Domain or Tenant Policy Modification
T1484.001|Group Policy Modification
T1484.002|Trust Modification
T1485|Data Destruction
T1485.001|Lifecycle-Triggered Deletion
T1486|Data Encrypted for Impact
T1489|Service Stop
T1490|Inhibit System Recovery
T1491|Defacement
T1491.001|Internal Defacement
T1491.002|External Defacement
T1495|Firmware Corruption
T1496|Resource Hijacking
T1496.001|Compute Hijacking
T1496.002|Bandwidth Hijacking
T1496.003|SMS Pumping
T1496.004|Cloud Service Hijacking
T1497|Virtualization/Sandbox Evasion
T1497.001|System Checks
T1497.002|User Activity Based Checks
T1497.003|Time Based Checks
T1498|Network Denial of Service
T1498.001|Direct Network Flood
T1498.002|Reflection Amplification
T1499|Endpoint Denial of Service
T1499.001|OS Exhaustion Flood
T1499.002|Service Exhaustion Flood
T1499.003|Application Exhaustion Flood
T1499.004|Application or System Exploitation
T1505|Server Software Component
T1505.001|SQL Stored Procedures
T1505.002|Transport Agent
T1505.003|Web Shell
T1505.004|IIS Components
T1505.005|Terminal Services DLL
T1505.006|vSphere Installation Bundles
T1518|Software Discovery
T1518.001|Security Software Discovery
T1518.002|Backup Software Discovery
T1525|Implant Internal Image
T1526|Cloud Service Discovery
T1528|Steal Application Access Token
T1529|System Shutdown/Reboot
T1530|Data from Cloud Storage
T1531|Account Access Removal
T1534|Internal Spearphishing
T1535|Unused/Unsupported Cloud Regions
T1537|Transfer Data to Cloud Account
T1538|Cloud Service Dashboard
T1539|Steal Web Session Cookie
T1542|Pre-OS Boot
T1542.001|System Firmware
T1542.002|Component Firmware
T1542.003|Bootkit
T1542.004|ROMMONkit
T1542.005|TFTP Boot
T1543|Create or Modify System Process
T1543.001|Launch Agent
T1543.002|Systemd Service
T1543.003|Windows Service
T1543.004|Launch Daemon
T1543.005|Container Service
T1546|Event Triggered Execution
T1546.001|Change Default File Association
T1546.002|Screensaver
T1546.003|Windows Management Instrumentation Event Subscription
T1546.004|Unix Shell Configuration Modification
T1546.005|Trap
T1546.006|LC_LOAD_DYLIB Addition
T1546.007|Netsh Helper DLL
T1546.008|Accessibility Features
T1546.009|AppCert DLLs
T1546.010|AppInit DLLs
T1546.011|Application Shimming
T1546.012|Image File Execution Options Injection
T1546.013|PowerShell Profile
T1546.014|Emond
T1546.015|Component Object Model Hijacking
T1546.016|Installer Packages
T1546.017|Udev Rules
T1546.018|Python Startup Hooks
T1547|Boot or Logon Autostart Execution
T1547.001|Registry Run Keys / Startup Folder
T1547.002|Authentication Package
T1547.003|Time Providers
T1547.004|Winlogon Helper DLL
T1547.005|Security Support Provider
T1547.006|Kernel Modules and Extensions
T1547.007|Re-opened Applications
T1547.008|LSASS Driver
T1547.009|Shortcut Modification
T1547.010|Port Monitors
T1547.012|Print Processors
T1547.013|XDG Autostart Entries
T1547.014|Active Setup
T1547.015|Login Items
T1548|Abuse Elevation Control Mechanism
T1548.001|Setuid and Setgid
T1548.002|Bypass User Account Control
T1548.003|Sudo and Sudo Caching
T1548.004|Elevated Execution with Prompt
T1548.005|Temporary Elevated Cloud Access
T1548.006|TCC Manipulation
T1550|Use Alternate Authentication Material
T1550.001|Application Access Token
T1550.002|Pass the Hash
T1550.003|Pass the Ticket
T1550.004|Web Session Cookie
T1552|Unsecured Credentials
T1552.001|Credentials In Files
T1552.002|Credentials in Registry
T1552.003|Shell History
T1552.004|Private Keys
T1552.005|Cloud Instance Metadata API
T1552.006|Group Policy Preferences
T1552.007|Container API
T1552.008|Chat Messages
T1553|Subvert Trust Controls
T1553.001|Gatekeeper Bypass
T1553.002|Code Signing
T1553.003|SIP and Trust Provider Hijacking
T1553.004|Install Root Certificate
T1553.005|Mark-of-the-Web Bypass
T1553.006|Code Signing Policy Modification
T1554|Compromise Host Software Binary
T1555|Credentials from Password Stores
T1555.001|Keychain
T1555.002|Securityd Memory
T1555.003|Credentials from Web Browsers
T1555.004|Windows Credential Manager
T1555.005|Password Managers
T1555.006|Cloud Secrets Management Stores
T1556|Modify Authentication Process
T1556.001|Domain Controller Authentication
T1556.002|Password Filter DLL
T1556.003|Pluggable Authentication Modules
T1556.004|Network Device Authentication
T1556.005|Reversible Encryption
T1556.006|Multi-Factor Authentication
T1556.007|Hybrid Identity
T1556.008|Network Provider DLL
T1556.009|Conditional Access Policies
T1557|Adversary-in-the-Middle
T1557.001|Name Resolution Poisoning and SMB Relay
T1557.002|ARP Cache Poisoning
T1557.003|DHCP Spoofing
T1557.004|Evil Twin
T1558|Steal or Forge Kerberos Tickets
T1558.001|Golden Ticket
T1558.002|Silver Ticket
T1558.003|Kerberoasting
T1558.004|AS-REP Roasting
T1558.005|Ccache Files
T1559|Inter-Process Communication
T1559.001|Component Object Model
T1559.002|Dynamic Data Exchange
T1559.003|XPC Services
T1560|Archive Collected Data
T1560.001|Archive via Utility
T1560.002|Archive via Library
T1560.003|Archive via Custom Method
T1561|Disk Wipe
T1561.001|Disk Content Wipe
T1561.002|Disk Structure Wipe
T1563|Remote Service Session Hijacking
T1563.001|SSH Hijacking
T1563.002|RDP Hijacking
T1564|Hide Artifacts
T1564.001|Hidden Files and Directories
T1564.002|Hidden Users
T1564.003|Hidden Window
T1564.004|NTFS File Attributes
T1564.005|Hidden File System
T1564.006|Run Virtual Instance
T1564.007|VBA Stomping
T1564.008|Email Hiding Rules
T1564.009|Resource Forking
T1564.010|Process Argument Spoofing
T1564.011|Ignore Process Interrupts
T1564.012|File/Path Exclusions
T1564.013|Bind Mounts
T1564.014|Extended Attributes
T1565|Data Manipulation
T1565.001|Stored Data Manipulation
T1565.002|Transmitted Data Manipulation
T1565.003|Runtime Data Manipulation
T1566|Phishing
T1566.001|Spearphishing Attachment
T1566.002|Spearphishing Link
T1566.003|Spearphishing via Service
T1566.004|Spearphishing Voice
T1567|Exfiltration Over Web Service
T1567.001|Exfiltration to Code Repository
T1567.002|Exfiltration to Cloud Storage
T1567.003|Exfiltration to Text Storage Sites
T1567.004|Exfiltration Over Webhook
T1568|Dynamic Resolution
T1568.001|Fast Flux DNS
T1568.002|Domain Generation Algorithms
T1568.003|DNS Calculation
T1569|System Services
T1569.001|Launchctl
T1569.002|Service Execution
T1569.003|Systemctl
T1570|Lateral Tool Transfer
T1571|Non-Standard Port
T1572|Protocol Tunneling
T1573|Encrypted Channel
T1573.001|Symmetric Cryptography
T1573.002|Asymmetric Cryptography
T1574|Hijack Execution Flow
T1574.001|DLL
T1574.004|Dylib Hijacking
T1574.005|Executable Installer File Permissions Weakness
T1574.006|Dynamic Linker Hijacking
T1574.007|Path Interception by PATH Environment Variable
T1574.008|Path Interception by Search Order Hijacking
T1574.009|Path Interception by Unquoted Path
T1574.010|Services File Permissions Weakness
T1574.011|Services Registry Permissions Weakness
T1574.012|COR_PROFILER
T1574.013|KernelCallbackTable
T1574.014|AppDomainManager
T1578|Modify Cloud Compute Infrastructure
T1578.001|Create Snapshot
T1578.002|Create Cloud Instance
T1578.003|Delete Cloud Instance
T1578.004|Revert Cloud Instance
T1578.005|Modify Cloud Compute Configurations
T1580|Cloud Infrastructure Discovery
T1583|Acquire Infrastructure
T1583.001|Domains
T1583.002|DNS Server
T1583.003|Virtual Private Server
T1583.004|Server
T1583.005|Botnet
T1583.006|Web Services
T1583.007|Serverless
T1583.008|Malvertising
T1584|Compromise Infrastructure
T1584.001|Domains
T1584.002|DNS Server
T1584.003|Virtual Private Server
T1584.004|Server
T1584.005|Botnet
T1584.006|Web Services
T1584.007|Serverless
T1584.008|Network Devices
T1585|Establish Accounts
T1585.001|Social Media Accounts
T1585.002|Email Accounts
T1585.003|Cloud Accounts
T1586|Compromise Accounts
T1586.001|Social Media Accounts
T1586.002|Email Accounts
T1586.003|Cloud Accounts
T1587|Develop Capabilities
T1587.001|Malware
T1587.002|Code Signing Certificates
T1587.003|Digital Certificates
T1587.004|Exploits
T1588|Obtain Capabilities
T1588.001|Malware
T1588.002|Tool
T1588.003|Code Signing Certificates
T1588.004|Digital Certificates
T1588.005|Exploits
T1588.006|Vulnerabilities
T1588.007|Artificial Intelligence
T1589|Gather Victim Identity Information
T1589.001|Credentials
T1589.002|Email Addresses
T1589.003|Employee Names
T1590|Gather Victim Network Information
T1590.001|Domain Properties
T1590.002|DNS
T1590.003|Network Trust Dependencies
T1590.004|Network Topology
T1590.005|IP Addresses
T1590.006|Network Security Appliances
T1591|Gather Victim Org Information
T1591.001|Determine Physical Locations
T1591.002|Business Relationships
T1591.003|Identify Business Tempo
T1591.004|Identify Roles
T1592|Gather Victim Host Information
T1592.001|Hardware
T1592.002|Software
T1592.003|Firmware
T1592.004|Client Configurations
T1593|Search Open Websites/Domains
T1593.001|Social Media
T1593.002|Search Engines
T1593.003|Code Repositories
T1594|Search Victim-Owned Websites
T1595|Active Scanning
T1595.001|Scanning IP Blocks
T1595.002|Vulnerability Scanning
T1595.003|Wordlist Scanning
T1596|Search Open Technical Databases
T1596.001|DNS/Passive DNS
T1596.002|WHOIS
T1596.003|Digital Certificates
T1596.004|CDNs
T1596.005|Scan Databases
T1597|Search Closed Sources
T1597.001|Threat Intel Vendors
T1597.002|Purchase Technical Data
T1598|Phishing for Information
T1598.001|Spearphishing Service
T1598.002|Spearphishing Attachment
T1598.003|Spearphishing Link
T1598.004|Spearphishing Voice
T1599|Network Boundary Bridging
T1599.001|Network Address Translation Traversal
T1600|Weaken Encryption
T1600.001|Reduce Key Space
T1600.002|Disable Crypto Hardware
T1601|Modify System Image
T1601.001|Patch System Image
T1601.002|Downgrade System Image
T1602|Data from Configuration Repository
T1602.001|SNMP (MIB Dump)
T1602.002|Network Device Configuration Dump
T1606|Forge Web Credentials
T1606.001|Web Cookies
T1606.002|SAML Tokens
T1608|Stage Capabilities
T1608.001|Upload Malware
T1608.002|Upload Tool
T1608.003|Install Digital Certificate
T1608.004|Drive-by Target
T1608.005|Link Target
T1608.006|SEO Poisoning
T1608.007|AI Result Poisoning
T1609|Container Administration Command
T1610|Deploy Container
T1611|Escape to Host
T1612|Build Image on Host
T1613|Container and Resource Discovery
T1614|System Location Discovery
T1614.001|System Language Discovery
T1615|Group Policy Discovery
T1619|Cloud Storage Object Discovery
T1620|Reflective Code Loading
T1621|Multi-Factor Authentication Request Generation
T1622|Debugger Evasion
T1647|Plist File Modification
T1648|Serverless Execution
T1649|Steal or Forge Authentication Certificates
T1650|Acquire Access
T1651|Cloud Administration Command
T1652|Device Driver Discovery
T1653|Power Settings
T1654|Log Enumeration
T1657|Financial Theft
T1659|Content Injection
T1665|Hide Infrastructure
T1666|Modify Cloud Resource Hierarchy
T1667|Email Bombing
T1668|Exclusive Control
T1669|Wi-Fi Networks
T1671|Cloud Application Integration
T1673|Virtual Machine Discovery
T1674|Input Injection
T1675|ESXi Administration Command
T1677|Poisoned Pipeline Execution
T1678|Delay Execution
T1679|Selective Exclusion
T1680|Local Storage Discovery
T1681|Search Threat Vendor Data
T1682|Query Public AI Services
T1683|Generate Content
T1683.001|Written Content
T1683.002|Audio-Visual Content
T1684|Social Engineering
T1684.001|Impersonation
T1684.002|Email Spoofing
T1685|Disable or Modify Tools
T1685.001|Disable or Modify Windows Event Log
T1685.002|Disable or Modify Cloud Log
T1685.003|Modify or Spoof Tool UI
T1685.004|Disable or Modify Linux Audit System Log
T1685.005|Clear Windows Event Logs
T1685.006|Clear Linux or Mac System Logs
T1685.007|Impair Autonomous Defenses
T1686|Disable or Modify System Firewall
T1686.001|Cloud Firewall
T1686.002|Network Device Firewall
T1686.003|Windows Host Firewall
T1687|Exploitation for Defense Impairment
T1688|Safe Mode Boot
T1689|Downgrade Attack
T1690|Prevent Command History Logging
T1696|Anti-Automation Evasion
T1696.001|Automate CAPTCHA Completion
T1696.002|Avoid CAPTCHA
T1697|Steal Application Specific Passwords
T1698|Indirect Prompt Injection
T1699|Direct Prompt Injection
T1700|AI-Enabled Exfiltration
"""
#: `id|replacing id (empty when none)|last official name`, one revoked or deprecated id per line.
GUARDIAN_ATTACK_RETIRED_TEXT = """\
T1002|T1560|Data Compressed
T1004|T1547.004|Winlogon Helper DLL
T1009|T1027.001|Binary Padding
T1013|T1547.010|Port Monitors
T1015|T1546.008|Accessibility Features
T1017|T1072|Application Deployment Software
T1019|T1542.001|System Firmware
T1022|T1560|Data Encrypted
T1023|T1547.009|Shortcut Modification
T1024|T1573|Custom Cryptographic Protocol
T1026||Multiband Communication
T1028|T1021.006|Windows Remote Management
T1031|T1543.003|Modify Existing Service
T1032|T1573|Standard Cryptographic Protocol
T1034||Path Interception
T1035|T1569.002|Service Execution
T1038|T1574.001|DLL Search Order Hijacking
T1042|T1546.001|Change Default File Association
T1043||Commonly Used Port
T1044|T1574.010|File System Permissions Weakness
T1045|T1027.002|Software Packing
T1050|T1543.003|New Service
T1051||Shared Webroot
T1053.001|T1053.002|At (Linux)
T1053.004||Launchd
T1054|T1685|Indicator Blocking
T1058|T1574.011|Service Registry Permissions Weakness
T1060|T1547.001|Registry Run Keys / Startup Folder
T1061||Graphical User Interface
T1062||Hypervisor
T1063|T1518.001|Security Software Discovery
T1064||Scripting
T1065|T1571|Uncommonly Used Port
T1066|T1027.005|Indicator Removal from Tools
T1067|T1542.003|Bootkit
T1070.001|T1685.005|Clear Windows Event Logs
T1070.002|T1685.006|Clear Linux or Mac System Logs
T1073|T1574.001|DLL Side-Loading
T1075|T1550.002|Pass the Hash
T1076|T1021.001|Remote Desktop Protocol
T1077|T1021.002|Windows Admin Shares
T1079|T1573|Multilayer Encryption
T1081|T1552.001|Credentials in Files
T1084|T1546.003|Windows Management Instrumentation Event Subscription
T1085|T1218.011|Rundll32
T1086|T1059.001|PowerShell
T1088|T1548.002|Bypass User Account Control
T1089|T1685|Disabling Security Tools
T1093|T1055.012|Process Hollowing
T1094|T1095|Custom Command and Control Protocol
T1096|T1564.004|NTFS File Attributes
T1097|T1550.003|Pass the Ticket
T1099|T1070.006|Timestomp
T1100|T1505.003|Web Shell
T1101|T1547.005|Security Support Provider
T1103|T1546.010|AppInit DLLs
T1107|T1070.004|File Deletion
T1108||Redundant Access
T1109|T1542.002|Component Firmware
T1116|T1553.002|Code Signing
T1117|T1218.010|Regsvr32
T1118|T1218.004|InstallUtil
T1121|T1218.009|Regsvcs/Regasm
T1122|T1546.015|Component Object Model Hijacking
T1126|T1070.005|Network Share Connection Removal
T1128|T1546.007|Netsh Helper DLL
T1130|T1553.004|Install Root Certificate
T1131|T1547.002|Authentication Package
T1138|T1546.011|Application Shimming
T1139|T1552.003|Bash History
T1141|T1056.002|Input Prompt
T1142|T1555.001|Keychain
T1143|T1564.003|Hidden Window
T1144|T1553.001|Gatekeeper Bypass
T1145|T1552.004|Private Keys
T1146|T1070.003|Clear Command History
T1147|T1564.002|Hidden Users
T1148|T1690|HISTCONTROL
T1149||LC_MAIN Hijacking
T1150|T1647|Plist Modification
T1151|T1036.006|Space after Filename
T1152|T1569.001|Launchctl
T1153||Source
T1154|T1546.005|Trap
T1155|T1059.002|AppleScript
T1156|T1546.004|Malicious Shell Modification
T1157|T1574.004|Dylib Hijacking
T1158|T1564.001|Hidden Files and Directories
T1159|T1543.001|Launch Agent
T1160|T1543.004|Launch Daemon
T1161|T1546.006|LC_LOAD_DYLIB Addition
T1162|T1647|Login Item
T1163|T1037.004|Rc.common
T1164|T1547.007|Re-opened Applications
T1165|T1037.005|Startup Items
T1166|T1548.001|Setuid and Setgid
T1167|T1555.002|Securityd Memory
T1168|T1053|Local Job Scheduling
T1169|T1548.003|Sudo
T1170|T1218.005|Mshta
T1171|T1557.001|LLMNR/NBT-NS Poisoning and Relay
T1172|T1090.004|Domain Fronting
T1173|T1559.002|Dynamic Data Exchange
T1174|T1556.002|Password Filter DLL
T1175||Component Object Model and Distributed COM
T1177|T1547.008|LSASS Driver
T1178|T1134.005|SID-History Injection
T1179|T1056.004|Hooking
T1180|T1546.002|Screensaver
T1181|T1055.011|Extra Window Memory Injection
T1182|T1546.009|AppCert DLLs
T1183|T1546.012|Image File Execution Options Injection
T1184|T1563.001|SSH Hijacking
T1186|T1055.013|Process Doppelg\u00e4nging
T1188|T1090.003|Multi-hop Proxy
T1191|T1218.003|CMSTP
T1192|T1566.002|Spearphishing Link
T1193|T1566.001|Spearphishing Attachment
T1194|T1566.003|Spearphishing via Service
T1196|T1218.002|Control Panel Items
T1198|T1553.003|SIP and Trust Provider Hijacking
T1206|T1548.003|Sudo Caching
T1208|T1558.003|Kerberoasting
T1209|T1547.003|Time Providers
T1214|T1552.002|Credentials in Registry
T1215|T1547.006|Kernel Modules and Extensions
T1223|T1218.001|Compiled HTML File
T1483|T1568.002|Domain Generation Algorithms
T1487|T1561.002|Disk Structure Wipe
T1488|T1561.001|Disk Content Wipe
T1492|T1565.001|Stored Data Manipulation
T1493|T1565.002|Transmitted Data Manipulation
T1494|T1565.003|Runtime Data Manipulation
T1500|T1027.004|Compile After Delivery
T1501|T1543.002|Systemd Service
T1502|T1134.004|Parent PID Spoofing
T1503|T1555.003|Credentials from Web Browsers
T1504|T1546.013|PowerShell Profile
T1506|T1550.004|Web Session Cookie
T1514|T1548.004|Elevated Execution with Prompt
T1519|T1546.014|Emond
T1522|T1552.005|Cloud Instance Metadata API
T1527|T1550.001|Application Access Token
T1536|T1578.004|Revert Cloud Instance
T1547.011|T1647|Plist Modification
T1562|T1685|Impair Defenses
T1562.001|T1685|Disable or Modify Tools
T1562.002|T1685.001|Disable Windows Event Logging
T1562.003|T1690|Impair Command History Logging
T1562.004|T1686|Disable or Modify System Firewall
T1562.006|T1685|Indicator Blocking
T1562.007|T1686.001|Disable or Modify Cloud Firewall
T1562.008|T1685.002|Disable or Modify Cloud Logs
T1562.009|T1688|Safe Mode Boot
T1562.010|T1689|Downgrade Attack
T1562.011|T1685.003|Spoof Security Alerting
T1562.012|T1685.004|Disable or Modify Linux Audit System
T1562.013|T1686.002|Disable or Modify Network Device Firewall
T1574.002|T1574.001|DLL Side-Loading
T1656|T1684.001|Impersonation
T1672|T1684.002|Email Spoofing
"""
#: `id|tactics` for each current technique whose name another current technique also carries.
GUARDIAN_ATTACK_SHARED_NAME_TACTICS_TEXT = """\
T1001.002|command-and-control
T1027.003|stealth
T1071.004|command-and-control
T1078.004|initial-access,persistence,privilege-escalation,stealth
T1087.001|discovery
T1087.002|discovery
T1087.004|discovery
T1136.001|persistence
T1136.002|persistence
T1136.003|persistence
T1213.003|collection
T1566.001|initial-access
T1566.002|initial-access
T1566.004|initial-access
T1583.001|resource-development
T1583.002|resource-development
T1583.003|resource-development
T1583.004|resource-development
T1583.005|resource-development
T1583.006|resource-development
T1583.007|resource-development
T1584.001|resource-development
T1584.002|resource-development
T1584.003|resource-development
T1584.004|resource-development
T1584.005|resource-development
T1584.006|resource-development
T1584.007|resource-development
T1585.001|resource-development
T1585.002|resource-development
T1585.003|resource-development
T1586.001|resource-development
T1586.002|resource-development
T1586.003|resource-development
T1587.001|resource-development
T1587.002|resource-development
T1587.003|resource-development
T1587.004|resource-development
T1588.001|resource-development
T1588.003|resource-development
T1588.004|resource-development
T1588.005|resource-development
T1590.002|reconnaissance
T1593.003|reconnaissance
T1596.003|reconnaissance
T1598.002|reconnaissance
T1598.003|reconnaissance
T1598.004|reconnaissance
"""
# </ATTACK_TABLE>


# --- small helpers -----------------------------------------------------------------------------------------------

def guardian_report_clip(value, limit):
    """Plain one-line text cut to `limit` characters; ``""`` for anything that is not text or a number."""
    if value is None or isinstance(value, (dict, list, tuple, set, bool)):
        return ""
    text = " ".join(str(value).split())
    return text if len(text) <= limit else text[:max(limit - 1, 0)] + "…"


#: Text that tool results and the model supply, shown in a War Room note: a bare URL, a `www.` host or an email address would be
#: made clickable, so each is defanged (`hxxp`, `[.]` in the host, `[@]`) before it is shown.
GUARDIAN_REPORT_URL_PATTERN = re.compile(r"(?i)\b(?:https?|ftps?|sftp)://[^\s<>\"']+")
GUARDIAN_REPORT_WWW_PATTERN = re.compile(r"(?i)(?<![\w.@])www\.[^\s<>\"']+")
GUARDIAN_REPORT_EMAIL_PATTERN = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")


def guardian_report_defang(text):
    """``text`` with every URL, `www.` host and email address made unclickable. Pure."""
    text = str(text if text is not None else "")

    def url(match):
        value = re.sub(r"(?i)^(h)tt(ps?)://", lambda m: m.group(1) + "xx" + m.group(2) + "://", match.group(0))
        value = re.sub(r"(?i)^(f|sf)t(p)s?://", lambda m: m.group(0).replace("t", "x", 1).replace("T", "x", 1), value)
        return value.replace(".", "[.]")

    def mail(match):
        local, _at, host = match.group(0).partition("@")
        return local + "[@]" + host.replace(".", "[.]")

    text = GUARDIAN_REPORT_URL_PATTERN.sub(url, text)
    text = GUARDIAN_REPORT_WWW_PATTERN.sub(lambda m: m.group(0).replace(".", "[.]"), text)
    return GUARDIAN_REPORT_EMAIL_PATTERN.sub(mail, text)


def guardian_report_enum(value, allowed, default):
    text = value.strip().lower() if isinstance(value, str) else ""
    return text if text in allowed else default


def guardian_report_number(value):
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if number == number and abs(number) != float("inf") else None


def guardian_report_positive_int(value, default):
    number = guardian_report_number(value)
    return int(number) if number is not None and number >= 1 else default


def guardian_report_dict(value):
    """The dict itself, or the last dict of a list (appended context); ``{}`` otherwise."""
    if isinstance(value, list):
        value = next((item for item in reversed(value) if isinstance(item, dict)), {})
    return value if isinstance(value, dict) else {}


def guardian_report_items(value, cap):
    return [item for item in value if isinstance(item, dict)][:cap] if isinstance(value, list) else []


def guardian_report_tactic(name):
    """The ATT&CK tactic's full name for a name, short form or TA id; the cleaned input when unknown."""
    text = guardian_report_clip(name, GUARDIAN_REPORT_LIMITS["tactic"])
    slot = GUARDIAN_REPORT_TACTIC_ALIAS.get(re.sub(r"[^a-z0-9]", "", text.lower()))
    return GUARDIAN_REPORT_TACTICS[slot] if slot is not None else text


def guardian_report_technique(value):
    """An ATT&CK technique id (T1059 or T1059.001), or ``""``."""
    text = guardian_report_clip(value, GUARDIAN_REPORT_LIMITS["tech"]).upper()
    return text if re.match(GUARDIAN_TECHNIQUE_PATTERN_STR, text) else ""


def guardian_report_iso_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --- ATT&CK validation ---------------------------------------------------------------------------------------------
#
# The model names techniques from memory, and its memory is of an older matrix: it still writes T1086 for PowerShell
# (retired, now T1059.001) and pairs a sub-technique number with the wrong name. The report is checked against MITRE's own
# table (above) before it is stored. The rules, for each technique id the report holds:
#
# - a current id whose name matches (ignoring case and punctuation) is kept, with the official name;
# - a revoked id is replaced by the technique that replaced it;
# - an id and a name that disagree: when the name is exactly the official name of another technique, the name wins (a
#   name shared by several techniques is told apart by the id's parent technique, then by the tactic);
# - an unknown or retired id takes the id of a matching name, else loses the id and keeps its text;
# - anything else is left alone: a defensible but weaker choice (T1020 where T1567.002 fits better) is not second-guessed.
#
# Only the attack chain carries a name beside the id. The timeline and the process tree carry ids alone, so they follow the
# attack chain's corrections and then the table; free text (headline, evidence, events, findings, actions, gaps) only has
# a replaced id swapped in place. Every change goes into `attack_corrections` as `{given, used, reason}`.

GUARDIAN_ATTACK_ID_IN_TEXT = re.compile(r"(?<![A-Za-z0-9.])T\d{4}(?:\.\d{3})?(?![A-Za-z0-9]|\.\d)")
GUARDIAN_ATTACK_TEXT_PATHS = (("headline",), ("attack", "evidence"), ("timeline", "event"), ("findings", "text"),
                              ("actions", "action"), ("gaps",))


def guardian_attack_rows(text, width):
    return [line.split("|", width - 1) for line in text.splitlines() if line.strip()]


GUARDIAN_ATTACK_TECHNIQUES = {row[0]: row[1] for row in guardian_attack_rows(GUARDIAN_ATTACK_CURRENT_TEXT, 2)}
#: Revoked or deprecated id -> (id that replaced it or "", its last official name).
GUARDIAN_ATTACK_RETIRED = {row[0]: (row[1], row[2]) for row in guardian_attack_rows(GUARDIAN_ATTACK_RETIRED_TEXT, 3)}
GUARDIAN_ATTACK_SHARED_TACTICS = {row[0]: frozenset(row[1].split(",")) for row in
                                  guardian_attack_rows(GUARDIAN_ATTACK_SHARED_NAME_TACTICS_TEXT, 2)}


def guardian_attack_name_key(text):
    """A name as compared: accents, case, punctuation and any technique id inside it removed."""
    import unicodedata
    plain = unicodedata.normalize("NFKD", GUARDIAN_ATTACK_ID_IN_TEXT.sub(" ", str(text or ""))).encode("ascii", "ignore").decode("ascii")
    return re.sub(r"[^a-z0-9]+", " ", plain.lower()).strip()


def guardian_attack_build_index():
    """Name key -> the current ids with that name. A sub-technique answers to its own name ("PowerShell") and to the long
    form ("Command and Scripting Interpreter: PowerShell")."""
    index = {}
    for attack_id, name in GUARDIAN_ATTACK_TECHNIQUES.items():
        keys = {guardian_attack_name_key(name)}
        parent = GUARDIAN_ATTACK_TECHNIQUES.get(attack_id.split(".")[0]) if "." in attack_id else None
        if parent:
            keys.add(guardian_attack_name_key(parent + " " + name))
        for key in keys:
            index.setdefault(key, []).append(attack_id)
    return index


GUARDIAN_ATTACK_NAME_INDEX = guardian_attack_build_index()


def guardian_attack_pick(candidates, given, tactic):
    """The one candidate that fits, or ``None`` when the name is shared and nothing tells the candidates apart: the id's
    own parent technique first, then the tactic."""
    if len(candidates) == 1:
        return candidates[0]
    parent = given.split(".")[0] if given else ""
    same = [attack_id for attack_id in candidates if parent and attack_id.split(".")[0] == parent]
    if len(same) == 1:
        return same[0]
    slug = re.sub(r"[^a-z]+", "-", str(tactic or "").lower()).strip("-")
    fitting = [attack_id for attack_id in (same or candidates) if slug and slug in GUARDIAN_ATTACK_SHARED_TACTICS.get(attack_id, ())]
    return fitting[0] if len(fitting) == 1 else None


def guardian_attack_resolve(given, name="", tactic=""):
    """``(id, name, reason)`` for a technique id and the name written beside it (``""`` when there is none). ``reason`` is
    empty when nothing needed changing; an empty ``id`` means the id was dropped. Pure: it reads the table above."""
    given = given.strip().upper() if isinstance(given, str) else ""
    name = name if isinstance(name, str) else ""
    if not given:
        return "", name, ""
    key = guardian_attack_name_key(name)
    matches = GUARDIAN_ATTACK_NAME_INDEX.get(key, []) if key else []
    official = GUARDIAN_ATTACK_TECHNIQUES

    def other_by_name():
        return guardian_attack_pick(matches, given, tactic) if matches else None

    if given in official:
        parent = given.split(".")[0]
        if not key or given in matches or (parent != given and parent in matches):
            # an id with no name, an id that agrees, or a sub-technique under the technique the name gives
            return given, official[given] if given in matches else name, ""
        other = other_by_name()
        return (other, official[other], "name_overrides_id") if other else (given, name, "")
    if given in GUARDIAN_ATTACK_RETIRED:
        replacement, old_name = GUARDIAN_ATTACK_RETIRED[given]
        if replacement:
            if not key or replacement in matches or key in (guardian_attack_name_key(old_name), guardian_attack_name_key(official[replacement])):
                return replacement, official[replacement] if key else name, "revoked"
            other = other_by_name()
            return (other, official[other], "name_overrides_id") if other else (replacement, name, "revoked")
        other = other_by_name()
        return (other, official[other], "retired_id_name_match") if other else ("", name, "retired_id_removed")
    other = other_by_name()
    return (other, official[other], "unknown_id_name_match") if other else ("", name, "unknown_id_removed")


def guardian_report_tech_fields(value):
    """The cleaned id of a ``tech`` value, plus the text as given when it is not an id at all (``tech_given``, consumed by
    `guardian_report_validate_attack`)."""
    raw = guardian_report_clip(value, GUARDIAN_REPORT_LIMITS["tech"])
    tech = guardian_report_technique(raw)
    return {"tech": tech, "tech_given": raw} if raw and not tech else {"tech": tech}


def guardian_report_validate_attack(report):
    """Check every technique id of the merged report against the ATT&CK table, in place.

    :return: The corrections, ``[{"given", "used", "reason"}]`` in the order found, each once; ``used`` is empty when the
        id was dropped.
    """
    corrections = []

    def note(given, used, reason):
        entry = {"given": given, "used": used, "reason": reason}
        if entry not in corrections:
            corrections.append(entry)

    kept, replaced = set(), {}
    attack = []
    for step in guardian_report_items(report.get("attack"), 100):
        given = step.pop("tech_given", "") or step.get("tech") or ""
        tech, name, reason = guardian_attack_resolve(given, step.get("name"), step.get("tactic"))
        if given:
            step["tech"], step["name"] = tech, guardian_report_clip(name, GUARDIAN_REPORT_LIMITS["name"])
            if reason:
                note(given, tech, reason)
                if tech:
                    replaced.setdefault(given.upper(), (tech, reason))
            else:
                kept.add(given.upper())
        if step.get("name") or step.get("tech") or step.get("evidence"):
            attack.append(step)
    if "attack" in report:
        report["attack"] = attack
    follow = {given: used for given, used in replaced.items() if given not in kept}

    for key in ("timeline", "tree"):
        for item in guardian_report_items(report.get(key), 100):
            given = item.pop("tech_given", "") or item.get("tech") or ""
            if not given:
                continue
            if given.upper() in follow:
                tech, reason = follow[given.upper()]
            else:
                tech, _name, reason = guardian_attack_resolve(given)
            item["tech"] = tech
            if reason:
                note(given, tech, reason)

    def swap(match):
        token = match.group(0)
        if token in follow:
            used, reason = follow[token]
        else:
            used, reason = GUARDIAN_ATTACK_RETIRED.get(token, ("", ""))[0], "revoked"
        if not used:
            return token
        note(token, used, reason)
        return used

    def walk(node, path):
        if isinstance(node, list):
            return [walk(item, path) for item in node]
        if not path:
            return GUARDIAN_ATTACK_ID_IN_TEXT.sub(swap, node) if isinstance(node, str) else node
        if isinstance(node, dict) and path[0] in node:
            node[path[0]] = walk(node[path[0]], path[1:])
        return node

    for path in GUARDIAN_ATTACK_TEXT_PATHS:
        if path[0] in report:
            walk(report, path)
    return corrections


# --- the verdict's own technique list ------------------------------------------------------------------------------------
#
# The investigation's verdict block names techniques too (`Guardian.Loop.verdict.techniques`, and the issue field
# `guardianattacktechniques` that is written from it), and the page draws them as chips. They are the model's memory as
# well, so the same table corrects them, with the same rules for an id on its own. The verdict keeps its own convention
# (a technique, never a sub-technique), so a replaced id is collapsed to its technique; an id that is already valid is left as written.

def guardian_report_technique_list(value):
    """A verdict's technique ids as a clean list: a list or a comma/space separated string; non-text items are dropped."""
    items = re.split(r"[,\s]+", value) if isinstance(value, str) else value if isinstance(value, list) else []
    return [str(item).strip().upper() for item in items if isinstance(item, (str, int)) and str(item).strip()]


def guardian_report_fix_technique_list(values, follow):
    """``(new list, corrections)`` for a verdict's technique ids. `follow` maps an id the attack chain already corrected to
    ``(id, reason)``. Pure."""
    corrections, out = [], []
    for given in guardian_report_technique_list(values):
        if given in follow:
            used, reason = follow[given]
        else:
            used, _name, reason = guardian_attack_resolve(given)
        if reason:
            used = used.split(".")[0] if used else ""
            corrections.append({"given": given, "used": used, "reason": reason})
            given = used
        if given and given not in out:
            out.append(given)
    return sorted(out), corrections


def guardian_report_follow_map(corrections):
    """The attack chain's corrections as ``{given: (used, reason)}``, the ones that gave an id a new value."""
    return {c["given"]: (c["used"], c["reason"]) for c in corrections if c.get("used")}


def guardian_report_fix_verdict_techniques(loop, incident, corrections):
    """What to change in the verdict's technique lists: ``{"loop": {"given", "used"}, "field": {"given", "used"}}`` with an
    entry only for a list that changes, and the new corrections appended to `corrections`. Pure."""
    follow = guardian_report_follow_map(corrections)
    fields = guardian_report_dict(incident.get("CustomFields"))
    sources = {"loop": guardian_report_dict(loop.get("verdict")).get("techniques"), "field": fields.get("guardianattacktechniques")}
    change = {}
    for name, value in sources.items():
        used, found = guardian_report_fix_technique_list(value, follow)
        if found:
            change[name] = {"given": guardian_report_technique_list(value), "used": used}
            for entry in found:
                if entry not in corrections:
                    corrections.append(entry)
    return change


def guardian_report_write_verdict_techniques(change, loop, incident_id):
    """Write the corrected lists back. ``{name: "written" | "skipped: reason" | "failed: reason"}``. Never raises. The field
    is not written when the run has issue field writes off (`incident_fields_enabled` false)."""
    status = {}
    if "loop" in change:
        try:
            guardian_ctx_write("Loop.verdict.techniques", change["loop"]["used"])
            status["loop"] = "written"
        except Exception as exc:
            status["loop"] = "failed: {}".format(guardian_scrub_secrets(str(exc))[:GUARDIAN_REPORT_ERROR_MAX_CHARS])
    if "field" in change:
        if loop.get("incident_fields_enabled") is False:
            status["field"] = "skipped: issue field writes are off for this run"
        elif not incident_id:
            status["field"] = "skipped: no incident"
        else:
            try:
                written = guardian_set_incident_fields(incident_id, {"guardianattacktechniques": change["field"]["used"]})
                failed = isinstance(written, dict) and written.get("ok") is False
                status["field"] = "failed: {}".format(guardian_scrub_secrets(str(written.get("error")))[:GUARDIAN_REPORT_ERROR_MAX_CHARS]) \
                    if failed else "written"
            except Exception as exc:
                status["field"] = "failed: {}".format(guardian_scrub_secrets(str(exc))[:GUARDIAN_REPORT_ERROR_MAX_CHARS])
    return status


# --- the report as one War Room note -----------------------------------------------------------------------------------
#
# The page that draws `Guardian.Report` belongs to the layouts an incident type has to carry; an incident type without the Guardian tab
# shows no report, and nothing would stay in the War Room as a record. The conclusion already goes to the War Room and to a marked
# section of the incident's details; this adds the report itself as one markdown note (no HTML): verdict, key findings, ATT&CK
# techniques, timeline, recommended actions and gaps. It is posted whether or not the page exists, unless `report_note_enabled` is
# false in `guardian_settings`, and the details section is not touched.

GUARDIAN_REPORT_NOTE_TAG = "guardian-report"
GUARDIAN_REPORT_NOTE_MAX_BYTES = 20000
GUARDIAN_REPORT_NOTE_CUT = "\n\n_The note was cut at {:,} bytes; the full report is in `Guardian.Report`._"
GUARDIAN_REPORT_NOTE_ESCAPE = re.compile(r"([\\`*_\[\]<>!|])")


def guardian_report_md(value, limit=400):
    """One line of plain text made safe for markdown: line breaks collapsed and every character that could start a link, an image,
    a tag, a table cell or emphasis escaped. The values are model text over tool results, never trusted markup."""
    text = " ".join(str(value if value is not None else "").split())
    text = text[:limit - 1] + "…" if len(text) > limit else text
    return GUARDIAN_REPORT_NOTE_ESCAPE.sub(r"\\\1", guardian_report_defang(text))


def guardian_report_note_lines(record):
    """The note's lines for a record that holds a report: verdict, findings, techniques, timeline, actions, gaps."""
    report = record.get("report") or {}
    refs = record.get("refs") or {}
    lines = ["### Guardian report"]
    verdict = str(report.get("verdict") or "").capitalize()
    head = []
    if verdict:
        head.append("**Verdict:** {}{}".format(verdict, " ({}% confidence)".format(report["confidence"]) if report.get("confidence") is not None else ""))
    severity = report.get("severity") if isinstance(report.get("severity"), dict) else {}
    if severity.get("from"):
        head.append("**Severity:** {}{}".format(severity["from"].capitalize(),
                                                 " to {}".format(severity["to"].capitalize()) if severity.get("to") else " (unchanged by Guardian)"))
    if head:
        lines.append(" · ".join(head))
    if report.get("headline"):
        lines += ["", guardian_report_md(report["headline"], 300)]

    def refs_of(item):
        ids = [ref for ref in (item.get("ref") or []) if ref in refs]
        return " ({})".format(", ".join("{} {}".format(ref, guardian_report_md(refs[ref].get("tool"), 40)) for ref in ids[:4])) if ids else ""

    findings = report.get("findings") or []
    if findings:
        lines += ["", "#### Key findings"] + ["- {}{}".format(guardian_report_md(f.get("text"), 300), refs_of(f)) for f in findings]
    attack = [a for a in report.get("attack") or [] if a.get("tech") or a.get("name")]
    if attack:
        lines += ["", "#### ATT&CK techniques"]
        for step in attack:
            label = " ".join(part for part in (step.get("tech"), guardian_report_md(step.get("name"), 80)) if part)
            lines.append("- {}{}{}".format(label, " ({})".format(guardian_report_md(step.get("tactic"), 40)) if step.get("tactic") else "",
                                           ": {}".format(guardian_report_md(step.get("evidence"), 200)) if step.get("evidence") else ""))
    timeline = report.get("timeline") or []
    if timeline:
        lines += ["", "#### Timeline"] + ["- {} {}{}".format(guardian_report_md(e.get("t"), 30), guardian_report_md(e.get("event"), 220),
                                                           " [{}]".format(guardian_report_md(e["src"], 24)) if e.get("src") else "") for e in timeline]
    actions = report.get("actions") or []
    if actions:
        lines += ["", "#### Recommended actions"]
        for index, action in enumerate(actions, 1):
            lines.append("{}. P{} {}{}{}{}".format(
                index, action.get("p", 3), guardian_report_md(action.get("action"), 220),
                " — {}".format(action.get("owner")) if action.get("owner") else "",
                ", needs approval" if action.get("approval") else "",
                " `{}`".format(guardian_report_defang(" ".join(str(action["cmd"]).replace("`", "").split())[:120])) if action.get("cmd") else ""))
    gaps = report.get("gaps") or []
    if gaps:
        lines += ["", "#### Gaps"] + ["- {}".format(guardian_report_md(gap, 220)) for gap in gaps]
    return lines


def guardian_report_note(record):
    """The report as markdown, at most `GUARDIAN_REPORT_NOTE_MAX_BYTES` bytes, or ``""`` when the record holds no report."""
    if not isinstance(record, dict) or not record.get("report"):
        return ""
    text = "\n".join(guardian_report_note_lines(record))
    raw = text.encode("utf-8")
    if len(raw) > GUARDIAN_REPORT_NOTE_MAX_BYTES:
        cut = GUARDIAN_REPORT_NOTE_CUT.format(GUARDIAN_REPORT_NOTE_MAX_BYTES)
        room = GUARDIAN_REPORT_NOTE_MAX_BYTES - len(cut.encode("utf-8"))
        text = raw[:room].decode("utf-8", "ignore").rsplit("\n", 1)[0] + cut
    return text


def guardian_report_post_note(record):
    """Post the report as one War Room note. ``"posted"``, ``"none"`` (no report to post) or ``"failed: reason"``. Never raises."""
    try:
        note = guardian_report_note(record)
        if not note:
            return "none"
        result = guardian_execute("addEntries", {"entries": [{"Contents": note, "ContentsFormat": "markdown",
                                                              "Tags": [GUARDIAN_REPORT_NOTE_TAG], "Note": True,
                                                              "IgnoreAutoExtract": True}]})
        return "posted" if result["ok"] else "failed: {}".format(guardian_scrub_secrets(str(result["error"]))[:GUARDIAN_REPORT_ERROR_MAX_CHARS])
    except Exception as exc:
        return "failed: {}".format(guardian_scrub_secrets(str(exc))[:GUARDIAN_REPORT_ERROR_MAX_CHARS])


# --- the alert's own times (the timeline's last resort) ----------------------------------------------------------------

GUARDIAN_REPORT_ISO_WITH_ZONE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?\s*(?:Z|[+-]\d{2}(?::?\d{2})?)$", re.I)
#: A field or label whose name says it holds a time, minus the ones that are about the record, not the alert.
GUARDIAN_REPORT_ALERT_TIME_KEY = re.compile(
    r"time|date|occurr|detect|seen|start|begin|first|last|when|logon|login|observed|created|timestamp", re.I)
GUARDIAN_REPORT_ALERT_TIME_SKIP = re.compile(
    r"sla|due|modif|updat|clos|remind|next|expir|retention|ttl|queue|schedul|mirror|dbot|guardian", re.I)
GUARDIAN_REPORT_ALERT_DAYS_BEFORE = 30
GUARDIAN_REPORT_ALERT_DAYS_AFTER = 1
GUARDIAN_REPORT_ALERT_MARK = "(taken from the alert)"


def guardian_report_strict_time(value):
    """An aware UTC ``datetime``, or ``None``. Only a time that can be read without guessing: ISO-8601 with a date, a time
    and a zone, or epoch seconds or milliseconds of 10 or 13 digits. A date alone, a time with no zone, the zero value of
    an unset field (before the year 2000) and every other number are not times."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    if isinstance(value, int):
        value = str(value)
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.isdigit():
        if len(text) not in (10, 13):
            return None
        parsed = guardian_ts_parse_any(text)
    elif GUARDIAN_REPORT_ISO_WITH_ZONE.match(text):
        parsed = guardian_ts_parse(text)
    else:
        return None
    return parsed if parsed is not None and 2000 <= parsed.year <= 2100 else None


def guardian_report_alert_pairs(incident, packet):
    """``(event, name, value, own)`` for each field or label of the alert that could hold a time, in a fixed order: the
    alert's own `occurred` and `created` first (``own``), then its custom fields and labels, then the evidence packet's copy."""
    pairs = [("Alert occurred", "occurred", incident.get("occurred"), True),
             ("Incident created", "created", incident.get("created"), True)]

    def add(fields, labels):
        for key, value in (fields.items() if isinstance(fields, dict) else []):
            name = guardian_report_clip(key, 60)
            pairs.append(("Alert field {}".format(name), name, value, False))
        for label in labels if isinstance(labels, list) else []:
            if isinstance(label, dict):
                name = guardian_report_clip(label.get("type"), 60)
                pairs.append(("Alert label {}".format(name), name, label.get("value"), False))

    add(incident.get("CustomFields"), incident.get("labels"))
    for item in (packet.get("items") if isinstance(packet, dict) else None) or []:
        data = item.get("data") if isinstance(item, dict) and item.get("name") == "incident_fields" else None
        if isinstance(data, dict):
            pairs.append(("Alert occurred", "occurred", data.get("occurred"), True))
            add({key: value for key, value in data.items() if key not in ("labels", "details", "occurred")}, data.get("labels"))
    return pairs


def guardian_report_alert_times(incident, packet=None):
    """The times the alert itself carries, as ``[{"t": ISO UTC, "event": text}]`` oldest first and each time once.

    Only values that read as a full time (see `guardian_report_strict_time`) and, apart from `occurred` and `created`, whose
    field name says it is a time, is not about the record (SLA, due, modified, closed, ...) and that lie within a month
    before and a day after the incident was created. Nothing is computed or assumed."""
    created, occurred = guardian_report_strict_time(incident.get("created")), guardian_report_strict_time(incident.get("occurred"))
    reference = created or occurred
    found, seen = [], set()
    for event, name, value, own in guardian_report_alert_pairs(incident, packet):
        parsed = guardian_report_strict_time(value)
        if parsed is None:
            continue
        if not own:
            if (reference is None or GUARDIAN_REPORT_ALERT_TIME_SKIP.search(name) or not GUARDIAN_REPORT_ALERT_TIME_KEY.search(name)
                    or not -GUARDIAN_REPORT_ALERT_DAYS_BEFORE * 86400 <= (parsed - reference).total_seconds()
                    <= GUARDIAN_REPORT_ALERT_DAYS_AFTER * 86400):
                continue
        stamp = parsed.strftime("%Y-%m-%dT%H:%M:%SZ")
        if stamp in seen:
            continue
        seen.add(stamp)
        found.append({"t": stamp, "event": guardian_report_clip("{} {}".format(event, GUARDIAN_REPORT_ALERT_MARK),
                                                                 GUARDIAN_REPORT_LIMITS["event"])})
    found.sort(key=lambda row: row["t"])
    return found[:GUARDIAN_REPORT_CAPS["timeline"]]


# --- reading the Lists -------------------------------------------------------------------------------------------

def guardian_report_load_list_json(list_name):
    """``(data, error)`` for a List's JSON content; ``data`` is ``None`` when it cannot be read or parsed."""
    result = guardian_execute("getList", {"listName": list_name})
    if not result["ok"]:
        return None, str(result["error"])[:GUARDIAN_REPORT_ERROR_MAX_CHARS]
    contents = None
    for entry in result["data"] or []:
        if isinstance(entry, dict) and entry.get("Contents") is not None:
            contents = entry["Contents"]
    if isinstance(contents, str):
        try:
            contents = json.loads(contents) if contents.strip() else None
        except ValueError:
            return None, "'{}' is not valid JSON".format(list_name)
    if not isinstance(contents, (dict, list)):
        return None, "'{}' has no usable content".format(list_name)
    return contents, ""


def guardian_report_read_settings():
    """``{"enabled": bool, "max_calls": int, "note_enabled": bool}`` from `guardian_settings`; an unreadable List means the defaults."""
    data, _error = guardian_report_load_list_json(GUARDIAN_REPORT_SETTINGS_LIST)
    data = data if isinstance(data, dict) else {}
    enabled = data.get("report_enabled")
    off = enabled is False or (isinstance(enabled, str) and enabled.strip().lower() in ("false", "no", "0", "off"))
    note = data.get("report_note_enabled")
    note_off = note is False or (isinstance(note, str) and note.strip().lower() in ("false", "no", "0", "off"))
    return {"enabled": not off, "note_enabled": not note_off, "max_calls": min(len(GUARDIAN_REPORT_GROUPS), guardian_report_positive_int(
        data.get("report_max_calls"), GUARDIAN_REPORT_DEFAULT_MAX_CALLS))}


def guardian_report_kill_switch_on():
    """The same read as the reasoning loop: halted only when `guardian_kill_switch.enabled` is true; an unreadable List
    is ambiguous, not proof the operator wants everything halted, so it counts as off."""
    data, _error = guardian_report_load_list_json(GUARDIAN_REPORT_KILL_SWITCH_LIST)
    return isinstance(data, dict) and data.get("enabled") is True


def guardian_report_load_prompts():
    """``(prompts, source)``: the five prompt texts from `guardian_prompt_report` (``"list"``), each falling back to the
    built-in copy when it is missing or empty; all built in (``"default"``) when the List cannot be read."""
    data, _error = guardian_report_load_list_json(GUARDIAN_REPORT_LIST_NAME)
    if not isinstance(data, dict):
        return dict(GUARDIAN_REPORT_DEFAULT_PROMPTS), "default"
    prompts = {}
    for key, default in GUARDIAN_REPORT_DEFAULT_PROMPTS.items():
        text = data.get(key)
        prompts[key] = text.strip() if isinstance(text, str) and text.strip() else default
    return prompts, "list"


def guardian_report_load_archive(run_id, tick, compacted, session_id=None):
    """The dropped-transcript rows of THIS run, oldest first; ``[]`` when the run was not compacted or the archive cannot
    be read. The run id is the incident id, so every run on an incident shares it: with the run state's `session_id` only
    the rows of that session are kept (rows written before the id existed are not this session's). A run state without one
    (saved by an older version) falls back to the tick: rows from a later tick, and rows before the last point where the
    tick fell back, are left out."""
    if not compacted:
        return []
    data, _error = guardian_report_load_list_json(GUARDIAN_REPORT_ARCHIVE_LIST)
    if not isinstance(data, list):
        return []
    rows = [row for row in data if isinstance(row, dict) and str(row.get("run_id")) == str(run_id)]
    if session_id:
        return [row for row in rows if row.get("session_id") == session_id]
    if isinstance(tick, int):
        rows = [row for row in rows if not isinstance(row.get("tick"), int) or row["tick"] <= tick]
    start, last = 0, None
    for index, row in enumerate(rows):
        value = row.get("tick") if isinstance(row.get("tick"), int) else None
        if value is not None and last is not None and value < last:
            start = index
        last = value if value is not None else last
    return rows[start:]


# --- the evidence ------------------------------------------------------------------------------------------------

def guardian_report_payload_text(payload):
    if isinstance(payload, str):
        return payload
    if isinstance(payload, list) and payload and all(isinstance(item, str) for item in payload):
        return "\n".join(payload)
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)


def guardian_report_leaves(value, depth=0):
    """Every string inside a decoded result (keys and values), with the strings that are themselves JSON opened one level
    deeper, so a value is found as the tool printed it, not as JSON escaped it."""
    if isinstance(value, str):
        out = [value]
        if depth < 3 and value[:1] in "{[":
            try:
                out += guardian_report_leaves(json.loads(value), depth + 1)
            except ValueError:
                pass
        return out
    if isinstance(value, dict):
        out = []
        for key, item in value.items():
            out.append(str(key))
            out += guardian_report_leaves(item, depth)
        return out
    if isinstance(value, list):
        out = []
        for item in value:
            out += guardian_report_leaves(item, depth)
        return out
    return [] if value is None else [str(value)]


def guardian_report_decode_result(content):
    """``(body, grounding)`` for one tool message: the text shown to the model (the bridge's envelope removed; a failure or
    a non-ok status says so) and the text an entity is looked up in (every string of the result, as printed)."""
    raw = content if isinstance(content, str) else json.dumps(content, default=str)
    try:
        obj = json.loads(raw)
    except ValueError:
        obj = None
    status, failed = "", False
    if isinstance(obj, dict) and "ok" in obj and ("result" in obj or "error" in obj):
        failed = obj.get("ok") is not True
        payload = obj.get("error") if failed else obj.get("result")
        status = obj.get("status") if isinstance(obj.get("status"), str) else ""
    else:
        payload = obj if obj is not None else raw
    body = guardian_report_payload_text(payload)
    if failed:
        body = "FAILED: " + body
    elif status and status != "ok":
        body = "[status={}] {}".format(status, body)
    return body, "\n".join(guardian_report_leaves(payload)) + "\n" + raw


def guardian_report_evidence(messages):
    """The run's tool calls in order as ``[{"id", "tool", "args", "body", "grounding"}]``, ids t1..tn, skipped tools left
    out. `messages` is the archive's dropped messages followed by the current transcript."""
    calls, results, seen = [], {}, set()
    for message in messages:
        if not isinstance(message, dict):
            continue
        if message.get("role") == "assistant":
            for call in message.get("tool_calls") or []:
                function = call.get("function") if isinstance(call, dict) else None
                if not isinstance(function, dict):
                    continue
                call_id = str(call.get("id") or "")
                if call_id and call_id in seen:
                    continue
                seen.add(call_id)
                arguments = function.get("arguments")
                arguments = arguments if isinstance(arguments, str) else json.dumps(arguments or {}, default=str)
                calls.append((call_id, str(function.get("name") or ""), " ".join(arguments.split())))
        elif message.get("role") == "tool" and message.get("tool_call_id"):
            results[str(message["tool_call_id"])] = message.get("content")
    evidence = []
    for call_id, name, arguments in calls:
        if not name or name in GUARDIAN_REPORT_SKIP_TOOLS:
            continue
        if call_id in results:
            body, grounding = guardian_report_decode_result(results[call_id])
        else:
            body, grounding = "(no result was recorded)", ""
        if len(arguments) > GUARDIAN_REPORT_ARGS_MAX_CHARS:
            arguments = arguments[:GUARDIAN_REPORT_ARGS_MAX_CHARS - 1] + "…"
        evidence.append({"id": "t{}".format(len(evidence) + 1), "tool": name, "args": arguments, "body": body,
                         "grounding": grounding})
    return evidence


def guardian_report_fit_evidence(evidence, available_chars):
    """Cut the result heads so the evidence block fits `available_chars`. Every head is cut to the same cap (a short result
    stays whole and leaves its share to the others), never below `GUARDIAN_REPORT_HEAD_MIN_CHARS`; when even that does not
    fit, the oldest calls are left out. Returns ``(text, shown_ids)``."""
    items = [(ev, "[{}] {} {}".format(ev["id"], ev["tool"], ev["args"])) for ev in evidence[-GUARDIAN_REPORT_MAX_EVIDENCE:]]

    def size(rows, cap):
        return sum(len(line) + 3 + min(len(ev["body"]), cap) + (len(GUARDIAN_REPORT_CUT_MARK) if len(ev["body"]) > cap else 0)
                   for ev, line in rows)

    cap = GUARDIAN_REPORT_HEAD_MAX_CHARS
    if size(items, cap) > available_chars:
        low, high = 0, cap
        while low < high:
            middle = (low + high + 1) // 2
            if size(items, middle) <= available_chars:
                low = middle
            else:
                high = middle - 1
        cap = low
    if cap < GUARDIAN_REPORT_HEAD_MIN_CHARS:
        cap = GUARDIAN_REPORT_HEAD_MIN_CHARS
        while items and size(items, cap) > available_chars:
            items = items[1:]
    blocks = []
    for ev, line in items:
        body = ev["body"]
        blocks.append("{}\n{}".format(line, body if len(body) <= cap else body[:cap] + GUARDIAN_REPORT_CUT_MARK))
    return "\n\n".join(blocks), [ev["id"] for ev, _line in items]


# --- the run's recorded facts -----------------------------------------------------------------------------------

def guardian_report_conclusion(loop):
    text = loop.get("conclusion")
    if isinstance(text, str) and text.strip():
        return text.strip()
    for message in reversed(loop.get("messages") if isinstance(loop.get("messages"), list) else []):
        if isinstance(message, dict) and message.get("role") == "assistant" and not message.get("tool_calls"):
            content = message.get("content")
            if isinstance(content, str) and content.strip():
                return content.strip()
    return ""


def guardian_report_task(loop):
    for message in loop.get("messages") if isinstance(loop.get("messages"), list) else []:
        if isinstance(message, dict) and message.get("role") == "user" and isinstance(message.get("content"), str):
            return message["content"].strip()[:GUARDIAN_REPORT_TASK_MAX_CHARS]
    return ""


def guardian_report_severity_name(value):
    text = str(value).strip().lower() if value is not None and not isinstance(value, (dict, list)) else ""
    if text in GUARDIAN_REPORT_SEVERITIES:
        return text
    number = guardian_report_number(value)
    return {0.5: "informational", 1: "low", 2: "medium", 3: "high", 4: "critical"}.get(number, "")


def guardian_report_recorded_verdict(incident, loop, triage):
    """``{"verdict", "confidence"}`` from the run's own record: `Guardian.Loop.verdict`, else the incident's verdict fields,
    else the triage result. A key is missing when nothing recorded it. Never from the report model."""
    recorded = guardian_report_dict(loop.get("verdict"))
    fields = guardian_report_dict(incident.get("CustomFields"))
    name = guardian_report_enum(recorded.get("verdict"), GUARDIAN_REPORT_VERDICTS, "")
    if not name:
        name = guardian_report_enum(fields.get("guardianverdict"), GUARDIAN_REPORT_VERDICTS, "")
    if not name and triage.get("likely_benign") is True:
        name = "benign"
    confidence = guardian_report_number(recorded.get("confidence") if recorded.get("verdict") else None)
    if confidence is None:
        confidence = guardian_report_number(fields.get("guardianconfidence"))
    if confidence is None:
        confidence = guardian_report_number(triage.get("confidence")) if triage else None
    out = {}
    if name:
        out["verdict"] = name
    if confidence is not None:
        out["confidence"] = int(min(100, max(0, confidence)))
    return out


def guardian_report_recorded_severity(incident, apply_record):
    """``{"from", "to", "reason"}`` as the incident page states it: before the triage change and after it (``to`` is empty
    when Guardian did not change the severity)."""
    if not apply_record:
        return {"from": guardian_report_severity_name(incident.get("severity")), "to": "",
                "reason": "Severity was not changed by Guardian in this run."}
    before = guardian_report_severity_name(apply_record.get("severity_before"))
    after = guardian_report_severity_name(apply_record.get("severity_after"))
    status = str(apply_record.get("status") or "").lower()
    reason = guardian_report_clip(apply_record.get("reason"), GUARDIAN_REPORT_LIMITS["reason"])
    changed = status in ("applied", "dry_run") and after and after != before
    return {"from": before or guardian_report_severity_name(incident.get("severity")), "to": after if changed else "",
            "reason": reason or ("Severity was changed by Guardian triage." if changed else "Severity was not changed by Guardian in this run.")}


# --- the prompts -------------------------------------------------------------------------------------------------

def guardian_report_user_message(inp, evidence_text, entities=None):
    verdict = inp["verdict"]
    recorded = ""
    if verdict:
        recorded = "RECORDED VERDICT (from the run, do not change it): {}{}.\n\n".format(
            verdict.get("verdict", "none"), ", confidence {}".format(verdict["confidence"]) if "confidence" in verdict else "")
    text = "INCIDENT: {}\n\n{}TASK (what the investigation was asked):\n{}\n\nEVIDENCE:\n{}\n\nCONCLUSION:\n{}\n\n" \
           "TOOLS the run could call (an action \"cmd\" may only name one of these):\n{}".format(
               json.dumps(inp["incident"], ensure_ascii=False), recorded, inp["task"], evidence_text or "(none)",
               inp["conclusion"] or "(none)", inp["tool_text"] or "(none)")
    if entities is not None:
        text += "\n\nENTITIES ALREADY DEFINED:\n" + json.dumps(entities, ensure_ascii=False)
    return text


def guardian_report_messages(prompts, group, inp, evidence_text, entities=None):
    system = "{}\n{}".format(prompts["rules"], prompts[group])
    return [{"role": "system", "content": system},
            {"role": "user", "content": guardian_report_user_message(inp, evidence_text, entities)}]


def guardian_report_budget_chars(model_params):
    """Characters the largest prompt may hold: the run's input budget at the shared chars-per-token estimate, less a
    reserve of one group's reply."""
    params = model_params if isinstance(model_params, dict) else {}
    tokens = guardian_report_positive_int(params.get("max_input_tokens"), GUARDIAN_REPORT_DEFAULT_INPUT_TOKENS)
    return max(tokens - GUARDIAN_REPORT_REPLY_RESERVE_TOKENS, 1000) * GUARDIAN_CHARS_PER_ESTIMATED_TOKEN


def guardian_report_inputs(incident, loop, triage, apply_record, tool_names, archive_rows, prompts, evidence_packet=None):
    """Everything the three prompts are made of, and the grounding texts. Pure. `evidence_packet` is the pre-fetched
    `Guardian.Evidence`, read only for the times the alert itself carries (`alert_times`)."""
    messages = []
    for row in archive_rows:
        messages += [m for m in row.get("dropped_messages") or [] if isinstance(m, dict)]
    messages += [m for m in loop.get("messages") or [] if isinstance(m, dict)]
    evidence = guardian_report_evidence(messages)
    budget = guardian_report_budget_chars(loop.get("model_params"))
    conclusion_cap = max(GUARDIAN_REPORT_CONCLUSION_FLOOR_CHARS, budget * GUARDIAN_REPORT_CONCLUSION_SHARE_PERCENT // 100)
    conclusion = guardian_report_conclusion(loop)
    tool_text = ", ".join(tool_names)[:GUARDIAN_REPORT_TOOL_LIST_MAX_CHARS]
    inp = {
        "incident": {"id": str(incident.get("id") or ""), "name": guardian_report_clip(incident.get("name"), 200),
                     "type": guardian_report_clip(incident.get("type"), 80),
                     "severity": guardian_report_severity_name(incident.get("severity"))},
        "task": guardian_report_task(loop), "conclusion": conclusion[:conclusion_cap], "tool_text": tool_text,
        "verdict": guardian_report_recorded_verdict(incident, loop, triage),
    }
    fixed = max(sum(len(m["content"]) for m in guardian_report_messages(prompts, group, inp, ""))
                for group in GUARDIAN_REPORT_GROUPS) + GUARDIAN_REPORT_ENTITY_LIST_CHARS
    evidence_text, shown = guardian_report_fit_evidence(evidence, budget - fixed)
    shown_evidence = [ev for ev in evidence if ev["id"] in set(shown)]
    inp.update({
        "evidence": shown_evidence, "evidence_text": evidence_text, "tool_names": set(tool_names), "budget_chars": budget,
        "grounding": "\n".join(ev["grounding"] for ev in shown_evidence).lower(),
        "conclusion_lower": conclusion.lower(),
        "recorded_severity": guardian_report_recorded_severity(incident, apply_record),
        "alert_times": guardian_report_alert_times(incident, evidence_packet),
        "fixed_chars": fixed, "fits": budget >= fixed,
    })
    return inp


# --- the model call ----------------------------------------------------------------------------------------------

def guardian_report_last_contents(entries):
    contents = None
    for entry in entries or []:
        if isinstance(entry, dict) and entry.get("Contents") is not None:
            contents = entry["Contents"]
    return contents


def guardian_report_call_llm(messages, model=None):
    """One `guardian-llm-chat` call, no tools and no `response_format`. Returns ``{"ok", "content", "usage", "model",
    "error"}``. The run's routed `model` is passed when there is one, and dropped once for a provider that cannot serve it."""
    call_args = {"messages": messages, "tool_choice": "none"}
    if model:
        call_args["model"] = model
    result = guardian_execute("guardian-llm-chat", call_args)
    if model and not result["ok"] and any(tag in str(result["error"]) for tag in GUARDIAN_REPORT_MODEL_ERROR_TAGS):
        call_args.pop("model")
        result = guardian_execute("guardian-llm-chat", call_args)
    if not result["ok"]:
        return {"ok": False, "content": "", "usage": {}, "model": "", "error": result["error"]}
    completion = guardian_report_last_contents(result["data"])
    if not isinstance(completion, dict):
        return {"ok": False, "content": "", "usage": {}, "model": "", "error": "guardian-llm-chat returned no completion"}
    usage, name = completion.get("usage") or {}, completion.get("model") or ""
    if completion.get("content_filter"):
        return {"ok": False, "content": "", "usage": usage, "model": name,
                "error": "blocked by the provider's content filter", "filtered": True}
    choices = completion.get("choices") or []
    message = choices[0].get("message") if choices and isinstance(choices[0], dict) else None
    content = (message.get("content") if isinstance(message, dict) else "") or ""
    return {"ok": True, "content": str(content).strip(), "usage": usage, "model": name, "error": ""}


def guardian_report_charge(turn, run_id):
    """Charge one call through `GuardianCostLedger`; its USD cost, or 0.0 when it cannot be charged."""
    if not turn.get("usage") and not turn.get("model"):
        return 0.0
    result = guardian_execute("GuardianCostLedger", {
        "usage": json.dumps(turn.get("usage") or {}), "model": turn.get("model") or "", "run_id": str(run_id),
        "trigger": GUARDIAN_REPORT_TRIGGER})
    if not result["ok"]:
        return 0.0
    cost = guardian_report_last_contents(result["data"])
    usd = cost.get("usd") if isinstance(cost, dict) else None
    return float(usd) if isinstance(usd, (int, float)) and not isinstance(usd, bool) else 0.0


def guardian_report_extract_json(text, keys):
    """The first JSON object in `text` that has one of `keys`, or ``None``. Fenced blocks are tried first, then every ``{``;
    each candidate is decoded with `raw_decode`, so quotes, escapes and braces inside strings cannot end it early."""
    if not isinstance(text, str):
        return None
    decoder = json.JSONDecoder()
    spans = [match.start(1) for match in re.finditer(r"```[ \t]*[\w+-]*[ \t]*\n?(\{)", text)]
    spans += [match.start() for match in re.finditer(r"\{", text) if match.start() not in spans]
    for start in spans:
        try:
            value, _end = decoder.raw_decode(text, start)
        except ValueError:
            continue
        if isinstance(value, dict) and any(key in value for key in keys):
            return value
    return None


# --- validation and grounding -------------------------------------------------------------------------------------

def guardian_report_refs(item, valid):
    value = item.get("ref")
    if not isinstance(value, list):
        return []
    return [ref for ref in dict.fromkeys(x for x in value if isinstance(x, str)) if ref in valid][:8]


def guardian_report_ent_ids(item, known, cap=6):
    out = []
    for value in item.get("ents") if isinstance(item.get("ents"), list) else []:
        if isinstance(value, str) and value in known and value not in out:
            out.append(value)
    return out[:cap]


def guardian_report_normalize_core(obj, inp):
    valid = {ev["id"] for ev in inp["evidence"]}
    limits = GUARDIAN_REPORT_LIMITS
    entities, seen, dropped = [], set(), 0
    for item in guardian_report_items(obj.get("entities"), 60):
        entity_id, full = item.get("id"), guardian_report_clip(item.get("value"), 10000)
        value = guardian_report_clip(full, limits["value"])
        if not (isinstance(entity_id, str) and GUARDIAN_REPORT_ID_PATTERN.match(entity_id)) or entity_id in seen or not value:
            continue
        low = full.lower()
        if low in GUARDIAN_REPORT_GENERIC_VALUES:
            dropped += 1
            continue
        in_evidence, in_conclusion = low in inp["grounding"], low in inp["conclusion_lower"]
        if not (in_evidence or in_conclusion):
            dropped += 1
            continue
        seen.add(entity_id)
        entities.append({
            "id": entity_id, "type": guardian_report_enum(item.get("type"), GUARDIAN_REPORT_ETYPES, "other"), "value": value,
            "rep": guardian_report_enum(item.get("rep"), GUARDIAN_REPORT_REPS, "unknown"),
            "role": guardian_report_enum(item.get("role"), GUARDIAN_REPORT_ROLES, "other"),
            "ref": guardian_report_refs(item, valid) if in_evidence else []})
    entities = entities[:GUARDIAN_REPORT_CAPS["entities"]]
    known, edges, keys = {e["id"] for e in entities}, [], set()
    for item in guardian_report_items(obj.get("edges"), 100):
        source, target = item.get("from"), item.get("to")
        rel = guardian_report_enum(item.get("rel"), GUARDIAN_REPORT_RELS, "other")
        if not (isinstance(source, str) and isinstance(target, str) and source in known and target in known
                and source != target) or (source, target, rel) in keys:
            continue
        keys.add((source, target, rel))
        edges.append({"from": source, "to": target, "rel": rel, "time": guardian_report_clip(item.get("time"), limits["time"]),
                      "ref": guardian_report_refs(item, valid)})
    return {"headline": guardian_report_clip(obj.get("headline"), limits["headline"]), "entities": entities,
            "edges": edges[:GUARDIAN_REPORT_CAPS["edges"]]}, dropped


def guardian_report_normalize_story(obj, inp, entities):
    valid, limits = {ev["id"] for ev in inp["evidence"]}, GUARDIAN_REPORT_LIMITS
    known = {e["id"]: e for e in entities}
    attack = []
    for item in guardian_report_items(obj.get("attack"), 40):
        step = {"tactic": guardian_report_tactic(item.get("tactic")), **guardian_report_tech_fields(item.get("tech")),
                "name": guardian_report_clip(item.get("name"), limits["name"]),
                "time": guardian_report_clip(item.get("time"), limits["time"]),
                "evidence": guardian_report_clip(item.get("evidence"), limits["evidence"]),
                "ents": guardian_report_ent_ids(item, known), "ref": guardian_report_refs(item, valid)}
        if step["name"] or step["tech"] or step["evidence"] or step.get("tech_given"):
            attack.append(step)
    timeline = []
    for item in guardian_report_items(obj.get("timeline"), 60):
        event = guardian_report_clip(item.get("event"), limits["event"])
        if event:
            timeline.append({"t": guardian_report_clip(item.get("t"), limits["time"]), "event": event,
                             "src": "" if guardian_report_clip(item.get("src"), limits["src"]).lower() == GUARDIAN_REPORT_ALERT_SOURCE
                             else guardian_report_clip(item.get("src"), limits["src"]),
                             "ents": guardian_report_ent_ids(item, known),
                             **guardian_report_tech_fields(item.get("tech")), "ref": guardian_report_refs(item, valid)})
    tree, seen = [], set()
    for item in guardian_report_items(obj.get("tree"), 60):
        node_id = item.get("id")
        if not (isinstance(node_id, str) and GUARDIAN_REPORT_ID_PATTERN.match(node_id)) or node_id in seen:
            continue
        entity = item.get("ent") if isinstance(item.get("ent"), str) and item.get("ent") in known else None
        name = guardian_report_clip(item.get("name"), limits["name"]) or (known[entity]["value"] if entity else "")
        if not name:
            continue
        seen.add(node_id)
        tree.append({"id": node_id, "parent": item.get("parent") if isinstance(item.get("parent"), str) else None,
                     "ent": entity, "name": name, "cmd": guardian_report_clip(item.get("cmd"), limits["cmd"]),
                     "pid": guardian_report_clip(item.get("pid"), limits["pid"]),
                     "flag": guardian_report_enum(item.get("flag"), GUARDIAN_REPORT_FLAGS, ""),
                     **guardian_report_tech_fields(item.get("tech")), "ref": guardian_report_refs(item, valid)})
    tree = tree[:GUARDIAN_REPORT_CAPS["tree"]]
    ids = {node["id"] for node in tree}
    for node in tree:
        if node["parent"] not in ids or node["parent"] == node["id"]:
            node["parent"] = None
    return {"attack": attack[:GUARDIAN_REPORT_CAPS["attack"]], "timeline": timeline[:GUARDIAN_REPORT_CAPS["timeline"]],
            "tree": tree}


def guardian_report_command_name(command):
    token = command.strip().lstrip("!").split(None, 1)[0] if command.strip().lstrip("!") else ""
    return token


def guardian_report_normalize_close(obj, inp):
    valid, limits = {ev["id"] for ev in inp["evidence"]}, GUARDIAN_REPORT_LIMITS
    findings = [{"text": guardian_report_clip(item.get("text"), limits["finding"]), "ref": guardian_report_refs(item, valid)}
                for item in guardian_report_items(obj.get("findings"), 30)
                if guardian_report_clip(item.get("text"), limits["finding"])]
    actions = []
    for item in guardian_report_items(obj.get("actions"), 30):
        action = guardian_report_clip(item.get("action"), limits["action"])
        command = guardian_report_clip(item.get("cmd"), limits["action_cmd"])
        if not action or GUARDIAN_REPORT_BOOKKEEPING_PATTERN.search(action + " " + command):
            continue
        if command and guardian_report_command_name(command) not in inp["tool_names"]:
            command = ""
        priority = guardian_report_number(item.get("p"))
        actions.append({"p": min(3, max(1, int(priority))) if priority is not None else 3, "action": action,
                        "owner": guardian_report_enum(item.get("owner"), GUARDIAN_REPORT_OWNERS, "analyst"),
                        "approval": item.get("approval") not in (False, "false", "no", 0), "cmd": command})
    gaps = [guardian_report_clip(gap, limits["gap"]) for gap in (obj.get("gaps") if isinstance(obj.get("gaps"), list) else [])
            if guardian_report_clip(gap, limits["gap"])]
    return {"findings": findings[:GUARDIAN_REPORT_CAPS["findings"]], "actions": actions[:GUARDIAN_REPORT_CAPS["actions"]],
            "gaps": gaps[:GUARDIAN_REPORT_CAPS["gaps"]]}


def guardian_report_scrub(value):
    """Secrets masked in every string of the report (identifiers kept)."""
    if isinstance(value, str):
        return guardian_scrub_secrets(value, keep_identifiers=True)
    if isinstance(value, list):
        return [guardian_report_scrub(item) for item in value]
    if isinstance(value, dict):
        return {key: guardian_report_scrub(item) for key, item in value.items()}
    return value


def guardian_report_cited(report):
    ids = []
    for key in ("entities", "edges", "attack", "timeline", "tree", "findings"):
        for item in report.get(key) or []:
            for ref in item.get("ref") or []:
                if ref not in ids:
                    ids.append(ref)
    return ids


def guardian_report_unverified(report):
    """Items with no reference. A timeline event taken from the alert's own times counts as verified: the alert is its source."""
    return sum(1 for key in ("entities", "edges", "attack", "timeline", "tree", "findings")
               for item in report.get(key) or [] if not item.get("ref") and item.get("src") != GUARDIAN_REPORT_ALERT_SOURCE)


# --- the run -----------------------------------------------------------------------------------------------------

def guardian_report_generate(inp, prompts, max_calls, call_llm, charge, run_id="", tick=None, clock=time.time, now=None,
                             fingerprint=None, halted=None):
    """The three group calls, validation and merge. Pure apart from `call_llm(messages)`, `charge(turn)` and `halted()` (the
    kill switch, read before every call after the first), which tests replace.

    :return: the `Guardian.Report` record. It never raises: a failing group is recorded in ``errors`` and the others go on.
    """
    started = clock()
    errors, calls, tokens, cost, model = [], 0, 0, 0.0, ""
    report, entities, stopped = {}, [], False
    corrections, seeded = [], 0
    if not inp.get("fits", True):
        errors.append("the fixed text of the prompts ({:,} characters) does not fit the run's input budget ({:,} characters); "
                      "no model call was made".format(inp.get("fixed_chars", 0), inp.get("budget_chars", 0)))
        max_calls = 0
    for group in GUARDIAN_REPORT_GROUPS[:max_calls]:
        if stopped:
            break
        keys = GUARDIAN_REPORT_GROUP_KEYS[group]
        try:
            messages = guardian_report_messages(prompts, group, inp, inp["evidence_text"],
                                                [{"id": e["id"], "type": e["type"], "value": e["value"]} for e in entities]
                                                if group != "core" else None)
            obj = None
            for attempt in (0, 1):
                if calls and halted is not None and halted():
                    errors.append("{}: the kill switch is on, so the remaining calls were not made".format(group))
                    stopped = True
                    break
                calls += 1
                turn = call_llm(messages)
                usage = turn.get("usage") if isinstance(turn.get("usage"), dict) else {}
                tokens += int(guardian_report_number(usage.get("total_tokens"))
                              or (guardian_report_number(usage.get("prompt_tokens")) or 0)
                              + (guardian_report_number(usage.get("completion_tokens")) or 0))
                cost += charge(turn)
                model = turn.get("model") or model
                if not turn.get("ok"):
                    errors.append("{}: model call failed: {}".format(group, guardian_scrub_secrets(str(turn.get("error")))[:GUARDIAN_REPORT_ERROR_MAX_CHARS]))
                    break
                obj = guardian_report_extract_json(turn.get("content"), keys)
                if obj is not None:
                    break
                if attempt == 0:
                    messages = messages + [
                        {"role": "assistant", "content": str(turn.get("content") or "")[:GUARDIAN_REPORT_REPAIR_REPLY_MAX_CHARS]},
                        {"role": "user", "content": prompts["repair"]}]
                else:
                    errors.append("{}: the reply held no usable JSON, even after one repair request".format(group))
            if obj is None or stopped:
                continue
            if group == "core":
                part, dropped = guardian_report_normalize_core(obj, inp)
                entities = part["entities"]
                if dropped:
                    errors.append("core: {} entit{} not found in the evidence or the conclusion, dropped".format(
                        dropped, "y" if dropped == 1 else "ies"))
            elif group == "story":
                part = guardian_report_normalize_story(obj, inp, entities)
            else:
                part = guardian_report_normalize_close(obj, inp)
            report.update(part)
        except Exception as exc:  # a group must never take the others down
            errors.append("{}: {}".format(group, guardian_scrub_secrets(str(exc))[:GUARDIAN_REPORT_ERROR_MAX_CHARS]))
    built = None
    if report:
        built = {"v": GUARDIAN_REPORT_VERSION}
        built.update(inp["verdict"])
        built["severity"] = inp["recorded_severity"]
        built.update(report)
        try:
            corrections = guardian_report_validate_attack(built)
        except Exception as exc:  # the check must never cost the report
            errors.append("the ATT&CK check failed, ids are as the model wrote them: {}".format(
                guardian_scrub_secrets(str(exc))[:GUARDIAN_REPORT_ERROR_MAX_CHARS]))
            corrections = []
            for key in ("attack", "timeline", "tree"):
                for item in guardian_report_items(built.get(key), 100):
                    item.pop("tech_given", None)
        if not built.get("timeline") and inp.get("alert_times"):
            built["timeline"] = [{"t": row["t"], "event": row["event"], "src": GUARDIAN_REPORT_ALERT_SOURCE, "ents": [],
                                  "tech": "", "ref": []} for row in inp["alert_times"]]
            seeded = len(built["timeline"])
        built = guardian_report_scrub(built)
    refs = {}
    if built:
        evidence = {ev["id"]: ev for ev in inp["evidence"]}
        for ref in guardian_report_cited(built):
            refs[ref] = {"tool": guardian_report_clip(evidence[ref]["tool"], GUARDIAN_REPORT_LIMITS["ref_tool"]),
                         "summary": guardian_scrub_secrets(guardian_report_clip(evidence[ref]["args"], GUARDIAN_REPORT_LIMITS["ref_summary"]),
                                                           keep_identifiers=True)}
    return {"v": GUARDIAN_REPORT_VERSION, "run_id": str(run_id), "tick": tick, "fingerprint": fingerprint,
            "generated_at": now or guardian_report_iso_now(),
            "model": model, "calls": calls, "tokens": tokens, "cost_usd": round(cost, 6),
            "seconds": round(clock() - started, 1), "report": built, "refs": refs, "errors": errors,
            "attack_corrections": corrections, "timeline_from_alert": seeded, "verdict_techniques": {}}


def guardian_report_failure_record(run_id, tick, error, fingerprint=None):
    return {"v": GUARDIAN_REPORT_VERSION, "run_id": str(run_id or ""), "tick": tick, "fingerprint": fingerprint,
            "generated_at": guardian_report_iso_now(),
            "model": "", "calls": 0, "tokens": 0, "cost_usd": 0.0, "seconds": 0.0, "report": None, "refs": {},
            "errors": [guardian_scrub_secrets(str(error))[:GUARDIAN_REPORT_ERROR_MAX_CHARS]],
            "attack_corrections": [], "timeline_from_alert": 0, "verdict_techniques": {}}


def guardian_report_tool_names():
    names = []
    for item in guardian_ctx_read("ToolCatalog") or []:
        function = item.get("function") if isinstance(item, dict) else None
        if isinstance(function, dict) and isinstance(function.get("name"), str) and function["name"] not in names:
            names.append(function["name"])
    return names


def guardian_report_compacted(loop):
    if (guardian_report_number(loop.get("dropped_count")) or 0) > 0:
        return True
    return any(isinstance(m, dict) and m.get("guardian_checkpoint") for m in loop.get("messages") or [])


def guardian_report_audit(record, summary):
    """One `report_build` audit row. Never raises."""
    try:
        guardian_execute("GuardianAuditWrite", {
            "action": GUARDIAN_REPORT_ACTION, "target": record["run_id"][:200],
            "status": "ok" if record["report"] else "error", "actor": GUARDIAN_REPORT_ACTOR, "run_id": record["run_id"],
            "detail": json.dumps({
                "calls": record["calls"], "tokens": record["tokens"], "cost_usd": record["cost_usd"],
                "seconds": record["seconds"], "model": record["model"], "entities": summary["entities"],
                "techniques": summary["techniques"], "unverified": summary["unverified"],
                "attack_corrections": len(record.get("attack_corrections") or []),
                "verdict_techniques_fixed": sorted((record.get("verdict_techniques") or {})),
                "war_room_note": record.get("war_room_note") or "",
                "timeline_from_alert": record.get("timeline_from_alert") or 0, "errors": record["errors"][:6]})})
    except Exception as exc:  # the audit row must never stop the run
        demisto.error("GuardianReportBuild: audit write failed: {}".format(exc))


def guardian_report_summary(record):
    report = record.get("report") or {}
    techniques = {item.get("tech") for key in ("attack", "timeline") for item in report.get(key) or [] if item.get("tech")}
    return {"entities": len(report.get("entities") or []), "techniques": len(techniques),
            "unverified": guardian_report_unverified(report)}


def guardian_report_readable(record, summary):
    row = {"Calls": record["calls"], "Seconds": record["seconds"], "Entities": summary["entities"],
           "Techniques": summary["techniques"], "Unverified items": summary["unverified"],
           "Errors": guardian_report_defang("; ".join(record["errors"])) if record["errors"] else "none"}
    if not record["report"]:
        return tableToMarkdown("Guardian report: not built (the page shows the assessment card)", [row], headers=list(row))
    text = tableToMarkdown("Guardian report", [row], headers=list(row))
    if record.get("timeline_from_alert"):
        text += "\nThe model returned no timeline: {} event(s) were taken from the alert's own times.\n".format(record["timeline_from_alert"])
    for name, label in (("loop", "the verdict in the run state"), ("field", "the issue's ATT&CK techniques field")):
        change = (record.get("verdict_techniques") or {}).get(name)
        if change:
            text += "\nCorrected {}: {} -> {} ({}).\n".format(
                label, guardian_report_defang(", ".join(change["given"])) or "none", ", ".join(change["used"]) or "none",
                guardian_report_defang(change.get("status")) or "not written")
    corrections = record.get("attack_corrections") or []
    if corrections:
        text += "\n" + tableToMarkdown(
            "ATT&CK corrections (ATT&CK v{})".format(GUARDIAN_ATTACK_VERSION),
            [{"Given": guardian_report_defang(c["given"]), "Used": c["used"] or "(id dropped)", "Reason": c["reason"]} for c in corrections],
            headers=["Given", "Used", "Reason"])
    return text


def guardian_report_clear():
    """Delete `Guardian.Report`, so a report of an earlier run cannot be shown. Never raises."""
    try:
        guardian_execute("DeleteContext", {"key": "{}.{}".format(GUARDIAN_CONTEXT_NAMESPACE, GUARDIAN_REPORT_CONTEXT_KEY)})
    except Exception as exc:
        demisto.debug("GuardianReportBuild: could not clear the old report: {}".format(exc))


def guardian_report_job_source(incident):
    """The incident's `guardiantriggersource` when it names a scheduled Job (it starts with ``job:``), else ``""``."""
    source = guardian_report_dict(incident.get("CustomFields")).get("guardiantriggersource")
    source = source.strip() if isinstance(source, str) else ""
    return source if source.lower().startswith(GUARDIAN_REPORT_JOB_TRIGGER_PREFIX) else ""


def guardian_report_int(value):
    """A whole number from an int, a float or a numeric string; ``None`` otherwise (a boolean is not a tick)."""
    number = guardian_report_number(value.strip() or None) if isinstance(value, str) else guardian_report_number(value)
    return int(number) if number is not None and number == int(number) else None


def guardian_report_run_all():
    """Read the run, build the report, write `Guardian.Report`, audit and note. Returns the readable note."""
    settings = guardian_report_read_settings()
    incident = guardian_report_dict(demisto.incident())
    if not settings["enabled"]:
        guardian_report_clear()
        return "Guardian report: turned off (`report_enabled` is false in `guardian_settings`). No report was built."
    job = guardian_report_job_source(incident)
    if job:
        guardian_report_clear()
        return ("Guardian report: skipped, this run was started by a scheduled Job ({}), which covers the whole queue and has "
                "no single incident to report on. No model call was made.".format(guardian_report_clip(job, 40)))
    if guardian_report_kill_switch_on():
        guardian_report_clear()
        return "Guardian report: the kill switch is on, so no model call was made and no report was built."
    loop = guardian_report_dict(guardian_ctx_read("Loop"))
    run_id = str(loop.get("run_id") or incident.get("id") or "")
    tick = guardian_report_int(loop.get("tick"))
    fingerprint = loop.get("last_assistant_fingerprint") if isinstance(loop.get("last_assistant_fingerprint"), str) else None
    if not loop:
        record = guardian_report_failure_record(run_id, tick, "there is no Guardian.Loop run state in this incident's context")
    else:
        prompts, _source = guardian_report_load_prompts()
        archive = guardian_report_load_archive(run_id, tick, guardian_report_compacted(loop), loop.get("session_id"))
        inp = guardian_report_inputs(incident, loop, guardian_report_dict(guardian_ctx_read("Triage")),
                                     guardian_report_dict(guardian_ctx_read("TriageApply")), guardian_report_tool_names(),
                                     archive, prompts, guardian_report_dict(guardian_ctx_read("Evidence")))
        params = guardian_report_dict(loop.get("model_params"))
        routed = params.get("model") if params.get("routed") is True and not loop.get("model_route_dropped") else None
        routed = routed.strip() if isinstance(routed, str) and routed.strip() else None
        record = guardian_report_generate(
            inp, prompts, settings["max_calls"], lambda messages: guardian_report_call_llm(messages, routed),
            lambda turn: guardian_report_charge(turn, run_id), run_id=run_id, tick=tick,
            fingerprint=fingerprint, halted=guardian_report_kill_switch_on)
    # The kill switch is read again here, after the model calls: one thrown while they ran also stops the writes below.
    halted = bool(loop) and guardian_report_kill_switch_on()
    if halted:
        record["errors"].append("the kill switch is on, so the verdict's technique lists were not corrected and no War Room note was posted")
    if loop and not halted:
        try:
            change = guardian_report_fix_verdict_techniques(loop, incident, record["attack_corrections"])
            if change:
                record["verdict_techniques"] = {name: dict(entry) for name, entry in change.items()}
                for name, status in guardian_report_write_verdict_techniques(change, loop, incident.get("id")).items():
                    record["verdict_techniques"][name]["status"] = status
        except Exception as exc:  # the report is already built; this is a correction on top of it
            demisto.error("GuardianReportBuild: could not correct the verdict's techniques: {}".format(exc))
    record["war_room_note"] = "none" if halted else guardian_report_post_note(record) if settings["note_enabled"] else "off"
    demisto.setContext("{}.{}".format(GUARDIAN_CONTEXT_NAMESPACE, GUARDIAN_REPORT_CONTEXT_KEY), record)
    summary = guardian_report_summary(record)
    guardian_report_audit(record, summary)
    return guardian_report_readable(record, summary)


def main():
    try:
        note = guardian_report_run_all()
    except Exception as exc:  # never raise: the page falls back to the assessment card
        demisto.error("GuardianReportBuild: failed: {}".format(exc))
        record = guardian_report_failure_record("", None, exc)
        try:
            incident = guardian_report_dict(demisto.incident())
            loop = guardian_report_dict(guardian_ctx_read("Loop"))
            record["run_id"] = str(loop.get("run_id") or incident.get("id") or "")
            record["tick"] = guardian_report_int(loop.get("tick"))
            demisto.setContext("{}.{}".format(GUARDIAN_CONTEXT_NAMESPACE, GUARDIAN_REPORT_CONTEXT_KEY), record)
        except Exception as inner:
            demisto.error("GuardianReportBuild: could not write the failure record: {}".format(inner))
        note = "Guardian report: not built ({}). The page shows the assessment card.".format(record["errors"][0])
    return_results(CommandResults(readable_output=note, ignore_auto_extract=True))


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
