"""GuardianHealthCheck -- a self-test an operator runs in the War Room after an install or an upgrade (Cortex platform). Operator-owned: the model never calls it.

It checks that the whole package is present and working, that the model answers, and that the core scripts and the
security gate behave, then returns ONE markdown report: every check as PASS, WARN, FAIL or SKIP with a one-line detail, and,
for every WARN and FAIL, the likely cause and the fix. `Guardian.HealthCheck` holds a short summary (status, counts, the
failed checks, time, edition).

Sections, in order:

1. Package content -- the automations, playbooks, Lists, issue fields, issue types and layouts (Jobs are not checked: they are not available on every tenant). A manifest below names every item the pack ships; the tenant is asked with a
   handful of read-only calls (one search per kind). A missing item is a FAIL; an extra `Guardian*` item is a WARN.
2. Lists valid -- every JSON control list parses, none is a pasted wrapper, and the lists agree with one another
   (routes -> skills, skills index -> skill lists, routing models -> model catalogue, allowlist against denylist, and the XQL templates are well formed).
3. Integrations -- exactly one Guardian model provider instance enabled, its last error, the Core REST API instance, the XQL query command.
4. Model -- `GuardianModelProfileCheck` (read-only), then one tiny `guardian-llm-chat` call, then one per routed model.
5. Core scripts -- each run read-only through `executeCommand`.
6. Security gate -- through `GuardianToolBridge`, the way the reasoning loop calls it: one allowed read-only tool must come
   back `status=ok` and one denylisted script `status=denied`.
7. Summary.

What it NEVER does: run GuardianToolRegistryRefresh; write, create or delete a List; toggle the kill switch; create, enable or
run a Job or a playbook; approve or deny anything; change an issue field. It executes only the commands in
GUARDIAN_HC_COMMANDS and posts only to the read-only search URIs in GUARDIAN_HC_REST_POST_URIS (and gets only the URIs in
GUARDIAN_HC_REST_GET_URIS); tests pin all three sets. The scripts it runs may write their own context keys, and the bridge
and `GuardianModelChoice` write their usual audit rows; the health check itself writes nothing. It runs XQL only when include_xql is true: one query with `| limit 1` over a 1-hour window.

Model calls: at most 1 + the distinct routed models, never more than `max_model_calls` (default 4, cap 6), each a tiny prompt
with a hard `timeout`. The `guardian-llm-chat` contract has no max-tokens argument, so the prompt is what keeps the answer
short. The cost is computed from `guardian_pricing` and shown; it is not added to the cost ledger.

Every check is isolated: an exception is that check's FAIL with the error text. The script never raises; it always returns
the report.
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

#: DBotScore integer -> label, the only four values Cortex platform's reputation model
#: defines. Anything else (out of range / not an int) maps to "Unknown".
GUARDIAN_DBOT_LABELS = {0: "Unknown", 1: "Good", 2: "Suspicious", 3: "Bad"}

#: The Go zero-value timestamp Cortex platform stores in `dueDate` when no SLA timer is
#: running. Any timestamp starting with this prefix means "no SLA", not a
#: real date in the year 1 — treat it as null or it poisons date sorts.
GUARDIAN_NO_SLA_DATE_PREFIX = "0001-01-01"

#: Context namespace every Guardian read/write lives under, so Guardian's
#: incident-scoped state can never collide with another pack's Context keys.
GUARDIAN_CONTEXT_NAMESPACE = "Guardian"

#: Cortex platform entry Type for an error War Room entry (`entryTypes['error']` in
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
    """Run a Cortex platform command via ``demisto.executeCommand`` with the Guardian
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

    :param command: The Cortex platform command / script name to run (e.g. ``"ip"``,
        ``"setIncident"``).
    :type command: ``str``
    :param args: Command arguments.
    :type args: ``dict``
    :param using: Optional integration instance name to pin the command to
        (passed through as the ``using`` arg Cortex platform recognizes).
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
    """Project a raw Cortex platform incident object down to Guardian's 9-field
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
    """Normalize a Cortex platform SLA/``dueDate`` timestamp.

    Cortex platform stores the Go zero-value ``"0001-01-01T00:00:00Z"`` in ``dueDate``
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
    """POST `body_obj` (JSON-serialized here) to Cortex platform's own REST API at
    `uri`, via the Core REST API integration.

    Tries ``demisto-api-post`` first, falling back to ``core-api-post`` only
    when the FIRST attempt's error text suggests the command itself isn't
    registered on this server (e.g. the "was not found in module" or "Unsupported Command"
    wording the server emits for an unknown or unconfigured command) or the raw
    `executeCommand` call itself raised. Any OTHER failure (an HTTP 4xx/5xx
    the API itself returned, an optimistic-lock error, an auth failure) is a
    real error that is surfaced as-is -- never masked behind a second, blind
    attempt with the other command name.

    :param uri: The Cortex platform REST path, e.g. ``"/incidents/search"``,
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


def guardian_set_incident_fields(incident_id, fields):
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
    :return: A :func:`guardian_envelope`; ``data`` on success is
        ``{"id": incident_id, "fields": fields}``.
    :rtype: ``dict``
    """
    if not incident_id:
        return guardian_envelope(False, error="guardian_set_incident_fields: missing incident_id")
    if not fields:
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
        custom_fields = incident.get("CustomFields")
        custom_fields = dict(custom_fields) if isinstance(custom_fields, dict) else {}
        custom_fields.update(fields)
        incident["CustomFields"] = custom_fields

        write_result = _guardian_rest_post("/incident", incident)
        if write_result["ok"]:
            return guardian_envelope(True, data={"id": incident_id, "fields": fields})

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


#: Prefix that marks a command argument as base64-encoded JSON (``b64:<base64 of the UTF-8 JSON text>``).
#: XSIAM (unlike Cortex platform) damages a JSON string argument that carries deeply nested backslash escapes --
#: which a tool result holding a stringified REST response does: a 58 KB ``messages`` argument failed with
#: "Expecting ',' delimiter" although the same text is valid JSON. Base64 contains no backslashes or quotes,
#: so it passes through untouched. Every consumer that parses a JSON argument accepts either form.
GUARDIAN_B64_ARG_PREFIX = "b64:"


def guardian_arg_encode(value):
    """Encode a JSON-serializable value as a ``b64:`` command argument (see GUARDIAN_B64_ARG_PREFIX)."""
    import base64  # defensive local import, like guardian_execute's json import
    import json

    raw = json.dumps(value, default=str).encode("utf-8")
    return GUARDIAN_B64_ARG_PREFIX + base64.b64encode(raw).decode("ascii")


def guardian_arg_decode(raw):
    """Decode a command argument that is either plain JSON text or a ``b64:`` argument.

    :param raw: The argument value as received (a string, or an already-parsed list/dict, which is returned as is).
    :return: The parsed value.
    :raises ValueError: when the text is not valid JSON (or valid base64 of JSON).
    """
    import base64
    import json

    if not isinstance(raw, str):
        return raw
    if raw.startswith(GUARDIAN_B64_ARG_PREFIX):
        try:
            return json.loads(base64.b64decode(raw[len(GUARDIAN_B64_ARG_PREFIX):]).decode("utf-8"))
        except Exception as exc:  # binascii.Error, UnicodeDecodeError and JSON errors alike
            raise ValueError("invalid b64 argument: {}".format(exc))
    return json.loads(raw)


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

#: The severities `core-update-issue` accepts, lowest first.
GUARDIAN_TRIAGE_SEVERITIES = ("low", "medium", "high", "critical")

#: The investigation type that means "none of the others fits".
GUARDIAN_TRIAGE_OTHER = "other"

GUARDIAN_TRIAGE_DOMAINS = ("detection", "posture")

#: The entity lists a triage block may carry. Anything else under `key_entities` is dropped.
GUARDIAN_TRIAGE_ENTITY_KEYS = ("identities", "ips", "resources", "assets", "hosts", "hashes")
GUARDIAN_TRIAGE_ENTITY_MAX_ITEMS = 10
#: An entity longer than this is dropped, never cut off: a truncated identifier names nothing, and a lookup given one
#: reads as a clean "no entries". 512 covers a long cloud resource id (an Azure VM scale-set instance id runs past 250).
GUARDIAN_TRIAGE_ENTITY_MAX_CHARS = 512
GUARDIAN_TRIAGE_SUMMARY_MIN_CHARS = 20
GUARDIAN_TRIAGE_SUMMARY_MAX_CHARS = 300
GUARDIAN_TRIAGE_NEXT_STEP_MAX_CHARS = 300
#: The optional `analysis` (what the model saw and why it rated the issue so) and `recommendations` (short next
#: actions). A malformed or missing value is treated as absent; it never makes a block invalid.
GUARDIAN_TRIAGE_ANALYSIS_MAX_CHARS = 800
GUARDIAN_TRIAGE_RECOMMENDATION_MAX_CHARS = 200
GUARDIAN_TRIAGE_RECOMMENDATIONS_MAX_ITEMS = 5
#: The optional `complexity` of the investigation the issue needs. GuardianModelChoice picks the investigation model by
#: it. Any other value is read as absent.
GUARDIAN_TRIAGE_COMPLEXITIES = ("low", "medium", "high")

GUARDIAN_TRIAGE_DEFAULT_TYPES = [
    {"name": "identity_threat",
     "description": "Sign-in anomaly, credential use or session abuse by a person or service identity.",
     "domains": ["detection"], "sub_playbook": "GuardianTriageIdentityThreat", "skill": "cortex_detection_investigation"},
    {"name": "cloud_change",
     "description": "A person or identity changed cloud network, IAM or storage configuration.",
     "domains": ["detection"], "sub_playbook": "GuardianTriageCloudChange", "skill": "cortex_detection_investigation"},
    {"name": "endpoint_threat",
     "description": "Malware, suspicious execution or persistence on a host.",
     "domains": ["detection"], "sub_playbook": "GuardianTriageEndpointThreat", "skill": "cortex_detection_investigation"},
    {"name": "data_exposure",
     "description": "Public or over-shared data, unusual data access or exfiltration.",
     "domains": ["detection", "posture"], "sub_playbook": "GuardianTriageDataExposure",
     "skill": {"detection": "cortex_detection_investigation", "posture": "cortex_posture_misconfiguration"}},
    {"name": "misconfiguration",
     "description": "A cloud (CSPM) or Kubernetes policy finding: a setting that is wrong.",
     "domains": ["posture"], "sub_playbook": "GuardianTriageMisconfiguration", "skill": "cortex_posture_misconfiguration"},
    {"name": "vulnerability",
     "description": "A known CVE on a host, image or package.",
     "domains": ["posture"], "sub_playbook": "GuardianTriageVulnerability", "skill": "cortex_vulnerability_triage"},
    {"name": "code_risk",
     "description": "Infrastructure-as-code, secrets or package operational risk found in code.",
     "domains": ["posture"], "sub_playbook": "GuardianTriageCodeRisk", "skill": "cortex_vulnerability_triage"},
    {"name": "excessive_privilege",
     "description": "CIEM finding: admin or unused permissions on an identity or role.",
     "domains": ["posture"], "sub_playbook": "GuardianTriageExcessivePrivilege", "skill": "cortex_identity_risk"},
    {"name": "attack_path",
     "description": "A graph attack path from an entry point to a sensitive asset.",
     "domains": ["posture"], "sub_playbook": "GuardianTriageAttackPath", "skill": "cortex_attack_path"},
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
    """``key_entities`` reduced to the six known lists of plain, bounded, de-duplicated strings. A value that is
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

    Whether the type fits the issue's domain is NOT decided here: that is GuardianTriageResult's call, not the model's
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


# --- Guardian's section of an issue's description ------------------------------------------------------------------
# GuardianIssueSummary appends one section to the end of an issue's description, behind this marker line. The evidence
# packet drops that section again (see GuardianIssueEvidence), so the model never reads Guardian's own earlier
# conclusion back as if it were evidence about the issue.

GUARDIAN_ISSUE_SECTION_MARKER = "--- Guardian (automated) ---"
#: What GuardianIssueSummary puts between the original text and the marker.
GUARDIAN_ISSUE_SECTION_GAP = "\n\n"


def guardian_split_issue_section(text):
    """``(original, section)``: the description text above the Guardian section, exactly as it was before the section
    was appended, and the section itself (the marker line to the end; empty when there is none). The gap the writer put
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
    """``value`` with Guardian's description section removed from every string in it (dicts and lists are walked, up to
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


def guardian_session_view(incident_id):
    """The session on this incident, for the commands that talk to it (`!guardian-chat`, `!guardian-compact`, `!guardian-stop`): the
    context copy `Guardian.Loop`. Returns ``{"found", "readable", "status", "owned", "record", "state", "heartbeat"}`` in the shape the
    Cortex XSOAR 6 pack's version has, where the session may live in a List: here `found` is False when there is no session, `owned`
    and `record` are always False and ``None``, `state` is the context copy and `heartbeat` is when it last saved."""
    loop = guardian_ctx_read(GUARDIAN_RUN_STATE_CONTEXT_KEY)
    if isinstance(loop, dict) and isinstance(loop.get("status"), str) and loop["status"]:
        return {"found": True, "readable": True, "status": loop["status"], "owned": False, "record": None, "state": loop,
                "heartbeat": loop.get("heartbeat")}
    return {"found": False, "readable": True, "status": None, "owned": False, "record": None, "state": None, "heartbeat": None}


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

# These runtime Lists are operator/control-plane state even though Cortex platform must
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
#: creation: Cortex platform's real `createList` command CREATES-OR-OVERWRITES --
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
        # Cortex XSIAM native response, endpoint-action and tenant-write commands (core-*/xdr-*). Anything that is not
        # a read (get/list/search/query) is held at the destructive tier; the allowlist and policy still decide whether it
        # can run at all. Endpoint TAG commands are deliberately left out: a tag is a reversible label, and
        # xdr-endpoint-tag-add is the one command blessed for pre-approved autonomy (soft tier, as on Cortex platform).
        "core-add-assessment-profile",
        "core-add-exclusion",
        "core-add-indicator-rule",
        "core-allowlist-files",
        "core-api-delete",
        "core-api-download",
        "core-api-file-attachment-delete",
        "core-api-file-check",
        "core-api-file-delete",
        "core-api-file-upload",
        "core-api-get",
        "core-api-install-packs",
        "core-api-multipart",
        "core-api-post",
        "core-api-put",
        "core-appsec-remediate-issue",
        "core-block-ip",
        "core-blocklist-files",
        "core-create-appsec-policy",
        "core-create-distribution",
        "core-create-endpoint-policy",
        "core-create-windows-exploit-profile",
        "core-create-windows-malware-profile",
        "core-delete-endpoint-policy",
        "core-delete-endpoints",
        "core-delete-exclusion",
        "core-delete-incidents",
        "core-delete-profile",
        "core-enable-scanners",
        "core-endpoint-alias-change",
        "core-endpoint-scan",
        "core-endpoint-scan-abort",
        "core-endpoint-scan-quick-action",
        "core-execute-command",
        "core-iocs-create-sync-file",
        "core-iocs-disable",
        "core-iocs-enable",
        "core-iocs-push",
        "core-iocs-set-sync-time",
        "core-iocs-sync",
        "core-isolate-endpoint",
        "core-isolate-endpoint-quick-action",
        "core-quarantine-files",
        "core-quarantine-files-quick-action",
        "core-remove-allowlist-files",
        "core-remove-blocklist-files",
        "core-report-incorrect-wildfire",
        "core-restore-file",
        "core-restore-file-quick-action",
        "core-retrieve-files",
        "core-retrieve-files-quick-action",
        "core-run-playbook",
        "core-run-script",
        "core-run-script-agentix",
        "core-run-script-delete-file",
        "core-run-script-execute-commands",
        "core-run-script-file-exists",
        "core-run-script-kill-process",
        "core-run-snippet-code-script",
        "core-script-run",
        "core-script-run-quick-action",
        "core-send-endpoint-heartbeat",
        "core-terminate-causality",
        "core-terminate-causality-quick-action",
        "core-terminate-process",
        "core-unisolate-endpoint",
        "core-update-case",
        "core-update-endpoint-version",
        "core-update-issue",
        "core-update-windows-exploit-profile",
        "core-update-windows-malware-profile",
        "xdr-allowlist-files",
        "xdr-blacklist-files",
        "xdr-create-distribution",
        "xdr-endpoint-alias-change",
        "xdr-endpoint-scan",
        "xdr-endpoint-scan-abort",
        "xdr-endpoint-unisolate",
        "xdr-file-exist-script-execute",
        "xdr-file-restore",
        "xdr-file-retrieve",
        "xdr-insert-cef-alerts",
        "xdr-insert-parsed-alert",
        "xdr-remove-allowlist-files",
        "xdr-remove-blocklist-files",
        "xdr-remove-user-role",
        "xdr-replace-featured-field",
        "xdr-restore-file",
        "xdr-retrieve-files",
        "xdr-run-script-delete-file",
        "xdr-run-script-execute-commands",
        "xdr-run-script-file-exists",
        "xdr-run-script-kill-process",
        "xdr-run-snippet-code-script",
        "xdr-script-commands-execute",
        "xdr-script-run",
        "xdr-snippet-code-script-execute",
        "xdr-update-alert",
        "xdr-update-incident",
        "xdr-whitelist-files",
        "xdr-xql-add-dataset",
        "xdr-xql-delete-dataset",
        "xdr-xql-lookup-add-data",
        "xdr-xql-lookup-get-data",
        "xdr-xql-lookup-remove-data",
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

    :param list_name: The Cortex platform List name.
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
        # Whitespace-normalize ONLY -- NOT lowercased. Cortex platform list names are
        # case-SENSITIVE server-side, so lowercasing here would silently
        # treat two distinct real Lists (e.g. "Guardian_Policy" vs.
        # "guardian_policy") as the same one, which could deny a legitimate
        # call against an unrelated, differently-cased list. A leading/
        # trailing space, on the other hand, has no such legitimate use --
        # Cortex platform resolves the list server-side by exact name, so " guardian_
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
    `demisto-api-post {uri, body}` call reaching Cortex platform's entire REST API.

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


GUARDIAN_HC_EDITION = "cortex"
GUARDIAN_HC_CONTEXT_KEY = "HealthCheck"
GUARDIAN_HC_DEFAULT_MODEL_CALLS = 4
GUARDIAN_HC_MAX_MODEL_CALLS = 6
GUARDIAN_HC_MODEL_CALL_TIMEOUT = 60
GUARDIAN_HC_MODEL_PROMPT = "Reply with the single word OK."
GUARDIAN_HC_MAX_NAMES_SHOWN = 12
#: The whole check stops starting new work after this many seconds, so a slow tenant still gets a report: an operator's
#: Playground command is killed at about 300 s, and that kill cannot be caught.
GUARDIAN_HC_BUDGET_SECONDS = 200
#: A model call is not started with less than this left, and its `timeout` never runs past the budget.
GUARDIAN_HC_MODEL_CALL_RESERVE_SECONDS = 10
#: The routing table of the pack (its skills must exist) and the settings keys every shipped `guardian_settings` has.
GUARDIAN_HC_ROUTES_LIST = "guardian_issue_routes"
GUARDIAN_HC_SETTINGS_KEYS = ("model_tier", "max_repeats", "approval_sla_minutes", "audit_retention_days", "job_guard_max_consecutive_failures",
                             "awaiting_minutes", "report_note_enabled", "subagent_time_budget_seconds",
                             "clear_to_percent", "history_file_min_bytes")

#: The triage skill the read-only skill check loads, and the same skill the bridge probe asks for.
GUARDIAN_HC_TRIAGE_SKILL = "cortex_triage"
#: The script that routes the current issue, and the duplicate check; both run only inside an issue.
GUARDIAN_HC_ROUTE_SCRIPT = "GuardianIssueRoute"
GUARDIAN_HC_DUPLICATE_SCRIPT = "GuardianIssueDuplicateCheck"
#: The denylisted operator script the bridge probe asks for. It must be on the shipped denylist and harmless if the gate
#: ever failed: GuardianModelChoice only reads `guardian_model_routing` and writes its own context key.
GUARDIAN_HC_DENY_PROBE = "GuardianModelChoice"
GUARDIAN_HC_DENY_PROBE_ARGS = {"stage": "triage"}

#: Every command the health check may execute (`executeCommand`). Read-only by construction: reads of Lists and context,
#: the read-only core scripts, one model call, the bridge probes, and the Core REST API search and get calls.
GUARDIAN_HC_COMMANDS = frozenset((
    "getList", "guardian-llm-chat", "GuardianToolBridge", "GuardianModelProfileCheck", "GuardianKillSwitchCheck",
    "GuardianJobGuardCheck", "GuardianSkillRead", "GuardianPromptBuilder", "GuardianModelChoice",
    GUARDIAN_HC_ROUTE_SCRIPT, GUARDIAN_HC_DUPLICATE_SCRIPT,
    "GuardianXQL",
)) | frozenset(_GUARDIAN_REST_POST_COMMANDS) | frozenset(command[:-len("post")] + "get" for command in _GUARDIAN_REST_POST_COMMANDS)
#: The only URIs it posts to: search endpoints, which read.
GUARDIAN_HC_REST_POST_URIS = frozenset((
    "/settings/integration/search", "/automation/search", "/playbook/search", "/jobs/search",
))
#: The only URIs it gets.
GUARDIAN_HC_REST_GET_URIS = frozenset(("/lists/names", "/incidentfields", "/incidenttype", "/incidenttypes/export", "/layouts",
                                       "/reputation", "/indicatorfields"))

#: Lists the platform and the scripts create while Guardian runs (not shipped in the pack, so not "unknown").
GUARDIAN_HC_RUNTIME_LISTS = frozenset((
    "guardian_run_dispatch_counts", "guardian_intake_sweep_last_narration", "guardian_model_profile", "guardian_kill_switch", "guardian_tool_allowlist_runtime",
    "guardian_approvals_ledger", "guardian_audit", "guardian_tool_available", "guardian_skills_crud_index",
    "guardian_memory", "guardian_cost_ledger", "guardian_jobs_registry", "guardian_seed_version",
    "guardian_model_calibration", "guardian_eval_cases_runtime", "guardian_eval_results", "guardian_dropped_transcript_archive",
    "guardian_seed_snapshots",
))
#: Prefixes of lists an operator adds on purpose (their own skills) and of run-time shards (one audit List per day).
GUARDIAN_HC_OPERATOR_LIST_PREFIXES = ("guardian_skill_", "guardian_audit_shard_")

#: Everything the pack ships, by name. A test compares each constant with the pack's folders and fails on drift.
GUARDIAN_HC_SCRIPTS = (
    "GuardianAskAnalyst", "GuardianAuditWrite", "GuardianBootstrap", "GuardianButtonApprove",
    "GuardianButtonApproveCredential", "GuardianButtonCompact", "GuardianButtonDeny", "GuardianButtonPause",
    "GuardianButtonReply", "GuardianButtonResume", "GuardianCaseCapture", "GuardianCaseNote", "GuardianCommon",
    "GuardianCompact", "GuardianContainmentSimulate", "GuardianContentBackup", "GuardianCostLedger",
    "GuardianDiagnostics", "GuardianEval", "GuardianEvalHarvest", "GuardianEvidenceRead", "GuardianHealthCheck", "GuardianHousekeeping",
    "GuardianIntakeHygiene", "GuardianIssueDuplicateCheck", "GuardianIssueEvidence", "GuardianIssueRoute",
    "GuardianIssueSummary", "GuardianJobGuard", "GuardianJobGuardCheck", "GuardianKBSearch", "GuardianKillSwitchCheck",
    "GuardianLayoutAssessment", "GuardianLayoutAssessmentFindings", "GuardianLayoutAssessmentStory",
    "GuardianLayoutRecommendedActions", "GuardianLayoutSocAgentMemory", "GuardianLayoutSocAgentPersona",
    "GuardianLayoutSocAgentTools", "GuardianLayoutToolLedger", "GuardianLayoutTrace", "GuardianLookup", "GuardianMemory",
    "GuardianModelChoice", "GuardianModelProfileCheck", "GuardianModelProfileUpdate", "GuardianPing",
    "GuardianPlanApprove", "GuardianPlaybookMonitor", "GuardianPromptBuilder", "GuardianReasoningTick",
    "GuardianReportBuild", "GuardianRunCapture", "GuardianSeedContent", "GuardianSimulateIncidents", "GuardianSkillRead",
    "GuardianSkillsCRUD",
    "GuardianSocAgentApplyToolPolicy", "GuardianSocAgentCreateInvestigation", "GuardianSocAgentExportConfiguration",
    "GuardianSocAgentReadiness", "GuardianSocAgentReadinessCheck", "GuardianSocAgentSetState",
    "GuardianSocAgentValidateToolPolicy", "GuardianSubagentDispatch", "GuardianToolBridge", "GuardianToolCatalogBuilder",
    "GuardianToolRegistryRefresh", "GuardianTriageApply", "GuardianTriageResult", "GuardianWidgetApprovalsQueue",
    "GuardianWidgetCost", "GuardianWidgetEventFeed", "GuardianWidgetLoopHealth", "GuardianWidgetToolLedger",
    "GuardianXQL", "guardian-approvals", "guardian-approve", "guardian-chat", "guardian-compact", "guardian-cost", "guardian-deny",
    "guardian-help", "guardian-killswitch", "guardian-ledger", "guardian-model", "guardian-plan", "guardian-probe-model", "guardian-stop", "guardian-tools", "guardian-trace"
)

GUARDIAN_HC_PLAYBOOKS = (
    "GuardianAgentLoop", "GuardianApprovalGate", "GuardianCaseCapture", "GuardianEvalHarvest", "GuardianEvalInvestigate",
    "GuardianEvalScore", "GuardianHousekeeping", "GuardianInvestigateIssue", "GuardianModelAdaptation",
    "GuardianSubagentRunner", "GuardianTriageAndInvestigateIssue", "GuardianTriageAttackPath",
    "GuardianTriageCloudChange", "GuardianTriageCodeRisk", "GuardianTriageDataExposure", "GuardianTriageEndpointThreat",
    "GuardianTriageExcessivePrivilege", "GuardianTriageIdentityThreat", "GuardianTriageMisconfiguration",
    "GuardianTriageOther", "GuardianTriageVulnerability"
)

#: The playbooks that stay for one release as deprecated copies; an incident type that still runs one is named by the check.
GUARDIAN_HC_DEPRECATED_SUFFIX = " (no scheduling)"
GUARDIAN_HC_DEPRECATED_PLAYBOOKS = tuple(name for name in GUARDIAN_HC_PLAYBOOKS if name.endswith(GUARDIAN_HC_DEPRECATED_SUFFIX))

GUARDIAN_HC_JSON_LISTS = (
    "guardian_issue_routes", "guardian_kb_soc_investigation", "guardian_model_catalog", "guardian_model_routing",
    "guardian_persona", "guardian_policy", "guardian_preapproved", "guardian_pricing", "guardian_prompt_head",
    "guardian_prompt_report", "guardian_prompt_tail", "guardian_settings", "guardian_skills_index",
    "guardian_tool_allowlist", "guardian_tool_denylist", "guardian_triage_types", "guardian_xql_templates"
)

GUARDIAN_HC_MARKDOWN_LISTS = (
    "guardian_skill_build_cortex_playbook", "guardian_skill_cortex_attack_path",
    "guardian_skill_cortex_case_investigation", "guardian_skill_cortex_data_health",
    "guardian_skill_cortex_detection_investigation", "guardian_skill_cortex_identity_risk",
    "guardian_skill_cortex_issue_reference", "guardian_skill_cortex_posture_misconfiguration",
    "guardian_skill_cortex_triage", "guardian_skill_cortex_vulnerability_triage", "guardian_skill_cortex_xql"
)

GUARDIAN_HC_FIELDS = (
    "guardianapprovalmode", "guardianapprovalsrequested", "guardianattacktechniques", "guardianblastradius",
    "guardianconfidence", "guardiancostusd", "guardianevalrunlabel", "guardiangateaction", "guardianheartbeat",
    "guardianmodel", "guardianrunstatus", "guardiantickcount", "guardiantoolcalls", "guardiantoolfailures",
    "guardiantoolsused", "guardiantriggersource", "guardianverdict"
)

GUARDIAN_HC_TYPES = (
    "Guardian Agent Run", "Guardian Eval Case"
)

GUARDIAN_HC_LAYOUTS = (
    "GuardianAgentRunLayout", "GuardianSocAgentLayout"
)

GUARDIAN_HC_JOBS = (
    "GuardianCaseCapture", "GuardianEvalHarvest", "GuardianEvalScore", "GuardianHousekeeping", "GuardianIntakeSweep",
    "GuardianModelAdaptation"
)

GUARDIAN_HC_HOUSEKEEPING = "GuardianHousekeeping"
GUARDIAN_HC_INTAKE_SWEEP = "GuardianIntakeSweep"

GUARDIAN_HC_INDICATOR_TYPES = ("SOC Agent",)

GUARDIAN_HC_INDICATOR_FIELDS = (
    "indicator_socagentlasthealthcheck", "indicator_socagentmemorypolicy", "indicator_socagentmodelintegration",
    "indicator_socagentoperatorguide", "indicator_socagentowner", "indicator_socagentpersona", "indicator_socagentpolicyrevision",
    "indicator_socagentstate", "indicator_socagenttoolapprovals", "indicator_socagenttoolpolicy"
)

#: Content an edition may leave out as a whole class, with the label it is reported under. The same package can be installed
#: without layouts, Jobs and the SOC Agent indicator flow: a class of which NOTHING is installed is reported as "not in this
#: edition" (SKIP); a class of which SOME is installed and the rest is missing is a FAIL. Nothing here is patched at build time:
#: it is read off what is installed.
GUARDIAN_HC_OPTIONAL_SCRIPTS = (
    ("layout sections", ("GuardianLayoutAssessment", "GuardianLayoutAssessmentFindings", "GuardianLayoutAssessmentStory",
                         "GuardianLayoutToolLedger", "GuardianLayoutTrace", "GuardianLayoutSocAgentMemory",
                         "GuardianLayoutSocAgentPersona", "GuardianLayoutSocAgentTools")),
    ("layout buttons", ("GuardianButtonApprove", "GuardianButtonApproveCredential", "GuardianButtonCompact", "GuardianButtonDeny",
                        "GuardianButtonPause", "GuardianButtonReply", "GuardianButtonResume")),
    ("SOC Agent automations", ("GuardianSocAgentApplyToolPolicy", "GuardianSocAgentCreateInvestigation",
                               "GuardianSocAgentExportConfiguration", "GuardianSocAgentReadiness", "GuardianSocAgentReadinessCheck",
                               "GuardianSocAgentSetState", "GuardianSocAgentValidateToolPolicy", "GuardianToolRegistryRefresh")),
)
GUARDIAN_HC_OPTIONAL_PLAYBOOKS = (
    ("Job playbooks", ("GuardianCaseCapture", "GuardianEvalHarvest", "GuardianEvalScore", "GuardianHousekeeping")),
)
#: The content each optional class is installed with: a tenant that has any of it was given the class and is checked for it.
GUARDIAN_HC_LAYOUT_COMPANIONS = GUARDIAN_HC_OPTIONAL_SCRIPTS[0][1] + GUARDIAN_HC_OPTIONAL_SCRIPTS[1][1]
GUARDIAN_HC_JOB_COMPANIONS = GUARDIAN_HC_OPTIONAL_PLAYBOOKS[0][1]
GUARDIAN_HC_INDICATOR_COMPANIONS = GUARDIAN_HC_OPTIONAL_SCRIPTS[2][1] + GUARDIAN_HC_OPTIONAL_SCRIPTS[0][1][5:]

#: A shared audit List this big has not been trimmed by GuardianHousekeeping, whether or not that Job exists.
GUARDIAN_HC_AUDIT_WARN_BYTES = 256 * 1024

GUARDIAN_HC_INTEGRATIONS = (
    ("GuardianCohere", "Guardian Cohere"),
    ("GuardianFoundry", "Guardian Foundry"),
    ("GuardianGLM", "Guardian GLM"),
    ("GuardianOpenAI", "Guardian OpenAI-Compatible"),
    ("GuardianVertex", "Guardian Vertex"),
)

GUARDIAN_HC_STATUSES = ("PASS", "WARN", "FAIL", "SKIP")

#: Known problems: key -> (likely cause, fix). Every WARN and FAIL result names one.
GUARDIAN_HC_PROBLEMS = {
    "check_error": (
        "The check itself raised an unexpected error.",
        "Read the error text in the detail. If it names a script, open that script in the Automations page and run it on its "
        "own; if it persists, report it with the text."),
    "no_rest_api": (
        "The Core REST API integration instance is missing or disabled, so Guardian cannot read integrations, search "
        "content or write verdict fields and notes.",
        "Add and enable the Core REST API integration instance (Settings > Integrations) with an API key of a role that may read and write content, tick 'Use tenant' so it calls this tenant, press Test, and run this check again."),
    "no_provider": (
        "No Guardian model provider integration instance is enabled, so there is no model to call.",
        "Add and enable exactly one of Guardian Vertex, Guardian Foundry, Guardian OpenAI-Compatible, Guardian GLM or Guardian Cohere "
        "(Settings > Integrations > Instances), press Test, then run this check again. See docs/MODEL_SETUP.md."),
    "many_providers": (
        "More than one Guardian model provider instance is enabled; they all answer the same command, so the platform picks "
        "one of them.",
        "Disable all but the one you want to use."),
    "provider_error": (
        "The enabled provider instance reports an error (wrong key, endpoint or deployment, or the service is down).",
        "Open the instance, fix the parameter the error names and press Test. Run this check again."),
    "provider_auth": (
        "The provider rejected the credentials (expired or wrong key or token, or no access to the deployment).",
        "Re-enter the key or token in the provider instance, press Test, and check that the key may use the model."),
    "model_not_available": (
        "The model name in guardian_model_routing is not served by this provider (no such deployment or model id).",
        "Deploy that model at the provider and use its exact deployment name, or empty the entry in guardian_model_routing "
        "(edit the List's JSON in the pack and upload it again)."),
    "model_selection_unsupported": (
        "This provider cannot choose a model per call (Cohere North has one fixed agent), so routing to another model is "
        "ignored.",
        "Leave guardian_model_routing empty for this provider, or use Foundry, Vertex, OpenAI-Compatible or GLM if you need routing."),
    "model_no_answer": (
        "The model answered, but not with OK. It may be a reasoning model that spent its budget, or the prompt was filtered.",
        "Read the reply shown. If it is empty, raise the provider's output limit or check the content filter; if the model "
        "is only chatty, this is harmless."),
    "model_error": (
        "The model call failed.",
        "Read the error text. Check the provider instance (Test), the endpoint and the deployment name, then run again."),
    "timeout": (
        "A call did not finish in time (a cold model, a slow endpoint or a firewall).",
        "Run the check again; if it repeats, test the provider instance and the network path from the server."),
    "docker_pull": (
        "The server could not pull the Docker image the script needs (no access to the registry).",
        "Pull demisto/python3 on the server (Settings > About > Troubleshooting > Docker images) or allow the registry, "
        "then run again."),
    "list_missing": (
        "The List is not on the server: it was not uploaded.",
        "Upload the pack's List of that name (see the manual-upload guide), then run this check again."),
    "list_invalid_json": (
        "The List does not hold valid JSON, usually because it was edited by hand in the Lists page.",
        "Upload the pack's file again so the List holds its original content. Control Lists change only by editing the "
        "pack file and uploading it."),
    "list_wrapper": (
        "The List was loaded from the pack file, so it holds an extra wrapper (id, name, version, data) around its content.",
        "Delete the List and add it again from the package, with the content set to the whole file as described in the "
        "manual-upload guide."),
    "list_inconsistent": (
        "Two Lists disagree (for example a route names a skill that is not in the skills index, or a name is both allowed "
        "and denied).",
        "Fix the pack file the check names and upload the List again. Do not edit control Lists in the console."),
    "script_missing": (
        "An automation of the pack is not on the server: it was left out of the upload.",
        "Upload the named automations (see the manual-upload guide) or reinstall the pack, then run again."),
    "item_missing": (
        "An item of the pack is not on the server: it was left out of the upload.",
        "Upload the named items in the order the manual-upload guide gives, or reinstall the pack."),
    "item_unknown": (
        "An item named Guardian* is on the server but is not part of this version of the pack (an older version, a copy or "
        "your own).",
        "If it is a leftover of an older version, delete it; if it is yours, ignore this line."),
    "catalogue_missing": (
        "A routed model is not in guardian_model_catalog, so Guardian guesses its limits (context window, tool support) and "
        "sizes the run for a small model.",
        "Add the model to the catalogue (edit the pack's guardian_model_catalog file and upload it again) or probe it with "
        "!guardian-probe-model."),
    "profile_check_old": (
        "The GuardianModelProfileCheck on the server is an older copy that does not know read_only, so it saved the model "
        "profile (the same step every triage run takes) instead of only reading it.",
        "Upload the GuardianModelProfileCheck of this pack (see the manual-upload guide), then run this check again."),
    "model_size_mismatch": (
        "The model size the run uses is not the one expected: the catalogue, guardian_settings.model_tier, an override in "
        "guardian_model_profile and the provider's Model size setting disagree. A smaller size means fewer turns and a narrower "
        "tool list.",
        "Set model_tier to auto in the pack's guardian_settings (and remove any size override in guardian_model_profile), "
        "make the provider's Model size setting match, and upload the List again."),
    "model_default_size": (
        "The size class of this model is the default, small: the catalogue gives it none, and neither overrides.model_tier "
        "in guardian_model_profile nor model_tier in guardian_settings sets one.",
        "The size class of a model that is not in the catalogue is set by the Catalogue model name of the provider instance "
        "(when the model is in the catalogue under its public name) or by overrides.model_tier in guardian_model_profile (or "
        "model_tier in guardian_settings). !guardian-probe-model followed by !GuardianModelProfileUpdate measures the input "
        "budget but leaves the size class as it is."),
    "model_profile_warning": (
        "The model profile carries a warning, quoted in the detail line (for example about the catalogue, a routed model that "
        "is not in it, a stale measurement or tool support).",
        "Resolve what the warning names, then run !guardian-model again."),
    "prompt_cache_none": (
        "The provider reports a cache count on its answers, but over many model calls nothing came from its prompt cache. Either "
        "the model or deployment does not cache prompts (a self-hosted server with prefix caching off answers a count of 0 every "
        "time), or the start of the request changes on every turn. Every turn then pays the full input price for the whole "
        "conversation again.",
        "First find out whether the model and the server cache prompts at all: on a self-hosted server, whether prefix caching is "
        "on; for a hosted model, whether the provider caches it (most cache only a prompt above a minimum size). If they do, look "
        "for what changes each request between Guardian and the model, such as a gateway that spreads requests over several "
        "backends or adds per-request text at the start. Read the turn lines of a session: each shows how many tokens came from "
        "the cache."),
    "unverified": (
        "The tenant did not answer the question in a shape this check understands, so the items could not be compared.",
        "Look at the item in the console. If everything else passes, this line can be ignored."),
    "xql_unavailable": (
        "No integration offers xdr-xql-generic-query, so GuardianXQL cannot run queries.",
        "Add and enable the Cortex Core - XQL Query Engine (or Cortex XDR) integration instance if you want telemetry "
        "lookups; otherwise ignore this line."),
    "xql_error": (
        "The one tiny XQL query failed (the dataset may not exist on this tenant, the API user may lack the right, or the "
        "daily compute quota is used).",
        "Read the error text. Check the Core REST API user's permissions and the quota."),
    "housekeeping_off": (
        "The GuardianHousekeeping Job is not enabled. It is the only thing that expires approvals, rotates the audit list, "
        "reaps old memory rows and stops a session that has stopped making progress or wakes one whose wait is over.",
        "Enable the GuardianHousekeeping Job on the Jobs page. Until then, run !GuardianHousekeeping by hand (from the "
        "Playground or an incident's War Room) on a regular schedule."),
    "housekeeping_not_scheduled": (
        "This edition has no Jobs, so nothing runs GuardianHousekeeping on a schedule: approvals are expired, the audit list "
        "rotated, old memory rows reaped and stalled runs stopped only when someone runs it.",
        "Run !GuardianHousekeeping by hand (from the Playground or an issue's War Room): monthly, weekly on a busy tenant, and "
        "whenever this check warns that guardian_audit is large."),
    "session_driver_invalid": (
        "guardian_settings.session_driver is neither loop nor scheduled, so Guardian uses the loop driver.",
        "Set session_driver to loop (a session runs as passes of the playbook Guardian Session Turn) or to scheduled (the reasoning script "
        "schedules its own follow-up turns) in the pack's guardian_settings file and upload the List again."),
    "stalled_run_minutes_low": (
        "guardian_settings.stalled_run_minutes is under 12. Every script that reads it raises the value to 12, because one turn may run for "
        "ten minutes and no heartbeat moves during it, so a lower value would close a session that is still working.",
        "Set stalled_run_minutes to 12 or more (the pack ships 15) in the pack's guardian_settings file and upload the List again."),
    "incident_fields_off": (
        "guardian_settings.incident_fields_enabled is false, so Guardian writes no run status and no heartbeat to the incident: the hourly "
        "watchdog finds sessions by the run status field, so it finds none, and the run status field and the heartbeat are not there for "
        "your own searches. !guardian-stop still works, from the session's own record.",
        "Set incident_fields_enabled to true in the pack's guardian_settings file and upload the List again, unless this tenant cannot "
        "store custom incident fields."),
    "deprecated_playbook": (
        "An incident type runs one of the '(no scheduling)' playbooks. They are deprecated copies kept for one release and are removed "
        "after it, which would leave that incident type with no playbook.",
        "Point the incident type at the playbook the detail names (Settings > Incident types), then run this check again."),
    "job_missing": (
        "A Guardian Job is not on the server (Jobs are not created by a pack upload alone).",
        "Create the Jobs as the install guide describes (scripts/deploy_jobs.py, or by hand from the Jobs folder)."),
    "audit_large": (
        "The shared audit List has grown large, and this check did not find the GuardianHousekeeping Job enabled (it is disabled, "
        "not on the server, or the Jobs check could not tell). Only GuardianHousekeeping moves rows out of that List.",
        "Run !GuardianHousekeeping once (from the Playground or an issue's War Room), then enable the GuardianHousekeeping Job "
        "(or, on an edition without Jobs, repeat the manual run on a regular schedule) and check its last run on the Jobs page."),
    "audit_large_housekeeping_runs": (
        "The shared audit List is large although the GuardianHousekeeping Job is enabled: housekeeping moves a row out of it only when "
        "the row is older than audit_retention_days (30 by default), so the rows of the last days stay.",
        "Lower audit_retention_days in the pack's guardian_settings file and upload the List again, run !GuardianHousekeeping once, "
        "and check in its report (the rotate_audit line) that rows were moved out."),
    "kill_switch_on": (
        "The Guardian kill switch is ON, so no run proceeds and the bridge refuses every tool call.",
        "Turn it off with !guardian-killswitch state=off (or the Resume button where the layout has one) when it is safe to run again."),
    "job_guard": (
        "A Guardian Job was auto-disabled after repeated failures.",
        "Fix the cause (usually the model provider), then re-enable the Job on the Jobs page."),
    "skill_missing": (
        "The triage skill could not be read: its List is not uploaded or not listed in guardian_skills_index.",
        "Upload the skill Lists and the skills index from the pack."),
    "bridge_not_enforcing": (
        "The tool chokepoint is not enforcing the lists: an allowed read-only tool was refused, or a denylisted script was "
        "not denied.",
        "Do not run Guardian. Re-upload guardian_tool_allowlist, guardian_tool_denylist and guardian_policy from the pack, "
        "reinstall GuardianToolBridge, and run this check again."),
    "bridge_halted": (
        "The kill switch is on, so the bridge answered 'halted' before it checked the lists.",
        "Resume the agent (see the kill switch line), then run this check again to test the gate."),
}

_GUARDIAN_HC_AUTH_HINTS = ("401", "403", "unauthorized", "forbidden", "invalid api key", "invalid_api_key", "authentication",
                           "access denied", "permission denied", "invalid token", "expired")
_GUARDIAN_HC_TIMEOUT_HINTS = ("timeout", "timed out", "time out", "deadline exceeded")
_GUARDIAN_HC_DOCKER_HINTS = ("docker", "failed to pull", "image pull", "pull access denied", "manifest unknown")


class GuardianHcOutOfTime(Exception):
    """Raised before a command is run once the time budget is used; the guard turns it into a SKIP."""


#: The deadline of the run in progress (set when the run starts).
_GUARDIAN_HC_CLOCK = {"deadline": None}


def guardian_hc_remaining():
    """Seconds left in the time budget (a large number when no run is in progress)."""
    deadline = _GUARDIAN_HC_CLOCK["deadline"]
    return 10 ** 6 if deadline is None else deadline - time.time()


def guardian_hc_check_time():
    if guardian_hc_remaining() <= 0:
        raise GuardianHcOutOfTime("the time budget of {} s is used".format(GUARDIAN_HC_BUDGET_SECONDS))


# --- results ---------------------------------------------------------------------------------------------------------------

def guardian_hc_result(section, name, status, detail, problem=None, extra=None):
    """One check result. ``problem`` is a key of GUARDIAN_HC_PROBLEMS (WARN and FAIL results should have one)."""
    return {"section": section, "name": name, "status": status,
            "detail": guardian_scrub_secrets(str(detail), keep_identifiers=True)[:600], "problem": problem,
            "extra": [guardian_scrub_secrets(str(line), keep_identifiers=True)[:300] for line in (extra or [])]}


def guardian_hc_classify_error(text):
    """The problem key that fits an error text, or ``None``."""
    low = str(text or "").lower()
    if any(hint in low for hint in _GUARDIAN_HC_TIMEOUT_HINTS):
        return "timeout"
    if any(hint in low for hint in _GUARDIAN_HC_DOCKER_HINTS):
        return "docker_pull"
    if any(hint in low for hint in _GUARDIAN_HC_AUTH_HINTS):
        return "provider_auth"
    return None


def guardian_hc_guard(section, name, function):
    """Run one check function. It returns a result or a list of results; an exception becomes that check's FAIL."""
    try:
        out = function()
    except GuardianHcOutOfTime as exc:
        return [guardian_hc_result(section, name, "SKIP", "not run: {}".format(exc))]
    except Exception as exc:
        text = guardian_scrub_secrets("{}: {}".format(type(exc).__name__, exc), keep_identifiers=True)[:300]
        return [guardian_hc_result(section, name, "FAIL", "the check raised an error: " + text,
                                   guardian_hc_classify_error(text) or "check_error")]
    if isinstance(out, dict):
        return [out]
    return [item for item in out or [] if isinstance(item, dict)]


def guardian_hc_paren(text):
    """` (text)` for a non-empty text, else nothing."""
    text = str(text or "").strip()
    return " ({})".format(text[:160]) if text else ""


def guardian_hc_names(names, shown=GUARDIAN_HC_MAX_NAMES_SHOWN):
    names = sorted(str(n) for n in names)
    text = ", ".join(names[:shown])
    return text + (" and {} more".format(len(names) - shown) if len(names) > shown else "")


# --- running things ----------------------------------------------------------------------------------------------------------

def guardian_hc_last_contents(entries):
    contents = None
    for entry in entries or []:
        if isinstance(entry, dict) and entry.get("Contents") is not None:
            contents = entry["Contents"]
    return contents


def guardian_hc_run(command, args):
    """Run one allowed command. Returns ``{"ok", "error", "contents", "entries"}``; never raises on a failed command, but
    refuses a command that is not in GUARDIAN_HC_COMMANDS."""
    if command not in GUARDIAN_HC_COMMANDS:
        raise ValueError("the health check does not run '{}'".format(command))
    guardian_hc_check_time()
    result = guardian_execute(command, args)
    if not result["ok"]:
        return {"ok": False, "error": guardian_scrub_secrets(str(result["error"]))[:400], "contents": None, "entries": []}
    return {"ok": True, "error": None, "contents": guardian_hc_last_contents(result["data"]), "entries": result["data"]}


def guardian_hc_rest_post(uri, body):
    """POST to a read-only search URI through the Core REST API. ``{"ok", "error", "data"}``; ``data`` is the parsed
    response."""
    if uri not in GUARDIAN_HC_REST_POST_URIS:
        raise ValueError("the health check does not post to '{}'".format(uri))
    guardian_hc_check_time()
    result = _guardian_rest_post(uri, body)
    return {"ok": result["ok"], "error": guardian_scrub_secrets(str(result["error"] or ""))[:400], "data": result["data"] if result["ok"] else None}


def guardian_hc_rest_get(uri):
    """GET a read-only URI through the Core REST API (the same two command names as the shared POST helper, with get).
    ``{"ok", "error", "data"}``; ``data`` is the parsed response (a list or a dict)."""
    if uri not in GUARDIAN_HC_REST_GET_URIS:
        raise ValueError("the health check does not get '{}'".format(uri))
    last = ""
    for post_command in _GUARDIAN_REST_POST_COMMANDS:
        command = post_command[:-len("post")] + "get"
        result = guardian_hc_run(command, {"uri": uri})
        if result["ok"]:
            contents = result["contents"]
            response = contents.get("response") if isinstance(contents, dict) else None
            if isinstance(response, str):
                try:
                    response = json.loads(response)
                except ValueError:
                    response = None
            if isinstance(response, (list, dict)):
                return {"ok": True, "error": "", "data": response}
            return {"ok": False, "error": "{} returned an unexpected response shape for {}".format(command, uri), "data": None}
        last = result["error"]
        low = last.lower()
        if not ("not found in module" in low or "unsupported command" in low):
            break
    return {"ok": False, "error": last, "data": None}


def guardian_hc_context_value(entries, path):
    """The value an executed script left at the context path (the entries' `EntryContext`, key suffixes after `(` ignored)."""
    value = None
    for entry in entries or []:
        context = entry.get("EntryContext") if isinstance(entry, dict) else None
        if isinstance(context, dict):
            for key, item in context.items():
                if str(key).split("(")[0] == path:
                    value = item
    return value


def guardian_hc_get_list(state, name):
    """Read one List through `getList`, once per run. ``{"ok", "exists", "text", "data", "error"}``; ``data`` is the parsed
    JSON (None when it does not parse) and ``wrapper`` says whether it is a pasted pack file."""
    cache = state["lists"]
    if name in cache:
        return cache[name]
    got = guardian_hc_run("getList", {"listName": name})
    out = {"ok": got["ok"], "exists": True, "text": None, "data": None, "error": got["error"], "wrapper": False, "parsed": False}
    if not got["ok"]:
        out["exists"] = "item not found" not in str(got["error"]).lower()
    else:
        contents = got["contents"]
        if isinstance(contents, (dict, list)):
            out["text"], out["data"], out["parsed"] = json.dumps(contents), contents, True
        elif isinstance(contents, str):
            out["text"] = contents
            try:
                out["data"], out["parsed"] = json.loads(contents), True
            except ValueError as exc:
                out["error"] = "not valid JSON ({})".format(exc)
        data = out["data"]
        if isinstance(data, dict) and data.get("name") == name and "data" in data and ("id" in data or "version" in data):
            out["wrapper"] = True
    cache[name] = out
    return out


def guardian_hc_bool(raw, default):
    text = str(raw if raw is not None else "").strip().lower()
    if text in ("true", "yes", "1"):
        return True
    if text in ("false", "no", "0"):
        return False
    return default


def guardian_hc_int(raw, default, low, high):
    try:
        number = int(str(raw).strip())
    except (TypeError, ValueError):
        return default
    return max(low, min(high, number))


def guardian_hc_new_state(args):
    return {
        "args": {
            "test_model": guardian_hc_bool(args.get("test_model"), True),
            "test_routing": guardian_hc_bool(args.get("test_routing"), True),
            "test_bridge": guardian_hc_bool(args.get("test_bridge"), True),
            "include_xql": guardian_hc_bool(args.get("include_xql"), False),
            "max_model_calls": guardian_hc_int(args.get("max_model_calls"), GUARDIAN_HC_DEFAULT_MODEL_CALLS, 0, GUARDIAN_HC_MAX_MODEL_CALLS),
            "verbose": guardian_hc_bool(args.get("verbose"), False),
        },
        "started": time.time(), "lists": {}, "model_calls": 0, "model_cost": 0.0, "cost_known": True, "model_tokens": 0,
        "search": None, "search_error": "", "incident": None, "providers": [], "halted": None,
        "triage_skill": GUARDIAN_HC_TRIAGE_SKILL,
    }


def guardian_hc_current_incident():
    """The issue this War Room belongs to, or ``None`` in the playground."""
    incident = demisto.incident() or {}
    if isinstance(incident, dict) and incident.get("id") and (incident.get("name") or incident.get("type")):
        return incident
    return None


# --- 1. package content ------------------------------------------------------------------------------------------------------

def guardian_hc_compare(section, label, expected, found, problem_missing="item_missing", missing_status="FAIL", extra_known=(),
                        extra_prefixes=(), report_extra=True, classes=()):
    """Compare the names a pack ships with the names on the tenant, ignoring case (a slash-command automation is named
    `guardian-approve`). One PASS line, or a FAIL/WARN per kind of difference.

    `classes` are ``(label, names)`` groups an edition may leave out whole: a group of which nothing is on the tenant is one SKIP
    line ("not in this edition") and is not expected; a group of which some is there keeps its missing names as missing."""
    expected, found = set(expected), set(found)
    lowered_found = {n.lower() for n in found}
    results = []
    for class_label, names in classes:
        names = set(names) & expected
        if names and not any(n.lower() in lowered_found for n in names):
            expected -= names
            results.append(guardian_hc_result(section, "{} ({})".format(label, class_label), "SKIP",
                                              "not in this edition: none of its {} items is installed".format(len(names))))
    lowered_expected = {n.lower() for n in expected}
    missing = sorted(n for n in expected if n.lower() not in lowered_found)
    if missing:
        results.append(guardian_hc_result(section, label, missing_status, "{} of {} missing: {}".format(
            len(missing), len(expected), guardian_hc_names(missing)), problem_missing))
    else:
        results.append(guardian_hc_result(section, label, "PASS", "all {} present".format(len(expected))))
    if report_extra:
        extra = sorted(n for n in found if n.lower() not in lowered_expected and n.lower().startswith("guardian")
                       and n not in extra_known and not n.startswith(tuple(extra_prefixes)))
        if extra:
            results.append(guardian_hc_result(section, label + " (extra)", "WARN", "{} not part of this pack: {}".format(
                len(extra), guardian_hc_names(extra)), "item_unknown"))
    return results


def guardian_hc_names_from(data, keys, name_keys=("name", "id")):
    """Names out of a search or list response: a list of strings or dicts, or a dict holding such a list under one of `keys`."""
    rows = data
    if isinstance(data, dict):
        rows = None
        for key in keys:
            if isinstance(data.get(key), list):
                rows = data[key]
                break
    if not isinstance(rows, list):
        return None
    names = set()
    for row in rows:
        if isinstance(row, str):
            names.add(row)
        elif isinstance(row, dict):
            for key in name_keys:
                if isinstance(row.get(key), str) and row[key]:
                    names.add(row[key])
                    break
    return names


def guardian_hc_check_search(section, label, uri, body, keys, expected, problem_missing="script_missing", state=None, prove=None,
                             classes=(), store=None):
    """One search. ``prove`` names an item that must be in the answer if the search works (this very script, for the automation
    search): when it is not, the query itself is suspect and the answer is a WARN, not a list of missing items."""
    reply = guardian_hc_rest_post(uri, body)
    if not reply["ok"]:
        return [guardian_hc_result(section, label, "WARN", "could not ask the tenant: {}".format(reply["error"]), "unverified")]
    names = guardian_hc_names_from(reply["data"], keys)
    if names is None:
        return [guardian_hc_result(section, label, "WARN", "the tenant answered in a shape this check does not know", "unverified")]
    if prove is not None:
        proven = prove.lower() in {n.lower() for n in names}
        if state is not None:
            state["search_proven"] = proven
        if not proven:
            return [guardian_hc_result(section, label, "WARN", "the search did not return {} (which is running), so its answer was not used "
                                       "({} found)".format(prove, len(names)), "unverified")]
    elif state is not None and not names and not state.get("search_proven", False):
        return [guardian_hc_result(section, label, "WARN", "nothing was found, and the automation search could not be trusted either", "unverified")]
    if store is not None and state is not None:
        state[store] = {n.lower() for n in names}
    return guardian_hc_compare(section, label, expected, names, problem_missing, classes=classes)


def guardian_hc_companions(state, key, companions):
    """Whether the content an optional class is installed with is on the tenant: ``True``, ``False``, or ``None`` when the search
    that would show it could not be trusted."""
    found = state.get(key)
    if found is None:
        return None
    return any(c.lower() in found for c in companions)


def guardian_hc_class_edition(section, label, present, has_companions, what):
    """The decision for a class an edition may leave out, made from BOTH the class and the content it is installed with. Returns
    ``(skip, extra)``: ``skip`` is a SKIP result when neither is on the tenant ("not in this edition"), and ``extra`` is a FAIL
    result when the class is there without that content. Everything else (the class missing while its content is there, a class
    that is only partly there) is left to the comparison of the manifest."""
    if has_companions is False and not present:
        return [guardian_hc_result(section, label, "SKIP", "not in this edition: neither it nor the {} installed with it is on this tenant".format(what))], []
    if has_companions is False and present:
        return [], [guardian_hc_result(section, label, "FAIL", "installed, but none of the {} that go with it is: the edition is incomplete".format(what),
                                       "item_missing")]
    return [], []


def guardian_hc_check_get(section, label, uri, expected, name_keys, keys=(), problem_missing="item_missing", missing_status="FAIL",
                          report_extra=True, absent_status=None, has_companions=None, what=""):
    """Compare a GET answer with a manifest. With `absent_status`, a class of which NOTHING is there gets that status and a class
    of which some is there gets `missing_status` (a partial class is a FAIL, an absent one only a WARN). `has_companions` (see
    `guardian_hc_companions`) makes the class an optional one: it is always asked for, and it is SKIPped only when neither it nor
    its companions are there, and a FAIL when one is there without the other."""
    reply = guardian_hc_rest_get(uri)
    if not reply["ok"]:
        return [guardian_hc_result(section, label, "WARN", "could not ask the tenant: {}".format(reply["error"]), "unverified")]
    names = guardian_hc_names_from(reply["data"], keys, name_keys)
    if names is None:
        return [guardian_hc_result(section, label, "WARN", "the tenant answered in a shape this check does not know", "unverified")]
    present = bool({n.lower() for n in expected} & {n.lower() for n in names})
    skip, extra = guardian_hc_class_edition(section, label, present, has_companions, what)
    if skip:
        return skip
    if absent_status and not present:
        missing_status = absent_status
    return extra + guardian_hc_compare(section, label, expected, names, problem_missing, missing_status, report_extra=report_extra)


#: Two ways to list the types. Which one includes the types a pack installed differs between server versions, so both are asked
#: and the names joined.
GUARDIAN_HC_TYPE_URIS = ("/incidenttype", "/incidenttypes/export")


def guardian_hc_deprecated_playbook_results(section, rows):
    """A WARN for each incident type (of `rows`, the type objects of the answers) whose `playbookId` is one of the deprecated
    playbooks, naming the playbook to use in its place. With none, and at least one type object read (and deprecated playbooks to look for), a PASS says that it was looked at."""
    results, seen = [], set()
    for row in rows:
        playbook = row.get("playbookId")
        name = str(row.get("name") or row.get("id") or "")
        if playbook in GUARDIAN_HC_DEPRECATED_PLAYBOOKS and name and name not in seen:
            seen.add(name)
            results.append(guardian_hc_result(
                section, "Incident type playbook", "WARN", "the incident type '{}' runs '{}', a deprecated playbook; use '{}'".format(
                    name, playbook, playbook[:-len(GUARDIAN_HC_DEPRECATED_SUFFIX)]), "deprecated_playbook"))
    if not results and rows and GUARDIAN_HC_DEPRECATED_PLAYBOOKS:  # said only of type objects that were read
        results.append(guardian_hc_result(section, "Incident type playbook", "PASS", "no incident type runs a deprecated playbook"))
    return results


def guardian_hc_check_types(section, label, expected):
    """Ask both type URIs, one after the other, and compare the union of the names. An answer that fails or has an unknown shape
    is skipped; only when neither can be used is the result the "unverified" WARN, never a FAIL. The playbook each type runs is read
    from the same answers: a deprecated one is a WARN of its own."""
    names, errors, rows = None, [], []
    for uri in GUARDIAN_HC_TYPE_URIS:
        reply = guardian_hc_rest_get(uri)
        if not reply["ok"]:
            errors.append(reply["error"])
            continue
        found = guardian_hc_names_from(reply["data"], ("IncidentTypes", "incidentTypes", "incidenttypes", "data"), ("id", "name"))
        if found is None:
            continue
        names = (names or set()) | found
        listed = reply["data"]
        if isinstance(listed, dict):
            listed = next((listed[key] for key in ("IncidentTypes", "incidentTypes", "incidenttypes", "data") if isinstance(listed.get(key), list)), None)
        rows += [row for row in listed if isinstance(row, dict)] if isinstance(listed, list) else []
    if names is None:
        detail = "could not ask the tenant: {}".format("; ".join(e for e in errors if e)) if errors else "the tenant answered in a shape this check does not know"
        return [guardian_hc_result(section, label, "WARN", detail, "unverified")]
    return guardian_hc_compare(section, label, expected, names, "item_missing") + guardian_hc_deprecated_playbook_results(section, rows)


def guardian_hc_job_enabled(row):
    """Whether a Job object is enabled: its derived `schedulingStatus`, else `forceDisable`; ``None`` when neither is there."""
    status = str(row.get("schedulingStatus") or "").strip().lower()
    if status:
        return status == "enabled"
    if "forceDisable" in row:
        return not row.get("forceDisable")
    return None


#: What a tenant without a running housekeeping Job goes without: the consequence the "Jobs enabled" line states.
GUARDIAN_HC_NO_HOUSEKEEPING = ("nothing expires pending approvals, rotates the audit list, reaps old memory rows or watches for "
                               "stalled runs")


def guardian_hc_housekeeping_result(section, found):
    """The "Jobs enabled" line: PASS only when `GuardianHousekeeping` is enabled, because nothing else does its work. The other Jobs
    that are enabled are listed in the detail, and the intake sweep is named for what it costs."""
    row = found.get(GUARDIAN_HC_HOUSEKEEPING)
    state = guardian_hc_job_enabled(row) if row else False
    enabled = sorted(name for name, job in found.items() if name in GUARDIAN_HC_JOBS and guardian_hc_job_enabled(job))
    notes = []
    if GUARDIAN_HC_INTAKE_SWEEP in enabled:
        notes.append("{} is enabled and uses the model on a schedule".format(GUARDIAN_HC_INTAKE_SWEEP))
    rest = [name for name in enabled if name not in (GUARDIAN_HC_HOUSEKEEPING, GUARDIAN_HC_INTAKE_SWEEP)]
    if rest:
        notes.append("also enabled: {}".format(", ".join(rest)))
    tail = "".join("; " + note for note in notes)
    if state:
        return guardian_hc_result(section, "Jobs enabled", "PASS", "{} is enabled{}".format(GUARDIAN_HC_HOUSEKEEPING, tail))
    if row is None:
        detail = "{} is not on the server, so {}".format(GUARDIAN_HC_HOUSEKEEPING, GUARDIAN_HC_NO_HOUSEKEEPING)
    elif state is None:
        return guardian_hc_result(section, "Jobs enabled", "WARN", "the server does not say whether {} is enabled{}".format(
            GUARDIAN_HC_HOUSEKEEPING, tail), "unverified")
    else:
        detail = "{} is disabled, so {}".format(GUARDIAN_HC_HOUSEKEEPING, GUARDIAN_HC_NO_HOUSEKEEPING)
    return guardian_hc_result(section, "Jobs enabled", "WARN", detail + tail, "housekeeping_off")


def guardian_hc_jobs(section, state, has_companions=None, what=""):
    # No query on purpose: a wildcard name query matches nothing on some servers, so every Job is asked for and the Guardian ones kept.
    reply = guardian_hc_rest_post("/jobs/search", {"page": 0, "size": 200})
    if not reply["ok"]:
        return [guardian_hc_result(section, "Jobs", "WARN", "could not ask the tenant: {}".format(reply["error"]), "unverified")]
    rows = reply["data"].get("data") if isinstance(reply["data"], dict) else None
    if rows is None and isinstance(reply["data"], dict) and reply["data"].get("total") in (0, "0"):
        rows = []
    if not isinstance(rows, list):
        return [guardian_hc_result(section, "Jobs", "WARN", "the tenant answered in a shape this check does not know", "unverified")]
    found = {row["name"]: row for row in rows if isinstance(row, dict) and isinstance(row.get("name"), str)
             and row["name"].lower().startswith("guardian")}
    total = reply["data"].get("total")
    if isinstance(total, int) and total > len(rows) and not set(GUARDIAN_HC_JOBS) <= set(found):
        return [guardian_hc_result(section, "Jobs", "WARN", "the tenant has {} Jobs and the search returned {}, so a missing Job "
                                   "cannot be told from one on a later page".format(total, len(rows)), "unverified")]
    present = bool(set(GUARDIAN_HC_JOBS) & set(found))
    skip, extra = guardian_hc_class_edition(section, "Jobs", present, has_companions, what)
    if skip:
        return skip + [guardian_hc_result(section, "Jobs enabled", "WARN", "this edition has no scheduled housekeeping, so {} unless "
                                          "someone runs !GuardianHousekeeping by hand".format(GUARDIAN_HC_NO_HOUSEKEEPING), "housekeeping_not_scheduled")]
    # the Jobs are created by hand: none yet is a WARN (create them), some but not all is a FAIL
    status = "FAIL" if present else "WARN"
    results = extra + guardian_hc_compare(section, "Jobs", GUARDIAN_HC_JOBS, found, "job_missing", status)
    results.append(guardian_hc_housekeeping_result(section, found))
    # what the audit List size check needs to know: True when the Job was found enabled, False when it is disabled or missing
    housekeeping = found.get(GUARDIAN_HC_HOUSEKEEPING)
    state["housekeeping_enabled"] = (guardian_hc_job_enabled(housekeeping) if housekeeping else False)
    return results


def guardian_hc_section_content(state):
    section = "Package content"
    out = []
    out += guardian_hc_guard(section, "Automations", lambda: guardian_hc_check_search(
        section, "Automations", "/automation/search", {"query": "name:Guardian*", "page": 0, "size": 500}, ("scripts", "data"),
        GUARDIAN_HC_SCRIPTS, state=state, prove="GuardianHealthCheck", classes=GUARDIAN_HC_OPTIONAL_SCRIPTS, store="script_names"))
    out += guardian_hc_guard(section, "Playbooks", lambda: guardian_hc_check_search(
        section, "Playbooks", "/playbook/search", {"query": "name:Guardian*", "page": 0, "size": 200}, ("playbooks", "data"),
        GUARDIAN_HC_PLAYBOOKS, "item_missing", state=state, classes=GUARDIAN_HC_OPTIONAL_PLAYBOOKS, store="playbook_names"))

    def lists():
        reply = guardian_hc_rest_get("/lists/names")
        if not reply["ok"]:
            return [guardian_hc_result(section, "Lists", "WARN", "could not ask the tenant: {}".format(reply["error"]), "unverified")]
        names = guardian_hc_names_from(reply["data"], ("names", "data"))
        if names is None:
            return [guardian_hc_result(section, "Lists", "WARN", "the tenant answered in a shape this check does not know", "unverified")]
        state["list_names"] = names
        expected = set(GUARDIAN_HC_JSON_LISTS) | set(GUARDIAN_HC_MARKDOWN_LISTS)
        found = {n for n in names if n not in GUARDIAN_HC_RUNTIME_LISTS}
        for name in sorted(expected - found):  # a List `getList` can read is not missing, whatever the names call says
            if guardian_hc_get_list(state, name)["ok"]:
                found.add(name)
        return guardian_hc_compare(section, "Lists", expected, found, "list_missing", extra_prefixes=GUARDIAN_HC_OPERATOR_LIST_PREFIXES)
    out += guardian_hc_guard(section, "Lists", lists)
    out += guardian_hc_guard(section, "Fields", lambda: guardian_hc_check_get(
        section, "Issue fields", "/incidentfields", GUARDIAN_HC_FIELDS, ("cliName", "name"), ("incidentFields", "IncidentFields", "data")))
    out += guardian_hc_guard(section, "Types", lambda: guardian_hc_check_types(section, "Issue types", GUARDIAN_HC_TYPES))
    layouts = guardian_hc_companions(state, "script_names", GUARDIAN_HC_LAYOUT_COMPANIONS)
    jobs = guardian_hc_companions(state, "playbook_names", GUARDIAN_HC_JOB_COMPANIONS)
    soc_agent = guardian_hc_companions(state, "script_names", GUARDIAN_HC_INDICATOR_COMPANIONS)
    out += guardian_hc_guard(section, "Layouts", lambda: guardian_hc_check_get(
        section, "Layouts", "/layouts", GUARDIAN_HC_LAYOUTS, ("id", "name"), ("layouts", "layoutsContainers", "Layouts", "data"),
        missing_status="FAIL", absent_status="WARN", has_companions=layouts, what="layout sections and buttons"))
    out += guardian_hc_guard(section, "Jobs", lambda: guardian_hc_jobs(section, state, jobs, "playbooks that only a Job runs"))
    out += guardian_hc_guard(section, "Indicator type", lambda: guardian_hc_check_get(
        section, "Indicator type", "/reputation", GUARDIAN_HC_INDICATOR_TYPES, ("id", "name"), ("reputations", "indicatorTypes", "data"),
        "item_missing", absent_status="WARN", has_companions=soc_agent, what="SOC Agent automations"))
    out += guardian_hc_guard(section, "Indicator fields", lambda: guardian_hc_check_get(
        section, "Indicator fields", "/indicatorfields", GUARDIAN_HC_INDICATOR_FIELDS, ("id", "cliName", "name"),
        ("indicatorFields", "IndicatorFields", "fields", "data"), "item_missing", report_extra=False, absent_status="WARN",
        has_companions=soc_agent, what="SOC Agent automations"))
    out += guardian_hc_guard(section, "Audit list size", lambda: guardian_hc_audit_size(state))
    return out


def guardian_hc_run_status_fields_result(section, settings):
    """The "Run status fields" line for the settings of the pack: a WARN when the fields are switched off, otherwise a PASS that says
    what is in force."""
    if settings.get("incident_fields_enabled") is False:
        return [guardian_hc_result(section, "Run status fields", "WARN",
                                   "incident_fields_enabled is false: no run status or heartbeat is written, so the watchdog "
                                   "finds no session and the run status field is empty", "incident_fields_off")]
    return [guardian_hc_result(section, "Run status fields", "PASS", "the run status and the heartbeat are written to each issue; "
                                                                      "the hourly watchdog finds sessions by them")]


#: The least `stalled_run_minutes` the scripts that read it use: one turn may run for ten minutes, during which no heartbeat moves.
GUARDIAN_HC_MIN_STALLED_RUN_MINUTES = 12


def guardian_hc_stalled_minutes_result(section, settings):
    """A WARN for a stored `stalled_run_minutes` under the least the scripts use (they raise it); nothing otherwise."""
    minutes = settings.get("stalled_run_minutes")
    if isinstance(minutes, bool) or not isinstance(minutes, (int, float)) or not 0 < minutes < GUARDIAN_HC_MIN_STALLED_RUN_MINUTES:
        return []
    return [guardian_hc_result(section, "Stalled run minutes", "WARN",
                               "stalled_run_minutes is {}: raised to {}: one turn may run for ten minutes".format(
                                   minutes, GUARDIAN_HC_MIN_STALLED_RUN_MINUTES), "stalled_run_minutes_low")]


def guardian_hc_audit_size(state):
    """A WARN when the shared audit List is large. Only `GuardianHousekeeping` moves rows out of it, and only rows older than
    `audit_retention_days`: with the Job found enabled (``state["housekeeping_enabled"]``, left by the Jobs check) the cause is that the
    rows are too young; otherwise it is that the Job does not run, as far as this check can tell."""
    section = "Package content"
    entry = guardian_hc_get_list(state, "guardian_audit")
    if not entry["ok"]:
        return [guardian_hc_result(section, "Audit list size", "PASS", "guardian_audit does not exist yet; it is created on first use")] \
            if not entry["exists"] else [guardian_hc_result(section, "Audit list size", "WARN", "it could not be read: {}".format(entry["error"]), "unverified")]
    size = len((entry["text"] or "").encode("utf-8"))
    if size > GUARDIAN_HC_AUDIT_WARN_BYTES:
        # only a Jobs check that found the Job enabled makes the cause "rows are too young to leave"; a disabled or missing Job, a
        # Jobs check that could not tell and an edition with no Jobs keep the first cause
        key = "audit_large_housekeeping_runs" if state.get("housekeeping_enabled") is True else "audit_large"
        return [guardian_hc_result(section, "Audit list size", "WARN", "guardian_audit holds {:,} KB (over {:,} KB)".format(
            size // 1024, GUARDIAN_HC_AUDIT_WARN_BYTES // 1024), key)]
    return [guardian_hc_result(section, "Audit list size", "PASS", "guardian_audit holds {:,} KB".format(size // 1024))]


# --- 2. lists valid ----------------------------------------------------------------------------------------------------------

def guardian_hc_list_problem(entry):
    """``(problem key, detail)`` for a List that cannot be used, or ``None``."""
    if not entry["ok"] and not entry["exists"]:
        return "list_missing", "the List is not on the server"
    if not entry["ok"]:
        return "check_error", "it could not be read: {}".format(entry["error"])
    if entry["wrapper"]:
        return "list_wrapper", "it holds a pasted pack file (id, name, version, data) instead of its content"
    if not entry["parsed"]:
        return "list_invalid_json", entry["error"] or "not valid JSON"
    return None


def guardian_hc_required_keys(entry, name, keys):
    data = entry["data"]
    if not isinstance(data, dict):
        return "{} must hold a JSON object".format(name)
    missing = [k for k in keys if k not in data]
    return "{} lacks {}".format(name, ", ".join(missing)) if missing else ""


def guardian_hc_section_lists(state):
    section = "Lists valid"
    out = []
    bad = set()

    def parse_all():
        problems = []
        ok = 0
        for name in GUARDIAN_HC_JSON_LISTS:
            entry = guardian_hc_get_list(state, name)
            problem = guardian_hc_list_problem(entry)
            if problem:
                bad.add(name)
                problems.append(guardian_hc_result(section, name, "FAIL", problem[1], problem[0]))
            else:
                ok += 1
        if ok:
            note = "{} of {} parse and are the lists' own content".format(ok, len(GUARDIAN_HC_JSON_LISTS))
            problems.insert(0, guardian_hc_result(section, "JSON control lists", "PASS", note + ("; the others follow" if bad else "")))
        return problems

    out += guardian_hc_guard(section, "JSON control lists", parse_all)

    def usable(name):
        return name not in bad and guardian_hc_get_list(state, name)["parsed"]

    def settings_policy():
        results = []
        checks = (
            ("guardian_settings", GUARDIAN_HC_SETTINGS_KEYS, "settings"),
            ("guardian_policy", (), "policy"),
            ("guardian_preapproved", ("classes",), "preapproved"),
            ("guardian_tool_allowlist", ("commands",), "allowlist"),
            ("guardian_tool_denylist", ("denied", "protected_lists"), "denylist"),
        )
        problems = []
        for name, keys, label in checks:
            if not usable(name):
                continue
            problem = guardian_hc_required_keys(guardian_hc_get_list(state, name), name, keys)
            if problem:
                problems.append(problem)
        policy = guardian_hc_get_list(state, "guardian_policy")
        if usable("guardian_policy") and isinstance(policy["data"], dict):
            odd = sorted(k for k, v in policy["data"].items() if not k.startswith("_") and v not in ("allow", "require_approval", "deny"))
            if odd:
                problems.append("guardian_policy has an unknown tier for {}".format(guardian_hc_names(odd, 5)))
        if problems:
            results.append(guardian_hc_result(section, "Settings, policy and approvals", "FAIL", "; ".join(problems), "list_inconsistent"))
        else:
            results.append(guardian_hc_result(section, "Settings, policy and approvals", "PASS",
                                              "settings, policy, preapproved, allowlist and denylist have their required keys"))
        settings = guardian_hc_get_list(state, "guardian_settings")
        if usable("guardian_settings") and isinstance(settings["data"], dict):
            results += guardian_hc_run_status_fields_result(section, settings["data"])
            results += guardian_hc_stalled_minutes_result(section, settings["data"])
        return results
    out += guardian_hc_guard(section, "Settings, policy and approvals", settings_policy)

    def allow_deny():
        if not (usable("guardian_tool_allowlist") and usable("guardian_tool_denylist")):
            return guardian_hc_result(section, "Allowlist against denylist", "SKIP", "one of the two lists is not usable")
        allowed = guardian_hc_get_list(state, "guardian_tool_allowlist")["data"].get("commands")
        denied = guardian_hc_get_list(state, "guardian_tool_denylist")["data"].get("denied")
        if not isinstance(allowed, list) or not isinstance(denied, list):
            return guardian_hc_result(section, "Allowlist against denylist", "FAIL", "commands and denied must be arrays", "list_inconsistent")
        both = sorted(set(str(c) for c in allowed) & set(str(d) for d in denied if ":" not in str(d)))
        if both:
            return guardian_hc_result(section, "Allowlist against denylist", "FAIL",
                                      "both allowed and denied: {}".format(guardian_hc_names(both)), "list_inconsistent")
        built_in = "{} is built in (always allowed and offered, outside the allowlist){}".format(
            GUARDIAN_EVIDENCE_READER, "" if GUARDIAN_EVIDENCE_READER not in [str(d) for d in denied] else
            ", but the denylist denies it: a result stored whole cannot be read from inside a session")
        return guardian_hc_result(section, "Allowlist against denylist", "PASS",
                                  "{} allowed commands, none of them on the denylist; {}".format(len(allowed), built_in))
    out += guardian_hc_guard(section, "Allowlist against denylist", allow_deny)

    def index_names():
        if not usable("guardian_skills_index"):
            return None, None
        rows = guardian_hc_get_list(state, "guardian_skills_index")["data"]
        if not isinstance(rows, list):
            return None, None
        enabled = {r.get("name") for r in rows if isinstance(r, dict) and r.get("enabled") is not False and r.get("name")}
        return rows, enabled

    def skills():
        rows, enabled = index_names()
        if rows is None:
            return guardian_hc_result(section, "Skills index and routes", "SKIP", "guardian_skills_index is not usable")
        problems = []
        names = state.get("list_names")
        for row in rows:
            if isinstance(row, dict) and row.get("name") and names is not None and "guardian_skill_" + row["name"] not in names:
                problems.append("skill '{}' is in the index but its List guardian_skill_{} is not on the server".format(row["name"], row["name"]))
        routes = guardian_hc_get_list(state, GUARDIAN_HC_ROUTES_LIST) if usable(GUARDIAN_HC_ROUTES_LIST) else None
        if routes and isinstance(routes["data"], dict):
            rows_r = [r for r in routes["data"].get("routes") or [] if isinstance(r, dict)]
            default = routes["data"].get("default")
            if isinstance(default, dict):
                rows_r.append(default)
            for route in rows_r:
                skill = route.get("skill")
                if skill and skill not in enabled:
                    problems.append("route '{}' names skill '{}', which is not enabled in the skills index".format(route.get("id"), skill))
        if problems:
            return guardian_hc_result(section, "Skills index and routes", "FAIL", "; ".join(problems[:6]), "list_inconsistent")
        return guardian_hc_result(section, "Skills index and routes", "PASS",
                                  "{} skills indexed, each with its List; every route names an enabled skill".format(len(rows)))
    out += guardian_hc_guard(section, "Skills index and routes", skills)

    def routing():
        if not usable("guardian_model_routing"):
            return guardian_hc_result(section, "Routing models in the catalogue", "SKIP", "guardian_model_routing is not usable")
        models = guardian_hc_routing_models(guardian_hc_get_list(state, "guardian_model_routing")["data"])
        state["routing_models"] = models
        if not models:
            return guardian_hc_result(section, "Routing models in the catalogue", "PASS", "no model is routed (every call uses the configured model)")
        catalog = guardian_hc_catalog(state)
        if catalog is None:
            return guardian_hc_result(section, "Routing models in the catalogue", "WARN",
                                      "the model catalogue could not be read, so the routed models were not looked up", "unverified")
        unknown = sorted(m for m in models if guardian_catalog_lookup(catalog, m) is None)
        if unknown:
            return guardian_hc_result(section, "Routing models in the catalogue", "WARN",
                                      "not in guardian_model_catalog (their limits will be guessed): {}".format(", ".join(unknown)),
                                      "catalogue_missing")
        return guardian_hc_result(section, "Routing models in the catalogue", "PASS", "{} routed model(s), all in the catalogue".format(len(models)))
    out += guardian_hc_guard(section, "Routing models in the catalogue", routing)

    def xql_templates():
        if not usable("guardian_xql_templates"):
            return guardian_hc_result(section, "XQL templates", "SKIP", "guardian_xql_templates is not usable")
        data = guardian_hc_get_list(state, "guardian_xql_templates")["data"]
        rows = data.get("templates") if isinstance(data, dict) else data
        if not isinstance(rows, list) or not rows:
            return guardian_hc_result(section, "XQL templates", "FAIL", "the List holds no templates array", "list_inconsistent")
        problems = []
        for row in rows:
            name = row.get("name") if isinstance(row, dict) else None
            if not isinstance(row, dict) or not name or not isinstance(row.get("params"), list) or not isinstance(row.get("query"), str):
                problems.append("a template lacks name, params or query")
                continue
            for placeholder in sorted(set(re.findall(r"\{(\w+)\}", row["query"]))):
                base = placeholder[:-3] if placeholder.endswith("_lc") else placeholder
                if base not in row["params"]:
                    problems.append("template '{}' uses {{{}}} but declares no parameter '{}'".format(name, placeholder, base))
            account = str(row.get("account_query") or "")
            if account and "identity" not in row["params"]:
                problems.append("template '{}' has an account_query but no identity parameter".format(name))
            for placeholder in sorted(set(re.findall(r"\{(\w+)\}", account)) - {"account"}):
                problems.append("template '{}': account_query uses {{{}}}, which is not filled in".format(name, placeholder))
        if problems:
            return guardian_hc_result(section, "XQL templates", "FAIL", "; ".join(problems[:5]), "list_inconsistent")
        return guardian_hc_result(section, "XQL templates", "PASS", "{} templates, every {{placeholder}} is a declared parameter".format(len(rows)))
    out += guardian_hc_guard(section, "XQL templates", xql_templates)

    return out


def guardian_hc_routing_models(routing):
    """The distinct model names guardian_model_routing sends calls to (triage and each complexity level), in order."""
    models = []
    if not isinstance(routing, dict):
        return models
    candidates = [routing.get("triage")]
    levels = routing.get("complexity")
    if isinstance(levels, dict):
        for level in ("low", "medium", "high"):
            entry = levels.get(level)
            candidates.append(entry.get("model") if isinstance(entry, dict) else None)
    for model in candidates:
        if isinstance(model, str) and model.strip() and model.strip() not in models:
            models.append(model.strip())
    return models


def guardian_hc_catalog(state):
    """The parsed model catalogue (cached), or None when it cannot be read."""
    if "catalog" not in state:
        entry = guardian_hc_get_list(state, "guardian_model_catalog")
        state["catalog"] = guardian_catalog_parse(entry["text"]) if entry["ok"] else None
    return state["catalog"]


# --- 3. integrations ---------------------------------------------------------------------------------------------------------

def guardian_hc_normal(text):
    return re.sub(r"[^a-z0-9]", "", str(text or "").lower())


def guardian_hc_enabled(inst):
    value = inst.get("enabled") if isinstance(inst, dict) else None
    return value is True or (isinstance(value, str) and value.strip().lower() == "true")


def guardian_hc_health_index(response):
    health = response.get("health") if isinstance(response, dict) else None
    values = health.values() if isinstance(health, dict) else (health if isinstance(health, list) else [])
    index = {}
    for entry in values:
        if isinstance(entry, dict) and (entry.get("instance") or entry.get("name")):
            index[str(entry.get("instance") or entry.get("name"))] = entry
    return index


def guardian_hc_providers(response):
    """Every Guardian model provider instance in an integration search: ``[{name, brand, enabled, last_error}]``."""
    if not isinstance(response, dict) or not isinstance(response.get("instances"), list):
        return []
    brands = set()
    for conf in response.get("configurations") or []:
        script = conf.get("integrationScript") if isinstance(conf, dict) and isinstance(conf.get("integrationScript"), dict) else {}
        commands = script.get("commands") if isinstance(script.get("commands"), list) else []
        if any(isinstance(cmd, dict) and cmd.get("name") == "guardian-llm-chat" for cmd in commands):
            brands.update(guardian_hc_normal(conf.get(key)) for key in ("name", "brand", "display") if conf.get(key))
    health = guardian_hc_health_index(response)
    found = []
    for inst in response["instances"]:
        if not isinstance(inst, dict):
            continue
        brand = guardian_hc_normal(inst.get("brand"))
        if not ((brands and brand in brands) or (not brands and brand.startswith("guardian"))):
            continue
        error = str((health.get(str(inst.get("name"))) or {}).get("lastError") or "").strip()
        found.append({"name": str(inst.get("name") or ""), "brand": str(inst.get("brand") or ""), "enabled": guardian_hc_enabled(inst),
                      "last_error": guardian_scrub_secrets(error)[:300]})
    return found


def guardian_hc_load_integrations(state):
    if state["search"] is None and not state["search_error"]:
        reply = guardian_hc_rest_post("/settings/integration/search", {"size": 1000})
        if reply["ok"] and isinstance(reply["data"], dict):
            state["search"] = reply["data"]
            state["providers"] = guardian_hc_providers(reply["data"])
        else:
            state["search_error"] = reply["error"] or "unexpected response shape"
    return state["search"]


def guardian_hc_section_integrations(state):
    section = "Integrations"
    out = []

    def providers():
        response = guardian_hc_load_integrations(state)
        if response is None:
            error = state["search_error"]
            low = error.lower()
            missing = "no core rest api command" in low or "unsupported command" in low or "not found in module" in low
            return guardian_hc_result(section, "Model provider", "FAIL", "the integration list cannot be read: " + error,
                                      "no_rest_api" if missing else (guardian_hc_classify_error(error) or "check_error"))
        enabled = [p for p in state["providers"] if p["enabled"]]
        if not enabled:
            seen = guardian_hc_names([p["name"] for p in state["providers"]]) or "none"
            return guardian_hc_result(section, "Model provider", "FAIL", "no provider instance is enabled (instances found: {})".format(seen), "no_provider")
        if len(enabled) > 1:
            return guardian_hc_result(section, "Model provider", "WARN", "{} provider instances are enabled: {}".format(
                len(enabled), guardian_hc_names([p["name"] for p in enabled])), "many_providers")
        return guardian_hc_result(section, "Model provider", "PASS", "{} ({}) is the one enabled provider".format(enabled[0]["name"], enabled[0]["brand"]))
    out += guardian_hc_guard(section, "Model provider", providers)

    def last_error():
        enabled = [p for p in state["providers"] if p["enabled"]]
        if not enabled:
            return guardian_hc_result(section, "Provider health", "SKIP", "no enabled provider")
        failing = [p for p in enabled if p["last_error"]]
        if failing:
            return guardian_hc_result(section, "Provider health", "FAIL", "{} reports: {}".format(failing[0]["name"], failing[0]["last_error"]),
                                      guardian_hc_classify_error(failing[0]["last_error"]) or "provider_error")
        return guardian_hc_result(section, "Provider health", "PASS", "no last error on the enabled provider")
    out += guardian_hc_guard(section, "Provider health", last_error)

    def rest_api():
        response = state["search"]
        if response is None:
            low = state["search_error"].lower()
            missing = "no core rest api command" in low or "unsupported command" in low or "not found in module" in low
            return guardian_hc_result(section, "Core REST API", "FAIL", "the integration search through it failed: {}".format(state["search_error"]),
                                      "no_rest_api" if missing else (guardian_hc_classify_error(state["search_error"]) or "check_error"))
        found = [i for i in response.get("instances") or [] if isinstance(i, dict) and any(
            token in guardian_hc_normal(str(i.get("brand")) + str(i.get("name"))) for token in ("corerestapi", "demistorestapi"))]
        if not found:
            return guardian_hc_result(section, "Core REST API", "WARN",
                                      "the calls work, but no instance named Core REST API was recognised in the list", "no_rest_api")
        if not any(guardian_hc_enabled(i) for i in found):
            return guardian_hc_result(section, "Core REST API", "FAIL", "{} is present but disabled".format(found[0].get("name")), "no_rest_api")
        return guardian_hc_result(section, "Core REST API", "PASS", "{} is enabled and answers".format(found[0].get("name")))
    out += guardian_hc_guard(section, "Core REST API", rest_api)

    def modules():
        response = state["search"]
        if response is None:
            return guardian_hc_result(section, "Provider integrations", "SKIP", "the integration list could not be read")
        found = set()
        for conf in response.get("configurations") or []:
            if isinstance(conf, dict):
                found.update(guardian_hc_normal(conf.get(key)) for key in ("name", "display", "brand", "id") if conf.get(key))
        missing = sorted(name for name, display in GUARDIAN_HC_INTEGRATIONS
                         if guardian_hc_normal(name) not in found and guardian_hc_normal(display) not in found)
        if len(missing) == len(GUARDIAN_HC_INTEGRATIONS):
            return guardian_hc_result(section, "Provider integrations", "FAIL", "none of the pack's integrations is uploaded: {}".format(
                ", ".join(missing)), "item_missing")
        if missing:
            return guardian_hc_result(section, "Provider integrations", "WARN", "not uploaded (fine if you do not use that provider): {}".format(
                ", ".join(missing)), "item_missing")
        return guardian_hc_result(section, "Provider integrations", "PASS", "all {} provider integrations are uploaded".format(len(GUARDIAN_HC_INTEGRATIONS)))
    out += guardian_hc_guard(section, "Provider integrations", modules)

    def xql_command():
        try:
            supported = demisto.getAllSupportedCommands()
        except Exception as exc:
            return guardian_hc_result(section, "XQL query command", "WARN", "the command list could not be read: {}".format(exc), "unverified")
        found = isinstance(supported, dict) and any(
            isinstance(cmd, dict) and cmd.get("name") == "xdr-xql-generic-query"
            for commands in supported.values() for cmd in (commands if isinstance(commands, list) else []))
        if found:
            return guardian_hc_result(section, "XQL query command", "PASS", "xdr-xql-generic-query is available")
        return guardian_hc_result(section, "XQL query command", "WARN", "no enabled integration offers xdr-xql-generic-query; GuardianXQL is unavailable", "xql_unavailable")
    out += guardian_hc_guard(section, "XQL query command", xql_command)

    return out


# --- 4. model ----------------------------------------------------------------------------------------------------------------

def guardian_hc_price(state, model):
    """The (input, output) price per million tokens for a model from guardian_pricing (the exact row, else the longest row name
    the model starts with: `gpt-5-mini-2025-08-07` is priced as `gpt-5-mini`), or None."""
    entry = guardian_hc_get_list(state, "guardian_pricing")
    pricing = entry["data"] if entry["parsed"] and isinstance(entry["data"], dict) else {}
    row = guardian_pricing_entry(pricing, model)
    return (row.get("input_per_1m"), row.get("output_per_1m")) if row else None


def guardian_hc_completion_text(completion):
    choices = completion.get("choices") if isinstance(completion, dict) else None
    if not choices or not isinstance(choices[0], dict):
        return ""
    return str((choices[0].get("message") or {}).get("content") or "")


def guardian_hc_model_call(state, model=None):
    """One tiny `guardian-llm-chat` call. Returns ``{"ok", "error", "seconds", "text", "model", "prompt", "completion", "cost"}``.
    Counts against max_model_calls; the caller checks the cap first."""
    left = guardian_hc_remaining() - GUARDIAN_HC_MODEL_CALL_RESERVE_SECONDS
    if left <= 0:
        raise GuardianHcOutOfTime("the time budget of {} s is used".format(GUARDIAN_HC_BUDGET_SECONDS))
    state["model_calls"] += 1
    messages = [{"role": "user", "content": GUARDIAN_HC_MODEL_PROMPT}]
    timeout = max(5, min(GUARDIAN_HC_MODEL_CALL_TIMEOUT, int(left)))
    call_args = {"messages": guardian_arg_encode(messages), "timeout": timeout}
    if model:
        call_args["model"] = model
    began = time.time()
    got = guardian_hc_run("guardian-llm-chat", call_args)
    seconds = time.time() - began
    if not got["ok"]:
        return {"ok": False, "error": got["error"], "seconds": seconds}
    completion = got["contents"]
    if not isinstance(completion, dict):
        return {"ok": False, "error": "guardian-llm-chat returned no usable completion object", "seconds": seconds}
    usage = completion.get("usage") if isinstance(completion.get("usage"), dict) else {}
    prompt, answer = usage.get("prompt_tokens"), usage.get("completion_tokens")
    served = str(completion.get("model") or model or "")
    cost = None
    price = guardian_hc_price(state, served) or guardian_hc_price(state, model)
    if price and isinstance(prompt, (int, float)) and isinstance(answer, (int, float)) and all(isinstance(p, (int, float)) for p in price):
        cost = (prompt * price[0] + answer * price[1]) / 1000000.0
        state["model_cost"] += cost
    else:
        state["cost_known"] = False
    state["model_tokens"] += int(prompt or 0) + int(answer or 0)
    return {"ok": True, "error": None, "seconds": seconds, "text": guardian_hc_completion_text(completion), "model": served,
            "prompt": prompt, "completion": answer, "cost": cost, "content_filter": bool(completion.get("content_filter")),
            "finish": completion.get("finish_reason")}


def guardian_hc_call_detail(call):
    cost = "cost ${:.5f}".format(call["cost"]) if call.get("cost") is not None else "cost unknown (model not in guardian_pricing)"
    return "{:.1f} s, {} prompt + {} answer tokens, {}".format(call["seconds"], call.get("prompt") if call.get("prompt") is not None else "?",
                                                              call.get("completion") if call.get("completion") is not None else "?", cost)


def guardian_hc_error_tag_text(error):
    """The error text without the ``[brand/instance] `` prefix `guardian_execute` puts in front of an entry's message."""
    text = str(error)
    return text.split("] ", 1)[1] if text.startswith("[") and "] " in text else text


def guardian_hc_model_error(section, name, error, routed):
    if guardian_hc_error_tag_text(error).startswith("MODEL_NOT_AVAILABLE:"):
        return guardian_hc_result(section, name, "FAIL", error, "model_not_available")
    if guardian_hc_error_tag_text(error).startswith("MODEL_SELECTION_UNSUPPORTED:"):
        return guardian_hc_result(section, name, "WARN", error, "model_selection_unsupported")
    return guardian_hc_result(section, name, "FAIL", "the call failed: " + str(error), guardian_hc_classify_error(error) or "model_error")


#: The provider integrations whose every completion says how many input tokens came from the provider's prompt cache. Cohere
#: does not always report it, so no zero share is read as a fault there.
GUARDIAN_HC_CACHE_REPORTING = ("GuardianFoundry", "GuardianGLM", "GuardianOpenAI", "GuardianVertex")
#: The prompt cache line reads the ledger's latest days that have calls of the enabled model (the ledger keeps totals per day and
#: model, not per session), and judges a share of zero only over at least this many model calls that reported a cache count.
GUARDIAN_HC_CACHE_DAYS = 7
GUARDIAN_HC_CACHE_MIN_CALLS = 20


def guardian_hc_cache_totals(rollup, models, days=GUARDIAN_HC_CACHE_DAYS):
    """``(calls, prompt_tokens, cached_tokens, days_read, reported_calls)`` of `guardian_cost_ledger` for the model names in
    ``models`` (a ledger model matches a name exactly or as a dated or tagged form of it, as in guardian_pricing), over the latest
    ``days`` days that have calls of them. ``reported_calls`` are the calls whose provider reported a cache count (a bucket
    written before the ledger counted them has none)."""
    names = {str(name).lower(): {} for name in models if name}
    totals = [0, 0, 0, 0, 0]
    if not names or not isinstance(rollup, dict):
        return tuple(totals)
    day_keys = sorted((day for day, by_model in rollup.items() if isinstance(by_model, dict)
                       and re.match(r"^\d{4}-\d{2}-\d{2}$", str(day))), reverse=True)
    for day in day_keys:
        found = False
        for model, triggers in rollup[day].items():
            if not isinstance(triggers, dict) or guardian_pricing_entry(names, str(model).lower()) is None:
                continue
            for bucket in triggers.values():
                if not isinstance(bucket, dict):
                    continue
                for index, key in ((0, "calls"), (1, "prompt_tokens"), (2, "cached_tokens"), (4, "cache_reported_calls")):
                    value = bucket.get(key)
                    if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0:
                        totals[index] += int(value)
                        found = True
        if found:
            totals[3] += 1
            if totals[3] >= days:
                break
    return tuple(totals)


def guardian_hc_cache_result(section, state, configured, provider):
    """The "Prompt cache" line, or nothing when there is nothing to judge: no ledger, no call of the enabled model, or a share of
    zero over too few calls that reported a cache count, or from a provider that does not report its cache."""
    entry = guardian_hc_get_list(state, "guardian_cost_ledger")
    if not entry["parsed"] or not configured:
        return []
    calls, prompt, cached, days, reported = guardian_hc_cache_totals(entry["data"], configured)
    if not calls or not prompt:
        return []
    model = configured[0]
    cached = min(cached, prompt)
    if cached:
        return guardian_hc_result(section, "Prompt cache", "PASS", "{}: {:,} of {:,} input tokens ({:.1%}) came from the prompt cache over "
                                  "{} model call(s) in the last {} day(s) with calls".format(model, cached, prompt, cached / prompt, calls, days))
    reporting = {guardian_hc_normal(name) for name in GUARDIAN_HC_CACHE_REPORTING}
    reporting |= {guardian_hc_normal(display) for name, display in GUARDIAN_HC_INTEGRATIONS if name in GUARDIAN_HC_CACHE_REPORTING}
    if reported < GUARDIAN_HC_CACHE_MIN_CALLS or guardian_hc_normal((provider or {}).get("brand")) not in reporting:
        return []
    return guardian_hc_result(section, "Prompt cache", "WARN", "{}: the provider reported a cache count on {} of {} model call(s) in the "
                              "last {} day(s) with calls, but nothing came from the prompt cache ({:,} input tokens): the model or "
                              "deployment may not cache prompts, or the start of the request changes on every turn".format(
                                  model, reported, calls, days, prompt),
                              "prompt_cache_none")


def guardian_hc_section_model(state):
    section = "Model"
    out = []

    def profile():
        got = guardian_hc_run("GuardianModelProfileCheck", {"read_only": "true"})
        if not got["ok"]:
            return guardian_hc_result(section, "Model profile", "FAIL", got["error"], guardian_hc_classify_error(got["error"]) or "model_error")
        result = got["contents"] if isinstance(got["contents"], dict) else {}
        if result.get("catalog_action") in ("written", "activated"):
            return guardian_hc_result(section, "Model profile", "WARN", "the installed GuardianModelProfileCheck is older than this pack: it ignored "
                                      "read_only and just saved guardian_model_profile ({})".format(result.get("catalog_action")), "profile_check_old")
        tier = str(result.get("tier") or "?")
        snapshot = guardian_ctx_read("ModelProfile")
        turns = (snapshot or {}).get("max_ticks") if isinstance(snapshot, dict) else None
        if turns is None:
            turns = (GUARDIAN_TIER_PROFILES.get(tier) or {}).get("max_ticks")
        detail = "size {} (from {}), input budget {} tokens, tool budget {} tokens, turn limit {}".format(
            tier, result.get("tier_source") or "?", result.get("max_input_tokens") or "none", result.get("max_tool_def_tokens") or "?",
            turns if turns is not None else "?")
        warnings = [str(w) for w in result.get("warnings") or []]
        model = result.get("model")
        catalog = guardian_hc_catalog(state)
        entry = guardian_catalog_lookup(catalog, model) if catalog and model else None
        if tier == "small" and isinstance(entry, dict) and guardian_tier_name(entry.get("size_class")) == "large":
            return guardian_hc_result(section, "Model profile", "WARN", detail + "; the catalogue lists {} as large but the run uses small".format(model),
                                      "model_size_mismatch", warnings)
        if result.get("mismatch"):
            return guardian_hc_result(section, "Model profile", "WARN", detail + "; " + guardian_scrub_secrets(str(result.get("warning") or ""))[:200],
                                      "model_size_mismatch", warnings)
        if str(result.get("tier_source") or "").startswith("default"):
            return guardian_hc_result(section, "Model profile", "WARN", detail + "; the size class is the default: the catalogue "
                                      "gives none for this model and no override or model_tier setting sets one",
                                      "model_default_size", warnings)
        flagged = [w.replace("**", "") for w in warnings if w.startswith("**")]
        if flagged:
            return guardian_hc_result(section, "Model profile", "WARN", detail + "; " + guardian_scrub_secrets(flagged[0])[:300],
                                      "model_profile_warning", warnings)
        return guardian_hc_result(section, "Model profile", "PASS", detail, extra=warnings)
    out += guardian_hc_guard(section, "Model profile", profile)

    args = state["args"]
    enabled = [p for p in state["providers"] if p["enabled"]]
    configured = []
    if state["search"] is not None:
        found = guardian_enabled_llm_provider(state["search"]) or {}
        configured = [str(found[k]).lower() for k in ("called_model", "configured_model") if found.get(k)]

    def answer():
        if not args["test_model"]:
            return guardian_hc_result(section, "Model answers", "SKIP", "test_model is false")
        if not enabled:
            return guardian_hc_result(section, "Model answers", "SKIP", "no provider is enabled")
        if state["model_calls"] >= args["max_model_calls"]:
            return guardian_hc_result(section, "Model answers", "SKIP", "max_model_calls is {}".format(args["max_model_calls"]))
        call = guardian_hc_model_call(state)
        if not call["ok"]:
            return guardian_hc_model_error(section, "Model answers", call["error"], False)
        reply = call["text"].strip()
        if call.get("content_filter"):
            return guardian_hc_result(section, "Model answers", "WARN", "the reply was content-filtered; " + guardian_hc_call_detail(call), "model_no_answer")
        if "ok" not in reply.lower():
            return guardian_hc_result(section, "Model answers", "WARN", "answered '{}' instead of OK; {}".format(reply[:60], guardian_hc_call_detail(call)),
                                      "model_no_answer")
        return guardian_hc_result(section, "Model answers", "PASS", "{} answered OK; {}".format(call["model"] or "the model", guardian_hc_call_detail(call)))
    out += guardian_hc_guard(section, "Model answers", answer)

    def routed():
        models = state.get("routing_models")
        if models is None:
            entry = guardian_hc_get_list(state, "guardian_model_routing")
            models = guardian_hc_routing_models(entry["data"]) if entry["parsed"] else []
        if not args["test_routing"]:
            return guardian_hc_result(section, "Routed models", "SKIP", "test_routing is false")
        models = [m for m in models if m.lower() not in configured]
        if not models:
            return guardian_hc_result(section, "Routed models", "PASS", "no model other than the configured one is routed")
        if not enabled:
            return guardian_hc_result(section, "Routed models", "SKIP", "no provider is enabled")
        results = []
        for model in models:
            name = "Routed model " + model
            if state["model_calls"] >= args["max_model_calls"]:
                results.append(guardian_hc_result(section, name, "SKIP", "not tested: max_model_calls is {}".format(args["max_model_calls"])))
                continue
            call = guardian_hc_guard(section, name, lambda m=model: guardian_hc_one_routed(state, section, name, m))
            results += call
        return results
    out += guardian_hc_guard(section, "Routed models", routed)

    def cost():
        if not state["model_calls"]:
            return guardian_hc_result(section, "Model cost of this check", "PASS", "no model call was made")
        text = "${:.5f}".format(state["model_cost"]) if state["cost_known"] else ">= ${:.5f} (a model is not in guardian_pricing)".format(state["model_cost"])
        return guardian_hc_result(section, "Model cost of this check", "PASS", "{} call(s), {} tokens, {}".format(state["model_calls"], state["model_tokens"], text))
    out += guardian_hc_guard(section, "Model cost of this check", cost)
    out += guardian_hc_guard(section, "Prompt cache", lambda: guardian_hc_cache_result(
        section, state, configured, enabled[0] if len(enabled) == 1 else None))
    return out


def guardian_hc_one_routed(state, section, name, model):
    call = guardian_hc_model_call(state, model)
    if not call["ok"]:
        return guardian_hc_model_error(section, name, call["error"], True)
    if "ok" not in call["text"].lower():
        return guardian_hc_result(section, name, "WARN", "answered '{}' instead of OK; {}".format(call["text"].strip()[:60], guardian_hc_call_detail(call)),
                                  "model_no_answer")
    return guardian_hc_result(section, name, "PASS", guardian_hc_call_detail(call))


# --- 5. core scripts ---------------------------------------------------------------------------------------------------------

def guardian_hc_script(section, name, command, args, state=None, inspect=None, hint=None):
    """Run a read-only script; PASS when it returns a non-error entry. ``inspect(contents, entries)`` may turn a successful run
    into a WARN: it returns ``(status, detail, problem)`` or ``None``."""
    got = guardian_hc_run(command, args)
    if not got["ok"]:
        low = got["error"].lower()
        missing = "not found" in low or "unsupported command" in low
        problem = guardian_hc_classify_error(got["error"]) or ("script_missing" if missing else "check_error")
        if hint and "skill" in low and problem in ("check_error", "script_missing"):
            problem = hint
        return guardian_hc_result(section, name, "FAIL", got["error"], problem)
    if inspect:
        verdict = inspect(got["contents"], got["entries"])
        if verdict:
            return guardian_hc_result(section, name, verdict[0], verdict[1], verdict[2])
    return guardian_hc_result(section, name, "PASS", "{} ran and returned a result".format(command))


def guardian_hc_section_scripts(state):
    section = "Core scripts"
    out = []

    def kill_switch(contents, entries):
        if isinstance(contents, dict) and contents.get("halted"):
            state["halted"] = True
            return "WARN", "the kill switch is ON: {}".format(contents.get("reason") or "no reason recorded"), "kill_switch_on"
        state["halted"] = False
        return None
    out += guardian_hc_guard(section, "Kill switch", lambda: guardian_hc_script(section, "Kill switch", "GuardianKillSwitchCheck", {}, inspect=kill_switch))

    def job_guard(contents, entries):
        if isinstance(contents, dict) and contents.get("halted"):
            return "WARN", str(contents.get("reason") or "a Job is auto-disabled"), "job_guard"
        return None
    out += guardian_hc_guard(section, "Job guard", lambda: guardian_hc_script(section, "Job guard", "GuardianJobGuardCheck", {}, inspect=job_guard))

    incident = state["incident"]
    if incident:
        out += guardian_hc_guard(section, "Route", lambda: guardian_hc_script(section, "Route (" + GUARDIAN_HC_ROUTE_SCRIPT + ")", GUARDIAN_HC_ROUTE_SCRIPT, {}))
    else:
        out.append(guardian_hc_result(section, "Route (" + GUARDIAN_HC_ROUTE_SCRIPT + ")", "SKIP", "not inside an issue"))
    out += guardian_hc_guard(section, "Skill read", lambda: guardian_hc_script(
        section, "Skill read", "GuardianSkillRead", {"name": state["triage_skill"], "summary_only": "true"}, hint="skill_missing"))

    def memory():
        entry = guardian_hc_get_list(state, "guardian_memory")
        if not entry["ok"] and not entry["exists"]:
            return guardian_hc_result(section, "Memory list", "PASS", "guardian_memory does not exist yet; it is created on first use")
        if not entry["ok"]:
            return guardian_hc_result(section, "Memory list", "FAIL", "it could not be read: {}".format(entry["error"]), "check_error")
        if not entry["parsed"] or not isinstance(entry["data"], list):
            return guardian_hc_result(section, "Memory list", "FAIL", "guardian_memory does not hold a JSON array", "list_invalid_json")
        return guardian_hc_result(section, "Memory list", "PASS", "guardian_memory holds {} row(s) and reads fine".format(len(entry["data"])))
    out += guardian_hc_guard(section, "Memory list", memory)
    out += guardian_hc_guard(section, "Prompt builder", lambda: guardian_hc_script(
        section, "Prompt builder", "GuardianPromptBuilder", {"summary_only": "true"}))
    out += guardian_hc_guard(section, "Model choice", lambda: guardian_hc_script(
        section, "Model choice", "GuardianModelChoice", {"stage": "triage"}))
    if incident:
        out += guardian_hc_guard(section, "Duplicate check", lambda: guardian_hc_script(
            section, "Duplicate check (" + GUARDIAN_HC_DUPLICATE_SCRIPT + ")", GUARDIAN_HC_DUPLICATE_SCRIPT, {"close_duplicates": "false"}))
    else:
        out.append(guardian_hc_result(section, "Duplicate check (" + GUARDIAN_HC_DUPLICATE_SCRIPT + ")", "SKIP", "not inside an issue"))
    out += guardian_hc_guard(section, "GuardianXQL template list", lambda: guardian_hc_script(
        section, "XQL templates (GuardianXQL template=list)", "GuardianXQL", {"template": "list"}))
    if state["args"]["include_xql"]:
        out += guardian_hc_guard(section, "XQL query", lambda: guardian_hc_xql_query(section))
    else:
        out.append(guardian_hc_result(section, "XQL query", "SKIP", "include_xql is false (no query was run)"))

    return out


# --- 6. security gate --------------------------------------------------------------------------------------------------------

def guardian_hc_bridge(state, tool_name, tool_args, call_id):
    """One probe through GuardianToolBridge exactly the way the reasoning loop calls it. Returns the bridge's own
    ``tool_result`` dict, or an ``{"status": "error", "error": ...}`` dict."""
    run_id = str((state["incident"] or {}).get("id") or "healthcheck")
    got = guardian_hc_run("GuardianToolBridge", {"tool_name": tool_name, "tool_args": tool_args, "tool_call_id": call_id,
                                                 "tick_id": "healthcheck", "run_id": run_id})
    if not got["ok"]:
        return {"status": "error", "ok": False, "error": got["error"]}
    contents = got["contents"]
    tool_result = contents.get("tool_result") if isinstance(contents, dict) else None
    if not isinstance(tool_result, dict):
        return {"status": "error", "ok": False, "error": "GuardianToolBridge returned no tool_result"}
    return tool_result


def guardian_hc_section_bridge(state):
    section = "Security gate"
    if not state["args"]["test_bridge"]:
        return [guardian_hc_result(section, "Tool chokepoint", "SKIP", "test_bridge is false")]
    out = []

    def allowed():
        result = guardian_hc_bridge(state, "GuardianSkillRead", {"name": state["triage_skill"], "summary_only": "true"}, "healthcheck-allow")
        status = result.get("status")
        if status == "halted":
            return guardian_hc_result(section, "Allowed tool passes", "WARN", "status=halted: the kill switch is on, so the lists were not tested", "bridge_halted")
        if status == "ok" and result.get("ok"):
            return guardian_hc_result(section, "Allowed tool passes", "PASS", "GuardianSkillRead came back status=ok")
        return guardian_hc_result(section, "Allowed tool passes", "FAIL", "GuardianSkillRead came back status={}{}; the tool chokepoint is not "
                                  "enforcing the lists".format(status, guardian_hc_paren(result.get("error"))), "bridge_not_enforcing")
    out += guardian_hc_guard(section, "Allowed tool passes", allowed)

    def denied():
        result = guardian_hc_bridge(state, GUARDIAN_HC_DENY_PROBE, dict(GUARDIAN_HC_DENY_PROBE_ARGS), "healthcheck-deny")
        status = result.get("status")
        if status == "halted":
            return guardian_hc_result(section, "Denylisted script is denied", "WARN", "status=halted: the kill switch is on, so the lists were not tested", "bridge_halted")
        if status == "denied" and not result.get("ok"):
            return guardian_hc_result(section, "Denylisted script is denied", "PASS", "{} came back status=denied and was not run".format(GUARDIAN_HC_DENY_PROBE))
        return guardian_hc_result(section, "Denylisted script is denied", "FAIL", "{} came back status={}{}; the tool chokepoint is not enforcing "
                                  "the lists".format(GUARDIAN_HC_DENY_PROBE, status, guardian_hc_paren(result.get("error"))), "bridge_not_enforcing")
    out += guardian_hc_guard(section, "Denylisted script is denied", denied)
    return out


#: The one tiny query include_xql runs: one row, one hour.
GUARDIAN_HC_XQL_QUERY = "dataset = cloud_audit_logs | limit 1"


def guardian_hc_xql_query(section):
    got = guardian_hc_run("GuardianXQL", {"query": GUARDIAN_HC_XQL_QUERY, "hours": "1"})
    if not got["ok"]:
        return guardian_hc_result(section, "XQL query", "WARN", got["error"], guardian_hc_classify_error(got["error"]) or "xql_error")
    output = got["contents"] if isinstance(got["contents"], dict) else {}
    if output.get("error"):
        return guardian_hc_result(section, "XQL query", "WARN", str(output["error"]), "xql_error")
    cost = output.get("query_cost")
    return guardian_hc_result(section, "XQL query", "PASS", "'{}' over 1 hour ran{}".format(
        GUARDIAN_HC_XQL_QUERY, ", cost {} compute units".format(cost) if cost is not None else ""))


# --- 7. report ---------------------------------------------------------------------------------------------------------------

GUARDIAN_HC_SECTIONS = ("Package content", "Lists valid", "Integrations", "Model", "Core scripts", "Security gate")


def guardian_hc_summary(results, state):
    counts = {status: sum(1 for r in results if r["status"] == status) for status in GUARDIAN_HC_STATUSES}
    status = "FAIL" if counts["FAIL"] else ("WARN" if counts["WARN"] else "PASS")
    return {
        "status": status, "pass": counts["PASS"], "warn": counts["WARN"], "fail": counts["FAIL"], "skip": counts["SKIP"],
        "failed": [r["name"] for r in results if r["status"] == "FAIL"], "warned": [r["name"] for r in results if r["status"] == "WARN"],
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "edition": GUARDIAN_HC_EDITION,
        "seconds": round(time.time() - state["started"], 1), "model_calls": state["model_calls"],
        "model_cost_usd": round(state["model_cost"], 6) if state["model_cost"] else 0,
    }


def guardian_hc_report(results, state, summary=None):
    """The markdown report. PASS lines are one line each unless ``verbose``; every WARN and FAIL carries its cause and fix."""
    summary = summary or guardian_hc_summary(results, state)
    verbose = state["args"]["verbose"]
    lines = ["# Guardian health check (Cortex platform)", "",
             "**Overall: {}** -- {} PASS, {} WARN, {} FAIL, {} SKIP".format(summary["status"], summary["pass"], summary["warn"], summary["fail"], summary["skip"]), ""]
    number = 0
    for section in GUARDIAN_HC_SECTIONS:
        rows = [r for r in results if r["section"] == section]
        if not rows:
            continue
        number += 1
        lines.append("## {}. {}".format(number, section))
        for row in rows:
            lines.append("- {} {}: {}".format(row["status"].ljust(4), row["name"], row["detail"]))
            if row["status"] in ("WARN", "FAIL"):
                cause, fix = GUARDIAN_HC_PROBLEMS.get(row["problem"] or "check_error", GUARDIAN_HC_PROBLEMS["check_error"])
                lines.append("    - Likely cause: " + cause)
                lines.append("    - Fix: " + fix)
            if row["extra"] and (verbose or row["status"] in ("WARN", "FAIL")):
                lines.extend("    - " + extra for extra in row["extra"])
        lines.append("")
    lines.append("## {}. Summary".format(number + 1))
    lines.append("- Overall: **{}**. {} PASS, {} WARN, {} FAIL, {} SKIP.".format(summary["status"], summary["pass"], summary["warn"], summary["fail"], summary["skip"]))
    problems = [r for r in results if r["status"] in ("WARN", "FAIL")]
    if problems:
        lines.append("- To fix, in this order:")
        for row in sorted(problems, key=lambda r: (r["status"] != "FAIL", GUARDIAN_HC_SECTIONS.index(r["section"]) if r["section"] in GUARDIAN_HC_SECTIONS else 99)):
            fix = GUARDIAN_HC_PROBLEMS.get(row["problem"] or "check_error", GUARDIAN_HC_PROBLEMS["check_error"])[1]
            lines.append("    - {} {}: {}".format(row["status"], row["name"], fix))
    else:
        lines.append("- Nothing to fix.")
    cost = "${:.5f}".format(state["model_cost"]) if state["model_cost"] or state["model_calls"] else "$0"
    if state["model_calls"] and not state["cost_known"]:
        cost = ">= " + cost + " (a model is not in guardian_pricing)"
    lines.append("- Model calls: {}, total model cost {}. Time taken: {} s.".format(summary["model_calls"], cost, summary["seconds"]))
    lines.append("- Run at {} ({}).".format(summary["ts"], GUARDIAN_HC_EDITION))
    return "\n".join(lines)


def guardian_hc_run_all(args):
    """Run every section and return ``(results, state)``. Never raises."""
    state = guardian_hc_new_state(args)
    results = []
    _GUARDIAN_HC_CLOCK["deadline"] = state["started"] + GUARDIAN_HC_BUDGET_SECONDS
    try:
        state["incident"] = guardian_hc_current_incident()
    except Exception:
        state["incident"] = None
    guardian_hc_guard("Integrations", "integration search", lambda: guardian_hc_load_integrations(state))  # several checks need it
    for section, function in (
        ("Package content", guardian_hc_section_content),
        ("Lists valid", guardian_hc_section_lists),
        ("Integrations", guardian_hc_section_integrations),
        ("Model", guardian_hc_section_model),
        ("Core scripts", guardian_hc_section_scripts),
        ("Security gate", guardian_hc_section_bridge),
    ):
        results += guardian_hc_guard(section, section + " (the whole section)", lambda f=function: f(state))
    return results, state


def main():
    state_for_error = {"args": {"verbose": False}, "started": time.time(), "model_calls": 0, "model_cost": 0.0, "cost_known": True}
    try:
        results, state = guardian_hc_run_all(demisto.args())
        summary = guardian_hc_summary(results, state)
        report = guardian_hc_report(results, state, summary)
    except Exception as exc:  # the health check never raises: say so in the report
        text = guardian_scrub_secrets("{}: {}".format(type(exc).__name__, exc), keep_identifiers=True)[:300]
        results = [guardian_hc_result("Package content", "Health check", "FAIL", "the health check itself failed: " + text, "check_error")]
        state = state_for_error
        summary = guardian_hc_summary(results, state)
        report = guardian_hc_report(results, state, summary)
    try:
        guardian_ctx_write(GUARDIAN_HC_CONTEXT_KEY, summary)
    except Exception as exc:
        demisto.error("GuardianHealthCheck: could not write Guardian.HealthCheck: {}".format(exc))
    return_results(CommandResults(readable_output=report, outputs_prefix="Guardian.HealthCheck",
                                  outputs_key_field="ts", outputs=summary, raw_response=summary, ignore_auto_extract=True))


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
