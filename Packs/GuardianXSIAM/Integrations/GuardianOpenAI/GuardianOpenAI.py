"""GuardianOpenAI — model-plane integration for any server that speaks the OpenAI Chat Completions API.

Implements the single ``guardian-llm-chat`` command of the Guardian model plane (see
``docs/GUARDIAN_LLM_CHAT_CONTRACT.md``) against a gateway or inference server that serves
``POST <base>/chat/completions`` (LiteLLM, vLLM, SGLang, Ollama, OpenAI itself, and most on-premises gateways), and
returns the canonical ``Guardian.LLM.Completion`` shape, so nothing else in the pack changes when this provider is the
enabled one.

Open-weight models behind a gateway need three things the hosted APIs do not:
  * thinking models write ``<think>...</think>`` into ``content``; it is removed, and ``reasoning_content`` /
    ``reasoning`` never become content;
  * a server without tool-call parsing writes the call as text (Hermes ``<tool_call>{...}</tool_call>`` blocks, or the
    gpt-oss "harmony" format); it is recovered into a real tool call;
  * the server may ignore ``role: tool`` turns, so tool results can be sent as plain text (``tool_result_format``).

All HTTP goes through ``BaseClient._http_request`` with the instance's ``verify`` flag unchanged, so the container's
``REQUESTS_CA_BUNDLE`` (a custom certificate authority) is honoured whenever "Trust any certificate" is off.
"""

import copy
import json
import re
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

import demistomock as demisto
import requests
import urllib3
from CommonServerPython import *  # noqa # pylint: disable=unused-wildcard-import
from CommonServerUserPython import *  # noqa

# Disable insecure warnings
urllib3.disable_warnings()

""" CONSTANTS """

DEFAULT_TIMEOUT = 200
MAX_TIMEOUT = 600
#: A call that is not bound by the contract's per-call ``timeout`` is repeated this many times on a retryable status.
DEFAULT_RETRIES = 3
RETRY_BACKOFF_FACTOR = 5
RETRY_AFTER_CAP_SECONDS = 60
#: 429 is a rate limit; 500, 502 and 503 are the usual transient answers of a gateway whose upstream restarted.
#: 504 is not retried: the gateway already waited a whole upstream timeout, and a repeat would multiply that wait.
#: A read timeout is never retried either, for the same reason. The request is stateless, so repeating it is safe.
RETRYABLE_STATUS_CODES = (429, 500, 502, 503)
CONTENT_FILTER_FINISH_REASON = "content_filter"

AUTH_BEARER = "bearer"
AUTH_HEADER = "header"
AUTH_NONE = "none"
AUTH_TYPES = (AUTH_BEARER, AUTH_HEADER, AUTH_NONE)
DEFAULT_AUTH_TYPE = AUTH_BEARER
DEFAULT_AUTH_HEADER = "api-key"
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")

FAMILY_AUTO = "auto"
FAMILY_STANDARD = "standard"
FAMILY_REASONING = "reasoning"
FAMILY_CHOICES = (FAMILY_AUTO, FAMILY_STANDARD, FAMILY_REASONING)
#: Names that look like OpenAI reasoning models (o1, o3, o4-mini, gpt-5 ...), which take only the default temperature
#: and ``max_completion_tokens``. Any other name is "standard".
REASONING_MODEL_RE = re.compile(r"^(o\d|gpt-5)", re.IGNORECASE)

MODEL_TIER_CHOICES = ("auto", "small", "medium", "large")
DEFAULT_MODEL_TIER = "auto"

TOOL_RESULT_FORMAT_NATIVE = "native"
TOOL_RESULT_FORMAT_TEXT = "text"
TOOL_RESULT_FORMAT_CHOICES = (TOOL_RESULT_FORMAT_NATIVE, TOOL_RESULT_FORMAT_TEXT)
TOOL_CALL_TEXT_ARGS_MAX_CHARS = 4000

#: The instance's "Reasoning effort": the empty choice sends nothing.
REASONING_EFFORT_NOT_SENT = "Not sent (default)"
REASONING_EFFORT_CHOICES = ("low", "medium", "high", "xhigh")

#: Request fields the "Extra request body" may never set: Guardian owns them.
EXTRA_BODY_PROTECTED = ("messages", "tools", "model", "stream")

# test-module sends a tiny completion. A thinking model can spend a very small budget entirely on reasoning
# (finish_reason "length", empty content) -- that is still a successful round trip.
TEST_MODULE_MAX_TOKENS = 16

#: The start of the error text for a model the caller asked for (the `model` argument) that the server does not have.
MODEL_NOT_AVAILABLE_PREFIX = "MODEL_NOT_AVAILABLE:"
MODEL_ERROR_PREFIXES = (MODEL_NOT_AVAILABLE_PREFIX, "MODEL_SELECTION_UNSUPPORTED:")

CHAT_SUFFIX = "/chat/completions"
MODELS_SUFFIX = "/models"

""" ENDPOINT / ERROR HELPERS """


def normalize_base_url(raw: str) -> str:
    """Turn what an operator pastes into the full chat-completions URL.

    ``https://llm.example.internal/v1`` becomes ``https://llm.example.internal/v1/chat/completions``; a URL that already
    ends with ``/chat/completions`` is used as given; trailing slashes are removed. The path is never guessed: if the
    server needs ``/v1``, the operator includes it.
    """
    url = (raw or "").strip().rstrip("/")
    if not url:
        raise DemistoException("Base URL is required.")
    if not re.match(r"^https?://[^/\s]+", url, re.IGNORECASE):
        raise DemistoException(f"Base URL must start with http:// or https:// (got: {url!r}).")
    if url.lower().endswith(CHAT_SUFFIX):
        return url
    return f"{url}{CHAT_SUFFIX}"


def models_url_of(chat_url: str) -> str:
    """The ``/models`` URL that goes with a chat-completions URL."""
    base = chat_url[: -len(CHAT_SUFFIX)] if chat_url.lower().endswith(CHAT_SUFFIX) else chat_url
    return f"{base}{MODELS_SUFFIX}"


def _status_code_of(exc: "BaseException") -> Optional[int]:
    res = getattr(exc, "res", None)
    return getattr(res, "status_code", None) if res is not None else None


def _extract_error_body(exc: "BaseException") -> Optional[Dict[str, Any]]:
    """Best-effort parsed JSON error body of a DemistoException raised by _http_request, else None."""
    res = getattr(exc, "res", None)
    if res is None:
        return None
    try:
        body = res.json()
    except Exception:
        return None
    return body if isinstance(body, dict) else None


def _error_text(exc: "BaseException") -> str:
    """The error body of a failed call as one lowercase string (JSON dumped, else the message)."""
    body = _extract_error_body(exc)
    if body is not None:
        return json.dumps(body).lower()
    return str(getattr(exc, "message", "") or exc).lower()


def _error_hint(status_code: Optional[int]) -> Optional[str]:
    if status_code == 401:
        return "Authentication failed (HTTP 401): check the API key and the Authentication type (bearer, header or none)."
    if status_code == 403:
        return (
            "Access denied (HTTP 403): the key may not use this model or this route, or a network rule on the gateway "
            "blocks this caller."
        )
    if status_code == 404:
        return (
            "Not found (HTTP 404): check the Base URL (does the server need /v1 in it?) and the Model name. "
            "Run !guardian-openai-list-models to see what the server offers."
        )
    if status_code == 429:
        return (
            "The server rate-limited the request (HTTP 429) and the retries were used up. Check the key's or the "
            "model's tokens-per-minute quota."
        )
    if status_code is not None and status_code >= 500:
        return f"The server answered HTTP {status_code}: it is down, restarting, or its model backend failed."
    return None


_MODEL_MISSING_RE = re.compile(
    r"does not exist|not found|invalid model|unknown model|model_not_found|no such model|not available|not supported"
    r"|not deployed|not loaded|try pulling it",
    re.IGNORECASE,
)


def _model_missing(exc: "BaseException") -> bool:
    """Whether the server answered that the model it was asked for does not exist: HTTP 400 or 404 whose error
    names the model (vLLM: "The model `x` does not exist"; LiteLLM: "Invalid model name passed in model=x";
    Ollama: "model 'x' not found"). A 404 that says nothing about a model is a wrong URL, not a missing model."""
    if _status_code_of(exc) not in (400, 404):
        return False
    text = _error_text(exc)
    return "model" in text and bool(_MODEL_MISSING_RE.search(text))


""" ARGUMENT HELPERS (identical contract handling to the other Guardian provider integrations) """


def _decode_json_text(raw: str) -> Any:
    """Parse JSON text, or a ``b64:`` argument (base64 of the JSON text). XSIAM damages JSON arguments that carry deeply
    nested backslash escapes, so Guardian's own callers send ``messages``/``tools``/``response_format`` base64-encoded
    (see GuardianCommon.guardian_arg_encode); plain JSON is still accepted."""
    if raw.startswith("b64:"):
        import base64

        try:
            return json.loads(base64.b64decode(raw[4:]).decode("utf-8"))
        except Exception as exc:  # binascii.Error, UnicodeDecodeError and JSON errors alike
            raise ValueError(f"invalid b64 argument: {exc}")
    return json.loads(raw)


def _parse_json_arg(
    args: Dict[str, Any],
    name: str,
    expected_types: Tuple[type, ...],
    required: bool = False,
) -> Any:
    raw = args.get(name)
    if raw in (None, ""):
        if required:
            raise DemistoException(f'"{name}" is required.')
        return None
    if isinstance(raw, expected_types):
        return raw
    if not isinstance(raw, str):
        raise DemistoException(
            f'"{name}" must be a JSON {"/".join(t.__name__ for t in expected_types)} (as a string).'
        )
    try:
        parsed = _decode_json_text(raw)
    except (TypeError, ValueError) as exc:
        raise DemistoException(f'"{name}" must be valid JSON. Error: {exc}')
    if not isinstance(parsed, expected_types):
        raise DemistoException(
            f'"{name}" must be a JSON {"/".join(t.__name__ for t in expected_types)}, '
            f"got {type(parsed).__name__}."
        )
    return parsed


def _parse_tool_choice(raw: Optional[Any]) -> Optional[Any]:
    if raw in (None, ""):
        return None
    if isinstance(raw, (dict, list)):
        return raw
    stripped = str(raw).strip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            return json.loads(stripped)
        except (TypeError, ValueError) as exc:
            raise DemistoException(f'"tool_choice" looked like JSON but failed to parse: {exc}')
    return stripped  # plain string: "auto" | "none" | "required"


def _arg_to_float(args: Dict[str, Any], name: str) -> Optional[float]:
    raw = args.get(name)
    if raw in (None, ""):
        return None
    try:
        return float(raw)
    except (TypeError, ValueError):
        raise DemistoException(f'"{name}" must be a number, got: {raw!r}')


def _arg_to_optional_bool(args: Dict[str, Any], name: str) -> Optional[bool]:
    raw = args.get(name)
    if raw in (None, ""):
        return None
    return argToBoolean(raw)


def _arg_to_call_timeout(args: Dict[str, Any]) -> Optional[float]:
    """The contract's optional per-call ``timeout`` (seconds): a hard wall-clock bound for this one
    call, capped by the instance's own request timeout. ``None`` when unset."""
    value = _arg_to_float(args, "timeout")
    if value is not None and value <= 0:
        raise DemistoException(f'"timeout" must be a positive number of seconds, got: {value!r}')
    return value


""" RESPONSE RECOVERY (open-weight models behind a gateway) """

_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)


def strip_thinking(content: Any) -> Any:
    """``content`` without the model's visible thinking.

    Three shapes are removed: paired ``<think>...</think>`` blocks; a ``</think>`` with no opening tag (a chat template
    that puts ``<think>`` in the prompt) together with everything before it; and a ``<think>`` that is never closed
    (the reply was cut while thinking) together with everything after it. Non-text content is returned unchanged.
    """
    if not isinstance(content, str) or "think>" not in content.lower():
        return content
    text = _THINK_BLOCK_RE.sub("", content)
    closing = text.lower().rfind("</think>")
    if closing != -1:
        text = text[closing + len("</think>"):]
    opening = text.lower().find("<think>")
    if opening != -1:
        text = text[:opening]
    return text.strip()


_HERMES_BLOCK_RE = re.compile(r"<tool_call>\s*(.*?)\s*</tool_call>", re.DOTALL | re.IGNORECASE)


def _new_call_id(kind: str, index: int) -> str:
    return f"call_{kind}_{index}_{uuid.uuid4().hex[:8]}"


def recover_hermes_tool_calls(content: Any) -> Tuple[Any, List[Dict[str, Any]]]:
    """Return ``(content, tool_calls)``: every well-formed ``<tool_call>{"name": ..., "arguments": {...}}</tool_call>``
    block in the text becomes a tool call and is removed from the text. A block that is not valid JSON, or has no
    name, is left in the text. ``arguments`` is always a JSON string."""
    if not isinstance(content, str) or "<tool_call>" not in content.lower():
        return content, []
    calls: List[Dict[str, Any]] = []
    spans: List[Tuple[int, int]] = []
    for match in _HERMES_BLOCK_RE.finditer(content):
        try:
            payload = json.loads(match.group(1))
        except ValueError:
            continue
        if not isinstance(payload, dict):
            continue
        function = payload.get("function") if isinstance(payload.get("function"), dict) else payload
        name = function.get("name")
        if not isinstance(name, str) or not name.strip():
            continue
        arguments = function.get("arguments", function.get("parameters"))
        if isinstance(arguments, str):
            try:
                json.loads(arguments)
            except ValueError:
                continue
        elif arguments is None:
            arguments = {}
        if not isinstance(arguments, str):
            arguments = json.dumps(arguments)
        calls.append(
            {
                "id": _new_call_id("hermes", len(calls)),
                "type": "function",
                "function": {"name": name.strip(), "arguments": arguments},
            }
        )
        spans.append(match.span())
    if not calls:
        return content, []
    rest, position = [], 0
    for start, end in spans:
        rest.append(content[position:start])
        position = end
    rest.append(content[position:])
    return "".join(rest).strip(), calls


#: gpt-oss models can answer with their native "harmony" tool-call text instead of a tool_calls entry, for example
#: ``<|start|>assistant<|channel|>commentary to=functions.ip <|constrain|>json<|message|>{"value": "1.2.3.4"}<|call|>``.
_HARMONY_CALL_RE = re.compile(
    r"to=functions\.([A-Za-z0-9_.\-]+)[^{<]*(?:<\|constrain\|>[a-z]+)?<\|message\|>(\{.*?\})\s*<\|call\|>", re.DOTALL
)


def recover_harmony_tool_call(content: Any) -> Tuple[Any, List[Dict[str, Any]]]:
    """Return ``(content, tool_calls)``: a harmony-format call found in text becomes one tool call, and the text is cleared."""
    if not isinstance(content, str) or "<|call|>" not in content:
        return content, []
    match = _HARMONY_CALL_RE.search(content)
    if not match:
        return content, []
    try:
        arguments = json.loads(match.group(2))
    except ValueError:
        return content, []
    call = {
        "id": _new_call_id("harmony", 0),
        "type": "function",
        "function": {"name": match.group(1), "arguments": json.dumps(arguments)},
    }
    return "", [call]


""" TOOL RESULTS AS TEXT """


def _content_to_text(content: Any) -> str:
    """Message ``content`` as plain text: a list of parts is joined, ``None`` is empty."""
    if content is None:
        return ""
    if isinstance(content, list):
        return "".join(part.get("text", "") if isinstance(part, dict) else str(part) for part in content)
    return content if isinstance(content, str) else str(content)


def _tool_call_names_by_id(messages: List[Dict[str, Any]]) -> Dict[str, str]:
    names: Dict[str, str] = {}
    for message in messages:
        for call in message.get("tool_calls") or []:
            if not isinstance(call, dict):
                continue
            function = call.get("function") if isinstance(call.get("function"), dict) else {}
            name = function.get("name") or call.get("name")
            if call.get("id") and name:
                names[str(call["id"])] = str(name)
    return names


def _tool_call_as_text(call: Any) -> str:
    """``[tool call] getIncidents {"size": "3"}``: one tool call written as a plain line of text."""
    if not isinstance(call, dict):
        return f"[tool call] {call}"
    function = call.get("function") if isinstance(call.get("function"), dict) else {}
    name = function.get("name") or call.get("name") or "unknown"
    arguments = function.get("arguments") if "arguments" in function else call.get("arguments")
    if isinstance(arguments, str):
        try:
            arguments = json.loads(arguments)
        except ValueError:
            arguments = arguments.strip()
    if arguments in (None, "", {}):
        return f"[tool call] {name}"
    rendered = arguments if isinstance(arguments, str) else json.dumps(arguments, ensure_ascii=False, default=str)
    if len(rendered) > TOOL_CALL_TEXT_ARGS_MAX_CHARS:
        rendered = rendered[:TOOL_CALL_TEXT_ARGS_MAX_CHARS] + "..."
    return f"[tool call] {name} {rendered}"


def messages_with_tool_results_as_text(messages: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """``tool_result_format = text``: the tool round-trip as plain text, for a server that never answers the turn after a
    ``role: tool`` message. An assistant message with ``tool_calls`` keeps its text and gains one ``[tool call]`` line
    per call (no ``tool_calls`` field). A ``role: tool`` message becomes a ``role: user`` message
    ``[tool result for <name> (call <id>)]`` plus the result, merged into an adjacent user message so the server never
    sees two user turns in a row. System messages and every other message are kept as they are."""
    names = _tool_call_names_by_id(messages)
    out: List[Dict[str, Any]] = []
    last_was_tool_result = False
    for message in messages:
        if not isinstance(message, dict):
            continue
        role = message.get("role") or "user"
        if role == "tool":
            call_id = message.get("tool_call_id")
            name = message.get("name") or names.get(str(call_id)) or "tool"
            label = f"{name} (call {call_id})" if call_id else str(name)
            block = f"[tool result for {label}]\n{_content_to_text(message.get('content'))}"
            if out and out[-1]["role"] == "user":
                out[-1]["content"] = f"{out[-1]['content']}\n\n{block}"
            else:
                out.append({"role": "user", "content": block})
            last_was_tool_result = True
            continue
        if role == "assistant" and message.get("tool_calls"):
            text = _content_to_text(message.get("content"))
            lines = ([text] if text else []) + [_tool_call_as_text(call) for call in message["tool_calls"]]
            out.append({"role": "assistant", "content": "\n".join(lines)})
            last_was_tool_result = False
            continue
        entry = dict(message)
        if role == "user" and last_was_tool_result and out and out[-1]["role"] == "user":
            out[-1]["content"] = f"{out[-1]['content']}\n\n{_content_to_text(entry.get('content'))}"
        else:
            out.append(entry)
        last_was_tool_result = False
    return out


""" ADAPTER """


class OpenAIAdapter:
    """URL, auth, request-body and response translation for one OpenAI-compatible server and model."""

    def __init__(
        self,
        base_url: str,
        model: str,
        auth_type: str = DEFAULT_AUTH_TYPE,
        auth_header: str = DEFAULT_AUTH_HEADER,
        api_key: str = "",
        model_label: str = "",
        model_tier: str = DEFAULT_MODEL_TIER,
        model_family: str = FAMILY_AUTO,
        reasoning_effort: Optional[str] = None,
        omit_params: Optional[List[str]] = None,
        max_output_tokens: Optional[int] = None,
        tool_result_format: str = TOOL_RESULT_FORMAT_NATIVE,
        extra_body: Optional[Dict[str, Any]] = None,
        send_cache_key: bool = False,
    ) -> None:
        self.url = normalize_base_url(base_url)
        self.model = model
        self.auth_type = auth_type if auth_type in AUTH_TYPES else DEFAULT_AUTH_TYPE
        self.auth_header = auth_header or DEFAULT_AUTH_HEADER
        self.api_key = api_key or ""
        self.model_label = (model_label or "").strip()
        self.model_tier = model_tier if model_tier in MODEL_TIER_CHOICES else DEFAULT_MODEL_TIER
        self.model_family = model_family if model_family in FAMILY_CHOICES else FAMILY_AUTO
        self.reasoning_effort = reasoning_effort or None
        self.omit_params = {p for p in (omit_params or []) if p}
        self.max_output_tokens = max_output_tokens
        self.tool_result_format = (
            tool_result_format if tool_result_format in TOOL_RESULT_FORMAT_CHOICES else TOOL_RESULT_FORMAT_NATIVE
        )
        self.extra_body = dict(extra_body or {})
        self.send_cache_key = bool(send_cache_key)

    def with_model(self, model: Optional[str]) -> "OpenAIAdapter":
        """This adapter for another model name (the request's ``model``). The catalogue label belongs to the configured
        model, so a routed call drops it; everything else (URL, credentials, options) is unchanged."""
        model = (model or "").strip()
        if not model or model == self.model:
            return self
        clone = copy.copy(self)
        clone.model = model
        clone.model_label = ""
        return clone

    @property
    def is_reasoning(self) -> bool:
        if self.model_family == FAMILY_REASONING:
            return True
        if self.model_family == FAMILY_STANDARD:
            return False
        return bool(REASONING_MODEL_RE.match(self.model or ""))

    def scrub(self, text: Any) -> str:
        """``text`` with the API key removed, for every error message and log line."""
        out = str(text)
        if self.api_key:
            out = out.replace(self.api_key, "***")
        return out

    def build_headers(self) -> Dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.auth_type == AUTH_BEARER:
            headers["Authorization"] = f"Bearer {self.api_key}"
        elif self.auth_type == AUTH_HEADER:
            headers[self.auth_header] = self.api_key
        return headers

    def build_request_body(self, request: Dict[str, Any]) -> Dict[str, Any]:
        body = {k: v for k, v in request.items() if v is not None}
        if not self.send_cache_key:
            body.pop("prompt_cache_key", None)  # a server that does not know the field may reject it: sent only when opted in
        messages = body.get("messages") or []
        if self.tool_result_format == TOOL_RESULT_FORMAT_TEXT:
            body["messages"] = messages_with_tool_results_as_text(messages)
        reasoning = self.is_reasoning

        if reasoning:
            body.pop("temperature", None)  # only the default is accepted
        if self.reasoning_effort:
            body["reasoning_effort"] = body.get("reasoning_effort") or self.reasoning_effort  # the operator opted in
        elif not reasoning:
            body.pop("reasoning_effort", None)  # a server that does not think may reject it
        if not body.get("tools"):
            body.pop("tools", None)
            body.pop("tool_choice", None)
            body.pop("parallel_tool_calls", None)

        if self.max_output_tokens and "max_tokens" not in body and "max_completion_tokens" not in body:
            body["max_tokens"] = self.max_output_tokens
        if reasoning and "max_tokens" in body:
            body["max_completion_tokens"] = body.pop("max_tokens")

        for key, value in self.extra_body.items():
            if key not in EXTRA_BODY_PROTECTED:
                body[key] = value
        body["model"] = self.model
        body["stream"] = False
        for name in self.omit_params:
            if name not in EXTRA_BODY_PROTECTED:
                body.pop(name, None)
        return body

    def handle_input_content_filter(self, exc: "BaseException") -> Optional[Dict[str, Any]]:
        """A prompt rejected pre-generation is an HTTP 400 whose error code or type says ``content_filter`` (or the
        Azure ``ResponsibleAIPolicyViolation`` / LiteLLM ``content_policy_violation``); return it as a structured
        result, not an error."""
        if _status_code_of(exc) != 400:
            return None
        body = _extract_error_body(exc)
        if body is None:
            return None
        error = body.get("error") or {}
        if not isinstance(error, dict):
            return None
        inner = error.get("innererror") or {}
        codes = [
            str(error.get("code") or "").lower(),
            str(error.get("type") or "").lower(),
            str((inner or {}).get("code") or "").lower(),
        ]
        if not any("content_filter" in c or "content_policy" in c or "responsibleaipolicyviolation" in c for c in codes):
            return None
        message = error.get("message") or "Request blocked by the server's content filter."
        return self.empty_content_filter_result(message, raw_error=body)

    def empty_content_filter_result(self, message: str, raw_error: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return {
            "id": None,
            "model": self.reported_model(None),
            "model_tier": self.model_tier,
            "created": None,
            "choices": [],
            "finish_reason": CONTENT_FILTER_FINISH_REASON,
            "content_filter": True,
            "content_filter_detail": {"message": message, "raw_error": raw_error},
            "usage": {"prompt_tokens": None, "completion_tokens": None, "total_tokens": None, "cached_tokens": None},
        }

    def reported_model(self, response_model: Any) -> str:
        """The model name to report: the catalogue label when set, else the response's own ``model``, else the request's."""
        if self.model_label:
            return self.model_label
        if isinstance(response_model, str) and response_model.strip():
            return response_model
        return self.model

    @staticmethod
    def _content_text(content: Any) -> Any:
        """Some servers return ``content`` as a list of parts; the contract carries plain text."""
        if isinstance(content, list):
            return _content_to_text(content)
        return content

    @staticmethod
    def _tool_calls(tool_calls: Any) -> Any:
        """Tool calls in the contract's shape: every call has an ``id``, and ``arguments`` is a JSON string (a few
        servers return an object)."""
        if not isinstance(tool_calls, list):
            return tool_calls
        fixed = []
        for index, call in enumerate(tool_calls):
            if isinstance(call, dict) and isinstance(call.get("function"), dict):
                function = dict(call["function"])
                if not isinstance(function.get("arguments"), str):
                    function["arguments"] = json.dumps(function.get("arguments") or {})
                call = {**call, "function": function}
                if not call.get("id"):
                    call["id"] = _new_call_id("native", index)
            fixed.append(call)
        return fixed

    def normalize_response(self, raw: Dict[str, Any]) -> Dict[str, Any]:
        choices: List[Dict[str, Any]] = []
        content_filter_flag = False
        content_filter_detail: Optional[Dict[str, Any]] = None
        top_finish_reason: Optional[str] = None

        for choice in raw.get("choices") or []:
            message = choice.get("message") or {}
            finish_reason = choice.get("finish_reason")
            if finish_reason == CONTENT_FILTER_FINISH_REASON:
                content_filter_flag = True
                if content_filter_detail is None and choice.get("content_filter_results"):
                    content_filter_detail = {
                        "message": "The completion was cut by the server's content filter.",
                        "content_filter_results": choice.get("content_filter_results"),
                    }
            # `reasoning_content` and `reasoning` are the model's thinking: they are never read here.
            text = strip_thinking(self._content_text(message.get("content")))
            calls = self._tool_calls(message.get("tool_calls"))
            if not calls:
                text, calls = recover_hermes_tool_calls(text)
            if not calls:
                text, calls = recover_harmony_tool_call(text)
            if calls and finish_reason in (None, "", "stop"):
                finish_reason = "tool_calls"
            choices.append(
                {
                    "index": choice.get("index"),
                    "message": {
                        "role": message.get("role"),
                        "content": text,
                        "tool_calls": calls or None,
                    },
                    "finish_reason": finish_reason,
                }
            )
            if top_finish_reason is None:
                top_finish_reason = finish_reason

        if not choices:
            # A prompt blocked by an asynchronous filter can come back as 200 with no choices.
            for result in raw.get("prompt_filter_results") or []:
                filters = (result or {}).get("content_filter_results") or {}
                if any(isinstance(v, dict) and v.get("filtered") for v in filters.values()):
                    return self.empty_content_filter_result(
                        "The prompt was blocked by the server's content filter.",
                        raw_error={"prompt_filter_results": raw.get("prompt_filter_results")},
                    )

        usage_raw = raw.get("usage") or {}
        prompt_details = usage_raw.get("prompt_tokens_details")
        cached_tokens = prompt_details.get("cached_tokens") if isinstance(prompt_details, dict) else None
        if cached_tokens is None:
            cached_tokens = usage_raw.get("cached_tokens", usage_raw.get("prompt_cache_hit_tokens"))
        prompt_tokens, completion_tokens = usage_raw.get("prompt_tokens"), usage_raw.get("completion_tokens")
        total_tokens = usage_raw.get("total_tokens")
        if total_tokens is None and isinstance(prompt_tokens, int) and isinstance(completion_tokens, int):
            total_tokens = prompt_tokens + completion_tokens

        return {
            "id": raw.get("id"),
            "model": self.reported_model(raw.get("model")),
            "model_tier": self.model_tier,
            "created": raw.get("created"),
            "choices": choices,
            "finish_reason": top_finish_reason,
            "content_filter": content_filter_flag,
            "content_filter_detail": content_filter_detail,
            "usage": {
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "total_tokens": total_tokens,
                "cached_tokens": cached_tokens,
            },
        }


""" CLIENT CLASS """


class Client(BaseClient):
    """Thin BaseClient wrapper around the adapter; all HTTP goes through ``_http_request``."""

    def __init__(self, adapter: OpenAIAdapter, verify: bool, proxy: bool, timeout: int = DEFAULT_TIMEOUT):
        super().__init__(base_url=adapter.url, verify=verify, proxy=proxy, timeout=timeout)
        self.adapter = adapter

    def _post_with_retries(self, adapter: OpenAIAdapter, body: Dict[str, Any], call_timeout: Optional[float]) -> Any:
        """POST the body. The whole call, retries and their waits included, finishes within the request timeout (or the
        contract's per-call ``timeout`` when that is smaller). With a per-call ``timeout`` it is one attempt. Otherwise a
        retryable status is repeated after a backoff (the server's ``Retry-After`` when it sends one) while time is left; a
        timeout is never repeated."""
        total = min(self.timeout, call_timeout) if call_timeout else self.timeout
        deadline = time.time() + total
        attempts = 1 if call_timeout else DEFAULT_RETRIES + 1
        for attempt in range(attempts):
            try:
                return self._http_request(
                    method="POST",
                    full_url=adapter.url,
                    headers=adapter.build_headers(),
                    json_data=body,
                    timeout=total if attempt == 0 else max(1.0, deadline - time.time()),
                    ok_codes=(200,),
                    retries=0,
                )
            except DemistoException as exc:
                if attempt + 1 >= attempts or _status_code_of(exc) not in RETRYABLE_STATUS_CODES:
                    raise
                headers = getattr(getattr(exc, "res", None), "headers", None) or {}
                try:
                    delay = min(float(headers.get("Retry-After")), RETRY_AFTER_CAP_SECONDS)
                except (TypeError, ValueError):
                    delay = RETRY_BACKOFF_FACTOR * (2**attempt)
                if time.time() + delay >= deadline:
                    raise  # no time left for another attempt
                demisto.debug(f"GuardianOpenAI: HTTP {_status_code_of(exc)}, retrying in {delay}s ({attempt + 1}/{attempts - 1})")
                time.sleep(delay)
        raise DemistoException("unreachable")  # pragma: no cover

    def chat_completion(
        self, request: Dict[str, Any], call_timeout: Optional[float] = None, model: Optional[str] = None
    ) -> Dict[str, Any]:
        """One chat-completion round trip, returned as the canonical Guardian.LLM.Completion dict.

        ``model`` (the contract's optional argument) sends this call to another model name than the configured one; a
        model the server does not have is an error that starts with ``MODEL_NOT_AVAILABLE:``.

        ``call_timeout`` (the contract's per-call ``timeout``) makes this a hard wall-clock bound: one attempt,
        no retries. A content-filter rejection is returned as a structured result, not raised. The API key never
        appears in an error.
        """
        adapter = self.adapter.with_model(model)
        routed = adapter is not self.adapter
        body = adapter.build_request_body(request)
        try:
            raw_response = self._post_with_retries(adapter, body, call_timeout)
        except requests.exceptions.Timeout as exc:
            raise DemistoException(
                adapter.scrub(f"Request timeout after {min(self.timeout, call_timeout) if call_timeout else self.timeout}s: {exc}")
            )
        except DemistoException as exc:
            content_filter_result = adapter.handle_input_content_filter(exc)
            if content_filter_result is not None:
                return content_filter_result
            message = adapter.scrub(exc.message)
            if routed and _model_missing(exc):
                raise DemistoException(
                    f"{MODEL_NOT_AVAILABLE_PREFIX} model '{adapter.model}' is not served by this server; "
                    f"run !guardian-openai-list-models for the names it offers. Original error: {message}"
                )
            hint = _error_hint(_status_code_of(exc))
            if hint:
                raise DemistoException(f"{hint} Original error: {message}")
            if "timed out" in message.lower() and "timeout" not in message.lower():
                raise DemistoException(f"Request timeout: {message}")
            raise DemistoException(message)

        if not isinstance(raw_response, dict):
            raise DemistoException(
                "The server did not answer with an OpenAI chat completion. Check the Base URL (does it need /v1?)."
            )
        return adapter.normalize_response(raw_response)

    def list_models(self) -> Any:
        """``GET <base>/models`` (the raw JSON)."""
        return self._http_request(
            method="GET",
            full_url=models_url_of(self.adapter.url),
            headers=self.adapter.build_headers(),
            timeout=min(self.timeout, 60),
            ok_codes=(200,),
            retries=0,
        )


def parse_extra_body(raw: Any) -> Dict[str, Any]:
    """The instance's "Extra request body" as a dict: empty means none; anything that is not a JSON object, or that sets a
    field Guardian owns (messages, tools, model, stream), is an error that names the problem."""
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return {}
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError as exc:
            raise DemistoException(f'"Extra request body" must be a JSON object. It is not valid JSON: {exc}')
    if not isinstance(raw, dict):
        raise DemistoException(f'"Extra request body" must be a JSON object, got {type(raw).__name__}.')
    protected = [key for key in raw if key in EXTRA_BODY_PROTECTED]
    if protected:
        raise DemistoException(
            f'"Extra request body" may not set {", ".join(sorted(protected))}: Guardian sets {", ".join(EXTRA_BODY_PROTECTED)} '
            "on every request."
        )
    return raw


def parse_reasoning_effort(raw: Any) -> Optional[str]:
    value = str(raw or "").strip().lower()
    if not value or value.startswith("not sent"):
        return None
    if value not in REASONING_EFFORT_CHOICES:
        raise DemistoException(f'"Reasoning effort" must be one of {", ".join(REASONING_EFFORT_CHOICES)} (got {raw!r}).')
    return value


def _secret_param(params: Dict[str, Any], name: str) -> str:
    value = params.get(name) or ""
    if isinstance(value, dict):  # a type-9 credentials param; type 4 arrives as a plain string
        value = value.get("password") or ""
    return str(value)


def build_adapter(params: Dict[str, Any]) -> OpenAIAdapter:
    model = (params.get("model") or "").strip()
    if not model:
        raise DemistoException('"Model" is required: the model name the server expects in every request.')

    auth_type = (params.get("auth_type") or DEFAULT_AUTH_TYPE).strip().lower()
    if auth_type not in AUTH_TYPES:
        raise DemistoException(f'"Authentication" must be one of {", ".join(AUTH_TYPES)} (got {auth_type!r}).')
    api_key = _secret_param(params, "api_key").strip()
    if auth_type in (AUTH_BEARER, AUTH_HEADER) and not api_key:
        raise DemistoException('"API key" is required for this authentication type (choose "none" for a server without one).')
    auth_header = (params.get("auth_header") or DEFAULT_AUTH_HEADER).strip()
    if auth_type == AUTH_HEADER and not _HEADER_NAME_RE.match(auth_header):
        raise DemistoException(f'"Header name" is not a valid HTTP header name: {auth_header!r}.')

    max_output_tokens = None
    if params.get("max_output_tokens") not in (None, ""):
        try:
            max_output_tokens = int(params["max_output_tokens"])
        except (TypeError, ValueError):
            raise DemistoException(f'"Max output tokens" must be a whole number, got: {params["max_output_tokens"]!r}')
        if max_output_tokens <= 0:
            raise DemistoException('"Max output tokens" must be positive.')

    model_tier = (params.get("model_tier") or DEFAULT_MODEL_TIER).strip().lower()
    tool_result_format = (params.get("tool_result_format") or TOOL_RESULT_FORMAT_NATIVE).strip().lower()

    return OpenAIAdapter(
        base_url=params.get("url") or "",
        model=model,
        auth_type=auth_type,
        auth_header=auth_header,
        api_key=api_key,
        model_label=(params.get("model_label") or "").strip(),
        model_tier=model_tier,
        model_family=(params.get("model_family") or FAMILY_AUTO).strip().lower(),
        reasoning_effort=parse_reasoning_effort(params.get("reasoning_effort")),
        omit_params=argToList(params.get("omit_params")),
        max_output_tokens=max_output_tokens,
        tool_result_format=tool_result_format,
        extra_body=parse_extra_body(params.get("extra_body")),
        send_cache_key=argToBoolean(params.get("prompt_cache_key") or False),
    )


def request_timeout_of(params: Dict[str, Any]) -> int:
    """The per-call timeout in seconds: the "Request timeout" field (default 200, at most 600)."""
    raw = params.get("request_timeout")
    if raw in (None, ""):
        return DEFAULT_TIMEOUT
    try:
        value = int(float(raw))
    except (TypeError, ValueError):
        raise DemistoException(f'"Request timeout (seconds)" must be a whole number, got: {raw!r}')
    if value <= 0:
        raise DemistoException('"Request timeout (seconds)" must be positive.')
    return min(value, MAX_TIMEOUT)


""" COMMAND FUNCTIONS """


def test_module(client: Client) -> str:
    """Minimal completion proving the URL, the model name and the credentials work."""
    result = client.chat_completion(
        {
            "messages": [{"role": "user", "content": "ping"}],
            "max_tokens": TEST_MODULE_MAX_TOKENS,
        }
    )
    if result.get("content_filter"):
        detail = (result.get("content_filter_detail") or {}).get("message")
        raise DemistoException(
            f"test-module completion was blocked by the server's content filter ({detail}). Check the configured model."
        )
    if not result.get("choices"):
        raise DemistoException(
            "The server answered, but the reply has no choices. Check the Base URL (does it need /v1?) and the Model name."
        )
    return "ok"


def _resolve_messages(args: Dict[str, Any]) -> list:
    """The effective messages array: ``messages`` (every production caller), or ``user_message`` with an optional
    ``system_message`` (a one-turn convenience for the Playground). Giving both shapes is rejected."""
    messages = _parse_json_arg(args, "messages", expected_types=(list,), required=False)
    system_message = args.get("system_message") or None
    user_message = args.get("user_message") or None

    if messages is not None and (system_message or user_message):
        raise DemistoException('Provide either "messages", or "system_message"/"user_message" -- not both.')
    if messages is not None:
        return messages
    if not user_message:
        raise DemistoException(
            'Provide "messages" (a JSON array), or "user_message" (optionally with "system_message").'
        )
    built: list = []
    if system_message:
        built.append({"role": "system", "content": system_message})
    built.append({"role": "user", "content": user_message})
    return built


def guardian_llm_chat_command(client: Client, args: Dict[str, Any]) -> CommandResults:
    messages = _resolve_messages(args)
    tools = _parse_json_arg(args, "tools", expected_types=(list,))
    response_format = _parse_json_arg(args, "response_format", expected_types=(dict,))
    tool_choice = _parse_tool_choice(args.get("tool_choice"))
    temperature = _arg_to_float(args, "temperature")
    reasoning_effort = args.get("reasoning_effort") or None
    parallel_tool_calls = _arg_to_optional_bool(args, "parallel_tool_calls")
    call_timeout = _arg_to_call_timeout(args)

    request = {
        "messages": messages,
        "tools": tools,
        "tool_choice": tool_choice,
        "response_format": response_format,
        "temperature": temperature,
        "reasoning_effort": reasoning_effort,
        "parallel_tool_calls": parallel_tool_calls,
        # the caller's session id; the adapter sends it as `prompt_cache_key` only when the instance option is on
        "prompt_cache_key": str(args.get("cache_key") or "").strip() or None,
    }

    result = client.chat_completion(request, call_timeout=call_timeout, model=(args.get("model") or "").strip() or None)

    if result.get("content_filter"):
        detail = (result.get("content_filter_detail") or {}).get("message")
        readable_output = tableToMarkdown(
            "Guardian LLM Completion — BLOCKED BY CONTENT FILTER",
            {"Model": result.get("model"), "Finish Reason": result.get("finish_reason"), "Detail": detail},
        )
    else:
        usage = result.get("usage") or {}
        first_message = ((result.get("choices") or [{}])[0]).get("message", {}) or {}
        readable_output = tableToMarkdown(
            "Guardian LLM Completion",
            {
                "Model": result.get("model"),
                "Model Size": result.get("model_tier"),
                "Finish Reason": result.get("finish_reason"),
                "Content": first_message.get("content"),
                "Tool Calls": len(first_message.get("tool_calls") or []),
                "Prompt Tokens": usage.get("prompt_tokens"),
                "Completion Tokens": usage.get("completion_tokens"),
                "Cached Tokens": usage.get("cached_tokens"),
                "Total Tokens": usage.get("total_tokens"),
            },
        )

    return CommandResults(
        outputs_prefix="Guardian.LLM.Completion",
        outputs=result,
        readable_output=readable_output,
        raw_response=result,
    )


def _model_rows(payload: Any) -> List[Dict[str, Any]]:
    """The rows of a ``/models`` answer: OpenAI, vLLM, LiteLLM and Ollama send ``{"data": [{"id": ...}]}``; some servers a
    bare list or ``{"models": [...]}``."""
    entries: Any = payload
    if isinstance(payload, dict):
        entries = payload.get("data")
        if not isinstance(entries, list):
            entries = payload.get("models")
    rows = []
    for entry in entries if isinstance(entries, list) else []:
        if isinstance(entry, str):
            entry = {"id": entry}
        if not isinstance(entry, dict):
            continue
        model_id = next((str(entry[k]) for k in ("id", "name", "model") if entry.get(k)), "")
        if model_id:
            rows.append(
                {
                    "id": model_id,
                    "owned_by": str(entry.get("owned_by") or ""),
                    "context_length": entry.get("max_model_len") or entry.get("context_length") or entry.get("context_window"),
                }
            )
    return rows


def guardian_openai_list_models_command(client: Client, args: Dict[str, Any]) -> CommandResults:
    """List the model names this server offers, so the Model field can be checked before it is configured. Read-only."""
    url = models_url_of(client.adapter.url)
    try:
        payload = client.list_models()
    except DemistoException as exc:
        status = _status_code_of(exc)
        if status in (404, 405, 501):
            return CommandResults(
                readable_output=(
                    f"This server has no models route (GET {url} answered HTTP {status}). That is normal for some gateways. "
                    "Ask the gateway owner for the exact model name, and check the Base URL: a server that needs /v1 "
                    "answers 404 without it."
                )
            )
        message = client.adapter.scrub(exc.message)
        hint = _error_hint(status)
        raise DemistoException(f"{hint} Original error: {message}" if hint else message)
    rows = _model_rows(payload)
    if not rows:
        return CommandResults(readable_output=f"GET {url} answered, but it lists no models.")
    return CommandResults(
        outputs_prefix="GuardianOpenAI.Model",
        outputs_key_field="id",
        outputs=rows,
        readable_output=tableToMarkdown(
            f"Models offered by this server ({url})",
            [{"Id": r["id"], "Owned by": r["owned_by"], "Context length": r["context_length"]} for r in rows],
            headers=["Id", "Owned by", "Context length"],
        ),
    )


def main() -> None:
    """main function, parses params and runs command functions"""
    params = demisto.params()
    args = demisto.args()
    command = demisto.command()

    verify_certificate = not argToBoolean(params.get("insecure", False))
    proxy = argToBoolean(params.get("proxy", False))
    handle_proxy()

    demisto.debug(f"Command being called is {command}")

    adapter = None
    try:
        adapter = build_adapter(params)
        client = Client(adapter=adapter, verify=verify_certificate, proxy=proxy, timeout=request_timeout_of(params))

        if command == "test-module":
            return_results(test_module(client))
        elif command == "guardian-llm-chat":
            return_results(guardian_llm_chat_command(client, args))
        elif command == "guardian-openai-list-models":
            return_results(guardian_openai_list_models_command(client, args))
        else:
            raise NotImplementedError(f"Command {command} is not implemented.")
    except Exception as e:
        text = adapter.scrub(e) if adapter is not None else str(e)
        if text.startswith(MODEL_ERROR_PREFIXES):
            return_error(text)  # the caller matches on the start of the text
        else:
            return_error(f"Failed to execute {command} command.\nError:\n{text}")


if __name__ in ("__main__", "__builtin__", "builtins"):  # pragma: no cover
    main()
