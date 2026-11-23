"""GuardianGLM — model-plane integration for the GLM API of Z.ai (international) and BigModel (mainland).

Implements the single ``guardian-llm-chat`` command of the Guardian model plane (see
``docs/GUARDIAN_LLM_CHAT_CONTRACT.md``) against ``POST <base>/chat/completions`` of the GLM API
(https://docs.z.ai/api-reference/llm/chat-completion), and returns the canonical ``Guardian.LLM.Completion`` shape, so
nothing else in the pack changes when this provider is the enabled one.

The GLM API is OpenAI-shaped, with these differences, all handled here so callers see the normal shape:
  * ``tool_choice`` accepts only ``auto``: ``none`` is sent as a request without tool definitions, and ``required`` or a
    named tool as ``auto``; ``parallel_tool_calls`` is not part of the API and is never sent;
  * ``reasoning_effort`` has its own scale (GLM-5.3: ``low``, ``high``, ``max``) and ``thinking`` is a separate object;
    the model's thinking comes back in ``reasoning_content`` and never becomes content;
  * ``temperature`` is limited to [0, 1], ``max_tokens`` to 131072, ``response_format`` to ``text`` / ``json_object``,
    and a request carries at most 128 tools;
  * errors carry a business code (``{"error": {"code": "1211", "message": ...}}``): 1301 is a content filter, 1211 an
    unknown model, 1113 and 1308-1321 a balance or plan limit that no retry can fix;
  * a reply can finish with ``sensitive`` (content filter), ``model_context_window_exceeded`` or ``network_error``.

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

DEFAULT_BASE_URL = "https://api.z.ai/api/paas/v4"
DEFAULT_MODEL = "glm-5.3"
DEFAULT_TIMEOUT = 200
MAX_TIMEOUT = 600
#: A call that is not bound by the contract's per-call ``timeout`` is repeated this many times on a retryable answer.
DEFAULT_RETRIES = 3
RETRY_BACKOFF_FACTOR = 5
RETRY_AFTER_CAP_SECONDS = 60
#: 500, 502 and 503 are transient server answers. 504 is not retried: the server already waited a whole upstream
#: timeout, and a repeat would multiply that wait. A read timeout is never retried either.
RETRYABLE_STATUS_CODES = (500, 502, 503)
#: A 429 is retried only for these business codes (1302 rate limit, 1305 temporarily overloaded) or when it has none.
#: Every other 429 is a balance or plan limit (1113, 1308-1321) that resets hours later, if at all.
RETRYABLE_429_CODES = ("1302", "1305")
#: A 500 with 1234 is the API's own "network error, please try again later".
RETRYABLE_500_CODES = ("1234",)
QUOTA_CODES = ("1113",) + tuple(str(code) for code in range(1308, 1322))
AUTH_CODES = ("1000", "1001", "1002", "1003", "1004", "1005")
CONTENT_FILTER_CODE = "1301"
UNKNOWN_MODEL_CODE = "1211"
PROMPT_TOO_LONG_CODE = "1261"
NO_PERMISSION_CODE = "1220"

CONTENT_FILTER_FINISH_REASON = "content_filter"
#: GLM finish reasons -> the contract's. ``network_error`` is handled apart: the reply is incomplete.
FINISH_REASON_MAP = {"sensitive": CONTENT_FILTER_FINISH_REASON, "model_context_window_exceeded": "length"}
NETWORK_ERROR_FINISH_REASON = "network_error"

MODEL_TIER_CHOICES = ("auto", "small", "medium", "large")
DEFAULT_MODEL_TIER = "auto"

#: The instance's "Reasoning effort" and "Thinking": the first choice sends nothing (the server default).
NOT_SENT = "Not sent (default)"
REASONING_EFFORT_CHOICES = ("low", "high", "max")
THINKING_CHOICES = ("enabled", "disabled")
#: The contract's ``reasoning_effort`` (and the OpenAI names) on GLM-5.3's scale, in the same order.
REASONING_EFFORT_MAP = {
    "none": "low", "minimal": "low", "low": "low",
    "medium": "high", "high": "max", "xhigh": "max", "max": "max",
}

MAX_TOKENS_LIMIT = 131072
MAX_TOOLS = 128
TEMPERATURE_MIN, TEMPERATURE_MAX = 0.0, 1.0
RESPONSE_FORMAT_TYPES = ("text", "json_object")

#: Request fields the "Extra request body" may never set: Guardian owns them.
EXTRA_BODY_PROTECTED = ("messages", "tools", "tool_choice", "model", "stream")

# test-module sends a tiny completion. GLM-5.3 always thinks, and a small budget can be spent entirely on thinking
# (finish_reason "length", empty content); that is still a successful round trip.
TEST_MODULE_MAX_TOKENS = 16

#: The start of the error text for a model the caller asked for (the `model` argument) that the API does not have.
MODEL_NOT_AVAILABLE_PREFIX = "MODEL_NOT_AVAILABLE:"
MODEL_ERROR_PREFIXES = (MODEL_NOT_AVAILABLE_PREFIX, "MODEL_SELECTION_UNSUPPORTED:")

CHAT_SUFFIX = "/chat/completions"
MODELS_SUFFIX = "/models"

CODING_PLAN_POLICY_URL = "https://docs.z.ai/devpack/usage-policy"

""" ENDPOINT / ERROR HELPERS """


def normalize_base_url(raw: str) -> str:
    """The full chat-completions URL for what an operator pastes.

    ``https://api.z.ai/api/paas/v4`` becomes ``https://api.z.ai/api/paas/v4/chat/completions``; a URL that already ends
    with ``/chat/completions`` is used as given; trailing slashes are removed; empty means the international default.
    """
    url = (raw or "").strip().rstrip("/") or DEFAULT_BASE_URL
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


def glm_error_of(exc: "BaseException") -> Tuple[Optional[str], str]:
    """``(code, message)`` of a GLM error answer: the business code as a string (the API sends ``"1211"``, a few
    gateways a number), and the message. ``(None, "")`` when the body is not a GLM error."""
    body = _extract_error_body(exc) or {}
    error = body.get("error") if isinstance(body.get("error"), dict) else body
    code = error.get("code") if isinstance(error, dict) else None
    message = error.get("message") if isinstance(error, dict) else None
    return (str(code).strip() if code not in (None, "") else None), str(message or "")


def is_retryable(exc: "BaseException") -> bool:
    """Whether a failed call may be repeated: a transient server answer, or a rate limit that clears in seconds."""
    status = _status_code_of(exc)
    code, _ = glm_error_of(exc)
    if status == 429:
        return code is None or code in RETRYABLE_429_CODES
    if status == 500 and code is not None:
        return code in RETRYABLE_500_CODES
    return status in RETRYABLE_STATUS_CODES


def _error_hint(status_code: Optional[int], code: Optional[str], message: str) -> Optional[str]:
    if code in AUTH_CODES or status_code == 401:
        return "Authentication failed (HTTP 401): check the API key, and that it belongs to the platform of the Base URL."
    if code == "1113":
        return (
            "The GLM account has no balance or resource package for this endpoint (code 1113). Add balance or a resource "
            "package to the account of this key. A GLM Coding Plan key is not a standard API key: Z.ai limits the Coding "
            f"Plan to its supported coding tools ({CODING_PLAN_POLICY_URL})."
        )
    if code in QUOTA_CODES:
        return (
            f"The GLM account reached a usage or plan limit (code {code}); it is not retried. The server says when it "
            "resets."
        )
    if code == UNKNOWN_MODEL_CODE:
        return "Unknown model (code 1211): check the Model field (for example glm-5.3)."
    if code == PROMPT_TOO_LONG_CODE:
        return "The prompt is longer than the model accepts (code 1261)."
    if code == NO_PERMISSION_CODE or status_code == 403:
        return "Access denied (HTTP 403): this key may not use this model or this API."
    if status_code == 400 and "thinking" in message.lower():
        return (
            "The model refused its thinking settings (GLM-5.3 always thinks): set Thinking to \"Not sent\" and use a "
            "Reasoning effort of low, high or max, with no other reasoning_effort in the Extra request body."
        )
    if status_code == 404:
        return "Not found (HTTP 404): check the Base URL (for example https://api.z.ai/api/paas/v4)."
    if status_code == 429:
        return f"The GLM API rate-limited the request or is overloaded (HTTP 429, code {code or 'none'}); try again later."
    if status_code is not None and status_code >= 500:
        return f"The GLM API answered HTTP {status_code}: it is overloaded or failed; try again later."
    return None


def _model_missing(exc: "BaseException") -> bool:
    """Whether the API answered that the model it was asked for does not exist (code 1211, or a 400/404 whose error
    names an unknown model)."""
    code, message = glm_error_of(exc)
    if code == UNKNOWN_MODEL_CODE:
        return True
    if _status_code_of(exc) not in (400, 404):
        return False
    text = message.lower()
    return "model" in text and bool(re.search(r"unknown model|does not exist|not found|model_not_found", text))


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


""" RESPONSE HELPERS """

_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)


def strip_thinking(content: Any) -> Any:
    """``content`` without visible ``<think>...</think>`` text (GLM sends its thinking in ``reasoning_content``, but a
    proxy in front of it may fold it into the content). Paired blocks, a closing tag with no opening one (and what is
    before it) and an opening tag that is never closed (and what is after it) are removed."""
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


def _content_to_text(content: Any) -> Any:
    """Message ``content`` as plain text when it is a list of parts; any other value unchanged."""
    if isinstance(content, list):
        return "".join(part.get("text", "") if isinstance(part, dict) else str(part) for part in content)
    return content


def _new_call_id(index: int) -> str:
    return f"call_glm_{index}_{uuid.uuid4().hex[:8]}"


def normalize_tool_calls(tool_calls: Any) -> Optional[List[Dict[str, Any]]]:
    """Tool calls in the contract's shape: every call has an ``id`` and ``type: function``, and ``arguments`` is a JSON
    string (the GLM response schema allows an object)."""
    if not isinstance(tool_calls, list) or not tool_calls:
        return None
    fixed = []
    for index, call in enumerate(tool_calls):
        if not isinstance(call, dict) or not isinstance(call.get("function"), dict):
            continue
        function = dict(call["function"])
        if not isinstance(function.get("arguments"), str):
            function["arguments"] = json.dumps(function.get("arguments") or {})
        fixed.append({"id": call.get("id") or _new_call_id(index), "type": "function", "function": function})
    return fixed or None


def _history_message(message: Any) -> Any:
    """One transcript message as GLM expects it: an assistant ``tool_calls`` entry always has ``type`` and string
    ``arguments``, and an empty assistant ``content`` next to tool calls is an empty string, not null."""
    if not isinstance(message, dict) or message.get("role") != "assistant" or not message.get("tool_calls"):
        return message
    fixed = dict(message)
    calls = []
    for call in message["tool_calls"]:
        if isinstance(call, dict) and isinstance(call.get("function"), dict):
            function = dict(call["function"])
            if not isinstance(function.get("arguments"), str):
                function["arguments"] = json.dumps(function.get("arguments") or {})
            call = {**call, "type": call.get("type") or "function", "function": function}
        calls.append(call)
    fixed["tool_calls"] = calls
    if fixed.get("content") is None:
        fixed["content"] = ""
    return fixed


""" ADAPTER """


class GLMAdapter:
    """URL, auth, request-body and response translation for one GLM API endpoint and model."""

    def __init__(
        self,
        api_key: str,
        base_url: str = DEFAULT_BASE_URL,
        model: str = DEFAULT_MODEL,
        model_tier: str = DEFAULT_MODEL_TIER,
        reasoning_effort: Optional[str] = None,
        thinking: Optional[str] = None,
        max_output_tokens: Optional[int] = None,
        extra_body: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.url = normalize_base_url(base_url)
        self.api_key = api_key or ""
        self.model = (model or DEFAULT_MODEL).strip()
        self.model_tier = model_tier if model_tier in MODEL_TIER_CHOICES else DEFAULT_MODEL_TIER
        self.reasoning_effort = reasoning_effort if reasoning_effort in REASONING_EFFORT_CHOICES else None
        self.thinking = thinking if thinking in THINKING_CHOICES else None
        self.max_output_tokens = max_output_tokens
        self.extra_body = dict(extra_body or {})

    def with_model(self, model: Optional[str]) -> "GLMAdapter":
        """This adapter for another model id (the request's ``model``); everything else is unchanged."""
        model = (model or "").strip()
        if not model or model == self.model:
            return self
        clone = copy.copy(self)
        clone.model = model
        return clone

    def scrub(self, text: Any) -> str:
        """``text`` with the API key removed, for every error message and log line."""
        out = str(text)
        if self.api_key:
            out = out.replace(self.api_key, "***")
        return out

    def build_headers(self) -> Dict[str, str]:
        return {"Content-Type": "application/json", "Authorization": f"Bearer {self.api_key}"}

    def build_request_body(self, request: Dict[str, Any]) -> Dict[str, Any]:
        body = {k: v for k, v in request.items() if v is not None}
        body["messages"] = [_history_message(m) for m in body.get("messages") or []]
        body.pop("parallel_tool_calls", None)  # not part of the GLM API

        tool_choice = body.pop("tool_choice", None)
        tools = body.pop("tools", None) or []
        if tool_choice == "none":
            tools = []  # GLM has only "auto": a turn that must not call a tool gets no tool definitions
        if tools:
            if len(tools) > MAX_TOOLS:
                demisto.debug(f"GuardianGLM: {len(tools)} tools offered, the first {MAX_TOOLS} are sent (the API limit)")
                tools = tools[:MAX_TOOLS]
            body["tools"] = tools
            body["tool_choice"] = "auto"

        effort = REASONING_EFFORT_MAP.get(str(body.pop("reasoning_effort", "") or "").strip().lower()) or self.reasoning_effort
        if effort:
            body["reasoning_effort"] = effort
        if self.thinking:
            body["thinking"] = {"type": self.thinking}

        if "temperature" in body:
            try:
                body["temperature"] = min(max(float(body["temperature"]), TEMPERATURE_MIN), TEMPERATURE_MAX)
            except (TypeError, ValueError):
                body.pop("temperature")

        max_tokens = body.pop("max_completion_tokens", None) or body.get("max_tokens") or self.max_output_tokens
        if max_tokens:
            body["max_tokens"] = min(int(max_tokens), MAX_TOKENS_LIMIT)

        response_format = body.get("response_format")
        if isinstance(response_format, dict) and response_format.get("type") not in RESPONSE_FORMAT_TYPES:
            body["response_format"] = {"type": "json_object"}  # GLM has JSON mode, not JSON schemas

        for key, value in self.extra_body.items():
            if key not in EXTRA_BODY_PROTECTED:
                body[key] = value
        body["model"] = self.model
        body["stream"] = False
        return body

    def content_filter_result(self, message: str, raw_error: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return {
            "id": None,
            "model": self.model,
            "model_tier": self.model_tier,
            "created": None,
            "choices": [],
            "finish_reason": CONTENT_FILTER_FINISH_REASON,
            "content_filter": True,
            "content_filter_detail": {"message": message, "raw_error": raw_error},
            "usage": {"prompt_tokens": None, "completion_tokens": None, "total_tokens": None, "cached_tokens": None},
        }

    def handle_input_content_filter(self, exc: "BaseException") -> Optional[Dict[str, Any]]:
        """A request rejected by the content filter (code 1301) as a structured result, not an error."""
        code, message = glm_error_of(exc)
        if code != CONTENT_FILTER_CODE:
            return None
        return self.content_filter_result(
            message or "The GLM content filter blocked the request.", raw_error=_extract_error_body(exc)
        )

    def normalize_response(self, raw: Dict[str, Any]) -> Dict[str, Any]:
        choices: List[Dict[str, Any]] = []
        content_filter_flag = False
        content_filter_detail: Optional[Dict[str, Any]] = None
        top_finish_reason: Optional[str] = None

        for choice in raw.get("choices") or []:
            message = choice.get("message") or {}
            finish_reason = choice.get("finish_reason")
            if finish_reason == NETWORK_ERROR_FINISH_REASON:
                raise DemistoException(
                    "The GLM API ended the reply with finish_reason network_error (the reply is incomplete); try again."
                )
            finish_reason = FINISH_REASON_MAP.get(finish_reason, finish_reason)
            if finish_reason == CONTENT_FILTER_FINISH_REASON:
                content_filter_flag = True
                if content_filter_detail is None:
                    content_filter_detail = {
                        "message": "The GLM content filter stopped the reply (finish_reason sensitive).",
                        "raw_error": None,
                    }
            # `reasoning_content` is the model's thinking: it is never read here.
            text = strip_thinking(_content_to_text(message.get("content")))
            calls = normalize_tool_calls(message.get("tool_calls"))
            if calls and finish_reason in (None, "", "stop"):
                finish_reason = "tool_calls"
            choices.append(
                {
                    "index": choice.get("index", len(choices)),
                    "message": {"role": message.get("role") or "assistant", "content": text, "tool_calls": calls},
                    "finish_reason": finish_reason,
                }
            )
            if top_finish_reason is None:
                top_finish_reason = finish_reason

        usage_raw = raw.get("usage") or {}
        prompt_details = usage_raw.get("prompt_tokens_details")
        cached_tokens = prompt_details.get("cached_tokens") if isinstance(prompt_details, dict) else None
        prompt_tokens, completion_tokens = usage_raw.get("prompt_tokens"), usage_raw.get("completion_tokens")
        total_tokens = usage_raw.get("total_tokens")
        if total_tokens is None and isinstance(prompt_tokens, int) and isinstance(completion_tokens, int):
            total_tokens = prompt_tokens + completion_tokens

        model = raw.get("model")
        return {
            "id": raw.get("id"),
            "model": model if isinstance(model, str) and model.strip() else self.model,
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

    def __init__(self, adapter: GLMAdapter, verify: bool, proxy: bool, timeout: int = DEFAULT_TIMEOUT):
        super().__init__(base_url=adapter.url, verify=verify, proxy=proxy, timeout=timeout)
        self.adapter = adapter

    def _post_with_retries(self, adapter: GLMAdapter, body: Dict[str, Any], call_timeout: Optional[float]) -> Any:
        """POST the body. The whole call, retries and their waits included, finishes within the request timeout (or the
        contract's per-call ``timeout`` when that is smaller). With a per-call ``timeout`` it is one attempt. Otherwise a
        retryable answer is repeated after a backoff (the server's ``Retry-After`` when it sends one) while time is left;
        a timeout, a balance or plan limit and every client error are never repeated."""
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
                if attempt + 1 >= attempts or not is_retryable(exc):
                    raise
                headers = getattr(getattr(exc, "res", None), "headers", None) or {}
                try:
                    delay = min(float(headers.get("Retry-After")), RETRY_AFTER_CAP_SECONDS)
                except (TypeError, ValueError):
                    delay = RETRY_BACKOFF_FACTOR * (2**attempt)
                if time.time() + delay >= deadline:
                    raise  # no time left for another attempt
                demisto.debug(f"GuardianGLM: HTTP {_status_code_of(exc)}, retrying in {delay}s ({attempt + 1}/{attempts - 1})")
                time.sleep(delay)
        raise DemistoException("unreachable")  # pragma: no cover

    def chat_completion(
        self, request: Dict[str, Any], call_timeout: Optional[float] = None, model: Optional[str] = None
    ) -> Dict[str, Any]:
        """One chat-completion round trip, returned as the canonical Guardian.LLM.Completion dict.

        ``model`` (the contract's optional argument) sends this call to another model id than the configured one; a
        model the API does not have is an error that starts with ``MODEL_NOT_AVAILABLE:``.

        ``call_timeout`` (the contract's per-call ``timeout``) makes this a hard wall-clock bound: one attempt, no
        retries. A content-filter rejection is returned as a structured result, not raised. The API key never appears in
        an error.
        """
        adapter = self.adapter.with_model(model)
        routed = adapter is not self.adapter
        body = adapter.build_request_body(request)
        bound = min(self.timeout, call_timeout) if call_timeout else self.timeout
        try:
            raw_response = self._post_with_retries(adapter, body, call_timeout)
        except requests.exceptions.Timeout as exc:
            raise DemistoException(adapter.scrub(f"Request timeout after {bound:g}s: {exc}"))
        except DemistoException as exc:
            content_filter_result = adapter.handle_input_content_filter(exc)
            if content_filter_result is not None:
                return content_filter_result
            message = adapter.scrub(exc.message)
            if routed and _model_missing(exc):
                raise DemistoException(
                    f"{MODEL_NOT_AVAILABLE_PREFIX} model '{adapter.model}' is not served by the GLM API at this Base URL. "
                    f"Original error: {message}"
                )
            code, server_message = glm_error_of(exc)
            hint = _error_hint(_status_code_of(exc), code, server_message)
            if hint:
                raise DemistoException(f"{hint} Original error: {message}")
            if "timed out" in message.lower() and "timeout" not in message.lower():
                raise DemistoException(f"Request timeout: {message}")
            raise DemistoException(message)

        if not isinstance(raw_response, dict):
            raise DemistoException("The GLM API did not answer with a chat completion. Check the Base URL.")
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
    field Guardian owns, is an error that names the problem."""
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


def _choice_param(params: Dict[str, Any], name: str, label: str, choices: Tuple[str, ...]) -> Optional[str]:
    value = str(params.get(name) or "").strip().lower()
    if not value or value.startswith("not sent"):
        return None
    if value not in choices:
        raise DemistoException(f'"{label}" must be one of {", ".join(choices)} (got {params.get(name)!r}).')
    return value


def _secret_param(params: Dict[str, Any], name: str) -> str:
    value = params.get(name) or ""
    if isinstance(value, dict):  # a type-9 credentials param; type 4 arrives as a plain string
        value = value.get("password") or ""
    return str(value)


def build_adapter(params: Dict[str, Any]) -> GLMAdapter:
    api_key = _secret_param(params, "api_key").strip()
    if not api_key:
        raise DemistoException('"API key" is required.')

    max_output_tokens = None
    if params.get("max_output_tokens") not in (None, ""):
        try:
            max_output_tokens = int(params["max_output_tokens"])
        except (TypeError, ValueError):
            raise DemistoException(f'"Max output tokens" must be a whole number, got: {params["max_output_tokens"]!r}')
        if max_output_tokens <= 0:
            raise DemistoException('"Max output tokens" must be positive.')

    return GLMAdapter(
        api_key=api_key,
        base_url=params.get("url") or DEFAULT_BASE_URL,
        model=(params.get("model") or DEFAULT_MODEL).strip(),
        model_tier=(params.get("model_tier") or DEFAULT_MODEL_TIER).strip().lower(),
        reasoning_effort=_choice_param(params, "reasoning_effort", "Reasoning effort", REASONING_EFFORT_CHOICES),
        thinking=_choice_param(params, "thinking", "Thinking", THINKING_CHOICES),
        max_output_tokens=max_output_tokens,
        extra_body=parse_extra_body(params.get("extra_body")),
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
    """Minimal completion proving the Base URL, the model id and the key work."""
    result = client.chat_completion(
        {
            "messages": [{"role": "user", "content": "ping"}],
            "max_tokens": TEST_MODULE_MAX_TOKENS,
            "reasoning_effort": "low",
        }
    )
    if result.get("content_filter"):
        detail = (result.get("content_filter_detail") or {}).get("message")
        raise DemistoException(f"test-module completion was blocked by the GLM content filter ({detail}).")
    if not result.get("choices"):
        raise DemistoException("The GLM API answered, but the reply has no choices. Check the Base URL and the Model.")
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


def guardian_glm_list_models_command(client: Client, args: Dict[str, Any]) -> CommandResults:
    """List the model ids the GLM API offers to this key (``GET <base>/models``), so the Model field can be checked.
    Read-only. The free Flash models answer chat calls but are not always in this list."""
    url = models_url_of(client.adapter.url)
    try:
        payload = client.list_models()
    except DemistoException as exc:
        message = client.adapter.scrub(exc.message)
        code, server_message = glm_error_of(exc)
        hint = _error_hint(_status_code_of(exc), code, server_message)
        raise DemistoException(f"{hint} Original error: {message}" if hint else message)
    entries = payload.get("data") if isinstance(payload, dict) else payload
    rows = [
        {"id": str(entry["id"]), "owned_by": str(entry.get("owned_by") or "")}
        for entry in (entries if isinstance(entries, list) else [])
        if isinstance(entry, dict) and entry.get("id")
    ]
    if not rows:
        return CommandResults(readable_output=f"GET {url} answered, but it lists no models.")
    return CommandResults(
        outputs_prefix="GuardianGLM.Model",
        outputs_key_field="id",
        outputs=rows,
        readable_output=tableToMarkdown(
            f"Models offered by the GLM API ({url})",
            [{"Id": r["id"], "Owned by": r["owned_by"]} for r in rows],
            headers=["Id", "Owned by"],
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
        elif command == "guardian-glm-list-models":
            return_results(guardian_glm_list_models_command(client, args))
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
