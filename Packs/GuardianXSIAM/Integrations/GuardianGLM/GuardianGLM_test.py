"""GuardianGLM unit tests.

Every HTTP boundary is mocked at ``Client._http_request``. The wire format asserted here (``POST
<base>/chat/completions``, ``Authorization: Bearer``, ``stream: false``, business error codes in ``error.code``,
``reasoning_content`` next to ``content``) is the GLM API's (https://docs.z.ai/api-reference/llm/chat-completion); the
response and error bodies follow what the API returned in a live check.
"""

import json
import pathlib

import pytest
import requests
import yaml
from CommonServerPython import DemistoException

import GuardianGLM as glm
from GuardianGLM import (
    Client,
    GLMAdapter,
    build_adapter,
    guardian_glm_list_models_command,
    guardian_llm_chat_command,
    normalize_base_url,
    parse_extra_body,
    request_timeout_of,
    strip_thinking,
    test_module as run_test_module_command,
)

BASE = "https://api.z.ai/api/paas/v4"
CHAT = f"{BASE}/chat/completions"
KEY = "k-test-1"  # short and obviously fake: the build's key-shaped pattern starts at 16 characters
TOOL = {"type": "function", "function": {"name": "ip_reputation", "description": "Look up an IP.",
                                         "parameters": {"type": "object", "properties": {"ip": {"type": "string"}}}}}


class _FakeResponse:
    def __init__(self, status_code, json_body=None, headers=None):
        self.status_code = status_code
        self._json_body = json_body
        self.headers = headers or {}
        self.text = json.dumps(json_body or {})

    def json(self):
        if self._json_body is None:
            raise ValueError("no JSON body")
        return self._json_body


def _http_error(status_code, code=None, message="boom", headers=None, text=None):
    body = {"error": {"code": code, "message": message}} if code is not None else None
    exc = DemistoException(text or f"Error in API call [{status_code}]")
    exc.res = _FakeResponse(status_code, body, headers)
    return exc


def _success_body(content="Hi there", tool_calls=None, finish_reason="stop", reasoning="Let me think.", model="glm-5.3"):
    message = {"role": "assistant", "content": content, "reasoning_content": reasoning}
    if tool_calls is not None:
        message["tool_calls"] = tool_calls
    return {
        "id": "202611121241379d2500dff5fb44a3",
        "request_id": "202611121241379d2500dff5fb44a3",
        "object": "chat.completion",
        "created": 1794458549,
        "model": model,
        "choices": [{"index": 0, "message": message, "finish_reason": finish_reason}],
        "usage": {"prompt_tokens": 13, "completion_tokens": 255, "total_tokens": 268,
                  "prompt_tokens_details": {"cached_tokens": 3}, "completion_tokens_details": {"reasoning_tokens": 251}},
    }


def _call(name="ip_reputation", arguments='{"ip":"203.0.113.7"}', call_id="call_-7086063578695859739", index=0):
    return {"function": {"arguments": arguments, "name": name}, "id": call_id, "index": index, "type": "function"}


def _client(mocker, model="glm-5.3", return_value=None, side_effect=None, timeout=200, **adapter_kwargs):
    adapter = GLMAdapter(api_key=KEY, base_url=BASE, model=model, **adapter_kwargs)
    client = Client(adapter=adapter, verify=True, proxy=False, timeout=timeout)
    mock_http = mocker.patch.object(client, "_http_request", return_value=return_value, side_effect=side_effect)
    return client, mock_http


def _sent(mock_http, index=-1):
    return mock_http.call_args_list[index].kwargs["json_data"]


def _first_message(result):
    return result["choices"][0]["message"]


@pytest.fixture(autouse=True)
def _no_sleep(mocker):
    return mocker.patch.object(glm.time, "sleep")


""" ------------------------- URL and auth ------------------------- """


@pytest.mark.parametrize(
    "raw, expected",
    [
        (BASE, CHAT),
        (f"{BASE}/", CHAT),
        (CHAT, CHAT),
        ("", CHAT),
        ("  ", CHAT),
        ("https://open.bigmodel.cn/api/paas/v4", "https://open.bigmodel.cn/api/paas/v4/chat/completions"),
    ],
)
def test_normalize_base_url(raw, expected):
    assert normalize_base_url(raw) == expected


@pytest.mark.parametrize("raw", ["api.z.ai/api/paas/v4", "ftp://api.z.ai", "https://"])
def test_normalize_base_url_rejects_bad_input(raw):
    with pytest.raises(DemistoException):
        normalize_base_url(raw)


def test_models_url_follows_the_base():
    assert glm.models_url_of(CHAT) == f"{BASE}/models"


def test_the_key_is_sent_as_a_bearer_token():
    assert GLMAdapter(api_key=KEY).build_headers() == {"Content-Type": "application/json", "Authorization": f"Bearer {KEY}"}


""" ------------------------- plain chat ------------------------- """


def test_plain_chat_posts_the_glm_request_and_normalizes_the_reply(mocker):
    client, mock_http = _client(mocker, return_value=_success_body())
    results = guardian_llm_chat_command(client, {"user_message": "say hi", "system_message": "be brief"})
    kwargs = mock_http.call_args.kwargs
    assert kwargs["method"] == "POST" and kwargs["full_url"] == CHAT and kwargs["headers"]["Authorization"] == f"Bearer {KEY}"
    assert kwargs["json_data"] == {"messages": [{"role": "system", "content": "be brief"}, {"role": "user", "content": "say hi"}],
                                   "model": "glm-5.3", "stream": False}
    out = results.outputs
    assert results.outputs_prefix == "Guardian.LLM.Completion"
    assert out["id"] == "202611121241379d2500dff5fb44a3" and out["model"] == "glm-5.3" and out["created"] == 1794458549
    assert out["finish_reason"] == "stop" and out["content_filter"] is False and out["content_filter_detail"] is None
    assert out["choices"] == [{"index": 0, "message": {"role": "assistant", "content": "Hi there", "tool_calls": None},
                               "finish_reason": "stop"}]
    assert "Hi there" in results.readable_output


def test_both_message_shapes_are_refused(mocker):
    client, _ = _client(mocker, return_value=_success_body())
    with pytest.raises(DemistoException, match="not both"):
        guardian_llm_chat_command(client, {"messages": '[{"role":"user","content":"x"}]', "user_message": "y"})
    with pytest.raises(DemistoException, match="Provide"):
        guardian_llm_chat_command(client, {})


""" ------------------------- reasoning text ------------------------- """


def test_reasoning_content_never_becomes_content(mocker):
    client, _ = _client(mocker, return_value=_success_body(content="Answer.", reasoning="secret chain of thought"))
    result = client.chat_completion({"messages": [{"role": "user", "content": "q"}]})
    assert _first_message(result)["content"] == "Answer."
    assert "secret chain of thought" not in json.dumps(result)


def test_a_reply_spent_on_thinking_has_empty_content_and_is_not_an_error(mocker):
    client, _ = _client(mocker, return_value=_success_body(content="", reasoning="long thinking", finish_reason="length"))
    result = client.chat_completion({"messages": [{"role": "user", "content": "q"}]})
    assert _first_message(result)["content"] == "" and result["finish_reason"] == "length"


@pytest.mark.parametrize("content, expected", [
    ("<think>x</think>Answer", "Answer"),
    ("x</think>Answer", "Answer"),
    ("Answer<think>cut", "Answer"),
    ("plain", "plain"),
    (None, None),
])
def test_visible_think_tags_are_removed(content, expected):
    assert strip_thinking(content) == expected


""" ------------------------- usage ------------------------- """


def test_usage_reports_prompt_completion_total_and_cached_tokens(mocker):
    client, _ = _client(mocker, return_value=_success_body())
    assert client.chat_completion({"messages": [{"role": "user", "content": "q"}]})["usage"] == {
        "prompt_tokens": 13, "completion_tokens": 255, "total_tokens": 268, "cached_tokens": 3}


def test_usage_without_details_or_total(mocker):
    body = _success_body()
    body["usage"] = {"prompt_tokens": 5, "completion_tokens": 7}
    client, _ = _client(mocker, return_value=body)
    assert client.chat_completion({"messages": [{"role": "user", "content": "q"}]})["usage"] == {
        "prompt_tokens": 5, "completion_tokens": 7, "total_tokens": 12, "cached_tokens": None}


""" ------------------------- request translation ------------------------- """


def test_tools_are_sent_with_tool_choice_auto_and_without_parallel_tool_calls(mocker):
    client, mock_http = _client(mocker, return_value=_success_body())
    guardian_llm_chat_command(client, {"messages": '[{"role":"user","content":"q"}]', "tools": json.dumps([TOOL]),
                                       "tool_choice": "auto", "parallel_tool_calls": "false"})
    sent = _sent(mock_http)
    assert sent["tools"] == [TOOL] and sent["tool_choice"] == "auto" and "parallel_tool_calls" not in sent


@pytest.mark.parametrize("choice", ["required", '{"type":"function","function":{"name":"ip_reputation"}}'])
def test_required_and_a_named_tool_are_sent_as_auto(mocker, choice):
    client, mock_http = _client(mocker, return_value=_success_body())
    guardian_llm_chat_command(client, {"messages": '[{"role":"user","content":"q"}]', "tools": json.dumps([TOOL]), "tool_choice": choice})
    assert _sent(mock_http)["tool_choice"] == "auto"


def test_tool_choice_none_sends_no_tool_definitions(mocker):
    client, mock_http = _client(mocker, return_value=_success_body())
    guardian_llm_chat_command(client, {"messages": '[{"role":"user","content":"q"}]', "tools": json.dumps([TOOL]), "tool_choice": "none"})
    sent = _sent(mock_http)
    assert "tools" not in sent and "tool_choice" not in sent


def test_no_tools_means_no_tool_choice(mocker):
    client, mock_http = _client(mocker, return_value=_success_body())
    client.chat_completion({"messages": [{"role": "user", "content": "q"}], "tools": [], "tool_choice": "auto"})
    assert "tools" not in _sent(mock_http) and "tool_choice" not in _sent(mock_http)


def test_at_most_128_tools_are_sent(mocker):
    tools = [{"type": "function", "function": {"name": f"t{i}", "description": "d", "parameters": {"type": "object"}}} for i in range(130)]
    client, mock_http = _client(mocker, return_value=_success_body())
    client.chat_completion({"messages": [{"role": "user", "content": "q"}], "tools": tools})
    assert [t["function"]["name"] for t in _sent(mock_http)["tools"]] == [f"t{i}" for i in range(128)]


@pytest.mark.parametrize("asked, sent", [("low", "low"), ("medium", "high"), ("high", "max"), ("xhigh", "max"), ("max", "max"),
                                         ("minimal", "low")])
def test_reasoning_effort_is_mapped_to_the_glm_scale(mocker, asked, sent):
    client, mock_http = _client(mocker, return_value=_success_body())
    guardian_llm_chat_command(client, {"user_message": "q", "reasoning_effort": asked})
    assert _sent(mock_http)["reasoning_effort"] == sent


def test_the_instance_effort_applies_when_the_call_names_none_and_the_call_wins_otherwise(mocker):
    client, mock_http = _client(mocker, return_value=_success_body(), reasoning_effort="high")
    client.chat_completion({"messages": [{"role": "user", "content": "q"}]})
    assert _sent(mock_http)["reasoning_effort"] == "high"
    client.chat_completion({"messages": [{"role": "user", "content": "q"}], "reasoning_effort": "low"})
    assert _sent(mock_http)["reasoning_effort"] == "low"


def test_nothing_about_thinking_is_sent_by_default(mocker):
    client, mock_http = _client(mocker, return_value=_success_body())
    client.chat_completion({"messages": [{"role": "user", "content": "q"}]})
    assert "reasoning_effort" not in _sent(mock_http) and "thinking" not in _sent(mock_http)


def test_the_thinking_setting_is_sent_as_the_thinking_object(mocker):
    client, mock_http = _client(mocker, return_value=_success_body(), thinking="disabled", model="glm-4.6")
    client.chat_completion({"messages": [{"role": "user", "content": "q"}]})
    assert _sent(mock_http)["thinking"] == {"type": "disabled"}


@pytest.mark.parametrize("asked, sent", [(0, 0.0), (0.2, 0.2), (1.5, 1.0), (-1, 0.0)])
def test_temperature_is_kept_in_the_glm_range(mocker, asked, sent):
    client, mock_http = _client(mocker, return_value=_success_body())
    guardian_llm_chat_command(client, {"user_message": "q", "temperature": str(asked)})
    assert _sent(mock_http)["temperature"] == sent


def test_max_tokens_comes_from_the_call_or_the_instance_and_is_capped(mocker):
    client, mock_http = _client(mocker, return_value=_success_body(), max_output_tokens=500000)
    client.chat_completion({"messages": [{"role": "user", "content": "q"}]})
    assert _sent(mock_http)["max_tokens"] == glm.MAX_TOKENS_LIMIT
    client.chat_completion({"messages": [{"role": "user", "content": "q"}], "max_completion_tokens": 64})
    assert _sent(mock_http)["max_tokens"] == 64 and "max_completion_tokens" not in _sent(mock_http)


def test_json_mode_is_kept_and_a_json_schema_becomes_json_mode(mocker):
    client, mock_http = _client(mocker, return_value=_success_body())
    guardian_llm_chat_command(client, {"user_message": "q", "response_format": '{"type":"json_object"}'})
    assert _sent(mock_http)["response_format"] == {"type": "json_object"}
    guardian_llm_chat_command(client, {"user_message": "q", "response_format": '{"type":"json_schema","json_schema":{"name":"x"}}'})
    assert _sent(mock_http)["response_format"] == {"type": "json_object"}


def test_extra_body_is_merged_but_cannot_set_what_guardian_owns(mocker):
    client, mock_http = _client(mocker, return_value=_success_body(), extra_body={"top_p": 0.9})
    client.chat_completion({"messages": [{"role": "user", "content": "q"}]})
    assert _sent(mock_http)["top_p"] == 0.9
    with pytest.raises(DemistoException, match="may not set"):
        parse_extra_body('{"model": "x"}')
    with pytest.raises(DemistoException, match="JSON object"):
        parse_extra_body("[1]")
    assert parse_extra_body("") == {}


""" ------------------------- tool calls ------------------------- """


def test_a_tool_call_comes_back_in_the_contract_shape(mocker):
    client, _ = _client(mocker, return_value=_success_body(content="", tool_calls=[_call()], finish_reason="tool_calls"))
    result = client.chat_completion({"messages": [{"role": "user", "content": "q"}], "tools": [TOOL]})
    assert result["finish_reason"] == "tool_calls"
    assert _first_message(result)["tool_calls"] == [{"id": "call_-7086063578695859739", "type": "function",
                                                     "function": {"arguments": '{"ip":"203.0.113.7"}', "name": "ip_reputation"}}]


def test_several_tool_calls_in_one_reply_all_come_back(mocker):
    calls = [_call(arguments='{"ip":"203.0.113.7"}', call_id="call_a", index=0),
             _call(name="domain_whois", arguments={"domain": "example.test"}, call_id="call_b", index=1)]
    client, _ = _client(mocker, return_value=_success_body(content="", tool_calls=calls, finish_reason="tool_calls"))
    tool_calls = _first_message(client.chat_completion({"messages": [{"role": "user", "content": "q"}], "tools": [TOOL]}))["tool_calls"]
    assert [c["id"] for c in tool_calls] == ["call_a", "call_b"]
    assert tool_calls[1]["function"] == {"name": "domain_whois", "arguments": '{"domain": "example.test"}'}  # object -> JSON string


def test_a_tool_call_without_an_id_gets_one_and_a_stop_reason_becomes_tool_calls(mocker):
    call = {"type": "function", "function": {"name": "ip_reputation", "arguments": "{}"}}
    client, _ = _client(mocker, return_value=_success_body(content=None, tool_calls=[call], finish_reason="stop"))
    result = client.chat_completion({"messages": [{"role": "user", "content": "q"}]})
    assert _first_message(result)["tool_calls"][0]["id"].startswith("call_glm_0_") and result["finish_reason"] == "tool_calls"


def test_the_tool_round_trip_is_sent_back_in_the_glm_shape(mocker):
    client, mock_http = _client(mocker, return_value=_success_body(content="It is benign."))
    history = [
        {"role": "user", "content": "q"},
        {"role": "assistant", "content": None, "tool_calls": [{"id": "call_a", "function": {"name": "ip_reputation", "arguments": {"ip": "203.0.113.7"}}}]},
        {"role": "tool", "tool_call_id": "call_a", "content": '{"verdict": "benign"}'},
    ]
    result = guardian_llm_chat_command(client, {"messages": json.dumps(history), "tools": json.dumps([TOOL]), "tool_choice": "auto"}).outputs
    sent = _sent(mock_http)["messages"]
    assert sent[1] == {"role": "assistant", "content": "", "tool_calls": [
        {"id": "call_a", "type": "function", "function": {"name": "ip_reputation", "arguments": '{"ip": "203.0.113.7"}'}}]}
    assert sent[2] == history[2] and sent[0] == history[0]
    assert _first_message(result)["content"] == "It is benign." and result["finish_reason"] == "stop"


def test_a_long_tool_result_is_sent_unchanged(mocker):
    long_result = json.dumps([{"event": i, "src": "203.0.113.7", "note": "x" * 50} for i in range(900)])
    assert len(long_result) > 60000
    client, mock_http = _client(mocker, return_value=_success_body())
    history = [{"role": "user", "content": "q"},
               {"role": "assistant", "content": "", "tool_calls": [_call(call_id="call_a")]},
               {"role": "tool", "tool_call_id": "call_a", "content": long_result}]
    client.chat_completion({"messages": history})
    assert _sent(mock_http)["messages"][2]["content"] == long_result


""" ------------------------- finish reasons and content filter ------------------------- """


def test_a_sensitive_finish_is_a_content_filter_result(mocker):
    client, _ = _client(mocker, return_value=_success_body(content="", finish_reason="sensitive"))
    result = client.chat_completion({"messages": [{"role": "user", "content": "q"}]})
    assert result["content_filter"] is True and result["finish_reason"] == "content_filter"
    assert "sensitive" in result["content_filter_detail"]["message"]


def test_a_context_window_finish_is_length(mocker):
    client, _ = _client(mocker, return_value=_success_body(finish_reason="model_context_window_exceeded"))
    assert client.chat_completion({"messages": [{"role": "user", "content": "q"}]})["finish_reason"] == "length"


def test_a_network_error_finish_is_an_error_not_a_reply(mocker):
    client, _ = _client(mocker, return_value=_success_body(content="half an ans", finish_reason="network_error"))
    with pytest.raises(DemistoException, match="network_error"):
        client.chat_completion({"messages": [{"role": "user", "content": "q"}]})


def test_a_1301_rejection_is_a_structured_content_filter_result(mocker):
    client, _ = _client(mocker, side_effect=_http_error(400, "1301", "unsafe or sensitive content"))
    results = guardian_llm_chat_command(client, {"user_message": "q"})
    out = results.outputs
    assert out["content_filter"] is True and out["choices"] == [] and out["id"] is None
    assert out["content_filter_detail"]["message"] == "unsafe or sensitive content" and "BLOCKED" in results.readable_output


""" ------------------------- errors and retries ------------------------- """

#: The body the GLM API returned in the live check for a key without balance on the standard endpoint.
BODY_1113 = {"error": {"code": "1113", "message": "Insufficient balance or no resource package. Please recharge."}}


def test_1113_is_not_retried_and_says_what_to_do(mocker):
    exc = DemistoException(f"Error in API call [429] - Too Many Requests\n{json.dumps(BODY_1113)}")
    exc.res = _FakeResponse(429, BODY_1113)
    client, mock_http = _client(mocker, side_effect=exc)
    with pytest.raises(DemistoException) as err:
        client.chat_completion({"messages": [{"role": "user", "content": "q"}]})
    assert mock_http.call_count == 1
    assert "no balance or resource package" in str(err.value) and "Coding Plan" in str(err.value)


@pytest.mark.parametrize("code", ["1308", "1310", "1316", "1321"])
def test_plan_limits_are_not_retried(mocker, code):
    client, mock_http = _client(mocker, side_effect=_http_error(429, code, "limit reached; resets at 12:00"))
    with pytest.raises(DemistoException, match=f"code {code}"):
        client.chat_completion({"messages": [{"role": "user", "content": "q"}]})
    assert mock_http.call_count == 1


@pytest.mark.parametrize("status, code", [(429, "1302"), (429, "1305"), (429, None), (500, "1234"), (502, None), (503, None)])
def test_transient_answers_are_retried(mocker, status, code, _no_sleep):
    client, mock_http = _client(mocker, side_effect=[_http_error(status, code), _success_body()])
    assert _first_message(client.chat_completion({"messages": [{"role": "user", "content": "q"}]}))["content"] == "Hi there"
    assert mock_http.call_count == 2 and _no_sleep.call_count == 1


def test_retry_after_is_honoured(mocker, _no_sleep):
    client, _ = _client(mocker, side_effect=[_http_error(429, "1302", headers={"Retry-After": "7"}), _success_body()])
    client.chat_completion({"messages": [{"role": "user", "content": "q"}]})
    _no_sleep.assert_called_once_with(7.0)


def test_retries_stop_after_three(mocker):
    client, mock_http = _client(mocker, side_effect=_http_error(503))
    with pytest.raises(DemistoException, match="HTTP 503"):
        client.chat_completion({"messages": [{"role": "user", "content": "q"}]})
    assert mock_http.call_count == glm.DEFAULT_RETRIES + 1


@pytest.mark.parametrize("status, code", [(500, "1200"), (500, "1230"), (504, None), (400, "1214")])
def test_other_failures_are_not_retried(mocker, status, code):
    client, mock_http = _client(mocker, side_effect=_http_error(status, code))
    with pytest.raises(DemistoException):
        client.chat_completion({"messages": [{"role": "user", "content": "q"}]})
    assert mock_http.call_count == 1


def test_a_per_call_timeout_is_one_attempt(mocker):
    client, mock_http = _client(mocker, side_effect=_http_error(429, "1302"))
    with pytest.raises(DemistoException):
        guardian_llm_chat_command(client, {"user_message": "q", "timeout": "30"})
    assert mock_http.call_count == 1 and mock_http.call_args.kwargs["timeout"] == 30


@pytest.mark.parametrize("status, code, text", [
    (401, "1000", "Authentication failed"),
    (401, "1001", "Authentication failed"),
    (403, "1220", "Access denied"),
    (400, "1211", "Unknown model"),
    (400, "1261", "longer than the model accepts"),
    (400, "1210", "Thinking"),
    (404, None, "Base URL"),
])
def test_each_error_class_has_a_hint_and_keeps_the_original(mocker, status, code, text):
    # the 1210 text is what glm-5.3 answered live for reasoning_effort "medium" and for thinking "disabled" alike
    message = ("This model always engages in thinking and cannot be disabled; please use low, high, or max"
               if code == "1210" else "server text")
    client, _ = _client(mocker, side_effect=_http_error(status, code, message, text="Error in API call original"))
    with pytest.raises(DemistoException) as err:
        client.chat_completion({"messages": [{"role": "user", "content": "q"}]})
    assert text in str(err.value) and "Original error: Error in API call original" in str(err.value)


def test_a_routed_unknown_model_is_model_not_available(mocker):
    client, mock_http = _client(mocker, side_effect=_http_error(400, "1211", "Unknown Model, please check the model code."))
    with pytest.raises(DemistoException) as err:
        guardian_llm_chat_command(client, {"user_message": "q", "model": "glm-nope"})
    assert str(err.value).startswith("MODEL_NOT_AVAILABLE:") and "glm-nope" in str(err.value)
    assert _sent(mock_http)["model"] == "glm-nope"


def test_a_routed_model_is_sent_and_reported(mocker):
    client, mock_http = _client(mocker, return_value=_success_body(model="glm-5.3-flash"))
    result = guardian_llm_chat_command(client, {"user_message": "q", "model": "glm-5.3-flash"}).outputs
    assert _sent(mock_http)["model"] == "glm-5.3-flash" and result["model"] == "glm-5.3-flash"
    assert client.adapter.model == "glm-5.3"


def test_an_unknown_configured_model_is_not_a_routing_error(mocker):
    client, _ = _client(mocker, side_effect=_http_error(400, "1211", "Unknown Model"))
    with pytest.raises(DemistoException) as err:
        client.chat_completion({"messages": [{"role": "user", "content": "q"}]})
    assert not str(err.value).startswith("MODEL_NOT_AVAILABLE:") and "Unknown model" in str(err.value)


def test_a_timeout_says_timeout_and_is_not_retried(mocker):
    client, mock_http = _client(mocker, side_effect=requests.exceptions.ReadTimeout("read timed out"))
    with pytest.raises(DemistoException, match="timeout after 200s"):
        client.chat_completion({"messages": [{"role": "user", "content": "q"}]})
    assert mock_http.call_count == 1


def test_a_per_call_timeout_bounds_the_request(mocker):
    client, mock_http = _client(mocker, side_effect=requests.exceptions.ReadTimeout("read timed out"))
    with pytest.raises(DemistoException, match="timeout after 12"):
        guardian_llm_chat_command(client, {"user_message": "q", "timeout": "12"})
    assert mock_http.call_args.kwargs["timeout"] == 12


def test_a_non_json_answer_is_a_clear_error(mocker):
    client, _ = _client(mocker, return_value="<html>")
    with pytest.raises(DemistoException, match="did not answer with a chat completion"):
        client.chat_completion({"messages": [{"role": "user", "content": "q"}]})


def test_the_key_is_never_in_an_error(mocker):
    client, _ = _client(mocker, side_effect=_http_error(401, "1000", text=f"Error in API call: Bearer {KEY}"))
    with pytest.raises(DemistoException) as err:
        client.chat_completion({"messages": [{"role": "user", "content": "q"}]})
    assert KEY not in str(err.value) and "***" in str(err.value)


def test_main_reports_errors_without_the_key(mocker, monkeypatch):
    errors = []
    monkeypatch.setattr(glm, "return_error", lambda message: errors.append(message))
    monkeypatch.setattr(glm.demisto, "params", lambda: {"url": BASE, "model": "glm-5.3", "api_key": KEY})
    monkeypatch.setattr(glm.demisto, "args", lambda: {"user_message": "q"})
    monkeypatch.setattr(glm.demisto, "command", lambda: "guardian-llm-chat")
    mocker.patch.object(glm.Client, "_http_request", side_effect=_http_error(401, "1000", text=f"bad {KEY}"))
    glm.main()
    assert errors and KEY not in errors[0] and "Authentication failed" in errors[0]


def test_main_passes_a_model_error_through_with_its_prefix(mocker, monkeypatch):
    errors = []
    monkeypatch.setattr(glm, "return_error", lambda message: errors.append(message))
    monkeypatch.setattr(glm.demisto, "params", lambda: {"url": BASE, "model": "glm-5.3", "api_key": KEY})
    monkeypatch.setattr(glm.demisto, "args", lambda: {"user_message": "q", "model": "glm-nope"})
    monkeypatch.setattr(glm.demisto, "command", lambda: "guardian-llm-chat")
    mocker.patch.object(glm.Client, "_http_request", side_effect=_http_error(400, "1211", "Unknown Model"))
    glm.main()
    assert errors[0].startswith("MODEL_NOT_AVAILABLE:")


""" ------------------------- test button ------------------------- """


def test_test_module_sends_a_tiny_low_effort_completion(mocker):
    client, mock_http = _client(mocker, return_value=_success_body(content="", finish_reason="length"))
    assert run_test_module_command(client) == "ok"
    sent = _sent(mock_http)
    assert sent["max_tokens"] == glm.TEST_MODULE_MAX_TOKENS and sent["reasoning_effort"] == "low" and sent["model"] == "glm-5.3"


def test_test_module_fails_on_a_reply_without_choices(mocker):
    client, _ = _client(mocker, return_value={"id": "x", "choices": []})
    with pytest.raises(DemistoException, match="no choices"):
        run_test_module_command(client)


def test_test_module_fails_on_a_content_filter(mocker):
    client, _ = _client(mocker, side_effect=_http_error(400, "1301", "blocked"))
    with pytest.raises(DemistoException, match="content filter"):
        run_test_module_command(client)


def test_test_module_reports_a_balance_problem(mocker):
    client, _ = _client(mocker, side_effect=_http_error(429, "1113", BODY_1113["error"]["message"]))
    with pytest.raises(DemistoException, match="1113"):
        run_test_module_command(client)


def test_main_runs_the_test_button(mocker, monkeypatch):
    results = []
    monkeypatch.setattr(glm, "return_results", lambda value: results.append(value))
    monkeypatch.setattr(glm.demisto, "params", lambda: {"api_key": KEY})
    monkeypatch.setattr(glm.demisto, "args", lambda: {})
    monkeypatch.setattr(glm.demisto, "command", lambda: "test-module")
    http = mocker.patch.object(glm.Client, "_http_request", return_value=_success_body())
    glm.main()
    assert results == ["ok"] and http.call_args.kwargs["full_url"] == CHAT


def test_main_refuses_an_unknown_command(monkeypatch):
    errors = []
    monkeypatch.setattr(glm, "return_error", lambda message: errors.append(message))
    monkeypatch.setattr(glm.demisto, "params", lambda: {"api_key": KEY})
    monkeypatch.setattr(glm.demisto, "args", lambda: {})
    monkeypatch.setattr(glm.demisto, "command", lambda: "nope")
    glm.main()
    assert errors and "not implemented" in errors[0]


""" ------------------------- list models ------------------------- """


def test_list_models_reads_the_models_route(mocker):
    payload = {"object": "list", "data": [{"id": "glm-5.3", "object": "model", "owned_by": "z-ai"}, {"id": "glm-5.3-flash"}]}
    client, mock_http = _client(mocker, return_value=payload)
    results = guardian_glm_list_models_command(client, {})
    assert mock_http.call_args.kwargs["full_url"] == f"{BASE}/models" and mock_http.call_args.kwargs["method"] == "GET"
    assert results.outputs == [{"id": "glm-5.3", "owned_by": "z-ai"}, {"id": "glm-5.3-flash", "owned_by": ""}]
    assert results.outputs_prefix == "GuardianGLM.Model" and "glm-5.3" in results.readable_output


def test_list_models_with_an_empty_answer(mocker):
    client, _ = _client(mocker, return_value={"data": []})
    assert "lists no models" in guardian_glm_list_models_command(client, {}).readable_output


def test_list_models_errors_are_clean_and_keep_the_key_out(mocker):
    client, _ = _client(mocker, side_effect=_http_error(401, "1000", text=f"bad key {KEY}"))
    with pytest.raises(DemistoException) as err:
        guardian_glm_list_models_command(client, {})
    assert "Authentication failed" in str(err.value) and KEY not in str(err.value)


""" ------------------------- parameters ------------------------- """


def test_build_adapter_reads_every_parameter():
    adapter = build_adapter({"url": "https://open.bigmodel.cn/api/paas/v4/", "api_key": f" {KEY} ", "model": " glm-5.3-flashx ",
                             "model_tier": "LARGE", "reasoning_effort": "high", "thinking": "enabled", "max_output_tokens": "32768",
                             "extra_body": '{"top_p": 0.9}'})
    assert adapter.url == "https://open.bigmodel.cn/api/paas/v4/chat/completions" and adapter.api_key == KEY
    assert adapter.model == "glm-5.3-flashx" and adapter.model_tier == "large" and adapter.reasoning_effort == "high"
    assert adapter.thinking == "enabled" and adapter.max_output_tokens == 32768 and adapter.extra_body == {"top_p": 0.9}


def test_build_adapter_defaults():
    adapter = build_adapter({"api_key": KEY, "reasoning_effort": "Not sent (default)", "thinking": "Not sent (default)"})
    assert adapter.url == CHAT and adapter.model == "glm-5.3" and adapter.model_tier == "auto"
    assert adapter.reasoning_effort is None and adapter.thinking is None and adapter.max_output_tokens is None


def test_build_adapter_accepts_a_credentials_parameter():
    assert build_adapter({"api_key": {"password": KEY}}).api_key == KEY


@pytest.mark.parametrize("params, text", [
    ({}, "API key"),
    ({"api_key": KEY, "max_output_tokens": "lots"}, "whole number"),
    ({"api_key": KEY, "max_output_tokens": "0"}, "positive"),
    ({"api_key": KEY, "reasoning_effort": "medium"}, "Reasoning effort"),
    ({"api_key": KEY, "thinking": "sometimes"}, "Thinking"),
])
def test_build_adapter_rejects_bad_parameters(params, text):
    with pytest.raises(DemistoException, match=text):
        build_adapter(params)


@pytest.mark.parametrize("raw, value", [(None, 200), ("", 200), ("90", 90), ("9999", 600)])
def test_request_timeout(raw, value):
    assert request_timeout_of({"request_timeout": raw}) == value


@pytest.mark.parametrize("raw", ["soon", "0", "-5"])
def test_request_timeout_rejects_bad_values(raw):
    with pytest.raises(DemistoException):
        request_timeout_of({"request_timeout": raw})


""" ------------------------- the integration file ------------------------- """


def _doc():
    return yaml.safe_load((pathlib.Path(__file__).parent / "GuardianGLM.yml").read_text())


def test_the_yml_declares_the_contract_command_and_the_list_models_command():
    commands = {c["name"]: c for c in _doc()["script"]["commands"]}
    assert set(commands) == {"guardian-llm-chat", "guardian-glm-list-models"}
    args = {a["name"]: a for a in commands["guardian-llm-chat"]["arguments"]}
    assert set(args) == {"messages", "system_message", "user_message", "tools", "tool_choice", "response_format", "temperature",
                         "reasoning_effort", "parallel_tool_calls", "timeout", "model", "cache_key"}
    assert args["model"]["required"] is False and "MODEL_NOT_AVAILABLE:" in args["model"]["description"]
    paths = {o["contextPath"] for o in commands["guardian-llm-chat"]["outputs"]}
    assert {"Guardian.LLM.Completion.usage.cached_tokens", "Guardian.LLM.Completion.content_filter", "Guardian.LLM.Completion.model",
            "Guardian.LLM.Completion.choices.message.tool_calls", "Guardian.LLM.Completion.finish_reason"} <= paths


def test_the_yml_parameters_match_what_the_code_and_the_scripts_read():
    params = {p["name"]: p for p in _doc()["configuration"]}
    # the scripts read `model`, `model_tier` and `request_timeout` off the enabled instance
    assert {"url", "api_key", "model", "model_tier", "reasoning_effort", "thinking", "max_output_tokens", "extra_body",
            "request_timeout", "insecure", "proxy"} == set(params)
    assert params["api_key"]["type"] == 4 and params["api_key"]["required"] is True
    assert params["url"]["defaultvalue"] == glm.DEFAULT_BASE_URL and params["model"]["defaultvalue"] == glm.DEFAULT_MODEL
    assert params["reasoning_effort"]["options"] == [glm.NOT_SENT] + list(glm.REASONING_EFFORT_CHOICES)
    assert params["thinking"]["options"] == [glm.NOT_SENT] + list(glm.THINKING_CHOICES)
    assert params["model_tier"]["options"] == list(glm.MODEL_TIER_CHOICES) and params["model_tier"]["defaultvalue"] == "auto"
    assert params["request_timeout"]["defaultvalue"] == str(glm.DEFAULT_TIMEOUT)


def test_the_yml_runs_in_the_image_most_guardian_scripts_use():
    doc = _doc()
    assert doc["script"]["dockerimage"] == "demisto/python3:3.11.10.116949"
    assert doc["commonfields"]["id"] == "GuardianGLM" and doc["name"] == "GuardianGLM" and doc["display"] == "Guardian GLM"
    assert doc["marketplaces"] == ["marketplacev2"]


""" ------------------------- XSIAM: b64 command arguments ------------------------- """


def test_b64_arguments_are_decoded(mocker):
    import base64

    def enc(value):
        return "b64:" + base64.b64encode(json.dumps(value).encode()).decode()

    client, mock_http = _client(mocker, return_value=_success_body())
    messages = [{"role": "user", "content": 'a "quoted" \\ back\\slash\nline'}]
    guardian_llm_chat_command(
        client, {"messages": enc(messages), "tools": enc([TOOL]), "response_format": enc({"type": "json_object"})}
    )
    body = _sent(mock_http)
    assert body["messages"] == messages and body["tools"] == [TOOL]
    assert body["response_format"] == {"type": "json_object"}


def test_invalid_b64_argument_is_a_clear_error(mocker):
    client, _ = _client(mocker, return_value=_success_body())
    with pytest.raises(DemistoException, match="b64"):
        guardian_llm_chat_command(client, {"messages": "b64:!!!not-base64!!!"})
