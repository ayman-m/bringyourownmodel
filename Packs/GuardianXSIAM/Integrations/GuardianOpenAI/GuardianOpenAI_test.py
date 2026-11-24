"""GuardianOpenAI unit tests.

No gateway or key is available in the unit-test environment, so every HTTP boundary is mocked at
``Client._http_request``. The wire format asserted here (``POST <base>/chat/completions``, ``Authorization: Bearer``,
``stream: false``, the model in the body) is the OpenAI Chat Completions API; a live run against a real gateway is a
separate step.
"""

import json
import pathlib

import pytest
import requests
import yaml
from CommonServerPython import DemistoException

import GuardianOpenAI as go
from GuardianOpenAI import (
    Client,
    OpenAIAdapter,
    build_adapter,
    guardian_llm_chat_command,
    guardian_openai_list_models_command,
    normalize_base_url,
    parse_extra_body,
    recover_hermes_tool_calls,
    request_timeout_of,
    strip_thinking,
    test_module as run_test_module_command,
)

BASE = "https://llm.example.internal/v1"
CHAT = f"{BASE}/chat/completions"
KEY = "k-test-1"  # short and obviously fake: the build's key-shaped pattern starts at 16 characters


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


def _http_error(status_code, body=None, message="boom", headers=None):
    exc = DemistoException(message)
    exc.res = _FakeResponse(status_code, body, headers)
    return exc


def _success_body(finish_reason="stop", tool_calls=None, content="hi there", cached_tokens=5, model="served-alias", **message_extra):
    message = {"role": "assistant", "content": content, **message_extra}
    if tool_calls is not None:
        message["tool_calls"] = tool_calls
    body = {
        "id": "chatcmpl-1",
        "created": 1700000000,
        "model": model,
        "choices": [{"index": 0, "message": message, "finish_reason": finish_reason}],
        "usage": {"prompt_tokens": 20, "completion_tokens": 4, "total_tokens": 24},
    }
    if cached_tokens is not None:
        body["usage"]["prompt_tokens_details"] = {"cached_tokens": cached_tokens}
    return body


def _client(mocker, model="qwen3-next", return_value=None, side_effect=None, timeout=200, **adapter_kwargs):
    adapter_kwargs.setdefault("api_key", KEY)
    adapter = OpenAIAdapter(base_url=BASE, model=model, **adapter_kwargs)
    client = Client(adapter=adapter, verify=True, proxy=False, timeout=timeout)
    mock_http = mocker.patch.object(client, "_http_request", return_value=return_value, side_effect=side_effect)
    return client, mock_http


def _first_message(result):
    return result["choices"][0]["message"]


""" ------------------------- URL normalisation ------------------------- """


@pytest.mark.parametrize(
    "raw, expected",
    [
        (BASE, CHAT),
        (f"{BASE}/", CHAT),
        (f"{BASE}//", CHAT),
        (CHAT, CHAT),
        (f"{CHAT}/", CHAT),
        (f"{BASE}/CHAT/COMPLETIONS", f"{BASE}/CHAT/COMPLETIONS"),
        ("https://llm.example.internal", "https://llm.example.internal/chat/completions"),
        ("http://127.0.0.1:8000/v1", "http://127.0.0.1:8000/v1/chat/completions"),
        ("  https://llm.example.internal/proxy/v1  ", "https://llm.example.internal/proxy/v1/chat/completions"),
    ],
)
def test_normalize_base_url(raw, expected):
    assert normalize_base_url(raw) == expected


@pytest.mark.parametrize("raw", ["", "   ", "llm.example.internal/v1", "ftp://llm.example.internal", "https://"])
def test_normalize_base_url_rejects_bad_input(raw):
    with pytest.raises(DemistoException):
        normalize_base_url(raw)


def test_models_url_follows_the_base():
    assert go.models_url_of(CHAT) == f"{BASE}/models"
    assert go.models_url_of("https://llm.example.internal/chat/completions") == "https://llm.example.internal/models"


""" ------------------------- authentication ------------------------- """


def test_bearer_is_the_default_and_sends_the_standard_header():
    adapter = OpenAIAdapter(BASE, "m", api_key=KEY)
    assert adapter.build_headers() == {"Content-Type": "application/json", "Authorization": f"Bearer {KEY}"}


def test_header_mode_sends_the_raw_key_in_the_named_header():
    adapter = OpenAIAdapter(BASE, "m", auth_type=go.AUTH_HEADER, auth_header="x-api-key", api_key=KEY)
    headers = adapter.build_headers()
    assert headers["x-api-key"] == KEY and "Authorization" not in headers
    assert OpenAIAdapter(BASE, "m", auth_type=go.AUTH_HEADER, api_key=KEY).build_headers()["api-key"] == KEY


def test_none_mode_sends_no_key():
    adapter = OpenAIAdapter(BASE, "m", auth_type=go.AUTH_NONE, api_key=KEY)
    assert adapter.build_headers() == {"Content-Type": "application/json"}


def test_build_adapter_requires_a_key_for_bearer_and_header_but_not_none():
    for auth in ("bearer", "header"):
        with pytest.raises(DemistoException, match="API key"):
            build_adapter({"url": BASE, "model": "m", "auth_type": auth})
    assert build_adapter({"url": BASE, "model": "m", "auth_type": "none"}).build_headers() == {"Content-Type": "application/json"}


def test_build_adapter_rejects_a_bad_header_name_and_an_unknown_auth_type():
    with pytest.raises(DemistoException, match="header name"):
        build_adapter({"url": BASE, "model": "m", "auth_type": "header", "auth_header": "bad header:", "api_key": KEY})
    with pytest.raises(DemistoException, match="Authentication"):
        build_adapter({"url": BASE, "model": "m", "auth_type": "basic", "api_key": KEY})


def test_the_api_key_may_arrive_as_a_credentials_dict():
    assert build_adapter({"url": BASE, "model": "m", "api_key": {"password": KEY}}).api_key == KEY


@pytest.mark.parametrize("auth", ["bearer", "header", "none"])
def test_the_key_is_never_in_an_error_or_a_log_line(mocker, auth):
    leaked = f"Incorrect API key provided: {KEY}"
    client, _ = _client(mocker, auth_type=auth, side_effect=_http_error(401, {"error": {"message": leaked}}, message=leaked))
    debug = mocker.patch.object(go.demisto, "debug")
    with pytest.raises(DemistoException) as err:
        client.chat_completion({"messages": [{"role": "user", "content": "hi"}]})
    assert KEY not in str(err.value) and "***" in str(err.value)
    assert all(KEY not in str(call) for call in debug.call_args_list)


def test_the_key_is_scrubbed_from_a_timeout_error(mocker):
    client, _ = _client(mocker, side_effect=requests.exceptions.ReadTimeout(f"Read timed out {KEY}"))
    with pytest.raises(DemistoException) as err:
        client.chat_completion({"messages": []}, call_timeout=5)
    assert KEY not in str(err.value) and "timeout" in str(err.value).lower()


def test_main_scrubs_the_key_from_the_error_it_reports(monkeypatch):
    errors = []
    monkeypatch.setattr(go, "return_error", errors.append)
    monkeypatch.setattr(go.demisto, "params", lambda: {"url": BASE, "model": "m", "api_key": KEY})
    monkeypatch.setattr(go.demisto, "args", lambda: {"user_message": "hi"})
    monkeypatch.setattr(go.demisto, "command", lambda: "guardian-llm-chat")
    monkeypatch.setattr(go.Client, "chat_completion", lambda self, *a, **k: (_ for _ in ()).throw(DemistoException(f"bad {KEY}")))
    go.main()
    assert errors and KEY not in errors[0]


""" ------------------------- certificates ------------------------- """


def test_certificate_verification_is_on_unless_trust_any_is_ticked(monkeypatch):
    seen = []
    monkeypatch.setattr(go.demisto, "args", lambda: {"user_message": "hi"})
    monkeypatch.setattr(go.demisto, "command", lambda: "test-module")
    monkeypatch.setattr(go, "return_results", lambda value: None)
    monkeypatch.setattr(go, "test_module", lambda client: seen.append((client._verify, client._session.verify)) or "ok")
    for insecure, verify in ((False, True), (True, False)):
        monkeypatch.setattr(go.demisto, "params", lambda insecure=insecure: {"url": BASE, "model": "m", "api_key": KEY, "insecure": insecure})
        go.main()
        assert seen[-1][0] is verify


def test_trust_any_certificate_reaches_every_command(monkeypatch):
    """Test, the chat command and the models call all run on one Client, built from the one `insecure` flag."""
    seen = {}
    monkeypatch.setattr(go, "return_results", lambda value: None)
    monkeypatch.setattr(go, "test_module", lambda client: seen.update({"test-module": client._verify}) or "ok")
    monkeypatch.setattr(go, "guardian_llm_chat_command", lambda client, args: seen.update({"guardian-llm-chat": client._verify}))
    monkeypatch.setattr(go, "guardian_openai_list_models_command", lambda client, args: seen.update({"models": client._verify}))
    monkeypatch.setattr(go.demisto, "params", lambda: {"url": BASE, "model": "m", "api_key": KEY, "insecure": True})
    monkeypatch.setattr(go.demisto, "args", lambda: {})
    for command in ("test-module", "guardian-llm-chat", "guardian-openai-list-models"):
        monkeypatch.setattr(go.demisto, "command", lambda command=command: command)
        go.main()
    assert seen == {"test-module": False, "guardian-llm-chat": False, "models": False}



def test_no_request_overrides_the_container_ca_bundle(mocker):
    """verify is the plain boolean True and no `cert` or `verify=<path>` is passed, so REQUESTS_CA_BUNDLE applies."""
    client, mock_http = _client(mocker, return_value=_success_body())
    client.chat_completion({"messages": [{"role": "user", "content": "hi"}]})
    assert client._verify is True
    assert not ({"verify", "cert", "auth"} & set(mock_http.call_args.kwargs))


""" ------------------------- request body ------------------------- """


def test_the_request_is_a_post_to_the_chat_url_with_stream_false_and_the_model(mocker):
    client, mock_http = _client(mocker, return_value=_success_body())
    client.chat_completion({"messages": [{"role": "user", "content": "hi"}], "stream": True})
    kwargs = mock_http.call_args.kwargs
    assert kwargs["method"] == "POST" and kwargs["full_url"] == CHAT
    assert kwargs["json_data"]["model"] == "qwen3-next" and kwargs["json_data"]["stream"] is False
    assert kwargs["headers"]["Authorization"] == f"Bearer {KEY}"


def test_unset_values_are_not_sent_and_tool_options_need_tools(mocker):
    client, mock_http = _client(mocker, return_value=_success_body())
    client.chat_completion({"messages": [], "tool_choice": "auto", "parallel_tool_calls": True, "temperature": None})
    body = mock_http.call_args.kwargs["json_data"]
    assert not ({"tools", "tool_choice", "parallel_tool_calls", "temperature"} & set(body))


def test_tools_and_options_are_passed_through(mocker):
    tools = [{"type": "function", "function": {"name": "t", "parameters": {"type": "object"}}}]
    client, mock_http = _client(mocker, return_value=_success_body())
    client.chat_completion({"messages": [], "tools": tools, "tool_choice": "required", "temperature": 0.2,
                            "response_format": {"type": "json_object"}, "parallel_tool_calls": False})
    body = mock_http.call_args.kwargs["json_data"]
    assert body["tools"] == tools and body["tool_choice"] == "required" and body["temperature"] == 0.2
    assert body["response_format"] == {"type": "json_object"} and body["parallel_tool_calls"] is False


def test_max_output_tokens_is_max_tokens_for_standard_and_max_completion_tokens_for_reasoning(mocker):
    client, mock_http = _client(mocker, return_value=_success_body(), max_output_tokens=4096)
    client.chat_completion({"messages": []})
    assert mock_http.call_args.kwargs["json_data"]["max_tokens"] == 4096
    client, mock_http = _client(mocker, model="gpt-5-mini", return_value=_success_body(), max_output_tokens=4096)
    client.chat_completion({"messages": [], "temperature": 0.3})
    body = mock_http.call_args.kwargs["json_data"]
    assert body["max_completion_tokens"] == 4096 and "max_tokens" not in body and "temperature" not in body


def test_a_caller_token_limit_beats_the_instance_default(mocker):
    client, mock_http = _client(mocker, return_value=_success_body(), max_output_tokens=4096)
    client.chat_completion({"messages": [], "max_tokens": 16})
    assert mock_http.call_args.kwargs["json_data"]["max_tokens"] == 16


@pytest.mark.parametrize("name, family, expected", [("o4-mini", "auto", True), ("gpt-5", "auto", True), ("qwen3-next", "auto", False),
                                                    ("qwen3-next", "reasoning", True), ("o3", "standard", False)])
def test_model_family(name, family, expected):
    assert OpenAIAdapter(BASE, name, model_family=family).is_reasoning is expected


def test_omit_params_are_never_sent_but_the_model_and_stream_cannot_be_omitted(mocker):
    client, mock_http = _client(mocker, return_value=_success_body(), omit_params=["response_format", "model", "stream"])
    client.chat_completion({"messages": [], "response_format": {"type": "json_object"}})
    body = mock_http.call_args.kwargs["json_data"]
    assert "response_format" not in body and body["model"] == "qwen3-next" and body["stream"] is False


""" ------------------------- reasoning effort ------------------------- """


@pytest.mark.parametrize("value, expected", [("", None), (None, None), ("Not sent (default)", None), ("low", "low"), ("Medium", "medium"),
                                              ("xhigh", "xhigh")])
def test_reasoning_effort_values(value, expected):
    assert go.parse_reasoning_effort(value) == expected


def test_reasoning_effort_rejects_an_unknown_value():
    with pytest.raises(DemistoException, match="Reasoning effort"):
        go.parse_reasoning_effort("extreme")


def test_the_instance_reasoning_effort_is_sent_as_the_top_level_field_even_for_a_standard_model(mocker):
    client, mock_http = _client(mocker, return_value=_success_body(), reasoning_effort="medium")
    client.chat_completion({"messages": []})
    assert mock_http.call_args.kwargs["json_data"]["reasoning_effort"] == "medium"


def test_a_callers_reasoning_effort_beats_the_instance_value(mocker):
    client, mock_http = _client(mocker, return_value=_success_body(), reasoning_effort="xhigh")
    client.chat_completion({"messages": [], "reasoning_effort": "low"})
    assert mock_http.call_args.kwargs["json_data"]["reasoning_effort"] == "low"


def test_without_the_instance_setting_a_standard_model_gets_no_reasoning_effort_and_a_reasoning_model_keeps_the_callers(mocker):
    client, mock_http = _client(mocker, return_value=_success_body())
    client.chat_completion({"messages": [], "reasoning_effort": "low"})
    assert "reasoning_effort" not in mock_http.call_args.kwargs["json_data"]
    client, mock_http = _client(mocker, model="o4-mini", return_value=_success_body())
    client.chat_completion({"messages": [], "reasoning_effort": "low"})
    assert mock_http.call_args.kwargs["json_data"]["reasoning_effort"] == "low"


def test_reasoning_effort_can_be_omitted(mocker):
    client, mock_http = _client(mocker, return_value=_success_body(), reasoning_effort="high", omit_params=["reasoning_effort"])
    client.chat_completion({"messages": []})
    assert "reasoning_effort" not in mock_http.call_args.kwargs["json_data"]


""" ------------------------- extra body ------------------------- """


def test_extra_body_is_merged_into_every_request(mocker):
    extra = {"chat_template_kwargs": {"enable_thinking": False}, "top_k": 20}
    client, mock_http = _client(mocker, return_value=_success_body(), extra_body=extra)
    client.chat_completion({"messages": [{"role": "user", "content": "hi"}]})
    body = mock_http.call_args.kwargs["json_data"]
    assert body["chat_template_kwargs"] == {"enable_thinking": False} and body["top_k"] == 20
    assert body["messages"] == [{"role": "user", "content": "hi"}]


def test_the_cache_key_is_sent_as_prompt_cache_key_only_when_the_instance_option_is_on(mocker):
    args = {"user_message": "hi", "cache_key": "0f3a9c"}
    client, mock_http = _client(mocker, return_value=_success_body())
    guardian_llm_chat_command(client, args)
    assert "prompt_cache_key" not in mock_http.call_args.kwargs["json_data"]

    client, mock_http = _client(mocker, return_value=_success_body(), send_cache_key=True)
    guardian_llm_chat_command(client, args)
    assert mock_http.call_args.kwargs["json_data"]["prompt_cache_key"] == "0f3a9c"
    guardian_llm_chat_command(client, dict(args, model="other-alias"))  # a routed call keeps it
    assert mock_http.call_args.kwargs["json_data"]["prompt_cache_key"] == "0f3a9c"
    guardian_llm_chat_command(client, {"user_message": "hi"})  # a caller with no session sends none
    assert "prompt_cache_key" not in mock_http.call_args.kwargs["json_data"]


def test_omit_params_still_removes_the_prompt_cache_key(mocker):
    client, mock_http = _client(mocker, return_value=_success_body(), send_cache_key=True, omit_params=["prompt_cache_key"])
    guardian_llm_chat_command(client, {"user_message": "hi", "cache_key": "0f3a9c"})
    assert "prompt_cache_key" not in mock_http.call_args.kwargs["json_data"]


def test_extra_body_cannot_override_what_guardian_owns(mocker):
    client, mock_http = _client(mocker, return_value=_success_body())
    client.adapter.extra_body = {"messages": [], "tools": [], "model": "other", "stream": True, "top_k": 1}
    client.chat_completion({"messages": [{"role": "user", "content": "hi"}]})
    body = mock_http.call_args.kwargs["json_data"]
    assert body["messages"] and body["model"] == "qwen3-next" and body["stream"] is False and "tools" not in body and body["top_k"] == 1


@pytest.mark.parametrize("raw, expected", [("", {}), (None, {}), ("  ", {}), ('{"a": 1}', {"a": 1}), ({"a": 1}, {"a": 1})])
def test_parse_extra_body_accepts_a_json_object(raw, expected):
    assert parse_extra_body(raw) == expected


@pytest.mark.parametrize("raw", ['["a"]', '"text"', "42", "{bad json", "null", ["a"]])
def test_parse_extra_body_rejects_anything_that_is_not_a_json_object(raw):
    with pytest.raises(DemistoException, match="Extra request body"):
        parse_extra_body(raw)


@pytest.mark.parametrize("key", ["messages", "tools", "model", "stream"])
def test_parse_extra_body_rejects_the_fields_guardian_owns(key):
    with pytest.raises(DemistoException, match=key):
        parse_extra_body(json.dumps({key: 1}))


def test_a_bad_extra_body_fails_at_test_time(monkeypatch):
    errors = []
    monkeypatch.setattr(go, "return_error", errors.append)
    monkeypatch.setattr(go.demisto, "params", lambda: {"url": BASE, "model": "m", "api_key": KEY, "extra_body": "[1]"})
    monkeypatch.setattr(go.demisto, "args", lambda: {})
    monkeypatch.setattr(go.demisto, "command", lambda: "test-module")
    go.main()
    assert errors and "Extra request body" in errors[0]


""" ------------------------- thinking ------------------------- """


@pytest.mark.parametrize(
    "content, expected",
    [
        ("<think>plan it</think>The answer", "The answer"),
        ("<think>a</think>one<think>b</think> two", "one two"),
        ("<think>\nmulti\nline\n</think>\n\nAnswer", "Answer"),
        ("reasoning only</think>The answer", "The answer"),
        ("<think>cut off while thinking", ""),
        ("An answer <think>and a start", "An answer"),
        ("<THINK>x</THINK>Done", "Done"),
        ("no thinking here", "no thinking here"),
        ("", ""),
        (None, None),
    ],
)
def test_strip_thinking(content, expected):
    assert strip_thinking(content) == expected


def test_reasoning_content_and_reasoning_never_become_content(mocker):
    body = _success_body(content="answer", reasoning_content="secret thoughts", reasoning="more thoughts")
    client, _ = _client(mocker, return_value=body)
    message = _first_message(client.chat_completion({"messages": []}))
    assert message["content"] == "answer" and "thoughts" not in json.dumps(message)
    body = _success_body(content=None, reasoning_content="only thoughts")
    client, _ = _client(mocker, return_value=body)
    assert _first_message(client.chat_completion({"messages": []}))["content"] is None


def test_content_that_is_empty_after_stripping_keeps_the_providers_finish_reason(mocker):
    client, _ = _client(mocker, return_value=_success_body(content="<think>still thinking", finish_reason="length"))
    result = client.chat_completion({"messages": []})
    assert _first_message(result)["content"] == "" and result["finish_reason"] == "length"
    assert _first_message(result)["tool_calls"] is None


def test_thinking_is_removed_before_a_tool_call_is_looked_for(mocker):
    content = '<think>maybe <tool_call>{"name": "no", "arguments": {}}</tool_call></think>Done'
    client, _ = _client(mocker, return_value=_success_body(content=content))
    message = _first_message(client.chat_completion({"messages": []}))
    assert message["content"] == "Done" and message["tool_calls"] is None


""" ------------------------- tool calls written as text ------------------------- """


def _hermes(name, arguments):
    return f"<tool_call>\n{json.dumps({'name': name, 'arguments': arguments})}\n</tool_call>"


def test_one_hermes_call_becomes_a_tool_call(mocker):
    client, _ = _client(mocker, return_value=_success_body(content=_hermes("ip", {"value": "1.2.3.4"})))
    result = client.chat_completion({"messages": []})
    message = _first_message(result)
    assert message["content"] == "" and result["finish_reason"] == "tool_calls" and result["choices"][0]["finish_reason"] == "tool_calls"
    (call,) = message["tool_calls"]
    assert call["type"] == "function" and call["id"] and call["function"]["name"] == "ip"
    assert call["function"]["arguments"] == json.dumps({"value": "1.2.3.4"})


def test_two_hermes_calls_get_two_different_ids_and_the_text_around_them_stays(mocker):
    content = f"Checking both.\n{_hermes('ip', {'value': '1.1.1.1'})}\n{_hermes('ip', {'value': '1.1.1.1'})}\nDone."
    client, _ = _client(mocker, return_value=_success_body(content=content))
    message = _first_message(client.chat_completion({"messages": []}))
    first, second = message["tool_calls"]
    assert first["id"] != second["id"] and first["function"] == second["function"]
    assert "tool_call" not in message["content"] and message["content"].startswith("Checking both.")


def test_hermes_arguments_given_as_a_string_or_missing_are_json_strings():
    text = ('<tool_call>{"name": "a", "arguments": "{\\"x\\": 1}"}</tool_call>'
            '<tool_call>{"name": "b"}</tool_call><tool_call>{"name": "c", "parameters": {"y": 2}}</tool_call>')
    _content, calls = recover_hermes_tool_calls(text)
    assert [c["function"]["arguments"] for c in calls] == ['{"x": 1}', "{}", '{"y": 2}']


def test_malformed_hermes_blocks_are_left_in_the_text():
    bad = '<tool_call>{"name": "ip", "arguments": {</tool_call>'
    content, calls = recover_hermes_tool_calls(bad)
    assert calls == [] and content == bad
    for text in ('<tool_call>[1, 2]</tool_call>', '<tool_call>{"arguments": {}}</tool_call>',
                 '<tool_call>{"name": "x", "arguments": "not json"}</tool_call>', "<tool_call>{}"):
        assert recover_hermes_tool_calls(text)[1] == []


def test_a_good_block_is_recovered_next_to_a_malformed_one():
    text = f'{_hermes("ok", {})} <tool_call>{{oops</tool_call>'
    content, calls = recover_hermes_tool_calls(text)
    assert [c["function"]["name"] for c in calls] == ["ok"] and "oops" in content


def test_native_tool_calls_win_over_text_and_get_ids_and_string_arguments(mocker):
    native = [{"type": "function", "function": {"name": "ip", "arguments": {"value": "9.9.9.9"}}}]
    client, _ = _client(mocker, return_value=_success_body(content=_hermes("other", {}), tool_calls=native, finish_reason="stop"))
    result = client.chat_completion({"messages": []})
    (call,) = _first_message(result)["tool_calls"]
    assert call["function"] == {"name": "ip", "arguments": '{"value": "9.9.9.9"}'} and call["id"]
    assert result["finish_reason"] == "tool_calls" and "<tool_call>" in _first_message(result)["content"]


def test_a_native_call_with_length_as_the_finish_reason_stays_length(mocker):
    native = [{"id": "c1", "type": "function", "function": {"name": "ip", "arguments": '{"value":'}}]
    client, _ = _client(mocker, return_value=_success_body(tool_calls=native, finish_reason="length"))
    assert client.chat_completion({"messages": []})["finish_reason"] == "length"


HARMONY = '<|start|>assistant<|channel|>commentary to=functions.ip <|constrain|>json<|message|>{"value": "1.2.3.4"}<|call|>'


def test_harmony_call_is_recovered_with_the_tool_calls_finish_reason(mocker):
    client, _ = _client(mocker, return_value=_success_body(content=HARMONY))
    result = client.chat_completion({"messages": []})
    (call,) = _first_message(result)["tool_calls"]
    assert call["function"] == {"name": "ip", "arguments": '{"value": "1.2.3.4"}'}
    assert _first_message(result)["content"] == "" and result["finish_reason"] == "tool_calls"


def test_two_harmony_replies_do_not_share_an_id(mocker):
    client, _ = _client(mocker, return_value=_success_body(content=HARMONY))
    ids = {_first_message(client.chat_completion({"messages": []}))["tool_calls"][0]["id"] for _ in range(2)}
    assert len(ids) == 2


def test_a_broken_harmony_call_stays_text():
    assert go.recover_harmony_tool_call("to=functions.ip <|message|>{oops}<|call|>")[1] == []


""" ------------------------- tool results as text ------------------------- """

TRANSCRIPT = [
    {"role": "system", "content": "You are Guardian."},
    {"role": "user", "content": "Investigate."},
    {"role": "assistant", "content": "Looking.", "tool_calls": [
        {"id": "c1", "type": "function", "function": {"name": "getIncidents", "arguments": '{"id": "7"}'}},
        {"id": "c2", "type": "function", "function": {"name": "ip", "arguments": "{}"}}]},
    {"role": "tool", "tool_call_id": "c1", "content": '{"name": "inc"}'},
    {"role": "tool", "tool_call_id": "c2", "content": "clean"},
    {"role": "user", "content": "Continue."},
]


def test_native_tool_results_are_sent_unchanged(mocker):
    client, mock_http = _client(mocker, return_value=_success_body())
    client.chat_completion({"messages": TRANSCRIPT})
    assert mock_http.call_args.kwargs["json_data"]["messages"] == TRANSCRIPT


def test_text_tool_results_keep_the_system_message_and_have_no_tool_fields(mocker):
    client, mock_http = _client(mocker, return_value=_success_body(), tool_result_format="text")
    tools = [{"type": "function", "function": {"name": "t", "parameters": {"type": "object"}}}]
    client.chat_completion({"messages": TRANSCRIPT, "tools": tools})
    body = mock_http.call_args.kwargs["json_data"]
    sent = body["messages"]
    assert sent[0] == {"role": "system", "content": "You are Guardian."} and body["tools"] == tools
    assert [m["role"] for m in sent] == ["system", "user", "assistant", "user"]
    assert not any("tool_calls" in m or "tool_call_id" in m or m["role"] == "tool" for m in sent)
    assert sent[2]["content"].splitlines() == ['Looking.', '[tool call] getIncidents {"id": "7"}', "[tool call] ip"]
    assert "[tool result for getIncidents (call c1)]" in sent[3]["content"] and "[tool result for ip (call c2)]\nclean" in sent[3]["content"]
    assert sent[3]["content"].endswith("Continue.")


def test_text_tool_results_with_no_tool_round_trip_are_unchanged():
    messages = [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}, {"role": "assistant", "content": "a"}]
    assert go.messages_with_tool_results_as_text(messages) == messages


def test_a_tool_result_after_an_assistant_turn_becomes_its_own_user_message():
    out = go.messages_with_tool_results_as_text([
        {"role": "assistant", "content": None, "tool_calls": [{"id": "x", "function": {"name": "n", "arguments": {"a": 1}}}]},
        {"role": "tool", "tool_call_id": "x", "name": "n", "content": [{"type": "text", "text": "r"}]}])
    assert out == [{"role": "assistant", "content": '[tool call] n {"a": 1}'}, {"role": "user", "content": "[tool result for n (call x)]\nr"}]


def test_an_unknown_tool_result_format_means_native():
    assert OpenAIAdapter(BASE, "m", tool_result_format="weird").tool_result_format == "native"
    assert build_adapter({"url": BASE, "model": "m", "api_key": KEY, "tool_result_format": "TEXT"}).tool_result_format == "text"


""" ------------------------- retries and timeouts ------------------------- """


@pytest.fixture
def sleeps(mocker):
    return mocker.patch.object(go.time, "sleep")


@pytest.mark.parametrize("status", [429, 500, 502, 503])
def test_a_retryable_status_is_retried_with_backoff_then_succeeds(mocker, sleeps, status):
    client, mock_http = _client(mocker, side_effect=[_http_error(status), _http_error(status), _success_body()])
    result = client.chat_completion({"messages": []})
    assert _first_message(result)["content"] == "hi there" and mock_http.call_count == 3
    assert [c.args[0] for c in sleeps.call_args_list] == [5, 10]
    assert all(c.kwargs["retries"] == 0 for c in mock_http.call_args_list)  # urllib3 never repeats a read timeout


def test_the_retries_run_out_with_a_clear_error(mocker, sleeps):
    client, mock_http = _client(mocker, side_effect=[_http_error(429, message="slow down")] * 4)
    with pytest.raises(DemistoException, match="rate-limited") as err:
        client.chat_completion({"messages": []})
    assert mock_http.call_count == 4 and "slow down" in str(err.value)


def test_retry_after_is_honoured_and_capped(mocker, sleeps):
    client, _ = _client(mocker, side_effect=[_http_error(429, headers={"Retry-After": "7"}),
                                             _http_error(429, headers={"Retry-After": "9999"}), _success_body()])
    client.chat_completion({"messages": []})
    assert [c.args[0] for c in sleeps.call_args_list] == [7, go.RETRY_AFTER_CAP_SECONDS]


@pytest.mark.parametrize("status", [400, 401, 403, 404, 504])
def test_other_statuses_are_not_retried(mocker, sleeps, status):
    client, mock_http = _client(mocker, side_effect=_http_error(status))
    with pytest.raises(DemistoException):
        client.chat_completion({"messages": []})
    assert mock_http.call_count == 1 and not sleeps.called


def test_the_whole_call_including_its_retries_stays_within_the_request_timeout(mocker, sleeps):
    """Retries must not multiply the wait: with 8 seconds in all, the 5 s backoff fits and the next 10 s one does not."""
    clock = {"now": 1000.0}
    mocker.patch.object(go.time, "time", side_effect=lambda: clock["now"])
    sleeps.side_effect = lambda seconds: clock.update(now=clock["now"] + seconds)
    client, mock_http = _client(mocker, side_effect=[_http_error(503)] * 4, timeout=8)
    with pytest.raises(DemistoException, match="HTTP 503"):
        client.chat_completion({"messages": []})
    assert mock_http.call_count == 2 and [c.args[0] for c in sleeps.call_args_list] == [5]
    assert [c.kwargs["timeout"] for c in mock_http.call_args_list] == [8, 3]  # the second attempt gets what is left


def test_a_per_call_timeout_is_one_attempt_capped_by_the_instance_timeout(mocker, sleeps):
    client, mock_http = _client(mocker, side_effect=_http_error(503), timeout=60)
    with pytest.raises(DemistoException):
        client.chat_completion({"messages": []}, call_timeout=5)
    assert mock_http.call_count == 1 and mock_http.call_args.kwargs["timeout"] == 5 and mock_http.call_args.kwargs["retries"] == 0
    client, mock_http = _client(mocker, return_value=_success_body(), timeout=60)
    client.chat_completion({"messages": []}, call_timeout=500)
    assert mock_http.call_args.kwargs["timeout"] == 60


def test_without_a_per_call_timeout_the_instance_timeout_is_used(mocker):
    client, mock_http = _client(mocker, return_value=_success_body(), timeout=321)
    client.chat_completion({"messages": []})
    assert mock_http.call_args.kwargs["timeout"] == 321


def test_a_timeout_is_an_error_that_says_timeout_and_is_not_retried(mocker, sleeps):
    client, mock_http = _client(mocker, side_effect=requests.exceptions.ReadTimeout("Read timed out. (read timeout=5)"))
    with pytest.raises(DemistoException, match="(?i)timeout"):
        client.chat_completion({"messages": []}, call_timeout=5)
    assert mock_http.call_count == 1


def test_a_wrapped_timeout_message_still_says_timeout(mocker):
    client, _ = _client(mocker, side_effect=DemistoException("HTTPSConnectionPool: Read timed out."))
    with pytest.raises(DemistoException, match="(?i)timeout"):
        client.chat_completion({"messages": []})


@pytest.mark.parametrize("raw, expected", [(None, 200), ("", 200), ("90", 90), ("300", 300), ("9000", 600), (45.0, 45)])
def test_request_timeout(raw, expected):
    assert request_timeout_of({"request_timeout": raw}) == expected


@pytest.mark.parametrize("raw", ["abc", "0", "-5"])
def test_request_timeout_rejects_bad_values(raw):
    with pytest.raises(DemistoException):
        request_timeout_of({"request_timeout": raw})


""" ------------------------- errors, the model argument and MODEL_NOT_AVAILABLE ------------------------- """


@pytest.mark.parametrize(
    "status, body",
    [
        (404, {"object": "error", "message": "The model `nope` does not exist.", "type": "NotFoundError", "code": 404}),
        (400, {"error": {"message": "400: {'error': 'Invalid model name passed in model=nope. Call `/v1/models` to view "
                                    "available models for your key.'}", "type": "None", "code": "400"}}),
        (404, {"error": {"message": "model 'nope' not found", "type": "api_error", "code": None}}),
    ],
)
def test_an_unknown_routed_model_gives_model_not_available(mocker, status, body):
    client, _ = _client(mocker, side_effect=_http_error(status, body))
    with pytest.raises(DemistoException) as err:
        client.chat_completion({"messages": []}, model="nope")
    assert str(err.value).startswith("MODEL_NOT_AVAILABLE:") and "nope" in str(err.value)


def test_the_configured_model_missing_is_an_ordinary_error(mocker):
    client, _ = _client(mocker, side_effect=_http_error(404, {"error": {"message": "model 'qwen3-next' not found"}}))
    with pytest.raises(DemistoException) as err:
        client.chat_completion({"messages": []})
    assert not str(err.value).startswith("MODEL_NOT_AVAILABLE:") and "HTTP 404" in str(err.value)


def test_a_routed_404_that_does_not_name_a_model_is_a_wrong_url_not_a_missing_model(mocker):
    client, _ = _client(mocker, side_effect=_http_error(404, None, message="<html>Not Found</html>"))
    with pytest.raises(DemistoException) as err:
        client.chat_completion({"messages": []}, model="nope")
    assert not str(err.value).startswith("MODEL_NOT_AVAILABLE:") and "Base URL" in str(err.value)


def test_a_routed_model_is_sent_and_reported_and_the_configured_model_is_not_changed(mocker):
    client, mock_http = _client(mocker, return_value=_success_body(model="other-alias"))
    result = client.chat_completion({"messages": []}, model="other-alias")
    assert mock_http.call_args.kwargs["json_data"]["model"] == "other-alias" and result["model"] == "other-alias"
    assert client.adapter.model == "qwen3-next"
    client.chat_completion({"messages": []}, model="  ")
    assert mock_http.call_args.kwargs["json_data"]["model"] == "qwen3-next"
    client.chat_completion({"messages": []}, model="qwen3-next")
    assert mock_http.call_args.kwargs["json_data"]["model"] == "qwen3-next"


def test_the_model_family_follows_a_routed_model_name(mocker):
    client, mock_http = _client(mocker, return_value=_success_body())
    client.chat_completion({"messages": [], "temperature": 0.5}, model="gpt-5-mini")
    assert "temperature" not in mock_http.call_args.kwargs["json_data"]


@pytest.mark.parametrize("status, text", [(401, "API key"), (403, "Access denied"), (404, "Base URL"), (500, "HTTP 500"), (502, "HTTP 502")])
def test_error_hints_name_the_likely_cause(mocker, sleeps, status, text):
    client, _ = _client(mocker, side_effect=_http_error(status, {"error": {"message": "x"}}, message="orig"))
    with pytest.raises(DemistoException) as err:
        client.chat_completion({"messages": []})
    assert text in str(err.value) and "orig" in str(err.value)
    assert "Foundry" not in str(err.value) and "Entra" not in str(err.value)


def test_an_answer_that_is_not_json_is_explained(mocker):
    client, _ = _client(mocker, return_value="<html>login</html>")
    with pytest.raises(DemistoException, match="Base URL"):
        client.chat_completion({"messages": []})


""" ------------------------- content filter ------------------------- """


def test_an_input_content_filter_400_is_a_structured_result(mocker):
    body = {"error": {"code": "content_filter", "message": "blocked by policy"}}
    client, _ = _client(mocker, side_effect=_http_error(400, body))
    result = client.chat_completion({"messages": []})
    assert result["content_filter"] is True and result["finish_reason"] == "content_filter" and result["choices"] == []
    assert result["content_filter_detail"]["message"] == "blocked by policy"


@pytest.mark.parametrize("error", [{"code": "400", "type": "content_policy_violation", "message": "m"},
                                   {"code": "x", "innererror": {"code": "ResponsibleAIPolicyViolation"}, "message": "m"}])
def test_other_content_filter_shapes_are_detected(mocker, error):
    client, _ = _client(mocker, side_effect=_http_error(400, {"error": error}))
    assert client.chat_completion({"messages": []})["content_filter"] is True


def test_a_400_that_is_not_a_content_filter_is_an_error(mocker):
    client, _ = _client(mocker, side_effect=_http_error(400, {"error": {"code": "invalid_request", "message": "bad"}}))
    with pytest.raises(DemistoException):
        client.chat_completion({"messages": []})


def test_an_output_content_filter_is_flagged(mocker):
    body = _success_body(finish_reason="content_filter")
    body["choices"][0]["content_filter_results"] = {"hate": {"filtered": True}}
    client, _ = _client(mocker, return_value=body)
    result = client.chat_completion({"messages": []})
    assert result["content_filter"] is True and result["finish_reason"] == "content_filter"
    assert result["content_filter_detail"]["content_filter_results"]


def test_a_prompt_filtered_with_no_choices_is_flagged(mocker):
    body = {"id": "x", "model": "m", "choices": [], "prompt_filter_results": [{"content_filter_results": {"violence": {"filtered": True}}}]}
    client, _ = _client(mocker, return_value=body)
    assert client.chat_completion({"messages": []})["content_filter"] is True


""" ------------------------- the normalised result ------------------------- """


def test_usage_includes_cached_tokens_and_the_canonical_fields(mocker):
    client, _ = _client(mocker, return_value=_success_body(cached_tokens=7), model_tier="large")
    result = client.chat_completion({"messages": []})
    assert result["usage"] == {"prompt_tokens": 20, "completion_tokens": 4, "total_tokens": 24, "cached_tokens": 7}
    assert result["id"] == "chatcmpl-1" and result["created"] == 1700000000 and result["content_filter"] is False
    assert result["content_filter_detail"] is None and result["finish_reason"] == "stop" and result["model_tier"] == "large"
    assert _first_message(result) == {"role": "assistant", "content": "hi there", "tool_calls": None}
    assert result["choices"][0]["index"] == 0


def test_usage_without_cached_tokens_or_a_total(mocker):
    body = _success_body(cached_tokens=None)
    del body["usage"]["total_tokens"]
    client, _ = _client(mocker, return_value=body)
    assert client.chat_completion({"messages": []})["usage"] == {"prompt_tokens": 20, "completion_tokens": 4, "total_tokens": 24, "cached_tokens": None}
    body["usage"] = {"prompt_tokens": 3, "completion_tokens": 1, "cached_tokens": 2}
    assert client.chat_completion({"messages": []})["usage"]["cached_tokens"] == 2
    body["usage"] = {}
    assert client.chat_completion({"messages": []})["usage"]["prompt_tokens"] is None


def test_content_given_as_parts_becomes_text(mocker):
    client, _ = _client(mocker, return_value=_success_body(content=[{"type": "text", "text": "a"}, {"type": "text", "text": "b"}]))
    assert _first_message(client.chat_completion({"messages": []}))["content"] == "ab"


""" ------------------------- the reported model ------------------------- """


def test_the_reported_model_is_the_label_then_the_responses_own_model_then_the_request_model(mocker):
    client, _ = _client(mocker, return_value=_success_body(model="gateway-alias-x"), model_label="Qwen3.8-Flash-Next")
    assert client.chat_completion({"messages": []})["model"] == "Qwen3.8-Flash-Next"
    client, _ = _client(mocker, return_value=_success_body(model="gateway-alias-x"))
    assert client.chat_completion({"messages": []})["model"] == "gateway-alias-x"
    body = _success_body()
    del body["model"]
    client, _ = _client(mocker, return_value=body)
    assert client.chat_completion({"messages": []})["model"] == "qwen3-next"


def test_the_label_is_sent_nowhere_and_the_alias_is_still_the_request_model(mocker):
    client, mock_http = _client(mocker, return_value=_success_body(), model_label="Qwen3.8-Flash-Next")
    client.chat_completion({"messages": []})
    body = mock_http.call_args.kwargs["json_data"]
    assert body["model"] == "qwen3-next" and "Qwen3.8-Flash-Next" not in json.dumps(body)


def test_a_routed_call_does_not_get_the_configured_models_label(mocker):
    client, _ = _client(mocker, return_value=_success_body(model="other-alias"), model_label="Qwen3.8-Flash-Next")
    assert client.chat_completion({"messages": []}, model="other-alias")["model"] == "other-alias"


def test_a_content_filter_result_reports_the_label_too(mocker):
    client, _ = _client(mocker, side_effect=_http_error(400, {"error": {"code": "content_filter", "message": "m"}}), model_label="Public-Name")
    assert client.chat_completion({"messages": []})["model"] == "Public-Name"


""" ------------------------- test-module ------------------------- """


def test_test_module_sends_a_tiny_completion(mocker):
    client, mock_http = _client(mocker, return_value=_success_body())
    assert run_test_module_command(client) == "ok"
    body = mock_http.call_args.kwargs["json_data"]
    assert body["max_tokens"] == go.TEST_MODULE_MAX_TOKENS and body["messages"][0]["role"] == "user"


def test_test_module_accepts_a_thinking_model_that_ran_out_of_tokens(mocker):
    client, _ = _client(mocker, return_value=_success_body(content="", finish_reason="length"))
    assert run_test_module_command(client) == "ok"


def test_test_module_fails_on_a_content_filter_and_on_a_reply_without_choices(mocker):
    client, _ = _client(mocker, side_effect=_http_error(400, {"error": {"code": "content_filter", "message": "m"}}))
    with pytest.raises(DemistoException, match="content filter"):
        run_test_module_command(client)
    client, _ = _client(mocker, return_value={"id": "x", "choices": []})
    with pytest.raises(DemistoException, match="no choices"):
        run_test_module_command(client)


def test_test_module_surfaces_a_provider_error(mocker, sleeps):
    client, _ = _client(mocker, side_effect=_http_error(401))
    with pytest.raises(DemistoException, match="401"):
        run_test_module_command(client)


""" ------------------------- the command ------------------------- """


def test_resolve_messages_rules():
    assert go._resolve_messages({"user_message": "hi"}) == [{"role": "user", "content": "hi"}]
    assert go._resolve_messages({"system_message": "s", "user_message": "u"})[0] == {"role": "system", "content": "s"}
    assert go._resolve_messages({"messages": '[{"role":"user","content":"x"}]'}) == [{"role": "user", "content": "x"}]
    with pytest.raises(DemistoException, match="not both"):
        go._resolve_messages({"messages": "[]", "user_message": "u"})
    with pytest.raises(DemistoException, match="Provide"):
        go._resolve_messages({})


def test_the_command_returns_the_completion_context(mocker):
    client, mock_http = _client(mocker, return_value=_success_body())
    tools = [{"type": "function", "function": {"name": "t", "parameters": {"type": "object"}}}]
    results = guardian_llm_chat_command(client, {"user_message": "hi", "tools": json.dumps(tools), "tool_choice": '{"type":"function","function":{"name":"t"}}',
                                                 "temperature": "0.1", "parallel_tool_calls": "false", "timeout": "30"})
    assert results.outputs_prefix == "Guardian.LLM.Completion" and results.outputs["usage"]["cached_tokens"] == 5
    body = mock_http.call_args.kwargs["json_data"]
    assert body["tools"] == tools and body["tool_choice"]["function"]["name"] == "t" and body["parallel_tool_calls"] is False
    assert mock_http.call_args.kwargs["timeout"] == 30


@pytest.mark.parametrize("args", [{"user_message": "hi", "timeout": "0"}, {"user_message": "hi", "timeout": "x"}, {"user_message": "hi", "tools": "{}"},
                                  {"user_message": "hi", "temperature": "hot"}, {"user_message": "hi", "tool_choice": "{bad"}])
def test_the_command_rejects_bad_arguments(mocker, args):
    client, _ = _client(mocker, return_value=_success_body())
    with pytest.raises(DemistoException):
        guardian_llm_chat_command(client, args)


def test_the_command_reports_a_content_filter_block(mocker):
    client, _ = _client(mocker, side_effect=_http_error(400, {"error": {"code": "content_filter", "message": "m"}}))
    results = guardian_llm_chat_command(client, {"user_message": "hi"})
    assert "BLOCKED" in results.readable_output and results.outputs["content_filter"] is True


def test_main_reports_a_model_error_with_its_prefix_first(monkeypatch):
    errors = []
    monkeypatch.setattr(go, "return_error", errors.append)
    monkeypatch.setattr(go.demisto, "params", lambda: {"url": BASE, "model": "m", "api_key": KEY})
    monkeypatch.setattr(go.demisto, "args", lambda: {"user_message": "hi", "model": "nope"})
    monkeypatch.setattr(go.demisto, "command", lambda: "guardian-llm-chat")
    monkeypatch.setattr(go.Client, "chat_completion", lambda self, *a, **k: (_ for _ in ()).throw(
        DemistoException("MODEL_NOT_AVAILABLE: model 'nope' is not served by this server.")))
    go.main()
    assert errors and errors[0].startswith("MODEL_NOT_AVAILABLE:")


def test_main_runs_each_command(monkeypatch):
    results = []
    monkeypatch.setattr(go, "return_results", results.append)
    monkeypatch.setattr(go.demisto, "params", lambda: {"url": BASE, "model": "m", "api_key": KEY})
    monkeypatch.setattr(go.demisto, "args", lambda: {})
    monkeypatch.setattr(go, "test_module", lambda client: "ok")
    monkeypatch.setattr(go, "guardian_openai_list_models_command", lambda client, args: "models")
    for command in ("test-module", "guardian-openai-list-models"):
        monkeypatch.setattr(go.demisto, "command", lambda command=command: command)
        go.main()
    assert results == ["ok", "models"]


def test_main_refuses_an_unknown_command(monkeypatch):
    errors = []
    monkeypatch.setattr(go, "return_error", errors.append)
    monkeypatch.setattr(go.demisto, "params", lambda: {"url": BASE, "model": "m", "api_key": KEY})
    monkeypatch.setattr(go.demisto, "args", lambda: {})
    monkeypatch.setattr(go.demisto, "command", lambda: "nope")
    go.main()
    assert errors and "not implemented" in errors[0]


""" ------------------------- list models ------------------------- """


def test_list_models_reads_the_models_route(mocker):
    payload = {"object": "list", "data": [{"id": "qwen3-next", "owned_by": "vllm", "max_model_len": 262144}, {"id": "other"}]}
    client, mock_http = _client(mocker, return_value=payload)
    results = guardian_openai_list_models_command(client, {})
    assert mock_http.call_args.kwargs["full_url"] == f"{BASE}/models" and mock_http.call_args.kwargs["method"] == "GET"
    assert [r["id"] for r in results.outputs] == ["qwen3-next", "other"] and results.outputs[0]["context_length"] == 262144
    assert results.outputs_prefix == "GuardianOpenAI.Model" and "qwen3-next" in results.readable_output


@pytest.mark.parametrize("payload", [[{"id": "a"}, "b"], {"models": [{"name": "a"}, {"model": "b"}]}])
def test_list_models_accepts_the_other_shapes(mocker, payload):
    client, _ = _client(mocker, return_value=payload)
    assert [r["id"] for r in guardian_openai_list_models_command(client, {}).outputs] == ["a", "b"]


@pytest.mark.parametrize("status", [404, 405, 501])
def test_list_models_says_plainly_when_there_is_no_models_route(mocker, status):
    client, _ = _client(mocker, side_effect=_http_error(status, None, message="Not Found"))
    results = guardian_openai_list_models_command(client, {})
    assert results.outputs is None and "no models route" in results.readable_output and f"HTTP {status}" in results.readable_output
    assert f"{BASE}/models" in results.readable_output


def test_list_models_with_an_empty_answer(mocker):
    client, _ = _client(mocker, return_value={"data": []})
    assert "lists no models" in guardian_openai_list_models_command(client, {}).readable_output


def test_list_models_errors_are_clean_and_keep_the_key_out(mocker):
    client, _ = _client(mocker, side_effect=_http_error(401, None, message=f"bad key {KEY}"))
    with pytest.raises(DemistoException) as err:
        guardian_openai_list_models_command(client, {})
    assert "401" in str(err.value) and KEY not in str(err.value)


""" ------------------------- build_adapter ------------------------- """


def test_build_adapter_reads_every_parameter():
    adapter = build_adapter({
        "url": f"{BASE}/", "model": " qwen3-next ", "auth_type": "header", "auth_header": "x-api-key", "api_key": KEY, "model_label": " Public-Name ",
        "model_tier": "LARGE", "model_family": "standard", "reasoning_effort": "medium", "omit_params": "response_format, parallel_tool_calls",
        "max_output_tokens": "32768", "tool_result_format": "text", "extra_body": '{"top_k": 5}'})
    assert adapter.url == CHAT and adapter.model == "qwen3-next" and adapter.auth_header == "x-api-key" and adapter.model_label == "Public-Name"
    assert adapter.model_tier == "large" and adapter.reasoning_effort == "medium" and adapter.omit_params == {"response_format", "parallel_tool_calls"}
    assert adapter.max_output_tokens == 32768 and adapter.tool_result_format == "text" and adapter.extra_body == {"top_k": 5}


def test_build_adapter_defaults():
    adapter = build_adapter({"url": BASE, "model": "m", "api_key": KEY})
    assert adapter.auth_type == "bearer" and adapter.model_tier == "auto" and adapter.reasoning_effort is None and adapter.model_label == ""
    assert adapter.tool_result_format == "native" and adapter.extra_body == {} and adapter.max_output_tokens is None
    assert adapter.send_cache_key is False
    assert build_adapter({"url": BASE, "model": "m", "api_key": KEY, "prompt_cache_key": "true"}).send_cache_key is True


@pytest.mark.parametrize("params, text", [({"url": BASE, "api_key": KEY}, "Model"), ({"model": "m", "api_key": KEY}, "Base URL"),
                                          ({"url": BASE, "model": "m", "api_key": KEY, "max_output_tokens": "lots"}, "whole number"),
                                          ({"url": BASE, "model": "m", "api_key": KEY, "max_output_tokens": "0"}, "positive")])
def test_build_adapter_rejects_bad_parameters(params, text):
    with pytest.raises(DemistoException, match=text):
        build_adapter(params)


""" ------------------------- the integration file ------------------------- """


def _doc():
    return yaml.safe_load((pathlib.Path(__file__).parent / "GuardianOpenAI.yml").read_text())


def test_the_yml_declares_the_contract_command_and_the_list_models_command():
    commands = {c["name"]: c for c in _doc()["script"]["commands"]}
    assert set(commands) == {"guardian-llm-chat", "guardian-openai-list-models"}
    args = {a["name"]: a for a in commands["guardian-llm-chat"]["arguments"]}
    assert set(args) >= {"messages", "system_message", "user_message", "tools", "tool_choice", "response_format", "temperature",
                         "reasoning_effort", "parallel_tool_calls", "timeout", "model", "cache_key"}
    assert args["model"]["required"] is False and "MODEL_NOT_AVAILABLE:" in args["model"]["description"]
    paths = {o["contextPath"] for o in commands["guardian-llm-chat"]["outputs"]}
    assert {"Guardian.LLM.Completion.usage.cached_tokens", "Guardian.LLM.Completion.content_filter", "Guardian.LLM.Completion.model"} <= paths


def test_the_yml_parameters_match_what_the_code_and_the_scripts_read():
    params = {p["name"]: p for p in _doc()["configuration"]}
    # the scripts read `model`, `model_tier` and `request_timeout` off the enabled instance, and `model_label` for the catalogue lookup
    assert {"url", "auth_type", "auth_header", "api_key", "model", "model_label", "model_tier", "model_family", "reasoning_effort", "omit_params",
            "max_output_tokens", "tool_result_format", "extra_body", "prompt_cache_key", "request_timeout", "insecure", "proxy"} == set(params)
    assert params["prompt_cache_key"]["type"] == 8 and params["prompt_cache_key"]["defaultvalue"] == "false"
    assert params["auth_type"]["defaultvalue"] == "bearer" and params["auth_type"]["options"] == ["bearer", "header", "none"]
    assert params["api_key"]["type"] == 4 and params["url"]["required"] and params["model"]["required"]
    assert params["model_tier"]["options"] == ["auto", "small", "medium", "large"] and params["model_tier"]["defaultvalue"] == "auto"
    assert params["tool_result_format"]["options"] == ["native", "text"] and params["tool_result_format"]["defaultvalue"] == "native"
    assert params["reasoning_effort"]["options"][1:] == list(go.REASONING_EFFORT_CHOICES) and params["reasoning_effort"]["options"][0] == go.REASONING_EFFORT_NOT_SENT
    assert params["request_timeout"]["defaultvalue"] == "200"
    assert "model_choice" not in params and "api_version" not in params and not [n for n in params if n.startswith("entra")]


def test_the_yml_runs_in_the_image_most_guardian_scripts_use():
    doc = _doc()
    assert doc["script"]["dockerimage"] == "demisto/python3:3.11.10.116949"
    assert doc["commonfields"]["id"] == "GuardianOpenAI" and doc["name"] == "GuardianOpenAI" and doc["display"] == "Guardian OpenAI-Compatible"
    assert doc["marketplaces"] == ["marketplacev2"]


""" ------------------------- XSIAM: b64 command arguments ------------------------- """


def test_b64_arguments_are_decoded(mocker):
    import base64

    def enc(value):
        return "b64:" + base64.b64encode(json.dumps(value).encode()).decode()

    client, mock_http = _client(mocker, return_value=_success_body())
    tools = [{"type": "function", "function": {"name": "t", "parameters": {"type": "object"}}}]
    messages = [{"role": "user", "content": 'a "quoted" \\ back\\slash\nline'}]
    guardian_llm_chat_command(
        client, {"messages": enc(messages), "tools": enc(tools), "response_format": enc({"type": "json_object"})}
    )
    body = mock_http.call_args.kwargs["json_data"]
    assert body["messages"] == messages and body["tools"] == tools
    assert body["response_format"] == {"type": "json_object"}


def test_invalid_b64_argument_is_a_clear_error(mocker):
    client, _ = _client(mocker, return_value=_success_body())
    with pytest.raises(DemistoException, match="b64"):
        guardian_llm_chat_command(client, {"messages": "b64:!!!not-base64!!!"})
