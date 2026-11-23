# Guardian GLM

GLM provider integration for the Guardian model plane. One of the interchangeable Guardian provider integrations (alongside
**Guardian Foundry**, **Guardian OpenAI-Compatible**, **Guardian Vertex** and **Guardian Cohere**); it implements the shared
`guardian-llm-chat` command against the GLM API of Z.ai (international) or BigModel (mainland China) and returns the
canonical `Guardian.LLM.Completion` context, so the rest of the Guardian pack is unaffected by the model choice.

> Enable **exactly one** Guardian provider integration at a time: they all provide `guardian-llm-chat`.
> See [`docs/GUARDIAN_LLM_CHAT_CONTRACT.md`](../../../../docs/GUARDIAN_LLM_CHAT_CONTRACT.md).

## Wire protocol

`POST <Base URL>/chat/completions` with `stream: false`, the `Model` in the body's `model` field and
`Authorization: Bearer <API key>` ([GLM chat completion API](https://docs.z.ai/api-reference/llm/chat-completion)).
`GET <Base URL>/models` is used only by `!guardian-glm-list-models`.

## Configuration

| Parameter | Required | Notes |
|---|---|---|
| Base URL | yes | `https://api.z.ai/api/paas/v4` (default, international) or `https://open.bigmodel.cn/api/paas/v4` (mainland China). `/chat/completions` is appended. |
| API key | yes | A standard GLM API key of that platform. Stored encrypted. A Coding Plan key is limited by Z.ai to its supported coding tools. |
| Model | yes | Default `glm-5.3`. Cheaper siblings: `glm-5.3-flashx`, `glm-5.3-flash`. |
| Model size | yes | `auto` (default), `small`, `medium` or `large`. Informational; see the field help. |
| Reasoning effort | no | `Not sent` (default; the server uses `max`), `low`, `high` or `max`. |
| Thinking | no | `Not sent` (default), `enabled` or `disabled`, sent as `thinking.type`. GLM-5.3 refuses `disabled`. |
| Max output tokens | no | `max_tokens`, at most 131072. The thinking counts against it. |
| Extra request body | no | A JSON object merged into every request; it cannot set `messages`, `tools`, `tool_choice`, `model` or `stream`. |
| Request timeout (seconds) | no | The whole call, retries included. Default `200`, at most `600`. A timeout is not retried. |
| Trust any certificate (not secure) | no | Only for a proxy with an internal certificate authority. |
| Use system proxy settings | no | Standard proxy handling. |

## GLM differences handled here

| GLM API | What the integration does |
|---|---|
| `tool_choice` accepts only `auto` | `none` is sent without tool definitions; `required` and a named tool are sent as `auto` |
| no `parallel_tool_calls` | not sent; several tool calls in one reply are returned as they come |
| `reasoning_effort` `low` / `high` / `max` (GLM-5.3) | the contract's `low`, `medium`, `high` are sent as `low`, `high`, `max`; the instance value applies when a call names none |
| thinking in `message.reasoning_content` | never read into `content`; visible `<think>` text is removed too |
| `temperature` 0 to 1, `max_tokens` at most 131072, at most 128 tools | values are clamped; extra tools are dropped with a debug line |
| `response_format` `text` / `json_object` | a `json_schema` request is sent as `json_object` |
| `tool_calls[].function.arguments` may be an object | always returned as a JSON string, every call with an id |
| finish reasons `sensitive`, `model_context_window_exceeded`, `network_error` | `content_filter` (with `content_filter: true`), `length`, and an error (the reply is incomplete) |
| error codes in `error.code` | 1301 is a content-filter result; 1211 on a routed call is `MODEL_NOT_AVAILABLE:`; 1113 and 1308-1321 (balance and plan limits) are not retried; 1302, 1305, 1234 and HTTP 500/502/503 are retried with backoff (`Retry-After` honoured); a timeout and HTTP 504 are never retried |

The API key never appears in an error or a log line.

## Commands

### guardian-llm-chat

Identical to the other Guardian provider integrations; see `docs/GUARDIAN_LLM_CHAT_CONTRACT.md`. The optional `model` argument sends one
call to another GLM model id; an id the API does not know gives an error that starts with `MODEL_NOT_AVAILABLE:`.

### guardian-glm-list-models

`GET <Base URL>/models`, as a table of model ids the key may use. The free Flash models answer chat calls but may be missing from the list.

## Status

The unit tests mock the HTTP layer. Verify a new instance with **Test**, `!guardian-glm-list-models` and a short
`!guardian-llm-chat user_message="hi"` before enabling it.
