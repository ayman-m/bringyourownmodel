# Guardian OpenAI-Compatible

OpenAI-compatible provider integration for the Guardian model plane. One of the interchangeable Guardian provider
integrations (alongside **Guardian Foundry**, **Guardian Vertex** and **Guardian Cohere**); it implements the shared
`guardian-llm-chat` command against any server that serves the OpenAI Chat Completions API and returns the canonical
`Guardian.LLM.Completion` context, so the rest of the Guardian pack is unaffected by the model choice.

> Enable **exactly one** Guardian provider integration at a time: they all provide `guardian-llm-chat`.
> See [`docs/GUARDIAN_LLM_CHAT_CONTRACT.md`](../../../../docs/GUARDIAN_LLM_CHAT_CONTRACT.md).

## Wire protocol

`POST <Base URL>/chat/completions` with `stream: false`, the `Model` in the body's `model` field and, by default,
`Authorization: Bearer <API key>`. It works with LiteLLM, vLLM, SGLang, Ollama, OpenAI itself and most gateways in front
of them. `GET <Base URL>/models` is used only by `!guardian-openai-list-models`.

## Configuration

| Parameter | Required | Notes |
|---|---|---|
| Base URL | yes | For example `https://llm.example.internal/v1`. `/chat/completions` is appended; a URL that already ends with it is used as given. Include `/v1` only when the server needs it. |
| Authentication | yes | `bearer` (default, `Authorization: Bearer <key>`), `header` (the bare key in the header named below) or `none`. |
| Header name | no | The header for the `header` type; default `api-key`. |
| API key | for bearer and header | Stored encrypted. |
| Model | yes | The name sent in every request, as the server expects it (on a gateway usually an alias). |
| Catalogue model name | no | The public model the alias serves. Used for the catalogue lookup and reported as `Guardian.LLM.Completion.model`. The alias is still what is sent. |
| Model size | yes | `auto` (default), `small`, `medium` or `large`. Informational; see the field help. |
| Model family | no | `auto` (default), `standard` or `reasoning` (OpenAI-style: `max_completion_tokens`, default temperature only). |
| Reasoning effort | no | `Not sent` (default), `low`, `medium`, `high` or `xhigh`, sent as the top-level `reasoning_effort`. |
| Parameters to omit | no | Request parameters the server rejects, comma-separated. |
| Max output tokens | no | `max_tokens` (or `max_completion_tokens` for the reasoning family). Give a thinking model a generous cap. |
| Tool results | no | `native` (default) or `text`, for a gateway that never answers the turn after a `role: tool` message. |
| Extra request body | no | A JSON object merged into every request; it cannot set `messages`, `tools`, `model` or `stream`. |
| Prompt cache key | no | Off by default. When ticked, every call of a Guardian session sends the session id as `prompt_cache_key`, which the OpenAI API uses to route one session's turns to the same prompt cache. Tick it only for a server that accepts the field. |
| Request timeout (seconds) | no | The whole call, retries included. Default `200`, at most `600`. A timeout is not retried. |
| Trust any certificate (not secure) | no | Tick it for a server whose certificate comes from an internal authority. Applies to Test, chat calls and `!guardian-openai-list-models`; no restart. |
| Use system proxy settings | no | Standard proxy handling. |

## What it does for open-weight models

- Removes `<think>...</think>` from `content` (also a closing tag with no opening one, and a thinking block that was never closed).
  `reasoning_content` and `reasoning` are ignored.
- When the server returns no `tool_calls`, recovers Hermes `<tool_call>{"name": ..., "arguments": {...}}</tool_call>` blocks (one or several)
  and the gpt-oss "harmony" format from the text. The recovered calls get ids, JSON-string arguments and the `tool_calls` finish reason.
- Retries HTTP 429, 500, 502 and 503 with backoff (the server's `Retry-After` is honoured). It never retries a timeout or an HTTP 504, and
  a call with the contract's `timeout` argument is one attempt.
- Returns a prompt rejected by a content filter as a structured result (`content_filter: true`), not an error.
- Never puts the API key in an error or a log line.

## Commands

### guardian-llm-chat

Identical to the other Guardian provider integrations; see `docs/GUARDIAN_LLM_CHAT_CONTRACT.md`. The optional `model` argument sends one
call to another model name on the same server; a name the server does not have gives an error that starts with `MODEL_NOT_AVAILABLE:`.

### guardian-openai-list-models

`GET <Base URL>/models`, as a table of model ids. A server without that route is reported plainly, not as a failure.

## Status

The unit tests mock the HTTP layer. Verify a new server with **Test**, `!guardian-openai-list-models` and a short
`!guardian-llm-chat user_message="hi"` before enabling it.
