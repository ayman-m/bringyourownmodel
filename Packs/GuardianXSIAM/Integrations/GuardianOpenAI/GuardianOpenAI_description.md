## Guardian OpenAI-Compatible Help

Guardian OpenAI-Compatible is a **model-plane provider** for the Guardian agent. It talks to any server or gateway that
serves the OpenAI Chat Completions API (`POST <Base URL>/chat/completions`): LiteLLM, vLLM, SGLang, Ollama, OpenAI itself
and most on-premises gateways. Like every Guardian provider it implements the single `guardian-llm-chat` command and
returns the canonical `Guardian.LLM.Completion` shape, so the rest of the Guardian pack does not change when you switch
to it. Enable **exactly one** Guardian provider integration at a time.

### Get the values you need from the gateway owner

1. **Base URL**: for example `https://llm.example.internal/v1`. The integration adds `/chat/completions`. Include `/v1` only if the
   server needs it (OpenAI, vLLM and Ollama use it; LiteLLM serves both).
2. **API key**, and how it is sent. Standard OpenAI is `Authorization: Bearer <key>` (Authentication `bearer`, the default).
   Some gateways want the bare key in a header such as `api-key` or `x-api-key` (`header`). A server without a key is `none`.
3. **Model**: the name the server expects in every request. On a gateway it is usually an alias, not the public model name.
   Run `!guardian-openai-list-models` to see what the server offers.
4. Whether **tool calling is enabled** on the server. Guardian needs it (see `docs/MODEL_SETUP.md` for a curl check).

### Instance settings

- **Catalogue model name**: the public name of the model the alias serves. Guardian finds the model's size and documented limits
  in its model catalogue by name, so set it when the alias is not a name the catalogue knows.
- **Model size**: leave on `auto` for a model in the catalogue; otherwise set the size and `guardian_settings.model_tier` to match.
- **Reasoning effort**: leave on `Not sent` unless the model needs it. A thinking model that is too slow usually answers faster on `medium`.
- **Extra request body**: a JSON object merged into every request. `{"chat_template_kwargs": {"enable_thinking": false}}` turns thinking off on vLLM and SGLang.
- **Max output tokens**: a thinking model spends output tokens before the answer, so give it a generous cap.
- **Tool results**: `native` first; `text` when the turn after a tool call never gets an answer.
- **Request timeout**: the whole call, retries included (default 200, at most 600). Lower the reasoning effort for a slow model: a reasoning turn has ten minutes (600 seconds) under either driver.
- **Trust any certificate (not secure)**: tick it when the server's certificate comes from an internal certificate authority. It applies to Test, the chat calls and `!guardian-openai-list-models`, and needs no restart.

Click **Test** to run a 1-token completion. A 401 means the key or the authentication type is wrong, a 403 means no access, a 404 means the Base URL or
model name is wrong. After switching models, run `!guardian-probe-model`.
