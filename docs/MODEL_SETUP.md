# Setting up the model provider

Guardian needs **one** model provider. It supports five: **Microsoft Foundry** (Azure), **Google Vertex AI** (Gemini), **any OpenAI-compatible server or gateway** (LiteLLM, vLLM, SGLang, Ollama, OpenAI; usually an open-weight model on your own network), **the GLM API** (Z.ai or BigModel) and **Cohere North** (a private, usually on-premises, deployment).
The steps are the same on Cortex XSOAR 6 and Cortex platform except where this page says otherwise (the main difference is where the integration runs: see "Where the integration runs").

| | Microsoft Foundry | Google Vertex AI | OpenAI-compatible gateway | GLM API | Cohere North |
|---|---|---|---|---|---|
| Integration | Guardian Foundry | Guardian Vertex (`provider = vertex`) | Guardian OpenAI-Compatible | Guardian GLM | Guardian Cohere |
| Where the model is | Azure, in your Foundry resource | Google Cloud | Your own network (or OpenAI) | Z.ai (international) or BigModel (mainland China) | Your own network |
| Sign-in | Resource key, **or** Microsoft Entra ID | Service-account JSON key | API key as a bearer token (default), a key in a named header, or none | Standard GLM API key as a bearer token | Bearer token |
| Needs an engine? | No (cloud endpoint) | No (cloud endpoint) | **Cortex platform: yes, for a private gateway. XSOAR 6: only if the server cannot reach it** | No (cloud endpoint) | **Cortex platform: yes. XSOAR 6: only if the server cannot reach North** |
| Tested | Live, with a resource key, on both platforms | Used for the benchmark on XSOAR 6 | Unit-tested against mocked OpenAI-style answers; the first run against your gateway is the live test (see "Check it") | Live against the Z.ai API with `glm-5.3`, off-platform (plain chat, tool calls, a 71 KB tool result, effort levels, JSON mode) | Against a middleware that reproduces North's wire contract, with a real open-weights model; not yet against a production North |

**Rules that apply to all five**
- Enable **exactly one** Guardian provider instance and disable the others. `!guardian-model` shows the one that is live.
- Add the instance at **Settings > Integrations** (XSOAR 6) or **Settings > Configurations > Integrations** (Cortex platform): search the integration name, **Add instance**, fill the fields below, press **Test**.
- The **Test** button proves the endpoint, the credentials and the model name. It does not prove your quota or the model's quality: run `!guardian-llm-chat user_message="Reply with the single word OK"` too.
- Never write keys or secrets into a file you share.

---

## Where the integration runs, and engines

The four integrations are Python integrations, so they run in Docker, either on the server (XSOAR 6) / tenant (Cortex platform) or on an **engine**. You choose with the instance's **Run on** field.

| Situation | What to do |
|---|---|
| Foundry or Vertex (public cloud endpoints), XSOAR 6 or Cortex platform | **No engine.** The server or tenant needs outbound HTTPS to the cloud endpoint. |
| OpenAI-compatible gateway on a private network, **XSOAR 6** | If the XSOAR server can reach the gateway, **no engine**. If a firewall or proxy blocks it, use an engine on a host that can, and set **Run on** to it. |
| OpenAI-compatible gateway on a private network, **Cortex platform** | **An engine is required**, as for North. A cloud tenant cannot reach your private network. |
| Cohere North on a private network, **XSOAR 6** | If the XSOAR server can reach the North URL, **no engine**. If a firewall or proxy blocks it, put an engine on a host that can, and set **Run on** to it. |
| Cohere North on a private network, **Cortex platform** | **An engine is required.** A cloud tenant cannot reach your private network; run the instance on an engine inside it. (A Broker VM is not an integration runner; use an engine.) |

**Create an engine on XSOAR 6** (Cortex XSOAR 6 administrator guide, "Install a Cortex XSOAR engine")
1. Set the server's external address first: **Settings > About > Troubleshooting > Server Configuration** (the base URL).
2. **Settings > Integrations > Engines > Create New Engine**. Enter a name, pick the installer type (Shell on Linux is recommended; RPM/DEB and Zip also exist), and create it.
3. Run the installer on the host. Docker is required, and the shell installer installs it.
4. Network: the engine always connects **out** to the server's address and port (default TCP 443). It needs no inbound port unless you changed its own port. It must also reach the target (the North URL).
5. In the instance dialog set **Run on** to the engine.

**Create an engine on Cortex platform** (Cortex XSIAM administrator guide, "Install an engine" and "Engine requirements")
1. **Settings > Configurations > Data Broker > Engines > Create New Engine**. Choose the installer (Shell, DEB, RPM, Zip, or a `d1.conf` configuration file) and install it on the host.
2. Host: a supported Linux (Ubuntu 18.04 to 24.04, RHEL 8 to 10, Oracle Linux, Amazon Linux 2 or 2023, Rocky 9.5 or 9.6), x86_64, about 8 CPU / 16 GB / 100 GB for a development engine (16 CPU / 32 GB
   for production), Docker or Podman, the cron package and IPv4 forwarding. Natively running Python integrations on an engine is not supported: Docker (or Podman) is required.
3. Network is outbound only: the engine opens a WebSocket to your tenant's API host (`wss://api-<tenant>.../xsoar/d1ws`) on 443, and must reach the Docker registries on 443 to pull integration images
   (`registry-1.docker.io`, `auth.docker.io`, `production.cloudflare.docker.com`, `docker.io`, `registry.docker.io`, `registry.fedoraproject.org`, `registry.access.redhat.com`). If your tenant restricts
   **Approved IP Ranges**, the engine must go out through one of them.
4. Confirm the engine shows as connected on the Engines page, then set the instance's **Run on** to it.

---

## Microsoft Foundry (Guardian Foundry)

### 1. In Azure
1. Create a Foundry resource (kind `AIServices`): Azure portal, create link `portal.azure.com/#create/Microsoft.CognitiveServicesAIFoundry`. Note the resource name.
2. In the Foundry portal: **Discover > Models**, choose a chat model, **Deploy**. The **deployment name** defaults to the model name and can be edited; it is the value Guardian sends as `model`.
   Reasoning models (for example `gpt-5-mini`, `o4-mini`) and non-reasoning models (for example `gpt-4o`) both work.
3. **Set the quota.** Each deployment has a tokens-per-minute (TPM) limit assigned when you create it (Manage > Quota > Token per minute, pencil icon, to change it). A Guardian turn is tens of thousands of
   tokens, so a small quota answers **HTTP 429**. In our tests `gpt-4o` at 10K TPM failed on a normal request and `gpt-5-mini` at 200K TPM worked. The estimate includes `max_tokens`.
4. **Get the endpoint.** Azure portal, your resource: **Overview** shows the Endpoint, and **Resource Management > Keys and Endpoint** lists it with the keys. Use the **resource endpoint**
   (`https://<resource>.services.ai.azure.com` or `https://<resource>.openai.azure.com`). Do **not** use the project endpoint (`.../api/projects/<name>`): that one is for the Foundry SDK and agents.
   Guardian calls `<endpoint>/openai/v1/chat/completions`, which needs no `api-version`.
5. **Choose how to sign in** (the customer's choice):
   - **Resource key:** copy **Key 1** from Keys and Endpoint.
   - **Microsoft Entra ID:**
     1. **Microsoft Entra ID > App registrations > New registration**; record the *Application (client) ID* and the *Directory (tenant) ID*. The registration also creates the app's service
        principal, listed under **Enterprise applications** with the same name; the role in step 3 is given to it. An existing app registration works the same way.
     2. Give the app **one** credential:
        - **Client secret** (`entra-client-credentials`): the app > **Certificates & secrets > Client secrets > New client secret**; copy the secret **Value** at once (it is not shown again; maximum lifetime 24 months).
        - **Certificate** (`entra-client-certificate`; no shared secret leaves Azure): the key must be **RSA** (Guardian signs with RS256). Use a certificate from your own PKI, or create a self-signed one:
          ```bash
          openssl req -x509 -newkey rsa:2048 -sha256 -days 365 -nodes -keyout guardian-foundry.key -out guardian-foundry.crt -subj "/CN=guardian-foundry"
          cat guardian-foundry.key guardian-foundry.crt > guardian-foundry.pem
          ```
          Upload the **public** certificate (`guardian-foundry.crt`) at the app > **Certificates & secrets > Certificates > Upload certificate**, and check that the thumbprint shown there matches
          `openssl x509 -in guardian-foundry.crt -noout -fingerprint -sha1` (ignore the colons). The combined `guardian-foundry.pem` (private key and certificate) goes into the Cortex instance; keep it out of email and tickets.
     3. Your Foundry resource > **Access control (IAM) > Add > Add role assignment**: give the app's service principal **Cognitive Services OpenAI User** (documented for the v1 chat API with OpenAI models). If calls still
        answer 401 or 403, assign **Cognitive Services User** (documented for any Foundry model) or **Foundry User** instead. Microsoft's pages name these three roles in different places, so use the
        smallest that works for your model. Wait up to five minutes after a role assignment.
     4. Entra sign-in **requires a custom subdomain** on the resource. A resource created in the Foundry portal normally has one; if yours does not, add it before using Entra.

### 2. In Cortex
| Field | Value |
|---|---|
| Name | for example `GuardianFoundry` |
| Endpoint | the resource endpoint from step 4 |
| Deployment name | the deployment name from step 2. `!guardian-foundry-list-models` lists the deployments of the resource (a resource without that route says so; the names are then under Models + endpoints in the Foundry portal) |
| Authentication | **`api-key`** (recommended for a resource key; the key is sent in an `api-key` header), `bearer-key` (the same key sent as `Authorization: Bearer`; Microsoft's documentation does not say that every resource accepts it), **`entra-client-credentials`** (a service principal with a client secret), or **`entra-client-certificate`** (a service principal with a certificate) |
| API key | the resource key (`api-key` and `bearer-key` only) |
| Tenant ID, Client ID | the Entra values (both Entra types) |
| Client secret | `entra-client-credentials` only |
| Certificate and private key (PEM), passphrase, thumbprint | `entra-client-certificate` only. Paste the private key and the certificate as one PEM text, and upload the public certificate to the app registration. The passphrase is needed only for an encrypted key. The thumbprint is computed from the certificate, so enter it only when you paste the key alone. |
| Token scope | leave `https://ai.azure.com/.default` (the scope Microsoft documents); change it only if your resource rejects it |
| Model family | `auto` (reasoning models are detected from the name; set `reasoning` or `standard` to force it) |
| Parameters to omit | only if a deployment answers HTTP 400 to a parameter, for example `response_format,parallel_tool_calls` |
| Prompt cache key | off by default. Ticked, each call of a session sends the session id as `prompt_cache_key`, which Azure OpenAI uses to route one session's turns to the same prompt cache. Tick it only for a deployment of an Azure OpenAI model |
| Run on | no engine |

### 3. What must be true for it to work
- **Outbound HTTPS (443)** from the server or tenant to `<resource>.services.ai.azure.com` or `<resource>.openai.azure.com` and, for Entra, to `login.microsoftonline.com`.
- If the resource's **Network** setting is *Selected networks*, the egress IP of your server or tenant is in the allowed list; if it is *Disabled*, the resource is reachable only through a private endpoint.
- The deployment has enough TPM quota; the deployment name matches exactly.
- **Content filter:** Azure answers HTTP 400 (`content_filter`) to a prompt it blocks. Guardian retries the turn with a reworded request (`content_filter_retries`, default 2; 0 makes the block final) and then stops and asks a person.
- The Entra service principal has a role on the resource and a custom subdomain exists.

### 4. Check it
**Test** shows *Success*; then `!guardian-foundry-list-models` shows the deployment names (use them in the Model field and in `guardian_model_routing`; the one in use is marked), and `!guardian-llm-chat user_message="Reply with the single word OK"` returns `OK` with the model name and token counts.

| Symptom | Likely cause |
|---|---|
| HTTP 401 or 403 | Wrong key; or Entra: missing role assignment (wait five minutes), wrong tenant or client id, no custom subdomain |
| HTTP 404 | Wrong deployment name (run `!guardian-foundry-list-models`), or the project endpoint was used |
| HTTP 429 | Quota too low for the deployment (raise TPM), or temporary capacity throttling |
| HTTP 400 `content_filter` | The provider blocked the prompt (see above) |
| HTTP 400 on a parameter | Add it to **Parameters to omit** |
| Timeout | Network path or private-endpoint DNS; raise nothing until the path is fixed |

---

## Google Vertex AI (Guardian Vertex)

Google now brands Vertex AI as the *Gemini Enterprise Agent Platform*; the API host and the role below are unchanged.

### 1. In Google Cloud
1. **Enable the API** `aiplatform.googleapis.com` on the project (API Library, or `gcloud services enable aiplatform.googleapis.com`). Billing must be on. Enabling needs Owner or Service Usage Admin.
2. **Create a service account** (IAM & Admin > Service accounts > Create) and grant it **`roles/aiplatform.user`** (Vertex AI User) on the project; it includes the `aiplatform.endpoints.predict` permission that prompts need.
3. **Create a JSON key:** Service accounts > the account > **Keys** > **Add key** > **Create new key** > **JSON**. Creating keys needs Service Account Key Admin. If the console says "Service account key creation is
   disabled", an organization policy (`iam.disableServiceAccountKeyCreation`) blocks it and an administrator must exempt the project.
4. **Pick a model and region.** Use a Gemini model that is generally available to your project and region (or `global`). Google's documentation lists `gemini-3.8-flash` and `gemini-3.5-flash` as current
   generally available models. **`gemini-2.5-flash` is scheduled to retire on 20 October 2026**, so do not start a new setup on it. We have not yet run Guardian on the 3.x models: run **Test** and
   `!guardian-probe-model` after you choose one.

### 2. In Cortex
| Field | Value |
|---|---|
| Provider | **`vertex`** |
| Model / deployment name | the Gemini model id, for example `gemini-3.8-flash` |
| Project ID | your GCP project id |
| Region | for example `us-central1`, `europe-west4`, or `global` (uses `aiplatform.googleapis.com`; any other value uses `<region>-aiplatform.googleapis.com`) |
| Service Account JSON | the full contents of the JSON key. Stored encrypted. Guardian signs a short-lived token (scope `https://www.googleapis.com/auth/cloud-platform`) for each session |
| Auth style / API key | leave the default; not used by `vertex` |
| Run on | no engine |

(The same integration also has the `openai-compatible` and `azure` provider modes for other servers; this guide covers `vertex`.)

### 3. What must be true for it to work
- Outbound HTTPS (443) to `oauth2.googleapis.com` (token) and `aiplatform.googleapis.com` or `<region>-aiplatform.googleapis.com`.
- The Vertex AI API is enabled, billing is on, the service account has `roles/aiplatform.user`, and the model is available in the chosen region.
- The integration runs the `demisto/googleapi-python3` Docker image. On an engine (not needed for Vertex) the engine would have to pull it.

### 4. Check it
**Test** shows *Success*; then `!guardian-llm-chat user_message="Reply with the single word OK"`.

| Symptom | Likely cause |
|---|---|
| 403 `PERMISSION_DENIED` | Missing `roles/aiplatform.user`, or the API is not enabled on that project |
| 404 model not found | The model id is wrong, retired, or not offered in that region (try `global`) |
| `invalid_grant` / token error | Malformed JSON key, a deleted key, or the server clock is wrong |
| 429 | Vertex quota for that model and region |

---

## OpenAI-compatible server or gateway (Guardian OpenAI-Compatible)

Use this for any server that answers `POST <base>/chat/completions` in the OpenAI Chat Completions format: a LiteLLM or other gateway in front of your own models, vLLM, SGLang, Ollama, or OpenAI. The model is usually an open-weight one served on your own network, so the integration has to reach it from where it runs (see "Where the integration runs, and engines").

### 1. What to get from the gateway owner
| Item | Where it goes |
|---|---|
| The base URL, and whether it ends in `/v1` (for example `https://llm.example.internal/v1`, or `https://llm.example.internal` when the server has no `/v1`) | Base URL. The integration adds `/chat/completions` |
| An API key, and how it is sent. Standard OpenAI is `Authorization: Bearer <key>` | API key; Authentication `bearer` (default). A gateway that wants the bare key in a header such as `api-key` or `x-api-key` is `header` (name the header). A server with no key is `none` |
| The model name to put in the request. On a gateway it is an **alias**, which is often not the model's public name | Model |
| The public name of the model behind that alias (for example the name on its Hugging Face page) | Catalogue model name |
| Confirmation that **tool calling is enabled** on the server (for vLLM this needs the tool-call parser for the model; LiteLLM passes tools through) | nothing to enter: Guardian cannot work without it |
| The model's size, served context window, and whether it thinks | Model size, the probe, Max output tokens, Request timeout |

### 2. In Cortex
| Field | Value |
|---|---|
| Base URL | the base URL. Include `/v1` only if the server needs it. A URL that already ends with `/chat/completions` is used as given |
| Authentication | `bearer` (default), `header` or `none`. For `header`, fill in **Header name** (default `api-key`) |
| API key | the key. Stored encrypted |
| Model | the name the server expects. `!guardian-openai-list-models` lists what the server offers (a server with no models route says so; ask the owner) |
| **Catalogue model name** | the public model the alias serves, when the alias is not a name Guardian's model catalogue knows. Guardian then finds the model's size and documented limits by this name, shows it as the model that answered (`!guardian-model`, the cost ledger), and still sends the alias to the server. Leave empty when the Model field already holds a catalogue name |
| Model size | `auto` (default): the size comes from the catalogue. Choose `small`, `medium` or `large` only to document a model that is not in the catalogue, and set the same value in `guardian_settings.model_tier` |
| Model family | `auto`. Only OpenAI-style reasoning models (o-series, gpt-5) are "reasoning" (default temperature only, `max_completion_tokens`); every other name, including a gateway alias, is "standard", which is right for open-weight models |
| Reasoning effort | `Not sent` (default), `low`, `medium`, `high` or `xhigh`: sent as the top-level `reasoning_effort` field on every call. Qwen3.8 thinking models default to `xhigh`, which is slow: choose `medium` if calls time out |
| Parameters to omit | request parameters the server rejects with an HTTP 400 (the error text names them), for example `response_format,parallel_tool_calls` |
| Max output tokens | a cap per call. A thinking model spends output tokens on its thinking before the answer, so give it a generous cap (see the example below) |
| Tool results | `native` (default). `text` when the turn after a tool call never gets an answer: Guardian then sends the tool call as an assistant line and its result as a user message |
| Extra request body | a JSON object merged into every request. `{"chat_template_kwargs": {"enable_thinking": false}}` turns Qwen3 thinking off on vLLM and SGLang. It cannot set `messages`, `tools`, `model` or `stream`; a value that is not a JSON object is refused when you press **Test** |
| Prompt cache key | off by default. Ticked, each call of a session sends the session id as `prompt_cache_key`, which the OpenAI API uses to route one session's turns to the same prompt cache. Tick it only for a server that accepts the field |
| Request timeout | how long one call may take in all, retries and their waits included: 200 seconds by default, at most 600. A timeout is never retried. A reasoning turn has ten minutes (600 seconds) under either driver (the automation that runs it carries that limit explicitly; the platform's default would stop it after about three minutes), so lower **Reasoning effort** for a model that is only slow instead of raising this |
| Trust any certificate (not secure) | tick it when the server's certificate comes from an internal certificate authority; no restart is needed (see below) |
| **Run on** | **Cortex platform: the engine. XSOAR 6: no engine if the server can reach the URL, otherwise the engine** |

### 3. What must be true for it to work
- A **network path** from wherever the instance runs (the server, or the engine host) to the gateway, and DNS that resolves its name there.
- The server's certificate is trusted by the runtime, or **Trust any certificate (not secure)** is ticked. For a certificate from an internal authority, tick the box on the instance: it applies to **Test**, the chat calls and `!guardian-openai-list-models`, and nothing needs a restart. Teams whose policy requires full validation can instead append the authority's PEM to `/var/lib/demisto/python-ssl-certs.pem`, add the server configuration `python.docker.use_custom_certs` = `true` and restart (Cortex XSOAR 6 administrator guide, "Configure Python Docker Integrations to Trust Custom Certificates"); then leave the box unticked.
- **Tool calling works on the server.** Check it before anything else, with one tool definition (a `tool_calls` reply proves function calling):

```
curl -sS <base>/chat/completions -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" -d '{"model":"<model>","stream":false,"max_tokens":200,"messages":[{"role":"user","content":"What is the weather in Paris? Use the tool."}],"tools":[{"type":"function","function":{"name":"get_weather","description":"Weather for a city","parameters":{"type":"object","properties":{"city":{"type":"string"}},"required":["city"]}}}]}'
```

  The reply should hold a `tool_calls` entry for `get_weather`. If the call comes back as text (`<tool_call>{...}</tool_call>`), Guardian recovers it, but ask the owner to enable the server's tool-call parser anyway.
- The served **context window** is large enough: Guardian's fixed prompt is about 17,000 to 23,000 tokens before any conversation (see "After the provider works").
- The model is a capable one. Models in the large class give much better investigations than small ones.

### 4. Open-weight models behind a gateway: what the integration does for you
- **Thinking.** `<think>...</think>` in the answer is removed (also a closing tag with no opening one, and a thinking block cut off before it closed), and `reasoning_content` and `reasoning` fields are ignored; neither becomes part of the reply Guardian reads. If nothing is left, the call counts as empty, or as `length` when the model ran out of tokens while thinking: raise **Max output tokens**.
- **Tool calls written as text.** When the server returns no `tool_calls`, Hermes `<tool_call>{"name": ..., "arguments": {...}}</tool_call>` blocks (one or several) and the gpt-oss "harmony" form are turned into real tool calls.
- **Retries.** HTTP 429, 500, 502 and 503 are retried up to three times with backoff (the server's `Retry-After` is honoured). A timeout and an HTTP 504 are not: the gateway already waited a full upstream timeout.

### 5. Worked example: a thinking open-weight model behind a gateway
A gateway at `https://llm.example.internal` (no `/v1`), bearer key, serving a Qwen3.8 thinking model under an alias the owner chose:

| Field | Value |
|---|---|
| Base URL | `https://llm.example.internal` |
| Authentication / API key | `bearer` / the key |
| Model | the alias the gateway owner gave (`!guardian-openai-list-models` shows it) |
| Catalogue model name | `Qwen3.8-Flash-Next` (the public name; the catalogue lists it as a large model with a 262,144-token window) |
| Model size | `large` |
| Reasoning effort | `medium`. Without it the model thinks at its own default (`xhigh` for Qwen3.8), which is slow, and Guardian's probe caps one call at 130 seconds and a whole run at 240. The field is also what lets the probe's own low-effort request reach the server (see "Check it"). `Not sent` is the choice for a model that does not think |
| Max output tokens | generous, for example `32768`: thinking is paid for in output tokens before the answer starts. This is a starting figure, not a measured one; Foundry's reasoning models set no default either and say only "generous". Raise it if replies end with `length` and no content, and never lower it to save cost |
| Request timeout | `180`: it covers retries too, and a reasoning turn has ten minutes (600 seconds) under either driver. Raise it (to 600 at most) only to test a very slow model by hand, with `!guardian-llm-chat` and `timeout`, outside the reasoning loop |
| Tool results | `native`; change to `text` only if the turn after a tool call never gets an answer |
| Trust any certificate (not secure) | ticked, if the gateway's certificate comes from an internal authority |

To make a thinking model faster still, turn thinking off with **Extra request body** `{"chat_template_kwargs": {"enable_thinking": false}}` (vLLM and SGLang); the answers are quicker and usually weaker. Press **Test**, then run `!guardian-llm-chat user_message="Reply with the single word OK"`, `!guardian-model`, `!guardian-probe-model` and the `GuardianModelAdaptation` job.

### 6. Check it
**Test** sends a 1-token-class completion (16 tokens; a thinking model may use all of it and still pass). Then `!guardian-openai-list-models`, `!guardian-llm-chat user_message="Reply with the single word OK"`, `!guardian-probe-model`, and the `GuardianModelAdaptation` job.

- **Model not in the catalogue.** With **Catalogue model name** set to a model the catalogue lists, `!guardian-model` shows its size and documented limits. An open-weight model's served window still depends on the runtime, so it is confirmed by `!guardian-probe-model` and `!GuardianModelProfileUpdate` (the `GuardianModelAdaptation` job does both daily). A model the catalogue does not know at all is probed from scratch; set its size in `guardian_settings.model_tier`.
- **The probe asks for the lowest reasoning effort.** The integration passes that request to the server only when **Reasoning effort** is set on the instance (a server that does not think may reject the field). For a thinking model, set **Reasoning effort** (for example `medium`) before you run `!guardian-probe-model`, or its calls run at the model's default effort and can exceed the probe's per-call limit.
- **Before the first probe a model behind an alias has no size from the catalogue** unless **Catalogue model name** is set: the run then takes the size from `guardian_settings.model_tier`, and `auto` means `small`. To force the size at once without reinstalling, set it in the profile list: ``!setList listName=guardian_model_profile listData=`{"overrides":{"model_tier":"large"}}` `` (the same command as in "After the provider works").
- **Cost shows USD 0.00** until the `guardian_pricing` list has a row for the model (named like the model the integration reports: the **Catalogue model name** when it is set, else the server's own model name). Tokens are counted correctly.

| Symptom | Likely cause |
|---|---|
| Timeout | No network path; a thinking model needs a longer **Request timeout**, a lower **Reasoning effort**, or thinking off through **Extra request body** |
| Certificate error | The gateway's certificate is not trusted: tick **Trust any certificate (not secure)** |
| 401 or 403 | Wrong key, wrong **Authentication** type (bearer or header), or the key may not use that model |
| 404 | Wrong **Base URL** (does the server need `/v1`?) or wrong **Model**; run `!guardian-openai-list-models` |
| 400 naming a parameter | List it in **Parameters to omit** |
| Replies end with `length` and no content | The model spent **Max output tokens** thinking: raise it |
| The turn after a tool call gets no answer | Set **Tool results** to `text` |
| `Guardian.LLM.Completion.model` is the alias, and the size is "small" | Set **Catalogue model name**, or run the probe and the adaptation job |

---

## GLM API (Guardian GLM)

Use this for GLM models served by Z.ai (`https://api.z.ai/api/paas/v4`, the default) or by BigModel in mainland China (`https://open.bigmodel.cn/api/paas/v4`).

1. Get a **standard GLM API key** on the platform of that URL, with balance or a resource package on the account. A GLM Coding Plan key is a different product: Z.ai limits it to its supported coding tools, and on the standard endpoint it answers `1113 Insufficient balance`.
2. Add a **Guardian GLM** instance: API key; Base URL (leave the default for Z.ai); Model `glm-5.3` (cheaper: `glm-5.3-flashx`, `glm-5.3-flash`; `!guardian-glm-list-models` lists the ids the key may use). Leave **Thinking** on `Not sent`: GLM-5.3 always thinks and refuses `disabled`.
3. **Reasoning effort**: `Not sent` uses the server default, `max`. In a live check an agent turn (about 6,800 prompt tokens, ten tools) took 3.4 s at `low`, 4.2 s at `high` and 5.9 s at `max`, and only `max` did real thinking (189 reasoning tokens against 0 and 5). Keep `max` unless turns come near the platform's script time limit.
4. Press **Test**, then run `!guardian-llm-chat user_message="Reply with the single word OK"` and `!guardian-probe-model`. `glm-5.3` is in the model catalogue and the pricing list.

The integration turns the GLM differences into the normal shape: `tool_choice` `none` is sent without tool definitions and `required` as `auto`; the contract's reasoning effort `low`, `medium`, `high` is sent as `low`, `high`, `max`; balance and plan limits (codes 1113, 1308 to 1321) are not retried. See the integration's README.

---

## Cohere North (Guardian Cohere)

Cohere North is a private deployment, usually on your own network, so the integration has to reach it from where it runs (see "Where the integration runs, and engines").

### 1. What you need from your North deployment
| Item | Where it goes |
|---|---|
| Base URL (for example `https://north.example.internal`, no path) | Endpoint URL. The integration appends `/api/v1/chat` and `/api/v1/conversations/{id}` |
| Agent id of the North agent that serves the model | Agent ID |
| A **pre-created conversation id** (only for `reuse` mode) | Session ID |
| An API bearer token | Bearer token |
| The size of the model behind the agent | Model size |

### 2. In Cortex
| Field | Value |
|---|---|
| Endpoint URL | the base URL |
| Agent ID | the agent id |
| Session ID | the pre-created conversation id (required in `reuse` mode; not used in `per_run` or `stateless`) |
| Bearer token | the token. Stored encrypted |
| Conversation mode | North keeps the whole history of a conversation and gives all of it to the model on every turn. `per_run` (recommended): one conversation per Guardian run, labelled with the incident (`Guardian run - incident 1234 - 2026-10-27 14:05`); a new run, also a re-run, gets a new conversation, and so does a run after Guardian compacts its transcript. `stateless`: a new conversation for every model call, which clutters North. `reuse` (the default of a new instance): one shared conversation for everything, so the model can answer from an earlier run; use it for one run at a time only. `per_run` and `stateless` need a North that accepts client-supplied conversation ids |
| Tool format | `openai` (default); `cohere` only for North builds that need Cohere-native tool definitions |
| Tool results | `native` (default); `text` when the turn after a tool call never gets a reply from North |
| Model label | cosmetic, shown by `!guardian-model` |
| **Model size** | Informational only; the default is `auto`, which declares nothing (the size comes from the model catalogue). Choose `small` (under 13B), `medium` (13B to 40B, for example Command R 32B) or `large` (over 40B) only to document a model that is not in the catalogue, and set the same value in `guardian_settings.model_tier`. A dropdown that differs from a catalogue-sized model gives one short note; `auto` never does |
| Request timeout | 200 seconds by default; North can be slow |
| Trust any certificate | leave off; if North uses an internal CA, add that CA to the server or engine trust store instead |
| **Run on** | **Cortex platform: the engine. XSOAR 6: no engine if the server can reach the URL, otherwise the engine** |

### 3. What must be true for it to work
- A **network path** from wherever the instance runs (the server, or the engine host) to the North URL on 443, and DNS that resolves the internal name there.
- A **valid TLS certificate** for the North host, trusted by the runtime.
- The agent id is configured in North and serves a chat model; in `reuse` mode the conversation id exists.
- The token is accepted. Docker is available on the engine host (and Docker registries are reachable from it, for the Cortex platform engine).
- Models in the medium class or above (13B and up, for example Command R at 32B) give much better investigations than 7B ones, which in our tests drifted on complex cases and often failed to converge.

### 4. Check it
**Test** does a read-only check in `reuse` mode (endpoint reachable, token accepted, session id resolves) and a one-turn round trip in `per_run` and `stateless` mode. Then `!guardian-llm-chat user_message="Reply with the single word OK"`,
`!guardian-probe-model`, and run the `GuardianModelAdaptation` job.

| Symptom | Likely cause |
|---|---|
| Timeout or connection error | No network path from where the instance runs; on Cortex platform the instance is not set to **Run on** the engine; the engine is offline |
| Certificate error | North's certificate is not trusted by the runtime |
| 401 or 403 | Wrong or expired token |
| "Session ID is required" | `reuse` mode without a Session ID |
| Interleaved or odd answers, or an answer that quotes another run | Several runs share the one conversation in `reuse` mode: switch to `per_run` |

**No North deployment to test with?** The repository's lab rig (`lab/cohere-north/`) runs a real open-weights model behind a small service that reproduces North's wire contract, so the integration can be tested end to end.

---

## After the provider works: model size and measurement

- **The model's size follows the model.** Every run looks the enabled model up in the model catalogue (`guardian_model_catalog`) and uses the size class it gives: `small` (under 13B total parameters), `medium` (13B to 40B) or `large` (over 40B; a closed hosted model whose size is not published, such as the GPT, Claude, Gemini and Grok families, counts as large). For a mixture-of-experts model the total parameter count is used. The size sets how many tools are offered, how much of a tool result the model sees, how much of the incident is pinned into the prompt and how the loop recovers from weak replies; the limits that scale with the input budget are derived from it (see the settings reference). Nothing is stored for this: the lookup is done on every run, so a profile record written earlier gets its size with no rewrite.
- **The turn limit follows the size too.** A run is made to conclude after 25 turns for a small model, 40 for a medium one and 60 for a large one (small models degrade on long transcripts). `MAX_TICKS` is not set in `guardian_settings`; set a number there only to give every model the same limit, or set `max_ticks` under `overrides` in `guardian_model_profile` (no redeploy). `!guardian-model` shows the limit and where it came from. At about 40 seconds a turn, 60 turns take about 40 minutes; the polling window of the self-rescheduling loop is sized from the limit.
- **Only a model that is NOT in the catalogue needs a declared size.** `guardian_settings.model_tier` ships as `auto`, which means "take it from the catalogue"; an unknown model is treated as `small`. For such a model set `model_tier` to `medium` (13B to 40B) or `large` (over 40B) in the `guardian_settings` list: edit `Lists/list-guardian_settings.json` inside the pack zip (its
  `data` field is a JSON string, so keep the escaping), then install the pack again. To force a size for any model, including one in the catalogue, set `overrides` in the `guardian_model_profile` list, which you can change without reinstalling: `!setList listName=guardian_model_profile listData=`{"overrides":{"model_tier":"medium"}}``. An explicit `model_tier` in `guardian_settings` is not used for a model the catalogue knows: `!guardian-model` and the "Resolve model profile" task say so in one line. The instance's **Model size** field is informational only.
- **Serve the model with a large enough context window.** Guardian's fixed prompt (system prompt, task and tool list) is about 17,000 tokens on the small tier and about 23,000 on the medium tier, before any conversation. A window of 16K cannot hold it: the serving layer cuts the start of the prompt without telling Guardian, and the model loses its instructions. Serve at least 32K for a small model and 64K for a medium one, and set `max_input_tokens` (in `overrides`, or let the probe measure it) a few thousand tokens below the served window. `!guardian-probe-model` records a window below about 20,000 tokens but the profile job refuses to save it unless forced.
- A model that proposes several tool calls in one turn skips steps and writes notes before it has the results. For such models set `max_tool_calls_per_turn` to 1 in `overrides`: Guardian runs the first call and tells the model the rest were not run.
- **Known models get their documented limits automatically.** Guardian ships a model catalogue, the `guardian_model_catalog` list (checked 2026-10-09): the published context limits of about 150 commonly used models, with the cloud provider's own cap where it differs from the vendor's (gpt-4.1 is limited to 300,000 tokens on Azure although the vendor documents 1,000,000). When the enabled model is in the catalogue and needs no probe, the "Resolve model profile" task at the start of each run saves a `documented` profile for it, so there is no command to run and no Job is needed. The input budget is the documented usable input limit, times 0.85, scaled for an assumed 3.0 characters per token (SOC content is JSON-heavy; a probe replaces the assumption with the measured ratio). `!guardian-model` shows where each figure comes from: documented (with the catalogue date), confirmed, measured, quota or override.
- **Frontier models are not probed.** For OpenAI's closed models, Anthropic, Google Gemini and xAI the documented limits are used. `!guardian-probe-model` then measures only the characters per token and the tool and structured-output checks, and reports "no window probe needed (documented)". Add `force=true` to search the window anyway.
- **The probe confirms open-weight and self-hosted models.** The window such a model is served with depends on the runtime (the Ollama context setting, the vLLM maximum length), so it never gets an automatic profile: run `!guardian-probe-model`, then `!GuardianModelProfileUpdate` (the `GuardianModelAdaptation` job does both daily). The probe searches up to the documented usable input limit and applies the 20% rule. A measured window of at least 80% of the documented limit is **confirmed** and the documented limit is used. A window more than 20% below it is **measured**: the measured figure is used and the report gives the evidence, for example "past 60000 tokens the first response took 41.2 s, above the acceptable 30 s". If the probe stops on a quota error (HTTP 429, tokens per minute), the documented limit is kept and the report says the window was not reached. A first response counts as too slow only when it takes longer than the model's own small-prompt time plus the latency budget, so a reasoning model's fixed thinking delay is not counted as slowness. The probe asks for a one-word answer at the lowest reasoning effort.
- **A model that is not in the catalogue** is probed from scratch, as before, up to 131,072 tokens; if the report says "at ceiling", raise it with `max_probe_tokens`. The catalogue is pack data: to add or change a model, edit `docs/reference/model-catalog/model_catalog.json`, run `python3 scripts/build_model_catalog.py` (it regenerates `Lists/list-guardian_model_catalog.json` in both packs; do not hand-edit that file) and install the pack again.
- **Optional cap.** There is no default cap on a very large window. If one makes runs too slow or too costly, add `max_input_tokens_cap` to `guardian_settings` (edit `Lists/list-guardian_settings.json` and install the pack again): no saved input budget will exceed it. It is unset by default.
- The rest is measured: for an unlisted or open-weight model run `!guardian-probe-model`, then run the `GuardianModelAdaptation` job once (it then refreshes daily). An edition without Jobs has no daily run: run `!guardian-probe-model` then `!GuardianModelProfileUpdate` by hand, after the first install, after changing the model or the provider instance, and monthly. `!guardian-model` shows the live provider, deployment, size and the budgets in force.
- Foundry and OpenAI-compatible cost shows USD 0.00 until a row for your deployment or model is added to the `guardian_pricing` list; tokens are counted correctly. The list ships rows for `glm-5.3`, `glm-5.3-flashx`, `glm-5.3-flash` and the free `glm-4.7-flash`.
- Provider test commands (plain chat, tool-call request, structured output, timeout) are in the guide (`GUARDIAN_GUIDE.md`, section 10).

## Sources

Checked against: Microsoft Learn (Foundry resource and deployment, the OpenAI v1 API and its key and Entra authentication, role-based access, quota, private link, content filter); Microsoft Entra
(register an app, add a client secret, the client-credentials flow); Google Cloud (enable the API, the Vertex AI User role, service-account keys and the key-creation organization policy, the
OAuth service-account flow, Gemini model lifecycle); Z.ai (the GLM chat-completion API, error codes, GLM-5.3, pricing and the Coding Plan usage policy); and the Cortex XSOAR 6 and Cortex XSIAM administrator guides (engines: install, requirements, networking). Menu names can differ between versions.
