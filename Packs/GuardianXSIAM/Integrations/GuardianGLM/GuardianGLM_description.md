## Guardian GLM Help

Guardian GLM is a **model-plane provider** for the Guardian agent. It talks to the GLM API (`POST <Base URL>/chat/completions`):
Z.ai's international platform or BigModel's mainland China platform. Like every Guardian provider it implements the single
`guardian-llm-chat` command and returns the canonical `Guardian.LLM.Completion` shape, so the rest of the Guardian pack does not
change when you switch to it. Enable **exactly one** Guardian provider integration at a time.

### What you need

1. A **standard GLM API key** with balance or a resource package on the account. A GLM Coding Plan key is a different product:
   Z.ai limits the Coding Plan to its supported coding tools (https://docs.z.ai/devpack/usage-policy), and on the standard
   endpoint it answers `1113 Insufficient balance`.
2. The **Base URL** of the platform the key belongs to: `https://api.z.ai/api/paas/v4` (international, the default) or
   `https://open.bigmodel.cn/api/paas/v4` (mainland China).
3. The **Model** id, `glm-5.3` by default. Run `!guardian-glm-list-models` to see the ids the key may use.

### Instance settings

- **Reasoning effort**: GLM-5.3 always thinks; `low`, `high` or `max` set how much. `Not sent` leaves the server default, `max`,
  which is the slowest. Choose `high` or `low` if reasoning turns come near the ten minutes (600 seconds) that one turn has under either driver.
- **Thinking**: leave on `Not sent`. GLM-5.3 and the GLM-5.3 Flash models refuse `disabled`.
- **Max output tokens**: the thinking counts against it, so give a generous cap or leave it empty.
- **Request timeout**: the whole call, retries included (default 200, at most 600).

### How GLM differences are handled

- `tool_choice`: GLM has only `auto`. `none` is sent without tool definitions; `required` and a named tool are sent as `auto`.
- `parallel_tool_calls` is not sent. `temperature` is kept in 0 to 1, `max_tokens` at most 131072, at most 128 tools.
- The model's thinking (`reasoning_content`) never becomes content. Usage includes the thinking in `completion_tokens`.
- A reply that finishes `sensitive`, or a request rejected with code 1301, is a content-filter result (`content_filter: true`).
- Balance and plan limits (1113, 1308 to 1321) are not retried; rate limits (1302, 1305) and server errors are.

Click **Test** to run a tiny low-effort completion. After switching models, run `!guardian-probe-model`.
