# Changelog

All notable changes are listed here. This project uses semantic versioning.

## 0.2.0 (2026-12-16)

- **The conversation id comes from the `x-litellm-session-id` request header**, and only from there. `litellm_trace_id` and `litellm_call_id` are not used: anyone can set the trace id in the request body, and LiteLLM makes one up when it is missing. Without the header, each check request is a conversation of its own and a warning is logged each time. An id the firewall refuses (a placeholder, under 8 or over 1,024 bytes, or another person's conversation) is `BLOCKED` with the problem named.
- The conversation id is turned into a signed session id. The Autessa key needs the `AAF_SESSION_START` permission, or set `AUTESSA_SESSION_SECRET` to sign on the service.
- The service follows the server's instructions at every point. An action it doesn't know stops the step, with `AUTESSA_FAIL_OPEN=true` too.
- **A stopped tool result is replaced** with a short notice for the model (`GUARDRAIL_INTERVENED`) and the request goes on. It is `BLOCKED` only when the result can't be replaced safely, or the server says to end the turn.
- `blocked_reason` is the decision's own text: the policy's safe reply, or "This can't be done." for a tool call. It carries no reason codes, verification question or approval notice. Reason codes are in the service's log.
- Removed: the `DURESS` action, its reply and its log line. For alerts, poll the firewall's events from a separate job.
- `AUTESSA_FAIL_OPEN` never skips an answer that can't be read or a refused session: both answer 500.
- New: `AUTESSA_GATED_TOOLS`, `AUTESSA_SENSITIVE_TOOLS` and `AUTESSA_TOOL_TYPES`. `AUTESSA_TOOL_SERVER` is also sent with tool calls and results.
- Needs `autessa-firewall` 0.2.

## 0.1.0 (2026-12-17)

Initial release.

- A LiteLLM Generic Guardrail API service backed by the Autessa AI Application Firewall: USER_INPUT and TOOL_DEFINITIONS on `pre_call`, FINAL_RESPONSE and TOOL_CALL on `post_call`.
- `BLOCKED` with the policy's `safeReply` as the reason; `GUARDRAIL_INTERVENED` with masked `texts`, or with unsafe tools taken out of the request; monitor mode never blocks or rewrites.
- TOOL_RESULT on `pre_call`: each tool result (`role: tool` message) is checked before the model sees it, once per result per conversation. `AUTESSA_CHECK_TOOL_RESULTS=false` turns it off.
- USER_INPUT checks every user message in the request by default (`AUTESSA_INPUT_SCOPE=user`). With a `litellm_trace_id`, a message that passed is checked once per conversation: the service remembers a hash of it for 15 minutes and skips it on later requests, but always checks the newest message. Tool sets and tool results use the same cache, now keyed on the person, policy and profile too.
- The firewall policy and profile come only from the service's settings (`AUTESSA_POLICY_NAME`, `AUTESSA_PROFILE`). A `policy_name` or `profile` in `additional_provider_specific_params` is ignored and logged, since on a LiteLLM Enterprise proxy the end client can set it. `AUTESSA_ALLOWED_POLICIES` lists the policy names a request may pick.
- Refuses to start without `GUARDRAIL_API_KEY` unless `GUARDRAIL_ALLOW_UNAUTHENTICATED=true`.
- `AUTESSA_FAIL_OPEN=true` skips a check only when Autessa can't be reached (a network error, a timeout, a 5xx, a 408, or a 429 after the retries) or its answer can't be read. A check Autessa refuses (401, 402, 403, 400, 422 and every other 4xx) always stops the request with a 500 that says what to fix, such as the key or the account's credit; it is no longer reported as "could not be reached".
- An unknown `AUTESSA_PROFILE`, or a true/false setting with any other value (such as `AUTESSA_FAIL_OPEN=ture`), stops the service at start with a message naming the setting.
- Streamed replies are checked before any of them reaches the client: the example LiteLLM config attaches a `post_call` policy pipeline for `autessa-output`, so LiteLLM holds a streamed reply until the check passes, then sends it with the firewall's masks, or fails the request with `blocked_reason`. Before, LiteLLM sent the stream first and checked it afterwards.
- A Dockerfile and an example LiteLLM config. Tested with LiteLLM v1.110.2.
