# Changelog

All notable changes are listed here. This project uses semantic versioning.

## 0.1.0 (unreleased)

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
