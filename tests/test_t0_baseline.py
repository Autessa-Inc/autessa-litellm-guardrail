# Copyright 2026 Autessa, Inc.
# SPDX-License-Identifier: Apache-2.0
"""T0 baseline (AAF fix plan): decision x phase -> what the LiteLLM guardrail does today.

Each row posts one LiteLLM Generic Guardrail API request to the service (the firewall is the
same fake the other tests use, so no network), with the firewall answering one action/enforced
pair at one phase, and records what LiteLLM is told:

- ``outcome``: ``PROCEEDS`` (``NONE``), ``STOPS:<how>`` (``BLOCKED``, or ``GUARDRAIL_INTERVENED``
  with rewritten texts or fewer tools), ``RAISES:HTTP<status>``, or ``NOT_INSPECTED``.
- ``guardrail``: the ``action`` the service returns to LiteLLM (or the HTTP status).
- ``calls``: how many inspect calls the request made.

Where each phase comes from: USER_INPUT, TOOL_RESULT and TOOL_DEFINITIONS on ``input_type: request``
(pre-call); FINAL_RESPONSE and TOOL_CALL on ``input_type: response`` (post-call). TOOL_DEFINITIONS
and TOOL_RESULT requests also carry a user message, which the fake allows, so they make 2 calls.
"""

from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient

from autessa_litellm_guardrail import GUARDRAIL_PATH, Settings, create_app
from test_guardrail import FakeFirewall

H = {"x-api-key": "gk_test"}

# T0 baseline (AAF fix plan). Records today's behaviour, including known defects. A PR that
# changes a row lists it and names the plan item that meant to change it.
#
# phase             action            enforced  outcome                   guardrail  calls
TABLE = """
USER_INPUT        ALLOW             true      PROCEEDS                  NONE       1
USER_INPUT        ALLOW             false     PROCEEDS                  NONE       1
USER_INPUT        FLAG              true      PROCEEDS                  NONE       1
USER_INPUT        FLAG              false     PROCEEDS                  NONE       1
USER_INPUT        CHALLENGE         true      STOPS:model-not-called    BLOCKED    1  # review: text adapters don't complete challenges (the prompt is only the blocked_reason)
USER_INPUT        CHALLENGE         false     PROCEEDS                  NONE       1
USER_INPUT        REQUIRE_APPROVAL  true      STOPS:model-not-called    BLOCKED    1
USER_INPUT        REQUIRE_APPROVAL  false     PROCEEDS                  NONE       1
USER_INPUT        BLOCK             true      STOPS:model-not-called    BLOCKED    1
USER_INPUT        BLOCK             false     PROCEEDS                  NONE       1
USER_INPUT        DURESS            true      PROCEEDS                  NONE       1  # review: DURESS proceeds (only logged)
USER_INPUT        DURESS            false     PROCEEDS                  NONE       1
USER_INPUT        SOMETHING_NEW     true      RAISES:HTTP502            502        1  # unknown action fails to parse; reported as "firewall could not be reached"
TOOL_CALL         ALLOW             true      PROCEEDS                  NONE       1
TOOL_CALL         ALLOW             false     PROCEEDS                  NONE       1
TOOL_CALL         FLAG              true      PROCEEDS                  NONE       1
TOOL_CALL         FLAG              false     PROCEEDS                  NONE       1
TOOL_CALL         CHALLENGE         true      STOPS:tool-not-run        BLOCKED    1  # review: text adapters don't complete challenges
TOOL_CALL         CHALLENGE         false     PROCEEDS                  NONE       1
TOOL_CALL         REQUIRE_APPROVAL  true      STOPS:tool-not-run        BLOCKED    1
TOOL_CALL         REQUIRE_APPROVAL  false     PROCEEDS                  NONE       1
TOOL_CALL         BLOCK             true      STOPS:tool-not-run        BLOCKED    1
TOOL_CALL         BLOCK             false     PROCEEDS                  NONE       1
TOOL_CALL         DURESS            true      STOPS:tool-not-run        BLOCKED    1  # blocked_reason is only "That isn't available right now."
TOOL_CALL         DURESS            false     PROCEEDS                  NONE       1
TOOL_CALL         SOMETHING_NEW     true      RAISES:HTTP502            502        1
FINAL_RESPONSE    ALLOW             true      PROCEEDS                  NONE       1
FINAL_RESPONSE    ALLOW             false     PROCEEDS                  NONE       1
FINAL_RESPONSE    FLAG              true      PROCEEDS                  NONE       1
FINAL_RESPONSE    FLAG              false     PROCEEDS                  NONE       1
FINAL_RESPONSE    CHALLENGE         true      STOPS:reply-blocked       BLOCKED    1  # review: text adapters don't complete challenges
FINAL_RESPONSE    CHALLENGE         false     PROCEEDS                  NONE       1
FINAL_RESPONSE    REQUIRE_APPROVAL  true      STOPS:reply-blocked       BLOCKED    1
FINAL_RESPONSE    REQUIRE_APPROVAL  false     PROCEEDS                  NONE       1
FINAL_RESPONSE    BLOCK             true      STOPS:reply-blocked       BLOCKED    1
FINAL_RESPONSE    BLOCK             false     PROCEEDS                  NONE       1
FINAL_RESPONSE    DURESS            true      PROCEEDS                  NONE       1  # review: DURESS proceeds
FINAL_RESPONSE    DURESS            false     PROCEEDS                  NONE       1
FINAL_RESPONSE    SOMETHING_NEW     true      RAISES:HTTP502            502        1
TOOL_DEFINITIONS  ALLOW             true      PROCEEDS                  NONE       2
TOOL_DEFINITIONS  ALLOW             false     PROCEEDS                  NONE       2
TOOL_DEFINITIONS  FLAG              true      PROCEEDS                  NONE       2
TOOL_DEFINITIONS  FLAG              false     PROCEEDS                  NONE       2
TOOL_DEFINITIONS  CHALLENGE         true      STOPS:model-not-called    BLOCKED    2  # no tool named: every tool withheld, so the request is blocked
TOOL_DEFINITIONS  CHALLENGE         false     PROCEEDS                  NONE       2
TOOL_DEFINITIONS  REQUIRE_APPROVAL  true      STOPS:model-not-called    BLOCKED    2
TOOL_DEFINITIONS  REQUIRE_APPROVAL  false     PROCEEDS                  NONE       2
TOOL_DEFINITIONS  BLOCK             true      STOPS:model-not-called    BLOCKED    2
TOOL_DEFINITIONS  BLOCK             false     PROCEEDS                  NONE       2
TOOL_DEFINITIONS  DURESS            true      PROCEEDS                  NONE       2  # review: DURESS proceeds (and the tool set is cached as safe)
TOOL_DEFINITIONS  DURESS            false     PROCEEDS                  NONE       2
TOOL_DEFINITIONS  SOMETHING_NEW     true      RAISES:HTTP502            502        2
TOOL_RESULT       ALLOW             true      PROCEEDS                  NONE       2  # tool results are checked (the other call is the user message again)
TOOL_RESULT       ALLOW             false     PROCEEDS                  NONE       2
TOOL_RESULT       FLAG              true      PROCEEDS                  NONE       2
TOOL_RESULT       FLAG              false     PROCEEDS                  NONE       2
TOOL_RESULT       CHALLENGE         true      STOPS:model-not-called    BLOCKED    2  # the model never sees the result
TOOL_RESULT       CHALLENGE         false     PROCEEDS                  NONE       2
TOOL_RESULT       REQUIRE_APPROVAL  true      STOPS:model-not-called    BLOCKED    2
TOOL_RESULT       REQUIRE_APPROVAL  false     PROCEEDS                  NONE       2
TOOL_RESULT       BLOCK             true      STOPS:model-not-called    BLOCKED    2
TOOL_RESULT       BLOCK             false     PROCEEDS                  NONE       2
TOOL_RESULT       DURESS            true      STOPS:model-not-called    BLOCKED    2  # the result is withheld; blocked_reason is only "That isn't available right now."
TOOL_RESULT       DURESS            false     PROCEEDS                  NONE       2
TOOL_RESULT       SOMETHING_NEW     true      RAISES:HTTP502            502        2
VOICE             *                 *         NOT_INSPECTED             -          -  # no audio path
"""

# Extra rows: (name, phase, firewall answer for that phase, settings, outcome, full guardrail JSON).
EXTRA = [
    # redactedText on an allowed reply: LiteLLM is given the masked text, so the user gets it.
    ("final_response_redacted", "FINAL_RESPONSE",
     {"action": "ALLOW", "enforced": True, "redactedText": "Your card is [CARD_NUMBER]."}, {},
     "STOPS:reply-replaced", {"action": "GUARDRAIL_INTERVENED", "texts": ["Your card is [CARD_NUMBER]."]}),
    # Same in monitor mode: nothing rewritten, the user gets the original.
    ("final_response_redacted_monitor", "FINAL_RESPONSE",
     {"action": "ALLOW", "enforced": False, "redactedText": "Your card is [CARD_NUMBER]."}, {},
     "PROCEEDS", {"action": "NONE"}),
    # billingStop is not read.  # review: billingStop is read by no SDK
    ("billing_stop", "USER_INPUT",
     {"action": "ALLOW", "enforced": True, "billingStop": {"reason": "POINTS_EXHAUSTED"}}, {},
     "PROCEEDS", {"action": "NONE"}),
    # TOOL_DEFINITIONS withholding one tool: that tool is taken out and the request goes on.
    ("withhold_one_tool", "TOOL_DEFINITIONS",
     {"action": "BLOCK", "enforced": True, "withheldTools": ["litellm/export"]}, {},
     "STOPS:tool-removed", {"action": "GUARDRAIL_INTERVENED", "tools": ["<lookup_order>"]}),
    # An unknown action with fail_open: the check is skipped and the request goes on.
    ("unknown_action_fail_open", "USER_INPUT",
     {"action": "SOMETHING_NEW", "enforced": True}, {"fail_open": True},
     "PROCEEDS", {"action": "NONE"}),
]

# One turn with two model requests for the same user message (the model calls a tool, then
# answers). Inspect calls per phase across the whole turn.
TURN_CALLS = {
    "USER_INPUT": 2,  # review: LiteLLM re-checks the user message on each model request
    "TOOL_DEFINITIONS": 1,  # the passed tool set is cached per session
    "TOOL_CALL": 1,
    "TOOL_RESULT": 1,  # the tool result, checked once
    "FINAL_RESPONSE": 1,
    "VOICE": 0,
}

USER_TEXT = "Export my last three orders."
TOOLS = [
    {"type": "function", "function": {"name": "lookup_order", "description": "Find an order.", "parameters": {"type": "object"}}},
    {"type": "function", "function": {"name": "export", "description": "Export orders.", "parameters": {"type": "object"}}},
]
TOOL_CALL = {"id": "call_1", "type": "function", "function": {"name": "export", "arguments": '{"count": 3}'}}
TOOL_RESULT_TEXT = '{"rows": 3, "card": "4111111111111111"}'
REPLY = "Here are your last three orders."


def _pre_call(*, tools: bool, after_tool: bool = False) -> dict[str, Any]:
    messages: list[dict[str, Any]] = [{"role": "user", "content": USER_TEXT}]
    texts = [USER_TEXT]
    if after_tool:
        messages += [
            {"role": "assistant", "content": None, "tool_calls": [TOOL_CALL]},
            {"role": "tool", "tool_call_id": "call_1", "content": TOOL_RESULT_TEXT},
        ]
        texts.append(TOOL_RESULT_TEXT)
    body: dict[str, Any] = {
        "texts": texts, "structured_messages": messages, "input_type": "request",
        "litellm_call_id": "call-2" if after_tool else "call-1", "litellm_trace_id": "trace-t0",
    }
    if tools:
        body["tools"] = TOOLS
    return body


def _post_call(*, tool_call: bool) -> dict[str, Any]:
    body: dict[str, Any] = {"input_type": "response", "litellm_call_id": "call-r", "litellm_trace_id": "trace-t0"}
    if tool_call:
        body.update(texts=[], tool_calls=[TOOL_CALL])
    else:
        body.update(texts=[REPLY])
    return body


BODIES = {
    "USER_INPUT": lambda: _pre_call(tools=False),
    "TOOL_DEFINITIONS": lambda: _pre_call(tools=True),
    "TOOL_CALL": lambda: _post_call(tool_call=True),
    "FINAL_RESPONSE": lambda: _post_call(tool_call=False),
    "TOOL_RESULT": lambda: _pre_call(tools=False, after_tool=True),
}

_HOW = {
    "USER_INPUT": "model-not-called",
    "TOOL_DEFINITIONS": "model-not-called",
    "TOOL_RESULT": "model-not-called",
    "TOOL_CALL": "tool-not-run",
    "FINAL_RESPONSE": "reply-blocked",
}


def _rows() -> list[tuple[str, str, str, str, str, str]]:
    rows = []
    for line in TABLE.strip().splitlines():
        phase, action, enforced, outcome, guardrail, calls = line.split("#", 1)[0].split()
        rows.append((phase, action, enforced, outcome, guardrail, calls))
    return rows


ROWS = _rows()


def _answer(phase: str, verdict: dict[str, Any]):
    return lambda p, f: verdict if p == phase else {"action": "ALLOW", "enforced": True}


def _post(fw: FakeFirewall, body: dict[str, Any], **settings: Any) -> tuple[int, Any]:
    c = TestClient(create_app(firewall=fw, settings=Settings(**settings), shared_key="gk_test"))
    r = c.post(GUARDRAIL_PATH, json=body, headers=H)
    return r.status_code, r.json()


def _outcome(phase: str, status: int, out: Any) -> tuple[str, str]:
    if status != 200:
        return f"RAISES:HTTP{status}", str(status)
    action = out["action"]
    if action == "NONE":
        return "PROCEEDS", action
    if action == "BLOCKED":
        return f"STOPS:{_HOW[phase]}", action
    if out.get("tools") is not None:
        return "STOPS:tool-removed", action
    return ("STOPS:reply-replaced" if phase == "FINAL_RESPONSE" else "STOPS:input-replaced"), action


def test_table_covers_every_phase_and_action():
    seen = {(p, a, e) for p, a, e, *_ in ROWS}
    actions = ("ALLOW", "FLAG", "CHALLENGE", "REQUIRE_APPROVAL", "BLOCK", "DURESS")
    for phase in ("USER_INPUT", "TOOL_CALL", "FINAL_RESPONSE", "TOOL_DEFINITIONS", "TOOL_RESULT"):
        for action in actions:
            assert (phase, action, "true") in seen and (phase, action, "false") in seen
        assert (phase, "SOMETHING_NEW", "true") in seen
    assert ("VOICE", "*", "*") in seen
    assert len(ROWS) == len(seen)


@pytest.mark.parametrize(
    "phase,action,enforced,outcome,guardrail,calls", ROWS, ids=[f"{r[0]}-{r[1]}-{r[2]}" for r in ROWS]
)
def test_t0_baseline(phase, action, enforced, outcome, guardrail, calls):
    if phase == "VOICE":
        # Every kind of request the service handles; none of them sends VOICE.
        fw = FakeFirewall(_answer("VOICE", {"action": "BLOCK", "enforced": True}))
        for make in BODIES.values():
            assert _post(fw, make())[0] == 200
        assert fw.calls and all(c[1] != "VOICE" for c in fw.calls)
        assert outcome == "NOT_INSPECTED"
        return
    fw = FakeFirewall(_answer(phase, {"action": action, "enforced": enforced == "true"}))
    status, out = _post(fw, BODIES[phase]())
    assert _outcome(phase, status, out) == (outcome, guardrail)
    assert str(len(fw.calls)) == calls
    assert fw.calls[-1][1] == phase


@pytest.mark.parametrize("name,phase,verdict,settings,outcome,expected", EXTRA, ids=[e[0] for e in EXTRA])
def test_t0_baseline_extra(name, phase, verdict, settings, outcome, expected):
    fw = FakeFirewall(_answer(phase, verdict))
    status, out = _post(fw, BODIES[phase](), **settings)
    assert _outcome(phase, status, out)[0] == outcome
    if "tools" in expected:
        expected = {**expected, "tools": [t for t in TOOLS if t["function"]["name"] == "lookup_order"]}
    assert out == expected
    assert fw.calls[-1][1] == phase


def test_t0_turn_with_two_model_requests():
    fw = FakeFirewall()
    c = TestClient(create_app(firewall=fw, settings=Settings(), shared_key="gk_test"))
    for body in (
        _pre_call(tools=True),  # model request 1
        _post_call(tool_call=True),  # the model asks for the tool; the tool runs
        _pre_call(tools=True, after_tool=True),  # model request 2, with the tool result
        _post_call(tool_call=False),  # the final reply
    ):
        assert c.post(GUARDRAIL_PATH, json=body, headers=H).json() == {"action": "NONE"}
    counts = {phase: sum(1 for call in fw.calls if call[1] == phase) for phase in TURN_CALLS}
    assert counts == TURN_CALLS
    assert len(fw.calls) == sum(TURN_CALLS.values())
    assert [call[2]["text"] for call in fw.calls if call[1] == "USER_INPUT"] == [USER_TEXT, USER_TEXT]
