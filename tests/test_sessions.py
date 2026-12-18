# Copyright 2026 Autessa, Inc.
# SPDX-License-Identifier: Apache-2.0
"""The conversation id: the caller's session header and nothing else, with the real client and a stand-in for Autessa."""

from __future__ import annotations

import httpx
import pytest
from fastapi.testclient import TestClient

from autessa.firewall import AsyncFirewall
from autessa.firewall.testing import ScenarioServer
from autessa_litellm_guardrail import GUARDRAIL_PATH, Settings, create_app

#: Every place in the body an end user can put an id. LiteLLM passes ``litellm_trace_id`` on from the request body.
BODY = {
    "input_type": "request",
    "texts": ["Where is my order?"],
    "litellm_trace_id": "support-chat-from-body",
    "litellm_call_id": "support-call-from-body",
    "litellm_session_id": "support-session-from-body",
    "metadata": {"session_id": "support-metadata-from-body"},
    "additional_provider_specific_params": {"session_id": "support-params-from-body"},
    "request_data": {"user_api_key_end_user_id": "customer-42"},
}


def _client(server, **settings):
    firewall = AsyncFirewall(
        "k:s", base_url="https://api.test", max_attempts=1, http_client=httpx.AsyncClient(transport=server.transport)
    )
    return TestClient(create_app(firewall=firewall, settings=Settings(**settings), shared_key="", allow_unauthenticated=True))


def _started(server):
    return [body for path, body in server.calls if path == "/clients/aaf/session/start"]


@pytest.mark.parametrize("header", ["x-litellm-session-id", "X-LiteLLM-Session-Id"])
def test_the_header_is_the_conversation_and_is_started_once(header, caplog):
    server = ScenarioServer()
    c = _client(server)
    for _ in range(2):
        assert c.post(GUARDRAIL_PATH, json={**BODY, "request_headers": {header: "support-chat-1042"}}).json() == {"action": "NONE"}
    assert _started(server) == [{"conversationId": "support-chat-1042", "subjectId": "customer-42"}]
    assert len({b["sessionId"] for b in server.inspected}) == 1
    assert "No x-litellm-session-id header" not in caplog.text


def test_without_the_header_every_request_is_its_own_conversation_and_warns(caplog):
    server = ScenarioServer()
    c = _client(server)
    for headers in (None, {"user-agent": "x"}, {}):
        assert c.post(GUARDRAIL_PATH, json={**BODY, "request_headers": headers}).json() == {"action": "NONE"}
    ids = [b["conversationId"] for b in _started(server)]
    assert len(set(ids)) == 3 and all(i.startswith("litellm-") for i in ids)
    assert caplog.text.count("No x-litellm-session-id header") == 3


@pytest.mark.parametrize(
    "value, problem",
    [("demo", "placeholder"), ("chat-1", "too short"), ("", "needs your conversation id"), ("x" * 1025, "too long")],
    ids=["placeholder", "short", "empty", "long"],
)
def test_an_id_the_core_refuses_blocks_the_request_and_names_the_problem(value, problem, caplog):
    server = ScenarioServer()
    c = _client(server, fail_open=True)
    for body in (BODY, {**BODY, "texts": []}):  # also when there is nothing to check
        r = c.post(GUARDRAIL_PATH, json={**body, "request_headers": {"x-litellm-session-id": value}})
        # An answer, not an error status: LiteLLM can be set to go on after an error.
        assert r.status_code == 200 and r.json()["action"] == "BLOCKED"
        assert r.json()["blocked_reason"].startswith("The x-litellm-session-id header can't be used: ")
        assert problem in r.json()["blocked_reason"]
    assert caplog.text.count(problem) == 2
    assert server.calls == []


@pytest.mark.parametrize(
    "header, code",
    [("support-chat-1042", "SESSION_SUBJECT_MISMATCH"), ("aafs1.test.signed.1.sig", "SESSION_INVALID")],
    ids=["another person's conversation", "forged"],
)
def test_a_header_the_server_refuses_blocks_the_request(header, code):
    server = ScenarioServer([(403, {"errors": ["Refused."], "errorCode": code})])
    r = _client(server, fail_open=True).post(GUARDRAIL_PATH, json={**BODY, "request_headers": {"x-litellm-session-id": header}})
    assert r.status_code == 200 and r.json()["action"] == "BLOCKED"
    assert r.json()["blocked_reason"].startswith("The x-litellm-session-id header can't be used: ")


@pytest.mark.parametrize("answer", [{}, {"action": ""}, {"errors": ["x"]}, {"action": "ALLOW", "enforced": "maybe"}])
def test_an_answer_that_is_not_a_verdict_always_stops_the_request(answer):
    r = _client(ScenarioServer([(200, answer)]), fail_open=True).post(GUARDRAIL_PATH, json=BODY)
    assert r.status_code == 500
    assert "could not be read" in r.json()["detail"]


def test_tool_definitions_use_the_same_person_and_conversation():
    server = ScenarioServer()
    tools = [{"type": "function", "function": {"name": "lookup", "description": "Find it."}}]
    _client(server).post(GUARDRAIL_PATH, json={**BODY, "tools": tools, "request_headers": {"x-litellm-session-id": "support-chat-1042"}})
    assert [b["phase"] for b in server.inspected] == ["USER_INPUT", "TOOL_DEFINITIONS"]
    assert {(b["sessionId"], b["subjectId"]) for b in server.inspected} == {(server.inspected[0]["sessionId"], "customer-42")}
    assert len(_started(server)) == 1


@pytest.mark.parametrize("action", ["CHALLENGE", "REQUIRE_APPROVAL"])
def test_a_hold_is_followed_without_waiting_and_shows_no_question(action):
    kind = "VERIFY" if action == "CHALLENGE" else "APPROVE"
    blocked = [{"type": "synthetic_tool_result", "text": "Not possible here."}]
    verdict = {
        "action": action,
        "enforced": True,
        "eventId": "evt_1",
        "challenge": {"challengeId": "ch_1", "prompt": "What is today's word?", "methods": ["WORD_OF_DAY"]},
        "instructions": [
            {"type": "hold", "kind": kind, "id": "h_1", "otherwise": blocked},
            {"type": "synthetic_tool_result", "text": "Waiting."},
        ],
    }
    server = ScenarioServer([(200, verdict)])
    body = {"input_type": "response", "tool_calls": [{"function": {"name": "refund", "arguments": "{}"}}],
            "request_headers": {"x-litellm-session-id": "support-chat-1042"}}
    assert _client(server).post(GUARDRAIL_PATH, json=body).json() == {"action": "BLOCKED", "blocked_reason": "Not possible here."}
    assert [path for path, _ in server.calls] == ["/clients/aaf/session/start", "/clients/aaf/inspect"]
