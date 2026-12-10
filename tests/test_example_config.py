# Copyright 2026 Autessa, Inc.
# SPDX-License-Identifier: Apache-2.0
"""The example LiteLLM config checks every reply before any of it reaches the client, streamed or not.

LiteLLM runs a plain ``post_call`` guardrail on a streamed reply only while (or after) sending it on, so
a blocked reply, a blocked tool call or an unmasked card number would reach the user. A ``post_call``
policy pipeline makes LiteLLM hold the whole stream, run the guardrail on it, and then send the reply
(with the guardrail's masks) or fail the request with the block reason, the same as without streaming.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

CONFIG = Path(__file__).resolve().parent.parent / "config" / "litellm_config.example.yaml"


def _config() -> dict[str, Any]:
    return yaml.safe_load(CONFIG.read_text(encoding="utf-8"))


def _output_guardrails(config: dict[str, Any]) -> set[str]:
    return {
        g["guardrail_name"]
        for g in config["guardrails"]
        if g["litellm_params"]["guardrail"] == "generic_guardrail_api" and g["litellm_params"]["mode"] == "post_call"
    }


def _globally_attached(config: dict[str, Any]) -> set[str]:
    return {a["policy"] for a in config.get("policy_attachments") or [] if a.get("scope") == "*"}


def test_the_example_config_checks_replies():
    assert _output_guardrails(_config()) == {"autessa-output"}


def test_every_reply_is_held_until_the_output_guardrail_passes_it():
    config = _config()
    policies = config.get("policies") or {}
    held: set[str] = set()
    for name in _globally_attached(config):
        policy = policies[name]
        pipeline = policy.get("pipeline") or {}
        if pipeline.get("mode") != "post_call":
            continue
        for step in pipeline["steps"]:
            # A guardrail that is only allowed to pass, or to pass to the next step, can't stop a reply.
            assert step.get("on_fail", "block") == "block", step
            assert step.get("on_error", step.get("on_fail", "block")) == "block", step
            assert step["guardrail"] in policy["guardrails"]["add"], step
            held.add(step["guardrail"])
    assert _output_guardrails(config) <= held


def test_the_policy_is_not_scoped_to_some_requests_only():
    config = _config()
    for policy in (config.get("policies") or {}).values():
        assert "condition" not in policy
    attachments = config["policy_attachments"]
    assert all(set(a) == {"policy", "scope"} for a in attachments), attachments
