# Copyright 2026 Autessa, Inc.
# SPDX-License-Identifier: Apache-2.0
"""The removed inspect option ``overrides`` isn't offered anywhere the guardrail exposes.

``overrides`` let one inspect call replace the company's policy. The server, the spec and the Python SDK
dropped it; this checks the pinned SDK no longer takes it and the service never sends it.
"""

from __future__ import annotations

import inspect

from fastapi.testclient import TestClient

from autessa.core._generated.models import InspectRequest
from autessa.firewall import AsyncFirewall, Firewall
from autessa_litellm_guardrail import GUARDRAIL_PATH, Settings, create_app
from test_guardrail import FakeFirewall


def test_the_pinned_sdk_does_not_take_overrides():
    for method in (Firewall.inspect, AsyncFirewall.inspect):
        assert "overrides" not in inspect.signature(method).parameters
    assert "overrides" not in InspectRequest.model_fields


def test_overrides_sent_through_litellm_never_reach_the_firewall():
    fw = FakeFirewall()
    body = {
        "texts": ["Hello"],
        "input_type": "request",
        "additional_provider_specific_params": {"overrides": {"mode": "OFF"}, "policy_name": "support"},
    }
    c = TestClient(create_app(firewall=fw, settings=Settings(), shared_key="gk_test"))
    assert c.post(GUARDRAIL_PATH, json=body, headers={"x-api-key": "gk_test"}).json() == {"action": "NONE"}
    assert fw.calls and all("overrides" not in fields for _, _, fields in fw.calls)
