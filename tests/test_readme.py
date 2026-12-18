# Copyright 2026 Autessa, Inc.
# SPDX-License-Identifier: Apache-2.0
"""The README's "What the guardrail checks" table matches what the service inspects.

The table is read from the README; the phases are read from the inspect calls a whole turn makes
(a request with tools, a reply with a tool call, the request carrying the tool's result, the reply).
"""

from __future__ import annotations

import re
from pathlib import Path

from fastapi.testclient import TestClient

from autessa_litellm_guardrail import GUARDRAIL_PATH, Settings, create_app
from test_guardrail import FakeFirewall
from test_decision_table import _post_call, _pre_call

PHASES = {"USER_INPUT", "TOOL_DEFINITIONS", "TOOL_CALL", "FINAL_RESPONSE", "TOOL_RESULT", "VOICE"}


def _readme_table() -> dict[str, bool]:
    readme = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")
    return {m[1]: m[2] == "Yes" for m in re.finditer(r"^\| `([A-Z_]+)`[^|]*\| (Yes|\*\*No)", readme, re.MULTILINE)}


def _inspected_phases() -> set[str]:
    fw = FakeFirewall()
    c = TestClient(create_app(firewall=fw, settings=Settings(), shared_key="gk_test"))
    for body in (_pre_call(tools=True), _post_call(tool_call=True), _pre_call(tools=True, after_tool=True), _post_call(tool_call=False)):
        assert c.post(GUARDRAIL_PATH, json=body, headers={"x-api-key": "gk_test"}).status_code == 200
    return {call[1] for call in fw.calls}


def test_readme_lists_every_point_and_claims_exactly_the_checked_ones():
    table = _readme_table()
    assert set(table) == PHASES
    assert {phase for phase, checked in table.items() if checked} == _inspected_phases()
