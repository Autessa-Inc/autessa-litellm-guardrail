# Copyright 2026 Autessa, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Turn LiteLLM Generic Guardrail API requests into Autessa firewall checks, and back."""

from __future__ import annotations

import hashlib
import json
import logging
import uuid
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from autessa.firewall import DEFAULT_SAFE_REPLY, InspectResult, decide, withheld_tool_names

__all__ = ["Settings", "Check", "Outcome", "plan_checks", "outcome_of", "combine", "GuardrailResponse", "SESSION_HEADER"]

#: The request header with the conversation id. LiteLLM passes its value on in ``request_headers``, from the HTTP
#: request only. ``litellm_trace_id`` isn't used: anyone can set it in the request body, and LiteLLM makes one up
#: when it is missing.
SESSION_HEADER = "x-litellm-session-id"

#: Why a request stops when the firewall masked text that can't be found in the request to replace.
UNPLACED_REASON = "Part of this message couldn't be made safe to send, so it was stopped."

logger = logging.getLogger("autessa_litellm_guardrail")


@dataclass
class Settings:
    """Service settings, read from the environment in :func:`autessa_litellm_guardrail.app.settings_from_env`."""

    #: The firewall policy every check uses. A request can't change it, except to a name in :attr:`allowed_policies`.
    policy_name: str | None = None
    #: The inspection profile every check uses. A request can't change it.
    profile: str | None = None
    #: Policy names a request may pick with ``policy_name`` in ``additional_provider_specific_params``.
    #: Empty (the default): a request can't pick a policy.
    allowed_policies: frozenset[str] = frozenset()
    #: ``user`` (default): check every user message in the request (one that passed is skipped later in the
    #: conversation, except the newest); ``last_user``: only the newest one (cheaper, but safe only when your
    #: app builds the history); ``all``: every text LiteLLM sends, as one.
    input_scope: str = "user"
    check_tools: bool = True
    check_tool_calls: bool = True
    #: Check the tool results (``role: tool`` messages) in each request, once each per session.
    check_tool_results: bool = True
    #: Skip a check when Autessa can't be reached, times out or fails. Never when it refuses the check, or when its
    #: answer can't be read.
    fail_open: bool = False
    #: The tools' source, sent with tool definitions, calls and results. Empty: none is sent.
    tool_server: str = "litellm"
    #: Tools that need a verified person, and tools that return sensitive records. These and the types can only add
    #: protection: when the policy has a setting for the tool, the policy's is used.
    gated_tools: frozenset[str] = frozenset()
    sensitive_tools: frozenset[str] = frozenset()
    #: Each tool's kind, for example ``{"send_invoice": "SEND_EMAIL"}``.
    tool_types: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        # Checked here, so a typo stops the service at start instead of failing (or, with fail_open,
        # skipping) every check.
        if self.input_scope not in INPUT_SCOPES:
            raise ValueError(f"AUTESSA_INPUT_SCOPE must be user, last_user or all. Got {_shown(self.input_scope)}.")
        if self.profile is not None:
            profile = self.profile.strip().lower()
            if profile not in PROFILES:
                raise ValueError(f"AUTESSA_PROFILE must be fast, balanced or thorough. Got {_shown(self.profile)}.")
            self.profile = profile


#: The values ``Settings.input_scope`` (``AUTESSA_INPUT_SCOPE``) can take.
INPUT_SCOPES = ("user", "last_user", "all")
#: The inspection profiles the firewall knows (``AUTESSA_PROFILE``).
PROFILES = ("fast", "balanced", "thorough")


@dataclass
class Check:
    """One firewall check to run."""

    phase: str
    fields: dict[str, Any]
    #: Which entries of the request's ``texts`` this check covers (for rewriting).
    text_indexes: list[int] = field(default_factory=list)
    #: For a TOOL_RESULT: a digest of the result, so the same result is checked once per session.
    digest: str | None = None
    #: A USER_INPUT on one user message (``input_scope="user"``): once it passes, the service can skip
    #: the same text on later requests in the conversation.
    per_message: bool = False
    #: The newest user message: always checked, never skipped.
    newest: bool = False


@dataclass
class GuardrailResponse:
    action: str  # BLOCKED | NONE | GUARDRAIL_INTERVENED
    blocked_reason: str | None = None
    texts: list[str] | None = None
    #: The request's tools minus the ones the firewall withheld (LiteLLM sends the rest to the model).
    tools: list[Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"action": self.action}
        if self.blocked_reason is not None:
            out["blocked_reason"] = self.blocked_reason
        if self.texts is not None:
            out["texts"] = self.texts
        if self.tools is not None:
            out["tools"] = self.tools
        return out


def _message_text(message: Mapping[str, Any]) -> str:
    content = message.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(
            str(part.get("text", "")) for part in content if isinstance(part, Mapping) and part.get("type") in (None, "text")
        )
    return ""


def session_header(body: Mapping[str, Any]) -> str | None:
    """The caller's :data:`SESSION_HEADER`, as LiteLLM passes it on; None when the request had none."""
    headers = body.get("request_headers")
    if isinstance(headers, Mapping):
        for name, value in headers.items():
            if str(name).lower() == SESSION_HEADER and value is not None:
                return str(value)
    return None


def new_session_id() -> str:
    """A conversation id for one request that came without one."""
    return f"litellm-{uuid.uuid4()}"


def subject_id_of(body: Mapping[str, Any]) -> str | None:
    data = body.get("request_data") or {}
    value = data.get("user_api_key_end_user_id") or data.get("user_api_key_user_id")
    return str(value) if value else None


def _param(body: Mapping[str, Any], *names: str) -> Any:
    params = body.get("additional_provider_specific_params") or {}
    for name in names:
        if params.get(name) is not None:
            return params[name]
    return None


def _shown(value: Any) -> str:
    """A requested name for the log: one line, at most 64 characters."""
    return repr(str(value)[:64])


def common_fields(body: Mapping[str, Any], settings: Settings) -> dict[str, Any]:
    """Fields every check in this request shares.

    The policy and profile come from the service's own settings. LiteLLM fills
    ``additional_provider_specific_params`` from the proxy config *and* (on an
    Enterprise proxy) from the end client's request, with the client's value
    winning, so a value there can't be trusted. A requested ``policy_name`` is
    used only when it is in ``settings.allowed_policies``; a requested
    ``profile`` is never used. Either one ignored is logged.
    """
    policy_name = settings.policy_name
    requested = _param(body, "policy_name", "policyName")
    if requested is not None and requested != settings.policy_name:
        if isinstance(requested, str) and requested in settings.allowed_policies:
            policy_name = requested
        else:
            logger.warning(
                "Ignored a requested policy_name %s: not in AUTESSA_ALLOWED_POLICIES, so the service's own policy is used.",
                _shown(requested),
            )
    requested_profile = _param(body, "profile")
    if requested_profile is not None and requested_profile != settings.profile:
        logger.warning(
            "Ignored a requested profile %s: the profile comes only from AUTESSA_PROFILE.", _shown(requested_profile)
        )
    return {"subject_id": subject_id_of(body), "policy_name": policy_name, "profile": settings.profile}


def _tool_name(tool: Any) -> str | None:
    if not isinstance(tool, Mapping):
        return None
    fn = tool.get("function") if isinstance(tool.get("function"), Mapping) else tool
    name = fn.get("name") if isinstance(fn, Mapping) else None
    return str(name) if name else None


def tool_definitions(tools: Sequence[Mapping[str, Any]], server: str) -> list[dict[str, Any]]:
    """LiteLLM sends tools as ``{"type": "function", "function": {name, description, parameters}}``."""
    out = []
    for t in tools or []:
        if not _tool_name(t):
            continue
        function = t.get("function")
        fn = function if isinstance(function, Mapping) else t
        out.append(
            {
                "name": str(fn["name"]),
                "description": str(fn.get("description") or ""),
                "inputSchema": dict(fn.get("parameters") or fn.get("input_schema") or {}),
                "server": server,
            }
        )
    return out


def _tool_fields(name: str, settings: Settings) -> dict[str, Any]:
    """A tool's name and what the settings say about it, for TOOL_CALL and TOOL_RESULT."""
    fields: dict[str, Any] = {"tool_name": name}
    if settings.tool_server:
        fields["tool_server"] = settings.tool_server
    if name in settings.tool_types:
        fields["tool_type"] = settings.tool_types[name]
    if name in settings.gated_tools:
        fields["tool_gated"] = True
    if name in settings.sensitive_tools:
        fields["tool_disclosure"] = {"sensitive": True}
    return fields


def tools_fingerprint(defs: list[dict[str, Any]]) -> str:
    return hashlib.sha256(json.dumps(defs, sort_keys=True, default=str).encode()).hexdigest()


def _tool_call_parts(call: Mapping[str, Any]) -> tuple[str | None, dict[str, Any]]:
    fn = call.get("function") if isinstance(call.get("function"), Mapping) else call
    name = fn.get("name") if isinstance(fn, Mapping) else None
    raw = fn.get("arguments") if isinstance(fn, Mapping) else None
    if isinstance(raw, str):
        try:
            args = json.loads(raw) if raw.strip() else {}
        except ValueError:
            args = {"_raw": raw}
    elif isinstance(raw, Mapping):
        args = dict(raw)
    else:
        args = {}
    if not isinstance(args, dict):
        args = {"_value": args}
    return name, args


def plan_checks(body: Mapping[str, Any], settings: Settings) -> list[Check]:
    """The firewall checks for one LiteLLM guardrail request.

    * ``input_type: request`` (pre_call): USER_INPUT on every user message (one check each),
      or only the newest with ``input_scope="last_user"``, or on every text as one with
      ``input_scope="all"``; TOOL_RESULT on each tool result in the conversation; plus
      TOOL_DEFINITIONS on ``tools``. The service skips a tool set, a tool result or an earlier
      user message that already passed in this conversation (see :func:`check_cache_key`).
    * ``input_type: response`` (post_call): FINAL_RESPONSE on the reply text,
      plus TOOL_CALL on each tool call the model made.
    """
    texts: list[str] = [str(t) for t in body.get("texts") or []]
    checks: list[Check] = []
    if body.get("input_type") == "response":
        reply = "\n".join(t for t in texts if t.strip())
        if reply:
            checks.append(Check("FINAL_RESPONSE", {"text": reply}, list(range(len(texts)))))
        if settings.check_tool_calls:
            for call in body.get("tool_calls") or []:
                name, args = _tool_call_parts(call)
                if name:
                    checks.append(Check("TOOL_CALL", {**_tool_fields(str(name), settings), "args": args}))
        return checks

    inputs, per_message = _input_texts(body, texts, settings)
    for i, (text, indexes) in enumerate(inputs):
        newest = i == len(inputs) - 1
        checks.append(Check("USER_INPUT", {"text": text}, indexes, per_message=per_message, newest=newest))
    if settings.check_tool_results:
        checks.extend(tool_result_checks(body, texts, settings))
    if settings.check_tools and body.get("tools"):
        defs = tool_definitions(body["tools"], settings.tool_server)
        if defs:
            checks.append(Check("TOOL_DEFINITIONS", {"tools": defs}))
    return checks


def _input_texts(body: Mapping[str, Any], texts: list[str], settings: Settings) -> tuple[list[tuple[str, list[int]]], bool]:
    """The (text, ``texts`` indexes) pairs to check as USER_INPUT, oldest first.

    Also whether each pair is one user message (``input_scope="user"``), so the service can remember it.
    """
    messages = [m for m in body.get("structured_messages") or [] if isinstance(m, Mapping)]
    if settings.input_scope == "last_user":
        for message in reversed(messages):
            if message.get("role") == "user":
                text = _message_text(message)
                if text.strip():
                    # point at the matching entries of texts, when LiteLLM sent it there
                    return [(text, _indexes_of(texts, text))], False
                break
        return ([(texts[-1], [len(texts) - 1])] if texts else []), False
    if settings.input_scope == "user" and any(m.get("role") == "user" for m in messages):
        # Every user message, so one the caller put earlier in the history is checked too. Newest first, so a
        # repeated message takes the entries of its own turn.
        found: list[tuple[str, list[int]]] = []
        used: set[int] = set()
        for message in reversed(messages):
            if message.get("role") != "user":
                continue
            text = _message_text(message)
            if not text.strip():
                continue
            indexes = _indexes_of(texts, text, used)
            used.update(indexes)
            found.append((text, indexes))
        return found[::-1], True
    # ``all``, or no messages to tell the user's from the rest: every text, as one.
    joined = "\n\n".join(t for t in texts if t.strip())
    return ([(joined, list(range(len(texts))))] if joined else []), False


def _result_value(text: str) -> Any:
    """The tool's output as the firewall's ``result``: parsed when it is a JSON object or list."""
    try:
        value = json.loads(text)
    except ValueError:
        return text
    return value if isinstance(value, (dict, list)) else text


def tool_result_checks(body: Mapping[str, Any], texts: list[str], settings: Settings) -> list[Check]:
    """A TOOL_RESULT check for each tool result (``role: tool``) in the request's messages.

    The tool's name comes from the message's ``name``, else from the assistant
    tool call with the same ``tool_call_id``. Each check carries a digest of
    the call id, name and result, so the service checks a result once per
    session even though every later model request sends it again.
    """
    names: dict[str, str] = {}
    used: set[int] = set()
    checks: list[Check] = []
    for message in body.get("structured_messages") or []:
        if not isinstance(message, Mapping):
            continue
        role = message.get("role")
        if role == "assistant":
            for call in message.get("tool_calls") or []:
                if isinstance(call, Mapping) and call.get("id"):
                    name, _ = _tool_call_parts(call)
                    if name:
                        names[str(call["id"])] = str(name)
            continue
        if role not in ("tool", "function"):
            continue
        text = _message_text(message)
        if not text.strip():
            continue
        call_id = message.get("tool_call_id")
        name = message.get("name") or (names.get(str(call_id)) if call_id else None)
        fields: dict[str, Any] = {"text": text, "result": _result_value(text)}
        if name:
            fields.update(_tool_fields(str(name), settings))
        # the matching entries of texts, when LiteLLM sent it there (for rewriting a masked result): one entry, or
        # one per text part when the tool's content is a list of parts
        indexes = _indexes_of(texts, text, used)
        used.update(indexes)
        digest = hashlib.sha256(json.dumps([call_id, name, text], default=str).encode()).hexdigest()
        checks.append(Check("TOOL_RESULT", fields, indexes, digest))
    return checks


def _indexes_of(texts: list[str], text: str, used: Collection[int] = ()) -> list[int]:
    """Where a message is in ``texts``, so a masked version can replace it.

    The last unused entry equal to it; else the last run of consecutive unused
    entries that together make it up (a message whose content is a list of text
    parts can arrive as one entry per part). Empty when it isn't there.
    """
    for i in range(len(texts) - 1, -1, -1):
        if texts[i] == text and i not in used:
            return [i]
    for end in range(len(texts), 0, -1):
        joined = ""
        for start in range(end - 1, -1, -1):
            if start in used:
                break
            joined = texts[start] + joined
            if joined == text:
                return list(range(start, end))
            if len(joined) > len(text):
                break
    return []


def withheld_tools(check: Check, result: InspectResult) -> set[str]:
    """For a TOOL_DEFINITIONS check: the tools to keep from the model (none in monitor mode)."""
    if check.phase != "TOOL_DEFINITIONS":
        return set()
    return withheld_tool_names(result, check.fields.get("tools") or [])


@dataclass(frozen=True)
class Outcome:
    """What one firewall answer means for the LiteLLM request. All None and empty: go on unchanged."""

    #: The firewall stopped this step (a tool definitions check: it withheld tools).
    stopped: bool = False
    #: Stop the whole request with this reason.
    blocked_reason: str | None = None
    #: Send this instead of the checked text: the masked text, or what stands in for a stopped tool result.
    new_text: str | None = None
    #: Take these tools out of the request.
    withheld: frozenset[str] = frozenset()


def outcome_of(check: Check, result: InspectResult) -> Outcome:
    """The firewall's decision as one of the things LiteLLM can do.

    The service can't wait for a person to verify or for an approval, so it never says it can: those follow the
    decision as any other stop. LiteLLM can't go on with an empty list of tools or put a text in place of a tool
    call, so those block the request.
    """
    d = decide(result, phase=check.phase)
    if check.phase == "TOOL_DEFINITIONS":
        withheld = withheld_tools(check, result)
        everything = {t["name"] for t in check.fields.get("tools") or []} <= withheld
        reason = d.reply or result.reply_or(DEFAULT_SAFE_REPLY) if everything or d.stop_turn else None
        return Outcome(bool(withheld) or not d.proceed, reason, withheld=frozenset(withheld))
    if d.proceed:
        masked = None if result.enforced is False else result.redacted_text
        # Masked, but nowhere to put it: sending the request on would send the unmasked text.
        reason = UNPLACED_REASON if masked is not None and not check.text_indexes else None
        return Outcome(blocked_reason=reason, new_text=masked)
    if check.phase == "TOOL_RESULT" and check.text_indexes and d.tool_result and not d.stop_turn:
        return Outcome(True, new_text=d.tool_result)
    return Outcome(True, d.reply or d.tool_result or DEFAULT_SAFE_REPLY)


def check_cache_key(check: Check, session_id: str, fields: Mapping[str, Any]) -> str | None:
    """The key under which a check that passed is remembered, or None for a check that never is.

    A SHA-256 over the JSON list [phase, session id, subject id, policy name, profile, value], where
    ``fields`` holds the resolved subject, policy and profile (:func:`common_fields`) and the value is
    the exact text of one user message, a tool result's digest or a tool set's fingerprint. The text
    is not normalised and its place in the history is not part of the key, so the same message in
    the same conversation, for the same person, policy and profile, is the same key; anything else
    differing misses.
    """
    if check.phase == "USER_INPUT" and check.per_message:
        value = check.fields["text"]
    elif check.phase == "TOOL_RESULT" and check.digest:
        value = check.digest
    elif check.phase == "TOOL_DEFINITIONS":
        value = tools_fingerprint(check.fields["tools"])
    else:
        return None
    parts = [check.phase, session_id, fields.get("subject_id"), fields.get("policy_name"), fields.get("profile"), value]
    return hashlib.sha256(json.dumps(parts, default=str).encode()).hexdigest()


def may_remember(check: Check, result: InspectResult) -> bool:
    """True when this result can be remembered, so the same check is skipped later in the conversation.

    A user message only on an enforced plain ALLOW: nothing masked and no FLAG. A tool set or tool result when
    nothing is stopped, withheld or masked. Everything else is checked again on every request.
    """
    if outcome_of(check, result) != Outcome():
        return False
    return check.phase != "USER_INPUT" or (result.enforced is not False and result.action == "ALLOW")


def combine(body: Mapping[str, Any], results: list[tuple[Check, InspectResult]]) -> GuardrailResponse:
    """One guardrail answer from all the checks: the first that blocks wins, then withheld tools and changed texts."""
    outcomes = [(check, outcome_of(check, result)) for check, result in results]
    for _, outcome in outcomes:
        if outcome.blocked_reason is not None:
            return GuardrailResponse("BLOCKED", blocked_reason=outcome.blocked_reason)
    withheld = {name for _, outcome in outcomes for name in outcome.withheld}
    tools = [t for t in body.get("tools") or [] if _tool_name(t) not in withheld] if withheld else None
    texts = [str(t) for t in body.get("texts") or []]
    rewritten: set[int] = set()
    for check, outcome in outcomes:
        if outcome.new_text is None:
            continue
        if rewritten & set(check.text_indexes):
            if outcome.stopped:
                # The entry already holds the masked text of every message, this result included.
                return GuardrailResponse("BLOCKED", blocked_reason=UNPLACED_REASON)
            continue
        first, rest = check.text_indexes[0], check.text_indexes[1:]
        texts[first] = outcome.new_text
        for i in rest:
            texts[i] = ""
        rewritten.update(check.text_indexes)
    # The same text elsewhere in the request: it can't be told which entry is the stopped result.
    if any(o.stopped and o.new_text is not None and c.fields["text"] in texts for c, o in outcomes):
        return GuardrailResponse("BLOCKED", blocked_reason=UNPLACED_REASON)
    if rewritten or tools is not None:
        return GuardrailResponse("GUARDRAIL_INTERVENED", texts=texts if rewritten else None, tools=tools)
    return GuardrailResponse("NONE")
