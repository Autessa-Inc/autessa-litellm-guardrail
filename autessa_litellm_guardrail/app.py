# Copyright 2026 Autessa, Inc.
# SPDX-License-Identifier: Apache-2.0
"""The HTTP service: LiteLLM's Generic Guardrail API in front of the Autessa firewall."""

from __future__ import annotations

import hmac
import logging
import os
import time
from collections import OrderedDict
from collections.abc import Callable
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse

from autessa.core import AuthError, AutessaError, BudgetError, PermissionDeniedError
from autessa.firewall import (
    AsyncFirewall,
    InspectResult,
    check_conversation_id,
    fail_mode_applies,
    is_signed_session_id,
)

from . import __version__
from .mapping import (
    SESSION_HEADER,
    GuardrailResponse,
    Settings,
    check_cache_key,
    combine,
    common_fields,
    may_remember,
    new_session_id,
    outcome_of,
    plan_checks,
    session_header,
)

__all__ = ["create_app", "settings_from_env", "GUARDRAIL_PATH"]

GUARDRAIL_PATH = "/beta/litellm_basic_guardrail_api"
logger = logging.getLogger("autessa_litellm_guardrail")


_TRUE = ("1", "true", "yes", "on")
_FALSE = ("0", "false", "no", "off")


def _flag(name: str, default: bool) -> bool:
    """A true/false setting. Any other value stops the service: a typo must not quietly turn a check off."""
    value = os.environ.get(name)
    if value is None or value.strip() == "":
        return default
    if value.strip().lower() in _TRUE:
        return True
    if value.strip().lower() in _FALSE:
        return False
    raise ValueError(f"{name} must be true or false. Got {value[:64]!r}.")


def _names(name: str) -> frozenset[str]:
    """A comma-separated list of names."""
    return frozenset(n.strip() for n in os.environ.get(name, "").split(",") if n.strip())


def _tool_types() -> dict[str, str]:
    types: dict[str, str] = {}
    for entry in sorted(_names("AUTESSA_TOOL_TYPES")):
        tool, _, kind = (part.strip() for part in entry.partition("="))
        if not tool or not kind:
            raise ValueError(f"AUTESSA_TOOL_TYPES must be tool=TYPE pairs, separated by commas. Got {entry[:64]!r}.")
        types[tool] = kind
    return types


def settings_from_env() -> Settings:
    """Settings from environment variables (see the README).

    Raises:
        ValueError: A setting has a value the service doesn't know, such as an unknown profile.
    """
    scope = os.environ.get("AUTESSA_INPUT_SCOPE", "user")
    return Settings(
        policy_name=os.environ.get("AUTESSA_POLICY_NAME") or None,
        profile=os.environ.get("AUTESSA_PROFILE") or None,
        allowed_policies=_names("AUTESSA_ALLOWED_POLICIES"),
        input_scope=scope,
        check_tools=_flag("AUTESSA_CHECK_TOOLS", True),
        check_tool_calls=_flag("AUTESSA_CHECK_TOOL_CALLS", True),
        check_tool_results=_flag("AUTESSA_CHECK_TOOL_RESULTS", True),
        fail_open=_flag("AUTESSA_FAIL_OPEN", False),
        tool_server=os.environ.get("AUTESSA_TOOL_SERVER", "litellm"),
        gated_tools=_names("AUTESSA_GATED_TOOLS"),
        sensitive_tools=_names("AUTESSA_SENSITIVE_TOOLS"),
        tool_types=_tool_types(),
    )


#: How long a check that passed is remembered. After this it is sent to the firewall again.
CHECK_CACHE_TTL_SECONDS = 15 * 60
#: How many checks are remembered at most; the least recently used are forgotten first.
CHECK_CACHE_SIZE = 16384


class CheckCache:
    """Remembers checks that already passed in a conversation, so each is sent to the firewall once.

    One in-process, bounded LRU, shared by tool sets, tool results and user messages. It keeps only
    keys (hashes, see :func:`~autessa_litellm_guardrail.mapping.check_cache_key`), never the text.
    An entry is forgotten ``ttl`` seconds after it was added, however often it is used.
    """

    def __init__(
        self,
        size: int = CHECK_CACHE_SIZE,
        ttl: float = CHECK_CACHE_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._expires: OrderedDict[str, float] = OrderedDict()
        self._size = size
        self._ttl = ttl
        self._clock = clock

    def seen(self, key: str) -> bool:
        expires = self._expires.get(key)
        if expires is None:
            return False
        if self._clock() >= expires:
            del self._expires[key]
            return False
        self._expires.move_to_end(key)
        return True

    def add(self, key: str) -> None:
        self._expires[key] = self._clock() + self._ttl
        self._expires.move_to_end(key)
        while len(self._expires) > self._size:
            self._expires.popitem(last=False)


def refused_message(err: Exception) -> str:
    """The error for a check ``AUTESSA_FAIL_OPEN`` can't skip, saying what to fix."""
    code = err.code if isinstance(err, AutessaError) else ""
    if code == "BAD_RESPONSE":
        what = "The Autessa firewall gave an answer that could not be read"
    elif code.startswith("SESSION_") and code != "SESSION_START_NOT_ALLOWED":
        what = "The Autessa firewall did not accept the session"
    elif isinstance(err, (AuthError, PermissionDeniedError)):
        what = "The Autessa firewall did not accept the key in AUTESSA_API_KEY"
    elif isinstance(err, BudgetError):
        what = "The Autessa account is out of credit"
    elif isinstance(err, AutessaError) and err.status:
        what = "The Autessa firewall refused the check"
    else:
        what = "The Autessa firewall check could not be sent"
    return f"{what}, so the request was stopped (AUTESSA_FAIL_OPEN covers only an unreachable Autessa): {err}"


def _header_is_wrong(err: Exception, session_id: str) -> bool:
    """True when Autessa refused the caller's own session header: another person's conversation, or a bad signed id."""
    if not isinstance(err, AutessaError):
        return False
    return err.code == "SESSION_SUBJECT_MISMATCH" or (
        is_signed_session_id(session_id) and err.code.startswith("SESSION_") and err.status in (400, 403)
    )


def _header_refused(err: Exception) -> JSONResponse:
    """BLOCKED, not an error status: LiteLLM's ``fail_on_error: false`` lets a request through on an error."""
    reason = f"The {SESSION_HEADER} header can't be used: {err}"
    logger.error("Request stopped. %s", reason)
    return JSONResponse(GuardrailResponse("BLOCKED", blocked_reason=reason).to_dict())


def _bearer(authorization: str | None) -> str | None:
    if not authorization:
        return None
    parts = authorization.split(" ", 1)
    return parts[1].strip() if len(parts) == 2 and parts[0].lower() == "bearer" else authorization.strip()


UNAUTHENTICATED_ERROR = (
    "GUARDRAIL_API_KEY is not set, so anyone who can reach this service could use it. "
    "Set GUARDRAIL_API_KEY to a long random string and give LiteLLM the same value. "
    "If the service is reachable only by LiteLLM and you want no key, set GUARDRAIL_ALLOW_UNAUTHENTICATED=true."
)


def create_app(
    *,
    firewall: Any = None,
    settings: Settings | None = None,
    shared_key: str | None = None,
    allow_unauthenticated: bool | None = None,
    check_cache: CheckCache | None = None,
) -> FastAPI:
    """Build the service.

    Args:
        firewall: An ``AsyncFirewall`` (made from ``AUTESSA_API_KEY`` when left out).
        settings: Defaults to :func:`settings_from_env`.
        shared_key: The key LiteLLM must send (``GUARDRAIL_API_KEY`` by default).
            Requests without it get 401.
        allow_unauthenticated: Run without a key (``GUARDRAIL_ALLOW_UNAUTHENTICATED``
            by default). Without a key and without this, the service refuses to start.
        check_cache: Where checks that passed are remembered (a new :class:`CheckCache` by default).

    Raises:
        RuntimeError: No key is set and running without one is not allowed.
    """
    cfg = settings or settings_from_env()
    key = shared_key if shared_key is not None else os.environ.get("GUARDRAIL_API_KEY")
    key = key or None
    if allow_unauthenticated is None:
        allow_unauthenticated = _flag("GUARDRAIL_ALLOW_UNAUTHENTICATED", False)
    if key is None and not allow_unauthenticated:
        raise RuntimeError(UNAUTHENTICATED_ERROR)
    if key is None:
        logger.warning("Running without GUARDRAIL_API_KEY: every request is accepted.")
    state: dict[str, Any] = {"firewall": firewall, "checks": check_cache if check_cache is not None else CheckCache()}

    def _firewall() -> Any:
        if state["firewall"] is None:
            state["firewall"] = AsyncFirewall()
            state["owned"] = True
        return state["firewall"]

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        _firewall()
        yield
        if state.get("owned"):
            await state["firewall"].aclose()

    app = FastAPI(title="Autessa guardrail for LiteLLM", version=__version__, lifespan=lifespan)

    def _authorize(x_api_key: str | None, authorization: str | None, api_key: str | None) -> None:
        if not key:
            return
        for candidate in (x_api_key, api_key, _bearer(authorization)):
            if candidate and hmac.compare_digest(candidate.encode(), key.encode()):
                return
        raise HTTPException(status_code=401, detail="Missing or wrong guardrail key.")

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.post(GUARDRAIL_PATH)
    async def guardrail(
        request: Request,
        x_api_key: str | None = Header(default=None),
        api_key: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> JSONResponse:
        _authorize(x_api_key, authorization, api_key)
        try:
            body = await request.json()
        except ValueError:
            raise HTTPException(status_code=400, detail="The body must be JSON.") from None
        if not isinstance(body, dict):
            raise HTTPException(status_code=400, detail="The body must be a JSON object.")
        fw = _firewall()
        header = session_header(body)
        if header is None:
            session_id = new_session_id()
            logger.warning(
                "No %s header, so this request is checked as a conversation of its own: nothing carries over to or "
                "from other requests. Send the header with your conversation id.",
                SESSION_HEADER,
            )
        else:
            session_id = header
            try:
                check_conversation_id(session_id)
            except AutessaError as err:
                return _header_refused(err)
        fields = common_fields(body, cfg)
        shared = {k: v for k, v in fields.items() if v is not None}
        cache: CheckCache = state["checks"]
        results: list[tuple[Any, InspectResult]] = []
        for check in plan_checks(body, cfg):
            # Every later model request in the conversation sends the same history (and tools) again.
            cache_key = check_cache_key(check, session_id, fields) if header is not None else None
            # The newest user message is always checked, even when the same text passed before.
            if cache_key is not None and not check.newest and cache.seen(cache_key):
                continue
            try:
                result = await fw.inspect(session_id, check.phase, **shared, **check.fields)
            except (AutessaError, ValueError, TimeoutError) as err:
                if _header_is_wrong(err, session_id):
                    return _header_refused(err)
                if not fail_mode_applies(err):
                    # Never skipped, whatever AUTESSA_FAIL_OPEN says. A 500 is not one of the codes LiteLLM's
                    # unreachable_fallback covers, so LiteLLM stops the request (unless fail_on_error is false).
                    message = refused_message(err)
                    logger.error("Autessa firewall check failed (%s): %s", check.phase, message)
                    return JSONResponse(status_code=500, content={"detail": message})
                problem = f"The Autessa firewall could not be reached: {err}"
                if cfg.fail_open:
                    logger.error(
                        "Autessa firewall check skipped (%s), because AUTESSA_FAIL_OPEN is on: %s", check.phase, problem
                    )
                    continue
                logger.error("Autessa firewall check failed (%s): %s", check.phase, problem)
                # A 502 lets LiteLLM's unreachable_fallback and fail_on_error decide (both fail closed by default).
                return JSONResponse(status_code=502, content={"detail": problem})
            outcome = outcome_of(check, result)
            if outcome.stopped:
                logger.info(
                    "Autessa firewall stopped %s %s: %s (event %s).",
                    check.phase,
                    check.fields.get("tool_name") or "",
                    ", ".join(result.reasons or []) or result.action,
                    result.event_id,
                )
            # Only what passed is skipped next time (see may_remember). A check that failed never gets here.
            if cache_key is not None and may_remember(check, result):
                cache.add(cache_key)
            results.append((check, result))
            if outcome.blocked_reason is not None:
                break
        return JSONResponse(combine(body, results).to_dict())

    return app


def main() -> None:
    """Run the service with uvicorn (``autessa-litellm-guardrail``)."""
    import uvicorn

    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"))
    try:
        app = create_app()
    except (RuntimeError, ValueError) as err:
        raise SystemExit(f"autessa-litellm-guardrail did not start: {err}") from None
    uvicorn.run(app, host=os.environ.get("HOST", "0.0.0.0"), port=int(os.environ.get("PORT", "8080")))
