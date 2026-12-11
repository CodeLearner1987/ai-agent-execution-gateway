"""
auth.py

API key authentication for the gateway.

Two kinds of caller:

- **Agents** authenticate with a per-agent key. The gateway derives the
  caller's ``agent_id`` from the key itself, so an agent can no longer
  claim to be some other agent by typing a different ``agent_id``.
- **Operators** authenticate with a single admin key, which is required
  for ``GET /logs`` (logs contain every prompt ever submitted).

Configuration (environment variables, read on every request so a
Railway variable change takes effect after a restart with no code
change):

    GATEWAY_AGENT_KEYS="agent-007:long-random-key-1,agent-ops:long-random-key-2"
    GATEWAY_ADMIN_KEY="another-long-random-key"

Keys are sent in the ``X-API-Key`` header.

Fail-closed: if no agent keys are configured, agent endpoints return
503 instead of running unauthenticated. If no admin key is configured,
``/logs`` returns 503. Nothing is ever open by default.
"""

from __future__ import annotations

import hmac
import os

from fastapi import Header, HTTPException, status

API_KEY_HEADER = "X-API-Key"


def _load_agent_keys() -> dict[str, str]:
    """Parse GATEWAY_AGENT_KEYS into {api_key: agent_id}."""

    raw = os.getenv("GATEWAY_AGENT_KEYS", "")
    keys: dict[str, str] = {}
    for pair in raw.split(","):
        pair = pair.strip()
        if not pair:
            continue
        agent_id, sep, key = pair.partition(":")
        agent_id, key = agent_id.strip(), key.strip()
        if not sep or not agent_id or not key:
            # Malformed entries are ignored rather than half-trusted.
            continue
        keys[key] = agent_id
    return keys


def _match_agent(presented: str) -> str | None:
    """Return the agent_id for a presented key, comparing in constant
    time against every configured key."""

    match: str | None = None
    for key, agent_id in _load_agent_keys().items():
        if hmac.compare_digest(presented.encode(), key.encode()):
            match = agent_id
    return match


def require_agent(x_api_key: str | None = Header(default=None)) -> str:
    """FastAPI dependency: returns the authenticated agent_id."""

    if not _load_agent_keys():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Gateway has no agent keys configured (GATEWAY_AGENT_KEYS); refusing all agent requests.",
        )
    if not x_api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Missing {API_KEY_HEADER} header.",
        )
    agent_id = _match_agent(x_api_key)
    if agent_id is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key.",
        )
    return agent_id


def require_admin(x_api_key: str | None = Header(default=None)) -> None:
    """FastAPI dependency: allows the call only with the admin key."""

    admin_key = os.getenv("GATEWAY_ADMIN_KEY", "").strip()
    if not admin_key:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Gateway has no admin key configured (GATEWAY_ADMIN_KEY); /logs is disabled.",
        )
    if not x_api_key or not hmac.compare_digest(x_api_key.encode(), admin_key.encode()):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Admin API key required.",
        )
