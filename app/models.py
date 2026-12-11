"""
models.py

Pydantic schemas shared across the API layer, policy engine, executor,
and database layer. Keeping these in one place ensures the shape of a
"request" is consistent everywhere it's passed around.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field, field_validator


class ActionType(str, Enum):
    """Known action types. Anything outside this enum is still accepted
    (action_type is a free-form string at the API boundary) but these
    are the values the policy engine treats as first-class."""

    READ = "read"
    WRITE = "write"
    DELETE = "delete"
    TRANSFER = "transfer"
    SEND = "send"
    UPDATE = "update"
    EXECUTE = "execute"
    OTHER = "other"


class Decision(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    REVIEW = "REVIEW"


# ---------------------------------------------------------------------------
# /request
# ---------------------------------------------------------------------------

class AgentRequest(BaseModel):
    """Inbound payload from an AI agent asking permission to act.

    ``agent_id`` is optional: the gateway takes the caller's identity
    from its API key. If an ``agent_id`` is sent anyway it must match
    the key's agent, or the request is rejected.

    ``params`` are the exact arguments the tool will be called with.
    They are stored with the decision and hashed; execution later runs
    with these stored params only, so an agent cannot get approval for
    one set of arguments and then execute with another.
    """

    agent_id: Optional[str] = Field(default=None, min_length=1, max_length=128)
    prompt: str = Field(..., min_length=1, max_length=8000)
    tool_name: str = Field(..., min_length=1, max_length=128)
    action_type: str = Field(..., min_length=1, max_length=64)
    params: dict[str, Any] = Field(default_factory=dict)
    metadata: Optional[dict[str, Any]] = None

    @field_validator("tool_name", "action_type")
    @classmethod
    def _strip_and_require_nonempty(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("field cannot be blank")
        return v

    @field_validator("agent_id")
    @classmethod
    def _strip_agent_id(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        v = v.strip()
        if not v:
            raise ValueError("field cannot be blank")
        return v


class PolicyDecision(BaseModel):
    """Result of running an AgentRequest through the policy engine."""

    decision: Decision
    risk_score: int = Field(..., ge=0, le=100)
    reason: str
    flags: list[str] = Field(default_factory=list)
    is_security_event: bool = False


class RequestResponse(BaseModel):
    """What POST /request returns to the caller."""

    request_id: str
    decision: Decision
    risk_score: int
    reason: str
    params_hash: str
    # Only set for ALLOW: the approval must be used before this time.
    expires_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# /logs
# ---------------------------------------------------------------------------

class LogEntry(BaseModel):
    id: int
    request_id: str
    timestamp: datetime
    agent_id: str
    prompt: str
    tool_name: str
    action_type: str
    decision: Decision
    risk_score: int
    reason: str
    is_security_event: bool = False
    params: dict[str, Any] = Field(default_factory=dict)
    params_hash: str = ""
    expires_at: Optional[datetime] = None
    consumed_at: Optional[datetime] = None
    execution_result: Optional[dict[str, Any]] = None

    class Config:
        from_attributes = True


# ---------------------------------------------------------------------------
# /simulate-execution
# ---------------------------------------------------------------------------

class ExecutionRequest(BaseModel):
    """A client supplies the request_id of a previously evaluated request.
    The executor looks up that decision and only runs if it was ALLOW,
    unexpired, and not already used.

    ``params`` is optional. If sent, it must exactly match the params
    that were approved; execution always uses the stored params."""

    request_id: str
    params: Optional[dict[str, Any]] = None


class ExecutionResult(BaseModel):
    request_id: str
    executed: bool
    output: Optional[dict[str, Any]] = None
    message: str


def utcnow() -> datetime:
    return datetime.now(timezone.utc)
