"""
main.py

FastAPI application entrypoint. Wires together:

    Agent -> /request -> PolicyEngine -> log_decision -> RequestResponse
    Agent -> /simulate-execution -> consume stored ALLOW (once) -> executor
    Operator -> /logs -> read-only view of stored decisions (admin key)

No route calls the executor directly from a freshly-computed decision —
execution always goes through a stored, looked-up log entry, so the
gateway's own audit trail is the single source of truth for "was this
actually allowed".

Every agent route is authenticated (see app/auth.py). The agent's
identity comes from its API key, never from the request body. An ALLOW
can be executed only once, only before it expires, only by the agent
that requested it, and only with the exact params that were approved.
"""

from __future__ import annotations

import logging

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware

from app import database
from app.auth import require_admin, require_agent
from app.executor import ExecutionBlockedError, simulate_execution
from app.models import (
    AgentRequest,
    Decision,
    ExecutionRequest,
    ExecutionResult,
    LogEntry,
    RequestResponse,
)
from app.policy_engine import policy_engine

logger = logging.getLogger("gateway")
logging.basicConfig(level=logging.INFO)

app = FastAPI(
    title="AI Agent Execution Gateway",
    description=(
        "Middleware that sits between AI agents and real-world tool "
        "execution, enforcing policy, scoring risk, and logging every "
        "decision before anything is allowed to run."
    ),
    version="0.2.0",
)

# CORS left permissive for local MVP/demo use. Lock this down to known
# origins before any production deployment.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health", tags=["meta"])
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/request", response_model=RequestResponse, tags=["gateway"])
def submit_request(
    payload: AgentRequest,
    caller_agent_id: str = Depends(require_agent),
) -> RequestResponse:
    """Primary gateway endpoint. An agent submits an intended action;
    the policy engine evaluates it; the decision is logged and returned.
    No execution happens here — this endpoint only decides."""

    if payload.agent_id is not None and payload.agent_id != caller_agent_id:
        logger.warning(
            "SECURITY_EVENT agent_id_mismatch key_agent=%s claimed_agent=%s",
            caller_agent_id,
            payload.agent_id,
        )
        raise HTTPException(
            status_code=403,
            detail="agent_id in the request does not match the API key's agent.",
        )
    payload.agent_id = caller_agent_id

    decision = policy_engine.evaluate(payload)

    if decision.is_security_event:
        logger.warning(
            "SECURITY_EVENT agent_id=%s tool_name=%s flags=%s",
            caller_agent_id,
            payload.tool_name,
            decision.flags,
        )

    log_entry = database.log_decision(
        agent_id=caller_agent_id,
        prompt=payload.prompt,
        tool_name=payload.tool_name,
        action_type=payload.action_type,
        params=payload.params,
        decision=decision,
    )

    return RequestResponse(
        request_id=log_entry.request_id,
        decision=decision.decision,
        risk_score=decision.risk_score,
        reason=decision.reason,
        params_hash=log_entry.params_hash,
        expires_at=log_entry.expires_at,
    )


@app.get(
    "/logs",
    response_model=list[LogEntry],
    tags=["gateway"],
    dependencies=[Depends(require_admin)],
)
def get_logs(
    limit: int = Query(default=200, ge=1, le=1000),
    agent_id: str | None = Query(default=None),
    security_events_only: bool = Query(default=False),
) -> list[LogEntry]:
    """Returns stored request logs, most recent first. Supports basic
    filtering by agent_id and by security-event status. Admin key only:
    logs contain every prompt ever submitted."""

    return database.get_logs(
        limit=limit, agent_id=agent_id, security_events_only=security_events_only
    )


@app.post("/simulate-execution", response_model=ExecutionResult, tags=["gateway"])
def simulate(
    payload: ExecutionRequest,
    caller_agent_id: str = Depends(require_agent),
) -> ExecutionResult:
    """Executes (in simulation) a previously evaluated request, looked
    up by request_id. Execution only proceeds if the stored decision
    was ALLOW, has not expired, has not been used before, belongs to the
    calling agent, and (if params are sent) the params match exactly."""

    log_entry = database.get_log_by_request_id(payload.request_id)
    # Another agent's request_id is reported as not found, so request
    # ids can't be probed across agents.
    if log_entry is None or log_entry.agent_id != caller_agent_id:
        raise HTTPException(status_code=404, detail="request_id not found")

    if log_entry.decision != Decision.ALLOW:
        raise HTTPException(
            status_code=403,
            detail=(
                f"Execution refused: request_id {payload.request_id} has "
                f"decision '{log_entry.decision.value}', not ALLOW."
            ),
        )

    if payload.params is not None:
        _, presented_hash = database.canonical_params(payload.params)
        if presented_hash != log_entry.params_hash:
            logger.warning(
                "SECURITY_EVENT params_mismatch agent_id=%s request_id=%s",
                caller_agent_id,
                payload.request_id,
            )
            raise HTTPException(
                status_code=409,
                detail="Execution refused: params differ from the params that were approved.",
            )

    if not database.consume_grant(payload.request_id, caller_agent_id):
        current = database.get_log_by_request_id(payload.request_id)
        if current is not None and current.consumed_at is not None:
            raise HTTPException(
                status_code=409,
                detail="Execution refused: this approval has already been used.",
            )
        raise HTTPException(
            status_code=403,
            detail="Execution refused: this approval has expired. Submit a new request.",
        )

    try:
        result = simulate_execution(log_entry)
    except ExecutionBlockedError as exc:
        # Defense in depth: should be unreachable given the checks above.
        database.record_execution(
            payload.request_id, {"executed": False, "error": str(exc)}
        )
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001 — record, then surface
        database.record_execution(
            payload.request_id,
            {"executed": False, "error": f"{type(exc).__name__}: {exc}"},
        )
        raise HTTPException(status_code=500, detail="Execution failed.") from exc

    database.record_execution(payload.request_id, result.model_dump())
    return result
