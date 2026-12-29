"""
main.py

FastAPI application entrypoint. Existing execution-gateway routes remain
separate from AgentPay payment authorization and review routes.
"""
from __future__ import annotations

import logging
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware

from app import database
from app.agentpay import router as agentpay_router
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
    title="AI Agent Execution Gateway + AgentPay",
    description=(
        "Agent execution policy gateway and AgentPay payment-intent "
        "authorization service. AgentPay approvals do not broadcast funds."
    ),
    version="0.2.0",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(agentpay_router)


@app.get("/agentpay/dashboard", include_in_schema=False)
def agentpay_dashboard() -> FileResponse:
    dashboard = Path(__file__).resolve().parent.parent / "static" / "agentpay.html"
    return FileResponse(dashboard, media_type="text/html")


@app.get("/health", tags=["meta"])
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/request", response_model=RequestResponse, tags=["gateway"])
def submit_request(payload: AgentRequest) -> RequestResponse:
    decision = policy_engine.evaluate(payload)
    if decision.is_security_event:
        logger.warning(
            "SECURITY_EVENT agent_id=%s tool_name=%s flags=%s",
            payload.agent_id,
            payload.tool_name,
            decision.flags,
        )
    log_entry = database.log_decision(
        agent_id=payload.agent_id,
        prompt=payload.prompt,
        tool_name=payload.tool_name,
        action_type=payload.action_type,
        decision=decision,
    )
    return RequestResponse(
        request_id=log_entry.request_id,
        decision=decision.decision,
        risk_score=decision.risk_score,
        reason=decision.reason,
    )


@app.get("/logs", response_model=list[LogEntry], tags=["gateway"])
def get_logs(
    limit: int = Query(default=200, ge=1, le=1000),
    agent_id: str | None = Query(default=None),
    security_events_only: bool = Query(default=False),
) -> list[LogEntry]:
    return database.get_logs(
        limit=limit, agent_id=agent_id, security_events_only=security_events_only
    )


@app.post("/simulate-execution", response_model=ExecutionResult, tags=["gateway"])
def simulate(payload: ExecutionRequest) -> ExecutionResult:
    log_entry = database.get_log_by_request_id(payload.request_id)
    if log_entry is None:
        raise HTTPException(status_code=404, detail="request_id not found")
    if log_entry.decision != Decision.ALLOW:
        raise HTTPException(
            status_code=403,
            detail=(
                f"Execution refused: request_id {payload.request_id} has "
                f"decision '{log_entry.decision.value}', not ALLOW."
            ),
        )
    try:
        return simulate_execution(log_entry)
    except ExecutionBlockedError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
