"""AgentPay MVP: agent credentials, payment intents and human approval.

This module does not sign or broadcast blockchain transactions. APPROVED
means human-approved for a future execution adapter, never paid/settled.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Iterator, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import BaseModel, Field, field_validator

router = APIRouter(prefix="/agentpay", tags=["agentpay"])
DB_PATH = Path(os.getenv("AGENTPAY_DB_PATH", "data/agentpay.db"))
ADDRESS_RE = re.compile(r"^0x[a-fA-F0-9]{40}$")
MAX_PAYMENT = Decimal("1000.00")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def _connect() -> Iterator[sqlite3.Connection]:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS agentpay_agents (
                agent_id TEXT PRIMARY KEY,
                token_hash TEXT NOT NULL,
                active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                revoked_at TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS agentpay_payments (
                payment_id TEXT PRIMARY KEY,
                idempotency_key TEXT NOT NULL UNIQUE,
                agent_id TEXT NOT NULL,
                recipient TEXT NOT NULL,
                amount TEXT NOT NULL,
                asset TEXT NOT NULL,
                network TEXT NOT NULL,
                purpose TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('REQUESTED','APPROVED','REJECTED')),
                created_at TEXT NOT NULL,
                reviewed_at TEXT,
                review_note TEXT,
                FOREIGN KEY(agent_id) REFERENCES agentpay_agents(agent_id)
            )
        """)
        conn.commit()
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _admin_auth(authorization: str | None) -> None:
    expected = os.getenv("AGENTPAY_ADMIN_API_KEY")
    if not expected:
        raise HTTPException(status_code=503, detail="AGENTPAY_ADMIN_API_KEY is not configured")
    prefix = "Bearer "
    supplied = authorization or ""
    if not supplied.startswith(prefix) or not hmac.compare_digest(supplied[len(prefix):], expected):
        raise HTTPException(status_code=401, detail="Invalid administrator credential")


def require_admin(authorization: str | None = Header(default=None)) -> None:
    _admin_auth(authorization)


def require_agent(
    x_agent_id: str = Header(min_length=1, max_length=128),
    x_agent_token: str = Header(min_length=32, max_length=256),
) -> str:
    token_hash = hashlib.sha256(x_agent_token.encode("utf-8")).hexdigest()
    with _connect() as conn:
        row = conn.execute(
            "SELECT token_hash, active FROM agentpay_agents WHERE agent_id=?",
            (x_agent_id,),
        ).fetchone()
    if row is None or not row["active"] or not hmac.compare_digest(row["token_hash"], token_hash):
        raise HTTPException(status_code=401, detail="Invalid or revoked agent credential")
    return x_agent_id


class AgentRegistration(BaseModel):
    agent_id: str = Field(min_length=1, max_length=128)

    @field_validator("agent_id")
    @classmethod
    def clean_agent_id(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("agent_id must not be blank")
        return value


class PaymentCreate(BaseModel):
    agent_id: str = Field(min_length=1, max_length=128)
    recipient: str
    amount: str
    purpose: str = Field(min_length=3, max_length=500)
    asset: Literal["USDC"] = "USDC"
    network: Literal["base-sepolia"] = "base-sepolia"
    idempotency_key: str = Field(min_length=8, max_length=128)

    @field_validator("agent_id", "purpose", "idempotency_key")
    @classmethod
    def strip_text(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("must not be blank")
        return value

    @field_validator("recipient")
    @classmethod
    def validate_recipient(cls, value: str) -> str:
        value = value.strip()
        if not ADDRESS_RE.fullmatch(value):
            raise ValueError("recipient must be a valid 20-byte EVM address")
        return value

    @field_validator("amount")
    @classmethod
    def validate_amount(cls, value: str) -> str:
        try:
            amount = Decimal(value)
        except (InvalidOperation, TypeError):
            raise ValueError("amount must be a decimal string") from None
        if not amount.is_finite() or amount <= 0 or amount > MAX_PAYMENT:
            raise ValueError("amount must be greater than 0 and no more than 1000 USDC")
        if amount.as_tuple().exponent < -2:
            raise ValueError("USDC amount may have at most 2 decimal places")
        return format(amount.quantize(Decimal("0.01")), "f")


class PaymentReview(BaseModel):
    note: str = Field(default="", max_length=500)


def _public(row: sqlite3.Row) -> dict:
    return {key: row[key] for key in row.keys()}


@router.post("/admin/agents", dependencies=[Depends(require_admin)], status_code=201)
def register_agent(payload: AgentRegistration) -> dict:
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    try:
        with _connect() as conn:
            conn.execute(
                "INSERT INTO agentpay_agents(agent_id,token_hash,active,created_at) VALUES(?,?,1,?)",
                (payload.agent_id, token_hash, _now()),
            )
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="agent_id already exists") from None
    # The plaintext credential is returned exactly once and is never stored.
    return {"agent_id": payload.agent_id, "agent_token": token, "status": "ACTIVE"}


@router.get("/admin/agents", dependencies=[Depends(require_admin)])
def list_agents() -> list[dict]:
    with _connect() as conn:
        rows = conn.execute(
            "SELECT agent_id, active, created_at, revoked_at FROM agentpay_agents ORDER BY created_at DESC"
        ).fetchall()
    return [_public(row) for row in rows]


@router.post("/admin/agents/{agent_id}/revoke", dependencies=[Depends(require_admin)])
def revoke_agent(agent_id: str) -> dict:
    with _connect() as conn:
        cur = conn.execute(
            "UPDATE agentpay_agents SET active=0, revoked_at=? WHERE agent_id=? AND active=1",
            (_now(), agent_id),
        )
    if cur.rowcount != 1:
        raise HTTPException(status_code=404, detail="Active agent not found")
    return {"agent_id": agent_id, "status": "REVOKED"}


@router.post("/payments", dependencies=[], status_code=201)
def create_payment(
    payload: PaymentCreate,
    authenticated_agent_id: str = Depends(require_agent),
) -> dict:
    if payload.agent_id != authenticated_agent_id:
        raise HTTPException(status_code=403, detail="agent_id does not match authenticated agent")
    payment_id = str(uuid.uuid4())
    try:
        with _connect() as conn:
            conn.execute(
                """INSERT INTO agentpay_payments
                (payment_id,idempotency_key,agent_id,recipient,amount,asset,network,
                 purpose,status,created_at)
                VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (payment_id, payload.idempotency_key, payload.agent_id,
                 payload.recipient, payload.amount, payload.asset, payload.network,
                 payload.purpose, "REQUESTED", _now()),
            )
            row = conn.execute(
                "SELECT * FROM agentpay_payments WHERE payment_id=?", (payment_id,)
            ).fetchone()
    except sqlite3.IntegrityError:
        with _connect() as conn:
            row = conn.execute(
                "SELECT * FROM agentpay_payments WHERE idempotency_key=?",
                (payload.idempotency_key,),
            ).fetchone()
        if row is None:
            raise HTTPException(status_code=409, detail="Payment request conflict")
        same_request = (
            row["agent_id"] == payload.agent_id
            and row["recipient"].lower() == payload.recipient.lower()
            and row["amount"] == payload.amount
            and row["asset"] == payload.asset
            and row["network"] == payload.network
            and row["purpose"] == payload.purpose
        )
        if not same_request:
            raise HTTPException(status_code=409, detail="Idempotency key was already used for a different payment")
    return _public(row)


@router.get("/payments/{payment_id}")
def get_payment(
    payment_id: str,
    authenticated_agent_id: str = Depends(require_agent),
) -> dict:
    with _connect() as conn:
        row = conn.execute(
            "SELECT * FROM agentpay_payments WHERE payment_id=? AND agent_id=?",
            (payment_id, authenticated_agent_id),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Payment not found")
    return _public(row)


@router.get("/admin/payments", dependencies=[Depends(require_admin)])
def list_payments(
    status: Literal["REQUESTED", "APPROVED", "REJECTED"] | None = None,
    limit: int = Query(default=100, ge=1, le=500),
) -> list[dict]:
    with _connect() as conn:
        if status:
            rows = conn.execute(
                "SELECT * FROM agentpay_payments WHERE status=? ORDER BY created_at DESC LIMIT ?",
                (status, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM agentpay_payments ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
    return [_public(row) for row in rows]


def _review(payment_id: str, status: str, note: str) -> dict:
    with _connect() as conn:
        cur = conn.execute(
            """UPDATE agentpay_payments
               SET status=?, reviewed_at=?, review_note=?
               WHERE payment_id=? AND status='REQUESTED'""",
            (status, _now(), note, payment_id),
        )
        if cur.rowcount != 1:
            row = conn.execute(
                "SELECT * FROM agentpay_payments WHERE payment_id=?", (payment_id,)
            ).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Payment not found")
            raise HTTPException(status_code=409, detail=f"Payment is already {row['status']}")
        row = conn.execute(
            "SELECT * FROM agentpay_payments WHERE payment_id=?", (payment_id,)
        ).fetchone()
    return _public(row)


@router.post("/admin/payments/{payment_id}/approve", dependencies=[Depends(require_admin)])
def approve_payment(payment_id: str, review: PaymentReview) -> dict:
    result = _review(payment_id, "APPROVED", review.note)
    result["execution_status"] = "NOT_SUBMITTED"
    return result


@router.post("/admin/payments/{payment_id}/reject", dependencies=[Depends(require_admin)])
def reject_payment(payment_id: str, review: PaymentReview) -> dict:
    return _review(payment_id, "REJECTED", review.note)
