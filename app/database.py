"""
database.py

Storage layer for the gateway.

Default backend: SQLite (file-based, zero-config, ships working out of
the box). Optional backend: Supabase (Postgres) — enabled automatically
when SUPABASE_URL and SUPABASE_KEY are present in the environment.

Both backends implement the same small interface so the API layer
never needs to know which one is active:

    insert_log          record a decision (every request, any outcome)
    consume_grant       atomically mark an ALLOW as used (single-use)
    record_execution    attach what actually ran to the log entry
    fetch_logs          read the audit trail
    get_by_request_id   look up one entry

Approvals ("grants") are single-use and expire. ``consume_grant`` is a
single conditional UPDATE, so two concurrent execution attempts on the
same request_id can never both succeed.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterator, Mapping, Optional

from app.models import Decision, LogEntry, PolicyDecision, utcnow

DB_PATH = Path(os.getenv("GATEWAY_DB_PATH", "data/gateway.db"))

SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_KEY = os.getenv("SUPABASE_KEY")
SUPABASE_TABLE = os.getenv("SUPABASE_TABLE", "gateway_logs")

USE_SUPABASE = bool(SUPABASE_URL and SUPABASE_KEY)

DEFAULT_GRANT_TTL_SECONDS = 300


def grant_ttl_seconds() -> int:
    """How long an ALLOW stays usable. Read per call so it can be tuned
    with an environment variable (GATEWAY_GRANT_TTL_SECONDS)."""

    try:
        ttl = int(os.getenv("GATEWAY_GRANT_TTL_SECONDS", DEFAULT_GRANT_TTL_SECONDS))
    except ValueError:
        ttl = DEFAULT_GRANT_TTL_SECONDS
    return max(ttl, 1)


def _ts(dt: datetime) -> str:
    # Fixed-width ISO format so SQLite string comparison orders correctly.
    return dt.isoformat(timespec="microseconds")


def canonical_params(params: Mapping[str, Any] | None) -> tuple[str, str]:
    """Return (canonical JSON, sha256 hex) for a params dict. Key order
    and whitespace never change the hash."""

    canonical = json.dumps(params or {}, sort_keys=True, separators=(",", ":"), default=str)
    return canonical, hashlib.sha256(canonical.encode()).hexdigest()


def _row_to_entry(row: Mapping[str, Any]) -> LogEntry:
    row = dict(row)
    params = row.get("params")
    if isinstance(params, str):
        params = json.loads(params or "{}")
    result = row.get("execution_result")
    if isinstance(result, str):
        result = json.loads(result)
    return LogEntry(
        id=row.get("id") or 0,
        request_id=row["request_id"],
        timestamp=row["timestamp"],
        agent_id=row["agent_id"],
        prompt=row["prompt"],
        tool_name=row["tool_name"],
        action_type=row["action_type"],
        decision=Decision(row["decision"]),
        risk_score=row["risk_score"],
        reason=row["reason"],
        is_security_event=bool(row["is_security_event"]),
        params=params or {},
        params_hash=row.get("params_hash") or "",
        expires_at=row.get("expires_at"),
        consumed_at=row.get("consumed_at"),
        execution_result=result,
    )


# ---------------------------------------------------------------------------
# SQLite backend
# ---------------------------------------------------------------------------

CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL UNIQUE,
    timestamp TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    prompt TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    action_type TEXT NOT NULL,
    decision TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    reason TEXT NOT NULL,
    is_security_event INTEGER NOT NULL DEFAULT 0,
    params TEXT NOT NULL DEFAULT '{}',
    params_hash TEXT NOT NULL DEFAULT '',
    expires_at TEXT,
    consumed_at TEXT,
    execution_result TEXT
);
"""

# Columns added after the first release. Existing databases get them
# via ALTER TABLE on startup, so an old data/gateway.db keeps working.
MIGRATION_COLUMNS = {
    "params": "TEXT NOT NULL DEFAULT '{}'",
    "params_hash": "TEXT NOT NULL DEFAULT ''",
    "expires_at": "TEXT",
    "consumed_at": "TEXT",
    "execution_result": "TEXT",
}


class SQLiteBackend:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute(CREATE_TABLE_SQL)
            existing = {r["name"] for r in conn.execute("PRAGMA table_info(logs)")}
            for column, ddl in MIGRATION_COLUMNS.items():
                if column not in existing:
                    conn.execute(f"ALTER TABLE logs ADD COLUMN {column} {ddl}")
            conn.commit()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()

    def insert_log(self, **fields: Any) -> LogEntry:
        fields = dict(fields)
        fields["decision"] = fields["decision"].value
        fields["is_security_event"] = int(fields["is_security_event"])
        columns = ", ".join(fields)
        placeholders = ", ".join("?" for _ in fields)
        with self._connect() as conn:
            conn.execute(
                f"INSERT INTO logs ({columns}) VALUES ({placeholders})",
                tuple(fields.values()),
            )
            conn.commit()
        entry = self.get_by_request_id(fields["request_id"])
        assert entry is not None
        return entry

    def consume_grant(self, request_id: str, agent_id: str, now: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE logs SET consumed_at = ?
                WHERE request_id = ?
                  AND agent_id = ?
                  AND decision = 'ALLOW'
                  AND consumed_at IS NULL
                  AND expires_at IS NOT NULL
                  AND expires_at > ?
                """,
                (now, request_id, agent_id, now),
            )
            conn.commit()
            return cur.rowcount == 1

    def record_execution(self, request_id: str, result: dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE logs SET execution_result = ? WHERE request_id = ?",
                (json.dumps(result, default=str), request_id),
            )
            conn.commit()

    def fetch_logs(
        self,
        *,
        limit: int = 200,
        agent_id: Optional[str] = None,
        security_events_only: bool = False,
    ) -> list[LogEntry]:
        query = "SELECT * FROM logs"
        clauses = []
        params: list[Any] = []

        if agent_id:
            clauses.append("agent_id = ?")
            params.append(agent_id)
        if security_events_only:
            clauses.append("is_security_event = 1")

        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)

        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [_row_to_entry(row) for row in rows]

    def get_by_request_id(self, request_id: str) -> Optional[LogEntry]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM logs WHERE request_id = ?", (request_id,)
            ).fetchone()
        return _row_to_entry(row) if row is not None else None


# ---------------------------------------------------------------------------
# Supabase backend
# ---------------------------------------------------------------------------

class SupabaseBackend:
    """Thin wrapper around the supabase-py client. Activated only when
    SUPABASE_URL / SUPABASE_KEY are configured.

    Expected table schema (create via Supabase SQL editor):

        create table gateway_logs (
            id bigint generated always as identity primary key,
            request_id text not null unique,
            timestamp timestamptz not null,
            agent_id text not null,
            prompt text not null,
            tool_name text not null,
            action_type text not null,
            decision text not null,
            risk_score int not null,
            reason text not null,
            is_security_event boolean not null default false,
            params jsonb not null default '{}'::jsonb,
            params_hash text not null default '',
            expires_at timestamptz,
            consumed_at timestamptz,
            execution_result jsonb
        );

    Upgrading an existing table:

        alter table gateway_logs
            add column if not exists params jsonb not null default '{}'::jsonb,
            add column if not exists params_hash text not null default '',
            add column if not exists expires_at timestamptz,
            add column if not exists consumed_at timestamptz,
            add column if not exists execution_result jsonb;
    """

    def __init__(self, url: str, key: str, table: str) -> None:
        from supabase import create_client  # imported lazily; optional dep

        self.client = create_client(url, key)
        self.table = table

    def insert_log(self, **fields: Any) -> LogEntry:
        payload = dict(fields)
        payload["decision"] = payload["decision"].value
        payload["params"] = json.loads(payload["params"])
        result = self.client.table(self.table).insert(payload).execute()
        return _row_to_entry(result.data[0])

    def consume_grant(self, request_id: str, agent_id: str, now: str) -> bool:
        # A single filtered UPDATE: Postgres re-checks the WHERE clause
        # for concurrent updates, so only one caller can flip consumed_at.
        result = (
            self.client.table(self.table)
            .update({"consumed_at": now})
            .eq("request_id", request_id)
            .eq("agent_id", agent_id)
            .eq("decision", Decision.ALLOW.value)
            .is_("consumed_at", "null")
            .gt("expires_at", now)
            .execute()
        )
        return len(result.data or []) == 1

    def record_execution(self, request_id: str, result: dict[str, Any]) -> None:
        (
            self.client.table(self.table)
            .update({"execution_result": json.loads(json.dumps(result, default=str))})
            .eq("request_id", request_id)
            .execute()
        )

    def fetch_logs(
        self,
        *,
        limit: int = 200,
        agent_id: Optional[str] = None,
        security_events_only: bool = False,
    ) -> list[LogEntry]:
        query = self.client.table(self.table).select("*").order("id", desc=True).limit(limit)
        if agent_id:
            query = query.eq("agent_id", agent_id)
        if security_events_only:
            query = query.eq("is_security_event", True)
        result = query.execute()
        return [_row_to_entry(row) for row in result.data]

    def get_by_request_id(self, request_id: str) -> Optional[LogEntry]:
        result = (
            self.client.table(self.table)
            .select("*")
            .eq("request_id", request_id)
            .limit(1)
            .execute()
        )
        if not result.data:
            return None
        return _row_to_entry(result.data[0])


# ---------------------------------------------------------------------------
# Backend selection
# ---------------------------------------------------------------------------

def _build_backend():
    if USE_SUPABASE:
        return SupabaseBackend(SUPABASE_URL, SUPABASE_KEY, SUPABASE_TABLE)
    return SQLiteBackend(DB_PATH)


backend = _build_backend()


def new_request_id() -> str:
    return str(uuid.uuid4())


def log_decision(
    *,
    agent_id: str,
    prompt: str,
    tool_name: str,
    action_type: str,
    params: Mapping[str, Any] | None,
    decision: PolicyDecision,
) -> LogEntry:
    """Record a decision. Only ALLOW decisions get an expiry, which is
    what makes them usable (once) by the executor."""

    now = utcnow()
    params_json, params_hash = canonical_params(params)
    expires_at = (
        _ts(now + timedelta(seconds=grant_ttl_seconds()))
        if decision.decision == Decision.ALLOW
        else None
    )
    return backend.insert_log(
        request_id=new_request_id(),
        timestamp=_ts(now),
        agent_id=agent_id,
        prompt=prompt,
        tool_name=tool_name,
        action_type=action_type,
        decision=decision.decision,
        risk_score=decision.risk_score,
        reason=decision.reason,
        is_security_event=decision.is_security_event,
        params=params_json,
        params_hash=params_hash,
        expires_at=expires_at,
    )


def consume_grant(request_id: str, agent_id: str) -> bool:
    """Atomically mark an ALLOW as used. True only for the one caller
    that wins; False if it was already used, expired, not ALLOW, or
    belongs to a different agent."""

    return backend.consume_grant(request_id, agent_id, _ts(utcnow()))


def record_execution(request_id: str, result: dict[str, Any]) -> None:
    backend.record_execution(request_id, result)


def get_logs(
    limit: int = 200,
    agent_id: Optional[str] = None,
    security_events_only: bool = False,
) -> list[LogEntry]:
    return backend.fetch_logs(
        limit=limit, agent_id=agent_id, security_events_only=security_events_only
    )


def get_log_by_request_id(request_id: str) -> Optional[LogEntry]:
    return backend.get_by_request_id(request_id)
