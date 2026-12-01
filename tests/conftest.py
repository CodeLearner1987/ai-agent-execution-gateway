"""Test configuration. Points storage at a throwaway SQLite file before the app is imported."""

import os
import tempfile
import uuid

import pytest

# app.database builds its backend at import time, so configure it before any test imports app.*.
os.environ["GATEWAY_DB_PATH"] = os.path.join(tempfile.mkdtemp(prefix="gateway-test-"), "gateway.db")
os.environ.pop("SUPABASE_URL", None)
os.environ.pop("SUPABASE_KEY", None)


@pytest.fixture
def agent_id():
    """A unique agent id per test, so the shared in-memory rate tracker never leaks between tests."""
    return f"agent-{uuid.uuid4()}"
