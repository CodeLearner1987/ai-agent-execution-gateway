import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException
from pydantic import ValidationError

from app import agentpay


class AgentPayTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db_patch = patch.object(agentpay, "DB_PATH", Path(self.temp.name) / "agentpay.db")
        self.db_patch.start()
        registered = agentpay.register_agent(agentpay.AgentRegistration(agent_id="agent-test"))
        self.agent_token = registered["agent_token"]

    def tearDown(self):
        self.db_patch.stop()
        self.temp.cleanup()

    def payload(self, key="idem-key-0001", amount="5.00"):
        return agentpay.PaymentCreate(
            agent_id="agent-test",
            recipient="0x0000000000000000000000000000000000000001",
            amount=amount,
            purpose="Test payment for completed task",
            idempotency_key=key,
        )

    def test_agent_credential_authentication(self):
        self.assertEqual(
            agentpay.require_agent("agent-test", self.agent_token),
            "agent-test",
        )
        with self.assertRaises(HTTPException):
            agentpay.require_agent("agent-test", "wrong-token-value-which-is-long-enough")

    def test_create_and_approve(self):
        created = agentpay.create_payment(self.payload(), "agent-test")
        self.assertEqual(created["status"], "REQUESTED")
        approved = agentpay.approve_payment(
            created["payment_id"], agentpay.PaymentReview(note="Reviewed")
        )
        self.assertEqual(approved["status"], "APPROVED")
        self.assertEqual(approved["execution_status"], "NOT_SUBMITTED")

    def test_payment_persists_across_database_connections(self):
        created = agentpay.create_payment(self.payload(), "agent-test")
        listed = agentpay.list_payments(status=None, limit=100)
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["payment_id"], created["payment_id"])

    def test_agent_registry_lists_and_revokes_credentials(self):
        agents = agentpay.list_agents()
        self.assertEqual(agents[0]["agent_id"], "agent-test")
        self.assertEqual(agents[0]["active"], 1)
        revoked = agentpay.revoke_agent("agent-test")
        self.assertEqual(revoked["status"], "REVOKED")
        with self.assertRaises(HTTPException):
            agentpay.require_agent("agent-test", self.agent_token)

    def test_duplicate_idempotency_key_returns_same_payment(self):
        first = agentpay.create_payment(self.payload(), "agent-test")
        second = agentpay.create_payment(self.payload(), "agent-test")
        self.assertEqual(first["payment_id"], second["payment_id"])

    def test_idempotency_key_cannot_change_payment(self):
        agentpay.create_payment(self.payload(), "agent-test")
        with self.assertRaises(HTTPException) as error:
            agentpay.create_payment(self.payload(amount="6.00"), "agent-test")
        self.assertEqual(error.exception.status_code, 409)

    def test_agent_cannot_impersonate_another_agent_id(self):
        with self.assertRaises(HTTPException) as error:
            agentpay.create_payment(self.payload(), "different-agent")
        self.assertEqual(error.exception.status_code, 403)

    def test_rejected_payment_cannot_be_approved(self):
        created = agentpay.create_payment(self.payload(), "agent-test")
        agentpay.reject_payment(created["payment_id"], agentpay.PaymentReview())
        with self.assertRaises(HTTPException) as error:
            agentpay.approve_payment(created["payment_id"], agentpay.PaymentReview())
        self.assertEqual(error.exception.status_code, 409)

    def test_invalid_address_rejected(self):
        with self.assertRaises(ValidationError):
            agentpay.PaymentCreate(
                agent_id="agent-test",
                recipient="not-an-address",
                amount="5.00",
                purpose="Test payment",
                idempotency_key="idem-key-invalid",
            )


if __name__ == "__main__":
    unittest.main()
