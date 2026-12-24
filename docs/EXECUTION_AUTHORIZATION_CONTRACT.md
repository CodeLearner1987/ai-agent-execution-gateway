# Execution Authorization Contract

Status: target integration contract. The current gateway remains an MVP policy prototype and simulated executor. This document does not certify it for production use.

## Purpose

The gateway is the only permitted path from an agent proposal to a consequential external tool action. The Chief AI Agent and specialist agents may propose actions; they cannot execute around the gateway.

The gateway is an enforcement point, not an LLM judge and not a substitute for authenticated human approval.

## Required action request

A future signed request must carry:
- request_id and idempotency_key;
- authenticated principal identity;
- tenant_id and business_id;
- agent_id and agent_version;
- originating task_id and correlation_id;
- tool_id, action_type, and exact canonical payload;
- payload_hash and requested resource scope;
- policy version and requested expiry.

Do not trust tenant, principal, role, or approval claims merely because they appear in agent-supplied JSON. Authenticate the caller and derive authorization context server-side.

## Decision model

- ALLOW: only for explicitly allowlisted, low-risk actions that are within authenticated scope and policy.
- REVIEW: action requires a human decision or additional evidence. No execution is possible while in REVIEW.
- BLOCK: action is prohibited, malformed, out of scope, expired, or fails a mandatory control.

Unknown tools, missing identity, missing tenant scope, stale approvals, and unavailable policy storage must fail closed.

## Human approval binding

For approval-required actions, persist an approval record that binds approver, tenant, business, agent, task, action type, canonical payload hash, expiry, and idempotency key. The executor must compare the exact payload hash at execution time. Any material change requires a new approval.

The Chief AI Agent cannot approve its own request. A model-generated statement that the owner approved something is not an approval record.

## Execution separation

1. Agent submits a proposal.
2. Gateway authenticates the caller and validates scope.
3. Policy engine evaluates the exact action and current policy.
4. Gateway persists the decision and audit event.
5. If required, a human approves the exact payload through an authenticated owner interface.
6. Executor atomically claims the approved request and re-checks expiry, payload hash, scope, idempotency, and policy.
7. Executor runs only an allowlisted adapter and stores the result.
8. Audit history records success, failure, or blocked execution.

No direct agent-to-tool route is permitted for consequential actions.

## Mandatory hardening before production

The inspected MVP has permissive wildcard CORS, process-local rate tracking, and a simulated execution endpoint. The current risk score and prompt pattern checks are not a security boundary by themselves.

Before production:
- add strong service authentication and authorization;
- lock CORS to known origins;
- persist rate limits across instances;
- implement tenant-aware access controls and audit queries;
- replace simulation with narrowly scoped, allowlisted adapters;
- bind approvals to immutable payload hashes and expirations;
- add idempotency and atomic execution claims;
- protect secrets through a secret manager and redact logs;
- add policy versioning, replay protection, and key rotation;
- test prompt injection, confused-deputy, cross-tenant, replay, race, and failure cases.

## Non-goals

The gateway must not decide business strategy, invent owner approval, grant broad agent permissions, or treat prompt-injection detection as a complete defense. It enforces explicit policy and identity checks around each action.
