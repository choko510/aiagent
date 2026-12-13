# R16-04 — Durable Human Takeover Authority

- **Generated**: `2026-12-12T10:27:31.811199+00:00`
- **Canonical Store**: PostgreSQL `agent.browser_sessions` + `agent.human_takeover_nonces` (zero new migrations; reuses existing schema)
- **Implementation**: `backend/packages/browser/src/aiagent_browser/takeover_controller.py`, `backend/packages/api/src/aiagent_api/browser_observe_routes.py`

## Canonical State Machine

All takeover routes (`/takeover/ticket`, `/takeover/redeem`, `/takeover/input`, `/takeover/handback`, `/takeover/status`, and legacy `/takeover/*` routes) synchronize through `TakeoverHandoffManager` backed by PostgreSQL transactions (`pg_advisory_xact_lock`):

- `AGENT` (`mode='AGENT'`, `state='ACTIVE'`): Agent holds execution authority.
- `TAKEOVER_REQUESTED`: One-time ticket issued (`agent.human_takeover_nonces`), bound to `(tenant_id, owner_id, workspace_id, session_id)` with bounded TTL (`<= 300s`).
- `HUMAN` (`mode='HUMAN'`, `state='PAUSED'`): One-time ticket atomically consumed; exclusive human lease granted with generation fence; agent execution paused.
- `PAUSED`: Held on lease expiration or API restart — **expired leases and API restarts NEVER auto-resume `AGENT`**.
- `HANDBACK_PENDING` -> `AGENT`: Explicit owner-verified handback re-validates authorization and durably transitions PG back to `AGENT`/`ACTIVE`.
- `REVOKED` / `CLOSED`: Terminal session states rejecting further tickets, leases, and inputs.

## Safety & Concurrency Guarantees Verified (Real PostgreSQL 15.20)

1. Cross-owner ticket redemption rejected (`TICKET_OWNER_MISMATCH`).
2. Ticket replay rejected (`TICKET_REPLAYED`) via atomic nonce consumption.
3. Human input sequence ordering enforced (`TAKEOVER_INPUT_OUT_OF_ORDER`) with `idempotency_key` deduplication.
4. Lease expiration holds `agentPaused=True` and `state=PAUSED`.
5. Fresh `TakeoverHandoffManager(db=db)` (simulating API worker restart with empty memory) reads durable PG `HUMAN`/`PAUSED` state and blocks agent resumption until explicit handback.
