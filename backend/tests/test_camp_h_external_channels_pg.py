"""CAMP-H Real PostgreSQL 15 Production Composition & E2E Verification Suite (R1-R7).

Covers Audit #174 findings: SPEC-GAP-0004, 0051, 0052, 0053, 0057, 0058, 0059, 0061, 0064, and 0098 handoff.
All external providers (Gmail API, Telegram Bot API, Notification Webhook) use authorized local loopback
HTTP fixtures — zero fake success, real PG15 transactions, real RLS, real BE-P1-3 role isolation.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
import threading
import urllib.parse
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
from aiagent_api.app import create_app
from aiagent_automation.watch_runner import watch_auto_dispatch_availability_decision
from aiagent_connectors.telegram_service import (
    TelegramChannelService,
    TelegramPollingWorker,
)
from aiagent_core import config, notifications, ops, privacy
from aiagent_core.commands import Scope
from aiagent_core.db import Database
from aiagent_domain import uuid7
from aiagent_event_ingestion import (
    EventIngestionService,
    EventWorkerSupervisor,
    GmailAuthGrant,
    PostgresEventIngestionStore,
    build_default_connector_pollers,
    event_ingestion_availability_decision,
)
from aiagent_event_ingestion.hmac_verify import SecretEncryptionRing
from aiagent_event_ingestion.notification_intelligence import notify_event_task_terminal
from aiagent_gateways.context_keys import KeyRing
from aiagent_intelligence.autonomous_radar import PostgresEventOrderingAuthority
from fastapi.testclient import TestClient
from psycopg.errors import InsufficientPrivilege


def _keyring_json(key_id: str = "k1") -> str:
    return json.dumps({"active": key_id, "keys": {key_id: (b"H" * 32).hex()}})


def _setup_tenant_user_ws(dbs: dict[str, Database]) -> dict[str, Any]:
    """Create an isolated tenant, user, membership, workspace, and API token."""
    tid = uuid7()
    uid = uuid7()
    wsid = uuid7()
    token = f"tok-{secrets.token_hex(16)}"
    tok_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with dbs["owner"].tx() as c:
        c.execute("INSERT INTO agent.tenants(id) VALUES (%s)", (tid,))
        c.execute("INSERT INTO agent.users(id) VALUES (%s)", (uid,))
        c.execute(
            "INSERT INTO agent.tenant_memberships(tenant_id, user_id, role_code) VALUES (%s,%s,'admin')", (tid, uid)
        )
        c.execute(
            "INSERT INTO agent.workspaces(tenant_id, id, owner_user_id) VALUES (%s,%s,%s)",
            (tid, wsid, uid),
        )
        c.execute(
            "INSERT INTO agent.api_credentials(token_sha256, tenant_id, user_id, workspace_id) VALUES (%s,%s,%s,%s)",
            (tok_hash, tid, uid, wsid),
        )
    return {
        "tenant_id": tid,
        "user_id": uid,
        "workspace_id": wsid,
        "token": token,
        "scope": Scope(tenant_id=tid, user_id=uid, workspace_id=wsid),
    }


class _StaticGmailCredResolver:
    def __init__(self, grant: GmailAuthGrant | None) -> None:
        self.grant = grant

    def resolve(
        self, *, tenant_id: str, owner_user_id: str, workspace_id: str, account_id: str
    ) -> GmailAuthGrant | None:
        del tenant_id, owner_user_id, workspace_id, account_id
        return self.grant


class _SimpleQuotaPort:
    def __init__(self, remaining: int = 100) -> None:
        self.remaining = remaining
        self.consumed = 0

    def check_and_consume(
        self, *, tenant_id: str, owner_user_id: str, provider: str, units: int = 1
    ) -> tuple[bool, int | None]:
        del tenant_id, owner_user_id, provider
        if self.remaining < units:
            return False, 120
        self.remaining -= units
        self.consumed += units
        return True, None


# ---------------------------------------------------------------------------
# R1 — Production Event Worker, Granular Capability Gates & BE-P1-3 Isolation
# ---------------------------------------------------------------------------


def test_r1_granular_production_capability_gates_and_be_p1_3(
    dbs: dict[str, Database], monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Default-off in production
    env_base: dict[str, str] = {"AIAGENT_PROFILE": "production", "AIAGENT_RESOURCE_PROFILE": "standard-4g"}
    assert event_ingestion_availability_decision(profile="production", env=env_base) == (
        False,
        "EVENT_INGESTION_DISABLED",
    )
    assert watch_auto_dispatch_availability_decision(profile="production", env=env_base) == (
        False,
        "WATCH_AUTO_DISPATCH_DISABLED",
    )
    assert config.notification_auto_worker_availability_decision(profile="production", env=env_base) == (
        False,
        "NOTIFICATION_AUTO_WORKER_DISABLED",
    )

    # 2. Enabled without production opt-in -> fail closed
    env_no_opt = {
        **env_base,
        "AIAGENT_EVENT_INGESTION_ENABLED": "1",
        "AIAGENT_WATCH_AUTO_DISPATCH_ENABLED": "1",
        "AIAGENT_CHANGE_INTELLIGENCE_ENABLED": "1",
        "AIAGENT_NOTIFICATION_AUTO_WORKER": "1",
    }
    assert event_ingestion_availability_decision(profile="production", env=env_no_opt) == (
        False,
        "EVENT_INGESTION_PRODUCTION_DISABLED",
    )
    assert watch_auto_dispatch_availability_decision(profile="production", env=env_no_opt) == (
        False,
        "WATCH_AUTO_DISPATCH_PRODUCTION_DISABLED",
    )
    assert config.notification_auto_worker_availability_decision(profile="production", env=env_no_opt) == (
        False,
        "NOTIFICATION_AUTO_WORKER_PRODUCTION_DISABLED",
    )

    # 3. Opt-in on core-2g -> blocked by resource profile feasibility
    env_core2g = {
        **env_no_opt,
        "AIAGENT_RESOURCE_PROFILE": "core-2g",
        "AIAGENT_EVENT_INGESTION_PRODUCTION_OPT_IN": "1",
        "AIAGENT_WATCH_PRODUCTION_OPT_IN": "1",
        "AIAGENT_NOTIFICATION_PRODUCTION_OPT_IN": "1",
        "AIAGENT_EVENT_INGESTION_SECRET_KEYS": _keyring_json("e1"),
        "AIAGENT_NOTIFICATION_SECRET_KEYS": _keyring_json("n1"),
    }
    assert event_ingestion_availability_decision(profile="production", env=env_core2g) == (
        False,
        "EVENT_INGESTION_RESOURCE_PROFILE_CORE_2G_BLOCKED",
    )
    assert watch_auto_dispatch_availability_decision(profile="production", env=env_core2g) == (
        False,
        "WATCH_AUTO_DISPATCH_RESOURCE_PROFILE_CORE_2G_BLOCKED",
    )
    assert config.notification_auto_worker_availability_decision(profile="production", env=env_core2g) == (
        False,
        "NOTIFICATION_AUTO_WORKER_RESOURCE_PROFILE_CORE_2G_BLOCKED",
    )

    # 4. Opt-in on standard-4g without key rings -> preconditions unmet
    env_no_keys = {
        **env_no_opt,
        "AIAGENT_EVENT_INGESTION_PRODUCTION_OPT_IN": "1",
        "AIAGENT_NOTIFICATION_PRODUCTION_OPT_IN": "1",
    }
    assert event_ingestion_availability_decision(profile="production", env=env_no_keys) == (
        False,
        "EVENT_INGESTION_PRODUCTION_PRECONDITIONS_UNMET",
    )
    assert config.notification_auto_worker_availability_decision(profile="production", env=env_no_keys) == (
        False,
        "NOTIFICATION_AUTO_WORKER_PRODUCTION_PRECONDITIONS_UNMET",
    )

    # 5. Full valid production preconditions -> OK_CONDITIONAL_PRODUCTION + ops.evaluate_features READY_PROD
    env_prod_ok = {
        **env_no_opt,
        "AIAGENT_EVENT_INGESTION_AUTO_WORKER": "1",
        "AIAGENT_EVENT_INGESTION_PRODUCTION_OPT_IN": "1",
        "AIAGENT_WATCH_PRODUCTION_OPT_IN": "1",
        "AIAGENT_CHANGE_INTELLIGENCE_PRODUCTION_OPT_IN": "1",
        "AIAGENT_NOTIFICATION_PRODUCTION_OPT_IN": "1",
        "AIAGENT_EVENT_INGESTION_SECRET_KEYS": _keyring_json("e1"),
        "AIAGENT_NOTIFICATION_SECRET_KEYS": _keyring_json("n1"),
    }
    assert event_ingestion_availability_decision(profile="production", env=env_prod_ok) == (
        True,
        "OK_CONDITIONAL_PRODUCTION",
    )
    assert watch_auto_dispatch_availability_decision(profile="production", env=env_prod_ok) == (
        True,
        "OK_CONDITIONAL_PRODUCTION",
    )
    assert config.notification_auto_worker_availability_decision(profile="production", env=env_prod_ok) == (
        True,
        "OK_CONDITIONAL_PRODUCTION",
    )
    assert config.change_intelligence_availability_decision(profile="production", env=env_prod_ok) == (
        True,
        "OK_CONDITIONAL_PRODUCTION",
    )
    # Explicit attestation revocation fails closed
    env_revoked = {**env_prod_ok, "AIAGENT_ATTESTATION_REVOKED": "1"}
    ok_rev, reason_rev = event_ingestion_availability_decision(profile="production", env=env_revoked)
    assert ok_rev is False and "ATTESTATION_REVOKED" in reason_rev

    feats = {f["feature"]: f for f in ops.evaluate_features("production", env=env_prod_ok)}
    assert feats["watch_auto_dispatch"]["state"] == "READY_PROD"
    assert feats["event_ingestion"]["state"] == "READY_PROD"
    assert feats["notification_auto_worker"]["state"] == "READY_PROD"

    # 6. BE-P1-3 preserved: aiagent_relay MUST NOT have SELECT on secrets or notification_bindings
    for tbl in ("notification_bindings", "notification_intents", "notification_attempts"):
        with pytest.raises(InsufficientPrivilege):
            dbs["relay"].all(f"SELECT id FROM agent.{tbl} LIMIT 1")
    with pytest.raises(InsufficientPrivilege):
        dbs["relay"].all("SELECT secret_ciphertext FROM agent.event_subscriptions LIMIT 1")


# ---------------------------------------------------------------------------
# R2 — Concrete Gmail History Client via EventWorkerSupervisor on Real PG15
# ---------------------------------------------------------------------------


def test_r2_gmail_history_pagination_dedup_resync_revocation_and_lease_pg(
    dbs: dict[str, Database], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    monkeypatch.setenv("AIAGENT_EVENT_INGESTION_ENABLED", "1")
    ctx = _setup_tenant_user_ws(dbs)

    fixture_state: dict[str, Any] = {
        "mode": "normal",
        "calls": [],
    }

    class _GmailHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            del fmt, args

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            fixture_state["calls"].append((parsed.path, dict(qs)))
            mode = fixture_state["mode"]

            if mode == "rate_limit":
                self.send_response(429)
                self.send_header("Retry-After", "45")
                self.end_headers()
                self.wfile.write(b'{"error":{"code":429,"message":"rate limit"}}')
                return

            if parsed.path == "/gmail/v1/users/me/profile":
                body = {"emailAddress": "owner@example.test", "historyId": "9001" if mode == "expired" else "1000"}
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(body).encode("utf-8"))
                return

            if parsed.path == "/gmail/v1/users/me/messages":
                msgs = [{"id": "m_resync_1", "threadId": "th1"}] if mode == "expired" else [{"id": "m_init_1"}]
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"messages": msgs}).encode("utf-8"))
                return

            if parsed.path.startswith("/gmail/v1/users/me/messages/"):
                mid = parsed.path.rsplit("/", 1)[-1]
                body = {
                    "id": mid,
                    "threadId": f"th-{mid}",
                    "snippet": f"Important alert for {mid}",
                    "internalDate": "1734144000000",
                    "payload": {
                        "headers": [
                            {"name": "Subject", "value": f"Subject {mid}"},
                            {"name": "From", "value": "alerts@example.test"},
                        ]
                    },
                }
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(body).encode("utf-8"))
                return

            if parsed.path == "/gmail/v1/users/me/history":
                if mode == "expired":
                    self.send_response(404)
                    self.end_headers()
                    self.wfile.write(b'{"error":{"code":404,"message":"Start history id too old"}}')
                    return
                pt = (qs.get("pageToken") or [None])[0]
                if pt is None:
                    body = {
                        "historyId": "2050",
                        "nextPageToken": "page-2",
                        "history": [
                            {
                                "id": "2001",
                                "messagesAdded": [{"message": {"id": "m_p1_a"}}, {"message": {"id": "m_dup"}}],
                            }
                        ],
                    }
                else:
                    body = {
                        "historyId": "2050",
                        "history": [
                            {
                                "id": "2002",
                                "messagesAdded": [{"message": {"id": "m_dup"}}, {"message": {"id": "m_p2_b"}}],
                            }
                        ],
                    }
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(body).encode("utf-8"))
                return

            self.send_response(404)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _GmailHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base_url = f"http://127.0.0.1:{srv.server_address[1]}"

    try:
        ring = SecretEncryptionRing("k1", {"k1": b"G" * 32})
        api_store = PostgresEventIngestionStore(dbs["api"], key_ring=ring)
        relay_store = PostgresEventIngestionStore(dbs["relay"], key_ring=ring)
        svc = EventIngestionService(api_store)

        sub, _ = svc.create_subscription(
            tenant_id=ctx["tenant_id"],
            owner_user_id=ctx["user_id"],
            workspace_id=ctx["workspace_id"],
            provider="gmail",
            transport="connector_poll",
            provider_stable_identity="gmail-acct-001",
            event_types=["email_received"],
            goal_template="Triage incoming email",
            purpose="gmail_event_monitoring",
            consent_ref="consent-gmail-readonly",
        )
        sub = svc.transition_status(
            tenant_id=ctx["tenant_id"],
            owner_user_id=ctx["user_id"],
            subscription_id=sub.subscription_id,
            action="enable",
            expected_revision=sub.revision,
        )

        cred_resolver = _StaticGmailCredResolver(GmailAuthGrant(access_token="ya29.test-gmail-token"))
        quota = _SimpleQuotaPort(remaining=50)
        pollers = build_default_connector_pollers(
            gmail_credential_resolver=cred_resolver,
            gmail_api_base_url=base_url,
            allow_local_http=True,
            quota_port=quota,
        )

        # Run EventWorkerSupervisor on aiagent_relay role!
        sup = EventWorkerSupervisor(
            relay_store,
            db=dbs["relay"],
            worker_id="relay-gmail-1",
            process_role="relay",
            connector_pollers=pollers,
        )

        # Cycle 1: Initial bootstrap (no cursor yet -> profile.historyId=1000 + m_init_1)
        sup.run_poll_cycle()
        sub_after_1 = api_store.get_subscription(ctx["tenant_id"], ctx["user_id"], sub.subscription_id)
        assert sub_after_1 is not None and sub_after_1.cursor_state is not None
        assert sub_after_1.cursor_state.since_id == "1000"

        # Cycle 2: Paginated history (page 1 + page 2, deduping m_dup -> cursor advances to 2050)
        sup.run_poll_cycle()
        sub_after_2 = api_store.get_subscription(ctx["tenant_id"], ctx["user_id"], sub.subscription_id)
        assert sub_after_2 is not None and sub_after_2.cursor_state is not None
        assert sub_after_2.cursor_state.since_id == "2050"
        receipts = api_store.list_ingress_receipts(ctx["tenant_id"], ctx["user_id"], sub.subscription_id)
        delivery_ids = sorted(r.delivery_id for r in receipts)
        assert delivery_ids == ["m_dup", "m_init_1", "m_p1_a", "m_p2_b"]

        # Parallel poll lease contention: worker A holds lease -> worker B gets None
        epoch_a = relay_store.claim_poll_lease(
            ctx["tenant_id"], sub.subscription_id, owner="worker-A", lease_seconds=60
        )
        assert epoch_a is not None
        epoch_b = relay_store.claim_poll_lease(
            ctx["tenant_id"], sub.subscription_id, owner="worker-B", lease_seconds=60
        )
        assert epoch_b is None
        relay_store.release_poll_lease(ctx["tenant_id"], sub.subscription_id, owner="worker-A", lease_epoch=epoch_a)

        # Cycle 3: Expired historyId (404) -> bounded resync (cursor advances to 9001 with explicit gap_reason)
        fixture_state["mode"] = "expired"
        sup.run_poll_cycle()
        sub_after_3 = api_store.get_subscription(ctx["tenant_id"], ctx["user_id"], sub.subscription_id)
        assert sub_after_3 is not None and sub_after_3.cursor_state is not None
        assert sub_after_3.cursor_state.since_id == "9001"
        assert sub_after_3.cursor_state.gap_reason == "HISTORY_CURSOR_EXPIRED_BOUNDED_RESYNC"

        # Cycle 4: Auth revocation stops traffic immediately and marks eligibility_state = auth_required
        calls_before_revoke = len(fixture_state["calls"])
        cred_resolver.grant = GmailAuthGrant(access_token="ya29.revoked", revoked=True)
        sup.run_poll_cycle()
        assert len(fixture_state["calls"]) == calls_before_revoke
        sub_after_4 = api_store.get_subscription(ctx["tenant_id"], ctx["user_id"], sub.subscription_id)
        assert sub_after_4 is not None and sub_after_4.eligibility_state == "auth_required"
    finally:
        srv.shutdown()


# ---------------------------------------------------------------------------
# R3 — Telegram Bidirectional (Webhook Secret, Polling Mode, All 6 Commands, CAS, Replies)
# ---------------------------------------------------------------------------


def test_r3_telegram_bidirectional_webhook_polling_commands_approval_and_revoke_pg(
    dbs: dict[str, Database], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    monkeypatch.setenv("AIAGENT_TELEGRAM_ALLOW_LOCAL_FIXTURE", "1")
    monkeypatch.setenv("AIAGENT_EVENT_INGESTION_SECRET_KEYS", _keyring_json("tg1"))

    ctx_a = _setup_tenant_user_ws(dbs)
    ctx_b = _setup_tenant_user_ws(dbs)
    sent_messages: list[dict[str, Any]] = []
    polled_updates: list[dict[str, Any]] = []

    class _TelegramBotApiHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            del fmt, args

        def do_POST(self) -> None:
            n = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(n).decode("utf-8")) if n else {}
            if self.path.endswith("/sendMessage"):
                sent_messages.append({"path": self.path, "body": body})
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok":true,"result":{"message_id":1}}')
                return
            if self.path.endswith("/getUpdates"):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"ok": True, "result": list(polled_updates)}).encode("utf-8"))
                return
            self.send_response(404)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _TelegramBotApiHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    tg_base = f"http://127.0.0.1:{srv.server_address[1]}"

    try:
        app = create_app(
            dbs["api"],
            storage_key_ring=KeyRing.single(b"S" * 32, key_id="s1"),
            egress_proxy="",
            notify_allow_private=frozenset({"127.0.0.1"}),
        )
        hdr_a = {"Authorization": f"Bearer {ctx_a['token']}"}
        bot_secret = "tg-webhook-secret-0123456789abcdef"
        bot_token = "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11"

        with TestClient(app) as client:
            # 1. Configure bot in webhook mode
            r_cfg = client.post(
                "/v1/channels/telegram/bot/configure",
                headers=hdr_a,
                json={
                    "bot_ref": "bot-alpha",
                    "mode": "webhook",
                    "bot_token": bot_token,
                    "webhook_secret": bot_secret,
                    "api_base_url": tg_base,
                },
            )
            assert r_cfg.status_code == 200, r_cfg.text

            # 2. Pair chat_id=555001 with numeric telegram_user_id=777001 via real Bot Update proof (R8-03)
            ch = client.post(
                "/v1/channels/telegram/pairing/challenge",
                headers=hdr_a,
                json={"bot_ref": "bot-alpha"},
            ).json()
            # Direct /pairing/complete before Bot Update MUST fail closed!
            r_unverified = client.post(
                "/v1/channels/telegram/pairing/complete",
                headers=hdr_a,
                json={
                    "chat_id": 555001,
                    "nonce": ch["nonce"],
                    "token": ch["token"],
                    "bot_ref": "bot-alpha",
                    "telegram_user_id": 777001,
                },
            )
            assert r_unverified.status_code == 403
            assert r_unverified.json()["detail"] == "TELEGRAM_BOT_UPDATE_VERIFICATION_REQUIRED"

            # Real Telegram Bot Update /pair verifies ownership of chat_id=555001 & user=777001
            r_bot_pair = client.post(
                "/api/channels/telegram/bot-alpha/webhook",
                headers={"X-Telegram-Bot-Api-Secret-Token": bot_secret},
                json={
                    "update_id": 99,
                    "message": {
                        "chat": {"id": 555001, "type": "private"},
                        "from": {"id": 777001},
                        "text": f"/pair {ch['nonce']} {ch['token']}",
                    },
                },
            )
            assert r_bot_pair.status_code == 200, r_bot_pair.text
            assert r_bot_pair.json().get("paired") is True

            # Completing via API after Bot Update is idempotent and returns paired=True
            r_pair = client.post(
                "/v1/channels/telegram/pairing/complete",
                headers=hdr_a,
                json={
                    "chat_id": 555001,
                    "nonce": ch["nonce"],
                    "token": ch["token"],
                    "bot_ref": "bot-alpha",
                    "telegram_user_id": 777001,
                },
            )
            assert r_pair.status_code == 200, r_pair.text

            # 3. Forged webhook secret -> 401 rejected
            r_forged = client.post(
                "/api/channels/telegram/bot-alpha/webhook",
                headers={"X-Telegram-Bot-Api-Secret-Token": "wrong-secret"},
                json={
                    "update_id": 100,
                    "message": {"chat": {"id": 555001}, "from": {"id": 777001}, "text": "/task hi"},
                },
            )
            assert r_forged.status_code == 401

            # 4. Cross-user (mismatched numeric telegram_user_id) -> 403 rejected
            r_wrong_user = client.post(
                "/api/channels/telegram/bot-alpha/webhook",
                headers={"X-Telegram-Bot-Api-Secret-Token": bot_secret},
                json={
                    "update_id": 101,
                    "message": {"chat": {"id": 555001}, "from": {"id": 999999}, "text": "/task hi"},
                },
            )
            assert r_wrong_user.status_code == 403

            # 5. Valid /task via webhook -> creates task + sends redacted Bot API reply
            r_task = client.post(
                "/api/channels/telegram/bot-alpha/webhook",
                headers={"X-Telegram-Bot-Api-Secret-Token": bot_secret},
                json={
                    "update_id": 102,
                    "message": {
                        "chat": {"id": 555001},
                        "from": {"id": 777001},
                        "text": "/task Summarize daily metrics",
                    },
                },
            )
            assert r_task.status_code == 200, r_task.text
            task_id = r_task.json()["taskId"]
            run_id = r_task.json()["runId"]
            assert r_task.json()["replyDelivered"] is True
            assert len(sent_messages) >= 1
            assert bot_token not in sent_messages[-1]["body"]["text"]

            # 6. Duplicate update_id -> 409 rejected
            r_dup = client.post(
                "/api/channels/telegram/bot-alpha/webhook",
                headers={"X-Telegram-Bot-Api-Secret-Token": bot_secret},
                json={
                    "update_id": 102,
                    "message": {"chat": {"id": 555001}, "from": {"id": 777001}, "text": "/task Duplicate"},
                },
            )
            assert r_dup.status_code == 200 and r_dup.json().get("duplicate") is True

            # 7. /pause -> /resume -> /cancel via webhook
            r_pause = client.post(
                "/api/channels/telegram/bot-alpha/webhook",
                headers={"X-Telegram-Bot-Api-Secret-Token": bot_secret},
                json={
                    "update_id": 103,
                    "message": {"chat": {"id": 555001}, "from": {"id": 777001}, "text": f"/pause {task_id}"},
                },
            )
            assert r_pause.status_code == 200, r_pause.text
            r_resume = client.post(
                "/api/channels/telegram/bot-alpha/webhook",
                headers={"X-Telegram-Bot-Api-Secret-Token": bot_secret},
                json={
                    "update_id": 104,
                    "message": {"chat": {"id": 555001}, "from": {"id": 777001}, "text": f"/resume {task_id}"},
                },
            )
            assert r_resume.status_code == 200, r_resume.text

            # 8. Approval CAS via /approve (digest binding + stale revision check + forged callback rejection)
            apv_id = uuid7()
            req_digest = hashlib.sha256(b"send_external_email:1").hexdigest()
            intent_id = uuid7()
            with dbs["owner"].tx() as c:
                c.execute(
                    """
                    INSERT INTO agent.tool_intents(
                      tenant_id, id, task_id, run_id, tool_key, invocation_key,
                      request_sha256, safe_arguments_json, risk_class, goal_revision, status_code
                    )
                    VALUES (%s,%s,%s,%s,'external_send',%s,%s,'{}'::jsonb,'external_irreversible',1,'PENDING_APPROVAL')
                    """,
                    (ctx_a["tenant_id"], intent_id, task_id, run_id, f"inv-{intent_id[:8]}", req_digest),
                )
                c.execute(
                    """
                    INSERT INTO agent.approval_records(
                      tenant_id, id, tool_intent_id, task_id, run_id, owner_user_id, tool_key,
                      request_sha256, goal_revision, safe_summary, decision_code, record_version, expires_at
                    )
                    VALUES (%s,%s,%s,%s,%s,%s,'external_send',%s,1,'Send external message','PENDING',1,now() + interval '10 minutes')
                    """,
                    (ctx_a["tenant_id"], apv_id, intent_id, task_id, run_id, ctx_a["user_id"], req_digest),
                )

            # Wrong digest rejected (409)
            r_bad_dig = client.post(
                "/api/channels/telegram/bot-alpha/webhook",
                headers={"X-Telegram-Bot-Api-Secret-Token": bot_secret},
                json={
                    "update_id": 105,
                    "message": {
                        "chat": {"id": 555001},
                        "from": {"id": 777001},
                        "text": f"/approve {apv_id} digest={'0' * 64}",
                    },
                },
            )
            assert r_bad_dig.status_code == 409

            # Stale goal_revision rejected (409)
            r_stale_rev = client.post(
                "/api/channels/telegram/bot-alpha/webhook",
                headers={"X-Telegram-Bot-Api-Secret-Token": bot_secret},
                json={
                    "update_id": 106,
                    "message": {
                        "chat": {"id": 555001},
                        "from": {"id": 777001},
                        "text": f"/approve {apv_id} digest={req_digest} rev=99",
                    },
                },
            )
            assert r_stale_rev.status_code == 409

            # Forged callback_query rejected (403)
            r_forged_cb = client.post(
                "/api/channels/telegram/bot-alpha/webhook",
                headers={"X-Telegram-Bot-Api-Secret-Token": bot_secret},
                json={
                    "update_id": 107,
                    "callback_query": {
                        "id": "cb-1",
                        "from": {"id": 777001},
                        "message": {"chat": {"id": 555001}},
                        "data": "approve:forged-token",
                    },
                },
            )
            assert r_forged_cb.status_code == 403

            # Valid issued callback_query executes Approval CAS once, replay rejected!
            tg_svc = TelegramChannelService(dbs["api"], allow_local_http=True)
            cb_tok = tg_svc.issue_approval_callback(
                ctx_a["scope"],
                bot_ref="bot-alpha",
                chat_id=555001,
                telegram_user_id=777001,
                approval_id=apv_id,
                intent_digest=req_digest,
                goal_revision=1,
            )
            r_ok_cb = client.post(
                "/api/channels/telegram/bot-alpha/webhook",
                headers={"X-Telegram-Bot-Api-Secret-Token": bot_secret},
                json={
                    "update_id": 108,
                    "callback_query": {
                        "id": "cb-2",
                        "from": {"id": 777001},
                        "message": {"chat": {"id": 555001}},
                        "data": f"approve:{cb_tok}",
                    },
                },
            )
            assert r_ok_cb.status_code == 200, r_ok_cb.text
            assert (
                r_ok_cb.json()["result"].get("decision")
                or r_ok_cb.json()["result"].get("decisionCode")
                or r_ok_cb.json()["result"].get("status")
            ) == "APPROVED"

            # Replaying same callback token with new update_id -> 403 rejected!
            r_replay_cb = client.post(
                "/api/channels/telegram/bot-alpha/webhook",
                headers={"X-Telegram-Bot-Api-Secret-Token": bot_secret},
                json={
                    "update_id": 109,
                    "callback_query": {
                        "id": "cb-3",
                        "from": {"id": 777001},
                        "message": {"chat": {"id": 555001}},
                        "data": f"approve:{cb_tok}",
                    },
                },
            )
            assert r_replay_cb.status_code == 403

            # 9. /cancel works
            r_cancel = client.post(
                "/api/channels/telegram/bot-alpha/webhook",
                headers={"X-Telegram-Bot-Api-Secret-Token": bot_secret},
                json={
                    "update_id": 110,
                    "message": {"chat": {"id": 555001}, "from": {"id": 777001}, "text": f"/cancel {task_id}"},
                },
            )
            assert r_cancel.status_code == 200, r_cancel.text

            # 10. Status + immediate revoke -> subsequent command immediately rejected (403)
            r_status = client.get("/v1/channels/telegram/status", headers=hdr_a)
            assert r_status.status_code == 200
            assert len(r_status.json()["pairings"]) == 1 and r_status.json()["pairings"][0]["active"] is True

            r_rev = client.post("/v1/channels/telegram/pairing/revoke", headers=hdr_a, json={"chat_id": 555001})
            assert r_rev.status_code == 200 and r_rev.json()["revoked"] is True

            r_after_rev = client.post(
                "/api/channels/telegram/bot-alpha/webhook",
                headers={"X-Telegram-Bot-Api-Secret-Token": bot_secret},
                json={
                    "update_id": 111,
                    "message": {"chat": {"id": 555001}, "from": {"id": 777001}, "text": "/task after revoke"},
                },
            )
            assert r_after_rev.status_code == 403

            # 11. Mutually exclusive polling mode: webhook rejected with 409, fenced getUpdates poller processes update
            r_poll_cfg = client.post(
                "/v1/channels/telegram/bot/configure",
                headers=hdr_a,
                json={"bot_ref": "bot-poll", "mode": "polling", "bot_token": bot_token, "api_base_url": tg_base},
            )
            assert r_poll_cfg.status_code == 200
            r_wh_conflict = client.post(
                "/api/channels/telegram/bot-poll/webhook",
                headers={"X-Telegram-Bot-Api-Secret-Token": bot_secret},
                json={"update_id": 200},
            )
            assert r_wh_conflict.status_code == 409

            ch2 = client.post(
                "/v1/channels/telegram/pairing/challenge",
                headers=hdr_a,
                json={"bot_ref": "bot-poll"},
            ).json()
            polled_updates.extend(
                [
                    {
                        "update_id": 300,
                        "message": {
                            "chat": {"id": 555002, "type": "private"},
                            "from": {"id": 777002},
                            "text": f"/pair {ch2['nonce']} {ch2['token']}",
                        },
                    },
                    {
                        "update_id": 301,
                        "message": {
                            "chat": {"id": 555002, "type": "private"},
                            "from": {"id": 777002},
                            "text": "/task Polled task",
                        },
                    },
                ]
            )
            poller = TelegramPollingWorker(dbs["api"], tg_svc, worker_id="tg-poll-1")
            p_res = poller.poll_bot_once(tenant_id=ctx_a["tenant_id"], bot_ref="bot-poll")
            assert p_res["polled"] is True and p_res["processed"] == 2 and p_res["lastUpdateId"] == 301

        # Cross-tenant RLS isolation on telegram_bot_configs
        with dbs["api"].tx(tenant=ctx_b["tenant_id"]) as c:
            rows_b = c.execute("SELECT bot_ref FROM agent.telegram_bot_configs").fetchall()
            assert rows_b == []
    finally:
        srv.shutdown()


# ---------------------------------------------------------------------------
# R4 — Existing X Connector Reconciliation (Quota, Read-Only, Pause Fencing)
# ---------------------------------------------------------------------------


def test_r4_x_connector_reconciliation_quota_readonly_and_pause_fence_pg(dbs: dict[str, Database]) -> None:
    from aiagent_connectors.x_v2.contracts import XExecutionContext, XProviderError
    from aiagent_connectors.x_v2.port import XProviderRegistry, XProviderRouter
    from aiagent_event_ingestion.x_v2_monitor import XAutonomousMonitorService
    from aiagent_event_ingestion.x_v2_pg_store import PostgresXMonitorStore

    ctx = _setup_tenant_user_ws(dbs)
    store = PostgresXMonitorStore(dbs["api"], tenant_id=ctx["tenant_id"])
    quota = _SimpleQuotaPort(remaining=0)
    router = XProviderRouter(XProviderRegistry())
    mon = XAutonomousMonitorService(router=router, store=store, quota_port=quota)

    sub = mon.start_subscription(
        tenant_id=ctx["tenant_id"],
        owner_id=ctx["user_id"],
        workspace_id=ctx["workspace_id"],
        monitor_kind="account_posts",
        target_user_id="44196397",
        transport="x_twifork_poll",
        purpose="x_reconciliation_test",
    )
    assert sub.target_user_id == "44196397"

    # 1. Read-only compliance: write_scope_granted=True is rejected fail-closed
    bad_ctx = XExecutionContext(
        tenant_id=ctx["tenant_id"],
        owner_id=ctx["user_id"],
        workspace_id=ctx["workspace_id"],
        principal_kind="monitor_subscription",
        subscription_id=sub.subscription_id,
        subscription_generation=sub.generation,
        purpose="monitoring",
        user_consent_attested=True,
        read_scope_granted=True,
        write_scope_granted=True,
        root_run_id=f"x-mon:{sub.subscription_id}:g{sub.generation}",
    )
    with pytest.raises(XProviderError):
        asyncio.run(mon.poll_once(sub.subscription_id, bad_ctx, worker_id="w-x"))

    # 2. CAMP-F quota exhausted -> returns CAMP_F_QUOTA_EXCEEDED without polling
    ok_ctx = bad_ctx.model_copy(update={"write_scope_granted": False})
    out_q = asyncio.run(mon.poll_once(sub.subscription_id, ok_ctx, worker_id="w-x"))
    assert out_q.polled is False and out_q.skipped_reason == "CAMP_F_QUOTA_EXCEEDED"

    # 3. Pause stop-fencing: paused subscription never polls even when quota is restored
    quota.remaining = 10
    mon.pause_subscription(sub.subscription_id, reason="owner_paused")
    out_p = asyncio.run(mon.poll_once(sub.subscription_id, ok_ctx, worker_id="w-x"))
    assert out_p.polled is False and str(out_p.skipped_reason).startswith("SUBSCRIPTION_NOT_ACTIVE")


# ---------------------------------------------------------------------------
# R5 — Event -> Task -> Notification Unified Delivery + Quiet Hours + Dedup
# ---------------------------------------------------------------------------


def test_r5_event_task_notification_e2e_quiet_hours_and_dedup_pg(
    dbs: dict[str, Database], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    monkeypatch.setenv("AIAGENT_EVENT_INGESTION_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_NOTIFICATION_SECRET_KEYS", _keyring_json("n1"))

    ctx = _setup_tenant_user_ws(dbs)
    webhook_deliveries: list[dict[str, Any]] = []

    class _NotifyWebhookHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            del fmt, args

        def do_POST(self) -> None:
            n = int(self.headers.get("Content-Length", "0"))
            webhook_deliveries.append(json.loads(self.rfile.read(n).decode("utf-8")))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _NotifyWebhookHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    wh_url = f"http://127.0.0.1:{srv.server_address[1]}/notify"

    try:
        # 1. Create consented notification binding via real API
        n_ring = KeyRing.from_json(_keyring_json("n1"))
        app = create_app(
            dbs["api"],
            storage_key_ring=KeyRing.single(b"S" * 32, key_id="s1"),
            egress_proxy="",
            notify_allow_private=frozenset({"127.0.0.1"}),
        )
        hdr = {"Authorization": f"Bearer {ctx['token']}"}
        with TestClient(app) as client:
            r_b = client.post(
                "/v1/notifications/bindings",
                headers=hdr,
                json={
                    "channel": "webhook",
                    "label": "Ops Hook",
                    "destination": {"url": wh_url},
                    "consentGranted": True,
                },
            )
            assert r_b.status_code in (200, 201), r_b.text
            binding_id = r_b.json()["binding"]["id"]

        # 2. Create Event Subscription with notification_binding_id + quiet hours policy (23:00-07:00 Asia/Tokyo)
        ring = SecretEncryptionRing("k1", {"k1": b"E" * 32})
        store = PostgresEventIngestionStore(dbs["api"], key_ring=ring)
        svc = EventIngestionService(store)
        sub, _ = svc.create_subscription(
            tenant_id=ctx["tenant_id"],
            owner_user_id=ctx["user_id"],
            workspace_id=ctx["workspace_id"],
            provider="webhook",
            transport="signed_webhook",
            provider_stable_identity="hooks.example.test",
            event_types=["deploy_alert"],
            goal_template="Investigate deploy alert",
            purpose="event_to_notification_e2e",
            notification_binding_id=binding_id,
            notification_policy={
                "timezoneId": "Asia/Tokyo",
                "quietStartHour": 23,
                "quietEndHour": 7,
                "intent": "digest_update",
            },
        )
        sub = svc.transition_status(
            tenant_id=ctx["tenant_id"],
            owner_user_id=ctx["user_id"],
            subscription_id=sub.subscription_id,
            action="enable",
            expected_revision=sub.revision,
        )

        # 3. Ingest event -> settle_receipt_tx -> creates canonical Task
        from aiagent_event_ingestion.contracts import NormalizedExternalEvent

        ev = NormalizedExternalEvent(
            subscription_id=sub.subscription_id,
            subscription_generation=sub.generation,
            provider="webhook",
            transport="signed_webhook",
            native_event_id="deliv-e2e-001",
            event_type="deploy_alert",
            post_kind="resource_changed",
            actor_stable_id="hooks.example.test",
            fetched_at=datetime.now(UTC),
            received_at=datetime.now(UTC),
            title="Deploy finished",
            content_excerpt="Release v2.4 deployed",
        )
        assert svc.ingest_normalized_event(sub, ev) == "accepted"
        processed = svc.worker.process_one(tenant_id=ctx["tenant_id"])
        assert processed is not None and processed.decision == "dispatch" and processed.task_id is not None

        # 4. Terminal notification during daytime in Asia/Tokyo (12:00 JST = 03:00 UTC) -> delivered via NotificationDeliveryWorker!
        daytime_utc = datetime(2026, 12, 14, 3, 0, 0, tzinfo=UTC)
        r_notif = notify_event_task_terminal(
            dbs["runtime"],  # Runs as aiagent_runtime using SECURITY DEFINER helpers (BE-P1-3 safe!)
            tenant_id=ctx["tenant_id"],
            task_id=processed.task_id,
            run_id=processed.run_id or uuid7(),
            terminal_status="SUCCEEDED",
            summary_text="Verified deploy v2.4 healthy",
            now_utc=daytime_utc,
        )
        assert r_notif is not None and r_notif["routed"] is True
        assert r_notif["enqueuedNotificationId"] is not None

        # 5. Replay / restart terminal notification -> zero duplicate outbox intents!
        r_notif_dup = notify_event_task_terminal(
            dbs["runtime"],
            tenant_id=ctx["tenant_id"],
            task_id=processed.task_id,
            run_id=processed.run_id or uuid7(),
            terminal_status="SUCCEEDED",
            summary_text="Verified deploy v2.4 healthy",
            now_utc=daytime_utc,
        )
        assert r_notif_dup is not None
        assert (
            r_notif_dup.get("action") == "suppress"
            or r_notif_dup.get("enqueuedNotificationId") == r_notif["enqueuedNotificationId"]
        )

        # 6. Deliver via NotificationDeliveryWorker -> actual HTTP POST to local fixture!
        worker = notifications.NotificationDeliveryWorker(
            dbs["api"],
            n_ring,
            egress_proxy="",
            allow_private_addrs=frozenset({"127.0.0.1"}),
            verify_ssl=False,
        )
        w_counts = asyncio.run(worker.run_once(tenant_id=ctx["tenant_id"], batch=10))
        assert w_counts.get("claimed", 0) >= 1, w_counts
        assert len(webhook_deliveries) == 1

        # 7. Quiet hours check: 01:00 JST (16:00 UTC) defers NORMAL_UPDATE to digest queue,
        #    while REQUIRED_ALERT is NEVER suppressed!
        #    (Reset terminal_notified_at between scenarios to simulate distinct event tasks.)
        quiet_utc = datetime(2026, 12, 14, 16, 0, 0, tzinfo=UTC)
        with dbs["api"].tx(tenant=ctx["tenant_id"]) as c:
            c.execute(
                "UPDATE agent.event_dispatch_receipts SET terminal_notified_at = NULL WHERE tenant_id=%s AND task_id=%s",
                (ctx["tenant_id"], processed.task_id),
            )
        r_quiet = notify_event_task_terminal(
            dbs["runtime"],
            tenant_id=ctx["tenant_id"],
            task_id=processed.task_id,
            run_id=processed.run_id or uuid7(),
            terminal_status="PARTIAL",
            summary_text="Partial observation during quiet hours",
            now_utc=quiet_utc,
        )
        assert r_quiet is not None and r_quiet["deliveryStatus"] == "DEFERRED_DIGEST"
        with dbs["api"].tx(tenant=ctx["tenant_id"]) as c:
            c.execute(
                "UPDATE agent.event_dispatch_receipts SET terminal_notified_at = NULL WHERE tenant_id=%s AND task_id=%s",
                (ctx["tenant_id"], processed.task_id),
            )

        with dbs["api"].tx(tenant=ctx["tenant_id"]) as c:
            c.execute(
                "UPDATE agent.event_subscriptions SET notification_policy_json = %s::jsonb WHERE tenant_id=%s AND id=%s",
                (
                    json.dumps(
                        {
                            "timezoneId": "Asia/Tokyo",
                            "quietStartHour": 23,
                            "quietEndHour": 7,
                            "intent": "required_alert",
                            "userRequired": True,
                        }
                    ),
                    ctx["tenant_id"],
                    sub.subscription_id,
                ),
            )
        r_req = notify_event_task_terminal(
            dbs["runtime"],
            tenant_id=ctx["tenant_id"],
            task_id=processed.task_id,
            run_id=processed.run_id or uuid7(),
            terminal_status="FAILED",
            summary_text="Critical failure",
            now_utc=quiet_utc,
        )
        assert r_req is not None and r_req["enqueuedNotificationId"] is not None
    finally:
        srv.shutdown()


# ---------------------------------------------------------------------------
# R6 & R7 — Durable Ordering Authority, Goal Revision Check, Privacy Erasure & RLS
# ---------------------------------------------------------------------------


def test_r6_r7_durable_ordering_goal_authority_retention_privacy_erasure_and_rls_pg(
    dbs: dict[str, Database],
) -> None:
    ctx_a = _setup_tenant_user_ws(dbs)
    ctx_b = _setup_tenant_user_ws(dbs)

    # Create a Persistent Goal at revision 2
    goal_id = uuid7()
    with dbs["api"].tx(tenant=ctx_a["tenant_id"]) as c:
        c.execute(
            """
            INSERT INTO agent.persistent_goals(
              tenant_id, id, owner_user_id, workspace_id, objective, state, revision, budget_micro_usd
            )
            VALUES (%s,%s,%s,%s,'Track price changes','active',2,1000000)
            """,
            (ctx_a["tenant_id"], goal_id, ctx_a["user_id"], ctx_a["workspace_id"]),
        )

    auth1 = PostgresEventOrderingAuthority(dbs["api"])

    # 1. Stale goal revision (1 < 2) rejected deterministically!
    ok_stale, reason_stale = auth1.claim_ordered(
        tenant_id=ctx_a["tenant_id"],
        owner_user_id=ctx_a["user_id"],
        workspace_id=ctx_a["workspace_id"],
        stream_kind="radar_plan",
        stream_key="plan-1",
        event_key="plan-1:r1",
        revision=1,
        goal_id=goal_id,
    )
    assert ok_stale is False and reason_stale == "STALE_GOAL_REVISION"

    # 2. Current goal revision (2) accepted
    ok_2, reason_2 = auth1.claim_ordered(
        tenant_id=ctx_a["tenant_id"],
        owner_user_id=ctx_a["user_id"],
        workspace_id=ctx_a["workspace_id"],
        stream_kind="radar_plan",
        stream_key="plan-1",
        event_key="plan-1:r2",
        revision=2,
        goal_id=goal_id,
    )
    assert ok_2 is True and reason_2 == "ACCEPTED"
    auth1.mark_succeeded(
        tenant_id=ctx_a["tenant_id"],
        stream_kind="radar_plan",
        stream_key="plan-1",
        event_key="plan-1:r2",
    )

    # 3. Simulated restart (brand-new instance on relay role): duplicate r2 & out-of-order r1 rejected!
    auth2 = PostgresEventOrderingAuthority(dbs["relay"])
    ok_dup, reason_dup = auth2.claim_ordered(
        tenant_id=ctx_a["tenant_id"],
        owner_user_id=ctx_a["user_id"],
        workspace_id=ctx_a["workspace_id"],
        stream_kind="radar_plan",
        stream_key="plan-1",
        event_key="plan-1:r2",
        revision=2,
        goal_id=goal_id,
    )
    assert ok_dup is False and reason_dup == "DUPLICATE_EVENT_KEY"

    ok_ooo, reason_ooo = auth2.claim_ordered(
        tenant_id=ctx_a["tenant_id"],
        owner_user_id=ctx_a["user_id"],
        workspace_id=ctx_a["workspace_id"],
        stream_kind="radar_plan",
        stream_key="plan-1",
        event_key="plan-1:r2-alt",
        revision=2,
        goal_id=goal_id,
        allow_same_revision_distinct_events=False,
    )
    assert ok_ooo is False and reason_ooo == "OUT_OF_ORDER_REVISION"

    # 4. Cross-tenant RLS isolation on event_ordering_watermarks
    with dbs["api"].tx(tenant=ctx_b["tenant_id"]) as c:
        assert c.execute("SELECT stream_key FROM agent.event_ordering_watermarks").fetchall() == []

    # 5. Privacy erasure removes user's ordering & telegram rows cleanly via ops role
    with dbs["ops"].tx() as c:
        erased = privacy.erase_external_channel_and_ordering_data(
            c, tenant_id=ctx_a["tenant_id"], owner_user_id=ctx_a["user_id"]
        )
    assert erased["event_ordering_watermarks"] == 1
    assert erased["event_ordering_seen_keys"] == 1

    # 6. Bounded retention purge removes expired rows
    past_now = datetime.now(UTC) - timedelta(days=10)
    ok_exp, _ = auth1.claim_ordered(
        tenant_id=ctx_a["tenant_id"],
        owner_user_id=ctx_a["user_id"],
        workspace_id=ctx_a["workspace_id"],
        stream_kind="radar_plan",
        stream_key="plan-exp",
        event_key="plan-exp:r1",
        revision=1,
        ttl_days=1,
        now=past_now,
    )
    assert ok_exp is True
    # Default purge_expired preserves watermarks (R8-08) while deleting expired seen_keys!
    purged_seen, purged_wm = PostgresEventOrderingAuthority(dbs["ops"]).purge_expired()
    assert purged_seen >= 1 and purged_wm == 0


# =============================================================================
# R8-01 — Canonical Channel Egress Authority (Production Fail-Closed)
# =============================================================================


def test_r8_01_canonical_channel_egress_fail_closed_production(monkeypatch: Any) -> None:
    import pytest
    from aiagent_connectors.channel_egress import (
        CanonicalChannelEgress,
        ChannelEgressError,
        validate_channel_base_url,
    )

    # 1. Production rejects arbitrary origin, private IP, non-HTTPS, and loopback
    with pytest.raises(ChannelEgressError) as exc1:
        validate_channel_base_url("google_gmail", "https://evil.example.com", profile="production")
    assert exc1.value.code == "PRODUCTION_ORIGIN_MISMATCH"

    from aiagent_connectors.contracts import ManifestValidationError

    with pytest.raises(ManifestValidationError):
        validate_channel_base_url("telegram_bot", "http://127.0.0.1:9999", profile="production")

    with pytest.raises(ManifestValidationError) as exc2:
        validate_channel_base_url("telegram_bot", "https://127.0.0.1:9999", profile="production")
    assert exc2.value.code == "PRIVATE_ORIGIN_FORBIDDEN"

    with pytest.raises(ManifestValidationError) as exc3:
        validate_channel_base_url("google_gmail", "https://169.254.169.254", profile="production")
    assert exc3.value.code == "PRIVATE_ORIGIN_FORBIDDEN"

    # 2. Production without proxy fails closed (NO direct urllib fallback!)
    egress_no_proxy = CanonicalChannelEgress(
        provider_id="google_gmail",
        control_operation="gmail_channel_read",
        profile="production",
        egress_proxy_url="",
        permit_issuer=lambda _op, _t, _w, _u: "permit-tok",
    )
    with pytest.raises(ChannelEgressError) as exc_np:
        egress_no_proxy.send(
            tenant_id=uuid7(),
            owner_user_id=uuid7(),
            workspace_id=uuid7(),
            base_url=None,
            method="GET",
            path_and_query="/gmail/v1/users/me/profile",
            headers={},
        )
    assert exc_np.value.code == "EGRESS_PROXY_UNCONFIGURED"

    # 3. Production without Sentinel permit issuer fails closed
    egress_no_permit = CanonicalChannelEgress(
        provider_id="telegram_bot",
        control_operation="telegram_channel_api",
        profile="production",
        egress_proxy_url="http://egress-proxy:3128",
        permit_issuer=None,
    )
    with pytest.raises(ChannelEgressError) as exc_perm:
        egress_no_permit.send(
            tenant_id=uuid7(),
            owner_user_id=uuid7(),
            workspace_id=uuid7(),
            base_url=None,
            method="POST",
            path_and_query="/bot123456:SECRET/getMe",
            headers={},
        )
    assert exc_perm.value.code == "SENTINEL_PERMIT_REQUIRED"

    # 4. Revoked attestation fails closed before any network call
    from types import SimpleNamespace

    from aiagent_core import config as core_config

    monkeypatch.setattr(
        core_config,
        "check_untrusted_admission_allowed",
        lambda _role: SimpleNamespace(allowed=False, revoked_reason="ATTESTATION_REVOKED", failure_reason="REVOKED"),
    )
    egress_revoked = CanonicalChannelEgress(
        provider_id="google_gmail",
        control_operation="gmail_channel_read",
        profile="production",
        egress_proxy_url="http://egress-proxy:3128",
        permit_issuer=lambda _op, _t, _w, _u: "permit-tok",
    )
    with pytest.raises(ChannelEgressError) as exc_att:
        egress_revoked.send(
            tenant_id=uuid7(),
            owner_user_id=uuid7(),
            workspace_id=uuid7(),
            base_url=None,
            method="GET",
            path_and_query="/gmail/v1/users/me/profile",
            headers={},
        )
    assert exc_att.value.code == "ATTESTATION_DENIED"


# =============================================================================
# R8-02 — Gmail Real Production Composition (Lazy Init, Bounded Retry, CAMP-F Quota, Cursor CAS)
# =============================================================================


def test_r8_02_gmail_supervisor_lazy_factory_retry_quota_and_cursor_fencing_pg(
    dbs: dict[str, Database], monkeypatch: Any
) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    monkeypatch.setenv("AIAGENT_EVENT_INGESTION_ENABLED", "1")
    from urllib.parse import urlparse

    from aiagent_connectors.quota import CampFQuotaPort, PostgresConnectorQuotaLedger

    ctx = _setup_tenant_user_ws(dbs)
    api_store = PostgresEventIngestionStore(dbs["api"])
    relay_store = PostgresEventIngestionStore(dbs["relay"])
    svc_ing = EventIngestionService(api_store)
    sub, _ = svc_ing.create_subscription(
        tenant_id=ctx["tenant_id"],
        owner_user_id=ctx["user_id"],
        workspace_id=ctx["workspace_id"],
        provider="gmail",
        transport="connector_poll",
        provider_stable_identity="gmail-r8-lazy-001",
        event_types=["email_received"],
        goal_template="Triage R8 lazy email",
        purpose="gmail_event_monitoring",
        consent_ref="consent-r8-gmail",
        display_hint="R8 Lazy Gmail",
    )
    sub = svc_ing.transition_status(
        tenant_id=ctx["tenant_id"],
        owner_user_id=ctx["user_id"],
        subscription_id=sub.subscription_id,
        action="enable",
        expected_revision=sub.revision,
    )

    class _R8GmailHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path.endswith("/profile"):
                body = json.dumps({"historyId": "500"}).encode()
            elif parsed.path.endswith("/messages"):
                body = json.dumps({"messages": [{"id": "m-r8-1"}]}).encode()
            elif parsed.path.endswith("/history"):
                body = json.dumps(
                    {"history": [{"messagesAdded": [{"message": {"id": "m-r8-2"}}]}], "historyId": "501"}
                ).encode()
            elif "/messages/" in parsed.path:
                mid = parsed.path.rsplit("/", 1)[-1]
                body = json.dumps(
                    {
                        "id": mid,
                        "threadId": f"th-{mid}",
                        "labelIds": ["INBOX"],
                        "snippet": "R8 lazy factory test",
                        "payload": {"headers": [{"name": "Subject", "value": f"R8 Subject {mid}"}]},
                    }
                ).encode()
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _R8GmailHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        gmail_base = f"http://127.0.0.1:{srv.server_port}"
        quota_port = CampFQuotaPort(PostgresConnectorQuotaLedger(dbs["api"]))
        cred_resolver = _StaticGmailCredResolver(GmailAuthGrant(access_token="ya29.r8-lazy-tok"))
        factory_attempts = {"n": 0}

        def _flaky_factory() -> dict[str, Any]:
            factory_attempts["n"] += 1
            if factory_attempts["n"] == 1:
                raise RuntimeError("transient_vault_init_error")
            return build_default_connector_pollers(
                gmail_credential_resolver=cred_resolver,
                gmail_api_base_url=gmail_base,
                allow_local_http=True,
                quota_port=quota_port,
            )

        # H-02 fix: connector_pollers is EMPTY, only factory is provided!
        sup = EventWorkerSupervisor(
            relay_store,
            db=dbs["relay"],
            worker_id="r8-lazy-worker",
            process_role="relay",
            connector_pollers={},
            connector_pollers_factory=_flaky_factory,
        )

        # Cycle 1: factory fails -> bounded backoff recorded, 0 crash
        sup.run_poll_cycle()
        assert factory_attempts["n"] == 1
        assert sup._poller_init_failures == 1
        assert sup._poller_init_next_retry_at is not None

        # Cycle 2 immediately: within backoff window -> skipped (bounded retry)
        sup.run_poll_cycle()
        assert factory_attempts["n"] == 1

        # Advance past backoff -> Cycle 3 succeeds, lazily populates poller, fetches Gmail bootstrap + message!
        sup._poller_init_next_retry_at = datetime.now(UTC) - timedelta(seconds=1)
        sup.run_poll_cycle()
        assert factory_attempts["n"] == 2
        assert sup._pollers_initialized is True

        # Verify CAMP-F PostgresConnectorQuotaLedger recorded real provider operations!
        with dbs["api"].tx(tenant=ctx["tenant_id"]) as c:
            q_ops = [
                str(r["operation_id"])
                for r in c.execute(
                    "SELECT operation_id FROM agent.connector_quota_reservations"
                    " WHERE tenant_id = %s::uuid AND provider_id = 'google_gmail'",
                    (ctx["tenant_id"],),
                ).fetchall()
            ]
        sub_check = api_store.get_subscription(ctx["tenant_id"], ctx["user_id"], sub.subscription_id)
        assert "gmail.profile.get" in q_ops, f"q_ops={q_ops} sub={sub_check}"
        assert "gmail.messages.get" in q_ops, f"q_ops={q_ops} sub={sub_check}"

        # Verify cursor CAS fencing rejects stale lease epoch
        from aiagent_event_ingestion.contracts import CursorState

        ok_stale = relay_store.update_cursor_state(
            ctx["tenant_id"],
            sub.subscription_id,
            cursor=CursorState(since_id="999"),
            expected_lease_owner="wrong-owner",
            expected_lease_epoch=9999,
        )
        assert ok_stale is False
    finally:
        srv.shutdown()


# =============================================================================
# R8-03/04/05 — Telegram Durable Inbox Crash Recovery, Cross-Owner & Polling Worker
# =============================================================================


def test_r8_03_04_05_telegram_durable_inbox_cross_owner_and_polling_worker_pg(
    dbs: dict[str, Database], monkeypatch: Any
) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    monkeypatch.setenv("AIAGENT_EVENT_INGESTION_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_TELEGRAM_ALLOW_LOCAL_FIXTURE", "1")
    import pytest
    from aiagent_connectors.telegram_service import TelegramChannelError, TelegramChannelService, TelegramPollingWorker

    ctx_a = _setup_tenant_user_ws(dbs)
    # Create second owner in SAME tenant
    user_b = uuid7()
    ws_b = uuid7()
    with dbs["owner"].tx() as c:
        c.execute("INSERT INTO agent.users(id) VALUES (%s)", (user_b,))
        c.execute(
            "INSERT INTO agent.tenant_memberships(tenant_id, user_id, role_code) VALUES (%s,%s,'member')",
            (ctx_a["tenant_id"], user_b),
        )
        c.execute(
            "INSERT INTO agent.workspaces(tenant_id, id, owner_user_id) VALUES (%s,%s,%s)",
            (ctx_a["tenant_id"], ws_b, user_b),
        )

    tg_state: dict[str, Any] = {"sent": [], "updates": []}

    class _R8TgHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            payload = json.loads(raw.decode("utf-8")) if raw else {}
            if self.path.endswith("/sendMessage"):
                tg_state["sent"].append(payload)
                resp = {"ok": True, "result": {"message_id": len(tg_state["sent"])}}
            elif self.path.endswith("/getUpdates"):
                offset = int(payload.get("offset", 0))
                batch = [u for u in tg_state["updates"] if int(u["update_id"]) >= offset]
                resp = {"ok": True, "result": batch}
            else:
                resp = {"ok": True, "result": True}
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(resp).encode("utf-8"))

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _R8TgHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        tg_base = f"http://127.0.0.1:{srv.server_port}"
        svc = TelegramChannelService(dbs["api"], profile="test", allow_local_http=True)
        svc.configure_bot(
            ctx_a["scope"],
            bot_ref="bot-r8",
            bot_token="123456:R8_POLL_TOKEN",
            webhook_secret="",
            mode="polling",
            api_base_url=tg_base,
        )

        # Cross-owner overwrite in SAME tenant MUST fail with 403!
        with pytest.raises(TelegramChannelError) as exc_co:
            svc.configure_bot(
                Scope(tenant_id=ctx_a["tenant_id"], user_id=user_b, workspace_id=ws_b),
                bot_ref="bot-r8",
                bot_token="999:HIJACK",
                webhook_secret="",
                mode="polling",
                api_base_url=tg_base,
            )
        assert exc_co.value.http_status == 403

        # Create pairing challenge in DB and pair via real /pair update delivered through TelegramPollingWorker inside EventWorkerSupervisor!
        from aiagent_connectors.telegram_service import _compute_pairing_hmac

        nonce = secrets.token_hex(16)
        tok = _compute_pairing_hmac(ctx_a["tenant_id"], ctx_a["user_id"], ctx_a["workspace_id"], nonce)
        with dbs["api"].tx(tenant=ctx_a["tenant_id"]) as c:
            c.execute(
                """
                INSERT INTO agent.telegram_pairing_challenges(
                  tenant_id, nonce, owner_user_id, workspace_id, bot_ref, expires_at
                )
                VALUES (%s::uuid, %s, %s::uuid, %s::uuid, 'bot-r8', now() + interval '10 minutes')
                """,
                (ctx_a["tenant_id"], nonce, ctx_a["user_id"], ctx_a["workspace_id"]),
            )
        tg_state["updates"] = [
            {
                "update_id": 700,
                "message": {
                    "chat": {"id": 888001, "type": "private"},
                    "from": {"id": 666001},
                    "text": f"/pair {nonce} {tok}",
                },
            },
            {
                "update_id": 701,
                "message": {
                    "chat": {"id": 888001, "type": "private"},
                    "from": {"id": 666001},
                    "text": "/task R8 polling task",
                },
            },
        ]

        api_store = PostgresEventIngestionStore(dbs["api"])
        poller = TelegramPollingWorker(dbs["api"], svc, worker_id="r8-tg-poll-1")
        sup = EventWorkerSupervisor(
            api_store,
            db=dbs["api"],
            worker_id="r8-tg-sup",
            process_role="api",
            connector_pollers={},
            telegram_poller_getter=lambda: poller,
        )
        res_poll = sup.run_poll_cycle()
        assert res_poll["telegramUpdates"] == 2

        # Verify durable inbox recorded EXECUTED for update 701 and replaying 701 does NOT create a second task!
        with dbs["api"].tx(tenant=ctx_a["tenant_id"]) as c:
            row_701 = c.execute(
                "SELECT status, reply_status FROM agent.telegram_seen_updates"
                " WHERE tenant_id = %s::uuid AND bot_ref = 'bot-r8' AND update_id = 701",
                (ctx_a["tenant_id"],),
            ).fetchone()
            assert row_701 is not None and row_701["status"] == "EXECUTED"
            t_cnt_before = int(
                c.execute(
                    "SELECT COUNT(*) AS n FROM agent.tasks WHERE tenant_id = %s::uuid",
                    (ctx_a["tenant_id"],),
                ).fetchone()["n"]
            )

        dup = svc.process_bot_update(
            tenant_id=ctx_a["tenant_id"],
            bot_ref="bot-r8",
            update=tg_state["updates"][1],
        )
        assert dup["duplicate"] is True
        with dbs["api"].tx(tenant=ctx_a["tenant_id"]) as c:
            t_cnt_after = int(
                c.execute(
                    "SELECT COUNT(*) AS n FROM agent.tasks WHERE tenant_id = %s::uuid",
                    (ctx_a["tenant_id"],),
                ).fetchone()["n"]
            )
        assert t_cnt_after == t_cnt_before

        # Legacy NULL telegram_user_id pairing fails closed with TELEGRAM_PAIRING_REAUTH_REQUIRED
        with dbs["api"].tx(tenant=ctx_a["tenant_id"]) as c:
            c.execute(
                "UPDATE agent.telegram_pairings SET telegram_user_id = NULL WHERE tenant_id = %s::uuid AND chat_id = 888001",
                (ctx_a["tenant_id"],),
            )
        with pytest.raises(TelegramChannelError) as exc_leg:
            svc.process_bot_update(
                tenant_id=ctx_a["tenant_id"],
                bot_ref="bot-r8",
                update={
                    "update_id": 702,
                    "message": {
                        "chat": {"id": 888001, "type": "private"},
                        "from": {"id": 666001},
                        "text": "/task should fail legacy",
                    },
                },
            )
        assert exc_leg.value.code == "TELEGRAM_PAIRING_REAUTH_REQUIRED"

        # Revoke bot invalidates config_generation
        rev = svc.revoke_bot(
            ctx_a["scope"],
            bot_ref="bot-r8",
        )
        assert rev["revoked"] is True
    finally:
        srv.shutdown()


# =============================================================================
# R8-06 — Atomic Terminal Notification & Crash Reconciliation (BE-P1-3 Safe)
# =============================================================================


def test_r8_06_atomic_terminal_notification_and_crash_reconciliation_pg(dbs: dict[str, Database]) -> None:

    from aiagent_core import notifications
    from aiagent_event_ingestion.notification_intelligence import reconcile_unnotified_event_tasks

    ctx = _setup_tenant_user_ws(dbs)
    n_ring = KeyRing.from_json(_keyring_json("r8n"))

    b = notifications.create_binding(
        dbs["api"],
        n_ring,
        tenant_id=ctx["tenant_id"],
        user_id=ctx["user_id"],
        workspace_id=ctx["workspace_id"],
        channel="webhook",
        label="R8 Reconcile Hook",
        destination={"url": "http://127.0.0.1:9999/hook"},
        consent_granted=True,
        timezone_id="UTC",
        quiet_start_hour=23,
        quiet_end_hour=7,
    )
    ring = SecretEncryptionRing("k1", {"k1": b"E" * 32})
    store = PostgresEventIngestionStore(dbs["api"], key_ring=ring)
    service = EventIngestionService(store)
    sub, wh_secret = service.create_subscription(
        tenant_id=ctx["tenant_id"],
        owner_user_id=ctx["user_id"],
        workspace_id=ctx["workspace_id"],
        provider="webhook",
        transport="signed_webhook",
        provider_stable_identity="hooks.r8.example.test",
        event_types=["deploy_alert"],
        goal_template="Investigate R8 crash alert",
        purpose="event_to_notification_e2e",
        consent_ref="consent-r8-notif",
        display_hint="R8 Reconcile",
        notification_binding_id=b["id"],
        notification_policy={"timezoneId": "UTC", "quietStartHour": 0, "quietEndHour": 0},
    )
    sub = service.transition_status(
        tenant_id=ctx["tenant_id"],
        owner_user_id=ctx["user_id"],
        subscription_id=sub.subscription_id,
        action="enable",
        expected_revision=sub.revision,
    )
    from aiagent_event_ingestion.contracts import NormalizedExternalEvent

    ev = NormalizedExternalEvent(
        subscription_id=sub.subscription_id,
        subscription_generation=sub.generation,
        provider="webhook",
        transport="signed_webhook",
        native_event_id="r8-crash-deliv-1",
        event_type="deploy_alert",
        post_kind="resource_changed",
        actor_stable_id="hooks.r8.example.test",
        fetched_at=datetime.now(UTC),
        received_at=datetime.now(UTC),
        title="R8 Crash Alert",
        content_excerpt="Crash test secret email alice@secret.test bot123456:ABCDEF1234567890",
    )
    assert service.ingest_normalized_event(sub, ev) == "accepted"
    processed = service.worker.process_one(tenant_id=ctx["tenant_id"])
    assert processed is not None and processed.task_id is not None

    # Simulate task finishing SUCCEEDED while worker crashed BEFORE calling notify_event_task_terminal!
    with dbs["runtime"].tx(tenant=ctx["tenant_id"]) as c:
        c.execute(
            "UPDATE agent.tasks SET status_code = 'SUCCEEDED' WHERE tenant_id = %s::uuid AND id = %s::uuid",
            (ctx["tenant_id"], processed.task_id),
        )
        c.execute(
            "UPDATE agent.runs SET status_code = 'SUCCEEDED',"
            " result_text = 'Finished for alice@secret.test token=bot123456:SECRET_TOKEN_XYZ'"
            " WHERE tenant_id = %s::uuid AND task_id = %s::uuid",
            (ctx["tenant_id"], processed.task_id),
        )

    # Reconcile via aiagent_relay role (BE-P1-3 safe narrow SECURITY DEFINER helper!)
    rec1 = reconcile_unnotified_event_tasks(dbs["relay"], batch=25)
    assert rec1["scanned"] >= 1 and rec1["routed"] >= 1 and rec1["errors"] == 0

    # Verify secret/email redaction in enqueued notification_intents AND terminal_notified_at stamped!
    with dbs["api"].tx(tenant=ctx["tenant_id"]) as c:
        drow = c.execute(
            "SELECT terminal_notified_at, terminal_status, terminal_notification_intent_id::text"
            " FROM agent.event_dispatch_receipts WHERE tenant_id = %s::uuid AND task_id = %s::uuid",
            (ctx["tenant_id"], processed.task_id),
        ).fetchone()
        assert drow is not None and drow["terminal_notified_at"] is not None
        assert drow["terminal_status"] == "SUCCEEDED"
        irow = c.execute(
            "SELECT summary_text FROM agent.notification_intents WHERE tenant_id = %s::uuid AND id = %s::uuid",
            (ctx["tenant_id"], drow["terminal_notification_intent_id"]),
        ).fetchone()
        assert irow is not None
        assert "alice@secret.test" not in str(irow["summary_text"])
        assert "SECRET_TOKEN_XYZ" not in str(irow["summary_text"])

    # Second reconciliation sweep is a clean 0-op no-op (no duplicate notification!)
    rec2 = reconcile_unnotified_event_tasks(dbs["relay"], batch=25)
    assert rec2["scanned"] == 0 and rec2["routed"] == 0


# =============================================================================
# R8-08 — Durable Ordering Integrated with AutonomousDiscoveryLoop (CAMP-C Frontier + Goal)
# =============================================================================


def test_r8_08_durable_ordering_integrated_with_autonomous_discovery_loop_pg(dbs: dict[str, Database]) -> None:
    from aiagent_intelligence.autonomous_radar import (
        AuthorizedEventWakeEnvelope,
        AutonomousDiscoveryLoop,
        PostgresDiscoveryFrontierStore,
        PostgresEventOrderingAuthority,
    )
    from aiagent_intelligence.contracts import Principal, SourceRecord
    from aiagent_intelligence.opportunity_radar import DiscoverySlot as RadarDiscoverySlot

    ctx = _setup_tenant_user_ws(dbs)
    principal = Principal(
        tenant_id=ctx["tenant_id"],
        owner_user_id=ctx["user_id"],
        workspace_id=ctx["workspace_id"],
    )
    goal_id = uuid7()
    with dbs["api"].tx(tenant=ctx["tenant_id"]) as c:
        c.execute(
            """
            INSERT INTO agent.persistent_goals(
              tenant_id, id, owner_user_id, workspace_id, objective, state, revision, budget_micro_usd
            )
            VALUES (%s,%s,%s,%s,'Monitor deals','active',2,1000000)
            """,
            (ctx["tenant_id"], goal_id, ctx["user_id"], ctx["workspace_id"]),
        )

    class _StubAdapter:
        total_cost_micro_usd = 0
        held_unknown_cost_micro_usd = 0

        def fetch_slot(
            self, slot: RadarDiscoverySlot, *, principal: Principal, max_items: int = 10, now: datetime | None = None
        ) -> list[SourceRecord]:
            return []

    frontier_store = PostgresDiscoveryFrontierStore(dbs["api"])
    loop = AutonomousDiscoveryLoop(frontier_store=frontier_store, adapter=_StubAdapter())
    # Automatically wired to PostgresEventOrderingAuthority when using PostgresDiscoveryFrontierStore!
    assert isinstance(loop.durable_ordering, PostgresEventOrderingAuthority)

    now = datetime.now(UTC)
    # 1. Stale goal_revision (1 != DB 2) is rejected fail-closed!
    stale_wake = AuthorizedEventWakeEnvelope(
        event_id="ev-stale-1",
        stream_id="gmail-stream-1",
        provider="gmail",
        tenant_id=ctx["tenant_id"],
        owner_user_id=ctx["user_id"],
        workspace_id=ctx["workspace_id"],
        goal_id=goal_id,
        sequence=1,
        occurred_at=now,
        payload_digest="dig1",
    )
    res_stale = loop.run_cycle(
        principal=principal,
        goal_id=goal_id,
        plan_id="plan-r8",
        goal_revision=1,
        seed_queries=("camera",),
        providers=("stub",),
        wake_envelope=stale_wake,
        now=now,
    )
    assert res_stale.next_action == "IDLE"
    assert res_stale.skipped_reason == "DURABLE_ORDERING_STALE_GOAL_REVISION"

    # 2. Valid goal_revision=2, two distinct events on the SAME sequence=2 both accepted!
    wake_a = AuthorizedEventWakeEnvelope(
        event_id="ev-same-rev-a",
        stream_id="gmail-stream-1",
        provider="gmail",
        tenant_id=ctx["tenant_id"],
        owner_user_id=ctx["user_id"],
        workspace_id=ctx["workspace_id"],
        goal_id=goal_id,
        sequence=2,
        occurred_at=now,
        payload_digest="digA",
    )
    res_a = loop.run_cycle(
        principal=principal,
        goal_id=goal_id,
        plan_id="plan-r8",
        goal_revision=2,
        seed_queries=("camera",),
        providers=("stub",),
        wake_envelope=wake_a,
        now=now,
    )
    assert res_a.skipped_reason is None

    # Replay of wake_a MUST be rejected as SUCCEEDED duplicate
    res_a_dup = loop.run_cycle(
        principal=principal,
        goal_id=goal_id,
        plan_id="plan-r8",
        goal_revision=2,
        seed_queries=("camera",),
        providers=("stub",),
        wake_envelope=wake_a,
        now=now,
    )
    assert res_a_dup.skipped_reason == "DURABLE_ORDERING_DUPLICATE_EVENT_KEY"

    # Distinct event wake_b on SAME goal_revision=2 & sequence=2 is accepted!
    wake_b = AuthorizedEventWakeEnvelope(
        event_id="ev-same-rev-b",
        stream_id="gmail-stream-1",
        provider="gmail",
        tenant_id=ctx["tenant_id"],
        owner_user_id=ctx["user_id"],
        workspace_id=ctx["workspace_id"],
        goal_id=goal_id,
        sequence=2,
        occurred_at=now,
        payload_digest="digB",
    )
    res_b = loop.run_cycle(
        principal=principal,
        goal_id=goal_id,
        plan_id="plan-r8",
        goal_revision=2,
        seed_queries=("lens",),
        providers=("stub",),
        wake_envelope=wake_b,
        now=now,
    )
    assert res_b.skipped_reason is None

    # 3. RETRYABLE_FAILURE allows safe retry; UNKNOWN rejects blind re-execution!
    auth = loop.durable_ordering
    ok_r, _ = auth.claim_ordered(
        tenant_id=ctx["tenant_id"],
        owner_user_id=ctx["user_id"],
        workspace_id=ctx["workspace_id"],
        stream_kind="radar:gmail",
        stream_key="plan-r8:retry",
        event_key="ev-retry-1",
        revision=2,
        goal_id=goal_id,
        expected_goal_revision=2,
        plan_id="plan-r8",
    )
    assert ok_r is True
    auth.mark_retryable_failure(
        tenant_id=ctx["tenant_id"],
        stream_kind="radar:gmail",
        stream_key="plan-r8:retry",
        event_key="ev-retry-1",
    )
    ok_retry, reason_retry = auth.claim_ordered(
        tenant_id=ctx["tenant_id"],
        owner_user_id=ctx["user_id"],
        workspace_id=ctx["workspace_id"],
        stream_kind="radar:gmail",
        stream_key="plan-r8:retry",
        event_key="ev-retry-1",
        revision=2,
        goal_id=goal_id,
        expected_goal_revision=2,
        plan_id="plan-r8",
    )
    assert ok_retry is True and reason_retry == "RETRY_CLAIMED"

    auth.mark_unknown(
        tenant_id=ctx["tenant_id"],
        stream_kind="radar:gmail",
        stream_key="plan-r8:retry",
        event_key="ev-retry-1",
    )
    ok_unk, reason_unk = auth.claim_ordered(
        tenant_id=ctx["tenant_id"],
        owner_user_id=ctx["user_id"],
        workspace_id=ctx["workspace_id"],
        stream_kind="radar:gmail",
        stream_key="plan-r8:retry",
        event_key="ev-retry-1",
        revision=2,
        goal_id=goal_id,
        expected_goal_revision=2,
        plan_id="plan-r8",
    )
    assert ok_unk is False and reason_unk == "EVENT_EFFECT_UNKNOWN"
