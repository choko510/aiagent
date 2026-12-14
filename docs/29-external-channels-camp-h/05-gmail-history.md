# R2 — Gmail History Read Client (`0051`, `0059`)

- **Implementation**: `aiagent_event_ingestion/gmail_client.py` (`GatewayGmailReadClient`, `VaultGmailCredentialResolver`, `build_default_connector_pollers`), `aiagent_connectors/adapters.py` (`list_history` operation), `aiagent_event_ingestion/adapters.py` (`GmailConnectorPollAdapter`).
- **Security & Semantics**: Least scope (`gmail.readonly`) with explicit `consent_ref`, opaque `historyId` cursor pagination, message-level dedup, `404` expired-cursor bounded resync without duplicate event flood, `401`/`403` auth-revocation hard stop, `429`/`5xx` backoff + CAMP-F durable quota accounting, redacted telemetry, zero auto-send/delete.
- **Verification**: `test_r2_gmail_history_pagination_dedup_resync_revocation_and_lease_pg` PASSED on PG15 through `EventWorkerSupervisor` against an authorized local HTTP fixture.
- **External Gate**: Live Google OAuth client credentials / refresh tokens remain external live-environment gates.
