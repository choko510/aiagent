# Wave 4 External Gates Register

- **Branch**: `integration/wave4-unified-product-closure` (PR `#192`, Draft)
- **Final Code SHA**: `de4f7beeb7231fa6219b969515b8bc8ba17112a5`
- **Audited Hotfix SHA**: `92d1067b0af4e49baf04fbf34895ef7ec3bc2600`
- **Policy**: Missing internal implementation is **never** classified as `EXTERNAL_GATE`. Only genuine external credentials, physical hardware, and signing infrastructure remain gated outside CI.

| Gate ID | Category | Affected Scope | Internal Status | Verification Required Outside CI |
|---|---|---|---|---|
| `EXT-GATE-01` | Live Google OAuth / Gmail API | CAMP-H (`SPEC-GAP-0051`, `H-FINAL-02`) | `VERIFIED_PRODUCT_PATH` (Relay Vault RPC + fixture E2E PASS) | Live Google OAuth consent, live Gmail History API polling & token rotation |
| `EXT-GATE-02` | Live Telegram Bot API | CAMP-H (`SPEC-GAP-0052`, `H-FINAL-01`) | `VERIFIED_PRODUCT_PATH` (Durable outbox + generation fencing PASS) | Live Telegram Bot token, webhook/long-poll delivery, live `/approve` & `/reject` |
| `EXT-GATE-03` | Live X (Twitter) Credentials | CAMP-H (`SPEC-GAP-0004`, `0053`, `0058`) | `VERIFIED_PRODUCT_PATH` (TwiFork/twscrape/Browser Handoff/cursors PASS) | Live X account credentials, live timeline/stream polling, live browser handoff |
| `EXT-GATE-04` | Live GitHub / LLM API Keys | CAMP-E (`E-FINAL-01`, `E-FINAL-02`) | `VERIFIED_PRODUCT_PATH` (Real Git commit/approval + Sentinel fixture PASS) | Live GitHub remote push/PR creation & live external LLM provider billing |
| `EXT-GATE-05` | Physical Windows GUI | CAMP-J (`SPEC-GAP-0094`, `0096`) | `VERIFIED_PRODUCT_PATH` (Windows-only Device Agent & routing PASS) | Real Windows desktop UI automation / screen capture on physical host |
| `EXT-GATE-06` | Physical USB / ADB Device | CAMP-J (`SPEC-GAP-0096`) | `VERIFIED_PRODUCT_PATH` (Local-only USB/ADB policy & cloud-fallback denial PASS) | Real Android device connected over physical USB/ADB |
| `EXT-GATE-07` | Physical 2-PC Handoff | CAMP-J (`SPEC-GAP-0095`, `J-FINAL-02`) | `VERIFIED_PRODUCT_PATH` (Postgres handoff lifecycle + artifact transport PASS) | Two physical machines executing live cross-device session handoff |
| `EXT-GATE-08` | Authenticode Code Signing | CAMP-J (`SPEC-GAP-0094`) | `VERIFIED_PRODUCT_PATH` (Windows installer build & verification PASS) | Production EV/Authenticode signing certificate for Windows installer binaries |
