# aiagent-automation

Watch ライフサイクル、定期スケジュール、通知 Outbox、および有限サイクルの自律キャンペーン実行（`Campaign` / `Endless Run`）を提供するパッケージです。

- キュー契約は `aiagent-core` の `QueuePort`（`run` キュー）に準拠し、予算・レート制限・キャンセル・停止条件を強制します。
- テストは `backend/` から `uv run pytest -q packages/automation/tests` で実行できます。
