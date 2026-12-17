# External Verification Gates (Pre-GA)

CI およびローカル自動テストで検証できない、実機・外部サービス・長期稼働に依存するリリース前確認項目の一覧です。

| ゲート | 対象 | 必要な前提条件・確認内容 |
|---|---|---|
| **iOS 実機署名・動作確認** | `client/tauri/`, `client-app-web` | Apple Developer 署名証明書・Provisioning Profile（または自己署名）を用いた Tauri v2 IPA の実機インストール、IME・Safe Area・TLS 接続動作確認 |
| **Android 実機署名・動作確認** | `client/tauri/`, `client-app-web` | リリース用 Keystore による Tauri v2 署名 APK、API 26+ / 34+ 実機での IME・タッチ・Safe Area・TLS 接続動作確認 |
| **Windows 署名・実機確認** | `client/windows/`, `client-app-desktop` | Authenticode コード署名、実 Windows 環境での GUI・Credential Manager・Local Device Agent（Named Pipe / DPAPI / 実ドライバ）動作確認 |
| **Windows 11 + WSL2 導入確認** | `deploy/scripts/install.ps1` | 実 Windows 11 + WSL2 / Docker Desktop 環境での `doctor` / `install` / 起動確認 |
| **実 LLM / 外部 API 結合確認** | `backend/packages/connectors/` | 実 API キー・OAuth 資格情報（Anthropic / OpenAI / Gemini / Telegram / X / Keepa / Amazon 等）および本番ドメイン TLS 環境でのスモークテスト |
| **長期ソークテスト** | Backend + Clients | ステージング環境での 24h/72h 連続稼働・メモリ RSS 推移・Prometheus メトリクス確認、クライアント 60 分ソーク（60Hz フレーム p95 < 16.6ms） |
