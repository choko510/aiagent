# External Verification Gates (Pre-GA)

CI およびローカル自動テストで検証できない、実機・外部サービス・長期稼働に依存するリリース前確認項目の一覧です。

| ゲート | 対象 | 必要な前提条件・確認内容 |
|---|---|---|
| **iOS 実機署名・動作確認** | `client/ios/`, `client-app-ios` | Apple Developer 署名証明書・Provisioning Profile を用いた実機インストール、IME・Safe Area・Keychain 動作確認（未署名ビルドは CI で確認済み） |
| **Android 実機署名・動作確認** | `client/android/`, `client-app-android` | リリース用 Keystore による署名 APK、API 34+ 実機での IME・タッチ・Safe Area・Keystore 動作確認 |
| **Windows 署名・実機確認** | `client/windows/`, `client-app-desktop` | Authenticode コード署名、実 Windows 環境での GUI・Credential Manager・Local Device Agent（Named Pipe / DPAPI / 実ドライバ）動作確認 |
| **Windows 11 + WSL2 導入確認** | `deploy/scripts/install.ps1` | 実 Windows 11 + WSL2 / Docker Desktop 環境での `doctor` / `install` / 起動確認 |
| **実 LLM / 外部 API 結合確認** | `backend/packages/connectors/` | 実 API キー・OAuth 資格情報（Anthropic / OpenAI / Gemini / Telegram / X / Keepa / Amazon 等）および本番ドメイン TLS 環境でのスモークテスト |
| **長期ソークテスト** | Backend + Clients | ステージング環境での 24h/72h 連続稼働・メモリ RSS 推移・Prometheus メトリクス確認、クライアント 60 分ソーク（60Hz フレーム p95 < 16.6ms） |
| **Legacy 2VM KVM 隔離確認** | `deploy/kvm/` | `/dev/kvm` を備えるベアメタル／ネスト KVM ホストでの 2VM トポロジ・vsock 隔離確認（Docker-First 標準構成では不要） |
