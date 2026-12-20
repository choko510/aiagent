# AI Agent Scoped Browser Bridge (Chrome / Edge / Brave)

Windows 上のローカルブラウザ（Google Chrome / Microsoft Edge / Brave）の **ユーザーが明示的に許可したタブのみ** を、AI Agent が安全に観測・操作するための Manifest V3 拡張機能です。

- **固定 Extension ID**: `inippngcnpjkcoceneolaammajgjidkb`（`manifest.json` の公開鍵 `key` により Chrome / Edge / Brave 共通で固定）

## セキュリティ境界
- **最小権限**: `activeTab`, `tabs`, `scripting`, `storage`, `nativeMessaging`, `alarms` のみ使用（`cookies` / `debugger` / `<all_urls>` / `webRequest` は一切不使用）。
- **タブ・オリジン・世代バインディング**: `(extensionId, profileId, tabId, origin, documentGeneration)` が完全一致した場合のみ操作を許可。別オリジンへの遷移やタブ終了時は自動で許可を失効します。
- **パスワード・機密遮断**: `<input type="password">`、OTP / クレジットカード系 `autocomplete` フィールド、`<input type="hidden">` の読み取り・入力、Cookie / Storage / 任意 JS / raw CDP マーカーを拡張側と Rust ホスト側の二重で遮断します。

## 複数ブラウザ・複数プロファイル同時利用
Chrome（仕事用 / 個人用）、Microsoft Edge、Brave を同時に起動しても競合しません。
1. 各ブラウザ・プロファイルごとに固有の `profileId` が自動生成されます。
2. 各ブラウザが起動する `aiagent-chrome-host.exe` は個別のユーザー専用 Named Pipe とリースファイル（`%LOCALAPPDATA%\aiagent\chrome-bridges\`）を保持します。
3. 接続中の一覧は `aiagent-chrome-host.exe --list-sessions` で確認できます。

## セットアップ手順（Windows・1 ステップ）
`aiagent-windows-x86_64-setup.exe` または `.\install-user.ps1` を実行すると、Chrome / Edge / Brave 向けの Native Messaging Host が固定 Extension ID (`inippngcnpjkcoceneolaammajgjidkb`) で**自動登録**されます（コマンドでの ID 入力は不要です）。

1. 対象ブラウザの拡張機能ページを開く:
   - Chrome: `chrome://extensions`
   - Edge: `edge://extensions`
   - Brave: `brave://extensions`
2. 右上の「デベロッパー モード」を ON にし、`%LOCALAPPDATA%\aiagent\chrome-extension` フォルダをページへドラッグ＆ドロップ（または「パッケージ化されていない拡張機能を読み込む」で選択）します。
3. ブラウザ右上の拡張ポップアップを開き、AI に操作を許可したいタブで **「このタブを AI に許可」** をクリックします。

> **補足**: 独自の Extension ID を追加許可したい場合のみ `.\install-user.ps1 -ChromeExtensionIds "<custom_id>"` で追加指定できます（デフォルト固定 ID も自動で維持されます）。
