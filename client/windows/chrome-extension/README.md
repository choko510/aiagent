# AI Agent Scoped Browser Bridge (Chrome / Edge / Brave)

Windows 上のローカルブラウザ（Google Chrome / Microsoft Edge / Brave）の **ユーザーが明示的に許可したタブのみ** を、AI Agent が安全に観測・操作するための Manifest V3 拡張機能です。

## セキュリティ境界
- **最小権限**: `activeTab`, `tabs`, `scripting`, `storage`, `nativeMessaging`, `alarms` のみ使用（`cookies` / `debugger` / `<all_urls>` / `webRequest` は一切不使用）。
- **タブ・オリジン・世代バインディング**: `(extensionId, profileId, tabId, origin, documentGeneration)` が完全一致した場合のみ操作を許可。別オリジンへの遷移やタブ終了時は自動で許可を失効します。
- **パスワード・機密遮断**: `<input type="password">`、OTP / クレジットカード系 `autocomplete` フィールド、`<input type="hidden">` の読み取り・入力、Cookie / Storage / 任意 JS / raw CDP マーカーを拡張側と Rust ホスト側の二重で遮断します。

## 複数ブラウザ・複数プロファイル同時利用
Chrome（仕事用 / 個人用）、Microsoft Edge、Brave を同時に起動しても競合しません。
1. 各ブラウザ・プロファイルごとに固有の `profileId` が自動生成されます。
2. 各ブラウザが起動する `aiagent-chrome-host.exe` は個別のユーザー専用 Named Pipe とリースファイル（`%LOCALAPPDATA%\aiagent\chrome-bridges\`）を保持します。
3. 接続中の一覧は `aiagent-chrome-host.exe --list-sessions` で確認できます。

## セットアップ手順（Windows）
1. 対象ブラウザの拡張機能ページを開く:
   - Chrome: `chrome://extensions`
   - Edge: `edge://extensions`
   - Brave: `brave://extensions`
2. 「デベロッパー モード」を有効にし、「パッケージ化されていない拡張機能を読み込む」からこの `chrome-extension` フォルダ（インストール後は `%LOCALAPPDATA%\aiagent\chrome-extension`）を選択します。
   - **注意**: パッケージ化されていない拡張機能の ID は読み込み元フォルダのパスから導出されます。別のパスへ移動すると Extension ID が変わるため、インストール済みの `%LOCALAPPDATA%\aiagent\chrome-extension` から読み込むことを推奨します。
3. 表示された 32 文字の **Extension ID** を控え、インストールスクリプトで Native Messaging Host を登録します（複数ブラウザで ID が異なる場合はカンマ区切りまたは配列で複数指定可能）:
   ```powershell
   .\install-user.ps1 -ChromeExtensionIds "<extension_id_1>,<extension_id_2>"
   ```
4. ブラウザ右上の拡張ポップアップを開き、AI に操作を許可したいタブで **「このタブを AI に許可」** をクリックします。
