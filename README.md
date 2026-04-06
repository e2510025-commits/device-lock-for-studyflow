# StudyFlow Device Lock (Windows)

StudyFlow Webアプリと連携して、タイマー中に禁止アプリを最小化/強制終了するローカルWindowsソフトです。

## 主な機能

- CustomTkinter GUIでロック状態・ホワイトリスト・ブロックリストを管理
- 実行中アプリ一覧をチェックボックスで選んで一括適用（App List Picker）
- FastAPIサーバーで `/start` `/stop` `/status` を提供
- 1秒ごとのアクティブウィンドウ監視
- JSON (`settings.json`) への設定保存
- LAN経由の解除: `http://<PCのIP>:8000/stop`
- StudyFlow のタイマー状態をトークン認証付きで同期して自動ON/OFF
- GitHub Release の自動更新チェックとワンクリック更新

## 重要な安全設計

- `explorer.exe`、`taskmgr.exe`、`svchost.exe` など重要プロセスは保護対象として除外
- 保護対象は `settings.json` の `protected_processes` で管理

## セットアップ

```powershell
pip install -r requirements.txt
python main.py
```

起動後、GUI上部に API のアクセス先が表示されます。

## API

- `POST /start` ロックON
- `GET /start` ロックON（ブラウザ確認用）
- `POST /stop` ロックOFF
- `GET /stop` ロックOFF（スマホブラウザ用）
- `GET /status` 現在状態

`POST /start` には任意で次のJSONを送れます。

```json
{
  "whitelist": ["code.exe", "chrome.exe"],
  "blocklist": ["discord.exe", "steam.exe"],
  "enforcement_action": "minimize_then_kill"
}
```

## StudyFlow (Next.js) 連携例

```ts
await fetch("http://localhost:8000/start", { method: "POST" });
```

## StudyFlow タイマー連携（Googleログイン利用）

### 1) StudyFlow 側（このリポジトリ）

追加済みAPI:

- `GET /api/device-lock/token`
  - WebでGoogleログイン済みのユーザー向けに Device Lock 用トークンを発行
- `GET /api/device-lock/timer-status`
  - `Authorization: Bearer <token>` でタイマー稼働状態を返却

必要環境変数（未設定なら `NEXTAUTH_SECRET` を利用）:

- `DEVICE_LOCK_SECRET`

### 2) Windowsアプリ側

GUI の `StudyFlow Sync` セクションで以下を設定:

- `Enable sync` を ON
- `Status API URL` に StudyFlow の `.../api/device-lock/timer-status`
- `Device token` に `.../api/device-lock/token` で取得した token
- `Poll(s)` を 5 などに設定して保存

これで StudyFlow 側でタイマーが動作中ならロックON、停止でロックOFFに同期します。

## Defender / SmartScreen 対応

GUI から次を実行できます。

- `Open SmartScreen Settings`
- `Open Defender App`
- `Unblock EXE in App Folder`
- `Add Defender Exclusion (Admin)`

初回配布時に起動がブロックされる場合、この順で対処してください。

## アップデートを楽にする

アプリ内の `Updates` セクションで次が使えます。

- `Auto check on startup` を ON: 起動時に最新リリースを自動確認
- `Check now`: 手動確認
- `Update now`: 最新インストーラーを自動ダウンロードして起動

これで毎回GitHubページに行かなくても更新できます。

## PyInstaller で .exe 化

```powershell
pyinstaller --noconfirm --onefile --windowed --name studyflow-lock main.py
```

生成物:

- `dist/studyflow-lock.exe`

## Release から即ダウンロード（自動ビルド）

このリポジトリは、タグ push だけで Windows 配布物を自動作成して Release に添付します。

- `studyflow-lock.exe`（ポータブル実行ファイル）
- `StudyFlow-Device-Lock-portable.zip`（zip版）
- `StudyFlow-Device-Lock-Setup.exe`（インストーラー）

ワークフロー定義:

- `.github/workflows/release.yml`

リリース手順:

```powershell
git tag v1.0.0
git push origin v1.0.0
```

これで GitHub Actions がビルドし、Release ページに exe / installer が添付されます。
