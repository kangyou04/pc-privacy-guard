<p align="center">
  <img src="../assets/icon_preview.png" width="84" alt="PC Privacy Guard Icon" />
</p>

<h1 align="center">PC Privacy Guard (日本語)</h1>

<p align="center">
  <strong>外部パッケージ依存ゼロ · Windows リアルタイムプライバシー・USB持ち出し・社内LAN監視ツール</strong><br/>
  Python 3.12 標準ライブラリ + Windows 公式 API のみで構築
</p>

<p align="center">
  <a href="../README.md">English</a> |
  <a href="README.ko.md">한국어</a> |
  <b>日本語</b> |
  <a href="README.zh.md">中文</a> |
  <a href="README.es.md">Español</a>
</p>

---

## スクリーンショット

![リアルタイム監視画面](../promo_shots/01_live_alert_ko.png)
![許可アプリ・Web管理](../promo_shots/02_allowlist_ko.png)

---

## インストールと実行方法

### 方法 1: Windows EXE をそのまま実行（Python 不要・おすすめ）
1. [Releases](https://github.com/kangyou04/pc-privacy-guard/releases) から **`PCPrivacyGuard-Windows.zip`** をダウンロードして展開します。
2. **`PCPrivacyGuard.exe`** をダブルクリックすると、**タスクトレイ・右下ミニウィジェット・ローカルダッシュボード (`http://127.0.0.1:8765/`)** が起動します。

> **Windows SmartScreen（「Windows によって PC が保護されました」）の警告について**  
> 個人オープンソースのため有料コード署名証明書がなく、初回実行時に青い警告画面が表示されることがあります。**「詳細情報」→「実行」**をクリックして起動してください。  
> 配布用 EXE は **GitHub Actions** により公開ソースコード（外部依存ゼロ）から自動ビルドされ、`SHA256SUMS.txt` で検証可能です。

### 方法 2: ソースコードから実行 (Python 3.10+)
1. **Code → Download ZIP** で展開し、**`install_and_run.bat`** をダブルクリックします。
2. アンインストール時は **`uninstall.bat`** を実行してからフォルダを削除してください。

---

## 主な機能

- **マイク・カメラのリアルタイム監視**: 未許可アプリやブラウザの使用を即検知。アプリ別・URL検証済みWeb別（タイトル偽装を防止）の細かい許可設定に対応。
- **右下ミニウィジェット & ワンクリック強制終了**: 異常検知時にウィジェット全体が**赤く点滅**。「確認」から原因を確認し、その場で**即時強制終了・FW遮断・許可・USB承認/ロック**を実行可能。
- **USB 監視・管理者PIN一時承認・詳細履歴(CSV)**: 新規USB接続やファイルコピーを即検知。管理者PINによる部署・理由別の一時承認（10/30/60分）と、日時・ファイル名・容量・承認有無の詳細ログ＆CSV出力に対応。
- **重要フォルダ監視 & 大量アップロード相関警告**: `ReadDirectoryChangesW` で圧縮ファイル作成・鍵ファイル変更・大量改変を監視し、外部アップロード急増と組み合わせて流出兆候を警告。
- **外部 TCP/UDP・社内LAN他PCからの接続・スタートアップ改ざん監視**: RDP(`3389`)/SMB(`445`)/SSH(`22`)等の社内インバウンド接続と信頼社内IPの例外管理に対応。
- **5言語対応**: 韓国語・英語・日本語・中国語・スペイン語を画面上部から即時切替。

---

## 限界と注意点（必ずお読みください）

- **ウイルス対策ソフト（Windows Defender等）の代替ではありません**: 正規アプリ・AIツール・ブラウザ・USB持ち出しを監視する**補助プライバシー層**として併用してください。
- **ユーザーモード（Ring 3）監視**: 発生後1〜2秒でのリアルタイム検知＆即時措置を行う構造であり、カーネルレベルでの事前遮断は行いません。
- **HTTPS暗号化の中身や極小容量の読み取り専用流出**: 暗号化通信の復号や、ファイルを変更せず数百KBのみ0.3秒で送信する高度なスティーラーの完全検知には限界があります。
- **管理者権限**: Windowsファイアウォール遮断やOSレベルのUSB書き込み禁止(`WriteProtect`)には管理者権限での実行が必要です。
