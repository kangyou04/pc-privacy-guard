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

### 方法 1: ワンクリック Windows インストーラー（`PCPrivacyGuard-Setup.exe`・Python 不要・おすすめ）
1. [Releases](https://github.com/kangyou04/pc-privacy-guard/releases) から **`PCPrivacyGuard-Setup.exe`** をダウンロードしてダブルクリックします。
2. **次へ → インストール**だけで、デスクトップ・スタートメニュー登録、Windows 自動起動オプション、コントロールパネルからのアンインストール登録まで自動完了します（展開・Python・管理者UAC不要）。

### 方法 2: ポータブル ZIP（`PCPrivacyGuard-Windows.zip`）
1. [Releases](https://github.com/kangyou04/pc-privacy-guard/releases) から **`PCPrivacyGuard-Windows.zip`** を展開し、**`PCPrivacyGuard.exe`** をダブルクリックします。

> **Windows SmartScreen（「Windows によって PC が保護されました」）の警告について**  
> 個人オープンソースのため有料コード署名証明書がなく、初回実行時に青い警告画面が表示されることがあります。**「詳細情報」→「実行」**をクリックして起動してください。  
> 配布用インストーラーと EXE は **GitHub Actions** により公開ソースコード（外部依存ゼロ）から自動ビルドされ、`SHA256SUMS.txt` で検証可能です。

### 方法 3: ソースコードから実行 (Python 3.10+)
1. **Code → Download ZIP** で展開し、**`install_and_run.bat`** をダブルクリックします。
2. アンインストール時は **`uninstall.bat`** を実行してからフォルダを削除してください。

---

## 主な機能

- **マイク・カメラのリアルタイム監視**: 未許可アプリやブラウザの使用を即検知。アプリ別・URL検証済みWeb別（タイトル偽装を防止）の細かい許可設定に対応。
- **右下ミニウィジェット & ワンクリック強制終了**: 異常検知時にウィジェット全体が**赤く点滅**。「確認」から原因を確認し、その場で**即時強制終了・FW遮断・許可・USB承認/ロック**を実行可能。
- **USB 監視・管理者PIN一時承認・詳細履歴(CSV)**: 新規USB接続やファイルコピーを即検知。管理者PINによる部署・理由別の一時承認（10/30/60分）と、日時・ファイル名・容量・承認有無の詳細ログ＆CSV出力に対応。
- **常時隠しカナリアおとりファイル & 重要フォルダ監視**: デスクトップやドキュメント内にユーザーには見えない隠しおとりファイル（`.pg_canary_aws_keys.env` 等）を常時配置し、ランサムウェアや悪性AIワームによる変更・暗号化・削除を誤検知0%で即検知。`ReadDirectoryChangesW` で圧縮ファイル作成・鍵ファイル変更・大量改変も監視。
- **外部 TCP/UDP・社内LAN接続・開発/AIサーバー外部公開(`0.0.0.0`)・スタートアップ監視**: RDP(`3389`)/SMB(`445`)/SSH(`22`)等の社内接続に加え、Vite(`5173`)・SGLang(`30000`)・Ollama(`11434`)・ComfyUI(`8188`)等が `127.0.0.1` ではなく `0.0.0.0` で外部公開された瞬間に即警告＆ワンクリック終了。
- **Downloads フォルダ直接ダウンロードのリアルタイム検査**: ブラウザから直接保存したファイルを展開せずに ZIP 内部（`.exe`/スクリプト/AIフック/VBAマクロ/ドロッパー）、Office マクロ文書(`.docm`/`.xlsm`/`.pptm`)、危険な Pickle AI モデル（`.pt`/`.ckpt`/`.pkl`）まで約1秒で自動警告。
- **インフォスティーラー IoC & Windows `hosts` 改ざんリアルタイム監視**: LeaderboardCoup 系の既知インフォスティーラープロセス・`%LOCALAPPDATA%` 痕跡の即時検知（ワンクリック強制終了対応）と、Windows `hosts` ファイルの無断追加・削除をリアルタイム警告。
- **5言語対応**: 韓国語・英語・日本語・中国語・スペイン語を画面上部から即時切替。
- **独立アプリウィンドウ・画面中央ポップアップ・問い合わせ**: ブラウザのタブではなく独立ウィンドウで起動し、設定で異常検知時に画面中央へ自動ポップアップ表示可能。ヘッダーから開発者（`kangyou04@naver.com`）への要望送信にも対応。
- **Trivy 自動セキュリティスキャン (CI)**: すべてのコミットと Windows EXE リリースビルド前に **Aqua Security Trivy** で脆弱性・シークレット漏洩・設定ミス（HIGH/CRITICAL）を自動検査しています。

---

## 限界と注意点（必ずお読みください）

- **ウイルス対策ソフト（Windows Defender等）の代替ではありません**: 正規アプリ・AIツール・ブラウザ・USB持ち出しを監視する**補助プライバシー層**として併用してください。
- **ユーザーモード（Ring 3）監視**: 発生後1〜2秒でのリアルタイム検知＆即時措置を行う構造であり、カーネルレベルでの事前遮断は行いません。
- **HTTPS暗号化の中身や極小容量の読み取り専用流出**: 暗号化通信の復号や、ファイルを変更せず数百KBのみ0.3秒で送信する高度なスティーラーの完全検知には限界があります。
- **管理者権限**: Windowsファイアウォール遮断やOSレベルのUSB書き込み禁止(`WriteProtect`)には管理者権限での実行が必要です。


## ライセンス (License)

**無料配布・収益化/再販売禁止ライセンス** — 詳細は [LICENSE](../LICENSE) をご覧ください。

- **無料利用可能**: 個人利用および企業・組織内での自社セキュリティ監視目的での利用は無料です。
- **無断収益化・再販売の禁止**: 著作権者（`kangyou04`）の事前の書面による許可なく、本ソフトウェア（改変版を含む）の**販売・再販売・有料配信・サブスクリプション課金・アドウェア同梱・商用製品や有料サービスへの組み込みによる収益化**を固く禁じます。


---

## AIエージェント用 事前セキュリティスキル単体利用 (`SKILL.md` のみ・Win/macOS/Linux)

Windows アプリ本体が不要で、**AI コーディングツール用の事前監査スキルだけを使いたい方**は、以下から `SKILL.md` 1ファイルだけをコピーして利用できます。

- **本リポジトリ内:** [`skills/external-repo-preflight-audit/SKILL.md`](../skills/external-repo-preflight-audit/SKILL.md)
- **スキル専用リポジトリ:** https://github.com/kangyou04/ai-preflight-audit-skill
- **主な検査内容:** GitHub ダウンロード前の `gh api` ファイルツリー確認、AI フック・MCP・`SKILL.md` ドロッパー(`surge.sh`, `irm|iex`, 隠しUnicode)、ソースコード難読化・認証情報窃取、Hugging Face Pickle RCE/`.py`/`auto_map`/`chat_template` SSTI 検査。

| AIツール | 配置先パス |
| :--- | :--- |
| **Antigravity** | `~/.gemini/config/skills/external-repo-preflight-audit/SKILL.md` |
| **Codex** | `~/.codex/skills/external-repo-preflight-audit/SKILL.md` |
| **Claude Code** | `~/.claude/skills/external-repo-preflight-audit/SKILL.md` |
| **Cursor** | `<project>/.cursor/rules/external-repo-preflight-audit.mdc` |
