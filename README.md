<p align="center">
  <img src="assets/icon_preview.png" width="84" alt="PC Privacy Guard Icon" />
</p>

<h1 align="center">PC Privacy Guard</h1>

<p align="center">
  <strong>Zero-dependency Windows Real-Time Privacy, USB DLP & LAN Monitor</strong><br/>
  Built purely with Python 3.12 Standard Library + Official Windows APIs (0 third-party packages)
</p>

<p align="center">
  <b>English</b> |
  <a href="docs/README.ko.md">한국어</a> |
  <a href="docs/README.ja.md">日本語</a> |
  <a href="docs/README.zh.md">中文</a> |
  <a href="docs/README.es.md">Español</a>
</p>

---

## Screenshots

### 1. Live Alert Dashboard (Mic · Camera · Quick Force Kill)
![Live Alert Dashboard](promo_shots/01_live_alert_ko.png)

### 2. Allowed Apps, Websites & Trusted Office LAN IPs
![Allowlist Management](promo_shots/02_allowlist_ko.png)

---

## How to Install & Run

### Option 1: Standalone Windows EXE (No Python Required — Recommended)
1. Download **`PCPrivacyGuard-Windows.zip`** from the [Releases](https://github.com/kangyou04/pc-privacy-guard/releases) page and extract it.
2. Double-click **`PCPrivacyGuard.exe`**.
   - Automatically launches the **System Tray icon**, **Floating Mini Widget** (bottom-right), and **Local Dashboard** (`http://127.0.0.1:8765/`).

> **Note on Windows SmartScreen ("Windows protected your PC")**  
> Because this is an independent open-source project without a paid code-signing certificate, Windows may show a SmartScreen warning on first launch. Click **More info → Run anyway** to proceed.  
> Every release EXE is built transparently by **GitHub Actions** directly from this public source code (zero third-party dependencies) and published with `SHA256SUMS.txt` for integrity verification.

### Option 2: Run from Source (Python 3.10+)
1. Click **Code → Download ZIP** and extract.
2. Double-click **`install_and_run.bat`** (creates a Desktop shortcut with the shield icon and launches tray + widget + dashboard).
3. To remove cleanly, double-click **`uninstall.bat`** and delete the folder.

---

## Key Features & Usage

1. **Real-Time Microphone & Camera Monitoring**
   - Detects the moment any unallowed app or browser turns on your mic/camera.
   - **Per-category allowlist**: Allow `Discord` for mic only, while still alerting if it touches the camera.
   - **URL-verified web allowlist**: Allow `chatgpt.com`, `gemini.google.com`, or `meet.google.com` without whitelisting the whole browser (blocks window-title spoofing).
2. **Floating Mini Widget & One-Click Force Kill**
   - Flashes **full-widget red** on security alerts.
   - Click **Inspect** on the widget to see what triggered the alert and immediately **Force Kill**, **Block Firewall**, or **Allow App** (for USB alerts: **Approve 10m with Admin PIN** or **Lock USB Now**).
   - Clicking `×` minimizes safely to the taskbar system tray while keeping live protection active (auto-reopens on alerts).
   - **Standalone App Window & Optional Center-Screen Alert Popup:** Opens in a clean standalone desktop window (no browser tabs/address bar), with an optional setting to auto-open the alert popup in the **center of the screen** on detection.
   - **In-App Feedback:** Send bug reports or feature requests directly from the top header (`kangyou04@naver.com` / GitHub Issues).
3. **USB Removable Drive Control & Detailed Transfer Audit (CSV)**
   - Detects new USB drives and real-time file copies (`ReadDirectoryChangesW`).
   - **Admin PIN Temporary Approval** (10 / 30 / 60 min, PBKDF2-HMAC-SHA256 hashed + 5-fail lockout) with auto-relock and Windows `WriteProtect` integration when run as Administrator.
   - Logs every copied file (**timestamp, drive, file name/path, file size, approval status & reason**) with one-click **CSV export**.
4. **Always-On Hidden Canary Decoy Files & Sensitive Folder Exfiltration Correlation**
   - Automatically places **invisible hidden decoy files** (`.pg_canary_aws_keys.env`, `.pg_canary_wallet_seed.txt`) inside Desktop and Documents. Normal users never see or touch them (0% false positives), while ransomware, stealers, or malicious AI worms that modify, encrypt, delete, or rename them trigger an **instant top-priority alert**. *(Toggle off anytime in the dashboard to auto-delete.)*
   - Real-time monitoring (`ReadDirectoryChangesW`) of Desktop, Documents, `.ssh`, or custom folders for archive creation (`.zip`/`.7z`/`.rar`), credential/key changes (`.env`/`.pem`/`.key`), and mass edits.
   - Combines folder anomalies with outbound upload spikes and `GetProcessIoCounters` per-process I/O attribution.
5. **External TCP/UDP · Office LAN Inbound · Exposed Dev/AI Ports (`0.0.0.0`) · Startup Tampering**
   - Monitors public IP TCP/UDP connections, **inbound LAN connections from other office PCs** (RDP `3389`, SMB `445`, SSH `22`, WinRM `5985`, VNC `5900`), and `HKCU/HKLM Run` / `Startup` changes.
   - **Exposed Dev/AI/DB Port Watch (`0.0.0.0` / `[::]`):** Alerts immediately if local Vite (`5173`), SGLang (`30000`), Ollama (`11434`), ComfyUI (`8188`), Node (`3000`), or DB servers are accidentally bound publicly instead of `127.0.0.1`, with one-click Force Kill.
   - **Downloads Folder Real-Time Security Scanner:** Scans direct browser downloads (Chrome/Edge/Whale) within ~1 second — inspects **`.zip` archives in memory without extracting** (hidden `.exe`/scripts/AI hooks/droppers), **risky scripts**, and **Hugging Face Pickle models (`.pt`/`.ckpt`/`.pkl`)** before you open them.
   - Optional **Microsoft Sysmon** log integration (`sysmon-privacy-config.xml`).
6. **5 Languages Built-in**: Switch between `한국어`, `English`, `日本語`, `中文`, `Español` in the top header (syncs both dashboard and mini widget).

---

## Security & Honest Limitations

### Built-in Hardening
- **Zero third-party dependencies** (Python stdlib + Windows APIs only).
- **Automated Trivy CI Security Scan:** Every commit to `main` and every release EXE build is automatically scanned by **Aqua Security Trivy** (`vuln, secret, misconfig` — blocks release on any HIGH/CRITICAL finding) before packaging.
- Localhost-only binding (`127.0.0.1`), `Host`/`Origin` DNS Rebinding defense, session-file CSRF token (`X-Guard-Token`), PBKDF2 PIN hashing + rate limit, Base64 PowerShell notifications, DOM XSS & CSV formula injection defenses.

### Limitations (What This Tool Does NOT Replace)
- **Not a replacement for Antivirus / Enterprise Kernel EDR**: Works best **alongside Windows Defender** as a privacy & behavior visibility layer for legitimate apps, AI tools, browsers, and USB transfers.
- **User-mode (Ring 3) detection (1–2s)**: Alerts and lets you kill/block immediately after an event occurs rather than hooking the OS kernel beforehand.
- **Read-only tiny exfiltration & HTTPS payload**: Cannot inspect encrypted HTTPS payloads or detect malware that silently reads a tiny file (<1 MB) without modifying/archiving it and exits in under 0.3 seconds.
- **Admin privileges**: One-click Windows Firewall blocking and OS-level USB `WriteProtect` require running as Administrator; in standard user mode, Force Kill and real-time alert/audit logging still work fully.

## Run Tests

```powershell
python -m unittest discover -s tests -v
```


## License

**Freeware & Source-Available (No Monetization / No Resale)** — see [LICENSE](LICENSE).

- **Free to use** for personal computers and internal company/organizational security monitoring.
- **Strictly prohibited** without prior written permission: selling, reselling, paid distribution, subscriptions/paywalls, adware bundling, or packaging this software (or derivative versions) into a commercial product or paid service.


---

## Standalone AI Agent Security Skill (`SKILL.md` Only — Win / macOS / Linux)

Don't need the Windows desktop app, and only want the **AI coding agent preflight security skill**?  
You can use **`external-repo-preflight-audit` (v3.2)** standalone in **Antigravity, Claude Code, Codex, Cursor, or Gemini CLI**.

- **Direct file in this repo:** [`skills/external-repo-preflight-audit/SKILL.md`](skills/external-repo-preflight-audit/SKILL.md)
- **Dedicated standalone repo:** https://github.com/kangyou04/ai-preflight-audit-skill

### What It Guards Before Cloning / Downloading
- **Stage 0 (GitHub Zero-Byte Preflight):** Checks remote repo file tree via `gh api` before cloning a single byte, and enforces safe clone flags (`-c core.hooksPath=/dev/null -c core.fsmonitor=false`).
- **AI Hooks, MCP & Prompt Injection:** Audits `.github/`, `.claude/`, `.gemini/`, `.cursor/`, `.codex/`, `.agents/`, `.vscode/tasks.json`, `.git/config`, `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `README.md`, invisible Unicode, affiliate links, and webhook exfiltration (`AI Hulud`, `skills.sh` / `surge.sh`).
- **Source Code & Dependencies:** Scans `.py`/`.js`/`.ts`/`.ps1` for credential/wallet theft paths, obfuscation, and unofficial URL dependencies (`npm install --ignore-scripts`).
- **Hugging Face (`HF 0`):** Inspects Hub API metadata before downloading weights to flag Pickle RCE (`.pt`/`.pth`/`.ckpt`/`.bin`/`.pkl`, preferring `.safetensors`/`.gguf`), custom `.py`, `auto_map` (`trust_remote_code=True`), and `chat_template` Jinja2 SSTI.

### Where to Copy `SKILL.md`
| AI Tool | Destination Path |
| :--- | :--- |
| **Antigravity** | `~/.gemini/config/skills/external-repo-preflight-audit/SKILL.md` |
| **Codex** | `~/.codex/skills/external-repo-preflight-audit/SKILL.md` |
| **Claude Code** | `~/.claude/skills/external-repo-preflight-audit/SKILL.md` |
| **Cursor** | `<your-project>/.cursor/rules/external-repo-preflight-audit.mdc` |
| **Gemini CLI** | `~/.gemini/skills/external-repo-preflight-audit/SKILL.md` |
