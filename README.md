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

### Option 1: One-Click Windows Installer (`PCPrivacyGuard-Setup.exe` — Recommended, No Python Required)
1. Download **`PCPrivacyGuard-Setup.exe`** from the [Releases](https://github.com/kangyou04/pc-privacy-guard/releases) page and double-click it.
2. Follow the setup wizard (**Next → Install**) — no admin UAC prompt or ZIP extraction required.
   - Automatically installs into `%LOCALAPPDATA%\Programs\PCPrivacyGuard`, creates **Desktop & Start Menu shortcuts**, offers **Start with Windows**, registers in **Windows Installed Apps** for one-click uninstall, and launches the **System Tray icon + Floating Mini Widget + Standalone Dashboard**.

### Option 2: Portable ZIP (`PCPrivacyGuard-Windows.zip` — No Install / USB Ready)
1. Download **`PCPrivacyGuard-Windows.zip`** from [Releases](https://github.com/kangyou04/pc-privacy-guard/releases) and extract it anywhere.
2. Double-click **`PCPrivacyGuard.exe`**.

> **Note on Windows SmartScreen ("Windows protected your PC")**  
> Because this is an independent open-source project without a paid code-signing certificate, Windows may show a SmartScreen warning on first launch. Click **More info → Run anyway** to proceed.  
> Every release installer and EXE is built transparently by **GitHub Actions** directly from this public source code (zero third-party dependencies) and published with `SHA256SUMS.txt` for integrity verification.

### Option 3: Run from Source (Python 3.10+)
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
3. **USB Drive & External SSD Control · Admin PIN Approval · Zero-Loss Transfer Audit (CSV)**
   - Detects both classic USB flash drives (`DRIVE_REMOVABLE`) and **USB-C external SSDs/HDDs** (`DRIVE_FIXED` + `BusTypeUsb`) plus real-time file writes (`ReadDirectoryChangesW`).
   - **Admin PIN Protection** (PBKDF2-HMAC-SHA256 hashed + 5-fail lockout): protects temporary USB approval (10 / 30 / 60 min) as well as high-risk tampering actions (disabling core monitors/canary, clearing audit logs, modifying allowlists, killing/blocking processes).
   - Records **100% of copied files** (**timestamp, drive, file name/path, file size, approval status & reason**) independently of alert cooldowns, with one-click **CSV export**.
4. **Hidden Canary Decoy Files & Sensitive Folder Exfiltration Correlation**
   - Automatically places **hidden decoy files** (`.pg_canary_aws_keys.env`, `.pg_canary_wallet_seed.txt`) across watched folders to instantly catch **modify, encrypt, delete, or rename** actions by ransomware and destructive worms. *(Toggle off anytime to auto-delete; silent read-only file access is not triggered by Windows directory watchers.)*
   - Real-time monitoring (`ReadDirectoryChangesW`) of Desktop, Documents, `.ssh`, or custom folders for archive creation (`.zip`/`.7z`/`.rar`), credential/key changes (`.env`/`.pem`/`.key`), and mass edits.
   - Combines folder anomalies with outbound upload spikes and `GetProcessIoCounters` per-process I/O attribution.
5. **External TCP/UDP · Office LAN Inbound · Exposed Ports (`0.0.0.0`) · Startup & Task Tampering · Downloads Scanner**
   - Monitors public IP TCP/UDP connections, **inbound LAN connections from other office PCs** (RDP `3389`, SMB `445`, SSH `22`, WinRM `5985`, VNC `5900`), and Windows persistence (`HKCU/HKLM Run & RunOnce`, `WOW6432Node\Run`, `UserInitMprLogonScript`, Startup folders, and top-level user Scheduled Tasks).
   - **Exposed Dev/AI/DB & Runtime Port Watch (`0.0.0.0` / `[::]`):** Alerts immediately if Vite (`5173`), SGLang (`30000`), Ollama (`11434`), ComfyUI (`8188`), Node (`3000`), DB servers, or arbitrary dev runtime listeners (`python`/`node`/`uvicorn`, etc.) bind publicly instead of `127.0.0.1`, with one-click Force Kill.
   - **Downloads Folder Real-Time Security Scanner (`v3.7` parity):** Scans direct browser downloads (Chrome/Edge/Whale) in real time — streaming **`.zip` inspection without extracting** (ZIP-bomb safe, supports GitHub `repo-main/` prefixes, `.git/config`, AI hooks, VBA macros `vbaProject.bin`, and disguised executables), **magic-byte PE/ELF/Mach-O spoofing**, **MotW & macro containers (`.iso`/`.img`/`.vhd`/`.docm`/`.xlsm`/`.pptm`)**, **scripts (`.ps1`/`.py`/`.bat`/`.vbs`)**, **Trojan Source BiDi chars**, **LeaderboardCoup IoCs & `Action-Required` fake skills**, and **AI model RCE formats (`.pt`/`.ckpt`/`.pkl`/`.keras`/`.h5`/PyTorch `.bin`)**.
   - **Runtime Infostealer IoC & Windows `hosts` Tampering Monitor:** Continuously watches for known LeaderboardCoup infostealer processes/artifacts (`%LOCALAPPDATA%`) with one-click Force Kill, and alerts immediately on unauthorized additions, deletions, or sinkhole removals in `C:\Windows\System32\drivers\etc\hosts`.
   - Optional **Microsoft Sysmon** log integration (`sysmon-privacy-config.xml`).
6. **5 Languages Built-in**: Switch between `한국어`, `English`, `日本語`, `中文`, `Español` in the top header (syncs both dashboard and mini widget).

---

## Security & Honest Limitations

### Built-in Hardening
- **Zero third-party dependencies** (Python stdlib + Windows APIs only).
- **SHA-Pinned CI & Automated Trivy Security Scan:** All GitHub Actions are pinned to immutable 40-char commit SHAs, PyInstaller is version-pinned, and every push runs unit tests + **Aqua Security Trivy** (`vuln, secret, misconfig` — blocks release on HIGH/CRITICAL findings).
- Localhost-only binding (`127.0.0.1`), `Host`/`Origin` DNS Rebinding defense, `Content-Security-Policy`, session-file CSRF token (`X-Guard-Token`), Admin PIN protection on high-risk endpoints + 5-fail lockout, Admin NTFS ACL lockdown on `data/`, strict foreground-browser UIA address bar verification, PID-reuse verification & security-process kill protection, DOM XSS & CSV formula injection defenses.

### Limitations (What This Tool Does NOT Replace)
- **Not a replacement for Antivirus / Enterprise Kernel EDR**: Works best **alongside Windows Defender** as a privacy & behavior visibility layer for legitimate apps, AI tools, browsers, and USB transfers.
- **Same-privilege local attacker & Admin mode**: In standard user mode, malware running as the same Windows user can read/modify user-writable files or stop user processes. For office/shared PCs, run as Administrator (enables `data/` NTFS ACL lockdown, Windows Firewall blocking, and OS-level USB `WriteProtect`) and set an Admin PIN.
- **Canary files & tiny/silent exfiltration**: Canary decoys catch modify/encrypt/delete/rename actions (ransomware/destructive worms), not silent read-only access. User-mode polling (1–2s) cannot inspect encrypted HTTPS payloads or catch low-and-slow (<20 MB/10s) or sub-0.3s short-lived connections without Microsoft Sysmon.
- **Browser background tabs**: UIA verifies the active foreground browser tab's real address bar (blocking page `<input>` and non-browser window spoofing), but Windows UIA cannot distinguish a hidden background tab inside the same browser process.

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
You can use **`external-repo-preflight-audit` (v3.9.2)** standalone in **Antigravity, Claude Code, Codex, Cursor, or Gemini CLI**.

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
