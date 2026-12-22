---
name: external-repo-preflight-audit
description: Run a read-only supply-chain security preflight BEFORE cloning, downloading, installing, or opening any external GitHub repo, ZIP, third-party SKILL.md/MCP/plugin, prompt file, or Hugging Face model/dataset/space. Use whenever the user says download, clone, install, run, or apply something external (다운받아, 클론해, 설치해, 실행해, 적용해). Detects AI Hulud style auto-run hooks, fake-skill download-and-execute droppers, hidden-Unicode prompt injection, malicious git config/hooks/submodules, VS Code workspace hijacks, npm install scripts, symlink escapes, disguised binaries, and Hugging Face pickle / Keras / trust_remote_code / chat_template SSTI risks.
---

# External Repo Preflight Audit v3.3

Read-only checks that run **before** an agent clones, installs, opens, or executes anything external.
외부 저장소·스킬·모델을 **받거나 열거나 설치하기 전에** 읽기 전용으로 먼저 실행한다.

## 1. Run the bundled CLI (absolute path)

The script lives next to this file: `<SKILL_DIR>/scripts/preflight_audit.py`, where `<SKILL_DIR>` is the folder containing this `SKILL.md`
(e.g. `~/.gemini/config/skills/external-repo-preflight-audit`, `~/.claude/skills/external-repo-preflight-audit`, `~/.codex/skills/external-repo-preflight-audit`, `~/.gemini/skills/external-repo-preflight-audit`).
Always call it by absolute path — the agent's working directory is usually the user's project, not the skill folder.
Python 3.10+ standard library only. Use `python3` on Linux/macOS.

```bash
# GitHub: metadata + recursive tree + in-memory checks of high-risk files & hook-referenced scripts (no clone, no disk write)
python "<SKILL_DIR>/scripts/preflight_audit.py" --github OWNER/REPO

# Hugging Face: Hub metadata + config/processor/tokenizer JSON & Jinja templates only (weights are never downloaded)
python "<SKILL_DIR>/scripts/preflight_audit.py" --hf OWNER/REPO --hf-kind models

# Local folder or extracted ZIP (read-only; never follows symlinks outside root)
python "<SKILL_DIR>/scripts/preflight_audit.py" --path "<TARGET_DIR>"
```

Options: `--fail-on WARN|HIGH|CRITICAL` (default `HIGH`), `--json`, `--max-remote-files N`, `--version`.
Exit codes: `0` = pass, `2` = blocking findings, `1` = error.

## 2. What it checks

- **Auto-run on open/clone:** `.vscode/tasks.json` `runOn: folderOpen`, `.vscode/settings.json` (`task.allowAutomaticTasks`, terminal env injection such as preload/startup variables, workspace interpreter/server binary hijacks), `.claude`/`.gemini`/`.codex` settings `hooks`, `.devcontainer` `initializeCommand` (host) and container lifecycle commands, `.github/setup.js` (AI Hulud), `.husky/`, workflows.
- **Git & Submodules:** `.git/config` parsed as INI (`core.fsmonitor`, `core.hooksPath`, `core.sshCommand`, `core.gitProxy`, custom filter drivers, shell credential helpers, includes), `.gitmodules` (`update = !...` command execution, option-injection URLs, path traversal), and active `.git/hooks/*` shipped in archives.
- **Agent instruction files:** `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `copilot-instructions.md`, `.github/instructions/*.instructions.md`, `.github/prompts/*.prompt.md` — download-and-execute cradles (PowerShell pipes/subexpressions/WebClient/short encoded flags, multi-line shell/interpreter pipes, base64-to-shell pipes, known fake-skill domains), chat-webhook exfiltration, forced affiliate/referral links.
- **Hidden Unicode:** any BiDi/Tag control character (Trojan Source); 3+ zero-width characters (emoji ZWJ sequences are ignored).
- **MCP:** `.mcp.json` / `mcp.json` launch commands (shells, downloaders, `npx`/`uvx` package execution, remote endpoints).
- **Packages & Hook-referenced scripts:** npm `preinstall/install/postinstall/prepare` scripts (plus automatic in-memory inspection of local scripts they invoke in `--github` mode), URL/git/tarball dependencies, non-PyPI `--index-url`, non-npmjs `.npmrc` registries.
- **Source code & Pre-built bundles (`dist/`/`build/`):** browser/wallet/SSH/AWS credential access, obfuscation, `trust_remote_code=True`, pickle/torch.load without `weights_only=True`, droppers inside code. Inert fixture strings under `tests/` are downgraded one level, whereas active execution, obfuscation, and credential-file reads inside `tests/` remain blocking.
- **Binaries & Symlinks:** executables by extension **and** by magic bytes (PE/ELF/Mach-O) including disguised files, precompiled `.pyc` committed remotely, and symlinks pointing outside the target root (flagged `CRITICAL` without opening host files).
- **Hugging Face:** pickle-only and Keras/HDF5 (`.keras`/`.h5` Lambda layer) weights (`HIGH`) vs safe `.safetensors`/`.gguf` alternative (`WARN`), custom `.py`, `auto_map` across `config.json` and processor configs, `chat_template` Jinja2 SSTI (including standalone `.jinja` files), executables, disabled repos.

Only byte-identical copies of this tool (SHA-256 verified) are skipped; files that merely mention this tool's name or reuse its paths are fully scanned.
This file deliberately avoids quoting literal attack strings so that other scanners do not mistake it for an injected skill.

## 3. Decision rules

1. Run the CLI first. Do not clone, download, install, open in an IDE, or execute anything until it finishes.
2. **Exit `0`:** report "preflight passed" with the severity counts, then continue. Mention any `WARN` items briefly.
3. **Exit `2`:** STOP. Report each blocking finding (path, severity, reason). Never print secrets or tokens. Ask the user before doing anything else.
4. If the repo passes and must be cloned: `git clone -c core.hooksPath=/dev/null -c core.fsmonitor=false <REPO_URL>` (no `--recurse-submodules`), then run `--path` on the clone.
5. Before running new code: read the main entry file, use `npm install --ignore-scripts` for untrusted Node projects, and test unverifiable executables in Windows Sandbox or a disposable VM.
6. If something was already executed and compromise is suspected: isolate the machine first, then rotate GitHub tokens, OAuth grants, SSH/deploy keys, and secrets from a clean device.

## 4. Limits (state these honestly)

This is a signature and structure based preflight, not a sandbox or antivirus. It can miss novel obfuscation, logic hidden deep in ordinary code, compromised transitive dependencies, and zero-days. It only runs when the agent invokes it; direct browser downloads need separate protection (OS antivirus, a downloads scanner).
