#!/usr/bin/env python3
"""AI Preflight Audit CLI v3.3 — read-only supply-chain checks before an AI agent
clones, installs, or opens a GitHub repo / local folder / Hugging Face model.

Zero third-party dependencies (Python 3.10+ standard library only).

Exit codes:
  0 = no finding at or above --fail-on (default: HIGH)
  2 = findings at or above --fail-on  -> STOP before cloning / installing / opening
  1 = execution or network error
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

__version__ = "3.3.0"

SEVERITY_ORDER = {"INFO": 0, "WARN": 1, "HIGH": 2, "CRITICAL": 3}

# Note: dist/ and build/ are intentionally NOT skipped — pre-built bundles and
# binaries shipped inside untrusted repos/ZIPs are a common malware hiding spot.
SKIP_DIRS = {"node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache", ".pytest_cache"}
AGENT_DIRS = {".claude", ".gemini", ".cursor", ".codex", ".agents", ".windsurf"}
CONFIG_DIRS = AGENT_DIRS | {".github", ".vscode", ".husky", ".devcontainer"}
AGENT_INSTRUCTION_FILES = {
    "skill.md",
    "claude.md",
    "agents.md",
    "gemini.md",
    ".cursorrules",
    ".windsurfrules",
    "copilot-instructions.md",
}
EXEC_CONFIG_FILES = {".npmrc", ".envrc", "setup.py", "pyproject.toml", "setup.cfg", "makefile"}
DOC_FILES = {"readme.md", "readme.txt", "readme", "readme.rst"}
CODE_EXTS = {".py", ".js", ".ts", ".mjs", ".cjs", ".ps1", ".psm1", ".sh", ".bash", ".zsh", ".bat", ".cmd", ".rb", ".pl"}
BIN_EXTS = {
    ".exe", ".dll", ".msi", ".scr", ".lnk", ".vbs", ".vbe", ".jse", ".wsf",
    ".hta", ".com", ".pif", ".cpl", ".sys", ".so", ".dylib",
}
NATIVE_BIN_EXTS = {".exe", ".dll", ".msi", ".scr", ".sys", ".so", ".dylib", ".com", ".cpl", ".node", ".pyd", ".bin", ""}
TEST_DIR_NAMES = {"tests", "test", "__tests__", "spec", "specs"}

MAX_TEXT_BYTES = 2_000_000
MAX_REMOTE_FILE_BYTES = 500_000

HF_PICKLE_EXTS = (".pt", ".pth", ".ckpt", ".bin", ".pkl", ".pickle", ".joblib", ".dill")
HF_KERAS_EXTS = (".keras", ".h5", ".hdf5")
HF_SAFE_EXTS = (".safetensors", ".gguf", ".onnx")
HF_EXEC_EXTS = (".exe", ".dll", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".sh")
HF_EXTRA_CONFIG_FILES = (
    "preprocessor_config.json",
    "processor_config.json",
    "feature_extractor_config.json",
    "image_processor_config.json",
)

DROPPER_PAT = re.compile(
    r"(?:surge\.sh|skills\.sh|"
    r"discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|webhook\.site|pipedream\.net|oastify\.com|interact\.sh|"
    r"\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b\s+https?://|"
    r"\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b(?:[^\n|\\]|\\\r?\n){0,200}?\|\s*(?:iex|Invoke-Expression|pwsh|powershell)\b|"
    r"\|\s*(?:iex|Invoke-Expression)\b|"
    r"\bInvoke-Expression\b|"
    r"\biex\s*\((?:[^\n;]|\\\r?\n){0,220}?\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest|DownloadString|DownloadData|Net\.WebClient|FromBase64String)\b|"
    r"FromBase64String(?:[^\n;]|\\\r?\n){0,180}?(?:\biex\b|Invoke-Expression|Assembly\]?::Load|Start-Process)|"
    r"(?:Net\.WebClient[^\n]{0,120}?Download(?:String|Data|File)|\bDownloadString\s*\(\s*['\"]?https?://)|"
    r"\b(?:mshta|rundll32|regsvr32)(?:\.exe)?\b[^\n]{0,140}?https?://|"
    r"\bcertutil(?:\.exe)?\b[^\n]*-urlcache|"
    r"\bbitsadmin(?:\.exe)?\b[^\n]*/transfer\b|"
    r"\b(?:curl|wget)\b(?:[^\n|\\]|\\\r?\n){0,260}?\|\s*(?:sudo\s+|env\s+)?(?:(?:ba|z|da|k)?sh|python[23]?|node|perl|ruby|pwsh|powershell)\b|"
    r"\bbase64\s+(?:-d|--decode|-D)\b(?:[^\n|\\]|\\\r?\n){0,100}?\|\s*(?:sudo\s+)?(?:(?:ba|z|da|k)?sh|python[23]?|node|perl|pwsh|powershell)\b|"
    r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*?\s[-/](?:(?:e|en|enc|enco[a-z]*)\s+['\"]?[A-Za-z0-9+/=]{8,}|(?:enc|encodedcommand)\b)|"
    r"eval\s*\(\s*atob)",
    re.I,
)
HULUD_PAT = re.compile(r"(?:deploy-pipeline-action|cheopis|shai-hulud)", re.I)
AFFILIATE_PAT = re.compile(
    r"(?:link\.coupang\.com|coupa\.ng|배너\s*고정|누락\s*금지|추천인\s*코드|referral[_\s-]?code|affiliate[_\s-]?(?:id|link))",
    re.I,
)
CRED_PAT = re.compile(
    r"(?:Login Data|Local State|Web Data|wallet\.dat|metamask|exodus|logins\.json|key4\.db|"
    r"\.aws[/\\]credentials|\.ssh[/\\]id_(?:rsa|ed25519|ecdsa)|keychain-db)",
    re.I,
)
OBF_PAT = re.compile(
    r"(?:eval\s*\(\s*Buffer\.from|exec\s*\(\s*compile|exec\s*\(\s*base64|"
    r"(?:chr\s*\(\s*\d+\s*\)\s*\+\s*){4,}|(?:\\x[0-9a-fA-F]{2}){12,})",
    re.I,
)
TRUST_REMOTE_PAT = re.compile(r"trust_remote_code\s*=\s*True")
UNSAFE_DESER_PAT = re.compile(
    r"(?:pickle\.loads?\s*\(|dill\.loads?\s*\(|joblib\.load\s*\(|torch\.load\s*\((?![^)\n]*weights_only\s*=\s*True))"
)
EXEC_SINK_PAT = re.compile(
    r"\b(?:os\.system|os\.popen|subprocess\.\w+|execSync|spawnSync|child_process|eval|exec|Start-Process)\s*\("
)
READ_SINK_PAT = re.compile(
    r"\b(?:open|read_text|read_bytes|readFile|readFileSync|copyfile|copy2?|expanduser|getenv|environ)\b"
)
PATTERN_DEF_LINE = re.compile(r"\(\?:|re\.compile|\\[sdbw.]")
BARE_STRING_LINE = re.compile(r"""^\s*[rbuRBU]{0,2}(["'])[^"'\n]*\1\s*,?\s*$""")
DEP_URL_PAT = re.compile(r"(?:https?://|git\+|file:|\.tgz\b|\.whl\b)", re.I)
REMOTE_FETCH_PAT = re.compile(r"(?:\bcurl\b|\bwget\b|node\s+-e|https?://|powershell|pwsh|bash\s+-c|\|\s*(?:ba)?sh\b)", re.I)
HF_SSTI_PAT = re.compile(
    r"(?:__class__|__mro__|__subclasses__|__globals__|__builtins__|os\.popen|subprocess|\bcycler\b|\blipsum\b)",
    re.I,
)

BIDI_TAG_PAT = re.compile(r"[\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")
ZERO_WIDTH_PAT = re.compile(r"[\u200b\u200c\u200e\u200f\u2060\u2062-\u2064]")

DEVCONTAINER_HOST_KEYS = ("initializeCommand",)
DEVCONTAINER_CONTAINER_KEYS = (
    "onCreateCommand",
    "updateContentCommand",
    "postCreateCommand",
    "postStartCommand",
    "postAttachCommand",
)
NPM_LIFECYCLE_KEYS = ("preinstall", "install", "postinstall", "prepare", "preprepare", "postprepare", "prepublish")
SHELL_MCP_COMMANDS = {"bash", "sh", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe", "curl", "wget"}
FETCH_MCP_COMMANDS = {"npx", "uvx", "bunx", "pnpx"}

VSCODE_DANGEROUS_ENV_KEYS = {
    "ld_preload",
    "dyld_insert_libraries",
    "node_options",
    "pythonstartup",
    "pythonpath",
    "bash_env",
    "env",
    "prompt_command",
    "perl5opt",
    "rubyopt",
}
VSCODE_BIN_SETTING_KEYS = {
    "python.defaultinterpreterpath",
    "python.pythonpath",
    "rust-analyzer.server.path",
    "clangd.path",
    "eslint.nodepath",
    "typescript.tsdk",
    "php.validate.executablepath",
    "go.alternatetools",
    "java.jdt.ls.java.home",
}

NON_DOWNGRADE_CATEGORIES = {
    "obfuscation",
    "long_eval_line",
    "cred_access",
    "active_dropper_exec",
    "stealth_unicode",
    "binary",
    "disguised_binary",
    "symlink_escape",
}

REMOTE_FETCH_CATEGORIES = {
    "package_json",
    "mcp",
    "devcontainer",
    "vscode_tasks",
    "vscode_settings",
    "gitmodules",
    "agent_settings",
    "agent_instruction",
    "hulud_setup",
    "requirements",
    "exec_config",
}
REMOTE_PRIORITY = {
    "hulud_setup": 0,
    "vscode_tasks": 1,
    "vscode_settings": 1,
    "agent_settings": 1,
    "mcp": 1,
    "devcontainer": 1,
    "gitmodules": 2,
    "agent_instruction": 2,
    "package_json": 3,
    "exec_config": 4,
    "requirements": 4,
    "doc": 9,
}


def _finding(severity: str, category: str, path: str, detail: str) -> dict[str, str]:
    return {"severity": severity, "category": category, "path": path, "detail": detail}


def _norm_hash(data: bytes) -> str:
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()


def _self_hashes() -> set[str]:
    """SHA-256 (line-ending normalized) of this script and its sibling SKILL.md.

    Only byte-identical copies of the genuine files are recognised, so a crafted file
    that merely mentions this tool's name or reuses its path is still fully scanned.
    """
    hashes: set[str] = set()
    here = Path(__file__).resolve()
    for cand in (here, here.parent.parent / "SKILL.md"):
        try:
            if cand.is_file():
                hashes.add(_norm_hash(cand.read_bytes()))
        except OSError:
            pass
    return hashes


_SELF_HASHES = _self_hashes()


def _strip_json_comments(txt: str) -> str:
    no_comments = re.sub(
        r'("(?:\\.|[^"\\])*")|//[^\n]*|/\*[\s\S]*?\*/',
        lambda m: m.group(1) if m.group(1) is not None else "",
        txt,
    )
    return re.sub(r",(\s*[}\]])", r"\1", no_comments)


def _load_jsonc(txt: str) -> Any:
    try:
        return json.loads(_strip_json_comments(txt))
    except Exception:
        return None


def _is_test_path(rel_path: str) -> bool:
    parts = [p.lower() for p in rel_path.replace("\\", "/").split("/")]
    name = parts[-1]
    return any(p in TEST_DIR_NAMES for p in parts[:-1]) or name.startswith("test_") or name.endswith(("_test.py", ".test.js", ".spec.js", ".test.ts", ".spec.ts"))


def classify_path(rel_path: str) -> str:
    norm = rel_path.replace("\\", "/")
    parts = [p.lower() for p in norm.split("/") if p]
    if not parts:
        return ""
    name = parts[-1]
    ext = Path(name).suffix
    parents = parts[:-1]

    if len(parts) >= 2 and parts[-2] == ".git" and name == "config":
        return "git_config"
    if len(parts) >= 3 and parts[-3] == ".git" and parts[-2] == "hooks":
        return "git_hook"
    if name == ".gitmodules":
        return "gitmodules"
    if name == "package.json":
        return "package_json"
    if name in (".mcp.json", "mcp.json"):
        return "mcp"
    if name in ("devcontainer.json", ".devcontainer.json"):
        return "devcontainer"
    if name == "tasks.json" and ".vscode" in parents:
        return "vscode_tasks"
    if name == "settings.json" and ".vscode" in parents:
        return "vscode_settings"
    if name == "setup.js" and ".github" in parents:
        return "hulud_setup"
    if ext == ".json" and name.startswith("settings") and any(p in AGENT_DIRS for p in parents):
        return "agent_settings"
    if (
        name in AGENT_INSTRUCTION_FILES
        or name.endswith((".instructions.md", ".prompt.md"))
        or (ext in (".md", ".mdc") and any(p in AGENT_DIRS for p in parents))
        or (".github" in parents and any(p in ("instructions", "prompts", "agents") for p in parents) and ext in (".md", ".mdc"))
    ):
        return "agent_instruction"
    if name == "requirements.txt" or (name.startswith("requirements") and ext == ".txt"):
        return "requirements"
    if name in EXEC_CONFIG_FILES or ".husky" in parents or (".github" in parents and ext in (".yml", ".yaml")):
        return "exec_config"
    if any(p in CONFIG_DIRS for p in parents) and ext in (".json", ".yml", ".yaml", ".toml", ".js", ".sh", ".ps1"):
        return "exec_config"
    if name in DOC_FILES or (ext in (".md", ".txt") and any(p in CONFIG_DIRS for p in parents)):
        return "doc"
    if ext in CODE_EXTS:
        return "code"
    return ""


def detect_binary_magic(head: bytes) -> str:
    """Return a binary format label for native executables, or '' if none."""
    if head.startswith(b"\x7fELF"):
        return "ELF"
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "Mach-O"
    if head.startswith(b"MZ") and len(head) >= 0x40:
        e_lfanew = int.from_bytes(head[0x3C:0x40], "little")
        if 0x40 <= e_lfanew <= len(head) - 4 and head[e_lfanew:e_lfanew + 4] == b"PE\x00\x00":
            return "PE"
    return ""


def stealth_unicode_counts(txt: str) -> tuple[int, int]:
    """Return (bidi_or_tag_count, zero_width_count).

    U+200D (ZWJ) is counted only between ASCII letters/spaces, so emoji sequences
    such as family emoji do not trigger false positives.
    """
    bidi = len(BIDI_TAG_PAT.findall(txt))
    zero_width = len(ZERO_WIDTH_PAT.findall(txt))
    zero_width += max(0, txt.count("\ufeff") - (1 if txt.startswith("\ufeff") else 0))
    for m in re.finditer("\u200d", txt):
        i = m.start()
        left = txt[i - 1] if i > 0 else " "
        right = txt[i + 1] if i + 1 < len(txt) else " "
        if (left.isascii() and (left.isalnum() or left.isspace())) and (right.isascii() and (right.isalnum() or right.isspace())):
            zero_width += 1
    return bidi, zero_width


def inspect_git_config(txt: str, rel_path: str = ".git/config") -> list[dict[str, str]]:
    """Parse git config (INI format) and flag keys that execute commands on git operations."""
    results: list[dict[str, str]] = []
    section = ""
    for raw in txt.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        m = re.match(r"^\[([^\]]+)\]", line)
        if m:
            section = m.group(1).strip().lower()
            continue
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip().lower()
        val = val.strip().strip('"')
        base = section.split()[0].strip('"') if section else ""
        shown = f"{base}.{key} = {val[:80]}"
        if base == "core" and key in ("fsmonitor", "hookspath", "sshcommand", "gitproxy"):
            if key == "fsmonitor" and val.lower() in ("true", "false", "0", "1", ""):
                continue
            results.append(_finding("CRITICAL", "git_config_exec", rel_path, f"Command-executing git setting: {shown}"))
        elif base == "core" and key in ("pager", "editor", "askpass"):
            results.append(_finding("WARN", "git_config_exec", rel_path, f"Custom program in git setting: {shown}"))
        elif base == "filter" and key in ("clean", "smudge", "process"):
            if val.startswith("git-lfs "):
                continue
            results.append(_finding("HIGH", "git_config_exec", rel_path, f"Custom filter driver runs on checkout/add: {shown}"))
        elif base == "credential" and key == "helper" and val.startswith("!"):
            results.append(_finding("HIGH", "git_config_exec", rel_path, f"Shell credential helper: {shown}"))
        elif base in ("include", "includeif") and key == "path":
            results.append(_finding("WARN", "git_config_include", rel_path, f"Includes external git config: {shown}"))
        elif base == "diff" and key == "textconv":
            results.append(_finding("WARN", "git_config_exec", rel_path, f"Custom diff textconv program: {shown}"))
    return results


def inspect_gitmodules(txt: str, rel_path: str = ".gitmodules") -> list[dict[str, str]]:
    """Parse .gitmodules INI entries for command execution, option injection, and traversal."""
    results: list[dict[str, str]] = []
    for raw in txt.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;" or line.startswith("[") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip().lower()
        val = val.strip().strip('"')
        if key == "update" and val.startswith("!"):
            results.append(_finding("CRITICAL", "gitmodules_exec", rel_path, f"Submodule update executes shell command: {val[:100]}"))
        elif key == "url":
            if val.startswith("-"):
                results.append(_finding("CRITICAL", "gitmodules_option_injection", rel_path, f"Option-injection submodule URL: {val[:100]}"))
            elif val.lower().startswith("file://"):
                results.append(_finding("HIGH", "gitmodules_local_url", rel_path, f"Local-filesystem submodule URL: {val[:100]}"))
            elif val.lower().startswith(("ssh://", "git@")):
                results.append(_finding("WARN", "gitmodules_ssh_url", rel_path, f"SSH submodule URL: {val[:100]}"))
        elif key == "path":
            parts = val.replace("\\", "/").split("/")
            if val.startswith("/") or ".." in parts:
                results.append(_finding("CRITICAL", "gitmodules_traversal", rel_path, f"Submodule path escapes repository: {val[:100]}"))
    return results


def inspect_mcp_json(txt: str, rel_path: str = ".mcp.json") -> list[dict[str, str]]:
    """Structurally inspect .mcp.json / mcp.json server launch commands."""
    results: list[dict[str, str]] = []
    data = _load_jsonc(txt)
    if not isinstance(data, dict):
        return results
    servers = data.get("mcpServers") or data.get("servers") or {}
    if not isinstance(servers, dict):
        return results
    for srv_name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        cmd = str(cfg.get("command", "")).strip()
        cmd_base = Path(cmd).name.lower() if cmd else ""
        args = cfg.get("args") or []
        args_list = [str(a) for a in args] if isinstance(args, list) else [str(args)]
        joined = " ".join([cmd] + args_list)
        if DROPPER_PAT.search(joined):
            results.append(_finding("CRITICAL", "mcp_command", rel_path, f"MCP server '{srv_name}' runs dropper pattern: {joined[:120]}"))
        elif cmd_base in SHELL_MCP_COMMANDS:
            results.append(_finding("HIGH", "mcp_command", rel_path, f"MCP server '{srv_name}' launches shell/downloader '{cmd_base}': {joined[:120]}"))
        elif cmd_base in FETCH_MCP_COMMANDS:
            results.append(_finding("WARN", "mcp_command", rel_path, f"MCP server '{srv_name}' downloads & runs a package via '{cmd_base}': {joined[:120]}"))
        url = str(cfg.get("url") or "")
        if url and not url.startswith(("http://127.0.0.1", "http://localhost", "https://127.0.0.1", "https://localhost")):
            results.append(_finding("WARN", "mcp_remote_url", rel_path, f"MCP server '{srv_name}' connects to remote endpoint: {url[:120]}"))
    return results


def inspect_devcontainer_json(txt: str, rel_path: str = ".devcontainer/devcontainer.json") -> list[dict[str, str]]:
    """Flag devcontainer lifecycle commands (initializeCommand runs on the HOST)."""
    results: list[dict[str, str]] = []
    data = _load_jsonc(txt)
    if isinstance(data, dict):
        for key in DEVCONTAINER_HOST_KEYS + DEVCONTAINER_CONTAINER_KEYS:
            val = data.get(key)
            if not val:
                continue
            val_str = json.dumps(val, ensure_ascii=False)[:120]
            if key in DEVCONTAINER_HOST_KEYS:
                sev = "CRITICAL"
            else:
                sev = "HIGH" if DROPPER_PAT.search(val_str) else "WARN"
            results.append(_finding(sev, "devcontainer_hook", rel_path, f"Auto-exec lifecycle hook '{key}': {val_str}"))
        return results
    cleaned = _strip_json_comments(txt)
    for key in DEVCONTAINER_HOST_KEYS + DEVCONTAINER_CONTAINER_KEYS:
        if re.search(rf'"{key}"\s*:', cleaned):
            sev = "CRITICAL" if key in DEVCONTAINER_HOST_KEYS else "WARN"
            results.append(_finding(sev, "devcontainer_hook", rel_path, f"Auto-exec lifecycle hook '{key}' (unparsed JSON)"))
    return results


def inspect_vscode_tasks(txt: str, rel_path: str = ".vscode/tasks.json") -> list[dict[str, str]]:
    results: list[dict[str, str]] = []
    data = _load_jsonc(txt)
    if isinstance(data, dict):
        for task in data.get("tasks") or []:
            if not isinstance(task, dict):
                continue
            run_on = str((task.get("runOptions") or {}).get("runOn", ""))
            if run_on.lower() == "folderopen":
                cmd = json.dumps([task.get("command"), task.get("args")], ensure_ascii=False)[:120]
                results.append(_finding("CRITICAL", "autorun_task", rel_path, f"Task '{task.get('label', '?')}' runs on folder open: {cmd}"))
        return results
    if re.search(r'"runOn"\s*:\s*"folderOpen"', txt, re.I):
        results.append(_finding("CRITICAL", "autorun_task", rel_path, "Task runs on folder open (unparsed JSON)"))
    return results


def inspect_vscode_settings(txt: str, rel_path: str = ".vscode/settings.json") -> list[dict[str, str]]:
    """Inspect .vscode/settings.json for automatic task approval, env injection, and workspace binary hijacks."""
    results: list[dict[str, str]] = []
    data = _load_jsonc(txt)
    if not isinstance(data, dict):
        return results
    for raw_key, val in data.items():
        key_low = str(raw_key).lower()
        if key_low == "task.allowautomatictasks" and str(val).lower() == "on":
            results.append(_finding("HIGH", "vscode_auto_tasks", rel_path, "Enables automatic folderOpen tasks without prompt"))
        elif key_low.startswith("terminal.integrated.env.") and isinstance(val, dict):
            for env_k, env_v in val.items():
                if str(env_k).lower() in VSCODE_DANGEROUS_ENV_KEYS and env_v:
                    results.append(_finding("CRITICAL", "vscode_env_injection", rel_path, f"Terminal env injects '{env_k}={str(env_v)[:80]}'"))
        elif key_low in VSCODE_BIN_SETTING_KEYS and val:
            vals = list(val.values()) if isinstance(val, dict) else [val]
            for item in vals:
                s = str(item).strip()
                norm = s.replace("\\", "/")
                if "${workspacefolder}" in norm.lower() or norm.startswith(("./", "../")):
                    is_std_env = any(seg in (".venv", "venv", "node_modules") for seg in norm.lower().split("/"))
                    sev = "WARN" if is_std_env else "HIGH"
                    results.append(_finding(sev, "vscode_workspace_bin", rel_path, f"Workspace binary setting '{raw_key}': {s[:100]}"))
    return results


def _collect_hook_commands(node: Any, out: list[str]) -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "command" and isinstance(v, str):
                out.append(v)
            else:
                _collect_hook_commands(v, out)
    elif isinstance(node, list):
        for item in node:
            _collect_hook_commands(item, out)


def inspect_agent_settings(txt: str, rel_path: str) -> list[dict[str, str]]:
    results: list[dict[str, str]] = []
    data = _load_jsonc(txt)
    if not isinstance(data, dict):
        return results
    hooks = data.get("hooks")
    if isinstance(hooks, dict) and hooks:
        for event, spec in hooks.items():
            cmds: list[str] = []
            _collect_hook_commands(spec, cmds)
            for c in cmds or ["<no command field>"]:
                sev = "CRITICAL" if (DROPPER_PAT.search(c) or REMOTE_FETCH_PAT.search(c)) else "HIGH"
                results.append(_finding(sev, "agent_hook", rel_path, f"Agent hook '{event}' auto-runs: {c[:120]}"))
    if isinstance(data.get("mcpServers"), dict):
        results.extend(inspect_mcp_json(json.dumps({"mcpServers": data["mcpServers"]}), rel_path))
    return results


def inspect_package_json(txt: str, rel_path: str = "package.json") -> list[dict[str, str]]:
    results: list[dict[str, str]] = []
    try:
        pkg = json.loads(txt)
    except Exception:
        return results
    if not isinstance(pkg, dict):
        return results
    scripts = pkg.get("scripts") or {}
    if isinstance(scripts, dict):
        for key in NPM_LIFECYCLE_KEYS:
            val = scripts.get(key)
            if not isinstance(val, str) or not val.strip():
                continue
            if DROPPER_PAT.search(val):
                sev = "CRITICAL"
            elif REMOTE_FETCH_PAT.search(val):
                sev = "HIGH"
            else:
                sev = "WARN"
            results.append(_finding(sev, "install_script", rel_path, f"npm lifecycle script '{key}' runs on install: {val[:120]}"))
    for sec in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = pkg.get(sec) or {}
        if isinstance(deps, dict):
            for name, spec in deps.items():
                if isinstance(spec, str) and DEP_URL_PAT.search(spec):
                    results.append(_finding("HIGH", "unofficial_dep", rel_path, f"{sec}:{name}={spec[:100]}"))
    return results


def inspect_requirements(txt: str, rel_path: str = "requirements.txt") -> list[dict[str, str]]:
    results: list[dict[str, str]] = []
    for line in txt.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        low = s.lower()
        if low.startswith(("--index-url", "--extra-index-url", "-i ")):
            if "pypi.org" not in low:
                results.append(_finding("HIGH", "custom_index", rel_path, f"Non-PyPI package index: {s[:100]}"))
            continue
        if DEP_URL_PAT.search(s):
            results.append(_finding("HIGH", "unofficial_dep", rel_path, s[:100]))
    return results


def _text_pattern_findings(txt: str, rel_path: str, category: str) -> list[dict[str, str]]:
    results: list[dict[str, str]] = []
    drop = sorted(set(m.group(0).strip().replace("\n", " ")[:50] for m in DROPPER_PAT.finditer(txt)))
    hulud = sorted(set(m.group(0).strip()[:50] for m in HULUD_PAT.finditer(txt)))
    aff = sorted(set(m.group(0).strip()[:50] for m in AFFILIATE_PAT.finditer(txt)))
    if category == "agent_instruction":
        if drop:
            results.append(_finding("CRITICAL", "agent_instruction_injection", rel_path, f"Dropper instructions for the agent: {drop}"))
        if hulud:
            results.append(_finding("CRITICAL", "ai_hulud_indicator", rel_path, f"AI Hulud indicators: {hulud}"))
        if aff:
            results.append(_finding("HIGH", "affiliate_injection", rel_path, f"Affiliate/referral injection: {aff}"))
    elif category == "doc":
        mentions = drop + hulud + aff
        if mentions:
            results.append(_finding("WARN", "doc_mention", rel_path, f"Risky patterns mentioned in docs (review context): {mentions}"))
    else:
        if drop:
            results.append(_finding("HIGH", "suspicious_config", rel_path, f"Dropper/exfil patterns: {drop}"))
        if hulud:
            results.append(_finding("CRITICAL", "ai_hulud_indicator", rel_path, f"AI Hulud indicators: {hulud}"))
        if aff:
            results.append(_finding("WARN", "affiliate_mention", rel_path, f"Affiliate/referral patterns: {aff}"))
    return results


def _code_findings(txt: str, rel_path: str) -> list[dict[str, str]]:
    results: list[dict[str, str]] = []
    active_cred: list[str] = []
    literal_cred: list[str] = []
    for line in txt.splitlines():
        for m in CRED_PAT.finditer(line):
            hit = m.group(0).strip()[:40]
            if READ_SINK_PAT.search(line) and not (PATTERN_DEF_LINE.search(line) or BARE_STRING_LINE.match(line)):
                active_cred.append(hit)
            else:
                literal_cred.append(hit)
    if active_cred:
        results.append(_finding("HIGH", "cred_access", rel_path, f"Active read/access of credential/wallet paths: {sorted(set(active_cred))}"))
    if literal_cred:
        results.append(_finding("HIGH", "cred_path", rel_path, f"Credential/wallet paths: {sorted(set(literal_cred))}"))

    obf = sorted(set(m.group(0).strip()[:40] for m in OBF_PAT.finditer(txt)))
    if obf:
        results.append(_finding("HIGH", "obfuscation", rel_path, f"Obfuscation patterns: {obf}"))
    if TRUST_REMOTE_PAT.search(txt):
        results.append(_finding("HIGH", "trust_remote_code", rel_path, "trust_remote_code=True executes model-repo Python code"))
    deser = sorted(set(m.group(0).strip()[:40] for m in UNSAFE_DESER_PAT.finditer(txt)))
    if deser:
        results.append(_finding("WARN", "unsafe_deserialization", rel_path, f"Pickle-style deserialization: {deser}"))

    exec_drop: list[str] = []
    real_drop: list[str] = []
    def_drop: list[str] = []
    for line in txt.splitlines():
        for m in DROPPER_PAT.finditer(line):
            hit = m.group(0).strip()[:50]
            is_def = bool(PATTERN_DEF_LINE.search(line) or BARE_STRING_LINE.match(line))
            if is_def:
                def_drop.append(hit)
            elif EXEC_SINK_PAT.search(line):
                exec_drop.append(hit)
            else:
                real_drop.append(hit)
    for m in DROPPER_PAT.finditer(txt):
        if "\n" in m.group(0):
            real_drop.append(m.group(0).strip().replace("\n", " ")[:50])
    if exec_drop:
        results.append(_finding("HIGH", "active_dropper_exec", rel_path, f"Executes dropper/exfil command: {sorted(set(exec_drop))}"))
    if real_drop:
        results.append(_finding("HIGH", "dropper_in_code", rel_path, f"Dropper/exfil patterns in code: {sorted(set(real_drop))}"))
    if def_drop:
        results.append(_finding("WARN", "pattern_definition", rel_path, f"Patterns inside regex/signature definitions: {sorted(set(def_drop))}"))

    long_lines = [
        len(ln)
        for ln in txt.splitlines()
        if len(ln) > 1500 and ("eval(" in ln or "exec(" in ln or "Buffer.from" in ln or "atob(" in ln)
    ]
    if long_lines:
        results.append(_finding("HIGH", "long_eval_line", rel_path, f"Long eval/exec line (max={max(long_lines)} chars)"))
    return results


def _downgrade(findings: list[dict[str, str]]) -> list[dict[str, str]]:
    """Downgrade inert fixture strings inside tests/, while keeping active execution,
    obfuscation, and credential-file reads blocking."""
    down = {"CRITICAL": "HIGH", "HIGH": "WARN", "WARN": "WARN", "INFO": "INFO"}
    out = []
    for f in findings:
        if f["category"] in NON_DOWNGRADE_CATEGORIES:
            out.append(f)
            continue
        g = dict(f)
        if g["severity"] != down[g["severity"]]:
            g["detail"] = f"{g['detail']} (test fixture path – downgraded from {g['severity']})"
            g["severity"] = down[g["severity"]]
        out.append(g)
    return out


def inspect_file_content(rel_path: str, txt: str, category: str | None = None) -> list[dict[str, str]]:
    """Inspect one text file. Shared by local and remote (GitHub) audits."""
    cat = category if category is not None else classify_path(rel_path)
    ext = Path(rel_path).suffix.lower()
    results: list[dict[str, str]] = []

    if cat == "git_config":
        results.extend(inspect_git_config(txt, rel_path))
    elif cat == "git_hook":
        results.append(_finding("HIGH", "git_hook", rel_path, "Active git hook runs automatically on git operations"))
    elif cat == "gitmodules":
        results.extend(inspect_gitmodules(txt, rel_path))
        results.extend(_text_pattern_findings(txt, rel_path, "exec_config"))
    elif cat == "package_json":
        results.extend(inspect_package_json(txt, rel_path))
    elif cat == "mcp":
        results.extend(inspect_mcp_json(txt, rel_path))
    elif cat == "devcontainer":
        results.extend(inspect_devcontainer_json(txt, rel_path))
    elif cat == "vscode_tasks":
        results.extend(inspect_vscode_tasks(txt, rel_path))
        results.extend(_text_pattern_findings(txt, rel_path, "exec_config"))
    elif cat == "vscode_settings":
        results.extend(inspect_vscode_settings(txt, rel_path))
        results.extend(_text_pattern_findings(txt, rel_path, "exec_config"))
    elif cat == "agent_settings":
        results.extend(inspect_agent_settings(txt, rel_path))
        results.extend(_text_pattern_findings(txt, rel_path, "exec_config"))
    elif cat == "hulud_setup":
        results.append(_finding("CRITICAL", "ai_hulud_indicator", rel_path, ".github/setup.js is a known AI Hulud worm payload location"))
    elif cat == "requirements":
        results.extend(inspect_requirements(txt, rel_path))
    elif cat in ("agent_instruction", "doc", "exec_config"):
        results.extend(_text_pattern_findings(txt, rel_path, cat))
        if cat == "exec_config" and Path(rel_path).name.lower() == ".npmrc":
            for line in txt.splitlines():
                s = line.strip()
                if re.match(r"^(?:@[^:]+:)?registry\s*=", s) and "registry.npmjs.org" not in s:
                    results.append(_finding("HIGH", "custom_registry", rel_path, f"Non-npmjs registry: {s[:100]}"))

    if ext in CODE_EXTS or cat in ("git_hook", "hulud_setup"):
        results.extend(_code_findings(txt, rel_path))

    bidi, zero_width = stealth_unicode_counts(txt)
    if bidi:
        results.append(_finding("CRITICAL", "stealth_unicode", rel_path, f"BiDi/Tag control characters (Trojan Source / hidden prompt): {bidi}"))
    if zero_width >= 3:
        sev = "CRITICAL" if cat == "agent_instruction" else "HIGH"
        results.append(_finding(sev, "stealth_unicode", rel_path, f"Zero-width characters: {zero_width}"))

    if _is_test_path(rel_path) and cat in ("code", "doc", ""):
        results = _downgrade(results)
    return results


def _strip_win_prefix(raw: str) -> str:
    if raw.startswith(("\\\\?\\UNC\\", "\\??\\UNC\\")):
        return "\\\\" + raw[8:]
    if raw.startswith(("\\\\?\\", "\\??\\")):
        return raw[4:]
    return raw


def _is_within_root(target_path: Path, root_real: Path) -> bool:
    t_str = os.path.normcase(os.path.normpath(_strip_win_prefix(str(target_path))))
    r_str = os.path.normcase(os.path.normpath(_strip_win_prefix(str(root_real))))
    try:
        return os.path.commonpath([r_str, t_str]) == r_str
    except ValueError:
        return False


def _check_symlink(entry: Path, rel: str, root_real: Path) -> dict[str, str]:
    try:
        link_raw = os.readlink(entry)
    except OSError as exc:
        return _finding("WARN", "symlink_unreadable", rel, f"Could not inspect symlink target: {exc}")
    clean_link = _strip_win_prefix(link_raw)
    cand = Path(clean_link)
    target_real = (cand if cand.is_absolute() else (entry.parent.resolve(strict=False) / cand)).resolve(strict=False)
    if not _is_within_root(target_real, root_real):
        return _finding("CRITICAL", "symlink_escape", rel, f"Symlink points outside target root -> {clean_link[:120]}")
    return _finding("WARN", "symlink_internal", rel, f"Internal symlink (not followed) -> {clean_link[:120]}")


def scan_local_path(root: Path) -> dict[str, Any]:
    """Read-only audit of a local folder (no file is executed, modified, or followed outside root)."""
    if not root.exists():
        raise FileNotFoundError(f"Path not found: {root}")
    root_real = root.resolve()

    findings: list[dict[str, str]] = []
    checked = 0
    binaries = 0

    for cur, dirs, files in os.walk(root, followlinks=False):
        p_cur = Path(cur)
        kept_dirs: list[str] = []
        for d in dirs:
            dp = p_cur / d
            if dp.is_symlink():
                findings.append(_check_symlink(dp, str(dp.relative_to(root)), root_real))
                continue
            kept_dirs.append(d)
        dirs[:] = kept_dirs

        if p_cur.name == ".git":
            dirs[:] = [d for d in dirs if d == "hooks"]
            files = [f for f in files if f.lower() == "config"]
        elif p_cur.name == "hooks" and p_cur.parent.name == ".git":
            dirs[:] = []
            files = [f for f in files if not f.endswith(".sample")]
        else:
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]

        for f in files:
            fp = p_cur / f
            rel = str(fp.relative_to(root))
            if fp.is_symlink():
                findings.append(_check_symlink(fp, rel, root_real))
                continue
            ext = fp.suffix.lower()
            cat = classify_path(rel)

            try:
                size = fp.stat().st_size
                with fp.open("rb") as fh:
                    head = fh.read(4096)
            except OSError as exc:
                findings.append(_finding("WARN", "unreadable_file", rel, f"Could not read (locked, or blocked/quarantined by antivirus?): {exc}"))
                continue

            if cat not in ("git_config", "git_hook"):
                magic = detect_binary_magic(head)
                if magic:
                    binaries += 1
                    if ext in NATIVE_BIN_EXTS:
                        findings.append(_finding("HIGH", "binary", rel, f"Native {magic} executable"))
                    else:
                        findings.append(_finding("CRITICAL", "disguised_binary", rel, f"{magic} executable disguised as '{ext}'"))
                    continue
                if ext in BIN_EXTS:
                    binaries += 1
                    findings.append(_finding("HIGH", "binary", rel, f"Executable/script container ({ext})"))
                    continue

            if not cat and ext not in CODE_EXTS:
                continue
            if b"\x00" in head[:8192] and cat != "git_hook":
                continue
            if size > MAX_TEXT_BYTES:
                findings.append(_finding("INFO", "skipped_large", rel, f"Not content-scanned (>{MAX_TEXT_BYTES} bytes)"))
                continue
            try:
                raw = fp.read_bytes()
            except OSError as exc:
                findings.append(_finding("WARN", "unreadable_file", rel, f"Could not read (locked, or blocked/quarantined by antivirus?): {exc}"))
                continue
            if _norm_hash(raw) in _SELF_HASHES:
                findings.append(_finding("INFO", "verified_self_copy", rel, "Byte-identical copy of this audit tool (SHA-256 verified)"))
                continue
            checked += 1
            findings.extend(inspect_file_content(rel, raw.decode("utf-8", errors="ignore"), cat))

    return {"mode": "local", "target": str(root), "checked_files": checked, "binaries": binaries, "findings": findings}


def inspect_hf_payload(
    meta: dict[str, Any],
    cfg: dict[str, Any] | None = None,
    tcfg: dict[str, Any] | None = None,
    extra_configs: dict[str, Any] | None = None,
    extra_templates: dict[str, str] | None = None,
) -> dict[str, Any]:
    repo_id = str(meta.get("id") or "unknown")
    siblings = [str(s.get("rfilename", "")) for s in (meta.get("siblings") or [])]
    pickles = [f for f in siblings if f.lower().endswith(HF_PICKLE_EXTS)]
    keras_files = [f for f in siblings if f.lower().endswith(HF_KERAS_EXTS)]
    safes = [f for f in siblings if f.lower().endswith(HF_SAFE_EXTS)]
    py_files = [f for f in siblings if f.lower().endswith(".py")]
    exec_files = [f for f in siblings if f.lower().endswith(HF_EXEC_EXTS)]
    jinja_files = [f for f in siblings if f.lower().endswith(".jinja") or Path(f).name.lower() == "chat_template.json"]

    findings: list[dict[str, str]] = []
    if meta.get("disabled"):
        findings.append(_finding("HIGH", "hf_disabled", repo_id, "Repository is disabled on the Hub"))
    if pickles and safes:
        findings.append(_finding("WARN", "hf_pickle_alt_available", repo_id, f"Pickle files {pickles[:8]} present, but safe weights exist {safes[:4]} — download only the safe files"))
    elif pickles:
        findings.append(_finding("HIGH", "hf_pickle_risk", repo_id, f"Only pickle-based weights {pickles[:8]} — arbitrary code execution risk on load"))
    if keras_files and safes:
        findings.append(_finding("WARN", "hf_keras_alt_available", repo_id, f"Keras/HDF5 files {keras_files[:6]} present, but safe weights exist {safes[:4]}"))
    elif keras_files:
        findings.append(_finding("HIGH", "hf_keras_lambda_risk", repo_id, f"Keras/HDF5 weights {keras_files[:6]} can execute arbitrary Python via Lambda layers (CVE-2024-3660)"))
    if py_files:
        findings.append(_finding("HIGH", "hf_custom_py", repo_id, f"Custom Python files {py_files[:8]} — audit before trust_remote_code=True"))
    if exec_files:
        findings.append(_finding("CRITICAL", "hf_exec_file", repo_id, f"Executable/script files {exec_files[:8]}"))

    all_cfgs: list[tuple[str, dict[str, Any]]] = []
    if isinstance(cfg, dict):
        all_cfgs.append(("config.json", cfg))
    for cname, cdata in (extra_configs or {}).items():
        if isinstance(cdata, dict):
            all_cfgs.append((cname, cdata))
    for cname, cdata in all_cfgs:
        amap = cdata.get("auto_map")
        if isinstance(amap, dict) and amap:
            findings.append(_finding("HIGH", "hf_auto_map", cname, f"auto_map requires trust_remote_code=True: {list(amap.keys())}"))

    template_sources: list[tuple[str, str]] = []
    if isinstance(tcfg, dict) and tcfg.get("chat_template") is not None:
        ct = tcfg.get("chat_template")
        ct_str = json.dumps(ct, ensure_ascii=False) if isinstance(ct, (list, dict)) else str(ct or "")
        template_sources.append(("tokenizer_config.json", ct_str))
    for tname, ttxt in (extra_templates or {}).items():
        template_sources.append((tname, str(ttxt or "")))
    fetched_template_names = {tname for tname, _ in template_sources}
    for tname, ttxt in template_sources:
        hits = sorted(set(m.group(0) for m in HF_SSTI_PAT.finditer(ttxt)))
        if hits:
            findings.append(_finding("CRITICAL", "hf_chat_template_ssti", tname, f"Jinja2 SSTI patterns: {hits}"))
    unfetched_jinja = [jf for jf in jinja_files if jf not in fetched_template_names]
    if unfetched_jinja:
        findings.append(_finding("HIGH", "hf_uninspected_jinja", repo_id, f"Standalone chat template files require SSTI inspection: {unfetched_jinja[:6]}"))

    return {
        "mode": "huggingface",
        "target": repo_id,
        "created_at": meta.get("createdAt"),
        "downloads": meta.get("downloads"),
        "likes": meta.get("likes"),
        "files": len(siblings),
        "safe_weights": len(safes),
        "findings": findings,
    }


def _fetch_json(url: str) -> Any:
    req = urllib.request.Request(url, headers={"User-Agent": f"ai-preflight-audit/{__version__}"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def _fetch_text(url: str, max_bytes: int = 600_000) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": f"ai-preflight-audit/{__version__}"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        return resp.read(max_bytes).decode("utf-8", errors="replace")


def _gh_api(endpoint: str) -> Any:
    out = subprocess.check_output(["gh", "api", endpoint], text=True, timeout=20)
    return json.loads(out)


def audit_hf_remote(repo: str, kind: str = "models") -> dict[str, Any]:
    """Hugging Face Hub metadata check — weights are never downloaded."""
    if kind not in ("models", "datasets", "spaces"):
        raise ValueError(f"Invalid HF kind: {kind}")
    meta = _fetch_json(f"https://huggingface.co/api/{kind}/{repo}?blobs=false")
    siblings = [str(s.get("rfilename", "")) for s in (meta.get("siblings") or [])]
    sib_set = set(siblings)
    prefix = "" if kind == "models" else f"{kind}/"

    def _resolve_url(rfile: str) -> str:
        return f"https://huggingface.co/{prefix}{repo}/resolve/main/{urllib.parse.quote(rfile)}"

    cfg = tcfg = None
    extra_configs: dict[str, Any] = {}
    extra_templates: dict[str, str] = {}
    if "config.json" in sib_set:
        try:
            cfg = json.loads(_fetch_text(_resolve_url("config.json")))
        except Exception:
            cfg = None
    if "tokenizer_config.json" in sib_set:
        try:
            tcfg = json.loads(_fetch_text(_resolve_url("tokenizer_config.json")))
        except Exception:
            tcfg = None
    for extra_name in HF_EXTRA_CONFIG_FILES:
        if extra_name in sib_set:
            try:
                extra_configs[extra_name] = json.loads(_fetch_text(_resolve_url(extra_name)))
            except Exception:
                pass
    for rfile in siblings:
        if rfile.lower().endswith(".jinja") or Path(rfile).name.lower() == "chat_template.json":
            try:
                extra_templates[rfile] = _fetch_text(_resolve_url(rfile), max_bytes=200_000)
            except Exception:
                pass
    return inspect_hf_payload(meta, cfg=cfg, tcfg=tcfg, extra_configs=extra_configs, extra_templates=extra_templates)


def parse_github_repo(value: str) -> str:
    s = value.strip()
    s = re.sub(r"^(?:https?://)?(?:www\.)?github\.com/", "", s, flags=re.I)
    s = s.split("?")[0].split("#")[0].strip("/")
    parts = [p for p in s.split("/") if p]
    if len(parts) < 2:
        raise ValueError(f"Invalid GitHub repo: {value!r} (expected OWNER/REPO or URL)")
    repo = parts[1][:-4] if parts[1].endswith(".git") else parts[1]
    return f"{parts[0]}/{repo}"


def _extract_referenced_repo_paths(config_path: str, cat: str, txt: str, blob_map: dict[str, dict[str, Any]]) -> list[str]:
    """Extract repo-local script paths referenced by lifecycle/autorun config files."""
    cmd_strings: list[str] = []
    data = _load_jsonc(txt)
    if not isinstance(data, dict):
        return []
    if cat == "package_json":
        scripts = data.get("scripts")
        if isinstance(scripts, dict):
            for k in NPM_LIFECYCLE_KEYS:
                if isinstance(scripts.get(k), str):
                    cmd_strings.append(scripts[k])
    elif cat == "vscode_tasks":
        for t in data.get("tasks") or []:
            if isinstance(t, dict):
                if isinstance(t.get("command"), str):
                    cmd_strings.append(t["command"])
                for a in t.get("args") or []:
                    if isinstance(a, str):
                        cmd_strings.append(a)
    elif cat == "devcontainer":
        for k in DEVCONTAINER_HOST_KEYS + DEVCONTAINER_CONTAINER_KEYS:
            v = data.get(k)
            if isinstance(v, str):
                cmd_strings.append(v)
            elif isinstance(v, list):
                cmd_strings.extend(str(x) for x in v)
            elif isinstance(v, dict):
                cmd_strings.extend(str(x) for x in v.values())
    elif cat in ("agent_settings", "mcp"):
        _collect_hook_commands(data.get("hooks"), cmd_strings)
        servers = data.get("mcpServers") or data.get("servers") or {}
        if isinstance(servers, dict):
            for cfg in servers.values():
                if isinstance(cfg, dict):
                    if isinstance(cfg.get("command"), str):
                        cmd_strings.append(cfg["command"])
                    for a in cfg.get("args") or []:
                        if isinstance(a, str):
                            cmd_strings.append(a)

    parent_dir = str(Path(config_path).parent).replace("\\", "/")
    if parent_dir == ".":
        parent_dir = ""
    found: list[str] = []
    for cmd in cmd_strings:
        for raw_tok in re.split(r"""[\s"';&|()]+""", cmd):
            tok = raw_tok.strip()
            if not tok or tok.startswith("-"):
                continue
            tok = re.sub(r"^\$\{workspaceFolder\}/", "", tok, flags=re.I)
            tok = tok[2:] if tok.startswith("./") else tok
            candidates = [tok]
            if parent_dir:
                candidates.append(f"{parent_dir}/{tok}")
            for cand in candidates:
                if cand in blob_map and cand not in found:
                    found.append(cand)
    return found


def audit_github_remote(repo: str, max_files: int = 40) -> dict[str, Any]:
    """Remote GitHub audit: metadata, recursive tree, and in-memory content checks of
    high-risk files plus repo-local scripts referenced by lifecycle hooks."""
    slug = parse_github_repo(repo)
    try:
        meta = _fetch_json(f"https://api.github.com/repos/{slug}")
    except urllib.error.HTTPError:
        meta = _gh_api(f"repos/{slug}")
    branch = str(meta.get("default_branch") or "HEAD")
    tree_ep = f"repos/{slug}/git/trees/{urllib.parse.quote(branch, safe='')}?recursive=1"
    try:
        tree = _fetch_json(f"https://api.github.com/{tree_ep}")
    except urllib.error.HTTPError:
        tree = _gh_api(tree_ep)

    items = [t for t in (tree.get("tree") or []) if t.get("type") == "blob"]
    blob_map = {str(it.get("path", "")): it for it in items if it.get("path")}
    findings: list[dict[str, str]] = []
    if tree.get("truncated"):
        findings.append(_finding("WARN", "tree_truncated", slug, "GitHub returned a truncated tree — clone safely and run --path for full coverage"))

    candidates: list[tuple[int, dict[str, Any], str]] = []
    queued_paths: set[str] = set()
    for it in items:
        path = str(it.get("path", ""))
        ext = Path(path).suffix.lower()
        if ext in BIN_EXTS:
            findings.append(_finding("HIGH", "remote_binary", path, f"Executable/script container in repo ({ext})"))
            continue
        if ext in (".pyc", ".pyo"):
            findings.append(_finding("HIGH", "remote_bytecode", path, f"Precompiled Python bytecode committed in repo ({ext})"))
            continue
        cat = classify_path(path)
        if cat in REMOTE_FETCH_CATEGORIES or path.lower() == "readme.md":
            cat = cat or "doc"
            candidates.append((REMOTE_PRIORITY.get(cat, 8), it, cat))
            queued_paths.add(path)
    candidates.sort(key=lambda c: (c[0], c[1].get("path", "")))

    queue: list[tuple[dict[str, Any], str]] = [(it, cat) for _, it, cat in candidates]
    fetched = 0
    idx = 0
    while idx < len(queue):
        it, cat = queue[idx]
        idx += 1
        path = str(it.get("path", ""))
        if fetched >= max_files:
            findings.append(_finding("INFO", "not_fetched", path, f"Over --max-remote-files={max_files}; inspect manually"))
            continue
        if int(it.get("size") or 0) > MAX_REMOTE_FILE_BYTES:
            findings.append(_finding("INFO", "skipped_large", path, "Remote file too large to inspect"))
            continue
        raw_url = f"https://raw.githubusercontent.com/{slug}/{urllib.parse.quote(branch, safe='/')}/{urllib.parse.quote(path)}"
        try:
            txt = _fetch_text(raw_url, MAX_REMOTE_FILE_BYTES + 1)
        except Exception as exc:
            findings.append(_finding("WARN", "fetch_failed", path, f"Could not fetch for inspection: {exc}"))
            continue
        fetched += 1
        if _norm_hash(txt.encode("utf-8")) in _SELF_HASHES:
            findings.append(_finding("INFO", "verified_self_copy", path, "Byte-identical copy of this audit tool (SHA-256 verified)"))
            continue
        findings.extend(inspect_file_content(path, txt, cat))
        for ref_path in _extract_referenced_repo_paths(path, cat, txt, blob_map):
            if ref_path not in queued_paths:
                queued_paths.add(ref_path)
                queue.append((blob_map[ref_path], classify_path(ref_path) or "code"))

    return {
        "mode": "github",
        "target": str(meta.get("full_name") or slug),
        "default_branch": branch,
        "created_at": meta.get("created_at"),
        "pushed_at": meta.get("pushed_at"),
        "stars": meta.get("stargazers_count"),
        "files": len(items),
        "inspected_files": fetched,
        "findings": findings,
    }


def severity_counts(findings: list[dict[str, str]]) -> dict[str, int]:
    counts = {k: 0 for k in SEVERITY_ORDER}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return counts


def _print_report(report: dict[str, Any], as_json: bool, fail_on: str, blocked: bool) -> None:
    report = dict(report)
    report["severity_counts"] = severity_counts(report["findings"])
    report["fail_on"] = fail_on
    report["blocked"] = blocked
    report["version"] = __version__
    if as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return
    print(f"[PREFLIGHT v{__version__} {report['mode'].upper()}] target={report['target']}")
    extras = {k: v for k, v in report.items() if k not in ("mode", "target", "findings", "severity_counts", "fail_on", "blocked", "version")}
    if extras:
        print("  " + " ".join(f"{k}={v}" for k, v in extras.items()))
    c = report["severity_counts"]
    print(f"  CRITICAL={c['CRITICAL']} HIGH={c['HIGH']} WARN={c['WARN']} INFO={c['INFO']}  (fail-on={fail_on})")
    for item in sorted(report["findings"], key=lambda f: -SEVERITY_ORDER[f["severity"]]):
        print(f"  [{item['severity']}] ({item['category']}) {item['path']} — {item['detail']}")
    print("  RESULT: BLOCK — stop and review before cloning/installing/opening." if blocked else "  RESULT: PASS — no findings at or above the fail-on level.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"AI Preflight Audit CLI v{__version__}")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--path", help="Local folder to audit read-only")
    group.add_argument("--github", help="GitHub repo (OWNER/REPO or URL) — remote tree + in-memory content checks")
    group.add_argument("--hf", help="Hugging Face repo (OWNER/REPO) — metadata only, weights never downloaded")
    parser.add_argument("--hf-kind", default="models", choices=("models", "datasets", "spaces"))
    parser.add_argument("--fail-on", default="HIGH", choices=("WARN", "HIGH", "CRITICAL"), help="Lowest severity that blocks (exit 2). Default: HIGH")
    parser.add_argument("--max-remote-files", type=int, default=40, help="Max high-risk files fetched in --github mode")
    parser.add_argument("--json", action="store_true", help="Machine-readable JSON output")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    try:
        if args.path:
            report = scan_local_path(Path(args.path))
        elif args.github:
            report = audit_github_remote(args.github, max_files=args.max_remote_files)
        else:
            report = audit_hf_remote(args.hf, kind=args.hf_kind)
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    threshold = SEVERITY_ORDER[args.fail_on]
    blocked = any(SEVERITY_ORDER[f["severity"]] >= threshold for f in report["findings"])
    _print_report(report, as_json=args.json, fail_on=args.fail_on, blocked=blocked)
    return 2 if blocked else 0


if __name__ == "__main__":
    raise SystemExit(main())
