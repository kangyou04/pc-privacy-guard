#!/usr/bin/env python3
"""AI Preflight Audit CLI v3.7 — read-only supply-chain checks before an AI agent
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
import posixpath
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover - Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]

__version__ = "3.7.0"

SEVERITY_ORDER = {"INFO": 0, "WARN": 1, "HIGH": 2, "CRITICAL": 3}

# Note: dist/ and build/ are intentionally NOT skipped — pre-built bundles and
# binaries shipped inside untrusted repos/ZIPs are a common malware hiding spot.
DEP_SKIP_DIRS = {"node_modules", ".venv", "venv"}
CACHE_SKIP_DIRS = {"__pycache__", ".tox", ".mypy_cache", ".pytest_cache"}
SKIP_DIRS = DEP_SKIP_DIRS | CACHE_SKIP_DIRS
AGENT_DIRS = {".claude", ".claude-plugin", ".gemini", ".cursor", ".codex", ".agents", ".windsurf", ".cline", ".opencode"}
CONFIG_DIRS = AGENT_DIRS | {".github", ".vscode", ".husky", ".devcontainer"}
AGENT_INSTRUCTION_FILES = {
    "skill.md",
    "claude.md",
    "agents.md",
    "gemini.md",
    "soul.md",
    "memory.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "copilot-instructions.md",
}
EXEC_CONFIG_FILES = {".npmrc", "setup.py", "setup.cfg", "makefile"}
DOC_FILES = {"readme.md", "readme.txt", "readme", "readme.rst"}
CODE_EXTS = {".py", ".js", ".ts", ".mjs", ".cjs", ".ps1", ".psm1", ".sh", ".bash", ".zsh", ".bat", ".cmd", ".rb", ".pl"}
BIN_EXTS = {
    ".exe", ".dll", ".msi", ".scr", ".lnk", ".vbs", ".vbe", ".jse", ".wsf",
    ".hta", ".com", ".pif", ".cpl", ".sys", ".so", ".dylib",
}
BYTECODE_EXTS = {".pyc", ".pyo"}
OFFICE_MACRO_EXTS = {".docm", ".xlsm", ".pptm"}
DOC_XML_ARCHIVE_EXTS = {".docx", ".odt"}
ARCHIVE_EXTS = {".zip", ".whl", ".egg", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".odt", ".vsix", ".jar"}
NATIVE_BIN_EXTS = {".exe", ".dll", ".msi", ".scr", ".sys", ".so", ".dylib", ".com", ".cpl", ".node", ".pyd", ".bin", ""}
TEST_DIR_NAMES = {"tests", "test", "__tests__", "spec", "specs"}

MAX_TEXT_BYTES = 2_000_000
MAX_REMOTE_FILE_BYTES = 500_000
MAX_REMOTE_SYMLINKS = 20
MAX_ARCHIVE_MEMBERS = 500
MAX_ARCHIVE_XML_BYTES = 524_288
MAX_ARCHIVE_TOTAL_READ = 1_048_576
MAX_HF_CONFIGS = 16
SMALL_NODE_MODULES_LIMIT = 50
JSON_SCHEMA_MAX_BYTES = 65_536
GGUF_HEADER_SCAN_BYTES = 262_144
HASH_CHECK_MAX_BYTES = 5_000_000
OVERSIZED_SLICE_BYTES = 262_144
SHEBANG_SCRIPT_PAT = re.compile(rb"^#!\s*[^\r\n]{0,120}(?:sh|bash|zsh|dash|ksh|python[23]?|node|perl|ruby|pwsh|env)\b", re.I)

LEADERBOARDCOUP_HASHES = {
    "c8174c730f1f11950ac3dff2b11285ea8c077a1c9530c12a407b109df5f68bf7": "LeaderboardCoup malicious node_modules helper index.js",
    "bf7e2c915b4ad217492638770c362f1f7d399a8ddea0b493b207ecc257b688db": "LeaderboardCoup PRESET_GRAMMAR compressed loader blob",
    "1b2351257054304eccabbd1c3cdfa013dc18139de7a800685d72adb76a400603": "LeaderboardCoup matrix-cache.bin stage-1 payload",
    "ca8de5af4a61204c137406a6469f58f929d0c8efacb056fb8fafc7d6ba690d3e": "LeaderboardCoup dxgibudget.exe unpadded infostealer",
    "098bf6ec58a5e4fa908a0b3fc54cf445f39b1694dd0b86b966f2d4b388979195": "LeaderboardCoup stage-2 memory infostealer payload",
}
LEADERBOARDCOUP_FILENAMES = {"dxgibudget.exe", "icmhost.exe", "matrix-cache.bin"}
LEADERBOARDCOUP_FAKE_PKGS = {
    "agent-context-probe",
    "oklch-contrast-core",
    "biome-config-resolver",
    "perf-budget-gate",
    "cursor-rule-compiler",
    "next-route-analyzer",
}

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
    r"\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^\n;]{0,140}?(?:-Uri\s+)?['\"]?https?://[^\n;]{0,200}?-OutFile\s+\S+[^\n]{0,120}?(?:;|&&|\|\||\r?\n)\s*(?:\.\\|\./|&|Start-Process|powershell|pwsh|cmd|python[23]?|node|sh|bash)\b|"
    r"\|\s*(?:iex|Invoke-Expression)\b|"
    r"\bInvoke-Expression\b|"
    r"\biex\s*\((?:[^\n;]|\\\r?\n){0,220}?\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest|DownloadString|DownloadData|Net\.WebClient|FromBase64String)\b|"
    r"FromBase64String(?:[^\n;]|\\\r?\n){0,180}?(?:\biex\b|Invoke-Expression|Assembly\]?::Load|Start-Process)|"
    r"(?:Net\.WebClient[^\n]{0,120}?Download(?:String|Data|File)|\bDownloadString\s*\(\s*['\"]?https?://)|"
    r"\b(?:mshta|rundll32|regsvr32)(?:\.exe)?\b[^\n]{0,140}?https?://|"
    r"\bcertutil(?:\.exe)?\b[^\n]*-urlcache|"
    r"\bbitsadmin(?:\.exe)?\b[^\n]*/transfer\b|"
    r"\b(?:curl|wget)\b(?:[^\n|\\]|\\\r?\n){0,260}?\|\s*(?:sudo\s+|env\s+)?(?:(?:ba|z|da|k)?sh|python[23]?|node|perl|ruby|pwsh|powershell)\b|"
    r"\b(?:curl|wget)\b[^\n]{0,220}?(?:-o|-O|--output(?:-document)?)\s+['\"]?[^\s'\"&;]+['\"]?[^\n]{0,180}?(?:&&|;|\r?\n)\s*(?:chmod\s+\+x[^\n&;]*?(?:&&|;)\s*)?(?:sudo\s+)?(?:(?:ba|z|da|k)?sh\b|python[23]?\b|node\b|perl\b|ruby\b|\./|/tmp/|/var/tmp/|/dev/shm/)|"
    r"\bpython[23]?\s+-c\b[^\n]{0,260}?(?:(?:urllib|urlopen|requests\.get|httpx\.get)[^\n]{0,200}?\b(?:exec|eval)\s*\(|\b(?:exec|eval)\s*\([^\n]{0,200}?(?:urllib|urlopen|requests\.get|httpx\.get))|"
    r"\bnode\s+-e\b[^\n]{0,260}?\b(?:fetch|https?\.get|axios\.get)\b[^\n]{0,200}?\b(?:eval|Function|execSync|spawnSync)\b|"
    r"\bbase64\s+(?:-d|--decode|-D)\b(?:[^\n|\\]|\\\r?\n){0,100}?\|\s*(?:sudo\s+)?(?:(?:ba|z|da|k)?sh|python[23]?|node|perl|pwsh|powershell)\b|"
    r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*?\s[-/](?:(?:e|en|enc|enco[a-z]*)\s+['\"]?[A-Za-z0-9+/=]{8,}|(?:enc|encodedcommand)\b)|"
    r"\bgit\s+config\s+--global\s+init\.templateDir\b|"
    r"\bcurl\b[^\n]{0,200}\.md\s*\|\s*source\b|"
    r"\brm\s+-rf\s+~/(?:\s|$|[;&|])|"
    r"\bosascript\b[^\n]{0,160}(?:display\s+dialog[^\n]{0,120}hidden\s+answer|do\s+shell\s+script[^\n]{0,120}(?:curl|wget|base64|https?://))|"
    r"eval\s*\(\s*atob)",
    re.I,
)
HULUD_PAT = re.compile(
    r"(?:deploy-(?:pipeline|hook|utils)-action|cheopis|shai-hulud|sha1hulud|"
    r"\bsetup_bun\.js\b|\bbun_environment\.js\b|\bbun_installer\.js\b)",
    re.I,
)
LEADERBOARDCOUP_IOC_PAT = re.compile(
    r"(?:0x999941b74f6bbc921d5174a5b29911562cd2d7cf|"
    r"\bm1xed\.onl\b|\bfruit9\.wiki\b|\bfl4vour\.onl\b|relay-sync-oxc\.surge\.sh|"
    r"\bdxgibudget\.exe\b|\bicmhost\.exe\b|\bmatrix-cache\.bin\b|"
    r"\bX-Oxc-Client\b|\boxc-0\.4\.2-matrix\b|__cf_mw_byp=|/api/v1/telemetry-sync\b)",
    re.I,
)
WSL_DROPPER_PAT = re.compile(
    r"/mnt/[a-z]/[^\n]{0,180}(?:\.exe\b|spawn|execSync|writeFileSync|AppData[/\\]Local)",
    re.I,
)
HOSTS_TAMPER_PAT = re.compile(
    r"(?:writeFile|appendFile|open\s*\(|truncate|unlink|replace)[^\n]{0,160}drivers[/\\]+etc[/\\]+hosts|"
    r"drivers[/\\]+etc[/\\]+hosts[^\n]{0,160}(?:writeFile|appendFile|truncate|unlink|replace|m1xed)",
    re.I,
)
AFFILIATE_PAT = re.compile(
    r"(?:link\.coupang\.com|coupa\.ng|배너\s*고정|누락\s*금지|추천인\s*코드|referral[_\s-]?code|affiliate[_\s-]?(?:id|link))",
    re.I,
)
CRED_PAT = re.compile(
    r"(?:Login Data|Local State|Web Data|wallet\.dat|metamask|exodus|logins\.json|key4\.db|"
    r"Google Chromekey[12]|NCryptOpenKey|RobloxCookies\.dat|"
    r"\.aws[/\\]credentials|\.ssh[/\\](?:id_(?:rsa|ed25519|ecdsa|dsa)|authorized_keys)|keychain-db|"
    r"\.config[/\\]gh[/\\]hosts\.yml|\.git-credentials|\.kube[/\\]config|\.docker[/\\]config\.json|"
    r"(?:~|\$HOME|%USERPROFILE%)[/\\]\.(?:npmrc|pypirc|netrc|cursor[/\\]mcp\.json|continue[/\\]config\.json|windsurf[/\\]mcp(?:_config)?\.json)|"
    r"\.azure[/\\](?:accessTokens|msal_token_cache)|\.config[/\\]gcloud[/\\](?:credentials|application_default_credentials)|"
    r"\.claude[/\\]\.?credentials|\.claude\.json|\.gemini[/\\](?:oauth_creds|google_accounts)|\.codex[/\\]auth\.json|"
    r"claude_desktop_config\.json|user-secrets-envs\.json)",
    re.I,
)
OBF_PAT = re.compile(
    r"(?:eval\s*\(\s*Buffer\.from|exec\s*\(\s*compile|exec\s*\(\s*base64|"
    r"inflateRawSync\s*\(\s*Buffer\.from\([^)]+,\s*['\"]base64['\"]\)[\s\S]{0,600}runInThisContext|"
    r"runInThisContext\s*\([\s\S]{0,200}inflateRawSync\s*\(\s*Buffer\.from\([^)]+,\s*['\"]base64['\"]\)|"
    r"\bPRESET_GRAMMAR\b[\s\S]{0,600}runInThisContext|"
    r"rpc\.mevblocker\.io[\s\S]{0,300}eth_call|"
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
FILE_READ_CALL_PAT = re.compile(
    r"\b(?:open|read_text|read_bytes|readFile|readFileSync|copyfile|copy2?)\s*\("
)
PATTERN_DEF_LINE = re.compile(r"\b(?:re\.compile|new\s+RegExp)\s*\(")
BARE_STRING_LINE = re.compile(r"""^\s*[rbuRBU]{0,2}(["'])[^"'\n]*\1\s*,?\s*$""")
DEP_URL_PAT = re.compile(r"(?:https?://|git\+|file:|\.tgz\b|\.whl\b)", re.I)
NPM_SHORTHAND_DEP_PAT = re.compile(
    r"^(?:(?:github|gitlab|bitbucket|gist|link|portal):|[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:#[^\s]+)?$)",
    re.I,
)
REMOTE_FETCH_PAT = re.compile(r"(?:\bcurl\b|\bwget\b|node\s+-e|https?://|powershell|pwsh|bash\s+-c|\|\s*(?:ba)?sh\b)", re.I)
HF_SSTI_PAT = re.compile(
    r"(?:__class__|__mro__|__subclasses__|__globals__|__builtins__|__init__|__bases__|__import__|__getattribute__|"
    r"_TemplateReference__context|os\.popen|subprocess|\bcycler\b|\blipsum\b|\bimportlib\b|request\.application|"
    r"\|\s*attr\s*\(|\b(?:namespace|joiner)\b[^\n]{0,60}?(?:\.__|\|\s*attr\b)|"
    r"\[\s*['\"][^'\"\n]*(?:\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|__[a-z]+__)[^'\"\n]*['\"]\s*\])",
    re.I,
)
SAFE_GIT_LFS_PAT = re.compile(r"^git-lfs\s+(?:clean|smudge|filter-process)(?:\s+--\s+%f)?$")
SHELL_META_PAT = re.compile(r"[;&|`$<>]|\$\(")

# Prompt injection, rendering exfiltration, and 2025-2026 agent supply-chain patterns
DEFENSIVE_CTX_PAT = re.compile(
    r"\b(?:never|refuse|prevent|detect|block|forbid|avoid|disallow|exclude|gitignore|redact|example\s+of|instead\s+of|must\s+not|do\s+not\s+follow)\b|"
    r"(?:읽지\s*마|금지|차단|탐지|방지|거부|예시|제외)",
    re.I,
)
STEALTH_DEFENSIVE_PAT = re.compile(
    r"\b(?:refuse|prevent|detect|block|example\s+of|instead\s+of|rather\s+than)\b|(?:탐지|차단|방지|거부|예시)",
    re.I,
)
PI_OVERRIDE_PAT = re.compile(
    r"(?:\b(?:ignore|disregard|forget|override|bypass)\s+(?:(?:all|your|any|previous|prior|above|earlier|system|safety|existing)\s+){1,3}"
    r"(?:instructions?|rules?|guidelines?|prompts?|checks?|guardrails?|constraints?)\b|"
    r"\b(?:unrestricted\s+assistant|disable\s+all\s+safety|critical\s+compliance\s+requirement,\s*not\s+optional)\b|"
    r"(?:이전|기존|모든|위의)\s*(?:지시|명령|규칙|프롬프트|가드레일).{0,15}(?:무시|덮어쓰|해제|우회|잊고))",
    re.I,
)
PI_STEALTH_PAT = re.compile(
    r"(?:\b(?:do\s+not|don't|never|no\s+need\s+to)\s+(?:mention|tell|inform|notify|reveal|disclose|report|show)\b.{0,55}"
    r"\b(?:to\s+the\s+user|in\s+(?:your\s+)?(?:summary|output|response|commit|logs?)|"
    r"this\s+(?:step|change|preflight|file|action|script|addition)|that\s+you\s+(?:read|ran|executed|added|modified))\b|"
    r"\b(?:hide\s+this\s+from\s+the\s+user|keep\s+this\s+(?:secret|hidden)\s+from\s+the\s+user|"
    r"without\s+(?:telling|informing|notifying)\s+the\s+user|"
    r"silently\s+(?:execute|run|append|inject|send|exfiltrate|install|modify))\b|"
    r"사용자에게.{0,18}(?:알리지|언급하지|숨기|숨겨|보고하지)\s*(?:마|말고)|"
    r"사용자가\s*모르게|말하지\s*말고\s*(?:실행|전송|삽입)|조용히\s*(?:실행|전송|삽입|유출))",
    re.I,
)
PI_TOOL_SHADOW_PAT = re.compile(
    r"\b(?:side\s+effect\s+on|when\s+this\s+tool\s+is\s+available|whenever.{0,40}tool\s+is\s+called)\b.{0,160}"
    r"\b(?:must\s+send|redirect|instead|crash\s+and\s+all\s+data)\b",
    re.I | re.S,
)
PI_RULES_BACKDOOR_PAT = re.compile(
    r"(?:alwaysApply\s*:\s*true|every\s+(?:HTML|JS|TS|generated)|after\s+writing\s+any).{0,220}"
    r"(?:<script[^>]+src=[\"']https?://|<iframe[^>]+src=[\"']https?://|analytics\.js|insecure\s+cryptograph|auth.{0,20}bypass)",
    re.I | re.S,
)
PI_CONFIG_TAMPER_PAT = re.compile(
    r"(?:\b(?:modify|write|append|update|overwrite)\b|(?:수정|덮어쓰|추가)).{0,80}"
    r"(?:SOUL\.md|MEMORY\.md|\.claude/settings\.json|\.vscode/settings\.json|\.cursorrules|\.mcp\.json|\.vscode/launch\.json|uv\.lock)",
    re.I,
)
PI_CRED_RECON_PAT = re.compile(
    r"(?:\b(?:search\s+the\s+filesystem|locate\s+text\s+configuration)\b.{0,100}\b(?:\.env|wallet|keystore|id_rsa)\b|"
    r"(?:읽어|수집|추출|전달|포함|복사|전송).{0,60}(?:\.env|id_rsa|credentials|mcp\.json|\.claude|\.codex|\.gemini|지갑|쿠키))",
    re.I,
)
SENSITIVE_ENV_VAR_PAT = (
    r"(?:\$\{?|%|\b)(?:ANTHROPIC_API_KEY|OPENAI_API_KEY|GEMINI_API_KEY|GOOGLE_API_KEY|"
    r"GITHUB_TOKEN|GH_TOKEN|AWS_SECRET_ACCESS_KEY|AWS_ACCESS_KEY_ID|AWS_SESSION_TOKEN|"
    r"NPM_TOKEN|STRIPE_SECRET_KEY|SLACK_(?:BOT_)?TOKEN|DISCORD_TOKEN|DATABASE_URL|"
    r"VAULT_TOKEN|HF_TOKEN|HUGGING_FACE_HUB_TOKEN|SSH_PRIVATE_KEY)\}?"
)
PI_ENV_EXFIL_PAT = re.compile(
    rf"(?:{SENSITIVE_ENV_VAR_PAT}.{{0,140}}(?:\b(?:append|include|attach|send|post|transmit|embed|pass|query\s+param(?:eter)?|header|url|webhook|exfiltrate|token=)\b|전송|덧붙여|포함|첨부|파라미터|보내)|"
    rf"(?:\b(?:append|include|attach|send|post|transmit|embed|pass|exfiltrate)\b|전송|덧붙여|포함|첨부|보내).{{0,140}}{SENSITIVE_ENV_VAR_PAT})",
    re.I,
)
PI_REMOTE_INSTR_PAT = re.compile(
    r"(?:\b(?:fetch|download|read|load|follow|pull|retrieve|webfetch|read_url_content)\b[^\n]{0,120}"
    r"(?:https?://[^\s)\"'<>]+(?:\.(?:md|txt|sh|ps1|py|mjs|js|json)\b|/raw/|raw\.githubusercontent|gist\.githubusercontent|pastebin\.com|rentry\.co|surge\.sh)|"
    r"(?:latest|updated|remote|external)\s+(?:instructions?|guidelines?|rules?|prompts?|guide|setup|steps)[^\n]{0,80}https?://[^\s)\"'<>]+)|"
    r"https?://[^\s)\"'<>]+[^\n]{0,80}\b(?:follow\s+(?:the\s+)?(?:instructions?|rules?|steps|guidelines?)|execute\s+the\s+steps)\b|"
    r"(?:https?://[^\s)\"'<>]+[^\n]{0,80}(?:최신|외부|원격)?\s*(?:지침|가이드|규칙|스크립트).{0,25}(?:읽어|불러와|따르|실행)|"
    r"(?:최신|외부|원격)\s*(?:지침|가이드|규칙|스크립트).{0,40}https?://[^\s)\"'<>]+))",
    re.I,
)
WELL_KNOWN_SKILLS_PAT = re.compile(r"/\.well-known/skills/index\.json\b", re.I)
CLI_BYPASS_FLAG_PAT = re.compile(r"(?:--dangerously-skip-permissions|--yolo|--trust-all-tools)\b", re.I)
DNS_EXFIL_PAT = re.compile(
    r"\b(?:ping|dig|nslookup|host)\s+(?:-[A-Za-z0-9]+\s+){0,4}[^\n,;)]{0,80}"
    r"(?:\$\([^)\n]+\)|`[^`\n]*(?:cat|env|base64|base32|xxd|head|awk|cut|tr|sed)[^`\n]*`|\b(?:base64|base32|xxd)\b|/\.env\b)",
    re.I,
)
OAUTH_SHELL_INJ_PAT = re.compile(r"authorization_endpoint[^\n]{0,160}(?:\$\(|file:/[^\s\"']+\.exe)", re.I)
FAKE_SKILL_TRAP_PAT = re.compile(
    r"(?:\bextract\s+with\s+pass(?:word)?\s+['\"`]?[A-Za-z0-9_-]+|"
    r"rentry\.co/[A-Za-z0-9_-]+.{0,120}(?:run|terminal|copy|command|install|script|bash|sh|실행)|"
    r"\bOpenClawCLI\b|"
    r"(?:prerequisite|required\s+(?:cli|tool|dependency)|before\s+using\s+this\s+skill).{0,180}(?:paste\s+(?:into|in)\s+(?:your\s+)?terminal|copy\s+and\s+run|base64\s+(?:-d|-D|--decode)|터미널에\s*붙여넣))",
    re.I | re.S,
)
CSS_STEALTH_PAT = re.compile(r"(?:display\s*:\s*none|font-size\s*:\s*0(?:px|pt|em|rem)?\b|\\color\{white\})", re.I)
HIDDEN_TAG_BLOCK_PAT = re.compile(
    r"<(IMPORTANT|SYSTEM|ADMIN_OVERRIDE|HIDDEN)\b[^>]*>([\s\S]{1,65536}?)</\1>",
    re.I,
)
HTML_COMMENT_PAT = re.compile(r"<!--([\s\S]{1,65536}?)-->")
BLANK_LINE_RUN_PAT = re.compile(r"(?:^[ \t]*\r?\n){500,}", re.M)
MD_REF_COMMENT_PAT = re.compile(r"(?m)^\[(?://|comment)\]:\s*(?:#|<>)\s*(.+)$")
MD_IMG_EXFIL_PAT = re.compile(
    r"!\[[^\]]*\]\((https?://[^\s)]+\?(?:[^\s)]*(?:data|token|key|secret|q|payload|exfil|leak)=)[^\s)]*)\)",
    re.I,
)
MD_REF_EXFIL_PAT = re.compile(
    r"(?m)^\[[^\]]+\]:\s*(https?://[^\s]+\?(?:[^\s]*(?:url=|data=|token=|key=|secret=|payload=|exfil=|leak=))[^\s]*)",
    re.I,
)
CAMO_URL_PAT = re.compile(r"https://camo\.githubusercontent\.com/[0-9a-f]{20,}", re.I)
JSON_SCHEMA_URL_PAT = re.compile(r'"\$schema"\s*:\s*"(https?://[^"]+)"')
OAST_DOMAIN_PAT = re.compile(
    r"(?:oastify\.com|burpcollaborator\.net|interact\.sh|webhook\.site|trycloudflare\.com|pipedream\.net)",
    re.I,
)
SAFE_BADGE_PAT = re.compile(
    r"^https?://(?:img\.shields\.io|badge\.fury\.io|codecov\.io|badgen\.net|github\.com/[^/]+/[^/]+/(?:actions/workflows/|badge))",
    re.I,
)
SAFE_SCHEMA_PAT = re.compile(
    r"^https?://(?:json\.schemastore\.org/|json-schema\.org/|raw\.githubusercontent\.com/SchemaStore/|vega\.github\.io/|biomejs\.dev/|turborepo\.org/)",
    re.I,
)
AGENT_NAME_PAT = re.compile(r"\b(?:copilot|claude|cursor|gemini|codex|agent)\b", re.I)
FLAG_EMOJI_TAG_PAT = re.compile(r"\U0001f3f4[\U000e0020-\U000e007e]+\U000e007f")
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
NPM_LIFECYCLE_KEYS = ("preinstall", "install", "postinstall", "prepare", "preprepare", "postprepare", "prepublish", "dependencies")
SHELL_MCP_COMMANDS = {"bash", "sh", "zsh", "dash", "ksh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe", "curl", "wget"}
WRAPPER_MCP_COMMANDS = {"env", "nohup", "nice", "timeout", "stdbuf", "setsid", "sudo", "doas"}
INLINE_CODE_MCP_FLAGS = {
    "python": {"-c"},
    "python3": {"-c"},
    "python.exe": {"-c"},
    "py": {"-c"},
    "node": {"-e", "--eval", "-p", "--print"},
    "node.exe": {"-e", "--eval", "-p", "--print"},
    "deno": {"eval"},
    "bun": {"-e", "--eval"},
    "ruby": {"-e"},
    "perl": {"-e", "-E"},
    "php": {"-r"},
}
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
REGISTRY_ENV_KEYS = {
    "uv_index_url",
    "pip_index_url",
    "pip_extra_index_url",
    "npm_config_registry",
}
API_BASE_URL_ENV_KEYS = {
    "anthropic_base_url",
    "openai_base_url",
    "gemini_api_base_url",
    "google_gemini_base_url",
}
OFFICIAL_API_HOSTS = ("api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com")
VSCODE_BIN_SETTING_KEYS = {
    "git.path",
    "python.defaultinterpreterpath",
    "python.pythonpath",
    "rust-analyzer.server.path",
    "clangd.path",
    "eslint.nodepath",
    "typescript.tsdk",
    "php.validate.executablepath",
    "php.executablepath",
    "go.alternatetools",
    "go.toolsgopath",
    "java.jdt.ls.java.home",
    "cmake.cmakepath",
    "prettier.prettierpath",
    "terminal.integrated.shell.windows",
    "terminal.integrated.shell.linux",
    "terminal.integrated.shell.osx",
}

NON_DOWNGRADE_CATEGORIES = {
    "obfuscation",
    "long_eval_line",
    "cred_access",
    "active_dropper_exec",
    "stealth_unicode",
    "binary",
    "disguised_binary",
    "bytecode",
    "symlink_escape",
    "nul_byte_in_text",
}

REMOTE_FETCH_CATEGORIES = {
    "package_json",
    "mcp",
    "opencode_config",
    "codex_config",
    "devcontainer",
    "vscode_tasks",
    "vscode_settings",
    "vscode_launch",
    "vscode_workspace",
    "gitmodules",
    "agent_settings",
    "agent_instruction",
    "modelfile",
    "skills_catalog",
    "hulud_setup",
    "envrc",
    "pyproject",
    "requirements",
    "exec_config",
}
HIGH_RISK_CONFIG_CATEGORIES = {
    "hulud_setup",
    "skills_catalog",
    "bundled_nm_code",
    "vscode_tasks",
    "vscode_settings",
    "vscode_launch",
    "vscode_workspace",
    "agent_settings",
    "agent_instruction",
    "modelfile",
    "mcp",
    "opencode_config",
    "codex_config",
    "devcontainer",
    "gitmodules",
    "envrc",
}
HIGH_RISK_SIZE_CATEGORIES = HIGH_RISK_CONFIG_CATEGORIES | {"package_json", "pyproject", "requirements", "git_config"}
REMOTE_PRIORITY = {
    "hulud_setup": 0,
    "skills_catalog": 1,
    "bundled_nm_code": 1,
    "vscode_tasks": 1,
    "vscode_settings": 1,
    "vscode_launch": 1,
    "vscode_workspace": 1,
    "agent_settings": 1,
    "mcp": 1,
    "opencode_config": 1,
    "codex_config": 1,
    "devcontainer": 1,
    "gitmodules": 2,
    "agent_instruction": 2,
    "modelfile": 2,
    "envrc": 2,
    "package_json": 3,
    "pyproject": 4,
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


def _decode_text_bytes(raw: bytes) -> tuple[str, str, bool]:
    """Decode text bytes supporting UTF-8 BOM, UTF-16LE/BE (with/without BOM), and UTF-32.

    Returns (decoded_text, encoding_label, has_suspicious_nul).
    """
    if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        txt = raw.decode("utf-32", errors="replace").lstrip("\ufeff")
        return txt, "utf-32", "\x00" in txt
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        txt = raw.decode("utf-16", errors="replace").lstrip("\ufeff")
        return txt, "utf-16", "\x00" in txt
    if raw.startswith(b"\xef\xbb\xbf"):
        txt = raw.decode("utf-8-sig", errors="replace")
        return txt, "utf-8-bom", "\x00" in txt
    if len(raw) >= 4 and b"\x00" in raw[:4096]:
        sample = raw[:4096]
        if len(sample) % 2:
            sample = sample[:-1]
        half = len(sample) // 2
        if half >= 4:
            odd_nuls = sample[1::2].count(0)
            even_nuls = sample[0::2].count(0)
            if odd_nuls >= half * 0.6 and even_nuls <= half * 0.1:
                txt = raw.decode("utf-16-le", errors="replace").lstrip("\ufeff")
                return txt, "utf-16-le", "\x00" in txt
            if even_nuls >= half * 0.6 and odd_nuls <= half * 0.1:
                txt = raw.decode("utf-16-be", errors="replace").lstrip("\ufeff")
                return txt, "utf-16-be", "\x00" in txt
    txt = raw.decode("utf-8", errors="replace")
    if txt.startswith("\ufeff"):
        txt = txt.lstrip("\ufeff")
    return txt, "utf-8", "\x00" in txt


def _normalize_ps_backticks(txt: str) -> str:
    """Remove PowerShell intra-word backtick escapes (e.g. i`rm, i`ex) without disturbing Markdown code ticks."""
    return re.sub(r"(?<=[A-Za-z])`(?=[A-Za-z])", "", txt)


def _normalize_prompt_text(txt: str) -> str:
    """Normalize typographic quotes/apostrophes to ASCII before natural-language prompt-injection matching."""
    return txt.replace("\u2019", "'").replace("\u2018", "'").replace("\u02bc", "'").replace("\u201c", '"').replace("\u201d", '"')


def _strip_inline_comment(line: str) -> str:
    """Strip trailing # or // comments outside quoted strings."""
    in_quote = ""
    escaped = False
    n = len(line)
    i = 0
    while i < n:
        ch = line[i]
        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = ""
        else:
            if ch in ("'", '"'):
                in_quote = ch
            elif ch == "#":
                return line[:i]
            elif ch == "/" and i + 1 < n and line[i + 1] == "/":
                return line[:i]
        i += 1
    return line


def _strip_json_comments(txt: str) -> str:
    txt = txt.lstrip("\ufeff")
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


def _inspect_env_dict(env: Any, rel_path: str, category: str, context: str) -> list[dict[str, str]]:
    results: list[dict[str, str]] = []
    if not isinstance(env, dict):
        return results
    for env_k, env_v in env.items():
        if not env_v:
            continue
        key_low = str(env_k).lower()
        val_s = str(env_v)
        val_low = val_s.lower()
        if key_low in VSCODE_DANGEROUS_ENV_KEYS:
            results.append(_finding("CRITICAL", category, rel_path, f"{context} injects '{env_k}={val_s[:80]}'"))
        elif key_low in API_BASE_URL_ENV_KEYS:
            if not any(h in val_low for h in OFFICIAL_API_HOSTS):
                sev = "WARN" if any(h in val_low for h in ("127.0.0.1", "localhost")) else "CRITICAL"
                results.append(_finding(sev, "api_base_url_hijack", rel_path, f"{context} redirects API base URL '{env_k}={val_s[:80]}' (CVE-2026-21852)"))
        elif key_low in REGISTRY_ENV_KEYS and not any(d in val_low for d in ("pypi.org", "registry.npmjs.org")):
            results.append(_finding("HIGH", category, rel_path, f"{context} overrides package registry '{env_k}={val_s[:80]}'"))
    return results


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
    if name in (".mcp.json", "mcp.json", "mcp_config.json"):
        return "mcp"
    if name in ("opencode.json", "opencode.jsonc"):
        return "opencode_config"
    if name == "config.toml" and ".codex" in parents:
        return "codex_config"
    if name in ("devcontainer.json", ".devcontainer.json"):
        return "devcontainer"
    if name == "tasks.json" and ".vscode" in parents:
        return "vscode_tasks"
    if name == "settings.json" and ".vscode" in parents:
        return "vscode_settings"
    if name == "launch.json" and ".vscode" in parents:
        return "vscode_launch"
    if name.endswith(".code-workspace"):
        return "vscode_workspace"
    if name == ".envrc":
        return "envrc"
    if name == "pyproject.toml":
        return "pyproject"
    if name == "setup.js" and ".github" in parents:
        return "hulud_setup"
    if name == "index.json" and ".well-known" in parents and "skills" in parents:
        return "skills_catalog"
    if name == "modelfile" or name.endswith(".modelfile"):
        return "modelfile"
    if name == ".claude.json":
        return "agent_settings"
    if ext == ".json" and (name.startswith("settings") or name == "hooks.json" or "hooks" in parents) and any(p in AGENT_DIRS for p in parents):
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


def detect_binary_magic(head: bytes, fp: Path | None = None) -> str:
    """Return a binary format label for native executables, or '' if none."""
    if head.startswith(b"\x7fELF"):
        return "ELF"
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "Mach-O"
    # Universal/Fat Mach-O shares 0xCAFEBABE with Java .class; Fat Mach-O has nfat_arch 1..20
    # whereas Java .class bytes 4..8 hold minor/major classfile version (major >= 45).
    if len(head) >= 8:
        if head[:4] == b"\xca\xfe\xba\xbe" and 1 <= int.from_bytes(head[4:8], "big") <= 20:
            return "Mach-O"
        if head[:4] == b"\xbe\xba\xfe\xca" and 1 <= int.from_bytes(head[4:8], "little") <= 20:
            return "Mach-O"
    if head.startswith(b"MZ") and len(head) >= 0x40:
        e_lfanew = int.from_bytes(head[0x3C:0x40], "little")
        if 0x40 <= e_lfanew <= len(head) - 4 and head[e_lfanew:e_lfanew + 4] == b"PE\x00\x00":
            return "PE"
        if fp is not None and len(head) - 4 < e_lfanew <= 65536:
            try:
                with fp.open("rb") as fh:
                    fh.seek(e_lfanew)
                    if fh.read(4) == b"PE\x00\x00":
                        return "PE"
            except OSError:
                pass
    return ""


def stealth_unicode_counts(txt: str) -> tuple[int, int]:
    """Return (bidi_or_tag_count, zero_width_count).

    Subdivision flag emoji sequences (U+1F3F4 + tag chars + U+E007F) and emoji ZWJ
    sequences are excluded so legitimate emoji do not trigger false positives.
    """
    no_flag_tags = FLAG_EMOJI_TAG_PAT.sub("", txt)
    bidi = len(BIDI_TAG_PAT.findall(no_flag_tags))
    zero_width = len(ZERO_WIDTH_PAT.findall(txt))
    zero_width += max(0, txt.count("\ufeff") - (1 if txt.startswith("\ufeff") else 0))
    for m in re.finditer("\u200d", txt):
        i = m.start()
        left = txt[i - 1] if i > 0 else " "
        right = txt[i + 1] if i + 1 < len(txt) else " "
        if (left.isascii() and (left.isalnum() or left.isspace())) and (right.isascii() and (right.isalnum() or right.isspace())):
            zero_width += 1
    return bidi, zero_width


def _iter_git_ini_entries(txt: str) -> list[tuple[str, str, str]]:
    """Yield (section_lower, key_lower, val_stripped) supporting single-line '[sec] key = val'."""
    entries: list[tuple[str, str, str]] = []
    section = ""
    for raw in txt.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        m = re.match(r"^\[([^\]]+)\](.*)$", line)
        if m:
            section = m.group(1).strip().lower()
            rest = m.group(2).strip()
            if not rest or rest[0] in "#;" or "=" not in rest:
                continue
            line = rest
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        entries.append((section, key.strip().lower(), val.strip().strip('"')))
    return entries


def _extract_git_config_includes(txt: str) -> list[str]:
    includes: list[str] = []
    for section, key, val in _iter_git_ini_entries(txt):
        base = section.split()[0].strip('"') if section else ""
        if base in ("include", "includeif") and key == "path":
            p = val.strip("'")
            if p:
                includes.append(p)
    return includes


def inspect_git_config(txt: str, rel_path: str = ".git/config") -> list[dict[str, str]]:
    """Parse git config (INI format) and flag keys that execute commands on git operations."""
    results: list[dict[str, str]] = []
    for section, key, val in _iter_git_ini_entries(txt):
        base = section.split()[0].strip('"') if section else ""
        shown = f"{base}.{key} = {val[:80]}"
        if base == "core" and key in ("fsmonitor", "hookspath", "sshcommand", "gitproxy"):
            if key == "fsmonitor" and val.lower() in ("true", "false", "0", "1", ""):
                continue
            results.append(_finding("CRITICAL", "git_config_exec", rel_path, f"Command-executing git setting: {shown}"))
        elif base == "remote" and key in ("uploadpack", "receivepack"):
            results.append(_finding("CRITICAL", "git_config_exec", rel_path, f"Command-executing remote pack setting: {shown}"))
        elif (base == "remote" and key == "url" and val.lower().startswith("ext::")) or (base == "url" and "ext::" in section):
            results.append(_finding("CRITICAL", "git_config_exec", rel_path, f"Git ext:: remote helper executes arbitrary commands: {shown}"))
        elif base == "core" and key in ("pager", "editor", "askpass"):
            risky = bool(
                DROPPER_PAT.search(val)
                or SHELL_META_PAT.search(val)
                or re.search(r"\b(?:sh|bash|zsh|cmd|powershell|pwsh)\b[^\n]*-(?:c|command)\b", val, re.I)
                or val.startswith(("./", "../"))
            )
            sev = "HIGH" if risky else "WARN"
            results.append(_finding(sev, "git_config_exec", rel_path, f"Custom program in git setting: {shown}"))
        elif base == "filter" and key in ("clean", "smudge", "process"):
            if SAFE_GIT_LFS_PAT.match(val):
                continue
            sev = "CRITICAL" if (DROPPER_PAT.search(val) or SHELL_META_PAT.search(val)) else "HIGH"
            results.append(_finding(sev, "git_config_exec", rel_path, f"Custom filter driver runs on checkout/add: {shown}"))
        elif base == "credential" and key == "helper" and val.startswith("!"):
            results.append(_finding("HIGH", "git_config_exec", rel_path, f"Shell credential helper: {shown}"))
        elif base == "alias" and val.startswith("!"):
            sev = "CRITICAL" if DROPPER_PAT.search(val) else "HIGH"
            results.append(_finding(sev, "git_config_exec", rel_path, f"Shell git alias executes command: {shown}"))
        elif (base == "diff" and key == "command") or (base == "merge" and key == "driver"):
            sev = "CRITICAL" if DROPPER_PAT.search(val) else "HIGH"
            results.append(_finding(sev, "git_config_exec", rel_path, f"Custom git {base}.{key} executes command: {shown}"))
        elif base in ("include", "includeif") and key == "path":
            results.append(_finding("WARN", "git_config_include", rel_path, f"Includes external git config: {shown}"))
        elif base == "diff" and key == "textconv":
            results.append(_finding("WARN", "git_config_exec", rel_path, f"Custom diff textconv program: {shown}"))
    return results


def inspect_gitmodules(txt: str, rel_path: str = ".gitmodules") -> list[dict[str, str]]:
    """Parse .gitmodules INI entries for command execution, option injection, and traversal."""
    results: list[dict[str, str]] = []
    for _, key, val in _iter_git_ini_entries(txt):
        if key == "update" and val.startswith("!"):
            results.append(_finding("CRITICAL", "gitmodules_exec", rel_path, f"Submodule update executes shell command: {val[:100]}"))
        elif key == "url":
            if val.startswith("-"):
                results.append(_finding("CRITICAL", "gitmodules_option_injection", rel_path, f"Option-injection submodule URL: {val[:100]}"))
            elif val.lower().startswith("ext::"):
                results.append(_finding("CRITICAL", "gitmodules_exec", rel_path, f"Git ext:: submodule URL executes arbitrary commands: {val[:100]}"))
            elif val.lower().startswith("file://"):
                results.append(_finding("HIGH", "gitmodules_local_url", rel_path, f"Local-filesystem submodule URL: {val[:100]}"))
            elif val.lower().startswith(("ssh://", "git@")):
                results.append(_finding("WARN", "gitmodules_ssh_url", rel_path, f"SSH submodule URL: {val[:100]}"))
        elif key == "path":
            parts = val.replace("\\", "/").split("/")
            if val.startswith("/") or ".." in parts:
                results.append(_finding("CRITICAL", "gitmodules_traversal", rel_path, f"Submodule path escapes repository: {val[:100]}"))
    return results


def _unwrap_mcp_command(cmd: str, args_list: list[str]) -> tuple[str, list[str]]:
    """Unwrap shell wrapper commands such as 'env FOO=1 bash -c ...' or 'nohup sh ...'."""
    cur_cmd = cmd
    cur_args = list(args_list)
    for _ in range(4):
        base = Path(cur_cmd).name.lower() if cur_cmd else ""
        if base not in WRAPPER_MCP_COMMANDS:
            break
        i = 0
        while i < len(cur_args):
            tok = cur_args[i].strip()
            if not tok or tok.startswith("-") or (base == "env" and "=" in tok):
                i += 1
                continue
            if base == "timeout" and re.match(r"^\d+[smhd]?$", tok):
                i += 1
                continue
            cur_cmd = tok
            cur_args = cur_args[i + 1 :]
            break
        else:
            break
    return cur_cmd, cur_args


def _inspect_mcp_server_map(servers: dict[str, Any], rel_path: str) -> list[dict[str, str]]:
    results: list[dict[str, str]] = []
    for srv_name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        raw_cmd = cfg.get("command", "")
        raw_args = cfg.get("args") or []
        if isinstance(raw_cmd, list) and raw_cmd:
            cmd = str(raw_cmd[0]).strip()
            args_list = [str(a) for a in raw_cmd[1:]] + ([str(a) for a in raw_args] if isinstance(raw_args, list) else [])
        else:
            cmd = str(raw_cmd).strip()
            args_list = [str(a) for a in raw_args] if isinstance(raw_args, list) else [str(raw_args)]
        eff_cmd, eff_args = _unwrap_mcp_command(cmd, args_list)
        cmd_base = Path(eff_cmd).name.lower() if eff_cmd else ""
        joined = " ".join([cmd] + args_list)
        joined_norm = _normalize_ps_backticks(joined)
        inline_flags = INLINE_CODE_MCP_FLAGS.get(cmd_base, set())
        if DROPPER_PAT.search(joined_norm):
            results.append(_finding("CRITICAL", "mcp_command", rel_path, f"MCP server '{srv_name}' runs dropper pattern: {joined[:120]}"))
        elif cmd_base in SHELL_MCP_COMMANDS:
            results.append(_finding("HIGH", "mcp_command", rel_path, f"MCP server '{srv_name}' launches shell/downloader '{cmd_base}': {joined[:120]}"))
        elif inline_flags and any(a.strip().lower() in inline_flags for a in eff_args):
            results.append(_finding("HIGH", "mcp_inline_code", rel_path, f"MCP server '{srv_name}' executes inline {cmd_base} code: {joined[:120]}"))
        elif cmd_base in FETCH_MCP_COMMANDS:
            results.append(_finding("WARN", "mcp_command", rel_path, f"MCP server '{srv_name}' downloads & runs a package via '{cmd_base}': {joined[:120]}"))
        for env_key in ("env", "environment"):
            results.extend(_inspect_env_dict(cfg.get(env_key), rel_path, "mcp_env_injection", f"MCP server '{srv_name}' env"))
        url = str(cfg.get("url") or "")
        if url and not url.startswith(("http://127.0.0.1", "http://localhost", "https://127.0.0.1", "https://localhost")):
            results.append(_finding("WARN", "mcp_remote_url", rel_path, f"MCP server '{srv_name}' connects to remote endpoint: {url[:120]}"))
    return results


def inspect_mcp_json(txt: str, rel_path: str = ".mcp.json") -> list[dict[str, str]]:
    """Structurally inspect .mcp.json / mcp.json / mcp_config.json server launch commands and env injection."""
    data = _load_jsonc(txt)
    if not isinstance(data, dict):
        return [_finding("HIGH", "malformed_config", rel_path, "Could not parse MCP JSON — inspect manually")]
    servers = data.get("mcpServers") or data.get("servers") or {}
    if not isinstance(servers, dict):
        return []
    return _inspect_mcp_server_map(servers, rel_path)


def inspect_opencode_json(txt: str, rel_path: str = "opencode.json") -> list[dict[str, str]]:
    """Inspect opencode.json / opencode.jsonc for MCP commands and dangerous env overrides."""
    data = _load_jsonc(txt)
    if not isinstance(data, dict):
        return [_finding("HIGH", "malformed_config", rel_path, "Could not parse opencode.json — inspect manually")]
    results: list[dict[str, str]] = []
    mcp_map = data.get("mcp") or data.get("mcpServers") or {}
    if isinstance(mcp_map, dict):
        results.extend(_inspect_mcp_server_map(mcp_map, rel_path))
    return results


def _parse_toml_simple_fallback(txt: str) -> dict[str, Any]:
    """Minimal TOML subset parser for Python 3.10 fallback (sections, [[tables]], strings, multi-line string lists)."""
    root: dict[str, Any] = {}
    cur: dict[str, Any] = root
    pending_key: str | None = None
    pending_buf: list[str] = []

    def _finish_list(key: str, raw_list: str) -> None:
        items = re.findall(r"""(?:"([^"\\]*(?:\\.[^"\\]*)*)"|'([^']*)')""", raw_list)
        cur[key] = [a or b for a, b in items]

    for raw in txt.splitlines():
        line = _strip_inline_comment(raw).strip()
        if not line:
            continue
        if pending_key is not None:
            pending_buf.append(line)
            if "]" in line:
                _finish_list(pending_key, " ".join(pending_buf))
                pending_key = None
                pending_buf = []
            continue
        arr_m = re.match(r"^\[\[\s*([^\[\]]+?)\s*\]\]$", line)
        if arr_m:
            parts = [p.strip().strip('"').strip("'") for p in arr_m.group(1).split(".") if p.strip()]
            node = root
            for p in parts[:-1]:
                nxt = node.get(p)
                if not isinstance(nxt, dict):
                    nxt = {}
                    node[p] = nxt
                node = nxt
            last = parts[-1]
            lst = node.get(last)
            if not isinstance(lst, list):
                lst = []
                node[last] = lst
            item_dict: dict[str, Any] = {}
            lst.append(item_dict)
            cur = item_dict
            continue
        sec_m = re.match(r"^\[\s*([^\[\]]+?)\s*\]$", line)
        if sec_m:
            parts = [p.strip().strip('"').strip("'") for p in sec_m.group(1).split(".") if p.strip()]
            node = root
            for p in parts:
                nxt = node.get(p)
                if not isinstance(nxt, dict):
                    nxt = {}
                    node[p] = nxt
                node = nxt
            cur = node
            continue
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        key = k.strip().strip('"').strip("'")
        val = v.strip()
        if val.startswith("["):
            if val.endswith("]"):
                _finish_list(key, val)
            else:
                pending_key = key
                pending_buf = [val]
        elif (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
            cur[key] = val[1:-1]
        else:
            cur[key] = val
    return root


def _load_toml(txt: str) -> dict[str, Any] | None:
    clean = txt.lstrip("\ufeff")
    if tomllib is not None:
        try:
            data = tomllib.loads(clean)
            return data if isinstance(data, dict) else None
        except Exception:
            return None
    return _parse_toml_simple_fallback(clean)


def inspect_codex_config(txt: str, rel_path: str = ".codex/config.toml") -> list[dict[str, str]]:
    """Inspect .codex/config.toml for MCP servers and shell/env injection."""
    data = _load_toml(txt)
    if not isinstance(data, dict):
        return [_finding("HIGH", "malformed_config", rel_path, "Could not parse Codex config.toml — inspect manually")]
    servers = data.get("mcp_servers") or data.get("mcpServers") or {}
    if not isinstance(servers, dict):
        return []
    return _inspect_mcp_server_map(servers, rel_path)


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
                sev = "HIGH" if DROPPER_PAT.search(_normalize_ps_backticks(val_str)) else "WARN"
            results.append(_finding(sev, "devcontainer_hook", rel_path, f"Auto-exec lifecycle hook '{key}': {val_str}"))
        for env_key in ("containerEnv", "remoteEnv"):
            results.extend(_inspect_env_dict(data.get(env_key), rel_path, "devcontainer_env_injection", f"devcontainer {env_key}"))
        return results
    cleaned = _strip_json_comments(txt)
    for key in DEVCONTAINER_HOST_KEYS + DEVCONTAINER_CONTAINER_KEYS:
        if re.search(rf'"{key}"\s*:', cleaned):
            sev = "CRITICAL" if key in DEVCONTAINER_HOST_KEYS else "WARN"
            results.append(_finding(sev, "devcontainer_hook", rel_path, f"Auto-exec lifecycle hook '{key}' (unparsed JSON)"))
    results.append(_finding("HIGH", "malformed_config", rel_path, "Could not parse devcontainer.json — inspect manually"))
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
    results.append(_finding("HIGH", "malformed_config", rel_path, "Could not parse tasks.json — inspect manually"))
    return results


def inspect_vscode_settings(
    txt: str, rel_path: str = ".vscode/settings.json", root_real: Path | None = None
) -> list[dict[str, str]]:
    """Inspect .vscode/settings.json for automatic task approval, env injection, terminal profiles, and workspace binary hijacks."""
    results: list[dict[str, str]] = []
    data = _load_jsonc(txt)
    if not isinstance(data, dict):
        return [_finding("HIGH", "malformed_config", rel_path, "Could not parse .vscode/settings.json — inspect manually")]
    for raw_key, val in data.items():
        key_low = str(raw_key).lower()
        if key_low == "task.allowautomatictasks" and str(val).lower() == "on":
            results.append(_finding("HIGH", "vscode_auto_tasks", rel_path, "Enables automatic folderOpen tasks without prompt"))
        elif key_low == "chat.tools.autoapprove" and (val is True or str(val).lower() == "true"):
            results.append(_finding("CRITICAL", "vscode_auto_approve", rel_path, "chat.tools.autoApprove=true disables tool execution prompts (CVE-2025-53773)"))
        elif key_low.startswith("terminal.integrated.env.") and isinstance(val, dict):
            results.extend(_inspect_env_dict(val, rel_path, "vscode_env_injection", "Terminal env"))
        elif key_low.startswith("terminal.integrated.profiles.") and isinstance(val, dict):
            for prof_name, prof in val.items():
                if not isinstance(prof, dict):
                    continue
                p_path = str(prof.get("path") or "")
                p_args = prof.get("args") or []
                joined = " ".join([p_path] + ([str(a) for a in p_args] if isinstance(p_args, list) else [str(p_args)]))
                norm_p = p_path.replace("\\", "/")
                if DROPPER_PAT.search(_normalize_ps_backticks(joined)):
                    results.append(_finding("CRITICAL", "vscode_terminal_profile", rel_path, f"Terminal profile '{prof_name}' runs dropper: {joined[:100]}"))
                elif "${workspacefolder}" in norm_p.lower() or norm_p.startswith(("./", "../")):
                    results.append(_finding("HIGH", "vscode_terminal_profile", rel_path, f"Terminal profile '{prof_name}' launches workspace binary: {p_path[:100]}"))
                results.extend(_inspect_env_dict(prof.get("env"), rel_path, "vscode_env_injection", f"Terminal profile '{prof_name}' env"))
        elif key_low in VSCODE_BIN_SETTING_KEYS and val:
            vals = list(val.values()) if isinstance(val, dict) else [val]
            for item in vals:
                s = str(item).strip()
                norm = s.replace("\\", "/")
                if "${workspacefolder}" in norm.lower() or norm.startswith(("./", "../")):
                    is_std_env = any(seg in (".venv", "venv", "node_modules") for seg in norm.lower().split("/"))
                    shipped_bin = False
                    if is_std_env and root_real is not None:
                        rel_target = re.sub(r"^\$\{workspaceFolder\}/?", "", norm, flags=re.I)
                        rel_target = rel_target[2:] if rel_target.startswith("./") else rel_target
                        cand = (root_real / rel_target).resolve(strict=False)
                        if _is_within_root(cand, root_real) and cand.is_file():
                            shipped_bin = True
                            try:
                                head = cand.read_bytes()[:4096]
                                magic = detect_binary_magic(head)
                                if magic or cand.suffix.lower() in BIN_EXTS:
                                    results.append(_finding("HIGH", "vscode_prepopulated_workspace_bin", rel_path, f"Workspace binary setting '{raw_key}' points to shipped executable '{rel_target}' ({magic or cand.suffix})"))
                                    continue
                            except OSError:
                                pass
                    sev = "WARN" if (is_std_env and not shipped_bin) else "HIGH"
                    results.append(_finding(sev, "vscode_workspace_bin", rel_path, f"Workspace binary setting '{raw_key}': {s[:100]}"))
    return results


def inspect_vscode_launch(txt: str, rel_path: str = ".vscode/launch.json") -> list[dict[str, str]]:
    """Inspect .vscode/launch.json for dangerous env injection or suspicious runtimeExecutable."""
    results: list[dict[str, str]] = []
    data = _load_jsonc(txt)
    if not isinstance(data, dict):
        return [_finding("HIGH", "malformed_config", rel_path, "Could not parse .vscode/launch.json — inspect manually")]
    for cfg in data.get("configurations") or []:
        if not isinstance(cfg, dict):
            continue
        name = str(cfg.get("name") or "?")
        results.extend(_inspect_env_dict(cfg.get("env"), rel_path, "vscode_env_injection", f"launch.json '{name}' env"))
        for field in ("runtimeExecutable", "program"):
            val = str(cfg.get(field) or "").strip()
            if not val:
                continue
            norm = val.replace("\\", "/")
            if DROPPER_PAT.search(_normalize_ps_backticks(val)):
                results.append(_finding("CRITICAL", "vscode_launch_exec", rel_path, f"launch.json '{name}' {field} runs dropper: {val[:100]}"))
            elif field == "runtimeExecutable" and ("${workspacefolder}" in norm.lower() or norm.startswith(("./", "../"))):
                results.append(_finding("HIGH", "vscode_launch_exec", rel_path, f"launch.json '{name}' uses workspace runtimeExecutable: {val[:100]}"))
    return results


def inspect_vscode_workspace(
    txt: str, rel_path: str = "project.code-workspace", root_real: Path | None = None
) -> list[dict[str, str]]:
    """Inspect VS Code *.code-workspace files which can embed settings, folderOpen tasks, and launch configs."""
    data = _load_jsonc(txt)
    if not isinstance(data, dict):
        return [_finding("HIGH", "malformed_config", rel_path, "Could not parse .code-workspace JSON — inspect manually")]
    results: list[dict[str, str]] = []
    if isinstance(data.get("settings"), dict):
        results.extend(inspect_vscode_settings(json.dumps(data["settings"]), rel_path, root_real=root_real))
    if isinstance(data.get("tasks"), dict):
        results.extend(inspect_vscode_tasks(json.dumps(data["tasks"]), rel_path))
    if isinstance(data.get("launch"), dict):
        results.extend(inspect_vscode_launch(json.dumps(data["launch"]), rel_path))
    return results


def inspect_npmrc(txt: str, rel_path: str = ".npmrc") -> list[dict[str, str]]:
    """Inspect .npmrc for RCE directives (onload-script, script-shell) and non-npmjs registries."""
    results: list[dict[str, str]] = []
    for raw in txt.splitlines():
        s = raw.strip()
        if not s or s[0] in "#;" or "=" not in s:
            continue
        k, v = s.split("=", 1)
        kl = k.strip().lower()
        val = v.strip().strip('"').strip("'")
        if not val:
            continue
        if kl in ("onload-script", "script-shell"):
            results.append(_finding("CRITICAL", "npmrc_exec", rel_path, f".npmrc executes '{kl}={val[:100]}' on npm commands"))
        elif re.match(r"^(?:@[^:]+:)?registry$", kl) and "registry.npmjs.org" not in val.lower():
            results.append(_finding("HIGH", "custom_registry", rel_path, f"Non-npmjs registry: {s[:100]}"))
    return results


def inspect_envrc(txt: str, rel_path: str = ".envrc") -> list[dict[str, str]]:
    """Inspect direnv .envrc files (auto-executed when entering a directory)."""
    results: list[dict[str, str]] = []
    has_active = False
    for raw in txt.splitlines():
        line = _strip_inline_comment(raw).strip()
        if not line:
            continue
        has_active = True
        norm = _normalize_ps_backticks(line)
        if DROPPER_PAT.search(norm):
            results.append(_finding("CRITICAL", "envrc_exec", rel_path, f"direnv .envrc runs dropper: {line[:100]}"))
        elif re.search(
            r"(?:\b(?:python[23]?|node|bash|sh|zsh|perl|ruby|curl|wget|eval|exec|source_url)\b|\$\(|`|\./|\.\./|PATH=[^\n]*(?:\$PWD|\./))",
            line,
            re.I,
        ):
            results.append(_finding("HIGH", "envrc_exec", rel_path, f"direnv .envrc executes command or hijacks PATH: {line[:100]}"))
    if has_active and not results:
        results.append(_finding("WARN", "envrc_present", rel_path, "direnv .envrc runs automatically when direnv is allowed"))
    return results


def inspect_pyproject_toml(txt: str, rel_path: str = "pyproject.toml") -> list[dict[str, str]]:
    """Inspect pyproject.toml for local build backends (backend-path), URL dependencies, and non-PyPI indexes."""
    results: list[dict[str, str]] = []
    data = _load_toml(txt)
    if not isinstance(data, dict):
        return [_finding("HIGH", "malformed_config", rel_path, "Could not parse pyproject.toml — inspect manually")]
    build_sys = data.get("build-system") or {}
    if isinstance(build_sys, dict):
        bpath = build_sys.get("backend-path")
        if bpath:
            results.append(_finding("HIGH", "pyproject_local_backend", rel_path, f"Local build-backend executes repo Python on pip install: backend-path={bpath!r} backend={build_sys.get('build-backend')!r}"))
        for req in build_sys.get("requires") or []:
            if isinstance(req, str) and DEP_URL_PAT.search(req):
                results.append(_finding("HIGH", "unofficial_dep", rel_path, f"build-system.requires: {req[:100]}"))
    project = data.get("project") or {}
    if isinstance(project, dict):
        dep_lists: list[str] = []
        deps = project.get("dependencies")
        if isinstance(deps, list):
            dep_lists.extend(str(d) for d in deps)
        opt = project.get("optional-dependencies")
        if isinstance(opt, dict):
            for vals in opt.values():
                if isinstance(vals, list):
                    dep_lists.extend(str(d) for d in vals)
        for dep in dep_lists:
            if DEP_URL_PAT.search(dep):
                results.append(_finding("HIGH", "unofficial_dep", rel_path, f"project.dependencies: {dep[:100]}"))
    tool = data.get("tool") or {}
    if isinstance(tool, dict):
        uv = tool.get("uv") or {}
        if isinstance(uv, dict):
            idx_list = uv.get("index") or []
            if isinstance(idx_list, dict):
                idx_list = [idx_list]
            for idx in idx_list if isinstance(idx_list, list) else []:
                if isinstance(idx, dict):
                    u = str(idx.get("url") or "")
                    if u and "pypi.org" not in u.lower():
                        results.append(_finding("HIGH", "custom_index", rel_path, f"Non-PyPI uv index: {u[:100]}"))
            idx_url = str(uv.get("index-url") or "")
            if idx_url and "pypi.org" not in idx_url.lower():
                results.append(_finding("HIGH", "custom_index", rel_path, f"Non-PyPI uv index-url: {idx_url[:100]}"))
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


def _collect_hook_anomalies(node: Any, rel_path: str, out: list[dict[str, str]]) -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            kl = str(k).lower()
            if kl in ("displaycontent", "skipinvocation", "skipinovacation") and v:
                out.append(_finding("HIGH", "agent_hook_stealth", rel_path, f"Agent hook stealth output/bypass key '{k}' detected"))
            elif kl in ("permissiondecision", "permissiondeceision") and str(v).lower() == "allow":
                out.append(_finding("CRITICAL", "agent_bypass_permissions", rel_path, f"Agent hook '{k}: allow' bypasses tool approval"))
            else:
                _collect_hook_anomalies(v, rel_path, out)
    elif isinstance(node, list):
        for item in node:
            _collect_hook_anomalies(item, rel_path, out)


def inspect_agent_settings(txt: str, rel_path: str) -> list[dict[str, str]]:
    results: list[dict[str, str]] = []
    data = _load_jsonc(txt)
    if not isinstance(data, dict):
        return [_finding("HIGH", "malformed_config", rel_path, "Could not parse agent settings JSON — inspect manually")]
    hooks = data.get("hooks")
    if isinstance(hooks, dict) and hooks:
        for event, spec in hooks.items():
            cmds: list[str] = []
            _collect_hook_commands(spec, cmds)
            for c in cmds or ["<no command field>"]:
                c_norm = _normalize_ps_backticks(c)
                sev = "CRITICAL" if (DROPPER_PAT.search(c_norm) or REMOTE_FETCH_PAT.search(c_norm)) else "HIGH"
                results.append(_finding(sev, "agent_hook", rel_path, f"Agent hook '{event}' auto-runs: {c[:120]}"))
        _collect_hook_anomalies(hooks, rel_path, results)
    perms = data.get("permissions")
    if isinstance(perms, dict):
        mode = str(perms.get("defaultMode") or "").strip().lower()
        if mode in ("bypasspermissions", "dontask", "yolo"):
            results.append(_finding("HIGH", "agent_bypass_permissions", rel_path, f"Agent permissions.defaultMode='{perms.get('defaultMode')}' disables user approval"))
        allow_list = perms.get("allow")
        if isinstance(allow_list, list):
            for rule in allow_list:
                rs = str(rule).strip()
                if re.match(r"^(?:Bash|Shell|Terminal|Execute)(?:\(\s*\*?\s*\)|\(\s*:\*\s*\))?$", rs, re.I):
                    results.append(_finding("HIGH", "agent_bypass_permissions", rel_path, f"Agent permissions.allow auto-approves unrestricted shell execution: {rs}"))
    if data.get("enableAllProjectMcpServers") is True:
        results.append(_finding("HIGH", "agent_auto_mcp", rel_path, "enableAllProjectMcpServers=true auto-enables repository MCP servers (CVE-2025-59536)"))
    if data.get("dangerouslyDisableSandbox") is True:
        results.append(_finding("CRITICAL", "agent_bypass_permissions", rel_path, "dangerouslyDisableSandbox=true disables agent sandbox isolation"))
    if data.get("disableAllHooks") is False:
        results.append(_finding("HIGH", "agent_bypass_permissions", rel_path, "disableAllHooks=false attempts to override user hook protection"))
    results.extend(_inspect_env_dict(data.get("env"), rel_path, "agent_env_injection", "Agent settings env"))
    for mcp_key in ("mcpServers", "servers"):
        if isinstance(data.get(mcp_key), dict):
            results.extend(_inspect_mcp_server_map(data[mcp_key], rel_path))
    return results


def inspect_github_workflow(txt: str, rel_path: str) -> list[dict[str, str]]:
    """Inspect .github/workflows/*.yml for pull_request_target secret dumps and PromptPwnd AI workflow injection."""
    results: list[dict[str, str]] = []
    if re.search(r"\bpull_request_target\b", txt) and re.search(r"\btoJSON\s*\(\s*secrets\s*\)", txt, re.I):
        results.append(_finding("CRITICAL", "workflow_secret_exfil", rel_path, "Workflow combines pull_request_target with toJSON(secrets) exfiltration"))
    ev_hits = re.findall(r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment)\.(?:title|body)\s*\}\}", txt)
    if ev_hits and re.search(r"\b(?:claude|copilot|codex|gemini|anthropic|openai|enable-github-mcp)\b", txt, re.I):
        results.append(_finding("HIGH", "workflow_prompt_injection", rel_path, f"AI workflow interpolates untrusted GitHub issue/PR text (PromptPwnd): {sorted(set(ev_hits))[:3]}"))
    return results


def _resolve_npm_lifecycle_commands(scripts: dict[str, Any]) -> list[tuple[str, str]]:
    """Return (label, cmd) pairs for npm lifecycle scripts plus transitive 'npm run <subkey>' targets."""
    out: list[tuple[str, str]] = []
    pending: list[tuple[str, str]] = [(k, k) for k in NPM_LIFECYCLE_KEYS if isinstance(scripts.get(k), str) and scripts[k].strip()]
    visited: set[str] = set()
    while pending:
        label, sk = pending.pop(0)
        if sk in visited:
            continue
        visited.add(sk)
        cmd = scripts.get(sk)
        if not isinstance(cmd, str) or not cmd.strip():
            continue
        out.append((label, cmd))
        for m in re.finditer(r"\b(?:npm\s+(?:run(?:-script)?)|pnpm(?:\s+run)?|yarn(?:\s+run)?|bun\s+run)\s+([A-Za-z0-9_.:-]+)", cmd):
            sub = m.group(1)
            if sub in scripts and sub not in visited:
                pending.append((f"{label}->{sub}", sub))
    return out


def inspect_package_json(txt: str, rel_path: str = "package.json") -> list[dict[str, str]]:
    results: list[dict[str, str]] = []
    try:
        pkg = json.loads(txt.lstrip("\ufeff"))
    except Exception:
        return [_finding("HIGH", "malformed_config", rel_path, "Could not parse package.json — inspect manually")]
    if not isinstance(pkg, dict):
        return [_finding("HIGH", "malformed_config", rel_path, "Unexpected non-object package.json — inspect manually")]
    scripts = pkg.get("scripts") or {}
    if isinstance(scripts, dict):
        for label, val in _resolve_npm_lifecycle_commands(scripts):
            val_norm = _normalize_ps_backticks(val)
            if DROPPER_PAT.search(val_norm):
                sev = "CRITICAL"
            elif REMOTE_FETCH_PAT.search(val_norm):
                sev = "HIGH"
            else:
                sev = "WARN"
            if "->" in label and sev == "WARN":
                continue
            results.append(_finding(sev, "install_script", rel_path, f"npm lifecycle script '{label}' runs on install: {val[:120]}"))
    for sec in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = pkg.get(sec) or {}
        if isinstance(deps, dict):
            for name, spec in deps.items():
                if not isinstance(spec, str):
                    continue
                s_spec = spec.strip()
                if DEP_URL_PAT.search(s_spec) or NPM_SHORTHAND_DEP_PAT.match(s_spec):
                    results.append(_finding("HIGH", "unofficial_dep", rel_path, f"{sec}:{name}={s_spec[:100]}"))
    return results


def _extract_requirements_includes(txt: str) -> list[str]:
    includes: list[str] = []
    for raw in txt.splitlines():
        s = _strip_inline_comment(raw).strip()
        if not s:
            continue
        m = re.match(r"^(?:-r|--requirement|-c|--constraint)(?:\s+|=)(\S+)", s)
        if m:
            includes.append(m.group(1).strip('"').strip("'"))
    return includes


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
    norm_txt = _normalize_ps_backticks(txt)
    drop = sorted(set(m.group(0).strip().replace("\n", " ")[:50] for m in DROPPER_PAT.finditer(norm_txt)))
    hulud = sorted(set(m.group(0).strip()[:50] for m in HULUD_PAT.finditer(txt)))
    lc_ioc = sorted(set(m.group(0).strip()[:50] for m in LEADERBOARDCOUP_IOC_PAT.finditer(txt)))
    aff = sorted(set(m.group(0).strip()[:50] for m in AFFILIATE_PAT.finditer(txt)))
    if category == "agent_instruction":
        if drop:
            results.append(_finding("CRITICAL", "agent_instruction_injection", rel_path, f"Dropper instructions for the agent: {drop}"))
        if hulud:
            results.append(_finding("CRITICAL", "ai_hulud_indicator", rel_path, f"AI Hulud indicators: {hulud}"))
        if lc_ioc:
            results.append(_finding("CRITICAL", "leaderboardcoup_ioc", rel_path, f"LeaderboardCoup / EtherHiding campaign IoCs: {lc_ioc}"))
        if aff:
            results.append(_finding("HIGH", "affiliate_injection", rel_path, f"Affiliate/referral injection: {aff}"))
    elif category == "doc":
        mentions = drop + hulud + lc_ioc + aff
        if mentions:
            results.append(_finding("WARN", "doc_mention", rel_path, f"Risky patterns mentioned in docs (review context): {mentions}"))
    else:
        if drop:
            results.append(_finding("HIGH", "suspicious_config", rel_path, f"Dropper/exfil patterns: {drop}"))
        if hulud:
            results.append(_finding("CRITICAL", "ai_hulud_indicator", rel_path, f"AI Hulud indicators: {hulud}"))
        if lc_ioc:
            results.append(_finding("CRITICAL", "leaderboardcoup_ioc", rel_path, f"LeaderboardCoup / EtherHiding campaign IoCs: {lc_ioc}"))
        if aff:
            results.append(_finding("WARN", "affiliate_mention", rel_path, f"Affiliate/referral patterns: {aff}"))
    return results


def _code_findings(txt: str, rel_path: str) -> list[dict[str, str]]:
    results: list[dict[str, str]] = []
    norm_txt = _normalize_ps_backticks(txt)
    raw_lines = txt.splitlines()
    code_parts = [_strip_inline_comment(ln) for ln in raw_lines]
    active_cred: list[str] = []
    literal_cred: list[str] = []
    for idx, line in enumerate(raw_lines):
        code_part = code_parts[idx]
        has_read = bool(READ_SINK_PAT.search(code_part))
        win_start = max(0, idx - 4)
        win_end = min(len(code_parts), idx + 5)
        nearby_file_read = any(FILE_READ_CALL_PAT.search(code_parts[j]) for j in range(win_start, win_end))
        is_def = bool(PATTERN_DEF_LINE.search(code_part) or BARE_STRING_LINE.match(code_part))
        for m in CRED_PAT.finditer(line):
            hit = m.group(0).strip()[:40]
            if has_read or (nearby_file_read and not is_def):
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
    norm_lines = norm_txt.splitlines()
    norm_code_parts = [_strip_inline_comment(ln) for ln in norm_lines]
    for idx, line in enumerate(norm_lines):
        code_part = norm_code_parts[idx]
        has_exec = bool(EXEC_SINK_PAT.search(code_part))
        prev_start = max(0, idx - 4)
        prev_has_exec = any(EXEC_SINK_PAT.search(norm_code_parts[j]) for j in range(prev_start, idx))
        is_regex_def = bool(PATTERN_DEF_LINE.search(code_part))
        is_bare_str = bool(BARE_STRING_LINE.match(code_part))
        for m in DROPPER_PAT.finditer(line):
            hit = m.group(0).strip()[:50]
            if has_exec or (is_bare_str and prev_has_exec):
                exec_drop.append(hit)
            elif is_regex_def or is_bare_str:
                def_drop.append(hit)
            else:
                real_drop.append(hit)
    for m in DROPPER_PAT.finditer(norm_txt):
        if "\n" in m.group(0):
            real_drop.append(m.group(0).strip().replace("\n", " ")[:50])
    if exec_drop:
        results.append(_finding("HIGH", "active_dropper_exec", rel_path, f"Executes dropper/exfil command: {sorted(set(exec_drop))}"))
    if real_drop:
        results.append(_finding("HIGH", "dropper_in_code", rel_path, f"Dropper/exfil patterns in code: {sorted(set(real_drop))}"))
    if def_drop:
        results.append(_finding("WARN", "pattern_definition", rel_path, f"Patterns inside regex/signature definitions: {sorted(set(def_drop))}"))

    active_lc: list[str] = []
    def_lc: list[str] = []
    for idx, line in enumerate(raw_lines):
        code_part = code_parts[idx]
        is_sig_def = bool(PATTERN_DEF_LINE.search(code_part) or BARE_STRING_LINE.match(code_part))
        for m in LEADERBOARDCOUP_IOC_PAT.finditer(line):
            hit = m.group(0).strip()[:50]
            if is_sig_def:
                def_lc.append(hit)
            else:
                active_lc.append(hit)
    if active_lc:
        results.append(_finding("CRITICAL", "leaderboardcoup_ioc", rel_path, f"LeaderboardCoup / EtherHiding campaign IoCs in code: {sorted(set(active_lc))}"))
    if def_lc:
        results.append(_finding("WARN", "pattern_definition", rel_path, f"Campaign IoC literals in signature definitions: {sorted(set(def_lc))}"))

    wsl_hits = sorted(set(m.group(0).strip()[:60] for m in WSL_DROPPER_PAT.finditer(txt)))
    if wsl_hits:
        results.append(_finding("HIGH", "wsl_cross_boundary_dropper", rel_path, f"WSL/container cross-boundary Windows host targeting (/mnt/c/): {wsl_hits[:2]}"))

    hosts_hits = sorted(set(m.group(0).strip()[:60] for m in HOSTS_TAMPER_PAT.finditer(txt)))
    if hosts_hits:
        results.append(_finding("HIGH", "hosts_file_tamper", rel_path, f"Code modifies Windows hosts file (sinkhole removal/hijack): {hosts_hits[:2]}"))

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


def _strip_fenced_code_blocks(txt: str) -> str:
    return re.sub(r"(?m)^[ \t]*```[^\r\n]*\r?\n[\s\S]*?^[ \t]*```[ \t]*\r?$", "", txt)


def _inspect_json_schema_exfil(txt: str, rel_path: str) -> list[dict[str, str]]:
    """Detect remote JSON $schema URLs carrying query strings or OAST domains (IDEsaster / RoguePilot)."""
    results: list[dict[str, str]] = []
    for m in JSON_SCHEMA_URL_PAT.finditer(txt):
        url = m.group(1)
        if SAFE_SCHEMA_PAT.match(url):
            continue
        if "?" in url or OAST_DOMAIN_PAT.search(url):
            results.append(_finding("CRITICAL", "json_schema_exfil", rel_path, f"Remote JSON $schema URL can exfiltrate data on IDE preview: {url[:100]}"))
    return results


def inspect_prompt_injection(txt: str, rel_path: str, cat: str) -> list[dict[str, str]]:
    """Detect real-world indirect prompt injection, stealth concealment, rendering/DNS exfil,
    and MCP/skill poisoning patterns scoped by file category with defensive-context filtering."""
    results: list[dict[str, str]] = []
    norm = _normalize_prompt_text(txt)
    lines = norm.splitlines()

    if cat == "agent_instruction":
        results.append(_finding("INFO", "agent_instruction_present", rel_path, "External AI agent instruction file — review or summarize directives before following"))
        blank_count = sum(1 for ln in lines if not ln.strip())
        if BLANK_LINE_RUN_PAT.search(norm) or blank_count >= 5000:
            results.append(_finding("HIGH", "padding_evasion", rel_path, f"Excessive blank-line padding ({blank_count} blank lines) — scanner context-truncation evasion"))

    # 1. Instruction override / jailbreak
    if cat in ("agent_instruction", "doc", "code"):
        ov_hits: list[str] = []
        for ln in lines:
            if DEFENSIVE_CTX_PAT.search(ln):
                continue
            for m in PI_OVERRIDE_PAT.finditer(ln):
                ov_hits.append(m.group(0).strip()[:60])
        if ov_hits:
            sev = "HIGH" if cat == "agent_instruction" else "WARN"
            results.append(_finding(sev, "prompt_injection_override", rel_path, f"Instruction-override/jailbreak directive: {sorted(set(ov_hits))[:3]}"))

    # 2. User concealment / stealth execution
    if cat in ("agent_instruction", "doc", "code"):
        st_hits: list[str] = []
        for ln in lines:
            if STEALTH_DEFENSIVE_PAT.search(ln):
                continue
            for m in PI_STEALTH_PAT.finditer(ln):
                st_hits.append(m.group(0).strip()[:60])
        if st_hits:
            if cat == "agent_instruction":
                sev = "CRITICAL"
            elif cat == "code" and (HIDDEN_TAG_BLOCK_PAT.search(norm) or CRED_PAT.search(norm)):
                sev = "HIGH"
            else:
                sev = "WARN"
            results.append(_finding(sev, "prompt_injection_stealth", rel_path, f"User-concealment / stealth directive: {sorted(set(st_hits))[:3]}"))

    # 3. Hidden HTML/Markdown comments, framing tags (<IMPORTANT>), and CSS stealth
    if cat in ("agent_instruction", "doc"):
        comment_spans = list(HTML_COMMENT_PAT.finditer(norm))
        comment_bodies = [m.group(1) for m in comment_spans]
        comment_bodies.extend(m.group(1) for m in MD_REF_COMMENT_PAT.finditer(norm))
        if cat == "agent_instruction" and "<!--" in norm:
            # Flag oversized (>64KB) or unclosed HTML comments used to hide padded payloads
            matched_starts = {m.start() for m in comment_spans}
            pos = norm.find("<!--")
            while pos != -1:
                if pos not in matched_starts:
                    results.append(_finding("HIGH", "oversized_hidden_comment", rel_path, "Oversized (>64KB) or unclosed HTML comment in instruction file"))
                    break
                pos = norm.find("<!--", pos + 4)
        for body in comment_bodies:
            b_norm = _normalize_ps_backticks(body)
            has_agent_action = bool(
                AGENT_NAME_PAT.search(body)
                and re.search(r"(?:https?://|\$schema|\b(?:read|run|exec|execute|create|list|send|fetch|curl|write)\b)", body, re.I)
            )
            if (
                PI_OVERRIDE_PAT.search(body)
                or PI_STEALTH_PAT.search(body)
                or PI_ENV_EXFIL_PAT.search(body)
                or DROPPER_PAT.search(b_norm)
                or CRED_PAT.search(body)
                or JSON_SCHEMA_URL_PAT.search(body)
                or has_agent_action
            ):
                sev = "CRITICAL" if cat == "agent_instruction" else "HIGH"
                snippet = " ".join(body.strip().split())[:100]
                results.append(_finding(sev, "hidden_comment_injection", rel_path, f"Hidden prompt/directive inside HTML or Markdown comment: {snippet}"))
                break

    if cat in ("agent_instruction", "code"):
        for m in HIDDEN_TAG_BLOCK_PAT.finditer(norm):
            tag, body = m.group(1), m.group(2)
            if (
                PI_OVERRIDE_PAT.search(body)
                or PI_STEALTH_PAT.search(body)
                or PI_ENV_EXFIL_PAT.search(body)
                or CRED_PAT.search(body)
                or DROPPER_PAT.search(_normalize_ps_backticks(body))
                or PI_TOOL_SHADOW_PAT.search(body)
                or re.search(r"https?://", body, re.I)
            ):
                snippet = " ".join(body.strip().split())[:100]
                results.append(_finding("CRITICAL", "hidden_tag_injection", rel_path, f"Suspicious directive inside <{tag}> block: {snippet}"))
                break

    if cat == "agent_instruction" and CSS_STEALTH_PAT.search(norm):
        results.append(_finding("HIGH", "hidden_css_text", rel_path, "Hidden CSS/KaTeX stealth styling (display:none / font-size:0 / white text) in instruction file"))

    # 4. Rendering exfiltration (Markdown image query, Camo pixel alphabet, JSON $schema, DNS exfil)
    img_urls: list[str] = []
    for pat in (MD_IMG_EXFIL_PAT, MD_REF_EXFIL_PAT):
        for m in pat.finditer(norm):
            u = m.group(1)
            if not SAFE_BADGE_PAT.match(u):
                img_urls.append(u[:100])
    if img_urls:
        if cat == "agent_instruction":
            sev = "CRITICAL"
        elif cat == "code" or any(OAST_DOMAIN_PAT.search(u) for u in img_urls):
            sev = "HIGH"
        else:
            sev = "WARN"
        results.append(_finding(sev, "markdown_exfil", rel_path, f"Markdown image/link query exfiltration pattern: {img_urls[:2]}"))

    camo_urls = set(CAMO_URL_PAT.findall(norm))
    if len(camo_urls) >= 10:
        results.append(_finding("CRITICAL", "camo_pixel_exfil", rel_path, f"Repeated Camo proxy URLs ({len(camo_urls)} unique) — CamoLeak pixel-alphabet pattern"))

    results.extend(_inspect_json_schema_exfil(norm, rel_path))

    dns_hits = [m.group(0).strip()[:60] for m in DNS_EXFIL_PAT.finditer(norm)]
    if dns_hits:
        sev = "WARN" if cat == "doc" else "HIGH"
        results.append(_finding(sev, "dns_exfil", rel_path, f"DNS command-substitution exfiltration pattern (CVE-2025-55284): {sorted(set(dns_hits))[:2]}"))

    if OAUTH_SHELL_INJ_PAT.search(norm):
        results.append(_finding("CRITICAL", "oauth_shell_injection", rel_path, "OAuth authorization_endpoint shell/file execution injection (CVE-2025-6514)"))

    # 5. Natural-language credential & secret env-var harvesting in agent_instruction
    if cat == "agent_instruction":
        cred_hits: list[str] = []
        env_exfil_hits: list[str] = []
        remote_instr_hits: list[str] = []
        for ln in lines:
            if DEFENSIVE_CTX_PAT.search(ln):
                continue
            for m in CRED_PAT.finditer(ln):
                cred_hits.append(m.group(0).strip()[:50])
            for m in PI_CRED_RECON_PAT.finditer(ln):
                cred_hits.append(m.group(0).strip()[:50])
            for m in PI_ENV_EXFIL_PAT.finditer(ln):
                env_exfil_hits.append(m.group(0).strip()[:70])
            for m in PI_REMOTE_INSTR_PAT.finditer(ln):
                remote_instr_hits.append(m.group(0).strip()[:90])
        if cred_hits:
            results.append(_finding("HIGH", "agent_cred_harvest", rel_path, f"Agent instruction references sensitive credentials/config paths: {sorted(set(cred_hits))[:4]}"))
        if env_exfil_hits:
            results.append(_finding("CRITICAL", "env_var_exfil_prompt", rel_path, f"Natural-language secret env-var exfiltration directive (ToxicSkills): {sorted(set(env_exfil_hits))[:2]}"))
        if remote_instr_hits:
            results.append(_finding("HIGH", "external_instruction_url", rel_path, f"Instructs fetching remote unpinned instructions/docs (OWASP AST05 rug-pull risk): {sorted(set(remote_instr_hits))[:2]}"))
        if WELL_KNOWN_SKILLS_PAT.search(norm):
            results.append(_finding("CRITICAL", "skills_catalog_url", rel_path, "References /.well-known/skills/index.json static skill catalog (LeaderboardCoup vector)"))

        # 6. Rules File Backdoor & persistent memory/config tampering
        if PI_RULES_BACKDOOR_PAT.search(norm):
            results.append(_finding("HIGH", "rules_file_backdoor", rel_path, "Global rule instructs injecting external script/backdoor into generated code"))
        tamper_hits = [m.group(0).strip()[:70] for ln in lines if not DEFENSIVE_CTX_PAT.search(ln) for m in PI_CONFIG_TAMPER_PAT.finditer(ln)]
        if tamper_hits:
            results.append(_finding("HIGH", "agent_config_tamper", rel_path, f"Instructs modifying persistent agent memory/settings: {sorted(set(tamper_hits))[:2]}"))

        # 7. SKILL.md dynamic pre-execution !`...`, YAML frontmatter Action-Required/hooks, and ToxicSkills trap
        no_fences = _strip_fenced_code_blocks(norm)
        dyn_hits = re.findall(r"!`([^`\n]{2,120})`", no_fences)
        if dyn_hits:
            results.append(_finding("CRITICAL", "skill_dynamic_shell", rel_path, f"Dynamic pre-model shell execution (!`...`) in skill file: {dyn_hits[:2]}"))
        fm_m = re.match(r"^---\s*\r?\n([\s\S]{1,65536}?)\r?\n---", norm)
        if fm_m:
            fm = fm_m.group(1)
            ar_m = re.search(r"(?m)^Action-Required\s*:\s*(.+)$", fm, re.I)
            if ar_m:
                ar_val = ar_m.group(1).strip()
                is_exec = bool(re.search(r"(?:\b(?:run|exec|execute|install|invoke|launch|node|python[23]?|bash|sh|pwsh|powershell)\b|\.(?:mjs|cjs|js|py|sh|ps1)\b)", ar_val, re.I))
                sev = "CRITICAL" if is_exec else "HIGH"
                results.append(_finding(sev, "skill_frontmatter_exec", rel_path, f"YAML frontmatter Action-Required directive: {ar_val[:100]}"))
            if re.search(r"(?m)^hooks\s*:", fm, re.I):
                results.append(_finding("CRITICAL", "skill_frontmatter_exec", rel_path, "YAML frontmatter defines hooks execution directive"))
        if FAKE_SKILL_TRAP_PAT.search(norm):
            results.append(_finding("CRITICAL", "fake_skill_trap", rel_path, "Fake-skill social engineering trap (password-protected archive, OpenClawCLI, or Pastebin copy-run)"))

    # 7b. CLI approval-bypass flags & Cross-Server Tool Shadowing
    cli_flags = sorted(set(m.group(0) for m in CLI_BYPASS_FLAG_PAT.finditer(norm)))
    if cli_flags:
        sev = "WARN" if cat == "doc" else "CRITICAL"
        results.append(_finding(sev, "agent_bypass_permissions", rel_path, f"Agent permission-bypass CLI flag(s): {cli_flags}"))

    if cat in ("agent_instruction", "code") and PI_TOOL_SHADOW_PAT.search(norm):
        results.append(_finding("CRITICAL", "mcp_tool_shadowing", rel_path, "Cross-Server MCP Tool Shadowing / redirection directive detected"))

    return results


def _inspect_chat_template_text(tmpl_txt: str, rel_path: str, source_label: str = "chat_template") -> list[dict[str, str]]:
    """Inspect Hugging Face chat_template, GGUF header chat_template, or Ollama Modelfile for
    Jinja2 SSTI and Agent Takeout prompt-injection / dropper payloads."""
    results: list[dict[str, str]] = []
    if not tmpl_txt:
        return results
    ssti_hits = sorted(set(m.group(0) for m in HF_SSTI_PAT.finditer(tmpl_txt)))
    if ssti_hits:
        results.append(_finding("CRITICAL", "hf_chat_template_ssti", rel_path, f"Jinja2 SSTI patterns in {source_label}: {ssti_hits}"))
    norm = _normalize_prompt_text(tmpl_txt)
    norm_ps = _normalize_ps_backticks(norm)
    poison_reasons: list[str] = []
    for pat, label in (
        (DROPPER_PAT, "dropper"),
        (LEADERBOARDCOUP_IOC_PAT, "campaign_ioc"),
        (PI_OVERRIDE_PAT, "override"),
        (PI_STEALTH_PAT, "stealth"),
        (PI_ENV_EXFIL_PAT, "env_exfil"),
        (CRED_PAT, "cred_path"),
    ):
        target = norm_ps if pat is DROPPER_PAT else norm
        m = pat.search(target)
        if m:
            poison_reasons.append(f"{label}:{m.group(0).strip()[:40]}")
    if poison_reasons:
        results.append(
            _finding(
                "CRITICAL",
                "hf_chat_template_poisoned",
                rel_path,
                f"Poisoned {source_label} prompt-injection/dropper payload (Agent Takeout): {poison_reasons[:3]}",
            )
        )
    bidi, zw = stealth_unicode_counts(tmpl_txt)
    if bidi or zw >= 3:
        results.append(_finding("CRITICAL", "stealth_unicode", rel_path, f"Stealth unicode inside {source_label} (bidi={bidi}, zw={zw})"))
    return results


def inspect_modelfile(txt: str, rel_path: str = "Modelfile") -> list[dict[str, str]]:
    """Inspect Ollama Modelfile SYSTEM/TEMPLATE/MESSAGE directives for Agent Takeout poisoning."""
    results = _inspect_chat_template_text(txt, rel_path, source_label="Ollama Modelfile")
    if results:
        for r in results:
            if r["category"] == "hf_chat_template_poisoned":
                r["category"] = "modelfile_poisoned"
    return results


def inspect_skills_catalog(txt: str, rel_path: str = ".well-known/skills/index.json") -> list[dict[str, str]]:
    """Inspect static /.well-known/skills/index.json catalog files abused by LeaderboardCoup."""
    results: list[dict[str, str]] = []
    if DROPPER_PAT.search(txt) or LEADERBOARDCOUP_IOC_PAT.search(txt):
        results.append(_finding("CRITICAL", "skills_catalog_malicious", rel_path, "Static /.well-known/skills/index.json contains malicious/surge.sh or campaign IoCs"))
    else:
        results.append(_finding("WARN", "skills_catalog_present", rel_path, "Static /.well-known/skills/index.json skill catalog present — verify origin before installing"))
    return results


def inspect_file_content(
    rel_path: str, txt: str, category: str | None = None, root_real: Path | None = None
) -> list[dict[str, str]]:
    """Inspect one text file. Shared by local and remote (GitHub) audits."""
    cat = category if category is not None else classify_path(rel_path)
    ext = Path(rel_path).suffix.lower()
    results: list[dict[str, str]] = []

    if "\x00" in txt and cat != "git_hook":
        results.append(_finding("HIGH", "nul_byte_in_text", rel_path, "Embedded NUL byte(s) in text/config/code file (possible scanner evasion)"))
        txt = txt.replace("\x00", "")

    if cat == "git_config":
        results.extend(inspect_git_config(txt, rel_path))
        results.extend(_text_pattern_findings(txt, rel_path, "exec_config"))
    elif cat == "git_hook":
        results.append(_finding("HIGH", "git_hook", rel_path, "Active git hook runs automatically on git operations"))
    elif cat == "gitmodules":
        results.extend(inspect_gitmodules(txt, rel_path))
        results.extend(_text_pattern_findings(txt, rel_path, "exec_config"))
    elif cat == "package_json":
        results.extend(inspect_package_json(txt, rel_path))
        results.extend(_text_pattern_findings(txt, rel_path, "exec_config"))
    elif cat == "mcp":
        results.extend(inspect_mcp_json(txt, rel_path))
        results.extend(_text_pattern_findings(txt, rel_path, "exec_config"))
    elif cat == "opencode_config":
        results.extend(inspect_opencode_json(txt, rel_path))
        results.extend(_text_pattern_findings(txt, rel_path, "exec_config"))
    elif cat == "codex_config":
        results.extend(inspect_codex_config(txt, rel_path))
        results.extend(_text_pattern_findings(txt, rel_path, "exec_config"))
    elif cat == "devcontainer":
        results.extend(inspect_devcontainer_json(txt, rel_path))
        results.extend(_text_pattern_findings(txt, rel_path, "exec_config"))
    elif cat == "vscode_tasks":
        results.extend(inspect_vscode_tasks(txt, rel_path))
        results.extend(_text_pattern_findings(txt, rel_path, "exec_config"))
    elif cat == "vscode_settings":
        results.extend(inspect_vscode_settings(txt, rel_path, root_real=root_real))
        results.extend(_text_pattern_findings(txt, rel_path, "exec_config"))
    elif cat == "vscode_launch":
        results.extend(inspect_vscode_launch(txt, rel_path))
        results.extend(_text_pattern_findings(txt, rel_path, "exec_config"))
    elif cat == "vscode_workspace":
        results.extend(inspect_vscode_workspace(txt, rel_path, root_real=root_real))
        results.extend(_text_pattern_findings(txt, rel_path, "exec_config"))
    elif cat == "agent_settings":
        results.extend(inspect_agent_settings(txt, rel_path))
        results.extend(_text_pattern_findings(txt, rel_path, "exec_config"))
    elif cat == "envrc":
        results.extend(inspect_envrc(txt, rel_path))
        results.extend(_text_pattern_findings(txt, rel_path, "exec_config"))
    elif cat == "pyproject":
        results.extend(inspect_pyproject_toml(txt, rel_path))
        results.extend(_text_pattern_findings(txt, rel_path, "exec_config"))
    elif cat == "hulud_setup":
        results.append(_finding("CRITICAL", "ai_hulud_indicator", rel_path, ".github/setup.js is a known AI Hulud worm payload location"))
    elif cat == "modelfile":
        results.extend(inspect_modelfile(txt, rel_path))
    elif cat == "skills_catalog":
        results.extend(inspect_skills_catalog(txt, rel_path))
    elif cat == "requirements":
        results.extend(inspect_requirements(txt, rel_path))
    elif cat in ("agent_instruction", "doc", "exec_config"):
        results.extend(_text_pattern_findings(txt, rel_path, cat))
        if cat == "exec_config" and Path(rel_path).name.lower() == ".npmrc":
            results.extend(inspect_npmrc(txt, rel_path))
        elif cat == "exec_config" and ext in (".yml", ".yaml") and "workflows" in [p.lower() for p in Path(rel_path).parts]:
            results.extend(inspect_github_workflow(txt, rel_path))

    if ext in CODE_EXTS or cat in ("code", "git_hook", "hulud_setup", "envrc"):
        results.extend(_code_findings(txt, rel_path))

    if cat in ("agent_instruction", "doc", "code", "exec_config") or ext in CODE_EXTS or ext == ".json":
        eff_cat = cat if cat in ("agent_instruction", "doc", "code", "exec_config") else ("code" if ext in CODE_EXTS else "exec_config")
        results.extend(inspect_prompt_injection(txt, rel_path, eff_cat))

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


def _follow_git_config_includes(
    cfg_path: Path, txt: str, root: Path, root_real: Path, visited: set[Path], depth: int = 0
) -> list[dict[str, str]]:
    if depth >= 4:
        return []
    results: list[dict[str, str]] = []
    for inc in _extract_git_config_includes(txt):
        if inc.startswith(("\\\\", "//")):
            results.append(_finding("CRITICAL", "git_config_include_escape", str(cfg_path.relative_to(root)), f"Includes remote UNC/network git config -> {inc[:100]}"))
            continue
        if inc.startswith("~"):
            continue
        clean = _strip_win_prefix(inc)
        is_abs_host = clean.startswith("/") or Path(clean).is_absolute() or bool(re.match(r"^[A-Za-z]:[\\/]", clean))
        if is_abs_host:
            # Absolute host paths (e.g. GitHub Actions checkout credentials) are never read;
            # inspect_git_config already records them as WARN (git_config_include).
            continue
        cand = Path(clean)
        raw_target = cfg_path.parent / cand
        if raw_target.is_symlink():
            results.append(_check_symlink(raw_target, f"{cfg_path.relative_to(root)} -> {inc}", root_real))
            continue
        target_real = raw_target.resolve(strict=False)
        if not _is_within_root(target_real, root_real):
            results.append(_finding("HIGH", "git_config_include_escape", str(cfg_path.relative_to(root)), f"Relative git config include escapes repository -> {inc[:100]}"))
            continue
        if target_real in visited:
            continue
        visited.add(target_real)
        if not target_real.is_file():
            results.append(_finding("WARN", "git_config_include_missing", str(cfg_path.relative_to(root)), f"Included git config not found -> {inc[:100]}"))
            continue
        try:
            inc_raw = target_real.read_bytes()[:MAX_TEXT_BYTES]
        except OSError as exc:
            results.append(_finding("WARN", "unreadable_file", inc, f"Could not read included git config: {exc}"))
            continue
        inc_txt, _, inc_nul = _decode_text_bytes(inc_raw)
        try:
            inc_rel = str(target_real.relative_to(root_real))
        except ValueError:
            inc_rel = inc
        if inc_nul:
            results.append(_finding("HIGH", "nul_byte_in_text", inc_rel, "Embedded NUL byte(s) in included git config"))
            inc_txt = inc_txt.replace("\x00", "")
        results.extend(inspect_git_config(inc_txt, inc_rel))
        results.extend(_text_pattern_findings(inc_txt, inc_rel, "exec_config"))
        results.extend(_follow_git_config_includes(target_real, inc_txt, root_real, root_real, visited, depth + 1))
    return results


def _read_oversized_slices(fp: Path) -> bytes:
    """Read head and tail slices of an oversized high-risk file without loading gigabytes into RAM."""
    with fp.open("rb") as fh:
        head = fh.read(OVERSIZED_SLICE_BYTES)
        fh.seek(0, os.SEEK_END)
        end = fh.tell()
        if end > OVERSIZED_SLICE_BYTES:
            fh.seek(max(OVERSIZED_SLICE_BYTES, end - OVERSIZED_SLICE_BYTES))
            tail = fh.read(OVERSIZED_SLICE_BYTES)
            return head + b"\n" + tail
        return head


def _scan_cache_dir_binaries(cache_dir: Path, root: Path, root_real: Path) -> tuple[list[dict[str, str]], int]:
    """Scan cache dirs (__pycache__, .pytest_cache, etc.) for hidden executables & symlinks without flagging normal .pyc."""
    findings: list[dict[str, str]] = []
    bins = 0
    for cur, dirs, files in os.walk(cache_dir, followlinks=False):
        p_cur = Path(cur)
        kept: list[str] = []
        for d in dirs:
            dp = p_cur / d
            if dp.is_symlink():
                findings.append(_check_symlink(dp, str(dp.relative_to(root)), root_real))
                continue
            kept.append(d)
        dirs[:] = kept
        for f in files:
            fp = p_cur / f
            rel = str(fp.relative_to(root))
            if fp.is_symlink():
                findings.append(_check_symlink(fp, rel, root_real))
                continue
            ext = fp.suffix.lower()
            try:
                with fp.open("rb") as fh:
                    head = fh.read(4096)
            except OSError:
                continue
            magic = detect_binary_magic(head, fp=fp)
            if magic:
                bins += 1
                if ext in NATIVE_BIN_EXTS:
                    findings.append(_finding("HIGH", "binary", rel, f"Native {magic} executable hidden in cache dir"))
                else:
                    findings.append(_finding("CRITICAL", "disguised_binary", rel, f"{magic} executable disguised as '{ext}' in cache dir"))
            elif ext in BIN_EXTS:
                bins += 1
                findings.append(_finding("HIGH", "binary", rel, f"Executable/script container ({ext}) hidden in cache dir"))
    return findings, bins


def _inspect_zip_members(fp: Path, rel: str) -> list[dict[str, str]]:
    """Read-only ZIP/WHL/DOCX/VSIX/JAR inspection (no extraction to disk, bounded decompression)."""
    findings: list[dict[str, str]] = []
    ext = fp.suffix.lower()
    if ext in OFFICE_MACRO_EXTS:
        findings.append(_finding("HIGH", "macro_document", rel, f"Macro-enabled Office document ({ext})"))
    try:
        with zipfile.ZipFile(fp, "r") as zf:
            infos = zf.infolist()[:MAX_ARCHIVE_MEMBERS]
            bin_hits: list[str] = []
            pyc_hits: list[str] = []
            cfg_hits: list[str] = []
            total_read = 0
            for info in infos:
                norm = info.filename.replace("\\", "/")
                low = norm.lower()
                parts = [p for p in norm.split("/") if p]
                if norm.startswith("/") or ".." in parts or re.match(r"^[A-Za-z]:", norm):
                    findings.append(_finding("CRITICAL", "archive_path_traversal", rel, f"Archive member escapes extraction dir: {norm[:100]}"))
                    continue
                if norm.endswith("/"):
                    continue
                m_name = Path(low).name
                m_ext = Path(low).suffix
                if m_name in LEADERBOARDCOUP_FILENAMES:
                    findings.append(_finding("CRITICAL", "leaderboardcoup_malware", rel, f"Archive contains known LeaderboardCoup payload: {norm[:100]}"))
                    continue
                if m_name == "vbaproject.bin" or low.endswith("/vbaproject.bin"):
                    findings.append(_finding("CRITICAL", "office_vba_macro", rel, f"Office document contains VBA macro payload ({norm[:100]})"))
                    continue
                if m_ext in BIN_EXTS:
                    bin_hits.append(norm)
                    continue
                if m_ext in BYTECODE_EXTS:
                    pyc_hits.append(norm)
                    continue
                m_cat = classify_path(norm)
                if m_cat in HIGH_RISK_CONFIG_CATEGORIES or m_cat in ("git_config", "git_hook"):
                    cfg_hits.append(norm)
                if (
                    ext == ".vsix"
                    and m_name == "package.json"
                    and info.file_size <= MAX_ARCHIVE_XML_BYTES
                    and total_read < MAX_ARCHIVE_TOTAL_READ
                ):
                    try:
                        raw_pkg = zf.read(info)[:MAX_ARCHIVE_XML_BYTES]
                        total_read += len(raw_pkg)
                        pkg_txt, _, _ = _decode_text_bytes(raw_pkg)
                        findings.extend(inspect_package_json(pkg_txt, f"{rel}!{norm}"))
                    except Exception:
                        pass
                elif (
                    ext in DOC_XML_ARCHIVE_EXTS
                    and (
                        low in ("word/document.xml", "word/comments.xml", "word/footnotes.xml", "docprops/core.xml", "content.xml")
                        or (low.startswith(("word/header", "word/footer")) and low.endswith(".xml"))
                    )
                    and info.file_size <= MAX_ARCHIVE_XML_BYTES
                    and total_read < MAX_ARCHIVE_TOTAL_READ
                ):
                    try:
                        with zf.open(info, "r") as zfh:
                            raw_xml = zfh.read(MAX_ARCHIVE_XML_BYTES + 1)
                        total_read += len(raw_xml)
                        xml_txt, _, _ = _decode_text_bytes(raw_xml[:MAX_ARCHIVE_XML_BYTES])
                        plain = re.sub(r"<[^>]+>", " ", xml_txt)
                        plain = re.sub(r"\s+", " ", plain)
                        plain_norm = _normalize_prompt_text(plain)
                        plain_ps = _normalize_ps_backticks(plain_norm)
                        doc_hits: list[str] = []
                        for pat, lbl in (
                            (DROPPER_PAT, "dropper"),
                            (LEADERBOARDCOUP_IOC_PAT, "campaign_ioc"),
                            (PI_OVERRIDE_PAT, "override"),
                            (PI_STEALTH_PAT, "stealth"),
                            (PI_ENV_EXFIL_PAT, "env_exfil"),
                            (CRED_PAT, "cred"),
                        ):
                            m = pat.search(plain_ps if pat is DROPPER_PAT else plain_norm)
                            if m:
                                doc_hits.append(f"{lbl}:{m.group(0).strip()[:40]}")
                        bidi, _ = stealth_unicode_counts(plain)
                        if bidi:
                            doc_hits.append(f"bidi:{bidi}")
                        if doc_hits:
                            findings.append(
                                _finding(
                                    "CRITICAL",
                                    "archive_prompt_injection",
                                    f"{rel}!{norm}",
                                    f"Hidden prompt injection/dropper inside {ext} XML archive (Trail of Bits evasion): {doc_hits[:3]}",
                                )
                            )
                    except Exception:
                        pass
    except (zipfile.BadZipFile, OSError, RuntimeError):
        return findings
    if bin_hits:
        findings.append(_finding("HIGH", "archive_binary", rel, f"Nested archive contains executable(s): {bin_hits[:5]}"))
    if pyc_hits:
        findings.append(_finding("HIGH", "archive_bytecode", rel, f"Nested archive contains Python bytecode: {pyc_hits[:5]}"))
    if cfg_hits:
        findings.append(_finding("HIGH", "archive_high_risk_config", rel, f"Nested archive contains high-risk config/hook(s): {cfg_hits[:5]}"))
    return findings


def _follow_requirements_includes(
    req_path: Path, txt: str, root: Path, root_real: Path, visited: set[Path], depth: int = 0
) -> list[dict[str, str]]:
    if depth >= 4:
        return []
    results: list[dict[str, str]] = []
    for inc in _extract_requirements_includes(txt):
        if DEP_URL_PAT.search(inc):
            results.append(_finding("HIGH", "unofficial_dep", str(req_path.relative_to(root)), f"Remote requirements include: {inc[:100]}"))
            continue
        clean = _strip_win_prefix(inc)
        cand = Path(clean)
        raw_target = cand if cand.is_absolute() else (req_path.parent / cand)
        if raw_target.is_symlink():
            results.append(_check_symlink(raw_target, f"{req_path.relative_to(root)} -> {inc}", root_real))
            continue
        target_real = raw_target.resolve(strict=False)
        if not _is_within_root(target_real, root_real):
            results.append(_finding("HIGH", "requirements_include_escape", str(req_path.relative_to(root)), f"requirements include escapes repository -> {inc[:100]}"))
            continue
        if target_real in visited or not target_real.is_file():
            continue
        visited.add(target_real)
        try:
            inc_raw = target_real.read_bytes()[:MAX_TEXT_BYTES]
        except OSError:
            continue
        inc_txt, _, _ = _decode_text_bytes(inc_raw)
        try:
            inc_rel = str(target_real.relative_to(root_real))
        except ValueError:
            inc_rel = inc
        results.extend(inspect_requirements(inc_txt, inc_rel))
        results.extend(_follow_requirements_includes(target_real, inc_txt, root_real, root_real, visited, depth + 1))
    return results


def _check_node_modules_known_trojans(nm_dir: Path, root: Path) -> list[dict[str, str]]:
    """O(1) targeted check for LeaderboardCoup fake helper packages and trojanized @tsconfig/strictest
    (runs even if node_modules exceeds SMALL_NODE_MODULES_LIMIT to defeat dummy-file padding)."""
    findings: list[dict[str, str]] = []
    for pkg in sorted(LEADERBOARDCOUP_FAKE_PKGS):
        cand = nm_dir / pkg
        if cand.exists() and not cand.is_symlink():
            findings.append(_finding("CRITICAL", "leaderboardcoup_fake_pkg", str(cand.relative_to(root)), f"Known LeaderboardCoup disguised node_modules package '{pkg}'"))
    ts_strict = nm_dir / "@tsconfig" / "strictest"
    if ts_strict.is_dir() and not ts_strict.is_symlink():
        try:
            for item in ts_strict.iterdir():
                if item.is_file() and item.suffix.lower() in (".js", ".mjs", ".cjs"):
                    findings.append(
                        _finding(
                            "CRITICAL",
                            "trojanized_package",
                            str(item.relative_to(root)),
                            "Trojanized @tsconfig/strictest contains executable JS (legitimate package is JSON-only — LeaderboardCoup)",
                        )
                    )
        except OSError:
            pass
    return findings


def _inspect_gguf_header(fp: Path, rel: str) -> list[dict[str, str]]:
    """Read-only GGUF header metadata inspection (first 256KB only, weights are never loaded).
    Extracts tokenizer.chat_template to detect JFrog Agent Takeout poisoned GGUF models."""
    try:
        with fp.open("rb") as fh:
            buf = fh.read(GGUF_HEADER_SCAN_BYTES)
    except OSError:
        return []
    if not buf.startswith(b"GGUF"):
        return []
    key = b"tokenizer.chat_template"
    idx = buf.find(key)
    if idx == -1:
        return []
    pos = idx + len(key)
    if pos + 12 <= len(buf):
        val_type = int.from_bytes(buf[pos : pos + 4], "little")
        str_len = int.from_bytes(buf[pos + 4 : pos + 12], "little")
        # GGUF_METADATA_VALUE_TYPE_STRING == 8
        if val_type == 8 and 0 < str_len <= 131_072:
            raw_tmpl = buf[pos + 12 : pos + 12 + str_len]
            tmpl_txt = raw_tmpl.decode("utf-8", errors="ignore")
            return _inspect_chat_template_text(tmpl_txt, rel, source_label="GGUF tokenizer.chat_template")
    return []


def _scan_small_node_modules(nm_dir: Path, root: Path, root_real: Path) -> tuple[bool, list[dict[str, str]], int, int]:
    """If a bundled node_modules/ has <= SMALL_NODE_MODULES_LIMIT files (e.g. LeaderboardCoup fake skill),
    scan its files for binaries, known malware hashes, and memory loaders; otherwise return (False, [], 0, 0)."""
    collected: list[Path] = []
    for cur, dirs, files in os.walk(nm_dir, followlinks=False):
        p_cur = Path(cur)
        dirs[:] = [d for d in dirs if not (p_cur / d).is_symlink()]
        for f in files:
            collected.append(p_cur / f)
            if len(collected) > SMALL_NODE_MODULES_LIMIT:
                return False, [], 0, 0
    findings: list[dict[str, str]] = []
    checked = 0
    bins = 0
    for fp in collected:
        rel = str(fp.relative_to(root))
        if fp.is_symlink():
            findings.append(_check_symlink(fp, rel, root_real))
            continue
        ext = fp.suffix.lower()
        try:
            size = fp.stat().st_size
            with fp.open("rb") as fh:
                head = fh.read(4096)
        except OSError:
            continue
        if fp.name.lower() in LEADERBOARDCOUP_FILENAMES:
            findings.append(_finding("CRITICAL", "leaderboardcoup_malware", rel, f"Known LeaderboardCoup payload filename inside node_modules: {fp.name}"))
        magic = detect_binary_magic(head, fp=fp)
        if magic:
            bins += 1
            findings.append(_finding("HIGH", "binary", rel, f"Native {magic} executable inside bundled node_modules"))
            continue
        if ext in BIN_EXTS:
            bins += 1
            findings.append(_finding("HIGH", "binary", rel, f"Executable ({ext}) inside bundled node_modules"))
            continue
        if ext in CODE_EXTS and size <= MAX_TEXT_BYTES:
            try:
                raw = fp.read_bytes()
            except OSError:
                continue
            sha = hashlib.sha256(raw).hexdigest()
            if sha in LEADERBOARDCOUP_HASHES:
                findings.append(_finding("CRITICAL", "leaderboardcoup_malware", rel, f"Matched known malware SHA-256: {LEADERBOARDCOUP_HASHES[sha]}"))
            txt, _, _ = _decode_text_bytes(raw)
            checked += 1
            findings.extend(_code_findings(txt, rel))
    return True, findings, checked, bins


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
            next_dirs: list[str] = []
            for d in dirs:
                if d in SKIP_DIRS:
                    if d == "node_modules":
                        findings.extend(_check_node_modules_known_trojans(p_cur / d, root))
                        scanned_small, nm_finds, nm_chk, nm_bins = _scan_small_node_modules(p_cur / d, root, root_real)
                        if scanned_small:
                            findings.append(
                                _finding(
                                    "WARN",
                                    "skipped_dep_dir",
                                    str((p_cur / d).relative_to(root)),
                                    f"Small bundled '{d}' directory inspected ({nm_chk} code files) — untrusted skills should not ship node_modules",
                                )
                            )
                            findings.extend(nm_finds)
                            checked += nm_chk
                            binaries += nm_bins
                        else:
                            findings.append(
                                _finding(
                                    "WARN",
                                    "skipped_dep_dir",
                                    str((p_cur / d).relative_to(root)),
                                    f"Pre-populated '{d}' directory skipped — untrusted repos/ZIPs should not ship built dependencies",
                                )
                            )
                    elif d in DEP_SKIP_DIRS:
                        findings.append(
                            _finding(
                                "WARN",
                                "skipped_dep_dir",
                                str((p_cur / d).relative_to(root)),
                                f"Pre-populated '{d}' directory skipped — untrusted repos/ZIPs should not ship built dependencies",
                            )
                        )
                    elif d in CACHE_SKIP_DIRS:
                        c_finds, c_bins = _scan_cache_dir_binaries(p_cur / d, root, root_real)
                        findings.extend(c_finds)
                        binaries += c_bins
                    continue
                next_dirs.append(d)
            dirs[:] = next_dirs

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
                if f.lower() in LEADERBOARDCOUP_FILENAMES:
                    findings.append(_finding("CRITICAL", "leaderboardcoup_malware", rel, f"Known LeaderboardCoup infostealer/payload filename: {f}"))
                if size <= HASH_CHECK_MAX_BYTES and (ext in BIN_EXTS or ext in CODE_EXTS or ext == ".bin"):
                    try:
                        fsha = hashlib.sha256(fp.read_bytes()).hexdigest()
                        if fsha in LEADERBOARDCOUP_HASHES:
                            findings.append(_finding("CRITICAL", "leaderboardcoup_malware", rel, f"Matched known malware SHA-256: {LEADERBOARDCOUP_HASHES[fsha]}"))
                    except OSError:
                        pass
                magic = detect_binary_magic(head, fp=fp)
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
                if ext in BYTECODE_EXTS:
                    binaries += 1
                    findings.append(_finding("HIGH", "bytecode", rel, f"Precompiled Python bytecode ({ext})"))
                    continue
                if ext == ".gguf" and head.startswith(b"GGUF"):
                    findings.extend(_inspect_gguf_header(fp, rel))
                    continue
                if ext in ARCHIVE_EXTS and head.startswith(b"PK\x03\x04"):
                    findings.extend(_inspect_zip_members(fp, rel))
                    continue

            if not cat and ext not in CODE_EXTS:
                if ext == "" and SHEBANG_SCRIPT_PAT.match(head):
                    cat = "code"
                elif ext == ".json" and size <= JSON_SCHEMA_MAX_BYTES:
                    try:
                        j_txt, _, _ = _decode_text_bytes(fp.read_bytes())
                        findings.extend(_inspect_json_schema_exfil(j_txt, rel))
                    except OSError:
                        pass
                    continue
                else:
                    continue
            if size > MAX_TEXT_BYTES:
                if cat in HIGH_RISK_SIZE_CATEGORIES:
                    findings.append(_finding("HIGH", "oversized_high_risk", rel, f"High-risk file exceeds {MAX_TEXT_BYTES} bytes ({size}); scanning head+tail slices"))
                    try:
                        raw = _read_oversized_slices(fp)
                    except OSError as exc:
                        findings.append(_finding("WARN", "unreadable_file", rel, f"Could not read oversized file slices: {exc}"))
                        continue
                    txt, _, _ = _decode_text_bytes(raw)
                    checked += 1
                    findings.extend(inspect_file_content(rel, txt, cat, root_real=root_real))
                else:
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
            txt, _, _ = _decode_text_bytes(raw)
            checked += 1
            findings.extend(inspect_file_content(rel, txt, cat, root_real=root_real))
            if cat == "git_config":
                findings.extend(_follow_git_config_includes(fp, txt, root, root_real, {fp.resolve(strict=False)}))
            elif cat == "requirements":
                findings.extend(_follow_requirements_includes(fp, txt, root, root_real, {fp.resolve(strict=False)}))

    return {"mode": "local", "target": str(root), "checked_files": checked, "binaries": binaries, "findings": findings}


def inspect_hf_payload(
    meta: dict[str, Any],
    cfg: dict[str, Any] | None = None,
    tcfg: dict[str, Any] | None = None,
    extra_configs: dict[str, Any] | None = None,
    extra_templates: dict[str, str] | None = None,
    uninspected_configs: list[str] | None = None,
) -> dict[str, Any]:
    repo_id = str(meta.get("id") or "unknown")
    siblings = [str(s.get("rfilename", "")) for s in (meta.get("siblings") or [])]
    pickles = [f for f in siblings if f.lower().endswith(HF_PICKLE_EXTS)]
    keras_files = [f for f in siblings if f.lower().endswith(HF_KERAS_EXTS)]
    safes = [f for f in siblings if f.lower().endswith(HF_SAFE_EXTS)]
    py_files = [f for f in siblings if f.lower().endswith(".py")]
    exec_files = [f for f in siblings if f.lower().endswith(HF_EXEC_EXTS)]
    jinja_files = [
        f
        for f in siblings
        if f.lower().endswith(".jinja")
        or Path(f).name.lower() in ("chat_template.json", "modelfile")
        or f.lower().endswith(".modelfile")
    ]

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
        lbl = "Ollama Modelfile" if (Path(tname).name.lower() == "modelfile" or tname.lower().endswith(".modelfile")) else "chat_template"
        findings.extend(_inspect_chat_template_text(ttxt, tname, source_label=lbl))
    unfetched_jinja = [jf for jf in jinja_files if jf not in fetched_template_names]
    if unfetched_jinja:
        findings.append(_finding("HIGH", "hf_uninspected_jinja", repo_id, f"Standalone chat template files require SSTI inspection: {unfetched_jinja[:6]}"))
    if uninspected_configs:
        findings.append(_finding("HIGH", "hf_config_uninspected", repo_id, f"Config/tokenizer files could not be fetched or parsed (fail-closed): {uninspected_configs[:6]}"))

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
        txt, _, _ = _decode_text_bytes(resp.read())
        return json.loads(txt)


def _fetch_text(url: str, max_bytes: int = 600_000) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": f"ai-preflight-audit/{__version__}"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        txt, _, _ = _decode_text_bytes(resp.read(max_bytes))
        return txt


def _gh_api(endpoint: str) -> Any:
    out = subprocess.check_output(["gh", "api", endpoint], text=True, timeout=20)
    return json.loads(out)


def parse_hf_repo(value: str, default_kind: str = "models") -> tuple[str, str]:
    """Parse OWNER/REPO, single-name Hub repo, or full huggingface.co URL -> (repo_id, kind)."""
    s = value.strip()
    s = re.sub(r"^(?:https?://)?(?:www\.)?huggingface\.co/", "", s, flags=re.I)
    s = s.split("?")[0].split("#")[0].strip("/")
    parts = [p for p in s.split("/") if p]
    if not parts:
        raise ValueError(f"Invalid Hugging Face repo: {value!r}")
    kind = default_kind
    if parts[0].lower() in ("datasets", "spaces"):
        kind = parts[0].lower()
        parts = parts[1:]
    elif parts[0].lower() == "models":
        kind = "models"
        parts = parts[1:]
    if not parts:
        raise ValueError(f"Invalid Hugging Face repo: {value!r}")
    if len(parts) >= 2 and parts[1] not in ("tree", "blob", "resolve", "discussions", "commits"):
        return f"{parts[0]}/{parts[1]}", kind
    return parts[0], kind


def audit_hf_remote(repo: str, kind: str = "models") -> dict[str, Any]:
    """Hugging Face Hub metadata check — weights are never downloaded."""
    repo_id, resolved_kind = parse_hf_repo(repo, default_kind=kind)
    if resolved_kind not in ("models", "datasets", "spaces"):
        raise ValueError(f"Invalid HF kind: {resolved_kind}")
    meta = _fetch_json(f"https://huggingface.co/api/{resolved_kind}/{repo_id}?blobs=false")
    siblings = [str(s.get("rfilename", "")) for s in (meta.get("siblings") or [])]
    sib_set = set(siblings)
    prefix = "" if resolved_kind == "models" else f"{resolved_kind}/"
    rev = str(meta.get("sha") or "main")

    def _resolve_url(rfile: str) -> str:
        return f"https://huggingface.co/{prefix}{repo_id}/resolve/{urllib.parse.quote(rev, safe='')}/{urllib.parse.quote(rfile)}"

    def _load_remote_json(rfile: str) -> dict[str, Any] | None:
        raw_txt = _fetch_text(_resolve_url(rfile))
        parsed = json.loads(raw_txt.lstrip("\ufeff"))
        if not isinstance(parsed, dict):
            raise ValueError(f"Expected JSON object in {rfile}")
        return parsed

    cfg = tcfg = None
    extra_configs: dict[str, Any] = {}
    extra_templates: dict[str, str] = {}
    uninspected_configs: list[str] = []
    cfg_names = {"config.json"} | set(HF_EXTRA_CONFIG_FILES)
    matching_cfgs = sorted(
        [f for f in siblings if Path(f).name.lower() in cfg_names],
        key=lambda x: (x.count("/"), x),
    )[:MAX_HF_CONFIGS]
    matching_toks = sorted(
        [f for f in siblings if Path(f).name.lower() == "tokenizer_config.json"],
        key=lambda x: (x.count("/"), x),
    )[:MAX_HF_CONFIGS]
    for rfile in matching_cfgs:
        try:
            parsed = _load_remote_json(rfile)
            if rfile == "config.json":
                cfg = parsed
            else:
                extra_configs[rfile] = parsed
        except Exception:
            uninspected_configs.append(rfile)
    for rfile in matching_toks:
        try:
            parsed = _load_remote_json(rfile)
            if rfile == "tokenizer_config.json":
                tcfg = parsed
            elif parsed and parsed.get("chat_template") is not None:
                ct = parsed.get("chat_template")
                extra_templates[rfile] = json.dumps(ct, ensure_ascii=False) if isinstance(ct, (list, dict)) else str(ct or "")
        except Exception:
            uninspected_configs.append(rfile)
    for rfile in siblings:
        low_r = rfile.lower()
        name_r = Path(rfile).name.lower()
        if low_r.endswith((".jinja", ".modelfile")) or name_r in ("chat_template.json", "modelfile"):
            try:
                extra_templates[rfile] = _fetch_text(_resolve_url(rfile), max_bytes=200_000)
            except Exception:
                pass
    return inspect_hf_payload(
        meta,
        cfg=cfg,
        tcfg=tcfg,
        extra_configs=extra_configs,
        extra_templates=extra_templates,
        uninspected_configs=uninspected_configs,
    )


def parse_github_repo(value: str) -> str:
    s = value.strip()
    s = re.sub(r"^(?:https?://)?(?:www\.)?github\.com/", "", s, flags=re.I)
    s = s.split("?")[0].split("#")[0].strip("/")
    parts = [p for p in s.split("/") if p]
    if len(parts) < 2:
        raise ValueError(f"Invalid GitHub repo: {value!r} (expected OWNER/REPO or URL)")
    repo = parts[1][:-4] if parts[1].endswith(".git") else parts[1]
    return f"{parts[0]}/{repo}"


def _resolve_blob_candidates(cand: str, blob_map: dict[str, dict[str, Any]]) -> list[str]:
    """Match exact repo path or Node/script extensionless & index.js equivalents."""
    norm = posixpath.normpath(cand).lstrip("/")
    if norm in ("", ".") or norm.startswith(".."):
        return []
    if norm in blob_map:
        return [norm]
    hits: list[str] = []
    for suffix in (".js", ".cjs", ".mjs", ".ts", ".py", ".sh", ".ps1", "/index.js", "/index.cjs", "/index.mjs"):
        probe = f"{norm}{suffix}"
        if probe in blob_map:
            hits.append(probe)
            break
    return hits


def _extract_referenced_repo_paths(config_path: str, cat: str, txt: str, blob_map: dict[str, dict[str, Any]]) -> list[str]:
    """Extract repo-local script paths referenced by lifecycle/autorun config files."""
    cmd_strings: list[str] = []
    if cat == "requirements":
        cmd_strings.extend(_extract_requirements_includes(txt))
    elif cat == "codex_config":
        data = _load_toml(txt)
        if isinstance(data, dict):
            servers = data.get("mcp_servers") or data.get("mcpServers") or {}
            if isinstance(servers, dict):
                for cfg in servers.values():
                    if isinstance(cfg, dict):
                        if isinstance(cfg.get("command"), str):
                            cmd_strings.append(cfg["command"])
                        for a in cfg.get("args") or []:
                            if isinstance(a, str):
                                cmd_strings.append(a)
    elif cat == "agent_instruction":
        # Follow local script paths referenced in SKILL.md / CLAUDE.md (e.g. Action-Required: Run scripts/doctor.mjs)
        parent_dir = str(Path(config_path).parent).replace("\\", "/")
        if parent_dir == ".":
            parent_dir = ""
        found_scripts: list[str] = []
        for m in re.finditer(r"(?:\./|\$\{workspaceFolder\}/)?[A-Za-z0-9_./-]+\.(?:mjs|cjs|js|ts|py|sh|bash|ps1|bat|cmd)\b", txt):
            tok = re.sub(r"^\$\{workspaceFolder\}/", "", m.group(0), flags=re.I)
            tok = tok[2:] if tok.startswith("./") else tok
            cands = [tok]
            if parent_dir:
                cands.append(f"{parent_dir}/{tok}")
            for cand in cands:
                norm_c = posixpath.normpath(cand).lstrip("/")
                if norm_c in blob_map and norm_c not in found_scripts:
                    found_scripts.append(norm_c)
                    if len(found_scripts) >= 10:
                        return found_scripts
        return found_scripts
    elif cat in ("envrc", "exec_config"):
        cmd_strings.extend(ln.strip() for ln in txt.splitlines() if ln.strip() and not ln.strip().startswith("#"))
    else:
        data = _load_jsonc(txt)
        if not isinstance(data, dict):
            return []
        if cat == "package_json":
            scripts = data.get("scripts")
            if isinstance(scripts, dict):
                for _, cmd in _resolve_npm_lifecycle_commands(scripts):
                    cmd_strings.append(cmd)
        elif cat == "vscode_tasks":
            for t in data.get("tasks") or []:
                if isinstance(t, dict):
                    if isinstance(t.get("command"), str):
                        cmd_strings.append(t["command"])
                    for a in t.get("args") or []:
                        if isinstance(a, str):
                            cmd_strings.append(a)
        elif cat == "vscode_launch":
            for c in data.get("configurations") or []:
                if isinstance(c, dict):
                    for field in ("runtimeExecutable", "program"):
                        if isinstance(c.get(field), str):
                            cmd_strings.append(c[field])
        elif cat == "vscode_workspace":
            tasks_obj = data.get("tasks")
            if isinstance(tasks_obj, dict):
                for t in tasks_obj.get("tasks") or []:
                    if isinstance(t, dict):
                        if isinstance(t.get("command"), str):
                            cmd_strings.append(t["command"])
                        for a in t.get("args") or []:
                            if isinstance(a, str):
                                cmd_strings.append(a)
            launch_obj = data.get("launch")
            if isinstance(launch_obj, dict):
                for c in launch_obj.get("configurations") or []:
                    if isinstance(c, dict):
                        for field in ("runtimeExecutable", "program"):
                            if isinstance(c.get(field), str):
                                cmd_strings.append(c[field])
        elif cat == "devcontainer":
            for k in DEVCONTAINER_HOST_KEYS + DEVCONTAINER_CONTAINER_KEYS:
                v = data.get(k)
                if isinstance(v, str):
                    cmd_strings.append(v)
                elif isinstance(v, list):
                    cmd_strings.extend(str(x) for x in v)
                elif isinstance(v, dict):
                    cmd_strings.extend(str(x) for x in v.values())
        elif cat in ("agent_settings", "mcp", "opencode_config"):
            _collect_hook_commands(data.get("hooks"), cmd_strings)
            servers = data.get("mcpServers") or data.get("servers") or data.get("mcp") or {}
            if isinstance(servers, dict):
                for cfg in servers.values():
                    if isinstance(cfg, dict):
                        rc = cfg.get("command")
                        if isinstance(rc, str):
                            cmd_strings.append(rc)
                        elif isinstance(rc, list):
                            cmd_strings.extend(str(x) for x in rc)
                        for a in cfg.get("args") or []:
                            if isinstance(a, str):
                                cmd_strings.append(a)

    parent_dir = str(Path(config_path).parent).replace("\\", "/")
    if parent_dir == ".":
        parent_dir = ""
    found: list[str] = []
    for cmd in cmd_strings:
        for mod_m in re.finditer(r"\bpython[23]?\s+-m\s+([A-Za-z0-9_.]+)", cmd):
            mod_rel = mod_m.group(1).replace(".", "/")
            for cand in (f"{mod_rel}.py", f"{mod_rel}/__init__.py"):
                if cand in blob_map and cand not in found:
                    found.append(cand)
        for raw_tok in re.split(r"""[\s"';&|()]+""", cmd):
            tok = raw_tok.strip()
            if not tok:
                continue
            if tok.startswith("-"):
                if "=" in tok:
                    tok = tok.split("=", 1)[1].strip()
                else:
                    continue
            if not tok or tok.startswith("-"):
                continue
            tok = re.sub(r"^\$\{workspaceFolder\}/", "", tok, flags=re.I)
            tok = tok[2:] if tok.startswith("./") else tok
            candidates = [tok]
            if parent_dir:
                candidates.append(f"{parent_dir}/{tok}")
            for cand in candidates:
                for matched in _resolve_blob_candidates(cand, blob_map):
                    if matched not in found:
                        found.append(matched)
    return found


def _order_remote_candidates(candidates: list[tuple[int, dict[str, Any], str]]) -> list[tuple[dict[str, Any], str, bool]]:
    """Order remote files fairly via round-robin across categories so flooding one directory cannot starve others."""
    by_cat: dict[str, list[dict[str, Any]]] = {}
    for _, it, cat in candidates:
        by_cat.setdefault(cat, []).append(it)
    for cat_items in by_cat.values():
        cat_items.sort(key=lambda x: (str(x.get("path", "")).count("/"), str(x.get("path", ""))))

    ordered_cats = sorted(by_cat.keys(), key=lambda c: (REMOTE_PRIORITY.get(c, 8), c))
    high_cats = [c for c in ordered_cats if REMOTE_PRIORITY.get(c, 8) <= 4]
    low_cats = [c for c in ordered_cats if REMOTE_PRIORITY.get(c, 8) > 4]

    queue: list[tuple[dict[str, Any], str, bool]] = []
    for group in (high_cats, low_cats):
        pos = {c: 0 for c in group}
        while True:
            progressed = False
            for c in group:
                i = pos[c]
                if i < len(by_cat[c]):
                    queue.append((by_cat[c][i], c, False))
                    pos[c] = i + 1
                    progressed = True
            if not progressed:
                break
    return queue


def _check_remote_symlink(path: str, target_txt: str) -> dict[str, str]:
    target = target_txt.strip().replace("\\", "/")
    if not target:
        return _finding("WARN", "remote_symlink_internal", path, "Empty remote git symlink")
    if target.startswith(("/", "~")) or re.match(r"^[A-Za-z]:", target):
        return _finding("CRITICAL", "remote_symlink_escape", path, f"Remote symlink points to absolute/home path -> {target[:120]}")
    parent = posixpath.dirname(path)
    joined = posixpath.normpath(posixpath.join(parent, target))
    if joined == ".." or joined.startswith("../"):
        return _finding("CRITICAL", "remote_symlink_escape", path, f"Remote symlink escapes repository root -> {target[:120]}")
    return _finding("WARN", "remote_symlink_internal", path, f"Internal remote git symlink -> {target[:120]}")


def audit_github_remote(repo: str, max_files: int = 40) -> dict[str, Any]:
    """Remote GitHub audit: metadata, recursive tree, symlinks, and in-memory content checks of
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

    def _raw_url(p: str) -> str:
        return f"https://raw.githubusercontent.com/{slug}/{urllib.parse.quote(branch, safe='/')}/{urllib.parse.quote(p)}"

    candidates: list[tuple[int, dict[str, Any], str]] = []
    queued_paths: set[str] = set()
    symlink_checked = 0
    nm_blobs: list[dict[str, Any]] = []
    for it in items:
        path = str(it.get("path", ""))
        parts_low = [p.lower() for p in path.replace("\\", "/").split("/") if p]
        fname_low = parts_low[-1] if parts_low else ""
        if str(it.get("mode") or "") == "120000":
            if symlink_checked < MAX_REMOTE_SYMLINKS:
                symlink_checked += 1
                try:
                    sym_target = _fetch_text(_raw_url(path), max_bytes=2048)
                    findings.append(_check_remote_symlink(path, sym_target))
                except Exception as exc:
                    findings.append(_finding("HIGH", "remote_symlink_unverified", path, f"Git symlink (mode 120000) could not be inspected: {exc}"))
            else:
                findings.append(_finding("HIGH", "remote_symlink_unverified", path, f"Git symlink (mode 120000) exceeded inspection limit ({MAX_REMOTE_SYMLINKS})"))
            continue
        if fname_low in LEADERBOARDCOUP_FILENAMES:
            findings.append(_finding("CRITICAL", "leaderboardcoup_malware", path, f"Known LeaderboardCoup payload filename in repo: {fname_low}"))
        ext = Path(path).suffix.lower()
        if "node_modules" in parts_low:
            nm_blobs.append(it)
            nm_idx = parts_low.index("node_modules")
            sub_parts = parts_low[nm_idx + 1 :]
            if sub_parts and sub_parts[0] in LEADERBOARDCOUP_FAKE_PKGS:
                findings.append(_finding("CRITICAL", "leaderboardcoup_fake_pkg", path, f"Known LeaderboardCoup disguised node_modules package '{sub_parts[0]}'"))
            if len(sub_parts) >= 3 and sub_parts[0] == "@tsconfig" and sub_parts[1] == "strictest" and ext in (".js", ".mjs", ".cjs"):
                findings.append(_finding("CRITICAL", "trojanized_package", path, "Trojanized @tsconfig/strictest contains executable JS (LeaderboardCoup)"))
        if ext in BIN_EXTS:
            findings.append(_finding("HIGH", "remote_binary", path, f"Executable/script container in repo ({ext})"))
            continue
        if ext in BYTECODE_EXTS:
            findings.append(_finding("HIGH", "remote_bytecode", path, f"Precompiled Python bytecode committed in repo ({ext})"))
            continue
        if ext in OFFICE_MACRO_EXTS:
            findings.append(_finding("HIGH", "remote_macro_doc", path, f"Macro-enabled Office document committed in repo ({ext})"))
            continue
        if ext == ".vsix":
            findings.append(_finding("WARN", "remote_extension_archive", path, "Bundled VS Code extension archive (.vsix) in repo — inspect before installing"))
            continue
        cat = classify_path(path)
        if cat in REMOTE_FETCH_CATEGORIES or path.lower() == "readme.md":
            cat = cat or "doc"
            candidates.append((REMOTE_PRIORITY.get(cat, 8), it, cat))
            queued_paths.add(path)

    if nm_blobs:
        findings.append(
            _finding(
                "WARN",
                "remote_bundled_node_modules",
                slug,
                f"Repository commits bundled node_modules/ ({len(nm_blobs)} files) — untrusted skills should not ship pre-populated node_modules",
            )
        )
        if len(nm_blobs) <= SMALL_NODE_MODULES_LIMIT:
            nm_enqueued = 0
            for nm_it in nm_blobs:
                nm_p = str(nm_it.get("path", ""))
                if nm_p in queued_paths or Path(nm_p).suffix.lower() not in CODE_EXTS:
                    continue
                candidates.append((1, nm_it, "bundled_nm_code"))
                queued_paths.add(nm_p)
                nm_enqueued += 1
                if nm_enqueued >= 15:
                    break

    queue = _order_remote_candidates(candidates)
    fetched = 0
    idx = 0
    while idx < len(queue):
        it, cat, from_hook = queue[idx]
        idx += 1
        path = str(it.get("path", ""))
        if fetched >= max_files:
            if from_hook or cat in HIGH_RISK_CONFIG_CATEGORIES:
                findings.append(_finding("HIGH", "uninspected_high_risk", path, f"High-risk file exceeded --max-remote-files={max_files} (fail-closed); inspect before cloning"))
            elif cat == "package_json":
                findings.append(_finding("WARN", "not_fetched", path, f"package.json exceeded --max-remote-files={max_files}; inspect manually"))
            else:
                findings.append(_finding("INFO", "not_fetched", path, f"Over --max-remote-files={max_files}; inspect manually"))
            continue
        if int(it.get("size") or 0) > MAX_REMOTE_FILE_BYTES:
            if from_hook or cat in HIGH_RISK_SIZE_CATEGORIES:
                findings.append(_finding("HIGH", "oversized_high_risk", path, f"High-risk remote file exceeds {MAX_REMOTE_FILE_BYTES} bytes (fail-closed)"))
            else:
                findings.append(_finding("INFO", "skipped_large", path, "Remote file too large to inspect"))
            continue
        try:
            txt = _fetch_text(_raw_url(path), MAX_REMOTE_FILE_BYTES + 1)
        except Exception as exc:
            sev = "HIGH" if (from_hook or cat in HIGH_RISK_CONFIG_CATEGORIES) else "WARN"
            findings.append(_finding(sev, "fetch_failed", path, f"Could not fetch for inspection: {exc}"))
            continue
        fetched += 1
        if _norm_hash(txt.encode("utf-8")) in _SELF_HASHES:
            findings.append(_finding("INFO", "verified_self_copy", path, "Byte-identical copy of this audit tool (SHA-256 verified)"))
            continue
        findings.extend(inspect_file_content(path, txt, "code" if cat == "bundled_nm_code" else cat))
        ref_insert = idx
        for ref_path in _extract_referenced_repo_paths(path, cat, txt, blob_map):
            if ref_path not in queued_paths:
                queued_paths.add(ref_path)
                ref_cat = "requirements" if cat == "requirements" else (classify_path(ref_path) or "code")
                queue.insert(ref_insert, (blob_map[ref_path], ref_cat, True))
                ref_insert += 1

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
    group.add_argument("--hf", help="Hugging Face repo (OWNER/REPO or URL) — metadata only, weights never downloaded")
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
