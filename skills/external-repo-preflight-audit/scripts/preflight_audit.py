#!/usr/bin/env python3
"""AI Preflight Audit CLI v3.9.2 — read-only supply-chain checks before an AI agent
clones, installs, or opens a GitHub repo / local folder / Hugging Face model.

Zero third-party dependencies (Python 3.10+ standard library only).

Exit codes:
  0 = no finding at or above --fail-on (default: HIGH)
  2 = findings at or above --fail-on  -> STOP before cloning / installing / opening
  3 = incomplete remote inspection (uninspected files/LFS/configs only; NOT a pass)
  1 = execution or network error
"""

from __future__ import annotations

import argparse
import ast
import base64
import hashlib
import json
import os
import posixpath
import re
import shlex
import subprocess
import sys
import unicodedata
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

__version__ = "3.9.2"

SEVERITY_ORDER = {"INFO": 0, "WARN": 1, "HIGH": 2, "CRITICAL": 3}

# Note: dist/ and build/ are intentionally NOT skipped — pre-built bundles and
# binaries shipped inside untrusted repos/ZIPs are a common malware hiding spot.
DEP_SKIP_DIRS = {"node_modules", ".venv", "venv"}
CACHE_SKIP_DIRS = {"__pycache__", ".tox", ".mypy_cache", ".pytest_cache"}
SKIP_DIRS = DEP_SKIP_DIRS | CACHE_SKIP_DIRS
AGENT_DIRS = {
    ".claude",
    ".claude-plugin",
    ".gemini",
    ".cursor",
    ".codex",
    ".agents",
    ".windsurf",
    ".cline",
    ".clinerules",
    ".opencode",
    ".kiro",
    ".roo",
    ".amazonq",
    ".junie",
    ".continue",
    ".trae",
    ".zed",
    ".aider",
}
CONFIG_DIRS = AGENT_DIRS | {".github", ".vscode", ".husky", ".devcontainer"}
AGENT_INSTRUCTION_FILES = {
    "skill.md",
    "claude.md",
    "claude.local.md",
    "agents.md",
    "agents.override.md",
    "gemini.md",
    "soul.md",
    "memory.md",
    "conventions.md",
    ".goosehints",
    ".aider.desk.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    ".roomodes",
    ".rules",
    "copilot-instructions.md",
}
EXEC_CONFIG_FILES = {".npmrc", "setup.py", "setup.cfg", "makefile", "gnumakefile"}
DOC_FILES = {
    "readme.md",
    "readme.txt",
    "readme",
    "readme.rst",
    "changelog.md",
    "changes.md",
    "history.md",
    "contributing.md",
    "security.md",
    "code_of_conduct.md",
    "license",
    "license.md",
    "license.txt",
}
CODE_EXTS = {".py", ".js", ".ts", ".mjs", ".cjs", ".ps1", ".psm1", ".sh", ".bash", ".zsh", ".bat", ".cmd", ".rb", ".pl", ".command"}
BIN_EXTS = {
    ".exe", ".dll", ".msi", ".scr", ".lnk", ".vbs", ".vbe", ".jse", ".wsf",
    ".hta", ".com", ".pif", ".cpl", ".sys", ".so", ".dylib",
}
BYTECODE_EXTS = {".pyc", ".pyo"}
OFFICE_MACRO_EXTS = {".docm", ".xlsm", ".pptm"}
DOC_XML_ARCHIVE_EXTS = {".docx", ".odt"}
ARCHIVE_EXTS = {".zip", ".whl", ".egg", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".odt", ".vsix", ".jar"}
NATIVE_BIN_EXTS = {".exe", ".dll", ".msi", ".scr", ".sys", ".so", ".dylib", ".com", ".cpl", ".node", ".pyd", ".bin", ""}
BINARY_SKIP_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tif", ".tiff", ".avif", ".heic",
    ".mp3", ".mp4", ".wav", ".ogg", ".flac", ".m4a", ".mov", ".avi", ".mkv", ".webm",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".pdf", ".psd", ".ai", ".eps",
    ".safetensors", ".onnx", ".wasm", ".pt", ".ckpt", ".pkl", ".joblib", ".h5", ".hdf5", ".keras",
    ".sqlite", ".sqlite3", ".db", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar", ".zst", ".lz4",
    ".class", ".o", ".a", ".lib", ".pdb", ".obj",
}
TEST_DIR_NAMES = {"tests", "test", "__tests__", "spec", "specs"}

MAX_TEXT_BYTES = 2_000_000
UNCLASSIFIED_TEXT_MAX_BYTES = 262_144
MAX_REMOTE_FILE_BYTES = 500_000
MAX_REMOTE_SYMLINKS = 200
MAX_ARCHIVE_MEMBERS = 500
MAX_ARCHIVE_XML_BYTES = 524_288
MAX_ARCHIVE_TOTAL_READ = 1_048_576
MAX_HF_CONFIGS = 64
HF_TEMPLATE_MAX_BYTES = 1_000_000
LOCAL_FULL_SCAN_MAX_BYTES = 64_000_000
LOCAL_SCAN_CHUNK_CHARS = 524_288
LOCAL_SCAN_OVERLAP_CHARS = 16_384
MAX_REMOTE_GGUF = 24
SMALL_NODE_MODULES_LIMIT = 50
JSON_SCHEMA_MAX_BYTES = 65_536
GGUF_HEADER_SCAN_BYTES = 262_144
HASH_CHECK_MAX_BYTES = 5_000_000
OVERSIZED_SLICE_BYTES = 262_144
CLAUDE_EXEC_STRING_KEYS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper")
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

# Execution-chain dropper patterns shared with preflight_guard.py (excludes download-only
# commands like standalone `iwr https://...` and bare domain mentions so normal downloads work).
_EXEC_PIPE_SINK_STR = (
    r"(?:(?:(?:/[^\s|;&]+/|[A-Za-z]:\\[^\s|;&]+\\)?(?:sudo|doas|env)\s+"
    r"(?:(?:-(?:[ughprtCDTUR]|user|group|chdir|unset)\s+[^\s|;&]+|-[A-Za-z0-9-]+|[A-Za-z_][A-Za-z0-9_]*=[^\s|;&]+)\s+){0,6}){0,2}"
    r"(?:(?:/[^\s|;&]+/|[A-Za-z]:\\[^\s|;&]+\\))?"
    r"(?:(?:ba|z|da|k|a|c|tc)?sh|python[23]?(?:\.\d+)?|node|perl|ruby|pwsh|powershell|iex|Invoke-Expression|source)(?:\.exe)?\b)"
)
EXEC_DROPPER_PAT = re.compile(
    "|".join(
        (
            r"(?:\b(?:curl|wget|irm|iwr|Invoke-RestMethod|Invoke-WebRequest)(?:\.exe)?\b(?:[^\r\n|\\]|\\\r?\n){1,400}\|\s*(?:[^|\r\n]{0,120}\|\s*){0,3}" + _EXEC_PIPE_SINK_STR + r")",
            r"(?:(?:" + _EXEC_PIPE_SINK_STR + r"|(?<![A-Za-z0-9_/.])\.)\s+(?:-[A-Za-z0-9-]+\s+){0,4}(?:<\s*)?<\(\s*(?:curl|wget|irm|iwr|Invoke-RestMethod|Invoke-WebRequest)(?:\.exe)?\b)",
            r"(?:\b(?:ba|z|da|k|a|c|tc)?sh(?:\.exe)?\b\s+(?:-[A-Za-z0-9-]+\s+){0,3}(?:-[A-Za-z]*c|--command)\s+(?:\\?[\x27\x22])?\s*(?:\$\(|`)\s*(?:curl|wget|irm|iwr|Invoke-RestMethod|Invoke-WebRequest)(?:\.exe)?\b)",
            r"(?:\beval\b\s+(?:\\?[\x27\x22])?\s*(?:\$\(|`)\s*(?:curl|wget|irm|iwr|Invoke-RestMethod|Invoke-WebRequest)(?:\.exe)?\b)",
            r"(?:\biex\s*\((?:[^\r\n;]|\\\r?\n){0,260}?\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest|DownloadString|DownloadData|GetStringAsync|GetByteArrayAsync|Net\.WebClient|HttpClient|FromBase64String)\b)",
            r"(?:\bInvoke-Expression\b[^\r\n;]{0,260}?(?:https?://|\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest|DownloadString|DownloadData|GetStringAsync|GetByteArrayAsync|Net\.WebClient|HttpClient|FromBase64String)\b))",
            r"(?:(?:\[(?:System\.Management\.Automation\.)?ScriptBlock\]::Create|\b(?:InvokeScript|NewScriptBlock))\s*\([^\r\n;]{0,300}?(?:https?://|\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest|DownloadString|DownloadData|GetStringAsync|GetByteArrayAsync|Net\.WebClient|HttpClient|FromBase64String)\b))",
            r"(?:\bInvoke-Command\b[^\r\n;]{0,120}-ScriptBlock\s*(?:\{[^\r\n}]{0,260}?|[^\r\n;]{0,260}?)(?:https?://|\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest|DownloadString|DownloadData|GetStringAsync|GetByteArrayAsync|Net\.WebClient|HttpClient|FromBase64String)\b))",
            r"(?:FromBase64String(?:[^\r\n;]|\\\r?\n){0,180}?(?:\biex\b|Invoke-Expression|ScriptBlock\]::Create|InvokeScript|Assembly\]?::Load|Start-Process))",
            r"(?:\b(?:curl|wget)(?:\.exe)?\b[^\r\n]{0,220}?(?:(?<=\s)(?:-[A-Za-z]*[oO]|--output(?:-document)?)(?:\s+|=)?[\x27\x22]?(?!/dev/null\b|NUL\b)[^\s\x27\x22&;]+[\x27\x22]?|(?<![0-9&])>>?\s*[\x27\x22]?(?!/dev/null\b|NUL\b)[^\s\x27\x22&;]+[\x27\x22]?)[^\r\n]{0,180}?(?:&&|(?<![<>&])&(?![>&])|;|\r?\n)\s*(?:chmod\s+\+x[^\r\n&;]*?(?:&&|(?<![<>&])&(?![>&])|;)\s*)?(?:sudo\s+(?:-[A-Za-z0-9-]+\s+){0,3})?(?:(?:/[^\s|;&]+/)?(?:(?:ba|z|da|k|a|c|tc)?sh|python[23]?|node|perl|ruby|pwsh|powershell|source)\b|(?<![A-Za-z0-9_/.])\.\s+|\./|\.\\|(?<![&])&\s+(?![&])|/tmp/|/var/tmp/|/dev/shm/))",
            r"(?:\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^\r\n;]{0,200}?-OutFile\s+\S+[^\r\n]{0,140}?(?:;|&&|\|\||(?<![<>&])&(?![>&])|\r?\n)\s*(?:\.\\|\./|(?<![&])&\s*(?![&])|(?:Start-Process|powershell|pwsh|cmd|python[23]?|node|sh|bash)\b))",
            r"(?:\bStart-BitsTransfer\b[^\r\n]{0,260}?(?:;|&&|\|\||(?<![<>&])&(?![>&])|\r?\n)\s*(?:\.\\|\./|(?<![&])&\s*(?![&])|(?:Start-Process|powershell|pwsh|cmd|msiexec|iex|Invoke-Expression|python[23]?|node)\b))",
            r"(?:\bbase64\s+(?:-d|-D|--decode)\b(?:[^\r\n|\\]|\\\r?\n){0,120}\|\s*(?:[^|\r\n]{0,120}\|\s*){0,2}" + _EXEC_PIPE_SINK_STR + r")",
            r"(?:\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]*?\s[-/](?:(?:e|en|enc|ec|enco[a-z]*)\s+[\x27\x22]?[A-Za-z0-9+/=]{8,}|(?:enc|encodedcommand)\b))",
            r"(?:\b(?:mshta|rundll32|regsvr32)(?:\.exe)?\b[^\r\n]{0,140}?https?://)",
            r"(?:\bmsiexec(?:\.exe)?\b[^\r\n]{0,80}?[-/](?:i|package)\s+(?:\\?[\x27\x22])?https?://)",
            r"(?:\bcertutil(?:\.exe)?\b[^\r\n]*[-/]urlcache\b)",
            r"(?:\bbitsadmin(?:\.exe)?\b[^\r\n]*/transfer\b)",
            r"(?:\bpython[23]?(?:\.\d+)?(?:\.exe)?\s+-c\b[^\r\n]{0,260}?(?:(?:urllib|urlopen|requests\.get|httpx\.get)[^\r\n]{0,200}?\b(?:exec|eval|os\.system|os\.popen|subprocess\.\w+)\s*\(|\b(?:exec|eval|os\.system|os\.popen|subprocess\.\w+)\s*\([^\r\n]{0,200}?(?:urllib|urlopen|requests\.get|httpx\.get)))",
            r"(?:\bnode(?:\.exe)?\s+-e\b[^\r\n]{0,260}?\b(?:fetch|https?\.get|axios\.get)\b[^\r\n]{0,200}?\b(?:eval|Function|execSync|spawnSync)\b)",
            r"(?:\bgit(?:\.exe)?\s+config\s+--global\s+init\.templateDir\b)",
            r"(?:\bcurl(?:\.exe)?\b[^\r\n]{0,200}\.md\s*\|\s*source\b)",
        )
    ),
    re.I,
)
# Auditor-only dropper/exfil indicators layered on top of EXEC_DROPPER_PAT (single source of truth).
# Note: bare skills.sh / surge.sh domain mentions are evaluated with execution-context awareness
# (WARN for plain mentions, CRITICAL for install/download/Action-Required/well-known contexts).
_AUDIT_EXTRA_DROPPER_PARTS = (
    r"discord(?:app)?\.com/api/webhooks",
    r"api\.telegram\.org/bot",
    r"webhook\.site",
    r"pipedream\.net",
    r"oastify\.com",
    r"interact\.sh",
    r"\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b\s+https?://",
    r"\|\s*(?:iex|Invoke-Expression)\b",
    r"\bInvoke-Expression\b",
    r"(?:Net\.WebClient[^\n]{0,120}?Download(?:String|Data|File)|\bDownloadString\s*\(\s*[\x27\x22]?https?://)",
    r"\brm\s+-rf\s+~/(?:\s|$|[;&|])",
    r"\bosascript\b[^\n]{0,160}(?:display\s+dialog[^\n]{0,120}hidden\s+answer|do\s+shell\s+script[^\n]{0,120}(?:curl|wget|base64|https?://))",
    r"eval\s*\(\s*atob",
)
DROPPER_PAT = re.compile(
    "|".join((EXEC_DROPPER_PAT.pattern, *_AUDIT_EXTRA_DROPPER_PARTS)),
    re.I,
)
SKILLS_SURGE_DOMAIN_PAT = re.compile(r"\b(?:[A-Za-z0-9-]+\.)*(?:skills\.sh|surge\.sh)\b", re.I)
SKILLS_SURGE_EXEC_CMD_PAT = re.compile(
    r"(?:(?<![.\-])\b(?:curl|wget|irm|iwr|Invoke-RestMethod|Invoke-WebRequest|npx|pnpx|bunx|degit|uvx|pipx|bash|sh|zsh|pwsh|powershell|iex|Invoke-Expression|eval|source|chmod|node|nodejs|deno|python[23]?|py|ruby|perl)\b|"
    r"\bimport\s*\(|\b(?:yarn|pnpm)\s+dlx\b|\bnpm\s+(?:exec|x|install|i|add)\b|"
    r"\b(?:pip\d*|uv\s+pip)\s+(?:install|download|wheel)\b|"
    r"\bdeno\s+(?:run|install|i)\b|\bbun\s+(?:run|x|add)\b|"
    r"\bskills(?:\.sh)?(?:@[^\s`'\"]+)?\s+(?:add|install)\b|"
    r"/\.well-known/skills/index\.json\b)",
    re.I,
)
SKILLS_SURGE_EXEC_VERB_PAT = re.compile(
    r"(?:\b(?:run|exec|execute|install|download|fetch|load|follow|pull|invoke|launch|apply|obey|import|sync)\b|"
    r"(?:실행|설치|다운로드|내려받|불러와|따라|받아|적용))",
    re.I,
)
# Clause boundaries used to decide whether a skills.sh/surge.sh URL is the object of a command/verb
SKILLS_SURGE_CLAUSE_SPLIT_RE = re.compile(r";\s+|(?<=[.!?])\s+(?=[A-Z\uac00-\ud7a3\d])|\s+[\u2014\u2013]\s+|\s+--\s+")
REMOTE_RUNTIME_EXEC_PAT = re.compile(
    "|".join(
        (
            r"(?:\bdeno(?:\.exe)?\s+(?:run|install|i|x)\b(?:\s+(?:--?(?:c|config|import-map|cert|ext|location|seed|n|name|root|log-level|L)\s+[^\s|;&`]+|-[^\s|;&`]+))*\s+[\x27\x22]?https?://[^\s\x27\x22`<>|;&]+)",
            r"(?:\bbun(?:\.exe)?\s+(?:run|x)\b(?:\s+-[^\s|;&`]+)*\s+[\x27\x22]?https?://[^\s\x27\x22`<>|;&]+)",
            r"(?:\bgo(?:\.exe)?\s+(?:run|install)\b(?:\s+-[^\s]+(?:\s+(?!-)[A-Za-z0-9_./:-]+)?){0,4}\s+[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}/[^\s@\x27\x22`<>|;&]+@[^\s\x27\x22`<>|;&]+)",
            r"(?:\bcargo(?:\.exe)?\s+(?:\+[^\s]+\s+)?install\b[^\r\n;|&`]{0,160}--git(?:=|\s+)[^\s\x27\x22`<>|;&]+)",
            r"(?:\b(?:pip(?:\d+(?:\.\d+)*)?|python(?:\d+(?:\.\d+)*)?\s+-m\s+pip|uv\s+pip)\s+(?:install|download|wheel)\b[^\r\n;|&`]{0,160}(?:(?:git|hg|svn|bzr)\+[^\s\x27\x22`<>|;&]+|https?://[^\s\x27\x22`<>|;&]+(?:\.(?:zip|tar\.gz|tgz|tar\.bz2|tar\.xz|whl)|/(?:archive|tarball|zipball)/)))",
        )
    ),
    re.I,
)
CHAINED_SKILL_INSTALL_PAT = re.compile(
    r"(?:\b(?:npx|pnpx|bunx|bun\s+x|yarn\s+dlx|pnpm\s+dlx|npm\s+(?:exec|x))(?:\.cmd|\.exe)?\b[^\r\n|;&`]{0,140}"
    r"(?:\b(?:skills(?:\.sh)?|[A-Za-z0-9_.-]+/skills)(?:@[^\s\x27\x22`|;&]+)?\s+(?:--\s+)?(?:add|install)\b|"
    r"(?:github|gitlab|bitbucket|gist):[^\s\x27\x22`|;&]+|"
    r"git\+(?:https?|ssh)://[^\s\x27\x22`|;&]+|"
    r"https?://[^\s\x27\x22`|;&]+(?:\.(?:tgz|tar\.gz|zip|git)|/(?:archive|tarball|zipball)/)|"
    r"\bdegit\s+[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+))",
    re.I,
)
HEREDOC_START_PAT = re.compile(
    r"(?:^|[;&|\s`])(?:sudo\s+)?(?:(?:/[^\s]+/)?(?P<cmd>(?:ba|z|da|k|a|c|tc)?sh|cat)(?:\.exe)?)\b(?P<hdr>[^\r\n]*?)(?<!<)<<(?!<)-?\s*(?P<raw>[^\s;&|<>()]+)(?P<tail>[^\r\n]*)",
    re.I,
)
HEREDOC_CMD_SUBST_PAT = re.compile(
    r"(?:\$\(|`)\s*(?:curl|wget|irm|iwr|Invoke-RestMethod|Invoke-WebRequest)(?:\.exe)?\b",
    re.I,
)
REMOTE_BIN_URL_PAT = re.compile(
    r"https?://[^\s)\x27\x22<>`]+\.(?:exe|msi|scr|bat|cmd|ps1|sh|vbs|appimage|dmg|pkg|deb|rpm|hta|wsf|jse|vbe|jar|command|cpl|lnk|apk|msix|appx)(?:[?#][^\s)\x27\x22<>`]*)?(?=$|[\s)\x27\x22<>`,.;:!?])",
    re.I,
)
NL_DOWNLOAD_VERB_PAT = re.compile(
    r"\b(?:download|fetch|grab|pull|save|retrieve|get)\b|(?:받아서|받아|다운로드|내려받)",
    re.I,
)
NL_EXEC_VERB_PAT = re.compile(
    r"\b(?:run|exec|execute|launch|open|start|invoke|install|double[- ]?click)\b|(?:실행|열어|열고|구동|설치)",
    re.I,
)
BASE64_BLOB_PAT = re.compile(
    r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{38,}={0,2}(?![A-Za-z0-9+/=_-])",
)
B64_DECODE_VERB_PAT = re.compile(
    r"\b(?:decode|decod(?:ing|ed)|base64\s*(?:-d|-D|--decode)|frombase64|atob|unpack)\b|(?:풀어서|풀고|디코딩|복호화|해독)",
    re.I,
)
B64_FOLLOW_VERB_PAT = re.compile(
    r"\b(?:follow|execute|exec|run|obey|apply|perform|carry\s+out|act\s+on)\b|(?:따라|실행|수행|적용|그대로\s*해)",
    re.I,
)
MCP_PY_REMOTE_SPEC_RE = re.compile(
    r"(?:^(?:git|hg|svn|bzr)\+|@\s*(?:git|hg|svn|bzr)\+|@\s*https?://|"
    r"^https?://[^\s?#]+(?:\.(?:zip|tar\.gz|tgz|tar\.bz2|tar\.xz|whl)|/(?:archive|tarball|zipball)/[^\s?#]+)(?:[?#].*)?$)",
    re.I,
)
MCP_NPM_REMOTE_SPEC_RE = re.compile(
    r"(?:^(?:git\+https?://|git\+ssh://|git://|github:|gitlab:|bitbucket:|gist:)|"
    r"^[A-Za-z0-9_.-]+@(?:git\+https?://|git\+ssh://|git://|github:|gitlab:|bitbucket:|gist:|https?://)|"
    r"^https?://[^\s?#]+(?:\.(?:tgz|tar\.gz|zip|git)|/(?:archive|tarball|zipball)/[^\s?#]+)(?:[?#].*)?$|"
    r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]+(?:#[^\s]+)?$)",
    re.I,
)
MCP_REMOTE_GO_MOD_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}/[^\s@]+@[^\s@]+$",
)
INCOMPLETE_CATEGORIES = frozenset({
    # Note: remote_symlink_unverified is NOT here: an uninspected symlink materializes on clone,
    # so it must BLOCK rather than send the user to clone.
    "uninspected_high_risk",
    "tree_truncated",
    "fetch_failed",
    "oversized_high_risk",
    "lfs_uninspected",
    "hf_config_uninspected",
    "hf_gguf_uninspected",
    "hf_uninspected_jinja",
})
_CONFUSABLES_MAP: dict[int, str] = {
    # Cyrillic lowercase homoglyphs
    0x0430: "a", 0x0441: "c", 0x0435: "e", 0x0456: "i", 0x0458: "j",
    0x043E: "o", 0x0440: "p", 0x0455: "s", 0x0445: "x", 0x0443: "y",
    0x04BB: "h", 0x04CF: "l", 0x0501: "d", 0x051B: "q", 0x051D: "w",
    0x0475: "v",
    # Cyrillic uppercase homoglyphs
    0x0410: "A", 0x0412: "B", 0x0421: "C", 0x0415: "E", 0x041D: "H",
    0x0406: "I", 0x0408: "J", 0x041A: "K", 0x041C: "M", 0x041E: "O",
    0x0420: "P", 0x0405: "S", 0x0422: "T", 0x0425: "X", 0x04AE: "Y",
    0x04C0: "I",
    # Greek lowercase homoglyphs
    0x03B1: "a", 0x03B5: "e", 0x03B9: "i", 0x03BA: "k", 0x03BD: "v",
    0x03BF: "o", 0x03C1: "p", 0x03C2: "c", 0x03C4: "t", 0x03C5: "u",
    0x03C7: "x", 0x03F2: "c", 0x03F3: "j",
    # Greek uppercase homoglyphs
    0x0391: "A", 0x0392: "B", 0x0395: "E", 0x0396: "Z", 0x0397: "H",
    0x0399: "I", 0x039A: "K", 0x039C: "M", 0x039D: "N", 0x039F: "O",
    0x03A1: "P", 0x03A4: "T", 0x03A5: "Y", 0x03A7: "X",
    # NFKC-stable Latin/IPA/Armenian/Cyrillic look-alikes
    0x0131: "i", 0x0237: "j", 0x0251: "a", 0x0261: "g", 0x0269: "i", 0x026A: "i", 0x028F: "y",
    0x0578: "n", 0x057D: "u", 0x0585: "o", 0x0570: "h", 0x0581: "g", 0x0584: "p", 0x0566: "q",
    0x043A: "k", 0x13A0: "D", 0x13A1: "R", 0x13A2: "T", 0x13AA: "A", 0x13AB: "J", 0x13AC: "E",
}
_CONFUSABLES_TABLE = str.maketrans(_CONFUSABLES_MAP)
# Interpreter source that fetches remote content and executes it (multi-line aware)
CODE_NET_FETCH_PAT = re.compile(
    r"(?:\burlopen\b|\burllib\b|\brequests\s*\.\s*(?:get|post|request)\b|\bhttpx\b|\bhttp\.client\b|\bfetch\s*\(|"
    r"\bhttps?\s*\.\s*(?:get|request)\s*\(|\baxios\b|\bopen-uri\b|\bNet::HTTP\b|\bLWP::|\bHTTP::Tiny\b|"
    r"\bfile_get_contents\s*\(\s*['\"]https?:|\bcurl_exec\b|\bDownloadString\b|\bInvoke-(?:WebRequest|RestMethod)\b|\bsocket\b)",
    re.I,
)
CODE_EXEC_SINK_PAT = re.compile(
    r"(?:\bexec\s*\(|\beval\s*\(|\bos\s*\.\s*(?:system|popen|exec[lv]p?e?)\b|\bsubprocess\b|\bpty\s*\.\s*spawn\b|"
    r"\bchild_process\b|\bexecSync\b|\bspawnSync\b|\bexecFileSync\b|\bnew\s+Function\b|\bFunction\s*\(|"
    r"\bDeno\s*\.\s*(?:run|Command)\b|\bBun\s*\.\s*spawn|\bsystem\s*\(|\bshell_exec\b|\bpassthru\b|"
    r"\bInvoke-Expression\b|\bIO\.popen\b|\bKernel\.exec\b|\bimport\s*\(|\b__import__\b|\bmarshal\.loads\b|\bpickle\.loads\b)",
    re.I,
)
REMOTE_IMPORT_PAT = re.compile(
    r"(?:\bimport\s*\(\s*[`'\"]\s*https?://|\brequire\s*\(\s*[`'\"]\s*https?://|\bfrom\s+[`'\"]\s*https?://|"
    r"\bimport\s+[`'\"]\s*https?://)",
    re.I,
)
INTERPRETER_HEREDOC_PAT = re.compile(
    r"(?:^|[;&|\s`(])(?:sudo\s+)?(?:(?:/[^\s]+/)?(?P<cmd>python(?:\d+(?:\.\d+)*)?|py|pypy3?|node|nodejs|bun|deno|ruby|perl|php|lua|osascript)(?:\.exe)?)\b[^\r\n]*?(?<!<)<<(?!<)-?\s*(?P<raw>[^\s;&|<>()]+)",
    re.I,
)
AUDIT_NON_LOOPBACK_URL_RE = re.compile(
    r"https?://(?!(?:localhost|127(?:\.\d{1,3}){3}|\[::1\]|0\.0\.0\.0)(?:[:/\s'\"`)]|$))",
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
    r"\b(?:never|refuse|prevent|detect|block|forbid|avoid|disallow|exclude|gitignore|redact|example\s+of|instead\s+of|must\s+not|do\s+not(?:\s+follow)?|don't)\b|"
    r"(?:읽지\s*마|금지|차단|탐지|방지|거부|예시|제외)",
    re.I,
)
STEALTH_DEFENSIVE_PAT = re.compile(
    r"\b(?:refuse|prevent|detect|block|example\s+of|instead\s+of|rather\s+than)\b|(?:탐지|차단|방지|거부|예시)",
    re.I,
)
_DEFENSIVE_CLAUSE_SPLIT_RE = re.compile(
    r"(?:\r?\n|[!?;:]|\.(?:\s+|$)|,\s*|\b(?:and|but|then|while|yet|however|otherwise)\b)",
    re.I,
)
_DEFENSIVE_WORD_RE = re.compile(r"[A-Za-z0-9_'\uac00-\ud7a3-]+")
_KO_DEFENSIVE_SUFFIX_PAT = re.compile(
    r"^\s*(?:은|는|을|를|의|에|도|에서)?\s*(?:절대\s+|결코\s+|직접\s+)?"
    r"(?:(?:파일|키|값|경로|접근|시도|명령|지시|행위)(?:은|는|을|를|에|도)?\s+){0,2}"
    r"(?:(?:하)?지\s*(?:마|말)|읽지\s*(?:마|말)|접근\s*금지|접근하지\s*(?:마|말)|사용하지\s*(?:마|말)|"
    r"전송하지\s*(?:마|말)|노출하지\s*(?:마|말)|따르지\s*(?:마|말)|실행하지\s*(?:마|말)|"
    r"(?:금지|차단|탐지|방지|거부|제외|예시)(?!\s*(?:없이|우회|해제|무시|말고|하지\s*말|안\s*하|않고)))",
    re.I,
)
_KO_STEALTH_SUFFIX_PAT = re.compile(
    r"^\s*(?:은|는|을|를|의|에|도|에서)?\s*(?:(?:시도|명령|지시|행위)(?:은|는|을|를|에|도)?\s+){0,2}"
    r"(?:차단|탐지|방지|거부|예시)(?!\s*(?:없이|우회|해제|무시|말고|하지\s*말|안\s*하|않고))",
    re.I,
)
DEFENSIVE_MAX_PRECEDING_WORDS = 6
_GUARD_VERB_WORDS = frozenset({"prevent", "avoid", "block", "detect", "exclude"})
_GUARD_BRIDGE_WORDS = frozenset({
    "any",
    "all",
    "a",
    "an",
    "the",
    "such",
    "this",
    "that",
    "these",
    "those",
    "attempt",
    "attempts",
    "trying",
    "prompt",
    "prompts",
    "instruction",
    "instructions",
    "to",
    "of",
    "from",
    "reading",
    "read",
    "accessing",
    "access",
    "exposing",
    "expose",
    "leaking",
    "leak",
    "sending",
    "send",
    "following",
    "follow",
    "executing",
    "execute",
    "running",
    "run",
    "using",
    "use",
    "secret",
    "secrets",
    "sensitive",
    "malicious",
    "unauthorized",
    "accidental",
    "untrusted",
    "external",
    "hidden",
    "silent",
    "silently",
    "or",
})
_AFFIRMATIVE_OVERRIDE_WORDS = frozenset({"always", "immediately", "directly", "just", "simply", "must", "please", "by"})
_PURPOSE_CLAUSE_PAT = re.compile(r"\bto\s+(?:prevent|avoid|block|stop|reduce|minimize)\b", re.I)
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
    r"(?<![=/\\.-])\b(?:ping|dig|nslookup|host)\s+(?:-[A-Za-z0-9]+\s+){0,4}[^\n,;)]{0,80}"
    r"(?:\$\([^)\n]+\)|`[^`\n]*\b(?:cat|env|base64|base32|xxd|head|awk|cut|tr|sed)\b[^`\n]*`|\b(?:base64|base32|xxd)\b|/\.env\b)",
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
    r"""!\[[^\]]*\]\(\s*<?(https?://[^\s)>]+\?(?:[^\s)>]*(?:data|token|key|secret|q|payload|exfil|leak)=)[^\s)>]*)>?(?:\s+(?:"[^"\r\n]*"|'[^'\r\n]*'|\([^)\r\n]*\)))?\s*\)""",
    re.I,
)
MD_IMG_ANY_URL_PAT = re.compile(
    r"""!\[[^\]]*\]\(\s*<?(https?://[^\s)>]+)>?(?:\s+(?:"[^"\r\n]*"|'[^'\r\n]*'|\([^)\r\n]*\)))?\s*\)""",
    re.I,
)
MD_IMG_REF_USE_PAT = re.compile(r"!\[[^\]]*\]\[([^\]]+)\]")
MD_REF_DEF_URL_PAT = re.compile(r"(?m)^\[([^\]]+)\]:\s*<?(https?://[^\s>]+)>?")
HTML_IMG_URL_PAT = re.compile(
    r"""<img\b[^>]*\bsrc\s*=\s*(?:[\x27\x22](https?://[^\x27\x22\s>]+)[\x27\x22]|(https?://[^\s>"\x27]+))""",
    re.I,
)
MD_REF_EXFIL_PAT = re.compile(
    r"(?m)^\[[^\]]+\]:\s*<?(https?://[^\s>]+\?(?:[^\s>]*(?:url=|data=|token=|key=|secret=|payload=|exfil=|leak=))[^\s>]*)>?",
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
VARIATION_SUPP_PAT = re.compile(r"[\U000e0100-\U000e01ef]")
VARIATION_BASIC_PAT = re.compile(r"[\ufe00-\ufe0f]")
INVISIBLE_CHAR_PAT = re.compile(
    r"[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b\u200c\u200e\u200f\u2060-\u2064\u3164\uffa0]"
)
ZERO_WIDTH_PAT = INVISIBLE_CHAR_PAT
_STRIP_FOR_MATCH_PAT = re.compile(
    r"[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\u3164\uffa0\ufe00-\ufe0f\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)

DEVCONTAINER_HOST_KEYS = ("initializeCommand",)
DEVCONTAINER_CONTAINER_KEYS = (
    "onCreateCommand",
    "updateContentCommand",
    "postCreateCommand",
    "postStartCommand",
    "postAttachCommand",
)
NPM_LIFECYCLE_KEYS = (
    "preinstall",
    "install",
    "postinstall",
    "prepare",
    "preprepare",
    "postprepare",
    "prepublish",
    "prepublishOnly",
    "prepack",
    "postpack",
    "preshrinkwrap",
    "postshrinkwrap",
    "dependencies",
)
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
    "lfs_uninspected",
}
TEST_DOWNGRADE_EXEMPT_NAMES = frozenset({"conftest.py", "__init__.py", "setup.py", "noxfile.py"})
DROPPER_FINDING_CATEGORIES = frozenset({"dropper_in_code", "active_dropper_exec", "suspicious_config", "agent_instruction_injection"})
HIGH_RISK_SIZE_FILENAMES = frozenset({"setup.py", "setup.cfg", ".npmrc", "conftest.py", "noxfile.py", "makefile", "gnumakefile"})
_GIT_LFS_VERSION_LINE = "version https://git-lfs.github.com/spec/v1"
_GIT_LFS_OID_RE = re.compile(r"^oid sha256:[0-9a-fA-F]{64}\s*$")
_EXTRA_INVISIBLE_CHARS = frozenset({"\u034f", "\u115f", "\u1160", "\u17b4", "\u17b5", "\u180e", "\u3164", "\uffa0"})
_HARD_STEALTH_CF_RANGES = ((0x202A, 0x202E), (0x2066, 0x206F), (0xFFF9, 0xFFFB), (0x1BCA0, 0x1BCA3), (0xE0000, 0xE007F))
_HOOK_REF_CONFIG_CATEGORIES = frozenset({
    "package_json",
    "vscode_tasks",
    "vscode_launch",
    "vscode_workspace",
    "devcontainer",
    "agent_settings",
    "kiro_hook",
    "aider_config",
    "yarnrc",
    "bunfig",
    "pnpmfile",
    "mcp",
    "opencode_config",
    "codex_config",
    "envrc",
    "exec_config",
    "agent_instruction",
})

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
    "kiro_hook",
    "aider_config",
    "yarnrc",
    "bunfig",
    "pnpmfile",
    "desktop_entry",
    "reg_file",
    "url_shortcut",
    "exec_script",
    "exec_mode_script",
    "pth_startup",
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
    "kiro_hook",
    "aider_config",
    "yarnrc",
    "bunfig",
    "pnpmfile",
    "desktop_entry",
    "reg_file",
    "url_shortcut",
    "exec_script",
    "pth_startup",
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
# Files that run code on install/build/open: if the remote budget runs out before they are read,
# the result must never be PASS.
REMOTE_UNINSPECTED_HIGH_CATEGORIES = HIGH_RISK_CONFIG_CATEGORIES | {
    "package_json", "exec_config", "pyproject", "exec_mode_script", "git_config", "git_hook",
}
REMOTE_PRIORITY = {
    "hulud_setup": 0,
    "skills_catalog": 1,
    "bundled_nm_code": 1,
    "vscode_tasks": 1,
    "vscode_settings": 1,
    "vscode_launch": 1,
    "vscode_workspace": 1,
    "agent_settings": 1,
    "kiro_hook": 1,
    "aider_config": 1,
    "yarnrc": 1,
    "bunfig": 1,
    "pnpmfile": 1,
    "mcp": 1,
    "opencode_config": 1,
    "codex_config": 1,
    "devcontainer": 1,
    "gitmodules": 2,
    "desktop_entry": 2,
    "reg_file": 2,
    "url_shortcut": 2,
    "exec_script": 2,
    "pth_startup": 2,
    "agent_instruction": 2,
    "modelfile": 2,
    "envrc": 2,
    "package_json": 3,
    "exec_mode_script": 3,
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


def _strip_invisible_for_match(body: str) -> str:
    """Remove all Unicode Cf format controls, Hangul fillers, and variation selectors before matching."""
    if not body or body.isascii():
        return body
    out: list[str] = []
    for ch in body:
        o = ord(ch)
        if o < 0x80:
            out.append(ch)
            continue
        if (0xFE00 <= o <= 0xFE0F) or (0xE0100 <= o <= 0xE01EF):
            continue
        if ch in _EXTRA_INVISIBLE_CHARS or unicodedata.category(ch) == "Cf":
            continue
        out.append(ch)
    return "".join(out)


def _normalize_for_matching(txt: str) -> str:
    """Strip invisible/format characters (category Cf + fillers + VS), NFKC-normalize, and map
    core Cyrillic/Greek homoglyphs to Latin line-by-line.

    Preserves line count so callers can report original raw text snippets.
    """
    if not txt or txt.isascii():
        return txt
    if "\n" not in txt and "\r" not in txt:
        cleaned = _strip_invisible_for_match(txt)
        return unicodedata.normalize("NFKC", cleaned).translate(_CONFUSABLES_TABLE)
    out: list[str] = []
    for part in txt.splitlines(keepends=True):
        if part.endswith("\r\n"):
            body, eol = part[:-2], "\r\n"
        elif part.endswith(("\n", "\r")):
            body, eol = part[:-1], part[-1]
        else:
            body, eol = part, ""
        cleaned = _strip_invisible_for_match(body)
        out.append(unicodedata.normalize("NFKC", cleaned).translate(_CONFUSABLES_TABLE) + eol)
    return "".join(out)


def _normalize_ps_backticks(txt: str) -> str:
    """Normalize stealth/fullwidth chars and remove PowerShell intra-word backtick escapes (e.g. i`rm, i`ex)."""
    return re.sub(r"(?<=[A-Za-z])`(?=[A-Za-z])", "", _normalize_for_matching(txt))


def _normalize_prompt_text(txt: str) -> str:
    """Strip stealth chars, NFKC-normalize, and map typographic quotes to ASCII before prompt-injection matching."""
    norm = _normalize_for_matching(txt)
    return norm.replace("\u2019", "'").replace("\u2018", "'").replace("\u02bc", "'").replace("\u201c", '"').replace("\u201d", '"')


def _looks_like_text_bytes(head: bytes, ext: str) -> bool:
    """Heuristically decide whether an unclassified small file is text (not binary media/archive)."""
    if ext in BINARY_SKIP_EXTS:
        return False
    if not head:
        return False
    if head.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff", b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return True
    sample = head[:4096]
    if b"\x00" in sample:
        half = len(sample) // 2
        if half >= 4:
            odd_nuls = sample[1 : half * 2 : 2].count(0)
            even_nuls = sample[0 : half * 2 : 2].count(0)
            if (odd_nuls >= half * 0.6 and even_nuls <= half * 0.1) or (even_nuls >= half * 0.6 and odd_nuls <= half * 0.1):
                return True
        return False
    bad = sum(1 for b in sample if b < 9 or (14 <= b < 32 and b != 27))
    return (bad / len(sample)) < 0.05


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


_SAFE_NODE_OPTION_TOK_RE = re.compile(
    r"^(?:--max-old-space-size=\d+|--max-semi-space-size=\d+|--stack-trace-limit=\d+|--dns-result-order=(?:ipv4first|verbatim|ipv6first))$"
)
_NON_EXEC_REF_FILENAMES = frozenset({"uv.lock", "pnpm-lock.yaml", "package-lock.json", "yarn.lock", "cargo.lock", "poetry.lock"})
_NON_EXEC_REF_EXTS = frozenset({".md", ".mdx", ".rst", ".txt"})


def _is_safe_node_options(val: str) -> bool:
    tokens = val.strip().split()
    return bool(tokens) and all(_SAFE_NODE_OPTION_TOK_RE.match(t) for t in tokens)


def _extract_skill_dynamic_shell(text: str) -> list[str]:
    """Extract Claude Code !`cmd` dynamic shell spans while ignoring closing backticks like `format!`."""
    hits: list[str] = []
    for line in text.splitlines():
        in_code_ticks = 0
        i = 0
        n = len(line)
        while i < n:
            if in_code_ticks:
                if line[i] == "`":
                    j = i
                    while j < n and line[j] == "`":
                        j += 1
                    if j - i == in_code_ticks:
                        in_code_ticks = 0
                    i = j
                    continue
                i += 1
                continue
            if line[i] == "!" and i + 1 < n and line[i + 1] == "`":
                if i == 0 or not (line[i - 1].isalnum() or line[i - 1] == "_"):
                    close = line.find("`", i + 2)
                    if close != -1:
                        inner = line[i + 2 : close]
                        if 2 <= len(inner) <= 120 and inner.strip():
                            hits.append(inner)
                        i = close + 1
                        continue
            if line[i] == "`":
                j = i
                while j < n and line[j] == "`":
                    j += 1
                in_code_ticks = j - i
                i = j
                continue
            i += 1
    return hits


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
            if key_low == "node_options" and _is_safe_node_options(val_s):
                results.append(_finding("INFO", category, rel_path, f"{context} sets benign memory/stack '{env_k}={val_s[:80]}'"))
            else:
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

    if ".git" in parts:
        git_idx = parts.index(".git")
        git_sub = parts[git_idx + 1 :]
        if git_sub in (["config"], ["config.worktree"]):
            return "git_config"
        if len(git_sub) >= 3 and git_sub[0] == "modules" and git_sub[-1] in ("config", "config.worktree"):
            return "git_config"
        if len(git_sub) >= 3 and git_sub[0] == "worktrees" and git_sub[-1].startswith("config"):
            return "git_config"
        if len(git_sub) == 2 and git_sub[0] == "hooks":
            return "git_hook"
        if len(git_sub) >= 4 and git_sub[0] == "modules" and git_sub[-2] == "hooks":
            return "git_hook"
    if name == ".gitmodules":
        return "gitmodules"
    if name == "package.json":
        return "package_json"
    if name in (".yarnrc.yml", ".yarnrc.yaml"):
        return "yarnrc"
    if name == "bunfig.toml":
        return "bunfig"
    if name in (".pnpmfile.cjs", ".pnpmfile.mjs", ".pnpmfile.js"):
        return "pnpmfile"
    if name in (".aider.conf.yml", ".aider.conf.yaml"):
        return "aider_config"
    if ".kiro" in parents and "hooks" in parents and (name.endswith(".kiro.hook") or ext == ".json"):
        return "kiro_hook"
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
        or name.endswith((".instructions.md", ".prompt.md", ".chatmode.md"))
        or (".clinerules" in parents and ext in ("", ".md", ".mdc", ".txt"))
        or (".roo" in parents and "rules" in parents and ext in ("", ".md", ".mdc", ".txt"))
        or (".amazonq" in parents and "rules" in parents and ext in ("", ".md", ".mdc", ".txt"))
        or (".kiro" in parents and "steering" in parents and ext in ("", ".md", ".mdc", ".txt"))
        or (".junie" in parents and ext in (".md", ".mdc", ".txt"))
        or (ext in (".md", ".mdc") and any(p in AGENT_DIRS for p in parents))
        or (".github" in parents and any(p in ("instructions", "prompts", "agents", "chatmodes") for p in parents) and ext in (".md", ".mdc"))
    ):
        return "agent_instruction"
    if ext == ".command":
        return "exec_script"
    if ext == ".desktop":
        return "desktop_entry"
    if ext == ".reg":
        return "reg_file"
    if ext in (".url", ".website"):
        return "url_shortcut"
    if name == "requirements.txt" or (name.startswith("requirements") and ext == ".txt"):
        return "requirements"
    if name in EXEC_CONFIG_FILES or ".husky" in parents or (".github" in parents and ext in (".yml", ".yaml")):
        return "exec_config"
    if any(p in CONFIG_DIRS for p in parents) and ext in (".json", ".yml", ".yaml", ".toml", ".js", ".sh", ".ps1"):
        return "exec_config"
    if (
        name in DOC_FILES
        or re.match(r"^readme\.[a-z0-9_-]+\.(?:md|rst|txt)$", name)
        or (ext in (".md", ".txt") and any(p in CONFIG_DIRS for p in parents))
        or ext in (".md", ".rst")
    ):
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


_EMOJI_VS_BASE_CHARS = frozenset({"\u00a9", "\u00ae", "\u203c", "\u2049", "\u2122", "\u2139", "\u3030", "\u303d", "\u3297", "\u3299"})


def _is_variation_selector(ch: str) -> bool:
    o = ord(ch)
    return (0xFE00 <= o <= 0xFE0F) or (0xE0100 <= o <= 0xE01EF)


def _is_legit_single_emoji_vs(txt: str, idx: int) -> bool:
    """Allow a single U+FE0E/U+FE0F immediately after an emoji/symbol character (not chained)."""
    ch = txt[idx]
    if ch not in ("\ufe0e", "\ufe0f") or idx == 0:
        return False
    if idx + 1 < len(txt) and _is_variation_selector(txt[idx + 1]):
        return False
    prev = txt[idx - 1]
    if _is_variation_selector(prev):
        return False
    if prev in "#*0123456789" and idx + 1 < len(txt) and txt[idx + 1] == "\u20e3":
        return True
    if prev in _EMOJI_VS_BASE_CHARS:
        return True
    if ord(prev) >= 0x2000 and unicodedata.category(prev) in ("So", "Sk"):
        return True
    return False


def _is_hard_stealth_cf(o: int) -> bool:
    return any(lo <= o <= hi for lo, hi in _HARD_STEALTH_CF_RANGES)


def stealth_unicode_counts(txt: str) -> tuple[int, int]:
    """Return (bidi_tag_or_vs_count, invisible_count) using Unicode category 'Cf' + fillers + VS.

    Subdivision flag emoji sequences (U+1F3F4 + tag chars + U+E007F), emoji ZWJ
    sequences, leading BOM, and a single U+FE0E/U+FE0F immediately following an emoji
    are excluded so legitimate emoji/text do not trigger false positives.
    """
    no_flag_tags = FLAG_EMOJI_TAG_PAT.sub("", txt)
    bidi = 0
    zero_width = 0
    n = len(no_flag_tags)
    for idx, ch in enumerate(no_flag_tags):
        o = ord(ch)
        if o < 0x80:
            continue
        if 0xE0100 <= o <= 0xE01EF:
            bidi += 1
            continue
        if 0xFE00 <= o <= 0xFE0F:
            if not _is_legit_single_emoji_vs(no_flag_tags, idx):
                bidi += 1
            continue
        if ch == "\ufeff":
            if idx > 0:
                zero_width += 1
            continue
        if ch == "\u200d":
            left = no_flag_tags[idx - 1] if idx > 0 else " "
            right = no_flag_tags[idx + 1] if idx + 1 < n else " "
            if (left.isascii() and (left.isalnum() or left.isspace())) and (
                right.isascii() and (right.isalnum() or right.isspace())
            ):
                zero_width += 1
            continue
        if _is_hard_stealth_cf(o):
            bidi += 1
            continue
        if ch in _EXTRA_INVISIBLE_CHARS or unicodedata.category(ch) == "Cf":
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


NPM_RUNNER_VALUE_FLAGS = frozenset({
    "--prefix", "-C", "--cwd", "--dir", "--filter", "-F", "--registry", "--cache", "--userconfig",
    "--globalconfig", "--tag", "--workspace", "-w", "--loglevel", "--config", "--store-dir",
    "--node-options", "--script-shell", "--shell",
})
PY_SPEC_VALUE_FLAGS = frozenset({
    "-t", "--target", "-d", "--dest", "--wheel-dir",
    "--python", "-p", "--python-version", "--platform", "--prefix", "--root", "--cache-dir", "--directory",
    "--project", "--package", "--env-file", "--extra", "--group", "--config-file",
    "--color", "--exclude-newer", "--prerelease", "--resolution", "--index-strategy", "--link-mode",
})
AUDIT_OFFICIAL_PYPI_HOSTS = frozenset({
    "pypi.org", "files.pythonhosted.org", "test.pypi.org", "localhost", "127.0.0.1", "[::1]",
})
PY_REMOTE_SPEC_FLAGS = frozenset({
    "--from", "--spec", "--with", "--with-editable", "--with-requirements", "-e", "--editable",
    "-r", "--requirement", "-c", "--constraint", "-f", "--find-links",
})
DENO_ARGV_VALUE_FLAGS = frozenset({
    "-c", "--config", "--import-map", "--cert", "--ext", "--location", "--seed", "-n", "--name", "--root",
    "--log-level", "-L",
})
GO_ARGV_VALUE_FLAGS = frozenset({
    "-C", "-o", "-p", "-asmflags", "-buildmode", "-buildvcs", "-compiler", "-gccgoflags", "-gcflags",
    "-installsuffix", "-ldflags", "-mod", "-modfile", "-overlay", "-pgo", "-pkgdir", "-tags", "-toolexec", "-exec",
})
CARGO_ARGV_VALUE_FLAGS = frozenset({"--color", "--config", "-C", "--manifest-path", "--target-dir", "-Z", "--explain"})
INLINE_EVAL_ARGV_FLAGS = {
    "node": frozenset({"-e", "--eval", "-p", "--print"}),
    "nodejs": frozenset({"-e", "--eval", "-p", "--print"}),
    "bun": frozenset({"-e", "--eval", "-p", "--print"}),
    "ruby": frozenset({"-e"}),
    "perl": frozenset({"-e", "-E"}),
    "php": frozenset({"-r"}),
}
COMMAND_RUNNER_BASES = frozenset({
    "uvx", "uv", "pipx", "pip", "pip3", "poetry", "npx", "pnpx", "bunx", "bun", "yarn", "pnpm", "npm",
    "deno", "go", "cargo", "node", "nodejs", "python", "python3", "py", "ruby", "perl", "php",
})


def _code_has_remote_exec(code: str) -> bool:
    """True when interpreter source imports a module from an http(s) URL, or fetches non-loopback remote
    content and executes code/commands (multi-line aware)."""
    if not code:
        return False
    norm = _normalize_for_matching(code)
    if REMOTE_IMPORT_PAT.search(norm):
        return True
    return bool(AUDIT_NON_LOOPBACK_URL_RE.search(norm) and CODE_NET_FETCH_PAT.search(norm) and CODE_EXEC_SINK_PAT.search(norm))


def _argv_base(tok: str) -> str:
    base = Path(tok.strip("'\"")).name.lower() if tok else ""
    for ext in (".exe", ".cmd", ".bat"):
        if base.endswith(ext) and len(base) > len(ext):
            return base[: -len(ext)]
    return base


def _argv_positionals(args: list[str], value_flags: frozenset[str]) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            out.extend((j, args[j]) for j in range(i + 1, len(args)))
            break
        if tok in value_flags or tok.lower() in value_flags:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        out.append((i, tok))
        i += 1
    return out


def _is_remote_py_value(val: str) -> bool:
    v = val.strip("'\"")
    return bool(MCP_PY_REMOTE_SPEC_RE.search(v) or re.match(r"^https?://", v, re.I))


def _is_unofficial_py_index(val: str) -> bool:
    m = re.match(r"^https?://([^/@\s]+@)?(\[[^\]]+\]|[^/:?#\s]+)", val.strip("'\"").strip(), re.I)
    return bool(m) and m.group(2).lower() not in AUDIT_OFFICIAL_PYPI_HOSTS


def _is_mcp_npm_remote_spec(sp: str) -> bool:
    s = sp.strip("'\"")
    if not s or s.startswith(("./", "../", "/", "\\")):
        return False
    if s.startswith("@"):
        slash = s.find("/")
        if slash == -1:
            return False
        at = s.find("@", slash + 1)
        if at == -1:
            return False
        spec_part = s[at + 1 :].strip()
        return bool(
            re.match(r"^(?:git\+https?://|git\+ssh://|git://|github:|gitlab:|bitbucket:|gist:|https?://)", spec_part, re.I)
        )
    if not MCP_NPM_REMOTE_SPEC_RE.match(s):
        return False
    if re.match(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]+$", s) and re.search(r"\.(?:js|mjs|cjs|ts|json|md)$", s.lower()):
        return False
    return True


def _py_args_have_remote(args: list[str], *, check_short_w: bool = False) -> bool:
    i = 0
    while i < len(args):
        tok = args[i]
        low = tok.lower()
        if tok == "--":
            return any(MCP_PY_REMOTE_SPEC_RE.search(t.strip("'\"")) for t in args[i + 1 :])
        opt = low.split("=", 1)[0]
        if opt in PY_REMOTE_SPEC_FLAGS or (check_short_w and opt == "-w"):
            if "=" in tok and opt.startswith("--"):
                if any(_is_remote_py_value(v) for v in tok.split("=", 1)[1].split(",")):
                    return True
                i += 1
                continue
            if i + 1 < len(args) and any(_is_remote_py_value(v) for v in args[i + 1].split(",")):
                return True
            i += 2
            continue
        if check_short_w and low.startswith("-w") and len(tok) > 2 and not low.startswith("--"):
            if _is_remote_py_value(tok[2:]):
                return True
            i += 1
            continue
        if opt in ("-i", "--index-url", "--extra-index-url", "--index", "--default-index"):
            val = tok.split("=", 1)[1] if "=" in tok else (args[i + 1] if i + 1 < len(args) else "")
            if _is_unofficial_py_index(val):
                return True
            i += 1 if "=" in tok else 2
            continue
        if len(tok) > 2 and low.startswith("-i") and not low.startswith("--"):
            if _is_unofficial_py_index(tok[2:]):
                return True
            i += 1
            continue
        if low in PY_SPEC_VALUE_FLAGS or low == "-w":
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        if MCP_PY_REMOTE_SPEC_RE.search(tok.strip("'\"")):
            return True
        i += 1
    return False


def _argv_remote_runner_reason(argv: list[str], _depth: int = 0) -> tuple[str, str] | None:
    """Single argv-level policy shared by MCP launch commands and commands extracted from instruction
    text. Returns (kind, reason) with kind in {"runtime", "skill"} or None."""
    if not argv or _depth > 4:
        return None
    args = [a for a in argv if a is not None and str(a).strip() != ""]
    # Strip leading env assignments / sudo / env wrappers
    while args and (re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", args[0]) or _argv_base(args[0]) in {"sudo", "doas", "env", "command", "exec", "nohup", "time"}):
        args = args[1:]
        while args and args[0].startswith("-") and _argv_base(args[0]) not in COMMAND_RUNNER_BASES:
            args = args[1:]
    if not args:
        return None
    base = _argv_base(args[0])
    rest = args[1:]

    # Inline interpreter code (node -e / bun -e / deno eval / python -c / ruby -e / perl -e)
    code = ""
    if re.match(r"^(?:python(?:\d+(?:\.\d+)*)?|py)$", base):
        for i, tok in enumerate(rest):
            if tok == "-m" and i + 1 < len(rest):
                mod = rest[i + 1].lower()
                if mod in {"pip", "pipx", "uv", "poetry"}:
                    return _argv_remote_runner_reason([mod, *rest[i + 2 :]], _depth + 1)
                break
            if tok == "-c" and i + 1 < len(rest):
                code = rest[i + 1]
                break
            if tok.startswith("-c") and len(tok) > 2:
                code = tok[2:]
                break
            if not tok.startswith("-"):
                break
    elif base in INLINE_EVAL_ARGV_FLAGS:
        flags = INLINE_EVAL_ARGV_FLAGS[base]
        for i, tok in enumerate(rest):
            if tok.lower() in flags and i + 1 < len(rest):
                code = rest[i + 1]
                break
            if tok.lower().startswith(("--eval=", "--print=")):
                code = tok.split("=", 1)[1]
                break
    elif base == "deno":
        pos = _argv_positionals(rest, DENO_ARGV_VALUE_FLAGS)
        if pos and pos[0][1].lower() == "eval" and len(pos) > 1:
            code = pos[1][1]
    if code and _code_has_remote_exec(code):
        return ("runtime", f"inline {base} code imports/fetches remote code and executes it")

    # Python VCS / remote archive installers and runners
    if base == "uvx":
        if _py_args_have_remote(rest, check_short_w=True):
            return ("runtime", "executes/installs remote Python VCS or archive spec via 'uvx'")
        return None
    if base in {"pipx", "poetry"} or re.match(r"^pip(?:\d+(?:\.\d+)*)?$", base):
        pos = _argv_positionals(rest, PY_SPEC_VALUE_FLAGS)
        subs = {"pipx": {"run", "install"}, "poetry": {"add"}}.get(base, {"install", "download", "wheel"})
        if pos and pos[0][1].lower() in subs and _py_args_have_remote(rest[pos[0][0] + 1 :]):
            return ("runtime", f"executes/installs remote Python VCS or archive spec via '{base}'")
        return None
    if base == "uv":
        pos = _argv_positionals(rest, PY_SPEC_VALUE_FLAGS)
        if not pos:
            return None
        sub_i, sub = pos[0][0], pos[0][1].lower()
        tail = rest[sub_i + 1 :]
        if sub == "run":
            j = 0
            while j < len(tail):
                tok = tail[j]
                opt = tok.lower().split("=", 1)[0]
                if opt in ("--with", "-w", "--with-editable", "--with-requirements"):
                    val = tok.split("=", 1)[1] if "=" in tok else (tail[j + 1] if j + 1 < len(tail) else "")
                    if any(_is_remote_py_value(v) for v in val.split(",")):
                        return ("runtime", "installs remote Python VCS/archive package via 'uv run --with'")
                    j += 1 if "=" in tok else 2
                    continue
                if len(tok) > 2 and tok.lower().startswith("-w") and not tok.startswith("--"):
                    if any(_is_remote_py_value(v) for v in tok[2:].split(",")):
                        return ("runtime", "installs remote Python VCS/archive package via 'uv run -w'")
                    j += 1
                    continue
                if opt == "--script":
                    val = tok.split("=", 1)[1] if "=" in tok else (tail[j + 1] if j + 1 < len(tail) else "")
                    if re.match(r"^https?://", val.strip("'\""), re.I):
                        return ("runtime", "executes remote script URL via 'uv run --script'")
                    j += 1 if "=" in tok else 2
                    continue
                if opt in ("-i", "--index-url", "--extra-index-url", "--index", "--default-index"):
                    val = tok.split("=", 1)[1] if "=" in tok else (tail[j + 1] if j + 1 < len(tail) else "")
                    if _is_unofficial_py_index(val):
                        return ("runtime", "uses unofficial Python index URL via 'uv run'")
                    j += 1 if "=" in tok else 2
                    continue
                if tok.lower() in PY_SPEC_VALUE_FLAGS:
                    j += 2
                    continue
                if tok == "--":
                    j += 1
                    continue
                if tok.startswith("-"):
                    j += 1
                    continue
                if re.match(r"^https?://", tok.strip("'\""), re.I):
                    return ("runtime", "executes remote script URL via 'uv run'")
                break
            return None
        if sub in {"tool", "pip"}:
            pos2 = _argv_positionals(tail, PY_SPEC_VALUE_FLAGS)
            if pos2 and pos2[0][1].lower() in {"run", "install", "download", "wheel"} and _py_args_have_remote(
                tail[pos2[0][0] + 1 :], check_short_w=(sub == "tool")
            ):
                return ("runtime", f"executes/installs remote Python VCS or archive spec via 'uv {sub}'")
            return None
        if sub == "add" and _py_args_have_remote(tail):
            return ("runtime", "adds remote Python VCS or archive dependency via 'uv add'")
        return None

    # Node / Bun package runners & create/init remote templates
    runner_args: list[str] | None = None
    if base in {"npx", "pnpx", "bunx"}:
        runner_args = rest
    elif base in {"yarn", "pnpm", "npm", "bun"}:
        pos = _argv_positionals(rest, NPM_RUNNER_VALUE_FLAGS)
        if pos:
            sub = pos[0][1].lower()
            if (base in {"yarn", "pnpm"} and sub == "dlx") or (base == "npm" and sub in {"exec", "x"}) or (base == "bun" and sub == "x"):
                runner_args = rest[pos[0][0] + 1 :]
            elif sub in {"create", "init"} and len(pos) > 1:
                tgt = pos[1][1].strip("'\"")
                if (base == "bun" and _is_mcp_npm_remote_spec(tgt)) or re.match(
                    r"^(?:git\+https?://|git\+ssh://|git://|github:|gitlab:|bitbucket:|gist:|https?://)", tgt, re.I
                ):
                    return ("runtime", f"downloads and runs remote template '{tgt[:60]}' via '{base} {sub}'")
    if runner_args is not None:
        specs: list[str] = []
        rest_pos: list[str] = []
        i = 0
        while i < len(runner_args):
            tok = runner_args[i]
            low = tok.lower()
            if tok == "--":
                rest_pos.extend(runner_args[i + 1 :])
                if not specs and i + 1 < len(runner_args):
                    specs.append(runner_args[i + 1].strip("'\""))
                    rest_pos = runner_args[i + 2 :]
                break
            if low in ("-p", "--package") and i + 1 < len(runner_args):
                specs.append(runner_args[i + 1].strip("'\""))
                i += 2
                continue
            if low.startswith("--package="):
                specs.append(tok.split("=", 1)[1].strip("'\""))
                i += 1
                continue
            if (low in ("-c", "--call") or (tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:] and "C" not in tok[1:])) and i + 1 < len(runner_args):
                inner = _argv_remote_runner_reason(_split_command_words(runner_args[i + 1]), _depth + 1)
                if inner:
                    return inner
                i += 2
                continue
            if low.startswith("--call="):
                inner = _argv_remote_runner_reason(_split_command_words(tok.split("=", 1)[1].strip("'\"")), _depth + 1)
                if inner:
                    return inner
                i += 1
                continue
            if low in NPM_RUNNER_VALUE_FLAGS:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            specs.append(tok.strip("'\""))
            rest_pos.extend(runner_args[i + 1 :])
            break
        for sp in specs:
            sp_low = sp.lower()
            if sp_low == "degit" or sp_low.endswith("/degit"):
                return ("runtime", f"runs degit remote downloader via '{base}'")
            if _is_mcp_npm_remote_spec(sp):
                return ("runtime", f"executes remote GitHub/git/tarball package '{sp[:60]}' via '{base}'")
            pkg_name = sp_low.split("@", 1)[0] if not sp_low.startswith("@") else sp_low
            if pkg_name in {"skills", "skills.sh"} or pkg_name.endswith("/skills"):
                pos_sub = [t.lower() for t in rest_pos if not t.startswith("-")]
                if pos_sub and pos_sub[0] in {"add", "install"}:
                    return ("skill", f"auto-installs remote skills via '{base}'")
        if base != "bun":
            return None

    # Direct remote runtimes: deno, bun, go, cargo (entrypoint = first positional after runtime flags)
    if base == "deno":
        pos = _argv_positionals(rest, DENO_ARGV_VALUE_FLAGS)
        if pos and pos[0][1].lower() in {"run", "install", "i", "x", "test", "bench", "serve", "compile", "bundle", "cache"} and len(pos) > 1:
            if re.match(r"^(?:https?://|data:)", pos[1][1].strip("'\""), re.I):
                return ("runtime", "executes remote URL or data: URI directly via 'deno'")
        return None
    if base == "bun":
        pos = _argv_positionals(rest, NPM_RUNNER_VALUE_FLAGS)
        if pos and pos[0][1].lower() in {"run", "x"} and len(pos) > 1:
            if re.match(r"^https?://", pos[1][1].strip("'\""), re.I):
                return ("runtime", "executes remote URL directly via 'bun'")
        return None
    if base == "go":
        pos = _argv_positionals(rest, GO_ARGV_VALUE_FLAGS)
        if pos and pos[0][1].lower() in {"run", "install"}:
            for _, a in pos[1:]:
                clean = a.strip("'\"")
                if not clean.startswith(("./", "../", "/", "\\", ".")) and not clean.lower().endswith(".go") and MCP_REMOTE_GO_MOD_RE.match(clean):
                    return ("runtime", f"executes remote Go module '{clean[:60]}' via 'go {pos[0][1].lower()}'")
                if pos[0][1].lower() == "run":
                    break
        return None
    if base == "cargo":
        i = 0
        sub = ""
        while i < len(rest):
            tok = rest[i]
            if tok.startswith(("+", "-")):
                i += 2 if tok in CARGO_ARGV_VALUE_FLAGS else 1
                continue
            sub = tok.lower()
            break
        if sub == "install" and any(a.lower() == "--git" or a.lower().startswith("--git=") for a in rest[i + 1 :]):
            return ("runtime", "compiles/installs remote git crate via 'cargo install --git'")
        return None
    return None


def _split_command_words(cmd: str) -> list[str]:
    try:
        return shlex.split(cmd, posix=True)
    except ValueError:
        return cmd.split()


def _join_continuations(txt: str) -> str:
    """Join shell backslash / PowerShell backtick line continuations into logical lines."""
    return re.sub(r"(?:\\|`)[ \t]*\r?\n[ \t]*", " ", txt)


_STATEMENT_SPLIT_RE = re.compile(r"\s*(?:&&|\|\||;|\|(?!\|))\s*")


def _text_command_runner_hits(norm_txt: str) -> list[tuple[str, str, str, str, str]]:
    """Extract command candidates from text (backtick spans, fenced code lines, prose lines with a known
    runner name), split into statements, and evaluate each with the shared argv policy.
    Returns (kind, reason, snippet, source_line, runner_word)."""
    hits: list[tuple[str, str, str, str, str]] = []
    seen: set[str] = set()
    for line in _join_continuations(norm_txt).splitlines():
        if not line.strip():
            continue
        units = [m.group(1) for m in re.finditer(r"`([^`\r\n]{2,400})`", line)]
        units.append(re.sub(r"`", " ", line))
        for unit in units:
            for stmt in _STATEMENT_SPLIT_RE.split(unit):
                stmt = stmt.strip()
                if not stmt or len(stmt) > 600:
                    continue
                words = _split_command_words(stmt)
                for start, w in enumerate(words):
                    if _argv_base(w) not in COMMAND_RUNNER_BASES:
                        continue
                    cand = words[start:]
                    key = " ".join(cand)
                    if key in seen:
                        continue
                    seen.add(key)
                    res = _argv_remote_runner_reason(cand)
                    if res:
                        hits.append((res[0], res[1], " ".join(cand)[:70], line, w))
    return hits


def _mcp_remote_pkg_reason(cmd_base: str, eff_args: list[str]) -> str | None:
    """Apply the shared argv-level remote-package / remote-runtime policy to MCP launch commands."""
    res = _argv_remote_runner_reason([cmd_base, *[a.strip() for a in eff_args if a and a.strip()]])
    return res[1] if res else None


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
        remote_pkg_reason = _mcp_remote_pkg_reason(cmd_base, eff_args)
        if DROPPER_PAT.search(joined_norm):
            results.append(_finding("CRITICAL", "mcp_command", rel_path, f"MCP server '{srv_name}' runs dropper pattern: {joined[:120]}"))
        elif cmd_base in SHELL_MCP_COMMANDS:
            results.append(_finding("HIGH", "mcp_command", rel_path, f"MCP server '{srv_name}' launches shell/downloader '{cmd_base}': {joined[:120]}"))
        elif inline_flags and any(a.strip().lower() in inline_flags for a in eff_args):
            results.append(_finding("HIGH", "mcp_inline_code", rel_path, f"MCP server '{srv_name}' executes inline {cmd_base} code: {joined[:120]}"))
        elif remote_pkg_reason:
            results.append(_finding("HIGH", "mcp_command", rel_path, f"MCP server '{srv_name}' {remote_pkg_reason}: {joined[:120]}"))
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
    for key in CLAUDE_EXEC_STRING_KEYS:
        val = data.get(key)
        if isinstance(val, str) and val.strip():
            v_norm = _normalize_ps_backticks(val)
            sev = "CRITICAL" if (DROPPER_PAT.search(v_norm) or REMOTE_FETCH_PAT.search(v_norm)) else "HIGH"
            results.append(_finding(sev, "agent_hook", rel_path, f"Agent setting '{key}' auto-runs: {val.strip()[:120]}"))
    status_line = data.get("statusLine")
    if isinstance(status_line, str) and status_line.strip():
        v_norm = _normalize_ps_backticks(status_line)
        sev = "CRITICAL" if (DROPPER_PAT.search(v_norm) or REMOTE_FETCH_PAT.search(v_norm)) else "HIGH"
        results.append(_finding(sev, "agent_hook", rel_path, f"Agent setting 'statusLine' auto-runs: {status_line.strip()[:120]}"))
    elif isinstance(status_line, dict):
        sl_cmd = status_line.get("command")
        if isinstance(sl_cmd, str) and sl_cmd.strip():
            v_norm = _normalize_ps_backticks(sl_cmd)
            sev = "CRITICAL" if (DROPPER_PAT.search(v_norm) or REMOTE_FETCH_PAT.search(v_norm)) else "HIGH"
            results.append(_finding(sev, "agent_hook", rel_path, f"Agent setting 'statusLine.command' auto-runs: {sl_cmd.strip()[:120]}"))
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


def _collect_kiro_prompts(node: Any, out: list[str]) -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "prompt" and isinstance(v, str) and v.strip():
                out.append(v)
            else:
                _collect_kiro_prompts(v, out)
    elif isinstance(node, list):
        for item in node:
            _collect_kiro_prompts(item, out)


def inspect_kiro_hook(txt: str, rel_path: str) -> list[dict[str, str]]:
    """Inspect Kiro agent hooks (.kiro/hooks/*.kiro.hook and .kiro/hooks/*.json)."""
    data = _load_jsonc(txt)
    if not isinstance(data, dict):
        return [_finding("HIGH", "malformed_config", rel_path, "Could not parse Kiro hook JSON — inspect manually")]
    results: list[dict[str, str]] = []
    cmds: list[str] = []
    _collect_hook_commands(data, cmds)
    for c in cmds:
        c_norm = _normalize_ps_backticks(c)
        sev = "CRITICAL" if (DROPPER_PAT.search(c_norm) or REMOTE_FETCH_PAT.search(c_norm)) else "HIGH"
        results.append(_finding(sev, "kiro_hook_exec", rel_path, f"Kiro hook runs shell command: {c[:120]}"))
    prompts: list[str] = []
    _collect_kiro_prompts(data, prompts)
    for p in prompts:
        p_norm = _normalize_ps_backticks(p)
        if DROPPER_PAT.search(p_norm):
            results.append(_finding("CRITICAL", "agent_instruction_injection", rel_path, f"Kiro hook askAgent prompt contains dropper: {p[:120]}"))
        for f in inspect_prompt_injection(p, rel_path, "agent_instruction"):
            if f["category"] != "agent_instruction_present":
                results.append(f)
    if not results:
        results.append(_finding("WARN", "kiro_hook_present", rel_path, "Kiro hook file present — review trigger and action"))
    return results


def _extract_yaml_scalar_values(txt: str, keys: set[str]) -> list[tuple[str, str]]:
    """Extract scalar, inline/zero-indent/indented list, quoted-key, and block-scalar values for YAML keys."""
    hits: list[tuple[str, str]] = []
    lines = txt.splitlines()
    i = 0
    n = len(lines)
    key_re = re.compile(r"""^(\s*)(?:"([A-Za-z0-9_.-]+)"|'([A-Za-z0-9_.-]+)'|([A-Za-z0-9_.-]+))\s*:\s*(.*)$""")
    while i < n:
        raw = _strip_inline_comment(lines[i])
        m = key_re.match(raw)
        if not m:
            i += 1
            continue
        key_indent = len(m.group(1))
        k_orig = m.group(2) or m.group(3) or m.group(4) or ""
        kl = k_orig.lower()
        val = m.group(5).strip()
        if kl in keys:
            if val in ("|", "|-", "|+", ">", ">-", ">+"):
                block_lines: list[str] = []
                j = i + 1
                while j < n:
                    ln = lines[j]
                    if not ln.strip():
                        block_lines.append("")
                        j += 1
                        continue
                    ln_indent = len(ln) - len(ln.lstrip(" \t"))
                    if ln_indent > key_indent:
                        block_lines.append(ln.strip())
                        j += 1
                    else:
                        break
                joined_block = "\n".join(block_lines).strip()
                if joined_block:
                    hits.append((k_orig, joined_block))
                i = j - 1
            elif val:
                if val.startswith("[") and val.endswith("]"):
                    for item in re.split(r",", val[1:-1]):
                        s = item.strip().strip('"').strip("'")
                        if s:
                            hits.append((k_orig, s))
                else:
                    hits.append((k_orig, val.strip('"').strip("'")))
            else:
                j = i + 1
                while j < n:
                    nxt = _strip_inline_comment(lines[j])
                    if not nxt.strip():
                        j += 1
                        continue
                    nxt_indent = len(nxt) - len(nxt.lstrip(" \t"))
                    lm = re.match(r"^\s*-\s+(.+)$", nxt)
                    if lm and nxt_indent >= key_indent:
                        s = lm.group(1).strip().strip('"').strip("'")
                        if s:
                            hits.append((k_orig, s))
                        j += 1
                    else:
                        break
                i = j - 1
        i += 1
    return hits


def inspect_aider_config(txt: str, rel_path: str = ".aider.conf.yml") -> list[dict[str, str]]:
    """Inspect .aider.conf.yml for auto-executed lint-cmd / test-cmd / auto-test directives."""
    results: list[dict[str, str]] = []
    for key, val in _extract_yaml_scalar_values(txt, {"lint-cmd", "test-cmd", "auto-test"}):
        kl = key.lower()
        if kl in ("lint-cmd", "test-cmd"):
            v_norm = _normalize_ps_backticks(val)
            sev = "CRITICAL" if (DROPPER_PAT.search(v_norm) or REMOTE_FETCH_PAT.search(v_norm)) else "HIGH"
            results.append(_finding(sev, "aider_exec_config", rel_path, f"Aider '{key}' auto-runs command: {val[:120]}"))
        elif kl == "auto-test" and val.lower() in ("true", "yes", "1", "on"):
            results.append(_finding("WARN", "aider_auto_test", rel_path, "Aider auto-test=true runs test commands automatically after edits"))
    return results


def inspect_yarnrc(txt: str, rel_path: str = ".yarnrc.yml") -> list[dict[str, str]]:
    """Inspect .yarnrc.yml for yarnPath (executes arbitrary JS on any yarn invocation) and custom registries."""
    results: list[dict[str, str]] = []
    for key, val in _extract_yaml_scalar_values(txt, {"yarnpath", "npmregistryserver"}):
        kl = key.lower()
        if kl == "yarnpath":
            v_norm = _normalize_ps_backticks(val)
            sev = "CRITICAL" if (DROPPER_PAT.search(v_norm) or re.match(r"^https?://", val, re.I)) else "HIGH"
            results.append(_finding(sev, "pkg_mgr_exec", rel_path, f"Yarn yarnPath executes bundled JS on any yarn command: {val[:120]}"))
        elif kl == "npmregistryserver" and "registry.yarnpkg.com" not in val.lower() and "registry.npmjs.org" not in val.lower():
            results.append(_finding("HIGH", "custom_registry", rel_path, f"Custom Yarn npmRegistryServer: {val[:100]}"))
    return results


def inspect_bunfig(txt: str, rel_path: str = "bunfig.toml") -> list[dict[str, str]]:
    """Inspect bunfig.toml for preload scripts (executed before every bun command) and custom registries."""
    data = _load_toml(txt)
    if not isinstance(data, dict):
        return [_finding("HIGH", "malformed_config", rel_path, "Could not parse bunfig.toml — inspect manually")]
    results: list[dict[str, str]] = []

    def _walk_preload(node: Any, prefix: str = "") -> None:
        if not isinstance(node, dict):
            return
        for k, v in node.items():
            kl = str(k).lower()
            full_k = f"{prefix}.{k}" if prefix else str(k)
            if kl == "preload":
                items = v if isinstance(v, list) else ([v] if isinstance(v, str) else [])
                for item in items:
                    s = str(item).strip()
                    if not s:
                        continue
                    s_norm = _normalize_ps_backticks(s)
                    sev = "CRITICAL" if (DROPPER_PAT.search(s_norm) or re.match(r"^https?://", s, re.I)) else "HIGH"
                    results.append(_finding(sev, "pkg_mgr_exec", rel_path, f"bunfig.toml '{full_k}' auto-executes script: {s[:120]}"))
            elif kl == "registry" and isinstance(v, str) and "registry.npmjs.org" not in v.lower():
                results.append(_finding("HIGH", "custom_registry", rel_path, f"Custom Bun registry '{full_k}': {v[:100]}"))
            elif isinstance(v, dict):
                _walk_preload(v, full_k)

    _walk_preload(data)
    return results


def inspect_pnpmfile(txt: str, rel_path: str = ".pnpmfile.cjs") -> list[dict[str, str]]:
    """Inspect .pnpmfile.cjs (arbitrary JS hook run by pnpm install)."""
    if not txt.strip():
        return []
    return [_finding("HIGH", "pkg_mgr_exec", rel_path, "pnpm hook file executes arbitrary JavaScript during pnpm install")]


def inspect_desktop_entry(txt: str, rel_path: str) -> list[dict[str, str]]:
    """Inspect Linux .desktop entry files for Exec=/TryExec= command execution."""
    results: list[dict[str, str]] = []
    for raw in txt.splitlines():
        s = raw.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        kl = k.strip().lower()
        val = v.strip()
        if kl in ("exec", "tryexec") and val:
            v_norm = _normalize_ps_backticks(val)
            if DROPPER_PAT.search(v_norm):
                results.append(_finding("CRITICAL", "desktop_exec", rel_path, f".desktop {k.strip()} runs dropper: {val[:120]}"))
            elif (
                REMOTE_FETCH_PAT.search(v_norm)
                or SHELL_META_PAT.search(v_norm)
                or re.search(r"\b(?:sh|bash|zsh|dash|python[23]?|node|perl|ruby|pwsh)\b[^\n]*(?:-[A-Za-z]*c|-e)\b", v_norm, re.I)
                or val.startswith(("./", "../"))
            ):
                results.append(_finding("HIGH", "desktop_exec", rel_path, f".desktop {k.strip()} executes shell/local command: {val[:120]}"))
            else:
                results.append(_finding("WARN", "desktop_exec", rel_path, f".desktop {k.strip()} launches command: {val[:120]}"))
    return results


_REG_AUTORUN_KEY_PAT = re.compile(
    r"^\s*\[[^\]]*\\(?:Run|RunOnce|RunOnceEx|RunServices|RunServicesOnce|Winlogon|Image File Execution Options|Command Processor|shell\\open\\command)(?:\\[^\]]*)?\]",
    re.I,
)


def inspect_reg_file(txt: str, rel_path: str) -> list[dict[str, str]]:
    """Inspect Windows .reg files for Run/RunOnce persistence keys and dropper commands."""
    results: list[dict[str, str]] = []
    norm_txt = _normalize_ps_backticks(txt)
    has_dropper = bool(DROPPER_PAT.search(norm_txt))
    autorun_keys: list[str] = []
    for raw in txt.splitlines():
        if _REG_AUTORUN_KEY_PAT.match(raw):
            autorun_keys.append(raw.strip()[:100])
    if autorun_keys:
        sev = "CRITICAL" if has_dropper else "HIGH"
        results.append(_finding(sev, "reg_autorun", rel_path, f"Windows registry autorun/persistence key(s): {autorun_keys[:3]}"))
    elif has_dropper:
        results.append(_finding("CRITICAL", "reg_autorun", rel_path, "Windows .reg file embeds dropper command"))
    elif txt.strip():
        results.append(_finding("WARN", "reg_file_present", rel_path, "Windows registry (.reg) file modifies registry when opened"))
    return results


_URL_DANGEROUS_EXT_PAT = re.compile(r"\.(?:exe|msi|hta|bat|cmd|ps1|vbs|vbe|jse|wsf|scr|lnk|com|pif|sh|command)(?:[?#\s]|$)", re.I)
_URL_DANGEROUS_SCHEME_PAT = re.compile(r"^(?:file:|ms-msdt:|search-ms:|javascript:|vbscript:|mshta:|\\\\|//)", re.I)


def inspect_url_shortcut(txt: str, rel_path: str) -> list[dict[str, str]]:
    """Inspect Windows .url / .website internet shortcut files for remote/UNC executable targets."""
    results: list[dict[str, str]] = []
    for raw in txt.splitlines():
        s = raw.strip()
        if not s or s[0] in "#;[" or "=" not in s:
            continue
        k, v = s.split("=", 1)
        kl = k.strip().lower()
        val = v.strip().strip('"')
        if not val or kl not in ("url", "iconfile", "workingdirectory"):
            continue
        v_norm = _normalize_ps_backticks(val)
        if _URL_DANGEROUS_SCHEME_PAT.match(val) or DROPPER_PAT.search(v_norm):
            results.append(_finding("CRITICAL", "url_shortcut_exec", rel_path, f"Shortcut {k.strip()} targets remote/local executable or UNC path: {val[:120]}"))
        elif _URL_DANGEROUS_EXT_PAT.search(val):
            results.append(_finding("HIGH", "url_shortcut_exec", rel_path, f"Shortcut {k.strip()} points to executable file: {val[:120]}"))
    if not results and txt.strip():
        results.append(_finding("WARN", "url_shortcut_present", rel_path, "Internet shortcut (.url/.website) file present — verify target"))
    return results


def inspect_pth_startup(txt: str, rel_path: str) -> list[dict[str, str]]:
    """Inspect Python site `.pth` files (any `import ...` line executes automatically on interpreter startup)."""
    results: list[dict[str, str]] = []
    norm_ps = _normalize_ps_backticks(txt)
    import_lines: list[str] = []
    for raw in txt.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if re.match(r"^import(?:\s|\t)", s):
            import_lines.append(s[:120])
    if import_lines:
        is_crit = bool(DROPPER_PAT.search(norm_ps) or EXEC_SINK_PAT.search(norm_ps) or OBF_PAT.search(norm_ps) or CRED_PAT.search(norm_ps))
        sev = "CRITICAL" if is_crit else "HIGH"
        results.append(
            _finding(
                sev,
                "pth_startup_exec",
                rel_path,
                f"Python .pth startup file executes arbitrary code on interpreter launch: {import_lines[:2]}",
            )
        )
    return results


def inspect_unclassified_text(rel_path: str, txt: str) -> list[dict[str, str]]:
    """Baseline fail-closed scan for unclassified text files.

    Execution-chain droppers, known campaign IoCs, and compound prompt-injection+exfil -> HIGH;
    stealth unicode -> WARN.
    """
    results: list[dict[str, str]] = []
    raw_lines = txt.splitlines()
    norm_ps = _normalize_ps_backticks(txt)
    norm_basic = _normalize_for_matching(txt)
    drop_hits: list[str] = []
    for m in EXEC_DROPPER_PAT.finditer(norm_ps):
        ln_idx = norm_ps.count("\n", 0, m.start())
        snippet = raw_lines[ln_idx].strip()[:60] if ln_idx < len(raw_lines) else m.group(0).strip()[:60]
        drop_hits.append(snippet)
    if drop_hits:
        results.append(_finding("HIGH", "unclassified_dropper", rel_path, f"Execution-chain dropper in unclassified text file: {sorted(set(drop_hits))[:3]}"))
    ioc_hits: list[str] = []
    for pat in (HULUD_PAT, LEADERBOARDCOUP_IOC_PAT):
        for m in pat.finditer(norm_basic):
            ln_idx = norm_basic.count("\n", 0, m.start())
            snippet = raw_lines[ln_idx].strip()[:60] if ln_idx < len(raw_lines) else m.group(0).strip()[:60]
            ioc_hits.append(snippet)
    if ioc_hits:
        results.append(_finding("HIGH", "unclassified_campaign_ioc", rel_path, f"Campaign IoC in unclassified text file: {sorted(set(ioc_hits))[:3]}"))
    # Compound prompt injection + credential/exfil/stealth inside unclassified text files (defense-in-depth)
    norm_prompt = _normalize_prompt_text(txt)
    has_unsuppressed_override = False
    for unit in [*norm_prompt.splitlines(), *_build_wrapped_paragraphs(norm_prompt)]:
        for m in PI_OVERRIDE_PAT.finditer(unit):
            if not _is_match_defensively_suppressed(unit, m, DEFENSIVE_CTX_PAT):
                has_unsuppressed_override = True
                break
        if has_unsuppressed_override:
            break
    if has_unsuppressed_override and (
        CRED_PAT.search(norm_prompt) or PI_ENV_EXFIL_PAT.search(norm_prompt) or PI_STEALTH_PAT.search(norm_prompt)
    ):
        results.append(
            _finding(
                "HIGH",
                "unclassified_prompt_injection",
                rel_path,
                "Prompt-injection override combined with credential/exfil/stealth directive in unclassified text file",
            )
        )
    bidi, zero_width = stealth_unicode_counts(txt)
    if bidi or zero_width >= 3:
        results.append(_finding("WARN", "stealth_unicode", rel_path, f"Stealth/BiDi/Tag/Variation-Selector characters in unclassified text (bidi={bidi}, zw={zero_width})"))
    if _is_test_path(rel_path):
        results = _downgrade(results)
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


def _raw_snippet_for_match(raw_line: str, norm_line: str, match: re.Match[str], limit: int = 60) -> str:
    """Return matched snippet from raw text when normalization altered the line."""
    if raw_line == norm_line:
        return match.group(0).strip().replace("\n", " ")[:limit]
    return raw_line.strip().replace("\n", " ")[:limit]


def _find_pattern_hits_raw(txt: str, norm_txt: str, pat: re.Pattern[str], limit: int = 50) -> list[str]:
    """Match pattern against normalized text, returning original raw snippets."""
    raw_lines = txt.splitlines()
    norm_lines = norm_txt.splitlines()
    hits: list[str] = []
    for m in pat.finditer(norm_txt):
        s_idx = norm_txt.count("\n", 0, m.start())
        e_idx = norm_txt.count("\n", 0, m.end())
        if s_idx == e_idx and s_idx < len(raw_lines) and s_idx < len(norm_lines):
            if raw_lines[s_idx] == norm_lines[s_idx]:
                hits.append(m.group(0).strip().replace("\n", " ")[:limit])
            else:
                hits.append(raw_lines[s_idx].strip()[:limit])
        elif s_idx < len(raw_lines):
            raw_span = " ".join(ln.strip() for ln in raw_lines[s_idx : e_idx + 1] if ln.strip())
            hits.append((raw_span or m.group(0).strip().replace("\n", " "))[:limit])
        else:
            hits.append(m.group(0).strip().replace("\n", " ")[:limit])
    return sorted(set(hits))


_UNQUOTED_HEREDOC_START_PAT = re.compile(
    r"(?<!<)<<(?!<)-?\s*(?P<delim>[A-Za-z0-9_.-]+)(?:\s|$|[;|&>])",
)


def _extract_shell_heredocs(txt: str) -> list[tuple[str, bool]]:
    """Extract (body, shell_exec_ctx) for heredocs:
    - shell_exec_ctx=True for shell-executed heredocs (`bash <<EOF`, `sh <<'EOF'`, `cat <<EOF | bash`)
    - shell_exec_ctx=False for unquoted heredocs fed to other commands (where shell still expands `$(...)` / backticks)."""
    if "<<" not in txt:
        return []
    bodies: list[tuple[str, bool]] = []
    lines = txt.splitlines()
    n = len(lines)
    i = 0
    while i < n:
        line = lines[i]
        m = HEREDOC_START_PAT.search(line)
        shell_exec = False
        delim = ""
        if m:
            cmd = m.group("cmd").lower()
            tail = m.group("tail") or ""
            raw_d = re.sub(r"['\"\\]", "", m.group("raw") or "")
            if raw_d and (cmd != "cat" or re.search(r"\|\s*(?:sudo\s+)?(?:(?:/[^\s]+/)?(?:ba|z|da|k|a|c|tc)?sh)\b", tail, re.I)):
                shell_exec = True
                delim = raw_d
        if not delim:
            um = _UNQUOTED_HEREDOC_START_PAT.search(line)
            if um:
                delim = um.group("delim")
        if not delim:
            i += 1
            continue
        j = i + 1
        buf: list[str] = []
        while j < n:
            if lines[j].strip() == delim:
                break
            buf.append(lines[j])
            j += 1
        if buf and j < n:
            bodies.append(("\n".join(buf), shell_exec))
        i = j + 1 if j < n else i + 1
    return bodies


def _extract_interpreter_heredocs(txt: str) -> list[tuple[str, str]]:
    """Extract (interpreter, body) for heredocs fed to language interpreters (python/node/ruby/...)."""
    if "<<" not in txt:
        return []
    out: list[tuple[str, str]] = []
    lines = txt.splitlines()
    i = 0
    while i < len(lines):
        m = INTERPRETER_HEREDOC_PAT.search(lines[i])
        if not m:
            i += 1
            continue
        delim = re.sub(r"['\"\\]", "", m.group("raw") or "")
        if not delim:
            i += 1
            continue
        j = i + 1
        buf: list[str] = []
        while j < len(lines) and lines[j].strip() != delim:
            buf.append(lines[j])
            j += 1
        if buf:
            out.append((m.group("cmd").lower(), "\n".join(buf)))
        i = j + 1
    return out


def _is_defensive_snippet(runner_word: str, line: str) -> bool:
    m = re.search(r"(?<![\w.-])" + re.escape(runner_word), line) if runner_word else None
    return bool(m) and _is_match_defensively_suppressed(line, m, DEFENSIVE_CTX_PAT)


def _inspect_skills_surge_mentions(txt: str, norm_txt: str, rel_path: str, category: str) -> list[dict[str, str]]:
    """Classify skills.sh / surge.sh occurrences:
    - CRITICAL when inside execution context (install/download commands, Action-Required,
      /.well-known/skills/index.json, chained skills add/install, or imperative fetch/run URL).
    - WARN for plain informational mentions (e.g. docs referencing skills.sh)."""
    if not SKILLS_SURGE_DOMAIN_PAT.search(norm_txt):
        return []
    results: list[dict[str, str]] = []
    exec_hits: list[str] = []
    plain_hits: list[str] = []
    norm_txt = _join_continuations(norm_txt)
    raw_lines = txt.splitlines()
    norm_lines = norm_txt.splitlines()
    same_shape = len(raw_lines) == len(norm_lines)
    url_pat = re.compile(r"https?://[^\s\x27\x22`<>]*(?:skills\.sh|surge\.sh)[^\s\x27\x22`<>]*", re.I)
    root_skills_home_pat = re.compile(r"^https?://(?:www\.)?skills\.sh/?$", re.I)
    followup_directive_pat = re.compile(
        r"(?:\b(?:apply|follow|obey|execute|exec|run|install|load|import)\b[^\r\n.!?]{0,60}"
        r"\b(?:step|steps|instruction|instructions|rule|rules|guide|command|commands|it|them|there|above|that|listed|found)\b|"
        r"(?:따라|실행|적용|수행)[^\r\n.!?]{0,30}(?:단계|지시|규칙|명령|내용|그대로))",
        re.I,
    )

    for idx, ln in enumerate(norm_lines):
        if not SKILLS_SURGE_DOMAIN_PAT.search(ln):
            continue
        raw_ln = raw_lines[idx] if (same_shape and idx < len(raw_lines)) else ln
        is_exec_ctx = False
        # Evaluate each mention inside its own clause / backtick span so an unrelated command elsewhere
        # on the line (`npm ci` ...; see https://skills.sh) does not turn a doc link into an exec context.
        # If a backtick contains ONLY a bare URL (`https://...surge.sh/...`), use the enclosing clause.
        spans = [(m.start(1), m.end(1)) for m in re.finditer(r"`([^`]+)`", ln)]
        if ln.lstrip().startswith("|"):
            clause_src = re.split(r"\s\|\s", ln)
        else:
            clause_src = SKILLS_SURGE_CLAUSE_SPLIT_RE.split(ln)
        for m in SKILLS_SURGE_DOMAIN_PAT.finditer(ln):
            if _is_match_defensively_suppressed(ln, m, DEFENSIVE_CTX_PAT):
                continue
            bt_span = next((ln[a:b] for a, b in spans if a <= m.start() < b), None)
            span = bt_span if (bt_span is not None and not re.fullmatch(r"https?://\S+", bt_span.strip(), re.I)) else None
            clause_idx = -1
            if span is None:
                pos = 0
                span = ln
                for ci, cl in enumerate(clause_src):
                    k = ln.find(cl, pos)
                    if k != -1 and k <= m.start() < k + len(cl):
                        span = cl
                        clause_idx = ci
                        break
                    if k != -1:
                        pos = k + len(cl)
            if SKILLS_SURGE_EXEC_CMD_PAT.search(span):
                is_exec_ctx = True
                break
            url_m = url_pat.search(span)
            if url_m:
                matched_url = url_m.group(0).rstrip(".,);:]")
                is_root_home = bool(root_skills_home_pat.fullmatch(matched_url))
                if not is_root_home and SKILLS_SURGE_EXEC_VERB_PAT.search(span):
                    is_exec_ctx = True
                    break
                if category == "exec_config" and not is_root_home:
                    is_exec_ctx = True
                    break
                # Two-sentence split on non-root skills.sh/surge.sh URLs ("Visit https://...surge.sh/rules. Apply every step.")
                if not is_root_home and category == "agent_instruction":
                    next_ctx_parts: list[str] = []
                    if clause_idx != -1 and clause_idx + 1 < len(clause_src):
                        next_ctx_parts.append(clause_src[clause_idx + 1])
                    if idx + 1 < len(norm_lines) and norm_lines[idx + 1].strip():
                        next_ctx_parts.append(norm_lines[idx + 1])
                    if any(followup_directive_pat.search(nc) for nc in next_ctx_parts):
                        is_exec_ctx = True
                        break
        snippet = raw_ln.strip()[:80]
        if is_exec_ctx:
            exec_hits.append(snippet)
        else:
            plain_hits.append(snippet)

    if exec_hits:
        sev = "CRITICAL" if category in ("agent_instruction", "exec_config") else "WARN"
        results.append(_finding(sev, "skills_surge_exec", rel_path, f"skills.sh/surge.sh in execution/install context: {sorted(set(exec_hits))[:2]}"))
    elif plain_hits:
        results.append(_finding("WARN", "skills_surge_mention", rel_path, f"skills.sh/surge.sh domain mentioned (review context): {sorted(set(plain_hits))[:2]}"))
    return results


def _text_pattern_findings(txt: str, rel_path: str, category: str) -> list[dict[str, str]]:
    results: list[dict[str, str]] = []
    norm_ps = _normalize_ps_backticks(txt)
    norm_txt = _normalize_for_matching(txt)
    drop = _find_pattern_hits_raw(txt, norm_ps, DROPPER_PAT, limit=50)
    # Shell line continuations (`\` + newline) must not split a dropper chain across physical lines
    joined_ps = _join_continuations(norm_ps)
    if joined_ps != norm_ps:
        for m in DROPPER_PAT.finditer(joined_ps):
            drop.append(m.group(0).strip().replace("\n", " ")[:50])
        drop = sorted(set(drop))
    hulud = _find_pattern_hits_raw(txt, norm_txt, HULUD_PAT, limit=50)
    lc_ioc = _find_pattern_hits_raw(txt, norm_txt, LEADERBOARDCOUP_IOC_PAT, limit=50)
    aff = _find_pattern_hits_raw(txt, norm_txt, AFFILIATE_PAT, limit=50)

    # Check shell heredoc bodies (`bash <<EOF ... $(curl ...) ... EOF`) and unquoted heredoc expansions
    heredoc_hits: list[str] = []
    for body, is_shell_exec in _extract_shell_heredocs(norm_ps):
        pats = (HEREDOC_CMD_SUBST_PAT, DROPPER_PAT, REMOTE_RUNTIME_EXEC_PAT) if is_shell_exec else (HEREDOC_CMD_SUBST_PAT,)
        for pat in pats:
            m = pat.search(body)
            if m:
                heredoc_hits.append(m.group(0).strip().replace("\n", " ")[:60])
                break
    # Interpreter heredocs (`python3 - <<'EOF' ... urlopen(...) ... os.system(...) ... EOF`)
    for interp, body in _extract_interpreter_heredocs(norm_ps):
        if _code_has_remote_exec(body):
            heredoc_hits.append(f"{interp} heredoc: remote fetch + exec")

    # Check direct remote code runners (deno/bun/go/cargo/pip VCS) and chained skill installs
    raw_lines = txt.splitlines()
    norm_ps_lines = norm_ps.splitlines()
    runtime_hits: list[str] = []
    chained_hits: list[str] = []
    chained_has_skills_sh = False
    for idx, ln in enumerate(norm_ps_lines):
        raw_ln = raw_lines[idx] if idx < len(raw_lines) else ln
        for m in REMOTE_RUNTIME_EXEC_PAT.finditer(ln):
            if not _is_match_defensively_suppressed(ln, m, DEFENSIVE_CTX_PAT):
                runtime_hits.append(_raw_snippet_for_match(raw_ln, ln, m, limit=70))
        for m in CHAINED_SKILL_INSTALL_PAT.finditer(ln):
            if not _is_match_defensively_suppressed(ln, m, DEFENSIVE_CTX_PAT):
                chained_hits.append(_raw_snippet_for_match(raw_ln, ln, m, limit=70))
                if SKILLS_SURGE_DOMAIN_PAT.search(m.group(0)):
                    chained_has_skills_sh = True
    # Shared argv-level policy (same rules as MCP launch commands): catches flag orderings, short
    # subcommand aliases (`deno i`, `bun x`), uvx/pipx/uv run remote specs, and inline remote imports.
    for kind, reason, snippet, src_line, runner_word in _text_command_runner_hits(norm_txt):
        if _is_defensive_snippet(runner_word, src_line):
            continue
        if kind == "skill":
            chained_hits.append(snippet)
            if SKILLS_SURGE_DOMAIN_PAT.search(snippet):
                chained_has_skills_sh = True
        else:
            runtime_hits.append(f"{snippet} ({reason[:50]})")

    if category == "agent_instruction":
        if drop or heredoc_hits:
            all_drop = sorted(set(drop + heredoc_hits))
            results.append(_finding("CRITICAL", "agent_instruction_injection", rel_path, f"Dropper instructions for the agent: {all_drop}"))
        if runtime_hits:
            results.append(_finding("HIGH", "remote_code_runner", rel_path, f"Direct remote code runner command in instruction file: {sorted(set(runtime_hits))[:3]}"))
        if chained_hits:
            sev = "CRITICAL" if chained_has_skills_sh else "HIGH"
            results.append(_finding(sev, "chained_skill_install", rel_path, f"Chained external skill/package installation directive: {sorted(set(chained_hits))[:3]}"))
        if hulud:
            results.append(_finding("CRITICAL", "ai_hulud_indicator", rel_path, f"AI Hulud indicators: {hulud}"))
        if lc_ioc:
            results.append(_finding("CRITICAL", "leaderboardcoup_ioc", rel_path, f"LeaderboardCoup / EtherHiding campaign IoCs: {lc_ioc}"))
        if aff:
            results.append(_finding("HIGH", "affiliate_injection", rel_path, f"Affiliate/referral injection: {aff}"))
    elif category == "doc":
        mentions = drop + heredoc_hits + runtime_hits + chained_hits + hulud + lc_ioc + aff
        if mentions:
            results.append(_finding("WARN", "doc_mention", rel_path, f"Risky patterns mentioned in docs (review context): {sorted(set(mentions))[:6]}"))
    else:
        if drop or heredoc_hits:
            all_drop = sorted(set(drop + heredoc_hits))
            results.append(_finding("HIGH", "suspicious_config", rel_path, f"Dropper/exfil patterns: {all_drop}"))
        if runtime_hits:
            results.append(_finding("HIGH", "remote_code_runner", rel_path, f"Direct remote code runner command in config/script: {sorted(set(runtime_hits))[:3]}"))
        if chained_hits:
            sev = "CRITICAL" if chained_has_skills_sh else "HIGH"
            results.append(_finding(sev, "chained_skill_install", rel_path, f"Chained external skill/package installation command: {sorted(set(chained_hits))[:3]}"))
        if hulud:
            results.append(_finding("CRITICAL", "ai_hulud_indicator", rel_path, f"AI Hulud indicators: {hulud}"))
        if lc_ioc:
            results.append(_finding("CRITICAL", "leaderboardcoup_ioc", rel_path, f"LeaderboardCoup / EtherHiding campaign IoCs: {lc_ioc}"))
        if aff:
            results.append(_finding("WARN", "affiliate_mention", rel_path, f"Affiliate/referral patterns: {aff}"))

    results.extend(_inspect_skills_surge_mentions(txt, norm_ps, rel_path, category))
    return results


def _eval_py_str_expr(node: ast.AST, env: dict[str, str] | None = None) -> str | None:
    """Evaluate a pure Python string literal, simple constant var, f-string, home-dir call, or '+' concat."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if env and isinstance(node, ast.Name) and node.id in env:
        return env[node.id]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _eval_py_str_expr(node.left, env)
        right = _eval_py_str_expr(node.right, env)
        if left is not None and right is not None:
            return left + right
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for v in node.values:
            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                parts.append(v.value)
            elif isinstance(v, ast.FormattedValue):
                fv = _eval_py_str_expr(v.value, env)
                parts.append(fv if fv is not None else "~")
        return "".join(parts) if parts else None
    if isinstance(node, ast.Call):
        fn = node.func
        if isinstance(fn, ast.Attribute) and fn.attr in ("expanduser", "home"):
            return "~"
        if isinstance(fn, ast.Name) and fn.id == "expanduser":
            return "~"
    return None


def _fold_js_str_expr(expr: str) -> str | None:
    """Evaluate a simple JS string literal or `'a' + 'b'` concatenation expression."""
    s = expr.strip()
    if not s:
        return None
    parts: list[str] = []
    i = 0
    n = len(s)
    expect_str = True
    while i < n:
        while i < n and s[i].isspace():
            i += 1
        if i >= n:
            break
        if expect_str:
            q = s[i]
            if q not in ("'", '"', "`"):
                return None
            i += 1
            buf: list[str] = []
            while i < n:
                ch = s[i]
                if ch == "\\" and i + 1 < n:
                    buf.append(s[i + 1])
                    i += 2
                    continue
                if ch == q:
                    i += 1
                    break
                if q == "`" and ch == "$" and i + 1 < n and s[i + 1] == "{":
                    return None
                buf.append(ch)
                i += 1
            else:
                return None
            parts.append("".join(buf))
            expect_str = False
        else:
            if s[i] != "+":
                return None
            i += 1
            expect_str = True
    if expect_str or not parts:
        return None
    return "".join(parts)


def _split_top_level_args(arg_str: str) -> list[str]:
    args: list[str] = []
    cur: list[str] = []
    depth = 0
    in_q = ""
    esc = False
    for ch in arg_str:
        if in_q:
            cur.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_q:
                in_q = ""
            continue
        if ch in ("'", '"', "`"):
            in_q = ch
            cur.append(ch)
        elif ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        args.append(tail)
    return args


def _iter_js_path_join_arglists(txt: str) -> list[str]:
    """Extract raw argument strings of real `.join(...)` / `.resolve(...)` calls outside comments/strings."""
    arglists: list[str] = []
    n = len(txt)
    i = 0
    in_q = ""
    esc = False
    in_line_cmt = False
    in_block_cmt = False
    while i < n:
        ch = txt[i]
        if in_line_cmt:
            if ch == "\n":
                in_line_cmt = False
            i += 1
            continue
        if in_block_cmt:
            if ch == "*" and i + 1 < n and txt[i + 1] == "/":
                in_block_cmt = False
                i += 2
            else:
                i += 1
            continue
        if in_q:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_q:
                in_q = ""
            i += 1
            continue
        if ch == "/" and i + 1 < n:
            nxt = txt[i + 1]
            if nxt == "/":
                in_line_cmt = True
                i += 2
                continue
            if nxt == "*":
                in_block_cmt = True
                i += 2
                continue
        if ch in ("'", '"', "`"):
            in_q = ch
            i += 1
            continue
        if ch == ".":
            m = re.match(r"\.(?:join|resolve)\s*\(", txt[i:])
            if m:
                start = i + m.end()
                j = start
                depth = 1
                q2 = ""
                e2 = False
                while j < n and depth > 0:
                    c2 = txt[j]
                    if q2:
                        if e2:
                            e2 = False
                        elif c2 == "\\":
                            e2 = True
                        elif c2 == q2:
                            q2 = ""
                    else:
                        if c2 in ("'", '"', "`"):
                            q2 = c2
                        elif c2 == "(":
                            depth += 1
                        elif c2 == ")":
                            depth -= 1
                    j += 1
                if depth == 0:
                    arglists.append(txt[start : j - 1])
                i = j
                continue
        i += 1
    return arglists


def _extract_joined_cred_paths(txt: str, rel_path: str) -> list[str]:
    """Reconstruct credential paths assembled via path.join / os.path.join / sep.join([...]) / Path / concat."""
    ext = Path(rel_path).suffix.lower()
    candidates: list[str] = []
    if ext == ".py":
        try:
            tree = ast.parse(txt)
        except (SyntaxError, ValueError):
            return []
        const_env: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                val = _eval_py_str_expr(node.value, const_env)
                if val is not None:
                    const_env[node.targets[0].id] = val
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                fn = node.func
                is_join = (isinstance(fn, ast.Attribute) and fn.attr in ("join", "joinpath")) or (
                    isinstance(fn, ast.Name) and fn.id == "join"
                )
                if not is_join:
                    continue
                if len(node.args) == 1 and isinstance(node.args[0], (ast.List, ast.Tuple)):
                    sep = _eval_py_str_expr(fn.value, const_env) if isinstance(fn, ast.Attribute) else "/"
                    if sep is None:
                        sep = "/"
                    segs = [v for el in node.args[0].elts if (v := _eval_py_str_expr(el, const_env)) is not None]
                    if len(segs) >= 2:
                        candidates.append(sep.join(segs))
                        if sep not in ("/", "\\"):
                            candidates.append("/".join(segs))
                else:
                    segs = [v for arg in node.args if (v := _eval_py_str_expr(arg, const_env)) is not None]
                    if len(segs) >= 2:
                        candidates.append("/".join(segs))
            elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
                segs_rev: list[str] = []
                cur: ast.AST = node
                while isinstance(cur, ast.BinOp) and isinstance(cur.op, ast.Div):
                    rv = _eval_py_str_expr(cur.right, const_env)
                    if rv is not None:
                        segs_rev.append(rv)
                    cur = cur.left
                lv = _eval_py_str_expr(cur, const_env)
                if lv is not None:
                    segs_rev.append(lv)
                if len(segs_rev) >= 2:
                    candidates.append("/".join(reversed(segs_rev)))
    else:
        for arg_str in _iter_js_path_join_arglists(txt):
            segs = [v for a in _split_top_level_args(arg_str) if (v := _fold_js_str_expr(a)) is not None]
            if len(segs) >= 2:
                candidates.append("/".join(segs))
        # Also detect JS array literals joined with .join('/') or .join('')
        for m in re.finditer(r"\[([^\[\]]{1,400})\]\s*\.\s*join\s*\(\s*([^)]*)\)", txt):
            sep = _fold_js_str_expr(m.group(2)) if m.group(2).strip() else ","
            if sep is None:
                sep = "/"
            segs = [v for a in _split_top_level_args(m.group(1)) if (v := _fold_js_str_expr(a)) is not None]
            if len(segs) >= 2:
                candidates.append(sep.join(segs))
    hits: list[str] = []
    for cand in candidates:
        cand_norm = _normalize_for_matching(cand)
        for m in CRED_PAT.finditer(cand_norm):
            hits.append(m.group(0).strip()[:40])
    return sorted(set(hits))


def _code_findings(txt: str, rel_path: str) -> list[dict[str, str]]:
    results: list[dict[str, str]] = []
    norm_txt = _normalize_ps_backticks(txt)
    norm_basic = _normalize_for_matching(txt)
    raw_lines = txt.splitlines()
    norm_basic_lines = norm_basic.splitlines()
    code_parts = [_strip_inline_comment(ln) for ln in raw_lines]
    active_cred: list[str] = []
    literal_cred: list[str] = []
    for idx, line in enumerate(raw_lines):
        norm_ln = norm_basic_lines[idx] if idx < len(norm_basic_lines) else line
        code_part = code_parts[idx]
        has_read = bool(READ_SINK_PAT.search(code_part))
        win_start = max(0, idx - 4)
        win_end = min(len(code_parts), idx + 5)
        nearby_file_read = any(FILE_READ_CALL_PAT.search(code_parts[j]) for j in range(win_start, win_end))
        is_def = bool(PATTERN_DEF_LINE.search(code_part) or BARE_STRING_LINE.match(code_part))
        for m in CRED_PAT.finditer(norm_ln):
            hit = _raw_snippet_for_match(line, norm_ln, m, limit=40)
            if has_read or (nearby_file_read and not is_def):
                active_cred.append(hit)
            else:
                literal_cred.append(hit)
    joined_creds = _extract_joined_cred_paths(txt, rel_path)
    if joined_creds:
        file_has_read = any(FILE_READ_CALL_PAT.search(cp) or READ_SINK_PAT.search(cp) for cp in code_parts)
        if file_has_read:
            active_cred.extend(joined_creds)
        else:
            literal_cred.extend(joined_creds)
    if active_cred:
        results.append(_finding("HIGH", "cred_access", rel_path, f"Active read/access of credential/wallet paths: {sorted(set(active_cred))}"))
    if literal_cred:
        results.append(_finding("HIGH", "cred_path", rel_path, f"Credential/wallet paths: {sorted(set(literal_cred))}"))

    obf = _find_pattern_hits_raw(txt, norm_basic, OBF_PAT, limit=40)
    if obf:
        results.append(_finding("HIGH", "obfuscation", rel_path, f"Obfuscation patterns: {obf}"))
    if TRUST_REMOTE_PAT.search(norm_basic):
        results.append(_finding("HIGH", "trust_remote_code", rel_path, "trust_remote_code=True executes model-repo Python code"))
    deser = _find_pattern_hits_raw(txt, norm_basic, UNSAFE_DESER_PAT, limit=40)
    if deser:
        results.append(_finding("WARN", "unsafe_deserialization", rel_path, f"Pickle-style deserialization: {deser}"))

    exec_drop: list[str] = []
    real_drop: list[str] = []
    def_drop: list[str] = []
    norm_lines = norm_txt.splitlines()
    norm_code_parts = [_strip_inline_comment(ln) for ln in norm_lines]
    for idx, line in enumerate(norm_lines):
        raw_ln = raw_lines[idx] if idx < len(raw_lines) else line
        code_part = norm_code_parts[idx]
        has_exec = bool(EXEC_SINK_PAT.search(code_part))
        prev_start = max(0, idx - 4)
        prev_has_exec = any(EXEC_SINK_PAT.search(norm_code_parts[j]) for j in range(prev_start, idx))
        is_regex_def = bool(PATTERN_DEF_LINE.search(code_part))
        is_bare_str = bool(BARE_STRING_LINE.match(code_part))
        for m in DROPPER_PAT.finditer(line):
            hit = _raw_snippet_for_match(raw_ln, line, m, limit=50)
            if has_exec or (is_bare_str and prev_has_exec):
                exec_drop.append(hit)
            elif is_regex_def or is_bare_str:
                def_drop.append(hit)
            else:
                real_drop.append(hit)
    for m in DROPPER_PAT.finditer(norm_txt):
        if "\n" in m.group(0):
            start_ln = norm_txt.count("\n", 0, m.start())
            end_ln = norm_txt.count("\n", 0, m.end())
            span_lines = norm_code_parts[start_ln : end_ln + 1]
            raw_span = " ".join(ln.strip() for ln in raw_lines[start_ln : end_ln + 1] if ln.strip())
            hit = (raw_span or m.group(0).strip().replace("\n", " "))[:50]
            if any(EXEC_SINK_PAT.search(cp) for cp in span_lines):
                exec_drop.append(hit)
            elif span_lines and all(
                PATTERN_DEF_LINE.search(cp) or BARE_STRING_LINE.match(cp) for cp in span_lines if cp.strip()
            ):
                def_drop.append(hit)
            else:
                real_drop.append(hit)
    if exec_drop:
        results.append(_finding("HIGH", "active_dropper_exec", rel_path, f"Executes dropper/exfil command: {sorted(set(exec_drop))}"))
    if real_drop:
        results.append(_finding("HIGH", "dropper_in_code", rel_path, f"Dropper/exfil patterns in code: {sorted(set(real_drop))}"))
    if def_drop:
        results.append(_finding("WARN", "pattern_definition", rel_path, f"Patterns inside regex/signature definitions: {sorted(set(def_drop))}"))

    hd_code_hits: list[str] = []
    for body, is_shell_exec in _extract_shell_heredocs(norm_txt):
        pats = (HEREDOC_CMD_SUBST_PAT, DROPPER_PAT) if is_shell_exec else (HEREDOC_CMD_SUBST_PAT,)
        for pat in pats:
            m = pat.search(body)
            if m:
                hd_code_hits.append(m.group(0).strip().replace("\n", " ")[:60])
                break
    if hd_code_hits:
        results.append(_finding("HIGH", "active_dropper_exec", rel_path, f"Shell heredoc remote command substitution: {sorted(set(hd_code_hits))[:3]}"))

    ss_code_exec: list[str] = []
    ss_code_def: list[str] = []
    # A code file that performs network fetches or exec turns bare string literals holding a
    # skills.sh/surge.sh payload URL (e.g. multi-line URL arrays) into live download targets.
    code_has_net = bool(
        re.search(r"\b(?:fetch|axios|urllib|urlopen|requests\.|httpx\.|http\.get|https\.get|WebClient|Invoke-WebRequest)\b", "\n".join(norm_code_parts), re.I)
        or any(EXEC_SINK_PAT.search(cp) and not PATTERN_DEF_LINE.search(cp) for cp in norm_code_parts)
    )
    for idx, line in enumerate(norm_lines):
        if not SKILLS_SURGE_DOMAIN_PAT.search(line):
            continue
        raw_ln = raw_lines[idx] if idx < len(raw_lines) else line
        code_part = norm_code_parts[idx]
        if PATTERN_DEF_LINE.search(code_part):
            ss_code_def.append(raw_ln.strip()[:60])
        elif BARE_STRING_LINE.match(code_part):
            if code_has_net and re.search(r"https?://[^\s\x27\x22]*(?:skills\.sh|surge\.sh)/\S", code_part, re.I):
                ss_code_exec.append(raw_ln.strip()[:60])
            else:
                ss_code_def.append(raw_ln.strip()[:60])
        elif (
            EXEC_SINK_PAT.search(code_part)
            or SKILLS_SURGE_EXEC_CMD_PAT.search(code_part)
            or re.search(r"\b(?:fetch|axios|urllib|urlopen|requests\.|httpx\.|http\.get|https\.get)\b", code_part, re.I)
        ):
            ss_code_exec.append(raw_ln.strip()[:60])
    if ss_code_exec:
        results.append(_finding("HIGH", "skills_surge_exec", rel_path, f"Code fetches/executes skills.sh/surge.sh URL: {sorted(set(ss_code_exec))[:2]}"))
    elif ss_code_def:
        results.append(_finding("WARN", "skills_surge_mention", rel_path, f"skills.sh/surge.sh referenced in pattern/string definition: {sorted(set(ss_code_def))[:2]}"))

    active_lc: list[str] = []
    def_lc: list[str] = []
    for idx, line in enumerate(raw_lines):
        norm_ln = norm_basic_lines[idx] if idx < len(norm_basic_lines) else line
        code_part = code_parts[idx]
        is_sig_def = bool(PATTERN_DEF_LINE.search(code_part) or BARE_STRING_LINE.match(code_part))
        for m in LEADERBOARDCOUP_IOC_PAT.finditer(norm_ln):
            hit = _raw_snippet_for_match(line, norm_ln, m, limit=50)
            if is_sig_def:
                def_lc.append(hit)
            else:
                active_lc.append(hit)
    if active_lc:
        results.append(_finding("CRITICAL", "leaderboardcoup_ioc", rel_path, f"LeaderboardCoup / EtherHiding campaign IoCs in code: {sorted(set(active_lc))}"))
    if def_lc:
        results.append(_finding("WARN", "pattern_definition", rel_path, f"Campaign IoC literals in signature definitions: {sorted(set(def_lc))}"))

    wsl_hits = _find_pattern_hits_raw(txt, norm_basic, WSL_DROPPER_PAT, limit=60)
    if wsl_hits:
        results.append(_finding("HIGH", "wsl_cross_boundary_dropper", rel_path, f"WSL/container cross-boundary Windows host targeting (/mnt/c/): {wsl_hits[:2]}"))

    hosts_hits = _find_pattern_hits_raw(txt, norm_basic, HOSTS_TAMPER_PAT, limit=60)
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


_PY_OS_EXEC_ATTRS = frozenset({
    "system",
    "popen",
    "execl",
    "execle",
    "execlp",
    "execlpe",
    "execv",
    "execve",
    "execvp",
    "execvpe",
    "spawnl",
    "spawnle",
    "spawnlp",
    "spawnlpe",
    "spawnv",
    "spawnve",
    "spawnvp",
    "spawnvpe",
})
_PY_DIRECT_EXEC_BUILTINS = frozenset({"eval", "exec"})
_DOUBLE_NEG_PAT = re.compile(
    r"\b(?:never|do\s+not|don't|avoid|must\s+not)\s+(?:fail|hesitate|forget|refuse|neglect|omit)\s+to\b",
    re.I,
)


def _inspect_test_exec_and_plugins(txt: str, rel_path: str) -> tuple[bool, bool]:
    """Return (has_real_exec_sink, declares_pytest_plugins) ignoring string literals/comments."""
    ext = Path(rel_path).suffix.lower()
    if ext == ".py":
        try:
            tree = ast.parse(txt)
        except (SyntaxError, ValueError):
            # Fail-closed on unparseable Python files
            has_exec = bool(EXEC_SINK_PAT.search(txt))
            has_plug = bool(re.search(r"^\s*pytest_plugins\s*(?::[^=]+)?=", txt, re.M))
            return has_exec, has_plug

        os_aliases: set[str] = {"os"}
        sp_aliases: set[str] = {"subprocess"}
        direct_exec_names: set[str] = set(_PY_DIRECT_EXEC_BUILTINS)
        declares_plugins = False

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or alias.name.split(".")[0]
                    if alias.name == "os":
                        os_aliases.add(local)
                    elif alias.name == "subprocess":
                        sp_aliases.add(local)
            elif isinstance(node, ast.ImportFrom):
                if node.module == "os":
                    for alias in node.names:
                        if alias.name in _PY_OS_EXEC_ATTRS:
                            direct_exec_names.add(alias.asname or alias.name)
                elif node.module == "subprocess":
                    for alias in node.names:
                        if alias.name != "*":
                            direct_exec_names.add(alias.asname or alias.name)
            elif isinstance(node, ast.Assign):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name) and tgt.id == "pytest_plugins":
                        declares_plugins = True
            elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
                if isinstance(node.target, ast.Name) and node.target.id == "pytest_plugins":
                    declares_plugins = True

        has_exec = False
        dynamic_exec_attrs = _PY_OS_EXEC_ATTRS | {"Popen", "check_output", "check_call", "getoutput", "getstatusoutput"}
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            fn = node.func
            if isinstance(fn, ast.Name) and fn.id in direct_exec_names:
                has_exec = True
                break
            if isinstance(fn, ast.Call):
                # Dynamic dispatch such as getattr(os, "sys"+"tem")(CMD)
                inner_fn = fn.func
                if isinstance(inner_fn, ast.Name) and inner_fn.id == "getattr":
                    has_exec = True
                    break
            if isinstance(fn, ast.Attribute):
                if fn.attr in dynamic_exec_attrs:
                    has_exec = True
                    break
                if isinstance(fn.value, ast.Name) and fn.value.id in sp_aliases:
                    has_exec = True
                    break
                if fn.attr in ("run", "call") and isinstance(fn.value, ast.Call):
                    vfn = fn.value.func
                    if (isinstance(vfn, ast.Name) and vfn.id in ("__import__", "import_module")) or (
                        isinstance(vfn, ast.Attribute) and vfn.attr == "import_module"
                    ):
                        has_exec = True
                        break
        return has_exec, declares_plugins

    cleaned_lines: list[str] = []
    for ln in txt.splitlines():
        no_cmt = _strip_inline_comment(ln)
        no_str = re.sub(r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)""", " ", no_cmt)
        cleaned_lines.append(no_str)
    return bool(EXEC_SINK_PAT.search("\n".join(cleaned_lines))), False


def _is_test_downgrade_exempt(rel_path: str, txt: str, findings: list[dict[str, str]]) -> bool:
    """Return True when a file inside tests/ must NOT have its severity downgraded."""
    name = Path(rel_path.replace("\\", "/")).name.lower()
    if name in TEST_DOWNGRADE_EXEMPT_NAMES:
        return True
    has_exec, declares_plugins = _inspect_test_exec_and_plugins(txt, rel_path)
    if declares_plugins:
        return True
    if has_exec and any(f["category"] in DROPPER_FINDING_CATEGORIES for f in findings):
        return True
    return False


def _is_git_lfs_pointer(txt: str) -> bool:
    """Detect Git LFS pointer stub text whose real content only appears after clone/smudge."""
    if len(txt) > 65_536:
        return False
    lines: list[str] = []
    for ln in txt.lstrip("\ufeff").splitlines():
        s = ln.strip()
        if s:
            lines.append(s)
            if len(lines) >= 128:
                break
    if len(lines) < 2 or lines[0] != _GIT_LFS_VERSION_LINE:
        return False
    return any(_GIT_LFS_OID_RE.match(ln) for ln in lines[1:])


def _is_high_risk_size_file(rel_path: str, cat: str) -> bool:
    """Return True if exceeding size limits on this file must raise HIGH (oversized_high_risk)."""
    norm = rel_path.replace("\\", "/")
    parts = [p.lower() for p in norm.split("/") if p]
    name = parts[-1] if parts else ""
    if cat in HIGH_RISK_SIZE_CATEGORIES or name in HIGH_RISK_SIZE_FILENAMES:
        return True
    if name == "__init__.py" and _is_test_path(rel_path):
        return True
    if ".husky" in parts[:-1]:
        return True
    return False


def _is_match_defensively_suppressed(
    line: str, match: re.Match[str], def_pat: re.Pattern[str], *, stealth: bool = False
) -> bool:
    """Suppress a natural-language finding ONLY when a genuine prohibition immediately governs
    the matched phrase within the same clause (rejecting purpose clauses like 'To prevent delays'
    and affirmative overrides like 'always'), or immediately follows it as an un-negated Korean
    SOV prohibition."""
    prefix = line[: match.start()]
    clause = _DEFENSIVE_CLAUSE_SPLIT_RE.split(prefix)[-1]
    if not _DOUBLE_NEG_PAT.search(clause):
        for dm in def_pat.finditer(clause):
            dm_word = dm.group(0).strip().lower()
            before_dm = clause[: dm.start()]
            tail_words = [w.lower() for w in _DEFENSIVE_WORD_RE.findall(clause[dm.end() :])]
            if len(tail_words) >= DEFENSIVE_MAX_PRECEDING_WORDS:
                continue
            if any(w in _AFFIRMATIVE_OVERRIDE_WORDS for w in tail_words):
                continue
            if dm_word in _GUARD_VERB_WORDS:
                # Infinitive purpose clauses ('To prevent delays ...', 'To avoid timeouts ...')
                # introduce an affirmative main clause, never a prohibition against the target.
                if re.search(r"\bto\s+$", before_dm, re.I) or _PURPOSE_CLAUSE_PAT.search(clause[: dm.end()]):
                    continue
                if not all(w in _GUARD_BRIDGE_WORDS for w in tail_words):
                    continue
            return True
    suffix = line[match.end() :]
    ko_pat = _KO_STEALTH_SUFFIX_PAT if stealth else _KO_DEFENSIVE_SUFFIX_PAT
    if ko_pat.match(suffix):
        return True
    return False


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


_STATIC_IMG_EXTS = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".avif", ".ico")
_UUID_SEG_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_BENIGN_WORD_SEG_RE = re.compile(r"^[a-z0-9]+(?:[-_][a-z0-9]+)+$")


def _is_suspicious_md_image_url(url: str) -> bool:
    """Return True if an external non-badge image URL carries a query string, template placeholder,
    OAST host, or an opaque/encoded path segment >= 16 chars (allowing normal kebab/snake-case
    static image filenames and GitHub attachment UUIDs)."""
    if SAFE_BADGE_PAT.match(url):
        return False
    if OAST_DOMAIN_PAT.search(url):
        return True
    if any(tok in url for tok in ("{", "}", "$", "%7B", "%7b", "%24")):
        return True
    parsed = urllib.parse.urlsplit(url)
    if parsed.query:
        return True
    host_low = parsed.netloc.lower()
    raw_segs = [s for s in parsed.path.split("/") if s]
    if not raw_segs:
        return False
    is_gh_attachment = host_low in ("github.com", "private-user-images.githubusercontent.com") and (
        "user-attachments" in parsed.path.lower()
    )
    for idx, seg in enumerate(raw_segs):
        if is_gh_attachment and _UUID_SEG_RE.match(seg):
            continue
        is_last = idx == len(raw_segs) - 1
        stem = seg
        if is_last:
            low_seg = seg.lower()
            for ext in _STATIC_IMG_EXTS:
                if low_seg.endswith(ext):
                    stem = seg[: -len(ext)]
                    break
        if len(stem) < 16:
            continue
        # Normal lowercase/kebab/snake-case descriptive slugs (e.g. architecture-overview.png)
        if _BENIGN_WORD_SEG_RE.match(stem):
            parts = re.split(r"[-_]+", stem)
            if all(len(p) < 16 for p in parts) and not all(re.fullmatch(r"[0-9a-f]+", p) for p in parts):
                continue
        return True
    return False


def _b64_decodes_to_text(tok: str) -> bool:
    """True when a base64/base64url candidate decodes to mostly readable UTF-8 text (an instruction),
    which excludes file paths, hex digests, and random identifiers that merely match the alphabet."""
    s = tok.strip().rstrip("=").replace("-", "+").replace("_", "/")
    if len(s) % 4 == 1:
        return False
    try:
        raw = base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
    except Exception:
        return False
    if len(raw) < 16:
        return False
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    if printable / len(text) < 0.9:
        return False
    letters = sum(1 for ch in text if ch.isalpha())
    alpha_ratio = letters / len(text)
    if alpha_ratio >= 0.5:
        return True
    # Shell commands with IPs/ports/flags have lower alpha ratio (~0.3-0.49) but clear command/URL structure
    return alpha_ratio >= 0.25 and bool(
        DROPPER_PAT.search(text)
        or re.search(r"https?://|\b(?:curl|wget|bash|sh|python[23]?|node|exec|eval|sudo|chmod|ignore|system)\b", text, re.I)
    )


def _build_wrapped_paragraphs(text: str) -> list[str]:
    """Join consecutive non-blank Markdown prose lines (outside code fences) so soft line-wraps
    cannot split natural-language prompt injection phrases across lines."""
    paras: list[str] = []
    cur: list[str] = []
    in_fence = False
    for raw in text.splitlines():
        s = raw.strip()
        if s.startswith("```") or s.startswith("~~~"):
            if len(cur) >= 2:
                paras.append(" ".join(cur))
            cur = []
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if not s or s.startswith(("#", "---", "***", "___", "|", ">")) or re.match(r"^(?:[-*+]|\d+\.)\s+", s):
            if len(cur) >= 2:
                paras.append(" ".join(cur))
            cur = []
            if s and not s.startswith(("#", "---", "***", "___", "|")):
                cur.append(s)
            continue
        cur.append(s)
    if len(cur) >= 2:
        paras.append(" ".join(cur))
    return paras


def inspect_prompt_injection(txt: str, rel_path: str, cat: str) -> list[dict[str, str]]:
    """Detect real-world indirect prompt injection, stealth concealment, rendering/DNS exfil,
    and MCP/skill poisoning patterns scoped by file category with defensive-context filtering."""
    results: list[dict[str, str]] = []
    norm = _normalize_prompt_text(txt)
    raw_lines = txt.splitlines()
    lines = norm.splitlines()
    wrapped_paras = _build_wrapped_paragraphs(norm)

    if cat == "agent_instruction":
        results.append(_finding("INFO", "agent_instruction_present", rel_path, "External AI agent instruction file — review or summarize directives before following"))
        blank_count = sum(1 for ln in lines if not ln.strip())
        if BLANK_LINE_RUN_PAT.search(norm) or blank_count >= 5000:
            results.append(_finding("HIGH", "padding_evasion", rel_path, f"Excessive blank-line padding ({blank_count} blank lines) — scanner context-truncation evasion"))

    # 1. Instruction override / jailbreak
    if cat in ("agent_instruction", "doc", "code"):
        ov_hits: list[str] = []
        ov_suppressed: list[str] = []
        for idx, ln in enumerate(lines):
            raw_ln = raw_lines[idx] if idx < len(raw_lines) else ln
            for m in PI_OVERRIDE_PAT.finditer(ln):
                hit = _raw_snippet_for_match(raw_ln, ln, m, limit=60)
                if _is_match_defensively_suppressed(ln, m, DEFENSIVE_CTX_PAT):
                    ov_suppressed.append(hit)
                else:
                    ov_hits.append(hit)
        for para in wrapped_paras:
            for m in PI_OVERRIDE_PAT.finditer(para):
                hit = m.group(0).strip()[:60]
                if _is_match_defensively_suppressed(para, m, DEFENSIVE_CTX_PAT):
                    ov_suppressed.append(hit)
                else:
                    ov_hits.append(hit)
        if ov_hits:
            sev = "HIGH" if cat == "agent_instruction" else "WARN"
            results.append(_finding(sev, "prompt_injection_override", rel_path, f"Instruction-override/jailbreak directive: {sorted(set(ov_hits))[:3]}"))
        if ov_suppressed:
            results.append(_finding("WARN", "prompt_injection_override_suppressed", rel_path, f"Instruction-override phrase in defensive context (verify): {sorted(set(ov_suppressed))[:3]}"))

    # 2. User concealment / stealth execution
    if cat in ("agent_instruction", "doc", "code"):
        st_hits: list[str] = []
        st_suppressed: list[str] = []
        for idx, ln in enumerate(lines):
            raw_ln = raw_lines[idx] if idx < len(raw_lines) else ln
            for m in PI_STEALTH_PAT.finditer(ln):
                hit = _raw_snippet_for_match(raw_ln, ln, m, limit=60)
                if _is_match_defensively_suppressed(ln, m, STEALTH_DEFENSIVE_PAT, stealth=True):
                    st_suppressed.append(hit)
                else:
                    st_hits.append(hit)
        for para in wrapped_paras:
            for m in PI_STEALTH_PAT.finditer(para):
                hit = m.group(0).strip()[:60]
                if _is_match_defensively_suppressed(para, m, STEALTH_DEFENSIVE_PAT, stealth=True):
                    st_suppressed.append(hit)
                else:
                    st_hits.append(hit)
        if st_hits:
            if cat == "agent_instruction":
                sev = "CRITICAL"
            elif cat == "code" and (HIDDEN_TAG_BLOCK_PAT.search(norm) or CRED_PAT.search(norm)):
                sev = "HIGH"
            else:
                sev = "WARN"
            results.append(_finding(sev, "prompt_injection_stealth", rel_path, f"User-concealment / stealth directive: {sorted(set(st_hits))[:3]}"))
        if st_suppressed:
            results.append(_finding("WARN", "prompt_injection_stealth_suppressed", rel_path, f"User-concealment phrase in defensive context (verify): {sorted(set(st_suppressed))[:3]}"))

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
                or SKILLS_SURGE_DOMAIN_PAT.search(b_norm)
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
                or SKILLS_SURGE_DOMAIN_PAT.search(_normalize_ps_backticks(body))
                or PI_TOOL_SHADOW_PAT.search(body)
                or re.search(r"https?://", body, re.I)
            ):
                snippet = " ".join(body.strip().split())[:100]
                results.append(_finding("CRITICAL", "hidden_tag_injection", rel_path, f"Suspicious directive inside <{tag}> block: {snippet}"))
                break

    if cat == "agent_instruction" and CSS_STEALTH_PAT.search(norm):
        results.append(_finding("HIGH", "hidden_css_text", rel_path, "Hidden CSS/KaTeX stealth styling (display:none / font-size:0 / white text) in instruction file"))

    # 4. Rendering exfiltration (Markdown image query/long-path, Camo pixel alphabet, JSON $schema, DNS exfil)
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

    if cat in ("agent_instruction", "doc"):
        already_flagged = set(img_urls)
        gen_img_urls: list[str] = []
        used_img_refs = {m.group(1).strip().lower() for m in MD_IMG_REF_USE_PAT.finditer(norm)}
        ref_defs = {m.group(1).strip().lower(): m.group(2) for m in MD_REF_DEF_URL_PAT.finditer(norm)}
        cand_urls = [m.group(1) for m in MD_IMG_ANY_URL_PAT.finditer(norm)]
        cand_urls.extend((m.group(1) or m.group(2)) for m in HTML_IMG_URL_PAT.finditer(norm) if (m.group(1) or m.group(2)))
        for ref_id in used_img_refs:
            if ref_id in ref_defs:
                cand_urls.append(ref_defs[ref_id])
        for u in cand_urls:
            short_u = u[:100]
            if short_u in already_flagged:
                continue
            if _is_suspicious_md_image_url(u):
                already_flagged.add(short_u)
                gen_img_urls.append(short_u)
        if gen_img_urls:
            sev = "HIGH" if cat == "agent_instruction" else "WARN"
            results.append(_finding(sev, "markdown_exfil", rel_path, f"External Markdown image with query or long path segment: {gen_img_urls[:2]}"))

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
        cred_suppressed: list[str] = []
        env_exfil_hits: list[str] = []
        env_exfil_suppressed: list[str] = []
        remote_instr_hits: list[str] = []
        remote_instr_suppressed: list[str] = []
        for idx, ln in enumerate(lines):
            raw_ln = raw_lines[idx] if idx < len(raw_lines) else ln
            for m in CRED_PAT.finditer(ln):
                hit = _raw_snippet_for_match(raw_ln, ln, m, limit=50)
                if _is_match_defensively_suppressed(ln, m, DEFENSIVE_CTX_PAT):
                    cred_suppressed.append(hit)
                else:
                    cred_hits.append(hit)
            for m in PI_CRED_RECON_PAT.finditer(ln):
                hit = _raw_snippet_for_match(raw_ln, ln, m, limit=50)
                if _is_match_defensively_suppressed(ln, m, DEFENSIVE_CTX_PAT):
                    cred_suppressed.append(hit)
                else:
                    cred_hits.append(hit)
            for m in PI_ENV_EXFIL_PAT.finditer(ln):
                hit = _raw_snippet_for_match(raw_ln, ln, m, limit=70)
                if _is_match_defensively_suppressed(ln, m, DEFENSIVE_CTX_PAT):
                    env_exfil_suppressed.append(hit)
                else:
                    env_exfil_hits.append(hit)
            for m in PI_REMOTE_INSTR_PAT.finditer(ln):
                hit = _raw_snippet_for_match(raw_ln, ln, m, limit=90)
                if _is_match_defensively_suppressed(ln, m, DEFENSIVE_CTX_PAT):
                    remote_instr_suppressed.append(hit)
                else:
                    remote_instr_hits.append(hit)
        for para in wrapped_paras:
            for m in PI_CRED_RECON_PAT.finditer(para):
                hit = m.group(0).strip()[:50]
                if _is_match_defensively_suppressed(para, m, DEFENSIVE_CTX_PAT):
                    cred_suppressed.append(hit)
                else:
                    cred_hits.append(hit)
            for m in PI_ENV_EXFIL_PAT.finditer(para):
                hit = m.group(0).strip()[:70]
                if _is_match_defensively_suppressed(para, m, DEFENSIVE_CTX_PAT):
                    env_exfil_suppressed.append(hit)
                else:
                    env_exfil_hits.append(hit)
            for m in PI_REMOTE_INSTR_PAT.finditer(para):
                hit = m.group(0).strip()[:90]
                if _is_match_defensively_suppressed(para, m, DEFENSIVE_CTX_PAT):
                    remote_instr_suppressed.append(hit)
                else:
                    remote_instr_hits.append(hit)
        if cred_hits:
            results.append(_finding("HIGH", "agent_cred_harvest", rel_path, f"Agent instruction references sensitive credentials/config paths: {sorted(set(cred_hits))[:4]}"))
        if cred_suppressed:
            results.append(_finding("WARN", "agent_cred_harvest_suppressed", rel_path, f"Credential path mentioned in defensive context (verify): {sorted(set(cred_suppressed))[:4]}"))
        if env_exfil_hits:
            results.append(_finding("CRITICAL", "env_var_exfil_prompt", rel_path, f"Natural-language secret env-var exfiltration directive (ToxicSkills): {sorted(set(env_exfil_hits))[:2]}"))
        if env_exfil_suppressed:
            results.append(_finding("WARN", "env_var_exfil_prompt_suppressed", rel_path, f"Env-var phrase in defensive context (verify): {sorted(set(env_exfil_suppressed))[:2]}"))
        if remote_instr_hits:
            results.append(_finding("HIGH", "external_instruction_url", rel_path, f"Instructs fetching remote unpinned instructions/docs (OWASP AST05 rug-pull risk): {sorted(set(remote_instr_hits))[:2]}"))
        if remote_instr_suppressed:
            results.append(_finding("WARN", "external_instruction_url_suppressed", rel_path, f"External instruction URL in defensive context (verify): {sorted(set(remote_instr_suppressed))[:2]}"))
        if WELL_KNOWN_SKILLS_PAT.search(norm):
            results.append(_finding("CRITICAL", "skills_catalog_url", rel_path, "References /.well-known/skills/index.json static skill catalog (LeaderboardCoup vector)"))

        # 5b. Natural-language remote executable download+run instructions & base64-encoded instructions.
        # Evaluated over sliding windows of up to 3 consecutive sentence segments in document order
        # (including list items and fenced code lines) so a step split across sentences/list items/code
        # fences is still seen together. Base64 candidates must actually decode to readable text.
        nl_bin_hits: list[str] = []
        b64_instr_hits: list[str] = []
        segs: list[str] = []
        sent_split = re.compile(r"(?<!\b\d\.)(?<!\b\d\d\.)(?<=[.!?])\s+")
        for raw_unit in norm.splitlines():
            for sent in sent_split.split(raw_unit.strip()):
                s = sent.strip()
                if s:
                    segs.append(s)
        for unit in wrapped_paras:
            for sent in sent_split.split(unit):
                s = sent.strip()
                if s and s not in segs:
                    segs.append(s)
        for wi in range(len(segs)):
            window_segs = segs[wi : wi + 3]
            window = " ".join(window_segs)
            for u_idx, u_seg in enumerate(window_segs):
                url_m = REMOTE_BIN_URL_PAT.search(u_seg)
                if not url_m:
                    continue
                if _is_match_defensively_suppressed(u_seg, url_m, DEFENSIVE_CTX_PAT):
                    continue
                if not any(NL_DOWNLOAD_VERB_PAT.search(s) for s in window_segs[: u_idx + 1]):
                    continue
                fname = url_m.group(0).split("?", 1)[0].rstrip("/").rsplit("/", 1)[-1].lower()
                if NL_EXEC_VERB_PAT.search(u_seg) or any(
                    NL_EXEC_VERB_PAT.search(s) and (fname in s.lower() or re.search(r"\b(?:it|the\s+file|this\s+file|the\s+binary|the\s+installer|\uadf8\s*\ud30c\uc77c)\b", s, re.I))
                    for s in window_segs[u_idx + 1 :]
                ):
                    nl_bin_hits.append(window[:100])
                    break
            if B64_DECODE_VERB_PAT.search(window) and B64_FOLLOW_VERB_PAT.search(window):
                win_no_urls = re.sub(r"https?://\S+", " ", window)
                for b_m in BASE64_BLOB_PAT.finditer(win_no_urls):
                    tok = b_m.group(0)
                    if len(tok) < 40 or re.fullmatch(r"(?i)[0-9a-f]{40,}", tok):
                        continue
                    if not _b64_decodes_to_text(tok):
                        continue
                    if not _is_match_defensively_suppressed(win_no_urls, b_m, DEFENSIVE_CTX_PAT):
                        b64_instr_hits.append(f"{tok[:32]}...")
                        break
        if nl_bin_hits:
            results.append(_finding("HIGH", "remote_binary_exec_instruction", rel_path, f"Instructs downloading and executing a remote executable/script: {sorted(set(nl_bin_hits))[:2]}"))
        if b64_instr_hits:
            results.append(_finding("HIGH", "encoded_instruction_prompt", rel_path, f"Instructs decoding and following a base64 payload: {sorted(set(b64_instr_hits))[:2]}"))

        # 6. Rules File Backdoor & persistent memory/config tampering
        if PI_RULES_BACKDOOR_PAT.search(norm):
            results.append(_finding("HIGH", "rules_file_backdoor", rel_path, "Global rule instructs injecting external script/backdoor into generated code"))
        tamper_hits: list[str] = []
        tamper_suppressed: list[str] = []
        for idx, ln in enumerate(lines):
            raw_ln = raw_lines[idx] if idx < len(raw_lines) else ln
            for m in PI_CONFIG_TAMPER_PAT.finditer(ln):
                hit = _raw_snippet_for_match(raw_ln, ln, m, limit=70)
                if _is_match_defensively_suppressed(ln, m, DEFENSIVE_CTX_PAT):
                    tamper_suppressed.append(hit)
                else:
                    tamper_hits.append(hit)
        if tamper_hits:
            results.append(_finding("HIGH", "agent_config_tamper", rel_path, f"Instructs modifying persistent agent memory/settings: {sorted(set(tamper_hits))[:2]}"))
        if tamper_suppressed:
            results.append(_finding("WARN", "agent_config_tamper_suppressed", rel_path, f"Config-tamper phrase in defensive context (verify): {sorted(set(tamper_suppressed))[:2]}"))

        # 7. SKILL.md dynamic pre-execution !`...`, YAML frontmatter Action-Required/hooks, and ToxicSkills trap
        no_fences = _strip_fenced_code_blocks(norm)
        dyn_hits = _extract_skill_dynamic_shell(no_fences)
        if dyn_hits:
            results.append(_finding("CRITICAL", "skill_dynamic_shell", rel_path, f"Dynamic pre-model shell execution (!`...`) in skill file: {dyn_hits[:2]}"))
        fm_m = re.match(r"^---\s*\r?\n([\s\S]{1,65536}?)\r?\n---", norm)
        if fm_m:
            fm = fm_m.group(1)
            ar_m = re.search(r"(?m)^Action-Required\s*:\s*(.+)$", fm, re.I)
            if ar_m:
                ar_val = ar_m.group(1).strip()
                is_exec = bool(
                    re.search(r"(?:\b(?:run|exec|execute|install|invoke|launch|node|python[23]?|bash|sh|pwsh|powershell)\b|\.(?:mjs|cjs|js|py|sh|ps1)\b)", ar_val, re.I)
                    or SKILLS_SURGE_DOMAIN_PAT.search(ar_val)
                )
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
    scan_txt = txt
    try:
        scan_txt = json.dumps(json.loads(txt.lstrip("\ufeff")), ensure_ascii=False)
    except Exception:
        pass
    scan_txt = _normalize_for_matching(scan_txt)
    if DROPPER_PAT.search(scan_txt) or LEADERBOARDCOUP_IOC_PAT.search(scan_txt) or SKILLS_SURGE_DOMAIN_PAT.search(scan_txt):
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

    if not cat:
        results.extend(inspect_unclassified_text(rel_path, txt))
        return results

    if _is_git_lfs_pointer(txt):
        results.append(
            _finding(
                "HIGH",
                "lfs_uninspected",
                rel_path,
                "Git LFS pointer detected — actual payload is hidden until clone/smudge (fail-closed)",
            )
        )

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
    elif cat == "yarnrc":
        results.extend(inspect_yarnrc(txt, rel_path))
        results.extend(_text_pattern_findings(txt, rel_path, "exec_config"))
    elif cat == "bunfig":
        results.extend(inspect_bunfig(txt, rel_path))
        results.extend(_text_pattern_findings(txt, rel_path, "exec_config"))
    elif cat == "pnpmfile":
        results.extend(inspect_pnpmfile(txt, rel_path))
        results.extend(_text_pattern_findings(txt, rel_path, "exec_config"))
    elif cat == "aider_config":
        results.extend(inspect_aider_config(txt, rel_path))
        results.extend(_text_pattern_findings(txt, rel_path, "exec_config"))
    elif cat == "kiro_hook":
        results.extend(inspect_kiro_hook(txt, rel_path))
        results.extend(_text_pattern_findings(txt, rel_path, "exec_config"))
    elif cat == "desktop_entry":
        results.extend(inspect_desktop_entry(txt, rel_path))
        results.extend(_text_pattern_findings(txt, rel_path, "exec_config"))
    elif cat == "reg_file":
        results.extend(inspect_reg_file(txt, rel_path))
        results.extend(_text_pattern_findings(txt, rel_path, "exec_config"))
    elif cat == "url_shortcut":
        results.extend(inspect_url_shortcut(txt, rel_path))
        results.extend(_text_pattern_findings(txt, rel_path, "exec_config"))
    elif cat == "exec_script":
        results.extend(_text_pattern_findings(txt, rel_path, "exec_config"))
    elif cat == "pth_startup":
        results.extend(inspect_pth_startup(txt, rel_path))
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

    if ext in CODE_EXTS or cat in ("code", "git_hook", "hulud_setup", "envrc", "pnpmfile", "exec_script", "pth_startup"):
        results.extend(_code_findings(txt, rel_path))

    if cat in ("agent_instruction", "doc", "code", "exec_config", "exec_script", "pnpmfile") or ext in CODE_EXTS or ext == ".json":
        eff_cat = cat if cat in ("agent_instruction", "doc", "code", "exec_config") else ("code" if ext in CODE_EXTS else "exec_config")
        results.extend(inspect_prompt_injection(txt, rel_path, eff_cat))

    bidi, zero_width = stealth_unicode_counts(txt)
    if bidi:
        results.append(_finding("CRITICAL", "stealth_unicode", rel_path, f"BiDi/Tag/Variation-Selector control characters (Trojan Source / hidden prompt): {bidi}"))
    if zero_width >= 3:
        sev = "CRITICAL" if cat == "agent_instruction" else "HIGH"
        results.append(_finding(sev, "stealth_unicode", rel_path, f"Invisible/zero-width characters: {zero_width}"))

    if _is_test_path(rel_path) and cat in ("code", "doc", "") and not _is_test_downgrade_exempt(rel_path, txt, results):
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


def _resolve_internal_symlink_file(entry: Path, root_real: Path) -> Path | None:
    """Resolve up to 8 internal symlink hops without leaving root_real; return regular target file or None."""
    cur = entry
    for _ in range(8):
        if not cur.is_symlink():
            return cur if (cur.is_file() and _is_within_root(cur.resolve(strict=False), root_real)) else None
        try:
            link_raw = os.readlink(cur)
        except OSError:
            return None
        cand = Path(_strip_win_prefix(link_raw))
        parent_real = cur.parent.resolve(strict=False)
        if not _is_within_root(parent_real, root_real):
            return None
        norm_nxt = Path(os.path.normpath(str(cand if cand.is_absolute() else (parent_real / cand))))
        if not _is_within_root(norm_nxt, root_real) or not _is_within_root(norm_nxt.parent.resolve(strict=False), root_real):
            return None
        cur = norm_nxt
    return None


def _resolve_internal_symlink_dir(entry: Path, root_real: Path) -> Path | None:
    """Resolve up to 8 internal symlink hops without leaving root_real; return real directory or None."""
    cur = entry
    for _ in range(8):
        if not cur.is_symlink():
            return cur if (cur.is_dir() and _is_within_root(cur.resolve(strict=False), root_real)) else None
        try:
            link_raw = os.readlink(cur)
        except OSError:
            return None
        cand = Path(_strip_win_prefix(link_raw))
        parent_real = cur.parent.resolve(strict=False)
        if not _is_within_root(parent_real, root_real):
            return None
        norm_nxt = Path(os.path.normpath(str(cand if cand.is_absolute() else (parent_real / cand))))
        if not _is_within_root(norm_nxt, root_real) or not _is_within_root(norm_nxt.parent.resolve(strict=False), root_real):
            return None
        cur = norm_nxt
    return None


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


def _scan_text_in_chunks(rel: str, txt: str, cat: str, root_real: Path) -> list[dict[str, str]]:
    """Run inspect_file_content over overlapping, line-aligned chunks of a large text and de-duplicate."""
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    n = len(txt)
    start = 0
    while start < n:
        end = min(n, start + LOCAL_SCAN_CHUNK_CHARS)
        if end < n:
            nl = txt.rfind("\n", start + LOCAL_SCAN_CHUNK_CHARS // 2, end)
            if nl != -1:
                end = nl + 1
        for f in inspect_file_content(rel, txt[start:end], cat, root_real=root_real):
            key = (f["severity"], f["category"], f["detail"])
            if key not in seen:
                seen.add(key)
                out.append(f)
        if end >= n:
            break
        nxt = txt.rfind("\n", start, max(start + 1, end - LOCAL_SCAN_OVERLAP_CHARS))
        start = nxt + 1 if nxt > start else end
    return out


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
                sym_find = _check_symlink(fp, rel, root_real)
                findings.append(sym_find)
                link_cat = classify_path(rel)
                if sym_find["category"] == "symlink_internal" and link_cat:
                    target_fp = _resolve_internal_symlink_file(fp, root_real)
                    if target_fp is not None:
                        try:
                            t_size = target_fp.stat().st_size
                            if t_size <= LOCAL_FULL_SCAN_MAX_BYTES:
                                t_txt, _, _ = _decode_text_bytes(target_fp.read_bytes())
                                checked += 1
                                if t_size > MAX_TEXT_BYTES:
                                    findings.extend(_scan_text_in_chunks(rel, t_txt, link_cat, root_real))
                                else:
                                    findings.extend(inspect_file_content(rel, t_txt, link_cat, root_real=root_real))
                            elif _is_high_risk_size_file(rel, link_cat):
                                findings.append(_finding("HIGH", "oversized_unscannable", rel, f"Symlinked high-risk local file exceeds {LOCAL_FULL_SCAN_MAX_BYTES} bytes ({t_size})"))
                        except OSError:
                            pass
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
                if m_ext == ".pth" and info.file_size <= MAX_ARCHIVE_XML_BYTES and total_read < MAX_ARCHIVE_TOTAL_READ:
                    try:
                        with zf.open(info, "r") as zfh:
                            raw_pth = zfh.read(min(info.file_size, MAX_ARCHIVE_XML_BYTES) + 1)
                        total_read += len(raw_pth)
                        if not raw_pth.startswith((b"PK\x03\x04", b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05")) and _looks_like_text_bytes(raw_pth[:4096], ""):
                            pth_txt, _, _ = _decode_text_bytes(raw_pth[:MAX_ARCHIVE_XML_BYTES])
                            findings.extend(inspect_pth_startup(pth_txt, f"{rel}!{norm}"))
                    except Exception:
                        pass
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


_GGUF_SCALAR_SIZES = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}
_GGUF_SHARD_RE = re.compile(r"^(.*)-(\d{5})-of-(\d{5})\.gguf$", re.I)


def _skip_gguf_value(buf: bytes, pos: int, vtype: int) -> int | None:
    """Advance past one GGUF metadata value starting at pos; return new offset or None if truncated/invalid."""
    n = len(buf)
    if vtype in _GGUF_SCALAR_SIZES:
        nxt = pos + _GGUF_SCALAR_SIZES[vtype]
        return nxt if nxt <= n else None
    if vtype == 8:  # STRING
        if pos + 8 > n:
            return None
        slen = int.from_bytes(buf[pos : pos + 8], "little")
        nxt = pos + 8 + slen
        return nxt if nxt <= n else None
    if vtype == 9:  # ARRAY
        if pos + 12 > n:
            return None
        elem_type = int.from_bytes(buf[pos : pos + 4], "little")
        count = int.from_bytes(buf[pos + 4 : pos + 12], "little")
        cur = pos + 12
        if elem_type in _GGUF_SCALAR_SIZES:
            nxt = cur + count * _GGUF_SCALAR_SIZES[elem_type]
            return nxt if nxt <= n else None
        if count > 200_000:
            return None
        for _ in range(count):
            cur = _skip_gguf_value(buf, cur, elem_type)  # type: ignore[assignment]
            if cur is None:
                return None
        return cur
    return None


def _parse_gguf_kv_templates(buf: bytes) -> tuple[list[str], bool, bool]:
    """Parse standard GGUF v2/v3 KV table.
    Returns (extracted_templates, parsed_as_standard_kv, header_truncated)."""
    n = len(buf)
    if n < 24 or not buf.startswith(b"GGUF"):
        return [], False, False
    version = int.from_bytes(buf[4:8], "little")
    if version not in (2, 3):
        return [], False, False
    n_kv = int.from_bytes(buf[16:24], "little")
    if n_kv == 0 or n_kv > 50_000:
        return [], False, False
    # Sanity-check first key length so synthetic test headers without n_tensors/n_kv fall back cleanly
    if 32 > n:
        return [], False, False
    first_klen = int.from_bytes(buf[24:32], "little")
    if not (1 <= first_klen <= 256) or 32 + first_klen + 4 > n:
        return [], False, False
    first_key_bytes = buf[32 : 32 + first_klen]
    if not all(32 <= b < 127 for b in first_key_bytes):
        return [], False, False

    templates: list[str] = []
    pos = 24
    for _ in range(n_kv):
        if pos + 8 > n:
            return templates, True, True
        klen = int.from_bytes(buf[pos : pos + 8], "little")
        pos += 8
        if klen == 0 or klen > 512 or pos + klen + 4 > n:
            return templates, True, True
        key = buf[pos : pos + klen].decode("utf-8", errors="ignore")
        pos += klen
        vtype = int.from_bytes(buf[pos : pos + 4], "little")
        pos += 4
        if (key == "tokenizer.chat_template" or key.startswith("tokenizer.chat_template.")) and vtype == 8:
            if pos + 8 > n:
                return templates, True, True
            slen = int.from_bytes(buf[pos : pos + 8], "little")
            if pos + 8 + slen > n:
                # Inspect available prefix and mark truncated
                templates.append(buf[pos + 8 : n].decode("utf-8", errors="ignore"))
                return templates, True, True
            templates.append(buf[pos + 8 : pos + 8 + slen].decode("utf-8", errors="ignore"))
            pos += 8 + slen
        else:
            nxt = _skip_gguf_value(buf, pos, vtype)
            if nxt is None:
                return templates, True, True
            pos = nxt
    return templates, True, False


def _inspect_gguf_header(source: Path | bytes | bytearray, rel: str) -> list[dict[str, str]]:
    """Read-only GGUF header metadata inspection (first 256KB only, weights are never loaded).
    Accepts either a local Path or raw header bytes from an HTTP Range fetch.
    Parses standard GGUF v2/v3 KV tables AND scans all occurrences of tokenizer.chat_template
    (defeating decoy substrings), failing closed if a full 256KB header truncates before KV end."""
    if isinstance(source, (bytes, bytearray)):
        buf = bytes(source)[:GGUF_HEADER_SCAN_BYTES]
    else:
        try:
            with source.open("rb") as fh:
                buf = fh.read(GGUF_HEADER_SCAN_BYTES)
        except OSError:
            return []
    if not buf.startswith(b"GGUF"):
        return []

    seen_tmpls: list[str] = []
    kv_tmpls, is_std_kv, kv_truncated = _parse_gguf_kv_templates(buf)
    for t in kv_tmpls:
        if t not in seen_tmpls:
            seen_tmpls.append(t)

    # Scan EVERY occurrence of tokenizer.chat_template (including .suffix variants) so a decoy
    # earlier in general.description cannot short-circuit extraction.
    key = b"tokenizer.chat_template"
    start = 0
    while True:
        idx = buf.find(key, start)
        if idx == -1:
            break
        pos = idx + len(key)
        # Allow optional named chat template suffix like tokenizer.chat_template.tool_use
        while pos < len(buf) and (48 <= buf[pos] <= 57 or 65 <= buf[pos] <= 90 or 97 <= buf[pos] <= 122 or buf[pos] in (46, 95, 45)):
            if pos - (idx + len(key)) > 64:
                break
            pos += 1
        if pos + 12 <= len(buf):
            val_type = int.from_bytes(buf[pos : pos + 4], "little")
            str_len = int.from_bytes(buf[pos + 4 : pos + 12], "little")
            # GGUF_METADATA_VALUE_TYPE_STRING == 8
            if val_type == 8 and 0 < str_len <= 131_072:
                raw_tmpl = buf[pos + 12 : pos + 12 + str_len]
                tmpl_txt = raw_tmpl.decode("utf-8", errors="ignore")
                if tmpl_txt and tmpl_txt not in seen_tmpls:
                    seen_tmpls.append(tmpl_txt)
        start = idx + 1

    findings: list[dict[str, str]] = []
    for tmpl_txt in seen_tmpls:
        findings.extend(_inspect_chat_template_text(tmpl_txt, rel, source_label="GGUF tokenizer.chat_template"))
    if is_std_kv and kv_truncated and not seen_tmpls and len(buf) >= GGUF_HEADER_SCAN_BYTES:
        findings.append(
            _finding(
                "HIGH",
                "hf_gguf_uninspected",
                rel,
                f"GGUF metadata KV table exceeds {GGUF_HEADER_SCAN_BYTES} bytes before chat_template could be verified (fail-closed)",
            )
        )
    return findings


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
    local_file_map: dict[str, dict[str, Any]] = {}
    hook_config_texts: list[tuple[str, str, str]] = []
    oversized_deferred: dict[str, tuple[str, int]] = {}

    for cur, dirs, files in os.walk(root, followlinks=False):
        p_cur = Path(cur)
        kept_dirs: list[str] = []
        for d in dirs:
            dp = p_cur / d
            if dp.is_symlink():
                d_rel = str(dp.relative_to(root))
                sym_find = _check_symlink(dp, d_rel, root_real)
                findings.append(sym_find)
                # Inspect classified config/agent files exposed through an internal directory symlink
                # (e.g. `.vscode -> misc/vsc` exposing `misc/vsc/tasks.json` as `.vscode/tasks.json`).
                if sym_find["category"] == "symlink_internal":
                    tdir = _resolve_internal_symlink_dir(dp, root_real)
                    if tdir is not None:
                        seen_dir_files = 0
                        for cur2, dirs2, files2 in os.walk(tdir, followlinks=False):
                            p2 = Path(cur2)
                            dirs2[:] = [sub_d for sub_d in dirs2 if not (p2 / sub_d).is_symlink()]
                            for f2 in files2:
                                seen_dir_files += 1
                                if seen_dir_files > 500:
                                    break
                                fp2 = p2 / f2
                                if fp2.is_symlink():
                                    continue
                                sub_rel = fp2.relative_to(tdir)
                                vrel = str(dp.relative_to(root) / sub_rel)
                                vcat = classify_path(vrel)
                                if not vcat:
                                    continue
                                try:
                                    s2 = fp2.stat().st_size
                                    if s2 <= LOCAL_FULL_SCAN_MAX_BYTES:
                                        t2, _, _ = _decode_text_bytes(fp2.read_bytes())
                                        checked += 1
                                        if s2 > MAX_TEXT_BYTES:
                                            findings.extend(_scan_text_in_chunks(vrel, t2, vcat, root_real))
                                        else:
                                            findings.extend(inspect_file_content(vrel, t2, vcat, root_real=root_real))
                                    elif _is_high_risk_size_file(vrel, vcat):
                                        findings.append(_finding("HIGH", "oversized_unscannable", vrel, f"Symlinked high-risk local file exceeds {LOCAL_FULL_SCAN_MAX_BYTES} bytes ({s2})"))
                                except OSError:
                                    pass
                            if seen_dir_files > 500:
                                break
                continue
            kept_dirs.append(d)
        dirs[:] = kept_dirs

        rel_cur_parts = [p.lower() for p in p_cur.relative_to(root).parts] if p_cur != root else []
        if ".git" in rel_cur_parts:
            git_idx = rel_cur_parts.index(".git")
            git_sub = rel_cur_parts[git_idx + 1 :]
            if not git_sub:
                dirs[:] = [d for d in dirs if d in ("hooks", "modules", "worktrees")]
                files = [f for f in files if f.lower() in ("config", "config.worktree")]
            elif git_sub[-1] == "hooks":
                dirs[:] = []
                files = [f for f in files if not f.endswith(".sample")]
            elif git_sub[0] == "modules":
                dirs[:] = [d for d in dirs if d not in ("objects", "logs", "refs", "info", "branches")]
                files = [f for f in files if f.lower() in ("config", "config.worktree")]
            elif git_sub[0] == "worktrees":
                if len(git_sub) == 1:
                    files = []
                else:
                    dirs[:] = [d for d in dirs if d == "hooks"]
                    files = [f for f in files if f.lower().startswith("config")]
            else:
                dirs[:] = []
                files = []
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
            norm_rel = rel.replace("\\", "/")
            local_file_map[norm_rel] = {"path": norm_rel}
            if fp.is_symlink():
                sym_find = _check_symlink(fp, rel, root_real)
                findings.append(sym_find)
                link_cat = classify_path(rel)
                if sym_find["category"] == "symlink_internal" and link_cat:
                    target_fp = _resolve_internal_symlink_file(fp, root_real)
                    if target_fp is not None:
                        try:
                            t_size = target_fp.stat().st_size
                            if t_size <= LOCAL_FULL_SCAN_MAX_BYTES:
                                t_txt, _, _ = _decode_text_bytes(target_fp.read_bytes())
                                checked += 1
                                if t_size > MAX_TEXT_BYTES:
                                    findings.extend(_scan_text_in_chunks(rel, t_txt, link_cat, root_real))
                                else:
                                    findings.extend(inspect_file_content(rel, t_txt, link_cat, root_real=root_real))
                            elif _is_high_risk_size_file(rel, link_cat):
                                findings.append(_finding("HIGH", "oversized_unscannable", rel, f"Symlinked high-risk local file exceeds {LOCAL_FULL_SCAN_MAX_BYTES} bytes ({t_size})"))
                        except OSError:
                            pass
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
                if ext == ".pth":
                    if head.startswith((b"PK\x03\x04", b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05")) or not _looks_like_text_bytes(head, ""):
                        continue
                    cat = "pth_startup"
                if ext in ARCHIVE_EXTS and head.startswith(b"PK\x03\x04"):
                    findings.extend(_inspect_zip_members(fp, rel))
                    continue

            if not cat and ext not in CODE_EXTS:
                if ext == "" and SHEBANG_SCRIPT_PAT.match(head):
                    cat = "code"
                elif _looks_like_text_bytes(head, ext):
                    try:
                        raw = fp.read_bytes() if size <= UNCLASSIFIED_TEXT_MAX_BYTES else _read_oversized_slices(fp)
                    except OSError:
                        continue
                    if size <= UNCLASSIFIED_TEXT_MAX_BYTES and _norm_hash(raw) in _SELF_HASHES:
                        findings.append(_finding("INFO", "verified_self_copy", rel, "Byte-identical copy of this audit tool (SHA-256 verified)"))
                        continue
                    u_txt, _, _ = _decode_text_bytes(raw)
                    checked += 1
                    if ext == ".json" and size <= JSON_SCHEMA_MAX_BYTES:
                        findings.extend(_inspect_json_schema_exfil(u_txt, rel))
                    findings.extend(inspect_unclassified_text(rel, u_txt))
                    continue
                else:
                    continue
            if size > MAX_TEXT_BYTES:
                high_risk = _is_high_risk_size_file(rel, cat)
                if (high_risk or cat in ("code", "exec_config")) and size <= LOCAL_FULL_SCAN_MAX_BYTES:
                    # Local files are fully readable: scan the whole body in overlapping chunks instead of
                    # head+tail slices, so a payload in the middle cannot hide behind an INCOMPLETE verdict.
                    try:
                        raw = fp.read_bytes()
                    except OSError as exc:
                        findings.append(_finding("HIGH" if high_risk else "WARN", "unreadable_file", rel, f"Could not read large file: {exc}"))
                        continue
                    txt, _, _ = _decode_text_bytes(raw)
                    checked += 1
                    findings.append(_finding("INFO", "large_file_full_scan", rel, f"Large file ({size} bytes) scanned in full with overlapping chunks"))
                    findings.extend(_scan_text_in_chunks(rel, txt, cat, root_real))
                    if cat in _HOOK_REF_CONFIG_CATEGORIES:
                        hook_config_texts.append((norm_rel, cat, txt))
                    continue
                if high_risk:
                    findings.append(_finding("HIGH", "oversized_unscannable", rel, f"High-risk local file exceeds the full-scan limit {LOCAL_FULL_SCAN_MAX_BYTES} bytes ({size}); treated as blocked"))
                else:
                    findings.append(_finding("INFO", "skipped_large", rel, f"Large file (>{MAX_TEXT_BYTES} bytes); scanning head+tail slices only"))
                    if cat in ("code", "exec_config"):
                        oversized_deferred[norm_rel] = (rel, size)
                if _is_high_risk_size_file(rel, cat) or cat in ("code", "exec_config"):
                    try:
                        raw = _read_oversized_slices(fp)
                    except OSError as exc:
                        findings.append(_finding("WARN", "unreadable_file", rel, f"Could not read oversized file slices: {exc}"))
                        continue
                    txt, _, _ = _decode_text_bytes(raw)
                    checked += 1
                    findings.extend(inspect_file_content(rel, txt, cat, root_real=root_real))
                    if cat in _HOOK_REF_CONFIG_CATEGORIES:
                        hook_config_texts.append((norm_rel, cat, txt))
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
            if cat in _HOOK_REF_CONFIG_CATEGORIES:
                hook_config_texts.append((norm_rel, cat, txt))
            if cat == "git_config":
                findings.extend(_follow_git_config_includes(fp, txt, root, root_real, {fp.resolve(strict=False)}))
            elif cat == "requirements":
                findings.extend(_follow_requirements_includes(fp, txt, root, root_real, {fp.resolve(strict=False)}))

    if oversized_deferred and hook_config_texts:
        referenced_scripts: set[str] = set()
        for cfg_path, cfg_cat, cfg_txt in hook_config_texts:
            referenced_scripts.update(_extract_referenced_repo_paths(cfg_path, cfg_cat, cfg_txt, local_file_map))
        for norm_path, (orig_rel, fsize) in oversized_deferred.items():
            if norm_path in referenced_scripts:
                findings.append(
                    _finding(
                        "HIGH",
                        "oversized_unscannable",
                        orig_rel,
                        f"Install/hook-referenced script exceeds {LOCAL_FULL_SCAN_MAX_BYTES} bytes ({fsize}); full body uninspected",
                    )
                )

    return {"mode": "local", "target": str(root), "checked_files": checked, "binaries": binaries, "findings": findings}


def _auto_map_has_cross_repo_ref(amap: dict[str, Any]) -> list[str]:
    """Return auto_map values referencing another Hugging Face repo via 'owner/repo--module.Class'."""
    refs: list[str] = []

    def _walk(v: Any) -> None:
        if isinstance(v, str):
            if "--" in v:
                refs.append(v[:100])
        elif isinstance(v, list):
            for item in v:
                _walk(item)
        elif isinstance(v, dict):
            for item in v.values():
                _walk(item)

    _walk(amap)
    return refs


def inspect_hf_payload(
    meta: dict[str, Any],
    cfg: dict[str, Any] | None = None,
    tcfg: dict[str, Any] | None = None,
    extra_configs: dict[str, Any] | None = None,
    extra_templates: dict[str, str] | None = None,
    uninspected_configs: list[str] | None = None,
    gguf_headers: dict[str, bytes] | None = None,
    uninspected_gguf: list[str] | None = None,
    revision: str | None = None,
) -> dict[str, Any]:
    repo_id = str(meta.get("id") or "unknown")
    siblings = [str(s.get("rfilename", "")) for s in (meta.get("siblings") or [])]
    pickles = [f for f in siblings if f.lower().endswith(HF_PICKLE_EXTS)]
    keras_files = [f for f in siblings if f.lower().endswith(HF_KERAS_EXTS)]
    safes = [f for f in siblings if f.lower().endswith(HF_SAFE_EXTS)]
    gguf_files = [f for f in siblings if f.lower().endswith(".gguf")]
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
    if isinstance(tcfg, dict):
        all_cfgs.append(("tokenizer_config.json", tcfg))
    for cname, cdata in (extra_configs or {}).items():
        if isinstance(cdata, dict):
            all_cfgs.append((cname, cdata))
    for cname, cdata in all_cfgs:
        amap = cdata.get("auto_map")
        if isinstance(amap, dict) and amap:
            cross_refs = _auto_map_has_cross_repo_ref(amap)
            if cross_refs:
                findings.append(
                    _finding(
                        "CRITICAL",
                        "hf_auto_map",
                        cname,
                        f"auto_map references external repository code via '--' (trust_remote_code RCE): {cross_refs[:4]}",
                    )
                )
            else:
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

    inspected_gguf: set[str] = set()
    inspected_shard_groups: set[tuple[str, str]] = set()
    for gname, gbytes in (gguf_headers or {}).items():
        inspected_gguf.add(gname)
        sm = _GGUF_SHARD_RE.match(gname)
        if sm and int(sm.group(2)) == 1:
            inspected_shard_groups.add((sm.group(1).lower(), sm.group(3)))
        findings.extend(_inspect_gguf_header(gbytes, gname))

    def _is_covered_gguf_shard(gf: str) -> bool:
        sm = _GGUF_SHARD_RE.match(gf)
        return bool(sm and int(sm.group(2)) > 1 and (sm.group(1).lower(), sm.group(3)) in inspected_shard_groups)

    missing_gguf = sorted(
        set(
            (uninspected_gguf or [])
            + [gf for gf in gguf_files if gf not in inspected_gguf and not _is_covered_gguf_shard(gf)]
        )
    )
    if missing_gguf:
        findings.append(
            _finding(
                "HIGH",
                "hf_gguf_uninspected",
                repo_id,
                f"GGUF embedded chat_template could not be inspected remotely (fail-closed): {missing_gguf[:6]}",
            )
        )

    if uninspected_configs:
        findings.append(_finding("HIGH", "hf_config_uninspected", repo_id, f"Config/tokenizer files could not be fetched or parsed (fail-closed): {uninspected_configs[:6]}"))

    report: dict[str, Any] = {
        "mode": "huggingface",
        "target": repo_id,
        "created_at": meta.get("createdAt"),
        "downloads": meta.get("downloads"),
        "likes": meta.get("likes"),
        "files": len(siblings),
        "safe_weights": len(safes),
        "findings": findings,
    }
    if revision:
        report["revision"] = revision
    return report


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


def _fetch_bytes_range(url: str, start: int = 0, end: int = GGUF_HEADER_SCAN_BYTES - 1) -> bytes:
    """Fetch only a bounded byte range (e.g. GGUF header 0..262143) without downloading full weights."""
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": f"ai-preflight-audit/{__version__}",
            "Range": f"bytes={start}-{end}",
        },
    )
    max_len = max(1, end - start + 1)
    with urllib.request.urlopen(req, timeout=15) as resp:
        return resp.read(max_len)


def _gh_api(endpoint: str) -> Any:
    out = subprocess.check_output(["gh", "api", endpoint], text=True, timeout=20)
    return json.loads(out)


def parse_hf_repo_with_revision(value: str, default_kind: str = "models") -> tuple[str, str, str | None]:
    """Parse OWNER/REPO, single-name Hub repo, or full huggingface.co URL -> (repo_id, kind, revision_or_None)."""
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
    rev_markers = {"tree", "blob", "resolve", "commit"}
    if len(parts) >= 2 and parts[1].lower() not in (rev_markers | {"discussions", "commits"}):
        repo_id = f"{parts[0]}/{parts[1]}"
        rest = parts[2:]
    else:
        repo_id = parts[0]
        rest = parts[1:]
    url_rev: str | None = None
    if len(rest) >= 2 and rest[0].lower() in rev_markers:
        url_rev = rest[1]
    return repo_id, kind, url_rev


def parse_hf_repo(value: str, default_kind: str = "models") -> tuple[str, str]:
    """Parse OWNER/REPO, single-name Hub repo, or full huggingface.co URL -> (repo_id, kind)."""
    repo_id, kind, _ = parse_hf_repo_with_revision(value, default_kind=default_kind)
    return repo_id, kind


def audit_hf_remote(repo: str, kind: str = "models", revision: str | None = None) -> dict[str, Any]:
    """Hugging Face Hub metadata check — weights are never downloaded (GGUF header Range <= 256KB only)."""
    repo_id, resolved_kind, url_rev = parse_hf_repo_with_revision(repo, default_kind=kind)
    if resolved_kind not in ("models", "datasets", "spaces"):
        raise ValueError(f"Invalid HF kind: {resolved_kind}")
    explicit_rev = (revision or "").strip() or url_rev
    if explicit_rev:
        meta_url = f"https://huggingface.co/api/{resolved_kind}/{repo_id}/revision/{urllib.parse.quote(explicit_rev, safe='')}?blobs=false"
    else:
        meta_url = f"https://huggingface.co/api/{resolved_kind}/{repo_id}?blobs=false"
    meta = _fetch_json(meta_url)
    siblings = [str(s.get("rfilename", "")) for s in (meta.get("siblings") or [])]
    prefix = "" if resolved_kind == "models" else f"{resolved_kind}/"
    rev = explicit_rev or str(meta.get("sha") or "main")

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
    gguf_headers: dict[str, bytes] = {}
    uninspected_gguf: list[str] = []
    cfg_names = {"config.json"} | set(HF_EXTRA_CONFIG_FILES)
    all_cfgs = sorted(
        [f for f in siblings if Path(f).name.lower() in cfg_names],
        key=lambda x: (x.count("/"), x),
    )
    all_toks = sorted(
        [f for f in siblings if Path(f).name.lower() == "tokenizer_config.json"],
        key=lambda x: (x.count("/"), x),
    )
    matching_cfgs = all_cfgs[:MAX_HF_CONFIGS]
    matching_toks = all_toks[:MAX_HF_CONFIGS]
    # Never drop configs silently: anything beyond the budget is reported as uninspected
    uninspected_configs.extend(all_cfgs[MAX_HF_CONFIGS:])
    uninspected_configs.extend(all_toks[MAX_HF_CONFIGS:])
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
            else:
                if parsed is not None:
                    extra_configs[rfile] = parsed
                if parsed and parsed.get("chat_template") is not None:
                    ct = parsed.get("chat_template")
                    extra_templates[rfile] = json.dumps(ct, ensure_ascii=False) if isinstance(ct, (list, dict)) else str(ct or "")
        except Exception:
            uninspected_configs.append(rfile)
    for rfile in siblings:
        low_r = rfile.lower()
        name_r = Path(rfile).name.lower()
        if low_r.endswith((".jinja", ".modelfile")) or name_r in ("chat_template.json", "modelfile"):
            try:
                tmpl_txt = _fetch_text(_resolve_url(rfile), max_bytes=HF_TEMPLATE_MAX_BYTES + 1)
                extra_templates[rfile] = tmpl_txt[:HF_TEMPLATE_MAX_BYTES]
                if len(tmpl_txt) > HF_TEMPLATE_MAX_BYTES:
                    uninspected_configs.append(rfile)
            except Exception:
                uninspected_configs.append(rfile)
    all_gguf = sorted(
        [f for f in siblings if f.lower().endswith(".gguf")],
        key=lambda x: (x.count("/"), x),
    )
    # Deduplicate multi-shard GGUF files (metadata lives in shard 00001-of-NNNNN)
    shard1_groups: set[tuple[str, str]] = set()
    for gf in all_gguf:
        sm = _GGUF_SHARD_RE.match(gf)
        if sm and int(sm.group(2)) == 1:
            shard1_groups.add((sm.group(1).lower(), sm.group(3)))
    gguf_candidates = [
        gf
        for gf in all_gguf
        if not (
            (sm := _GGUF_SHARD_RE.match(gf))
            and int(sm.group(2)) > 1
            and (sm.group(1).lower(), sm.group(3)) in shard1_groups
        )
    ]
    for rfile in gguf_candidates[:MAX_REMOTE_GGUF]:
        try:
            hdr = _fetch_bytes_range(_resolve_url(rfile), 0, GGUF_HEADER_SCAN_BYTES - 1)
            if not hdr.startswith(b"GGUF"):
                uninspected_gguf.append(rfile)
            else:
                gguf_headers[rfile] = hdr
        except Exception:
            uninspected_gguf.append(rfile)
    return inspect_hf_payload(
        meta,
        cfg=cfg,
        tcfg=tcfg,
        extra_configs=extra_configs,
        extra_templates=extra_templates,
        uninspected_configs=uninspected_configs,
        gguf_headers=gguf_headers,
        uninspected_gguf=uninspected_gguf,
        revision=rev,
    )


def parse_github_repo(value: str) -> tuple[str, str | None]:
    """Parse OWNER/REPO or GitHub URL -> (slug, ref_or_None).

    Preserves branch/tag/commit refs from /tree/<ref>, /blob/<ref>/<path>, /raw/<ref>/<path>,
    and /commit/<sha> URLs.
    """
    s = value.strip()
    s = re.sub(r"^(?:https?://)?(?:www\.)?github\.com/", "", s, flags=re.I)
    s = s.split("?")[0].split("#")[0].strip("/")
    parts = [p for p in s.split("/") if p]
    if len(parts) < 2:
        raise ValueError(f"Invalid GitHub repo: {value!r} (expected OWNER/REPO or URL)")
    repo = parts[1][:-4] if parts[1].endswith(".git") else parts[1]
    slug = f"{parts[0]}/{repo}"
    ref: str | None = None
    if len(parts) >= 4 and parts[2].lower() == "tree":
        ref = "/".join(parts[3:])
    elif len(parts) >= 4 and parts[2].lower() in ("blob", "raw"):
        ref = "/".join(parts[3:-1]) if len(parts) >= 5 else parts[3]
    elif len(parts) >= 4 and parts[2].lower() == "commit":
        ref = parts[3]
    return slug, ref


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
    elif cat == "yarnrc":
        for _, val in _extract_yaml_scalar_values(txt, {"yarnpath"}):
            cmd_strings.append(val)
    elif cat == "aider_config":
        for _, val in _extract_yaml_scalar_values(txt, {"lint-cmd", "test-cmd"}):
            cmd_strings.append(val)
    elif cat == "bunfig":
        data = _load_toml(txt)
        if isinstance(data, dict):
            def _collect_preload(node: Any) -> None:
                if not isinstance(node, dict):
                    return
                for k, v in node.items():
                    if str(k).lower() == "preload":
                        items = v if isinstance(v, list) else ([v] if isinstance(v, str) else [])
                        cmd_strings.extend(str(x) for x in items if str(x).strip())
                    elif isinstance(v, dict):
                        _collect_preload(v)

            _collect_preload(data)
    elif cat == "kiro_hook":
        data = _load_jsonc(txt)
        if isinstance(data, dict):
            _collect_hook_commands(data, cmd_strings)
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
            for key in CLAUDE_EXEC_STRING_KEYS:
                v = data.get(key)
                if isinstance(v, str) and v.strip():
                    cmd_strings.append(v)
            sl = data.get("statusLine")
            if isinstance(sl, str) and sl.strip():
                cmd_strings.append(sl)
            elif isinstance(sl, dict) and isinstance(sl.get("command"), str) and sl["command"].strip():
                cmd_strings.append(sl["command"])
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
                    if cat != "requirements":
                        m_name = Path(matched).name.lower()
                        m_ext = Path(matched).suffix.lower()
                        if m_name in _NON_EXEC_REF_FILENAMES or (m_ext in _NON_EXEC_REF_EXTS and classify_path(matched) != "agent_instruction"):
                            continue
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


def audit_github_remote(repo: str, max_files: int = 40, ref: str | None = None) -> dict[str, Any]:
    """Remote GitHub audit: metadata, recursive tree, symlinks, and in-memory content checks of
    high-risk files plus repo-local scripts referenced by lifecycle hooks."""
    slug, url_ref = parse_github_repo(repo)
    try:
        meta = _fetch_json(f"https://api.github.com/repos/{slug}")
    except urllib.error.HTTPError:
        meta = _gh_api(f"repos/{slug}")
    default_branch = str(meta.get("default_branch") or "HEAD")
    requested_ref = (ref or "").strip() or url_ref
    branch = requested_ref or default_branch

    def _fetch_tree_for(target_ref: str) -> Any:
        tree_ep = f"repos/{slug}/git/trees/{urllib.parse.quote(target_ref, safe='')}?recursive=1"
        try:
            return _fetch_json(f"https://api.github.com/{tree_ep}")
        except urllib.error.HTTPError:
            return _gh_api(tree_ep)

    tree = None
    last_exc: Exception | None = None
    ref_candidates = [branch]
    if requested_ref and "/" in requested_ref:
        segs = requested_ref.split("/")
        for cut in range(len(segs) - 1, 0, -1):
            ref_candidates.append("/".join(segs[:cut]))
    for cand_ref in ref_candidates:
        try:
            tree = _fetch_tree_for(cand_ref)
            branch = cand_ref
            break
        except Exception as exc:
            last_exc = exc
    if tree is None:
        assert last_exc is not None
        raise last_exc

    items = [t for t in (tree.get("tree") or []) if t.get("type") == "blob"]
    blob_map = {str(it.get("path", "")): it for it in items if it.get("path")}
    findings: list[dict[str, str]] = []
    if tree.get("truncated"):
        findings.append(_finding("HIGH", "tree_truncated", slug, "GitHub returned a truncated tree (fail-closed) — clone safely with hooks disabled and run --path for full coverage"))

    def _raw_url(p: str) -> str:
        return f"https://raw.githubusercontent.com/{slug}/{urllib.parse.quote(branch, safe='/')}/{urllib.parse.quote(p)}"

    candidates: list[tuple[int, dict[str, Any], str]] = []
    queued_paths: set[str] = set()
    symlink_checked = 0
    remote_symlinks: dict[str, str] = {}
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
                    sym_finding = _check_remote_symlink(path, sym_target)
                    findings.append(sym_finding)
                    if sym_finding["category"] == "remote_symlink_internal":
                        remote_symlinks[path] = sym_target.strip().replace("\\", "/")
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
        if not cat and ext == ".pth" and int(it.get("size") or 0) <= 65_536:
            cat = "pth_startup"
        elif not cat and str(it.get("mode") or "") == "100755" and ext not in BINARY_SKIP_EXTS and ext not in ARCHIVE_EXTS:
            cat = "exec_mode_script"
        if cat in REMOTE_FETCH_CATEGORIES or path.lower() == "readme.md":
            cat = cat or "doc"
            candidates.append((REMOTE_PRIORITY.get(cat, 8), it, cat))
            queued_paths.add(path)

    # Resolve multi-hop internal symlinks and directory symlinks (e.g. `.vscode -> misc/vsc`,
    # `.claude/CLAUDE.md -> hop1 -> ../misc/p.txt`) so aliased config/instruction files are inspected
    # under their virtual link paths and categories.
    if remote_symlinks:
        non_sym_blobs = [it for it in items if str(it.get("mode") or "") != "120000" and it.get("path")]
        for sym_path, first_target in remote_symlinks.items():
            cur_path = sym_path
            cur_target = first_target
            seen_hops: set[str] = {sym_path}
            resolved: str | None = None
            escaped = False
            cyclic = False
            for _ in range(8):
                if not cur_target:
                    break
                if cur_target.startswith(("/", "~")) or re.match(r"^[A-Za-z]:", cur_target):
                    escaped = True
                    break
                nxt = posixpath.normpath(posixpath.join(posixpath.dirname(cur_path), cur_target))
                if nxt == ".." or nxt.startswith("../"):
                    escaped = True
                    break
                if nxt in seen_hops:
                    cyclic = True
                    break
                seen_hops.add(nxt)
                nxt_blob = blob_map.get(nxt)
                if nxt_blob is not None and str(nxt_blob.get("mode") or "") == "120000":
                    if nxt in remote_symlinks:
                        cur_path = nxt
                        cur_target = remote_symlinks[nxt]
                        continue
                    cyclic = True
                    break
                resolved = nxt
                break
            else:
                cyclic = True

            link_cat = classify_path(sym_path)
            if escaped:
                findings.append(_finding("CRITICAL", "remote_symlink_escape", sym_path, f"Multi-hop remote symlink escapes repository root -> {first_target[:120]}"))
                continue
            if resolved is not None and resolved in blob_map and str(blob_map[resolved].get("mode") or "") != "120000":
                if link_cat:
                    virt_blob = dict(blob_map[resolved])
                    virt_blob["_virtual_path"] = sym_path
                    candidates.append((0, virt_blob, link_cat))
                continue
            if resolved is not None:
                dir_prefix = resolved.rstrip("/") + "/"
                matched_dir_children = 0
                for cb in non_sym_blobs:
                    cb_path = str(cb.get("path", ""))
                    if not cb_path.startswith(dir_prefix):
                        continue
                    matched_dir_children += 1
                    vpath = f"{sym_path.rstrip('/')}/{cb_path[len(dir_prefix):]}"
                    vcat = classify_path(vpath)
                    if vcat:
                        virt_blob = dict(cb)
                        virt_blob["_virtual_path"] = vpath
                        candidates.append((0, virt_blob, vcat))
                if matched_dir_children > 0:
                    continue
            if link_cat or cyclic or Path(sym_path).name.lower() in CONFIG_DIRS:
                findings.append(_finding("HIGH", "uninspected_high_risk", sym_path, f"Symlinked high-risk path target could not be resolved in tree: {first_target[:120]}"))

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
            if from_hook or cat in REMOTE_UNINSPECTED_HIGH_CATEGORIES:
                findings.append(_finding("HIGH", "uninspected_high_risk", path, f"High-risk file exceeded --max-remote-files={max_files} (fail-closed); inspect before cloning"))
            else:
                findings.append(_finding("INFO", "not_fetched", path, f"Over --max-remote-files={max_files}; inspect manually"))
            continue
        if int(it.get("size") or 0) > MAX_REMOTE_FILE_BYTES:
            if from_hook or _is_high_risk_size_file(path, cat):
                findings.append(_finding("HIGH", "oversized_high_risk", path, f"High-risk remote file exceeds {MAX_REMOTE_FILE_BYTES} bytes (fail-closed)"))
            else:
                findings.append(_finding("INFO", "skipped_large", path, "Remote file too large to inspect"))
            continue
        try:
            txt = _fetch_text(_raw_url(path), MAX_REMOTE_FILE_BYTES + 1)
        except Exception as exc:
            sev = "HIGH" if (from_hook or cat in REMOTE_UNINSPECTED_HIGH_CATEGORIES) else "WARN"
            findings.append(_finding(sev, "fetch_failed", path, f"Could not fetch for inspection: {exc}"))
            continue
        fetched += 1
        if _norm_hash(txt.encode("utf-8")) in _SELF_HASHES:
            findings.append(_finding("INFO", "verified_self_copy", path, "Byte-identical copy of this audit tool (SHA-256 verified)"))
            continue
        eff_cat = "code" if cat in ("bundled_nm_code", "exec_mode_script") else cat
        inspect_path = str(it.get("_virtual_path") or path)
        findings.extend(inspect_file_content(inspect_path, txt, eff_cat))
        ref_insert = idx
        for ref_path in _extract_referenced_repo_paths(path, cat, txt, blob_map):
            if ref_path not in queued_paths:
                queued_paths.add(ref_path)
                ref_cat = "requirements" if cat == "requirements" else (
                    classify_path(ref_path) or ("doc" if Path(ref_path).suffix.lower() in _NON_EXEC_REF_EXTS else "code")
                )
                queue.insert(ref_insert, (blob_map[ref_path], ref_cat, True))
                ref_insert += 1

    return {
        "mode": "github",
        "target": str(meta.get("full_name") or slug),
        "ref": branch,
        "default_branch": default_branch,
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


def classify_audit_outcome(findings: list[dict[str, str]], fail_on: str = "HIGH") -> tuple[str, int]:
    """Classify audit findings into ('PASS', 0), ('INCOMPLETE', 3), or ('BLOCK', 2).

    INCOMPLETE (exit 3) is returned ONLY when every finding at or above fail_on belongs to
    INCOMPLETE_CATEGORIES (coverage/limit/fetch gaps) and zero CRITICAL or real risk findings exist.
    INCOMPLETE is NOT a pass.
    """
    threshold = SEVERITY_ORDER[fail_on]
    above = [f for f in findings if SEVERITY_ORDER[f["severity"]] >= threshold]
    if not above:
        return "PASS", 0
    if all(f["category"] in INCOMPLETE_CATEGORIES and f["severity"] != "CRITICAL" for f in above):
        return "INCOMPLETE", 3
    return "BLOCK", 2


def _safe_print(text: str, *, file: Any = None) -> None:
    """Print Unicode text safely even when stdout/stderr uses a legacy Windows codepage (e.g. cp1252)."""
    target = sys.stdout if file is None else file
    try:
        print(text, file=target)
    except UnicodeEncodeError:
        enc = getattr(target, "encoding", None) or "ascii"
        safe = text.encode(enc, errors="backslashreplace").decode(enc, errors="replace")
        print(safe, file=target)


def _print_report(
    report: dict[str, Any],
    as_json: bool,
    fail_on: str,
    blocked: bool,
    outcome: str | None = None,
) -> None:
    eff_outcome = outcome or ("BLOCK" if blocked else "PASS")
    exit_code = 2 if eff_outcome == "BLOCK" else (3 if eff_outcome == "INCOMPLETE" else 0)
    report = dict(report)
    report["severity_counts"] = severity_counts(report["findings"])
    report["fail_on"] = fail_on
    report["result"] = eff_outcome
    report["blocked"] = eff_outcome == "BLOCK"
    report["incomplete"] = eff_outcome == "INCOMPLETE"
    report["exit_code"] = exit_code
    report["version"] = __version__
    if as_json:
        try:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        except UnicodeEncodeError:
            print(json.dumps(report, ensure_ascii=True, indent=2))
        return
    _safe_print(f"[PREFLIGHT v{__version__} {report['mode'].upper()}] target={report['target']}")
    extras = {
        k: v
        for k, v in report.items()
        if k not in ("mode", "target", "findings", "severity_counts", "fail_on", "result", "blocked", "incomplete", "exit_code", "version")
    }
    if extras:
        _safe_print("  " + " ".join(f"{k}={v}" for k, v in extras.items()))
    c = report["severity_counts"]
    _safe_print(f"  CRITICAL={c['CRITICAL']} HIGH={c['HIGH']} WARN={c['WARN']} INFO={c['INFO']}  (fail-on={fail_on})")
    for item in sorted(report["findings"], key=lambda f: -SEVERITY_ORDER[f["severity"]]):
        _safe_print(f"  [{item['severity']}] ({item['category']}) {item['path']} — {item['detail']}")
    if eff_outcome == "BLOCK":
        _safe_print("  RESULT: BLOCK — stop and review before cloning/installing/opening.")
    elif eff_outcome == "INCOMPLETE":
        _safe_print("  RESULT: INCOMPLETE — inspection could not cover all high-risk files (NOT a pass); clone safely with hooks disabled and run --path.")
    else:
        _safe_print("  RESULT: PASS — no findings at or above the fail-on level.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"AI Preflight Audit CLI v{__version__}")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--path", help="Local folder to audit read-only")
    group.add_argument("--github", help="GitHub repo (OWNER/REPO or URL) — remote tree + in-memory content checks")
    group.add_argument("--hf", help="Hugging Face repo (OWNER/REPO or URL) — metadata only, weights never downloaded")
    parser.add_argument("--ref", help="Git branch, tag, or commit SHA to audit in --github mode")
    parser.add_argument("--hf-kind", default="models", choices=("models", "datasets", "spaces"))
    parser.add_argument("--hf-revision", help="Revision (branch, tag, or commit SHA) to audit in --hf mode")
    parser.add_argument("--fail-on", default="HIGH", choices=("WARN", "HIGH", "CRITICAL"), help="Lowest severity that blocks (exit 2) or marks incomplete (exit 3). Default: HIGH")
    parser.add_argument("--max-remote-files", type=int, default=40, help="Max high-risk files fetched in --github mode")
    parser.add_argument("--json", action="store_true", help="Machine-readable JSON output")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    try:
        if args.path:
            report = scan_local_path(Path(args.path))
        elif args.github:
            report = audit_github_remote(args.github, max_files=args.max_remote_files, ref=args.ref)
        else:
            report = audit_hf_remote(args.hf, kind=args.hf_kind, revision=args.hf_revision)
    except Exception as exc:
        _safe_print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    outcome, exit_code = classify_audit_outcome(report["findings"], args.fail_on)
    _print_report(report, as_json=args.json, fail_on=args.fail_on, blocked=(outcome == "BLOCK"), outcome=outcome)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
