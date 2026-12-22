#!/usr/bin/env python3
"""External Repo & Hugging Face Preflight Security Audit CLI (v3.1).

Zero third-party dependencies — Python 3.10+ standard library only.
Exit codes:
  0 = Clean (no findings)
  2 = Findings detected (STOP before cloning / installing / opening)
  1 = Execution or network error
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

SKIP_DIRS = {"node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
TARGET_DIRS = {
    ".github",
    ".claude",
    ".gemini",
    ".cursor",
    ".codex",
    ".agents",
    ".windsurf",
    ".vscode",
    ".husky",
    ".devcontainer",
}
TARGET_FILES = {
    ".cursorrules",
    ".mcp.json",
    "mcp.json",
    ".npmrc",
    ".envrc",
    ".gitmodules",
    "package.json",
    "requirements.txt",
    "setup.py",
    "pyproject.toml",
    "skill.md",
    "claude.md",
    "agents.md",
    "gemini.md",
    "readme.md",
    "devcontainer.json",
}
CODE_EXTS = {".py", ".js", ".ts", ".mjs", ".cjs", ".ps1", ".sh", ".bat", ".cmd"}
BIN_EXTS = {".exe", ".dll", ".msi", ".scr", ".lnk", ".vbs"}

HF_PICKLE_EXTS = (".pt", ".pth", ".ckpt", ".bin", ".pkl", ".pickle", ".joblib", ".dill")
HF_SAFE_EXTS = (".safetensors", ".gguf", ".onnx")
HF_EXEC_EXTS = (".exe", ".dll", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".sh")

SUSP_CFG_PAT = re.compile(
    r"(?:setup\.js|cheopis|deploy-pipeline-action|folderOpen|SessionStart|shai-hulud|"
    r"surge\.sh|skills\.sh|irm\s+http|iwr\s+http|\|\s*iex\b|mshta\s+http|certutil\s+-urlcache|"
    r"curl\s+[^\n]*\|\s*(?:ba)?sh|wget\s+[^\n]*\|\s*(?:ba)?sh|Invoke-Expression|FromBase64String|"
    r"-(?:enc|encodedcommand)\b|eval\s*\(\s*atob|base64\.b64decode|"
    r"discord\.com/api/webhooks|api\.telegram\.org/bot|webhook\.site|pipedream\.net|"
    r"link\.coupang\.com|coupa\.ng|배너\s*고정|누락\s*금지|추천인\s*코드|"
    r"core\.fsmonitor|core\.hooksPath|core\.sshCommand)",
    re.I,
)
STEALTH_UNI_PAT = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")
CRED_PAT = re.compile(
    r"(?:Login Data|Local State|wallet\.dat|metamask|exodus|\.aws[/\\]credentials|\.ssh[/\\]id_|keychain)",
    re.I,
)
OBF_PAT = re.compile(
    r"(?:eval\s*\(\s*Buffer\.from|exec\s*\(\s*compile|exec\s*\(\s*base64|"
    r"(?:chr\s*\(\s*\d+\s*\)\s*\+\s*){4,}|(?:\\x[0-9a-fA-F]{2}){12,})",
    re.I,
)
DEP_URL_PAT = re.compile(r"(?:https?://|git\+|file:|\.tgz\b|\.whl\b)", re.I)
HF_SSTI_PAT = re.compile(
    r"(?:__class__|__mro__|__subclasses__|__globals__|os\.popen|subprocess|\bcycler\b|\blipsum\b)",
    re.I,
)

GITHUB_TREE_RISK_PAT = re.compile(
    r"(?:^\.github/|^\.claude/|^\.gemini/|^\.cursor/|^\.codex/|^\.vscode/|^\.agents/|"
    r"^\.windsurf/|^\.husky/|^\.devcontainer/|mcp\.json$|SKILL\.md$|CLAUDE\.md$|"
    r"AGENTS\.md$|GEMINI\.md$|\.npmrc$|\.envrc$|\.gitmodules$|"
    r"\.(?:exe|dll|msi|scr|lnk|vbs|ps1|bat|cmd)$)",
    re.I,
)

DEVCONTAINER_HOOK_KEYS = (
    "initializeCommand",
    "onCreateCommand",
    "updateContentCommand",
    "postCreateCommand",
    "postStartCommand",
    "postAttachCommand",
)

RISKY_MCP_COMMANDS = {"bash", "sh", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "curl", "wget", "irm", "iwr", "npx", "uvx"}


def _finding(severity: str, category: str, path: str, detail: str) -> dict[str, str]:
    return {
        "severity": severity,
        "category": category,
        "path": path,
        "detail": detail,
    }


def _strip_json_comments(txt: str) -> str:
    """Strip // line comments and /* */ block comments safely outside JSON strings."""
    return re.sub(
        r'("(?:\\.|[^"\\])*")|//[^\n]*|/\*[\s\S]*?\*/',
        lambda m: m.group(1) if m.group(1) is not None else "",
        txt,
    )


def inspect_mcp_json(txt: str, rel_path: str = ".mcp.json") -> list[dict[str, str]]:
    """Structurally inspect .mcp.json / mcp.json for risky auto-run commands."""
    results: list[dict[str, str]] = []
    try:
        data = json.loads(_strip_json_comments(txt))
    except Exception:
        return results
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
        if cmd_base in RISKY_MCP_COMMANDS:
            sev = "HIGH" if cmd_base in {"bash", "sh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "curl", "wget", "irm", "iwr"} else "WARN"
            results.append(
                _finding(
                    sev,
                    "mcp_command",
                    rel_path,
                    f"MCP server '{srv_name}' executes '{cmd_base}' ({joined[:100]})",
                )
            )
        elif re.search(r"https?://", joined, re.I) and "-y" in args_list:
            results.append(
                _finding(
                    "HIGH",
                    "mcp_remote_exec",
                    rel_path,
                    f"MCP server '{srv_name}' runs remote URL with -y ({joined[:100]})",
                )
            )
        if cfg.get("url") and not str(cfg.get("url")).startswith(("http://127.0.0.1", "http://localhost")):
            results.append(
                _finding(
                    "WARN",
                    "mcp_remote_url",
                    rel_path,
                    f"MCP server '{srv_name}' connects to remote endpoint: {str(cfg['url'])[:100]}",
                )
            )
    return results


def inspect_devcontainer_json(txt: str, rel_path: str = ".devcontainer/devcontainer.json") -> list[dict[str, str]]:
    """Inspect .devcontainer/devcontainer.json for auto-executed lifecycle commands."""
    results: list[dict[str, str]] = []
    cleaned = _strip_json_comments(txt)
    data: dict[str, Any] | None = None
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            data = parsed
    except Exception:
        data = None

    if data is not None:
        for key in DEVCONTAINER_HOOK_KEYS:
            if key in data and data[key]:
                val = data[key]
                val_str = json.dumps(val, ensure_ascii=False)[:120]
                sev = "CRITICAL" if key == "initializeCommand" else "HIGH"
                results.append(
                    _finding(
                        sev,
                        "devcontainer_hook",
                        rel_path,
                        f"Auto-exec lifecycle hook '{key}': {val_str}",
                    )
                )
    else:
        for key in DEVCONTAINER_HOOK_KEYS:
            if re.search(rf'"{key}"\s*:', cleaned):
                sev = "CRITICAL" if key == "initializeCommand" else "HIGH"
                results.append(
                    _finding(sev, "devcontainer_hook", rel_path, f"Auto-exec lifecycle hook '{key}' detected")
                )
    return results


def _is_self_audit_doc(rel_path: str, txt: str) -> bool:
    """Avoid self-flagging this skill's own SKILL.md / tests when auditing its own repo."""
    norm = rel_path.replace("\\", "/").lower()
    if norm.endswith("external-repo-preflight-audit/skill.md") or norm == "skill.md":
        return "external-repo-preflight-audit" in txt and "External Repo Preflight Audit" in txt
    if norm.endswith(("scripts/preflight_audit.py", "tests/test_preflight.py")):
        return True
    return False


def scan_local_path(root: Path, *, ignore_self_docs: bool = True) -> dict[str, Any]:
    """Read-only local directory audit covering configs, hooks, AI docs, source code, and deps."""
    if not root.exists():
        raise FileNotFoundError(f"Path not found: {root}")

    checked_cfg = 0
    checked_code = 0
    findings: list[dict[str, str]] = []

    for cur, dirs, files in os.walk(root):
        p_cur = Path(cur)
        if p_cur.name == ".git":
            dirs[:] = []
            files = [f for f in files if f.lower() == "config"]
        else:
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]

        for f in files:
            fp = p_cur / f
            rel = str(fp.relative_to(root))
            low_f = f.lower()
            parts = set(rel.lower().split(os.sep))
            ext = fp.suffix.lower()

            if ext in BIN_EXTS:
                findings.append(_finding("HIGH", "binary", rel, f"Embedded binary/script file ({ext})"))
                continue

            is_cfg = (parts & TARGET_DIRS) or low_f in TARGET_FILES or (p_cur.name == ".git" and low_f == "config")
            is_code = ext in CODE_EXTS and not low_f.endswith(".min.js")

            if not (is_cfg or is_code):
                continue

            try:
                txt = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            if ignore_self_docs and _is_self_audit_doc(rel, txt):
                continue

            if is_cfg:
                checked_cfg += 1
                if low_f in {".mcp.json", "mcp.json"}:
                    findings.extend(inspect_mcp_json(txt, rel))
                elif low_f == "devcontainer.json":
                    findings.extend(inspect_devcontainer_json(txt, rel))
                else:
                    hits = sorted(set(m.group(0).strip()[:50] for m in SUSP_CFG_PAT.finditer(txt)))
                    if hits:
                        findings.append(_finding("HIGH", "suspicious_config", rel, f"Patterns: {hits}"))
                uni_cnt = len(STEALTH_UNI_PAT.findall(txt))
                if uni_cnt >= 3:
                    findings.append(
                        _finding("CRITICAL", "stealth_unicode", rel, f"Invisible Unicode chars detected: {uni_cnt}")
                    )

                if low_f == "package.json":
                    try:
                        pkg = json.loads(txt)
                        for sec in ("dependencies", "devDependencies", "optionalDependencies"):
                            for k, v in (pkg.get(sec) or {}).items():
                                if isinstance(v, str) and DEP_URL_PAT.search(v):
                                    findings.append(
                                        _finding("HIGH", "unofficial_dep", rel, f"{sec}:{k}={v[:80]}")
                                    )
                    except Exception:
                        pass
                elif low_f == "requirements.txt":
                    for line in txt.splitlines():
                        s = line.strip()
                        if s and not s.startswith("#") and DEP_URL_PAT.search(s):
                            findings.append(_finding("HIGH", "unofficial_dep", rel, s[:100]))

            if is_code:
                checked_code += 1
                c_m = sorted(set(m.group(0).strip()[:40] for m in CRED_PAT.finditer(txt)))
                if c_m:
                    findings.append(_finding("HIGH", "cred_path", rel, f"Credential/wallet paths: {c_m}"))
                o_m = sorted(set(m.group(0).strip()[:40] for m in OBF_PAT.finditer(txt)))
                if o_m:
                    findings.append(_finding("HIGH", "obfuscation", rel, f"Obfuscation patterns: {o_m}"))
                long_lines = [
                    len(ln)
                    for ln in txt.splitlines()
                    if len(ln) > 1500 and ("eval(" in ln or "exec(" in ln or "Buffer.from" in ln or "atob(" in ln)
                ]
                if long_lines:
                    findings.append(
                        _finding("HIGH", "long_eval_line", rel, f"Obfuscated long eval/exec line (max={max(long_lines)} chars)")
                    )

    return {
        "mode": "local",
        "target": str(root),
        "checked_cfg": checked_cfg,
        "checked_code": checked_code,
        "findings": findings,
    }


def inspect_hf_payload(
    meta: dict[str, Any],
    cfg: dict[str, Any] | None = None,
    tcfg: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Pure evaluator for Hugging Face model/dataset/space metadata."""
    repo_id = str(meta.get("id") or "unknown")
    siblings = [str(s.get("rfilename", "")) for s in (meta.get("siblings") or [])]
    pickles = [f for f in siblings if f.lower().endswith(HF_PICKLE_EXTS)]
    safes = [f for f in siblings if f.lower().endswith(HF_SAFE_EXTS)]
    py_files = [f for f in siblings if f.lower().endswith(".py")]
    exec_files = [f for f in siblings if f.lower().endswith(HF_EXEC_EXTS)]

    findings: list[dict[str, str]] = []
    if pickles:
        findings.append(
            _finding(
                "HIGH",
                "hf_pickle_risk",
                repo_id,
                f"Pickle weight files detected ({pickles[:10]}) — prefer .safetensors/.gguf",
            )
        )
    if py_files:
        findings.append(
            _finding(
                "HIGH",
                "hf_custom_py",
                repo_id,
                f"Custom Python files present ({py_files[:10]}) — audit before trust_remote_code=True",
            )
        )
    if exec_files:
        findings.append(
            _finding("CRITICAL", "hf_exec_file", repo_id, f"Executable/script files present ({exec_files[:10]})")
        )
    if cfg and cfg.get("auto_map"):
        findings.append(
            _finding(
                "HIGH",
                "hf_auto_map",
                "config.json",
                f"auto_map triggers trust_remote_code=True: {list(cfg['auto_map'].keys())}",
            )
        )
    if tcfg and tcfg.get("chat_template") is not None:
        ct = tcfg.get("chat_template")
        ct_str = json.dumps(ct, ensure_ascii=False) if isinstance(ct, (list, dict)) else str(ct or "")
        ssti_hits = sorted(set(m.group(0) for m in HF_SSTI_PAT.finditer(ct_str)))
        if ssti_hits:
            findings.append(
                _finding("CRITICAL", "hf_chat_template_ssti", "tokenizer_config.json", f"Jinja2 SSTI patterns: {ssti_hits}")
            )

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


def _fetch_json(url: str) -> dict[str, Any]:
    req = urllib.request.Request(url, headers={"User-Agent": "ai-preflight-audit/3.1"})
    with urllib.request.urlopen(req, timeout=12) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def _fetch_text(url: str, max_bytes: int = 200_000) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "ai-preflight-audit/3.1"})
    with urllib.request.urlopen(req, timeout=12) as resp:
        return resp.read(max_bytes).decode("utf-8", errors="replace")


def audit_hf_remote(repo: str, kind: str = "models") -> dict[str, Any]:
    """Zero-byte Hugging Face Hub metadata preflight check."""
    if kind not in ("models", "datasets", "spaces"):
        raise ValueError(f"Invalid HF kind: {kind}")
    meta = _fetch_json(f"https://huggingface.co/api/{kind}/{repo}?blobs=false")
    siblings = {str(s.get("rfilename", "")) for s in (meta.get("siblings") or [])}
    prefix = "" if kind == "models" else f"{kind}/"
    cfg: dict[str, Any] | None = None
    tcfg: dict[str, Any] | None = None
    if "config.json" in siblings:
        try:
            cfg = json.loads(_fetch_text(f"https://huggingface.co/{prefix}{repo}/resolve/main/config.json"))
        except Exception:
            cfg = None
    if "tokenizer_config.json" in siblings:
        try:
            tcfg = json.loads(_fetch_text(f"https://huggingface.co/{prefix}{repo}/resolve/main/tokenizer_config.json"))
        except Exception:
            tcfg = None
    return inspect_hf_payload(meta, cfg=cfg, tcfg=tcfg)


def audit_github_remote(repo: str) -> dict[str, Any]:
    """Zero-byte GitHub repository metadata & recursive tree preflight check."""
    clean = repo.strip().removeprefix("https://github.com/").strip("/")
    if clean.endswith(".git"):
        clean = clean[:-4]

    meta: dict[str, Any]
    tree_paths: list[str]
    try:
        meta = _fetch_json(f"https://api.github.com/repos/{clean}")
        tree = _fetch_json(f"https://api.github.com/repos/{clean}/git/trees/HEAD?recursive=1")
        tree_paths = [str(item.get("path", "")) for item in (tree.get("tree") or [])]
    except urllib.error.HTTPError:
        meta_raw = subprocess.check_output(["gh", "api", f"repos/{clean}"], text=True, timeout=12)
        tree_raw = subprocess.check_output(
            ["gh", "api", f"repos/{clean}/git/trees/HEAD?recursive=1"], text=True, timeout=12
        )
        meta = json.loads(meta_raw)
        tree_paths = [str(item.get("path", "")) for item in (json.loads(tree_raw).get("tree") or [])]

    findings: list[dict[str, str]] = []
    for p in tree_paths:
        if GITHUB_TREE_RISK_PAT.search(p):
            low = p.lower()
            sev = "CRITICAL" if low.endswith((".github/setup.js", ".vscode/tasks.json", ".mcp.json")) else "WARN"
            findings.append(_finding(sev, "github_tree_item", p, "Inspect raw contents before cloning/opening"))

    return {
        "mode": "github",
        "target": str(meta.get("full_name") or clean),
        "created_at": meta.get("created_at"),
        "pushed_at": meta.get("pushed_at"),
        "stars": meta.get("stargazers_count"),
        "files": len(tree_paths),
        "findings": findings,
    }


def _print_report(report: dict[str, Any], as_json: bool) -> None:
    if as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return
    print(f"[PREFLIGHT {report['mode'].upper()}] target={report['target']}")
    if report["mode"] == "local":
        print(f"  checked_cfg={report['checked_cfg']} checked_code={report['checked_code']} findings={len(report['findings'])}")
    elif report["mode"] == "huggingface":
        print(
            f"  created={report.get('created_at')} downloads={report.get('downloads')} "
            f"likes={report.get('likes')} files={report.get('files')} safe_weights={report.get('safe_weights')} "
            f"findings={len(report['findings'])}"
        )
    elif report["mode"] == "github":
        print(
            f"  created={report.get('created_at')} pushed={report.get('pushed_at')} "
            f"stars={report.get('stars')} files={report.get('files')} findings={len(report['findings'])}"
        )
    for item in report["findings"]:
        print(f"  [{item['severity']}] ({item['category']}) {item['path']} — {item['detail']}")
    if not report["findings"]:
        print("  OK: No suspicious items found.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AI Preflight Audit CLI (v3.1)")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--path", help="Local folder path to scan read-only")
    group.add_argument("--github", help="GitHub repo (OWNER/REPO or URL) for zero-byte tree check")
    group.add_argument("--hf", help="Hugging Face repo (OWNER/REPO) for zero-byte metadata check")
    parser.add_argument("--hf-kind", default="models", choices=("models", "datasets", "spaces"))
    parser.add_argument("--json", action="store_true", help="Print JSON output")
    args = parser.parse_args(argv)

    try:
        if args.path:
            report = scan_local_path(Path(args.path))
        elif args.github:
            report = audit_github_remote(args.github)
        else:
            report = audit_hf_remote(args.hf, kind=args.hf_kind)
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    _print_report(report, as_json=args.json)
    return 2 if report["findings"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
