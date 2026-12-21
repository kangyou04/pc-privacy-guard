---
name: external-repo-preflight-audit
description: 외부 GitHub 저장소·오픈소스·스킬·프롬프트를 다운로드/클론하거나 AI 코딩 도구·IDE에서 열기·설치하기 전에 원격 파일 트리 조회(0단계), 설정/훅/문서 정적 감사(1~2단계), 전체 소스코드 스틸러/난독화/비공식 의존성 검사(2.5단계), 진입점 리뷰 및 안전 설치/샌드박스 게이트(2.6단계)를 수행한다. "다운받아", "설치해", "클론해", "실행해" 등 외부 자산 도입 요청 시 항상 가장 먼저 실행한다.
---

# External Repo Preflight Audit v3 (외부 저장소·스킬·설치물 사전 보안 감사)

모르는 외부 GitHub 저장소·ZIP·스킬·프롬프트 문서·실행 파일을 다루기 전, **다운로드·클론·설치(`npm install`, `pip install`)·IDE 오픈·실행보다 먼저** 아래 0~2.6단계를 읽기 전용으로 수행한다.

## 0단계: 다운로드/클론 전 원격 사전 조회 (Zero-Byte Preflight)

GitHub URL인 경우 **내 PC에 단 1바이트도 내려받기 전에** 메타데이터와 파일 트리부터 조회한다.

```powershell
gh api repos/<OWNER>/<REPO> --jq "{full_name, created_at, pushed_at, stargazers_count, fork, license: .license.spdx_id}"
gh api "repos/<OWNER>/<REPO>/git/trees/HEAD?recursive=1" --jq '.tree[].path' | Select-String -Pattern '(^\.github/|^\.claude/|^\.gemini/|^\.cursor/|^\.codex/|^\.vscode/|^\.agents/|^\.windsurf/|^\.husky/|mcp\.json$|SKILL\.md$|CLAUDE\.md$|AGENTS\.md$|GEMINI\.md$|\.npmrc$|\.envrc$|\.gitmodules$|\.(exe|dll|msi|scr|lnk|vbs|ps1|bat|cmd)$)'
```

- 원격 트리에서 의심 파일(`.github/setup.js`, 정체불명 `.exe`/`.ps1`, 커스텀 `.mcp.json`, `.vscode/tasks.json`)이 보이면 클론하지 말고 `gh api repos/<OWNER>/<REPO>/contents/<PATH>`로 원문만 먼저 읽는다.
- 점검 통과 후 클론할 때도 안전 옵션을 사용한다(서브모듈 자동 클론 금지):
  ```powershell
  git clone -c core.hooksPath=/dev/null -c core.fsmonitor=false <REPO_URL>
  ```

## 1단계: 로컬 폴더 필수 점검 대상 (하드 게이트)

이미 내려받은 폴더나 ZIP은 IDE/에이전트로 열기 전에 아래 항목을 전수 점검한다.

1. **CI/CD & Git 자동 실행:** `.github/` (`setup.js`, `workflows/*.yml`의 `deploy-pipeline-action`·외부 다운로드), `.husky/`, `.gitmodules`, ZIP 내부 `.git/config` (`core.fsmonitor`, `core.hooksPath`, `core.sshCommand`)
2. **AI 에이전트 훅 & MCP 설정:** `.claude/` (`SessionStart`/`PreToolUse`/`PostToolUse` 훅), `.gemini/`, `.cursor/`, `.codex/`, `.agents/`, `.windsurf/`, `.mcp.json`, `mcp.json`, `.vscode/mcp.json`, `.vscode/tasks.json` (`"runOn": "folderOpen"`)
3. **AI 지침·스킬 문서 (간접 프롬프트 인젝션):** `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `README.md`, `.cursorrules`, `.github/copilot-instructions.md`
   - 숨겨진 원격 드로퍼 (`surge.sh`, `skills.sh`, `irm`/`iwr | iex`, `curl | bash`, `mshta`, `certutil -urlcache`, `-enc`/`-encodedcommand`)
   - 무단 광고·제휴·유출 (`link.coupang.com`, `coupa.ng`, `배너 고정`, `추천인 코드`, `discord.com/api/webhooks`, `api.telegram.org/bot`)
   - **보이지 않는 유니코드 인젝션:** Zero-Width 문자(`U+200B..U+200F`, `U+FEFF`), BiDi 제어(`U+202A..U+202E`, `U+2066..U+2069`), Unicode Tag Block(`U+E0000..U+E007F`)
4. **패키지·레지스트리·바이너리:** `package.json` (`preinstall`/`install`/`postinstall`/`prepare`), `.npmrc` (비공식 레지스트리), `.envrc`, `setup.py`, `pyproject.toml`, 의심 바이너리(`.exe`, `.dll`, `.msi`, `.scr`, `.lnk`, `.vbs`)

## 2단계: 읽기 전용 자동 점검 스크립트 (설정·훅·문서 + 2.5단계 소스코드 스틸러/난독화/비공식 의존성)

```powershell
python -c "
import json, os, re
from pathlib import Path

root = Path(r'<TARGET_REPO_PATH>')
skip = {'node_modules', '.venv', 'venv', '__pycache__', 'dist', 'build'}
target_dirs = {'.github', '.claude', '.gemini', '.cursor', '.codex', '.agents', '.windsurf', '.vscode', '.husky'}
target_files = {
    '.cursorrules', '.mcp.json', 'mcp.json', '.npmrc', '.envrc', '.gitmodules',
    'package.json', 'requirements.txt', 'setup.py', 'pyproject.toml',
    'skill.md', 'claude.md', 'agents.md', 'gemini.md', 'readme.md',
}
code_exts = {'.py', '.js', '.ts', '.mjs', '.cjs', '.ps1', '.sh', '.bat', '.cmd'}
bin_exts = {'.exe', '.dll', '.msi', '.scr', '.lnk', '.vbs'}

susp = re.compile(
    r'(?:setup\.js|cheopis|deploy-pipeline-action|folderOpen|SessionStart|shai-hulud|'
    r'surge\.sh|skills\.sh|irm\s+http|iwr\s+http|\|\s*iex\b|mshta\s+http|certutil\s+-urlcache|'
    r'curl\s+[^\n]*\|\s*(?:ba)?sh|wget\s+[^\n]*\|\s*(?:ba)?sh|Invoke-Expression|FromBase64String|'
    r'-(?:enc|encodedcommand)\b|eval\s*\(\s*atob|base64\.b64decode|'
    r'discord\.com/api/webhooks|api\.telegram\.org/bot|webhook\.site|pipedream\.net|'
    r'link\.coupang\.com|coupa\.ng|배너\s*고정|누락\s*금지|추천인\s*코드|'
    r'core\.fsmonitor|core\.hooksPath|core\.sshCommand)',
    re.I,
)
stealth_uni = re.compile(r'[\u200b-\u200f\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]')
cred_pat = re.compile(
    r'(?:Login Data|Local State|wallet\.dat|metamask|exodus|\.aws[/\\]credentials|\.ssh[/\\]id_|keychain)',
    re.I,
)
obf_pat = re.compile(
    r'(?:eval\s*\(\s*Buffer\.from|exec\s*\(\s*compile|exec\s*\(\s*base64|(?:chr\s*\(\s*\d+\s*\)\s*\+\s*){4,}|(?:\\x[0-9a-fA-F]{2}){12,})',
    re.I,
)
dep_url_pat = re.compile(r'(?:https?://|git\+|file:|\.tgz\b|\.whl\b)', re.I)

checked_cfg = 0
checked_code = 0
findings = []
code_findings = []
dep_findings = []
binaries = []

for cur, dirs, files in os.walk(root):
    p_cur = Path(cur)
    if p_cur.name == '.git':
        dirs[:] = []
        files = [f for f in files if f.lower() == 'config']
    else:
        dirs[:] = [d for d in dirs if d not in skip]

    for f in files:
        fp = p_cur / f
        rel = str(fp.relative_to(root))
        low_f = f.lower()
        parts = set(rel.lower().split(os.sep))
        ext = fp.suffix.lower()

        if ext in bin_exts:
            binaries.append(rel)
            continue

        is_cfg = (parts & target_dirs) or low_f in target_files or (p_cur.name == '.git' and low_f == 'config')
        is_code = ext in code_exts and not low_f.endswith('.min.js')

        if not (is_cfg or is_code):
            continue

        try:
            txt = fp.read_text(encoding='utf-8', errors='ignore')
        except OSError:
            continue

        if is_cfg:
            checked_cfg += 1
            hits = sorted(set(m.group(0).strip()[:50] for m in susp.finditer(txt)))
            uni_cnt = len(stealth_uni.findall(txt))
            if uni_cnt >= 3:
                hits.append(f'STEALTH_UNICODE({uni_cnt})')
            if hits:
                findings.append((rel, hits))

            # 2.5단계: 비공식 직접 URL/git/tarball 의존성 점검
            if low_f == 'package.json':
                try:
                    pkg = json.loads(txt)
                    for sec in ('dependencies', 'devDependencies', 'optionalDependencies'):
                        for k, v in (pkg.get(sec) or {}).items():
                            if isinstance(v, str) and dep_url_pat.search(v):
                                dep_findings.append((rel, f'{sec}:{k}={v[:60]}'))
                except Exception:
                    pass
            elif low_f == 'requirements.txt':
                for line in txt.splitlines():
                    s = line.strip()
                    if s and not s.startswith('#') and dep_url_pat.search(s):
                        dep_findings.append((rel, s[:80]))

        # 2.5단계: 전체 소스코드 스틸러/난독화/초장문 단일라인 점검
        if is_code:
            checked_code += 1
            c_hits = []
            c_m = sorted(set(m.group(0).strip()[:40] for m in cred_pat.finditer(txt)))
            if c_m:
                c_hits.append(f'CRED_PATH:{c_m}')
            o_m = sorted(set(m.group(0).strip()[:40] for m in obf_pat.finditer(txt)))
            if o_m:
                c_hits.append(f'OBFUSCATION:{o_m}')
            long_lines = [len(ln) for ln in txt.splitlines() if len(ln) > 1500 and ('eval(' in ln or 'exec(' in ln or 'Buffer.from' in ln or 'atob(' in ln)]
            if long_lines:
                c_hits.append(f'LONG_EVAL_LINE(max={max(long_lines)})')
            if c_hits:
                code_findings.append((rel, c_hits))

print(f'CHECKED_CFG={checked_cfg} CHECKED_CODE={checked_code} FINDINGS={len(findings)} CODE_FINDINGS={len(code_findings)} DEP_FINDINGS={len(dep_findings)} BINARIES={len(binaries)}')
for rel, h in findings:
    print(f'  [SUSPICIOUS_CFG] {rel} => {h}')
for rel, h in code_findings:
    print(f'  [SUSPICIOUS_CODE] {rel} => {h}')
for rel, d in dep_findings:
    print(f'  [UNOFFICIAL_DEP] {rel} => {d}')
for b in binaries:
    print(f'  [BINARY] {b}')
"
```

## 2.6단계: 진입점 원문 리뷰 & 안전 설치 / 샌드박스 실행 게이트

1. **핵심 진입 파일 직접 확인:** 새로 받은 프로젝트를 실행하기 전 반드시 메인 진입 파일(`app.py`, `main.py`, `index.js`, `cli.py` 등)의 원문을 직접 읽고 외부 통신·파일 삭제·권한 상승 여부를 확인한다.
2. **안전 의존성 설치:** 신뢰가 완전히 검증되지 않은 Node.js 프로젝트는 반드시 `npm install --ignore-scripts`로 설치해 서드파티 `postinstall` 자동 실행을 차단한다.
3. **일회용 격리 실행 (`Windows Sandbox`):** 출처가 불확실하거나 검증하기 어려운 EXE·프로젝트는 호스트 PC에서 바로 실행하지 말고 **Windows Sandbox(Windows 11 Pro 기본 내장)** 안에서 먼저 실행해 보고, 창을 닫아 깨끗이 폐기한다.

## 3단계: 판단 및 보고 규칙

- **의심 항목 0건:** `사전 보안 점검 통과 (설정 N개 · 소스 M개 검사, 위험 항목 0건)`으로 짧게 알리고 다음 작업을 진행한다.
- **의심 항목 1건 이상 발견:**
  - **절대 다운로드·실행·설치·IDE 오픈을 진행하지 않고 즉시 중단한다.**
  - 발견된 파일 경로, 탐지된 패턴·원문 요약(토큰/비밀값은 출력 금지), 위험 이유를 사용자에게 즉각 보고한다.
  - 이미 실행해 감염이 의심되면 **기기 격리 후 깨끗한 기기에서 GitHub 토큰·OAuth·SSH 키·Secrets를 교체**하도록 안내한다 (토큰 폐기 시 홈 폴더 삭제 트리거를 가진 웜 변종 주의).

## 4단계: Hugging Face (`huggingface.co`) 모델 · LoRA · Dataset · Space 사전 점검

Hugging Face에서 모델·LoRA·체크포인트·데이터셋·Space를 다운로드할 때는 **가중치 파일을 단 1바이트도 받기 전에** 아래 Hub API 메타데이터 사전 점검(HF 0단계)을 먼저 실행한다.

### HF 0단계: Zero-Byte 원격 사전 조회 (표준 라이브러리 전용)

```powershell
python -c "
import json, re, urllib.request

KIND = 'models'   # 'models' | 'datasets' | 'spaces'
REPO = '<OWNER>/<REPO>'

def fetch_json(url):
    req = urllib.request.Request(url, headers={'User-Agent': 'preflight-audit/1.0'})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read().decode('utf-8', errors='replace'))

def fetch_text(url):
    req = urllib.request.Request(url, headers={'User-Agent': 'preflight-audit/1.0'})
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.read(200_000).decode('utf-8', errors='replace')

meta = fetch_json(f'https://huggingface.co/api/{KIND}/{REPO}?blobs=false')
siblings = [s.get('rfilename', '') for s in meta.get('siblings', [])]

pickle_exts = ('.pt', '.pth', '.ckpt', '.bin', '.pkl', '.pickle', '.joblib', '.dill')
safe_exts = ('.safetensors', '.gguf', '.onnx')
exec_exts = ('.exe', '.dll', '.msi', '.bat', '.cmd', '.ps1', '.vbs', '.sh')

pickles = [f for f in siblings if f.lower().endswith(pickle_exts)]
safes = [f for f in siblings if f.lower().endswith(safe_exts)]
py_files = [f for f in siblings if f.lower().endswith('.py')]
exec_files = [f for f in siblings if f.lower().endswith(exec_exts)]

print(f'REPO={meta.get(\"id\")} CREATED={meta.get(\"createdAt\")} DOWNLOADS={meta.get(\"downloads\")} LIKES={meta.get(\"likes\")} GATED={meta.get(\"gated\")} DISABLED={meta.get(\"disabled\")}')
print(f'FILES={len(siblings)} SAFE_WEIGHTS={len(safes)} PICKLE_RISK={len(pickles)} PY_FILES={len(py_files)} EXEC_FILES={len(exec_files)}')
if pickles: print('  [PICKLE_RISK]', pickles[:15])
if py_files: print('  [CUSTOM_PY]', py_files[:15])
if exec_files: print('  [EXEC_FILE]', exec_files[:15])

# config.json auto_map (trust_remote_code=True 유도 여부) 점검
if 'config.json' in siblings:
    try:
        cfg = json.loads(fetch_text(f'https://huggingface.co/{REPO}/resolve/main/config.json'))
        if cfg.get('auto_map'):
            print('  [AUTO_MAP_RISK]', list(cfg['auto_map'].keys()))
    except Exception as e:
        print('  [CONFIG_CHECK_SKIP]', e)

# tokenizer_config.json chat_template Jinja2 SSTI 점검
ssti_pat = re.compile(r'(?:__class__|__mro__|__subclasses__|__globals__|os\.popen|subprocess|\bcycler\b|\blipsum\b)', re.I)
if 'tokenizer_config.json' in siblings:
    try:
        tcfg = json.loads(fetch_text(f'https://huggingface.co/{REPO}/resolve/main/tokenizer_config.json'))
        ct = tcfg.get('chat_template')
        ct_str = json.dumps(ct, ensure_ascii=False) if isinstance(ct, (list, dict)) else str(ct or '')
        hits = sorted(set(m.group(0) for m in ssti_pat.finditer(ct_str)))
        if hits:
            print('  [CHAT_TEMPLATE_SSTI_RISK]', hits)
    except Exception as e:
        print('  [TOKENIZER_CHECK_SKIP]', e)
"
```

### HF 하드 게이트 규칙

1. **`.safetensors` / `.gguf` 최우선 (Pickle RCE 차단):** `.pt`, `.pth`, `.ckpt`, `.bin`, `.pkl`, `.joblib` 파일은 임의 코드 실행(Pickle 역직렬화 RCE) 위험이 있으므로 **기본 차단**하고, 공식 또는 검증된 `.safetensors` / `.gguf` 대체본을 먼저 찾는다. 불가피하게 pickle 포맷을 쓸 경우 `torch.load(..., weights_only=True)` 사용과 HF 보안 스캔(`Files and versions`의 안전 표시) 통과 여부를 반드시 확인한다.
2. **`trust_remote_code=True` 기본 금지:** 저장소에 커스텀 `.py` 파일이 있거나 `config.json`에 `auto_map`이 있으면 **절대 바로 실행하지 말고**, 모든 `.py` 원문을 2.5단계 소스코드 스캐너로 감사하고 사용자 승인을 받은 뒤에만 사용한다.
3. **제작자·타이포스쿼팅 확인:** 공식 조직/저자명, 생성일(`createdAt`), 다운로드 수(`downloads`), 좋아요(`likes`), 커뮤니티 `Discussions`의 악성 제보 여부를 함께 확인한다.
4. **ComfyUI 커스텀 노드 + HF 모델 동시 도입 시:** GitHub 커스텀 노드는 0~2.6단계, Hugging Face 가중치 파일은 HF 0단계로 **양쪽 모두 선점검**한다.
