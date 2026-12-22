---
name: external-repo-preflight-audit
description: 외부 GitHub 저장소·오픈소스·스킬·프롬프트·Hugging Face 모델을 다운로드/클론하거나 AI 코딩 도구·IDE에서 열기·설치하기 전에 크로스플랫폼 CLI(scripts/preflight_audit.py)로 원격 파일 트리 조회(0단계), 설정/훅/.devcontainer/.mcp.json/문서 정적 감사(1~2단계), 전체 소스코드 스틸러/난독화/비공식 의존성 검사(2.5단계), Hugging Face 사전 점검(HF 0단계)을 수행한다. "다운받아", "설치해", "클론해", "실행해" 요청 시 항상 가장 먼저 실행한다.
---

# External Repo Preflight Audit v3.1 (외부 저장소·스킬·Hugging Face 사전 보안 감사)

모르는 외부 GitHub 저장소·ZIP·스킬·프롬프트 문서·Hugging Face 모델을 다루기 전, **다운로드·클론·설치(`npm install`, `pip install`)·IDE 오픈·실행보다 먼저** 아래 CLI를 읽기 전용으로 실행한다.

## 0. 원클릭 크로스플랫폼 실행 (`scripts/preflight_audit.py`)

Windows / macOS / Linux 공통, Python 3.10+ 표준 라이브러리 전용 (외부 패키지 0개).  
종료 코드: `0` = 통과 / `2` = 위험 항목 발견(즉시 중단) / `1` = 실행 오류.

```powershell
# 1) GitHub 저장소 다운로드 전 Zero-Byte 원격 파일 트리 점검
python scripts/preflight_audit.py --github <OWNER>/<REPO>

# 2) Hugging Face 모델/데이터셋/Space 다운로드 전 Zero-Byte 점검
python scripts/preflight_audit.py --hf <OWNER>/<REPO> --hf-kind models

# 3) 이미 내려받은 로컬 폴더 전수 감사
python scripts/preflight_audit.py --path <TARGET_REPO_PATH>

# JSON 결과 필요 시 --json 추가
```

## 1단계: 안전 클론 규칙 (0단계 통과 후에만)

```powershell
git clone -c core.hooksPath=/dev/null -c core.fsmonitor=false <REPO_URL>
```

## 2단계: 주요 점검 범위 (자동 수행)

1. **CI/CD & Git 자동 실행:** `.github/` (`setup.js`, `workflows/*.yml`의 `deploy-pipeline-action`·외부 다운로드), `.husky/`, `.gitmodules`, `.git/config` (`core.fsmonitor`, `core.hooksPath`, `core.sshCommand`)
2. **DevContainer & MCP 구조 파싱 (v3.1 신규):**
   - `.devcontainer/devcontainer.json`의 `initializeCommand`, `onCreateCommand`, `updateContentCommand`, `postCreateCommand`, `postStartCommand`, `postAttachCommand` 자동 실행 훅 탐지
   - `.mcp.json` / `mcp.json` 내부 `command`/`args`의 `bash`, `sh`, `powershell`, `cmd`, `curl`, `wget`, `irm`, `iwr`, `npx -y`, `uvx`, 외부 원격 엔드포인트 구조 검사
3. **AI 에이전트 훅 & 지침 문서:** `.claude/` (`SessionStart`/`PreToolUse`/`PostToolUse`), `.gemini/`, `.cursor/`, `.codex/`, `.agents/`, `.windsurf/`, `.vscode/tasks.json` (`folderOpen`), `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `README.md`, `.cursorrules`
   - 원격 드로퍼 (`surge.sh`, `skills.sh`, `irm`/`iwr | iex`, `curl | bash`, `mshta`, `certutil -urlcache`, `-enc`/`-encodedcommand`)
   - 무단 제휴·광고·유출 (`link.coupang.com`, `coupa.ng`, `배너 고정`, `추천인 코드`, `discord.com/api/webhooks`, `api.telegram.org/bot`)
   - **비가시 유니코드 인젝션:** Zero-Width(`U+200B..U+200F`), BiDi(`U+202A..U+202E`, `U+2066..U+2069`), Unicode Tag Block(`U+E0000..U+E007F`)
4. **전체 소스코드 & 의존성 (2.5단계):** `.py`/`.js`/`.ts`/`.ps1`/`.sh` 내 브라우저 비밀번호·지갑·SSH/AWS 탈취 경로, 난독화(`eval(Buffer.from`, `exec(compile`, `chr()` 연쇄, `\x` 다중 이스케이프, 초장문 eval 라인), `package.json`/`requirements.txt` 비공식 직접 URL/git/tarball 의존성, 동봉 바이너리(`.exe`/`.dll`/`.msi`/`.scr`/`.lnk`/`.vbs`)
5. **Hugging Face (`HF 0단계`):**
   - **`.safetensors` / `.gguf` 최우선 (Pickle RCE 차단):** `.pt`/`.pth`/`.ckpt`/`.bin`/`.pkl`/`.joblib` 기본 차단
   - **`trust_remote_code=True` 기본 금지:** 커스텀 `.py` 및 `config.json` `auto_map` 탐지 시 원문 감사 및 승인 전 실행 금지
   - **`tokenizer_config.json` `chat_template` Jinja2 SSTI 점검:** `__class__`, `__mro__`, `__subclasses__`, `__globals__`, `os.popen`, `subprocess` 등 탐지

## 2.6단계: 진입점 원문 리뷰 & 안전 설치 / 샌드박스 게이트

1. 실행 전 핵심 진입 파일(`app.py`, `main.py`, `index.js`, `cli.py` 등) 원문을 직접 읽는다.
2. 신뢰가 완전하지 않은 Node.js 프로젝트는 **`npm install --ignore-scripts`**로 설치한다.
3. 검증이 어려운 실행 파일·도구는 **Windows Sandbox**(또는 격리 VM)에서 먼저 테스트한다.

## 3단계: 판단 및 보고 규칙

- **종료 코드 `0` (의심 항목 0건):** `사전 보안 점검 통과`로 짧게 알리고 다음 작업을 진행한다.
- **종료 코드 `2` (의심 항목 1건 이상):**
  - **절대 다운로드·실행·설치·IDE 오픈을 진행하지 않고 즉시 중단한다.**
  - 탐지된 파일 경로, 심각도(`CRITICAL`/`HIGH`/`WARN`), 위험 이유(비밀값 출력 금지)를 사용자에게 즉각 보고한다.
  - 이미 실행해 감염이 의심되면 **기기 격리 후 깨끗한 기기에서 GitHub 토큰·OAuth·SSH 키·Secrets를 교체**하도록 안내한다.
