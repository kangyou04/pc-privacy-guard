<p align="center">
  <img src="../assets/icon_preview.png" width="84" alt="PC Privacy Guard Icon" />
</p>

<h1 align="center">PC Privacy Guard (한국어)</h1>

<p align="center">
  <strong>외부 패키지 0개 · Windows 실시간 프라이버시 · USB 반출 · 사내망 감시 도구</strong><br/>
  Python 3.12 표준 라이브러리 + Windows 공식 API만으로 제작
</p>

<p align="center">
  <a href="../README.md">English</a> |
  <b>한국어</b> |
  <a href="README.ja.md">日本語</a> |
  <a href="README.zh.md">中文</a> |
  <a href="README.es.md">Español</a>
</p>

---

## 화면 미리보기

### 1. 실시간 감시 & 즉시 강제 종료
![실시간 감시 대시보드](../promo_shots/01_live_alert_ko.png)

### 2. 허용 앱 · 허용 웹 · 허용 사내 IP 관리
![허용 앱 및 웹 관리](../promo_shots/02_allowlist_ko.png)

---

## 설치 및 실행 방법

### 방법 1: Windows 원클릭 설치 파일 (`PCPrivacyGuard-Setup.exe` · Python 불필요 · 추천)
1. [Releases](https://github.com/kangyou04/pc-privacy-guard/releases)에서 **`PCPrivacyGuard-Setup.exe`** 파일 1개를 받아 더블클릭합니다.
2. **다음 → 설치**만 누르면 끝입니다. *(압축 해제·Python·관리자 권한 UAC 불필요)*
   - `%LOCALAPPDATA%\Programs\PCPrivacyGuard`에 자동 설치, **바탕화면·시작 메뉴 바로가기 생성**, **Windows 자동 시작 선택**, **Windows 설정(설치된 앱) 원클릭 제거 등록**까지 한 번에 처리됩니다.

### 방법 2: 무설치 포터블 ZIP (`PCPrivacyGuard-Windows.zip`)
1. [Releases](https://github.com/kangyou04/pc-privacy-guard/releases)에서 **`PCPrivacyGuard-Windows.zip`**을 받아 압축을 푼 뒤 **`PCPrivacyGuard.exe`**를 더블클릭합니다.

> **Windows SmartScreen ("Windows의 PC 보호") 경고 안내**  
> 개인 오픈소스 프로젝트라 유료 코드 서명 인증서가 없어, 최초 실행 시 파란색 경고창이 뜰 수 있습니다.  
> **`추가 정보` → `실행`**을 누르시면 정상 실행됩니다.  
> 모든 설치 파일(`Setup.exe`)과 EXE는 **GitHub Actions**가 이 저장소의 100% 공개 소스코드(외부 패키지 0개)에서 자동 빌드하며, 함께 제공되는 `SHA256SUMS.txt`로 무결성을 직접 검증할 수 있습니다.

### 방법 3: 소스코드 직접 실행 (Python 3.10+)
1. **Code → Download ZIP**으로 내려받아 압축을 풉니다.
2. **`install_and_run.bat`**을 더블클릭합니다. *(바탕화면 보안 방패 바로가기 생성 + 트레이·위젯·대시보드 실행)*
3. 제거 시 **`uninstall.bat`**을 더블클릭한 뒤 폴더를 삭제하면 깔끔하게 정리됩니다.

---

## 주요 기능 및 사용법

1. **실시간 마이크 · 카메라 감시 & 세분화 허용**
   - 허용되지 않은 앱·브라우저가 마이크/카메라를 켜면 즉시 감지 및 알림.
   - 게임·AI 앱(`Discord`, `Steam`, `OBS`, `ChatGPT`)을 실행 중 앱 드롭다운으로 간편 등록(마이크/카메라/네트워크 개별 허용).
   - 브라우저 전체를 풀지 않고 **`chatgpt.com`, `gemini.google.com`, `meet.google.com`** 등 실제 주소창 URL이 검증된 웹만 허용(창 제목 위장 스푸핑 차단).
2. **우측 하단 미니 위젯 & 원클릭 즉시 조치**
   - 이상 감지 시 **위젯 전체가 레드로 깜빡임**.
   - 위젯 **`[확인]`** 클릭 시 문제 원인과 함께 **`즉시 강제 종료` / `방화벽 차단` / `이 앱 허용`** (USB 경고 시 **`관리자 PIN 10분 승인` / `USB 즉시 잠금`**) 팝업 표시.
   - `×` 클릭 시 작업표시줄 트레이로 안전하게 내려가 감시 유지 (이상 감지 시 자동 복귀).
   - **단독 프로그램 창 & 정중앙 팝업 선택:** 크롬 탭이 아닌 **독립 데스크톱 창**으로 열리며, 원하면 설정에서 **이상 감지 시 화면 정중앙 알림 팝업 자동 표시**를 켤 수 있습니다.
   - **문의 · 개선 요청:** 대시보드 상단에서 바로 `kangyou04@naver.com`으로 버그 제보·기능 요청을 보낼 수 있습니다.
3. **USB 메모리 · 외장 SSD 제어 · 관리자 PIN 보호 · 무누락 반출 기록(CSV)**
   - 일반 USB 메모리(`DRIVE_REMOVABLE`)뿐 아니라 **USB-C 외장 SSD/HDD**(`DRIVE_FIXED` + `BusTypeUsb`) 연결 및 파일 복사(`ReadDirectoryChangesW`)를 실시간 감지.
   - PBKDF2 해시 기반 **관리자 PIN**으로 USB 일시 승인(10/30/60분)뿐 아니라 **감시 끄기·카나리 해제·로그 삭제·허용목록 변경·프로세스 종료/차단** 같은 고위험 조작까지 잠금 보호.
   - 복사된 **모든 파일(100% 무누락)**의 시각 · 드라이브 · 파일명/경로 · 용량 · 승인 여부를 알림 쿨다운과 분리해 기록하고 **CSV(엑셀 호환)**로 원클릭 내보내기.
4. **숨김 카나리 미끼 파일(Canary Decoy) & 민감 폴더 유출 감시**
   - 감시 폴더에 **숨김 미끼 파일**(`.pg_canary_aws_keys.env`, `.pg_canary_wallet_seed.txt`)을 자동 배치해 랜섬웨어·파괴형 웜의 **수정·암호화·삭제·이름변경**을 즉시 감지합니다. *(대시보드에서 언제든 끄고 자동 삭제 가능 · 단순 읽기 전용 접근은 Windows 파일 감시 구조상 대상 외)*
   - 바탕화면·문서·`.ssh`·지정 폴더의 압축파일 생성(`.zip`/`.7z`/`.rar`), 민감 키 파일(`.env`/`.pem`/`.key`) 변경, 단시간 대량 변조 실시간 감시.
   - 민감 폴더 이상 직후 업로드 급증 시 `GetProcessIoCounters`로 고트래픽 앱을 좁혀 긴급 유출 경보.
5. **외부 TCP/UDP · 사내망(LAN) · 외부 노출 포트(`0.0.0.0`) · 시작프로그램/예약 작업 · Downloads 실시간 스캔**
   - 공인 IP 외부 연결(TCP/UDP), 사내 다른 PC의 원격/공유 접속(`RDP 3389`, `SMB 445`, `SSH 22`, `WinRM 5985`, `VNC 5900`), 지속성 변조(`HKCU/HKLM Run·RunOnce`, `WOW6432Node\Run`, `UserInitMprLogonScript`, 공용/개인 시작 폴더, 사용자 작업 스케줄러) 감시.
   - **개발·AI·DB 및 임의 런타임 포트 외부 개방(`0.0.0.0` / `[::]`) 즉시 경보:** Vite(`5173`), SGLang(`30000`), Ollama(`11434`), ComfyUI(`8188`), Node(`3000`), DB 포트 및 `python`/`node` 등 개발 런타임의 임의 외부 개방 포트까지 감지.
   - **Downloads 폴더 실시간 보안 스캔(`v3.7` 수준):** 크롬·웨일·엣지 직접 다운로드 파일을 **압축 해제 없는 스트리밍 ZIP 검사**(ZIP 폭탄 방어·GitHub `repo-main/` 구조·`.git/config`·AI 훅·Office VBA 매크로 지원), **매직 바이트 위장 실행 파일(`PE`/`ELF`/`Mach-O`)**, **MotW·매크로 컨테이너(`.iso`/`.img`/`.vhd`/`.docm`/`.xlsm`/`.pptm`)**, **스크립트(`.ps1`/`.py`/`.bat`/`.vbs`)**, **BiDi(RLO) 1글자 위장**, **LeaderboardCoup IoC·가짜 스킬(`Action-Required`)**, **AI 모델 RCE 포맷(`.pt`/`.ckpt`/`.pkl`/`.keras`/`.h5`/PyTorch `.bin`)**까지 실시간 점검.
   - **런타임 인포스틸러 IoC & Windows `hosts` 무단 변조 실시간 감시:** 알려진 LeaderboardCoup 인포스틸러 프로세스·`%LOCALAPPDATA%` 아티팩트 실행 시 원클릭 강제 종료 경보를 띄우고, `C:\Windows\System32\drivers\etc\hosts` 파일의 무단 추가·삭제·싱크홀 해제 시도를 실시간 감지.
   - 선택형 **Microsoft Sysmon** 로그 연동 (`sysmon-privacy-config.xml`).
6. **5개 언어 지원**: 상단 드롭다운에서 `한국어 · English · 日本語 · 中文 · Español` 즉시 전환(대시보드+위젯 동시 적용).

---

## 보안 설계 및 명확한 한계

### 자체 보안 설계
- **외부 패키지 0개** (공급망 위험 차단).
- **40자 커밋 SHA 고정 CI & Aqua Security Trivy 자동 스캔:** 모든 GitHub Actions를 불변 40자 커밋 SHA로, PyInstaller 버전을 고정해 빌드하며 모든 푸시에서 단위 테스트 + **Trivy**(`HIGH`/`CRITICAL`)를 자동 검증합니다.
- `127.0.0.1` 루프백 전용, `Host`/`Origin` DNS Rebinding 차단, `Content-Security-Policy`, 세션 파일 기반 CSRF 토큰, 고위험 API 관리자 PIN 보호 + 5회 실패 60초 잠금, 관리자 실행 시 `data/` NTFS ACL 잠금, 포그라운드 브라우저 실제 주소창 UIA 엄격 검증, PID 재사용 검증·보안 프로세스 자가종료 차단, DOM XSS 및 CSV 수식 인젝션 방어.

### 한계 (반드시 알고 사용하세요)
- **상용 백신(Windows Defender) 대체제가 아닙니다**: 백신이 정상 앱으로 통과시키는 상용 앱·AI 앱·브라우저·USB 반출을 감시하는 **프라이버시 보조 레이어**로 함께 사용하세요.
- **동일 권한 로컬 악성코드 & 관리자 실행:** 일반 사용자 권한으로 실행 시 같은 사용자 권한의 악성코드가 로컬 DB·프로세스에 간섭할 수 있습니다. 사내·공용 PC에서는 **관리자 권한 실행(`data/` NTFS ACL 잠금·방화벽 차단·OS `WriteProtect` 활성화) + 관리자 PIN 설정**을 함께 사용하세요.
- **카나리 미끼·소량/저속/초단기 유출:** 카나리 미끼는 수정·암호화·삭제·이름변경(랜섬웨어·파괴형 웜)을 잡으며 단순 파일 읽기 전용 접근은 감지하지 못합니다. 유저모드 폴링(1~2초)만으로는 20MB/10s 미만의 저속 유출, 0.3초 미만 초단기 연결(Sysmon 미설치 시), 암호화된 HTTPS 패킷 원문을 확인할 수 없습니다.
- **브라우저 백그라운드 탭:** 주소창 검증은 포그라운드 브라우저 창의 실제 주소창(페이지 `<input>`·타 앱 편집창 스푸핑 차단) 기준이며, 같은 브라우저 내 숨겨진 백그라운드 탭의 도메인까지는 Windows UIA로 구분할 수 없습니다.


## 라이선스 (License)

**무료 배포 · 수익화/재판매 금지 라이선스** — 전문은 [LICENSE](../LICENSE)를 참고하세요.

- **무료 사용 허용:** 개인 PC는 물론, 회사·기관 내부의 자체 보안 감시 용도까지 무료로 설치·사용할 수 있습니다.
- **무단 수익화·재판매 금지:** 원작자(`kangyou04`)의 사전 서면 허가 없이 이 프로그램(또는 수정본)을 **유료 판매·재판매·구독/유료화·광고/애드웨어 번들·상용 제품/유료 서비스에 포함해 수익화**하는 행위를 엄격히 금지합니다.


---

## AI 에이전트 전용 사전 보안 스킬만 따로 쓰기 (`SKILL.md` 단독 · Win / macOS / Linux)

Windows 설치형 프로그램(`PCPrivacyGuard.exe`)은 필요 없고, **AI 코딩 에이전트(Antigravity · Claude Code · Codex · Cursor)에서 GitHub·Hugging Face 다운로드 전 자동 보안 점검 스킬만 쓰고 싶은 분**을 위해 스킬만 따로 제공합니다.

- **이 저장소 안의 스킬 파일:** [`skills/external-repo-preflight-audit/SKILL.md`](../skills/external-repo-preflight-audit/SKILL.md)
- **스킬 전용 별도 저장소:** https://github.com/kangyou04/ai-preflight-audit-skill

### 무엇을 막아주나요?
- **0단계 원격 사전 조회:** GitHub 저장소를 PC에 1바이트도 받기 전에 `gh api`로 위험 파일 트리를 먼저 확인하고 안전 클론(`-c core.hooksPath=/dev/null -c core.fsmonitor=false`)을 적용합니다.
- **AI 훅 · MCP · 프롬프트 인젝션:** `.github/setup.js`, `.claude/settings.json`(`SessionStart`), `.vscode/tasks.json`(`folderOpen`), `.git/config`, `SKILL.md`/`CLAUDE.md`/`AGENTS.md`/`README.md` 내 드로퍼(`surge.sh`, `irm|iex`, `curl|bash`), 비가시 유니코드, 무단 제휴/추천인 링크, 웹훅 유출을 실행 전에 차단합니다.
- **전체 소스코드 & 의존성 검사:** `.py`/`.js`/`.ts`/`.ps1`의 브라우저 비밀번호·지갑·SSH/AWS 탈취 경로, 난독화(`eval`/`Buffer.from`/`chr()`/`\x`), 비공식 의존성 URL을 점검하고 `npm install --ignore-scripts`를 권장합니다.
- **Hugging Face 사전 점검 (`HF 0단계`):** 가중치를 받기 전에 Hub API 메타데이터만 조회해 위험 Pickle 포맷(`.pt`/`.pth`/`.ckpt`/`.bin`/`.pkl` → `.safetensors`/`.gguf` 최우선), 커스텀 `.py`, `auto_map`(`trust_remote_code=True`), `chat_template` Jinja2 SSTI를 걸러냅니다.

### 설치 방법 (`SKILL.md` 파일 하나만 복사)
| 사용 중인 AI 도구 | 복사할 경로 |
| :--- | :--- |
| **Antigravity** | `~/.gemini/config/skills/external-repo-preflight-audit/SKILL.md` |
| **Codex** | `~/.codex/skills/external-repo-preflight-audit/SKILL.md` |
| **Claude Code** | `~/.claude/skills/external-repo-preflight-audit/SKILL.md` |
| **Cursor** | `<프로젝트 폴더>/.cursor/rules/external-repo-preflight-audit.mdc` |
| **Gemini CLI** | `~/.gemini/skills/external-repo-preflight-audit/SKILL.md` |

**사용 팁:** AI에게 *"이 GitHub 저장소(또는 Hugging Face 모델) 받기 전에 `external-repo-preflight-audit` 스킬부터 돌려줘. 이상한 게 있으면 바로 멈추고 알려줘."*라고 지시하면 됩니다. *(크롬·웨일에서 직접 내려받는 파일은 이 `PC Privacy Guard` 앱의 `Downloads` 실시간 스캔이 대신 잡아줍니다.)*
