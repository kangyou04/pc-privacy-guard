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

### 방법 1: Windows EXE 바로 실행 (Python 설치 불필요 · 추천)
1. [Releases](https://github.com/kangyou04/pc-privacy-guard/releases)에서 **`PCPrivacyGuard-Windows.zip`**을 다운로드해 압축을 풉니다.
2. **`PCPrivacyGuard.exe`**를 더블클릭하면 **작업표시줄 트레이 아이콘 + 우측 하단 미니 위젯 + 대시보드(`http://127.0.0.1:8765/`)**가 바로 실행됩니다.

> **Windows SmartScreen ("Windows의 PC 보호") 경고 안내**  
> 개인 오픈소스 프로젝트라 유료 코드 서명 인증서가 없어, 최초 실행 시 파란색 경고창이 뜰 수 있습니다.  
> **`추가 정보` → `실행`**을 누르시면 정상 실행됩니다.  
> 모든 배포용 EXE는 **GitHub Actions**가 이 저장소의 100% 공개 소스코드(외부 패키지 0개)에서 자동 빌드하며, 함께 제공되는 `SHA256SUMS.txt`로 무결성을 직접 검증할 수 있습니다.

### 방법 2: 소스코드 직접 실행 (Python 3.10+)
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
   - `×` 클릭 시 작업표시줄 트레이로 안전하게 내려가 감시 유지.
3. **USB 이동식 디스크 제어 · 관리자 PIN 승인 · 세부 반출 기록(CSV)**
   - 새 USB 연결 및 파일 복사·쓰기(`ReadDirectoryChangesW`) 실시간 감지.
   - PBKDF2 해시 기반 **관리자 PIN**으로 부서·사유별 일시 승인(10/30/60분) 및 만료 시 자동 재잠금(관리자 권한 시 OS `WriteProtect` 연동).
   - 복사된 모든 파일의 **시각 · USB 드라이브 · 파일명/경로 · 용량 · 승인 여부**를 기록하고 **CSV(엑셀 호환)**로 원클릭 내보내기.
4. **민감 폴더 실시간 감시 & 파일 유출 상관 경보**
   - 바탕화면·문서·지정 폴더의 압축파일 생성(`.zip`/`.7z`/`.rar`), 민감 키 파일(`.env`/`.pem`/`.key`) 변경, 단시간 대량 변조 실시간 감시.
   - 민감 폴더 이상 직후 업로드 급증 시 `GetProcessIoCounters`로 고트래픽 앱을 좁혀 긴급 유출 경보.
5. **외부 TCP/UDP · 사내망(LAN) 다른 PC 접속 · 시작프로그램 변조 감시**
   - 공인 IP 외부 연결(TCP/UDP), 사내 다른 PC의 원격/공유 접속(`RDP 3389`, `SMB 445`, `SSH 22`, `WinRM 5985`, `VNC 5900`), 신뢰 사내 IP 예외 등록, 시작프로그램 변조 감시.
6. **5개 언어 지원**: 상단 드롭다운에서 `한국어 · English · 日本語 · 中文 · Español` 즉시 전환(대시보드+위젯 동시 적용).

---

## 보안 설계 및 명확한 한계

### 자체 보안 설계
- **외부 패키지 0개** (공급망 위험 차단).
- `127.0.0.1` 루프백 전용, `Host`/`Origin` DNS Rebinding 차단, 세션 파일 기반 CSRF 토큰, PIN PBKDF2 해시 + 5회 실패 60초 잠금, PowerShell Base64 전달, DOM XSS 및 CSV 수식 인젝션 방어.

### 한계 (반드시 알고 사용하세요)
- **상용 백신(Windows Defender) 대체제가 아닙니다**: 백신이 정상 앱으로 통과시키는 상용 앱·AI 앱·브라우저·USB 반출을 감시하는 **프라이버시 보조 레이어**로 함께 사용하세요.
- **유저모드(Ring 3) 사후 실시간 탐지(1~2초)**: OS 커널 선제 차단이 아니라 발생 직후 1~2초 내 감지·알림·원클릭 종료/차단 방식입니다.
- **무수정·소량·초단기 유출 및 HTTPS 원문**: 파일을 수정·압축하지 않고 읽기만 해서 소량(수백 KB)을 0.3초 만에 HTTPS로 전송하는 고도화 스틸러나 암호화 패킷 내부 원문은 확인할 수 없습니다.
- **관리자 권한**: `Windows 방화벽 차단`과 OS 레벨 USB `WriteProtect` 잠금은 관리자 권한 실행 시 적용됩니다. (일반 권한에서도 즉시 강제 종료·실시간 경보·세부 감사 기록은 모두 정상 동작)
