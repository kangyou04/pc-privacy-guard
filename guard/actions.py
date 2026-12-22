from __future__ import annotations

import base64
import csv
import ctypes
import io
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any


PROTECTED_PROCESS_NAMES = {
    "system",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
    "explorer.exe",
    "svchost.exe",
    "dwm.exe",
    "conhost.exe",
    "audiodg.exe",
    "searchhost.exe",
    "taskmgr.exe",
    "msmpeng.exe",
    "mpdefendercoreservice.exe",
    "securityhealthservice.exe",
    "securityhealthsystray.exe",
    "nissrv.exe",
    "pcprivacyguard.exe",
    "python.exe",
    "pythonw.exe",
    "filewatcher",
}


def _current_protected_names() -> set[str]:
    names = set(PROTECTED_PROCESS_NAMES)
    try:
        exe_name = Path(sys.executable).name.lower()
        if exe_name:
            names.add(exe_name)
    except Exception:
        pass
    return names


def is_admin_process() -> bool:
    """현재 프로세스가 Windows 관리자 권한으로 실행 중인지 확인한다."""
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def harden_data_dir_acl(data_dir: Path) -> bool:
    """관리자 권한 실행 시 data/ 폴더(DB·세션토큰)를 관리자/SYSTEM 전용 ACL로 잠근다."""
    if not is_admin_process():
        return False
    try:
        data_dir.mkdir(parents=True, exist_ok=True)
        proc = subprocess.run(
            [
                "icacls",
                str(data_dir),
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-32-544:(OI)(CI)F",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
            ],
            capture_output=True,
            text=True,
            encoding="cp949",
            errors="replace",
            timeout=6,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return proc.returncode == 0
    except Exception:
        return False


class AlertNotifier:
    """외부 패키지 없이 Windows 네이티브 토스트 알림을 보낸다 (쿨다운 포함)."""

    def __init__(self, cooldown_sec: float = 20.0) -> None:
        self.cooldown_sec = cooldown_sec
        self._last_sent: dict[str, float] = {}

    def notify(self, key: str, title: str, message: str) -> bool:
        now = time.time()
        last = self._last_sent.get(key, 0.0)
        if now - last < self.cooldown_sec:
            return False
        self._last_sent[key] = now

        title_b64 = base64.b64encode(title[:120].encode("utf-8")).decode("ascii")
        msg_b64 = base64.b64encode(message[:240].encode("utf-8")).decode("ascii")
        ps_script = f"""
$ErrorActionPreference = 'SilentlyContinue'
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] > $null
$t = [System.Security.SecurityElement]::Escape([System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{title_b64}')))
$m = [System.Security.SecurityElement]::Escape([System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{msg_b64}')))
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml("<toast><visual><binding template='ToastGeneric'><text>$t</text><text>$m</text></binding></visual></toast>")
$toast = New-Object Windows.UI.Notifications.ToastNotification $xml
$notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier("Windows PowerShell")
$notifier.Show($toast)
"""
        try:
            subprocess.Popen(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    ps_script,
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            return True
        except Exception:
            return False


def block_app_outbound_firewall(process_path: str, process_name: str) -> dict[str, Any]:
    """Windows 방화벽에 해당 실행 파일의 아웃바운드 차단 규칙을 추가한다 (관리자 권한 필요)."""
    clean_path = (process_path or "").strip()
    if not clean_path or clean_path.startswith("UWP:") or not os.path.isfile(clean_path):
        return {
            "ok": False,
            "message": "실행 파일의 전체 경로를 확인할 수 없어 방화벽 규칙을 생성할 수 없습니다.",
        }

    safe_rule_suffix = re.sub(r"[^a-zA-Z0-9._-]", "_", process_name or "app")
    rule_name = f"PCPrivacyGuard_Block_{safe_rule_suffix}"
    cmd = [
        "netsh",
        "advfirewall",
        "firewall",
        "add",
        "rule",
        f"name={rule_name}",
        "dir=out",
        "action=block",
        f"program={clean_path}",
        "enable=yes",
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="cp949",
            errors="replace",
            timeout=6,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        if proc.returncode == 0:
            return {
                "ok": True,
                "rule_name": rule_name,
                "message": f"방화벽 아웃바운드 차단 규칙 추가 완료: {rule_name}",
            }
        return {
            "ok": False,
            "message": f"방화벽 규칙 추가 실패 (관리자 권한으로 실행해야 합니다): {out}",
        }
    except Exception as exc:
        return {"ok": False, "message": f"방화벽 명령 실행 오류: {exc}"}


def _get_process_name_by_pid(pid: int) -> str:
    """OS에서 실제 PID에 해당하는 프로세스 이미지명을 조회한다."""
    try:
        proc = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            encoding="cp949",
            errors="replace",
            timeout=5,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if proc.returncode != 0:
            return ""
        line = (proc.stdout or "").strip().splitlines()
        if not line:
            return ""
        row = next(csv.reader(io.StringIO(line[0])), [])
        if len(row) >= 2 and row[1].strip() == str(pid):
            return row[0].strip().lower()
    except Exception:
        return ""
    return ""


def terminate_process_by_pid(pid: int, process_name: str = "") -> dict[str, Any]:
    """지정된 PID 프로세스를 강제 종료한다 (시스템·보안 프로세스, 자기 자신, PID 재사용 보호)."""
    if not isinstance(pid, int) or pid <= 4 or pid == os.getpid():
        return {"ok": False, "message": "종료할 수 없는 시스템 또는 감시 앱 PID입니다."}
    protected = _current_protected_names()
    declared_name = (process_name or "").strip().lower()
    if declared_name in protected:
        return {"ok": False, "message": f"보호 대상 프로세스({process_name})는 종료할 수 없습니다."}
    actual_name = _get_process_name_by_pid(pid)
    if actual_name in protected:
        return {"ok": False, "message": f"보호 대상 프로세스({actual_name})는 종료할 수 없습니다."}
    if declared_name and actual_name and actual_name != declared_name:
        return {
            "ok": False,
            "message": f"PID {pid}의 현재 프로세스({actual_name})가 요청 대상({declared_name})과 달라 종료를 중단했습니다.",
        }
    try:
        proc = subprocess.run(
            ["taskkill", "/PID", str(pid), "/F"],
            capture_output=True,
            text=True,
            encoding="cp949",
            errors="replace",
            timeout=5,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        if proc.returncode == 0:
            return {"ok": True, "message": f"PID {pid} 프로세스를 종료했습니다."}
        return {"ok": False, "message": f"프로세스 종료 실패: {out}"}
    except Exception as exc:
        return {"ok": False, "message": f"프로세스 종료 오류: {exc}"}


def terminate_process_by_name(process_name: str) -> dict[str, Any]:
    """실행 파일명(예: badapp.exe) 기준으로 해당 프로세스를 즉시 강제 종료한다."""
    clean = (process_name or "").strip().lower()
    if not clean or not re.fullmatch(r"[a-z0-9._ -]+\.exe", clean):
        return {"ok": False, "message": f"강제 종료할 수 없는 대상 이름입니다: {process_name}"}
    if clean in _current_protected_names():
        return {"ok": False, "message": f"보호 대상 프로세스({clean})는 강제 종료할 수 없습니다."}
    try:
        proc = subprocess.run(
            ["taskkill", "/IM", clean, "/F"],
            capture_output=True,
            text=True,
            encoding="cp949",
            errors="replace",
            timeout=5,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        if proc.returncode == 0:
            return {"ok": True, "message": f"{clean} 프로세스를 즉시 강제 종료했습니다."}
        return {"ok": False, "message": f"{clean} 강제 종료 실패: {out}"}
    except Exception as exc:
        return {"ok": False, "message": f"프로세스 종료 오류: {exc}"}


USB_POLICY_REG_PATH = r"SYSTEM\CurrentControlSet\Control\StorageDevicePolicies"


def get_usb_write_protect_status() -> dict[str, Any]:
    """Windows OS 레벨 USB 쓰기 금지(WriteProtect) 레지스트리 상태를 읽는다."""
    try:
        import winreg
    except ImportError:
        return {"supported": False, "write_protected": False}
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, USB_POLICY_REG_PATH) as k:
            val, _ = winreg.QueryValueEx(k, "WriteProtect")
            return {"supported": True, "write_protected": int(val) == 1}
    except OSError:
        return {"supported": True, "write_protected": False}


def set_usb_write_protect(block: bool) -> dict[str, Any]:
    """Windows StorageDevicePolicies\\WriteProtect를 설정해 USB 쓰기를 차단(1) 또는 허용(0)한다."""
    try:
        import winreg
    except ImportError:
        return {"ok": False, "os_enforced": False, "message": "Windows 환경에서만 지원됩니다."}
    try:
        with winreg.CreateKeyEx(
            winreg.HKEY_LOCAL_MACHINE,
            USB_POLICY_REG_PATH,
            0,
            winreg.KEY_SET_VALUE,
        ) as k:
            winreg.SetValueEx(k, "WriteProtect", 0, winreg.REG_DWORD, 1 if block else 0)
        return {
            "ok": True,
            "os_enforced": True,
            "write_protected": block,
            "message": (
                "OS 레벨 USB 쓰기 잠금(WriteProtect=1)을 적용했습니다."
                if block
                else "OS 레벨 USB 쓰기 잠금을 해제(WriteProtect=0)했습니다. (이미 꽂힌 USB는 재연결 시 반영)"
            ),
        }
    except PermissionError:
        return {
            "ok": True,
            "os_enforced": False,
            "write_protected": False,
            "message": "일반 권한 실행 중이라 소프트웨어 승인·경보 모드로 동작합니다. (OS 강제 잠금은 관리자 권한 필요)",
        }
    except OSError as exc:
        return {"ok": False, "os_enforced": False, "message": f"USB 정책 설정 오류: {exc}"}
