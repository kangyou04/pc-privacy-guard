from __future__ import annotations

import base64
import os
import shutil
import subprocess
import sys
import webbrowser
from pathlib import Path
from typing import Any

try:
    import winreg
except ImportError:  # pragma: no cover
    winreg = None  # type: ignore[assignment]


AUTOSTART_REG_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
AUTOSTART_VALUE_NAME = "PCPrivacyGuard"


def session_token_path(base_dir: Path) -> Path:
    return base_dir / "data" / ".session_token"


def write_session_token(base_dir: Path, token: str) -> Path:
    """세션 CSRF 토큰을 커맨드라인이 아닌 로컬 파일에 안전하게 기록한다."""
    path = session_token_path(base_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(token, encoding="utf-8")
    return path


def read_session_token(base_dir: Path) -> str:
    path = session_token_path(base_dir)
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def clear_session_token(base_dir: Path) -> None:
    try:
        session_token_path(base_dir).unlink(missing_ok=True)
    except OSError:
        pass


def _pythonw_executable() -> str:
    pw = shutil.which("pythonw")
    if pw:
        return pw
    exe = Path(sys.executable)
    cand = exe.with_name("pythonw.exe")
    return str(cand) if cand.is_file() else str(exe)


def _is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def _runtime_base_dir(fallback: Path) -> Path:
    if _is_frozen():
        return Path(sys.executable).resolve().parent
    return fallback


def build_autostart_command(app_py: Path, *, with_widget: bool = True) -> str:
    flags = "--no-browser --tray"
    if with_widget:
        flags += " --widget"
    if _is_frozen():
        return f'"{Path(sys.executable).resolve()}" {flags}'
    pyw = _pythonw_executable()
    return f'"{pyw}" "{app_py}" {flags}'


def get_autostart_status() -> dict[str, Any]:
    if winreg is None:
        return {"enabled": False, "command": ""}
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, AUTOSTART_REG_PATH) as k:
            val, _ = winreg.QueryValueEx(k, AUTOSTART_VALUE_NAME)
            return {"enabled": True, "command": str(val)}
    except OSError:
        return {"enabled": False, "command": ""}


def set_autostart(enabled: bool, app_py: Path, *, with_widget: bool = True) -> dict[str, Any]:
    if winreg is None:
        return {"ok": False, "enabled": False, "message": "Windows 환경에서만 지원됩니다."}
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, AUTOSTART_REG_PATH, 0, winreg.KEY_SET_VALUE
        ) as k:
            if enabled:
                cmd = build_autostart_command(app_py, with_widget=with_widget)
                winreg.SetValueEx(k, AUTOSTART_VALUE_NAME, 0, winreg.REG_SZ, cmd)
                return {
                    "ok": True,
                    "enabled": True,
                    "command": cmd,
                    "message": "Windows 시작프로그램에 등록했습니다 (부팅 시 우측 하단 트레이·위젯 자동 실행).",
                }
            else:
                try:
                    winreg.DeleteValue(k, AUTOSTART_VALUE_NAME)
                except FileNotFoundError:
                    pass
                return {
                    "ok": True,
                    "enabled": False,
                    "command": "",
                    "message": "Windows 시작프로그램 등록을 해제했습니다.",
                }
    except OSError as exc:
        return {"ok": False, "enabled": False, "message": f"시작프로그램 설정 실패: {exc}"}


def find_app_browser() -> str | None:
    """Windows 기본 내장 Edge 또는 Chrome 실행 파일 경로를 찾는다."""
    candidates: list[Path] = []
    pf86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    pf = os.environ.get("ProgramFiles", r"C:\Program Files")
    local_app = os.environ.get("LOCALAPPDATA", "")

    candidates.extend(
        [
            Path(pf86) / "Microsoft" / "Edge" / "Application" / "msedge.exe",
            Path(pf) / "Microsoft" / "Edge" / "Application" / "msedge.exe",
            Path(pf) / "Google" / "Chrome" / "Application" / "chrome.exe",
            Path(pf86) / "Google" / "Chrome" / "Application" / "chrome.exe",
        ]
    )
    if local_app:
        candidates.append(Path(local_app) / "Google" / "Chrome" / "Application" / "chrome.exe")

    for p in candidates:
        if p.is_file():
            return str(p)

    for exe_name in ("msedge", "chrome"):
        found = shutil.which(exe_name)
        if found:
            return found
    return None


def open_dashboard_window(
    url: str = "http://127.0.0.1:8765/",
    *,
    width: int = 1260,
    height: int = 840,
) -> bool:
    """대시보드를 주소창·탭 없는 독립 프로그램 창(--app 모드)으로 연다."""
    target = url.rstrip("/") + "/"
    browser = find_app_browser()
    if browser:
        try:
            subprocess.Popen(
                [
                    browser,
                    f"--app={target}",
                    f"--window-size={width},{height}",
                    "--new-window",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return True
        except Exception:
            pass
    try:
        webbrowser.open(target)
        return True
    except Exception:
        return False


def launch_widget_process(base_dir: Path, url: str = "http://127.0.0.1:8765") -> dict[str, Any]:
    """미니 위젯을 별도 프로세스로 실행한다 (frozen EXE와 소스 실행 모두 지원)."""
    run_dir = _runtime_base_dir(base_dir)
    if _is_frozen():
        cmd = [str(Path(sys.executable).resolve()), "--only-widget", "--url", url]
    else:
        pyw = _pythonw_executable()
        widget_py = base_dir / "guard" / "widget.py"
        if not widget_py.is_file():
            return {"ok": False, "message": "widget.py 파일을 찾을 수 없습니다."}
        cmd = [pyw, str(widget_py), "--url", url]
    try:
        subprocess.Popen(
            cmd,
            cwd=str(run_dir),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return {"ok": True, "message": "우측 하단에 미니 위젯을 띄웠습니다."}
    except Exception as exc:
        return {"ok": False, "message": f"위젯 실행 실패: {exc}"}


def launch_tray_icon_process(
    base_dir: Path,
    url: str = "http://127.0.0.1:8765",
    *,
    show_balloon: bool = False,
) -> subprocess.Popen[Any] | None:
    """Windows 우측 하단 작업표시줄 시스템 트레이 아이콘(.NET NotifyIcon)을 단일 인스턴스로 실행한다."""
    run_dir = _runtime_base_dir(base_dir)
    if _is_frozen():
        widget_exe = str(Path(sys.executable).resolve())
        widget_args = f"--only-widget --url {url}"
    else:
        widget_exe = _pythonw_executable()
        widget_py = str(run_dir / "guard" / "widget.py")
        widget_args = f'"{widget_py}" --url {url}'

    app_browser = find_app_browser() or ""

    def _b64(val: str) -> str:
        return base64.b64encode(val.encode("utf-8")).decode("ascii")

    env = os.environ.copy()
    env["PG_TRAY_URL_B64"] = _b64(url)
    env["PG_TRAY_WEXE_B64"] = _b64(widget_exe)
    env["PG_TRAY_WARGS_B64"] = _b64(widget_args)
    env["PG_TRAY_BROWSER_B64"] = _b64(app_browser)
    env["PG_TRAY_BALLOON"] = "1" if show_balloon else "0"

    ps_script = r"""
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$createdNew = $false
$mutex = New-Object System.Threading.Mutex($true, 'Local\PCPrivacyGuard_TrayIcon', [ref]$createdNew)
if (-not $createdNew) { exit 0 }

function Dec([string]$name) {
    $raw = [Environment]::GetEnvironmentVariable($name)
    if (-not $raw) { return '' }
    return [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($raw))
}
$url = Dec 'PG_TRAY_URL_B64'
$widgetExe = Dec 'PG_TRAY_WEXE_B64'
$widgetArgs = Dec 'PG_TRAY_WARGS_B64'
$appBrowser = Dec 'PG_TRAY_BROWSER_B64'
$showBalloon = ([Environment]::GetEnvironmentVariable('PG_TRAY_BALLOON') -eq '1')

$bmp = New-Object System.Drawing.Bitmap 32, 32
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.SmoothingMode = 'AntiAlias'
$g.Clear([System.Drawing.Color]::Transparent)
$brushBg = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(255, 17, 23, 32))
$brushOk = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(255, 34, 197, 94))
$pen = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(255, 56, 189, 248), 2.5)
$g.FillEllipse($brushBg, 2, 2, 28, 28)
$g.DrawEllipse($pen, 2, 2, 28, 28)
$g.FillEllipse($brushOk, 10, 10, 12, 12)
$g.Dispose()
$icon = [System.Drawing.Icon]::FromHandle($bmp.GetHicon())

$notify = New-Object System.Windows.Forms.NotifyIcon
$notify.Icon = $icon
$notify.Text = 'PC Privacy Guard'
$notify.Visible = $true
if ($showBalloon) {
    $notify.ShowBalloonTip(3000, 'PC Privacy Guard', '실시간 보안 감시가 작업표시줄 트레이에서 계속 실행 중입니다. 클릭하면 위젯이 다시 열립니다.', [System.Windows.Forms.ToolTipIcon]::Info)
}

$openDash = {
    if ($appBrowser) {
        Start-Process -FilePath $appBrowser -ArgumentList ("--app=" + $url.TrimEnd('/') + "/ --window-size=1260,840 --new-window")
    } else {
        Start-Process ($url.TrimEnd('/') + '/')
    }
}
$openWidget = {
    Start-Process -FilePath $widgetExe -ArgumentList $widgetArgs -WindowStyle Hidden
}

$menu = New-Object System.Windows.Forms.ContextMenuStrip
$itemDash = $menu.Items.Add('Open Dashboard')
$itemDash.Add_Click($openDash)

$itemWidget = $menu.Items.Add('Open Mini Widget')
$itemWidget.Add_Click($openWidget)

$menu.Items.Add('-') | Out-Null
$itemExit = $menu.Items.Add('Close Tray Icon')
$itemExit.Add_Click({
    $notify.Visible = $false
    $notify.Dispose()
    [System.Windows.Forms.Application]::Exit()
})

$notify.ContextMenuStrip = $menu
$notify.Add_MouseClick({
    param($sender, $e)
    if ($e.Button -eq [System.Windows.Forms.MouseButtons]::Left) {
        & $openWidget
    }
})

[System.Windows.Forms.Application]::Run()
"""
    try:
        return subprocess.Popen(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                ps_script,
            ],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except Exception:
        return None
