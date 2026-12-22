from __future__ import annotations

import argparse
import ctypes
import os
import signal
import sys
import webbrowser
from pathlib import Path

from guard.actions import harden_data_dir_acl
from guard.engine import GuardEngine
from guard.server import GuardHTTPServer
from guard.storage import GuardStorage
from guard.tray import (
    clear_session_token,
    launch_tray_icon_process,
    launch_widget_process,
    open_dashboard_window,
    write_session_token,
)

_ERROR_ALREADY_EXISTS = 183


def _acquire_single_instance_mutex(name: str = "Local\\PCPrivacyGuard_SingleInstance") -> int | None:
    """Windows Named Mutex로 중복 실행을 방지한다. 이미 실행 중이면 None 반환."""
    if os.name != "nt":
        return 1
    kernel32 = ctypes.windll.kernel32
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    handle = kernel32.CreateMutexW(None, False, name)
    if not handle:
        return 1
    if kernel32.GetLastError() == _ERROR_ALREADY_EXISTS:
        kernel32.CloseHandle(ctypes.c_void_p(handle))
        return None
    return int(handle)


def _app_dirs() -> tuple[Path, Path]:
    """(resource_dir, runtime_dir) 반환. PyInstaller frozen 환경과 일반 Python 실행 모두 지원."""
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        res_dir = Path(getattr(sys, "_MEIPASS", exe_dir))
        return res_dir, exe_dir
    src_dir = Path(__file__).resolve().parent
    return src_dir, src_dir


def main() -> int:
    parser = argparse.ArgumentParser(
        description="PC Privacy Guard — Windows 실시간 보안·프라이버시 감시 대시보드"
    )
    parser.add_argument("--host", default="127.0.0.1", help="바인딩 호스트 (기본: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="포트 (기본: 8765)")
    parser.add_argument(
        "--no-browser", action="store_true", help="시작 시 브라우저 자동 열기 비활성화"
    )
    parser.add_argument(
        "--widget", action="store_true", help="시작 시 우측 하단 미니 위젯 함께 실행"
    )
    parser.add_argument(
        "--tray", action="store_true", help="시작 시 작업표시줄 우측 하단 트레이 아이콘 표시"
    )
    parser.add_argument(
        "--only-widget", action="store_true", help="미니 위젯 창만 단독 실행 (EXE 내부 호출용)"
    )
    parser.add_argument(
        "--url", default="", help="--only-widget 실행 시 연결할 서버 URL"
    )
    args = parser.parse_args()

    url = args.url.strip() or f"http://{args.host}:{args.port}"
    if args.only_widget:
        from guard.widget import main as widget_main

        sys.argv = [sys.argv[0], "--url", url]
        return widget_main()

    # EXE로 더블클릭 실행 시 별도 인자가 없으면 자동으로 트레이 + 미니 위젯 + 대시보드 함께 실행
    if getattr(sys, "frozen", False) and not (args.widget or args.tray or args.no_browser):
        args.tray = True
        args.widget = True

    mutex = _acquire_single_instance_mutex()
    if mutex is None:
        print(f"[PC Privacy Guard] 이미 실행 중입니다: {url}/")
        if not args.no_browser:
            open_dashboard_window(f"{url}/")
        return 0

    res_dir, base_dir = _app_dirs()
    data_dir = base_dir / "data"
    harden_data_dir_acl(data_dir)
    db_path = data_dir / "guard_data.db"
    web_dir = res_dir / "web"

    storage = GuardStorage(db_path)
    engine = GuardEngine(storage)
    engine.server_url = url
    engine.scan_once()
    engine.start()

    server = GuardHTTPServer(
        (args.host, args.port),
        storage=storage,
        engine=engine,
        web_dir=web_dir,
    )
    write_session_token(base_dir, server.csrf_token)

    print(f"[PC Privacy Guard] 실행 중: {url}/")
    print("[PC Privacy Guard] 종료하려면 Ctrl+C를 누르세요.")

    tray_proc = None
    if args.tray:
        tray_proc = launch_tray_icon_process(base_dir, url=url)

    if args.widget:
        launch_widget_process(base_dir, url=url)

    if not args.no_browser:
        open_dashboard_window(f"{url}/")

    def _cleanup() -> None:
        engine.stop()
        clear_session_token(base_dir)
        if tray_proc and tray_proc.poll() is None:
            tray_proc.terminate()
        if os.name == "nt" and mutex and mutex != 1:
            try:
                ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(mutex))
            except Exception:
                pass

    def _shutdown(signum: int, frame: object) -> None:
        print("\n[PC Privacy Guard] 종료 중...")
        _cleanup()
        server.shutdown()
        sys.exit(0)

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        _cleanup()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
