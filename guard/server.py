from __future__ import annotations

import csv
import io
import json
import secrets
import threading
import time
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .actions import (
    block_app_outbound_firewall,
    set_usb_write_protect,
    terminate_process_by_name,
    terminate_process_by_pid,
)
from .engine import GuardEngine
from .monitors import list_candidate_apps
from .storage import GuardStorage
from .tray import (
    get_autostart_status,
    launch_tray_icon_process,
    launch_widget_process,
    set_autostart,
)


class GuardHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        *,
        storage: GuardStorage,
        engine: GuardEngine,
        web_dir: Path,
    ) -> None:
        self.storage = storage
        self.engine = engine
        self.web_dir = web_dir
        self.csrf_token = secrets.token_urlsafe(24)
        self.pin_fail_count = 0
        self.pin_locked_until = 0.0
        self.admin_unlocked_until = 0.0
        self.pin_lock = threading.Lock()
        super().__init__(server_address, GuardRequestHandler)


class GuardRequestHandler(BaseHTTPRequestHandler):
    server: GuardHTTPServer  # type: ignore[assignment]
    timeout = 10.0

    def log_message(self, format: str, *args: Any) -> None:
        # 콘솔 로그 노이즈 억제
        return

    def _send_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
        )

    def _is_valid_host(self) -> bool:
        """DNS Rebinding 방어: 로컬 루프백 Host 헤더만 허용한다."""
        host = (self.headers.get("Host") or "").strip().lower()
        if not host:
            return False
        port = self.server.server_address[1]
        allowed = {
            f"127.0.0.1:{port}",
            f"localhost:{port}",
            "127.0.0.1",
            "localhost",
        }
        return host in allowed

    def _verify_mutation_auth(self) -> bool:
        """CSRF 방어: Host + Origin(있을 경우) + 세션 X-Guard-Token 검증."""
        if not self._is_valid_host():
            self._send_json({"ok": False, "error": "Invalid Host"}, HTTPStatus.FORBIDDEN)
            return False
        origin = (self.headers.get("Origin") or "").strip().lower()
        port = self.server.server_address[1]
        if origin and origin not in (f"http://127.0.0.1:{port}", f"http://localhost:{port}"):
            self._send_json({"ok": False, "error": "Cross-origin blocked"}, HTTPStatus.FORBIDDEN)
            return False
        token = (self.headers.get("X-Guard-Token") or "").strip()
        if not secrets.compare_digest(token, self.server.csrf_token):
            self._send_json({"ok": False, "error": "Missing or invalid CSRF token"}, HTTPStatus.FORBIDDEN)
            return False
        return True

    def _verify_admin_pin_if_set(self, data: dict[str, Any] | None = None) -> bool:
        """관리자 PIN이 설정된 경우 고위험 변경 API(감시 끄기·로그 삭제·허용목록·강제종료)에 PIN 인증을 강제한다."""
        if not self.server.storage.has_usb_admin_pin():
            return True
        now = time.time()
        with self.server.pin_lock:
            if now < self.server.admin_unlocked_until:
                return True
            if now < self.server.pin_locked_until:
                wait = int(self.server.pin_locked_until - now) + 1
                self._send_json(
                    {"ok": False, "requires_pin": True, "error": f"PIN 오류가 누적되어 {wait}초간 잠겼습니다."},
                    HTTPStatus.TOO_MANY_REQUESTS,
                )
                return False
            supplied = (self.headers.get("X-Admin-Pin") or "").strip()
            if not supplied and isinstance(data, dict):
                supplied = str(data.get("admin_pin", "")).strip()
            if not supplied:
                self._send_json(
                    {"ok": False, "requires_pin": True, "error": "관리자 PIN 인증이 필요합니다."},
                    HTTPStatus.FORBIDDEN,
                )
                return False
            if not self.server.storage.verify_usb_admin_pin(supplied):
                self.server.pin_fail_count += 1
                if self.server.pin_fail_count >= 5:
                    self.server.pin_locked_until = now + 60.0
                    self.server.pin_fail_count = 0
                self._send_json(
                    {"ok": False, "requires_pin": True, "error": "관리자 PIN이 일치하지 않습니다."},
                    HTTPStatus.FORBIDDEN,
                )
                return False
            self.server.pin_fail_count = 0
            self.server.admin_unlocked_until = now + 300.0
            return True

    def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self._send_security_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict[str, Any]:
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except (TypeError, ValueError):
            return {}
        if length <= 0 or length > 1_000_000:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def do_GET(self) -> None:
        if not self._is_valid_host():
            self._send_json({"ok": False, "error": "Invalid Host"}, HTTPStatus.FORBIDDEN)
            return
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/favicon.ico":
            ico_file = self.server.web_dir.parent / "assets" / "pc_privacy_guard.ico"
            if ico_file.is_file():
                data = ico_file.read_bytes()
                self.send_response(HTTPStatus.OK)
                self._send_security_headers()
                self.send_header("Content-Type", "image/x-icon")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "public, max-age=86400")
                self.end_headers()
                self.wfile.write(data)
                return
            self.send_error(HTTPStatus.NOT_FOUND, "favicon not found")
            return

        if path == "/" or path == "/index.html":
            index_file = self.server.web_dir / "index.html"
            if not index_file.is_file():
                self.send_error(HTTPStatus.NOT_FOUND, "index.html not found")
                return
            html_text = index_file.read_text(encoding="utf-8").replace(
                "__GUARD_CSRF_TOKEN__", self.server.csrf_token
            )
            data = html_text.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self._send_security_headers()
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)
            return

        if path == "/api/status":
            self._send_json(self.server.engine.get_snapshot())
            return

        if path == "/api/events":
            cat = (qs.get("category") or ["all"])[0]
            inc_sup = (qs.get("include_suppressed") or ["1"])[0] != "0"
            try:
                limit = int((qs.get("limit") or ["120"])[0])
            except ValueError:
                limit = 120
            events = self.server.storage.list_events(
                limit=limit, category=cat, include_suppressed=inc_sup
            )
            self._send_json({"events": events})
            return

        if path == "/api/allowlist":
            self._send_json(
                {
                    "apps": self.server.storage.list_allowed_apps(),
                    "webs": self.server.storage.list_allowed_webs(),
                    "lan_ips": self.server.storage.list_allowed_lan_ips(),
                }
            )
            return

        if path == "/api/running-apps":
            self._send_json({"apps": list_candidate_apps()})
            return

        if path == "/api/security":
            base_dir = self.server.engine.base_dir
            self._send_json(
                {
                    "folders": self.server.storage.list_watched_folders(),
                    "startup_items": self.server.engine.startup_monitor.list_current_items(),
                    "sysmon": self.server.engine.sysmon_monitor.get_status(),
                    "sysmon_config_path": str(base_dir / "sysmon-privacy-config.xml"),
                    "canary": self.server.engine.get_canary_status(),
                }
            )
            return

        if path == "/api/desktop":
            self._send_json({"autostart": get_autostart_status()})
            return

        if path == "/api/usb/transfers":
            try:
                limit = int((qs.get("limit") or ["150"])[0])
            except ValueError:
                limit = 150
            self._send_json({"transfers": self.server.storage.list_usb_transfers(limit=limit)})
            return

        if path == "/api/usb/transfers.csv":
            rows = self.server.storage.list_usb_transfers(limit=500)
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(
                ["Timestamp", "Drive", "VolumeLabel", "FileName", "FilePath", "SizeBytes", "Approved", "ApprovalReason"]
            )
            for r in rows:
                def _safe_csv(v: Any) -> str:
                    s = str(v or "")
                    return ("'" + s) if s and s[0] in ("=", "+", "-", "@", "\t", "\r") else s

                ts_str = datetime.fromtimestamp(float(r["ts"])).strftime("%Y-%m-%d %H:%M:%S")
                writer.writerow(
                    [
                        ts_str,
                        _safe_csv(r["drive"]),
                        _safe_csv(r["drive_label"]),
                        _safe_csv(r["file_name"]),
                        _safe_csv(r["file_path"]),
                        int(r["size_bytes"] or 0),
                        "APPROVED" if int(r["approved"] or 0) == 1 else "UNAPPROVED",
                        _safe_csv(r["approval_reason"]),
                    ]
                )
            data = ("\ufeff" + buf.getvalue()).encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self._send_security_headers()
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="usb_transfer_audit.csv"')
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)
            return

        self.send_error(HTTPStatus.NOT_FOUND, "Not Found")

    def do_POST(self) -> None:
        if not self._verify_mutation_auth():
            return
        parsed = urlparse(self.path)
        path = parsed.path
        data = self._read_json()

        if path == "/api/admin/unlock":
            pin = str(data.get("pin", "")).strip()
            with self.server.pin_lock:
                now = time.time()
                if now < self.server.pin_locked_until:
                    wait = int(self.server.pin_locked_until - now) + 1
                    self._send_json(
                        {"ok": False, "requires_pin": True, "error": f"PIN 오류가 누적되어 {wait}초간 잠겼습니다."},
                        HTTPStatus.TOO_MANY_REQUESTS,
                    )
                    return
                if not self.server.storage.has_usb_admin_pin():
                    self._send_json({"ok": True, "unlocked_sec": 300})
                    return
                if not self.server.storage.verify_usb_admin_pin(pin):
                    self.server.pin_fail_count += 1
                    if self.server.pin_fail_count >= 5:
                        self.server.pin_locked_until = now + 60.0
                        self.server.pin_fail_count = 0
                    self._send_json(
                        {"ok": False, "requires_pin": True, "error": "관리자 PIN이 일치하지 않습니다."},
                        HTTPStatus.FORBIDDEN,
                    )
                    return
                self.server.pin_fail_count = 0
                self.server.admin_unlocked_until = now + 300.0
            self._send_json({"ok": True, "unlocked_sec": 300, "message": "관리자 잠금을 5분간 해제했습니다."})
            return

        if path == "/api/allowlist/apps":
            if not self._verify_admin_pin_if_set(data):
                return
            try:
                row = self.server.storage.upsert_allowed_app(
                    name=str(data.get("name", "")),
                    display_name=str(data.get("display_name", "")),
                    allow_mic=bool(data.get("allow_mic", True)),
                    allow_camera=bool(data.get("allow_camera", False)),
                    allow_network=bool(data.get("allow_network", True)),
                    note=str(data.get("note", "")),
                )
                self._send_json({"ok": True, "item": row})
            except ValueError as exc:
                self._send_json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)
            return

        if path == "/api/allowlist/webs":
            if not self._verify_admin_pin_if_set(data):
                return
            try:
                row = self.server.storage.upsert_allowed_web(
                    domain=str(data.get("domain", "")),
                    allow_mic=bool(data.get("allow_mic", True)),
                    allow_camera=bool(data.get("allow_camera", False)),
                    allow_network=bool(data.get("allow_network", True)),
                    note=str(data.get("note", "")),
                )
                self._send_json({"ok": True, "item": row})
            except ValueError as exc:
                self._send_json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)
            return

        if path == "/api/allowlist/lan-ips":
            if not self._verify_admin_pin_if_set(data):
                return
            try:
                row = self.server.storage.upsert_allowed_lan_ip(
                    ip=str(data.get("ip", "")),
                    label=str(data.get("label", "")),
                    note=str(data.get("note", "")),
                )
                self._send_json({"ok": True, "item": row})
            except ValueError as exc:
                self._send_json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)
            return

        if path == "/api/usb/set-pin":
            new_pin = str(data.get("new_pin", ""))
            old_pin = str(data.get("old_pin", ""))
            with self.server.pin_lock:
                now = time.time()
                if now < self.server.pin_locked_until:
                    wait = int(self.server.pin_locked_until - now) + 1
                    self._send_json({"ok": False, "error": f"PIN 오류가 누적되어 {wait}초간 잠겼습니다."}, HTTPStatus.TOO_MANY_REQUESTS)
                    return
                if self.server.storage.has_usb_admin_pin() and not self.server.storage.verify_usb_admin_pin(old_pin):
                    self.server.pin_fail_count += 1
                    if self.server.pin_fail_count >= 5:
                        self.server.pin_locked_until = now + 60.0
                        self.server.pin_fail_count = 0
                    self._send_json({"ok": False, "error": "기존 관리자 PIN이 일치하지 않습니다."}, HTTPStatus.FORBIDDEN)
                    return
                self.server.pin_fail_count = 0
                try:
                    self.server.storage.set_usb_admin_pin(new_pin)
                    self._send_json({"ok": True, "message": "관리자 승인 PIN을 저장했습니다."})
                except ValueError as exc:
                    self._send_json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)
            return

        if path == "/api/usb/approve":
            pin = str(data.get("pin", ""))
            with self.server.pin_lock:
                now = time.time()
                if now < self.server.pin_locked_until:
                    wait = int(self.server.pin_locked_until - now) + 1
                    self._send_json({"ok": False, "error": f"PIN 오류가 누적되어 {wait}초간 잠겼습니다."}, HTTPStatus.TOO_MANY_REQUESTS)
                    return
                if not self.server.storage.has_usb_admin_pin():
                    self._send_json({"ok": False, "error": "먼저 관리자 PIN을 설정해 주세요."}, HTTPStatus.BAD_REQUEST)
                    return
                if not self.server.storage.verify_usb_admin_pin(pin):
                    self.server.pin_fail_count += 1
                    if self.server.pin_fail_count >= 5:
                        self.server.pin_locked_until = now + 60.0
                        self.server.pin_fail_count = 0
                    self._send_json({"ok": False, "error": "관리자 PIN이 일치하지 않습니다."}, HTTPStatus.FORBIDDEN)
                    return
                self.server.pin_fail_count = 0
            try:
                minutes = max(1, min(240, int(data.get("minutes", 10))))
            except (TypeError, ValueError):
                minutes = 10
            dept = str(data.get("department", "")).strip() or "부서 미입력"
            reason = str(data.get("reason", "")).strip() or "업무 파일 반출"
            full_reason = f"{dept} · {reason}"
            until = time.time() + minutes * 60
            self.server.storage.update_settings(
                {"usb_approved_until": str(until), "usb_approved_reason": full_reason},
                allow_internal=True,
            )
            wp = set_usb_write_protect(False)
            self.server.storage.add_event(
                category="action",
                severity="info",
                process_name="USBApproval",
                detail=f"관리자 승인 완료 ({minutes}분간 USB 쓰기 허용 · {full_reason}) — {wp['message']}",
            )
            self._send_json(
                {
                    "ok": True,
                    "os_enforced": wp.get("os_enforced", False),
                    "message": f"{minutes}분간 USB 쓰기를 승인했습니다. ({full_reason})",
                }
            )
            return

        if path == "/api/usb/lock":
            self.server.storage.update_settings(
                {"usb_approved_until": "0", "usb_approved_reason": ""},
                allow_internal=True,
            )
            wp = set_usb_write_protect(True)
            self.server.storage.add_event(
                category="action",
                severity="info",
                process_name="USBApproval",
                detail=f"USB 쓰기 즉시 재잠금 — {wp['message']}",
            )
            self._send_json({"ok": True, "os_enforced": wp.get("os_enforced", False), "message": wp["message"]})
            return

        if path == "/api/usb/transfers/clear":
            if not self._verify_admin_pin_if_set(data):
                return
            self.server.storage.clear_usb_transfers()
            self._send_json({"ok": True})
            return

        if path == "/api/folders":
            try:
                row = self.server.storage.add_watched_folder(
                    path=str(data.get("path", "")),
                    label=str(data.get("label", "")),
                )
                self.server.engine.sync_canary_decoys()
                self._send_json({"ok": True, "item": row})
            except ValueError as exc:
                self._send_json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)
            return

        if path == "/api/desktop/widget":
            base_dir = self.server.engine.base_dir
            port = self.server.server_address[1]
            res = launch_widget_process(base_dir, url=f"http://127.0.0.1:{port}")
            self._send_json(res, HTTPStatus.OK if res["ok"] else HTTPStatus.BAD_REQUEST)
            return

        if path == "/api/desktop/tray":
            base_dir = self.server.engine.base_dir
            port = self.server.server_address[1]
            show_balloon = bool(data.get("balloon", False))
            proc = launch_tray_icon_process(
                base_dir, url=f"http://127.0.0.1:{port}", show_balloon=show_balloon
            )
            ok = proc is not None
            self._send_json(
                {
                    "ok": ok,
                    "message": "작업표시줄 우측 하단에 트레이 아이콘을 배치했습니다."
                    if ok
                    else "트레이 아이콘 실행에 실패했습니다.",
                }
            )
            return

        if path == "/api/desktop/autostart":
            base_dir = self.server.engine.base_dir
            enabled = bool(data.get("enabled", False))
            with_widget = bool(data.get("with_widget", True))
            res = set_autostart(enabled, base_dir / "app.py", with_widget=with_widget)
            self._send_json(res, HTTPStatus.OK if res["ok"] else HTTPStatus.BAD_REQUEST)
            return

        if path == "/api/desktop/test-alert":
            self.server.engine.trigger_test_alert(duration_sec=6.0)
            self._send_json(
                {"ok": True, "message": "6초간 위젯 레드 전체 깜빡임 테스트를 실행합니다."}
            )
            return

        if path == "/api/settings":
            security_toggle_keys = {
                "monitor_mic",
                "monitor_camera",
                "monitor_network",
                "monitor_files",
                "monitor_startup",
                "monitor_downloads",
                "canary_enabled",
            }
            disabling_guard = any(
                k in security_toggle_keys and str(v).strip() == "0" for k, v in data.items()
            )
            if disabling_guard and not self._verify_admin_pin_if_set(data):
                return
            updated = self.server.storage.update_settings(data, allow_internal=False)
            if "canary_enabled" in data:
                self.server.engine.sync_canary_decoys()
            self._send_json({"ok": True, "settings": updated})
            return

        if path == "/api/events/clear":
            if not self._verify_admin_pin_if_set(data):
                return
            self.server.storage.clear_events()
            self._send_json({"ok": True})
            return

        if path == "/api/actions/block-firewall":
            if not self._verify_admin_pin_if_set(data):
                return
            proc_path = str(data.get("process_path", ""))
            proc_name = str(data.get("process_name", ""))
            res = block_app_outbound_firewall(proc_path, proc_name)
            self.server.storage.add_event(
                category="action",
                severity="info" if res["ok"] else "warn",
                process_name=proc_name or "unknown",
                process_path=proc_path,
                detail=res["message"],
            )
            self._send_json(res, HTTPStatus.OK if res["ok"] else HTTPStatus.BAD_REQUEST)
            return

        if path == "/api/actions/kill-process":
            if not self._verify_admin_pin_if_set(data):
                return
            try:
                pid = int(data.get("pid", 0) or 0)
            except (TypeError, ValueError):
                pid = 0
            proc_name = str(data.get("process_name", "")).strip()
            if pid > 0:
                res = terminate_process_by_pid(pid, process_name=proc_name)
            elif proc_name:
                res = terminate_process_by_name(proc_name)
            else:
                res = {"ok": False, "message": "종료할 PID 또는 프로세스명이 없습니다."}
            self.server.storage.add_event(
                category="action",
                severity="info" if res["ok"] else "warn",
                process_name=proc_name or f"pid-{pid}",
                pid=pid,
                detail=res["message"],
            )
            self._send_json(res, HTTPStatus.OK if res["ok"] else HTTPStatus.BAD_REQUEST)
            return

        self.send_error(HTTPStatus.NOT_FOUND, "Not Found")

    def do_DELETE(self) -> None:
        if not self._verify_mutation_auth():
            return
        if not self._verify_admin_pin_if_set():
            return
        parsed = urlparse(self.path)
        parts = [p for p in parsed.path.split("/") if p]
        # /api/allowlist/apps/<id> 또는 /api/allowlist/webs/<id>
        if len(parts) == 4 and parts[0] == "api" and parts[1] == "allowlist" and parts[3].isdigit():
            item_id = int(parts[3])
            if parts[2] == "apps":
                ok = self.server.storage.delete_allowed_app(item_id)
                self._send_json({"ok": ok})
                return
            if parts[2] == "webs":
                ok = self.server.storage.delete_allowed_web(item_id)
                self._send_json({"ok": ok})
                return
            if parts[2] == "lan-ips":
                ok = self.server.storage.delete_allowed_lan_ip(item_id)
                self._send_json({"ok": ok})
                return

        if len(parts) == 3 and parts[0] == "api" and parts[1] == "folders" and parts[2].isdigit():
            fid = int(parts[2])
            removed_paths = [
                f["path"] for f in self.server.storage.list_watched_folders() if int(f["id"]) == fid
            ]
            ok = self.server.storage.delete_watched_folder(fid)
            if ok and removed_paths:
                self.server.engine.canary_manager.remove_all(removed_paths)
            self._send_json({"ok": ok})
            return

        self.send_error(HTTPStatus.NOT_FOUND, "Not Found")
