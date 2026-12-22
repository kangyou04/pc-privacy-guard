from __future__ import annotations

from pathlib import Path
import threading
import time
from typing import Any

from .actions import AlertNotifier, get_usb_write_protect_status, set_usb_write_protect
from .tray import launch_widget_process
from .monitors import (
    BROWSER_PROCESSES,
    DeviceConsentMonitor,
    DeviceUsage,
    NetworkConnection,
    NetworkMonitor,
)
from .rules import RuleEngine
from .security_monitors import (
    CanaryDecoyManager,
    DownloadGuardMonitor,
    ProcessIoTracker,
    RuntimeIocAndHostsMonitor,
    SensitiveFolderMonitor,
    StartupPersistenceMonitor,
    UploadTrafficMonitor,
    UsbStorageMonitor,
)
from .storage import GuardStorage
from .sysmon_monitor import SysmonMonitor


class GuardEngine:
    """마이크·카메라·네트워크 실시간 감시 백그라운드 루프."""

    def __init__(self, storage: GuardStorage) -> None:
        self.storage = storage
        self.rules = RuleEngine(storage)
        self.device_monitor = DeviceConsentMonitor()
        self.net_monitor = NetworkMonitor()
        self.upload_monitor = UploadTrafficMonitor(window_sec=10.0)
        self.io_tracker = ProcessIoTracker()
        self.folder_monitor = SensitiveFolderMonitor(use_realtime_events=True)
        self.startup_monitor = StartupPersistenceMonitor()
        self.usb_monitor = UsbStorageMonitor(use_realtime_events=True)
        self.sysmon_monitor = SysmonMonitor()
        self.canary_manager = CanaryDecoyManager()
        self.download_monitor = DownloadGuardMonitor(use_realtime_events=True)
        self.ioc_monitor = RuntimeIocAndHostsMonitor()
        self.notifier = AlertNotifier(cooldown_sec=25.0)

        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._state_lock = threading.RLock()

        # 현재 스냅샷
        self._active_mic: list[dict[str, Any]] = []
        self._active_camera: list[dict[str, Any]] = []
        self._active_network: list[dict[str, Any]] = []
        self._usb_drives: list[dict[str, str]] = []
        self._lan_inbound: list[dict[str, Any]] = []
        self._prev_lan_keys: set[str] = set()
        self._exposed_ports: list[dict[str, Any]] = []
        self._prev_exposed_keys: set[str] = set()
        self._was_usb_approved: bool = False
        self._upload_stats: dict[str, Any] = {
            "upload_kbps": 0.0,
            "download_kbps": 0.0,
            "window_upload_mb": 0.0,
            "spike_detected": False,
        }
        self._last_scan_ts: float = 0.0
        self._scan_tick: int = 0
        self._test_alert_until: float = 0.0
        self._last_upload_warn_ts: float = 0.0
        self._last_widget_pop_ts: float = 0.0
        self._canary_suppress_until: float = 0.0
        self.base_dir: Path = self.storage.db_path.resolve().parent.parent
        self.server_url: str = "http://127.0.0.1:8765"

        # 이전 폴링 키 집합 (신규 발생 이벤트만 기록/알림)
        self._prev_device_keys: set[str] = set()
        self._prev_net_keys: set[str] = set()
        self._baseline_ready = False

    def _wake_widget_on_alert(self) -> None:
        """위젯이 닫혀(트레이 최소화) 있을 때 긴급 경보가 뜨면 위젯을 자동으로 다시 띄운다."""
        now = time.time()
        if now - self._last_widget_pop_ts < 20.0:
            return
        self._last_widget_pop_ts = now
        try:
            launch_widget_process(self.base_dir, url=self.server_url)
        except Exception:
            pass

    def sync_canary_decoys(self) -> dict[str, Any]:
        """설정에 따라 숨김 카나리 미끼 파일을 자동 배치하거나 깔끔히 제거한다."""
        enabled = self.storage.get_settings().get("canary_enabled", "1") == "1"
        folders = [f["path"] for f in self.storage.list_watched_folders()]
        self._canary_suppress_until = time.time() + 2.5
        if enabled:
            self.canary_manager.deploy(folders)
        else:
            self.canary_manager.remove_all(folders)
        return self.canary_manager.get_status(folders, enabled)

    def get_canary_status(self) -> dict[str, Any]:
        enabled = self.storage.get_settings().get("canary_enabled", "1") == "1"
        folders = [f["path"] for f in self.storage.list_watched_folders()]
        return self.canary_manager.get_status(folders, enabled)

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        try:
            self.sync_canary_decoys()
        except Exception:
            pass
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop, name="GuardEngineLoop", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self.folder_monitor.stop()
        self.usb_monitor.stop()
        self.download_monitor.stop()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)

    def trigger_test_alert(self, duration_sec: float = 6.0) -> None:
        with self._state_lock:
            self._test_alert_until = time.time() + max(1.0, min(duration_sec, 30.0))

    def get_snapshot(self) -> dict[str, Any]:
        now = time.time()
        recent_events = self.storage.list_events(limit=25, include_suppressed=False)
        recent_sec_alerts = [
            {
                "id": e["id"],
                "ts": e["ts"],
                "category": e["category"],
                "severity": e["severity"],
                "process_name": e["process_name"],
                "detail": e["detail"],
            }
            for e in recent_events
            if (now - float(e.get("ts") or 0)) <= 60.0
            and e["severity"] == "alert"
            and e["category"] in ("exfiltration", "file", "startup", "usb", "lan_inbound", "canary", "exposed_port", "download", "ioc")
        ][:5]

        with self._state_lock:
            return {
                "last_scan_ts": self._last_scan_ts,
                "active_mic": list(self._active_mic),
                "active_camera": list(self._active_camera),
                "active_network": list(self._active_network),
                "usb_drives": list(self._usb_drives),
                "usb_approval": {
                    **self.storage.get_usb_approval_state(),
                    "os_write_protect": get_usb_write_protect_status().get("write_protected", False),
                },
                "lan_inbound": list(self._lan_inbound),
                "exposed_ports": list(self._exposed_ports),
                "upload_stats": dict(self._upload_stats),
                "recent_security_alerts": recent_sec_alerts,
                "test_alert_active": now < self._test_alert_until,
                "watched_folders_count": len(self.storage.list_watched_folders()),
                "sysmon": self.sysmon_monitor.get_status(),
                "settings": self.storage.get_public_settings(),
            }

    def scan_once(self) -> None:
        settings = self.storage.get_settings()
        toast_on = settings.get("toast_enabled", "1") == "1"

        mic_items: list[DeviceUsage] = (
            self.device_monitor.scan_active("mic")
            if settings.get("monitor_mic", "1") == "1"
            else []
        )
        cam_items: list[DeviceUsage] = (
            self.device_monitor.scan_active("camera")
            if settings.get("monitor_camera", "1") == "1"
            else []
        )
        net_items: list[NetworkConnection] = (
            self.net_monitor.scan_external_connections(resolve_dns=False)
            if settings.get("monitor_network", "1") == "1"
            else []
        )

        # 1) 마이크 / 카메라 평가
        current_device_keys: set[str] = set()
        mic_snapshot: list[dict[str, Any]] = []
        cam_snapshot: list[dict[str, Any]] = []

        for item in mic_items + cam_items:
            current_device_keys.add(item.key)
            # P0 보안: 창 제목 스푸핑 우회 차단을 위해 실제 주소창 URL에서 검증된 도메인만 허용 웹 매칭에 전달
            verified_dom = item.browser_domain if item.browser_domain_verified else ""
            match = self.rules.evaluate(
                category=item.device,
                process_name=item.process_name,
                domain=verified_dom,
            )
            is_browser = item.process_name in BROWSER_PROCESSES
            bg_tab_warn = is_browser and not item.browser_domain_verified
            entry = {
                "device": item.device,
                "process_name": item.process_name,
                "process_path": item.process_path,
                "is_packaged": item.is_packaged,
                "browser_domain": item.browser_domain,
                "browser_domain_verified": item.browser_domain_verified,
                "browser_title": item.browser_title,
                "allowed": match.allowed,
                "matched_rule": match.matched_rule,
                "bg_tab_warning": bg_tab_warn,
            }
            if item.device == "mic":
                mic_snapshot.append(entry)
            else:
                cam_snapshot.append(entry)

            if item.key not in self._prev_device_keys:
                dev_label = "마이크" if item.device == "mic" else "카메라"
                target = item.browser_domain or ""
                detail = (
                    f"브라우저({item.process_name}) 활성 웹 '{item.browser_domain}'에서 {dev_label} 사용"
                    if item.browser_domain
                    else (
                        f"브라우저({item.process_name}) 백그라운드 탭 또는 도메인 미확인 상태에서 {dev_label} 사용"
                        if is_browser
                        else f"{item.process_name} 앱에서 {dev_label} 사용 시작"
                    )
                )
                self.storage.add_event(
                    category=item.device,
                    severity="info" if match.allowed else "alert",
                    process_name=item.process_name,
                    process_path=item.process_path,
                    target=target,
                    detail=detail,
                    suppressed=match.allowed,
                    matched_rule=match.matched_rule,
                )
                if not match.allowed and toast_on:
                    title = f"[보안 감시] {dev_label} 사용 감지"
                    body = f"{item.process_name}" + (
                        f" ({item.browser_domain})" if item.browser_domain else ""
                    ) + f" — {detail}"
                    self.notifier.notify(item.key, title, body)
                    self._wake_widget_on_alert()

        # 2) 외부 네트워크 연결 평가
        current_net_keys: set[str] = set()
        net_snapshot: list[dict[str, Any]] = []
        for conn in net_items:
            current_net_keys.add(conn.key)
            match = self.rules.evaluate(
                category="network",
                process_name=conn.process_name,
                domain=conn.remote_host,
            )
            net_snapshot.append(
                {
                    "pid": conn.pid,
                    "process_name": conn.process_name,
                    "proto": conn.proto,
                    "remote_ip": conn.remote_ip,
                    "remote_port": conn.remote_port,
                    "remote_host": conn.remote_host,
                    "allowed": match.allowed,
                    "matched_rule": match.matched_rule,
                }
            )
            # 최초 스캔(baseline) 이후 새로 열린 외부 연결만 타임라인 기록
            if self._baseline_ready and conn.key not in self._prev_net_keys:
                target = f"{conn.remote_ip}:{conn.remote_port}"
                self.storage.add_event(
                    category="network",
                    severity="info" if match.allowed else "warn",
                    process_name=conn.process_name,
                    pid=conn.pid,
                    target=target,
                    detail=f"외부 연결 생성 ({target})",
                    suppressed=match.allowed,
                    matched_rule=match.matched_rule,
                )

        self._prev_device_keys = current_device_keys
        self._prev_net_keys = current_net_keys
        self._scan_tick += 1

        # 3) 민감 폴더 실시간 이벤트 소비 (매 틱) & 시작프로그램 변조 감시 (3틱마다)
        if settings.get("monitor_files", "1") == "1":
            folder_paths = [f["path"] for f in self.storage.list_watched_folders()]
            for fa in self.folder_monitor.scan_folders(folder_paths):
                if fa.kind == "canary_triggered":
                    if time.time() < self._canary_suppress_until:
                        continue
                    self.storage.add_event(
                        category="canary",
                        severity="alert",
                        process_name="CanaryTrap",
                        process_path=fa.file_path,
                        target=fa.folder,
                        detail=fa.detail,
                    )
                    if toast_on:
                        self.notifier.notify(
                            f"canary:{fa.file_path}",
                            "[긴급] 카나리 미끼 함정 발동!",
                            fa.detail,
                        )
                    self._wake_widget_on_alert()
                    continue
                self.storage.add_event(
                    category="file",
                    severity=fa.severity,
                    process_name="FileWatcher",
                    process_path=fa.file_path,
                    target=fa.folder,
                    detail=fa.detail,
                )
                if toast_on and fa.severity == "alert":
                    self.notifier.notify(
                        f"file:{fa.kind}:{fa.folder}",
                        "[보안 감시] 민감 폴더 이상 활동",
                        fa.detail,
                    )
                    self._wake_widget_on_alert()

        # 3-b) Microsoft Sysmon 커널급 정밀 이벤트 연동 (설치된 경우 자동 동작)
        for se in self.sysmon_monitor.poll_new_events():
            match = self.rules.evaluate(
                category="network" if se.event_id == 3 else se.category,
                process_name=se.process_name,
                domain=se.domain,
            )
            self.storage.add_event(
                category=se.category,
                severity="info" if match.allowed else se.severity,
                process_name=se.process_name,
                process_path=se.process_path,
                target=se.target,
                detail=se.detail,
                suppressed=match.allowed,
                matched_rule=match.matched_rule,
            )
            if not match.allowed and se.severity == "alert" and toast_on:
                self.notifier.notify(
                    f"sysmon:{se.event_id}:{se.process_name}",
                    "[Sysmon 커널 감시] 이상 활동 감지",
                    se.detail,
                )

        # 3-c) USB 이동식 디스크 연결 및 파일 복사(반출) 감지 + 승인 만료 자동 재잠금
        usb_state = self.storage.get_usb_approval_state()
        if self._was_usb_approved and not usb_state["approved"]:
            # 승인 시간 만료 시 자동 재잠금 시도
            set_usb_write_protect(True)
            self.storage.add_event(
                category="action",
                severity="info",
                process_name="USBGuard",
                detail="USB 쓰기 승인 시간이 만료되어 자동으로 잠금 상태로 복귀했습니다.",
            )
        self._was_usb_approved = bool(usb_state["approved"])

        usb_snapshot, usb_alerts = self.usb_monitor.scan()
        drained_transfers = self.usb_monitor.drain_transfers()
        if drained_transfers:
            is_approved_now = bool(usb_state["approved"])
            for fitem in drained_transfers:
                self.storage.add_usb_transfer(
                    drive=str(fitem["drive"]),
                    drive_label=str(fitem["label"]),
                    file_name=str(fitem["file_name"]),
                    file_path=str(fitem["file_path"]),
                    size_bytes=int(fitem.get("size_bytes") or 0),
                    approved=is_approved_now,
                    approval_reason=str(usb_state["reason"]) if is_approved_now else "",
                )
        for ua in usb_alerts:
            is_approved_write = (ua.kind == "usb_file_write") and bool(usb_state["approved"])
            if not drained_transfers and ua.kind == "usb_file_write" and ua.files:
                for fitem in ua.files:
                    self.storage.add_usb_transfer(
                        drive=ua.drive,
                        drive_label=ua.label,
                        file_name=str(fitem["file_name"]),
                        file_path=str(fitem["file_path"]),
                        size_bytes=int(fitem.get("size_bytes") or 0),
                        approved=is_approved_write,
                        approval_reason=str(usb_state["reason"]) if is_approved_write else "",
                    )
            self.storage.add_event(
                category="usb",
                severity="info" if is_approved_write else ua.severity,
                process_name="USBGuard",
                process_path=ua.file_path,
                target=ua.drive,
                detail=(
                    f"[승인됨: {usb_state['reason']}] {ua.detail}"
                    if is_approved_write
                    else ua.detail
                ),
                suppressed=is_approved_write,
                matched_rule="usb:approved" if is_approved_write else "",
            )
            if toast_on and not is_approved_write:
                title = (
                    "[보안 감시] USB 파일 복사/반출 감지"
                    if ua.kind == "usb_file_write"
                    else "[보안 감시] USB 이동식 디스크 연결"
                )
                self.notifier.notify(f"usb:{ua.kind}:{ua.drive}", title, ua.detail)
                if ua.kind == "usb_file_write":
                    self._wake_widget_on_alert()

        # 3-d) 사내망(LAN) 다른 PC 인바운드 접속 감지 (허용 사내 IP 예외 적용)
        allowed_lan_map = {
            row["ip"]: row["label"] for row in self.storage.list_allowed_lan_ips()
        }
        lan_items = self.net_monitor.scan_lan_inbound()
        curr_lan_keys: set[str] = set()
        lan_snapshot: list[dict[str, Any]] = []
        for lc in lan_items:
            curr_lan_keys.add(lc.key)
            lan_allowed = lc.remote_ip in allowed_lan_map
            lan_label = allowed_lan_map.get(lc.remote_ip, "")
            lan_snapshot.append(
                {
                    "pid": lc.pid,
                    "process_name": lc.process_name,
                    "remote_ip": lc.remote_ip,
                    "local_port": lc.remote_port,
                    "service": lc.remote_host,
                    "allowed": lan_allowed,
                    "label": lan_label,
                }
            )
            if self._baseline_ready and lc.key not in self._prev_lan_keys:
                detail = f"사내망(LAN) 다른 PC({lc.remote_ip})가 내 PC {lc.remote_host}(포트 {lc.remote_port})로 접속함"
                self.storage.add_event(
                    category="lan_inbound",
                    severity="info" if lan_allowed else "alert",
                    process_name=lc.process_name,
                    pid=lc.pid,
                    target=f"{lc.remote_ip}:{lc.remote_port}",
                    detail=detail,
                    suppressed=lan_allowed,
                    matched_rule=f"lan:{lc.remote_ip}" if lan_allowed else "",
                )
                if toast_on and not lan_allowed:
                    self.notifier.notify(
                        f"lan:{lc.remote_ip}:{lc.remote_port}",
                        "[보안 감시] 사내 다른 PC 접속 감지!",
                        detail,
                    )
                    self._wake_widget_on_alert()
        self._prev_lan_keys = curr_lan_keys

        # 3-e) 로컬 개발·AI·DB 서버 외부 개방(0.0.0.0 / [::]) 감시 (Vite/SGLang/ComfyUI/Ollama 등)
        exposed_items = self.net_monitor.scan_exposed_dev_ports()
        exposed_snapshot: list[dict[str, Any]] = []
        curr_exposed_keys: set[str] = set()
        for ep in exposed_items:
            ekey = f"{ep.pid}:{ep.remote_ip}:{ep.remote_port}"
            curr_exposed_keys.add(ekey)
            match = self.rules.evaluate(category="network", process_name=ep.process_name)
            exposed_snapshot.append(
                {
                    "pid": ep.pid,
                    "process_name": ep.process_name,
                    "bind_ip": ep.remote_ip,
                    "port": ep.remote_port,
                    "service": ep.remote_host,
                    "allowed": match.allowed,
                }
            )
            if ekey not in self._prev_exposed_keys:
                detail = (
                    f"[외부 노출 위험] {ep.remote_host} 서버({ep.process_name})가 "
                    f"{ep.remote_ip}:{ep.remote_port}로 전체 개방됨 — 127.0.0.1로 제한하거나 종료하세요"
                )
                self.storage.add_event(
                    category="exposed_port",
                    severity="info" if match.allowed else "alert",
                    process_name=ep.process_name,
                    pid=ep.pid,
                    target=f"{ep.remote_ip}:{ep.remote_port}",
                    detail=detail,
                    suppressed=match.allowed,
                    matched_rule=match.matched_rule,
                )
                if toast_on and not match.allowed:
                    self.notifier.notify(
                        f"exposed:{ep.remote_port}:{ep.process_name}",
                        "[보안 경고] 개발/AI 서버 외부(0.0.0.0) 노출!",
                        detail,
                    )
                    self._wake_widget_on_alert()
        self._prev_exposed_keys = curr_exposed_keys

        # 3-f) Downloads 폴더 실시간 보안 스캔 (크롬·웨일·엣지 직접 다운로드 파일 즉시 점검)
        if settings.get("monitor_downloads", "1") == "1":
            for da in self.download_monitor.scan():
                self.storage.add_event(
                    category="download",
                    severity=da.severity,
                    process_name="DownloadGuard",
                    process_path=da.file_path,
                    target=da.file_name,
                    detail=da.detail,
                )
                if toast_on and da.severity == "alert":
                    self.notifier.notify(
                        f"download:{da.kind}:{da.file_name}",
                        "[보안 경고] 위험 다운로드 파일 감지!",
                        da.detail,
                    )
                    self._wake_widget_on_alert()

        # 3-g) 알려진 인포스틸러 프로세스·아티팩트(LeaderboardCoup 등) & Windows hosts 파일 변조 감시
        ioc_alerts = self.ioc_monitor.scan_processes(self.net_monitor._refresh_process_map())
        if self._scan_tick == 1 or self._scan_tick % 3 == 0:
            ioc_alerts.extend(self.ioc_monitor.scan_hosts())
        if self._scan_tick == 1 or self._scan_tick % 30 == 0:
            ioc_alerts.extend(self.ioc_monitor.scan_artifacts())
        for ia in ioc_alerts:
            self.storage.add_event(
                category="ioc",
                severity=ia.severity,
                process_name=ia.process_name,
                target=ia.target,
                detail=ia.detail,
            )
            if toast_on:
                title = (
                    "[긴급] Windows hosts 파일 변조 감지!"
                    if ia.kind == "hosts_tampered"
                    else "[긴급] 인포스틸러 악성 지표(IoC) 감지!"
                )
                self.notifier.notify(f"ioc:{ia.kind}:{ia.target}", title, ia.detail)
                self._wake_widget_on_alert()

        if self._scan_tick == 1 or self._scan_tick % 3 == 0:
            if settings.get("monitor_startup", "1") == "1":
                for sa in self.startup_monitor.scan():
                    action_txt = "신규 등록" if sa.change_type == "added" else "명령 변조"
                    detail = f"시작프로그램 {action_txt} ({sa.source}): {sa.name} → {sa.command}"
                    self.storage.add_event(
                        category="startup",
                        severity="alert",
                        process_name=sa.name,
                        process_path=sa.command,
                        target=sa.source,
                        detail=detail,
                    )
                    if toast_on:
                        self.notifier.notify(
                            f"startup:{sa.source}:{sa.name}",
                            "[보안 감시] 시작프로그램 변조 감지",
                            detail,
                        )
                        self._wake_widget_on_alert()

        # 4) 프로세스별 I/O 추적 + 업로드 트래픽 급증 & 파일 외부 유출 상관 탐지
        unallowed_pid_map = {
            int(n["pid"]): str(n["process_name"])
            for n in net_snapshot
            if not n["allowed"] and int(n.get("pid") or 0) > 4
        }
        io_ranked = self.io_tracker.rank_processes(unallowed_pid_map)

        try:
            threshold_mb = float(settings.get("upload_alert_mb", "20"))
        except ValueError:
            threshold_mb = 20.0
        up_stats = self.upload_monitor.sample(threshold_mb=threshold_mb)
        upload_snapshot = {
            "upload_kbps": round(up_stats.upload_bps / 1024.0, 1),
            "download_kbps": round(up_stats.download_bps / 1024.0, 1),
            "window_upload_mb": up_stats.window_upload_mb,
            "spike_detected": up_stats.spike_detected,
        }
        if up_stats.spike_detected:
            # 실제 I/O 전송량이 가장 크게 증가한 프로세스 우선 지목
            if io_ranked:
                unallowed_net_apps = [name for name, _ in io_ranked]
            else:
                unallowed_net_apps = sorted(set(unallowed_pid_map.values()))

            # 브라우저(크롬·웨일·엣지 등) 업로드 시 실제 주소창 도메인이 '허용 웹(네트워크)'이면 자동 예외 처리
            unallowed_net_apps, allowed_web_domain = self._filter_allowed_browser_uploads(unallowed_net_apps)

            now_ts = time.time()
            recent_file_alert = (now_ts - self.folder_monitor.last_alert_ts) <= 30.0
            if not unallowed_net_apps and allowed_web_domain:
                if (now_ts - self._last_upload_warn_ts) >= 30.0:
                    self._last_upload_warn_ts = now_ts
                    self.storage.add_event(
                        category="exfiltration",
                        severity="info",
                        process_name="BrowserUpload",
                        target=f"{up_stats.window_upload_mb} MB / 10s",
                        detail=f"허용 웹({allowed_web_domain}) 업로드 감지: 최근 10초간 {up_stats.window_upload_mb} MB (알림 생략)",
                        suppressed=True,
                        matched_rule=f"web:{allowed_web_domain}",
                    )
            elif recent_file_alert and unallowed_net_apps:
                suspects = ", ".join(unallowed_net_apps[:4])
                detail = (
                    f"[파일 외부 유출 의심] 최근 민감 폴더 이상 활동 + 10초 업로드 "
                    f"{up_stats.window_upload_mb} MB 급증 (고트래픽 앱: {suspects})"
                )
                self.storage.add_event(
                    category="exfiltration",
                    severity="alert",
                    process_name=unallowed_net_apps[0],
                    target=f"{up_stats.window_upload_mb} MB / 10s",
                    detail=detail,
                )
                if toast_on:
                    self.notifier.notify(
                        "exfiltration:correlated",
                        "[긴급] 파일 외부 유출 의심!",
                        detail,
                    )
                    self._wake_widget_on_alert()
            elif unallowed_net_apps and (now_ts - self._last_upload_warn_ts) >= 30.0:
                self._last_upload_warn_ts = now_ts
                suspects = ", ".join(unallowed_net_apps[:4])
                detail = (
                    f"대량 외부 업로드 감지: 최근 10초간 {up_stats.window_upload_mb} MB 전송 "
                    f"(고트래픽 미허용 앱: {suspects})"
                )
                self.storage.add_event(
                    category="exfiltration",
                    severity="warn",
                    process_name=unallowed_net_apps[0],
                    target=f"{up_stats.window_upload_mb} MB / 10s",
                    detail=detail,
                )

        with self._state_lock:
            self._active_mic = mic_snapshot
            self._active_camera = cam_snapshot
            self._active_network = net_snapshot[:120]
            self._usb_drives = usb_snapshot
            self._lan_inbound = lan_snapshot
            self._exposed_ports = exposed_snapshot
            self._upload_stats = upload_snapshot
            self._last_scan_ts = time.time()
        self._baseline_ready = True

    def _filter_allowed_browser_uploads(self, suspects: list[str]) -> tuple[list[str], str]:
        """브라우저 프로세스가 허용 웹(네트워크 허용) 도메인으로 업로드 중이면 경보 대상에서 제외한다."""
        if not any(s.lower() in BROWSER_PROCESSES for s in suspects):
            return suspects, ""
        try:
            dom, verified, _ = self.device_monitor.browser_resolver.get_active_browser_context()
        except Exception:
            return suspects, ""
        if not (verified and dom):
            return suspects, ""
        filtered: list[str] = []
        matched_dom = ""
        for app_name in suspects:
            if app_name.lower() in BROWSER_PROCESSES:
                m = self.rules.evaluate(category="network", process_name=app_name, domain=dom)
                if m.allowed:
                    matched_dom = dom
                    continue
            filtered.append(app_name)
        return filtered, matched_dom

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.scan_once()
            except Exception:
                pass
            interval = 2.0
            try:
                interval = max(
                    1.0,
                    min(10.0, float(self.storage.get_settings().get("poll_interval_sec", "2"))),
                )
            except ValueError:
                interval = 2.0
            self._stop_event.wait(interval)
