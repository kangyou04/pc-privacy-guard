from __future__ import annotations

import ctypes
import os
import re
import struct
import subprocess
import threading
import time
import zipfile
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    import winreg
except ImportError:  # pragma: no cover
    winreg = None  # type: ignore[assignment]


ARCHIVE_EXTS = {".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".bz2"}
SENSITIVE_EXTS = {".env", ".pem", ".key", ".kdbx", ".pfx", ".p12", ".ppk", ".ovpn"}
SENSITIVE_FILENAMES = {"id_rsa", "id_ed25519", "credentials", "config.json", ".env"}

STARTUP_REG_PATHS = [
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
]

# Win32 ReadDirectoryChangesW & ProcessIoCounters 상수
_FILE_LIST_DIRECTORY = 0x0001
_FILE_SHARE_ALL = 0x00000001 | 0x00000002 | 0x00000004
_OPEN_EXISTING = 3
_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_NOTIFY_FILTER = 0x00000001 | 0x00000002 | 0x00000008 | 0x00000010  # FILE_NAME|DIR_NAME|SIZE|LAST_WRITE
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


@dataclass
class UploadStats:
    sent_bytes_total: int
    recv_bytes_total: int
    upload_bps: float
    download_bps: float
    window_upload_mb: float
    spike_detected: bool


@dataclass
class FolderAlert:
    kind: str                   # archive_created | sensitive_changed | mass_change
    folder: str
    file_path: str
    detail: str
    severity: str               # warn | alert


@dataclass
class StartupAlert:
    source: str
    name: str
    command: str
    change_type: str            # added | modified


def parse_netstat_e_bytes(stdout: str) -> tuple[int, int] | None:
    """netstat -e 출력에서 (received_bytes, sent_bytes)를 추출한다."""
    for line in stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0].lower() in ("bytes", "바이트"):
            if parts[1].isdigit() and parts[2].isdigit():
                return int(parts[1]), int(parts[2])
    return None


class ProcessIoTracker:
    """Windows GetProcessIoCounters로 PID별 I/O 전송량 증가분을 추적해 실제 업로드 유발 프로세스를 특정한다."""

    def __init__(self) -> None:
        self._prev: dict[int, int] = {}

    def _read_io_bytes(self, pid: int) -> int | None:
        if os.name != "nt" or pid <= 4:
            return None
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            return None
        try:
            counters = _IO_COUNTERS()
            ok = kernel32.GetProcessIoCounters(handle, ctypes.byref(counters))
            if not ok:
                return None
            # 네트워크 소켓 전송은 주로 WriteTransferCount + OtherTransferCount에 반영됨
            return int(counters.WriteTransferCount + counters.OtherTransferCount)
        finally:
            kernel32.CloseHandle(handle)

    def rank_processes(self, pid_to_name: dict[int, str]) -> list[tuple[str, int]]:
        """최근 구간 대비 I/O 전송 증가량이 큰 순서대로 [(process_name, delta_bytes), ...] 반환."""
        deltas_by_name: dict[str, int] = {}
        next_prev: dict[int, int] = {}
        for pid, name in pid_to_name.items():
            total = self._read_io_bytes(pid)
            if total is None:
                continue
            next_prev[pid] = total
            if pid in self._prev:
                diff = max(0, total - self._prev[pid])
                if diff > 0:
                    deltas_by_name[name] = deltas_by_name.get(name, 0) + diff
        self._prev = next_prev
        return sorted(deltas_by_name.items(), key=lambda x: x[1], reverse=True)


class UploadTrafficMonitor:
    """Windows 인터페이스 송신 바이트(netstat -e)를 추적해 대량 업로드 급증을 감지한다."""

    def __init__(self, window_sec: float = 10.0) -> None:
        self.window_sec = window_sec
        self._last_ts: float = 0.0
        self._last_recv: int = 0
        self._last_sent: int = 0
        self._samples: deque[tuple[float, int]] = deque()

    def sample(self, threshold_mb: float = 20.0) -> UploadStats:
        now = time.time()
        try:
            proc = subprocess.run(
                ["netstat", "-e"],
                capture_output=True,
                text=True,
                encoding="cp949",
                errors="replace",
                timeout=3,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            parsed = parse_netstat_e_bytes(proc.stdout or "")
        except Exception:
            parsed = None

        if parsed is None:
            return UploadStats(0, 0, 0.0, 0.0, 0.0, False)

        recv_total, sent_total = parsed
        return self.update_counters(now, recv_total, sent_total, threshold_mb=threshold_mb)

    def update_counters(
        self, now: float, recv_total: int, sent_total: int, *, threshold_mb: float = 20.0
    ) -> UploadStats:
        if self._last_ts == 0.0:
            self._last_ts = now
            self._last_recv = recv_total
            self._last_sent = sent_total
            self._samples.append((now, sent_total))
            return UploadStats(sent_total, recv_total, 0.0, 0.0, 0.0, False)

        dt = max(0.2, now - self._last_ts)
        delta_sent = max(0, sent_total - self._last_sent)
        delta_recv = max(0, recv_total - self._last_recv)
        up_bps = delta_sent / dt
        down_bps = delta_recv / dt

        self._last_ts = now
        self._last_recv = recv_total
        self._last_sent = sent_total

        self._samples.append((now, sent_total))
        cutoff = now - self.window_sec
        while len(self._samples) > 1 and self._samples[0][0] < cutoff:
            self._samples.popleft()

        window_sent = max(0, sent_total - self._samples[0][1])
        window_mb = window_sent / (1024 * 1024)
        spike = window_mb >= max(0.5, threshold_mb)

        return UploadStats(
            sent_bytes_total=sent_total,
            recv_bytes_total=recv_total,
            upload_bps=up_bps,
            download_bps=down_bps,
            window_upload_mb=round(window_mb, 2),
            spike_detected=spike,
        )


class _WinDirWatcher:
    """Windows ReadDirectoryChangesW 기반 실시간 폴더 이벤트 감시 스레드 (하위 폴더 전체 감시)."""

    def __init__(self, folder: str, on_events: Any) -> None:
        self.folder = folder
        self.on_events = on_events
        self._stop_event = threading.Event()
        self._handle: int | None = None
        self._handle_lock = threading.Lock()
        self._thread = threading.Thread(
            target=self._run, name=f"DirWatch-{Path(folder).name}", daemon=True
        )

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        with self._handle_lock:
            h, self._handle = self._handle, None
        if h and h != _INVALID_HANDLE_VALUE:
            try:
                ctypes.windll.kernel32.CancelIoEx(ctypes.c_void_p(h), None)
                ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(h))
            except Exception:
                pass

    def _run(self) -> None:
        if os.name != "nt":
            return
        kernel32 = ctypes.windll.kernel32
        kernel32.CreateFileW.restype = ctypes.c_void_p
        h = kernel32.CreateFileW(
            self.folder,
            _FILE_LIST_DIRECTORY,
            _FILE_SHARE_ALL,
            None,
            _OPEN_EXISTING,
            _FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
        if not h or h == _INVALID_HANDLE_VALUE:
            return
        self._handle = h
        buf = ctypes.create_string_buffer(32768)
        bytes_returned = ctypes.c_ulong(0)

        while not self._stop_event.is_set():
            ok = kernel32.ReadDirectoryChangesW(
                ctypes.c_void_p(h),
                buf,
                len(buf),
                True,  # bWatchSubtree: 하위 폴더 전체 실시간 감시
                _NOTIFY_FILTER,
                ctypes.byref(bytes_returned),
                None,
                None,
            )
            if not ok or self._stop_event.is_set():
                break
            n = bytes_returned.value
            if n <= 0:
                continue
            raw = buf.raw[:n]
            events: list[tuple[int, str]] = []
            offset = 0
            while offset + 12 <= len(raw):
                next_offset, action, name_len = struct.unpack_from("<III", raw, offset)
                name_bytes = raw[offset + 12 : offset + 12 + name_len]
                rel_path = name_bytes.decode("utf-16le", errors="replace")
                events.append((action, os.path.join(self.folder, rel_path)))
                if next_offset == 0:
                    break
                offset += next_offset
            if events:
                self.on_events(self.folder, events)

        with self._handle_lock:
            h_close, self._handle = self._handle, None
        if h_close and h_close != _INVALID_HANDLE_VALUE:
            try:
                kernel32.CloseHandle(ctypes.c_void_p(h_close))
            except Exception:
                pass


class SensitiveFolderMonitor:
    """Windows ReadDirectoryChangesW 실시간 이벤트 + 폴백 스냅샷 기반 민감 폴더 감시."""

    def __init__(self, use_realtime_events: bool = True) -> None:
        self.use_realtime_events = use_realtime_events and (os.name == "nt")
        self._watchers: dict[str, _WinDirWatcher] = {}
        self._lock = threading.Lock()
        self._pending: list[FolderAlert] = []
        self._recent_change_times: dict[str, deque[float]] = {}
        self._snapshots: dict[str, dict[str, tuple[int, float]]] = {}
        self.last_alert_ts: float = 0.0
        self.last_alert_detail: str = ""

    def stop(self) -> None:
        with self._lock:
            for w in self._watchers.values():
                w.stop()
            self._watchers.clear()

    def _on_win_events(self, folder: str, events: list[tuple[int, str]]) -> None:
        now = time.time()
        alerts: list[FolderAlert] = []
        with self._lock:
            dq = self._recent_change_times.setdefault(folder, deque())
            for action, full_path in events:
                fname = Path(full_path).name.lower()
                # 카나리 미끼 파일 변조·삭제·이름변경은 경로 필터보다 최우선 검사 (오탐 0%)
                if CanaryDecoyManager.is_canary_path(full_path):
                    action_map = {1: "생성", 2: "삭제", 3: "수정/암호화", 4: "이름변경", 5: "이름변경"}
                    act_txt = action_map.get(action, "접근")
                    alerts.append(
                        FolderAlert(
                            kind="canary_triggered",
                            folder=folder,
                            file_path=full_path,
                            detail=f"[카나리 미끼 함정 발동] 숨김 미끼 파일 {act_txt} 감지: {Path(full_path).name}",
                            severity="alert",
                        )
                    )
                    continue
                low = full_path.lower()
                is_cache_noise = any(x in low for x in ("\\node_modules\\", "\\.git\\", "\\__pycache__\\"))
                if not is_cache_noise:
                    dq.append(now)
                # action: 1=ADDED, 2=REMOVED, 3=MODIFIED, 4=RENAMED_OLD, 5=RENAMED_NEW
                if action in (1, 3, 5):
                    ext = Path(full_path).suffix.lower()
                    if ext in ARCHIVE_EXTS and not is_cache_noise:
                        size_mb = 0.0
                        try:
                            size_mb = os.path.getsize(full_path) / (1024 * 1024)
                        except OSError:
                            pass
                        alerts.append(
                            FolderAlert(
                                kind="archive_created",
                                folder=folder,
                                file_path=full_path,
                                detail=f"민감 폴더에 압축 파일 생성/변경: {Path(full_path).name} ({size_mb:.2f} MB)",
                                severity="warn",
                            )
                        )
                    elif ext in SENSITIVE_EXTS or fname in SENSITIVE_FILENAMES:
                        alerts.append(
                            FolderAlert(
                                kind="sensitive_changed",
                                folder=folder,
                                file_path=full_path,
                                detail=f"민감 자격증명/키 파일 변경 감지: {Path(full_path).name}",
                                severity="alert",
                            )
                        )

            # 최근 5초 내 15건 이상 대량 변동 감지 (랜섬웨어·대량 수집)
            while dq and now - dq[0] > 5.0:
                dq.popleft()
            if len(dq) >= 15:
                cnt = len(dq)
                dq.clear()
                alerts.append(
                    FolderAlert(
                        kind="mass_change",
                        folder=folder,
                        file_path=folder,
                        detail=f"민감 폴더 단시간 대량 파일 변동 ({cnt}건 / 5초)",
                        severity="alert",
                    )
                )

            if alerts:
                self._pending.extend(alerts)
                self.last_alert_ts = now
                self.last_alert_detail = alerts[0].detail

    def sync_folders(self, folders: list[str]) -> None:
        if not self.use_realtime_events:
            return
        active_set = {os.path.normpath(f) for f in folders if f and os.path.isdir(f)}
        with self._lock:
            for old in list(self._watchers.keys()):
                if old not in active_set:
                    self._watchers.pop(old).stop()
            for folder in sorted(active_set):
                if folder not in self._watchers:
                    w = _WinDirWatcher(folder, self._on_win_events)
                    w.start()
                    self._watchers[folder] = w

    def scan_folders(self, folders: list[str]) -> list[FolderAlert]:
        if self.use_realtime_events:
            self.sync_folders(folders)
            with self._lock:
                if not self._pending:
                    return []
                out = list(self._pending)
                self._pending.clear()
                return out

        # 폴백 스냅샷 모드 (단위 테스트 또는 비-Windows)
        alerts: list[FolderAlert] = []
        active_set = {os.path.normpath(f) for f in folders if f and os.path.isdir(f)}
        for folder in sorted(active_set):
            curr: dict[str, tuple[int, float]] = {}
            for dirpath, _, filenames in os.walk(folder):
                for fname in filenames:
                    full = os.path.join(dirpath, fname)
                    try:
                        st = os.stat(full)
                        curr[full] = (st.st_size, st.st_mtime)
                    except OSError:
                        continue
            prev = self._snapshots.get(folder)
            self._snapshots[folder] = curr
            if prev is None:
                continue
            changed = [p for p in curr if p not in prev or curr[p] != prev[p]]
            for p in changed:
                ext = Path(p).suffix.lower()
                fname = Path(p).name.lower()
                if ext in ARCHIVE_EXTS:
                    alerts.append(
                        FolderAlert(
                            kind="archive_created",
                            folder=folder,
                            file_path=p,
                            detail=f"민감 폴더에 압축 파일 생성/변경: {Path(p).name}",
                            severity="warn",
                        )
                    )
                elif ext in SENSITIVE_EXTS or fname in SENSITIVE_FILENAMES:
                    alerts.append(
                        FolderAlert(
                            kind="sensitive_changed",
                            folder=folder,
                            file_path=p,
                            detail=f"민감 자격증명/키 파일 변경 감지: {Path(p).name}",
                            severity="alert",
                        )
                    )
        if alerts:
            self.last_alert_ts = time.time()
            self.last_alert_detail = alerts[0].detail
        return alerts


def _is_genuine_guard_startup_cmd(cmd: str) -> bool:
    """PCPrivacyGuard 시작프로그램 값이 실제 본 프로그램 실행 명령인지 검증한다 (이름 사칭 우회 방지)."""
    low = (cmd or "").strip().lower()
    if not low:
        return False
    if "pcprivacyguard.exe" in low and "--tray" in low:
        return True
    if "pythonw" in low and "app.py" in low and "--tray" in low and "pc-privacy-guard" in low:
        return True
    return False


class StartupPersistenceMonitor:
    """Windows 시작프로그램(Run/RunOnce/WOW6432Node/LogonScript + Startup 폴더 + 사용자 예약 작업) 변조를 감시한다."""

    def __init__(self) -> None:
        self._baseline: dict[str, dict[str, str]] | None = None

    def _collect(self) -> dict[str, dict[str, str]]:
        state: dict[str, dict[str, str]] = {}
        if winreg is not None:
            hive_map = {
                "HKCU": winreg.HKEY_CURRENT_USER,
                "HKLM": winreg.HKEY_LOCAL_MACHINE,
            }
            for hive_name, path in STARTUP_REG_PATHS:
                suffix = "WOW64\\Run" if "WOW6432Node" in path else path.rsplit("\\", 1)[-1]
                key_label = f"{hive_name}\\{suffix}"
                entries: dict[str, str] = {}
                try:
                    with winreg.OpenKey(hive_map[hive_name], path) as k:
                        val_count = winreg.QueryInfoKey(k)[1]
                        for idx in range(val_count):
                            try:
                                name, val, _ = winreg.EnumValue(k, idx)
                                entries[str(name)] = str(val)
                            except OSError:
                                continue
                except OSError:
                    pass
                state[key_label] = entries

            # 로그온 스크립트 지속성(UserInitMprLogonScript) 점검
            logon_entries: dict[str, str] = {}
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Environment") as k:
                    val, _ = winreg.QueryValueEx(k, "UserInitMprLogonScript")
                    if val:
                        logon_entries["UserInitMprLogonScript"] = str(val)
            except OSError:
                pass
            state["HKCU\\Environment"] = logon_entries

        for env_key, label in (("APPDATA", "StartupFolder"), ("PROGRAMDATA", "CommonStartup")):
            base = os.environ.get(env_key, "")
            if not base:
                continue
            startup_dir = Path(base) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
            dir_entries: dict[str, str] = {}
            if startup_dir.is_dir():
                try:
                    for item in startup_dir.iterdir():
                        dir_entries[item.name] = str(item)
                except OSError:
                    pass
            state[label] = dir_entries

        # 작업 스케줄러 최상위 사용자 작업(비-Microsoft) 감시
        sys_root = os.environ.get("SystemRoot", "")
        if sys_root:
            tasks_dir = Path(sys_root) / "System32" / "Tasks"
            task_entries: dict[str, str] = {}
            if tasks_dir.is_dir():
                try:
                    for item in tasks_dir.iterdir():
                        if item.is_file():
                            try:
                                st = item.stat()
                                task_entries[item.name] = f"{item} ({st.st_size}B, {int(st.st_mtime)})"
                            except OSError:
                                task_entries[item.name] = str(item)
                except OSError:
                    pass
            state["ScheduledTasks"] = task_entries
        return state

    def scan(self) -> list[StartupAlert]:
        current = self._collect()
        if self._baseline is None:
            self._baseline = current
            return []

        alerts: list[StartupAlert] = []
        for source, entries in current.items():
            prev_entries = self._baseline.get(source, {})
            for name, cmd in entries.items():
                if name == "PCPrivacyGuard" and _is_genuine_guard_startup_cmd(cmd):
                    continue
                if name not in prev_entries:
                    alerts.append(
                        StartupAlert(
                            source=source,
                            name=name,
                            command=cmd,
                            change_type="added",
                        )
                    )
                elif prev_entries[name] != cmd:
                    alerts.append(
                        StartupAlert(
                            source=source,
                            name=name,
                            command=cmd,
                            change_type="modified",
                        )
                    )
        self._baseline = current
        return alerts

    def list_current_items(self) -> list[dict[str, str]]:
        data = self._baseline if self._baseline is not None else self._collect()
        rows: list[dict[str, str]] = []
        for source, entries in data.items():
            for name, cmd in sorted(entries.items()):
                rows.append({"source": source, "name": name, "command": cmd})
        return rows


@dataclass
class UsbDriveInfo:
    drive: str      # 예: E:\
    label: str      # 볼륨명


@dataclass
class UsbAlert:
    kind: str       # usb_connected | usb_file_write
    drive: str
    label: str
    file_path: str
    detail: str
    severity: str   # warn | alert
    files: list[dict[str, Any]] | None = None


_DRIVE_REMOVABLE = 2
_DRIVE_FIXED = 3
_BUS_TYPE_USB = 7
_IOCTL_STORAGE_QUERY_PROPERTY = 0x2D1400


class _STORAGE_PROPERTY_QUERY(ctypes.Structure):
    _fields_ = [
        ("PropertyId", ctypes.c_uint32),
        ("QueryType", ctypes.c_uint32),
        ("AdditionalParameters", ctypes.c_ubyte * 1),
    ]


def _get_drive_bus_type(letter: str) -> int | None:
    """Windows IOCTL_STORAGE_QUERY_PROPERTY로 드라이브의 물리 버스 타입(7=USB)을 비관리자 권한으로도 조회한다."""
    if os.name != "nt":
        return None
    kernel32 = ctypes.windll.kernel32
    kernel32.CreateFileW.restype = ctypes.c_void_p
    h = kernel32.CreateFileW(f"\\\\.\\{letter}:", 0, 3, None, _OPEN_EXISTING, 0, None)
    if not h or h == _INVALID_HANDLE_VALUE:
        return None
    try:
        query = _STORAGE_PROPERTY_QUERY(0, 0)
        out_buf = ctypes.create_string_buffer(1024)
        returned = ctypes.c_uint32(0)
        ok = kernel32.DeviceIoControl(
            ctypes.c_void_p(h),
            _IOCTL_STORAGE_QUERY_PROPERTY,
            ctypes.byref(query),
            ctypes.sizeof(query),
            out_buf,
            len(out_buf),
            ctypes.byref(returned),
            None,
        )
        if ok and returned.value >= 32:
            return int.from_bytes(out_buf.raw[28:32], "little")
        return None
    except Exception:
        return None
    finally:
        kernel32.CloseHandle(ctypes.c_void_p(h))


def list_removable_usb_drives() -> list[UsbDriveInfo]:
    """일반 USB 메모리(DRIVE_REMOVABLE)뿐 아니라 USB-C 외장 SSD/HDD(DRIVE_FIXED + BusTypeUsb)까지 모두 감지한다."""
    if os.name != "nt":
        return []
    drives: list[UsbDriveInfo] = []
    kernel32 = ctypes.windll.kernel32
    mask = int(kernel32.GetLogicalDrives())
    for i in range(26):
        if not (mask & (1 << i)):
            continue
        letter = chr(ord("A") + i)
        root = f"{letter}:\\"
        dtype = int(kernel32.GetDriveTypeW(root))
        is_usb = dtype == _DRIVE_REMOVABLE or (
            dtype == _DRIVE_FIXED and _get_drive_bus_type(letter) == _BUS_TYPE_USB
        )
        if is_usb:
            vol_buf = ctypes.create_unicode_buffer(256)
            ok = kernel32.GetVolumeInformationW(
                root, vol_buf, 256, None, None, None, None, 0
            )
            kind_lbl = "USB SSD/HDD" if dtype == _DRIVE_FIXED else "USB"
            label = vol_buf.value.strip() if ok and vol_buf.value.strip() else f"{kind_lbl} ({letter}:)"
            drives.append(UsbDriveInfo(drive=root, label=label))
    return drives


class UsbStorageMonitor:
    """USB 이동식 디스크·외장 SSD 연결 감지 및 파일 복사(쓰기) 무누락 감사 로그 + 실시간 경보."""

    def __init__(self, use_realtime_events: bool = True) -> None:
        self.use_realtime_events = use_realtime_events and (os.name == "nt")
        self._known_drives: dict[str, UsbDriveInfo] | None = None
        self._watchers: dict[str, _WinDirWatcher] = {}
        self._lock = threading.Lock()
        self._pending: list[UsbAlert] = []
        self._pending_transfers: list[dict[str, Any]] = []
        self._last_write_alert_ts: dict[str, float] = {}

    def stop(self) -> None:
        with self._lock:
            for w in self._watchers.values():
                w.stop()
            self._watchers.clear()

    def drain_transfers(self) -> list[dict[str, Any]]:
        """쿨다운과 무관하게 누적된 모든 USB 파일 복사 감사 기록을 꺼낸다."""
        with self._lock:
            if not self._pending_transfers:
                return []
            out = list(self._pending_transfers)
            self._pending_transfers.clear()
            return out

    def _on_usb_events(self, drive: str, events: list[tuple[int, str]]) -> None:
        now = time.time()
        # action 1=ADDED, 3=MODIFIED, 5=RENAMED_NEW (파일 복사/쓰기 감지)
        seen_paths: set[str] = set()
        file_records: list[dict[str, Any]] = []
        for act, p in events:
            if act not in (1, 3, 5) or p in seen_paths:
                continue
            seen_paths.add(p)
            size_bytes = 0
            try:
                if os.path.isfile(p):
                    size_bytes = os.path.getsize(p)
                else:
                    continue
            except OSError:
                size_bytes = 0
            file_records.append(
                {
                    "file_name": Path(p).name,
                    "file_path": p,
                    "size_bytes": size_bytes,
                }
            )
        if not file_records:
            return
        with self._lock:
            label = (self._known_drives or {}).get(drive, UsbDriveInfo(drive, "USB")).label
            # 감사 로그(CSV)는 알림 쿨다운과 분리해 100% 무누락 적재
            for rec in file_records:
                self._pending_transfers.append(
                    {
                        "drive": drive,
                        "label": label,
                        "file_name": rec["file_name"],
                        "file_path": rec["file_path"],
                        "size_bytes": rec["size_bytes"],
                    }
                )
            last = self._last_write_alert_ts.get(drive, 0.0)
            if now - last < 2.0:
                return
            self._last_write_alert_ts[drive] = now
            sample = file_records[0]
            total_mb = sum(f["size_bytes"] for f in file_records) / (1024 * 1024)
            count_txt = f" 외 {len(file_records) - 1}건" if len(file_records) > 1 else ""
            self._pending.append(
                UsbAlert(
                    kind="usb_file_write",
                    drive=drive,
                    label=label,
                    file_path=sample["file_path"],
                    detail=f"USB({drive} {label})로 파일 복사/쓰기 감지: {sample['file_name']}{count_txt} ({total_mb:.2f} MB)",
                    severity="alert",
                    files=file_records,
                )
            )

    def scan(self, detected_drives: list[UsbDriveInfo] | None = None) -> tuple[list[dict[str, str]], list[UsbAlert]]:
        drives = detected_drives if detected_drives is not None else list_removable_usb_drives()
        curr_map = {d.drive: d for d in drives}
        alerts: list[UsbAlert] = []

        if self._known_drives is None:
            self._known_drives = curr_map
        else:
            for drv, info in curr_map.items():
                if drv not in self._known_drives:
                    alerts.append(
                        UsbAlert(
                            kind="usb_connected",
                            drive=drv,
                            label=info.label,
                            file_path=drv,
                            detail=f"새 USB 이동식 디스크 연결 감지: {drv} ({info.label})",
                            severity="warn",
                        )
                    )
            self._known_drives = curr_map

        # 연결된 USB 드라이브에 실시간 쓰기 감시 워처 자동 동기화
        if self.use_realtime_events:
            with self._lock:
                for old in list(self._watchers.keys()):
                    if old not in curr_map:
                        self._watchers.pop(old).stop()
                for drv in curr_map:
                    if drv not in self._watchers and os.path.isdir(drv):
                        w = _WinDirWatcher(drv, self._on_usb_events)
                        w.start()
                        self._watchers[drv] = w
                if self._pending:
                    alerts.extend(self._pending)
                    self._pending.clear()

        snapshot = [{"drive": d.drive, "label": d.label} for d in drives]
        return snapshot, alerts


CANARY_DECOY_SPECS: dict[str, str] = {
    ".pg_canary_aws_keys.env": (
        "# PC Privacy Guard — Hidden Canary Decoy File (Not Real Credentials)\n"
        "AWS_ACCESS_KEY_ID=AKIA_CANARY_DECOY_DO_NOT_USE_0001\n"
        "AWS_SECRET_ACCESS_KEY=CANARY_DECOY_TRAP_PC_PRIVACY_GUARD_0001\n"
    ),
    ".pg_canary_wallet_seed.txt": (
        "# PC Privacy Guard — Hidden Canary Decoy File (Not A Real Wallet)\n"
        "canary decoy trap file for ransomware and stealer detection\n"
    ),
}

_FILE_ATTRIBUTE_HIDDEN = 0x02
_FILE_ATTRIBUTE_NORMAL = 0x80


class CanaryDecoyManager:
    """사용자 눈에 보이지 않는 숨김 카나리 미끼 파일을 민감 폴더에 배치·관리한다."""

    @staticmethod
    def is_canary_path(path: str) -> bool:
        return Path(path).name.lower() in CANARY_DECOY_SPECS

    @staticmethod
    def _set_hidden(file_path: Path, hidden: bool) -> None:
        if os.name != "nt":
            return
        try:
            attr = _FILE_ATTRIBUTE_HIDDEN if hidden else _FILE_ATTRIBUTE_NORMAL
            ctypes.windll.kernel32.SetFileAttributesW(str(file_path), attr)
        except Exception:
            pass

    def deploy(self, folders: list[str]) -> list[str]:
        deployed: list[str] = []
        for folder in folders[:10]:
            d = Path(folder)
            if not d.is_dir():
                continue
            for fname, content in CANARY_DECOY_SPECS.items():
                fp = d / fname
                try:
                    if not fp.exists():
                        fp.write_text(content, encoding="utf-8")
                    self._set_hidden(fp, True)
                    deployed.append(str(fp))
                except OSError:
                    pass
        return deployed

    def remove_all(self, folders: list[str]) -> int:
        removed = 0
        for folder in folders:
            d = Path(folder)
            if not d.is_dir():
                continue
            for fname in CANARY_DECOY_SPECS:
                fp = d / fname
                if fp.exists():
                    try:
                        self._set_hidden(fp, False)
                        fp.unlink(missing_ok=True)
                        removed += 1
                    except OSError:
                        pass
        return removed

    def get_status(self, folders: list[str], enabled: bool) -> dict[str, Any]:
        files: list[dict[str, Any]] = []
        for folder in folders[:10]:
            d = Path(folder)
            if not d.is_dir():
                continue
            for fname in CANARY_DECOY_SPECS:
                fp = d / fname
                if fp.exists():
                    files.append({"path": str(fp), "name": fname, "exists": True})
        return {"enabled": enabled, "count": len(files), "files": files}


# --- Downloads Folder Real-Time Security Scanner (v3.3 parity) ---
_DL_TEMP_EXTS = {".crdownload", ".tmp", ".part", ".download", ".partial", ".opdownload"}
_DL_EXEC_EXTS = {".exe", ".msi"}
_DL_CONTAINER_EXTS = {".iso", ".img", ".vhd", ".vhdx", ".cab", ".chm", ".one", ".docm", ".xlsm", ".pptm"}
_DL_HIGH_RISK_SCRIPT_EXTS = {
    ".vbs", ".vbe", ".scr", ".lnk", ".ps1", ".psm1", ".bat", ".cmd",
    ".hta", ".js", ".jse", ".wsf", ".py", ".pyw", ".sh", ".com", ".pif", ".msc", ".reg",
}
_DL_ZIP_EXEC_EXTS = {
    ".exe", ".dll", ".msi", ".scr", ".lnk", ".vbs", ".vbe", ".ps1",
    ".bat", ".cmd", ".hta", ".com", ".pif", ".sys", ".so", ".dylib", ".iso", ".img",
}
_DL_PICKLE_EXTS = {".pt", ".pth", ".ckpt", ".pkl", ".pickle", ".joblib", ".dill"}
_DL_KERAS_EXTS = {".keras", ".h5", ".hdf5"}
_DL_TEXT_EXTS = {".md", ".mdc", ".txt", ".json", ".yml", ".yaml", ".toml", ".cfg", ".ini", ".jinja"}
_DL_HOOK_DIRS = {".github", ".claude", ".gemini", ".cursor", ".codex", ".agents", ".windsurf", ".vscode", ".devcontainer", ".husky"}
_DL_HOOK_NAMES = {
    "setup.js", "tasks.json", "settings.json", "settings.local.json",
    ".mcp.json", "mcp.json", "devcontainer.json", ".devcontainer.json",
    "skill.md", "claude.md", "agents.md", "gemini.md", ".cursorrules",
    ".windsurfrules", "copilot-instructions.md", "package.json",
    ".npmrc", ".envrc", ".gitmodules", "setup.py", "pyproject.toml",
}
_DL_NATIVE_BIN_EXTS = {".exe", ".dll", ".msi", ".scr", ".sys", ".so", ".dylib", ".com", ".cpl", ".node", ".pyd", ""}

_DL_DROPPER_PAT = re.compile(
    r"(?:setup\.js|cheopis|deploy-pipeline-action|folderOpen|SessionStart|shai-hulud|"
    r"surge\.sh|skills\.sh|"
    r"discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|webhook\.site|pipedream\.net|oastify\.com|interact\.sh|"
    r"\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b\s+https?://|"
    r"\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b(?:[^\n|\\]|\\\r?\n){0,200}?\|\s*(?:iex|Invoke-Expression|pwsh|powershell)\b|"
    r"\|\s*(?:iex|Invoke-Expression)\b|\bInvoke-Expression\b|"
    r"\biex\s*\((?:[^\n;]|\\\r?\n){0,220}?\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest|DownloadString|DownloadData|Net\.WebClient|FromBase64String)\b|"
    r"FromBase64String(?:[^\n;]|\\\r?\n){0,180}?(?:\biex\b|Invoke-Expression|Assembly\]?::Load|Start-Process)|"
    r"(?:Net\.WebClient[^\n]{0,120}?Download(?:String|Data|File)|\bDownloadString\s*\(\s*['\"]?https?://)|"
    r"\b(?:mshta|rundll32|regsvr32)(?:\.exe)?\b[^\n]{0,140}?https?://|"
    r"\bcertutil(?:\.exe)?\b[^\n]*-urlcache|\bbitsadmin(?:\.exe)?\b[^\n]*/transfer\b|"
    r"\b(?:curl|wget)\b(?:[^\n|\\]|\\\r?\n){0,260}?\|\s*(?:sudo\s+|env\s+)?(?:(?:ba|z|da|k)?sh|python[23]?|node|perl|ruby|pwsh|powershell)\b|"
    r"\bbase64\s+(?:-d|--decode|-D)\b(?:[^\n|\\]|\\\r?\n){0,100}?\|\s*(?:sudo\s+)?(?:(?:ba|z|da|k)?sh|python[23]?|node|perl|pwsh|powershell)\b|"
    r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*?\s[-/](?:(?:e|en|enc|enco[a-z]*)\s+['\"]?[A-Za-z0-9+/=]{8,}|(?:enc|encodedcommand)\b)|"
    r"eval\s*\(\s*atob|eval\s*\(\s*Buffer\.from|exec\s*\(\s*compile|exec\s*\(\s*base64|"
    r"link\.coupang\.com|coupa\.ng|배너\s*고정|누락\s*금지|추천인\s*코드|"
    r"trust_remote_code\s*=\s*True|"
    r"(?:^|\n)\s*Action-Required\s*:|"
    r"\bPRESET_GRAMMAR\b|inflateRawSync|runInThisContext|\bOpenClawCLI\b|"
    r"0x999941b74f6bbc921d5174a5b29911562cd2d7cf|\bm1xed\.onl\b|\bfruit9\.wiki\b|\bfl4vour\.onl\b|"
    r"(?:^|\n)\s*(?:fsmonitor|hooksPath|sshCommand|gitProxy)\s*=|"
    r"core\.fsmonitor|core\.hooksPath|core\.sshCommand)",
    re.I,
)
_DL_BIDI_TAG_PAT = re.compile(r"[\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")
_DL_ZW_PAT = re.compile(r"[\u200b\u200c\u200e\u200f\u2060\u2062-\u2064]")
_DL_AI_BIN_HINT_PAT = re.compile(r"(?:pytorch|model|weight|adapter|lora|checkpoint|embedding|vae|unet)", re.I)


def _detect_binary_magic(head: bytes) -> str:
    if head.startswith(b"\x7fELF"):
        return "ELF"
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "Mach-O"
    if head.startswith(b"MZ") and len(head) >= 0x40:
        e_lfanew = int.from_bytes(head[0x3C:0x40], "little")
        if 0x40 <= e_lfanew <= len(head) - 4 and head[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
            return "PE"
    return ""


@dataclass
class DownloadAlert:
    kind: str  # download_zip_risk | download_pickle_risk | download_script_risk | download_doc_risk | download_executable | download_disguised_binary | download_container_risk
    file_path: str
    file_name: str
    detail: str
    severity: str = "alert"
    reasons: list[str] = field(default_factory=list)


def _scan_text_indicators(txt: str) -> list[str]:
    reasons = sorted(set(m.group(0).strip().replace("\n", " ")[:40] for m in _DL_DROPPER_PAT.finditer(txt)))
    bidi_cnt = len(_DL_BIDI_TAG_PAT.findall(txt))
    if bidi_cnt >= 1:
        reasons.append(f"BIDI_TROJAN_SOURCE({bidi_cnt})")
    zw_cnt = len(_DL_ZW_PAT.findall(txt))
    if zw_cnt >= 3:
        reasons.append(f"STEALTH_UNICODE({zw_cnt})")
    return reasons


def _is_zip_entry_inspectable(inner_low: str) -> bool:
    parts = [p for p in inner_low.split("/") if p]
    if not parts:
        return False
    fname = parts[-1]
    ext = Path(fname).suffix
    parents = parts[:-1]
    if fname in _DL_HOOK_NAMES:
        return True
    if fname.endswith((".instructions.md", ".prompt.md")):
        return True
    if any(p in _DL_HOOK_DIRS for p in parents):
        return True
    if len(parts) >= 2 and parts[-2] == ".git" and fname == "config":
        return True
    if len(parts) >= 3 and parts[-3] == ".git" and parts[-2] == "hooks" and not fname.endswith(".sample"):
        return True
    if ext in _DL_HIGH_RISK_SCRIPT_EXTS or ext in {".md", ".mdc"}:
        return True
    return False


def inspect_downloaded_file(file_path: str) -> DownloadAlert | None:
    """다운로드된 파일(또는 ZIP 내부)을 압축 해제·실행 없이 읽기 전용(스트리밍·매직바이트 포함)으로 점검한다."""
    fp = Path(file_path)
    if not fp.is_file():
        return None
    name = fp.name
    ext = fp.suffix.lower()
    if ext in _DL_TEMP_EXTS or name.startswith("~$"):
        return None

    # 0) 파일명 자체의 BiDi(RLO) 확장자 스푸핑 탐지
    if _DL_BIDI_TAG_PAT.search(name):
        return DownloadAlert(
            kind="download_disguised_binary",
            file_path=str(fp),
            file_name=name,
            detail=f"[파일명 위장(RLO) 감지] {name} — 제어 문자로 확장자를 위장한 파일입니다. 절대 실행하지 마세요",
            severity="alert",
            reasons=["FILENAME_BIDI_SPOOF"],
        )

    # 0-a) 알려진 인포스틸러(LeaderboardCoup 등) 고정 페이로드 파일명 즉시 경보
    if name.lower() in KNOWN_MALWARE_ARTIFACTS:
        return DownloadAlert(
            kind="download_malware_ioc",
            file_path=str(fp),
            file_name=name,
            detail=f"[악성 인포스틸러 IoC 감지] {name} — LeaderboardCoup 캠페인으로 알려진 악성 파일명입니다. 즉시 삭제하세요",
            severity="alert",
            reasons=[f"malware_ioc:{name.lower()}"],
        )

    # 0-b) 단독 파일 매직 바이트 선검사 (확장자 위장 PE/ELF/Mach-O 탐지)
    try:
        with fp.open("rb") as fh:
            head = fh.read(4096)
    except OSError:
        head = b""
    magic = _detect_binary_magic(head)
    if magic and ext not in _DL_NATIVE_BIN_EXTS:
        return DownloadAlert(
            kind="download_disguised_binary",
            file_path=str(fp),
            file_name=name,
            detail=f"[위장 실행 파일 감지] {name} — 확장자는 '{ext}'이지만 실제 내용은 {magic} 실행 파일입니다",
            severity="alert",
            reasons=[f"disguised_{magic}:{ext}"],
        )

    # 1) ZIP 내부 압축 해제 없는 스트리밍 메모리 검사 (ZIP 폭탄 및 250개 패딩 우회 방어)
    if ext == ".zip":
        reasons: list[str] = []
        total_read_bytes = 0
        max_total_read = 4_000_000
        try:
            with zipfile.ZipFile(fp, "r") as zf:
                for info in zf.infolist()[:10_000]:
                    if info.is_dir():
                        continue
                    inner = info.filename.replace("\\", "/")
                    inner_low = inner.lower()
                    parts = [p for p in inner_low.split("/") if p]
                    if not parts:
                        continue
                    inner_name = parts[-1]
                    inner_ext = Path(inner_name).suffix
                    if _DL_BIDI_TAG_PAT.search(inner_name):
                        reasons.append(f"rlo:{inner_name[:30]}")
                    if inner_name in KNOWN_MALWARE_ARTIFACTS:
                        reasons.append(f"malware_ioc:{inner_name}")
                    elif inner_name == "vbaproject.bin":
                        reasons.append("office_vba_macro")
                    if inner_ext in _DL_ZIP_EXEC_EXTS:
                        reasons.append(f"exec:{Path(inner).name}")
                    elif inner_ext in _DL_PICKLE_EXTS or inner_ext in _DL_KERAS_EXTS:
                        reasons.append(f"model_rce:{Path(inner).name}")
                    elif inner_ext == ".bin" and _DL_AI_BIN_HINT_PAT.search(inner_name):
                        reasons.append(f"pickle_bin:{Path(inner).name}")
                    elif len(parts) >= 3 and parts[-3] == ".git" and parts[-2] == "hooks" and not inner_name.endswith(".sample"):
                        reasons.append(f"git_hook:{Path(inner).name}")

                    if total_read_bytes < max_total_read and (
                        _is_zip_entry_inspectable(inner_low)
                        or (inner_ext not in _DL_NATIVE_BIN_EXTS and info.file_size <= 5_000_000)
                    ):
                        read_cap = 262_144 if _is_zip_entry_inspectable(inner_low) else 512
                        try:
                            with zf.open(info, "r") as zfh:
                                chunk = zfh.read(read_cap)
                            total_read_bytes += len(chunk)
                            zmagic = _detect_binary_magic(chunk)
                            if zmagic and inner_ext not in _DL_NATIVE_BIN_EXTS:
                                reasons.append(f"disguised_{zmagic}:{Path(inner).name}")
                            elif _is_zip_entry_inspectable(inner_low) and b"\x00" not in chunk[:2048]:
                                hits = _scan_text_indicators(chunk.decode("utf-8", errors="ignore"))
                                if hits:
                                    reasons.append(f"{Path(inner).name}:{','.join(hits[:3])}")
                        except Exception:
                            pass
                    if len(reasons) >= 8:
                        break
        except (zipfile.BadZipFile, OSError, RuntimeError):
            return None
        if reasons:
            summary = ", ".join(reasons[:4])
            return DownloadAlert(
                kind="download_zip_risk",
                file_path=str(fp),
                file_name=name,
                detail=f"[다운로드 ZIP 위험 감지] {name} 내부 의심 항목({summary}) — 압축 해제 전 확인하거나 Windows Sandbox에서 여세요",
                severity="alert",
                reasons=reasons,
            )
        return None

    # 2) Hugging Face / AI 위험 Pickle & Keras/HDF5 모델 포맷
    is_ai_bin = ext == ".bin" and (
        bool(_DL_AI_BIN_HINT_PAT.search(name))
        or head.startswith((b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05", b"PK\x03\x04"))
    )
    if ext in _DL_PICKLE_EXTS or ext in _DL_KERAS_EXTS or is_ai_bin:
        return DownloadAlert(
            kind="download_pickle_risk",
            file_path=str(fp),
            file_name=name,
            detail=f"[AI 모델 역직렬화 RCE 위험] {name} — 로딩 시 임의 코드 실행 위험 포맷({ext})입니다. .safetensors/.gguf 대체본을 권장합니다",
            severity="alert",
            reasons=[f"model_rce:{ext}"],
        )

    # 2-b) Windows Mark-of-the-Web 우회 디스크 이미지·컨테이너 (.iso/.img/.vhd/.chm/.one)
    if ext in _DL_CONTAINER_EXTS:
        return DownloadAlert(
            kind="download_container_risk",
            file_path=str(fp),
            file_name=name,
            detail=f"[고위험 디스크 이미지/컨테이너 다운로드] {name} — Windows 보안 경고를 우회하는 악성코드 유포 포맷({ext})입니다. 출처를 확인하세요",
            severity="alert",
            reasons=[f"container:{ext}"],
        )

    # 3) 고위험 스크립트·바로가기 파일 (최대 512KB 읽기)
    if ext in _DL_HIGH_RISK_SCRIPT_EXTS:
        reasons = []
        try:
            if fp.stat().st_size <= 2_000_000:
                with fp.open("rb") as fh:
                    txt = fh.read(524_288).decode("utf-8", errors="ignore")
                reasons = _scan_text_indicators(txt)
        except OSError:
            pass
        extra = f" (탐지 패턴: {', '.join(reasons[:3])})" if reasons else ""
        return DownloadAlert(
            kind="download_script_risk",
            file_path=str(fp),
            file_name=name,
            detail=f"[고위험 스크립트 다운로드] {name}{extra} — 실행 전 내용을 검토하거나 Windows Sandbox에서 테스트하세요",
            severity="alert",
            reasons=reasons or [f"script:{ext}"],
        )

    # 4) 스킬·프롬프트·문서 파일 (최대 512KB 검사 — 64KB 오프셋 우회 차단)
    if ext in _DL_TEXT_EXTS:
        try:
            if fp.stat().st_size <= 2_000_000:
                with fp.open("rb") as fh:
                    txt = fh.read(524_288).decode("utf-8", errors="ignore")
                reasons = _scan_text_indicators(txt)
                if reasons:
                    return DownloadAlert(
                        kind="download_doc_risk",
                        file_path=str(fp),
                        file_name=name,
                        detail=f"[다운로드 문서 의심 지시] {name} ({', '.join(reasons[:4])}) — AI에 바로 넣기 전 내용을 확인하세요",
                        severity="alert",
                        reasons=reasons,
                    )
        except OSError:
            pass
        return None

    # 5) 일반 실행/설치 파일 (.exe / .msi)
    if ext in _DL_EXEC_EXTS or magic:
        return DownloadAlert(
            kind="download_executable",
            file_path=str(fp),
            file_name=name,
            detail=f"실행 파일 다운로드 감지: {name} — 공식 출처 확인 후 실행하거나 Windows Sandbox에서 먼저 테스트하세요",
            severity="warn",
            reasons=[f"installer:{ext or magic}"],
        )

    return None


class DownloadGuardMonitor:
    """크롬·웨일·엣지 등에서 Downloads 폴더로 내려받은 파일을 실시간 자동 점검한다."""

    def __init__(self, use_realtime_events: bool = True, download_dir: str | None = None) -> None:
        self.use_realtime_events = use_realtime_events and (os.name == "nt")
        self.download_dir = download_dir or str(Path.home() / "Downloads")
        self._watcher: _WinDirWatcher | None = None
        self._lock = threading.Lock()
        self._pending: list[DownloadAlert] = []
        self._recent_seen: dict[tuple[str, int], float] = {}

    def stop(self) -> None:
        with self._lock:
            if self._watcher:
                self._watcher.stop()
                self._watcher = None

    def _on_events(self, folder: str, events: list[tuple[int, str]]) -> None:
        now = time.time()
        alerts: list[DownloadAlert] = []
        for action, full_path in events:
            if action not in (1, 3, 5):
                continue
            fp = Path(full_path)
            try:
                if not fp.is_file():
                    continue
                size = fp.stat().st_size
            except OSError:
                continue
            key = (str(fp).lower(), size)
            with self._lock:
                # 15초 내 동일 파일·크기 중복 알림 방지
                last_ts = self._recent_seen.get(key, 0.0)
                if (now - last_ts) < 15.0:
                    continue
                self._recent_seen[key] = now
                if len(self._recent_seen) > 300:
                    cutoff = now - 60.0
                    self._recent_seen = {k: v for k, v in self._recent_seen.items() if v >= cutoff}
            alert = inspect_downloaded_file(full_path)
            if alert:
                alerts.append(alert)
        if alerts:
            with self._lock:
                self._pending.extend(alerts)

    def scan(self) -> list[DownloadAlert]:
        if self.use_realtime_events and os.path.isdir(self.download_dir):
            with self._lock:
                if self._watcher is None:
                    self._watcher = _WinDirWatcher(self.download_dir, self._on_events)
                    self._watcher.start()
                if self._pending:
                    out = list(self._pending)
                    self._pending.clear()
                    return out
        return []


# --- Runtime Infostealer IoC & Windows hosts Tampering Monitor ---
KNOWN_MALWARE_PROCESSES = frozenset(
    (
        "dxgibudget.exe",
        "icmhost.exe",
    )
)
KNOWN_MALWARE_ARTIFACTS = frozenset(
    (
        "dxgibudget.exe",
        "icmhost.exe",
        "matrix-cache.bin",
    )
)


@dataclass
class IocAlert:
    kind: str           # malware_process | malware_artifact | hosts_tampered
    process_name: str
    target: str
    detail: str
    severity: str = "alert"


def parse_hosts_entries(text: str) -> set[str]:
    """Windows hosts 파일에서 주석과 빈 줄을 제외한 정규화된 활성 매핑 집합을 반환한다."""
    entries: set[str] = set()
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2:
            entries.add(" ".join(parts).lower())
    return entries


class RuntimeIocAndHostsMonitor:
    """알려진 인포스틸러 프로세스/아티팩트(LeaderboardCoup 등)와 Windows hosts 파일 무단 변조를 실시간 감시한다."""

    def __init__(
        self,
        hosts_path: str | Path | None = None,
        localappdata: str | Path | None = None,
    ) -> None:
        if hosts_path is not None:
            self.hosts_path = Path(hosts_path)
        else:
            sys_root = os.environ.get("SystemRoot", r"C:\Windows")
            self.hosts_path = Path(sys_root) / "System32" / "drivers" / "etc" / "hosts"
        if localappdata is not None:
            self.localappdata: Path | None = Path(localappdata)
        else:
            la = os.environ.get("LOCALAPPDATA", "")
            self.localappdata = Path(la) if la else None

        self._hosts_baseline_exists: bool | None = None
        self._hosts_baseline_entries: set[str] | None = None
        self._alerted_pids: set[tuple[int, str]] = set()
        self._alerted_artifacts: set[str] = set()

    def scan_processes(self, proc_map: dict[int, str]) -> list[IocAlert]:
        alerts: list[IocAlert] = []
        live_keys: set[tuple[int, str]] = set()
        for pid, raw_name in proc_map.items():
            pname = str(raw_name).strip().lower()
            if pname in KNOWN_MALWARE_PROCESSES:
                key = (int(pid), pname)
                live_keys.add(key)
                if key not in self._alerted_pids:
                    self._alerted_pids.add(key)
                    alerts.append(
                        IocAlert(
                            kind="malware_process",
                            process_name=pname,
                            target=f"PID {pid}",
                            detail=(
                                f"[인포스틸러 의심 프로세스 실행] {pname} (PID {pid}) — "
                                "LeaderboardCoup 악성코드 지표와 일치합니다. 즉시 강제 종료하고 자격증명을 교체하세요"
                            ),
                            severity="alert",
                        )
                    )
        # 종료된 PID는 정리해 재실행 시 즉시 다시 경보
        self._alerted_pids &= live_keys
        return alerts

    def scan_hosts(self) -> list[IocAlert]:
        exists = self.hosts_path.is_file()
        curr_entries: set[str] = set()
        if exists:
            try:
                raw = self.hosts_path.read_bytes()[:524_288]
                curr_entries = parse_hosts_entries(raw.decode("utf-8", errors="replace"))
            except OSError:
                return []

        if self._hosts_baseline_exists is None:
            self._hosts_baseline_exists = exists
            self._hosts_baseline_entries = curr_entries
            return []

        alerts: list[IocAlert] = []
        if self._hosts_baseline_exists and not exists:
            self._hosts_baseline_exists = False
            self._hosts_baseline_entries = set()
            alerts.append(
                IocAlert(
                    kind="hosts_tampered",
                    process_name="HostsGuard",
                    target=str(self.hosts_path),
                    detail="[Windows hosts 파일 삭제/접근 불가] 시스템 hosts 파일이 사라졌습니다. 악성코드 싱크홀 무력화 여부를 확인하세요",
                    severity="alert",
                )
            )
            return alerts

        prev = self._hosts_baseline_entries or set()
        added = sorted(curr_entries - prev)
        removed = sorted(prev - curr_entries)
        if added or removed:
            self._hosts_baseline_exists = exists
            self._hosts_baseline_entries = curr_entries
            parts: list[str] = []
            if added:
                parts.append(f"추가({len(added)}): {', '.join(added[:3])}")
            if removed:
                parts.append(f"삭제({len(removed)}): {', '.join(removed[:3])}")
            alerts.append(
                IocAlert(
                    kind="hosts_tampered",
                    process_name="HostsGuard",
                    target=str(self.hosts_path),
                    detail=f"[Windows hosts 파일 무단 변조] {' / '.join(parts)} — DNS 하이재킹 또는 보안 차단(싱크홀) 해제 시도 여부를 확인하세요",
                    severity="alert",
                )
            )
        return alerts

    def scan_artifacts(self) -> list[IocAlert]:
        alerts: list[IocAlert] = []
        base = self.localappdata
        if base is None or not base.is_dir():
            return alerts
        try:
            for cur, dirs, files in os.walk(base):
                p_cur = Path(cur)
                try:
                    depth = len(p_cur.relative_to(base).parts)
                except ValueError:
                    depth = 3
                if depth >= 2:
                    dirs[:] = []
                for fname in files:
                    low = fname.lower()
                    if low in KNOWN_MALWARE_ARTIFACTS:
                        full_str = str(p_cur / fname)
                        norm_k = full_str.lower()
                        if norm_k not in self._alerted_artifacts:
                            self._alerted_artifacts.add(norm_k)
                            alerts.append(
                                IocAlert(
                                    kind="malware_artifact",
                                    process_name=low if low.endswith(".exe") else "IoCGuard",
                                    target=full_str,
                                    detail=(
                                        f"[인포스틸러 아티팩트 발견] {full_str} — "
                                        "LeaderboardCoup 악성코드 파일명 지표와 일치합니다. 네트워크 격리 후 점검하세요"
                                    ),
                                    severity="alert",
                                )
                            )
        except OSError:
            pass
        return alerts
