from __future__ import annotations

import ctypes
import os
import struct
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass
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
                # 노이즈 경로(캐시/임시) 제외
                low = full_path.lower()
                if any(x in low for x in ("\\node_modules\\", "\\.git\\", "\\__pycache__\\")):
                    continue
                dq.append(now)
                fname = Path(full_path).name.lower()
                # 카나리 미끼 파일 변조·삭제·이름변경은 오탐 0% 최고 등급 즉시 경보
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
                # action: 1=ADDED, 2=REMOVED, 3=MODIFIED, 4=RENAMED_OLD, 5=RENAMED_NEW
                if action in (1, 3, 5):
                    ext = Path(full_path).suffix.lower()
                    if ext in ARCHIVE_EXTS:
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


class StartupPersistenceMonitor:
    """Windows 시작프로그램(Run/RunOnce 레지스트리 + Startup 폴더) 변조를 감시한다."""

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
                key_label = f"{hive_name}\\{path.rsplit('\\', 1)[-1]}"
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

        appdata = os.environ.get("APPDATA", "")
        if appdata:
            startup_dir = Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
            dir_entries: dict[str, str] = {}
            if startup_dir.is_dir():
                try:
                    for item in startup_dir.iterdir():
                        dir_entries[item.name] = str(item)
                except OSError:
                    pass
            state["StartupFolder"] = dir_entries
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
                if name == "PCPrivacyGuard":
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


def list_removable_usb_drives() -> list[UsbDriveInfo]:
    """Windows GetLogicalDrives + GetDriveTypeW로 현재 연결된 USB 이동식 드라이브 목록을 반환한다."""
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
        if dtype == _DRIVE_REMOVABLE:
            vol_buf = ctypes.create_unicode_buffer(256)
            ok = kernel32.GetVolumeInformationW(
                root, vol_buf, 256, None, None, None, None, 0
            )
            label = vol_buf.value.strip() if ok and vol_buf.value.strip() else f"USB ({letter}:)"
            drives.append(UsbDriveInfo(drive=root, label=label))
    return drives


class UsbStorageMonitor:
    """USB 이동식 디스크 연결 감지 및 USB로의 파일 복사(쓰기) 실시간 감시."""

    def __init__(self, use_realtime_events: bool = True) -> None:
        self.use_realtime_events = use_realtime_events and (os.name == "nt")
        self._known_drives: dict[str, UsbDriveInfo] | None = None
        self._watchers: dict[str, _WinDirWatcher] = {}
        self._lock = threading.Lock()
        self._pending: list[UsbAlert] = []
        self._last_write_alert_ts: dict[str, float] = {}

    def stop(self) -> None:
        with self._lock:
            for w in self._watchers.values():
                w.stop()
            self._watchers.clear()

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
                    # 디렉터리 자체 변경 이벤트는 건너뜀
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
            last = self._last_write_alert_ts.get(drive, 0.0)
            if now - last < 2.0:
                return
            self._last_write_alert_ts[drive] = now
            sample = file_records[0]
            total_mb = sum(f["size_bytes"] for f in file_records) / (1024 * 1024)
            count_txt = f" 외 {len(file_records) - 1}건" if len(file_records) > 1 else ""
            label = (self._known_drives or {}).get(drive, UsbDriveInfo(drive, "USB")).label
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
        for folder in folders[:3]:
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
        for folder in folders[:3]:
            d = Path(folder)
            if not d.is_dir():
                continue
            for fname in CANARY_DECOY_SPECS:
                fp = d / fname
                if fp.exists():
                    files.append({"path": str(fp), "name": fname, "exists": True})
        return {"enabled": enabled, "count": len(files), "files": files}
