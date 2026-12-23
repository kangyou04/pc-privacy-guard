from __future__ import annotations

from contextlib import contextmanager
import ctypes
import hashlib
import hmac
import os
import secrets
import sqlite3
import struct
import threading
import time
from pathlib import Path
from typing import Any, Iterator


def _pbkdf2_sha256_win_bcrypt(password: bytes, salt: bytes, iterations: int = 120_000, dklen: int = 32) -> bytes:
    """Windows 기본 내장 bcrypt.dll(CNG)로 OpenSSL 없이 PBKDF2-HMAC-SHA256을 계산한다."""
    bcrypt = ctypes.windll.bcrypt
    alg_handle = ctypes.c_void_p()
    status = bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(alg_handle), "SHA256", None, 0x00000008)
    if status != 0:
        raise OSError(f"BCryptOpenAlgorithmProvider failed: 0x{status & 0xFFFFFFFF:08x}")
    try:
        out = (ctypes.c_ubyte * dklen)()
        st2 = bcrypt.BCryptDeriveKeyPBKDF2(
            alg_handle,
            password,
            len(password),
            salt,
            len(salt),
            ctypes.c_uint64(iterations),
            out,
            dklen,
            0,
        )
        if st2 != 0:
            raise OSError(f"BCryptDeriveKeyPBKDF2 failed: 0x{st2 & 0xFFFFFFFF:08x}")
        return bytes(out)
    finally:
        bcrypt.BCryptCloseAlgorithmProvider(alg_handle, 0)


def _pbkdf2_sha256(password: bytes, salt: bytes, iterations: int = 120_000, dklen: int = 32) -> bytes:
    """PBKDF2-HMAC-SHA256 (OpenSSL hashlib 우선, 슬림 Windows EXE에서는 bcrypt.dll 네이티브 사용)."""
    fn = getattr(hashlib, "pbkdf2_hmac", None)
    if callable(fn):
        return fn("sha256", password, salt, iterations, dklen)
    if os.name == "nt":
        return _pbkdf2_sha256_win_bcrypt(password, salt, iterations, dklen)
    blocks = (dklen + 31) // 32
    derived = bytearray()
    for blk_idx in range(1, blocks + 1):
        u = hmac.new(password, salt + struct.pack(">I", blk_idx), hashlib.sha256).digest()
        acc = bytearray(u)
        for _ in range(1, iterations):
            u = hmac.new(password, u, hashlib.sha256).digest()
            for j in range(32):
                acc[j] ^= u[j]
        derived.extend(acc)
    return bytes(derived[:dklen])


DEFAULT_ALLOWED_APPS: list[dict[str, Any]] = [
    # 기본은 비워 두되 사용자가 한 번의 클릭으로 추가할 수 있도록 함
]

DEFAULT_ALLOWED_WEBS: list[dict[str, Any]] = [
    # 사용자가 대시보드에서 ChatGPT, Gemini, Discord 웹 등을 추가 가능
]


class GuardStorage:
    """SQLite 기반 이벤트 로그 및 허용 앱/웹 규칙 저장소."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    category TEXT NOT NULL,         -- mic | camera | network | action
                    severity TEXT NOT NULL,         -- info | warn | alert
                    process_name TEXT NOT NULL,
                    process_path TEXT DEFAULT '',
                    pid INTEGER DEFAULT 0,
                    target TEXT DEFAULT '',         -- remote IP:port 또는 브라우저 도메인
                    detail TEXT DEFAULT '',
                    suppressed INTEGER DEFAULT 0,   -- 1이면 허용 규칙으로 알림 생략됨
                    matched_rule TEXT DEFAULT ''
                );

                CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);

                CREATE TABLE IF NOT EXISTS allowed_apps (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,      -- 소문자 정규화 프로세스명 (예: discord.exe)
                    display_name TEXT NOT NULL,
                    allow_mic INTEGER DEFAULT 1,
                    allow_camera INTEGER DEFAULT 0,
                    allow_network INTEGER DEFAULT 1,
                    note TEXT DEFAULT '',
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS allowed_webs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    domain TEXT NOT NULL UNIQUE,    -- 소문자 도메인 (예: chatgpt.com)
                    allow_mic INTEGER DEFAULT 1,
                    allow_camera INTEGER DEFAULT 0,
                    allow_network INTEGER DEFAULT 1,
                    note TEXT DEFAULT '',
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS watched_folders (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    path TEXT NOT NULL UNIQUE,
                    label TEXT DEFAULT '',
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS allowed_lan_ips (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip TEXT NOT NULL UNIQUE,
                    label TEXT DEFAULT '',
                    note TEXT DEFAULT '',
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS usb_transfers (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    drive TEXT NOT NULL,
                    drive_label TEXT DEFAULT '',
                    file_name TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    size_bytes INTEGER DEFAULT 0,
                    approved INTEGER DEFAULT 0,
                    approval_reason TEXT DEFAULT ''
                );

                CREATE INDEX IF NOT EXISTS idx_usb_transfers_ts ON usb_transfers(ts DESC);
                """
            )
            defaults = {
                "toast_enabled": "1",
                "monitor_mic": "1",
                "monitor_camera": "1",
                "monitor_network": "1",
                "monitor_files": "1",
                "monitor_startup": "1",
                "upload_alert_mb": "20",
                "poll_interval_sec": "2",
                "language": "ko",
                "usb_admin_pin_hash": "",
                "usb_approved_until": "0",
                "usb_approved_reason": "",
                "alert_center_popup": "0",
                "canary_enabled": "1",
                "monitor_downloads": "1",
            }
            for k, v in defaults.items():
                conn.execute(
                    "INSERT OR IGNORE INTO settings(key, value) VALUES (?, ?)",
                    (k, v),
                )
            # 최초 실행 시 기본 민감 폴더 자동 등록 (존재하는 폴더만)
            row_cnt = conn.execute("SELECT COUNT(*) FROM watched_folders").fetchone()[0]
            if row_cnt == 0:
                home = Path.home()
                default_dirs = [
                    (home / "Desktop", "바탕화면"),
                    (home / "Documents", "문서"),
                    (home / ".ssh", "SSH 키 폴더"),
                ]
                now = time.time()
                for dpath, dlabel in default_dirs:
                    if dpath.is_dir():
                        conn.execute(
                            "INSERT OR IGNORE INTO watched_folders(path, label, created_at) VALUES (?, ?, ?)",
                            (str(dpath), dlabel, now),
                        )

    # --- Settings ---
    PUBLIC_SETTING_KEYS = {
        "toast_enabled",
        "monitor_mic",
        "monitor_camera",
        "monitor_network",
        "monitor_files",
        "monitor_startup",
        "upload_alert_mb",
        "poll_interval_sec",
        "language",
        "alert_center_popup",
        "canary_enabled",
        "monitor_downloads",
    }
    INTERNAL_SETTING_KEYS = {
        "usb_admin_pin_hash",
        "usb_approved_until",
        "usb_approved_reason",
    }

    def get_settings(self) -> dict[str, str]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT key, value FROM settings").fetchall()
            return {r["key"]: r["value"] for r in rows}

    def get_public_settings(self) -> dict[str, str]:
        return {k: v for k, v in self.get_settings().items() if k != "usb_admin_pin_hash"}

    def update_settings(self, updates: dict[str, Any], *, allow_internal: bool = False) -> dict[str, str]:
        allowed_keys = self.PUBLIC_SETTING_KEYS | (self.INTERNAL_SETTING_KEYS if allow_internal else set())
        with self._lock, self._connect() as conn:
            for k, v in updates.items():
                if k in allowed_keys:
                    conn.execute(
                        "INSERT INTO settings(key, value) VALUES (?, ?) "
                        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (k, str(v)),
                    )
        return self.get_public_settings() if not allow_internal else self.get_settings()

    # --- Events ---
    def add_event(
        self,
        *,
        category: str,
        severity: str,
        process_name: str,
        process_path: str = "",
        pid: int = 0,
        target: str = "",
        detail: str = "",
        suppressed: bool = False,
        matched_rule: str = "",
    ) -> int:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO events(
                    ts, category, severity, process_name, process_path,
                    pid, target, detail, suppressed, matched_rule
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    time.time(),
                    category,
                    severity,
                    process_name,
                    process_path,
                    int(pid or 0),
                    target,
                    detail,
                    1 if suppressed else 0,
                    matched_rule,
                ),
            )
            # 최근 2000건 유지
            conn.execute(
                """
                DELETE FROM events
                WHERE id NOT IN (
                    SELECT id FROM events ORDER BY id DESC LIMIT 2000
                )
                """
            )
            return int(cur.lastrowid or 0)

    def list_events(
        self,
        limit: int = 100,
        category: str | None = None,
        include_suppressed: bool = True,
    ) -> list[dict[str, Any]]:
        clauses = []
        params: list[Any] = []
        if category and category != "all":
            clauses.append("category = ?")
            params.append(category)
        if not include_suppressed:
            clauses.append("suppressed = 0")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(limit, 500)))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM events {where} ORDER BY id DESC LIMIT ?",
                params,
            ).fetchall()
            return [dict(r) for r in rows]

    def clear_events(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM events")

    # --- Allowed Apps ---
    def list_allowed_apps(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM allowed_apps ORDER BY created_at DESC, id DESC"
            ).fetchall()
            return [dict(r) for r in rows]

    def upsert_allowed_app(
        self,
        *,
        name: str,
        display_name: str = "",
        allow_mic: bool = True,
        allow_camera: bool = False,
        allow_network: bool = True,
        note: str = "",
    ) -> dict[str, Any]:
        norm = normalize_app_name(name)
        if not norm:
            raise ValueError("앱 이름(예: discord.exe)을 입력해 주세요.")
        disp = display_name.strip() or norm
        now = time.time()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO allowed_apps(
                    name, display_name, allow_mic, allow_camera, allow_network, note, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    display_name=excluded.display_name,
                    allow_mic=excluded.allow_mic,
                    allow_camera=excluded.allow_camera,
                    allow_network=excluded.allow_network,
                    note=excluded.note
                """,
                (
                    norm,
                    disp,
                    1 if allow_mic else 0,
                    1 if allow_camera else 0,
                    1 if allow_network else 0,
                    note.strip(),
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM allowed_apps WHERE name = ?", (norm,)
            ).fetchone()
            return dict(row)

    def delete_allowed_app(self, app_id: int) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM allowed_apps WHERE id = ?", (app_id,))
            return cur.rowcount > 0

    # --- Allowed Webs ---
    def list_allowed_webs(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM allowed_webs ORDER BY created_at DESC, id DESC"
            ).fetchall()
            return [dict(r) for r in rows]

    def upsert_allowed_web(
        self,
        *,
        domain: str,
        allow_mic: bool = True,
        allow_camera: bool = False,
        allow_network: bool = True,
        note: str = "",
    ) -> dict[str, Any]:
        norm = normalize_domain(domain)
        if not norm:
            raise ValueError("웹 도메인(예: chatgpt.com)을 입력해 주세요.")
        now = time.time()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO allowed_webs(
                    domain, allow_mic, allow_camera, allow_network, note, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(domain) DO UPDATE SET
                    allow_mic=excluded.allow_mic,
                    allow_camera=excluded.allow_camera,
                    allow_network=excluded.allow_network,
                    note=excluded.note
                """,
                (
                    norm,
                    1 if allow_mic else 0,
                    1 if allow_camera else 0,
                    1 if allow_network else 0,
                    note.strip(),
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM allowed_webs WHERE domain = ?", (norm,)
            ).fetchone()
            return dict(row)

    def delete_allowed_web(self, web_id: int) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM allowed_webs WHERE id = ?", (web_id,))
            return cur.rowcount > 0

    # --- Watched Folders ---
    def list_watched_folders(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM watched_folders ORDER BY id ASC"
            ).fetchall()
            result = []
            for r in rows:
                d = dict(r)
                d["exists"] = os.path.isdir(d["path"])
                result.append(d)
            return result

    def add_watched_folder(self, path: str, label: str = "") -> dict[str, Any]:
        raw = (path or "").strip().strip('"').strip("'")
        if not raw:
            raise ValueError("감시할 폴더 경로를 입력해 주세요.")
        norm = os.path.normpath(os.path.expandvars(os.path.expanduser(raw)))
        if not os.path.isdir(norm):
            raise ValueError(f"존재하지 않는 폴더입니다: {norm}")
        lbl = label.strip() or Path(norm).name or norm
        now = time.time()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO watched_folders(path, label, created_at)
                VALUES (?, ?, ?)
                ON CONFLICT(path) DO UPDATE SET label=excluded.label
                """,
                (norm, lbl, now),
            )
            row = conn.execute(
                "SELECT * FROM watched_folders WHERE path = ?", (norm,)
            ).fetchone()
            d = dict(row)
            d["exists"] = True
            return d

    def delete_watched_folder(self, folder_id: int) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM watched_folders WHERE id = ?", (folder_id,))
            return cur.rowcount > 0

    # --- Allowed LAN IPs ---
    def list_allowed_lan_ips(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM allowed_lan_ips ORDER BY created_at DESC, id DESC"
            ).fetchall()
            return [dict(r) for r in rows]

    def upsert_allowed_lan_ip(
        self, *, ip: str, label: str = "", note: str = ""
    ) -> dict[str, Any]:
        import ipaddress

        clean = (ip or "").strip()
        try:
            parsed = ipaddress.ip_address(clean)
        except ValueError:
            raise ValueError("올바른 IP 주소를 입력해 주세요 (예: 192.168.10.5).")
        if not parsed.is_private or parsed.is_loopback:
            raise ValueError("사내망 사설 IP(192.168.x.x, 10.x.x.x, 172.16~31.x.x)만 등록할 수 있습니다.")
        norm = str(parsed)
        lbl = label.strip() or norm
        now = time.time()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO allowed_lan_ips(ip, label, note, created_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    label=excluded.label,
                    note=excluded.note
                """,
                (norm, lbl, note.strip(), now),
            )
            row = conn.execute(
                "SELECT * FROM allowed_lan_ips WHERE ip = ?", (norm,)
            ).fetchone()
            return dict(row)

    def delete_allowed_lan_ip(self, ip_id: int) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM allowed_lan_ips WHERE id = ?", (ip_id,))
            return cur.rowcount > 0

    # --- USB Admin PIN (PBKDF2-HMAC-SHA256) ---
    def has_usb_admin_pin(self) -> bool:
        return bool(self.get_settings().get("usb_admin_pin_hash", "").strip())

    def set_usb_admin_pin(self, pin: str) -> None:
        clean = (pin or "").strip()
        if len(clean) < 4 or len(clean) > 32:
            raise ValueError("관리자 PIN은 4~32자로 입력해 주세요.")
        salt = secrets.token_hex(16)
        dk = _pbkdf2_sha256(clean.encode("utf-8"), salt.encode("ascii"), 120_000).hex()
        self.update_settings({"usb_admin_pin_hash": f"{salt}:{dk}"}, allow_internal=True)

    def verify_usb_admin_pin(self, pin: str) -> bool:
        stored = self.get_settings().get("usb_admin_pin_hash", "").strip()
        if ":" not in stored:
            return False
        salt, expected = stored.split(":", 1)
        dk = _pbkdf2_sha256((pin or "").strip().encode("utf-8"), salt.encode("ascii"), 120_000).hex()
        return secrets.compare_digest(dk, expected)

    def get_usb_approval_state(self) -> dict[str, Any]:
        st = self.get_settings()
        try:
            until = float(st.get("usb_approved_until", "0") or "0")
        except ValueError:
            until = 0.0
        now = time.time()
        approved = until > now
        return {
            "has_pin": self.has_usb_admin_pin(),
            "approved": approved,
            "approved_until": until if approved else 0.0,
            "remaining_sec": max(0, int(until - now)) if approved else 0,
            "reason": st.get("usb_approved_reason", "") if approved else "",
        }

    # --- USB Transfer Audit Log ---
    def add_usb_transfer(
        self,
        *,
        drive: str,
        drive_label: str,
        file_name: str,
        file_path: str,
        size_bytes: int,
        approved: bool,
        approval_reason: str = "",
    ) -> int:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO usb_transfers(
                    ts, drive, drive_label, file_name, file_path,
                    size_bytes, approved, approval_reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    time.time(),
                    drive,
                    drive_label,
                    file_name,
                    file_path,
                    max(0, int(size_bytes or 0)),
                    1 if approved else 0,
                    approval_reason.strip(),
                ),
            )
            conn.execute(
                """
                DELETE FROM usb_transfers
                WHERE id NOT IN (
                    SELECT id FROM usb_transfers ORDER BY id DESC LIMIT 1000
                )
                """
            )
            return int(cur.lastrowid or 0)

    def list_usb_transfers(self, limit: int = 150) -> list[dict[str, Any]]:
        lim = max(1, min(int(limit), 500))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM usb_transfers ORDER BY id DESC LIMIT ?", (lim,)
            ).fetchall()
            return [dict(r) for r in rows]

    def clear_usb_transfers(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM usb_transfers")


def normalize_app_name(raw: str) -> str:
    """경로 또는 파일명에서 소문자 실행 파일명을 추출한다."""
    s = (raw or "").strip().strip('"').strip("'")
    if not s:
        return ""
    s = s.replace("/", "\\")
    if "\\" in s:
        s = s.rsplit("\\", 1)[-1]
    return s.lower()


def normalize_domain(raw: str) -> str:
    """URL 또는 도메인 문자열에서 정규화된 호스트명(소문자)을 추출한다."""
    s = (raw or "").strip().lower()
    if not s:
        return ""
    for prefix in ("https://", "http://", "wss://", "ws://"):
        if s.startswith(prefix):
            s = s[len(prefix) :]
            break
    s = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if ":" in s:
        s = s.split(":", 1)[0]
    if s.startswith("www."):
        s = s[4:]
    return s.strip(".")
