from __future__ import annotations

import subprocess
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .monitors import is_public_ip
from .storage import normalize_app_name, normalize_domain

SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
SUSPICIOUS_CLI_TOKENS = (
    "-enc",
    "-encodedcommand",
    "frombase64string",
    "invoke-webrequest",
    "downloadstring",
    "mshta",
    "certutil -urlcache",
)


@dataclass
class SysmonEvent:
    record_id: int
    event_id: int               # 1=ProcessCreate, 3=NetworkConnect, 11=FileCreate
    process_name: str
    process_path: str
    target: str
    detail: str
    severity: str               # info | warn | alert
    category: str               # sysmon_net | sysmon_proc | sysmon_file
    domain: str = ""


def parse_sysmon_events_xml(xml_text: str) -> list[SysmonEvent]:
    """wevtutil qe /f:xml 출력(<Events> 또는 개별 <Event> 나열)을 파싱한다."""
    raw = (xml_text or "").strip()
    if not raw:
        return []
    wrapped = raw if raw.startswith("<Events") else f"<Events>{raw}</Events>"
    try:
        root = ET.fromstring(wrapped)
    except ET.ParseError:
        return []

    events: list[SysmonEvent] = []
    for ev in root.iter():
        if not ev.tag.endswith("Event"):
            continue
        event_id = 0
        record_id = 0
        data_map: dict[str, str] = {}

        for child in ev.iter():
            tag = child.tag.rsplit("}", 1)[-1]
            if tag == "EventID" and (child.text or "").isdigit():
                event_id = int(child.text or "0")
            elif tag == "EventRecordID" and (child.text or "").isdigit():
                record_id = int(child.text or "0")
            elif tag == "Data":
                name = child.attrib.get("Name", "")
                if name:
                    data_map[name] = (child.text or "").strip()

        if event_id not in (1, 3, 11) or record_id <= 0:
            continue

        image = data_map.get("Image", "")
        proc_name = normalize_app_name(image) or "unknown"

        if event_id == 3:
            # 커널급 네트워크 연결 (0.1초 초단기 TCP/UDP 포함)
            dst_ip = data_map.get("DestinationIp", "")
            if not is_public_ip(dst_ip):
                continue
            dst_port = data_map.get("DestinationPort", "")
            dst_host = normalize_domain(data_map.get("DestinationHostname", ""))
            proto = (data_map.get("Protocol", "tcp") or "tcp").upper()
            target = f"{dst_host or dst_ip}:{dst_port}"
            events.append(
                SysmonEvent(
                    record_id=record_id,
                    event_id=3,
                    process_name=proc_name,
                    process_path=image,
                    target=target,
                    detail=f"[Sysmon {proto}] 외부 연결 감지: {target} ({dst_ip})",
                    severity="warn",
                    category="network",
                    domain=dst_host,
                )
            )
        elif event_id == 1:
            # 의심스러운 숨은 스크립트·인코딩 명령 실행 탐지
            cmd = data_map.get("CommandLine", "")
            low_cmd = cmd.lower()
            if any(tok in low_cmd for tok in SUSPICIOUS_CLI_TOKENS):
                events.append(
                    SysmonEvent(
                        record_id=record_id,
                        event_id=1,
                        process_name=proc_name,
                        process_path=image,
                        target=proc_name,
                        detail=f"[Sysmon 실행 경보] 의심 명령 실행: {cmd[:180]}",
                        severity="alert",
                        category="startup",
                    )
                )
        elif event_id == 11:
            # 파일 생성 (압축파일·민감 키 파일)
            target_file = data_map.get("TargetFilename", "")
            ext = Path(target_file).suffix.lower()
            if ext in (".zip", ".7z", ".rar", ".env", ".pem", ".key"):
                events.append(
                    SysmonEvent(
                        record_id=record_id,
                        event_id=11,
                        process_name=proc_name,
                        process_path=image,
                        target=target_file,
                        detail=f"[Sysmon 파일 생성] {proc_name} → {Path(target_file).name}",
                        severity="warn" if ext in (".zip", ".7z", ".rar") else "alert",
                        category="file",
                    )
                )

    return sorted(events, key=lambda x: x.record_id)


class SysmonMonitor:
    """Microsoft Sysmon 이벤트 로그 실시간 연동 (미설치 시 부하 없이 자동 비활성)."""

    def __init__(self) -> None:
        self._installed: bool = False
        self._last_check_ts: float = 0.0
        self._last_record_id: int = 0
        self._initialized: bool = False

    def check_installed(self, force: bool = False) -> bool:
        now = time.time()
        if not force and (now - self._last_check_ts) < 30.0:
            return self._installed
        self._last_check_ts = now
        try:
            proc = subprocess.run(
                ["wevtutil", "gli", SYSMON_CHANNEL],
                capture_output=True,
                text=True,
                encoding="cp949",
                errors="replace",
                timeout=3,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            self._installed = proc.returncode == 0
        except Exception:
            self._installed = False
        return self._installed

    def get_status(self) -> dict[str, Any]:
        installed = self.check_installed()
        return {
            "installed": installed,
            "channel": SYSMON_CHANNEL,
            "last_record_id": self._last_record_id,
        }

    def poll_new_events(self) -> list[SysmonEvent]:
        if not self.check_installed():
            return []
        try:
            proc = subprocess.run(
                ["wevtutil", "qe", SYSMON_CHANNEL, "/f:xml", "/rd:true", "/c:25"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=4,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if proc.returncode != 0:
                return []
        except Exception:
            return []

        parsed = parse_sysmon_events_xml(proc.stdout or "")
        if not parsed:
            return []

        max_id = max(e.record_id for e in parsed)
        if not self._initialized:
            # 최초 스캔에서는 기준 record_id만 확보 (과거 로그 폭주 방지)
            self._last_record_id = max_id
            self._initialized = True
            return []

        fresh = [e for e in parsed if e.record_id > self._last_record_id]
        if max_id > self._last_record_id:
            self._last_record_id = max_id
        return fresh
