from __future__ import annotations

import ipaddress
import os
import re
import socket
import subprocess
import time
from dataclasses import dataclass
from typing import Any

from .storage import normalize_app_name, normalize_domain

try:
    import winreg
except ImportError:  # pragma: no cover
    winreg = None  # type: ignore[assignment]


BROWSER_PROCESSES = {
    "chrome.exe",
    "msedge.exe",
    "brave.exe",
    "whale.exe",
    "firefox.exe",
    "opera.exe",
    "vivaldi.exe",
    "arc.exe",
}

CONSENT_BASE = r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"


@dataclass
class DeviceUsage:
    device: str  # "mic" | "camera"
    process_name: str
    process_path: str
    is_packaged: bool
    started_at_filetime: int
    browser_domain: str = ""
    browser_domain_verified: bool = False  # True일 때만 허용 웹(Whitelist) 자동 통과 허용
    browser_title: str = ""

    @property
    def key(self) -> str:
        return f"{self.device}:{self.process_name}:{self.browser_domain}"


@dataclass
class NetworkConnection:
    pid: int
    process_name: str
    local_addr: str
    remote_ip: str
    remote_port: int
    remote_host: str = ""
    state: str = "ESTABLISHED"
    proto: str = "TCP"

    @property
    def key(self) -> str:
        return f"{self.proto}:{self.process_name}:{self.remote_ip}:{self.remote_port}"


def parse_nonpackaged_subkey(subkey_name: str) -> tuple[str, str]:
    """Windows ConsentStore NonPackaged 하위 키('C:#Program Files#...#app.exe')를 경로와 앱명으로 변환."""
    path = subkey_name.replace("#", "\\")
    name = normalize_app_name(path)
    return name, path


def is_private_lan_ip(ip_str: str) -> bool:
    """사내망(LAN) 사설 IP 여부 판별 (루프백·링크로컬·멀티캐스트 제외)."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return (
        ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_multicast
        and not ip.is_unspecified
    )


LAN_SENSITIVE_PORTS = {
    22: "SSH",
    139: "NetBIOS",
    445: "SMB(파일공유)",
    3389: "RDP(원격데스크톱)",
    5900: "VNC",
    5985: "WinRM",
    5986: "WinRM-HTTPS",
}


def parse_lan_inbound_connections(
    stdout: str,
    *,
    proc_map: dict[int, str],
) -> list[NetworkConnection]:
    """netstat -ano -p TCP 출력에서 사내망(LAN) 다른 PC가 내 PC 리스닝/공유 포트로 접속한 인바운드 연결을 추출한다."""
    listening_ports: set[int] = set(LAN_SENSITIVE_PORTS.keys())
    lines = stdout.splitlines()
    # 1) 현재 내 PC가 열고 있는 LISTENING 포트 수집
    for raw_line in lines:
        parts = raw_line.split()
        if len(parts) >= 4 and parts[0].upper() == "TCP" and parts[3].upper() == "LISTENING":
            _, lport = _split_endpoint(parts[1])
            if lport > 0:
                listening_ports.add(lport)

    # 2) 사내 사설 IP에서 내 PC 리스닝 포트로 ESTABLISHED 연결된 인바운드 추출
    conns: list[NetworkConnection] = []
    seen: set[str] = set()
    for raw_line in lines:
        parts = raw_line.split()
        if len(parts) < 5 or parts[0].upper() != "TCP":
            continue
        local_ep, remote_ep, state, pid_str = parts[1], parts[2], parts[3], parts[4]
        if state.upper() != "ESTABLISHED" or not pid_str.isdigit():
            continue
        local_ip, local_port = _split_endpoint(local_ep)
        remote_ip, remote_port = _split_endpoint(remote_ep)
        if not remote_ip or not is_private_lan_ip(remote_ip):
            continue
        # 자기 자신 IP와의 내부 연결 제외
        if remote_ip == local_ip:
            continue
        if local_port not in listening_ports:
            continue
        pid = int(pid_str)
        proc_name = proc_map.get(pid, f"pid-{pid}")
        dedup = f"LAN:{remote_ip}:{local_port}:{pid}"
        if dedup in seen:
            continue
        seen.add(dedup)
        svc = LAN_SENSITIVE_PORTS.get(local_port, f"Port {local_port}")
        conns.append(
            NetworkConnection(
                pid=pid,
                process_name=proc_name,
                local_addr=f"{local_ip}:{local_port}",
                remote_ip=remote_ip,
                remote_port=local_port,
                remote_host=svc,
                state="LAN_INBOUND",
                proto="LAN",
            )
        )
    return conns


def is_public_ip(ip_str: str) -> bool:
    """공인 외부 IP 여부 판별 (로컬/사설/멀티캐스트 제외)."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_reserved
    )


def extract_domain_from_url_only(url_text: str) -> str:
    """실제 주소창 URL 문자열에서만 도메인을 엄격하게 추출한다 (제목 스푸핑 방어)."""
    if not url_text:
        return ""
    url_match = re.search(
        r"(?:https?://)?([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)(?::\d+)?(?:/|\s|$)",
        url_text.strip(),
    )
    if url_match:
        cand = normalize_domain(url_match.group(1))
        if "." in cand and not cand.endswith((".exe", ".dll")):
            return cand
    return ""


def extract_domain_from_title_or_url(text: str) -> str:
    """표시용 힌트 추출 (허용 웹 Whitelist 자동 통과에는 사용하지 않음)."""
    if not text:
        return ""
    strict = extract_domain_from_url_only(text)
    if strict:
        return strict

    lower = text.lower()
    title_hints = {
        "chatgpt": "chatgpt.com",
        "gemini": "gemini.google.com",
        "claude": "claude.ai",
        "discord": "discord.com",
        "google meet": "meet.google.com",
        "zoom": "zoom.us",
        "youtube": "youtube.com",
        "twitch": "twitch.tv",
        "chzzk": "chzzk.naver.com",
        "치지직": "chzzk.naver.com",
        "soop": "sooplive.co.kr",
        "slack": "slack.com",
        "teams": "teams.microsoft.com",
        "figma": "figma.com",
        "perplexity": "perplexity.ai",
    }
    for kw, dom in title_hints.items():
        if kw in lower:
            return dom
    return ""


def parse_browser_context_output(
    stdout: str,
    *,
    browser_processes: set[str] = BROWSER_PROCESSES,
) -> tuple[str, bool, str]:
    """PowerShell UIAutomation 출력에서 (domain, verified_from_url, window_title)를 엄격 파싱한다.

    보안 불변식:
    - 포그라운드 창 소유 프로세스가 실제 브라우저(BROWSER_PROCESSES)가 아니면 verified=False
    - 웹페이지 본문(ControlType::Document) 내부 <input>에서 읽은 값은 절대 verified=True 불가
    """
    proc_name = ""
    title = ""
    url = ""
    is_doc_child = False
    for line in (stdout or "").splitlines():
        if line.startswith("PROC="):
            proc_name = line[5:].strip().lower()
        elif line.startswith("TITLE="):
            title = line[6:].strip()
        elif line.startswith("URL="):
            url = line[4:].strip()
        elif line.startswith("IS_DOC_CHILD="):
            is_doc_child = line[13:].strip() == "1"

    if proc_name not in browser_processes:
        return ("", False, "")

    url_domain = extract_domain_from_url_only(url)
    if url_domain and not is_doc_child:
        return (url_domain, True, title)

    hint_domain = extract_domain_from_title_or_url(title)
    return (hint_domain, False, title)


class BrowserContextResolver:
    """브라우저가 마이크/카메라를 쓸 때 현재 활성 탭의 실제 주소창 URL/제목을 조회한다."""

    def __init__(self) -> None:
        self._last_check = 0.0
        self._cached: tuple[str, bool, str] = ("", False, "")

    def get_active_browser_context(self) -> tuple[str, bool, str]:
        """(domain, verified_from_url, window_title) 반환. 실패 시 ('', False, '')."""
        now = time.time()
        if now - self._last_check < 1.5:
            return self._cached

        ps_script = r"""
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
Add-Type @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public class WinFg {
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowText(IntPtr hWnd, StringBuilder text, int count);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);
}
"@
$hwnd = [WinFg]::GetForegroundWindow()
$fgPid = [uint32]0
[void][WinFg]::GetWindowThreadProcessId($hwnd, [ref]$fgPid)
$procName = ""
try {
    $p = Get-Process -Id $fgPid -ErrorAction SilentlyContinue
    if ($p) { $procName = ($p.ProcessName + ".exe").ToLower() }
} catch {}
$browsers = @('chrome.exe','msedge.exe','brave.exe','whale.exe','firefox.exe','opera.exe','vivaldi.exe','arc.exe')
$sb = New-Object System.Text.StringBuilder 512
[void][WinFg]::GetWindowText($hwnd, $sb, 512)
$title = $sb.ToString()
$url = ""
$isDocChild = "0"
if ($browsers -contains $procName) {
    try {
        $el = [System.Windows.Automation.AutomationElement]::FromHandle($hwnd)
        if ($el -ne $null) {
            $walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
            $cond = New-Object System.Windows.Automation.PropertyCondition(
                [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
                [System.Windows.Automation.ControlType]::Edit
            )
            $edits = $el.FindAll([System.Windows.Automation.TreeScope]::Descendants, $cond)
            foreach ($e in $edits) {
                try {
                    # 웹 본문(ControlType::Document) 내부 <input> 스푸핑 제외
                    $cur = $walker.GetParent($e)
                    $inDoc = $false
                    $depth = 0
                    while ($cur -ne $null -and $depth -lt 20) {
                        if ($cur.Current.ControlType -eq [System.Windows.Automation.ControlType]::Document) {
                            $inDoc = $true
                            break
                        }
                        if ($cur -eq $el) { break }
                        $cur = $walker.GetParent($cur)
                        $depth++
                    }
                    if ($inDoc) { continue }
                    $ename = [string]$e.Current.Name
                    $eak = [string]$e.Current.AccessKey
                    $eaid = [string]$e.Current.AutomationId
                    $isAddrBar = ($eak -match 'Ctrl\+L') -or ($eaid -match 'urlbar|address|omnibox|view_1022') -or ($ename -match '(?i)address|search bar|주소|검색창|アドレス|地址|direcci')
                    if (-not $isAddrBar) { continue }
                    $vp = $e.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
                    $val = $vp.Current.Value
                    if ($val -and ($val -match '\.' -or $val -match '^https?://')) {
                        $url = $val
                        $isDocChild = "0"
                        break
                    }
                } catch {}
            }
        }
    } catch {}
}
Write-Output ("PROC=" + $procName)
Write-Output ("TITLE=" + $title)
Write-Output ("URL=" + $url)
Write-Output ("IS_DOC_CHILD=" + $isDocChild)
"""
        stdout = ""
        try:
            proc = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    ps_script,
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=3,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            stdout = proc.stdout or ""
        except Exception:
            pass

        self._cached = parse_browser_context_output(stdout)
        self._last_check = now
        return self._cached


class DeviceConsentMonitor:
    """Windows CapabilityAccessManager 레지스트리로 마이크·카메라 실시간 사용 앱을 감지한다."""

    DEVICE_KEYS = {
        "mic": "microphone",
        "camera": "webcam",
    }

    def __init__(self, browser_resolver: BrowserContextResolver | None = None) -> None:
        self.browser_resolver = browser_resolver or BrowserContextResolver()

    def scan_active(self, device: str) -> list[DeviceUsage]:
        if winreg is None or device not in self.DEVICE_KEYS:
            return []
        reg_leaf = self.DEVICE_KEYS[device]
        base_path = f"{CONSENT_BASE}\\{reg_leaf}"
        results: list[DeviceUsage] = []

        # 1) NonPackaged (일반 Win32 / 게임 / 데스크톱 앱 / 브라우저)
        np_path = f"{base_path}\\NonPackaged"
        results.extend(self._scan_branch(device, np_path, is_packaged=False))

        # 2) Packaged (MS Store / UWP 앱)
        results.extend(self._scan_branch(device, base_path, is_packaged=True))

        # 브라우저가 활성화되어 있으면 현재 활성 탭 도메인 보강
        for item in results:
            if item.process_name in BROWSER_PROCESSES:
                dom, verified, title = self.browser_resolver.get_active_browser_context()
                item.browser_domain = dom
                item.browser_domain_verified = verified
                item.browser_title = title
        return results

    def _scan_branch(
        self, device: str, reg_path: str, *, is_packaged: bool
    ) -> list[DeviceUsage]:
        found: list[DeviceUsage] = []
        try:
            root = winreg.OpenKey(winreg.HKEY_CURRENT_USER, reg_path)
        except OSError:
            return found

        with root:
            subkey_count = winreg.QueryInfoKey(root)[0]
            for idx in range(subkey_count):
                try:
                    sub_name = winreg.EnumKey(root, idx)
                except OSError:
                    continue
                if is_packaged and sub_name.lower() == "nonpackaged":
                    continue
                try:
                    with winreg.OpenKey(root, sub_name) as sub:
                        start_ts = self._read_qword(sub, "LastUsedTimeStart")
                        stop_ts = self._read_qword(sub, "LastUsedTimeStop")
                        if start_ts > 0 and stop_ts == 0:
                            if is_packaged:
                                app_name = sub_name.split("_", 1)[0].lower()
                                app_path = f"UWP:{sub_name}"
                            else:
                                app_name, app_path = parse_nonpackaged_subkey(sub_name)
                            found.append(
                                DeviceUsage(
                                    device=device,
                                    process_name=app_name,
                                    process_path=app_path,
                                    is_packaged=is_packaged,
                                    started_at_filetime=start_ts,
                                )
                            )
                except OSError:
                    continue
        return found

    @staticmethod
    def _read_qword(key: Any, value_name: str) -> int:
        try:
            val, _ = winreg.QueryValueEx(key, value_name)
            return int(val)
        except OSError:
            return 0


class NetworkMonitor:
    """netstat + 프로세스 매핑 + DNS 캐시로 외부 아웃바운드 TCP 연결을 추적한다."""

    def __init__(self) -> None:
        self._dns_cache: dict[str, str] = {}
        self._proc_cache: dict[int, str] = {}
        self._proc_cache_ts = 0.0

    def _refresh_process_map(self) -> dict[int, str]:
        now = time.time()
        if now - self._proc_cache_ts < 4.0 and self._proc_cache:
            return self._proc_cache
        mapping: dict[int, str] = {}
        try:
            proc = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                encoding="cp949",
                errors="replace",
                timeout=4,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            for line in (proc.stdout or "").splitlines():
                parts = [p.strip().strip('"') for p in line.split('","')]
                if len(parts) >= 2 and parts[1].isdigit():
                    mapping[int(parts[1])] = parts[0].lower()
        except Exception:
            pass
        self._proc_cache = mapping
        self._proc_cache_ts = now
        return mapping

    def _resolve_host(self, ip: str) -> str:
        if ip in self._dns_cache:
            return self._dns_cache[ip]
        # DNS 역조회는 느릴 수 있으므로 짧은 타임아웃으로 캐시
        host = ""
        old_timeout = socket.getdefaulttimeout()
        try:
            socket.setdefaulttimeout(0.3)
            host = normalize_domain(socket.gethostbyaddr(ip)[0])
        except Exception:
            host = ""
        finally:
            socket.setdefaulttimeout(old_timeout)
        if len(self._dns_cache) > 500:
            self._dns_cache.clear()
        self._dns_cache[ip] = host
        return host

    def scan_external_connections(self, resolve_dns: bool = False) -> list[NetworkConnection]:
        proc_map = self._refresh_process_map()
        conns: list[NetworkConnection] = []
        try:
            proc_tcp = subprocess.run(
                ["netstat", "-ano", "-p", "TCP"],
                capture_output=True,
                text=True,
                encoding="cp949",
                errors="replace",
                timeout=4,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            conns.extend(
                parse_netstat_output(
                    proc_tcp.stdout or "",
                    proc_map=proc_map,
                    host_resolver=self._resolve_host if resolve_dns else None,
                )
            )
        except Exception:
            pass

        # UDP 활성 엔드포인트 (QUIC/HTTP3, WebRTC 등)
        try:
            proc_udp = subprocess.run(
                ["netstat", "-ano", "-p", "UDP"],
                capture_output=True,
                text=True,
                encoding="cp949",
                errors="replace",
                timeout=4,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            conns.extend(
                parse_netstat_udp_output(
                    proc_udp.stdout or "",
                    proc_map=proc_map,
                )
            )
        except Exception:
            pass

        return conns

    def scan_lan_inbound(self) -> list[NetworkConnection]:
        """사내망(LAN) 다른 PC에서 내 PC로 들어오는 인바운드 TCP 연결을 스캔한다."""
        proc_map = self._refresh_process_map()
        try:
            proc_tcp = subprocess.run(
                ["netstat", "-ano", "-p", "TCP"],
                capture_output=True,
                text=True,
                encoding="cp949",
                errors="replace",
                timeout=4,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            return parse_lan_inbound_connections(proc_tcp.stdout or "", proc_map=proc_map)
        except Exception:
            return []

    def scan_exposed_dev_ports(self) -> list[NetworkConnection]:
        """내 PC의 개발·AI·DB 서버 포트가 127.0.0.1이 아닌 0.0.0.0/[::]로 외부 개방됐는지 스캔한다."""
        proc_map = self._refresh_process_map()
        try:
            proc_all = subprocess.run(
                ["netstat", "-ano"],
                capture_output=True,
                text=True,
                encoding="cp949",
                errors="replace",
                timeout=4,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            return parse_exposed_listening_ports(proc_all.stdout or "", proc_map=proc_map)
        except Exception:
            return []


EXPOSED_DEV_AI_PORTS: dict[int, str] = {
    3000: "Node/Next Dev",
    3001: "Node Dev",
    3306: "MySQL",
    4173: "Vite Preview",
    5173: "Vite Dev",
    5174: "Vite Dev",
    5432: "PostgreSQL",
    6379: "Redis",
    7860: "Gradio/WebUI",
    8000: "FastAPI/vLLM",
    8080: "Dev Web/Proxy",
    8188: "ComfyUI",
    8888: "Jupyter",
    11434: "Ollama AI",
    27017: "MongoDB",
    30000: "SGLang AI",
}


DEV_RUNTIME_PROCS = {
    "python.exe",
    "pythonw.exe",
    "python3.exe",
    "node.exe",
    "deno.exe",
    "bun.exe",
    "ruby.exe",
    "php.exe",
    "java.exe",
    "javaw.exe",
    "ollama.exe",
    "uvicorn.exe",
    "caddy.exe",
    "nginx.exe",
    "httpd.exe",
    "go.exe",
    "cargo.exe",
}


def parse_exposed_listening_ports(
    stdout: str,
    *,
    proc_map: dict[int, str],
) -> list[NetworkConnection]:
    """netstat -ano 출력에서 0.0.0.0 또는 [::]로 외부 개방된 개발·AI·DB 및 임의 개발 런타임 LISTENING 포트를 추출한다."""
    exposed: list[NetworkConnection] = []
    seen: set[str] = set()
    for raw_line in stdout.splitlines():
        parts = raw_line.split()
        if len(parts) < 5 or parts[0].upper() != "TCP":
            continue
        local_ep, state, pid_str = parts[1], parts[3], parts[4]
        if state.upper() != "LISTENING" or not pid_str.isdigit():
            continue
        local_ip, local_port = _split_endpoint(local_ep)
        if local_ip not in ("0.0.0.0", "::", "[::]"):
            continue
        pid = int(pid_str)
        if pid <= 4:
            continue
        proc_name = proc_map.get(pid, f"pid-{pid}")
        if local_port in EXPOSED_DEV_AI_PORTS:
            svc_label = EXPOSED_DEV_AI_PORTS[local_port]
        elif (
            proc_name in DEV_RUNTIME_PROCS
            and 1024 <= local_port < 49152
        ):
            svc_label = f"Exposed Runtime (:{local_port})"
        else:
            continue
        bind_host = "[::]" if ":" in local_ip else "0.0.0.0"
        dedup = f"EXPOSED:{pid}:{bind_host}:{local_port}"
        if dedup in seen:
            continue
        seen.add(dedup)
        exposed.append(
            NetworkConnection(
                pid=pid,
                process_name=proc_name,
                local_addr=local_ep,
                remote_ip=bind_host,
                remote_port=local_port,
                remote_host=svc_label,
                state="EXPOSED_LISTEN",
                proto="TCP",
            )
        )
    return exposed


def parse_netstat_udp_output(
    stdout: str,
    *,
    proc_map: dict[int, str],
) -> list[NetworkConnection]:
    """netstat -ano -p UDP 출력에서 활성 UDP 소켓(비시스템 프로세스)을 추출한다."""
    conns: list[NetworkConnection] = []
    seen: set[str] = set()
    for raw_line in stdout.splitlines():
        parts = raw_line.split()
        if len(parts) < 4 or parts[0].upper() != "UDP":
            continue
        local_ep, remote_ep, pid_str = parts[1], parts[2], parts[3]
        if not pid_str.isdigit():
            continue
        pid = int(pid_str)
        proc_name = proc_map.get(pid, f"pid-{pid}")
        if proc_name in SYSTEM_NOISE_PROCS or pid <= 4:
            continue
        remote_ip, remote_port = _split_endpoint(remote_ep)
        # UDP 원격이 공인 IP인 경우 또는 Chrome/Discord 등 QUIC/WebRTC 포트 바인딩
        if remote_ip and is_public_ip(remote_ip):
            dedup = f"UDP:{pid}:{remote_ip}:{remote_port}"
            if dedup in seen:
                continue
            seen.add(dedup)
            conns.append(
                NetworkConnection(
                    pid=pid,
                    process_name=proc_name,
                    local_addr=local_ep,
                    remote_ip=remote_ip,
                    remote_port=remote_port,
                    state="UDP",
                    proto="UDP",
                )
            )
    return conns


def parse_netstat_output(
    stdout: str,
    *,
    proc_map: dict[int, str],
    host_resolver: Any | None = None,
) -> list[NetworkConnection]:
    """netstat -ano -p TCP 출력에서 ESTABLISHED 외부 공인 IP 연결만 추출한다."""
    conns: list[NetworkConnection] = []
    seen: set[str] = set()
    for raw_line in stdout.splitlines():
        parts = raw_line.split()
        if len(parts) < 5 or parts[0].upper() != "TCP":
            continue
        local_ep, remote_ep, state, pid_str = parts[1], parts[2], parts[3], parts[4]
        if state.upper() != "ESTABLISHED" or not pid_str.isdigit():
            continue
        remote_ip, remote_port = _split_endpoint(remote_ep)
        if not remote_ip or not is_public_ip(remote_ip):
            continue
        pid = int(pid_str)
        proc_name = proc_map.get(pid, f"pid-{pid}")
        dedup = f"{pid}:{remote_ip}:{remote_port}"
        if dedup in seen:
            continue
        seen.add(dedup)
        host = host_resolver(remote_ip) if host_resolver else ""
        conns.append(
            NetworkConnection(
                pid=pid,
                process_name=proc_name,
                local_addr=local_ep,
                remote_ip=remote_ip,
                remote_port=remote_port,
                remote_host=host,
                state=state,
            )
        )
    return conns


def _split_endpoint(ep: str) -> tuple[str, int]:
    ep = ep.strip()
    if ep.startswith("["):
        # IPv6 [addr]:port
        if "]:" not in ep:
            return "", 0
        ip_part, port_part = ep[1:].rsplit("]:", 1)
    else:
        if ":" not in ep:
            return "", 0
        ip_part, port_part = ep.rsplit(":", 1)
    if not port_part.isdigit():
        return "", 0
    return ip_part, int(port_part)


SYSTEM_NOISE_PROCS = {
    "system",
    "system idle process",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "fontdrvhost.exe",
    "dwm.exe",
    "conhost.exe",
    "runtimebroker.exe",
    "searchhost.exe",
    "taskhostw.exe",
    "sihost.exe",
    "ctfmon.exe",
    "dllhost.exe",
    "backgroundtaskhost.exe",
    "audiodg.exe",
    "spoolsv.exe",
    "memory compression",
}


def list_candidate_apps() -> list[dict[str, Any]]:
    """현재 실행 중인 앱 + Windows 마이크/카메라 이력 앱 목록을 드롭다운용으로 반환한다."""
    items: dict[str, dict[str, Any]] = {}

    # 1) 현재 실행 중인 프로세스 (tasklist)
    try:
        proc = subprocess.run(
            ["tasklist", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            encoding="cp949",
            errors="replace",
            timeout=4,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        for line in (proc.stdout or "").splitlines():
            parts = [p.strip().strip('"') for p in line.split('","')]
            if len(parts) >= 2 and parts[0]:
                raw_name = parts[0]
                norm = normalize_app_name(raw_name)
                if not norm or norm in SYSTEM_NOISE_PROCS:
                    continue
                if norm not in items:
                    display = raw_name[:-4] if raw_name.lower().endswith(".exe") else raw_name
                    items[norm] = {
                        "name": norm,
                        "display_name": display,
                        "source": "실행 중",
                        "running": True,
                    }
    except Exception:
        pass

    # 2) Windows 마이크/카메라 NonPackaged 사용 이력 앱
    if winreg is not None:
        for leaf in ("microphone", "webcam"):
            np_path = f"{CONSENT_BASE}\\{leaf}\\NonPackaged"
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, np_path) as root:
                    count = winreg.QueryInfoKey(root)[0]
                    for idx in range(count):
                        try:
                            sub_name = winreg.EnumKey(root, idx)
                        except OSError:
                            continue
                        norm, _ = parse_nonpackaged_subkey(sub_name)
                        if not norm or norm in SYSTEM_NOISE_PROCS:
                            continue
                        if norm in items:
                            items[norm]["source"] = "실행 중 · 마이크/캠 이력"
                        else:
                            display = norm[:-4] if norm.endswith(".exe") else norm
                            items[norm] = {
                                "name": norm,
                                "display_name": display,
                                "source": "마이크/캠 이력",
                                "running": False,
                            }
            except OSError:
                continue

    return sorted(
        items.values(),
        key=lambda x: (not x["running"], x["name"]),
    )
