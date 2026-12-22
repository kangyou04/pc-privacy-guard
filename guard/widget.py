from __future__ import annotations

import argparse
import ctypes
import json
import sys
import tkinter as tk
from tkinter import messagebox, simpledialog
import webbrowser
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

BASE_DIR = (
    Path(sys.executable).resolve().parent
    if getattr(sys, "frozen", False)
    else Path(__file__).resolve().parent.parent
)
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from guard.i18n import get_widget_strings, normalize_lang
from guard.monitors import BROWSER_PROCESSES
from guard.tray import open_dashboard_window, read_session_token

_ERROR_ALREADY_EXISTS = 183


def _acquire_widget_mutex() -> int | None:
    if sys.platform != "win32":
        return 1
    k32 = ctypes.windll.kernel32
    k32.CreateMutexW.restype = ctypes.c_void_p
    h = k32.CreateMutexW(None, False, "Local\\PCPrivacyGuard_Widget")
    if not h:
        return 1
    if k32.GetLastError() == _ERROR_ALREADY_EXISTS:
        k32.CloseHandle(ctypes.c_void_p(h))
        return None
    return int(h)


def _enable_hidpi() -> None:
    """Windows 고해상도(HiDPI) 배율에서 위젯 폰트가 흐릿하게 뭉개지는 현상을 방지한다."""
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


class PrivacyGuardWidget:
    """Windows 우측 하단 작업표시줄 위에 띄우는 초경량 실시간 보안 미니 위젯.
    - 커맨드라인 대신 로컬 세션 파일에서 CSRF 토큰 로드
    - 서버 종료 시 좀비로 남지 않고 자동 종료
    - 5개 언어(ko/en/ja/zh/es) 실시간 동기화
    - 이상 감지 시 전체 레드 깜빡임 + [확인] 클릭 시 즉시 조치 팝업
    """

    def __init__(self, url: str = "http://127.0.0.1:8765") -> None:
        _enable_hidpi()
        self.base_url = url.rstrip("/")
        self.lang = "ko"
        self.s = get_widget_strings(self.lang)
        self._conn_failures = 0

        self.root = tk.Tk()
        self.root.title("PC Privacy Guard Widget")
        self.root.overrideredirect(True)
        self.topmost = True
        self.root.attributes("-topmost", True)
        self.root.attributes("-alpha", 0.95)

        self.width = 326
        self.height = 104
        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()
        x = max(10, sw - self.width - 14)
        y = max(10, sh - self.height - 58)
        self.root.geometry(f"{self.width}x{self.height}+{x}+{y}")

        self._drag_x = 0
        self._drag_y = 0

        self._alert_active = False
        self._blink_phase = False
        self._current_alert_sig = ""
        self._acked_alert_sig = ""
        self._alert_center_popup = False
        self._auto_popped_sig = ""
        self._alert_target_proc = ""
        self._alert_target_path = ""
        self._alert_category = ""
        self._alert_summary = ""
        self._alert_detail = ""
        self._dialog: tk.Toplevel | None = None

        self.outer = tk.Frame(self.root, bg="#30363d", padx=2, pady=2)
        self.outer.pack(fill="both", expand=True)

        self.inner = tk.Frame(self.outer, bg="#0d1117", padx=10, pady=7)
        self.inner.pack(fill="both", expand=True)

        self.top = tk.Frame(self.inner, bg="#0d1117")
        self.top.pack(fill="x")

        self.dot = tk.Label(self.top, text="●", fg="#3fb950", bg="#0d1117", font=("Segoe UI", 10, "bold"))
        self.dot.pack(side="left")

        self.title_lbl = tk.Label(
            self.top,
            text=" PC Privacy Guard",
            fg="#e6edf3",
            bg="#0d1117",
            font=("Segoe UI", 9, "bold"),
        )
        self.title_lbl.pack(side="left")

        self.btn_close = tk.Button(
            self.top,
            text="×",
            command=self._minimize_to_tray,
            bg="#0d1117",
            fg="#8b949e",
            activebackground="#21262d",
            activeforeground="#ffffff",
            bd=0,
            font=("Segoe UI", 10, "bold"),
            cursor="hand2",
            padx=4,
        )
        self.btn_close.pack(side="right")

        self.btn_pin = tk.Button(
            self.top,
            text=self.s["pin"],
            command=self._toggle_topmost,
            bg="#1f2630",
            fg="#58a6ff",
            activebackground="#30363d",
            activeforeground="#ffffff",
            bd=0,
            font=("Malgun Gothic", 8),
            cursor="hand2",
            padx=5,
            pady=1,
        )
        self.btn_pin.pack(side="right", padx=(0, 4))

        self.btn_open = tk.Button(
            self.top,
            text=self.s["dashboard"],
            command=lambda: open_dashboard_window(f"{self.base_url}/"),
            bg="#1f2630",
            fg="#e6edf3",
            activebackground="#388bfd",
            activeforeground="#ffffff",
            bd=0,
            font=("Malgun Gothic", 8),
            cursor="hand2",
            padx=6,
            pady=1,
        )
        self.btn_open.pack(side="right", padx=(0, 4))

        self.btn_ack = tk.Button(
            self.top,
            text=self.s["ack"],
            command=self._ack_alert,
            bg="#ffffff",
            fg="#991b1b",
            activebackground="#fee2e2",
            activeforeground="#7f1d1d",
            bd=0,
            font=("Malgun Gothic", 8, "bold"),
            cursor="hand2",
            padx=6,
            pady=1,
        )
        self.btn_kill = tk.Button(
            self.top,
            text=self.s["kill"],
            command=self._kill_alert_target,
            bg="#fef08a",
            fg="#7f1d1d",
            activebackground="#fde047",
            activeforeground="#450a0a",
            bd=0,
            font=("Malgun Gothic", 8, "bold"),
            cursor="hand2",
            padx=6,
            pady=1,
        )

        self.grid_frame = tk.Frame(self.inner, bg="#0d1117")
        self.grid_frame.pack(fill="x", pady=(6, 2))
        for i in range(4):
            self.grid_frame.columnconfigure(i, weight=1)

        self._metric_boxes: list[tuple[tk.Frame, tk.Label, tk.Label]] = []
        self._cap_mic, self.lbl_mic = self._make_metric(self.grid_frame, 0, self.s["mic"], "0")
        self._cap_cam, self.lbl_cam = self._make_metric(self.grid_frame, 1, self.s["cam"], "0")
        self._cap_net, self.lbl_net = self._make_metric(self.grid_frame, 2, self.s["net"], "0")
        self._cap_up, self.lbl_up = self._make_metric(self.grid_frame, 3, self.s["up"], "0 MB")

        self.status_lbl = tk.Label(
            self.inner,
            text=self.s["safe"],
            fg="#8b949e",
            bg="#0d1117",
            font=("Malgun Gothic", 8),
            anchor="w",
        )
        self.status_lbl.pack(fill="x", pady=(2, 0))

        for w in (self.inner, self.top, self.dot, self.title_lbl, self.grid_frame, self.status_lbl):
            w.bind("<ButtonPress-1>", self._start_drag)
            w.bind("<B1-Motion>", self._on_drag)

        self._poll()
        self._blink_tick()

    def _make_metric(
        self, parent: tk.Frame, col: int, label: str, init_val: str
    ) -> tuple[tk.Label, tk.Label]:
        box = tk.Frame(parent, bg="#161b22", padx=4, pady=3)
        box.grid(row=0, column=col, sticky="ew", padx=2)
        cap = tk.Label(box, text=label, fg="#8b949e", bg="#161b22", font=("Malgun Gothic", 7))
        cap.pack()
        val = tk.Label(box, text=init_val, fg="#e6edf3", bg="#161b22", font=("Consolas", 9, "bold"))
        val.pack()
        for w in (box, cap, val):
            w.bind("<ButtonPress-1>", self._start_drag)
            w.bind("<B1-Motion>", self._on_drag)
        self._metric_boxes.append((box, cap, val))
        return cap, val

    def _apply_language(self, new_lang: str) -> None:
        code = normalize_lang(new_lang)
        if code == self.lang:
            return
        self.lang = code
        self.s = get_widget_strings(code)
        self.btn_pin.config(text=self.s["pin"] if self.topmost else self.s["unpin"])
        self.btn_open.config(text=self.s["dashboard"])
        self.btn_ack.config(text=self.s["ack"])
        self.btn_kill.config(text=self.s["kill"])
        self._cap_mic.config(text=self.s["mic"])
        self._cap_cam.config(text=self.s["cam"])
        self._cap_net.config(text=self.s["net"])
        self._cap_up.config(text=self.s["up"])

    def _start_drag(self, event: tk.Event) -> None:
        self._drag_x = event.x
        self._drag_y = event.y

    def _on_drag(self, event: tk.Event) -> None:
        nx = self.root.winfo_x() + (event.x - self._drag_x)
        ny = self.root.winfo_y() + (event.y - self._drag_y)
        self.root.geometry(f"+{nx}+{ny}")

    def _minimize_to_tray(self) -> None:
        """위젯 × 클릭 시 작업표시줄 우측 하단 트레이 아이콘 활성화 및 풍선 안내 후 위젯만 숨김."""
        try:
            self._call_api_post("/api/desktop/tray", {"balloon": True})
        except Exception:
            pass
        self.root.destroy()

    def _toggle_topmost(self) -> None:
        self.topmost = not self.topmost
        self.root.attributes("-topmost", self.topmost)
        self.btn_pin.config(
            text=self.s["pin"] if self.topmost else self.s["unpin"],
            fg="#58a6ff" if self.topmost else "#8b949e",
        )

    def _call_api_post(self, path: str, payload: dict[str, object], _retried: bool = False) -> dict[str, object]:
        token = read_session_token(BASE_DIR)
        if not token:
            return {"ok": False, "message": "Session token unavailable."}
        req = Request(
            f"{self.base_url}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "X-Guard-Token": token,
            },
            method="POST",
        )
        try:
            with urlopen(req, timeout=5.0) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except HTTPError as err:
            try:
                body = json.loads(err.read().decode("utf-8"))
                if err.code == 403 and body.get("requires_pin") and not _retried and path != "/api/admin/unlock":
                    pin = simpledialog.askstring(
                        "PC Privacy Guard",
                        self.s.get("usb_pin_lbl", "Admin PIN"),
                        show="*",
                        parent=self.root,
                    )
                    if pin and pin.strip():
                        unlock = self._call_api_post("/api/admin/unlock", {"pin": pin.strip()}, _retried=True)
                        if unlock.get("ok"):
                            return self._call_api_post(path, payload, _retried=True)
                return {
                    "ok": False,
                    "message": str(body.get("error") or body.get("message") or f"HTTP {err.code}"),
                }
            except Exception:
                return {"ok": False, "message": f"HTTP {err.code}"}

    def _confirm_kill_if_browser(self, proc_name: str) -> bool:
        if proc_name.lower() in BROWSER_PROCESSES:
            return bool(messagebox.askyesno("PC Privacy Guard", self.s["browser_warn"], parent=self.root))
        return True

    def _ack_alert(self) -> None:
        self._acked_alert_sig = self._current_alert_sig
        self._alert_active = False
        self.btn_ack.pack_forget()
        self.btn_kill.pack_forget()
        self._apply_theme(border="#d29922", bg="#0d1117", card="#161b22", cap_fg="#8b949e", title_fg="#e6edf3")
        self._open_alert_dialog()

    def _kill_alert_target(self) -> None:
        target = self._alert_target_proc
        if not target or not self._confirm_kill_if_browser(target):
            return
        try:
            res = self._call_api_post("/api/actions/kill-process", {"process_name": target})
            self.status_lbl.config(text=str(res.get("message", f"{target} terminated")))
            self._acked_alert_sig = self._current_alert_sig
            self._alert_active = False
            self.btn_ack.pack_forget()
            self.btn_kill.pack_forget()
        except Exception as exc:
            self.status_lbl.config(text=f"Error: {exc}")

    def _open_alert_dialog(self, center: bool | None = None) -> None:
        if self._dialog is not None and self._dialog.winfo_exists():
            self._dialog.lift()
            return

        dlg = tk.Toplevel(self.root)
        self._dialog = dlg
        dlg.title(self.s["dlg_title"])
        dlg.configure(bg="#0d1117")
        dlg.attributes("-topmost", True)
        dlg.resizable(False, False)
        try:
            res_root = Path(getattr(sys, "_MEIPASS", BASE_DIR))
            ico_file = res_root / "assets" / "pc_privacy_guard.ico"
            if ico_file.is_file():
                dlg.iconbitmap(str(ico_file))
        except Exception:
            pass

        w, h = (440, 290) if self._alert_category == "usb" else (430, 240)
        sw, sh = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
        use_center = self._alert_center_popup if center is None else center
        if use_center:
            px, py = max(20, (sw - w) // 2), max(20, (sh - h) // 2)
        else:
            px, py = max(20, sw - w - 24), max(20, sh - h - 180)
        dlg.geometry(f"{w}x{h}+{px}+{py}")
        dlg.lift()
        try:
            dlg.focus_force()
        except Exception:
            pass

        body = tk.Frame(dlg, bg="#0d1117", padx=16, pady=14)
        body.pack(fill="both", expand=True)

        tk.Label(
            body,
            text=f"⚠ {self._alert_summary or self.s['cat_other']}",
            fg="#ff6b6b",
            bg="#0d1117",
            font=("Malgun Gothic", 11, "bold"),
            anchor="w",
        ).pack(fill="x")

        info_box = tk.Frame(body, bg="#161b22", padx=10, pady=8, highlightbackground="#30363d", highlightthickness=1)
        info_box.pack(fill="x", pady=(8, 10))

        proc_txt = self._alert_target_proc or (
            self._alert_target_path if self._alert_category == "usb" else self.s["no_target"]
        )
        tk.Label(
            info_box,
            text=f"{self.s['target_label']}: {proc_txt}",
            fg="#e6edf3",
            bg="#161b22",
            font=("Malgun Gothic", 9, "bold"),
            anchor="w",
        ).pack(fill="x")

        tk.Label(
            info_box,
            text=self._alert_detail or self.s["dlg_hint"],
            fg="#c9d1d9",
            bg="#161b22",
            font=("Malgun Gothic", 9),
            justify="left",
            wraplength=385,
            anchor="w",
        ).pack(fill="x", pady=(4, 0))

        result_lbl = tk.Label(
            body,
            text=self.s["dlg_hint"],
            fg="#8b949e",
            bg="#0d1117",
            font=("Malgun Gothic", 8),
            anchor="w",
        )
        result_lbl.pack(fill="x", pady=(0, 8))

        if self._alert_category == "usb":
            # USB 전용: 팝업 안에서 바로 관리자 PIN으로 10분 승인 또는 즉시 잠금 (5개 언어 지원)
            form = tk.Frame(body, bg="#0d1117")
            form.pack(fill="x", pady=(0, 8))
            tk.Label(form, text=self.s["usb_dept_lbl"], fg="#94a3b8", bg="#0d1117", font=("Malgun Gothic", 8)).pack(side="left")
            ent_reason = tk.Entry(form, bg="#161b22", fg="#e6edf3", insertbackground="#ffffff", bd=1, relief="solid", width=15)
            ent_reason.pack(side="left", padx=(4, 10))

            tk.Label(form, text=self.s["usb_pin_lbl"], fg="#94a3b8", bg="#0d1117", font=("Malgun Gothic", 8)).pack(side="left")
            ent_pin = tk.Entry(form, bg="#161b22", fg="#e6edf3", insertbackground="#ffffff", bd=1, relief="solid", width=10, show="*")
            ent_pin.pack(side="left", padx=(4, 0))

            btn_row = tk.Frame(body, bg="#0d1117")
            btn_row.pack(fill="x")

            def do_usb_approve() -> None:
                pin_val = ent_pin.get().strip()
                reason_val = ent_reason.get().strip() or "USB"
                if not pin_val:
                    result_lbl.config(text=self.s["usb_pin_empty"], fg="#d29922")
                    return
                try:
                    res = self._call_api_post(
                        "/api/usb/approve",
                        {"department": reason_val, "reason": "Popup", "minutes": 10, "pin": pin_val},
                    )
                    result_lbl.config(
                        text=str(res.get("message", "OK")),
                        fg="#3fb950" if res.get("ok") else "#f85149",
                    )
                except Exception as exc:
                    result_lbl.config(text=str(exc), fg="#f85149")

            def do_usb_lock() -> None:
                try:
                    res = self._call_api_post("/api/usb/lock", {})
                    result_lbl.config(
                        text=str(res.get("message", "OK")),
                        fg="#3fb950" if res.get("ok") else "#f85149",
                    )
                except Exception as exc:
                    result_lbl.config(text=str(exc), fg="#f85149")

            tk.Button(
                btn_row, text=self.s["usb_btn_approve"], command=do_usb_approve,
                bg="#238636", fg="#ffffff", bd=0, font=("Malgun Gothic", 9, "bold"),
                cursor="hand2", padx=10, pady=5,
            ).pack(side="left", padx=(0, 6))

            tk.Button(
                btn_row, text=self.s["usb_btn_lock"], command=do_usb_lock,
                bg="#da3633", fg="#ffffff", bd=0, font=("Malgun Gothic", 9, "bold"),
                cursor="hand2", padx=10, pady=5,
            ).pack(side="left", padx=(0, 6))

            tk.Button(
                btn_row, text=self.s["dashboard"], command=lambda: open_dashboard_window(f"{self.base_url}/"),
                bg="#1f2630", fg="#e6edf3", bd=0, font=("Malgun Gothic", 9),
                cursor="hand2", padx=8, pady=5,
            ).pack(side="right")
            return

        btn_row = tk.Frame(body, bg="#0d1117")
        btn_row.pack(fill="x")

        def do_kill() -> None:
            if not self._alert_target_proc:
                result_lbl.config(text=self.s["no_target"], fg="#d29922")
                return
            if not self._confirm_kill_if_browser(self._alert_target_proc):
                return
            try:
                res = self._call_api_post("/api/actions/kill-process", {"process_name": self._alert_target_proc})
                result_lbl.config(
                    text=str(res.get("message", "Done")),
                    fg="#3fb950" if res.get("ok") else "#f85149",
                )
            except Exception as exc:
                result_lbl.config(text=str(exc), fg="#f85149")

        def do_block_fw() -> None:
            if not self._alert_target_path:
                result_lbl.config(text=self.s["no_target"], fg="#d29922")
                return
            try:
                res = self._call_api_post(
                    "/api/actions/block-firewall",
                    {"process_path": self._alert_target_path, "process_name": self._alert_target_proc},
                )
                result_lbl.config(
                    text=str(res.get("message", "Done")),
                    fg="#3fb950" if res.get("ok") else "#f85149",
                )
            except Exception as exc:
                result_lbl.config(text=str(exc), fg="#f85149")

        def do_allow() -> None:
            if not self._alert_target_proc:
                result_lbl.config(text=self.s["no_target"], fg="#d29922")
                return
            try:
                res = self._call_api_post(
                    "/api/allowlist/apps",
                    {
                        "name": self._alert_target_proc,
                        "display_name": self._alert_target_proc,
                        "allow_mic": self._alert_category == "mic",
                        "allow_camera": self._alert_category == "camera",
                        "allow_network": True,
                    },
                )
                result_lbl.config(
                    text=f"OK: {self._alert_target_proc}" if res.get("ok") else str(res.get("error", "Error")),
                    fg="#3fb950" if res.get("ok") else "#f85149",
                )
            except Exception as exc:
                result_lbl.config(text=str(exc), fg="#f85149")

        tk.Button(
            btn_row, text=self.s["btn_kill"], command=do_kill,
            bg="#da3633", fg="#ffffff", bd=0, font=("Malgun Gothic", 9, "bold"),
            cursor="hand2", padx=10, pady=5,
        ).pack(side="left", padx=(0, 6))

        tk.Button(
            btn_row, text=self.s["btn_fw"], command=do_block_fw,
            bg="#9e2a2b", fg="#ffffff", bd=0, font=("Malgun Gothic", 9),
            cursor="hand2", padx=9, pady=5,
        ).pack(side="left", padx=(0, 6))

        tk.Button(
            btn_row, text=self.s["btn_allow"], command=do_allow,
            bg="#238636", fg="#ffffff", bd=0, font=("Malgun Gothic", 9),
            cursor="hand2", padx=9, pady=5,
        ).pack(side="left", padx=(0, 6))

        tk.Button(
            btn_row, text=self.s["dashboard"], command=lambda: open_dashboard_window(f"{self.base_url}/"),
            bg="#1f2630", fg="#e6edf3", bd=0, font=("Malgun Gothic", 9),
            cursor="hand2", padx=8, pady=5,
        ).pack(side="right")

    def _apply_theme(
        self, *, border: str, bg: str, card: str, cap_fg: str, title_fg: str
    ) -> None:
        self.outer.config(bg=border)
        for frame in (self.inner, self.top, self.grid_frame):
            frame.config(bg=bg)
        self.dot.config(bg=bg)
        self.title_lbl.config(bg=bg, fg=title_fg)
        self.btn_close.config(bg=bg)
        self.status_lbl.config(bg=bg)
        for box, cap, val in self._metric_boxes:
            box.config(bg=card)
            cap.config(bg=card, fg=cap_fg)
            val.config(bg=card)

    def _blink_tick(self) -> None:
        if self._alert_active:
            self._blink_phase = not self._blink_phase
            if self._blink_phase:
                self._apply_theme(
                    border="#ff4d4f", bg="#b91c1c", card="#991b1b",
                    cap_fg="#fecaca", title_fg="#ffffff",
                )
                self.dot.config(fg="#ffffff")
                self.status_lbl.config(fg="#ffffff")
                for _, _, val in self._metric_boxes:
                    val.config(fg="#ffffff")
            else:
                self._apply_theme(
                    border="#dc2626", bg="#2b090c", card="#450a0a",
                    cap_fg="#fca5a5", title_fg="#fecaca",
                )
                self.dot.config(fg="#ff4d4f")
                self.status_lbl.config(fg="#fca5a5")
        self.root.after(420, self._blink_tick)

    def _poll(self) -> None:
        try:
            with urlopen(f"{self.base_url}/api/status", timeout=1.8) as resp:
                st = json.loads(resp.read().decode("utf-8"))
            self._conn_failures = 0
            settings_map = st.get("settings", {})
            self._apply_language(settings_map.get("language", "ko"))
            self._alert_center_popup = str(settings_map.get("alert_center_popup", "0")) == "1"

            mic_list = st.get("active_mic", [])
            cam_list = st.get("active_camera", [])
            net_list = st.get("active_network", [])
            up = st.get("upload_stats", {})
            sec_alerts = st.get("recent_security_alerts", [])
            test_alert = bool(st.get("test_alert_active", False))

            mic_alert = any(not x.get("allowed") for x in mic_list)
            cam_alert = any(not x.get("allowed") for x in cam_list)
            has_sec_alert = len(sec_alerts) > 0
            any_alert = mic_alert or cam_alert or has_sec_alert or test_alert

            self.lbl_mic.config(text=str(len(mic_list)))
            self.lbl_cam.config(text=str(len(cam_list)))
            self.lbl_net.config(text=str(len(net_list)))
            self.lbl_up.config(text=f"{up.get('window_upload_mb', 0)} MB")

            if any_alert:
                reasons: list[str] = []
                target_proc = ""
                target_path = ""
                alert_cat = ""
                detail_lines: list[str] = []
                if test_alert:
                    reasons.append(self.s["test_alert"])
                    detail_lines.append(self.s["dlg_hint"])
                if mic_alert:
                    bad_mic = next((x for x in mic_list if not x.get("allowed")), None)
                    if bad_mic and not target_proc:
                        target_proc = str(bad_mic.get("process_name", ""))
                        target_path = str(bad_mic.get("process_path", ""))
                        alert_cat = "mic"
                    reasons.append(f"{self.s['bad_mic']}({target_proc})" if target_proc else self.s["bad_mic"])
                    detail_lines.append(f"{self.s['bad_mic']}: {target_proc}")
                if cam_alert:
                    bad_cam = next((x for x in cam_list if not x.get("allowed")), None)
                    if bad_cam and not target_proc:
                        target_proc = str(bad_cam.get("process_name", ""))
                        target_path = str(bad_cam.get("process_path", ""))
                        alert_cat = "camera"
                    reasons.append(self.s["bad_cam"])
                    detail_lines.append(f"{self.s['bad_cam']}: {target_proc}")
                if has_sec_alert:
                    top_cat = sec_alerts[0].get("category", "")
                    if not target_proc:
                        cand = str(sec_alerts[0].get("process_name", ""))
                        if cand.lower().endswith(".exe"):
                            target_proc = cand
                        alert_cat = top_cat
                    cat_key = {
                        "exfiltration": "cat_exfil",
                        "file": "cat_file",
                        "startup": "cat_startup",
                        "usb": "cat_usb",
                        "lan_inbound": "cat_lan",
                        "canary": "cat_canary",
                        "exposed_port": "cat_exposed",
                        "download": "cat_download",
                        "ioc": "cat_ioc",
                    }.get(top_cat, "cat_other")
                    reasons.append(self.s[cat_key])
                    detail_lines.append(str(sec_alerts[0].get("detail", "")))

                self._alert_target_proc = target_proc if target_proc.lower().endswith(".exe") else ""
                self._alert_target_path = target_path
                self._alert_category = alert_cat
                self._alert_summary = " · ".join(reasons)
                self._alert_detail = "\n".join(x for x in detail_lines if x)
                sig = "|".join(reasons) + (f":{sec_alerts[0]['id']}" if has_sec_alert else "")
                self._current_alert_sig = sig
                self.status_lbl.config(text="⚠ " + self._alert_summary)

                if sig != self._acked_alert_sig:
                    self._alert_active = True
                    if not self.btn_ack.winfo_ismapped():
                        self.btn_ack.pack(side="right", padx=(0, 4))
                    if self._alert_target_proc:
                        if not self.btn_kill.winfo_ismapped():
                            self.btn_kill.pack(side="right", padx=(0, 4))
                    elif self.btn_kill.winfo_ismapped():
                        self.btn_kill.pack_forget()
                    if self._alert_center_popup and sig != self._auto_popped_sig:
                        self._auto_popped_sig = sig
                        self._open_alert_dialog(center=True)
            else:
                self._alert_active = False
                self._current_alert_sig = ""
                self._acked_alert_sig = ""
                self._auto_popped_sig = ""
                self._alert_target_proc = ""
                if self.btn_ack.winfo_ismapped():
                    self.btn_ack.pack_forget()
                if self.btn_kill.winfo_ismapped():
                    self.btn_kill.pack_forget()
                self._apply_theme(
                    border="#30363d", bg="#0d1117", card="#161b22",
                    cap_fg="#8b949e", title_fg="#e6edf3",
                )
                self.dot.config(fg="#3fb950")
                self.lbl_mic.config(fg="#3fb950")
                self.lbl_cam.config(fg="#3fb950")
                self.lbl_net.config(fg="#e6edf3")
                self.lbl_up.config(fg="#3fb950")
                self.status_lbl.config(
                    text=f"{self.s['safe']} (↑ {up.get('upload_kbps', 0)} KB/s)",
                    fg="#8b949e",
                )
        except Exception:
            self._conn_failures += 1
            if self._conn_failures >= 6:
                # 서버 종료 시 좀비 위젯으로 남지 않고 자동 종료
                self.root.destroy()
                return
            self._alert_active = False
            self._apply_theme(
                border="#d29922", bg="#0d1117", card="#161b22",
                cap_fg="#8b949e", title_fg="#e6edf3",
            )
            self.dot.config(fg="#d29922")
            self.status_lbl.config(text=self.s["waiting"], fg="#d29922")

        self.root.after(1500, self._poll)

    def run(self) -> None:
        self.root.mainloop()


def main() -> int:
    parser = argparse.ArgumentParser(description="PC Privacy Guard 미니 위젯")
    parser.add_argument("--url", default="http://127.0.0.1:8765", help="감시 서버 URL")
    args = parser.parse_args()
    mutex = _acquire_widget_mutex()
    if mutex is None:
        return 0
    try:
        PrivacyGuardWidget(args.url).run()
    finally:
        if sys.platform == "win32" and mutex and mutex != 1:
            try:
                ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(mutex))
            except Exception:
                pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
