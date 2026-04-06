import json
import os
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Optional

import customtkinter as ctk
import psutil
import requests
import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

if os.name != "nt":
    raise RuntimeError("This app is Windows-only.")

import ctypes


user32 = ctypes.windll.user32
SW_MINIMIZE = 6

BASE_DIR = Path(__file__).resolve().parent
SETTINGS_PATH = BASE_DIR / "settings.json"
GITHUB_REPO = "e2510025-commits/device-lock-for-studyflow"
CURRENT_VERSION = "1.1.0"


@dataclass
class AppSettings:
    whitelist: list[str] = field(default_factory=lambda: [
        "explorer.exe",
        "taskmgr.exe",
        "code.exe",
        "notepad.exe",
        "msedge.exe",
        "chrome.exe",
    ])
    blocklist: list[str] = field(default_factory=lambda: [
        "steam.exe",
        "epicgameslauncher.exe",
        "discord.exe",
    ])
    # Never terminate these processes even if misconfigured.
    protected_processes: list[str] = field(default_factory=lambda: [
        "system",
        "idle",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "lsass.exe",
        "svchost.exe",
        "dwm.exe",
        "fontdrvhost.exe",
        "sihost.exe",
        "startmenuexperiencehost.exe",
        "shellexperiencehost.exe",
        "searchhost.exe",
        "taskhostw.exe",
        "explorer.exe",
        "taskmgr.exe",
    ])
    enforcement_action: str = "minimize_then_kill"
    studyflow_sync_enabled: bool = False
    studyflow_status_url: str = "http://localhost:3000/api/device-lock/timer-status"
    studyflow_token: str = ""
    studyflow_poll_seconds: int = 5
    auto_check_updates: bool = True


class StartPayload(BaseModel):
    whitelist: Optional[list[str]] = Field(default=None)
    blocklist: Optional[list[str]] = Field(default=None)
    enforcement_action: Optional[str] = Field(default=None)
    studyflow_sync_enabled: Optional[bool] = Field(default=None)
    studyflow_status_url: Optional[str] = Field(default=None)
    studyflow_token: Optional[str] = Field(default=None)
    studyflow_poll_seconds: Optional[int] = Field(default=None)


class LockController:
    def __init__(self) -> None:
        self._state_lock = threading.Lock()
        self.lock_enabled = False
        self.last_action = "Idle"
        self.last_active_process = "-"
        self.settings = self._load_settings()

        self._monitor_stop = threading.Event()
        self._monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self._monitor_thread.start()
        self._sync_thread = threading.Thread(target=self._studyflow_sync_loop, daemon=True)
        self._sync_thread.start()

        self._server: Optional[uvicorn.Server] = None

    @staticmethod
    def _normalize_name(name: str) -> str:
        return name.strip().lower()

    def _normalize_name_list(self, names: list[str]) -> list[str]:
        normalized: list[str] = []
        for n in names:
            parsed = self._normalize_name(n)
            if parsed and parsed not in normalized:
                normalized.append(parsed)
        return normalized

    def _load_settings(self) -> AppSettings:
        if not SETTINGS_PATH.exists():
            default_settings = AppSettings()
            self._save_settings(default_settings)
            return default_settings

        try:
            with SETTINGS_PATH.open("r", encoding="utf-8") as f:
                data = json.load(f)
            loaded = AppSettings(
                whitelist=self._normalize_name_list(data.get("whitelist", [])),
                blocklist=self._normalize_name_list(data.get("blocklist", [])),
                protected_processes=self._normalize_name_list(data.get("protected_processes", []))
                or AppSettings().protected_processes,
                enforcement_action=data.get("enforcement_action", "minimize_then_kill"),
                studyflow_sync_enabled=bool(data.get("studyflow_sync_enabled", False)),
                studyflow_status_url=str(
                    data.get("studyflow_status_url", "http://localhost:3000/api/device-lock/timer-status")
                ).strip()
                or "http://localhost:3000/api/device-lock/timer-status",
                studyflow_token=str(data.get("studyflow_token", "")).strip(),
                studyflow_poll_seconds=max(2, int(data.get("studyflow_poll_seconds", 5) or 5)),
                auto_check_updates=bool(data.get("auto_check_updates", True)),
            )
            return loaded
        except (json.JSONDecodeError, OSError, TypeError):
            fallback = AppSettings()
            self._save_settings(fallback)
            return fallback

    def _save_settings(self, settings: Optional[AppSettings] = None) -> None:
        target = settings or self.settings
        with SETTINGS_PATH.open("w", encoding="utf-8") as f:
            json.dump(asdict(target), f, ensure_ascii=False, indent=2)

    def save_settings_from_gui(self, whitelist_text: str, blocklist_text: str) -> None:
        with self._state_lock:
            self.settings.whitelist = self._normalize_name_list(whitelist_text.splitlines())
            self.settings.blocklist = self._normalize_name_list(blocklist_text.splitlines())
            self._save_settings()
            self.last_action = "Settings saved"

    def save_studyflow_sync_settings(
        self,
        enabled: bool,
        status_url: str,
        token: str,
        poll_seconds: int,
    ) -> None:
        with self._state_lock:
            self.settings.studyflow_sync_enabled = enabled
            self.settings.studyflow_status_url = status_url.strip() or self.settings.studyflow_status_url
            self.settings.studyflow_token = token.strip()
            self.settings.studyflow_poll_seconds = max(2, int(poll_seconds or 5))
            self._save_settings()
            self.last_action = "StudyFlow sync settings saved"

    def save_update_settings(self, auto_check_updates: bool) -> None:
        with self._state_lock:
            self.settings.auto_check_updates = auto_check_updates
            self._save_settings()
            self.last_action = "Update settings saved"

    def merge_process_selection(self, allow_names: list[str], block_names: list[str]) -> None:
        allow = self._normalize_name_list(allow_names)
        block = self._normalize_name_list(block_names)

        with self._state_lock:
            for name in allow:
                if name not in self.settings.whitelist:
                    self.settings.whitelist.append(name)
                if name in self.settings.blocklist:
                    self.settings.blocklist.remove(name)

            for name in block:
                if name in self.settings.protected_processes:
                    continue
                if name not in self.settings.blocklist:
                    self.settings.blocklist.append(name)
                if name in self.settings.whitelist:
                    self.settings.whitelist.remove(name)

            self.settings.whitelist = self._normalize_name_list(self.settings.whitelist)
            self.settings.blocklist = self._normalize_name_list(self.settings.blocklist)
            self._save_settings()
            self.last_action = "Applied selections from app picker"

    def get_running_process_names(self) -> list[str]:
        names: set[str] = set()
        for proc in psutil.process_iter(attrs=["name"]):
            try:
                raw = str(proc.info.get("name") or "")
                name = self._normalize_name(raw)
                if not name:
                    continue
                if name in self.settings.protected_processes:
                    continue
                names.add(name)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        return sorted(names)

    def update_settings_from_api(self, payload: StartPayload) -> None:
        with self._state_lock:
            if payload.whitelist is not None:
                self.settings.whitelist = self._normalize_name_list(payload.whitelist)
            if payload.blocklist is not None:
                self.settings.blocklist = self._normalize_name_list(payload.blocklist)
            if payload.enforcement_action is not None:
                self.settings.enforcement_action = payload.enforcement_action
            if payload.studyflow_sync_enabled is not None:
                self.settings.studyflow_sync_enabled = payload.studyflow_sync_enabled
            if payload.studyflow_status_url is not None:
                self.settings.studyflow_status_url = payload.studyflow_status_url.strip()
            if payload.studyflow_token is not None:
                self.settings.studyflow_token = payload.studyflow_token.strip()
            if payload.studyflow_poll_seconds is not None:
                self.settings.studyflow_poll_seconds = max(2, int(payload.studyflow_poll_seconds or 5))
            self._save_settings()

    def set_lock(self, enabled: bool, source: str) -> None:
        with self._state_lock:
            self.lock_enabled = enabled
            self.last_action = f"{source}: {'LOCK ON' if enabled else 'LOCK OFF'}"

    def start_lock(self, source: str = "API") -> None:
        self.set_lock(True, source)

    def stop_lock(self, source: str = "API") -> None:
        self.set_lock(False, source)

    def emergency_stop(self) -> None:
        self.stop_lock(source="Emergency Button")

    def get_status(self) -> dict[str, Any]:
        with self._state_lock:
            return {
                "lock_enabled": self.lock_enabled,
                "last_action": self.last_action,
                "last_active_process": self.last_active_process,
                "whitelist": self.settings.whitelist,
                "blocklist": self.settings.blocklist,
                "enforcement_action": self.settings.enforcement_action,
                "studyflow_sync": {
                    "enabled": self.settings.studyflow_sync_enabled,
                    "status_url": self.settings.studyflow_status_url,
                    "has_token": bool(self.settings.studyflow_token),
                    "poll_seconds": self.settings.studyflow_poll_seconds,
                },
            }

    def set_server(self, server: uvicorn.Server) -> None:
        self._server = server

    def shutdown(self) -> None:
        self._monitor_stop.set()
        if self._server is not None:
            self._server.should_exit = True

    def _get_active_window_info(self) -> tuple[Optional[int], Optional[int], Optional[str]]:
        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return None, None, None

        pid = ctypes.c_ulong(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        process_id = int(pid.value)
        if process_id <= 0:
            return int(hwnd), None, None

        try:
            process_name = self._normalize_name(psutil.Process(process_id).name())
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            process_name = None

        return int(hwnd), process_id, process_name

    def _should_block(self, process_name: str) -> bool:
        protected = process_name in self.settings.protected_processes
        explicitly_allowed = process_name in self.settings.whitelist
        if protected or explicitly_allowed:
            return False

        if self.settings.blocklist:
            return process_name in self.settings.blocklist

        # Fallback mode: if blocklist is empty, treat whitelist as strict allowlist.
        return process_name not in self.settings.whitelist

    def _apply_action(self, hwnd: int, pid: int, process_name: str) -> str:
        action = self.settings.enforcement_action.lower().strip()

        if action in {"minimize", "minimize_only"}:
            user32.ShowWindowAsync(hwnd, SW_MINIMIZE)
            return f"Minimized forbidden app: {process_name} (pid={pid})"

        user32.ShowWindowAsync(hwnd, SW_MINIMIZE)

        if pid == os.getpid():
            return "Skipped killing own process"

        try:
            proc = psutil.Process(pid)
            proc.terminate()
            try:
                proc.wait(timeout=1.0)
            except psutil.TimeoutExpired:
                proc.kill()
            return f"Terminated forbidden app: {process_name} (pid={pid})"
        except (psutil.NoSuchProcess, psutil.AccessDenied) as ex:
            return f"Could not terminate {process_name} (pid={pid}): {ex.__class__.__name__}"

    def _monitor_loop(self) -> None:
        while not self._monitor_stop.is_set():
            with self._state_lock:
                enabled = self.lock_enabled

            if enabled:
                hwnd, pid, process_name = self._get_active_window_info()
                if process_name:
                    with self._state_lock:
                        self.last_active_process = process_name

                    if hwnd and pid and self._should_block(process_name):
                        result = self._apply_action(hwnd, pid, process_name)
                        with self._state_lock:
                            self.last_action = result

            time.sleep(1.0)

    def _extract_sync_running_flag(self, payload: dict[str, Any]) -> Optional[bool]:
        keys = [
            "timerRunning",
            "timer_running",
            "running",
            "lock_enabled",
            "lockEnabled",
        ]
        for key in keys:
            if key in payload:
                return bool(payload.get(key))

        status = payload.get("status")
        if isinstance(status, str):
            lowered = status.strip().lower()
            if lowered in {"running", "lock_on", "active", "on"}:
                return True
            if lowered in {"idle", "stopped", "lock_off", "inactive", "off"}:
                return False
        return None

    def _studyflow_sync_loop(self) -> None:
        while not self._monitor_stop.is_set():
            with self._state_lock:
                enabled = self.settings.studyflow_sync_enabled
                status_url = self.settings.studyflow_status_url
                token = self.settings.studyflow_token
                poll_seconds = self.settings.studyflow_poll_seconds
                local_lock = self.lock_enabled

            if enabled and status_url:
                headers: dict[str, str] = {}
                if token:
                    headers["Authorization"] = f"Bearer {token}"

                try:
                    response = requests.get(status_url, headers=headers, timeout=4)
                    response.raise_for_status()
                    payload = response.json()
                    remote_running = self._extract_sync_running_flag(payload)

                    if remote_running is not None and remote_running != local_lock:
                        self.set_lock(remote_running, source="StudyFlow Sync")
                    elif remote_running is None:
                        with self._state_lock:
                            self.last_action = "StudyFlow sync: unknown payload"
                except (requests.RequestException, ValueError):
                    with self._state_lock:
                        self.last_action = "StudyFlow sync: request failed"

            time.sleep(max(2, poll_seconds))


controller = LockController()
app = FastAPI(title="StudyFlow Device Lock", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
def root() -> dict[str, str]:
    return {"message": "StudyFlow Device Lock server is running."}


@app.post("/start")
def start_lock(payload: Optional[StartPayload] = None) -> dict[str, Any]:
    if payload is not None:
        controller.update_settings_from_api(payload)
    controller.start_lock(source="API /start")
    return {"ok": True, "status": controller.get_status()}


@app.get("/start")
def start_lock_get() -> dict[str, Any]:
    controller.start_lock(source="GET /start")
    return {"ok": True, "status": controller.get_status()}


@app.post("/stop")
def stop_lock() -> dict[str, Any]:
    controller.stop_lock(source="API /stop")
    return {"ok": True, "status": controller.get_status()}


@app.get("/stop")
def stop_lock_get() -> dict[str, Any]:
    controller.stop_lock(source="GET /stop")
    return {"ok": True, "status": controller.get_status()}


@app.get("/status")
def status() -> dict[str, Any]:
    return controller.get_status()


def get_local_ip() -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


class AppPickerWindow(ctk.CTkToplevel):
    def __init__(self, parent: "LockApp") -> None:
        super().__init__(parent)
        self.parent_app = parent
        self.title("App List Picker")
        self.geometry("760x640")
        self.minsize(700, 520)

        current = controller.get_status()
        names = set(controller.get_running_process_names())
        names.update(current["whitelist"])
        names.update(current["blocklist"])
        self.all_names = sorted(names)

        self.allow_vars: dict[str, ctk.BooleanVar] = {
            name: ctk.BooleanVar(value=name in current["whitelist"]) for name in self.all_names
        }
        self.block_vars: dict[str, ctk.BooleanVar] = {
            name: ctk.BooleanVar(value=name in current["blocklist"]) for name in self.all_names
        }

        top = ctk.CTkFrame(self)
        top.pack(fill="x", padx=12, pady=12)
        ctk.CTkLabel(top, text="Select apps and apply", font=("Segoe UI", 18, "bold")).pack(
            anchor="w", padx=12, pady=(10, 4)
        )

        self.search_var = ctk.StringVar(value="")
        self.search_var.trace_add("write", lambda *_: self._render_rows())
        self.search_entry = ctk.CTkEntry(top, textvariable=self.search_var, placeholder_text="Filter by process name")
        self.search_entry.pack(fill="x", padx=12, pady=(0, 10))

        self.rows = ctk.CTkScrollableFrame(self)
        self.rows.pack(fill="both", expand=True, padx=12, pady=(0, 10))

        footer = ctk.CTkFrame(self)
        footer.pack(fill="x", padx=12, pady=(0, 12))
        ctk.CTkButton(footer, text="Refresh Running Apps", command=self._refresh_names).pack(
            side="left", padx=8, pady=10
        )
        ctk.CTkButton(footer, text="Apply Selection", command=self._apply).pack(
            side="right", padx=8, pady=10
        )

        self._render_rows()

    def _refresh_names(self) -> None:
        current = controller.get_status()
        names = set(controller.get_running_process_names())
        names.update(current["whitelist"])
        names.update(current["blocklist"])
        self.all_names = sorted(names)

        for name in self.all_names:
            if name not in self.allow_vars:
                self.allow_vars[name] = ctk.BooleanVar(value=name in current["whitelist"])
            if name not in self.block_vars:
                self.block_vars[name] = ctk.BooleanVar(value=name in current["blocklist"])

        self._render_rows()

    def _render_rows(self) -> None:
        for child in self.rows.winfo_children():
            child.destroy()

        query = self.search_var.get().strip().lower()
        shown = 0
        for name in self.all_names:
            if query and query not in name:
                continue

            row = ctk.CTkFrame(self.rows)
            row.pack(fill="x", padx=6, pady=4)

            ctk.CTkLabel(row, text=name, width=260, anchor="w", font=("Consolas", 13)).pack(
                side="left", padx=(8, 4), pady=8
            )
            ctk.CTkCheckBox(row, text="Allow", variable=self.allow_vars[name]).pack(
                side="left", padx=8, pady=8
            )
            ctk.CTkCheckBox(row, text="Block", variable=self.block_vars[name]).pack(
                side="left", padx=8, pady=8
            )
            shown += 1

        if shown == 0:
            ctk.CTkLabel(self.rows, text="No matching processes", font=("Segoe UI", 14)).pack(pady=14)

    def _apply(self) -> None:
        allow_names = [name for name, var in self.allow_vars.items() if var.get()]
        block_names = [name for name, var in self.block_vars.items() if var.get()]
        controller.merge_process_selection(allow_names, block_names)
        self.parent_app.reload_all_settings()
        self.destroy()


class LockApp(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("dark-blue")

        self.title("StudyFlow Device Lock")
        self.geometry("980x860")
        self.minsize(860, 700)

        self.protocol("WM_DELETE_WINDOW", self._on_close)

        self.status_var = ctk.StringVar(value="LOCK OFF")
        self.active_var = ctk.StringVar(value="Active app: -")
        self.last_action_var = ctk.StringVar(value="Last action: Idle")
        self.sync_var = ctk.StringVar(value="StudyFlow Sync: OFF")
        self.update_var = ctk.StringVar(value=f"Version: v{CURRENT_VERSION}")
        self.last_release_info: Optional[dict[str, Any]] = None

        top = ctk.CTkFrame(self)
        top.pack(fill="x", padx=16, pady=16)

        ctk.CTkLabel(top, text="StudyFlow Focus Lock", font=("Segoe UI", 26, "bold")).pack(
            anchor="w", padx=14, pady=(12, 2)
        )
        ctk.CTkLabel(top, text=f"API: http://{get_local_ip()}:8000", font=("Segoe UI", 14)).pack(
            anchor="w", padx=14, pady=(0, 12)
        )

        status_frame = ctk.CTkFrame(self)
        status_frame.pack(fill="x", padx=16, pady=(0, 8))

        ctk.CTkLabel(status_frame, textvariable=self.status_var, font=("Segoe UI", 24, "bold")).pack(
            anchor="w", padx=14, pady=(12, 4)
        )
        ctk.CTkLabel(status_frame, textvariable=self.active_var, font=("Segoe UI", 15)).pack(
            anchor="w", padx=14, pady=(0, 4)
        )
        ctk.CTkLabel(status_frame, textvariable=self.last_action_var, font=("Segoe UI", 15)).pack(
            anchor="w", padx=14, pady=(0, 12)
        )
        ctk.CTkLabel(status_frame, textvariable=self.sync_var, font=("Segoe UI", 14)).pack(
            anchor="w", padx=14, pady=(0, 12)
        )
        ctk.CTkLabel(status_frame, textvariable=self.update_var, font=("Segoe UI", 14)).pack(
            anchor="w", padx=14, pady=(0, 12)
        )

        update_frame = ctk.CTkFrame(self)
        update_frame.pack(fill="x", padx=16, pady=(0, 8))
        ctk.CTkLabel(update_frame, text="Updates", font=("Segoe UI", 15, "bold")).pack(
            anchor="w", padx=12, pady=(10, 8)
        )
        update_row = ctk.CTkFrame(update_frame)
        update_row.pack(fill="x", padx=10, pady=(0, 10))
        self.auto_update_check_var = ctk.BooleanVar(value=controller.settings.auto_check_updates)
        ctk.CTkCheckBox(
            update_row,
            text="Auto check on startup",
            variable=self.auto_update_check_var,
            command=self._save_update_settings,
        ).pack(side="left", padx=8, pady=8)
        ctk.CTkButton(update_row, text="Check now", command=lambda: self._check_for_updates(True)).pack(
            side="left", padx=8, pady=8
        )
        ctk.CTkButton(update_row, text="Update now", command=self._update_now).pack(
            side="left", padx=8, pady=8
        )
        ctk.CTkButton(update_row, text="Open Releases", command=self._open_release_page).pack(
            side="left", padx=8, pady=8
        )

        buttons_frame = ctk.CTkFrame(self)
        buttons_frame.pack(fill="x", padx=16, pady=(0, 8))

        ctk.CTkButton(
            buttons_frame,
            text="Start Lock",
            command=lambda: controller.start_lock(source="GUI Start"),
            height=40,
        ).pack(side="left", padx=10, pady=12)

        ctk.CTkButton(
            buttons_frame,
            text="Stop Lock",
            command=lambda: controller.stop_lock(source="GUI Stop"),
            height=40,
        ).pack(side="left", padx=10, pady=12)

        ctk.CTkButton(
            buttons_frame,
            text="Emergency Stop",
            command=controller.emergency_stop,
            fg_color="#D32F2F",
            hover_color="#B71C1C",
            height=40,
        ).pack(side="left", padx=10, pady=12)

        security_frame = ctk.CTkFrame(self)
        security_frame.pack(fill="x", padx=16, pady=(0, 8))
        ctk.CTkLabel(security_frame, text="Defender / SmartScreen Helpers", font=("Segoe UI", 15, "bold")).pack(
            anchor="w", padx=12, pady=(10, 8)
        )
        sec_buttons = ctk.CTkFrame(security_frame)
        sec_buttons.pack(fill="x", padx=10, pady=(0, 10))
        ctk.CTkButton(sec_buttons, text="Open SmartScreen Settings", command=self._open_smartscreen_settings).pack(
            side="left", padx=8, pady=10
        )
        ctk.CTkButton(sec_buttons, text="Open Defender App", command=self._open_defender_app).pack(
            side="left", padx=8, pady=10
        )
        ctk.CTkButton(sec_buttons, text="Unblock EXE in App Folder", command=self._unblock_local_executables).pack(
            side="left", padx=8, pady=10
        )
        ctk.CTkButton(sec_buttons, text="Add Defender Exclusion (Admin)", command=self._add_defender_exclusion).pack(
            side="left", padx=8, pady=10
        )

        sync_frame = ctk.CTkFrame(self)
        sync_frame.pack(fill="x", padx=16, pady=(0, 8))
        ctk.CTkLabel(sync_frame, text="StudyFlow Sync (Google session via token)", font=("Segoe UI", 15, "bold")).pack(
            anchor="w", padx=12, pady=(10, 8)
        )

        sync_status = controller.get_status()["studyflow_sync"]
        self.sync_enabled_var = ctk.BooleanVar(value=bool(sync_status["enabled"]))
        self.sync_url_var = ctk.StringVar(value=str(sync_status["status_url"]))
        self.sync_token_var = ctk.StringVar(value="")
        self.sync_poll_var = ctk.StringVar(value=str(sync_status["poll_seconds"]))

        row1 = ctk.CTkFrame(sync_frame)
        row1.pack(fill="x", padx=10, pady=(0, 6))
        ctk.CTkCheckBox(row1, text="Enable sync", variable=self.sync_enabled_var).pack(side="left", padx=8, pady=8)
        ctk.CTkButton(row1, text="Open token endpoint", command=self._open_token_endpoint).pack(
            side="left", padx=8, pady=8
        )
        ctk.CTkButton(row1, text="Save sync settings", command=self._save_sync_settings).pack(
            side="right", padx=8, pady=8
        )

        row2 = ctk.CTkFrame(sync_frame)
        row2.pack(fill="x", padx=10, pady=(0, 6))
        ctk.CTkLabel(row2, text="Status API URL", width=120).pack(side="left", padx=8, pady=8)
        ctk.CTkEntry(row2, textvariable=self.sync_url_var).pack(fill="x", expand=True, side="left", padx=8, pady=8)

        row3 = ctk.CTkFrame(sync_frame)
        row3.pack(fill="x", padx=10, pady=(0, 6))
        ctk.CTkLabel(row3, text="Device token", width=120).pack(side="left", padx=8, pady=8)
        ctk.CTkEntry(row3, textvariable=self.sync_token_var, show="*").pack(
            fill="x", expand=True, side="left", padx=8, pady=8
        )
        ctk.CTkLabel(row3, text="Poll(s)", width=60).pack(side="left", padx=(10, 0), pady=8)
        ctk.CTkEntry(row3, textvariable=self.sync_poll_var, width=80).pack(side="left", padx=8, pady=8)

        lists_frame = ctk.CTkFrame(self)
        lists_frame.pack(fill="both", expand=True, padx=16, pady=(0, 16))

        left = ctk.CTkFrame(lists_frame)
        left.pack(side="left", fill="both", expand=True, padx=(10, 5), pady=10)
        right = ctk.CTkFrame(lists_frame)
        right.pack(side="left", fill="both", expand=True, padx=(5, 10), pady=10)

        ctk.CTkLabel(left, text="Whitelist (Allowed Process Names)", font=("Segoe UI", 15, "bold")).pack(
            anchor="w", padx=10, pady=(10, 6)
        )
        self.whitelist_box = ctk.CTkTextbox(left, font=("Consolas", 13), wrap="none")
        self.whitelist_box.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        ctk.CTkLabel(right, text="Blocklist (Forbidden Process Names)", font=("Segoe UI", 15, "bold")).pack(
            anchor="w", padx=10, pady=(10, 6)
        )
        self.blocklist_box = ctk.CTkTextbox(right, font=("Consolas", 13), wrap="none")
        self.blocklist_box.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        save_row = ctk.CTkFrame(self)
        save_row.pack(fill="x", padx=16, pady=(0, 16))
        ctk.CTkButton(save_row, text="App List Picker", command=self._open_app_picker, height=40).pack(
            side="left", padx=10, pady=10
        )
        ctk.CTkButton(save_row, text="Save Lists to JSON", command=self._save_lists, height=40).pack(
            side="right", padx=10, pady=10
        )

        self._load_lists_into_gui()
        self._refresh_ui()
        if controller.settings.auto_check_updates:
            self.after(1000, lambda: self._check_for_updates(False))

    def reload_all_settings(self) -> None:
        self._load_lists_into_gui()

    def _open_app_picker(self) -> None:
        picker = AppPickerWindow(self)
        picker.grab_set()

    def _load_lists_into_gui(self) -> None:
        status = controller.get_status()
        self.whitelist_box.delete("1.0", "end")
        self.whitelist_box.insert("1.0", "\n".join(status["whitelist"]))
        self.blocklist_box.delete("1.0", "end")
        self.blocklist_box.insert("1.0", "\n".join(status["blocklist"]))

    def _save_lists(self) -> None:
        whitelist_text = self.whitelist_box.get("1.0", "end").strip()
        blocklist_text = self.blocklist_box.get("1.0", "end").strip()
        controller.save_settings_from_gui(whitelist_text, blocklist_text)

    def _save_sync_settings(self) -> None:
        try:
            poll_seconds = int(self.sync_poll_var.get().strip() or "5")
        except ValueError:
            poll_seconds = 5

        controller.save_studyflow_sync_settings(
            enabled=bool(self.sync_enabled_var.get()),
            status_url=self.sync_url_var.get().strip(),
            token=self.sync_token_var.get().strip(),
            poll_seconds=poll_seconds,
        )

    def _save_update_settings(self) -> None:
        controller.save_update_settings(bool(self.auto_update_check_var.get()))

    @staticmethod
    def _parse_version(version_text: str) -> tuple[int, ...]:
        clean = version_text.strip().lower().lstrip("v")
        parts: list[int] = []
        for p in clean.split("."):
            try:
                parts.append(int(p))
            except ValueError:
                parts.append(0)
        return tuple(parts)

    def _fetch_latest_release(self) -> Optional[dict[str, Any]]:
        url = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
        try:
            response = requests.get(url, timeout=6, headers={"User-Agent": "studyflow-lock-updater"})
            response.raise_for_status()
            return response.json()
        except requests.RequestException:
            return None

    def _check_for_updates(self, show_message: bool) -> None:
        release = self._fetch_latest_release()
        if not release:
            if show_message:
                controller.last_action = "Update check failed"
            return

        self.last_release_info = release
        latest_tag = str(release.get("tag_name", "")).strip() or "unknown"
        is_newer = self._parse_version(latest_tag) > self._parse_version(CURRENT_VERSION)
        if is_newer:
            self.update_var.set(f"Version: v{CURRENT_VERSION} (new: {latest_tag})")
            if show_message:
                controller.last_action = f"Update available: {latest_tag}"
        else:
            self.update_var.set(f"Version: v{CURRENT_VERSION} (latest)")
            if show_message:
                controller.last_action = "Already latest"

    def _update_now(self) -> None:
        if not self.last_release_info:
            self._check_for_updates(True)
        release = self.last_release_info
        if not release:
            controller.last_action = "Could not fetch release info"
            return

        setup_url = ""
        for asset in release.get("assets", []):
            name = str(asset.get("name", ""))
            if name.lower().endswith("setup.exe"):
                setup_url = str(asset.get("browser_download_url", ""))
                break

        if not setup_url:
            controller.last_action = "Installer asset not found"
            return

        downloads = Path.home() / "Desktop" / "StudyFlow-Downloads"
        downloads.mkdir(parents=True, exist_ok=True)
        installer_path = downloads / "StudyFlow-Device-Lock-Setup-latest.exe"

        try:
            with requests.get(setup_url, stream=True, timeout=30) as r:
                r.raise_for_status()
                with installer_path.open("wb") as f:
                    for chunk in r.iter_content(chunk_size=8192):
                        if chunk:
                            f.write(chunk)
            os.startfile(str(installer_path))
            controller.last_action = "Launched installer. Complete setup and restart app."
        except (requests.RequestException, OSError):
            controller.last_action = "Failed to download/launch installer"

    def _open_release_page(self) -> None:
        webbrowser.open(f"https://github.com/{GITHUB_REPO}/releases")

    def _open_smartscreen_settings(self) -> None:
        os.startfile("ms-settings:windowsdefender-appbrowser")

    def _open_defender_app(self) -> None:
        os.startfile("windowsdefender:")

    def _unblock_local_executables(self) -> None:
        cmd = [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            f"Get-ChildItem -Path '{BASE_DIR}' -Filter *.exe -File | Unblock-File",
        ]
        subprocess.run(cmd, check=False)
        controller.set_lock(controller.get_status()["lock_enabled"], source="Unblock completed")

    def _add_defender_exclusion(self) -> None:
        escaped = str(BASE_DIR).replace("'", "''")
        ps = (
            "Start-Process powershell -Verb RunAs -ArgumentList "
            f"\"-NoProfile -ExecutionPolicy Bypass -Command Add-MpPreference -ExclusionPath '{escaped}'\""
        )
        subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps], check=False)
        controller.set_lock(controller.get_status()["lock_enabled"], source="Requested Defender exclusion")

    def _open_token_endpoint(self) -> None:
        status_url = self.sync_url_var.get().strip()
        base = "http://localhost:3000"
        if "/api/" in status_url:
            base = status_url.split("/api/")[0]
        token_url = f"{base}/api/device-lock/token"
        webbrowser.open(token_url)

    def _refresh_ui(self) -> None:
        status = controller.get_status()
        self.status_var.set("LOCK ON" if status["lock_enabled"] else "LOCK OFF")
        self.active_var.set(f"Active app: {status['last_active_process']}")
        self.last_action_var.set(f"Last action: {status['last_action']}")
        sync = status["studyflow_sync"]
        sync_state = "ON" if sync["enabled"] else "OFF"
        token_state = "token:set" if sync["has_token"] else "token:missing"
        self.sync_var.set(f"StudyFlow Sync: {sync_state} ({token_state}, {sync['poll_seconds']}s)")
        self.after(500, self._refresh_ui)

    def _on_close(self) -> None:
        controller.shutdown()
        self.destroy()


def run_api_server() -> None:
    config = uvicorn.Config(app=app, host="0.0.0.0", port=8000, log_level="info")
    server = uvicorn.Server(config)
    controller.set_server(server)
    server.run()


def main() -> None:
    api_thread = threading.Thread(target=run_api_server, daemon=True)
    api_thread.start()

    gui = LockApp()
    gui.mainloop()


if __name__ == "__main__":
    main()
