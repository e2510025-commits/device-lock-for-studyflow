import json
import os
import socket
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Optional

import customtkinter as ctk
import psutil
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


class StartPayload(BaseModel):
    whitelist: Optional[list[str]] = Field(default=None)
    blocklist: Optional[list[str]] = Field(default=None)
    enforcement_action: Optional[str] = Field(default=None)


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

    def update_settings_from_api(self, payload: StartPayload) -> None:
        with self._state_lock:
            if payload.whitelist is not None:
                self.settings.whitelist = self._normalize_name_list(payload.whitelist)
            if payload.blocklist is not None:
                self.settings.blocklist = self._normalize_name_list(payload.blocklist)
            if payload.enforcement_action is not None:
                self.settings.enforcement_action = payload.enforcement_action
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
def start_lock(payload: StartPayload) -> dict[str, Any]:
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


class LockApp(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("dark-blue")

        self.title("StudyFlow Device Lock")
        self.geometry("860x640")
        self.minsize(760, 560)

        self.protocol("WM_DELETE_WINDOW", self._on_close)

        self.status_var = ctk.StringVar(value="LOCK OFF")
        self.active_var = ctk.StringVar(value="Active app: -")
        self.last_action_var = ctk.StringVar(value="Last action: Idle")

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
        ctk.CTkButton(save_row, text="Save Lists to JSON", command=self._save_lists, height=40).pack(
            side="right", padx=10, pady=10
        )

        self._load_lists_into_gui()
        self._refresh_ui()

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

    def _refresh_ui(self) -> None:
        status = controller.get_status()
        self.status_var.set("LOCK ON" if status["lock_enabled"] else "LOCK OFF")
        self.active_var.set(f"Active app: {status['last_active_process']}")
        self.last_action_var.set(f"Last action: {status['last_action']}")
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
