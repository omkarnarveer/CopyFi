"""Single-instance enforcement with authenticated loopback window activation."""

from __future__ import annotations

import ctypes
import hmac
import json
import os
import secrets
import socket
import sys
import threading
from pathlib import Path
from typing import Callable, Optional


class SingleInstanceGuard:
    """Guarantees only one GUI instance of CopyFi runs per user session.

    Uses a Windows named mutex (`Local\\CopyFi_SingleInstance_Mutex_v1`) plus an
    authenticated loopback wake listener so relaunching CopyFi restores and focuses
    the already-running window (including from System Tray) instead of spawning a duplicate.
    """

    MUTEX_NAME = "Local\\CopyFi_SingleInstance_Mutex_v1"
    ERROR_ALREADY_EXISTS = 183

    def __init__(self, state_dir: Optional[Path] = None, app_key: str = "CopyFi") -> None:
        self._app_key = app_key
        self._state_dir = Path(state_dir) if state_dir else self._default_state_dir()
        self._state_file = self._state_dir / "instance.lock.json"
        self._mutex_handle: Optional[int] = None
        self._wake_sock: Optional[socket.socket] = None
        self._wake_token: str = ""
        self._stop = threading.Event()
        self._on_activate: Optional[Callable[[], None]] = None
        self._acquired = False

    @staticmethod
    def _default_state_dir() -> Path:
        base = os.environ.get("LOCALAPPDATA") or os.environ.get("TEMP") or str(Path.home())
        return Path(base) / "CopyFi"

    def acquire(self, on_activate: Optional[Callable[[], None]] = None) -> bool:
        """Attempt to claim the primary instance lock.

        Returns True if this process is the primary instance, False if another instance
        is already running (after attempting to signal it to show/focus its window).
        """
        self._on_activate = on_activate
        self._state_dir.mkdir(parents=True, exist_ok=True)
        if sys.platform == "win32":
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
            kernel32.CreateMutexW.restype = ctypes.c_void_p
            handle = kernel32.CreateMutexW(None, True, self.MUTEX_NAME)
            last_err = ctypes.get_last_error()
            if not handle:
                return self._fallback_file_lock()
            if last_err == self.ERROR_ALREADY_EXISTS:
                kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
                kernel32.CloseHandle(handle)
                self.notify_existing()
                return False
            self._mutex_handle = handle
        else:
            if not self._fallback_file_lock():
                self.notify_existing()
                return False

        self._acquired = True
        self._start_wake_listener()
        return True

    def _fallback_file_lock(self) -> bool:
        if self._state_file.exists():
            try:
                info = json.loads(self._state_file.read_text(encoding="utf-8"))
                pid = int(info.get("pid") or 0)
                if pid > 0 and pid != os.getpid() and self._pid_alive(pid):
                    return False
            except (OSError, ValueError, json.JSONDecodeError):
                pass
        return True

    @staticmethod
    def _pid_alive(pid: int) -> bool:
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False

    def _start_wake_listener(self) -> None:
        self._wake_token = secrets.token_urlsafe(24)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", 0))
            sock.listen(4)
            sock.settimeout(0.5)
            port = int(sock.getsockname()[1])
        except OSError:
            sock.close()
            return
        self._wake_sock = sock
        payload = {"pid": os.getpid(), "port": port, "token": self._wake_token}
        try:
            tmp = self._state_file.with_suffix(".tmp")
            tmp.write_text(json.dumps(payload), encoding="utf-8")
            os.replace(tmp, self._state_file)
        except OSError:
            pass
        threading.Thread(target=self._wake_loop, name="copyfi-single-inst", daemon=True).start()

    def _wake_loop(self) -> None:
        sock = self._wake_sock
        if not sock:
            return
        while not self._stop.is_set():
            try:
                conn, addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                if addr[0] != "127.0.0.1":
                    continue
                conn.settimeout(1.0)
                raw = conn.recv(512).decode("utf-8", errors="ignore").strip()
                expected = f"ACTIVATE {self._wake_token}"
                if hmac.compare_digest(raw.encode("utf-8"), expected.encode("utf-8")):
                    if self._on_activate:
                        self._on_activate()
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def notify_existing(self) -> bool:
        """Send authenticated loopback wake signal to the primary running instance."""
        try:
            info = json.loads(self._state_file.read_text(encoding="utf-8"))
            port = int(info.get("port") or 0)
            token = str(info.get("token") or "")
            if not (1 <= port <= 65535) or not token:
                return False
            with socket.create_connection(("127.0.0.1", port), timeout=1.5) as conn:
                conn.sendall(f"ACTIVATE {token}\n".encode("utf-8"))
            return True
        except (OSError, ValueError, json.JSONDecodeError):
            return False

    def set_activate_callback(self, callback: Callable[[], None]) -> None:
        self._on_activate = callback

    def release(self) -> None:
        self._stop.set()
        sock = self._wake_sock
        self._wake_sock = None
        if sock:
            try:
                sock.close()
            except OSError:
                pass
        if self._acquired:
            try:
                if self._state_file.exists():
                    info = json.loads(self._state_file.read_text(encoding="utf-8"))
                    if int(info.get("pid") or 0) == os.getpid():
                        self._state_file.unlink(missing_ok=True)
            except (OSError, ValueError, json.JSONDecodeError):
                pass
        if self._mutex_handle and sys.platform == "win32":
            try:
                kernel32 = ctypes.WinDLL("kernel32")
                kernel32.ReleaseMutex.argtypes = [ctypes.c_void_p]
                kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
                kernel32.ReleaseMutex(self._mutex_handle)
                kernel32.CloseHandle(self._mutex_handle)
            except Exception:
                pass
            self._mutex_handle = None
        self._acquired = False
