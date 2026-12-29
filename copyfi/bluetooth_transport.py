"""Native Windows Bluetooth Discovery & RFCOMM File Transfer for CopyFi.

Zero external packages required:
- Uses Windows BluetoothApis.dll / bthprops.cpl via ctypes for radio & device discovery.
- Uses Python's built-in socket.AF_BLUETOOTH + socket.BTPROTO_RFCOMM for direct CopyFi-to-CopyFi
  Bluetooth transfers with framed binary headers, progress, SHA-256 verification & cancellation.
- Provides a one-click fallback to Windows' built-in Bluetooth File Transfer wizard (fsquirt.exe)
  for sending files to paired phones or non-CopyFi Bluetooth devices.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time
import uuid
from ctypes import wintypes
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from .utils import resolve_destination_path, sanitize_relpath

BT_CHUNK_SIZE = 64 * 1024  # 64 KiB frames suit RFCOMM MTU nicely
DEFAULT_BT_CHANNEL = 4


# ---------------------------------------------------------------------------
# Windows Bluetooth C API structures (x64-aligned)
# ---------------------------------------------------------------------------

def _format_bt_addr(addr_u64: int) -> str:
    b = [(addr_u64 >> (8 * i)) & 0xFF for i in range(5, -1, -1)]
    return ":".join(f"{x:02X}" for x in b)


def _load_bt_dll():
    if sys.platform != "win32":
        return None
    for name in ("BluetoothApis.dll", "bthprops.cpl"):
        try:
            return ctypes.WinDLL(name)
        except OSError:
            continue
    return None


class _BLUETOOTH_FIND_RADIO_PARAMS(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD)]


class _BLUETOOTH_ADDRESS(ctypes.Union):
    _fields_ = [
        ("ullLong", ctypes.c_uint64),
        ("rgBytes", ctypes.c_ubyte * 6),
    ]


class _SYSTEMTIME(ctypes.Structure):
    _fields_ = [
        ("wYear", wintypes.WORD),
        ("wMonth", wintypes.WORD),
        ("wDayOfWeek", wintypes.WORD),
        ("wDay", wintypes.WORD),
        ("wHour", wintypes.WORD),
        ("wMinute", wintypes.WORD),
        ("wSecond", wintypes.WORD),
        ("wMilliseconds", wintypes.WORD),
    ]


class _BLUETOOTH_RADIO_INFO(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("address", _BLUETOOTH_ADDRESS),
        ("szName", ctypes.c_wchar * 248),
        ("ulClassofDevice", wintypes.ULONG),
        ("lmpSubversion", wintypes.USHORT),
        ("manufacturer", wintypes.USHORT),
    ]


class _BLUETOOTH_DEVICE_SEARCH_PARAMS(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("fReturnAuthenticated", wintypes.BOOL),
        ("fReturnRemembered", wintypes.BOOL),
        ("fReturnUnknown", wintypes.BOOL),
        ("fReturnConnected", wintypes.BOOL),
        ("fIssueInquiry", wintypes.BOOL),
        ("cTimeoutMultiplier", ctypes.c_ubyte),
        ("hRadio", wintypes.HANDLE),
    ]


class _BLUETOOTH_DEVICE_INFO(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("Address", _BLUETOOTH_ADDRESS),
        ("ulClassofDevice", wintypes.ULONG),
        ("fConnected", wintypes.BOOL),
        ("fRemembered", wintypes.BOOL),
        ("fAuthenticated", wintypes.BOOL),
        ("stLastSeen", _SYSTEMTIME),
        ("stLastUsed", _SYSTEMTIME),
        ("szName", ctypes.c_wchar * 248),
    ]


def _classify_bt_device(cod: int) -> str:
    major = (cod >> 8) & 0x1F
    if major == 1:
        return "computer"
    if major == 2:
        return "phone"
    if major == 4:
        return "audio"
    if major == 5:
        return "peripheral"
    return "device"


def get_local_bt_radio() -> Optional[dict]:
    """Return local Windows Bluetooth radio info (name, address) or None if unavailable."""
    dll = _load_bt_dll()
    if dll is None:
        return None
    kernel32 = ctypes.windll.kernel32
    params = _BLUETOOTH_FIND_RADIO_PARAMS(dwSize=ctypes.sizeof(_BLUETOOTH_FIND_RADIO_PARAMS))
    h_radio = wintypes.HANDLE()
    try:
        dll.BluetoothFindFirstRadio.argtypes = [ctypes.POINTER(_BLUETOOTH_FIND_RADIO_PARAMS), ctypes.POINTER(wintypes.HANDLE)]
        dll.BluetoothFindFirstRadio.restype = wintypes.HANDLE
        h_find = dll.BluetoothFindFirstRadio(ctypes.byref(params), ctypes.byref(h_radio))
        if not h_find:
            return None
        try:
            info = _BLUETOOTH_RADIO_INFO()
            info.dwSize = ctypes.sizeof(_BLUETOOTH_RADIO_INFO)
            dll.BluetoothGetRadioInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(_BLUETOOTH_RADIO_INFO)]
            dll.BluetoothGetRadioInfo.restype = wintypes.DWORD
            res = dll.BluetoothGetRadioInfo(h_radio, ctypes.byref(info))
            if res == 0:
                return {
                    "name": info.szName or "Local Bluetooth",
                    "address": _format_bt_addr(info.address.ullLong),
                    "class_of_device": info.ulClassofDevice,
                }
            return None
        finally:
            if h_radio:
                kernel32.CloseHandle(h_radio)
            dll.BluetoothFindRadioClose.argtypes = [wintypes.HANDLE]
            dll.BluetoothFindRadioClose(h_find)
    except OSError:
        return None


def discover_bt_devices(inquiry: bool = False, timeout_multiplier: int = 2) -> List[dict]:
    """Discover paired, remembered, connected, and (optionally) nearby unknown Bluetooth devices."""
    dll = _load_bt_dll()
    if dll is None:
        return []

    sp = _BLUETOOTH_DEVICE_SEARCH_PARAMS()
    sp.dwSize = ctypes.sizeof(_BLUETOOTH_DEVICE_SEARCH_PARAMS)
    sp.fReturnAuthenticated = 1
    sp.fReturnRemembered = 1
    sp.fReturnConnected = 1
    sp.fReturnUnknown = 1 if inquiry else 0
    sp.fIssueInquiry = 1 if inquiry else 0
    sp.cTimeoutMultiplier = max(1, min(6, int(timeout_multiplier)))
    sp.hRadio = None

    info = _BLUETOOTH_DEVICE_INFO()
    info.dwSize = ctypes.sizeof(_BLUETOOTH_DEVICE_INFO)

    devices: List[dict] = []
    seen_addr = set()
    try:
        dll.BluetoothFindFirstDevice.argtypes = [
            ctypes.POINTER(_BLUETOOTH_DEVICE_SEARCH_PARAMS),
            ctypes.POINTER(_BLUETOOTH_DEVICE_INFO),
        ]
        dll.BluetoothFindFirstDevice.restype = wintypes.HANDLE
        dll.BluetoothFindNextDevice.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_BLUETOOTH_DEVICE_INFO),
        ]
        dll.BluetoothFindNextDevice.restype = wintypes.BOOL
        dll.BluetoothFindDeviceClose.argtypes = [wintypes.HANDLE]

        h_find = dll.BluetoothFindFirstDevice(ctypes.byref(sp), ctypes.byref(info))
        if not h_find:
            return []
        try:
            while True:
                addr = _format_bt_addr(info.Address.ullLong)
                if addr not in seen_addr:
                    seen_addr.add(addr)
                    name = (info.szName or "").strip() or f"Bluetooth Device ({addr[-5:]})"
                    devices.append({
                        "address": addr,
                        "name": name,
                        "connected": bool(info.fConnected),
                        "paired": bool(info.fAuthenticated),
                        "remembered": bool(info.fRemembered),
                        "kind": _classify_bt_device(info.ulClassofDevice),
                        "class_of_device": info.ulClassofDevice,
                        "transport": "bluetooth",
                    })
                if not dll.BluetoothFindNextDevice(h_find, ctypes.byref(info)):
                    break
        finally:
            dll.BluetoothFindDeviceClose(h_find)
    except OSError:
        return devices

    # Prioritize computers and phones, then connected & paired devices
    order = {"computer": 0, "phone": 1, "device": 2, "peripheral": 3, "audio": 4}
    devices.sort(key=lambda d: (not d["connected"], not d["paired"], order.get(d["kind"], 5), d["name"].lower()))
    return devices


def open_windows_bt_send_wizard() -> bool:
    """Launch Windows built-in Bluetooth File Transfer wizard (fsquirt.exe -send)."""
    if sys.platform != "win32":
        return False
    fsquirt = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "fsquirt.exe"
    if not fsquirt.exists():
        return False
    try:
        subprocess.Popen([str(fsquirt), "-send"])
        return True
    except OSError:
        return False


def open_windows_bt_receive_wizard() -> bool:
    """Launch Windows built-in Bluetooth File Transfer receiver (fsquirt.exe -receive)."""
    if sys.platform != "win32":
        return False
    fsquirt = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "fsquirt.exe"
    if not fsquirt.exists():
        return False
    try:
        subprocess.Popen([str(fsquirt), "-receive"])
        return True
    except OSError:
        return False


def open_windows_bt_settings() -> bool:
    if sys.platform != "win32":
        return False
    try:
        os.startfile("ms-settings:bluetooth")  # type: ignore[attr-defined]
        return True
    except OSError:
        return False


# ---------------------------------------------------------------------------
# CopyFi RFCOMM Framed Wire Protocol (4-byte big-endian length + JSON header)
# ---------------------------------------------------------------------------

def _recv_exact(sock: socket.socket, n: int, cancel_event: Optional[threading.Event] = None) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        if cancel_event and cancel_event.is_set():
            raise InterruptedError("Cancelled")
        try:
            chunk = sock.recv(n - len(buf))
        except socket.timeout:
            continue
        if not chunk:
            raise ConnectionError("Bluetooth connection closed")
        buf.extend(chunk)
    return bytes(buf)


def _send_json(sock: socket.socket, obj: dict) -> None:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    sock.sendall(struct.pack("!I", len(raw)) + raw)


def _recv_json(sock: socket.socket, cancel_event: Optional[threading.Event] = None) -> dict:
    raw_len = _recv_exact(sock, 4, cancel_event)
    (length,) = struct.unpack("!I", raw_len)
    if length > 4 * 1024 * 1024:
        raise ValueError("Invalid Bluetooth frame size")
    data = _recv_exact(sock, length, cancel_event)
    return json.loads(data.decode("utf-8"))


class BluetoothService:
    """Manages Bluetooth radio status, device list, RFCOMM server, and outgoing transfers."""

    def __init__(
        self,
        get_self_info: Callable[[], dict],
        on_offer: Callable[[dict], Tuple[bool, Optional[Path], str]],
        on_transfer_event: Callable[[str, dict], None],
        on_devices_change: Callable[[dict], None],
        on_clipboard: Callable[[dict], None],
        preferred_channel: int = 0,
    ) -> None:
        self._get_self_info = get_self_info
        self._on_offer = on_offer
        self._on_transfer_event = on_transfer_event
        self._on_devices_change = on_devices_change
        self._on_clipboard = on_clipboard
        self._preferred_channel = preferred_channel

        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._server_sock: Optional[socket.socket] = None
        self._active_cancels: Dict[str, threading.Event] = {}

        self.supported = hasattr(socket, "AF_BLUETOOTH") and hasattr(socket, "BTPROTO_RFCOMM")
        self.radio: Optional[dict] = None
        self.channel: int = 0
        self.status: str = "initializing"
        self.error: str = ""
        self.devices: List[dict] = []
        self.scanning: bool = False

    def start(self, enabled: bool = True) -> None:
        self._stop.clear()
        self.radio = get_local_bt_radio()
        if not self.supported:
            self.status = "unsupported"
            return
        if not enabled:
            self.status = "disabled"
            return
        if not self.radio:
            self.status = "no-adapter"
            self.error = "No active Bluetooth adapter detected"
            return
        # Load already-paired/known devices immediately (non-blocking fast call)
        threading.Thread(target=self._refresh_known_devices, daemon=True).start()
        self._start_rfcomm_server()

    def stop(self) -> None:
        self._stop.set()
        for ev in list(self._active_cancels.values()):
            ev.set()
        sock = self._server_sock
        self._server_sock = None
        if sock:
            try:
                sock.close()
            except OSError:
                pass
        self.status = "stopped"

    def _refresh_known_devices(self) -> None:
        devs = discover_bt_devices(inquiry=False)
        with self._lock:
            self.devices = devs
        self._emit_status()

    def scan(self, inquiry: bool = True) -> List[dict]:
        if self.scanning:
            return self.get_devices()
        self.scanning = True
        self._emit_status()
        try:
            self.radio = get_local_bt_radio()
            devs = discover_bt_devices(inquiry=inquiry, timeout_multiplier=2)
            with self._lock:
                self.devices = devs
            return list(devs)
        finally:
            self.scanning = False
            self._emit_status()

    def get_devices(self) -> List[dict]:
        with self._lock:
            return [dict(d) for d in self.devices]

    def get_state(self) -> dict:
        return {
            "supported": self.supported,
            "status": self.status,
            "error": self.error,
            "radio": self.radio,
            "channel": self.channel,
            "scanning": self.scanning,
            "devices": self.get_devices(),
        }

    def _emit_status(self) -> None:
        try:
            self._on_devices_change(self.get_state())
        except Exception:
            pass

    def _start_rfcomm_server(self) -> None:
        addr = self.radio["address"] if self.radio else "00:00:00:00:00:00"
        candidates = [self._preferred_channel] if self._preferred_channel > 0 else [DEFAULT_BT_CHANNEL, 0]
        last_err = ""
        for ch in candidates:
            try:
                sock = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_STREAM, socket.BTPROTO_RFCOMM)
                # Windows Winsock BT_PORT_ANY is -1 when port 0 fails
                bind_port = ch if ch > 0 else -1
                try:
                    sock.bind((addr, bind_port))
                except OSError:
                    sock.bind(("00:00:00:00:00:00", bind_port))
                sock.listen(4)
                sock.settimeout(1.0)
                _, bound_ch = sock.getsockname()
                self._server_sock = sock
                self.channel = int(bound_ch)
                self.status = "ready"
                self.error = ""
                t = threading.Thread(target=self._accept_loop, name="copyfi-bt-server", daemon=True)
                t.start()
                self._emit_status()
                return
            except OSError as e:
                last_err = str(e)
                try:
                    sock.close()
                except Exception:
                    pass
        self.status = "radio-off" if "10050" in last_err or "10051" in last_err or "10049" in last_err else "standby"
        self.error = last_err or "Bluetooth RFCOMM listener unavailable (use Windows Bluetooth wizard as fallback)"
        self._emit_status()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            sock = self._server_sock
            if not sock:
                break
            try:
                client, peer_addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                if self._stop.is_set():
                    break
                time.sleep(0.3)
                continue
            threading.Thread(
                target=self._handle_client,
                args=(client, peer_addr),
                daemon=True,
            ).start()

    def _handle_client(self, sock: socket.socket, peer_addr) -> None:
        transfer_id = str(uuid.uuid4())
        cancel_ev = threading.Event()
        self._active_cancels[transfer_id] = cancel_ev
        sock.settimeout(2.0)
        remote_addr = peer_addr[0] if isinstance(peer_addr, tuple) else str(peer_addr)
        try:
            header = _recv_json(sock, cancel_ev)
            msg_type = header.get("type")
            if msg_type == "clipboard":
                self._on_clipboard({
                    "text": str(header.get("text") or ""),
                    "sender_name": str(header.get("sender_name") or remote_addr),
                    "sender_host": remote_addr,
                    "transport": "bluetooth",
                    "timestamp": time.time(),
                })
                _send_json(sock, {"ok": True})
                return

            if msg_type != "offer":
                _send_json(sock, {"ok": False, "error": "Unsupported message"})
                return

            files = header.get("files") or []
            total_bytes = sum(int(f.get("size") or 0) for f in files)
            offer = {
                "transfer_id": transfer_id,
                "direction": "incoming",
                "transport": "bluetooth",
                "sender_name": str(header.get("sender_name") or remote_addr),
                "sender_id": str(header.get("sender_id") or remote_addr),
                "sender_host": remote_addr,
                "files": files,
                "file_count": len(files),
                "total_bytes": total_bytes,
                "message": str(header.get("message") or ""),
            }
            accepted, dest_dir, conflict_policy = self._on_offer(offer)
            if not accepted or dest_dir is None:
                _send_json(sock, {"accepted": False, "reason": "Declined by user"})
                return

            _send_json(sock, {"accepted": True, "transfer_id": transfer_id})
            start_ts = time.time()
            bytes_done = 0
            saved_paths: List[str] = []

            self._on_transfer_event("start", {
                **offer,
                "dest_dir": str(dest_dir),
                "bytes_done": 0,
                "speed": 0,
                "eta": 0,
                "status": "active",
            })

            for idx, finfo in enumerate(files):
                if cancel_ev.is_set():
                    raise InterruptedError("Cancelled")
                rel = sanitize_relpath(str(finfo.get("rel_path") or finfo.get("name") or f"file_{idx}"))
                size = int(finfo.get("size") or 0)
                expected_sha = str(finfo.get("sha256") or "")
                target, action = resolve_destination_path(dest_dir, rel, conflict_policy)
                if action == "skip" or target is None:
                    # Drain incoming bytes
                    rem = size
                    while rem > 0:
                        chunk = _recv_exact(sock, min(BT_CHUNK_SIZE, rem), cancel_ev)
                        rem -= len(chunk)
                        bytes_done += len(chunk)
                    continue

                part_path = target.with_name(target.name + ".copyfi.part")
                hasher = hashlib.sha256() if expected_sha else None
                rem = size
                last_emit = 0.0
                try:
                    with part_path.open("wb") as out:
                        while rem > 0:
                            chunk = _recv_exact(sock, min(BT_CHUNK_SIZE, rem), cancel_ev)
                            out.write(chunk)
                            if hasher:
                                hasher.update(chunk)
                            rem -= len(chunk)
                            bytes_done += len(chunk)
                            now = time.time()
                            if now - last_emit >= 0.15 or rem == 0:
                                last_emit = now
                                elapsed = max(0.001, now - start_ts)
                                speed = bytes_done / elapsed
                                eta = (total_bytes - bytes_done) / speed if speed > 0 else 0
                                self._on_transfer_event("progress", {
                                    "transfer_id": transfer_id,
                                    "current_file": rel,
                                    "file_index": idx + 1,
                                    "file_count": len(files),
                                    "bytes_done": bytes_done,
                                    "total_bytes": total_bytes,
                                    "speed": speed,
                                    "eta": eta,
                                })
                    if hasher and hasher.hexdigest().lower() != expected_sha.lower():
                        part_path.unlink(missing_ok=True)
                        raise ValueError(f"Checksum mismatch for {rel}")
                    os.replace(part_path, target)
                    saved_paths.append(str(target))
                except Exception:
                    part_path.unlink(missing_ok=True)
                    raise

            _send_json(sock, {"ok": True, "saved": len(saved_paths)})
            self._on_transfer_event("done", {
                "transfer_id": transfer_id,
                "status": "completed",
                "bytes_done": bytes_done,
                "total_bytes": total_bytes,
                "dest_dir": str(dest_dir),
                "saved_paths": saved_paths[:20],
                "elapsed": max(0.001, time.time() - start_ts),
            })
        except InterruptedError:
            self._on_transfer_event("done", {"transfer_id": transfer_id, "status": "cancelled", "error": "Cancelled"})
        except Exception as exc:
            self._on_transfer_event("done", {"transfer_id": transfer_id, "status": "failed", "error": str(exc)})
        finally:
            self._active_cancels.pop(transfer_id, None)
            try:
                sock.close()
            except OSError:
                pass

    def cancel_transfer(self, transfer_id: str) -> bool:
        ev = self._active_cancels.get(transfer_id)
        if ev:
            ev.set()
            return True
        return False

    def send_files_rfcomm(
        self,
        transfer_id: str,
        target_addr: str,
        target_name: str,
        channel: int,
        manifest: List[dict],
        total_bytes: int,
        verify_checksum: bool,
        message: str = "",
    ) -> None:
        """Send a manifest of local files to another CopyFi PC via Bluetooth RFCOMM."""
        cancel_ev = threading.Event()
        self._active_cancels[transfer_id] = cancel_ev
        sock: Optional[socket.socket] = None
        start_ts = time.time()
        try:
            self._on_transfer_event("start", {
                "transfer_id": transfer_id,
                "direction": "outgoing",
                "transport": "bluetooth",
                "peer_name": target_name or target_addr,
                "peer_host": target_addr,
                "file_count": len(manifest),
                "total_bytes": total_bytes,
                "bytes_done": 0,
                "speed": 0,
                "eta": 0,
                "status": "connecting",
                "current_file": "Connecting over Bluetooth…",
            })
            if not self.supported:
                raise RuntimeError("Bluetooth sockets are not supported on this system")

            sock = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_STREAM, socket.BTPROTO_RFCOMM)
            sock.settimeout(12.0)
            sock.connect((target_addr, int(channel or DEFAULT_BT_CHANNEL)))
            sock.settimeout(60.0)

            self_info = self._get_self_info()
            file_headers = []
            for item in manifest:
                sha = ""
                if verify_checksum:
                    h = hashlib.sha256()
                    with open(item["abs_path"], "rb") as f:
                        while True:
                            if cancel_ev.is_set():
                                raise InterruptedError("Cancelled")
                            c = f.read(BT_CHUNK_SIZE * 4)
                            if not c:
                                break
                            h.update(c)
                    sha = h.hexdigest()
                file_headers.append({
                    "rel_path": item["rel_path"],
                    "name": item["name"],
                    "size": item["size"],
                    "sha256": sha,
                })

            _send_json(sock, {
                "type": "offer",
                "sender_name": self_info.get("device_name", "CopyFi"),
                "sender_id": self_info.get("device_id", ""),
                "message": message,
                "files": file_headers,
            })
            resp = _recv_json(sock, cancel_ev)
            if not resp.get("accepted"):
                raise RuntimeError(resp.get("reason") or "Receiver declined the Bluetooth transfer")

            bytes_done = 0
            send_start = time.time()
            last_emit = 0.0
            for idx, item in enumerate(manifest):
                if cancel_ev.is_set():
                    raise InterruptedError("Cancelled")
                with open(item["abs_path"], "rb") as f:
                    while True:
                        if cancel_ev.is_set():
                            raise InterruptedError("Cancelled")
                        chunk = f.read(BT_CHUNK_SIZE)
                        if not chunk:
                            break
                        sock.sendall(chunk)
                        bytes_done += len(chunk)
                        now = time.time()
                        if now - last_emit >= 0.15 or bytes_done == total_bytes:
                            last_emit = now
                            elapsed = max(0.001, now - send_start)
                            speed = bytes_done / elapsed
                            eta = (total_bytes - bytes_done) / speed if speed > 0 else 0
                            self._on_transfer_event("progress", {
                                "transfer_id": transfer_id,
                                "current_file": item["rel_path"],
                                "file_index": idx + 1,
                                "file_count": len(manifest),
                                "bytes_done": bytes_done,
                                "total_bytes": total_bytes,
                                "speed": speed,
                                "eta": eta,
                                "status": "active",
                            })

            ack = _recv_json(sock, cancel_ev)
            if not ack.get("ok"):
                raise RuntimeError(ack.get("error") or "Receiver reported an error")

            self._on_transfer_event("done", {
                "transfer_id": transfer_id,
                "status": "completed",
                "bytes_done": bytes_done,
                "total_bytes": total_bytes,
                "elapsed": max(0.001, time.time() - send_start),
            })
        except InterruptedError:
            self._on_transfer_event("done", {"transfer_id": transfer_id, "status": "cancelled", "error": "Cancelled"})
        except Exception as exc:
            self._on_transfer_event("done", {
                "transfer_id": transfer_id,
                "status": "failed",
                "error": f"{exc} (Tip: ensure CopyFi is running on the target PC or use Windows Bluetooth Send)",
            })
        finally:
            self._active_cancels.pop(transfer_id, None)
            if sock:
                try:
                    sock.close()
                except OSError:
                    pass
