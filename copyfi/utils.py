"""Utilities for CopyFi: portable storage, config, safe paths, NICs, drives, checksums."""

from __future__ import annotations

import ctypes
import hashlib
import ipaddress
import json
import mimetypes
import os
import platform
import re
import secrets
import shutil
import socket
import string
import sys
import threading
import time
import uuid
from ctypes import wintypes
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from . import APP_NAME, APP_VERSION, DEFAULT_DISCOVERY_PORT, DEFAULT_SHARE_PORT

CHUNK_SIZE = 4 * 1024 * 1024  # 4 MiB streaming buffer
WINDOWS_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}
INVALID_FILENAME_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
AVATAR_PALETTE = [
    "#0A84FF", "#00BFA6", "#5E5CE6", "#FF9F0A",
    "#30D158", "#FF375F", "#64D2FF", "#BF5AF2",
]


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def get_app_base_dir() -> Path:
    """Directory beside the executable (or repo root when running from source)."""
    if is_frozen():
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def get_resource_dir() -> Path:
    """Directory containing bundled read-only assets/web files."""
    if is_frozen() and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)  # type: ignore[attr-defined]
    return Path(__file__).resolve().parent


def get_portable_data_dir() -> Path:
    """Portable CopyFi_data folder next to the exe, falling back to user home if read-only."""
    preferred = get_app_base_dir() / f"{APP_NAME}_data"
    try:
        preferred.mkdir(parents=True, exist_ok=True)
        probe = preferred / ".write_probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return preferred
    except OSError:
        fallback = Path.home() / f".{APP_NAME.lower()}"
        fallback.mkdir(parents=True, exist_ok=True)
        return fallback


def get_default_receive_dir() -> Path:
    downloads = Path.home() / "Downloads" / APP_NAME
    try:
        downloads.mkdir(parents=True, exist_ok=True)
        return downloads
    except OSError:
        fallback = get_portable_data_dir() / "Received"
        fallback.mkdir(parents=True, exist_ok=True)
        return fallback


def get_default_device_name() -> str:
    host = socket.gethostname().strip()
    if not host:
        host = platform.node().strip() or "CopyFi-PC"
    return host[:48]


def default_config() -> dict:
    device_id = str(uuid.uuid4())
    color = AVATAR_PALETTE[hash(device_id) % len(AVATAR_PALETTE)]
    return {
        "device_id": device_id,
        "device_name": get_default_device_name(),
        "avatar_color": color,
        "receive_dir": str(get_default_receive_dir()),
        "share_port": DEFAULT_SHARE_PORT,
        "discovery_port": DEFAULT_DISCOVERY_PORT,
        "bind_interface": "auto",  # "auto" or specific IPv4 string
        "auto_accept": False,
        "require_dest_confirm": True,
        "run_in_background": True,
        "desktop_notifications": True,
        "trusted_devices": [],  # list of {"device_id": ..., "device_name": ...}
        "require_pin": False,
        "require_handshake": True,
        "require_web_approval": False,
        "encrypt_transfers": True,
        "https_enabled": False,
        "mdns_enabled": True,
        "qr_dynamic_enabled": False,
        "qr_embed_pin": False,
        "qr_rotate_seconds": 30,
        "pin_code": f"{secrets.randbelow(900000) + 100000}",
        "conflict_policy": "merge",  # merge | resume | rename | overwrite | skip
        "verify_checksum": True,
        "parallel_transfers": 4,
        "theme": "light",  # light | dark
        "bluetooth_enabled": True,
        "bluetooth_channel": 0,  # 0 = auto allocate
        "shares": [],  # [{"id", "name", "path", "kind", "allow_upload", "enabled"}]
        "clone_defaults": {
            "copy_mode": "intelligent",  # intelligent | forensic
            "verify_fs": False,
            "rapid_delta": False,
            "ssd_trim": True,
            "power_action_enabled": False,
            "power_action": "shutdown",  # shutdown | restart | sleep | hibernate
        },
        "backup_defaults": {
            "compression": "medium",  # none | fast | medium | high
            "copy_mode": "intelligent",  # intelligent | exact
            "split_size_mb": 0,  # 0 = automatic / single file
            "auto_verify": True,
            "rate_limit_enabled": False,
            "rate_limit_mbps": 500,
            "verify_fs": False,
            "filename_prefix": "{HOST}-{DATE}-{IMAGEID}",
            "comments": "",
            "retention_full_keep": 4,
            "retention_auto_purge_gb": 5,
            "power_action_enabled": False,
            "power_action": "shutdown",
        },
        "email_settings": {
            "enabled": False,
            "smtp_host": "",
            "smtp_port": 587,
            "security": "starttls",  # starttls | ssl | none
            "username": "",
            "password_enc": "",  # Windows DPAPI protected token
            "from_addr": "",
            "to_addr": "",
            "send_on_success": True,
            "send_on_failure": True,
        },
    }


class ConfigStore:
    """Thread-safe portable JSON config storage."""

    def __init__(self, path: Optional[Path] = None) -> None:
        self.path = path or (get_portable_data_dir() / "config.json")
        self._lock = threading.RLock()
        self.data: dict = {}
        self.load()

    def load(self) -> dict:
        with self._lock:
            base = default_config()
            if self.path.exists():
                try:
                    loaded = json.loads(self.path.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        base.update(loaded)
                except (OSError, json.JSONDecodeError):
                    pass
            # Ensure critical fields remain valid
            if not base.get("device_id"):
                base["device_id"] = str(uuid.uuid4())
            if not base.get("device_name"):
                base["device_name"] = get_default_device_name()
            if not base.get("pin_code"):
                base["pin_code"] = f"{secrets.randbelow(900000) + 100000}"
            if not isinstance(base.get("shares"), list):
                base["shares"] = []
            if not isinstance(base.get("trusted_devices"), list):
                base["trusted_devices"] = []
            try:
                port = int(base.get("share_port", DEFAULT_SHARE_PORT))
                base["share_port"] = port if 1024 <= port <= 65535 else DEFAULT_SHARE_PORT
            except (TypeError, ValueError):
                base["share_port"] = DEFAULT_SHARE_PORT
            try:
                par = int(base.get("parallel_transfers", 4))
                base["parallel_transfers"] = max(1, min(12, par))
            except (TypeError, ValueError):
                base["parallel_transfers"] = 4
            if base.get("conflict_policy") not in ("merge", "resume", "rename", "overwrite", "skip"):
                base["conflict_policy"] = "merge"
            if base.get("theme") not in ("light", "dark"):
                base["theme"] = "light"
            self.data = base
            self.save()
            return dict(self.data)

    def save(self) -> None:
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.data, indent=2), encoding="utf-8")
            os.replace(tmp, self.path)

    def get(self, key: str, default=None):
        with self._lock:
            return self.data.get(key, default)

    def snapshot(self) -> dict:
        with self._lock:
            return json.loads(json.dumps(self.data))

    def update(self, patch: dict) -> dict:
        with self._lock:
            self.data.update(patch)
            self.save()
            return json.loads(json.dumps(self.data))


def format_bytes(num: float) -> str:
    n = float(max(0, num))
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if n < 1024.0 or unit == "PB":
            return f"{int(n)} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n:.1f} PB"


def sanitize_filename(name: str, fallback: str = "file") -> str:
    """Sanitize a single path segment safely for Windows/POSIX filesystems."""
    cleaned = INVALID_FILENAME_CHARS.sub("_", name or "")
    cleaned = cleaned.strip().rstrip(". ")
    if not cleaned or cleaned in (".", ".."):
        return fallback
    stem = cleaned.split(".")[0].upper()
    if stem in WINDOWS_RESERVED_NAMES:
        cleaned = f"_{cleaned}"
    return cleaned[:200]


def sanitize_relpath(relpath: str) -> str:
    """Sanitize a relative POSIX-style path (blocks traversal & absolute paths)."""
    raw = (relpath or "").replace("\\", "/").strip()
    raw = raw.lstrip("/")
    # Strip Windows drive prefix if accidentally passed (e.g., C:/foo -> C/foo)
    if len(raw) >= 2 and raw[1] == ":" and raw[0].isalpha():
        raw = raw[0] + "/" + raw[2:].lstrip("/")
    parts = []
    for part in raw.split("/"):
        part = part.strip()
        if not part or part == ".":
            continue
        if part == "..":
            continue
        parts.append(sanitize_filename(part, fallback="item"))
    if not parts:
        return "file"
    return "/".join(parts)


def _norm_real(p: Path) -> str:
    """Resolve symlinks and strip Windows extended-length prefix (Python 3.10.0 quirk)."""
    s = os.path.realpath(str(p))
    if s.startswith("\\\\?\\UNC\\"):
        s = "\\\\" + s[8:]
    elif s.startswith("\\\\?\\"):
        s = s[4:]
    return os.path.normcase(os.path.abspath(s))


def is_within_root(root: Path, candidate: Path) -> bool:
    """Strict path-jail check preventing symlink/traversal escapes."""
    try:
        root_real = _norm_real(root)
        cand_real = _norm_real(candidate)
        return os.path.commonpath([root_real, cand_real]) == root_real
    except (ValueError, OSError):
        return False


def resolve_destination_path(base_dir: Path, relpath: str, conflict_policy: str = "merge") -> Tuple[Optional[Path], str]:
    """
    Returns (destination_path, action) where action is 'write' or 'skip'.
    'merge' merges same-named folders in place with NO duplicate '(1)' copies.
    Enforces that the final path stays strictly within base_dir.
    """
    safe_rel = sanitize_relpath(relpath)
    target = base_dir.joinpath(*safe_rel.split("/"))
    if not is_within_root(base_dir, target):
        raise ValueError("Resolved path escapes destination directory")
    target.parent.mkdir(parents=True, exist_ok=True)
    if not target.exists():
        return target, "write"
    if conflict_policy in ("merge", "overwrite", "resume"):
        return target, "write"
    if conflict_policy == "skip":
        return target, "skip"
    parent = target.parent
    stem = target.stem
    suffix = target.suffix
    idx = 1
    while True:
        cand = parent / f"{stem} ({idx}){suffix}"
        if not cand.exists():
            return cand, "write"
        idx += 1


def file_matches_existing(existing: Path, expected_size: int, expected_sha256: str = "") -> bool:
    """True when an existing destination file is already an exact match (prevents duplicates on merge)."""
    if not existing.exists() or not existing.is_file():
        return False
    try:
        st = existing.stat()
    except OSError:
        return False
    if st.st_size != expected_size:
        return False
    if expected_sha256:
        try:
            return compute_sha256(existing).lower() == expected_sha256.lower()
        except OSError:
            return False
    return True


def compute_sha256(path: Path, cancel_event: Optional[threading.Event] = None) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            if cancel_event and cancel_event.is_set():
                raise InterruptedError("Cancelled")
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def guess_mime(path: str) -> str:
    ctype, _ = mimetypes.guess_type(path)
    return ctype or "application/octet-stream"


def list_network_interfaces() -> List[dict]:
    """Return active IPv4 network interfaces with subnet & broadcast details."""
    results: List[dict] = []
    seen_ips = set()

    if sys.platform == "win32":
        # Prefer ipconfig/PowerShell-free Win32 GetAdaptersAddresses or reliable socket + iphlpapi
        results = _list_windows_ipv4_interfaces()
        for item in results:
            seen_ips.add(item["ip"])

    if not results:
        try:
            for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
                ip = info[4][0]
                if ip.startswith("127.") or ip in seen_ips:
                    continue
                seen_ips.add(ip)
                net = ipaddress.IPv4Network(f"{ip}/24", strict=False)
                results.append({
                    "name": "Local Network",
                    "ip": ip,
                    "prefix": 24,
                    "broadcast": str(net.broadcast_address),
                    "is_virtual": False,
                    "is_apipa": ip.startswith("169.254."),
                    "is_wifi": False,
                    "score": _score_interface("Local Network", ip, False),
                })
        except OSError:
            pass

    # Detect outbound primary IP via UDP connect (doesn't send packets)
    primary_ip = get_outbound_local_ip()
    if primary_ip and primary_ip not in seen_ips and not primary_ip.startswith("127."):
        net = ipaddress.IPv4Network(f"{primary_ip}/24", strict=False)
        results.append({
            "name": "Primary Interface",
            "ip": primary_ip,
            "prefix": 24,
            "broadcast": str(net.broadcast_address),
            "is_virtual": False,
            "is_apipa": primary_ip.startswith("169.254."),
            "is_wifi": False,
            "score": 95,
        })

    for item in results:
        if primary_ip and item["ip"] == primary_ip and not item["is_apipa"]:
            item["score"] += 30
            item["primary"] = True
        else:
            item["primary"] = False

    results.sort(key=lambda x: (-x["score"], x["name"], x["ip"]))
    if results and not any(r.get("primary") for r in results):
        results[0]["primary"] = True
    return results


def _score_interface(name: str, ip: str, is_virtual: bool) -> int:
    score = 50
    lname = (name or "").lower()
    if ip.startswith("169.254."):
        score -= 60
    if is_virtual or any(k in lname for k in ("vethernet", "hyper-v", "virtualbox", "vmware", "wsl", "docker", "loopback", "tap-", "tun")):
        score -= 35
    if any(k in lname for k in ("wi-fi", "wifi", "wlan", "wireless")):
        score += 20
    if "ethernet" in lname and not is_virtual:
        score += 18
    if ip.startswith("192.168."):
        score += 15
    elif ip.startswith("10."):
        score += 10
    elif ip.startswith("172."):
        try:
            second = int(ip.split(".")[1])
            if 16 <= second <= 31:
                score += 6
        except (ValueError, IndexError):
            pass
    return score


def _list_windows_ipv4_interfaces() -> List[dict]:
    """Query Windows IPv4 unicast addresses using iphlpapi.GetAdaptersAddresses."""
    AF_INET = 2
    GAA_FLAG_INCLUDE_PREFIX = 0x0010
    ERROR_BUFFER_OVERFLOW = 111
    IF_TYPE_SOFTWARE_LOOPBACK = 24
    IF_TYPE_IEEE80211 = 71
    IF_OPER_STATUS_UP = 1

    class SOCKADDR_IN(ctypes.Structure):
        _fields_ = [
            ("sin_family", ctypes.c_ushort),
            ("sin_port", ctypes.c_ushort),
            ("sin_addr", ctypes.c_ubyte * 4),
            ("sin_zero", ctypes.c_char * 8),
        ]

    class SOCKET_ADDRESS(ctypes.Structure):
        _fields_ = [
            ("lpSockaddr", ctypes.POINTER(SOCKADDR_IN)),
            ("iSockaddrLength", ctypes.c_int),
        ]

    class IP_ADAPTER_UNICAST_ADDRESS(ctypes.Structure):
        pass

    IP_ADAPTER_UNICAST_ADDRESS._fields_ = [
        ("Length", wintypes.ULONG),
        ("Flags", wintypes.DWORD),
        ("Next", ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS)),
        ("Address", SOCKET_ADDRESS),
        ("PrefixOrigin", ctypes.c_int),
        ("SuffixOrigin", ctypes.c_int),
        ("DadState", ctypes.c_int),
        ("ValidLifetime", wintypes.ULONG),
        ("PreferredLifetime", wintypes.ULONG),
        ("LeaseLifetime", wintypes.ULONG),
        ("OnLinkPrefixLength", ctypes.c_ubyte),
    ]

    class IP_ADAPTER_ADDRESSES(ctypes.Structure):
        pass

    IP_ADAPTER_ADDRESSES._fields_ = [
        ("Length", wintypes.ULONG),
        ("IfIndex", wintypes.DWORD),
        ("Next", ctypes.POINTER(IP_ADAPTER_ADDRESSES)),
        ("AdapterName", ctypes.c_char_p),
        ("FirstUnicastAddress", ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS)),
        ("FirstAnycastAddress", ctypes.c_void_p),
        ("FirstMulticastAddress", ctypes.c_void_p),
        ("FirstDnsServerAddress", ctypes.c_void_p),
        ("DnsSuffix", wintypes.LPWSTR),
        ("Description", wintypes.LPWSTR),
        ("FriendlyName", wintypes.LPWSTR),
        ("PhysicalAddress", ctypes.c_ubyte * 8),
        ("PhysicalAddressLength", wintypes.DWORD),
        ("Flags", wintypes.DWORD),
        ("Mtu", wintypes.DWORD),
        ("IfType", wintypes.DWORD),
        ("OperStatus", ctypes.c_int),
    ]

    out: List[dict] = []
    try:
        iphlpapi = ctypes.WinDLL("iphlpapi")
        GetAdaptersAddresses = iphlpapi.GetAdaptersAddresses
        GetAdaptersAddresses.argtypes = [
            wintypes.ULONG, wintypes.ULONG, ctypes.c_void_p,
            ctypes.POINTER(IP_ADAPTER_ADDRESSES), ctypes.POINTER(wintypes.ULONG),
        ]
        GetAdaptersAddresses.restype = wintypes.ULONG

        buf_len = wintypes.ULONG(15000)
        buf = ctypes.create_string_buffer(buf_len.value)
        res = GetAdaptersAddresses(
            AF_INET, GAA_FLAG_INCLUDE_PREFIX, None,
            ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES)), ctypes.byref(buf_len),
        )
        if res == ERROR_BUFFER_OVERFLOW:
            buf = ctypes.create_string_buffer(buf_len.value)
            res = GetAdaptersAddresses(
                AF_INET, GAA_FLAG_INCLUDE_PREFIX, None,
                ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES)), ctypes.byref(buf_len),
            )
        if res != 0:
            return out

        ptr = ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES))
        while ptr:
            ad = ptr.contents
            if ad.IfType != IF_TYPE_SOFTWARE_LOOPBACK and ad.OperStatus == IF_OPER_STATUS_UP:
                name = ad.FriendlyName or ad.Description or "Adapter"
                desc = (ad.Description or "").lower()
                is_wifi = (ad.IfType == IF_TYPE_IEEE80211) or ("wi-fi" in name.lower()) or ("wireless" in desc)
                is_virtual = any(
                    k in name.lower() or k in desc
                    for k in ("vethernet", "hyper-v", "virtual", "vmware", "virtualbox", "wsl", "docker", "tap", "wireguard")
                )
                uptr = ad.FirstUnicastAddress
                while uptr:
                    ua = uptr.contents
                    sa_ptr = ua.Address.lpSockaddr
                    if sa_ptr and sa_ptr.contents.sin_family == AF_INET:
                        ip = ".".join(str(b) for b in sa_ptr.contents.sin_addr)
                        if not ip.startswith("127.") and ip != "0.0.0.0":
                            prefix = int(ua.OnLinkPrefixLength) if 1 <= ua.OnLinkPrefixLength <= 32 else 24
                            net = ipaddress.IPv4Network(f"{ip}/{prefix}", strict=False)
                            out.append({
                                "name": name,
                                "description": ad.Description or name,
                                "ip": ip,
                                "prefix": prefix,
                                "broadcast": str(net.broadcast_address),
                                "is_virtual": is_virtual,
                                "is_apipa": ip.startswith("169.254."),
                                "is_wifi": is_wifi,
                                "score": _score_interface(name + " " + desc, ip, is_virtual),
                            })
                    uptr = ua.Next
            ptr = ad.Next
    except OSError:
        return out
    return out


def get_outbound_local_ip() -> Optional[str]:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.2)
        try:
            s.connect(("192.254.254.254", 1))
            return s.getsockname()[0]
        finally:
            s.close()
    except OSError:
        return None


def get_primary_ip(preferred: str = "auto") -> str:
    if preferred and preferred != "auto":
        ifaces = list_network_interfaces()
        for iface in ifaces:
            if iface["ip"] == preferred:
                return preferred
        return preferred
    ifaces = list_network_interfaces()
    for iface in ifaces:
        if not iface["is_apipa"] and not iface["is_virtual"]:
            return iface["ip"]
    if ifaces:
        return ifaces[0]["ip"]
    return "127.0.0.1"


def list_drives() -> List[dict]:
    """List ALL mounted drives and partitions (Windows logical + NTFS folder-mounted volumes, or POSIX root)."""
    drives: List[dict] = []
    seen_paths = set()
    if sys.platform == "win32":
        kernel32 = ctypes.WinDLL("kernel32")
        kernel32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
        kernel32.GetDriveTypeW.restype = wintypes.UINT
        kernel32.GetVolumeInformationW.argtypes = [
            wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD), wintypes.LPWSTR, wintypes.DWORD,
        ]
        kernel32.GetVolumeInformationW.restype = wintypes.BOOL
        kernel32.FindFirstVolumeW.argtypes = [wintypes.LPWSTR, wintypes.DWORD]
        kernel32.FindFirstVolumeW.restype = wintypes.HANDLE
        kernel32.FindNextVolumeW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD]
        kernel32.FindNextVolumeW.restype = wintypes.BOOL
        kernel32.FindVolumeClose.argtypes = [wintypes.HANDLE]
        kernel32.GetVolumePathNamesForVolumeNameW.argtypes = [
            wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
        ]
        kernel32.GetVolumePathNamesForVolumeNameW.restype = wintypes.BOOL

        DRIVE_TYPES = {
            0: "Unknown",
            1: "Invalid",
            2: "Removable",
            3: "Fixed",
            4: "Network",
            5: "Optical",
            6: "RAM Disk",
        }

        def _describe_volume(root: str, is_mount_point: bool = False) -> Optional[dict]:
            norm = root.lower()
            if norm in seen_paths:
                return None
            seen_paths.add(norm)
            dtype_code = kernel32.GetDriveTypeW(root)
            dtype = "Mounted Partition" if is_mount_point else DRIVE_TYPES.get(dtype_code, "Drive")
            if dtype_code in (0, 1) and not is_mount_point:
                return None
            label_buf = ctypes.create_unicode_buffer(256)
            fs_buf = ctypes.create_unicode_buffer(256)
            try:
                ok = kernel32.GetVolumeInformationW(root, label_buf, 256, None, None, None, fs_buf, 256)
                label = label_buf.value if ok else ""
                fs_name = fs_buf.value if ok else ""
            except OSError:
                label, fs_name = "", ""
            try:
                usage = shutil.disk_usage(root)
                total, used, free = usage.total, usage.used, usage.free
                ready = True
            except OSError:
                total, used, free, ready = 0, 0, 0, False
            if not ready and dtype == "Optical":
                return None
            letter = root[0].upper() if len(root) >= 2 and root[1] == ":" else root
            if is_mount_point:
                display = f"{label} ({root})" if label else f"Partition ({root})"
            else:
                display = f"{label} ({letter}:)" if label else f"Local Disk ({letter}:)" if dtype == "Fixed" else f"{dtype} ({letter}:)"
            return {
                "letter": letter,
                "path": root,
                "name": display,
                "label": label,
                "type": dtype,
                "filesystem": fs_name,
                "total": total,
                "used": used,
                "free": free,
                "ready": ready,
            }

        bitmask = kernel32.GetLogicalDrives()
        for i, letter in enumerate(string.ascii_uppercase):
            if not (bitmask & (1 << i)):
                continue
            item = _describe_volume(f"{letter}:\\")
            if item:
                drives.append(item)

        # Also enumerate NTFS folder-mounted volumes/partitions without a drive letter
        try:
            vbuf = ctypes.create_unicode_buffer(1024)
            h_vol = kernel32.FindFirstVolumeW(vbuf, 1024)
            if h_vol and h_vol != wintypes.HANDLE(-1).value:
                try:
                    while True:
                        pbuf = ctypes.create_unicode_buffer(1024)
                        ret = wintypes.DWORD(0)
                        if kernel32.GetVolumePathNamesForVolumeNameW(vbuf.value, pbuf, 1024, ctypes.byref(ret)):
                            for mp in [x for x in pbuf[:].split("\x00") if x]:
                                if mp.lower() not in seen_paths:
                                    item = _describe_volume(mp, is_mount_point=not (len(mp) <= 3 and ":" in mp))
                                    if item:
                                        drives.append(item)
                        if not kernel32.FindNextVolumeW(h_vol, vbuf, 1024):
                            break
                finally:
                    kernel32.FindVolumeClose(h_vol)
        except OSError:
            pass
    else:
        usage = shutil.disk_usage("/")
        drives.append({
            "letter": "/",
            "path": "/",
            "name": "Root (/)",
            "label": "Root",
            "type": "Fixed",
            "filesystem": "",
            "total": usage.total,
            "used": usage.used,
            "free": usage.free,
            "ready": True,
        })
    return drives


def open_in_explorer(path: str, select_file: bool = False) -> bool:
    """Open a file or reveal it in Windows Explorer."""
    try:
        p = Path(path)
        if sys.platform == "win32":
            import subprocess
            if select_file and p.exists():
                subprocess.Popen(["explorer", "/select,", str(p)])
            elif p.is_dir():
                os.startfile(str(p))  # type: ignore[attr-defined]
            elif p.exists():
                os.startfile(str(p))  # type: ignore[attr-defined]
            elif p.parent.exists():
                os.startfile(str(p.parent))  # type: ignore[attr-defined]
            else:
                return False
            return True
        return False
    except OSError:
        return False


def get_system_summary() -> dict:
    return {
        "app": APP_NAME,
        "version": APP_VERSION,
        "os": f"{platform.system()} {platform.release()}",
        "arch": platform.machine(),
        "frozen": is_frozen(),
        "data_dir": str(get_portable_data_dir()),
        "uptime_ts": time.time(),
    }


def collect_items_manifest(paths: List[str], include_system_dirs: bool = False) -> Tuple[List[dict], int]:
    """
    Expand a mixed list of local files, folders, and drive partitions into a flat manifest:
      [{"abs_path": str, "rel_path": str, "size": int, "name": str}]
    No file-type, extension, hidden-file, or size restrictions.
    """
    manifest: List[dict] = []
    total_bytes = 0
    seen_roots: Dict[str, int] = {}
    seen_abs: set = set()

    for raw in paths:
        if not raw:
            continue
        p = Path(raw)
        if not p.exists():
            continue
        if p.is_file():
            norm_abs = _norm_real(p)
            if norm_abs in seen_abs:
                continue
            seen_abs.add(norm_abs)
            try:
                size = p.stat().st_size
            except OSError:
                continue
            rel = sanitize_filename(p.name, "file")
            manifest.append({
                "abs_path": str(p),
                "rel_path": rel,
                "size": size,
                "name": p.name,
                "bytes_done": 0,
                "status": "pending",
            })
            total_bytes += size
        elif p.is_dir():
            folder_name = p.name.strip("\\/")
            if not folder_name:
                drive = p.drive.replace(":", "") or "Drive"
                folder_name = f"Drive_{drive}"
            folder_name = sanitize_filename(folder_name, "folder")
            # Merge identically-named root folders instead of creating duplicate wrappers
            for dirpath, dirnames, filenames in os.walk(str(p), onerror=lambda _e: None):
                if not include_system_dirs:
                    dirnames[:] = [
                        d for d in dirnames
                        if d.lower() not in ("$recycle.bin", "system volume information")
                    ]
                rel_dir = os.path.relpath(dirpath, str(p))
                for fname in filenames:
                    full = os.path.join(dirpath, fname)
                    norm_abs = os.path.normcase(os.path.abspath(full))
                    if norm_abs in seen_abs:
                        continue
                    seen_abs.add(norm_abs)
                    try:
                        size = os.path.getsize(full)
                    except OSError:
                        continue
                    if rel_dir in (".", ""):
                        rel = f"{folder_name}/{fname}".replace("\\", "/")
                    else:
                        rel = f"{folder_name}/{rel_dir}/{fname}".replace("\\", "/")
                    rel = sanitize_relpath(rel)
                    manifest.append({
                        "abs_path": full,
                        "rel_path": rel,
                        "size": size,
                        "name": fname,
                        "bytes_done": 0,
                        "status": "pending",
                    })
                    total_bytes += size
    return manifest, total_bytes
