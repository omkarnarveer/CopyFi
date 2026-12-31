"""Object-oriented security policy, sensitive-data redaction, rate limiting, and public view DTOs.

Centralizes industry-standard defenses (CWE-200 info exposure, CWE-307 brute force,
CWE-352 CSRF, DNS rebinding, strict CSP) with zero external dependencies.
"""

from __future__ import annotations

import hmac
import re
import secrets
import threading
import time
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Tuple


class SensitiveDataRedactor:
    """Redacts network identifiers, paths, and credentials from UI-visible text and logs."""

    _IPV4_PORT_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")
    _IPV6_RE = re.compile(
        r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b|\[[0-9a-fA-F:]+\](?::\d{1,5})?"
    )
    _MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
    _WEBDAV_UNC_RE = re.compile(r"\\\\[^\\@\s]+@\d+\\[^\s\"']*")
    _URL_HOST_RE = re.compile(r"https?://(?:(?:\d{1,3}\.){3}\d{1,3}|[A-Za-z0-9-]+\.local)(?::\d{1,5})?(?:/[^\s\"']*)?", re.IGNORECASE)
    _DAV_URL_RE = re.compile(r"dav://[^\s\"']+", re.IGNORECASE)
    _PIN_QS_RE = re.compile(r"([?&](?:pin|pair|token|cid)=)[^&\s\"']+", re.IGNORECASE)
    _PORT_WORD_RE = re.compile(r"\b(?:TCP|UDP)\s+(?:localport=)?\d{2,5}\b", re.IGNORECASE)
    _PORT_NUM_RE = re.compile(r"\bport\s+\d{2,5}\b", re.IGNORECASE)
    _USER_PATH_RE = re.compile(r"[A-Za-z]:\\Users\\[^\\/\s\"']+", re.IGNORECASE)
    _PHYS_DRIVE_RE = re.compile(r"\\\\\.\\PhysicalDrive\d+", re.IGNORECASE)
    _CRYPTO_ALGO_RE = re.compile(
        r"\b(?:PBKDF2(?:-HMAC-SHA256)?|AES-?256(?:-GCM)?|AES-?GCM|HMAC(?:-SHA256)?|SHA-?256|DH-?2048|STARTTLS|SSL\s*/\s*TLS|TLSv?\d*(?:\.\d+)?|OpenSSL|DPAPI|WebDAV|mDNS|RFCOMM)\b",
        re.IGNORECASE,
    )

    def redact(self, text: Any) -> str:
        raw = str(text or "")
        if not raw:
            return ""
        out = self._PIN_QS_RE.sub(r"\1[redacted]", raw)
        out = self._WEBDAV_UNC_RE.sub("[shared network location]", out)
        out = self._URL_HOST_RE.sub("[local link]", out)
        out = self._DAV_URL_RE.sub("[network share link]", out)
        out = self._MAC_RE.sub("[redacted]", out)
        out = self._IPV4_PORT_RE.sub("[local device]", out)
        out = self._IPV6_RE.sub("[local device]", out)
        out = self._USER_PATH_RE.sub(r"~", out)
        out = self._PHYS_DRIVE_RE.sub("physical disk", out)
        out = self._PORT_WORD_RE.sub("local network", out)
        out = self._PORT_NUM_RE.sub("local channel", out)
        out = self._CRYPTO_ALGO_RE.sub("protected", out)
        return out

    def sanitize_error(self, exc: Any, fallback: str = "Operation failed") -> str:
        raw = str(exc or "").strip()
        if not raw:
            return fallback
        cleaned = self.redact(raw)
        if "\n" in cleaned:
            cleaned = cleaned.splitlines()[0].strip()
        return cleaned[:240] or fallback


class SecurityHeadersPolicy:
    """Applies strict OWASP-recommended HTTP response headers."""

    CSP_STRICT = (
        "default-src 'self'; "
        "img-src 'self' data: blob:; "
        "media-src 'self' blob:; "
        "style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; "
        "connect-src 'self'; "
        "frame-src 'self' blob:; "
        "object-src 'none'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )

    def __init__(self, is_https: bool = False) -> None:
        self._is_https = bool(is_https)

    def apply(self, handler: Any, *, is_document: bool = False, no_store: bool = False) -> None:
        handler.send_header("X-Content-Type-Options", "nosniff")
        handler.send_header("X-Frame-Options", "DENY")
        handler.send_header("Referrer-Policy", "no-referrer")
        handler.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
        handler.send_header("Cross-Origin-Resource-Policy", "same-origin")
        if is_document:
            handler.send_header("Content-Security-Policy", self.CSP_STRICT)
        if self._is_https:
            handler.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        if no_store:
            handler.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
            handler.send_header("Pragma", "no-cache")
            handler.send_header("Expires", "0")


class RateLimiter:
    """Thread-safe sliding-window lockout guard against brute-force PIN attempts."""

    def __init__(self, max_attempts: int = 5, window_seconds: float = 60.0, lockout_seconds: float = 60.0) -> None:
        self._max_attempts = max(1, int(max_attempts))
        self._window = float(window_seconds)
        self._lockout = float(lockout_seconds)
        self._lock = threading.Lock()
        self._attempts: Dict[str, List[float]] = {}
        self._locked_until: Dict[str, float] = {}

    def check(self, key: str) -> Tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            until = self._locked_until.get(key, 0.0)
            if until > now:
                return False, max(1, int(round(until - now)))
            if key in self._locked_until:
                self._locked_until.pop(key, None)
            recent = [t for t in self._attempts.get(key, []) if (now - t) <= self._window]
            self._attempts[key] = recent
            return True, 0

    def record_failure(self, key: str) -> Tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            recent = [t for t in self._attempts.get(key, []) if (now - t) <= self._window]
            recent.append(now)
            self._attempts[key] = recent
            if len(recent) >= self._max_attempts:
                self._locked_until[key] = now + self._lockout
                self._attempts.pop(key, None)
                return True, int(self._lockout)
            return False, max(0, self._max_attempts - len(recent))

    def record_success(self, key: str) -> None:
        with self._lock:
            self._attempts.pop(key, None)
            self._locked_until.pop(key, None)


class LoopbackRequestGuard:
    """Protects the desktop control server against DNS rebinding and cross-site request forgery."""

    def __init__(self, port: int, csrf_token: Optional[str] = None) -> None:
        self._port = int(port)
        self.csrf_token = csrf_token or secrets.token_urlsafe(24)

    def _allowed_hosts(self) -> Tuple[str, ...]:
        return (f"127.0.0.1:{self._port}", f"localhost:{self._port}", "127.0.0.1", "localhost")

    def validate_host(self, host_header: str) -> bool:
        if not host_header:
            return True
        return host_header.strip().lower() in self._allowed_hosts()

    def validate_origin(self, origin_header: str) -> bool:
        if not origin_header:
            return True
        low = origin_header.strip().lower()
        return low in (f"http://127.0.0.1:{self._port}", f"http://localhost:{self._port}")

    def validate_csrf(self, provided_token: str) -> bool:
        if not provided_token:
            return False
        return hmac.compare_digest(provided_token.encode("utf-8"), self.csrf_token.encode("utf-8"))


class DeviceRefRegistry:
    """Maps opaque session tokens (`dref_...`) to internal device/network endpoints."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._by_key: Dict[str, str] = {}
        self._by_ref: Dict[str, Dict[str, Any]] = {}

    def register(self, key: str, payload: Dict[str, Any]) -> str:
        with self._lock:
            ref = self._by_key.get(key)
            if not ref:
                ref = f"dref_{secrets.token_hex(8)}"
                self._by_key[key] = ref
            self._by_ref[ref] = dict(payload)
            return ref

    def resolve(self, ref: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            rec = self._by_ref.get((ref or "").strip())
            return dict(rec) if rec else None


class BasePublicView(ABC):
    """Abstract base presenter guaranteeing explicit allowlisted serialization."""

    @abstractmethod
    def to_dict(self) -> dict:
        raise NotImplementedError


class WebHostInfoView(BasePublicView):
    """Sanitized host info DTO for Web Drop browsers (zero IP, port, device UUID, MAC, or BT address)."""

    def __init__(
        self,
        *,
        app: str,
        version: str,
        device_name: str,
        os_name: str,
        shared_count: int,
        shares_rev: int,
        require_pin: bool,
        pin_ok: bool,
        require_web_approval: bool,
        approved: bool,
        enc_supported: bool,
        disconnected: bool,
        https_active: bool,
        ui_version: str,
    ) -> None:
        self._data = {
            "app": app,
            "version": version,
            "device_name": device_name or "CopyFi Host",
            "os": os_name,
            "shared_count": int(shared_count),
            "shares_rev": int(shares_rev),
            "require_pin": bool(require_pin),
            "pin_ok": bool(pin_ok),
            "require_web_approval": bool(require_web_approval),
            "approved": bool(approved),
            "enc_supported": bool(enc_supported),
            "disconnected": bool(disconnected),
            "https_active": bool(https_active),
            "ui_version": ui_version,
        }

    def to_dict(self) -> dict:
        return dict(self._data)


class PeerDeviceView(BasePublicView):
    """Sanitized CopyFi peer DTO for desktop UI (opaque ref_id; no raw IP/port/MAC)."""

    def __init__(self, ref_id: str, peer: dict) -> None:
        self._data = {
            "ref_id": ref_id,
            "device_id": str(peer.get("device_id") or ""),
            "device_name": str(peer.get("device_name") or "CopyFi Device"),
            "os": str(peer.get("os") or "Unknown"),
            "avatar_color": str(peer.get("avatar_color") or "#0A84FF"),
            "shared_count": int(peer.get("shared_count") or 0),
            "last_seen": float(peer.get("last_seen") or 0),
        }

    def to_dict(self) -> dict:
        return dict(self._data)


class WebClientView(BasePublicView):
    """Sanitized Web Drop browser client DTO for desktop UI (no raw IP or raw client_id)."""

    def __init__(self, ref_id: str, client: dict) -> None:
        self._data = {
            "ref_id": ref_id,
            "name": str(client.get("name") or client.get("device_hint") or "Web Device"),
            "device_hint": str(client.get("device_hint") or "Web Browser"),
            "active_transfer": bool(client.get("active_transfer", False)),
            "last_seen": float(client.get("last_seen") or 0),
        }

    def to_dict(self) -> dict:
        return dict(self._data)


class LanDeviceView(BasePublicView):
    """Sanitized Wi-Fi/LAN device DTO for desktop UI (no raw IP, port, or MAC)."""

    def __init__(self, ref_id: str, device: dict, redactor: SensitiveDataRedactor) -> None:
        raw_name = str(device.get("name") or "")
        hint = str(device.get("device_hint") or "Wi-Fi / LAN Device")
        clean_name = redactor.redact(raw_name).strip()
        if not clean_name or "[local device]" in clean_name:
            clean_name = "Router / Gateway" if device.get("is_router") else ("Mobile / Wi-Fi Device" if "Mobile" in raw_name else hint)
        self._data = {
            "ref_id": ref_id,
            "name": clean_name,
            "device_hint": redactor.redact(hint),
            "kind": str(device.get("kind") or "lan"),
            "is_router": bool(device.get("is_router", False)),
            "is_copyfi": bool(device.get("is_copyfi", False)),
            "is_webdrop": bool(device.get("is_webdrop", False)),
            "active_transfer": bool(device.get("active_transfer", False)),
            "paired": bool(device.get("paired", False)),
            "os": str(device.get("os") or ""),
            "session_id": str(device.get("session_id") or ""),
            "sas_code": str(device.get("sas_code") or ""),
            "last_seen": float(device.get("last_seen") or 0),
        }

    def to_dict(self) -> dict:
        return dict(self._data)


class BluetoothDeviceView(BasePublicView):
    """Sanitized Bluetooth device DTO for desktop UI (no raw Bluetooth MAC address)."""

    def __init__(self, ref_id: str, device: dict) -> None:
        self._data = {
            "ref_id": ref_id,
            "name": str(device.get("name") or "Bluetooth Device"),
            "kind": str(device.get("kind") or "Device"),
            "paired": bool(device.get("paired", False)),
        }

    def to_dict(self) -> dict:
        return dict(self._data)


class PairedSessionView(BasePublicView):
    """Sanitized paired session DTO for desktop UI (no peer IP, port, or cryptographic keys)."""

    def __init__(self, session: dict) -> None:
        self._data = {
            "session_id": str(session.get("session_id") or ""),
            "peer_id": str(session.get("peer_id") or ""),
            "peer_name": str(session.get("peer_name") or "Paired Device"),
            "sas_code": str(session.get("sas_code") or ""),
            "roles": list(session.get("roles") or []),
            "encrypted": bool(session.get("encrypted", False)),
            "created_at": float(session.get("created_at") or 0),
            "updated_at": float(session.get("updated_at") or 0),
        }

    def to_dict(self) -> dict:
        return dict(self._data)


class NetworkStatusView(BasePublicView):
    """Sanitized network summary DTO for desktop UI (no raw IP, port, subnet, or local URLs)."""

    def __init__(
        self,
        *,
        discovery_status: str,
        scanning: bool,
        last_scan_ts: float,
        server_error: str,
        https_active: bool,
        mdns_active: bool,
        interfaces: List[dict],
        redactor: SensitiveDataRedactor,
    ) -> None:
        self._data = {
            "online": True,
            "discovery_status": str(discovery_status or "active"),
            "scanning": bool(scanning),
            "last_scan_ts": float(last_scan_ts or 0),
            "server_error": redactor.sanitize_error(server_error, "") if server_error else "",
            "scheme": "https" if https_active else "http",
            "https_active": bool(https_active),
            "mdns_active": bool(mdns_active),
            "interfaces": interfaces,
        }

    def to_dict(self) -> dict:
        return dict(self._data)
