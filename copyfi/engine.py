"""Central CopyFi Engine: Secure Handshake, Persistent Pause/Resume Jobs, WebDAV Shares, LAN & Bluetooth."""

from __future__ import annotations

import base64
import json
import os
import queue
import secrets
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from . import APP_NAME, APP_VERSION
from .bluetooth_transport import (
    BluetoothService,
    open_windows_bt_receive_wizard,
    open_windows_bt_send_wizard,
    open_windows_bt_settings,
)
from .disks import list_physical_disks
from .discovery import DiscoveryService
from .email_alerts import normalize_email_settings, public_email_settings, send_email_async
from .imager import ImageManager, normalize_backup_options
from .mdns import MdnsResponder
from .system_tools import is_admin
from .tls import create_server_ssl_context, ensure_local_tls_cert
from .web_store import (
    load_known_web_clients,
    load_web_inbox,
    save_known_web_clients,
    save_web_inbox,
)
from .jobs import JobStore, RESUMABLE_STATUSES
from .protocol import (
    browse_remote_share,
    list_remote_shares,
    perform_handshake,
    pull_remote_share,
    remote_share_delete,
    remote_share_mkdir,
    remote_share_rename,
    remote_share_upload_file,
    send_clipboard_http,
    send_manifest_http,
)
from .qr import qr_svg
from .security import SessionStore, derive_session_secrets, dh_compute_shared, dh_generate_keypair, gcm_available
from .security_policy import (
    BluetoothDeviceView,
    DeviceRefRegistry,
    LanDeviceView,
    NetworkStatusView,
    PairedSessionView,
    PeerDeviceView,
    SensitiveDataRedactor,
    WebClientView,
    WebHostInfoView,
)
from .server import LanShareHandler, LanThreadingHTTPServer
from .utils import (
    AVATAR_PALETTE,
    CHUNK_SIZE,
    ConfigStore,
    collect_items_manifest,
    file_matches_existing,
    format_bytes,
    get_portable_data_dir,
    get_primary_ip,
    get_system_summary,
    list_drives,
    list_network_interfaces,
    open_in_explorer,
    resolve_destination_path,
    sanitize_relpath,
)

MAX_HISTORY = 250


class EventHub:
    """Thread-safe Server-Sent Events pub/sub fan-out."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._clients: List[queue.Queue] = []

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=256)
        with self._lock:
            self._clients.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            if q in self._clients:
                self._clients.remove(q)

    def publish(self, event_name: str, data: dict) -> None:
        payload = {"event": event_name, "data": data, "ts": time.time()}
        with self._lock:
            dead = []
            for q in self._clients:
                try:
                    q.put_nowait(payload)
                except queue.Full:
                    dead.append(q)
            for q in dead:
                if q in self._clients:
                    self._clients.remove(q)


class CopyFiEngine:
    """Owns all CopyFi runtime services and exposes a clean control interface."""

    def __init__(self) -> None:
        self.data_dir = get_portable_data_dir()
        self.config = ConfigStore(self.data_dir / "config.json")
        self.history_path = self.data_dir / "history.json"
        self.sessions = SessionStore(self.data_dir / "sessions.json")
        self.jobs = JobStore(self.data_dir / "jobs.json")
        self.events = EventHub()
        self.web_events = EventHub()
        self.redactor = SensitiveDataRedactor()
        self.device_refs = DeviceRefRegistry()

        self._lock = threading.RLock()
        self._history: List[dict] = self._load_history()
        self._clipboard_items: List[dict] = []
        self._log_items: List[dict] = []
        self._active_session_id: str = ""
        self._last_receive_dir: str = ""
        self._desktop_notifier = None
        self._exit_handler = None
        self._shares_rev = 1
        self._active_transfers: Dict[str, dict] = {}
        self._cancel_events: Dict[str, threading.Event] = {}
        self._pause_events: Dict[str, threading.Event] = {}
        self._pending_offers: Dict[str, dict] = {}
        self._pending_handshakes: Dict[str, dict] = {}
        self._incoming_sessions: Dict[str, dict] = {}
        self._web_clients: Dict[str, dict] = {}
        self._web_sse_counts: Dict[str, int] = {}
        self._web_sse_timers: Dict[str, threading.Timer] = {}
        self._web_inbox_path = self.data_dir / "web_inbox.json"
        self._web_clients_path = self.data_dir / "web_clients.json"
        self._known_web_clients: Dict[str, dict] = load_known_web_clients(self._web_clients_path)
        self._web_inbox: Dict[str, dict] = load_web_inbox(self._web_inbox_path)
        self._pending_web_approvals: Dict[str, dict] = {}
        self._web_inbox_transfer_map: Dict[str, str] = {
            item["transfer_id"]: iid
            for iid, item in self._web_inbox.items()
            if item.get("transfer_id") and item.get("status") not in ("completed", "cancelled", "declined")
        }
        self._disconnected_web_ips: Dict[str, float] = {}
        self._qr_token: str = ""
        self._qr_token_expires: float = 0.0
        self._qr_valid_tokens: Dict[str, float] = {}

        self.lan_server: Optional[LanThreadingHTTPServer] = None
        self.lan_server_error: str = ""
        self.lan_scheme: str = "http"
        self.lan_tls_note: str = ""
        self.actual_share_port: int = int(self.config.get("share_port", 38526))

        self.mdns = MdnsResponder(
            get_name=lambda: str(self.config.get("device_name") or "copyfi"),
            get_ip=lambda: get_primary_ip(str(self.config.get("bind_interface", "auto"))),
        )

        self.discovery = DiscoveryService(
            get_self_info=self.get_public_info,
            discovery_port=int(self.config.get("discovery_port", 38525)),
            on_change=lambda _peers: self.events.publish("peers", {"peers": self.get_public_peers()}),
            on_peer_shares_change=lambda peer: self.events.publish("peer_shares_changed", {"device_id": peer.get("device_id", ""), "device_name": peer.get("device_name", "")}),
            on_lan_change=lambda _devs: self._publish_lan_devices(),
            bind_interface=str(self.config.get("bind_interface", "auto")),
        )

        self.bluetooth = BluetoothService(
            get_self_info=self.get_public_info,
            on_offer=self._handle_bt_offer_blocking,
            on_transfer_event=self._on_transfer_event,
            on_devices_change=lambda _state: self.events.publish("bluetooth", self.get_public_bluetooth_state()),
            on_clipboard=self.receive_clipboard,
            preferred_channel=int(self.config.get("bluetooth_channel", 0)),
        )

        self.imager = ImageManager(
            data_dir=self.data_dir,
            get_host=lambda: str(self.config.get("device_name") or "PC"),
            on_event=self._on_image_event,
            on_notify=self.notify_toast,
        )

        self._started = False

    def reinit_storage(self, data_dir: Path) -> None:
        """Rebind portable storage paths (useful for isolated tests)."""
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.config = ConfigStore(self.data_dir / "config.json")
        self.history_path = self.data_dir / "history.json"
        self.sessions = SessionStore(self.data_dir / "sessions.json")
        self.jobs = JobStore(self.data_dir / "jobs.json")
        self._web_inbox_path = self.data_dir / "web_inbox.json"
        self._web_clients_path = self.data_dir / "web_clients.json"
        self._known_web_clients = load_known_web_clients(self._web_clients_path)
        self._web_inbox = load_web_inbox(self._web_inbox_path)
        self._web_inbox_transfer_map = {
            item["transfer_id"]: iid
            for iid, item in self._web_inbox.items()
            if item.get("transfer_id") and item.get("status") not in ("completed", "cancelled", "declined")
        }
        self.imager.rebind(self.data_dir)
        self._history = self._load_history()

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def start(self) -> None:
        if self._started:
            return
        self._started = True
        self.discovery.discovery_port = int(self.config.get("discovery_port", 38525))
        self._start_lan_server(int(self.config.get("share_port", 38526)))
        if self.config.get("mdns_enabled", True):
            self.mdns.start()
        self.discovery.start()
        self.bluetooth.start(enabled=bool(self.config.get("bluetooth_enabled", True)))
        self.imager.start()
        interrupted = self.jobs.list_resumable()
        if interrupted:
            self.notify_toast("info", f"{len(interrupted)} paused/interrupted transfer(s) ready to resume")

    def stop(self) -> None:
        self._started = False
        # Preserve .copyfi.part & mark active jobs as interrupted (NOT cancelled!) so power/app stop is resumable
        for tid, ev in list(self._pause_events.items()):
            ev.set()
            self.jobs.update(tid, {
                "status": "interrupted",
                "error": "Stopped cleanly — click Resume to continue",
            }, force_flush=True)
        for pending in list(self._pending_offers.values()):
            pending["decision"] = {"accepted": False}
            pending["event"].set()
        self.mdns.stop()
        self.imager.stop()
        self.discovery.stop()
        self.bluetooth.stop()
        self._stop_lan_server()

    def _start_lan_server(self, port: int) -> None:
        self._stop_lan_server()
        self.lan_server_error = ""
        self.lan_scheme = "http"
        self.lan_tls_note = ""
        for p in [port, port + 1, port + 2, 0]:
            try:
                srv = LanThreadingHTTPServer(("0.0.0.0", p), LanShareHandler, self)
                if self.config.get("https_enabled", False):
                    ip = get_primary_ip(str(self.config.get("bind_interface", "auto")))
                    cert, key, note = ensure_local_tls_cert(self.data_dir, str(self.config.get("device_name") or "CopyFi"), ip)
                    self.lan_tls_note = note
                    if cert and key:
                        try:
                            ctx = create_server_ssl_context(cert, key)
                            srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
                            self.lan_scheme = "https"
                        except Exception as exc:
                            self.lan_tls_note = f"TLS setup failed ({exc}); running HTTP."
                            self.add_log("error", self.lan_tls_note)
                    else:
                        self.add_log("info", note)
                self.lan_server = srv
                self.actual_share_port = srv.server_address[1]
                threading.Thread(target=srv.serve_forever, name="copyfi-lan-http", daemon=True).start()
                if p != port:
                    self.lan_server_error = f"Port {port} was busy, using {self.actual_share_port}"
                return
            except OSError as exc:
                self.lan_server_error = str(exc)

    def _stop_lan_server(self) -> None:
        srv = self.lan_server
        self.lan_server = None
        if srv:
            try:
                srv.shutdown()
                srv.server_close()
            except OSError:
                pass

    # ------------------------------------------------------------------
    # History
    # ------------------------------------------------------------------

    def _load_history(self) -> List[dict]:
        if not self.history_path.exists():
            return []
        try:
            data = json.loads(self.history_path.read_text(encoding="utf-8"))
            return data[:MAX_HISTORY] if isinstance(data, list) else []
        except (OSError, json.JSONDecodeError):
            return []

    def _save_history(self) -> None:
        try:
            self.history_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.history_path.with_suffix(".tmp")
            with tmp.open("w", encoding="utf-8") as f:
                f.write(json.dumps(self._history[:MAX_HISTORY], indent=2))
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.history_path)
        except OSError:
            pass

    # ------------------------------------------------------------------
    # Info & State Snapshots
    # ------------------------------------------------------------------

    def get_public_info(self) -> dict:
        cfg = self.config.snapshot()
        enabled_shares = [s for s in cfg.get("shares", []) if s.get("enabled", True)]
        primary_ip = get_primary_ip(cfg.get("bind_interface", "auto"))
        return {
            "app": APP_NAME,
            "version": APP_VERSION,
            "device_id": cfg["device_id"],
            "device_name": cfg["device_name"],
            "avatar_color": cfg["avatar_color"],
            "host": primary_ip,
            "share_port": self.actual_share_port,
            "os": "Windows" if sys.platform == "win32" else sys.platform,
            "shared_count": len(enabled_shares),
            "shares_rev": self._shares_rev,
            "require_pin": bool(cfg.get("require_pin", False)),
            "require_handshake": bool(cfg.get("require_handshake", True)),
            "enc_supported": gcm_available(),
            "bt_addr": self.bluetooth.radio["address"] if self.bluetooth.radio else "",
            "bt_channel": self.bluetooth.channel,
        }

    def get_security_config(self) -> dict:
        return {
            "require_pin": bool(self.config.get("require_pin", False)),
            "require_handshake": bool(self.config.get("require_handshake", True)),
            "require_web_approval": bool(self.config.get("require_web_approval", False)),
            "encrypt_transfers": bool(self.config.get("encrypt_transfers", True)),
            "pin_code": str(self.config.get("pin_code", "")),
        }

    def get_web_url(self) -> str:
        ip = get_primary_ip(str(self.config.get("bind_interface", "auto")))
        return f"{self.lan_scheme}://{ip}:{self.actual_share_port}/"

    def get_mdns_url(self) -> str:
        return f"{self.lan_scheme}://{self.mdns.get_hostname()}:{self.actual_share_port}/"

    def get_webdav_url(self) -> str:
        ip = get_primary_ip(str(self.config.get("bind_interface", "auto")))
        return f"{self.lan_scheme}://{ip}:{self.actual_share_port}/dav/"

    def _ensure_qr_token(self, force_rotate: bool = False) -> Tuple[str, int, int]:
        ttl = max(10, min(120, int(self.config.get("qr_rotate_seconds", 30) or 30)))
        now = time.time()
        with self._lock:
            # Prune expired tokens
            self._qr_valid_tokens = {k: v for k, v in self._qr_valid_tokens.items() if v > now}
            if force_rotate or not self._qr_token or now >= self._qr_token_expires:
                self._qr_token = secrets.token_urlsafe(12)
                self._qr_token_expires = now + ttl
                # Allow a short grace period past rotation so scans mid-refresh still succeed
                self._qr_valid_tokens[self._qr_token] = self._qr_token_expires + 15.0
            remaining = max(1, int(round(self._qr_token_expires - now)))
            return self._qr_token, remaining, ttl

    def validate_qr_token(self, token: str) -> bool:
        tok = (token or "").strip()
        if not tok:
            return False
        now = time.time()
        with self._lock:
            self._qr_valid_tokens = {k: v for k, v in self._qr_valid_tokens.items() if v > now}
            return tok in self._qr_valid_tokens

    def get_qr_state(self, include_pin: Optional[bool] = None, force_rotate: bool = False) -> dict:
        dynamic = bool(self.config.get("qr_dynamic_enabled", False))
        embed_pin = bool(self.config.get("qr_embed_pin", False)) if include_pin is None else bool(include_pin)
        base = self.get_web_url()
        params = []
        expires_in = 0
        ttl = max(10, min(120, int(self.config.get("qr_rotate_seconds", 30) or 30)))
        token = ""
        if dynamic:
            token, expires_in, ttl = self._ensure_qr_token(force_rotate=force_rotate)
            params.append(f"pair={token}")
        if embed_pin and self.config.get("require_pin"):
            params.append(f"pin={self.config.get('pin_code')}")
        url = f"{base}?{'&'.join(params)}" if params else base
        svg = qr_svg(url, box_size=6, border=3, dark="#0F172A", light="#FFFFFF")
        return {
            "svg": svg,
            "url": url,
            "dynamic": dynamic,
            "token": token,
            "expires_in": expires_in,
            "ttl": ttl,
            "embed_pin": embed_pin,
        }

    def get_qr_svg(self, include_pin: Optional[bool] = None) -> str:
        return self.get_qr_state(include_pin=include_pin)["svg"]

    def get_web_host_info(self, *, pin_ok: bool, client_id: str, client_ip: str, ui_version: str) -> dict:
        """Sanitized host info DTO for Web Drop browsers (zero IP, port, UUID, MAC, or BT address)."""
        cfg = self.config.snapshot()
        enabled_shares = [s for s in cfg.get("shares", []) if s.get("enabled", True)]
        return WebHostInfoView(
            app=APP_NAME,
            version=APP_VERSION,
            device_name=str(cfg.get("device_name") or "CopyFi Host"),
            os_name="Windows" if sys.platform == "win32" else sys.platform,
            shared_count=len(enabled_shares),
            shares_rev=self._shares_rev,
            require_pin=bool(cfg.get("require_pin", False)),
            pin_ok=pin_ok,
            require_web_approval=bool(cfg.get("require_web_approval", False)),
            approved=self.is_web_client_approved(client_id, client_ip),
            enc_supported=gcm_available(),
            disconnected=self.is_web_client_disconnected(client_ip),
            https_active=(self.lan_scheme == "https"),
            ui_version=ui_version,
        ).to_dict()

    def get_public_peers(self) -> List[dict]:
        out = []
        for p in self.discovery.list_peers():
            ref = self.device_refs.register(
                f"peer:{p['device_id']}",
                {"kind": "peer", "device_id": p["device_id"], "ip": p["host"], "port": int(p["share_port"]), "name": p["device_name"]},
            )
            out.append(PeerDeviceView(ref, p).to_dict())
        return out

    def get_public_web_clients(self) -> List[dict]:
        out = []
        for wc in self.list_web_clients():
            cid = wc.get("client_id") or ""
            ref = self.device_refs.register(
                f"web:{cid or wc['ip']}",
                {"kind": "web", "ip": wc["ip"], "client_id": cid, "name": wc.get("name") or wc.get("device_hint") or "Web Device"},
            )
            out.append(WebClientView(ref, wc).to_dict())
        return out

    def get_public_lan_devices(self) -> List[dict]:
        out = []
        for d in self.list_all_wifi_devices():
            key = f"peer:{d['device_id']}" if d.get("is_copyfi") else (f"web:{d.get('client_id') or d['ip']}" if d.get("is_webdrop") else f"lan:{d['ip']}")
            ref = self.device_refs.register(
                key,
                {
                    "kind": d.get("kind", "lan"),
                    "ip": d["ip"],
                    "port": int(d.get("share_port") or self.actual_share_port),
                    "client_id": d.get("client_id") or "",
                    "device_id": d.get("device_id") or "",
                    "name": d.get("name") or "Device",
                },
            )
            out.append(LanDeviceView(ref, d, self.redactor).to_dict())
        return out

    def get_public_bluetooth_state(self) -> dict:
        raw = self.bluetooth.get_state()
        devices = []
        for d in raw.get("devices") or []:
            ref = self.device_refs.register(
                f"bt:{d['address']}",
                {"kind": "bt", "address": d["address"], "name": d.get("name") or "Bluetooth Device"},
            )
            devices.append(BluetoothDeviceView(ref, d).to_dict())
        return {
            "status": str(raw.get("status") or "standby"),
            "scanning": bool(raw.get("scanning", False)),
            "error": self.redactor.redact(raw.get("error") or ""),
            "devices": devices,
        }

    def get_public_sessions(self) -> List[dict]:
        return [PairedSessionView(s).to_dict() for s in self.sessions.list_public()]

    def get_public_interfaces(self) -> List[dict]:
        out = [{"ref": "auto", "name": "Auto (Best Wi-Fi / LAN)"}]
        for iface in list_network_interfaces():
            ip = str(iface.get("ip") or "")
            if not ip:
                continue
            ref = self.device_refs.register(f"iface:{ip}", {"kind": "iface", "ip": ip, "name": iface.get("name") or "Network Adapter"})
            out.append({"ref": ref, "name": str(iface.get("name") or "Network Adapter")})
        return out

    def get_public_network_state(self) -> dict:
        return NetworkStatusView(
            discovery_status=self.discovery.status,
            scanning=self.discovery.is_scanning,
            last_scan_ts=self.discovery.last_scan_ts,
            server_error=self.lan_server_error,
            https_active=(self.lan_scheme == "https"),
            mdns_active=self.mdns.active,
            interfaces=self.get_public_interfaces(),
            redactor=self.redactor,
        ).to_dict()

    def get_public_pending_approvals(self) -> List[dict]:
        out = []
        for rec in self.list_pending_web_approvals():
            cid = rec["client_id"]
            ref = self.device_refs.register(
                f"web:{cid}",
                {"kind": "web", "ip": rec.get("ip", ""), "client_id": cid, "name": rec.get("name") or rec.get("device_hint") or "Phone"},
            )
            out.append({
                "ref_id": ref,
                "name": str(rec.get("name") or rec.get("device_hint") or "Phone"),
                "device_hint": str(rec.get("device_hint") or "Mobile Browser"),
                "requested_at": float(rec.get("requested_at") or 0),
            })
        return out

    def _sanitize_transfer_record(self, rec: dict) -> dict:
        out = {
            k: v for k, v in rec.items()
            if k not in ("peer_host", "peer_port", "sender_host", "session_id", "files")
        }
        if "error" in out and out["error"]:
            out["error"] = self.redactor.redact(out["error"])
        if "current_file" in out and out["current_file"]:
            out["current_file"] = self.redactor.redact(out["current_file"])
        return out

    def get_copy_target_value(self, target_kind: str, share_id: str = "", session_id: str = "") -> str:
        """Resolve a link/URL strictly on explicit Copy click without storing it in UI state."""
        kind = (target_kind or "").strip().lower()
        if kind in ("web_url", "drop_link"):
            return self.get_qr_state().get("url") or self.get_web_url()
        if kind in ("mdns_url", "local_link"):
            return self.get_mdns_url()
        if kind in ("webdav_win", "webdav_mac", "webdav_url", "explorer_win", "explorer_mac"):
            return self.get_webdav_url()
        if kind in ("webdav_linux", "explorer_linux"):
            ip = get_primary_ip(str(self.config.get("bind_interface", "auto")))
            return f"dav://{ip}:{self.actual_share_port}/dav/"
        if kind in ("share_dav", "share_link") and share_id:
            s = self.get_share_by_id(share_id)
            if not s:
                raise ValueError("Share not found")
            import re as _re
            slug = _re.sub(r'[<>:"/\\|?*]', "_", s["name"]).strip() or s["id"]
            return f"{self.get_webdav_url()}{slug}/"
        if kind in ("remote_dav", "remote_link") and session_id:
            sess = self.sessions.get(session_id)
            if not sess:
                raise ValueError("Session not found")
            slug = share_id.strip("/")
            return f"http://{sess['peer_host']}:{int(sess['peer_port'])}/dav/" + (f"{slug}/" if slug else "")
        raise ValueError("Unknown copy target")

    def get_full_state(self) -> dict:
        cfg = self.config.snapshot()
        with self._lock:
            active = [self._sanitize_transfer_record(v) for v in self._active_transfers.values()]
            history = [self._sanitize_transfer_record(v) for v in self._history[:100]]
            pending_offers = [
                self._sanitize_transfer_record({"transfer_id": tid, **p["offer"]})
                for tid, p in self._pending_offers.items()
            ]
            pending_hs = [
                {
                    "session_id": sid,
                    "initiator_id": h["initiator_id"],
                    "initiator_name": h["initiator_name"],
                    "initiator_color": h["initiator_color"],
                    "sas_code": h["sas_code"],
                    "requested_roles": h["requested_roles"],
                    "encrypted": h["encrypted"],
                }
                for sid, h in self._pending_handshakes.items()
                if h["status"] == "pending"
            ]
            clipboard = [
                {k: v for k, v in c.items() if k != "sender_host"}
                for c in self._clipboard_items[:30]
            ]
            logs = list(self._log_items[:200])

        resumable = [self._sanitize_transfer_record(r) for r in self.jobs.list_resumable()]
        shares_enriched = [{**s, "exists": Path(s["path"]).exists()} for s in cfg.get("shares", [])]

        cfg_safe = dict(cfg)
        cfg_safe["pin_is_set"] = bool(cfg.get("pin_code"))
        cfg_safe.pop("pin_code", None)
        bind_ip = str(cfg.get("bind_interface") or "auto")
        cfg_safe["bind_interface_ref"] = "auto" if bind_ip == "auto" else self.device_refs.register(
            f"iface:{bind_ip}", {"kind": "iface", "ip": bind_ip, "name": "Selected Adapter"}
        )
        cfg_safe.pop("bind_interface", None)
        cfg_safe["email_settings"] = public_email_settings(cfg.get("email_settings", {}))

        sys_raw = get_system_summary()
        sys_safe = {
            "os": sys_raw.get("os", "Windows"),
            "app_name": sys_raw.get("app_name", APP_NAME),
            "version": sys_raw.get("version", APP_VERSION),
            "storage_mode": "Portable",
            "enc_supported": gcm_available(),
            "is_admin": is_admin(),
        }
        return {
            "system": sys_safe,
            "config": cfg_safe,
            "active_session_id": self._active_session_id,
            "last_receive_dir": self.get_effective_receive_dir(),
            "network": self.get_public_network_state(),
            "peers": self.get_public_peers(),
            "web_clients": self.get_public_web_clients(),
            "known_web_clients": [
                {"ref_id": self.device_refs.register(f"web:{k['client_id']}", {"kind": "web", "ip": k.get("last_ip", ""), "client_id": k["client_id"], "name": k.get("custom_name") or k.get("name") or "Phone"}), "name": k.get("custom_name") or k.get("name") or "Phone", "device_hint": k.get("device_hint", "Web Browser"), "approved": bool(k.get("approved"))}
                for k in self.list_known_web_clients()
            ],
            "pending_web_approvals": self.get_public_pending_approvals(),
            "lan_devices": self.get_public_lan_devices(),
            "paired_sessions": self.get_public_sessions(),
            "pending_handshakes": pending_hs,
            "bluetooth": self.get_public_bluetooth_state(),
            "shares": shares_enriched,
            "drives": list_drives(),
            "disks": list_physical_disks(force_refresh=False),
            "images": self.imager.list_images(),
            "definitions": self.imager.list_definitions(),
            "schedules": self.imager.list_schedules(),
            "transfers": {
                "active": active,
                "resumable": resumable,
                "history": history,
                "pending_offers": pending_offers,
            },
            "clipboard": clipboard,
            "logs": logs,
            "palette": AVATAR_PALETTE,
        }

    def set_desktop_notifier(self, fn) -> None:
        self._desktop_notifier = fn

    def set_exit_handler(self, fn) -> None:
        self._exit_handler = fn

    def request_app_exit(self) -> None:
        if self._exit_handler:
            threading.Thread(target=self._exit_handler, daemon=True).start()

    def _desktop_notify(self, title: str, message: str, level: str = "info") -> None:
        if not self.config.get("desktop_notifications", True):
            return
        fn = self._desktop_notifier
        if fn:
            try:
                fn(title, message, level)
            except Exception:
                pass

    def add_log(self, level: str, message: str) -> None:
        safe_msg = self.redactor.redact(message)
        entry = {"ts": time.time(), "level": level, "message": safe_msg}
        with self._lock:
            self._log_items.insert(0, entry)
            self._log_items = self._log_items[:300]
        self.events.publish("log", entry)

    def set_active_session(self, session_id: str) -> None:
        if session_id and not self.sessions.get(session_id):
            raise ValueError("Session not found")
        self._active_session_id = session_id
        self.events.publish("active_session", {"active_session_id": session_id})

    def clear_logs(self) -> None:
        with self._lock:
            self._log_items = []
        self.events.publish("logs_cleared", {})

    # ------------------------------------------------------------------
    # Connected Web Drop Clients & Unified Wi-Fi/LAN Device List
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_ua_device(ua: str) -> str:
        low = (ua or "").lower()
        if "android" in low:
            return "Android Phone"
        if "iphone" in low:
            return "iPhone"
        if "ipad" in low:
            return "iPad"
        if "macintosh" in low or "mac os x" in low:
            return "Mac Browser"
        if "windows" in low:
            return "Windows Browser"
        if "linux" in low:
            return "Linux Browser"
        return "Web Browser"

    def record_web_client(
        self,
        ip: str,
        name: str = "",
        user_agent: str = "",
        active_transfer: Optional[bool] = None,
        reconnect: bool = False,
        client_id: str = "",
    ) -> None:
        clean_ip = (ip or "").strip()
        if not clean_ip:
            return
        clean_cid = (client_id or "").strip()[:64]
        now = time.time()
        hint = self._parse_ua_device(user_agent)
        changed = False
        known_dirty = False
        with self._lock:
            if reconnect:
                self._disconnected_web_ips.pop(clean_ip, None)
            elif clean_ip in self._disconnected_web_ips:
                return
            effective_name = (name or hint)[:64]
            if clean_cid:
                krec = self._known_web_clients.get(clean_cid)
                if krec is None:
                    self._known_web_clients[clean_cid] = {
                        "client_id": clean_cid,
                        "name": effective_name,
                        "custom_name": "",
                        "device_hint": hint,
                        "approved": False,
                        "last_ip": clean_ip,
                        "last_seen": now,
                    }
                    known_dirty = True
                else:
                    krec["last_ip"] = clean_ip
                    krec["last_seen"] = now
                    if name and name != "Web Device" and krec.get("name") != name[:64]:
                        krec["name"] = name[:64]
                        known_dirty = True
                    if krec.get("custom_name"):
                        effective_name = krec["custom_name"]
            prev = self._web_clients.get(clean_ip)
            if prev is None:
                self._web_clients[clean_ip] = {
                    "ip": clean_ip,
                    "client_id": clean_cid,
                    "name": effective_name,
                    "device_hint": hint,
                    "active_transfer": bool(active_transfer),
                    "first_seen": now,
                    "last_seen": now,
                }
                changed = True
            else:
                prev["last_seen"] = now
                if clean_cid and prev.get("client_id") != clean_cid:
                    prev["client_id"] = clean_cid
                    changed = True
                krec = self._known_web_clients.get(prev.get("client_id") or clean_cid)
                custom = (krec.get("custom_name") or "") if krec else ""
                desired_name = custom or (name if (name and name != "Web Device") else prev.get("name") or effective_name)
                if desired_name and prev.get("name") != desired_name[:64]:
                    prev["name"] = desired_name[:64]
                    changed = True
                if user_agent and prev.get("device_hint") == "Web Browser" and hint != "Web Browser":
                    prev["device_hint"] = hint
                    changed = True
                if active_transfer is not None and bool(prev.get("active_transfer")) != bool(active_transfer):
                    prev["active_transfer"] = bool(active_transfer)
                    changed = True
            if known_dirty:
                save_known_web_clients(self._web_clients_path, self._known_web_clients)
        if changed:
            self._publish_lan_devices()

    def register_web_sse(self, ip: str, client_id: str = "") -> None:
        """Mark a Web Drop client's live stream online for instant presence tracking."""
        clean_ip = (ip or "").strip()
        if not clean_ip:
            return
        newly_live = False
        display_name = "Web Device"
        with self._lock:
            old_timer = self._web_sse_timers.pop(clean_ip, None)
            if old_timer is not None:
                old_timer.cancel()
            cnt = self._web_sse_counts.get(clean_ip, 0)
            self._web_sse_counts[clean_ip] = cnt + 1
            rec = self._web_clients.get(clean_ip)
            if rec:
                rec["last_seen"] = time.time()
                display_name = str(rec.get("name") or rec.get("device_hint") or "Web Device")
            newly_live = (cnt == 0 and old_timer is None)
        if newly_live:
            self.add_log("info", f"Device connected: {display_name}")
            self._publish_lan_devices()

    def unregister_web_sse(self, ip: str, client_id: str = "", grace_seconds: float = 2.5) -> None:
        """Mark a Web Drop stream dropped; removes client immediately after brief reload grace."""
        clean_ip = (ip or "").strip()
        if not clean_ip:
            return
        with self._lock:
            cnt = max(0, self._web_sse_counts.get(clean_ip, 1) - 1)
            if cnt > 0:
                self._web_sse_counts[clean_ip] = cnt
                return
            self._web_sse_counts.pop(clean_ip, None)
            prev_timer = self._web_sse_timers.pop(clean_ip, None)
            if prev_timer is not None:
                prev_timer.cancel()

            def _expire() -> None:
                removed_name = ""
                with self._lock:
                    self._web_sse_timers.pop(clean_ip, None)
                    if self._web_sse_counts.get(clean_ip, 0) > 0:
                        return
                    has_active = any(
                        t.get("transport") == "web" and t.get("peer_host") == clean_ip
                        for t in self._active_transfers.values()
                    )
                    if has_active:
                        return
                    rec = self._web_clients.pop(clean_ip, None)
                    if rec:
                        removed_name = str(rec.get("name") or rec.get("device_hint") or "Web Device")
                if removed_name:
                    self.add_log("info", f"Device disconnected: {removed_name}")
                    self._publish_lan_devices()

            timer = threading.Timer(max(0.2, float(grace_seconds)), _expire)
            timer.daemon = True
            self._web_sse_timers[clean_ip] = timer
            timer.start()

    def is_web_client_approved(self, client_id: str, ip: str = "") -> bool:
        if not self.config.get("require_web_approval", False):
            return True
        clean_cid = (client_id or "").strip()
        if not clean_cid:
            return False
        with self._lock:
            krec = self._known_web_clients.get(clean_cid)
            return bool(krec and krec.get("approved"))

    def request_web_approval(self, client_id: str, ip: str, name: str = "", user_agent: str = "") -> dict:
        clean_cid = (client_id or "").strip()[:64]
        clean_ip = (ip or "").strip()
        if not clean_cid:
            return {"ok": False, "status": "denied", "error": "Missing client ID"}
        if self.is_web_client_approved(clean_cid, clean_ip):
            return {"ok": True, "status": "approved"}
        hint = self._parse_ua_device(user_agent)
        now = time.time()
        is_new = False
        with self._lock:
            prev = self._pending_web_approvals.get(clean_cid)
            if prev is None:
                prev = {
                    "client_id": clean_cid,
                    "ip": clean_ip,
                    "name": (name or hint)[:64],
                    "device_hint": hint,
                    "status": "pending",
                    "requested_at": now,
                }
                self._pending_web_approvals[clean_cid] = prev
                is_new = True
            elif prev.get("status") == "denied":
                return {"ok": False, "status": "denied"}
        if is_new:
            self.events.publish("web_approval_request", {
                "ref_id": self.device_refs.register(f"web:{clean_cid}", {"kind": "web", "ip": clean_ip, "client_id": clean_cid, "name": prev["name"]}),
                "name": prev["name"],
                "device_hint": prev["device_hint"],
                "requested_at": prev["requested_at"],
            })
            self._desktop_notify(
                "Phone Approval Requested",
                f"{prev['name']} wants to connect to CopyFi Web Drop.",
                "info",
            )
        return {"ok": True, "status": "pending"}

    def decide_web_approval(self, client_id: str, approved: bool, trust: bool = True) -> dict:
        clean_cid = (client_id or "").strip()[:64]
        if not clean_cid:
            raise ValueError("Client ID is required")
        with self._lock:
            req = self._pending_web_approvals.get(clean_cid)
            if approved:
                krec = self._known_web_clients.get(clean_cid) or {
                    "client_id": clean_cid,
                    "name": (req.get("name") if req else clean_cid)[:64],
                    "custom_name": "",
                    "device_hint": (req.get("device_hint") if req else "Web Browser"),
                    "approved": False,
                    "last_ip": (req.get("ip") if req else ""),
                    "last_seen": time.time(),
                }
                krec["approved"] = bool(trust or approved)
                krec["last_seen"] = time.time()
                self._known_web_clients[clean_cid] = krec
                save_known_web_clients(self._web_clients_path, self._known_web_clients)
                if req:
                    req["status"] = "approved"
                    self._pending_web_approvals.pop(clean_cid, None)
            else:
                if clean_cid in self._known_web_clients:
                    self._known_web_clients[clean_cid]["approved"] = False
                    save_known_web_clients(self._web_clients_path, self._known_web_clients)
                if req:
                    req["status"] = "denied"
            pending_list = [dict(v) for v in self._pending_web_approvals.values() if v.get("status") == "pending"]
            known_list = list(self._known_web_clients.values())
        self.events.publish("web_approvals", {"pending_web_approvals": self.get_public_pending_approvals()})
        self.web_events.publish("web_approval_result", {
            "target_ip": "*",
            "target_client_id": clean_cid,
            "approved": bool(approved),
        })
        self._publish_lan_devices()
        return {"ok": True, "client_id": clean_cid, "approved": bool(approved)}

    def rename_web_client(self, client_id: str, custom_name: str) -> dict:
        clean_cid = (client_id or "").strip()[:64]
        clean_name = (custom_name or "").strip()[:64]
        if not clean_cid:
            raise ValueError("Client ID is required")
        with self._lock:
            krec = self._known_web_clients.get(clean_cid)
            if not krec:
                raise ValueError("Phone record not found")
            krec["custom_name"] = clean_name
            save_known_web_clients(self._web_clients_path, self._known_web_clients)
            for wc in self._web_clients.values():
                if wc.get("client_id") == clean_cid:
                    wc["name"] = clean_name or krec.get("name") or wc.get("device_hint") or wc["ip"]
        self._publish_lan_devices()
        return {"ok": True, "client_id": clean_cid, "custom_name": clean_name}

    def list_known_web_clients(self) -> List[dict]:
        with self._lock:
            items = [dict(v) for v in self._known_web_clients.values()]
        items.sort(key=lambda x: -float(x.get("last_seen", 0)))
        return items

    def list_pending_web_approvals(self) -> List[dict]:
        with self._lock:
            return [dict(v) for v in self._pending_web_approvals.values() if v.get("status") == "pending"]

    def is_web_client_disconnected(self, ip: str) -> bool:
        clean_ip = (ip or "").strip()
        with self._lock:
            return clean_ip in self._disconnected_web_ips

    def disconnect_web_client(self, ip: str) -> dict:
        clean_ip = (ip or "").strip()
        if not clean_ip:
            raise ValueError("Device reference is required.")
        to_cancel: List[str] = []
        removed_name = "Web Device"
        with self._lock:
            old_timer = self._web_sse_timers.pop(clean_ip, None)
            if old_timer is not None:
                old_timer.cancel()
            self._web_sse_counts.pop(clean_ip, None)
            rec = self._web_clients.pop(clean_ip, None)
            if rec:
                removed_name = rec.get("name") or rec.get("device_hint") or "Web Device"
            self._disconnected_web_ips[clean_ip] = time.time()
            for tid, tr in list(self._active_transfers.items()):
                if tr.get("transport") == "web" and tr.get("peer_host") == clean_ip:
                    to_cancel.append(tid)
        for tid in to_cancel:
            self.cancel_transfer(tid, delete_parts=False)
        self.web_events.publish("disconnected", {"target_ip": clean_ip, "target_client_id": ""})
        self._publish_lan_devices()
        self.notify_toast("info", f"Disconnected {removed_name}")
        return {"ok": True, "ip": clean_ip, "cancelled_transfers": len(to_cancel)}

    def _clear_web_client_transfer(self, ip: str) -> None:
        clean_ip = (ip or "").strip()
        if not clean_ip:
            return
        changed = False
        with self._lock:
            rec = self._web_clients.get(clean_ip)
            if rec and rec.get("active_transfer"):
                rec["active_transfer"] = False
                rec["last_seen"] = time.time()
                changed = True
        if changed:
            self._publish_lan_devices()

    def list_web_clients(self) -> List[dict]:
        now = time.time()
        with self._lock:
            active_ips = {
                t.get("peer_host")
                for t in self._active_transfers.values()
                if t.get("transport") == "web" and t.get("peer_host")
            }
            out = []
            stale = []
            for ip, c in self._web_clients.items():
                is_active = ip in active_ips or bool(c.get("active_transfer"))
                has_sse = self._web_sse_counts.get(ip, 0) > 0
                if not is_active and not has_sse and (now - float(c.get("last_seen", 0))) > 35.0:
                    stale.append(ip)
                    continue
                out.append({**c, "active_transfer": is_active})
            for ip in stale:
                self._web_clients.pop(ip, None)
        out.sort(key=lambda x: (not x["active_transfer"], -x.get("last_seen", 0)))
        return out

    def list_all_wifi_devices(self) -> List[dict]:
        """Unified view of ALL devices on the same Wi-Fi/LAN (CopyFi peers, Web Drop browsers, and ARP/LAN hosts)."""
        peers = self.discovery.list_peers()
        web_clients = self.list_web_clients()
        lan_raw = self.discovery.list_lan_devices()
        sessions = self.sessions.list_public()

        by_ip: Dict[str, dict] = {}
        for d in lan_raw:
            ip = d["ip"]
            by_ip[ip] = {
                "ip": ip,
                "mac": d.get("mac", ""),
                "name": d.get("name") or f"LAN Device ({ip})",
                "device_hint": d.get("device_hint") or "Wi-Fi / LAN Device",
                "is_router": bool(d.get("is_router", False)),
                "is_copyfi": False,
                "is_webdrop": False,
                "active_transfer": False,
                "paired": False,
                "device_id": "",
                "share_port": int(self.config.get("share_port", 38526)),
                "os": "",
                "session_id": "",
                "sas_code": "",
                "last_seen": d.get("last_seen", 0),
                "kind": "router" if d.get("is_router") else "lan",
            }

        for wc in web_clients:
            ip = wc["ip"]
            entry = by_ip.get(ip) or {
                "ip": ip,
                "mac": "",
                "name": wc.get("name") or wc.get("device_hint") or ip,
                "device_hint": wc.get("device_hint") or "Web Browser",
                "is_router": False,
                "is_copyfi": False,
                "is_webdrop": True,
                "active_transfer": bool(wc.get("active_transfer", False)),
                "paired": False,
                "device_id": "",
                "share_port": int(self.config.get("share_port", 38526)),
                "os": wc.get("device_hint") or "Browser",
                "session_id": "",
                "sas_code": "",
                "last_seen": wc.get("last_seen", 0),
                "kind": "webdrop",
            }
            entry["is_webdrop"] = True
            entry["client_id"] = wc.get("client_id") or entry.get("client_id") or ""
            entry["active_transfer"] = bool(wc.get("active_transfer", False))
            if wc.get("name") and wc["name"] != "Web Device":
                entry["name"] = wc["name"]
            elif not entry.get("name") or entry["name"].startswith("Mobile / Wi-Fi Device") or entry["name"].startswith("LAN Device"):
                entry["name"] = wc.get("device_hint") or wc.get("name") or ip
            if wc.get("device_hint"):
                entry["device_hint"] = wc["device_hint"]
            entry["last_seen"] = max(float(entry.get("last_seen", 0)), float(wc.get("last_seen", 0)))
            if not entry.get("is_copyfi"):
                entry["kind"] = "webdrop"
            by_ip[ip] = entry

        for p in peers:
            ip = p["host"]
            sess = next(
                (s for s in sessions if s.get("peer_id") == p["device_id"] or (s.get("peer_host") == ip and int(s.get("peer_port", 0)) == int(p["share_port"]))),
                None,
            )
            entry = by_ip.get(ip) or {
                "ip": ip,
                "mac": "",
                "is_router": False,
                "is_webdrop": False,
                "active_transfer": False,
            }
            entry.update({
                "name": p["device_name"],
                "device_hint": f"CopyFi ({p.get('os', 'PC')})",
                "is_copyfi": True,
                "is_router": False,
                "paired": sess is not None,
                "device_id": p["device_id"],
                "share_port": int(p["share_port"]),
                "os": p.get("os", "Unknown"),
                "session_id": sess["session_id"] if sess else "",
                "sas_code": sess.get("sas_code", "") if sess else "",
                "last_seen": max(float(entry.get("last_seen", 0)), float(p.get("last_seen", 0))),
                "kind": "copyfi",
            })
            by_ip[ip] = entry

        def _sort_key(d: dict):
            if d["is_copyfi"]:
                grp = 0
            elif d["is_webdrop"]:
                grp = 1
            elif not d["is_router"]:
                grp = 2 if not d["name"].startswith(("LAN Device (", "Mobile / Wi-Fi Device (")) else 3
            else:
                grp = 4
            try:
                ip_k = tuple(int(x) for x in d["ip"].split("."))
            except ValueError:
                ip_k = (999, 999, 999, 999)
            return (grp, d["name"].lower(), ip_k)

        items = list(by_ip.values())
        items.sort(key=_sort_key)
        return items

    def _publish_lan_devices(self) -> None:
        self.events.publish("lan_devices", {
            "lan_devices": self.get_public_lan_devices(),
            "web_clients": self.get_public_web_clients(),
            "scanning": self.discovery.is_scanning,
            "last_scan_ts": self.discovery.last_scan_ts,
        })

    # ------------------------------------------------------------------
    # Secure Handshake (DH-2048 + 6-digit SAS + Mutual Role Opt-In)
    # ------------------------------------------------------------------

    def handle_handshake_init(self, body: dict, sender_ip: str) -> dict:
        peer_id = str(body.get("initiator_id") or "").strip()
        peer_name = str(body.get("initiator_name") or "Peer")[:64]
        peer_color = str(body.get("initiator_color") or "#0A84FF")
        peer_port = int(body.get("initiator_port") or 38526)
        pub_hex = str(body.get("public_key") or "").strip()
        nonce_a_hex = str(body.get("nonce") or "").strip()
        req_roles = [r for r in (body.get("requested_roles") or ["receive", "browse", "send"]) if r in ("receive", "browse", "send")]
        if not req_roles:
            req_roles = ["receive", "browse", "send"]
        if not peer_id or not pub_hex or not nonce_a_hex:
            raise ValueError("Incomplete handshake request")

        peer_pub = int(pub_hex, 16)
        nonce_a = bytes.fromhex(nonce_a_hex)
        nonce_b = secrets.token_bytes(16)
        priv_b, pub_b = dh_generate_keypair()
        shared = dh_compute_shared(priv_b, peer_pub)

        self_id = str(self.config.get("device_id"))
        secrets_map = derive_session_secrets(shared, nonce_a, nonce_b, peer_id, self_id)
        session_id = secrets.token_hex(12)
        encrypted = bool(
            self.config.get("encrypt_transfers", True)
            and gcm_available()
            and body.get("enc_supported", True)
        )

        rec = {
            "session_id": session_id,
            "initiator_id": peer_id,
            "initiator_name": peer_name,
            "initiator_host": sender_ip,
            "initiator_port": peer_port,
            "initiator_color": peer_color,
            "requested_roles": req_roles,
            "sas_code": secrets_map["sas_code"],
            "enc_key_b64": base64.b64encode(secrets_map["enc_key"]).decode("ascii"),
            "mac_key_b64": base64.b64encode(secrets_map["mac_key"]).decode("ascii"),
            "encrypted": encrypted,
            "status": "pending",
            "granted_roles": [],
            "created_at": time.time(),
        }
        with self._lock:
            self._pending_handshakes[session_id] = rec

        self.events.publish("handshake_request", {
            "session_id": session_id,
            "initiator_id": peer_id,
            "initiator_name": peer_name,
            "initiator_color": peer_color,
            "sas_code": secrets_map["sas_code"],
            "requested_roles": req_roles,
            "encrypted": encrypted,
        })
        self._desktop_notify("CopyFi Pairing Request", f"{peer_name} wants to pair (Code {secrets_map['sas_code']})", "info")

        return {
            "session_id": session_id,
            "status": "pending",
            "responder_id": self_id,
            "responder_name": self.config.get("device_name"),
            "responder_pub": format(pub_b, "x"),
            "nonce_b": nonce_b.hex(),
            "enc_supported": encrypted,
        }

    def get_handshake_status(self, session_id: str) -> dict:
        with self._lock:
            rec = self._pending_handshakes.get(session_id)
            if not rec:
                saved = self.sessions.get(session_id)
                if saved:
                    return {
                        "found": True,
                        "status": "accepted",
                        "granted_roles": saved.get("roles", []),
                        "encrypted": bool(saved.get("encrypted", False)),
                    }
                return {"found": False, "status": "unknown"}
            return {
                "found": True,
                "status": rec["status"],
                "granted_roles": rec.get("granted_roles", []),
                "encrypted": rec.get("encrypted", False),
            }

    def decide_handshake(self, session_id: str, accepted: bool, granted_roles: Optional[List[str]] = None) -> dict:
        with self._lock:
            rec = self._pending_handshakes.get(session_id)
            if not rec:
                raise ValueError("Handshake request not found or expired")
            if not accepted:
                rec["status"] = "declined"
                self.events.publish("handshake_closed", {"session_id": session_id, "accepted": False})
                return {"ok": True, "accepted": False}

            roles = [r for r in (granted_roles if granted_roles is not None else rec["requested_roles"]) if r in ("receive", "browse", "send")]
            rec["status"] = "accepted"
            rec["granted_roles"] = roles
            saved = self.sessions.put({
                "session_id": session_id,
                "peer_id": rec["initiator_id"],
                "peer_name": rec["initiator_name"],
                "peer_host": rec["initiator_host"],
                "peer_port": rec["initiator_port"],
                "sas_code": rec["sas_code"],
                "roles": roles,
                "encrypted": rec["encrypted"],
                "enc_key_b64": rec["enc_key_b64"],
                "mac_key_b64": rec["mac_key_b64"],
                "created_at": time.time(),
                "updated_at": time.time(),
            })
        self._active_session_id = saved["session_id"]
        self.add_log("ok", f"Paired securely with {rec['initiator_name']} (Code {rec['sas_code']})")
        self.events.publish("handshake_closed", {"session_id": session_id, "accepted": True})
        self.events.publish("sessions", {"paired_sessions": self.get_public_sessions(), "active_session_id": self._active_session_id})
        self.notify_toast("success", f"Securely paired with {rec['initiator_name']} ({rec['sas_code']})")
        return {"ok": True, "accepted": True, "session": {"session_id": saved["session_id"], "roles": roles}}

    def initiate_handshake(self, host: str, port: int, requested_roles: Optional[List[str]] = None) -> str:
        roles = [r for r in (requested_roles or ["receive", "browse", "send"]) if r in ("receive", "browse", "send")]
        hid_ref = secrets.token_hex(6)

        def _worker():
            try:
                sess = perform_handshake(
                    host=host,
                    port=int(port),
                    self_info=self.get_public_info(),
                    requested_roles=roles,
                    require_encryption=bool(self.config.get("encrypt_transfers", True)),
                    on_sas_ready=lambda info: self.events.publish(
                        "handshake_outbound_sas",
                        {"local_id": hid_ref, "peer_name": info.get("peer_name", "Peer"), "sas_code": info.get("sas_code", ""), "encrypted": bool(info.get("encrypted", False))},
                    ),
                )
                self.sessions.put(sess)
                self._active_session_id = sess["session_id"]
                self.add_log("ok", f"Connected & paired with {sess['peer_name']} (Code {sess['sas_code']})")
                self.events.publish("handshake_outbound_done", {"local_id": hid_ref, "ok": True, "peer_name": sess["peer_name"], "sas_code": sess["sas_code"], "roles": sess["roles"], "encrypted": sess["encrypted"], "session_id": sess["session_id"]})
                self.events.publish("sessions", {"paired_sessions": self.get_public_sessions(), "active_session_id": self._active_session_id})
                self.notify_toast("success", f"Paired with {sess['peer_name']} · Code {sess['sas_code']}")
            except Exception as exc:
                safe_err = self.redactor.sanitize_error(exc, "Handshake failed")
                self.events.publish("handshake_outbound_done", {"local_id": hid_ref, "ok": False, "error": safe_err})
                self.notify_toast("error", f"Handshake failed: {safe_err}")

        threading.Thread(target=_worker, daemon=True).start()
        return hid_ref

    def unpair_session(self, session_id: str) -> bool:
        ok = self.sessions.remove(session_id)
        if ok:
            if self._active_session_id == session_id:
                self._active_session_id = ""
            self.events.publish("sessions", {"paired_sessions": self.get_public_sessions(), "active_session_id": self._active_session_id})
        return ok

    def _get_session_for(self, host: str, port: int, peer_id: str = "") -> Optional[dict]:
        if peer_id:
            s = self.sessions.find_by_peer(peer_id)
            if s:
                return s
        return self.sessions.find_by_host(host, port)

    # ------------------------------------------------------------------
    # Shares (Files, Folders, Drives & Partitions)
    # ------------------------------------------------------------------

    def get_internal_shares(self) -> List[dict]:
        """Server-side only share list (includes absolute paths for WebDAV/file serving)."""
        return [dict(s) for s in self.config.get("shares", []) if s.get("enabled", True)]

    def get_public_shares(self) -> List[dict]:
        out = []
        drives_by_path = {d["path"].lower(): d for d in list_drives()}
        for s in self.config.get("shares", []):
            if not s.get("enabled", True):
                continue
            p = Path(s["path"])
            if not p.exists():
                continue
            acc = str(s.get("access") or ("read_write" if s.get("allow_upload") else "read"))
            if acc not in ("read", "read_write", "full"):
                acc = "read"
            import re
            slug = re.sub(r'[<>:"/\\|?*]', "_", s["name"]).strip() or s["id"]
            drv = drives_by_path.get(str(s["path"]).lower())
            if drv:
                total = int(drv.get("total") or 0)
                used = int(drv.get("used") or 0)
                free = int(drv.get("free") or 0)
                fs = str(drv.get("filesystem") or "")
                dtype = str(drv.get("type") or "Fixed")
                used_pct = round((used / total) * 100, 1) if total > 0 else 0.0
                has_usage = total > 0
            else:
                total = p.stat().st_size if p.is_file() else 0
                used, free, used_pct, has_usage = 0, 0, 0.0, False
                fs = "File" if p.is_file() else "Folder"
                dtype = "File" if p.is_file() else "Folder"
            out.append({
                "id": s["id"],
                "name": s["name"],
                "slug": slug,
                "kind": s.get("kind", "folder"),
                "access": acc,
                "allow_upload": acc in ("read_write", "full"),
                "allow_delete": acc == "full",
                "size": total,
                "total": total,
                "used": used,
                "free": free,
                "used_pct": used_pct,
                "has_usage": has_usage,
                "file_system": fs,
                "drive_type": dtype,
            })
        return out

    def get_share_by_id(self, share_id: str) -> Optional[dict]:
        for s in self.config.get("shares", []):
            if s["id"] == share_id:
                return dict(s)
        return None

    def add_share(self, path_str: str, name: str = "", allow_upload: bool = False, access: str = "") -> dict:
        p = Path(path_str)
        if not p.exists():
            raise ValueError(f"Path does not exist: {path_str}")
        acc = access if access in ("read", "read_write", "full") else ("read_write" if allow_upload else "read")
        if p.is_file():
            acc = "read"
        resolved = path_str if (len(path_str) <= 3 and path_str.endswith("\\")) else str(p.resolve())
        shares = list(self.config.get("shares", []))
        for existing in shares:
            if existing["path"].lower() == resolved.lower():
                existing["enabled"] = True
                if not p.is_file() and (access or allow_upload):
                    existing["access"] = acc
                    existing["allow_upload"] = acc in ("read_write", "full")
                self.config.update({"shares": shares})
                self._emit_shares()
                return existing

        is_drive = (len(resolved) <= 3 and ":" in resolved) or (p.is_dir() and not p.name)
        kind = "drive" if is_drive else ("file" if p.is_file() else "folder")
        if not name:
            if is_drive:
                drive_letter = resolved[0].upper()
                matching = [d for d in list_drives() if d["letter"].upper() == drive_letter]
                name = matching[0]["name"] if matching else f"Drive ({drive_letter}:)"
            else:
                name = p.name or resolved

        item = {
            "id": secrets.token_hex(6),
            "name": name[:80],
            "path": resolved,
            "kind": kind,
            "access": acc,
            "allow_upload": acc in ("read_write", "full") and not p.is_file(),
            "enabled": True,
            "created_at": time.time(),
        }
        shares.append(item)
        self.config.update({"shares": shares})
        self._emit_shares()
        return item

    def share_all_drives(self, allow_upload: bool = False, access: str = "") -> int:
        count = 0
        for d in list_drives():
            if not d.get("ready"):
                continue
            try:
                self.add_share(d["path"], name=d["name"], allow_upload=allow_upload, access=access)
                count += 1
            except ValueError:
                continue
        return count

    def update_share(self, share_id: str, patch: dict) -> dict:
        shares = list(self.config.get("shares", []))
        for s in shares:
            if s["id"] == share_id:
                if "enabled" in patch:
                    s["enabled"] = bool(patch["enabled"])
                if s.get("kind") != "file":
                    if "access" in patch and patch["access"] in ("read", "read_write", "full"):
                        s["access"] = patch["access"]
                        s["allow_upload"] = patch["access"] in ("read_write", "full")
                    elif "allow_upload" in patch:
                        s["allow_upload"] = bool(patch["allow_upload"])
                        s["access"] = "read_write" if s["allow_upload"] else "read"
                if "name" in patch and str(patch["name"]).strip():
                    s["name"] = str(patch["name"]).strip()[:80]
                self.config.update({"shares": shares})
                self._emit_shares()
                return s
        raise ValueError("Share not found")

    def remove_share(self, share_id: str) -> None:
        shares = [s for s in self.config.get("shares", []) if s["id"] != share_id]
        self.config.update({"shares": shares})
        self._emit_shares()

    def _emit_shares(self) -> None:
        self._shares_rev += 1
        shares = self.config.get("shares", [])
        enriched = [{**s, "exists": Path(s["path"]).exists()} for s in shares]
        self.events.publish("shares", {"shares": enriched, "shares_rev": self._shares_rev})
        self.web_events.publish("shares_updated", {"target_ip": "*", "target_client_id": "", "shares_rev": self._shares_rev})
        self.discovery.announce_now()
        threading.Timer(0.3, self.discovery.announce_now).start()

    # ------------------------------------------------------------------
    # Settings
    # ------------------------------------------------------------------

    def update_settings(self, patch: dict) -> dict:
        allowed = {
            "device_name", "avatar_color", "receive_dir", "share_port",
            "bind_interface", "auto_accept", "require_dest_confirm", "run_in_background",
            "desktop_notifications", "require_pin", "require_handshake",
            "require_web_approval", "https_enabled", "mdns_enabled",
            "encrypt_transfers", "pin_code", "conflict_policy", "verify_checksum",
            "parallel_transfers", "theme", "bluetooth_enabled", "trusted_devices",
            "qr_dynamic_enabled", "qr_embed_pin", "qr_rotate_seconds",
            "clone_defaults", "backup_defaults", "email_settings",
        }
        clean = {}
        for k, v in patch.items():
            if k not in allowed:
                continue
            if k == "qr_rotate_seconds":
                clean[k] = max(10, min(120, int(v)))
            elif k == "email_settings":
                clean[k] = normalize_email_settings(v, self.config.get("email_settings", {}))
            elif k == "clone_defaults":
                from .cloner import normalize_clone_options
                clean[k] = normalize_clone_options(v)
            elif k == "backup_defaults":
                opts = normalize_backup_options(v)
                opts["password"] = ""
                clean[k] = opts
            elif k == "device_name":
                clean[k] = str(v).strip()[:48] or self.config.get("device_name")
            elif k == "receive_dir":
                p = Path(str(v).strip())
                p.mkdir(parents=True, exist_ok=True)
                clean[k] = str(p)
            elif k == "share_port":
                port = int(v)
                if not (1024 <= port <= 65535):
                    raise ValueError("Port must be between 1024 and 65535")
                clean[k] = port
            elif k == "parallel_transfers":
                clean[k] = max(1, min(12, int(v)))
            elif k == "pin_code":
                pin = str(v).strip()
                if len(pin) < 4 or len(pin) > 12:
                    raise ValueError("PIN must be 4–12 characters")
                clean[k] = pin
            elif k == "conflict_policy":
                if v not in ("merge", "resume", "rename", "overwrite", "skip"):
                    raise ValueError("Invalid conflict policy")
                clean[k] = v
            elif k == "theme":
                if v not in ("light", "dark"):
                    continue
                clean[k] = v
            else:
                clean[k] = v

        old_port = int(self.config.get("share_port", 38526))
        old_iface = str(self.config.get("bind_interface", "auto"))
        old_bt = bool(self.config.get("bluetooth_enabled", True))
        old_https = bool(self.config.get("https_enabled", False))
        old_mdns = bool(self.config.get("mdns_enabled", True))
        updated = self.config.update(clean)

        if ("share_port" in clean and int(clean["share_port"]) != old_port) or ("https_enabled" in clean and bool(clean["https_enabled"]) != old_https):
            self._start_lan_server(int(updated.get("share_port", 38526)))
        if "mdns_enabled" in clean and bool(clean["mdns_enabled"]) != old_mdns:
            if clean["mdns_enabled"]:
                self.mdns.start()
            else:
                self.mdns.stop()
        if "bind_interface" in clean and str(clean["bind_interface"]) != old_iface:
            self.discovery.update_config(bind_interface=str(clean["bind_interface"]))
        else:
            self.discovery.announce_now()
        if "bluetooth_enabled" in clean and bool(clean["bluetooth_enabled"]) != old_bt:
            self.bluetooth.stop()
            if clean["bluetooth_enabled"]:
                self.bluetooth.start(enabled=True)

        self.events.publish("state_hint", {"reason": "settings_updated"})
        return updated

    # ------------------------------------------------------------------
    # Incoming Offers (Resumable & Paired-Aware)
    # ------------------------------------------------------------------

    def _is_trusted(self, sender_id: str, paired_session: Optional[dict] = None) -> bool:
        # Strict v2 workflow: always let the receiver choose the destination path before starting!
        if self.config.get("require_dest_confirm", True):
            return False
        if paired_session and "receive" in paired_session.get("roles", []):
            return True
        if self.config.get("auto_accept"):
            return True
        trusted = self.config.get("trusted_devices", [])
        return any(t.get("device_id") == sender_id for t in trusted)

    def _await_offer_decision(self, offer: dict, paired_session: Optional[dict] = None, timeout: float = 120.0) -> Tuple[bool, Optional[Path], dict, str]:
        transfer_id = offer["transfer_id"]
        default_dir = Path(str(self.config.get("receive_dir")))
        default_dir.mkdir(parents=True, exist_ok=True)
        default_policy = str(self.config.get("conflict_policy", "merge"))

        if self._is_trusted(str(offer.get("sender_id") or ""), paired_session=paired_session):
            return True, default_dir, {}, default_policy

        ev = threading.Event()
        holder = {"offer": offer, "event": ev, "decision": None}
        with self._lock:
            self._pending_offers[transfer_id] = holder
        self.events.publish("transfer_offer", self._sanitize_transfer_record(offer))
        self._desktop_notify(
            "CopyFi Incoming Transfer",
            f"{offer.get('sender_name', 'Peer')} wants to send {offer.get('file_count', 1)} item(s) ({format_bytes(offer.get('total_bytes', 0))})",
            "info",
        )

        answered = ev.wait(timeout=timeout)
        with self._lock:
            self._pending_offers.pop(transfer_id, None)

        if not answered or not holder["decision"]:
            self.events.publish("offer_closed", {"transfer_id": transfer_id, "reason": "timeout"})
            return False, None, {}, default_policy

        dec = holder["decision"]
        if not dec.get("accepted"):
            return False, None, {}, default_policy

        dest = Path(str(dec.get("dest_dir") or default_dir))
        dest.mkdir(parents=True, exist_ok=True)
        self._last_receive_dir = str(dest)
        dest_map: dict = {}
        raw_map = dec.get("dest_map") or {}
        if isinstance(raw_map, dict):
            for k, v in raw_map.items():
                if v and str(v).strip():
                    p = Path(str(v).strip())
                    p.mkdir(parents=True, exist_ok=True)
                    dest_map[str(k)] = str(p)
        if dec.get("trust_sender") and offer.get("sender_id"):
            trusted = list(self.config.get("trusted_devices", []))
            sid = offer["sender_id"]
            if not any(t.get("device_id") == sid for t in trusted):
                trusted.append({"device_id": sid, "device_name": offer.get("sender_name", sid)})
                self.config.update({"trusted_devices": trusted})

        return True, dest, dest_map, str(dec.get("conflict_policy") or default_policy)

    def decide_offer(self, transfer_id: str, accepted: bool, dest_dir: str = "", dest_map: Optional[dict] = None, trust_sender: bool = False) -> bool:
        with self._lock:
            holder = self._pending_offers.get(transfer_id)
            if not holder:
                return False
            holder["decision"] = {
                "accepted": bool(accepted),
                "dest_dir": dest_dir,
                "dest_map": dest_map or {},
                "trust_sender": bool(trust_sender),
            }
            holder["event"].set()
        self.events.publish("offer_closed", {"transfer_id": transfer_id, "accepted": bool(accepted)})
        return True

    @staticmethod
    def _build_offer_groups(files: List[dict]) -> List[dict]:
        """Group incoming offer files into top-level roots + compact nested hierarchy for receiver inspection."""
        groups: Dict[str, dict] = {}
        for f in files:
            if not isinstance(f, dict):
                continue
            rel = sanitize_relpath(str(f.get("rel_path") or f.get("name") or "file"))
            size = max(0, int(f.get("size") or 0))
            parts = rel.split("/")
            root = parts[0]
            g = groups.get(root)
            if g is None:
                g = {
                    "root": root,
                    "is_dir": len(parts) > 1,
                    "file_count": 0,
                    "total_bytes": 0,
                    "tree": {},  # nested dict of folders/files (capped for fast UI rendering)
                    "_nodes": 0,
                }
                groups[root] = g
            g["file_count"] += 1
            g["total_bytes"] += size
            if g["_nodes"] < 150:
                cur = g["tree"]
                for idx, seg in enumerate(parts[1:5]):
                    is_leaf = (idx == len(parts) - 2) or (idx == 3 and len(parts) > 5)
                    if is_leaf and len(parts) - 1 == idx + 1:
                        cur[seg] = {"_file": True, "size": size}
                        g["_nodes"] += 1
                    else:
                        node = cur.get(seg)
                        if not isinstance(node, dict) or node.get("_file"):
                            cur[seg] = {"_dir": True, "children": {}, "count": 0, "bytes": 0}
                            g["_nodes"] += 1
                        cur[seg]["count"] += 1
                        cur[seg]["bytes"] += size
                        cur = cur[seg]["children"]
        out = []
        for g in groups.values():
            g.pop("_nodes", None)
            out.append(g)
        out.sort(key=lambda x: (not x["is_dir"], -x["total_bytes"], x["root"].lower()))
        return out

    def handle_incoming_offer(self, offer_payload: dict, paired_session: Optional[dict] = None) -> dict:
        resume_tid = str(offer_payload.get("resume_transfer_id") or "").strip()
        if resume_tid:
            existing_job = self.jobs.get(resume_tid)
            if existing_job and existing_job.get("direction") == "incoming":
                self._restore_incoming_runtime(existing_job)
                self.jobs.update(resume_tid, {"status": "active", "error": ""}, force_flush=True)
                self._on_transfer_event("start", self.jobs.get_summary(resume_tid) or {})
                return {"accepted": True, "transfer_id": resume_tid, "resumed": True}

        transfer_id = str(uuid.uuid4())
        raw_files = offer_payload.get("files") or []
        offer = {
            "transfer_id": transfer_id,
            "direction": "incoming",
            **offer_payload,
            "groups": self._build_offer_groups(raw_files),
            "files_preview": [
                {"name": str(f.get("name") or f.get("rel_path") or "file"), "size": int(f.get("size") or 0)}
                for f in raw_files[:15]
            ],
        }
        accepted, dest_dir, dest_map, conflict_policy = self._await_offer_decision(offer, paired_session=paired_session)
        if not accepted or dest_dir is None:
            return {"accepted": False, "reason": "Declined by receiver"}

        job_files = []
        seen_rels = set()
        for f in raw_files:
            if not isinstance(f, dict):
                continue
            base_rel = sanitize_relpath(str(f.get("rel_path") or f.get("name") or "file"))
            rel = base_rel
            if rel.lower() in seen_rels:
                parent, _, leaf = base_rel.rpartition("/")
                stem, dot, ext = leaf.rpartition(".")
                if not dot:
                    stem, ext = leaf, ""
                idx = 1
                while True:
                    cand_leaf = f"{stem} ({idx}).{ext}" if dot else f"{stem} ({idx})"
                    cand = f"{parent}/{cand_leaf}" if parent else cand_leaf
                    if cand.lower() not in seen_rels:
                        rel = cand
                        break
                    idx += 1
            seen_rels.add(rel.lower())
            job_files.append({
                "rel_path": rel,
                "name": str(f.get("name") or rel.rpartition("/")[2] or "file"),
                "size": max(0, int(f.get("size") or 0)),
                "bytes_done": 0,
                "status": "pending",
            })
        job = {
            "transfer_id": transfer_id,
            "direction": "incoming",
            "kind": "receive",
            "transport": offer.get("transport", "lan"),
            "peer_id": offer.get("sender_id", ""),
            "peer_name": offer.get("sender_name", "Sender"),
            "peer_host": offer.get("sender_host", ""),
            "session_id": offer.get("session_id", ""),
            "encrypted": bool(offer.get("encrypted", False)),
            "dest_dir": str(dest_dir),
            "dest_map": dest_map,
            "conflict_policy": conflict_policy,
            "file_count": len(job_files),
            "total_bytes": int(offer["total_bytes"]),
            "bytes_done": 0,
            "files_done": 0,
            "status": "active",
            "current_file": "Preparing receive…",
            "files": job_files,
            "saved_paths": [],
        }
        self.jobs.put(job, force_flush=True)
        self._restore_incoming_runtime(job)
        self._on_transfer_event("start", self.jobs.get_summary(transfer_id) or {})
        return {"accepted": True, "transfer_id": transfer_id}

    def _restore_incoming_runtime(self, job: dict) -> dict:
        tid = job["transfer_id"]
        cancel_ev = threading.Event()
        pause_ev = threading.Event()
        with self._lock:
            self._cancel_events[tid] = cancel_ev
            self._pause_events[tid] = pause_ev
            sess = {
                "transfer_id": tid,
                "transport": job.get("transport", "lan"),
                "peer_host": job.get("peer_host", ""),
                "dest_dir": job["dest_dir"],
                "dest_map": dict(job.get("dest_map") or {}),
                "conflict_policy": job.get("conflict_policy", "merge"),
                "cancel_ev": cancel_ev,
                "pause_ev": pause_ev,
                "bytes_done": int(job.get("bytes_done", 0)),
                "total_bytes": int(job.get("total_bytes", 0)),
                "file_count": int(job.get("file_count", len(job.get("files", [])))),
                "files_done": int(job.get("files_done", 0)),
                "saved_paths": list(job.get("saved_paths", [])),
                "start_ts": time.time(),
                "start_bytes": int(job.get("bytes_done", 0)),
                "last_emit": 0.0,
                "last_sample_ts": time.time(),
                "last_sample_bytes": int(job.get("bytes_done", 0)),
                "ema_speed": 0.0,
                "file_ranges": {},
                "lock": threading.Lock(),
            }
            self._incoming_sessions[tid] = sess
        return sess

    @staticmethod
    def _merge_ranges(ranges: List[Tuple[int, int]], start: int, end: int) -> Tuple[List[Tuple[int, int]], int, int]:
        if end < start:
            end = start
        merged: List[Tuple[int, int]] = []
        items = sorted(ranges + [(start, end)])
        for s, e in items:
            if merged and s <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], e))
            else:
                merged.append((s, e))
        total_covered = sum(e - s for s, e in merged)
        contiguous = merged[0][1] if (merged and merged[0][0] == 0) else 0
        return merged, total_covered, contiguous

    def record_incoming_range(
        self,
        transfer_id: str,
        relpath: str,
        start: int,
        end: int,
        expected_total: int,
    ) -> Tuple[int, int, bool]:
        """Track byte ranges written (supports parallel out-of-order chunks safely)."""
        sess = self.get_or_restore_incoming_session(transfer_id)
        safe_rel = sanitize_relpath(relpath)
        if not sess:
            return end, end, (expected_total == 0 or end >= expected_total)
        with sess["lock"]:
            fmap = sess.setdefault("file_ranges", {})
            merged, covered, contiguous = self._merge_ranges(fmap.get(safe_rel, []), start, end)
            fmap[safe_rel] = merged
            is_complete = (expected_total == 0) or (len(merged) == 1 and merged[0][0] == 0 and merged[0][1] >= expected_total)
        if is_complete:
            with sess["lock"]:
                sess.get("file_ranges", {}).pop(safe_rel, None)
        self.record_incoming_progress(transfer_id, safe_rel, max(0, end - start), file_bytes=covered)
        return contiguous, covered, is_complete

    def get_or_restore_incoming_session(self, transfer_id: str) -> Optional[dict]:
        with self._lock:
            sess = self._incoming_sessions.get(transfer_id)
            if sess:
                return sess
        job = self.jobs.get(transfer_id)
        if job and job.get("direction") == "incoming" and job.get("status") in ("active", "paused", "interrupted"):
            return self._restore_incoming_runtime(job)
        return None

    def resolve_incoming_dest(self, transfer_id: str, relpath: str) -> Optional[Path]:
        sess = self.get_or_restore_incoming_session(transfer_id)
        if not sess:
            return None
        safe_rel = sanitize_relpath(relpath)
        root = safe_rel.split("/")[0]
        mapped = (sess.get("dest_map") or {}).get(root)
        return Path(mapped) if mapped else Path(sess["dest_dir"])

    def get_incoming_file_offset(
        self,
        transfer_id: str,
        relpath: str,
        expected_size: int,
        expected_sha: str = "",
        mark_done: bool = False,
    ) -> dict:
        sess = self.get_or_restore_incoming_session(transfer_id)
        if not sess:
            return {"ok": False, "error": "Transfer session not found"}
        if sess["cancel_ev"].is_set():
            return {"ok": True, "cancelled": True, "paused": False, "completed": False, "offset": 0}
        paused = sess["pause_ev"].is_set()
        dest_dir = self.resolve_incoming_dest(transfer_id, relpath)
        if dest_dir is None:
            return {"ok": False, "error": "Destination not found"}
        safe_rel = sanitize_relpath(relpath)
        target = dest_dir.joinpath(*safe_rel.split("/"))
        policy = str(sess.get("conflict_policy", "merge"))
        if target.exists() and policy in ("merge", "resume"):
            if file_matches_existing(target, expected_size, expected_sha):
                if mark_done:
                    self.record_incoming_file_done(transfer_id, safe_rel, str(target), expected_size)
                return {
                    "ok": True,
                    "completed": True,
                    "deduplicated": True,
                    "paused": paused,
                    "cancelled": False,
                    "offset": expected_size,
                }
        part = target.with_name(target.name + ".copyfi.part")
        if part.exists():
            off = part.stat().st_size
            return {
                "ok": True,
                "completed": False,
                "paused": paused,
                "cancelled": False,
                "offset": min(off, expected_size) if expected_size else off,
            }
        return {"ok": True, "completed": False, "paused": paused, "cancelled": False, "offset": 0}

    def _handle_bt_offer_blocking(self, offer: dict) -> Tuple[bool, Optional[Path], str]:
        offer_copy = {
            **offer,
            "groups": self._build_offer_groups(offer.get("files") or []),
            "files_preview": [
                {"name": str(f.get("name") or f.get("rel_path") or "file"), "size": int(f.get("size") or 0)}
                for f in (offer.get("files") or [])[:15]
            ],
        }
        accepted, dest_dir, _dest_map, policy = self._await_offer_decision(offer_copy)
        return accepted, dest_dir, policy

    def record_incoming_progress(self, transfer_id: str, relpath: str, nbytes: int, file_bytes: Optional[int] = None, force_flush: bool = False) -> None:
        if file_bytes is not None:
            self.jobs.update_file_progress(transfer_id, relpath, file_bytes, status="partial", force_flush=force_flush)
        sess = self.get_or_restore_incoming_session(transfer_id)
        if not sess:
            return
        with sess["lock"]:
            job_sum = self.jobs.get_summary(transfer_id)
            if job_sum is not None:
                bd = int(job_sum["bytes_done"])
                fdone = int(job_sum["files_done"])
                sess["bytes_done"] = bd
                sess["files_done"] = fdone
            else:
                sess["bytes_done"] += nbytes
                bd = sess["bytes_done"]
                fdone = sess["files_done"]
            now = time.time()
            if not force_flush and (now - sess["last_emit"] < 0.12):
                return
            sess["last_emit"] = now
            dt = now - sess["last_sample_ts"]
            if dt >= 0.25:
                inst = max(0.0, (bd - sess["last_sample_bytes"]) / dt)
                sess["ema_speed"] = inst if sess["ema_speed"] == 0 else (0.65 * sess["ema_speed"] + 0.35 * inst)
                sess["last_sample_ts"] = now
                sess["last_sample_bytes"] = bd
            spd = sess["ema_speed"] if sess["ema_speed"] > 0 else (max(0, bd - sess["start_bytes"]) / max(0.001, now - sess["start_ts"]))
            total = sess["total_bytes"]
            eta = (total - bd) / spd if spd > 0 else 0
            fidx = min(sess["file_count"], fdone + 1)
        self._on_transfer_event("progress", {
            "transfer_id": transfer_id,
            "current_file": relpath,
            "file_index": fidx,
            "files_done": fdone,
            "file_count": sess["file_count"],
            "bytes_done": bd,
            "total_bytes": total,
            "speed": spd,
            "eta": max(0, eta),
            "status": "active",
        })

    def record_incoming_file_done(self, transfer_id: str, relpath: str, saved_path: Optional[str], final_size: int) -> None:
        self.jobs.update_file_progress(transfer_id, relpath, final_size, status="completed" if saved_path else "skipped", force_flush=True)
        sess = self.get_or_restore_incoming_session(transfer_id)
        if not sess:
            return
        with sess["lock"]:
            job_sum = self.jobs.get_summary(transfer_id)
            if job_sum is not None:
                bd = int(job_sum["bytes_done"])
                fdone = int(job_sum["files_done"])
                sess["bytes_done"] = bd
                sess["files_done"] = fdone
            else:
                sess["files_done"] += 1
                bd = sess["bytes_done"]
                fdone = sess["files_done"]
            if saved_path and saved_path not in sess["saved_paths"] and len(sess["saved_paths"]) < 30:
                sess["saved_paths"].append(saved_path)
            now = time.time()
            sess["last_emit"] = now
            spd = sess["ema_speed"] if sess["ema_speed"] > 0 else (max(0, bd - sess["start_bytes"]) / max(0.001, now - sess["start_ts"]))
            total = sess["total_bytes"]
            eta = (total - bd) / spd if spd > 0 else 0
            fidx = min(sess["file_count"], fdone)
        self._on_transfer_event("progress", {
            "transfer_id": transfer_id,
            "current_file": relpath,
            "file_index": fidx,
            "files_done": fdone,
            "file_count": sess["file_count"],
            "bytes_done": bd,
            "total_bytes": total,
            "speed": spd,
            "eta": max(0, eta),
            "status": "active",
        })

    def complete_incoming_transfer(self, transfer_id: str) -> dict:
        with self._lock:
            sess = self._incoming_sessions.pop(transfer_id, None)
            self._cancel_events.pop(transfer_id, None)
            self._pause_events.pop(transfer_id, None)
        job = self.jobs.remove(transfer_id)
        if not sess and not job:
            return {"ok": False, "error": "Session not found"}
        dest_dir = sess["dest_dir"] if sess else (job.get("dest_dir") if job else "")
        saved_paths = sess["saved_paths"] if sess else (job.get("saved_paths", []) if job else [])
        bytes_done = sess["bytes_done"] if sess else (job.get("bytes_done", 0) if job else 0)
        total_bytes = sess["total_bytes"] if sess else (job.get("total_bytes", 0) if job else 0)
        files_done = sess["files_done"] if sess else (job.get("files_done", 0) if job else 0)
        peer_host = sess.get("peer_host", "") if sess else (job.get("peer_host", "") if job else "")
        transport = sess.get("transport", "lan") if sess else (job.get("transport", "lan") if job else "lan")
        elapsed = max(0.001, time.time() - (sess["start_ts"] if sess else time.time()))
        if transport == "web":
            self._clear_web_client_transfer(peer_host)
        self._on_transfer_event("done", {
            "transfer_id": transfer_id,
            "status": "completed",
            "bytes_done": bytes_done,
            "total_bytes": total_bytes,
            "files_done": files_done,
            "dest_dir": dest_dir,
            "saved_paths": saved_paths,
            "elapsed": elapsed,
            "speed": bytes_done / elapsed,
        })
        return {"ok": True, "dest_dir": dest_dir, "saved": len(saved_paths)}

    # ------------------------------------------------------------------
    # Outgoing Transfers, Pause, Resume & Remote Share Pull
    # ------------------------------------------------------------------

    def send_paths_to_peer(self, peer_id: str, paths: List[str], pin: str = "", message: str = "") -> dict:
        peer = self.discovery.get_peer(peer_id)
        if not peer:
            raise ValueError("Selected device is no longer online")
        return self.send_paths_to_host(
            host=peer["host"],
            port=int(peer["share_port"]),
            peer_name=peer["device_name"],
            paths=paths,
            pin=pin,
            message=message,
            peer_id=peer_id,
        )

    def send_paths_to_host(
        self,
        host: str,
        port: int,
        peer_name: str,
        paths: List[str],
        pin: str = "",
        message: str = "",
        peer_id: str = "",
    ) -> dict:
        manifest, total_bytes = collect_items_manifest(paths)
        if not manifest:
            raise ValueError("No readable files were found in the selected items")
        transfer_id = str(uuid.uuid4())
        session = self._get_session_for(host, port, peer_id=peer_id)
        encrypt = bool(self.config.get("encrypt_transfers", True) and session and session.get("encrypted"))

        job = {
            "transfer_id": transfer_id,
            "remote_tid": "",
            "direction": "outgoing",
            "kind": "push",
            "transport": "lan",
            "peer_id": peer_id or (session.get("peer_id", "") if session else ""),
            "peer_name": peer_name or host,
            "peer_host": host,
            "peer_port": int(port),
            "session_id": session["session_id"] if session else "",
            "encrypted": encrypt,
            "message": message,
            "file_count": len(manifest),
            "total_bytes": total_bytes,
            "bytes_done": 0,
            "files_done": 0,
            "status": "waiting",
            "current_file": "Starting…",
            "files": manifest,
        }
        self.jobs.put(job, force_flush=True)
        self._launch_push_worker(job, pin=pin, session=session)
        return {"transfer_id": transfer_id, "file_count": len(manifest), "total_bytes": total_bytes}

    def _launch_push_worker(self, job: dict, pin: str = "", session: Optional[dict] = None) -> None:
        tid = job["transfer_id"]
        cancel_ev = threading.Event()
        pause_ev = threading.Event()
        with self._lock:
            self._cancel_events[tid] = cancel_ev
            self._pause_events[tid] = pause_ev
        self_info = self.get_public_info()
        verify = bool(self.config.get("verify_checksum", True))
        parallel = int(self.config.get("parallel_transfers", 4))
        encrypt = bool(self.config.get("encrypt_transfers", True))
        threading.Thread(
            target=send_manifest_http,
            args=(
                self.jobs, tid, job["peer_host"], int(job["peer_port"]), job["peer_name"],
                job["files"], int(job["total_bytes"]), self_info, cancel_ev, pause_ev,
                self._on_transfer_event, verify, pin, session, job.get("message", ""),
                parallel, job.get("remote_tid", ""), encrypt,
            ),
            daemon=True,
        ).start()

    def pause_all_transfers(self) -> int:
        with self._lock:
            ids = list(self._active_transfers.keys())
        count = 0
        for tid in ids:
            if self.pause_transfer(tid):
                count += 1
        return count

    def resume_all_transfers(self) -> dict:
        started = 0
        errors = []
        for job in self.jobs.list_resumable():
            if job.get("kind") == "receive":
                continue
            try:
                self.resume_transfer(job["transfer_id"])
                started += 1
            except Exception as exc:
                errors.append(str(exc))
        return {"started": started, "errors": errors}

    def pause_transfer(self, transfer_id: str, remote_initiated: bool = False) -> bool:
        if transfer_id.startswith("img-"):
            ok = self.imager.pause_job(transfer_id)
            return ok
        with self._lock:
            pev = self._pause_events.get(transfer_id)
            if pev:
                pev.set()
            rec = self._active_transfers.pop(transfer_id, None)
        summary = self.jobs.update(transfer_id, {
            "status": "paused",
            "speed": 0,
            "eta": 0,
            "error": "Paused by remote peer" if remote_initiated else "Paused — click Resume to continue",
        }, force_flush=True)
        if summary:
            self.events.publish("transfer_paused", self._sanitize_transfer_record(summary))
            return True
        if rec:
            self.events.publish("transfer_paused", self._sanitize_transfer_record({**rec, "status": "paused", "resumable": True}))
            return True
        return False

    def resume_transfer(self, transfer_id: str, pin: str = "") -> dict:
        job = self.jobs.get(transfer_id)
        if not job:
            raise ValueError("Resumable job not found")
        if job.get("status") not in RESUMABLE_STATUSES:
            raise ValueError(f"Transfer is currently {job.get('status')}")
        if job.get("direction") == "incoming" and job.get("kind") == "receive":
            raise ValueError("Ask the sender to click Resume — your partial files are preserved and will continue seamlessly")

        session = self.sessions.get(job["session_id"]) if job.get("session_id") else self._get_session_for(job["peer_host"], int(job["peer_port"]), job.get("peer_id", ""))
        self.jobs.update(transfer_id, {"status": "waiting", "error": ""}, force_flush=True)

        if job.get("kind") == "pull":
            self._launch_pull_worker(job, pin=pin, session=session, resume=True)
        elif job.get("kind") == "local_copy":
            self._launch_local_copy_worker(job)
        else:
            self._launch_push_worker(job, pin=pin, session=session)
        return {"ok": True, "transfer_id": transfer_id}

    def copy_paths_local(self, paths: List[str], dest_dir: str) -> dict:
        """Direct local copy of entire drive(s), partition(s), folder(s), or file(s) with Merge/No-Duplicates & Pause/Resume."""
        manifest, total_bytes = collect_items_manifest(paths)
        if not manifest:
            raise ValueError("No readable files found in the selected drive(s) / folder(s)")
        dest = Path(dest_dir)
        dest.mkdir(parents=True, exist_ok=True)
        tid = str(uuid.uuid4())
        policy = str(self.config.get("conflict_policy", "merge"))
        job = {
            "transfer_id": tid,
            "direction": "outgoing",
            "kind": "local_copy",
            "transport": "local",
            "peer_name": f"Local → {dest}",
            "peer_host": "This PC",
            "peer_port": 0,
            "dest_dir": str(dest),
            "conflict_policy": policy,
            "file_count": len(manifest),
            "total_bytes": total_bytes,
            "bytes_done": 0,
            "files_done": 0,
            "status": "active",
            "current_file": "Preparing local copy…",
            "files": manifest,
            "saved_paths": [str(dest)],
        }
        self.jobs.put(job, force_flush=True)
        self._launch_local_copy_worker(job)
        return {"transfer_id": tid, "file_count": len(manifest), "total_bytes": total_bytes, "dest_dir": str(dest)}

    def _launch_local_copy_worker(self, job: dict) -> None:
        tid = job["transfer_id"]
        cancel_ev = threading.Event()
        pause_ev = threading.Event()
        with self._lock:
            self._cancel_events[tid] = cancel_ev
            self._pause_events[tid] = pause_ev

        def _worker():
            dest_dir = Path(job["dest_dir"])
            policy = str(job.get("conflict_policy", "merge"))
            manifest = job.get("files", [])
            total_bytes = int(job.get("total_bytes", 0))
            bytes_done = sum(int(f.get("bytes_done", 0)) for f in manifest)
            files_done = sum(1 for f in manifest if f.get("status") in ("completed", "skipped"))
            skipped_dupes = 0
            start_ts = time.time()
            start_bytes = bytes_done
            last_emit = 0.0

            self._on_transfer_event("start", {
                "transfer_id": tid,
                "direction": "outgoing",
                "kind": "local_copy",
                "transport": "local",
                "peer_name": job.get("peer_name", f"Local → {dest_dir}"),
                "peer_host": "This PC",
                "dest_dir": str(dest_dir),
                "file_count": len(manifest),
                "files_done": files_done,
                "total_bytes": total_bytes,
                "bytes_done": bytes_done,
                "speed": 0,
                "eta": 0,
                "status": "active",
                "current_file": "Copying locally…",
            })

            try:
                for item in manifest:
                    if item.get("status") in ("completed", "skipped"):
                        continue
                    if cancel_ev.is_set():
                        raise InterruptedError("Cancelled")
                    if pause_ev.is_set():
                        self._on_transfer_event("paused", {"transfer_id": tid, "status": "paused", "error": "Paused — click Resume to continue"})
                        return
                    src = Path(item["abs_path"])
                    if not src.exists():
                        continue
                    rel = item["rel_path"]
                    size = int(item["size"])
                    target, action = resolve_destination_path(dest_dir, rel, policy)
                    if target is None or action == "skip":
                        files_done += 1
                        self.jobs.update_file_progress(tid, rel, size, status="skipped", force_flush=True)
                        continue
                    # Merge / No Duplicates: skip identical file without recopying!
                    if policy in ("merge", "resume") and target.exists() and file_matches_existing(target, size):
                        skipped_dupes += 1
                        files_done += 1
                        bytes_done += size
                        self.jobs.update_file_progress(tid, rel, size, status="completed", force_flush=True)
                        self._on_transfer_event("progress", {
                            "transfer_id": tid, "current_file": f"{rel} (skipped duplicate)",
                            "files_done": files_done, "file_count": len(manifest),
                            "bytes_done": bytes_done, "total_bytes": total_bytes, "status": "active",
                        })
                        continue

                    part = target.with_name(target.name + ".copyfi.part")
                    offset = part.stat().st_size if (part.exists() and policy in ("merge", "resume", "overwrite")) else 0
                    if offset > size:
                        offset = 0
                    mode = "r+b" if (offset > 0 and part.exists()) else "wb"
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with src.open("rb") as sf, part.open(mode) as df:
                        if offset > 0:
                            sf.seek(offset)
                            df.seek(offset)
                        cur = offset
                        while True:
                            if cancel_ev.is_set():
                                raise InterruptedError("Cancelled")
                            if pause_ev.is_set():
                                df.flush(); os.fsync(df.fileno())
                                self.jobs.update_file_progress(tid, rel, cur, status="partial", force_flush=True)
                                self._on_transfer_event("paused", {"transfer_id": tid, "status": "paused", "error": "Paused — click Resume to continue"})
                                return
                            blk = sf.read(CHUNK_SIZE)
                            if not blk:
                                break
                            df.write(blk)
                            cur += len(blk)
                            bytes_done += len(blk)
                            now = time.time()
                            if now - last_emit >= 0.12:
                                last_emit = now
                                elapsed = max(0.001, now - start_ts)
                                spd = max(0, bytes_done - start_bytes) / elapsed
                                eta = (total_bytes - bytes_done) / spd if spd > 0 else 0
                                self.jobs.update_file_progress(tid, rel, cur, status="partial")
                                self._on_transfer_event("progress", {
                                    "transfer_id": tid, "current_file": rel,
                                    "files_done": files_done, "file_count": len(manifest),
                                    "bytes_done": bytes_done, "total_bytes": total_bytes,
                                    "speed": spd, "eta": eta, "status": "active",
                                })
                        df.flush()
                        os.fsync(df.fileno())
                    os.replace(part, target)
                    files_done += 1
                    self.jobs.update_file_progress(tid, rel, size, status="completed", force_flush=True)

                elapsed = max(0.001, time.time() - start_ts)
                note = f"Copied to {dest_dir}" + (f" · skipped {skipped_dupes} duplicate(s)" if skipped_dupes else "")
                self._on_transfer_event("done", {
                    "transfer_id": tid, "status": "completed",
                    "bytes_done": bytes_done, "total_bytes": total_bytes,
                    "files_done": files_done, "dest_dir": str(dest_dir),
                    "saved_paths": [str(dest_dir)],
                    "elapsed": elapsed, "speed": max(0, bytes_done - start_bytes) / elapsed,
                    "error": note if skipped_dupes else "",
                })
            except InterruptedError:
                self._on_transfer_event("done", {"transfer_id": tid, "status": "cancelled", "error": "Cancelled"})
            except Exception as exc:
                self._on_transfer_event("paused", {"transfer_id": tid, "status": "interrupted", "error": str(exc)})

        threading.Thread(target=_worker, daemon=True).start()

    def send_paths_bluetooth(self, bt_addr: str, bt_name: str, paths: List[str], channel: int = 4, message: str = "") -> dict:
        manifest, total_bytes = collect_items_manifest(paths)
        if not manifest:
            raise ValueError("No readable files found in the selected items")
        transfer_id = str(uuid.uuid4())
        verify = bool(self.config.get("verify_checksum", True))
        threading.Thread(
            target=self.bluetooth.send_files_rfcomm,
            args=(transfer_id, bt_addr, bt_name, channel, manifest, total_bytes, verify, message),
            daemon=True,
        ).start()
        return {"transfer_id": transfer_id, "file_count": len(manifest), "total_bytes": total_bytes}

    def copy_from_remote_share(
        self,
        host: str,
        port: int,
        peer_name: str,
        share_id: str,
        subpath: str,
        share_name: str,
        dest_dir: str = "",
        pin: str = "",
    ) -> dict:
        target_dir = Path(dest_dir or str(self.config.get("receive_dir")))
        target_dir.mkdir(parents=True, exist_ok=True)
        self._last_receive_dir = str(target_dir)
        transfer_id = str(uuid.uuid4())
        session = self._get_session_for(host, port)
        job = {
            "transfer_id": transfer_id,
            "direction": "incoming",
            "kind": "pull",
            "transport": "lan",
            "peer_id": session.get("peer_id", "") if session else "",
            "peer_name": peer_name or host,
            "peer_host": host,
            "peer_port": int(port),
            "session_id": session["session_id"] if session else "",
            "share_id": share_id,
            "subpath": subpath,
            "share_name": share_name,
            "dest_dir": str(target_dir),
            "conflict_policy": str(self.config.get("conflict_policy", "resume")),
            "file_count": 0,
            "total_bytes": 0,
            "bytes_done": 0,
            "files_done": 0,
            "status": "scanning",
            "current_file": "Listing remote files…",
            "files": [],
        }
        self.jobs.put(job, force_flush=True)
        self._launch_pull_worker(job, pin=pin, session=session, resume=False)
        return {"transfer_id": transfer_id, "dest_dir": str(target_dir)}

    def _launch_pull_worker(self, job: dict, pin: str = "", session: Optional[dict] = None, resume: bool = False) -> None:
        tid = job["transfer_id"]
        cancel_ev = threading.Event()
        pause_ev = threading.Event()
        with self._lock:
            self._cancel_events[tid] = cancel_ev
            self._pause_events[tid] = pause_ev
        parallel = int(self.config.get("parallel_transfers", 4))
        threading.Thread(
            target=pull_remote_share,
            args=(
                self.jobs, tid, job["peer_host"], int(job["peer_port"]), job["peer_name"],
                job["share_id"], job.get("subpath", ""), job.get("share_name", "Shared"),
                Path(job["dest_dir"]), job.get("conflict_policy", "resume"),
                parallel, pin, session, cancel_ev, pause_ev, self._on_transfer_event,
                job.get("files") if resume else None,
            ),
            daemon=True,
        ).start()

    def cancel_transfer(self, transfer_id: str, delete_parts: bool = True) -> bool:
        if transfer_id.startswith(("img-", "ver-", "rst-")):
            return self.imager.cancel_job(transfer_id)
        with self._lock:
            inbox_id = self._web_inbox_transfer_map.pop(transfer_id, "")
            inbox_item = self._web_inbox.pop(inbox_id, None) if inbox_id else None
        if inbox_item is not None:
            with self._lock:
                save_web_inbox(self._web_inbox_path, self._web_inbox)
            ev_c = self._cancel_events.pop(transfer_id, None)
            if ev_c:
                ev_c.set()
            self.web_events.publish("inbox_updated", {
                "target_ip": inbox_item.get("target_ip", "*"),
                "target_client_id": inbox_item.get("target_client_id", ""),
                "item_id": inbox_id,
                "action": "cancelled",
            })
            self._on_transfer_event("done", {"transfer_id": transfer_id, "status": "cancelled", "error": "Cancelled on PC"})
            return True
        with self._lock:
            ev = self._cancel_events.get(transfer_id)
            sess = self._incoming_sessions.pop(transfer_id, None)
            self._pause_events.pop(transfer_id, None)
        if ev:
            ev.set()
        job = self.jobs.remove(transfer_id)
        if delete_parts and job and job.get("direction") == "incoming" and job.get("dest_dir"):
            dest = Path(job["dest_dir"])
            for f in job.get("files", []):
                try:
                    t = dest.joinpath(*sanitize_relpath(f.get("rel_path", "")).split("/"))
                    t.with_name(t.name + ".copyfi.part").unlink(missing_ok=True)
                except OSError:
                    pass
        if job and job.get("transport") == "web":
            self._clear_web_client_transfer(job.get("peer_host", ""))
        elif sess and sess.get("transport") == "web":
            self._clear_web_client_transfer(sess.get("peer_host", ""))
        if ev or job or sess:
            self._on_transfer_event("done", {"transfer_id": transfer_id, "status": "cancelled", "error": "Cancelled"})
            return True
        return self.bluetooth.cancel_transfer(transfer_id)

    def resume_incoming_transfer(self, transfer_id: str) -> dict:
        """Resume a paused incoming Web Drop upload session on the PC receiver."""
        sess = self.get_or_restore_incoming_session(transfer_id)
        if not sess:
            return {"ok": False, "error": "Transfer session not found"}
        if sess["cancel_ev"].is_set():
            return {"ok": False, "error": "Transfer was cancelled"}
        sess["pause_ev"].clear()
        summary = self.jobs.update(transfer_id, {"status": "active", "error": ""}, force_flush=True) or {}
        rec = {
            **summary,
            "transfer_id": transfer_id,
            "direction": "incoming",
            "kind": "receive",
            "transport": sess.get("transport", "web"),
            "peer_host": sess.get("peer_host", ""),
            "dest_dir": sess.get("dest_dir", ""),
            "bytes_done": int(summary.get("bytes_done", sess.get("bytes_done", 0))),
            "total_bytes": int(summary.get("total_bytes", sess.get("total_bytes", 0))),
            "files_done": int(summary.get("files_done", sess.get("files_done", 0))),
            "file_count": int(summary.get("file_count", sess.get("file_count", 0))),
            "status": "active",
            "current_file": summary.get("current_file") or "Resuming upload…",
        }
        self._on_transfer_event("start", rec)
        return {"ok": True, "transfer_id": transfer_id}

    # ------------------------------------------------------------------
    # PC -> Android/iOS Web Drop Push Inbox (Files, Folders & Text/Links)
    # ------------------------------------------------------------------

    def _prune_web_inbox_locked(self) -> None:
        now = time.time()
        expired = [
            iid for iid, item in self._web_inbox.items()
            if float(item.get("expires_at", 0)) < now
        ]
        for iid in expired:
            item = self._web_inbox.pop(iid, None)
            if item and item.get("transfer_id"):
                self._web_inbox_transfer_map.pop(item["transfer_id"], None)

    @staticmethod
    def _web_inbox_matches(item: dict, client_ip: str, client_id: str = "") -> bool:
        target_ip = str(item.get("target_ip") or "*").strip()
        target_cid = str(item.get("target_client_id") or "").strip()
        if target_ip == "*" and not target_cid:
            return True
        if target_cid and client_id and target_cid == client_id:
            return True
        if target_ip and client_ip and target_ip == client_ip:
            return True
        return False

    @staticmethod
    def _public_web_inbox_item(item: dict) -> dict:
        if item["kind"] == "text":
            return {
                "id": item["id"],
                "kind": "text",
                "sender_name": item.get("sender_name", "PC"),
                "target_name": item.get("target_name", "All Phones"),
                "text": item.get("text", ""),
                "created_at": item.get("created_at", 0),
                "status": item.get("status", "pending"),
            }
        downloaded = item.get("downloaded_files") or set()
        raw_files = item.get("files") or []
        public_files = [
            {
                "rel_path": f["rel_path"],
                "name": f["name"],
                "size": int(f["size"]),
                "downloaded": f["rel_path"] in downloaded,
            }
            for f in raw_files[:5000]
        ]
        return {
            "id": item["id"],
            "transfer_id": item.get("transfer_id", ""),
            "kind": "files",
            "sender_name": item.get("sender_name", "PC"),
            "target_name": item.get("target_name", "All Phones"),
            "message": item.get("message", ""),
            "created_at": item.get("created_at", 0),
            "status": item.get("status", "pending"),
            "file_count": int(item.get("file_count", len(raw_files))),
            "total_bytes": int(item.get("total_bytes", 0)),
            "bytes_done": int(item.get("bytes_done", 0)),
            "files_downloaded": len(downloaded),
            "groups": item.get("groups") or [],
            "files": public_files,
            "files_truncated": len(raw_files) > 5000,
        }

    def list_web_inbox_for_client(self, client_ip: str, client_id: str = "") -> List[dict]:
        clean_ip = (client_ip or "").strip()
        clean_cid = (client_id or "").strip()
        key = clean_cid or clean_ip
        with self._lock:
            self._prune_web_inbox_locked()
            out = []
            for item in self._web_inbox.values():
                if not self._web_inbox_matches(item, clean_ip, clean_cid):
                    continue
                if item.get("status") in ("cancelled", "declined"):
                    continue
                dismissed = item.get("dismissed_by") or set()
                if key and key in dismissed:
                    continue
                if clean_ip and clean_ip in dismissed:
                    continue
                out.append(self._public_web_inbox_item(item))
        out.sort(key=lambda x: -float(x.get("created_at", 0)))
        return out

    def get_web_inbox_item(self, item_id: str, client_ip: str = "", client_id: str = "") -> Optional[dict]:
        with self._lock:
            self._prune_web_inbox_locked()
            item = self._web_inbox.get(item_id)
            if not item:
                return None
            if client_ip or client_id:
                if not self._web_inbox_matches(item, (client_ip or "").strip(), (client_id or "").strip()):
                    return None
            if item.get("status") in ("cancelled", "declined"):
                return None
            return item

    def send_paths_to_web_client(
        self,
        paths: List[str],
        target_ip: str = "*",
        target_client_id: str = "",
        target_name: str = "",
        message: str = "",
    ) -> dict:
        clean_paths = [str(p) for p in (paths or []) if str(p).strip()]
        if not clean_paths:
            raise ValueError("No files or folders selected")
        clean_ip = (target_ip or "*").strip() or "*"
        clean_cid = (target_client_id or "").strip()[:64]
        sender = str(self.config.get("device_name") or "PC")
        label = (target_name or "").strip()
        if not label:
            if clean_ip == "*" and not clean_cid:
                label = "All Connected Phones"
            else:
                with self._lock:
                    wc = self._web_clients.get(clean_ip)
                label = (wc.get("name") if wc else clean_ip) or clean_ip

        item_id = secrets.token_hex(8)
        tid = str(uuid.uuid4())
        now = time.time()
        cancel_ev = threading.Event()
        with self._lock:
            self._cancel_events[tid] = cancel_ev
            self._web_inbox_transfer_map[tid] = item_id

        self._on_transfer_event("start", {
            "transfer_id": tid,
            "direction": "outgoing",
            "kind": "web_push",
            "transport": "web",
            "peer_name": label,
            "peer_host": clean_ip if clean_ip != "*" else "Web Drop",
            "file_count": len(clean_paths),
            "files_done": 0,
            "total_bytes": 0,
            "bytes_done": 0,
            "speed": 0,
            "eta": 0,
            "status": "scanning",
            "current_file": f"Scanning {len(clean_paths)} selected item(s)…",
        })

        def _scan_and_publish() -> None:
            try:
                manifest, total_bytes = collect_items_manifest(clean_paths)
                if cancel_ev.is_set():
                    return
                if not manifest:
                    with self._lock:
                        self._cancel_events.pop(tid, None)
                        self._web_inbox_transfer_map.pop(tid, None)
                    self._on_transfer_event("done", {"transfer_id": tid, "status": "failed", "error": "No readable files found"})
                    return
                groups = self._build_offer_groups(manifest)
                item = {
                    "id": item_id,
                    "transfer_id": tid,
                    "kind": "files",
                    "sender_name": sender,
                    "target_ip": clean_ip,
                    "target_client_id": clean_cid,
                    "target_name": label,
                    "message": (message or "").strip()[:500],
                    "created_at": now,
                    "expires_at": now + 86400.0,
                    "status": "pending",
                    "files": manifest,
                    "groups": groups,
                    "file_count": len(manifest),
                    "total_bytes": int(total_bytes),
                    "bytes_done": 0,
                    "downloaded_files": set(),
                    "dismissed_by": set(),
                    "start_ts": now,
                    "last_emit": 0.0,
                }
                with self._lock:
                    if cancel_ev.is_set():
                        return
                    self._cancel_events.pop(tid, None)
                    self._prune_web_inbox_locked()
                    self._web_inbox[item_id] = item
                    self._web_inbox_transfer_map[tid] = item_id
                    save_web_inbox(self._web_inbox_path, self._web_inbox)
                    pub = self._public_web_inbox_item(item)

                self._on_transfer_event("progress", {
                    "transfer_id": tid,
                    "file_count": len(manifest),
                    "files_done": 0,
                    "total_bytes": int(total_bytes),
                    "bytes_done": 0,
                    "status": "waiting",
                    "current_file": "Waiting for phone to download…",
                })
                self.web_events.publish("inbox_item", {
                    "target_ip": clean_ip,
                    "target_client_id": clean_cid,
                    "item": pub,
                })
                self.notify_toast("success", f"Ready on {label}: {len(manifest)} item(s) ({format_bytes(total_bytes)})")
            except Exception as exc:
                with self._lock:
                    self._cancel_events.pop(tid, None)
                    self._web_inbox_transfer_map.pop(tid, None)
                self._on_transfer_event("done", {"transfer_id": tid, "status": "failed", "error": str(exc)})

        threading.Thread(target=_scan_and_publish, name=f"copyfi-web-scan-{item_id}", daemon=True).start()
        return {"ok": True, "item_id": item_id, "transfer_id": tid, "status": "scanning", "target_name": label}

    def send_clipboard_to_web_client(
        self,
        text: str,
        target_ip: str = "*",
        target_client_id: str = "",
        target_name: str = "",
    ) -> dict:
        clean_text = (text or "").strip()
        if not clean_text:
            raise ValueError("Please enter text or a link to send")
        clean_ip = (target_ip or "*").strip() or "*"
        clean_cid = (target_client_id or "").strip()[:64]
        sender = str(self.config.get("device_name") or "PC")
        label = (target_name or "").strip()
        if not label:
            if clean_ip == "*" and not clean_cid:
                label = "All Connected Phones"
            else:
                with self._lock:
                    wc = self._web_clients.get(clean_ip)
                label = (wc.get("name") if wc else clean_ip) or clean_ip
        item_id = secrets.token_hex(8)
        now = time.time()
        item = {
            "id": item_id,
            "kind": "text",
            "sender_name": sender,
            "target_ip": clean_ip,
            "target_client_id": clean_cid,
            "target_name": label,
            "text": clean_text[:500000],
            "created_at": now,
            "expires_at": now + 86400.0,
            "status": "pending",
            "dismissed_by": set(),
        }
        with self._lock:
            self._prune_web_inbox_locked()
            self._web_inbox[item_id] = item
            save_web_inbox(self._web_inbox_path, self._web_inbox)
            pub = self._public_web_inbox_item(item)
        self.web_events.publish("inbox_item", {
            "target_ip": clean_ip,
            "target_client_id": clean_cid,
            "item": pub,
        })
        self.notify_toast("success", f"Sent text/link to {label}")
        return {"ok": True, "item_id": item_id, "target_name": label}

    def record_web_inbox_progress(
        self,
        item_id: str,
        bytes_delta: int = 0,
        current_file: str = "",
        file_completed_rel: str = "",
        zip_completed: bool = False,
        client_ip: str = "",
    ) -> None:
        done_payload = None
        prog_payload = None
        pub_update = None
        with self._lock:
            item = self._web_inbox.get(item_id)
            if not item or item.get("kind") != "files":
                return
            if item.get("status") in ("cancelled", "declined"):
                return
            if item["status"] == "pending":
                item["status"] = "downloading"
                item["start_ts"] = time.time()
            total = int(item.get("total_bytes", 0))
            if bytes_delta > 0:
                item["bytes_done"] = min(total, int(item.get("bytes_done", 0)) + int(bytes_delta)) if total > 0 else int(item.get("bytes_done", 0)) + int(bytes_delta)
            dl_set = item.setdefault("downloaded_files", set())
            if file_completed_rel:
                dl_set.add(file_completed_rel)
            if zip_completed:
                for f in item.get("files") or []:
                    dl_set.add(f["rel_path"])
                item["bytes_done"] = total
            all_done = zip_completed or (len(dl_set) >= int(item.get("file_count", 1)))
            now = time.time()
            tid = item.get("transfer_id", "")
            if all_done and item["status"] != "completed":
                item["status"] = "completed"
                item["bytes_done"] = total
                elapsed = max(0.001, now - float(item.get("start_ts", now)))
                self._web_inbox_transfer_map.pop(tid, None)
                done_payload = {
                    "transfer_id": tid,
                    "status": "completed",
                    "bytes_done": total,
                    "total_bytes": total,
                    "files_done": int(item.get("file_count", len(dl_set))),
                    "elapsed": elapsed,
                    "speed": total / elapsed,
                    "peer_name": client_ip or item.get("target_name", "Phone"),
                    "peer_host": client_ip or item.get("target_ip", ""),
                }
                pub_update = {
                    "target_ip": item.get("target_ip", "*"),
                    "target_client_id": item.get("target_client_id", ""),
                    "item_id": item_id,
                    "action": "completed",
                    "item": self._public_web_inbox_item(item),
                }
            elif (now - float(item.get("last_emit", 0))) >= 0.15 or file_completed_rel:
                item["last_emit"] = now
                elapsed = max(0.001, now - float(item.get("start_ts", now)))
                bd = int(item.get("bytes_done", 0))
                spd = bd / elapsed
                eta = (total - bd) / spd if spd > 0 else 0
                prog_payload = {
                    "transfer_id": tid,
                    "current_file": current_file or "Downloading on phone…",
                    "files_done": len(dl_set),
                    "file_count": int(item.get("file_count", 1)),
                    "bytes_done": bd,
                    "total_bytes": total,
                    "speed": spd,
                    "eta": max(0, eta),
                    "status": "active",
                }
        if prog_payload:
            self._on_transfer_event("progress", prog_payload)
        if done_payload:
            with self._lock:
                save_web_inbox(self._web_inbox_path, self._web_inbox)
            self._on_transfer_event("done", done_payload)
        if pub_update:
            self.web_events.publish("inbox_updated", pub_update)

    def decide_web_inbox_item(self, item_id: str, action: str, client_ip: str = "", client_id: str = "") -> dict:
        act = (action or "").strip().lower()
        clean_ip = (client_ip or "").strip()
        clean_cid = (client_id or "").strip()
        key = clean_cid or clean_ip
        done_payload = None
        toast_info = None
        pub_update = None
        with self._lock:
            item = self._web_inbox.get(item_id)
            if not item:
                return {"ok": False, "error": "Inbox item not found"}
            if not self._web_inbox_matches(item, clean_ip, clean_cid):
                return {"ok": False, "error": "Item not addressed to this device"}
            tid = item.get("transfer_id", "")
            if act == "accept":
                if item.get("status") == "pending":
                    item["status"] = "accepted"
                pub_update = {
                    "target_ip": item.get("target_ip", "*"),
                    "target_client_id": item.get("target_client_id", ""),
                    "item_id": item_id,
                    "action": "accepted",
                    "item": self._public_web_inbox_item(item),
                }
            elif act == "decline":
                item["status"] = "declined"
                if tid:
                    self._web_inbox_transfer_map.pop(tid, None)
                    done_payload = {"transfer_id": tid, "status": "cancelled", "error": f"Declined by {clean_ip or 'phone'}"}
                toast_info = ("info", f"Phone declined transfer ({item.get('target_name', clean_ip)})")
                pub_update = {
                    "target_ip": item.get("target_ip", "*"),
                    "target_client_id": item.get("target_client_id", ""),
                    "item_id": item_id,
                    "action": "declined",
                }
            elif act == "complete":
                if item.get("kind") == "files" and item.get("status") != "completed":
                    item["status"] = "completed"
                    total = int(item.get("total_bytes", 0))
                    item["bytes_done"] = total
                    if tid:
                        self._web_inbox_transfer_map.pop(tid, None)
                        elapsed = max(0.001, time.time() - float(item.get("start_ts", time.time())))
                        done_payload = {
                            "transfer_id": tid,
                            "status": "completed",
                            "bytes_done": total,
                            "total_bytes": total,
                            "files_done": int(item.get("file_count", 1)),
                            "elapsed": elapsed,
                            "speed": total / elapsed,
                        }
                pub_update = {
                    "target_ip": item.get("target_ip", "*"),
                    "target_client_id": item.get("target_client_id", ""),
                    "item_id": item_id,
                    "action": "completed",
                    "item": self._public_web_inbox_item(item),
                }
            elif act == "dismiss":
                if key:
                    item.setdefault("dismissed_by", set()).add(key)
                if clean_ip:
                    item.setdefault("dismissed_by", set()).add(clean_ip)
                if item.get("target_ip") != "*":
                    item["status"] = "dismissed" if item.get("kind") == "text" else item.get("status", "dismissed")
                pub_update = {
                    "target_ip": clean_ip or item.get("target_ip", "*"),
                    "target_client_id": clean_cid or item.get("target_client_id", ""),
                    "item_id": item_id,
                    "action": "dismissed",
                }
            else:
                return {"ok": False, "error": f"Unknown action: {act}"}
        with self._lock:
            save_web_inbox(self._web_inbox_path, self._web_inbox)
        if done_payload:
            self._on_transfer_event("done", done_payload)
        if toast_info:
            self.notify_toast(*toast_info)
        if pub_update:
            self.web_events.publish("inbox_updated", pub_update)
        return {"ok": True, "action": act}

    def send_clipboard(self, host: str, port: int, text: str, pin: str = "") -> dict:
        session = self._get_session_for(host, port)
        return send_clipboard_http(host, port, text, self.get_public_info(), pin=pin, session=session)

    def receive_clipboard(self, item: dict) -> None:
        item = {"id": secrets.token_hex(4), **item}
        with self._lock:
            self._clipboard_items.insert(0, item)
            self._clipboard_items = self._clipboard_items[:50]
        self.events.publish("clipboard", {k: v for k, v in item.items() if k != "sender_host"})

    def _on_transfer_event(self, kind: str, data: dict) -> None:
        tid = data.get("transfer_id")
        if not tid:
            return
        if kind == "start":
            rec = {**data, "started_at": time.time()}
            with self._lock:
                self._active_transfers[tid] = rec
            self.events.publish("transfer_update", self._sanitize_transfer_record(rec))
        elif kind == "progress":
            with self._lock:
                rec = self._active_transfers.get(tid)
                if not rec:
                    return
                rec.update(data)
                snap = dict(rec)
            self.events.publish("transfer_update", self._sanitize_transfer_record(snap))
        elif kind == "paused":
            with self._lock:
                self._active_transfers.pop(tid, None)
                self._cancel_events.pop(tid, None)
                self._pause_events.pop(tid, None)
            summary = self.jobs.update(tid, {
                "status": data.get("status", "paused"),
                "remote_tid": data.get("remote_tid", ""),
                "speed": 0,
                "eta": 0,
                "error": data.get("error", "Paused"),
            }, force_flush=True)
            self.events.publish("transfer_paused", self._sanitize_transfer_record(summary or {**data, "resumable": True}))
        elif kind == "done":
            with self._lock:
                rec = self._active_transfers.pop(tid, {"transfer_id": tid})
                self._cancel_events.pop(tid, None)
                self._pause_events.pop(tid, None)
                self._incoming_sessions.pop(tid, None)
                rec.update(data)
                rec["finished_at"] = time.time()
                self._history.insert(0, rec)
                self._history = self._history[:MAX_HISTORY]
                self._save_history()
            self.jobs.remove(tid)
            if rec.get("transport") == "web":
                self._clear_web_client_transfer(rec.get("peer_host", ""))
            self.events.publish("transfer_done", self._sanitize_transfer_record(rec))
            if rec.get("status") == "completed":
                direction = "Received" if rec.get("direction") == "incoming" else "Sent"
                msg = f"{direction} {rec.get('file_count', 1)} item(s) ({format_bytes(rec.get('bytes_done', 0))})"
                self.notify_toast("success", msg)
                self._desktop_notify("CopyFi Transfer Complete", msg, "info")
            elif rec.get("status") == "failed":
                msg = f"Transfer failed: {rec.get('error', 'Unknown error')}"
                self.notify_toast("error", msg)
                self._desktop_notify("CopyFi Transfer Failed", msg, "error")

    def clear_history(self) -> None:
        with self._lock:
            self._history = []
            self._save_history()
        self.events.publish("history_cleared", {})

    def notify_toast(self, level: str, message: str) -> None:
        safe_msg = self.redactor.redact(message)
        self.add_log(level, safe_msg)
        self.events.publish("toast", {"level": level, "message": safe_msg})

    # ------------------------------------------------------------------
    # Remote Peer Share Inspection
    # ------------------------------------------------------------------

    def remote_shares(self, host: str, port: int, pin: str = "") -> dict:
        session = self._get_session_for(host, port)
        return list_remote_shares(host, port, pin=pin, session=session)

    def remote_browse(self, host: str, port: int, share_id: str, subpath: str = "", pin: str = "") -> dict:
        session = self._get_session_for(host, port)
        return browse_remote_share(host, port, share_id, subpath, pin=pin, session=session)

    def remote_mkdir(self, host: str, port: int, share_id: str, parent_path: str, name: str, pin: str = "") -> dict:
        session = self._get_session_for(host, port)
        return remote_share_mkdir(host, port, share_id, parent_path, name, pin=pin, session=session)

    def remote_rename(self, host: str, port: int, share_id: str, item_path: str, new_name: str, pin: str = "") -> dict:
        session = self._get_session_for(host, port)
        return remote_share_rename(host, port, share_id, item_path, new_name, pin=pin, session=session)

    def remote_delete(self, host: str, port: int, share_id: str, item_path: str, pin: str = "") -> dict:
        session = self._get_session_for(host, port)
        return remote_share_delete(host, port, share_id, item_path, pin=pin, session=session)

    def remote_upload_paths(self, host: str, port: int, share_id: str, target_folder: str, paths: List[str], pin: str = "") -> dict:
        session = self._get_session_for(host, port)
        uploaded = []
        for raw in paths:
            p = Path(raw)
            if p.is_file():
                remote_share_upload_file(host, port, share_id, target_folder, p, pin=pin, session=session)
                uploaded.append(p.name)
        msg = f"Uploaded {len(uploaded)} file(s) to remote share"
        self.notify_toast("success", msg)
        self._desktop_notify("CopyFi Upload Complete", msg, "info")
        return {"ok": True, "uploaded": uploaded}

    # ------------------------------------------------------------------
    # OS Integration Helpers
    # ------------------------------------------------------------------

    def get_effective_receive_dir(self) -> str:
        """Return the currently selected/most recent incoming destination folder, falling back to default receive_dir."""
        with self._lock:
            for t in reversed(list(self._active_transfers.values())):
                if t.get("direction") == "incoming" and t.get("dest_dir"):
                    return str(t["dest_dir"])
            if self._last_receive_dir:
                return self._last_receive_dir
            for h in self._history:
                if h.get("direction") == "incoming" and h.get("dest_dir"):
                    return str(h["dest_dir"])
        for j in self.jobs.list_resumable():
            if j.get("direction") == "incoming" and j.get("dest_dir"):
                return str(j["dest_dir"])
        return str(self.config.get("receive_dir", ""))

    # ------------------------------------------------------------------
    # Disk Cloning & Partition Sizing
    # ------------------------------------------------------------------

    def plan_disk_clone(
        self,
        source_disk_number: int,
        dest_disk_number: int,
        selected_part_ids: Optional[List[str]] = None,
        mode: str = "proportional",
        manual_sizes: Optional[Dict[str, int]] = None,
    ) -> dict:
        from .cloner import compute_clone_layout, find_disk
        disks = list_physical_disks(force_refresh=False)
        src = find_disk(disks, source_disk_number)
        dst = find_disk(disks, dest_disk_number)
        if not src:
            raise ValueError(f"Source disk {source_disk_number} not found.")
        if not dst:
            raise ValueError(f"Destination disk {dest_disk_number} not found.")
        return compute_clone_layout(src, dst, selected_part_ids=selected_part_ids, mode=mode, manual_sizes=manual_sizes)

    def _maybe_send_email_alert(self, kind: str, data: dict) -> None:
        if kind != "done":
            return
        ec = self.config.get("email_settings") or {}
        if not ec.get("enabled"):
            return
        status = str(data.get("status") or "")
        if status == "completed" and not ec.get("send_on_success", True):
            return
        if status == "failed" and not ec.get("send_on_failure", True):
            return
        if status not in ("completed", "failed"):
            return
        dev = str(self.config.get("device_name") or "CopyFi")
        subj = f"[CopyFi {status.upper()}] {data.get('peer_name') or data.get('current_file') or data.get('kind', 'Task')} on {dev}"
        body = (
            f"Device: {dev}\n"
            f"Status: {status}\n"
            f"Task: {data.get('peer_name') or data.get('current_file') or data.get('kind')}\n"
            f"Details: {data.get('error') or data.get('current_file') or 'Completed'}\n"
            f"Data: {format_bytes(data.get('bytes_done') or 0)} ({data.get('files_done') or 0} file(s))\n"
        )
        send_email_async(
            ec, subj, body,
            on_result=lambda ok, msg: self.add_log("ok" if ok else "error", f"Email alert: {msg}"),
        )

    def _on_clone_event(self, kind: str, data: dict) -> None:
        self._on_transfer_event(kind, data)
        self._maybe_send_email_alert(kind, data)
        if kind == "done":
            self.events.publish("state_hint", {"reason": "disks_updated"})

    def _on_image_event(self, kind: str, data: dict) -> None:
        self._on_transfer_event(kind, data)
        self._maybe_send_email_alert(kind, data)
        if kind == "done":
            self.events.publish("images_updated", {
                "images": self.imager.list_images(),
                "definitions": self.imager.list_definitions(),
                "schedules": self.imager.list_schedules(),
            })

    def unallocate_disk(self, dest_disk_number: int, confirm_erase: bool = False) -> dict:
        if not confirm_erase:
            raise ValueError("Explicit Yes confirmation is required before erasing partitions.")
        from .cloner import start_unallocate_disk
        return start_unallocate_disk(self.data_dir, dest_disk_number, self._on_clone_event)

    def execute_disk_clone(
        self,
        source_disk_number: int,
        dest_disk_number: int,
        selected_part_ids: List[str],
        mode: str = "proportional",
        manual_sizes: Optional[Dict[str, int]] = None,
        confirm_erase: bool = False,
        options: Optional[dict] = None,
    ) -> dict:
        from .cloner import start_disk_clone
        return start_disk_clone(
            data_dir=self.data_dir,
            source_disk_number=source_disk_number,
            dest_disk_number=dest_disk_number,
            selected_part_ids=selected_part_ids,
            mode=mode,
            manual_sizes=manual_sizes,
            confirm_erase=confirm_erase,
            on_event=self._on_clone_event,
            options=options,
        )

    def open_path(self, path: str, select_file: bool = False) -> bool:
        return open_in_explorer(path, select_file=select_file)

    def open_webdav_in_explorer(self, host: str, port: int, slug: str = "") -> dict:
        """Open a remote WebDAV shared disk/folder ONLY in Windows File Explorer (never opens a browser page)."""
        import re, subprocess
        clean_host = host.strip()
        clean_slug = re.sub(r'[<>:"/\\|?*]', "_", (slug or "").strip()).strip("/")
        unc = rf"\\{clean_host}@{int(port)}\DavWWWRoot\dav" + (rf"\{clean_slug}" if clean_slug else "")
        http_url = f"http://{clean_host}:{int(port)}/dav/" + (f"{clean_slug}/" if clean_slug else "")
        if sys.platform == "win32":
            webclient_running = False
            try:
                proc = subprocess.run(
                    ["sc", "query", "WebClient"],
                    capture_output=True, text=True, timeout=4,
                    creationflags=0x08000000,
                )
                webclient_running = "RUNNING" in (proc.stdout or "").upper()
            except OSError:
                pass
            if not webclient_running:
                return {
                    "ok": False,
                    "needs_webclient": True,
                    "error": "Windows 'WebClient' service is not running. Enable it once to browse remote shared drives directly in Windows File Explorer.",
                }
            try:
                subprocess.Popen(["explorer.exe", unc])
                return {"ok": True, "mode": "explorer"}
            except OSError as exc:
                return {"ok": False, "error": self.redactor.sanitize_error(exc)}
        return {"ok": False, "error": "Open remote shared drives via your OS File Explorer."}

    def enable_windows_webclient(self) -> dict:
        """Trigger standard Windows UAC prompt (user-initiated only) to start WebClient service for Explorer WebDAV."""
        if sys.platform != "win32":
            return {"ok": False, "error": "Windows only"}
        import ctypes
        cmd = "sc config WebClient start= auto & sc start WebClient"
        try:
            res = ctypes.windll.shell32.ShellExecuteW(None, "runas", "cmd.exe", f"/c {cmd}", None, 0)
            if res > 32:
                return {"ok": True, "message": "Starting Windows WebClient service…"}
            return {"ok": False, "error": "Permission prompt was cancelled or declined"}
        except OSError as exc:
            return {"ok": False, "error": self.redactor.sanitize_error(exc)}

    def get_drive_free_space(self, path_str: str) -> dict:
        """Return drive root + free/total bytes for pre-flight disk-full verification."""
        import shutil
        p = Path(path_str)
        drive_root = (p.drive + "\\") if p.drive else str(p.anchor or p)
        try:
            usage = shutil.disk_usage(drive_root if Path(drive_root).exists() else str(Path.home()))
            return {"ok": True, "drive": drive_root, "free": usage.free, "total": usage.total, "used": usage.used}
        except OSError as exc:
            return {"ok": False, "drive": drive_root, "error": self.redactor.sanitize_error(exc), "free": 0, "total": 0}

    def bt_send_wizard(self) -> bool:
        return open_windows_bt_send_wizard()

    def bt_receive_wizard(self) -> bool:
        return open_windows_bt_receive_wizard()

    def bt_settings(self) -> bool:
        return open_windows_bt_settings()

    def request_firewall_allow(self) -> dict:
        if sys.platform != "win32":
            return {"ok": False, "error": "Windows only"}
        disc_port = int(self.config.get("discovery_port", 38525))
        share_port = int(self.actual_share_port)
        cmd = (
            f'netsh advfirewall firewall delete rule name="CopyFi LAN" >nul 2>&1 & '
            f'netsh advfirewall firewall delete rule name="CopyFi Discovery" >nul 2>&1 & '
            f'netsh advfirewall firewall add rule name="CopyFi LAN" dir=in action=allow protocol=TCP localport={share_port} profile=any & '
            f'netsh advfirewall firewall add rule name="CopyFi Discovery" dir=in action=allow protocol=UDP localport={disc_port} profile=any'
        )
        try:
            import ctypes
            res = ctypes.windll.shell32.ShellExecuteW(None, "runas", "cmd.exe", f"/c {cmd}", None, 0)
            if res > 32:
                return {"ok": True, "message": "Firewall permission prompt launched for CopyFi LAN & Discovery."}
            return {"ok": False, "error": "Firewall permission prompt was declined or cancelled"}
        except OSError as exc:
            return {"ok": False, "error": self.redactor.sanitize_error(exc)}
