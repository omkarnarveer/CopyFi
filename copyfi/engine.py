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

        self._lock = threading.RLock()
        self._history: List[dict] = self._load_history()
        self._clipboard_items: List[dict] = []
        self._log_items: List[dict] = []
        self._active_session_id: str = ""
        self._desktop_notifier = None
        self._exit_handler = None
        self._shares_rev = 1
        self._active_transfers: Dict[str, dict] = {}
        self._cancel_events: Dict[str, threading.Event] = {}
        self._pause_events: Dict[str, threading.Event] = {}
        self._pending_offers: Dict[str, dict] = {}
        self._pending_handshakes: Dict[str, dict] = {}
        self._incoming_sessions: Dict[str, dict] = {}

        self.lan_server: Optional[LanThreadingHTTPServer] = None
        self.lan_server_error: str = ""
        self.actual_share_port: int = int(self.config.get("share_port", 38526))

        self.discovery = DiscoveryService(
            get_self_info=self.get_public_info,
            discovery_port=int(self.config.get("discovery_port", 38525)),
            on_change=lambda peers: self.events.publish("peers", {"peers": peers}),
            on_peer_shares_change=lambda peer: self.events.publish("peer_shares_changed", peer),
            bind_interface=str(self.config.get("bind_interface", "auto")),
        )

        self.bluetooth = BluetoothService(
            get_self_info=self.get_public_info,
            on_offer=self._handle_bt_offer_blocking,
            on_transfer_event=self._on_transfer_event,
            on_devices_change=lambda state: self.events.publish("bluetooth", state),
            on_clipboard=self.receive_clipboard,
            preferred_channel=int(self.config.get("bluetooth_channel", 0)),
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
        self.discovery.start()
        self.bluetooth.start(enabled=bool(self.config.get("bluetooth_enabled", True)))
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
        self.discovery.stop()
        self.bluetooth.stop()
        self._stop_lan_server()

    def _start_lan_server(self, port: int) -> None:
        self._stop_lan_server()
        self.lan_server_error = ""
        for p in [port, port + 1, port + 2, 0]:
            try:
                srv = LanThreadingHTTPServer(("0.0.0.0", p), LanShareHandler, self)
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
            "encrypt_transfers": bool(self.config.get("encrypt_transfers", True)),
            "pin_code": str(self.config.get("pin_code", "")),
        }

    def get_web_url(self) -> str:
        ip = get_primary_ip(str(self.config.get("bind_interface", "auto")))
        return f"http://{ip}:{self.actual_share_port}/"

    def get_webdav_url(self) -> str:
        ip = get_primary_ip(str(self.config.get("bind_interface", "auto")))
        return f"http://{ip}:{self.actual_share_port}/dav/"

    def get_qr_svg(self, include_pin: bool = False) -> str:
        url = self.get_web_url()
        if include_pin and self.config.get("require_pin"):
            url = f"{url}?pin={self.config.get('pin_code')}"
        return qr_svg(url, box_size=7, border=4, dark="#0F172A", light="#FFFFFF")

    def get_full_state(self) -> dict:
        cfg = self.config.snapshot()
        ifaces = list_network_interfaces()
        primary_ip = get_primary_ip(cfg.get("bind_interface", "auto"))
        web_url = f"http://{primary_ip}:{self.actual_share_port}/"
        dav_url = f"http://{primary_ip}:{self.actual_share_port}/dav/"
        with self._lock:
            active = [dict(v) for v in self._active_transfers.values()]
            history = list(self._history[:100])
            pending_offers = [{"transfer_id": tid, **p["offer"]} for tid, p in self._pending_offers.items()]
            pending_hs = [
                {
                    "session_id": sid,
                    "initiator_id": h["initiator_id"],
                    "initiator_name": h["initiator_name"],
                    "initiator_host": h["initiator_host"],
                    "initiator_color": h["initiator_color"],
                    "sas_code": h["sas_code"],
                    "requested_roles": h["requested_roles"],
                    "encrypted": h["encrypted"],
                }
                for sid, h in self._pending_handshakes.items()
                if h["status"] == "pending"
            ]
            clipboard = list(self._clipboard_items[:30])
            logs = list(self._log_items[:200])

        resumable = self.jobs.list_resumable()
        shares_enriched = [{**s, "exists": Path(s["path"]).exists()} for s in cfg.get("shares", [])]

        return {
            "system": {**get_system_summary(), "enc_supported": gcm_available()},
            "config": cfg,
            "active_session_id": self._active_session_id,
            "network": {
                "primary_ip": primary_ip,
                "share_port": self.actual_share_port,
                "discovery_port": int(cfg.get("discovery_port", 38525)),
                "discovery_status": self.discovery.status,
                "server_error": self.lan_server_error,
                "web_url": web_url,
                "webdav_url": dav_url,
                "webdav_linux": f"dav://{primary_ip}:{self.actual_share_port}/dav/",
                "interfaces": ifaces,
            },
            "peers": self.discovery.list_peers(),
            "paired_sessions": self.sessions.list_public(),
            "pending_handshakes": pending_hs,
            "bluetooth": self.bluetooth.get_state(),
            "shares": shares_enriched,
            "drives": list_drives(),
            "disks": list_physical_disks(force_refresh=False),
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
        entry = {"ts": time.time(), "level": level, "message": message}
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
    # Secure Handshake (DH-2048 + 6-digit SAS + Mutual Role Opt-In)
    # ------------------------------------------------------------------

    def handle_handshake_init(self, body: dict, sender_ip: str) -> dict:
        peer_id = str(body.get("initiator_id") or "").strip()
        peer_name = str(body.get("initiator_name") or sender_ip)[:64]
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
            "initiator_host": sender_ip,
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
        self.events.publish("sessions", {"paired_sessions": self.sessions.list_public(), "active_session_id": self._active_session_id})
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
                    on_sas_ready=lambda info: self.events.publish("handshake_outbound_sas", {"local_id": hid_ref, **info}),
                )
                self.sessions.put(sess)
                self._active_session_id = sess["session_id"]
                self.add_log("ok", f"Connected & paired with {sess['peer_name']} (Code {sess['sas_code']})")
                self.events.publish("handshake_outbound_done", {"local_id": hid_ref, "ok": True, "peer_name": sess["peer_name"], "sas_code": sess["sas_code"], "roles": sess["roles"], "encrypted": sess["encrypted"], "session_id": sess["session_id"]})
                self.events.publish("sessions", {"paired_sessions": self.sessions.list_public(), "active_session_id": self._active_session_id})
                self.notify_toast("success", f"Paired with {sess['peer_name']} · Code {sess['sas_code']}")
            except Exception as exc:
                self.events.publish("handshake_outbound_done", {"local_id": hid_ref, "ok": False, "error": str(exc)})
                self.notify_toast("error", f"Handshake failed: {exc}")

        threading.Thread(target=_worker, daemon=True).start()
        return hid_ref

    def unpair_session(self, session_id: str) -> bool:
        ok = self.sessions.remove(session_id)
        if ok:
            if self._active_session_id == session_id:
                self._active_session_id = ""
            self.events.publish("sessions", {"paired_sessions": self.sessions.list_public(), "active_session_id": self._active_session_id})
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
            "encrypt_transfers", "pin_code", "conflict_policy", "verify_checksum",
            "parallel_transfers", "theme", "bluetooth_enabled", "trusted_devices",
        }
        clean = {}
        for k, v in patch.items():
            if k not in allowed:
                continue
            if k == "device_name":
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
        updated = self.config.update(clean)

        if "share_port" in clean and int(clean["share_port"]) != old_port:
            self._start_lan_server(int(clean["share_port"]))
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
        self.events.publish("transfer_offer", offer)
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

        job_files = [
            {
                "rel_path": sanitize_relpath(str(f.get("rel_path") or f.get("name") or "file")),
                "name": str(f.get("name") or "file"),
                "size": int(f.get("size") or 0),
                "bytes_done": 0,
                "status": "pending",
            }
            for f in raw_files
        ]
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
                "lock": threading.Lock(),
            }
            self._incoming_sessions[tid] = sess
        return sess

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

    def get_incoming_file_offset(self, transfer_id: str, relpath: str, expected_size: int, expected_sha: str = "") -> dict:
        sess = self.get_or_restore_incoming_session(transfer_id)
        if not sess:
            return {"ok": False, "error": "Transfer session not found"}
        dest_dir = self.resolve_incoming_dest(transfer_id, relpath)
        if dest_dir is None:
            return {"ok": False, "error": "Destination not found"}
        safe_rel = sanitize_relpath(relpath)
        target = dest_dir.joinpath(*safe_rel.split("/"))
        policy = str(sess.get("conflict_policy", "merge"))
        if target.exists() and policy in ("merge", "resume"):
            if file_matches_existing(target, expected_size, expected_sha):
                return {"ok": True, "completed": True, "deduplicated": True, "offset": expected_size}
        part = target.with_name(target.name + ".copyfi.part")
        if part.exists():
            off = part.stat().st_size
            return {"ok": True, "completed": False, "offset": min(off, expected_size) if expected_size else off}
        return {"ok": True, "completed": False, "offset": 0}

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
            if file_bytes is not None:
                job_sum = self.jobs.get_summary(transfer_id)
                bd = int(job_sum["bytes_done"]) if job_sum else (sess["bytes_done"] + nbytes)
                sess["bytes_done"] = bd
            else:
                sess["bytes_done"] += nbytes
                bd = sess["bytes_done"]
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
            fidx = min(sess["file_count"], sess["files_done"] + 1)
        self._on_transfer_event("progress", {
            "transfer_id": transfer_id,
            "current_file": relpath,
            "file_index": fidx,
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
            sess["files_done"] += 1
            if saved_path and len(sess["saved_paths"]) < 30:
                sess["saved_paths"].append(saved_path)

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
        elapsed = max(0.001, time.time() - (sess["start_ts"] if sess else time.time()))
        self._on_transfer_event("done", {
            "transfer_id": transfer_id,
            "status": "completed",
            "bytes_done": bytes_done,
            "total_bytes": total_bytes,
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
            self.events.publish("transfer_paused", summary)
            return True
        if rec:
            self.events.publish("transfer_paused", {**rec, "status": "paused", "resumable": True})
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
        if ev or job or sess:
            self._on_transfer_event("done", {"transfer_id": transfer_id, "status": "cancelled", "error": "Cancelled"})
            return True
        return self.bluetooth.cancel_transfer(transfer_id)

    def send_clipboard(self, host: str, port: int, text: str, pin: str = "") -> dict:
        session = self._get_session_for(host, port)
        return send_clipboard_http(host, port, text, self.get_public_info(), pin=pin, session=session)

    def receive_clipboard(self, item: dict) -> None:
        item = {"id": secrets.token_hex(4), **item}
        with self._lock:
            self._clipboard_items.insert(0, item)
            self._clipboard_items = self._clipboard_items[:50]
        self.events.publish("clipboard", item)

    def _on_transfer_event(self, kind: str, data: dict) -> None:
        tid = data.get("transfer_id")
        if not tid:
            return
        if kind == "start":
            rec = {**data, "started_at": time.time()}
            with self._lock:
                self._active_transfers[tid] = rec
            self.events.publish("transfer_update", dict(rec))
        elif kind == "progress":
            with self._lock:
                rec = self._active_transfers.get(tid)
                if not rec:
                    return
                rec.update(data)
                snap = dict(rec)
            self.events.publish("transfer_update", snap)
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
            self.events.publish("transfer_paused", summary or {**data, "resumable": True})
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
            self.events.publish("transfer_done", dict(rec))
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
        self.add_log(level, message)
        self.events.publish("toast", {"level": level, "message": message})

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
                    "path": unc,
                    "http_url": http_url,
                    "error": "Windows 'WebClient' service is not running. Enable it once to browse remote shared drives directly in Windows File Explorer.",
                }
            try:
                subprocess.Popen(["explorer.exe", unc])
                return {"ok": True, "mode": "explorer", "path": unc, "http_url": http_url}
            except OSError as exc:
                return {"ok": False, "error": str(exc), "path": unc}
        return {"ok": False, "error": f"Mount in OS File Explorer: {http_url}", "path": http_url}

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
            return {"ok": False, "error": str(exc)}

    def get_drive_free_space(self, path_str: str) -> dict:
        """Return drive root + free/total bytes for pre-flight disk-full verification."""
        import shutil
        p = Path(path_str)
        drive_root = (p.drive + "\\") if p.drive else str(p.anchor or p)
        try:
            usage = shutil.disk_usage(drive_root if Path(drive_root).exists() else str(Path.home()))
            return {"ok": True, "drive": drive_root, "free": usage.free, "total": usage.total, "used": usage.used}
        except OSError as exc:
            return {"ok": False, "drive": drive_root, "error": str(exc), "free": 0, "total": 0}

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
                return {"ok": True, "message": f"Firewall prompt launched for TCP {share_port} & UDP {disc_port}"}
            return {"ok": False, "error": "Firewall permission prompt was declined or cancelled"}
        except OSError as exc:
            return {"ok": False, "error": str(exc)}
