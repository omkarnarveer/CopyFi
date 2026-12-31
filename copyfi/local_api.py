"""Loopback-only desktop control HTTP server + SSE real-time event stream for CopyFi UI."""

from __future__ import annotations

import hashlib
import http.server
import json
import queue
import secrets
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Callable, List, Optional, Tuple

from .security_policy import LoopbackRequestGuard, SecurityHeadersPolicy
from .utils import get_resource_dir, sanitize_filename
from .win_dialogs import pick_files as _win_pick_files, pick_folder as _win_pick_folder, pick_image_file as _win_pick_image


def _tk_pick_files() -> List[str]:
    return _win_pick_files(title="CopyFi - Select Files")


def _tk_pick_folder(title: str = "CopyFi - Select Folder") -> str:
    return _win_pick_folder(title=title)


def _get_desktop_ui_version() -> str:
    web_dir = get_resource_dir() / "web"
    h = hashlib.sha256()
    for fname in ("index.html", "app.css", "app.js"):
        fp = web_dir / fname
        try:
            h.update(fname.encode("utf-8"))
            h.update(fp.read_bytes())
        except OSError:
            pass
    return h.hexdigest()[:12]


class LocalControlServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address, handler_class, engine, dialog_provider=None) -> None:
        self.engine = engine
        self.dialog_provider = dialog_provider
        self.session_token = secrets.token_urlsafe(24)
        self.headers_policy = SecurityHeadersPolicy(is_https=False)
        super().__init__(server_address, handler_class)
        self.guard = LoopbackRequestGuard(self.server_address[1], csrf_token=self.session_token)

    def handle_error(self, request, client_address) -> None:
        pass


class LocalControlHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: LocalControlServer

    def log_message(self, format: str, *args) -> None:
        return

    @property
    def engine(self):
        return self.server.engine

    def _is_loopback_origin_ok(self) -> bool:
        if not self.server.guard.validate_host(self.headers.get("Host", "")):
            return False
        return self.server.guard.validate_origin(self.headers.get("Origin", ""))

    def _is_csrf_ok(self) -> bool:
        return self.server.guard.validate_csrf(self.headers.get("X-CopyFi-Token", ""))

    def _emit_images_updated(self) -> None:
        self.engine.events.publish("images_updated", {
            "images": self.engine.imager.list_images(),
            "definitions": self.engine.imager.list_definitions(),
            "schedules": self.engine.imager.list_schedules(),
        })

    def _resolve_endpoint(self, body: dict) -> Tuple[str, int, str]:
        """Resolve an opaque session_id / ref_id (preferred) or explicit user-provided host/port."""
        sid = str(body.get("session_id") or "").strip()
        if sid:
            sess = self.engine.sessions.get(sid)
            if sess:
                return str(sess["peer_host"]), int(sess["peer_port"]), str(sess.get("peer_name") or "Paired Device")
        ref = str(body.get("ref_id") or "").strip()
        if ref:
            rec = self.engine.device_refs.resolve(ref)
            if rec:
                return str(rec.get("ip") or ""), int(rec.get("port") or 38526), str(rec.get("name") or "Device")
        peer_id = str(body.get("peer_id") or "").strip()
        if peer_id:
            peer = self.engine.discovery.get_peer(peer_id)
            if peer:
                return str(peer["host"]), int(peer["share_port"]), str(peer.get("device_name") or "Device")
        return str(body.get("host") or "").strip(), int(body.get("port") or 38526), str(body.get("peer_name") or "Peer")

    def _send_json(self, code: int, obj: dict) -> None:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.server.headers_policy.apply(self, is_document=False, no_store=True)
            self.end_headers()
            self.wfile.write(raw)
        except OSError:
            pass

    def _send_file(self, data: bytes, ctype: str, cache: str = "no-store, no-cache, must-revalidate, max-age=0") -> None:
        try:
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.server.headers_policy.apply(self, is_document=("text/html" in ctype), no_store=("no-store" in cache))
            if "no-store" not in cache:
                self.send_header("Cache-Control", cache)
            self.end_headers()
            self.wfile.write(data)
        except OSError:
            pass

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length") or "0")
        if length > 8 * 1024 * 1024:
            raise ValueError("Request too large")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        return json.loads(raw.decode("utf-8")) if raw else {}

    def _pick_files(self) -> List[str]:
        if self.server.dialog_provider:
            res = self.server.dialog_provider("files")
            if res is not None:
                return list(res)
        return _tk_pick_files()

    def _pick_folder(self, title: str = "Select Folder") -> str:
        if self.server.dialog_provider:
            res = self.server.dialog_provider("folder", title)
            if res is not None:
                return str(res)
        return _tk_pick_folder(title)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        # Static desktop UI
        if path in ("/", "/index.html"):
            return self._serve_ui("index.html", "text/html; charset=utf-8")
        if path == "/app.css":
            return self._serve_ui("app.css", "text/css; charset=utf-8")
        if path == "/app.js":
            return self._serve_ui("app.js", "application/javascript; charset=utf-8")
        if path == "/assets/copyfi.png":
            res_dir = get_resource_dir()
            for cand in (res_dir / "assets" / "copyfi.png", res_dir.parent / "assets" / "copyfi.png"):
                if cand.exists():
                    return self._send_file(cand.read_bytes(), "image/png", cache="public, max-age=3600")
            return self._send_json(404, {"error": "Icon not found"})

        if not self._is_loopback_origin_ok():
            return self._send_json(403, {"error": "Forbidden origin"})

        if path == "/api/state":
            return self._send_json(200, self.engine.get_full_state())

        if path == "/api/qr":
            pin_arg = query.get("pin")
            inc_pin = (pin_arg[0] == "1") if pin_arg else None
            try:
                svg = self.engine.get_qr_svg(include_pin=inc_pin)
                return self._send_file(svg.encode("utf-8"), "image/svg+xml; charset=utf-8", cache="no-store")
            except Exception as exc:
                return self._send_json(500, {"error": self.engine.redactor.sanitize_error(exc, "QR generation failed")})

        if path == "/api/qr/meta":
            pin_arg = query.get("pin")
            inc_pin = (pin_arg[0] == "1") if pin_arg else None
            force_rot = query.get("refresh", ["0"])[0] == "1"
            try:
                meta = dict(self.engine.get_qr_state(include_pin=inc_pin, force_rotate=force_rot))
                meta.pop("url", None)
                meta.pop("token", None)
                return self._send_json(200, meta)
            except Exception as exc:
                return self._send_json(500, {"error": self.engine.redactor.sanitize_error(exc, "QR generation failed")})

        if path == "/api/events":
            return self._handle_sse()

        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        if not self._is_loopback_origin_ok():
            return self._send_json(403, {"error": "Forbidden origin"})
        if not self._is_csrf_ok():
            return self._send_json(403, {"error": "Missing or invalid session token"})
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        try:
            body = self._read_json()
        except Exception as exc:
            return self._send_json(400, {"error": str(exc)})

        try:
            if path == "/api/fs/list":
                import os
                raw_path = str(body.get("path") or "").strip()
                if not raw_path:
                    return self._send_json(200, {
                        "path": "",
                        "parent": "",
                        "entries": [
                            {"name": d["name"], "path": d["path"], "is_dir": True, "is_drive": True, "size": d["total"], "free": d["free"]}
                            for d in self.engine.get_full_state()["drives"] if d.get("ready")
                        ],
                    })
                p = Path(raw_path)
                if not p.exists() or not p.is_dir():
                    return self._send_json(404, {"error": f"Folder not found: {raw_path}"})
                entries = []
                try:
                    with os.scandir(str(p)) as it:
                        for e in it:
                            try:
                                is_dir = e.is_dir(follow_symlinks=False)
                                st = e.stat(follow_symlinks=False)
                            except OSError:
                                continue
                            entries.append({
                                "name": e.name,
                                "path": e.path,
                                "is_dir": is_dir,
                                "is_drive": False,
                                "size": 0 if is_dir else st.st_size,
                            })
                except PermissionError:
                    return self._send_json(403, {"error": "Access denied to this folder"})
                entries.sort(key=lambda x: (not x["is_dir"], x["name"].lower()))
                parent = "" if (len(str(p)) <= 3 and str(p).endswith("\\")) else str(p.parent)
                return self._send_json(200, {"path": str(p), "parent": parent, "entries": entries[:5000]})

            if path == "/api/copy/local":
                paths = list(body.get("paths") or [])
                dest_dir = str(body.get("dest_dir") or "").strip()
                if not dest_dir:
                    dest_dir = self._pick_folder("Choose Destination Drive / Folder")
                if not dest_dir:
                    return self._send_json(200, {"ok": False, "cancelled": True})
                res = self.engine.copy_paths_local(paths, dest_dir)
                return self._send_json(200, {"ok": True, **res})

            if path == "/api/pick/files":
                return self._send_json(200, {"paths": self._pick_files()})
            if path == "/api/pick/folder":
                p = self._pick_folder(str(body.get("title") or "CopyFi — Select Folder"))
                return self._send_json(200, {"path": p})

            if path == "/api/scan/lan":
                def _run():
                    self.engine.events.publish("lan_devices", {
                        "lan_devices": self.engine.get_public_lan_devices(),
                        "web_clients": self.engine.get_public_web_clients(),
                        "scanning": True,
                        "last_scan_ts": self.engine.discovery.last_scan_ts,
                    })
                    found = self.engine.discovery.scan_subnet()
                    all_devs = self.engine.list_all_wifi_devices()
                    copyfi_cnt = sum(1 for d in all_devs if d.get("is_copyfi"))
                    web_cnt = sum(1 for d in all_devs if d.get("is_webdrop") and not d.get("is_copyfi"))
                    lan_cnt = len(all_devs)
                    parts = [f"{lan_cnt} Wi-Fi/LAN device(s)"]
                    if copyfi_cnt:
                        parts.append(f"{copyfi_cnt} CopyFi peer(s)")
                    if web_cnt:
                        parts.append(f"{web_cnt} Web Drop")
                    self.engine.notify_toast(
                        "info",
                        "Network scan complete — " + ", ".join(parts)
                        + (f" (+{found} new CopyFi)" if found else ""),
                    )
                threading.Thread(target=_run, daemon=True).start()
                return self._send_json(200, {"ok": True})

            if path == "/api/peer/connect":
                ref_id = str(body.get("ref_id") or "").strip()
                if ref_id:
                    rec = self.engine.device_refs.resolve(ref_id)
                    if not rec or not rec.get("ip"):
                        return self._send_json(404, {"error": "Device reference expired — scan again"})
                    host = str(rec["ip"])
                    port = int(rec.get("port") or 38526) if rec.get("kind") == "copyfi" else None
                else:
                    host = str(body.get("host") or "").strip()
                    port = int(body["port"]) if body.get("port") else None
                peer = self.engine.discovery.probe_host(host, port=port, timeout=1.5, manual=True)
                if not peer:
                    return self._send_json(404, {"error": "No CopyFi device responded at that address"})
                pref = self.engine.device_refs.register(
                    f"peer:{peer['device_id']}",
                    {"kind": "peer", "device_id": peer["device_id"], "ip": peer["host"], "port": int(peer["share_port"]), "name": peer["device_name"]},
                )
                return self._send_json(200, {"ok": True, "peer": {"ref_id": pref, "device_id": peer["device_id"], "device_name": peer["device_name"], "os": peer.get("os", "Unknown")}})

            if path == "/api/scan/bluetooth":
                def _run_bt():
                    devs = self.engine.bluetooth.scan(inquiry=bool(body.get("inquiry", True)))
                    self.engine.notify_toast("info", f"Bluetooth scan complete — {len(devs)} device(s) found")
                threading.Thread(target=_run_bt, daemon=True).start()
                return self._send_json(200, {"ok": True})

            if path == "/api/bluetooth/wizard/send":
                return self._send_json(200, {"ok": self.engine.bt_send_wizard()})
            if path == "/api/bluetooth/wizard/receive":
                return self._send_json(200, {"ok": self.engine.bt_receive_wizard()})
            if path == "/api/bluetooth/settings":
                return self._send_json(200, {"ok": self.engine.bt_settings()})

            if path == "/api/transfer/send":
                paths = list(body.get("paths") or [])
                pin = str(body.get("pin") or "")
                msg = str(body.get("message") or "")
                peer_id = str(body.get("peer_id") or "")
                if peer_id:
                    res = self.engine.send_paths_to_peer(peer_id, paths, pin=pin, message=msg)
                else:
                    host, port, pname = self._resolve_endpoint(body)
                    res = self.engine.send_paths_to_host(host, port, pname, paths, pin=pin, message=msg)
                return self._send_json(200, {"ok": True, **res})

            if path == "/api/transfer/send/bluetooth":
                bt_addr = str(body.get("address") or "")
                bt_name = str(body.get("name") or "")
                ref_id = str(body.get("ref_id") or "").strip()
                if ref_id and not bt_addr:
                    rec = self.engine.device_refs.resolve(ref_id)
                    if not rec or not rec.get("address"):
                        return self._send_json(404, {"error": "Bluetooth device expired — scan again"})
                    bt_addr = str(rec["address"])
                    bt_name = bt_name or str(rec.get("name") or "Bluetooth Device")
                res = self.engine.send_paths_bluetooth(
                    bt_addr=bt_addr,
                    bt_name=bt_name,
                    paths=list(body.get("paths") or []),
                    channel=int(body.get("channel") or 4),
                    message=str(body.get("message") or ""),
                )
                return self._send_json(200, {"ok": True, **res})

            if path == "/api/transfer/decide":
                ok = self.engine.decide_offer(
                    str(body.get("transfer_id") or ""),
                    bool(body.get("accepted")),
                    dest_dir=str(body.get("dest_dir") or ""),
                    dest_map=body.get("dest_map") if isinstance(body.get("dest_map"), dict) else None,
                    trust_sender=bool(body.get("trust_sender", False)),
                )
                return self._send_json(200, {"ok": ok})

            if path == "/api/webclient/enable":
                return self._send_json(200, self.engine.enable_windows_webclient())

            if path == "/api/fs/free_space":
                paths = list(body.get("paths") or [])
                out = {str(p): self.engine.get_drive_free_space(str(p)) for p in paths}
                return self._send_json(200, {"ok": True, "spaces": out})

            if path == "/api/transfer/pause":
                ok = self.engine.pause_transfer(str(body.get("transfer_id") or ""))
                return self._send_json(200, {"ok": ok})

            if path == "/api/transfer/resume":
                res = self.engine.resume_transfer(str(body.get("transfer_id") or ""), pin=str(body.get("pin") or ""))
                return self._send_json(200, res)

            if path == "/api/app/exit":
                self.engine.request_app_exit()
                return self._send_json(200, {"ok": True})

            if path == "/api/transfer/pause_all":
                return self._send_json(200, {"ok": True, "paused": self.engine.pause_all_transfers()})

            if path == "/api/transfer/resume_all":
                res = self.engine.resume_all_transfers()
                return self._send_json(200, {"ok": True, **res})

            if path == "/api/transfer/cancel":
                ok = self.engine.cancel_transfer(str(body.get("transfer_id") or ""), delete_parts=bool(body.get("delete_parts", True)))
                return self._send_json(200, {"ok": ok})

            if path == "/api/handshake/start":
                peer_id = str(body.get("peer_id") or "")
                peer = self.engine.discovery.get_peer(peer_id) if peer_id else None
                if peer:
                    host, port = peer["host"], int(peer["share_port"])
                else:
                    host, port, _ = self._resolve_endpoint(body)
                roles = body.get("requested_roles") or ["receive", "browse", "send"]
                lid = self.engine.initiate_handshake(host, port, requested_roles=roles)
                return self._send_json(200, {"ok": True, "local_id": lid})

            if path == "/api/handshake/decide":
                res = self.engine.decide_handshake(
                    str(body.get("session_id") or ""),
                    bool(body.get("accepted")),
                    granted_roles=body.get("granted_roles"),
                )
                return self._send_json(200, res)

            if path == "/api/disks/refresh":
                from .disks import list_physical_disks
                return self._send_json(200, {"ok": True, "disks": list_physical_disks(force_refresh=True)})

            if path == "/api/clone/plan":
                raw_manual = body.get("manual_sizes") if isinstance(body.get("manual_sizes"), dict) else None
                plan = self.engine.plan_disk_clone(
                    source_disk_number=int(body.get("source_disk_number")),
                    dest_disk_number=int(body.get("dest_disk_number")),
                    selected_part_ids=list(body.get("selected_part_ids") or []),
                    mode=str(body.get("mode") or "proportional"),
                    manual_sizes={str(k): int(v) for k, v in raw_manual.items()} if raw_manual else None,
                )
                return self._send_json(200, {"ok": True, "plan": plan})

            if path == "/api/clone/unallocate":
                res = self.engine.unallocate_disk(
                    dest_disk_number=int(body.get("dest_disk_number")),
                    confirm_erase=bool(body.get("confirm_erase", False)),
                )
                return self._send_json(200, res)

            if path == "/api/clone/start":
                raw_manual = body.get("manual_sizes") if isinstance(body.get("manual_sizes"), dict) else None
                raw_opts = body.get("options") if isinstance(body.get("options"), dict) else None
                res = self.engine.execute_disk_clone(
                    source_disk_number=int(body.get("source_disk_number")),
                    dest_disk_number=int(body.get("dest_disk_number")),
                    selected_part_ids=list(body.get("selected_part_ids") or []),
                    mode=str(body.get("mode") or "proportional"),
                    manual_sizes={str(k): int(v) for k, v in raw_manual.items()} if raw_manual else None,
                    confirm_erase=bool(body.get("confirm_erase", False)),
                    options=raw_opts,
                )
                return self._send_json(200, res)

            if path == "/api/images/list":
                return self._send_json(200, {"ok": True, "images": self.engine.imager.list_images()})

            if path == "/api/images/inspect":
                from .imager import inspect_image_manifest
                man = inspect_image_manifest(str(body.get("path") or ""))
                return self._send_json(200, {"ok": True, "manifest": man})

            if path == "/api/images/scan":
                folder = str(body.get("folder") or "").strip()
                if not folder:
                    folder = self._pick_folder("Scan Folder for CopyFi Disk Images (.cfimg)")
                if not folder:
                    return self._send_json(200, {"ok": False, "cancelled": True})
                found = self.engine.imager.scan_folder_for_images(folder)
                self._emit_images_updated()
                return self._send_json(200, {"ok": True, "found": len(found), "images": self.engine.imager.list_images()})

            if path == "/api/images/create":
                res = self.engine.imager.start_create_image(
                    sources=list(body.get("sources") or []),
                    dest_dir=str(body.get("dest_dir") or ""),
                    options=body.get("options") if isinstance(body.get("options"), dict) else None,
                    definition_id=str(body.get("definition_id") or ""),
                    name=str(body.get("name") or ""),
                )
                return self._send_json(200, res)

            if path == "/api/images/verify":
                res = self.engine.imager.start_verify_image(
                    image_path=str(body.get("path") or ""),
                    password=str(body.get("password") or ""),
                    image_id=str(body.get("image_id") or ""),
                )
                return self._send_json(200, res)

            if path == "/api/images/restore":
                res = self.engine.imager.start_restore_image(
                    image_path=str(body.get("path") or ""),
                    dest_dir=str(body.get("dest_dir") or ""),
                    password=str(body.get("password") or ""),
                )
                return self._send_json(200, res)

            if path == "/api/images/delete":
                ok = self.engine.imager.delete_image(
                    str(body.get("image_id") or ""),
                    delete_files=bool(body.get("delete_files", False)),
                )
                self._emit_images_updated()
                return self._send_json(200, {"ok": ok, "images": self.engine.imager.list_images()})

            if path == "/api/definitions/list":
                return self._send_json(200, {"ok": True, "definitions": self.engine.imager.list_definitions()})

            if path == "/api/definitions/save":
                rec = self.engine.imager.save_definition(body)
                self._emit_images_updated()
                return self._send_json(200, {"ok": True, "definition": rec})

            if path == "/api/definitions/delete":
                ok = self.engine.imager.delete_definition(str(body.get("id") or ""))
                self._emit_images_updated()
                return self._send_json(200, {"ok": ok})

            if path == "/api/definitions/run":
                res = self.engine.imager.run_definition(
                    str(body.get("id") or ""),
                    password=str(body.get("password") or ""),
                )
                return self._send_json(200, res)

            if path == "/api/schedules/save":
                rec = self.engine.imager.save_schedule(body)
                self._emit_images_updated()
                return self._send_json(200, {"ok": True, "schedule": rec})

            if path == "/api/schedules/toggle":
                ok = self.engine.imager.toggle_schedule(str(body.get("id") or ""), bool(body.get("enabled", True)))
                self._emit_images_updated()
                return self._send_json(200, {"ok": ok})

            if path == "/api/schedules/delete":
                ok = self.engine.imager.delete_schedule(str(body.get("id") or ""))
                self._emit_images_updated()
                return self._send_json(200, {"ok": ok})

            if path == "/api/scripts/export":
                def_id = str(body.get("definition_id") or "")
                script = self.engine.imager.generate_ps_script(def_id)
                out_dir = str(body.get("dest_dir") or "").strip()
                saved_path = ""
                if out_dir:
                    p = Path(out_dir)
                    p.mkdir(parents=True, exist_ok=True)
                    fp = p / f"copyfi_backup_{sanitize_filename(def_id)}.ps1"
                    fp.write_text(script, encoding="utf-8-sig")
                    saved_path = str(fp)
                return self._send_json(200, {"ok": True, "script": script, "path": saved_path})

            if path == "/api/pick/image":
                return self._send_json(200, {"path": _win_pick_image("Select CopyFi Disk Image")})

            if path == "/api/email/test":
                from .email_alerts import normalize_email_settings, send_email_sync
                raw_cfg = body.get("email_settings") if isinstance(body.get("email_settings"), dict) else {}
                merged = normalize_email_settings(raw_cfg, self.engine.config.get("email_settings", {}))
                ok, msg = send_email_sync(
                    merged,
                    subject=f"CopyFi Test Email ({self.engine.config.get('device_name', 'PC')})",
                    body="SMTP email alerts are configured and working on CopyFi.",
                )
                return self._send_json(200 if ok else 400, {"ok": ok, "message": msg, "error": "" if ok else msg})

            if path == "/api/system/capabilities":
                from .system_tools import probe_system_capabilities
                return self._send_json(200, {"ok": True, **probe_system_capabilities()})

            if path == "/api/system/restart_admin":
                from .system_tools import restart_as_admin
                ok, msg = restart_as_admin()
                if ok and "Relaunching" in msg:
                    threading.Timer(0.4, self.engine.request_app_exit).start()
                return self._send_json(200 if ok else 400, {"ok": ok, "message": msg, "error": "" if ok else msg})

            if path == "/api/ffu/capture":
                from .system_tools import start_ffu_capture
                res = start_ffu_capture(
                    self.engine.data_dir,
                    int(body.get("source_disk_number")),
                    str(body.get("dest_dir") or ""),
                    str(body.get("name") or ""),
                    self.engine._on_clone_event,
                )
                return self._send_json(200, res)

            if path == "/api/ffu/apply":
                from .system_tools import start_ffu_apply
                res = start_ffu_apply(
                    self.engine.data_dir,
                    str(body.get("ffu_path") or ""),
                    int(body.get("dest_disk_number")),
                    bool(body.get("confirm_erase", False)),
                    self.engine._on_clone_event,
                )
                return self._send_json(200, res)

            if path == "/api/rescue/build":
                from .system_tools import start_rescue_media
                res = start_rescue_media(
                    self.engine.data_dir,
                    str(body.get("mode") or "usb"),
                    int(body.get("usb_disk_number") or -1),
                    str(body.get("dest_iso_dir") or ""),
                    self.engine._on_clone_event,
                )
                return self._send_json(200, res)

            if path == "/api/optical/burn":
                from .system_tools import burn_to_optical
                res = burn_to_optical(
                    str(body.get("source_path") or ""),
                    str(body.get("volume_label") or "COPYFI_BACKUP"),
                    self.engine._on_image_event,
                )
                return self._send_json(200, res)

            if path == "/api/sql/backup":
                from .system_tools import run_sql_backup
                ok, msg = run_sql_backup(
                    str(body.get("server") or "localhost"),
                    str(body.get("database") or ""),
                    str(body.get("dest_bak_path") or ""),
                )
                return self._send_json(200 if ok else 400, {"ok": ok, "message": msg, "error": "" if ok else msg})

            if path == "/api/session/select":
                self.engine.set_active_session(str(body.get("session_id") or ""))
                return self._send_json(200, {"ok": True})

            if path == "/api/logs/clear":
                self.engine.clear_logs()
                return self._send_json(200, {"ok": True})

            if path == "/api/sessions/unpair":
                ok = self.engine.unpair_session(str(body.get("session_id") or ""))
                return self._send_json(200, {"ok": ok})

            if path == "/api/webclient/disconnect":
                target_ip = str(body.get("ip") or "").strip()
                ref_id = str(body.get("ref_id") or "").strip()
                if ref_id and not target_ip:
                    rec = self.engine.device_refs.resolve(ref_id)
                    if not rec or not rec.get("ip"):
                        return self._send_json(404, {"error": "Phone session expired"})
                    target_ip = str(rec["ip"])
                res = self.engine.disconnect_web_client(target_ip)
                return self._send_json(200, {"ok": True, "cancelled_transfers": res.get("cancelled_transfers", 0)})

            if path == "/api/webclient/approval/decide":
                cid = str(body.get("client_id") or "").strip()
                ref_id = str(body.get("ref_id") or "").strip()
                if ref_id and not cid:
                    rec = self.engine.device_refs.resolve(ref_id)
                    if not rec or not rec.get("client_id"):
                        return self._send_json(404, {"error": "Approval request expired"})
                    cid = str(rec["client_id"])
                res = self.engine.decide_web_approval(
                    cid,
                    bool(body.get("approved", False)),
                    trust=bool(body.get("trust", True)),
                )
                return self._send_json(200, {"ok": True, "approved": res.get("approved", False)})

            if path == "/api/webclient/rename":
                cid = str(body.get("client_id") or "").strip()
                ref_id = str(body.get("ref_id") or "").strip()
                if ref_id and not cid:
                    rec = self.engine.device_refs.resolve(ref_id)
                    if not rec or not rec.get("client_id"):
                        return self._send_json(404, {"error": "Phone record not found"})
                    cid = str(rec["client_id"])
                res = self.engine.rename_web_client(cid, str(body.get("custom_name") or ""))
                return self._send_json(200, {"ok": True, "custom_name": res.get("custom_name", "")})

            if path == "/api/network/copy_target":
                sid = str(body.get("session_id") or "")
                ref_id = str(body.get("ref_id") or "")
                target_kind = str(body.get("target") or "")
                share_id = str(body.get("share_id") or "")
                if target_kind.strip().lower() in ("remote_dav", "remote_link") and not sid and ref_id:
                    rec = self.engine.device_refs.resolve(ref_id)
                    if not rec or not rec.get("ip"):
                        return self._send_json(404, {"error": "Remote device expired"})
                    slug = share_id.strip("/")
                    val = f"http://{rec['ip']}:{int(rec.get('port') or 38526)}/dav/" + (f"{slug}/" if slug else "")
                else:
                    val = self.engine.get_copy_target_value(target_kind, share_id=share_id, session_id=sid)
                return self._send_json(200, {"ok": True, "value": val})

            if path == "/api/security/reveal_pin":
                return self._send_json(200, {"ok": True, "pin_code": str(self.engine.config.get("pin_code") or "")})

            if path == "/api/open/data":
                ok = self.engine.open_path(str(self.engine.data_dir))
                return self._send_json(200, {"ok": ok})

            if path == "/api/system/net_diag":
                from .net_diag import diagnose_lan_access
                res = diagnose_lan_access(
                    int(self.engine.actual_share_port),
                    int(self.engine.config.get("discovery_port", 38525)),
                )
                return self._send_json(200, res)

            if path == "/api/schedules/task_scheduler":
                from .net_diag import register_windows_task, remove_windows_task
                sid = str(body.get("schedule_id") or "")
                enabled = bool(body.get("enabled", True))
                if enabled:
                    sch = next((s for s in self.engine.imager.list_schedules() if s.get("id") == sid), None)
                    if not sch:
                        return self._send_json(404, {"ok": False, "error": "Schedule not found"})
                    ok, msg = register_windows_task(sch)
                else:
                    ok, msg = remove_windows_task(sid)
                return self._send_json(200 if ok else 400, {"ok": ok, "message": msg, "error": "" if ok else msg})

            if path == "/api/webclient/send":
                target_ip = str(body.get("target_ip") or "*")
                target_cid = str(body.get("client_id") or "")
                target_name = str(body.get("target_name") or "")
                ref_id = str(body.get("ref_id") or "").strip()
                if ref_id and ref_id != "*":
                    rec = self.engine.device_refs.resolve(ref_id)
                    if not rec:
                        return self._send_json(404, {"error": "Phone session expired"})
                    target_ip = str(rec.get("ip") or "*")
                    target_cid = str(rec.get("client_id") or "")
                    target_name = target_name or str(rec.get("name") or "Phone")
                res = self.engine.send_paths_to_web_client(
                    paths=list(body.get("paths") or []),
                    target_ip=target_ip,
                    target_client_id=target_cid,
                    target_name=target_name,
                    message=str(body.get("message") or ""),
                )
                return self._send_json(200, res)

            if path == "/api/webclient/send_clipboard":
                target_ip = str(body.get("target_ip") or "*")
                target_cid = str(body.get("client_id") or "")
                target_name = str(body.get("target_name") or "")
                ref_id = str(body.get("ref_id") or "").strip()
                if ref_id and ref_id != "*":
                    rec = self.engine.device_refs.resolve(ref_id)
                    if not rec:
                        return self._send_json(404, {"error": "Phone session expired"})
                    target_ip = str(rec.get("ip") or "*")
                    target_cid = str(rec.get("client_id") or "")
                    target_name = target_name or str(rec.get("name") or "Phone")
                res = self.engine.send_clipboard_to_web_client(
                    text=str(body.get("text") or ""),
                    target_ip=target_ip,
                    target_client_id=target_cid,
                    target_name=target_name,
                )
                return self._send_json(200, res)

            if path == "/api/clipboard/send":
                peer_id = str(body.get("peer_id") or "")
                peer = self.engine.discovery.get_peer(peer_id) if peer_id else None
                if peer:
                    host, port = peer["host"], int(peer["share_port"])
                else:
                    host, port, _ = self._resolve_endpoint(body)
                res = self.engine.send_clipboard(host, port, str(body.get("text") or ""), pin=str(body.get("pin") or ""))
                return self._send_json(200, {"ok": True, **res})

            if path == "/api/shares/add":
                item = self.engine.add_share(
                    str(body.get("path") or ""),
                    name=str(body.get("name") or ""),
                    allow_upload=bool(body.get("allow_upload", False)),
                    access=str(body.get("access") or ""),
                )
                return self._send_json(200, {"ok": True, "share": item})

            if path == "/api/shares/all_drives":
                cnt = self.engine.share_all_drives(
                    allow_upload=bool(body.get("allow_upload", False)),
                    access=str(body.get("access") or "read"),
                )
                return self._send_json(200, {"ok": True, "count": cnt})

            if path == "/api/shares/update":
                item = self.engine.update_share(str(body.get("id") or ""), body)
                return self._send_json(200, {"ok": True, "share": item})

            if path == "/api/shares/remove":
                self.engine.remove_share(str(body.get("id") or ""))
                return self._send_json(200, {"ok": True})

            if path == "/api/remote/shares":
                host, port, _ = self._resolve_endpoint(body)
                res = self.engine.remote_shares(host, port, pin=str(body.get("pin") or ""))
                return self._send_json(200, {"ok": True, **res})

            if path == "/api/remote/browse":
                host, port, _ = self._resolve_endpoint(body)
                res = self.engine.remote_browse(host, port, str(body.get("share_id") or ""), subpath=str(body.get("path") or ""), pin=str(body.get("pin") or ""))
                return self._send_json(200, {"ok": True, **res})

            if path == "/api/remote/mkdir":
                host, port, _ = self._resolve_endpoint(body)
                res = self.engine.remote_mkdir(host, port, str(body.get("share_id") or ""), str(body.get("path") or ""), str(body.get("name") or ""), pin=str(body.get("pin") or ""))
                return self._send_json(200, {"ok": True, **res})

            if path == "/api/remote/rename":
                host, port, _ = self._resolve_endpoint(body)
                res = self.engine.remote_rename(host, port, str(body.get("share_id") or ""), str(body.get("path") or ""), str(body.get("new_name") or ""), pin=str(body.get("pin") or ""))
                return self._send_json(200, {"ok": True, **res})

            if path == "/api/remote/delete":
                host, port, _ = self._resolve_endpoint(body)
                res = self.engine.remote_delete(host, port, str(body.get("share_id") or ""), str(body.get("path") or ""), pin=str(body.get("pin") or ""))
                return self._send_json(200, {"ok": True, **res})

            if path == "/api/remote/upload":
                paths = list(body.get("paths") or [])
                if not paths:
                    paths = self._pick_files()
                if not paths:
                    return self._send_json(200, {"ok": True, "uploaded": []})
                host, port, _ = self._resolve_endpoint(body)
                res = self.engine.remote_upload_paths(host, port, str(body.get("share_id") or ""), str(body.get("path") or ""), paths, pin=str(body.get("pin") or ""))
                return self._send_json(200, res)

            if path == "/api/remote/copy":
                host, port, pname = self._resolve_endpoint(body)
                res = self.engine.copy_from_remote_share(
                    host=host, port=port, peer_name=pname,
                    share_id=str(body.get("share_id") or ""),
                    subpath=str(body.get("path") or ""),
                    share_name=str(body.get("share_name") or "Shared"),
                    dest_dir=str(body.get("dest_dir") or ""),
                    pin=str(body.get("pin") or ""),
                )
                return self._send_json(200, {"ok": True, **res})

            if path == "/api/settings/update":
                patch = dict(body)
                if "bind_interface_ref" in patch:
                    bref = str(patch.pop("bind_interface_ref") or "auto")
                    if bref == "auto":
                        patch["bind_interface"] = "auto"
                    else:
                        rec = self.engine.device_refs.resolve(bref)
                        if rec and rec.get("ip"):
                            patch["bind_interface"] = str(rec["ip"])
                if not str(patch.get("pin_code") or "").strip():
                    patch.pop("pin_code", None)
                self.engine.update_settings(patch)
                full = self.engine.get_full_state()
                return self._send_json(200, {"ok": True, "config": full["config"], "state": full})

            if path == "/api/history/clear":
                self.engine.clear_history()
                return self._send_json(200, {"ok": True})

            if path == "/api/open":
                ok = self.engine.open_path(str(body.get("path") or ""), select_file=bool(body.get("select", False)))
                return self._send_json(200, {"ok": ok})

            if path == "/api/open/webdav":
                host, port, _ = self._resolve_endpoint(body)
                res = self.engine.open_webdav_in_explorer(host, port, slug=str(body.get("slug") or ""))
                return self._send_json(200, res)

            if path == "/api/firewall/allow":
                res = self.engine.request_firewall_allow()
                return self._send_json(200, res)

            if path == "/api/webdrop/upload":
                # Not used by desktop UI
                return self._send_json(400, {"error": "Unsupported"})

            return self._send_json(404, {"error": "Unknown endpoint"})
        except ValueError as exc:
            return self._send_json(400, {"error": self.engine.redactor.sanitize_error(exc)})
        except Exception as exc:
            return self._send_json(500, {"error": self.engine.redactor.sanitize_error(exc)})

    def _serve_ui(self, filename: str, content_type: str) -> None:
        fpath = get_resource_dir() / "web" / filename
        if not fpath.exists():
            return self._send_json(404, {"error": f"Missing {filename}"})
        data = fpath.read_bytes()
        if filename == "index.html":
            ver = _get_desktop_ui_version()
            html = data.decode("utf-8", errors="replace")
            html = html.replace('href="/app.css"', f'href="/app.css?v={ver}"')
            html = html.replace(
                "</head>",
                f'  <meta name="copyfi-ui-ver" content="{ver}" />\n  <meta name="copyfi-csrf" content="{self.server.session_token}" />\n</head>',
            )
            html = html.replace(
                '<script src="/app.js"></script>',
                f'<script src="/app.js?v={ver}"></script>',
            )
            data = html.encode("utf-8")
        self._send_file(data, content_type, cache="no-store, no-cache, must-revalidate, max-age=0")

    def _handle_sse(self) -> None:
        q = self.engine.events.subscribe()
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Connection", "keep-alive")
            self.server.headers_policy.apply(self, is_document=False, no_store=True)
            self.end_headers()
            hello = json.dumps({"ui_version": _get_desktop_ui_version()}, separators=(",", ":"))
            self.wfile.write(f"event: hello\ndata: {hello}\n\n".encode("utf-8"))
            self.wfile.flush()

            while True:
                try:
                    item = q.get(timeout=15.0)
                    ev = item["event"]
                    data = json.dumps(item["data"], separators=(",", ":"))
                    msg = f"event: {ev}\ndata: {data}\n\n".encode("utf-8")
                    self.wfile.write(msg)
                    self.wfile.flush()
                except queue.Empty:
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
        except OSError:
            pass
        finally:
            self.engine.events.unsubscribe(q)
