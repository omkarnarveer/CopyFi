"""Loopback-only desktop control HTTP server + SSE real-time event stream for CopyFi UI."""

from __future__ import annotations

import http.server
import json
import queue
import secrets
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Callable, List, Optional

from .utils import get_resource_dir, sanitize_filename


def _tk_pick_files() -> List[str]:
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        paths = filedialog.askopenfilenames(title="CopyFi — Select Files")
        root.destroy()
        return list(paths)
    except Exception:
        return []


def _tk_pick_folder(title: str = "CopyFi — Select Folder") -> str:
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        path = filedialog.askdirectory(title=title)
        root.destroy()
        return path or ""
    except Exception:
        return ""


class LocalControlServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address, handler_class, engine, dialog_provider=None) -> None:
        self.engine = engine
        self.dialog_provider = dialog_provider
        self.session_token = secrets.token_urlsafe(24)
        super().__init__(server_address, handler_class)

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
        origin = self.headers.get("Origin")
        if not origin:
            return True
        port = self.server.server_address[1]
        return origin in (f"http://127.0.0.1:{port}", f"http://localhost:{port}")

    def _send_json(self, code: int, obj: dict) -> None:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)
        except OSError:
            pass

    def _send_file(self, data: bytes, ctype: str, cache: str = "no-cache") -> None:
        try:
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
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
            include_pin = query.get("pin", ["0"])[0] == "1"
            try:
                svg = self.engine.get_qr_svg(include_pin=include_pin)
                return self._send_file(svg.encode("utf-8"), "image/svg+xml; charset=utf-8", cache="no-store")
            except Exception as exc:
                return self._send_json(500, {"error": str(exc)})

        if path == "/api/events":
            return self._handle_sse()

        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        if not self._is_loopback_origin_ok():
            return self._send_json(403, {"error": "Forbidden origin"})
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
                    found = self.engine.discovery.scan_subnet()
                    self.engine.notify_toast(
                        "info",
                        f"Network scan complete — {len(self.engine.discovery.list_peers())} peer(s) visible"
                        + (f" (+{found} new)" if found else ""),
                    )
                threading.Thread(target=_run, daemon=True).start()
                return self._send_json(200, {"ok": True})

            if path == "/api/peer/connect":
                host = str(body.get("host") or "").strip()
                port = int(body["port"]) if body.get("port") else None
                peer = self.engine.discovery.probe_host(host, port=port, timeout=1.5, manual=True)
                if not peer:
                    return self._send_json(404, {"error": f"No CopyFi device found at {host}"})
                return self._send_json(200, {"ok": True, "peer": peer})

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
                peer_id = str(body.get("peer_id") or "")
                paths = list(body.get("paths") or [])
                pin = str(body.get("pin") or "")
                msg = str(body.get("message") or "")
                if peer_id:
                    res = self.engine.send_paths_to_peer(peer_id, paths, pin=pin, message=msg)
                else:
                    res = self.engine.send_paths_to_host(
                        str(body.get("host") or ""),
                        int(body.get("port") or 38526),
                        str(body.get("peer_name") or body.get("host") or "Peer"),
                        paths,
                        pin=pin,
                        message=msg,
                    )
                return self._send_json(200, {"ok": True, **res})

            if path == "/api/transfer/send/bluetooth":
                res = self.engine.send_paths_bluetooth(
                    bt_addr=str(body.get("address") or ""),
                    bt_name=str(body.get("name") or ""),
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
                host = peer["host"] if peer else str(body.get("host") or "")
                port = int(peer["share_port"]) if peer else int(body.get("port") or 38526)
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

            if path == "/api/session/select":
                self.engine.set_active_session(str(body.get("session_id") or ""))
                return self._send_json(200, {"ok": True})

            if path == "/api/logs/clear":
                self.engine.clear_logs()
                return self._send_json(200, {"ok": True})

            if path == "/api/sessions/unpair":
                ok = self.engine.unpair_session(str(body.get("session_id") or ""))
                return self._send_json(200, {"ok": ok})

            if path == "/api/shares/all_drives":
                cnt = self.engine.share_all_drives(allow_upload=bool(body.get("allow_upload", False)))
                return self._send_json(200, {"ok": True, "count": cnt})

            if path == "/api/clipboard/send":
                peer = self.engine.discovery.get_peer(str(body.get("peer_id") or ""))
                host = peer["host"] if peer else str(body.get("host") or "")
                port = int(peer["share_port"]) if peer else int(body.get("port") or 38526)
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
                res = self.engine.remote_shares(
                    str(body.get("host") or ""),
                    int(body.get("port") or 38526),
                    pin=str(body.get("pin") or ""),
                )
                return self._send_json(200, {"ok": True, **res})

            if path == "/api/remote/browse":
                res = self.engine.remote_browse(
                    str(body.get("host") or ""),
                    int(body.get("port") or 38526),
                    str(body.get("share_id") or ""),
                    subpath=str(body.get("path") or ""),
                    pin=str(body.get("pin") or ""),
                )
                return self._send_json(200, {"ok": True, **res})

            if path == "/api/remote/mkdir":
                res = self.engine.remote_mkdir(
                    str(body.get("host") or ""), int(body.get("port") or 38526),
                    str(body.get("share_id") or ""), str(body.get("path") or ""),
                    str(body.get("name") or ""), pin=str(body.get("pin") or ""),
                )
                return self._send_json(200, {"ok": True, **res})

            if path == "/api/remote/rename":
                res = self.engine.remote_rename(
                    str(body.get("host") or ""), int(body.get("port") or 38526),
                    str(body.get("share_id") or ""), str(body.get("path") or ""),
                    str(body.get("new_name") or ""), pin=str(body.get("pin") or ""),
                )
                return self._send_json(200, {"ok": True, **res})

            if path == "/api/remote/delete":
                res = self.engine.remote_delete(
                    str(body.get("host") or ""), int(body.get("port") or 38526),
                    str(body.get("share_id") or ""), str(body.get("path") or ""),
                    pin=str(body.get("pin") or ""),
                )
                return self._send_json(200, {"ok": True, **res})

            if path == "/api/remote/upload":
                paths = list(body.get("paths") or [])
                if not paths:
                    paths = self._pick_files()
                if not paths:
                    return self._send_json(200, {"ok": True, "uploaded": []})
                res = self.engine.remote_upload_paths(
                    str(body.get("host") or ""), int(body.get("port") or 38526),
                    str(body.get("share_id") or ""), str(body.get("path") or ""),
                    paths, pin=str(body.get("pin") or ""),
                )
                return self._send_json(200, res)

            if path == "/api/remote/copy":
                res = self.engine.copy_from_remote_share(
                    host=str(body.get("host") or ""),
                    port=int(body.get("port") or 38526),
                    peer_name=str(body.get("peer_name") or body.get("host") or "Remote"),
                    share_id=str(body.get("share_id") or ""),
                    subpath=str(body.get("path") or ""),
                    share_name=str(body.get("share_name") or "Shared"),
                    dest_dir=str(body.get("dest_dir") or ""),
                    pin=str(body.get("pin") or ""),
                )
                return self._send_json(200, {"ok": True, **res})

            if path == "/api/settings/update":
                cfg = self.engine.update_settings(body)
                return self._send_json(200, {"ok": True, "config": cfg, "state": self.engine.get_full_state()})

            if path == "/api/history/clear":
                self.engine.clear_history()
                return self._send_json(200, {"ok": True})

            if path == "/api/open":
                ok = self.engine.open_path(str(body.get("path") or ""), select_file=bool(body.get("select", False)))
                return self._send_json(200, {"ok": ok})

            if path == "/api/open/webdav":
                res = self.engine.open_webdav_in_explorer(
                    str(body.get("host") or ""),
                    int(body.get("port") or 38526),
                    slug=str(body.get("slug") or ""),
                )
                return self._send_json(200, res)

            if path == "/api/firewall/allow":
                res = self.engine.request_firewall_allow()
                return self._send_json(200, res)

            if path == "/api/webdrop/upload":
                # Not used by desktop UI
                return self._send_json(400, {"error": "Unsupported"})

            return self._send_json(404, {"error": "Unknown endpoint"})
        except ValueError as exc:
            return self._send_json(400, {"error": str(exc)})
        except Exception as exc:
            return self._send_json(500, {"error": str(exc)})

    def _serve_ui(self, filename: str, content_type: str) -> None:
        fpath = get_resource_dir() / "web" / filename
        if not fpath.exists():
            return self._send_json(404, {"error": f"Missing {filename}"})
        self._send_file(fpath.read_bytes(), content_type)

    def _handle_sse(self) -> None:
        q = self.engine.events.subscribe()
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            self.wfile.write(b": connected\n\n")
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
