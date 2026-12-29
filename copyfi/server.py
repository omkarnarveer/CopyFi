"""Public Wi-Fi/LAN HTTP Transfer Server, Secure Handshake, Resumable Uploads, WebDAV & Web Drop."""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.cookies
import http.server
import json
import os
import re
import time
import urllib.parse
import zipfile
from pathlib import Path
from typing import Dict, List, Optional

from .security import SessionStore, decrypt_block, gcm_available, verify_request
from .utils import (
    CHUNK_SIZE,
    file_matches_existing,
    get_resource_dir,
    guess_mime,
    is_within_root,
    resolve_destination_path,
    sanitize_filename,
    sanitize_relpath,
)
from .webdav import handle_webdav

MAX_WALK_FILES = 500000
MAX_ZIP_FILES = 100000


class _NonSeekableChunkedWriter:
    """Adapter that lets zipfile.ZipFile stream directly over HTTP/1.1 chunked encoding."""

    def __init__(self, wfile) -> None:
        self._wfile = wfile
        self._pos = 0

    def writable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return False

    def tell(self) -> int:
        return self._pos

    def write(self, data: bytes) -> int:
        if not data:
            return 0
        n = len(data)
        self._wfile.write(f"{n:X}\r\n".encode("ascii"))
        self._wfile.write(data)
        self._wfile.write(b"\r\n")
        self._pos += n
        return n

    def flush(self) -> None:
        try:
            self._wfile.flush()
        except OSError:
            pass

    def finish(self) -> None:
        self._wfile.write(b"0\r\n\r\n")
        self.flush()


class LanThreadingHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address, handler_class, engine_bridge) -> None:
        self.bridge = engine_bridge
        super().__init__(server_address, handler_class)

    def handle_error(self, request, client_address) -> None:
        pass


class LanShareHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: LanThreadingHTTPServer

    def log_message(self, format: str, *args) -> None:
        return

    @property
    def bridge(self):
        return self.server.bridge

    def _send_json(self, code: int, obj: dict, extra_headers: Optional[Dict[str, str]] = None) -> None:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header(
                "Access-Control-Allow-Headers",
                "Content-Type, X-CopyFi-PIN, X-CopyFi-Session, X-CopyFi-TS, X-CopyFi-Sig, X-CopyFi-Enc, X-CopyFi-Nonce, X-CopyFi-Tag, X-CopyFi-PlainLen",
            )
            self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, HEAD, DELETE, OPTIONS, PROPFIND, MKCOL, MOVE, COPY, LOCK, UNLOCK")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)
        except OSError:
            pass

    def _send_bytes(self, code: int, data: bytes, content_type: str, cache: str = "no-cache") -> None:
        try:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", cache)
            self.end_headers()
            self.wfile.write(data)
        except OSError:
            pass

    def _read_json(self, max_bytes: int = 16 * 1024 * 1024) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            raise ValueError("Invalid Content-Length")
        if length < 0 or length > max_bytes:
            raise ValueError("Payload too large")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        return json.loads(raw.decode("utf-8")) if raw else {}

    def _get_valid_session(self, method: str, path_only: str) -> Optional[dict]:
        sid = self.headers.get("X-CopyFi-Session", "").strip()
        ts = self.headers.get("X-CopyFi-TS", "").strip()
        sig = self.headers.get("X-CopyFi-Sig", "").strip()
        if not sid or not sig:
            return None
        sess = self.bridge.sessions.get(sid)
        if not sess:
            return None
        _, mac_key = SessionStore.get_keys(sess)
        if verify_request(mac_key, sid, ts, method, path_only, sig):
            return sess
        return None

    def _check_pin(self, query: dict, allow_basic: bool = False) -> bool:
        cfg = self.bridge.get_security_config()
        if not cfg.get("require_pin"):
            return True
        expected = str(cfg.get("pin_code") or "")
        provided = self.headers.get("X-CopyFi-PIN", "")
        if not provided and "pin" in query:
            provided = query["pin"][0]
        if not provided and allow_basic:
            auth = self.headers.get("Authorization", "")
            if auth.lower().startswith("basic "):
                try:
                    decoded = base64.b64decode(auth[6:].strip()).decode("utf-8")
                    if ":" in decoded:
                        _, provided = decoded.split(":", 1)
                except Exception:
                    pass
        if not provided:
            cookie_hdr = self.headers.get("Cookie", "")
            if cookie_hdr:
                c = http.cookies.SimpleCookie()
                try:
                    c.load(cookie_hdr)
                    if "copyfi_pin" in c:
                        provided = c["copyfi_pin"].value
                except http.cookies.CookieError:
                    pass
        if not provided:
            return False
        return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))

    def _authorize(self, method: str, path_only: str, query: dict, required_role: Optional[str] = None) -> Tuple[bool, Optional[dict], Optional[dict]]:
        """
        Check either valid paired HMAC session (preferred) OR PIN (for Web Drop / unpaired fallback).
        Returns (ok, session_or_None, error_response_or_None).
        """
        sess = self._get_valid_session(method, path_only)
        if sess is not None:
            roles = sess.get("roles", [])
            if required_role and required_role not in roles:
                return False, sess, {"code": 403, "body": {"error": f"Session does not have '{required_role}' permission granted by receiver"}}
            return True, sess, None

        # Unpaired CopyFi client check when require_handshake is enforced
        cfg = self.bridge.get_security_config()
        via_web = query.get("web", ["0"])[0] == "1"
        if cfg.get("require_handshake") and self.headers.get("X-CopyFi-Session"):
            return False, None, {"code": 401, "body": {"error": "Invalid or expired handshake session — please pair again", "handshake_required": True}}

        if not self._check_pin(query):
            return False, None, {"code": 401, "body": {"error": "PIN required", "pin_required": True}}

        return True, None, None

    # ------------------------------------------------------------------
    # WebDAV method dispatch (Windows Explorer, macOS Finder, Linux Files)
    # ------------------------------------------------------------------

    def _try_dav(self, method: str) -> bool:
        parsed = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        return handle_webdav(self, method, parsed.path, query)

    def do_PROPFIND(self) -> None:
        if not self._try_dav("PROPFIND"):
            self._send_json(405, {"error": "Method not allowed"})

    def do_MKCOL(self) -> None:
        if not self._try_dav("MKCOL"):
            self._send_json(405, {"error": "Method not allowed"})

    def do_PUT(self) -> None:
        if not self._try_dav("PUT"):
            self._send_json(405, {"error": "Method not allowed"})

    def do_DELETE(self) -> None:
        if not self._try_dav("DELETE"):
            self._send_json(405, {"error": "Method not allowed"})

    def do_MOVE(self) -> None:
        if not self._try_dav("MOVE"):
            self._send_json(405, {"error": "Method not allowed"})

    def do_COPY(self) -> None:
        if not self._try_dav("COPY"):
            self._send_json(405, {"error": "Method not allowed"})

    def do_LOCK(self) -> None:
        if not self._try_dav("LOCK"):
            self._send_json(405, {"error": "Method not allowed"})

    def do_UNLOCK(self) -> None:
        if not self._try_dav("UNLOCK"):
            self._send_json(405, {"error": "Method not allowed"})

    def do_HEAD(self) -> None:
        if self._try_dav("HEAD"):
            return
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_OPTIONS(self) -> None:
        if self._try_dav("OPTIONS"):
            return
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header(
            "Access-Control-Allow-Headers",
            "Content-Type, X-CopyFi-PIN, X-CopyFi-Session, X-CopyFi-TS, X-CopyFi-Sig, X-CopyFi-Enc, X-CopyFi-Nonce, X-CopyFi-Tag, X-CopyFi-PlainLen",
        )
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, HEAD, DELETE, OPTIONS, PROPFIND, MKCOL, MOVE, COPY, LOCK, UNLOCK")
        self.send_header("Content-Length", "0")
        self.end_headers()

    # ------------------------------------------------------------------
    # GET
    # ------------------------------------------------------------------

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if handle_webdav(self, "GET", path, query):
            return

        if path in ("/", "/index.html"):
            return self._serve_web_file("webdrop.html", "text/html; charset=utf-8")
        if path == "/webdrop.css":
            return self._serve_web_file("webdrop.css", "text/css; charset=utf-8")
        if path == "/webdrop.js":
            return self._serve_web_file("webdrop.js", "application/javascript; charset=utf-8")
        if path == "/favicon.png":
            return self._serve_asset("copyfi.png", "image/png")

        if path == "/api/info":
            info = self.bridge.get_public_info()
            info["pin_ok"] = self._check_pin(query)
            info["enc_supported"] = gcm_available()
            return self._send_json(200, info)

        m = re.match(r"^/api/handshake/status/([^/]+)$", path)
        if m:
            hid = urllib.parse.unquote(m.group(1))
            res = self.bridge.get_handshake_status(hid)
            return self._send_json(200 if res.get("found") else 404, res)

        m = re.match(r"^/api/transfer/status/([^/]+)$", path)
        if m:
            ok, sess, err = self._authorize("GET", path, query, required_role="receive")
            if not ok:
                return self._send_json(err["code"], err["body"])
            tid = urllib.parse.unquote(m.group(1))
            relpath = query.get("relpath", [""])[0]
            expected_size = int(query.get("size", ["0"])[0] or 0)
            expected_sha = query.get("sha256", [""])[0].strip().lower()
            res = self.bridge.get_incoming_file_offset(tid, relpath, expected_size, expected_sha=expected_sha)
            return self._send_json(200 if res.get("ok") else 404, res)

        if path == "/api/shares":
            ok, sess, err = self._authorize("GET", path, query, required_role="browse")
            if not ok:
                return self._send_json(err["code"], err["body"])
            shares = self.bridge.get_public_shares()
            return self._send_json(200, {"shares": shares})

        m = re.match(r"^/api/shares/([^/]+)/(list|walk|file|zip)$", path)
        if m:
            ok, sess, err = self._authorize("GET", path, query, required_role="browse")
            if not ok:
                return self._send_json(err["code"], err["body"])
            share_id = urllib.parse.unquote(m.group(1))
            action = m.group(2)
            subpath = query.get("path", [""])[0]
            share = self.bridge.get_share_by_id(share_id)
            if not share or not share.get("enabled"):
                return self._send_json(404, {"error": "Share not found"})
            root = Path(share["path"])
            if not root.exists():
                return self._send_json(404, {"error": "Shared path is no longer available"})

            if action == "list":
                return self._handle_share_list(share, root, subpath)
            if action == "walk":
                return self._handle_share_walk(share, root, subpath)
            if action == "file":
                return self._handle_share_file(share, root, subpath)
            if action == "zip":
                return self._handle_share_zip(share, root, subpath)

        self._send_json(404, {"error": "Not found"})

    # ------------------------------------------------------------------
    # POST
    # ------------------------------------------------------------------

    def do_POST(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path == "/api/pin/verify":
            try:
                body = self._read_json(64 * 1024)
            except Exception:
                return self._send_json(400, {"error": "Invalid JSON"})
            cfg = self.bridge.get_security_config()
            if not cfg.get("require_pin"):
                return self._send_json(200, {"ok": True})
            provided = str(body.get("pin") or "")
            expected = str(cfg.get("pin_code") or "")
            if hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8")):
                return self._send_json(
                    200,
                    {"ok": True},
                    extra_headers={"Set-Cookie": f"copyfi_pin={urllib.parse.quote(provided)}; Path=/; SameSite=Lax"},
                )
            return self._send_json(403, {"ok": False, "error": "Incorrect PIN"})

        # Secure DH-2048 Handshake initiation (unauthenticated endpoint by design)
        if path == "/api/handshake/init":
            try:
                body = self._read_json(256 * 1024)
            except Exception as exc:
                return self._send_json(400, {"error": str(exc)})
            try:
                res = self.bridge.handle_handshake_init(body, self.client_address[0])
                return self._send_json(200, res)
            except ValueError as exc:
                return self._send_json(400, {"error": str(exc)})

        ok, sess, err = self._authorize(
            "POST",
            path,
            query,
            required_role="receive" if path.startswith("/api/transfer/") or path == "/api/clipboard/receive" else None,
        )
        if not ok:
            self.close_connection = True
            return self._send_json(err["code"], err["body"])

        if path == "/api/clipboard/receive":
            try:
                body = self._read_json(2 * 1024 * 1024)
            except Exception as exc:
                return self._send_json(400, {"error": str(exc)})
            text = str(body.get("text") or "")
            if not text.strip():
                return self._send_json(400, {"error": "Empty text"})
            self.bridge.receive_clipboard({
                "text": text[:500000],
                "sender_name": str(body.get("sender_name") or self.client_address[0])[:64],
                "sender_host": self.client_address[0],
                "transport": "web" if body.get("via_web") else "lan",
                "timestamp": time.time(),
            })
            return self._send_json(200, {"ok": True})

        if path == "/api/transfer/offer":
            try:
                body = self._read_json(64 * 1024 * 1024)
            except Exception as exc:
                return self._send_json(400, {"error": str(exc)})
            files = body.get("files") or []
            if not isinstance(files, list) or not files:
                return self._send_json(400, {"error": "No files specified"})
            offer_payload = {
                "sender_id": str(body.get("sender_id") or (sess.get("peer_id") if sess else f"web-{self.client_address[0]}"))[:80],
                "sender_name": str(body.get("sender_name") or (sess.get("peer_name") if sess else self.client_address[0]))[:64],
                "sender_host": self.client_address[0],
                "avatar_color": str(body.get("avatar_color") or "#00BFA6"),
                "message": str(body.get("message") or "")[:500],
                "transport": "web" if body.get("via_web") else "lan",
                "session_id": sess["session_id"] if sess else "",
                "encrypted": bool(body.get("encrypted", False) and sess and sess.get("encrypted")),
                "files": files,
                "file_count": len(files),
                "total_bytes": sum(max(0, int(f.get("size") or 0)) for f in files if isinstance(f, dict)),
                "resume_transfer_id": str(body.get("resume_transfer_id") or ""),
            }
            resp = self.bridge.handle_incoming_offer(offer_payload, paired_session=sess)
            return self._send_json(200, resp)

        m = re.match(r"^/api/transfer/upload/([^/]+)$", path)
        if m:
            tid = urllib.parse.unquote(m.group(1))
            return self._handle_transfer_upload(tid, query, sess)

        m = re.match(r"^/api/transfer/complete/([^/]+)$", path)
        if m:
            tid = urllib.parse.unquote(m.group(1))
            res = self.bridge.complete_incoming_transfer(tid)
            return self._send_json(200 if res.get("ok") else 404, res)

        m = re.match(r"^/api/transfer/pause/([^/]+)$", path)
        if m:
            tid = urllib.parse.unquote(m.group(1))
            ok_p = self.bridge.pause_transfer(tid, remote_initiated=True)
            return self._send_json(200, {"ok": ok_p})

        m = re.match(r"^/api/transfer/cancel/([^/]+)$", path)
        if m:
            tid = urllib.parse.unquote(m.group(1))
            delete_parts = query.get("delete", ["1"])[0] == "1"
            ok_c = self.bridge.cancel_transfer(tid, delete_parts=delete_parts)
            return self._send_json(200, {"ok": ok_c})

        m = re.match(r"^/api/shares/([^/]+)/(upload|mkdir|rename|delete)$", path)
        if m:
            ok_s, _sess, err_s = self._authorize("POST", path, query, required_role="browse")
            if not ok_s:
                return self._send_json(err_s["code"], err_s["body"])
            share_id = urllib.parse.unquote(m.group(1))
            act = m.group(2)
            if act == "upload":
                return self._handle_share_upload(share_id, query)
            if act == "mkdir":
                return self._handle_share_mkdir(share_id)
            if act == "rename":
                return self._handle_share_rename(share_id)
            if act == "delete":
                return self._handle_share_delete(share_id)

        self._send_json(404, {"error": "Not found"})

    # ------------------------------------------------------------------
    # Static helpers
    # ------------------------------------------------------------------

    def _serve_web_file(self, filename: str, content_type: str) -> None:
        fpath = get_resource_dir() / "web" / filename
        if not fpath.exists():
            return self._send_json(404, {"error": f"Missing UI file: {filename}"})
        self._send_bytes(200, fpath.read_bytes(), content_type)

    def _serve_asset(self, filename: str, content_type: str) -> None:
        res_dir = get_resource_dir()
        for cand in (res_dir / "assets" / filename, res_dir.parent / "assets" / filename):
            if cand.exists():
                return self._send_bytes(200, cand.read_bytes(), content_type, cache="public, max-age=3600")
        self._send_json(404, {"error": "Asset not found"})

    def _resolve_share_target(self, share: dict, root: Path, subpath: str) -> Optional[Path]:
        if share.get("kind") == "file" or root.is_file():
            return root if root.is_file() else None
        clean = (subpath or "").replace("\\", "/").lstrip("/")
        if not clean:
            return root
        parts = [p for p in clean.split("/") if p and p != "."]
        if any(p == ".." for p in parts):
            return None
        cand = root.joinpath(*parts)
        if not is_within_root(root, cand):
            return None
        return cand

    def _handle_share_list(self, share: dict, root: Path, subpath: str) -> None:
        target = self._resolve_share_target(share, root, subpath)
        if target is None or not target.exists():
            return self._send_json(404, {"error": "Path not found"})
        if target.is_file():
            st = target.stat()
            return self._send_json(200, {
                "share_id": share["id"],
                "share_name": share["name"],
                "path": "",
                "allow_upload": False,
                "is_single_file": True,
                "entries": [{
                    "name": target.name,
                    "path": target.name,
                    "is_dir": False,
                    "size": st.st_size,
                    "mtime": st.st_mtime,
                }],
            })

        entries = []
        try:
            with os.scandir(str(target)) as it:
                for entry in it:
                    try:
                        is_dir = entry.is_dir(follow_symlinks=False)
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    rel = f"{subpath.strip('/')}/{entry.name}".strip("/") if subpath else entry.name
                    entries.append({
                        "name": entry.name,
                        "path": rel,
                        "is_dir": is_dir,
                        "size": 0 if is_dir else st.st_size,
                        "mtime": st.st_mtime,
                    })
        except PermissionError:
            return self._send_json(403, {"error": "Access denied to this folder"})
        except OSError as exc:
            return self._send_json(500, {"error": str(exc)})

        entries.sort(key=lambda e: (not e["is_dir"], e["name"].lower()))
        access = str(share.get("access") or ("read_write" if share.get("allow_upload") else "read"))
        self._send_json(200, {
            "share_id": share["id"],
            "share_name": share["name"],
            "path": subpath.strip("/").replace("\\", "/"),
            "access": access,
            "allow_upload": access in ("read_write", "full"),
            "allow_delete": access == "full",
            "is_single_file": False,
            "entries": entries[:20000],
            "truncated": len(entries) > 20000,
        })

    def _handle_share_walk(self, share: dict, root: Path, subpath: str) -> None:
        target = self._resolve_share_target(share, root, subpath)
        if target is None or not target.exists():
            return self._send_json(404, {"error": "Path not found"})
        if target.is_file():
            st = target.stat()
            return self._send_json(200, {
                "is_dir": False,
                "truncated": False,
                "files": [{
                    "name": target.name,
                    "rel_path": target.name,
                    "share_path": "" if root.is_file() else subpath.strip("/"),
                    "size": st.st_size,
                }],
            })

        files = []
        truncated = False
        base_str = str(target)
        root_str = str(root)
        for dirpath, dirnames, filenames in os.walk(base_str, onerror=lambda _e: None):
            for fname in filenames:
                if len(files) >= MAX_WALK_FILES:
                    truncated = True
                    break
                full = os.path.join(dirpath, fname)
                if not is_within_root(root, Path(full)):
                    continue
                try:
                    sz = os.path.getsize(full)
                except OSError:
                    continue
                rel_from_target = os.path.relpath(full, base_str).replace("\\", "/")
                rel_from_root = os.path.relpath(full, root_str).replace("\\", "/")
                files.append({
                    "name": fname,
                    "rel_path": rel_from_target,
                    "share_path": rel_from_root,
                    "size": sz,
                })
            if truncated:
                break

        self._send_json(200, {
            "is_dir": True,
            "truncated": truncated,
            "files": files,
            "total_bytes": sum(f["size"] for f in files),
        })

    def _serve_file_path(self, target: Path, head_only: bool = False) -> None:
        try:
            file_size = target.stat().st_size
        except OSError as exc:
            return self._send_json(403, {"error": str(exc)})

        start = 0
        end = file_size - 1
        status = 200
        range_hdr = self.headers.get("Range")
        if range_hdr and file_size > 0:
            m = re.match(r"bytes=(\d*)-(\d*)", range_hdr.strip())
            if m:
                s_str, e_str = m.group(1), m.group(2)
                if s_str:
                    start = int(s_str)
                    end = int(e_str) if e_str else file_size - 1
                elif e_str:
                    length_req = int(e_str)
                    start = max(0, file_size - length_req)
                if start >= file_size or start > end:
                    self.send_response(416)
                    self.send_header("Content-Range", f"bytes */{file_size}")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                end = min(end, file_size - 1)
                status = 206

        length = max(0, end - start + 1) if file_size > 0 else 0
        ascii_name = target.name.encode("ascii", errors="replace").decode("ascii").replace('"', "_")
        utf8_name = urllib.parse.quote(target.name)
        ctype = guess_mime(target.name)

        try:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(length))
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Disposition", f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{utf8_name}")
            if status == 206:
                self.send_header("Content-Range", f"bytes {start}-{end}/{file_size}")
            self.end_headers()
            if head_only or length == 0:
                return
            with target.open("rb") as f:
                if start > 0:
                    f.seek(start)
                rem = length
                while rem > 0:
                    chunk = f.read(min(CHUNK_SIZE, rem))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    rem -= len(chunk)
        except OSError:
            pass

    def _handle_share_file(self, share: dict, root: Path, subpath: str) -> None:
        target = self._resolve_share_target(share, root, subpath)
        if target is None or not target.exists() or not target.is_file():
            return self._send_json(404, {"error": "File not found"})
        self._serve_file_path(target, head_only=False)

    def _handle_share_zip(self, share: dict, root: Path, subpath: str) -> None:
        target = self._resolve_share_target(share, root, subpath)
        if target is None or not target.exists():
            return self._send_json(404, {"error": "Path not found"})

        zip_base = sanitize_filename(target.name or share["name"], "CopyFi_Share")
        zip_name = f"{zip_base}.zip"
        utf8_name = urllib.parse.quote(zip_name)
        try:
            self.send_response(200)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Content-Disposition", f"attachment; filename=\"{zip_name}\"; filename*=UTF-8''{utf8_name}")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            writer = _NonSeekableChunkedWriter(self.wfile)
            with zipfile.ZipFile(writer, mode="w", compression=zipfile.ZIP_STORED, allowZip64=True) as zf:
                if target.is_file():
                    zf.write(str(target), arcname=target.name)
                else:
                    count = 0
                    base_str = str(target)
                    for dirpath, dirnames, filenames in os.walk(base_str, onerror=lambda _e: None):
                        for fname in filenames:
                            if count >= MAX_ZIP_FILES:
                                break
                            full = os.path.join(dirpath, fname)
                            if not is_within_root(root, Path(full)):
                                continue
                            rel = os.path.relpath(full, base_str).replace("\\", "/")
                            try:
                                zf.write(full, arcname=f"{zip_base}/{rel}")
                                count += 1
                            except OSError:
                                continue
                        if count >= MAX_ZIP_FILES:
                            break
            writer.finish()
        except OSError:
            pass

    # ------------------------------------------------------------------
    # Resumable, AES-256-GCM-capable Block Upload
    # ------------------------------------------------------------------

    def _handle_transfer_upload(self, transfer_id: str, query: dict, sess: Optional[dict]) -> None:
        session = self.bridge.get_or_restore_incoming_session(transfer_id)
        if session is None:
            return self._send_json(404, {"error": "Transfer session not found or expired"})

        cancel_ev = session["cancel_ev"]
        pause_ev = session["pause_ev"]
        if cancel_ev.is_set():
            return self._send_json(409, {"error": "Transfer cancelled"})
        if pause_ev.is_set():
            return self._send_json(423, {"error": "Transfer paused"})

        relpath = sanitize_relpath(query.get("relpath", ["file"])[0])
        expected_sha = query.get("sha256", [""])[0].strip().lower()
        total_file_size = int(query.get("size", ["0"])[0] or 0)
        offset = max(0, int(query.get("offset", ["0"])[0] or 0))
        finalize = query.get("final", ["1"])[0] == "1"

        try:
            content_len = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            return self._send_json(400, {"error": "Invalid Content-Length"})
        if content_len < 0:
            return self._send_json(400, {"error": "Invalid Content-Length"})

        dest_dir = self.bridge.resolve_incoming_dest(transfer_id, relpath) or Path(session["dest_dir"])
        conflict_policy = session["conflict_policy"]
        try:
            target, action = resolve_destination_path(dest_dir, relpath, conflict_policy)
        except ValueError as exc:
            return self._send_json(400, {"error": str(exc)})

        # Merge (no duplicates): skip uploading if an identical file is already present on disk
        if action == "write" and target is not None and conflict_policy in ("merge", "resume") and offset == 0 and finalize and file_matches_existing(target, total_file_size, expected_sha):
            rem = content_len
            while rem > 0:
                chunk = self.rfile.read(min(CHUNK_SIZE, rem))
                if not chunk:
                    break
                rem -= len(chunk)
            self.bridge.record_incoming_file_done(transfer_id, relpath, str(target), total_file_size)
            return self._send_json(200, {"ok": True, "completed": True, "deduplicated": True, "offset": total_file_size})

        if action == "skip" or target is None:
            rem = content_len
            while rem > 0:
                chunk = self.rfile.read(min(CHUNK_SIZE, rem))
                if not chunk:
                    break
                rem -= len(chunk)
            self.bridge.record_incoming_file_done(transfer_id, relpath, None, total_file_size)
            return self._send_json(200, {"ok": True, "skipped": True})

        part = target.with_name(target.name + ".copyfi.part")
        enc_mode = self.headers.get("X-CopyFi-Enc", "").lower()

        if enc_mode == "aes256-gcm":
            # Read full encrypted block (max ~4 MiB) and decrypt+verify tag
            if not sess:
                return self._send_json(401, {"error": "Encrypted block requires authenticated handshake session"})
            nonce_hex = self.headers.get("X-CopyFi-Nonce", "")
            tag_hex = self.headers.get("X-CopyFi-Tag", "")
            if content_len > 16 * 1024 * 1024:
                return self._send_json(400, {"error": "Encrypted block too large"})
            ct = b""
            rem = content_len
            buf = bytearray()
            while rem > 0:
                if cancel_ev.is_set() or pause_ev.is_set():
                    break
                chunk = self.rfile.read(min(CHUNK_SIZE, rem))
                if not chunk:
                    return self._send_json(400, {"error": "Truncated encrypted block"})
                buf.extend(chunk)
                rem -= len(chunk)
            if cancel_ev.is_set():
                return self._send_json(409, {"error": "Cancelled"})
            if pause_ev.is_set():
                return self._send_json(423, {"error": "Paused"})
            ct = bytes(buf)
            enc_key, _ = SessionStore.get_keys(sess)
            aad = f"{transfer_id}|{relpath}|{offset}".encode("utf-8")
            try:
                plain = decrypt_block(enc_key, nonce_hex, tag_hex, ct, aad=aad)
            except ValueError as exc:
                return self._send_json(422, {"error": str(exc)})

            target.parent.mkdir(parents=True, exist_ok=True)
            mode = "r+b" if part.exists() else "wb"
            with part.open(mode) as out:
                out.seek(offset)
                out.write(plain)
                out.flush()
                os.fsync(out.fileno())
            new_size = part.stat().st_size
            self.bridge.record_incoming_progress(transfer_id, relpath, len(plain), file_bytes=new_size)
        else:
            # Plain streaming write (supports resume offset for Web Drop or unencrypted LAN)
            target.parent.mkdir(parents=True, exist_ok=True)
            mode = "r+b" if (offset > 0 and part.exists()) else "wb"
            hasher = hashlib.sha256() if (expected_sha and offset == 0 and finalize) else None
            rem = content_len
            written = 0
            try:
                with part.open(mode) as out:
                    if offset > 0:
                        out.seek(offset)
                    while rem > 0:
                        if cancel_ev.is_set():
                            # Explicit cancel leaves cleanup to cancel_transfer(delete_parts=...)
                            return self._send_json(409, {"error": "Cancelled"})
                        if pause_ev.is_set():
                            out.flush()
                            os.fsync(out.fileno())
                            self.bridge.record_incoming_progress(transfer_id, relpath, 0, file_bytes=offset + written, force_flush=True)
                            return self._send_json(423, {"error": "Paused", "offset": offset + written})
                        chunk = self.rfile.read(min(CHUNK_SIZE, rem))
                        if not chunk:
                            out.flush()
                            os.fsync(out.fileno())
                            self.bridge.record_incoming_progress(transfer_id, relpath, 0, file_bytes=offset + written, force_flush=True)
                            return self._send_json(400, {"error": "Stream interrupted", "offset": offset + written})
                        out.write(chunk)
                        if hasher:
                            hasher.update(chunk)
                        rem -= len(chunk)
                        written += len(chunk)
                        self.bridge.record_incoming_progress(transfer_id, relpath, len(chunk), file_bytes=offset + written)
                    out.flush()
                    os.fsync(out.fileno())
                if hasher and hasher.hexdigest().lower() != expected_sha:
                    part.unlink(missing_ok=True)
                    return self._send_json(422, {"error": f"Checksum mismatch for {relpath}"})
                new_size = part.stat().st_size
            except Exception as exc:
                # Preserve .copyfi.part on I/O or network failure so it can be resumed!
                return self._send_json(500, {"error": str(exc)})

        if finalize and (total_file_size == 0 or new_size >= total_file_size):
            # If resume with expected_sha across multiple blocks, compute final SHA-256 now
            if expected_sha and (enc_mode == "aes256-gcm" or offset > 0):
                h = hashlib.sha256()
                with part.open("rb") as rf:
                    while True:
                        blk = rf.read(CHUNK_SIZE)
                        if not blk:
                            break
                        h.update(blk)
                if h.hexdigest().lower() != expected_sha:
                    part.unlink(missing_ok=True)
                    return self._send_json(422, {"error": f"Final SHA-256 mismatch for {relpath}"})
            os.replace(part, target)
            self.bridge.record_incoming_file_done(transfer_id, relpath, str(target), new_size)
            return self._send_json(200, {"ok": True, "completed": True, "offset": new_size, "saved_as": target.name})

        return self._send_json(200, {"ok": True, "completed": False, "offset": new_size})

    def _share_access(self, share: dict) -> str:
        acc = str(share.get("access") or "")
        if acc in ("read", "read_write", "full"):
            return acc
        return "read_write" if share.get("allow_upload") else "read"

    def _handle_share_upload(self, share_id: str, query: dict) -> None:
        share = self.bridge.get_share_by_id(share_id)
        if not share or not share.get("enabled"):
            return self._send_json(404, {"error": "Share not found"})
        if self._share_access(share) not in ("read_write", "full"):
            return self._send_json(403, {"error": "Share is Read-Only (write access disabled)"})
        root = Path(share["path"])
        if not root.exists() or not root.is_dir():
            return self._send_json(400, {"error": "Target share is not a writable folder"})

        subpath = query.get("path", [""])[0]
        filename = sanitize_filename(query.get("name", ["upload.bin"])[0], "upload.bin")
        dest_folder = self._resolve_share_target(share, root, subpath)
        if dest_folder is None or not dest_folder.is_dir():
            return self._send_json(400, {"error": "Invalid target folder"})

        try:
            content_len = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            return self._send_json(400, {"error": "Invalid Content-Length"})

        target, _ = resolve_destination_path(dest_folder, filename, "rename")
        assert target is not None
        part = target.with_name(target.name + ".copyfi.part")
        rem = content_len
        try:
            with part.open("wb") as out:
                while rem > 0:
                    chunk = self.rfile.read(min(CHUNK_SIZE, rem))
                    if not chunk:
                        raise ConnectionError("Stream interrupted")
                    out.write(chunk)
                    rem -= len(chunk)
                out.flush()
                os.fsync(out.fileno())
            os.replace(part, target)
            self.bridge.notify_toast("success", f"File uploaded to {share['name']}: {target.name}")
            return self._send_json(200, {"ok": True, "saved_as": target.name})
        except Exception as exc:
            return self._send_json(500, {"error": str(exc)})

    def _handle_share_mkdir(self, share_id: str) -> None:
        share = self.bridge.get_share_by_id(share_id)
        if not share or not share.get("enabled"):
            return self._send_json(404, {"error": "Share not found"})
        if self._share_access(share) not in ("read_write", "full"):
            return self._send_json(403, {"error": "Write access is required to create folders"})
        try:
            body = self._read_json(64 * 1024)
        except Exception as exc:
            return self._send_json(400, {"error": str(exc)})
        root = Path(share["path"])
        parent = self._resolve_share_target(share, root, str(body.get("path") or ""))
        name = sanitize_filename(str(body.get("name") or ""), "")
        if parent is None or not parent.is_dir() or not name:
            return self._send_json(400, {"error": "Invalid folder path or name"})
        target = parent / name
        if not is_within_root(root, target):
            return self._send_json(403, {"error": "Forbidden path"})
        try:
            target.mkdir(parents=False, exist_ok=True)
            return self._send_json(200, {"ok": True, "name": target.name})
        except OSError as exc:
            return self._send_json(500, {"error": str(exc)})

    def _handle_share_rename(self, share_id: str) -> None:
        share = self.bridge.get_share_by_id(share_id)
        if not share or not share.get("enabled"):
            return self._send_json(404, {"error": "Share not found"})
        if self._share_access(share) not in ("read_write", "full"):
            return self._send_json(403, {"error": "Write access is required to rename items"})
        try:
            body = self._read_json(64 * 1024)
        except Exception as exc:
            return self._send_json(400, {"error": str(exc)})
        root = Path(share["path"])
        src = self._resolve_share_target(share, root, str(body.get("path") or ""))
        new_name = sanitize_filename(str(body.get("new_name") or ""), "")
        if src is None or not src.exists() or src == root or not new_name:
            return self._send_json(400, {"error": "Invalid item or name"})
        dst = src.parent / new_name
        if not is_within_root(root, dst):
            return self._send_json(403, {"error": "Forbidden path"})
        try:
            os.replace(src, dst)
            return self._send_json(200, {"ok": True, "new_name": dst.name})
        except OSError as exc:
            return self._send_json(500, {"error": str(exc)})

    def _handle_share_delete(self, share_id: str) -> None:
        share = self.bridge.get_share_by_id(share_id)
        if not share or not share.get("enabled"):
            return self._send_json(404, {"error": "Share not found"})
        if self._share_access(share) != "full":
            return self._send_json(403, {"error": "Full Access permission is required to delete items"})
        try:
            body = self._read_json(64 * 1024)
        except Exception as exc:
            return self._send_json(400, {"error": str(exc)})
        root = Path(share["path"])
        target = self._resolve_share_target(share, root, str(body.get("path") or ""))
        if target is None or not target.exists() or target == root:
            return self._send_json(400, {"error": "Invalid target path"})
        try:
            import shutil
            if target.is_dir():
                shutil.rmtree(target)
            else:
                target.unlink()
            return self._send_json(200, {"ok": True})
        except OSError as exc:
            return self._send_json(500, {"error": str(exc)})
