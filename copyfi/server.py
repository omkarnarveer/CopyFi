"""Public Wi-Fi/LAN HTTP Transfer Server, Secure Handshake, Resumable Uploads, WebDAV & Web Drop."""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.cookies
import http.server
import json
import os
import queue
import re
import socket
import time
import urllib.parse
import zipfile
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from .security import SessionStore, decrypt_block, gcm_available, verify_request
from .security_policy import RateLimiter, SecurityHeadersPolicy, SensitiveDataRedactor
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
from .zip_stream import ZipStoredStream

MAX_WALK_FILES = 500000
MAX_ZIP_FILES = 100000
UPLOAD_READ_SIZE = 512 * 1024  # 512 KiB sub-reads for responsive progress/pause/timeout
FSYNC_INTERVAL_BYTES = 16 * 1024 * 1024  # fsync every 16 MiB during large streams + always on finish/pause/error


_UI_VERSION_CACHE: Tuple[float, str] = (0.0, "")


def _get_webdrop_ui_version() -> str:
    """Compute a short content hash for Web Drop assets so browsers auto-reload on any update."""
    global _UI_VERSION_CACHE
    now = time.time()
    if _UI_VERSION_CACHE[1] and (now - _UI_VERSION_CACHE[0]) < 2.0:
        return _UI_VERSION_CACHE[1]
    web_dir = get_resource_dir() / "web"
    h = hashlib.sha256()
    for fname in ("webdrop.html", "webdrop.css", "webdrop.js", "manifest.webmanifest"):
        fp = web_dir / fname
        try:
            h.update(fname.encode("utf-8"))
            h.update(fp.read_bytes())
        except OSError:
            pass
    ver = h.hexdigest()[:12]
    _UI_VERSION_CACHE = (now, ver)
    return ver


def _content_disposition(filename: str, inline: bool = False) -> str:
    safe_orig = (filename or "file").replace("\r", " ").replace("\n", " ")
    ascii_name = safe_orig.encode("ascii", errors="replace").decode("ascii").replace('"', "_")
    utf8_name = urllib.parse.quote(safe_orig)
    disp = "inline" if inline else "attachment"
    return f'{disp}; filename="{ascii_name}"; filename*=UTF-8\'\'{utf8_name}'


def _atomic_replace_retry(src: Path, dst: Path, retries: int = 10) -> None:
    """Replace dst with src, retrying brief Windows AV/indexer PermissionErrors."""
    delay = 0.04
    last_exc: Optional[BaseException] = None
    for attempt in range(retries):
        try:
            os.replace(src, dst)
            return
        except PermissionError as exc:
            last_exc = exc
            if attempt == retries - 1:
                raise
            time.sleep(delay)
            delay = min(0.25, delay * 1.4)
    if last_exc:
        raise last_exc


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
    request_queue_size = 64

    def __init__(self, server_address, handler_class, engine_bridge) -> None:
        self.bridge = engine_bridge
        self.pin_limiter = RateLimiter(max_attempts=5, window_seconds=60.0, lockout_seconds=60.0)
        self.redactor = SensitiveDataRedactor()
        super().__init__(server_address, handler_class)

    def handle_error(self, request, client_address) -> None:
        import sys
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, TimeoutError, socket.timeout)):
            return
        if exc is not None:
            try:
                self.bridge.add_log("warn", f"HTTP handler error from {client_address[0]}: {type(exc).__name__}: {exc}")
            except Exception:
                pass


class LanShareHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: LanThreadingHTTPServer

    def setup(self) -> None:
        super().setup()
        try:
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass

    def log_message(self, format: str, *args) -> None:
        return

    def _get_client_id(self, query: Optional[dict] = None) -> str:
        cid = self.headers.get("X-CopyFi-Client-Id", "").strip()
        if not cid and query and "cid" in query:
            cid = str(query["cid"][0] or "").strip()
        return cid[:64]

    def _note_web_client(self, name: str = "", active_transfer: Optional[bool] = None, force: bool = False, reconnect: bool = False, query: Optional[dict] = None) -> None:
        ua = self.headers.get("User-Agent", "")
        raw_hdr_name = self.headers.get("X-CopyFi-Client", "").strip()
        cid = self._get_client_id(query)
        try:
            hdr_name = urllib.parse.unquote(raw_hdr_name) if raw_hdr_name else ""
        except Exception:
            hdr_name = raw_hdr_name
        if not force and not hdr_name and not cid and ua.startswith("CopyFi/"):
            return
        if not force and not hdr_name and not cid and ("Mozilla/" not in ua and "AppleWebKit/" not in ua):
            return
        try:
            self.bridge.record_web_client(
                self.client_address[0],
                name=(name or hdr_name)[:64],
                user_agent=ua,
                active_transfer=active_transfer,
                reconnect=reconnect,
                client_id=cid,
            )
        except Exception:
            pass

    @property
    def bridge(self):
        return self.server.bridge

    def _security_headers(self) -> SecurityHeadersPolicy:
        return SecurityHeadersPolicy(is_https=(getattr(self.bridge, "lan_scheme", "http") == "https"))

    def _send_json(self, code: int, obj: dict, extra_headers: Optional[Dict[str, str]] = None) -> None:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self._security_headers().apply(self, is_document=False, no_store=True)
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)
        except OSError:
            pass

    def _send_bytes(self, code: int, data: bytes, content_type: str, cache: str = "no-store, no-cache, must-revalidate, max-age=0") -> None:
        try:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            is_doc = "text/html" in content_type
            self._security_headers().apply(self, is_document=is_doc, no_store=("no-store" in cache))
            if "no-store" not in cache:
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

        if cfg.get("require_web_approval") and path_only not in ("/api/info", "/api/web/events", "/api/web/approval/request", "/api/pin/verify"):
            cid = self._get_client_id(query)
            if not self.bridge.is_web_client_approved(cid, self.client_address[0]):
                st = self.bridge.request_web_approval(
                    cid,
                    self.client_address[0],
                    name=urllib.parse.unquote(self.headers.get("X-CopyFi-Client", "").strip()),
                    user_agent=self.headers.get("User-Agent", ""),
                )
                return False, None, {
                    "code": 403,
                    "body": {
                        "error": "Approval required on PC",
                        "approval_required": True,
                        "status": st.get("status", "pending"),
                    },
                }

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
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)
        m = re.match(r"^/api/web/inbox/([^/]+)/(file|zip)$", path)
        if m:
            ok, _sess, err = self._authorize("GET", path, query)
            if not ok:
                return self._send_json(err["code"], err["body"])
            item = self.bridge.get_web_inbox_item(urllib.parse.unquote(m.group(1)), self.client_address[0], self._get_client_id(query))
            if not item or item.get("kind") != "files":
                return self._send_json(404, {"error": "Not found"})
            if m.group(2) == "file":
                return self._handle_web_inbox_file(item, query, head_only=True)
            return self._handle_web_inbox_zip(item, query, head_only=True)
        m = re.match(r"^/api/shares/([^/]+)/(file|zip)$", path)
        if m:
            ok, _sess, err = self._authorize("GET", path, query, required_role="browse")
            if not ok:
                return self._send_json(err["code"], err["body"])
            share = self.bridge.get_share_by_id(urllib.parse.unquote(m.group(1)))
            if not share or not share.get("enabled"):
                return self._send_json(404, {"error": "Not found"})
            root = Path(share["path"])
            subpath = query.get("path", [""])[0]
            if m.group(2) == "file":
                return self._handle_share_file(share, root, subpath, head_only=True)
            return self._handle_share_zip(share, root, subpath, head_only=True)
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_OPTIONS(self) -> None:
        if self._try_dav("OPTIONS"):
            return
        self.send_response(204)
        self._security_headers().apply(self, is_document=False, no_store=True)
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
            pair_tok = query.get("pair", [""])[0]
            if pair_tok and not self.bridge.validate_qr_token(pair_tok):
                msg = (
                    "<!DOCTYPE html><html><head><meta name='viewport' content='width=device-width,initial-scale=1'>"
                    "<title>CopyFi - QR Expired</title></head>"
                    "<body style='font-family:Segoe UI,sans-serif;text-align:center;padding:48px 20px;background:#f4f6f9;'>"
                    "<h2 style='color:#0f172a;'>QR Code Expired</h2>"
                    "<p style='color:#475569;'>This dynamic QR code has refreshed. Please scan the latest QR code shown in the bottom-right corner of CopyFi on your PC.</p>"
                    "</body></html>"
                ).encode("utf-8")
                try:
                    self.send_response(403)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(msg)))
                    self._security_headers().apply(self, is_document=True, no_store=True)
                    self.end_headers()
                    self.wfile.write(msg)
                except OSError:
                    pass
                return
            self._note_web_client(force=True, reconnect=True)
            return self._serve_web_file("webdrop.html", "text/html; charset=utf-8")
        if path == "/webdrop.css":
            return self._serve_web_file("webdrop.css", "text/css; charset=utf-8")
        if path == "/webdrop.js":
            return self._serve_web_file("webdrop.js", "application/javascript; charset=utf-8")
        if path == "/manifest.webmanifest":
            return self._serve_web_file("manifest.webmanifest", "application/manifest+json; charset=utf-8")
        if path == "/favicon.png":
            return self._serve_asset("copyfi.png", "image/png")

        if path == "/api/web/info":
            self._note_web_client(query=query)
            info = self.bridge.get_web_host_info(
                pin_ok=self._check_pin(query),
                client_id=self._get_client_id(query),
                client_ip=self.client_address[0],
                ui_version=_get_webdrop_ui_version(),
            )
            return self._send_json(200, info)

        if path == "/api/info":
            ua = self.headers.get("User-Agent", "")
            if ua.startswith("CopyFi/"):
                # CopyFi desktop-to-desktop LAN discovery protocol
                info = self.bridge.get_public_info()
                info["enc_supported"] = gcm_available()
                return self._send_json(200, info)
            # Browser clients always receive the sanitized DTO (zero IP, port, UUID, MAC, or BT address)
            self._note_web_client(query=query)
            info = self.bridge.get_web_host_info(
                pin_ok=self._check_pin(query),
                client_id=self._get_client_id(query),
                client_ip=self.client_address[0],
                ui_version=_get_webdrop_ui_version(),
            )
            return self._send_json(200, info)

        if path == "/api/web/events":
            ok, _sess, err = self._authorize("GET", path, query)
            if not ok:
                return self._send_json(err["code"], err["body"])
            return self._handle_web_sse(query)

        if path == "/api/web/inbox":
            ok, _sess, err = self._authorize("GET", path, query)
            if not ok:
                return self._send_json(err["code"], err["body"])
            cid = self._get_client_id(query)
            self._note_web_client(query=query)
            items = self.bridge.list_web_inbox_for_client(self.client_address[0], cid)
            return self._send_json(200, {"ok": True, "items": items})

        m = re.match(r"^/api/web/inbox/([^/]+)/(file|zip)$", path)
        if m:
            ok, _sess, err = self._authorize("GET", path, query)
            if not ok:
                return self._send_json(err["code"], err["body"])
            item_id = urllib.parse.unquote(m.group(1))
            action = m.group(2)
            cid = self._get_client_id(query)
            item = self.bridge.get_web_inbox_item(item_id, self.client_address[0], cid)
            if not item or item.get("kind") != "files":
                return self._send_json(404, {"error": "Transfer item not found or expired"})
            if action == "file":
                return self._handle_web_inbox_file(item, query)
            return self._handle_web_inbox_zip(item, query)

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
            try:
                expected_size = max(0, int(query.get("size", ["0"])[0] or 0))
            except ValueError:
                expected_size = 0
            expected_sha = query.get("sha256", [""])[0].strip().lower()
            mark_done = query.get("mark_done", ["0"])[0] == "1"
            res = self.bridge.get_incoming_file_offset(
                tid, relpath, expected_size, expected_sha=expected_sha, mark_done=mark_done
            )
            return self._send_json(200 if res.get("ok") else 404, res)

        if path == "/api/shares":
            ok, sess, err = self._authorize("GET", path, query, required_role="browse")
            if not ok:
                return self._send_json(err["code"], err["body"])
            self._note_web_client()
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
                inline = query.get("inline", ["0"])[0] == "1"
                return self._handle_share_file(share, root, subpath, inline=inline)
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
            limiter_key = self.client_address[0]
            allowed, retry_after = self.server.pin_limiter.check(limiter_key)
            if not allowed:
                return self._send_json(
                    429,
                    {"ok": False, "error": f"Too many attempts. Wait {retry_after}s and try again."},
                    extra_headers={"Retry-After": str(retry_after)},
                )
            provided = str(body.get("pin") or "")
            expected = str(cfg.get("pin_code") or "")
            if hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8")):
                self.server.pin_limiter.record_success(limiter_key)
                self._note_web_client(name=str(body.get("sender_name") or "")[:64], force=True, query=query)
                sec_flag = "; Secure" if getattr(self.bridge, "lan_scheme", "http") == "https" else ""
                return self._send_json(
                    200,
                    {"ok": True},
                    extra_headers={"Set-Cookie": f"copyfi_pin={urllib.parse.quote(provided)}; Path=/; HttpOnly; SameSite=Strict{sec_flag}"},
                )
            locked, info_num = self.server.pin_limiter.record_failure(limiter_key)
            if locked:
                return self._send_json(
                    429,
                    {"ok": False, "error": f"Too many incorrect attempts. Try again in {info_num}s."},
                    extra_headers={"Retry-After": str(info_num)},
                )
            return self._send_json(403, {"ok": False, "error": "Incorrect PIN"})

        # Secure DH-2048 Handshake initiation (unauthenticated endpoint by design)
        if path == "/api/handshake/init":
            try:
                body = self._read_json(256 * 1024)
            except Exception as exc:
                return self._send_json(400, {"error": self.server.redactor.sanitize_error(exc, "Invalid request")})
            try:
                res = self.bridge.handle_handshake_init(body, self.client_address[0])
                return self._send_json(200, res)
            except ValueError as exc:
                return self._send_json(400, {"error": self.server.redactor.sanitize_error(exc, "Invalid handshake request")})

        if path == "/api/web/approval/request":
            if not self._check_pin(query):
                return self._send_json(401, {"error": "PIN required", "pin_required": True})
            try:
                body = self._read_json(64 * 1024)
            except Exception:
                body = {}
            cid = self._get_client_id(query) or str(body.get("client_id") or "").strip()[:64]
            name = str(body.get("sender_name") or "").strip()[:64]
            self._note_web_client(name=name, force=True, query=query)
            res = self.bridge.request_web_approval(cid, self.client_address[0], name=name, user_agent=self.headers.get("User-Agent", ""))
            return self._send_json(200, res)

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
                return self._send_json(400, {"error": self.server.redactor.sanitize_error(exc, "Invalid request")})
            text = str(body.get("text") or "")
            if not text.strip():
                return self._send_json(400, {"error": "Empty text"})
            if body.get("via_web"):
                self._note_web_client(name=str(body.get("sender_name") or "")[:64], force=True)
            fallback_sender = "Web Browser" if body.get("via_web") else "Peer"
            self.bridge.receive_clipboard({
                "text": text[:500000],
                "sender_name": str(body.get("sender_name") or fallback_sender)[:64],
                "sender_host": self.client_address[0],
                "transport": "web" if body.get("via_web") else "lan",
                "timestamp": time.time(),
            })
            return self._send_json(200, {"ok": True})

        if path == "/api/transfer/offer":
            try:
                body = self._read_json(64 * 1024 * 1024)
            except Exception as exc:
                return self._send_json(400, {"error": self.server.redactor.sanitize_error(exc, "Invalid request")})
            files = body.get("files") or []
            if not isinstance(files, list) or not files:
                return self._send_json(400, {"error": "No files specified"})
            fallback_name = "Web Browser" if body.get("via_web") else (sess.get("peer_name") if sess else "Peer")
            offer_payload = {
                "sender_id": str(body.get("sender_id") or (sess.get("peer_id") if sess else f"web-{self.client_address[0]}"))[:80],
                "sender_name": str(body.get("sender_name") or fallback_name)[:64],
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
            if body.get("via_web"):
                self._note_web_client(name=offer_payload["sender_name"], active_transfer=True, force=True)
            resp = self.bridge.handle_incoming_offer(offer_payload, paired_session=sess)
            if body.get("via_web") and not resp.get("accepted"):
                self._note_web_client(name=offer_payload["sender_name"], active_transfer=False, force=True)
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

        m = re.match(r"^/api/transfer/resume/([^/]+)$", path)
        if m:
            tid = urllib.parse.unquote(m.group(1))
            res = self.bridge.resume_incoming_transfer(tid)
            return self._send_json(200 if res.get("ok") else 404, res)

        m = re.match(r"^/api/web/inbox/([^/]+)/decide$", path)
        if m:
            ok_w, _sess_w, err_w = self._authorize("POST", path, query)
            if not ok_w:
                return self._send_json(err_w["code"], err_w["body"])
            try:
                body = self._read_json(64 * 1024)
            except Exception as exc:
                return self._send_json(400, {"error": self.server.redactor.sanitize_error(exc, "Invalid request")})
            item_id = urllib.parse.unquote(m.group(1))
            cid = self._get_client_id(query)
            res = self.bridge.decide_web_inbox_item(
                item_id,
                str(body.get("action") or ""),
                client_ip=self.client_address[0],
                client_id=cid,
            )
            return self._send_json(200 if res.get("ok") else 404, res)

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
        data = fpath.read_bytes()
        if filename == "webdrop.html":
            ver = _get_webdrop_ui_version()
            html = data.decode("utf-8", errors="replace")
            html = html.replace('href="/webdrop.css"', f'href="/webdrop.css?v={ver}"')
            html = html.replace('href="/manifest.webmanifest"', f'href="/manifest.webmanifest?v={ver}"')
            html = html.replace(
                "</head>",
                f'  <meta name="copyfi-ui-ver" content="{ver}" />\n</head>',
            )
            html = html.replace(
                '<script src="/webdrop.js"></script>',
                f'<script src="/webdrop.js?v={ver}"></script>',
            )
            data = html.encode("utf-8")
        self._send_bytes(200, data, content_type, cache="no-store, no-cache, must-revalidate, max-age=0")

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
            return self._send_json(500, {"error": self.server.redactor.sanitize_error(exc, "Could not read folder")})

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

    def _serve_file_path(
        self,
        target: Path,
        head_only: bool = False,
        inline: bool = False,
        progress_cb: Optional[Callable[[int, bool], None]] = None,
    ) -> None:
        try:
            file_size = target.stat().st_size
        except OSError as exc:
            return self._send_json(403, {"error": self.server.redactor.sanitize_error(exc, "File unavailable")})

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
        ctype = guess_mime(target.name)
        is_full_download = (status == 200) or (start == 0 and end == file_size - 1)
        etag = ""
        if inline:
            try:
                st_m = target.stat()
                etag = f'"{st_m.st_size}-{int(st_m.st_mtime)}"'
                if self.headers.get("If-None-Match") == etag:
                    self.send_response(304)
                    self.send_header("ETag", etag)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
            except OSError:
                pass

        try:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(length))
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Disposition", _content_disposition(target.name, inline=inline))
            if etag:
                self.send_header("ETag", etag)
                self.send_header("Cache-Control", "private, max-age=3600")
            if status == 206:
                self.send_header("Content-Range", f"bytes {start}-{end}/{file_size}")
            self.end_headers()
            if head_only:
                return
            if length == 0:
                if progress_cb and not inline:
                    progress_cb(0, True)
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
                    if progress_cb and not inline:
                        progress_cb(len(chunk), False)
            if progress_cb and not inline and rem == 0 and is_full_download:
                progress_cb(0, True)
        except OSError:
            pass

    def _serve_zip_stream(
        self,
        items: List[Tuple[Path, str]],
        zip_name: str,
        head_only: bool = False,
        on_progress: Optional[Callable[[int, Optional[str], bool], None]] = None,
    ) -> None:
        zs = ZipStoredStream(items)
        total = zs.total_size
        start = 0
        end = total - 1
        status = 200
        range_hdr = self.headers.get("Range")
        if range_hdr and total > 0:
            m = re.match(r"bytes=(\d*)-(\d*)", range_hdr.strip())
            if m:
                s_str, e_str = m.group(1), m.group(2)
                if s_str:
                    start = int(s_str)
                    end = int(e_str) if e_str else total - 1
                elif e_str:
                    length_req = int(e_str)
                    start = max(0, total - length_req)
                if start >= total or start > end:
                    self.send_response(416)
                    self.send_header("Content-Range", f"bytes */{total}")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                end = min(end, total - 1)
                status = 206
        length = max(0, end - start + 1) if total > 0 else 0
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Length", str(length))
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Disposition", _content_disposition(zip_name, inline=False))
            self.send_header("Cache-Control", "no-store")
            if status == 206:
                self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
            self.end_headers()
            if head_only or length == 0:
                return
            for chunk in zs.iter_range(start, end, on_progress=on_progress):
                self.wfile.write(chunk)
        except OSError:
            pass

    def _handle_share_file(self, share: dict, root: Path, subpath: str, inline: bool = False, head_only: bool = False) -> None:
        target = self._resolve_share_target(share, root, subpath)
        if target is None or not target.exists() or not target.is_file():
            return self._send_json(404, {"error": "File not found"})
        self._serve_file_path(target, head_only=head_only, inline=inline)

    def _handle_share_zip(self, share: dict, root: Path, subpath: str, head_only: bool = False) -> None:
        target = self._resolve_share_target(share, root, subpath)
        if target is None or not target.exists():
            return self._send_json(404, {"error": "Path not found"})

        zip_base = sanitize_filename(target.name or share["name"], "CopyFi_Share")
        zip_name = f"{zip_base}.zip"
        items: List[Tuple[Path, str]] = []
        if target.is_file():
            items.append((target, target.name))
        else:
            base_str = str(target)
            for dirpath, _dirnames, filenames in os.walk(base_str, onerror=lambda _e: None):
                for fname in filenames:
                    if len(items) >= MAX_ZIP_FILES:
                        break
                    full = Path(os.path.join(dirpath, fname))
                    if not is_within_root(root, full):
                        continue
                    rel = os.path.relpath(str(full), base_str).replace("\\", "/")
                    items.append((full, f"{zip_base}/{rel}"))
                if len(items) >= MAX_ZIP_FILES:
                    break
        self._serve_zip_stream(items, zip_name, head_only=head_only)

    # ------------------------------------------------------------------
    # Web Drop Live SSE & PC -> Phone Inbox Streaming
    # ------------------------------------------------------------------

    def _handle_web_sse(self, query: dict) -> None:
        client_ip = self.client_address[0]
        client_id = self._get_client_id(query)
        if self.bridge.is_web_client_disconnected(client_ip):
            return self._send_json(403, {"error": "Disconnected by PC"})
        self._note_web_client(query=query)
        self.bridge.register_web_sse(client_ip, client_id)
        q = self.bridge.web_events.subscribe()
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Connection", "keep-alive")
            self.send_header("X-Accel-Buffering", "no")
            self._security_headers().apply(self, is_document=False, no_store=True)
            self.end_headers()
            inbox_items = self.bridge.list_web_inbox_for_client(client_ip, client_id) if self.bridge.is_web_client_approved(client_id, client_ip) else []
            hello = json.dumps(
                {
                    "ok": True,
                    "inbox_count": len(inbox_items),
                    "ui_version": _get_webdrop_ui_version(),
                    "approved": self.bridge.is_web_client_approved(client_id, client_ip),
                },
                separators=(",", ":"),
            )
            self.wfile.write(f"event: hello\ndata: {hello}\n\n".encode("utf-8"))
            self.wfile.flush()

            while True:
                try:
                    msg_obj = q.get(timeout=5.0)
                except queue.Empty:
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
                    continue
                ev = msg_obj["event"]
                data = msg_obj.get("data") or {}
                tip = str(data.get("target_ip") or "*")
                tcid = str(data.get("target_client_id") or "")
                matches = (tip == "*" and not tcid) or (tcid and client_id and tcid == client_id) or (tip == client_ip)
                if not matches:
                    continue
                if ev in ("inbox_item", "inbox_updated", "shares_updated") and not self.bridge.is_web_client_approved(client_id, client_ip):
                    continue
                safe_data = {k: v for k, v in data.items() if k not in ("target_ip", "target_client_id")}
                payload = json.dumps(safe_data, separators=(",", ":"))
                self.wfile.write(f"event: {ev}\ndata: {payload}\n\n".encode("utf-8"))
                self.wfile.flush()
                if ev == "disconnected":
                    break
        except OSError:
            pass
        finally:
            self.bridge.web_events.unsubscribe(q)
            self.bridge.unregister_web_sse(client_ip, client_id)

    def _handle_web_inbox_file(self, item: dict, query: dict, head_only: bool = False) -> None:
        raw_rel = query.get("rel", [""])[0]
        rel = sanitize_relpath(raw_rel)
        inline = query.get("inline", ["0"])[0] == "1"
        matched = None
        for f in item.get("files") or []:
            if f.get("rel_path") == rel:
                matched = f
                break
        if not matched:
            return self._send_json(404, {"error": "File not found in this transfer"})
        target = Path(matched["abs_path"])
        if not target.exists() or not target.is_file():
            return self._send_json(404, {"error": "Source file is no longer available on PC"})
        item_id = item["id"]
        client_ip = self.client_address[0]

        def _on_prog(delta: int, completed: bool) -> None:
            self.bridge.record_web_inbox_progress(
                item_id,
                bytes_delta=delta,
                current_file=matched.get("name", rel),
                file_completed_rel=rel if completed else "",
                client_ip=client_ip,
            )

        self._serve_file_path(target, head_only=head_only, inline=inline, progress_cb=_on_prog)

    def _handle_web_inbox_zip(self, item: dict, query: dict, head_only: bool = False) -> None:
        sub_prefix = (query.get("path", [""])[0] or "").replace("\\", "/").strip("/")
        files = item.get("files") or []
        if sub_prefix:
            prefix_slash = sub_prefix + "/"
            selected = [f for f in files if f.get("rel_path", "").startswith(prefix_slash) or f.get("rel_path") == sub_prefix]
            zip_base = sanitize_filename(sub_prefix.rsplit("/", 1)[-1], "CopyFi_Folder")
        else:
            selected = list(files)
            groups = item.get("groups") or []
            if len(groups) == 1:
                zip_base = sanitize_filename(groups[0].get("root") or "CopyFi_Files", "CopyFi_Files")
            else:
                zip_base = sanitize_filename(f"CopyFi_{item.get('sender_name', 'PC')}", "CopyFi_Files")
        if not selected:
            return self._send_json(404, {"error": "No matching files found for ZIP"})

        zip_name = f"{zip_base}.zip"
        item_id = item["id"]
        client_ip = self.client_address[0]
        zip_items: List[Tuple[Path, str]] = []
        arc_to_rel: Dict[str, str] = {}
        for f in selected[:MAX_ZIP_FILES]:
            src = Path(f["abs_path"])
            if not src.exists() or not src.is_file():
                continue
            rel = f.get("rel_path") or src.name
            if sub_prefix and rel.startswith(sub_prefix + "/"):
                arc = f"{zip_base}/{rel[len(sub_prefix) + 1:]}"
            elif len(item.get("groups") or []) == 1 and not sub_prefix:
                arc = rel
            else:
                arc = f"{zip_base}/{rel}"
            zip_items.append((src, arc))
            arc_to_rel[arc] = rel

        def _on_zip_prog(delta: int, completed_arc: Optional[str], is_full_end: bool) -> None:
            rel_done = ""
            if completed_arc and not sub_prefix:
                rel_done = arc_to_rel.get(completed_arc, "")
            self.bridge.record_web_inbox_progress(
                item_id,
                bytes_delta=delta,
                current_file=completed_arc or zip_name,
                file_completed_rel=rel_done,
                zip_completed=bool(is_full_end and not sub_prefix),
                client_ip=client_ip,
            )

        self._serve_zip_stream(zip_items, zip_name, head_only=head_only, on_progress=_on_zip_prog)

    # ------------------------------------------------------------------
    # Resumable, AES-256-GCM-capable Block Upload
    # ------------------------------------------------------------------

    def _handle_transfer_upload(self, transfer_id: str, query: dict, sess: Optional[dict]) -> None:
        session = self.bridge.get_or_restore_incoming_session(transfer_id)
        if session is None:
            self.close_connection = True
            return self._send_json(404, {"error": "Transfer session not found or expired"})

        cancel_ev = session["cancel_ev"]
        pause_ev = session["pause_ev"]
        if cancel_ev.is_set():
            self.close_connection = True
            return self._send_json(409, {"error": "Transfer cancelled"})
        if pause_ev.is_set():
            self.close_connection = True
            return self._send_json(423, {"error": "Transfer paused"})

        relpath = sanitize_relpath(query.get("relpath", ["file"])[0])
        expected_sha = query.get("sha256", [""])[0].strip().lower()
        try:
            total_file_size = max(0, int(query.get("size", ["0"])[0] or 0))
            offset = max(0, int(query.get("offset", ["0"])[0] or 0))
        except ValueError:
            self.close_connection = True
            return self._send_json(400, {"error": "Invalid size or offset parameter"})
        finalize = query.get("final", ["1"])[0] == "1"

        te = self.headers.get("Transfer-Encoding", "").lower()
        if "chunked" in te:
            self.close_connection = True
            return self._send_json(411, {"error": "Chunked transfer encoding is not supported; send Content-Length"})

        try:
            content_len = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            self.close_connection = True
            return self._send_json(400, {"error": "Invalid Content-Length"})
        if content_len < 0:
            self.close_connection = True
            return self._send_json(400, {"error": "Invalid Content-Length"})

        if session.get("transport") == "web" or self.headers.get("X-CopyFi-Client"):
            self._note_web_client(active_transfer=True)

        dest_dir = self.bridge.resolve_incoming_dest(transfer_id, relpath) or Path(session["dest_dir"])
        conflict_policy = session["conflict_policy"]
        try:
            target, action = resolve_destination_path(dest_dir, relpath, conflict_policy)
        except ValueError as exc:
            self.close_connection = True
            return self._send_json(400, {"error": self.server.redactor.sanitize_error(exc, "Invalid destination path")})

        try:
            self.connection.settimeout(60.0)
        except OSError:
            pass

        def _drain_body(remaining: int) -> bool:
            try:
                while remaining > 0:
                    chunk = self.rfile.read(min(UPLOAD_READ_SIZE, remaining))
                    if not chunk:
                        return False
                    remaining -= len(chunk)
                return True
            except (OSError, TimeoutError, socket.timeout):
                return False

        # Merge (no duplicates): skip writing if an identical file is already present on disk
        if (
            action == "write"
            and target is not None
            and conflict_policy in ("merge", "resume")
            and offset == 0
            and finalize
            and file_matches_existing(target, total_file_size, expected_sha)
        ):
            if not _drain_body(content_len):
                self.close_connection = True
                return self._send_json(400, {"error": "Stream interrupted"})
            self.bridge.record_incoming_file_done(transfer_id, relpath, str(target), total_file_size)
            return self._send_json(200, {"ok": True, "completed": True, "deduplicated": True, "offset": total_file_size})

        if action == "skip" or target is None:
            if not _drain_body(content_len):
                self.close_connection = True
                return self._send_json(400, {"error": "Stream interrupted"})
            self.bridge.record_incoming_file_done(transfer_id, relpath, None, total_file_size)
            return self._send_json(200, {"ok": True, "skipped": True})

        part = target.with_name(target.name + ".copyfi.part")
        enc_mode = self.headers.get("X-CopyFi-Enc", "").lower()

        try:
            if enc_mode == "aes256-gcm":
                # Read full encrypted block (max ~4 MiB) and decrypt+verify tag
                if not sess:
                    self.close_connection = True
                    return self._send_json(401, {"error": "Encrypted block requires authenticated handshake session"})
                nonce_hex = self.headers.get("X-CopyFi-Nonce", "")
                tag_hex = self.headers.get("X-CopyFi-Tag", "")
                if content_len > 16 * 1024 * 1024:
                    self.close_connection = True
                    return self._send_json(400, {"error": "Encrypted block too large"})
                rem = content_len
                buf = bytearray()
                while rem > 0:
                    if cancel_ev.is_set() or pause_ev.is_set():
                        break
                    chunk = self.rfile.read(min(UPLOAD_READ_SIZE, rem))
                    if not chunk:
                        self.close_connection = True
                        return self._send_json(400, {"error": "Truncated encrypted block"})
                    buf.extend(chunk)
                    rem -= len(chunk)
                if cancel_ev.is_set():
                    self.close_connection = True
                    return self._send_json(409, {"error": "Cancelled"})
                if pause_ev.is_set():
                    self.close_connection = True
                    return self._send_json(423, {"error": "Paused"})
                ct = bytes(buf)
                enc_key, _ = SessionStore.get_keys(sess)
                aad = f"{transfer_id}|{relpath}|{offset}".encode("utf-8")
                try:
                    plain = decrypt_block(enc_key, nonce_hex, tag_hex, ct, aad=aad)
                except ValueError as exc:
                    return self._send_json(422, {"error": self.server.redactor.sanitize_error(exc, "Decryption failed")})

                target.parent.mkdir(parents=True, exist_ok=True)
                if offset > 0:
                    actual = part.stat().st_size if part.exists() else 0
                    if actual < offset:
                        self.close_connection = True
                        return self._send_json(409, {"error": "Offset mismatch", "offset": actual})
                mode = "r+b" if (offset > 0 and part.exists()) else "wb"
                with part.open(mode) as out:
                    if offset > 0:
                        out.seek(offset)
                    out.write(plain)
                    if finalize and total_file_size > 0 and (offset + len(plain)) == total_file_size:
                        out.truncate(total_file_size)
                    out.flush()
                    os.fsync(out.fileno())
                new_size = part.stat().st_size
                self.bridge.record_incoming_progress(transfer_id, relpath, len(plain), file_bytes=new_size)
            else:
                # Plain streaming write (supports sequential resume & parallel=1 out-of-order chunks)
                parallel_mode = query.get("parallel", ["0"])[0] == "1"
                target.parent.mkdir(parents=True, exist_ok=True)
                if not parallel_mode and offset > 0:
                    actual = part.stat().st_size if part.exists() else 0
                    if actual < offset:
                        self.close_connection = True
                        return self._send_json(409, {"error": "Offset mismatch", "offset": actual})
                file_lock = session["lock"] if parallel_mode else None
                if parallel_mode:
                    with file_lock:
                        if not part.exists():
                            part.touch()
                    mode = "r+b"
                else:
                    mode = "r+b" if (offset > 0 and part.exists()) else "wb"
                hasher = hashlib.sha256() if (expected_sha and offset == 0 and finalize and not parallel_mode) else None
                rem = content_len
                written = 0
                since_sync = 0
                with part.open(mode) as out:
                    if offset > 0 or parallel_mode:
                        out.seek(offset)
                    while rem > 0:
                        if cancel_ev.is_set():
                            self.close_connection = True
                            return self._send_json(409, {"error": "Cancelled"})
                        if pause_ev.is_set():
                            out.flush()
                            os.fsync(out.fileno())
                            self.bridge.record_incoming_progress(transfer_id, relpath, 0, file_bytes=offset + written, force_flush=True)
                            self.close_connection = True
                            return self._send_json(423, {"error": "Paused", "offset": offset + written})
                        try:
                            chunk = self.rfile.read(min(UPLOAD_READ_SIZE, rem))
                        except (OSError, TimeoutError, socket.timeout):
                            out.flush()
                            os.fsync(out.fileno())
                            self.bridge.record_incoming_progress(transfer_id, relpath, 0, file_bytes=offset + written, force_flush=True)
                            self.close_connection = True
                            return self._send_json(400, {"error": "Stream interrupted", "offset": offset + written})
                        if not chunk:
                            out.flush()
                            os.fsync(out.fileno())
                            self.bridge.record_incoming_progress(transfer_id, relpath, 0, file_bytes=offset + written, force_flush=True)
                            self.close_connection = True
                            return self._send_json(400, {"error": "Stream interrupted", "offset": offset + written})
                        out.write(chunk)
                        if hasher:
                            hasher.update(chunk)
                        rem -= len(chunk)
                        written += len(chunk)
                        since_sync += len(chunk)
                        if since_sync >= FSYNC_INTERVAL_BYTES:
                            out.flush()
                            os.fsync(out.fileno())
                            since_sync = 0
                        if not parallel_mode:
                            self.bridge.record_incoming_progress(transfer_id, relpath, len(chunk), file_bytes=offset + written)
                    if not parallel_mode and finalize and total_file_size > 0 and (offset + written) == total_file_size:
                        out.truncate(total_file_size)
                    out.flush()
                    if finalize or offset == 0 or since_sync > 0:
                        os.fsync(out.fileno())
                if hasher and hasher.hexdigest().lower() != expected_sha:
                    part.unlink(missing_ok=True)
                    return self._send_json(422, {"error": f"Checksum mismatch for {relpath}"})
                if parallel_mode:
                    contig, covered, range_done = self.bridge.record_incoming_range(
                        transfer_id, relpath, offset, offset + written, total_file_size
                    )
                    if range_done:
                        with file_lock:
                            if part.exists():
                                if total_file_size > 0 and part.stat().st_size > total_file_size:
                                    with part.open("r+b") as tf:
                                        tf.truncate(total_file_size)
                                _atomic_replace_retry(part, target)
                        self.bridge.record_incoming_file_done(transfer_id, relpath, str(target), total_file_size)
                        return self._send_json(200, {"ok": True, "completed": True, "offset": total_file_size, "covered": covered, "saved_as": target.name})
                    return self._send_json(200, {"ok": True, "completed": False, "offset": contig, "covered": covered})
                new_size = part.stat().st_size

            if finalize and (total_file_size == 0 or new_size >= total_file_size):
                if total_file_size > 0 and new_size > total_file_size:
                    self.close_connection = True
                    return self._send_json(409, {"error": "Partial file larger than expected", "offset": 0})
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
                _atomic_replace_retry(part, target)
                self.bridge.record_incoming_file_done(transfer_id, relpath, str(target), new_size)
                return self._send_json(200, {"ok": True, "completed": True, "offset": new_size, "saved_as": target.name})

            return self._send_json(200, {"ok": True, "completed": False, "offset": new_size})
        except Exception as exc:
            # Preserve .copyfi.part on I/O, AV lock, or network failure so it can be resumed cleanly!
            self.close_connection = True
            return self._send_json(500, {"error": self.server.redactor.sanitize_error(exc, "Upload failed")})

    def _share_access(self, share: dict) -> str:
        acc = str(share.get("access") or "")
        if acc in ("read", "read_write", "full"):
            return acc
        return "read_write" if share.get("allow_upload") else "read"

    def _reject_upload(self, code: int, error_msg: str) -> None:
        self.close_connection = True
        try:
            content_len = int(self.headers.get("Content-Length") or "0")
            if 0 < content_len <= 65536:
                self.rfile.read(content_len)
        except (ValueError, OSError):
            pass
        self._send_json(code, {"error": error_msg})

    def _handle_share_upload(self, share_id: str, query: dict) -> None:
        share = self.bridge.get_share_by_id(share_id)
        if not share or not share.get("enabled"):
            return self._reject_upload(404, "Share not found")
        if self._share_access(share) not in ("read_write", "full"):
            return self._reject_upload(403, "Share is Read-Only (write access disabled)")
        root = Path(share["path"])
        if not root.exists() or not root.is_dir():
            return self._reject_upload(400, "Target share is not a writable folder")

        subpath = query.get("path", [""])[0]
        raw_rel = query.get("relpath", [""])[0].strip()
        dest_folder = self._resolve_share_target(share, root, subpath)
        if dest_folder is None or not dest_folder.is_dir():
            return self._reject_upload(400, "Invalid target folder")

        if raw_rel:
            upload_rel = sanitize_relpath(raw_rel)
        else:
            upload_rel = sanitize_filename(query.get("name", ["upload.bin"])[0], "upload.bin")

        try:
            content_len = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            return self._reject_upload(400, "Invalid Content-Length")

        try:
            target, _ = resolve_destination_path(dest_folder, upload_rel, "rename")
        except ValueError as exc:
            return self._reject_upload(400, self.server.redactor.sanitize_error(exc, "Invalid upload path"))
        assert target is not None
        if not is_within_root(root, target):
            return self._reject_upload(403, "Forbidden path")
        target.parent.mkdir(parents=True, exist_ok=True)
        part = target.with_name(target.name + ".copyfi.part")
        rem = content_len
        try:
            with part.open("wb") as out:
                while rem > 0:
                    chunk = self.rfile.read(min(UPLOAD_READ_SIZE, rem))
                    if not chunk:
                        raise ConnectionError("Stream interrupted")
                    out.write(chunk)
                    rem -= len(chunk)
                out.flush()
                os.fsync(out.fileno())
            _atomic_replace_retry(part, target)
            self.bridge.notify_toast("success", f"File uploaded to {share['name']}: {upload_rel}")
            return self._send_json(200, {"ok": True, "saved_as": target.name, "rel_path": upload_rel})
        except Exception as exc:
            self.close_connection = True
            return self._send_json(500, {"error": self.server.redactor.sanitize_error(exc, "Upload failed")})

    def _handle_share_mkdir(self, share_id: str) -> None:
        share = self.bridge.get_share_by_id(share_id)
        if not share or not share.get("enabled"):
            return self._send_json(404, {"error": "Share not found"})
        if self._share_access(share) not in ("read_write", "full"):
            return self._send_json(403, {"error": "Write access is required to create folders"})
        try:
            body = self._read_json(64 * 1024)
        except Exception as exc:
            return self._send_json(400, {"error": self.server.redactor.sanitize_error(exc, "Invalid request")})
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
            return self._send_json(500, {"error": self.server.redactor.sanitize_error(exc, "Operation failed")})

    def _handle_share_rename(self, share_id: str) -> None:
        share = self.bridge.get_share_by_id(share_id)
        if not share or not share.get("enabled"):
            return self._send_json(404, {"error": "Share not found"})
        if self._share_access(share) not in ("read_write", "full"):
            return self._send_json(403, {"error": "Write access is required to rename items"})
        try:
            body = self._read_json(64 * 1024)
        except Exception as exc:
            return self._send_json(400, {"error": self.server.redactor.sanitize_error(exc, "Invalid request")})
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
            return self._send_json(500, {"error": self.server.redactor.sanitize_error(exc, "Operation failed")})

    def _handle_share_delete(self, share_id: str) -> None:
        share = self.bridge.get_share_by_id(share_id)
        if not share or not share.get("enabled"):
            return self._send_json(404, {"error": "Share not found"})
        if self._share_access(share) != "full":
            return self._send_json(403, {"error": "Full Access permission is required to delete items"})
        try:
            body = self._read_json(64 * 1024)
        except Exception as exc:
            return self._send_json(400, {"error": self.server.redactor.sanitize_error(exc, "Invalid request")})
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
            return self._send_json(500, {"error": self.server.redactor.sanitize_error(exc, "Operation failed")})
