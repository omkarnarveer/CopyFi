"""Cross-OS WebDAV Level 2 server (/dav/) for Windows Explorer, macOS Finder, Linux Files & mobile clients.

Exposes all explicitly shared files, folders, and drive partitions with zero file-type/size restrictions.
Supports OPTIONS, PROPFIND, GET, HEAD, PUT, MKCOL, DELETE, MOVE, COPY, LOCK, UNLOCK, and HTTP Range.
"""

from __future__ import annotations

import email.utils
import mimetypes
import os
import re
import secrets
import shutil
import urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import List, Optional, Tuple
from xml.sax.saxutils import escape as xml_escape

from .utils import CHUNK_SIZE, guess_mime, is_within_root

DAV_PREFIX = "/dav"


def _http_date(ts: float) -> str:
    return email.utils.formatdate(ts, usegmt=True)


def _encode_href(parts: List[str], is_dir: bool) -> str:
    encoded = "/".join(urllib.parse.quote(p, safe="") for p in parts if p)
    href = f"{DAV_PREFIX}/{encoded}" if encoded else f"{DAV_PREFIX}/"
    if is_dir and not href.endswith("/"):
        href += "/"
    return href


def _parse_dav_path(raw_path: str) -> Tuple[Optional[str], str]:
    """
    Split '/dav/<share_id_or_name>/<subpath...>' into (share_key, subpath).
    Returns (None, '') for the root '/dav' or '/dav/'.
    """
    clean = urllib.parse.unquote(raw_path)
    if clean == DAV_PREFIX or clean == DAV_PREFIX + "/":
        return None, ""
    if not clean.startswith(DAV_PREFIX + "/"):
        return None, ""
    rest = clean[len(DAV_PREFIX) + 1:].strip("/")
    if not rest:
        return None, ""
    parts = [p for p in rest.split("/") if p and p != "."]
    if any(p == ".." for p in parts):
        raise PermissionError("Path traversal blocked")
    return parts[0], "/".join(parts[1:])


def _find_share(shares: List[dict], key: str) -> Optional[dict]:
    """Match share by ID or sanitized display name (for friendly OS Explorer paths)."""
    key_low = key.lower()
    for s in shares:
        if not s.get("enabled", True):
            continue
        if s["id"].lower() == key_low:
            return s
        safe_name = re.sub(r'[<>:"/\\|?*]', "_", s["name"]).strip()
        if s["name"].lower() == key_low or safe_name.lower() == key_low:
            return s
    return None


def _share_slug(s: dict) -> str:
    # Include readable name without OS-forbidden chars (fall back to id)
    clean = re.sub(r'[<>:"/\\|?*]', "_", s["name"]).strip()
    return clean or s["id"]


def _resolve_target(share: dict, subpath: str) -> Path:
    root = Path(share["path"])
    if share.get("kind") == "file" or root.is_file():
        return root
    if not subpath:
        return root
    parts = [p for p in subpath.replace("\\", "/").split("/") if p and p != "."]
    if any(p == ".." for p in parts):
        raise PermissionError("Path traversal blocked")
    cand = root.joinpath(*parts)
    if not is_within_root(root, cand):
        raise PermissionError("Path escapes share root")
    return cand


def _prop_xml(href: str, display_name: str, is_dir: bool, size: int, mtime: float, ctype: str = "") -> str:
    res_type = "<D:collection/>" if is_dir else ""
    len_tag = "" if is_dir else f"<D:getcontentlength>{size}</D:getcontentlength>"
    ct_tag = "" if is_dir else f"<D:getcontenttype>{xml_escape(ctype or 'application/octet-stream')}</D:getcontenttype>"
    etag = f'"{int(mtime)}-{size}"'
    return (
        "<D:response>"
        f"<D:href>{xml_escape(href)}</D:href>"
        "<D:propstat><D:prop>"
        f"<D:displayname>{xml_escape(display_name)}</D:displayname>"
        f"<D:resourcetype>{res_type}</D:resourcetype>"
        f"{len_tag}{ct_tag}"
        f"<D:getlastmodified>{_http_date(mtime)}</D:getlastmodified>"
        f"<D:getetag>{xml_escape(etag)}</D:getetag>"
        "<D:supportedlock>"
        "<D:lockentry><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry>"
        "</D:supportedlock>"
        "</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>"
        "</D:response>"
    )


def handle_webdav(handler, method: str, path: str, query: dict) -> bool:
    """
    Dispatch a WebDAV request under /dav. Returns True if handled.
    Enforces HTTP Basic Auth when PIN protection is enabled.
    """
    if path != DAV_PREFIX and not path.startswith(DAV_PREFIX + "/"):
        return False

    bridge = handler.bridge

    # OPTIONS doesn't always require auth on Windows Explorer / Finder discovery
    if method == "OPTIONS":
        handler.send_response(200)
        handler.send_header("DAV", "1, 2")
        handler.send_header("MS-Author-Via", "DAV")
        handler.send_header("Allow", "OPTIONS, PROPFIND, GET, HEAD, PUT, MKCOL, DELETE, MOVE, COPY, LOCK, UNLOCK")
        handler.send_header("Content-Length", "0")
        handler.end_headers()
        return True

    if not handler._check_pin(query, allow_basic=True):
        handler.close_connection = True
        handler.send_response(401)
        handler.send_header("Connection", "close")
        handler.send_header("WWW-Authenticate", 'Basic realm="CopyFi WebDAV (Enter PIN as password)"')
        handler.send_header("Content-Length", "0")
        handler.end_headers()
        return True

    try:
        share_key, subpath = _parse_dav_path(path)
    except PermissionError:
        handler._send_json(403, {"error": "Forbidden path"})
        return True

    shares = bridge.get_internal_shares()

    if method == "LOCK":
        # Lightweight compliant lock response so Windows Explorer & macOS Finder mount read/write
        token = f"urn:uuid:{secrets.token_hex(4)}-{secrets.token_hex(2)}-{secrets.token_hex(2)}-{secrets.token_hex(2)}-{secrets.token_hex(6)}"
        # Drain body if present
        cl = int(handler.headers.get("Content-Length") or "0")
        if cl > 0 and cl < 65536:
            handler.rfile.read(cl)
        xml = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<D:prop xmlns:D="DAV:"><D:lockdiscovery><D:activelock>'
            '<D:locktype><D:write/></D:locktype><D:lockscope><D:exclusive/></D:lockscope>'
            '<D:depth>infinity</D:depth><D:timeout>Second-3600</D:timeout>'
            f'<D:locktoken><D:href>{token}</D:href></D:locktoken>'
            '</D:activelock></D:lockdiscovery></D:prop>'
        ).encode("utf-8")
        handler.send_response(200)
        handler.send_header("Content-Type", 'application/xml; charset="utf-8"')
        handler.send_header("Lock-Token", f"<{token}>")
        handler.send_header("Content-Length", str(len(xml)))
        handler.end_headers()
        handler.wfile.write(xml)
        return True

    if method == "UNLOCK":
        handler.send_response(204)
        handler.send_header("Content-Length", "0")
        handler.end_headers()
        return True

    if method == "PROPFIND":
        cl = int(handler.headers.get("Content-Length") or "0")
        if cl > 0 and cl < 1024 * 1024:
            handler.rfile.read(cl)
        depth = handler.headers.get("Depth", "1").strip().lower()
        responses: List[str] = []

        if share_key is None:
            import time
            now = time.time()
            responses.append(_prop_xml(f"{DAV_PREFIX}/", "CopyFi Shares", True, 0, now))
            if depth != "0":
                for s in shares:
                    sp = Path(s["path"])
                    if not sp.exists():
                        continue
                    try:
                        st = sp.stat()
                    except OSError:
                        continue
                    slug = _share_slug(s)
                    is_dir = sp.is_dir()
                    href = _encode_href([slug], is_dir)
                    responses.append(_prop_xml(href, s["name"], is_dir, 0 if is_dir else st.st_size, st.st_mtime, guess_mime(sp.name)))
        else:
            share = _find_share(shares, share_key)
            if not share:
                handler.send_response(404)
                handler.send_header("Content-Length", "0")
                handler.end_headers()
                return True
            try:
                target = _resolve_target(share, subpath)
            except PermissionError:
                handler.send_response(403)
                handler.send_header("Content-Length", "0")
                handler.end_headers()
                return True
            if not target.exists():
                handler.send_response(404)
                handler.send_header("Content-Length", "0")
                handler.end_headers()
                return True
            slug = _share_slug(share)
            sub_parts = [p for p in subpath.split("/") if p]
            st = target.stat()
            is_dir = target.is_dir()
            responses.append(_prop_xml(_encode_href([slug, *sub_parts], is_dir), target.name or share["name"], is_dir, 0 if is_dir else st.st_size, st.st_mtime, guess_mime(target.name)))
            if is_dir and depth != "0":
                try:
                    with os.scandir(str(target)) as it:
                        for entry in it:
                            try:
                                e_dir = entry.is_dir(follow_symlinks=False)
                                e_st = entry.stat(follow_symlinks=False)
                            except OSError:
                                continue
                            href = _encode_href([slug, *sub_parts, entry.name], e_dir)
                            responses.append(_prop_xml(href, entry.name, e_dir, 0 if e_dir else e_st.st_size, e_st.st_mtime, guess_mime(entry.name)))
                except PermissionError:
                    pass

        xml = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<D:multistatus xmlns:D="DAV:">'
            + "".join(responses)
            + "</D:multistatus>"
        ).encode("utf-8")
        handler.send_response(207, "Multi-Status")
        handler.send_header("Content-Type", 'application/xml; charset="utf-8"')
        handler.send_header("Content-Length", str(len(xml)))
        handler.end_headers()
        handler.wfile.write(xml)
        return True

    if share_key is None:
        if method in ("GET", "HEAD"):
            # Helpful HTML directory listing for browsers hitting /dav/
            rows = "".join(
                f'<li><a href="{_encode_href([_share_slug(s)], Path(s["path"]).is_dir())}">{xml_escape(s["name"])}</a></li>'
                for s in shares if Path(s["path"]).exists()
            ) or "<li><em>No active shares</em></li>"
            html = (
                "<!DOCTYPE html><html><head><meta charset='utf-8'><title>CopyFi WebDAV</title>"
                "<style>body{font-family:system-ui,sans-serif;max-width:680px;margin:40px auto;padding:0 16px;}</style></head>"
                f"<body><h1>CopyFi WebDAV Shares</h1><ul>{rows}</ul>"
                "<p>Mount this URL in Windows Explorer, macOS Finder (Cmd+K), or Linux Files (dav://).</p></body></html>"
            ).encode("utf-8")
            handler.send_response(200)
            handler.send_header("Content-Type", "text/html; charset=utf-8")
            handler.send_header("Content-Length", str(len(html)))
            handler.end_headers()
            if method == "GET":
                handler.wfile.write(html)
            return True
        handler.send_response(403)
        handler.send_header("Content-Length", "0")
        handler.end_headers()
        return True

    share = _find_share(shares, share_key)
    if not share:
        handler.send_response(404)
        handler.send_header("Content-Length", "0")
        handler.end_headers()
        return True

    try:
        target = _resolve_target(share, subpath)
    except PermissionError:
        handler.send_response(403)
        handler.send_header("Content-Length", "0")
        handler.end_headers()
        return True

    if method in ("GET", "HEAD"):
        if not target.exists():
            handler.send_response(404)
            handler.send_header("Content-Length", "0")
            handler.end_headers()
            return True
        if target.is_dir():
            if method == "HEAD":
                handler.send_response(200)
                handler.send_header("Content-Type", "text/html; charset=utf-8")
                handler.send_header("Content-Length", "0")
                handler.end_headers()
                return True
            items = []
            try:
                with os.scandir(str(target)) as it:
                    for e in sorted(it, key=lambda x: (not x.is_dir(), x.name.lower())):
                        href = urllib.parse.quote(e.name) + ("/" if e.is_dir() else "")
                        items.append(f'<li><a href="{href}">{xml_escape(e.name)}{"/" if e.is_dir() else ""}</a></li>')
            except PermissionError:
                pass
            html = (f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>{xml_escape(target.name)}</title></head>"
                    f"<body><h2>{xml_escape(target.name)}</h2><a href='../'>.. (Up)</a><ul>{''.join(items)}</ul></body></html>").encode("utf-8")
            handler.send_response(200)
            handler.send_header("Content-Type", "text/html; charset=utf-8")
            handler.send_header("Content-Length", str(len(html)))
            handler.end_headers()
            handler.wfile.write(html)
            return True
        # File download with Range support
        handler._serve_file_path(target, head_only=(method == "HEAD"))
        return True

    # Determine 3-tier access level: read | read_write | full
    access = str(share.get("access") or ("read_write" if share.get("allow_upload") else "read"))
    if method == "DELETE":
        if access != "full":
            handler.close_connection = True
            handler.send_response(403)
            handler.send_header("Connection", "close")
            handler.send_header("Content-Length", "0")
            handler.end_headers()
            return True
    elif access not in ("read_write", "full"):
        handler.close_connection = True
        handler.send_response(403)
        handler.send_header("Connection", "close")
        handler.send_header("Content-Length", "0")
        handler.end_headers()
        return True

    if method == "PUT":
        if target.is_dir():
            handler.send_response(409)
            handler.send_header("Content-Length", "0")
            handler.end_headers()
            return True
        target.parent.mkdir(parents=True, exist_ok=True)
        existed = target.exists()
        part = target.with_name(target.name + ".copyfi.part")
        cl = int(handler.headers.get("Content-Length") or "0")
        rem = cl
        try:
            with part.open("wb") as out:
                while rem > 0:
                    chunk = handler.rfile.read(min(CHUNK_SIZE, rem))
                    if not chunk:
                        raise ConnectionError("PUT interrupted")
                    out.write(chunk)
                    rem -= len(chunk)
                out.flush()
                os.fsync(out.fileno())
            os.replace(part, target)
            handler.send_response(204 if existed else 201)
            handler.send_header("Content-Length", "0")
            handler.end_headers()
        except Exception:
            part.unlink(missing_ok=True)
            handler.send_response(500)
            handler.send_header("Content-Length", "0")
            handler.end_headers()
        return True

    if method == "MKCOL":
        if target.exists():
            handler.send_response(405)
        else:
            try:
                target.mkdir(parents=True, exist_ok=False)
                handler.send_response(201)
            except OSError:
                handler.send_response(409)
        handler.send_header("Content-Length", "0")
        handler.end_headers()
        return True

    if method == "DELETE":
        if not target.exists():
            handler.send_response(404)
        else:
            try:
                if target.is_dir():
                    shutil.rmtree(target)
                else:
                    target.unlink()
                handler.send_response(204)
            except OSError:
                handler.send_response(403)
        handler.send_header("Content-Length", "0")
        handler.end_headers()
        return True

    if method in ("MOVE", "COPY"):
        dest_hdr = handler.headers.get("Destination", "")
        if not dest_hdr:
            handler.send_response(400)
            handler.send_header("Content-Length", "0")
            handler.end_headers()
            return True
        dest_path_raw = urllib.parse.urlsplit(dest_hdr).path
        try:
            d_key, d_sub = _parse_dav_path(dest_path_raw)
            d_share = _find_share(shares, d_key or "")
            d_access = str(d_share.get("access") or ("read_write" if d_share.get("allow_upload") else "read")) if d_share else "read"
            if not d_share or d_access not in ("read_write", "full"):
                handler.send_response(403)
                handler.send_header("Content-Length", "0")
                handler.end_headers()
                return True
            dest = _resolve_target(d_share, d_sub)
            dest.parent.mkdir(parents=True, exist_ok=True)
            existed = dest.exists()
            if method == "MOVE":
                shutil.move(str(target), str(dest))
            else:
                if target.is_dir():
                    shutil.copytree(str(target), str(dest), dirs_exist_ok=True)
                else:
                    shutil.copy2(str(target), str(dest))
            handler.send_response(204 if existed else 201)
        except Exception:
            handler.send_response(500)
        handler.send_header("Content-Length", "0")
        handler.end_headers()
        return True

    handler.send_response(405)
    handler.send_header("Content-Length", "0")
    handler.end_headers()
    return True
