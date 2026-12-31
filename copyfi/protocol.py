"""HTTP/LAN Client Protocol Helpers: Secure DH-2048 Handshake, Resumable Encrypted Push/Pull, Shares & Clipboard."""

from __future__ import annotations

import concurrent.futures
import http.client
import json
import os
import secrets
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Callable, Dict, List, Optional

from . import APP_NAME, APP_VERSION
from .security import (
    SessionStore,
    derive_session_secrets,
    dh_compute_shared,
    dh_generate_keypair,
    encrypt_block,
    gcm_available,
    sign_request,
)
from .utils import CHUNK_SIZE, compute_sha256, file_matches_existing, resolve_destination_path, sanitize_filename, sanitize_relpath

BLOCK_SIZE = 4 * 1024 * 1024  # 4 MiB resumable encrypted block size


def _auth_headers(session: Optional[dict], method: str, path_only: str, pin: str = "") -> Dict[str, str]:
    headers = {
        "User-Agent": f"{APP_NAME}/{APP_VERSION}",
    }
    if pin:
        headers["X-CopyFi-PIN"] = pin
    if session:
        _, mac_key = SessionStore.get_keys(session)
        ts = f"{time.time():.3f}"
        sid = session["session_id"]
        headers["X-CopyFi-Session"] = sid
        headers["X-CopyFi-TS"] = ts
        headers["X-CopyFi-Sig"] = sign_request(mac_key, sid, ts, method, path_only)
    return headers


def _http_json(
    host: str,
    port: int,
    method: str,
    path: str,
    body: Optional[dict] = None,
    pin: str = "",
    session: Optional[dict] = None,
    timeout: float = 15.0,
) -> dict:
    path_only = urllib.parse.urlsplit(path).path
    headers = _auth_headers(session, method, path_only, pin=pin)
    headers["Accept"] = "application/json"
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(data))

    conn = http.client.HTTPConnection(host, int(port), timeout=timeout)
    try:
        conn.request(method, path, body=data, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        if resp.status >= 400:
            try:
                err_obj = json.loads(raw.decode("utf-8"))
                err = err_obj.get("error")
            except Exception:
                err = raw.decode("utf-8", errors="ignore")
            raise RuntimeError(err or f"HTTP {resp.status}")
        return json.loads(raw.decode("utf-8")) if raw else {}
    finally:
        conn.close()


def perform_handshake(
    host: str,
    port: int,
    self_info: dict,
    requested_roles: List[str],
    require_encryption: bool = True,
    on_sas_ready: Optional[Callable[[dict], None]] = None,
    cancel_ev: Optional[threading.Event] = None,
    timeout: float = 90.0,
) -> dict:
    """
    Execute RFC 3526 DH-2048 handshake with a remote CopyFi peer.
    Computes the 6-digit SAS code immediately so the initiator can display it while waiting
    for the responder to opt in (Accept & select Share/Receive permissions).
    """
    priv, pub = dh_generate_keypair()
    nonce_a = secrets.token_bytes(16)
    init_resp = _http_json(
        host,
        port,
        "POST",
        "/api/handshake/init",
        {
            "initiator_id": self_info.get("device_id", ""),
            "initiator_name": self_info.get("device_name", "CopyFi"),
            "initiator_color": self_info.get("avatar_color", "#0A84FF"),
            "initiator_port": self_info.get("share_port", 38526),
            "public_key": format(pub, "x"),
            "nonce": nonce_a.hex(),
            "requested_roles": requested_roles,
            "enc_supported": bool(require_encryption and gcm_available()),
        },
        timeout=15.0,
    )
    hid = str(init_resp.get("session_id") or "")
    peer_pub_hex = str(init_resp.get("responder_pub") or "")
    nonce_b_hex = str(init_resp.get("nonce_b") or "")
    peer_id = str(init_resp.get("responder_id") or "")
    peer_name = str(init_resp.get("responder_name") or host)
    if not hid or not peer_pub_hex or not nonce_b_hex:
        raise RuntimeError("Invalid handshake response from remote peer")

    shared = dh_compute_shared(priv, int(peer_pub_hex, 16))
    nonce_b = bytes.fromhex(nonce_b_hex)
    secrets_map = derive_session_secrets(shared, nonce_a, nonce_b, self_info.get("device_id", ""), peer_id)
    sas_code = secrets_map["sas_code"]
    encrypted = bool(require_encryption and gcm_available() and init_resp.get("enc_supported"))

    if on_sas_ready:
        on_sas_ready({
            "session_id": hid,
            "peer_id": peer_id,
            "peer_name": peer_name,
            "peer_host": host,
            "peer_port": port,
            "sas_code": sas_code,
            "encrypted": encrypted,
            "requested_roles": requested_roles,
        })

    # Wait for responder user to opt in / decline
    deadline = time.time() + timeout
    while time.time() < deadline:
        if cancel_ev and cancel_ev.is_set():
            raise InterruptedError("Handshake cancelled")
        status_resp = _http_json(host, port, "GET", f"/api/handshake/status/{urllib.parse.quote(hid)}", timeout=10.0)
        st = status_resp.get("status")
        if st == "accepted":
            import base64
            return {
                "session_id": hid,
                "peer_id": peer_id,
                "peer_name": peer_name,
                "peer_host": host,
                "peer_port": int(port),
                "sas_code": sas_code,
                "roles": status_resp.get("granted_roles") or [],
                "encrypted": bool(encrypted and status_resp.get("encrypted", True)),
                "enc_key_b64": base64.b64encode(secrets_map["enc_key"]).decode("ascii"),
                "mac_key_b64": base64.b64encode(secrets_map["mac_key"]).decode("ascii"),
                "created_at": time.time(),
                "updated_at": time.time(),
            }
        if st == "declined":
            raise RuntimeError("Remote device declined the secure handshake")
        time.sleep(0.5)
    raise RuntimeError("Handshake timed out waiting for remote approval")


def send_clipboard_http(host: str, port: int, text: str, self_info: dict, pin: str = "", session: Optional[dict] = None) -> dict:
    return _http_json(
        host,
        port,
        "POST",
        "/api/clipboard/receive",
        {
            "text": text,
            "sender_name": self_info.get("device_name", "CopyFi"),
            "sender_id": self_info.get("device_id", ""),
        },
        pin=pin,
        session=session,
        timeout=10.0,
    )


def send_manifest_http(
    job_store,
    transfer_id: str,
    host: str,
    port: int,
    peer_name: str,
    manifest: List[dict],
    total_bytes: int,
    self_info: dict,
    cancel_ev: threading.Event,
    pause_ev: threading.Event,
    on_event: Callable[[str, dict], None],
    verify_checksum: bool = True,
    pin: str = "",
    session: Optional[dict] = None,
    message: str = "",
    parallel: int = 1,
    resume_remote_tid: str = "",
    encrypt: bool = True,
) -> None:
    """
    Send a mixed batch of files/folders/drive partitions with:
    - Exact per-file byte-offset Resume (queries receiver disk state before each file)
    - Pause (preserves .copyfi.part & jobs.json checkpoint) & Cancel
    - Optional AES-256-GCM 4 MiB block encryption + HMAC-SHA256 session authentication
    """
    use_enc = bool(encrypt and session and session.get("encrypted") and gcm_available())
    enc_key = SessionStore.get_keys(session)[0] if use_enc and session else b""

    on_event("start", {
        "transfer_id": transfer_id,
        "direction": "outgoing",
        "kind": "push",
        "transport": "lan",
        "peer_name": peer_name or host,
        "peer_host": host,
        "peer_port": port,
        "file_count": len(manifest),
        "total_bytes": total_bytes,
        "bytes_done": sum(int(f.get("bytes_done", 0)) for f in manifest),
        "speed": 0,
        "eta": 0,
        "encrypted": use_enc,
        "status": "waiting",
        "current_file": "Connecting to receiver…" if resume_remote_tid else "Waiting for receiver to accept…",
    })

    remote_tid = resume_remote_tid
    try:
        files_meta = [
            {"rel_path": item["rel_path"], "name": item["name"], "size": item["size"]}
            for item in manifest
        ]
        offer_resp = _http_json(
            host,
            port,
            "POST",
            "/api/transfer/offer",
            {
                "sender_id": self_info.get("device_id", ""),
                "sender_name": self_info.get("device_name", "CopyFi"),
                "avatar_color": self_info.get("avatar_color", "#0A84FF"),
                "message": message,
                "total_bytes": total_bytes,
                "files": files_meta,
                "encrypted": use_enc,
                "resume_transfer_id": resume_remote_tid,
            },
            pin=pin,
            session=session,
            timeout=90.0,
        )
        if cancel_ev.is_set():
            raise InterruptedError("Cancelled")
        if pause_ev.is_set():
            raise _PausedError()
        if not offer_resp.get("accepted"):
            raise RuntimeError(offer_resp.get("reason") or "Receiver declined the transfer")

        remote_tid = str(offer_resp.get("transfer_id") or "")
        if not remote_tid:
            raise RuntimeError("Receiver did not return a transfer ID")
        job_store.update(transfer_id, {"remote_tid": remote_tid, "status": "active", "encrypted": use_enc}, force_flush=True)

        bytes_lock = threading.Lock()
        bytes_map: Dict[str, int] = {f["rel_path"]: int(f.get("bytes_done", 0)) for f in manifest}
        files_done = [sum(1 for f in manifest if f.get("status") in ("completed", "skipped"))]
        last_emit = [0.0]
        send_start = time.time()
        start_bytes = sum(bytes_map.values())
        last_sample = [send_start, start_bytes]
        ema_speed = [0.0]

        def _total_done() -> int:
            return sum(bytes_map.values())

        def _report(current_file: str, force: bool = False) -> None:
            now = time.time()
            if not force and (now - last_emit[0] < 0.12):
                return
            last_emit[0] = now
            bd = _total_done()
            dt = now - last_sample[0]
            if dt >= 0.25:
                inst = max(0.0, (bd - last_sample[1]) / dt)
                ema_speed[0] = inst if ema_speed[0] == 0 else (0.65 * ema_speed[0] + 0.35 * inst)
                last_sample[0] = now
                last_sample[1] = bd
            spd = ema_speed[0] if ema_speed[0] > 0 else (max(0, bd - start_bytes) / max(0.001, now - send_start))
            eta = (total_bytes - bd) / spd if spd > 0 else 0
            on_event("progress", {
                "transfer_id": transfer_id,
                "status": "active",
                "current_file": current_file,
                "file_index": min(len(manifest), files_done[0] + 1),
                "file_count": len(manifest),
                "files_done": files_done[0],
                "bytes_done": bd,
                "total_bytes": total_bytes,
                "speed": spd,
                "eta": max(0, eta),
                "encrypted": use_enc,
            })

        def _upload_one(item: dict) -> None:
            if cancel_ev.is_set():
                raise InterruptedError("Cancelled")
            if pause_ev.is_set():
                raise _PausedError()
            abs_path = Path(item["abs_path"])
            if not abs_path.exists():
                raise FileNotFoundError(f"Source file missing: {abs_path}")
            rel = item["rel_path"]
            size = int(item["size"])

            # Ask receiver for authoritative byte offset OR exact duplicate match (Merge / No Duplicacy!)
            offset = 0
            sha = ""
            if verify_checksum and size <= 2 * 1024 * 1024 * 1024:
                _report(f"Hashing {item['name']}…", force=False)
                sha = compute_sha256(abs_path, cancel_ev)

            try:
                st_q = urllib.parse.urlencode({"relpath": rel, "size": str(size), "sha256": sha})
                st_resp = _http_json(
                    host, port, "GET", f"/api/transfer/status/{urllib.parse.quote(remote_tid)}?{st_q}",
                    pin=pin, session=session, timeout=10.0,
                )
                if st_resp.get("completed"):
                    with bytes_lock:
                        bytes_map[rel] = size
                        files_done[0] += 1
                    job_store.update_file_progress(transfer_id, rel, size, status="completed", force_flush=True)
                    _report(f"{rel} (skipped duplicate)", force=True)
                    return
                if resume_remote_tid:
                    offset = max(0, min(size, int(st_resp.get("offset") or 0)))
            except Exception:
                offset = 0

            with bytes_lock:
                bytes_map[rel] = offset

            if size == 0:
                qs = urllib.parse.urlencode({"relpath": rel, "size": "0", "offset": "0", "final": "1", "sha256": sha})
                path_only = f"/api/transfer/upload/{remote_tid}"
                conn = http.client.HTTPConnection(host, int(port), timeout=60.0)
                try:
                    conn.connect()
                    try:
                        import socket as _sock
                        conn.sock.setsockopt(_sock.IPPROTO_TCP, _sock.TCP_NODELAY, 1)
                    except OSError:
                        pass
                    hdrs = _auth_headers(session, "POST", path_only, pin=pin)
                    hdrs["Content-Type"] = "application/octet-stream"
                    hdrs["Content-Length"] = "0"
                    conn.request("POST", f"{path_only}?{qs}", body=b"", headers=hdrs)
                    resp = conn.getresponse()
                    raw = resp.read()
                    if resp.status >= 400:
                        raise RuntimeError(raw.decode("utf-8", errors="ignore") or f"Upload failed ({resp.status})")
                finally:
                    conn.close()
                with bytes_lock:
                    files_done[0] += 1
                job_store.update_file_progress(transfer_id, rel, 0, status="completed", force_flush=True)
                _report(rel, force=True)
                return

            def _open_keepalive() -> http.client.HTTPConnection:
                c = http.client.HTTPConnection(host, int(port), timeout=120.0)
                c.connect()
                try:
                    import socket as _sock
                    c.sock.setsockopt(_sock.IPPROTO_TCP, _sock.TCP_NODELAY, 1)
                except OSError:
                    pass
                return c

            conn: Optional[http.client.HTTPConnection] = None
            try:
                with abs_path.open("rb") as f:
                    f.seek(offset)
                    cur_offset = offset
                    while cur_offset < size:
                        if cancel_ev.is_set():
                            raise InterruptedError("Cancelled")
                        if pause_ev.is_set():
                            raise _PausedError()
                        plain = f.read(BLOCK_SIZE)
                        if not plain:
                            break
                        is_final = (cur_offset + len(plain)) >= size
                        qs = urllib.parse.urlencode({
                            "relpath": rel,
                            "size": str(size),
                            "offset": str(cur_offset),
                            "final": "1" if is_final else "0",
                            "sha256": sha if is_final else "",
                        })
                        path_only = f"/api/transfer/upload/{remote_tid}"
                        hdrs = _auth_headers(session, "POST", path_only, pin=pin)
                        hdrs["Connection"] = "keep-alive"
                        if use_enc:
                            aad = f"{remote_tid}|{rel}|{cur_offset}".encode("utf-8")
                            nonce_hex, tag_hex, body_bytes = encrypt_block(enc_key, plain, aad=aad)
                            hdrs["Content-Type"] = "application/octet-stream"
                            hdrs["X-CopyFi-Enc"] = "aes256-gcm"
                            hdrs["X-CopyFi-Nonce"] = nonce_hex
                            hdrs["X-CopyFi-Tag"] = tag_hex
                            hdrs["X-CopyFi-PlainLen"] = str(len(plain))
                        else:
                            body_bytes = plain
                            hdrs["Content-Type"] = "application/octet-stream"
                        hdrs["Content-Length"] = str(len(body_bytes))

                        for attempt in range(2):
                            try:
                                if conn is None:
                                    conn = _open_keepalive()
                                conn.request("POST", f"{path_only}?{qs}", body=body_bytes, headers=hdrs)
                                resp = conn.getresponse()
                                raw = resp.read()
                                if resp.status == 423:
                                    raise _PausedError()
                                if resp.status >= 400:
                                    try:
                                        err = json.loads(raw.decode("utf-8")).get("error")
                                    except Exception:
                                        err = raw.decode("utf-8", errors="ignore")
                                    raise RuntimeError(err or "Upload failed")
                                if (resp.getheader("Connection") or "").lower() == "close":
                                    conn.close()
                                    conn = None
                                break
                            except (http.client.HTTPException, ConnectionResetError, BrokenPipeError, OSError):
                                if conn is not None:
                                    try:
                                        conn.close()
                                    except OSError:
                                        pass
                                    conn = None
                                if attempt == 1:
                                    raise

                        cur_offset += len(plain)
                        with bytes_lock:
                            bytes_map[rel] = cur_offset
                        job_store.update_file_progress(
                            transfer_id, rel, cur_offset,
                            status="completed" if is_final else "partial",
                            force_flush=is_final,
                        )
                        _report(rel, force=is_final)
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except OSError:
                        pass

            with bytes_lock:
                files_done[0] += 1
            _report(rel, force=True)

        workers = max(1, min(int(parallel or 1), 6, len(manifest) or 1))
        if workers == 1:
            for item in manifest:
                _upload_one(item)
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
                futs = [ex.submit(_upload_one, item) for item in manifest]
                for fut in concurrent.futures.as_completed(futs):
                    fut.result()

        try:
            _http_json(host, port, "POST", f"/api/transfer/complete/{urllib.parse.quote(remote_tid)}", {}, pin=pin, session=session, timeout=15.0)
        except Exception:
            pass

        elapsed = max(0.001, time.time() - send_start)
        final_bytes = _total_done()
        on_event("done", {
            "transfer_id": transfer_id,
            "status": "completed",
            "bytes_done": final_bytes,
            "total_bytes": total_bytes,
            "files_done": len(manifest),
            "elapsed": elapsed,
            "speed": max(0, final_bytes - start_bytes) / elapsed,
        })
    except _PausedError:
        if remote_tid:
            try:
                _http_json(host, port, "POST", f"/api/transfer/pause/{urllib.parse.quote(remote_tid)}", {}, pin=pin, session=session, timeout=3.0)
            except Exception:
                pass
        on_event("paused", {
            "transfer_id": transfer_id,
            "status": "paused",
            "remote_tid": remote_tid,
            "error": "Paused — click Resume to continue from the exact byte offset",
        })
    except InterruptedError:
        if remote_tid:
            try:
                _http_json(host, port, "POST", f"/api/transfer/cancel/{urllib.parse.quote(remote_tid)}?delete=1", {}, pin=pin, session=session, timeout=3.0)
            except Exception:
                pass
        on_event("done", {"transfer_id": transfer_id, "status": "cancelled", "error": "Cancelled"})
    except Exception as exc:
        # Mark interrupted/resumable if remote accepted the job so user can resume after network/power drop!
        status = "interrupted" if remote_tid else "failed"
        on_event("paused" if remote_tid else "done", {
            "transfer_id": transfer_id,
            "status": status,
            "remote_tid": remote_tid,
            "error": str(exc),
        })


class _PausedError(Exception):
    pass


def list_remote_shares(host: str, port: int, pin: str = "", session: Optional[dict] = None) -> dict:
    return _http_json(host, port, "GET", "/api/shares", pin=pin, session=session, timeout=8.0)


def browse_remote_share(host: str, port: int, share_id: str, subpath: str = "", pin: str = "", session: Optional[dict] = None) -> dict:
    qs = urllib.parse.urlencode({"path": subpath})
    return _http_json(host, port, "GET", f"/api/shares/{urllib.parse.quote(share_id)}/list?{qs}", pin=pin, session=session, timeout=12.0)


def remote_share_mkdir(host: str, port: int, share_id: str, parent_path: str, name: str, pin: str = "", session: Optional[dict] = None) -> dict:
    return _http_json(
        host, port, "POST", f"/api/shares/{urllib.parse.quote(share_id)}/mkdir",
        {"path": parent_path, "name": name}, pin=pin, session=session, timeout=12.0,
    )


def remote_share_rename(host: str, port: int, share_id: str, item_path: str, new_name: str, pin: str = "", session: Optional[dict] = None) -> dict:
    return _http_json(
        host, port, "POST", f"/api/shares/{urllib.parse.quote(share_id)}/rename",
        {"path": item_path, "new_name": new_name}, pin=pin, session=session, timeout=12.0,
    )


def remote_share_delete(host: str, port: int, share_id: str, item_path: str, pin: str = "", session: Optional[dict] = None) -> dict:
    return _http_json(
        host, port, "POST", f"/api/shares/{urllib.parse.quote(share_id)}/delete",
        {"path": item_path}, pin=pin, session=session, timeout=15.0,
    )


def remote_share_upload_file(host: str, port: int, share_id: str, target_folder: str, local_path: Path, pin: str = "", session: Optional[dict] = None) -> dict:
    qs = urllib.parse.urlencode({"path": target_folder, "name": local_path.name})
    path_only = f"/api/shares/{urllib.parse.quote(share_id)}/upload"
    size = local_path.stat().st_size
    hdrs = _auth_headers(session, "POST", path_only, pin=pin)
    hdrs["Content-Type"] = "application/octet-stream"
    hdrs["Content-Length"] = str(size)
    conn = http.client.HTTPConnection(host, int(port), timeout=180.0)
    try:
        conn.putrequest("POST", f"{path_only}?{qs}")
        for k, v in hdrs.items():
            conn.putheader(k, v)
        conn.endheaders()
        with local_path.open("rb") as f:
            while True:
                chunk = f.read(CHUNK_SIZE)
                if not chunk:
                    break
                conn.send(chunk)
        resp = conn.getresponse()
        raw = resp.read()
        if resp.status >= 400:
            try:
                err = json.loads(raw.decode("utf-8")).get("error")
            except Exception:
                err = raw.decode("utf-8", errors="ignore")
            raise RuntimeError(err or f"Upload failed (HTTP {resp.status})")
        return json.loads(raw.decode("utf-8")) if raw else {"ok": True}
    finally:
        conn.close()


def pull_remote_share(
    job_store,
    transfer_id: str,
    host: str,
    port: int,
    peer_name: str,
    share_id: str,
    subpath: str,
    share_name: str,
    dest_dir: Path,
    conflict_policy: str,
    parallel: int,
    pin: str,
    session: Optional[dict],
    cancel_ev: threading.Event,
    pause_ev: threading.Event,
    on_event: Callable[[str, dict], None],
    resume_files: Optional[List[dict]] = None,
) -> None:
    """Recursively copy a remote shared file, folder, or entire drive with exact HTTP Range Pause & Resume."""
    on_event("start", {
        "transfer_id": transfer_id,
        "direction": "incoming",
        "kind": "pull",
        "transport": "lan",
        "peer_name": peer_name or host,
        "peer_host": host,
        "peer_port": port,
        "dest_dir": str(dest_dir),
        "file_count": len(resume_files) if resume_files else 0,
        "total_bytes": sum(int(f.get("size", 0)) for f in resume_files) if resume_files else 0,
        "bytes_done": sum(int(f.get("bytes_done", 0)) for f in resume_files) if resume_files else 0,
        "speed": 0,
        "eta": 0,
        "status": "scanning" if not resume_files else "active",
        "current_file": "Resuming…" if resume_files else "Listing remote files…",
    })
    try:
        if resume_files:
            files = resume_files
            base_out = dest_dir
        else:
            qs = urllib.parse.urlencode({"path": subpath})
            data = _http_json(host, port, "GET", f"/api/shares/{urllib.parse.quote(share_id)}/walk?{qs}", pin=pin, session=session, timeout=60.0)
            raw_files = data.get("files") or []
            if not raw_files:
                raise RuntimeError("No files found in the selected share path")
            root_folder = sanitize_filename(Path(subpath).name if subpath else share_name, fallback="SharedData")
            base_out = dest_dir / root_folder if len(raw_files) > 1 or data.get("is_dir") else dest_dir
            base_out.mkdir(parents=True, exist_ok=True)
            files = [{**f, "bytes_done": 0, "status": "pending"} for f in raw_files]
            job_store.update(transfer_id, {
                "dest_dir": str(base_out),
                "files": files,
                "file_count": len(files),
                "total_bytes": sum(int(f.get("size", 0)) for f in files),
                "status": "active",
            }, force_flush=True)

        total_bytes = sum(int(f.get("size") or 0) for f in files)
        bytes_lock = threading.Lock()
        bytes_map: Dict[str, int] = {f["rel_path"]: int(f.get("bytes_done", 0)) for f in files}
        files_done = [sum(1 for f in files if f.get("status") in ("completed", "skipped"))]
        start_bytes = sum(bytes_map.values())
        last_emit = [0.0]
        start_ts = time.time()
        last_sample = [start_ts, start_bytes]
        ema_speed = [0.0]

        def _total_done() -> int:
            return sum(bytes_map.values())

        def _report(label: str, force: bool = False) -> None:
            now = time.time()
            if not force and now - last_emit[0] < 0.12:
                return
            last_emit[0] = now
            bd = _total_done()
            dt = now - last_sample[0]
            if dt >= 0.25:
                inst = max(0.0, (bd - last_sample[1]) / dt)
                ema_speed[0] = inst if ema_speed[0] == 0 else (0.65 * ema_speed[0] + 0.35 * inst)
                last_sample[0] = now
                last_sample[1] = bd
            spd = ema_speed[0] if ema_speed[0] > 0 else (max(0, bd - start_bytes) / max(0.001, now - start_ts))
            eta = (total_bytes - bd) / spd if spd > 0 else 0
            on_event("progress", {
                "transfer_id": transfer_id,
                "status": "active",
                "current_file": label,
                "file_index": min(len(files), files_done[0] + 1),
                "file_count": len(files),
                "files_done": files_done[0],
                "bytes_done": bd,
                "total_bytes": total_bytes,
                "speed": spd,
                "eta": max(0, eta),
            })

        def _download_one(finfo: dict) -> None:
            if cancel_ev.is_set():
                raise InterruptedError("Cancelled")
            if pause_ev.is_set():
                raise _PausedError()
            rel = sanitize_relpath(str(finfo.get("rel_path") or finfo.get("name") or "file"))
            remote_path = str(finfo.get("share_path") or rel)
            size = int(finfo.get("size") or 0)
            target, action = resolve_destination_path(base_out, rel, "resume" if conflict_policy == "resume" else conflict_policy)
            if target is None:
                return
            if action == "skip":
                with bytes_lock:
                    bytes_map[rel] = size
                    files_done[0] += 1
                job_store.update_file_progress(transfer_id, rel, size, status="skipped", force_flush=True)
                _report(rel, force=True)
                return

            # Merge / no duplicates: skip if exact file already exists on disk!
            if target.exists() and conflict_policy in ("merge", "resume") and file_matches_existing(target, size):
                with bytes_lock:
                    bytes_map[rel] = size
                    files_done[0] += 1
                job_store.update_file_progress(transfer_id, rel, size, status="completed", force_flush=True)
                _report(f"{rel} (already exists)", force=True)
                return

            part = target.with_name(target.name + ".copyfi.part")
            offset = part.stat().st_size if (part.exists() and conflict_policy in ("merge", "resume", "overwrite")) else 0
            if offset > size:
                offset = 0
            with bytes_lock:
                bytes_map[rel] = offset

            if offset < size or size == 0:
                q = urllib.parse.urlencode({"path": remote_path})
                path_only = f"/api/shares/{urllib.parse.quote(share_id)}/file"
                hdrs = _auth_headers(session, "GET", path_only, pin=pin)
                if offset > 0:
                    hdrs["Range"] = f"bytes={offset}-"
                conn = http.client.HTTPConnection(host, int(port), timeout=120.0)
                try:
                    conn.request("GET", f"{path_only}?{q}", headers=hdrs)
                    resp = conn.getresponse()
                    if resp.status >= 400:
                        raise RuntimeError(f"Failed downloading {rel} (HTTP {resp.status})")
                    if offset > 0 and resp.status == 200:
                        # Server sent whole file from byte 0
                        offset = 0
                        mode = "wb"
                    else:
                        mode = "ab" if offset > 0 else "wb"
                    target.parent.mkdir(parents=True, exist_ok=True)
                    cur = offset
                    with part.open(mode) as out:
                        while True:
                            if cancel_ev.is_set():
                                raise InterruptedError("Cancelled")
                            if pause_ev.is_set():
                                out.flush()
                                os.fsync(out.fileno())
                                job_store.update_file_progress(transfer_id, rel, cur, status="partial", force_flush=True)
                                raise _PausedError()
                            chunk = resp.read(CHUNK_SIZE)
                            if not chunk:
                                break
                            out.write(chunk)
                            cur += len(chunk)
                            with bytes_lock:
                                bytes_map[rel] = cur
                            job_store.update_file_progress(transfer_id, rel, cur, status="partial")
                            _report(rel)
                        out.flush()
                        os.fsync(out.fileno())
                finally:
                    conn.close()

            if part.exists():
                os.replace(part, target)
            with bytes_lock:
                bytes_map[rel] = size
                files_done[0] += 1
            job_store.update_file_progress(transfer_id, rel, size, status="completed", force_flush=True)
            _report(rel, force=True)

        workers = max(1, min(int(parallel or 4), 8, len(files)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
            futs = [ex.submit(_download_one, finfo) for finfo in files]
            for fut in concurrent.futures.as_completed(futs):
                fut.result()

        elapsed = max(0.001, time.time() - start_ts)
        final_bytes = _total_done()
        on_event("done", {
            "transfer_id": transfer_id,
            "status": "completed",
            "bytes_done": final_bytes,
            "total_bytes": total_bytes,
            "files_done": len(files),
            "dest_dir": str(base_out),
            "elapsed": elapsed,
            "speed": max(0, final_bytes - start_bytes) / elapsed,
        })
    except _PausedError:
        on_event("paused", {
            "transfer_id": transfer_id,
            "status": "paused",
            "error": "Paused — click Resume to continue right where it stopped",
        })
    except InterruptedError:
        on_event("done", {"transfer_id": transfer_id, "status": "cancelled", "error": "Cancelled"})
    except Exception as exc:
        on_event("paused", {
            "transfer_id": transfer_id,
            "status": "interrupted",
            "error": str(exc),
        })
