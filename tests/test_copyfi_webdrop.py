"""End-to-end automated test suite for CopyFi Web Drop, ZIP streaming, persistence, approval & APIs."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from copyfi.engine import CopyFiEngine
from copyfi.local_api import LocalControlHandler, LocalControlServer
from copyfi.mdns import _decode_dns_name, build_a_response, sanitize_mdns_label
from copyfi.net_diag import diagnose_lan_access
from copyfi.security_policy import DeviceRefRegistry, LoopbackRequestGuard, RateLimiter, SensitiveDataRedactor
from copyfi.server import LanShareHandler, LanThreadingHTTPServer
from copyfi.single_instance import SingleInstanceGuard
from copyfi.utils import default_config
from copyfi.zip_stream import ZipStoredStream


def _req(url: str, method: str = "GET", body=None, headers=None, timeout: float = 8.0):
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        else:
            data = body
    r = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def _wait_for_item(eng: CopyFiEngine, item_id: str, client_ip: str = "", client_id: str = "", timeout: float = 5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        it = eng.get_web_inbox_item(item_id, client_ip, client_id)
        if it is not None:
            return it
        time.sleep(0.02)
    raise AssertionError(f"Inbox item {item_id} did not appear within {timeout}s")


def test_defaults_and_mdns_and_zipstream() -> None:
    cfg = default_config()
    assert cfg["encrypt_transfers"] is True
    assert cfg["require_handshake"] is True
    assert cfg["verify_checksum"] is True
    assert cfg["require_pin"] is False
    assert cfg["qr_dynamic_enabled"] is False
    assert cfg["qr_embed_pin"] is False
    assert cfg["qr_rotate_seconds"] == 30
    assert cfg["require_web_approval"] is False
    assert cfg["https_enabled"] is False
    assert cfg["mdns_enabled"] is True

    # mDNS packet check
    assert sanitize_mdns_label("HP PC #1") == "hp-pc-1"
    pkt = build_a_response(0x1234, "copyfi.local", "192.168.1.6")
    qname, _ = _decode_dns_name(pkt, 12)
    assert qname == "copyfi.local"

    # ZipStoredStream exact size + testzip() + Range splice
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        f1 = d / "empty.txt"
        f2 = d / "caf\u00e9.txt"
        f3 = d / "blob.bin"
        f1.write_bytes(b"")
        f2.write_text("Hello Unicode ZIP!", encoding="utf-8")
        f3.write_bytes(bytes(range(256)) * 512)
        items = [(f1, "folder/empty.txt"), (f2, "folder/caf\u00e9.txt"), (f3, "folder/sub/blob.bin")]
        zs = ZipStoredStream(items)
        full = b"".join(zs.iter_range(0, zs.total_size - 1))
        assert len(full) == zs.total_size, (len(full), zs.total_size)
        with zipfile.ZipFile(io.BytesIO(full)) as zf:
            assert zf.testzip() is None
            assert zf.read("folder/caf\u00e9.txt").decode("utf-8") == "Hello Unicode ZIP!"
            assert zf.read("folder/empty.txt") == b""
            assert zf.read("folder/sub/blob.bin") == f3.read_bytes()

        # Splice two Range requests in half and verify byte-exact equality
        mid = zs.total_size // 2
        part1 = b"".join(zs.iter_range(0, mid))
        part2 = b"".join(zs.iter_range(mid + 1, zs.total_size - 1))
        assert part1 + part2 == full
        with zipfile.ZipFile(io.BytesIO(part1 + part2)) as zf:
            assert zf.testzip() is None
    print("test_defaults_and_mdns_and_zipstream OK")


def test_security_policy_primitives() -> None:
    redactor = SensitiveDataRedactor()
    sample = "Failed http://192.168.1.6:38526/?pin=123456 on AA:BB:CC:DD:EE:FF \\\\192.168.1.6@38526\\DavWWWRoot\\x TCP 38526 C:\\Users\\Alice\\file AES-256-GCM DH-2048 HMAC-SHA256 SHA-256 DPAPI WebDAV mDNS"
    cleaned = redactor.redact(sample)
    for forbidden in ("192.168.1.6", "38526", "123456", "AA:BB:CC:DD:EE:FF", "Alice", "DavWWWRoot", "AES-256-GCM", "DH-2048", "HMAC-SHA256", "SHA-256", "DPAPI", "WebDAV", "mDNS"):
        assert forbidden not in cleaned, (forbidden, cleaned)

    # UI files must maintain pure abstraction (no crypto/protocol/tool names or raw IP/port leaks)
    import re
    ui_forbidden = re.compile(
        r"\b(?:AES-?256(?:-GCM)?|AES-?GCM|HMAC(?:-SHA256)?|SHA-?256|DH-?2048|PBKDF2|DPAPI|STARTTLS|SSL\s*/\s*TLS|OpenSSL|WebDAV|mDNS|RFCOMM|chkdsk|oscdimg|winre\.wim|DISM|IMAPI2|sqlcmd|PhysicalDrive)\b|\b192\.168\.\d+\.\d+\b|\b3852[56]\b",
        re.IGNORECASE,
    )
    for fname in ("index.html", "app.js", "webdrop.html", "webdrop.js"):
        txt = (ROOT / "copyfi" / "web" / fname).read_text(encoding="utf-8")
        # Ignore internal comments, route paths, and backend enum values; inspect all user-facing strings & markup
        if fname.endswith(".js"):
            txt = re.sub(r"//.*", "", txt)
            txt = txt.replace('"/api/open/webdav"', '""').replace('"starttls"', '""')
        else:
            txt = txt.replace('value="starttls"', "")
        m = ui_forbidden.search(txt)
        assert m is None, f"Leaked technical term '{m.group(0)}' in {fname}"

    # SingleInstanceGuard prevents duplicates and delivers authenticated wake signal
    with tempfile.TemporaryDirectory() as tmp:
        woke = threading.Event()
        g1 = SingleInstanceGuard(state_dir=Path(tmp))
        g1.MUTEX_NAME = f"Local\\CopyFi_Test_Mutex_{time.time_ns()}"
        assert g1.acquire(on_activate=woke.set) is True
        g2 = SingleInstanceGuard(state_dir=Path(tmp))
        g2.MUTEX_NAME = g1.MUTEX_NAME
        assert g2.acquire() is False
        assert woke.wait(timeout=2.0) is True
        g1.release()
        g3 = SingleInstanceGuard(state_dir=Path(tmp))
        g3.MUTEX_NAME = g1.MUTEX_NAME
        assert g3.acquire() is True
        g3.release()

    limiter = RateLimiter(max_attempts=5, window_seconds=60.0, lockout_seconds=60.0)
    for i in range(4):
        ok, _ = limiter.check("k")
        assert ok is True
        locked, _ = limiter.record_failure("k")
        assert locked is False
    locked, retry = limiter.record_failure("k")
    assert locked is True and retry >= 1
    ok, retry2 = limiter.check("k")
    assert ok is False and retry2 >= 1
    limiter.record_success("k")
    assert limiter.check("k")[0] is True

    reg = DeviceRefRegistry()
    ref1 = reg.register("peer:abc", {"ip": "10.0.0.5", "port": 38526})
    ref2 = reg.register("peer:abc", {"ip": "10.0.0.6", "port": 38526})
    assert ref1 == ref2 and ref1.startswith("dref_")
    assert reg.resolve(ref1)["ip"] == "10.0.0.6"
    assert reg.resolve("dref_missing") is None

    guard = LoopbackRequestGuard(12345)
    assert guard.validate_host("127.0.0.1:12345") is True
    assert guard.validate_host("evil.example:12345") is False
    assert guard.validate_origin("http://127.0.0.1:12345") is True
    assert guard.validate_origin("http://evil.example") is False
    assert guard.validate_csrf(guard.csrf_token) is True
    assert guard.validate_csrf("wrong") is False
    print("test_security_policy_primitives OK")


def test_end_to_end_server() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        data_dir = root / "data"
        recv_dir = root / "recv"
        src_dir = root / "src_folder"
        sub_dir = src_dir / "nested"
        sub_dir.mkdir(parents=True)
        share_rw = root / "share_rw"
        share_rw.mkdir()
        share_ro = root / "share_ro"
        share_ro.mkdir()
        (src_dir / "hello.txt").write_text("Hello Android & iOS!", encoding="utf-8")
        (sub_dir / "caf\u00e9-note.txt").write_text("Nested unicode file ok", encoding="utf-8")
        (sub_dir / "data.bin").write_bytes(b"0123456789ABCDEF" * 1024)
        (share_ro / "readonly.txt").write_text("ro", encoding="utf-8")

        eng = CopyFiEngine()
        eng.reinit_storage(data_dir)
        eng.config.update({
            "receive_dir": str(recv_dir),
            "require_dest_confirm": False,
            "auto_accept": True,
            "require_pin": False,
            "require_web_approval": False,
        })

        lan = LanThreadingHTTPServer(("127.0.0.1", 0), LanShareHandler, eng)
        lan_port = lan.server_address[1]
        threading.Thread(target=lan.serve_forever, daemon=True).start()

        loc = LocalControlServer(("127.0.0.1", 0), LocalControlHandler, eng)
        loc_port = loc.server_address[1]
        threading.Thread(target=loc.serve_forever, daemon=True).start()

        lan_base = f"http://127.0.0.1:{lan_port}"
        loc_base = f"http://127.0.0.1:{loc_port}"
        loc_hdrs = {"X-CopyFi-Token": loc.session_token}
        phone_hdrs = {
            "X-CopyFi-Client": "Omkar%20iPhone",
            "X-CopyFi-Client-Id": "cid-test-ios-1",
            "User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)",
        }

        try:
            # 1. Static files, no-store headers, strict CSP, meta ui_version (zero inline script)
            code, hdrs, html_raw = _req(f"{lan_base}/", headers=phone_hdrs)
            assert code == 200 and b'name="copyfi-ui-ver"' in html_raw and b"/webdrop.js?v=" in html_raw
            assert b"__COPYFI_UI_VER__" not in html_raw
            assert b"<script>" not in html_raw
            assert "no-store" in hdrs.get("Cache-Control", "")
            assert "script-src 'self'" in hdrs.get("Content-Security-Policy", "")
            assert hdrs.get("X-Content-Type-Options") == "nosniff"
            assert hdrs.get("X-Frame-Options") == "DENY"
            assert hdrs.get("Referrer-Policy") == "no-referrer"
            assert hdrs.get("Cross-Origin-Resource-Policy") == "same-origin"
            assert hdrs.get("Access-Control-Allow-Origin") != "*"

            ocode, ohdrs, _ = _req(f"{lan_base}/api/web/info", method="OPTIONS", headers=phone_hdrs)
            assert ocode == 204 and "Access-Control-Allow-Origin" not in ohdrs

            for p, marker in [
                ("/webdrop.css", b".mode-switch"),
                ("/webdrop.js", b"PARALLEL_CHUNKS"),
                ("/manifest.webmanifest", b"CopyFi Web Drop"),
            ]:
                c, h, r = _req(f"{lan_base}{p}", headers=phone_hdrs)
                assert c == 200 and marker in r and "no-store" in h.get("Cache-Control", "")

            # Browser /api/info and /api/web/info must omit sensitive identifiers
            for ep in ("/api/web/info", "/api/info"):
                c, _, raw = _req(f"{lan_base}{ep}", headers=phone_hdrs)
                assert c == 200
                info = json.loads(raw)
                assert info["ui_version"].encode("utf-8") in html_raw
                assert "https_active" in info
                for leaked_key in ("host", "share_port", "device_id", "bt_addr", "mdns_host", "mdns_url", "pin_code"):
                    assert leaked_key not in info, (ep, leaked_key, info)

            # CopyFi desktop UA on /api/info still supports LAN discovery protocol
            c, _, raw = _req(f"{lan_base}/api/info", headers={"User-Agent": "CopyFi/1.0.0"})
            assert c == 200
            disco = json.loads(raw)
            assert "host" in disco and "share_port" in disco and "device_id" in disco

            # Desktop index.html CSP + meta tags (zero inline script) & CSRF / Origin / Host guards
            dc, dh, dhtml = _req(f"{loc_base}/")
            assert dc == 200 and b'name="copyfi-ui-ver"' in dhtml and b'name="copyfi-csrf"' in dhtml
            assert b"<script>" not in dhtml
            assert "script-src 'self'" in dh.get("Content-Security-Policy", "")
            assert _req(f"{loc_base}/api/logs/clear", method="POST", body={})[0] == 403  # missing CSRF token
            assert _req(f"{loc_base}/api/logs/clear", method="POST", body={}, headers={**loc_hdrs, "Origin": "http://evil.example"})[0] == 403
            assert _req(f"{loc_base}/api/state", headers={"Host": "evil.example"})[0] == 403

            # /api/state and /api/qr/meta must omit sensitive network & secret fields
            sc, _, sraw = _req(f"{loc_base}/api/state")
            assert sc == 200
            st_obj = json.loads(sraw)
            for secret_k in ("pin_code", "bind_interface"):
                assert secret_k not in st_obj["config"], secret_k
            assert "data_dir" not in st_obj["system"]
            for net_k in ("primary_ip", "share_port", "web_url", "webdav_url", "webdav_linux", "mdns_url", "last_scan_subnet"):
                assert net_k not in st_obj["network"], net_k
            qc, _, qraw = _req(f"{loc_base}/api/qr/meta")
            assert qc == 200
            q_obj = json.loads(qraw)
            assert "url" not in q_obj and "token" not in q_obj and "<svg" in q_obj.get("svg", "")

            # PIN verification sets HttpOnly; SameSite=Strict cookie & rate-limits brute force
            eng.config.update({"require_pin": True, "pin_code": "654321"})
            pc, ph, _ = _req(f"{lan_base}/api/pin/verify", method="POST", body={"pin": "654321"}, headers=phone_hdrs)
            assert pc == 200
            set_cookie = ph.get("Set-Cookie", "")
            assert "HttpOnly" in set_cookie and "SameSite=Strict" in set_cookie
            for _ in range(5):
                fc, fh, _ = _req(f"{lan_base}/api/pin/verify", method="POST", body={"pin": "000000"}, headers=phone_hdrs)
            assert fc == 429 and int(fh.get("Retry-After", "0")) >= 1
            lan.pin_limiter.record_success("127.0.0.1")
            eng.config.update({"require_pin": False})

            # 2. SSE live events check
            sse_events = []
            sse_done = threading.Event()

            def _sse_reader():
                rq = urllib.request.Request(f"{lan_base}/api/web/events?cid=cid-test-ios-1", headers=phone_hdrs)
                with urllib.request.urlopen(rq, timeout=8) as resp:
                    cur_ev = None
                    for _ in range(50):
                        line = resp.readline().decode("utf-8", errors="replace").strip()
                        if not line:
                            continue
                        if line.startswith("event: "):
                            cur_ev = line[7:]
                        elif line.startswith("data: ") and cur_ev:
                            sse_events.append((cur_ev, json.loads(line[6:])))
                            if cur_ev == "shares_updated":
                                sse_done.set()
                                return

            threading.Thread(target=_sse_reader, daemon=True).start()
            time.sleep(0.2)

            # 3. Background PC->Phone folder push returns immediately with scanning status
            code, _, raw = _req(f"{loc_base}/api/webclient/send", method="POST", body={
                "target_ip": "127.0.0.1",
                "client_id": "cid-test-ios-1",
                "target_name": "Omkar iPhone",
                "paths": [str(src_dir)],
                "message": "Trip photos",
            }, headers=loc_hdrs)
            assert code == 200
            sent = json.loads(raw)
            assert sent["status"] == "scanning"
            item_id = sent["item_id"]
            _wait_for_item(eng, item_id, "127.0.0.1", "cid-test-ios-1")

            # Verify no abs_path leaked
            code, _, raw = _req(f"{lan_base}/api/web/inbox?cid=cid-test-ios-1", headers=phone_hdrs)
            assert code == 200 and b"abs_path" not in raw

            # 4. ETag / 304 caching on inline preview + Range probe do NOT prematurely complete
            rel_bin = urllib.parse.quote("src_folder/nested/data.bin")
            code, hdrs, raw = _req(f"{lan_base}/api/web/inbox/{item_id}/file?rel={rel_bin}&cid=cid-test-ios-1", headers={**phone_hdrs, "Range": "bytes=0-4"})
            assert code == 206 and raw == b"01234"
            code, hdrs, raw = _req(f"{lan_base}/api/web/inbox/{item_id}/file?rel={rel_bin}&inline=1&cid=cid-test-ios-1", headers=phone_hdrs)
            assert code == 200 and "inline;" in hdrs.get("Content-Disposition", "")
            etag = hdrs.get("ETag", "")
            assert etag
            code304, _, _ = _req(f"{lan_base}/api/web/inbox/{item_id}/file?rel={rel_bin}&inline=1&cid=cid-test-ios-1", headers={**phone_hdrs, "If-None-Match": etag})
            assert code304 == 304
            assert eng.get_web_inbox_item(item_id, "127.0.0.1", "cid-test-ios-1")["status"] != "completed"

            # 5. HEAD & exact Content-Length & Range resume on ZIP download
            zip_url = f"{lan_base}/api/web/inbox/{item_id}/zip?cid=cid-test-ios-1"
            hcode, hhdrs, _ = _req(zip_url, method="HEAD", headers=phone_hdrs)
            assert hcode == 200 and int(hhdrs.get("Content-Length", "0")) > 100
            assert hhdrs.get("Accept-Ranges") == "bytes"
            total_zip = int(hhdrs["Content-Length"])
            zmid = total_zip // 2
            c1, _, zp1 = _req(zip_url, headers={**phone_hdrs, "Range": f"bytes=0-{zmid}"})
            c2, _, zp2 = _req(zip_url, headers={**phone_hdrs, "Range": f"bytes={zmid + 1}-{total_zip - 1}"})
            assert c1 == 206 and c2 == 206 and len(zp1) + len(zp2) == total_zip
            with zipfile.ZipFile(io.BytesIO(zp1 + zp2)) as zf:
                assert zf.testzip() is None
                assert len(zf.namelist()) == 3

            # Full ZIP download marks transfer completed
            code, _, zfull = _req(zip_url, headers=phone_hdrs)
            assert code == 200 and len(zfull) == total_zip
            assert eng.get_web_inbox_item(item_id, "127.0.0.1", "cid-test-ios-1")["status"] == "completed"

            # 6. Persistence across engine restart (pending text push survives!)
            code, _, raw = _req(f"{loc_base}/api/webclient/send_clipboard", method="POST", body={"target_ip": "*", "text": "https://copyfi.local/persist"}, headers=loc_hdrs)
            txt_id = json.loads(raw)["item_id"]
            eng2 = CopyFiEngine()
            eng2.reinit_storage(data_dir)
            reloaded = eng2.list_web_inbox_for_client("127.0.0.1", "cid-test-ios-1")
            assert any(x["id"] == txt_id and x["text"] == "https://copyfi.local/persist" for x in reloaded)
            eng.decide_web_inbox_item(txt_id, "dismiss", "127.0.0.1", "cid-test-ios-1")

            # 7. Rename trusted phone persisted across IP change + instant SSE disconnect detection
            code, _, _ = _req(f"{loc_base}/api/webclient/rename", method="POST", body={"client_id": "cid-test-ios-1", "custom_name": "Omkar Main iPhone"}, headers=loc_hdrs)
            assert code == 200
            eng.record_web_client("192.168.1.99", name="iPhone", user_agent="iPhone", client_id="cid-test-ios-1")
            assert any(c["name"] == "Omkar Main iPhone" for c in eng.list_web_clients() if c["ip"] == "192.168.1.99")
            eng.register_web_sse("192.168.1.99", "cid-test-ios-1")
            eng.unregister_web_sse("192.168.1.99", "cid-test-ios-1", grace_seconds=0.25)
            time.sleep(0.5)
            assert all(c["ip"] != "192.168.1.99" for c in eng.list_web_clients())

            # 8. RW share nested folder upload + RO 403 + SSE shares_updated
            s_rw = eng.add_share(str(share_rw), name="DropRW", access="full")
            s_ro = eng.add_share(str(share_ro), name="DropRO", access="read")
            assert sse_done.wait(timeout=4), sse_events
            ev_names = [e[0] for e in sse_events]
            assert "hello" in ev_names and "inbox_item" in ev_names and "shares_updated" in ev_names

            up_q = urllib.parse.urlencode({"path": "", "relpath": "Trip/Day1/photo.txt", "name": "photo.txt"})
            assert _req(f"{lan_base}/api/shares/{s_rw['id']}/upload?{up_q}", method="POST", body=b"photo", headers=phone_hdrs)[0] == 200
            assert (share_rw / "Trip" / "Day1" / "photo.txt").read_bytes() == b"photo"
            assert _req(f"{lan_base}/api/shares/{s_ro['id']}/upload?{up_q}", method="POST", body=b"no", headers=phone_hdrs)[0] == 403

            # 9. Parallel out-of-order chunk upload (chunk 2 -> chunk 0 -> chunk 1)
            payload = b"0" * 1000 + b"1" * 1000 + b"2" * 500
            code, _, raw = _req(f"{lan_base}/api/transfer/offer", method="POST", body={
                "sender_name": "Omkar iPhone",
                "via_web": True,
                "files": [{"name": "par.bin", "rel_path": "Parallel/par.bin", "size": len(payload)}],
                "total_bytes": len(payload),
            }, headers=phone_hdrs)
            tid = json.loads(raw)["transfer_id"]
            for off, data_chunk, fin in [(2000, b"2" * 500, "1"), (0, b"0" * 1000, "0"), (1000, b"1" * 1000, "0")]:
                qp = urllib.parse.urlencode({"relpath": "Parallel/par.bin", "size": str(len(payload)), "offset": str(off), "final": fin, "parallel": "1"})
                c, _, r = _req(f"{lan_base}/api/transfer/upload/{tid}?{qp}", method="POST", body=data_chunk, headers={**phone_hdrs, "Content-Type": "application/octet-stream"})
                assert c == 200, (c, r)
            assert _req(f"{lan_base}/api/transfer/complete/{tid}", method="POST", body={}, headers=phone_hdrs)[0] == 200
            assert (recv_dir / "Parallel" / "par.bin").read_bytes() == payload

            # 10. Optional one-tap phone approval gate
            eng.config.update({"require_web_approval": True})
            stranger_hdrs = {"X-CopyFi-Client": "Guest", "X-CopyFi-Client-Id": "cid-guest-9", "User-Agent": "Android"}
            code, _, raw = _req(f"{lan_base}/api/shares?cid=cid-guest-9", headers=stranger_hdrs)
            assert code == 403 and json.loads(raw).get("approval_required") is True
            assert _req(f"{loc_base}/api/webclient/approval/decide", method="POST", body={"client_id": "cid-guest-9", "approved": True, "trust": True}, headers=loc_hdrs)[0] == 200
            assert _req(f"{lan_base}/api/shares?cid=cid-guest-9", headers=stranger_hdrs)[0] == 200
            eng.config.update({"require_web_approval": False})

            # 11. Share All Drives duplicate route bug check & net_diag redaction
            diag = diagnose_lan_access(lan_port, 38525)
            assert diag["ok"] is True
            assert "share_port" not in diag and "discovery_port" not in diag

            # Verify no duplicate /api/shares/all_drives handler left in local_api.py
            local_src = (ROOT / "copyfi" / "local_api.py").read_text(encoding="utf-8")
            assert local_src.count('if path == "/api/shares/all_drives":') == 1

            print("test_end_to_end_server OK")
        finally:
            lan.shutdown()
            lan.server_close()
            loc.shutdown()
            loc.server_close()


if __name__ == "__main__":
    test_defaults_and_mdns_and_zipstream()
    test_security_policy_primitives()
    test_end_to_end_server()
    print("\nALL_TESTS_PASSED")
