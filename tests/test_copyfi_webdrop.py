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
from copyfi.server import LanShareHandler, LanThreadingHTTPServer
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
        phone_hdrs = {
            "X-CopyFi-Client": "Omkar%20iPhone",
            "X-CopyFi-Client-Id": "cid-test-ios-1",
            "User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)",
        }

        try:
            # 1. Static files, no-store headers, ui_version injection
            code, hdrs, html_raw = _req(f"{lan_base}/", headers=phone_hdrs)
            assert code == 200 and b"__COPYFI_UI_VER__" in html_raw and b"/webdrop.js?v=" in html_raw
            assert "no-store" in hdrs.get("Cache-Control", "")
            for p, marker in [
                ("/webdrop.css", b".mode-switch"),
                ("/webdrop.js", b"PARALLEL_CHUNKS"),
                ("/manifest.webmanifest", b"CopyFi Web Drop"),
            ]:
                c, h, r = _req(f"{lan_base}{p}", headers=phone_hdrs)
                assert c == 200 and marker in r and "no-store" in h.get("Cache-Control", "")
            info = json.loads(_req(f"{lan_base}/api/info", headers=phone_hdrs)[2])
            assert info["ui_version"].encode("utf-8") in html_raw
            assert "mdns_host" in info and "https_active" in info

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
            })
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
            code, _, raw = _req(f"{loc_base}/api/webclient/send_clipboard", method="POST", body={"target_ip": "*", "text": "https://copyfi.local/persist"})
            txt_id = json.loads(raw)["item_id"]
            eng2 = CopyFiEngine()
            eng2.reinit_storage(data_dir)
            reloaded = eng2.list_web_inbox_for_client("127.0.0.1", "cid-test-ios-1")
            assert any(x["id"] == txt_id and x["text"] == "https://copyfi.local/persist" for x in reloaded)
            eng.decide_web_inbox_item(txt_id, "dismiss", "127.0.0.1", "cid-test-ios-1")

            # 7. Rename trusted phone persisted across IP change
            code, _, _ = _req(f"{loc_base}/api/webclient/rename", method="POST", body={"client_id": "cid-test-ios-1", "custom_name": "Omkar Main iPhone"})
            assert code == 200
            eng.record_web_client("192.168.1.99", name="iPhone", user_agent="iPhone", client_id="cid-test-ios-1")
            assert any(c["name"] == "Omkar Main iPhone" for c in eng.list_web_clients() if c["ip"] == "192.168.1.99")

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
            assert _req(f"{loc_base}/api/webclient/approval/decide", method="POST", body={"client_id": "cid-guest-9", "approved": True, "trust": True})[0] == 200
            assert _req(f"{lan_base}/api/shares?cid=cid-guest-9", headers=stranger_hdrs)[0] == 200
            eng.config.update({"require_web_approval": False})

            # 11. Share All Drives duplicate route bug check (ensure access param respected via unit check)
            diag = diagnose_lan_access(lan_port, 38525)
            assert diag["ok"] is True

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
    test_end_to_end_server()
    print("\nALL_TESTS_PASSED")
