"""CopyFi v1.0.0 — Portable & Installed Wi-Fi, LAN & Bluetooth Disk & File Transfer."""

from __future__ import annotations

import argparse
import subprocess
import threading
import time
import webbrowser
from pathlib import Path

from copyfi import APP_NAME, APP_VERSION
from copyfi.engine import CopyFiEngine
from copyfi.local_api import LocalControlHandler, LocalControlServer
from copyfi.single_instance import SingleInstanceGuard
from copyfi.tray import SystemTrayManager
from copyfi.utils import get_resource_dir


def _find_icon() -> Path | None:
    res = get_resource_dir()
    for cand in (res / "assets" / "copyfi.ico", res.parent / "assets" / "copyfi.ico"):
        if cand.exists():
            return cand
    return None


def _open_app_browser_fallback(url: str) -> None:
    for candidate in (
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    ):
        if Path(candidate).exists():
            try:
                subprocess.Popen([candidate, f"--app={url}", "--window-size=1180,760"])
                return
            except OSError:
                pass
    webbrowser.open(url)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=f"{APP_NAME} v{APP_VERSION} — Wi-Fi, LAN & Bluetooth Disk & File Transfer")
    parser.add_argument("--headless", action="store_true", help="Run CopyFi server in background without a desktop window")
    parser.add_argument("--browser", action="store_true", help="Open CopyFi UI in browser app mode instead of WebView")
    parser.add_argument("--minimized", action="store_true", help="Start hidden in the Windows system tray")
    parser.add_argument("--port", type=int, default=0, help="Override LAN/WebDAV share port for this session")
    parser.add_argument("--run-definition", type=str, default="", help="Execute a saved backup definition headlessly and exit")
    args = parser.parse_args(argv)

    # Scheduled headless backup jobs run independently; interactive/daemon mode enforces single instance.
    guard: SingleInstanceGuard | None = None
    if not args.run_definition:
        guard = SingleInstanceGuard()
        if not guard.acquire():
            return 0

    engine = CopyFiEngine()
    if args.run_definition:
        done_ev = threading.Event()
        result = {"ok": False, "status": "failed"}

        def _watch(kind: str, data: dict) -> None:
            if kind == "done" and str(data.get("transfer_id") or "").startswith("img-"):
                result["ok"] = data.get("status") == "completed"
                result["status"] = str(data.get("status") or "failed")
                result["error"] = str(data.get("error") or "")
                done_ev.set()

        orig_cb = engine.imager._on_event
        engine.imager._on_event = lambda k, d: (orig_cb(k, d), _watch(k, d))
        try:
            engine.imager.run_definition(args.run_definition)
            done_ev.wait(timeout=6 * 3600)
            print(f"{APP_NAME} backup {args.run_definition}: {result['status']} {result.get('error', '')}".strip())
            return 0 if result["ok"] else 1
        except Exception as exc:
            print(f"{APP_NAME} backup failed: {engine.redactor.sanitize_error(exc)}")
            return 1

    if args.port and 1024 <= args.port <= 65535:
        engine.config.update({"share_port": args.port})
    engine.start()

    window_ref = {"win": None, "allow_exit": False, "hidden_notified": False}
    tray_ref = {"tray": None}

    def dialog_provider(kind: str, title: str = "CopyFi"):
        win = window_ref["win"]
        if win is None:
            return None
        try:
            import webview
            if kind == "files":
                dlg_type = getattr(webview, "FileDialog", None)
                mode = dlg_type.OPEN if dlg_type else webview.OPEN_DIALOG
                res = win.create_file_dialog(mode, allow_multiple=True)
                return list(res) if res else []
            if kind == "folder":
                dlg_type = getattr(webview, "FileDialog", None)
                mode = dlg_type.FOLDER if dlg_type else webview.FOLDER_DIALOG
                res = win.create_file_dialog(mode, allow_multiple=False)
                return res[0] if res else ""
        except Exception:
            return None
        return None

    def show_window() -> None:
        win = window_ref["win"]
        if win is not None:
            try:
                win.show()
                win.restore()
                if hasattr(win, "on_top"):
                    win.on_top = True
                    threading.Timer(0.25, lambda: setattr(win, "on_top", False)).start()
            except Exception:
                pass

    if guard is not None:
        guard.set_activate_callback(show_window)

    def quit_app() -> None:
        window_ref["allow_exit"] = True
        win = window_ref["win"]
        if win is not None:
            try:
                win.destroy()
            except Exception:
                pass
        tray = tray_ref["tray"]
        if tray is not None:
            tray.stop()

    engine.set_exit_handler(quit_app)

    local_server = LocalControlServer(("127.0.0.1", 0), LocalControlHandler, engine, dialog_provider=dialog_provider)
    ui_port = local_server.server_address[1]
    ui_url = f"http://127.0.0.1:{ui_port}/"
    threading.Thread(target=local_server.serve_forever, name="copyfi-local-ui", daemon=True).start()

    try:
        if args.headless:
            print(f"{APP_NAME} v{APP_VERSION} running (background mode)")
            while True:
                time.sleep(1.0)

        if not args.browser:
            try:
                import webview

                tray = SystemTrayManager(
                    icon_path=_find_icon(),
                    tooltip=f"{APP_NAME} v{APP_VERSION} — Running in background",
                    on_show=show_window,
                    on_exit=quit_app,
                    on_open_recv=lambda: engine.open_path(engine.get_effective_receive_dir()),
                    on_pause_all=lambda: engine.pause_all_transfers(),
                    on_resume_all=lambda: engine.resume_all_transfers(),
                )
                tray_active = tray.start()
                tray_ref["tray"] = tray
                if tray_active:
                    engine.set_desktop_notifier(lambda t, m, lvl="info": tray.notify(t, m, level=lvl))

                win = webview.create_window(
                    title=f"{APP_NAME} v{APP_VERSION}",
                    url=ui_url,
                    width=1180,
                    height=760,
                    min_size=(820, 560),
                    hidden=bool(args.minimized and tray_active),
                    confirm_close=False,
                    text_select=True,
                )
                window_ref["win"] = win

                def on_closing():
                    if window_ref["allow_exit"]:
                        return True
                    if tray_active and engine.config.get("run_in_background", True):
                        try:
                            win.hide()
                        except Exception:
                            return True
                        if not window_ref["hidden_notified"]:
                            window_ref["hidden_notified"] = True
                            tray.notify(
                                "CopyFi is running in background",
                                "Active transfers and shared drives remain online. Right-click the tray icon to Exit.",
                                "info",
                            )
                        return False
                    return True

                win.events.closing += on_closing
                webview.start(debug=False)
                return 0
            except Exception as exc:
                print(f"[CopyFi] WebView unavailable ({exc}); falling back to browser mode.")

        _open_app_browser_fallback(ui_url)
        print(f"{APP_NAME} v{APP_VERSION} running in browser app mode. Press Ctrl+C to quit.")
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        pass
    finally:
        tray = tray_ref["tray"]
        if tray is not None:
            tray.stop()
        engine.stop()
        try:
            local_server.shutdown()
            local_server.server_close()
        except OSError:
            pass
        if guard is not None:
            guard.release()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
