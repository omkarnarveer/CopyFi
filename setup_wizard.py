"""CopyFi v2.0 Production Windows Setup Installer & Uninstaller Wizard.

Bundles CopyFi.exe, copyfi.ico, and README.md inside the setup payload.
Installs per-user to %LocalAppData%\\Programs\\CopyFi (or user-selected path), creates Desktop
and Start Menu shortcuts, registers Windows Apps & Features Uninstall entry, and supports
--uninstall (also copied into the install folder as Uninstall-CopyFi.exe).
"""

from __future__ import annotations

import argparse
import ctypes
import http.server
import json
import os
import shutil
import subprocess
import sys
import threading
import urllib.parse
import winreg
from pathlib import Path

APP_NAME = "CopyFi"
APP_VERSION = "1.0.0"
APP_PUBLISHER = "CopyFi Portable"
UNINSTALL_REG_PATH = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\CopyFi"
CREATE_NO_WINDOW = 0x08000000


def _resource_dir() -> Path:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)  # type: ignore[attr-defined]
    return Path(__file__).resolve().parent


def _default_install_dir() -> str:
    local = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    return str(Path(local) / "Programs" / APP_NAME)


def _create_shortcut(lnk_path: Path, target_exe: Path, work_dir: Path, icon_path: Path, desc: str) -> None:
    lnk_path.parent.mkdir(parents=True, exist_ok=True)
    ps = (
        f"$s=(New-Object -COM WScript.Shell).CreateShortcut('{str(lnk_path).replace(chr(39), chr(39)*2)}');"
        f"$s.TargetPath='{str(target_exe).replace(chr(39), chr(39)*2)}';"
        f"$s.WorkingDirectory='{str(work_dir).replace(chr(39), chr(39)*2)}';"
        f"$s.IconLocation='{str(icon_path).replace(chr(39), chr(39)*2)}';"
        f"$s.Description='{desc.replace(chr(39), chr(39)*2)}';"
        f"$s.Save()"
    )
    subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps],
        capture_output=True,
        creationflags=CREATE_NO_WINDOW,
        timeout=15,
    )


def _desktop_shortcut_path() -> Path:
    return Path.home() / "Desktop" / f"{APP_NAME}.lnk"


def _start_menu_shortcut_path() -> Path:
    appdata = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
    return Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / APP_NAME / f"{APP_NAME}.lnk"


def _uninstall_shortcut_path() -> Path:
    appdata = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
    return Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / APP_NAME / f"Uninstall {APP_NAME}.lnk"


def perform_install(install_dir_str: str, desktop_sc: bool, start_menu_sc: bool, firewall_rule: bool) -> dict:
    install_dir = Path(install_dir_str).resolve()
    install_dir.mkdir(parents=True, exist_ok=True)
    res = _resource_dir()

    src_exe = res / "payload" / "CopyFi.exe"
    src_ico = res / "payload" / "copyfi.ico"
    src_readme = res / "payload" / "README.md"
    if not src_exe.exists():
        raise FileNotFoundError(f"Setup payload missing: {src_exe}")

    # Stop any running CopyFi before overwriting
    subprocess.run(["taskkill", "/F", "/IM", "CopyFi.exe"], capture_output=True, creationflags=CREATE_NO_WINDOW)

    dst_exe = install_dir / "CopyFi.exe"
    dst_ico = install_dir / "copyfi.ico"
    dst_readme = install_dir / "README.md"
    dst_uninst = install_dir / "Uninstall-CopyFi.exe"

    shutil.copy2(src_exe, dst_exe)
    if src_ico.exists():
        shutil.copy2(src_ico, dst_ico)
    if src_readme.exists():
        shutil.copy2(src_readme, dst_readme)
    # Copy self as uninstaller if running frozen
    if getattr(sys, "frozen", False):
        shutil.copy2(sys.executable, dst_uninst)

    icon_for_lnk = dst_ico if dst_ico.exists() else dst_exe
    if desktop_sc:
        _create_shortcut(_desktop_shortcut_path(), dst_exe, install_dir, icon_for_lnk, "CopyFi — Wi-Fi, LAN & Bluetooth Disk & File Transfer")
    if start_menu_sc:
        _create_shortcut(_start_menu_shortcut_path(), dst_exe, install_dir, icon_for_lnk, "CopyFi — Wi-Fi, LAN & Bluetooth Disk & File Transfer")
        if dst_uninst.exists():
            _create_shortcut(_uninstall_shortcut_path(), dst_uninst, install_dir, icon_for_lnk, "Uninstall CopyFi")

    # Register Windows Add/Remove Programs (HKCU — clean per-user install, zero admin required)
    size_kb = max(1, dst_exe.stat().st_size // 1024)
    uninst_cmd = f'"{dst_uninst}" --uninstall' if dst_uninst.exists() else f'cmd.exe /c rmdir /s /q "{install_dir}"'
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, UNINSTALL_REG_PATH) as key:
        winreg.SetValueEx(key, "DisplayName", 0, winreg.REG_SZ, APP_NAME)
        winreg.SetValueEx(key, "DisplayVersion", 0, winreg.REG_SZ, APP_VERSION)
        winreg.SetValueEx(key, "Publisher", 0, winreg.REG_SZ, APP_PUBLISHER)
        winreg.SetValueEx(key, "InstallLocation", 0, winreg.REG_SZ, str(install_dir))
        winreg.SetValueEx(key, "DisplayIcon", 0, winreg.REG_SZ, str(icon_for_lnk))
        winreg.SetValueEx(key, "UninstallString", 0, winreg.REG_SZ, uninst_cmd)
        winreg.SetValueEx(key, "EstimatedSize", 0, winreg.REG_DWORD, size_kb)
        winreg.SetValueEx(key, "NoModify", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(key, "NoRepair", 0, winreg.REG_DWORD, 1)

    if firewall_rule:
        cmd = (
            'netsh advfirewall firewall delete rule name="CopyFi LAN" >nul 2>&1 & '
            'netsh advfirewall firewall delete rule name="CopyFi Discovery" >nul 2>&1 & '
            'netsh advfirewall firewall add rule name="CopyFi LAN" dir=in action=allow protocol=TCP localport=38526 profile=any & '
            'netsh advfirewall firewall add rule name="CopyFi Discovery" dir=in action=allow protocol=UDP localport=38525 profile=any'
        )
        ctypes.windll.shell32.ShellExecuteW(None, "runas", "cmd.exe", f"/c {cmd}", None, 0)

    return {"ok": True, "install_dir": str(install_dir), "exe": str(dst_exe)}


def perform_uninstall(silent: bool = False) -> int:
    try:
        install_dir = None
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, UNINSTALL_REG_PATH) as key:
                install_dir, _ = winreg.QueryValueEx(key, "InstallLocation")
        except OSError:
            install_dir = _default_install_dir()

        if not silent:
            MB_YESNO = 0x04
            MB_ICONQUESTION = 0x20
            IDYES = 6
            ans = ctypes.windll.user32.MessageBoxW(
                None,
                f"Uninstall {APP_NAME} v{APP_VERSION} from:\n{install_dir}?",
                f"Uninstall {APP_NAME}",
                MB_YESNO | MB_ICONQUESTION,
            )
            if ans != IDYES:
                return 0

        subprocess.run(["taskkill", "/F", "/IM", "CopyFi.exe"], capture_output=True, creationflags=CREATE_NO_WINDOW)
        for p in (_desktop_shortcut_path(), _start_menu_shortcut_path(), _uninstall_shortcut_path()):
            p.unlink(missing_ok=True)
        sm_dir = _start_menu_shortcut_path().parent
        if sm_dir.exists() and not any(sm_dir.iterdir()):
            shutil.rmtree(sm_dir, ignore_errors=True)
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UNINSTALL_REG_PATH)
        except OSError:
            pass

        if install_dir and Path(install_dir).exists():
            # Write a temp batch outside install_dir so Windows unlocks and deletes install_dir cleanly
            import tempfile
            bat_path = Path(tempfile.gettempdir()) / "copyfi_uninstall_cleanup.bat"
            bat_path.write_text(
                f"@echo off\r\n"
                f"ping -n 4 127.0.0.1 >nul\r\n"
                f"rmdir /s /q \"{install_dir}\"\r\n"
                f"del /f /q \"%~f0\"\r\n",
                encoding="utf-8",
            )
            subprocess.Popen(
                ["cmd.exe", "/c", str(bat_path)],
                cwd=os.environ.get("SystemRoot", r"C:\Windows"),
                creationflags=CREATE_NO_WINDOW,
            )

        if not silent:
            ctypes.windll.user32.MessageBoxW(None, f"{APP_NAME} has been uninstalled.", f"Uninstall {APP_NAME}", 0x40)
        return 0
    except Exception as exc:
        if not silent:
            ctypes.windll.user32.MessageBoxW(None, f"Uninstall error: {exc}", f"Uninstall {APP_NAME}", 0x10)
        return 1


_SETUP_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>CopyFi Setup</title>
<style>
  * { box-sizing: border-box; }
  body { margin: 0; font-family: "Segoe UI", Tahoma, sans-serif; font-size: 12.5px; background: #F5F5F5; color: #1A1A1A; height: 100vh; display: flex; flex-direction: column; overflow: hidden; }
  .banner { background: #FFFFFF; border-bottom: 1px solid #D0D0D0; padding: 14px 20px; display: flex; align-items: center; gap: 14px; }
  .banner h1 { margin: 0; font-size: 17px; color: #005A9E; }
  .banner p { margin: 2px 0 0; font-size: 12px; color: #555; }
  .body { flex: 1; padding: 20px 24px; background: #FFFFFF; }
  .row { display: flex; gap: 8px; margin-top: 6px; }
  input[type=text] { flex: 1; padding: 5px 8px; border: 1px solid #ABADB3; font-family: Consolas, monospace; font-size: 12px; }
  .chk { display: flex; align-items: center; gap: 8px; margin: 9px 0; cursor: pointer; }
  .foot { background: #F0F0F0; border-top: 1px solid #D0D0D0; padding: 10px 20px; display: flex; justify-content: flex-end; gap: 8px; }
  .btn { padding: 6px 16px; border: 1px solid #BDBDBD; background: #F5F5F5; font-size: 12px; cursor: pointer; font-family: inherit; }
  .btn:hover { background: #E5F1FB; border-color: #0078D7; }
  .btn.primary { background: #0078D7; border-color: #005FA8; color: #fff; font-weight: 600; }
  .pbar { height: 16px; border: 1px solid #999; background: #EAEAEA; margin-top: 14px; }
  .pfill { height: 100%; width: 0%; background: #1D9FD8; transition: width 0.25s; }
  .hidden { display: none; }
</style>
</head>
<body>
  <div class="banner">
    <div>
      <h1>CopyFi v1.0.0 Setup</h1>
      <p>Portable &amp; Installed Wi-Fi, LAN &amp; Bluetooth Disk &amp; File Transfer</p>
    </div>
  </div>
  <div class="body">
    <div id="step1">
      <p><strong>Welcome to CopyFi Setup.</strong> This wizard installs CopyFi onto your computer with Start Menu and Desktop shortcuts.</p>
      <label><strong>Installation Folder:</strong></label>
      <div class="row">
        <input type="text" id="dirInput" />
        <button class="btn" id="btnBrowse">Browse…</button>
      </div>
      <div style="margin-top:14px;">
        <label class="chk"><input type="checkbox" id="chkDesktop" checked /> Create Desktop shortcut</label>
        <label class="chk"><input type="checkbox" id="chkStartMenu" checked /> Create Start Menu shortcut</label>
        <label class="chk"><input type="checkbox" id="chkFirewall" /> Request Windows Firewall rule (TCP 38526 / UDP 38525)</label>
      </div>
    </div>
    <div id="step2" class="hidden">
      <p><strong>Installing CopyFi v1.0.0…</strong></p>
      <div class="pbar"><div class="pfill" id="pfill"></div></div>
      <p id="statusTxt" style="color:#555;margin-top:8px;">Copying files…</p>
    </div>
    <div id="step3" class="hidden">
      <h2 style="color:#0E7A48;margin-top:0;">Installation Complete!</h2>
      <p id="doneTxt">CopyFi has been installed successfully.</p>
      <label class="chk"><input type="checkbox" id="chkLaunch" checked /> Launch CopyFi now</label>
    </div>
  </div>
  <div class="foot">
    <button class="btn" id="btnCancel">Cancel</button>
    <button class="btn primary" id="btnInstall">Install</button>
    <button class="btn primary hidden" id="btnFinish">Finish</button>
  </div>
<script>
  let installedExe = "";
  const api = (p, b) => fetch(p, b ? {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify(b)} : {}).then(r => r.json());
  api("/api/info").then(d => { document.getElementById("dirInput").value = d.default_dir; });
  document.getElementById("btnBrowse").onclick = () => api("/api/browse", {}).then(d => { if (d.path) document.getElementById("dirInput").value = d.path; });
  document.getElementById("btnCancel").onclick = () => api("/api/close", {});
  document.getElementById("btnInstall").onclick = async () => {
    document.getElementById("step1").classList.add("hidden");
    document.getElementById("step2").classList.remove("hidden");
    document.getElementById("btnInstall").disabled = true;
    document.getElementById("pfill").style.width = "45%";
    const res = await api("/api/install", {
      install_dir: document.getElementById("dirInput").value.trim(),
      desktop: document.getElementById("chkDesktop").checked,
      start_menu: document.getElementById("chkStartMenu").checked,
      firewall: document.getElementById("chkFirewall").checked,
    });
    if (!res.ok) {
      document.getElementById("statusTxt").textContent = "Error: " + res.error;
      document.getElementById("btnInstall").disabled = false;
      return;
    }
    installedExe = res.exe;
    document.getElementById("pfill").style.width = "100%";
    document.getElementById("step2").classList.add("hidden");
    document.getElementById("step3").classList.remove("hidden");
    document.getElementById("doneTxt").textContent = "Installed to: " + res.install_dir;
    document.getElementById("btnInstall").classList.add("hidden");
    document.getElementById("btnCancel").classList.add("hidden");
    document.getElementById("btnFinish").classList.remove("hidden");
  };
  document.getElementById("btnFinish").onclick = () => api("/api/finish", { launch: document.getElementById("chkLaunch").checked, exe: installedExe });
</script>
</body>
</html>
"""


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--uninstall", action="store_true")
    parser.add_argument("--silent", action="store_true")
    parser.add_argument("--install-dir", type=str, default="")
    args = parser.parse_args(argv)

    if args.uninstall:
        return perform_uninstall(silent=args.silent)

    if args.silent:
        target = args.install_dir or _default_install_dir()
        perform_install(target, desktop_sc=True, start_menu_sc=True, firewall_rule=False)
        return 0

    win_ref = {"win": None}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a): return

        def _json(self, code, obj):
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if self.path == "/":
                raw = _SETUP_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            if self.path == "/api/info":
                self._json(200, {"default_dir": _default_install_dir(), "version": APP_VERSION})
                return
            self._json(404, {})

        def do_POST(self):
            cl = int(self.headers.get("Content-Length") or "0")
            body = json.loads(self.rfile.read(cl).decode("utf-8")) if cl > 0 else {}
            if self.path == "/api/browse":
                win = win_ref["win"]
                if win:
                    import webview
                    dlg = getattr(webview, "FileDialog", None)
                    res = win.create_file_dialog(dlg.FOLDER if dlg else webview.FOLDER_DIALOG)
                    self._json(200, {"path": res[0] if res else ""})
                else:
                    self._json(200, {"path": ""})
                return
            if self.path == "/api/install":
                try:
                    res = perform_install(
                        body.get("install_dir") or _default_install_dir(),
                        bool(body.get("desktop", True)),
                        bool(body.get("start_menu", True)),
                        bool(body.get("firewall", False)),
                    )
                    self._json(200, res)
                except Exception as exc:
                    self._json(500, {"ok": False, "error": str(exc)})
                return
            if self.path == "/api/finish":
                exe = body.get("exe") or ""
                if body.get("launch") and exe and Path(exe).exists():
                    subprocess.Popen([exe], cwd=str(Path(exe).parent))
                self._json(200, {"ok": True})
                if win_ref["win"]:
                    threading.Timer(0.15, win_ref["win"].destroy).start()
                return
            if self.path == "/api/close":
                self._json(200, {"ok": True})
                if win_ref["win"]:
                    threading.Timer(0.15, win_ref["win"].destroy).start()
                return
            self._json(404, {})

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    import webview
    win = webview.create_window(f"CopyFi v{APP_VERSION} Setup", f"http://127.0.0.1:{port}/", width=540, height=390, resizable=False)
    win_ref["win"] = win
    webview.start(debug=False)
    srv.shutdown()
    srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
