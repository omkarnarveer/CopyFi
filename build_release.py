"""Build CopyFi v1.0.0 Production Releases (First Official Version):
  1) release/CopyFi-Portable-v1.0.0.exe  (single-file portable edition)
  2) release/CopyFi-Portable-v1.0.0-Win64.zip
  3) release/CopyFi-Setup-v1.0.0.exe     (Windows Setup Wizard + Uninstaller + Shortcuts + Registry)
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from copyfi import APP_VERSION as VERSION  # noqa: E402


def main() -> int:
    # 1. Regenerate icons
    subprocess.check_call([sys.executable, str(ROOT / "make_icon.py")])

    release_dir = ROOT / "release"
    dist_dir = ROOT / "dist"
    build_dir = ROOT / "build"
    stage_payload = ROOT / "build_payload"

    for d in (dist_dir, build_dir, stage_payload):
        if d.exists():
            shutil.rmtree(d, ignore_errors=True)
    # Preserve release/CopyFi_data (user settings, shares, known phones, history)
    release_dir.mkdir(parents=True, exist_ok=True)
    for child in list(release_dir.iterdir()):
        if child.name.lower() == "copyfi_data":
            continue
        if child.is_dir():
            shutil.rmtree(child, ignore_errors=True)
        else:
            child.unlink(missing_ok=True)

    # 2. Build main CopyFi.exe (Portable single-file binary)
    app_cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean", "--onefile", "--windowed",
        "--name", "CopyFi",
        "--icon", str(ROOT / "assets" / "copyfi.ico"),
        "--add-data", f"{ROOT / 'copyfi' / 'web'};web",
        "--add-data", f"{ROOT / 'assets'};assets",
        "--hidden-import", "webview.platforms.edgechromium",
        "--hidden-import", "webview.platforms.winforms",
        "--hidden-import", "clr_loader",
        "--hidden-import", "pythonnet",
        "--exclude-module", "matplotlib", "--exclude-module", "numpy",
        "--exclude-module", "pandas", "--exclude-module", "scipy",
        "--exclude-module", "flask", "--exclude-module", "flask_socketio",
        "--exclude-module", "socketio", "--exclude-module", "engineio",
        "--exclude-module", "werkzeug", "--exclude-module", "jinja2",
        "--exclude-module", "PIL", "--exclude-module", "tkinter",
        str(ROOT / "main.py"),
    ]
    print("=== Building CopyFi.exe (Portable) ===")
    subprocess.check_call(app_cmd, cwd=str(ROOT))

    built_app = dist_dir / "CopyFi.exe"
    portable_exe = release_dir / f"CopyFi-Portable-v{VERSION}.exe"
    shutil.copy2(built_app, portable_exe)

    portable_zip = release_dir / f"CopyFi-Portable-v{VERSION}-Win64.zip"
    with zipfile.ZipFile(portable_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.write(portable_exe, arcname=f"CopyFi/CopyFi.exe")
        if (ROOT / "README.md").exists():
            zf.write(ROOT / "README.md", arcname="CopyFi/README.md")

    # 3. Also refresh portable/CopyFi.exe for backwards convenience
    portable_dir = ROOT / "portable"
    portable_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(built_app, portable_dir / "CopyFi.exe")
    if (ROOT / "README.md").exists():
        shutil.copy2(ROOT / "README.md", portable_dir / "README.md")

    # 4. Stage payload for Setup Installer EXE
    stage_payload.mkdir(parents=True, exist_ok=True)
    shutil.copy2(built_app, stage_payload / "CopyFi.exe")
    shutil.copy2(ROOT / "assets" / "copyfi.ico", stage_payload / "copyfi.ico")
    if (ROOT / "README.md").exists():
        shutil.copy2(ROOT / "README.md", stage_payload / "README.md")

    setup_cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean", "--onefile", "--windowed",
        "--name", f"CopyFi-Setup-v{VERSION}",
        "--icon", str(ROOT / "assets" / "copyfi.ico"),
        "--add-data", f"{stage_payload};payload",
        "--hidden-import", "webview.platforms.edgechromium",
        "--hidden-import", "webview.platforms.winforms",
        "--hidden-import", "clr_loader",
        "--hidden-import", "pythonnet",
        "--exclude-module", "matplotlib", "--exclude-module", "numpy",
        "--exclude-module", "pandas", "--exclude-module", "scipy",
        "--exclude-module", "flask", "--exclude-module", "werkzeug",
        "--exclude-module", "PIL", "--exclude-module", "tkinter",
        str(ROOT / "setup_wizard.py"),
    ]
    print("=== Building CopyFi-Setup-v1.0.0.exe (Installer) ===")
    subprocess.check_call(setup_cmd, cwd=str(ROOT))

    setup_exe = release_dir / f"CopyFi-Setup-v{VERSION}.exe"
    shutil.copy2(dist_dir / f"CopyFi-Setup-v{VERSION}.exe", setup_exe)
    shutil.rmtree(stage_payload, ignore_errors=True)

    print("\n=== RELEASE BUILD COMPLETE ===")
    for f in sorted(release_dir.iterdir()):
        print(f"  {f.name:38s} {f.stat().st_size / (1024 * 1024):6.2f} MB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
