"""Build portable CopyFi.exe using PyInstaller (single-file portable Windows executable)."""

from __future__ import annotations

import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def main() -> int:
    # 1. Generate icons
    subprocess.check_call([sys.executable, str(ROOT / "make_icon.py")])

    # 2. Run PyInstaller --onefile --windowed
    dist_dir = ROOT / "dist"
    build_dir = ROOT / "build"
    portable_dir = ROOT / "portable"

    for d in (dist_dir, build_dir, portable_dir):
        if d.exists():
            shutil.rmtree(d, ignore_errors=True)

    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--windowed",
        "--name", "CopyFi",
        "--icon", str(ROOT / "assets" / "copyfi.ico"),
        "--add-data", f"{ROOT / 'copyfi' / 'web'};web",
        "--add-data", f"{ROOT / 'assets'};assets",
        "--hidden-import", "webview.platforms.edgechromium",
        "--hidden-import", "webview.platforms.winforms",
        "--hidden-import", "clr_loader",
        "--hidden-import", "pythonnet",
        "--exclude-module", "matplotlib",
        "--exclude-module", "numpy",
        "--exclude-module", "pandas",
        "--exclude-module", "scipy",
        "--exclude-module", "flask",
        "--exclude-module", "flask_socketio",
        "--exclude-module", "socketio",
        "--exclude-module", "engineio",
        "--exclude-module", "werkzeug",
        "--exclude-module", "jinja2",
        "--exclude-module", "PIL",
        str(ROOT / "main.py"),
    ]
    print("Running:", " ".join(cmd))
    subprocess.check_call(cmd, cwd=str(ROOT))

    exe_src = dist_dir / "CopyFi.exe"
    if not exe_src.exists():
        raise FileNotFoundError(f"Expected executable not found: {exe_src}")

    # 3. Assemble portable folder & zip
    portable_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(exe_src, portable_dir / "CopyFi.exe")
    if (ROOT / "README.md").exists():
        shutil.copy2(ROOT / "README.md", portable_dir / "README.md")

    zip_path = portable_dir / "CopyFi-Portable-Win64.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.write(portable_dir / "CopyFi.exe", arcname="CopyFi/CopyFi.exe")
        if (portable_dir / "README.md").exists():
            zf.write(portable_dir / "README.md", arcname="CopyFi/README.md")

    size_mb = exe_src.stat().st_size / (1024 * 1024)
    print(f"\nPortable build complete!")
    print(f"  Executable : {portable_dir / 'CopyFi.exe'} ({size_mb:.1f} MB)")
    print(f"  Archive    : {zip_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
