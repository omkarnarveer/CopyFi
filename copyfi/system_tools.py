"""Real Windows System Utilities for CopyFi:
  - UAC Administrator detection & optional 'Restart as Administrator'
  - DISM FFU (Full Flash Update) sector-level disk image capture & apply
  - Bootable Windows Recovery USB / ISO Builder (WinRE + optional ADK oscdimg.exe)
  - Optical Disc Burner detection & burning via native Windows IMAPI2 COM
  - SQL Server & Exchange Server real local discovery & SQL BACKUP DATABASE execution
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .cloner import _launch_elevated_script, _ps_quote, find_disk, is_os_disk
from .disks import list_physical_disks

CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


def is_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return False


def restart_as_admin() -> Tuple[bool, str]:
    """Launch a new elevated CopyFi instance via standard Windows UAC prompt."""
    if sys.platform != "win32":
        return False, "Windows only"
    if is_admin():
        return True, "Already running as Administrator."
    try:
        import ctypes
        if getattr(sys, "frozen", False):
            exe = sys.executable
            params = ""
        else:
            exe = sys.executable
            main_py = str(Path(__file__).resolve().parent.parent / "main.py")
            params = f'"{main_py}"'
        res = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
        if res > 32:
            return True, "Relaunching CopyFi as Administrator..."
        return False, "Administrator (UAC) prompt was cancelled or declined."
    except OSError as exc:
        return False, str(exc)


def _run_ps_json(script: str, timeout: int = 12) -> Optional[dict | list]:
    if sys.platform != "win32":
        return None
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
            capture_output=True, text=True, timeout=timeout, creationflags=CREATE_NO_WINDOW,
        )
        raw = (proc.stdout or "").strip()
        if not raw:
            return None
        return json.loads(raw)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError, ValueError):
        return None


def find_oscdimg() -> str:
    """Locate Microsoft oscdimg.exe (Windows ADK) for bootable ISO creation."""
    p = shutil.which("oscdimg.exe") or shutil.which("oscdimg")
    if p:
        return p
    kits = Path(r"C:\Program Files (x86)\Windows Kits")
    if kits.exists():
        for match in kits.rglob("oscdimg.exe"):
            return str(match)
    return ""


def probe_system_capabilities() -> dict:
    """Return real detected Windows capabilities (no stubs or fake entries)."""
    optical_raw = _run_ps_json(
        "$ErrorActionPreference='SilentlyContinue'; "
        "$d = @(Get-CimInstance Win32_CDROMDrive | Select-Object Name, Drive, MediaLoaded); "
        "$d | ConvertTo-Json -Compress"
    )
    optical = optical_raw if isinstance(optical_raw, list) else ([optical_raw] if isinstance(optical_raw, dict) else [])

    sql_raw = _run_ps_json(
        "$ErrorActionPreference='SilentlyContinue'; "
        "$s = @(Get-Service -Name 'MSSQL*' | Select-Object Name, DisplayName, Status); "
        "$s | ConvertTo-Json -Compress"
    )
    sql_svcs = sql_raw if isinstance(sql_raw, list) else ([sql_raw] if isinstance(sql_raw, dict) else [])

    exch_raw = _run_ps_json(
        "$ErrorActionPreference='SilentlyContinue'; "
        "$e = @(Get-Service -Name 'MSExchange*' | Select-Object Name, DisplayName, Status); "
        "$e | ConvertTo-Json -Compress"
    )
    exch_svcs = exch_raw if isinstance(exch_raw, list) else ([exch_raw] if isinstance(exch_raw, dict) else [])

    sqlcmd_path = shutil.which("sqlcmd.exe") or shutil.which("sqlcmd") or ""
    oscdimg_path = find_oscdimg()
    dism_path = shutil.which("dism.exe") or ""

    # WinRE availability check (note: file ACL may require admin to read winre.wim)
    winre_exists = Path(r"C:\Windows\System32\Recovery\winre.wim").exists()
    usb_disks = [d for d in list_physical_disks(force_refresh=False) if d.get("is_usb") and not is_os_disk(d)]

    return {
        "is_admin": is_admin(),
        "dism_available": bool(dism_path),
        "dism_path": dism_path,
        "oscdimg_available": bool(oscdimg_path),
        "oscdimg_path": oscdimg_path,
        "winre_visible": winre_exists,
        "usb_targets": usb_disks,
        "optical_drives": optical,
        "sql_services": sql_svcs,
        "sqlcmd_path": sqlcmd_path,
        "exchange_services": exch_svcs,
    }


# ------------------------------------------------------------------
# DISM Full Flash Update (.ffu) Sector-Level Disk Image Scripts
# ------------------------------------------------------------------

def build_ffu_capture_script(source_disk: dict, dest_ffu: Path, progress_file: Path, description: str = "") -> str:
    snum = int(source_disk["disk_number"])
    sname = _ps_quote(str(source_disk.get("name") or ""))
    ffu_q = _ps_quote(str(dest_ffu))
    name_q = _ps_quote(f"CopyFi Disk {snum + 1} ({source_disk.get('name', '')})")
    desc_q = _ps_quote(description or f"Sector-level FFU captured by CopyFi")
    pf = _ps_quote(str(progress_file))
    return f"""
$ProgressFile = {pf}
function Write-ProgressState($status, $step, $pct, $err) {{
    $obj = @{{ status = $status; step = $step; pct = [int]$pct; error = [string]$err; ts = [double]([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()) / 1000.0 }}
    $tmp = "$ProgressFile.tmp"
    [System.IO.File]::WriteAllText($tmp, ($obj | ConvertTo-Json -Compress), [System.Text.Encoding]::UTF8)
    Move-Item -Path $tmp -Destination $ProgressFile -Force
}}
$ErrorActionPreference = 'Stop'
try {{
    Write-ProgressState 'active' 'Verifying source disk for sector-level FFU capture...' 5 ''
    $srcDisk = Get-Disk -Number {snum}
    if ($null -eq $srcDisk) {{ throw "Source disk {snum} not found." }}
    if ($srcDisk.IsBoot -or $srcDisk.IsSystem -or (Get-Partition -DiskNumber {snum} -ErrorAction SilentlyContinue | Where-Object {{ $_.DriveLetter -eq 'C' }})) {{
        throw "Windows DISM FFU cannot capture the live running OS boot disk (C:). Use CopyFi .cfimg or boot from WinRE Rescue Media."
    }}
    if ($srcDisk.FriendlyName -ne {sname}) {{ throw "Source disk model mismatch." }}
    Write-ProgressState 'active' 'Capturing sector-level FFU image via DISM...' 15 ''
    & dism.exe /Capture-Ffu /ImageFile:{ffu_q} /CaptureDrive:\\\\.\\PhysicalDrive{snum} /Name:{name_q} /Description:{desc_q}
    if ($LASTEXITCODE -ne 0) {{ throw "DISM /Capture-Ffu exited with code $LASTEXITCODE." }}
    Write-ProgressState 'completed' 'Sector-level FFU image captured successfully.' 100 ''
}} catch {{
    Write-ProgressState 'failed' 'FFU capture failed' 0 $_.Exception.Message
    exit 1
}}
"""


def build_ffu_apply_script(ffu_path: Path, dest_disk: dict, progress_file: Path) -> str:
    dnum = int(dest_disk["disk_number"])
    dname = _ps_quote(str(dest_disk.get("name") or ""))
    dsize = int(dest_disk.get("size") or 0)
    ffu_q = _ps_quote(str(ffu_path))
    pf = _ps_quote(str(progress_file))
    return f"""
$ProgressFile = {pf}
function Write-ProgressState($status, $step, $pct, $err) {{
    $obj = @{{ status = $status; step = $step; pct = [int]$pct; error = [string]$err; ts = [double]([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()) / 1000.0 }}
    $tmp = "$ProgressFile.tmp"
    [System.IO.File]::WriteAllText($tmp, ($obj | ConvertTo-Json -Compress), [System.Text.Encoding]::UTF8)
    Move-Item -Path $tmp -Destination $ProgressFile -Force
}}
$ErrorActionPreference = 'Stop'
try {{
    Write-ProgressState 'active' 'Verifying destination disk identity...' 5 ''
    $dstDisk = Get-Disk -Number {dnum}
    if ($null -eq $dstDisk) {{ throw "Destination disk {dnum} not found." }}
    if ($dstDisk.IsBoot -or $dstDisk.IsSystem -or (Get-Partition -DiskNumber {dnum} -ErrorAction SilentlyContinue | Where-Object {{ $_.DriveLetter -eq 'C' }})) {{
        throw "Refusing to overwrite active Windows Boot/System disk!"
    }}
    if ($dstDisk.Size -ne {dsize}) {{ throw "Destination disk size changed. Aborting." }}
    if ($dstDisk.FriendlyName -ne {dname}) {{ throw "Destination disk model mismatch. Aborting." }}
    Write-ProgressState 'active' 'Applying sector-level FFU image via DISM...' 20 ''
    & dism.exe /Apply-Ffu /ImageFile:{ffu_q} /ApplyDrive:\\\\.\\PhysicalDrive{dnum}
    if ($LASTEXITCODE -ne 0) {{ throw "DISM /Apply-Ffu exited with code $LASTEXITCODE." }}
    Write-ProgressState 'completed' 'FFU sector-level restore completed.' 100 ''
}} catch {{
    Write-ProgressState 'failed' 'FFU apply failed' 0 $_.Exception.Message
    exit 1
}}
"""


def start_ffu_capture(data_dir: Path, source_disk_number: int, dest_dir: str, name: str, on_event) -> dict:
    disks = list_physical_disks(force_refresh=True)
    src = find_disk(disks, source_disk_number)
    if not src:
        raise ValueError(f"Source disk {source_disk_number} not found.")
    if is_os_disk(src):
        raise ValueError("DISM FFU cannot capture the live running OS boot disk (C:). Use CopyFi .cfimg or boot from Rescue Media.")
    dest = Path(str(dest_dir or "").strip())
    if not str(dest_dir or "").strip():
        raise ValueError("Choose a destination folder for the .ffu image.")
    dest.mkdir(parents=True, exist_ok=True)
    safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in (name or f"Disk{src['display_number']}")).strip("_") or f"Disk{src['display_number']}"
    ffu_path = dest / f"{safe}_{time.strftime('%Y%m%d_%H%M%S')}.ffu"

    job_id = f"ffu-{secrets.token_hex(6)}"
    job_dir = Path(data_dir) / "clone_jobs" / job_id
    job_dir.mkdir(parents=True, exist_ok=True)
    script_path = job_dir / "ffu_capture.ps1"
    progress_file = job_dir / "progress.json"
    script_path.write_text(build_ffu_capture_script(src, ffu_path, progress_file, description=name), encoding="utf-8-sig")

    ok, msg = _launch_elevated_script(
        script_path=script_path, progress_file=progress_file,
        title=f"DISM FFU Capture Disk {src['display_number']}",
        on_event=on_event, transfer_id=job_id,
        total_bytes=max(1, int(src.get("size") or 1)),
        peer_label=f"FFU Image: Disk {src['display_number']} -> {ffu_path.name}",
    )
    if not ok:
        raise ValueError(msg)
    return {"ok": True, "transfer_id": job_id, "ffu_path": str(ffu_path)}


def start_ffu_apply(data_dir: Path, ffu_path: str, dest_disk_number: int, confirm_erase: bool, on_event) -> dict:
    if not confirm_erase:
        raise ValueError("Explicit confirmation to erase the destination disk is required.")
    fp = Path(str(ffu_path or "").strip())
    if not fp.exists() or fp.suffix.lower() != ".ffu":
        raise ValueError("Select a valid existing .ffu disk image.")
    disks = list_physical_disks(force_refresh=True)
    dst = find_disk(disks, dest_disk_number)
    if not dst:
        raise ValueError(f"Destination disk {dest_disk_number} not found.")
    if is_os_disk(dst):
        raise ValueError("Refusing to overwrite the active Windows OS / Boot disk.")

    job_id = f"ffua-{secrets.token_hex(6)}"
    job_dir = Path(data_dir) / "clone_jobs" / job_id
    job_dir.mkdir(parents=True, exist_ok=True)
    script_path = job_dir / "ffu_apply.ps1"
    progress_file = job_dir / "progress.json"
    script_path.write_text(build_ffu_apply_script(fp, dst, progress_file), encoding="utf-8-sig")

    ok, msg = _launch_elevated_script(
        script_path=script_path, progress_file=progress_file,
        title=f"DISM FFU Apply -> Disk {dst['display_number']}",
        on_event=on_event, transfer_id=job_id,
        total_bytes=max(1, int(fp.stat().st_size)),
        peer_label=f"FFU Restore: {fp.name} -> Disk {dst['display_number']}",
    )
    if not ok:
        raise ValueError(msg)
    return {"ok": True, "transfer_id": job_id}


# ------------------------------------------------------------------
# Bootable Windows Rescue Media USB / ISO Builder (WinRE + CopyFi)
# ------------------------------------------------------------------

def build_rescue_usb_script(usb_disk: dict, copyfi_exe: Path, progress_file: Path) -> str:
    dnum = int(usb_disk["disk_number"])
    dname = _ps_quote(str(usb_disk.get("name") or ""))
    dsize = int(usb_disk.get("size") or 0)
    exe_q = _ps_quote(str(copyfi_exe))
    pf = _ps_quote(str(progress_file))
    return f"""
$ProgressFile = {pf}
function Write-ProgressState($status, $step, $pct, $err) {{
    $obj = @{{ status = $status; step = $step; pct = [int]$pct; error = [string]$err; ts = [double]([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()) / 1000.0 }}
    $tmp = "$ProgressFile.tmp"
    [System.IO.File]::WriteAllText($tmp, ($obj | ConvertTo-Json -Compress), [System.Text.Encoding]::UTF8)
    Move-Item -Path $tmp -Destination $ProgressFile -Force
}}
$ErrorActionPreference = 'Stop'
try {{
    Write-ProgressState 'active' 'Verifying USB flash drive identity...' 5 ''
    $disk = Get-Disk -Number {dnum}
    if ($null -eq $disk) {{ throw "USB disk {dnum} not found." }}
    if ($disk.BusType -ne 'USB') {{ throw "Safety block: target disk is not a USB drive ($($disk.BusType))." }}
    if ($disk.IsBoot -or $disk.IsSystem) {{ throw "Safety block: refusing to format Boot/System disk." }}
    if ($disk.Size -ne {dsize}) {{ throw "USB drive size changed. Aborting." }}
    if ($disk.FriendlyName -ne {dname}) {{ throw "USB drive model mismatch. Aborting." }}

    $winre = 'C:\\Windows\\System32\\Recovery\\winre.wim'
    if (-not (Test-Path $winre)) {{
        $info = (& reagentc.exe /info) -join "`n"
        if ($info -match 'Windows RE location:\\s*(.+)') {{
            $cand = Join-Path ($Matches[1].Trim()) 'winre.wim'
            if (Test-Path $cand) {{ $winre = $cand }}
        }}
    }}
    if (-not (Test-Path $winre)) {{ throw "Windows Recovery image (winre.wim) not found. Ensure Windows RE is enabled via 'reagentc /enable'." }}

    Write-ProgressState 'active' 'Formatting USB drive (FAT32 bootable GPT)...' 20 ''
    if ($disk.PartitionStyle -ne 'RAW') {{
        Clear-Disk -Number {dnum} -RemoveData -RemoveOEM -Confirm:$false
    }}
    Initialize-Disk -Number {dnum} -PartitionStyle GPT
    $part = New-Partition -DiskNumber {dnum} -UseMaximumSize -AssignDriveLetter
    Format-Volume -Partition $part -FileSystem FAT32 -NewFileSystemLabel 'COPYFI_RE' -Confirm:$false | Out-Null
    $dl = "$($part.DriveLetter):"

    Write-ProgressState 'active' 'Copying Windows RE boot environment...' 45 ''
    New-Item -ItemType Directory -Path "$dl\\sources" -Force | Out-Null
    New-Item -ItemType Directory -Path "$dl\\Boot" -Force | Out-Null
    New-Item -ItemType Directory -Path "$dl\\CopyFi" -Force | Out-Null
    Copy-Item -Path $winre -Destination "$dl\\sources\\boot.wim" -Force
    if (Test-Path 'C:\\Windows\\Boot\\DVD\\EFI\\boot.sdi') {{
        Copy-Item -Path 'C:\\Windows\\Boot\\DVD\\EFI\\boot.sdi' -Destination "$dl\\Boot\\boot.sdi" -Force
    }} elseif (Test-Path 'C:\\Windows\\System32\\boot.sdi') {{
        Copy-Item -Path 'C:\\Windows\\System32\\boot.sdi' -Destination "$dl\\Boot\\boot.sdi" -Force
    }}

    Write-ProgressState 'active' 'Installing UEFI boot loader on USB...' 70 ''
    & bcdboot.exe C:\\Windows /s $dl /f UEFI | Out-Null

    if (Test-Path {exe_q}) {{
        Write-ProgressState 'active' 'Copying CopyFi Portable onto Recovery USB...' 85 ''
        Copy-Item -Path {exe_q} -Destination "$dl\\CopyFi\\CopyFi.exe" -Force
    }}
    Write-ProgressState 'completed' "Bootable CopyFi Rescue USB ready on $dl" 100 ''
}} catch {{
    Write-ProgressState 'failed' 'Rescue USB build failed' 0 $_.Exception.Message
    exit 1
}}
"""


def build_rescue_iso_script(dest_iso: Path, oscdimg_path: str, copyfi_exe: Path, progress_file: Path) -> str:
    iso_q = _ps_quote(str(dest_iso))
    osc_q = _ps_quote(oscdimg_path)
    exe_q = _ps_quote(str(copyfi_exe))
    pf = _ps_quote(str(progress_file))
    return f"""
$ProgressFile = {pf}
function Write-ProgressState($status, $step, $pct, $err) {{
    $obj = @{{ status = $status; step = $step; pct = [int]$pct; error = [string]$err; ts = [double]([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()) / 1000.0 }}
    $tmp = "$ProgressFile.tmp"
    [System.IO.File]::WriteAllText($tmp, ($obj | ConvertTo-Json -Compress), [System.Text.Encoding]::UTF8)
    Move-Item -Path $tmp -Destination $ProgressFile -Force
}}
$ErrorActionPreference = 'Stop'
$stage = Join-Path $env:TEMP ("CopyFi_RescueISO_" + [guid]::NewGuid().ToString('N').Substring(0,8))
try {{
    Write-ProgressState 'active' 'Staging WinRE files for bootable ISO...' 15 ''
    $winre = 'C:\\Windows\\System32\\Recovery\\winre.wim'
    if (-not (Test-Path $winre)) {{ throw "winre.wim not found. Enable Windows RE via 'reagentc /enable'." }}
    New-Item -ItemType Directory -Path "$stage\\sources","$stage\\boot","$stage\\CopyFi" -Force | Out-Null
    Copy-Item -Path $winre -Destination "$stage\\sources\\boot.wim" -Force
    if (Test-Path {exe_q}) {{ Copy-Item -Path {exe_q} -Destination "$stage\\CopyFi\\CopyFi.exe" -Force }}
    $bios = Join-Path (Split-Path -Parent {osc_q}) 'etfsboot.com'
    $efi = Join-Path (Split-Path -Parent {osc_q}) 'efisys.bin'
    Write-ProgressState 'active' 'Building bootable ISO via oscdimg.exe...' 60 ''
    if ((Test-Path $bios) -and (Test-Path $efi)) {{
        & {osc_q} -m -o -u2 -udfver102 "-bootdata:2#p0,e,b$bios#pEF,e,b$efi" $stage {iso_q}
    }} else {{
        & {osc_q} -m -o -u2 -udfver102 $stage {iso_q}
    }}
    if ($LASTEXITCODE -ne 0) {{ throw "oscdimg.exe exited with code $LASTEXITCODE." }}
    Write-ProgressState 'completed' "Bootable Rescue ISO saved to {dest_iso.name}" 100 ''
}} catch {{
    Write-ProgressState 'failed' 'Rescue ISO build failed' 0 $_.Exception.Message
    exit 1
}} finally {{
    if (Test-Path $stage) {{ Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue }}
}}
"""


def start_rescue_media(data_dir: Path, mode: str, usb_disk_number: int, dest_iso_dir: str, on_event) -> dict:
    copyfi_exe = Path(sys.executable) if getattr(sys, "frozen", False) else (Path(__file__).resolve().parent.parent / "release" / "CopyFi-Portable-v1.0.0.exe")
    job_id = f"rescue-{secrets.token_hex(6)}"
    job_dir = Path(data_dir) / "clone_jobs" / job_id
    job_dir.mkdir(parents=True, exist_ok=True)
    script_path = job_dir / "rescue.ps1"
    progress_file = job_dir / "progress.json"

    if mode == "iso":
        osc = find_oscdimg()
        if not osc:
            raise ValueError("Windows ADK (oscdimg.exe) is not installed on this PC. Install Windows ADK Deployment Tools or choose Bootable USB.")
        dest = Path(str(dest_iso_dir or "").strip())
        if not str(dest_iso_dir or "").strip():
            raise ValueError("Choose a destination folder for CopyFi-Rescue.iso.")
        dest.mkdir(parents=True, exist_ok=True)
        iso_path = dest / f"CopyFi-Rescue-{time.strftime('%Y%m%d')}.iso"
        script_path.write_text(build_rescue_iso_script(iso_path, osc, copyfi_exe, progress_file), encoding="utf-8-sig")
        title = f"Rescue ISO ({iso_path.name})"
    else:
        disks = list_physical_disks(force_refresh=True)
        usb = find_disk(disks, usb_disk_number)
        if not usb:
            raise ValueError("Select a USB flash drive.")
        if not usb.get("is_usb"):
            raise ValueError("Safety block: only USB flash drives can be used as Rescue USB media.")
        if is_os_disk(usb):
            raise ValueError("Safety block: refusing to erase OS/Boot disk.")
        script_path.write_text(build_rescue_usb_script(usb, copyfi_exe, progress_file), encoding="utf-8-sig")
        title = f"Rescue USB (Disk {usb['display_number']})"

    ok, msg = _launch_elevated_script(
        script_path=script_path, progress_file=progress_file, title=title,
        on_event=on_event, transfer_id=job_id, total_bytes=512 * 1024 * 1024, peer_label=title,
    )
    if not ok:
        raise ValueError(msg)
    return {"ok": True, "transfer_id": job_id}


# ------------------------------------------------------------------
# Optical CD/DVD Burning via Native Windows IMAPI2
# ------------------------------------------------------------------

def burn_to_optical(source_path: str, volume_label: str = "COPYFI_BACKUP", on_event=None) -> dict:
    p = Path(str(source_path or "").strip())
    if not p.exists():
        raise ValueError(f"Source path not found: {source_path}")
    caps = probe_system_capabilities()
    if not caps["optical_drives"]:
        raise ValueError("No CD/DVD/Blu-ray burner drive was detected on this PC.")
    lbl = "".join(c for c in (volume_label or "COPYFI_BACKUP").upper() if c.isalnum() or c == "_")[:16] or "COPYFI_BACKUP"
    src_q = _ps_quote(str(p))
    lbl_q = _ps_quote(lbl)
    script = (
        "$ErrorActionPreference='Stop'; "
        "$dm = New-Object -ComObject IMAPI2.MsftDiscMaster2; "
        "if ($dm.Count -lt 1) { throw 'No IMAPI2 optical recorder found.' }; "
        "$rec = New-Object -ComObject IMAPI2.MsftDiscRecorder2; "
        "$rec.InitializeDiscRecorder($dm.Item(0)); "
        "$fsi = New-Object -ComObject IMAPI2FS.MsftFileSystemImage; "
        "$fsi.ChooseImageDefaults($rec); "
        f"$fsi.VolumeName = {lbl_q}; "
        f"$item = Get-Item {src_q}; "
        "if ($item.PSIsContainer) { $fsi.Root.AddTree($item.FullName, $false) } "
        "else { $s = New-Object -ComObject ADODB.Stream; $s.Type = 1; $s.Open(); $s.LoadFromFile($item.FullName); $fsi.Root.AddFile($item.Name, $s); $s.Close() }; "
        "$res = $fsi.CreateResultImage(); "
        "$fmt = New-Object -ComObject IMAPI2.MsftDiscFormat2Data; "
        "$fmt.Recorder = $rec; $fmt.ClientName = 'CopyFi'; "
        "$fmt.Write($res.ImageStream); "
        "Write-Output 'Burn complete'"
    )
    tid = f"burn-{secrets.token_hex(6)}"

    def _run():
        if on_event:
            on_event("start", {
                "transfer_id": tid, "direction": "outgoing", "kind": "burn", "transport": "local",
                "peer_name": f"Burn CD/DVD: {p.name}", "peer_host": "Optical Drive",
                "file_count": 1, "files_done": 0, "total_bytes": 1, "bytes_done": 0,
                "speed": 0, "eta": 0, "status": "active", "current_file": "Writing optical disc via IMAPI2...",
            })
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
            capture_output=True, text=True, timeout=1800, creationflags=CREATE_NO_WINDOW,
        )
        if on_event:
            if proc.returncode == 0:
                on_event("done", {"transfer_id": tid, "status": "completed", "bytes_done": 1, "total_bytes": 1, "files_done": 1, "file_count": 1, "error": "Optical disc burned successfully."})
            else:
                on_event("done", {"transfer_id": tid, "status": "failed", "error": (proc.stderr or proc.stdout or "Optical burn failed").strip()})

    threading.Thread(target=_run, daemon=True).start()
    return {"ok": True, "transfer_id": tid}


# ------------------------------------------------------------------
# SQL Server Real Backup Helper (only active if SQL Server installed)
# ------------------------------------------------------------------

def run_sql_backup(server: str, database: str, dest_bak_path: str) -> Tuple[bool, str]:
    sqlcmd = shutil.which("sqlcmd.exe") or shutil.which("sqlcmd")
    if not sqlcmd:
        return False, "SQL Server command-line tool (sqlcmd.exe) is not installed on this PC."
    db = str(database or "").strip().replace("]", "]]")
    bak = str(dest_bak_path or "").strip().replace("'", "''")
    if not db or not bak:
        return False, "Database name and destination .bak file path are required."
    query = f"BACKUP DATABASE [{db}] TO DISK = N'{bak}' WITH INIT, COMPRESSION, STATS = 25"
    try:
        proc = subprocess.run(
            [sqlcmd, "-S", server or "localhost", "-E", "-b", "-Q", query],
            capture_output=True, text=True, timeout=600, creationflags=CREATE_NO_WINDOW,
        )
        if proc.returncode == 0:
            return True, f"SQL backup completed: {dest_bak_path}"
        return False, (proc.stderr or proc.stdout or "sqlcmd failed").strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)
