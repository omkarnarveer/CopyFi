"""Safe Windows disk cloning planner, smart partition sizing, and elevated executor.

Supports:
  - Exact partition sizing (same or larger destination disk)
  - Smart %-wise proportional shrinking & expanding (preserving fixed EFI/MSR/Recovery sizes
    and enforcing used-data minimums with headroom)
  - Manual per-partition sizing (with strict min/max validation)
  - Existing-partition detection & explicit disk unallocation (Clear-Disk)
  - Live VSS snapshot support when cloning an active Windows OS boot partition
  - Double safety checks (blocks self-clone, blocks OS/boot disk destination, re-verifies
    disk FriendlyName + Size in the elevated PowerShell script before erasing anything)
"""

from __future__ import annotations

import json
import math
import os
import secrets
import sys
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .disks import list_physical_disks
from .utils import format_bytes

MIB = 1024 * 1024
GIB = 1024 * 1024 * 1024
ALIGNMENT_BYTES = MIB
DISK_OVERHEAD_BYTES = 16 * MIB
MIN_DATA_PART_BYTES = 64 * MIB


def align_down(val: int, step: int = ALIGNMENT_BYTES) -> int:
    return max(0, (int(val) // step) * step)


def align_up(val: int, step: int = ALIGNMENT_BYTES) -> int:
    v = max(0, int(val))
    return ((v + step - 1) // step) * step


def is_os_disk(disk: dict) -> bool:
    """True if this physical disk hosts the running Windows OS, boot, or C: volume."""
    for p in disk.get("partitions") or []:
        if p.get("is_boot") or str(p.get("drive_letter") or "").upper() == "C":
            return True
    return False


def is_fixed_partition(part: dict) -> bool:
    """System/EFI/MSR/Recovery partitions should keep their exact safe size."""
    ptype = str(part.get("type") or "").strip().lower()
    if ptype in ("efi system", "reserved", "recovery", "system"):
        return True
    if part.get("is_system") and not part.get("is_mounted"):
        return True
    if not part.get("has_usage") and not part.get("is_mounted"):
        return True
    return False


def min_partition_size(part: dict) -> int:
    """Minimum safe byte size for a cloned partition."""
    psize = max(ALIGNMENT_BYTES, int(part.get("partition_size") or part.get("size") or 0))
    if is_fixed_partition(part):
        return align_up(psize)
    used = max(0, int(part.get("used") or 0))
    if used <= 0:
        return min(align_up(psize), MIN_DATA_PART_BYTES)
    # 5% or +32 MiB NTFS/filesystem metadata headroom (never larger than original partition)
    headroom = max(int(used * 1.05), used + 32 * MIB)
    return max(MIN_DATA_PART_BYTES, min(align_up(psize), align_up(headroom)))


def find_disk(disks: List[dict], disk_number: int) -> Optional[dict]:
    for d in disks:
        if int(d.get("disk_number", -1)) == int(disk_number):
            return d
    return None


def compute_clone_layout(
    source_disk: dict,
    dest_disk: dict,
    selected_part_ids: Optional[List[str]] = None,
    mode: str = "proportional",
    manual_sizes: Optional[Dict[str, int]] = None,
) -> dict:
    """
    Calculate target partition sizes on dest_disk according to mode:
      - 'exact': keep exact source partition sizes (same or larger disk)
      - 'proportional': %-wise shrink or expand resizable partitions to fill target disk
      - 'manual': apply user-specified sizes in bytes from manual_sizes[part_id]
    """
    all_src_parts = list(source_disk.get("partitions") or [])
    by_id = {p["id"]: p for p in all_src_parts}
    if selected_part_ids:
        src_parts = [by_id[pid] for pid in selected_part_ids if pid in by_id]
    else:
        src_parts = all_src_parts

    dest_size = max(0, int(dest_disk.get("size") or 0))
    usable_dest = align_down(max(0, dest_size - DISK_OVERHEAD_BYTES))
    style = str(source_disk.get("partition_style") or "GPT").upper()
    if style not in ("GPT", "MBR"):
        style = "GPT"

    errors: List[str] = []
    warnings: List[str] = []

    if int(source_disk.get("disk_number", -1)) == int(dest_disk.get("disk_number", -2)):
        errors.append("Destination disk cannot be the same as the source disk.")
    if is_os_disk(dest_disk):
        errors.append("Cannot clone onto the active Windows OS / Boot disk (Disk hosting C:\\).")
    if not src_parts:
        errors.append("Drag or select at least one partition from the source disk to clone.")
    if style == "MBR" and len(src_parts) > 4:
        errors.append("MBR disks support at most 4 primary partitions. Remove extra partitions before cloning.")

    dest_existing = list(dest_disk.get("partitions") or [])
    if dest_existing:
        warnings.append(
            f"Destination disk currently has {len(dest_existing)} existing partition(s). "
            "All existing partitions must be unallocated/erased before cloning."
        )

    exact_sizes = [align_up(max(ALIGNMENT_BYTES, int(p.get("partition_size") or p.get("size") or 0))) for p in src_parts]
    min_sizes = [min_partition_size(p) for p in src_parts]
    fixed_flags = [is_fixed_partition(p) for p in src_parts]
    total_exact = sum(exact_sizes)
    total_min = sum(min_sizes)

    if mode not in ("exact", "proportional", "manual"):
        mode = "proportional"

    target_sizes = list(exact_sizes)

    if mode == "exact":
        if total_exact > usable_dest:
            errors.append(
                f"Destination disk ({format_bytes(dest_size)}) is smaller than the exact partition layout "
                f"({format_bytes(total_exact)}). Switch to 'Shrink / Expand (%)' or 'Manual Sizing'."
            )
    elif mode == "proportional":
        if total_min > usable_dest:
            errors.append(
                f"Destination disk ({format_bytes(usable_dest)} usable) is too small to fit the used data "
                f"(minimum {format_bytes(total_min)} required, short by {format_bytes(total_min - usable_dest)})."
            )
        elif usable_dest > 0 and src_parts:
            fixed_indices = [i for i, fx in enumerate(fixed_flags) if fx]
            flex_indices = [i for i, fx in enumerate(fixed_flags) if not fx]
            fixed_total = sum(exact_sizes[i] for i in fixed_indices)

            if not flex_indices:
                # Only fixed partitions selected: keep exact if they fit, otherwise proportional
                if fixed_total <= usable_dest:
                    target_sizes = list(exact_sizes)
                else:
                    scale = usable_dest / max(1, fixed_total)
                    target_sizes = [max(ALIGNMENT_BYTES, align_down(int(sz * scale))) for sz in exact_sizes]
            else:
                remaining_budget = usable_dest - fixed_total
                locked: Dict[int, int] = {i: exact_sizes[i] for i in fixed_indices}
                active = list(flex_indices)

                # Water-filling proportional distribution honoring min_sizes
                for _ in range(len(active) + 1):
                    if not active:
                        break
                    weight_sum = sum(exact_sizes[i] for i in active)
                    if weight_sum <= 0:
                        equal = align_down(remaining_budget // len(active))
                        for i in active:
                            locked[i] = max(min_sizes[i], equal)
                        active = []
                        break
                    clamped_any = False
                    tentative: Dict[int, int] = {}
                    for i in active:
                        share = int(round(remaining_budget * (exact_sizes[i] / weight_sum)))
                        share = align_down(share)
                        if share < min_sizes[i]:
                            locked[i] = min_sizes[i]
                            remaining_budget -= min_sizes[i]
                            clamped_any = True
                        else:
                            tentative[i] = share
                    if not clamped_any:
                        for i, sz in tentative.items():
                            locked[i] = sz
                        active = []
                        break
                    active = [i for i in active if i not in locked]

                target_sizes = [locked.get(i, exact_sizes[i]) for i in range(len(src_parts))]
                # Distribute rounding remainder onto the largest resizable partition so disk fills cleanly
                diff = usable_dest - sum(target_sizes)
                diff = align_down(diff) if diff > 0 else -align_up(-diff)
                if diff != 0 and flex_indices:
                    largest = max(flex_indices, key=lambda i: target_sizes[i])
                    if target_sizes[largest] + diff >= min_sizes[largest]:
                        target_sizes[largest] += diff
    else:  # manual
        m_map = manual_sizes or {}
        for i, p in enumerate(src_parts):
            pid = p["id"]
            if pid in m_map and m_map[pid] is not None:
                try:
                    req = align_down(max(ALIGNMENT_BYTES, int(m_map[pid])))
                except (TypeError, ValueError):
                    req = exact_sizes[i]
                target_sizes[i] = req
            if target_sizes[i] < min_sizes[i]:
                errors.append(
                    f"Partition '{p.get('display_label') or p.get('type')}' size ({format_bytes(target_sizes[i])}) "
                    f"is smaller than minimum required ({format_bytes(min_sizes[i])})."
                )
        if sum(target_sizes) > usable_dest:
            errors.append(
                f"Total manual partition size ({format_bytes(sum(target_sizes))}) exceeds destination disk "
                f"usable capacity ({format_bytes(usable_dest)})."
            )

    planned_total = sum(target_sizes)
    unallocated = max(0, usable_dest - planned_total)

    items = []
    for i, p in enumerate(src_parts):
        tgt = int(target_sizes[i])
        orig = int(exact_sizes[i])
        mn = int(min_sizes[i])
        items.append({
            "id": p["id"],
            "source_partition_number": int(p.get("partition_number") or (i + 1)),
            "drive_letter": str(p.get("drive_letter") or ""),
            "label": str(p.get("label") or ""),
            "display_label": str(p.get("display_label") or p.get("type") or f"Partition {i + 1}"),
            "type": str(p.get("type") or "Primary"),
            "file_system": str(p.get("file_system") or "NTFS"),
            "is_fixed": fixed_flags[i],
            "is_boot": bool(p.get("is_boot")),
            "is_system": bool(p.get("is_system")),
            "has_usage": bool(p.get("has_usage")),
            "used_bytes": max(0, int(p.get("used") or 0)),
            "original_size": orig,
            "min_size": mn,
            "target_size": tgt,
            "delta_bytes": tgt - orig,
            "pct_of_disk": round((tgt / usable_dest) * 100.0, 2) if usable_dest > 0 else 0.0,
        })

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "mode": mode,
        "partition_style": style,
        "source_disk_number": int(source_disk.get("disk_number", -1)),
        "source_disk_name": str(source_disk.get("name") or ""),
        "source_disk_size": int(source_disk.get("size") or 0),
        "dest_disk_number": int(dest_disk.get("disk_number", -1)),
        "dest_disk_name": str(dest_disk.get("name") or ""),
        "dest_disk_size": dest_size,
        "usable_dest_bytes": usable_dest,
        "has_existing_partitions": len(dest_existing) > 0,
        "existing_partition_count": len(dest_existing),
        "total_exact_bytes": total_exact,
        "total_min_bytes": total_min,
        "planned_total_bytes": planned_total,
        "unallocated_bytes": unallocated,
        "partitions": items,
    }


def _ps_quote(s: str) -> str:
    return "'" + str(s or "").replace("'", "''") + "'"


def _build_progress_helper_ps(progress_file: Path) -> str:
    pf = _ps_quote(str(progress_file))
    return f"""
$ProgressFile = {pf}
function Write-ProgressState($status, $step, $pct, $err) {{
    $obj = @{{
        status = $status
        step = $step
        pct = [int]$pct
        error = [string]$err
        ts = [double]([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()) / 1000.0
    }}
    $json = $obj | ConvertTo-Json -Compress
    $tmp = "$ProgressFile.tmp"
    [System.IO.File]::WriteAllText($tmp, $json, [System.Text.Encoding]::UTF8)
    Move-Item -Path $tmp -Destination $ProgressFile -Force
}}
"""


def build_unallocate_script(dest_disk: dict, progress_file: Path) -> str:
    """Build an elevated PowerShell script that verifies disk identity and unallocates all partitions."""
    dnum = int(dest_disk["disk_number"])
    dname = _ps_quote(str(dest_disk.get("name") or ""))
    dsize = int(dest_disk.get("size") or 0)
    header = _build_progress_helper_ps(progress_file)
    return header + f"""
$ErrorActionPreference = 'Stop'
try {{
    Write-ProgressState 'active' 'Verifying destination disk identity...' 10 ''
    $disk = Get-Disk -Number {dnum}
    if ($null -eq $disk) {{ throw "Destination disk {dnum} no longer exists." }}
    if ($disk.IsBoot -or $disk.IsSystem -or (Get-Partition -DiskNumber {dnum} -ErrorAction SilentlyContinue | Where-Object {{ $_.DriveLetter -eq 'C' }})) {{ throw "Refusing to erase Windows Boot/System disk {dnum}!" }}
    if ($disk.Size -ne {dsize}) {{ throw "Disk {dnum} size changed (expected {dsize}, found $($disk.Size)). Aborting for safety." }}
    if ($disk.FriendlyName -ne {dname}) {{ throw "Disk {dnum} model changed (expected {dname}, found '$($disk.FriendlyName)'). Aborting for safety." }}

    Write-ProgressState 'active' "Clearing all partitions on Disk {dnum + 1} ($($disk.FriendlyName))..." 45 ''
    if ($disk.PartitionStyle -ne 'RAW') {{
        Clear-Disk -Number {dnum} -RemoveData -RemoveOEM -Confirm:$false
    }}
    Write-ProgressState 'completed' "Disk {dnum + 1} is now completely unallocated." 100 ''
}} catch {{
    Write-ProgressState 'failed' 'Unallocate failed' 0 $_.Exception.Message
    exit 1
}}
"""


def normalize_clone_options(options: Optional[dict] = None) -> dict:
    """Normalize and validate cloning options (Macrium-style Advanced Options)."""
    raw = options if isinstance(options, dict) else {}
    copy_mode = str(raw.get("copy_mode") or "intelligent").lower()
    if copy_mode not in ("intelligent", "forensic"):
        copy_mode = "intelligent"
    power_action = str(raw.get("power_action") or "shutdown").lower()
    if power_action not in ("shutdown", "restart", "sleep", "hibernate"):
        power_action = "shutdown"
    return {
        "copy_mode": copy_mode,
        "verify_fs": bool(raw.get("verify_fs", False)),
        "rapid_delta": bool(raw.get("rapid_delta", False)),
        "ssd_trim": bool(raw.get("ssd_trim", True)),
        "power_action_enabled": bool(raw.get("power_action_enabled", False)),
        "power_action": power_action,
    }


def _build_power_action_ps(power_action: str) -> str:
    act = (power_action or "shutdown").lower()
    if act == "restart":
        return (
            "Write-ProgressState 'completed' 'Clone completed. Restarting Windows in 30 seconds (run shutdown /a to cancel).' 100 ''\n"
            "Start-Process -FilePath 'shutdown.exe' -ArgumentList '/r /t 30 /c \"CopyFi clone completed\"' -WindowStyle Hidden"
        )
    if act == "sleep":
        return (
            "Write-ProgressState 'completed' 'Clone completed. Entering Sleep mode...' 100 ''\n"
            "Start-Sleep -Seconds 3\n"
            "Start-Process -FilePath 'rundll32.exe' -ArgumentList 'powrprof.dll,SetSuspendState 0,1,0' -WindowStyle Hidden"
        )
    if act == "hibernate":
        return (
            "Write-ProgressState 'completed' 'Clone completed. Hibernating Windows...' 100 ''\n"
            "Start-Sleep -Seconds 3\n"
            "Start-Process -FilePath 'shutdown.exe' -ArgumentList '/h' -WindowStyle Hidden"
        )
    return (
        "Write-ProgressState 'completed' 'Clone completed. Shutting down Windows in 30 seconds (run shutdown /a to cancel).' 100 ''\n"
        "Start-Process -FilePath 'shutdown.exe' -ArgumentList '/s /t 30 /c \"CopyFi clone completed\"' -WindowStyle Hidden"
    )


def build_clone_script(
    source_disk: dict,
    dest_disk: dict,
    plan: dict,
    progress_file: Path,
    options: Optional[dict] = None,
) -> str:
    """Build an elevated PowerShell script executing the verified partition clone plan."""
    opts = normalize_clone_options(options)
    snum = int(source_disk["disk_number"])
    dnum = int(dest_disk["disk_number"])
    sname = _ps_quote(str(source_disk.get("name") or ""))
    dname = _ps_quote(str(dest_disk.get("name") or ""))
    dsize = int(dest_disk.get("size") or 0)
    style = "GPT" if str(plan.get("partition_style", "GPT")).upper() == "GPT" else "MBR"
    parts_json = _ps_quote(json.dumps(plan["partitions"]))
    fill_end_ps = "$true" if int(plan.get("unallocated_bytes", 0)) == 0 else "$false"

    # Match Macrium Reflect rule: always use Intelligent copy when any target partition is smaller than source
    shrunk_any = any(int(p.get("target_size", 0)) < int(p.get("original_size", 0)) for p in plan.get("partitions", []))
    effective_mode = "intelligent" if shrunk_any else opts["copy_mode"]
    src_size = int(source_disk.get("size") or 0)
    full_disk_selected = len(plan.get("partitions", [])) == len(source_disk.get("partitions") or [])
    raw_sector_copy = (
        effective_mode == "forensic"
        and not is_os_disk(source_disk)
        and full_disk_selected
        and src_size > 0
        and dsize >= src_size
        and not shrunk_any
    )
    if raw_sector_copy:
        done_raw_ps = (
            _build_power_action_ps(opts["power_action"])
            if opts["power_action_enabled"]
            else f"Write-ProgressState 'completed' \"Raw sector-by-sector clone completed onto Disk {dnum + 1}.\" 100 ''"
        )
        return _build_progress_helper_ps(progress_file) + f"""
$ErrorActionPreference = 'Stop'
$srcStream = $null
$dstStream = $null
try {{
    Write-ProgressState 'active' 'Verifying disks for raw sector-by-sector forensic clone...' 2 ''
    $srcDisk = Get-Disk -Number {snum}
    $dstDisk = Get-Disk -Number {dnum}
    if ($null -eq $srcDisk -or $null -eq $dstDisk) {{ throw "Source or destination disk is no longer available." }}
    if ($snum -eq {dnum}) {{ throw "Source and destination cannot be the same disk." }}
    if ($srcDisk.IsBoot -or $srcDisk.IsSystem -or (Get-Partition -DiskNumber {snum} -ErrorAction SilentlyContinue | Where-Object {{ $_.DriveLetter -eq 'C' }})) {{ throw "Raw sector clone is blocked on live OS boot disk. Use Intelligent Copy." }}
    if ($dstDisk.IsBoot -or $dstDisk.IsSystem -or (Get-Partition -DiskNumber {dnum} -ErrorAction SilentlyContinue | Where-Object {{ $_.DriveLetter -eq 'C' }})) {{ throw "Refusing to overwrite active Windows Boot/System disk!" }}
    if ($dstDisk.Size -ne {dsize} -or $dstDisk.FriendlyName -ne {dname}) {{ throw "Destination disk identity changed. Aborting." }}
    if ($srcDisk.FriendlyName -ne {sname}) {{ throw "Source disk identity changed. Aborting." }}
    if ($dstDisk.Size -lt $srcDisk.Size) {{ throw "Destination disk is smaller than source for raw sector copy." }}

    Write-ProgressState 'active' 'Clearing and taking destination disk offline for raw sector write...' 5 ''
    if ($dstDisk.PartitionStyle -ne 'RAW') {{
        Clear-Disk -Number {dnum} -RemoveData -RemoveOEM -Confirm:$false
    }}
    Set-Disk -Number {dnum} -IsOffline $true

    $srcStream = New-Object System.IO.FileStream("\\\\.\\PhysicalDrive{snum}", [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    $dstStream = New-Object System.IO.FileStream("\\\\.\\PhysicalDrive{dnum}", [System.IO.FileMode]::Open, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)

    $bufSize = 4194304
    $buf = New-Object byte[] $bufSize
    $total = [int64]{src_size}
    $copied = [int64]0
    $lastPct = -1
    while ($copied -lt $total) {{
        $toRead = [int][Math]::Min($bufSize, ($total - $copied))
        $read = $srcStream.Read($buf, 0, $toRead)
        if ($read -le 0) {{ break }}
        $dstStream.Write($buf, 0, $read)
        $copied += $read
        $pct = 5 + [int](($copied / $total) * 90)
        if ($pct -ne $lastPct) {{
            $lastPct = $pct
            Write-ProgressState 'active' ("Raw sector copy: " + [Math]::Round($copied / 1GB, 2) + " / " + [Math]::Round($total / 1GB, 2) + " GB") $pct ''
        }}
    }}
    $dstStream.Flush()
    $dstStream.Close(); $dstStream = $null
    $srcStream.Close(); $srcStream = $null

    Write-ProgressState 'active' 'Bringing cloned disk online and refreshing storage cache...' 97 ''
    Set-Disk -Number {dnum} -IsOffline $false
    Update-HostStorageCache
    {done_raw_ps}
}} catch {{
    try {{ Set-Disk -Number {dnum} -IsOffline $false -ErrorAction SilentlyContinue }} catch {{}}
    Write-ProgressState 'failed' 'Raw sector clone failed' 0 $_.Exception.Message
    exit 1
}} finally {{
    if ($dstStream) {{ try {{ $dstStream.Close() }} catch {{}} }}
    if ($srcStream) {{ try {{ $srcStream.Close() }} catch {{}} }}
}}
"""

    verify_fs_ps = "$true" if opts["verify_fs"] else "$false"
    rapid_delta_ps = "$true" if opts["rapid_delta"] else "$false"
    ssd_trim_ps = "$true" if opts["ssd_trim"] else "$false"
    forensic_ps = "$true" if effective_mode == "forensic" else "$false"
    done_ps = (
        _build_power_action_ps(opts["power_action"])
        if opts["power_action_enabled"]
        else f"Write-ProgressState 'completed' \"Disk clone completed cleanly onto Disk {dnum + 1} ($($dstDisk.FriendlyName)).\" 100 ''"
    )
    header = _build_progress_helper_ps(progress_file)

    return header + f"""
$ErrorActionPreference = 'Stop'
$tempSrcMounts = @()
$tempDstMounts = @()
$vssShadowId = $null
$vssMountPath = $null
$VerifyFS = {verify_fs_ps}
$RapidDelta = {rapid_delta_ps}
$EnableTrim = {ssd_trim_ps}
$ForensicMode = {forensic_ps}

function Get-FreeDriveLetter {{
    $used = (Get-PSDrive -PSProvider FileSystem).Name
    foreach ($l in @('Z','Y','X','W','V','U','T','S','R','Q','P','O','N','M','L','K','J')) {{
        if ($used -notcontains $l) {{ return $l }}
    }}
    return $null
}}

try {{
    Write-ProgressState 'active' 'Verifying source and destination disks...' 3 ''
    $srcDisk = Get-Disk -Number {snum}
    $dstDisk = Get-Disk -Number {dnum}
    if ($null -eq $srcDisk -or $null -eq $dstDisk) {{ throw "Source or destination disk is no longer available." }}
    if ($snum -eq {dnum}) {{ throw "Source and destination cannot be the same disk." }}
    if ($dstDisk.IsBoot -or $dstDisk.IsSystem -or (Get-Partition -DiskNumber {dnum} -ErrorAction SilentlyContinue | Where-Object {{ $_.DriveLetter -eq 'C' }})) {{ throw "Refusing to overwrite the active Windows Boot/System disk!" }}
    if ($dstDisk.Size -ne {dsize}) {{ throw "Destination disk size changed. Aborting for safety." }}
    if ($dstDisk.FriendlyName -ne {dname}) {{ throw "Destination disk model mismatch. Aborting for safety." }}
    if ($srcDisk.FriendlyName -ne {sname}) {{ throw "Source disk model mismatch. Aborting for safety." }}

    $planned = ConvertFrom-Json {parts_json}

    # Optional read-only source file system check (chkdsk /scan)
    if ($VerifyFS) {{
        Write-ProgressState 'active' 'Verifying source file system integrity (chkdsk /scan)...' 5 ''
        foreach ($item in $planned) {{
            if (([string]$item.file_system).ToUpper() -eq 'NTFS' -and $item.drive_letter) {{
                $dl = ([string]$item.drive_letter).TrimEnd(':')
                & chkdsk "$($dl):" /scan | Out-Null
                if ($LASTEXITCODE -ge 3) {{
                    throw "File system verification failed on $($dl): (chkdsk exit code $LASTEXITCODE). Run chkdsk /f before cloning."
                }}
            }}
        }}
    }}

    # Check if Rapid Delta Clone can reuse matching destination partition layout
    $useDelta = $false
    $existingDstParts = @(Get-Partition -DiskNumber {dnum} -ErrorAction SilentlyContinue | Sort-Object Offset)
    if ($RapidDelta -and $dstDisk.PartitionStyle -eq '{style}' -and $existingDstParts.Count -eq $planned.Count) {{
        $layoutMatches = $true
        for ($chk = 0; $chk -lt $planned.Count; $chk++) {{
            $ep = $existingDstParts[$chk]
            $ip = $planned[$chk]
            $deltaDiff = [Math]::Abs([int64]$ep.Size - [int64]$ip.target_size)
            if ($deltaDiff -gt 16777216) {{ $layoutMatches = $false; break }}
        }}
        if ($layoutMatches) {{ $useDelta = $true }}
    }}

    if ($useDelta) {{
        Write-ProgressState 'active' "Rapid delta clone: matching layout found on Disk {dnum + 1} - skipping erase and copying changes only..." 8 ''
    }} else {{
        Write-ProgressState 'active' "Erasing and initializing Disk {dnum + 1} ({style})..." 8 ''
        if ($dstDisk.PartitionStyle -ne 'RAW') {{
            Clear-Disk -Number {dnum} -RemoveData -RemoveOEM -Confirm:$false
        }}
        Initialize-Disk -Number {dnum} -PartitionStyle {style}
    }}

    $totalParts = [Math]::Max(1, $planned.Count)
    $destEfiLetter = $null
    $destOsLetter = $null
    $clonedDstParts = @()

    for ($idx = 0; $idx -lt $planned.Count; $idx++) {{
        $item = $planned[$idx]
        $isLast = ($idx -eq ($planned.Count - 1))
        $basePct = 12 + [int](($idx / $totalParts) * 78)
        $endPct = 12 + [int]((($idx + 1) / $totalParts) * 78)
        $srcPart = Get-Partition -DiskNumber {snum} -PartitionNumber ([int]$item.source_partition_number)
        if ($null -eq $srcPart) {{ throw "Source partition $($item.source_partition_number) not found." }}

        $pType = [string]$item.type
        $targetSize = [int64]$item.target_size
        $useMax = ($isLast -and {fill_end_ps})

        if ($useDelta) {{
            $dstPart = $existingDstParts[$idx]
            if ('{style}' -eq 'GPT' -and $pType -eq 'Reserved') {{ continue }}
            $fs = ([string]$item.file_system).ToUpper()
            if ($pType -eq 'EFI System') {{ $fs = 'FAT32' }}
            elseif ($fs -notin @('NTFS', 'FAT32', 'EXFAT')) {{ $fs = 'NTFS' }}
        }} else {{
            Write-ProgressState 'active' "Creating partition $($idx + 1)/${{totalParts}} ($($item.display_label))..." $basePct ''

            $sizeArgs = @{{ DiskNumber = {dnum} }}
            if ($useMax) {{ $sizeArgs['UseMaximumSize'] = $true }} else {{ $sizeArgs['Size'] = $targetSize }}

            if ('{style}' -eq 'GPT' -and $pType -eq 'Reserved') {{
                New-Partition @sizeArgs -GptType '{{e3c9e316-0b5c-4db8-817d-f92df00215ae}}' | Out-Null
                continue
            }}

            $dstPart = $null
            if ('{style}' -eq 'GPT' -and $pType -eq 'EFI System') {{
                $dstPart = New-Partition @sizeArgs -GptType '{{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}}'
            }} elseif ('{style}' -eq 'GPT' -and $pType -eq 'Recovery') {{
                $dstPart = New-Partition @sizeArgs -GptType '{{de94bba4-06d1-4d40-a16a-bfd50179d6ac}}'
            }} else {{
                $dstPart = New-Partition @sizeArgs
            }}

            $fs = ([string]$item.file_system).ToUpper()
            if ($pType -eq 'EFI System') {{
                $fs = 'FAT32'
            }} elseif ($fs -notin @('NTFS', 'FAT32', 'EXFAT')) {{
                $fs = 'NTFS'
            }} elseif ($fs -eq 'FAT32' -and $dstPart.Size -gt 34359738368) {{
                $fs = 'exFAT'
            }}

            $label = [string]$item.label
            if ($label -eq 'None' -or $label -eq 'NO NAME') {{ $label = '' }}
            if ($fs -eq 'FAT32' -and $label.Length -gt 11) {{ $label = $label.Substring(0, 11) }}
            if ($label.Length -gt 32) {{ $label = $label.Substring(0, 32) }}

            $fmtArgs = @{{ Partition = $dstPart; FileSystem = $fs; Confirm = $false }}
            if ($label) {{ $fmtArgs['NewFileSystemLabel'] = $label }}
            Format-Volume @fmtArgs | Out-Null
        }}
        $clonedDstParts += $dstPart

        # Ensure source & destination have temporary drive letters for copying
        $srcLetter = $srcPart.DriveLetter
        if (-not $srcLetter -or [string]$srcLetter -eq "`0") {{
            $srcLetter = Get-FreeDriveLetter
            if (-not $srcLetter) {{ throw "No free drive letter available to mount source partition." }}
            Add-PartitionAccessPath -DiskNumber {snum} -PartitionNumber $srcPart.PartitionNumber -AccessPath "$($srcLetter):\\"
            $tempSrcMounts += @{{ d = {snum}; p = $srcPart.PartitionNumber; l = $srcLetter }}
        }}

        $dstLetter = $dstPart.DriveLetter
        if (-not $dstLetter -or [string]$dstLetter -eq "`0") {{
            $dstLetter = Get-FreeDriveLetter
            if (-not $dstLetter) {{ throw "No free drive letter available to mount destination partition." }}
            Add-PartitionAccessPath -DiskNumber {dnum} -PartitionNumber $dstPart.PartitionNumber -AccessPath "$($dstLetter):\\"
            $tempDstMounts += @{{ d = {dnum}; p = $dstPart.PartitionNumber; l = $dstLetter }}
        }}

        if ($pType -eq 'EFI System') {{ $destEfiLetter = $dstLetter }}
        if ($item.is_boot) {{ $destOsLetter = $dstLetter }}

        $srcRoot = "$($srcLetter):\\"
        $dstRoot = "$($dstLetter):\\"

        # Use VSS snapshot if copying the running Windows boot volume (C:)
        if ($item.is_boot -and ([string]$srcLetter).ToUpper() -eq 'C') {{
            Write-ProgressState 'active' "Creating live VSS snapshot for Windows partition ($($srcLetter):)..." ($basePct + 2) ''
            $vss = (Get-WmiObject -List Win32_ShadowCopy).Create('C:\\', 'ClientAccessible')
            if ($vss.ReturnValue -eq 0) {{
                $vssShadowId = $vss.ShadowID
                $shadowObj = Get-WmiObject Win32_ShadowCopy | Where-Object {{ $_.ID -eq $vssShadowId }}
                $vssMountPath = "$env:TEMP\\CopyFi_VSS_$(Get-Random)"
                cmd /c "mklink /d `"$vssMountPath`" `"$($shadowObj.DeviceObject)\\`"" | Out-Null
                $srcRoot = $vssMountPath
            }}
        }}

        $modeLabel = if ($useDelta) {{ 'Delta syncing' }} elseif ($ForensicMode) {{ 'Full cloning' }} else {{ 'Cloning' }}
        Write-ProgressState 'active' "$modeLabel partition $($idx + 1)/${{totalParts}}: $($item.display_label) -> Disk {dnum + 1}..." ($basePct + 3) ''
        $rcArgs = @($srcRoot, $dstRoot)
        if ($useDelta) {{ $rcArgs += '/MIR' }} else {{ $rcArgs += '/E' }}
        $rcArgs += @('/COPY:DAT', '/DCOPY:DAT', '/XJ', '/R:1', '/W:1', '/MT:8', '/NP', '/NFL', '/NDL')
        if (-not $ForensicMode) {{
            $rcArgs += @('/XD', '$RECYCLE.BIN', 'System Volume Information')
        }} else {{
            $rcArgs += @('/XD', 'System Volume Information')
        }}
        if ($fs -eq 'NTFS') {{ $rcArgs += '/B' }}
        & robocopy @rcArgs | Out-Null
        $rc = $LASTEXITCODE
        if ($rc -ge 8) {{
            throw "Robocopy reported error code $rc while cloning $($item.display_label)."
        }}

        if ($vssMountPath) {{
            cmd /c "rmdir `"$vssMountPath`"" | Out-Null
            $vssMountPath = $null
        }}
        if ($vssShadowId) {{
            Get-WmiObject Win32_ShadowCopy | Where-Object {{ $_.ID -eq $vssShadowId }} | ForEach-Object {{ $_.Delete() }} | Out-Null
            $vssShadowId = $null
        }}

        Write-ProgressState 'active' "Finished partition $($idx + 1)/${{totalParts}} ($($item.display_label))" $endPct ''
    }}

    if ($EnableTrim) {{
        $phys = Get-PhysicalDisk -DeviceNumber {dnum} -ErrorAction SilentlyContinue
        if ($phys -and $phys.MediaType -eq 'SSD') {{
            Write-ProgressState 'active' 'Running SSD TRIM on destination partitions...' 92 ''
            foreach ($tp in $clonedDstParts) {{
                try {{ Optimize-Volume -Partition $tp -ReTrim -ErrorAction SilentlyContinue | Out-Null }} catch {{}}
            }}
        }}
    }}

    if ($destOsLetter -and $destEfiLetter -and '{style}' -eq 'GPT') {{
        Write-ProgressState 'active' 'Updating UEFI boot loader on destination disk...' 95 ''
        & bcdboot "$($destOsLetter):\\Windows" /s "$($destEfiLetter):" /f UEFI | Out-Null
    }} elseif ($destOsLetter -and '{style}' -eq 'MBR') {{
        Write-ProgressState 'active' 'Updating BIOS boot loader on destination disk...' 95 ''
        & bcdboot "$($destOsLetter):\\Windows" /s "$($destOsLetter):" /f BIOS | Out-Null
    }}

    {done_ps}
}} catch {{
    Write-ProgressState 'failed' 'Disk clone failed' 0 $_.Exception.Message
    exit 1
}} finally {{
    if ($vssMountPath -and (Test-Path $vssMountPath)) {{
        cmd /c "rmdir `"$vssMountPath`"" 2>$null | Out-Null
    }}
    if ($vssShadowId) {{
        try {{ Get-WmiObject Win32_ShadowCopy | Where-Object {{ $_.ID -eq $vssShadowId }} | ForEach-Object {{ $_.Delete() }} | Out-Null }} catch {{}}
    }}
    foreach ($m in $tempSrcMounts) {{
        try {{ Remove-PartitionAccessPath -DiskNumber $m.d -PartitionNumber $m.p -AccessPath "$($m.l):\\" -ErrorAction SilentlyContinue }} catch {{}}
    }}
    # Clean temporary EFI/Recovery mount letters on destination
    foreach ($m in $tempDstMounts) {{
        $pt = Get-Partition -DiskNumber $m.d -PartitionNumber $m.p -ErrorAction SilentlyContinue
        if ($pt -and ($pt.Type -in @('System', 'Recovery'))) {{
            try {{ Remove-PartitionAccessPath -DiskNumber $m.d -PartitionNumber $m.p -AccessPath "$($m.l):\\" -ErrorAction SilentlyContinue }} catch {{}}
        }}
    }}
}}
"""


def _launch_elevated_script(script_path: Path, progress_file: Path, title: str, on_event, transfer_id: str, total_bytes: int, peer_label: str) -> Tuple[bool, str]:
    """Launch PowerShell script via standard Windows UAC runas prompt and stream progress to Task Status."""
    if sys.platform != "win32":
        return False, "Disk cloning is only supported on Windows."

    progress_file.parent.mkdir(parents=True, exist_ok=True)
    progress_file.write_text(
        json.dumps({"status": "waiting", "step": "Waiting for Administrator (UAC) approval…", "pct": 0, "error": ""}),
        encoding="utf-8",
    )

    try:
        import ctypes
        params = f'-NoProfile -ExecutionPolicy Bypass -File "{script_path}"'
        res = ctypes.windll.shell32.ShellExecuteW(None, "runas", "powershell.exe", params, None, 0)
        if res <= 32:
            return False, "Administrator (UAC) prompt was declined or cancelled."
    except OSError as exc:
        return False, str(exc)

    on_event("start", {
        "transfer_id": transfer_id,
        "direction": "outgoing",
        "kind": "disk_clone",
        "transport": "local",
        "peer_name": peer_label,
        "peer_host": "This PC",
        "file_count": 1,
        "files_done": 0,
        "total_bytes": max(1, total_bytes),
        "bytes_done": 0,
        "speed": 0,
        "eta": 0,
        "status": "active",
        "current_file": f"{title}: Waiting for Administrator approval…",
    })

    def _poll():
        deadline = time.time() + 60.0
        saw_running = False
        while True:
            time.sleep(0.6)
            try:
                raw = progress_file.read_text(encoding="utf-8-sig").strip()
                data = json.loads(raw) if raw else {}
            except Exception:
                data = {}
            st = str(data.get("status") or "waiting")
            step = str(data.get("step") or "")
            pct = max(0, min(100, int(data.get("pct") or 0)))
            err = str(data.get("error") or "")

            if st == "active":
                saw_running = True
                on_event("progress", {
                    "transfer_id": transfer_id,
                    "status": "active",
                    "current_file": step or title,
                    "file_count": 1,
                    "files_done": 0,
                    "total_bytes": max(1, total_bytes),
                    "bytes_done": int((max(1, total_bytes) * pct) / 100),
                    "speed": 0,
                    "eta": 0,
                })
            elif st == "completed":
                list_physical_disks(force_refresh=True)
                on_event("done", {
                    "transfer_id": transfer_id,
                    "status": "completed",
                    "current_file": step or "Completed",
                    "bytes_done": max(1, total_bytes),
                    "total_bytes": max(1, total_bytes),
                    "files_done": 1,
                    "file_count": 1,
                    "error": step,
                })
                return
            elif st == "failed":
                list_physical_disks(force_refresh=True)
                on_event("done", {
                    "transfer_id": transfer_id,
                    "status": "failed",
                    "error": err or step or "Operation failed",
                })
                return
            elif not saw_running and time.time() > deadline:
                on_event("done", {
                    "transfer_id": transfer_id,
                    "status": "failed",
                    "error": "Timed out waiting for elevated process to start.",
                })
                return

    threading.Thread(target=_poll, name=f"copyfi-clone-{transfer_id[:8]}", daemon=True).start()
    return True, "Started"


def start_unallocate_disk(data_dir: Path, dest_disk_number: int, on_event) -> dict:
    disks = list_physical_disks(force_refresh=True)
    dest = find_disk(disks, dest_disk_number)
    if not dest:
        raise ValueError(f"Destination disk {dest_disk_number} not found.")
    if is_os_disk(dest):
        raise ValueError("Refusing to unallocate the active Windows OS / Boot disk.")

    job_id = f"unalloc-{secrets.token_hex(6)}"
    job_dir = Path(data_dir) / "clone_jobs" / job_id
    job_dir.mkdir(parents=True, exist_ok=True)
    script_path = job_dir / "unallocate.ps1"
    progress_file = job_dir / "progress.json"
    script_path.write_text(build_unallocate_script(dest, progress_file), encoding="utf-8-sig")

    ok, msg = _launch_elevated_script(
        script_path=script_path,
        progress_file=progress_file,
        title=f"Unallocate Disk {dest['display_number']}",
        on_event=on_event,
        transfer_id=job_id,
        total_bytes=int(dest.get("size") or 1),
        peer_label=f"Unallocate Disk {dest['display_number']} ({dest['name']})",
    )
    if not ok:
        raise ValueError(msg)
    return {"ok": True, "transfer_id": job_id}


def start_disk_clone(
    data_dir: Path,
    source_disk_number: int,
    dest_disk_number: int,
    selected_part_ids: List[str],
    mode: str,
    manual_sizes: Optional[Dict[str, int]],
    confirm_erase: bool,
    on_event,
    options: Optional[dict] = None,
) -> dict:
    if not confirm_erase:
        raise ValueError("Explicit confirmation to erase the destination disk is required.")
    disks = list_physical_disks(force_refresh=True)
    src = find_disk(disks, source_disk_number)
    dst = find_disk(disks, dest_disk_number)
    if not src:
        raise ValueError(f"Source disk {source_disk_number} not found.")
    if not dst:
        raise ValueError(f"Destination disk {dest_disk_number} not found.")

    opts = normalize_clone_options(options)
    plan = compute_clone_layout(src, dst, selected_part_ids=selected_part_ids, mode=mode, manual_sizes=manual_sizes)
    if not plan["ok"]:
        raise ValueError("; ".join(plan["errors"]))

    plan["options"] = opts
    job_id = f"clone-{secrets.token_hex(6)}"
    job_dir = Path(data_dir) / "clone_jobs" / job_id
    job_dir.mkdir(parents=True, exist_ok=True)
    script_path = job_dir / "clone.ps1"
    progress_file = job_dir / "progress.json"
    script_path.write_text(build_clone_script(src, dst, plan, progress_file, options=opts), encoding="utf-8-sig")

    ok, msg = _launch_elevated_script(
        script_path=script_path,
        progress_file=progress_file,
        title=f"Clone Disk {src['display_number']} → Disk {dst['display_number']}",
        on_event=on_event,
        transfer_id=job_id,
        total_bytes=max(1, int(plan["planned_total_bytes"])),
        peer_label=f"Clone Disk {src['display_number']} → Disk {dst['display_number']} ({dst['name']})",
    )
    if not ok:
        raise ValueError(msg)
    return {"ok": True, "transfer_id": job_id, "plan": plan}
