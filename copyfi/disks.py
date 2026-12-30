"""Physical disk and partition enumeration for CopyFi (Macrium-style Local Disks view).

Queries Windows Get-Disk / Get-Partition / Get-Volume in a single hidden PowerShell call
(no console flash, no admin required), falling back cleanly to Win32 logical drives.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from typing import Dict, List

from .utils import list_drives

CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0

_CACHE_LOCK = threading.Lock()
_CACHE_DATA: List[dict] = []
_CACHE_TS = 0.0
_CACHE_TTL = 10.0

_PS_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$disks = @(Get-Disk | Select-Object Number, FriendlyName, PartitionStyle, Guid, Signature, Size, LogicalSectorSize, BusType)
$phys = @(Get-PhysicalDisk | Select-Object DeviceId, MediaType)
$parts = @(Get-Partition | Select-Object DiskNumber, PartitionNumber, DriveLetter, Type, Size, Offset, GptType, MbrType, IsActive, IsBoot, IsSystem)
$vols = @(Get-Volume | Select-Object DriveLetter, FileSystemLabel, FileSystem, Size, SizeRemaining, DriveType)
@{ disks = $disks; physical = $phys; partitions = $parts; volumes = $vols } | ConvertTo-Json -Depth 4 -Compress
"""


def _query_windows_disks() -> List[dict]:
    if sys.platform != "win32":
        return []
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", _PS_SCRIPT],
            capture_output=True,
            text=True,
            timeout=20,
            creationflags=CREATE_NO_WINDOW,
        )
        raw = (proc.stdout or "").strip()
        if not raw:
            return []
        data = json.loads(raw)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError, ValueError):
        return []

    raw_disks = data.get("disks") or []
    raw_phys = data.get("physical") or []
    raw_parts = data.get("partitions") or []
    raw_vols = data.get("volumes") or []
    if isinstance(raw_disks, dict):
        raw_disks = [raw_disks]
    if isinstance(raw_phys, dict):
        raw_phys = [raw_phys]
    if isinstance(raw_parts, dict):
        raw_parts = [raw_parts]
    if isinstance(raw_vols, dict):
        raw_vols = [raw_vols]

    media_by_num: Dict[int, str] = {}
    for pd in raw_phys:
        try:
            did = int(str(pd.get("DeviceId", "")).strip())
            mt = str(pd.get("MediaType") or "").strip()
            if mt:
                media_by_num[did] = mt
        except (TypeError, ValueError):
            continue

    vol_by_letter: Dict[str, dict] = {}
    for v in raw_vols:
        dl = v.get("DriveLetter")
        if dl:
            vol_by_letter[str(dl).upper()] = v

    parts_by_disk: Dict[int, List[dict]] = {}
    for p in raw_parts:
        dn = int(p.get("DiskNumber") or 0)
        parts_by_disk.setdefault(dn, []).append(p)

    # Also cross-check Win32 drive list for USB/removable drives whose Get-Volume might omit size
    logical_by_letter: Dict[str, dict] = {
        d["letter"].upper(): d for d in list_drives() if len(str(d.get("letter", ""))) == 1
    }

    disks_out: List[dict] = []
    for d in sorted(raw_disks, key=lambda x: int(x.get("Number") or 0)):
        num = int(d.get("Number") or 0)
        style = str(d.get("PartitionStyle") or "RAW")
        bus = str(d.get("BusType") or "SATA")
        sector_size = int(d.get("LogicalSectorSize") or 512)
        if sector_size <= 0:
            sector_size = 512
        disk_size = int(d.get("Size") or 0)
        guid = str(d.get("Guid") or "")
        sig = d.get("Signature")
        if guid:
            id_tag = guid
        elif sig is not None:
            id_tag = f"[{int(sig) & 0xFFFFFFFF:08X}]"
        else:
            id_tag = ""

        parts_out: List[dict] = []
        raw_list = sorted(parts_by_disk.get(num, []), key=lambda x: int(x.get("Offset") or 0))
        for p in raw_list:
            pnum = int(p.get("PartitionNumber") or 0)
            dl_raw = p.get("DriveLetter")
            dl = str(dl_raw).upper() if dl_raw and str(dl_raw).strip() not in ("", "\x00") else ""
            psize = int(p.get("Size") or 0)
            poff = int(p.get("Offset") or 0)
            start_sec = poff // sector_size
            end_sec = (poff + psize) // sector_size - 1 if psize > 0 else start_sec

            vol = vol_by_letter.get(dl, {}) if dl else {}
            ld = logical_by_letter.get(dl, {}) if dl else {}

            fs = str(vol.get("FileSystem") or ld.get("filesystem") or "").strip()
            label = str(vol.get("FileSystemLabel") or ld.get("label") or "").strip()
            ptype = str(p.get("Type") or "Primary")
            if ptype == "System":
                ptype_label = "EFI System"
                if not fs:
                    fs = "FAT32"
            elif ptype == "Reserved":
                ptype_label = "Reserved"
                if not fs:
                    fs = "Unformatted"
            elif ptype == "Recovery":
                ptype_label = "Recovery"
                if not fs:
                    fs = "NTFS"
            elif ptype == "IFS":
                ptype_label = "Primary"
            elif ptype == "Basic":
                ptype_label = "Primary"
            else:
                ptype_label = ptype

            total = int(vol.get("Size") or ld.get("total") or psize)
            free_raw = vol.get("SizeRemaining")
            if free_raw is not None:
                free = int(free_raw)
                used = max(0, total - free)
                has_usage = total > 0
            elif ld.get("ready"):
                free = int(ld.get("free") or 0)
                used = int(ld.get("used") or 0)
                total = int(ld.get("total") or psize)
                has_usage = total > 0
            else:
                free = 0
                used = 0
                has_usage = False

            path = f"{dl}:\\" if dl else ""
            ready = bool(dl and (ld.get("ready") or bool(vol)))
            if not fs:
                fs = "Unformatted" if not ready else "RAW"

            used_pct = round((used / total) * 100, 1) if has_usage and total > 0 else 0.0
            parts_out.append({
                "id": f"disk{num}-part{pnum}",
                "disk_number": num,
                "display_disk": num + 1,
                "partition_number": pnum,
                "drive_letter": dl,
                "path": path,
                "label": label or ("NO NAME" if ptype == "System" else "None"),
                "display_label": f"{label} ({dl}:)" if (label and dl) else (f"({dl}:)" if dl else (f"NO NAME (None)" if ptype == "System" else "(None)")),
                "type": ptype_label,
                "file_system": fs,
                "size": total or psize,
                "partition_size": psize,
                "used": used,
                "free": free,
                "used_pct": used_pct,
                "has_usage": has_usage,
                "offset": poff,
                "start_sector": start_sec,
                "end_sector": end_sec,
                "is_active": bool(p.get("IsActive")),
                "is_boot": bool(p.get("IsBoot")),
                "is_system": bool(p.get("IsSystem") or ptype == "System"),
                "is_mounted": bool(dl),
                "ready": ready,
                "shareable": bool(dl and ready),
                "bus_type": bus,
                "partition_style": style,
                "disk_name": str(d.get("FriendlyName") or f"Disk {num + 1}"),
            })

        disks_out.append({
            "disk_number": num,
            "display_number": num + 1,
            "name": str(d.get("FriendlyName") or f"Disk {num + 1}"),
            "partition_style": style,
            "bus_type": bus,
            "media_type": media_by_num.get(num, "USB" if bus.upper() == "USB" else "Unspecified"),
            "is_usb": bus.upper() == "USB",
            "id_tag": id_tag,
            "sector_size": sector_size,
            "size": disk_size,
            "partitions": parts_out,
        })
    return disks_out


def _fallback_disks_from_drives() -> List[dict]:
    drives = list_drives()
    disks: List[dict] = []
    for idx, d in enumerate(drives):
        total = int(d.get("total") or 0)
        used = int(d.get("used") or 0)
        free = int(d.get("free") or 0)
        pct = round((used / total) * 100, 1) if total > 0 else 0.0
        disks.append({
            "disk_number": idx,
            "display_number": idx + 1,
            "name": d["name"],
            "partition_style": "Volume",
            "bus_type": "USB" if d.get("type") == "Removable" else "Fixed",
            "media_type": "USB" if d.get("type") == "Removable" else "Unspecified",
            "is_usb": d.get("type") == "Removable",
            "id_tag": "",
            "sector_size": 512,
            "size": total,
            "partitions": [{
                "id": f"vol-{idx}",
                "disk_number": idx,
                "display_disk": idx + 1,
                "partition_number": 1,
                "drive_letter": d["letter"],
                "path": d["path"],
                "label": d.get("label") or "None",
                "display_label": d["name"],
                "type": d.get("type") or "Primary",
                "file_system": d.get("filesystem") or "NTFS",
                "size": total,
                "partition_size": total,
                "used": used,
                "free": free,
                "used_pct": pct,
                "has_usage": total > 0,
                "offset": 0,
                "start_sector": 0,
                "end_sector": 0,
                "is_active": False,
                "is_boot": False,
                "is_system": False,
                "is_mounted": True,
                "ready": bool(d.get("ready")),
                "shareable": bool(d.get("ready")),
                "bus_type": "USB" if d.get("type") == "Removable" else "Fixed",
                "partition_style": "Volume",
                "disk_name": d["name"],
            }],
        })
    return disks


def list_physical_disks(force_refresh: bool = False) -> List[dict]:
    global _CACHE_DATA, _CACHE_TS
    with _CACHE_LOCK:
        if not force_refresh and _CACHE_DATA and (time.time() - _CACHE_TS) < _CACHE_TTL:
            return list(_CACHE_DATA)
    disks = _query_windows_disks()
    if not disks:
        disks = _fallback_disks_from_drives()
    with _CACHE_LOCK:
        _CACHE_DATA = disks
        _CACHE_TS = time.time()
        return list(_CACHE_DATA)
