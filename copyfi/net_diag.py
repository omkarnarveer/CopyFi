"""Windows network/firewall diagnostics & Task Scheduler integration for CopyFi."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Tuple

CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


def diagnose_lan_access(share_port: int, discovery_port: int) -> dict:
    """Inspect Windows network profile (Public/Private) and inbound firewall rules."""
    if sys.platform != "win32":
        return {
            "ok": True,
            "platform": sys.platform,
            "profiles": [],
            "has_public_profile": False,
            "firewall_lan_ok": True,
            "firewall_disc_ok": True,
            "warnings": [],
        }

    profiles: List[dict] = []
    warnings: List[str] = []
    has_public = False
    try:
        ps = (
            "Get-NetConnectionProfile | Select-Object Name,InterfaceAlias,NetworkCategory "
            "| ConvertTo-Json -Compress"
        )
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps],
            capture_output=True, text=True, timeout=6, creationflags=CREATE_NO_WINDOW,
        )
        raw = (proc.stdout or "").strip()
        if raw:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                parsed = [parsed]
            for p in parsed:
                cat = str(p.get("NetworkCategory") or "")
                profiles.append({
                    "name": str(p.get("Name") or ""),
                    "alias": str(p.get("InterfaceAlias") or ""),
                    "category": cat,
                })
                if cat.lower() == "public":
                    has_public = True
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        pass

    fw_lan_ok = False
    fw_disc_ok = False
    try:
        r1 = subprocess.run(
            ["netsh", "advfirewall", "firewall", "show", "rule", "name=CopyFi LAN"],
            capture_output=True, text=True, timeout=4, creationflags=CREATE_NO_WINDOW,
        )
        fw_lan_ok = (r1.returncode == 0) and (str(share_port) in (r1.stdout or ""))
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        r2 = subprocess.run(
            ["netsh", "advfirewall", "firewall", "show", "rule", "name=CopyFi Discovery"],
            capture_output=True, text=True, timeout=4, creationflags=CREATE_NO_WINDOW,
        )
        fw_disc_ok = (r2.returncode == 0) and (str(discovery_port) in (r2.stdout or ""))
    except (OSError, subprocess.SubprocessError):
        pass

    if not fw_lan_ok:
        warnings.append(f"Inbound Windows Firewall rule for TCP port {share_port} is missing — phones may be unable to connect.")
    if has_public:
        warnings.append("Your Wi-Fi network profile is set to Public. Windows may block incoming phone connections unless Firewall rules are allowed or profile is switched to Private.")
    warnings.append("If your phone still cannot open the link, check that PC and phone are on the same Wi-Fi band and router AP/Client Isolation is off.")

    return {
        "ok": True,
        "platform": "win32",
        "profiles": profiles,
        "has_public_profile": has_public,
        "firewall_lan_ok": fw_lan_ok,
        "firewall_disc_ok": fw_disc_ok,
        "share_port": int(share_port),
        "discovery_port": int(discovery_port),
        "warnings": warnings,
    }


def _task_name(schedule_id: str) -> str:
    safe = "".join(c for c in (schedule_id or "default") if c.isalnum() or c in "-_")[:40]
    return f"CopyFi_Backup_{safe}"


def _build_exe_command(definition_id: str) -> str:
    if getattr(sys, "frozen", False):
        exe = str(Path(sys.executable).resolve())
        return f'"{exe}" --run-definition "{definition_id}"'
    main_py = str((Path(__file__).resolve().parent.parent / "main.py").resolve())
    return f'"{sys.executable}" "{main_py}" --run-definition "{definition_id}"'


def register_windows_task(schedule: dict) -> Tuple[bool, str]:
    """Register a Windows Task Scheduler job so a backup runs even when CopyFi is closed."""
    if sys.platform != "win32":
        return False, "Windows Task Scheduler is only supported on Windows."
    sid = str(schedule.get("id") or "")
    def_id = str(schedule.get("definition_id") or "")
    if not sid or not def_id:
        return False, "Schedule ID and definition ID are required."
    freq = str(schedule.get("frequency") or "daily").lower()
    hhmm = str(schedule.get("time_hhmm") or "02:00")
    tname = _task_name(sid)
    tr = _build_exe_command(def_id)
    cmd = ["schtasks", "/Create", "/F", "/TN", tname, "/TR", tr]
    if freq == "weekly":
        days = ["MON", "TUE", "WED", "THU", "FRI", "SAT", "SUN"]
        wd = max(0, min(6, int(schedule.get("weekday") or 0)))
        cmd += ["/SC", "WEEKLY", "/D", days[wd], "/ST", hhmm]
    elif freq == "hourly":
        hrs = max(1, min(23, int(schedule.get("every_hours") or 1)))
        cmd += ["/SC", "HOURLY", "/MO", str(hrs)]
    else:
        cmd += ["/SC", "DAILY", "/ST", hhmm]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10, creationflags=CREATE_NO_WINDOW)
        if proc.returncode == 0:
            return True, f"Registered Windows Scheduled Task: {tname}"
        return False, (proc.stderr or proc.stdout or "schtasks failed").strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)


def remove_windows_task(schedule_id: str) -> Tuple[bool, str]:
    if sys.platform != "win32":
        return False, "Windows only."
    tname = _task_name(schedule_id)
    try:
        proc = subprocess.run(
            ["schtasks", "/Delete", "/F", "/TN", tname],
            capture_output=True, text=True, timeout=10, creationflags=CREATE_NO_WINDOW,
        )
        if proc.returncode == 0:
            return True, f"Removed Windows Scheduled Task: {tname}"
        return False, (proc.stderr or proc.stdout or "Task not found").strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)
