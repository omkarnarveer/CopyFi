"""Native Windows File & Folder Picker Dialogs (zero tkinter dependency).

Uses PowerShell STA + System.Windows.Forms (OpenFileDialog / FolderBrowserDialog)
with a hidden TopMost owner form so dialogs always appear in front of CopyFi
without relying on Python's Tcl/Tk installation.
"""

from __future__ import annotations

import json
import subprocess
import sys
from typing import List, Tuple

CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


def _ps_quote(s: str) -> str:
    return "'" + str(s or "").replace("'", "''") + "'"


def _run_sta_ps(script: str, timeout: int = 300) -> str:
    if sys.platform != "win32":
        return ""
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-STA", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
        )
        return (proc.stdout or "").strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def pick_files(
    title: str = "CopyFi - Select Files",
    file_filter: str = "All files (*.*)|*.*",
    multi: bool = True,
) -> List[str]:
    """Open native Windows OpenFileDialog and return selected path(s)."""
    if sys.platform != "win32":
        return []
    multi_ps = "$true" if multi else "$false"
    script = (
        "Add-Type -AssemblyName System.Windows.Forms | Out-Null; "
        "$owner = New-Object System.Windows.Forms.Form; "
        "$owner.TopMost = $true; $owner.StartPosition = 'CenterScreen'; "
        "$owner.Width = 0; $owner.Height = 0; $owner.ShowInTaskbar = $false; "
        "$dlg = New-Object System.Windows.Forms.OpenFileDialog; "
        f"$dlg.Title = {_ps_quote(title)}; "
        f"$dlg.Filter = {_ps_quote(file_filter)}; "
        f"$dlg.Multiselect = {multi_ps}; "
        "$dlg.CheckFileExists = $true; "
        "if ($dlg.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) { "
        "  @($dlg.FileNames) | ConvertTo-Json -Compress "
        "} else { '[]' }; "
        "$owner.Dispose()"
    )
    raw = _run_sta_ps(script)
    if not raw:
        return []
    try:
        val = json.loads(raw)
        if isinstance(val, str):
            return [val] if val else []
        if isinstance(val, list):
            return [str(x) for x in val if x]
    except json.JSONDecodeError:
        pass
    return []


def pick_single_file(title: str, file_filter: str = "All files (*.*)|*.*") -> str:
    res = pick_files(title=title, file_filter=file_filter, multi=False)
    return res[0] if res else ""


def pick_folder(title: str = "CopyFi - Select Folder", initial_dir: str = "") -> str:
    """Open native Windows FolderBrowserDialog and return selected folder path."""
    if sys.platform != "win32":
        return ""
    init_line = f"$dlg.SelectedPath = {_ps_quote(initial_dir)}; " if initial_dir else ""
    script = (
        "Add-Type -AssemblyName System.Windows.Forms | Out-Null; "
        "$owner = New-Object System.Windows.Forms.Form; "
        "$owner.TopMost = $true; $owner.StartPosition = 'CenterScreen'; "
        "$owner.Width = 0; $owner.Height = 0; $owner.ShowInTaskbar = $false; "
        "$dlg = New-Object System.Windows.Forms.FolderBrowserDialog; "
        f"$dlg.Description = {_ps_quote(title)}; "
        "$dlg.ShowNewFolderButton = $true; "
        + init_line
        + "if ($dlg.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) { "
        "  $dlg.SelectedPath "
        "}; "
        "$owner.Dispose()"
    )
    return _run_sta_ps(script)


def pick_image_file(title: str = "Select CopyFi Disk Image") -> str:
    return pick_single_file(
        title=title,
        file_filter="CopyFi Disk Images (*.cfimg;*.cfimg.001;*.ffu)|*.cfimg;*.cfimg.001;*.ffu|All files (*.*)|*.*",
    )
