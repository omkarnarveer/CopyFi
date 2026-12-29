"""Native Windows System Tray icon & popup balloon/toast notifications (zero extra dependencies).

Uses System.Windows.Forms.NotifyIcon via pythonnet/clr (already bundled with pywebview).
Falls back silently when running headless or on non-Windows platforms.
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
from pathlib import Path
from typing import Callable, Optional

CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


class SystemTrayManager:
    """Hosts a Windows System Tray icon with context menu and native popup notifications."""

    def __init__(
        self,
        icon_path: Optional[Path],
        tooltip: str,
        on_show: Callable[[], None],
        on_exit: Callable[[], None],
        on_open_recv: Callable[[], None],
        on_pause_all: Callable[[], None],
        on_resume_all: Callable[[], None],
    ) -> None:
        self._icon_path = icon_path
        self._tooltip = tooltip[:63]
        self._on_show = on_show
        self._on_exit = on_exit
        self._on_open_recv = on_open_recv
        self._on_pause_all = on_pause_all
        self._on_resume_all = on_resume_all

        self._notify_icon = None
        self._winforms_app = None
        self._ready = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.active = False

    def start(self) -> bool:
        if sys.platform != "win32":
            return False
        t = threading.Thread(target=self._run_loop, name="copyfi-tray", daemon=True)
        self._thread = t
        t.start()
        self._ready.wait(timeout=3.0)
        return self.active

    def _run_loop(self) -> None:
        try:
            import clr  # type: ignore
            clr.AddReference("System.Windows.Forms")
            clr.AddReference("System.Drawing")
            import System.Drawing  # type: ignore
            import System.Windows.Forms as WF  # type: ignore

            ni = WF.NotifyIcon()
            ni.Text = self._tooltip
            if self._icon_path and self._icon_path.exists():
                ni.Icon = System.Drawing.Icon(str(self._icon_path))
            else:
                ni.Icon = System.Drawing.SystemIcons.Application

            menu = WF.ContextMenuStrip()

            def _add_item(text: str, handler, bold: bool = False):
                item = WF.ToolStripMenuItem(text)
                if bold:
                    item.Font = System.Drawing.Font(item.Font, System.Drawing.FontStyle.Bold)
                item.Click += lambda _s, _e: threading.Thread(target=handler, daemon=True).start()
                menu.Items.Add(item)

            _add_item("Open CopyFi", self._on_show, bold=True)
            _add_item("Open Receive Folder", self._on_open_recv)
            menu.Items.Add(WF.ToolStripSeparator())
            _add_item("Pause Active Transfers", self._on_pause_all)
            _add_item("Resume Interrupted Transfers", self._on_resume_all)
            menu.Items.Add(WF.ToolStripSeparator())
            _add_item("Exit CopyFi", self._on_exit)

            ni.ContextMenuStrip = menu
            ni.DoubleClick += lambda _s, _e: threading.Thread(target=self._on_show, daemon=True).start()
            ni.BalloonTipClicked += lambda _s, _e: threading.Thread(target=self._on_show, daemon=True).start()
            ni.Visible = True

            self._notify_icon = ni
            self._winforms_app = WF.Application
            self.active = True
            self._ready.set()
            WF.Application.Run()
        except Exception:
            self.active = False
            self._ready.set()

    def notify(self, title: str, message: str, level: str = "info", timeout_ms: int = 5000) -> bool:
        """Show a native Windows popup balloon/toast notification."""
        if self._notify_icon is not None and self.active:
            try:
                import System.Windows.Forms as WF  # type: ignore
                icon = WF.ToolTipIcon.Info
                if level in ("error", "err"):
                    icon = WF.ToolTipIcon.Error
                elif level in ("warning", "warn"):
                    icon = WF.ToolTipIcon.Warning
                self._notify_icon.ShowBalloonTip(int(timeout_ms), title[:63], message[:255], icon)
                return True
            except Exception:
                pass
        return _ps_toast_fallback(title, message)

    def stop(self) -> None:
        ni = self._notify_icon
        self._notify_icon = None
        self.active = False
        if ni is not None:
            try:
                ni.Visible = False
                ni.Dispose()
            except Exception:
                pass
        app = self._winforms_app
        self._winforms_app = None
        if app is not None:
            try:
                app.ExitThread()
            except Exception:
                pass


def _ps_toast_fallback(title: str, message: str) -> bool:
    if sys.platform != "win32":
        return False
    t = title.replace("'", "''")[:64]
    m = message.replace("'", "''")[:200]
    script = (
        "Add-Type -AssemblyName System.Windows.Forms;"
        "$n = New-Object System.Windows.Forms.NotifyIcon;"
        "$n.Icon = [System.Drawing.SystemIcons]::Information;"
        "$n.Visible = $true;"
        f"$n.ShowBalloonTip(4000, '{t}', '{m}', [System.Windows.Forms.ToolTipIcon]::Info);"
        "Start-Sleep -Milliseconds 4200; $n.Dispose()"
    )
    try:
        subprocess.Popen(
            ["powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script],
            creationflags=CREATE_NO_WINDOW,
        )
        return True
    except OSError:
        return False
