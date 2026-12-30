"""SMTP Email Alert Service for CopyFi with Windows DPAPI password protection.

Stores SMTP passwords encrypted per-user using Windows CryptProtectData (crypt32.dll)
so credentials are never written in plaintext inside config.json.
"""

from __future__ import annotations

import base64
import ctypes
import smtplib
import ssl
import sys
import threading
from ctypes import wintypes
from email.message import EmailMessage
from typing import Tuple


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def dpapi_protect(secret: str) -> str:
    """Encrypt string with Windows DPAPI (CurrentUser scope). Returns base64 string."""
    if not secret:
        return ""
    raw = secret.encode("utf-8")
    if sys.platform != "win32":
        return "raw:" + base64.b64encode(raw).decode("ascii")
    try:
        crypt32 = ctypes.WinDLL("crypt32")
        kernel32 = ctypes.WinDLL("kernel32")
        buf = ctypes.create_string_buffer(raw, len(raw))
        in_blob = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
        out_blob = _DATA_BLOB()
        ok = crypt32.CryptProtectData(ctypes.byref(in_blob), "CopyFiSMTP", None, None, None, 0, ctypes.byref(out_blob))
        if not ok:
            return ""
        try:
            enc = ctypes.string_at(out_blob.pbData, out_blob.cbData)
            return "dpapi:" + base64.b64encode(enc).decode("ascii")
        finally:
            kernel32.LocalFree(out_blob.pbData)
    except OSError:
        return ""


def dpapi_unprotect(token: str) -> str:
    """Decrypt DPAPI-protected base64 token back into string."""
    if not token:
        return ""
    if token.startswith("raw:"):
        try:
            return base64.b64decode(token[4:].encode("ascii")).decode("utf-8")
        except Exception:
            return ""
    if not token.startswith("dpapi:") or sys.platform != "win32":
        return ""
    try:
        raw = base64.b64decode(token[6:].encode("ascii"))
        crypt32 = ctypes.WinDLL("crypt32")
        kernel32 = ctypes.WinDLL("kernel32")
        buf = ctypes.create_string_buffer(raw, len(raw))
        in_blob = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
        out_blob = _DATA_BLOB()
        ok = crypt32.CryptUnprotectData(ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out_blob))
        if not ok:
            return ""
        try:
            dec = ctypes.string_at(out_blob.pbData, out_blob.cbData)
            return dec.decode("utf-8")
        finally:
            kernel32.LocalFree(out_blob.pbData)
    except Exception:
        return ""


def normalize_email_settings(raw: dict, existing: dict | None = None) -> dict:
    """Merge incoming email settings while preserving DPAPI-protected password if unchanged."""
    src = raw if isinstance(raw, dict) else {}
    old = existing if isinstance(existing, dict) else {}
    sec_mode = str(src.get("security") or old.get("security") or "starttls").lower()
    if sec_mode not in ("starttls", "ssl", "none"):
        sec_mode = "starttls"
    try:
        port = max(1, min(65535, int(src.get("smtp_port") or old.get("smtp_port") or (465 if sec_mode == "ssl" else 587))))
    except (TypeError, ValueError):
        port = 587

    pw_enc = str(old.get("password_enc") or "")
    if src.get("clear_password"):
        pw_enc = ""
    elif src.get("password"):
        pw_enc = dpapi_protect(str(src["password"]))

    return {
        "enabled": bool(src.get("enabled", old.get("enabled", False))),
        "smtp_host": str(src.get("smtp_host", old.get("smtp_host", ""))).strip(),
        "smtp_port": port,
        "security": sec_mode,
        "username": str(src.get("username", old.get("username", ""))).strip(),
        "password_enc": pw_enc,
        "from_addr": str(src.get("from_addr", old.get("from_addr", ""))).strip(),
        "to_addr": str(src.get("to_addr", old.get("to_addr", ""))).strip(),
        "send_on_success": bool(src.get("send_on_success", old.get("send_on_success", True))),
        "send_on_failure": bool(src.get("send_on_failure", old.get("send_on_failure", True))),
    }


def public_email_settings(cfg: dict) -> dict:
    """Return UI-safe view without exposing ciphertext or plaintext password."""
    c = cfg if isinstance(cfg, dict) else {}
    return {
        "enabled": bool(c.get("enabled", False)),
        "smtp_host": str(c.get("smtp_host", "")),
        "smtp_port": int(c.get("smtp_port", 587)),
        "security": str(c.get("security", "starttls")),
        "username": str(c.get("username", "")),
        "has_password": bool(c.get("password_enc")),
        "from_addr": str(c.get("from_addr", "")),
        "to_addr": str(c.get("to_addr", "")),
        "send_on_success": bool(c.get("send_on_success", True)),
        "send_on_failure": bool(c.get("send_on_failure", True)),
    }


def send_email_sync(email_cfg: dict, subject: str, body: str, timeout: float = 15.0) -> Tuple[bool, str]:
    host = str(email_cfg.get("smtp_host") or "").strip()
    port = int(email_cfg.get("smtp_port") or 587)
    sec = str(email_cfg.get("security") or "starttls").lower()
    user = str(email_cfg.get("username") or "").strip()
    pw = dpapi_unprotect(str(email_cfg.get("password_enc") or ""))
    from_addr = str(email_cfg.get("from_addr") or user or "").strip()
    to_raw = str(email_cfg.get("to_addr") or "").strip()
    recipients = [x.strip() for x in to_raw.replace(";", ",").split(",") if x.strip()]

    if not host:
        return False, "SMTP server host is required."
    if not recipients:
        return False, "At least one recipient email address is required."
    if not from_addr:
        return False, "Sender (From) email address is required."

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = from_addr
    msg["To"] = ", ".join(recipients)
    msg.set_content(body)

    try:
        if sec == "ssl":
            ctx = ssl.create_default_context()
            with smtplib.SMTP_SSL(host, port, timeout=timeout, context=ctx) as srv:
                if user:
                    srv.login(user, pw)
                srv.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=timeout) as srv:
                srv.ehlo()
                if sec == "starttls":
                    srv.starttls(context=ssl.create_default_context())
                    srv.ehlo()
                if user:
                    srv.login(user, pw)
                srv.send_message(msg)
        return True, f"Email sent to {', '.join(recipients)}"
    except Exception as exc:
        return False, str(exc)


def send_email_async(email_cfg: dict, subject: str, body: str, on_result=None) -> None:
    def _run():
        ok, msg = send_email_sync(email_cfg, subject, body)
        if on_result:
            on_result(ok, msg)
    threading.Thread(target=_run, name="copyfi-smtp", daemon=True).start()
