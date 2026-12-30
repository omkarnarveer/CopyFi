"""Persistent JSON stores for Web Drop inbox pushes and known/trusted phones."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Dict, List


def _atomic_write_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _read_json(path: Path, default):
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def save_web_inbox(path: Path, inbox: Dict[str, dict]) -> None:
    """Persist active/non-expired Web Drop inbox items atomically."""
    now = time.time()
    serializable = {}
    for iid, item in inbox.items():
        if float(item.get("expires_at", 0)) < now:
            continue
        if item.get("status") in ("cancelled", "declined"):
            continue
        copy = {}
        for k, v in item.items():
            if isinstance(v, set):
                copy[k] = sorted(v)
            elif k == "files" and isinstance(v, list):
                copy[k] = [dict(f) for f in v]
            else:
                copy[k] = v
        serializable[iid] = copy
    try:
        _atomic_write_json(path, serializable)
    except OSError:
        pass


def load_web_inbox(path: Path) -> Dict[str, dict]:
    """Load persisted Web Drop inbox items, pruning expired ones."""
    raw = _read_json(path, {})
    if not isinstance(raw, dict):
        return {}
    now = time.time()
    out: Dict[str, dict] = {}
    for iid, item in raw.items():
        if not isinstance(item, dict):
            continue
        if float(item.get("expires_at", 0)) < now:
            continue
        if item.get("status") in ("cancelled", "declined"):
            continue
        rec = dict(item)
        rec["downloaded_files"] = set(rec.get("downloaded_files") or [])
        rec["dismissed_by"] = set(rec.get("dismissed_by") or [])
        out[iid] = rec
    return out


def save_known_web_clients(path: Path, known: Dict[str, dict]) -> None:
    try:
        _atomic_write_json(path, known)
    except OSError:
        pass


def load_known_web_clients(path: Path) -> Dict[str, dict]:
    raw = _read_json(path, {})
    if not isinstance(raw, dict):
        return {}
    out: Dict[str, dict] = {}
    for cid, rec in raw.items():
        if isinstance(rec, dict) and cid:
            out[cid] = {
                "client_id": cid,
                "name": str(rec.get("name") or "")[:64],
                "custom_name": str(rec.get("custom_name") or "")[:64],
                "device_hint": str(rec.get("device_hint") or "Web Browser"),
                "approved": bool(rec.get("approved", False)),
                "last_ip": str(rec.get("last_ip") or ""),
                "last_seen": float(rec.get("last_seen") or 0),
            }
    return out
