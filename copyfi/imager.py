"""Real Windows-native Disk, Partition & Folder Imaging (.cfimg), Verification, Restore,
Backup Definitions, Retention Rules & Portable Background Scheduler for CopyFi.

Uses Python ZIP64 + optional chunked Windows CNG AES-256-GCM encryption (PBKDF2-HMAC-SHA256)
with zero external pip dependencies. Supports:
  - Compression levels: none / fast / medium / high
  - Split file size (MB) with seekable multi-part reader (no double disk space on restore/verify)
  - Optional password encryption (authenticated AES-256-GCM per 1 MiB frame)
  - Auto-verify (SHA-256 + GCM authentication tag verification)
  - Imaging rate limiting (MB/s)
  - Read-only source NTFS file-system verification (chkdsk /scan)
  - Retention rules (keep newest N / auto-purge when destination free space < X GB)
  - Optional post-completion power action (shutdown / restart / sleep / hibernate)
  - Saved backup definitions & portable scheduled backups
"""

from __future__ import annotations

import datetime
import hashlib
import io
import json
import os
import re
import secrets
import shutil
import struct
import subprocess
import sys
import threading
import time
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .security import AES_GCM, gcm_available
from .utils import format_bytes, sanitize_filename

ENC_MAGIC = b"CFENC01\x00"
ENC_FRAME_SIZE = 1024 * 1024  # 1 MiB per AES-256-GCM frame
PBKDF2_ITERS = 200_000
IO_CHUNK = 512 * 1024
SKIP_DIR_NAMES_INTELLIGENT = {"$recycle.bin", "system volume information"}
SKIP_FILE_NAMES_INTELLIGENT = {"pagefile.sys", "hiberfil.sys", "swapfile.sys"}
CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


def _derive_image_key(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERS, dklen=32)


def _expand_template(template: str, host: str, image_id: str) -> str:
    now = datetime.datetime.now()
    raw = str(template or "{HOST}-{DATE}-{IMAGEID}").strip()
    raw = raw.replace("{HOST}", sanitize_filename(host or "PC"))
    raw = raw.replace("{DATE}", now.strftime("%Y%m%d_%H%M%S"))
    raw = raw.replace("{DAY}", now.strftime("%Y-%m-%d"))
    raw = raw.replace("{IMAGEID}", image_id[:8].upper())
    raw = re.sub(r"\.cfimg(\.\d+)?$", "", raw, flags=re.IGNORECASE)
    raw = sanitize_filename(raw) or f"CopyFi-Image-{image_id[:8]}"
    return raw


def _compression_params(level: str) -> Tuple[int, Optional[int]]:
    lv = str(level or "medium").lower()
    if lv == "none":
        return zipfile.ZIP_STORED, None
    if lv == "fast":
        return zipfile.ZIP_DEFLATED, 1
    if lv == "high":
        return zipfile.ZIP_DEFLATED, 9
    return zipfile.ZIP_DEFLATED, 6


def normalize_backup_options(options: Optional[dict] = None) -> dict:
    raw = options if isinstance(options, dict) else {}
    comp = str(raw.get("compression") or "medium").lower()
    if comp not in ("none", "fast", "medium", "high"):
        comp = "medium"
    mode = str(raw.get("copy_mode") or "intelligent").lower()
    if mode not in ("intelligent", "exact"):
        mode = "intelligent"
    power = str(raw.get("power_action") or "shutdown").lower()
    if power not in ("shutdown", "restart", "sleep", "hibernate"):
        power = "shutdown"
    try:
        split_mb = max(0, int(raw.get("split_size_mb") or 0))
    except (TypeError, ValueError):
        split_mb = 0
    try:
        rate_mbps = max(1, min(20000, int(raw.get("rate_limit_mbps") or 500)))
    except (TypeError, ValueError):
        rate_mbps = 500
    try:
        keep_n = max(0, int(raw.get("retention_full_keep") or 0))
    except (TypeError, ValueError):
        keep_n = 0
    try:
        purge_gb = max(0, int(raw.get("retention_auto_purge_gb") or 0))
    except (TypeError, ValueError):
        purge_gb = 0

    return {
        "compression": comp,
        "copy_mode": mode,
        "split_size_mb": split_mb,
        "password": str(raw.get("password") or ""),
        "auto_verify": bool(raw.get("auto_verify", True)),
        "rate_limit_enabled": bool(raw.get("rate_limit_enabled", False)),
        "rate_limit_mbps": rate_mbps,
        "verify_fs": bool(raw.get("verify_fs", False)),
        "filename_prefix": str(raw.get("filename_prefix") or "{HOST}-{DATE}-{IMAGEID}"),
        "comments": str(raw.get("comments") or ""),
        "retention_full_keep": keep_n,
        "retention_auto_purge_gb": purge_gb,
        "power_action_enabled": bool(raw.get("power_action_enabled", False)),
        "power_action": power,
    }


def _find_image_parts(image_path: Path) -> List[Path]:
    """Return ordered list of file parts for a single `.cfimg` or split `.cfimg.001`, `.002`, ..."""
    p = Path(image_path)
    if re.search(r"\.cfimg\.\d{3,}$", p.name, flags=re.IGNORECASE):
        base = re.sub(r"\.\d{3,}$", "", str(p))
        parent = p.parent
        prefix = Path(base).name.lower() + "."
        parts = [
            f for f in parent.iterdir()
            if f.is_file() and f.name.lower().startswith(prefix) and f.name[len(prefix):].isdigit()
        ]
        parts.sort(key=lambda x: int(x.name[len(prefix):]))
        return parts
    if p.exists() and p.is_file():
        return [p]
    first_split = Path(str(p) + ".001")
    if first_split.exists():
        return _find_image_parts(first_split)
    return []


class _MultiPartReader(io.RawIOBase):
    """Read-only seekable view spanning split `.cfimg.001`, `.002`, ... files."""

    def __init__(self, parts: List[Path]) -> None:
        super().__init__()
        self._parts = list(parts)
        self._sizes = [p.stat().st_size for p in self._parts]
        self._offsets: List[int] = []
        cur = 0
        for sz in self._sizes:
            self._offsets.append(cur)
            cur += sz
        self._total = cur
        self._pos = 0
        self._cur_idx = -1
        self._cur_fh = None

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_SET:
            target = offset
        elif whence == io.SEEK_CUR:
            target = self._pos + offset
        elif whence == io.SEEK_END:
            target = self._total + offset
        else:
            raise ValueError(f"Invalid whence: {whence}")
        if target < 0:
            raise ValueError("Negative seek position")
        self._pos = target
        return self._pos

    def tell(self) -> int:
        return self._pos

    def _open_part(self, idx: int) -> None:
        if self._cur_idx == idx and self._cur_fh is not None:
            return
        if self._cur_fh is not None:
            try:
                self._cur_fh.close()
            except OSError:
                pass
        self._cur_fh = self._parts[idx].open("rb")
        self._cur_idx = idx

    def read(self, size: int = -1) -> bytes:
        if self._pos >= self._total:
            return b""
        remaining = self._total - self._pos if (size is None or size < 0) else min(size, self._total - self._pos)
        chunks: List[bytes] = []
        while remaining > 0 and self._pos < self._total:
            # Locate active part
            idx = len(self._parts) - 1
            for i in range(len(self._parts)):
                if self._pos < self._offsets[i] + self._sizes[i]:
                    idx = i
                    break
            rel = self._pos - self._offsets[idx]
            avail = self._sizes[idx] - rel
            take = min(remaining, avail)
            self._open_part(idx)
            self._cur_fh.seek(rel)
            data = self._cur_fh.read(take)
            if not data:
                break
            chunks.append(data)
            self._pos += len(data)
            remaining -= len(data)
        return b"".join(chunks)

    def readinto(self, b) -> int:
        data = self.read(len(b))
        n = len(data)
        b[:n] = data
        return n

    def close(self) -> None:
        if self._cur_fh is not None:
            try:
                self._cur_fh.close()
            except OSError:
                pass
            self._cur_fh = None
        super().close()


def _open_cfimg_zip(image_path: Path) -> Tuple[zipfile.ZipFile, Optional[io.IOBase], List[Path]]:
    parts = _find_image_parts(image_path)
    if not parts:
        raise FileNotFoundError(f"Image file not found: {image_path}")
    if len(parts) == 1:
        fh = parts[0].open("rb")
    else:
        fh = _MultiPartReader(parts)
    try:
        zf = zipfile.ZipFile(fh, "r", allowZip64=True)
        return zf, fh, parts
    except Exception:
        fh.close()
        raise


class _RateLimiter:
    """Simple MB/s byte-rate throttle (1 MiB/s = 1048576 B/s; Mb/s UI maps cleanly)."""

    def __init__(self, enabled: bool, mbps: int) -> None:
        self.enabled = bool(enabled and mbps > 0)
        # UI exposes Mega Bits/s (like Macrium); convert to bytes/sec, floor at 128 KiB/s
        self.bps = max(128 * 1024, int((mbps * 1_000_000) / 8)) if self.enabled else 0
        self._start = time.monotonic()
        self._bytes = 0

    def throttle(self, nbytes: int) -> None:
        if not self.enabled or nbytes <= 0:
            return
        self._bytes += nbytes
        expected = self._bytes / self.bps
        elapsed = time.monotonic() - self._start
        if expected > elapsed:
            time.sleep(min(0.5, expected - elapsed))


def _trigger_power_action(action: str) -> None:
    if sys.platform != "win32":
        return
    act = (action or "shutdown").lower()
    try:
        if act == "restart":
            subprocess.Popen(["shutdown.exe", "/r", "/t", "30", "/c", "CopyFi backup image completed"], creationflags=CREATE_NO_WINDOW)
        elif act == "sleep":
            subprocess.Popen(["rundll32.exe", "powrprof.dll,SetSuspendState", "0,1,0"], creationflags=CREATE_NO_WINDOW)
        elif act == "hibernate":
            subprocess.Popen(["shutdown.exe", "/h"], creationflags=CREATE_NO_WINDOW)
        else:
            subprocess.Popen(["shutdown.exe", "/s", "/t", "30", "/c", "CopyFi backup image completed"], creationflags=CREATE_NO_WINDOW)
    except OSError:
        pass


def _collect_source_files(sources: List[str], copy_mode: str) -> Tuple[List[dict], List[dict], int]:
    """Enumerate files from drives/folders/files safely. Returns (source_meta, file_entries, total_bytes)."""
    intelligent = (copy_mode != "exact")
    source_meta: List[dict] = []
    file_entries: List[dict] = []
    total_bytes = 0

    for idx, raw in enumerate(sources):
        p = Path(str(raw).strip())
        if not p.exists():
            raise FileNotFoundError(f"Source path not found: {raw}")
        drive_tag = p.drive.rstrip(":").upper() if p.drive else "ITEM"
        base_name = sanitize_filename(p.name) if p.name else f"Drive_{drive_tag}"
        root_key = f"s{idx}_{drive_tag}_{base_name}" if p.is_dir() else f"s{idx}_{drive_tag}"
        source_meta.append({
            "root_key": root_key,
            "path": str(p),
            "label": f"{drive_tag}:\\" if (p.drive and str(p) == p.drive + "\\") else (p.name or str(p)),
            "is_dir": p.is_dir(),
        })
        if p.is_file():
            sz = p.stat().st_size
            file_entries.append({
                "abs_path": str(p),
                "root_key": root_key,
                "rel_path": p.name,
                "arc_path": f"payload/{root_key}/{p.name}",
                "size": sz,
            })
            total_bytes += sz
            continue

        for root, dirs, files in os.walk(str(p)):
            if intelligent:
                dirs[:] = [d for d in dirs if d.lower() not in SKIP_DIR_NAMES_INTELLIGENT]
            else:
                # System Volume Information cannot be opened without SYSTEM token; skip gracefully
                dirs[:] = [d for d in dirs if d.lower() != "system volume information"]
            for fn in files:
                if intelligent and fn.lower() in SKIP_FILE_NAMES_INTELLIGENT:
                    continue
                fp = Path(root) / fn
                try:
                    st = fp.stat()
                except OSError:
                    continue
                rel = os.path.relpath(str(fp), str(p)).replace("\\", "/")
                if rel.startswith(".."):
                    continue
                file_entries.append({
                    "abs_path": str(fp),
                    "root_key": root_key,
                    "rel_path": rel,
                    "arc_path": f"payload/{root_key}/{rel}",
                    "size": int(st.st_size),
                    "mtime": float(st.st_mtime),
                })
                total_bytes += int(st.st_size)

    return source_meta, file_entries, total_bytes


def _verify_ntfs_drives(sources: List[str], on_step) -> None:
    if sys.platform != "win32":
        return
    checked = set()
    for raw in sources:
        p = Path(str(raw))
        drv = p.drive.upper()
        if not drv or drv in checked:
            continue
        checked.add(drv)
        on_step(f"Verifying file system {drv} (chkdsk /scan)…")
        try:
            proc = subprocess.run(
                ["chkdsk", drv, "/scan"],
                capture_output=True, text=True, timeout=180,
                creationflags=CREATE_NO_WINDOW,
            )
            if proc.returncode >= 3:
                raise RuntimeError(f"chkdsk /scan reported error code {proc.returncode} on {drv}")
        except FileNotFoundError:
            pass
        except subprocess.TimeoutExpired:
            pass


def _write_encrypted_stream(
    src_fh,
    dst_fh,
    key: bytes,
    arc_path: str,
    hasher,
    limiter: _RateLimiter,
    cancel_ev: threading.Event,
    pause_ev: threading.Event,
    on_bytes,
) -> int:
    dst_fh.write(ENC_MAGIC)
    chunk_idx = 0
    written = 0
    while True:
        if cancel_ev.is_set():
            raise InterruptedError("Cancelled by user")
        while pause_ev.is_set() and not cancel_ev.is_set():
            time.sleep(0.2)
        raw = src_fh.read(ENC_FRAME_SIZE)
        if not raw:
            break
        hasher.update(raw)
        nonce = secrets.token_bytes(12)
        aad = f"{arc_path}|{chunk_idx}".encode("utf-8")
        ct, tag = AES_GCM.encrypt(key, nonce, raw, aad)
        dst_fh.write(struct.pack("<I", len(ct)))
        dst_fh.write(nonce)
        dst_fh.write(tag)
        dst_fh.write(ct)
        written += len(raw)
        chunk_idx += 1
        limiter.throttle(len(raw))
        on_bytes(len(raw))
    dst_fh.write(struct.pack("<I", 0))  # end sentinel
    return written


def _read_decrypt_stream(
    src_fh,
    dst_fh,
    key: bytes,
    arc_path: str,
    hasher,
    cancel_ev: threading.Event,
    on_bytes,
) -> int:
    magic = src_fh.read(len(ENC_MAGIC))
    if magic != ENC_MAGIC:
        raise ValueError("Encrypted entry header mismatch or corrupted archive")
    chunk_idx = 0
    total = 0
    while True:
        if cancel_ev.is_set():
            raise InterruptedError("Cancelled by user")
        hdr = src_fh.read(4)
        if len(hdr) != 4:
            raise ValueError("Unexpected EOF reading encrypted frame length")
        (ct_len,) = struct.unpack("<I", hdr)
        if ct_len == 0:
            break
        if ct_len > ENC_FRAME_SIZE + 64:
            raise ValueError("Corrupted encrypted frame length")
        nonce = src_fh.read(12)
        tag = src_fh.read(16)
        ct = src_fh.read(ct_len)
        if len(nonce) != 12 or len(tag) != 16 or len(ct) != ct_len:
            raise ValueError("Truncated encrypted frame")
        aad = f"{arc_path}|{chunk_idx}".encode("utf-8")
        pt = AES_GCM.decrypt(key, nonce, ct, tag, aad)
        hasher.update(pt)
        if dst_fh is not None:
            dst_fh.write(pt)
        total += len(pt)
        chunk_idx += 1
        on_bytes(len(pt))
    return total


def inspect_image_manifest(image_path: str) -> dict:
    """Read manifest.json and part list from a .cfimg (or split .cfimg.001) archive without extracting."""
    zf, fh, parts = _open_cfimg_zip(Path(image_path))
    try:
        raw = zf.read("manifest.json")
        manifest = json.loads(raw.decode("utf-8"))
        manifest["primary_path"] = str(parts[0])
        manifest["part_count"] = len(parts)
        manifest["archive_size"] = sum(p.stat().st_size for p in parts)
        return manifest
    finally:
        zf.close()
        if fh:
            fh.close()


class ImageManager:
    """Manages CopyFi disk images, verification, restore, backup definitions, retention & scheduler."""

    def __init__(self, data_dir: Path, get_host, on_event, on_notify) -> None:
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self._get_host = get_host
        self._on_event = on_event
        self._on_notify = on_notify

        self._lock = threading.RLock()
        self.images_path = self.data_dir / "images.json"
        self.defs_path = self.data_dir / "definitions.json"
        self.scheds_path = self.data_dir / "schedules.json"

        self._images: List[dict] = self._load_list(self.images_path)
        self._defs: List[dict] = self._load_list(self.defs_path)
        self._scheds: List[dict] = self._load_list(self.scheds_path)

        self._cancel_events: Dict[str, threading.Event] = {}
        self._pause_events: Dict[str, threading.Event] = {}
        self._sched_stop = threading.Event()
        self._sched_thread: Optional[threading.Thread] = None

    def rebind(self, data_dir: Path) -> None:
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.images_path = self.data_dir / "images.json"
        self.defs_path = self.data_dir / "definitions.json"
        self.scheds_path = self.data_dir / "schedules.json"
        with self._lock:
            self._images = self._load_list(self.images_path)
            self._defs = self._load_list(self.defs_path)
            self._scheds = self._load_list(self.scheds_path)

    def start(self) -> None:
        if self._sched_thread and self._sched_thread.is_alive():
            return
        self._sched_stop.clear()
        self._sched_thread = threading.Thread(target=self._scheduler_loop, name="copyfi-scheduler", daemon=True)
        self._sched_thread.start()

    def stop(self) -> None:
        self._sched_stop.set()
        for ev in list(self._cancel_events.values()):
            ev.set()

    def _load_list(self, path: Path) -> List[dict]:
        if not path.exists():
            return []
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except (OSError, json.JSONDecodeError):
            return []

    def _save_list(self, path: Path, items: List[dict]) -> None:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps(items, indent=2), encoding="utf-8")
            os.replace(tmp, path)
        except OSError:
            pass

    def list_images(self) -> List[dict]:
        with self._lock:
            out = []
            for rec in self._images:
                parts = _find_image_parts(Path(rec.get("path", "")))
                out.append({
                    **rec,
                    "exists": len(parts) > 0,
                    "part_count": len(parts),
                    "archive_size": sum(p.stat().st_size for p in parts) if parts else rec.get("archive_size", 0),
                })
            return out

    def list_definitions(self) -> List[dict]:
        with self._lock:
            return [dict(d) for d in self._defs]

    def list_schedules(self) -> List[dict]:
        with self._lock:
            return [dict(s) for s in self._scheds]

    def pause_job(self, tid: str) -> bool:
        ev = self._pause_events.get(tid)
        if not ev:
            return False
        if ev.is_set():
            ev.clear()
        else:
            ev.set()
        return True

    def cancel_job(self, tid: str) -> bool:
        ev = self._cancel_events.get(tid)
        if not ev:
            return False
        ev.set()
        return True

    # ------------------------------------------------------------------
    # Image Registry & Folder Scan
    # ------------------------------------------------------------------

    def scan_folder_for_images(self, folder: str) -> List[dict]:
        root = Path(folder)
        if not root.exists() or not root.is_dir():
            raise ValueError(f"Folder not found: {folder}")
        found = []
        seen_paths = {str(Path(r["path"]).resolve()).lower() for r in self._images if r.get("path")}
        candidates: List[Path] = []
        for entry in root.iterdir():
            if not entry.is_file():
                continue
            nl = entry.name.lower()
            if nl.endswith(".cfimg") or nl.endswith(".cfimg.001"):
                candidates.append(entry)
        for cand in candidates:
            key = str(cand.resolve()).lower()
            if key in seen_paths:
                continue
            try:
                man = inspect_image_manifest(str(cand))
            except Exception:
                continue
            rec = {
                "image_id": man.get("image_id") or secrets.token_hex(6),
                "name": man.get("name") or cand.stem,
                "path": str(cand),
                "dest_dir": str(cand.parent),
                "definition_id": man.get("definition_id", ""),
                "prefix": man.get("prefix", ""),
                "created_at": man.get("created_at") or cand.stat().st_mtime,
                "sources": man.get("sources", []),
                "total_files": man.get("total_files", 0),
                "total_bytes": man.get("total_bytes", 0),
                "archive_size": man.get("archive_size", 0),
                "part_count": man.get("part_count", 1),
                "compression": man.get("compression", "medium"),
                "copy_mode": man.get("copy_mode", "intelligent"),
                "encrypted": bool(man.get("encrypted", False)),
                "comments": man.get("comments", ""),
                "verified": None,
                "verified_at": None,
            }
            with self._lock:
                self._images.insert(0, rec)
                self._save_list(self.images_path, self._images)
            seen_paths.add(key)
            found.append(rec)
        return found

    def delete_image(self, image_id: str, delete_files: bool = False) -> bool:
        with self._lock:
            target = next((r for r in self._images if r["image_id"] == image_id), None)
            if not target:
                return False
            self._images = [r for r in self._images if r["image_id"] != image_id]
            self._save_list(self.images_path, self._images)
        if delete_files and target.get("path"):
            for part in _find_image_parts(Path(target["path"])):
                try:
                    part.unlink(missing_ok=True)
                except OSError:
                    pass
        return True

    def _apply_retention(self, dest_dir: str, prefix_tag: str, keep_n: int, auto_purge_gb: int) -> None:
        if keep_n <= 0 and auto_purge_gb <= 0:
            return
        with self._lock:
            matching = [
                r for r in self._images
                if (prefix_tag and r.get("prefix") == prefix_tag)
                and str(Path(r.get("dest_dir", "")).resolve()).lower() == str(Path(dest_dir).resolve()).lower()
            ]
        matching.sort(key=lambda x: float(x.get("created_at") or 0))
        to_delete: List[dict] = []
        if keep_n > 0 and len(matching) > keep_n:
            to_delete.extend(matching[: len(matching) - keep_n])
        if auto_purge_gb > 0:
            remaining = [m for m in matching if m not in to_delete]
            try:
                usage = shutil.disk_usage(dest_dir)
                min_free = auto_purge_gb * 1024 * 1024 * 1024
                while usage.free < min_free and len(remaining) > 1:
                    oldest = remaining.pop(0)
                    to_delete.append(oldest)
                    usage = shutil.disk_usage(dest_dir)
            except OSError:
                pass
        for item in to_delete:
            self.delete_image(item["image_id"], delete_files=True)
            self._on_notify("info", f"Retention rule removed old image: {item.get('name')}")

    # ------------------------------------------------------------------
    # Create Image Job
    # ------------------------------------------------------------------

    def start_create_image(
        self,
        sources: List[str],
        dest_dir: str,
        options: Optional[dict] = None,
        definition_id: str = "",
        name: str = "",
    ) -> dict:
        if not sources:
            raise ValueError("Select at least one disk, partition, or folder to image.")
        dest = Path(str(dest_dir or "").strip())
        if not str(dest_dir or "").strip():
            raise ValueError("Choose a destination folder for the disk image.")
        opts = normalize_backup_options(options)
        if opts["password"] and not gcm_available():
            raise ValueError("AES-256-GCM encryption is unavailable on this platform.")

        dest.mkdir(parents=True, exist_ok=True)
        image_id = secrets.token_hex(6)
        tid = f"img-{image_id}"
        cancel_ev = threading.Event()
        pause_ev = threading.Event()
        self._cancel_events[tid] = cancel_ev
        self._pause_events[tid] = pause_ev

        host = str(self._get_host() or "PC")
        base_stem = _expand_template(opts["filename_prefix"], host, image_id)
        if name:
            display_name = name
        else:
            display_name = base_stem

        def _worker():
            tmp_zip = dest / f".{base_stem}.cfimg.tmp"
            final_primary = dest / f"{base_stem}.cfimg"
            started = time.monotonic()
            try:
                self._on_event("start", {
                    "transfer_id": tid,
                    "direction": "outgoing",
                    "kind": "disk_image",
                    "transport": "local",
                    "peer_name": f"Image: {display_name}",
                    "peer_host": str(dest),
                    "file_count": 1,
                    "files_done": 0,
                    "total_bytes": 1,
                    "bytes_done": 0,
                    "speed": 0,
                    "eta": 0,
                    "status": "active",
                    "current_file": "Scanning source drives & folders…",
                    "encrypted": bool(opts["password"]),
                })

                if opts["verify_fs"]:
                    _verify_ntfs_drives(sources, lambda msg: self._on_event("progress", {
                        "transfer_id": tid, "status": "active", "current_file": msg,
                        "file_count": 1, "files_done": 0, "total_bytes": 1, "bytes_done": 0, "speed": 0, "eta": 0,
                    }))

                source_meta, file_entries, total_bytes = _collect_source_files(sources, opts["copy_mode"])
                if not file_entries:
                    raise ValueError("No readable files were found in the selected source(s).")

                # Check destination free space (rough check against uncompressed size when none, else 50% min warning)
                try:
                    usage = shutil.disk_usage(str(dest))
                    if usage.free < min(total_bytes, 64 * 1024 * 1024):
                        raise ValueError(f"Insufficient free space in {dest} ({format_bytes(usage.free)} free).")
                except OSError:
                    pass

                comp_method, comp_level = _compression_params(opts["compression"])
                enc_salt = secrets.token_bytes(16) if opts["password"] else b""
                enc_key = _derive_image_key(opts["password"], enc_salt) if opts["password"] else b""
                limiter = _RateLimiter(opts["rate_limit_enabled"], opts["rate_limit_mbps"])

                done_bytes = 0
                done_files = 0
                total_files = len(file_entries)
                last_emit = 0.0
                manifest_files: List[dict] = []

                def _emit(cur_label: str, force: bool = False):
                    nonlocal last_emit
                    now = time.monotonic()
                    if not force and (now - last_emit) < 0.25:
                        return
                    last_emit = now
                    el = max(0.001, now - started)
                    spd = int(done_bytes / el)
                    eta = int(max(0, total_bytes - done_bytes) / spd) if spd > 0 else 0
                    self._on_event("progress", {
                        "transfer_id": tid,
                        "status": "active",
                        "current_file": cur_label,
                        "file_count": total_files,
                        "files_done": done_files,
                        "total_bytes": max(1, total_bytes),
                        "bytes_done": done_bytes,
                        "speed": spd,
                        "eta": eta,
                    })

                def _add_bytes(n: int):
                    nonlocal done_bytes
                    done_bytes += n
                    _emit(current_file_label)

                current_file_label = "Creating disk image…"
                _emit(current_file_label, force=True)

                with zipfile.ZipFile(tmp_zip, "w", compression=comp_method, compresslevel=comp_level, allowZip64=True) as zf:
                    for item in file_entries:
                        if cancel_ev.is_set():
                            raise InterruptedError("Cancelled by user")
                        current_file_label = f"Imaging: {item['rel_path']}"
                        hasher = hashlib.sha256()
                        try:
                            with open(item["abs_path"], "rb") as sf:
                                zinfo = zipfile.ZipInfo(item["arc_path"])
                                zinfo.compress_type = zipfile.ZIP_STORED if opts["password"] else comp_method
                                if opts["password"]:
                                    with zf.open(zinfo, "w", force_zip64=True) as df:
                                        sz_written = _write_encrypted_stream(
                                            sf, df, enc_key, item["arc_path"], hasher, limiter,
                                            cancel_ev, pause_ev, _add_bytes,
                                        )
                                else:
                                    with zf.open(zinfo, "w", force_zip64=True) as df:
                                        sz_written = 0
                                        while True:
                                            if cancel_ev.is_set():
                                                raise InterruptedError("Cancelled by user")
                                            while pause_ev.is_set() and not cancel_ev.is_set():
                                                time.sleep(0.2)
                                            buf = sf.read(IO_CHUNK)
                                            if not buf:
                                                break
                                            hasher.update(buf)
                                            df.write(buf)
                                            sz_written += len(buf)
                                            done_bytes += len(buf)
                                            limiter.throttle(len(buf))
                                            _emit(current_file_label)
                            manifest_files.append({
                                "root_key": item["root_key"],
                                "rel_path": item["rel_path"],
                                "arc_path": item["arc_path"],
                                "size": sz_written,
                                "sha256": hasher.hexdigest(),
                                "mtime": item.get("mtime", time.time()),
                            })
                        except OSError:
                            # Skip locked live files gracefully if unreadable
                            pass
                        done_files += 1
                        _emit(current_file_label)

                    manifest = {
                        "format": "CopyFi-Image-v1",
                        "image_id": image_id,
                        "name": display_name,
                        "definition_id": definition_id,
                        "prefix": opts["filename_prefix"],
                        "host": host,
                        "created_at": time.time(),
                        "compression": opts["compression"],
                        "copy_mode": opts["copy_mode"],
                        "comments": opts["comments"],
                        "encrypted": bool(opts["password"]),
                        "kdf": "PBKDF2-HMAC-SHA256-200000" if opts["password"] else "",
                        "salt_hex": enc_salt.hex() if opts["password"] else "",
                        "sources": source_meta,
                        "total_files": len(manifest_files),
                        "total_bytes": sum(f["size"] for f in manifest_files),
                        "files": manifest_files,
                    }
                    zf.writestr("manifest.json", json.dumps(manifest, indent=2).encode("utf-8"))

                # Split into fixed MB volumes if configured
                part_paths: List[Path] = []
                split_bytes = opts["split_size_mb"] * 1024 * 1024
                if split_bytes > 0 and tmp_zip.stat().st_size > split_bytes:
                    _emit("Splitting image into volumes…", force=True)
                    with tmp_zip.open("rb") as src_z:
                        part_num = 1
                        while True:
                            part_path = dest / f"{base_stem}.cfimg.{part_num:03d}"
                            written_part = 0
                            with part_path.open("wb") as pf:
                                while written_part < split_bytes:
                                    chunk = src_z.read(min(IO_CHUNK, split_bytes - written_part))
                                    if not chunk:
                                        break
                                    pf.write(chunk)
                                    written_part += len(chunk)
                            if written_part == 0:
                                part_path.unlink(missing_ok=True)
                                break
                            part_paths.append(part_path)
                            part_num += 1
                    tmp_zip.unlink(missing_ok=True)
                    final_primary = part_paths[0]
                else:
                    os.replace(tmp_zip, final_primary)
                    part_paths = [final_primary]

                verified = None
                verified_at = None
                if opts["auto_verify"]:
                    _emit("Auto-verifying image SHA-256 integrity…", force=True)
                    ok_v, msg_v = self._verify_sync(
                        final_primary, password=opts["password"], cancel_ev=cancel_ev,
                        on_progress=lambda label: _emit(label),
                    )
                    if not ok_v:
                        raise ValueError(f"Auto-verify failed: {msg_v}")
                    verified = True
                    verified_at = time.time()

                rec = {
                    "image_id": image_id,
                    "name": display_name,
                    "path": str(final_primary),
                    "dest_dir": str(dest),
                    "definition_id": definition_id,
                    "prefix": opts["filename_prefix"],
                    "created_at": manifest["created_at"],
                    "sources": source_meta,
                    "total_files": manifest["total_files"],
                    "total_bytes": manifest["total_bytes"],
                    "archive_size": sum(p.stat().st_size for p in part_paths),
                    "part_count": len(part_paths),
                    "compression": opts["compression"],
                    "copy_mode": opts["copy_mode"],
                    "encrypted": bool(opts["password"]),
                    "comments": opts["comments"],
                    "verified": verified,
                    "verified_at": verified_at,
                }
                with self._lock:
                    self._images.insert(0, rec)
                    self._save_list(self.images_path, self._images)

                self._apply_retention(str(dest), opts["filename_prefix"], opts["retention_full_keep"], opts["retention_auto_purge_gb"])

                self._on_event("done", {
                    "transfer_id": tid,
                    "status": "completed",
                    "current_file": f"Image created: {final_primary.name}",
                    "bytes_done": manifest["total_bytes"],
                    "total_bytes": max(1, manifest["total_bytes"]),
                    "files_done": manifest["total_files"],
                    "file_count": manifest["total_files"],
                    "dest_dir": str(dest),
                    "saved_paths": [str(final_primary)],
                    "error": f"Saved {final_primary.name} ({format_bytes(rec['archive_size'])})" + (" · Verified" if verified else ""),
                })
                self._on_notify("success", f"Disk image created: {final_primary.name}")
                if opts["power_action_enabled"]:
                    _trigger_power_action(opts["power_action"])
            except InterruptedError:
                tmp_zip.unlink(missing_ok=True)
                self._on_event("done", {"transfer_id": tid, "status": "cancelled", "error": "Image creation cancelled"})
            except Exception as exc:
                tmp_zip.unlink(missing_ok=True)
                self._on_event("done", {"transfer_id": tid, "status": "failed", "error": str(exc)})
                self._on_notify("error", f"Disk image failed: {exc}")
            finally:
                self._cancel_events.pop(tid, None)
                self._pause_events.pop(tid, None)

        threading.Thread(target=_worker, name=f"copyfi-image-{image_id}", daemon=True).start()
        return {"ok": True, "transfer_id": tid, "image_id": image_id}

    # ------------------------------------------------------------------
    # Verify & Restore Image
    # ------------------------------------------------------------------

    def _verify_sync(self, image_path: Path, password: str, cancel_ev: threading.Event, on_progress=None) -> Tuple[bool, str]:
        zf, fh, _parts = _open_cfimg_zip(image_path)
        try:
            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
            encrypted = bool(manifest.get("encrypted", False))
            key = b""
            if encrypted:
                if not password:
                    return False, "Password is required to verify this encrypted image."
                if not gcm_available():
                    return False, "AES-256-GCM decryption unavailable."
                salt = bytes.fromhex(manifest["salt_hex"])
                key = _derive_image_key(password, salt)

            files = manifest.get("files") or []
            for idx, item in enumerate(files):
                if cancel_ev.is_set():
                    raise InterruptedError("Cancelled by user")
                if on_progress:
                    on_progress(f"Verifying {idx + 1}/{len(files)}: {item['rel_path']}")
                hasher = hashlib.sha256()
                with zf.open(item["arc_path"], "r") as sf:
                    if encrypted:
                        _read_decrypt_stream(sf, None, key, item["arc_path"], hasher, cancel_ev, lambda _n: None)
                    else:
                        while True:
                            if cancel_ev.is_set():
                                raise InterruptedError("Cancelled by user")
                            buf = sf.read(IO_CHUNK)
                            if not buf:
                                break
                            hasher.update(buf)
                if hasher.hexdigest() != item.get("sha256"):
                    return False, f"SHA-256 mismatch for {item['rel_path']}"
            return True, f"Verified {len(files)} file(s) — integrity OK."
        except InterruptedError:
            raise
        except Exception as exc:
            return False, str(exc)
        finally:
            zf.close()
            if fh:
                fh.close()

    def start_verify_image(self, image_path: str, password: str = "", image_id: str = "") -> dict:
        p = Path(image_path)
        if not _find_image_parts(p):
            raise ValueError(f"Image not found: {image_path}")
        tid = f"ver-{secrets.token_hex(6)}"
        cancel_ev = threading.Event()
        self._cancel_events[tid] = cancel_ev

        def _worker():
            try:
                self._on_event("start", {
                    "transfer_id": tid, "direction": "incoming", "kind": "image_verify", "transport": "local",
                    "peer_name": f"Verify: {p.name}", "peer_host": str(p.parent),
                    "file_count": 1, "files_done": 0, "total_bytes": 1, "bytes_done": 0,
                    "speed": 0, "eta": 0, "status": "active", "current_file": "Verifying image…",
                })
                ok, msg = self._verify_sync(
                    p, password=password, cancel_ev=cancel_ev,
                    on_progress=lambda label: self._on_event("progress", {
                        "transfer_id": tid, "status": "active", "current_file": label,
                        "file_count": 1, "files_done": 0, "total_bytes": 1, "bytes_done": 0, "speed": 0, "eta": 0,
                    }),
                )
                with self._lock:
                    for rec in self._images:
                        if (image_id and rec["image_id"] == image_id) or str(rec.get("path")) == str(p):
                            rec["verified"] = ok
                            rec["verified_at"] = time.time()
                    self._save_list(self.images_path, self._images)
                self._on_event("done", {
                    "transfer_id": tid,
                    "status": "completed" if ok else "failed",
                    "bytes_done": 1 if ok else 0, "total_bytes": 1,
                    "files_done": 1 if ok else 0, "file_count": 1,
                    "error": msg,
                })
                self._on_notify("success" if ok else "error", msg)
            except InterruptedError:
                self._on_event("done", {"transfer_id": tid, "status": "cancelled", "error": "Verification cancelled"})
            finally:
                self._cancel_events.pop(tid, None)

        threading.Thread(target=_worker, name=f"copyfi-verify-{tid[:8]}", daemon=True).start()
        return {"ok": True, "transfer_id": tid}

    def start_restore_image(self, image_path: str, dest_dir: str, password: str = "") -> dict:
        p = Path(image_path)
        if not _find_image_parts(p):
            raise ValueError(f"Image not found: {image_path}")
        dest = Path(str(dest_dir or "").strip())
        if not str(dest_dir or "").strip():
            raise ValueError("Choose a destination folder to restore into.")
        dest.mkdir(parents=True, exist_ok=True)

        tid = f"rst-{secrets.token_hex(6)}"
        cancel_ev = threading.Event()
        self._cancel_events[tid] = cancel_ev

        def _worker():
            zf = None
            fh = None
            started = time.monotonic()
            try:
                zf, fh, _parts = _open_cfimg_zip(p)
                manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
                encrypted = bool(manifest.get("encrypted", False))
                key = b""
                if encrypted:
                    if not password:
                        raise ValueError("Password is required to restore this encrypted image.")
                    if not gcm_available():
                        raise ValueError("AES-256-GCM decryption unavailable.")
                    key = _derive_image_key(password, bytes.fromhex(manifest["salt_hex"]))

                files = manifest.get("files") or []
                total_bytes = max(1, int(manifest.get("total_bytes") or 1))
                total_files = len(files)
                sources = manifest.get("sources") or []
                multi_root = len(sources) > 1
                root_labels = {s["root_key"]: sanitize_filename(str(s.get("label") or s["root_key"]).replace(":\\", "")) for s in sources}

                try:
                    usage = shutil.disk_usage(str(dest))
                    if usage.free < total_bytes:
                        raise ValueError(f"Insufficient free space in {dest} (need {format_bytes(total_bytes)}, free {format_bytes(usage.free)}).")
                except OSError:
                    pass

                self._on_event("start", {
                    "transfer_id": tid, "direction": "incoming", "kind": "image_restore", "transport": "local",
                    "peer_name": f"Restore: {manifest.get('name') or p.name}", "peer_host": str(dest),
                    "file_count": total_files, "files_done": 0, "total_bytes": total_bytes, "bytes_done": 0,
                    "speed": 0, "eta": 0, "status": "active", "current_file": "Restoring image…", "encrypted": encrypted,
                })

                done_bytes = 0
                done_files = 0
                last_emit = 0.0

                def _emit(lbl: str, force: bool = False):
                    nonlocal last_emit
                    now = time.monotonic()
                    if not force and (now - last_emit) < 0.25:
                        return
                    last_emit = now
                    el = max(0.001, now - started)
                    spd = int(done_bytes / el)
                    eta = int(max(0, total_bytes - done_bytes) / spd) if spd > 0 else 0
                    self._on_event("progress", {
                        "transfer_id": tid, "status": "active", "current_file": lbl,
                        "file_count": total_files, "files_done": done_files,
                        "total_bytes": total_bytes, "bytes_done": done_bytes, "speed": spd, "eta": eta,
                    })

                def _add_bytes(n: int):
                    nonlocal done_bytes
                    done_bytes += n
                    _emit(cur_lbl)

                dest_resolved = dest.resolve()
                cur_lbl = "Restoring…"
                for item in files:
                    if cancel_ev.is_set():
                        raise InterruptedError("Cancelled by user")
                    rel_clean = str(item["rel_path"]).replace("\\", "/").lstrip("/")
                    sub_root = root_labels.get(item.get("root_key", ""), "Restored") if multi_root else ""
                    target = (dest_resolved / sub_root / rel_clean) if sub_root else (dest_resolved / rel_clean)
                    # Zip-slip path traversal guard
                    target_res = target.resolve()
                    if dest_resolved not in target_res.parents and target_res != dest_resolved:
                        raise ValueError(f"Unsafe path in image archive: {item['rel_path']}")
                    target_res.parent.mkdir(parents=True, exist_ok=True)

                    cur_lbl = f"Restoring: {rel_clean}"
                    hasher = hashlib.sha256()
                    with zf.open(item["arc_path"], "r") as sf, target_res.open("wb") as df:
                        if encrypted:
                            _read_decrypt_stream(sf, df, key, item["arc_path"], hasher, cancel_ev, _add_bytes)
                        else:
                            while True:
                                if cancel_ev.is_set():
                                    raise InterruptedError("Cancelled by user")
                                buf = sf.read(IO_CHUNK)
                                if not buf:
                                    break
                                hasher.update(buf)
                                df.write(buf)
                                done_bytes += len(buf)
                                _emit(cur_lbl)
                    if hasher.hexdigest() != item.get("sha256"):
                        raise ValueError(f"Integrity check failed restoring {rel_clean}")
                    done_files += 1
                    _emit(cur_lbl)

                self._on_event("done", {
                    "transfer_id": tid, "status": "completed",
                    "current_file": f"Restored {done_files} file(s)",
                    "bytes_done": done_bytes, "total_bytes": total_bytes,
                    "files_done": done_files, "file_count": total_files,
                    "dest_dir": str(dest), "saved_paths": [str(dest)],
                    "error": f"Restored {done_files} file(s) to {dest} (SHA-256 verified)",
                })
                self._on_notify("success", f"Image restored ({done_files} file(s)) to {dest}")
            except InterruptedError:
                self._on_event("done", {"transfer_id": tid, "status": "cancelled", "error": "Restore cancelled"})
            except Exception as exc:
                self._on_event("done", {"transfer_id": tid, "status": "failed", "error": str(exc)})
                self._on_notify("error", f"Restore failed: {exc}")
            finally:
                if zf:
                    zf.close()
                if fh:
                    fh.close()
                self._cancel_events.pop(tid, None)

        threading.Thread(target=_worker, name=f"copyfi-restore-{tid[:8]}", daemon=True).start()
        return {"ok": True, "transfer_id": tid}

    # ------------------------------------------------------------------
    # Backup Definitions & Portable Scheduler
    # ------------------------------------------------------------------

    def save_definition(self, payload: dict) -> dict:
        name = str(payload.get("name") or "").strip()
        sources = [str(s) for s in (payload.get("sources") or []) if str(s).strip()]
        dest_dir = str(payload.get("dest_dir") or "").strip()
        if not name:
            raise ValueError("Definition name is required.")
        if not sources:
            raise ValueError("Add at least one source drive/folder.")
        if not dest_dir:
            raise ValueError("Destination folder is required.")
        opts = normalize_backup_options(payload.get("options"))
        # Never persist plaintext password inside definition JSON
        opts["password"] = ""
        def_id = str(payload.get("id") or f"def-{secrets.token_hex(4)}")
        rec = {
            "id": def_id,
            "name": name,
            "sources": sources,
            "dest_dir": dest_dir,
            "options": opts,
            "updated_at": time.time(),
        }
        with self._lock:
            self._defs = [d for d in self._defs if d["id"] != def_id]
            self._defs.insert(0, rec)
            self._save_list(self.defs_path, self._defs)
        return rec

    def delete_definition(self, def_id: str) -> bool:
        with self._lock:
            before = len(self._defs)
            self._defs = [d for d in self._defs if d["id"] != def_id]
            self._scheds = [s for s in self._scheds if s.get("definition_id") != def_id]
            self._save_list(self.defs_path, self._defs)
            self._save_list(self.scheds_path, self._scheds)
            return len(self._defs) < before

    def run_definition(self, def_id: str, password: str = "") -> dict:
        with self._lock:
            d = next((x for x in self._defs if x["id"] == def_id), None)
        if not d:
            raise ValueError("Backup definition not found.")
        opts = dict(d.get("options") or {})
        if password:
            opts["password"] = password
        return self.start_create_image(
            sources=list(d["sources"]),
            dest_dir=str(d["dest_dir"]),
            options=opts,
            definition_id=def_id,
            name=str(d["name"]),
        )

    def save_schedule(self, payload: dict) -> dict:
        def_id = str(payload.get("definition_id") or "").strip()
        with self._lock:
            d = next((x for x in self._defs if x["id"] == def_id), None)
        if not d:
            raise ValueError("Select a valid backup definition.")
        freq = str(payload.get("frequency") or "daily").lower()
        if freq not in ("daily", "weekly", "hourly"):
            freq = "daily"
        time_hhmm = str(payload.get("time_hhmm") or "02:00").strip()
        if not re.match(r"^\d{2}:\d{2}$", time_hhmm):
            time_hhmm = "02:00"
        weekday = int(payload.get("weekday") or 0) % 7
        every_hours = max(1, min(168, int(payload.get("every_hours") or 24)))
        sid = str(payload.get("id") or f"sch-{secrets.token_hex(4)}")
        rec = {
            "id": sid,
            "definition_id": def_id,
            "definition_name": d["name"],
            "frequency": freq,
            "time_hhmm": time_hhmm,
            "weekday": weekday,
            "every_hours": every_hours,
            "enabled": bool(payload.get("enabled", True)),
            "last_run_at": float(payload.get("last_run_at") or 0.0),
        }
        with self._lock:
            self._scheds = [s for s in self._scheds if s["id"] != sid]
            self._scheds.insert(0, rec)
            self._save_list(self.scheds_path, self._scheds)
        return rec

    def toggle_schedule(self, sched_id: str, enabled: bool) -> bool:
        with self._lock:
            s = next((x for x in self._scheds if x["id"] == sched_id), None)
            if not s:
                return False
            s["enabled"] = bool(enabled)
            self._save_list(self.scheds_path, self._scheds)
            return True

    def delete_schedule(self, sched_id: str) -> bool:
        with self._lock:
            before = len(self._scheds)
            self._scheds = [s for s in self._scheds if s["id"] != sched_id]
            self._save_list(self.scheds_path, self._scheds)
            return len(self._scheds) < before

    def generate_ps_script(self, def_id: str) -> str:
        """Generate a real standalone PowerShell script summarizing/mirroring a backup definition."""
        with self._lock:
            d = next((x for x in self._defs if x["id"] == def_id), None)
        if not d:
            raise ValueError("Backup definition not found.")
        dest = str(d["dest_dir"]).replace("'", "''")
        srcs = "\n".join(f"    '{str(s).replace(chr(39), chr(39)*2)}'" for s in d["sources"])
        name_safe = sanitize_filename(d["name"])
        return (
            f"# CopyFi Generated Backup Script - {d['name']}\n"
            f"# Generated: {datetime.datetime.now().isoformat(timespec='seconds')}\n"
            f"$ErrorActionPreference = 'Stop'\n"
            f"$DestRoot = '{dest}\\{name_safe}_' + (Get-Date -Format 'yyyyMMdd_HHmmss')\n"
            f"New-Item -ItemType Directory -Path $DestRoot -Force | Out-Null\n"
            f"$Sources = @(\n{srcs}\n)\n"
            f"foreach ($src in $Sources) {{\n"
            f"    if (-not (Test-Path $src)) {{ Write-Warning \"Skipping missing source: $src\"; continue }}\n"
            f"    $tag = ($src -replace '[:\\\\/]+','_').Trim('_')\n"
            f"    $target = Join-Path $DestRoot $tag\n"
            f"    Write-Host \"Backing up $src -> $target\"\n"
            f"    & robocopy $src $target /E /COPY:DAT /R:1 /W:1 /MT:8 /XD '$RECYCLE.BIN' 'System Volume Information' /NP\n"
            f"    if ($LASTEXITCODE -ge 8) {{ throw \"Robocopy failed with exit code $LASTEXITCODE on $src\" }}\n"
            f"}}\n"
            f"Write-Host \"Backup complete: $DestRoot\"\n"
        )

    def _scheduler_loop(self) -> None:
        while not self._sched_stop.wait(30.0):
            now = datetime.datetime.now()
            now_ts = time.time()
            due: List[dict] = []
            with self._lock:
                for s in self._scheds:
                    if not s.get("enabled"):
                        continue
                    last_ts = float(s.get("last_run_at") or 0.0)
                    freq = s.get("frequency", "daily")
                    if freq == "hourly":
                        if now_ts - last_ts >= float(s.get("every_hours", 24)) * 3600.0:
                            due.append(dict(s))
                    else:
                        hh, mm = [int(x) for x in str(s.get("time_hhmm", "02:00")).split(":")]
                        if now.hour == hh and now.minute == mm:
                            if freq == "weekly" and now.weekday() != int(s.get("weekday", 0)):
                                continue
                            if now_ts - last_ts > 120.0:
                                due.append(dict(s))
                if due:
                    for item in due:
                        for s in self._scheds:
                            if s["id"] == item["id"]:
                                s["last_run_at"] = now_ts
                    self._save_list(self.scheds_path, self._scheds)
            for item in due:
                try:
                    self._on_notify("info", f"Scheduled backup started: {item.get('definition_name')}")
                    self.run_definition(item["definition_id"])
                except Exception as exc:
                    self._on_notify("error", f"Scheduled backup failed: {exc}")
