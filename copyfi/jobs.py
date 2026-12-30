"""Power-failure resilient transfer journal with atomic fsync checkpoints for Pause & Resume."""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional

ACTIVE_STATUSES = {"active", "waiting", "connecting", "scanning"}
RESUMABLE_STATUSES = {"paused", "interrupted", "failed"}


class JobStore:
    """
    Persists transfer manifests and per-file byte offsets to CopyFi_data/jobs.json.
    Uses atomic temp write + fsync + os.replace so sudden power loss never corrupts the ledger.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.RLock()
        self._jobs: Dict[str, dict] = {}
        self._file_maps: Dict[str, Dict[str, dict]] = {}
        self._last_flush = 0.0
        self.load_and_recover()

    def _index_job_locked(self, job: dict) -> Dict[str, dict]:
        fmap: Dict[str, dict] = {}
        for f in job.get("files", []):
            rp = f.get("rel_path")
            if rp is not None:
                fmap[rp] = f
        self._file_maps[job["transfer_id"]] = fmap
        return fmap

    def load_and_recover(self) -> List[dict]:
        """Load persisted jobs and mark any previously active job as 'interrupted' (ready to resume)."""
        recovered: List[dict] = []
        with self._lock:
            if not self.path.exists():
                self._jobs = {}
                return recovered
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                if not isinstance(raw, dict):
                    self._jobs = {}
                    return recovered
                self._jobs = raw
            except (OSError, json.JSONDecodeError):
                self._jobs = {}
                return recovered

            self._file_maps = {}
            for job in self._jobs.values():
                if isinstance(job, dict) and job.get("transfer_id"):
                    self._index_job_locked(job)
            changed = False
            for job in self._jobs.values():
                if job.get("status") in ACTIVE_STATUSES:
                    job["status"] = "interrupted"
                    job["error"] = "Interrupted by app exit, network drop, or power failure — click Resume to continue"
                    job["updated_at"] = time.time()
                    recovered.append(self._public_summary(job))
                    changed = True
            if changed:
                self._flush_locked(force=True)
        return recovered

    def _flush_locked(self, force: bool = False) -> None:
        now = time.time()
        if not force and (now - self._last_flush) < 0.45:
            return
        self._last_flush = now
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            payload = json.dumps(self._jobs, separators=(",", ":"))
            with tmp.open("w", encoding="utf-8") as f:
                f.write(payload)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
        except OSError:
            pass

    @staticmethod
    def _public_summary(job: dict) -> dict:
        """Lightweight view for UI/SSE (avoids shipping huge 50k-file arrays on every progress tick)."""
        return {
            "transfer_id": job["transfer_id"],
            "remote_tid": job.get("remote_tid", ""),
            "direction": job.get("direction", "outgoing"),
            "kind": job.get("kind", "push"),
            "transport": job.get("transport", "lan"),
            "peer_id": job.get("peer_id", ""),
            "peer_name": job.get("peer_name", "Peer"),
            "peer_host": job.get("peer_host", ""),
            "peer_port": job.get("peer_port", 38526),
            "session_id": job.get("session_id", ""),
            "encrypted": bool(job.get("encrypted", False)),
            "dest_dir": job.get("dest_dir", ""),
            "status": job.get("status", "active"),
            "current_file": job.get("current_file", ""),
            "file_index": int(job.get("file_index", 0)),
            "file_count": int(job.get("file_count", len(job.get("files", [])))),
            "files_done": int(job.get("files_done", 0)),
            "bytes_done": int(job.get("bytes_done", 0)),
            "total_bytes": int(job.get("total_bytes", 0)),
            "speed": float(job.get("speed", 0.0)),
            "eta": float(job.get("eta", 0.0)),
            "error": job.get("error", ""),
            "resumable": job.get("status") in RESUMABLE_STATUSES,
            "created_at": job.get("created_at", 0),
            "updated_at": job.get("updated_at", 0),
        }

    def put(self, job: dict, force_flush: bool = True) -> dict:
        with self._lock:
            job = dict(job)
            job.setdefault("created_at", time.time())
            job["updated_at"] = time.time()
            self._jobs[job["transfer_id"]] = job
            self._index_job_locked(job)
            self._flush_locked(force=force_flush)
            return self._public_summary(job)

    def get(self, transfer_id: str) -> Optional[dict]:
        with self._lock:
            j = self._jobs.get(transfer_id)
            return json.loads(json.dumps(j)) if j else None

    def get_summary(self, transfer_id: str) -> Optional[dict]:
        with self._lock:
            j = self._jobs.get(transfer_id)
            return self._public_summary(j) if j else None

    def update(self, transfer_id: str, patch: dict, force_flush: bool = False) -> Optional[dict]:
        with self._lock:
            j = self._jobs.get(transfer_id)
            if not j:
                return None
            j.update(patch)
            if "files" in patch:
                self._index_job_locked(j)
            j["updated_at"] = time.time()
            self._flush_locked(force=force_flush)
            return self._public_summary(j)

    def update_file_progress(
        self,
        transfer_id: str,
        rel_path: str,
        bytes_done: int,
        status: Optional[str] = None,
        force_flush: bool = False,
    ) -> None:
        with self._lock:
            j = self._jobs.get(transfer_id)
            if not j:
                return
            fmap = self._file_maps.get(transfer_id)
            if fmap is None:
                fmap = self._index_job_locked(j)
            target = fmap.get(rel_path)
            if target is not None:
                old_bytes = int(target.get("bytes_done", 0))
                new_bytes = max(0, int(bytes_done))
                old_done = target.get("status") in ("completed", "skipped")
                target["bytes_done"] = new_bytes
                if status:
                    target["status"] = status
                new_done = target.get("status") in ("completed", "skipped")
                j["bytes_done"] = max(0, int(j.get("bytes_done", 0)) + (new_bytes - old_bytes))
                if new_done and not old_done:
                    j["files_done"] = int(j.get("files_done", 0)) + 1
                elif old_done and not new_done:
                    j["files_done"] = max(0, int(j.get("files_done", 0)) - 1)
            else:
                j["bytes_done"] = sum(int(f.get("bytes_done", 0)) for f in j.get("files", []))
                j["files_done"] = sum(1 for f in j.get("files", []) if f.get("status") in ("completed", "skipped"))
            j["updated_at"] = time.time()
            self._flush_locked(force=force_flush)

    def remove(self, transfer_id: str) -> Optional[dict]:
        with self._lock:
            self._file_maps.pop(transfer_id, None)
            j = self._jobs.pop(transfer_id, None)
            if j is not None:
                self._flush_locked(force=True)
            return j

    def list_summaries(self) -> List[dict]:
        with self._lock:
            items = [self._public_summary(j) for j in self._jobs.values()]
        items.sort(key=lambda x: x.get("updated_at", 0), reverse=True)
        return items

    def list_resumable(self) -> List[dict]:
        return [j for j in self.list_summaries() if j.get("status") in RESUMABLE_STATUSES]
