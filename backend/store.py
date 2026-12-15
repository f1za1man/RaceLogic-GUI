"""In-memory + on-disk store for scan jobs and the saved-target list.

Jobs run in daemon threads; their state is mirrored to ``data/scans/<id>.json``
after every update so a refresh (or a restart) does not lose a scan. The saved
target list ("scan from list") lives in ``data/targets.json``.
"""
from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Optional

from backend.core.models import SavedTarget, ScanConfig, ScanJob
from backend.scanner import Scanner

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
SCANS_DIR = DATA_DIR / "scans"
TARGETS_FILE = DATA_DIR / "targets.json"


class Store:
    def __init__(self) -> None:
        SCANS_DIR.mkdir(parents=True, exist_ok=True)
        self._jobs: dict[str, ScanJob] = {}
        self._scanners: dict[str, Scanner] = {}
        self._lock = threading.Lock()
        self._load_jobs()

    # -- persistence -------------------------------------------------------
    def _job_path(self, job_id: str) -> Path:
        return SCANS_DIR / f"{job_id}.json"

    def _persist(self, job: ScanJob) -> None:
        tmp = self._job_path(job.id).with_suffix(".tmp")
        tmp.write_text(job.model_dump_json(indent=2), encoding="utf-8")
        tmp.replace(self._job_path(job.id))

    def _load_jobs(self) -> None:
        for path in SCANS_DIR.glob("*.json"):
            try:
                job = ScanJob.model_validate_json(path.read_text(encoding="utf-8"))
                # Any job still "running" from a previous process is stale.
                if job.status in ("queued", "discovering", "classifying", "testing", "reporting"):
                    job.status = "error"
                    job.error = "Interrupted (server restarted)."
                self._jobs[job.id] = job
            except Exception:
                continue

    # -- jobs --------------------------------------------------------------
    def create_job(self, config: ScanConfig) -> ScanJob:
        job = ScanJob(config=config)
        with self._lock:
            self._jobs[job.id] = job
        self._persist(job)
        return job

    def start_job(self, job: ScanJob) -> None:
        scanner = Scanner(job, persist=self._persist)
        self._scanners[job.id] = scanner
        t = threading.Thread(target=scanner.run, name=f"scan-{job.id}", daemon=True)
        t.start()

    def cancel_job(self, job_id: str) -> bool:
        scanner = self._scanners.get(job_id)
        if scanner:
            scanner.cancel()
            return True
        return False

    def get_job(self, job_id: str) -> Optional[ScanJob]:
        return self._jobs.get(job_id)

    def list_jobs(self) -> list[ScanJob]:
        return sorted(self._jobs.values(), key=lambda j: j.created_at, reverse=True)

    def delete_job(self, job_id: str) -> bool:
        with self._lock:
            self._jobs.pop(job_id, None)
        self._scanners.pop(job_id, None)
        path = self._job_path(job_id)
        if path.exists():
            path.unlink()
            return True
        return False

    # -- saved targets -----------------------------------------------------
    def _load_targets(self) -> list[SavedTarget]:
        if not TARGETS_FILE.exists():
            return []
        try:
            data = json.loads(TARGETS_FILE.read_text(encoding="utf-8"))
            return [SavedTarget.model_validate(d) for d in data]
        except Exception:
            return []

    def _save_targets(self, targets: list[SavedTarget]) -> None:
        TARGETS_FILE.write_text(
            json.dumps([t.model_dump() for t in targets], indent=2), encoding="utf-8"
        )

    def list_targets(self) -> list[SavedTarget]:
        return sorted(self._load_targets(), key=lambda t: t.created_at, reverse=True)

    def add_target(self, target: SavedTarget) -> SavedTarget:
        targets = self._load_targets()
        targets.append(target)
        self._save_targets(targets)
        return target

    def delete_target(self, target_id: str) -> bool:
        targets = self._load_targets()
        new = [t for t in targets if t.id != target_id]
        if len(new) == len(targets):
            return False
        self._save_targets(new)
        return True


store = Store()
