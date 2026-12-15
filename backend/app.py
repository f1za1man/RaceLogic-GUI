"""RaceLogic GUI - FastAPI application.

Serves the dashboard (static frontend) and a small JSON API the frontend polls:

  POST   /api/scans            start a new scan        (new target)
  GET    /api/scans            list scans
  GET    /api/scans/{id}       full job state (polled for live progress)
  GET    /api/scans/{id}/report.json   machine-readable report
  GET    /api/scans/{id}/report.html   standalone HTML report (download)
  POST   /api/scans/{id}/cancel
  DELETE /api/scans/{id}

  GET    /api/targets          saved target list       (scan from list)
  POST   /api/targets
  DELETE /api/targets/{id}

  GET    /api/health
"""
from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from backend.core.models import SavedTarget, ScanConfig
from backend.modules.reporter import to_html_report, to_json_report
from backend.store import store

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"

app = FastAPI(title="RaceLogic GUI", version="1.0", docs_url="/api/docs")


# -- scans -------------------------------------------------------------------
@app.post("/api/scans")
def create_scan(config: ScanConfig):
    if not config.target_url.startswith(("http://", "https://")):
        raise HTTPException(400, "target_url must start with http:// or https://")
    # Authorization is required only for active testing, which fires real
    # state-changing requests. Discovery-only scans (active_testing = false) are
    # read-only reconnaissance and do not require the affirmation.
    if config.active_testing and not config.authorized:
        raise HTTPException(
            403,
            "Active testing requires authorization. Confirm you are authorized to "
            "test this target, or switch off active testing for a discovery-only scan.",
        )
    job = store.create_job(config)
    store.start_job(job)
    return {"id": job.id, "status": job.status}


@app.get("/api/scans")
def list_scans():
    return [
        {
            "id": j.id,
            "target": j.config.target_url,
            "label": j.config.label,
            "status": j.status,
            "percent": j.percent,
            "stage": j.current_stage,
            "created_at": j.created_at,
            "findings": len(j.findings),
            "endpoints": len(j.endpoints),
        }
        for j in store.list_jobs()
    ]


@app.get("/api/scans/{job_id}")
def get_scan(job_id: str):
    job = store.get_job(job_id)
    if not job:
        raise HTTPException(404, "scan not found")
    return job.model_dump()


@app.get("/api/scans/{job_id}/report.json")
def report_json(job_id: str):
    job = store.get_job(job_id)
    if not job:
        raise HTTPException(404, "scan not found")
    return to_json_report(job)


@app.get("/api/scans/{job_id}/report.html", response_class=HTMLResponse)
def report_html(job_id: str):
    job = store.get_job(job_id)
    if not job:
        raise HTTPException(404, "scan not found")
    html = to_html_report(job)
    return HTMLResponse(
        content=html,
        headers={"Content-Disposition": f'attachment; filename="racelogic-{job_id}.html"'},
    )


@app.post("/api/scans/{job_id}/cancel")
def cancel_scan(job_id: str):
    if not store.get_job(job_id):
        raise HTTPException(404, "scan not found")
    ok = store.cancel_job(job_id)
    return {"cancelled": ok}


@app.delete("/api/scans/{job_id}")
def delete_scan(job_id: str):
    if not store.delete_job(job_id):
        raise HTTPException(404, "scan not found")
    return {"deleted": True}


# -- saved targets -----------------------------------------------------------
@app.get("/api/targets")
def list_targets():
    return [t.model_dump() for t in store.list_targets()]


@app.post("/api/targets")
def add_target(target: SavedTarget):
    return store.add_target(target).model_dump()


@app.delete("/api/targets/{target_id}")
def delete_target(target_id: str):
    if not store.delete_target(target_id):
        raise HTTPException(404, "target not found")
    return {"deleted": True}


@app.get("/api/health")
def health():
    return {"status": "ok", "tool": "RaceLogic GUI", "version": "1.0"}


# -- frontend ----------------------------------------------------------------
@app.get("/")
def index():
    return FileResponse(FRONTEND_DIR / "index.html")


if (FRONTEND_DIR / "assets").exists():
    app.mount("/assets", StaticFiles(directory=FRONTEND_DIR / "assets"), name="assets")
