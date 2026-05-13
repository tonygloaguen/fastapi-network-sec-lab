"""Scan form and result routes for controlled audits."""

from __future__ import annotations

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from scanner.audit import PROFILES

from app.services.audit_service import create_scan_job, load_scan_status, submit_scan_job


router = APIRouter()
templates = Jinja2Templates(directory="app/templates")


@router.get("/scans/new", response_class=HTMLResponse)
def new_scan(request: Request) -> HTMLResponse:
    """Render the controlled audit form."""
    return templates.TemplateResponse(
        request,
        "new_scan.html",
        {"profiles": sorted(PROFILES), "default_profile": "safe"},
    )


@router.post("/scans")
def create_scan(target: str = Form(...), profile: str = Form("safe")) -> RedirectResponse:
    """Create a controlled scan job and redirect to its tracking page."""
    job = create_scan_job(target, profile)
    submit_scan_job(job.scan_id)
    return RedirectResponse(url=f"/scans/{job.scan_id}", status_code=303)


@router.get("/scans/{scan_id}", response_class=HTMLResponse)
def scan_result(scan_id: str, request: Request) -> HTMLResponse:
    """Render one scan result with terminal-style logs."""
    result = load_scan_status(scan_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Scan introuvable.")
    return templates.TemplateResponse(request, "scan_result.html", {"scan": result})


@router.get("/api/scans/{scan_id}/status")
def scan_status(scan_id: str) -> JSONResponse:
    """Return the current persisted status for one scan."""
    status = load_scan_status(scan_id)
    if status is None:
        raise HTTPException(status_code=404, detail="Scan introuvable.")
    return JSONResponse(status)
