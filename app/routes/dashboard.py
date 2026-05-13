"""Dashboard route for the FastAPI interface."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from app.services.audit_service import list_scan_results
from app.services.report_service import list_markdown_reports


router = APIRouter()
templates = Jinja2Templates(directory="app/templates")


@router.get("/", response_class=HTMLResponse)
def dashboard(request: Request) -> HTMLResponse:
    """Render the local audit dashboard."""
    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {
            "reports": list_markdown_reports()[:5],
            "scans": list_scan_results()[:5],
        },
    )

