"""Report browsing and download routes."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.templating import Jinja2Templates

from app.services.report_service import (
    list_markdown_reports,
    render_markdown_report,
    resolve_report_path,
)


router = APIRouter()
templates = Jinja2Templates(directory="app/templates")


@router.get("/reports", response_class=HTMLResponse)
def reports_index(request: Request) -> HTMLResponse:
    """Render the report list."""
    return templates.TemplateResponse(
        request,
        "report.html",
        {"reports": list_markdown_reports(), "selected": None, "report_html": ""},
    )


@router.get("/reports/{name}", response_class=HTMLResponse)
def report_detail(name: str, request: Request) -> HTMLResponse:
    """Render one Markdown report as HTML."""
    try:
        report_html = render_markdown_report(name)
    except (FileNotFoundError, ValueError) as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    return templates.TemplateResponse(
        request,
        "report.html",
        {"reports": list_markdown_reports(), "selected": name, "report_html": report_html},
    )


@router.get("/download/{name}")
def download_report(name: str) -> FileResponse:
    """Download one Markdown report by safe file name."""
    try:
        path = resolve_report_path(name)
    except (FileNotFoundError, ValueError) as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return FileResponse(path, media_type="text/markdown", filename=path.name)

