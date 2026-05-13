"""FastAPI application entrypoint for network-sec-lab."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from app.routes import dashboard, reports, scans


app = FastAPI(title="network-sec-lab", version="2.0.0")
app.mount("/static", StaticFiles(directory="app/static"), name="static")
app.include_router(dashboard.router)
app.include_router(scans.router)
app.include_router(reports.router)


@app.get("/health")
def healthcheck() -> dict[str, str]:
    """Return a lightweight healthcheck for local supervision."""
    return {"status": "ok", "service": "network-sec-lab"}

