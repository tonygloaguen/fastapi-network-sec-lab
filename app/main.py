"""FastAPI application entrypoint for network-sec-lab."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from app.routes import dashboard, reports, scans
from app.services.audit_service import recover_interrupted_scans


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Recover stale scan metadata before serving requests."""
    recover_interrupted_scans()
    yield


app = FastAPI(title="network-sec-lab", version="2.0.0", lifespan=lifespan)
app.mount("/static", StaticFiles(directory="app/static"), name="static")
app.include_router(dashboard.router)
app.include_router(scans.router)
app.include_router(reports.router)


@app.get("/health")
def healthcheck() -> dict[str, str]:
    """Return a lightweight healthcheck for local supervision."""
    return {"status": "ok", "service": "network-sec-lab"}
