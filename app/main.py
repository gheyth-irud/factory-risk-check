"""FastAPI app: dashboard, JSON endpoints, and PDF report."""

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .database import (
    BASE_DIR,
    default_db_path,
    ensure_database,
    get_risks,
    get_summary,
    set_match_status,
)
from .pdf import build_report

STATIC_DIR = BASE_DIR / "static"


class StatusUpdate(BaseModel):
    status: Literal["possible", "confirmed"]


def _clean_zone(zone):
    return zone.strip() if zone and zone.strip() else None


def create_app(db_path=None):
    """Create the app. Tests can pass a temporary database path."""
    database_path = Path(db_path) if db_path else default_db_path()

    @asynccontextmanager
    async def lifespan(_app):
        ensure_database(database_path)
        yield

    app = FastAPI(
        title="Factory Risk Check",
        version="1.0.0",
        description="Simple factory asset inventory, CISA advisory matching, and risk ranking.",
        lifespan=lifespan,
    )
    app.state.db_path = str(database_path)
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    def dashboard():
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.get("/api/summary")
    def summary(zone: str | None = Query(default=None)):
        return get_summary(database_path, zone=_clean_zone(zone))

    @app.get("/api/risks")
    def risks(
        zone: str | None = Query(default=None),
        limit: int = Query(default=10, ge=1, le=100),
    ):
        items = get_risks(
            database_path, zone=_clean_zone(zone), limit=limit
        )
        return {"items": items, "count": len(items)}

    @app.post("/api/matches/{match_id}/status")
    def update_match_status(match_id: int, update: StatusUpdate):
        if not set_match_status(database_path, match_id, update.status):
            raise HTTPException(status_code=404, detail="Match not found")
        return {"match_id": match_id, "status": update.status}

    @app.get("/report.pdf")
    def report_pdf(zone: str | None = Query(default=None)):
        zone_name = _clean_zone(zone)
        pdf = build_report(database_path, zone=zone_name)
        return Response(
            content=pdf,
            media_type="application/pdf",
            headers={
                "Content-Disposition": 'inline; filename="factory-risk-report.pdf"'
            },
        )

    return app


app = create_app()
