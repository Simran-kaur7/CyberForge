import logging
import os
import sqlite3
from contextlib import asynccontextmanager
from pathlib import Path
from threading import Event, Thread

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from app import auth, db
from app.api import approvals, audit, incidents, investigate
from app.services.investigations import ingest

FRONTEND_DIR = Path(__file__).resolve().parents[1] / "frontend"
logger = logging.getLogger(__name__)
logging.getLogger("httpx").setLevel(logging.WARNING)


def poll(stop, interval):
    while not stop.is_set():
        try:
            ingest("collector")
        except Exception:
            logger.error("Collection transaction failed. Will retry on the next poll.")
        stop.wait(interval)


@asynccontextmanager
async def lifespan(app):
    db.initialize()
    stop = Event()
    interval = int(os.getenv("CYBERFORGE_POLL_SECONDS", "0"))
    worker = None
    if interval > 0:
        worker = Thread(target=poll, args=(stop, interval), daemon=True)
        worker.start()
    try:
        yield
    finally:
        stop.set()
        if worker:
            worker.join(timeout=10)


app = FastAPI(title="CyberForge API", version="2.0.0", lifespan=lifespan)
for module in (incidents, approvals, investigate, audit):
    app.include_router(module.router)
app.post("/api/login")(auth.sign_in)
app.post("/api/logout")(auth.sign_out)


@app.middleware("http")
async def headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.exception_handler(RequestValidationError)
async def invalid_request(request, exc):
    return JSONResponse({"detail": "Invalid request fields. Check the incident, IP and action."}, 422)


@app.exception_handler(sqlite3.Error)
async def storage_failure(request, exc):
    logger.error("Database operation failed (%s)", type(exc).__name__)
    return JSONResponse({"detail": "Storage unavailable. Refresh before retrying."}, 503)


@app.get("/health")
def health():
    with db.transaction() as cx:
        cx.execute("SELECT 1 FROM incidents LIMIT 1")
    return {"status": "ok", "service": "cyberforge-api"}


app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
