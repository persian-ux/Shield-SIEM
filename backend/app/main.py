import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.alerts import router as alerts_router
from app.api.collectors import build_collector_status, router as collectors_router
from app.api.events import router as events_router
from app.api.fim import router as fim_router
from app.core.database import get_db, init_db
from app.models.alert import SecurityAlert
from app.models.collector import CollectorHeartbeat
from app.models.event import SecurityEvent
from app.models.fim import FimBaseline


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Create database tables when the application starts
    await init_db()
    yield


app = FastAPI(
    title="Shield SIEM Lite",
    description="Cybersecurity Security Information and Event Management Platform",
    version="1.0.0",
    lifespan=lifespan
)

default_origins = "http://localhost:5173,http://127.0.0.1:5173"
allowed_origins = [
    origin.strip()
    for origin in os.environ.get("CORS_ORIGINS", default_origins).split(",")
    if origin.strip()
]
default_regex = r"https://.*\.vercel\.app" if os.environ.get("VERCEL") else ""
allow_origin_regex = os.environ.get("CORS_ORIGIN_REGEX", default_regex) or None

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_origin_regex=allow_origin_regex,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(events_router)
app.include_router(alerts_router)
app.include_router(collectors_router)
app.include_router(fim_router)


@app.get("/")
def root():
    return {
        "application": "Shield SIEM Lite",
        "message": "SIEM API is running successfully",
        "version": "1.0.0",
        "domain": "Cybersecurity and DevOps"
    }


@app.get("/api/health")
def health():
    return {
        "status": "healthy",
        "service": "Shield SIEM Lite API",
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    }


@app.get("/api/v1/status")
async def system_status(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(CollectorHeartbeat))
    collectors = [build_collector_status(row) for row in result.scalars().all()]
    collector_map = {c.collector_name: c.status for c in collectors}
    active_count = sum(1 for c in collectors if c.is_online)

    ssh_status = collector_map.get("ssh_collector", "offline")
    fim_status = collector_map.get("fim_collector", "offline")

    return {
        "platform": "Shield SIEM Lite",
        "status": "operational",
        "monitoring": True,
        "log_collection": ssh_status,
        "fim_monitoring": fim_status,
        "active_collectors": active_count,
        "threat_detection": "active",
    }
