from app.api.events import router as events_router
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from app.api.alerts import router as alerts_router
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.database import init_db
from app.models.event import SecurityEvent
from app.models.alert import SecurityAlert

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

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(events_router)
app.include_router(alerts_router)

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
        "timestamp": datetime.now(timezone.utc).isoformat()
    }


@app.get("/api/v1/status")
def system_status():
    return {
        "platform": "Shield SIEM Lite",
        "status": "operational",
        "monitoring": True,
        "log_collection": "initializing",
        "threat_detection": "initializing"
    }
