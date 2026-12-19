from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.models.event import SecurityEvent
from app.schemas.event import (
    SecurityEventCreate,
    SecurityEventResponse,
)
from app.schemas.time_utils import to_utc_naive
from app.services.detection_engine import (
    detect_ssh_brute_force,
    detect_suspicious_ssh_login,
    detect_file_integrity_violation,
)

router = APIRouter(
    prefix="/api/v1/events",
    tags=["Security Events"]
)


@router.post(
    "/",
    response_model=SecurityEventResponse,
    status_code=201
)
async def create_event(
    event_data: SecurityEventCreate,
    db: AsyncSession = Depends(get_db)
):
    payload = event_data.model_dump(exclude_none=True)
    if "timestamp" in payload:
        payload["timestamp"] = to_utc_naive(payload["timestamp"])

    event = SecurityEvent(**payload)

    db.add(event)
    await db.commit()
    await db.refresh(event)

    # SSH brute-force detection
    if event.event_type == "ssh_login_failed" and event.source_ip:
        await detect_ssh_brute_force(
            db=db,
            source_ip=event.source_ip
        )
        await db.commit()

    # Suspicious successful SSH login detection
    elif event.event_type == "ssh_login_success" and event.source_ip:
        await detect_suspicious_ssh_login(
            db=db,
            source_ip=event.source_ip,
            username=event.username
        )
        await db.commit()

    # File Integrity Monitoring detection
    elif event.event_type.startswith("fim_"):
        await detect_file_integrity_violation(
            db=db,
            event=event
        )
        await db.commit()

    return event


@router.get("/", response_model=list[SecurityEventResponse])
async def get_events(
    limit: int = 50,
    db: AsyncSession = Depends(get_db)
):
    if not 1 <= limit <= 100:
        raise HTTPException(
            status_code=400,
            detail="Limit must be between 1 and 100"
        )

    result = await db.execute(
        select(SecurityEvent)
        .order_by(SecurityEvent.timestamp.desc())
        .limit(limit)
    )

    return result.scalars().all()
