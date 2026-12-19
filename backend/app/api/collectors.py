from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.models.collector import CollectorHeartbeat
from app.schemas.collector import CollectorHeartbeatIn, CollectorStatusResponse
from app.schemas.time_utils import ensure_utc

HEARTBEAT_TIMEOUT_SECONDS = 30

router = APIRouter(
    prefix="/api/v1/collectors",
    tags=["Collectors"]
)


def build_collector_status(row: CollectorHeartbeat) -> CollectorStatusResponse:
    now = datetime.now(timezone.utc)
    last_hb = ensure_utc(row.last_heartbeat) or now
    elapsed = max(0.0, (now - last_hb).total_seconds())

    if elapsed > HEARTBEAT_TIMEOUT_SECONDS or row.status == "offline":
        effective_status = "offline"
        is_online = False
    elif row.status == "degraded":
        effective_status = "degraded"
        is_online = False
    else:
        effective_status = "online"
        is_online = True

    return CollectorStatusResponse(
        id=row.id,
        collector_name=row.collector_name,
        collector_type=row.collector_type,
        hostname=row.hostname,
        target=row.target,
        status=effective_status,
        is_online=is_online,
        events_sent=row.events_sent,
        last_error=row.last_error,
        last_heartbeat=last_hb,
        seconds_since_heartbeat=round(elapsed, 1),
    )


@router.post("/heartbeat", response_model=CollectorStatusResponse)
async def record_heartbeat(
    payload: CollectorHeartbeatIn,
    db: AsyncSession = Depends(get_db)
):
    result = await db.execute(
        select(CollectorHeartbeat).where(
            CollectorHeartbeat.collector_name == payload.collector_name
        )
    )
    collector = result.scalar_one_or_none()
    now = datetime.now(timezone.utc)

    if collector is None:
        collector = CollectorHeartbeat(
            collector_name=payload.collector_name,
            collector_type=payload.collector_type,
            hostname=payload.hostname,
            target=payload.target,
            status=payload.status,
            events_sent=payload.events_sent,
            last_error=payload.last_error,
            last_heartbeat=now,
        )
        db.add(collector)
    else:
        collector.collector_type = payload.collector_type
        collector.hostname = payload.hostname
        collector.target = payload.target
        collector.status = payload.status
        collector.events_sent = payload.events_sent
        collector.last_error = payload.last_error
        collector.last_heartbeat = now

    await db.commit()
    await db.refresh(collector)
    return build_collector_status(collector)


@router.get("/", response_model=list[CollectorStatusResponse])
async def get_collectors(db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(CollectorHeartbeat).order_by(CollectorHeartbeat.collector_name.asc())
    )
    rows = result.scalars().all()
    return [build_collector_status(row) for row in rows]
