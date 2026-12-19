
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.models.alert import SecurityAlert
from app.schemas.alert import (
    SecurityAlertResponse,
    AlertStatusUpdate
)

router = APIRouter(
    prefix="/api/v1/alerts",
    tags=["Security Alerts"]
)


@router.get("/", response_model=list[SecurityAlertResponse])
async def get_alerts(
    limit: int = 50,
    db: AsyncSession = Depends(get_db)
):
    if not 1 <= limit <= 100:
        raise HTTPException(
            status_code=400,
            detail="Limit must be between 1 and 100"
        )

    result = await db.execute(
        select(SecurityAlert)
        .order_by(SecurityAlert.created_at.desc())
        .limit(limit)
    )

    return result.scalars().all()


@router.patch("/{alert_id}/status", response_model=SecurityAlertResponse)
async def update_alert_status(
    alert_id: int,
    payload: AlertStatusUpdate,
    db: AsyncSession = Depends(get_db)
):
    result = await db.execute(
        select(SecurityAlert).where(SecurityAlert.id == alert_id)
    )

    alert = result.scalar_one_or_none()

    if alert is None:
        raise HTTPException(
            status_code=404,
            detail="Alert not found"
        )

    allowed_transitions = {
        "open": ["acknowledged"],
        "acknowledged": ["open", "resolved"],
        "resolved": []
    }

    if payload.status != alert.status:
        if payload.status not in allowed_transitions.get(alert.status, []):
            raise HTTPException(
                status_code=400,
                detail=f"Invalid status transition: {alert.status} to {payload.status}"
            )

        alert.status = payload.status
        await db.commit()
        await db.refresh(alert)

    return alert

