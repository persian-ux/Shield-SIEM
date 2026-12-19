from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.models.event import SecurityEvent
from app.models.fim import FimBaseline
from app.schemas.event import SecurityEventResponse
from app.schemas.fim import FimBaselineBatchIn, FimSummaryResponse

router = APIRouter(
    prefix="/api/v1/fim",
    tags=["File Integrity Monitoring"]
)

STATUS_PRIORITY = {
    "deleted": 0,
    "modified": 1,
    "created": 2,
    "ok": 3,
}


@router.get("/files", response_model=FimSummaryResponse)
async def get_fim_files(db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(FimBaseline).order_by(FimBaseline.file_path.asc())
    )
    files = list(result.scalars().all())
    files.sort(key=lambda item: (STATUS_PRIORITY.get(item.last_status, 9), item.file_path))

    return FimSummaryResponse(
        total=len(files),
        ok=sum(1 for f in files if f.last_status == "ok"),
        modified=sum(1 for f in files if f.last_status == "modified"),
        created=sum(1 for f in files if f.last_status == "created"),
        deleted=sum(1 for f in files if f.last_status == "deleted"),
        files=files,
    )


@router.post("/baseline", response_model=FimSummaryResponse)
async def sync_fim_baseline(
    payload: FimBaselineBatchIn,
    db: AsyncSession = Depends(get_db)
):
    now = datetime.now(timezone.utc)
    existing_result = await db.execute(select(FimBaseline))
    existing_map = {row.file_path: row for row in existing_result.scalars().all()}

    for item in payload.files:
        row = existing_map.get(item.file_path)
        if row is None:
            row = FimBaseline(
                file_path=item.file_path,
                sha256_hash=item.sha256_hash,
                file_size=item.file_size,
                last_status=item.last_status,
                last_checked=now,
                updated_at=now,
            )
            db.add(row)
        else:
            changed = (
                row.sha256_hash != item.sha256_hash
                or row.file_size != item.file_size
                or row.last_status != item.last_status
            )
            row.sha256_hash = item.sha256_hash
            row.file_size = item.file_size
            row.last_status = item.last_status
            row.last_checked = now
            if changed:
                row.updated_at = now

    await db.commit()
    return await get_fim_files(db=db)


@router.post("/baseline/acknowledge", response_model=FimSummaryResponse)
async def acknowledge_fim_changes(db: AsyncSession = Depends(get_db)):
    now = datetime.now(timezone.utc)
    await db.execute(
        delete(FimBaseline).where(FimBaseline.last_status == "deleted")
    )
    result = await db.execute(select(FimBaseline))
    for row in result.scalars().all():
        if row.last_status != "ok":
            row.last_status = "ok"
            row.updated_at = now
        row.last_checked = now

    await db.commit()
    return await get_fim_files(db=db)


@router.get("/events", response_model=list[SecurityEventResponse])
async def get_fim_events(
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
        .where(SecurityEvent.event_type.like("fim_%"))
        .order_by(SecurityEvent.timestamp.desc())
        .limit(limit)
    )
    return result.scalars().all()
