from datetime import datetime, timezone

from sqlalchemy import DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class CollectorHeartbeat(Base):
    __tablename__ = "collector_heartbeats"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)

    collector_name: Mapped[str] = mapped_column(
        String(100), nullable=False, unique=True, index=True
    )

    collector_type: Mapped[str] = mapped_column(
        String(50), nullable=False, default="generic"
    )

    hostname: Mapped[str | None] = mapped_column(
        String(255), nullable=True
    )

    target: Mapped[str | None] = mapped_column(
        String(500), nullable=True
    )

    status: Mapped[str] = mapped_column(
        String(20), nullable=False, default="online"
    )

    events_sent: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0
    )

    last_error: Mapped[str | None] = mapped_column(
        Text, nullable=True
    )

    last_heartbeat: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
