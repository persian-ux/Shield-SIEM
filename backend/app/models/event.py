from datetime import datetime, timezone

from sqlalchemy import (
    String,
    Text,
    DateTime,
    Index,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)

    event_type: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        index=True
    )

    source: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        default="unknown"
    )

    source_ip: Mapped[str | None] = mapped_column(
        String(45),
        nullable=True,
        index=True
    )

    username: Mapped[str | None] = mapped_column(
        String(100),
        nullable=True
    )

    severity: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="low",
        index=True
    )

    message: Mapped[str] = mapped_column(
        Text,
        nullable=False
    )

    raw_log: Mapped[str | None] = mapped_column(
        Text,
        nullable=True
    )

    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        index=True
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )

    __table_args__ = (
        Index(
            "ix_security_events_source_ip_timestamp",
            "source_ip",
            "timestamp"
        ),
    )
