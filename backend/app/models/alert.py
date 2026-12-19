
from datetime import datetime, timezone

from sqlalchemy import String, Text, DateTime, Integer
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class SecurityAlert(Base):
    __tablename__ = "security_alerts"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)

    alert_type: Mapped[str] = mapped_column(
        String(100), nullable=False, index=True
    )

    title: Mapped[str] = mapped_column(
        String(200), nullable=False
    )

    description: Mapped[str] = mapped_column(
        Text, nullable=False
    )

    severity: Mapped[str] = mapped_column(
        String(20), nullable=False, default="high", index=True
    )

    source_ip: Mapped[str] = mapped_column(
        String(45), nullable=False, index=True
    )

    username: Mapped[str | None] = mapped_column(
        String(100), nullable=True
    )

    event_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0
    )

    status: Mapped[str] = mapped_column(
        String(30), nullable=False, default="open", index=True
    )

    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )

    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )

