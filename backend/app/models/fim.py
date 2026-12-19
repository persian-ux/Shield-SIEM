from datetime import datetime, timezone

from sqlalchemy import DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class FimBaseline(Base):
    __tablename__ = "fim_baselines"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)

    file_path: Mapped[str] = mapped_column(
        String(500), nullable=False, unique=True, index=True
    )

    sha256_hash: Mapped[str] = mapped_column(
        String(64), nullable=False
    )

    file_size: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0
    )

    last_status: Mapped[str] = mapped_column(
        String(20), nullable=False, default="ok", index=True
    )

    last_checked: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
