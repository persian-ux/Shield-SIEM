from datetime import datetime
from pydantic import BaseModel, ConfigDict, field_serializer

from app.schemas.time_utils import serialize_utc_datetime


class SecurityEventCreate(BaseModel):
    event_type: str
    source: str = "unknown"
    source_ip: str | None = None
    username: str | None = None
    severity: str = "low"
    message: str
    raw_log: str | None = None
    timestamp: datetime | None = None


class SecurityEventResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_type: str
    source: str
    source_ip: str | None
    username: str | None
    severity: str
    message: str
    raw_log: str | None
    timestamp: datetime
    created_at: datetime

    @field_serializer("timestamp", "created_at")
    def serialize_dt(self, value: datetime) -> str:
        return serialize_utc_datetime(value)
