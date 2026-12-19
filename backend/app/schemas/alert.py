from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, field_serializer

from app.schemas.time_utils import serialize_utc_datetime


class SecurityAlertResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    alert_type: str
    title: str
    description: str
    severity: str
    source_ip: str
    username: str | None
    event_count: int
    status: str
    first_seen: datetime
    last_seen: datetime
    created_at: datetime

    @field_serializer("first_seen", "last_seen", "created_at")
    def serialize_dt(self, value: datetime) -> str:
        return serialize_utc_datetime(value)


class AlertStatusUpdate(BaseModel):
    status: Literal["open", "acknowledged", "resolved"]
