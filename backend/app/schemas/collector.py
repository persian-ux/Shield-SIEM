from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, field_serializer

from app.schemas.time_utils import serialize_utc_datetime


class CollectorHeartbeatIn(BaseModel):
    collector_name: str
    collector_type: str = "generic"
    hostname: str | None = None
    target: str | None = None
    status: Literal["online", "degraded", "offline"] = "online"
    events_sent: int = 0
    last_error: str | None = None


class CollectorStatusResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    collector_name: str
    collector_type: str
    hostname: str | None
    target: str | None
    status: str
    is_online: bool
    events_sent: int
    last_error: str | None
    last_heartbeat: datetime
    seconds_since_heartbeat: float

    @field_serializer("last_heartbeat")
    def serialize_heartbeat(self, value: datetime) -> str:
        return serialize_utc_datetime(value)
