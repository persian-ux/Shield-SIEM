
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict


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


class AlertStatusUpdate(BaseModel):

    status: Literal["open", "acknowledged", "resolved"]

