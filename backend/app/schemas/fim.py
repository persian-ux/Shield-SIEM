from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, field_serializer

from app.schemas.time_utils import serialize_utc_datetime


class FimFileItemIn(BaseModel):
    file_path: str
    sha256_hash: str
    file_size: int = 0
    last_status: Literal["ok", "created", "modified", "deleted"] = "ok"


class FimBaselineBatchIn(BaseModel):
    files: list[FimFileItemIn]


class FimBaselineResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    file_path: str
    sha256_hash: str
    file_size: int
    last_status: str
    last_checked: datetime
    updated_at: datetime

    @field_serializer("last_checked", "updated_at")
    def serialize_dt(self, value: datetime) -> str:
        return serialize_utc_datetime(value)


class FimSummaryResponse(BaseModel):
    total: int
    ok: int
    modified: int
    created: int
    deleted: int
    files: list[FimBaselineResponse]
