from datetime import datetime, timezone


def ensure_utc(dt: datetime | None) -> datetime | None:
    """Normalize a naive or aware datetime to timezone-aware UTC."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def to_utc_naive(dt: datetime | None) -> datetime | None:
    """Normalize a datetime to naive UTC for consistent SQLite comparisons."""
    aware = ensure_utc(dt)
    if aware is None:
        return None
    return aware.replace(tzinfo=None)


def serialize_utc_datetime(dt: datetime | None) -> str | None:
    """Serialize a datetime as an ISO-8601 UTC string ending with 'Z'."""
    aware = ensure_utc(dt)
    if aware is None:
        return None
    return aware.isoformat().replace("+00:00", "Z")
