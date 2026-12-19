
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.event import SecurityEvent
from app.models.alert import SecurityAlert


async def detect_ssh_brute_force(
    db: AsyncSession,
    source_ip: str
):
    """
    Detect 5 or more failed SSH logins
    from the same IP within 60 seconds.

    Existing open alerts are updated with the
    cumulative event count for that incident.
    """

    if not source_ip:
        return None

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    window_start = now - timedelta(seconds=60)

    # Count failed SSH logins in the rolling 60-second window.
    recent_result = await db.execute(
        select(
            func.count(SecurityEvent.id),
            func.min(SecurityEvent.timestamp),
            func.max(SecurityEvent.timestamp)
        ).where(
            SecurityEvent.event_type == "ssh_login_failed",
            SecurityEvent.source_ip == source_ip,
            SecurityEvent.timestamp >= window_start,
            SecurityEvent.timestamp <= now
        )
    )

    recent_count, first_seen, last_seen = recent_result.one()

    # Detection threshold
    if recent_count < 5:
        return None

    # Look for an existing open incident.
    existing_result = await db.execute(
        select(SecurityAlert).where(
            SecurityAlert.alert_type == "ssh_brute_force",
            SecurityAlert.source_ip == source_ip,
            SecurityAlert.status == "open"
        )
    )

    existing_alert = existing_result.scalar_one_or_none()

    if existing_alert:

        # Count all matching events since this incident began.
        incident_result = await db.execute(
            select(
                func.count(SecurityEvent.id),
                func.max(SecurityEvent.timestamp)
            ).where(
                SecurityEvent.event_type == "ssh_login_failed",
                SecurityEvent.source_ip == source_ip,
                SecurityEvent.timestamp >= existing_alert.first_seen
            )
        )

        total_count, incident_last_seen = incident_result.one()

        existing_alert.event_count = total_count
        existing_alert.last_seen = incident_last_seen

        existing_alert.description = (
            f"{total_count} failed SSH login attempts recorded "
            f"for {source_ip} during this incident. "
            f"The latest detection window contained "
            f"{recent_count} attempts within 60 seconds."
        )

        return existing_alert

    # Create a new security alert.
    alert = SecurityAlert(
        alert_type="ssh_brute_force",
        title="SSH Brute-Force Attack Detected",
        description=(
            f"{recent_count} failed SSH login attempts detected "
            f"from {source_ip} within 60 seconds."
        ),
        severity="high",
        source_ip=source_ip,
        username=None,
        event_count=recent_count,
        status="open",
        first_seen=first_seen,
        last_seen=last_seen
    )

    db.add(alert)
    await db.flush()

    return alert

async def detect_suspicious_ssh_login(
    db: AsyncSession,
    source_ip: str,
    username: str | None = None
):
    """
    Detect successful SSH login following
    5 or more failed attempts from the same IP
    within the previous 10 minutes.
    """

    if not source_ip:
        return None

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    window_start = now - timedelta(minutes=10)

    # Count previous failed SSH login attempts.
    failed_result = await db.execute(
        select(
            func.count(SecurityEvent.id),
            func.min(SecurityEvent.timestamp)
        ).where(
            SecurityEvent.event_type == "ssh_login_failed",
            SecurityEvent.source_ip == source_ip,
            SecurityEvent.timestamp >= window_start,
            SecurityEvent.timestamp < now
        )
    )

    failed_count, first_failed = failed_result.one()

    # Require at least five failed attempts.
    if failed_count < 5:
        return None

    # Check for an existing open suspicious-login alert.
    existing_result = await db.execute(
        select(SecurityAlert).where(
            SecurityAlert.alert_type == "suspicious_ssh_login",
            SecurityAlert.source_ip == source_ip,
            SecurityAlert.status == "open"
        )
    )

    existing_alert = existing_result.scalar_one_or_none()

    if existing_alert:
        return existing_alert

    # Generate a new security alert.
    alert = SecurityAlert(
        alert_type="suspicious_ssh_login",
        title="Suspicious SSH Login Detected",
        description=(
            f"A successful SSH login was recorded from {source_ip} "
            f"after {failed_count} failed login attempts "
            f"within 10 minutes."
        ),
        severity="high",
        source_ip=source_ip,
        username=username,
        event_count=failed_count + 1,
        status="open",
        first_seen=first_failed,
        last_seen=now
    )

    db.add(alert)
    await db.flush()

    return alert
