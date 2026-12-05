"""CERT-In 6-hour reporting deadline.

The clock starts when the incident is *noticed* (detected) - not when it is
confirmed. Deadline = detection time + 6 hours, shown in IST (Asia/Kolkata).

All datetimes handled here are timezone-aware. On Windows, zoneinfo needs the
'tzdata' package (listed in requirements.txt) because Windows has no built-in
IANA time-zone database.
"""
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

IST = ZoneInfo("Asia/Kolkata")
REPORTING_WINDOW = timedelta(hours=6)

# Status thresholds (time remaining)
GREEN_ABOVE = timedelta(hours=3)   # more than 3h left -> green
AMBER_FROM = timedelta(hours=1)    # 1h..3h left       -> amber
                                   # under 1h          -> red, 0 or less -> overdue

DISPLAY_FMT = "%d/%m/%Y %H:%M IST"


def parse_local(value: str, tz_name: str = "Asia/Kolkata") -> datetime | None:
    """Turn an HTML datetime-local string ('2026-12-05T10:30') into an aware datetime.

    The analyst picks which timezone the entered times are in (default IST).
    Strings that already carry an offset (ISO 8601) keep their own offset.
    """
    if not value:
        return None
    dt = datetime.fromisoformat(value.strip())
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=ZoneInfo(tz_name))
    return dt


def to_ist(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        raise ValueError("naive datetime: timezone is required")
    return dt.astimezone(IST)


def fmt_ist(dt: datetime | None) -> str:
    return to_ist(dt).strftime(DISPLAY_FMT) if dt else ""


def compute_deadline(detected: datetime) -> datetime:
    """Detection (noticed) time + 6 hours, expressed in IST."""
    return to_ist(detected) + REPORTING_WINDOW


def status_for(remaining: timedelta) -> str:
    if remaining <= timedelta(0):
        return "overdue"
    if remaining < AMBER_FROM:
        return "red"
    if remaining <= GREEN_ABOVE:
        return "amber"
    return "green"


def describe_remaining(remaining: timedelta) -> str:
    secs = int(abs(remaining.total_seconds()))
    h, rem = divmod(secs, 3600)
    m = rem // 60
    text = f"{h}h {m:02d}m"
    return f"OVERDUE by {text}" if remaining <= timedelta(0) else f"{text} left"


def deadline_info(detected: datetime, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    deadline = compute_deadline(detected)
    remaining = deadline - now
    return {
        "detected_ist": fmt_ist(detected),
        "deadline": deadline,
        "deadline_iso": deadline.isoformat(),
        "deadline_ist": fmt_ist(deadline),
        "remaining_seconds": int(remaining.total_seconds()),
        "remaining_text": describe_remaining(remaining),
        "status": status_for(remaining),
    }
