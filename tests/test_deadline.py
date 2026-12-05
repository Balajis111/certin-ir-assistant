from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import pytest

import deadline as dl

IST = ZoneInfo("Asia/Kolkata")


def test_deadline_is_detection_plus_six_hours_in_ist():
    detected = datetime(2026, 12, 5, 10, 0, tzinfo=IST)
    d = dl.compute_deadline(detected)
    assert d == datetime(2026, 12, 5, 16, 0, tzinfo=IST)
    assert d.utcoffset() == timedelta(hours=5, minutes=30)


def test_utc_detection_is_converted_to_ist():
    # 00:00 UTC = 05:30 IST, so the deadline is 11:30 IST
    detected = datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc)
    assert dl.compute_deadline(detected).strftime("%H:%M") == "11:30"


def test_deadline_crosses_midnight():
    detected = datetime(2026, 12, 31, 21, 15, tzinfo=IST)
    assert dl.compute_deadline(detected) == datetime(2027, 1, 1, 3, 15, tzinfo=IST)


def test_parse_local_defaults_to_ist():
    dt = dl.parse_local("2026-12-05T10:30")
    assert dt.utcoffset() == timedelta(hours=5, minutes=30)


def test_parse_local_other_timezone_with_dst():
    # 10:00 in New York on 1 July (EDT, UTC-4) = 19:30 IST
    dt = dl.parse_local("2026-07-01T10:00", "America/New_York")
    assert dl.to_ist(dt).strftime("%H:%M") == "19:30"


def test_parse_local_keeps_explicit_offset():
    dt = dl.parse_local("2026-12-05T10:00+00:00", "Asia/Kolkata")
    assert dl.to_ist(dt).strftime("%H:%M") == "15:30"


def test_parse_local_empty_is_none():
    assert dl.parse_local("") is None


def test_naive_datetime_is_rejected():
    with pytest.raises(ValueError):
        dl.compute_deadline(datetime(2026, 12, 5, 10, 0))


@pytest.mark.parametrize("remaining, expected", [
    (timedelta(hours=5), "green"),
    (timedelta(hours=3, seconds=1), "green"),
    (timedelta(hours=3), "amber"),
    (timedelta(hours=1), "amber"),
    (timedelta(minutes=59, seconds=59), "red"),
    (timedelta(seconds=1), "red"),
    (timedelta(0), "overdue"),
    (timedelta(hours=-2), "overdue"),
])
def test_status_thresholds(remaining, expected):
    assert dl.status_for(remaining) == expected


def test_deadline_info_overdue():
    detected = datetime(2026, 12, 5, 8, 0, tzinfo=IST)
    now = datetime(2026, 12, 5, 15, 30, tzinfo=IST)  # 7.5h after detection
    info = dl.deadline_info(detected, now)
    assert info["status"] == "overdue"
    assert info["remaining_text"] == "OVERDUE by 1h 30m"
    assert info["deadline_ist"] == "05/12/2026 14:00 IST"


def test_deadline_info_amber_with_utc_now():
    detected = datetime(2026, 12, 5, 10, 0, tzinfo=IST)       # deadline 16:00 IST = 10:30 UTC
    now = datetime(2026, 12, 5, 8, 0, tzinfo=timezone.utc)    # 13:30 IST, 2h30m left
    info = dl.deadline_info(detected, now)
    assert info["status"] == "amber"
    assert info["remaining_text"] == "2h 30m left"
    assert info["deadline_iso"].endswith("+05:30")
