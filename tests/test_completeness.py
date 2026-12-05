from datetime import datetime

import completeness
from incident import hydrate, sample

NOW = datetime.fromisoformat("2026-12-05T16:00:00+05:30")


def results(inc):
    return {r["id"]: r for r in completeness.run(hydrate(inc))["results"]}


def test_sample_incident_passes_all_checks():
    report = completeness.run(hydrate(sample(NOW)))
    assert report["passed"], report["issues"]
    assert report["score"] == "6/6"


def test_missing_containment_flagged():
    inc = {**sample(NOW), "containment_actions": "  "}
    assert results(inc)["containment"]["ok"] is False


def test_timeline_gap_over_two_hours_flagged():
    inc = {**sample(NOW), "timeline": [
        {"time": "2026-12-05T08:00", "event": "Alert"},
        {"time": "2026-12-05T10:01", "event": "Triage"},
    ]}
    r = results(inc)["timeline"]
    assert r["ok"] is False
    assert "'Alert' and 'Triage'" in r["message"]


def test_exactly_two_hour_gap_is_ok():
    inc = {**sample(NOW), "timeline": [
        {"time": "2026-12-05T08:00", "event": "Alert"},
        {"time": "2026-12-05T10:00", "event": "Triage"},
    ]}
    assert results(inc)["timeline"]["ok"] is True


def test_timeline_unsorted_input_is_sorted_before_gap_check():
    inc = {**sample(NOW), "timeline": [
        {"time": "2026-12-05T11:00", "event": "C"},
        {"time": "2026-12-05T09:00", "event": "A"},
        {"time": "2026-12-05T10:00", "event": "B"},
    ]}
    assert results(inc)["timeline"]["ok"] is True


def test_empty_timeline_flagged():
    assert results({**sample(NOW), "timeline": []})["timeline"]["ok"] is False


def test_iocs_without_action_flagged():
    inc = {**sample(NOW), "iocs_blocked": False,
           "containment_actions": "Disabled the account.",
           "eradication_actions": "Reset password.", "recovery_actions": ""}
    r = results(inc)["ioc_actions"]
    assert r["ok"] is False
    assert "IOC(s) listed but no action" in r["message"]


def test_ioc_action_detected_from_wording():
    inc = {**sample(NOW), "iocs_blocked": False,
           "containment_actions": "Blocked attacker IP at firewall."}
    assert results(inc)["ioc_actions"]["ok"] is True


def test_no_iocs_means_no_ioc_action_needed():
    inc = {**sample(NOW), "iocs": "", "iocs_blocked": False}
    assert results(inc)["ioc_actions"]["ok"] is True


def test_empty_root_cause_flagged():
    assert results({**sample(NOW), "root_cause": ""})["root_cause"]["ok"] is False


def test_missing_contact_details_listed():
    inc = {**sample(NOW), "reporter_email": "", "reporter_phone": ""}
    r = results(inc)["contact"]
    assert r["ok"] is False
    assert "contact number" in r["message"] and "email" in r["message"]


def test_confirmed_before_detected_flagged():
    inc = {**sample(NOW), "detected_at": "2026-12-05T10:00", "confirmed_at": "2026-12-05T09:00"}
    assert results(inc)["times"]["ok"] is False


def test_timeline_gap_marker_survives_defanging():
    import report
    inc = {**sample(NOW), "timeline": [
        {"time": "2026-12-05T08:00", "event": "Alert from 203.0.113.45"},
        {"time": "2026-12-05T11:00", "event": "Triage"},
    ]}
    ctx = report.build(inc, NOW)
    assert [e["gap_before"] for e in ctx["timeline"]] == [False, True]
    assert ctx["timeline"][0]["event"] == "Alert from 203[.]0[.]113[.]45"
