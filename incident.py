"""Read the analyst form, validate it, save/load incidents, and build the sample case.

Incidents are stored as small JSON files in instance/incidents/ (one per incident),
so nothing needs a database and the files are easy to inspect.
"""
import json
import re
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from deadline import IST, parse_local
from reportability import OTHER, find_type

TEXT_FIELDS = [
    "title", "analyst_name", "organisation",
    "reporter_name", "reporter_role", "reporter_kind", "reporter_phone", "reporter_email",
    "reporter_address", "reporter_status", "affected_entity",
    "times_tz", "occurred_at", "detected_at", "confirmed_at",
    "incident_type", "incident_type_other", "critical_system", "critical_details",
    "sys_domain_url", "sys_ip", "sys_os", "sys_make_model", "sys_application",
    "sys_location", "sys_isp",
    "affected_hosts", "affected_users", "business_impact",
    "description", "iocs", "containment_actions", "eradication_actions",
    "recovery_actions", "root_cause", "lessons_learned", "notes",
]
IMPACTS = ["Low", "Medium", "High", "Critical"]
TIMEZONES = ["Asia/Kolkata", "UTC", "Asia/Dubai", "Asia/Singapore", "Europe/London",
             "America/New_York"]
_ID_RE = re.compile(r"^[a-f0-9]{12}$")


def from_form(form) -> dict:
    """Build an incident dict from a Flask request.form (or any MultiDict)."""
    inc = {k: (form.get(k) or "").strip() for k in TEXT_FIELDS}
    inc["times_tz"] = inc["times_tz"] or "Asia/Kolkata"
    inc["symptoms"] = form.getlist("symptoms")
    inc["iocs_blocked"] = form.get("iocs_blocked") == "on"
    try:
        inc["num_hosts"] = max(int(form.get("num_hosts") or 0), 0)
    except ValueError:
        inc["num_hosts"] = 0
    times = form.getlist("timeline_time")
    events = form.getlist("timeline_event")
    inc["timeline"] = [
        {"time": t.strip(), "event": e.strip()}
        for t, e in zip(times, events) if t.strip() or e.strip()
    ]
    return inc


def validate(inc: dict) -> list[str]:
    errors = []
    for key, label in [("title", "Incident title"), ("analyst_name", "Analyst name"),
                       ("organisation", "Organisation"), ("detected_at", "Time first detected")]:
        if not inc.get(key):
            errors.append(f"{label} is required.")
    if inc.get("business_impact") not in IMPACTS:
        errors.append("Choose a business impact.")
    if not (inc.get("incident_type") == OTHER or find_type(inc.get("incident_type", ""))):
        errors.append("Choose an incident type.")
    if inc.get("incident_type") == OTHER and not inc.get("incident_type_other"):
        errors.append("Describe the incident type when choosing 'Other / not listed'.")
    try:
        ZoneInfo(inc.get("times_tz", ""))
    except (ZoneInfoNotFoundError, ValueError):
        errors.append("Unknown timezone.")
        return errors
    for key, label in [("occurred_at", "Occurrence time"), ("detected_at", "Detection time"),
                       ("confirmed_at", "Confirmation time")]:
        try:
            parse_local(inc.get(key, ""), inc["times_tz"])
        except ValueError:
            errors.append(f"{label} is not a valid date/time.")
    for i, ev in enumerate(inc.get("timeline", []), 1):
        try:
            parse_local(ev["time"], inc["times_tz"])
        except ValueError:
            errors.append(f"Timeline row {i} has an invalid time.")
    if not errors:
        det = parse_local(inc["detected_at"], inc["times_tz"])
        if det and det > datetime.now(IST) + timedelta(minutes=5):
            errors.append("Detection time is in the future.")
    return errors


def hydrate(inc: dict) -> dict:
    """Return a copy with parsed, timezone-aware datetimes added (*_dt keys)."""
    out = dict(inc)
    tz = inc.get("times_tz") or "Asia/Kolkata"
    for key in ("occurred_at", "detected_at", "confirmed_at"):
        out[key.replace("_at", "_dt")] = parse_local(inc.get(key, ""), tz)
    out["timeline"] = sorted(
        ({**ev, "dt": parse_local(ev.get("time", ""), tz)} for ev in inc.get("timeline", [])),
        key=lambda e: (e["dt"] is None, e["dt"] or datetime.min.replace(tzinfo=IST)),
    )
    return out


# ---------- storage ----------

def _dir(instance_path: str) -> Path:
    d = Path(instance_path) / "incidents"
    d.mkdir(parents=True, exist_ok=True)
    return d


def save(instance_path: str, inc: dict, incident_id: str | None = None) -> str:
    incident_id = incident_id if incident_id and _ID_RE.match(incident_id) else uuid.uuid4().hex[:12]
    inc = {**inc, "id": incident_id}
    inc.setdefault("created_at", datetime.now(IST).isoformat())
    (_dir(instance_path) / f"{incident_id}.json").write_text(
        json.dumps(inc, indent=2, ensure_ascii=False), encoding="utf-8")
    return incident_id


def load(instance_path: str, incident_id: str) -> dict | None:
    if not _ID_RE.match(incident_id or ""):
        return None
    path = _dir(instance_path) / f"{incident_id}.json"
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def list_recent(instance_path: str, limit: int = 10) -> list[dict]:
    files = sorted(_dir(instance_path).glob("*.json"), key=lambda p: p.stat().st_mtime,
                   reverse=True)[:limit]
    out = []
    for p in files:
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            out.append({"id": d["id"], "title": d.get("title", "(untitled)"),
                        "detected_at": d.get("detected_at", "")})
        except (json.JSONDecodeError, KeyError):
            continue
    return out


# ---------- sample ----------

def sample(now: datetime | None = None) -> dict:
    """A realistic but entirely FICTIONAL phishing-led unauthorised access case.

    Times are relative to now so the countdown shows a live amber state.
    All IPs are from documentation ranges (RFC 5737) and domains use reserved
    example.* names, so nothing here points at a real system.
    """
    now = (now or datetime.now(IST)).astimezone(IST).replace(second=0, microsecond=0)

    def t(hours_ago: float) -> str:
        return (now - timedelta(hours=hours_ago)).strftime("%Y-%m-%dT%H:%M")

    return {
        "title": "Phishing-led compromise of finance mailbox and SharePoint access",
        "analyst_name": "A. Analyst (L2 SOC)",
        "organisation": "Acme Payments Pvt Ltd (fictional)",
        "reporter_name": "R. Sharma",
        "reporter_role": "CISO",
        "reporter_kind": "Organization",
        "reporter_phone": "+91-80-0000-0000",
        "reporter_email": "ciso@acmepay.example.com",
        "reporter_address": "4th Floor, Example Tech Park, Bengaluru, Karnataka 560000",
        "reporter_status": "affected",
        "affected_entity": "",
        "times_tz": "Asia/Kolkata",
        "occurred_at": t(6.5),
        "detected_at": t(3.5),
        "confirmed_at": t(2.75),
        "incident_type": "iii",
        "incident_type_other": "",
        "critical_system": "yes",
        "critical_details": "Finance mailbox and payments SharePoint site hold vendor bank details and payout approvals.",
        "sys_domain_url": "mail.acmepay.example.com, sharepoint.acmepay.example.com",
        "sys_ip": "198.51.100.20",
        "sys_os": "Microsoft 365 (cloud); user endpoint Windows 11 23H2",
        "sys_make_model": "Microsoft 365 E3 tenant; Dell Latitude 5440",
        "sys_application": "Exchange Online, SharePoint Online",
        "sys_location": "Bengaluru, Karnataka, India",
        "sys_isp": "Corporate leased line (Example ISP Ltd)",
        "affected_hosts": "FIN-LT-0142 (user laptop)\nM365 tenant acmepay.example.com",
        "affected_users": "priya.n@acmepay.example.com (Finance Executive)\nrahul.k@acmepay.example.com (clicked link, no credentials entered)",
        "num_hosts": 2,
        "symptoms": [
            "Phishing email reported by users",
            "Unusual login activity (odd hours, new location, impossible travel)",
            "Suspicious mailbox rules or forwarding",
        ],
        "business_impact": "High",
        "description": (
            "A finance user received a spoofed 'Invoice payment pending' email linking to a fake "
            "Microsoft 365 login page and entered credentials. The attacker signed in from a foreign "
            "IP using an MFA push accepted by the user, created an inbox rule forwarding invoice "
            "emails externally, and browsed the payments SharePoint site. No fraudulent payment "
            "has been confirmed."
        ),
        "iocs": (
            "hxxps://acmepay-sso-verify.example[.]net/common/oauth2/login\n"
            "acmepay-sso-verify.example[.]net\n"
            "203.0.113[.]45\n"
            "203.0.113.77\n"
            "billing-desk[@]invoice-portal.example[.]org\n"
            "Invoice_Payment_Pending.htm SHA256: 9f2b5c1e0d4a7b3c6e8f1a2d4b6c8e0f1a3c5e7b9d1f3a5c7e9b1d3f5a7c9e1b\n"
            "MD5: 5d41402abc4b2a76b9719d911017c592"
        ),
        "iocs_blocked": True,
        "timeline": [
            {"time": t(6.5), "event": "Phishing email delivered to 14 finance mailboxes"},
            {"time": t(6.2), "event": "User priya.n opened link and entered credentials"},
            {"time": t(6.1), "event": "Attacker sign-in from 203.0.113.45; MFA push approved by user"},
            {"time": t(5.9), "event": "Inbox rule 'Invoices' created forwarding to external address"},
            {"time": t(4.8), "event": "Attacker browsed payments SharePoint site (file access logged)"},
            {"time": t(3.5), "event": "SIEM alert: impossible travel for priya.n - incident opened"},
            {"time": t(2.75), "event": "L2 confirmed malicious sign-in and inbox rule - incident confirmed"},
            {"time": t(2.5), "event": "Account disabled, sessions revoked, inbox rule removed"},
            {"time": t(2.0), "event": "Phishing email purged from all mailboxes; IOCs blocked"},
        ],
        "containment_actions": (
            "Disabled priya.n account and revoked all sessions/refresh tokens.\n"
            "Blocked 203.0.113.45, 203.0.113.77 and acmepay-sso-verify.example.net at firewall, proxy and email gateway.\n"
            "Purged the phishing email from all 14 mailboxes."
        ),
        "eradication_actions": (
            "Removed malicious inbox forwarding rule.\n"
            "Reset password and re-registered MFA (number matching) for priya.n.\n"
            "Reviewed OAuth app consents - none added."
        ),
        "recovery_actions": (
            "Account re-enabled after reset; monitoring sign-ins for 14 days.\n"
            "Finance team asked to verify vendor bank detail changes by phone."
        ),
        "root_cause": (
            "Credential phishing combined with MFA fatigue/push approval; MFA did not use number "
            "matching and external forwarding was allowed by policy."
        ),
        "lessons_learned": (
            "Enforce number matching / phishing-resistant MFA for finance roles.\n"
            "Block automatic external forwarding at tenant level.\n"
            "Add impossible-travel alert directly to on-call paging."
        ),
        "notes": "Phishing (Annexure I item vii) also applies; primary classification is item (iii) because unauthorised access was achieved.",
    }
