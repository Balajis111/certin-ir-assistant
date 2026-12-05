"""Report quality check: list what is missing before the report is exported.

Each check returns {"id", "ok", "message"}. Checks are deliberately simple so
an analyst can see exactly why something was flagged.
"""
import re
from datetime import timedelta

import iocs as ioc_mod

MAX_TIMELINE_GAP = timedelta(hours=2)

# Words that show an action was taken on indicators.
IOC_ACTION_WORDS = re.compile(
    r"\b(block(ed|ing)?|blacklist(ed)?|deny|denied|sinkhol(e|ed)|quarantin(e|ed)|"
    r"null-?rout(e|ed)|purg(e|ed)|takedown|blocklist(ed)?)\b",
    re.IGNORECASE,
)

CONTACT_FIELDS = {
    "reporter_name": "reporter name",
    "reporter_role": "reporter role/title",
    "organisation": "organisation",
    "reporter_phone": "contact number",
    "reporter_email": "email",
}


def _check(id_, ok, message):
    return {"id": id_, "ok": bool(ok), "message": message}


def check_containment(inc):
    ok = bool(inc.get("containment_actions", "").strip())
    return _check("containment", ok,
                  "Containment action recorded." if ok else
                  "No containment action recorded. Describe what was done to stop the spread.")


def timeline_gaps(events):
    """Return list of (earlier_event, later_event, gap) where gap > 2 hours.

    events: list of dicts with an aware datetime under 'dt'.
    """
    timed = sorted((e for e in events if e.get("dt")), key=lambda e: e["dt"])
    gaps = []
    for a, b in zip(timed, timed[1:]):
        gap = b["dt"] - a["dt"]
        if gap > MAX_TIMELINE_GAP:
            gaps.append((a, b, gap))
    return gaps


def check_timeline(inc):
    events = inc.get("timeline", [])
    if not events:
        return _check("timeline", False, "Timeline is empty. Add at least the key events.")
    gaps = timeline_gaps(events)
    if not gaps:
        return _check("timeline", True, "No timeline gaps longer than 2 hours.")
    parts = []
    for a, b, gap in gaps:
        hours = gap.total_seconds() / 3600
        parts.append(f"{hours:.1f}h between '{a['event']}' and '{b['event']}'")
    return _check("timeline", False,
                  "Timeline gaps over 2 hours: " + "; ".join(parts) +
                  ". Fill in what happened or note that nothing was observed.")


def iocs_actioned(inc):
    if inc.get("iocs_blocked"):
        return True
    text = " ".join(inc.get(k, "") for k in
                    ("containment_actions", "eradication_actions", "recovery_actions"))
    return bool(IOC_ACTION_WORDS.search(text))


def check_ioc_actions(inc):
    n = ioc_mod.count(inc.get("iocs", ""))
    if n == 0:
        return _check("ioc_actions", True, "No IOCs listed, so no IOC action needed.")
    ok = iocs_actioned(inc)
    return _check("ioc_actions", ok,
                  f"{n} IOC(s) listed and action on them is recorded." if ok else
                  f"{n} IOC(s) listed but no action on them is recorded "
                  f"(e.g. blocked at firewall/proxy/email gateway, quarantined, sinkholed).")


def check_root_cause(inc):
    ok = bool(inc.get("root_cause", "").strip())
    return _check("root_cause", ok,
                  "Root cause recorded." if ok else
                  "Root cause is empty. State it, or write 'Under investigation'.")


def check_contact(inc):
    missing = [label for key, label in CONTACT_FIELDS.items() if not inc.get(key, "").strip()]
    return _check("contact", not missing,
                  "CERT-In contact details complete." if not missing else
                  "Missing contact details for CERT-In: " + ", ".join(missing) + ".")


def check_times(inc):
    det, conf = inc.get("detected_dt"), inc.get("confirmed_dt")
    if det and conf and conf < det:
        return _check("times", False,
                      "Confirmation time is earlier than detection time. Check the times.")
    return _check("times", True, "Detection and confirmation times are consistent.")


CHECKS = [check_containment, check_timeline, check_ioc_actions,
          check_root_cause, check_contact, check_times]


def run(inc) -> dict:
    results = [c(inc) for c in CHECKS]
    issues = [r for r in results if not r["ok"]]
    return {"results": results, "issues": issues, "passed": not issues,
            "score": f"{len(results) - len(issues)}/{len(results)}"}
