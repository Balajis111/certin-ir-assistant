"""Collect everything the outputs need into one context dict.

The internal report (HTML + Markdown), the CERT-In draft and the email draft all
use this same context, so they can never disagree with each other.
"""
from datetime import datetime, timezone

import completeness
import deadline
import iocs
import reportability
import severity
from datafiles import annexure, form_fields, playbook_for, playbooks
from incident import hydrate
from reportability import OTHER

REPORTER_STATUS = {
    "affected": "the effected entity",          # wording as printed on the official form
    "other": "reporting incident affecting other entity",
}


def mitre_url(tid: str) -> str:
    if tid.startswith("AML."):
        return f"https://atlas.mitre.org/techniques/{tid}"
    return "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"


def type_label(inc: dict) -> str:
    if inc.get("incident_type") == OTHER:
        return f"Other (Please Specify): {inc.get('incident_type_other', '')}"
    item = reportability.find_type(inc.get("incident_type", ""))
    return f"({item['id']}) {item['text']}" if item else ""


def executive_summary(inc, rep, sev, dl) -> str:
    parts = [
        f"On {dl['detected_ist']}, {inc['organisation']} detected an incident classified as "
        f"\"{type_label(inc)}\".",
    ]
    if inc.get("description"):
        parts.append(inc["description"])
    parts.append(
        f"{inc.get('num_hosts', 0)} host(s) affected; business impact {inc['business_impact']}; "
        f"internal priority {sev['priority']}."
    )
    if rep["mandatory"]:
        parts.append(f"This is mandatorily reportable to CERT-In; the 6-hour deadline is "
                     f"{dl['deadline_ist']}.")
    else:
        parts.append("This type is not listed in CERT-In Annexure I; reporting is voluntary.")
    return " ".join(parts)


FREE_TEXT_FIELDS = ["description", "containment_actions", "eradication_actions",
                    "recovery_actions", "root_cause", "lessons_learned", "notes"]


def defang_free_text(inc: dict) -> dict:
    """Copy of the incident with listed IOCs defanged inside free-text fields
    and timeline events. Saved data is never changed."""
    src = inc.get("iocs", "")
    out = {**inc}
    for k in FREE_TEXT_FIELDS:
        out[k] = iocs.defang_text(inc.get(k, ""), src)
    out["timeline"] = [{**ev, "event": iocs.defang_text(ev.get("event", ""), src)}
                       for ev in inc.get("timeline", [])]
    return out


def build(raw: dict, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    inc = hydrate(raw)
    rep = reportability.check(inc["incident_type"], inc.get("incident_type_other", ""))
    dl = deadline.deadline_info(inc["detected_dt"], now)
    sev = severity.assess(inc["business_impact"], inc.get("num_hosts", 0))
    quality = completeness.run(inc)      # checks run on the analyst's original text
    gap_ids = {id(b) for _, b, _ in completeness.timeline_gaps(inc["timeline"])}
    gap_before = [id(ev) in gap_ids for ev in inc["timeline"]]
    inc = defang_free_text(inc)          # everything displayed/exported is defanged
    book = playbook_for(inc["incident_type"])
    timeline = [{**ev, "time_ist": deadline.fmt_ist(ev["dt"]), "gap_before": gap}
                for ev, gap in zip(inc["timeline"], gap_before)]

    return {
        "inc": inc,
        "type_label": type_label(inc),
        "reportability": rep,
        "deadline": dl,
        "severity": sev,
        "quality": quality,
        "iocs": iocs.grouped_defanged(inc.get("iocs", "")),
        "ioc_count": iocs.count(inc.get("iocs", "")),
        "playbook": book,
        "mitre": [{**m, "url": mitre_url(m["id"])} for m in book["mitre"]],
        "playbook_note": playbooks()["source"]["note"],
        "timeline": timeline,
        "times": {
            "occurred": deadline.fmt_ist(inc["occurred_dt"]),
            "detected": deadline.fmt_ist(inc["detected_dt"]),
            "confirmed": deadline.fmt_ist(inc["confirmed_dt"]),
            "entered_tz": inc.get("times_tz", "Asia/Kolkata"),
        },
        "executive_summary": executive_summary(inc, rep, sev, dl),
        "generated_ist": deadline.fmt_ist(now),
        "annexure_source": annexure()["source"],
        "form_source": form_fields()["source"],
        "certin": certin_sections(inc, rep, sev, dl),
    }


# ---------- CERT-In form mapping ----------

def actions_summary(inc: dict) -> list[tuple[str, str]]:
    """[(phase, 'line one; line two')] for phases that have recorded actions."""
    out = []
    for label, k in (("Containment", "containment_actions"),
                     ("Eradication", "eradication_actions"),
                     ("Recovery", "recovery_actions")):
        lines = [l.strip().rstrip(".;") for l in inc.get(k, "").splitlines() if l.strip()]
        if lines:
            out.append((label, "; ".join(lines) + "."))
    return out


def _certin_value(key: str, inc: dict, sev: dict) -> str:
    fmt_form = lambda dt: dt.astimezone(deadline.IST).strftime("%d/%m/%Y %H:%M") + " IST" if dt else ""
    if key == "reporter_status":
        return REPORTER_STATUS.get(inc.get("reporter_status"), "")
    if key == "reporter_name_role":
        return ", ".join(x for x in (inc.get("reporter_name"), inc.get("reporter_role")) if x)
    if key == "incident_type":
        return type_label(inc)
    if key == "critical_system":
        yn = {"yes": "Yes", "no": "No"}.get(inc.get("critical_system", ""), "")
        return f"{yn}. {inc.get('critical_details', '')}".strip(". ") if yn else inc.get("critical_details", "")
    if key == "occurred_at":
        return fmt_form(inc.get("occurred_dt"))
    if key == "detected_at":
        return fmt_form(inc.get("detected_dt"))
    if key == "symptoms":
        return "\n".join(f"- {s}" for s in inc.get("symptoms", []))
    if key == "hosts_band":
        return f"{sev['host_band']} ({inc.get('num_hosts', 0)} host(s)). Hosts: " + \
            ", ".join(l.strip() for l in inc.get("affected_hosts", "").splitlines() if l.strip())
    if key == "actions_taken":
        return "\n".join(f"{label}: {text}" for label, text in actions_summary(inc))
    if key == "iocs":
        return "\n".join(f"{g['label']}: " + ", ".join(g["entries"])
                         for g in iocs.grouped_defanged(inc.get("iocs", "")))
    if key == "timeline":
        return "\n".join(f"{deadline.fmt_ist(e['dt'])} - {e['event']}"
                         for e in inc.get("timeline", []) if e.get("dt"))
    return inc.get(key, "") or ""


def certin_sections(inc, rep, sev, dl) -> dict:
    ff = form_fields()
    official = [
        {"section": s["section"], "hint": s.get("hint", ""),
         "fields": [{"label": f["label"], "value": _certin_value(f["key"], inc, sev)}
                    for f in s["fields"]]}
        for s in ff["official_sections"]
    ]
    supplementary = [
        {"section": s["section"],
         "fields": [{"label": f["label"], "value": _certin_value(f["key"], inc, sev)}
                    for f in s["fields"]]}
        for s in ff["supplementary_sections"]["sections"]
    ]
    return {
        "official": official,
        "supplementary": supplementary,
        "supplementary_note": ff["supplementary_sections"]["note"],
        "form_notes": ff["source"]["form_notes_verbatim"],
        "actions": actions_summary(inc),
        "email_to": annexure()["source"]["reporting_channels"]["email"],
        "email_subject": (
            f"Cyber Security Incident Report - {inc['organisation']} - "
            f"{type_label(inc)[:80]} - detected {dl['detected_ist']}"
        ),
    }
