"""Internal priority P1 (highest) to P4 (lowest).

Method (simple and explainable):
  1. Start from business impact:  Critical -> P1, High -> P2, Medium -> P3, Low -> P4
  2. Escalate by number of affected hosts:
        1-10 hosts   -> no change
        11-100 hosts -> one level higher
        >100 hosts   -> two levels higher
  3. Never go above P1.

This is an internal triage aid. It does not change CERT-In reportability.
"""

IMPACT_BASE = {"Critical": 1, "High": 2, "Medium": 3, "Low": 4}

PRIORITY_LABELS = {
    1: "P1 - Critical: all hands, management informed immediately",
    2: "P2 - High: dedicated responders, update every 2 hours",
    3: "P3 - Medium: handle within the business day",
    4: "P4 - Low: routine handling",
}


def host_band(hosts: int) -> str:
    if hosts > 100:
        return ">100"
    if hosts > 10:
        return "11-100"
    return "1-10"


def host_escalation(hosts: int) -> int:
    return {"1-10": 0, "11-100": 1, ">100": 2}[host_band(hosts)]


def assess(impact: str, hosts: int) -> dict:
    if impact not in IMPACT_BASE:
        raise ValueError(f"impact must be one of {list(IMPACT_BASE)}")
    hosts = max(int(hosts or 0), 0)
    base = IMPACT_BASE[impact]
    bump = host_escalation(hosts)
    level = max(1, base - bump)

    reasons = [f"Business impact '{impact}' gives a starting priority of P{base}."]
    if bump:
        reasons.append(
            f"{hosts} affected hosts falls in the {host_band(hosts)} band, which escalates "
            f"priority by {bump} level{'s' if bump > 1 else ''}."
        )
    else:
        reasons.append(f"{hosts} affected host(s) is in the 1-10 band: no escalation.")
    if base - bump < 1:
        reasons.append("Capped at P1 (highest priority).")
    reasons.append(f"Result: P{level}.")

    return {
        "priority": f"P{level}",
        "level": level,
        "label": PRIORITY_LABELS[level],
        "host_band": host_band(hosts),
        "reasons": reasons,
    }
