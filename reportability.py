"""Is this incident type mandatorily reportable to CERT-In?

Rule: Direction (ii) of CERT-In Directions No. 20(3)/2022-CERT-In says incidents
listed in Annexure I must be reported within 6 hours of noticing them.
If the type is in Annexure I -> mandatory. Otherwise -> voluntary.
"""
from datafiles import annexure

OTHER = "other"

MANDATORY = "Mandatory to report to CERT-In within 6 hours"
VOLUNTARY = "Voluntary reporting"


def find_type(type_id: str) -> dict | None:
    for item in annexure()["incident_types"]:
        if item["id"] == type_id:
            return item
    return None


def check(type_id: str, other_text: str = "") -> dict:
    """Return a verdict dict: mandatory (bool), verdict, reason, item."""
    item = find_type(type_id)
    src = annexure()["source"]
    if item:
        return {
            "mandatory": True,
            "verdict": MANDATORY,
            "item": item,
            "reason": (
                f"'{item['text']}' is item ({item['id']}) of Annexure I to CERT-In "
                f"Directions No. 20(3)/2022-CERT-In. Direction (ii) requires service providers, "
                f"intermediaries, data centres, body corporate and Government organisations to "
                f"report Annexure I incidents within 6 hours of noticing them or being brought "
                f"to notice about them."
            ),
            "source": f"{src['url']} ({src['pages']})",
        }
    described = f" ('{other_text.strip()}')" if other_text.strip() else ""
    return {
        "mandatory": False,
        "verdict": VOLUNTARY,
        "item": None,
        "reason": (
            f"The selected type{described} is not one of the 20 types in Annexure I, so the "
            f"6-hour mandatory rule does not apply on the type alone. CERT-In still accepts "
            f"voluntary reports. Double-check that the incident does not fit a listed type "
            f"(for example, phishing that led to account access fits item (iii) or (vii))."
        ),
        "source": f"{src['url']} ({src['pages']})",
    }
