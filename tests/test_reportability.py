import pytest

import reportability
from datafiles import annexure, incident_types

ROMAN = ["i", "ii", "iii", "iv", "v", "vi", "vii", "viii", "ix", "x",
         "xi", "xii", "xiii", "xiv", "xv", "xvi", "xvii", "xviii", "xix", "xx"]


def test_annexure_has_exactly_20_types_in_order():
    assert [t["id"] for t in incident_types()] == ROMAN


def test_annexure_records_its_source():
    src = annexure()["source"]
    assert src["url"].startswith("https://www.cert-in.org.in/")
    assert "Annexure I" in src["pages"]


@pytest.mark.parametrize("type_id", ROMAN)
def test_every_annexure_type_is_mandatory(type_id):
    result = reportability.check(type_id)
    assert result["mandatory"] is True
    assert result["verdict"] == "Mandatory to report to CERT-In within 6 hours"
    assert f"({type_id})" in result["reason"]


def test_unauthorised_access_text_is_verbatim():
    assert reportability.find_type("iii")["text"] == "Unauthorised access of IT systems/data"


def test_other_is_voluntary_with_reason():
    result = reportability.check("other", "Insider policy violation")
    assert result["mandatory"] is False
    assert result["verdict"] == "Voluntary reporting"
    assert "Insider policy violation" in result["reason"]
    assert "not one of the 20 types" in result["reason"]


def test_unknown_id_is_not_mandatory():
    assert reportability.check("xxi")["mandatory"] is False
