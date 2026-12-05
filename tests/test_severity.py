import pytest

import severity


@pytest.mark.parametrize("impact, hosts, expected", [
    ("Low", 1, "P4"),
    ("Medium", 5, "P3"),
    ("High", 10, "P2"),
    ("Critical", 1, "P1"),
    ("Low", 11, "P3"),        # one escalation
    ("Medium", 100, "P2"),    # one escalation
    ("Low", 101, "P2"),       # two escalations
    ("Medium", 500, "P1"),    # two escalations
    ("High", 500, "P1"),      # capped at P1
    ("Critical", 1000, "P1"),
])
def test_priority_matrix(impact, hosts, expected):
    assert severity.assess(impact, hosts)["priority"] == expected


@pytest.mark.parametrize("hosts, band", [(0, "1-10"), (10, "1-10"), (11, "11-100"),
                                         (100, "11-100"), (101, ">100")])
def test_host_bands(hosts, band):
    assert severity.host_band(hosts) == band


def test_reasoning_is_explained():
    r = severity.assess("High", 500)
    text = " ".join(r["reasons"])
    assert "starting priority of P2" in text
    assert ">100 band" in text
    assert "Capped at P1" in text


def test_invalid_impact_rejected():
    with pytest.raises(ValueError):
        severity.assess("Severe", 1)
