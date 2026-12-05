"""End-to-end smoke test: submit the sample incident and open every output."""
import re

import pytest
from werkzeug.datastructures import MultiDict

import app as app_module
from incident import sample


@pytest.fixture
def client(tmp_path):
    app_module.app.config["TESTING"] = True
    app_module.app.instance_path = str(tmp_path)
    return app_module.app.test_client()


def sample_form():
    s = sample()
    data = MultiDict()
    for k, v in s.items():
        if k == "timeline":
            for ev in v:
                data.add("timeline_time", ev["time"])
                data.add("timeline_event", ev["event"])
        elif k == "symptoms":
            for item in v:
                data.add("symptoms", item)
        elif k == "iocs_blocked":
            if v:
                data.add("iocs_blocked", "on")
        else:
            data.add(k, str(v))
    return data


def test_full_flow(client):
    assert client.get("/").status_code == 200
    assert client.get("/api/sample").json["incident_type"] == "iii"

    resp = client.post("/incidents", data=sample_form())
    assert resp.status_code == 302
    incident_id = re.search(r"/incidents/([a-f0-9]{12})", resp.headers["Location"]).group(1)

    page = client.get(f"/incidents/{incident_id}").get_data(as_text=True)
    assert "Mandatory to report to CERT-In within 6 hours" in page
    assert "Not legal advice" in page

    rep = client.get(f"/incidents/{incident_id}/report").get_data(as_text=True)
    assert "203[.]0[.]113[.]45" in rep
    # IOCs typed in free text (actions, timeline) are defanged in every export
    assert "203.0.113.45" not in rep
    assert "Blocked 203[.]0[.]113[.]45" in rep
    assert "198.51.100.20" in rep  # own asset IP, not an IOC: left readable

    md = client.get(f"/incidents/{incident_id}/report.md")
    assert md.mimetype == "text/markdown"
    md_text = md.get_data(as_text=True)
    assert "## 6. Indicators of Compromise (defanged)" in md_text
    assert "203.0.113.45" not in md_text

    certin = client.get(f"/incidents/{incident_id}/certin").get_data(as_text=True)
    assert "incident@cert-in.org.in" in certin
    assert "the effected entity" in certin  # official form wording

    assert "203.0.113.45" not in certin  # form, form text and email draft
    assert "Gap of more than 2 hours" not in rep

    txt = client.get(f"/incidents/{incident_id}/certin.txt").get_data(as_text=True)
    assert "203.0.113.45" not in txt
    assert txt.index("Contact Information".upper()) < txt.index("Basic Incident Details".upper())


def test_validation_errors_rerender_form(client):
    resp = client.post("/incidents", data={"title": ""})
    assert resp.status_code == 400
    assert "Time first detected is required" in resp.get_data(as_text=True)


def test_unknown_incident_is_404(client):
    assert client.get("/incidents/000000000000").status_code == 404
    assert client.get("/incidents/../../etc").status_code == 404
