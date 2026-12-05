# certin-ir-assistant

An incident report generator for SOC analysts in India. It turns analyst notes into:

1. a professional **NIST SP 800-61 style internal incident report** (HTML + Markdown, print to PDF), and
2. a **CERT-In submission draft** in the field order of the official CERT-In Incident Reporting Form, plus a ready-to-copy email to `incident@cert-in.org.in`,

while tracking the **CERT-In 6-hour mandatory reporting deadline** with a live countdown.

> **Disclaimer: Not legal advice. Verify against the latest CERT-In directions and FAQs.**

---

## Why the CERT-In 6-hour rule matters

On 28 April 2022 CERT-In issued Directions No. 20(3)/2022-CERT-In under section 70B(6) of the IT Act, 2000. Direction (ii) requires service providers, intermediaries, data centres, body corporate and Government organisations to **report the cyber incidents listed in Annexure I to CERT-In within 6 hours of noticing them or being brought to notice about them**. Failure to comply may invite action under section 70B(7).

Six hours is short. In that window a SOC team is also containing the incident, so the report is often late or incomplete. This tool:

- tells the analyst immediately whether the incident type is in Annexure I (mandatory) or not (voluntary), and why;
- starts the clock from the **detection/noticed time** (not the confirmation time), shown in IST;
- produces the CERT-In draft from the same data as the internal report, so nothing has to be retyped.

## Features

| Module | What it does |
|---|---|
| `reportability.py` | Checks the incident type against the 20 types in Annexure I and returns "Mandatory to report to CERT-In within 6 hours" or "Voluntary reporting" with the reason. |
| `deadline.py` | Deadline = detection time + 6 h, in IST (`Asia/Kolkata`) using `zoneinfo`. Status: green > 3 h left, amber 1-3 h, red < 1 h, OVERDUE after. The page shows a live countdown. |
| `severity.py` | Internal P1-P4: start from business impact (Critical→P1 … Low→P4), escalate one level for 11-100 hosts and two for >100, capped at P1. Shows the reasoning. |
| `iocs.py` | Extracts IPv4, domains, URLs, emails and MD5/SHA1/SHA256 with **iocextract**, normalises and defangs with **ioc-fanger**. Accepts already-defanged input. IOCs listed in the IOC field are also defanged wherever they appear in free text (description, actions, timeline, root cause, notes) in every export; your own hostnames and emails stay readable. Saved data is not changed. |
| `data/playbooks.json` | Per incident type: suggested MITRE ATT&CK techniques (ATLAS for AI/ML) and containment, eradication and recovery steps. |
| `completeness.py` | Report quality check before export: no containment action, timeline gaps > 2 h, IOCs without action, empty root cause, missing CERT-In contact details, confirmation before detection. |

Other parts: `incident.py` (form parsing, validation, JSON storage, sample case), `report.py` (builds one context used by every output), `app.py` (Flask routes only).

## Outputs

- **Internal incident report**: Executive Summary, Incident Details, Severity & Justification, CERT-In Reportability & Deadline, Timeline, IOCs (defanged, grouped by type), MITRE mapping, Containment/Eradication/Recovery (actions taken vs playbook), Root cause & Lessons Learned. HTML page and `.md` download.
- **CERT-In submission draft**: same data mapped into the official form's field order, as HTML and `.txt`, plus an email draft addressed to `incident@cert-in.org.in`. **The app never sends email.** You copy it and send it yourself.
- **Print-friendly CSS**: use the browser's *Print → Save as PDF* on either document.
- **Load sample incident** button: a realistic, entirely fictional phishing-led unauthorised access case (documentation IP ranges and `example.*` domains only).

## Setup (Windows, PowerShell)

Requires Python 3.10+ (tested on 3.13).

```powershell
cd certin-ir-assistant
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
flask run
```

Open http://127.0.0.1:5000 and click **Load sample incident**.

If PowerShell blocks `Activate.ps1` with an execution-policy error, allow local scripts for your user once:

```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

Run the tests:

```powershell
python -m pytest -v
```

## Project structure

```
certin-ir-assistant/
├── app.py                 Flask routes
├── reportability.py       Annexure I check
├── deadline.py            6-hour deadline, IST, status colours
├── severity.py            P1-P4 with reasoning
├── iocs.py                IOC extraction/defanging (iocextract + ioc-fanger)
├── completeness.py        report quality check
├── incident.py            form parsing, validation, storage, sample case
├── report.py              builds the context shared by all outputs
├── datafiles.py           loads data/*.json
├── data/
│   ├── certin_annexure1.json   20 incident types, verbatim, with source
│   ├── certin_form_fields.json official form fields + labelled supplementary fields
│   └── playbooks.json          MITRE + response steps per type
├── templates/             Jinja templates (HTML, Markdown, text)
├── static/css, static/js  plain CSS and JS, no frameworks
└── tests/                 pytest suite
```

Incidents are saved as JSON files in `instance/incidents/` (git-ignored).

## Screenshots

_Add screenshots here._

| Form with sample loaded | Incident dashboard (countdown) |
|---|---|
| `docs/screenshot-form.png` | `docs/screenshot-dashboard.png` |

| Internal report | CERT-In draft |
|---|---|
| `docs/screenshot-report.png` | `docs/screenshot-certin.png` |

## Limitations

- **Not legal advice.** The tool does not decide whether *your organisation* is an entity covered by the Directions, or whether an event is a "cyber incident" under the IT Act. A human must decide.
- **Annexure I and the form can change.** The JSON files are a snapshot taken on 2026-12-05. Check cert-in.org.in for updates and the CERT-In FAQs on the Directions.
- **The official form has fewer fields than this app.** The current CERT-In Incident Reporting Form (certinirform.pdf, 1 page) has no symptoms checklist, host-count bands or mitigation section. The app adds these as clearly labelled *additional relevant information* (allowed by note (iii) of the form). The symptom list is defined by this app, not by CERT-In.
- **One incident type per incident.** Real incidents often fit several Annexure I types (e.g. phishing *and* unauthorised access). Choose the primary one and mention others in Notes.
- **Severity and playbooks are guidance**, not an organisational policy. MITRE technique IDs should be verified against attack.mitre.org / atlas.mitre.org.
- **Domain extraction** uses a small regex because iocextract has no domain extractor; unusual TLDs or file-like names may be misclassified.
- **Local, single-user tool.** No authentication or CSRF protection and no database. Do not expose it to a network. Saved incidents are plain JSON on disk.
- The countdown uses the analyst's computer clock. Directions (i) requires NTP sync to NIC/NPL; keep your clock synced.

## Sources

- CERT-In Directions No. 20(3)/2022-CERT-In dated 28 April 2022: https://www.cert-in.org.in/PDF/CERT-In_Directions_70B_28.04.2022.pdf (Direction (ii) on page 2; Annexure I on pages 5-6)
- CERT-In Incident Reporting Form: https://www.cert-in.org.in/PDF/certinirform.pdf (page 1)
- NIST SP 800-61 Rev. 2, Computer Security Incident Handling Guide (source of the Containment / Eradication / Recovery phase structure): https://csrc.nist.gov/pubs/sp/800/61/r2/final. Rev. 3 (2025) reorganises guidance around CSF 2.0: https://csrc.nist.gov/pubs/sp/800/61/r3/final
- MITRE ATT&CK: https://attack.mitre.org · MITRE ATLAS: https://atlas.mitre.org
- iocextract: https://github.com/InQuest/iocextract · ioc-fanger: https://github.com/fhightower/ioc-fanger

---

**Disclaimer: Not legal advice. Verify against the latest CERT-In directions and FAQs.**
