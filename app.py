"""certin-ir-assistant - Flask entry point.

Routes only: all the logic lives in the small modules imported below.
Run with:  flask run   (Flask finds app.py automatically)
"""
from flask import Flask, Response, abort, jsonify, redirect, render_template, request, url_for

import incident as incident_mod
import report
from datafiles import form_fields, incident_types

app = Flask(__name__)

DISCLAIMER = "Not legal advice. Verify against the latest CERT-In directions and FAQs."


@app.context_processor
def globals_for_templates():
    return {"disclaimer": DISCLAIMER}


@app.template_filter("md")
def md_cell(value) -> str:
    """Make a value safe inside a Markdown table cell."""
    return str(value or "").replace("|", "\\|").replace("\r", "").replace("\n", "<br>")


def _form_page(prefill=None, errors=None, edit_id=None, status=200):
    return render_template(
        "index.html",
        types=incident_types(),
        symptoms=form_fields()["supplementary_sections"]["sections"][0]["fields"][0]["options"],
        impacts=incident_mod.IMPACTS,
        timezones=incident_mod.TIMEZONES,
        prefill=prefill,
        errors=errors or [],
        edit_id=edit_id,
        recent=incident_mod.list_recent(app.instance_path),
    ), status


def _load_or_404(incident_id):
    inc = incident_mod.load(app.instance_path, incident_id)
    if inc is None:
        abort(404)
    return inc


@app.get("/")
def index():
    return _form_page()


@app.get("/api/sample")
def api_sample():
    return jsonify(incident_mod.sample())


@app.post("/incidents")
def create_incident():
    inc = incident_mod.from_form(request.form)
    edit_id = request.form.get("edit_id") or None
    errors = incident_mod.validate(inc)
    if errors:
        return _form_page(prefill=inc, errors=errors, edit_id=edit_id, status=400)
    if edit_id and (old := incident_mod.load(app.instance_path, edit_id)):
        inc["created_at"] = old.get("created_at")
    new_id = incident_mod.save(app.instance_path, inc, edit_id)
    return redirect(url_for("show_incident", incident_id=new_id))


@app.get("/incidents/<incident_id>")
def show_incident(incident_id):
    ctx = report.build(_load_or_404(incident_id))
    return render_template("incident.html", **ctx)


@app.get("/incidents/<incident_id>/edit")
def edit_incident(incident_id):
    return _form_page(prefill=_load_or_404(incident_id), edit_id=incident_id)


@app.get("/incidents/<incident_id>/report")
def internal_report(incident_id):
    ctx = report.build(_load_or_404(incident_id))
    return render_template("report.html", **ctx)


@app.get("/incidents/<incident_id>/report.md")
def internal_report_md(incident_id):
    ctx = report.build(_load_or_404(incident_id))
    body = render_template("report.md.j2", **ctx)
    return Response(body, mimetype="text/markdown; charset=utf-8", headers={
        "Content-Disposition": f'attachment; filename="incident-{incident_id}.md"'})


@app.get("/incidents/<incident_id>/certin")
def certin_draft(incident_id):
    ctx = report.build(_load_or_404(incident_id))
    ctx["form_text"] = render_template("certin_form.txt.j2", **ctx)
    ctx["email_text"] = render_template("certin_email.txt.j2", **ctx)
    return render_template("certin.html", **ctx)


@app.get("/incidents/<incident_id>/certin.txt")
def certin_draft_txt(incident_id):
    ctx = report.build(_load_or_404(incident_id))
    body = render_template("certin_form.txt.j2", **ctx)
    return Response(body, mimetype="text/plain; charset=utf-8", headers={
        "Content-Disposition": f'attachment; filename="certin-draft-{incident_id}.txt"'})


@app.errorhandler(404)
def not_found(_):
    return render_template("404.html"), 404


if __name__ == "__main__":
    app.run(debug=True)
