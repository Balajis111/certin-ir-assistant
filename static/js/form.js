// Analyst form: dynamic timeline rows, "Other" type field, sample loading, prefill.
(function () {
  const form = document.getElementById("incident-form");
  const rows = document.getElementById("timeline-rows");
  const tpl = document.getElementById("row-template");
  const typeSel = document.getElementById("incident_type");
  const otherWrap = document.getElementById("other-wrap");

  function addRow(time = "", event = "") {
    const row = tpl.content.firstElementChild.cloneNode(true);
    row.querySelector('[name="timeline_time"]').value = time;
    row.querySelector('[name="timeline_event"]').value = event;
    rows.appendChild(row);
  }

  function toggleOther() {
    otherWrap.hidden = typeSel.value !== "other";
  }

  // Fill every form control from a plain object (sample data or a saved incident).
  function fill(data) {
    if (!data) return;
    for (const [key, value] of Object.entries(data)) {
      if (key === "timeline" || key === "symptoms") continue;
      const el = form.elements.namedItem(key);
      if (!el || el instanceof RadioNodeList) continue;
      if (el.type === "checkbox") el.checked = Boolean(value);
      else el.value = value ?? "";
    }
    const symptoms = new Set(data.symptoms || []);
    form.querySelectorAll('input[name="symptoms"]').forEach(cb => { cb.checked = symptoms.has(cb.value); });
    rows.innerHTML = "";
    (data.timeline || []).forEach(ev => addRow(ev.time, ev.event));
    if (!rows.children.length) addRow();
    toggleOther();
  }

  document.getElementById("add-row").addEventListener("click", () => addRow());
  rows.addEventListener("click", e => {
    if (e.target.closest(".remove-row")) {
      e.target.closest("tr").remove();
      if (!rows.children.length) addRow();
    }
  });
  typeSel.addEventListener("change", toggleOther);

  document.getElementById("load-sample").addEventListener("click", async () => {
    const res = await fetch("/api/sample");
    fill(await res.json());
    window.scrollTo({ top: 0, behavior: "smooth" });
  });

  const prefill = JSON.parse(document.getElementById("prefill").textContent);
  if (prefill) fill(prefill); else addRow();
})();
