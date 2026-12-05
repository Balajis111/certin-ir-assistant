// Live CERT-In countdown. Thresholds mirror deadline.status_for() in Python:
//   > 3h green, 1h..3h amber, < 1h red, <= 0 OVERDUE.
// The deadline carries its +05:30 offset, so the browser's own timezone does not matter.
(function () {
  const box = document.getElementById("countdown");
  if (!box) return;
  const text = document.getElementById("countdown-text");
  const deadline = new Date(box.dataset.deadline).getTime();
  const H = 3600 * 1000;

  function status(ms) {
    if (ms <= 0) return "overdue";
    if (ms < 1 * H) return "red";
    if (ms <= 3 * H) return "amber";
    return "green";
  }

  function fmt(ms) {
    const s = Math.floor(Math.abs(ms) / 1000);
    const h = Math.floor(s / 3600);
    const m = String(Math.floor((s % 3600) / 60)).padStart(2, "0");
    const sec = String(s % 60).padStart(2, "0");
    return `${h}h ${m}m ${sec}s`;
  }

  function tick() {
    const ms = deadline - Date.now();
    const st = status(ms);
    text.textContent = st === "overdue" ? `OVERDUE by ${fmt(ms)}` : `${fmt(ms)} left`;
    box.classList.remove("status-green", "status-amber", "status-red", "status-overdue");
    box.classList.add(`status-${st}`);
  }
  tick();
  setInterval(tick, 1000);
})();
