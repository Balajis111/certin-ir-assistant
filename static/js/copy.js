// Copy-to-clipboard buttons: <button data-copy="element-id">
document.querySelectorAll("[data-copy]").forEach(btn => {
  btn.addEventListener("click", async () => {
    const text = document.getElementById(btn.dataset.copy).textContent;
    const original = btn.textContent;
    try {
      await navigator.clipboard.writeText(text);
      btn.textContent = "Copied ✓";
    } catch {
      btn.textContent = "Select and copy manually";
    }
    setTimeout(() => { btn.textContent = original; }, 2000);
  });
});
