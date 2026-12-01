/* Alerts page: "select all" and the bulk action buttons. */
"use strict";

(() => {
  const form = document.getElementById("alert-form");
  if (!form) return;
  const all = document.getElementById("select-all");
  const boxes = () => [...form.querySelectorAll('input[name="ids"]')];
  const update = () => {
    const n = boxes().filter(b => b.checked).length;
    form.querySelectorAll("[data-bulk]").forEach(b => b.disabled = n === 0);
    document.getElementById("selected-count").textContent = n ? `${n} selected` : "";
    all.checked = n > 0 && n === boxes().length;
    all.indeterminate = n > 0 && n < boxes().length;
  };
  all.addEventListener("change", () => { boxes().forEach(b => b.checked = all.checked); update(); });
  form.addEventListener("change", e => { if (e.target.name === "ids") update(); });
  update();
})();
