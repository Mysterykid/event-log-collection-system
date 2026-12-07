/* Reports: the report updates as soon as a filter changes (custom period: once both
   dates are filled in), so Save as PDF / Download CSV always match the filters.
   Also sends the viewer's time zone and prints to PDF. */
"use strict";

(() => {
  const form = document.getElementById("report-form");
  const tz = -new Date().getTimezoneOffset();
  form.elements.tz.value = tz;
  const custom = form.querySelector(".custom-range");
  const hint = document.getElementById("report-hint");
  const { start, end } = form.elements;

  function apply() {
    if (form.elements.preset.value === "custom") {
      end.setCustomValidity(start.value && end.value && end.value < start.value
        ? "The end date must be on or after the start date." : "");
      if (!start.value || !end.value) { hint.textContent = "Choose both dates."; return; }
      if (!form.reportValidity()) return;
    }
    hint.textContent = "Updating...";
    form.submit();
  }

  form.addEventListener("change", e => {
    if (e.target.name === "preset") custom.classList.toggle("hidden", e.target.value !== "custom");
    apply();
  });
  form.addEventListener("submit", e => { e.preventDefault(); apply(); });   // Enter key
  // the CSV link must use the same time zone as the page
  const csv = document.getElementById("csv-link");
  const url = new URL(csv.href);
  url.searchParams.set("tz", tz);
  csv.href = url.pathname + url.search;
  document.querySelector("[data-print]").addEventListener("click", () => window.print());
})();
