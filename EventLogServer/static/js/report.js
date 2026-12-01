/* Reports: send the viewer's time zone, show custom dates, print to PDF. */
"use strict";

(() => {
  const form = document.getElementById("report-form");
  const tz = -new Date().getTimezoneOffset();
  form.elements.tz.value = tz;
  const custom = form.querySelector(".custom-range");
  form.addEventListener("change", e => {
    if (e.target.name === "preset") {
      custom.classList.toggle("hidden", e.target.value !== "custom");
      if (e.target.value !== "custom") form.submit();
    }
  });
  // the CSV link must use the same time zone as the page
  const csv = document.getElementById("csv-link");
  const url = new URL(csv.href);
  url.searchParams.set("tz", tz);
  csv.href = url.pathname + url.search;
  document.querySelector("[data-print]").addEventListener("click", () => window.print());
})();
