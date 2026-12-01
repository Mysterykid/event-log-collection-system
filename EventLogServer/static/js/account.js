/* My Account: ask for the password only when the e-mail changes, and reload
   once Telegram is connected (the user pressed Start in the bot). */
"use strict";

(() => {
  const email = document.querySelector('input[name="email"][data-original]');
  const pw = document.getElementById("email-password");
  if (email && pw) {
    const check = () => {
      const changed = email.value.trim().toLowerCase() !== email.dataset.original.toLowerCase();
      pw.classList.toggle("hidden", !changed);
      pw.querySelector("input").required = changed;
    };
    email.addEventListener("input", check);
    check();
  }

  if (document.getElementById("tg-connect")) {
    const started = Date.now();
    const timer = setInterval(async () => {
      if (document.hidden) return;
      if (Date.now() - started > 15 * 60e3) { clearInterval(timer); return; }
      try {
        const s = await ELS.api("/api/v1/me/telegram");
        if (s.connected) { clearInterval(timer); location.reload(); }
      } catch { /* try again next time */ }
    }, 3000);
  }
})();
