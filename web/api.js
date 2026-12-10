"use strict";

(function () {
  const $ = (s) => document.querySelector(s);
  const idr = (n) => "Rp" + String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ".");

  function fmtDate(iso) {
    return new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
  }

  function exampleText(free) {
    const auth = free ? "" : '-H "Authorization: Bearer $CLOUDER_KEY" \\\n     ';
    return (
      "curl " + auth + '-H "X-Kind: text" -H "X-Format: text" \\\n' +
      '     -H "X-Name: notes.md" -H "X-Prompt: Summarize this file" \\\n' +
      "     --data-binary @notes.md \\\n" +
      "     " + location.origin + "/api/upload"
    );
  }

  fetch("/api/config")
    .then((r) => r.json())
    .then((c) => {
      $("#example").textContent = exampleText(c.api_free);
      if (c.api_free) {
        $("#price").textContent = "Free";
        $("#pricesub").hidden = true;
        $("#rate").textContent = c.rate_limit_per_hour;
        $("#maxkb").textContent = c.max_text_kb;
        $("#howto").hidden = true;
      } else {
        $("#price").textContent = idr(c.price_idr);
        $("#days").textContent = c.days;
        $("#rate").textContent = c.api_rate_limit_per_hour;
        $("#maxkb").textContent = c.api_max_text_kb;
        $("#contact").textContent = c.contact
          ? "Send payment and ask for a key at: " + c.contact
          : "Contact details are not set yet.";
      }
    })
    .catch(() => {
      $("#example").textContent = exampleText(true);
    });

  $("#check").onclick = async () => {
    const key = $("#checkkey").value.trim();
    if (!key) return window.toast("Paste your API key first");
    try {
      const r = await fetch("/api/key", { headers: { Authorization: "Bearer " + key } });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) {
        $("#keystatus").textContent = j.error || "Key not found";
        return;
      }
      $("#keystatus").textContent = j.active
        ? "Active until " + fmtDate(j.paid_until)
        : "Expired on " + fmtDate(j.paid_until);
    } catch (e) {
      window.toast("Network error");
    }
  };
})();