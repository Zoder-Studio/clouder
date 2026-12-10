"use strict";

(function () {
  const $ = (s) => document.querySelector(s);
  const EXPIRY = [[1, "1 hour"], [24, "24 hours"], [168, "7 days"], [720, "30 days"]];
  let mode = "text";
  let cfg = { max_file_mb: 25, max_expiry_hours: 720, default_expiry_hours: 24, price_idr: 5000, days: 30 };

  const idr = (n) => "Rp" + String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ".");

  function el(tag, cls, txt) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (txt) e.textContent = txt;
    return e;
  }

  function fillExpiry() {
    const sel = $("#expiry");
    sel.innerHTML = "";
    EXPIRY.filter((o) => o[0] <= cfg.max_expiry_hours).forEach((o) => {
      const opt = el("option", "", "Expires in " + o[1]);
      opt.value = String(o[0]);
      if (o[0] === cfg.default_expiry_hours) opt.selected = true;
      sel.appendChild(opt);
    });
  }

  function setMode(m) {
    mode = m;
    $("#pane-text").hidden = m !== "text";
    $("#pane-file").hidden = m !== "file";
    $("#tab-text").classList.toggle("on", m === "text");
    $("#tab-file").classList.toggle("on", m === "file");
  }

  function linkbox(tag, cls, value) {
    const box = el("div", "linkbox");
    const input = el("input");
    input.readOnly = true;
    input.value = value;
    input.onfocus = () => input.select();
    const btn = el("button", "", "Copy");
    btn.type = "button";
    btn.onclick = () => window.copyText(value);
    box.append(el("span", "tag " + cls, tag), input, btn);
    return box;
  }

  function field(label, value) {
    const wrap = el("div", "field");
    const row = el("div", "copy");
    const input = el("input");
    input.readOnly = true;
    input.value = value;
    input.onfocus = () => input.select();
    const btn = el("button", "", "Copy");
    btn.type = "button";
    btn.onclick = () => window.copyText(value);
    row.append(input, btn);
    wrap.append(el("label", "", label), row);
    return wrap;
  }

  function deleteLink(j, panel) {
    const x = new XMLHttpRequest();
    x.open("DELETE", j.delete_url);
    x.setRequestHeader("X-Token", j.delete_token);
    x.onload = () => {
      if (x.status === 200) {
        panel.hidden = true;
        window.toast("Deleted");
      } else {
        window.toast("Delete failed");
      }
    };
    x.onerror = () => window.toast("Network error");
    x.send();
  }

  function showResult(j) {
    const r = $("#result");
    r.innerHTML = "";
    r.hidden = false;

    r.appendChild(el("h2", "", "Links ready"));
    r.appendChild(el("p", "mut", "Send the Human link to people and the AI link to an AI assistant."));
    r.appendChild(linkbox("Human", "human", j.human));
    r.appendChild(linkbox("AI", "ai", j.ai));
    if (j.ai_with_pw) r.appendChild(linkbox("AI + pw", "ai", j.ai_with_pw));

    const aiLink = j.ai_with_pw || j.ai;
    const q = j.ai_with_pw ? "&" : "?";
    r.appendChild(field(
      "Ready-to-paste instruction for an AI",
      "Read " + aiLink + " (plain text, token-optimized). Use " + q + "lines=A-B, " + q + "head=N, " + q + "tail=N or " + q + "grep=TEXT to read only what you need."
    ));
    r.appendChild(field("Delete token", j.delete_token));
    r.appendChild(el("div", "note", "Save the delete token now. It is shown only once. The AI link is meant for AI assistants and is refused in browsers."));

    const actions = el("div", "actions");
    const open = el("a", "btn primary", "Open page");
    open.href = j.human;
    const del = el("button", "", "Delete now");
    del.type = "button";
    del.onclick = () => deleteLink(j, r);
    actions.append(open, del);
    r.appendChild(actions);
    r.scrollIntoView({ behavior: "smooth" });
  }

  async function getTicket() {
    const r = await fetch("/api/ticket", { method: "POST" });
    const j = await r.json().catch(() => null);
    if (!r.ok || !j) throw new Error((j && j.error) || "Could not start the upload");
    return j.ticket;
  }

  async function upload() {
    const headers = { "X-Expiry": $("#expiry").value };

    const prompt = $("#prompt").value.trim();
    if (prompt) headers["X-Prompt"] = encodeURIComponent(prompt);

    const pw = $("#pw").value;
    if (pw) {
      if (pw.length < 4) return window.toast("Password must be at least 4 characters");
      headers["X-Password"] = encodeURIComponent(pw);
    }

    let body;
    if (mode === "text") {
      const t = $("#tbody").value;
      if (!t.trim()) return window.toast("Text is empty");
      headers["X-Kind"] = "text";
      headers["X-Name"] = encodeURIComponent($("#tname").value.trim() || "text.txt");
      body = new Blob([t], { type: "text/plain" });
    } else {
      const f = $("#file").files[0];
      if (!f) return window.toast("Choose a file first");
      if (f.size > cfg.max_file_mb * 1048576) return window.toast("File is larger than " + cfg.max_file_mb + " MB");
      headers["X-Kind"] = "file";
      headers["X-Name"] = encodeURIComponent(f.name);
      body = f;
    }

    const btn = $("#go");
    const bar = $("#bar");
    btn.disabled = true;
    bar.style.width = "0";

    try {
      headers["X-Ticket"] = await getTicket();
    } catch (e) {
      btn.disabled = false;
      return window.toast(e.message);
    }

    const x = new XMLHttpRequest();
    x.open("POST", "/api/upload");
    for (const k in headers) x.setRequestHeader(k, headers[k]);

    x.upload.onprogress = (e) => {
      if (e.lengthComputable) bar.style.width = (e.loaded / e.total) * 100 + "%";
    };

    x.onload = () => {
      btn.disabled = false;
      let j = null;
      try {
        j = JSON.parse(x.responseText);
      } catch (e) {
        /* not JSON */
      }
      if (x.status === 200 && j) {
        bar.style.width = "100%";
        showResult(j);
        window.toast("Links created");
      } else {
        bar.style.width = "0";
        window.toast((j && j.error) || "Error " + x.status);
      }
    };

    x.onerror = () => {
      btn.disabled = false;
      bar.style.width = "0";
      window.toast("Network error");
    };

    x.send(body);
  }

  function init() {
    $("#tab-text").onclick = () => setMode("text");
    $("#tab-file").onclick = () => setMode("file");

    $("#file").onchange = function () {
      const f = this.files[0];
      $("#fname").textContent = f ? f.name + " (" + window.fmtSize(f.size) + ")" : "Choose a file or drop it here";
    };

    const drop = $("#drop");
    ["dragenter", "dragover"].forEach((ev) =>
      drop.addEventListener(ev, (e) => {
        e.preventDefault();
        drop.classList.add("drag");
      })
    );
    ["dragleave", "drop"].forEach((ev) =>
      drop.addEventListener(ev, (e) => {
        e.preventDefault();
        drop.classList.remove("drag");
      })
    );
    drop.addEventListener("drop", (e) => {
      if (e.dataTransfer.files.length) {
        $("#file").files = e.dataTransfer.files;
        $("#file").onchange();
      }
    });

    $("#go").onclick = upload;
    fillExpiry();

    fetch("/api/config")
      .then((r) => r.json())
      .then((c) => {
        cfg = c;
        $("#fhint").textContent = "Humans only · up to " + c.max_file_mb + " MB";
        $("#teaser").textContent = idr(c.price_idr) + " / " + c.days + " days";
        fillExpiry();
      })
      .catch(() => {});
  }

  init();
})();