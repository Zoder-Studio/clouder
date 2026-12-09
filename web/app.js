"use strict";

// Empty string means the API is on the same origin as this page.
// Because this page runs on GitHub Pages, set it to your server URL, for example "https://clouder.example.com"
const API_BASE = "";

const $ = (sel) => document.querySelector(sel);
let mode = "text";

function toast(msg) {
  const t = $("#toast");
  t.textContent = msg;
  t.classList.add("show");
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => t.classList.remove("show"), 2200);
}

function fallbackCopy(text) {
  const a = document.createElement("textarea");
  a.value = text;
  a.style.cssText = "position:fixed;opacity:0";
  document.body.appendChild(a);
  a.select();
  try {
    document.execCommand("copy");
    toast("Copied");
  } catch (e) {
    toast("Copy failed");
  }
  a.remove();
}

function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(text).then(() => toast("Copied"), () => fallbackCopy(text));
  } else {
    fallbackCopy(text);
  }
}

function fmtSize(n) {
  if (n < 1024) return n + " B";
  const units = ["KB", "MB", "GB"];
  let i = -1;
  do {
    n /= 1024;
    i++;
  } while (n >= 1024 && i < 2);
  return n.toFixed(n < 10 ? 2 : 1) + " " + units[i];
}

function setMode(m) {
  mode = m;
  $("#pane-text").hidden = m !== "text";
  $("#pane-file").hidden = m !== "file";
  $("#tab-text").classList.toggle("on", m === "text");
  $("#tab-file").classList.toggle("on", m === "file");
}

function field(label, value) {
  const wrap = document.createElement("div");
  wrap.className = "field";

  const l = document.createElement("label");
  l.textContent = label;

  const row = document.createElement("div");
  row.className = "copy";

  const input = document.createElement("input");
  input.readOnly = true;
  input.value = value;
  input.onfocus = () => input.select();

  const btn = document.createElement("button");
  btn.type = "button";
  btn.textContent = "Copy";
  btn.onclick = () => copyText(value);

  row.append(input, btn);
  wrap.append(l, row);
  return wrap;
}

function showResult(j) {
  const r = $("#result");
  r.innerHTML = "";
  r.hidden = false;

  const h = document.createElement("h2");
  h.textContent = "Links ready";
  r.appendChild(h);

  r.appendChild(field("Human link (page, preview, download)", j.human));
  r.appendChild(field("AI link (plain text, token-saving)", j.ai));
  if (j.ai_with_pw) {
    r.appendChild(field("AI link with password included (anyone with it can read)", j.ai_with_pw));
  }

  const aiLink = j.ai_with_pw || j.ai;
  const q = j.ai_with_pw ? "&" : "?";
  r.appendChild(field(
    "Ready-to-paste instruction for an AI",
    "Read " + aiLink + " (plain text, token-optimized). Use " + q + "lines=A-B, " + q + "head=N, " + q + "tail=N or " + q + "grep=TEXT to read only what you need."
  ));
  r.appendChild(field("Delete token (shown only once)", j.delete_token));

  const actions = document.createElement("div");
  actions.className = "actions";

  const open = document.createElement("a");
  open.className = "btn";
  open.href = j.human;
  open.textContent = "Open page";

  const del = document.createElement("button");
  del.type = "button";
  del.textContent = "Delete now";
  del.onclick = () => deleteLink(j, r);

  actions.append(open, del);
  r.appendChild(actions);
  r.scrollIntoView({ behavior: "smooth" });
}

function deleteLink(j, panel) {
  const x = new XMLHttpRequest();
  x.open("DELETE", j.delete_url);
  x.setRequestHeader("X-Token", j.delete_token);
  x.onload = () => {
    if (x.status === 200) {
      panel.hidden = true;
      toast("Deleted");
    } else {
      toast("Delete failed");
    }
  };
  x.onerror = () => toast("Network error");
  x.send();
}

function upload() {
  const headers = { "X-Expiry": $("#expiry").value };

  const prompt = $("#prompt").value.trim();
  if (prompt) headers["X-Prompt"] = encodeURIComponent(prompt);

  const pw = $("#pw").value;
  if (pw) {
    if (pw.length < 4) return toast("Password must be at least 4 characters");
    headers["X-Password"] = encodeURIComponent(pw);
  }

  let body;
  if (mode === "text") {
    const t = $("#tbody").value;
    if (!t.trim()) return toast("Text is empty");
    headers["X-Kind"] = "text";
    headers["X-Name"] = encodeURIComponent($("#tname").value.trim() || "text.txt");
    body = new Blob([t], { type: "text/plain" });
  } else {
    const f = $("#file").files[0];
    if (!f) return toast("Choose a file first");
    headers["X-Kind"] = "file";
    headers["X-Name"] = encodeURIComponent(f.name);
    body = f;
  }

  const btn = $("#go");
  const bar = $("#bar");
  btn.disabled = true;
  bar.style.width = "0";

  const x = new XMLHttpRequest();
  x.open("POST", API_BASE + "/api/upload");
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
      toast("Links created");
    } else {
      bar.style.width = "0";
      toast((j && j.error) || "Error " + x.status);
    }
  };

  x.onerror = () => {
    btn.disabled = false;
    bar.style.width = "0";
    toast("Network error");
  };

  x.send(body);
}

function init() {
  $("#link-stats").href = API_BASE + "/stats";
  $("#link-docs").href = API_BASE + "/docs";

  $("#tab-text").onclick = () => setMode("text");
  $("#tab-file").onclick = () => setMode("file");

  $("#file").onchange = function () {
    const f = this.files[0];
    $("#fname").textContent = f ? f.name + " (" + fmtSize(f.size) + ")" : "Tap to choose a file";
  };

  const drop = $("#drop");
  drop.addEventListener("dragover", (e) => e.preventDefault());
  drop.addEventListener("drop", (e) => {
    e.preventDefault();
    if (e.dataTransfer.files.length) {
      $("#file").files = e.dataTransfer.files;
      $("#file").onchange();
    }
  });

  $("#go").onclick = upload;

  document.addEventListener("click", (e) => {
    const b = e.target.closest("[data-copy]");
    if (b) copyText(b.getAttribute("data-copy"));
  });
}

init();