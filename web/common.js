"use strict";

(function () {
  var NAV = [["/", "Upload"], ["/api-access", "API"], ["/stats", "Stats"], ["/docs", "Docs"]];

  var bar = document.getElementById("topbar");
  if (bar) {
    var links = NAV.map(function (n) {
      var cur = n[0] === location.pathname ? ' aria-current="page"' : "";
      return '<a href="' + n[0] + '"' + cur + ">" + n[1] + "</a>";
    }).join("");
    bar.innerHTML =
      '<a class="brand" href="/"><img src="/favicon.svg" width="30" height="30" alt=""><span>Clouder</span></a>' +
      '<nav class="nav">' + links + "</nav>";
  }

  var toastEl = document.createElement("div");
  toastEl.id = "toast";
  toastEl.setAttribute("role", "status");
  document.body.appendChild(toastEl);

  window.toast = function (msg) {
    toastEl.textContent = msg;
    toastEl.classList.add("show");
    clearTimeout(window.toast.timer);
    window.toast.timer = setTimeout(function () {
      toastEl.classList.remove("show");
    }, 2200);
  };

  function fallbackCopy(text) {
    var a = document.createElement("textarea");
    a.value = text;
    a.style.cssText = "position:fixed;opacity:0";
    document.body.appendChild(a);
    a.select();
    try {
      document.execCommand("copy");
      window.toast("Copied");
    } catch (e) {
      window.toast("Copy failed");
    }
    a.remove();
  }

  window.copyText = function (text) {
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(
        function () { window.toast("Copied"); },
        function () { fallbackCopy(text); }
      );
    } else {
      fallbackCopy(text);
    }
  };

  window.fmtSize = function (n) {
    if (n < 1024) return n + " B";
    var units = ["KB", "MB", "GB"];
    var i = -1;
    do {
      n /= 1024;
      i++;
    } while (n >= 1024 && i < 2);
    return n.toFixed(n < 10 ? 2 : 1) + " " + units[i];
  };

  document.addEventListener("click", function (e) {
    var b = e.target.closest("[data-copy]");
    if (b) window.copyText(b.getAttribute("data-copy"));
  });
})();