/* Secure DMS front-end. Progressive enhancement only: every page also works without this file.
   There are no inline scripts anywhere: the Content-Security-Policy allows this one file. */
(function () {
  "use strict";

  var doc = document;
  var SVG_NS = "http://www.w3.org/2000/svg";
  var reduceMotion = !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
  doc.documentElement.classList.add("js");

  function $(sel, ctx) { return (ctx || doc).querySelector(sel); }
  function $$(sel, ctx) { return Array.prototype.slice.call((ctx || doc).querySelectorAll(sel)); }
  function byId(id) { return id ? doc.getElementById(id) : null; }
  function iconEl(name) {
    var svg = doc.createElementNS(SVG_NS, "svg");
    svg.setAttribute("class", "icon"); svg.setAttribute("aria-hidden", "true"); svg.setAttribute("focusable", "false");
    var use = doc.createElementNS(SVG_NS, "use"); use.setAttribute("href", "#i-" + name); svg.appendChild(use);
    return svg;
  }
  function humanSize(n) {
    if (n < 1024) { return n + " B"; }
    var units = ["KB", "MB", "GB"], i = -1;
    do { n = n / 1024; i++; } while (n >= 1024 && i < units.length - 1);
    return n.toFixed(n < 10 ? 1 : 0) + " " + units[i];
  }
  function toHex(buffer) {
    return Array.prototype.map.call(new Uint8Array(buffer), function (b) { return ("0" + b.toString(16)).slice(-2); }).join("");
  }

  /* ---------- thin progress bar at the top of the page ---------- */
  var bar = $("#progress");
  function progressStart() { if (bar) { bar.classList.remove("active"); void bar.offsetWidth; bar.classList.add("active"); } }
  function progressStop() { if (bar) { bar.classList.remove("active"); } }

  /* ---------- toasts ---------- */
  var toasts = $("#toasts");
  function toast(message, kind, ms) {
    if (!toasts) { return; }
    var el = doc.createElement("div");
    el.className = "toast " + (kind || "info");
    el.appendChild(iconEl(kind === "error" ? "alert" : (kind === "ok" ? "check" : "info")));
    var text = doc.createElement("span"); text.textContent = message; el.appendChild(text);
    toasts.appendChild(el);
    setTimeout(function () { el.classList.add("out"); setTimeout(function () { if (el.parentNode) { el.parentNode.removeChild(el); } }, 300); }, ms || 3600);
  }

  /* ---------- full-screen "working" overlay (only appears if the action takes more than a moment) ---------- */
  var busy = $("#busy"), busyText = $("#busy-text"), busySub = $("#busy-sub"), busyTimer = null;
  function showBusy(text, sub) {
    if (!busy) { return; }
    busyText.textContent = text || "Working..."; busySub.textContent = sub || ""; busy.hidden = false;
  }
  function hideBusy() { clearTimeout(busyTimer); if (busy) { busy.hidden = true; } }

  /* ---------- nicer confirmation dialog (falls back to window.confirm) ---------- */
  var dlg = $("#confirm");
  function ask(opts, onOk) {
    if (!dlg || typeof dlg.showModal !== "function") { if (window.confirm(opts.text || "Are you sure?")) { onOk(); } return; }
    $("#confirm-title").textContent = opts.title || "Are you sure?";
    $("#confirm-text").textContent = opts.text || "";
    var ok = $("#confirm-ok");
    ok.textContent = opts.ok || "Continue";
    ok.className = "btn " + (opts.danger ? "danger-solid" : "primary");
    dlg.returnValue = "";
    dlg.addEventListener("close", function () { if (dlg.returnValue === "ok") { onOk(); } }, { once: true });
    dlg.showModal();
  }
  if (dlg) { dlg.addEventListener("click", function (e) { if (e.target === dlg) { dlg.close("cancel"); } }); }

  function startLoading(form) {
    progressStart();
    var text = form.getAttribute("data-busy");
    if (text) { busyTimer = setTimeout(function () { showBusy(text, form.getAttribute("data-busy-sub")); }, 180); }
    var buttons = $$('button[type="submit"], button:not([type])', form);
    buttons.forEach(function (b) { b.setAttribute("aria-busy", "true"); });
    setTimeout(function () { buttons.forEach(function (b) { b.disabled = true; }); }, 0);
  }

  doc.addEventListener("submit", function (event) {
    var form = event.target;
    if (!form || form.tagName !== "FORM" || (form.getAttribute("method") || "").toLowerCase() === "dialog") { return; }
    if (form.hasAttribute("data-confirm") && form.getAttribute("data-confirmed") !== "1") {
      event.preventDefault();
      var submitter = event.submitter;
      ask({ title: form.getAttribute("data-confirm-title"), text: form.getAttribute("data-confirm"),
            ok: form.getAttribute("data-confirm-ok"), danger: form.hasAttribute("data-danger") }, function () {
        form.setAttribute("data-confirmed", "1");
        if (form.requestSubmit) {
          try { form.requestSubmit(submitter || undefined); } catch (err) { form.requestSubmit(); }
        } else { form.submit(); }
      });
      return;
    }
    form.removeAttribute("data-confirmed");
    if (!event.defaultPrevented) { startLoading(form); }
  });

  doc.addEventListener("click", function (event) {
    var link = event.target.closest ? event.target.closest("a[href]") : null;
    if (!link) { return; }
    if (link.hasAttribute("data-requires-ack") && link.getAttribute("aria-disabled") === "true") {
      event.preventDefault(); toast("Tick the box first to confirm that you saved your key.", "error"); return;
    }
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) { return; }
    if (link.hasAttribute("download")) { return; }
    if (link.hasAttribute("data-download")) { toast("Preparing your file: it is decrypted and safety-checked first.", "info", 3200); return; }
    var target = link.getAttribute("target");
    var href = link.getAttribute("href");
    if ((target && target !== "_self") || !href || href.charAt(0) === "#" || /^(javascript|mailto|tel):/i.test(href)) { return; }
    if (link.origin && link.origin !== window.location.origin) { return; }
    progressStart();
  });

  window.addEventListener("pageshow", function () {
    hideBusy(); progressStop();
    $$('[aria-busy="true"]').forEach(function (b) { b.removeAttribute("aria-busy"); b.disabled = false; });
  });

  /* ---------- password fields: show/hide, strength hint, "do they match" ---------- */
  $$("[data-toggle-password]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var input = byId(btn.getAttribute("data-toggle-password"));
      if (!input) { return; }
      var show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.setAttribute("aria-label", show ? "Hide password" : "Show password");
      btn.setAttribute("title", show ? "Hide password" : "Show password");
      var use = $("use", btn); if (use) { use.setAttribute("href", show ? "#i-eye-off" : "#i-eye"); }
    });
  });

  function strength(pw) {
    if (!pw) { return { level: 0, text: "" }; }
    if (pw.length < 12) { return { level: 1, text: "Too short: " + (12 - pw.length) + " more character" + (12 - pw.length === 1 ? "" : "s") + " needed" }; }
    var score = 0;
    if (pw.length >= 16) { score++; }
    if (pw.length >= 22) { score++; }
    if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) { score++; }
    if (/\d/.test(pw)) { score++; }
    if (/[^A-Za-z0-9]/.test(pw)) { score++; }
    if (/(.)\1{3,}/.test(pw)) { score -= 2; }
    if (score <= 1) { return { level: 2, text: "Acceptable, but easy to guess. Try adding more words." }; }
    if (score <= 3) { return { level: 3, text: "Good" }; }
    return { level: 4, text: "Strong" };
  }
  $$("[data-meter]").forEach(function (input) {
    var meter = byId(input.getAttribute("data-meter")); if (!meter) { return; }
    var label = $(".meter-text", meter);
    input.addEventListener("input", function () {
      var s = strength(input.value);
      meter.setAttribute("data-level", String(s.level)); label.textContent = s.text;
    });
  });
  $$("[data-match]").forEach(function (input) {
    var other = byId(input.getAttribute("data-match")), note = byId(input.getAttribute("data-match-note"));
    if (!other || !note) { return; }
    function check() {
      if (!input.value) { note.textContent = ""; note.className = "hint match-note"; return; }
      var same = input.value === other.value;
      note.textContent = same ? "Passwords match." : "The passwords do not match yet.";
      note.className = "hint match-note " + (same ? "ok" : "bad");
    }
    input.addEventListener("input", check); other.addEventListener("input", check);
  });

  /* ---------- file picker: drag and drop, size check, SHA-256 computed in the browser ---------- */
  $$("[data-dropzone]").forEach(function (zone) {
    var input = $('input[type="file"]', zone); if (!input) { return; }
    var idle = $(".dz-idle", zone), chosen = $(".dz-chosen", zone), nameEl = $(".dz-name", zone), sizeEl = $(".dz-size", zone);
    var form = input.form, errorEl = form ? $("[data-dz-error]", form) : null, submit = form ? $('button[type="submit"]', form) : null;
    var maxBytes = parseInt(input.getAttribute("data-max-bytes") || "0", 10);
    var target = byId(input.getAttribute("data-hash-target")), note = byId(input.getAttribute("data-hash-label"));
    function setError(message) {
      if (errorEl) { errorEl.textContent = message || ""; errorEl.hidden = !message; }
      if (submit) { submit.disabled = !!message; }
    }
    function refresh() {
      var file = input.files && input.files[0];
      if (target) { target.value = ""; }
      if (note) { note.textContent = ""; note.hidden = true; }
      if (!file) { idle.hidden = false; chosen.hidden = true; zone.classList.remove("has-file"); setError(""); return; }
      idle.hidden = true; chosen.hidden = false; zone.classList.add("has-file");
      nameEl.textContent = file.name; sizeEl.textContent = humanSize(file.size);
      if (file.size === 0) { setError("This file is empty."); return; }
      if (maxBytes && file.size > maxBytes) { setError("This file is " + humanSize(file.size) + " but the limit is " + humanSize(maxBytes) + "."); return; }
      setError("");
      if (target && window.crypto && window.crypto.subtle && file.arrayBuffer) {
        file.arrayBuffer().then(function (buf) { return window.crypto.subtle.digest("SHA-256", buf); }).then(function (digest) {
          if (input.files[0] !== file) { return; }
          var hex = toHex(digest); target.value = hex;
          if (note) { note.textContent = "Fingerprint (SHA-256) computed in your browser; the server double-checks it: " + hex; note.hidden = false; }
        }).catch(function () { /* optional: the server still verifies and signs */ });
      }
    }
    input.addEventListener("change", refresh);
    ["dragenter", "dragover"].forEach(function (name) { zone.addEventListener(name, function (e) { e.preventDefault(); zone.classList.add("is-over"); }); });
    ["dragleave", "drop"].forEach(function (name) { zone.addEventListener(name, function (e) { e.preventDefault(); zone.classList.remove("is-over"); }); });
    zone.addEventListener("drop", function (e) {
      var files = e.dataTransfer && e.dataTransfer.files;
      if (files && files.length) { try { input.files = files; } catch (err) { return; } refresh(); }
    });
    refresh();
  });
  if ($("[data-dropzone]")) {  // a file dropped outside the box must not make the browser open it
    window.addEventListener("dragover", function (e) { e.preventDefault(); });
    window.addEventListener("drop", function (e) { e.preventDefault(); });
  }

  /* ---------- recovery key helpers ---------- */
  $$("[data-copy-target]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var el = byId(btn.getAttribute("data-copy-target")); if (!el) { return; }
      function done() { toast("Copied to your clipboard.", "ok"); }
      function fallback() {
        var range = doc.createRange(); range.selectNodeContents(el);
        var sel = window.getSelection(); sel.removeAllRanges(); sel.addRange(range);
        var copied = false; try { copied = doc.execCommand("copy"); } catch (err) { copied = false; }
        if (copied) { done(); } else { toast("The key is selected: press Ctrl+C (or Cmd+C) to copy it.", "info", 5000); }
      }
      if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard.writeText(el.textContent.trim()).then(done, fallback); } else { fallback(); }
    });
  });
  $$("[data-download-text]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var el = byId(btn.getAttribute("data-download-text")); if (!el) { return; }
      var user = btn.getAttribute("data-download-user");
      var body = "Secure DMS recovery key" + (user ? " for " + user : "") + "\r\n\r\n" + el.textContent.trim() + "\r\n\r\n" +
        "Keep this file offline. Anyone who has this key can reset your password and open your files.\r\n" +
        "It is the only way to recover your account if you forget your password.\r\n";
      var url = URL.createObjectURL(new Blob([body], { type: "text/plain" }));
      var a = doc.createElement("a"); a.href = url; a.download = btn.getAttribute("data-download-name") || "recovery-key.txt";
      doc.body.appendChild(a); a.click(); doc.body.removeChild(a);
      setTimeout(function () { URL.revokeObjectURL(url); }, 1500);
      toast("Saved to your downloads folder.", "ok");
    });
  });
  $$("[data-print]").forEach(function (btn) { btn.addEventListener("click", function () { window.print(); }); });
  $$("[data-requires-ack]").forEach(function (link) {
    var box = byId(link.getAttribute("data-requires-ack")); if (!box) { return; }
    function sync() { link.setAttribute("aria-disabled", box.checked ? "false" : "true"); }
    box.addEventListener("change", sync); sync();
  });

  /* ---------- file list search ---------- */
  $$("[data-filter]").forEach(function (input) {
    var scope = $(input.getAttribute("data-filter")), empty = $(".no-results");
    if (!scope) { return; }
    input.addEventListener("input", function () {
      var q = input.value.trim().toLowerCase(), shown = 0;
      $$(".file-item", scope).forEach(function (li) {
        var match = !q || (li.getAttribute("data-search") || "").indexOf(q) !== -1;
        li.hidden = !match; if (match) { shown++; }
      });
      if (empty) { empty.hidden = !q || shown !== 0; }
    });
  });

  /* ---------- messages: dismissible, success messages fade out by themselves ---------- */
  $$("[data-flash]").forEach(function (el) {
    var btn = doc.createElement("button");
    btn.type = "button"; btn.className = "flash-close"; btn.setAttribute("aria-label", "Dismiss message"); btn.appendChild(iconEl("x"));
    el.appendChild(btn);
    function close() { el.classList.add("leaving"); setTimeout(function () { if (el.parentNode) { el.parentNode.removeChild(el); } }, 320); }
    btn.addEventListener("click", close);
    if (!el.classList.contains("error")) { setTimeout(close, 8000); }
  });

  /* ---------- admin numbers count up ---------- */
  $$("[data-count]").forEach(function (el) {
    var end = parseInt(el.getAttribute("data-count"), 10);
    if (isNaN(end) || end === 0 || reduceMotion || !window.requestAnimationFrame) { return; }
    var start = null;
    el.textContent = "0";
    function step(ts) {
      if (start === null) { start = ts; }
      var p = Math.min(1, (ts - start) / 800);
      el.textContent = String(Math.round(end * (1 - Math.pow(1 - p, 3))));
      if (p < 1) { window.requestAnimationFrame(step); } else { el.textContent = String(end); }
    }
    window.requestAnimationFrame(step);
  });
})();
