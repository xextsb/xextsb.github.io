// Kex 14.05 — UI wrapper.
// Hooks window.plog (defined in exploit.js), streams every event into the
// output drawer, and updates the hero (status chip, stage label, percent).
//
// IDs owned here: hdr-st, hdr-st .label, stage, pct, bar, fill, log, togglog, b
// IDs owned by exploit.js:                                                msg, fill, b

(function() {
  // ----- DOM refs
  var stEl = document.getElementById("hdr-st");
  var stLabel = stEl && stEl.querySelector(".label");
  var stageEl = document.getElementById("stage");
  var pctEl = document.getElementById("pct");
  var barEl = document.getElementById("bar");
  var fillEl = document.getElementById("fill");
  var logEl = document.getElementById("log");
  var logBox = document.getElementById("logbox");
  var toggleEl = document.getElementById("togglog");
  var btn = document.getElementById("b");

  // ----- Log buffer + beacon
  var LOGMAX = 400;
  var lines = [];
  var sentDone = false;

  function addLine(text, forceCls) {
    lines.push(text);
    if (lines.length > LOGMAX) lines.shift();
    if (!logEl) return;
    var row = document.createElement("div");
    row.textContent = text;
    var cls = forceCls || classFor(text);
    if (cls) row.className = cls;
    logEl.appendChild(row);
    while (logEl.childNodes.length > LOGMAX) logEl.removeChild(logEl.firstChild);
    logEl.scrollTop = logEl.scrollHeight;
  }

  function classFor(text) {
    if (/FAIL|ERROR|THREW|MISMATCH|WRONG|MISSING|TIMEOUT|ABORT|NOMATCH|MISS\b|SKIP|NOWIN/i.test(text)) return "bad";
    if (/RETRY|WARN|NO WIN/i.test(text)) return "warn";
    if (/DONE|OK|PROVEN|READY|PASS|HIT|WIN|FOUND/i.test(text)) return "ok";
    return "";
  }

  function sendTail(reason) {
    try {
      var txt = "KEX14 " + reason + " attempt=" + (window.__kexAttempt || 1) + "\n" + lines.join("\n") + "\n";
      if (navigator.sendBeacon) navigator.sendBeacon("/result", txt);
    } catch (e) {}
  }

  // ----- Status chip
  function setSt(text, cls) {
    if (!stEl) return;
    if (stLabel) stLabel.textContent = text;
    else stEl.textContent = text;
    stEl.className = cls || "";
  }

  // ----- Stage classification (regex over the tag name)
  var STAGES = [{
      re: /^X1408S-(IFRAME|FONT|FACE2|S1|HIT|WARM|FREED|STR|ACC|VT|VTAB|SLOTS|CANDS|FOUND|BASE64)/,
      text: "stage 1 \u00b7 userland"
    },
    {
      re: /^X1408S-(VER|PRE|CF|PTR|JSCELL|JS)/,
      text: "stage 2 \u00b7 arbitrary R/W"
    },
    {
      re: /^X1408S-(PATCH1|API|TEST|GOLDFETCH)/,
      text: "stage 2 \u00b7 R/W primitive"
    },
    {
      re: /^X1408S-(DCE|START|WENTER|G-T0|WORKER|MC|SCAN|SCANSOCK|SCANP|SCAN4|RIG|R9|G5A|W1|W2|PSPAWN|PARKS|SETUP|PMISS|PWIRE|PINIT|PERS|SPRAY|SETRL|GETRL|HIMAP|PREFILL|CMD|SUB|MAP|PAYMAP|LOGSOCK|FIX|SHELL|QUERY|MCENUM|MCP)/,
      text: "stage 3 \u00b7 kernel"
    },
    {
      re: /^X1408S-(WIN|CHAIN|BUF|OFF)/,
      text: "stage 3 \u00b7 kernel R/W"
    },
    {
      re: /^X1408S-DONE/,
      text: "GoldHEN loaded"
    }
  ];

  function stageFromTag(tag) {
    for (var i = 0; i < STAGES.length; i++)
      if (STAGES[i].re.test(tag)) return STAGES[i].text;
    return null;
  }

  function setStage(text, cls) {
    if (!stageEl) return;
    stageEl.textContent = text;
    stageEl.className = cls || "";
  }

  // ----- Status + stage derived from each plog tag
  function statusFor(tag, detail) {
    if (tag === "X1408S-DONE") {
      setSt("DONE", "ok");
      setStage("GoldHEN loaded", "ok");
      if (barEl) barEl.className = "ok";
      if (fillEl) fillEl.style.width = "100%";
      if (pctEl) pctEl.textContent = "100%";
      addLine("KEX  GoldHEN launched", "ok");
      return;
    }
    if (tag === "X1408S-RETRY" || tag === "X1408S-NOWIN") {
      setSt("RETRY", "bad");
      setStage("retrying\u2026", "warn");
      if (barEl) barEl.className = "bad";
      return;
    }
    if (/ERR|FAIL|ABORT|MISS|NOMATCH|THREW|MISMATCH/i.test(tag)) {
      setSt("FAIL", "bad");
      setStage("failed \u00b7 " + tag.replace(/^X1408S-/, ""), "bad");
      if (barEl) barEl.className = "bad";
      return;
    }
    var stage = stageFromTag(tag);
    if (stage) {
      setSt("RUN", "run");
      setStage(stage);
    }
  }

  // ----- Hook plog
  var origPlog = window.plog;
  window.plog = function(tag, detail) {
    try {
      if (origPlog) origPlog(tag, detail);
    } catch (e) {}

    var t = String(tag || "");
    var d = (detail === undefined || detail === null || detail === "") ? "" : "  " + String(detail);
    addLine(t + d);

    // Read the current progress from the fill width that origPlog just set
    if (pctEl && fillEl && fillEl.style.width) {
      var p = parseInt(fillEl.style.width, 10);
      if (!isNaN(p)) pctEl.textContent = p + "%";
    }

    try {
      statusFor(t, detail);
    } catch (e) {}

    if (!sentDone && t === "X1408S-DONE") {
      sentDone = true;
      sendTail("DONE");
    }
    if (t === "X1408S-RETRY") sendTail("RETRY");
  };

  // ----- Boot
  try {
    window.__kexAttempt = (parseInt(sessionStorage.getItem("x1408s_try") || "0", 10) || 0) + 1;
  } catch (e) {
    window.__kexAttempt = 1;
  }

  var isPS4 = /PlayStation/.test(navigator.userAgent || "");

  setSt("READY", "");
  setStage("press ROOT to run");
  if (pctEl) pctEl.textContent = "0%";

  addLine("KEX  Kex 14.05 \u00b7 scamsploited \u00b7 BelgiumModz \u00b7 GoldHEN 2.4 b19.2", "dim");
  addLine("KEX  " + (isPS4 ? "PS4 browser" : (navigator.userAgent || "browser")) + "  \u00b7  attempt " + window.__kexAttempt, "dim");

  // ----- Interactions
  if (btn) {
    btn.addEventListener("click", function() {
      setSt("RUN", "run");
      setStage("starting\u2026");
      addLine("KEX  ROOT pressed  \u00b7  wait, do not close or reload", "warn");
    });
  }

  if (toggleEl && logBox) {
    toggleEl.addEventListener("click", function() {
      var expanded = toggleEl.getAttribute("aria-expanded") !== "false";
      var next = !expanded;
      toggleEl.setAttribute("aria-expanded", next ? "true" : "false");
      logBox.classList.toggle("collapsed", !next);
    });
  }

  window.addEventListener("error", function(e) {
    addLine("JS-ERR  " + (e && e.message ? e.message : "error"), "bad");
    sendTail("JS-ERR");
  });
  window.addEventListener("pagehide", function() {
    sendTail("PAGEHIDE");
  });
})();
