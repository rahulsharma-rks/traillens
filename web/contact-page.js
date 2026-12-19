/* Contact page: light checks before the browser submits the form to the site host.
   There is no fetch() here on purpose: a plain form POST needs no extra permissions. */
(function () {
  "use strict";
  var cfg = window.TRAILLENS_CONFIG || {};
  function $(id) { return document.getElementById(id); }
  var EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
  var SAFE_ACCOUNTS = { "111122223333": 1, "123456789012": 1, "000000000000": 1 };

  function looksSensitive(text) {
    var ids = text.match(/\b\d{12}\b/g) || [];
    if (ids.some(function (i) { return !SAFE_ACCOUNTS[i]; })) return true;
    var keys = text.match(/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g) || [];
    return keys.some(function (k) { return !/EXAMPLE$/.test(k); });
  }
  function say(text, kind) {
    var el = $("ct-msg"); el.textContent = text; el.className = kind === "error" ? "error" : "muted";
    el.setAttribute("role", kind === "error" ? "alert" : "status");
  }
  function problem() {
    var msg = $("ct-message").value.trim(), email = $("ct-email").value.trim();
    if (msg.length < 10) return "Write a few words about what you need (at least 10 characters).";
    if (email && !EMAIL_RE.test(email)) return "That email address does not look right. Leave it empty if you do not want a reply.";
    if (looksSensitive($("ct-message").value)) return "This looks like it may contain a real AWS account ID or access key. Remove it before sending.";
    return "";
  }
  $("ct-message").addEventListener("input", function () { $("ct-count").textContent = $("ct-message").value.length + " / 3000"; if ($("ct-msg").className === "error") say(problem(), problem() ? "error" : ""); });
  $("contactform").addEventListener("submit", function (e) {
    var p = problem();
    var rc = document.querySelector('[name="g-recaptcha-response"]');   // present once Google's widget has loaded
    if (!p && rc && !rc.value) p = "Please tick \u201cI\u2019m not a robot\u201d first.";
    if (p) { e.preventDefault(); say(p, "error"); if (!/robot/.test(p)) (/email/i.test(p) ? $("ct-email") : $("ct-message")).focus(); return; }
    $("ct-details").value = $("ct-tech").checked ? "TrailLens " + (cfg.version || "") + " | " + navigator.userAgent : "";
    $("ct-send").disabled = true; $("ct-send").textContent = "Sending...";
    say("", "");
  });
  if (!/^https?:$/.test(location.protocol)) { $("ct-offline").hidden = false; $("ct-send").disabled = true; }
  /* Coming back with the browser's Back button should not leave the button stuck. */
  window.addEventListener("pageshow", function () { $("ct-send").disabled = !/^https?:$/.test(location.protocol); $("ct-send").textContent = "Send message"; });
})();
