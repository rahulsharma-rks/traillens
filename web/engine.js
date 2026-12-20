/* TrailLens engine, JavaScript port of src/traillens (parser, normalize, rules, report).
 * Keep behaviour identical to the Python engine; tests/test_web_parity.py checks it.
 * Works in the browser (window.TrailLens) and in Node (module.exports). */
(function (root) {
  "use strict";

  var SEVERITIES = ["info", "low", "medium", "high", "critical"];
  var RANK = {}; SEVERITIES.forEach(function (s, i) { RANK[s] = i; });
  var RESOURCE_KEYS = ["groupId", "instanceId", "bucketName", "userName", "roleName", "groupName",
    "policyArn", "keyId", "trailName", "name", "snapshotId", "dBInstanceIdentifier",
    "detectorId", "configurationRecorderName", "functionName", "volumeId", "imageId"];

  function isObj(x) { return x !== null && typeof x === "object" && !Array.isArray(x); }

  /* ---------- parsing ---------- */
  function recordsFromText(text) {
    text = text.trim();
    if (!text) return [];
    var doc;
    try { doc = JSON.parse(text); }
    catch (e) {
      doc = [];
      text.split(/\r?\n/).forEach(function (line, i) {
        line = line.trim(); if (!line) return;
        try { doc.push(JSON.parse(line)); }
        catch (e2) { throw new Error("line " + (i + 1) + " is not valid JSON"); }
      });
    }
    if (isObj(doc)) {
      if (Array.isArray(doc.Records)) doc = doc.Records;
      else if ("eventName" in doc) doc = [doc];
      else throw new Error("JSON object has no 'Records' list; is this a CloudTrail export?");
    }
    if (!Array.isArray(doc)) throw new Error("expected a list of CloudTrail records");
    return doc.filter(function (r) { return isObj(r) && "eventName" in r; });
  }

  /* ---------- normalize ---------- */
  function actorOf(identity) {
    var t = identity.type || "Unknown";
    if (t === "Root") return ["root", t];
    if (t === "IAMUser") return [identity.userName || identity.arn || "unknown", t];
    if (t === "AssumedRole" || t === "FederatedUser") {
      var arn = identity.arn || "";
      var tail = arn.indexOf("assumed-role/") >= 0 ? arn.split("assumed-role/").pop() : arn;
      return [tail || identity.principalId || "unknown", t];
    }
    if (t === "AWSService") return [identity.invokedBy || "aws-service", t];
    return [identity.arn || identity.principalId || "unknown", t];
  }

  function resourceOf(req) {
    if (!isObj(req)) return "";
    for (var i = 0; i < RESOURCE_KEYS.length; i++) {
      var v = req[RESOURCE_KEYS[i]];
      if (typeof v === "string" && v) return v;
    }
    var items = isObj(req.instancesSet) && Array.isArray(req.instancesSet.items) ? req.instancesSet.items : [];
    var ids = items.map(function (i) { return isObj(i) ? i.instanceId : ""; }).filter(function (x) { return typeof x === "string" && x; });
    if (ids.length) return ids[0] + (ids.length > 1 ? " (+" + (ids.length - 1) + " more)" : "");
    return "";
  }

  function str(v) { return v === undefined || v === null || v === "" ? "" : String(v); }

  function normalize(rec) {
    var identity = isObj(rec.userIdentity) ? rec.userIdentity : {};
    var a = actorOf(identity);
    var req = rec.requestParameters;
    var err = rec.errorCode || "";
    if (err && rec.errorMessage) err = err + ": " + rec.errorMessage;
    return {
      id: str(rec.eventID), time: str(rec.eventTime), actor: String(a[0]), actor_type: a[1],
      action: str(rec.eventName), source: str(rec.eventSource), region: str(rec.awsRegion),
      source_ip: str(rec.sourceIPAddress), resource: resourceOf(req), error: String(err),
      read_only: !!rec.readOnly, request: isObj(req) ? req : {}, raw: rec, findings: []
    };
  }

  function topSeverity(ev) {
    if (!ev.findings.length) return "none";
    return ev.findings.reduce(function (m, f) { return RANK[f.severity] > RANK[m] ? f.severity : m; }, ev.findings[0].severity);
  }

  /* ---------- rules ---------- */
  function getValues(obj, path) {
    var current = [obj], segs = path.split(".");
    for (var s = 0; s < segs.length; s++) {
      var m = /^(.*)\[\*\]$/.exec(segs[s]);
      var name = m ? m[1] : segs[s], wild = !!m, next = [];
      for (var i = 0; i < current.length; i++) {
        var v = current[i];
        if (isObj(v) && Object.prototype.hasOwnProperty.call(v, name)) {
          var x = v[name];
          if (wild) { if (Array.isArray(x)) next = next.concat(x); }
          else next.push(x);
        }
      }
      current = next;
      if (!current.length) break;
    }
    return current;
  }

  function same(a, b) { return typeof a === typeof b && a === b; }

  function applyOp(op, value, target) {
    switch (op) {
      case "equals": return same(value, target);
      case "not_equals": return !same(value, target);
      case "in": return target.some(function (t) { return same(value, t); });
      case "contains":
        if (typeof value === "string") return value.indexOf(String(target)) >= 0;
        if (Array.isArray(value)) return value.indexOf(target) >= 0;
        return false;
      case "startswith": return typeof value === "string" && value.indexOf(String(target)) === 0;
      case "endswith": return typeof value === "string" && value.slice(-String(target).length) === String(target);
      case "regex": return typeof value === "string" && new RegExp(target).test(value);
    }
    return false;
  }

  function evalCondition(cond, rec) {
    if (cond.all) return cond.all.every(function (c) { return evalCondition(c, rec); });
    if (cond.any) return cond.any.some(function (c) { return evalCondition(c, rec); });
    if (cond.not) return !evalCondition(cond.not, rec);
    var values = getValues(rec, cond.path);
    if (cond.op === "exists") return values.length > 0;
    if (cond.op === "not_exists") return values.length === 0;
    return values.some(function (v) { return applyOp(cond.op, v, cond.value); });
  }

  function explain(text, ev) {
    return text.replace(/\{(actor|resource|source_ip|action|region)\}/g, function (_, k) {
      return k === "resource" ? (ev.resource || "(unspecified)") : ev[k];
    });
  }

  function match(rule, ev) {
    if (rule.events && rule.events.length && rule.events.indexOf(ev.action) < 0) return null;
    if (rule.source && ev.source !== rule.source) return null;
    if (ev.error && !rule.include_failed) return null;
    if (rule.when && !evalCondition(rule.when, ev.raw)) return null;
    return { rule_id: rule.id, name: rule.name, severity: rule.severity, explanation: explain(rule.description, ev) };
  }

  function analyze(records, rules, disabled) {
    var off = disabled || {};
    var active = rules.filter(function (r) { return !off[r.id]; });
    var events = records.map(function (rec) {
      var ev = normalize(rec);
      active.forEach(function (r) { var f = match(r, ev); if (f) ev.findings.push(f); });
      ev.findings.sort(function (a, b) { return (RANK[b.severity] - RANK[a.severity]) || (a.rule_id < b.rule_id ? -1 : a.rule_id > b.rule_id ? 1 : 0); });
      return ev;
    });
    events.sort(function (a, b) {
      return a.time < b.time ? -1 : a.time > b.time ? 1 : a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
    });
    return events;
  }

  /* ---------- reports ---------- */
  function select(events, riskyOnly, minSev) {
    var floor = RANK[minSev || "info"];
    return events.filter(function (e) {
      if (riskyOnly && !e.findings.length) return false;
      if (floor > 0 && (!e.findings.length || RANK[topSeverity(e)] < floor)) return false;
      return true;
    });
  }
  function summary(events) {
    var c = {};
    events.forEach(function (e) { if (e.findings.length) { var s = topSeverity(e); c[s] = (c[s] || 0) + 1; } });
    var parts = SEVERITIES.slice().reverse().filter(function (s) { return c[s]; }).map(function (s) { return c[s] + " " + s; });
    return parts.length ? parts.join(", ") : "none";
  }
  function md(t) {
    return String(t).replace(/[\r\n]+/g, " ").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/\|/g, "\\|").replace(/`/g, "'");
  }
  function esc(t) {
    return String(t).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#x27;");
  }
  function riskySorted(shown) {
    return shown.filter(function (e) { return e.findings.length; }).sort(function (a, b) {
      return (RANK[topSeverity(b)] - RANK[topSeverity(a)]) || (a.time < b.time ? -1 : a.time > b.time ? 1 : 0);
    });
  }

  function toMarkdown(events, riskyOnly, minSev) {
    var shown = select(events, riskyOnly, minSev), risky = riskySorted(shown);
    var L = ["# TrailLens report", ""];
    if (events.length) L.push("Period: " + events[0].time + " to " + events[events.length - 1].time + "  ");
    L.push("Events analyzed: " + events.length + "  ");
    L.push("Flagged: " + events.filter(function (e) { return e.findings.length; }).length + " (" + summary(events) + ")", "", "## Flagged events", "");
    if (!risky.length) L.push("No risky events found with the current rules.");
    risky.forEach(function (e) {
      L.push("### [" + topSeverity(e).toUpperCase() + "] " + md(e.action) + ": " + md(e.time), "");
      L.push("- Who: " + md(e.actor) + " (" + md(e.actor_type) + ") from " + md(e.source_ip));
      L.push("- What: " + md(e.action) + " on " + md(e.resource || "(unspecified)") + " in " + md(e.region));
      e.findings.forEach(function (f) { L.push("- Rule " + md(f.rule_id) + " (" + f.severity + "): " + md(f.name) + ". " + md(f.explanation)); });
      L.push("");
    });
    if (!riskyOnly) {
      L.push("## Full timeline", "", "| Time | Actor | Action | Resource | Risk |", "|---|---|---|---|---|");
      shown.forEach(function (e) { L.push("| " + md(e.time) + " | " + md(e.actor) + " | " + md(e.action) + " | " + md(e.resource) + " | " + topSeverity(e) + " |"); });
      L.push("");
    }
    L.push("_Generated by TrailLens. Review flagged events before acting; rules are heuristics._");
    return L.join("\n") + "\n";
  }

  var CSS = "body{font:15px/1.5 system-ui,sans-serif;max-width:1000px;margin:2rem auto;padding:0 1rem;color:#1a1a1a}" +
    "table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccc;padding:.35rem .5rem;text-align:left;font-size:13px;vertical-align:top}" +
    "th{background:#f3f3f3}.badge{display:inline-block;padding:0 .4rem;border-radius:3px;border:1px solid #333;font-weight:600;font-size:12px}" +
    ".critical{background:#5b0000;color:#fff}.high{background:#c0392b;color:#fff}.medium{background:#f5c26b}.low{background:#dfe8f1}.none{color:#666;border-color:#bbb}" +
    ".card{border:1px solid #ccc;border-left:6px solid #333;padding:.5rem .8rem;margin:.6rem 0}";

  function toHtml(events, riskyOnly, minSev) {
    var shown = select(events, riskyOnly, minSev), risky = riskySorted(shown);
    var o = ['<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>TrailLens report</title>',
      '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">',
      "<style>" + CSS + "</style></head><body><h1>TrailLens report</h1>",
      "<p>Events analyzed: " + events.length + ". Flagged: " + events.filter(function (e) { return e.findings.length; }).length + " (" + esc(summary(events)) + ").</p>",
      "<h2>Flagged events</h2>"];
    if (!risky.length) o.push("<p>No risky events found with the current rules.</p>");
    risky.forEach(function (e) {
      var s = topSeverity(e);
      o.push('<div class="card"><span class="badge ' + s + '">' + s.toUpperCase() + "</span> <strong>" + esc(e.action) + "</strong> &middot; " + esc(e.time) +
        "<br>Who: " + esc(e.actor) + " (" + esc(e.actor_type) + ") from " + esc(e.source_ip) +
        "<br>On: " + esc(e.resource || "(unspecified)") + " in " + esc(e.region) + "<ul>");
      e.findings.forEach(function (f) { o.push("<li><strong>" + esc(f.rule_id) + "</strong> (" + esc(f.severity) + "): " + esc(f.name) + ". " + esc(f.explanation) + "</li>"); });
      o.push("</ul></div>");
    });
    if (!riskyOnly) {
      o.push("<h2>Full timeline</h2><table><tr><th>Time</th><th>Actor</th><th>Action</th><th>Resource</th><th>Risk</th></tr>");
      shown.forEach(function (e) {
        var s = topSeverity(e);
        o.push("<tr><td>" + esc(e.time) + "</td><td>" + esc(e.actor) + "</td><td>" + esc(e.action) + "</td><td>" + esc(e.resource) +
          '</td><td><span class="badge ' + s + '">' + s + "</span></td></tr>");
      });
      o.push("</table>");
    }
    o.push("<p><em>Generated by TrailLens. Rules are heuristics; review before acting.</em></p></body></html>");
    return o.join("\n");
  }

  /* ---------- rule validation + YAML export (mirrors rules.py) ---------- */
  var OPERATORS = ["equals", "not_equals", "in", "contains", "startswith", "endswith", "regex", "exists", "not_exists"];
  function has(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }

  function checkCondition(c, errs) {
    if (!isObj(c)) { errs.push("condition must be a mapping"); return; }
    var keys = Object.keys(c);
    if (has(c, "all") || has(c, "any")) {
      var key = has(c, "all") ? "all" : "any";
      if (keys.length !== 1 || !Array.isArray(c[key]) || !c[key].length) { errs.push("'" + key + "' must be a non-empty list"); return; }
      c[key].forEach(function (x) { checkCondition(x, errs); });
    } else if (has(c, "not")) {
      if (keys.length !== 1) { errs.push("'not' cannot be mixed with other keys"); return; }
      checkCondition(c.not, errs);
    } else {
      if (!has(c, "path") || !has(c, "op")) { errs.push("a condition needs 'path' and 'op' (or all/any/not)"); return; }
      if (OPERATORS.indexOf(c.op) < 0) { errs.push("unknown operator '" + c.op + "'"); return; }
      if (c.op !== "exists" && c.op !== "not_exists" && !has(c, "value")) { errs.push("operator '" + c.op + "' needs a 'value'"); return; }
      if (c.op === "in" && !Array.isArray(c.value)) { errs.push("operator 'in' needs a list value"); return; }
      if (c.op === "regex") { try { new RegExp(c.value); } catch (e) { errs.push("bad regex (" + e.message + ")"); } }
    }
  }

  /* Returns a list of problems; empty means the rule is valid. */
  function validateRule(d) {
    var errs = [];
    if (!isObj(d)) return ["rule must be a mapping"];
    ["id", "name", "severity", "description"].forEach(function (k) { if (!d[k]) errs.push("missing '" + k + "'"); });
    if (d.severity && SEVERITIES.indexOf(d.severity) < 0) errs.push("severity must be one of " + SEVERITIES.join(", "));
    var events = d.events || [];
    if (typeof events === "string") events = [events];
    if (!events.length && !d.when) errs.push("a rule needs 'events' or 'when' (otherwise it matches everything)");
    if (d.when) checkCondition(d.when, errs);
    return errs;
  }

  function q(s) { return JSON.stringify(s); }
  function condLines(c) {
    if (c.all || c.any) {
      var key = c.all ? "all" : "any", out = [key + ":"];
      c[key].forEach(function (ch) {
        var ls = condLines(ch);
        out.push("  - " + ls[0]);
        ls.slice(1).forEach(function (l) { out.push("    " + l); });
      });
      return out;
    }
    if (c.not) return ["not:"].concat(condLines(c.not).map(function (l) { return "  " + l; }));
    var lines = ["path: " + q(c.path), "op: " + c.op];
    if (c.op !== "exists" && c.op !== "not_exists") lines.push("value: " + JSON.stringify(c.value));
    return lines;
  }

  /* YAML is a superset of JSON, so quoted JSON scalars are valid YAML scalars. */
  function ruleToYaml(r) {
    var L = ["id: " + q(r.id), "name: " + q(r.name), "severity: " + r.severity, "description: " + q(r.description)];
    if (r.events && r.events.length) L.push("events: " + JSON.stringify(r.events));
    if (r.source) L.push("source: " + q(r.source));
    if (r.include_failed) L.push("include_failed: true");
    if (r.tags && r.tags.length) L.push("tags: " + JSON.stringify(r.tags));
    if (r.when) { L.push("when:"); condLines(r.when).forEach(function (l) { L.push("  " + l); }); }
    return L.join("\n") + "\n";
  }

  /* Fill in defaults so every rule has the same shape (used for YAML files and the rule form). */
  function normalizeRule(d) {
    var ev = d.events || [];
    if (typeof ev === "string") ev = [ev];
    return {
      id: String(d.id), name: String(d.name), severity: d.severity, description: String(d.description).trim(),
      events: ev.map(String), source: d.source || null, when: d.when || null,
      include_failed: !!d.include_failed, tags: (d.tags || []).map(String)
    };
  }

  var api = {
    normalizeRule: normalizeRule, validateRule: validateRule, ruleToYaml: ruleToYaml, OPERATORS: OPERATORS, SEVERITIES: SEVERITIES, RANK: RANK, recordsFromText: recordsFromText, normalize: normalize, analyze: analyze,
    topSeverity: topSeverity, toMarkdown: toMarkdown, toHtml: toHtml, summary: summary, select: select
  };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.TrailLens = api;
})(typeof window !== "undefined" ? window : this);
