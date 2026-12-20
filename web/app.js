/* TrailLens web UI. Everything is rendered with textContent / createElement,
 * so log content is only ever displayed as text, never parsed as HTML. */
(function () {
  "use strict";
  var TL = window.TrailLens;
  var RULES = window.TRAILLENS_RULES;
  var PAGE = 500;
  var SEV_ORDER = ["critical", "high", "medium", "low", "info", "none"];
  var PIVOT_LABEL = { actor: "Actor", source_ip: "IP", resource: "Resource", rule: "Rule" };

  var state = {
    records: [], seen: {}, files: [], events: [], rows: [], disabled: {},
    sortKey: "time", sortDir: 1, shown: PAGE, sevSel: {}, pivots: {},
    local: false, expanded: {}, drawerIdx: -1, lastFocus: null,
    custom: [], rulePage: 0, rulePageSize: 5
  };
  function allRules() { return RULES.concat(state.custom); }

  function $(id) { return document.getElementById(id); }
  function h(tag, attrs, kids) {
    var el = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      if (k === "text") el.textContent = attrs[k]; else el.setAttribute(k, attrs[k]);
    });
    (kids || []).forEach(function (c) { el.appendChild(typeof c === "string" ? document.createTextNode(c) : c); });
    return el;
  }
  function lsGet(k) { try { return localStorage.getItem(k); } catch (e) { return null; } }
  function lsSet(k, v) { try { if (v === null) localStorage.removeItem(k); else localStorage.setItem(k, v); } catch (e) { /* blocked */ } }
  function badge(sev) { return h("span", { "class": "badge " + sev, text: sev }); }
  function topOf(ev) { return TL.topSeverity(ev); }

  /* ----- theme ----- */
  var themeBtns = Array.prototype.slice.call(document.querySelectorAll("[data-theme-set]"));
  function markTheme(v) { themeBtns.forEach(function (b) { b.setAttribute("aria-pressed", String(b.dataset.themeSet === v)); }); }
  var savedTheme = lsGet("traillens.theme");
  markTheme(savedTheme === "light" || savedTheme === "dark" ? savedTheme : "system");
  themeBtns.forEach(function (b) {
    b.addEventListener("click", function () {
      var v = b.dataset.themeSet;
      if (v === "system") { document.documentElement.removeAttribute("data-theme"); lsSet("traillens.theme", null); }
      else { document.documentElement.setAttribute("data-theme", v); lsSet("traillens.theme", v); }
      markTheme(v);
    });
  });

  /* ----- persisted custom rules and toggles ----- */
  try {
    (JSON.parse(lsGet("traillens.custom") || "[]") || []).forEach(function (r) {
      if (TL.validateRule(r).length === 0 && !RULES.some(function (b) { return b.id === r.id; })) state.custom.push(r);
    });
  } catch (e) { state.custom = []; }
  function saveCustom() { lsSet("traillens.custom", JSON.stringify(state.custom)); }
  try {
    (JSON.parse(lsGet("traillens.disabled") || "[]") || []).forEach(function (id) {
      if (allRules().some(function (r) { return r.id === id; })) state.disabled[id] = true;
    });
  } catch (e) { state.disabled = {}; }
  var ps = Number(lsGet("traillens.rulePageSize")); if (ps === 5 || ps === 10) state.rulePageSize = ps;
  function saveDisabled() { lsSet("traillens.disabled", JSON.stringify(Object.keys(state.disabled))); }

  /* ----- tabs (WAI-ARIA tabs pattern) ----- */
  var tabBtns = Array.prototype.slice.call(document.querySelectorAll("#tabs [role=tab]"));
  function showTab(name, focus) {
    tabBtns.forEach(function (b) {
      var on = b.dataset.tab === name;
      b.setAttribute("aria-selected", String(on));
      b.tabIndex = on ? 0 : -1;
      if (on && focus) b.focus();
    });
    document.querySelectorAll("main > section").forEach(function (s) { s.hidden = s.id !== "tab-" + name; });
    if (name === "timeline") renderTimeline();
    if (name === "rules") renderRules();
    if (name === "export") renderPreview();
  }
  $("tabs").addEventListener("click", function (e) {
    var b = e.target.closest("[role=tab]"); if (b) showTab(b.dataset.tab);
  });
  $("tabs").addEventListener("keydown", function (e) {
    var i = tabBtns.indexOf(document.activeElement); if (i < 0) return;
    var n = null;
    if (e.key === "ArrowRight") n = (i + 1) % tabBtns.length;
    else if (e.key === "ArrowLeft") n = (i + tabBtns.length - 1) % tabBtns.length;
    else if (e.key === "Home") n = 0; else if (e.key === "End") n = tabBtns.length - 1;
    if (n !== null) { e.preventDefault(); showTab(tabBtns[n].dataset.tab, true); }
  });

  /* ----- import ----- */
  function setStatus(msg, kind) {
    var el = $("import-status");
    el.textContent = msg; el.className = kind || "";
    el.setAttribute("role", kind === "error" ? "alert" : "status");
  }

  function readFile(file) {
    if (/\.gz$/i.test(file.name)) {
      if (typeof DecompressionStream !== "function") return Promise.reject(new Error("this browser cannot open .gz files; unzip first"));
      return new Response(file.stream().pipeThrough(new DecompressionStream("gzip"))).text();
    }
    return file.text();
  }

  function addRecords(recs) {
    var added = 0, dup = 0;
    recs.forEach(function (r) {
      var id = r.eventID;
      if (id) { if (state.seen[id]) { dup++; return; } state.seen[id] = 1; }
      state.records.push(r); added++;
    });
    return { added: added, dup: dup };
  }

  function loadFiles(files) {
    var list = Array.prototype.slice.call(files);
    if (!list.length) return;
    setStatus("Reading " + list.length + " file(s)...");
    var wasEmpty = state.records.length === 0, problems = [], added = 0, dup = 0;
    list.reduce(function (p, f) {
      return p.then(function () {
        return readFile(f).then(function (text) {
          var recs = TL.recordsFromText(text);
          if (!recs.length) throw new Error("no CloudTrail events in this file");
          var r = addRecords(recs); added += r.added; dup += r.dup;
          state.files.push({ name: f.name, count: recs.length, dup: r.dup });
        }).catch(function (err) {
          problems.push(f.name + ": " + err.message);
          state.files.push({ name: f.name, error: err.message });
        });
      });
    }, Promise.resolve()).then(function () { afterLoad(wasEmpty, added, dup, problems); });
  }

  function afterLoad(wasEmpty, added, dup, problems) {
    reanalyze(); renderFiles();
    var flagged = state.events.filter(function (e) { return e.findings.length; }).length;
    var msg = "Added " + added + " new event(s)" + (dup ? ", skipped " + dup + " duplicate(s)" : "") + ". Total loaded: " + state.records.length + ", " + flagged + " flagged.";
    if (problems.length) {
      setStatus("Some files could not be read. " + problems.join(" | ") + " " + msg, "error");
      return;
    }
    setStatus(msg, "ok");
    if (added > 0) {
      if (wasEmpty) $("risky").checked = flagged > 0;
      showTab("timeline");
    }
  }

  function reanalyze() { state.events = TL.analyze(state.records, allRules(), state.disabled); state.shown = PAGE; }

  function renderFiles() {
    var ul = $("files"); ul.textContent = "";
    state.files.forEach(function (f) {
      ul.appendChild(h("li", { text: f.error ? f.name + ": failed (" + f.error + ")" : f.name + ": " + f.count + " events" + (f.dup ? ", " + f.dup + " already loaded" : "") }));
    });
    $("files-wrap").hidden = !state.files.length;
    $("clear").hidden = !state.files.length;
  }

  function clearAll() {
    state.records = []; state.seen = {}; state.files = []; state.events = []; state.rows = [];
    state.sevSel = {}; state.pivots = {}; state.expanded = {}; $("q").value = ""; $("risky").checked = false; state.shown = PAGE;
    renderFiles();
  }

  var drop = $("drop"), fileInput = $("file");
  drop.addEventListener("click", function () { fileInput.click(); });
  drop.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fileInput.click(); } });
  fileInput.addEventListener("change", function () { loadFiles(fileInput.files); fileInput.value = ""; });
  // Window-level guards: a file dropped anywhere is loaded; it never navigates the tab away.
  window.addEventListener("dragenter", function (e) {
    if (e.dataTransfer && Array.prototype.indexOf.call(e.dataTransfer.types || [], "Files") >= 0) drop.classList.add("over");
  });
  window.addEventListener("dragover", function (e) { e.preventDefault(); });
  window.addEventListener("dragleave", function (e) { if (!e.relatedTarget) drop.classList.remove("over"); });
  window.addEventListener("drop", function (e) {
    e.preventDefault(); drop.classList.remove("over");
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) loadFiles(e.dataTransfer.files);
  });
  $("sample").addEventListener("click", function () {
    clearAll();
    try {
      var recs = TL.recordsFromText(window.TRAILLENS_SAMPLE), r = addRecords(recs);
      state.files.push({ name: "synthetic sample", count: recs.length, dup: 0 });
      afterLoad(true, r.added, r.dup, []);
    } catch (err) { setStatus(err.message, "error"); }
  });
  $("clear").addEventListener("click", function () { clearAll(); reanalyze(); setStatus("Cleared. Nothing is loaded.", "ok"); });

  /* ----- time ----- */
  function fmtTime(iso) {
    var d = Date.parse(iso);
    if (isNaN(d)) return iso || "(no time)";
    if (state.local) {
      return new Date(d).toLocaleString(undefined, { year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", timeZoneName: "short" });
    }
    return iso.replace("T", " ").replace("Z", "") + " UTC";
  }
  function fmtGap(ms) {
    var s = Math.round(ms / 1000);
    if (s < 60) return s + "s";
    var m = Math.floor(s / 60);
    if (m < 60) return m + "m " + (s % 60) + "s";
    var hr = Math.floor(m / 60);
    if (hr < 24) return hr + "h " + (m % 60) + "m";
    return Math.floor(hr / 24) + "d " + (hr % 24) + "h";
  }

  /* ----- timeline ----- */
  function sentence(ev) {
    if (ev.findings.length) return ev.findings[0].explanation;
    return ev.actor + " ran " + ev.action + (ev.resource ? " on " + ev.resource : "") + ".";
  }

  function visible() {
    var q = $("q").value.trim().toLowerCase(), riskyOnly = $("risky").checked;
    var anySev = Object.keys(state.sevSel).length > 0, p = state.pivots;
    var rows = state.events.filter(function (e) {
      var top = topOf(e);
      if (riskyOnly && !e.findings.length) return false;
      if (anySev && !state.sevSel[top]) return false;
      if (p.actor && e.actor !== p.actor) return false;
      if (p.source_ip && e.source_ip !== p.source_ip) return false;
      if (p.resource && e.resource !== p.resource) return false;
      if (p.rule && !e.findings.some(function (f) { return f.rule_id === p.rule; })) return false;
      if (q && (e.actor + " " + e.action + " " + e.resource + " " + e.source_ip + " " + e.region).toLowerCase().indexOf(q) < 0) return false;
      return true;
    });
    var k = state.sortKey, d = state.sortDir;
    return rows.slice().sort(function (a, b) {
      var av, bv;
      if (k === "risk") { av = a.findings.length ? TL.RANK[topOf(a)] : -1; bv = b.findings.length ? TL.RANK[topOf(b)] : -1; }
      else { av = a[k]; bv = b[k]; }
      return (av < bv ? -1 : av > bv ? 1 : 0) * d || (a.time < b.time ? -1 : 1);
    });
  }

  function pivotBtn(key, value, text) {
    var b = h("button", { type: "button", "class": "pivot bare", text: text || value });
    b.dataset.pk = key; b.dataset.pv = value;
    b.setAttribute("aria-label", "Show only " + PIVOT_LABEL[key] + " " + value);
    return b;
  }

  function renderChips() {
    var counts = {};
    state.events.forEach(function (e) { var t = topOf(e); counts[t] = (counts[t] || 0) + 1; });
    var box = $("chips"); box.textContent = "";
    SEV_ORDER.forEach(function (s) {
      if (!counts[s] && !state.sevSel[s]) return;
      var b = h("button", { type: "button", "class": "sevcard bare", "aria-pressed": String(!!state.sevSel[s]) },
        [h("span", { "class": "n", text: String(counts[s] || 0) }), h("span", { "class": "l", text: s === "none" ? "Not flagged" : s[0].toUpperCase() + s.slice(1) })]);
      b.dataset.sev = s;
      box.appendChild(b);
    });
  }

  function spanText(ms) { return ms > 0 ? fmtGap(ms) : "-"; }
  function renderStats() {
    var evs = state.events, box = $("stats"); box.textContent = "";
    var flagged = evs.filter(function (e) { return e.findings.length; }).length;
    var actors = {}; evs.forEach(function (e) { actors[e.actor] = 1; });
    var t0 = evs.length ? Date.parse(evs[0].time) : NaN, t1 = evs.length ? Date.parse(evs[evs.length - 1].time) : NaN;
    [[String(evs.length), "Events analysed"], [flagged + (evs.length ? " (" + Math.round(flagged * 100 / evs.length) + "%)" : ""), "Flagged as risky"],
    [String(Object.keys(actors).length), "Distinct actors"], [isNaN(t1 - t0) ? "-" : spanText(t1 - t0), "Time covered"]].forEach(function (p) {
      box.appendChild(h("div", { "class": "stat" }, [h("span", { "class": "n", text: p[0] }), h("span", { "class": "l", text: p[1] })]));
    });
  }

  var SVGNS = "http://www.w3.org/2000/svg";
  function renderActivity() {
    var evs = state.events, card = $("activity-card"), svg = $("activity");
    svg.textContent = "";
    var times = evs.map(function (e) { return Date.parse(e.time); }).filter(function (t) { return !isNaN(t); });
    card.hidden = times.length < 2;
    if (card.hidden) return;
    var t0 = Math.min.apply(null, times), t1 = Math.max.apply(null, times), N = 60, span = Math.max(1, t1 - t0);
    var bins = []; for (var i = 0; i < N; i++) bins.push({ n: 0, sev: -1 });
    evs.forEach(function (e) {
      var t = Date.parse(e.time); if (isNaN(t)) return;
      var b = bins[Math.min(N - 1, Math.floor((t - t0) / span * N))];
      b.n++; if (e.findings.length) b.sev = Math.max(b.sev, TL.RANK[topOf(e)]);
    });
    var max = Math.max.apply(null, bins.map(function (b) { return b.n; })), w = 600 / N, busiest = 0;
    bins.forEach(function (b, i) {
      if (b.n > bins[busiest].n) busiest = i;
      if (!b.n) return;
      var hgt = Math.max(4, Math.sqrt(b.n / max) * 60), r = document.createElementNS(SVGNS, "rect");
      r.setAttribute("x", String(i * w + 1)); r.setAttribute("y", String(64 - hgt)); r.setAttribute("width", String(w - 2)); r.setAttribute("height", String(hgt)); r.setAttribute("rx", "1.5");
      r.setAttribute("class", "bar-rect" + (b.sev >= 0 ? " sev-" + TL.SEVERITIES[b.sev] : ""));
      var tt = document.createElementNS(SVGNS, "title");
      tt.textContent = b.n + " event" + (b.n > 1 ? "s" : "") + (b.sev >= 0 ? ", highest risk " + TL.SEVERITIES[b.sev] : "") + ", around " + new Date(t0 + span * (i + .5) / N).toISOString().replace("T", " ").slice(0, 16) + " UTC";
      r.appendChild(tt); svg.appendChild(r);
    });
    var peak = new Date(t0 + span * (busiest + .5) / N).toISOString().replace("T", " ").slice(0, 16) + " UTC";
    var ties = bins.filter(function (b) { return b.n === bins[busiest].n; }).length > 1;
    $("activity-cap").textContent = (ties ? "Activity is spread evenly; first peak around " : "Busiest around ") + peak + ". Colour shows the highest risk in each slice.";
    svg.setAttribute("aria-label", "Activity over time, " + evs.length + " events. " + (ties ? "First peak" : "Busiest") + " around " + peak + ".");
  }

  function renderActiveFilters() {
    var box = $("active-filters"); box.textContent = "";
    Object.keys(state.pivots).forEach(function (k) {
      var v = state.pivots[k], label = v;
      if (k === "rule") { var r = allRules().filter(function (x) { return x.id === v; })[0]; if (r) label = v + " " + r.name; }
      var x = h("button", { type: "button", "class": "x bare", text: "\u00d7" });
      x.setAttribute("aria-label", "Remove filter " + PIVOT_LABEL[k] + " " + label); x.dataset.rm = k;
      box.appendChild(h("span", { "class": "afilter" }, [PIVOT_LABEL[k] + ": " + label, x]));
    });
  }

  function renderTimeline() {
    var rows = state.rows = visible(), body = document.querySelector("#tl tbody");
    body.textContent = "";
    var frag = document.createDocumentFragment(), prev = null;
    rows.slice(0, state.shown).forEach(function (e, i) {
      var top = topOf(e), tr = h("tr");
      if (e.findings.length) tr.dataset.sev = top;
      tr.dataset.i = String(i);
      var tcell = h("td", { "class": "time", text: fmtTime(e.time) });
      if (state.sortKey === "time" && prev !== null) {
        var diff = Math.abs(Date.parse(e.time) - Date.parse(prev));
        if (!isNaN(diff)) tcell.appendChild(h("span", { "class": "gap", title: "Time since the previous row", text: (state.sortDir > 0 ? "+" : "\u2212") + fmtGap(diff) }));
      }
      prev = e.time;
      tr.appendChild(tcell);
      tr.appendChild(h("td", { "class": "risk" }, [badge(top)]));

      var open = h("button", { type: "button", "class": "open bare", text: sentence(e) });
      open.setAttribute("aria-label", "Open details: " + sentence(e));
      var what = h("td", { "class": "what" }, [open]);
      if (e.error) what.appendChild(h("span", { "class": "tag-failed", text: "failed" }));
      if (e.findings.length > 1) {
        var n = e.findings.length - 1, listId = "more-" + String(e.id).replace(/[^A-Za-z0-9_-]/g, "");
        var more = h("button", { type: "button", "class": "morebtn bare", text: "+" + n + " more rule" + (n > 1 ? "s" : "") });
        more.setAttribute("aria-expanded", String(!!state.expanded[e.id])); more.setAttribute("aria-controls", listId);
        var ul = h("ul", { "class": "more-rules", id: listId });
        ul.hidden = !state.expanded[e.id];
        e.findings.slice(1).forEach(function (f) {
          ul.appendChild(h("li", {}, [badge(f.severity), h("strong", { "class": "mr-id", text: f.rule_id }), h("span", { text: f.name + ". " + f.explanation })]));
        });
        more.addEventListener("click", function (ev) {
          ev.stopPropagation();
          var on = ul.hidden; ul.hidden = !on; state.expanded[e.id] = on; more.setAttribute("aria-expanded", String(on));
        });
        what.appendChild(more); what.appendChild(ul);
      }
      var sub = h("span", { "class": "sub" }, [e.action]);
      if (e.resource) { sub.appendChild(h("span", { "class": "sep", text: "\u00b7" })); sub.appendChild(pivotBtn("resource", e.resource)); }
      if (e.source_ip) { sub.appendChild(h("span", { "class": "sep", text: "\u00b7" })); sub.appendChild(pivotBtn("source_ip", e.source_ip)); }
      what.appendChild(sub);
      tr.appendChild(what);
      tr.appendChild(h("td", { "class": "actor" }, [pivotBtn("actor", e.actor)]));
      frag.appendChild(tr);
    });
    body.appendChild(frag);

    var flagged = state.events.filter(function (e) { return e.findings.length; }).length;
    $("summary").textContent = state.events.length
      ? "Showing " + Math.min(rows.length, state.shown) + " of " + rows.length + " matching events. " + state.events.length + " loaded, " + flagged + " flagged."
      : "No events loaded yet.";
    $("tznote").textContent = state.local ? "Times are shown in your local time zone (" + (Intl.DateTimeFormat().resolvedOptions().timeZone || "local") + "). AWS records UTC." : "Times are UTC, as AWS recorded them. Gaps show the time since the previous row.";
    $("more").hidden = rows.length <= state.shown;
    var empty = $("empty");
    empty.hidden = rows.length > 0;
    document.getElementById("tl").hidden = rows.length === 0;
    if (!rows.length) {
      $("empty-msg").textContent = state.events.length ? "No events match the current filters." : "No events loaded. Import a file on the Import tab.";
      $("clear-filters").hidden = !state.events.length;
    }
    document.querySelectorAll("#tl th").forEach(function (th) {
      if (th.dataset.sort === state.sortKey) th.setAttribute("aria-sort", state.sortDir > 0 ? "ascending" : "descending");
      else th.removeAttribute("aria-sort");
    });
    var sv = state.sortKey + ":" + state.sortDir;
    if ($("sortsel").querySelector('option[value="' + sv + '"]')) $("sortsel").value = sv;
    renderStats(); renderChips(); renderActivity(); renderActiveFilters();
  }

  function resetFilters() { state.sevSel = {}; state.pivots = {}; $("q").value = ""; $("risky").checked = false; state.shown = PAGE; renderTimeline(); }
  function setPivot(k, v) { state.pivots[k] = v; state.shown = PAGE; showTab("timeline"); }

  ["q", "risky"].forEach(function (id) { $(id).addEventListener("input", function () { state.shown = PAGE; renderTimeline(); }); });
  $("local").addEventListener("change", function () { state.local = $("local").checked; renderTimeline(); });
  $("more").addEventListener("click", function () { state.shown += PAGE; renderTimeline(); });
  $("clear-filters").addEventListener("click", resetFilters);
  $("chips").addEventListener("click", function (e) {
    var b = e.target.closest("button[data-sev]"); if (!b) return;
    if (state.sevSel[b.dataset.sev]) delete state.sevSel[b.dataset.sev]; else state.sevSel[b.dataset.sev] = true;
    state.shown = PAGE; renderTimeline();
    var again = document.querySelector('#chips button[data-sev="' + b.dataset.sev + '"]'); if (again) again.focus();
  });
  $("active-filters").addEventListener("click", function (e) {
    var b = e.target.closest("button[data-rm]"); if (!b) return;
    delete state.pivots[b.dataset.rm]; state.shown = PAGE; renderTimeline();
  });
  function setSort(k, d) { state.sortKey = k; state.sortDir = d; renderTimeline(); }
  document.querySelector("#tl thead").addEventListener("click", function (e) {
    var b = e.target.closest("button[data-sort]"); if (!b) return;
    var k = b.dataset.sort;
    if (state.sortKey === k) setSort(k, -state.sortDir); else setSort(k, k === "risk" ? -1 : 1);
  });
  $("sortsel").addEventListener("change", function () { var p = $("sortsel").value.split(":"); setSort(p[0], Number(p[1])); });
  document.querySelector("#tl tbody").addEventListener("click", function (e) {
    var pv = e.target.closest("button.pivot");
    if (pv) { setPivot(pv.dataset.pk, pv.dataset.pv); return; }
    var tr = e.target.closest("tr");
    if (tr) openDrawer(Number(tr.dataset.i), tr.querySelector("button.open"));
  });

  /* ----- drawer (native <dialog>: focus trap, inert page, Esc, backdrop) ----- */
  var dlg = $("drawer");
  function openDrawer(i, trigger) {
    if (i < 0 || i >= state.rows.length) return;
    state.drawerIdx = i;
    if (trigger) state.lastFocus = trigger;
    var ev = state.rows[i];
    $("d-title").textContent = ev.action;
    var body = $("d-body"); body.textContent = "";
    var dl = h("dl");
    function row(label, val) { dl.appendChild(h("dt", { text: label })); dl.appendChild(h("dd", {}, [val])); }
    row("Time", fmtTime(ev.time));
    row("Actor", pivotBtn("actor", ev.actor, ev.actor));
    dl.lastChild.appendChild(document.createTextNode(" (" + ev.actor_type + ")"));
    row("Source IP", ev.source_ip ? pivotBtn("source_ip", ev.source_ip) : "(none)");
    row("Service", ev.source); row("Region", ev.region);
    row("Resource", ev.resource ? pivotBtn("resource", ev.resource) : "(unspecified)");
    row("Read-only", ev.read_only ? "yes" : "no"); row("Error", ev.error || "none"); row("Event ID", ev.id);
    body.appendChild(dl);
    body.appendChild(h("h3", { text: ev.findings.length ? "Why this was flagged" : "No rules matched" }));
    ev.findings.forEach(function (f) {
      var box = h("div", { "class": "finding" }, [badge(f.severity), h("strong", { text: " " + f.rule_id + " " + f.name }), h("p", { text: f.explanation })]);
      box.dataset.sev = f.severity; body.appendChild(box);
    });
    body.appendChild(h("details", {}, [h("summary", { text: "Raw JSON" }), h("pre", { text: JSON.stringify(ev.raw, null, 2) })]));
    $("d-prev").disabled = i === 0; $("d-next").disabled = i >= state.rows.length - 1;
    if (!dlg.open) { document.body.classList.add("locked"); dlg.showModal(); }
    $("d-body").scrollTop = 0; dlg.scrollTop = 0;
  }
  $("d-close").addEventListener("click", function () { dlg.close(); });
  $("d-prev").addEventListener("click", function () { openDrawer(state.drawerIdx - 1); });
  $("d-next").addEventListener("click", function () { openDrawer(state.drawerIdx + 1); });
  dlg.addEventListener("click", function (e) { if (e.target === dlg) dlg.close(); }); // backdrop click
  dlg.addEventListener("close", function () {
    document.body.classList.remove("locked");
    var t = state.lastFocus; if (t && document.contains(t)) t.focus();
  });
  $("d-body").addEventListener("click", function (e) {
    var pv = e.target.closest("button.pivot"); if (!pv) return;
    var k = pv.dataset.pk, v = pv.dataset.pv; state.lastFocus = null; dlg.close(); setPivot(k, v);
  });

  /* ----- rules ----- */
  var OPS = { equals: "is", not_equals: "is not", "in": "is one of", contains: "contains", startswith: "starts with", endswith: "ends with", regex: "matches", exists: "is present", not_exists: "is absent" };
  function describe(c) {
    if (c.all) return "(" + c.all.map(describe).join(" AND ") + ")";
    if (c.any) return "(" + c.any.map(describe).join(" OR ") + ")";
    if (c.not) return "NOT " + describe(c.not);
    return c.path + " " + OPS[c.op] + (c.op === "exists" || c.op === "not_exists" ? "" : " " + JSON.stringify(c.value));
  }
  function generic(t) {
    return t.replace(/\{(actor|resource|source_ip|action|region)\}/g, function (_, k) { return "<" + k.replace("_", " ") + ">"; });
  }

  function download(name, text, type) {
    var url = URL.createObjectURL(new Blob([text], { type: type || "text/plain" }));
    var a = h("a", { href: url, download: name });
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  function renderPager(box, total, pages) {
    box.textContent = "";
    var prev = h("button", { type: "button", text: "Previous", "data-act": "prev" });
    var next = h("button", { type: "button", text: "Next", "data-act": "next" });
    prev.disabled = state.rulePage <= 0; next.disabled = state.rulePage >= pages - 1;
    var size = h("select", { "aria-label": "Rules per page" }, [5, 10].map(function (n) {
      var o = h("option", { value: String(n), text: String(n) }); if (n === state.rulePageSize) o.selected = true; return o;
    }));
    size.dataset.act = "size";
    box.appendChild(prev);
    box.appendChild(h("span", { "class": "info", text: "Page " + (state.rulePage + 1) + " of " + pages + " (" + total + " rules)" }));
    box.appendChild(next);
    box.appendChild(h("label", {}, ["Per page", size]));
  }

  function renderRules() {
    var list = $("rulelist"); list.textContent = "";
    var rules = allRules().slice().sort(function (a, b) { return a.id < b.id ? -1 : a.id > b.id ? 1 : 0; });
    var pages = Math.max(1, Math.ceil(rules.length / state.rulePageSize));
    if (state.rulePage > pages - 1) state.rulePage = pages - 1;
    renderPager($("pager-top"), rules.length, pages); renderPager($("pager-bottom"), rules.length, pages);
    $("dl-custom").hidden = state.custom.length === 0;
    var counts = {};
    state.events.forEach(function (e) { e.findings.forEach(function (f) { counts[f.rule_id] = (counts[f.rule_id] || 0) + 1; }); });
    var from = state.rulePage * state.rulePageSize;
    rules.slice(from, from + state.rulePageSize).forEach(function (r) {
      var off = !!state.disabled[r.id], custom = state.custom.some(function (c) { return c.id === r.id; });
      var cb = h("input", { type: "checkbox", id: "rule-" + r.id });
      cb.checked = !off;
      cb.addEventListener("change", function () {
        if (cb.checked) delete state.disabled[r.id]; else state.disabled[r.id] = true;
        saveDisabled(); reanalyze(); renderRules();
        var again = $("rule-" + r.id); if (again) again.focus();
      });
      var li = h("li", { "class": "rule" + (off ? " off" : "") });
      li.dataset.sev = r.severity;
      var head = [badge(r.severity), h("span", { text: r.name }), h("code", { text: r.id })];
      if (custom) head.push(h("span", { "class": "tag-custom", text: "custom" }));
      head.push(h("label", { "class": "toggle", "for": "rule-" + r.id }, [cb, "Enabled"]));
      li.appendChild(h("h3", {}, head));
      li.appendChild(h("p", { text: "Why it matters: " + generic(r.description) }));
      var checks = h("details", {}, [h("summary", { text: "What it checks" })]);
      checks.appendChild(h("p", { text: "Events: " + (r.events.length ? r.events.join(", ") : "any") + (r.source ? " (service " + r.source + ")" : "") }));
      if (r.when) checks.appendChild(h("p", { text: "Only when: " + describe(r.when) }));
      checks.appendChild(h("p", { text: r.include_failed ? "Also flags failed calls." : "Ignores calls that failed (for example access denied)." }));
      li.appendChild(checks);
      var n = counts[r.id] || 0;
      var line = h("p", { text: off ? "Rule is off." : "Matches in loaded data: " + n + " " });
      if (n > 0 && !off) {
        var b = h("button", { type: "button", text: "Show matching events" });
        b.addEventListener("click", function () { state.sevSel = {}; state.pivots = { rule: r.id }; $("q").value = ""; $("risky").checked = false; state.shown = PAGE; showTab("timeline"); });
        line.appendChild(b);
      }
      li.appendChild(line);
      var actions = h("div", { "class": "actions" });
      var tpl = h("button", { type: "button", text: "Use as template" });
      tpl.addEventListener("click", function () { fillForm(r); });
      var dl = h("button", { type: "button", text: "Download YAML" });
      dl.addEventListener("click", function () { download(r.id + ".yml", TL.ruleToYaml(r), "text/yaml"); });
      actions.appendChild(tpl); actions.appendChild(dl);
      if (custom) {
        var del = h("button", { type: "button", text: "Delete" }), armed = null;
        del.addEventListener("click", function () {
          if (!armed) {
            del.textContent = "Click again to delete";
            armed = setTimeout(function () { armed = null; del.textContent = "Delete"; }, 4000);
            return;
          }
          clearTimeout(armed);
          state.custom = state.custom.filter(function (c) { return c.id !== r.id; });
          delete state.disabled[r.id]; saveCustom(); saveDisabled(); reanalyze(); renderRules();
        });
        actions.appendChild(del);
      }
      li.appendChild(actions);
      list.appendChild(li);
    });
  }

  function pagerClick(e) {
    var act = e.target.dataset && e.target.dataset.act; if (!act || act === "size") return;
    state.rulePage += act === "next" ? 1 : -1;
    renderRules();
    var box = e.currentTarget, btn = box.querySelector('[data-act="' + act + '"]');
    (btn && !btn.disabled ? btn : box.querySelector("button:not(:disabled)") || $("rulelist")).focus();
    $("addrule").scrollIntoView({ block: "nearest" });
  }
  function pagerChange(e) {
    if (e.target.dataset.act !== "size") return;
    state.rulePageSize = Number(e.target.value); state.rulePage = 0; lsSet("traillens.rulePageSize", String(state.rulePageSize));
    renderRules();
    var again = e.currentTarget.querySelector("select"); if (again) again.focus();
  }
  ["pager-top", "pager-bottom"].forEach(function (id) { $(id).addEventListener("click", pagerClick); $(id).addEventListener("change", pagerChange); });

  /* ----- rule builder ----- */
  var OP_LABEL = [["equals", "is"], ["not_equals", "is not"], ["in", "is one of (comma separated)"], ["contains", "contains"], ["startswith", "starts with"],
  ["endswith", "ends with"], ["regex", "matches regex"], ["exists", "is present"], ["not_exists", "is absent"]];

  function addCondRow(c) {
    c = c || {};
    var row = h("div", { "class": "cond" });
    var path = h("input", { type: "text", placeholder: "requestParameters.bucketName", "aria-label": "Field path" }); path.value = c.path || "";
    var op = h("select", { "aria-label": "Operator" }, OP_LABEL.map(function (p) { return h("option", { value: p[0], text: p[1] }); })); op.value = c.op || "equals";
    var val = h("input", { type: "text", placeholder: "value", "aria-label": "Value" });
    var typ = h("select", { "aria-label": "Value type" }, [["text", "Text"], ["bool", "True/False"], ["num", "Number"]].map(function (p) { return h("option", { value: p[0], text: p[1] }); }));
    if (c.value !== undefined) {
      var v0 = Array.isArray(c.value) ? c.value[0] : c.value;
      typ.value = typeof v0 === "boolean" ? "bool" : typeof v0 === "number" ? "num" : "text";
      val.value = Array.isArray(c.value) ? c.value.join(", ") : String(c.value);
    }
    var rm = h("button", { type: "button", text: "Remove", "aria-label": "Remove this condition" });
    rm.addEventListener("click", function () { row.remove(); });
    function sync() { var none = op.value === "exists" || op.value === "not_exists"; val.disabled = none; typ.disabled = none; }
    op.addEventListener("change", sync); sync();
    [path, op, val, typ, rm].forEach(function (x) { row.appendChild(x); });
    $("rf-conds").appendChild(row);
    return row;
  }

  function parseScalar(raw, type) {
    raw = raw.trim();
    if (type === "bool") { if (raw !== "true" && raw !== "false") throw new Error("True/False values must be exactly true or false"); return raw === "true"; }
    if (type === "num") { var n = Number(raw); if (raw === "" || isNaN(n)) throw new Error("\"" + raw + "\" is not a number"); return n; }
    return raw;
  }

  function readConditions() {
    var out = [];
    Array.prototype.forEach.call($("rf-conds").children, function (row, i) {
      var f = row.querySelectorAll("input,select"), path = f[0].value.trim(), op = f[1].value, raw = f[2].value, type = f[3].value;
      if (!path) throw new Error("Condition " + (i + 1) + " needs a field path");
      var c = { path: path, op: op };
      if (op !== "exists" && op !== "not_exists") {
        if (!raw.trim()) throw new Error("Condition " + (i + 1) + " needs a value");
        if (op === "in") c.value = raw.split(",").map(function (x) { return parseScalar(x, type); });
        else if (op === "equals" || op === "not_equals") c.value = parseScalar(raw, type);
        else c.value = raw.trim();
      }
      out.push(c);
    });
    return out;
  }

  function nextCustomId() {
    var n = 1; while (allRules().some(function (r) { return r.id === "CUSTOM-" + String(n).padStart(3, "0"); })) n++;
    return "CUSTOM-" + String(n).padStart(3, "0");
  }

  function buildRule() {
    var conds = readConditions();
    var rule = {
      id: nextCustomId(), name: $("rf-name").value.trim(), severity: $("rf-sev").value, description: $("rf-desc").value.trim(),
      events: $("rf-events").value.split(",").map(function (x) { return x.trim(); }).filter(Boolean),
      source: $("rf-source").value.trim() || null, when: null, include_failed: $("rf-failed").checked, tags: ["custom"]
    };
    if (conds.length === 1) rule.when = conds[0];
    else if (conds.length > 1) { rule.when = {}; rule.when[$("rf-mode").value] = conds; }
    var errs = TL.validateRule(rule);
    if (errs.length) throw new Error(errs.join("; "));
    return rule;
  }

  function formMsg(text, kind) { var m = $("rf-msg"); m.textContent = text; m.className = kind || ""; m.setAttribute("role", kind === "error" ? "alert" : "status"); }

  function flatConds(w) {
    if (!w) return { mode: "all", list: [] };
    if (w.all || w.any) {
      var k = w.all ? "all" : "any", l = w[k];
      return l.every(function (c) { return c.path && c.op; }) ? { mode: k, list: l } : null;
    }
    return w.path ? { mode: "all", list: [w] } : null;
  }

  function fillForm(r) {
    var flat = flatConds(r.when);
    $("addrule").open = true;
    $("rf-name").value = r.name + " (copy)"; $("rf-sev").value = r.severity; $("rf-desc").value = r.description;
    $("rf-events").value = (r.events || []).join(", "); $("rf-source").value = r.source || ""; $("rf-failed").checked = !!r.include_failed;
    $("rf-conds").textContent = ""; $("rf-matches").textContent = "";
    if (flat) { $("rf-mode").value = flat.mode; flat.list.forEach(addCondRow); formMsg("Loaded " + r.id + " as a template. Change it and save as a new rule.", "ok"); }
    else formMsg("This rule uses nested conditions the form cannot show. Download its YAML and edit that instead.", "error");
    $("addrule").scrollIntoView({ block: "start" }); $("rf-name").focus();
  }

  function resetForm() {
    ["rf-name", "rf-desc", "rf-events", "rf-source"].forEach(function (id) { $(id).value = ""; });
    $("rf-sev").value = "medium"; $("rf-mode").value = "all"; $("rf-failed").checked = false;
    $("rf-conds").textContent = ""; $("rf-matches").textContent = ""; formMsg("");
  }

  $("rf-addcond").addEventListener("click", function () { addCondRow().querySelector("input").focus(); });
  $("rf-reset").addEventListener("click", resetForm);
  $("ruleform").addEventListener("submit", function (e) { e.preventDefault(); });
  $("rf-preview").addEventListener("click", function () {
    var box = $("rf-matches"); box.textContent = "";
    var rule; try { rule = buildRule(); } catch (err) { formMsg(err.message, "error"); return; }
    if (!state.records.length) { formMsg("The rule is valid. Load some events on the Import tab to test it against them.", "ok"); return; }
    var evs = TL.analyze(state.records, [rule], {}).filter(function (e) { return e.findings.length; });
    var hint = "";
    if (!evs.length && !rule.include_failed) {
      var withFailed = TL.analyze(state.records, [Object.assign({}, rule, { include_failed: true })], {}).filter(function (e) { return e.findings.length; }).length;
      if (withFailed) hint = " " + withFailed + " matching event" + (withFailed > 1 ? "s" : "") + " failed (access denied, not found, etc.). Tick \u201cAlso flag calls that failed\u201d to include them.";
    }
    formMsg("Would flag " + evs.length + " of " + state.records.length + " loaded events." + (evs.length > 5 ? " First 5:" : "") + hint, evs.length ? "ok" : "");
    evs.slice(0, 5).forEach(function (e) { box.appendChild(h("li", { text: e.time + "  " + e.findings[0].explanation })); });
  });
  $("rf-save").addEventListener("click", function () {
    var rule; try { rule = buildRule(); } catch (err) { formMsg(err.message, "error"); return; }
    state.custom.push(rule); saveCustom(); reanalyze();
    resetForm();
    var rules = allRules().slice().sort(function (a, b) { return a.id < b.id ? -1 : 1; });
    state.rulePage = Math.floor(rules.map(function (r) { return r.id; }).indexOf(rule.id) / state.rulePageSize);
    renderRules();
    formMsg("Saved as " + rule.id + ". It is on page " + (state.rulePage + 1) + " of the list below, and active now.", "ok");
  });
  $("dl-custom").addEventListener("click", function () { download("traillens-my-rules.yml", state.custom.map(function (r) { return "- " + TL.ruleToYaml(r).trimEnd().split("\n").join("\n  ") + "\n"; }).join("\n"), "text/yaml"); });
  $("dl-example").addEventListener("click", function () {
    var ex = {
      id: "EXAMPLE-001", name: "Bucket created or deleted", severity: "low", description: "{actor} ran {action} on bucket {resource}. Confirm this bucket change was expected.",
      events: ["CreateBucket", "DeleteBucket"], source: "s3.amazonaws.com", include_failed: false, tags: ["s3", "example"]
    };
    download("traillens-example-rule.yml", "# Example TrailLens rule. Import it on the Rules screen of the web app\n- " + TL.ruleToYaml(ex).trimEnd().split("\n").join("\n  ") + "\n", "text/yaml");
  });
  $("dl-sample").addEventListener("click", function () {
    download("traillens-sample-cloudtrail.json", JSON.stringify(JSON.parse(window.TRAILLENS_SAMPLE), null, 2) + "\n", "application/json");
  });

  /* ----- import rules from YAML / JSON ----- */
  function importRuleFiles(files) {
    var msg = $("rule-import-msg"), added = 0, problems = [];
    var list = Array.prototype.slice.call(files);
    function say(t, kind) { msg.textContent = t; msg.className = kind || ""; msg.setAttribute("role", kind === "error" ? "alert" : "status"); }
    if (!window.jsyaml) { say("The YAML reader did not load. Reload the page.", "error"); return; }
    list.reduce(function (p, f) {
      return p.then(function () { return f.text(); }).then(function (text) {
        var doc = window.jsyaml.load(text);
        (Array.isArray(doc) ? doc : [doc]).forEach(function (item, i) {
          var errs = TL.validateRule(item);
          if (errs.length) { problems.push(f.name + (item && item.id ? " " + item.id : " #" + (i + 1)) + ": " + errs.join("; ")); return; }
          var r = TL.normalizeRule(item);
          if (allRules().some(function (x) { return x.id === r.id; })) { problems.push(f.name + " " + r.id + ": a rule with this id already exists"); return; }
          state.custom.push(r); added++;
        });
      }).catch(function (err) { problems.push(f.name + ": " + (err && err.message ? err.message.split("\n")[0] : "could not be read")); });
    }, Promise.resolve()).then(function () {
      if (added) { saveCustom(); reanalyze(); renderRules(); }
      say((added ? "Imported " + added + " rule" + (added > 1 ? "s" : "") + ". " : "") + (problems.length ? "Skipped: " + problems.join(" | ") : ""), problems.length ? "error" : "ok");
    });
  }
  $("rule-import-btn").addEventListener("click", function () { $("rule-import").click(); });
  $("rule-import").addEventListener("change", function () { importRuleFiles($("rule-import").files); $("rule-import").value = ""; });

  /* ----- export ----- */
  function currentReport() {
    var fmt = document.querySelector("input[name=fmt]:checked").value, riskyOnly = $("exp-risky").checked;
    return { fmt: fmt, riskyOnly: riskyOnly, text: fmt === "html" ? TL.toHtml(state.events, riskyOnly) : TL.toMarkdown(state.events, riskyOnly) };
  }
  function renderPreview() {
    var pre = $("preview");
    if (!state.events.length) { pre.textContent = ""; $("preview-note").textContent = "Nothing to preview yet. Import a file first."; return; }
    var r = currentReport(), limit = 6000;
    pre.textContent = r.text.length > limit ? r.text.slice(0, limit) + "\n..." : r.text;
    $("preview-note").textContent = "Source of the " + (r.fmt === "html" ? "HTML" : "Markdown") + " report, " + TL.select(state.events, r.riskyOnly).length +
      " of " + state.events.length + " events included" + (r.text.length > limit ? "; preview truncated, download has everything." : ".");
  }
  document.querySelectorAll("input[name=fmt]").forEach(function (el) { el.addEventListener("change", renderPreview); });
  $("exp-risky").addEventListener("change", renderPreview);
  $("download").addEventListener("click", function () {
    if (!state.events.length) { $("export-status").textContent = "Nothing to export yet. Import a file first."; return; }
    var r = currentReport();
    var url = URL.createObjectURL(new Blob([r.text], { type: r.fmt === "html" ? "text/html" : "text/markdown" }));
    var a = h("a", { href: url, download: "traillens-report." + (r.fmt === "html" ? "html" : "md") });
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
    $("export-status").textContent = "Report downloaded (" + (r.riskyOnly ? "risky events only" : "full timeline") + ").";
  });

  /* Why TrailLens page */
  $("why-sample").addEventListener("click", function () { $("tab-btn-import").click(); $("sample").click(); });
})();
