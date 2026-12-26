/* TrailLens web UI. Everything is rendered with textContent / createElement,
 * so log content is only ever displayed as text, never parsed as HTML. */
(function () {
  "use strict";
  var TL = window.TrailLens;
  var RULES = window.TRAILLENS_RULES;
  var INC = window.TrailLensIncident;
  var PAGE = 500;
  var SEV_ORDER = ["critical", "high", "medium", "low", "info", "none"];
  var PIVOT_LABEL = {
    actor: "Actor",
    source_ip: "IP",
    resource: "Resource",
    rule: "Rule",
    chain: "Sequence",
    who: "Identity",
  };

  var state = {
    // byK holds every event in load order, events the same objects in time order. e.all is what every rule found;
    // e.findings is what is left after switched-off rules and quiet settings.
    byK: [],
    events: [],
    rows: [],
    files: [],
    sources: [],
    disabled: {},
    stats: null,
    busy: false,
    quiet: [],
    nets: [],
    accounts: [],
    views: [],
    tactic: "",
    showQuiet: false,
    pending: {},
    linked: [],
    base: [], // events that pass every filter except "risky only" and the time range: what the chart shows
    range: null, // [from, to] in ms
    who: "", // the identity whose page is open
    raws: new Map(), // original records fetched from the worker, by event
    waiting: [],
    openTodo: {},
    done: {},
    openPath: {}, // which takeovers show their path, by chain
    chains: [], // findings that need several events, and the events behind each
    sortKey: "time",
    sortDir: 1,
    shown: PAGE,
    sevSel: {},
    pivots: {},
    local: false,
    expanded: new Set(),
    drawerIdx: -1,
    lastFocus: null,
    custom: [],
    openGroups: { "Your own rules": true }, // rule groups and rules opened on the Rules screen
    openRules: {},
  };

  function allRules() {
    return RULES.concat(state.custom);
  }

  function $(id) {
    return document.getElementById(id);
  }

  function h(tag, attrs, kids) {
    var el = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      if (k === "text") el.textContent = attrs[k];
      else el.setAttribute(k, attrs[k]);
    });
    (kids || []).forEach(function (c) {
      if (c !== "") el.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    });
    return el;
  }

  function lsGet(k) {
    try {
      return localStorage.getItem(k);
    } catch (e) {
      return null;
    }
  }

  function lsSet(k, v) {
    try {
      if (v === null) localStorage.removeItem(k);
      else localStorage.setItem(k, v);
    } catch (e) {
      /* blocked */
    }
  }

  function badge(sev) {
    return h("span", { class: "badge " + sev, text: sev });
  }

  function topOf(ev) {
    return ev.top;
  }

  function plural(n, one, many) {
    return n.toLocaleString("en") + " " + (n === 1 ? one : many || one + "s");
  }

  function readList(key) {
    try {
      var v = JSON.parse(lsGet(key) || "[]");
      return Array.isArray(v) ? v : [];
    } catch (e) {
      return [];
    }
  }

  /* ----- theme ----- */
  var savedTheme = lsGet("traillens.theme");
  $("theme").value = savedTheme === "light" || savedTheme === "dark" ? savedTheme : "system";
  $("theme").addEventListener("change", function () {
    var v = $("theme").value;
    if (v === "system") {
      document.documentElement.removeAttribute("data-theme");
      lsSet("traillens.theme", null);
    } else {
      document.documentElement.setAttribute("data-theme", v);
      lsSet("traillens.theme", v);
    }
  });

  /* ----- persisted custom rules and toggles ----- */
  try {
    (JSON.parse(lsGet("traillens.custom") || "[]") || []).forEach(function (r) {
      if (
        TL.validateRule(r).length === 0 &&
        !RULES.some(function (b) {
          return b.id === r.id;
        })
      )
        state.custom.push(r);
    });
  } catch (e) {
    state.custom = [];
  }

  function saveCustom() {
    lsSet("traillens.custom", JSON.stringify(state.custom));
  }
  try {
    (JSON.parse(lsGet("traillens.disabled") || "[]") || []).forEach(function (id) {
      if (
        allRules().some(function (r) {
          return r.id === id;
        })
      )
        state.disabled[id] = true;
    });
  } catch (e) {
    state.disabled = {};
  }
  state.quiet = readList("traillens.quiet").filter(function (q) {
    return q && !TL.checkQuiet(q);
  });
  state.nets = readList("traillens.networks").filter(function (n) {
    return n && TL.parseCidr(n.cidr) && n.label;
  });
  state.accounts = readList("traillens.accounts").filter(function (a) {
    return a && /^\d{12}$/.test(a.id);
  });
  state.views = readList("traillens.views").filter(function (v) {
    return v && v.name && v.f;
  });

  function saveDisabled() {
    lsSet("traillens.disabled", JSON.stringify(Object.keys(state.disabled)));
  }

  /* ----- tabs (WAI-ARIA tabs pattern) ----- */
  var tabBtns = Array.prototype.slice.call(document.querySelectorAll("#tabs [role=tab]"));
  function showTab(name, focus) {
    tabBtns.forEach(function (b) {
      var on = b.dataset.tab === (name === "actor" ? "timeline" : name);
      b.setAttribute("aria-selected", String(on));
      b.tabIndex = on ? 0 : -1;
      if (on && focus) b.focus();
      if (on) b.scrollIntoView({ block: "nearest", inline: "center" }); // the row scrolls sideways on phones
    });
    document.querySelectorAll("main > section").forEach(function (s) {
      s.hidden = s.id !== "tab-" + name;
    });
    if (name === "import") renderStart();
    if (name === "timeline") renderTimeline();
    if (name === "actor") renderActor();
    if (name === "rules") renderRules();
    if (name === "export") renderPreview();
  }
  $("tabs").addEventListener("click", function (e) {
    var b = e.target.closest("[role=tab]");
    if (b) showTab(b.dataset.tab);
  });
  $("tabs").addEventListener("keydown", function (e) {
    var i = tabBtns.indexOf(document.activeElement);
    if (i < 0) return;
    var n = null;
    if (e.key === "ArrowRight") n = (i + 1) % tabBtns.length;
    else if (e.key === "ArrowLeft") n = (i + tabBtns.length - 1) % tabBtns.length;
    else if (e.key === "Home") n = 0;
    else if (e.key === "End") n = tabBtns.length - 1;
    if (n !== null) {
      e.preventDefault();
      showTab(tabBtns[n].dataset.tab, true);
    }
  });

  /* ----- import ----- */
  function setStatus(msg, kind) {
    var el = $("import-status");
    el.textContent = msg;
    el.className = kind || "";
    el.setAttribute("role", kind === "error" ? "alert" : "status");
  }

  var progress = $("progress"),
    progressBar = $("progress-bar"),
    progressText = $("progress-text");
  function busy(on, text) {
    state.busy = on;
    progress.hidden = !on;
    $("cancel").disabled = false;
    $("clear").disabled = on;
    $("sample").disabled = on;
    if (on) {
      progressBar.removeAttribute("value");
      progressText.textContent = text || "Reading files...";
    }
  }

  /* Each source is kept (as a File handle, not its content) so the data can be read again if the worker has to restart. */
  function load(items, tag) {
    if (!items.length) return;
    if (state.busy) {
      setStatus(
        "Still reading the previous files. Wait for that to finish, or press Stop.",
        "error",
      );
      return;
    }
    setStatus("");
    busy(true);
    state.sources = state.sources.concat(items);
    state.fresh = state.byK.length === 0;
    // switched-off rules of yours are not run at all: one may be off because it hangs
    host.send({
      op: "load",
      items: items,
      custom: state.custom.filter(function (r) {
        return !state.disabled[r.id];
      }),
      tag: tag || "",
    });
  }

  function loadFiles(files) {
    load(
      Array.prototype.map.call(files, function (f) {
        var rel = f.webkitRelativePath || "";
        return { name: rel || f.name, group: rel ? rel.split("/")[0] + "/" : "", file: f };
      }),
    );
  }

  /* Folders dropped on the page: walk them with the entries API. */
  function walk(entry, group, out) {
    if (entry.isFile)
      return new Promise(function (ok) {
        entry.file(
          function (f) {
            out.push({ name: entry.fullPath.replace(/^\//, ""), group: group, file: f });
            ok();
          },
          function () {
            ok();
          },
        );
      });
    var reader = entry.createReader();
    return new Promise(function (ok) {
      (function next() {
        // readEntries returns at most 100 at a time
        reader.readEntries(
          function (list) {
            if (!list.length) return ok();
            list
              .reduce(function (p, e) {
                return p.then(function () {
                  return walk(e, group, out);
                });
              }, Promise.resolve())
              .then(next);
          },
          function () {
            ok();
          },
        );
      })();
    });
  }

  function loadDrop(dt) {
    var entries = Array.prototype.map
      .call(dt.items || [], function (i) {
        return i.webkitGetAsEntry ? i.webkitGetAsEntry() : null;
      })
      .filter(Boolean);
    if (
      !entries.some(function (e) {
        return e.isDirectory;
      })
    ) {
      if (dt.files && dt.files.length) loadFiles(dt.files);
      return;
    }
    var out = [];
    setStatus("Listing the folder...");
    entries
      .reduce(function (p, e) {
        return p.then(function () {
          return walk(e, e.isDirectory ? e.name + "/" : "", out);
        });
      }, Promise.resolve())
      .then(function () {
        if (out.length) load(out);
        else setStatus("That folder is empty.", "error");
      });
  }

  /* ----- messages from the analysis session ----- */
  var ON = {
    progress: function (m) {
      if (m.total) {
        progressBar.max = m.total;
        progressBar.value = Math.min(m.done, m.total);
      }
      progressText.textContent =
        plural(m.events, "event") + " read" + (m.name ? ". Now: " + m.name.split("/").pop() : "");
    },
    events: function (m) {
      for (var i = 0; i < m.events.length; i++) state.byK.push(m.events[i]);
    },
    rulestart: function (m) {
      if (state.busy) progressText.textContent = "Running your rule " + m.id + "...";
    },
    found: function (m) {
      // the data may have been cleared, or the rule deleted, while it was running
      if (ruleById(m.id))
        m.ks.forEach(function (k, i) {
          if (state.byK[k]) state.byK[k].all.push(m.finds[i]);
        });
    },
    ruledone: function (m) {
      delete state.pending[m.id];
    },
    ran: function () {
      refresh();
      rerender();
    },
    loaded: loaded,
    preview: showPreview,
    raw: function (m) {
      var pre = $("d-raw");
      if (pre && Number(pre.dataset.k) === m.k) pre.textContent = m.text;
      if (m.text) state.raws.set(m.k, JSON.parse(m.text));
      state.waiting = state.waiting.filter(function (w) {
        if (
          !w.ks.every(function (k) {
            return state.raws.has(k);
          })
        )
          return true;
        w.fn(
          w.ks.map(function (k) {
            return state.raws.get(k);
          }),
        );
        return false;
      });
    },
    failed: function (m) {
      busy(false);
      setStatus("Something went wrong while analysing: " + m.message, "error");
    },
  };
  var host = window.TrailLensHost(
    function (m) {
      if (ON[m.t]) ON[m.t](m);
    },
    function (rule) {
      // The worker was stopped because one rule never came back. Its data is gone, so read the sources again.
      var note = "Rule " + rule.id + " took too long, so it was stopped";
      if (rule.preview)
        formMsg(
          note + ". Its regular expression is probably too slow; simplify it and test again.",
          "error",
        );
      else {
        state.disabled[rule.id] = true;
        saveDisabled();
        note += " and switched off. Its regular expression is probably too slow.";
      }
      state.pending = {};
      state.stallNote = rule.preview ? "" : note;
      var again = state.sources;
      dropData();
      state.sources = [];
      busy(false);
      if (again.length) load(again, rule.preview ? "quiet" : "stalled");
      if (!$("tab-rules").hidden) renderRules();
    },
  );
  host.send({ op: "init", builtin: RULES });

  /* The page holds only a summary of each event. This fetches the original records, then calls fn(records). */
  function withRecords(events, fn) {
    var ks = events.map(function (e) {
      return e.k;
    });
    state.waiting.push({ ks: ks, fn: fn });
    var missing = ks.filter(function (k) {
      return !state.raws.has(k);
    });
    missing.forEach(function (k) {
      host.send({ op: "raw", k: k });
    });
    if (!missing.length) ON.raw({ k: -1, text: "" });
  }

  /* Rules that look at several events run here, over everything loaded, because a new file can complete an old sequence. */
  function link() {
    state.linked.forEach(function (e) {
      e.all = e.all.filter(function (f) {
        return !f.linked;
      });
    });
    var res = TL.correlate(state.events, RULES, "all");
    state.linked = res.hits.map(function (h) {
      h.e.all.push(h.f);
      return h.e;
    });
    state.chains = res.chains.map(function (c) {
      return new Set(c);
    });
    delete state.pivots.chain;
    state.openPath = {};
    state.openTodo = {};
    state.done = {};
    state.range = null;
  }

  /* Three separate steps, so a very large import never blocks the page for the sum of them. */
  function loaded(m) {
    progressText.textContent = "Looking for sequences...";
    state.events = Array.prototype.map.call(m.order, function (k) {
      return state.byK[k];
    });
    setTimeout(function () {
      link();
      setTimeout(function () {
        showLoaded(m);
      }, 0);
    }, 0);
  }

  function showLoaded(m) {
    busy(false);
    refresh();
    var added = 0,
      dup = 0,
      problems = [],
      partial = false;
    if (m.tag) state.files = []; // a silent re-read reports the same files again
    m.results.forEach(function (r) {
      added += r.added;
      dup += r.dup;
      if (r.partial) partial = true;
      state.files.push(r);
      r.errors.forEach(function (e) {
        problems.push(e.name + ": " + e.message);
      });
    });
    renderFiles();
    if (m.tag) {
      if (m.tag === "stalled") setStatus(state.stallNote, "error");
      rerender();
      return;
    }
    var flagged = state.stats.flagged;
    var msg =
      "Added " +
      added.toLocaleString("en") +
      " new event(s)" +
      (dup ? ", skipped " + dup.toLocaleString("en") + " duplicate(s)" : "") +
      ". Total loaded: " +
      m.total.toLocaleString("en") +
      ", " +
      flagged.toLocaleString("en") +
      " flagged.";
    if (m.left) msg = "Stopped. " + plural(m.left, "file") + " not read. " + msg;
    if (partial)
      msg +=
        " A summary CSV has no request parameters, so rules that inspect them cannot fire. Use the JSON download for a full check.";
    if (problems.length) {
      setStatus(
        "Some files could not be read. " +
          problems.slice(0, 5).join(" | ") +
          (problems.length > 5 ? " | and " + (problems.length - 5) + " more." : "") +
          " " +
          msg,
        "error",
      );
      return;
    }
    if (!added && !dup) {
      setStatus(
        "No CloudTrail events found. TrailLens reads .json, .json.gz, .jsonl, .csv and .zip files.",
        "error",
      );
      return;
    }
    setStatus(msg, partial || m.left ? "note" : "ok");
    if (added > 0) {
      if (state.fresh) $("risky").checked = flagged > 0;
      showTab("timeline");
    }
  }

  /* Work out what each event shows after switched-off rules, quiet settings and network labels. One pass; no rules re-run. */
  function refresh() {
    var trusted = {};
    state.accounts.forEach(function (a) {
      trusted[a.id] = true;
    });
    var hide = TL.compileQuiet(state.quiet),
      net = TL.compileNetworks(state.nets),
      off = state.disabled,
      RANK = TL.RANK;
    var tacticOf = {};
    allRules().forEach(function (r) {
      tacticOf[r.id] = r.tactics || [];
    });
    var st = {
      flagged: 0,
      quieted: 0,
      quietEvents: 0,
      sev: {},
      actors: new Set(),
      rules: {},
      tactics: {},
      t0: Infinity,
      t1: -Infinity,
      ver: (state.stats ? state.stats.ver : 0) + 1,
    };
    state.events.forEach(function (e) {
      var keep = [],
        q = [],
        top = "none",
        rank = -1;
      for (var i = 0; i < e.all.length; i++) {
        var f = e.all[i];
        if (off[f.rule_id]) continue;
        if (
          hide(e, f) ||
          (f.accounts &&
            f.accounts.length &&
            f.accounts.every(function (a) {
              return trusted[a];
            }))
        ) {
          q.push(f);
          continue;
        }
        keep.push(f);
        st.rules[f.rule_id] = (st.rules[f.rule_id] || 0) + 1;
        if (RANK[f.severity] > rank) {
          rank = RANK[f.severity];
          top = f.severity;
        }
        (tacticOf[f.rule_id] || []).forEach(function (t) {
          st.tactics[t] = (st.tactics[t] || 0) + 1;
        });
      }
      if (keep.length > 1) keep.sort(TL.byRisk);
      e.findings = keep;
      e.quieted = q;
      e.top = top;
      e.label = net(e.source_ip);
      e.ms = e.ms === undefined ? Date.parse(e.time) : e.ms;
      if (keep.length) st.flagged++;
      if (q.length) {
        st.quieted += q.length;
        st.quietEvents++;
      }
      st.sev[top] = (st.sev[top] || 0) + 1;
      st.actors.add(TL.identityOf(e));
      if (e.ms < st.t0) st.t0 = e.ms;
      if (e.ms > st.t1) st.t1 = e.ms;
    });
    st.tacticOf = tacticOf;
    state.stats = st;
    state.shown = PAGE;
  }

  function rerender() {
    if (!$("tab-timeline").hidden) renderTimeline();
    if (!$("tab-actor").hidden) renderActor();
    if (!$("tab-rules").hidden) redrawRules();
    if (!$("tab-export").hidden) renderPreview();
  }

  function dropData() {
    state.byK = [];
    state.events = [];
    state.rows = [];
    state.files = [];
    state.linked = [];
    state.chains = [];
    state.expanded = new Set();
    state.raws = new Map();
    state.waiting = [];
    state.range = null;
    if (!$("tab-actor").hidden) showTab("timeline");
    refresh();
  }

  function renderFiles() {
    var ul = $("files"),
      LIMIT = 50;
    ul.textContent = "";
    state.files.slice(0, LIMIT).forEach(function (f) {
      var text = f.name + ": ";
      if (!f.files && f.errors.length) text += "failed (" + f.errors[0].message + ")";
      else {
        text +=
          plural(f.count, "event") +
          (f.files > 1 ? " from " + plural(f.files, "file") : "") +
          (f.dup ? ", " + f.dup.toLocaleString("en") + " already loaded" : "");
        if (f.skipped) text += ", " + plural(f.skipped, "other file") + " ignored";
        if (f.errors.length) text += ", " + plural(f.errors.length, "file") + " failed";
      }
      ul.appendChild(h("li", { text: text }));
    });
    if (state.files.length > LIMIT)
      ul.appendChild(h("li", { text: "and " + (state.files.length - LIMIT) + " more" }));
    $("files-wrap").hidden = !state.files.length;
    renderStart();
    $("clear").hidden = !state.files.length;
  }

  /* The Import screen sells the tool while it is empty, and points at the results once it is not. */
  function renderStart() {
    var n = state.events.length,
      st = state.stats;
    $("intro").hidden = $("example").hidden = $("howto").hidden = n > 0;
    $("summary-box").hidden = !n;
    $("tab-import").classList.toggle("loaded", n > 0);
    $("drop-title").textContent = n ? "Add more files" : "Drop CloudTrail files here";
    $("drop-hint").textContent = n
      ? "They are merged with what is loaded. Duplicate events are skipped."
      : "or click to choose. JSON, .json.gz, CSV, .zip or a whole folder.";
    if (!n) return;
    $("loaded-title").textContent = plural(n, "event") + " loaded";
    $("loaded-sub").textContent =
      plural(st.actors.size, "actor") + (st.t1 >= st.t0 ? ", " + fmtRange(st.t0, st.t1) : "");
    $("view-flagged").textContent = st.flagged
      ? "View " + plural(st.flagged, "flagged event")
      : "View the timeline";
  }
  $("view-flagged").addEventListener("click", function () {
    clearFilters();
    $("risky").checked = state.stats.flagged > 0;
    state.shown = PAGE;
    showTab("timeline", true);
  });

  function clearAll() {
    host.send({ op: "clear" });
    dropData();
    state.sources = [];
    state.sevSel = {};
    state.pivots = {};
    state.tactic = "";
    $("q").value = "";
    $("risky").checked = false;
    renderFiles();
  }

  var drop = $("drop"),
    fileInput = $("file");
  drop.addEventListener("click", function () {
    fileInput.click();
  });
  drop.addEventListener("keydown", function (e) {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      fileInput.click();
    }
  });
  fileInput.addEventListener("change", function () {
    loadFiles(fileInput.files);
    fileInput.value = "";
  });
  // Window-level guards: a file dropped anywhere is loaded; it never navigates the tab away.
  window.addEventListener("dragenter", function (e) {
    if (e.dataTransfer && Array.prototype.indexOf.call(e.dataTransfer.types || [], "Files") >= 0)
      drop.classList.add("over");
  });
  window.addEventListener("dragover", function (e) {
    e.preventDefault();
  });
  window.addEventListener("dragleave", function (e) {
    if (!e.relatedTarget) drop.classList.remove("over");
  });
  window.addEventListener("drop", function (e) {
    e.preventDefault();
    drop.classList.remove("over");
    if (e.dataTransfer) loadDrop(e.dataTransfer);
  });
  $("folder-btn").addEventListener("click", function () {
    $("folder").click();
  });
  $("folder").addEventListener("change", function () {
    loadFiles($("folder").files);
    $("folder").value = "";
  });
  $("cancel").addEventListener("click", function () {
    host.send({ op: "cancel" });
    $("cancel").disabled = true;
    progressText.textContent = "Stopping after the current file...";
  });
  $("sample").addEventListener("click", function () {
    clearAll();
    load([{ name: "synthetic sample", text: window.TRAILLENS_SAMPLE }]);
  });
  $("clear").addEventListener("click", function () {
    clearAll();
    setStatus("Cleared. Nothing is loaded.", "ok");
  });

  /* ----- time ----- */
  function fmtTime(iso) {
    var d = Date.parse(iso);
    if (isNaN(d)) return iso || "(no time)";
    if (state.local) {
      return new Date(d).toLocaleString(undefined, {
        year: "numeric",
        month: "short",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        timeZoneName: "short",
      });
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

  /* state.events is already in time order, so group rather than sort: it stays fast on hundreds of thousands of rows
   * and rows with the same value keep their time order. */
  function ordered(rows) {
    var k = state.sortKey,
      d = state.sortDir;
    if (k === "time") return d > 0 ? rows : rows.slice().reverse();
    var groups = new Map();
    rows.forEach(function (e) {
      var v = k === "risk" ? (e.findings.length ? TL.RANK[e.top] : -1) : e[k],
        g = groups.get(v);
      if (g) g.push(e);
      else groups.set(v, [e]);
    });
    var out = [];
    Array.from(groups.keys())
      .sort(function (a, b) {
        return (a < b ? -1 : a > b ? 1 : 0) * d;
      })
      .forEach(function (v) {
        var g = groups.get(v);
        for (var i = 0; i < g.length; i++) out.push(g[i]);
      });
    return out;
  }

  function visible() {
    var riskyOnly = $("risky").checked,
      r = state.range;
    state.base = matching();
    return ordered(
      state.base.filter(function (e) {
        if (riskyOnly && !e.findings.length && !(state.showQuiet && e.quieted.length)) return false;
        return !r || (e.ms >= r[0] && e.ms <= r[1]);
      }),
    );
  }

  function matching() {
    var q = $("q").value.trim().toLowerCase();
    var anySev = Object.keys(state.sevSel).length > 0,
      p = state.pivots,
      tactic = state.tactic,
      tacticOf = state.stats.tacticOf;
    return state.events.filter(function (e) {
      if (anySev && !state.sevSel[e.top]) return false;
      if (p.actor && e.actor !== p.actor) return false;
      if (p.who && TL.identityOf(e) !== p.who) return false;
      if (p.source_ip && e.source_ip !== p.source_ip) return false;
      if (p.resource && e.resource !== p.resource) return false;
      if (p.chain && !state.chains[p.chain].has(e)) return false;
      if (
        p.rule &&
        !e.findings.some(function (f) {
          return f.rule_id === p.rule;
        })
      )
        return false;
      if (
        tactic &&
        !e.findings.some(function (f) {
          return (tacticOf[f.rule_id] || []).indexOf(tactic) >= 0;
        })
      )
        return false;
      if (
        q &&
        (
          e.actor +
          " " +
          e.action +
          " " +
          e.resource +
          " " +
          e.source_ip +
          " " +
          e.region +
          " " +
          e.label +
          " " +
          e.access_key
        )
          .toLowerCase()
          .indexOf(q) < 0
      )
        return false;
      return true;
    });
  }

  function pivotBtn(key, value, text) {
    var b = h("button", { type: "button", class: "pivot bare", text: text || value });
    b.dataset.pk = key;
    b.dataset.pv = value;
    b.setAttribute(
      "aria-label",
      key === "who" ? "Everything about " + value : "Show only " + PIVOT_LABEL[key] + " " + value,
    );
    return b;
  }

  function sevName(s) {
    return s === "none" ? "Not flagged" : s[0].toUpperCase() + s.slice(1);
  }

  function renderChips() {
    var counts = state.stats.sev;
    var box = $("chips");
    box.textContent = "";
    SEV_ORDER.forEach(function (s) {
      if (!counts[s] && !state.sevSel[s]) return;
      var b = h(
        "button",
        { type: "button", class: "sev bare", "aria-pressed": String(!!state.sevSel[s]) },
        [h("strong", { text: (counts[s] || 0).toLocaleString("en") }), " " + sevName(s)],
      );
      b.dataset.sev = s;
      box.appendChild(b);
    });
  }

  function renderStats() {
    var n = state.events.length,
      st = state.stats,
      pct = n ? (st.flagged * 100) / n : 0;
    $("stats").textContent = !n
      ? ""
      : plural(n, "event") +
        " analysed, " +
        st.flagged.toLocaleString("en") +
        " (" +
        (st.flagged && pct < 1 ? "<1" : Math.round(pct)) +
        "%) flagged, " +
        plural(st.actors.size, "actor") +
        (st.t1 > st.t0 ? ", " + fmtGap(st.t1 - st.t0) + " covered" : "");
  }

  /* "4 Nov 2026, 02:14 to 02:20 UTC" in the time zone the Timeline is using. */
  function fmtRange(a, b) {
    var tz = state.local ? undefined : "UTC";
    function part(ms, o) {
      o.timeZone = tz;
      return new Date(ms).toLocaleString("en-GB", o);
    }
    function day(ms) {
      return part(ms, { day: "numeric", month: "short", year: "numeric" });
    }
    function clock(ms) {
      return part(ms, { hour: "2-digit", minute: "2-digit" });
    }
    return (
      day(a) +
      ", " +
      clock(a) +
      " to " +
      (day(a) === day(b) ? "" : day(b) + ", ") +
      clock(b) +
      (state.local ? " your time" : " UTC")
    );
  }

  function fmtClock(ms) {
    return new Date(ms).toLocaleString("en-GB", {
      hour: "2-digit",
      minute: "2-digit",
      timeZone: state.local ? undefined : "UTC",
    });
  }

  function fmtDay(ms) {
    return new Date(ms).toLocaleString("en-GB", {
      day: "numeric",
      month: "short",
      timeZone: state.local ? undefined : "UTC",
    });
  }

  /* ----- the banner: completed takeover sequences, above everything else ----- */
  var ALARMS = 3;
  function isSequence(id) {
    return RULES.some(function (r) {
      return r.id === id && r.correlate && r.correlate.type === "sequence";
    });
  }

  function takeovers() {
    if (state.found && state.found.ver === state.stats.ver) return state.found.list;
    var ids = {},
      out = [];
    RULES.forEach(function (r) {
      ids[r.id] = isSequence(r.id);
    });
    state.events.forEach(function (e) {
      e.findings.forEach(function (f) {
        if (ids[f.rule_id] && f.chain !== undefined)
          out.push({ f: f, steps: inOrder(state.chains[f.chain]) });
      });
    });
    state.found = { ver: state.stats.ver, list: out };
    return out;
  }

  function inOrder(events) {
    return Array.from(events).sort(function (a, b) {
      return a.ms - b.ms;
    });
  }

  /* The kind of step, so that a long sequence can be cut down to one of each. */
  function stageOf(e) {
    var found = "";
    RULES.forEach(function (r) {
      if (!r.correlate) return;
      e.findings.forEach(function (f) {
        if (r.correlate.type === "follows" && f.rule_id === r.id) found = "data read";
        if (r.correlate.type === "sequence")
          Object.keys(r.correlate.stages).forEach(function (s) {
            if (!found && r.correlate.stages[s].indexOf(f.rule_id) >= 0) found = s;
          });
      });
    });
    return found;
  }

  var PATH = 6;
  function pathNodes(steps) {
    var nodes = [];
    steps.forEach(function (e) {
      var last = nodes[nodes.length - 1],
        name = INC.stepName(e);
      if (last && last.name === name) last.n++;
      else nodes.push({ e: e, name: name, n: 1 });
    });
    if (nodes.length <= PATH) return nodes;
    var seen = {},
      room = PATH;
    nodes.forEach(function (x, i) {
      var s = stageOf(x.e);
      x.keep = i === 0 || (s && !seen[s]);
      seen[s] = true;
      if (x.keep) room--;
    });
    nodes.forEach(function (x) {
      if (!x.keep && room > 0 && stageOf(x.e)) {
        x.keep = true;
        room--;
      }
    });
    return nodes.filter(function (x) {
      return x.keep;
    });
  }

  /* The attack as connected steps. chain: make each step open its event; without it the path is only a picture. */
  function pathList(steps, chain) {
    var ol = h("ol", { class: "path" }),
      nodes = pathNodes(steps),
      drawn = 0;
    nodes.forEach(function (x, i) {
      drawn += x.n;
      var what = x.e.resource || x.e.source_ip,
        inner = [
          h("strong", { text: x.name + (x.n > 1 ? " \u00d7" + x.n : "") }),
          h("small", {
            text:
              (i && fmtDay(x.e.ms) !== fmtDay(nodes[i - 1].e.ms) ? fmtDay(x.e.ms) + ", " : "") +
              fmtClock(x.e.ms) +
              (what ? "  " + what : ""),
            title: what,
          }),
        ],
        li = h("li");
      if (i)
        li.appendChild(h("span", { class: "gap", text: "+" + fmtGap(x.e.ms - nodes[i - 1].e.ms) }));
      li.appendChild(
        chain === undefined
          ? h("span", { class: "node" }, inner)
          : h(
              "button",
              { type: "button", class: "node bare", "data-chain": chain, "data-k": String(x.e.k) },
              inner,
            ),
      );
      ol.appendChild(li);
    });
    if (steps.length > drawn)
      ol.appendChild(
        h("li", { class: "others" }, [
          h("span", { text: steps.length - drawn + " more not drawn" }),
        ]),
      );
    return ol;
  }

  function describeSteps(steps) {
    var ips = {},
      reads = 0;
    steps.forEach(function (e) {
      if (e.source_ip) ips[e.source_ip] = true;
      if (stageOf(e) === "data read") reads++;
    });
    var from = Object.keys(ips);
    return (
      fmtRange(steps[0].ms, steps[steps.length - 1].ms) +
      ", " +
      plural(steps.length, "step") +
      (from.length === 1
        ? " from " + from[0]
        : from.length
          ? " from " + from.length + " addresses"
          : "") +
      (reads ? ", including " + plural(reads, "data read") : "")
    );
  }

  var alarmDrawn = 0;
  function renderAlarm() {
    var box = $("alarm"),
      found = takeovers(),
      many = found.length > 1;
    box.textContent = "";
    box.hidden = !found.length;
    // one panel: a single takeover reads as a sentence, several get a heading and a row each
    box.classList.toggle("many", many);
    box.classList.toggle("draw", alarmDrawn !== state.stats.ver); // the line draws itself once per import
    alarmDrawn = state.stats.ver;
    if (many)
      box.appendChild(h("p", { class: "count", text: found.length + " likely account takeovers" }));
    found.slice(0, ALARMS).forEach(function (t, i) {
      var id = String(t.f.chain),
        who = TL.identityOf(t.steps[0]),
        on = state.pivots.chain === id,
        open = !many || (state.openPath[id] === undefined ? i === 0 : state.openPath[id]),
        path = pathList(t.steps, id),
        show = h("button", {
          type: "button",
          class: "show bare",
          text: on ? "Show all events" : "Show the " + plural(t.steps.length, "step"),
          "data-chain": id,
        }),
        title = h("strong", { text: "Likely account takeover by " + who });
      if (many) {
        show.setAttribute("aria-label", show.textContent + ", " + who);
        title = h("button", { type: "button", class: "toggle bare", text: who, "data-path": id });
        title.setAttribute("aria-expanded", String(open));
        title.setAttribute("aria-controls", "path-" + id);
      }
      path.id = "path-" + id;
      path.hidden = !open;
      box.appendChild(
        h("div", { class: "case" }, [
          h("div", { class: "alarm" }, [
            h("div", {}, [title, h("span", { text: describeSteps(t.steps) })]),
            show,
          ]),
          path,
          open ? todoBox(t, id) : "",
        ]),
      );
    });
    if (found.length > ALARMS)
      box.appendChild(
        h("p", {
          class: "rest",
          text: "and " + (found.length - ALARMS) + " more. Sort by risk to see them all.",
        }),
      );
  }

  function copyBtn(text) {
    var b = h("button", {
      type: "button",
      class: "copy bare",
      text: "Copy",
      "aria-label": "Copy command",
    });
    b.addEventListener("click", function () {
      function said(ok) {
        b.textContent = ok ? "Copied" : "Select it to copy";
        setTimeout(function () {
          b.textContent = "Copy";
        }, 2000);
      }
      if (!navigator.clipboard) return said(false);
      navigator.clipboard.writeText(text).then(
        function () {
          said(true);
        },
        function () {
          said(false);
        },
      );
    });
    return b;
  }

  function commands(x) {
    var out = x.cmds.map(function (c) {
      return h("div", { class: "cmd" }, [h("code", { text: c }), copyBtn(c)]);
    });
    if (x.left)
      out.push(
        h("p", {
          class: "muted",
          text: "One command is left out, because a name it needs is missing from the log or is not safe to paste. Do that step in the console.",
        }),
      );
    return out;
  }

  function nowIso() {
    return new Date().toISOString().replace(/\.\d+Z$/, "Z");
  }

  var PLAN_STEPS = 200;
  /* Fills t.todo for each takeover, then calls fn. */
  function withPlans(list, fn) {
    var left = list.length;
    if (!left) return fn();
    list.forEach(function (t) {
      withRecords(t.steps.slice(0, PLAN_STEPS), function (records) {
        t.todo = INC.plan(records, nowIso());
        if (!--left) fn();
      });
    });
  }

  function todoBox(t, id) {
    var box = h("details", { class: "todo" }, [h("summary", { text: "What to do now" })]);
    box.dataset.todo = id;
    box.open = !!state.openTodo[id];
    box.addEventListener("toggle", function () {
      if (state.openTodo[id] === box.open) return;
      state.openTodo[id] = box.open;
      if (box.open) fill();
    });

    function fill() {
      if (!t.todo) {
        withPlans([t], fill);
        return;
      }
      if (box.querySelector("ol")) return;
      box.appendChild(
        h("p", {
          text: "TrailLens cannot run anything. Save the evidence first, read each command, then run it with an identity you trust.",
        }),
      );
      box.appendChild(
        h(
          "ol",
          {},
          t.todo.map(function (x) {
            var key = id + " " + x.id,
              cb = h("input", { type: "checkbox", id: "todo-" + id + "-" + x.id });
            cb.checked = !!state.done[key];
            cb.addEventListener("change", function () {
              state.done[key] = cb.checked;
            });
            return h(
              "li",
              {},
              [
                cb,
                h("label", { for: cb.id, text: x.title }),
                h("p", { text: x.notes.join(" ") }),
              ].concat(commands(x)),
            );
          }),
        ),
      );
    }
    if (box.open) fill();
    return box;
  }

  /* On the empty Import screen: the synthetic sample, run through the real rules, so the example is never out of date. */
  function renderExample() {
    var records = JSON.parse(window.TRAILLENS_SAMPLE).Records,
      events = TL.analyze(records, RULES, {}),
      res = TL.correlate(events, RULES, "findings"),
      hit = res.hits.filter(function (x) {
        return isSequence(x.f.rule_id);
      })[0],
      box = $("example-body");
    if (!hit) return;
    var steps = inOrder(res.chains[hit.f.chain]);
    box.appendChild(
      h("div", { class: "alarm-card" }, [
        h("strong", { text: "Likely account takeover by " + TL.identityOf(steps[0]) }),
        h("span", { text: describeSteps(steps) }),
        pathList(steps),
      ]),
    );
    var others = events.filter(function (e) {
      return e.findings.length && !e.error && steps.indexOf(e) < 0;
    });
    others.sort(function (a, b) {
      return TL.RANK[b.findings[0].severity] - TL.RANK[a.findings[0].severity];
    });
    box.appendChild(
      h(
        "ul",
        { class: "example-rows" },
        others.slice(0, 3).map(function (e) {
          return h("li", {}, [badge(e.findings[0].severity), h("span", { text: sentence(e) })]);
        }),
      ),
    );
  }

  function showChain(id) {
    clearFilters();
    setPivot("chain", id);
  }
  $("alarm").addEventListener("click", function (e) {
    var b = e.target.closest("button");
    if (!b || b.closest(".todo")) return;
    var id = b.dataset.chain;
    if (b.dataset.path !== undefined) {
      id = b.dataset.path;
      state.openPath[id] = b.getAttribute("aria-expanded") !== "true";
      renderAlarm();
      $("alarm")
        .querySelector('button[data-path="' + id + '"]')
        .focus();
      return;
    }
    if (b.dataset.k !== undefined) {
      // a step: show the sequence, and open that event
      showChain(id);
      var i = state.rows.indexOf(state.byK[Number(b.dataset.k)]);
      openDrawer(i, document.querySelector('#tl tr[data-i="' + i + '"] button.open'));
      return;
    }
    if (state.pivots.chain === id) {
      delete state.pivots.chain;
      $("risky").checked = true;
      state.shown = PAGE;
      renderTimeline();
    } else showChain(id);
    var again = $("alarm").querySelector('button.show[data-chain="' + id + '"]');
    if (again) again.focus();
  });

  /* ----- activity strip: one lane per severity, so height on the page says how serious it was, not only colour ----- */
  var SVGNS = "http://www.w3.org/2000/svg",
    LANE = 15,
    BINS = 100,
    MINUTE = 60000,
    HOUR = 60 * MINUTE,
    DAY = 24 * HOUR;
  var STEPS = [1, 2, 5, 10, 15, 30]
    .map(function (m) {
      return m * MINUTE;
    })
    .concat(
      [1, 2, 3, 6, 12].map(function (x) {
        return x * HOUR;
      }),
      [1, 2, 7, 14, 30, 60, 90, 180, 365].map(function (x) {
        return x * DAY;
      }),
    );

  function svgEl(tag, attrs) {
    var el = document.createElementNS(SVGNS, tag);
    Object.keys(attrs).forEach(function (k) {
      el.setAttribute(k, String(attrs[k]));
    });
    return el;
  }

  function utcMinute(ms) {
    return new Date(ms).toISOString().replace("T", " ").slice(0, 16) + " UTC";
  }

  /* Round times between t0 and t1, at most max of them. */
  function ticks(t0, t1, max) {
    var step = STEPS.filter(function (s) {
      return (t1 - t0) / s <= max;
    })[0];
    if (!step) step = Math.ceil((t1 - t0) / max / (365 * DAY)) * 365 * DAY;
    var out = [],
      shift = state.local ? new Date(t0).getTimezoneOffset() * MINUTE : 0,
      t = Math.ceil((t0 - shift) / step) * step + shift;
    for (; t <= t1; t += step) out.push(t);
    return { at: out, step: step };
  }

  function tickText(ms, step, first) {
    var tz = state.local ? undefined : "UTC",
      d = new Date(ms),
      day = d.toLocaleString("en-GB", { day: "numeric", month: "short", timeZone: tz });
    if (step >= 60 * DAY)
      return d.toLocaleString("en-GB", { month: "short", year: "numeric", timeZone: tz });
    if (step >= DAY) return day;
    var clock = d.toLocaleString("en-GB", { hour: "2-digit", minute: "2-digit", timeZone: tz });
    return clock === "00:00" ? day : first ? day + ", " + clock : clock;
  }

  function renderActivity() {
    var evs = state.base,
      card = $("activity-card"),
      svg = $("activity"),
      axis = $("axis"),
      names = $("lanes");
    svg.textContent = axis.textContent = names.textContent = "";
    card.hidden = state.events.length < 2 || !(state.stats.t1 > state.stats.t0);
    if (card.hidden) return;
    var t0 = state.stats.t0,
      t1 = state.stats.t1,
      N = BINS,
      W = 1000,
      span = t1 - t0,
      total = new Array(N).fill(0),
      lanes = SEV_ORDER.filter(function (s) {
        return state.stats.sev[s];
      }),
      bins = {};
    lanes.forEach(function (s) {
      bins[s] = new Array(N).fill(0);
      names.appendChild(h("span", { text: sevName(s) }));
    });
    evs.forEach(function (e) {
      if (isNaN(e.ms)) return;
      var i = Math.min(N - 1, Math.floor(((e.ms - t0) / span) * N));
      total[i]++;
      bins[e.top][i]++;
    });
    var H = lanes.length * LANE;
    svg.setAttribute("viewBox", "0 0 " + W + " " + H);
    svg.style.height = H + "px";

    var marks = ticks(t0, t1, Math.max(2, Math.floor((card.clientWidth - 80) / 90)));
    marks.at.forEach(function (t, i) {
      var pos = (t - t0) / span,
        label = h("span", { text: tickText(t, marks.step, i === 0) });
      svg.appendChild(svgEl("line", { x1: pos * W, x2: pos * W, y1: 0, y2: H, class: "tick" }));
      label.style.left = pos * 100 + "%";
      if (pos < 0.03) label.className = "from";
      if (pos > 0.97) label.className = "to";
      axis.appendChild(label);
    });
    lanes.forEach(function (s, row) {
      var max = Math.max.apply(null, bins[s]);
      bins[s].forEach(function (n, i) {
        if (!n) return;
        var hgt = Math.max(5, Math.sqrt(n / max) * (LANE - 3)),
          r = svgEl("rect", {
            x: (i * W) / N + 1,
            y: (row + 1) * LANE - hgt - 1,
            width: W / N - 2,
            height: hgt,
            class: "mark " + s,
          }),
          tip = svgEl("title", {});
        tip.textContent =
          sevName(s) +
          ": " +
          plural(n, "event") +
          " around " +
          utcMinute(t0 + (span * (i + 0.5)) / N);
        r.appendChild(tip);
        svg.appendChild(r);
      });
      svg.appendChild(
        svgEl("line", {
          x1: 0,
          x2: W,
          y1: (row + 1) * LANE - 0.5,
          y2: (row + 1) * LANE - 0.5,
          class: "lane",
        }),
      );
    });
    drawRange(state.range);
    var most = Math.max.apply(null, total),
      busiest = total.indexOf(most),
      tie = total.lastIndexOf(most) !== busiest;
    svg.setAttribute(
      "aria-label",
      "Activity over time, " +
        plural(evs.length, "event") +
        (evs.length < state.events.length ? " after filters" : "") +
        " from " +
        utcMinute(t0) +
        " to " +
        utcMinute(t1) +
        ". " +
        (tie ? "First peak" : "Busiest") +
        " around " +
        utcMinute(t0 + (span * (busiest + 0.5)) / N) +
        ".",
    );
  }
  /* ----- picking a time range on the chart. The "Time range" button does the same without a mouse ----- */
  function drawRange(r) {
    var svg = $("activity"),
      box = svg.viewBox.baseVal,
      t0 = state.stats.t0,
      span = state.stats.t1 - t0;
    svg.querySelectorAll(".shade").forEach(function (x) {
      x.remove();
    });
    if (!r) return;
    var a = Math.max(0, ((r[0] - t0) / span) * box.width),
      b = Math.min(box.width, ((r[1] - t0) / span) * box.width);
    [
      [0, a],
      [b, box.width],
    ].forEach(function (p) {
      if (p[1] > p[0])
        svg.appendChild(
          svgEl("rect", { x: p[0], y: 0, width: p[1] - p[0], height: box.height, class: "shade" }),
        );
    });
  }

  function setRange(r) {
    state.range = r;
    state.shown = PAGE;
    renderTimeline();
  }

  (function () {
    var svg = $("activity"),
      from = null;
    function timeAt(e) {
      var box = svg.getBoundingClientRect(),
        p = Math.min(1, Math.max(0, (e.clientX - box.left) / box.width));
      return state.stats.t0 + p * (state.stats.t1 - state.stats.t0);
    }
    svg.addEventListener("pointerdown", function (e) {
      if (e.button) return;
      from = { x: e.clientX, t: timeAt(e) };
      svg.setPointerCapture(e.pointerId);
    });
    svg.addEventListener("pointermove", function (e) {
      if (from && Math.abs(e.clientX - from.x) > 3) {
        var t = timeAt(e);
        drawRange([Math.min(from.t, t), Math.max(from.t, t)]);
      }
    });
    svg.addEventListener("pointercancel", function () {
      from = null;
      drawRange(state.range);
    });
    svg.addEventListener("pointerup", function (e) {
      if (!from) return;
      var a = from.t,
        b = timeAt(e),
        moved = Math.abs(e.clientX - from.x) > 3;
      from = null;
      if (moved) return setRange([Math.min(a, b), Math.max(a, b)]);
      // a click picks one slice, or clears the range when that slice is empty
      var t0 = state.stats.t0,
        slice = (state.stats.t1 - t0) / BINS,
        i = Math.min(BINS - 1, Math.floor((a - t0) / slice)),
        r = [t0 + i * slice, t0 + (i + 1) * slice];
      setRange(
        state.base.some(function (x) {
          return x.ms >= r[0] && x.ms <= r[1];
        })
          ? r
          : null,
      );
    });
  })();

  function toInput(ms) {
    var d = new Date(ms - (state.local ? new Date(ms).getTimezoneOffset() * MINUTE : 0));
    return d.toISOString().slice(0, 19);
  }
  function openTimeForm(on) {
    $("time-form").hidden = !on;
    $("time-msg").textContent = "";
    if (!on) return $("time-btn").focus();
    var r = state.range || [state.stats.t0, state.stats.t1];
    $("time-from").value = isFinite(r[0]) ? toInput(r[0]) : "";
    $("time-to").value = isFinite(r[1]) ? toInput(r[1]) : "";
    $("time-zone").textContent = state.local ? "your time" : "UTC";
    $("time-from").focus();
  }
  $("time-btn").addEventListener("click", function () {
    openTimeForm($("time-form").hidden);
  });
  $("time-cancel").addEventListener("click", function () {
    openTimeForm(false);
  });
  $("time-form").addEventListener("submit", function (e) {
    e.preventDefault();
    var z = state.local ? "" : "Z",
      a = Date.parse($("time-from").value + z),
      b = Date.parse($("time-to").value + z);
    if (isNaN(a) || isNaN(b) || b < a) {
      $("time-msg").textContent = "Choose a start and an end, with the end after the start.";
      return;
    }
    openTimeForm(false);
    setRange([a, b + 999]);
  });

  var resizing = null;
  window.addEventListener("resize", function () {
    clearTimeout(resizing);
    resizing = setTimeout(function () {
      if (!$("tab-timeline").hidden && state.events.length) renderActivity();
    }, 150);
  });

  function renderActiveFilters() {
    var box = $("active-filters");
    box.textContent = "";
    Object.keys(state.pivots).forEach(function (k) {
      var v = state.pivots[k],
        label = k === "chain" ? plural(state.chains[v].size, "event") : v;
      if (k === "rule") {
        var r = allRules().filter(function (x) {
          return x.id === v;
        })[0];
        if (r) label = v + " " + r.name;
      }
      var x = h("button", { type: "button", class: "x bare", text: "\u00d7" });
      x.setAttribute("aria-label", "Remove filter " + PIVOT_LABEL[k] + " " + label);
      x.dataset.rm = k;
      box.appendChild(h("span", { class: "afilter" }, [PIVOT_LABEL[k] + ": " + label, x]));
    });
    if (state.range) {
      var off = h("button", {
        type: "button",
        class: "x bare",
        text: "\u00d7",
        "data-rm": "range",
      });
      off.setAttribute("aria-label", "Remove filter Time");
      box.appendChild(
        h("span", { class: "afilter" }, ["Time: " + fmtRange(state.range[0], state.range[1]), off]),
      );
    }
  }

  function rowFor(e, i, prev) {
    var top = topOf(e),
      tr = h("tr");
    if (e.findings.length) tr.dataset.sev = top;
    tr.dataset.i = String(i);
    var tcell = h("td", { class: "time", text: fmtTime(e.time) });
    if (state.sortKey === "time" && prev !== null) {
      var diff = Math.abs(e.ms - prev.ms);
      if (!isNaN(diff))
        tcell.appendChild(
          h("span", {
            class: "gap",
            title: "Time since the previous row",
            text: (state.sortDir > 0 ? "+" : "\u2212") + fmtGap(diff),
          }),
        );
    }
    tr.appendChild(tcell);
    tr.appendChild(h("td", { class: "risk" }, [badge(top)]));

    var open = h("button", { type: "button", class: "open bare", text: sentence(e) });
    open.setAttribute("aria-label", "Open details: " + sentence(e));
    var what = h("td", { class: "what" }, [open]);
    if (e.findings.length > 1) {
      var n = e.findings.length - 1,
        listId = "more-" + e.k;
      var more = h("button", {
        type: "button",
        class: "morebtn bare",
        text: "+" + n + " more rule" + (n > 1 ? "s" : ""),
      });
      more.setAttribute("aria-expanded", String(!!state.expanded.has(e.k)));
      more.setAttribute("aria-controls", listId);
      var ul = h("ul", { class: "more-rules", id: listId });
      ul.hidden = !state.expanded.has(e.k);
      e.findings.slice(1).forEach(function (f) {
        ul.appendChild(
          h("li", {}, [
            badge(f.severity),
            h("strong", { class: "mr-id", text: f.rule_id }),
            h("span", { text: f.name + ". " + f.explanation }),
          ]),
        );
      });
      more.addEventListener("click", function (ev) {
        ev.stopPropagation();
        var on = ul.hidden;
        ul.hidden = !on;
        if (on) state.expanded.add(e.k);
        else state.expanded.delete(e.k);
        more.setAttribute("aria-expanded", String(on));
      });
    }
    var sub = h("span", { class: "sub" }, [e.action]);
    if (e.resource) {
      sub.appendChild(h("span", { class: "sep", text: "\u00b7" }));
      sub.appendChild(pivotBtn("resource", e.resource));
    }
    if (e.source_ip) {
      sub.appendChild(h("span", { class: "sep", text: "\u00b7" }));
      sub.appendChild(pivotBtn("source_ip", e.source_ip));
      if (e.label) sub.appendChild(h("span", { class: "net", text: e.label }));
    }
    if (e.error) sub.appendChild(h("span", { class: "tag-failed", text: "failed" }));
    if (e.quieted.length)
      sub.appendChild(
        h("span", {
          class: "tag-quiet",
          title: e.quieted
            .map(function (f) {
              return f.rule_id + " " + f.name;
            })
            .join(", "),
          text: plural(e.quieted.length, "flag") + " quieted",
        }),
      );
    what.appendChild(sub);
    if (more) {
      sub.appendChild(more);
      what.appendChild(ul);
    }
    tr.appendChild(what);
    // the sentence has the full name; here the person or role is enough
    var who = pivotBtn("who", TL.identityOf(e));
    who.title = e.actor;
    tr.appendChild(h("td", { class: "actor" }, [who]));
    return tr;
  }

  function appendRows(from, to) {
    var frag = document.createDocumentFragment(),
      rows = state.rows;
    for (var i = from; i < Math.min(to, rows.length); i++)
      frag.appendChild(rowFor(rows[i], i, i ? rows[i - 1] : null));
    document.querySelector("#tl tbody").appendChild(frag);
  }

  function renderSummary() {
    var rows = state.rows,
      st = state.stats;
    $("summary").textContent = state.events.length
      ? "Showing " +
        Math.min(rows.length, state.shown).toLocaleString("en") +
        " of " +
        rows.length.toLocaleString("en") +
        " matching events. " +
        state.events.length.toLocaleString("en") +
        " loaded, " +
        st.flagged.toLocaleString("en") +
        " flagged."
      : "No events loaded yet.";
    $("more").hidden = rows.length <= state.shown;
    $("more").textContent =
      "Show " +
      Math.min(PAGE, Math.max(0, rows.length - state.shown)) +
      " more (" +
      Math.max(0, rows.length - state.shown).toLocaleString("en") +
      " left)";
  }

  var drawnStats = "";
  function renderTimeline() {
    var rows = (state.rows = visible()),
      st = state.stats;
    document.querySelector("#tl tbody").textContent = "";
    appendRows(0, state.shown);
    renderSummary();
    $("quiet-note").hidden = !st.quieted;
    $("quiet-count").textContent =
      plural(st.quieted, "flag") +
      " on " +
      plural(st.quietEvents, "event") +
      " hidden by your quiet settings.";
    $("show-quiet").checked = state.showQuiet;
    renderTactics();
    $("tznote").textContent = state.local
      ? "Times are shown in your local time zone (" +
        (Intl.DateTimeFormat().resolvedOptions().timeZone || "local") +
        "). AWS records UTC."
      : "Times are UTC, as AWS recorded them. Gaps show the time since the previous row.";
    var empty = $("empty");
    empty.hidden = rows.length > 0;
    document.getElementById("tl").hidden = rows.length === 0;
    if (!rows.length) {
      $("empty-msg").textContent = state.events.length
        ? "No events match the current filters."
        : "No events loaded. Import a file on the Import tab.";
      $("clear-filters").hidden = !state.events.length;
    }
    document.querySelectorAll("#tl th").forEach(function (th) {
      if (th.dataset.sort === state.sortKey)
        th.setAttribute("aria-sort", state.sortDir > 0 ? "ascending" : "descending");
      else th.removeAttribute("aria-sort");
    });
    var sv = state.sortKey + ":" + state.sortDir;
    if ($("sortsel").querySelector('option[value="' + sv + '"]')) $("sortsel").value = sv;
    var drawn = st.ver + (state.local ? " local" : "");
    if (drawnStats !== drawn) {
      renderStats();
      drawnStats = drawn;
    }
    renderActivity();
    renderAlarm();
    renderChips();
    renderActiveFilters();
    renderViews();
  }

  function tacticName(t) {
    return t
      .split("-")
      .map(function (w) {
        return w === "and" ? w : w[0].toUpperCase() + w.slice(1);
      })
      .join(" ");
  }

  function renderTactics() {
    var sel = $("tactic"),
      counts = state.stats.tactics;
    sel.textContent = "";
    sel.appendChild(h("option", { value: "", text: "All tactics" }));
    TL.TACTICS.forEach(function (t) {
      if (counts[t] || t === state.tactic)
        sel.appendChild(
          h("option", {
            value: t,
            text: tacticName(t) + " (" + (counts[t] || 0).toLocaleString("en") + ")",
          }),
        );
    });
    sel.value = state.tactic;
  }

  /* ----- saved views ----- */
  function saveViews() {
    lsSet("traillens.views", JSON.stringify(state.views));
  }

  function renderViews() {
    var sel = $("view"),
      was = sel.value;
    sel.textContent = "";
    sel.appendChild(h("option", { value: "", text: "Saved views" }));
    state.views.forEach(function (v, i) {
      sel.appendChild(h("option", { value: String(i), text: v.name }));
    });
    sel.value = state.views[Number(was)] && was !== "" ? was : "";
    $("view-del").hidden = sel.value === "";
    $("view-label").hidden = !state.views.length;
  }
  $("view").addEventListener("change", function () {
    var v = state.views[Number($("view").value)];
    $("view-del").hidden = $("view").value === "";
    if ($("view").value === "" || !v) return;
    var f = v.f;
    $("q").value = String(f.q || "");
    $("risky").checked = !!f.risky;
    state.sevSel = {};
    (f.sev || []).forEach(function (x) {
      if (SEV_ORDER.indexOf(x) >= 0) state.sevSel[x] = true;
    });
    state.pivots = {};
    Object.keys(PIVOT_LABEL).forEach(function (k) {
      if (k !== "chain" && f.pivots && typeof f.pivots[k] === "string")
        state.pivots[k] = f.pivots[k];
    });
    state.tactic = TL.TACTICS.indexOf(f.tactic) >= 0 ? f.tactic : "";
    state.showQuiet = !!f.quiet;
    if (["time", "risk", "actor", "action"].indexOf(f.sort) >= 0) {
      state.sortKey = f.sort;
      state.sortDir = f.dir === -1 ? -1 : 1;
    }
    state.shown = PAGE;
    renderTimeline();
  });
  $("view-save").addEventListener("click", function () {
    $("view-form").hidden = false;
    $("view-name").focus();
  });
  $("view-cancel").addEventListener("click", function () {
    $("view-form").hidden = true;
    $("view-save").focus();
  });
  $("view-form").addEventListener("submit", function (e) {
    e.preventDefault();
    var name = $("view-name").value.trim();
    if (!name) {
      $("view-name").focus();
      return;
    }
    var v = {
      name: name,
      f: {
        q: $("q").value,
        risky: $("risky").checked,
        sev: Object.keys(state.sevSel),
        pivots: state.pivots,
        tactic: state.tactic,
        quiet: state.showQuiet,
        sort: state.sortKey,
        dir: state.sortDir,
      },
    };
    v = JSON.parse(JSON.stringify(v));
    delete v.f.pivots.chain; // a sequence belongs to the loaded data
    var at = state.views
      .map(function (x) {
        return x.name;
      })
      .indexOf(name);
    if (at >= 0) state.views[at] = v;
    else at = state.views.push(v) - 1;
    saveViews();
    renderViews();
    $("view").value = String(at);
    $("view-del").hidden = false;
    $("view-name").value = "";
    $("view-form").hidden = true;
    $("view").focus();
  });
  $("view-del").addEventListener("click", function () {
    state.views.splice(Number($("view").value), 1);
    $("view").value = "";
    saveViews();
    renderViews();
    $("view").focus();
  });

  function clearFilters() {
    state.sevSel = {};
    state.pivots = {};
    state.tactic = "";
    state.range = null;
    $("q").value = "";
    $("risky").checked = false;
  }

  function resetFilters() {
    clearFilters();
    state.shown = PAGE;
    renderTimeline();
  }

  function setPivot(k, v) {
    if (k === "who") {
      state.who = v;
      showTab("actor");
      window.scrollTo(0, 0);
      $("actor-body").querySelector("h2").focus({ preventScroll: true });
      return;
    }
    state.pivots[k] = v;
    state.shown = PAGE;
    showTab("timeline");
  }

  // On very large lists wait for a pause in typing instead of filtering on every key.
  var typing = null;
  $("q").addEventListener("input", function () {
    clearTimeout(typing);
    state.shown = PAGE;
    if (state.events.length > 50000) typing = setTimeout(renderTimeline, 250);
    else renderTimeline();
  });
  $("risky").addEventListener("input", function () {
    state.shown = PAGE;
    renderTimeline();
  });
  $("tactic").addEventListener("change", function () {
    state.tactic = $("tactic").value;
    state.shown = PAGE;
    renderTimeline();
  });
  $("show-quiet").addEventListener("change", function () {
    state.showQuiet = $("show-quiet").checked;
    state.shown = PAGE;
    renderTimeline();
  });
  $("local").addEventListener("change", function () {
    state.local = $("local").checked;
    renderTimeline();
  });
  $("more").addEventListener("click", function () {
    var from = state.shown;
    state.shown += PAGE;
    appendRows(from, state.shown);
    renderSummary();
    var first = document.querySelector('#tl tbody tr[data-i="' + from + '"] button.open');
    if (first) first.focus();
  });
  $("clear-filters").addEventListener("click", resetFilters);
  $("filters-btn").addEventListener("click", function () {
    var on = $("filters").classList.toggle("open");
    $("filters-btn").setAttribute("aria-expanded", String(on));
  });
  $("chips").addEventListener("click", function (e) {
    var b = e.target.closest("button[data-sev]");
    if (!b) return;
    if (state.sevSel[b.dataset.sev]) delete state.sevSel[b.dataset.sev];
    else state.sevSel[b.dataset.sev] = true;
    if (state.sevSel.none) $("risky").checked = false; // otherwise the two would cancel out
    state.shown = PAGE;
    renderTimeline();
    var again = document.querySelector('#chips button[data-sev="' + b.dataset.sev + '"]');
    if (again) again.focus();
  });
  $("active-filters").addEventListener("click", function (e) {
    var b = e.target.closest("button[data-rm]");
    if (!b) return;
    if (b.dataset.rm === "range") state.range = null;
    else delete state.pivots[b.dataset.rm];
    state.shown = PAGE;
    renderTimeline();
  });

  function setSort(k, d) {
    state.sortKey = k;
    state.sortDir = d;
    renderTimeline();
  }
  document.querySelector("#tl thead").addEventListener("click", function (e) {
    var b = e.target.closest("button[data-sort]");
    if (!b) return;
    var k = b.dataset.sort;
    if (state.sortKey === k) setSort(k, -state.sortDir);
    else setSort(k, k === "risk" ? -1 : 1);
  });
  $("sortsel").addEventListener("change", function () {
    var p = $("sortsel").value.split(":");
    setSort(p[0], Number(p[1]));
  });
  document.querySelector("#tl tbody").addEventListener("click", function (e) {
    var pv = e.target.closest("button.pivot");
    if (pv) {
      setPivot(pv.dataset.pk, pv.dataset.pv);
      return;
    }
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
    var body = $("d-body");
    body.textContent = "";
    var top = ev.findings[0],
      topRule = top && ruleById(top.rule_id);
    // what happened, who and where, why it matters, what to do; the raw fields come last, folded
    body.appendChild(
      h("p", { class: "lead" }, [badge(ev.top), " ", h("strong", { text: sentence(ev) })]),
    );
    var line = h("p", { class: "muted facts" }, [
      fmtTime(ev.time) + ", by ",
      pivotBtn("who", TL.identityOf(ev)),
    ]);
    if (ev.source_ip) {
      line.appendChild(document.createTextNode(" from "));
      line.appendChild(pivotBtn("source_ip", ev.source_ip));
      if (ev.label) line.appendChild(document.createTextNode(" (" + ev.label + ")"));
    }
    if (ev.resource) {
      line.appendChild(document.createTextNode(" on "));
      line.appendChild(pivotBtn("resource", ev.resource));
    }
    body.appendChild(line);
    if (topRule && topRule.why) body.appendChild(h("p", { text: topRule.why }));
    if (ev.error) body.appendChild(h("p", { text: "This call failed: " + ev.error }));
    var advice = h("div", { id: "d-todo" });
    body.appendChild(advice);
    if (ev.findings.length && !ev.error)
      withRecords([ev], function (recs) {
        if (advice.isConnected) fillAdvice(advice, recs[0]);
      });
    if (!ev.findings.length) body.appendChild(h("h3", { text: "No rules matched" }));
    else
      body.appendChild(
        h("h3", { text: ev.findings.length > 1 ? "Rules that matched" : "Rule that matched" }),
      );
    ev.findings.forEach(function (f) {
      var box = h("div", { class: "finding" }, [
        badge(f.severity),
        h("strong", { text: " " + f.rule_id + " " + f.name }),
      ]);
      box.dataset.sev = f.severity;
      var r = ruleById(f.rule_id);
      if (f !== top) box.appendChild(h("p", { text: f.explanation }));
      if (f !== top && r && r.why) box.appendChild(h("p", { text: r.why }));
      if (r && r.attack && r.attack.length)
        box.appendChild(h("p", { class: "muted", text: "ATT&CK: " + attackText(r) }));
      if (f.chain !== undefined) {
        var steps = inOrder(state.chains[f.chain]),
          LIMIT = 15;
        box.appendChild(h("p", { class: "muted", text: "Events in this sequence:" }));
        box.appendChild(
          h(
            "ol",
            { class: "chain" },
            steps.slice(0, LIMIT).map(function (x) {
              return h("li", {
                text:
                  fmtTime(x.time) +
                  "  " +
                  x.actor +
                  " ran " +
                  x.action +
                  (x.resource ? " on " + x.resource : ""),
              });
            }),
          ),
        );
        if (steps.length > LIMIT)
          box.appendChild(
            h("p", { class: "muted", text: "and " + (steps.length - LIMIT) + " more" }),
          );
        box.appendChild(
          h("button", {
            type: "button",
            text: "Show these on the Timeline",
            "data-chain": String(f.chain),
          }),
        );
      }
      (f.accounts || []).forEach(function (a) {
        box.appendChild(
          h("button", { type: "button", text: "Trust account " + a, "data-trust": a }),
        );
      });
      if (f.severity !== "critical") {
        // critical flags can only be quieted from the Rules screen, on purpose
        var qb = h("button", { type: "button", text: "Quiet this rule for " + ev.actor });
        qb.dataset.quiet = f.rule_id;
        box.appendChild(qb);
      }
      body.appendChild(box);
    });
    ev.quieted.forEach(function (f) {
      body.appendChild(
        h("p", { class: "muted" }, [
          "Quieted: ",
          h("strong", { text: f.rule_id + " " + f.name }),
          ". " + f.explanation,
        ]),
      );
    });
    var dl = h("dl");
    [
      ["Time", fmtTime(ev.time)],
      ["Actor", ev.actor + " (" + ev.actor_type + ")"],
      ["Access key", ev.access_key || "(none)"],
      ["Source IP", ev.source_ip || "(none)"],
      ["Service", ev.source],
      ["Region", ev.region],
      ["Resource", ev.resource || "(unspecified)"],
      ["Read-only", ev.read_only ? "yes" : "no"],
      ["Error", ev.error || "none"],
      ["Event ID", ev.id],
    ].forEach(function (p) {
      dl.appendChild(h("dt", { text: p[0] }));
      dl.appendChild(h("dd", { text: p[1] }));
    });
    body.appendChild(h("details", { id: "d-fields" }, [h("summary", { text: "All fields" }), dl]));
    body.appendChild(
      h("details", { id: "d-json" }, [
        h("summary", { text: "Raw JSON" }),
        h("pre", { id: "d-raw", "data-k": String(ev.k), text: "Loading..." }),
      ]),
    );
    host.send({ op: "raw", k: ev.k });
    $("d-prev").disabled = i === 0;
    $("d-next").disabled = i >= state.rows.length - 1;
    if (!dlg.open) {
      document.body.classList.add("locked");
      dlg.showModal();
    }
    $("d-body").scrollTop = 0;
    dlg.scrollTop = 0;
  }
  function fillAdvice(box, rec) {
    var fix = INC.fix(rec),
      stop = INC.block(rec, nowIso());
    box.appendChild(h("h3", { text: "What to do" }));
    box.appendChild(
      h("p", {
        text:
          "Ask whoever did this whether it was planned." +
          (fix ? " If it was not: " + fix.note[0].toLowerCase() + fix.note.slice(1) : ""),
      }),
    );
    if (fix)
      commands(fix).forEach(function (x) {
        box.appendChild(x);
      });
    box.appendChild(
      h(
        "details",
        {},
        [
          h("summary", { text: "It was not them: block this identity" }),
          h("p", { text: stop.note }),
        ].concat(commands(stop)),
      ),
    );
  }

  $("d-close").addEventListener("click", function () {
    dlg.close();
  });
  $("d-prev").addEventListener("click", function () {
    openDrawer(state.drawerIdx - 1);
  });
  $("d-next").addEventListener("click", function () {
    openDrawer(state.drawerIdx + 1);
  });
  dlg.addEventListener("click", function (e) {
    if (e.target === dlg) dlg.close();
  }); // backdrop click
  dlg.addEventListener("close", function () {
    document.body.classList.remove("locked");
    var t = state.lastFocus;
    // this event arrives a moment after closing: do not pull focus out of a box the person has moved to
    if (t && document.contains(t) && !document.activeElement.matches("input, select, textarea"))
      t.focus();
  });
  $("d-body").addEventListener("click", function (e) {
    var cb = e.target.closest("button[data-chain]");
    if (cb) {
      state.lastFocus = null;
      dlg.close();
      showChain(cb.dataset.chain);
      $("q").focus();
      return;
    }
    var tb = e.target.closest("button[data-trust]");
    if (tb) {
      trust(tb.dataset.trust);
      state.lastFocus = $("q");
      dlg.close();
      renderTimeline();
      return;
    }
    var qb = e.target.closest("button[data-quiet]");
    if (qb) {
      state.quiet.push({
        kind: "actor",
        value: state.rows[state.drawerIdx].actor,
        rule: qb.dataset.quiet,
        critical: false,
      });
      state.lastFocus = $("q");
      saveQuiet();
      refresh();
      dlg.close();
      renderTimeline();
      return;
    }
    var pv = e.target.closest("button.pivot");
    if (!pv) return;
    var k = pv.dataset.pk,
      v = pv.dataset.pv;
    state.lastFocus = null;
    dlg.close();
    setPivot(k, v);
  });

  /* ----- single-key shortcuts. They can be turned off: speech input users trigger them by accident ----- */
  var keysOn = lsGet("traillens.keys") !== "off";
  function markKeys() {
    document.body.classList.toggle("keys", keysOn);
    $("keys-toggle").textContent = keysOn ? "Turn shortcuts off" : "Turn shortcuts on";
  }
  $("keys-toggle").addEventListener("click", function () {
    keysOn = !keysOn;
    lsSet("traillens.keys", keysOn ? null : "off");
    markKeys();
  });
  markKeys();

  function moveRow(by) {
    var rows = document.querySelectorAll("#tl tbody tr"),
      here = document.activeElement.closest("#tl tbody tr"),
      at = here ? Number(here.dataset.i) + by : 0;
    if (at < 0 || !rows.length) return;
    if (at >= rows.length) {
      if (!$("more").hidden) $("more").click(); // it moves focus to the first new row
      return;
    }
    rows[at].querySelector("button.open").focus({ preventScroll: true });
    rows[at].scrollIntoView({ block: "nearest" });
  }

  document.addEventListener("keydown", function (e) {
    if (!keysOn || e.ctrlKey || e.metaKey || e.altKey || e.isComposing) return;
    if (e.target.closest("input:not([type=checkbox]):not([type=radio]), select, textarea")) return;
    var key = e.key.toLowerCase(),
      by = key === "j" ? 1 : key === "k" ? -1 : 0;
    if (dlg.open) {
      if (by) $(by > 0 ? "d-next" : "d-prev").click();
      return;
    }
    if (key === "/") {
      var onRules = !$("tab-rules").hidden;
      if (!onRules && $("tab-timeline").hidden) {
        if (!state.events.length) return;
        showTab("timeline");
      }
      e.preventDefault();
      $(onRules ? "find-rule" : "q").focus();
    } else if (by && !$("tab-timeline").hidden) {
      e.preventDefault();
      moveRow(by);
    }
  });

  /* ----- one identity: a person, a user or a role, with all its sessions ----- */
  var KIND = {
    Root: "Root account",
    IAMUser: "IAM user",
    AssumedRole: "Role",
    FederatedUser: "Federated user",
    AWSService: "AWS service",
  };
  var MADE = {
    CreateUser: "User",
    CreateRole: "Role",
    CreateAccessKey: "Access key for",
    UpdateAccessKey: "Access key for",
    CreateLoginProfile: "Password for",
    UpdateLoginProfile: "Password for",
    AssumeRole: "Used role",
  };
  var LIST = 8;

  /* Counts events by a key, and keeps when each was first and last seen. Busiest first. */
  function tally(events, keyOf) {
    var m = new Map();
    events.forEach(function (e) {
      var k = keyOf(e);
      if (!k) return;
      var x = m.get(k);
      if (!x) m.set(k, (x = { key: k, n: 0, first: e, last: e }));
      x.n++;
      x.last = e;
    });
    return Array.from(m.values()).sort(function (a, b) {
      return b.n - a.n;
    });
  }

  function seen(x) {
    var a = fmtDay(x.first.ms) + ", " + fmtClock(x.first.ms),
      b = fmtDay(x.last.ms) + ", " + fmtClock(x.last.ms);
    return plural(x.n, "event") + ", " + (a === b ? a : a + " to " + b);
  }

  function panel(title, items, empty) {
    var more = items.length - LIST;
    return h("section", {}, [
      h("h3", { text: title }),
      items.length
        ? h("ul", { class: "facts-list" }, items.slice(0, LIST))
        : h("p", { class: "muted", text: empty }),
      more > 0
        ? h("p", { class: "muted", text: "and " + more.toLocaleString("en") + " more" })
        : "",
    ]);
  }

  function renderActor() {
    var who = state.who,
      box = $("actor-body"),
      evs = state.events.filter(function (e) {
        return TL.identityOf(e) === who;
      });
    box.textContent = "";
    if (!evs.length) {
      box.appendChild(h("p", { text: "Nothing in the loaded data belongs to " + who + "." }));
      return;
    }
    var type = evs[0].actor_type,
      flagged = evs.filter(function (e) {
        return e.findings.length;
      }),
      kind =
        evs[0].actor.indexOf("AWSReservedSSO_") === 0
          ? "Signs in through IAM Identity Center"
          : KIND[type] || type,
      dated = evs.filter(function (e) {
        return !isNaN(e.ms);
      });
    var all = h("button", {
      type: "button",
      class: "primary",
      text:
        "Show " +
        (evs.length === 1 ? "this event" : "all " + plural(evs.length, "event")) +
        " on the Timeline",
    });
    all.addEventListener("click", function () {
      showIdentity(who);
    });
    box.appendChild(
      h("div", { class: "actor-head" }, [
        h("div", {}, [
          h("h2", { text: who, tabindex: "-1" }),
          h("p", {
            class: "muted",
            text:
              kind +
              ". " +
              plural(evs.length, "event") +
              ", " +
              flagged.length.toLocaleString("en") +
              " flagged" +
              (dated.length ? ", " + fmtRange(dated[0].ms, dated[dated.length - 1].ms) : "") +
              ".",
          }),
        ]),
        all,
      ]),
    );
    takeovers().forEach(function (t) {
      if (
        !t.steps.some(function (e) {
          return TL.identityOf(e) === who;
        })
      )
        return;
      var b = h("button", {
        type: "button",
        class: "show bare",
        text: "Show the " + plural(t.steps.length, "step"),
      });
      b.addEventListener("click", function () {
        showChain(String(t.f.chain));
        window.scrollTo(0, 0);
      });
      box.appendChild(
        h("div", { class: "alarm-card" }, [
          h("div", { class: "alarm" }, [
            h("div", {}, [
              h("strong", { text: "Part of a likely account takeover" }),
              h("span", { text: describeSteps(t.steps) }),
            ]),
            b,
          ]),
        ]),
      );
    });

    var risky = flagged
      .slice()
      .sort(function (a, b) {
        return TL.RANK[b.top] - TL.RANK[a.top] || a.ms - b.ms;
      })
      .map(function (e) {
        var b = h("button", { type: "button", class: "open bare", text: sentence(e) });
        b.addEventListener("click", function () {
          showIdentity(who);
          var i = state.rows.indexOf(e);
          openDrawer(i, document.querySelector('#tl tr[data-i="' + i + '"] button.open'));
        });
        return h("li", { class: "withbadge" }, [
          badge(e.top),
          h("div", {}, [b, h("small", { text: fmtTime(e.time) })]),
        ]);
      });

    var newNet = {};
    evs.forEach(function (e) {
      e.findings.forEach(function (f) {
        var r = ruleById(f.rule_id);
        if (r && r.correlate && r.correlate.type === "new_network") newNet[e.source_ip] = true;
      });
    });
    var nets = tally(evs, function (e) {
      return e.source_ip;
    }).map(function (x) {
      return h("li", {}, [
        h("div", {}, [
          pivotBtn("source_ip", x.key),
          x.first.label ? h("span", { class: "net", text: x.first.label }) : "",
          newNet[x.key] ? h("span", { class: "net new", text: "new for them" }) : "",
        ]),
        h("small", { text: seen(x) }),
      ]);
    });

    var keys = tally(evs, function (e) {
        return e.access_key;
      }),
      temp = keys.filter(function (x) {
        return !/^AKIA/.test(x.key);
      }),
      keyItems = keys
        .filter(function (x) {
          return /^AKIA/.test(x.key);
        })
        .map(function (x) {
          return h("li", {}, [
            h("code", { text: x.key }),
            h("small", { text: "Long-lived. " + seen(x) }),
          ]);
        });
    if (temp.length)
      keyItems.push(
        h("li", {}, [
          h("div", { text: plural(temp.length, "temporary session") }),
          h("small", { text: "These expire by themselves." }),
        ]),
      );

    var made = tally(
      evs.filter(function (e) {
        return MADE[e.action] && !e.error;
      }),
      function (e) {
        return MADE[e.action] + " " + (e.resource ? e.resource.split("/").pop() : who);
      },
    )
      .sort(function (a, b) {
        // what was flagged first, so the limit never hides it
        return (
          (b.first.findings.length ? 1 : 0) - (a.first.findings.length ? 1 : 0) ||
          a.first.ms - b.first.ms
        );
      })
      .map(function (x) {
        var name = x.first.resource ? x.first.resource.split("/").pop() : who,
          known = name !== who && state.stats.actors.has(name);
        return h("li", {}, [
          h("div", {}, [MADE[x.first.action] + " ", known ? pivotBtn("who", name) : name]),
          h("small", { text: seen(x) }),
        ]);
      });

    box.appendChild(
      h("div", { class: "actor-grid" }, [
        panel("Riskiest actions", risky, "Nothing they did was flagged."),
        h("div", {}, [
          panel("Where they work from", nets, "No addresses recorded."),
          panel("Access keys", keyItems, "The log does not say which keys were used."),
          panel("Users, keys and roles they made or used", made, "None in the loaded data."),
        ]),
      ]),
    );
  }

  function showIdentity(who) {
    clearFilters();
    state.pivots.who = who;
    state.shown = PAGE;
    showTab("timeline");
  }
  $("actor-body").addEventListener("click", function (e) {
    var pv = e.target.closest("button.pivot");
    if (!pv) return;
    if (pv.dataset.pk !== "who") clearFilters();
    setPivot(pv.dataset.pk, pv.dataset.pv);
  });
  $("actor-back").addEventListener("click", function () {
    showTab("timeline", true);
  });

  /* ----- quiet settings and network names ----- */
  function saveQuiet() {
    lsSet("traillens.quiet", JSON.stringify(state.quiet));
  }

  function saveAccounts() {
    lsSet("traillens.accounts", JSON.stringify(state.accounts));
  }

  function trust(id, name) {
    state.accounts = state.accounts
      .filter(function (a) {
        return a.id !== id;
      })
      .concat([{ id: id, name: name || "" }]);
    saveAccounts();
    refresh();
  }

  function saveNets() {
    lsSet("traillens.networks", JSON.stringify(state.nets));
  }

  function say(id, text, kind) {
    var m = $(id);
    m.textContent = text;
    m.className = kind || "";
    m.setAttribute("role", kind === "error" ? "alert" : "status");
  }

  function removable(ul, items, label, onRemove) {
    ul.textContent = "";
    items.forEach(function (it, i) {
      var b = h("button", { type: "button", text: "Remove", "aria-label": "Remove " + label(it) });
      b.addEventListener("click", function () {
        items.splice(i, 1);
        onRemove();
        (
          ul.querySelector("button") || ul.closest("details").querySelector("input, select")
        ).focus();
      });
      ul.appendChild(h("li", {}, [h("span", { text: label(it) }), b]));
    });
  }

  function quietText(q) {
    var r = q.rule ? ruleById(q.rule) : null;
    return (
      (q.kind === "ip" ? "IP " : "Actor ") +
      q.value +
      ": " +
      (q.rule ? q.rule + (r ? " " + r.name : "") : "all rules") +
      (q.critical ? ", including critical" : "")
    );
  }

  function renderQuiet() {
    var sel = $("qf-rule"),
      was = sel.value;
    sel.textContent = "";
    sel.appendChild(h("option", { value: "", text: "Every rule" }));
    allRules()
      .slice()
      .sort(byId)
      .forEach(function (r) {
        sel.appendChild(h("option", { value: r.id, text: r.id + " " + r.name }));
      });
    sel.value = was;
    if (sel.selectedIndex < 0) sel.value = "";
    removable($("quiet-list"), state.quiet, quietText, function () {
      saveQuiet();
      refresh();
      renderQuiet();
      renderRules();
      say("quiet-msg", "Removed.", "ok");
    });
    removable(
      $("acct-list"),
      state.accounts,
      function (a) {
        return a.id + (a.name ? ": " + a.name : "");
      },
      function () {
        saveAccounts();
        refresh();
        renderQuiet();
        renderRules();
        say("acct-msg", "Removed.", "ok");
      },
    );
    removable(
      $("net-list"),
      state.nets,
      function (n) {
        return n.cidr + ": " + n.label;
      },
      function () {
        saveNets();
        refresh();
        renderQuiet();
        say("net-msg", "Removed.", "ok");
      },
    );
  }
  $("quietform").addEventListener("submit", function (e) {
    e.preventDefault();
    var q = {
        kind: $("qf-kind").value,
        value: $("qf-value").value.trim(),
        rule: $("qf-rule").value,
        critical: $("qf-critical").checked,
      },
      bad = TL.checkQuiet(q);
    if (bad) {
      say("quiet-msg", bad + ".", "error");
      $("qf-value").focus();
      return;
    }
    var before = state.stats.quieted;
    state.quiet.push(q);
    saveQuiet();
    refresh();
    renderQuiet();
    renderRules();
    $("qf-value").value = "";
    $("qf-critical").checked = false;
    say(
      "quiet-msg",
      "Added." +
        (state.events.length
          ? " It hides " + plural(state.stats.quieted - before, "flag") + " in the loaded data."
          : ""),
      "ok",
    );
  });
  $("acctform").addEventListener("submit", function (e) {
    e.preventDefault();
    var id = $("af-id").value.replace(/[\s-]/g, "");
    if (!/^\d{12}$/.test(id)) {
      say("acct-msg", "An AWS account ID has 12 digits.", "error");
      $("af-id").focus();
      return;
    }
    trust(id, $("af-name").value.trim());
    renderQuiet();
    renderRules();
    $("af-id").value = "";
    $("af-name").value = "";
    $("af-id").focus();
    say("acct-msg", "Added. Sharing with this account is now quieted.", "ok");
  });
  $("netform").addEventListener("submit", function (e) {
    e.preventDefault();
    var n = { cidr: $("nf-cidr").value.trim(), label: $("nf-label").value.trim() };
    if (!TL.parseCidr(n.cidr)) {
      say("net-msg", "Enter an IP address or a range such as 203.0.113.0/24.", "error");
      $("nf-cidr").focus();
      return;
    }
    if (!n.label) {
      say("net-msg", "Give the range a name.", "error");
      $("nf-label").focus();
      return;
    }
    state.nets.push(n);
    saveNets();
    refresh();
    renderQuiet();
    $("nf-cidr").value = "";
    $("nf-label").value = "";
    $("nf-cidr").focus();
    say("net-msg", "Added. The name now shows next to matching addresses on the Timeline.", "ok");
  });

  /* ----- rules ----- */
  function byId(a, b) {
    return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
  }

  function ruleById(id) {
    return allRules().filter(function (r) {
      return r.id === id;
    })[0];
  }

  function attackText(r) {
    return (
      r.attack.join(", ") +
      ((r.tactics || []).length ? " (" + r.tactics.map(tacticName).join(", ") + ")" : "")
    );
  }
  var OPS = {
    equals: "is",
    not_equals: "is not",
    in: "is one of",
    contains: "contains",
    startswith: "starts with",
    endswith: "ends with",
    regex: "matches",
    exists: "is present",
    not_exists: "is absent",
    public_policy: "is a policy open to everyone",
    outside_account: "names another AWS account",
  };

  function describeLink(c) {
    var span =
      c.within_minutes % 60 ? c.within_minutes + " minutes" : plural(c.within_minutes / 60, "hour");
    if (c.type === "new_network")
      return (
        "A network this " +
        (c.who === "role" ? "role" : "person") +
        " has not used before. Needs " +
        c.min_events +
        " earlier events over " +
        c.min_days +
        " days, and skips anyone who already uses more than " +
        c.max_networks +
        " networks, and networks the organisation has worked from for days."
      );
    if (c.type === "first_use")
      return (
        "The first time an identity does this in the loaded data. Needs " +
        c.min_days +
        " days of earlier events."
      );
    if (c.type === "new_region")
      return (
        "A region where nothing was changed earlier in the loaded data. Needs " +
        c.min_events +
        " earlier changes over " +
        c.min_days +
        " days."
      );
    if (c.type === "sequence")
      return (
        "Begins with a " +
        c.start +
        " and needs " +
        c.at_least +
        " different stages within " +
        span +
        " of each other, from the same network or a user created along the way. Stages: " +
        Object.keys(c.stages)
          .map(function (n) {
            return n + " (" + c.stages[n].join(", ") + ")";
          })
          .join("; ") +
        ". Anything else flagged for them in that time is listed too."
      );
    if (c.type === "follows")
      return (
        "Within " +
        span +
        " of " +
        c.rule +
        " or of role credentials used from a new network, by the same people and places."
      );
    return (
      c.distinct_actions +
      " different actions flagged by " +
      c.rules.join(", ") +
      " within " +
      span +
      "."
    );
  }

  function describe(c) {
    if (c.all) return "(" + c.all.map(describe).join(" AND ") + ")";
    if (c.any) return "(" + c.any.map(describe).join(" OR ") + ")";
    if (c.not) return "NOT " + describe(c.not);
    return (
      c.path +
      " " +
      OPS[c.op] +
      (TL.NO_VALUE.indexOf(c.op) >= 0 ? "" : " " + JSON.stringify(c.value))
    );
  }

  /* The Timeline sentence with its placeholders shown as such: "[actor] deleted bucket [resource]". */
  function template(t) {
    var p = h("p", {}, ["On the Timeline: "]);
    t.split(/(\{(?:actor|resource|source_ip|action|region|accounts)\})/).forEach(
      function (part, i) {
        if (i % 2)
          p.appendChild(h("span", { class: "slot", text: part.slice(1, -1).replace("_", " ") }));
        else if (part) p.appendChild(document.createTextNode(part));
      },
    );
    return p;
  }

  function download(name, text, type) {
    var url = URL.createObjectURL(new Blob([text], { type: type || "text/plain" }));
    var a = h("a", { href: url, download: name });
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () {
      URL.revokeObjectURL(url);
    }, 1000);
  }

  var OWN = "Your own rules";
  function groupOf(r) {
    return isCustom(r) ? OWN : r.category || "Other";
  }

  function isCustom(r) {
    return state.custom.indexOf(r) >= 0;
  }

  function searchText(r) {
    return [r.id, r.name, r.why, r.description, r.source, groupOf(r)]
      .concat(r.events, r.tags, r.attack, r.tactics)
      .join(" ")
      .toLowerCase();
  }

  function renderRules() {
    var list = $("rulelist"),
      words = $("find-rule").value.trim().toLowerCase().split(/\s+/),
      sev = $("find-sev").value,
      searching = !!(words[0] || sev),
      all = allRules(),
      groups = {};
    list.textContent = "";
    renderQuiet();
    $("dl-custom").hidden = state.custom.length === 0;
    var shown = all.filter(function (r) {
      if (sev && r.severity !== sev) return false;
      var text = searchText(r);
      return words.every(function (w) {
        return text.indexOf(w) >= 0;
      });
    });
    shown.sort(byId).forEach(function (r) {
      var g = groupOf(r);
      (groups[g] = groups[g] || []).push(r);
    });
    $("rules-count").textContent = searching
      ? shown.length + " of " + plural(all.length, "rule")
      : plural(all.length, "rule");
    var names = Object.keys(groups).sort(function (a, b) {
      return (b === OWN) - (a === OWN) || (a < b ? -1 : 1);
    });
    names.forEach(function (g) {
      var hits = groups[g].reduce(function (n, r) {
        return n + (state.disabled[r.id] ? 0 : state.stats.rules[r.id] || 0);
      }, 0);
      var summary = h("summary", {}, [
        h("span", { class: "gname", text: g }),
        h("span", {
          class: "muted",
          text:
            plural(groups[g].length, "rule") +
            (hits ? ", " + plural(hits, "match", "matches") : ""),
        }),
      ]);
      var box = h("details", { class: "group" }, [
        summary,
        h("ul", { class: "rules" }, groups[g].map(ruleItem)),
      ]);
      box.open = searching || !!state.openGroups[g];
      summary.addEventListener("click", function () {
        if (!searching) state.openGroups[g] = !box.open;
        setTimeout(labelExpand, 0);
      });
      list.appendChild(box);
    });
    if (!shown.length)
      list.appendChild(
        h("p", {
          class: "muted",
          text: "No rule matches. Try a shorter word or another severity.",
        }),
      );
    $("expand-all").hidden = searching;
    labelExpand();
  }

  function groupBoxes() {
    return Array.prototype.slice.call(document.querySelectorAll("#rulelist > details"));
  }

  function anyClosed() {
    return groupBoxes().some(function (d) {
      return !d.open;
    });
  }

  function labelExpand() {
    $("expand-all").textContent = anyClosed() ? "Open all groups" : "Close all groups";
  }
  $("expand-all").addEventListener("click", function () {
    var open = anyClosed();
    groupBoxes().forEach(function (d) {
      d.open = open;
      state.openGroups[d.querySelector(".gname").textContent] = open;
    });
    labelExpand();
  });
  $("find-rule").addEventListener("input", renderRules);
  $("find-sev").addEventListener("change", renderRules);

  function ruleItem(r) {
    var off = !!state.disabled[r.id],
      custom = isCustom(r),
      n = state.stats.rules[r.id] || 0;
    var cb = h("input", { type: "checkbox", id: "rule-" + r.id, "aria-label": "Use " + r.name });
    cb.checked = !off;
    cb.addEventListener("change", function () {
      if (cb.checked) {
        delete state.disabled[r.id];
        if (custom) {
          forget(r.id);
          runRules([r]);
        }
      } else state.disabled[r.id] = true;
      saveDisabled();
      refresh();
      renderRules();
      var again = $("rule-" + r.id);
      if (again) again.focus();
    });
    var li = h("li", { class: "rule" + (off ? " off" : "") });
    var status = h("span", {
      class: "muted",
      text: off
        ? "Off"
        : state.pending[r.id]
          ? "Checking the loaded data..."
          : n || !state.events.length
            ? ""
            : "No matches",
    });
    if (n && !off && !state.pending[r.id]) {
      status = h("button", {
        type: "button",
        text: "Show " + plural(n, "match", "matches"),
        "aria-label": "Show " + plural(n, "match", "matches") + " for " + r.name,
      });
      status.addEventListener("click", function () {
        state.sevSel = {};
        state.tactic = "";
        state.pivots = { rule: r.id };
        $("q").value = "";
        $("risky").checked = false;
        state.shown = PAGE;
        showTab("timeline");
      });
    }
    li.appendChild(
      h("div", { class: "rhead" }, [
        cb,
        badge(r.severity),
        h("label", { for: "rule-" + r.id, text: r.name }),
        h("code", { text: r.id }),
        status,
      ]),
    );

    var body = h("div", { class: "rbody" });
    if (r.why) body.appendChild(h("p", { text: r.why }));
    var checks = h("details", {}, [
      h("summary", { text: "What it checks" }),
      template(r.description),
    ]);
    checks.open = !!state.openRules[r.id];
    checks.addEventListener("toggle", function () {
      state.openRules[r.id] = checks.open;
    });
    checks.appendChild(
      h("p", {
        text:
          "Events: " +
          (r.events.length ? r.events.join(", ") : r.correlate ? "see below" : "any") +
          (r.source ? " (service " + r.source + ")" : ""),
      }),
    );
    if (r.when) checks.appendChild(h("p", { text: "Only when: " + describe(r.when) }));
    checks.appendChild(
      h("p", {
        text: r.correlate
          ? "Looks at several events. " + describeLink(r.correlate)
          : r.include_failed
            ? "Also flags failed calls."
            : "Ignores calls that failed (for example access denied).",
      }),
    );
    if (r.attack && r.attack.length)
      checks.appendChild(h("p", { text: "MITRE ATT&CK: " + attackText(r) }));
    if (TL.ruleRisk(r))
      checks.appendChild(
        h("p", {
          class: "hint",
          text:
            "This rule repeats a group inside a repeat, which can be slow. " +
            (host.hasTimeLimit() ? "It is stopped automatically if it hangs." : ""),
        }),
      );
    var actions = h("div", { class: "actions" });
    var tpl = h("button", { type: "button", text: "Use as template" });
    tpl.addEventListener("click", function () {
      fillForm(r);
    });
    var dl = h("button", { type: "button", text: "Download YAML" });
    dl.addEventListener("click", function () {
      download(r.id + ".yml", TL.ruleToYaml(r), "text/yaml");
    });
    if (!r.correlate) actions.appendChild(tpl); // the form cannot express these
    actions.appendChild(dl);
    checks.appendChild(actions);
    body.appendChild(checks);
    if (custom) body.appendChild(deleteBtn(r));
    li.appendChild(body);
    return li;
  }

  function deleteBtn(r) {
    var del = h("button", {
      type: "button",
      text: state.armed === r.id ? "Click again to delete" : "Delete",
    });
    del.addEventListener("click", function () {
      clearTimeout(state.armTimer);
      if (state.armed !== r.id) {
        // kept in state so a redraw between the two clicks does not cancel it
        state.armed = r.id;
        del.textContent = "Click again to delete";
        state.armTimer = setTimeout(function () {
          state.armed = null;
          if (!$("tab-rules").hidden) redrawRules();
        }, 4000);
        return;
      }
      state.armed = null;
      state.custom = state.custom.filter(function (c) {
        return c.id !== r.id;
      });
      delete state.disabled[r.id];
      saveCustom();
      saveDisabled();
      forget(r.id);
      refresh();
      renderRules();
    });
    return del;
  }

  /* Redraw the list for something that finished in the background, without moving keyboard focus. */
  function redrawRules() {
    function all() {
      return Array.prototype.slice.call($("rulelist").querySelectorAll("button, input, summary"));
    }
    var at = all().indexOf(document.activeElement);
    renderRules();
    var now = all();
    if (at >= 0 && now.length) now[Math.min(at, now.length - 1)].focus();
  }

  /* ----- rule builder ----- */
  var OP_LABEL = [
    ["equals", "is"],
    ["not_equals", "is not"],
    ["in", "is one of (comma separated)"],
    ["contains", "contains"],
    ["startswith", "starts with"],
    ["endswith", "ends with"],
    ["regex", "matches regex"],
    ["exists", "is present"],
    ["not_exists", "is absent"],
    ["public_policy", "is a policy open to everyone"],
    ["outside_account", "names another AWS account"],
  ];

  function addCondRow(c) {
    c = c || {};
    var row = h("div", { class: "cond" });
    var path = h("input", {
      type: "text",
      placeholder: "requestParameters.bucketName",
      "aria-label": "Field path",
    });
    path.value = c.path || "";
    var op = h(
      "select",
      { "aria-label": "Operator" },
      OP_LABEL.map(function (p) {
        return h("option", { value: p[0], text: p[1] });
      }),
    );
    op.value = c.op || "equals";
    var val = h("input", { type: "text", placeholder: "value", "aria-label": "Value" });
    var typ = h(
      "select",
      { "aria-label": "Value type" },
      [
        ["text", "Text"],
        ["bool", "True/False"],
        ["num", "Number"],
      ].map(function (p) {
        return h("option", { value: p[0], text: p[1] });
      }),
    );
    if (c.value !== undefined) {
      var v0 = Array.isArray(c.value) ? c.value[0] : c.value;
      typ.value = typeof v0 === "boolean" ? "bool" : typeof v0 === "number" ? "num" : "text";
      val.value = Array.isArray(c.value) ? c.value.join(", ") : String(c.value);
    }
    var rm = h("button", { type: "button", text: "Remove", "aria-label": "Remove this condition" });
    rm.addEventListener("click", function () {
      row.remove();
    });

    function sync() {
      var none = TL.NO_VALUE.indexOf(op.value) >= 0;
      val.disabled = none;
      typ.disabled = none;
    }
    op.addEventListener("change", sync);
    sync();
    [path, op, val, typ, rm].forEach(function (x) {
      row.appendChild(x);
    });
    $("rf-conds").appendChild(row);
    return row;
  }

  function parseScalar(raw, type) {
    raw = raw.trim();
    if (type === "bool") {
      if (raw !== "true" && raw !== "false")
        throw new Error("True/False values must be exactly true or false");
      return raw === "true";
    }
    if (type === "num") {
      var n = Number(raw);
      if (raw === "" || isNaN(n)) throw new Error('"' + raw + '" is not a number');
      return n;
    }
    return raw;
  }

  function readConditions() {
    var out = [];
    Array.prototype.forEach.call($("rf-conds").children, function (row, i) {
      var f = row.querySelectorAll("input,select"),
        path = f[0].value.trim(),
        op = f[1].value,
        raw = f[2].value,
        type = f[3].value;
      if (!path) throw new Error("Condition " + (i + 1) + " needs a field path");
      var c = { path: path, op: op };
      if (TL.NO_VALUE.indexOf(op) < 0) {
        if (!raw.trim()) throw new Error("Condition " + (i + 1) + " needs a value");
        if (op === "in")
          c.value = raw.split(",").map(function (x) {
            return parseScalar(x, type);
          });
        else if (op === "equals" || op === "not_equals") c.value = parseScalar(raw, type);
        else c.value = raw.trim();
      }
      out.push(c);
    });
    return out;
  }

  function nextCustomId() {
    var n = 1;
    while (
      allRules().some(function (r) {
        return r.id === "CUSTOM-" + String(n).padStart(3, "0");
      })
    )
      n++;
    return "CUSTOM-" + String(n).padStart(3, "0");
  }

  function buildRule() {
    var conds = readConditions();
    var rule = {
      id: nextCustomId(),
      name: $("rf-name").value.trim(),
      severity: $("rf-sev").value,
      description: $("rf-desc").value.trim(),
      events: $("rf-events")
        .value.split(",")
        .map(function (x) {
          return x.trim();
        })
        .filter(Boolean),
      source: $("rf-source").value.trim() || null,
      when: null,
      include_failed: $("rf-failed").checked,
      tags: ["custom"],
      attack: $("rf-attack")
        .value.split(",")
        .map(function (x) {
          return x.trim().toUpperCase();
        })
        .filter(Boolean),
      tactics: $("rf-tactic").value ? $("rf-tactic").value.split(",") : [],
    };
    if (conds.length === 1) rule.when = conds[0];
    else if (conds.length > 1) {
      rule.when = {};
      rule.when[$("rf-mode").value] = conds;
    }
    var errs = TL.validateRule(rule);
    if (errs.length) throw new Error(errs.join("; "));
    return rule;
  }

  function formMsg(text, kind) {
    $("rf-preview").disabled = false;
    var m = $("rf-msg");
    m.textContent = text;
    m.className = kind || "";
    m.setAttribute("role", kind === "error" ? "alert" : "status");
  }

  function flatConds(w) {
    if (!w) return { mode: "all", list: [] };
    if (w.all || w.any) {
      var k = w.all ? "all" : "any",
        l = w[k];
      return l.every(function (c) {
        return c.path && c.op;
      })
        ? { mode: k, list: l }
        : null;
    }
    return w.path ? { mode: "all", list: [w] } : null;
  }

  function fillForm(r) {
    var flat = flatConds(r.when);
    $("addrule").open = true;
    $("rf-name").value = r.name + " (copy)";
    $("rf-sev").value = r.severity;
    $("rf-desc").value = r.description;
    $("rf-events").value = (r.events || []).join(", ");
    $("rf-source").value = r.source || "";
    $("rf-failed").checked = !!r.include_failed;
    $("rf-attack").value = (r.attack || []).join(", ");
    setTactics(r.tactics || []);
    $("rf-conds").textContent = "";
    $("rf-matches").textContent = "";
    if (flat) {
      $("rf-mode").value = flat.mode;
      flat.list.forEach(addCondRow);
      formMsg("Loaded " + r.id + " as a template. Change it and save as a new rule.", "ok");
    } else
      formMsg(
        "This rule uses nested conditions the form cannot show. Download its YAML and edit that instead.",
        "error",
      );
    $("addrule").scrollIntoView({ block: "start" });
    $("rf-name").focus();
  }

  /* A template can carry several tactics; keep them as one extra choice rather than dropping any. */
  function setTactics(list) {
    var sel = $("rf-tactic"),
      v = list.join(",");
    sel.textContent = "";
    sel.appendChild(h("option", { value: "", text: "None" }));
    TL.TACTICS.forEach(function (t) {
      sel.appendChild(h("option", { value: t, text: tacticName(t) }));
    });
    if (list.length > 1)
      sel.appendChild(h("option", { value: v, text: list.map(tacticName).join(", ") }));
    sel.value = v;
  }
  setTactics([]);

  function resetForm() {
    setTactics([]);
    ["rf-name", "rf-desc", "rf-events", "rf-source", "rf-attack"].forEach(function (id) {
      $(id).value = "";
    });
    $("rf-sev").value = "medium";
    $("rf-mode").value = "all";
    $("rf-failed").checked = false;
    $("rf-conds").textContent = "";
    $("rf-matches").textContent = "";
    formMsg("");
  }

  $("rf-addcond").addEventListener("click", function () {
    addCondRow().querySelector("input").focus();
  });
  $("rf-reset").addEventListener("click", resetForm);
  $("ruleform").addEventListener("submit", function (e) {
    e.preventDefault();
  });
  $("rf-preview").addEventListener("click", function () {
    var box = $("rf-matches");
    box.textContent = "";
    var rule;
    try {
      rule = buildRule();
    } catch (err) {
      formMsg(err.message, "error");
      return;
    }
    var slow = TL.ruleRisk(rule);
    if (!state.events.length) {
      formMsg(
        "The rule is valid. Load some events on the Import tab to test it against them." +
          (slow ? SLOW : ""),
        "ok",
      );
      return;
    }
    if (slow && !host.hasTimeLimit()) {
      formMsg(
        "This browser cannot stop a slow rule, so patterns with a repeat inside a repeat are not run. Simplify the regular expression.",
        "error",
      );
      return;
    }
    formMsg("Testing against " + plural(state.events.length, "event") + "...");
    previewRule = rule;
    $("rf-preview").disabled = true;
    host.send({ op: "preview", rule: rule });
  });
  var SLOW =
      " Its regular expression repeats a group inside a repeat, which can be very slow on some text. It will be stopped if it hangs.",
    previewRule = null;
  function showPreview(m) {
    $("rf-preview").disabled = false;
    var hint = "";
    if (!m.matches && m.failed)
      hint =
        " " +
        m.failed +
        " matching event" +
        (m.failed > 1 ? "s" : "") +
        " failed (access denied, not found, etc.). Tick \u201cAlso flag calls that failed\u201d to include them.";
    if (previewRule && TL.ruleRisk(previewRule)) hint += SLOW;
    formMsg(
      "Would flag " +
        m.matches +
        " of " +
        m.total +
        " loaded events." +
        (m.matches > 5 ? " First 5:" : "") +
        hint,
      m.matches ? "ok" : "",
    );
    var box = $("rf-matches");
    box.textContent = "";
    m.first.forEach(function (e) {
      box.appendChild(h("li", { text: e.time + "  " + e.text }));
    });
  }

  function forget(id) {
    state.byK.forEach(function (e) {
      if (e.all.length)
        e.all = e.all.filter(function (f) {
          return f.rule_id !== id;
        });
    });
  }

  function runRules(rules) {
    if (!state.byK.length && !state.busy) return; // while busy, this queues behind the import
    rules.forEach(function (r) {
      state.pending[r.id] = true;
    });
    host.send({ op: "run", rules: rules });
  }
  $("rf-save").addEventListener("click", function () {
    var rule;
    try {
      rule = buildRule();
    } catch (err) {
      formMsg(err.message, "error");
      return;
    }
    if (TL.ruleRisk(rule) && !host.hasTimeLimit()) {
      formMsg(
        "This browser cannot stop a slow rule. Simplify the regular expression, then save.",
        "error",
      );
      return;
    }
    state.custom.push(rule);
    saveCustom();
    runRules([rule]);
    resetForm();
    state.openGroups[OWN] = true;
    renderRules();
    formMsg(
      "Saved as " + rule.id + ". It is active now, and listed under " + OWN + " on this screen.",
      "ok",
    );
  });
  $("dl-custom").addEventListener("click", function () {
    download(
      "traillens-my-rules.yml",
      state.custom
        .map(function (r) {
          return "- " + TL.ruleToYaml(r).trimEnd().split("\n").join("\n  ") + "\n";
        })
        .join("\n"),
      "text/yaml",
    );
  });
  $("dl-example").addEventListener("click", function () {
    var ex = {
      id: "EXAMPLE-001",
      name: "Bucket created or deleted",
      severity: "low",
      description:
        "{actor} ran {action} on bucket {resource}. Confirm this bucket change was expected.",
      events: ["CreateBucket", "DeleteBucket"],
      source: "s3.amazonaws.com",
      include_failed: false,
      tags: ["s3", "example"],
    };
    download(
      "traillens-example-rule.yml",
      "# Example TrailLens rule. Import it on the Rules screen of the web app\n- " +
        TL.ruleToYaml(ex).trimEnd().split("\n").join("\n  ") +
        "\n",
      "text/yaml",
    );
  });
  $("dl-sample").addEventListener("click", function () {
    download(
      "traillens-sample-cloudtrail.json",
      JSON.stringify(JSON.parse(window.TRAILLENS_SAMPLE), null, 2) + "\n",
      "application/json",
    );
  });

  /* ----- import rules from YAML / JSON ----- */
  function importRuleFiles(files) {
    var msg = $("rule-import-msg"),
      added = 0,
      fresh = [],
      slow = [],
      problems = [];
    var list = Array.prototype.slice.call(files);
    function say(t, kind) {
      msg.textContent = t;
      msg.className = kind || "";
      msg.setAttribute("role", kind === "error" ? "alert" : "status");
    }
    if (!window.jsyaml) {
      say("The YAML reader did not load. Reload the page.", "error");
      return;
    }
    list
      .reduce(function (p, f) {
        return p
          .then(function () {
            return f.text();
          })
          .then(function (text) {
            var doc = window.jsyaml.load(text);
            (Array.isArray(doc) ? doc : [doc]).forEach(function (item, i) {
              var errs = TL.validateRule(item);
              if (errs.length) {
                problems.push(
                  f.name +
                    (item && item.id ? " " + item.id : " #" + (i + 1)) +
                    ": " +
                    errs.join("; "),
                );
                return;
              }
              var r = TL.normalizeRule(item);
              if (
                allRules().some(function (x) {
                  return x.id === r.id;
                })
              ) {
                problems.push(f.name + " " + r.id + ": a rule with this id already exists");
                return;
              }
              if (TL.ruleRisk(r)) {
                if (!host.hasTimeLimit()) {
                  problems.push(
                    f.name +
                      " " +
                      r.id +
                      ": its regular expression may never finish, and this browser cannot stop it",
                  );
                  return;
                }
                slow.push(r.id);
              }
              state.custom.push(r);
              fresh.push(r);
              added++;
            });
          })
          .catch(function (err) {
            problems.push(
              f.name +
                ": " +
                (err && err.message ? err.message.split("\n")[0] : "could not be read"),
            );
          });
      }, Promise.resolve())
      .then(function () {
        if (added) {
          saveCustom();
          runRules(fresh);
          refresh();
          state.openGroups[OWN] = true;
          renderRules();
        }
        say(
          (added ? "Imported " + added + " rule" + (added > 1 ? "s" : "") + ". " : "") +
            (slow.length
              ? "Possibly slow regular expression in " +
                slow.join(", ") +
                "; it will be switched off if it hangs. "
              : "") +
            (problems.length ? "Skipped: " + problems.join(" | ") : ""),
          problems.length ? "error" : "ok",
        );
      });
  }
  $("rule-import-btn").addEventListener("click", function () {
    $("rule-import").click();
  });
  $("rule-import").addEventListener("change", function () {
    importRuleFiles($("rule-import").files);
    $("rule-import").value = "";
  });

  /* ----- export ----- */
  var FMT = {
    md: ["Markdown", "md", "text/markdown"],
    html: ["HTML", "html", "text/html"],
    csv: ["CSV", "csv", "text/csv"],
    json: ["JSON", "json", "application/json"],
    sarif: ["SARIF", "sarif", "application/json"],
  };

  var CASE_STEPS = 50;
  /* The takeovers, ready to print. only: the events the report is limited to, or null for all. hide: the redactor. */
  function reportCases(only, hide) {
    var keep = only && new Set(only);
    return takeovers()
      .filter(function (t) {
        return (
          !keep ||
          t.steps.some(function (e) {
            return keep.has(e);
          })
        );
      })
      .map(function (t) {
        var steps = hide ? t.steps.map(hide) : t.steps,
          cut = steps.length - CASE_STEPS;
        return {
          title: "Likely account takeover by " + TL.identityOf(steps[0]),
          meta: describeSteps(steps) + ".",
          steps: steps.slice(0, CASE_STEPS).map(function (e, i) {
            return {
              time: e.time,
              gap: i ? "+" + fmtGap(e.ms - steps[i - 1].ms) : "",
              name: INC.stepName(e),
              who: TL.identityOf(e),
              what: e.resource,
              from: e.source_ip,
            };
          }),
          more: cut > 0 ? "and " + plural(cut, "more step") + "." : "",
          todoNote: hide
            ? "Commands are left out, because they contain names."
            : "Read each command before you run it.",
          todo: (t.todo || []).map(function (x) {
            return { title: x.title + ".", notes: x.notes, cmds: hide ? [] : x.cmds };
          }),
        };
      });
  }

  /* The same blocks as the downloaded file, drawn with createElement so log text stays text. */
  function drawReport(box, blocks) {
    function table(head, rows) {
      return h("div", { class: "scroll" }, [
        h("table", {}, [
          h("thead", {}, [
            h(
              "tr",
              {},
              head.map(function (x) {
                return h("th", { scope: "col", text: x });
              }),
            ),
          ]),
          h(
            "tbody",
            {},
            rows.map(function (r) {
              return h(
                "tr",
                {},
                r.map(function (v) {
                  return h("td", { text: v });
                }),
              );
            }),
          ),
        ]),
      ]);
    }
    var DRAW = {
      title: function (x) {
        return h("h4", { class: "r-title", text: x.text });
      },
      facts: function (x) {
        return h(
          "p",
          {},
          x.lines.map(function (l) {
            return h("span", { class: "r-line", text: l });
          }),
        );
      },
      note: function (x) {
        return h("p", { class: "warn", text: x.text });
      },
      h: function (x) {
        return h("h4", { text: x.text });
      },
      p: function (x) {
        return h("p", { text: x.text });
      },
      foot: function (x) {
        return h("p", { class: "muted", text: x.text });
      },
      table: function (x) {
        return table(x.head, x.rows);
      },
      event: function (x) {
        return h("div", { class: "r-event" }, [
          badge(x.sev),
          h("strong", { text: " " + x.action }),
          " " + x.time,
          h("span", { class: "r-line", text: "Who: " + x.who }),
          h("span", { class: "r-line", text: "What: " + x.what }),
          h(
            "ul",
            {},
            x.rules.map(function (f) {
              return h("li", {
                text: f.rule_id + " (" + f.severity + "): " + f.name + ". " + f.explanation,
              });
            }),
          ),
        ]);
      },
      case: function (x) {
        var c = x.c;
        return h("div", { class: "alarm-card" }, [
          h("strong", { text: c.title }),
          h("span", { text: c.meta }),
          pathOf(c.steps),
          c.more ? h("p", { text: c.more }) : "",
          c.todo.length ? h("h4", { text: "What to do" }) : "",
          h("p", { text: c.todoNote }),
          h(
            "ol",
            {},
            c.todo.map(function (t) {
              return h(
                "li",
                {},
                [h("strong", { text: t.title }), " " + t.notes.join(" ")].concat(
                  t.cmds.map(function (k) {
                    return h("div", { class: "cmd" }, [h("code", { text: k })]);
                  }),
                ),
              );
            }),
          ),
        ]);
      },
    };
    function pathOf(steps) {
      return h(
        "ol",
        { class: "path" },
        steps.map(function (s, i) {
          return h("li", {}, [
            i ? h("span", { class: "gap", text: s.gap }) : "",
            h("span", { class: "node" }, [
              h("strong", { text: s.name }),
              h("small", { text: s.time + (s.what ? "  " + s.what : "") }),
            ]),
          ]);
        }),
      );
    }
    box.textContent = "";
    blocks.forEach(function (x) {
      box.appendChild(DRAW[x.b](x));
    });
  }

  function currentReport(max) {
    var fmt = document.querySelector("input[name=fmt]:checked").value,
      riskyOnly = $("exp-risky").checked,
      names = $("exp-names").checked,
      redact = $("exp-redact").checked;
    var evs = $("exp-view").checked
      ? visible()
          .slice()
          .sort(function (a, b) {
            return a.time < b.time ? -1 : a.time > b.time ? 1 : 0;
          })
      : state.events;
    var included =
      fmt === "sarif"
        ? evs.filter(function (e) {
            return e.findings.length;
          }).length
        : TL.select(evs, riskyOnly).length;
    var quieted = evs.reduce(function (n, e) {
      return n + e.quieted.length;
    }, 0);
    var hide = redact ? TL.redactor(allRules(), { names: names }) : null,
      list = $("exp-view").checked ? evs : null;
    // events that are only counted, never printed, are left as they are: hiding 100,000 of them takes a while
    if (hide)
      evs = evs.map(function (e) {
        return e.findings.length || !(riskyOnly || fmt === "sarif") ? hide(e) : e;
      });
    var o = {
        max: max,
        quieted: quieted,
        redacted: redact ? (names ? "names" : "ids") : "",
        cases: fmt === "html" || fmt === "md" ? reportCases(list, hide) : [],
      },
      text;
    if (fmt === "html") text = TL.toHtml(evs, riskyOnly, null, o);
    else if (fmt === "csv") text = TL.toCsv(evs, riskyOnly, o);
    else if (fmt === "json") text = TL.toJson(evs, riskyOnly, o);
    else if (fmt === "sarif") text = TL.toSarif(evs, allRules(), o);
    else text = TL.toMarkdown(evs, riskyOnly, null, o);
    return {
      fmt: fmt,
      redact: redact,
      text: text,
      included: included,
      blocks: fmt === "html" ? TL.reportBlocks(evs, riskyOnly, null, o) : null,
    };
  }

  function renderPreview() {
    var pre = $("preview"),
      doc = $("preview-doc"),
      fmt = document.querySelector("input[name=fmt]:checked").value;
    $("exp-names").disabled = !$("exp-redact").checked;
    $("exp-risky").disabled = fmt === "sarif";
    doc.hidden = fmt !== "html";
    pre.hidden = fmt === "html";
    if (!state.events.length) {
      pre.textContent = doc.textContent = "";
      doc.hidden = pre.hidden = true;
      $("preview-note").textContent = "Nothing to preview yet. Import a file first.";
      return;
    }
    // the checklist needs the original records; fetch them once, then draw again
    var bare = takeovers().filter(function (t) {
      return !t.todo;
    });
    if (bare.length)
      withPlans(bare, function () {
        if (!$("tab-export").hidden) renderPreview();
      });
    var r = currentReport(fmt === "html" ? 25 : 100),
      limit = 6000,
      cutShort =
        r.included > (fmt === "html" ? 25 : 100) || (fmt !== "html" && r.text.length > limit);
    if (r.blocks) drawReport(doc, r.blocks);
    else pre.textContent = r.text.length > limit ? r.text.slice(0, limit) + "\n..." : r.text;
    $("preview-note").textContent =
      r.included.toLocaleString("en") +
      " of " +
      plural(state.events.length, "event") +
      " included" +
      (cutShort ? ". This preview is shortened; the download has everything." : ".");
  }
  document.querySelectorAll("input[name=fmt]").forEach(function (el) {
    el.addEventListener("change", renderPreview);
  });
  ["exp-risky", "exp-view", "exp-redact", "exp-names"].forEach(function (id) {
    $(id).addEventListener("change", renderPreview);
  });
  $("download").addEventListener("click", function () {
    if (!state.events.length) {
      $("export-status").textContent = "Nothing to export yet. Import a file first.";
      return;
    }
    withPlans(
      takeovers().filter(function (t) {
        return !t.todo;
      }),
      saveReport,
    );
  });

  function saveReport() {
    var r = currentReport();
    download("traillens-report." + FMT[r.fmt][1], r.text, FMT[r.fmt][2]);
    $("export-status").textContent =
      "Report downloaded: " +
      plural(r.included, "event") +
      (r.redact
        ? ", redacted. Read it once before you share it; custom rule names are not changed."
        : ".");
  }

  refresh();

  /* Why TrailLens page */
  $("why-sample").addEventListener("click", function () {
    $("tab-btn-import").click();
    $("sample").click();
  });

  renderStart();
  setTimeout(renderExample, 0); // after the first paint
})();
