/* TrailLens web UI. Everything is rendered with textContent / createElement,
 * so log content is only ever displayed as text, never parsed as HTML. */
(function () {
  "use strict";
  var TL = window.TrailLens;
  var RULES = window.TRAILLENS_RULES;
  var PAGE = 500;
  var SEV_ORDER = ["critical", "high", "medium", "low", "info", "none"];
  var PIVOT_LABEL = {
    actor: "Actor",
    source_ip: "IP",
    resource: "Resource",
    rule: "Rule",
    chain: "Sequence",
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
    rulePage: 0,
    rulePageSize: 5,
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
      el.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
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
  var themeBtns = Array.prototype.slice.call(document.querySelectorAll("[data-theme-set]"));
  function markTheme(v) {
    themeBtns.forEach(function (b) {
      b.setAttribute("aria-pressed", String(b.dataset.themeSet === v));
    });
  }
  var savedTheme = lsGet("traillens.theme");
  markTheme(savedTheme === "light" || savedTheme === "dark" ? savedTheme : "system");
  themeBtns.forEach(function (b) {
    b.addEventListener("click", function () {
      var v = b.dataset.themeSet;
      if (v === "system") {
        document.documentElement.removeAttribute("data-theme");
        lsSet("traillens.theme", null);
      } else {
        document.documentElement.setAttribute("data-theme", v);
        lsSet("traillens.theme", v);
      }
      markTheme(v);
    });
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
  var ps = Number(lsGet("traillens.rulePageSize"));
  if (ps === 5 || ps === 10) state.rulePageSize = ps;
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
      var on = b.dataset.tab === name;
      b.setAttribute("aria-selected", String(on));
      b.tabIndex = on ? 0 : -1;
      if (on && focus) b.focus();
    });
    document.querySelectorAll("main > section").forEach(function (s) {
      s.hidden = s.id !== "tab-" + name;
    });
    if (name === "timeline") renderTimeline();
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
    $("clear").hidden = !state.files.length;
  }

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
    var q = $("q").value.trim().toLowerCase(),
      riskyOnly = $("risky").checked;
    var anySev = Object.keys(state.sevSel).length > 0,
      p = state.pivots,
      tactic = state.tactic,
      tacticOf = state.stats.tacticOf;
    return ordered(
      state.events.filter(function (e) {
        if (riskyOnly && !e.findings.length && !(state.showQuiet && e.quieted.length)) return false;
        if (anySev && !state.sevSel[e.top]) return false;
        if (p.actor && e.actor !== p.actor) return false;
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
            e.label
          )
            .toLowerCase()
            .indexOf(q) < 0
        )
          return false;
        return true;
      }),
    );
  }

  function pivotBtn(key, value, text) {
    var b = h("button", { type: "button", class: "pivot bare", text: text || value });
    b.dataset.pk = key;
    b.dataset.pv = value;
    b.setAttribute("aria-label", "Show only " + PIVOT_LABEL[key] + " " + value);
    return b;
  }

  function renderChips() {
    var counts = state.stats.sev;
    var box = $("chips");
    box.textContent = "";
    SEV_ORDER.forEach(function (s) {
      if (!counts[s] && !state.sevSel[s]) return;
      var b = h(
        "button",
        { type: "button", class: "sevcard bare", "aria-pressed": String(!!state.sevSel[s]) },
        [
          h("span", { class: "n", text: (counts[s] || 0).toLocaleString("en") }),
          h("span", {
            class: "l",
            text: s === "none" ? "Not flagged" : s[0].toUpperCase() + s.slice(1),
          }),
        ],
      );
      b.dataset.sev = s;
      box.appendChild(b);
    });
  }

  function spanText(ms) {
    return ms > 0 ? fmtGap(ms) : "-";
  }

  function renderStats() {
    var n = state.events.length,
      st = state.stats,
      box = $("stats");
    box.textContent = "";
    [
      [n.toLocaleString("en"), "Events analysed"],
      [
        st.flagged.toLocaleString("en") +
          (n
            ? " (" +
              (st.flagged && (st.flagged * 100) / n < 1
                ? "<1"
                : Math.round((st.flagged * 100) / n)) +
              "%)"
            : ""),
        "Flagged as risky",
      ],
      [st.actors.size.toLocaleString("en"), "Distinct actors"],
      [st.t1 >= st.t0 ? spanText(st.t1 - st.t0) : "-", "Time covered"],
    ].forEach(function (p) {
      box.appendChild(
        h("div", { class: "stat" }, [
          h("span", { class: "n", text: p[0] }),
          h("span", { class: "l", text: p[1] }),
        ]),
      );
    });
  }

  var SVGNS = "http://www.w3.org/2000/svg";
  function renderActivity() {
    var evs = state.events,
      card = $("activity-card"),
      svg = $("activity");
    svg.textContent = "";
    card.hidden = evs.length < 2 || !(state.stats.t1 >= state.stats.t0);
    if (card.hidden) return;
    var t0 = state.stats.t0,
      t1 = state.stats.t1,
      N = 60,
      span = Math.max(1, t1 - t0);
    var bins = [];
    for (var i = 0; i < N; i++) bins.push({ n: 0, sev: -1 });
    evs.forEach(function (e) {
      var t = e.ms;
      if (isNaN(t)) return;
      var b = bins[Math.min(N - 1, Math.floor(((t - t0) / span) * N))];
      b.n++;
      if (e.findings.length) b.sev = Math.max(b.sev, TL.RANK[topOf(e)]);
    });
    var max = Math.max.apply(
        null,
        bins.map(function (b) {
          return b.n;
        }),
      ),
      w = 600 / N,
      busiest = 0;
    bins.forEach(function (b, i) {
      if (b.n > bins[busiest].n) busiest = i;
      if (!b.n) return;
      var hgt = Math.max(4, Math.sqrt(b.n / max) * 60),
        r = document.createElementNS(SVGNS, "rect");
      r.setAttribute("x", String(i * w + 1));
      r.setAttribute("y", String(64 - hgt));
      r.setAttribute("width", String(w - 2));
      r.setAttribute("height", String(hgt));
      r.setAttribute("rx", "1.5");
      r.setAttribute("class", "bar-rect" + (b.sev >= 0 ? " sev-" + TL.SEVERITIES[b.sev] : ""));
      var tt = document.createElementNS(SVGNS, "title");
      tt.textContent =
        b.n +
        " event" +
        (b.n > 1 ? "s" : "") +
        (b.sev >= 0 ? ", highest risk " + TL.SEVERITIES[b.sev] : "") +
        ", around " +
        new Date(t0 + (span * (i + 0.5)) / N).toISOString().replace("T", " ").slice(0, 16) +
        " UTC";
      r.appendChild(tt);
      svg.appendChild(r);
    });
    var peak =
      new Date(t0 + (span * (busiest + 0.5)) / N).toISOString().replace("T", " ").slice(0, 16) +
      " UTC";
    var ties =
      bins.filter(function (b) {
        return b.n === bins[busiest].n;
      }).length > 1;
    $("activity-cap").textContent =
      (ties ? "Activity is spread evenly; first peak around " : "Busiest around ") +
      peak +
      ". Colour shows the highest risk in each slice.";
    svg.setAttribute(
      "aria-label",
      "Activity over time, " +
        evs.length +
        " events. " +
        (ties ? "First peak" : "Busiest") +
        " around " +
        peak +
        ".",
    );
  }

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
    if (e.error) what.appendChild(h("span", { class: "tag-failed", text: "failed" }));
    if (e.quieted.length)
      what.appendChild(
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
      what.appendChild(more);
      what.appendChild(ul);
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
    what.appendChild(sub);
    tr.appendChild(what);
    tr.appendChild(h("td", { class: "actor" }, [pivotBtn("actor", e.actor)]));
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

  var drawnStats = 0;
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
    if (drawnStats !== st.ver) {
      renderStats();
      renderActivity();
      drawnStats = st.ver;
    }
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
    sel.appendChild(
      h("option", { value: "", text: state.views.length ? "Choose a view" : "None saved yet" }),
    );
    state.views.forEach(function (v, i) {
      sel.appendChild(h("option", { value: String(i), text: v.name }));
    });
    sel.value = state.views[Number(was)] && was !== "" ? was : "";
    $("view-del").hidden = sel.value === "";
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

  function resetFilters() {
    state.sevSel = {};
    state.pivots = {};
    state.tactic = "";
    $("q").value = "";
    $("risky").checked = false;
    state.shown = PAGE;
    renderTimeline();
  }

  function setPivot(k, v) {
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
  $("chips").addEventListener("click", function (e) {
    var b = e.target.closest("button[data-sev]");
    if (!b) return;
    if (state.sevSel[b.dataset.sev]) delete state.sevSel[b.dataset.sev];
    else state.sevSel[b.dataset.sev] = true;
    state.shown = PAGE;
    renderTimeline();
    var again = document.querySelector('#chips button[data-sev="' + b.dataset.sev + '"]');
    if (again) again.focus();
  });
  $("active-filters").addEventListener("click", function (e) {
    var b = e.target.closest("button[data-rm]");
    if (!b) return;
    delete state.pivots[b.dataset.rm];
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
    var dl = h("dl");
    function row(label, val) {
      dl.appendChild(h("dt", { text: label }));
      dl.appendChild(h("dd", {}, [val]));
    }
    row("Time", fmtTime(ev.time));
    row("Actor", pivotBtn("actor", ev.actor, ev.actor));
    dl.lastChild.appendChild(document.createTextNode(" (" + ev.actor_type + ")"));
    row("Source IP", ev.source_ip ? pivotBtn("source_ip", ev.source_ip) : "(none)");
    if (ev.label) dl.lastChild.appendChild(document.createTextNode(" (" + ev.label + ")"));
    row("Service", ev.source);
    row("Region", ev.region);
    row("Resource", ev.resource ? pivotBtn("resource", ev.resource) : "(unspecified)");
    row("Read-only", ev.read_only ? "yes" : "no");
    row("Error", ev.error || "none");
    row("Event ID", ev.id);
    body.appendChild(dl);
    body.appendChild(
      h("h3", { text: ev.findings.length ? "Why this was flagged" : "No rules matched" }),
    );
    ev.findings.forEach(function (f) {
      var box = h("div", { class: "finding" }, [
        badge(f.severity),
        h("strong", { text: " " + f.rule_id + " " + f.name }),
        h("p", { text: f.explanation }),
      ]);
      box.dataset.sev = f.severity;
      var r = ruleById(f.rule_id);
      if (r && r.attack && r.attack.length)
        box.appendChild(h("p", { class: "muted", text: "ATT&CK: " + attackText(r) }));
      if (f.chain !== undefined) {
        var steps = Array.from(state.chains[f.chain]),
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
    body.appendChild(
      h("details", {}, [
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
    if (t && document.contains(t)) t.focus();
  });
  $("d-body").addEventListener("click", function (e) {
    var cb = e.target.closest("button[data-chain]");
    if (cb) {
      state.sevSel = {};
      state.tactic = "";
      state.pivots = {};
      $("q").value = "";
      $("risky").checked = false;
      state.lastFocus = null;
      dlg.close();
      setPivot("chain", cb.dataset.chain);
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

  function generic(t) {
    return t.replace(/\{(actor|resource|source_ip|action|region|accounts)\}/g, function (_, k) {
      return "<" + k.replace("_", " ") + ">";
    });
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

  function renderPager(box, total, pages) {
    box.textContent = "";
    var prev = h("button", { type: "button", text: "Previous", "data-act": "prev" });
    var next = h("button", { type: "button", text: "Next", "data-act": "next" });
    prev.disabled = state.rulePage <= 0;
    next.disabled = state.rulePage >= pages - 1;
    var size = h(
      "select",
      { "aria-label": "Rules per page" },
      [5, 10].map(function (n) {
        var o = h("option", { value: String(n), text: String(n) });
        if (n === state.rulePageSize) o.selected = true;
        return o;
      }),
    );
    size.dataset.act = "size";
    box.appendChild(prev);
    box.appendChild(
      h("span", {
        class: "info",
        text: "Page " + (state.rulePage + 1) + " of " + pages + " (" + total + " rules)",
      }),
    );
    box.appendChild(next);
    box.appendChild(h("label", {}, ["Per page", size]));
  }

  function renderRules() {
    var list = $("rulelist");
    list.textContent = "";
    var rules = allRules().slice().sort(byId);
    renderQuiet();
    var pages = Math.max(1, Math.ceil(rules.length / state.rulePageSize));
    if (state.rulePage > pages - 1) state.rulePage = pages - 1;
    renderPager($("pager-top"), rules.length, pages);
    renderPager($("pager-bottom"), rules.length, pages);
    $("dl-custom").hidden = state.custom.length === 0;
    var counts = state.stats.rules;
    var from = state.rulePage * state.rulePageSize;
    rules.slice(from, from + state.rulePageSize).forEach(function (r) {
      var off = !!state.disabled[r.id],
        custom = state.custom.some(function (c) {
          return c.id === r.id;
        });
      var cb = h("input", { type: "checkbox", id: "rule-" + r.id });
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
      li.dataset.sev = r.severity;
      var head = [badge(r.severity), h("span", { text: r.name }), h("code", { text: r.id })];
      if (custom) head.push(h("span", { class: "tag-custom", text: "custom" }));
      head.push(h("label", { class: "toggle", for: "rule-" + r.id }, [cb, "Enabled"]));
      li.appendChild(h("h3", {}, head));
      li.appendChild(h("p", { text: "Why it matters: " + generic(r.description) }));
      var checks = h("details", {}, [h("summary", { text: "What it checks" })]);
      checks.appendChild(
        h("p", {
          text:
            "Events: " +
            (r.events.length ? r.events.join(", ") : r.correlate ? "see below" : "any") +
            (r.source ? " (service " + r.source + ")" : ""),
        }),
      );
      if (r.when) checks.appendChild(h("p", { text: "Only when: " + describe(r.when) }));
      if (r.correlate)
        checks.appendChild(
          h("p", { text: "Looks at several events. " + describeLink(r.correlate) }),
        );
      if (!r.correlate)
        checks.appendChild(
          h("p", {
            text: r.include_failed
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
      li.appendChild(checks);
      var n = counts[r.id] || 0;
      var line = h("p", {
        text: off
          ? "Rule is off."
          : state.pending[r.id]
            ? "Checking the loaded data..."
            : "Matches in loaded data: " + n.toLocaleString("en") + " ",
      });
      if (n > 0 && !off) {
        var b = h("button", { type: "button", text: "Show matching events" });
        b.addEventListener("click", function () {
          state.sevSel = {};
          state.tactic = "";
          state.pivots = { rule: r.id };
          $("q").value = "";
          $("risky").checked = false;
          state.shown = PAGE;
          showTab("timeline");
        });
        line.appendChild(b);
      }
      li.appendChild(line);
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
      if (custom) {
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
        actions.appendChild(del);
      }
      li.appendChild(actions);
      list.appendChild(li);
    });
  }

  /* Redraw the list for something that finished in the background, without moving keyboard focus. */
  function redrawRules() {
    var list = $("rulelist"),
      all = function () {
        return Array.prototype.slice.call(list.querySelectorAll("button, input, summary"));
      };
    var open = Array.prototype.map.call(list.querySelectorAll("details"), function (d) {
        return d.open;
      }),
      at = all().indexOf(document.activeElement);
    renderRules();
    list.querySelectorAll("details").forEach(function (d, i) {
      d.open = !!open[i];
    });
    if (at >= 0) {
      var el = all()[Math.min(at, all().length - 1)];
      if (el) el.focus();
    }
  }

  function pagerClick(e) {
    var act = e.target.dataset && e.target.dataset.act;
    if (!act || act === "size") return;
    state.rulePage += act === "next" ? 1 : -1;
    renderRules();
    var box = e.currentTarget,
      btn = box.querySelector('[data-act="' + act + '"]');
    (btn && !btn.disabled
      ? btn
      : box.querySelector("button:not(:disabled)") || $("rulelist")
    ).focus();
    $("addrule").scrollIntoView({ block: "nearest" });
  }

  function pagerChange(e) {
    if (e.target.dataset.act !== "size") return;
    state.rulePageSize = Number(e.target.value);
    state.rulePage = 0;
    lsSet("traillens.rulePageSize", String(state.rulePageSize));
    renderRules();
    var again = e.currentTarget.querySelector("select");
    if (again) again.focus();
  }
  ["pager-top", "pager-bottom"].forEach(function (id) {
    $(id).addEventListener("click", pagerClick);
    $(id).addEventListener("change", pagerChange);
  });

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
    var rules = allRules()
      .slice()
      .sort(function (a, b) {
        return a.id < b.id ? -1 : 1;
      });
    state.rulePage = Math.floor(
      rules
        .map(function (r) {
          return r.id;
        })
        .indexOf(rule.id) / state.rulePageSize,
    );
    renderRules();
    formMsg(
      "Saved as " +
        rule.id +
        ". It is on page " +
        (state.rulePage + 1) +
        " of the list below, and active now.",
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
    if (redact) evs = evs.map(TL.redactor(allRules(), { names: names }));
    var o = { max: max, quieted: quieted, redacted: redact ? (names ? "names" : "ids") : "" },
      text;
    if (fmt === "html") text = TL.toHtml(evs, riskyOnly, null, o);
    else if (fmt === "csv") text = TL.toCsv(evs, riskyOnly, o);
    else if (fmt === "json") text = TL.toJson(evs, riskyOnly, o);
    else if (fmt === "sarif") text = TL.toSarif(evs, allRules(), o);
    else text = TL.toMarkdown(evs, riskyOnly, null, o);
    return { fmt: fmt, riskyOnly: riskyOnly, redact: redact, text: text, included: included };
  }

  function renderPreview() {
    var pre = $("preview");
    $("exp-names").disabled = !$("exp-redact").checked;
    var sarif = document.querySelector("input[name=fmt]:checked").value === "sarif";
    $("exp-risky").disabled = sarif;
    if (!state.events.length) {
      pre.textContent = "";
      $("preview-note").textContent = "Nothing to preview yet. Import a file first.";
      return;
    }
    var r = currentReport(100),
      limit = 6000,
      cutShort = r.text.length > limit || r.included > 100;
    pre.textContent = r.text.length > limit ? r.text.slice(0, limit) + "\n..." : r.text;
    $("preview-note").textContent =
      "Source of the " +
      FMT[r.fmt][0] +
      " report, " +
      r.included.toLocaleString("en") +
      " of " +
      state.events.length.toLocaleString("en") +
      " events included" +
      (cutShort ? "; preview truncated, download has everything." : ".");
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
    var r = currentReport();
    download("traillens-report." + FMT[r.fmt][1], r.text, FMT[r.fmt][2]);
    $("export-status").textContent =
      "Report downloaded: " +
      plural(r.included, "event") +
      (r.redact
        ? ", redacted. Read it once before you share it; custom rule names are not changed."
        : ".");
  });

  refresh();

  /* Why TrailLens page */
  $("why-sample").addEventListener("click", function () {
    $("tab-btn-import").click();
    $("sample").click();
  });
})();
