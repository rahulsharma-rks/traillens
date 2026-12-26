/* The analysis session: reads files, runs rules, keeps the raw records.
 * It normally runs inside a background worker (see host.js), so a large import never freezes the page.
 * It talks to the page only through post(message) and handle(message). */
(function (root) {
  "use strict";
  function TrailLensSession(TL, post, opts) {
    "use strict";
    var CHUNK = 2000,
      MAX_TEXT = 400 * 1024 * 1024,
      MAX_ENTRIES = 200000;
    var DATA_FILE = /\.(json|jsonl|ndjson|csv)(\.gz)?$|\.gz$/i;
    var builtin = [],
      raws = [],
      times = [],
      ids = [],
      seen = new Set(),
      queue = Promise.resolve(),
      cancelled = false;
    var inline = !!(opts && opts.inline);
    // In the page (no worker available) give the browser a chance to paint between chunks.
    function breathe() {
      return inline
        ? new Promise(function (r) {
            setTimeout(r, 0);
          })
        : null;
    }

    /* ----- reading ----- */
    async function readText(stream, what) {
      var reader = stream.getReader(),
        dec = new TextDecoder(),
        parts = [],
        size = 0;
      for (;;) {
        var r = await reader.read();
        if (r.done) break;
        size += r.value.byteLength;
        if (size > MAX_TEXT) {
          reader.cancel().catch(function () {});
          throw new Error(
            what + " is larger than 400 MB uncompressed; split it into smaller files",
          );
        }
        parts.push(dec.decode(r.value, { stream: true }));
      }
      parts.push(dec.decode());
      return parts.join("");
    }

    function inflate(stream, format) {
      if (typeof DecompressionStream !== "function")
        throw new Error("this browser cannot open compressed files; unzip first");
      return stream.pipeThrough(new DecompressionStream(format));
    }

    function textOf(stream, name) {
      return readText(
        /\.gz$/i.test(name) ? inflate(stream, "gzip") : stream,
        name.split("/").pop(),
      );
    }

    /* Zip: read the directory at the end of the file, then only the entries that matter. Sizes in the
     * directory are not trusted; readText counts the real bytes, so a zip bomb stops at the limit. */
    async function zipEntries(blob) {
      var tailAt = Math.max(0, blob.size - 65557),
        tail = new DataView(await blob.slice(tailAt).arrayBuffer()),
        at = -1;
      for (var i = tail.byteLength - 22; i >= 0; i--)
        if (tail.getUint32(i, true) === 0x06054b50) {
          at = i;
          break;
        }
      if (at < 0) throw new Error("not a readable zip file");
      var n = tail.getUint16(at + 10, true),
        size = tail.getUint32(at + 12, true),
        off = tail.getUint32(at + 16, true);
      if (n === 0xffff || off === 0xffffffff)
        throw new Error(
          "this zip uses the zip64 format (over 65,535 files or 4 GB); unzip it and choose the folder instead",
        );
      if (n > MAX_ENTRIES || off + size > blob.size) throw new Error("not a readable zip file");
      var dir = new DataView(await blob.slice(off, off + size).arrayBuffer()),
        p = 0,
        out = [],
        dec = new TextDecoder();
      for (var k = 0; k < n; k++) {
        if (p + 46 > dir.byteLength || dir.getUint32(p, true) !== 0x02014b50)
          throw new Error("the zip file is damaged");
        var nameLen = dir.getUint16(p + 28, true);
        out.push({
          name: dec.decode(new Uint8Array(dir.buffer, p + 46, nameLen)),
          locked: !!(dir.getUint16(p + 8, true) & 1),
          method: dir.getUint16(p + 10, true),
          packed: dir.getUint32(p + 20, true),
          offset: dir.getUint32(p + 42, true),
        });
        p += 46 + nameLen + dir.getUint16(p + 30, true) + dir.getUint16(p + 32, true);
      }
      return out;
    }

    async function zipText(blob, e) {
      if (e.locked) throw new Error("password-protected");
      var h = new DataView(await blob.slice(e.offset, e.offset + 30).arrayBuffer());
      if (h.byteLength < 30 || h.getUint32(0, true) !== 0x04034b50)
        throw new Error("the zip file is damaged");
      var start = e.offset + 30 + h.getUint16(26, true) + h.getUint16(28, true),
        body = blob.slice(start, start + e.packed).stream();
      if (e.method !== 0 && e.method !== 8) throw new Error("unsupported zip compression");
      return textOf(e.method === 8 ? inflate(body, "deflate-raw") : body, e.name);
    }

    function wanted(name) {
      return (
        DATA_FILE.test(name) &&
        !/(^|\/)(__MACOSX\/|\.)/.test(name) &&
        !/CloudTrail-Digest/.test(name)
      );
    }

    /* ----- importing ----- */
    function slim(rec) {
      var ev = TL.normalize(rec),
        all = [];
      for (var i = 0; i < builtin.length; i++) {
        var f = TL.match(builtin[i], ev);
        if (f) all.push(f);
      }
      return {
        k: raws.length,
        id: ev.id,
        time: ev.time,
        actor: ev.actor,
        actor_type: ev.actor_type,
        access_key: ev.access_key,
        action: ev.action,
        source: ev.source,
        region: ev.region,
        source_ip: ev.source_ip,
        resource: ev.resource,
        error: ev.error,
        read_only: ev.read_only,
        signin_failed: ev.signin_failed,
        all: all,
      };
    }

    async function addText(text, res, tick) {
      var recs = TL.recordsFromText(text),
        batch = [];
      if (recs.partial) res.partial = true;
      res.count += recs.length;
      for (var i = 0; i < recs.length; i++) {
        var r = recs[i],
          id = r.eventID;
        if (id) {
          if (seen.has(id)) {
            res.dup++;
            continue;
          }
          seen.add(id);
        }
        var ev = slim(r);
        raws.push(r);
        times.push(ev.time);
        ids.push(ev.id);
        batch.push(ev);
        res.added++;
        if (batch.length === CHUNK) {
          post({ t: "events", events: batch });
          batch = [];
          tick();
          await breathe();
        }
      }
      if (batch.length) post({ t: "events", events: batch });
      return recs.length;
    }

    function order() {
      var o = new Uint32Array(raws.length);
      for (var i = 0; i < o.length; i++) o[i] = i;
      return o.sort(function (a, b) {
        return times[a] < times[b]
          ? -1
          : times[a] > times[b]
            ? 1
            : ids[a] < ids[b]
              ? -1
              : ids[a] > ids[b]
                ? 1
                : a - b;
      });
    }

    /* items: [{name, group?, file? , text?}]. Files that share a group (a folder) are reported as one line. */
    async function load(m) {
      cancelled = false;
      var total = 0,
        done = 0,
        results = [],
        groups = {},
        left = 0,
        current = "",
        from = raws.length;
      m.items.forEach(function (x) {
        total += x.file ? x.file.size : x.text.length;
      });

      function tick() {
        post({ t: "progress", done: done, total: total, name: current, events: raws.length });
      }

      function resultFor(name, isGroup) {
        if (isGroup && groups[name]) return groups[name];
        var r = { name: name, files: 0, count: 0, added: 0, dup: 0, skipped: 0, errors: [] };
        results.push(r);
        if (isGroup) groups[name] = r;
        return r;
      }

      async function one(name, getText, res, single) {
        current = name;
        tick();
        try {
          var n = await addText(await getText(), res, tick);
          res.files++;
          if (!n && single) throw new Error("no CloudTrail events in this file");
        } catch (err) {
          res.errors.push({ name: name, message: (err && err.message) || "could not be read" });
        }
      }
      for (var i = 0; i < m.items.length; i++) {
        var it = m.items[i],
          size = it.file ? it.file.size : it.text.length;
        if (cancelled) {
          left++;
          continue;
        }
        if (it.group && !wanted(it.name) && !/\.zip$/i.test(it.name)) {
          resultFor(it.group, true).skipped++;
          done += size;
          continue;
        }
        if (it.file && /\.zip$/i.test(it.name)) {
          var zres = resultFor(it.group || it.name, !!it.group);
          try {
            var entries = await zipEntries(it.file),
              base = done;
            for (var j = 0; j < entries.length; j++) {
              var e = entries[j];
              if (/\/$/.test(e.name)) continue;
              if (cancelled) {
                left++;
                continue;
              }
              if (!wanted(e.name)) {
                zres.skipped++;
                continue;
              }
              await one(e.name, zipText.bind(null, it.file, e), zres, false);
              done = base + (size * (j + 1)) / entries.length;
            }
            done = base;
            if (!zres.files && !zres.errors.length)
              throw new Error("no .json, .json.gz or .csv files inside");
          } catch (err) {
            zres.errors.push({ name: it.name, message: err.message });
          }
        } else {
          await one(
            it.name,
            function () {
              return it.file ? textOf(it.file.stream(), it.name) : it.text;
            },
            resultFor(it.group || it.name, !!it.group),
            !it.group,
          );
        }
        done += size;
      }
      for (var c = 0; c < (m.custom || []).length; c++) await runRule(m.custom[c], from);
      var o = order();
      post({ t: "loaded", tag: m.tag, results: results, total: raws.length, left: left, order: o });
    }

    /* ----- custom rules ----- */
    /* Rules people write can hold a regular expression that never finishes. Each one runs on its own, announced
     * before it starts, so the page knows which rule to blame if this worker goes quiet. */
    async function runRule(rule, from) {
      post({ t: "rulestart", id: rule.id });
      var ks = [],
        finds = [];
      for (var k = from || 0; k < raws.length; k++) {
        var f = TL.match(rule, TL.normalize(raws[k]));
        if (f) {
          ks.push(k);
          finds.push(f);
        }
        if (k % CHUNK === CHUNK - 1) {
          post({ t: "found", id: rule.id, ks: ks, finds: finds });
          ks = [];
          finds = [];
          await breathe();
        }
      }
      post({ t: "found", id: rule.id, ks: ks, finds: finds });
      post({ t: "ruledone", id: rule.id });
    }

    async function preview(m) {
      post({ t: "rulestart", id: m.rule.id, preview: true });
      var open = Object.assign({}, m.rule, { include_failed: true }),
        hits = [],
        failed = 0;
      for (var k = 0; k < raws.length; k++) {
        var ev = TL.normalize(raws[k]),
          f = TL.match(open, ev);
        if (f) {
          if (ev.error && !m.rule.include_failed) failed++;
          else hits.push({ time: ev.time, text: f.explanation });
        }
        if (k % CHUNK === CHUNK - 1) {
          post({ t: "alive" });
          await breathe();
        }
      }
      post({ t: "ruledone", id: m.rule.id });
      var first =
        hits.length > 50000
          ? hits.slice(0, 5)
          : hits
              .sort(function (a, b) {
                return a.time < b.time ? -1 : a.time > b.time ? 1 : 0;
              })
              .slice(0, 5);
      post({
        t: "preview",
        matches: hits.length,
        failed: failed,
        total: raws.length,
        first: first,
      });
    }

    var OPS = {
      init: function (m) {
        builtin = m.builtin;
      },
      load: load,
      run: async function (m) {
        for (var i = 0; i < m.rules.length; i++) await runRule(m.rules[i], 0);
        post({ t: "ran" });
      },
      preview: preview,
      raw: function (m) {
        post({ t: "raw", k: m.k, text: raws[m.k] ? JSON.stringify(raws[m.k], null, 2) : "" });
      },
      clear: function () {
        raws = [];
        times = [];
        ids = [];
        seen = new Set();
      },
    };
    return {
      handle: function (m) {
        if (m.op === "cancel") {
          cancelled = true;
          return;
        } // must not wait behind the import it cancels
        queue = queue
          .then(function () {
            return OPS[m.op](m);
          })
          .catch(function (e) {
            post({ t: "failed", op: m.op, message: (e && e.message) || String(e) });
          });
      },
    };
  }
  if (typeof module !== "undefined" && module.exports) module.exports = TrailLensSession;
  else root.TrailLensSession = TrailLensSession;
})(typeof window !== "undefined" ? window : this);
