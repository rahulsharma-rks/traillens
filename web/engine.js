/* TrailLens engine: parser, normalizer, rules, noise controls, redaction and reports.
 * Pure functions, no DOM. The same code runs in the page, in the background worker
 * (host.js turns TrailLensEngine into the worker's source) and in Node for the tests. */
(function (root) {
  "use strict";
  function TrailLensEngine() {
    "use strict";

    var SEVERITIES = ["info", "low", "medium", "high", "critical"];
    var RANK = {};
    SEVERITIES.forEach(function (s, i) {
      RANK[s] = i;
    });
    var RESOURCE_KEYS = [
      "groupId",
      "instanceId",
      "bucketName",
      "userName",
      "roleName",
      "groupName",
      "policyArn",
      "keyId",
      "trailName",
      "name",
      "snapshotId",
      "dBInstanceIdentifier",
      "detectorId",
      "configurationRecorderName",
      "functionName",
      "volumeId",
      "imageId",
      "dBSnapshotIdentifier",
      "dBClusterSnapshotIdentifier",
      "logGroupName",
      "secretId",
      "tableName",
      "dBClusterIdentifier",
      "fileSystemId",
      "backupVaultName",
      "roleArn",
      "documentName",
      "target",
      "policyId",
      "subscriptionArn",
    ];
    /* Enterprise tactics as of ATT&CK v20. v19 replaced Defense Evasion with Stealth and Defense Impairment. */
    var TACTICS = [
      "reconnaissance",
      "resource-development",
      "initial-access",
      "execution",
      "persistence",
      "privilege-escalation",
      "stealth",
      "defense-impairment",
      "credential-access",
      "discovery",
      "lateral-movement",
      "collection",
      "command-and-control",
      "exfiltration",
      "impact",
    ];

    function isObj(x) {
      return x !== null && typeof x === "object" && !Array.isArray(x);
    }

    /* ---------- parsing ---------- */
    function recordsFromText(text) {
      text = text.replace(/^\uFEFF/, "").trim();
      if (!text) return [];
      if (text[0] !== "{" && text[0] !== "[" && looksLikeCsv(text)) return recordsFromCsv(text);
      var doc;
      try {
        doc = JSON.parse(text);
      } catch (e) {
        doc = [];
        text.split(/\r?\n/).forEach(function (line, i) {
          line = line.trim();
          if (!line) return;
          try {
            doc.push(JSON.parse(line));
          } catch (e2) {
            throw new Error("line " + (i + 1) + " is not valid JSON");
          }
        });
      }
      if (isObj(doc)) {
        if (Array.isArray(doc.Records)) doc = doc.Records;
        else if (Array.isArray(doc.Events))
          doc = doc.Events; // aws cloudtrail lookup-events
        else if ("eventName" in doc) doc = [doc];
        else if (Array.isArray(doc.configurationItems))
          throw new Error(
            "this is an AWS Config snapshot, which is not supported yet; TrailLens reads CloudTrail events",
          );
        else throw new Error("JSON object has no 'Records' list; is this a CloudTrail export?");
      }
      if (!Array.isArray(doc)) throw new Error("expected a list of CloudTrail records");
      return doc
        .map(function (r) {
          if (!isObj(r) || typeof r.CloudTrailEvent !== "string") return r;
          try {
            return JSON.parse(r.CloudTrailEvent);
          } catch (e) {
            return null;
          }
        })
        .filter(function (r) {
          return isObj(r) && "eventName" in r;
        });
    }

    /* ---------- CSV: CloudTrail console event history, CloudTrail Lake and Athena results ---------- */
    function squash(h) {
      return h.toLowerCase().replace(/[^a-z0-9]/g, "");
    }

    function looksLikeCsv(text) {
      var nl = text.indexOf("\n"),
        first = squash(nl < 0 ? text : text.slice(0, nl));
      return first.indexOf("eventname") >= 0 || first.indexOf("eventjson") >= 0;
    }

    /* RFC 4180: quoted fields may hold commas, line breaks and doubled quotes. */
    function parseCsv(text) {
      var rows = [],
        row = [],
        i = 0,
        n = text.length;
      while (i < n) {
        var v = "";
        if (text[i] === '"') {
          i++;
          for (;;) {
            var qAt = text.indexOf('"', i);
            if (qAt < 0) throw new Error("CSV has an unclosed quote near row " + (rows.length + 1));
            v += text.slice(i, qAt);
            i = qAt + 1;
            if (text[i] === '"') {
              v += '"';
              i++;
            } else break;
          }
        }
        var end = i;
        while (end < n && text[end] !== "," && text[end] !== "\n" && text[end] !== "\r") end++;
        v += text.slice(i, end);
        i = end;
        row.push(v);
        if (i < n && text[i] === ",") {
          i++;
          if (i === n) row.push("");
          continue;
        }
        if (text[i] === "\r") i++;
        if (text[i] === "\n") i++;
        if (row.length > 1 || row[0] !== "") rows.push(row);
        row = [];
      }
      if (row.length) rows.push(row);
      return rows;
    }

    /* Athena lower-cases struct field names; put back the ones the engine and rules read. */
    var CASE = {
      principalid: "principalId",
      accountid: "accountId",
      accesskeyid: "accessKeyId",
      username: "userName",
      invokedby: "invokedBy",
      sessioncontext: "sessionContext",
      sessionissuer: "sessionIssuer",
      mfaauthenticated: "mfaAuthenticated",
      creationdate: "creationDate",
      resourcetype: "resourceType",
      resourcename: "resourceName",
      mfaused: "MFAUsed",
      consolelogin: "ConsoleLogin",
    };

    /* Athena and Lake print structs and maps as {type=IAMUser, arn=arn:aws:..., sessioncontext={...}}. Best effort. */
    function parseStruct(text) {
      var i = 0;
      function ws() {
        while (text[i] === " ") i++;
      }

      function scalar() {
        var start = i,
          depth = 0;
        while (i < text.length) {
          var c = text[i];
          if (c === "{" || c === "[") depth++;
          else if (c === "}" || c === "]") {
            if (!depth) break;
            depth--;
          } else if (c === "," && !depth && /^, ?[\w:./-]+=/.test(text.slice(i, i + 80))) break;
          i++;
        }
        return text.slice(start, i).trim();
      }

      function struct() {
        var out = {};
        i++;
        for (;;) {
          ws();
          if (i >= text.length) throw new Error("bad struct");
          if (text[i] === "}") {
            i++;
            return out;
          }
          if (text[i] === ",") {
            i++;
            continue;
          }
          var eq = text.indexOf("=", i);
          if (eq < 0) throw new Error("bad struct");
          var key = text.slice(i, eq).trim(),
            val;
          i = eq + 1;
          key = own(CASE, key) ? CASE[key] : key;
          if (text[i] === "{" && /^\{(\}|\s*[\w:./-]+=)/.test(text.slice(i, i + 200)))
            val = struct();
          else val = scalar();
          if (key !== "__proto__" && val !== "null" && val !== "") out[key] = val;
        }
      }
      var r = struct();
      return r;
    }

    function own(o, k) {
      return Object.prototype.hasOwnProperty.call(o, k);
    }

    function cell(v) {
      v = (v || "").trim();
      if (!v || v === "null" || v === "-") return null;
      if (v[0] !== "{" && v[0] !== "[") return v;
      try {
        return JSON.parse(v);
      } catch (e) {
        /* not JSON */
      }
      if (v[0] !== "{") return v;
      try {
        var o = parseStruct(v);
        Object.keys(o).forEach(function (k) {
          var x = o[k];
          if (x === "true" || x === "false") o[k] = x === "true";
          // nested values arrive as JSON text; policy documents are text in the original record too
          else if (
            typeof x === "string" &&
            (x[0] === "{" || x[0] === "[") &&
            !/policy|document/i.test(k)
          ) {
            try {
              o[k] = JSON.parse(x);
            } catch (e) {
              /* keep text */
            }
          }
        });
        return o;
      } catch (e) {
        return v;
      }
    }

    var CSV_FIELDS = {
      eventname: "eventName",
      eventsource: "eventSource",
      awsregion: "awsRegion",
      region: "awsRegion",
      sourceipaddress: "sourceIPAddress",
      useragent: "userAgent",
      errorcode: "errorCode",
      errormessage: "errorMessage",
      eventid: "eventID",
      eventtype: "eventType",
      recipientaccountid: "recipientAccountId",
      eventcategory: "eventCategory",
      requestid: "requestID",
    };
    var CSV_OBJECTS = {
      useridentity: "userIdentity",
      requestparameters: "requestParameters",
      responseelements: "responseElements",
      additionaleventdata: "additionalEventData",
    };

    function csvTime(v) {
      v = (v || "").trim();
      var m = /^(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(?:\.\d+)?\s*(Z|UTC)?$/.exec(v);
      return m ? m[1] + "T" + m[2] + "Z" : v;
    }

    function recordsFromCsv(text) {
      var rows = parseCsv(text),
        head = (rows.shift() || []).map(squash),
        col = {};
      head.forEach(function (h, i) {
        if (h !== "constructor" && !own(col, h)) col[h] = i;
      });
      if (!own(col, "eventjson") && !(own(col, "eventname") && own(col, "eventtime"))) {
        throw new Error("CSV needs at least the eventName and eventTime columns");
      }

      function get(row, k) {
        return own(col, k) ? row[col[k]] : undefined;
      }
      var out = rows
        .map(function (row) {
          if (own(col, "eventjson")) {
            try {
              var full = JSON.parse(get(row, "eventjson"));
              if (isObj(full) && "eventName" in full) return full;
            } catch (e) {
              /* use the columns */
            }
          }
          var rec = {};
          Object.keys(CSV_FIELDS).forEach(function (k) {
            var v = get(row, k);
            if (v && v !== "null" && v !== "-") rec[CSV_FIELDS[k]] = v;
          });
          Object.keys(CSV_OBJECTS).forEach(function (k) {
            var v = cell(get(row, k));
            if (v !== null) rec[CSV_OBJECTS[k]] = v;
          });
          rec.eventTime = csvTime(get(row, "eventtime"));
          rec.readOnly = /^true$/i.test(get(row, "readonly") || "");
          if (!isObj(rec.userIdentity)) {
            var user = cell(get(row, "username") || get(row, "useridentityusername")),
              arn = cell(get(row, "useridentityarn") || get(row, "arn"));
            rec.userIdentity = {
              type: cell(get(row, "useridentitytype")) || (user === "root" ? "Root" : "Unknown"),
            };
            if (user) rec.userIdentity.userName = user;
            if (arn) rec.userIdentity.arn = arn;
          }
          var res = cell(get(row, "resources"));
          if (Array.isArray(res) && isObj(res[0]) && typeof res[0].resourceName === "string")
            rec.traillensResource = res[0].resourceName;
          else if (get(row, "resourcename")) rec.traillensResource = get(row, "resourcename");
          return rec;
        })
        .filter(function (r) {
          return r.eventName;
        });
      // A summary CSV has no request parameters, so rules that inspect them cannot fire. Callers should say so.
      if (!own(col, "requestparameters") && !own(col, "eventjson")) out.partial = true;
      return out;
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
      return [identity.arn || identity.principalId || identity.userName || "unknown", t];
    }

    function resourceOf(req) {
      if (!isObj(req)) return "";
      for (var i = 0; i < RESOURCE_KEYS.length; i++) {
        var v = req[RESOURCE_KEYS[i]];
        if (typeof v === "string" && v) return v;
      }
      var items =
        isObj(req.instancesSet) && Array.isArray(req.instancesSet.items)
          ? req.instancesSet.items
          : [];
      var ids = items
        .map(function (i) {
          return isObj(i) ? i.instanceId : "";
        })
        .filter(function (x) {
          return typeof x === "string" && x;
        });
      if (ids.length) return ids[0] + (ids.length > 1 ? " (+" + (ids.length - 1) + " more)" : "");
      return "";
    }

    function str(v) {
      return v === undefined || v === null || v === "" ? "" : String(v);
    }

    function normalize(rec) {
      var identity = isObj(rec.userIdentity) ? rec.userIdentity : {};
      var a = actorOf(identity);
      var req = rec.requestParameters;
      var err = rec.errorCode || "";
      if (err && rec.errorMessage) err = err + ": " + rec.errorMessage;
      return {
        id: str(rec.eventID),
        time: str(rec.eventTime),
        actor: String(a[0]),
        actor_type: a[1],
        access_key: str(identity.accessKeyId),
        action: str(rec.eventName),
        source: str(rec.eventSource),
        region: str(rec.awsRegion),
        source_ip: str(rec.sourceIPAddress),
        resource: resourceOf(req) || str(rec.traillensResource),
        error: String(err),
        read_only: !!rec.readOnly,
        request: isObj(req) ? req : {},
        raw: rec,
        findings: [],
        // a failed console sign-in carries no errorCode, only this
        signin_failed:
          rec.eventName === "ConsoleLogin" &&
          isObj(rec.responseElements) &&
          rec.responseElements.ConsoleLogin === "Failure",
      };
    }

    function topSeverity(ev) {
      if (ev.top) return ev.top; // cached by the page, which works on very large lists
      if (!ev.findings.length) return "none";
      return ev.findings.reduce(function (m, f) {
        return RANK[f.severity] > RANK[m] ? f.severity : m;
      }, ev.findings[0].severity);
    }

    /* ---------- rules ---------- */
    function getValues(obj, path) {
      var current = [obj],
        segs = path.split(".");
      for (var s = 0; s < segs.length; s++) {
        var m = /^(.*)\[\*\]$/.exec(segs[s]);
        var name = m ? m[1] : segs[s],
          wild = !!m,
          next = [];
        for (var i = 0; i < current.length; i++) {
          var v = current[i];
          if (isObj(v) && Object.prototype.hasOwnProperty.call(v, name)) {
            var x = v[name];
            if (wild) {
              if (Array.isArray(x)) next = next.concat(x);
            } else next.push(x);
          }
        }
        current = next;
        if (!current.length) break;
      }
      return current;
    }

    function same(a, b) {
      return typeof a === typeof b && a === b;
    }

    var RE_CACHE = {};
    function compiled(src) {
      return own(RE_CACHE, src) ? RE_CACHE[src] : (RE_CACHE[src] = new RegExp(src));
    }

    /* Nested repeats such as (a+)+ can take exponential time on the wrong input.
     * This is a warning, not a proof: the background worker's time limit is the real protection. */
    function regexRisk(src) {
      var stack = [],
        inClass = false,
        risky = false;
      src = String(src);
      for (var i = 0; i < src.length; i++) {
        var c = src[i];
        if (c === "\\") {
          i++;
          continue;
        }
        if (inClass) {
          if (c === "]") inClass = false;
          continue;
        }
        if (c === "[") {
          inClass = true;
          continue;
        }
        if (c === "(") {
          stack.push({ inner: false });
          continue;
        }
        var open = /^(\*|\+|\{\d+,\d*\})/.test(src.slice(i, i + 12));
        if (c === ")") {
          var g = stack.pop() || { inner: false },
            rep = /^(\*|\+|\{\d+,\d*\})/.test(src.slice(i + 1, i + 13));
          if (rep && g.inner) risky = true;
          if (stack.length && (g.inner || rep)) stack[stack.length - 1].inner = true;
          continue;
        }
        if (stack.length && open) stack[stack.length - 1].inner = true;
      }
      return risky;
    }

    function ruleRegexes(cond) {
      if (!cond) return [];
      var kids = cond.all || cond.any || (cond.not ? [cond.not] : null);
      if (kids)
        return kids.reduce(function (a, c) {
          return a.concat(ruleRegexes(c));
        }, []);
      return cond.op === "regex" ? [String(cond.value)] : [];
    }

    function ruleRisk(rule) {
      return ruleRegexes(rule.when).some(regexRisk);
    }

    /* True when a policy has an Allow statement for everyone with no condition limiting it.
     * Statements are read one by one: "Deny everyone who is not using TLS" is common and harmless. */
    function publicPolicy(p) {
      if (typeof p === "string") {
        try {
          p = JSON.parse(p[0] === "%" ? decodeURIComponent(p) : p);
        } catch (e) {
          return false;
        }
      }
      if (!isObj(p)) return false;
      return [].concat(p.Statement || []).some(function (st) {
        if (
          !isObj(st) ||
          st.Effect !== "Allow" ||
          (isObj(st.Condition) && Object.keys(st.Condition).length)
        )
          return false;
        var who = isObj(st.Principal) ? st.Principal.AWS : st.Principal;
        return [].concat(who === undefined ? [] : who).indexOf("*") >= 0;
      });
    }

    /* Accounts other than the record's own that a value gives access to: an account ID, an ARN, or the Allow
     * statements of a policy. */
    function outsideAccounts(v, rec) {
      var own = str(
          rec.recipientAccountId || (isObj(rec.userIdentity) ? rec.userIdentity.accountId : ""),
        ),
        out = [];
      function take(x) {
        var m = /^(\d{12})$|^arn:aws[a-z-]*:(?:iam|sts)::(\d{12}):/.exec(String(x)),
          id = m && (m[1] || m[2]);
        if (id && id !== own && out.indexOf(id) < 0) out.push(id);
      }
      if (typeof v === "string" && /^\s*(\{|%7B)/i.test(v)) {
        try {
          v = JSON.parse(v[0] === "%" ? decodeURIComponent(v) : v);
        } catch (e) {
          return out;
        }
      }
      if (isObj(v))
        [].concat(v.Statement || []).forEach(function (st) {
          if (isObj(st) && st.Effect === "Allow" && isObj(st.Principal))
            [].concat(st.Principal.AWS || []).forEach(take);
        });
      else take(v);
      return own ? out : [];
    }

    function accountsIn(cond, rec) {
      var kids = cond.all || cond.any;
      if (kids)
        return kids.reduce(function (a, c) {
          return a.concat(accountsIn(c, rec));
        }, []);
      if (cond.op !== "outside_account") return [];
      return getValues(rec, cond.path).reduce(function (a, v) {
        return a.concat(outsideAccounts(v, rec));
      }, []);
    }

    function applyOp(op, value, target, rec) {
      switch (op) {
        case "equals":
          return same(value, target);
        case "not_equals":
          return !same(value, target);
        case "in":
          return target.some(function (t) {
            return same(value, t);
          });
        case "contains":
          if (typeof value === "string") return value.indexOf(String(target)) >= 0;
          if (Array.isArray(value)) return value.indexOf(target) >= 0;
          return false;
        case "startswith":
          return typeof value === "string" && value.indexOf(String(target)) === 0;
        case "endswith":
          return (
            typeof value === "string" && value.slice(-String(target).length) === String(target)
          );
        case "public_policy":
          return publicPolicy(value);
        case "outside_account":
          return outsideAccounts(value, rec).length > 0;
        case "regex":
          return typeof value === "string" && compiled(target).test(value);
      }
      return false;
    }

    function evalCondition(cond, rec) {
      if (cond.all)
        return cond.all.every(function (c) {
          return evalCondition(c, rec);
        });
      if (cond.any)
        return cond.any.some(function (c) {
          return evalCondition(c, rec);
        });
      if (cond.not) return !evalCondition(cond.not, rec);
      var values = getValues(rec, cond.path);
      if (cond.op === "exists") return values.length > 0;
      if (cond.op === "not_exists") return values.length === 0;
      return values.some(function (v) {
        return applyOp(cond.op, v, cond.value, rec);
      });
    }

    function explain(text, ev, accounts) {
      return text.replace(
        /\{(actor|resource|source_ip|action|region|accounts)\}/g,
        function (_, k) {
          if (k === "accounts") return (accounts || []).join(", ") || "another account";
          return k === "resource" ? ev.resource || "(unspecified)" : ev[k];
        },
      );
    }

    function match(rule, ev) {
      if (rule.correlate) return null; // looks at several events; see correlate()
      if (rule.events && rule.events.length && rule.events.indexOf(ev.action) < 0) return null;
      if (rule.source && ev.source !== rule.source) return null;
      if (ev.error && !rule.include_failed) return null;
      if (rule.when && !evalCondition(rule.when, ev.raw)) return null;
      var acc = rule.outside
        ? accountsIn(rule.when, ev.raw).filter(function (a, i, all) {
            return all.indexOf(a) === i;
          })
        : null;
      var f = {
        rule_id: rule.id,
        name: rule.name,
        severity: rule.severity,
        explanation: explain(rule.description, ev, acc),
      };
      if (acc) f.accounts = acc; // the page can hide the flag when every one of these is trusted
      return f;
    }

    function analyze(records, rules, disabled) {
      var off = disabled || {};
      var active = rules.filter(function (r) {
        return !off[r.id];
      });
      var events = records.map(function (rec) {
        var ev = normalize(rec);
        active.forEach(function (r) {
          var f = match(r, ev);
          if (f) ev.findings.push(f);
        });
        ev.findings.sort(function (a, b) {
          return (
            RANK[b.severity] - RANK[a.severity] ||
            (a.rule_id < b.rule_id ? -1 : a.rule_id > b.rule_id ? 1 : 0)
          );
        });
        return ev;
      });
      events.sort(function (a, b) {
        return a.time < b.time ? -1 : a.time > b.time ? 1 : a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
      });
      correlate(events, active, "findings").hits.forEach(function (h) {
        h.e.findings.push(h.f);
      });
      events.forEach(function (ev) {
        if (ev.findings.length > 1) ev.findings.sort(byRisk);
      });
      return events;
    }
    /* Highest severity first; at equal severity a finding about a whole sequence is the headline. */
    function byRisk(a, b) {
      return (
        RANK[b.severity] - RANK[a.severity] ||
        (b.linked ? 1 : 0) - (a.linked ? 1 : 0) ||
        (a.rule_id < b.rule_id ? -1 : a.rule_id > b.rule_id ? 1 : 0)
      );
    }

    /* ---------- rules that look at several events ---------- */
    /* Who is behind an event. Sessions of one role count as that role; an Identity Center session names a person,
     * who may hold several permission sets. */
    function identityOf(e) {
      if (e.actor_type !== "AssumedRole") return e.actor;
      var at = e.actor.indexOf("/");
      if (at < 0) return e.actor;
      return e.actor.indexOf("AWSReservedSSO_") === 0
        ? e.actor.slice(at + 1)
        : e.actor.slice(0, at);
    }
    /* The network an address belongs to: /24 for IPv4, /48 for IPv6, "" when it is not an address. */
    function networkOf(ip) {
      var g = ipGroups(ip);
      if (!g) return "";
      if (
        PRIVATE_NETS.some(function (c) {
          return inCidr(g, c);
        })
      )
        return "private"; // servers move around inside one network
      return g[5] === 0xffff && !g[0]
        ? "4:" + g[6] + "." + (g[7] >> 8)
        : "6:" + g.slice(0, 3).join(":");
    }

    var PRIVATE_NETS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"].map(parseCidr);
    /* A person or a long-lived IAM user, as opposed to a role that software assumes. */
    function isPerson(e) {
      return e.actor_type !== "AssumedRole" || e.actor.indexOf("AWSReservedSSO_") === 0;
    }

    /* events: in time order. key: the property holding each event's single-event findings.
     * Returns {hits: [{e, f}], chains: [[event, ...]]}; f.chain is an index into chains.
     *
     * rule.correlate is one of
     *   {type: new_network, who: person|role, min_events, min_days, max_networks}
     *        any rule event (or any event at all) from a network this identity has not used before
     *   {type: first_use, min_days}                the first time this identity calls one of the rule's events
     *   {type: new_region, min_events, min_days}   a rule event in a region where nothing was changed before
     *   {type: sequence, within_minutes, at_least, start, strong_start: [rule ids], stages: {name: [rule ids]}}
     *        begins only with the start stage; later steps must come from the same network or a user made during it
     *   {type: follows, rule, within_minutes}      a rule event during or after that sequence
     *   {type: repeats, rules, within_minutes, distinct_actions} */
    function correlate(events, rules, key) {
      var hits = [],
        chains = [],
        nets = new Map(),
        known = new Map(),
        owner = new Map(),
        regions = new Map(),
        runs = {},
        MIN = 60000;
      var of = function (t) {
        return rules.filter(function (r) {
          return r.correlate && r.correlate.type === t;
        });
      };
      var newNet = of("new_network"),
        newRegion = of("new_region"),
        seqs = of("sequence"),
        follows = of("follows"),
        repeats = of("repeats"),
        firstUse = of("first_use"),
        used = new Set();
      seqs.concat(repeats).forEach(function (r) {
        runs[r.id] = new Map();
      });

      function hit(r, e, chain) {
        var f = {
          rule_id: r.id,
          name: r.name,
          severity: r.severity,
          explanation: explain(r.description, e),
          linked: true,
        };
        if (chain !== undefined) f.chain = chain;
        hits.push({ e: e, f: f });
        return f;
      }

      function add(chain, e) {
        var c = chains[chain];
        if (c.indexOf(e, Math.max(0, c.length - 50)) < 0) c.push(e);
      }

      function netOf(ip) {
        var n = nets.get(ip);
        if (n === undefined) {
          n = networkOf(ip);
          nets.set(ip, n);
        }
        return n;
      }
      /* An IAM user acts for whoever just created it or gave it keys, so an attacker switching users stays one story. */
      function threadOf(e, who, windowMs) {
        var o = e.actor_type === "IAMUser" ? owner.get(e.actor) : null;
        return o && e.ms - o.ms <= windowMs ? o.by : who;
      }

      function isRead(e) {
        return follows.some(function (fr) {
          return fr.events.indexOf(e.action) >= 0;
        });
      }

      function readKey(e, who, net) {
        return who + "\n" + net + "\n" + e.action + "\n" + e.resource;
      }
      var usual = new Set(),
        changes = 0,
        first = NaN,
        places = new Map(),
        BUSY = 100;

      events.forEach(function (e) {
        if (e.ms === undefined) e.ms = Date.parse(e.time);
        if (isNaN(e.ms)) return;
        if (isNaN(first)) first = e.ms;
        var ok = !e.error && !e.signin_failed,
          who = identityOf(e),
          own = e[key],
          ids = [],
          net = netOf(e.source_ip),
          fresh = [];
        for (var i = 0; i < own.length; i++) if (!own[i].linked) ids.push(own[i].rule_id); // ignore results of an earlier run

        // A denied call still proves the credentials work, so it counts here. A failed sign-in does not.
        if (net && !e.signin_failed && newNet.length) {
          var k = known.get(who);
          if (!k) {
            k = { n: 0, since: e.ms, nets: new Set() };
            known.set(who, k);
          }
          var place = places.get(net); // a network the organisation already works from is not new for anybody
          if (!place) {
            place = { n: 0, since: e.ms };
            places.set(net, place);
          }
          if (!k.nets.has(net)) {
            newNet.forEach(function (r) {
              var c = r.correlate;
              if (r.events.length ? r.events.indexOf(e.action) < 0 : e.action === "ConsoleLogin")
                return;
              if ((c.who === "person") !== isPerson(e)) return;
              // only judge someone with enough history who does not move around all the time
              if (
                k.n < c.min_events ||
                e.ms - k.since < c.min_days * 1440 * MIN ||
                k.nets.size > c.max_networks
              )
                return;
              if (place.n >= BUSY && e.ms - place.since >= c.min_days * 1440 * MIN) return;
              ids.push(r.id);
              fresh.push(hit(r, e));
            });
            k.nets.add(net);
          }
          k.n++;
          place.n++;
        }

        if (ok && !e.read_only && e.region) {
          // looking around a region does not make it a region you use
          if (!regions.has(e.region)) {
            newRegion.forEach(function (r) {
              if (
                r.events.indexOf(e.action) < 0 ||
                changes < r.correlate.min_events ||
                e.ms - first < r.correlate.min_days * 1440 * MIN
              )
                return;
              ids.push(r.id);
              hit(r, e);
            });
            regions.set(e.region, 1);
          }
          changes++;
        }

        firstUse.forEach(function (r) {
          if (!ok || r.events.indexOf(e.action) < 0 || (r.source && e.source !== r.source)) return;
          var key = r.id + "\n" + who;
          if (used.has(key)) return;
          used.add(key);
          // without some history, everything looks like a first time
          if (e.ms - first < r.correlate.min_days * 1440 * MIN) return;
          ids.push(r.id);
          hit(r, e);
        });

        repeats.forEach(function (r) {
          var c = r.correlate;
          if (
            !ids.some(function (id) {
              return c.rules.indexOf(id) >= 0;
            })
          )
            return;
          var W = c.within_minutes * MIN,
            run = runs[r.id].get(who);
          if (!run || e.ms - run.last > W) {
            run = { steps: [], last: 0, chain: -1 };
            runs[r.id].set(who, run);
          }
          run.last = e.ms;
          if (run.chain >= 0) {
            add(run.chain, e);
            return;
          }
          run.steps = run.steps.filter(function (s) {
            return e.ms - s.ms <= W;
          });
          run.steps.push(e);
          if (
            new Set(
              run.steps.map(function (s) {
                return s.action;
              }),
            ).size >= c.distinct_actions
          ) {
            run.chain = chains.push(run.steps.slice()) - 1;
            hit(r, e, run.chain);
            ids.push(r.id);
          }
        });

        seqs.forEach(function (r) {
          var c = r.correlate,
            W = c.within_minutes * MIN,
            thread = threadOf(e, who, W),
            run = runs[r.id].get(thread);
          if (run && e.ms - run.last > W) {
            runs[r.id].delete(thread);
            run = null;
          }
          var names = ids.length
            ? Object.keys(c.stages).filter(function (n) {
                return c.stages[n].some(function (id) {
                  return ids.indexOf(id) >= 0;
                });
              })
            : [];
          var starts = names.indexOf(c.start) >= 0;
          if (starts) {
            if (!run) {
              run = {
                nets: new Set(),
                names: new Set(),
                steps: [],
                last: e.ms,
                chain: -1,
                done: false,
                read: new Set(),
                early: [],
              };
              runs[r.id].set(thread, run);
            }
            run.nets.add(net);
          }
          // the real person may be working from the office at the same time: that is not part of the sequence
          var made = thread !== who && owner.get(e.actor).made; // a user created along the way, not one that existed before
          var member = run && (starts || made || run.nets.has(net));
          if (member && ids.length) {
            if (names.length) run.last = e.ms;
            names.forEach(function (n) {
              run.names.add(n);
            });
            if (run.chain >= 0) add(run.chain, e);
            else run.steps.push(e);
            var strong =
                c.strong_start &&
                c.strong_start.some(function (id) {
                  return ids.indexOf(id) >= 0;
                }),
              complete = !run.done && run.names.size >= c.at_least;
            if (run.chain < 0 && (strong || complete)) run.chain = chains.push(run.steps) - 1;
            if (run.chain >= 0)
              fresh.forEach(function (f) {
                f.chain = run.chain;
              });
            if (complete) {
              run.done = true;
              hit(r, e, run.chain);
            }
          }
          if (member) {
            // reads from before the alarm are kept, and flagged if it goes off
            if (ok && isRead(e) && !usual.has(readKey(e, who, net))) run.early.push(e);
            if (run.chain >= 0 && run.early.length) {
              run.early.forEach(function (x) {
                follows.forEach(function (fr) {
                  if (
                    fr.correlate.rule !== r.id ||
                    fr.events.indexOf(x.action) < 0 ||
                    x.ms - run.last > fr.correlate.within_minutes * MIN
                  )
                    return;
                  add(run.chain, x);
                  var what = x.actor + "\n" + x.action + "\n" + x.resource;
                  if (!run.read.has(what)) {
                    run.read.add(what);
                    hit(fr, x, run.chain);
                  }
                });
              });
              run.early = [];
            }
          }
          if (
            ok &&
            e.resource &&
            e.resource !== e.actor &&
            (e.action === "CreateUser" ||
              e.action === "CreateAccessKey" ||
              e.action === "CreateLoginProfile")
          ) {
            // a user made by the real person elsewhere does not belong to a sequence running in parallel
            if (!run || member)
              owner.set(e.resource, {
                by: thread,
                ms: e.ms,
                made:
                  e.action === "CreateUser" ||
                  !!(
                    owner.get(e.resource) &&
                    owner.get(e.resource).made &&
                    e.ms - owner.get(e.resource).ms <= W
                  ),
              });
            else owner.delete(e.resource);
          }
        });
        // remember ordinary reads: the same item from the same network, before anything suspicious
        if (
          ok &&
          isRead(e) &&
          !seqs.some(function (r) {
            return runs[r.id].has(threadOf(e, who, r.correlate.within_minutes * MIN));
          })
        )
          usual.add(readKey(e, who, net));
      });
      chains.forEach(function (c) {
        c.sort(function (a, b) {
          return a.ms - b.ms;
        });
      });
      return { hits: hits, chains: chains };
    }

    /* ---------- IP ranges, actor patterns, noise controls ---------- */
    /* Returns eight 16-bit groups, IPv4 mapped into ::ffff:0:0/96, or null. */
    function ipGroups(t) {
      var m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(t);
      if (m) {
        var b = m.slice(1).map(Number);
        return b.some(function (x) {
          return x > 255;
        })
          ? null
          : [0, 0, 0, 0, 0, 0xffff, b[0] * 256 + b[1], b[2] * 256 + b[3]];
      }
      if (!/^[0-9a-f:]+$/i.test(t) || t.indexOf(":") < 0) return null;
      var halves = t.split("::");
      if (halves.length > 2) return null;
      var l = halves[0] ? halves[0].split(":") : [],
        r = halves[1] ? halves[1].split(":") : [];
      var gap = 8 - l.length - r.length;
      if (halves.length === 2 ? gap < 1 : gap !== 0) return null;
      while (gap-- > 0) l.push("0");
      var g = l.concat(r);
      return g.every(function (x) {
        return /^[0-9a-f]{1,4}$/i.test(x);
      })
        ? g.map(function (x) {
            return parseInt(x, 16);
          })
        : null;
    }

    function parseCidr(t) {
      var p = String(t).trim().split("/"),
        g = ipGroups(p[0]);
      if (!g || p.length > 2) return null;
      var v4 = p[0].indexOf(":") < 0,
        max = v4 ? 32 : 128;
      if (p.length === 2 && !/^\d{1,3}$/.test(p[1])) return null;
      var bits = p.length === 2 ? Number(p[1]) : max;
      return bits > max ? null : { groups: g, bits: v4 ? bits + 96 : bits, size: bits };
    }

    function inCidr(groups, c) {
      for (var i = 0, left = c.bits; i < 8 && left > 0; i++, left -= 16) {
        var shift = left >= 16 ? 0 : 16 - left;
        if (groups[i] >> shift !== c.groups[i] >> shift) return false;
      }
      return true;
    }
    /* "*" matches any run of characters. Deliberately not a regex, so a pattern can never be slow. */
    function glob(pattern, text) {
      var parts = pattern.split("*");
      if (parts.length === 1) return pattern === text;
      if (text.indexOf(parts[0]) !== 0) return false;
      var at = parts[0].length,
        last = parts[parts.length - 1];
      for (var i = 1; i < parts.length - 1; i++) {
        var f = text.indexOf(parts[i], at);
        if (f < 0) return false;
        at = f + parts[i].length;
      }
      return text.length - last.length >= at && text.slice(text.length - last.length) === last;
    }

    /* A quiet entry: {kind: "actor"|"ip", value, rule: id or "", critical: bool}. Returns a problem, or "". */
    function checkQuiet(q) {
      var v = String((q && q.value) || "").trim();
      if (!v) return "Enter an actor or an IP range";
      if (q.kind === "ip") {
        var c = parseCidr(v);
        if (!c) return '"' + v + '" is not an IP address or CIDR range';
        if (c.size === 0) return "A /0 range covers every address, so it would hide everything";
        return "";
      }
      if (q.kind !== "actor") return "Choose actor or IP range";
      return /^\*+$/.test(v) ? '"*" matches every actor, so it would hide everything' : "";
    }
    /* Returns fn(event, finding) -> true when the finding should be hidden. Critical findings stay unless opted in. */
    function compileQuiet(list) {
      var items = (list || [])
        .filter(function (q) {
          return !checkQuiet(q);
        })
        .map(function (q) {
          return {
            kind: q.kind,
            value: String(q.value).trim(),
            rule: q.rule || "",
            critical: !!q.critical,
            cidr: q.kind === "ip" ? parseCidr(q.value) : null,
          };
        });
      var hits = { actor: new Map(), ip: new Map() };
      function matching(kind, value) {
        var m = hits[kind].get(value);
        if (!m) {
          var g = kind === "ip" ? ipGroups(value) : null;
          m = items.filter(function (q) {
            return (
              q.kind === kind && (kind === "ip" ? g && inCidr(g, q.cidr) : glob(q.value, value))
            );
          });
          hits[kind].set(value, m);
        }
        return m;
      }
      return function (ev, f) {
        if (!items.length) return false;
        function covers(q) {
          return (!q.rule || q.rule === f.rule_id) && (f.severity !== "critical" || q.critical);
        }
        return (
          matching("actor", ev.actor).some(covers) || matching("ip", ev.source_ip).some(covers)
        );
      };
    }

    var BUILTIN_NETS = [
      ["10.0.0.0/8", "private range"],
      ["172.16.0.0/12", "private range"],
      ["192.168.0.0/16", "private range"],
      ["100.64.0.0/10", "carrier NAT range"],
      ["fc00::/7", "private range"],
      ["127.0.0.0/8", "loopback"],
    ].map(function (p) {
      return { cidr: parseCidr(p[0]), label: p[1] };
    });
    /* Returns fn(ip) -> label or "". The user's most specific range wins over the built-in ones. */
    function compileNetworks(list) {
      var nets = (list || [])
        .map(function (n) {
          return { cidr: parseCidr(n.cidr), label: String(n.label || "") };
        })
        .filter(function (n) {
          return n.cidr && n.label;
        })
        .sort(function (a, b) {
          return b.cidr.bits - a.cidr.bits;
        })
        .concat(BUILTIN_NETS);
      var seen = new Map();
      return function (ip) {
        if (seen.has(ip)) return seen.get(ip);
        var g = ipGroups(ip),
          hit =
            g &&
            nets.filter(function (n) {
              return inCidr(g, n.cidr);
            })[0];
        var label = hit ? hit.label : /\.amazonaws\.com$/.test(ip) ? "AWS service" : "";
        seen.set(ip, label);
        return label;
      };
    }

    /* ---------- redaction ---------- */
    /* Returns fn(event) -> copy with identifiers replaced by stable placeholders (IP-1, ACCOUNT-1, ...).
     * Explanations are rebuilt from the rule text, so a name can't survive inside a sentence. */
    function redactor(rules, opts) {
      var byId = {},
        maps = {},
        names = !!(opts && opts.names);
      (rules || []).forEach(function (r) {
        byId[r.id] = r;
      });

      function token(kind, v) {
        var m = maps[kind] || (maps[kind] = new Map());
        if (!m.has(v)) m.set(v, kind + "-" + (m.size + 1));
        return m.get(v);
      }

      function scrub(t) {
        return String(t)
          .replace(/arn:aws[a-z-]*:[^\s"',<>)\]}]+/g, function (a) {
            return /^arn:aws[a-z-]*:iam::aws:/.test(a) ? a : token("ARN", a);
          })
          .replace(/\b(?:AKIA|ASIA|AIDA|AROA)[A-Z0-9]{8,}\b/g, function (k) {
            return token("KEY", k);
          })
          .replace(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g, function (x) {
            return ipGroups(x) ? token("IP", x) : x;
          })
          .replace(/[0-9a-f]*:[0-9a-f:]*:[0-9a-f]*/gi, function (x) {
            return ipGroups(x) ? token("IP", x) : x;
          })
          .replace(/(^|[^0-9A-Za-z])(\d{12})(?![0-9A-Za-z])/g, function (_, pre, id) {
            return pre + token("ACCOUNT", id);
          });
      }
      return function (ev) {
        var service = /\.amazonaws\.com$/.test(ev.source_ip),
          out = Object.assign({}, ev, {
            id: "",
            access_key: "",
            raw: null,
            request: {},
            label: "",
            actor:
              ev.actor === "root" || ev.actor_type === "AWSService"
                ? ev.actor
                : names
                  ? token("ACTOR", ev.actor)
                  : scrub(ev.actor),
            resource: !ev.resource
              ? ""
              : names
                ? token("RESOURCE", ev.resource)
                : scrub(ev.resource),
            source_ip: !ev.source_ip || service ? ev.source_ip : token("IP", ev.source_ip),
            error: names ? String(ev.error).split(":")[0] : scrub(ev.error),
          });
        out.findings = ev.findings.map(function (f) {
          var r = byId[f.rule_id];
          return {
            rule_id: f.rule_id,
            name: f.name,
            severity: f.severity,
            explanation: r
              ? explain(
                  r.description,
                  out,
                  (f.accounts || []).map(function (a) {
                    return token("ACCOUNT", a);
                  }),
                )
              : f.name,
          };
        });
        return out;
      };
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
      events.forEach(function (e) {
        if (e.findings.length) {
          var s = topSeverity(e);
          c[s] = (c[s] || 0) + 1;
        }
      });
      var parts = SEVERITIES.slice()
        .reverse()
        .filter(function (s) {
          return c[s];
        })
        .map(function (s) {
          return c[s] + " " + s;
        });
      return parts.length ? parts.join(", ") : "none";
    }

    function md(t) {
      return String(t)
        .replace(/[\r\n]+/g, " ")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/\|/g, "\\|")
        .replace(/`/g, "'");
    }

    function esc(t) {
      return String(t)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#x27;");
    }

    function riskySorted(shown) {
      return shown
        .filter(function (e) {
          return e.findings.length;
        })
        .sort(function (a, b) {
          return (
            RANK[topSeverity(b)] - RANK[topSeverity(a)] ||
            (a.time < b.time ? -1 : a.time > b.time ? 1 : 0)
          );
        });
    }

    /* opts: max (rows per section, for previews), quieted (flags hidden by the user), redacted */
    function notes(o) {
      var n = [];
      if (o.redacted)
        n.push(
          "Redacted: account IDs, ARNs, IP addresses" +
            (o.redacted === "names" ? ", actor and resource names" : "") +
            " are replaced with placeholders.",
        );
      if (o.quieted)
        n.push(
          o.quieted +
            " flag" +
            (o.quieted > 1 ? "s were" : " was") +
            " hidden by quiet settings and " +
            (o.quieted > 1 ? "are" : "is") +
            " not listed.",
        );
      return n;
    }

    /* What a report says, as a list of blocks. The Markdown file, the HTML file and the preview on the Export screen
     * are all drawn from this one list, so they cannot disagree. opts.cases comes from the page: takeovers with
     * their steps and checklist. */
    function reportBlocks(events, riskyOnly, minSev, opts) {
      var o = opts || {},
        max = o.max || Infinity,
        shown = select(events, riskyOnly, minSev),
        risky = riskySorted(shown),
        flagged = events.filter(function (e) {
          return e.findings.length;
        }).length,
        facts = [];
      if (events.length)
        facts.push("Period: " + events[0].time + " to " + events[events.length - 1].time);
      facts.push("Events analyzed: " + events.length);
      facts.push("Flagged: " + flagged + " (" + summary(events) + ")");
      var B = [
        { b: "title", text: "TrailLens report" },
        { b: "facts", lines: facts },
      ];
      notes(o).forEach(function (n) {
        B.push({ b: "note", text: n });
      });
      (o.cases || []).forEach(function (c) {
        B.push({ b: "case", c: c });
      });
      B.push({ b: "h", text: "Flagged events" });
      if (!risky.length) B.push({ b: "p", text: "No risky events found with the current rules." });
      risky.slice(0, max).forEach(function (e) {
        B.push({
          b: "event",
          sev: topSeverity(e),
          action: e.action,
          time: e.time,
          who:
            e.actor +
            " (" +
            e.actor_type +
            ") from " +
            e.source_ip +
            (e.label ? " (" + e.label + ")" : ""),
          what: e.action + " on " + (e.resource || "(unspecified)") + " in " + e.region,
          rules: e.findings,
        });
      });
      if (!riskyOnly) {
        B.push({ b: "h", text: "Full timeline" });
        B.push({
          b: "table",
          head: ["Time", "Actor", "Action", "Resource", "Risk"],
          rows: shown.slice(0, max).map(function (e) {
            return [e.time, e.actor, e.action, e.resource, topSeverity(e)];
          }),
        });
      }
      B.push({
        b: "foot",
        text: "Generated by TrailLens. Review flagged events before acting; rules are heuristics.",
      });
      return B;
    }

    var STEP_HEAD = ["Time", "After", "Step", "Who", "On", "From"];
    function stepRow(s) {
      return [s.time, s.gap, s.name, s.who, s.what, s.from];
    }

    function toMarkdown(events, riskyOnly, minSev, opts) {
      var L = [];
      function table(head, rows) {
        L.push(
          "| " + head.join(" | ") + " |",
          "|" +
            head
              .map(function () {
                return "---";
              })
              .join("|") +
            "|",
        );
        rows.forEach(function (r) {
          L.push("| " + r.map(md).join(" | ") + " |");
        });
        L.push("");
      }
      var DRAW = {
        title: function (x) {
          L.push("# " + x.text, "");
        },
        facts: function (x) {
          L.push(x.lines.map(md).join("  \n"), "");
        },
        note: function (x) {
          L.push("> " + md(x.text), "");
        },
        h: function (x) {
          L.push("## " + x.text, "");
        },
        p: function (x) {
          L.push(md(x.text), "");
        },
        foot: function (x) {
          L.push("_" + x.text + "_");
        },
        table: function (x) {
          table(x.head, x.rows);
        },
        event: function (x) {
          L.push("### [" + x.sev.toUpperCase() + "] " + md(x.action) + ": " + md(x.time), "");
          L.push("- Who: " + md(x.who), "- What: " + md(x.what));
          x.rules.forEach(function (f) {
            L.push(
              "- Rule " +
                md(f.rule_id) +
                " (" +
                f.severity +
                "): " +
                md(f.name) +
                ". " +
                md(f.explanation),
            );
          });
          L.push("");
        },
        case: function (x) {
          var c = x.c;
          L.push("## " + md(c.title), "", md(c.meta), "");
          table(STEP_HEAD, c.steps.map(stepRow));
          if (c.more) L.push(md(c.more), "");
          if (c.todo.length) L.push("### What to do", "");
          if (c.todoNote) L.push(md(c.todoNote), "");
          c.todo.forEach(function (t) {
            L.push("- [ ] **" + md(t.title) + "** " + md(t.notes.join(" ")));
            if (t.cmds.length) {
              // indented code: a value holding ``` cannot end the block early
              L.push("");
              t.cmds.forEach(function (k) {
                L.push("          " + k.replace(/[\r\n]+/g, " "));
              });
              L.push("");
            }
          });
          L.push("");
        },
      };
      reportBlocks(events, riskyOnly, minSev, opts).forEach(function (x) {
        DRAW[x.b](x);
      });
      return L.join("\n") + "\n";
    }

    var CSS =
      "body{font:15px/1.55 system-ui,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;color:#233040}" +
      "h1{margin-bottom:.3rem}h2{margin-top:2rem}table{border-collapse:collapse;width:100%}" +
      "th,td{border-bottom:1px solid #d3dce6;padding:.35rem .5rem;text-align:left;font-size:13px;vertical-align:top;overflow-wrap:anywhere}" +
      "th{background:#e9eff5}.badge{display:inline-block;padding:0 .45rem;border-radius:4px;font-weight:600;font-size:12px;background:#e6eaec}" +
      ".critical{background:#9c3f3b;color:#fff}.high{background:#f2cfc7;color:#74271d}.medium{background:#f7e4bd;color:#59420f}.low{background:#dee9f2;color:#2b4760}.none{background:none;color:#576678}" +
      ".note{background:#fbf5e6;padding:.5rem .8rem;border-radius:5px}.case{background:#faeae7;color:#6a2422;padding:.2rem 1.1rem 1rem;border-radius:6px}.case th{background:none}.case th,.case td{border-color:#e3aea7}" +
      ".case li{margin:.5rem 0}pre{background:#fff;color:#233040;padding:.5rem .7rem;border-radius:5px;font-size:12px;white-space:pre-wrap;overflow-wrap:anywhere}" +
      ".event{border-top:1px solid #d3dce6;padding:.6rem 0;break-inside:avoid}.event ul{margin:.3rem 0}.foot{color:#576678;font-size:13px}" +
      "@media print{body{margin:0;max-width:none}*{print-color-adjust:exact;-webkit-print-color-adjust:exact}}";

    function toHtml(events, riskyOnly, minSev, opts) {
      function table(head, rows) {
        return (
          "<table><tr>" +
          head
            .map(function (h) {
              return "<th>" + esc(h) + "</th>";
            })
            .join("") +
          "</tr>" +
          rows
            .map(function (r) {
              return (
                "<tr>" +
                r
                  .map(function (v) {
                    return "<td>" + esc(v) + "</td>";
                  })
                  .join("") +
                "</tr>"
              );
            })
            .join("\n") +
          "</table>"
        );
      }
      var DRAW = {
        title: function (x) {
          return "<h1>" + esc(x.text) + "</h1>";
        },
        facts: function (x) {
          return "<p>" + x.lines.map(esc).join("<br>") + "</p>";
        },
        note: function (x) {
          return '<p class="note">' + esc(x.text) + "</p>";
        },
        h: function (x) {
          return "<h2>" + esc(x.text) + "</h2>";
        },
        p: function (x) {
          return "<p>" + esc(x.text) + "</p>";
        },
        foot: function (x) {
          return '<p class="foot">' + esc(x.text) + "</p>";
        },
        table: function (x) {
          return table(x.head, x.rows);
        },
        event: function (x) {
          return (
            '<div class="event"><span class="badge ' +
            esc(x.sev) +
            '">' +
            esc(x.sev.toUpperCase()) +
            "</span> <strong>" +
            esc(x.action) +
            "</strong> " +
            esc(x.time) +
            "<br>Who: " +
            esc(x.who) +
            "<br>What: " +
            esc(x.what) +
            "<ul>" +
            x.rules
              .map(function (f) {
                return (
                  "<li><strong>" +
                  esc(f.rule_id) +
                  "</strong> (" +
                  esc(f.severity) +
                  "): " +
                  esc(f.name) +
                  ". " +
                  esc(f.explanation) +
                  "</li>"
                );
              })
              .join("") +
            "</ul></div>"
          );
        },
        case: function (x) {
          var c = x.c;
          return (
            '<section class="case"><h2>' +
            esc(c.title) +
            "</h2><p>" +
            esc(c.meta) +
            "</p>" +
            table(STEP_HEAD, c.steps.map(stepRow)) +
            (c.more ? "<p>" + esc(c.more) + "</p>" : "") +
            (c.todo.length ? "<h3>What to do</h3>" : "") +
            (c.todoNote ? "<p>" + esc(c.todoNote) + "</p>" : "") +
            "<ol>" +
            c.todo
              .map(function (t) {
                return (
                  "<li><strong>" +
                  esc(t.title) +
                  "</strong><br>" +
                  esc(t.notes.join(" ")) +
                  (t.cmds.length ? "<pre>" + esc(t.cmds.join("\n")) + "</pre>" : "") +
                  "</li>"
                );
              })
              .join("") +
            "</ol></section>"
          );
        },
      };
      return (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>TrailLens report</title>\n' +
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\n" +
        "<style>" +
        CSS +
        "</style></head><body>\n" +
        reportBlocks(events, riskyOnly, minSev, opts)
          .map(function (x) {
            return DRAW[x.b](x);
          })
          .join("\n") +
        "\n</body></html>"
      );
    }

    /* Spreadsheets run cells that start with = + - @ as formulas, and log text can be attacker-controlled. */
    function csvCell(v) {
      v = String(v === undefined || v === null ? "" : v);
      if (/^[=+\-@\t\r]/.test(v)) v = "'" + v;
      return /[",\r\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v;
    }

    function toCsv(events, riskyOnly, opts) {
      var max = (opts && opts.max) || Infinity;
      var L = [
        "time,risk,actor,actor_type,action,service,resource,source_ip,network,region,error,rules,explanation,event_id",
      ];
      select(events, riskyOnly)
        .slice(0, max)
        .forEach(function (e) {
          L.push(
            [
              e.time,
              topSeverity(e),
              e.actor,
              e.actor_type,
              e.action,
              e.source,
              e.resource,
              e.source_ip,
              e.label || "",
              e.region,
              e.error,
              e.findings
                .map(function (f) {
                  return f.rule_id;
                })
                .join(" "),
              e.findings
                .map(function (f) {
                  return f.explanation;
                })
                .join(" "),
              e.id,
            ]
              .map(csvCell)
              .join(","),
          );
        });
      return L.join("\r\n") + "\r\n";
    }

    function toJson(events, riskyOnly, opts) {
      var o = opts || {},
        shown = select(events, riskyOnly);
      return (
        JSON.stringify(
          {
            tool: "TrailLens",
            notes: notes(o),
            events_analyzed: events.length,
            events: shown.slice(0, o.max || Infinity).map(function (e) {
              return {
                id: e.id,
                time: e.time,
                risk: topSeverity(e),
                actor: e.actor,
                actor_type: e.actor_type,
                action: e.action,
                service: e.source,
                resource: e.resource,
                source_ip: e.source_ip,
                network: e.label || "",
                region: e.region,
                read_only: e.read_only,
                error: e.error,
                findings: e.findings.map(function (f) {
                  return {
                    rule_id: f.rule_id,
                    name: f.name,
                    severity: f.severity,
                    explanation: f.explanation,
                  };
                }),
              };
            }),
          },
          null,
          2,
        ) + "\n"
      );
    }
    /* SARIF 2.1.0. An audit event has no source file, so each result carries a logical location instead. */
    function toSarif(events, rules, opts) {
      var o = opts || {},
        used = {},
        order = [],
        results = [],
        byId = {};
      (rules || []).forEach(function (r) {
        byId[r.id] = r;
      });
      var LEVEL = {
        critical: "error",
        high: "error",
        medium: "warning",
        low: "note",
        info: "note",
      };
      events.forEach(function (e) {
        if (results.length >= (o.max || Infinity)) return;
        e.findings.forEach(function (f) {
          if (!own(used, f.rule_id)) {
            used[f.rule_id] = order.length;
            order.push(f);
          }
          var res = {
            ruleId: f.rule_id,
            ruleIndex: used[f.rule_id],
            level: LEVEL[f.severity],
            message: { text: f.explanation },
            locations: [
              {
                logicalLocations: [
                  {
                    name: e.resource || e.action,
                    fullyQualifiedName: [e.region, e.source, e.action, e.resource]
                      .filter(Boolean)
                      .join("/"),
                    kind: "resource",
                  },
                ],
              },
            ],
            properties: {
              time: e.time,
              actor: e.actor,
              sourceIp: e.source_ip,
              region: e.region,
              severity: f.severity,
            },
          };
          if (e.id) res.partialFingerprints = { "cloudTrailEventId/v1": e.id };
          results.push(res);
        });
      });
      return (
        JSON.stringify(
          {
            $schema: "https://json.schemastore.org/sarif-2.1.0.json",
            version: "2.1.0",
            runs: [
              {
                tool: {
                  driver: {
                    name: "TrailLens",
                    informationUri: "https://github.com/rahulsharma-rks/traillens",
                    rules: order.map(function (f) {
                      var r = byId[f.rule_id] || {};
                      return {
                        id: f.rule_id,
                        name: f.name.replace(/[^A-Za-z0-9]+(.)?/g, function (_, c) {
                          return c ? c.toUpperCase() : "";
                        }),
                        shortDescription: { text: f.name },
                        defaultConfiguration: { level: LEVEL[f.severity] },
                        properties: { tags: (r.attack || []).concat(r.tactics || []) },
                      };
                    }),
                  },
                },
                properties: { notes: notes(o) },
                results: results,
              },
            ],
          },
          null,
          2,
        ) + "\n"
      );
    }

    /* ---------- rule validation + YAML export ---------- */
    var OPERATORS = [
      "equals",
      "not_equals",
      "in",
      "contains",
      "startswith",
      "endswith",
      "regex",
      "exists",
      "not_exists",
      "public_policy",
      "outside_account",
    ];
    var NO_VALUE = ["exists", "not_exists", "public_policy", "outside_account"];
    function has(o, k) {
      return Object.prototype.hasOwnProperty.call(o, k);
    }

    function checkCondition(c, errs) {
      if (!isObj(c)) {
        errs.push("condition must be a mapping");
        return;
      }
      var keys = Object.keys(c);
      if (has(c, "all") || has(c, "any")) {
        var key = has(c, "all") ? "all" : "any";
        if (keys.length !== 1 || !Array.isArray(c[key]) || !c[key].length) {
          errs.push("'" + key + "' must be a non-empty list");
          return;
        }
        c[key].forEach(function (x) {
          checkCondition(x, errs);
        });
      } else if (has(c, "not")) {
        if (keys.length !== 1) {
          errs.push("'not' cannot be mixed with other keys");
          return;
        }
        checkCondition(c.not, errs);
      } else {
        if (!has(c, "path") || !has(c, "op")) {
          errs.push("a condition needs 'path' and 'op' (or all/any/not)");
          return;
        }
        if (OPERATORS.indexOf(c.op) < 0) {
          errs.push("unknown operator '" + c.op + "'");
          return;
        }
        if (NO_VALUE.indexOf(c.op) < 0 && !has(c, "value")) {
          errs.push("operator '" + c.op + "' needs a 'value'");
          return;
        }
        if (c.op === "in" && !Array.isArray(c.value)) {
          errs.push("operator 'in' needs a list value");
          return;
        }
        if (c.op === "regex") {
          try {
            new RegExp(c.value);
          } catch (e) {
            errs.push("bad regex (" + e.message + ")");
          }
        }
      }
    }

    /* Returns a list of problems; empty means the rule is valid. */
    function validateRule(d, builtin) {
      var errs = [];
      if (!isObj(d)) return ["rule must be a mapping"];
      ["id", "name", "severity", "description"].forEach(function (k) {
        if (!d[k]) errs.push("missing '" + k + "'");
      });
      if (d.why !== undefined && d.why !== null && typeof d.why !== "string")
        errs.push("'why' must be text");
      if (d.severity && SEVERITIES.indexOf(d.severity) < 0)
        errs.push("severity must be one of " + SEVERITIES.join(", "));
      var events = d.events || [];
      if (typeof events === "string") events = [events];
      if (d.correlate) {
        if (!builtin) errs.push("'correlate' rules can only be built in for now");
        else if (
          !isObj(d.correlate) ||
          ["new_network", "new_region", "sequence", "follows", "repeats", "first_use"].indexOf(
            d.correlate.type,
          ) < 0
        )
          errs.push("unknown correlate type");
      } else if (!events.length && !d.when)
        errs.push("a rule needs 'events' or 'when' (otherwise it matches everything)");
      if (d.when) checkCondition(d.when, errs);
      [
        ["attack", /^T\d{4}(\.\d{3})?$/, "a list of ATT&CK technique IDs such as T1098.001"],
        ["tactics", null, "a list of: " + TACTICS.join(", ")],
      ].forEach(function (p) {
        var v = d[p[0]];
        if (v === undefined || v === null) return;
        if (
          !Array.isArray(v) ||
          !v.every(function (x) {
            return p[1] ? p[1].test(x) : TACTICS.indexOf(x) >= 0;
          })
        )
          errs.push("'" + p[0] + "' must be " + p[2]);
      });
      return errs;
    }

    function q(s) {
      return JSON.stringify(s);
    }

    function condLines(c) {
      if (c.all || c.any) {
        var key = c.all ? "all" : "any",
          out = [key + ":"];
        c[key].forEach(function (ch) {
          var ls = condLines(ch);
          out.push("  - " + ls[0]);
          ls.slice(1).forEach(function (l) {
            out.push("    " + l);
          });
        });
        return out;
      }
      if (c.not)
        return ["not:"].concat(
          condLines(c.not).map(function (l) {
            return "  " + l;
          }),
        );
      var lines = ["path: " + q(c.path), "op: " + c.op];
      if (NO_VALUE.indexOf(c.op) < 0) lines.push("value: " + JSON.stringify(c.value));
      return lines;
    }

    /* YAML is a superset of JSON, so quoted JSON scalars are valid YAML scalars. */
    function ruleToYaml(r) {
      var L = [
        "id: " + q(r.id),
        "name: " + q(r.name),
        "severity: " + r.severity,
        "description: " + q(r.description),
      ];
      if (r.why) L.push("why: " + q(r.why));
      if (r.events && r.events.length) L.push("events: " + JSON.stringify(r.events));
      if (r.source) L.push("source: " + q(r.source));
      if (r.include_failed) L.push("include_failed: true");
      if (r.tags && r.tags.length) L.push("tags: " + JSON.stringify(r.tags));
      if (r.attack && r.attack.length) L.push("attack: " + JSON.stringify(r.attack));
      if (r.tactics && r.tactics.length) L.push("tactics: " + JSON.stringify(r.tactics));
      if (r.correlate) L.push("correlate: " + JSON.stringify(r.correlate));
      if (r.when) {
        L.push("when:");
        condLines(r.when).forEach(function (l) {
          L.push("  " + l);
        });
      }
      return L.join("\n") + "\n";
    }

    /* Fill in defaults so every rule has the same shape (used for YAML files and the rule form). */
    function normalizeRule(d) {
      var ev = d.events || [];
      if (typeof ev === "string") ev = [ev];
      var r = {
        id: String(d.id),
        name: String(d.name),
        severity: d.severity,
        description: String(d.description).trim(),
        events: ev.map(String),
        source: d.source || null,
        when: d.when || null,
        include_failed: !!d.include_failed,
        tags: (d.tags || []).map(String),
        attack: (d.attack || []).map(String),
        tactics: (d.tactics || []).map(String),
      };
      if (d.why) r.why = String(d.why).trim();
      if (d.correlate) r.correlate = d.correlate;
      if (JSON.stringify(r.when || "").indexOf('"outside_account"') >= 0) r.outside = true;
      return r;
    }

    return {
      normalizeRule: normalizeRule,
      validateRule: validateRule,
      ruleToYaml: ruleToYaml,
      ruleRisk: ruleRisk,
      regexRisk: regexRisk,
      SEVERITIES: SEVERITIES,
      RANK: RANK,
      TACTICS: TACTICS,
      recordsFromText: recordsFromText,
      parseCsv: parseCsv,
      normalize: normalize,
      analyze: analyze,
      match: match,
      byRisk: byRisk,
      correlate: correlate,
      identityOf: identityOf,
      publicPolicy: publicPolicy,
      NO_VALUE: NO_VALUE,
      topSeverity: topSeverity,
      compileQuiet: compileQuiet,
      checkQuiet: checkQuiet,
      compileNetworks: compileNetworks,
      parseCidr: parseCidr,
      glob: glob,
      redactor: redactor,
      reportBlocks: reportBlocks,
      toMarkdown: toMarkdown,
      toHtml: toHtml,
      toCsv: toCsv,
      toJson: toJson,
      toSarif: toSarif,
      summary: summary,
      select: select,
    };
  }

  var api = TrailLensEngine();
  api.factory = TrailLensEngine;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.TrailLens = api;
})(typeof window !== "undefined" ? window : this);
