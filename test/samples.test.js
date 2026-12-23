// The larger samples are zips, which the "no real logs" check cannot read, so check their contents here.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const { TL, builtinRules, ROOT } = require("../testlib/helpers");
const { suspicious } = require("../scripts/check-no-real-logs.js");
const createSession = require("../web/session.js");

// Opens a sample the way the app does and returns the original text of every event.
async function load(name) {
  const file = new Blob([fs.readFileSync(path.join(ROOT, "samples", name))]),
    events = [],
    raws = new Map();
  await new Promise((done, fail) => {
    const s = createSession(
      TL,
      (m) => {
        if (m.t === "events") for (const e of m.events) events.push(e);
        if (m.t === "failed") fail(new Error(m.message));
        if (m.t === "loaded") {
          m.results.forEach((r) => r.errors.forEach((e) => fail(new Error(e.message))));
          events.forEach((_, k) => s.handle({ op: "raw", k }));
        }
        if (m.t === "raw") {
          raws.set(m.k, m.text);
          if (raws.size === events.length) done();
        }
      },
      {},
    );
    s.handle({ op: "init", builtin: builtinRules() });
    s.handle({ op: "load", items: [{ name, file }] });
  });
  return [...raws.values()];
}

function onlyFakeIdentifiers(texts) {
  for (const text of texts) {
    assert.deepEqual(suspicious(text), []);
    for (const [key] of text.matchAll(/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g))
      assert.ok(key.endsWith("EXAMPLE"), "key ids must be obviously fake");
    for (const [email, domain] of text.matchAll(/[\w.+-]+@([\w-]+\.[\w.]+)/g))
      assert.match(domain, /^example\./, email);
  }
}

const analyse = (texts) =>
  TL.analyze(
    texts.map((t) => JSON.parse(t)),
    builtinRules(),
    {},
  );
const flagged = (out) => out.filter((e) => e.findings.length).length;

test("synthetic-14-days.zip has only fake identifiers and shows what samples/README.md says", async () => {
  const texts = await load("synthetic-14-days.zip");
  assert.equal(texts.length, 19093);
  onlyFakeIdentifiers(texts);
  const out = analyse(texts),
    hit = (id) => out.filter((e) => e.findings.some((f) => f.rule_id === id));
  assert.equal(flagged(out), 32);
  assert.deepEqual(
    hit("TL-036").map((e) => e.actor),
    ["asha.devops"],
  );
  assert.deepEqual(
    hit("TL-037").map((e) => `${e.actor} ${e.resource}`),
    ["svc-backup-2 prod/orders/db-credentials", "svc-backup-2 acme-customer-exports"],
  );
  assert.deepEqual(
    hit("TL-038").map((e) => e.actor),
    ["ravi.intern"],
  );
  assert.deepEqual(
    hit("TL-033").map((e) => e.resource),
    ["acme-customer-exports"],
  );
  assert.equal(hit("TL-010").length, 1);
});

test("synthetic-large.zip has only fake identifiers and shows what samples/README.md says", async () => {
  const texts = await load("synthetic-large.zip");
  assert.equal(texts.length, 98380);
  onlyFakeIdentifiers(texts);
  assert.equal(flagged(analyse(texts)), 98);
});
