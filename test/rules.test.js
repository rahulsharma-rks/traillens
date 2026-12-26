const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const yaml = require("js-yaml");
const { ROOT, TL, sampleRecords, analyze, fired } = require("../testlib/helpers");
const { loadRules } = require("../scripts/build-web.js");

const base = (o = {}) => ({
  id: "X-1",
  name: "n",
  severity: "low",
  description: "d",
  events: ["Foo"],
  ...o,
});

const INVALID = [
  base({ severity: "spicy" }),
  base({ events: [] }),
  base({ when: { path: "a", op: "nonsense", value: 1 } }),
  base({ when: { path: "a", op: "equals" } }),
  base({ when: { path: "a", op: "in", value: "x" } }),
  base({ when: { path: "a", op: "regex", value: "(" } }),
  base({ when: { all: [] } }),
  base({ when: { not: { path: "a", op: "exists" }, extra: 1 } }),
  base({ name: "" }),
  base({ when: { path: "a" } }),
];
const VALID = [
  base(),
  base({ events: "Foo" }),
  base({ events: [], when: { path: "a.b", op: "equals", value: 1 } }),
  base({
    when: {
      all: [
        { path: "a", op: "equals", value: "x" },
        { path: "b[*].c", op: "in", value: ["p", "q"] },
      ],
    },
  }),
  base({
    when: {
      any: [{ path: "a", op: "exists" }, { not: { path: "b", op: "regex", value: "^x+$" } }],
    },
  }),
  base({ include_failed: true, source: "s3.amazonaws.com", tags: ["a", "b"] }),
];

test("invalid rules are rejected", () =>
  INVALID.forEach((r) => assert.ok(TL.validateRule(r).length > 0, JSON.stringify(r))));
test("valid rules are accepted", () =>
  VALID.forEach((r) => assert.deepEqual(TL.validateRule(r), [], JSON.stringify(r))));

test("exported YAML round-trips through a real YAML parser", () => {
  for (const r of VALID) {
    const out = yaml.load(TL.ruleToYaml(TL.normalizeRule(r)));
    assert.deepEqual(TL.normalizeRule(out), TL.normalizeRule(r));
  }
});

test("duplicate ids and bad files fail the build loudly", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tl-"));
  fs.writeFileSync(
    path.join(dir, "a.yml"),
    "- {id: A, name: n, severity: low, description: d, events: [X]}\n- {id: A, name: m, severity: low, description: d, events: [Y]}\n",
  );
  assert.throws(() => loadRules(dir), /duplicate/);
  fs.writeFileSync(
    path.join(dir, "a.yml"),
    "id: B\nname: n\nseverity: spicy\ndescription: d\nevents: [X]\n",
  );
  assert.throws(() => loadRules(dir), /severity/);
});

test("example custom rule file loads and fires on the sample", () => {
  const rules = loadRules(path.join(ROOT, "samples", "my-rules"));
  assert.equal(rules[0].id, "EXAMPLE-001");
  assert.ok(fired(analyze(sampleRecords(), rules)).has("EXAMPLE-001"));
});

test("web/rules.js and web/sample.js are up to date (run npm run build)", () => {
  const rulesJs = fs.readFileSync(path.join(ROOT, "web", "rules.js"), "utf8");
  const built = JSON.parse(rulesJs.split("=").slice(1).join("=").trim().replace(/;$/, ""));
  assert.deepEqual(built, loadRules(path.join(ROOT, "rules")));
  const sampleJs = fs.readFileSync(path.join(ROOT, "web", "sample.js"), "utf8");
  const embedded = JSON.parse(
    JSON.parse(sampleJs.split("=").slice(1).join("=").trim().replace(/;$/, "")),
  );
  assert.deepEqual(
    embedded,
    JSON.parse(fs.readFileSync(path.join(ROOT, "samples", "sample_cloudtrail.json"), "utf8")),
  );
});

test("complex example rules fire only where intended", () => {
  const fs = require("fs"),
    path = require("path"),
    yaml = require("js-yaml");
  const { TL, sampleRecords, ROOT } = require("../testlib/helpers");
  const rules = yaml
    .load(fs.readFileSync(path.join(ROOT, "samples/my-rules/complex-rules.yml"), "utf8"))
    .map((r) => {
      assert.deepEqual(TL.validateRule(r), []);
      return TL.normalizeRule(r);
    });
  const hits = TL.analyze(sampleRecords(), rules, {}).flatMap((e) =>
    e.findings.filter((f) => f.rule_id.startsWith("MY-")).map((f) => `${f.rule_id}:${e.action}`),
  );
  assert.deepEqual(hits.sort(), [
    "MY-101:AuthorizeSecurityGroupIngress",
    "MY-102:CreateUser",
    "MY-102:PutUserPolicy",
    "MY-103:DeleteBucketPublicAccessBlock",
    "MY-103:ModifyDBInstance",
    "MY-103:ModifySnapshotAttribute",
    "MY-103:PutBucketPolicy",
  ]);
});

test("every built-in rule says why it matters, and belongs to a group", () => {
  const { builtinRules } = require("../testlib/helpers");
  for (const r of builtinRules()) {
    assert.ok(r.why && r.why.length > 30, `${r.id} needs a 'why'`);
    assert.doesNotMatch(r.why, /[{}<>]/, r.id);
    assert.ok(r.category, r.id);
  }
});
