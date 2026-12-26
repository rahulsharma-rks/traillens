const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const ROOT = path.join(__dirname, "..");

test("SECURITY.md gives real ways to report, not 'the maintainer listed there'", () => {
  const s = fs.readFileSync(path.join(ROOT, "SECURITY.md"), "utf8");
  assert.match(s, /github\.com\/rahulsharma-rks\/traillens\/security\/advisories\/new/);
  assert.match(s, /rksharma\.3195@gmail\.com/);
  assert.ok(!/listed there/.test(s));
});

test("the README gives the real number of rules", () => {
  const { builtinRules } = require("../testlib/helpers");
  const s = fs.readFileSync(path.join(ROOT, "README.md"), "utf8");
  const n = String(builtinRules().length);
  assert.equal(/(\d+) rules ship in/.exec(s)[1], n);
  assert.equal(/\| Built-in rules \| \d+ \| (\d+)/.exec(s)[1], n);
});
