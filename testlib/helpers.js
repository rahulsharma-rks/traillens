const fs = require("fs");
const path = require("path");

const ROOT = path.join(__dirname, "..");
const SAMPLE_PATH = path.join(ROOT, "samples", "sample_cloudtrail.json");
const TL = require("../web/engine.js");
const { loadRules } = require("../scripts/build-web.js");

const sampleRecords = () => JSON.parse(fs.readFileSync(SAMPLE_PATH, "utf8")).Records;
const builtinRules = () => loadRules(path.join(ROOT, "rules"));
const analyze = (recs, rules, off) => TL.analyze(recs, rules || builtinRules(), off || {});
const fired = (events) => new Set(events.flatMap((e) => e.findings.map((f) => f.rule_id)));
const clone = (x) => JSON.parse(JSON.stringify(x));

module.exports = { ROOT, SAMPLE_PATH, TL, sampleRecords, builtinRules, analyze, fired, clone };
