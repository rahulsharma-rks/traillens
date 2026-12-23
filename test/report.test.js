const test = require("node:test");
const assert = require("node:assert/strict");
const { TL, sampleRecords, analyze, clone, SAMPLE_PATH } = require("../testlib/helpers");
const { suspicious, check } = require("../scripts/check-no-real-logs.js");
const fs = require("fs");
const os = require("os");
const path = require("path");

const EVIL = "<script>alert(1)</script>|`x`";
function evil() {
  const recs = clone(sampleRecords());
  for (const r of recs)
    if (
      r.eventName === "AttachUserPolicy" &&
      r.requestParameters.policyArn.includes("Administrator")
    ) {
      r.requestParameters.userName = EVIL;
      r.userIdentity.userName = EVIL;
    }
  return analyze(recs);
}

test("HTML report escapes log content", () => {
  const out = TL.toHtml(evil());
  assert.ok(!out.includes("<script>alert(1)</script>") && out.includes("&lt;script&gt;"));
});

test("Markdown report neutralizes HTML and table pipes", () => {
  const out = TL.toMarkdown(evil());
  assert.ok(!out.includes("<script>") && out.includes("\\|"));
});

test("risky-only drops the full timeline", () => {
  const ev = analyze(sampleRecords());
  assert.ok(TL.toMarkdown(ev).includes("## Full timeline"));
  assert.ok(!TL.toMarkdown(ev, true).includes("## Full timeline"));
  assert.ok(!TL.toHtml(ev, true).includes("Full timeline"));
});

test("min severity filters", () => {
  const out = TL.toMarkdown(analyze(sampleRecords()), true, "critical");
  assert.equal(out.split("### [").length - 1, 3);
  assert.ok(!out.includes("[HIGH]"));
});

test("guard: sample passes, real-looking account ids fail", () => {
  assert.equal(check([SAMPLE_PATH]), 0);
  const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "tl-")), "x.json");
  // built at runtime so this file itself never contains a non-sample account id (the guard scans tests too)
  const other = ["98765", "4321098"].join("");
  fs.writeFileSync(
    f,
    `{"arn": "arn:aws:iam::${other}:user/bob", "recipientAccountId": "${other}"}`,
  );
  assert.deepEqual(suspicious(fs.readFileSync(f, "utf8")), [other]);
  const origLog = console.log;
  console.log = () => {};
  try {
    assert.equal(check([f]), 1);
  } finally {
    console.log = origLog;
  }
});
