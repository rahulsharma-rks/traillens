// The advice shown after a finding. Names in a log can be chosen by an attacker, so these tests matter most.
const test = require("node:test");
const assert = require("node:assert/strict");
const { execFileSync } = require("child_process");
const INC = require("../web/incident.js");
const { TL, sampleRecords } = require("../testlib/helpers");

const NOW = "2026-01-01T00:00:00Z";
const rec = (eventName, requestParameters, extra) => ({
  eventName,
  requestParameters,
  awsRegion: "us-east-1",
  userIdentity: { type: "IAMUser", userName: "sam", accessKeyId: "AKIA00000000XEXAMPLE" },
  ...extra,
});

test("quote: ordinary names pass, everything else is one quoted word or refused", () => {
  assert.equal(INC.quote("prod/db-1"), "prod/db-1");
  assert.equal(INC.quote("two words"), "'two words'");
  assert.equal(INC.quote("it's"), "'it'\\''s'");
  for (const bad of [
    "",
    null,
    undefined,
    {},
    "-rf",
    "--profile",
    "a\nb",
    "a\u0000b",
    "\u202eevil",
    "file:///etc/passwd",
    "FILEB://x",
    "https://evil.example",
  ])
    assert.equal(INC.quote(bad), null, String(bad));
});

test("a hostile name cannot leave its argument", { skip: process.platform === "win32" }, () => {
  const evil = [
    "x; echo HACKED",
    "$(echo HACKED)",
    "`echo HACKED`",
    "x' ; echo HACKED ; '",
    "x && echo HACKED",
    "x | echo HACKED #",
    "=ls",
    "~root",
    "!!",
  ];
  for (const name of evil) {
    const { cmds } = INC.fix(rec("GetSecretValue", { secretId: name }));
    assert.equal(cmds.length, 1, name);
    // let a real shell split the command, with aws replaced by something that prints its arguments
    const out = execFileSync("sh", ["-c", `aws() { printf '%s\\n' "$@"; }\n${cmds[0]}`]);
    const args = out.toString().trimEnd().split("\n");
    assert.deepEqual(args, [
      "secretsmanager",
      "rotate-secret",
      "--secret-id",
      name,
      "--region",
      "us-east-1",
    ]);
  }
});

test("an unsafe or missing name leaves the command out and says so", () => {
  for (const secretId of ["file:///home/me/.aws/credentials", undefined]) {
    const x = INC.fix(rec("GetSecretValue", { secretId }));
    assert.deepEqual(x.cmds, []);
    assert.equal(x.left, true);
  }
});

test("failed calls need no undoing", () =>
  assert.equal(INC.fix(rec("CreateUser", { userName: "x" }, { errorCode: "AccessDenied" })), null));

test("blocking depends on who it is", () => {
  const as = (userIdentity) => INC.block(rec("X", {}, { userIdentity }), NOW);
  assert.match(as({ type: "Root" }).note, /Root cannot be blocked/);
  const user = as(rec("X").userIdentity).cmds.join("\n");
  assert.match(user, /AWSDenyAll/);
  assert.match(user, /update-access-key .*AKIA00000000XEXAMPLE --status Inactive/);
  const role = "arn:aws:sts::111122223333:assumed-role/";
  assert.match(as({ type: "AssumedRole", arn: role + "app/s" }).cmds[0], /AWSRevokeOlderSessions/);
  const sso = as({ type: "AssumedRole", arn: role + "AWSReservedSSO_Admin_1/asha" });
  assert.deepEqual(sso.cmds, []);
  assert.match(sso.note, /Identity Center/);
});

test("plan: the sample takeover gets a checklist in a sensible order", () => {
  const steps = sampleRecords().filter(
    (r) => r.sourceIPAddress === "192.0.2.99" && r.userIdentity.type === "Root",
  );
  const plan = INC.plan(steps, NOW);
  assert.deepEqual(
    plan.map((x) => x.id),
    ["block", "restore", "undo", "look"],
  );
  assert.match(plan[1].cmds.join("\n"), /start-logging --name org-trail/);
});

test("reports: takeovers come first, and hostile text stays text", () => {
  const c = {
    title: "Takeover by <b>x</b>",
    meta: "m",
    steps: [{ time: "t", gap: "", name: "<img src=x>", who: "a|b", what: "`c`", from: "" }],
    more: "",
    todoNote: "",
    todo: [{ title: "Do", notes: ["n"], cmds: ["aws x '```\n<script>'"] }],
  };
  const html = TL.toHtml([], true, null, { cases: [c] });
  assert.ok(!/<b>x|<img|<script>/.test(html));
  assert.ok(html.indexOf("Takeover by") < html.indexOf("Flagged events"));
  const md = TL.toMarkdown([], true, null, { cases: [c] });
  assert.ok(!md.includes("<img") && !/^```/m.test(md));
});
