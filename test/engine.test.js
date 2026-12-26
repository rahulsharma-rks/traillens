const test = require("node:test");
const assert = require("node:assert/strict");
const { TL, sampleRecords, builtinRules, analyze, fired, clone } = require("../testlib/helpers");

const ALL_IDS = Array.from({ length: 63 }, (_, i) => "TL-" + String(i + 1).padStart(3, "0"));
const SAMPLE_IDS = [...ALL_IDS.slice(0, 17), "TL-032", "TL-036"]; // rule-cases and sequences tests cover the others
const REC = { eventName: "ListBuckets", eventTime: "2026-01-01T00:00:00Z" };

test("every built-in rule loads, ids unique", () => {
  const ids = builtinRules().map((r) => r.id);
  assert.deepEqual([...ids].sort(), ALL_IDS);
});

test("sample triggers the rules it should and no others", () =>
  assert.deepEqual([...fired(analyze(sampleRecords()))].sort(), SAMPLE_IDS));

test("benign events are not flagged", () => {
  const benign = ["DescribeInstances", "ListBuckets", "RunInstances", "CreateBucket"];
  assert.ok(
    analyze(sampleRecords())
      .filter((e) => benign.includes(e.action))
      .every((e) => !e.findings.length),
  );
});

test("failed calls are flagged only by rules that opt in", () => {
  const failed = analyze(sampleRecords()).filter((e) => e.error);
  assert.equal(failed.length, 2);
  assert.deepEqual(
    failed.map((e) => e.findings.map((f) => f.rule_id)),
    [[], ["TL-032"]],
  );
  const rules = builtinRules().map((r) => ({ ...r, include_failed: true }));
  assert.ok(
    analyze(sampleRecords(), rules)
      .filter((e) => e.error)
      .some((e) => e.findings.length),
  );
});

test("restricted CIDR is fine, ipv6 open world is flagged", () => {
  const sg = analyze(sampleRecords()).filter(
    (e) => e.action === "AuthorizeSecurityGroupIngress" && !e.error,
  );
  assert.deepEqual(
    sg.map((e) => e.findings.length > 0),
    [false, true],
  );
  const rec = clone(sampleRecords().find((r) => r.eventName === "AuthorizeSecurityGroupIngress"));
  rec.requestParameters.ipPermissions.items = [{ ipv6Ranges: { items: [{ cidrIpv6: "::/0" }] } }];
  assert.ok(fired(analyze([rec])).has("TL-001"));
});

test("only AdministratorAccess is critical, read-only attach is not flagged", () => {
  const attach = analyze(sampleRecords()).filter((e) => e.action === "AttachUserPolicy");
  assert.deepEqual(
    attach.map((e) => TL.topSeverity(e)),
    ["critical", "none"],
  );
});

test("scoped inline policy not flagged; MFA login not flagged", () => {
  const puts = analyze(sampleRecords()).filter((e) => e.action === "PutUserPolicy");
  assert.deepEqual(puts.map((e) => e.findings.length > 0).sort(), [false, true]);
  const login = analyze(sampleRecords()).find(
    (e) => e.action === "ConsoleLogin" && e.actor === "asha.devops",
  );
  assert.equal(login.findings.length, 0);
});

test("disabled rules do not fire", () =>
  assert.ok(!fired(analyze(sampleRecords(), null, { "TL-003": true })).has("TL-003")));

test("explanations are filled in and events are time-sorted", () => {
  const events = analyze(sampleRecords());
  const f = events.flatMap((e) => e.findings).find((x) => x.rule_id === "TL-003");
  assert.ok(
    !f.explanation.includes("{") &&
      f.explanation.includes("asha.devops") &&
      f.explanation.includes("contractor.lee"),
  );
  const times = events.map((e) => e.time);
  assert.deepEqual(times, [...times].sort());
});

test("finding order is deterministic: severity desc, then rule id", () => {
  const e = analyze(sampleRecords()).find((x) => x.action === "ConsoleLogin" && x.actor === "root");
  assert.deepEqual(
    e.findings.map((f) => f.rule_id),
    ["TL-002", "TL-008"],
  );
});

test("normalization of unusual identities and missing fields", () => {
  const recs = clone(sampleRecords());
  recs[0].userIdentity = { type: "AWSService", invokedBy: "cloudformation.amazonaws.com" };
  recs[1].requestParameters = null;
  recs[2].userIdentity = { type: "FederatedUser", arn: "arn:aws:sts::1:federated-user/bob" };
  delete recs[3].eventID;
  const ev = analyze(recs);
  assert.ok(
    ev.some((e) => e.actor === "cloudformation.amazonaws.com" && e.actor_type === "AWSService"),
  );
  assert.ok(ev.some((e) => e.actor.endsWith("federated-user/bob")));
});

// ---- parsing ----
test("parser: wrapper, bare list, single record, JSON lines", () => {
  assert.equal(TL.recordsFromText(JSON.stringify({ Records: [REC] })).length, 1);
  assert.equal(TL.recordsFromText(JSON.stringify([REC])).length, 1);
  assert.equal(TL.recordsFromText(JSON.stringify(REC)).length, 1);
  assert.equal(
    TL.recordsFromText(JSON.stringify(REC) + "\n\n" + JSON.stringify(REC) + "\n").length,
    2,
  );
  assert.deepEqual(TL.recordsFromText("  "), []);
});

test("parser: rejects non-CloudTrail JSON and reports the bad line", () => {
  assert.throws(() => TL.recordsFromText('{"hello":"world"}'), /no 'Records' list/);
  assert.throws(() => TL.recordsFromText(JSON.stringify(REC) + "\n{nope"), /line 2/);
});

test("resource is taken from EC2 instancesSet", () => {
  const { TL } = require("../testlib/helpers");
  const rec = {
    eventName: "StartInstances",
    eventTime: "2023-07-19T21:17:28Z",
    eventID: "x",
    userIdentity: { type: "IAMUser", userName: "Mateo" },
    requestParameters: {
      instancesSet: { items: [{ instanceId: "i-0abc" }, { instanceId: "i-0def" }] },
    },
  };
  assert.equal(TL.normalize(rec).resource, "i-0abc (+1 more)");
});
