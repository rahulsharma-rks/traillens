// Rules that look at several events: TL-035 to TL-038. The near-misses matter as much as the hits.
const test = require("node:test");
const assert = require("node:assert/strict");
const { TL, builtinRules, analyze } = require("../testlib/helpers");

const T0 = Date.UTC(2026, 0, 10, 1, 0, 0),
  OFFICE = "203.0.113.10",
  BAD = "192.0.2.99";
let n = 0;
const user = (name) => ({ type: "IAMUser", userName: name });
const role = (r, s) => ({
  type: "AssumedRole",
  arn: `arn:aws:sts::111122223333:assumed-role/${r}/${s}`,
});
// at: minutes after T0
const ev = (at, who, ip, name, service, req, extra) => ({
  eventID: "s" + ++n,
  eventTime: new Date(T0 + at * 60000).toISOString().replace(".000", ""),
  eventName: name,
  eventSource: service + ".amazonaws.com",
  awsRegion: "us-east-1",
  sourceIPAddress: ip,
  eventType: "AwsApiCall",
  userIdentity: typeof who === "string" ? user(who) : who,
  requestParameters: req || null,
  ...extra,
});
const login = (at, who, ip, mfa = "Yes", ok = "Success") =>
  ev(at, who, ip, "ConsoleLogin", "signin", null, {
    additionalEventData: { MFAUsed: mfa },
    responseElements: { ConsoleLogin: ok },
  });
const history = (who, ip = OFFICE, count = 30, days = 5) =>
  Array.from({ length: count }, (_, i) =>
    ev(-days * 1440 + i * 60, who, ip, "DescribeInstances", "ec2"),
  );
const ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess";
const takeover = (at = 0) => [
  login(at, "asha", BAD, "No"),
  ev(at + 2, "asha", BAD, "CreateUser", "iam", { userName: "backup" }),
  ev(at + 3, "asha", BAD, "AttachUserPolicy", "iam", { userName: "backup", policyArn: ADMIN }),
  ev(at + 10, "backup", BAD, "StopLogging", "cloudtrail", { name: "trail" }),
];
const secret = (at, who, ip, id = "prod/db") =>
  ev(at, who, ip, "GetSecretValue", "secretsmanager", { secretId: id });
const found = (recs, id) => analyze(recs).filter((e) => e.findings.some((f) => f.rule_id === id));

test("takeover: flagged once, on the step that completes it", () => {
  const f = found(takeover(), "TL-036");
  assert.equal(f.length, 1);
  assert.equal(f[0].action, "AttachUserPolicy");
});

test("takeover: file order does not matter", () =>
  assert.equal(found(takeover().reverse(), "TL-036").length, 1));
test("takeover: two stages are not enough, nor are three with more than a day between them", () => {
  assert.equal(found(takeover().slice(1, 3), "TL-036").length, 0);
  const t = takeover();
  t[2] = ev(1500, "asha", BAD, "AttachUserPolicy", "iam", { userName: "backup", policyArn: ADMIN });
  t[3] = ev(3000, "asha", BAD, "StopLogging", "cloudtrail", { name: "t" });
  assert.equal(found(t, "TL-036").length, 0);
});

test("takeover: steps by unrelated people at one office address are not combined", () => {
  assert.equal(
    found(
      [
        ev(0, "a", OFFICE, "CreateUser", "iam", { userName: "x" }),
        ev(1, "b", OFFICE, "AttachUserPolicy", "iam", { userName: "y", policyArn: ADMIN }),
        ev(2, "c", OFFICE, "StopLogging", "cloudtrail", { name: "t" }),
      ],
      "TL-036",
    ).length,
    0,
  );
});

test("takeover: denied steps do not count", () => {
  const t = takeover().map((r) =>
    r.eventName === "ConsoleLogin" ? r : { ...r, errorCode: "AccessDenied" },
  );
  assert.equal(found(t, "TL-036").length, 0);
});

test("data read: caught after switching to the new user, once per item", () => {
  const recs = [
    ...takeover(),
    secret(20, "backup", BAD),
    secret(21, "backup", BAD),
    secret(22, "backup", BAD, "prod/api"),
    ev(23, "backup", BAD, "GetObject", "s3", { bucketName: "exports", key: "a" }),
    ev(24, "backup", BAD, "GetObject", "s3", { bucketName: "exports", key: "b" }),
  ];
  assert.deepEqual(
    found(recs, "TL-037").map((e) => e.resource),
    ["prod/db", "prod/api", "exports"],
  );
  const chains = TL.correlate(analyze(recs), builtinRules(), "findings").chains;
  assert.equal(chains[0].length, 9, "repeat reads are still in the sequence");
});

test("data read: ordinary reads, reads before, long after, denied, and the real person at the office are left alone", () => {
  assert.equal(found([secret(0, "sam", OFFICE), secret(1, "sam", OFFICE)], "TL-037").length, 0);
  assert.equal(
    found(
      [
        secret(-5, "asha", BAD),
        ...takeover(),
        secret(15, "asha", OFFICE),
        secret(16, "sam", BAD),
        secret(1500, "backup", BAD),
        { ...secret(12, "backup", BAD), errorCode: "AccessDenied" },
      ],
      "TL-037",
    ).length,
    0,
  );
});

test("new network: needs history, compares networks, fires once, ignores failed sign-ins", () => {
  const hit = (recs) => found(recs, "TL-035").length;
  assert.equal(
    hit([
      ...history("sam"),
      login(0, "sam", BAD),
      login(60, "sam", BAD),
      login(90, "sam", "192.0.2.5"),
    ]),
    1,
  );
  assert.equal(hit([...history("sam"), login(0, "sam", "203.0.113.200")]), 0, "same /24");
  assert.equal(hit([...history("sam", OFFICE, 5), login(0, "sam", BAD)]), 0, "too few events");
  assert.equal(hit([...history("sam", OFFICE, 30, 2), login(0, "sam", BAD)]), 0, "too few days");
  assert.equal(hit([...history("sam"), login(0, "sam", BAD, "No", "Failure")]), 0, "failed");
  assert.equal(
    hit([...history("sam"), login(0, "sam", BAD, "No", "Failure"), login(1, "sam", BAD)]),
    1,
    "a failed try does not make the network familiar",
  );
  assert.equal(
    hit([
      ...history("sam", "2001:db8:1::5"),
      login(0, "sam", "2001:db8:1:9::7"),
      login(1, "sam", "2001:db8:2::7"),
    ]),
    1,
    "IPv6 /48",
  );
});

test("new network: an Identity Center person is one identity across permission sets", () => {
  const dev = role("AWSReservedSSO_Dev_1", "sam"),
    admin = role("AWSReservedSSO_Admin_2", "sam");
  assert.equal(found([...history(dev), login(0, admin, OFFICE)], "TL-035").length, 0);
  assert.equal(found([...history(dev), login(0, admin, BAD)], "TL-035").length, 1);
  assert.equal(TL.identityOf({ actor: "eks-node/i-1", actor_type: "AssumedRole" }), "eks-node");
  assert.equal(TL.identityOf({ actor: "sam", actor_type: "IAMUser" }), "sam");
});

test("denied attempts: different actions by one person add up; retries and other people do not", () => {
  const no = (at, who, name, service) =>
    ev(at, who, OFFICE, name, service, null, { errorCode: "AccessDenied" });
  assert.equal(
    found(
      [
        no(0, "ravi", "AttachUserPolicy", "iam"),
        no(1, "ravi", "StopLogging", "cloudtrail"),
        no(2, "ravi", "DeleteTrail", "cloudtrail"),
      ],
      "TL-038",
    ).length,
    1,
  );
  assert.equal(
    found(
      [
        no(0, "ci", "CreateUser", "iam"),
        no(1, "ci", "CreateUser", "iam"),
        no(2, "sam", "StopLogging", "cloudtrail"),
      ],
      "TL-038",
    ).length,
    0,
  );
  assert.equal(
    found(
      [no(0, "ravi", "AttachUserPolicy", "iam"), no(90, "ravi", "StopLogging", "cloudtrail")],
      "TL-038",
    ).length,
    0,
  );
});

test("public policy: real CloudTrail objects and JSON text; statements judged one by one", () => {
  const yes = { Statement: [{ Effect: "Allow", Principal: "*", Action: "s3:GetObject" }] };
  for (const p of [
    yes,
    JSON.stringify(yes),
    encodeURIComponent(JSON.stringify(yes)),
    { Statement: { Effect: "Allow", Principal: { AWS: ["arn:x", "*"] } } },
  ])
    assert.equal(TL.publicPolicy(p), true, JSON.stringify(p));
  const tls = {
    Effect: "Deny",
    Principal: "*",
    Action: "s3:*",
    Condition: { Bool: { "aws:SecureTransport": "false" } },
  };
  for (const p of [
    { Statement: [tls, { Effect: "Allow", Principal: { AWS: "arn:aws:iam::111122223333:root" } }] },
    { Statement: [{ Effect: "Deny", Principal: "*" }] },
    {
      Statement: [
        {
          Effect: "Allow",
          Principal: "*",
          Condition: { StringEquals: { "aws:PrincipalOrgID": "o-1" } },
        },
      ],
    },
    { Statement: [{ Effect: "Allow", Principal: { Service: "x" } }] },
    "not json",
    null,
    {},
  ])
    assert.equal(TL.publicPolicy(p), false, JSON.stringify(p));
});

test("correlate rules are rejected in imported files, and events without a time are skipped", () => {
  const r = {
    id: "X",
    name: "n",
    severity: "low",
    description: "d",
    correlate: { type: "repeats", rule: "TL-032" },
  };
  assert.match(TL.validateRule(r).join(), /only be built in/);
  assert.deepEqual(TL.validateRule(r, true), []);
  assert.doesNotThrow(() => analyze([{ eventName: "ConsoleLogin" }, ...takeover()]));
});

test("every rule a sequence refers to exists", () => {
  const ids = new Set(builtinRules().map((r) => r.id));
  for (const r of builtinRules().filter((x) => x.correlate))
    for (const id of [
      r.correlate.rule,
      ...(r.correlate.rules || []),
      ...(r.correlate.strong_start || []),
      ...Object.values(r.correlate.stages || {}).flat(),
    ].filter(Boolean))
      assert.ok(ids.has(id), `${r.id} -> ${id}`);
});

test("at equal severity the sequence is the headline", () => {
  const e = found(takeover(), "TL-036")[0];
  assert.deepEqual(
    e.findings.map((f) => f.rule_id),
    ["TL-036", "TL-003"],
  );
});

test("takeover: other flagged events by the attacker are listed, but never trigger the alert", () => {
  const kms = (at, who, ip) => ev(at, who, ip, "DisableKey", "kms", { keyId: "k" });
  const chain = (recs) =>
    TL.correlate(analyze(recs), builtinRules(), "findings").chains[0].map(
      (e) => e.action + ":" + e.actor,
    );
  const c = chain([
    ...takeover(),
    kms(1, "asha", BAD),
    kms(12, "backup", BAD),
    kms(13, "sam", OFFICE),
    kms(1600, "backup", BAD),
  ]);
  assert.deepEqual(c, [
    "ConsoleLogin:asha",
    "DisableKey:asha",
    "CreateUser:asha",
    "AttachUserPolicy:asha",
    "StopLogging:backup",
    "DisableKey:backup",
  ]);
  assert.equal(
    found(
      [
        ...takeover().slice(1, 3),
        kms(4, "asha", BAD),
        ev(5, "asha", BAD, "DeleteAccountPasswordPolicy", "iam"),
      ],
      "TL-036",
    ).length,
    0,
  );
});

test("takeover: no alarm without a suspicious start, whatever else happens", () => {
  assert.equal(found(takeover().slice(1), "TL-036").length, 0);
});

test("data read before the alarm goes off is flagged once it does; reads before the sign-in are not", () => {
  const recs = [secret(-1, "asha", BAD, "early"), ...takeover(), secret(1, "asha", BAD, "between")];
  assert.deepEqual(
    found(recs, "TL-037").map((e) => e.resource),
    ["between"],
  );
});

test("a user who existed before is not blamed for an attacker who made a key for them", () => {
  const recs = [
    login(0, "asha", BAD, "No"),
    ev(1, "asha", BAD, "CreateAccessKey", "iam", { userName: "sam" }),
    ev(2, "asha", BAD, "StopLogging", "cloudtrail", { name: "t" }),
    secret(5, "sam", OFFICE),
    secret(6, "sam", BAD, "stolen"),
  ];
  assert.deepEqual(
    found(recs, "TL-037").map((e) => e.resource),
    ["stolen"],
  );
});

test("the real person working at the office during the attack is not part of it", () => {
  const recs = [
    ...takeover(),
    ev(20, "asha", OFFICE, "CreateUser", "iam", { userName: "newhire" }),
    secret(25, "newhire", OFFICE),
    secret(26, "asha", OFFICE),
  ];
  assert.equal(found(recs, "TL-037").length, 0);
});

test("new network: people and roles that move around, and shared office networks, are left alone", () => {
  const roam = Array.from({ length: 200 }, (_, i) =>
    ev(-6 * 1440 + i * 30, role("lambda", "f"), `198.18.${i % 40}.1`, "PutItem", "dynamodb"),
  );
  assert.equal(
    found([...roam, ev(0, role("lambda", "f"), BAD, "PutItem", "dynamodb")], "TL-040").length,
    0,
  );
  assert.equal(
    found(
      [
        ...history("a", OFFICE, 120),
        ...history("sam", "198.51.100.7"),
        ev(0, "sam", OFFICE, "ListBuckets", "s3"),
      ],
      "TL-039",
    ).length,
    0,
    "a busy office network",
  );
  assert.equal(
    found(
      [...history("sam"), { ...ev(0, "sam", BAD, "ListBuckets", "s3"), errorCode: "AccessDenied" }],
      "TL-039",
    ).length,
    1,
    "a denied call still proves the key works",
  );
});

test("data read: items the person already read from the same network are routine; from the attacker's network they are not", () => {
  const usual = [...history("asha"), secret(-600, "asha", OFFICE, "prod/db")];
  assert.deepEqual(
    found([...usual, ...takeover(), secret(20, "asha", BAD, "prod/db")], "TL-037").map(
      (e) => e.source_ip,
    ),
    [BAD],
  );
  // an insider at the usual desk: denied twice, makes a user, takes admin rights, then reads
  const no = (at, name, service) =>
    ev(at, "ravi", OFFICE, name, service, null, { errorCode: "AccessDenied" });
  const insider = [
    secret(-600, "ravi", OFFICE, "usual"),
    no(0, "AttachUserPolicy", "iam"),
    no(1, "StopLogging", "cloudtrail"),
    ev(5, "ravi", OFFICE, "CreateUser", "iam", { userName: "x" }),
    ev(6, "ravi", OFFICE, "AttachUserPolicy", "iam", { userName: "ravi", policyArn: ADMIN }),
    secret(8, "ravi", OFFICE, "usual"),
    secret(9, "ravi", OFFICE, "new"),
  ];
  assert.equal(found(insider, "TL-036").length, 1);
  assert.deepEqual(
    found(insider, "TL-037").map((e) => e.resource),
    ["new"],
  );
});

const invoke = (at, who, extra) =>
  ev(at, who, OFFICE, "InvokeModel", "bedrock", { modelId: "example.model" }, extra);

test("bedrock: the first call by an identity is flagged once", () => {
  const f = found([...history("asha"), invoke(0, "asha"), invoke(1, "asha")], "TL-059");
  assert.equal(f.length, 1);
});

test("bedrock: quiet without history, for usual callers, and for refused calls", () => {
  assert.equal(found([invoke(0, "asha")], "TL-059").length, 0);
  assert.equal(
    found([...history("asha"), invoke(-6000, "asha"), invoke(0, "asha")], "TL-059").length,
    0,
  );
  const denied = invoke(0, "asha", { errorCode: "AccessDenied" });
  assert.equal(found([...history("asha"), denied], "TL-059").length, 0);
});

test("takeover: a reactivated key and a muted alert count as steps", () => {
  const f = found(
    [
      login(0, "asha", BAD, "No"),
      ev(1, "asha", BAD, "UpdateAccessKey", "iam", { userName: "old", status: "Active" }),
      ev(2, "asha", BAD, "DisableRule", "events", { name: "alerts" }),
    ],
    "TL-036",
  );
  assert.equal(f.length, 1);
});

test("shell sessions: only the first one by an identity is flagged", () => {
  const open = (at) => ev(at, "asha", OFFICE, "StartSession", "ssm", { target: "i-1" });
  assert.equal(found([...history("asha"), open(0), open(5)], "TL-050").length, 1);
  assert.equal(found([...history("asha"), open(-6000), open(0)], "TL-050").length, 0);
});
