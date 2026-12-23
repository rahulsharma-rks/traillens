// CSV input, noise controls, network names, redaction, CSV/JSON/SARIF export, regex warning.
const test = require("node:test");
const assert = require("node:assert/strict");
const { TL, sampleRecords, builtinRules, analyze, fired } = require("../testlib/helpers");
const quote = (v) => `"${String(v).replace(/"/g, '""')}"`;
const csv = (head, rows) =>
  [head, ...rows].map((r) => r.map(quote).join(",")).join("\r\n") + "\r\n";

test("CSV parser: quotes, commas, line breaks, CRLF, no trailing newline", () => {
  assert.deepEqual(TL.parseCsv('a,"b ""x"", y","l1\nl2"\r\n1,,3'), [
    ["a", 'b "x", y', "l1\nl2"],
    ["1", "", "3"],
  ]);
  assert.deepEqual(TL.parseCsv("a,b\n1,"), [
    ["a", "b"],
    ["1", ""],
  ]);
  assert.throws(() => TL.parseCsv('a,"b'), /unclosed quote/);
});

test("Athena results: lower-case columns, struct identity, JSON parameters", () => {
  const head = [
    "eventtime",
    "eventname",
    "eventsource",
    "awsregion",
    "sourceipaddress",
    "useridentity",
    "requestparameters",
    "eventid",
    "errorcode",
  ];
  const id =
    "{type=IAMUser, principalid=AIDA, arn=arn:aws:iam::111122223333:user/sam, accountid=111122223333, invokedby=null, accesskeyid=, username=sam, sessioncontext={attributes={mfaauthenticated=false, creationdate=2026-01-01T00:00:00Z}, sessionissuer=null}}";
  const recs = TL.recordsFromText(
    csv(head, [
      [
        "2026-01-01T00:00:00Z",
        "AuthorizeSecurityGroupIngress",
        "ec2.amazonaws.com",
        "us-east-1",
        "203.0.113.10",
        id,
        JSON.stringify({
          groupId: "sg-1",
          ipPermissions: { items: [{ ipRanges: { items: [{ cidrIp: "0.0.0.0/0" }] } }] },
        }),
        "e1",
        "",
      ],
    ]),
  );
  assert.equal(recs.partial, undefined);
  assert.equal(recs[0].userIdentity.userName, "sam");
  assert.equal(recs[0].userIdentity.sessionContext.attributes.mfaAuthenticated, "false");
  const ev = analyze(recs)[0];
  assert.equal(ev.actor, "sam");
  assert.equal(ev.resource, "sg-1");
  assert.ok(fired([ev]).has("TL-001"));
});

test("Lake results: spaces in time, map parameters, policy text kept as text", () => {
  const recs = TL.recordsFromText(
    csv(
      ["eventTime", "eventName", "eventSource", "userIdentity", "requestParameters"],
      [
        [
          "2026-01-01 10:20:30.000",
          "PutUserPolicy",
          "iam.amazonaws.com",
          "{type=IAMUser, username=sam}",
          '{userName=lee, policyDocument={"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}, policyName=p}',
        ],
        [
          "2026-01-01 10:21:30.000",
          "ModifyDBInstance",
          "rds.amazonaws.com",
          "{type=IAMUser, username=sam}",
          "{dBInstanceIdentifier=db1, publiclyAccessible=true}",
        ],
      ],
    ),
  );
  assert.equal(recs[0].eventTime, "2026-01-01T10:20:30Z");
  assert.equal(typeof recs[0].requestParameters.policyDocument, "string");
  const f = fired(analyze(recs));
  assert.ok(f.has("TL-004"));
  assert.ok(f.has("TL-011"));
});

test("Lake eventJson column and lookup-events JSON use the full record", () => {
  const r = sampleRecords()[6];
  assert.deepEqual([...TL.recordsFromText(csv(["eventJson"], [[JSON.stringify(r)]]))], [r]);
  assert.deepEqual(
    TL.recordsFromText(
      JSON.stringify({ Events: [{ EventId: "x", CloudTrailEvent: JSON.stringify(r) }] }),
    ),
    [r],
  );
});

test("console event-history CSV works but is marked as partial", () => {
  const head = [
    "User name",
    "AWS access key",
    "Event time",
    "Event source",
    "Event name",
    "AWS region",
    "Source IP address",
    "User agent",
    "Error code",
    "Resources",
    "Request ID",
    "Event ID",
    "Read-only",
    "Event type",
    "Recipient Account Id",
    "Event category",
  ];
  const recs = TL.recordsFromText(
    csv(head, [
      [
        "root",
        "",
        "2026-01-01T00:00:00Z",
        "iam.amazonaws.com",
        "CreateUser",
        "us-east-1",
        "203.0.113.9",
        "x",
        "",
        '[{"resourceType":"AWS::IAM::User","resourceName":"lee"}]',
        "r",
        "e1",
        "false",
        "AwsApiCall",
        "111122223333",
        "Management",
      ],
    ]),
  );
  assert.equal(recs.partial, true);
  const ev = analyze(recs)[0];
  assert.equal(ev.resource, "lee");
  assert.ok(fired([ev]).has("TL-002"));
  assert.ok(fired([ev]).has("TL-006"));
});

test("CSV without the needed columns, and Config snapshots, say what is wrong", () => {
  assert.throws(() => TL.recordsFromText("eventname,foo\nA,1\n"), /eventTime/);
  assert.throws(
    () => TL.recordsFromText(JSON.stringify({ configurationItems: [] })),
    /AWS Config snapshot/,
  );
});

test("CIDR parsing and matching, IPv4 and IPv6", () => {
  const net = TL.compileNetworks([
    { cidr: "203.0.113.0/24", label: "Office" },
    { cidr: "203.0.113.8/30", label: "VPN" },
    { cidr: "2001:db8::/33", label: "Six" },
    { cidr: "10.1.0.0/16", label: "Lab" },
  ]);
  assert.equal(net("203.0.113.200"), "Office");
  assert.equal(net("203.0.113.9"), "VPN");
  assert.equal(net("203.0.114.1"), "");
  assert.equal(net("2001:db8:7fff::1"), "Six");
  assert.equal(net("2001:db8:8000::1"), "");
  assert.equal(net("10.1.2.3"), "Lab");
  assert.equal(net("10.2.2.3"), "private range");
  assert.equal(net("cloudformation.amazonaws.com"), "AWS service");
  for (const bad of [
    "",
    "300.1.1.1",
    "10.0.0.0/33",
    "10.0.0/8",
    "::1/129",
    "1:2:3",
    "a::b::c",
    "10.0.0.0/8/8",
    "10.0.0.0/x",
  ])
    assert.equal(TL.parseCidr(bad), null, bad);
});

test("glob patterns", () => {
  assert.ok(TL.glob("ci-deployer/*", "ci-deployer/build-1"));
  assert.ok(TL.glob("*svc*", "my-svc-1"));
  assert.ok(TL.glob("sam", "sam"));
  assert.ok(!TL.glob("ci-deployer/*", "x-ci-deployer/1"));
  assert.ok(!TL.glob("a*a", "a"));
  assert.ok(!TL.glob("s.m", "sam"));
});

test("quiet: actor, IP and rule scope; critical flags stay unless opted in", () => {
  const ev = { actor: "ci/1", source_ip: "203.0.113.5" },
    low = { rule_id: "A", severity: "low" },
    crit = { rule_id: "B", severity: "critical" };
  const q = (o) =>
    TL.compileQuiet([{ kind: "actor", value: "ci/*", rule: "", critical: false, ...o }]);
  assert.equal(q()(ev, low), true);
  assert.equal(q()(ev, crit), false);
  assert.equal(q({ critical: true })(ev, crit), true);
  assert.equal(q({ rule: "B" })(ev, low), false);
  assert.equal(q({ kind: "ip", value: "203.0.113.0/29" })(ev, low), true);
  assert.equal(q({ kind: "ip", value: "203.0.113.0/30" })(ev, low), false);
  assert.match(TL.checkQuiet({ kind: "actor", value: "*" }), /every actor/);
  assert.match(TL.checkQuiet({ kind: "ip", value: "0.0.0.0/0" }), /every address/);
  assert.equal(TL.checkQuiet({ kind: "ip", value: "::1" }), "");
});

test("redaction leaves no identifier in any export format, and placeholders are stable", () => {
  const recs = sampleRecords();
  recs[0].userIdentity = {
    type: "AssumedRole",
    arn: "arn:aws:sts::111122223333:assumed-role/admin/sam@corp.example",
  };
  recs[12].sourceIPAddress = "2001:db8::17";
  recs[26].errorMessage =
    "User: arn:aws:iam::111122223333:user/contractor.lee is not authorized from 192.0.2.99 with key AKIAIOSFODNN7EXAMPLE";
  const events = analyze(recs),
    rules = builtinRules();
  const secrets = [
    "111122223333",
    "203.0.113.10",
    "198.51.100.7",
    "192.0.2.99",
    "2001:db8::17",
    "arn:aws:iam::1",
    "arn:aws:sts::1",
    "AKIAIOSFODNN7EXAMPLE",
    "00000000-0000-4000",
  ];
  const people = [
    "asha.devops",
    "ravi.intern",
    "contractor.lee",
    "sam@corp.example",
    "acme-customer-exports",
    "prod-db",
    "sg-0abc1234example",
    "org-trail",
  ];
  const all = (evs) => [
    TL.toMarkdown(evs),
    TL.toHtml(evs),
    TL.toCsv(evs),
    TL.toJson(evs),
    TL.toSarif(evs, rules),
  ];
  assert.ok(
    secrets
      .slice(0, 1)
      .concat(people.slice(0, 3))
      .every((s) => all(events).some((t) => t.includes(s)) || s === "111122223333"),
  ); // present before
  const ids = events.map(TL.redactor(rules, {})),
    named = events.map(TL.redactor(rules, { names: true }));
  for (const t of all(ids)) secrets.forEach((s) => assert.ok(!t.includes(s), `${s} leaked`));
  assert.ok(all(ids)[0].includes("asha.devops"));
  for (const t of all(named))
    secrets.concat(people).forEach((s) => assert.ok(!t.includes(s), `${s} leaked`));
  assert.ok(TL.toMarkdown(named).includes("(0.0.0.0/0 or ::/0)")); // text from the rule itself is not data
  assert.equal(
    new Set(events.map((e, i) => e.actor + "=" + named[i].actor)).size,
    new Set(events.map((e) => e.actor)).size,
  );
  assert.equal(events[0].id.length > 0, true); // originals untouched
});

test("CSV export: formula injection is neutralised and the file parses back", () => {
  const recs = sampleRecords();
  recs[0].userIdentity.userName = '=HYPERLINK("http://x","y")';
  const rows = TL.parseCsv(TL.toCsv(analyze(recs)));
  assert.equal(rows.length, 29);
  assert.ok(rows.every((r) => r.length === rows[0].length));
  assert.ok(rows.slice(1).some((r) => r[2].startsWith("'=HYPERLINK")));
  assert.ok(!rows.slice(1).some((r) => r.some((c) => /^[=+@]/.test(c))));
});

test("SARIF export has the required structure", () => {
  const events = analyze(sampleRecords()),
    s = JSON.parse(TL.toSarif(events, builtinRules())),
    run = s.runs[0];
  assert.equal(s.version, "2.1.0");
  assert.equal(
    run.results.length,
    events.reduce((n, e) => n + e.findings.length, 0),
  );
  for (const r of run.results) {
    assert.equal(run.tool.driver.rules[r.ruleIndex].id, r.ruleId);
    assert.ok(["error", "warning", "note"].includes(r.level));
    assert.ok(r.message.text && r.locations[0].logicalLocations[0].fullyQualifiedName);
  }
  assert.ok(
    run.tool.driver.rules.find((r) => r.id === "TL-012").properties.tags.includes("T1685.002"),
  );
});

test("reports say when flags were quieted", () =>
  assert.match(
    TL.toMarkdown(analyze(sampleRecords()), true, null, { quieted: 3 }),
    /3 flags were hidden by quiet settings/,
  ));

test("nested-repeat regexes are recognised; ordinary ones are not", () => {
  for (const r of ["(a+)+$", "([a-z]+)*x", "((ab)*c)+", "(a{2,})*", "(?:x+y?)+"])
    assert.equal(TL.regexRisk(r), true, r);
  for (const r of [
    "^x+$",
    "(foo)+",
    "(a|b)*",
    "[(+]+",
    "\\(a+\\)+",
    '"Action"\\s*:\\s*(\\[\\s*)?"\\*"',
    "a{2,}",
  ])
    assert.equal(TL.regexRisk(r), false, r);
  assert.ok(builtinRules().every((r) => !TL.ruleRisk(r)));
});
