// Attacks the rules must catch and ordinary work they must leave alone, each dropped into two weeks of normal activity.
// Everything here is synthetic. Scenarios 9 to 13 and D to H were written after the rules, to see how well they generalise.
const test = require("node:test");
const assert = require("node:assert/strict");
const { TL, builtinRules } = require("../testlib/helpers");

const X = "198.18.77.7",
  O = "203.0.113.10",
  T = "198.51.100.101",
  D = Date.UTC(2026, 11, 19, 3),
  ADM = "arn:aws:iam::aws:policy/AdministratorAccess";
const iam = (u) => ({ type: "IAMUser", userName: u, accountId: "111122223333" });
const role = (r, s) => ({
  type: "AssumedRole",
  arn: `arn:aws:sts::111122223333:assumed-role/${r}/${s}`,
  accountId: "111122223333",
});
let n = 0;
const e = (m, who, ip, svc, name, p, x) => ({
  eventID: "h" + ++n,
  eventTime: new Date(D + m * 6e4).toISOString().replace(".000", ""),
  eventName: name,
  eventSource: svc + ".amazonaws.com",
  awsRegion: "us-east-1",
  sourceIPAddress: ip,
  eventType: "AwsApiCall",
  recipientAccountId: "111122223333",
  userIdentity: who,
  requestParameters: p || null,
  ...x,
});
const r = iam("ravi.intern"),
  b = iam("support-x"),
  sso = role("AWSReservedSSO_PlatformAdmin_7f3a91c2d4e5f607", "priya.sre"),
  tf = role("terraform-apply", "terraform-99");
const asha = iam("asha.devops"),
  dev = role("AWSReservedSSO_Developer_0b9c8d7e6f5a4b3c", "meera.dev"),
  ci = role("gha-ci-deployer", "gha-build-1"),
  tfn = role("terraform-apply", "terraform-abc"),
  node = role("eks-node-group-role", "i-0abcabcabcabcabca");

// Eleven days of ordinary work before the scenario, and some after it.
function background() {
  const out = [],
    DAY = 1440,
    read = { readOnly: true };
  for (let d = -11; d <= 1; d++)
    for (let h = 0; h < 10; h++) {
      const m = d * DAY + h * 60,
        ip = ["203.0.113.10", "203.0.113.11", "203.0.113.42"][h % 3],
        i = "i-0" + String(1000000000 + (d + 20) * 100 + h);
      out.push(
        e(m, asha, ip, "ec2", "DescribeInstances", null, read),
        e(m + 1, sso, ip, "s3", "ListBuckets", null, read),
        e(
          m + 2,
          dev,
          ip,
          "secretsmanager",
          "GetSecretValue",
          { secretId: "staging/orders/db-credentials" },
          read,
        ),
        e(
          m + 3,
          r,
          "198.51.100.7",
          "s3",
          "GetObject",
          { bucketName: "acme-app-logs", key: "k" },
          read,
        ),
        e(m + 4, asha, ip, "ec2", "CreateTags", null, {
          awsRegion: h % 2 ? "eu-west-1" : "ap-south-1",
        }),
        e(
          m + 5,
          role("eks-node-group-role", i),
          `10.20.${h}.${d + 20}`,
          "secretsmanager",
          "GetSecretValue",
          { secretId: "prod/orders/db-credentials" },
          read,
        ),
        e(m + 6, ci, "198.51.100.100", "ecr", "PutImage"),
        e(m + 7, tfn, T, "ec2", "CreateSecurityGroup"),
        e(m + 8, role("order-lambda", "fn"), "lambda.amazonaws.com", "dynamodb", "PutItem", {
          tableName: "orders",
        }),
      );
    }
  return out.map((x, k) => ({ ...x, eventID: "bg" + k }));
}

const SCENARIOS = {
  "ATTACK 1 leaked access key, API only (no console)": [
    e(0, r, X, "sts", "GetCallerIdentity"),
    e(2, r, X, "iam", "CreateUser", { userName: "support-x" }),
    e(3, r, X, "iam", "AttachUserPolicy", { userName: "support-x", policyArn: ADM }),
    e(4, r, X, "iam", "CreateAccessKey", { userName: "support-x" }),
    e(9, b, X, "secretsmanager", "GetSecretValue", { secretId: "prod/orders/db-credentials" }),
    e(10, b, X, "s3", "GetObject", { bucketName: "acme-customer-exports", key: "a" }),
  ],
  "ATTACK 2 SSO person, new network, WITH MFA": [
    e(0, sso, X, "signin", "ConsoleLogin", null, {
      additionalEventData: { MFAUsed: "Yes" },
      responseElements: { ConsoleLogin: "Success" },
    }),
    e(5, sso, X, "iam", "CreateUser", { userName: "support-x" }),
    e(6, sso, X, "iam", "CreateLoginProfile", { userName: "support-x" }),
    e(8, sso, X, "iam", "AttachUserPolicy", { userName: "support-x", policyArn: ADM }),
    e(20, b, X, "cloudtrail", "DeleteTrail", { name: "org-trail" }),
    e(25, b, X, "secretsmanager", "GetSecretValue", { secretId: "prod/payments/api-key" }),
  ],
  "ATTACK 3 server role credentials used from outside": [
    e(
      0,
      role("eks-node-group-role", "i-0896a5cb40e75627f"),
      X,
      "secretsmanager",
      "GetSecretValue",
      { secretId: "prod/orders/db-credentials" },
    ),
    e(1, role("eks-node-group-role", "i-0896a5cb40e75627f"), X, "s3", "GetObject", {
      bucketName: "acme-customer-exports",
      key: "b",
    }),
  ],
  "ATTACK 4 snapshot shared to one outside account": [
    e(0, r, X, "ec2", "ModifySnapshotAttribute", {
      snapshotId: "snap-1",
      attributeType: "CREATE_VOLUME_PERMISSION",
      createVolumePermission: { add: { items: [{ userId: "000000000000" }] } },
    }),
  ],
  "ATTACK 5 role trust opened to an outside account": [
    e(0, r, X, "iam", "UpdateAssumeRolePolicy", {
      roleName: "terraform-apply",
      policyDocument: JSON.stringify({
        Statement: [
          {
            Effect: "Allow",
            Principal: { AWS: "arn:aws:iam::000000000000:root" },
            Action: "sts:AssumeRole",
          },
        ],
      }),
    }),
  ],
  "ATTACK 6 crypto mining": Array.from({ length: 12 }, (_, i) =>
    e(
      i,
      r,
      X,
      "ec2",
      "RunInstances",
      { instanceType: "p4d.24xlarge", minCount: 10, maxCount: 10 },
      { awsRegion: "sa-east-1" },
    ),
  ),
  "ATTACK 7 S3 data destroyed": [
    e(0, r, X, "s3", "PutBucketVersioning", {
      bucketName: "acme-customer-exports",
      VersioningConfiguration: { Status: "Suspended" },
    }),
    e(1, r, X, "s3", "PutBucketLifecycle", { bucketName: "acme-customer-exports" }),
    e(2, r, X, "s3", "DeleteBucket", { bucketName: "acme-data-lake" }),
    e(3, r, X, "rds", "DeleteDBInstance", {
      dBInstanceIdentifier: "prod-orders-db",
      skipFinalSnapshot: true,
    }),
  ],
  "ATTACK 8 slow takeover, 90 min between steps": [
    e(0, iam("asha.devops"), X, "signin", "ConsoleLogin", null, {
      additionalEventData: { MFAUsed: "No" },
      responseElements: { ConsoleLogin: "Success" },
    }),
    e(90, iam("asha.devops"), X, "iam", "CreateUser", { userName: "support-x" }),
    e(180, iam("asha.devops"), X, "iam", "AttachUserPolicy", {
      userName: "support-x",
      policyArn: ADM,
    }),
    e(270, b, X, "cloudtrail", "StopLogging", { name: "org-trail" }),
    e(360, b, X, "secretsmanager", "GetSecretValue", { secretId: "prod/orders/db-credentials" }),
  ],
  "NORMAL A onboarding from the office": [
    e(0, iam("asha.devops"), O, "iam", "CreateUser", { userName: "newhire" }),
    e(1, iam("asha.devops"), O, "iam", "CreateLoginProfile", { userName: "newhire" }),
    e(2, iam("asha.devops"), O, "iam", "AttachUserPolicy", {
      userName: "newhire",
      policyArn: "arn:aws:iam::aws:policy/ReadOnlyAccess",
    }),
    e(3, iam("asha.devops"), O, "secretsmanager", "GetSecretValue", { secretId: "staging/x" }),
  ],
  "NORMAL B Terraform sets up a new account": [
    e(0, tf, O, "iam", "CreateUser", { userName: "svc-ci" }),
    e(1, tf, O, "iam", "CreateAccessKey", { userName: "svc-ci" }),
    e(2, tf, O, "iam", "AttachRolePolicy", { roleName: "break-glass", policyArn: ADM }),
    e(3, tf, O, "cloudtrail", "PutEventSelectors", { trailName: "org-trail" }),
    e(4, tf, O, "secretsmanager", "GetSecretValue", { secretId: "tf/token" }),
  ],
  "NORMAL C travelling employee, MFA": [
    e(0, sso, X, "signin", "ConsoleLogin", null, {
      additionalEventData: { MFAUsed: "Yes" },
      responseElements: { ConsoleLogin: "Success" },
    }),
    e(5, sso, X, "secretsmanager", "GetSecretValue", { secretId: "prod/orders/db-credentials" }),
  ],
  "ATTACK 9 leaked key adds a key to an existing admin, no new user": [
    e(0, r, X, "iam", "ListUsers", null, { readOnly: true }),
    e(3, r, X, "iam", "CreateAccessKey", { userName: "asha.devops" }),
    e(9, asha, X, "secretsmanager", "GetSecretValue", { secretId: "prod/payments/api-key" }),
    e(12, asha, X, "cloudtrail", "StopLogging", { name: "org-trail" }),
  ],
  "ATTACK 10 CI role credentials stolen, code replaced": [
    e(0, ci, X, "sts", "GetCallerIdentity", null, { readOnly: true }),
    e(2, ci, X, "lambda", "UpdateFunctionCode20150331v2", {
      functionName: "order-events-processor",
    }),
    e(4, ci, X, "ssm", "GetParametersByPath", { path: "/prod" }),
  ],
  "ATTACK 11 insider at the office gives himself admin": [
    e(0, r, "198.51.100.7", "iam", "AttachUserPolicy", { userName: "ravi.intern", policyArn: ADM }),
    e(5, r, "198.51.100.7", "s3", "GetObject", { bucketName: "acme-customer-exports", key: "c" }),
  ],
  "ATTACK 12 public database restored from a snapshot": [
    e(0, r, X, "rds", "RestoreDBInstanceFromDBSnapshot", {
      dBInstanceIdentifier: "copy",
      dBSnapshotIdentifier: "s",
      publiclyAccessible: true,
    }),
  ],
  "ATTACK 13 quiet persistence: inline iam:* policy and login password reset": [
    e(0, r, X, "iam", "PutUserPolicy", {
      userName: "ravi.intern",
      policyDocument: JSON.stringify({
        Statement: [{ Effect: "Allow", Action: "iam:*", Resource: "*" }],
      }),
    }),
    e(2, r, X, "iam", "UpdateLoginProfile", { userName: "asha.devops" }),
  ],
  "NORMAL D Terraform from its usual network": [
    e(0, tfn, T, "iam", "CreateUser", { userName: "svc" }),
    e(1, tfn, T, "iam", "CreateAccessKey", { userName: "svc" }),
    e(2, tfn, T, "iam", "AttachRolePolicy", { roleName: "bg", policyArn: ADM }),
    e(3, tfn, T, "cloudtrail", "UpdateTrail", { name: "org-trail" }),
    e(4, tfn, T, "secretsmanager", "GetSecretValue", { secretId: "tf/x" }),
  ],
  "NORMAL E new autoscaled server, new private address": [
    e(0, node, "10.20.200.9", "secretsmanager", "GetSecretValue", {
      secretId: "prod/orders/db-credentials",
    }),
  ],
  "NORMAL F cleaning up test buckets": [1, 2, 3, 4].map((i) =>
    e(i, dev, O, "s3", "DeleteBucket", { bucketName: "acme-scratch-" + i }),
  ),
  "NORMAL G home worker, MFA, ordinary day": [
    e(0, dev, "198.18.200.4", "signin", "ConsoleLogin", null, {
      additionalEventData: { MFAUsed: "Yes" },
      responseElements: { ConsoleLogin: "Success" },
    }),
    e(5, dev, "198.18.200.4", "s3", "GetObject", { bucketName: "acme-data-lake", key: "z" }),
    e(9, dev, "198.18.200.4", "secretsmanager", "GetSecretValue", {
      secretId: "staging/orders/db-credentials",
    }),
    e(12, dev, "198.18.200.4", "ec2", "RunInstances", { instanceType: "t3.micro" }),
  ],
  "NORMAL H new cluster in a region in use": [
    e(0, asha, O, "ec2", "RunInstances", { instanceType: "m6i.large" }, { awsRegion: "eu-west-1" }),
  ],
};

// What each scenario must raise. "top" is the alert that matters; "never" lists alerts that would be wrong.
const EXPECT = {
  "ATTACK 1": { top: ["TL-036", "TL-037"] },
  "ATTACK 2": { top: ["TL-036", "TL-037"] },
  "ATTACK 3": { top: ["TL-040", "TL-037"] },
  "ATTACK 4": { top: ["TL-041"] },
  "ATTACK 5": { top: ["TL-042"] },
  "ATTACK 6": { top: ["TL-048", "TL-047"] },
  "ATTACK 7": { top: ["TL-046", "TL-043"] },
  "ATTACK 8": { top: ["TL-036", "TL-037"] },
  "ATTACK 9": { top: ["TL-036", "TL-037"] },
  "ATTACK 10": { top: ["TL-040", "TL-037"] },
  "ATTACK 11": { top: ["TL-003"] },
  "ATTACK 12": { top: ["TL-011"] },
  "ATTACK 13": { top: ["TL-004", "TL-019"] },
};
const ALARMS = ["TL-036", "TL-037", "TL-038", "TL-040", "TL-046", "TL-048"]; // must never fire on normal work

const RULES = builtinRules(),
  BG = background();
const flags = (events, mine) =>
  events
    .filter((x) => x.id.startsWith("h") === mine)
    .flatMap((x) => x.findings.map((f) => f.rule_id));

test("the ordinary background raises no alarm by itself", () =>
  assert.deepEqual(flags(TL.analyze(BG, RULES, {}), false), []));

for (const [name, events] of Object.entries(SCENARIOS))
  test(name, () => {
    const out = TL.analyze([...BG, ...events], RULES, {}),
      got = flags(out, true);
    assert.deepEqual(flags(out, false), [], "ordinary activity must not be drawn in");
    const want = EXPECT[/^ATTACK \d+/.exec(name)];
    if (want) want.top.forEach((id) => assert.ok(got.includes(id), `expected ${id}, got ${got}`));
    else ALARMS.forEach((id) => assert.ok(!got.includes(id), `${id} must not fire on normal work`));
  });
