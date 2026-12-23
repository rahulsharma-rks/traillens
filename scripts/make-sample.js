// Generate the synthetic sample export. Every value is fake:
// account 111122223333, documentation IP ranges (RFC 5737), invented people.
const fs = require("fs");
const path = require("path");

const ACCT = "111122223333";
const IPS = { office: "203.0.113.10", home: "198.51.100.7", unknown: "192.0.2.99" };
let n = 0;

function ident(kind, name) {
  if (kind === "root")
    return { type: "Root", principalId: ACCT, arn: `arn:aws:iam::${ACCT}:root`, accountId: ACCT };
  if (kind === "user")
    return {
      type: "IAMUser",
      principalId: "AIDAEXAMPLE" + name.toUpperCase().slice(0, 6),
      userName: name,
      arn: `arn:aws:iam::${ACCT}:user/${name}`,
      accountId: ACCT,
    };
  const [role, sess] = name;
  return {
    type: "AssumedRole",
    principalId: `AROAEXAMPLE:${sess}`,
    arn: `arn:aws:sts::${ACCT}:assumed-role/${role}/${sess}`,
    accountId: ACCT,
  };
}

function ev(time, name, source, who, o = {}) {
  n += 1;
  const r = {
    eventVersion: "1.08",
    userIdentity: who,
    eventTime: time,
    eventSource: source,
    eventName: name,
    awsRegion: "us-east-1",
    sourceIPAddress: IPS[o.ip || "office"] || o.ip,
    userAgent: "aws-cli/2.15.0",
    requestParameters: o.req === undefined ? null : o.req,
    responseElements: o.resp === undefined ? null : o.resp,
    eventID: `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`,
    readOnly: !!o.ro,
    eventType: o.etype || "AwsApiCall",
    recipientAccountId: ACCT,
  };
  if (o.extra) r.additionalEventData = o.extra;
  if (o.err) {
    r.errorCode = o.err[0];
    r.errorMessage = o.err[1];
  }
  return r;
}

function main(out) {
  const asha = ident("user", "asha.devops"),
    ravi = ident("user", "ravi.intern"),
    ci = ident("role", ["ci-deployer", "build-4812"]);
  const lee = ident("user", "contractor.lee"),
    root = ident("root");
  const ec2 = "ec2.amazonaws.com",
    iam = "iam.amazonaws.com",
    s3 = "s3.amazonaws.com",
    signin = "signin.amazonaws.com";
  const sgOpen = {
    groupId: "sg-0abc1234example",
    ipPermissions: {
      items: [
        {
          ipProtocol: "tcp",
          fromPort: 22,
          toPort: 22,
          ipRanges: { items: [{ cidrIp: "0.0.0.0/0" }] },
        },
      ],
    },
  };
  const sgOk = {
    groupId: "sg-0abc1234example",
    ipPermissions: {
      items: [
        {
          ipProtocol: "tcp",
          fromPort: 443,
          toPort: 443,
          ipRanges: { items: [{ cidrIp: "10.0.0.0/16" }] },
        },
      ],
    },
  };
  const starPolicy = JSON.stringify({
    Version: "2012-10-17",
    Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }],
  });
  const okPolicy = JSON.stringify({
    Version: "2012-10-17",
    Statement: [{ Effect: "Allow", Action: "s3:GetObject", Resource: "*" }],
  });
  // Python's json.dumps puts ", " and ": " between items; match it so the committed sample stays byte-identical.
  const py = (s) =>
    s
      .replace(/","/g, '", "')
      .replace(/":"/g, '": "')
      .replace(/":\[/g, '": [')
      .replace(/":\{/g, '": {')
      .replace(/\],"/g, '], "')
      .replace(/\},"/g, '}, "');
  const star = py(starPolicy),
    ok = py(okPolicy);

  const events = [
    ev("2026-11-03T08:58:12Z", "ConsoleLogin", signin, asha, {
      resp: { ConsoleLogin: "Success" },
      extra: { MFAUsed: "Yes" },
      etype: "AwsConsoleSignIn",
    }),
    ev("2026-11-03T09:02:41Z", "DescribeInstances", ec2, asha, {
      req: { instancesSet: {} },
      ro: true,
    }),
    ev("2026-11-03T09:05:03Z", "ListBuckets", s3, asha, { ro: true }),
    ev("2026-11-03T09:14:55Z", "AuthorizeSecurityGroupIngress", ec2, asha, { req: sgOk }),
    ev("2026-11-03T10:30:00Z", "RunInstances", ec2, ci, { req: { instanceType: "t3.micro" } }),
    ev("2026-11-03T11:45:20Z", "ConsoleLogin", signin, ravi, {
      ip: "home",
      resp: { ConsoleLogin: "Success" },
      extra: { MFAUsed: "No" },
      etype: "AwsConsoleSignIn",
    }),
    ev("2026-11-03T11:52:09Z", "AuthorizeSecurityGroupIngress", ec2, ravi, {
      ip: "home",
      req: sgOpen,
    }),
    ev("2026-11-03T12:10:44Z", "AuthorizeSecurityGroupIngress", ec2, ravi, {
      ip: "home",
      req: sgOpen,
      err: ["Client.InvalidPermission.Duplicate", "the specified rule already exists"],
    }),
    ev("2026-11-03T13:01:30Z", "CreateUser", iam, asha, { req: { userName: "contractor.lee" } }),
    ev("2026-11-03T13:02:02Z", "AttachUserPolicy", iam, asha, {
      req: { userName: "contractor.lee", policyArn: "arn:aws:iam::aws:policy/AdministratorAccess" },
    }),
    ev("2026-11-03T13:02:40Z", "AttachUserPolicy", iam, asha, {
      req: { userName: "contractor.lee", policyArn: "arn:aws:iam::aws:policy/ReadOnlyAccess" },
    }),
    ev("2026-11-03T13:05:15Z", "CreateAccessKey", iam, asha, {
      req: { userName: "contractor.lee" },
    }),
    ev("2026-11-04T02:14:09Z", "ConsoleLogin", signin, root, {
      ip: "unknown",
      resp: { ConsoleLogin: "Success" },
      extra: { MFAUsed: "No" },
      etype: "AwsConsoleSignIn",
    }),
    ev("2026-11-04T02:16:31Z", "DeactivateMFADevice", iam, root, {
      ip: "unknown",
      req: { userName: "asha.devops", serialNumber: `arn:aws:iam::${ACCT}:mfa/asha.devops` },
    }),
    ev("2026-11-04T02:18:50Z", "StopLogging", "cloudtrail.amazonaws.com", root, {
      ip: "unknown",
      req: { name: "org-trail" },
    }),
    ev("2026-11-04T02:20:12Z", "PutUserPolicy", iam, root, {
      ip: "unknown",
      req: { userName: "contractor.lee", policyName: "temp", policyDocument: star },
    }),
    ev("2026-11-04T02:20:55Z", "PutUserPolicy", iam, asha, {
      req: { userName: "ravi.intern", policyName: "s3read", policyDocument: ok },
    }),
    ev("2026-11-04T02:25:00Z", "DeleteBucketPublicAccessBlock", s3, lee, {
      ip: "unknown",
      req: { bucketName: "acme-customer-exports" },
    }),
    ev("2026-11-04T02:26:10Z", "PutBucketPolicy", s3, lee, {
      ip: "unknown",
      req: { bucketName: "acme-customer-exports" },
    }),
    ev("2026-11-04T02:31:45Z", "ModifySnapshotAttribute", ec2, lee, {
      ip: "unknown",
      req: {
        snapshotId: "snap-0123456789example",
        attributeType: "CREATE_VOLUME_PERMISSION",
        createVolumePermission: { add: { items: [{ group: "all" }] } },
      },
    }),
    ev("2026-11-04T02:33:20Z", "ScheduleKeyDeletion", "kms.amazonaws.com", lee, {
      ip: "unknown",
      req: { keyId: "1234abcd-12ab-34cd-56ef-1234567890ab", pendingWindowInDays: 7 },
    }),
    ev("2026-11-04T02:35:00Z", "DeleteDetector", "guardduty.amazonaws.com", lee, {
      ip: "unknown",
      req: { detectorId: "12abc34d567e8fa901bc2d34e56789f0" },
    }),
    ev("2026-11-04T02:36:30Z", "StopConfigurationRecorder", "config.amazonaws.com", lee, {
      ip: "unknown",
      req: { configurationRecorderName: "default" },
    }),
    ev("2026-11-04T02:38:00Z", "ModifyDBInstance", "rds.amazonaws.com", lee, {
      ip: "unknown",
      req: { dBInstanceIdentifier: "prod-db", publiclyAccessible: true },
    }),
    ev("2026-11-04T02:40:00Z", "DeleteAccountPasswordPolicy", iam, lee, {
      ip: "unknown",
      req: null,
    }),
    ev("2026-11-04T09:00:10Z", "DescribeInstances", ec2, ci, {
      req: { instancesSet: {} },
      ro: true,
    }),
    ev("2026-11-04T09:30:00Z", "CreateUser", iam, lee, {
      ip: "unknown",
      req: { userName: "backup.svc" },
      err: ["AccessDenied", "User is not authorized to perform iam:CreateUser"],
    }),
    ev("2026-11-04T09:45:00Z", "CreateBucket", s3, ci, {
      req: { bucketName: "acme-build-artifacts" },
    }),
  ];
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, JSON.stringify({ Records: events }, null, 2) + "\n");
  console.log(`wrote ${out}: ${events.length} events`);
}

main(process.argv[2] || path.join(__dirname, "..", "samples", "sample_cloudtrail.json"));
