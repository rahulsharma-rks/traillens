// Every built-in rule has events it must flag and near-misses it must leave alone.
// Adding a rule without cases here fails the first test.
const test = require("node:test");
const assert = require("node:assert/strict");
const { builtinRules, analyze } = require("../testlib/helpers");

const policy = (o) =>
  JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Resource: "*", ...o }] });
const sg = (range) => ({ groupId: "sg-1", ipPermissions: { items: [range] } });
const v4 = (cidrIp) => sg({ ipRanges: { items: [{ cidrIp }] } });
const v6 = (cidrIpv6) => sg({ ipv6Ranges: { items: [{ cidrIpv6 }] } });
const login = (type, mfa, ok = "Success") => [
  "ConsoleLogin",
  "signin",
  null,
  {
    userIdentity: { type, userName: "u" },
    additionalEventData: { MFAUsed: mfa },
    responseElements: { ConsoleLogin: ok },
  },
];
const group = (key, action, g) => ({ [key]: { [action]: { items: [{ group: g }] } } });

// [eventName, service, requestParameters, extra record fields]
const CASES = {
  "TL-001": {
    yes: [
      ["AuthorizeSecurityGroupIngress", "ec2", v4("0.0.0.0/0")],
      ["AuthorizeSecurityGroupIngress", "ec2", v6("::/0")],
    ],
    no: [
      ["AuthorizeSecurityGroupIngress", "ec2", v4("10.0.0.0/8")],
      ["AuthorizeSecurityGroupEgress", "ec2", v4("0.0.0.0/0")],
    ],
  },
  "TL-002": {
    yes: [["ListBuckets", "s3", null, { userIdentity: { type: "Root" }, eventType: "AwsApiCall" }]],
    no: [
      ["ListBuckets", "s3", null, { userIdentity: { type: "Root" }, eventType: "AwsServiceEvent" }],
      ["ListBuckets", "s3", null],
    ],
  },
  "TL-003": {
    yes: [
      ["AttachRolePolicy", "iam", { policyArn: "arn:aws:iam::aws:policy/AdministratorAccess" }],
    ],
    no: [
      ["AttachRolePolicy", "iam", { policyArn: "arn:aws:iam::aws:policy/ReadOnlyAccess" }],
      ["DetachRolePolicy", "iam", { policyArn: "arn:aws:iam::aws:policy/AdministratorAccess" }],
    ],
  },
  "TL-004": {
    yes: [
      ["PutUserPolicy", "iam", { policyDocument: policy({ Action: ["s3:GetObject", "iam:*"] }) }],
      ["PutRolePolicy", "iam", { policyDocument: policy({ Action: "*" }) }],
      ["PutUserPolicy", "iam", { policyDocument: policy({ Action: ["*"] }) }],
    ],
    no: [
      ["PutRolePolicy", "iam", { policyDocument: policy({ Action: "s3:*" }) }],
      ["PutRolePolicy", "iam", { policyDocument: policy({ Effect: "Deny", Action: "*" }) }],
    ],
  },
  "TL-005": {
    yes: [["CreateAccessKey", "iam", { userName: "u" }]],
    no: [["DeleteAccessKey", "iam", { userName: "u" }]],
  },
  "TL-006": {
    yes: [["CreateUser", "iam", { userName: "u" }]],
    no: [["CreateUser", "cognito-idp", { userName: "u" }]],
  },
  "TL-007": {
    yes: [
      ["DeactivateMFADevice", "iam", { userName: "u" }],
      ["DeleteVirtualMFADevice", "iam", {}],
    ],
    no: [["EnableMFADevice", "iam", { userName: "u" }]],
  },
  "TL-008": {
    yes: [login("IAMUser", "No"), login("Root", "No")],
    no: [login("IAMUser", "Yes"), login("IAMUser", "No", "Failure"), login("AssumedRole", "No")],
  }, // SSO does MFA elsewhere
  "TL-009": {
    yes: [["DeleteAccountPasswordPolicy", "iam", null]],
    no: [["UpdateAccountPasswordPolicy", "iam", {}]],
  },
  "TL-010": {
    yes: [["ModifySnapshotAttribute", "ec2", group("createVolumePermission", "add", "all")]],
    no: [
      [
        "ModifySnapshotAttribute",
        "ec2",
        { createVolumePermission: { add: { items: [{ userId: "111122223333" }] } } },
      ],
      ["ModifySnapshotAttribute", "ec2", group("createVolumePermission", "remove", "all")],
    ],
  },
  "TL-011": {
    yes: [
      ["RestoreDBInstanceFromDBSnapshot", "rds", { publiclyAccessible: true }],
      ["ModifyDBInstance", "rds", { publiclyAccessible: true }],
    ],
    no: [
      ["ModifyDBInstance", "rds", { publiclyAccessible: false }],
      ["ModifyDBInstance", "rds", { allocatedStorage: 20 }],
    ],
  },
  "TL-012": {
    yes: [
      ["StopLogging", "cloudtrail", { name: "t" }],
      ["DeleteTrail", "cloudtrail", { name: "t" }],
    ],
    no: [["StartLogging", "cloudtrail", { name: "t" }]],
  },
  "TL-013": {
    yes: [["StopConfigurationRecorder", "config", {}]],
    no: [["StartConfigurationRecorder", "config", {}]],
  },
  "TL-014": {
    yes: [["DeleteDetector", "guardduty", { detectorId: "d" }]],
    no: [["DeleteDetector", "frauddetector", { detectorId: "d" }]],
  },
  "TL-015": {
    yes: [
      ["ScheduleKeyDeletion", "kms", { keyId: "k" }],
      ["DisableKey", "kms", { keyId: "k" }],
    ],
    no: [["CancelKeyDeletion", "kms", { keyId: "k" }]],
  },
  "TL-016": {
    yes: [["DeleteBucketPublicAccessBlock", "s3", { bucketName: "b" }]],
    no: [["PutBucketPublicAccessBlock", "s3", { bucketName: "b" }]],
  },
  "TL-017": {
    yes: [["PutBucketPolicy", "s3", { bucketName: "b" }]],
    no: [["DeleteBucketPolicy", "s3", { bucketName: "b" }]],
  },
  "TL-018": {
    yes: [
      ["UpdateAssumeRolePolicy", "iam", { policyDocument: policy({ Principal: "*" }) }],
      ["CreateRole", "iam", { assumeRolePolicyDocument: policy({ Principal: { AWS: "*" } }) }],
      ["CreateRole", "iam", { assumeRolePolicyDocument: policy({ Principal: { AWS: ["*"] } }) }],
    ],
    no: [
      [
        "CreateRole",
        "iam",
        { assumeRolePolicyDocument: policy({ Principal: { Service: "ec2.amazonaws.com" } }) },
      ],
      [
        "CreateRole",
        "iam",
        {
          assumeRolePolicyDocument: policy({
            Principal: { AWS: "arn:aws:iam::111122223333:root" },
          }),
        },
      ],
    ],
  },
  "TL-019": {
    yes: [
      ["UpdateLoginProfile", "iam", { userName: "u" }],
      ["CreateLoginProfile", "iam", { userName: "u" }],
    ],
    no: [["DeleteLoginProfile", "iam", { userName: "u" }]],
  },
  "TL-020": {
    yes: [
      ["CreatePolicy", "iam", { policyDocument: policy({ Action: "*" }) }],
      ["CreatePolicyVersion", "iam", { policyDocument: policy({ Action: "*" }) }],
    ],
    no: [["CreatePolicy", "iam", { policyDocument: policy({ Action: "ec2:Describe*" }) }]],
  },
  "TL-021": {
    yes: [
      [
        "ModifyInstanceMetadataOptions",
        "ec2",
        { ModifyInstanceMetadataOptionsRequest: { HttpTokens: "optional" } },
      ],
    ],
    no: [
      [
        "ModifyInstanceMetadataOptions",
        "ec2",
        { ModifyInstanceMetadataOptionsRequest: { HttpTokens: "required" } },
      ],
    ],
  },
  "TL-022": {
    yes: [["DeleteAccountPublicAccessBlock", "s3", {}]],
    no: [["PutAccountPublicAccessBlock", "s3", {}]],
  },
  "TL-023": { yes: [["DeleteFlowLogs", "ec2", {}]], no: [["CreateFlowLogs", "ec2", {}]] },
  "TL-024": {
    yes: [["DeleteLogGroup", "logs", { logGroupName: "/aws/x" }]],
    no: [["DeleteLogStream", "logs", { logGroupName: "/aws/x" }]],
  },
  "TL-025": {
    yes: [
      { isMultiRegionTrail: false },
      { includeGlobalServiceEvents: false },
      { enableLogFileValidation: false },
      { s3BucketName: "elsewhere" },
    ]
      .map((p) => ["UpdateTrail", "cloudtrail", { name: "t", ...p }])
      .concat(
        [
          { eventSelectors: [{ readWriteType: "WriteOnly", includeManagementEvents: true }] },
          { eventSelectors: [{ readWriteType: "All", includeManagementEvents: false }] },
          {
            eventSelectors: [
              { readWriteType: "All", excludeManagementEventSources: ["kms.amazonaws.com"] },
            ],
          },
          {
            advancedEventSelectors: [
              { fieldSelectors: [{ field: "eventCategory", equals: ["Data"] }] },
            ],
          },
        ].map((p) => ["PutEventSelectors", "cloudtrail", p]),
      ),
    no: [
      ["UpdateTrail", "cloudtrail", { name: "t", isMultiRegionTrail: true }],
      ["PutEventSelectors", "cloudtrail", { trailName: "t" }],
      [
        "PutEventSelectors",
        "cloudtrail",
        {
          eventSelectors: [
            {
              readWriteType: "All",
              includeManagementEvents: true,
              excludeManagementEventSources: [],
            },
          ],
        },
      ],
      [
        "PutEventSelectors",
        "cloudtrail",
        {
          advancedEventSelectors: [
            { fieldSelectors: [{ field: "eventCategory", equals: ["Management"] }] },
          ],
        },
      ],
    ],
  },
  "TL-026": {
    yes: [["UpdateDetector", "guardduty", { detectorId: "d", enable: false }]],
    no: [
      ["UpdateDetector", "guardduty", { detectorId: "d", enable: true }],
      ["UpdateDetector", "guardduty", { detectorId: "d" }],
    ],
  },
  "TL-027": {
    yes: [["DisableSecurityHub", "securityhub", null]],
    no: [["EnableSecurityHub", "securityhub", null]],
  },
  "TL-028": {
    yes: [["LeaveOrganization", "organizations", null]],
    no: [["ListAccounts", "organizations", null]],
  },
  "TL-029": {
    yes: [["ModifyImageAttribute", "ec2", group("launchPermission", "add", "all")]],
    no: [["ModifyImageAttribute", "ec2", group("launchPermission", "remove", "all")]],
  },
  "TL-030": {
    yes: [
      ["ModifyDBSnapshotAttribute", "rds", { attributeName: "restore", valuesToAdd: ["all"] }],
      ["ModifyDBClusterSnapshotAttribute", "rds", { valuesToAdd: ["all"] }],
    ],
    no: [
      ["ModifyDBSnapshotAttribute", "rds", { valuesToAdd: ["111122223333"] }],
      ["ModifyDBSnapshotAttribute", "rds", { valuesToRemove: ["all"] }],
    ],
  },
  "TL-031": {
    yes: [["AddPermission20150331v2", "lambda", { functionName: "f", principal: "*" }]],
    no: [
      ["AddPermission20150331v2", "lambda", { functionName: "f", principal: "s3.amazonaws.com" }],
    ],
  },
  "TL-032": {
    denied: true,
    yes: [
      ["AttachUserPolicy", "iam", { userName: "u" }, { errorCode: "AccessDenied" }],
      ["StopLogging", "cloudtrail", null, { errorCode: "AccessDeniedException" }],
      ["DeleteFlowLogs", "ec2", null, { errorCode: "Client.UnauthorizedOperation" }],
      ["ModifySnapshotAttribute", "ec2", { snapshotId: "s" }, { errorCode: "AccessDenied" }],
    ],
    no: [
      ["StopLogging", "cloudtrail", null],
      ["StopLogging", "cloudtrail", null, { errorCode: "TrailNotFoundException" }],
      ["GetBucketAcl", "s3", null, { errorCode: "AccessDenied" }],
    ],
  },
  "TL-033": {
    yes: [
      [
        "PutBucketPolicy",
        "s3",
        {
          bucketName: "b",
          bucketPolicy: {
            Statement: [{ Effect: "Allow", Principal: "*", Action: "s3:GetObject" }],
          },
        },
      ],
      [
        "PutBucketPolicy",
        "s3",
        { bucketName: "b", bucketPolicy: policy({ Principal: { AWS: "*" } }) },
      ],
    ],
    no: [
      [
        "PutBucketPolicy",
        "s3",
        { bucketName: "b", bucketPolicy: policy({ Effect: "Deny", Principal: "*" }) },
      ],
      [
        "PutBucketPolicy",
        "s3",
        {
          bucketName: "b",
          bucketPolicy: policy({ Principal: { AWS: "arn:aws:iam::111122223333:root" } }),
        },
      ],
      ["PutBucketPolicy", "s3", { bucketName: "b" }],
    ],
  },
  "TL-034": {
    yes: [
      ["CreateAccessKey", "iam", null, { userIdentity: { type: "Root" } }],
      ["CreateAccessKey", "iam", { userName: "root" }, { userIdentity: { type: "Root" } }],
    ],
    no: [
      ["CreateAccessKey", "iam", { userName: "sam" }, { userIdentity: { type: "Root" } }],
      ["CreateAccessKey", "iam", { userName: "root" }],
    ],
  },
  "TL-041": {
    yes: [
      [
        "ModifySnapshotAttribute",
        "ec2",
        { createVolumePermission: { add: { items: [{ userId: "123456789012" }] } } },
      ],
      [
        "ModifyImageAttribute",
        "ec2",
        { launchPermission: { add: { items: [{ userId: "123456789012" }] } } },
      ],
      ["ModifyDBSnapshotAttribute", "rds", { valuesToAdd: ["123456789012"] }],
      [
        "PutBucketPolicy",
        "s3",
        {
          bucketPolicy: {
            Statement: [{ Effect: "Allow", Principal: { AWS: "arn:aws:iam::123456789012:root" } }],
          },
        },
      ],
    ],
    no: [
      [
        "ModifySnapshotAttribute",
        "ec2",
        { createVolumePermission: { add: { items: [{ userId: "111122223333" }] } } },
      ],
      [
        "ModifySnapshotAttribute",
        "ec2",
        { createVolumePermission: { remove: { items: [{ userId: "123456789012" }] } } },
      ],
      [
        "PutBucketPolicy",
        "s3",
        { bucketPolicy: { Statement: [{ Effect: "Deny", Principal: { AWS: "123456789012" } }] } },
      ],
    ],
  },
  "TL-042": {
    yes: [
      [
        "UpdateAssumeRolePolicy",
        "iam",
        {
          policyDocument: policy({
            Principal: {
              AWS: ["arn:aws:iam::111122223333:root", "arn:aws:iam::123456789012:role/x"],
            },
          }),
        },
      ],
      [
        "CreateRole",
        "iam",
        { assumeRolePolicyDocument: policy({ Principal: { AWS: "123456789012" } }) },
      ],
    ],
    no: [
      [
        "CreateRole",
        "iam",
        {
          assumeRolePolicyDocument: policy({
            Principal: { AWS: "arn:aws:iam::111122223333:root" },
          }),
        },
      ],
      [
        "CreateRole",
        "iam",
        { assumeRolePolicyDocument: policy({ Principal: { Service: "lambda.amazonaws.com" } }) },
      ],
    ],
  },
  "TL-043": {
    yes: [["DeleteDBInstance", "rds", { dBInstanceIdentifier: "d", skipFinalSnapshot: true }]],
    no: [["DeleteDBInstance", "rds", { dBInstanceIdentifier: "d", skipFinalSnapshot: false }]],
  },
  "TL-044": {
    yes: [
      ["PutBucketVersioning", "s3", { VersioningConfiguration: { Status: "Suspended" } }],
      ["ModifyDBInstance", "rds", { deletionProtection: false }],
      ["ModifyDBInstance", "rds", { backupRetentionPeriod: 0 }],
      ["DeleteRecoveryPoint", "backup", {}],
    ],
    no: [
      ["PutBucketVersioning", "s3", { VersioningConfiguration: { Status: "Enabled" } }],
      ["ModifyDBInstance", "rds", { deletionProtection: true, backupRetentionPeriod: 7 }],
    ],
  },
  "TL-045": {
    yes: [
      ["DeleteBucket", "s3", { bucketName: "b" }],
      ["DeleteTable", "dynamodb", { tableName: "t" }],
    ],
    no: [["DeleteBucketPolicy", "s3", { bucketName: "b" }]],
  },
  "TL-047": {
    yes: ["p4d.24xlarge", "g5.xlarge", "m7i.48xlarge", "m5.metal", "trn1.2xlarge"].map((t) => [
      "RunInstances",
      "ec2",
      { instanceType: t },
    ]),
    no: ["t3.micro", "m6i.large", "c7g.8xlarge", "r6i.12xlarge"].map((t) => [
      "RunInstances",
      "ec2",
      { instanceType: t },
    ]),
  },
  "TL-049": {
    yes: [
      ["SendCommand", "ssm", { documentName: "AWS-RunShellScript" }],
      ["SendCommand", "ssm", { documentName: "AWS-RunPowerShellScript" }],
    ],
    no: [["SendCommand", "ssm", { documentName: "AWS-RunPatchBaseline" }]],
  },
  "TL-051": {
    yes: [
      ["CreateSAMLProvider", "iam", { name: "idp" }],
      ["CreateOpenIDConnectProvider", "iam", { url: "https://idp.example.com" }],
    ],
    no: [
      ["ListSAMLProviders", "iam", null],
      ["DeleteSAMLProvider", "iam", {}],
    ],
  },
  "TL-052": {
    yes: [["UpdateAccessKey", "iam", { userName: "u", status: "Active" }]],
    no: [["UpdateAccessKey", "iam", { userName: "u", status: "Inactive" }]],
  },
  "TL-053": {
    yes: [["UpdateFunctionCode20150331v2", "lambda", { functionName: "f" }]],
    no: [
      [
        "UpdateFunctionCode20150331v2",
        "lambda",
        { functionName: "f" },
        {
          userIdentity: {
            type: "AssumedRole",
            arn: "arn:aws:sts::111122223333:assumed-role/ci/run",
          },
        },
      ],
    ],
  },
  "TL-054": {
    yes: [["CreateFunctionUrlConfig", "lambda", { functionName: "f", authType: "NONE" }]],
    no: [["CreateFunctionUrlConfig", "lambda", { functionName: "f", authType: "AWS_IAM" }]],
  },
  "TL-055": {
    yes: [
      ["ModifyInstanceAttribute", "ec2", { instanceId: "i-1", userData: "<sensitiveDataRemoved>" }],
    ],
    no: [
      [
        "ModifyInstanceAttribute",
        "ec2",
        { instanceId: "i-1", instanceType: { value: "t3.micro" } },
      ],
    ],
  },
  "TL-056": {
    yes: [["DisableRule", "events", { name: "alerts" }]],
    no: [["EnableRule", "events", { name: "alerts" }]],
  },
  "TL-057": {
    yes: [
      ["DeleteAlarms", "monitoring", { alarmNames: ["a"] }],
      ["DisableAlarmActions", "monitoring", { alarmNames: ["a"] }],
    ],
    no: [["PutMetricAlarm", "monitoring", { alarmName: "a" }]],
  },
  "TL-058": {
    yes: [["Unsubscribe", "sns", { subscriptionArn: "arn:aws:sns:us-east-1:111122223333:t:1" }]],
    no: [["Subscribe", "sns", {}]],
  },
  "TL-060": {
    yes: [["DeleteModelInvocationLoggingConfiguration", "bedrock", null]],
    no: [["PutModelInvocationLoggingConfiguration", "bedrock", {}]],
  },
  "TL-061": {
    yes: [
      ["PutAccountDetails", "ses", {}],
      ["VerifyDomainIdentity", "ses", { domain: "example.com" }],
    ],
    no: [["GetSendQuota", "ses", null]],
  },
  "TL-062": {
    yes: [["DetachPolicy", "organizations", { policyId: "p-1" }]],
    no: [
      ["DetachPolicy", "iot", {}],
      ["AttachPolicy", "organizations", {}],
    ],
  },
  "TL-063": {
    yes: [
      ["DeleteWebACL", "wafv2", { name: "w" }],
      ["DisassociateWebACL", "waf-regional", {}],
    ],
    no: [
      ["DeleteRuleGroup", "network-firewall", {}],
      ["CreateWebACL", "wafv2", {}],
    ],
  },
};

let n = 0;
const rec = ([eventName, service, requestParameters, extra], o) => ({
  eventID: "c" + ++n,
  eventTime: "2026-01-01T00:00:00Z",
  eventName,
  eventSource: service + ".amazonaws.com",
  awsRegion: "us-east-1",
  sourceIPAddress: "203.0.113.10",
  eventType: "AwsApiCall",
  recipientAccountId: "111122223333",
  userIdentity: { type: "IAMUser", userName: "sam" },
  requestParameters,
  ...extra,
  ...o,
});
const hits = (r, id) => analyze([r])[0].findings.some((f) => f.rule_id === id);

test("every rule has cases", () =>
  assert.deepEqual(
    Object.keys(CASES),
    builtinRules()
      .filter((r) => !r.correlate)
      .map((r) => r.id)
      .sort(),
  )); // the rest: sequences.test.js
for (const [id, c] of Object.entries(CASES)) {
  test(`${id}: flags what it should, ignores near-misses and failed calls`, () => {
    c.yes.forEach((x) => {
      assert.ok(hits(rec(x), id), `should flag ${JSON.stringify(x)}`);
      if (!c.denied) assert.ok(!hits(rec(x, { errorCode: "AccessDenied" }), id), "failed call");
    });
    c.no.forEach((x) => assert.ok(!hits(rec(x), id), `should not flag ${JSON.stringify(x)}`));
  });
}

test("techniques and tactics come in pairs, and the retired Defense Evasion IDs are not used", () => {
  for (const r of builtinRules()) {
    assert.equal(r.attack.length > 0, r.tactics.length > 0, r.id);
    assert.ok(
      !r.attack.some((a) => a.startsWith("T1562")),
      `${r.id}: T1562 was revoked in ATT&CK v19`,
    );
  }
});
