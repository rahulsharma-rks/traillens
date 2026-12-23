// Pre-commit / CI guard: fail if a file looks like a real CloudTrail export.
// Allowed: the fake account 111122223333 and AWS-owned ARNs. Any other 12-digit account id in an
// ARN, recipientAccountId or accountId is treated as real data.
const fs = require("fs");
const { execSync } = require("child_process");

const FAKE = new Set(["111122223333", "000000000000", "123456789012"]);
const PATTERNS = [
  /arn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:(\d{12}):/g,
  /"(?:recipientAccountId|accountId)"\s*:\s*"(\d{12})"/g,
];

function suspicious(text) {
  const found = new Set();
  for (const re of PATTERNS)
    for (const m of text.matchAll(re)) if (!FAKE.has(m[1])) found.add(m[1]);
  return [...found].sort();
}

function check(paths) {
  let bad = 0;
  for (const p of paths) {
    let text;
    try {
      text = fs.readFileSync(p, "utf8");
    } catch (e) {
      continue;
    }
    const ids = suspicious(text);
    if (ids.length) {
      bad++;
      console.log(
        `${p}: contains AWS account id(s) that are not the sample account (${ids.length}). Sanitize it first; see SECURITY.md.`,
      );
    }
  }
  return bad ? 1 : 0;
}

module.exports = { suspicious, check };
if (require.main === module) {
  let files = process.argv.slice(2);
  if (!files.length) {
    try {
      files = execSync("git ls-files '*.json' '*.md' '*.yml' '*.js'", { encoding: "utf8" })
        .split("\n")
        .filter(Boolean);
    } catch (e) {
      files = [];
    }
  }
  process.exit(check(files));
}
