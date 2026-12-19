# Security policy

## Handling audit data

CloudTrail logs contain account IDs, user names, ARNs and IP addresses. Treat them as sensitive.

- TrailLens processes files locally. The app ships with a Content-Security-Policy that blocks all network requests (`connect-src 'none'`), so it cannot upload what you open.
- **Never commit or attach real logs** to issues, pull requests or tests. Use sanitized exports: replace account IDs, names, IPs and resource names before sharing.
- The repository blocks likely log files in `.gitignore` and runs a pre-commit check (`scripts/check-no-real-logs.js`) plus gitleaks. Install it with `pre-commit install`.
- The only sample data is `samples/sample_cloudtrail.json`, which is entirely synthetic (fake account 111122223333, documentation IP ranges).

## Untrusted input

Log fields can contain attacker-controlled text. TrailLens shows them as plain text only: the web UI never uses `innerHTML`, the HTML report escapes every field, the Markdown report neutralizes HTML and table characters.

## Reporting a vulnerability

Either of these works:

- **GitHub:** open a private security advisory at https://github.com/rahulsharma-rks/traillens/security/advisories/new
- **Email:** rksharma.3195@gmail.com, with "TrailLens security" in the subject

Please do not include real log data in a report: describe the problem, or reproduce it with `samples/sample_cloudtrail.json`. You can expect an acknowledgement within a few days. Please give me reasonable time to fix an issue before you publish details.

## Privacy

What the site collects, and what it does not, is described in the [privacy note](web/privacy.html) (also served at `/privacy.html`).
