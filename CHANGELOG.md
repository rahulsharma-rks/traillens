# Changelog

## Unreleased

### Added
- 15 rules (TL-049 to TL-063): shell commands and sessions on servers, identity providers, reactivated access keys, Lambda code and public function URLs, instance user data, disabled alerts, first use of Bedrock, email sending changes, and removed organization or web firewall guardrails.
- Some of these now count as steps in the account takeover sequence.

## 0.2.0 (2026-12-23)

### Added
- Analysis in a background worker, with a progress bar and a Stop button. Large imports no longer freeze the page.
- Import a whole folder or a `.zip`, CSV results from Athena, CloudTrail Lake and the console, and `lookup-events` output.
- 31 rules (TL-018 to TL-048), ATT&CK v20 technique IDs, and a tactic filter.
- Rules that look at several events: account takeover steps, data read during one, repeated denied attempts, destructive changes, a new region, and credentials used from a new network.
- Flags for sharing with other AWS accounts, and a list of accounts you trust.
- "Quiet known activity" by actor or IP range, and names for your own networks.
- Saved views.
- CSV, JSON and SARIF export, export of the filtered view, and redaction.
- Two larger synthetic samples: 14 days with an attack to find, and a 98,000-event set.
- Security headers sent over HTTP on Netlify, not only as meta tags.

### Changed
- TL-008 (console sign-in without MFA) now covers IAM users and root only. Federated sign-ins do MFA at the identity provider, so CloudTrail typically reports "No" for them.
- TL-025 only flags trail changes that record less, not every update.
- TL-011 (database made publicly accessible) is now high.
- TL-004 also recognises `"Action": ["*"]`.
- Denied attempts at a short list of sensitive actions are now flagged.
- "Distinct actors" counts all sessions of a role as one.
- Your own rules are stopped and switched off if they make no progress for five seconds.

### Fixed
- An error while drawing the activity strip with several hundred thousand events.
- Secrets Manager and DynamoDB events now name the secret or table.
- Low contrast on the time gaps, two screen reader labels, and sideways scrolling at 400% zoom.

## 0.1.0

First release.
