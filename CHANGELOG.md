# Changelog

## Unreleased

### Fixed
- The page loads faster, mostly on slow connections: scripts now download together instead of one after another.

## 0.3.0 (2026-12-26)

### Added
- 15 rules (TL-049 to TL-063): shell commands and sessions on servers, identity providers, reactivated access keys, Lambda code and public function URLs, instance user data, disabled alerts, first use of Bedrock, email sending changes, and removed organization or web firewall guardrails.
- Some of these now count as steps in the account takeover sequence.
- A banner on the Timeline for a likely account takeover: who, when, how many steps, and a button that shows only those steps. Several takeovers share one panel. The attack is drawn as connected steps with the time between them, and each step opens its event.
- The Import screen shows a real example finding before you load anything, and a summary with a button to the flagged events afterwards.
- "What to do now": a checklist under a takeover, and next steps in the detail panel, with AWS CLI commands to copy. TrailLens never runs them, and leaves out a command when a name in the log is not safe to paste.
- A page for each identity: networks, access keys, riskiest actions, and the users, keys and roles it made or used. Access key IDs can be searched.
- The activity chart follows the filters. Drag across it, or use "Time range", to filter by time.
- Keyboard shortcuts: `/` to search, `J` and `K` to move between events. They can be turned off.
- Search and a severity filter on the Rules screen, with rules grouped by subject.
- `why` in rule files: what could go wrong, shown on the Rules screen and in the detail panel. Every built-in rule has one.

### Changed
- The first event is much higher on the Timeline. The summary cards are now one row that also filters by severity, and rows are more compact.
- The activity strip has a time axis and a separate lane for each severity, so it can be read without relying on colour.
- The detail panel starts with what happened, why it matters and what to do. The raw fields are folded away.
- Export opens on a readable report that starts with the attack path. Redaction and "only risky events" are now on by default.
- On phones the tabs scroll sideways instead of wrapping, and the filters fold away.
- Flatter, softer look: a pale blue header, lighter lines and muted colours. Red, amber and blue are kept for risk.
- New logo: connected steps that end in a lens. It is on every page, in the browser tab and on phone home screens.
- The Why TrailLens page and the README say what the app does now, and when a script, Athena or GuardDuty is the better choice.

### Fixed
- Choosing "Not flagged" while only risky events were shown gave an empty list.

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
