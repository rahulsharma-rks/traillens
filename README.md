<img src="docs/img/logo.svg" width="72" alt="">

# TrailLens

Drop in an exported AWS CloudTrail log and see who changed what, whether it looks like an attack, and what to do next. No account connection, no database, no upload.

**[Live demo](https://traillens-cloudtrail.netlify.app)** (uses synthetic data, press "Try the synthetic sample")

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/timeline-dark.png">
  <img alt="TrailLens timeline: a likely account takeover drawn as four connected steps, an activity chart by severity, and the flagged events below" src="docs/img/timeline-light.png">
</picture>

Everything runs in your browser. Your logs are never uploaded.

## Try it

Open `web/index.html` in a browser, or host the `web/` folder on any static host (GitHub Pages, Netlify, S3). Drop a CloudTrail export anywhere on the page (`.json`, `.json.gz`, JSON lines, `.csv`, a `.zip` or a whole folder) or press "Try the synthetic sample". For something bigger, [samples/](samples/README.md) has two weeks of synthetic logs with an attack hidden in them, and a 98,000-event set for testing speed.

### What you get

- **The attack as a path.** Events that look like an account takeover are linked into connected steps, with the time between them.
- **What to do next.** Each takeover has a checklist, and flagged changes come with next steps: why it matters and, where there is one, the AWS CLI command that undoes it.
- **A page for each identity.** The networks they work from, their access keys, riskiest actions, and the users, keys and roles they made or used. Search for an access key ID to trace it.
- **A timeline in plain sentences.** Filter by severity, actor, IP, resource, rule, ATT&CK tactic or time (drag across the chart), and save the views you use.
- **A report you can hand over.** HTML or Markdown that starts with the attack path, redacted by default. CSV, JSON and SARIF too.

There is an Auto / Light / Dark theme menu. Press `/` to search and `J` / `K` to move between events. The analyser page carries a Content-Security-Policy that stops its scripts from making network requests.

### About the suggested commands

TrailLens cannot run anything; it only shows text to copy. Read each command first, save your evidence, and run it with an identity you trust. "Block this identity" locks out whoever made the call, so make sure that is not you.

Names in a log can be chosen by an attacker, so every value is quoted for the shell, and a command is left out when a name in it is not safe to paste. The syntax was checked with the AWS CLI, but the commands have not been run against a live account yet. Try them in a sandbox first.

### Why not a script, Athena or GuardDuty?

Often they are the better choice. TrailLens is for the moment someone hands you a log and asks what happened.

| | Better when |
|---|---|
| **A script** | You have one known question, or want a check that runs by itself. The hard part is deciding what is suspicious without flagging every Terraform run, which is what the rules here are for |
| **Athena** | You have months of logs across many accounts and know what to ask. TrailLens reads its CSV results |
| **GuardDuty** | You want an account watched live. It cannot look at an export from an account where it was off |

### Speed

Analysis runs in a background worker. In a test with 500,000 small synthetic events (300 MB of JSON) the import took about 5 seconds and the longest pause in the page was about 0.7 seconds; real events are often larger, so expect more memory and time.

### What it reads

| Source | Notes |
|---|---|
| S3 log files, console "Download as JSON" | Everything works |
| `aws cloudtrail lookup-events` output | Everything works |
| Athena or CloudTrail Lake results as CSV | Needs the event name and time columns. Include `userIdentity` and `requestParameters`, or Lake's `eventJson`; rules that check parameters need them |
| Console "Download as CSV" | A summary without request parameters, so rules that check them cannot fire. The app says so |

The CSV readers follow the documented column names and were tested on synthetic files only. AWS Config snapshots are not supported yet.

### Cutting noise

On the Rules screen, "Quiet known activity" hides flags by actor (`ci-deployer/*`) or IP range, for one rule or all of them. Hidden flags are still counted on the Timeline and in reports, and critical flags stay visible unless you tick a box. "Name your networks" shows your own labels next to addresses; no lookup is made.

The app has five tabs: Import, Timeline, Rules, Export and Why TrailLens (what it is for, and when it is not the right tool). Contact is a separate page, see below.

## What's new since 0.2

Not released as a version yet.

| | 0.2 | Now |
|---|---|---|
| Built-in rules | 48 | 63, each with the reason it matters |
| Takeovers | A row in the list | A path of connected steps at the top, with a checklist |
| Next steps | None | Commands to copy, for flagged changes that can be undone |
| People and roles | Filter the list by name | A page for each one |
| Chart | One strip, coloured by risk | A lane for each severity, a time axis, and drag to filter |
| Rules screen | 5 or 10 per page | Grouped, with search and a severity filter |
| Report | Opens on Markdown source | A readable report, redacted by default |

Full list in the [changelog](CHANGELOG.md).

## What it flags

63 rules ship in `rules/` (also listed on the Rules screen): security groups opened to the internet, root usage, AdministratorAccess attached, wildcard inline policies, MFA removal, console sign-in without MFA, new access keys, CloudTrail / Config / GuardDuty switched off, KMS key deletion, public snapshots and RDS, S3 public-access-block removal and bucket policy changes, roles anyone can assume, public AMIs and Lambda functions, flow logs and log groups deleted, trail settings that record less, Security Hub disabled, leaving the organization, databases and buckets deleted, backups or versioning removed, very large or GPU servers, shell commands sent to servers, new identity providers and reactivated keys, changed Lambda code and startup scripts, muted alerts, removed organization and web firewall guardrails, first-time Bedrock use and email sending changes. Where a rule matches a [MITRE ATT&CK](https://attack.mitre.org/) technique (v20 IDs) it is tagged, and the Timeline can filter by tactic.

Some rules look at several events together:

- **Steps of an account takeover:** a suspicious start (a sign-in without MFA, credentials used from a new network, or several sensitive actions denied), then at least two of new credentials, admin rights and disabled defences. Without a suspicious start there is no alarm, so Terraform setting up an account stays quiet. The detail panel lists the whole sequence.
- **Data read during a likely takeover:** the same read on a normal day is not flagged, and neither is something the person already read from the same network before it began.
- **Credentials used from a new network**, for people and for server roles. Networks your organisation already works from do not count as new.
- **Resources created in a new region**, **several kinds of destructive change**, and **several sensitive actions denied**.

These work on what you load, so include a week or more before an incident: spotting something new needs at least three days of history. Object reads only appear if your trail records S3 data events.

Sharing data or roles with another AWS account is flagged until you list that account under "Accounts you trust" on the Rules screen.

Design choices that keep noise down: failed API calls are not flagged, except a short list of sensitive ones such as being refused admin rights (`include_failed: true` opts a rule in), every flag shows the reason in plain words, and any rule can be switched off on the Rules screen (the choice is remembered in your browser).

## Write your own rule

Rules are YAML, no engine code, or build one in the browser with a live test against your loaded events. Five minutes: see [docs/writing-a-rule.md](docs/writing-a-rule.md). You can also import rule files from the Rules screen. `samples/my-rules/example.yml` is a starting point and `samples/my-rules/complex-rules.yml` shows multi-condition rules (`all` / `any` / `not`, regex, list paths).

Imported and built rules are stored in your browser only. To make a rule permanent for everyone, add it to `rules/` and run `npm run build`.

## How it is built

- `web/`: the whole app, plain static files. `engine.js` (parser, normalizer, rule engine, redaction, reports) works in the browser and in Node, so the tests run the exact code users get. `incident.js` names the steps of an attack and suggests what to do. `session.js` reads files and runs rules inside the worker, `host.js` starts and watches that worker, and `app.js` is the interface.
- `rules/*.yml`: the built-in rules. `npm run build` compiles them into `web/rules.js` and the sample into `web/sample.js`; CI fails if those are stale. Format with `npm run format` (Prettier), which skips generated and vendored files.
- `web/vendor/js-yaml.min.js`: js-yaml 4.3.3, vendored, used only to import your own rule files in the browser. A test checks it is byte-identical to the npm package.
- No framework or bundler on purpose: the analyser works from `file://` under a strict CSP with nothing to install.

## Develop

Needs Node 18 or newer.

```
npm install
npm run build        # after editing any rule or the sample
npm test             # engine, rules, reports and docs tests, plus browser tests
npm run sample       # regenerate samples/sample_cloudtrail.json
npm run format       # format the code with Prettier
npm run check:logs   # fail if anything looks like real account data
pre-commit install   # blocks real log data and secrets before each commit
```

The browser tests need a Chromium-based browser. They skip with a message if none is found; set `CHROME=/path/to/browser` to point at one (Chrome, Chromium, Brave and Edge all work). CI runs them on every push. They include an [axe](https://github.com/dequelabs/axe-core) accessibility check of every screen in both themes.

## Publishing your own copy

**Netlify:** connect the repository (or drag the `web/` folder onto Netlify). `netlify.toml` already publishes `web/` and runs `npm run build`.

**Security headers:** `netlify.toml` sends each page's policy as a real HTTP header as well as the meta tag, plus `frame-ancestors 'none'`. If you change a page's policy, change both; `test/headers.test.js` fails if they differ. On another host, copy these headers over.

**Contact form:** `web/contact.html` is a Netlify Form. After the first deploy, open Site configuration > Forms to read submissions, and add an email notification there so each message reaches your inbox. Spam is handled by a hidden honeypot field, Netlify's built-in filtering, and Netlify's built-in Google reCAPTCHA (`data-netlify-recaptcha` on the form; Netlify adds the widget at deploy time and checks it, so no keys are needed). The widget will not show when you open the page locally. The contact page's policy allows only Google's reCAPTCHA script and frame. If the widget does not appear on the live site, open the browser console on `/contact.html` and look for a blocked-by-policy message; it will name what to allow.

**No per-IP rate limit:** the form relies on the honeypot, spam filtering and reCAPTCHA. Someone determined could still use up your plan's monthly submission quota. Turn on email notifications so you notice, and disable the form in the Netlify dashboard if it is abused. For a hard limit, put Cloudflare in front of the site or replace the form with a small function that counts requests.

**Privacy note and retention:** `web/privacy.html` says contact messages are deleted after 90 days. Netlify does not delete submissions for you, so clear them out of Site configuration > Forms at least every 90 days, or change the number on that page to something you will really do.

**Why a separate page:** `index.html` (the analyser) has a policy that stops its scripts from making network requests or posting forms, so it cannot send your logs anywhere. `contact.html` is the only page allowed to submit a form, and only to its own site. The Contact link in the analyser's header goes to it.

**Other hosts:** the form needs a host that stores `POST` submissions. On GitHub Pages or S3 it will not work; swap the form's `action` for another form service (and allow it in the page's `form-action`), or replace the header's Contact link with a `mailto:` link.

## Safety and privacy

Audit logs hold account IDs, names, ARNs and IPs. Use sanitized exports and never commit real logs. The sample data is synthetic (fake account `111122223333`, documentation-range IPs).

To report a vulnerability, see [SECURITY.md](SECURITY.md). For what the app stores and what the contact form collects, see [web/privacy.html](web/privacy.html).

## Status and scope

TrailLens reads CloudTrail files only. Not included: live AWS polling, accounts or logins, alerting, other clouds. SARIF output has no source file locations, so tools that require them (such as GitHub code scanning) may reject it. The newer rules (TL-018 to TL-063) have only been tested on synthetic events. Rules are heuristics; a flag means "look at this", not "this is an attack".

MIT licensed.
