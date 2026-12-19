# TrailLens

Open an exported AWS CloudTrail file, see who changed what, and which changes made the account less safe. No account connection, no database, no upload.

**[Live demo](https://traillens-cloudtrail.netlify.app)** (uses synthetic data, press "Try the synthetic sample")

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/timeline-dark.png">
  <img alt="TrailLens timeline showing risk-flagged AWS events, severity counts and an activity strip" src="docs/img/timeline-light.png">
</picture>

Everything runs in your browser. Your logs are never uploaded.

## Try it

Open `web/index.html` in a browser, or host the `web/` folder on any static host (GitHub Pages, Netlify, S3). Drop a CloudTrail export anywhere on the page (`.json`, `.json.gz`, JSON lines, several files at once) or press "Try the synthetic sample".

You get a risk-flagged timeline of who changed what, summary cards, an activity strip, click-to-filter on actor, IP, resource and rule, a detail panel, and Markdown/HTML report export. There is a System / Light / Dark switch. The analyser page carries a Content-Security-Policy that forbids network requests, so your data cannot leave the tab.

The app has five tabs: Import, Timeline, Rules, Export and Why TrailLens (what it is for, and when it is not the right tool). Contact is a separate page, see below.

## What it flags

17 rules ship in `rules/` (also listed on the Rules screen): security groups opened to the internet, root usage, AdministratorAccess attached, wildcard inline policies, MFA removal, console sign-in without MFA, new access keys, CloudTrail / Config / GuardDuty switched off, KMS key deletion, public snapshots and RDS, S3 public-access-block removal and bucket policy changes.

Design choices that keep noise down: failed API calls are not flagged by default (`include_failed: true` opts in), every flag shows the reason in plain words, and any rule can be switched off on the Rules screen (the choice is remembered in your browser).

## Write your own rule

Rules are YAML, no engine code, or build one in the browser with a live test against your loaded events. Five minutes: see [docs/writing-a-rule.md](docs/writing-a-rule.md). You can also import rule files from the Rules screen. `samples/my-rules/example.yml` is a starting point and `samples/my-rules/complex-rules.yml` shows multi-condition rules (`all` / `any` / `not`, regex, list paths).

Imported and built rules are stored in your browser only. To make a rule permanent for everyone, add it to `rules/` and run `npm run build`.

## How it is built

- `web/`: the whole app, plain static files. `engine.js` (parser, normalizer, rule engine, reports) works in the browser and in Node, so the tests run the exact code users get.
- `rules/*.yml`: the built-in rules. `npm run build` compiles them into `web/rules.js` and the sample into `web/sample.js`; CI fails if those are stale.
- `web/vendor/js-yaml.min.js`: vendored, used only to import your own rule files in the browser.
- No framework or bundler on purpose: the analyser works from `file://` under a strict CSP with nothing to install.

## Develop

Needs Node 18 or newer.

```
npm install
npm run build        # after editing any rule or the sample
npm test             # engine, rules, reports and docs tests, plus browser tests
npm run sample       # regenerate samples/sample_cloudtrail.json
npm run check:logs   # fail if anything looks like real account data
pre-commit install   # blocks real log data and secrets before each commit
```

The browser tests need a Chromium-based browser. They skip with a message if none is found; set `CHROME=/path/to/browser` to point at one (Chrome, Chromium, Brave and Edge all work). CI runs them on every push.

## Publishing your own copy

**Netlify:** connect the repository (or drag the `web/` folder onto Netlify). `netlify.toml` already publishes `web/` and runs `npm run build`.

**Contact form:** `web/contact.html` is a Netlify Form. After the first deploy, open Site configuration > Forms to read submissions, and add an email notification there so each message reaches your inbox. Spam is handled by a hidden honeypot field, Netlify's built-in filtering, and Netlify's built-in Google reCAPTCHA (`data-netlify-recaptcha` on the form; Netlify adds the widget at deploy time and checks it, so no keys are needed). The widget will not show when you open the page locally. The contact page's policy allows only Google's reCAPTCHA script and frame. If the widget does not appear on the live site, open the browser console on `/contact.html` and look for a blocked-by-policy message; it will name what to allow.

**No per-IP rate limit:** the form relies on the honeypot, spam filtering and reCAPTCHA. Someone determined could still use up your plan's monthly submission quota. Turn on email notifications so you notice, and disable the form in the Netlify dashboard if it is abused. For a hard limit, put Cloudflare in front of the site or replace the form with a small function that counts requests.

**Privacy note and retention:** `web/privacy.html` says contact messages are deleted after 90 days. Netlify does not delete submissions for you, so clear them out of Site configuration > Forms at least every 90 days, or change the number on that page to something you will really do.

**Why a separate page:** `index.html` (the analyser) has a policy that blocks every network request, including form posts, so your logs cannot leave it. `contact.html` is the only page allowed to submit a form, and only to its own site. The Contact link in the analyser's header goes to it.

**Other hosts:** the form needs a host that stores `POST` submissions. On GitHub Pages or S3 it will not work; swap the form's `action` for another form service (and allow it in the page's `form-action`), or replace the header's Contact link with a `mailto:` link.

## Safety and privacy

Audit logs hold account IDs, names, ARNs and IPs. Use sanitized exports and never commit real logs. The sample data is synthetic (fake account `111122223333`, documentation-range IPs).

To report a vulnerability, see [SECURITY.md](SECURITY.md). For what the app stores and what the contact form collects, see [web/privacy.html](web/privacy.html).

## Status and scope

v0.1 is file-based CloudTrail only. Not included: live AWS polling, accounts or logins, alerting, other clouds. AWS Config snapshots are next. Rules are heuristics; a flag means "look at this", not "this is an attack". See [docs/validation-plan.md](docs/validation-plan.md) for the comparison against existing tools that decides how far to take the project.

MIT licensed.
