# Contributing

The most useful contributions are reports from real use: a rule that is too noisy, a risky event that goes unflagged, or an export that does not load. There is an issue form for each.

**Never attach or paste real logs.** Describe the event in words, or build a synthetic one with account `111122223333` and addresses from `203.0.113.0/24`.

## Set up

```
npm install
npm test
pre-commit install   # optional: blocks real log data and secrets before each commit
```

Needs Node 18 or newer. The browser tests skip themselves if no Chromium-based browser is found; set `CHROME=/path/to/browser` to point at one.

## Adding or changing a rule

See [docs/writing-a-rule.md](docs/writing-a-rule.md). Edit the YAML in `rules/`, add cases to `test/rule-cases.test.js`, run `npm run build`, and commit `web/rules.js` with it.

## Things to keep true

- The analyser makes no network requests. Do not add remote scripts, fonts, images or `fetch` calls to `index.html` or its scripts, and keep the analysis worker a `blob:` worker so it inherits the page's policy.
- Log content is shown as text only. Never use `innerHTML`.
- The app works when `web/index.html` is opened straight from disk.
- Hidden flags are always counted. Nothing disappears silently.

## Releasing

Update the version in `package.json` and `web/config.js`, add a `CHANGELOG.md` entry, merge, then push a tag such as `v0.2.0`. The release workflow runs the tests and publishes a zip of the app.
