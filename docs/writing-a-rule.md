# Writing a rule

There are three ways to add a rule:

1. **Build it in the web app** (Rules screen, "Add your own rule"). Fill in the form, press "Test against loaded events" to see what it would flag in your data, then save. It is stored in your browser and active immediately. "Download my rules (.yml)" gives you the YAML to share or send as a pull request.
2. **Import a YAML file** on the Rules screen ("Import rules"). `samples/my-rules/example.yml` is a starting point (also downloadable from the same screen). Invalid rules and duplicate ids are reported and skipped.
3. **Add it to the project** as `rules/<name>.yml`, then run `npm run build` so the web app picks it up.

The form covers the common shape (event names, optional service, a flat list of conditions combined with all/any). Nested `not` or `any` inside `all` needs a YAML file.

A rule is a YAML file, either one rule or a list of rules.

- Leave out `events` only for rules that match on `when` alone (like root usage).

## Before you open a pull request

1. Test it against a sanitized real export. Count how many harmless events it flags; if it is more than a handful, tighten it.
2. Add a synthetic event to `scripts/make-sample.js` that triggers it and a benign twin that does not, regenerate the sample (`npm run sample`), and add an assertion in `test/rules.test.js`.
3. Run `npm test`. Never include real account IDs, names or IPs.

Prefer high-confidence rules. A rule that cries wolf gets the whole tool uninstalled.
