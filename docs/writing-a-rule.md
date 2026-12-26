# Writing a rule

There are three ways to add a rule:

1. **Build it in the web app** (Rules screen, "Add your own rule"). Fill in the form, press "Test against loaded events" to see what it would flag in your data, then save. It is stored in your browser and active immediately. "Download my rules (.yml)" gives you the YAML to share or send as a pull request.
2. **Import a YAML file** on the Rules screen ("Import rules"). `samples/my-rules/example.yml` is a starting point (also downloadable from the same screen). Invalid rules and duplicate ids are reported and skipped.
3. **Add it to the project** as `rules/<name>.yml`, then run `npm run build` so the web app picks it up.

The form covers the common shape (event names, optional service, a flat list of conditions combined with all/any). Nested `not` or `any` inside `all` needs a YAML file.

A rule is a YAML file, either one rule or a list of rules.

- `description` is the sentence people read on the Timeline. `why` is optional: one or two plain sentences on what could go wrong, shown on the Rules screen and in the detail panel. Built-in rules must have one.
- Leave out `events` only for rules that match on `when` alone (like root usage).

## Before you open a pull request

1. Test it against a sanitized real export. Count how many harmless events it flags; if it is more than a handful, tighten it.
2. Add the rule to `CASES` in `test/rule-cases.test.js`: at least one event it must flag and one near-miss it must not. The tests fail for a rule without cases.
3. If it fits an ATT&CK technique, add `attack: [T1098.001]` and `tactics: [persistence]`. Check the ID on attack.mitre.org; version 19 replaced Defense Evasion with Stealth and Defense Impairment and renumbered T1562. If nothing fits, leave both out: a wrong ID is worse than none.
4. Run `npm test`. Never include real account IDs, names or IPs.

The `public_policy` operator is true when a policy allows everyone (`Principal: "*"`) with no condition. It reads each statement separately, so a "deny everyone without TLS" statement does not match. `outside_account` is true when an account ID, ARN or policy names an AWS account other than the one that made the record; use `{accounts}` in the description to show it.

Rules in `rules/sequences.yml` use `correlate` to look at several events. They are built in only; imported files cannot use it yet. Test them in `test/sequences.test.js`, and add an attack and a look-alike piece of normal work to `test/scenarios.test.js`.

Prefer high-confidence rules. A rule that cries wolf gets the whole tool uninstalled.
