# Validation plan: is there a gap worth filling?

The project idea treats "zero setup, private, readable, easy rules" as hypotheses. Test them before building past v0.1. Budget: one afternoon.

## Method

1. Take one sanitized CloudTrail sample (start with `samples/sample_cloudtrail.json`, then a sanitized export of a real account if you have one).
2. Pick three questions a small team would ask, for example:
   - Who opened a security group to the internet?
   - Did anyone use the root account, and what did they do?
   - Was logging turned off at any point?
3. For each of TrailLens, Tailpipe and Prowler, start a stopwatch from "I have the file" to "I can state the answer with the evidence". Include install and setup time. Note anything you needed that is not in the docs.
4. Record the result for each tool and question.

| Tool | Setup minutes | Q1 | Q2 | Q3 | Needed (DB, credentials, SQL, account) | Notes |
|---|---|---|---|---|---|---|
| TrailLens | | | | | | |
| Tailpipe | | | | | | |
| Prowler | | | | | | |

Check each tool's current docs first; their features change.

## Decision point

- If TrailLens is clearly faster to a trustworthy answer for non-specialists, continue to the roadmap (Config snapshots, community rules).
- If not, narrow the project: publish the rules as a standalone rule library, or keep only the viewer, rather than adding features.

## Also measure rule quality

Run the rules over a sanitized real export and record, per rule, how many flags were genuinely worth a look. Drop or tighten any rule below roughly 80% useful flags before release.
