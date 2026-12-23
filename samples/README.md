# Sample logs

Everything here is made up: AWS's documentation account IDs (`111122223333`, `123456789012`), documentation IP ranges, invented people, and access key IDs ending in `EXAMPLE`. No real account was involved.

| File | Events | Use it to |
|---|---|---|
| `sample_cloudtrail.json` | 28 | See every basic flag at a glance. The same data as the "Try the synthetic sample" button |
| `synthetic-14-days.zip` | 19,093 | Try TrailLens on two weeks of a busy account with an attack hidden in it |
| `synthetic-large.zip` | 98,380 | Test speed and noise. 7 files, an 11 MB download, 127 MB unpacked. Expect 98 flagged events |
| `my-rules/` | | Example rules to import on the Rules screen |

Drop a `.zip` straight onto the page; there is no need to unpack it.

## Can you find it? (`synthetic-14-days.zip`)

1. One account was taken over. Whose, when, and from which address?
2. What did the attacker take, and which user did they do it with?
3. Someone was refused admin rights. Who?
4. Which bucket was opened to everyone?
5. A snapshot was made public. Does anything show it being made private again?

<details><summary>Answers</summary>

1. `asha.devops`, 18 December 01:07 UTC, from `192.0.2.99`, without MFA.
2. The production orders database password and a customer export, as `svc-backup-2`, a user created two minutes after the sign-in. Open the "account takeover" flag to see all 13 events.
3. `ravi.intern`, on 16 December. He was also refused when he tried to stop CloudTrail.
4. `acme-customer-exports`, by `priya.sre` on 15 December.
5. No. It was also shared with another account, but the public access was never removed.

</details>

Please do not add real logs here, even sanitized ones.
