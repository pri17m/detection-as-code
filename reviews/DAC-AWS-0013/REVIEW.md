# REVIEW - DAC-AWS-0013 S3 PutBucketPolicy or PutBucketAcl granting external account

## As-is (main b12b65f)
```
| search eventSource="s3.amazonaws.com" eventName IN ("PutBucketPolicy","PutBucketAcl","PutBucketPublicAccessBlock")
| search requestParameters="*Principal*" OR requestParameters="*AllUsers*" OR requestParameters="*AuthenticatedUsers*"
```
**It never matched.** With JSON field extraction (`KV_MODE = json`), Splunk creates only nested fields such as `requestParameters.bucketPolicy.Statement{}.Principal.AWS`. It never creates a flat `requestParameters` field, so the second `search` drops every event. Checked on the real detonation: `fieldsummary` lists only `requestParameters.*` children, and `requestParameters="*Principal*"` returns 0 rows. Even if a flat field existed, `*Principal*` would also match service principals, such as a bucket policy that lets CloudTrail write logs, which is present in `near_miss_2_real.json`.

## After
- The policy is read with `spath` from the raw event (`requestParameters.bucketPolicy.Statement{}.Principal`, `.Principal.AWS`, `.Principal.AWS{}`), covering string and list principals.
- Each AWS principal is reduced to its 12-digit account: a bare ID or an `arn:aws*:iam|sts::<acct>:` ARN. `"*"` and `{"AWS":"*"}` are kept as `*`. The rule alerts when any principal account differs from `recipientAccountId` (the bucket owner's account), shown as `external_grantees`.
- Service, Federated and CanonicalUser principals do not alert, and neither do same-account principals.
- PutBucketAcl alerts on AllUsers or AuthenticatedUsers grants: a grantee URI, an `x-amz-grant-*` header, or the canned ACLs `public-read`, `public-read-write` and `authenticated-read`. It is checked on the JSON text of `requestParameters`.
- `PutBucketPublicAccessBlock` was removed from the event list. The old filter could never match it, and changing the block grants nothing by itself, so this is no change in behaviour. See Unverified ideas.
- Failed calls (`errorCode` set) still alert, as before, with `errorCode` in the output.

## ATT&CK
T1537 → exfiltration, unchanged.

## Telemetry validation
`telemetry_validated: true`, set in this PR. What that means here, so nobody reads more into it:

- **Where:** index-agnostic. Validated as `index=<customer_index>` or `index=*`: the rule carries no index, and each customer runs it on the index that holds their `aws:cloudtrail` data. The lab run used a dedicated scratch index.
- **Date:** 2026-12-31.
- **Method:** Local Splunk 9.4.1 replay of Stratus Red Team v2.39.0 `aws.exfiltration.s3-backdoor-bucket-policy`, detonated in a lab AWS account as a dedicated role (`stratus-tester`, separate session per technique). The records come from the account's multi-region CloudTrail trail, delivered to S3, and are unmodified apart from removing `userIdentity.accessKeyId`.
- **Fixtures:** `tests/cases/DAC-AWS-0013/`. The malicious record is `malicious_0_real.json` (event #22 of the replay, PutBucketPolicy granting arn:aws:iam::193672423079:root); every other record from the same session is in `benign_1_real.json`. Between them they hold the full raw replay.
- **Splunk setup:** no Splunk Add-on for AWS (Splunkbase needs a login), so `aws:cloudtrail` used `KV_MODE = json` in a local props.conf. Field names are the raw CloudTrail JSON paths. Each fixture's `events` were indexed one JSON line per event with `splunk add oneshot -sourcetype aws:cloudtrail`, and the rule ran unchanged over REST (`search index=<scratch> source="*<fixture>" <query>`, earliest=0).
- **Limits:** one detonation in a lab account. There is no benign baseline of normal account activity yet, so production alert volume is not measured. `_derived` fixtures are edits of a real record and are listed separately.

## Fixtures and results
Files ending `_real` are real lab CloudTrail records. Files ending `_derived` change one field of the real detonation record, as listed in `modification`. Not run by CI, because the repo has no Splunk runner.

| Fixture | Label | Expect alert | Events | Rows | Result | Rows with the pre-fix SPL | What it is |
|---|---|---|---:|---:|---|---:|---|
| malicious_0_real.json | malicious | True | 1 | 1 | PASS | 0 | Detonation: PutBucketPolicy granting s3:GetObject, s3:GetBucketLocation, s3:ListBucket to arn:aws:iam::193672423079:root |
| benign_1_real.json | benign | False | 39 | 0 | PASS | 0 | The other 39 events of the same session: Terraform warmup (CreateBucket, PutBucketTagging, Get*), DeleteBucketPolicy revert, DeleteBucket cleanup |
| near_miss_2_real.json | near_miss | False | 2 | 0 | PASS | 0 | Two real PutBucketPolicy events granting only the cloudtrail.amazonaws.com service principal (Stratus trail buckets) |
| malicious_3_derived.json | malicious | True | 1 | 1 | PASS | 0 | Principal "*" (public policy) |
| malicious_4_derived.json | malicious | True | 1 | 1 | PASS | 0 | Principal {"AWS": "*"} |
| malicious_5_derived.json | malicious | True | 1 | 1 | PASS | 0 | Principal AWS list: same-account role ARN plus bare external account ID |
| near_miss_6_derived.json | near_miss | False | 1 | 0 | PASS | 0 | Principal is the bucket owner's own account root ARN |
| near_miss_7_derived.json | near_miss | False | 1 | 0 | PASS | 0 | Principal AWS list of same-account role ARN and same-account bare ID |

Full replay of all 75 AWS rules, unchanged, against the same detonation's 40 records: only this rule (#22) and DAC-AWS-0040 (#40, cleanup `DeleteBucket`) fire. The pre-fix SPL fired on nothing. Negative controls: the 58-record cloudtrail-stop replay and the 53-record cloudtrail-event-selectors replay both give 0 rows, and both contain a service-principal `PutBucketPolicy`.

## Bypass table
| Attacker variation | Result |
|---|---|
| Grant through an ACL to another account's canonical user ID or email grantee | MISSED: canonical IDs cannot be mapped to an account in SPL; only the AllUsers and AuthenticatedUsers groups are checked |
| Grant through an S3 Access Point or Multi-Region Access Point policy | MISSED here; `PutAccessPointPolicy` is in DAC-AWS-0014 |
| Same-account principal that the attacker later assumes cross-account via a role trust policy | MISSED here; role trust changes are other rules' scope |
| Principal "*" with a weak Condition | Caught (alerts on every "*"; Condition is not evaluated) |
| Policy with an `arn:aws-cn` / `arn:aws-us-gov` principal | Caught (reasoned: the ARN regex accepts any `arn:aws*` partition; no fixture) |

## False-positive decisions
- Intended cross-account sharing (log archive, data lake, partner buckets): allowlist known (bucket, account) pairs per environment. Nothing is hard-coded.
- `*` with an org or VPC endpoint Condition: alerts by design. Read `request_json`.

## Unverified ideas
- The PutBucketAcl branch has no real payload yet. The grantee URI and `x-amz-grant-*` and `x-amz-acl` keys come from the S3 ACL docs and CloudTrail request-parameter naming, and have not been replayed.
- `PutBucketPublicAccessBlock` turning BlockPublicPolicy off is a precursor worth its own rule. It is not added here.
- Field names with the Splunk Add-on for AWS were not checked. The `spath` calls read `_raw`, so they don't depend on add-on field aliases.

## Reviewer status
pending human review
