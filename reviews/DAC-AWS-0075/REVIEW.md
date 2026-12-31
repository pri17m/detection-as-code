# REVIEW - DAC-AWS-0075 CloudTrail event or Insights selectors changed to stop or narrow management-event logging

## Coverage before
Gap. No rule on main (b12b65f) references `PutEventSelectors` or `PutInsightSelectors`. The closest rules are DAC-AWS-0006 (StopLogging, DeleteTrail), DAC-AWS-0061 (StopLogging, DeleteTrail, UpdateTrail) and DAC-AWS-0007 (UpdateTrail weakening multi-region or log validation). None fired on the real detonation record (#29). In the replay they fired only on Stratus's cleanup `DeleteTrail` (#51).

## After
- Alerts on `PutEventSelectors` when, after the call, no selector still records all management events.
  - A **basic** selector counts as full when `includeManagementEvents` is not false, `readWriteType` is not ReadOnly or WriteOnly, and `excludeManagementEventSources` is empty.
  - An **advanced** selector counts as full when it has `eventCategory` equals `Management`, with no `readOnly` field and no `notEquals`, `notStartsWith` or `notEndsWith`.
  - CloudTrail ORs selectors, so one full selector clears the event (`near_miss_8_derived.json`).
- Alerts on `PutInsightSelectors` with an empty list, which turns Insights off.
- Selectors are read with `spath` from the raw event. The output shows `selector_mode`, the trail name, actor and `request_json`. Failed calls are kept, with `errorCode`.
- High severity, matching DAC-AWS-0006 and 0007. The trail keeps reporting `IsLogging=true`, so this tamper is quieter than StopLogging.

## ATT&CK
T1685.002 → defense-impairment. This is the repo's ATT&CK v19 mapping for disabling or modifying cloud logs, used by DAC-AWS-0006, 0007 and 0061. Stratus maps the technique to T1562.008, which ATT&CK v19 revoked into T1685.

## Telemetry validation
`telemetry_validated: true`, set in this PR. What that means here, so nobody reads more into it:

- **Where:** index-agnostic. Validated as `index=<customer_index>` or `index=*`: the rule carries no index, and each customer runs it on the index that holds their `aws:cloudtrail` data. The lab run used a dedicated scratch index.
- **Date:** 2026-12-31.
- **Method:** Local Splunk 9.4.1 replay of Stratus Red Team v2.39.0 `aws.defense-evasion.cloudtrail-event-selectors`, detonated in a lab AWS account as a dedicated role (`stratus-tester`, separate session per technique). The records come from the account's multi-region CloudTrail trail, delivered to S3, and are unmodified apart from removing `userIdentity.accessKeyId`.
- **Fixtures:** `tests/cases/DAC-AWS-0075/`. The malicious record is `malicious_0_real.json` (event #29 of the replay, PutEventSelectors on Stratus's own trail); every other record from the same session is in `benign_1_real.json`. Between them they hold the full raw replay.
- **Splunk setup:** no Splunk Add-on for AWS (Splunkbase needs a login), so `aws:cloudtrail` used `KV_MODE = json` in a local props.conf. Field names are the raw CloudTrail JSON paths. Each fixture's `events` were indexed one JSON line per event with `splunk add oneshot -sourcetype aws:cloudtrail`, and the rule ran unchanged over REST (`search index=<scratch> source="*<fixture>" <query>`, earliest=0).
- **Limits:** one detonation in a lab account. There is no benign baseline of normal account activity yet, so production alert volume is not measured. `_derived` fixtures are edits of a real record and are listed separately.

Stratus acted on its own throwaway trail (`stratus-red-team-ctes-*-trail`). The lab account's own trail was checked before and after: it was still logging, and `get-event-selectors` was unchanged.

## Fixtures and results
Files ending `_real` are real lab CloudTrail records. Files ending `_derived` edit the real revert record (#30), as listed in `modification`. The advanced-selector and Insights shapes follow the CloudTrail API reference. Not run by CI, because the repo has no Splunk runner.

| Fixture | Label | Expect alert | Events | Rows | Result | What it is |
|---|---|---|---:|---:|---|---|
| malicious_0_real.json | malicious | True | 1 | 1 | PASS | Detonation: PutEventSelectors includeManagementEvents=false, readWriteType=ReadOnly (S3 and Lambda data resources only) |
| benign_1_real.json | benign | False | 52 | 0 | PASS | The other 52 events of the same session, including the revert PutEventSelectors back to all management events (#30) |
| benign_2_real.json | benign | False | 58 | 0 | PASS | All 58 events of the earlier cloudtrail-stop detonation (CreateTrail, GetEventSelectors, StopLogging, DeleteTrail) |
| malicious_3_derived.json | malicious | True | 1 | 1 | PASS | Basic selector readWriteType=WriteOnly |
| malicious_4_derived.json | malicious | True | 1 | 1 | PASS | Basic selector excludeManagementEventSources=[kms.amazonaws.com] |
| malicious_5_derived.json | malicious | True | 1 | 1 | PASS | Advanced selectors with S3 data events only, no Management selector |
| malicious_6_derived.json | malicious | True | 1 | 1 | PASS | Advanced Management selector restricted to readOnly=true |
| malicious_7_derived.json | malicious | True | 1 | 1 | PASS | PutInsightSelectors with an empty list (Insights off) |
| near_miss_8_derived.json | near_miss | False | 1 | 0 | PASS | Data-only basic selector plus a full management selector (ORed, logging intact) |
| near_miss_9_derived.json | near_miss | False | 1 | 0 | PASS | Advanced selector logging all management events |
| near_miss_10_derived.json | near_miss | False | 1 | 0 | PASS | PutInsightSelectors enabling ApiCallRateInsight |

Full replay of all 75 AWS rules against the 53 records of this detonation: this rule fires only on #29. The revert `PutEventSelectors` (#30) restores full management logging and does not fire.

## Bypass table
| Attacker variation | Result |
|---|---|
| Keep management events but drop data events (S3 object or Lambda) | MISSED by design: only management-event and Insights loss is in scope |
| Remove one of two Insights types | MISSED: only an empty Insights list alerts |
| Point the trail at an attacker bucket or delete the bucket (UpdateTrail, DeleteBucket) | MISSED here; other rules' scope |
| `PutEventSelectors` on an organization trail from the management account | Caught if that account's CloudTrail is collected |
| Advanced selector excluding one noisy source via `notEquals` | Caught (alerts on any not* operator; may be cost tuning) |

## False-positive decisions
- AWS documents excluding KMS or RDS Data API events and choosing WriteOnly as cost controls. These alert by design, so check whether another trail still records them.
- Data-only trails by design, IaC re-applies, and turning Insights off for cost. Tune per environment; nothing is hard-coded.

## Unverified ideas
- The advanced-selector and `PutInsightSelectors` request shapes were not seen in real CloudTrail. The fixtures are derived from the API reference.
- The JSON-text checks inside each selector (`match` on `"includeManagementEvents":false` and similar) assume CloudTrail renders booleans and keys as in the real record. The real basic-selector shape was confirmed. The advanced shape was not.

## Reviewer status
pending human review
