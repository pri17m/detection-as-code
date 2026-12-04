# REVIEW - DAC-ENTRA-0042 Entra (Google SecOps): device-code sign-in followed by Register device by the same user within 60 minutes

Google SecOps (YARA-L 2.0) companion of DAC-MDE-0131 (PR #169) and DAC-ENTRA-0041 (Splunk, PR #170). Same logic. Hand-written, not converted by RuleBridge, so there is no `conversions` block. It is the first hand-written `google_secops` rule in the repo; the other 83 are RuleBridge conversions.

## Attack plane
Identity (Entra ID). There is no endpoint visibility of the rogue device. The attacker registers it from their own machine or a script (ROADtools / roadtx), so no EDR sensor in the victim estate ever sees it. The only record is the Entra sign-in and audit logs, which is what this rule reads.

## Attribution
Clean-room. No query text was copied. Sources opened on 4 Dec 2026 (IST):
- Huntress (3 Dec 2026): https://www.huntress.com/blog/device-code-phishing-m365-registrations . "The threat actor immediately redeemed that token, targeting the device registration service"; redemption moves "to a new IP address, new location (Poland) and an automated user-agent (python-requests)".
- ROADtools `deviceauth.py` at commit 7927083: https://github.com/dirkjanm/ROADtools/blob/792708365789be4e6f58db65c3f90701159fd0ea/roadlib/roadtools/roadlib/deviceauth.py (Broker client `29d9ed98-a469-4536-ade2-f981bc1d605e`; device name, build and UA are attacker-controlled).
- Google SecOps default parser docs (field mapping tables):
  - `AZURE_AD`: https://cloud.google.com/chronicle/docs/ingestion/default-parsers/azure-ad . Covers Event Hub categories SignInLogs and NonInteractiveUserSignInLogs. Rows read: `authenticationProtocol_label` → `additional.fields` (Merged) and `authenticationProtocol_label` / `AuthenticationProtocol_label` → `security_result.detection_fields` (Merged); `properties.userId` → `target.user.product_object_id` (Directly mapped); `properties.appId` → `principal.user.product_object_id`; `properties.userPrincipalName` → `target.user.userid` and `target.user.email_addresses` (and also listed for `principal.user.userid`); `errorCode` / `resultType` `0` → `security_result.action`; `metadata.event_type` constant `USER_LOGIN`; `properties.appDisplayName` → `target.application`.
  - `AZURE_AD_AUDIT`: https://cloud.google.com/chronicle/docs/ingestion/default-parsers/azure-ad-audit . `operationName` / `activityDisplayName` → `metadata.product_event_type`; `initiatedBy.user.id` → `principal.user.product_object_id` (and also listed for `principal.user.userid`); `initiatedBy.user.userPrincipalName` → `principal.user.userid` and `principal.user.email_addresses`; `result` `(?i)success` → `security_result.action` allow; `callerIpAddress` → `principal.ip`.
- YARA-L expressions (map syntax for Struct and Label types; `nocase`; function-to-placeholder assignment such as `strings.to_lower`): https://docs.cloud.google.com/chronicle/docs/yara-l/expressions
- ATT&CK: T1528 (https://attack.mitre.org/techniques/T1528/), T1098.005 (https://attack.mitre.org/techniques/T1098/005/). Tactics as DAC-MDE-0131.
- Telemetry Researcher notes, `/workspace/threatintel-2026-12-04/DEVICECODE_SPLUNK_SECOPS_FIELDS.md`, reconciled below.

## As-is
New rule. No `google_secops` query on main looks at `AZURE_AD` / `AZURE_AD_AUDIT` or device-code sign-ins (all 83 are RuleBridge conversions of Splunk rules, none from this sequence).

## After
`detections/splunk/cloud/entra/DAC-ENTRA-0042.yml`, `platforms: [google_secops]`, `query.google_secops`. Placed beside the other Entra rules because the repo has no `detections/google_secops/` folder and the existing SecOps queries live in the same tree; the README pack count only counts `splunk`-platform rules, so this file does not change the Splunk pack numbers. Move it if you prefer a separate folder.

Logic:
1. `$s`: `metadata.log_type = "AZURE_AD"`, `metadata.event_type = "USER_LOGIN"`, `security_result.action = "ALLOW"`, and a label whose key matches `^authenticationprotocol$` (nocase) with value `deviceCode` (nocase), in either `additional.fields` or `security_result.detection_fields`.
2. `$r`: `metadata.log_type = "AZURE_AD_AUDIT"`, `metadata.product_event_type = "Register device"`, `security_result.action = "ALLOW"`.
3. Join: `$user_guid = strings.to_lower($s.target.user.product_object_id)` and `$user_guid = strings.to_lower($r.principal.user.product_object_id)`, not empty.
4. `$s` timestamp at or before `$r`; `match: $user_guid over 1h`; `condition: $s and $r`.
5. Outcome: UPN / emails, both IP sets, sign-in app, first timestamps, `risk_score` 70. The Broker appId tightener is a comment.

## Join key: GUID, not UPN (differs from the Telemetry Researcher's sketch)
The Telemetry Researcher suggested joining on `principal.user.userid` (UPN). The parser tables do not support that as a clean key:
- On `AZURE_AD`, `principal.user.userid` has many listed sources (`UserId`, `first_user_id`, `record_UserId`, `properties.userPrincipalName`, `record_properties_servicePrincipalId`, ...), and the UPN also lands in `target.user.userid`. Which one wins for a user sign-in is not stated.
- On `AZURE_AD_AUDIT`, `principal.user.userid` is listed from both `InitiatedBy.user.id` (a GUID) and `initiatedBy.user.userPrincipalName` (a UPN). So the same field can hold a GUID on one side and a UPN on the other.
- `target.user.product_object_id` (sign-in, from `properties.userId`) and `principal.user.product_object_id` (audit, from `initiatedBy.user.id`) each have one user-relevant source. The other listed sources are service-principal or app IDs, which do not apply to user sign-ins or user-initiated registrations. (Caveats: `properties.targetResources.0.id` is also listed for the sign-in side; on audit, `CorrelationId` is listed for `principal.user.product_object_id`, which is odd and unverified.)
So the rule joins on the lowercased GUID, the same key as the KQL and Splunk rules. A UPN fallback would be `$s.target.user.userid` = `$r.principal.user.email_addresses`; not added, because it doubles the join paths without a real UDM sample to check against.

## Telemetry: reconciliation with Telemetry Researcher
| Point | Telemetry Researcher | My check (Google parser docs) | Result |
|---|---|---|---|
| `authenticationProtocol` only as a label in `additional.fields` or `security_result.detection_fields`, key name unverified | Yes | Same rows; only the intermediate token `authenticationProtocol_label` is shown, not the final key | agree. Rule checks both containers, key case-insensitive |
| Sign-in GUID under `target.user.product_object_id`, audit GUID under `principal.user.product_object_id` | Yes | Same | agree |
| Join on UPN `principal.user.userid` | Suggested | Ambiguous on both sides (above) | differ; GUID used, reason recorded |
| Success | `security_result.action = "ALLOW"`, enum unverified | Doc shows `0 → action` on sign-ins and `(?i)success → security_result_action_allow` on audit | partly verified (audit side); sign-in value unverified |
| Register device event type | `metadata.product_event_type = "Register device"`; `metadata.event_type` unverified | `operationName` / `activityDisplayName` → `product_event_type`; `event_type` comes from a 96-entry lookup not shown in full | agree; rule does not use `event_type` on the audit side |
| `metadata.product_name` filter in the sketch | Used `"Azure AD"` / `"Azure AD Directory Audit"` | Not confirmed in the tables I read; `metadata.log_type` is the documented ingestion label | rule uses `log_type` instead |

## Bypass research
Cited rows only. Nothing here is a measured result.
| bypass | technique | source URL | telemetry OK | noise | decision | reason |
|---|---|---|---|---|---|---|
| Registration from a different IP / UA | T1098.005 | https://www.huntress.com/blog/device-code-phishing-m365-registrations | yes | n/a | covered | Join on user GUID; IPs are outcome only. |
| Rename device or change the build | T1098.005 | https://github.com/dirkjanm/ROADtools/blob/792708365789be4e6f58db65c3f90701159fd0ea/roadlib/roadtools/roadlib/deviceauth.py | yes | n/a | covered | Not used. |
| GUID case differs between parsers | n/a | parser docs | yes | n/a | covered | `strings.to_lower` on both legs. |
| Label key spelled `AuthenticationProtocol` vs `authenticationProtocol` | n/a | https://cloud.google.com/chronicle/docs/ingestion/default-parsers/azure-ad | yes | n/a | covered | Doc shows both spellings as label sources; key regex is nocase. |
| Session captured another way (AiTM), then register | T1098.005 | https://github.com/elastic/detection-rules/blob/main/rules/integrations/azure/persistence_entra_id_device_registration_to_prt_chain.toml | yes | unknown | known gap | No device-code label. |
| Registration more than 60 minutes after redemption | T1098.005 | https://www.huntress.com/blog/device-code-phishing-m365-registrations | yes | n/a | known gap | Fixture `near_miss_registration_90_minutes_later`. |
| Only a failed / interrupted device-code row | T1528 | https://www.huntress.com/blog/device-code-phishing-m365-registrations | yes | n/a | known gap | Needs ALLOW. Fixture `near_miss_device_code_blocked`. |
| Registration logged as `Add device` | T1098.005 | https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities | yes | unknown | known gap | Only `Register device`. |

## Overlap and relation to existing rules
- **DAC-MDE-0131 (#169)** and **DAC-ENTRA-0041 (#170)**: same logic, other platforms. Not duplicates.
- No existing `google_secops` query covers Entra device-code or device registration.
- Microsoft Defender XDR built-ins cover the same incident in Defender-connected tenants (see DAC-MDE-0131 REVIEW).

## Unverified
- **Label key name** for `authenticationProtocol` (doc shows only `authenticationProtocol_label` / `AuthenticationProtocol_label` as intermediate tokens). Matched by case-insensitive regex on the key.
- **Key/value tie inside a repeated label list.** The rule matches "some key is authenticationProtocol" and "some value is deviceCode" in the same container, not provably the same entry. Low risk because `deviceCode` is a specific value, but not exact.
- **Repeated `security_result`.** The parser may emit more than one `security_result`; the rule treats them as "any".
- **`security_result.action` value for errorCode 0 on sign-ins** (doc says `0 → action` without naming the enum). Assumed `ALLOW`.
- **`AZURE_AD` and NonInteractiveUserSignInLogs**: the doc lists the category for Event Hub ingestion; whether device-code rows appear there is not shown.
- **`target.user.product_object_id` on sign-ins could be overwritten** by `properties.targetResources.0.id` or `servicePrincipalId`; for user sign-ins those should be empty, not confirmed on real UDM.
- **Strict 60-minute bound.** `match ... over 1h` is a hop window; the rule does not add an explicit seconds-difference check, so a pair slightly over 60 minutes apart may or may not match depending on window alignment.
- **Rule compiles.** Not compiled in a SecOps tenant. Syntax follows the expressions page (map/label access, nocase, `strings.to_lower` placeholders), but the OR of repeated-field key/value pairs and the two function-to-placeholder assignments to one placeholder are not checked by a compiler.
- **Alert volume and FP rate.** Nothing was run.

## Open question for Debarshi
- Keep the rule under `detections/splunk/cloud/entra/` (current) or start a `detections/google_secops/` folder for hand-written SecOps rules? Moving it may need a check in the site's `compile-catalog.py`.

## Tests / fixtures
Synthetic UDM-shaped fixtures under `tests/cases/DAC-ENTRA-0042/` (field placement from the parser docs, not real UDM; documentation-range IPs, example.com users, made-up GUIDs). No SecOps tenant and no YARA-L runner, so nothing was run in SecOps. A throwaway Python mirror of the rule logic (filters, lowercased GUID join, 0 to 3600 s) gave:

| Fixture | Expect | Python mirror |
|---|---|---|
| malicious_device_code_label_in_detection_fields_then_register (upper-case GUID on audit) | alert | alert, match |
| malicious_device_code_label_in_additional_fields_lowercase_key | alert | alert, match |
| benign_register_device_without_device_code | no | no, match |
| near_miss_registration_90_minutes_later | no | no, match |
| near_miss_registration_by_different_user | no | no, match |
| near_miss_device_code_blocked (known recall gap) | no | no, match |

CI validate: see PR checks. UNTESTED in Google SecOps.

## Ponytail findings
| # | Finding | Failing input | Fix |
|---|---|---|---|
| 1 | UPN join is ambiguous | Audit `principal.user.userid` holding a GUID while sign-in holds a UPN | Join on `product_object_id` on both sides |
| 2 | `principal.user.product_object_id` on sign-ins is the appId, not the user | Joining principal-to-principal would join app to user | Sign-in side reads `target.user.product_object_id` |
| 3 | Label key case varies in the parser doc | Key `AuthenticationProtocol` | Regex key match with nocase |
| 4 | Label may be in either container | Protocol in `additional.fields` only | OR across both containers (fixture) |
| 5 | GUID case drift | Upper-case audit GUID | `strings.to_lower` both legs (fixture) |
| 6 | Empty IDs join | App-initiated registration with no user | `$user_guid != ""` |

## Reviewer status
- pending human approval
