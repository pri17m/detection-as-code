# REVIEW - DAC-ENTRA-0041 Entra (Splunk): device-code sign-in followed by Register device by the same user within 60 minutes

Splunk companion of DAC-MDE-0131 (PR #169). Same logic, written for the raw `azure:monitor:aad` events.

## Attack plane
Identity (Entra ID). There is no endpoint visibility of the rogue device. The attacker registers it from their own machine or a script (ROADtools / roadtx), so no EDR sensor in the victim estate ever sees it. The only record is the Entra sign-in and audit logs, which is what this rule reads.

## Attribution
Clean-room. No query text was copied. Sources opened on 4 Dec 2026 (IST):
- Huntress, "M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations" (3 Dec 2026): https://www.huntress.com/blog/device-code-phishing-m365-registrations . The actor "immediately redeemed that token, targeting the device registration service"; the redemption moves "to a new IP address, new location (Poland) and an automated user-agent (python-requests)"; "Password resets alone do not remove the threat actor's access; the rogue device must be deleted."
- ROADtools `deviceauth.py` at commit 7927083: https://github.com/dirkjanm/ROADtools/blob/792708365789be4e6f58db65c3f90701159fd0ea/roadlib/roadtools/roadlib/deviceauth.py . Broker client `29d9ed98-a469-4536-ade2-f981bc1d605e`; default name `DESKTOP-` + 8 chars; registration user agent `Dsreg/10.0 (Windows {os_version})`. Name, build and UA are attacker-controlled, so the rule does not key on them.
- Raw payloads (field names only), splunk/attack_data master, both sourcetype `azure:monitor:aad`:
  - T1528 `device_code_authentication/azure-audit.log` (16 events, one `deviceCode` row): https://github.com/splunk/attack_data/tree/master/datasets/attack_techniques/T1528/device_code_authentication
  - T1098.005 `azure_ad_suspicious_device_registration.log` (10 `Register device` events): https://github.com/splunk/attack_data/tree/master/datasets/attack_techniques/T1098.005/azure_ad_suspicious_device_registration
- Splunk Add-on for Microsoft Cloud Services sourcetypes (one `azure:monitor:aad` sourcetype covers SignInLogs, NonInteractiveUserSignInLogs and AuditLogs from Event Hub): https://splunk.github.io/splunk-add-on-for-microsoft-cloud-services/Sourcetypes/
- Microsoft Learn: SigninLogs `AuthenticationProtocol` values include `deviceCode` (https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs); `Register device` listed under Device Registration Service (https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities).
- ATT&CK: T1528 (https://attack.mitre.org/techniques/T1528/), T1098.005 (https://attack.mitre.org/techniques/T1098/005/). Tactics as DAC-MDE-0131: `credential-access`, `persistence` (Privilege Escalation for T1098.005 left off while tactic labels are on hold, DE-3 / PR #157).
- Telemetry Researcher notes, `/workspace/threatintel-2026-12-04/DEVICECODE_SPLUNK_SECOPS_FIELDS.md` (4 Dec 2026), reconciled below.

## As-is
New rule. On main (e28e3c5), `detections/splunk/` has no `authenticationProtocol` / `deviceCode` logic and no rule joining a sign-in to a registration. DAC-ENTRA-0029 lists `Register device`-type events only (see Overlap). Highest Splunk Entra ID on main and on all remote branches is DAC-ENTRA-0040, so this is 0041.

## After
`detections/splunk/cloud/entra/DAC-ENTRA-0041.yml`, sourcetype `azure:monitor:aad`, raw (non-CIM) field paths.

Logic:
1. Device-code leg: `category` in (`SignInLogs`, `NonInteractiveUserSignInLogs`), `properties.authenticationProtocol="deviceCode"`, `properties.status.errorCode=0`. User key `lower(properties.userId)`.
2. Registration leg: `category="AuditLogs"`, `operationName="Register device"`, `properties.result="success"`. User key `lower(properties.initiatedBy.user.id)`.
3. Sort by user GUID and time (device-code row first on a timestamp tie), `streamstats last(...) by user_guid` carries the latest device-code row forward, keep registrations 0 to 3600 s after it.
4. Output: one row per registration with UPN, device name, registration IP and UA, device-code time, IP, category, app, app ID, `ip_changed` (context only), minutes between.
The Broker `appId` filter is an SPL comment (tuning, not required).

Why `streamstats` and not `transaction` (the Telemetry Researcher's sketch): `transaction ... startswith endswith` closes on the first registration, so a second rogue device from the same token would not alert; it is also the more memory-hungry command. `streamstats last()` ignores the null values on registration rows, so every registration within 60 minutes of the latest device-code sign-in alerts. Tested: fixture `malicious_noninteractive_device_code_then_two_registrations` returns 2 rows.

## Telemetry: reconciliation with Telemetry Researcher
| Point | Telemetry Researcher | My check | Result |
|---|---|---|---|
| Sign-in fields `properties.authenticationProtocol=deviceCode`, `properties.status.errorCode=0`, `properties.userId` | Yes, from the T1528 payload | Same fields indexed in local Splunk 9.4.1; 1 of 16 events matches (SignInLogs, errorCode 0) | agree |
| Audit fields `operationName="Register device"`, `properties.result=success`, `properties.initiatedBy.user.id` | Yes, from the T1098.005 payload | Same; 10 of 10 events match, 3 distinct initiator GUIDs | agree |
| Join key | Lowercased GUID; CIM `user_id` is empty on audit events | Rule uses raw paths, `lower()` on both legs; fixture with an upper-case GUID on the registration still joins | agree |
| Non-interactive device-code rows | Unverified; filter on both categories | Same; dataset has none. Synthetic fixture only | agree, open |
| `o365:management:activity` | No device-code field; `Register device` export unconfirmed; skip | Not used | agree, skipped |
| `azure:monitor:aad` on `config/sourcetype_map.yaml` | Not on it; adding needs Debarshi's ask | Not on it; the 40 existing DAC-ENTRA rules use it and CI passes because the validator only enforces Windows sourcetypes | agree; allowlist NOT edited. Open question below |
| Correlation command | `transaction uid startswith/endswith maxspan=60m` | `streamstats` (reason above) | differ, by design |

## Bypass research
Cited rows only. Nothing here is a measured result.
| bypass | technique | source URL | telemetry OK | noise | decision | reason |
|---|---|---|---|---|---|---|
| Registration from a different IP / UA than the phished sign-in | T1098.005 | https://www.huntress.com/blog/device-code-phishing-m365-registrations | yes | n/a | covered | Join on user GUID; `ip_changed` is context. Fixture uses two IPs. |
| Rename device or change reported build | T1098.005 | https://github.com/dirkjanm/ROADtools/blob/792708365789be4e6f58db65c3f90701159fd0ea/roadlib/roadtools/roadlib/deviceauth.py | yes | n/a | covered | Name, build, UA not used. |
| Second (or more) registration from the same token | T1098.005 | https://www.huntress.com/blog/device-code-phishing-m365-registrations | yes | n/a | covered | `streamstats` keeps every registration in the window (tested, 2 rows). |
| GUID case differs between sign-in and audit | n/a | payload inspection | yes | n/a | covered | `lower()` on both legs (tested). |
| Session captured another way (AiTM), then register | T1098.005 | https://github.com/elastic/detection-rules/blob/main/rules/integrations/azure/persistence_entra_id_device_registration_to_prt_chain.toml | yes | unknown | known gap | No `deviceCode` row, rule does not fire. |
| Registration more than 60 minutes after redemption | T1098.005 | https://www.huntress.com/blog/device-code-phishing-m365-registrations | yes | n/a | known gap | Huntress gives no maximum delay. Fixture `near_miss_registration_90_minutes_later`. |
| Only a non-success device-code row (e.g. 50199) | T1528 | https://www.huntress.com/blog/device-code-phishing-m365-registrations | yes | n/a | known gap | Needs errorCode 0. Fixture `near_miss_device_code_interrupt_only`. |
| Registration logged as `Add device` (Core Directory) | T1098.005 | https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities | yes | unknown | known gap | Only `Register device` matched, as in the attack_data rows. |

## Overlap and relation to existing rules
- **DAC-MDE-0131 (PR #169)**: same logic on Sentinel / Log Analytics. Parallel rule for a different platform, not a duplicate.
- **DAC-ENTRA-0029** (Splunk, `azure:monitor:aad`, "device registration for privileged user from unusual location"): its query lists registration events with no privilege, location or sign-in logic. Shares the registration leg; different trigger. Not touched.
- **Existing DAC-ENTRA field names (finding, not fixed here)**: several existing DAC-ENTRA rules filter on names such as `Category` and `Status.errorCode`, which do not match the raw `category` / `properties.status.errorCode` paths in the attack_data payloads. Worth a separate check; out of scope for this PR.
- **Microsoft Defender XDR built-ins** ("Suspicious Entra device join or registration", "User session compromised by device code phishing"): Huntress reports these on many victims. This rule is for Splunk-first tenants and for a sequence you own and can tune.

## Unverified
- **Device-code rows in `NonInteractiveUserSignInLogs`.** Both categories are queried; the dataset has only an interactive one.
- **`properties.initiatedBy.user.id` equals `properties.userId` for the same person.** Both are GUIDs in the payloads, but the two datasets are different users and tenants, so the equality was never observed on one real pair.
- **Clock skew** between sign-in and audit streams; registration must be at or after the device-code row. No slack added.
- **App-initiated registrations** (no `initiatedBy.user`) are dropped by the null filter.
- **Whether Huntress's successful device-code rows used the Broker `appId`.** Tightener left as a comment.
- **Field extraction in production.** My local instance uses `KV_MODE = json` for `azure:monitor:aad`; the add-on's own props were not installed. Dotted paths match the existing Splunk security_content detections, but not checked on a production add-on install.
- **Alert volume and FP rate** for any tenant. Nothing was run on live data.

## Open question for Debarshi
- `azure:monitor:aad` is not on `config/sourcetype_map.yaml`. It was left untouched on purpose. Do you want it added (one line, separate change)?

## Tests / fixtures
Synthetic fixtures under `tests/cases/DAC-ENTRA-0041/` (raw `azure:monitor:aad` shape, documentation-range IPs, example.com users, made-up GUIDs, `synthetic: true`). There is no Splunk runner in CI, so they are not run as repo tests. They were ingested once into a throwaway local Splunk 9.4.1 (build e3bdab203ac8) under host `synthetic_DAC-ENTRA-0041`, and the rule was run verbatim on 4 Dec 2026 (IST).

| Fixture | Expect | Observed |
|---|---|---|
| malicious_noninteractive_device_code_then_two_registrations | 2 rows (7.0 and 20.0 min, ip_changed true, upper-case GUID joined) | 2 rows, match |
| benign_register_device_without_device_code | 0 | 0, match |
| near_miss_registration_90_minutes_later | 0 | 0, match |
| near_miss_registration_by_different_user | 0 | 0, match |
| near_miss_device_code_interrupt_only | 0 (known recall gap) | 0, match |

Stage counts before the join on the synthetic host: 3 device-code rows (the 50199 row excluded), 6 registrations.

Real public data (attack_data, same instance, hosts `attack_data_devcode` / `attack_data_devreg`):
- Device-code leg alone: 1 row (`SignInLogs`, errorCode 0, appId `d3590ed6-...`); the other 15 sign-ins carry protocol `none` or a non-zero errorCode.
- Registration leg alone: 10 rows, 3 initiator GUIDs.
- Full rule: 0 rows. Expected: the two datasets are different tenants, users and years, so there is no real joined pair to test.

CI validate: see PR checks. UNTESTED against live-tenant data.

## Ponytail findings
| # | Finding | Failing input | Fix |
|---|---|---|---|
| 1 | `transaction` closes on the first registration | One device-code sign-in, two registrations 7 and 20 min later: 1 alert | `streamstats last() by user_guid`: 2 alerts (tested) |
| 2 | GUID case differs | Registration `initiatedBy.user.id` in upper case | `lower()` on both legs (tested) |
| 3 | CIM `user_id` empty on audit events | Join on `user_id` never matches | Raw paths `properties.userId` / `properties.initiatedBy.user.id` |
| 4 | Same-second sign-in and registration sort in the wrong order | Equal `_time` | `stage_order` tie-break, device-code first |
| 5 | Empty or literal "null" IDs join to each other | App-initiated registration | Drop null, empty and "null" `user_guid` |
| 6 | Interrupted device-code rows alert | errorCode 50199 then a registration | `properties.status.errorCode=0` (recall gap, fixture) |

## Reviewer status
- pending human approval
