# REVIEW - DAC-MDE-0131 Entra: device-code sign-in followed by a device registration by the same user within 60 minutes

## Attribution
Clean-room behavioural rule written from public sources opened on 4 Dec 2026 (IST). No query text was copied. Elastic's public rule was read only to see which behaviours others sequence, and uses a different tool, fields and logic.
- Huntress, "M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations", published 3 Dec 2026: https://www.huntress.com/blog/device-code-phishing-m365-registrations
  - Chain: victim approves a device-code prompt for the Microsoft Authentication Broker; "The threat actor immediately redeemed that token, targeting the device registration service"; "Once the rogue device was registered, the threat actor immediately leveraged that new primary refresh token and logged into Azure Active Directory and Microsoft Office, accessing additional resources such as OneDrive, SharePoint, or Exchange."
  - The redemption "move[s] to a new IP address, new location (Poland) and an automated user-agent (python-requests)". This is why the rule joins on user and not on IP.
  - "Password resets alone do not remove the threat actor's access; the rogue device must be deleted."
  - Hunt advice: search sign-in logs (interactive and non-interactive) for device-code authentications, and audit logs for rogue registrations.
  - Huntress names no actor. It says only that the chain matches what Microsoft documented for Storm-2372 (Feb 2025).
- ROADtools source, commit 7927083 (20 Nov 2026), `roadlib/roadtools/roadlib/deviceauth.py`: https://github.com/dirkjanm/ROADtools/blob/792708365789be4e6f58db65c3f90701159fd0ea/roadlib/roadtools/roadlib/deviceauth.py
  - Authentication client `29d9ed98-a469-4536-ade2-f981bc1d605e` (Microsoft Authentication Broker); default name `DESKTOP-` + 8 chars of A-Z0-9; default `os_version = "10.0.19041.928"`; registration user agent `Dsreg/10.0 (Windows {os_version})`. Name and build can be changed (`roadtx device -n`, `--os-version`), which is why the rule does not key on them.
- Microsoft Learn schemas:
  - SigninLogs: https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs . `AuthenticationProtocol`: "The possible values are: none, oAuth2, ropc, wsFederation, saml20, deviceCode." `ResultType`: "0 indicates success". `UserId`: "The identifier of the user."
  - AADNonInteractiveUserSignInLogs: https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadnoninteractiveusersigninlogs . `AuthenticationProtocol` lists the same values plus `unknownFutureValue`.
  - AuditLogs: https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs . Columns used: `OperationName`, `Result` (success, failure, timeout, unknownFutureValue), `InitiatedBy` (dynamic), `TargetResources` (dynamic).
  - Entra audit activity reference: https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities . `Register device` is listed under the Device Registration Service.
  - KQL `union isfuzzy` and `join` flavours: https://learn.microsoft.com/en-us/kusto/query/union-operator , https://learn.microsoft.com/en-us/kusto/query/join-operator
- ATT&CK pages opened 4 Dec 2026: T1528 Steal Application Access Token (Credential Access; last modified 12 May 2026), https://attack.mitre.org/techniques/T1528/ ; T1098.005 Account Manipulation: Device Registration (Persistence and Privilege Escalation; last modified 4 Nov 2026), https://attack.mitre.org/techniques/T1098/005/ . Both exist and match the mapping. The live T1098.005 page also lists Privilege Escalation; the rule lists `persistence` only, as DAC-MDE-0084 does, because tactic labels are on hold (DE-3, PR #157).
- Raw-log shape check (not copied into the rule): Splunk attack_data (master 282ddc7), `T1098.005/azure_ad_suspicious_device_registration` (Register device rows) and `T1528/device_code_authentication` (one `deviceCode` row), both sourcetype `azure:monitor:aad`: https://github.com/splunk/attack_data/tree/master/datasets/attack_techniques/T1098.005/azure_ad_suspicious_device_registration , https://github.com/splunk/attack_data/tree/master/datasets/attack_techniques/T1528/device_code_authentication
- Telemetry Researcher notes, `/workspace/threatintel-2026-12-04/TELEMETRY_COVERAGE.md` (4 Dec 2026), reconciled below.

## As-is
New rule. Searched `detections/` on main (e28e3c5) for `deviceCode`, `authenticationProtocol`, `Register device`, `Add device`, roadtx, ROADtools, PRT, T1528, T1098.005 and T1566. Nothing detects the device-code flow, and nothing joins a sign-in to a device registration. Nearest rules are in the overlap section.

## After
New defender (Sentinel / Log Analytics KQL) rule DAC-MDE-0131, `detections/defender/DAC-MDE-0131-device-code-sign-in-then-device-registration-same-user.yml`. ID is the next free in the MDE series (highest on main and in every remote branch is 0130; no 0131 in git history).

Logic: successful `AuthenticationProtocol =~ "deviceCode"` rows from `SigninLogs` or `AADNonInteractiveUserSignInLogs`, joined on `UserId` to a successful `AuditLogs` `Register device` whose `InitiatedBy.user.id` matches, where the registration is 0 to 60 minutes after the sign-in. One output row per registration, with `IpChanged` (context only), the device-code IPs, apps, user agents and countries. The Microsoft Authentication Broker `AppId` filter is a commented line (tuning, not required).

## Telemetry: reconciliation with Telemetry Researcher
| Point | Telemetry Researcher | My Learn check | Result |
|---|---|---|---|
| `AuthenticationProtocol` and `deviceCode` on both sign-in tables | Yes, official values include `deviceCode` | Yes, both pages list `deviceCode` | agree |
| Graph v1.0 `signIn` lacks `authenticationProtocol`, `userAgent` | Yes; use the Azure Monitor tables | Same: the v1.0 `signIn` page I opened lists neither | agree, rule uses Azure Monitor tables |
| `ResultType` 0 is success; `AADSTS50199` is `CmsiInterrupt` | Yes | SigninLogs page says 0 is success. The non-interactive page only says "can be Success or Failure" | agree, with the non-interactive wording noted below |
| `Register device` audit activity | Category `Device`; Graph `directoryAudit` fields | Listed under Device Registration Service in the activity reference | agree |
| Device `modifiedProperties` names (`DeviceOSVersion` etc.) | Not documented by Microsoft; do not treat as confirmed | Same; the sample on detection.wiki is secondary | agree, rule does not use them |
| Hardware-ID absence | Not in sign-in `deviceDetail` or audit schemas; only the Graph `device` object `physicalIds` | Same | agree, the rule does not test it (out of scope) |
| `OriginalTransferMethod`, `IncomingTokenType` values | Not enumerated on Learn | Same | agree, not used |
| Entra sourcetypes on the allowlist | `azure:monitor:aad` and Defender sourcetypes are not on `config/sourcetype_map.yaml` | Same. The 40 `DAC-ENTRA-*` rules use `azure:monitor:aad` and pass CI; the validator only enforces Windows sourcetypes | agree; allowlist untouched, rule uses `sentinel:*` strings like DAC-MDE-0084 |
| Whether Entra logs are ingested and validated in this tenant | Unknown | Unknown | open |

## Bypass research
Cited rows only. Nothing here is a measured result.
| bypass | technique | source URL | telemetry OK | noise | decision | reason |
|---|---|---|---|---|---|---|
| Registration from a different IP or user agent than the phished sign-in | T1098.005 | https://www.huntress.com/blog/device-code-phishing-m365-registrations | yes | n/a | covered | The join is on user, not IP; `IpChanged` is context only. |
| Rename the device or change the reported build | T1098.005 | https://github.com/dirkjanm/ROADtools/blob/792708365789be4e6f58db65c3f90701159fd0ea/roadlib/roadtools/roadlib/deviceauth.py | yes | n/a | covered | Name, build and user agent are not used. Huntress itself saw `DESKTOP-`, `Device-`, `GraphSpy-Device` names and builds 19045.2006, 19045.0 and 26100. |
| Capture the session another way (adversary-in-the-middle kit) and register a device, with no device-code sign-in | T1098.005 | https://github.com/elastic/detection-rules/blob/main/rules/integrations/azure/persistence_entra_id_device_registration_to_prt_chain.toml | yes | unknown | known gap | `AuthenticationProtocol` is not `deviceCode`, so this rule does not fire. Elastic sequences Broker refresh-token sign-in, `Register device` and PRT use for that case. |
| Register the device more than 60 minutes after the token is redeemed | T1098.005 | https://www.huntress.com/blog/device-code-phishing-m365-registrations | yes | n/a | known gap | Huntress says "immediately redeemed" and shows a Defender incident about 5 minutes after registration, but gives no maximum delay. 60 minutes is the approved starting point. |
| Only an interrupt or non-success device-code row is logged (for example AADSTS50199) | T1528 | https://www.huntress.com/blog/device-code-phishing-m365-registrations | yes | n/a | known gap | The rule needs a `ResultType` 0 `deviceCode` row. Huntress shows `AADSTS50199` on the first two interactive sign-ins and says it also saw a successful sign-in on most accounts, but does not say which protocol value that row carried. Fixture `near_miss_device_code_failed_interrupt_row_only`. |
| Registration logged as `Add device` (Core Directory) instead of `Register device` | T1098.005 | https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities | yes | unknown | known gap | Both activities exist in the reference. The public attack_data rows for this tooling pattern use `Register device`, so only that is matched. |
| Defender XDR contains the account first (attack disruption) | T1528 | https://www.huntress.com/blog/device-code-phishing-m365-registrations | yes | n/a | not a bypass | Containment does not remove the log rows; this rule still alerts. |

## Overlap and relation to existing rules
- **Microsoft Defender XDR built-ins.** Huntress reports Defender raised "User session compromised by device code phishing (attack disruption)" at high severity on 25 of the 47 victims in the 36 orgs that had Defender connected, and every incident included "Suspicious Entra device join or registration"; some also had "Suspicious Entra device join or registration using an uncommon user agent" and "Possible use of a stolen session cookie". This rule overlaps those on the same incident. Its value is in tenants without Defender XDR or Entra ID Protection coverage, for a rule you own and can tune, and for a sequence that does not depend on Microsoft's classifier. It does not replace them.
- **DAC-MDE-0084** (admin reset of security info, then `Register device` or auth-method registration within 24h): shares the `Register device` leg and the `InitiatedBy.user.id` key. Different trigger; both can fire on one incident. No change needed.
- **DAC-MDE-0088** (one `SigninLogs` SessionId from 2 or more countries and ASNs within 1h): complementary. It may catch the proxy-to-Poland pivot only if the SessionId carries across the redemption, and it reads `SigninLogs` only. Unverified.
- **DAC-ENTRA-0029** (Splunk, `azure:monitor:aad`): titled "device registration for privileged user from unusual location", but its query only lists registration events with no privilege or location logic. Different platform and different logic. Not touched, not retired.
- **DAC-MDE-0087 and DAC-MDE-0086**: generic follow-on (auth-method change then new-country sign-in; mailbox read then hiding rule). No duplication.

## Unverified
- **Whether `AuthenticationProtocol` is populated with `deviceCode` on the rows that matter.** Learn lists the value on both tables. The only real row I saw is one interactive `SignInLogs` row in a 2023 TokenTactics dataset (not the Broker app), and in that dataset the follow-on rows carry `none`. I have no row from this campaign, and Huntress does not say which table or row carries the protocol. The rule queries both tables for this reason.
- **`InitiatedBy.user.id` for `Register device`.** Shape in public samples: a GUID string under `InitiatedBy.user.id`, with `userPrincipalName` and `ipAddress` beside it. In the attack_data rows the GUID equals the one inside `AdditionalDetails` "Successfully joined device using account type: User with identifier: <GUID>", which supports it being the user object ID. That it equals `SigninLogs.UserId` is assumed: Learn describes `UserId` only as "The identifier of the user". If a registration is app-initiated, `InitiatedBy.user` is absent and the row is dropped by `isnotempty(UserId)`.
- **Non-interactive `ResultType`.** The AADNonInteractiveUserSignInLogs page describes it only as "Success or Failure"; `"0"` is assumed from the SigninLogs page.
- **Whether the tenant sends both sign-in categories and `AuditLogs` to the workspace.** `union isfuzzy=true` tolerates a missing table (Learn: resolution failure becomes a warning), but then that leg is silently empty.
- **Clock skew between tables.** The query requires the registration to be at or after the sign-in. If the two tables stamp the pair slightly out of order, the rule misses it. Not measured; no slack added because the spec says "followed by".
- **`TargetResources[0].displayName` as the device name.** Present in public samples; one secondary sample shows it redacted. It is output context only.
- **Whether Huntress's successful device-code rows used the Broker `AppId`.** The page says the sign-ins came "via the Microsoft Authentication Broker application"; the AppId tightener is left commented because this is not confirmed on real rows.
- **`Category` on AuditLogs.** Learn says "Audit is the only supported value", while public samples show `Device`. The rule does not filter on `Category` (DAC-MDE-0084 filters `Category != "ProvisioningManagement"`).
- **Alert volume and false-positive rate** for any tenant. Nothing was run.

## Tests / fixtures
Synthetic fixtures under `tests/cases/DAC-MDE-0131/` (synthetic, not run; documentation-range IPs, example.com users, made-up GUIDs). No KQL runner in this repo; a throwaway Python mirror of the logic (sign-in, then registration by the same UserId within 60 minutes, `ResultType` 0) was applied to the events.

| Fixture | Expect alert | Python mirror | Result |
|---|---|---|---|
| malicious_device_code_then_register_new_ip | yes (IpChanged true) | alert | match |
| malicious_interactive_device_code_same_ip_then_register | yes (IpChanged false) | alert | match |
| benign_register_device_without_device_code | no | no alert | match |
| near_miss_registration_90_minutes_later | no | no alert | match |
| near_miss_registration_by_different_user | no | no alert | match |
| near_miss_device_code_failed_interrupt_row_only | no (known recall gap) | no alert | match |

CI validate: see PR checks. Not run in Sentinel. UNTESTED against live-tenant data.

## Ponytail findings
| # | Finding | Failing input | Fix |
|---|---|---|---|
| 1 | Joining on IP misses the real chain | Phished sign-in from 198.51.100.10, registration from 203.0.113.50 (Huntress: IP changes to a new country) | Join on `UserId`; `IpChanged` kept as context |
| 2 | Several device-code rows before one registration would multiply alert rows | User has 3 device-code rows in 20 minutes, then one registration: 3 joined rows | `summarize ... by RegisterTime, UserId, RegisterIP, DeviceName` with sets of the device-code attributes |
| 3 | Interrupted or failed device-code attempts raise alerts for users who only started the flow | `deviceCode` row with ResultType 50199, then a normal registration | `tostring(ResultType) == "0"`. Cost: a known recall gap, fixture `near_miss_device_code_failed_interrupt_row_only` |
| 4 | Empty IDs join to each other | Sign-in row with empty `UserId` and a registration with no `InitiatedBy.user` | `isnotempty(UserId)` on both legs |
| 5 | Case or enum drift in the protocol value | `DeviceCode` vs `deviceCode` | `=~` comparison |
| 6 | A workspace missing the non-interactive table makes the whole query fail | AADNonInteractiveUserSignInLogs not ingested | `union isfuzzy=true` (warning instead of failure) |
| 7 | Default `join` flavour is `innerunique`, which drops duplicate left keys | Two registrations by one user against the same sign-in side | `kind=inner` |
| 8 | Sign-ins just before the audit window start would be missed | Sign-in at T-30m, registration at T+5m, with a 1-day audit lookback | Sign-in lookback is `Lookback + Window` |
| 9 | Registration logged slightly before the matching sign-in row | Registration 5s before the sign-in timestamp | Not fixed (spec: "followed by"); listed under Unverified |

## Reviewer status
- pending human approval
