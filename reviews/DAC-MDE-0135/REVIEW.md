# REVIEW: DAC-MDE-0135 — Masquerade: msedge.exe or cookie_exporter.exe running from a staging folder, or msedge/svchost started with numeric-only watchdog arguments

## Attribution
Clean-room behavioural rule written from public sources opened on 7 Dec 2026 (IST) for the Weekly Threat Intel Digest (30 Nov to 7 Dec 2026) gap analysis. No query text copied from any source; nothing from detections.ai; no employer or client data.
- https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-02-Golden-Gh0st-RAT-and-DLL-Side-Loading-Activity.txt
- https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table
- https://attack.mitre.org/techniques/T1036/005/
- https://attack.mitre.org/techniques/T1574/001/
- ATT&CK check: ATT&CK enterprise STIX collection x_mitre_version 20.1 (modified 2026-11-05), local copy /workspace/ti-gskill-dec6/attack.json; none of the IDs used is revoked or deprecated (T1574.002 is revoked, so T1574.001 is used).

## As-is
New rule. `rg -i 'cookie_exporter|msedge\.dll'` over `detections/` on main returns nothing. Generic side-load rules exist on other platforms (CrowdStrike DAC-CS-0243 unsigned DLL beside an EXE in a user-writable path; DAC-CS-0128 and Splunk DAC-WIN-0083 need a .dll extension), but msedge.dll here is signed with an abused certificate (Unit 42), so the unsigned test misses it. Defender has DAC-MDE-0125 for MpClient.dll only.
- Platform: Defender XDR advanced hunting (KQL), sourcetype tag `mde:advanced_hunting` (same as DAC-MDE-0125).
- ATT&CK: T1036.005 (https://attack.mitre.org/techniques/T1036/005/), T1574.001 (https://attack.mitre.org/techniques/T1574/001/)

## After
New rule `DAC-MDE-0135`: msedge/cookie_exporter from a staging folder, or numeric-only msedge/svchost arguments (Golden Gh0st). Severity medium. Status experimental, `telemetry_validated: false`.

```kql
let Lookback = 1d;
let StagingFolder = @"(?i)^[a-z]:\\(users\\public\\|programdata\\|windows\\temp\\|users\\[^\\]+\\(desktop|documents|downloads|music|pictures|videos|appdata\\roaming|appdata\\local\\temp)\\)";
// Binary name followed by exactly two integers and nothing else, e.g. msedge.exe 100 4321, msedge.exe 200 0, svchost.exe 201 0
let NumericOnlyArgs = @"(?i)(msedge|svchost)(\.exe)?""?\s+\d+\s+\d+\s*$";
DeviceProcessEvents
| where Timestamp > ago(Lookback)
| where FileName in~ ("msedge.exe", "cookie_exporter.exe", "svchost.exe")
| extend Reason = case(
    FileName in~ ("msedge.exe", "cookie_exporter.exe") and FolderPath matches regex StagingFolder, "edge-binary-in-staging-folder",
    FileName =~ "msedge.exe" and ProcessCommandLine matches regex NumericOnlyArgs, "msedge-numeric-watchdog-args",
    FileName =~ "svchost.exe" and ProcessCommandLine matches regex NumericOnlyArgs and InitiatingProcessFileName !~ "services.exe", "svchost-numeric-args-non-services-parent",
    "")
| where isnotempty(Reason)
| project Timestamp, DeviceId, DeviceName, AccountName, Reason, FileName, FolderPath, ProcessCommandLine,
    InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine
```

## Telemetry gate
Every column used is listed on the Microsoft Learn schema page cited in `references` (DeviceProcessEvents / DeviceFileEvents / DeviceImageLoadEvents, pages saved 6 Dec 2026 and re-read for this rule). Fields: `Timestamp`, `DeviceId`, `DeviceName`, `AccountName`, `FileName`, `FolderPath`, `ProcessCommandLine`, `InitiatingProcessFileName`, `InitiatingProcessFolderPath`, `InitiatingProcessCommandLine`.
No Splunk version: no attack_data payload for this behaviour was identified, and the standing rule is Splunk only on a real payload. No new sourcetype; `config/sourcetype_map.yaml` untouched.

## Bypass research
| bypass | technique | source URL | telemetry OK | noise | decision | reason |
|---|---|---|---|---|---|---|
| Host binary renamed to something other than msedge.exe / cookie_exporter.exe | T1036.003 | https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-02-Golden-Gh0st-RAT-and-DLL-Side-Loading-Activity.txt | partly (ProcessVersionInfoOriginalFileName exists, value for cookie_exporter.exe unverified) | n/a | known gap | OriginalFileName value not confirmed from a source; not implemented. |
| Staging folder under AppData\Local (not Temp) | T1036.005 | https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-02-Golden-Gh0st-RAT-and-DLL-Side-Loading-Activity.txt | yes | medium | known gap | Per-user Edge channels may live under AppData\Local; excluding avoids noise. Unit 42 paths are Public and ProgramData. |
| Watchdog arguments changed to non-numeric | T1036.005 | https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-02-Golden-Gh0st-RAT-and-DLL-Side-Loading-Activity.txt | yes | n/a | known gap | Clause (a) still fires on the folder. |
| Same chain with QQMusicSvr.exe / QMWeiyun.exe hosts and .pea/.AK DLLs | T1574.001 | https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-02-Golden-Gh0st-RAT-and-DLL-Side-Loading-Activity.txt | yes | n/a | separate rule | Covered by DAC-MDE-0136 (non-DLL extension module beside its host). |

## False positives (checked before implementing)
- Portable or copied Edge builds run from Downloads or Desktop by a user or tester. Rates not measured.
- Clauses (b) and (c): no documented legitimate msedge.exe or svchost.exe launch with only two integer arguments was found; treat as unknown rather than zero.

## Unverified ideas / open questions
- ProcessVersionInfoOriginalFileName for cookie_exporter.exe and msedge.exe (would catch renames); not used.
- Full list of legitimate Edge install folders for Beta/Dev/Canary channels; clause (a) avoids them by not matching AppData\Local outside Temp.

## Tests / fixtures
- `tests/cases/DAC-MDE-0135/`: `malicious_renamed_cookie_exporter_in_programdata_with_watchdog.json` (malicious, expect_alert true), `benign_edge_from_program_files.json` (benign, expect_alert false), `near_miss_edge_canary_in_appdata_local.json` (near_miss, expect_alert false)
- Status: synthetic, not run (no KQL runner in this repo). CI `validate` checks schema, IDs, sourcetypes and coverage only; it does not execute detections.

## Ponytail findings
- svchost started by services.exe with -k (normal) → failing input: `svchost.exe -k netsvcs -p -s Schedule` → fix: clause (c) needs two integers only and a non-services parent
- msedge.exe 100 4321 from Program Files (path normal, args abnormal) → failing input: renamed binary copied back into the Edge folder → fix: clause (b) does not depend on path
- Real Edge renderer `msedge.exe --type=renderer ...` → failing input: Edge child processes → fix: numeric-only regex requires end of line after the two integers

## Reviewer status
- Pending Detection Reviewer and Debarshi's approval. Not merged, not deployed.
