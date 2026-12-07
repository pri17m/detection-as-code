# REVIEW: DAC-MDE-0133 — UAC bypass: dllhost.exe hosting an auto-elevating COM object (CMSTPLUA and similar) starts a process

## Attribution
Clean-room behavioural rule written from public sources opened on 7 Dec 2026 (IST) for the Weekly Threat Intel Digest (30 Nov to 7 Dec 2026) gap analysis. No query text copied from any source; nothing from detections.ai; no employer or client data.
- https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-02-Disk-image-uses-Side-Loading-and-Steganography-for-XiSe-RAT-leading-to-an-RMM-Agent.txt
- https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_uac_bypass_cmstp_com_object_access.yml
- https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table
- https://attack.mitre.org/techniques/T1548/002/
- ATT&CK check: ATT&CK enterprise STIX collection x_mitre_version 20.1 (modified 2026-11-05), local copy /workspace/ti-gskill-dec6/attack.json; none of the IDs used is revoked or deprecated (T1574.002 is revoked, so T1574.001 is used).

## As-is
New rule. `rg -i '3E5FC7F9|CMSTPLUA|cmluautil'` over `detections/` on main returns nothing; no platform covers COM-object UAC bypass. Splunk DAC-WIN-0363 and Defender DAC-MDE-0095 mention dllhost only as an excluded writer of root-CA registry keys.
- Platform: Defender XDR advanced hunting (KQL), sourcetype tag `mde:advanced_hunting` (same as DAC-MDE-0125).
- ATT&CK: T1548.002 (https://attack.mitre.org/techniques/T1548/002/)

## After
New rule `DAC-MDE-0133`: dllhost.exe hosting CMSTPLUA or another auto-elevating COM object starts a process (XiSe RAT UAC bypass). Severity high. Status experimental, `telemetry_validated: false`.

```kql
let Lookback = 1d;
// Auto-elevating COM objects used for UAC bypass. CLSID list from SigmaHQ rule 4b60e6f2-bf39-47b4-b4ea-398e33cfe253:
// cmstplua.dll, CMLUAUTIL, EditionUpgradeManagerObj.dll, colorui.dll, wscui.cpl
DeviceProcessEvents
| where Timestamp > ago(Lookback)
| where InitiatingProcessFileName =~ "dllhost.exe"
| where InitiatingProcessCommandLine matches regex @"(?i)/processid:\{(3e5fc7f9-9a51-4367-9063-a120244fbec7|3e000d72-a845-4cd9-bd83-80c07c3b881f|bd54c901-076b-434e-b6c7-17c531f4ab41|d2e7041b-2927-42fb-8e9f-7ce93b6dc937|e9495b87-d950-4ab5-87a5-ff6d70bf3e90)\}"
| project Timestamp, DeviceId, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, ProcessIntegrityLevel,
    InitiatingProcessCommandLine, InitiatingProcessParentFileName
```

## Telemetry gate
Every column used is listed on the Microsoft Learn schema page cited in `references` (DeviceProcessEvents / DeviceFileEvents / DeviceImageLoadEvents, pages saved 6 Dec 2026 and re-read for this rule). Fields: `Timestamp`, `DeviceId`, `DeviceName`, `AccountName`, `FileName`, `FolderPath`, `ProcessCommandLine`, `ProcessIntegrityLevel`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `InitiatingProcessParentFileName`.
No Splunk version: no attack_data payload for this behaviour was identified, and the standing rule is Splunk only on a real payload. No new sourcetype; `config/sourcetype_map.yaml` untouched.

## Bypass research
| bypass | technique | source URL | telemetry OK | noise | decision | reason |
|---|---|---|---|---|---|---|
| Other auto-elevating COM objects (CMLUAUTIL, EditionUpgradeManagerObj, colorui, wscui) | T1548.002 | https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_uac_bypass_cmstp_com_object_access.yml | yes | low | covered | All five Sigma CLSIDs are in the regex. |
| COM elevation moniker plus PEB masquerade as explorer.exe from inside the loader (Olympic RAT), CLSID not published | T1548.002 | https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-03-ClickFix-Activity-for-Olympic-RAT.txt | unknown | n/a | known gap | Unit 42 does not name the CLSID; cannot add without a source. |
| Elevated object does the work without starting a child process (e.g. file copy via the COM interface) | T1548.002 | https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_uac_bypass_cmstp_com_object_access.yml | no (no process event) | n/a | not detectable here | Needs file or registry events tied to dllhost; out of scope. |
| CMSTP.exe with a malicious .inf instead of the COM object | T1218.003 | https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_uac_bypass_cmstp_com_object_access.yml | yes | n/a | out of scope | Different procedure (Sigma tags T1218.003); separate rule if wanted. |

## False positives (checked before implementing)
- Legitimate Connection Manager (CMSTP) profile installs; SigmaHQ rates this 'unlikely in modern enterprise environments'. Rates not measured here.
- Windows UI components that legitimately use the listed COM objects (for example Color Management, Security and Maintenance) starting a child; not documented by a source I opened, so treat any hit as needing triage.

## Unverified ideas / open questions
- Defender ProcessIntegrityLevel value strings (Learn only describes the column); kept as a projected column, not a filter.
- Whether 32-bit SysWOW64\dllhost.exe launches are recorded with the same InitiatingProcessCommandLine; Unit 42 shows the SysWOW64 path and the rule does not filter on path.

## Tests / fixtures
- `tests/cases/DAC-MDE-0133/`: `malicious_cmstplua_dllhost_starts_public_exe.json` (malicious, expect_alert true), `benign_dllhost_thumbnail_surrogate_child.json` (benign, expect_alert false), `near_miss_clsid_in_other_parent.json` (near_miss, expect_alert false)
- Status: synthetic, not run (no KQL runner in this repo). CI `validate` checks schema, IDs, sourcetypes and coverage only; it does not execute detections.

## Ponytail findings
- Lower-case or spacing variants of the CLSID → failing input: `/processid:{3e5fc7f9-9a51-4367-9063-a120244fbec7}` → fix: case-insensitive regex
- dllhost.exe with an unrelated CLSID (normal COM surrogate traffic) → failing input: `dllhost.exe /Processid:{AB8902B4-09CA-4BB6-B78D-A8F59079A8D5}` (thumbnail cache) → fix: regex only matches the five listed CLSIDs

## Reviewer status
- Pending Detection Reviewer and Debarshi's approval. Not merged, not deployed.
