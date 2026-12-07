# REVIEW: DAC-MDE-0134 — Rogue RMM enrolment: ManageEngine Endpoint Central agent MSI installed by a shell command that also downloaded it

## Attribution
Clean-room behavioural rule written from public sources opened on 7 Dec 2026 (IST) for the Weekly Threat Intel Digest (30 Nov to 7 Dec 2026) gap analysis. No query text copied from any source; nothing from detections.ai; no employer or client data.
- https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-02-Disk-image-uses-Side-Loading-and-Steganography-for-XiSe-RAT-leading-to-an-RMM-Agent.txt
- https://www.manageengine.com/products/desktop-central/help/device-onboarding/silent-agent-installation.html
- https://www.manageengine.com/desktop-management-msp/agent-silent-installation.html
- https://www.manageengine.com/products/desktop-central/cloud/scripts/agentinstallation.txt
- https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table
- https://attack.mitre.org/techniques/T1219/
- https://attack.mitre.org/techniques/T1105/
- ATT&CK check: ATT&CK enterprise STIX collection x_mitre_version 20.1 (modified 2026-11-05), local copy /workspace/ti-gskill-dec6/attack.json; none of the IDs used is revoked or deprecated (T1574.002 is revoked, so T1574.001 is used).

## As-is
New rule. `rg -i 'UEMSAgent|ManageEngine|DesktopCentral|AdventNet'` over `detections/` on main returns nothing. DAC-MDE-0066 (RMM process creation) and DAC-CS-0233 (new RMM binary written, run, then outbound) list AnyDesk/ScreenConnect/TeamViewer/etc. and not ManageEngine; and an attacker-enrolled agent is a sanctioned product in many estates, so name-based RMM rules would be allowlisted.
- Platform: Defender XDR advanced hunting (KQL), sourcetype tag `mde:advanced_hunting` (same as DAC-MDE-0125).
- ATT&CK: T1219 (https://attack.mitre.org/techniques/T1219/), T1105 (https://attack.mitre.org/techniques/T1105/)

## After
New rule `DAC-MDE-0134`: ManageEngine agent MSI installed from a one-liner that downloaded it (XiSe rogue RMM enrolment). Severity high. Status experimental, `telemetry_validated: false`.

```kql
let Lookback = 1d;
DeviceProcessEvents
| where Timestamp > ago(Lookback)
| where FileName =~ "msiexec.exe"
// UEMSAgent.msi (current builds) or DesktopCentralAgent.msi (builds below 10.1.2220.1), per ManageEngine's silent-install pages
| where ProcessCommandLine matches regex @"(?i)(uemsagent|desktopcentralagent)\.msi"
| where InitiatingProcessFileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe")
// The same shell line also downloads something
| where InitiatingProcessCommandLine matches regex @"(?i)(\bcurl(\.exe)?\s|\bwget(\.exe)?\s|\bbitsadmin(\.exe)?\s|invoke-webrequest|\biwr\s|invoke-restmethod|\birm\s|downloadfile|start-bitstransfer)"
| project Timestamp, DeviceId, DeviceName, AccountName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessParentFileName
```

## Telemetry gate
Every column used is listed on the Microsoft Learn schema page cited in `references` (DeviceProcessEvents / DeviceFileEvents / DeviceImageLoadEvents, pages saved 6 Dec 2026 and re-read for this rule). Fields: `Timestamp`, `DeviceId`, `DeviceName`, `AccountName`, `FileName`, `ProcessCommandLine`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `InitiatingProcessParentFileName`.
No Splunk version: no attack_data payload for this behaviour was identified, and the standing rule is Splunk only on a real payload. No new sourcetype; `config/sourcetype_map.yaml` untouched.

## Bypass research
| bypass | technique | source URL | telemetry OK | noise | decision | reason |
|---|---|---|---|---|---|---|
| Download in one shell, install in a later one (msiexec parent line has no download tool) | T1105 | https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-02-Disk-image-uses-Side-Loading-and-Steganography-for-XiSe-RAT-leading-to-an-RMM-Agent.txt | yes | n/a | known gap | Would need a file-origin join (DeviceFileEvents FileOriginUrl) — not cited for this campaign; follow-up. |
| Install with the agent EXE (<RemoteOffice_agent>.exe /silent) instead of the MSI | T1219 | https://www.manageengine.com/products/desktop-central/help/device-onboarding/silent-agent-installation.html | yes | n/a | known gap | Vendor-documented method; no attacker use cited, so not added. |
| Rename UEMSAgent.msi | T1036.005 | https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-02-Disk-image-uses-Side-Loading-and-Steganography-for-XiSe-RAT-leading-to-an-RMM-Agent.txt | yes | n/a | known gap | Unit 42 says the MSI is unmodified; renaming is possible but not cited. |
| Other legitimate RMM agents enrolled to attacker consoles | T1219 | https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-02-Disk-image-uses-Side-Loading-and-Steganography-for-XiSe-RAT-leading-to-an-RMM-Agent.txt | yes | n/a | out of scope | One product per rule; listed in GAP_ANALYSIS.md. |

## False positives (checked before implementing)
- An administrator one-liner that downloads the agent zip from the organisation's own Endpoint Central server and installs it. Compare the URL host in the parent command line with your server.
- Not documented as a vendor method: ManageEngine's pages show extract-then-msiexec, share copy (SCCM script) and GPO. Rates not measured.

## Unverified ideas / open questions
- Exact curl URL form in the XiSe line (Unit 42 defangs it); the rule needs only the tool name.
- Whether a msiexec client process started by cmd.exe carries the full /i path in ProcessCommandLine in all cases (expected from Learn's description, not sample-verified).

## Tests / fixtures
- `tests/cases/DAC-MDE-0134/`: `malicious_cmd_curl_tar_msiexec_uemsagent.json` (malicious, expect_alert true), `benign_sccm_script_copy_then_install.json` (benign, expect_alert false), `near_miss_curl_then_other_msi.json` (near_miss, expect_alert false)
- Status: synthetic, not run (no KQL runner in this repo). CI `validate` checks schema, IDs, sourcetypes and coverage only; it does not execute detections.

## Ponytail findings
- Documented SCCM script: `start /wait msiexec /i UEMSAgent.msi TRANSFORMS=... /qn` after `copy \\share\...` → failing input: parent cmd line has copy, no download tool → fix: download-tool regex required on the parent line
- `curl` inside a word such as `securlauncher` in the parent line → failing input: `cmd /c securlauncher.exe & msiexec /i UEMSAgent.msi` → fix: word boundary plus trailing whitespace on each tool name

## Reviewer status
- Pending Detection Reviewer and Debarshi's approval. Not merged, not deployed.
