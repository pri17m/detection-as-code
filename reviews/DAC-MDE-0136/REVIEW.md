# REVIEW: DAC-MDE-0136 — Side-loading: a module with a non-DLL extension is loaded from a user-writable folder by an EXE in the same folder

## Attribution
Clean-room behavioural rule written from public sources opened on 7 Dec 2026 (IST) for the Weekly Threat Intel Digest (30 Nov to 7 Dec 2026) gap analysis. No query text copied from any source; nothing from detections.ai; no employer or client data.
- https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-02-Golden-Gh0st-RAT-and-DLL-Side-Loading-Activity.txt
- https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceimageloadevents-table
- https://learn.microsoft.com/en-us/troubleshoot/windows-client/setup-upgrade-and-drivers/dynamic-link-library
- https://nodejs.org/api/addons.html
- https://docs.python.org/3/faq/windows.html#is-a-pyd-file-the-same-as-a-dll
- https://attack.mitre.org/techniques/T1574/001/
- https://attack.mitre.org/techniques/T1036/008/
- ATT&CK check: ATT&CK enterprise STIX collection x_mitre_version 20.1 (modified 2026-11-05), local copy /workspace/ti-gskill-dec6/attack.json; none of the IDs used is revoked or deprecated (T1574.002 is revoked, so T1574.001 is used).

## As-is
New rule. Defender has no generic side-load image-load rule (only DAC-MDE-0125 for MpClient.dll). CrowdStrike DAC-CS-0128 and Splunk DAC-WIN-0083 require the loaded file to end in .dll, so QW.AK and Music.pea are missed; DAC-CS-0243 needs the module unsigned.
- Platform: Defender XDR advanced hunting (KQL), sourcetype tag `mde:advanced_hunting` (same as DAC-MDE-0125).
- ATT&CK: T1574.001 (https://attack.mitre.org/techniques/T1574/001/), T1036.008 (https://attack.mitre.org/techniques/T1036/008/)

## After
New rule `DAC-MDE-0136`: module with a non-DLL extension loaded beside its host EXE in a user-writable folder (Golden Gh0st .AK/.pea). Severity medium. Status experimental, `telemetry_validated: false`.

```kql
let Lookback = 1d;
let UserWritable = @"(?i)^[a-z]:\\(users\\|programdata\\|windows\\temp\\)";
// Extensions documented as DLL forms: .dll/.ocx/.cpl/.drv (Microsoft Learn), .node (Node.js addons), .pyd (Python); .exe images are not DLL payloads
let DocumentedExt = dynamic([".dll", ".ocx", ".cpl", ".drv", ".node", ".pyd", ".exe"]);
// Folder of a path whether FolderPath holds the folder or the full file path
let DirOf = (folder: string, file: string) { tolower(trim_end(@"\\", iff(folder endswith file, substring(folder, 0, strlen(folder) - strlen(file)), folder))) };
DeviceImageLoadEvents
| where Timestamp > ago(Lookback)
| where FolderPath matches regex UserWritable
| extend Ext = tolower(extract(@"(\.[^.\\]+)$", 1, FileName))
| where Ext !in (DocumentedExt)
| extend ModuleDir = DirOf(FolderPath, FileName), HostDir = DirOf(InitiatingProcessFolderPath, InitiatingProcessFileName)
| where ModuleDir == HostDir
| summarize FirstSeen = min(Timestamp), Modules = make_set(FileName, 20)
    by DeviceId, DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessAccountName
```

## Telemetry gate
Every column used is listed on the Microsoft Learn schema page cited in `references` (DeviceProcessEvents / DeviceFileEvents / DeviceImageLoadEvents, pages saved 6 Dec 2026 and re-read for this rule). Fields: `Timestamp`, `DeviceId`, `DeviceName`, `FileName`, `FolderPath`, `InitiatingProcessFileName`, `InitiatingProcessFolderPath`, `InitiatingProcessCommandLine`, `InitiatingProcessAccountName`.
No Splunk version: no attack_data payload for this behaviour was identified, and the standing rule is Splunk only on a real payload. No new sourcetype; `config/sourcetype_map.yaml` untouched.

## Bypass research
| bypass | technique | source URL | telemetry OK | noise | decision | reason |
|---|---|---|---|---|---|---|
| Payload DLL with a normal .dll extension beside the host | T1574.001 | https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-02-Golden-Gh0st-RAT-and-DLL-Side-Loading-Activity.txt | yes | high (normal apps) | out of scope | Covered for unsigned modules by DAC-CS-0243 on CrowdStrike; a Defender .dll variant needs a signer field DeviceImageLoadEvents does not list. |
| Payload uses a documented extension (.ocx, .cpl, .node, .pyd) to blend in | T1036.008 | https://learn.microsoft.com/en-us/troubleshoot/windows-client/setup-upgrade-and-drivers/dynamic-link-library | yes | high | known gap | Excluding documented DLL forms is the noise tightener. |
| Payload loaded from a subfolder of the host's folder | T1574.001 | https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-02-Golden-Gh0st-RAT-and-DLL-Side-Loading-Activity.txt | yes | medium | known gap | Same-folder test is the tightener; Unit 42 kits are flat folders. |
| Files with no extension at all | T1036.008 | https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-02-Golden-Gh0st-RAT-and-DLL-Side-Loading-Activity.txt | yes | low | covered | Empty Ext is not in the documented list, so it is flagged. |

## False positives (checked before implementing)
- Installers or apps that ship modules with custom extensions beside the EXE in a user-writable folder (for example installer-extracted .tmp modules). Not measured; no vendor source opened for a specific product.
- Per-user apps under AppData that load plug-ins with private extensions from their own folder. Rates not measured.

## Unverified ideas / open questions
- Whether DeviceImageLoadEvents records every load or de-duplicates repeated loads; not stated on the Learn page opened.
- Installer behaviour of loading extracted .tmp modules beside a .tmp host (plausible FP; no source opened, so not excluded).

## Tests / fixtures
- `tests/cases/DAC-MDE-0136/`: `malicious_qmweiyun_loads_qw_ak_beside_it.json` (malicious, expect_alert true), `benign_python_loads_pyd.json` (benign, expect_alert false), `near_miss_pea_loaded_by_host_in_other_folder.json` (near_miss, expect_alert false)
- Status: synthetic, not run (no KQL runner in this repo). CI `validate` checks schema, IDs, sourcetypes and coverage only; it does not execute detections.

## Ponytail findings
- Python user install loading .pyd from DLLs beside python.exe → failing input: `C:\Users\a\AppData\Local\Programs\Python\Python312\DLLs\_ssl.pyd` → fix: `.pyd` is a documented DLL form (Python FAQ)
- Upper-case extension `QW.AK` → failing input: `QW.AK` vs `.ak` → fix: extension lower-cased before comparison
- Host in folder A loads module in unrelated folder B → failing input: Electron app loading a .node addon from resources → fix: same-folder test plus .node exclusion

## Reviewer status
- Pending Detection Reviewer and Debarshi's approval. Not merged, not deployed.
